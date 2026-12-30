use crate::platform::ImportedCookieSpec;
use crate::storage::{
  chat_message_activity_ms, group_chat_activity_ms, merge_proxy_share_history, now_ms,
  sanitize_group_media, sanitize_group_tombstones, AccountRecord, AuthState, DirectChatRecord,
  ExternalAgentRecord, GroupChatMessage, GroupChatRecord, GroupDeletionTombstone,
  GroupReplyStatus, ProxyPool, ProxyPoolTombstone, ProxyShareHistoryEntry,
};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::Hmac;
use pbkdf2::pbkdf2_hmac;
use qrcode::render::svg as qr_svg;
use qrcode::QrCode;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use url::Url;

pub const SYNC_BUNDLE_MAGIC: &str = "MAAM_SYNC";
pub const SYNC_BUNDLE_VERSION: u32 = 1;
pub const PBKDF2_ITERATIONS: u32 = 120_000;
pub const MAX_SYNC_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_RELAY_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const OFFICIAL_RELAY_URL: &str = match option_env!("MAAM_RELAY_URL") {
  Some(v) => v,
  None => "https://sync.ldjx7.qzz.io",
};
type _HmacCheck = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncBundlePayload {
  pub schema_version: u32,
  pub exported_at_ms: u64,
  pub source_platform: String,
  pub accounts: Vec<AccountRecord>,
  #[serde(default)]
  pub account_cookies: BTreeMap<String, Vec<ImportedCookieSpec>>,
  #[serde(default)]
  pub group_chats: Vec<GroupChatRecord>,
  #[serde(default)]
  pub external_agents: Vec<ExternalAgentRecord>,
  #[serde(default)]
  pub direct_chats: Vec<DirectChatRecord>,
  /// 删群墓碑。旧版包没有此字段（默认空），旧版读新包会忽略它；
  /// 按账号子集导出的包不带墓碑，子集分享不该删接收方的群。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub deleted_group_tombstones: Vec<GroupDeletionTombstone>,
  /// 手动代理池本体 + 删池墓碑：仅“包含代理”时带；子集只带被引用池
  /// 且不带墓碑。分配在账号字段里随包走，健康不随包（本机状态）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub proxy_pools: Vec<ProxyPool>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub deleted_proxy_pool_tombstones: Vec<ProxyPoolTombstone>,
  /// 同平台共用历史：仅“包含代理”时带；子集包只带成员全在选中
  /// 集内的条目。旧版包无此字段默认空，旧版读新包忽略它。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub proxy_share_history: Vec<ProxyShareHistoryEntry>,
}

/// 同步包内嵌 data URL 媒体总量上限：加密包 16MiB 上限下明文约 12MB，
/// 本地群媒体总量上限（16MB）整包塞进去会让同步整体失败，所以打包时
/// 按消息新旧只带最近的一部分；没带上的图仍在本机，对方已有副本也不会
/// 被无图版本盖掉（同戳合并按完整度裁决）。远程链接不占体积，始终带。
pub const SYNC_DATA_MEDIA_BUDGET_BYTES: usize = 7_000_000;

/// 同步包内容指纹：剔除导出时间与易变字段（额度/Cookie 到期/登录态时间戳/Cookie 剩余寿命），
/// 自动同步靠它判断本地内容是否真的变了，避免探针噪声触发整包上传。
/// 其余字段整包序列化入指纹，消息更新戳/元数据戳/清空水位/墓碑的变化都能被感知。
pub fn sync_payload_fingerprint(payload: &SyncBundlePayload) -> String {
  let mut normalized = payload.clone();
  normalized.exported_at_ms = 0;
  normalized.source_platform = String::new();
  for acc in &mut normalized.accounts {
    acc.quota_text = None;
    acc.quota_percent = None;
    acc.quota_detail = None;
    acc.cookie_expires_at_ms = None;
    acc.cookie_session_only = false;
    acc.auth_updated_at_ms = 0;
  }
  normalized
    .accounts
    .sort_by(|a, b| (a.provider_id.as_str(), &a.uuid).cmp(&(b.provider_id.as_str(), &b.uuid)));
  for specs in normalized.account_cookies.values_mut() {
    for spec in specs.iter_mut() {
      spec.max_age_secs = None;
    }
    specs.sort_by(|a, b| (&a.domain, &a.path, &a.name).cmp(&(&b.domain, &b.path, &b.name)));
  }
  normalized.proxy_pools.sort_by(|a, b| a.id.cmp(&b.id));
  for entry in &mut normalized.proxy_share_history {
    entry
      .members
      .sort_by(|a, b| a.uuid.cmp(&b.uuid).then_with(|| a.alias.cmp(&b.alias)));
  }
  normalized.proxy_share_history.sort_by(|a, b| {
    a.started_at_ms
      .cmp(&b.started_at_ms)
      .then_with(|| a.provider_id.as_str().cmp(b.provider_id.as_str()))
      .then_with(|| a.fingerprint.cmp(&b.fingerprint))
      .then_with(|| a.kind.cmp(&b.kind))
      .then_with(|| a.ended_at_ms.cmp(&b.ended_at_ms))
  });
  normalized.deleted_proxy_pool_tombstones.sort_by(|a, b| a.pool_id.cmp(&b.pool_id));
  let bytes = serde_json::to_vec(&normalized).unwrap_or_default();
  let digest = Sha256::digest(&bytes);
  digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn message_status_rank(status: GroupReplyStatus) -> u8 {
  match status {
    GroupReplyStatus::Done => 5,
    GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth => 4,
    GroupReplyStatus::WaitingApproval => 3,
    GroupReplyStatus::Streaming => 2,
    GroupReplyStatus::Sending => 1,
    GroupReplyStatus::Queued => 0,
  }
}

/// 无时间戳可比时的消息完整度：有产出的终态优先，其次有产出、状态阶段、
/// 正文与媒体多少。元组字典序即裁决顺序，两台机器算出的结果一致。
fn message_completeness(
  msg: &GroupChatMessage,
) -> (bool, bool, u8, usize, usize, usize, usize, bool, bool) {
  let has_payload =
    !msg.content.trim().is_empty() || !msg.media.is_empty() || !msg.attachments.is_empty();
  (
    msg.status == GroupReplyStatus::Done && has_payload,
    has_payload,
    message_status_rank(msg.status),
    msg.content.len(),
    msg.media.len(),
    msg.media.iter().map(|att| att.url.len()).sum(),
    msg.attachments.len(),
    msg.pending_approval.is_some(),
    msg.error.is_some(),
  )
}

/// 同 id 消息二选一：更新戳不同取新（旧版 0 视为最旧，所以升级后重试的
/// 排队消息不会被旧失败记录盖回）；同戳（含两边都无戳）按完整度；
/// 再平就按序列化文本定序，保证两台机器收敛到同一份、不来回翻。
fn incoming_message_wins(local: &GroupChatMessage, incoming: &GroupChatMessage) -> bool {
  if incoming.updated_at_ms != local.updated_at_ms {
    return incoming.updated_at_ms > local.updated_at_ms;
  }
  let local_score = message_completeness(local);
  let incoming_score = message_completeness(incoming);
  if incoming_score != local_score {
    return incoming_score > local_score;
  }
  serde_json::to_string(incoming).unwrap_or_default()
    > serde_json::to_string(local).unwrap_or_default()
}

/// 合并一组消息：新 id 加入、已有 id 按 incoming_message_wins 更新，
/// 套清空水位（活动时间不晚于水位的丢弃，0 = 无水位），按创建时间稳定排序后
/// 只保留最近 limit 条。群聊与单聊共用。
pub fn merge_chat_messages(
  existing: &mut Vec<GroupChatMessage>,
  incoming: Vec<GroupChatMessage>,
  messages_cleared_at_ms: u64,
  limit: usize,
) {
  for msg in incoming {
    if msg.id.trim().is_empty() {
      continue;
    }
    if let Some(local) = existing.iter_mut().find(|m| m.id == msg.id) {
      // 附件元数据不参与整条二选一：发送当下定版、之后不可变，
      // 旧版丢字段的空列表或更新戳更晚的无附件版都不能把它抹掉。
      // 本体不随同步走，元数据在、气泡显示「本体不在本机」。
      let attachments = if local.role == "user" || msg.role == "user" {
        crate::group_attachments::union_attachment_metadata(&local.attachments, &msg.attachments)
      } else {
        Vec::new()
      };
      if incoming_message_wins(local, &msg) {
        *local = msg;
      }
      local.attachments = if local.role == "user" { attachments } else { Vec::new() };
    } else {
      existing.push(msg);
    }
  }
  if messages_cleared_at_ms > 0 {
    existing.retain(|m| chat_message_activity_ms(m) > messages_cleared_at_ms);
  }
  existing.sort_by_key(|m| m.created_at_ms);
  if existing.len() > limit {
    let excess = existing.len() - limit;
    existing.drain(..excess);
  }
}

/// 合并一个已有群：元数据按用户编辑戳整组取新，消息逐条合并，清空水位取晚者。
/// 调用方先过滤 incoming 的无效成员/角色。线程绑定各机保留自己的（只按最终
/// 成员名单修剪）：绑定是自动写入的，跟元数据一起取新会让旧群名借发消息盖掉改名，
/// 并集又会让已重置的绑定复活，所以已有群不导入对方绑定。
pub fn merge_group_chat(existing: &mut GroupChatRecord, mut incoming: GroupChatRecord) {
  if incoming.created_at_ms > 0
    && (existing.created_at_ms == 0 || incoming.created_at_ms < existing.created_at_ms)
  {
    existing.created_at_ms = incoming.created_at_ms;
  }

  if incoming.metadata_updated_at_ms > existing.metadata_updated_at_ms
    && !incoming.members.is_empty()
  {
    if !incoming.name.trim().is_empty() {
      existing.name = incoming.name.trim().chars().take(32).collect();
    }
    existing.members = incoming.members;
    existing.shared_context = incoming.shared_context.trim().chars().take(8000).collect();
    incoming.shared_skills.truncate(30);
    existing.shared_skills = incoming.shared_skills;
    let mut roles = Vec::new();
    for role in incoming.member_roles {
      if existing.members.contains(&role.member)
        && !roles
          .iter()
          .any(|r: &crate::storage::GroupMemberRole| r.member == role.member)
      {
        roles.push(role);
      }
    }
    existing.member_roles = roles;
    existing.workflow_mode = incoming.workflow_mode;
    existing.max_relay_hops = incoming.max_relay_hops.clamp(1, 3);
    // 互看开关是用户编辑，随元数据整组取新。旧版包无此字段、反序列化
    // 默认开：混版本期间旧机编辑元数据可能把关掉的开关带回来，
    // 两台都升级后即稳定（同其它新元数据字段的口径）。
    existing.mutual_view_enabled = incoming.mutual_view_enabled;
    existing.metadata_updated_at_ms = incoming.metadata_updated_at_ms;
  } else if incoming.metadata_updated_at_ms == 0 && existing.metadata_updated_at_ms == 0 {
    // 两边都是旧版数据、无从判断谁新：保持旧的保守并集（不删成员/技能、
    // 上下文只补空；群名/角色/模式要等任一台在新版里编辑过才开始传播）。
    for member in incoming.members {
      if !existing.members.contains(&member) {
        existing.members.push(member);
      }
    }
    if existing.shared_context.trim().is_empty() && !incoming.shared_context.trim().is_empty() {
      existing.shared_context = incoming.shared_context;
    }
    for skill in incoming.shared_skills {
      if existing.shared_skills.len() < 30
        && !existing.shared_skills.iter().any(|s| s.id == skill.id)
      {
        existing.shared_skills.push(skill);
      }
    }
  }
  // incoming 元数据更旧或同戳：整组不动，避免旧包把已删成员/技能并回来。

  existing
    .member_roles
    .retain(|r| existing.members.contains(&r.member));
  existing
    .thread_bindings
    .retain(|tb| existing.members.contains(&tb.member));
  existing.messages_cleared_at_ms = existing
    .messages_cleared_at_ms
    .max(incoming.messages_cleared_at_ms);
  for msg in &mut incoming.messages {
    msg.media = sanitize_group_media(std::mem::take(&mut msg.media));
    sanitize_message_reply(msg);
    crate::group_attachments::sanitize_message_attachments(msg);
  }
  merge_chat_messages(
    &mut existing.messages,
    incoming.messages,
    existing.messages_cleared_at_ms,
    120,
  );
  // 投递集合独立于元数据 LWW：不管谁的元数据新，都按成员取并集
  // （Muse/Hark 主聊天在服务端，两台投递过的是同一会话），再按
  // 定版的成员/消息修剪。清空水位删掉的消息不会在集合里留悬空。
  crate::group_context::union_member_deliveries(existing, incoming.member_deliveries);
}

/// 导入消息的引用清洗：快照套字数上限，空快照连 id 一起丢。
pub fn sanitize_message_reply(msg: &mut GroupChatMessage) {
  msg.reply_quote = msg
    .reply_quote
    .take()
    .and_then(crate::group_context::sanitize_reply_quote);
  if msg.reply_quote.is_none() {
    msg.reply_to_id = None;
  } else {
    msg.reply_to_id = msg
      .reply_to_id
      .take()
      .map(|s| s.trim().to_string())
      .filter(|s| !s.is_empty() && s.chars().count() <= 80);
  }
}

/// 墓碑并集：同 id 取最晚删除时间并清洗过期/无效条目。
pub fn merge_group_tombstones(
  mut local: Vec<GroupDeletionTombstone>,
  incoming: Vec<GroupDeletionTombstone>,
  now: u64,
) -> Vec<GroupDeletionTombstone> {
  local.extend(incoming);
  sanitize_group_tombstones(local, now)
}

/// 群是否被墓碑覆盖：删除之后又有活动（改名/发消息/清空/绑定更新）的群不删。
pub fn group_covered_by_tombstone(
  group: &GroupChatRecord,
  tombstones: &[GroupDeletionTombstone],
) -> bool {
  tombstones
    .iter()
    .any(|t| t.id == group.id && group_chat_activity_ms(group) <= t.deleted_at_ms)
}

/// 打包前套 data URL 总量上限（群聊+单聊一起算，最新消息优先）。
/// 只改同步包副本，不动本机存储。
pub fn trim_sync_payload_data_media(payload: &mut SyncBundlePayload) {
  let mut order: Vec<(u64, String, bool, usize, usize)> = Vec::new();
  for (ci, group) in payload.group_chats.iter().enumerate() {
    for (mi, msg) in group.messages.iter().enumerate() {
      if msg.media.iter().any(|att| att.url.starts_with("data:")) {
        order.push((msg.created_at_ms, msg.id.clone(), true, ci, mi));
      }
    }
  }
  for (ci, chat) in payload.direct_chats.iter().enumerate() {
    for (mi, msg) in chat.messages.iter().enumerate() {
      if msg.media.iter().any(|att| att.url.starts_with("data:")) {
        order.push((msg.created_at_ms, msg.id.clone(), false, ci, mi));
      }
    }
  }
  order.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
  let mut remaining = SYNC_DATA_MEDIA_BUDGET_BYTES;
  for (_, _, is_group, ci, mi) in order {
    let msg = if is_group {
      &mut payload.group_chats[ci].messages[mi]
    } else {
      &mut payload.direct_chats[ci].messages[mi]
    };
    msg.media.retain(|att| {
      if !att.url.starts_with("data:") {
        true
      } else if att.url.len() <= remaining {
        remaining -= att.url.len();
        true
      } else {
        false
      }
    });
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedSyncEnvelope {
  pub magic: String,
  pub version: u32,
  pub kdf: String,
  pub iterations: u32,
  pub cipher: String,
  pub salt_b64: String,
  pub nonce_b64: String,
  pub ciphertext_b64: String,
  pub created_at_ms: u64,
  pub source_platform: String,
  pub account_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportSyncBundleResponse {
  pub filename: String,
  pub saved_path: Option<String>,
  pub download_id: Option<u64>,
  pub bundle_json: String,
  pub account_count: usize,
  pub cookie_account_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncImportSummary {
  pub added_accounts: usize,
  pub updated_accounts: usize,
  pub imported_cookie_accounts: usize,
  pub skipped_cookie_accounts: usize,
  pub merged_groups: usize,
  pub merged_external_agents: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanSyncShareInfo {
  pub mode: String,
  pub relay_url: Option<String>,
  pub address: String,
  pub passphrase: String,
  pub sync_uri: String,
  pub qr_svg: String,
  pub expires_at_ms: u64,
  pub max_downloads: usize,
  pub account_count: usize,
  pub cookie_account_count: usize,
}

#[derive(Debug, Clone)]
pub struct ActiveRelayDrop {
  pub relay_url: String,
  pub channel_id: String,
  pub delete_token: String,
}

pub struct PreparedRelayDrop {
  pub channel_id: String,
  pub delete_token: String,
  pub upload_json: String,
  pub sync_uri: String,
  pub qr_svg: String,
  pub expires_at_ms: u64,
  pub max_downloads: usize,
}

#[derive(Debug)]
pub struct ParsedRelayTarget {
  pub relay_base_url: String,
  pub channel_id: String,
  pub key: [u8; 32],
  pub claim_token: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RelayDropUploadBody {
  id: String,
  nonce: String,
  ciphertext: String,
  token_hash: String,
  delete_token_hash: String,
  ttl_secs: u64,
  max_downloads: usize,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayDropDownloadBody {
  nonce: String,
  ciphertext: String,
}

pub struct LanServerStarted {
  pub address: String,
  pub sync_uri: String,
  pub qr_svg: String,
  pub expires_at_ms: u64,
  pub max_downloads: usize,
  pub cancel_tx: oneshot::Sender<()>,
}

pub fn validate_sync_passphrase(raw: &str) -> Result<String, String> {
  let trimmed = raw.trim();
  if trimmed.chars().count() < 4 {
    return Err("同步口令至少需要 4 个字符".to_string());
  }
  if trimmed.len() > 256 {
    return Err("同步口令长度不能超过 256 字节".to_string());
  }
  Ok(trimmed.to_string())
}

pub fn encrypt_sync_bundle(payload: &SyncBundlePayload, passphrase: &str) -> Result<String, String> {
  let pass = validate_sync_passphrase(passphrase)?;
  let plaintext = serde_json::to_vec(payload).map_err(|e| format!("序列化同步数据失败: {e}"))?;

  let mut salt = [0u8; 16];
  let mut nonce_bytes = [0u8; 12];
  OsRng.fill_bytes(&mut salt);
  OsRng.fill_bytes(&mut nonce_bytes);

  let mut key = [0u8; 32];
  pbkdf2_hmac::<Sha256>(pass.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut key);

  let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "初始化加密器失败".to_string())?;
  let nonce = Nonce::from_slice(&nonce_bytes);
  let ciphertext = cipher
    .encrypt(nonce, plaintext.as_ref())
    .map_err(|_| "加密同步数据失败".to_string())?;

  let env = EncryptedSyncEnvelope {
    magic: SYNC_BUNDLE_MAGIC.to_string(),
    version: SYNC_BUNDLE_VERSION,
    kdf: "pbkdf2-sha256".to_string(),
    iterations: PBKDF2_ITERATIONS,
    cipher: "aes-256-gcm".to_string(),
    salt_b64: B64.encode(salt),
    nonce_b64: B64.encode(nonce_bytes),
    ciphertext_b64: B64.encode(ciphertext),
    created_at_ms: payload.exported_at_ms,
    source_platform: payload.source_platform.clone(),
    account_count: payload.accounts.len(),
  };

  serde_json::to_string(&env).map_err(|e| format!("生成加密包失败: {e}"))
}

pub fn decrypt_sync_bundle(bundle_json: &str, passphrase: &str) -> Result<SyncBundlePayload, String> {
  let pass = validate_sync_passphrase(passphrase)?;
  let trimmed = bundle_json.trim();
  if trimmed.is_empty() {
    return Err("同步备份内容不能为空".to_string());
  }
  if trimmed.len() > MAX_SYNC_BODY_BYTES {
    return Err("同步备份文件过大".to_string());
  }
  let env: EncryptedSyncEnvelope =
    serde_json::from_str(trimmed).map_err(|_| "同步备份格式无效，请确认使用 .maam 加密文件".to_string())?;
  if env.magic != SYNC_BUNDLE_MAGIC || env.version != SYNC_BUNDLE_VERSION {
    return Err("不支持的同步备份版本".to_string());
  }
  if env.cipher != "aes-256-gcm" || env.kdf != "pbkdf2-sha256" {
    return Err("不支持的加密算法".to_string());
  }
  if !(10_000..=1_000_000).contains(&env.iterations) {
    return Err("同步备份加密参数无效".to_string());
  }

  let salt = B64
    .decode(env.salt_b64.trim())
    .map_err(|_| "同步备份数据损坏（salt）".to_string())?;
  let nonce_bytes = B64
    .decode(env.nonce_b64.trim())
    .map_err(|_| "同步备份数据损坏（nonce）".to_string())?;
  let ciphertext = B64
    .decode(env.ciphertext_b64.trim())
    .map_err(|_| "同步备份数据损坏（ciphertext）".to_string())?;
  if nonce_bytes.len() != 12 {
    return Err("同步备份 nonce 长度无效".to_string());
  }

  let mut key = [0u8; 32];
  pbkdf2_hmac::<Sha256>(pass.as_bytes(), &salt, env.iterations, &mut key);
  let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "初始化解密器失败".to_string())?;
  let nonce = Nonce::from_slice(&nonce_bytes);
  let plaintext = cipher
    .decrypt(nonce, ciphertext.as_ref())
    .map_err(|_| "同步口令错误或备份文件已损坏".to_string())?;

  let mut payload = serde_json::from_slice::<SyncBundlePayload>(&plaintext)
    .map_err(|_| "同步备份内容解析失败".to_string())?;
  let (before, after) = normalize_synced_payload_cookies(&mut payload);
  if before != after {
    eprintln!("[sync-cookie-import] cleaned {before} -> {after}");
  }
  Ok(payload)
}

/// 加解密含 PBKDF2 120k 轮 + 全包序列化，是纯 CPU 活：自动同步
/// 路径必须走 spawn_blocking，别占 async worker 把 UI/探针拖卡
/// （上游 v0.9.10）。手动导出/导入同理可直接换用。
pub(crate) async fn encrypt_sync_bundle_async(
  payload: SyncBundlePayload,
  passphrase: String,
) -> Result<String, String> {
  tokio::task::spawn_blocking(move || encrypt_sync_bundle(&payload, &passphrase))
    .await
    .map_err(|e| format!("加密任务中断: {e}"))?
}

pub(crate) async fn decrypt_sync_bundle_async(
  bundle_json: String,
  passphrase: String,
) -> Result<SyncBundlePayload, String> {
  tokio::task::spawn_blocking(move || decrypt_sync_bundle(&bundle_json, &passphrase))
    .await
    .map_err(|e| format!("解密任务中断: {e}"))?
}

/// 指纹要克隆+序列化全包，同样是 CPU 活，自动推送别在 worker 上算。
pub(crate) async fn sync_payload_fingerprint_async(payload: SyncBundlePayload) -> String {
  tokio::task::spawn_blocking(move || sync_payload_fingerprint(&payload))
    .await
    .unwrap_or_default()
}

// ---- WebDAV 自动推送 CPU 治理（上游 v0.9.10 适配）----
//
// 上游把治理做在 session_manager/cloud_sync.rs；hybrid 的
// session_manager.rs 是单文件、由另一部分接线，这里把可测的
// 状态机/缓存/填充逻辑收在 sync_bundle，接线方只需：
// 1. 持一份 CloudAutoPushState + SyncCookieCache（Mutex）；
// 2. 自动推送入口先 gate()，每轮结束 record()；
// 3. build payload 时自动推送传 allow_cold=false（只读热页），
//    再 fill_missing_account_cookies()，cold_candidate_keys
//    至多冷读 MAX_COLD_COOKIE_READS_PER_PUSH 个并回填缓存；
// 4. 远端包 account_cookies 作 fallback 传入（防冷账号把
//    云端已有登录态推没）；手动推送/导出仍全量冷读。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Periodic/Immediate 预留给周期/立即触发接线
pub(crate) enum CloudAutoPushTrigger {
  /// 本地变更触发（watcher）：最小间隔 45s。
  Dirty,
  /// 周期触发：间隔由配置 auto_push_interval_mins 管，这里不叠加。
  Periodic,
  /// 登录态变更等立即触发：最小间隔 5s，防连发。
  Immediate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // Skipped 预留给被 gate 拦下的触发记录
pub(crate) enum CloudAutoPushOutcome {
  Skipped,
  Succeeded,
  RetryableError,
  /// 远端包解不开（口令错误/损坏）：同口令停推，改口令才恢复，
  /// 避免每轮白烧 PBKDF2+下载。携带当时的口令做比对。
  FatalPassphrase(String),
}

pub(crate) const CLOUD_AUTO_PUSH_DIRTY_MIN_INTERVAL: Duration = Duration::from_secs(45);
pub(crate) const CLOUD_AUTO_PUSH_IMMEDIATE_MIN_INTERVAL: Duration = Duration::from_secs(5);
pub(crate) const CLOUD_AUTO_PUSH_BACKOFF_STEPS: [Duration; 5] = [
  Duration::from_secs(30),
  Duration::from_secs(60),
  Duration::from_secs(120),
  Duration::from_secs(300),
  Duration::from_secs(600),
];
/// 每轮自动推送至多冷读（为读 Cookie 新开 WebView）几个账号，
/// 其余靠缓存/远端兜底，下一轮再补，摊平 CPU 峰值。
pub(crate) const MAX_COLD_COOKIE_READS_PER_PUSH: usize = 1;

#[derive(Debug, Default)]
pub(crate) struct CloudAutoPushState {
  last_push_at: Option<std::time::Instant>,
  consecutive_failures: u32,
  next_retry_at: Option<std::time::Instant>,
  fatal_passphrase: Option<String>,
}

impl CloudAutoPushState {
  /// 本轮是否放行。口令已变则清掉 fatal/退避（用户改了口令
  /// 就该立刻重试）；退避未到期、距上轮太近都拦下。
  pub(crate) fn gate(
    &mut self,
    trigger: CloudAutoPushTrigger,
    passphrase: &str,
    now: std::time::Instant,
  ) -> bool {
    if self.fatal_passphrase.as_deref() == Some(passphrase) {
      return false;
    }
    if self.fatal_passphrase.is_some() {
      self.fatal_passphrase = None;
      self.consecutive_failures = 0;
      self.next_retry_at = None;
    }
    if self.next_retry_at.is_some_and(|t| now < t) {
      return false;
    }
    let min_interval = match trigger {
      CloudAutoPushTrigger::Dirty => Some(CLOUD_AUTO_PUSH_DIRTY_MIN_INTERVAL),
      CloudAutoPushTrigger::Immediate => Some(CLOUD_AUTO_PUSH_IMMEDIATE_MIN_INTERVAL),
      CloudAutoPushTrigger::Periodic => None,
    };
    if let (Some(min), Some(last)) = (min_interval, self.last_push_at) {
      if now.duration_since(last) < min {
        return false;
      }
    }
    true
  }

  pub(crate) fn record(&mut self, outcome: &CloudAutoPushOutcome, now: std::time::Instant) {
    // Skipped 不是一轮推送，不刷新 last_push_at，否则被拦的
    // 触发会把最小间隔无限顺延、永远推不出去。
    if matches!(outcome, CloudAutoPushOutcome::Skipped) {
      return;
    }
    self.last_push_at = Some(now);
    match outcome {
      CloudAutoPushOutcome::Succeeded => {
        self.consecutive_failures = 0;
        self.next_retry_at = None;
        self.fatal_passphrase = None;
      }
      CloudAutoPushOutcome::RetryableError => {
        let idx = (self.consecutive_failures as usize).min(CLOUD_AUTO_PUSH_BACKOFF_STEPS.len() - 1);
        self.next_retry_at = Some(now + CLOUD_AUTO_PUSH_BACKOFF_STEPS[idx]);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
      }
      CloudAutoPushOutcome::FatalPassphrase(pass) => {
        self.fatal_passphrase = Some(pass.clone());
        self.next_retry_at = None;
      }
      CloudAutoPushOutcome::Skipped => {}
    }
  }

  /// 配置保存/手动推送成功/手动拉取后调用：清退避与停推。
  pub(crate) fn reset_backoff(&mut self) {
    self.consecutive_failures = 0;
    self.next_retry_at = None;
    self.fatal_passphrase = None;
  }
}

/// 同步 Cookie 缓存：自动推送不冷读全部账号，热读/手动导出/
/// 冷读补位读到的 specs 记下来复用，统一 TTL 2 小时（已移除
/// 平台的特殊短 TTL 随功能删除一并简化；休眠账号的 Cookie
/// 只走远端兜底原样回推、不入缓存，见 fill_missing）。
pub(crate) const SYNC_COOKIE_CACHE_TTL: Duration = Duration::from_secs(2 * 60 * 60);

#[derive(Debug, Default)]
pub(crate) struct SyncCookieCache {
  entries: HashMap<String, (std::time::Instant, Vec<ImportedCookieSpec>)>,
}

impl SyncCookieCache {
  pub(crate) fn get_fresh(
    &mut self,
    key: &str,
    now: std::time::Instant,
  ) -> Option<Vec<ImportedCookieSpec>> {
    let (at, specs) = self.entries.get(key)?;
    if specs.is_empty() || now.duration_since(*at) > SYNC_COOKIE_CACHE_TTL {
      self.entries.remove(key);
      return None;
    }
    Some(specs.clone())
  }

  pub(crate) fn insert(
    &mut self,
    key: String,
    specs: Vec<ImportedCookieSpec>,
    now: std::time::Instant,
  ) {
    if specs.is_empty() {
      self.entries.remove(&key);
      return;
    }
    self.entries.insert(key, (now, specs));
  }

  /// 登出/删号/导入新 Cookie 时失效，防旧登录态被自动推送复活。
  pub(crate) fn invalidate(&mut self, key: &str) {
    self.entries.remove(key);
  }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct CookieFillReport {
  pub from_cache: usize,
  pub from_remote: usize,
  /// 缓存/远端都补不上、需要冷读的账号键（账号顺序）。
  /// 调用方每轮至多冷读前 MAX_COLD_COOKIE_READS_PER_PUSH 个。
  pub cold_candidate_keys: Vec<String>,
}

/// 自动推送组包后补 Cookie：payload 里已有的（热页读到）顺手
/// 入缓存；缺的先查缓存、再用远端包兜底（回推同值不丢登录
/// 态），都补不上的列入冷读候选。LoggedOut 账号不补——把旧
/// Cookie 推回去等于复活已登出的登录态。
pub(crate) fn fill_missing_account_cookies(
  payload: &mut SyncBundlePayload,
  cache: &mut SyncCookieCache,
  remote_fallback: &BTreeMap<String, Vec<ImportedCookieSpec>>,
  now: std::time::Instant,
) -> CookieFillReport {
  let mut report = CookieFillReport::default();
  for acc in &payload.accounts {
    if acc.auth_state == AuthState::LoggedOut {
      continue;
    }
    let key_str = format!("{}:{}", acc.provider_id.as_str(), acc.uuid);
    if acc.provider_id.is_dormant() {
      // 休眠（已移除/未知平台）账号：本地无热页可读、也不冷读
      // 临时页；payload 已带（手动全量读到）就原样保留，缺的
      // 用远端包同键 Cookie 原样兜底回推，绝不把云端已有的
      // 登录态推没。远端也没有时留空（手动推送全量读 profile
      // 补齐），不入缓存防旧值盖新值。
      if payload
        .account_cookies
        .get(&key_str)
        .is_some_and(|l| !l.is_empty())
      {
        continue;
      }
      if let Some(specs) = remote_fallback.get(&key_str).filter(|l| !l.is_empty()) {
        payload.account_cookies.insert(key_str, specs.clone());
        report.from_remote += 1;
      }
      continue;
    }
    if let Some(specs) = payload.account_cookies.get(&key_str).filter(|l| !l.is_empty()) {
      cache.insert(key_str, specs.clone(), now);
      continue;
    }
    if let Some(specs) = cache.get_fresh(&key_str, now) {
      payload.account_cookies.insert(key_str, specs);
      report.from_cache += 1;
      continue;
    }
    if let Some(specs) = remote_fallback.get(&key_str).filter(|l| !l.is_empty()) {
      // 远端兜底不入缓存：它没有采集时间戳，入缓存等于把旧
      // Cookie 伪装成 2 小时新鲜，自动推送可能盖掉本机刚轮换
      // 的新值。只原样回推本轮，下一轮仍靠远端/热读/冷读。
      payload.account_cookies.insert(key_str, specs.clone());
      report.from_remote += 1;
      continue;
    }
    report.cold_candidate_keys.push(key_str);
  }
  report
}

/// 冷读补位读到后回填 payload + 缓存（空结果不写，留给下轮）。
pub(crate) fn record_cold_cookie_read(
  payload: &mut SyncBundlePayload,
  cache: &mut SyncCookieCache,
  key: &str,
  specs: Vec<ImportedCookieSpec>,
  now: std::time::Instant,
) {
  if specs.is_empty() {
    return;
  }
  cache.insert(key.to_string(), specs.clone(), now);
  payload.account_cookies.insert(key.to_string(), specs);
}


fn account_key_lower(acc: &AccountRecord) -> String {
  format!(
    "{}:{}",
    acc.provider_id.as_str().to_ascii_lowercase(),
    acc.uuid.to_ascii_lowercase()
  )
}

/// 子集推送的 payload 级合并：以远端 payload 为基底，本地子集只
/// upsert 选中账号与其 Cookie，绝不触碰远端群聊/单聊/external/
/// 墓碑。空 Cookie 不抹远端（本地读不到不等于登出），已登出才清。
/// include_proxy=false 时选中账号保留远端代理字段、远端池与共用
/// 历史不清零；true 时选中账号代理字段以子集为准、池按 id 并集
/// （子集版替换同 id，远端独有池保留，被子集池复活的墓碑摘掉）、
/// 共用历史并集合并。exported_at_ms 刷新且保证比远端新。
pub(crate) fn merge_subset_into_remote(
  remote: SyncBundlePayload,
  subset: SyncBundlePayload,
  include_proxy: bool,
  now: u64,
) -> SyncBundlePayload {
  let mut base = remote;
  let remote_exported = base.exported_at_ms;
  base.schema_version = base.schema_version.max(subset.schema_version);
  base.source_platform = subset.source_platform.clone();
  base.exported_at_ms = now.max(remote_exported.saturating_add(1));

  let selected: Vec<(String, bool)> = subset
    .accounts
    .iter()
    .map(|a| (account_key_lower(a), a.auth_state == AuthState::LoggedOut))
    .collect();

  for mut acc in subset.accounts {
    let key = account_key_lower(&acc);
    if let Some(existing) = base
      .accounts
      .iter_mut()
      .find(|a| account_key_lower(a) == key)
    {
      if !include_proxy {
        // 子集组包时已把代理字段清零；合并时从远端原样恢复，
        // 一次不带代理的子集推送不能把远端代理配置抹掉。
        acc.proxy_url = existing.proxy_url.clone();
        acc.proxy_pool_id = existing.proxy_pool_id.clone();
        acc.proxy_pool_node_id = existing.proxy_pool_node_id.clone();
        acc.proxy_node_fingerprint = existing.proxy_node_fingerprint.clone();
        acc.proxy_assignment_shared = existing.proxy_assignment_shared;
        acc.proxy_assignment_pinned = existing.proxy_assignment_pinned;
        acc.proxy_assigned_at_ms = existing.proxy_assigned_at_ms;
        acc.proxy_home_node_id = existing.proxy_home_node_id.clone();
        acc.proxy_home_node_fingerprint = existing.proxy_home_node_fingerprint.clone();
        acc.proxy_home_shared = existing.proxy_home_shared;
        acc.proxy_home_assigned_at_ms = existing.proxy_home_assigned_at_ms;
        acc.proxy_pairing_blocks = existing.proxy_pairing_blocks.clone();
      }
      *existing = acc;
    } else {
      if !include_proxy {
        acc.proxy_url = None;
        acc.proxy_pool_id = None;
        acc.proxy_pool_node_id = None;
        acc.proxy_node_fingerprint = None;
        acc.proxy_assignment_shared = false;
        acc.proxy_assignment_pinned = false;
        acc.proxy_assigned_at_ms = 0;
        crate::proxy_pool::clear_home_node(&mut acc);
        acc.proxy_pairing_blocks = Vec::new();
      }
      base.accounts.push(acc);
    }
  }

  // Cookie 只动选中账号：子集有非空 specs 才替换；空/缺失保留
  // 远端，已登出才清远端（对齐 fill_missing 的 LoggedOut 规则）。
  // 键大小写不敏感匹配，写入统一用账号键格式。
  for (key, logged_out) in &selected {
    let subset_specs = subset
      .account_cookies
      .iter()
      .find(|(k, _)| k.to_ascii_lowercase() == *key)
      .map(|(_, v)| v.clone());
    let remote_key = base
      .account_cookies
      .keys()
      .find(|k| k.to_ascii_lowercase() == *key)
      .cloned();
    match subset_specs {
      Some(specs) if !specs.is_empty() && !logged_out => {
        if let Some(rk) = remote_key {
          if rk != *key {
            base.account_cookies.remove(&rk);
          }
        }
        base.account_cookies.insert(key.clone(), specs);
      }
      _ if *logged_out => {
        if let Some(rk) = remote_key {
          base.account_cookies.remove(&rk);
        }
      }
      _ => {}
    }
  }

  if include_proxy {
    for pool in subset.proxy_pools {
      if pool.id.trim().is_empty() {
        continue;
      }
      base
        .deleted_proxy_pool_tombstones
        .retain(|t| t.pool_id != pool.id);
      if let Some(existing) = base.proxy_pools.iter_mut().find(|p| p.id == pool.id) {
        *existing = pool;
      } else {
        base.proxy_pools.push(pool);
      }
    }
    base.proxy_share_history = merge_proxy_share_history(
      std::mem::take(&mut base.proxy_share_history),
      subset.proxy_share_history,
      now,
    );
  }
  base
}

/// 推送组包的休眠记录兜底：远端包里有、本地 payload 里没有的
/// 休眠（已移除/未知平台）账号记录 + 其 Cookie + 其单聊记录，
/// 原样并入待推 payload。旧版本合并时曾丢弃这类账号且远端戳
/// 已记为已合并，本机再推送就会把云端仅剩的副本覆盖没——这道
/// 兜底保证推送永不删除休眠数据。本地已有同键记录时以本地
/// 为准（合并语义已处理），不回滚本地更新。
pub(crate) fn preserve_remote_dormant_records(
  payload: &mut SyncBundlePayload,
  remote: &SyncBundlePayload,
) -> usize {
  let mut preserved = 0usize;
  for acc in &remote.accounts {
    if !acc.provider_id.is_dormant() {
      continue;
    }
    let exists = payload
      .accounts
      .iter()
      .any(|a| a.provider_id == acc.provider_id && a.uuid == acc.uuid);
    if exists {
      continue;
    }
    payload.accounts.push(acc.clone());
    let key_str = format!("{}:{}", acc.provider_id.as_str(), acc.uuid);
    if acc.auth_state != AuthState::LoggedOut {
      if let Some(specs) = remote.account_cookies.get(&key_str).filter(|l| !l.is_empty()) {
        payload.account_cookies.insert(key_str, specs.clone());
      }
    }
    preserved += 1;
  }
  for dc in &remote.direct_chats {
    let Some(pid) = dc.provider_id.as_ref() else {
      continue;
    };
    if !pid.is_dormant() {
      continue;
    }
    let exists = payload.direct_chats.iter().any(|c| {
      c.provider_id.as_ref() == Some(pid) && c.account_uuid == dc.account_uuid
    });
    if !exists {
      payload.direct_chats.push(dc.clone());
    }
  }
  preserved
}

// ---- Muse Cookie 子域子集 + 同步陈旧守卫（上游 v0.9.8 适配）----
//
// Muse 登录态横跨 muse.ai 与 meta.com/meta.ai 子域：只读
// entry host 会漏掉 Meta 子域 Cookie（同步过去登不上），而
// 导入一个缺 Meta Cookie 的子集包时若先清掉本地 Meta 域
// Cookie 再写子集，会把本地好好的登录态清没。

/// 读 Muse Cookie 时除 allowed_hosts 外要一并覆盖的子域入口。
#[allow(dead_code)]
pub(crate) const MUSE_META_SUBDOMAIN_URLS: &[&str] = &[
  "https://www.muse.ai/",
  "https://app.muse.ai/",
  "https://auth.meta.com/",
  "https://accountscenter.meta.com/",
  "https://www.meta.com/",
  "https://www.meta.ai/",
  "https://www.facebook.com/",
  "https://m.facebook.com/",
  "https://www.instagram.com/",
];

/// 同步导入 Cookie 语法清洗（上游 v0.9.19 同等实现，艾莉丝核边界）：
/// 放在导入入口对 account_cookies 全量执行，在接受判定/host 过滤/
/// 指纹之前。重复规格会让指纹永不相等、防重载跳过失效轮轮重写；
/// 非法规格在 Windows 写路径先删旧再建、抛错时登录态被拆一半，
/// 非 Windows 模板拼接还有属性注入面。只做语法清洗不做 host 过滤，
/// 休眠账号同样清洗、数据保留可回滚；只动导入侧，旧版数据仍接受，
/// 不必两台一起升。明文纪律：日志只记计数，永不记 name/value。
pub(crate) fn normalize_synced_cookie_specs(
  specs: Vec<ImportedCookieSpec>,
) -> Vec<ImportedCookieSpec> {
  let mut out: Vec<ImportedCookieSpec> = Vec::with_capacity(specs.len());
  for mut spec in specs {
    // name：空名/控制符/分号/空白一律丢弃（不 trim 抢救，带空白的
    // 名字本身就不是合法 Cookie 名）。
    if spec.name.is_empty()
      || spec
        .name
        .chars()
        .any(|c| c.is_control() || c == ';' || c.is_whitespace())
    {
      continue;
    }
    // value：空值保留，含 =/引号合法，不 trim；只拒控制符
    //（CRLF 注入面），其余原样。
    if spec.value.chars().any(|c| c.is_control()) {
      continue;
    }
    // domain：去一个前导点后为空、或带分号/空白/控制符丢弃；
    // 前导点原样保留区分 host-only 与 domain 作用域，尾点/IDN 不改。
    let domain_core = spec.domain.strip_prefix('.').unwrap_or(&spec.domain);
    if domain_core.is_empty()
      || domain_core
        .chars()
        .any(|c| c.is_control() || c == ';' || c.is_whitespace())
    {
      continue;
    }
    // path：空补 /；不以 / 开头或带分号/控制符丢弃（模板拼接注入面）。
    if spec.path.is_empty() {
      spec.path = "/".to_string();
    } else if !spec.path.starts_with('/')
      || spec.path.chars().any(|c| c.is_control() || c == ';')
    {
      continue;
    }
    // 已过期规格直接丢弃，不 clamp 复活成 60 秒。
    if spec.max_age_secs.is_some_and(|age| age <= 0) {
      continue;
    }
    // SameSite 归一；None 强制 Secure（与写前归一同语义，提前到导入侧）。
    spec.same_site = match spec
      .same_site
      .as_deref()
      .map(|v| v.trim().to_ascii_lowercase())
      .as_deref()
    {
      Some("lax") => Some("lax".to_string()),
      Some("strict") => Some("strict".to_string()),
      Some("none") | Some("no_restriction") => {
        spec.secure = true;
        Some("none".to_string())
      }
      _ => None,
    };
    // __Host-/__Secure- 前缀约束（大小写不敏感地认，浏览器同此）：
    // __Secure- 必须 Secure；__Host- 还须 Path=/ 且 host-only
    //（无前导点）。不满足的规格浏览器本就会拒，提前丢弃防拆登录态。
    let lower_name = spec.name.to_ascii_lowercase();
    if lower_name.starts_with("__secure-") && !spec.secure {
      continue;
    }
    if lower_name.starts_with("__host-")
      && (!spec.secure || spec.path != "/" || spec.domain.starts_with('.'))
    {
      continue;
    }
    // 去重：键 = (name, domain 含前导点原样区分作用域但大小写不敏感,
    // path)，同键最后一条胜，顺序按最后出现位置。
    let key = (
      spec.name.clone(),
      spec.domain.to_ascii_lowercase(),
      spec.path.clone(),
    );
    out.retain(|existing| {
      (
        existing.name.clone(),
        existing.domain.to_ascii_lowercase(),
        existing.path.clone(),
      ) != key
    });
    out.push(spec);
  }
  out
}

/// 导入入口全量清洗：对 payload.account_cookies 每个账号执行，
/// 返回 (清洗前总数, 清洗后总数) 供调用方只记计数日志。
pub(crate) fn normalize_synced_payload_cookies(
  payload: &mut SyncBundlePayload,
) -> (usize, usize) {
  let mut before = 0usize;
  let mut after = 0usize;
  for specs in payload.account_cookies.values_mut() {
    before += specs.len();
    let cleaned = normalize_synced_cookie_specs(std::mem::take(specs));
    after += cleaned.len();
    *specs = cleaned;
  }
  (before, after)
}

fn normalized_cookie_domain(domain: &str) -> String {
  domain.trim().trim_start_matches('.').to_ascii_lowercase()
}

/// 写 profile 前的 host 过滤（Cookie 链收紧）：同步包里的 specs
/// 不再无条件落盘，只保留 provider allowed_hosts 及其子域；
/// Muse 额外放行 Meta 系子域。allowed 为空一律返回空——
/// 休眠账号只原样保留数据，永不写活动 profile。域名先归一
/// （去前导点/小写），后缀匹配带点边界，防 evilmeta.com 冒充。
/// 明文纪律：本函数与调用方日志只记数量/域名，永不记 value。
pub(crate) fn filter_cookie_specs_for_hosts(
  specs: &[ImportedCookieSpec],
  allowed_hosts: &[String],
  is_muse: bool,
) -> Vec<ImportedCookieSpec> {
  if allowed_hosts.is_empty() {
    return Vec::new();
  }
  const META_HOSTS: &[&str] = &[
    "meta.com", "meta.ai", "facebook.com", "fb.com", "instagram.com", "oculus.com",
  ];
  let host_ok = |domain: &str, allowed: &str| {
    let d = normalized_cookie_domain(domain);
    let a = normalized_cookie_domain(allowed);
    !d.is_empty() && !a.is_empty() && (d == a || d.ends_with(&format!(".{a}")))
  };
  specs
    .iter()
    .filter(|c| {
      allowed_hosts.iter().any(|a| host_ok(&c.domain, a))
        || (is_muse && META_HOSTS.iter().any(|a| host_ok(&c.domain, a)))
    })
    .cloned()
    .collect()
}

/// Cookie 头指纹：name/domain/path/value 归一排序后哈希，
/// 不含 max_age（过期时间滚动不算登录态变化）。同步防重载
/// 用它判「头相同就跳过写入与重载」。只出哈希，不落明文。
pub(crate) fn cookie_specs_fingerprint(specs: &[ImportedCookieSpec]) -> String {
  let mut parts: Vec<String> = specs
    .iter()
    .map(|c| {
      format!(
        "{}\0{}\0{}\0{}",
        c.name,
        normalized_cookie_domain(&c.domain),
        if c.path.is_empty() { "/" } else { &c.path },
        c.value
      )
    })
    .collect();
  parts.sort();
  let mut hasher = Sha256::new();
  for part in parts {
    hasher.update(part.as_bytes());
    hasher.update(b"\n");
  }
  format!("{:x}", hasher.finalize())
}

#[allow(dead_code)]
pub(crate) fn cookie_domain_is_meta(domain: &str) -> bool {
  let d = normalized_cookie_domain(domain);
  d == "meta.com" || d.ends_with(".meta.com") || d == "meta.ai" || d.ends_with(".meta.ai")
}

#[allow(dead_code)]
pub(crate) fn has_muse_meta_cookie(specs: &[ImportedCookieSpec]) -> bool {
  specs.iter().any(|c| cookie_domain_is_meta(&c.domain))
}

/// 导入 Muse Cookie 前要清的 host 列表：子集包不含 Meta
/// Cookie 时保护本地 Meta 系域不清（子集没带不等于要删），
/// 含 Meta Cookie 时按原列表全清再写，保持换号干净。
#[allow(dead_code)]
pub(crate) fn muse_cookie_clear_hosts(
  hosts: Vec<String>,
  specs: &[ImportedCookieSpec],
) -> Vec<String> {
  if has_muse_meta_cookie(specs) {
    return hosts;
  }
  const PROTECTED_META_HOSTS: &[&str] = &[
    "meta.com",
    "meta.ai",
    "facebook.com",
    "fb.com",
    "instagram.com",
    "oculus.com",
  ];
  hosts
    .into_iter()
    .filter(|h| {
      let norm = normalized_cookie_domain(h);
      !PROTECTED_META_HOSTS
        .iter()
        .any(|p| norm == *p || norm.ends_with(&format!(".{p}")))
    })
    .collect()
}

/// 同步合并时是否接受远端 Cookie（陈旧守卫）：本地未登录可
/// 接受；本地已登录只接受登录态更新的远端（两边都无戳的旧
/// 数据保持旧行为），同戳但远端带 Meta Cookie 的子集更全，
/// 也接受——这正是子域子集补齐的场景。远端已登出永不覆盖
/// 本地已登录（登出不传播的既有语义）。
pub(crate) fn sync_accept_incoming_cookie(
  existing_auth: AuthState,
  incoming_auth: AuthState,
  existing_auth_updated_at_ms: u64,
  incoming_auth_updated_at_ms: u64,
  incoming_has_meta_cookie: bool,
  blocked_by_active_login: bool,
) -> bool {
  // 上游 v0.9.11 登录后同步覆盖守卫：本地正在登录的账号不被
  // 旧包盖；远端未确认登录（Unknown/LoggedOut）永不接受；
  // 本地已登出只接受登录戳严格更新的远端（登出时打戳，
  // 旧包不能复活）；本地 Unknown 接受不旧于本地的已登录远端。
  if blocked_by_active_login || incoming_auth != AuthState::Authenticated {
    return false;
  }
  match existing_auth {
    AuthState::Authenticated => {
      incoming_auth_updated_at_ms > existing_auth_updated_at_ms
        || (incoming_auth_updated_at_ms == 0 && existing_auth_updated_at_ms == 0)
        || (incoming_has_meta_cookie
          && incoming_auth_updated_at_ms == existing_auth_updated_at_ms)
    }
    AuthState::LoggedOut => {
      incoming_auth_updated_at_ms > existing_auth_updated_at_ms
        || (incoming_auth_updated_at_ms == 0 && existing_auth_updated_at_ms == 0)
    }
    AuthState::Unknown => {
      incoming_auth_updated_at_ms >= existing_auth_updated_at_ms
        || existing_auth_updated_at_ms == 0
    }
  }
}

/// 陈旧包不该覆盖本地新资料：alias 只在接受其 Cookie、或本地
/// 是自动别名、或远端是手动别名、或远端登录态不旧时才跟随。
#[allow(dead_code)]
pub(crate) fn sync_accept_incoming_alias(
  accept_cookie: bool,
  existing_auto_alias: bool,
  incoming_auto_alias: bool,
  existing_auth_updated_at_ms: u64,
  incoming_auth_updated_at_ms: u64,
) -> bool {
  accept_cookie
    || existing_auto_alias
    || !incoming_auto_alias
    || incoming_auth_updated_at_ms >= existing_auth_updated_at_ms
}

/// 头像同理：本地没有、或接受其 Cookie、或远端不旧时才更新。
#[allow(dead_code)]
pub(crate) fn sync_accept_incoming_avatar(
  accept_cookie: bool,
  existing_has_avatar: bool,
  existing_auth_updated_at_ms: u64,
  incoming_auth_updated_at_ms: u64,
) -> bool {
  !existing_has_avatar
    || accept_cookie
    || incoming_auth_updated_at_ms >= existing_auth_updated_at_ms
}

pub fn generate_lan_pin() -> String {
  let mut buf = [0u8; 4];
  OsRng.fill_bytes(&mut buf);
  let val = 100_000 + (u32::from_le_bytes(buf) % 900_000);
  format!("{val:06}")
}

pub fn derive_lan_token(port: u16, passphrase: &str) -> String {
  let mut hasher = Sha256::new();
  hasher.update(format!("maam-lan-v1:{port}:{}", passphrase.trim()).as_bytes());
  let digest = hasher.finalize();
  digest[..16]
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect::<String>()
}

pub fn render_qr_svg(content: &str) -> Result<String, String> {
  let code =
    QrCode::new(content.as_bytes()).map_err(|e| format!("生成二维码失败: {e}"))?;
  Ok(
    code
      .render::<qr_svg::Color>()
      .min_dimensions(200, 200)
      .quiet_zone(true)
      .dark_color(qr_svg::Color("#0f172a"))
      .light_color(qr_svg::Color("#ffffff"))
      .build(),
  )
}

fn is_usable_lan_ipv4(ip: Ipv4Addr) -> bool {
  ip.is_private()
    && !ip.is_loopback()
    && !ip.is_link_local()
    && !ip.is_unspecified()
    && !ip.is_broadcast()
    && !ip.is_multicast()
}

fn is_virtual_iface_name(name: &str) -> bool {
  let lower = name.trim().to_ascii_lowercase();
  if lower == "lo"
    || (lower.starts_with("lo")
      && lower
        .as_bytes()
        .get(2)
        .is_some_and(|b| b.is_ascii_digit()))
    || (lower.starts_with("ap")
      && lower
        .as_bytes()
        .get(2)
        .is_some_and(|b| b.is_ascii_digit()))
  {
    return true;
  }

  const VIRTUAL_PREFIXES: &[&str] = &[
    "utun", "tun", "tap", "wg", "zt", "br-", "veth", "bridge", "awdl", "llw", "anpi", "pdp_ip",
    "vmnet", "vbox", "ppp", "gif", "stf", "ipsec", "virbr", "feth", "rmnet", "ccmni",
  ];
  if VIRTUAL_PREFIXES.iter().any(|p| lower.starts_with(p)) {
    return true;
  }

  const VIRTUAL_SUBSTRINGS: &[&str] = &[
    "tailscale",
    "zerotier",
    "docker",
    "vethernet",
    "hyper-v",
    "vmware",
    "virtualbox",
    "wsl",
    "clash",
    "mihomo",
    "surge",
    "sing-box",
    "shadowrocket",
    "wintun",
    "wireguard",
    "openvpn",
    "vpn",
    "loopback",
    "pseudo",
    "teredo",
    "isatap",
    "bluetooth",
  ];
  VIRTUAL_SUBSTRINGS.iter().any(|s| lower.contains(s))
}

fn score_lan_candidate(iface_name: &str, ip: Ipv4Addr) -> i32 {
  let lower = iface_name.trim().to_ascii_lowercase();
  let mut score = if matches!(
    lower.as_str(),
    "en0" | "wlan0" | "wi-fi" | "wifi" | "wlan"
  ) {
    110
  } else if (lower.starts_with("en")
    && lower
      .as_bytes()
      .get(2)
      .is_some_and(|b| b.is_ascii_digit()))
    || lower.starts_with("wlan")
    || lower.starts_with("eth")
    || lower.contains("wi-fi")
    || lower.contains("wifi")
    || lower.contains("ethernet")
    || iface_name.contains("以太网")
    || iface_name.contains("本地连接")
  {
    100
  } else {
    20
  };

  let octets = ip.octets();
  score += if octets[0] == 192 && octets[1] == 168 {
    30
  } else if octets[0] == 10 {
    20
  } else if octets[0] == 172 && (16..=31).contains(&octets[1]) {
    10
  } else {
    0
  };
  score
}

fn select_best_lan_ipv4(candidates: &[(&str, Ipv4Addr)]) -> Option<Ipv4Addr> {
  candidates
    .iter()
    .copied()
    .filter(|(name, ip)| !is_virtual_iface_name(name) && is_usable_lan_ipv4(*ip))
    .max_by_key(|(name, ip)| score_lan_candidate(name, *ip))
    .map(|(_, ip)| ip)
}

pub fn detect_lan_ipv4() -> Option<Ipv4Addr> {
  if let Ok(ifaces) = if_addrs::get_if_addrs() {
    let candidates: Vec<(&str, Ipv4Addr)> = ifaces
      .iter()
      .filter(|iface| !iface.is_loopback())
      .filter_map(|iface| match iface.ip() {
        IpAddr::V4(ip) => Some((iface.name.as_str(), ip)),
        IpAddr::V6(_) => None,
      })
      .collect();
    if let Some(ip) = select_best_lan_ipv4(&candidates) {
      return Some(ip);
    }
  }

  for probe in [
    "192.168.1.1:80",
    "192.168.0.1:80",
    "10.0.0.1:80",
    "172.16.0.1:80",
  ] {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
      if sock.connect(probe).is_ok() {
        if let Ok(SocketAddr::V4(addr)) = sock.local_addr() {
          let ip = *addr.ip();
          if is_usable_lan_ipv4(ip) {
            return Some(ip);
          }
        }
      }
    }
  }
  None
}

fn percent_encode_component(raw: &str) -> String {
  let mut out = String::with_capacity(raw.len());
  for &b in raw.as_bytes() {
    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
      out.push(b as char);
    } else {
      out.push_str(&format!("%{b:02X}"));
    }
  }
  out
}

fn percent_decode_component(raw: &str) -> String {
  let bytes = raw.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0usize;
  while i < bytes.len() {
    if bytes[i] == b'%' && i + 2 < bytes.len() {
      if let (Some(h), Some(l)) = (
        (bytes[i + 1] as char).to_digit(16),
        (bytes[i + 2] as char).to_digit(16),
      ) {
        out.push(((h << 4) | l) as u8);
        i += 3;
        continue;
      }
    }
    out.push(bytes[i]);
    i += 1;
  }
  String::from_utf8_lossy(&out).to_string()
}

pub fn parse_lan_target(
  raw_address: &str,
  raw_passphrase: &str,
) -> Result<(Ipv4Addr, u16, String), String> {
  let mut addr_str = raw_address.trim().to_string();
  let mut pass_str = raw_passphrase.trim().to_string();

  if let Some((before_hash, frag)) = addr_str.split_once('#') {
    if pass_str.is_empty() && !frag.trim().is_empty() {
      pass_str = percent_decode_component(frag.trim());
    }
    addr_str = before_hash.trim().to_string();
  }

  for prefix in ["maam-sync://", "http://", "https://"] {
    if let Some(rest) = addr_str.strip_prefix(prefix) {
      addr_str = rest.to_string();
      break;
    }
  }
  if let Some((host_port, _)) = addr_str.split_once('/') {
    addr_str = host_port.to_string();
  }
  let (host_str, port_str) = addr_str
    .trim()
    .rsplit_once(':')
    .ok_or_else(|| "请输入有效的局域网同步地址（如 192.168.1.10:52345）".to_string())?;

  let ip: Ipv4Addr = host_str
    .trim()
    .parse()
    .map_err(|_| "仅支持局域网 IPv4 地址".to_string())?;
  if !(ip.is_private() || ip.is_loopback() || ip.is_link_local()) {
    return Err("出于安全考虑，局域网同步仅允许内网或本机 IPv4 地址".to_string());
  }
  let port: u16 = port_str
    .trim()
    .parse()
    .map_err(|_| "同步端口号无效".to_string())?;
  if port == 0 {
    return Err("同步端口号无效".to_string());
  }

  let pass = validate_sync_passphrase(&pass_str)?;
  Ok((ip, port, pass))
}

pub async fn spawn_lan_sync_server(
  encrypted_json: String,
  passphrase: String,
  max_downloads: usize,
  ttl_secs: u64,
) -> Result<LanServerStarted, String> {
  let listener = TcpListener::bind("0.0.0.0:0")
    .await
    .map_err(|e| format!("启动局域网同步服务失败: {e}"))?;
  let port = listener
    .local_addr()
    .map_err(|e| format!("获取同步端口失败: {e}"))?
    .port();
  let ip = detect_lan_ipv4()
    .ok_or_else(|| "未检测到可用的局域网 IPv4 地址，请确认设备已连接 Wi-Fi 或局域网".to_string())?;
  let address = format!("{ip}:{port}");
  let sync_uri = format!("maam-sync://{address}#{}", percent_encode_component(&passphrase));
  let qr_svg = render_qr_svg(&sync_uri)?;
  let expected_token = derive_lan_token(port, &passphrase);
  let expires_at_ms = now_ms() + ttl_secs.saturating_mul(1000);
  let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();

  let body_bytes = encrypted_json.into_bytes();
  tokio::spawn(async move {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(ttl_secs);
    let mut remaining = max_downloads.max(1);
    let mut bad_attempts = 0usize;

    loop {
      if remaining == 0 || bad_attempts >= 5 {
        break;
      }
      tokio::select! {
        _ = &mut cancel_rx => {
          break;
        }
        _ = tokio::time::sleep_until(deadline) => {
          break;
        }
        accepted = listener.accept() => {
          let Ok((mut stream, _)) = accepted else {
            break;
          };
          let mut buf = [0u8; 4096];
          let read_res = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await;
          let Ok(Ok(n)) = read_res else {
            continue;
          };
          if n == 0 {
            continue;
          }
          let req_text = String::from_utf8_lossy(&buf[..n]);
          let mut lines = req_text.lines();
          let first_line = lines.next().unwrap_or("");
          let is_get_sync = first_line.starts_with("GET /sync ") || first_line.starts_with("GET /sync?");
          if !is_get_sync {
            let _ = stream
              .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
              .await;
            continue;
          }
          let mut got_token = String::new();
          for line in lines {
            if let Some((k, v)) = line.split_once(':') {
              if k.trim().eq_ignore_ascii_case("x-sync-token") {
                got_token = v.trim().to_string();
              }
            }
          }
          if got_token != expected_token {
            bad_attempts += 1;
            let _ = stream
              .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
              .await;
            continue;
          }

          let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            body_bytes.len()
          );
          if stream.write_all(header.as_bytes()).await.is_ok()
            && stream.write_all(&body_bytes).await.is_ok()
          {
            let _ = stream.flush().await;
            remaining = remaining.saturating_sub(1);
          }
        }
      }
    }
  });

  Ok(LanServerStarted {
    address,
    sync_uri,
    qr_svg,
    expires_at_ms,
    max_downloads: max_downloads.max(1),
    cancel_tx,
  })
}

pub async fn fetch_lan_sync_bundle(
  ip: Ipv4Addr,
  port: u16,
  passphrase: &str,
) -> Result<String, String> {
  let token = derive_lan_token(port, passphrase);
  let mut stream = tokio::time::timeout(
    Duration::from_secs(10),
    tokio::net::TcpStream::connect((ip, port)),
  )
  .await
  .map_err(|_| "连接发送端超时，请确认两台设备在同一局域网且未关闭共享弹窗".to_string())?
  .map_err(|e| format!("无法连接到 {ip}:{port}：{e}"))?;

  let req = format!(
    "GET /sync HTTP/1.1\r\nHost: {ip}:{port}\r\nX-Sync-Token: {token}\r\nConnection: close\r\n\r\n"
  );
  stream
    .write_all(req.as_bytes())
    .await
    .map_err(|e| format!("发送同步请求失败: {e}"))?;

  let mut raw = Vec::new();
  let mut chunk = [0u8; 8192];
  loop {
    let n = tokio::time::timeout(Duration::from_secs(20), stream.read(&mut chunk))
      .await
      .map_err(|_| "接收同步数据超时".to_string())?
      .map_err(|e| format!("读取同步数据失败: {e}"))?;
    if n == 0 {
      break;
    }
    if raw.len() + n > MAX_SYNC_BODY_BYTES + 16384 {
      return Err("同步数据体积超出限制".to_string());
    }
    raw.extend_from_slice(&chunk[..n]);
  }

  let sep = raw
    .windows(4)
    .position(|w| w == b"\r\n\r\n")
    .ok_or_else(|| "收到无效的局域网同步响应".to_string())?;
  let head = String::from_utf8_lossy(&raw[..sep]);
  let status_line = head.lines().next().unwrap_or("");
  if status_line.contains(" 403 ") {
    return Err("同步口令不正确，请核对后重试".to_string());
  }
  if !status_line.contains(" 200 ") {
    return Err(format!("发送端拒绝或已停止共享（{status_line}）"));
  }
  let body = std::str::from_utf8(&raw[sep + 4..])
    .map_err(|_| "同步响应编码无效".to_string())?
    .trim()
    .to_string();
  if body.is_empty() {
    return Err("同步响应为空".to_string());
  }
  Ok(body)
}

pub fn official_relay_url() -> Option<String> {
  let trimmed = OFFICIAL_RELAY_URL.trim();
  if trimmed.is_empty() {
    None
  } else {
    Some(trimmed.trim_end_matches('/').to_string())
  }
}

pub fn normalize_relay_base_url(raw: &str) -> Result<String, String> {
  let candidate = raw.trim();
  let effective = if candidate.is_empty() {
    OFFICIAL_RELAY_URL.trim()
  } else {
    candidate
  };
  if effective.is_empty() {
    return Err("请先填写 Cloudflare Worker 中转地址（https://...）".to_string());
  }
  let parsed = Url::parse(effective).map_err(|_| "中转服务地址格式无效".to_string())?;
  if parsed.scheme() != "https" {
    return Err("出于安全考虑，加密中转通道仅支持 HTTPS 地址".to_string());
  }
  if !parsed.username().is_empty() || parsed.password().is_some() {
    return Err("中转服务地址不能包含认证凭据".to_string());
  }
  if parsed.query().is_some() || parsed.fragment().is_some() {
    return Err("中转服务地址不应包含查询参数或片段".to_string());
  }
  let host = parsed
    .host_str()
    .map(str::trim)
    .filter(|h| !h.is_empty())
    .ok_or_else(|| "中转服务地址缺少域名".to_string())?;
  let lower_host = host.to_ascii_lowercase();
  if lower_host == "localhost" || lower_host.ends_with(".local") {
    return Err("中转服务地址必须是公网 HTTPS 域名".to_string());
  }
  if let Ok(ip) = host.parse::<IpAddr>() {
    match ip {
      IpAddr::V4(v4) => {
        if v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified() {
          return Err("中转服务地址必须是公网 HTTPS 域名".to_string());
        }
      }
      IpAddr::V6(v6) => {
        if v6.is_loopback() || v6.is_unspecified() {
          return Err("中转服务地址必须是公网 HTTPS 域名".to_string());
        }
      }
    }
  }
  Ok(parsed.as_str().trim_end_matches('/').to_string())
}

fn sha256_hex(input: &[u8]) -> String {
  let mut hasher = Sha256::new();
  hasher.update(input);
  let digest = hasher.finalize();
  digest.iter().map(|b| format!("{b:02x}")).collect::<String>()
}

fn random_hex(len_bytes: usize) -> String {
  let mut buf = vec![0u8; len_bytes];
  OsRng.fill_bytes(&mut buf);
  buf.iter().map(|b| format!("{b:02x}")).collect::<String>()
}

fn random_b64url(len_bytes: usize) -> String {
  let mut buf = vec![0u8; len_bytes];
  OsRng.fill_bytes(&mut buf);
  URL_SAFE_NO_PAD.encode(&buf)
}

pub fn prepare_relay_drop(
  payload: &SyncBundlePayload,
  relay_base_url: &str,
  max_downloads: usize,
  ttl_secs: u64,
) -> Result<PreparedRelayDrop, String> {
  let base_url = normalize_relay_base_url(relay_base_url)?;
  let plaintext = serde_json::to_vec(payload).map_err(|e| format!("序列化同步数据失败: {e}"))?;

  let mut key = [0u8; 32];
  let mut nonce_bytes = [0u8; 12];
  OsRng.fill_bytes(&mut key);
  OsRng.fill_bytes(&mut nonce_bytes);

  let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "初始化加密器失败".to_string())?;
  let nonce = Nonce::from_slice(&nonce_bytes);
  let ciphertext = cipher
    .encrypt(nonce, plaintext.as_ref())
    .map_err(|_| "端到端加密同步数据失败".to_string())?;

  let channel_id = random_hex(16);
  let claim_token = random_b64url(16);
  let delete_token = random_b64url(16);
  let ttl = ttl_secs.clamp(30, 300);
  let max_dl = max_downloads.clamp(1, 3);

  let upload = RelayDropUploadBody {
    id: channel_id.clone(),
    nonce: URL_SAFE_NO_PAD.encode(nonce_bytes),
    ciphertext: B64.encode(ciphertext),
    token_hash: sha256_hex(claim_token.as_bytes()),
    delete_token_hash: sha256_hex(delete_token.as_bytes()),
    ttl_secs: ttl,
    max_downloads: max_dl,
  };
  let upload_json =
    serde_json::to_string(&upload).map_err(|e| format!("生成加密中转负载失败: {e}"))?;
  if upload_json.len() > MAX_RELAY_BODY_BYTES {
    return Err("同步数据加密后超过 2 MB 中转限制，请改用「加密备份文件」导出同步".to_string());
  }

  let key_b64 = URL_SAFE_NO_PAD.encode(key);
  let sync_uri = format!(
    "maam-sync://relay/{channel_id}?u={}#{key_b64}.{claim_token}",
    percent_encode_component(&base_url)
  );
  let qr_svg = render_qr_svg(&sync_uri)?;
  let expires_at_ms = now_ms() + ttl.saturating_mul(1000);

  Ok(PreparedRelayDrop {
    channel_id,
    delete_token,
    upload_json,
    sync_uri,
    qr_svg,
    expires_at_ms,
    max_downloads: max_dl,
  })
}

pub fn is_relay_sync_uri(raw: &str) -> bool {
  raw.trim().starts_with("maam-sync://relay/")
}

pub fn parse_relay_target(
  raw_address: &str,
  raw_fragment: &str,
) -> Result<ParsedRelayTarget, String> {
  let mut addr_str = raw_address.trim().to_string();
  let mut frag_str = raw_fragment.trim().to_string();

  if let Some((before_hash, hash_part)) = addr_str.split_once('#') {
    if frag_str.is_empty() && !hash_part.trim().is_empty() {
      frag_str = percent_decode_component(hash_part.trim());
    }
    addr_str = before_hash.trim().to_string();
  }

  let rest = addr_str
    .strip_prefix("maam-sync://relay/")
    .ok_or_else(|| "中转同步串格式无效".to_string())?;
  let (id_part, query_part) = match rest.split_once('?') {
    Some((id, q)) => (id.trim(), Some(q.trim())),
    None => (rest.trim(), None),
  };

  if !(24..=64).contains(&id_part.len())
    || !id_part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
  {
    return Err("中转通道 ID 无效".to_string());
  }

  let mut raw_u = String::new();
  if let Some(q) = query_part {
    for pair in q.split('&') {
      if let Some((k, v)) = pair.split_once('=') {
        if k.trim() == "u" {
          raw_u = percent_decode_component(v.trim());
          break;
        }
      }
    }
  }
  let relay_base_url = normalize_relay_base_url(&raw_u)?;

  let (key_b64, claim_token) = frag_str
    .trim()
    .split_once('.')
    .ok_or_else(|| "中转密钥片段无效或缺失，无法端到端解密".to_string())?;
  let key_vec = URL_SAFE_NO_PAD
    .decode(key_b64.trim())
    .map_err(|_| "端到端加密密钥损坏".to_string())?;
  let key: [u8; 32] = key_vec
    .try_into()
    .map_err(|_| "端到端加密密钥长度无效".to_string())?;
  let token = claim_token.trim();
  if token.is_empty() || token.len() > 256 {
    return Err("中转取件令牌无效".to_string());
  }

  Ok(ParsedRelayTarget {
    relay_base_url,
    channel_id: id_part.to_string(),
    key,
    claim_token: token.to_string(),
  })
}

pub fn decrypt_relay_drop(response_json: &str, key: &[u8; 32]) -> Result<SyncBundlePayload, String> {
  let drop: RelayDropDownloadBody =
    serde_json::from_str(response_json.trim()).map_err(|_| "中转响应格式无效".to_string())?;
  let nonce_vec = URL_SAFE_NO_PAD
    .decode(drop.nonce.trim())
    .map_err(|_| "中转密文 nonce 损坏".to_string())?;
  if nonce_vec.len() != 12 {
    return Err("中转密文 nonce 长度无效".to_string());
  }
  let ciphertext = B64
    .decode(drop.ciphertext.trim())
    .map_err(|_| "中转密文数据损坏".to_string())?;

  let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "初始化解密器失败".to_string())?;
  let nonce = Nonce::from_slice(&nonce_vec);
  let plaintext = cipher
    .decrypt(nonce, ciphertext.as_ref())
    .map_err(|_| "端到端解密失败：密钥不匹配或密文已被篡改".to_string())?;

  let mut payload = serde_json::from_slice::<SyncBundlePayload>(&plaintext)
    .map_err(|_| "解密后同步数据解析失败".to_string())?;
  let (before, after) = normalize_synced_payload_cookies(&mut payload);
  if before != after {
    eprintln!("[sync-cookie-import] cleaned {before} -> {after}");
  }
  Ok(payload)
}

async fn relay_http_request(
  app: &tauri::AppHandle,
  method: &str,
  url: &str,
  headers: HashMap<String, String>,
  body: Option<String>,
) -> Result<(u16, String), String> {
  #[cfg(desktop)]
  {
    let _ = app;
    let client = reqwest::Client::builder()
      .user_agent("MultiAgentAccountManager/0.2")
      .https_only(true)
      .redirect(reqwest::redirect::Policy::none())
      .connect_timeout(Duration::from_secs(15))
      .timeout(Duration::from_secs(25))
      .build()
      .map_err(|e| format!("初始化中转请求失败: {e}"))?;
    let mut req = match method {
      "POST" => client.post(url),
      "DELETE" => client.delete(url),
      _ => client.get(url),
    };
    for (k, v) in headers {
      req = req.header(&k, v);
    }
    if let Some(payload) = body {
      req = req.body(payload);
    }
    let resp = req
      .send()
      .await
      .map_err(|e| format!("连接加密中转通道失败: {e}"))?;
    let status = resp.status().as_u16();
    let text = resp
      .text()
      .await
      .map_err(|e| format!("读取中转响应失败: {e}"))?;
    Ok((status, text))
  }
  #[cfg(mobile)]
  {
    let resp = crate::platform::mobile::http_request(app, method, url, headers, body).await?;
    Ok((resp.status, resp.body))
  }
}

pub async fn upload_relay_drop(
  app: &tauri::AppHandle,
  relay_base_url: &str,
  upload_json: String,
) -> Result<(), String> {
  let url = format!("{relay_base_url}/v1/drop");
  let mut headers = HashMap::new();
  headers.insert("Content-Type".to_string(), "application/json".to_string());
  let (status, body) = relay_http_request(app, "POST", &url, headers, Some(upload_json)).await?;
  if !(200..300).contains(&status) {
    return Err(format!("上传加密中转通道失败（HTTP {status}）：{body}"));
  }
  Ok(())
}

pub async fn fetch_relay_drop(
  app: &tauri::AppHandle,
  target: &ParsedRelayTarget,
) -> Result<String, String> {
  let url = format!("{}/v1/drop/{}", target.relay_base_url, target.channel_id);
  let mut headers = HashMap::new();
  headers.insert("X-Relay-Token".to_string(), target.claim_token.clone());
  let (status, body) = relay_http_request(app, "GET", &url, headers, None).await?;
  match status {
    200..=299 => Ok(body),
    404 => Err("该中转同步码已过期、已被拉取销毁或不存在".to_string()),
    403 => Err("中转取件凭证无效或已超过尝试次数上限".to_string()),
    _ => Err(format!("中转服务异常（HTTP {status}）")),
  }
}

pub async fn delete_relay_drop(
  app: &tauri::AppHandle,
  active: &ActiveRelayDrop,
) -> Result<(), String> {
  let url = format!("{}/v1/drop/{}", active.relay_url, active.channel_id);
  let mut headers = HashMap::new();
  headers.insert("X-Relay-Token".to_string(), active.delete_token.clone());
  let (status, _) = relay_http_request(app, "DELETE", &url, headers, None).await?;
  if status == 404 || (200..300).contains(&status) {
    Ok(())
  } else {
    Err(format!("销毁中转暂存失败（HTTP {status}）"))
  }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebDavTestResult {
  pub ok: bool,
  pub remote_url: String,
  pub file_exists: bool,
  pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebDavPushResult {
  pub remote_url: String,
  /// 本次选中的账号数（子集推送时不是文件里的总数）。
  pub account_count: usize,
  pub cookie_account_count: usize,
  pub size_bytes: usize,
  /// 合并后远端文件里的账号总数。
  #[serde(default)]
  pub total_account_count: usize,
  /// true = 子集推送且远端已有数据被保留合并（未选内容未被覆盖）。
  #[serde(default)]
  pub merged_remote: bool,
}

fn is_local_or_private_host(host: &str) -> bool {
  let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
  let lower = clean.to_ascii_lowercase();
  if lower == "localhost" || lower.ends_with(".local") {
    return true;
  }
  if let Ok(ip) = lower.parse::<IpAddr>() {
    return match ip {
      IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
      IpAddr::V6(v6) => v6.is_loopback(),
    };
  }
  false
}

pub fn normalize_webdav_target(
  raw_url: &str,
  raw_filename: Option<&str>,
) -> Result<(String, String, String), String> {
  let trimmed_url = raw_url.trim();
  if trimmed_url.is_empty() {
    return Err("请填写 WebDAV 服务地址（如 https://dav.jianguoyun.com/dav/）".to_string());
  }
  let mut parsed = Url::parse(trimmed_url).map_err(|_| "WebDAV 服务地址格式无效".to_string())?;
  let scheme = parsed.scheme().to_ascii_lowercase();
  let host = parsed
    .host_str()
    .map(str::trim)
    .filter(|h| !h.is_empty())
    .ok_or_else(|| "WebDAV 服务地址缺少域名或主机".to_string())?
    .to_string();
  let allow_http = scheme == "http" && is_local_or_private_host(&host);
  if scheme != "https" && !allow_http {
    return Err("公网 WebDAV 仅允许使用 HTTPS 地址".to_string());
  }
  if !parsed.username().is_empty() || parsed.password().is_some() {
    return Err("请将 WebDAV 用户名和密码填写到下方专用输入框，不要写在 URL 中".to_string());
  }
  if parsed.query().is_some() || parsed.fragment().is_some() {
    return Err("WebDAV 地址不应包含查询参数或片段".to_string());
  }

  let raw_file = raw_filename.unwrap_or("").trim();
  let mut clean_filename = if raw_file.is_empty() {
    "maam-sync.maam".to_string()
  } else {
    raw_file.trim_matches('/').to_string()
  };
  let parts: Vec<&str> = clean_filename.split('/').collect();
  if parts.is_empty() || parts.iter().any(|p| p.is_empty() || *p == "." || *p == "..") {
    return Err("WebDAV 同步文件名格式无效".to_string());
  }
  clean_filename = parts.join("/");

  let path_str = parsed.path().trim_end_matches('/').to_string();
  if path_str.to_ascii_lowercase().ends_with(".maam")
    && (raw_file.is_empty() || raw_file.eq_ignore_ascii_case("maam-sync.maam"))
  {
    if let Some((parent, leaf)) = path_str.rsplit_once('/') {
      parsed.set_path(&format!("{}/", parent));
      clean_filename = leaf.to_string();
    }
  } else {
    let dir_path = if path_str.is_empty() {
      "/".to_string()
    } else {
      format!("{path_str}/")
    };
    parsed.set_path(&dir_path);
  }

  let base_dir_url = parsed.as_str().to_string();
  let full_url = parsed
    .join(&clean_filename)
    .map_err(|_| "拼接 WebDAV 文件地址失败".to_string())?
    .to_string();
  Ok((base_dir_url, clean_filename, full_url))
}

fn build_webdav_headers(
  username: &str,
  password: &str,
  content_type: Option<&str>,
) -> HashMap<String, String> {
  let mut headers = HashMap::new();
  if !username.trim().is_empty() || !password.is_empty() {
    let creds = format!("{}:{}", username.trim(), password);
    headers.insert("Authorization".to_string(), format!("Basic {}", B64.encode(creds)));
  }
  if let Some(ct) = content_type {
    headers.insert("Content-Type".to_string(), ct.to_string());
  }
  headers
}

/// WebDAV 手工重定向（桌面端）：reqwest 保持 Policy::none()，逐跳按
/// 下面的纯函数判定，原因是默认策略会把 PUT 的 301/302/303 转成 GET，
/// 拿到 200 就误判上传成功（文件其实没写进去）。
#[cfg(any(desktop, test))]
const WEBDAV_MAX_REDIRECTS: usize = 5;
/// GET 成功响应流式硬上限 = 同步包上限 + 1MiB 余量。16MiB 语义不变：
/// download_webdav_bundle 仍按 trim 后长度拒绝 >MAX_SYNC_BODY_BYTES 的包，
/// 余量只容纳包外空白，让「略超限」走原有的体积错误而不是流式截断错误。
#[cfg(any(desktop, test))]
const WEBDAV_BUNDLE_RESPONSE_LIMIT_BYTES: usize = MAX_SYNC_BODY_BYTES + 1024 * 1024;
/// 非 GET 成功 / 一切错误响应的正文上限：调用方只看状态码，正文仅作
/// 诊断。超限截断而非报错，巨大的错误页既不能撑爆内存，也不能盖掉
/// 401/404 等状态码处理。
#[cfg(any(desktop, test))]
const WEBDAV_OTHER_RESPONSE_LIMIT_BYTES: usize = 1024 * 1024;

#[cfg(any(desktop, test))]
#[derive(Debug, PartialEq, Eq)]
enum WebDavRedirectDecision {
  Follow {
    /// 跨源（scheme/host/port 任一变化）时剥掉手工带的 Authorization。
    strip_authorization: bool,
    /// 仅 307/308 保留请求体；301/302/303 只会出现在无体的只读方法上。
    preserve_body: bool,
  },
  /// 不跟随，把该响应原样交回调用方按状态码处理（如 PUT 收到 301）。
  ReturnResponse,
  Reject(&'static str),
}

/// 重定向策略判定（纯函数，单测覆盖）：
/// - GET/HEAD/PROPFIND/OPTIONS 跟随 301/302/303/307/308，方法不变；
/// - PUT/MKCOL 只跟随 307/308（方法与请求体原样重发），301/302/303
///   绝不跟随，杜绝 PUT 变 GET 的假成功；
/// - https→http 降级、非 http(s) 目标、目标 URL 内嵌凭据一律拒绝；
/// - 至多跟随 WEBDAV_MAX_REDIRECTS 次。
#[cfg(any(desktop, test))]
fn webdav_redirect_decision(
  method: &str,
  status: u16,
  current: &Url,
  next: &Url,
  redirects_followed: usize,
) -> WebDavRedirectDecision {
  if !matches!(status, 301 | 302 | 303 | 307 | 308) {
    return WebDavRedirectDecision::ReturnResponse;
  }
  let read_only = matches!(
    method.to_ascii_uppercase().as_str(),
    "GET" | "HEAD" | "PROPFIND" | "OPTIONS"
  );
  let write = matches!(method.to_ascii_uppercase().as_str(), "PUT" | "MKCOL");
  if !read_only && !write {
    return WebDavRedirectDecision::ReturnResponse;
  }
  if write && !matches!(status, 307 | 308) {
    return WebDavRedirectDecision::ReturnResponse;
  }
  if !matches!(next.scheme(), "http" | "https") {
    return WebDavRedirectDecision::Reject("WebDAV 重定向目标不是 http/https 地址，已拒绝跟随");
  }
  if current.scheme() == "https" && next.scheme() == "http" {
    return WebDavRedirectDecision::Reject("WebDAV 服务试图将 https 重定向降级为 http，已拒绝跟随");
  }
  if !next.username().is_empty() || next.password().is_some() {
    return WebDavRedirectDecision::Reject("WebDAV 重定向目标 URL 内嵌凭据，已拒绝跟随");
  }
  if redirects_followed >= WEBDAV_MAX_REDIRECTS {
    return WebDavRedirectDecision::Reject("WebDAV 重定向次数过多，已停止跟随");
  }
  WebDavRedirectDecision::Follow {
    strip_authorization: current.origin() != next.origin(),
    preserve_body: matches!(status, 307 | 308),
  }
}

/// 按判定结果就地调整下一跳的请求头。Authorization 是手工塞进
/// HashMap 的，reqwest 不会替我们剥，必须在这里处理；剥掉后即使后续
/// 又跳回原源也不恢复（headers 被就地修改）。Cookie 同理防御性剥掉。
/// 不保留请求体时连 Content-Type/Content-Length 一并去掉。
#[cfg(any(desktop, test))]
fn webdav_headers_for_redirect(
  headers: &mut HashMap<String, String>,
  strip_authorization: bool,
  preserve_body: bool,
) {
  headers.retain(|key, _| {
    if strip_authorization
      && (key.eq_ignore_ascii_case("authorization") || key.eq_ignore_ascii_case("cookie"))
    {
      return false;
    }
    if !preserve_body
      && (key.eq_ignore_ascii_case("content-type") || key.eq_ignore_ascii_case("content-length"))
    {
      return false;
    }
    true
  });
}

/// 响应正文流式上限与超限处置：(上限字节数, 超限是否报错)。
/// 只有 GET 成功响应是同步包本体，超限必须报错中止（绝不能截断后
/// 当完整包用）；其余响应超限截断、状态码照常交回调用方。
#[cfg(any(desktop, test))]
fn webdav_response_body_limit(method: &str, status: u16) -> (usize, bool) {
  if method.eq_ignore_ascii_case("GET") && (200..300).contains(&status) {
    (WEBDAV_BUNDLE_RESPONSE_LIMIT_BYTES, true)
  } else {
    (WEBDAV_OTHER_RESPONSE_LIMIT_BYTES, false)
  }
}

async fn webdav_http_request(
  app: &tauri::AppHandle,
  method: &str,
  url: &str,
  headers: HashMap<String, String>,
  body: Option<String>,
) -> Result<(u16, String), String> {
  #[cfg(desktop)]
  {
    let _ = app;
    // 超时放宽：连接 15s→20s、单跳总时长 30s→60s（16MiB 包在慢速
    // 上行下 30s 很容易不够）；整条重定向链另有 150s 总预算兜底，
    // 避免 6 跳 × 60s 把自动同步长时间挂住。
    const PER_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
    const TOTAL_TIMEOUT: Duration = Duration::from_secs(150);
    let client = reqwest::Client::builder()
      .user_agent("MultiAgentAccountManager/0.2")
      .redirect(reqwest::redirect::Policy::none())
      .connect_timeout(Duration::from_secs(20))
      .timeout(PER_REQUEST_TIMEOUT)
      .build()
      .map_err(|e| format!("初始化 WebDAV 请求失败: {e}"))?;
    let http_method = reqwest::Method::from_bytes(method.as_bytes())
      .map_err(|_| "不支持的 HTTP 方法".to_string())?;
    let mut current_url = Url::parse(url).map_err(|_| "WebDAV 请求地址格式无效".to_string())?;
    let mut headers = headers;
    let mut body = body;
    let mut redirects_followed = 0usize;
    let started = std::time::Instant::now();
    loop {
      let remaining = TOTAL_TIMEOUT
        .checked_sub(started.elapsed())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| "连接 WebDAV 服务超时（重定向链总时长超限）".to_string())?;
      let mut req = client
        .request(http_method.clone(), current_url.clone())
        .timeout(remaining.min(PER_REQUEST_TIMEOUT));
      for (k, v) in &headers {
        req = req.header(k, v);
      }
      if let Some(payload) = &body {
        req = req.body(payload.clone());
      }
      let mut resp = req
        .send()
        .await
        .map_err(|e| format!("连接 WebDAV 服务失败: {e}"))?;
      let status = resp.status().as_u16();
      if matches!(status, 301 | 302 | 303 | 307 | 308) {
        let location = resp
          .headers()
          .get(reqwest::header::LOCATION)
          .and_then(|v| v.to_str().ok())
          .map(|v| v.trim().to_string());
        if let Some(location) = location {
          let mut next_url = current_url
            .join(&location)
            .map_err(|_| "WebDAV 重定向地址格式无效".to_string())?;
          next_url.set_fragment(None);
          match webdav_redirect_decision(
            method,
            status,
            &current_url,
            &next_url,
            redirects_followed,
          ) {
            WebDavRedirectDecision::Follow {
              strip_authorization,
              preserve_body,
            } => {
              webdav_headers_for_redirect(&mut headers, strip_authorization, preserve_body);
              if !preserve_body {
                body = None;
              }
              current_url = next_url;
              redirects_followed += 1;
              continue;
            }
            WebDavRedirectDecision::ReturnResponse => {}
            WebDavRedirectDecision::Reject(reason) => return Err(reason.to_string()),
          }
        }
        // 无 Location 或判定不跟随：落到下面把响应原样交回调用方。
      }
      // 流式读正文并硬限长，不再无界 text()。
      let (limit, overflow_is_error) = webdav_response_body_limit(method, status);
      let mut buf: Vec<u8> = Vec::new();
      loop {
        match resp.chunk().await {
          Ok(Some(chunk)) => {
            if chunk.len() > limit - buf.len() {
              if overflow_is_error {
                return Err(format!(
                  "WebDAV 响应体积超出限制（上限 {} MiB），已中止读取",
                  limit / (1024 * 1024)
                ));
              }
              let take = limit - buf.len();
              buf.extend_from_slice(&chunk[..take]);
              break;
            }
            buf.extend_from_slice(&chunk);
          }
          Ok(None) => break,
          Err(e) => {
            if overflow_is_error {
              return Err(format!("读取 WebDAV 响应失败: {e}"));
            }
            // 错误/非包响应的正文读失败不盖掉状态码，交回已读部分。
            break;
          }
        }
      }
      return Ok((status, String::from_utf8_lossy(&buf).into_owned()));
    }
  }
  #[cfg(mobile)]
  {
    let resp = crate::platform::mobile::http_request(app, method, url, headers, body).await?;
    Ok((resp.status, resp.body))
  }
}

pub async fn test_webdav_connection(
  app: &tauri::AppHandle,
  raw_url: &str,
  username: &str,
  password: &str,
  raw_filename: Option<&str>,
) -> Result<WebDavTestResult, String> {
  let (base_dir_url, _, full_url) = normalize_webdav_target(raw_url, raw_filename)?;
  let headers = build_webdav_headers(username, password, None);
  #[cfg(not(target_os = "android"))]
  let status = {
    let mut propfind_headers = headers.clone();
    propfind_headers.insert("Depth".to_string(), "0".to_string());
    let (st, _) =
      webdav_http_request(app, "PROPFIND", &base_dir_url, propfind_headers, None).await?;
    if st == 405 || st == 501 {
      let (opt_st, _) =
        webdav_http_request(app, "OPTIONS", &base_dir_url, headers.clone(), None).await?;
      if opt_st == 405 {
        webdav_http_request(app, "HEAD", &base_dir_url, headers.clone(), None).await?.0
      } else {
        opt_st
      }
    } else {
      st
    }
  };
  #[cfg(target_os = "android")]
  let status = {
    let (opt_st, _) =
      webdav_http_request(app, "OPTIONS", &base_dir_url, headers.clone(), None).await?;
    if opt_st == 405 {
      webdav_http_request(app, "HEAD", &base_dir_url, headers.clone(), None).await?.0
    } else {
      opt_st
    }
  };
  if status == 401 || status == 403 {
    return Err("WebDAV 认证失败，请检查账号或应用密码".to_string());
  }
  if status == 404 {
    return Err("WebDAV 目录不存在（HTTP 404），请确认路径已在网盘中创建".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(format!("WebDAV 服务异常（HTTP {status}）"));
  }
  let (head_status, _) = webdav_http_request(app, "HEAD", &full_url, headers, None).await?;
  if head_status == 401 {
    return Err("WebDAV 认证失败，请检查账号或应用密码".to_string());
  }
  if head_status == 403 {
    return Err("WebDAV 目标目录无访问权限（HTTP 403），如使用坚果云请指定子目录（例如 /dav/diehao/）".to_string());
  }
  let file_exists = (200..300).contains(&head_status);
  let message = if file_exists {
    "WebDAV 连接成功，已检测到远端同步备份文件".to_string()
  } else {
    "WebDAV 连接成功（远端尚无备份文件，可点击上传创建）".to_string()
  };
  Ok(WebDavTestResult {
    ok: true,
    remote_url: full_url,
    file_exists,
    message,
  })
}

/// 祖先目录深度上限：配置路径再深也只建这么多层，防异常深路径
/// 一次打出几十个 MKCOL。
const WEBDAV_MAX_ANCESTOR_DIRS: usize = 8;

/// 需要逐层 MKCOL 的祖先目录（上游 v0.9.14）：full_url 的每一层
/// 父目录，从浅到深。只建配置路径内/以下的目录——不建根目录，
/// 首段 dav/webdav 是服务商固定根（坚果云等），跳过不建；深度
/// 超上限时只保留最深的上限层（浅层多半已存在）。
fn webdav_ancestor_dir_urls(full_url: &str) -> Vec<String> {
  let Ok(parsed) = Url::parse(full_url) else {
    return Vec::new();
  };
  let segments: Vec<&str> = parsed
    .path()
    .split('/')
    .filter(|seg| !seg.is_empty())
    .collect();
  if segments.len() <= 1 {
    return Vec::new();
  }
  let dir_segments = &segments[..segments.len() - 1];
  let mut out = Vec::new();
  let mut acc = String::new();
  for (idx, seg) in dir_segments.iter().enumerate() {
    acc.push('/');
    acc.push_str(seg);
    if idx == 0 && (seg.eq_ignore_ascii_case("dav") || seg.eq_ignore_ascii_case("webdav")) {
      continue;
    }
    let mut dir_url = parsed.clone();
    dir_url.set_path(&format!("{acc}/"));
    out.push(dir_url.to_string());
  }
  if out.len() > WEBDAV_MAX_ANCESTOR_DIRS {
    out.drain(..out.len() - WEBDAV_MAX_ANCESTOR_DIRS);
  }
  out
}

fn is_webdav_root_dir_url(dir_url: &str) -> bool {
  let Ok(parsed) = Url::parse(dir_url) else {
    return false;
  };
  let trimmed = parsed.path().trim_matches('/');
  trimmed.is_empty()
    || trimmed.eq_ignore_ascii_case("dav")
    || trimmed.eq_ignore_ascii_case("webdav")
}

/// 逐层 MKCOL 祖先目录：201 建成、405 已存在都继续下一层；
/// 401/403 立停并报认证失败（再试 PUT 也只会同样失败）；
/// 其余状态继续（最后一层失败由重试 PUT 的状态码定版诊断）。
async fn ensure_webdav_parent_dirs(
  app: &tauri::AppHandle,
  full_url: &str,
  username: &str,
  password: &str,
) -> Result<(), String> {
  let mkcol_headers = build_webdav_headers(username, password, None);
  for dir_url in webdav_ancestor_dir_urls(full_url) {
    if let Ok((status, _)) =
      webdav_http_request(app, "MKCOL", &dir_url, mkcol_headers.clone(), None).await
    {
      if status == 401 || status == 403 {
        return Err("WebDAV 认证失败，请检查账号或应用密码".to_string());
      }
    }
  }
  Ok(())
}

pub async fn upload_webdav_bundle(
  app: &tauri::AppHandle,
  raw_url: &str,
  username: &str,
  password: &str,
  raw_filename: Option<&str>,
  encrypted_json: String,
) -> Result<String, String> {
  let (base_dir_url, clean_filename, full_url) = normalize_webdav_target(raw_url, raw_filename)?;
  let headers = build_webdav_headers(username, password, Some("application/json; charset=utf-8"));
  let (mut status, _) =
    webdav_http_request(app, "PUT", &full_url, headers.clone(), Some(encrypted_json.clone())).await?;
  // 祖先目录缺失（404/409）或根目录拒写（405）：逐层 MKCOL 后
  // 重试一次。桌面与 Android 共用（mobile HTTP 通道同样支持
  // MKCOL），不再像旧版只建基目录+一级、Android 无兜底。
  // PUT/MKCOL 重定向仍只跟 307/308（#86 语义不动）。
  if matches!(status, 404 | 405 | 409) && !webdav_ancestor_dir_urls(&full_url).is_empty() {
    ensure_webdav_parent_dirs(app, &full_url, username, password).await?;
    (status, _) = webdav_http_request(app, "PUT", &full_url, headers, Some(encrypted_json)).await?;
  }
  match status {
    200..=299 => Ok(full_url),
    401 | 403 => Err("WebDAV 认证失败，请检查账号或应用密码".to_string()),
    404 | 409 => Err(format!(
      "远端目录不存在（HTTP {status}），请先在 WebDAV 网盘中创建对应目录"
    )),
    405 => {
      // 405 诊断（上游 v0.9.14）：先 PROPFIND 看目标是不是已
      // 存在的目录（文件名填成了目录名），再看是不是根目录拒写。
      let mut propfind_headers = build_webdav_headers(username, password, None);
      propfind_headers.insert("Depth".to_string(), "0".to_string());
      let is_collection = match webdav_http_request(
        app,
        "PROPFIND",
        &full_url,
        propfind_headers,
        None,
      )
      .await
      {
        Ok((207, body)) => {
          let lower = body.to_ascii_lowercase();
          lower.contains("collection>")
            || lower.contains("collection/>")
            || lower.contains("collection />")
        }
        _ => false,
      };
      if is_collection {
        Err(format!(
          "上传到 WebDAV 失败（HTTP 405）：远端路径「{clean_filename}」是已存在的目录，请将目录填在 WebDAV 地址中，文件名填具体文件（如 maam-sync.maam）"
        ))
      } else if is_webdav_root_dir_url(&base_dir_url) && !clean_filename.contains('/') {
        Err("上传到 WebDAV 失败（HTTP 405）：根目录不允许直接写入文件，请在 WebDAV 地址末尾加上子目录（如 …/dav/diehao/）".to_string())
      } else {
        Err("上传到 WebDAV 失败（HTTP 405）：服务端拒绝写入该路径，请检查 WebDAV 地址是否包含独立子目录（如 /dav/diehao/）以及账号写权限".to_string())
      }
    }
    _ => Err(format!("上传到 WebDAV 失败（HTTP {status}）")),
  }
}

pub async fn download_webdav_bundle(
  app: &tauri::AppHandle,
  raw_url: &str,
  username: &str,
  password: &str,
  raw_filename: Option<&str>,
) -> Result<String, String> {
  let (_, _, full_url) = normalize_webdav_target(raw_url, raw_filename)?;
  let headers = build_webdav_headers(username, password, None);
  let (status, body) = webdav_http_request(app, "GET", &full_url, headers, None).await?;
  match status {
    200..=299 => {
      let trimmed = body.trim().to_string();
      if trimmed.is_empty() {
        return Err("远端 WebDAV 备份文件为空".to_string());
      }
      if trimmed.len() > MAX_SYNC_BODY_BYTES {
        return Err("远端 WebDAV 备份文件体积超出限制".to_string());
      }
      Ok(trimmed)
    }
    401 | 403 => Err("WebDAV 认证失败，请检查账号或应用密码".to_string()),
    404 => Err("远端尚无备份文件，请先在源设备点击「加密上传到 WebDAV」".to_string()),
    _ => Err(format!("从 WebDAV 拉取失败（HTTP {status}）")),
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::providers::ProviderId;
  use crate::storage::{
    AccountKey, AccountRecord, AuthState, GroupMediaAttachment, GroupMemberDelivery,
    GroupMemberRole, GroupReplyQuote, GroupThreadBinding, GroupWorkflowMode,
  };

  fn test_key(n: u32) -> AccountKey {
    AccountKey {
      provider_id: ProviderId::muse(),
      uuid: format!("00000000-0000-4000-8000-{n:012}"),
    }
  }

  fn test_msg(
    id: &str,
    created_at_ms: u64,
    status: GroupReplyStatus,
    content: &str,
    updated_at_ms: u64,
  ) -> GroupChatMessage {
    GroupChatMessage {
      id: id.to_string(),
      role: "assistant".to_string(),
      sender: None,
      sender_name: "成员".to_string(),
      content: content.to_string(),
      created_at_ms,
      status,
      targets: Vec::new(),
      error: None,
      stage_label: None,
      hop_depth: 0,
      auto_routed_channel: None,
      media: Vec::new(),
      pending_approval: None,
      updated_at_ms,
      reply_to_id: None,
      reply_quote: None,
      attachments: Vec::new(),
    }
  }

  fn test_group(id: &str, metadata_updated_at_ms: u64) -> GroupChatRecord {
    GroupChatRecord {
      id: id.to_string(),
      name: "群".to_string(),
      members: vec![test_key(1)],
      created_at_ms: 100,
      messages: Vec::new(),
      shared_context: String::new(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      thread_bindings: Vec::new(),
      metadata_updated_at_ms,
      messages_cleared_at_ms: 0,
      mutual_view_enabled: true,
      member_deliveries: Vec::new(),
    }
  }

  #[test]
  fn normalize_synced_cookie_specs_dedupes_and_drops_illegal() {
    let spec = |name: &str, value: &str, domain: &str, path: &str| ImportedCookieSpec {
      name: name.to_string(),
      value: value.to_string(),
      domain: domain.to_string(),
      path: path.to_string(),
      secure: true,
      http_only: false,
      same_site: None,
      max_age_secs: Some(3600),
    };
    let mut expired = spec("old", "v", ".muse.ai", "/");
    expired.max_age_secs = Some(0);
    let mut insecure_host = spec("__Host-sid", "v", "muse.ai", "/");
    insecure_host.secure = false;
    let cleaned = normalize_synced_cookie_specs(vec![
      spec("sid", "first", ".muse.ai", "/"),
      // 同键最后胜；空 value 与含 =/引号的值保留、不 trim。
      spec("sid", "a=b\"c\"", ".MUSE.ai", ""),
      // 前导点区分作用域：host-only 与 domain 两条都留。
      spec("sid", "host-only", "muse.ai", "/"),
      spec("", "v", ".muse.ai", "/"),
      spec("bad name", "v", ".muse.ai", "/"),
      spec("bad;name", "v", ".muse.ai", "/"),
      spec("ok", "v", ".", "/"),
      spec("ok", "v", "mu se.ai", "/"),
      spec("ok", "v", ".muse.ai", "relative"),
      spec("ok", "v", ".muse.ai", "/x;Domain=evil.com"),
      expired,
      insecure_host,
      spec("__Host-good", "v", "muse.ai", "/"),
      // 尾点不改。
      spec("tail", "v", ".muse.ai.", "/"),
    ]);
    let names: Vec<(&str, &str, &str)> = cleaned
      .iter()
      .map(|c| (c.name.as_str(), c.value.as_str(), c.domain.as_str()))
      .collect();
    assert_eq!(
      names,
      vec![
        ("sid", "a=b\"c\"", ".MUSE.ai"),
        ("sid", "host-only", "muse.ai"),
        ("__Host-good", "v", "muse.ai"),
        ("tail", "v", ".muse.ai."),
      ]
    );
    assert_eq!(cleaned[0].path, "/");
    // 幂等：再洗一遍不变。
    assert_eq!(normalize_synced_cookie_specs(cleaned.clone()), cleaned);
  }

  #[test]
  fn encrypt_decrypt_roundtrip_and_wrong_passphrase() {
    let mut cookies = BTreeMap::new();
    cookies.insert(
      "muse:11111111-1111-4111-8111-111111111111".to_string(),
      vec![ImportedCookieSpec {
        name: "sid".to_string(),
        value: "secret-val".to_string(),
        domain: ".muse.ai".to_string(),
        path: "/".to_string(),
        secure: true,
        http_only: true,
        same_site: Some("lax".to_string()),
        max_age_secs: Some(3600),
      }],
    );
    let payload = SyncBundlePayload {
      schema_version: 1,
      exported_at_ms: 1700000000000,
      source_platform: "macos".to_string(),
      accounts: vec![AccountRecord {
        provider_id: ProviderId::muse(),
        uuid: "11111111-1111-4111-8111-111111111111".to_string(),
        alias: "work@example.com".to_string(),
        created_at_ms: 1700000000000,
        auto_alias: false,
        proxy_url: None,
        proxy_pool_id: None,
        proxy_pool_node_id: None,
        proxy_node_fingerprint: None,
        proxy_assignment_shared: false,
        proxy_assignment_pinned: false,
        proxy_assigned_at_ms: 0,
        proxy_home_node_id: None,
        proxy_home_node_fingerprint: None,
        proxy_home_shared: false,
        proxy_home_assigned_at_ms: 0,
        proxy_pairing_blocks: Vec::new(),
        timezone: Some("America/New_York".to_string()),
        avatar_url: None,
        custom_avatar_url: None,
        custom_still_avatar_url: None,
        custom_still_avatar_updated_at_ms: 0,
        quota_text: None,
        quota_percent: None,
        quota_detail: None,
        auth_state: AuthState::Authenticated,
        cookie_expires_at_ms: None,
        cookie_session_only: false,
        lightweight_chat: false,
        gemini_web_experiment: None,
        gemini_web_experiment_updated_at_ms: 0,
        auth_updated_at_ms: 0,
        preserved_extra: Default::default(),
      }],
      account_cookies: cookies,
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      direct_chats: Vec::new(),
      deleted_group_tombstones: Vec::new(),
      proxy_pools: Vec::new(),
      deleted_proxy_pool_tombstones: Vec::new(),
      proxy_share_history: Vec::new(),
    };

    let encrypted = encrypt_sync_bundle(&payload, "pass1234").expect("encrypt ok");
    let err = decrypt_sync_bundle(&encrypted, "wrong999").unwrap_err();
    assert!(err.contains("口令错误"));
    let dec = decrypt_sync_bundle(&encrypted, "pass1234").expect("decrypt ok");
    assert_eq!(dec.accounts.len(), 1);
    assert_eq!(dec.accounts[0].alias, "work@example.com");
    assert_eq!(
      dec.account_cookies["muse:11111111-1111-4111-8111-111111111111"][0].value,
      "secret-val"
    );
  }

  #[test]
  fn parse_lan_target_supports_sync_uri_and_rejects_public_ip() {
    let (ip, port, pass) =
      parse_lan_target("maam-sync://192.168.1.25:54321#123456", "").expect("parse uri");
    assert_eq!(ip, Ipv4Addr::new(192, 168, 1, 25));
    assert_eq!(port, 54321);
    assert_eq!(pass, "123456");

    let err = parse_lan_target("8.8.8.8:8080", "123456").unwrap_err();
    assert!(err.contains("内网"));
  }

  #[test]
  fn fingerprint_ignores_volatile_fields_but_not_cookie_values() {
    let base = SyncBundlePayload {
      schema_version: 1,
      exported_at_ms: 100,
      source_platform: "windows".to_string(),
      accounts: Vec::new(),
      account_cookies: BTreeMap::new(),
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      direct_chats: Vec::new(),
      deleted_group_tombstones: Vec::new(),
      proxy_pools: Vec::new(),
      deleted_proxy_pool_tombstones: Vec::new(),
      proxy_share_history: Vec::new(),
    };
    let mut later = base.clone();
    later.exported_at_ms = 999;
    later.source_platform = "macos".to_string();
    assert_eq!(
      sync_payload_fingerprint(&base),
      sync_payload_fingerprint(&later)
    );
    let mut changed = base.clone();
    changed.account_cookies.insert(
      "muse:x".to_string(),
      vec![ImportedCookieSpec {
        name: "sid".to_string(),
        value: "v".to_string(),
        domain: ".muse.ai".to_string(),
        path: "/".to_string(),
        secure: true,
        http_only: true,
        same_site: None,
        max_age_secs: Some(10),
      }],
    );
    assert_ne!(
      sync_payload_fingerprint(&base),
      sync_payload_fingerprint(&changed)
    );
  }

  #[test]
  fn merge_messages_updates_existing_by_stamp_then_completeness() {
    // 排队中同步过去、对方完成后同步回来：新戳的终态更新已有消息。
    let mut local = vec![test_msg("m1", 100, GroupReplyStatus::Queued, "", 100)];
    merge_chat_messages(
      &mut local,
      vec![test_msg("m1", 100, GroupReplyStatus::Done, "答完了", 200)],
      0,
      120,
    );
    assert_eq!(local[0].status, GroupReplyStatus::Done);
    assert_eq!(local[0].content, "答完了");

    // 旧包的排队版不能把已完成打回去。
    merge_chat_messages(
      &mut local,
      vec![test_msg("m1", 100, GroupReplyStatus::Queued, "", 100)],
      0,
      120,
    );
    assert_eq!(local[0].status, GroupReplyStatus::Done);

    // 两边都无戳（旧版数据）：有产出的终态胜过排队/空失败。
    let mut legacy = vec![test_msg("m1", 100, GroupReplyStatus::Queued, "", 0)];
    merge_chat_messages(
      &mut legacy,
      vec![test_msg("m1", 100, GroupReplyStatus::Done, "旧版答完", 0)],
      0,
      120,
    );
    assert_eq!(legacy[0].content, "旧版答完");
    let mut failed = test_msg("m1", 100, GroupReplyStatus::Error, "", 0);
    failed.error = Some("上次应用退出时未完成生成".to_string());
    merge_chat_messages(&mut legacy, vec![failed], 0, 120);
    assert_eq!(legacy[0].status, GroupReplyStatus::Done);

    // 升级后重试旧失败消息：有戳的排队胜过无戳失败，不被盖回。
    let mut retried = vec![test_msg("m1", 100, GroupReplyStatus::Queued, "", 500)];
    let mut old_failed = test_msg("m1", 100, GroupReplyStatus::Error, "", 0);
    old_failed.error = Some("旧失败".to_string());
    merge_chat_messages(&mut retried, vec![old_failed], 0, 120);
    assert_eq!(retried[0].status, GroupReplyStatus::Queued);

    // 同戳时带媒体的完整版胜过同步包裁掉媒体的版本（两个方向都收敛）。
    let image = GroupMediaAttachment {
      kind: "image".to_string(),
      url: "data:image/png;base64,AAAA".to_string(),
      mime_type: None,
      name: None,
    };
    let mut with_media = test_msg("m1", 100, GroupReplyStatus::Done, "图", 200);
    with_media.media = vec![image];
    let mut local = vec![with_media.clone()];
    merge_chat_messages(
      &mut local,
      vec![test_msg("m1", 100, GroupReplyStatus::Done, "图", 200)],
      0,
      120,
    );
    assert_eq!(local[0].media.len(), 1);
    let mut local = vec![test_msg("m1", 100, GroupReplyStatus::Done, "图", 200)];
    merge_chat_messages(&mut local, vec![with_media], 0, 120);
    assert_eq!(local[0].media.len(), 1);

    // 附件元数据并集：更新戳更晚的旧版无附件消息赢了正文，
    // 也抹不掉元数据；反方向同样收敛。本体不进同步包。
    let meta = crate::storage::GroupUserAttachment {
      id: "00000000-0000-4000-8000-0000000000aa".to_string(),
      name: "数据.xlsx".to_string(),
      mime_type: "application/octet-stream".to_string(),
      size: 1234,
    };
    let mut with_att = test_msg("u1", 100, GroupReplyStatus::Done, "看附件", 200);
    with_att.role = "user".to_string();
    with_att.attachments = vec![meta.clone()];
    let mut legacy_newer = test_msg("u1", 100, GroupReplyStatus::Done, "看附件", 300);
    legacy_newer.role = "user".to_string();
    let mut local = vec![with_att.clone()];
    merge_chat_messages(&mut local, vec![legacy_newer.clone()], 0, 120);
    assert_eq!(local[0].updated_at_ms, 300);
    assert_eq!(local[0].attachments, vec![meta.clone()]);
    let mut local = vec![legacy_newer];
    merge_chat_messages(&mut local, vec![with_att], 0, 120);
    assert_eq!(local[0].attachments, vec![meta]);
    // 序列化只有元数据，没有 base64/路径字段。
    let json = serde_json::to_string(&local[0]).unwrap();
    assert!(json.contains("数据.xlsx") && !json.contains("base64") && !json.contains("media_cache"));
  }

  #[test]
  fn merge_messages_cleared_watermark_keeps_later_activity() {
    let mut local = vec![
      test_msg("m-old", 100, GroupReplyStatus::Done, "清空前的", 100),
      test_msg("m-inflight", 110, GroupReplyStatus::Done, "清空后完成的", 300),
    ];
    merge_chat_messages(
      &mut local,
      vec![
        test_msg("m-old", 100, GroupReplyStatus::Done, "清空前的", 100),
        test_msg("m-new", 400, GroupReplyStatus::Done, "新消息", 400),
      ],
      200,
      120,
    );
    let ids: Vec<&str> = local.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(ids, vec!["m-inflight", "m-new"]);
  }

  #[test]
  fn merge_group_metadata_lww_legacy_union_and_binding_prune() {
    let mut local = test_group("g1", 100);
    local.name = "旧名".to_string();
    local.members = vec![test_key(1), test_key(2)];
    local.thread_bindings = vec![
      GroupThreadBinding {
        member: test_key(1),
        thread_url: "https://example.com/1".to_string(),
        updated_at_ms: 100,
      },
      GroupThreadBinding {
        member: test_key(2),
        thread_url: "https://example.com/2".to_string(),
        updated_at_ms: 100,
      },
    ];
    local.messages = vec![test_msg("m1", 100, GroupReplyStatus::Queued, "", 100)];

    let mut incoming = test_group("g1", 200);
    incoming.name = "新名".to_string();
    incoming.members = vec![test_key(1)];
    incoming.shared_context = "新上下文".to_string();
    incoming.member_roles = vec![GroupMemberRole {
      member: test_key(1),
      role: "主答".to_string(),
    }];
    incoming.workflow_mode = GroupWorkflowMode::Review;
    incoming.max_relay_hops = 3;
    incoming.messages = vec![test_msg("m1", 100, GroupReplyStatus::Done, "答完", 300)];
    merge_group_chat(&mut local, incoming);
    assert_eq!(local.name, "新名");
    assert_eq!(local.members, vec![test_key(1)]);
    assert_eq!(local.shared_context, "新上下文");
    assert_eq!(local.member_roles.len(), 1);
    assert_eq!(local.workflow_mode, GroupWorkflowMode::Review);
    assert_eq!(local.max_relay_hops, 3);
    assert_eq!(local.metadata_updated_at_ms, 200);
    // 本机绑定保留，只修剪已移出成员的那条。
    assert_eq!(local.thread_bindings.len(), 1);
    assert_eq!(local.thread_bindings[0].member, test_key(1));
    assert_eq!(local.messages[0].status, GroupReplyStatus::Done);

    // 更旧的元数据整组不动：已删成员不被旧包并回来。
    let mut stale = test_group("g1", 50);
    stale.name = "更旧的名".to_string();
    stale.members = vec![test_key(1), test_key(2)];
    merge_group_chat(&mut local, stale);
    assert_eq!(local.name, "新名");
    assert_eq!(local.members, vec![test_key(1)]);

    // 两边无戳：保守并集，成员合并、群名保留本机。
    let mut legacy_local = test_group("g1", 0);
    legacy_local.name = "本机名".to_string();
    let mut legacy_incoming = test_group("g1", 0);
    legacy_incoming.name = "对方名".to_string();
    legacy_incoming.members = vec![test_key(1), test_key(2)];
    legacy_incoming.shared_context = "对方上下文".to_string();
    merge_group_chat(&mut legacy_local, legacy_incoming);
    assert_eq!(legacy_local.name, "本机名");
    assert_eq!(legacy_local.members.len(), 2);
    assert_eq!(legacy_local.shared_context, "对方上下文");
  }

  #[test]
  fn merge_group_deliveries_union_independent_of_metadata_and_quote_sanitized() {
    // 本机改名更新（元数据 300），对方元数据旧但投递过更多：
    // 群名不被盖，投递集合照样并集——这正是它独立于 LWW 的原因。
    let mut local = test_group("g1", 300);
    local.name = "新名".to_string();
    local.messages = vec![
      test_msg("m1", 100, GroupReplyStatus::Done, "一", 100),
      test_msg("m2", 200, GroupReplyStatus::Done, "二", 200),
    ];
    local.member_deliveries = vec![GroupMemberDelivery {
      member: test_key(1),
      message_ids: vec!["m1".to_string()],
    }];

    let mut incoming = test_group("g1", 100);
    incoming.name = "旧名".to_string();
    incoming.mutual_view_enabled = false;
    let mut quoted = test_msg("m3", 250, GroupReplyStatus::Done, "引用提问", 250);
    quoted.role = "user".to_string();
    quoted.reply_to_id = Some("m2".to_string());
    quoted.reply_quote = Some(GroupReplyQuote {
      sender: None,
      sender_name: "成员".to_string(),
      role: "assistant".to_string(),
      text: "长".repeat(9000),
      attachment_names: Vec::new(),
      media_labels: Vec::new(),
    });
    incoming.messages = vec![quoted];
    incoming.member_deliveries = vec![GroupMemberDelivery {
      member: test_key(1),
      message_ids: vec!["m2".to_string(), "gone".to_string()],
    }];
    merge_group_chat(&mut local, incoming);
    assert_eq!(local.name, "新名");
    // 旧元数据里的开关不生效；投递并集且悬空 id 被修剪。
    assert!(local.mutual_view_enabled);
    assert_eq!(local.member_deliveries.len(), 1);
    assert_eq!(local.member_deliveries[0].message_ids, vec!["m1", "m2"]);
    let m3 = local.messages.iter().find(|m| m.id == "m3").unwrap();
    assert_eq!(m3.reply_to_id.as_deref(), Some("m2"));
    assert_eq!(
      m3.reply_quote.as_ref().unwrap().text.chars().count(),
      crate::group_context::QUOTE_CHAR_LIMIT
    );

    // 更新的元数据把开关带过来。
    let mut newer = test_group("g1", 400);
    newer.mutual_view_enabled = false;
    merge_group_chat(&mut local, newer);
    assert!(!local.mutual_view_enabled);
    // 对方没带集合（旧版/子集）不会把本机集合清掉。
    assert_eq!(local.member_deliveries[0].message_ids, vec!["m1", "m2"]);
  }

  #[test]
  fn tombstone_only_covers_groups_without_later_activity() {
    let tombstones = vec![GroupDeletionTombstone {
      id: "g1".to_string(),
      deleted_at_ms: 500,
    }];
    let mut group = test_group("g1", 100);
    group.messages = vec![test_msg("m1", 100, GroupReplyStatus::Done, "旧", 200)];
    assert!(group_covered_by_tombstone(&group, &tombstones));

    // 删除之后另一台又发过消息：不删。
    group
      .messages
      .push(test_msg("m2", 600, GroupReplyStatus::Done, "删除后发的", 600));
    assert!(!group_covered_by_tombstone(&group, &tombstones));

    // 删除之后改过名（元数据戳更新）：不删。
    let renamed = test_group("g1", 600);
    assert!(!group_covered_by_tombstone(&renamed, &tombstones));
  }

  #[test]
  fn fingerprint_senses_message_metadata_clear_and_tombstone_changes() {
    let mut base = SyncBundlePayload {
      schema_version: 1,
      exported_at_ms: 100,
      source_platform: "windows".to_string(),
      accounts: Vec::new(),
      account_cookies: BTreeMap::new(),
      group_chats: vec![test_group("g1", 100)],
      external_agents: Vec::new(),
      direct_chats: Vec::new(),
      deleted_group_tombstones: Vec::new(),
      proxy_pools: Vec::new(),
      deleted_proxy_pool_tombstones: Vec::new(),
      proxy_share_history: Vec::new(),
    };
    base.group_chats[0].messages =
      vec![test_msg("m1", 100, GroupReplyStatus::Queued, "", 100)];
    let base_fp = sync_payload_fingerprint(&base);

    let mut done = base.clone();
    done.group_chats[0].messages[0].status = GroupReplyStatus::Done;
    done.group_chats[0].messages[0].content = "答完".to_string();
    done.group_chats[0].messages[0].updated_at_ms = 200;
    assert_ne!(base_fp, sync_payload_fingerprint(&done));

    let mut renamed = base.clone();
    renamed.group_chats[0].name = "新名".to_string();
    renamed.group_chats[0].metadata_updated_at_ms = 200;
    assert_ne!(base_fp, sync_payload_fingerprint(&renamed));

    let mut cleared = base.clone();
    cleared.group_chats[0].messages.clear();
    cleared.group_chats[0].messages_cleared_at_ms = 200;
    assert_ne!(base_fp, sync_payload_fingerprint(&cleared));

    let mut deleted = base.clone();
    deleted.group_chats.clear();
    deleted.deleted_group_tombstones = vec![GroupDeletionTombstone {
      id: "g1".to_string(),
      deleted_at_ms: 200,
    }];
    assert_ne!(base_fp, sync_payload_fingerprint(&deleted));
  }

  #[test]
  fn sync_payload_data_media_budget_keeps_newest_and_remote() {
    let data_att = |bytes: usize| GroupMediaAttachment {
      kind: "image".to_string(),
      url: format!("data:image/png;base64,{}", "A".repeat(bytes)),
      mime_type: None,
      name: None,
    };
    let mut group = test_group("g1", 100);
    let mut old_msg = test_msg("m-old", 100, GroupReplyStatus::Done, "旧图", 100);
    old_msg.media = vec![
      data_att(5_000_000),
      GroupMediaAttachment {
        kind: "image".to_string(),
        url: "https://example.com/keep.png".to_string(),
        mime_type: None,
        name: None,
      },
    ];
    let mut new_msg = test_msg("m-new", 200, GroupReplyStatus::Done, "新图", 200);
    new_msg.media = vec![data_att(5_000_000)];
    group.messages = vec![old_msg, new_msg];
    let mut payload = SyncBundlePayload {
      schema_version: 1,
      exported_at_ms: 100,
      source_platform: "windows".to_string(),
      accounts: Vec::new(),
      account_cookies: BTreeMap::new(),
      group_chats: vec![group],
      external_agents: Vec::new(),
      direct_chats: Vec::new(),
      deleted_group_tombstones: Vec::new(),
      proxy_pools: Vec::new(),
      deleted_proxy_pool_tombstones: Vec::new(),
      proxy_share_history: Vec::new(),
    };
    trim_sync_payload_data_media(&mut payload);
    assert_eq!(payload.group_chats[0].messages[1].media.len(), 1);
    assert_eq!(payload.group_chats[0].messages[0].media.len(), 1);
    assert_eq!(
      payload.group_chats[0].messages[0].media[0].url,
      "https://example.com/keep.png"
    );
  }

  #[test]
  fn old_sync_payload_without_new_fields_still_parses() {
    let payload: SyncBundlePayload = serde_json::from_str(
      r#"{"schemaVersion":1,"exportedAtMs":1,"sourcePlatform":"windows","accounts":[],
          "groupChats":[{"id":"g1","name":"旧群","messages":[
            {"id":"m1","role":"assistant","content":"好","createdAtMs":100,"status":"done"}]}]}"#,
    )
    .expect("old payload parses");
    assert!(payload.deleted_group_tombstones.is_empty());
    assert_eq!(payload.group_chats[0].metadata_updated_at_ms, 0);
    assert_eq!(payload.group_chats[0].messages_cleared_at_ms, 0);
    assert_eq!(payload.group_chats[0].messages[0].updated_at_ms, 0);
    assert!(payload.group_chats[0].messages[0].media.is_empty());
  }

  fn cookie_spec(domain: &str, value: &str) -> ImportedCookieSpec {
    ImportedCookieSpec {
      name: "sid".to_string(),
      value: value.to_string(),
      domain: domain.to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: None,
      max_age_secs: None,
    }
  }

  fn payload_with_accounts(specs: &[(&str, &str, AuthState)]) -> SyncBundlePayload {
    let accounts = specs
      .iter()
      .map(|(provider, uuid, auth)| AccountRecord {
        provider_id: ProviderId::from_stored(provider).unwrap(),
        uuid: uuid.to_string(),
        alias: String::new(),
        created_at_ms: 1,
        auto_alias: true,
        proxy_url: None,
        proxy_pool_id: None,
        proxy_pool_node_id: None,
        proxy_node_fingerprint: None,
        proxy_assignment_shared: false,
        proxy_assignment_pinned: false,
        proxy_assigned_at_ms: 0,
        proxy_home_node_id: None,
        proxy_home_node_fingerprint: None,
        proxy_home_shared: false,
        proxy_home_assigned_at_ms: 0,
        proxy_pairing_blocks: Vec::new(),
        timezone: None,
        avatar_url: None,
        custom_avatar_url: None,
        custom_still_avatar_url: None,
        custom_still_avatar_updated_at_ms: 0,
        quota_text: None,
        quota_percent: None,
        quota_detail: None,
        auth_state: *auth,
        cookie_expires_at_ms: None,
        cookie_session_only: false,
        lightweight_chat: false,
        gemini_web_experiment: None,
        gemini_web_experiment_updated_at_ms: 0,
        auth_updated_at_ms: 0,
        preserved_extra: Default::default(),
      })
      .collect();
    SyncBundlePayload {
      schema_version: 1,
      exported_at_ms: 1,
      source_platform: "windows".to_string(),
      accounts,
      account_cookies: BTreeMap::new(),
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      direct_chats: Vec::new(),
      deleted_group_tombstones: Vec::new(),
      proxy_pools: Vec::new(),
      deleted_proxy_pool_tombstones: Vec::new(),
      proxy_share_history: Vec::new(),
    }
  }

  #[test]
  fn cloud_auto_push_gate_backoff_and_fatal_passphrase() {
    let t0 = std::time::Instant::now();
    let mut st = CloudAutoPushState::default();
    assert!(st.gate(CloudAutoPushTrigger::Dirty, "pass1234", t0));
    st.record(&CloudAutoPushOutcome::Succeeded, t0);
    // Dirty 最小间隔 45s、Immediate 5s、Periodic 不叠加。
    assert!(!st.gate(
      CloudAutoPushTrigger::Dirty,
      "pass1234",
      t0 + Duration::from_secs(44)
    ));
    assert!(st.gate(
      CloudAutoPushTrigger::Immediate,
      "pass1234",
      t0 + Duration::from_secs(5)
    ));
    assert!(st.gate(CloudAutoPushTrigger::Periodic, "pass1234", t0));
    // 失败退避 30s 起步，Skipped 不刷新 last_push_at。
    st.record(&CloudAutoPushOutcome::RetryableError, t0 + Duration::from_secs(50));
    assert!(!st.gate(
      CloudAutoPushTrigger::Immediate,
      "pass1234",
      t0 + Duration::from_secs(79)
    ));
    st.record(&CloudAutoPushOutcome::Skipped, t0 + Duration::from_secs(79));
    assert!(st.gate(
      CloudAutoPushTrigger::Immediate,
      "pass1234",
      t0 + Duration::from_secs(80)
    ));
    // 口令错误同口令停推，改口令立即恢复。
    st.record(
      &CloudAutoPushOutcome::FatalPassphrase("pass1234".to_string()),
      t0 + Duration::from_secs(90),
    );
    assert!(!st.gate(
      CloudAutoPushTrigger::Periodic,
      "pass1234",
      t0 + Duration::from_secs(3600)
    ));
    assert!(st.gate(
      CloudAutoPushTrigger::Periodic,
      "newpass99",
      t0 + Duration::from_secs(3600)
    ));
  }

  #[test]
  fn fill_missing_cookies_cache_remote_cold_and_dormant_preservation() {
    let t0 = std::time::Instant::now();
    let mut payload = payload_with_accounts(&[
      ("muse", "a1", AuthState::Authenticated),
      ("hark", "a2", AuthState::Authenticated),
      ("gemini", "a3", AuthState::Authenticated),
      ("today", "a4", AuthState::Authenticated),
      ("muse", "a5", AuthState::LoggedOut),
    ]);
    // a1 热读已有 -> 入缓存；a2 缓存；a3 休眠远端兜底不入
    // 缓存不冷读；a4 无处补 -> 冷读候选；a5 已登出不补不候选。
    payload
      .account_cookies
      .insert("muse:a1".to_string(), vec![cookie_spec(".muse.ai", "hot")]);
    let mut cache = SyncCookieCache::default();
    cache.insert(
      "hark:a2".to_string(),
      vec![cookie_spec(".hark.com", "cached")],
      t0,
    );
    let mut remote = BTreeMap::new();
    remote.insert(
      "gemini:a3".to_string(),
      vec![cookie_spec(".google.com", "remote")],
    );
    remote.insert(
      "muse:a5".to_string(),
      vec![cookie_spec(".muse.ai", "stale")],
    );
    let report = fill_missing_account_cookies(&mut payload, &mut cache, &remote, t0);
    assert_eq!(report.from_cache, 1);
    assert_eq!(report.from_remote, 1);
    assert_eq!(report.cold_candidate_keys, vec!["today:a4".to_string()]);
    assert!(!payload.account_cookies.contains_key("muse:a5"));
    assert_eq!(
      cache.get_fresh("muse:a1", t0).unwrap()[0].value,
      "hot"
    );
    assert!(cache.get_fresh("gemini:a3", t0).is_none());
    assert_eq!(
      payload.account_cookies["gemini:a3"][0].value, "remote",
      "休眠账号 Cookie 原样回推"
    );
    // 统一 TTL 2 小时。
    assert!(cache
      .get_fresh("hark:a2", t0 + Duration::from_secs(3600))
      .is_some());
    assert!(cache
      .get_fresh("hark:a2", t0 + Duration::from_secs(7201))
      .is_none());
    // 冷读回填后下一轮不再是候选。
    record_cold_cookie_read(
      &mut payload,
      &mut cache,
      "today:a4",
      vec![cookie_spec(".todayai.cn", "cold")],
      t0,
    );
    let report2 = fill_missing_account_cookies(&mut payload, &mut cache, &remote, t0);
    assert!(report2.cold_candidate_keys.is_empty());
  }

  #[test]
  fn cookie_host_filter_and_fingerprint_boundaries() {
    let specs = vec![
      cookie_spec(".muse.ai", "a"),
      cookie_spec("auth.meta.com", "b"),
      cookie_spec(".evilmeta.com", "c"),
      cookie_spec(".example.com", "d"),
    ];
    let allowed = vec!["muse.ai".to_string()];
    let kept = filter_cookie_specs_for_hosts(&specs, &allowed, true);
    assert_eq!(kept.len(), 2, "allowed 子域 + Meta 子域，冒充域与任意域剔除");
    assert!(filter_cookie_specs_for_hosts(&specs, &[], true).is_empty(), "allowed 空不写");
    assert_eq!(filter_cookie_specs_for_hosts(&specs, &allowed, false).len(), 1);
    // 指纹不看 max_age、看 value。
    let mut aged = specs[..1].to_vec();
    aged[0].max_age_secs = Some(3600);
    assert_eq!(cookie_specs_fingerprint(&specs[..1]), cookie_specs_fingerprint(&aged));
    aged[0].value = "changed".to_string();
    assert_ne!(cookie_specs_fingerprint(&specs[..1]), cookie_specs_fingerprint(&aged));
  }

  #[test]
  fn preserve_remote_dormant_records_never_drops_removed_provider() {
    // 本地只有 muse，远端另有休眠 gemini 账号+Cookie+单聊：
    // 推送组包必须原样并入，本地已有同键时不回滚。
    let mut payload = payload_with_accounts(&[("muse", "a1", AuthState::Authenticated)]);
    let mut remote = payload_with_accounts(&[
      ("muse", "a1", AuthState::Authenticated),
      ("gemini", "g1", AuthState::Authenticated),
    ]);
    remote.accounts[1].alias = "g-alias".to_string();
    remote.account_cookies.insert(
      "gemini:g1".to_string(),
      vec![cookie_spec(".google.com", "keep")],
    );
    remote.direct_chats.push(DirectChatRecord {
      provider_id: ProviderId::from_stored("gemini"),
      account_uuid: "g1".to_string(),
      thread_url: None,
      messages: Vec::new(),
    });
    assert_eq!(preserve_remote_dormant_records(&mut payload, &remote), 1);
    assert_eq!(payload.accounts.len(), 2);
    assert_eq!(payload.accounts[1].alias, "g-alias");
    assert_eq!(payload.account_cookies["gemini:g1"][0].value, "keep");
    assert_eq!(payload.direct_chats.len(), 1);
    // 再跑一次不重复并入。
    assert_eq!(preserve_remote_dormant_records(&mut payload, &remote), 0);
    assert_eq!(payload.accounts.len(), 2);
  }

  #[test]
  fn muse_meta_subset_and_stale_guards() {
    assert!(cookie_domain_is_meta(".meta.com"));
    assert!(cookie_domain_is_meta("auth.meta.com"));
    assert!(cookie_domain_is_meta(".meta.ai"));
    assert!(!cookie_domain_is_meta(".muse.ai"));
    assert!(!cookie_domain_is_meta("notmeta.com"));
    let subset = vec![cookie_spec(".muse.ai", "v")];
    assert!(!has_muse_meta_cookie(&subset));
    let hosts = vec![
      "muse.ai".to_string(),
      "meta.com".to_string(),
      "auth.meta.com".to_string(),
      "facebook.com".to_string(),
    ];
    // 子集不含 Meta Cookie：清 muse.ai，保护 Meta 系。
    assert_eq!(
      muse_cookie_clear_hosts(hosts.clone(), &subset),
      vec!["muse.ai".to_string()]
    );
    // 含 Meta Cookie：全清。
    let full = vec![cookie_spec(".meta.com", "v")];
    assert_eq!(muse_cookie_clear_hosts(hosts.clone(), &full), hosts);
    // 陈旧守卫：同戳 + Meta 子集更全才接受，旧戳永不接受。
    use AuthState::{Authenticated as A, LoggedOut as L, Unknown as U};
    assert!(sync_accept_incoming_cookie(A, A, 100, 101, false, false));
    assert!(!sync_accept_incoming_cookie(A, A, 100, 99, true, false));
    assert!(sync_accept_incoming_cookie(A, A, 100, 100, true, false));
    assert!(!sync_accept_incoming_cookie(A, A, 100, 100, false, false));
    assert!(sync_accept_incoming_cookie(A, A, 0, 0, false, false));
    assert!(!sync_accept_incoming_cookie(A, L, 100, 200, true, false));
    // v0.9.11：本地 Unknown 不再接受更旧的远端；已登出须严格更新。
    assert!(!sync_accept_incoming_cookie(U, A, 100, 1, false, false));
    assert!(sync_accept_incoming_cookie(U, A, 100, 100, false, false));
    assert!(sync_accept_incoming_cookie(U, A, 0, 1, false, false));
    assert!(!sync_accept_incoming_cookie(U, U, 0, 999, false, false));
    assert!(!sync_accept_incoming_cookie(U, L, 100, 200, false, false));
    assert!(!sync_accept_incoming_cookie(L, A, 100, 100, false, false));
    assert!(sync_accept_incoming_cookie(L, A, 100, 101, false, false));
    assert!(sync_accept_incoming_cookie(L, A, 0, 0, false, false));
    // 正在登录守卫压过一切。
    assert!(!sync_accept_incoming_cookie(U, A, 0, 999, false, true));
    assert!(!sync_accept_incoming_alias(false, false, true, 100, 99));
    assert!(sync_accept_incoming_alias(false, false, false, 100, 99));
    assert!(!sync_accept_incoming_avatar(false, true, 100, 99));
    assert!(sync_accept_incoming_avatar(false, false, 100, 99));
  }
  #[test]
  fn merge_subset_preserves_remote_only_and_tombstones() {
    // 远端有 a1/a2、群、墓碑、池；子集只选 a1（改名+新 Cookie）。
    let mut remote = payload_with_accounts(&[
      ("muse", "a1", AuthState::Authenticated),
      ("muse", "a2", AuthState::Authenticated),
    ]);
    remote.exported_at_ms = 1_000;
    remote.accounts[0].alias = "旧名".to_string();
    remote.accounts[1].alias = "另一台的号".to_string();
    remote.account_cookies.insert(
      "muse:a1".to_string(),
      vec![cookie_spec(".muse.ai", "old")],
    );
    remote.account_cookies.insert(
      "muse:a2".to_string(),
      vec![cookie_spec(".muse.ai", "keep")],
    );
    remote.group_chats = vec![test_group("g1", 100)];
    remote.deleted_group_tombstones = vec![GroupDeletionTombstone {
      id: "g-deleted".to_string(),
      deleted_at_ms: 900,
    }];
    remote.proxy_pools = vec![ProxyPool {
      id: "pool-remote".to_string(),
      name: "远端池".to_string(),
      proxies: vec!["http://127.0.0.1:8001".to_string()],
      backup_proxies: Vec::new(),
      timezone: None,
      updated_at_ms: 900,
    }];
    remote.deleted_proxy_pool_tombstones = vec![ProxyPoolTombstone {
      pool_id: "pool-gone".to_string(),
      deleted_at_ms: 900,
    }];

    let mut subset =
      payload_with_accounts(&[("muse", "a1", AuthState::Authenticated)]);
    subset.accounts[0].alias = "新名".to_string();
    subset.account_cookies.insert(
      "muse:a1".to_string(),
      vec![cookie_spec(".muse.ai", "new")],
    );
    // 子集包自带的裁剪群/空墓碑绝不能盖远端。
    subset.group_chats = Vec::new();

    let merged = merge_subset_into_remote(remote, subset, false, 2_000);
    assert_eq!(merged.accounts.len(), 2);
    assert_eq!(merged.accounts[0].alias, "新名");
    assert_eq!(merged.accounts[1].alias, "另一台的号");
    assert_eq!(merged.account_cookies["muse:a1"][0].value, "new");
    assert_eq!(merged.account_cookies["muse:a2"][0].value, "keep");
    assert_eq!(merged.group_chats.len(), 1);
    assert_eq!(merged.deleted_group_tombstones.len(), 1);
    assert_eq!(merged.deleted_group_tombstones[0].id, "g-deleted");
    // include_proxy=false：远端池/删池墓碑不清零。
    assert_eq!(merged.proxy_pools.len(), 1);
    assert_eq!(merged.deleted_proxy_pool_tombstones.len(), 1);
    assert_eq!(merged.exported_at_ms, 2_000);
  }

  #[test]
  fn merge_subset_empty_cookie_keeps_remote_logged_out_clears() {
    let mut remote =
      payload_with_accounts(&[("muse", "a1", AuthState::Authenticated)]);
    remote.account_cookies.insert(
      "muse:a1".to_string(),
      vec![cookie_spec(".muse.ai", "keep")],
    );
    // 本地读不到 Cookie（空）：不抹远端。
    let subset =
      payload_with_accounts(&[("muse", "a1", AuthState::Authenticated)]);
    let merged = merge_subset_into_remote(remote.clone(), subset, false, 2_000);
    assert_eq!(merged.account_cookies["muse:a1"][0].value, "keep");
    // 已登出：清远端 Cookie。
    let subset_out =
      payload_with_accounts(&[("muse", "a1", AuthState::LoggedOut)]);
    let merged = merge_subset_into_remote(remote, subset_out, false, 2_000);
    assert!(!merged.account_cookies.contains_key("muse:a1"));
  }

  #[test]
  fn merge_subset_proxy_fields_gated_by_include_proxy() {
    let mut remote =
      payload_with_accounts(&[("muse", "a1", AuthState::Authenticated)]);
    remote.accounts[0].proxy_pool_id = Some("pool-remote".to_string());
    remote.accounts[0].proxy_node_fingerprint = Some("f".repeat(64));
    remote.proxy_pools = vec![ProxyPool {
      id: "pool-remote".to_string(),
      name: "远端池".to_string(),
      proxies: vec!["http://127.0.0.1:8001".to_string()],
      backup_proxies: Vec::new(),
      timezone: None,
      updated_at_ms: 900,
    }];
    // include_proxy=false 的子集账号代理字段已被组包清零，
    // 合并后必须恢复远端值，池保留。
    let subset =
      payload_with_accounts(&[("muse", "a1", AuthState::Authenticated)]);
    let merged = merge_subset_into_remote(remote.clone(), subset, false, 2_000);
    assert_eq!(
      merged.accounts[0].proxy_pool_id.as_deref(),
      Some("pool-remote")
    );
    assert_eq!(merged.proxy_pools.len(), 1);
    // include_proxy=true：子集代理字段与池更新，远端独有池并集保留。
    let mut subset =
      payload_with_accounts(&[("muse", "a1", AuthState::Authenticated)]);
    subset.accounts[0].proxy_pool_id = Some("pool-local".to_string());
    subset.proxy_pools = vec![ProxyPool {
      id: "pool-local".to_string(),
      name: "本地池".to_string(),
      proxies: vec!["http://127.0.0.1:8002".to_string()],
      backup_proxies: Vec::new(),
      timezone: None,
      updated_at_ms: 1_500,
    }];
    let merged = merge_subset_into_remote(remote, subset, true, 2_000);
    assert_eq!(
      merged.accounts[0].proxy_pool_id.as_deref(),
      Some("pool-local")
    );
    assert_eq!(merged.proxy_pools.len(), 2);
  }

  #[test]
  fn webdav_ancestor_dirs_and_root_detection() {
    assert_eq!(
      webdav_ancestor_dir_urls("https://dav.jianguoyun.com/dav/a/b/maam-sync.maam"),
      vec![
        "https://dav.jianguoyun.com/dav/a/",
        "https://dav.jianguoyun.com/dav/a/b/",
      ]
    );
    assert!(webdav_ancestor_dir_urls("https://dav.jianguoyun.com/dav/maam-sync.maam").is_empty());
    assert!(webdav_ancestor_dir_urls("https://example.com/maam-sync.maam").is_empty());
    assert_eq!(
      webdav_ancestor_dir_urls("https://example.com/x/y/maam-sync.maam"),
      vec!["https://example.com/x/", "https://example.com/x/y/"]
    );
    // 深度上限：只保留最深的 8 层。
    let deep = format!(
      "https://example.com/{}/maam-sync.maam",
      (1..=12).map(|i| format!("d{i}")).collect::<Vec<_>>().join("/")
    );
    let dirs = webdav_ancestor_dir_urls(&deep);
    assert_eq!(dirs.len(), WEBDAV_MAX_ANCESTOR_DIRS);
    assert!(dirs[0].ends_with("/d5/"));
    assert!(dirs[7].ends_with("/d12/"));
    assert!(is_webdav_root_dir_url("https://dav.jianguoyun.com/dav/"));
    assert!(is_webdav_root_dir_url("https://example.com/WebDAV/"));
    assert!(is_webdav_root_dir_url("https://example.com/"));
    assert!(!is_webdav_root_dir_url("https://dav.jianguoyun.com/dav/diehao/"));
  }

  fn webdav_decide(
    method: &str,
    status: u16,
    current: &str,
    next: &str,
    followed: usize,
  ) -> WebDavRedirectDecision {
    webdav_redirect_decision(
      method,
      status,
      &Url::parse(current).expect("current url"),
      &Url::parse(next).expect("next url"),
      followed,
    )
  }

  #[test]
  fn webdav_redirect_read_only_methods_follow_all_redirect_statuses() {
    for method in ["GET", "HEAD", "PROPFIND", "OPTIONS"] {
      for status in [301, 302, 303, 307, 308] {
        assert_eq!(
          webdav_decide(
            method,
            status,
            "https://dav.example.com/dav/",
            "https://dav.example.com/dav2/",
            0
          ),
          WebDavRedirectDecision::Follow {
            strip_authorization: false,
            preserve_body: matches!(status, 307 | 308),
          },
          "{method} {status} 应同源跟随"
        );
      }
    }
  }

  #[test]
  fn webdav_redirect_write_methods_only_follow_307_308() {
    for method in ["PUT", "MKCOL"] {
      for status in [307, 308] {
        assert_eq!(
          webdav_decide(
            method,
            status,
            "https://dav.example.com/dav/a.maam",
            "https://dav.example.com/dav2/a.maam",
            0
          ),
          WebDavRedirectDecision::Follow {
            strip_authorization: false,
            preserve_body: true,
          },
          "{method} {status} 应保留方法与请求体跟随"
        );
      }
      // 301/302/303 绝不跟随：否则 PUT 会被转成 GET 造成假成功。
      for status in [301, 302, 303] {
        assert_eq!(
          webdav_decide(
            method,
            status,
            "https://dav.example.com/dav/a.maam",
            "https://dav.example.com/dav2/a.maam",
            0
          ),
          WebDavRedirectDecision::ReturnResponse,
          "{method} {status} 不得跟随"
        );
      }
    }
  }

  #[test]
  fn webdav_redirect_non_redirect_and_unknown_method_return_response() {
    for status in [200, 207, 300, 304, 404, 500] {
      assert_eq!(
        webdav_decide(
          "GET",
          status,
          "https://dav.example.com/dav/",
          "https://dav.example.com/dav2/",
          0
        ),
        WebDavRedirectDecision::ReturnResponse
      );
    }
    assert_eq!(
      webdav_decide(
        "DELETE",
        307,
        "https://dav.example.com/dav/a.maam",
        "https://dav.example.com/dav2/a.maam",
        0
      ),
      WebDavRedirectDecision::ReturnResponse
    );
  }

  #[test]
  fn webdav_redirect_rejects_downgrade_and_bad_targets() {
    // https→http 降级：只读与写入都拒绝，哪怕同主机。
    for method in ["GET", "PUT"] {
      assert!(matches!(
        webdav_decide(
          method,
          307,
          "https://dav.example.com/dav/",
          "http://dav.example.com/dav/",
          0
        ),
        WebDavRedirectDecision::Reject(_)
      ));
    }
    // 非 http(s) 目标拒绝。
    assert!(matches!(
      webdav_decide(
        "GET",
        302,
        "https://dav.example.com/dav/",
        "ftp://dav.example.com/dav/",
        0
      ),
      WebDavRedirectDecision::Reject(_)
    ));
    // 目标 URL 内嵌凭据拒绝。
    assert!(matches!(
      webdav_decide(
        "GET",
        302,
        "https://dav.example.com/dav/",
        "https://user:pass@dav.example.com/dav2/",
        0
      ),
      WebDavRedirectDecision::Reject(_)
    ));
    // http→https 升级允许跟随，但属跨源，要剥 Authorization。
    assert_eq!(
      webdav_decide(
        "GET",
        301,
        "http://192.168.1.10:5005/dav/",
        "https://192.168.1.10:5006/dav/",
        0
      ),
      WebDavRedirectDecision::Follow {
        strip_authorization: true,
        preserve_body: false,
      }
    );
  }

  #[test]
  fn webdav_redirect_cross_origin_strips_authorization() {
    // 换主机、换端口都算跨源；显式写默认端口不算。
    for next in [
      "https://other.example.com/dav/",
      "https://dav.example.com:8443/dav/",
    ] {
      assert_eq!(
        webdav_decide("GET", 302, "https://dav.example.com/dav/", next, 0),
        WebDavRedirectDecision::Follow {
          strip_authorization: true,
          preserve_body: false,
        },
        "{next} 应剥 Authorization"
      );
    }
    assert_eq!(
      webdav_decide(
        "GET",
        302,
        "https://dav.example.com/dav/",
        "https://dav.example.com:443/dav2/",
        0
      ),
      WebDavRedirectDecision::Follow {
        strip_authorization: false,
        preserve_body: false,
      }
    );
  }

  #[test]
  fn webdav_redirect_caps_at_five_hops() {
    assert!(matches!(
      webdav_decide(
        "GET",
        302,
        "https://dav.example.com/dav/",
        "https://dav.example.com/dav2/",
        WEBDAV_MAX_REDIRECTS - 1
      ),
      WebDavRedirectDecision::Follow { .. }
    ));
    assert!(matches!(
      webdav_decide(
        "GET",
        302,
        "https://dav.example.com/dav/",
        "https://dav.example.com/dav2/",
        WEBDAV_MAX_REDIRECTS
      ),
      WebDavRedirectDecision::Reject(_)
    ));
  }

  #[test]
  fn webdav_redirect_headers_strip_auth_and_body_headers() {
    let mut headers = HashMap::from([
      ("Authorization".to_string(), "Basic abc".to_string()),
      ("Cookie".to_string(), "sid=1".to_string()),
      ("Content-Type".to_string(), "application/json".to_string()),
      ("Depth".to_string(), "0".to_string()),
    ]);
    // 同源 307：全保留。
    let mut same_origin = headers.clone();
    webdav_headers_for_redirect(&mut same_origin, false, true);
    assert_eq!(same_origin.len(), 4);
    // 跨源且不保留请求体：Authorization/Cookie/Content-Type 去掉，Depth 留。
    webdav_headers_for_redirect(&mut headers, true, false);
    assert_eq!(
      headers,
      HashMap::from([("Depth".to_string(), "0".to_string())])
    );
  }

  #[test]
  fn webdav_response_limit_preserves_bundle_cap_semantics() {
    // GET 成功：16MiB 包上限 + 1MiB 余量，超限报错中止而非截断。
    assert_eq!(
      webdav_response_body_limit("GET", 200),
      (MAX_SYNC_BODY_BYTES + 1024 * 1024, true)
    );
    // 错误响应与非 GET：1MiB 截断上限，状态码照常交回调用方。
    for (method, status) in [("GET", 401), ("GET", 404), ("PUT", 201), ("PROPFIND", 207)] {
      assert_eq!(
        webdav_response_body_limit(method, status),
        (1024 * 1024, false),
        "{method} {status}"
      );
    }
  }
}
