use crate::platform::ImportedCookieSpec;
use crate::storage::{
  chat_message_activity_ms, group_chat_activity_ms, now_ms, sanitize_group_media,
  sanitize_group_tombstones, AccountRecord, DirectChatRecord, ExternalAgentRecord,
  GroupChatMessage, GroupChatRecord, GroupDeletionTombstone, GroupReplyStatus, ProxyPool,
  ProxyPoolTombstone,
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

  serde_json::from_slice::<SyncBundlePayload>(&plaintext)
    .map_err(|_| "同步备份内容解析失败".to_string())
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

  serde_json::from_slice::<SyncBundlePayload>(&plaintext)
    .map_err(|_| "解密后同步数据解析失败".to_string())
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
  pub account_count: usize,
  pub cookie_account_count: usize,
  pub size_bytes: usize,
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
    let client = reqwest::Client::builder()
      .user_agent("MultiAgentAccountManager/0.2")
      .redirect(reqwest::redirect::Policy::none())
      .connect_timeout(Duration::from_secs(15))
      .timeout(Duration::from_secs(30))
      .build()
      .map_err(|e| format!("初始化 WebDAV 请求失败: {e}"))?;
    let http_method = reqwest::Method::from_bytes(method.as_bytes())
      .map_err(|_| "不支持的 HTTP 方法".to_string())?;
    let mut req = client.request(http_method, url);
    for (k, v) in headers {
      req = req.header(&k, v);
    }
    if let Some(payload) = body {
      req = req.body(payload);
    }
    let resp = req
      .send()
      .await
      .map_err(|e| format!("连接 WebDAV 服务失败: {e}"))?;
    let status = resp.status().as_u16();
    let text = resp
      .text()
      .await
      .map_err(|e| format!("读取 WebDAV 响应失败: {e}"))?;
    Ok((status, text))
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
  #[cfg_attr(target_os = "android", allow(unused_mut))]
  let (mut status, _) =
    webdav_http_request(app, "PUT", &full_url, headers.clone(), Some(encrypted_json.clone())).await?;
  #[cfg(not(target_os = "android"))]
  if status == 409 || status == 404 {
    let mkcol_headers = build_webdav_headers(username, password, None);
    let _ = webdav_http_request(app, "MKCOL", &base_dir_url, mkcol_headers.clone(), None).await;
    if let Some((sub_parent, _)) = clean_filename.rsplit_once('/') {
      if let Ok(base_parsed) = Url::parse(&base_dir_url) {
        if let Ok(sub_url) = base_parsed.join(&format!("{sub_parent}/")) {
          let _ = webdav_http_request(app, "MKCOL", sub_url.as_str(), mkcol_headers, None).await;
        }
      }
    }
    (status, _) = webdav_http_request(app, "PUT", &full_url, headers, Some(encrypted_json)).await?;
  }
  #[cfg(target_os = "android")]
  let _ = (base_dir_url, clean_filename);
  match status {
    200..=299 => Ok(full_url),
    401 | 403 => Err("WebDAV 认证失败，请检查账号或应用密码".to_string()),
    404 | 409 => Err(format!(
      "远端目录不存在（HTTP {status}），请先在 WebDAV 网盘中创建对应目录"
    )),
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
      }],
      account_cookies: cookies,
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      direct_chats: Vec::new(),
      deleted_group_tombstones: Vec::new(),
      proxy_pools: Vec::new(),
      deleted_proxy_pool_tombstones: Vec::new(),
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
}
