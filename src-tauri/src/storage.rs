use crate::providers::ProviderId;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub const STORE_VERSION: u32 = 2;

/// 群媒体 data URL 体积上限。媒体没有独立文件通道（无 asset protocol），图片以
/// data URL 内嵌 accounts.json、且随整份快照发给前端，所以必须封顶：单条上限
/// 覆盖协议层 4MiB 图片抓取的 base64 体积（约 5.6MB），单消息/全群总量再兜底，
/// 超出时从最旧消息开始丢 data URL（远程链接不占体积，始终保留）。
pub const MAX_GROUP_MEDIA_ITEMS_PER_MESSAGE: usize = 8;
pub const MAX_GROUP_MEDIA_DATA_URL_BYTES: usize = 5_700_000;
pub const MAX_GROUP_MEDIA_DATA_BYTES_PER_MESSAGE: usize = 8_000_000;
pub const MAX_GROUP_MEDIA_DATA_BYTES_TOTAL: usize = 16_000_000;
/// 删群墓碑保留期与条数上限：超过保留期未同步的机器可能让已删群复活。
pub const GROUP_TOMBSTONE_RETENTION_MS: u64 = 365 * 24 * 60 * 60 * 1000;
pub const MAX_GROUP_TOMBSTONES: usize = 1000;
/// 账号×节点暂时避开（叠号内 VM 令牌 401 证据）：可逆、会过期，
/// 不是节点全局故障，更不是永久封禁。手工强选/清除转墓碑防同步复活。
pub const PROXY_PAIRING_BLOCK_TTL_MS: u64 = 14 * 24 * 60 * 60 * 1000;
pub const PROXY_PAIRING_OVERRIDE_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
pub const MAX_PROXY_PAIRING_BLOCKS: usize = 64;

fn is_zero_u64(value: &u64) -> bool {
  *value == 0
}

fn default_true() -> bool {
  true
}

fn default_relay_hops() -> u8 {
  2
}

fn default_silent_sync_interval_mins() -> u16 {
  15
}

fn default_webdav_filename() -> String {
  "maam-sync.maam".to_string()
}

fn default_webdav_auto_pull_interval_mins() -> u16 {
  15
}

/// 每次成功落盘自增；WebDAV 自动同步 watcher 靠它感知本地变更做防抖推送。
pub static STORE_SAVE_GENERATION: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebDavConfig {
  #[serde(default)]
  pub url: String,
  #[serde(default)]
  pub username: String,
  #[serde(default)]
  pub password: String,
  #[serde(default = "default_webdav_filename")]
  pub filename: String,
  #[serde(default)]
  pub auto_sync_enabled: bool,
  /// 自动同步用的端到端加密口令，明文存本地 accounts.json（与 WebDAV 密码同级）。
  #[serde(default)]
  pub sync_passphrase: String,
  #[serde(default = "default_webdav_auto_pull_interval_mins")]
  pub auto_pull_interval_mins: u16,
  #[serde(default)]
  pub auto_include_proxy: bool,
  #[serde(default)]
  pub last_sync_at_ms: u64,
  #[serde(default)]
  pub last_remote_exported_at_ms: u64,
  #[serde(default)]
  pub last_sync_status: String,
  /// 子集推送在远端文件里保留了本机未导入的数据（未选账号/群聊等）。
  /// 下一次全量/自动推送前必须先把这份远端合并进本机再推，否则全量
  /// 组包会把保留下来的另一台数据盖掉。拉取/全量推送成功后清除。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub last_push_preserved_remote: bool,
}

impl Default for WebDavConfig {
  fn default() -> Self {
    Self {
      url: String::new(),
      username: String::new(),
      password: String::new(),
      filename: default_webdav_filename(),
      auto_sync_enabled: false,
      sync_passphrase: String::new(),
      auto_pull_interval_mins: default_webdav_auto_pull_interval_mins(),
      auto_include_proxy: false,
      last_sync_at_ms: 0,
      last_remote_exported_at_ms: 0,
      last_sync_status: String::new(),
      last_push_preserved_remote: false,
    }
  }
}

impl WebDavConfig {
  /// 应用一次同步状态更新，返回是否真的变了（上游 v0.9.10
  /// 状态无变化不落盘）：没变时调用方应跳过 save_store_atomic
  /// 和快照广播——自动同步每轮重复写同一句失败状态，既烧
  /// 磁盘/序列化 CPU，又会推进 STORE_SAVE_GENERATION 把
  /// watcher 误触发成又一轮推送。success 才刷新
  /// last_sync_at_ms（与既有 update_webdav_sync_meta 语义一致，
  /// 成功时间变了本身就是变化）；远端戳只进不退。
  pub fn apply_sync_meta(
    &mut self,
    status: &str,
    success: bool,
    remote_exported_at_ms: Option<u64>,
    now: u64,
  ) -> bool {
    let remote_changed =
      remote_exported_at_ms.is_some_and(|ts| ts > self.last_remote_exported_at_ms);
    let changed =
      (success && self.last_sync_at_ms != now) || remote_changed || self.last_sync_status != status;
    if !changed {
      return false;
    }
    if success {
      self.last_sync_at_ms = now;
    }
    if let Some(ts) = remote_exported_at_ms {
      if ts > self.last_remote_exported_at_ms {
        self.last_remote_exported_at_ms = ts;
      }
    }
    self.last_sync_status = status.to_string();
    true
  }
}

pub fn default_global_shortcut() -> String {
  #[cfg(target_os = "macos")]
  {
    "CommandOrControl+Shift+M".to_string()
  }
  #[cfg(not(target_os = "macos"))]
  {
    "CommandOrControl+Shift+M".to_string()
  }
}

pub const DEFAULT_BROWSER_BRIDGE_PORT: u16 = 17865;
pub const DEFAULT_BROWSER_BRIDGE_MAX_STEPS: u8 = 12;

fn default_browser_bridge_port() -> u16 {
  DEFAULT_BROWSER_BRIDGE_PORT
}

fn default_browser_bridge_max_steps() -> u8 {
  DEFAULT_BROWSER_BRIDGE_MAX_STEPS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserBridgeConfig {
  #[serde(default)]
  pub enabled: bool,
  #[serde(default = "default_browser_bridge_port")]
  pub port: u16,
  #[serde(default)]
  pub token: String,
  #[serde(default = "default_browser_bridge_max_steps")]
  pub max_agent_steps: u8,
  #[serde(default = "default_true")]
  pub require_approval_for_sensitive: bool,
}

impl Default for BrowserBridgeConfig {
  fn default() -> Self {
    Self {
      enabled: false,
      port: DEFAULT_BROWSER_BRIDGE_PORT,
      token: String::new(),
      max_agent_steps: DEFAULT_BROWSER_BRIDGE_MAX_STEPS,
      require_approval_for_sensitive: true,
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserBridgeStatus {
  pub supported: bool,
  pub enabled: bool,
  pub running: bool,
  pub port: u16,
  pub connected_clients: usize,
  pub last_error: Option<String>,
  pub extension_dir: Option<String>,
}

pub const MIN_WARM_DESKTOP_VIEWS: u8 = 2;
pub const MAX_WARM_DESKTOP_VIEWS_LIMIT: u8 = 24;
/// 与旧写死闸门一致：设置真正贯穿建页闸门之前，实际能保活的就是
/// 10 个，设置里那个 6 只是闲置回收的保留数。新装默认 10。
pub const DEFAULT_WARM_DESKTOP_VIEWS: u8 = 10;
/// 迁移前设置的默认值。存盘时 settings 整体序列化、前端保存设置
/// 也总带当前值，所以老文件里几乎总写着 6，分不清是没碰过还是
/// 故意设的——一次性迁移只能把 6 当旧默认升到实际的 10（故意
/// 设过 6 的升级后重新设一次即可，标记保证不会再被迁走）。
const LEGACY_DEFAULT_WARM_DESKTOP_VIEWS: u8 = 6;
pub const DEFAULT_IDLE_RECLAIM_MINS: u16 = 10;
pub const MAX_IDLE_RECLAIM_MINS: u16 = 180;

pub fn normalize_max_warm_desktop_views(raw: u8) -> u8 {
  raw.clamp(MIN_WARM_DESKTOP_VIEWS, MAX_WARM_DESKTOP_VIEWS_LIMIT)
}

/// 保活上限一次性迁移（纯逻辑）：无标记时缺失/旧默认 6 → 实际
/// 闸门 10，其余值是用户真调过的，原样钳制保留（调过 12 的现在
/// 闸门也真到 12，调过 4 的按 4）；有标记后一律照存的值，之后
/// 故意设 6 不会被再迁。返回 (值, 是否需要回写标记)。
pub fn migrate_max_warm_desktop_views(raw: Option<u64>, migrated: bool) -> (u8, bool) {
  let normalized = raw.map(|v| normalize_max_warm_desktop_views(v.min(u64::from(u8::MAX)) as u8));
  if migrated {
    return (normalized.unwrap_or(DEFAULT_WARM_DESKTOP_VIEWS), false);
  }
  let value = match normalized {
    None => DEFAULT_WARM_DESKTOP_VIEWS,
    Some(v) if v == LEGACY_DEFAULT_WARM_DESKTOP_VIEWS => DEFAULT_WARM_DESKTOP_VIEWS,
    Some(v) => v,
  };
  (value, true)
}

pub fn normalize_idle_reclaim_mins(raw: u16) -> u16 {
  raw.min(MAX_IDLE_RECLAIM_MINS)
}

fn default_max_warm_desktop_views() -> u8 {
  DEFAULT_WARM_DESKTOP_VIEWS
}

fn default_idle_reclaim_mins() -> u16 {
  DEFAULT_IDLE_RECLAIM_MINS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
  #[serde(default = "default_true")]
  pub minimize_to_tray: bool,
  #[serde(default = "default_global_shortcut")]
  pub global_shortcut: String,
  #[serde(default)]
  pub auto_approve: bool,
  #[serde(default = "default_true")]
  pub isolate_same_proxy_keep_alive: bool,
  #[serde(default = "default_silent_sync_interval_mins")]
  pub silent_sync_interval_mins: u16,
  #[serde(default = "default_true")]
  pub enable_protocol_transport: bool,
  #[serde(default)]
  pub webdav: WebDavConfig,
  #[serde(default)]
  pub browser_bridge: BrowserBridgeConfig,
  #[serde(default = "default_max_warm_desktop_views")]
  pub max_warm_desktop_views: u8,
  /// 保活上限已从旧默认迁移过（见 migrate_max_warm_desktop_views）。
  /// 只由加载迁移写，update_app_settings 逐字段更新不碰它。
  #[serde(default)]
  pub max_warm_limit_migrated: bool,
  #[serde(default = "default_idle_reclaim_mins")]
  pub idle_reclaim_mins: u16,
  /// Ctrl/Cmd+1~9 与 Ctrl/Cmd+↑↓/[ ] 快捷切号；旧数据无此字段时默认开。
  #[serde(default = "default_true")]
  pub account_hotkeys_enabled: bool,
  /// Muse 页面状态观测日志（本机脱敏诊断，见 page_obs.rs）；旧数据默认开。
  /// 只由 set_muse_page_state_log_enabled 改，update_app_settings 不携带
  /// 此字段、保存设置时必须保留已有值。
  #[serde(default = "default_true")]
  pub muse_page_state_log_enabled: bool,
}

impl Default for AppSettings {
  fn default() -> Self {
    Self {
      minimize_to_tray: true,
      global_shortcut: default_global_shortcut(),
      auto_approve: false,
      isolate_same_proxy_keep_alive: true,
      silent_sync_interval_mins: default_silent_sync_interval_mins(),
      enable_protocol_transport: true,
      webdav: WebDavConfig::default(),
      browser_bridge: BrowserBridgeConfig::default(),
      max_warm_desktop_views: default_max_warm_desktop_views(),
      max_warm_limit_migrated: true,
      idle_reclaim_mins: default_idle_reclaim_mins(),
      account_hotkeys_enabled: true,
      muse_page_state_log_enabled: true,
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountKey {
  pub provider_id: ProviderId,
  pub uuid: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QuotaDetail {
  #[serde(default)]
  pub plan_label: String,
  #[serde(default)]
  pub plan_value: String,
  #[serde(default)]
  pub plan_subtext: Option<String>,
  #[serde(default)]
  pub plan_used_percent: Option<u8>,
  #[serde(default)]
  pub extra_label: Option<String>,
  #[serde(default)]
  pub extra_value: Option<String>,
  #[serde(default)]
  pub extra_subtext: Option<String>,
  #[serde(default)]
  pub extra_used_percent: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthState {
  #[default]
  Unknown,
  Authenticated,
  LoggedOut,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyPool {
  pub id: String,
  pub name: String,
  #[serde(default)]
  pub proxies: Vec<String>,
  /// 备用节点：平常不参与自动分配；同平台主节点再挤就要超过
  /// 2 号/节点时才启用健康备用。旧数据/旧同步包无此字段时为空。
  #[serde(default)]
  pub backup_proxies: Vec<String>,
  #[serde(default)]
  pub timezone: Option<String>,
  #[serde(default)]
  pub updated_at_ms: u64,
}

/// 节点健康（按平台 + 全局指纹，本机状态，不同步）：同一节点对
/// Muse/Hark/Today 分开探测、分开冷却。旧版无 providerId 的全局
/// generate_204 记录加载时丢弃重探，绝不冒充平台健康；旧版读新
/// 记录时只是忽略未知字段，不会崩。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyNodeHealth {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub provider_id: Option<ProviderId>,
  pub fingerprint: String,
  #[serde(default)]
  pub ok: bool,
  #[serde(default)]
  pub latency_ms: Option<u64>,
  #[serde(default)]
  pub checked_at_ms: u64,
  #[serde(default)]
  pub cooldown_until_ms: u64,
  #[serde(default)]
  pub message: String,
}

/// 删池墓碑：WebDAV/同步包传播删除，防止对端旧池复活。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyPoolTombstone {
  pub pool_id: String,
  #[serde(default)]
  pub deleted_at_ms: u64,
}

/// 共用种类：临时 = 自动共用（有空闲健康节点会拆回排他）；
/// 钉住 = 手工共用/原出口钉住造成的共用（不自动拆）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyShareKind {
  Temporary,
  Pinned,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyShareMember {
  pub uuid: String,
  #[serde(default)]
  pub alias: String,
}

/// 一段同平台共用历史：组键 = 平台 + 节点指纹，成员/种类变化
/// 关旧开新。ended_at_ms = 0 表示仍在共用。node_label 只存脱敏
/// 标签（scheme://host:port），绝不存账密。跨平台同节点不记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyShareHistoryEntry {
  pub provider_id: ProviderId,
  pub fingerprint: String,
  #[serde(default)]
  pub node_label: String,
  #[serde(default)]
  pub members: Vec<ProxyShareMember>,
  pub kind: ProxyShareKind,
  #[serde(default)]
  pub started_at_ms: u64,
  #[serde(default)]
  pub ended_at_ms: u64,
}

pub const MAX_PROXY_SHARE_HISTORY: usize = 200;

fn proxy_share_identity(
  e: &ProxyShareHistoryEntry,
) -> (String, String, ProxyShareKind, u64, Vec<String>) {
  // 仍在共用的条目不带起始戳进身份：两台机器各自种子记录同一组
  // 时起始戳可能不同，合并只留最早一条；已结束的带起始戳，区分
  // 同组的不同时段。同一时段一端已关一端未关时起始戳相同，靠
  // 下面的同起始合并取 ended 较大者收敛。
  let started = if e.ended_at_ms == 0 {
    0
  } else {
    e.started_at_ms
  };
  (
    e.provider_id.as_str().to_string(),
    e.fingerprint.clone(),
    e.kind,
    started,
    e.members.iter().map(|m| m.uuid.clone()).collect(),
  )
}

/// 清洗共用历史：只认内置平台 + 64 位 hex 指纹 + 至少 2 名成员；
/// 成员按 uuid 去重排序；脱敏标签含账密痕迹（@）一律换成占位；
/// 同身份去重（ended 取新、started 取早）；封顶保留全部进行中
/// 条目 + 最近结束的，最终按起始时间升序。
pub fn sanitize_proxy_share_history(
  entries: Vec<ProxyShareHistoryEntry>,
  now: u64,
) -> Vec<ProxyShareHistoryEntry> {
  let mut by_id: BTreeMap<
    (String, String, ProxyShareKind, u64, Vec<String>),
    ProxyShareHistoryEntry,
  > = BTreeMap::new();
  for mut e in entries {
    let Some(provider) = ProviderId::from_stored(e.provider_id.as_str()) else {
      continue;
    };
    if !provider.is_builtin() {
      continue;
    }
    e.provider_id = provider;
    e.fingerprint = e.fingerprint.trim().to_ascii_lowercase();
    if e.fingerprint.len() != 64
      || !e.fingerprint.chars().all(|c| c.is_ascii_hexdigit())
      || e.started_at_ms == 0
    {
      continue;
    }
    // 明显超前的时钟不许长期压住对端记录。
    if now > 0 && e.started_at_ms > now.saturating_add(24 * 60 * 60 * 1000) {
      e.started_at_ms = now;
    }
    if e.ended_at_ms != 0 && e.ended_at_ms < e.started_at_ms {
      e.ended_at_ms = e.started_at_ms;
    }
    e.node_label = e.node_label.trim().chars().take(120).collect();
    if e.node_label.is_empty()
      || e.node_label.contains('@')
      || e.node_label.chars().any(|c| c.is_control())
    {
      e.node_label = "代理节点".to_string();
    }
    let mut members: BTreeMap<String, String> = BTreeMap::new();
    for m in e.members {
      let uuid = m.uuid.trim().to_ascii_lowercase();
      if uuid.is_empty()
        || uuid.len() > 64
        || !uuid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
      {
        continue;
      }
      let alias: String = m.alias.trim().chars().take(64).collect();
      let slot = members.entry(uuid).or_default();
      if slot.is_empty() && !alias.is_empty() {
        *slot = alias;
      }
    }
    if members.len() < 2 {
      continue;
    }
    e.members = members
      .into_iter()
      .map(|(uuid, alias)| ProxyShareMember { uuid, alias })
      .collect();
    // 同组同起始：一端已关一端未关也合并（ended 取新）。先找
    // 已有同起始条目，再退到身份键（进行中条目跨机种子去重）。
    let same_start_key = by_id
      .keys()
      .find(|k| {
        k.0 == e.provider_id.as_str()
          && k.1 == e.fingerprint
          && k.2 == e.kind
          && k.4 == e.members.iter().map(|m| m.uuid.clone()).collect::<Vec<_>>()
          && by_id[*k].started_at_ms == e.started_at_ms
      })
      .cloned();
    let key = same_start_key.unwrap_or_else(|| proxy_share_identity(&e));
    match by_id.get_mut(&key) {
      Some(old) => {
        old.started_at_ms = old.started_at_ms.min(e.started_at_ms);
        old.ended_at_ms = old.ended_at_ms.max(e.ended_at_ms);
        if old.node_label == "代理节点" && e.node_label != "代理节点" {
          old.node_label = e.node_label;
        }
        for m in e.members {
          if let Some(slot) = old.members.iter_mut().find(|x| x.uuid == m.uuid) {
            if slot.alias.is_empty() && !m.alias.is_empty() {
              slot.alias = m.alias;
            }
          }
        }
      }
      None => {
        by_id.insert(key, e);
      }
    }
  }
  let mut out: Vec<_> = by_id.into_values().collect();
  if out.len() > MAX_PROXY_SHARE_HISTORY {
    // 进行中条目优先保留（关旧开新靠它们对账），其余按结束/
    // 起始时间留最近的。
    out.sort_by(|a, b| {
      (b.ended_at_ms == 0)
        .cmp(&(a.ended_at_ms == 0))
        .then_with(|| {
          b.ended_at_ms
            .max(b.started_at_ms)
            .cmp(&a.ended_at_ms.max(a.started_at_ms))
        })
        .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    out.truncate(MAX_PROXY_SHARE_HISTORY);
  }
  out.sort_by(|a, b| {
    a.started_at_ms
      .cmp(&b.started_at_ms)
      .then_with(|| a.provider_id.as_str().cmp(b.provider_id.as_str()))
      .then_with(|| a.fingerprint.cmp(&b.fingerprint))
      .then_with(|| a.kind.cmp(&b.kind))
  });
  out
}

/// 同步合并：并集后走同一套清洗/去重（ended 取新）。
pub fn merge_proxy_share_history(
  local: Vec<ProxyShareHistoryEntry>,
  incoming: Vec<ProxyShareHistoryEntry>,
  now: u64,
) -> Vec<ProxyShareHistoryEntry> {
  sanitize_proxy_share_history(local.into_iter().chain(incoming).collect(), now)
}

/// 单个账号对单个物理节点指纹的暂时避开记录。`manual_override`
/// 为 true 时是手工强选/清除留下的墓碑（`blocked_until_ms=0`），
/// 只用于条目级 LWW 同步，不再避开该节点。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyPairingBlock {
  pub fingerprint: String,
  #[serde(default)]
  pub blocked_until_ms: u64,
  #[serde(default)]
  pub updated_at_ms: u64,
  #[serde(default)]
  pub manual_override: bool,
}

/// 清洗配对记录：只认 64 位 hex 指纹；过期避开与超期墓碑丢弃；
/// 避开时长封顶 TTL（防坏数据/时钟漂移写出近乎永久的记录）；
/// 同指纹条目级 LWW（平局手工墓碑胜，再比到期时刻，双机确定性）；
/// 条数封顶保留最新，最终按指纹排序。
pub fn sanitize_proxy_pairing_blocks(
  blocks: Vec<ProxyPairingBlock>,
  now: u64,
) -> Vec<ProxyPairingBlock> {
  let mut by_fp: BTreeMap<String, ProxyPairingBlock> = BTreeMap::new();
  for mut b in blocks {
    b.fingerprint = b.fingerprint.trim().to_ascii_lowercase();
    if b.fingerprint.len() != 64
      || !b.fingerprint.chars().all(|c| c.is_ascii_hexdigit())
      || b.updated_at_ms == 0
    {
      continue;
    }
    // 明显超前的时钟不许长期压住对端新记录。
    if b.updated_at_ms > now.saturating_add(24 * 60 * 60 * 1000) {
      b.updated_at_ms = now;
    }
    if b.manual_override {
      b.blocked_until_ms = 0;
      if b
        .updated_at_ms
        .saturating_add(PROXY_PAIRING_OVERRIDE_RETENTION_MS)
        <= now
      {
        continue;
      }
    } else {
      b.blocked_until_ms = b
        .blocked_until_ms
        .min(b.updated_at_ms.saturating_add(PROXY_PAIRING_BLOCK_TTL_MS));
      if b.blocked_until_ms <= now || b.blocked_until_ms <= b.updated_at_ms {
        continue;
      }
    }
    let wins = match by_fp.get(&b.fingerprint) {
      None => true,
      Some(old) => {
        (b.updated_at_ms, b.manual_override, b.blocked_until_ms)
          > (old.updated_at_ms, old.manual_override, old.blocked_until_ms)
      }
    };
    if wins {
      by_fp.insert(b.fingerprint.clone(), b);
    }
  }
  let mut out: Vec<_> = by_fp.into_values().collect();
  if out.len() > MAX_PROXY_PAIRING_BLOCKS {
    out.sort_by(|a, b| {
      b.updated_at_ms
        .cmp(&a.updated_at_ms)
        .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    out.truncate(MAX_PROXY_PAIRING_BLOCKS);
    out.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
  }
  out
}

/// 同步合并：两边条目并集后走同一套清洗/LWW，旧包无字段即空集。
pub fn merge_proxy_pairing_blocks(
  local: Vec<ProxyPairingBlock>,
  incoming: Vec<ProxyPairingBlock>,
  now: u64,
) -> Vec<ProxyPairingBlock> {
  sanitize_proxy_pairing_blocks(local.into_iter().chain(incoming).collect(), now)
}

pub fn proxy_pairing_blocked(blocks: &[ProxyPairingBlock], fingerprint: &str, now: u64) -> bool {
  blocks
    .iter()
    .any(|b| b.fingerprint == fingerprint && !b.manual_override && b.blocked_until_ms > now)
}

/// 写入/更新一条记录（避开或手工墓碑）并重新清洗。
pub fn upsert_proxy_pairing_block(
  blocks: &mut Vec<ProxyPairingBlock>,
  entry: ProxyPairingBlock,
  now: u64,
) {
  let mut all = std::mem::take(blocks);
  // 同机同毫秒先后动作（如刚避开就手工强选）不能被旧条目平局压住：
  // 先摘同指纹旧条目，本次动作即真相。
  all.retain(|b| b.fingerprint != entry.fingerprint);
  all.push(entry);
  *blocks = sanitize_proxy_pairing_blocks(all, now);
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountRecord {
  pub provider_id: ProviderId,
  pub uuid: String,
  pub alias: String,
  pub created_at_ms: u64,
  #[serde(default)]
  pub auto_alias: bool,
  #[serde(default)]
  pub proxy_url: Option<String>,
  #[serde(default)]
  pub proxy_pool_id: Option<String>,
  /// 排他分配的节点 id（manual:<指纹前缀>）；None=待分配。
  #[serde(default)]
  pub proxy_pool_node_id: Option<String>,
  /// 分配节点的全局稳定指纹（跨池排他与保活分组的真相）。
  #[serde(default)]
  pub proxy_node_fingerprint: Option<String>,
  /// true=共用分配（不占排他名额；自动共用有空闲健康节点时拆回排他）。
  #[serde(default)]
  pub proxy_assignment_shared: bool,
  /// true=原出口/手工钉住：均衡与空闲拆分不挪走，只有节点失效或
  /// 健康探测确认不可用时才 failover。迁移收池靠它保证出口不被打乱。
  #[serde(default)]
  pub proxy_assignment_pinned: bool,
  #[serde(default)]
  pub proxy_assigned_at_ms: u64,
  /// 钉住节点确认不可用被释放时记住的原节点 id（指纹为主、id 辅助）。
  /// 字段存在即表示它原是钉住分配；恢复认领、手工改意图或节点失效后清除。
  #[serde(default)]
  pub proxy_home_node_id: Option<String>,
  #[serde(default)]
  pub proxy_home_node_fingerprint: Option<String>,
  /// 原钉住分配是否共用：同老家冲突时原独占/主号优先于钉住共用。
  #[serde(default)]
  pub proxy_home_shared: bool,
  #[serde(default)]
  pub proxy_home_assigned_at_ms: u64,
  /// 本号曾 VM 令牌 401 的节点暂时避开/手工墓碑（只影响本号自动分配）。
  #[serde(default)]
  pub proxy_pairing_blocks: Vec<ProxyPairingBlock>,
  #[serde(default)]
  pub timezone: Option<String>,
  #[serde(default)]
  pub avatar_url: Option<String>,
  // 用户手动上传的自定义头像（Muse 可为 MP4 动态头像）；平台探针只写 avatar_url，
  // 永远不碰这个字段，所以自定义头像不会被同步覆盖。
  #[serde(default)]
  pub custom_avatar_url: Option<String>,
  // 双头像：静态自定义头像（置顶条等静态场景用），与左栏动态
  // 头像分开存；图片 data URL，随同步包走（MP4 不进包）。
  #[serde(default)]
  pub custom_still_avatar_url: Option<String>,
  /// 静态头像 LWW 时间戳：同步合并新戳覆盖，清除也靠它传播。
  #[serde(default)]
  pub custom_still_avatar_updated_at_ms: u64,
  #[serde(default)]
  pub quota_text: Option<String>,
  #[serde(default)]
  pub quota_percent: Option<u8>,
  #[serde(default)]
  pub quota_detail: Option<QuotaDetail>,
  #[serde(default)]
  pub auth_state: AuthState,
  #[serde(default)]
  pub cookie_expires_at_ms: Option<u64>,
  #[serde(default)]
  pub cookie_session_only: bool,
  #[serde(default)]
  pub lightweight_chat: bool,
  /// 已移除平台（Gemini 网页实验）的历史偏好：功能已删，字段
  /// 原样保留供回滚，任何活跃路径都不读它。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub gemini_web_experiment: Option<bool>,
  /// 历史偏好 LWW 时间戳：同步合并时新戳覆盖、缺失不覆盖。
  #[serde(default)]
  pub gemini_web_experiment_updated_at_ms: u64,
  /// 最近一次确认登录态（探针变为已登录/导入 Cookie）的时间，同步合并时门控 Cookie 写入。
  #[serde(default)]
  pub auth_updated_at_ms: u64,
  /// 未知/未来字段原样保留：休眠（已移除/未知平台）账号记录
  /// 加载→落盘→同步组包→合并全程不丢字段，回滚版本能读回。
  /// 已知字段由上面具名字段承载，不进这里（加载时剔除防重复）。
  #[serde(flatten)]
  pub preserved_extra: serde_json::Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictItem {
  pub uuid: String,
  pub providers: Vec<ProviderId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupReplyStatus {
  Queued,
  Sending,
  Streaming,
  WaitingApproval,
  #[default]
  Done,
  NeedsAuth,
  Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupSharedSkill {
  pub id: String,
  pub name: String,
  #[serde(default)]
  pub description: String,
  #[serde(default)]
  pub content: String,
  #[serde(default = "default_true")]
  pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupMemberRole {
  pub member: AccountKey,
  #[serde(default)]
  pub role: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupWorkflowMode {
  #[default]
  Parallel,
  Review,
  A2aRelay,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupThreadBinding {
  pub member: AccountKey,
  pub thread_url: String,
  #[serde(default)]
  pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalAgentKind {
  OpenaiApi,
  LocalCli,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalAgentRecord {
  pub id: String,
  pub kind: ExternalAgentKind,
  pub name: String,
  #[serde(default)]
  pub base_url: String,
  #[serde(default)]
  pub api_key: String,
  #[serde(default)]
  pub model: String,
  #[serde(default)]
  pub command: String,
  #[serde(default)]
  pub args: Vec<String>,
  #[serde(default)]
  pub workdir: Option<String>,
  #[serde(default)]
  pub created_at_ms: u64,
}

impl ExternalAgentRecord {
  pub fn account_key(&self) -> AccountKey {
    AccountKey {
      provider_id: match self.kind {
        ExternalAgentKind::OpenaiApi => ProviderId::api(),
        ExternalAgentKind::LocalCli => ProviderId::cli(),
      },
      uuid: self.id.clone(),
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupMediaAttachment {
  pub kind: String,
  pub url: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub mime_type: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectApprovalOption {
  pub label: String,
  pub decision: String,
  #[serde(default)]
  pub destructive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectApprovalRequest {
  pub provider: String,
  pub approval_id: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub conversation_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub dispatch_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub display_hint: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub message_revision: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub allow_always_scope: Option<String>,
  pub summary: String,
  #[serde(default)]
  pub options: Vec<DirectApprovalOption>,
}

/// 媒体标注：只记「原消息附有什么媒体」，故意没有 url 字段——
/// 引用/互看只标注、不带本体，结构上就杜绝把 media.url
/// （可能是几 MB 的 data URL 或带签名的远程链接）塞进快照/提示词。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupMediaLabel {
  /// image / video / file（清洗时白名单化）。
  #[serde(default)]
  pub kind: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub mime_type: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
}

/// 引用回复在发送当下留下的快照（正文已按头尾保留裁到提示词预算）。
/// 只存 reply_to_id 的话，被引消息一被 120 条上限挤掉——甚至可能就是
/// 这一次发送自己挤掉的——提示词与气泡就同时失联；快照让引用自包含。
/// 清空/新话题会连用户消息一起删，快照不会让已清内容复活。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupReplyQuote {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub sender: Option<AccountKey>,
  #[serde(default)]
  pub sender_name: String,
  #[serde(default)]
  pub role: String,
  #[serde(default)]
  pub text: String,
  /// 被引消息的附件文件名（引用只带文字、不带附件本体；记下名字是
  /// 为了气泡与提示词能明说「文件未随引用附上」，不假装带了）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub attachment_names: Vec<String>,
  /// 被引消息的媒体标注（纯图/视频回复正文为空时靠它引用；
  /// 只标注 kind/mime/名字，永不带 media.url 本体）。
  /// 旧版无此字段，serde default 兼容；旧版读到会忽略。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub media_labels: Vec<GroupMediaLabel>,
}

/// 群聊用户附件的元数据。本体只在本机 `media_cache/` 独立文件里
/// （见 group_attachments），这里永远没有 base64 或本机路径；同步
/// 也只带这一份元数据，另一台显示「本体不在本机」。故意独立于
/// `media`：那条是成员回复的 data URL/远程链接，有体积预算会丢
/// 条目，附件元数据不能被它剔掉。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupUserAttachment {
  pub id: String,
  #[serde(default)]
  pub name: String,
  #[serde(default)]
  pub mime_type: String,
  #[serde(default)]
  pub size: u64,
}

/// 一位成员已确实收到过的群消息 id 集合（成员互看的持久状态）。
/// 用集合不用时间游标：跳轮、失败重试、两台机器交替发都会让游标
/// 漏投或重投，集合并集则天然收敛。只记 Muse / Hark（主聊天在
/// 服务端，两台机器看到同一会话）；Today 线程各机独立、API/CLI 无
/// 会话，都不参与持久投递。随 120 条上限修剪，见 group_context。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupMemberDelivery {
  pub member: AccountKey,
  #[serde(default)]
  pub message_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupChatMessage {
  pub id: String,
  pub role: String,
  #[serde(default)]
  pub sender: Option<AccountKey>,
  #[serde(default)]
  pub sender_name: String,
  #[serde(default)]
  pub content: String,
  #[serde(default)]
  pub created_at_ms: u64,
  #[serde(default)]
  pub status: GroupReplyStatus,
  #[serde(default)]
  pub targets: Vec<AccountKey>,
  #[serde(default)]
  pub error: Option<String>,
  #[serde(default)]
  pub stage_label: Option<String>,
  #[serde(default)]
  pub hop_depth: u8,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub auto_routed_channel: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub media: Vec<GroupMediaAttachment>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub pending_approval: Option<DirectApprovalRequest>,
  /// 最后一次状态/正文/媒体变更时间（同步合并按它取新）。0 = 旧版数据无时间戳，
  /// 合并时视为最旧；两边同为 0 时按终态/完整度确定性裁决。旧版读到此字段会忽略。
  #[serde(default, skip_serializing_if = "is_zero_u64")]
  pub updated_at_ms: u64,
  /// 用户消息引用的消息 id（成员回复不引用，恒为 None）。被引消息可能
  /// 已不在记录里，展示与提示词以 reply_quote 快照为准、id 只作溯源。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub reply_to_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub reply_quote: Option<GroupReplyQuote>,
  /// 用户消息的附件元数据（最多 3 个，发送当下定版；成员回复恒空）。
  /// 旧版无此字段默认空，旧版读到会忽略——混版本期间旧机回写可能
  /// 丢掉它，同步合并按并集保元数据（见 sync_bundle），两台都升级
  /// 后稳定。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub attachments: Vec<GroupUserAttachment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupChatRecord {
  pub id: String,
  pub name: String,
  #[serde(default)]
  pub members: Vec<AccountKey>,
  #[serde(default)]
  pub created_at_ms: u64,
  #[serde(default)]
  pub messages: Vec<GroupChatMessage>,
  #[serde(default)]
  pub shared_context: String,
  #[serde(default)]
  pub shared_skills: Vec<GroupSharedSkill>,
  #[serde(default)]
  pub member_roles: Vec<GroupMemberRole>,
  #[serde(default)]
  pub workflow_mode: GroupWorkflowMode,
  #[serde(default = "default_relay_hops")]
  pub max_relay_hops: u8,
  #[serde(default)]
  pub thread_bindings: Vec<GroupThreadBinding>,
  /// 群元数据（名/成员/共享上下文/技能/角色/工作流模式/跳数）最后一次用户编辑时间，
  /// 同步合并按它整组取新。0 = 旧版数据；线程绑定不算元数据（各机保留自己的），
  /// 自动绑定更新不打这个戳，免得旧群名借发消息盖掉另一台的改名。
  #[serde(default, skip_serializing_if = "is_zero_u64")]
  pub metadata_updated_at_ms: u64,
  /// 最后一次清空消息/开启新话题的时间水位：同步时活动时间不晚于它的消息不再复活；
  /// 清空之后仍有更新（如在途回复完成）的消息保留。0 = 从未清空（或旧版数据）。
  #[serde(default, skip_serializing_if = "is_zero_u64")]
  pub messages_cleared_at_ms: u64,
  /// 成员互看开关（默认开）。是用户编辑，属元数据：改它打元数据戳、
  /// 同步随元数据 LWW 走。关掉只停泛互看与点名摘录；引用是用户当次
  /// 明确动作、评审前稿与 A2A 触发消息是模式语义，都不受它影响。
  #[serde(default = "default_true")]
  pub mutual_view_enabled: bool,
  /// 按成员的已投递消息 id 集合。故意独立于元数据：每轮成功发送都会
  /// 写它，塞进元数据 LWW 会让自动打戳盖掉另一台的改名/改成员；
  /// 同步时按成员取并集（见 sync_bundle::merge_group_chat）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub member_deliveries: Vec<GroupMemberDelivery>,
}

/// 已删除群聊的墓碑：同步时只删活动时间不晚于删除时间的群，
/// 删除之后另一台又改过/发过消息的群保留，绝不盲删。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupDeletionTombstone {
  pub id: String,
  #[serde(default)]
  pub deleted_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectChatRecord {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub provider_id: Option<ProviderId>,
  pub account_uuid: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub thread_url: Option<String>,
  #[serde(default)]
  pub messages: Vec<GroupChatMessage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountsStoreFile {
  pub version: u32,
  pub accounts: Vec<AccountRecord>,
  pub last_committed: Option<AccountKey>,
  pub pending_cleanup: Vec<AccountKey>,
  #[serde(default)]
  pub group_chats: Vec<GroupChatRecord>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub deleted_group_tombstones: Vec<GroupDeletionTombstone>,
  #[serde(default)]
  pub external_agents: Vec<ExternalAgentRecord>,
  #[serde(default)]
  pub direct_chats: Vec<DirectChatRecord>,
  #[serde(default)]
  pub proxy_pools: Vec<ProxyPool>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub proxy_node_health: Vec<ProxyNodeHealth>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub deleted_proxy_pool_tombstones: Vec<ProxyPoolTombstone>,
  /// 同平台共用历史（顶层字段，旧版读新文件忽略未知字段）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub proxy_share_history: Vec<ProxyShareHistoryEntry>,
  #[serde(default)]
  pub settings: AppSettings,
}

impl Default for AccountsStoreFile {
  fn default() -> Self {
    Self {
      version: STORE_VERSION,
      accounts: Vec::new(),
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      deleted_group_tombstones: Vec::new(),
      external_agents: Vec::new(),
      direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      proxy_node_health: Vec::new(),
      deleted_proxy_pool_tombstones: Vec::new(),
      proxy_share_history: Vec::new(),
      settings: AppSettings::default(),
    }
  }
}

pub struct LoadedAccountsStore {
  pub store: AccountsStoreFile,
  pub conflicts: Vec<ConflictItem>,
  pub startup_notice: Option<String>,
}

pub fn now_ms() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

/// data URL 头部 base64 解码出前几十字节供 magic-bytes 判定；
/// 只解头部，不为判 MIME 把几 MB 载荷全解一遍。
fn data_url_head_bytes(payload_b64: &str) -> Vec<u8> {
  use base64::Engine as _;
  let head_len = payload_b64.len().min(136) / 4 * 4;
  if head_len == 0 {
    return Vec::new();
  }
  base64::engine::general_purpose::STANDARD
    .decode(&payload_b64[..head_len])
    .unwrap_or_default()
}

/// 远程媒体无本体可嗅探时，文件名扩展名是最后的 kind 线索
/// （octet-stream 的真图片常被上游标成 file，名字却叫 xxx.png）。
fn mime_from_name_extension(name: Option<&str>) -> Option<&'static str> {
  let name = name?.trim().to_ascii_lowercase();
  let ext = name.rsplit('.').next()?;
  Some(match ext {
    "png" => "image/png",
    "jpg" | "jpeg" => "image/jpeg",
    "gif" => "image/gif",
    "webp" => "image/webp",
    "bmp" => "image/bmp",
    "avif" => "image/avif",
    "heic" => "image/heic",
    "mp4" => "video/mp4",
    "mov" => "video/quicktime",
    "m4v" => "video/x-m4v",
    "webm" => "video/webm",
    "m4a" => "audio/mp4",
    "mp3" => "audio/mpeg",
    "pdf" => "application/pdf",
    _ => return None,
  })
}

/// 清洗一条消息的群媒体：只认 image/video/file + http(s) 远程链接或图片/视频 data URL，
/// 去重并套单条/单消息体积上限。落盘、加载、同步导入共用同一把尺。
/// MIME/kind 纠正：data URL 按文件头 magic bytes 判（octet-stream
/// 图片、写死 image/png 的真 JPEG 都在这里纠正，URL 头一并改写）；
/// 远程链接按 mime_type 字段纠正 kind，字段缺失/占位时看文件名扩展名。
/// svg data URL 可带脚本，无论声明还是文件头判出都不收。
pub fn sanitize_group_media(media: Vec<GroupMediaAttachment>) -> Vec<GroupMediaAttachment> {
  let mut out: Vec<GroupMediaAttachment> = Vec::new();
  let mut data_budget = MAX_GROUP_MEDIA_DATA_BYTES_PER_MESSAGE;
  for att in media {
    if out.len() >= MAX_GROUP_MEDIA_ITEMS_PER_MESSAGE {
      break;
    }
    let mut kind = att.kind.trim().to_ascii_lowercase();
    if !matches!(kind.as_str(), "image" | "video" | "file") {
      continue;
    }
    let clean_opt = |value: Option<String>, limit: usize| {
      value
        .map(|v| v.trim().chars().take(limit).collect::<String>())
        .filter(|v| !v.is_empty())
    };
    let name = clean_opt(att.name, 200);
    let raw_url = att.url.trim().to_string();
    let is_data = raw_url.starts_with("data:");
    let (url, mime_type) = if is_data {
      if raw_url.len() > MAX_GROUP_MEDIA_DATA_URL_BYTES {
        continue;
      }
      let Some((header, payload)) = raw_url[5..].split_once(',') else {
        continue;
      };
      if !header.to_ascii_lowercase().ends_with(";base64") {
        continue;
      }
      let declared = crate::mime_sniff::normalize_declared_mime(Some(
        header
          .trim_end_matches(";base64")
          .trim_end_matches(";BASE64"),
      ))
      .or_else(|| crate::mime_sniff::normalize_declared_mime(att.mime_type.as_deref()));
      let head = data_url_head_bytes(payload.trim());
      let resolved = crate::mime_sniff::resolve_mime(declared.as_deref(), &head);
      // 只收图片/视频 data URL；svg（声明或嗅探）一律拒。
      if resolved == "image/svg+xml"
        || !(resolved.starts_with("image/") || resolved.starts_with("video/"))
      {
        continue;
      }
      kind = crate::mime_sniff::media_kind_for_mime(&resolved).to_string();
      (
        format!("data:{resolved};base64,{}", payload.trim()),
        Some(resolved),
      )
    } else {
      if !((raw_url.starts_with("https://") || raw_url.starts_with("http://"))
        && raw_url.len() <= 8192)
      {
        continue;
      }
      let declared = crate::mime_sniff::normalize_declared_mime(att.mime_type.as_deref())
        .filter(|m| m != "application/octet-stream");
      let mime_type =
        declared.or_else(|| mime_from_name_extension(name.as_deref()).map(str::to_string));
      if let Some(mime) = &mime_type {
        let by_mime = crate::mime_sniff::media_kind_for_mime(mime);
        // mime 说是图/视频就按图/视频（octet-stream 图片当 file
        // 的纠正点）；mime 是普通文件类型时不推翻已声明的
        // image/video（远程链接无本体可验，声明 kind 优先）。
        if by_mime != "file" {
          kind = by_mime.to_string();
        }
      }
      (raw_url, mime_type)
    };
    if out.iter().any(|existing| existing.url == url) {
      continue;
    }
    if is_data {
      if url.len() > data_budget {
        continue;
      }
      data_budget -= url.len();
    }
    out.push(GroupMediaAttachment {
      kind,
      url,
      mime_type,
      name,
    });
  }
  out
}

/// 全群 data URL 总量封顶：最新消息优先，超额的最旧 data URL 丢弃（远程链接保留）。
/// 只动媒体本身、不打消息更新戳——本机淘汰不该在同步里冒充一次消息编辑。
pub fn enforce_group_media_budget(groups: &mut [GroupChatRecord]) -> bool {
  let mut order: Vec<(u64, usize, usize)> = Vec::new();
  for (gi, group) in groups.iter().enumerate() {
    for (mi, msg) in group.messages.iter().enumerate() {
      if msg.media.iter().any(|att| att.url.starts_with("data:")) {
        order.push((msg.created_at_ms, gi, mi));
      }
    }
  }
  order.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| (a.1, a.2).cmp(&(b.1, b.2))));
  let mut remaining = MAX_GROUP_MEDIA_DATA_BYTES_TOTAL;
  let mut changed = false;
  for (_, gi, mi) in order {
    let media = &mut groups[gi].messages[mi].media;
    let before = media.len();
    media.retain(|att| {
      if !att.url.starts_with("data:") {
        true
      } else if att.url.len() <= remaining {
        remaining -= att.url.len();
        true
      } else {
        false
      }
    });
    if media.len() != before {
      changed = true;
    }
  }
  changed
}

/// 消息活动时间：创建与最后变更取晚者（旧版消息更新戳为 0，退化为创建时间）。
pub fn chat_message_activity_ms(msg: &GroupChatMessage) -> u64 {
  msg.created_at_ms.max(msg.updated_at_ms)
}

/// 群活动时间：删除墓碑只覆盖活动时间不晚于删除时间的群。
pub fn group_chat_activity_ms(group: &GroupChatRecord) -> u64 {
  let mut latest = group
    .created_at_ms
    .max(group.metadata_updated_at_ms)
    .max(group.messages_cleared_at_ms);
  for msg in &group.messages {
    latest = latest.max(chat_message_activity_ms(msg));
  }
  for binding in &group.thread_bindings {
    latest = latest.max(binding.updated_at_ms);
  }
  latest
}

/// 清洗墓碑：同 id 取最晚删除时间，丢过期/明显未来（时钟坏掉）/无效条目，
/// 按 id 排序保证指纹稳定，条数封顶时保留最近删除的。
pub fn sanitize_group_tombstones(
  tombstones: Vec<GroupDeletionTombstone>,
  now: u64,
) -> Vec<GroupDeletionTombstone> {
  let mut by_id: BTreeMap<String, u64> = BTreeMap::new();
  for tombstone in tombstones {
    let id = tombstone.id.trim().to_string();
    let deleted = tombstone.deleted_at_ms;
    if id.is_empty() || deleted == 0 {
      continue;
    }
    if deleted > now.saturating_add(7 * 24 * 60 * 60 * 1000) {
      continue;
    }
    if now.saturating_sub(deleted) > GROUP_TOMBSTONE_RETENTION_MS {
      continue;
    }
    let entry = by_id.entry(id).or_insert(0);
    *entry = (*entry).max(deleted);
  }
  let mut out: Vec<GroupDeletionTombstone> = by_id
    .into_iter()
    .map(|(id, deleted_at_ms)| GroupDeletionTombstone { id, deleted_at_ms })
    .collect();
  if out.len() > MAX_GROUP_TOMBSTONES {
    out.sort_by(|a, b| {
      b.deleted_at_ms
        .cmp(&a.deleted_at_ms)
        .then_with(|| a.id.cmp(&b.id))
    });
    out.truncate(MAX_GROUP_TOMBSTONES);
    out.sort_by(|a, b| a.id.cmp(&b.id));
  }
  out
}

pub fn normalize_uuid(raw: &str) -> Option<String> {
  Uuid::parse_str(raw.trim())
    .ok()
    .map(|u| u.hyphenated().to_string())
}

pub fn detect_conflicts(accounts: &[AccountRecord]) -> Vec<ConflictItem> {
  let mut by_uuid: BTreeMap<String, Vec<ProviderId>> = BTreeMap::new();
  for acc in accounts {
    let entry = by_uuid.entry(acc.uuid.clone()).or_default();
    if !entry.contains(&acc.provider_id) {
      entry.push(acc.provider_id.clone());
    }
  }
  let mut count_by_uuid: BTreeMap<String, usize> = BTreeMap::new();
  for acc in accounts {
    *count_by_uuid.entry(acc.uuid.clone()).or_insert(0) += 1;
  }
  let mut conflicts = Vec::new();
  for (uuid, providers) in by_uuid {
    let total = count_by_uuid.get(&uuid).copied().unwrap_or(0);
    if providers.len() > 1 || total > 1 {
      conflicts.push(ConflictItem { uuid, providers });
    }
  }
  conflicts
}

fn parse_key_or_legacy_muse(val: &Value) -> Option<AccountKey> {
  if let Some(raw_uuid) = val.as_str() {
    return normalize_uuid(raw_uuid).map(|uuid| AccountKey {
      provider_id: ProviderId::muse(),
      uuid,
    });
  }
  let obj = val.as_object()?;
  let raw_uuid = obj
    .get("uuid")
    .or_else(|| obj.get("accountUuid"))
    .or_else(|| obj.get("id"))
    .and_then(|v| v.as_str())?;
  let uuid = normalize_uuid(raw_uuid)?;
  let provider_id = match obj.get("providerId").or_else(|| obj.get("provider_id")) {
    Some(v) => ProviderId::from_stored(v.as_str()?)?,
    None => ProviderId::muse(),
  };
  Some(AccountKey { provider_id, uuid })
}

fn migrate_from_value(root: Value) -> Result<(AccountsStoreFile, bool), String> {
  let obj = root
    .as_object()
    .ok_or_else(|| "accounts.json 根节点不是对象".to_string())?;

  let file_version = obj
    .get("version")
    .and_then(|v| v.as_u64())
    .map(|v| v as u32)
    .unwrap_or(1);

  let mut dirty = file_version < STORE_VERSION;
  let is_legacy = dirty;

  if let Some(v) = obj
    .get("customProviders")
    .or_else(|| obj.get("custom_providers"))
  {
    if !v.is_null() {
      dirty = true;
    }
  }

  let mut accounts = Vec::new();

  if let Some(arr) = obj.get("accounts").and_then(|v| v.as_array()) {
    for item in arr {
      let item_obj = item
        .as_object()
        .ok_or_else(|| "账号条目格式错误".to_string())?;
      let raw_uuid = item_obj
        .get("uuid")
        .or_else(|| item_obj.get("id"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| "账号缺少 UUID".to_string())?;
      let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "账号 UUID 非法".to_string())?;
      let provider_id = match item_obj
        .get("providerId")
        .or_else(|| item_obj.get("provider_id"))
      {
        Some(v) => {
          let s = v.as_str().ok_or_else(|| "providerId 非法".to_string())?;
          match ProviderId::from_stored(s) {
            // 未知/已移除平台（含 custom-*）保留为休眠记录：
            // 不进活跃路径，但加载/落盘/同步都不删，可回滚。
            Some(pid) => pid,
            None => {
              dirty = true;
              continue;
            }
          }
        }
        None if is_legacy => ProviderId::muse(),
        None => return Err("新版配置账号缺少 providerId".to_string()),
      };
      let alias = item_obj
        .get("alias")
        .or_else(|| item_obj.get("name"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("账号 {}", uuid.chars().take(8).collect::<String>()));
      let created_at_ms = item_obj
        .get("createdAtMs")
        .or_else(|| item_obj.get("created_at_ms"))
        .and_then(|v| v.as_u64())
        .unwrap_or_else(now_ms);

      let auto_alias = item_obj
        .get("autoAlias")
        .or_else(|| item_obj.get("auto_alias"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      let proxy_url = item_obj
        .get("proxyUrl")
        .or_else(|| item_obj.get("proxy_url"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
      let timezone = item_obj
        .get("timezone")
        .or_else(|| item_obj.get("timeZone"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
      let avatar_url = item_obj
        .get("avatarUrl")
        .or_else(|| item_obj.get("avatar_url"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());
      let custom_avatar_url = item_obj
        .get("customAvatarUrl")
        .or_else(|| item_obj.get("custom_avatar_url"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| {
          (s.starts_with("data:image/") && s.len() <= 80_000)
            || (provider_id.is_muse()
              && s.starts_with("data:video/mp4;base64,")
              && s.len() <= 4_194_400)
        });
      let custom_still_avatar_url = item_obj
        .get("customStillAvatarUrl")
        .or_else(|| item_obj.get("custom_still_avatar_url"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| s.starts_with("data:image/") && s.len() <= 80_000);
      let custom_still_avatar_updated_at_ms = item_obj
        .get("customStillAvatarUpdatedAtMs")
        .or_else(|| item_obj.get("custom_still_avatar_updated_at_ms"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
      let auth_state = item_obj
        .get("authState")
        .or_else(|| item_obj.get("auth_state"))
        .and_then(|v| serde_json::from_value::<AuthState>(v.clone()).ok())
        .unwrap_or_default();
      let mut quota_detail = item_obj
        .get("quotaDetail")
        .or_else(|| item_obj.get("quota_detail"))
        .and_then(|v| serde_json::from_value::<QuotaDetail>(v.clone()).ok())
        .filter(|d| !d.plan_label.trim().is_empty() || !d.plan_value.trim().is_empty());
      let mut quota_text = item_obj
        .get("quotaText")
        .or_else(|| item_obj.get("quota_text"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());
      let mut quota_percent = item_obj
        .get("quotaPercent")
        .or_else(|| item_obj.get("quota_percent"))
        .and_then(|v| v.as_u64())
        .map(|n| n.min(100) as u8);
      if quota_detail.is_none() && quota_text.as_deref() == Some("剩余额度 100%") {
        quota_text = None;
        quota_percent = None;
      }
      let mut cookie_expires_at_ms = item_obj
        .get("cookieExpiresAtMs")
        .or_else(|| item_obj.get("cookie_expires_at_ms"))
        .and_then(|v| v.as_u64());
      let mut cookie_session_only = item_obj
        .get("cookieSessionOnly")
        .or_else(|| item_obj.get("cookie_session_only"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      // 休眠记录的 lightweight 保持历史恒真（回滚语义），活跃
      // 平台照存的值。
      let lightweight_chat = provider_id.is_dormant()
        || item_obj
          .get("lightweightChat")
          .or_else(|| item_obj.get("lightweight_chat"))
          .and_then(|v| v.as_bool())
          .unwrap_or(false);
      let gemini_web_experiment = item_obj
        .get("geminiWebExperiment")
        .or_else(|| item_obj.get("gemini_web_experiment"))
        .and_then(|v| v.as_bool());
      let gemini_web_experiment_updated_at_ms = if gemini_web_experiment.is_some() {
        item_obj
          .get("geminiWebExperimentUpdatedAtMs")
          .or_else(|| item_obj.get("gemini_web_experiment_updated_at_ms"))
          .and_then(|v| v.as_u64())
          .unwrap_or(0)
      } else {
        0
      };
      let auth_updated_at_ms = item_obj
        .get("authUpdatedAtMs")
        .or_else(|| item_obj.get("auth_updated_at_ms"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
      if cookie_expires_at_ms.is_some() {
        cookie_session_only = false;
      }
      if auth_state == AuthState::LoggedOut {
        quota_detail = None;
        quota_text = None;
        quota_percent = None;
        cookie_expires_at_ms = None;
        cookie_session_only = false;
      }

      let proxy_pool_id = item_obj
        .get("proxyPoolId")
        .or_else(|| item_obj.get("proxy_pool_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
      let opt_str = |camel: &str, snake: &str| {
        item_obj
          .get(camel)
          .or_else(|| item_obj.get(snake))
          .and_then(|v| v.as_str())
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(ToString::to_string)
      };
      let proxy_pool_node_id = if proxy_pool_id.is_some() {
        opt_str("proxyPoolNodeId", "proxy_pool_node_id")
      } else {
        None
      };
      let proxy_node_fingerprint = if proxy_pool_node_id.is_some() {
        opt_str("proxyNodeFingerprint", "proxy_node_fingerprint")
      } else {
        None
      };
      let proxy_assignment_shared = proxy_pool_node_id.is_some()
        && item_obj
          .get("proxyAssignmentShared")
          .and_then(|v| v.as_bool())
          .unwrap_or(false);
      let proxy_assignment_pinned = proxy_pool_node_id.is_some()
        && item_obj
          .get("proxyAssignmentPinned")
          .or_else(|| item_obj.get("proxy_assignment_pinned"))
          .and_then(|v| v.as_bool())
          .unwrap_or(false);
      let proxy_assigned_at_ms = item_obj
        .get("proxyAssignedAtMs")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
      // 旧数据没有老家字段时就是无老家，不猜原节点。
      let proxy_home_node_id = if proxy_pool_id.is_some() {
        opt_str("proxyHomeNodeId", "proxy_home_node_id")
      } else {
        None
      };
      let proxy_home_node_fingerprint = if proxy_pool_id.is_some() {
        opt_str("proxyHomeNodeFingerprint", "proxy_home_node_fingerprint")
      } else {
        None
      };
      let has_home = proxy_home_node_id.is_some() || proxy_home_node_fingerprint.is_some();
      let proxy_home_shared = has_home
        && item_obj
          .get("proxyHomeShared")
          .or_else(|| item_obj.get("proxy_home_shared"))
          .and_then(|v| v.as_bool())
          .unwrap_or(false);
      let proxy_home_assigned_at_ms = if has_home {
        item_obj
          .get("proxyHomeAssignedAtMs")
          .or_else(|| item_obj.get("proxy_home_assigned_at_ms"))
          .and_then(|v| v.as_u64())
          .unwrap_or(0)
      } else {
        0
      };

      // 配对记录手工解析必须读回（serde default 只救整包反序列化）；
      // 旧数据无字段为空，坏条目在清洗里丢弃，不拖垮整份账号文件。
      let proxy_pairing_blocks = sanitize_proxy_pairing_blocks(
        item_obj
          .get("proxyPairingBlocks")
          .or_else(|| item_obj.get("proxy_pairing_blocks"))
          .and_then(|v| v.as_array())
          .map(|arr| {
            arr
              .iter()
              .filter_map(|v| serde_json::from_value::<ProxyPairingBlock>(v.clone()).ok())
              .collect()
          })
          .unwrap_or_default(),
        now_ms(),
      );

      // 未知字段原样保留（已知键含 snake 别名都剔除，防与具名
      // 字段序列化重复）；休眠/未来平台的专有字段靠它回滚。
      const KNOWN_ACCOUNT_KEYS: &[&str] = &[
        "providerId",
        "provider_id",
        "uuid",
        "id",
        "alias",
        "name",
        "createdAtMs",
        "created_at_ms",
        "autoAlias",
        "auto_alias",
        "proxyUrl",
        "proxy_url",
        "proxyPoolId",
        "proxy_pool_id",
        "proxyPoolNodeId",
        "proxy_pool_node_id",
        "proxyNodeFingerprint",
        "proxy_node_fingerprint",
        "proxyAssignmentShared",
        "proxy_assignment_shared",
        "proxyAssignmentPinned",
        "proxy_assignment_pinned",
        "proxyAssignedAtMs",
        "proxy_assigned_at_ms",
        "proxyHomeNodeId",
        "proxy_home_node_id",
        "proxyHomeNodeFingerprint",
        "proxy_home_node_fingerprint",
        "proxyHomeShared",
        "proxy_home_shared",
        "proxyHomeAssignedAtMs",
        "proxy_home_assigned_at_ms",
        "proxyPairingBlocks",
        "proxy_pairing_blocks",
        "timezone",
        "timeZone",
        "avatarUrl",
        "avatar_url",
        "customAvatarUrl",
        "custom_avatar_url",
        "customStillAvatarUrl",
        "custom_still_avatar_url",
        "customStillAvatarUpdatedAtMs",
        "custom_still_avatar_updated_at_ms",
        "quotaText",
        "quota_text",
        "quotaPercent",
        "quota_percent",
        "quotaDetail",
        "quota_detail",
        "authState",
        "auth_state",
        "cookieExpiresAtMs",
        "cookie_expires_at_ms",
        "cookieSessionOnly",
        "cookie_session_only",
        "lightweightChat",
        "lightweight_chat",
        "geminiWebExperiment",
        "gemini_web_experiment",
        "geminiWebExperimentUpdatedAtMs",
        "gemini_web_experiment_updated_at_ms",
        "authUpdatedAtMs",
        "auth_updated_at_ms",
      ];
      let preserved_extra: serde_json::Map<String, Value> = item_obj
        .iter()
        .filter(|(k, _)| !KNOWN_ACCOUNT_KEYS.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

      accounts.push(AccountRecord {
        provider_id,
        uuid,
        alias,
        created_at_ms,
        auto_alias,
        proxy_url,
        proxy_pool_id,
        proxy_pool_node_id,
        proxy_node_fingerprint,
        proxy_assignment_shared,
        proxy_assignment_pinned,
        proxy_assigned_at_ms,
        proxy_home_node_id,
        proxy_home_node_fingerprint,
        proxy_home_shared,
        proxy_home_assigned_at_ms,
        proxy_pairing_blocks,
        timezone,
        avatar_url,
        custom_avatar_url,
        custom_still_avatar_url,
        custom_still_avatar_updated_at_ms,
        quota_text,
        quota_percent,
        quota_detail,
        auth_state,
        cookie_expires_at_ms,
        cookie_session_only,
        lightweight_chat,
        gemini_web_experiment,
        gemini_web_experiment_updated_at_ms,
        auth_updated_at_ms,
        preserved_extra,
      });
    }
  }

  let last_committed_raw = obj
    .get("lastCommitted")
    .or_else(|| obj.get("last_committed"))
    .or_else(|| obj.get("lastOpened"))
    .or_else(|| obj.get("last_opened"))
    .filter(|v| !v.is_null());
  // 休眠平台的 lastCommitted 原样保留（启动时因无 spec 不打开，
  // 回滚后可恢复）；只有解析不出的坏键才丢。
  let last_committed = last_committed_raw.and_then(parse_key_or_legacy_muse);
  if last_committed_raw.is_some() && last_committed.is_none() {
    dirty = true;
  }

  let mut pending_cleanup = Vec::new();
  if let Some(arr) = obj
    .get("pendingCleanup")
    .or_else(|| obj.get("pending_cleanup"))
    .and_then(|v| v.as_array())
  {
    for v in arr {
      if let Some(key) = parse_key_or_legacy_muse(v) {
        if !pending_cleanup.contains(&key) {
          pending_cleanup.push(key);
        }
      } else if !v.is_null() {
        dirty = true;
      }
    }
  }

  let mut settings = AppSettings::default();
  let mut raw_max_warm: Option<u64> = None;
  let mut raw_max_warm_migrated = false;
  if let Some(settings_obj) = obj.get("settings").and_then(|v| v.as_object()) {
    if let Some(minimize) = settings_obj
      .get("minimizeToTray")
      .or_else(|| settings_obj.get("minimize_to_tray"))
      .and_then(|v| v.as_bool())
    {
      settings.minimize_to_tray = minimize;
    }
    if let Some(shortcut) = settings_obj
      .get("globalShortcut")
      .or_else(|| settings_obj.get("global_shortcut"))
      .and_then(|v| v.as_str())
    {
      settings.global_shortcut = shortcut.trim().to_string();
    }
    if let Some(auto_approve) = settings_obj
      .get("autoApprove")
      .or_else(|| settings_obj.get("auto_approve"))
      .and_then(|v| v.as_bool())
    {
      settings.auto_approve = auto_approve;
    }
    if let Some(isolate) = settings_obj
      .get("isolateSameProxyKeepAlive")
      .or_else(|| settings_obj.get("isolate_same_proxy_keep_alive"))
      .and_then(|v| v.as_bool())
    {
      settings.isolate_same_proxy_keep_alive = isolate;
    }
    if let Some(interval) = settings_obj
      .get("silentSyncIntervalMins")
      .or_else(|| settings_obj.get("silent_sync_interval_mins"))
      .and_then(|v| v.as_u64())
    {
      settings.silent_sync_interval_mins = interval.min(120) as u16;
    }
    if let Some(bridge_obj) = settings_obj
      .get("browserBridge")
      .or_else(|| settings_obj.get("browser_bridge"))
      .and_then(|v| v.as_object())
    {
      if let Some(v) = bridge_obj.get("enabled").and_then(|v| v.as_bool()) {
        settings.browser_bridge.enabled = v;
      }
      if let Some(v) = bridge_obj.get("port").and_then(|v| v.as_u64()) {
        settings.browser_bridge.port = v as u16;
      }
      if let Some(v) = bridge_obj.get("token").and_then(|v| v.as_str()) {
        settings.browser_bridge.token = v.trim().to_string();
      }
      if let Some(v) = bridge_obj.get("maxAgentSteps").and_then(|v| v.as_u64()) {
        settings.browser_bridge.max_agent_steps = v.clamp(1, 30) as u8;
      }
      if let Some(v) = bridge_obj
        .get("requireApprovalForSensitive")
        .and_then(|v| v.as_bool())
      {
        settings.browser_bridge.require_approval_for_sensitive = v;
      }
    }
    raw_max_warm = settings_obj
      .get("maxWarmDesktopViews")
      .or_else(|| settings_obj.get("max_warm_desktop_views"))
      .and_then(|v| v.as_u64());
    raw_max_warm_migrated = settings_obj
      .get("maxWarmLimitMigrated")
      .or_else(|| settings_obj.get("max_warm_limit_migrated"))
      .and_then(|v| v.as_bool())
      .unwrap_or(false);
    if let Some(v) = settings_obj
      .get("accountHotkeysEnabled")
      .or_else(|| settings_obj.get("account_hotkeys_enabled"))
      .and_then(|v| v.as_bool())
    {
      settings.account_hotkeys_enabled = v;
    }
    if let Some(v) = settings_obj
      .get("musePageStateLogEnabled")
      .or_else(|| settings_obj.get("muse_page_state_log_enabled"))
      .and_then(|v| v.as_bool())
    {
      settings.muse_page_state_log_enabled = v;
    }
    if let Some(v) = settings_obj
      .get("idleReclaimMins")
      .or_else(|| settings_obj.get("idle_reclaim_mins"))
      .and_then(|v| v.as_u64())
    {
      settings.idle_reclaim_mins = normalize_idle_reclaim_mins(v as u16);
    }
    if let Some(webdav_obj) = settings_obj.get("webdav").and_then(|v| v.as_object()) {
      if let Some(u) = webdav_obj.get("url").and_then(|v| v.as_str()) {
        settings.webdav.url = u.trim().to_string();
      }
      if let Some(u) = webdav_obj.get("username").and_then(|v| v.as_str()) {
        settings.webdav.username = u.trim().to_string();
      }
      if let Some(p) = webdav_obj.get("password").and_then(|v| v.as_str()) {
        settings.webdav.password = p.to_string();
      }
      if let Some(f) = webdav_obj
        .get("filename")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        settings.webdav.filename = f.to_string();
      }
      let get_bool = |camel: &str, snake: &str| {
        webdav_obj
          .get(camel)
          .or_else(|| webdav_obj.get(snake))
          .and_then(|v| v.as_bool())
      };
      if let Some(v) = get_bool("autoSyncEnabled", "auto_sync_enabled") {
        settings.webdav.auto_sync_enabled = v;
      }
      if let Some(v) = webdav_obj
        .get("syncPassphrase")
        .or_else(|| webdav_obj.get("sync_passphrase"))
        .and_then(|v| v.as_str())
      {
        settings.webdav.sync_passphrase = v.to_string();
      }
      if let Some(v) = webdav_obj
        .get("autoPullIntervalMins")
        .or_else(|| webdav_obj.get("auto_pull_interval_mins"))
        .and_then(|v| v.as_u64())
      {
        settings.webdav.auto_pull_interval_mins = (v as u16).clamp(5, 60);
      }
      if let Some(v) = get_bool("autoIncludeProxy", "auto_include_proxy") {
        settings.webdav.auto_include_proxy = v;
      }
      if let Some(v) = webdav_obj
        .get("lastSyncAtMs")
        .or_else(|| webdav_obj.get("last_sync_at_ms"))
        .and_then(|v| v.as_u64())
      {
        settings.webdav.last_sync_at_ms = v;
      }
      if let Some(v) = webdav_obj
        .get("lastRemoteExportedAtMs")
        .or_else(|| webdav_obj.get("last_remote_exported_at_ms"))
        .and_then(|v| v.as_u64())
      {
        settings.webdav.last_remote_exported_at_ms = v;
      }
      if let Some(v) = get_bool("lastPushPreservedRemote", "last_push_preserved_remote") {
        settings.webdav.last_push_preserved_remote = v;
      }
      if let Some(v) = webdav_obj
        .get("lastSyncStatus")
        .or_else(|| webdav_obj.get("last_sync_status"))
        .and_then(|v| v.as_str())
      {
        settings.webdav.last_sync_status = v.to_string();
      }
    }
  }
  // 无 settings 的老文件也走同一迁移并回写标记，之后不再重判。
  let (max_warm, warm_migration_dirty) =
    migrate_max_warm_desktop_views(raw_max_warm, raw_max_warm_migrated);
  settings.max_warm_desktop_views = max_warm;
  settings.max_warm_limit_migrated = true;
  if warm_migration_dirty {
    dirty = true;
  }

  let mut external_agents = Vec::new();
  let mut seen_external_ids = HashSet::new();
  if let Some(ext_arr) = obj
    .get("externalAgents")
    .or_else(|| obj.get("external_agents"))
    .and_then(|v| v.as_array())
  {
    for ext_val in ext_arr {
      let Some(ext_obj) = ext_val.as_object() else {
        dirty = true;
        continue;
      };
      let Some(kind) = ext_obj
        .get("kind")
        .and_then(|v| serde_json::from_value::<ExternalAgentKind>(v.clone()).ok())
      else {
        dirty = true;
        continue;
      };
      let raw_ext_id = ext_obj
        .get("id")
        .and_then(|v| v.as_str())
        .and_then(normalize_uuid);
      let ext_id = match raw_ext_id {
        Some(eid) if !seen_external_ids.contains(&eid) => eid,
        _ => {
          dirty = true;
          continue;
        }
      };
      let ext_name: String = ext_obj
        .get("name")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().chars().take(40).collect())
        .unwrap_or_default();
      if ext_name.is_empty() {
        dirty = true;
        continue;
      }
      seen_external_ids.insert(ext_id.clone());
      let base_url = ext_obj
        .get("baseUrl")
        .or_else(|| ext_obj.get("base_url"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
      let api_key = ext_obj
        .get("apiKey")
        .or_else(|| ext_obj.get("api_key"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
      let model = ext_obj
        .get("model")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().chars().take(120).collect())
        .unwrap_or_default();
      let command = ext_obj
        .get("command")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().chars().take(260).collect())
        .unwrap_or_default();
      let args = ext_obj
        .get("args")
        .and_then(|v| v.as_array())
        .map(|arr| {
          arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .take(24)
            .collect::<Vec<_>>()
        })
        .unwrap_or_default();
      let workdir = ext_obj
        .get("workdir")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
      let ext_created = ext_obj
        .get("createdAtMs")
        .or_else(|| ext_obj.get("created_at_ms"))
        .and_then(|v| v.as_u64())
        .unwrap_or_else(now_ms);
      external_agents.push(ExternalAgentRecord {
        id: ext_id,
        kind,
        name: ext_name,
        base_url,
        api_key,
        model,
        command,
        args,
        workdir,
        created_at_ms: ext_created,
      });
    }
  }

  let mut valid_account_keys: HashSet<(ProviderId, String)> = accounts
    .iter()
    .map(|a| (a.provider_id.clone(), a.uuid.clone()))
    .collect();
  for ext in &external_agents {
    let k = ext.account_key();
    valid_account_keys.insert((k.provider_id, k.uuid));
  }
  let mut group_chats = Vec::new();
  let mut seen_group_ids = HashSet::new();
  if let Some(arr) = obj
    .get("groupChats")
    .or_else(|| obj.get("group_chats"))
    .and_then(|v| v.as_array())
  {
    for item in arr {
      let Some(item_obj) = item.as_object() else {
        dirty = true;
        continue;
      };
      let raw_name = item_obj
        .get("name")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .unwrap_or("");
      if raw_name.is_empty() {
        dirty = true;
        continue;
      }
      let name: String = raw_name.chars().take(32).collect();
      let raw_id = item_obj
        .get("id")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
      let id = match raw_id {
        Some(existing) if !seen_group_ids.contains(&existing) => existing,
        _ => {
          dirty = true;
          Uuid::new_v4().hyphenated().to_string()
        }
      };
      seen_group_ids.insert(id.clone());

      let mut members = Vec::new();
      if let Some(m_arr) = item_obj.get("members").and_then(|v| v.as_array()) {
        for mv in m_arr {
          if let Some(key) = parse_key_or_legacy_muse(mv) {
            if valid_account_keys.contains(&(key.provider_id.clone(), key.uuid.clone()))
              && !members.contains(&key)
            {
              members.push(key);
            } else {
              dirty = true;
            }
          } else {
            dirty = true;
          }
        }
      }

      let created_at_ms = item_obj
        .get("createdAtMs")
        .or_else(|| item_obj.get("created_at_ms"))
        .and_then(|v| v.as_u64())
        .unwrap_or_else(now_ms);

      let mut messages = Vec::new();
      if let Some(msg_arr) = item_obj.get("messages").and_then(|v| v.as_array()) {
        for msg_val in msg_arr {
          let Some(msg_obj) = msg_val.as_object() else {
            dirty = true;
            continue;
          };
          let role = msg_obj
            .get("role")
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| *s == "user" || *s == "assistant")
            .unwrap_or("assistant")
            .to_string();
          let msg_id = msg_obj
            .get("id")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| Uuid::new_v4().hyphenated().to_string());
          let sender = msg_obj
            .get("sender")
            .filter(|v| !v.is_null())
            .and_then(parse_key_or_legacy_muse);
          let sender_name = msg_obj
            .get("senderName")
            .or_else(|| msg_obj.get("sender_name"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
          let content = msg_obj
            .get("content")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
          let msg_created = msg_obj
            .get("createdAtMs")
            .or_else(|| msg_obj.get("created_at_ms"))
            .and_then(|v| v.as_u64())
            .unwrap_or(created_at_ms);
          let raw_status = msg_obj
            .get("status")
            .and_then(|v| serde_json::from_value::<GroupReplyStatus>(v.clone()).ok())
            .unwrap_or(GroupReplyStatus::Done);
          let mut error = msg_obj
            .get("error")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty());
          let status = match raw_status {
            GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming => {
              dirty = true;
              if content.trim().is_empty() {
                error.get_or_insert_with(|| "上次应用退出时未完成生成".to_string());
                GroupReplyStatus::Error
              } else {
                GroupReplyStatus::Done
              }
            }
            other => other,
          };
          let mut targets = Vec::new();
          if let Some(t_arr) = msg_obj.get("targets").and_then(|v| v.as_array()) {
            for tv in t_arr {
              if let Some(k) = parse_key_or_legacy_muse(tv) {
                if !targets.contains(&k) {
                  targets.push(k);
                }
              }
            }
          }
          let stage_label = msg_obj
            .get("stageLabel")
            .or_else(|| msg_obj.get("stage_label"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
          let hop_depth = msg_obj
            .get("hopDepth")
            .or_else(|| msg_obj.get("hop_depth"))
            .and_then(|v| v.as_u64())
            .map(|n| n.min(8) as u8)
            .unwrap_or(0);
          let auto_routed_channel = msg_obj
            .get("autoRoutedChannel")
            .or_else(|| msg_obj.get("auto_routed_channel"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
          let pending_approval = msg_obj
            .get("pendingApproval")
            .or_else(|| msg_obj.get("pending_approval"))
            .and_then(|v| serde_json::from_value::<DirectApprovalRequest>(v.clone()).ok());
          // 存盘侧是 serde 整表序列化，媒体一直在文件里；旧加载硬编码空数组，
          // 重启即丢（且下一次落盘把文件里的也抹掉）。这里正常读回并套体积上限，
          // 缺字段的旧数据默认为空。
          let mut raw_media = Vec::new();
          if let Some(m_arr) = msg_obj.get("media").and_then(|v| v.as_array()) {
            for m_val in m_arr {
              let Some(m_obj) = m_val.as_object() else {
                dirty = true;
                continue;
              };
              raw_media.push(GroupMediaAttachment {
                kind: m_obj
                  .get("kind")
                  .and_then(|v| v.as_str())
                  .unwrap_or("")
                  .to_string(),
                url: m_obj
                  .get("url")
                  .and_then(|v| v.as_str())
                  .unwrap_or("")
                  .to_string(),
                mime_type: m_obj
                  .get("mimeType")
                  .or_else(|| m_obj.get("mime_type"))
                  .and_then(|v| v.as_str())
                  .map(ToString::to_string),
                name: m_obj
                  .get("name")
                  .and_then(|v| v.as_str())
                  .map(ToString::to_string),
              });
            }
          }
          let raw_media_len = raw_media.len();
          let media = sanitize_group_media(raw_media);
          if media.len() != raw_media_len {
            dirty = true;
          }
          let msg_updated = msg_obj
            .get("updatedAtMs")
            .or_else(|| msg_obj.get("updated_at_ms"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
          // 引用快照同媒体一样要正常读回（存盘侧整表序列化，硬编码
          // None 会重启即丢并在下一次落盘抹掉文件里的）。快照清洗后
          // 为空则连 id 一起丢，不留指着空气的引用。
          let reply_quote = msg_obj
            .get("replyQuote")
            .or_else(|| msg_obj.get("reply_quote"))
            .and_then(|v| serde_json::from_value::<GroupReplyQuote>(v.clone()).ok())
            .and_then(crate::group_context::sanitize_reply_quote);
          let reply_to_id = if reply_quote.is_some() {
            msg_obj
              .get("replyToId")
              .or_else(|| msg_obj.get("reply_to_id"))
              .and_then(|v| v.as_str())
              .map(|s| s.trim().to_string())
              .filter(|s| !s.is_empty() && s.chars().count() <= 80)
          } else {
            None
          };
          // 附件元数据同样要正常读回（本体在 media_cache，这里只有
          // 元数据）；逐条容错 + 同步导入共用的清洗，媒体体积预算
          // 不碰它。缺字段的旧数据默认为空。
          let mut raw_attachments = Vec::new();
          if let Some(a_arr) = msg_obj.get("attachments").and_then(|v| v.as_array()) {
            for a_val in a_arr {
              match serde_json::from_value::<GroupUserAttachment>(a_val.clone()) {
                Ok(att) => raw_attachments.push(att),
                Err(_) => dirty = true,
              }
            }
          }
          let raw_attachments_len = raw_attachments.len();
          let attachments = if role == "user" {
            crate::group_attachments::sanitize_group_user_attachments(raw_attachments)
          } else {
            Vec::new()
          };
          if attachments.len() != raw_attachments_len {
            dirty = true;
          }
          let status = if status == GroupReplyStatus::WaitingApproval && pending_approval.is_none()
          {
            dirty = true;
            error.get_or_insert_with(|| "上次授权请求状态不完整".to_string());
            GroupReplyStatus::Error
          } else {
            status
          };
          messages.push(GroupChatMessage {
            id: msg_id,
            role,
            sender,
            sender_name,
            content,
            created_at_ms: msg_created,
            status,
            targets,
            error,
            stage_label,
            hop_depth,
            auto_routed_channel,
            media,
            pending_approval,
            updated_at_ms: msg_updated,
            reply_to_id,
            reply_quote,
            attachments,
          });
        }
      }
      if messages.len() > 120 {
        let excess = messages.len() - 120;
        messages.drain(..excess);
        dirty = true;
      }

      let shared_context: String = item_obj
        .get("sharedContext")
        .or_else(|| item_obj.get("shared_context"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().chars().take(8000).collect())
        .unwrap_or_default();

      let mut shared_skills = Vec::new();
      let mut seen_skill_ids = HashSet::new();
      if let Some(sk_arr) = item_obj
        .get("sharedSkills")
        .or_else(|| item_obj.get("shared_skills"))
        .and_then(|v| v.as_array())
      {
        for sk_val in sk_arr {
          if shared_skills.len() >= 30 {
            dirty = true;
            break;
          }
          let Some(sk_obj) = sk_val.as_object() else {
            dirty = true;
            continue;
          };
          let sk_name: String = sk_obj
            .get("name")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().chars().take(40).collect())
            .unwrap_or_default();
          let sk_content: String = sk_obj
            .get("content")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().chars().take(2000).collect())
            .unwrap_or_default();
          if sk_name.is_empty() || sk_content.is_empty() {
            dirty = true;
            continue;
          }
          let sk_desc: String = sk_obj
            .get("description")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().chars().take(120).collect())
            .unwrap_or_default();
          let sk_enabled = sk_obj
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
          let raw_sk_id = sk_obj
            .get("id")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
          let sk_id = match raw_sk_id {
            Some(existing) if !seen_skill_ids.contains(&existing) => existing,
            _ => {
              dirty = true;
              Uuid::new_v4().hyphenated().to_string()
            }
          };
          seen_skill_ids.insert(sk_id.clone());
          shared_skills.push(GroupSharedSkill {
            id: sk_id,
            name: sk_name,
            description: sk_desc,
            content: sk_content,
            enabled: sk_enabled,
          });
        }
      }

      let mut member_roles = Vec::new();
      if let Some(r_arr) = item_obj
        .get("memberRoles")
        .or_else(|| item_obj.get("member_roles"))
        .and_then(|v| v.as_array())
      {
        for r_val in r_arr {
          let Some(r_obj) = r_val.as_object() else {
            dirty = true;
            continue;
          };
          let Some(m_key) = r_obj.get("member").and_then(parse_key_or_legacy_muse) else {
            dirty = true;
            continue;
          };
          if !members.contains(&m_key)
            || member_roles
              .iter()
              .any(|mr: &GroupMemberRole| mr.member == m_key)
          {
            dirty = true;
            continue;
          }
          let role_str: String = r_obj
            .get("role")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().chars().take(120).collect())
            .unwrap_or_default();
          if !role_str.is_empty() {
            member_roles.push(GroupMemberRole {
              member: m_key,
              role: role_str,
            });
          }
        }
      }

      let workflow_mode = item_obj
        .get("workflowMode")
        .or_else(|| item_obj.get("workflow_mode"))
        .and_then(|v| serde_json::from_value::<GroupWorkflowMode>(v.clone()).ok())
        .unwrap_or_default();
      let max_relay_hops = item_obj
        .get("maxRelayHops")
        .or_else(|| item_obj.get("max_relay_hops"))
        .and_then(|v| v.as_u64())
        .map(|n| n.clamp(1, 3) as u8)
        .unwrap_or_else(default_relay_hops);

      let mut thread_bindings = Vec::new();
      if let Some(tb_arr) = item_obj
        .get("threadBindings")
        .or_else(|| item_obj.get("thread_bindings"))
        .and_then(|v| v.as_array())
      {
        for tb_val in tb_arr {
          let Some(tb_obj) = tb_val.as_object() else {
            dirty = true;
            continue;
          };
          let Some(m_key) = tb_obj.get("member").and_then(parse_key_or_legacy_muse) else {
            dirty = true;
            continue;
          };
          let thread_url = tb_obj
            .get("threadUrl")
            .or_else(|| tb_obj.get("thread_url"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            // muse://session/<id> 是 Muse 群聊专属会话绑定
            // （issue #37），不是网页 URL，加载/合并时不能滤掉。
            .filter(|s| {
              s.starts_with("https://")
                || s.starts_with("http://")
                || (s.starts_with("muse://session/") && s.len() > "muse://session/".len())
                || (s.starts_with("muse://session-reset/")
                  && s.len() > "muse://session-reset/".len())
            })
            .unwrap_or_default();
          if thread_url.is_empty()
            || !members.contains(&m_key)
            || thread_bindings
              .iter()
              .any(|tb: &GroupThreadBinding| tb.member == m_key)
          {
            dirty = true;
            continue;
          }
          let updated_at_ms = tb_obj
            .get("updatedAtMs")
            .or_else(|| tb_obj.get("updated_at_ms"))
            .and_then(|v| v.as_u64())
            .unwrap_or_else(now_ms);
          thread_bindings.push(GroupThreadBinding {
            member: m_key,
            thread_url,
            updated_at_ms,
          });
        }
      }

      if let Some(mm) = item_obj
        .get("memberModels")
        .or_else(|| item_obj.get("member_models"))
      {
        if mm.as_array().is_some_and(|a| !a.is_empty()) {
          dirty = true;
        }
      }

      let metadata_updated_at_ms = item_obj
        .get("metadataUpdatedAtMs")
        .or_else(|| item_obj.get("metadata_updated_at_ms"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
      let messages_cleared_at_ms = item_obj
        .get("messagesClearedAtMs")
        .or_else(|| item_obj.get("messages_cleared_at_ms"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
      let mutual_view_enabled = item_obj
        .get("mutualViewEnabled")
        .or_else(|| item_obj.get("mutual_view_enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
      // 投递集合先粗读，群组装完后统一修剪（成员/消息口径以定版为准）。
      let mut member_deliveries = Vec::new();
      if let Some(d_arr) = item_obj
        .get("memberDeliveries")
        .or_else(|| item_obj.get("member_deliveries"))
        .and_then(|v| v.as_array())
      {
        for d_val in d_arr {
          let Some(d_obj) = d_val.as_object() else {
            dirty = true;
            continue;
          };
          let Some(m_key) = d_obj.get("member").and_then(parse_key_or_legacy_muse) else {
            dirty = true;
            continue;
          };
          let message_ids = d_obj
            .get("messageIds")
            .or_else(|| d_obj.get("message_ids"))
            .and_then(|v| v.as_array())
            .map(|arr| {
              arr
                .iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && s.chars().count() <= 80)
                .take(240)
                .collect::<Vec<_>>()
            })
            .unwrap_or_default();
          member_deliveries.push(GroupMemberDelivery {
            member: m_key,
            message_ids,
          });
        }
      }

      group_chats.push(GroupChatRecord {
        id,
        name,
        members,
        created_at_ms,
        messages,
        shared_context,
        shared_skills,
        member_roles,
        workflow_mode,
        max_relay_hops,
        thread_bindings,
        metadata_updated_at_ms,
        messages_cleared_at_ms,
        mutual_view_enabled,
        member_deliveries,
      });
    }
  }

  for group in &mut group_chats {
    let before = group.member_deliveries.clone();
    crate::group_context::prune_member_deliveries(group);
    if group.member_deliveries != before {
      dirty = true;
    }
  }
  if enforce_group_media_budget(&mut group_chats) {
    dirty = true;
  }

  // 新文件写 directChats；旧文件沿用 cueDirectChats 键（其中也存 Muse/Hark 会话）。
  let mut direct_chats = root
    .get("directChats")
    .or_else(|| root.get("direct_chats"))
    .or_else(|| root.get("cueDirectChats"))
    .or_else(|| root.get("cue_direct_chats"))
    .and_then(|v| serde_json::from_value::<Vec<DirectChatRecord>>(v.clone()).ok())
    .unwrap_or_default();
  direct_chats.retain(|chat| {
    // provider_id 缺失是旧版已下线平台单聊的标记：原样保留供
    // 回滚，当前版本不渲染、不发送。
    let Some(target_pid) = chat.provider_id.clone() else {
      return true;
    };
    let keep = if target_pid.is_dormant() {
      // 休眠账号单聊保留（账号记录缺失也保留，与同步合并一致）。
      true
    } else if target_pid.is_external() {
      external_agents.iter().any(|e| {
        e.account_key()
          == AccountKey {
            provider_id: target_pid.clone(),
            uuid: chat.account_uuid.clone(),
          }
      })
    } else {
      accounts
        .iter()
        .any(|a| a.provider_id == target_pid && a.uuid == chat.account_uuid)
    };
    if !keep {
      dirty = true;
    }
    keep
  });
  for chat in &mut direct_chats {
    for msg in &mut chat.messages {
      // attachments 是群聊字段；单聊里出现只可能是外来数据，不让它
      // 引用群附件缓存。
      if !msg.attachments.is_empty() {
        msg.attachments.clear();
        dirty = true;
      }
      if matches!(
        msg.status,
        GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming
      ) {
        dirty = true;
        if msg.content.trim().is_empty() {
          msg
            .error
            .get_or_insert_with(|| "上次应用退出时未完成生成".to_string());
          msg.status = GroupReplyStatus::Error;
        } else {
          msg.status = GroupReplyStatus::Done;
        }
      } else if msg.status == GroupReplyStatus::WaitingApproval && msg.pending_approval.is_none() {
        dirty = true;
        msg
          .error
          .get_or_insert_with(|| "上次授权请求状态不完整".to_string());
        msg.status = GroupReplyStatus::Error;
      }
    }
    if chat.messages.len() > 80 {
      let excess = chat.messages.len() - 80;
      chat.messages.drain(..excess);
      dirty = true;
    }
  }

  let raw_tombstones = root
    .get("deletedGroupTombstones")
    .or_else(|| root.get("deleted_group_tombstones"))
    .and_then(|v| serde_json::from_value::<Vec<GroupDeletionTombstone>>(v.clone()).ok())
    .unwrap_or_default();
  let deleted_group_tombstones = sanitize_group_tombstones(raw_tombstones.clone(), now_ms());
  if deleted_group_tombstones != raw_tombstones {
    dirty = true;
  }

  // 逐元素容错：一个畸形池只丢它自己，不能整组消失。悬空绑定保留，
  // 解析层 fail-closed + UI 明示，绝不静默改直连。
  let mut proxy_pools: Vec<ProxyPool> = Vec::new();
  if let Some(arr) = root
    .get("proxyPools")
    .or_else(|| root.get("proxy_pools"))
    .and_then(|v| v.as_array())
  {
    for item in arr {
      match serde_json::from_value::<ProxyPool>(item.clone()) {
        Ok(pool)
          if !pool.id.trim().is_empty()
            && !proxy_pools.iter().any(|p: &ProxyPool| p.id == pool.id) =>
        {
          proxy_pools.push(pool)
        }
        _ => dirty = true,
      }
    }
  }
  let parse_list = |key: &str| {
    root
      .get(key)
      .and_then(|v| v.as_array())
      .cloned()
      .unwrap_or_default()
  };
  let proxy_node_health = parse_list("proxyNodeHealth")
    .iter()
    .filter_map(|i| serde_json::from_value::<ProxyNodeHealth>(i.clone()).ok())
    // 旧全局记录无平台归属：丢弃后启动重探，不当任何平台的健康。
    .filter(|h| h.provider_id.as_ref().is_some_and(|p| p.is_builtin()))
    .collect::<Vec<_>>();
  let deleted_proxy_pool_tombstones = parse_list("deletedProxyPoolTombstones")
    .iter()
    .filter_map(|i| serde_json::from_value::<ProxyPoolTombstone>(i.clone()).ok())
    .collect::<Vec<_>>();
  // 共用历史逐元素容错 + 清洗封顶；清洗改动了内容就标 dirty 回写。
  let raw_share_history: Vec<ProxyShareHistoryEntry> = parse_list("proxyShareHistory")
    .iter()
    .filter_map(|i| serde_json::from_value::<ProxyShareHistoryEntry>(i.clone()).ok())
    .collect();
  let proxy_share_history = sanitize_proxy_share_history(raw_share_history.clone(), now_ms());
  if proxy_share_history != raw_share_history {
    dirty = true;
  }

  Ok((
    AccountsStoreFile {
      version: STORE_VERSION,
      accounts,
      last_committed,
      pending_cleanup,
      group_chats,
      deleted_group_tombstones,
      external_agents,
      direct_chats,
      proxy_pools,
      proxy_node_health,
      deleted_proxy_pool_tombstones,
      proxy_share_history,
      settings,
    },
    dirty,
  ))
}

pub fn save_store_atomic(path: &Path, store: &AccountsStoreFile) -> Result<(), String> {
  if let Some(parent) = path.parent() {
    fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败: {e}"))?;
  }
  let bytes = serde_json::to_vec_pretty(store).map_err(|e| format!("序列化配置失败: {e}"))?;
  // 状态无变化不落盘（上游 v0.9.10 治理）：序列化结果与磁盘
  // 现有内容逐字节相同就跳过写盘+fsync，也不推进
  // STORE_SAVE_GENERATION——否则无变化的保存会被 WebDAV
  // watcher 当成本地变更，再触发一轮自动推送组包/加密。
  // 读不到现有文件（首写/被删）照常写。
  if fs::read(path).is_ok_and(|existing| existing == bytes) {
    return Ok(());
  }
  let tmp_name = format!(".accounts.json.tmp.{}", Uuid::new_v4().simple());
  let tmp_path = path.with_file_name(tmp_name);

  {
    let mut file = File::create(&tmp_path).map_err(|e| format!("创建临时配置文件失败: {e}"))?;
    file
      .write_all(&bytes)
      .map_err(|e| format!("写入临时配置文件失败: {e}"))?;
    file
      .sync_all()
      .map_err(|e| format!("同步临时配置文件失败: {e}"))?;
  }

  fs::rename(&tmp_path, path).map_err(|e| {
    let _ = fs::remove_file(&tmp_path);
    format!("原子替换 accounts.json 失败: {e}")
  })?;
  STORE_SAVE_GENERATION.fetch_add(1, Ordering::SeqCst);
  Ok(())
}

pub fn load_or_migrate_store(path: &Path) -> LoadedAccountsStore {
  if !path.exists() {
    return LoadedAccountsStore {
      store: AccountsStoreFile::default(),
      conflicts: Vec::new(),
      startup_notice: None,
    };
  }

  let raw = match fs::read_to_string(path) {
    Ok(content) => content,
    Err(err) => {
      return LoadedAccountsStore {
        store: AccountsStoreFile::default(),
        conflicts: Vec::new(),
        startup_notice: Some(format!("读取 accounts.json 失败，已回退管理页: {err}")),
      };
    }
  };

  let parsed: Value = match serde_json::from_str(&raw) {
    Ok(v) => v,
    Err(_) => {
      return LoadedAccountsStore {
        store: AccountsStoreFile::default(),
        conflicts: Vec::new(),
        startup_notice: Some("本地 accounts.json 配置损坏，已回退管理页".to_string()),
      };
    }
  };

  let (mut store, migrated) = match migrate_from_value(parsed) {
    Ok(res) => res,
    Err(reason) => {
      return LoadedAccountsStore {
        store: AccountsStoreFile::default(),
        conflicts: Vec::new(),
        startup_notice: Some(format!("解析 accounts.json 失败（{reason}），已回退管理页")),
      };
    }
  };

  let conflicts = detect_conflicts(&store.accounts);
  if !conflicts.is_empty() {
    store.last_committed = None;
    return LoadedAccountsStore {
      store,
      conflicts,
      startup_notice: Some("检测到账号 UUID 归属冲突，已停留在管理页等待处理".to_string()),
    };
  }

  if migrated {
    if let Err(err) = save_store_atomic(path, &store) {
      return LoadedAccountsStore {
        store,
        conflicts: Vec::new(),
        startup_notice: Some(format!("旧版 Muse 配置原子迁移写盘失败: {err}")),
      };
    }
  }

  LoadedAccountsStore {
    store,
    conflicts: Vec::new(),
    startup_notice: None,
  }
}

#[cfg(test)]
mod tests {
  use super::{
    enforce_group_media_budget, fs, migrate_from_value, migrate_max_warm_desktop_views, now_ms,
    sanitize_group_media, sanitize_group_tombstones, save_store_atomic, AccountsStoreFile,
    AppSettings, GroupChatRecord, GroupDeletionTombstone, GroupMediaAttachment, Uuid, WebDavConfig,
  };
  use serde_json::json;

  #[test]
  fn migrate_proxy_url_accepts_camel_snake_and_malformed_types() {
    let raw = json!({
      "version": 2,
      "accounts": [
        {
          "providerId": "muse",
          "uuid": "00000000-0000-4000-8000-000000000001",
          "alias": "camel",
          "proxyUrl": " http://127.0.0.1:7890 "
        },
        {
          "providerId": "muse",
          "uuid": "00000000-0000-4000-8000-000000000002",
          "alias": "snake",
          "proxy_url": "http://127.0.0.1:8888"
        },
        {
          "providerId": "muse",
          "uuid": "00000000-0000-4000-8000-000000000003",
          "alias": "null_and_empty",
          "proxyUrl": null,
          "proxy_url": "   "
        },
        {
          "providerId": "muse",
          "uuid": "00000000-0000-4000-8000-000000000004",
          "alias": "bad_type",
          "proxyUrl": 12345
        }
      ]
    });

    let (store, _) = migrate_from_value(raw).expect("migrate should tolerate malformed proxyUrl");
    assert_eq!(store.accounts.len(), 4);
    assert_eq!(
      store.accounts[0].proxy_url.as_deref(),
      Some("http://127.0.0.1:7890")
    );
    assert_eq!(
      store.accounts[1].proxy_url.as_deref(),
      Some("http://127.0.0.1:8888")
    );
    assert_eq!(store.accounts[2].proxy_url, None);
    assert_eq!(store.accounts[3].proxy_url, None);
    assert!(store.settings.minimize_to_tray);
    assert!(store.settings.account_hotkeys_enabled); // 旧数据无字段默认开
    assert!(!store.settings.global_shortcut.is_empty());
  }

  #[test]
  fn migrate_muse_mp4_custom_avatar_survives_reload() {
    let mp4 = "data:video/mp4;base64,AAAA";
    let raw = json!({
      "version": 2,
      "accounts": [
        {
          "providerId": "muse",
          "uuid": "00000000-0000-4000-8000-000000000005",
          "alias": "muse_mp4",
          "customAvatarUrl": mp4
        },
        {
          "providerId": "hark",
          "uuid": "00000000-0000-4000-8000-000000000006",
          "alias": "hark_mp4",
          "customAvatarUrl": mp4
        }
      ]
    });

    let (store, _) = migrate_from_value(raw).expect("migrate custom avatar should succeed");
    assert_eq!(store.accounts[0].custom_avatar_url.as_deref(), Some(mp4));
    assert_eq!(store.accounts[1].custom_avatar_url, None);
    // 旧数据无静态头像字段：默认空、不崩
    assert_eq!(store.accounts[0].custom_still_avatar_url, None);
    assert_eq!(store.accounts[0].custom_still_avatar_updated_at_ms, 0);
  }

  #[test]
  fn migrate_custom_still_avatar_survives_reload() {
    let still = "data:image/jpeg;base64,AAAA";
    let raw = json!({
      "version": 2,
      "accounts": [
        {
          "providerId": "muse",
          "uuid": "00000000-0000-4000-8000-000000000007",
          "alias": "muse_still",
          "customStillAvatarUrl": still,
          "customStillAvatarUpdatedAtMs": 12345
        },
        {
          "providerId": "muse",
          "uuid": "00000000-0000-4000-8000-000000000008",
          "alias": "muse_still_bad",
          "customStillAvatarUrl": "https://example.com/a.png"
        }
      ]
    });
    let (store, _) = migrate_from_value(raw).expect("migrate still avatar should succeed");
    assert_eq!(
      store.accounts[0].custom_still_avatar_url.as_deref(),
      Some(still)
    );
    assert_eq!(store.accounts[0].custom_still_avatar_updated_at_ms, 12345);
    // 外链不认，只收图片 data URL
    assert_eq!(store.accounts[1].custom_still_avatar_url, None);
    // 序列化回 camelCase 且不进 preserved_extra 重复
    let value = serde_json::to_value(&store.accounts[0]).unwrap();
    assert_eq!(value["customStillAvatarUrl"], still);
    assert_eq!(value["customStillAvatarUpdatedAtMs"], 12345);
  }

  #[test]
  fn migrate_custom_providers_settings_and_keeps_dormant_accounts() {
    let raw = json!({
      "version": 2,
      "customProviders": [
        {
          "id": "custom-abcd1234",
          "name": "Gemini",
          "entryUrl": "https://gemini.google.com/"
        }
      ],
      "lastCommitted": {
        "providerId": "custom-abcd1234",
        "uuid": "00000000-0000-4000-8000-000000000010"
      },
      "settings": {
        "minimizeToTray": false,
        "globalShortcut": "Alt+Space",
        "accountHotkeysEnabled": false
      },
      "accounts": [
        {
          "providerId": "muse",
          "uuid": "00000000-0000-4000-8000-000000000001",
          "alias": "m1"
        },
        {
          "providerId": "custom-abcd1234",
          "uuid": "00000000-0000-4000-8000-000000000010",
          "alias": "gemini1"
        },
        {
          "providerId": "custom-deleted99",
          "uuid": "00000000-0000-4000-8000-000000000011",
          "alias": "orphan"
        }
      ]
    });

    let (store, dirty) =
      migrate_from_value(raw).expect("legacy custom provider store should migrate cleanly");
    assert!(dirty);
    // 未知/custom 平台账号保留为休眠记录，不删除；lastCommitted 同样保留。
    assert_eq!(store.accounts.len(), 3);
    assert_eq!(store.accounts[0].alias, "m1");
    assert!(store.accounts[1].provider_id.is_dormant());
    assert!(store.accounts[2].provider_id.is_dormant());
    assert_eq!(
      store
        .last_committed
        .as_ref()
        .map(|k| k.provider_id.as_str()),
      Some("custom-abcd1234")
    );
    assert!(!store.settings.minimize_to_tray);
    assert_eq!(store.settings.global_shortcut, "Alt+Space");
    assert!(!store.settings.account_hotkeys_enabled);
    assert!(
      store.settings.muse_page_state_log_enabled,
      "旧数据无页面状态日志字段时默认开"
    );
  }

  #[test]
  fn page_state_log_setting_round_trips() {
    // 手动迁移路径必须读回显式关闭，否则重启又默认开。
    let raw = json!({
      "version": 2,
      "settings": { "musePageStateLogEnabled": false },
      "accounts": []
    });
    let (store, _) = migrate_from_value(raw).expect("migrate should succeed");
    assert!(!store.settings.muse_page_state_log_enabled);
    let serialized = serde_json::to_value(&store.settings).unwrap();
    assert_eq!(serialized["musePageStateLogEnabled"], false);
    assert!(super::AppSettings::default().muse_page_state_log_enabled);
  }

  #[test]
  fn migrate_cookie_expiry_supports_camel_snake_and_clears_logged_out() {
    let raw = json!({
      "version": 2,
      "accounts": [
        {
          "providerId": "muse",
          "uuid": "00000000-0000-4000-8000-000000000021",
          "alias": "auth_camel",
          "authState": "authenticated",
          "cookieExpiresAtMs": 1800000000000u64,
          "cookieSessionOnly": false
        },
        {
          "providerId": "muse",
          "uuid": "00000000-0000-4000-8000-000000000022",
          "alias": "session_snake",
          "auth_state": "authenticated",
          "cookie_session_only": true
        },
        {
          "providerId": "muse",
          "uuid": "00000000-0000-4000-8000-000000000023",
          "alias": "logged_out_cleared",
          "authState": "logged_out",
          "cookieExpiresAtMs": 1800000000000u64,
          "cookieSessionOnly": true
        }
      ]
    });

    let (store, _) = migrate_from_value(raw).expect("migrate cookie expiry should succeed");
    assert_eq!(store.accounts.len(), 3);
    assert_eq!(
      store.accounts[0].cookie_expires_at_ms,
      Some(1_800_000_000_000)
    );
    assert!(!store.accounts[0].cookie_session_only);
    assert_eq!(store.accounts[1].cookie_expires_at_ms, None);
    assert!(store.accounts[1].cookie_session_only);
    assert_eq!(store.accounts[2].cookie_expires_at_ms, None);
    assert!(!store.accounts[2].cookie_session_only);
  }

  #[test]
  fn migrate_group_chats_prunes_orphans_and_recovers_inflight_messages() {
    use super::GroupReplyStatus;

    let raw = json!({
      "version": 2,
      "accounts": [
        {
          "providerId": "muse",
          "uuid": "00000000-0000-4000-8000-000000000031",
          "alias": "m1",
          "authState": "authenticated"
        }
      ],
      "groupChats": [
        {
          "id": "g1",
          "name": "研究群",
          "members": [
            { "providerId": "muse", "uuid": "00000000-0000-4000-8000-000000000031" },
            { "providerId": "muse", "uuid": "00000000-0000-4000-8000-000000000031" },
            { "providerId": "hark", "uuid": "00000000-0000-4000-8000-000000000099" }
          ],
          "sharedContext": "  使用简体中文回答  ",
          "sharedSkills": [
            {
              "id": "sk1",
              "name": "严谨校验",
              "description": "检查边界条件",
              "content": "给出结论前说明前置条件",
              "enabled": true
            }
          ],
          "memberRoles": [
            {
              "member": { "providerId": "muse", "uuid": "00000000-0000-4000-8000-000000000031" },
              "role": "主架构师"
            },
            {
              "member": { "providerId": "hark", "uuid": "00000000-0000-4000-8000-000000000099" },
              "role": "已移除成员角色"
            }
          ],
          "messages": [
            {
              "id": "m_stream_partial",
              "role": "assistant",
              "senderName": "m1",
              "content": "partial reply",
              "status": "streaming"
            },
            {
              "id": "m_sending_empty",
              "role": "assistant",
              "senderName": "m1",
              "content": "",
              "status": "sending"
            },
            {
              "id": "m_queued_empty",
              "role": "assistant",
              "senderName": "m1",
              "content": "",
              "status": "queued"
            }
          ]
        }
      ]
    });

    let (store, dirty) = migrate_from_value(raw).expect("migrate groupChats should succeed");
    assert!(dirty);
    assert_eq!(store.group_chats.len(), 1);
    let g = &store.group_chats[0];
    assert_eq!(g.members.len(), 1);
    assert_eq!(g.members[0].uuid, "00000000-0000-4000-8000-000000000031");
    assert_eq!(g.shared_context, "使用简体中文回答");
    assert_eq!(g.shared_skills.len(), 1);
    assert_eq!(g.shared_skills[0].name, "严谨校验");
    assert_eq!(g.member_roles.len(), 1);
    assert_eq!(g.member_roles[0].role, "主架构师");
    assert_eq!(g.messages.len(), 3);
    assert_eq!(g.messages[0].status, GroupReplyStatus::Done);
    assert_eq!(g.messages[1].status, GroupReplyStatus::Error);
    assert!(g.messages[1].error.is_some());
    assert_eq!(g.messages[2].status, GroupReplyStatus::Error);
  }

  #[test]
  fn migrate_external_agents_workflow_and_thread_bindings_roundtrip() {
    use super::{ExternalAgentKind, GroupWorkflowMode};

    let raw = json!({
      "version": 2,
      "accounts": [
        {
          "providerId": "muse",
          "uuid": "00000000-0000-4000-8000-000000000041",
          "alias": "m1",
          "authState": "authenticated"
        }
      ],
      "externalAgents": [
        {
          "id": "00000000-0000-4000-8000-000000000051",
          "kind": "openai_api",
          "name": "DeepSeek-R",
          "baseUrl": "https://api.deepseek.com/v1",
          "apiKey": "sk-test",
          "model": "deepseek-chat"
        },
        {
          "id": "00000000-0000-4000-8000-000000000052",
          "kind": "local_cli",
          "name": "ClaudeCLI",
          "command": "claude",
          "args": ["-p"],
          "workdir": "/tmp"
        },
        {
          "id": "invalid-id",
          "kind": "local_cli",
          "name": "BadAgent"
        }
      ],
      "groupChats": [
        {
          "id": "g_hybrid",
          "name": "混合协同群",
          "members": [
            { "providerId": "muse", "uuid": "00000000-0000-4000-8000-000000000041" },
            { "providerId": "api", "uuid": "00000000-0000-4000-8000-000000000051" },
            { "providerId": "cli", "uuid": "00000000-0000-4000-8000-000000000052" }
          ],
          "workflowMode": "review",
          "maxRelayHops": 9,
          "threadBindings": [
            {
              "member": { "providerId": "muse", "uuid": "00000000-0000-4000-8000-000000000041" },
              "threadUrl": "https://muse.ai/c/thread-123",
              "updatedAtMs": 12345
            },
            {
              "member": { "providerId": "hark", "uuid": "00000000-0000-4000-8000-000000000099" },
              "threadUrl": "https://app.hark.com/chat"
            }
          ],
          "messages": [
            {
              "id": "m1",
              "role": "assistant",
              "sender": { "providerId": "api", "uuid": "00000000-0000-4000-8000-000000000051" },
              "senderName": "DeepSeek-R",
              "content": "review ok",
              "stageLabel": "交叉评审",
              "hopDepth": 1
            }
          ]
        }
      ]
    });

    let (store, dirty) = migrate_from_value(raw).expect("migrate hybrid store should succeed");
    assert!(dirty);
    assert_eq!(store.external_agents.len(), 2);
    assert_eq!(store.external_agents[0].kind, ExternalAgentKind::OpenaiApi);
    assert_eq!(store.external_agents[1].kind, ExternalAgentKind::LocalCli);
    assert_eq!(store.group_chats.len(), 1);
    let g = &store.group_chats[0];
    assert_eq!(g.members.len(), 3);
    assert_eq!(g.workflow_mode, GroupWorkflowMode::Review);
    assert_eq!(g.max_relay_hops, 3);
    assert_eq!(g.thread_bindings.len(), 1);
    assert_eq!(
      g.thread_bindings[0].thread_url,
      "https://muse.ai/c/thread-123"
    );
    assert_eq!(g.messages[0].stage_label.as_deref(), Some("交叉评审"));
    assert_eq!(g.messages[0].hop_depth, 1);

    let reserialized = serde_json::to_value(&store).expect("serialize store");
    let (roundtrip, dirty2) = migrate_from_value(reserialized).expect("roundtrip migrate");
    assert!(!dirty2);
    assert_eq!(roundtrip.external_agents, store.external_agents);
    assert_eq!(
      roundtrip.group_chats[0].workflow_mode,
      GroupWorkflowMode::Review
    );
    assert_eq!(roundtrip.group_chats[0].thread_bindings, g.thread_bindings);
    assert!(!roundtrip.settings.auto_approve);

    let with_auto = serde_json::json!({
      "version": 1,
      "accounts": [],
      "settings": { "minimizeToTray": false, "autoApprove": true }
    });
    let (migrated_auto, _) =
      migrate_from_value(with_auto).expect("migrate settings with autoApprove");
    assert!(!migrated_auto.settings.minimize_to_tray);
    assert!(migrated_auto.settings.auto_approve);
  }

  #[test]
  fn migrate_lightweight_chat_and_multi_provider_direct_chats() {
    let raw = json!({
      "version": 2,
      "accounts": [
        {
          "providerId": "cue",
          "uuid": "00000000-0000-4000-8000-000000000061",
          "alias": "c1",
          "authState": "authenticated"
        },
        {
          "providerId": "hark",
          "uuid": "00000000-0000-4000-8000-000000000062",
          "alias": "h1",
          "authState": "authenticated",
          "lightweightChat": true
        },
        {
          "providerId": "muse",
          "uuid": "00000000-0000-4000-8000-000000000063",
          "alias": "m1",
          "authState": "authenticated",
          "lightweight_chat": true
        }
      ],
      "cueDirectChats": [
        {
          "accountUuid": "00000000-0000-4000-8000-000000000061",
          "messages": []
        },
        {
          "providerId": "hark",
          "accountUuid": "00000000-0000-4000-8000-000000000062",
          "threadUrl": "https://app.hark.com/chat/1",
          "messages": []
        },
        {
          "providerId": "muse",
          "accountUuid": "00000000-0000-4000-8000-000000000099",
          "messages": []
        }
      ]
    });

    let (store, _) = migrate_from_value(raw).expect("migrate lightweight direct chats");
    // 已下线/已移除平台账号作为休眠记录原样保留可回滚，不丢弃。
    assert_eq!(store.accounts.len(), 3);
    assert!(store.accounts[0].provider_id.is_dormant());
    assert!(store.accounts[0].lightweight_chat);
    assert!(store.accounts[1].lightweight_chat);
    assert!(store.accounts[2].lightweight_chat);
    // 旧版单聊：无 provider 的已下线平台会话原样保留；归属不存在
    // 活跃账号的会话仍丢弃。旧键 cueDirectChats 仍被读取（其中
    // 也存 Muse/Hark 会话），新保存改写 directChats。
    assert_eq!(store.direct_chats.len(), 2);
    assert_eq!(store.direct_chats[0].provider_id, None);
    assert_eq!(
      store.direct_chats[1].provider_id,
      Some(crate::providers::ProviderId::hark())
    );
  }

  #[test]
  fn migrate_removed_provider_record_and_unknown_fields_roundtrip() {
    let raw = json!({
      "version": 2,
      "accounts": [
        {
          "providerId": "gemini",
          "uuid": "00000000-0000-4000-8000-000000000081",
          "alias": "g-old",
          "authState": "authenticated"
        },
        {
          "providerId": "gemini",
          "uuid": "00000000-0000-4000-8000-000000000082",
          "alias": "g-web",
          "authState": "authenticated",
          "geminiWebExperiment": true,
          "geminiWebExperimentUpdatedAtMs": 12345
        },
        {
          "providerId": "muse",
          "uuid": "00000000-0000-4000-8000-000000000083",
          "alias": "m1",
          "authState": "authenticated",
          "geminiWebExperiment": true,
          "geminiWebExperimentUpdatedAtMs": 999,
          "futurePlatformField": {"nested": [1, 2]}
        }
      ]
    });
    let (store, _) = migrate_from_value(raw).expect("migrate gemini web experiment");
    assert_eq!(store.accounts.len(), 3);
    // 旧数据无字段：默认关（None），lightweight 仍恒真。
    assert_eq!(store.accounts[0].gemini_web_experiment, None);
    assert_eq!(store.accounts[0].gemini_web_experiment_updated_at_ms, 0);
    assert!(store.accounts[0].lightweight_chat);
    assert_eq!(store.accounts[1].gemini_web_experiment, Some(true));
    assert_eq!(store.accounts[1].gemini_web_experiment_updated_at_ms, 12345);
    assert!(store.accounts[1].lightweight_chat);
    // 历史字段一律原样保留（功能已删、无活跃路径读它），不剥离。
    assert_eq!(store.accounts[2].gemini_web_experiment, Some(true));
    assert!(store.accounts[0].provider_id.is_dormant());
    assert!(store.accounts[1].provider_id.is_dormant());
    let reserialized = serde_json::to_value(&store).expect("serialize store");
    let (roundtrip, _) = migrate_from_value(reserialized).expect("roundtrip");
    assert_eq!(roundtrip.accounts[1].gemini_web_experiment, Some(true));
    assert_eq!(
      roundtrip.accounts[1].gemini_web_experiment_updated_at_ms,
      12345
    );
    // 未知字段经 preserved_extra 往返不丢。
    assert_eq!(
      roundtrip.accounts[2]
        .preserved_extra
        .get("futurePlatformField"),
      Some(&json!({"nested": [1, 2]}))
    );
  }

  #[test]
  fn migrate_group_media_and_sync_stamps_survive_reload() {
    let deleted_at = now_ms() - 1000;
    let raw = json!({
      "version": 2,
      "accounts": [{
        "providerId": "muse",
        "uuid": "00000000-0000-4000-8000-000000000071",
        "alias": "m1",
        "authState": "authenticated"
      }],
      "groupChats": [{
        "id": "g-media-1",
        "name": "媒体群",
        "members": [{"providerId": "muse", "uuid": "00000000-0000-4000-8000-000000000071"}],
        "createdAtMs": 100,
        "metadataUpdatedAtMs": 500,
        "messagesClearedAtMs": 50,
        "messages": [
          {
            "id": "m-old",
            "role": "assistant",
            "content": "旧版消息无媒体字段",
            "createdAtMs": 100,
            "status": "done"
          },
          {
            "id": "m-img",
            "role": "assistant",
            "content": "图来了",
            "createdAtMs": 200,
            "status": "done",
            "updatedAtMs": 300,
            "media": [
              {"kind": "image", "url": "data:image/png;base64,AAAA", "mimeType": "image/png", "name": "a.png"},
              {"kind": "video", "url": "https://example.com/v.mp4"},
              {"kind": "image", "url": "javascript:alert(1)"},
              {"kind": "image", "url": "data:image/svg+xml;base64,PHN2Zz4="}
            ]
          }
        ]
      }],
      "deletedGroupTombstones": [{"id": "g-gone", "deletedAtMs": deleted_at}]
    });

    let (store, _) = migrate_from_value(raw).expect("migrate group media");
    let group = &store.group_chats[0];
    assert_eq!(group.metadata_updated_at_ms, 500);
    assert_eq!(group.messages_cleared_at_ms, 50);
    assert!(group.messages[0].media.is_empty());
    assert_eq!(group.messages[0].updated_at_ms, 0);
    // data 图与远程视频保留，javascript:/svg data URL 被清洗掉。
    assert_eq!(group.messages[1].media.len(), 2);
    assert_eq!(group.messages[1].media[0].url, "data:image/png;base64,AAAA");
    assert_eq!(group.messages[1].media[0].name.as_deref(), Some("a.png"));
    assert_eq!(group.messages[1].media[1].url, "https://example.com/v.mp4");
    assert_eq!(group.messages[1].updated_at_ms, 300);
    assert_eq!(store.deleted_group_tombstones.len(), 1);

    // 存盘再加载一轮（重启等价）：媒体与时间戳都还在。
    let saved = serde_json::to_value(&store).expect("serialize store");
    let (reloaded, _) = migrate_from_value(saved).expect("reload store");
    assert_eq!(reloaded.group_chats[0].messages[1].media.len(), 2);
    assert_eq!(reloaded.group_chats[0].messages[1].updated_at_ms, 300);
    assert_eq!(reloaded.group_chats[0].metadata_updated_at_ms, 500);
    assert_eq!(reloaded.deleted_group_tombstones.len(), 1);
  }

  #[test]
  fn group_media_mime_corrected_by_magic_bytes() {
    use base64::Engine as _;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4];
    let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3, 4];
    let cleaned = sanitize_group_media(vec![
      // octet-stream 的真 PNG：不再当 file，URL 头与 mime 一并纠正。
      GroupMediaAttachment {
        kind: "file".to_string(),
        url: format!("data:application/octet-stream;base64,{}", b64(&png)),
        mime_type: Some("application/octet-stream".to_string()),
        name: Some("a.png".to_string()),
      },
      // 写死 image/png 的真 JPEG：以文件头为准。
      GroupMediaAttachment {
        kind: "image".to_string(),
        url: format!("data:image/png;base64,{}", b64(&jpeg)),
        mime_type: Some("image/png".to_string()),
        name: None,
      },
      // 声明 png 实为 SVG：拒收，不把脚本当图存。
      GroupMediaAttachment {
        kind: "image".to_string(),
        url: format!("data:image/png;base64,{}", b64(b"<svg xmlns=\"x\"/>")),
        mime_type: Some("image/png".to_string()),
        name: None,
      },
      // 远程链接 mime 是图片却标 file：按 mime 纠正 kind。
      GroupMediaAttachment {
        kind: "file".to_string(),
        url: "https://example.com/pic".to_string(),
        mime_type: Some("image/webp".to_string()),
        name: None,
      },
      // 远程链接 mime 占位、名字是 .mov：按扩展名纠正。
      GroupMediaAttachment {
        kind: "file".to_string(),
        url: "https://example.com/clip".to_string(),
        mime_type: Some("application/octet-stream".to_string()),
        name: Some("clip.mov".to_string()),
      },
    ]);
    assert_eq!(cleaned.len(), 4);
    assert_eq!(cleaned[0].kind, "image");
    assert!(cleaned[0].url.starts_with("data:image/png;base64,"));
    assert_eq!(cleaned[0].mime_type.as_deref(), Some("image/png"));
    assert_eq!(cleaned[1].kind, "image");
    assert!(cleaned[1].url.starts_with("data:image/jpeg;base64,"));
    assert_eq!(cleaned[1].mime_type.as_deref(), Some("image/jpeg"));
    assert_eq!(cleaned[2].kind, "image");
    assert_eq!(cleaned[2].mime_type.as_deref(), Some("image/webp"));
    assert_eq!(cleaned[3].kind, "video");
    assert_eq!(cleaned[3].mime_type.as_deref(), Some("video/quicktime"));
  }

  #[test]
  fn group_media_caps_and_total_budget_evict_oldest_data_urls() {
    let data_url = |bytes: usize| format!("data:image/png;base64,{}", "A".repeat(bytes));
    let att = |url: String| GroupMediaAttachment {
      kind: "image".to_string(),
      url,
      mime_type: None,
      name: None,
    };
    // 单条超上限丢弃；单消息总量 8MB，第二张 5MB 放不下；重复 URL 去重。
    let cleaned = sanitize_group_media(vec![
      att(data_url(5_800_000)),
      att(data_url(5_000_000)),
      att(format!("data:image/png;base64,{}", "B".repeat(5_000_000))),
      att("https://example.com/a.png".to_string()),
      att("https://example.com/a.png".to_string()),
    ]);
    assert_eq!(cleaned.len(), 2);
    assert!(cleaned[0].url.starts_with("data:image/png"));
    assert_eq!(cleaned[1].url, "https://example.com/a.png");

    // 全群总量 16MB：三张约 5.6MB 的图只留最新两张，最旧消息的远程链接保留。
    let mut group: GroupChatRecord = serde_json::from_value(json!({
      "id": "g-budget",
      "name": "预算群",
      "messages": [
        {"id": "m1", "role": "assistant", "createdAtMs": 100, "status": "done"},
        {"id": "m2", "role": "assistant", "createdAtMs": 200, "status": "done"},
        {"id": "m3", "role": "assistant", "createdAtMs": 300, "status": "done"}
      ]
    }))
    .expect("group fixture");
    group.messages[0].media = vec![
      att(data_url(5_600_000)),
      att("https://example.com/keep.png".to_string()),
    ];
    group.messages[1].media = vec![att(data_url(5_600_000))];
    group.messages[2].media = vec![att(data_url(5_600_000))];
    let mut groups = vec![group];
    assert!(enforce_group_media_budget(&mut groups));
    assert_eq!(groups[0].messages[0].media.len(), 1);
    assert_eq!(
      groups[0].messages[0].media[0].url,
      "https://example.com/keep.png"
    );
    assert_eq!(groups[0].messages[1].media.len(), 1);
    assert_eq!(groups[0].messages[2].media.len(), 1);
  }

  #[test]
  fn tombstone_sanitize_dedupes_and_drops_expired_or_future() {
    let now = 2_000_000_000_000u64;
    let day = 24 * 60 * 60 * 1000u64;
    let cleaned = sanitize_group_tombstones(
      vec![
        GroupDeletionTombstone {
          id: "g1".to_string(),
          deleted_at_ms: now - day,
        },
        GroupDeletionTombstone {
          id: "g1".to_string(),
          deleted_at_ms: now - 2 * day,
        },
        GroupDeletionTombstone {
          id: "g-expired".to_string(),
          deleted_at_ms: now - 400 * day,
        },
        GroupDeletionTombstone {
          id: "g-future".to_string(),
          deleted_at_ms: now + 30 * day,
        },
        GroupDeletionTombstone {
          id: " ".to_string(),
          deleted_at_ms: now,
        },
      ],
      now,
    );
    assert_eq!(cleaned.len(), 1);
    assert_eq!(cleaned[0].id, "g1");
    assert_eq!(cleaned[0].deleted_at_ms, now - day);
  }
  #[test]
  fn mutual_view_fields_default_on_legacy_and_survive_reload() {
    let uuid = "00000000-0000-4000-8000-000000000031";
    // 旧数据没有新字段：互看默认开、集合与引用为空。
    let legacy = json!({
      "version": 2,
      "accounts": [{"providerId": "muse", "uuid": uuid, "alias": "m1"}],
      "groupChats": [{
        "id": "g1", "name": "旧群",
        "members": [{"providerId": "muse", "uuid": uuid}],
        "messages": [{"id": "m1", "role": "user", "content": "问", "status": "done"}]
      }]
    });
    let (store, _) = migrate_from_value(legacy).expect("legacy store");
    assert!(store.group_chats[0].mutual_view_enabled);
    assert!(store.group_chats[0].member_deliveries.is_empty());
    assert!(store.group_chats[0].messages[0].reply_quote.is_none());

    // 新字段手动解析路径要正常读回（同媒体的老坑：硬编码空值会
    // 重启即丢），悬空投递 id 在加载时修剪。
    let raw = json!({
      "version": 2,
      "accounts": [{"providerId": "muse", "uuid": uuid, "alias": "m1"}],
      "groupChats": [{
        "id": "g1", "name": "新群",
        "members": [{"providerId": "muse", "uuid": uuid}],
        "mutualViewEnabled": false,
        "memberDeliveries": [{
          "member": {"providerId": "muse", "uuid": uuid},
          "messageIds": ["m1", "gone"]
        }],
        "messages": [
          {"id": "m1", "role": "assistant", "content": "答", "status": "done"},
          {"id": "m2", "role": "user", "content": "追问", "status": "done",
           "replyToId": "m1",
           "replyQuote": {"senderName": "m1", "role": "assistant", "text": "答"}}
        ]
      }]
    });
    let (store, _) = migrate_from_value(raw).expect("new store");
    let g = &store.group_chats[0];
    assert!(!g.mutual_view_enabled);
    assert_eq!(g.member_deliveries[0].message_ids, vec!["m1"]);
    assert_eq!(g.messages[1].reply_to_id.as_deref(), Some("m1"));
    assert_eq!(g.messages[1].reply_quote.as_ref().unwrap().text, "答");

    let saved = serde_json::to_value(&store).expect("serialize");
    let (reloaded, _) = migrate_from_value(saved).expect("reload");
    assert!(!reloaded.group_chats[0].mutual_view_enabled);
    assert_eq!(
      reloaded.group_chats[0].member_deliveries[0].message_ids,
      vec!["m1"]
    );
    assert!(reloaded.group_chats[0].messages[1].reply_quote.is_some());
  }
  #[test]
  fn max_warm_limit_migration_keeps_actual_ten_once() {
    // 新装默认就是实际闸门 10，且带标记。
    let def = AppSettings::default();
    assert_eq!(def.max_warm_desktop_views, 10);
    assert!(def.max_warm_limit_migrated);
    // 无标记：缺失与旧默认 6 升到 10 并要求回写；真调过的值保留。
    assert_eq!(migrate_max_warm_desktop_views(None, false), (10, true));
    assert_eq!(migrate_max_warm_desktop_views(Some(6), false), (10, true));
    assert_eq!(migrate_max_warm_desktop_views(Some(4), false), (4, true));
    assert_eq!(migrate_max_warm_desktop_views(Some(12), false), (12, true));
    assert_eq!(migrate_max_warm_desktop_views(Some(99), false), (24, true));
    assert_eq!(migrate_max_warm_desktop_views(Some(1), false), (2, true));
    // 有标记：故意设的 6 不再被迁，超大值不截断成小值。
    assert_eq!(migrate_max_warm_desktop_views(Some(6), true), (6, false));
    assert_eq!(migrate_max_warm_desktop_views(Some(260), true), (24, false));
    assert_eq!(migrate_max_warm_desktop_views(None, true), (10, false));

    // 整文件口径：老文件 6 → 10 + 脏（回写标记）；回写后再读不脏、
    // 之后存 6 也保持 6。
    let (store, dirty) = migrate_from_value(json!({
      "version": 2, "accounts": [], "settings": {"maxWarmDesktopViews": 6}
    }))
    .unwrap();
    assert_eq!(store.settings.max_warm_desktop_views, 10);
    assert!(store.settings.max_warm_limit_migrated);
    assert!(dirty);
    let mut reserialized = serde_json::to_value(&store).unwrap();
    reserialized["settings"]["maxWarmDesktopViews"] = json!(6);
    let (again, dirty2) = migrate_from_value(reserialized).unwrap();
    assert_eq!(again.settings.max_warm_desktop_views, 6);
    assert!(!dirty2);
  }
  #[test]
  fn pairing_blocks_sanitize_merge_and_manual_parse() {
    use super::{
      merge_proxy_pairing_blocks, sanitize_proxy_pairing_blocks, ProxyPairingBlock,
      PROXY_PAIRING_BLOCK_TTL_MS,
    };
    let fp = |c: char| c.to_string().repeat(64);
    let now = 100 * 24 * 60 * 60 * 1000u64;
    let entry = |f: String, until: u64, updated: u64, over: bool| ProxyPairingBlock {
      fingerprint: f,
      blocked_until_ms: until,
      updated_at_ms: updated,
      manual_override: over,
    };
    let cleaned = sanitize_proxy_pairing_blocks(
      vec![
        entry(fp('a'), now + 999 * 24 * 60 * 60 * 1000, now, false), // TTL 封顶
        entry(fp('b'), now - 1, now - 1000, false),                  // 已过期
        entry("bad".into(), now + 1000, now, false),
        entry(fp('c'), 0, now - 31 * 24 * 60 * 60 * 1000, true), // 墓碑超期
      ],
      now,
    );
    assert_eq!(cleaned.len(), 1);
    assert_eq!(
      cleaned[0].blocked_until_ms,
      now + PROXY_PAIRING_BLOCK_TTL_MS
    );
    // 条目级 LWW：新墓碑压旧避开，新避开压旧墓碑，旧包空集不清本地。
    let local = vec![entry(fp('a'), now + 1000, now - 2000, false)];
    let merged = merge_proxy_pairing_blocks(
      local.clone(),
      vec![entry(fp('a'), 0, now - 1000, true)],
      now,
    );
    assert!(merged[0].manual_override);
    let merged =
      merge_proxy_pairing_blocks(merged, vec![entry(fp('a'), now + 1000, now, false)], now);
    assert!(!merged[0].manual_override);
    assert_eq!(
      merge_proxy_pairing_blocks(local.clone(), Vec::new(), now).len(),
      1
    );
    // 手工解析读回 + 旧数据无字段为空。
    let real_now = now_ms();
    let (store, _) = migrate_from_value(json!({
      "version": 2,
      "accounts": [
        {"providerId":"muse","uuid":"00000000-0000-4000-8000-000000000021","alias":"a",
         "proxyPairingBlocks":[{"fingerprint": fp('d'), "blockedUntilMs": real_now + 100000,
           "updatedAtMs": real_now, "manualOverride": false}, {"fingerprint": 3}]},
        {"providerId":"muse","uuid":"00000000-0000-4000-8000-000000000022","alias":"b"}
      ]
    }))
    .unwrap();
    assert_eq!(store.accounts[0].proxy_pairing_blocks.len(), 1);
    assert!(store.accounts[1].proxy_pairing_blocks.is_empty());
  }

  #[test]
  fn webdav_apply_sync_meta_reports_unchanged() {
    let mut cfg = WebDavConfig::default();
    // 同一句失败状态重复写：无变化，调用方据此跳过落盘/广播。
    assert!(cfg.apply_sync_meta("自动推送失败：x", false, None, 1000));
    assert!(!cfg.apply_sync_meta("自动推送失败：x", false, None, 2000));
    assert_eq!(cfg.last_sync_at_ms, 0);
    // 成功刷新时间；同毫秒同状态再写无变化。
    assert!(cfg.apply_sync_meta("已自动推送到 WebDAV", true, Some(500), 3000));
    assert!(!cfg.apply_sync_meta("已自动推送到 WebDAV", true, Some(500), 3000));
    // 远端戳只进不退：更旧的戳不算变化、也不回退。
    assert!(!cfg.apply_sync_meta("已自动推送到 WebDAV", true, Some(400), 3000));
    assert_eq!(cfg.last_remote_exported_at_ms, 500);
    assert!(cfg.apply_sync_meta("已自动推送到 WebDAV", true, Some(600), 3000));
  }

  #[test]
  fn save_store_atomic_skips_identical_bytes() {
    let dir = std::env::temp_dir().join(format!("maam-store-test-{}", Uuid::new_v4().simple()));
    let path = dir.join("accounts.json");
    let store = AccountsStoreFile::default();
    save_store_atomic(&path, &store).expect("first save");
    let first = fs::read(&path).expect("read back");
    // 内容不变的再保存不重写（字节一致且不报错）；改了才写新内容。
    save_store_atomic(&path, &store).expect("identical save");
    assert_eq!(fs::read(&path).expect("read back"), first);
    let mut changed = store.clone();
    changed.settings.webdav.last_sync_status = "changed".to_string();
    save_store_atomic(&path, &changed).expect("changed save");
    assert_ne!(fs::read(&path).expect("read back"), first);
    let _ = fs::remove_dir_all(&dir);
  }
}
