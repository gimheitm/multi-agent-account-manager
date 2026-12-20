//! 页面状态观测日志（本机后台诊断，默认开，可在设置里关）。
//! Muse 记页面状态时间线；Gemini 网页实验只记 Rust 后端导航事件
//! （不装页面观测脚本、不收 Gemini JS 回传）。
//!
//! 抓的是三条时间线：额度 Turbopack 手术时刻、代理长隧道关闭时刻、
//! 头像 / 审批卡 / modal 跳变时刻，外加生命周期与 watcher 跳变作上下文。
//! 观测本身不能成为新干扰：不包 WebSocket、不加定时器、不加
//! MutationObserver、不加 fetch 包装——页面侧只往内存队列里塞事件，
//! 由现有的身份探针顺带 drain；Rust 侧专用写线程 + 非阻塞 try_send。
//!
//! 脱敏铁律：绝不记聊天内容、完整 URL / 查询参数、token / Cookie /
//! 正文、JS 错误原文、代理 URL / 凭据、thread UUID、原始路径、账号别名
//! （可能是邮箱）。账号只记 `muse:<uuid 前 8 位>`。页面 JS 不可信：
//! 回传事件在 Rust 侧过 cat/ev 白名单、细节只留枚举 / clamp 过的数值 /
//! 布尔 / 8 位哈希前缀，未知一律丢弃，单行限长。旧的
//! page_error_diag.log 是原文日志，这里绝不复用。
//!
//! 日志在 app_data_dir/page_state_obs.log，1MB × 2 轮转，不参与任何
//! 同步，写失败静默（诊断日志永远不能拖垮正常功能）。

use crate::storage::{now_ms, AccountKey};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, Sender, SyncSender};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

const LOG_FILE: &str = "page_state_obs.log";
const MAX_LOG_BYTES: u64 = 1024 * 1024;
const MAX_LINE_BYTES: usize = 640;
const CHANNEL_CAPACITY: usize = 512;
/// 「复制最近日志」固定条数：够覆盖一次复现前后的上下文，
/// 又不至于把剪贴板塞爆。
const RECENT_LIMIT: usize = 300;
/// 桥连接失败源头去抖窗口（坏节点时 WebView 会高频重试）。
const BRIDGE_FAIL_DEBOUNCE_MS: u64 = 30_000;

static ENABLED: AtomicBool = AtomicBool::new(true);
static OBS: OnceLock<ObsState> = OnceLock::new();
static BRIDGE_FAIL_STATE: OnceLock<Mutex<HashMap<String, (u64, u64)>>> = OnceLock::new();

struct ObsState {
  tx: SyncSender<Msg>,
  path: PathBuf,
}

enum Msg {
  Line(String),
  Flush(Sender<()>),
  Clear(Sender<usize>),
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PageStateLogRecent {
  /// JSONL 原行（每行 ts 为 epoch 毫秒），可直接粘贴；无记录时为空串。
  pub text: String,
  pub entry_count: usize,
  /// 日志总条数超过返回条数时为 true。
  pub truncated: bool,
  pub oldest_at_ms: Option<u64>,
  pub newest_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PageStateLogCleared {
  pub removed_count: usize,
}

/// SessionManager::new 时初始化一次：起专用写线程，开关按持久化设置。
pub fn init(app_data_dir: &Path, enabled: bool) {
  ENABLED.store(enabled, Ordering::SeqCst);
  let _ = OBS.get_or_init(|| {
    let path = app_data_dir.join(LOG_FILE);
    let (tx, rx) = sync_channel::<Msg>(CHANNEL_CAPACITY);
    let writer_path = path.clone();
    let _ = std::thread::Builder::new()
      .name("page-obs".to_string())
      .spawn(move || writer_loop(&writer_path, rx));
    ObsState { tx, path }
  });
}

pub fn enabled() -> bool {
  ENABLED.load(Ordering::SeqCst)
}

pub fn set_enabled(enabled: bool) {
  ENABLED.store(enabled, Ordering::SeqCst);
}

fn writer_loop(path: &Path, rx: Receiver<Msg>) {
  while let Ok(msg) = rx.recv() {
    match msg {
      Msg::Line(line) => append_line(path, &line, MAX_LOG_BYTES),
      Msg::Flush(ack) => {
        let _ = ack.send(());
      }
      Msg::Clear(ack) => {
        let _ = ack.send(clear_files(path));
      }
    }
  }
}

fn rotated_path(path: &Path) -> PathBuf {
  let mut raw = path.as_os_str().to_owned();
  raw.push(".1");
  PathBuf::from(raw)
}

fn append_line(path: &Path, line: &str, max_bytes: u64) {
  if let Some(parent) = path.parent() {
    let _ = std::fs::create_dir_all(parent);
  }
  let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
  if size > 0 && size + line.len() as u64 + 1 > max_bytes {
    // Windows 上 rename 不覆盖已存在目标，先删旧 .1。
    let rotated = rotated_path(path);
    let _ = std::fs::remove_file(&rotated);
    let _ = std::fs::rename(path, &rotated);
  }
  if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
    let _ = f.write_all(line.as_bytes());
    let _ = f.write_all(b"\n");
  }
}

fn read_valid_lines(path: &Path) -> Vec<(u64, String)> {
  let mut out = Vec::new();
  for candidate in [rotated_path(path), path.to_path_buf()] {
    let Ok(text) = std::fs::read_to_string(&candidate) else {
      continue;
    };
    for line in text.lines() {
      let line = line.trim();
      if line.is_empty() || line.len() > MAX_LINE_BYTES {
        continue;
      }
      // 只认自己写出的形状（带数值 ts 的 JSON 对象），坏行 / 被改过的行不回传。
      let Ok(val) = serde_json::from_str::<Value>(line) else {
        continue;
      };
      let Some(ts) = val.get("ts").and_then(Value::as_u64) else {
        continue;
      };
      if !val.is_object() {
        continue;
      }
      out.push((ts, line.to_string()));
    }
  }
  out
}

fn recent_from(path: &Path, limit: usize) -> PageStateLogRecent {
  let lines = read_valid_lines(path);
  let truncated = lines.len() > limit;
  let mut keep: Vec<(u64, String)> = if truncated {
    lines[lines.len() - limit..].to_vec()
  } else {
    lines
  };
  // 页面事件 drain 时才入队，文件序不等于发生序；展示按 ts 排，
  // 三条时间线才能直接对读（取最近条数仍按落盘序，boot 上下文不丢）。
  keep.sort_by_key(|(ts, _)| *ts);
  let keep = &keep[..];
  PageStateLogRecent {
    text: keep
      .iter()
      .map(|(_, line)| line.as_str())
      .collect::<Vec<_>>()
      .join("\n"),
    entry_count: keep.len(),
    truncated,
    oldest_at_ms: keep.iter().map(|(ts, _)| *ts).min(),
    newest_at_ms: keep.iter().map(|(ts, _)| *ts).max(),
  }
}

fn clear_files(path: &Path) -> usize {
  let removed = read_valid_lines(path).len();
  let _ = std::fs::remove_file(rotated_path(path));
  let _ = std::fs::remove_file(path);
  removed
}

/// 等写线程把已排队的行落盘（读 / 清之前），超时就按现状走。
fn flush() {
  if let Some(obs) = OBS.get() {
    let (ack_tx, ack_rx) = std::sync::mpsc::channel::<()>();
    if obs.tx.send(Msg::Flush(ack_tx)).is_ok() {
      let _ = ack_rx.recv_timeout(Duration::from_secs(2));
    }
  }
}

pub fn recent() -> PageStateLogRecent {
  let Some(obs) = OBS.get() else {
    return PageStateLogRecent {
      text: String::new(),
      entry_count: 0,
      truncated: false,
      oldest_at_ms: None,
      newest_at_ms: None,
    };
  };
  flush();
  recent_from(&obs.path, RECENT_LIMIT)
}

pub fn clear() -> PageStateLogCleared {
  let Some(obs) = OBS.get() else {
    return PageStateLogCleared { removed_count: 0 };
  };
  // 经通道让写线程亲自清：排队中的行先落盘再清，不会清完又冒出旧行。
  let (ack_tx, ack_rx) = std::sync::mpsc::channel::<usize>();
  let removed_count = if obs.tx.send(Msg::Clear(ack_tx)).is_ok() {
    ack_rx.recv_timeout(Duration::from_secs(2)).unwrap_or(0)
  } else {
    0
  };
  PageStateLogCleared { removed_count }
}

// ---- 账号标识与分类（只回枚举，原始值不出本模块） ----

/// 账号的日志标识：Muse 与 Gemini（网页实验后端事件）；
/// 其余 provider 一律 None。只记 provider + uuid 前 8 位。
pub fn acct_for_key(key: &AccountKey) -> Option<String> {
  if !key.provider_id.is_muse() && !key.provider_id.is_gemini() {
    return None;
  }
  Some(acct_label(key.provider_id.as_str(), &key.uuid))
}

fn acct_label(provider: &str, uuid: &str) -> String {
  let prefix: String = uuid
    .chars()
    .filter(|c| c.is_ascii_alphanumeric())
    .take(8)
    .collect();
  format!("{provider}:{prefix}")
}

/// 代理桥的账号路由键是 `<provider>:<uuid>`；只认 Muse / Gemini。
pub fn acct_for_route_key(route_key: &str) -> Option<String> {
  let (provider, uuid) = route_key.split_once(':')?;
  if !matches!(provider, "muse" | "gemini") || uuid.is_empty() {
    return None;
  }
  Some(acct_label(provider, uuid))
}

pub fn host_cat(host: Option<&str>) -> &'static str {
  let Some(host) = host.map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase()) else {
    return "unknown";
  };
  if host.is_empty() {
    return "unknown";
  }
  let is = |domain: &str| host == domain || host.ends_with(&format!(".{domain}"));
  if host == "gemini.google.com" {
    "gemini"
  } else if host == "accounts.google.com" {
    "google_auth"
  } else if is("docs.google.com") {
    "google_docs"
  } else if is("drive.google.com") {
    "google_drive"
  } else if is("muse.ai") {
    "muse"
  } else if is("hark.com") {
    "hark"
  } else if is("meta.com") || is("facebook.com") || is("fbcdn.net") || is("instagram.com") {
    "meta"
  } else if is("google.com")
    || is("googleapis.com")
    || is("gstatic.com")
    || is("googleusercontent.com")
    || is("usercontent.goog")
  {
    "google"
  } else {
    "other"
  }
}

pub fn url_host_cat(url: &url::Url) -> &'static str {
  if url.scheme() == "about" {
    return "blank";
  }
  host_cat(url.host_str())
}

/// 路径只记类别，原始路径（含 thread UUID）永不落盘。
pub fn path_cat(path: &str) -> &'static str {
  let path = path.to_ascii_lowercase();
  let seg = |p: &str| path == p || path.starts_with(&format!("{p}/"));
  if seg("/u") && path.contains("/agent") {
    // /u/<n>/agent：序号不落盘，只记类别。
    "agent_user"
  } else if seg("/u") && path.contains("/app") {
    // /u/<n>/app：序号不落盘，只记类别。
    "app_user"
  } else if seg("/agent") {
    "agent"
  } else if seg("/app") {
    "app"
  } else if seg("/document") {
    // Google 文档（含 /document/u/<n>/d/...）：文档 ID 不落盘。
    "document"
  } else if seg("/spreadsheets") {
    "spreadsheet"
  } else if seg("/presentation") {
    "presentation"
  } else if seg("/forms") {
    "form"
  } else if seg("/file") {
    // Drive 文件页 /file/d/<id>/...：文件 ID 不落盘。
    "drive_file"
  } else if seg("/drive") {
    "drive_home"
  } else if seg("/blocked") {
    "blocked"
  } else if seg("/thread") {
    "thread"
  } else if seg("/settings") || seg("/profile") || seg("/account") {
    "settings"
  } else if seg("/login")
    || seg("/signin")
    || seg("/signup")
    || seg("/auth")
    || seg("/sso")
    || seg("/verify-phone")
    || seg("/checkpoint")
  {
    "login"
  } else if path.is_empty() || path == "/" || seg("/chat") {
    "chat"
  } else {
    "other"
  }
}

pub fn url_path_cat(url: &url::Url) -> &'static str {
  path_cat(url.path())
}

/// summarize_page_error_diag 的人话摘要再压成枚举 + 状态码：
/// 摘要里可能带未知主机名，自由文本本身不进日志。
pub fn classify_page_error_summary(summary: &str) -> (&'static str, Option<u64>) {
  let class = if summary.starts_with("VM 唤醒") {
    "vm_wake"
  } else if summary.starts_with("VM 分配") {
    "lease_vm"
  } else if summary.starts_with("VM 令牌接口（notary）") {
    "notary_token"
  } else if summary.starts_with("VM 令牌") {
    "gateway_token"
  } else if summary.starts_with("接口") {
    "api"
  } else if summary.starts_with("前端脚本") {
    "script"
  } else if summary.starts_with("原因不明") {
    "unknown"
  } else {
    "other"
  };
  let status = summary
    .split("返回 ")
    .nth(1)
    .and_then(|rest| {
      let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
      digits.parse::<u64>().ok()
    })
    .filter(|s| (100..=599).contains(s));
  (class, status)
}

// ---- 白名单校验 ----

/// 全部合法 (cat, ev)。页面回传只允许 page/error/quota/net 四类，
/// life/watcher/bridge/log 只能由 Rust 侧自己发。
fn known_event(cat: &str, ev: &str) -> bool {
  matches!(
    (cat, ev),
    ("page", "boot")
      | ("page", "path")
      | ("page", "online")
      | ("page", "offline")
      | ("page", "visibility")
      | ("page", "queue_dropped")
      | ("page", "avatar")
      | ("page", "modal")
      | ("page", "approval_target")
      | ("page", "approval_click")
      | ("error", "js_error")
      | ("error", "resource")
      | ("quota", "start")
      | ("quota", "end")
      | ("net", "fail")
      | ("net", "vm_ok")
      | ("life", "view_insert")
      | ("life", "entry_nav")
      | ("life", "initial_load_fail")
      | ("life", "nav_completed")
      | ("life", "nav_failed")
      | ("life", "paint_ready")
      | ("life", "login_redirect_blocked")
      | ("life", "load_timeout")
      | ("life", "load_rescued")
      | ("life", "load_probe")
      | ("life", "navigation")
      | ("life", "scripts")
      | ("life", "tracking_prevention")
      | ("life", "card_probe")
      | ("life", "workspace_nav")
      | ("life", "workspace_probe")
      | ("life", "popup_blocked")
      | ("life", "external_open")
      | ("life", "download")
      | ("life", "page_load")
      | ("life", "view_close")
      | ("life", "reload_account")
      | ("life", "group_reload")
      | ("life", "page_error_retry_scheduled")
      | ("life", "page_error_retry_run")
      | ("life", "page_error_reload")
      | ("life", "page_error_retry_outcome")
      | ("life", "bad_pairing_confirmed")
      | ("life", "bad_pairing_switch")
      | ("life", "bad_pairing_deferred")
      | ("life", "bad_pairing_no_node")
      | ("life", "bad_pairing_cap")
      | ("life", "bad_pairing_override")
      | ("watcher", "state")
      | ("watcher", "probe_fail")
      | ("watcher", "probe_recovered")
      | ("watcher", "probe_slow")
      | ("watcher", "page_error_confirmed")
      | ("bridge", "route_created")
      | ("bridge", "upstream_changed")
      | ("bridge", "route_removed")
      | ("bridge", "connect_fail")
      | ("bridge", "tunnel_close")
      | ("log", "enabled")
      | ("log", "disabled")
  )
}

const PATH_CATS: &[&str] = &[
  "thread",
  "chat",
  "settings",
  "login",
  "blocked",
  "app",
  "app_user",
  "agent",
  "agent_user",
  // Gemini workspace（docs/drive）路径类别。
  "document",
  "spreadsheet",
  "presentation",
  "form",
  "drive_file",
  "drive_home",
  "other",
];
/// from/to 在路径、watcher 状态、头像状态三处复用，取并集；
/// 值本身全是枚举，跨事件串字段没有隐私风险。
const TRANSITION_STATES: &[&str] = &[
  "none",
  "thread",
  "chat",
  "settings",
  "login",
  "blocked",
  "other",
  "auth",
  "logged_out",
  "page_error",
  "loading",
  "video_playing",
  "video_paused",
  "video_not_ready",
  "img",
  "img_broken",
  "empty",
  "no_host",
];

fn enum_values(key: &str) -> Option<&'static [&'static str]> {
  Some(match key {
    "nav" => &["navigate", "reload", "back_forward", "prerender", "unknown"],
    "path" => PATH_CATS,
    "from" | "to" => TRANSITION_STATES,
    "vis" => &["visible", "hidden", "prerender", "other"],
    "kind" => &["error", "rej", "console"],
    "err_class" => &[
      "chunk_load",
      "hydration",
      "fetch_network",
      "ws",
      "abort",
      "type_error",
      "other",
    ],
    "api" => &[
      "vm_wake", "lease_vm", "gateway_token", "notary_token", "api", "other",
    ],
    "summary" => &[
      "vm_wake", "lease_vm", "gateway_token", "notary_token", "api", "other", "script",
      "unknown",
    ],
    "tag" => &["script", "img", "video", "link", "other"],
    "host" => &[
      "muse", "hark", "meta", "google", "gemini", "google_auth", "google_docs", "google_drive",
      "other", "unknown", "blank",
    ],
    "method" => &[
      "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "other",
    ],
    "req" => &["connect", "plain"],
    "outcome" => &[
      "ok", "no_map", "no_tp", "auth_err", "other_err", "reloaded", "skipped_loading",
      "skipped_auth", "skipped_logged_out", "skipped_other", "skipped_stale",
    ],
    "decision" => &["allow", "allow_blank", "external_oauth", "deny"],
    "phase" => &["started", "finished"],
    "mode" => &["cold", "prewarm"],
    "reason" => &[
      "timeout", "load_fail", "other", "login_redirect", "blocked_host", "blank",
      "not_ready", "probe_fail", "canceled", "unknown_status", "proxy_auth", "http_error",
    ],
    "result" => &[
      "ok", "failed", "canceled", "unknown", "http_error", "rescued", "discarded",
      "gemini_minimal", "external", "denied", "requested", "finished",
      // Gemini 文档/云端硬盘弹窗改同页导航（life/popup_blocked）。
      "in_page",
      // Gemini workspace 导航/探针（life/workspace_nav|workspace_probe）。
      "authuser_added", "unchanged", "retry_without_authuser", "http_401", "error_page",
      // Gemini 跟踪防护设置结果（life/tracking_prevention）。
      "readback_none", "readback_other", "set_failed", "no_profile3", "no_core",
      "timeout",
    ],
    "ready_state" => &["loading", "interactive", "complete", "unknown"],
    "err" => &[
      "none",
      "http",
      "timeout",
      "abort",
      "network",
      "refused",
      "rejected",
      "tls",
      "socks",
      "dns",
      "reset",
      "broken_pipe",
      "other",
    ],
    _ => return None,
  })
}

fn bool_key(key: &str) -> bool {
  matches!(
    key,
    "force"
      | "tp_hook"
      | "scripts_scan"
      | "preload"
      | "sub_module"
      | "call_server"
      | "present"
      | "weak"
      | "paused"
      | "proxy"
      | "was_active"
      | "immediate"
      | "paint_ready"
      | "navigation_reached"
      | "rescued"
      | "copy_err"
      | "truncated"
      // Gemini 卡片探针（life/card_probe）：页面含卡片错误文案。
      | "error"
      // Gemini workspace 导航：链接是否带 authuser、与账号持久化
      // 序号是否一致（未知时不记该键）、是否补了序号。序号本身
      // 与文档 ID 永不落盘。
      | "has_authuser"
      | "authuser_match"
      | "authuser_added"
  )
}

/// 数值字段的上限（时长给到 30 天，字节给到 4TB，其余按语义）。
fn num_max(key: &str) -> Option<u64> {
  Some(match key {
    "n" | "streak" => 100_000,
    "ms" | "age_ms" => 30 * 24 * 3600 * 1000,
    "hosts" => 100,
    // Gemini 卡片探针 iframe 计数（life/card_probe）。
    "frames" | "google_frames" => 1000,
    "ready" => 4,
    "w" => 8192,
    "status" => 599,
    "delay_s" => 86_400,
    "up" | "down" => 1 << 42,
    _ => return None,
  })
}

fn clamp_num(val: &Value, max: u64) -> Option<u64> {
  if let Some(n) = val.as_u64() {
    return Some(n.min(max));
  }
  let f = val.as_f64()?;
  if !f.is_finite() || f < 0.0 {
    return None;
  }
  Some((f as u64).min(max))
}

/// 细节清洗：只留白名单键，枚举必须命中、数值 clamp、布尔原样、
/// 哈希只认 8 位小写 hex；字符串自由文本没有任何通道进来。
fn sanitize_detail(raw: &Value) -> Value {
  let mut out = Map::new();
  let Some(obj) = raw.as_object() else {
    return Value::Object(out);
  };
  for (key, val) in obj {
    if let Some(allowed) = enum_values(key) {
      if let Some(s) = val.as_str() {
        if allowed.contains(&s) {
          out.insert(key.clone(), Value::String(s.to_string()));
        }
      }
    } else if bool_key(key) {
      if let Some(b) = val.as_bool() {
        out.insert(key.clone(), Value::Bool(b));
      }
    } else if let Some(max) = num_max(key) {
      if let Some(n) = clamp_num(val, max) {
        out.insert(key.clone(), Value::from(n));
      }
    } else if matches!(key.as_str(), "fp" | "from_fp" | "to_fp") {
      if let Some(s) = val.as_str() {
        if s.len() == 8
          && s.chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        {
          out.insert(key.clone(), Value::String(s.to_string()));
        }
      }
    }
  }
  Value::Object(out)
}

#[derive(Serialize)]
struct LogLine<'a> {
  ts: u64,
  acct: &'a str,
  #[serde(skip_serializing_if = "Option::is_none")]
  vid: Option<u64>,
  cat: &'a str,
  ev: &'a str,
  d: Value,
}

fn render_line(
  ts: u64,
  acct: &str,
  vid: Option<u64>,
  cat: &str,
  ev: &str,
  detail: Value,
) -> String {
  let line = serde_json::to_string(&LogLine {
    ts,
    acct,
    vid,
    cat,
    ev,
    d: detail,
  })
  .unwrap_or_default();
  if line.len() <= MAX_LINE_BYTES {
    return line;
  }
  // 超长不截字符串（会写出坏 JSON），整段细节换成标记。
  serde_json::to_string(&LogLine {
    ts,
    acct,
    vid,
    cat,
    ev,
    d: serde_json::json!({ "truncated": true }),
  })
  .unwrap_or_default()
}

fn record_at(ts: u64, acct: &str, vid: Option<u64>, cat: &str, ev: &str, detail: Value) {
  if !enabled() || !known_event(cat, ev) {
    return;
  }
  let Some(obs) = OBS.get() else {
    return;
  };
  let line = render_line(ts, acct, vid, cat, ev, sanitize_detail(&detail));
  if line.is_empty() {
    return;
  }
  // 非阻塞：通道满了就丢，诊断日志不许反压正常路径（含锁内调用）。
  let _ = obs.tx.try_send(Msg::Line(line));
}

pub fn record_acct(acct: &str, vid: Option<u64>, cat: &str, ev: &str, detail: Value) {
  record_at(now_ms(), acct, vid, cat, ev, detail);
}

/// Rust 侧事件入口：非 Muse / Gemini 账号直接跳过。
pub fn record_key(key: &AccountKey, vid: Option<u64>, cat: &str, ev: &str, detail: Value) {
  if let Some(acct) = acct_for_key(key) {
    record_at(now_ms(), &acct, vid, cat, ev, detail);
  }
}

pub fn record_toggle(enabled_now: bool) {
  record_at(
    now_ms(),
    "app",
    None,
    "log",
    if enabled_now { "enabled" } else { "disabled" },
    serde_json::json!({}),
  );
}

/// 桥失败源头去抖：30 秒窗口内首条放行、重复计数并入下一条
/// （尾巴上的重复数可能丢，首发时刻准）。None = 本条被去抖。
pub fn bridge_error_debounce(key: &str) -> Option<u64> {
  let now = now_ms();
  let state = BRIDGE_FAIL_STATE.get_or_init(|| Mutex::new(HashMap::new()));
  let mut map = state.lock().ok()?;
  if map.len() > 128 {
    map.retain(|_, (last, _)| now.saturating_sub(*last) < BRIDGE_FAIL_DEBOUNCE_MS * 4);
  }
  let entry = map.entry(key.to_string()).or_insert((0, 0));
  if entry.0 > 0 && now.saturating_sub(entry.0) < BRIDGE_FAIL_DEBOUNCE_MS {
    entry.1 += 1;
    return None;
  }
  let count = entry.1 + 1;
  *entry = (now, 0);
  Some(count)
}

/// 桥连接失败：同账号+主机类别+错误类 30 秒去抖。
pub fn record_bridge_connect_fail(acct: &str, host: &str, req: &str, err: &str) {
  if !enabled() {
    return;
  }
  let now = now_ms();
  let Some(count) = bridge_error_debounce(&format!("connect|{acct}|{host}|{req}|{err}")) else {
    return;
  };
  record_at(
    now,
    acct,
    None,
    "bridge",
    "connect_fail",
    serde_json::json!({ "host": host, "req": req, "err": err, "n": count }),
  );
}

/// 页面 drain 回传（不可信）：只收 page/error/quota/net，逐条过
/// 白名单，ts 落在合理窗口外就用当前时刻，按 ts 排序后入队。
pub fn ingest_page_drain(key: &AccountKey, vid: u64, drain: &Value) {
  // 页面 JS 回传只收 Muse：Gemini 只记后端事件，白名单不放宽。
  if !key.provider_id.is_muse() {
    return;
  }
  let Some(acct) = acct_for_key(key) else {
    return;
  };
  if !enabled() {
    return;
  }
  let now = now_ms();
  let mut events: Vec<(u64, String, String, Value)> = Vec::new();
  if let Some(list) = drain.get("events").and_then(Value::as_array) {
    for item in list.iter().take(240) {
      let (Some(cat), Some(ev)) = (
        item.get("cat").and_then(Value::as_str),
        item.get("ev").and_then(Value::as_str),
      ) else {
        continue;
      };
      if !matches!(cat, "page" | "error" | "quota" | "net") || !known_event(cat, ev) {
        continue;
      }
      // boot 可能是很久以前（页活得久 / 后开日志），给 90 天窗口。
      let ts = item
        .get("ts")
        .and_then(|v| clamp_num(v, u64::MAX))
        .filter(|ts| *ts <= now + 60_000 && now.saturating_sub(*ts) <= 90 * 24 * 3600 * 1000)
        .unwrap_or(now);
      let detail = item.get("d").cloned().unwrap_or(Value::Null);
      events.push((ts, cat.to_string(), ev.to_string(), detail));
    }
  }
  events.sort_by_key(|(ts, _, _, _)| *ts);
  for (ts, cat, ev, detail) in events {
    record_at(ts, &acct, Some(vid), &cat, &ev, detail);
  }
  if let Some(dropped) = drain
    .get("dropped")
    .and_then(|v| clamp_num(v, 100_000))
    .filter(|n| *n > 0)
  {
    record_at(
      now,
      &acct,
      Some(vid),
      "page",
      "queue_dropped",
      serde_json::json!({ "n": dropped }),
    );
  }
}

/// 页面观测脚本：只装 Muse 账号页、https 顶层、muse.ai 主机；
/// 永远安装，push 时查 `__maamObsEnabled`，开关即时生效不用刷新。
/// 零定时器 / 零 MutationObserver / 零 fetch 与 WS 包装：事件进内存
/// 队列（200 条封顶），身份探针 drain 时顺带查头像 / modal / 路径 /
/// 已有 __maamNet 条目。原始 URL、错误原文、路径都在页面内压成枚举，
/// 不出页面。
pub const PAGE_OBS_INIT_JS: &str = r#"(() => {
  try {
    if (location.protocol !== 'https:') return;
    if (window !== window.top) return;
    const initHost = (location.hostname || '').toLowerCase();
    if (initHost !== 'muse.ai' && !initHost.endsWith('.muse.ai')) return;
    if (window.__maamObsInstalled) return;
    window.__maamObsInstalled = true;

    const bootTs = Date.now();
    let navType = 'unknown';
    try {
      const nav = performance.getEntriesByType('navigation')[0];
      if (nav && ['navigate', 'reload', 'back_forward', 'prerender'].includes(nav.type)) {
        navType = nav.type;
      }
    } catch (_) {}
    const enabled = () => window.__maamObsEnabled === true;
    const visCat = () => {
      const v = document.visibilityState;
      return v === 'visible' || v === 'hidden' || v === 'prerender' ? v : 'other';
    };
    const pathCat = () => {
      const p = (location.pathname || '').toLowerCase();
      const seg = (s) => p === s || p.startsWith(s + '/');
      if (seg('/blocked')) return 'blocked';
      if (seg('/thread')) return 'thread';
      if (seg('/settings') || seg('/profile') || seg('/account')) return 'settings';
      if (seg('/login') || seg('/signin') || seg('/signup') || seg('/auth') || seg('/sso') || seg('/verify-phone') || seg('/checkpoint')) return 'login';
      if (!p || p === '/' || seg('/chat')) return 'chat';
      return 'other';
    };
    const hostCat = (h) => {
      const host = String(h || '').toLowerCase();
      if (!host) return 'unknown';
      const is = (d) => host === d || host.endsWith('.' + d);
      if (is('muse.ai')) return 'muse';
      if (is('meta.com') || is('facebook.com') || is('fbcdn.net') || is('instagram.com')) return 'meta';
      if (is('docs.google.com')) return 'google_docs';
      if (is('drive.google.com')) return 'google_drive';
      if (is('google.com') || is('googleapis.com') || is('gstatic.com') || is('googleusercontent.com')) return 'google';
      return 'other';
    };

    const queue = [];
    let dropped = 0;
    let contextQueued = false;
    const bootPath = pathCat();
    const bootVis = visCat();
    let lastPath = bootPath;
    let lastAvatar = null;
    let lastModal = null;
    let lastApproval = null;
    const push = (cat, ev, d, ts) => {
      if (!enabled()) return;
      if (queue.length >= 200) { dropped++; return; }
      queue.push({ ts: typeof ts === 'number' ? ts : Date.now(), cat, ev, d: d || {} });
    };
    window.__maamObsPush = push;
    window.__maamObsSetEnabled = (v) => {
      window.__maamObsEnabled = v === true;
      if (v !== true) {
        queue.length = 0;
        dropped = 0;
        lastAvatar = null;
        lastModal = null;
        lastApproval = null;
      }
    };
    const queueContext = () => {
      if (contextQueued || !enabled()) return;
      contextQueued = true;
      push('page', 'boot', { nav: navType, path: bootPath, vis: bootVis }, bootTs);
    };

    // JS 错误 / 资源失败：页面内分类成枚举后丢原文，同类 60 秒去抖带计数。
    const errState = {};
    const debounced = (key, cat, ev, d) => {
      if (!enabled()) return;
      const now = Date.now();
      const s = errState[key] || (errState[key] = { last: 0, suppressed: 0, cat, ev, d });
      s.cat = cat; s.ev = ev; s.d = d;
      if (s.last && now - s.last < 60000) { s.suppressed++; return; }
      const n = s.suppressed + 1;
      s.suppressed = 0;
      s.last = now;
      push(cat, ev, Object.assign({}, d, { n }));
    };
    const flushErrRepeats = () => {
      const now = Date.now();
      for (const key of Object.keys(errState)) {
        const s = errState[key];
        if (s.suppressed > 0 && now - s.last >= 60000) {
          push(s.cat, s.ev, Object.assign({}, s.d, { n: s.suppressed }));
          s.suppressed = 0;
          s.last = now;
        }
      }
    };
    const classifyError = (raw) => {
      const s = String(raw || '').slice(0, 500).toLowerCase();
      if (/chunkload|loading chunk|failed to load chunk|dynamically imported module|importing a module script|chunk[^ ]* failed/.test(s)) return 'chunk_load';
      if (/hydrat|text content does not match|react error #(418|423|425)\b/.test(s)) return 'hydration';
      if (/websocket|wss?:\/\/|\bnoise\b/.test(s)) return 'ws';
      if (/abort/.test(s)) return 'abort';
      if (/failed to fetch|networkerror|network error|fetch failed|err_[a-z_]+|load failed/.test(s)) return 'fetch_network';
      if (/typeerror/.test(s)) return 'type_error';
      return 'other';
    };
    window.__maamObsError = (kind, raw) => {
      try {
        const s = String(raw || '');
        // 现有诊断的资源失败兜底文案：资源分类单独走 __maamObsResource，不重复记。
        if (kind === 'error' && s === 'script error') return;
        const k = kind === 'rej' || kind === 'console' ? kind : 'error';
        const cls = classifyError(s);
        debounced('js:' + k + ':' + cls, 'error', 'js_error', { kind: k, err_class: cls });
      } catch (_) {}
    };
    window.__maamObsResource = (tag, url) => {
      try {
        const t = { SCRIPT: 'script', IMG: 'img', VIDEO: 'video', LINK: 'link' }[String(tag || '').toUpperCase()] || 'other';
        let host = 'unknown';
        try { host = hostCat(new URL(String(url || ''), location.origin).hostname); } catch (_) {}
        debounced('res:' + t + ':' + host, 'error', 'resource', { tag: t, host });
      } catch (_) {}
    };
    window.__maamObsApproval = (present) => {
      if (!enabled()) return;
      const p = present === true;
      if (lastApproval === p) return;
      lastApproval = p;
      push('page', 'approval_target', { present: p });
    };

    window.addEventListener('online', () => push('page', 'online', {}));
    window.addEventListener('offline', () => push('page', 'offline', {}));
    // 设置弹窗隐藏 webview 也会触发 visibilitychange：只记事件本身作上下文，不标异常。
    document.addEventListener('visibilitychange', () => push('page', 'visibility', { vis: visCat() }));

    // 已有 __maamNet 条目（上限 40、异步变异）：只处理 done 的，按 id 去重，
    // 未 done 的留待下次 drain。失败全记；VM 类成功每类 5 分钟至多一条。
    const netDone = new Set();
    const vmOkAt = {};
    const apiCat = (u) => {
      let p = '';
      try { p = new URL(String(u || ''), location.origin).pathname; } catch (_) { return 'other'; }
      if (p.includes('/vm/wake')) return 'vm_wake';
      if (p.includes('lease-vm')) return 'lease_vm';
      if (p.includes('noise-notary')) return 'notary_token';
      if (p.includes('/hatch/token')) return 'gateway_token';
      if (p.startsWith('/api/')) return 'api';
      return 'other';
    };
    const drainNet = () => {
      const entries = window.__maamNet && Array.isArray(window.__maamNet.entries) ? window.__maamNet.entries : [];
      for (const e of entries) {
        if (!e || !e.done || netDone.has(e.id)) continue;
        netDone.add(e.id);
        const api = apiCat(e.url);
        const status = typeof e.status === 'number' ? e.status : 0;
        const fail = status >= 400 || status === 0;
        const isVm = api === 'vm_wake' || api === 'lease_vm' || api === 'gateway_token' || api === 'notary_token';
        if (!fail && !isVm) continue;
        if (!fail) {
          const now = Date.now();
          if (vmOkAt[api] && now - vmOkAt[api] < 300000) continue;
          vmOkAt[api] = now;
        }
        const m = String(e.method || '').toUpperCase();
        const method = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].includes(m) ? m : 'other';
        let err = 'none';
        if (fail && status >= 400) err = 'http';
        else if (fail) {
          const s = String(e.errorSnippet || '').toLowerCase();
          err = /timeout|timed out/.test(s) ? 'timeout' : /abort/.test(s) ? 'abort' : s ? 'network' : 'other';
        }
        push('net', fail ? 'fail' : 'vm_ok',
          { api, method, status, err, ms: typeof e.elapsedMs === 'number' ? e.elapsedMs : 0 },
          e.updatedAt || e.startedAt || Date.now());
      }
      if (netDone.size > 120) {
        const ids = new Set(entries.map((e) => e && e.id));
        for (const id of Array.from(netDone)) if (!ids.has(id)) netDone.delete(id);
      }
    };

    // 头像宿主直查（探针有缓存回退，看不出消失）。多个宿主时优先顶部
    // 区域最靠右的（右上头像），否则第一个——仍是弱信号，宿主数一并记。
    const checkAvatar = () => {
      const hosts = Array.from(document.querySelectorAll('[data-hatch-avatar-host]'));
      const visible = hosts.filter((h) => h.getAttribute('data-hatch-avatar-host-hidden') !== 'true');
      const cands = visible.length ? visible : hosts;
      let el = null;
      if (cands.length) {
        let best = null;
        for (const h of cands) {
          const r = h.getBoundingClientRect();
          if (r.width > 0 && r.height > 0 && r.top < 160 && r.bottom > 0) {
            if (!best || r.right > best.r.right) best = { h, r };
          }
        }
        el = best ? best.h : cands[0];
      }
      let state = 'no_host';
      const extra = {};
      if (el) {
        const video = el.querySelector('video');
        const img = el.querySelector('img');
        if (video) {
          extra.ready = video.readyState || 0;
          extra.paused = video.paused === true;
          extra.w = video.videoWidth || 0;
          state = video.readyState >= 2 && video.videoWidth > 0
            ? (video.paused ? 'video_paused' : 'video_playing')
            : 'video_not_ready';
        } else if (img) {
          extra.w = img.naturalWidth || 0;
          state = img.complete && !img.naturalWidth ? 'img_broken' : 'img';
        } else {
          state = 'empty';
        }
      }
      if (state !== lastAvatar) {
        const from = lastAvatar || 'none';
        lastAvatar = state;
        push('page', 'avatar', Object.assign({ from, to: state, hosts: hosts.length }, extra));
      }
    };

    // 自动审批关着时的弱 modal 信号：绝不跑重的 findApprovalTarget，
    // 只看有没有可见的 dialog / 审批类盒子。内嵌在聊天流里的审批卡
    // 可能测不到，所以标 weak。
    const MODAL_SEL = '[role="dialog"], [role="alertdialog"], [aria-modal="true"], dialog, [class*="permission" i], [class*="approval" i], [class*="approve" i], [class*="authorize" i], [class*="consent" i], [data-testid*="approv" i], [data-testid*="permiss" i]';
    const checkModal = () => {
      if (window.__maamAutoApprove === true) { lastModal = null; return; }
      let present = false;
      const list = document.querySelectorAll(MODAL_SEL);
      for (let i = 0; i < list.length && i < 24; i++) {
        const el = list[i];
        const r = el.getBoundingClientRect();
        if (r.width < 80 || r.height < 40) continue;
        try {
          const st = getComputedStyle(el);
          if (st.display === 'none' || st.visibility === 'hidden') continue;
        } catch (_) {}
        present = true;
        break;
      }
      if (lastModal !== present) {
        lastModal = present;
        push('page', 'modal', { present, weak: true });
      }
    };

    window.__maamObsDrain = () => {
      try {
        if (!enabled()) { queue.length = 0; dropped = 0; return null; }
        queueContext();
        try { flushErrRepeats(); } catch (_) {}
        try { drainNet(); } catch (_) {}
        const p = pathCat();
        if (p !== lastPath) push('page', 'path', { from: lastPath, to: p });
        lastPath = p;
        try { checkAvatar(); } catch (_) {}
        try { checkModal(); } catch (_) {}
        const events = queue.splice(0, queue.length);
        const d = dropped;
        dropped = 0;
        return { bootTs, ageMs: Date.now() - bootTs, navType, pathCat: p, events, dropped: d };
      } catch (_) {
        return null;
      }
    };

    queueContext();
  } catch (_) {}
})();"#;

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;

  fn temp_log(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
      "maam-page-obs-{tag}-{}-{}",
      std::process::id(),
      now_ms()
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir.join(LOG_FILE)
  }

  #[test]
  fn whitelist_drops_unknown_and_free_text() {
    assert!(known_event("quota", "end"));
    assert!(!known_event("quota", "chat_text"));
    assert!(!known_event("chat", "message"));
    let detail = sanitize_detail(&json!({
      "outcome": "ok",
      "url": "https://muse.ai/thread/secret-uuid?token=abc",
      "message": "聊天原文",
      "host": "evil.example.com",
      "fp": "not-a-hash",
      "from_fp": "0123abcd",
      "force": "yes",
      "tp_hook": true,
      "status": 99999,
      "ms": -5,
      "n": 3.9
    }));
    assert_eq!(detail["outcome"], "ok");
    assert!(detail.get("url").is_none());
    assert!(detail.get("message").is_none());
    assert!(detail.get("host").is_none(), "非枚举主机必须丢弃");
    assert!(detail.get("fp").is_none());
    assert_eq!(detail["from_fp"], "0123abcd");
    assert!(detail.get("force").is_none(), "布尔字段不收字符串");
    assert_eq!(detail["tp_hook"], true);
    assert_eq!(detail["status"], 599, "数值 clamp");
    assert!(detail.get("ms").is_none());
    assert_eq!(detail["n"], 3);
    assert_eq!(sanitize_detail(&json!("原文")), json!({}));
    // Gemini 卡片诊断事件：枚举 / 数值 clamp / 布尔过白名单，
    // 未知 result 值丢弃。
    assert!(known_event("life", "tracking_prevention"));
    assert!(known_event("life", "card_probe"));
    let detail = sanitize_detail(&json!({
      "result": "readback_none",
      "frames": 99999,
      "google_frames": 2,
      "error": true
    }));
    assert_eq!(detail["result"], "readback_none");
    assert_eq!(detail["frames"], 1000);
    assert_eq!(detail["google_frames"], 2);
    assert_eq!(detail["error"], true);
    let detail = sanitize_detail(&json!({ "result": "自由文本" }));
    assert!(detail.get("result").is_none());
    // Gemini workspace 导航/探针：只记 host/path 类别与 authuser
    // 布尔，文档 ID / 完整 URL / 序号本身不进日志。
    assert!(known_event("life", "workspace_nav"));
    assert!(known_event("life", "workspace_probe"));
    assert_eq!(path_cat("/document/u/2/d/secret-doc-id/edit"), "document");
    assert_eq!(path_cat("/drive/u/0/my-drive"), "drive_home");
    assert_eq!(path_cat("/file/d/secret-file-id/view"), "drive_file");
    let detail = sanitize_detail(&json!({
      "host": "google_docs",
      "path": "document",
      "has_authuser": true,
      "authuser_match": false,
      "authuser_added": false,
      "result": "http_401",
      "authuser": 2,
      "url": "https://docs.google.com/document/d/secret-doc-id/edit?authuser=2"
    }));
    assert_eq!(detail["host"], "google_docs");
    assert_eq!(detail["path"], "document");
    assert_eq!(detail["has_authuser"], true);
    assert_eq!(detail["authuser_match"], false);
    assert_eq!(detail["result"], "http_401");
    assert!(detail.get("authuser").is_none(), "序号本身不落盘");
    assert!(detail.get("url").is_none(), "完整 URL 不落盘");
  }

  #[test]
  fn long_line_is_truncated_to_valid_json() {
    let line = render_line(
      1,
      "muse:12345678",
      Some(2),
      "page",
      "boot",
      json!({ "blob": "x".repeat(5000) }),
    );
    assert!(line.len() <= MAX_LINE_BYTES);
    let val: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(val["d"]["truncated"], true);
    assert!(!line.contains("xxxx"));
  }

  #[test]
  fn rotation_keeps_two_files_and_recent_reads_both() {
    let path = temp_log("rotate");
    for i in 0..40u64 {
      let line = render_line(
        1000 + i,
        "muse:12345678",
        Some(1),
        "page",
        "visibility",
        json!({ "vis": "visible" }),
      );
      append_line(&path, &line, 600);
    }
    assert!(rotated_path(&path).exists());
    assert!(std::fs::metadata(&path).unwrap().len() <= 600);
    let recent = recent_from(&path, 5);
    assert_eq!(recent.entry_count, 5);
    assert!(recent.truncated);
    assert_eq!(recent.newest_at_ms, Some(1039));
    assert_eq!(recent.text.lines().count(), 5);
    let all = recent_from(&path, 300);
    assert!(!all.truncated);
    assert!(all.entry_count < 40, "轮转只留两份");
    let removed = clear_files(&path);
    assert_eq!(removed, all.entry_count);
    assert_eq!(recent_from(&path, 300).entry_count, 0);
    assert_eq!(recent_from(&path, 300).text, "");
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
  }

  #[test]
  fn categories_never_leak_raw_values() {
    assert_eq!(host_cat(Some("muse.ai")), "muse");
    assert_eq!(host_cat(Some("vm-123.muse.ai")), "muse");
    assert_eq!(host_cat(Some("notmuse.ai")), "other");
    assert_eq!(host_cat(Some("accounts.google.com")), "google_auth");
    assert_eq!(host_cat(Some("docs.google.com")), "google_docs");
    assert_eq!(host_cat(Some("drive.google.com")), "google_drive");
    assert_eq!(host_cat(Some("abc.scf.usercontent.goog")), "google");
    assert_eq!(host_cat(None), "unknown");
    assert_eq!(
      path_cat("/thread/9f2c1b4a-0000-4000-8000-000000000000"),
      "thread"
    );
    assert_eq!(path_cat("/blocked"), "blocked");
    assert_eq!(path_cat("/"), "chat");
    assert_eq!(path_cat("/settings/profile"), "settings");
    assert_eq!(path_cat("/agent"), "agent");
    assert_eq!(path_cat("/u/2/agent"), "agent_user");
    assert_eq!(path_cat("/app"), "app");
    assert_eq!(path_cat("/u/2/app"), "app_user");
    assert_eq!(
      classify_page_error_summary("VM 唤醒接口返回 429（限流）"),
      ("vm_wake", Some(429))
    );
    assert_eq!(
      classify_page_error_summary("secret-host.example 请求返回 503"),
      ("other", Some(503))
    );
    assert_eq!(classify_page_error_summary("原因不明"), ("unknown", None));
    assert_eq!(
      acct_for_route_key("muse:9f2c1b4a-0000-4000-8000-000000000000").as_deref(),
      Some("muse:9f2c1b4a")
    );
    assert!(acct_for_route_key("hark:9f2c1b4a-0000").is_none());
  }
}
