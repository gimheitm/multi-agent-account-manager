use crate::protocol_client::{
  build_fresh_protocol_http_client, build_protocol_http_client, classify_http_status_after_send,
  evict_protocol_http_client, fetch_media_as_data_url, DirectUploadAttachment, ProtocolOutcome,
  ProtocolReply, ProtocolSendError, SendCertainty,
};
use crate::storage::{
  DirectApprovalOption, DirectApprovalRequest, GroupMediaAttachment, QuotaDetail,
};
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use uuid::Uuid;

const MUSE_ORIGIN: &str = "https://muse.ai";
const DEFAULT_MUSE_NOISE_WS: &str = "wss://hatch.metaaivm.com/v1/noise";
const DEFAULT_MUSE_SUB_ACTION_ID: &str = "40e0249eeae158685b6a8d0c3b203f53dd4f2c7d63";
const NOISE_PATTERN: &str = "Noise_XX_25519_AESGCM_SHA256";
const MAX_NOISE_CHUNK: usize = 60_000;
const MUSE_FS_CHUNK_BYTES: usize = 262_144;
// 上游收紧（376382cc）：大图不塞进 /chat/stream 的 JSON 内联，改走已有的
// /fs/write 分片 file_ref；分片追加失败的整文件回退也只对小文件做，
// 大文件整写只会再撞一次体积/超时上限，不如直接报追加错误。
const MUSE_INLINE_SINGLE_IMAGE_MAX: usize = 2 * 1024 * 1024;
const MUSE_INLINE_TOTAL_IMAGE_MAX: usize = 3 * 1024 * 1024;
const MUSE_SINGLE_WRITE_FALLBACK_MAX: usize = 8 * 1024 * 1024;
/// chat.stream 错误体只为提取 detail 累计，封顶防异常服务端无限灌。
const MUSE_CHAT_STREAM_ERR_BODY_MAX: usize = 64 * 1024;
const CREDS_CACHE_TTL: Duration = Duration::from_secs(240);
const SERVICE_DAEMON: u64 = 0;
const SERVICE_SENTINEL: u64 = 1;

static MUSE_CREDS_CACHE: OnceLock<Mutex<HashMap<String, (MuseGatewayCreds, Instant)>>> = OnceLock::new();
static MUSE_SUB_ACTION_ID: OnceLock<Mutex<Option<String>>> = OnceLock::new();
static MUSE_SIDE_CHAT_CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn side_chat_cache() -> &'static Mutex<HashMap<String, String>> {
  MUSE_SIDE_CHAT_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn muse_history_path(session_id: Option<&str>) -> String {
  match session_id.map(str::trim).filter(|s| !s.is_empty()) {
    Some(sid) => {
      let encoded: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("limit", "15")
        .append_pair("session_id", sid)
        .finish();
      format!("/chat/history?{encoded}")
    }
    None => "/chat/history?limit=15".to_string(),
  }
}

fn unwrap_muse_api_result(val: &Value) -> Result<&Value, String> {
  if val.get("ok").and_then(|v| v.as_bool()) == Some(false) {
    let err = format_muse_fs_error_detail(val);
    return Err(if err.is_empty() {
      "Muse API 返回 ok=false".to_string()
    } else {
      err
    });
  }
  Ok(val.get("result").unwrap_or(val))
}

fn extract_muse_session_id(val: &Value) -> Option<String> {
  let candidates = [
    Some(val),
    val.get("result"),
    val.get("data"),
    val.get("session"),
    val.get("result").and_then(|r| r.get("session")),
    val.get("result").and_then(|r| r.get("data")),
  ];
  for obj in candidates.into_iter().flatten() {
    if let Some(sid) = obj
      .get("session_id")
      .or_else(|| obj.get("id"))
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
    {
      return Some(sid.to_string());
    }
  }
  None
}

/// 群聊专属会话的 find-or-create（上游 v0.9.1 issue #37 修复的原语，
/// hybrid 收紧三处隐患）：
/// 1. session/list 失败/非 2xx/结构异常时直接报错，绝不静默新建——
///    否则每次列表抖动都会多建一个空旁聊、群上下文被切碎；
/// 2. 同标题命中多个不同会话时报错而不是取第一个——取错会把群消息
///    发进别人的会话；
/// 3. 新建后改名失败直接报错且不发提问——改名没落上、绑定又还没存下
///    时继续发送，重启后按标题找不到、又建一个空的。
/// 调用方拿到 sid 后把 muse://session/<sid> 存进群 thread_bindings，
/// 之后走绑定直达，不再依赖标题查找。
async fn ensure_side_chat_session(
  conn: &mut MuseNoiseConn,
  account_uuid: &str,
  title: &str,
) -> Result<String, String> {
  let clean_uuid = account_uuid.trim().to_ascii_lowercase();
  let clean_title = title.trim();
  let cache_key = format!("{clean_uuid}::{clean_title}");
  if let Ok(map) = side_chat_cache().lock() {
    if let Some(sid) = map.get(&cache_key) {
      if !sid.is_empty() {
        return Ok(sid.clone());
      }
    }
  }

  let (st, list_val) = conn
    .unary_json(SERVICE_DAEMON, "GET", "/api/session/list", &[], Duration::from_secs(12))
    .await
    .map_err(|e| format!("读取 Muse 会话列表失败，未发送：{}", e.message))?;
  if !(200..300).contains(&st) {
    let detail = format_muse_fs_error_detail(&list_val);
    return Err(if detail.is_empty() {
      format!("读取 Muse 会话列表失败 (HTTP {st})，未发送")
    } else {
      format!("读取 Muse 会话列表失败 (HTTP {st}): {detail}，未发送")
    });
  }
  let root = unwrap_muse_api_result(&list_val)
    .map_err(|detail| format!("读取 Muse 会话列表失败: {detail}，未发送"))?;
  let rows = root
    .get("sessions")
    .or_else(|| root.get("data").and_then(|d| d.get("sessions")))
    .and_then(|v| v.as_array())
    .or_else(|| root.as_array())
    .ok_or_else(|| "Muse 会话列表结构异常，未发送".to_string())?;
  let mut matched: Vec<String> = Vec::new();
  for row in rows {
    let is_archived = row.get("archived").and_then(|v| v.as_bool()) == Some(true);
    let is_deleted = row.get("deleted").and_then(|v| v.as_bool()) == Some(true);
    if is_archived || is_deleted {
      continue;
    }
    if row.get("title").and_then(|v| v.as_str()).is_some_and(|t| t.trim() == clean_title) {
      if let Some(sid) = extract_muse_session_id(row) {
        if !matched.contains(&sid) {
          matched.push(sid);
        }
      }
    }
  }
  if matched.len() > 1 {
    return Err(format!(
      "Muse 账号下有 {} 个同名会话「{clean_title}」，无法确定群聊专属会话，未发送；请在 Muse 里改名或删除多余的同名会话后重试",
      matched.len()
    ));
  }
  if let Some(sid) = matched.into_iter().next() {
    if let Ok(mut map) = side_chat_cache().lock() {
      map.insert(cache_key, sid.clone());
    }
    return Ok(sid);
  }

  let start_body = serde_json::json!({
    "method": "/api/session/start",
    "params": {
      "origin": "fresh",
      "lifecycle": "persistent"
    }
  })
  .to_string();
  let (st, start_val) = conn
    .unary_json(
      SERVICE_DAEMON,
      "POST",
      "/session/start",
      start_body.as_bytes(),
      Duration::from_secs(15),
    )
    .await
    .map_err(|e| format!("创建 Muse 群聊专属会话失败，未发送：{}", e.message))?;
  if !(200..300).contains(&st) {
    let detail = format_muse_fs_error_detail(&start_val);
    return Err(if detail.is_empty() {
      format!("创建 Muse 群聊专属会话失败 (HTTP {st})，未发送")
    } else {
      format!("创建 Muse 群聊专属会话失败 (HTTP {st}): {detail}，未发送")
    });
  }
  let _ = unwrap_muse_api_result(&start_val)
    .map_err(|detail| format!("创建 Muse 群聊专属会话失败: {detail}，未发送"))?;
  let sid = extract_muse_session_id(&start_val).ok_or_else(|| {
    let snippet: String = start_val.to_string().chars().take(200).collect();
    format!("Muse /session/start 未返回 session_id，未发送: {snippet}")
  })?;

  if !clean_title.is_empty() {
    let rename_body = serde_json::json!({
      "session_id": sid,
      "title": clean_title,
    })
    .to_string();
    let (rst, rename_val) = conn
      .unary_json(
        SERVICE_DAEMON,
        "POST",
        "/session/rename",
        rename_body.as_bytes(),
        Duration::from_secs(8),
      )
      .await
      .map_err(|e| {
        format!("Muse 群聊专属会话已创建但改名失败，未发送（避免重启后重复建空会话）：{}", e.message)
      })?;
    if !(200..300).contains(&rst) || unwrap_muse_api_result(&rename_val).is_err() {
      let detail = format_muse_fs_error_detail(&rename_val);
      return Err(if detail.is_empty() {
        format!("Muse 群聊专属会话已创建但改名失败 (HTTP {rst})，未发送")
      } else {
        format!("Muse 群聊专属会话已创建但改名失败 (HTTP {rst}): {detail}，未发送")
      });
    }
  }

  if let Ok(mut map) = side_chat_cache().lock() {
    map.insert(cache_key, sid.clone());
  }
  Ok(sid)
}

pub fn format_muse_session_thread_url(session_id: &str) -> String {
  format!("muse://session/{}", session_id.trim())
}

/// 只认明确的会话标识：muse://session/<id> 或带 session_id/session/sid
/// 查询参数的 URL。不猜路径段（如 /c/<id>）——猜错会把群消息发进
/// 错的会话；旧的 https 绑定记录由调用方当过期记录忽略并覆盖。
pub fn parse_muse_session_id_from_thread_url(thread_url: &str) -> Option<String> {
  let trimmed = thread_url.trim();
  if trimmed.is_empty() {
    return None;
  }
  if let Some(rest) = trimmed.strip_prefix("muse://session/") {
    let sid = rest.split(['?', '#', '/']).next().unwrap_or("").trim();
    if !sid.is_empty() {
      return Some(sid.to_string());
    }
    return None;
  }
  let parsed = url::Url::parse(trimmed).ok()?;
  for (k, v) in parsed.query_pairs() {
    if matches!(k.as_ref(), "session_id" | "session" | "sid") {
      let sid = v.trim();
      if !sid.is_empty() {
        return Some(sid.to_string());
      }
    }
  }
  None
}

fn side_chat_account_lock(account_uuid: &str) -> Arc<tokio::sync::Mutex<()>> {
  static LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
  let key = account_uuid.trim().to_ascii_lowercase();
  let map = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
  let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
  Arc::clone(
    guard
      .entry(key)
      .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
  )
}

#[derive(Debug, Clone)]
pub struct MuseAccountStatus {
  pub quota_text: Option<String>,
  pub quota_percent: Option<u8>,
  pub quota_detail: Option<QuotaDetail>,
}

#[derive(Debug, Clone)]
pub struct MuseGatewayCreds {
  pub vm_id: String,
  pub gateway_url: String,
  pub auth_token: String,
  pub notary_token: Option<String>,
}

fn muse_creds_cache_key(cookie_header: &str, proxy_url: Option<&url::Url>) -> String {
  let mut hasher = Sha256::new();
  hasher.update(cookie_header.as_bytes());
  hasher.update(b"|");
  hasher.update(proxy_url.map(|u| u.as_str()).unwrap_or("").as_bytes());
  let digest = hasher.finalize();
  digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn resolve_noise_ws_url(gateway_url: &str) -> url::Url {
  let trimmed = gateway_url.trim();
  if !trimmed.is_empty() {
    let normalized = if trimmed.starts_with("wss://") || trimmed.starts_with("ws://") {
      trimmed.to_string()
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
      format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
      format!("ws://{rest}")
    } else if trimmed.contains('.') {
      format!("wss://{trimmed}")
    } else {
      String::new()
    };
    if let Ok(mut parsed) = url::Url::parse(&normalized) {
      if let Some(host) = parsed.host_str() {
        let low = host.to_ascii_lowercase();
        let is_public_gateway = low == "hatch.metaaivm.com"
          || low.ends_with(".metaaivm.com")
          || low.ends_with(".muse.ai")
          || low.ends_with(".meta.ai");
        if is_public_gateway {
          let cur_path = parsed.path().trim_end_matches('/');
          if cur_path.is_empty() || !cur_path.ends_with("/v1/noise") {
            parsed.set_path("/v1/noise");
          }
          parsed.set_query(None);
          return parsed;
        }
      }
    }
  }
  url::Url::parse(DEFAULT_MUSE_NOISE_WS).unwrap()
}

fn muse_headers(cookie_header: &str) -> reqwest::header::HeaderMap {
  let mut h = reqwest::header::HeaderMap::new();
  if let Ok(v) = reqwest::header::HeaderValue::from_str(cookie_header) {
    h.insert(reqwest::header::COOKIE, v);
  }
  h.insert(
    reqwest::header::ORIGIN,
    reqwest::header::HeaderValue::from_static(MUSE_ORIGIN),
  );
  h.insert(
    reqwest::header::REFERER,
    reqwest::header::HeaderValue::from_static("https://muse.ai/"),
  );
  h.insert(
    reqwest::header::ACCEPT,
    reqwest::header::HeaderValue::from_static("application/json"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-ch-ua"),
    reqwest::header::HeaderValue::from_static("\"Chromium\";v=\"136\", \"Google Chrome\";v=\"136\", \"Not.A/Brand\";v=\"99\""),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-ch-ua-mobile"),
    reqwest::header::HeaderValue::from_static("?0"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-ch-ua-platform"),
    reqwest::header::HeaderValue::from_static("\"macOS\""),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-fetch-site"),
    reqwest::header::HeaderValue::from_static("same-origin"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-fetch-mode"),
    reqwest::header::HeaderValue::from_static("cors"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-fetch-dest"),
    reqwest::header::HeaderValue::from_static("empty"),
  );
  h
}


/// 401/403 WAF 区分（上游 v0.9.5）：403 且 body 是 HTML/Cloudflare
/// 挑战页 = 风控拦截（查代理节点），不是登录过期；误判方向是提示
/// 查代理而非误报重登。401 恒为登录失效。
fn is_waf_403_body(body: &str) -> bool {
  let low = body.trim_start().to_ascii_lowercase();
  low.starts_with('<')
    || low.contains("<!doctype html")
    || low.contains("<html")
    || low.contains("just a moment")
    || low.contains("cloudflare")
    || low.contains("attention required")
    || low.contains("captcha")
    || low.contains("access denied")
}

pub async fn auth_check(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<bool> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let Ok(client) = build_protocol_http_client(proxy_url, 15) else {
    return ProtocolOutcome::FallbackWebView("初始化 Muse 协议客户端失败".to_string());
  };
  let resp = match client
    .post(format!("{MUSE_ORIGIN}/api/auth/check"))
    .headers(muse_headers(cookie_header))
    .json(&serde_json::json!({}))
    .send()
    .await
  {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Muse 鉴权请求失败: {e}")),
  };
  let status = resp.status().as_u16();
  let body_text = resp.text().await.unwrap_or_default();
  if status == 401 {
    return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
  }
  if status == 403 {
    if is_waf_403_body(&body_text) {
      return ProtocolOutcome::FallbackWebView(
        "Muse 鉴权被风控拦截(403)，请检查代理节点".to_string(),
      );
    }
    return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
  }
  if let Ok(v) = serde_json::from_str::<Value>(&body_text) {
    if v.get("ok").and_then(|b| b.as_bool()) == Some(true) {
      return ProtocolOutcome::Ok(true);
    }
    return ProtocolOutcome::NeedsAuth("Muse 会话未登录".to_string());
  }
  ProtocolOutcome::FallbackWebView("Muse 鉴权响应解析失败".to_string())
}

fn format_muse_reset_epoch(raw_ts: f64) -> Option<String> {
  if raw_ts <= 1_000_000_000.0 {
    return None;
  }
  let secs = if raw_ts > 100_000_000_000.0 {
    (raw_ts / 1000.0).round() as i64
  } else {
    raw_ts.round() as i64
  };
  let now_secs = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs() as i64)
    .unwrap_or(0);
  let diff = secs - now_secs;
  if diff <= 60 {
    return Some("即将重置".to_string());
  }
  let mins = (diff + 59) / 60;
  if mins < 60 {
    return Some(format!("约 {mins} 分钟后重置"));
  }
  let hours = mins / 60;
  if hours < 24 {
    return Some(format!("约 {hours} 小时后重置"));
  }
  let days = (hours + 11) / 24;
  Some(format!("约 {days} 天后重置"))
}

fn map_muse_subscription_value(node: &Value) -> Option<(Option<String>, Option<u8>, QuotaDetail)> {
  let s = if node.get("subscription").and_then(|sub| sub.get("usage")).is_some() {
    node.get("subscription")?
  } else {
    node
  };
  let u = s.get("usage")?.as_object()?;
  let has_usage_keys = ["state", "percentUsed", "percent_used", "quotaStatus", "quota_status"]
    .iter()
    .any(|k| u.contains_key(*k));
  if !has_usage_keys {
    return None;
  }
  let sub_type = s
    .get("subscriptionType")
    .or_else(|| s.get("subscription_type"))
    .and_then(|v| v.as_str())
    .unwrap_or("");
  let tier_name = s
    .get("tier")
    .and_then(|t| t.get("name"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|t| !t.is_empty());
  let plan_label = s
    .get("usageRowLabel")
    .or_else(|| s.get("usage_row_label"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|t| !t.is_empty())
    .or(tier_name)
    .unwrap_or(match sub_type {
      "PAID" => "订阅版",
      "COMPLIMENTARY" => "赠送版",
      "FREE" => "免费版",
      _ => "基础额度",
    })
    .to_string();

  let state_str = u.get("state").and_then(|v| v.as_str()).unwrap_or("");
  let q_status = u
    .get("quotaStatus")
    .or_else(|| u.get("quota_status"))
    .and_then(|v| v.as_str())
    .unwrap_or("");
  let raw_pct = u
    .get("percentUsed")
    .or_else(|| u.get("percent_used"))
    .and_then(|v| v.as_f64());
  let plan_used_percent = if state_str != "UNLIMITED" {
    if let Some(p) = raw_pct.filter(|p| p.is_finite()) {
      Some(p.round().clamp(0.0, 100.0) as u8)
    } else if q_status == "DEPLETED" {
      Some(100)
    } else {
      None
    }
  } else {
    None
  };

  let raw_val = s
    .get("usageRowValueLabel")
    .or_else(|| s.get("usage_row_value_label"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|t| !t.is_empty())
    .map(ToString::to_string);
  let plan_value = raw_val.unwrap_or_else(|| {
    if state_str == "UNLIMITED" {
      "无限额度".to_string()
    } else if let Some(up) = plan_used_percent {
      format!("已使用 {up}%")
    } else if q_status == "DEPLETED" {
      "已用尽".to_string()
    } else if q_status == "LOW" {
      "额度偏低".to_string()
    } else {
      "额度充足".to_string()
    }
  });

  let mut plan_subtext = s
    .get("statusSubtitle")
    .or_else(|| s.get("status_subtitle"))
    .or_else(|| s.get("usageRowFooter"))
    .or_else(|| s.get("usage_row_footer"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|t| !t.is_empty())
    .map(ToString::to_string);
  if plan_subtext.is_none() {
    if let Some(ts) = u
      .get("resetsAt")
      .or_else(|| u.get("resets_at"))
      .and_then(|v| v.as_f64())
    {
      plan_subtext = format_muse_reset_epoch(ts);
    }
  }

  let topup_val = s
    .get("topupRowValueLabel")
    .or_else(|| s.get("topup_row_value_label"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|t| !t.is_empty())
    .map(ToString::to_string);
  let topup_bal = s
    .get("topupBalance")
    .or_else(|| s.get("topup_balance"))
    .and_then(|v| v.as_f64());
  let topup_tot = s
    .get("topupTotal")
    .or_else(|| s.get("topup_total"))
    .and_then(|v| v.as_f64());

  let (extra_label, extra_value, extra_subtext, extra_used_percent) =
    if topup_val.is_some() || topup_tot.is_some_and(|t| t > 0.0) {
      let label = s
        .get("topupRowLabel")
        .or_else(|| s.get("topup_row_label"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .unwrap_or("额外的使用额度")
        .to_string();
      let used_pct = topup_tot
        .filter(|t| *t > 0.0)
        .zip(topup_bal)
        .map(|(t, b)| (((t - b) / t) * 100.0).round().clamp(0.0, 100.0) as u8);
      let val = topup_val.or_else(|| used_pct.map(|p| format!("已使用 {p}%")));
      (Some(label), val, Some("从不过期".to_string()), used_pct)
    } else {
      (None, None, None, None)
    };

  let rem_pct = plan_used_percent.map(|p| 100u8.saturating_sub(p));
  let detail = QuotaDetail {
    plan_label,
    plan_value: plan_value.clone(),
    plan_subtext,
    plan_used_percent,
    extra_label,
    extra_value,
    extra_subtext,
    extra_used_percent,
  };
  Some((Some(plan_value), rem_pct, detail))
}

fn find_muse_sub_in_value(val: &Value, depth: u8) -> Option<(Option<String>, Option<u8>, QuotaDetail)> {
  if depth > 4 {
    return None;
  }
  if let Some(found) = map_muse_subscription_value(val) {
    return Some(found);
  }
  match val {
    Value::Object(map) => {
      for child in map.values() {
        if let Some(found) = find_muse_sub_in_value(child, depth + 1) {
          return Some(found);
        }
      }
    }
    Value::Array(arr) => {
      for child in arr {
        if let Some(found) = find_muse_sub_in_value(child, depth + 1) {
          return Some(found);
        }
      }
    }
    _ => {}
  }
  None
}

fn parse_muse_subscription_response(body: &str) -> Option<(Option<String>, Option<u8>, QuotaDetail)> {
  for line in body.lines() {
    let trimmed = line.trim();
    let Some(start) = trimmed.find(['{', '[']) else {
      continue;
    };
    if let Ok(val) = serde_json::from_str::<Value>(&trimmed[start..]) {
      if let Some(found) = find_muse_sub_in_value(&val, 0) {
        return Some(found);
      }
    }
  }
  None
}

fn extract_muse_sub_action_id_from_script(js: &str) -> Option<String> {
  let needle = "fetchSubscriptionAction";
  let pos = js.find(needle)?;
  let window_start = pos.saturating_sub(220);
  let slice = &js[window_start..pos];
  let ref_idx = slice.rfind("createServerReference").unwrap_or(0);
  for part in slice[ref_idx..].split('"').rev() {
    if (32..=64).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_hexdigit()) {
      return Some(part.to_string());
    }
  }
  None
}

async fn discover_muse_sub_action_id(
  client: &reqwest::Client,
  cookie_header: &str,
) -> Option<String> {
  let html = client
    .get(format!("{MUSE_ORIGIN}/"))
    .headers(muse_headers(cookie_header))
    .send()
    .await
    .ok()?
    .text()
    .await
    .ok()?;
  let mut script_paths = Vec::new();
  let mut rest = html.as_str();
  while let Some(idx) = rest.find("/_next/static/") {
    let sub = &rest[idx..];
    if let Some(end) = sub.find(['"', '\'']) {
      let path = &sub[..end];
      if path.ends_with(".js") && !script_paths.contains(&path.to_string()) {
        script_paths.push(path.to_string());
        if script_paths.len() >= 12 {
          break;
        }
      }
      rest = &sub[end..];
    } else {
      break;
    }
  }
  for path in script_paths {
    if let Ok(resp) = client
      .get(format!("{MUSE_ORIGIN}{path}"))
      .headers(muse_headers(cookie_header))
      .send()
      .await
    {
      if let Ok(js) = resp.text().await {
        if let Some(id) = extract_muse_sub_action_id_from_script(&js) {
          return Some(id);
        }
      }
    }
  }
  None
}

async fn post_muse_sub_action(
  client: &reqwest::Client,
  cookie_header: &str,
  action_id: &str,
) -> Option<(Option<String>, Option<u8>, QuotaDetail)> {
  let mut h = muse_headers(cookie_header);
  h.insert(
    reqwest::header::ACCEPT,
    reqwest::header::HeaderValue::from_static("text/x-component"),
  );
  h.insert(
    reqwest::header::CONTENT_TYPE,
    reqwest::header::HeaderValue::from_static("text/plain;charset=UTF-8"),
  );
  if let Ok(v) = reqwest::header::HeaderValue::from_str(action_id) {
    h.insert(reqwest::header::HeaderName::from_static("next-action"), v);
  }
  let resp = client
    .post(format!("{MUSE_ORIGIN}/"))
    .headers(h)
    .body("[{\"includeAgreement\":true}]")
    .send()
    .await
    .ok()?;
  if !resp.status().is_success() {
    return None;
  }
  let body = resp.text().await.ok()?;
  parse_muse_subscription_response(&body)
}

pub async fn fetch_account_status(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<MuseAccountStatus> {
  match auth_check(proxy_url, cookie_header).await {
    ProtocolOutcome::NeedsAuth(msg) => return ProtocolOutcome::NeedsAuth(msg),
    ProtocolOutcome::FallbackWebView(msg) => return ProtocolOutcome::FallbackWebView(msg),
    // 鉴权检查不发有副作用的请求，实际不会产生待确认；按回退处理保底。
    ProtocolOutcome::SentUnconfirmed { reason, .. } => {
      return ProtocolOutcome::FallbackWebView(reason)
    }
    ProtocolOutcome::Ok(_) | ProtocolOutcome::NeedsApproval { .. } => {}
  }
  let Ok(client) = build_protocol_http_client(proxy_url, 15) else {
    return ProtocolOutcome::Ok(MuseAccountStatus {
      quota_text: None,
      quota_percent: None,
      quota_detail: None,
    });
  };
  let action_id = MUSE_SUB_ACTION_ID
    .get_or_init(|| Mutex::new(None))
    .lock()
    .ok()
    .and_then(|g| g.clone())
    .unwrap_or_else(|| DEFAULT_MUSE_SUB_ACTION_ID.to_string());

  let mut parsed = post_muse_sub_action(&client, cookie_header, &action_id).await;
  if parsed.is_none() {
    if let Some(fresh_id) = discover_muse_sub_action_id(&client, cookie_header).await {
      if fresh_id != action_id {
        if let Ok(mut g) = MUSE_SUB_ACTION_ID.get_or_init(|| Mutex::new(None)).lock() {
          *g = Some(fresh_id.clone());
        }
        parsed = post_muse_sub_action(&client, cookie_header, &fresh_id).await;
      }
    }
  }

  let (quota_text, quota_percent, quota_detail) = match parsed {
    Some((qt, qp, qd)) => (qt, qp, Some(qd)),
    None => (None, None, None),
  };
  ProtocolOutcome::Ok(MuseAccountStatus {
    quota_text,
    quota_percent,
    quota_detail,
  })
}

pub async fn fetch_gateway_creds(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<MuseGatewayCreds> {
  // 上游 v0.6.2 唤醒重试：VM 冷启动/网络抖动时在 50 秒内反复 wake + lease，
  // 单次 lease 网络错误不再立刻放弃（连续 3 次才停），浏览器伴侣等协议线受益。
  // 手里的 client 可换：驱逐缓存不影响已 clone 的连接池，必须连手里这份一起换。
  let mut client = client.clone();
  let mut evicted_stale_client = false;
  let mut leased: Option<(String, String, String)> = None;
  let mut fatal_status: Option<String> = None;
  let mut last_lease_err: Option<String> = None;
  let deadline = tokio::time::Instant::now() + Duration::from_secs(50);
  let mut consecutive_net_errs = 0usize;

  'wake_loop: for round in 0..14usize {
    let rem_secs = deadline
      .saturating_duration_since(tokio::time::Instant::now())
      .as_secs();
    if rem_secs < 2 {
      break 'wake_loop;
    }
    if round % 3 == 0 {
      let _ = client
        .post(format!("{MUSE_ORIGIN}/api/hatch/vm/wake"))
        .headers(muse_headers(cookie_header))
        .timeout(Duration::from_secs(rem_secs.min(4)))
        .json(&serde_json::json!({ "retry_count": round }))
        .send()
        .await;
    }

    for vm_type in ["standard", "hatch_vm"] {
      let step_rem_secs = deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .as_secs();
      if step_rem_secs < 2 {
        break 'wake_loop;
      }
      let resp = match client
        .post(format!("{MUSE_ORIGIN}/api/hatch/lease-vm"))
        .headers(muse_headers(cookie_header))
        .timeout(Duration::from_secs(step_rem_secs.min(15)))
        .json(&serde_json::json!({ "vmType": vm_type }))
        .send()
        .await
      {
        Ok(r) => {
          consecutive_net_errs = 0;
          r
        }
        Err(e) => {
          consecutive_net_errs += 1;
          last_lease_err = Some(e.to_string());
          // 循环内首次网络错误：怀疑缓存连接池里的连接已死（代理重启/空闲被掐），
          // 驱逐该代理缓存并换 fresh client（仍走同一代理），后续轮次用新池。
          // 只做一次、不重置 consecutive_net_errs：50 秒 / 连续 3 次的预算不变，
          // fresh 至少还剩 2 次 lease 机会。HTTP 状态错误是 Ok(resp)，不触发。
          if !evicted_stale_client {
            evicted_stale_client = true;
            evict_protocol_http_client(proxy_url);
            if let Ok(fresh) = build_fresh_protocol_http_client(proxy_url, 30) {
              client = fresh;
            }
          }
          if consecutive_net_errs >= 3 {
            break 'wake_loop;
          }
          continue;
        }
      };
      if resp.status().as_u16() == 401 {
        return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
      }
      if resp.status().as_u16() == 403 {
        let body_text = resp.text().await.unwrap_or_default();
        if is_waf_403_body(&body_text) {
          return ProtocolOutcome::FallbackWebView(
            "Muse lease-vm 触发站点风控(403)，请检查代理节点".to_string(),
          );
        }
        return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
      }
      if !resp.status().is_success() {
        continue;
      }
      if let Ok(v) = resp.json::<Value>().await {
        let status = v.get("status").and_then(|s| s.as_str()).unwrap_or("");
        let gw = v.get("gatewayUrl").and_then(|s| s.as_str()).unwrap_or("");
        let vm_name = v.get("vmName").and_then(|s| s.as_str()).unwrap_or("");
        let vm_id = v
          .get("vmId")
          .and_then(|s| s.as_str())
          .filter(|s| !s.is_empty())
          .unwrap_or(vm_name);
        if status == "assigned" && !gw.is_empty() && !vm_id.is_empty() {
          leased = Some((
            vm_id.to_string(),
            if vm_name.is_empty() { vm_id.to_string() } else { vm_name.to_string() },
            gw.to_string(),
          ));
          break 'wake_loop;
        }
        let status_l = status.trim().to_ascii_lowercase();
        if matches!(
          status_l.as_str(),
          "error" | "failed" | "disconnected" | "suspended" | "banned" | "denied" | "disabled"
        ) {
          fatal_status = Some(status.trim().to_string());
          break 'wake_loop;
        }
      }
    }

    if round < 13 {
      let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
      if rem <= Duration::from_millis(200) {
        break 'wake_loop;
      }
      tokio::time::sleep(rem.min(Duration::from_millis(1800))).await;
    }
  }

  let Some((vm_id, vm_name, gateway_url)) = leased else {
    let msg = fatal_status
      .map(|s| format!("Muse VM 状态异常 ({s})，回退 WebView"))
      .or_else(|| last_lease_err.map(|e| format!("Muse lease-vm 失败: {e}")))
      .unwrap_or_else(|| "Muse VM 暂未分配，回退 WebView".to_string());
    return ProtocolOutcome::FallbackWebView(msg);
  };

  // token 网络错误驱逐 + fresh 重试一次（lease 阶段换过也照样允许再换一次；
  // 无代理时 evict 是 no-op，fresh 直连重试同样有价值）。fresh 构建失败则报第一次的错误。
  let token_body = serde_json::json!({ "vmAddress": gateway_url, "vmName": vm_name });
  let mut tok_res = client
    .post(format!("{MUSE_ORIGIN}/api/hatch/token"))
    .headers(muse_headers(cookie_header))
    .json(&token_body)
    .send()
    .await;
  if tok_res.is_err() {
    evict_protocol_http_client(proxy_url);
    tokio::time::sleep(Duration::from_millis(250)).await;
    if let Ok(fresh) = build_fresh_protocol_http_client(proxy_url, 30) {
      client = fresh;
      tok_res = client
        .post(format!("{MUSE_ORIGIN}/api/hatch/token"))
        .headers(muse_headers(cookie_header))
        .json(&token_body)
        .send()
        .await;
    }
  }
  let tok_resp = match tok_res {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Muse 获取 token 失败: {e}")),
  };
  let tok_status = tok_resp.status().as_u16();
  if tok_status == 401 {
    return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
  }
  if tok_status == 403 {
    let body_text = tok_resp.text().await.unwrap_or_default();
    if is_waf_403_body(&body_text) {
      return ProtocolOutcome::FallbackWebView(
        "Muse 获取 token 触发站点风控(403)，请检查代理节点".to_string(),
      );
    }
    return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
  }
  if !(200..300).contains(&tok_status) {
    return ProtocolOutcome::FallbackWebView(format!(
      "Muse 获取 token 返回 HTTP {tok_status}"
    ));
  }
  let Ok(tok_json) = tok_resp.json::<Value>().await else {
    return ProtocolOutcome::FallbackWebView("Muse token JSON 无效".to_string());
  };
  let Some(auth_token) = tok_json.get("token").and_then(|s| s.as_str()).filter(|s| !s.is_empty()) else {
    return ProtocolOutcome::FallbackWebView("Muse 缺少 gateway auth_token".to_string());
  };

  let mut notary_token = tok_json
    .get("notary_token")
    .and_then(|s| s.as_str())
    .map(ToString::to_string);
  if notary_token.is_none() {
    if let Ok(nr) = client
      .post(format!("{MUSE_ORIGIN}/api/hatch/noise-notary-token"))
      .headers(muse_headers(cookie_header))
      .json(&serde_json::json!({ "vmName": vm_name }))
      .send()
      .await
    {
      if let Ok(nv) = nr.json::<Value>().await {
        notary_token = nv
          .get("notaryToken")
          .or_else(|| nv.get("notary_token"))
          .and_then(|s| s.as_str())
          .map(ToString::to_string);
      }
    }
  }
  if notary_token
    .as_deref()
    .is_some_and(|t| t.starts_with("delegation."))
  {
    return ProtocolOutcome::FallbackWebView("机密 VM (CVM) 需网页端证明，自动回退 WebView".to_string());
  }

  ProtocolOutcome::Ok(MuseGatewayCreds {
    vm_id,
    gateway_url,
    auth_token: auth_token.to_string(),
    notary_token,
  })
}

pub struct PbWriter(Vec<u8>);

impl PbWriter {
  pub fn new() -> Self {
    Self(Vec::new())
  }
  fn varint(&mut self, mut v: u64) {
    while v > 0x7f {
      self.0.push(((v & 0x7f) as u8) | 0x80);
      v >>= 7;
    }
    self.0.push(v as u8);
  }
  fn tag(&mut self, field: u32, wire: u32) {
    self.varint(((field << 3) | wire) as u64);
  }
  pub fn uint(mut self, field: u32, v: u64) -> Self {
    self.tag(field, 0);
    self.varint(v);
    self
  }
  pub fn bool(self, field: u32, v: bool) -> Self {
    self.uint(field, if v { 1 } else { 0 })
  }
  pub fn bytes(mut self, field: u32, v: &[u8]) -> Self {
    self.tag(field, 2);
    self.varint(v.len() as u64);
    self.0.extend_from_slice(v);
    self
  }
  pub fn string(self, field: u32, v: &str) -> Self {
    self.bytes(field, v.as_bytes())
  }
  pub fn finish(self) -> Vec<u8> {
    self.0
  }
}

pub struct PbField<'a> {
  pub field: u32,
  pub int: Option<u64>,
  pub bytes: Option<&'a [u8]>,
}

pub fn pb_decode(buf: &[u8]) -> Result<Vec<PbField<'_>>, String> {
  let mut out = Vec::new();
  let mut pos = 0usize;
  let read_varint = |p: &mut usize| -> Result<u64, String> {
    let mut res = 0u64;
    let mut shift = 0u32;
    loop {
      if *p >= buf.len() {
        return Err("pb: truncated varint".to_string());
      }
      let b = buf[*p];
      *p += 1;
      res |= ((b & 0x7f) as u64) << shift;
      if (b & 0x80) == 0 {
        return Ok(res);
      }
      shift += 7;
      if shift > 63 {
        return Err("pb: varint overflow".to_string());
      }
    }
  };
  while pos < buf.len() {
    let key = read_varint(&mut pos)? as u32;
    let field = key >> 3;
    let wire = key & 7;
    if field == 0 {
      return Err("pb: field 0".to_string());
    }
    match wire {
      0 => {
        let v = read_varint(&mut pos)?;
        out.push(PbField { field, int: Some(v), bytes: None });
      }
      2 => {
        let len = read_varint(&mut pos)? as usize;
        if pos + len > buf.len() {
          return Err("pb: truncated bytes".to_string());
        }
        out.push(PbField {
          field,
          int: None,
          bytes: Some(&buf[pos..pos + len]),
        });
        pos += len;
      }
      1 => pos = (pos + 8).min(buf.len()),
      5 => pos = (pos + 4).min(buf.len()),
      _ => return Err(format!("pb: unsupported wire {wire}")),
    }
  }
  Ok(out)
}

fn pb_get<'a>(fields: &'a [PbField<'a>], n: u32) -> Option<&'a PbField<'a>> {
  fields.iter().find(|f| f.field == n)
}

fn encrypt_noise_request(
  transport: &mut snow::StatelessTransportState,
  send_nonce: &mut u64,
  stream_id: u64,
  service: u64,
  verb: &str,
  path: &str,
  body: &[u8],
) -> Result<Vec<Vec<u8>>, String> {
  let mut app = PbWriter::new()
    .string(1, verb)
    .string(2, path)
    .bytes(
      3,
      &PbWriter::new()
        .string(1, "Accept-Encoding")
        .string(2, "identity")
        .finish(),
    );
  if verb != "GET" || !body.is_empty() {
    app = app.bytes(
      3,
      &PbWriter::new()
        .string(1, "content-type")
        .string(2, "application/json")
        .finish(),
    );
  }
  if !body.is_empty() {
    app = app.bytes(4, body);
  }
  let app_bytes = app.bool(5, true).finish();
  let service_frame = PbWriter::new().uint(1, stream_id).bytes(2, &app_bytes).finish();
  let mut sr_writer = PbWriter::new();
  if service != 0 {
    sr_writer = sr_writer.uint(1, service);
  }
  let service_req = sr_writer.bytes(2, &service_frame).finish();

  let total = ((service_req.len() + MAX_NOISE_CHUNK - 1) / MAX_NOISE_CHUNK).max(1);
  let chunk_id: u64 = rand::random();
  let mut frames = Vec::with_capacity(total);
  for i in 0..total {
    let start = i * MAX_NOISE_CHUNK;
    let end = ((i + 1) * MAX_NOISE_CHUNK).min(service_req.len());
    let plain = PbWriter::new()
      .uint(1, chunk_id)
      .uint(2, i as u64)
      .uint(3, total as u64)
      .bytes(4, &service_req[start..end])
      .finish();
    let mut out = vec![0u8; plain.len() + 16];
    let n = transport
      .write_message(*send_nonce, &plain, &mut out)
      .map_err(|e| format!("Noise 加密帧失败: {e}"))?;
    *send_nonce += 1;
    out.truncate(n);
    frames.push(out);
  }
  Ok(frames)
}

async fn get_cached_or_fetch_creds(
  client: &reqwest::Client,
  cookie_header: &str,
  proxy_url: Option<&url::Url>,
  force_refresh: bool,
) -> ProtocolOutcome<MuseGatewayCreds> {
  let key = muse_creds_cache_key(cookie_header, proxy_url);
  let cache = MUSE_CREDS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
  if force_refresh {
    if let Ok(mut guard) = cache.lock() {
      guard.remove(&key);
    }
  } else if let Ok(mut guard) = cache.lock() {
    if let Some((creds, exp)) = guard.get(&key) {
      if Instant::now() < *exp {
        return ProtocolOutcome::Ok(creds.clone());
      }
      guard.remove(&key);
    }
  }

  match fetch_gateway_creds(client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(creds) => {
      if let Ok(mut guard) = cache.lock() {
        if guard.len() > 64 {
          guard.clear();
        }
        guard.insert(key, (creds.clone(), Instant::now() + CREDS_CACHE_TTL));
      }
      ProtocolOutcome::Ok(creds)
    }
    other => other,
  }
}

enum MuseReadErr {
  Timeout,
  Fatal(String),
}

enum MuseStreamEvent {
  Response {
    stream_id: u64,
    status: u64,
    body: Vec<u8>,
    end_body: bool,
  },
  BodyChunk {
    stream_id: u64,
    data: Vec<u8>,
    end_body: bool,
  },
  Reset {
    stream_id: u64,
    code: u64,
    reason: String,
  },
}

impl MuseStreamEvent {
  fn stream_id(&self) -> u64 {
    match self {
      MuseStreamEvent::Response { stream_id, .. }
      | MuseStreamEvent::BodyChunk { stream_id, .. }
      | MuseStreamEvent::Reset { stream_id, .. } => *stream_id,
    }
  }
}

/// /chat/stream 本身的终局：非 2xx（body 已累计完或被 Reset/断连截断）
/// 或无错误状态的 Reset。注意这条流的请求在监视开始前就已写出，
/// 所以终局只能按 hybrid 的 sent-unconfirmed 语义分流（见
/// `muse_chat_stream_terminal_outcome`），不能照抄上游一律回退网页。
#[derive(Debug, Clone, PartialEq, Eq)]
enum MuseChatStreamTerminal {
  HttpError { status: u64, body: Vec<u8> },
  Reset { code: u64, reason: String },
}

/// 监视已发出的 /chat/stream 流。放在连接上而不是流读取循环里：
/// 审批探针（unary_json）会读走非目标流事件，若不在那一层拦截，
/// chat.stream 的非 2xx/Reset 会被当订阅字节吞掉、只能等满超时。
struct MuseChatStreamWatch {
  stream_id: u64,
  err_status: Option<u64>,
  err_body: Vec<u8>,
  terminal: Option<MuseChatStreamTerminal>,
}

impl MuseChatStreamWatch {
  fn new(stream_id: u64) -> Self {
    Self {
      stream_id,
      err_status: None,
      err_body: Vec::new(),
      terminal: None,
    }
  }

  fn extend_err_body(&mut self, bytes: &[u8]) {
    let room = MUSE_CHAT_STREAM_ERR_BODY_MAX.saturating_sub(self.err_body.len());
    self.err_body.extend_from_slice(&bytes[..bytes.len().min(room)]);
  }

  fn finish_http_error(&mut self) {
    if let Some(status) = self.err_status.take() {
      self.terminal = Some(MuseChatStreamTerminal::HttpError {
        status,
        body: std::mem::take(&mut self.err_body),
      });
    }
  }

  /// 返回 true 表示事件已被监视消费（错误体/Reset），调用方不要再把
  /// 它当订阅字节处理。2xx 响应与无错误状态的 body 块不消费，
  /// 保持原有 push_sub_bytes 行为。
  fn observe(&mut self, ev: &MuseStreamEvent) -> bool {
    if ev.stream_id() != self.stream_id || self.terminal.is_some() {
      return ev.stream_id() == self.stream_id && self.terminal.is_some();
    }
    match ev {
      MuseStreamEvent::Response {
        status,
        body,
        end_body,
        ..
      } => {
        if self.err_status.is_none() && (200..300).contains(status) {
          return false;
        }
        // 首个非 2xx 定状态码；异常的后续 Response 只并入错误体。
        if self.err_status.is_none() {
          self.err_status = Some(*status);
        }
        self.extend_err_body(body);
        if *end_body {
          self.finish_http_error();
        }
        true
      }
      MuseStreamEvent::BodyChunk { data, end_body, .. } => {
        if self.err_status.is_none() {
          return false;
        }
        self.extend_err_body(data);
        if *end_body {
          self.finish_http_error();
        }
        true
      }
      MuseStreamEvent::Reset { code, reason, .. } => {
        if self.err_status.is_some() {
          // 错误体没等到 end_body 就被重置：用已累计的部分报 HTTP 错误。
          self.finish_http_error();
        } else {
          self.terminal = Some(MuseChatStreamTerminal::Reset {
            code: *code,
            reason: reason.clone(),
          });
        }
        true
      }
    }
  }

  /// 取走终局。`flush_pending` 时（断连/等满期限）未收尾的非 2xx
  /// 也按已累计 body 结案，不把状态码/detail 丢成泛化超时。
  fn take_terminal(&mut self, flush_pending: bool) -> Option<MuseChatStreamTerminal> {
    if flush_pending && self.terminal.is_none() {
      self.finish_http_error();
    }
    self.terminal.take()
  }
}

/// detail 里疑似凭据的值打码：服务端错误体正常不该回显请求头，
/// 但文案会进 UI/日志，宁可多打一层。只打「敏感键=值 / 敏感键: 值 /
/// Bearer 值」，不误伤 "session expired" 这类普通措辞。
fn scrub_muse_error_detail(raw: &str) -> String {
  const SENSITIVE_KEYS: [&str; 8] = [
    "cookie",
    "authorization",
    "auth_token",
    "access_token",
    "notary_token",
    "password",
    "secret",
    "api_key",
  ];
  let mut out: Vec<String> = Vec::new();
  let mut redact_next = false;
  for token in raw.split_whitespace() {
    if redact_next {
      out.push("[已隐藏]".to_string());
      redact_next = false;
      continue;
    }
    let lower = token.to_ascii_lowercase();
    if lower == "bearer" {
      out.push(token.to_string());
      redact_next = true;
      continue;
    }
    let mut scrubbed = None;
    for key in SENSITIVE_KEYS {
      for sep in ['=', ':'] {
        if let Some(pos) = lower.find(&format!("{key}{sep}")) {
          let value_start = pos + key.len() + 1;
          if value_start < token.len() {
            scrubbed = Some(format!("{}[已隐藏]", &token[..value_start]));
          } else {
            redact_next = true;
          }
          break;
        }
      }
      if scrubbed.is_some() || redact_next {
        break;
      }
    }
    out.push(scrubbed.unwrap_or_else(|| token.to_string()));
  }
  out.join(" ").chars().take(180).collect()
}

/// chat.stream 错误 detail：JSON 只取 error/message/detail/msg 的字符串
/// （error 为对象时取其 message/detail），不像 fs 错误那样兜底转储整个
/// JSON——整包可能带回显字段。非 JSON 按纯文本。统一打码+截断 180 字。
fn format_muse_chat_stream_error_detail(body: &[u8]) -> String {
  if body.is_empty() {
    return String::new();
  }
  let raw = match serde_json::from_slice::<Value>(body) {
    Ok(v) => {
      let pick = |o: &Value| {
        ["message", "detail", "msg", "error"].iter().find_map(|k| {
          o.get(*k)
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
        })
      };
      pick(&v)
        .or_else(|| v.get("error").and_then(pick))
        .or_else(|| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(ToString::to_string))
        .unwrap_or_default()
    }
    Err(_) => String::from_utf8_lossy(body).to_string(),
  };
  scrub_muse_error_detail(&raw)
}

/// chat.stream 终局 -> 结果，hybrid sent-unconfirmed 语义（476d764c）：
/// 请求已写出，明确 4xx 且没收到任何内容才算确认被拒绝、可回退网页；
/// 5xx/3xx/其余状态、已有正文/媒体（证明服务端动过）、Reset 一律
/// SentUnconfirmed 带码/detail，绝不自动重发。Reset 不证明请求未送达
/// ——帧已全部写出后才开始读流，代码无从证明未执行，故不降级可重发。
/// Reset 且已有内容返回 None：订阅流可能还会送完，交给原有收尾
/// （settle/超时保留部分正文），不在这里抢先结案。
fn muse_chat_stream_terminal_outcome(
  terminal: MuseChatStreamTerminal,
  partial_text: String,
  has_media: bool,
  saw_message_done: bool,
) -> Option<ProtocolOutcome<ProtocolReply>> {
  let has_content = !partial_text.trim().is_empty() || has_media;
  match terminal {
    MuseChatStreamTerminal::HttpError { status, body } => {
      let detail = format_muse_chat_stream_error_detail(&body);
      let message = if detail.is_empty() {
        format!("Muse chat.stream 返回 HTTP {status}")
      } else {
        format!("Muse chat.stream 返回 HTTP {status}: {detail}")
      };
      let certainty = if has_content {
        SendCertainty::MayHaveSent
      } else {
        classify_http_status_after_send(status.min(999) as u16)
      };
      Some(ProtocolOutcome::from_send_error(
        ProtocolSendError { certainty, message },
        partial_text,
        None,
      ))
    }
    MuseChatStreamTerminal::Reset { code, reason } => {
      if has_content || saw_message_done {
        return None;
      }
      let detail = scrub_muse_error_detail(&reason);
      Some(ProtocolOutcome::SentUnconfirmed {
        partial_text,
        thread_url: None,
        reason: if detail.is_empty() {
          format!("Muse chat.stream 重置({code})")
        } else {
          format!("Muse chat.stream 重置({code}): {detail}")
        },
      })
    }
  }
}

struct MuseNoiseConn {
  ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
  transport: snow::StatelessTransportState,
  send_nonce: u64,
  recv_nonce: u64,
  assemblies: HashMap<u64, HashMap<usize, Vec<u8>>>,
  next_stream_id: u64,
  sub_line_buf: String,
  queued_sub_lines: VecDeque<String>,
  chat_stream_watch: Option<MuseChatStreamWatch>,
}

impl MuseNoiseConn {
  fn alloc_stream_id(&mut self) -> u64 {
    let id = self.next_stream_id;
    self.next_stream_id = self.next_stream_id.saturating_add(1);
    id
  }

  async fn send_request_with_id(
    &mut self,
    stream_id: u64,
    service: u64,
    verb: &str,
    path: &str,
    body: &[u8],
  ) -> Result<(), ProtocolSendError> {
    // 加密在写出任何字节之前，失败确认没发出去；ws.send 一旦开始，
    // 帧可能已全部/部分到达服务端，报错也只能按可能已发出算。
    let frames = encrypt_noise_request(
      &mut self.transport,
      &mut self.send_nonce,
      stream_id,
      service,
      verb,
      path,
      body,
    )
    .map_err(ProtocolSendError::not_sent)?;
    for f in frames {
      self
        .ws
        .send(Message::Binary(f.into()))
        .await
        .map_err(|e| ProtocolSendError::may_have_sent(format!("Muse Noise 发送帧失败: {e}")))?;
    }
    Ok(())
  }

  async fn read_next_event(&mut self, timeout: Duration) -> Result<MuseStreamEvent, MuseReadErr> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
      let now = tokio::time::Instant::now();
      if now >= deadline {
        return Err(MuseReadErr::Timeout);
      }
      let next_msg = tokio::time::timeout(deadline - now, self.ws.next()).await;
      let raw_ws = match next_msg {
        Ok(Some(Ok(Message::Binary(b)))) => b,
        Ok(Some(Ok(_))) => continue,
        Ok(_) => return Err(MuseReadErr::Fatal("Muse Noise 连接已关闭".to_string())),
        Err(_) => return Err(MuseReadErr::Timeout),
      };
      let mut plain = vec![0u8; raw_ws.len() + 32];
      let pn = self
        .transport
        .read_message(self.recv_nonce, &raw_ws, &mut plain)
        .map_err(|e| MuseReadErr::Fatal(format!("Muse Noise 解密失败: {e}")))?;
      self.recv_nonce += 1;
      let Ok(nf) = pb_decode(&plain[..pn]) else {
        continue;
      };
      let chunk_id = pb_get(&nf, 1).and_then(|f| f.int).unwrap_or(0);
      let idx = pb_get(&nf, 2).and_then(|f| f.int).unwrap_or(0) as usize;
      let total = pb_get(&nf, 3).and_then(|f| f.int).unwrap_or(1) as usize;
      let part = pb_get(&nf, 4).and_then(|f| f.bytes).unwrap_or(&[]);

      let whole = if total <= 1 {
        part.to_vec()
      } else {
        let entry = self.assemblies.entry(chunk_id).or_default();
        entry.insert(idx, part.to_vec());
        if entry.len() < total {
          continue;
        }
        let mut joined = Vec::new();
        for i in 0..total {
          if let Some(p) = entry.get(&i) {
            joined.extend_from_slice(p);
          }
        }
        self.assemblies.remove(&chunk_id);
        joined
      };

      let Ok(sr) = pb_decode(&whole) else {
        continue;
      };
      let Some(sf_bytes) = pb_get(&sr, 1).and_then(|f| f.bytes) else {
        continue;
      };
      let Ok(sf) = pb_decode(sf_bytes) else {
        continue;
      };
      let stream_id = pb_get(&sf, 1).and_then(|f| f.int).unwrap_or(0);

      if let Some(r_bytes) = pb_get(&sf, 3).and_then(|f| f.bytes) {
        if let Ok(rf) = pb_decode(r_bytes) {
          let status = pb_get(&rf, 1).and_then(|f| f.int).unwrap_or(200);
          let body = pb_get(&rf, 3)
            .and_then(|b| b.bytes)
            .map(|b| b.to_vec())
            .unwrap_or_default();
          let end_body = pb_get(&rf, 4).and_then(|b| b.int).unwrap_or(0) != 0;
          return Ok(MuseStreamEvent::Response {
            stream_id,
            status,
            body,
            end_body,
          });
        }
      } else if let Some(bc_bytes) = pb_get(&sf, 4).and_then(|f| f.bytes) {
        if let Ok(bf) = pb_decode(bc_bytes) {
          let data = pb_get(&bf, 1)
            .and_then(|b| b.bytes)
            .map(|b| b.to_vec())
            .unwrap_or_default();
          let end_body = pb_get(&bf, 2).and_then(|b| b.int).unwrap_or(0) != 0;
          return Ok(MuseStreamEvent::BodyChunk {
            stream_id,
            data,
            end_body,
          });
        }
      } else if let Some(rst_bytes) = pb_get(&sf, 5).and_then(|f| f.bytes) {
        if let Ok(rst) = pb_decode(rst_bytes) {
          let code = pb_get(&rst, 1).and_then(|f| f.int).unwrap_or(0);
          let reason = pb_get(&rst, 2)
            .and_then(|b| b.bytes)
            .map(|b| String::from_utf8_lossy(b).to_string())
            .unwrap_or_default();
          return Ok(MuseStreamEvent::Reset {
            stream_id,
            code,
            reason,
          });
        }
      }
    }
  }

  /// 事件先过 chat.stream 监视；true = 已消费，不要再当订阅字节。
  fn observe_chat_stream(&mut self, ev: &MuseStreamEvent) -> bool {
    self
      .chat_stream_watch
      .as_mut()
      .is_some_and(|w| w.observe(ev))
  }

  fn push_sub_bytes(&mut self, bytes: &[u8]) {
    if bytes.is_empty() {
      return;
    }
    self.sub_line_buf.push_str(&String::from_utf8_lossy(bytes));
    while let Some(pos) = self.sub_line_buf.find('\n') {
      let line: String = self.sub_line_buf.drain(..=pos).collect();
      let trimmed = line.trim();
      if !trimmed.is_empty() {
        self.queued_sub_lines.push_back(trimmed.to_string());
      }
    }
    let trimmed = self.sub_line_buf.trim();
    if !trimmed.is_empty() && trimmed.ends_with('}') && serde_json::from_str::<Value>(trimmed).is_ok() {
      let whole = std::mem::take(&mut self.sub_line_buf);
      self.queued_sub_lines.push_back(whole.trim().to_string());
    }
  }

  async fn await_subscribe_ack(&mut self, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
      let now = tokio::time::Instant::now();
      if now >= deadline {
        break;
      }
      match self.read_next_event(deadline - now).await {
        Ok(MuseStreamEvent::Response { stream_id: 1, body, .. }) => {
          self.push_sub_bytes(&body);
          break;
        }
        Ok(MuseStreamEvent::Response { body, .. }) => {
          self.push_sub_bytes(&body);
        }
        Ok(MuseStreamEvent::BodyChunk { data, .. }) => {
          self.push_sub_bytes(&data);
        }
        Ok(MuseStreamEvent::Reset { stream_id: 1, .. }) | Err(_) => break,
        Ok(MuseStreamEvent::Reset { .. }) => {}
      }
    }
  }

  async fn unary_json(
    &mut self,
    service: u64,
    verb: &str,
    path: &str,
    body: &[u8],
    timeout: Duration,
  ) -> Result<(u64, Value), ProtocolSendError> {
    let target_sid = self.alloc_stream_id();
    self
      .send_request_with_id(target_sid, service, verb, path, body)
      .await?;

    let mut resp_status = 200u64;
    let mut resp_bytes = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
      let now = tokio::time::Instant::now();
      if now >= deadline {
        // 请求已写出后等不到响应：可能已被服务端执行。
        return Err(ProtocolSendError::may_have_sent(format!(
          "Muse Noise 请求 {path} 超时"
        )));
      }
      let ev = self
        .read_next_event(deadline - now)
        .await
        .map_err(|e| match e {
          MuseReadErr::Timeout => {
            ProtocolSendError::may_have_sent(format!("Muse Noise 请求 {path} 超时"))
          }
          MuseReadErr::Fatal(msg) => ProtocolSendError::may_have_sent(msg),
        })?;
      // 非目标流先过 chat.stream 监视：审批探针期间到达的非 2xx/Reset
      // 不能被当订阅字节吞掉（见 MuseChatStreamWatch）。
      if ev.stream_id() != target_sid && self.observe_chat_stream(&ev) {
        continue;
      }
      match ev {
        MuseStreamEvent::Response {
          stream_id,
          status,
          body,
          end_body,
        } => {
          if stream_id == target_sid {
            resp_status = status;
            resp_bytes.extend_from_slice(&body);
            if end_body {
              break;
            }
          } else {
            self.push_sub_bytes(&body);
          }
        }
        MuseStreamEvent::BodyChunk {
          stream_id,
          data,
          end_body,
        } => {
          if stream_id == target_sid {
            resp_bytes.extend_from_slice(&data);
            if end_body {
              break;
            }
          } else {
            self.push_sub_bytes(&data);
          }
        }
        MuseStreamEvent::Reset {
          stream_id,
          code,
          reason,
        } => {
          if stream_id == target_sid {
            // 流被重置不证明请求没被执行过，保守按可能已发出。
            return Err(ProtocolSendError::may_have_sent(format!(
              "Muse Noise {path} 重置({code}): {reason}"
            )));
          }
        }
      }
    }

    let json_val = if resp_bytes.is_empty() {
      Value::Null
    } else {
      serde_json::from_slice::<Value>(&resp_bytes).unwrap_or_else(|_| {
        Value::String(String::from_utf8_lossy(&resp_bytes).to_string())
      })
    };
    Ok((resp_status, json_val))
  }

  async fn fetch_pending_approval(
    &mut self,
    ignored_ids: &HashSet<String>,
    session_id: Option<&str>,
  ) -> Option<DirectApprovalRequest> {
    let clean_sid = session_id.map(str::trim).filter(|s| !s.is_empty());
    let val = match self
      .unary_json(SERVICE_SENTINEL, "GET", "/approvals", &[], Duration::from_secs(8))
      .await
    {
      Ok((status, val)) if (200..300).contains(&status) => val,
      Ok((status, val)) => {
        eprintln!("[muse-approval] GET /approvals HTTP {}: {}", status, val);
        return None;
      }
      Err(err) => {
        eprintln!("[muse-approval] GET /approvals err: {}", err.message);
        return None;
      }
    };
    let arr = val
      .get("pending_approvals")
      .or_else(|| val.get("pending"))
      .or_else(|| val.get("approvals"))
      .or_else(|| val.get("items"))
      .or_else(|| {
        val.get("data").and_then(|d| {
          d.get("pending_approvals")
            .or_else(|| d.get("pending"))
            .or_else(|| d.get("approvals"))
        })
      })
      .and_then(|v| v.as_array())
      .or_else(|| val.as_array())?;
    for raw_item in arr {
      // 上游 v0.9.5 解析放宽：条目可被 approval 字段包裹；状态判定
      // 改终态黑名单，未知状态当 pending；aid 字段多别名。
      let item = raw_item.get("approval").unwrap_or(raw_item);
      let st = item
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("pending")
        .trim()
        .to_ascii_lowercase();
      if is_muse_terminal_approval_status(&st) {
        continue;
      }
      let aid = muse_approval_id_of(item)
        .or_else(|| muse_approval_id_of(raw_item))
        .unwrap_or_default();
      if aid.is_empty() || ignored_ids.contains(&aid) {
        continue;
      }
      // 群聊专属会话只认本会话的审批：审批条目带了会话号且
      // 不等就跳过，避免把主聊/别的旁聊的审批误抓进群回合。
      // 条目没带会话号时保持旧行为（服务端不保证都带）。
      if let Some(sid) = clean_sid {
        if let Some(item_sid) = muse_approval_session_of(item) {
          if item_sid != sid {
            continue;
          }
        }
      }
      return Some(build_muse_approval_request(item, aid));
    }
    None
  }
}

/// 终态黑名单（上游 v0.9.5）：未知状态一律当 pending，不漏审批。
fn is_muse_terminal_approval_status(st: &str) -> bool {
  matches!(
    st,
    "approved"
      | "auto_allowed"
      | "auto_allow"
      | "denied"
      | "rejected"
      | "resolved"
      | "timed_out"
      | "timeout"
      | "expired"
      | "dismissed"
      | "cancelled"
      | "canceled"
      | "completed"
      | "failed"
  )
}

fn muse_approval_id_of(item: &Value) -> Option<String> {
  ["approval_id", "approvalId", "id", "request_id"]
    .iter()
    .find_map(|k| item.get(k).and_then(|v| v.as_str()))
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string)
}

fn muse_approval_session_of(item: &Value) -> Option<String> {
  ["session_id", "sessionId", "conversation_id", "conversationId"]
    .iter()
    .find_map(|k| item.get(k).and_then(|v| v.as_str()))
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string)
}

/// embedded 提取（上游 v0.9.5 适配）：从事件 payload 本体/子对象/
/// 数组里直接挖审批，不必等 sentinel 接口。终态与 ignored 跳过。
fn extract_embedded_muse_approval(
  payload: &Value,
  ignored_ids: &HashSet<String>,
) -> Option<DirectApprovalRequest> {
  let mut candidates: Vec<&Value> = vec![payload];
  for key in ["approval", "pending_approval", "permission", "request"] {
    if let Some(v) = payload.get(key) {
      candidates.push(v);
    }
  }
  for key in ["approvals", "pending_approvals", "actions"] {
    if let Some(arr) = payload.get(key).and_then(|v| v.as_array()) {
      candidates.extend(arr.iter());
    }
  }
  for cand in candidates {
    let item = cand.get("approval").unwrap_or(cand);
    let st = item
      .get("status")
      .and_then(|v| v.as_str())
      .unwrap_or("pending")
      .trim()
      .to_ascii_lowercase();
    if is_muse_terminal_approval_status(&st) {
      continue;
    }
    if let Some(aid) = muse_approval_id_of(item).or_else(|| muse_approval_id_of(cand)) {
      if !ignored_ids.contains(&aid) {
        return Some(build_muse_approval_request(item, aid));
      }
    }
  }
  None
}

fn map_muse_decision_option(raw: &str) -> DirectApprovalOption {
  let clean = raw.trim().to_ascii_lowercase();
  let (label, wire_decision, destructive) = match clean.as_str() {
    "allow" => ("允许", "allow".to_string(), false),
    "allow_once" => ("允许一次", "allow_once".to_string(), false),
    "allow_session" => ("本次任务允许", "allow_session".to_string(), false),
    "allow_always" | "allow_always_scoped" => ("始终允许", "allow_always".to_string(), false),
    "deny" => ("拒绝", "deny".to_string(), true),
    "deny_always" => ("始终拒绝", "deny_always".to_string(), true),
    _ => (raw.trim(), clean.clone(), clean.contains("deny")),
  };
  DirectApprovalOption {
    label: label.to_string(),
    decision: wire_decision,
    destructive,
  }
}

fn build_muse_approval_request(item: &Value, approval_id: String) -> DirectApprovalRequest {
  let display = item.get("display");
  let title = display
    .and_then(|d| d.get("title").or_else(|| d.get("heading")).or_else(|| d.get("label")))
    .or_else(|| item.get("title"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let desc = display
    .and_then(|d| d.get("summary").or_else(|| d.get("description")).or_else(|| d.get("subtitle")))
    .or_else(|| item.get("summary"))
    .or_else(|| item.get("description"))
    .or_else(|| item.get("body"))
    .or_else(|| item.get("reason"))
    .or_else(|| item.get("message"))
    .or_else(|| item.get("prompt"))
    .or_else(|| item.get("url"))
    .or_else(|| item.get("domain"))
    .or_else(|| item.get("tool_name"))
    .or_else(|| item.get("command"))
    .or_else(|| item.get("destination"))
    .or_else(|| item.get("connector_slug"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());

  let summary = match (title, desc) {
    (Some(t), Some(d)) if t != d => format!("{t}：{d}"),
    (Some(t), _) => t.to_string(),
    (_, Some(d)) => d.to_string(),
    _ => "Muse 请求授权确认".to_string(),
  };

  let mut options = Vec::new();
  let mut resolved_scope: Option<String> = None;
  let raw_opts = item
    .get("decision_options")
    .and_then(|v| v.as_array())
    .or_else(|| {
      item
        .get("server_presentation")
        .and_then(|sp| sp.get("decision_options"))
        .and_then(|v| v.as_array())
    });
  if let Some(arr) = raw_opts {
    for opt in arr {
      if resolved_scope.is_none() {
        resolved_scope = opt
          .get("label")
          .and_then(|l| l.get("scope"))
          .and_then(|s| s.as_str())
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(ToString::to_string);
      }
      if let Some(kind) = opt
        .as_str()
        .or_else(|| opt.get("kind").and_then(|k| k.as_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        options.push(map_muse_decision_option(kind));
      }
    }
  }
  if options.is_empty() {
    options.push(map_muse_decision_option("allow_once"));
    options.push(map_muse_decision_option("deny"));
  }

  let allow_always_scope = resolved_scope
    .or_else(|| {
      item
        .get("always_scope")
        .or_else(|| item.get("allow_always_scope"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
    })
    .or_else(|| {
      let space_grant = item
        .get("space_reader_grant_eligible")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      let has_connector = item
        .get("connector_slug")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
      if space_grant || has_connector {
        Some("entity".to_string())
      } else {
        Some("destination_domain".to_string())
      }
    });

  let message_revision = item
    .get("message_revision")
    .or_else(|| item.get("expected_message_revision"))
    .and_then(|v| v.as_i64());

  DirectApprovalRequest {
    provider: "muse".to_string(),
    approval_id,
    conversation_id: muse_approval_session_of(item),
    dispatch_id: None,
    display_hint: item
      .get("approval_type")
      .and_then(|v| v.as_str())
      .map(ToString::to_string),
    message_revision,
    allow_always_scope,
    summary,
    options,
  }
}

fn build_muse_upload_rel_path(filename: &str, idx: usize) -> String {
  let clean = filename.trim();
  let (stem, ext) = match clean.rfind('.') {
    Some(pos) if pos > 0 => (&clean[..pos], &clean[pos..]),
    _ => (clean, ""),
  };
  let safe_stem: String = stem
    .chars()
    .map(|c| {
      if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
        c
      } else {
        '_'
      }
    })
    .take(48)
    .collect();
  let safe_stem = if safe_stem.is_empty() { "file" } else { &safe_stem };
  let safe_ext: String = ext
    .chars()
    .filter(|c| c.is_ascii_alphanumeric() || *c == '.')
    .take(16)
    .collect();
  let tag = &Uuid::new_v4().simple().to_string()[..6];
  format!("workspace/user/files/{safe_stem}_{idx}_{tag}{safe_ext}")
}

fn format_muse_fs_error_detail(resp: &Value) -> String {
  if resp.is_null() {
    return String::new();
  }
  let raw = resp
    .get("error")
    .or_else(|| resp.get("message"))
    .or_else(|| resp.get("detail"))
    .or_else(|| resp.get("msg"))
    .and_then(|v| v.as_str())
    .filter(|s| !s.trim().is_empty())
    .map(ToString::to_string)
    .or_else(|| resp.as_str().filter(|s| !s.trim().is_empty()).map(ToString::to_string))
    .unwrap_or_else(|| resp.to_string());
  raw
    .split_whitespace()
    .collect::<Vec<_>>()
    .join(" ")
    .chars()
    .take(180)
    .collect()
}

async fn send_muse_fs_write(
  conn: &mut MuseNoiseConn,
  path: &str,
  data_b64: &str,
  overwrite: bool,
  append: bool,
  create_parent: bool,
  timeout: Duration,
) -> Result<(u64, Value), String> {
  let write_body = serde_json::json!({
    "path": path,
    "data_base64": data_b64,
    "overwrite": overwrite,
    "append": append,
    "create_parent": create_parent,
  })
  .to_string();
  // 附件上传在提问发出之前：文件可能已写入也不影响「提问确认没发」，
  // 调用方回退网页只会把提问发一遍，这里只需错误文案。
  conn
    .unary_json(
      SERVICE_DAEMON,
      "POST",
      "/fs/write",
      write_body.as_bytes(),
      timeout,
    )
    .await
    .map_err(|e| e.message)
}

/// 图片能否内联进 /chat/stream：单图 <=2MB 且本轮内联总 <=3MB，
/// 超了改走分片 file_ref（不是拒绝附件）。空图片也不内联，
/// 按空文件写入，避免服务端对空 image item 报错。
fn muse_inline_image_fits(mime: &str, byte_len: usize, inline_so_far: usize) -> bool {
  mime.starts_with("image/")
    && byte_len > 0
    && byte_len <= MUSE_INLINE_SINGLE_IMAGE_MAX
    && inline_so_far.saturating_add(byte_len) <= MUSE_INLINE_TOTAL_IMAGE_MAX
}

/// 纯附件（无正文）补一句提示：只有附件 item、没有 text item 时
/// 服务端可能直接拒绝或无从下手。有正文、或什么都没有时原样。
fn effective_muse_prompt<'a>(prompt: &'a str, has_attachment_items: bool) -> &'a str {
  if prompt.trim().is_empty() && has_attachment_items {
    "请查看并处理我上传的附件。"
  } else {
    prompt
  }
}

async fn upload_muse_attachments(
  conn: &mut MuseNoiseConn,
  attachments: &[DirectUploadAttachment],
) -> Result<Vec<Value>, String> {
  let mut items = Vec::with_capacity(attachments.len());
  let mut inline_image_bytes: usize = 0;
  for (idx, att) in attachments.iter().enumerate() {
    let raw_bytes = base64::engine::general_purpose::STANDARD
      .decode(att.data_base64.trim())
      .map_err(|e| format!("解码附件「{}」失败: {e}", att.name))?;
    let mime = if att.mime_type.trim().is_empty() {
      "application/octet-stream"
    } else {
      att.mime_type.trim()
    };
    if muse_inline_image_fits(mime, raw_bytes.len(), inline_image_bytes) {
      inline_image_bytes = inline_image_bytes.saturating_add(raw_bytes.len());
      items.push(serde_json::json!({
        "type": "image",
        "mime_type": mime,
        "data_base64": att.data_base64.trim(),
        "filename": att.name,
      }));
      continue;
    }

    let rel_path = build_muse_upload_rel_path(&att.name, idx);
    let mut write_path = format!("/{rel_path}");
    if raw_bytes.is_empty() {
      let (mut st, mut resp) = send_muse_fs_write(
        conn,
        &write_path,
        "",
        true,
        false,
        true,
        Duration::from_secs(20),
      )
      .await?;
      if st == 400 {
        let (retry_st, retry_resp) = send_muse_fs_write(
          conn,
          &rel_path,
          "",
          true,
          false,
          true,
          Duration::from_secs(20),
        )
        .await?;
        st = retry_st;
        resp = retry_resp;
      }
      if !(200..300).contains(&st) {
        let detail = format_muse_fs_error_detail(&resp);
        return Err(if detail.is_empty() {
          format!("Muse 写入空文件返回 HTTP {st}")
        } else {
          format!("Muse 写入空文件返回 HTTP {st}: {detail}")
        });
      }
    } else {
      let mut need_single_write_fallback = false;
      let mut last_append_err: Option<(u64, Value)> = None;
      for (c_idx, chunk) in raw_bytes.chunks(MUSE_FS_CHUNK_BYTES).enumerate() {
        let chunk_b64 = base64::engine::general_purpose::STANDARD.encode(chunk);
        let (mut st, mut resp) = send_muse_fs_write(
          conn,
          &write_path,
          &chunk_b64,
          c_idx == 0,
          c_idx > 0,
          c_idx == 0,
          Duration::from_secs(30),
        )
        .await?;
        if st == 400 && c_idx == 0 && write_path != rel_path {
          let (retry_st, retry_resp) = send_muse_fs_write(
            conn,
            &rel_path,
            &chunk_b64,
            true,
            false,
            true,
            Duration::from_secs(30),
          )
          .await?;
          if (200..300).contains(&retry_st) {
            write_path = rel_path.clone();
          }
          st = retry_st;
          resp = retry_resp;
        }
        if st == 400 && c_idx > 0 {
          last_append_err = Some((st, resp));
          need_single_write_fallback = true;
          break;
        }
        if !(200..300).contains(&st) {
          let detail = format_muse_fs_error_detail(&resp);
          return Err(if detail.is_empty() {
            format!("Muse 分片上传「{}」返回 HTTP {st}", att.name)
          } else {
            format!("Muse 分片上传「{}」返回 HTTP {st}: {detail}", att.name)
          });
        }
      }
      if need_single_write_fallback {
        if raw_bytes.len() > MUSE_SINGLE_WRITE_FALLBACK_MAX {
          // >8MB 不做整文件回退：整写体积只会再撞上限/超时，
          // 直接报分片追加的原始错误（含服务端 detail）。
          let (st, resp) = last_append_err.unwrap_or((400, Value::Null));
          let detail = format_muse_fs_error_detail(&resp);
          return Err(if detail.is_empty() {
            format!("Muse 分片追加上传「{}」返回 HTTP {st}", att.name)
          } else {
            format!("Muse 分片追加上传「{}」返回 HTTP {st}: {detail}", att.name)
          });
        }
        let (mut st, mut resp) = send_muse_fs_write(
          conn,
          &write_path,
          att.data_base64.trim(),
          true,
          false,
          true,
          Duration::from_secs(45),
        )
        .await?;
        if st == 400 && write_path != rel_path {
          let (retry_st, retry_resp) = send_muse_fs_write(
            conn,
            &rel_path,
            att.data_base64.trim(),
            true,
            false,
            true,
            Duration::from_secs(45),
          )
          .await?;
          st = retry_st;
          resp = retry_resp;
        }
        if !(200..300).contains(&st) {
          let detail = format_muse_fs_error_detail(&resp);
          return Err(if detail.is_empty() {
            format!("Muse 分片上传「{}」返回 HTTP {st}", att.name)
          } else {
            format!("Muse 分片上传「{}」返回 HTTP {st}: {detail}", att.name)
          });
        }
      }
    }
    items.push(serde_json::json!({
      "type": "file_ref",
      "mime_type": mime,
      "path": rel_path,
      "filename": att.name,
    }));
  }
  Ok(items)
}

async fn connect_muse_noise(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<MuseNoiseConn> {
  let mut connected_ws = None;
  let mut last_ws_err = None;
  for attempt in 0..3 {
    if attempt > 0 {
      tokio::time::sleep(Duration::from_millis(800)).await;
    }
    let creds = match get_cached_or_fetch_creds(client, cookie_header, proxy_url, attempt > 0).await {
      ProtocolOutcome::Ok(c) => c,
      ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
      ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
      // 取凭据不发提问，实际不会待确认；保底回退。
      ProtocolOutcome::SentUnconfirmed { reason, .. } => {
        return ProtocolOutcome::FallbackWebView(reason)
      }
      ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
    };

    let request_id = Uuid::new_v4().hyphenated().to_string();
    let mut ws_url = if attempt == 0 {
      resolve_noise_ws_url(&creds.gateway_url)
    } else {
      url::Url::parse(DEFAULT_MUSE_NOISE_WS).unwrap()
    };
    let Some(ws_host) = ws_url.host_str().map(ToString::to_string) else {
      last_ws_err = Some("Muse 网关地址缺少主机名".to_string());
      continue;
    };
    let ws_port = ws_url.port_or_known_default().unwrap_or(443);
    {
      let mut q = ws_url.query_pairs_mut();
      q.append_pair("vm_id", &creds.vm_id);
      q.append_pair("auth_token", &creds.auth_token);
      if let Some(ref nt) = creds.notary_token {
        q.append_pair("notary_token", nt);
      }
      q.append_pair("app_id", "hatch-web");
      q.append_pair("request_id", &request_id);
    }

    let tcp_stream = match crate::proxy_bridge::connect_proxied_tcp(proxy_url, &ws_host, ws_port).await {
      Ok(s) => s,
      Err(e) => {
        last_ws_err = Some(format!("Muse Noise 代理隧道建立失败: {e}"));
        continue;
      }
    };

    match tokio::time::timeout(
      Duration::from_secs(12),
      tokio_tungstenite::client_async_tls(ws_url.as_str(), tcp_stream),
    )
    .await
    {
      Ok(Ok((ws, _))) => {
        connected_ws = Some(ws);
        break;
      }
      Ok(Err(e)) => {
        last_ws_err = Some(format!("Muse Noise WS 连接失败: {e}"));
      }
      Err(_) => {
        last_ws_err = Some("Muse Noise WS 连接超时".to_string());
      }
    }
  }

  let Some(mut ws) = connected_ws else {
    return ProtocolOutcome::FallbackWebView(
      last_ws_err.unwrap_or_else(|| "Muse Noise WS 连接失败".to_string()),
    );
  };

  let builder = snow::Builder::new(NOISE_PATTERN.parse().unwrap());
  let keypair = match builder.generate_keypair() {
    Ok(kp) => kp,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Noise 密钥生成失败: {e}")),
  };
  let mut hs = match builder.local_private_key(&keypair.private).build_initiator() {
    Ok(h) => h,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Noise 初始化失败: {e}")),
  };

  let mut buf = vec![0u8; 65535];
  let len1 = match hs.write_message(&[], &mut buf) {
    Ok(n) => n,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Noise Msg1 失败: {e}")),
  };
  if ws.send(Message::Binary(buf[..len1].to_vec().into())).await.is_err() {
    return ProtocolOutcome::FallbackWebView("Muse Noise Msg1 发送失败".to_string());
  }

  let msg2 = match tokio::time::timeout(Duration::from_secs(15), ws.next()).await {
    Ok(Some(Ok(Message::Binary(b)))) => b,
    _ => return ProtocolOutcome::FallbackWebView("Muse Noise Msg2 读取失败".to_string()),
  };
  let len2 = match hs.read_message(&msg2, &mut buf) {
    Ok(n) => n,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Noise Msg2 解密失败: {e}")),
  };
  let payload2 = &buf[..len2];
  if payload2.windows(12).any(|w| w == b"confidential") {
    return ProtocolOutcome::FallbackWebView("Muse CVM 机密实例需走网页端".to_string());
  }

  let len3 = match hs.write_message(&[], &mut buf) {
    Ok(n) => n,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Noise Msg3 失败: {e}")),
  };
  if ws.send(Message::Binary(buf[..len3].to_vec().into())).await.is_err() {
    return ProtocolOutcome::FallbackWebView("Muse Noise Msg3 发送失败".to_string());
  }

  let transport = match hs.into_stateless_transport_mode() {
    Ok(t) => t,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Noise 切换传输态失败: {e}")),
  };

  ProtocolOutcome::Ok(MuseNoiseConn {
    ws,
    transport,
    send_nonce: 0,
    recv_nonce: 0,
    assemblies: HashMap::new(),
    next_stream_id: 2,
    sub_line_buf: String::new(),
    queued_sub_lines: VecDeque::new(),
    chat_stream_watch: None,
  })
}

fn is_muse_idle_activity(code: &str) -> bool {
  matches!(
    code,
    "" | "idle" | "ready" | "done" | "completed" | "finished" | "stopped" | "error" | "failed"
  )
}

fn is_muse_approval_activity(code: &str) -> bool {
  let low = code.to_ascii_lowercase();
  low.contains("approv")
    || low.contains("permission")
    || low.contains("consent")
    || low.contains("confirm")
}

fn muse_message_done_has_pending_work(payload: &Value) -> bool {
  let stop_reason = payload
    .get("stop_reason")
    .or_else(|| payload.get("finish_reason"))
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_ascii_lowercase())
    .unwrap_or_default();
  if matches!(
    stop_reason.as_str(),
    "tool_use" | "tool_calls" | "requires_action" | "approval"
  ) {
    return true;
  }
  let status = payload
    .get("status")
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_ascii_lowercase())
    .unwrap_or_default();
  if matches!(
    status.as_str(),
    "waiting_approval" | "pending_approval" | "in_progress" | "running"
  ) {
    return true;
  }
  if payload
    .get("actions")
    .and_then(|v| v.as_array())
    .is_some_and(|a| !a.is_empty())
  {
    return true;
  }
  if let Some(msgs) = payload
    .get("transcript")
    .and_then(|t| t.get("messages"))
    .and_then(|m| m.as_array())
  {
    for m in msgs.iter().rev() {
      if m.get("role").and_then(|r| r.as_str()) == Some("assistant") {
        if let Some(parts) = m.get("content").and_then(|c| c.as_array()) {
          if parts.iter().any(|p| {
            matches!(
              p.get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase()
                .as_str(),
              "tool_use" | "tool_call" | "approval" | "permission" | "egress_approval"
            )
          }) {
            return true;
          }
        }
        break;
      }
    }
  }
  false
}

// ---- Muse history recovery by sent_node_id（上游 v0.9.0 文本恢复，
// v0.9.2 扩到部分正文合并/媒体/断连重连）----
// 按本轮发送的 node_id 在 /chat/history 里定位本轮 user 条目，提取
// 其后、下一条 user 之前的 assistant 文本与媒体。只读恢复、不重发，
// 与 SentUnconfirmed 语义兼容。

fn muse_field<'a>(entry: &'a Value, key: &str) -> Option<&'a str> {
  [entry, entry.get("payload").unwrap_or(&Value::Null)]
    .into_iter()
    .filter_map(|v| v.get(key)?.as_str().map(str::trim))
    .find(|s| !s.is_empty())
}

fn muse_event_name(entry: &Value) -> &str {
  muse_field(entry, "event")
    .or_else(|| muse_field(entry, "event_name"))
    .unwrap_or("")
}

fn history_entry_role(entry: &Value) -> String {
  let event = muse_event_name(entry);
  let role = muse_field(entry, "role")
    .or_else(|| (!event.is_empty()).then_some(event))
    .or_else(|| muse_field(entry, "type"))
    .unwrap_or("")
    .to_ascii_lowercase();
  if event.eq_ignore_ascii_case("message.user") || role.ends_with(".user") {
    "user".to_string()
  } else if role.ends_with(".assistant") {
    "assistant".to_string()
  } else {
    role
  }
}

fn muse_origin(entry: &Value) -> Option<&str> {
  let payload = entry.get("payload").unwrap_or(entry);
  payload
    .pointer("/chat_context/device_id")
    .or_else(|| payload.pointer("/metadata/client_device_id"))
    .and_then(Value::as_str)
    .map(str::trim)
    .filter(|s| !s.is_empty())
}

fn muse_execution_id(entry: &Value) -> Option<&str> {
  entry
    .get("payload")
    .unwrap_or(entry)
    .pointer("/metadata/root_message_execution_id")
    .and_then(Value::as_str)
    .map(str::trim)
    .filter(|s| !s.is_empty())
}

fn muse_user_matches(entry: &Value, node: &str) -> bool {
  !node.is_empty()
    && [
      muse_field(entry, "node_id"),
      muse_origin(entry),
      muse_field(entry, "message_id"),
      muse_field(entry, "id"),
    ]
    .into_iter()
    .any(|cand| cand == Some(node))
}

fn is_muse_subagent_event(ev: &Value, payload: &Value) -> bool {
  for container in [ev, payload] {
    for key in ["stream_lane", "transcript_surface"] {
      if container
        .get(key)
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("subagent"))
      {
        return true;
      }
    }
  }
  false
}

/// 本轮窗口：唯一匹配的 user 条目之后、下一条 user 之前，再按
/// origin/execution/reply_to 过滤。匹配到多条同 node 的 user 时放弃
/// （防串轮），匹配不到也放弃——绝不拿最后一轮冒充本轮。
fn muse_history_turn<'a>(hist_val: &'a Value, sent_node_id: &str) -> Vec<&'a Value> {
  let root = hist_val.get("data").unwrap_or(hist_val);
  let Some(entries) = root
    .get("chat_events")
    .or_else(|| root.get("messages"))
    .or_else(|| root.get("items"))
    .unwrap_or(root)
    .as_array()
  else {
    return Vec::new();
  };
  let node = sent_node_id.trim();
  if node.is_empty() {
    return Vec::new();
  }
  let mut matches = entries
    .iter()
    .enumerate()
    .filter(|(_, entry)| history_entry_role(entry) == "user" && muse_user_matches(entry, node));
  let Some((idx, user)) = matches.next() else {
    return Vec::new();
  };
  if matches.next().is_some() {
    return Vec::new();
  }
  let execution = muse_execution_id(user);
  entries[idx + 1..]
    .iter()
    .take_while(|e| history_entry_role(e) != "user")
    .filter(|e| {
      if muse_origin(e).is_some_and(|origin| origin != node)
        || execution
          .zip(muse_execution_id(e))
          .is_some_and(|(a, b)| a != b)
      {
        return false;
      }
      muse_field(e, "reply_to_message_id").is_none_or(|parent| {
        parent == node
          || muse_field(user, "message_id") == Some(parent)
          || muse_field(user, "id") == Some(parent)
      })
    })
    .collect()
}

fn extract_muse_value_text(val: &Value) -> Option<String> {
  if let Some(s) = val.as_str() {
    let trimmed = s.trim();
    if !trimmed.is_empty() {
      return Some(trimmed.to_string());
    }
    return None;
  }
  if let Some(arr) = val.as_array() {
    let mut parts = Vec::new();
    for item in arr {
      if let Some(obj) = item.as_object() {
        let block_type = obj
          .get("type")
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .trim()
          .to_ascii_lowercase();
        if matches!(
          block_type.as_str(),
          "thinking" | "reasoning" | "tool_call" | "tool_use"
        ) {
          continue;
        }
        if let Some(t) = obj
          .get("text")
          .and_then(|v| v.as_str())
          .map(str::trim)
          .filter(|s| !s.is_empty())
        {
          parts.push(t.to_string());
        }
      } else if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(s.to_string());
      }
    }
    if !parts.is_empty() {
      return Some(parts.join("\n"));
    }
  }
  None
}

fn extract_current_turn_history_reply_text(hist_val: &Value, sent_node_id: &str) -> String {
  let mut chunks: Vec<String> = Vec::new();
  for entry in muse_history_turn(hist_val, sent_node_id) {
    let payload = entry.get("payload").unwrap_or(entry);
    if history_entry_role(entry) != "assistant" || is_muse_subagent_event(entry, payload) {
      continue;
    }
    let candidate = entry
      .get("display_text")
      .and_then(extract_muse_value_text)
      .or_else(|| payload.get("display_text").and_then(extract_muse_value_text))
      .or_else(|| entry.get("content").and_then(extract_muse_value_text))
      .or_else(|| payload.get("content").and_then(extract_muse_value_text))
      .or_else(|| entry.get("text").and_then(extract_muse_value_text))
      .or_else(|| payload.get("text").and_then(extract_muse_value_text));
    if let Some(txt) = candidate {
      if !chunks.iter().any(|existing| existing == &txt) {
        chunks.push(txt);
      }
    }
  }
  chunks.join("\n\n")
}

/// 历史正文与实时已收正文的合并（上游 v0.9.2）：历史为空不覆盖；
/// 当前为空直接采用；历史更长且包含当前（同一回复的完整版），或
/// 还没见 message_done（当前只是断连前的部分、历史可能已续写成
/// 另一形态）时采用历史。已见 done 且历史不包含当前时不替换——
/// 那多半是另一条消息，别把已定版的回复换掉。
fn merge_recovered_text(cur: &str, rec: &str, saw_done: bool) -> String {
  let cur_trim = cur.trim();
  let rec_trim = rec.trim();
  if rec_trim.is_empty() {
    return cur.to_string();
  }
  if cur_trim.is_empty()
    || (rec_trim.chars().count() > cur_trim.chars().count()
      && (rec_trim.contains(cur_trim) || !saw_done))
  {
    rec.to_string()
  } else {
    cur.to_string()
  }
}

/// 媒体候选判定，实时 message_done 与历史恢复共用同一套
/// url/image_url/href 逻辑，避免两边口径漂移。
fn muse_media_candidate(part: &Value) -> Option<(&'static str, &str)> {
  let url = part
    .get("url")
    .or_else(|| part.get("image_url"))
    .or_else(|| part.get("href"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())?;
  let ptype = part
    .get("type")
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .to_ascii_lowercase();
  let url_low = url.to_ascii_lowercase();
  let is_media_ext = [".png", ".jpg", ".jpeg", ".webp", ".gif", ".mp4", ".mov", ".webm"]
    .iter()
    .any(|ext| url_low.split(['?', '#']).next().unwrap_or("").ends_with(ext));
  let is_media = ptype == "image"
    || ptype == "video"
    || part.get("image_url").is_some()
    || url.contains("/fs/raw/")
    || is_media_ext;
  if !is_media {
    return None;
  }
  Some((if ptype == "video" { "video" } else { "image" }, url))
}

/// 本轮历史媒体的窄提取：只看 muse_history_turn 窗口内 role=
/// assistant 且非 subagent 条目的 content / transcript assistant
/// content。user 条目（用户上传）不在窗口内、也永不扫描，避免把
/// 上传图回显成回复媒体。按源 URL 去重，并跳过实时已推送过的源。
fn extract_current_turn_history_media(
  hist_val: &Value,
  sent_node_id: &str,
  seen_source_urls: &HashSet<String>,
) -> Vec<(String, String)> {
  let mut out: Vec<(String, String)> = Vec::new();
  let mut local_seen: HashSet<String> = HashSet::new();
  for entry in muse_history_turn(hist_val, sent_node_id) {
    let payload = entry.get("payload").unwrap_or(entry);
    if history_entry_role(entry) != "assistant" || is_muse_subagent_event(entry, payload) {
      continue;
    }
    let mut parts: Vec<&Value> = Vec::new();
    for container in [entry, payload] {
      match container.get("content") {
        Some(Value::Array(arr)) => parts.extend(arr.iter()),
        Some(obj @ Value::Object(_)) => parts.push(obj),
        _ => {}
      }
      if let Some(msgs) = container
        .get("transcript")
        .and_then(|t| t.get("messages"))
        .and_then(|m| m.as_array())
      {
        for m in msgs {
          if m.get("role").and_then(|r| r.as_str()) != Some("assistant") {
            continue;
          }
          match m.get("content") {
            Some(Value::Array(arr)) => parts.extend(arr.iter()),
            Some(obj @ Value::Object(_)) => parts.push(obj),
            _ => {}
          }
        }
      }
    }
    for part in parts {
      if let Some((kind, url)) = muse_media_candidate(part) {
        if seen_source_urls.contains(url) || !local_seen.insert(url.to_string()) {
          continue;
        }
        out.push((kind.to_string(), url.to_string()));
      }
    }
  }
  out
}

/// 短回复（无媒体、正文 <=100 字）多等一会儿：后续消息/媒体常在
/// message_done 后几秒才到，2 秒就定版会截断；长回复保持 hybrid
/// 原有 2 秒，不拖慢正常收尾。
fn muse_settle_ms(state: &MuseStreamState) -> u64 {
  if state.media.is_empty() && state.reply_text.trim().chars().count() <= 100 {
    5000
  } else {
    2000
  }
}

/// 流结束是否值得再读一次历史：空回复、经历过断连重连、或没见
/// message_done（可能只收到部分）时恢复；无 sent_node_id（审批
/// 恢复）不定位本轮，永不恢复。
fn should_final_history_recover(state: &MuseStreamState, fatal_reconnects: u32) -> bool {
  !state.sent_node_id.trim().is_empty()
    && ((state.reply_text.trim().is_empty() && state.media.is_empty())
      || fatal_reconnects > 0
      || !state.saw_message_done)
}

/// 断连后重建 Noise 并按原 session_id 重新订阅（群聊绑定会话
/// 原样带回，绝不 ensure_side_chat_session/新建会话，也绝不重发
/// chat.stream 或审批决定——提问早已发出，这里只恢复事件流）。
/// 成功才替换 conn；旧连接已排队的订阅行排到新连接队列前面，
/// 不丢断连前已到达的正文。失败保留旧 conn 不动。
async fn reconnect_and_resubscribe_muse(
  conn: &mut MuseNoiseConn,
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: Option<&str>,
) -> bool {
  let mut fresh = match connect_muse_noise(client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    _ => return false,
  };
  let clean_sid = session_id.map(str::trim).filter(|s| !s.is_empty());
  let sub_body = if let Some(sid) = clean_sid {
    serde_json::json!({ "delta_stream": true, "session_id": sid }).to_string()
  } else {
    serde_json::json!({ "delta_stream": true }).to_string()
  };
  if fresh
    .send_request_with_id(1, SERVICE_DAEMON, "POST", "/chat/subscribe", sub_body.as_bytes())
    .await
    .is_err()
  {
    return false;
  }
  fresh.await_subscribe_ack(Duration::from_secs(2)).await;
  let old_queued = std::mem::take(&mut conn.queued_sub_lines);
  for line in old_queued.into_iter().rev() {
    fresh.queued_sub_lines.push_front(line);
  }
  *conn = fresh;
  true
}

async fn try_recover_muse_reply_from_history(
  conn: &mut MuseNoiseConn,
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  state: &mut MuseStreamState,
) {
  if state.sent_node_id.trim().is_empty() {
    return;
  }
  let hist_path = muse_history_path(state.session_id.as_deref());
  let mut hist_res = conn
    .unary_json(
      SERVICE_DAEMON,
      "GET",
      &hist_path,
      &[],
      Duration::from_secs(8),
    )
    .await;
  if hist_res.is_err()
    && reconnect_and_resubscribe_muse(
      conn,
      client,
      proxy_url,
      cookie_header,
      state.session_id.as_deref(),
    )
    .await
  {
    // 连接可能已死：重连并按原 session 重订阅后再试一次
    // （只读请求，重连安全；不重发提问）。
    hist_res = conn
      .unary_json(
        SERVICE_DAEMON,
        "GET",
        &hist_path,
        &[],
        Duration::from_secs(8),
      )
      .await;
  }
  if let Ok((st, hist_val)) = hist_res {
    if (200..300).contains(&st) {
      let recovered = extract_current_turn_history_reply_text(&hist_val, &state.sent_node_id);
      state.reply_text =
        merge_recovered_text(&state.reply_text, &recovered, state.saw_message_done);
      let candidates = extract_current_turn_history_media(
        &hist_val,
        &state.sent_node_id,
        &state.seen_media_source_urls,
      );
      for (kind, url) in candidates {
        // 与实时路径一致：图片抓成 data URL（失败保留源 URL），
        // 视频保留源 URL。
        let final_url = if kind == "image" {
          fetch_media_as_data_url(client, cookie_header, &url, "image/png", 4 * 1024 * 1024)
            .await
            .unwrap_or_else(|| url.clone())
        } else {
          url.clone()
        };
        if !state.media.iter().any(|existing| existing.url == final_url) {
          state.media.push(GroupMediaAttachment {
            kind,
            url: final_url,
            mime_type: None,
            name: None,
          });
        }
        state.seen_media_source_urls.insert(url);
      }
    }
  }
}

struct MuseStreamState {
  reply_text: String,
  media: Vec<GroupMediaAttachment>,
  /// 实时已推送媒体的源 URL（data URL 转换前），历史恢复据此去重。
  seen_media_source_urls: HashSet<String>,
  last_emit_at: Instant,
  last_emit_len: usize,
  last_text_at: Instant,
  cur_msg_has_text: bool,
  need_paragraph_sep: bool,
  saw_message_done: bool,
  last_activity_code: String,
  settle_deadline: Option<tokio::time::Instant>,
  sent_node_id: String,
  execution_id: Option<String>,
  session_id: Option<String>,
}

async fn process_muse_event_line(
  conn: &mut MuseNoiseConn,
  client: &reqwest::Client,
  cookie_header: &str,
  line: &str,
  state: &mut MuseStreamState,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
  ignored_approval_ids: &HashSet<String>,
) -> Option<ProtocolOutcome<ProtocolReply>> {
  let Ok(ev) = serde_json::from_str::<Value>(line) else {
    return None;
  };
  let ev_name = muse_event_name(&ev);
  let payload = ev.get("payload").unwrap_or(&Value::Null);
  // 本轮标识过滤（上游 v0.9.0）：同账号并发/群聊落主聊时，origin 或
  // execution 明确不属于本轮的事件不进正文；双方都有值且不等才丢。
  if !state.sent_node_id.is_empty() {
    if muse_origin(&ev).is_some_and(|id| id != state.sent_node_id)
      || state
        .execution_id
        .as_deref()
        .zip(muse_execution_id(&ev))
        .is_some_and(|(a, b)| a != b)
    {
      return None;
    }
    if ev_name == "message.user" && muse_user_matches(&ev, &state.sent_node_id) {
      if let Some(id) = muse_execution_id(&ev) {
        state.execution_id = Some(id.to_owned());
      }
    }
  }
  match ev_name {
    "delta.message_start" => {
      state.cur_msg_has_text = false;
      state.settle_deadline = None;
      None
    }
    "delta.text_append" => {
      if let Some(t) = payload.get("text").and_then(|v| v.as_str()) {
        if state.need_paragraph_sep && !state.reply_text.trim().is_empty() && !t.is_empty() {
          state.reply_text.push_str("\n\n");
          state.need_paragraph_sep = false;
        }
        state.reply_text.push_str(t);
        if !t.is_empty() {
          state.cur_msg_has_text = true;
        }
        state.settle_deadline = None;
        state.last_text_at = Instant::now();
        if let Some(ref tx) = progress_tx {
          if !state.reply_text.trim().is_empty()
            && (state.reply_text.len().saturating_sub(state.last_emit_len) >= 8
              || state.last_emit_at.elapsed() >= Duration::from_millis(40))
          {
            let _ = tx.send(state.reply_text.clone());
            state.last_emit_at = Instant::now();
            state.last_emit_len = state.reply_text.len();
          }
        }
      }
      None
    }
    "agent.status" => {
      let code = payload
        .get("activity_code")
        .or_else(|| payload.get("status"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
      state.last_activity_code = code.clone();
      if is_muse_approval_activity(&code) {
        if let Some(approval) = conn.fetch_pending_approval(ignored_approval_ids, state.session_id.as_deref()).await {
          return Some(ProtocolOutcome::NeedsApproval {
            partial_text: state.reply_text.clone(),
            thread_url: None,
            approval,
          });
        }
      }
      if is_muse_idle_activity(&code)
        && state.saw_message_done
        && (!state.reply_text.trim().is_empty() || !state.media.is_empty())
      {
        if let Some(approval) = conn.fetch_pending_approval(ignored_approval_ids, state.session_id.as_deref()).await {
          return Some(ProtocolOutcome::NeedsApproval {
            partial_text: state.reply_text.clone(),
            thread_url: None,
            approval,
          });
        }
        return Some(ProtocolOutcome::Ok(ProtocolReply {
          text: state.reply_text.clone(),
          media: std::mem::take(&mut state.media),
          thread_url: None,
        }));
      }
      if !code.is_empty() && code != "waiting_for_subagents" {
        state.settle_deadline = None;
      }
      None
    }
    "delta.message_done" => {
      let mut msg_text = String::new();
      let mut extra_links: Vec<String> = Vec::new();
      if let Some(msgs) = payload
        .get("transcript")
        .and_then(|t| t.get("messages"))
        .and_then(|m| m.as_array())
      {
        for m in msgs.iter().rev() {
          if m.get("role").and_then(|r| r.as_str()) == Some("assistant") {
            if let Some(parts) = m.get("content").and_then(|c| c.as_array()) {
              for p in parts {
                if !state.cur_msg_has_text {
                  if let Some(t) = p.get("text").and_then(|v| v.as_str()) {
                    msg_text.push_str(t);
                  }
                }
                if let Some(url) = p
                  .get("url")
                  .or_else(|| p.get("image_url"))
                  .or_else(|| p.get("href"))
                  .and_then(|v| v.as_str())
                  .map(str::trim)
                  .filter(|s| !s.is_empty())
                {
                  if let Some((kind, media_url)) = muse_media_candidate(p) {
                    let final_url = if kind == "image" {
                      fetch_media_as_data_url(client, cookie_header, media_url, "image/png", 4 * 1024 * 1024)
                        .await
                        .unwrap_or_else(|| media_url.to_string())
                    } else {
                      media_url.to_string()
                    };
                    if !state.media.iter().any(|existing| existing.url == final_url) {
                      state.media.push(GroupMediaAttachment {
                        kind: kind.to_string(),
                        url: final_url,
                        mime_type: None,
                        name: None,
                      });
                      // 记源 URL，历史恢复时同一媒体不再重复推送。
                      state.seen_media_source_urls.insert(media_url.to_string());
                    }
                  } else if (url.starts_with("http://") || url.starts_with("https://"))
                    && !state.reply_text.contains(url)
                    && !msg_text.contains(url)
                  {
                    let label = p
                      .get("title")
                      .or_else(|| p.get("label"))
                      .or_else(|| p.get("name"))
                      .or_else(|| p.get("text"))
                      .and_then(|v| v.as_str())
                      .map(|s| s.replace(['[', ']'], "").trim().to_string())
                      .filter(|s| !s.is_empty() && s != url);
                    let md = match label {
                      Some(l) => format!("[{l}]({url})"),
                      None => url.to_string(),
                    };
                    if !extra_links.contains(&md) {
                      extra_links.push(md);
                    }
                  }
                }
              }
            }
            break;
          }
        }
      }
      let mut appended = false;
      if !state.cur_msg_has_text && !msg_text.trim().is_empty() && msg_text.trim() != state.reply_text.trim() {
        if !state.reply_text.trim().is_empty() {
          state.reply_text.push_str("\n\n");
        }
        state.reply_text.push_str(&msg_text);
        appended = true;
      }
      if !extra_links.is_empty() {
        if !state.reply_text.trim().is_empty() {
          state.reply_text.push_str("\n\n");
        }
        state.reply_text.push_str(&extra_links.join("\n"));
        appended = true;
      }
      if appended {
        state.last_text_at = Instant::now();
        if let Some(ref tx) = progress_tx {
          let _ = tx.send(state.reply_text.clone());
          state.last_emit_at = Instant::now();
          state.last_emit_len = state.reply_text.len();
        }
      }
      state.saw_message_done = true;
      state.cur_msg_has_text = false;
      state.need_paragraph_sep = !state.reply_text.trim().is_empty();

      if let Some(approval) = conn.fetch_pending_approval(ignored_approval_ids, state.session_id.as_deref()).await {
        return Some(ProtocolOutcome::NeedsApproval {
          partial_text: state.reply_text.clone(),
          thread_url: None,
          approval,
        });
      }

      if !state.reply_text.trim().is_empty() || !state.media.is_empty() {
        let still_working = muse_message_done_has_pending_work(payload)
          || (!state.last_activity_code.is_empty()
            && !is_muse_idle_activity(&state.last_activity_code)
            && state.last_activity_code != "waiting_for_subagents");
        if still_working {
          state.settle_deadline = None;
        } else {
          state.settle_deadline =
            Some(tokio::time::Instant::now() + Duration::from_millis(muse_settle_ms(state)));
        }
      }
      None
    }
    _ => {
      let ev_low = ev_name.to_ascii_lowercase();
      if ev_low.starts_with("tool.")
        || ev_low.contains("tool_call")
        || ev_low.contains("tool_use")
      {
        state.settle_deadline = None;
      }
      let payload_hint = payload
        .get("approval_id")
        .or_else(|| payload.get("approvalId"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let is_terminal_approval_ev = [
        "resolved",
        "approved",
        "denied",
        "auto_allow",
        "dismissed",
        "expired",
        "cancelled",
        "completed",
      ]
      .iter()
      .any(|kw| ev_low.contains(kw));
      let payload_status = payload
        .get("status")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
      let payload_is_terminal = matches!(
        payload_status.as_str(),
        "approved"
          | "auto_allowed"
          | "auto_allow"
          | "denied"
          | "resolved"
          | "timed_out"
          | "cancelled"
          | "completed"
          | "expired"
      );
      if !is_terminal_approval_ev
        && !payload_is_terminal
        && (ev_low.contains("permission")
          || ev_low.contains("approval")
          || ev_low.contains("confirm")
          || ev_low.contains("consent")
          || ev_low.contains("authorize")
          || ev_low.contains("egress")
          || payload_hint.is_some())
      {
        // embedded 优先（事件自带审批），sentinel 兜底。
        if let Some(approval) = extract_embedded_muse_approval(payload, ignored_approval_ids) {
          return Some(ProtocolOutcome::NeedsApproval {
            partial_text: state.reply_text.clone(),
            thread_url: None,
            approval,
          });
        }
        if let Some(approval) = conn.fetch_pending_approval(ignored_approval_ids, state.session_id.as_deref()).await {
          return Some(ProtocolOutcome::NeedsApproval {
            partial_text: state.reply_text.clone(),
            thread_url: None,
            approval,
          });
        }
        eprintln!("[muse-event] ignored non-pending event: {}", ev_name);
      }
      None
    }
  }
}

async fn drain_muse_queued_sub_lines(
  conn: &mut MuseNoiseConn,
  client: &reqwest::Client,
  cookie_header: &str,
  state: &mut MuseStreamState,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
  ignored_approval_ids: &HashSet<String>,
) -> Option<ProtocolOutcome<ProtocolReply>> {
  while let Some(line) = conn.queued_sub_lines.pop_front() {
    if let Some(res) = process_muse_event_line(
      conn,
      client,
      cookie_header,
      &line,
      state,
      progress_tx,
      ignored_approval_ids,
    )
    .await
    {
      return Some(res);
    }
  }
  None
}

/// chat.stream 终局若可结案就给出结果。调用前先 drain 订阅行，
/// 否则「无内容」判断会漏掉已排队未处理的正文。
fn take_muse_chat_stream_outcome(
  conn: &mut MuseNoiseConn,
  state: &MuseStreamState,
  flush_pending: bool,
) -> Option<ProtocolOutcome<ProtocolReply>> {
  let terminal = conn
    .chat_stream_watch
    .as_mut()
    .and_then(|w| w.take_terminal(flush_pending))?;
  muse_chat_stream_terminal_outcome(
    terminal,
    state.reply_text.clone(),
    !state.media.is_empty(),
    state.saw_message_done,
  )
}

async fn stream_muse_reply(
  conn: &mut MuseNoiseConn,
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  sent_node_id: String,
  session_id: Option<String>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  ignored_approval_ids: HashSet<String>,
  chat_stream_id: Option<u64>,
) -> ProtocolOutcome<ProtocolReply> {
  // 不变式：只在 /chat/stream 已写出、或审批决定已被服务端接受后调用。
  // 所以这里的超时/断连一律是「已发送待确认」，绝不能回退网页重发；
  // 唯一例外是 chat.stream 明确 4xx 且无任何内容（确认被拒绝）。
  // 审批恢复没有 chat.stream 流，chat_stream_id 为 None、行为不变。
  // 发送与这里之间没有读过事件，此刻装监视不会漏。
  conn.chat_stream_watch = chat_stream_id.map(MuseChatStreamWatch::new);
  let started_at = tokio::time::Instant::now();
  let hard_deadline = started_at + Duration::from_secs(240);
  let mut idle_deadline = started_at + Duration::from_secs(90);
  let mut last_probe_at = Instant::now();
  let mut fatal_reconnects: u32 = 0;
  let mut state = MuseStreamState {
    reply_text: String::new(),
    media: Vec::new(),
    seen_media_source_urls: HashSet::new(),
    last_emit_at: Instant::now(),
    last_emit_len: 0,
    last_text_at: Instant::now(),
    cur_msg_has_text: false,
    need_paragraph_sep: false,
    saw_message_done: false,
    last_activity_code: String::new(),
    settle_deadline: None,
    sent_node_id,
    execution_id: None,
    session_id,
  };

  if let Some(res) = drain_muse_queued_sub_lines(
    conn,
    client,
    cookie_header,
    &mut state,
    &progress_tx,
    &ignored_approval_ids,
  )
  .await
  {
    return res;
  }

  while tokio::time::Instant::now() < idle_deadline && tokio::time::Instant::now() < hard_deadline {
    // 探针（unary_json）可能排了订阅行、也可能记下 chat.stream 终局：
    // 先处理排队正文再判终局，错误不必等满空闲超时才暴露。
    if let Some(res) = drain_muse_queued_sub_lines(
      conn,
      client,
      cookie_header,
      &mut state,
      &progress_tx,
      &ignored_approval_ids,
    )
    .await
    {
      return res;
    }
    if let Some(res) = take_muse_chat_stream_outcome(conn, &state, false) {
      return res;
    }
    if conn
      .chat_stream_watch
      .as_ref()
      .is_some_and(|w| w.err_status.is_some())
    {
      // 非 2xx 已到、只差错误体收尾：最多再等 10 秒，不陪它等满空闲期；
      // 到期后按已累计 body 结案（循环外 flush）。
      idle_deadline = idle_deadline.min(tokio::time::Instant::now() + Duration::from_secs(10));
    }
    let now = tokio::time::Instant::now();
    if let Some(sd) = state.settle_deadline {
      if now >= sd {
        if let Some(approval) = conn.fetch_pending_approval(&ignored_approval_ids, state.session_id.as_deref()).await {
          return ProtocolOutcome::NeedsApproval {
            partial_text: state.reply_text,
            thread_url: None,
            approval,
          };
        }
        if !state.reply_text.trim().is_empty() || !state.media.is_empty() {
          return ProtocolOutcome::Ok(ProtocolReply {
            text: state.reply_text,
            media: state.media,
            thread_url: None,
          });
        }
        state.settle_deadline = None;
      }
    }

    if state.last_text_at.elapsed() >= Duration::from_secs(2)
      && last_probe_at.elapsed() >= Duration::from_millis(2500)
    {
      last_probe_at = Instant::now();
      if let Some(approval) = conn.fetch_pending_approval(&ignored_approval_ids, state.session_id.as_deref()).await {
        return ProtocolOutcome::NeedsApproval {
          partial_text: state.reply_text,
          thread_url: None,
          approval,
        };
      }
    }

    let read_timeout = match state.settle_deadline {
      Some(sd) => Duration::from_millis(2500)
        .min(sd.saturating_duration_since(tokio::time::Instant::now()))
        .max(Duration::from_millis(10)),
      None => Duration::from_millis(2500),
    };

    let ev = match conn.read_next_event(read_timeout).await {
      Ok(ev) => ev,
      Err(MuseReadErr::Timeout) => {
        if let Some(sd) = state.settle_deadline {
          if tokio::time::Instant::now() >= sd {
            if let Some(approval) = conn.fetch_pending_approval(&ignored_approval_ids, state.session_id.as_deref()).await {
              return ProtocolOutcome::NeedsApproval {
                partial_text: state.reply_text,
                thread_url: None,
                approval,
              };
            }
            if !state.reply_text.trim().is_empty() || !state.media.is_empty() {
              return ProtocolOutcome::Ok(ProtocolReply {
                text: state.reply_text,
                media: state.media,
                thread_url: None,
              });
            }
            state.settle_deadline = None;
          }
        }
        if state.last_text_at.elapsed() >= Duration::from_secs(2)
          && last_probe_at.elapsed() >= Duration::from_millis(2500)
        {
          last_probe_at = Instant::now();
          if let Some(approval) = conn.fetch_pending_approval(&ignored_approval_ids, state.session_id.as_deref()).await {
            return ProtocolOutcome::NeedsApproval {
              partial_text: state.reply_text,
              thread_url: None,
              approval,
            };
          }
        }
        continue;
      }
      Err(MuseReadErr::Fatal(_)) => {
        // 断连不等于提问没发：先处理已排队正文、结案 chat.stream
        // 终局（flush 未收尾非 2xx），终局直接返回、保持原
        // Ok/SentUnconfirmed 分界。无终局才重连重订阅 + 历史恢复
        // 续等，绝不重发 chat.stream/审批决定。最多重连 3 次，
        // 重连失败/超限/已过硬截止则落到原有收尾。
        if let Some(res) = drain_muse_queued_sub_lines(
          conn,
          client,
          cookie_header,
          &mut state,
          &progress_tx,
          &ignored_approval_ids,
        )
        .await
        {
          return res;
        }
        if let Some(res) = take_muse_chat_stream_outcome(conn, &state, true) {
          return res;
        }
        if tokio::time::Instant::now() < hard_deadline && fatal_reconnects < 3 {
          fatal_reconnects += 1;
          if reconnect_and_resubscribe_muse(
            conn,
            client,
            proxy_url,
            cookie_header,
            state.session_id.as_deref(),
          )
          .await
          {
            if let Some(res) = drain_muse_queued_sub_lines(
              conn,
              client,
              cookie_header,
              &mut state,
              &progress_tx,
              &ignored_approval_ids,
            )
            .await
            {
              return res;
            }
            try_recover_muse_reply_from_history(conn, client, proxy_url, cookie_header, &mut state)
              .await;
            if !state.reply_text.trim().is_empty() {
              if let Some(ref tx) = progress_tx {
                let _ = tx.send(state.reply_text.clone());
                state.last_emit_at = Instant::now();
                state.last_emit_len = state.reply_text.len();
              }
            }
            if (!state.reply_text.trim().is_empty() || !state.media.is_empty())
              && state.saw_message_done
            {
              // 已有完整输出又断过连：只再等 800ms 收尾巴，不陪满空闲期。
              state.settle_deadline =
                Some(tokio::time::Instant::now() + Duration::from_millis(800));
            }
            idle_deadline =
              (tokio::time::Instant::now() + Duration::from_secs(45)).min(hard_deadline);
            continue;
          }
        }
        break;
      }
    };
    idle_deadline = (tokio::time::Instant::now() + Duration::from_secs(75)).min(hard_deadline);

    if !conn.observe_chat_stream(&ev) {
      match ev {
        MuseStreamEvent::Response { body, .. } => conn.push_sub_bytes(&body),
        MuseStreamEvent::BodyChunk { data, .. } => conn.push_sub_bytes(&data),
        MuseStreamEvent::Reset { .. } => {}
      }
    }

    if let Some(res) = drain_muse_queued_sub_lines(
      conn,
      client,
      cookie_header,
      &mut state,
      &progress_tx,
      &ignored_approval_ids,
    )
    .await
    {
      return res;
    }
    if let Some(res) = take_muse_chat_stream_outcome(conn, &state, false) {
      return res;
    }
  }

  // 断连/到期：先处理排队正文，再把未收尾的非 2xx 按已累计 body 结案，
  // 不让状态码/detail 退化成泛化超时，也不为已死的连接再发审批探针。
  if let Some(res) = drain_muse_queued_sub_lines(
    conn,
    client,
    cookie_header,
    &mut state,
    &progress_tx,
    &ignored_approval_ids,
  )
  .await
  {
    return res;
  }
  if let Some(res) = take_muse_chat_stream_outcome(conn, &state, true) {
    return res;
  }

  if let Some(approval) = conn.fetch_pending_approval(&ignored_approval_ids, state.session_id.as_deref()).await {
    return ProtocolOutcome::NeedsApproval {
      partial_text: state.reply_text,
      thread_url: None,
      approval,
    };
  }
  if let Some(res) = drain_muse_queued_sub_lines(
    conn,
    client,
    cookie_header,
    &mut state,
    &progress_tx,
    &ignored_approval_ids,
  )
  .await
  {
    return res;
  }
  if let Some(res) = take_muse_chat_stream_outcome(conn, &state, true) {
    return res;
  }

  // 收尾按 sent_node_id 从历史恢复（只读、不重发）：空回复、断过
  // 连、或没见 message_done 都值得补一次正文/媒体，恢复不到才落
  // SentUnconfirmed。断过连且恢复后仍无输出，再额外重连恢复一次
  // （不计入 Fatal 重连次数）——第一次恢复时历史可能还没落盘。
  if should_final_history_recover(&state, fatal_reconnects) {
    try_recover_muse_reply_from_history(conn, client, proxy_url, cookie_header, &mut state).await;
    if state.reply_text.trim().is_empty() && state.media.is_empty() && fatal_reconnects > 0 {
      if reconnect_and_resubscribe_muse(
        conn,
        client,
        proxy_url,
        cookie_header,
        state.session_id.as_deref(),
      )
      .await
      {
        if let Some(res) = drain_muse_queued_sub_lines(
          conn,
          client,
          cookie_header,
          &mut state,
          &progress_tx,
          &ignored_approval_ids,
        )
        .await
        {
          return res;
        }
        try_recover_muse_reply_from_history(conn, client, proxy_url, cookie_header, &mut state)
          .await;
      }
    }
  }

  if !state.reply_text.trim().is_empty() || !state.media.is_empty() {
    ProtocolOutcome::Ok(ProtocolReply {
      text: state.reply_text,
      media: state.media,
      thread_url: None,
    })
  } else {
    ProtocolOutcome::SentUnconfirmed {
      partial_text: state.reply_text,
      thread_url: None,
      reason: "Muse Noise 暂未收到完整回复（等待回复超时或连接中断）".to_string(),
    }
  }
}

pub async fn send_and_stream_reply(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 30) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };

  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    // 建连在提问/审批决定发出之前，实际不会待确认；保底回退。
    ProtocolOutcome::SentUnconfirmed { reason, .. } => {
      return ProtocolOutcome::FallbackWebView(reason)
    }
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  send_on_connected_muse(
    &mut conn,
    &client,
    proxy_url,
    cookie_header,
    None,
    prompt,
    attachments,
    progress_tx,
  )
  .await
}

fn attach_muse_thread_url(
  outcome: ProtocolOutcome<ProtocolReply>,
  session_id: &str,
) -> ProtocolOutcome<ProtocolReply> {
  let clean = session_id.trim();
  if clean.is_empty() {
    return outcome;
  }
  let url = format_muse_session_thread_url(clean);
  match outcome {
    ProtocolOutcome::Ok(mut reply) => {
      if reply.thread_url.is_none() {
        reply.thread_url = Some(url);
      }
      ProtocolOutcome::Ok(reply)
    }
    ProtocolOutcome::NeedsApproval {
      partial_text,
      thread_url,
      approval,
    } => ProtocolOutcome::NeedsApproval {
      partial_text,
      thread_url: thread_url.or(Some(url)),
      approval,
    },
    ProtocolOutcome::SentUnconfirmed {
      partial_text,
      thread_url,
      reason,
    } => ProtocolOutcome::SentUnconfirmed {
      partial_text,
      thread_url: thread_url.or(Some(url)),
      reason,
    },
    other => other,
  }
}

/// 群聊 Muse 协议发送（issue #37 问题一）：提问只进群专属会话，
/// 不落主聊。绑定已有 muse://session/<id> 时先只读预检该会话还在，
/// 不在就明确报错——绝不像上游那样发送撞 404 后悄悄新建空会话再
/// 重发一遍（提问可能已达服务端，重发会重复；新建空会话会丢群
/// 上下文且用户无感知）。无绑定（或旧 https 绑定记录）时按标题
/// find-or-create，成功后由调用方把 muse:// 绑定存回群记录。
/// 本函数所有 FallbackWebView 都发生在提问发出之前；群聊调用方
/// 对 Muse 不再回退网页（网页只能进主聊），直接定版报错。
#[allow(clippy::too_many_arguments)]
pub async fn send_group_session_stream_reply(
  account_uuid: &str,
  group_title: &str,
  bound_thread_url: Option<&str>,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  // 同账号群回合串行：防两个群同时 ensure 同标题建出两个会话，
  // 也防同账号群协议并发串话（会话层账号锁之外再加一层协议锁）。
  let _side_chat_guard = side_chat_account_lock(account_uuid).lock_owned().await;
  let client = match build_protocol_http_client(proxy_url, 30) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::SentUnconfirmed { reason, .. } => {
      return ProtocolOutcome::FallbackWebView(reason)
    }
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let bound_sid = bound_thread_url.and_then(parse_muse_session_id_from_thread_url);
  let sid = if let Some(bound_sid) = bound_sid {
    // 只读预检：绑定会话已被删/归档到不可读时，在提问发出之前
    // 明确报错，让用户在群设置里重置会话；不自动新建、不重发。
    let hist_path = muse_history_path(Some(&bound_sid));
    match conn
      .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(10))
      .await
    {
      Ok((st, val)) if (200..300).contains(&st) => {
        if let Err(detail) = unwrap_muse_api_result(&val) {
          return ProtocolOutcome::FallbackWebView(format!(
            "群聊绑定的 Muse 专属会话不可用，未发送：{detail}。可在群设置「分工与会话」里重置该成员会话后重试"
          ));
        }
        bound_sid
      }
      Ok((st, _)) if matches!(st, 404 | 410) => {
        return ProtocolOutcome::FallbackWebView(
          "群聊绑定的 Muse 专属会话已不存在，未发送，也未自动新建空会话。可在群设置「分工与会话」里重置该成员会话后重试"
            .to_string(),
        );
      }
      Ok((st, val)) => {
        let detail = format_muse_fs_error_detail(&val);
        return ProtocolOutcome::FallbackWebView(if detail.is_empty() {
          format!("核对群聊绑定的 Muse 专属会话失败 (HTTP {st})，未发送")
        } else {
          format!("核对群聊绑定的 Muse 专属会话失败 (HTTP {st}): {detail}，未发送")
        });
      }
      Err(e) => {
        return ProtocolOutcome::FallbackWebView(format!(
          "核对群聊绑定的 Muse 专属会话失败，未发送：{}",
          e.message
        ));
      }
    }
  } else {
    match ensure_side_chat_session(&mut conn, account_uuid, group_title).await {
      Ok(sid) => sid,
      Err(err) => return ProtocolOutcome::FallbackWebView(err),
    }
  };

  let res = send_on_connected_muse(
    &mut conn,
    &client,
    proxy_url,
    cookie_header,
    Some(&sid),
    prompt,
    attachments,
    progress_tx,
  )
  .await;
  attach_muse_thread_url(res, &sid)
}

#[allow(clippy::too_many_arguments)]
async fn send_on_connected_muse(
  conn: &mut MuseNoiseConn,
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: Option<&str>,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  let clean_sid = session_id.map(str::trim).filter(|s| !s.is_empty());
  let sub_body = if let Some(sid) = clean_sid {
    serde_json::json!({ "delta_stream": true, "session_id": sid }).to_string()
  } else {
    serde_json::json!({ "delta_stream": true }).to_string()
  };
  if let Err(e) = conn
    .send_request_with_id(1, SERVICE_DAEMON, "POST", "/chat/subscribe", sub_body.as_bytes())
    .await
  {
    // subscribe 只是订阅事件流，提问/审批决定还没发，回退网页安全。
    return ProtocolOutcome::FallbackWebView(format!("Muse chat.subscribe 发送失败: {}", e.message));
  }
  // 等订阅生效再上传/发送，避免回复事件在订阅建立前发出而漏收
  // （上游 v0.9.2；审批路径原本就有 2 秒 ack，不动）。
  conn.await_subscribe_ack(Duration::from_millis(1200)).await;

  let mut items = if attachments.is_empty() {
    Vec::new()
  } else {
    match upload_muse_attachments(conn, attachments).await {
      Ok(v) => v,
      Err(e) => return ProtocolOutcome::FallbackWebView(e),
    }
  };
  let prompt = effective_muse_prompt(prompt, !items.is_empty());
  if !prompt.trim().is_empty() || items.is_empty() {
    items.push(serde_json::json!({ "type": "text", "text": prompt }));
  }

  let node_id = Uuid::new_v4().hyphenated().to_string();
  let mut chat_json = serde_json::json!({
    "items": items,
    "node_id": node_id,
    "capabilities": ["delta_stream"]
  });
  if let Some(sid) = clean_sid {
    chat_json["session_id"] = Value::String(sid.to_string());
  }
  let chat_body = chat_json.to_string();
  let stream_sid = conn.alloc_stream_id();
  if let Err(e) = conn
    .send_request_with_id(stream_sid, SERVICE_DAEMON, "POST", "/chat/stream", chat_body.as_bytes())
    .await
  {
    return ProtocolOutcome::from_send_error(
      ProtocolSendError {
        certainty: e.certainty,
        message: format!("Muse chat.stream 发送失败: {}", e.message),
      },
      String::new(),
      None,
    );
  }

  stream_muse_reply(conn, client, proxy_url, cookie_header, node_id, clean_sid.map(ToString::to_string), progress_tx, HashSet::new(), Some(stream_sid)).await
}

#[allow(dead_code)]
pub async fn resolve_approval_and_resume(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  approval_id: &str,
  decision: &str,
  expected_message_revision: Option<i64>,
  allow_always_scope: Option<&str>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  resolve_approval_and_resume_in_session(
    proxy_url,
    cookie_header,
    None,
    approval_id,
    decision,
    expected_message_revision,
    allow_always_scope,
    progress_tx,
  )
  .await
}

#[allow(clippy::too_many_arguments)]
pub async fn resolve_approval_and_resume_in_session(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: Option<&str>,
  approval_id: &str,
  decision: &str,
  expected_message_revision: Option<i64>,
  allow_always_scope: Option<&str>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  let clean_sid = session_id.map(str::trim).filter(|s| !s.is_empty());
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let clean_aid = approval_id.trim();
  if clean_aid.is_empty() {
    return ProtocolOutcome::FallbackWebView("Muse 审批缺少 approval_id".to_string());
  }
  if clean_aid.contains('/')
    || clean_aid.contains('?')
    || clean_aid.contains('#')
    || clean_aid.contains('\\')
    || clean_aid.contains("..")
  {
    return ProtocolOutcome::FallbackWebView("Muse 审批 ID 格式无效".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 25) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };

  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    // 建连在提问/审批决定发出之前，实际不会待确认；保底回退。
    ProtocolOutcome::SentUnconfirmed { reason, .. } => {
      return ProtocolOutcome::FallbackWebView(reason)
    }
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let sub_body = if let Some(sid) = clean_sid {
    serde_json::json!({ "delta_stream": true, "session_id": sid }).to_string()
  } else {
    serde_json::json!({ "delta_stream": true }).to_string()
  };
  if let Err(e) = conn
    .send_request_with_id(1, SERVICE_DAEMON, "POST", "/chat/subscribe", sub_body.as_bytes())
    .await
  {
    // subscribe 只是订阅事件流，提问/审批决定还没发，回退网页安全。
    return ProtocolOutcome::FallbackWebView(format!("Muse chat.subscribe 发送失败: {}", e.message));
  }
  conn.await_subscribe_ack(Duration::from_secs(2)).await;

  let clean_decision = match decision.trim().to_ascii_lowercase().as_str() {
    "allow" | "approve" | "approve_once" | "allow_this_time" => "allow_once".to_string(),
    "allow_always_scoped" => "allow_always".to_string(),
    other => other.to_string(),
  };
  // decide 可靠化（上游 v0.9.5 矩阵，适配 hybrid 确定性）：
  // 409 先查 pending 列表确认是否已被处理/拿新鲜 revision 重试；
  // 400/422 非否定决策降级 allow_once -> 丢 revision -> allow；
  // 404/410 视为已解决继续续跑。传输错误不重试（可能已生效），
  // 按 from_send_error 落 SentUnconfirmed。否定决策绝不降级。
  let decide_path = format!("/approvals/{clean_aid}/decide");
  let decide_once = |decision_val: &str,
                         revision: Option<i64>,
                         scope: Option<&str>|
   -> (String, String) {
    let mut b = serde_json::json!({
      "approval_id": clean_aid,
      "decision": decision_val,
      "notification_channel": "ui",
    });
    if decision_val == "allow_always" || decision_val == "deny_always" {
      let scope_val = scope
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("destination_domain");
      b["always_scope"] = Value::from(scope_val);
      if decision_val == "allow_always" {
        b["allow_always_scope"] = Value::from(scope_val);
      }
    }
    if let Some(rev) = revision {
      b["expected_message_revision"] = Value::from(rev);
    }
    (decide_path.clone(), b.to_string())
  };
  let is_negative = ["deny", "reject", "cancel", "decline"]
    .iter()
    .any(|kw| clean_decision.contains(kw));
  let mut status: u64;
  let mut resp_val: Value;
  {
    let (path, body) = decide_once(
      &clean_decision,
      expected_message_revision,
      allow_always_scope,
    );
    match conn
      .unary_json(SERVICE_SENTINEL, "POST", &path, body.as_bytes(), Duration::from_secs(15))
      .await
    {
      Ok(r) => {
        status = r.0;
        resp_val = r.1;
      }
      Err(e) => {
        return ProtocolOutcome::from_send_error(
          ProtocolSendError {
            certainty: e.certainty,
            message: format!("Muse 提交审批失败: {}", e.message),
          },
          String::new(),
          None,
        );
      }
    }
  }
  if status == 409 {
    // 查 pending：不在列表 = 已被处理；还在 = 新鲜 revision/scope 重试。
    let pending = conn
      .unary_json(SERVICE_SENTINEL, "GET", "/approvals", &[], Duration::from_secs(8))
      .await
      .ok()
      .filter(|(st, _)| (200..300).contains(st))
      .map(|(_, v)| v);
    let mut fresh: Option<DirectApprovalRequest> = None;
    if let Some(val) = &pending {
      let arr = val
        .get("pending_approvals")
        .or_else(|| val.get("pending"))
        .or_else(|| val.get("approvals"))
        .or_else(|| val.get("items"))
        .and_then(|v| v.as_array())
        .or_else(|| val.as_array());
      if let Some(arr) = arr {
        for raw_item in arr {
          let item = raw_item.get("approval").unwrap_or(raw_item);
          if muse_approval_id_of(item).as_deref() == Some(clean_aid) {
            fresh = Some(build_muse_approval_request(item, clean_aid.to_string()));
            break;
          }
        }
        if fresh.is_none() {
          // 已不在 pending：视为已解决，继续续跑等回复。
          status = 200;
          resp_val = Value::Null;
        }
      }
    }
    if let Some(fresh_req) = fresh {
      let (path, body) = decide_once(
        &clean_decision,
        fresh_req.message_revision.or(expected_message_revision),
        fresh_req.allow_always_scope.as_deref().or(allow_always_scope),
      );
      match conn
        .unary_json(SERVICE_SENTINEL, "POST", &path, body.as_bytes(), Duration::from_secs(15))
        .await
      {
        Ok(r) => {
          status = r.0;
          resp_val = r.1;
        }
        Err(e) => {
          return ProtocolOutcome::from_send_error(
            ProtocolSendError {
              certainty: e.certainty,
              message: format!("Muse 提交审批失败: {}", e.message),
            },
            String::new(),
            None,
          );
        }
      }
      if matches!(status, 400 | 409 | 422) {
        let (path, body) = decide_once(&clean_decision, None, allow_always_scope);
        match conn
          .unary_json(SERVICE_SENTINEL, "POST", &path, body.as_bytes(), Duration::from_secs(15))
          .await
        {
          Ok(r) => {
            status = r.0;
            resp_val = r.1;
          }
          Err(e) => {
            return ProtocolOutcome::from_send_error(
              ProtocolSendError {
                certainty: e.certainty,
                message: format!("Muse 提交审批失败: {}", e.message),
              },
              String::new(),
              None,
            );
          }
        }
      }
    }
  }
  if matches!(status, 400 | 422) && !is_negative {
    // 降级链：allow_once（带 revision）-> 丢 revision -> allow。
    let mut chain: Vec<(&str, Option<i64>)> = Vec::new();
    if clean_decision != "allow_once" {
      chain.push(("allow_once", expected_message_revision));
      chain.push(("allow_once", None));
    }
    chain.push(("allow", None));
    for (decision_val, revision) in chain {
      let (path, body) = decide_once(decision_val, revision, None);
      match conn
        .unary_json(SERVICE_SENTINEL, "POST", &path, body.as_bytes(), Duration::from_secs(15))
        .await
      {
        Ok(r) => {
          status = r.0;
          resp_val = r.1;
        }
        Err(e) => {
          return ProtocolOutcome::from_send_error(
            ProtocolSendError {
              certainty: e.certainty,
              message: format!("Muse 提交审批失败: {}", e.message),
            },
            String::new(),
            None,
          );
        }
      }
      if !matches!(status, 400 | 409 | 422) {
        break;
      }
    }
  }
  if status == 401 || status == 403 {
    return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
  }
  if matches!(status, 404 | 410) {
    // 已被服务端处理/取消：继续续跑等回复，不回退重发。
    status = 200;
  }
  if !(200..300).contains(&status) {
    return ProtocolOutcome::from_send_error(
      ProtocolSendError {
        certainty: classify_http_status_after_send(status.min(999) as u16),
        message: format!("Muse 审批提交返回 HTTP {status}: {resp_val}"),
      },
      String::new(),
      None,
    );
  }

  let mut ignored_ids = HashSet::new();
  ignored_ids.insert(clean_aid.to_string());
  let res = stream_muse_reply(&mut conn, &client, proxy_url, cookie_header, String::new(), clean_sid.map(ToString::to_string), progress_tx, ignored_ids, None).await;
  match clean_sid {
    Some(sid) => attach_muse_thread_url(res, sid),
    None => res,
  }
}


/// 同步回复（上游 v0.9.5 适配）：只读协议同步——先查待审批，
/// 有则 NeedsApproval；否则拉 history 取最新一轮 assistant 文本。
/// 不发送任何提问，失败回退网页同步路径。
pub async fn sync_session_reply_or_approval(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: Option<&str>,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 25) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::SentUnconfirmed { reason, .. } => {
      return ProtocolOutcome::FallbackWebView(reason)
    }
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };
  if let Some(approval) = conn
    .fetch_pending_approval(&HashSet::new(), session_id)
    .await
  {
    return ProtocolOutcome::NeedsApproval {
      partial_text: String::new(),
      thread_url: session_id.map(format_muse_session_thread_url),
      approval,
    };
  }
  let path = muse_history_path(session_id);
  let (status, val) = match conn
    .unary_json(SERVICE_DAEMON, "GET", &path, &[], Duration::from_secs(12))
    .await
  {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Muse 同步历史失败: {}", e.message)),
  };
  if status == 401 || status == 403 {
    return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
  }
  if !(200..300).contains(&status) {
    return ProtocolOutcome::FallbackWebView(format!("Muse 同步历史返回 HTTP {status}"));
  }
  let text = extract_latest_history_reply_text(&val);
  if text.trim().is_empty() {
    return ProtocolOutcome::FallbackWebView(
      "服务端暂未生成可同步的回复内容".to_string(),
    );
  }
  ProtocolOutcome::Ok(ProtocolReply {
    text,
    media: Vec::new(),
    thread_url: session_id.map(format_muse_session_thread_url),
  })
}

/// 最新一轮（最后一条 user 之后）的 assistant 文本，同步回复专用；
/// 与按 sent_node_id 的恢复不同，这里没有本轮锚点，取最新轮。
fn extract_latest_history_reply_text(hist_val: &Value) -> String {
  let root = hist_val.get("data").unwrap_or(hist_val);
  let Some(entries) = root
    .get("chat_events")
    .or_else(|| root.get("messages"))
    .or_else(|| root.get("items"))
    .unwrap_or(root)
    .as_array()
  else {
    return String::new();
  };
  let start = entries
    .iter()
    .rposition(|e| history_entry_role(e) == "user")
    .map(|i| i + 1)
    .unwrap_or(0);
  let mut chunks: Vec<String> = Vec::new();
  for entry in &entries[start..] {
    let payload = entry.get("payload").unwrap_or(entry);
    if history_entry_role(entry) != "assistant" || is_muse_subagent_event(entry, payload) {
      continue;
    }
    let candidate = entry
      .get("display_text")
      .and_then(extract_muse_value_text)
      .or_else(|| payload.get("display_text").and_then(extract_muse_value_text))
      .or_else(|| entry.get("content").and_then(extract_muse_value_text))
      .or_else(|| payload.get("content").and_then(extract_muse_value_text))
      .or_else(|| entry.get("text").and_then(extract_muse_value_text))
      .or_else(|| payload.get("text").and_then(extract_muse_value_text));
    if let Some(txt) = candidate {
      if !chunks.iter().any(|existing| existing == &txt) {
        chunks.push(txt);
      }
    }
  }
  chunks.join("\n\n")
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn pb_codec_roundtrip_and_noise_pattern_valid() {
    let encoded = PbWriter::new()
      .uint(1, 42)
      .string(2, "/chat/stream")
      .bool(5, true)
      .finish();
    let decoded = pb_decode(&encoded).unwrap();
    assert_eq!(pb_get(&decoded, 1).unwrap().int, Some(42));
    assert_eq!(pb_get(&decoded, 2).unwrap().bytes, Some(b"/chat/stream".as_slice()));
    assert_eq!(pb_get(&decoded, 5).unwrap().int, Some(1));
    assert!(snow::Builder::new(NOISE_PATTERN.parse().unwrap()).generate_keypair().is_ok());

    assert_eq!(
      resolve_noise_ws_url("https://us-east.metaaivm.com").as_str(),
      "wss://us-east.metaaivm.com/v1/noise"
    );
    assert_eq!(
      resolve_noise_ws_url("gw2.metaaivm.com:8443").as_str(),
      "wss://gw2.metaaivm.com:8443/v1/noise"
    );
    assert_eq!(resolve_noise_ws_url("vm-123.internal").as_str(), DEFAULT_MUSE_NOISE_WS);
    assert_eq!(resolve_noise_ws_url("10.0.0.5:8080").as_str(), DEFAULT_MUSE_NOISE_WS);
    assert_eq!(resolve_noise_ws_url("").as_str(), DEFAULT_MUSE_NOISE_WS);
  }

  #[test]
  fn muse_group_session_thread_url_roundtrip_and_legacy_ignored() {
    assert_eq!(format_muse_session_thread_url(" sess-1 "), "muse://session/sess-1");
    assert_eq!(
      parse_muse_session_id_from_thread_url("muse://session/sess-1").as_deref(),
      Some("sess-1")
    );
    assert_eq!(
      parse_muse_session_id_from_thread_url("https://muse.ai/chat?session_id=sess-2").as_deref(),
      Some("sess-2")
    );
    // 旧 https 路径绑定不猜会话号：调用方当过期记录忽略并覆盖。
    assert_eq!(parse_muse_session_id_from_thread_url("https://muse.ai/c/thread-123"), None);
    assert_eq!(parse_muse_session_id_from_thread_url("muse://session/"), None);
    assert_eq!(parse_muse_session_id_from_thread_url(""), None);
    assert_eq!(
      muse_history_path(Some("sess 1")),
      "/chat/history?limit=15&session_id=sess+1"
    );
    assert_eq!(muse_history_path(None), "/chat/history?limit=15");
    // 审批条目的 session_id 进 conversation_id，供群回合在专属
    // 会话里续跑而不是回主聊订阅。
    let item = serde_json::json!({
      "approval_id": "ap-1",
      "session_id": "sess-9",
      "decision_options": [{ "kind": "allow_once" }]
    });
    let req = build_muse_approval_request(&item, "ap-1".to_string());
    assert_eq!(req.conversation_id.as_deref(), Some("sess-9"));
  }

  #[test]
  fn parse_muse_subscription_rsc_extracts_usage_and_topup() {
    let rsc = "0:[\"$\",\"$L1\",null,{}]\n1:{\"subscription\":{\"subscriptionType\":\"PAID\",\"tier\":{\"name\":\"Plus\"},\"usage\":{\"state\":\"ACTIVE\",\"percentUsed\":42.4,\"quotaStatus\":\"NORMAL\"},\"topupBalance\":30,\"topupTotal\":100}}\n";
    let (qt, rem, detail) = parse_muse_subscription_response(rsc).expect("should parse rsc");
    assert_eq!(qt.as_deref(), Some("已使用 42%"));
    assert_eq!(rem, Some(58));
    assert_eq!(detail.plan_label, "Plus");
    assert_eq!(detail.plan_used_percent, Some(42));
    assert_eq!(detail.extra_label.as_deref(), Some("额外的使用额度"));
    assert_eq!(detail.extra_value.as_deref(), Some("已使用 70%"));
    assert_eq!(detail.extra_used_percent, Some(70));
    assert_eq!(
      extract_muse_sub_action_id_from_script("createServerReference)(\"40e0249eeae158685b6a8d0c3b203f53dd4f2c7d63\",\"x\",\"fetchSubscriptionAction\")").as_deref(),
      Some("40e0249eeae158685b6a8d0c3b203f53dd4f2c7d63")
    );
  }

  #[test]
  fn chat_stream_watch_accumulates_error_body_and_ignores_other_streams() {
    let mut w = MuseChatStreamWatch::new(7);
    // 别的流、2xx、无错误状态的 body 块都不消费。
    assert!(!w.observe(&MuseStreamEvent::Response {
      stream_id: 1,
      status: 500,
      body: b"x".to_vec(),
      end_body: true,
    }));
    assert!(!w.observe(&MuseStreamEvent::BodyChunk {
      stream_id: 7,
      data: b"event".to_vec(),
      end_body: false,
    }));
    // 非 2xx：Response + BodyChunk 累计，end_body 才终局。
    assert!(w.observe(&MuseStreamEvent::Response {
      stream_id: 7,
      status: 413,
      body: br#"{"message":"too "#.to_vec(),
      end_body: false,
    }));
    assert!(w.take_terminal(false).is_none());
    assert!(w.observe(&MuseStreamEvent::BodyChunk {
      stream_id: 7,
      data: br#"large"}"#.to_vec(),
      end_body: true,
    }));
    assert_eq!(
      w.take_terminal(false),
      Some(MuseChatStreamTerminal::HttpError {
        status: 413,
        body: br#"{"message":"too large"}"#.to_vec(),
      })
    );

    // 错误体未收尾就 Reset / 断连 flush：用已累计部分结案，不丢状态码。
    let mut w = MuseChatStreamWatch::new(7);
    w.observe(&MuseStreamEvent::Response {
      stream_id: 7,
      status: 502,
      body: b"bad gateway".to_vec(),
      end_body: false,
    });
    assert!(w.observe(&MuseStreamEvent::Reset {
      stream_id: 7,
      code: 2,
      reason: String::new(),
    }));
    assert!(matches!(
      w.take_terminal(false),
      Some(MuseChatStreamTerminal::HttpError { status: 502, .. })
    ));
    let mut w = MuseChatStreamWatch::new(7);
    w.observe(&MuseStreamEvent::Response {
      stream_id: 7,
      status: 500,
      body: vec![b'x'; MUSE_CHAT_STREAM_ERR_BODY_MAX + 10],
      end_body: false,
    });
    match w.take_terminal(true) {
      Some(MuseChatStreamTerminal::HttpError { body, .. }) => {
        assert_eq!(body.len(), MUSE_CHAT_STREAM_ERR_BODY_MAX)
      }
      other => panic!("flush 应结案未收尾非 2xx: {other:?}"),
    }
  }

  #[test]
  fn chat_stream_terminal_keeps_sent_unconfirmed_semantics() {
    let err = |status: u64, body: &[u8]| MuseChatStreamTerminal::HttpError {
      status,
      body: body.to_vec(),
    };
    // 明确 4xx 且无内容：确认被拒绝，才可回退网页。
    match muse_chat_stream_terminal_outcome(
      err(413, br#"{"message":"too large"}"#),
      String::new(),
      false,
      false,
    ) {
      Some(ProtocolOutcome::FallbackWebView(m)) => {
        assert_eq!(m, "Muse chat.stream 返回 HTTP 413: too large")
      }
      other => panic!("4xx 无内容应回退: {other:?}"),
    }
    // 5xx/3xx：立即待确认带码/detail，绝不自动重发；部分正文保留。
    for status in [500, 502, 503, 302] {
      match muse_chat_stream_terminal_outcome(
        err(status, b"upstream exploded"),
        "部分正文".to_string(),
        false,
        false,
      ) {
        Some(ProtocolOutcome::SentUnconfirmed {
          partial_text,
          reason,
          ..
        }) => {
          assert_eq!(partial_text, "部分正文");
          assert!(reason.contains(&format!("HTTP {status}")), "{reason}");
          assert!(reason.contains("upstream exploded"), "{reason}");
        }
        other => panic!("{status} 应待确认: {other:?}"),
      }
    }
    // 4xx 但已有正文/媒体：证明服务端动过，不赌它没执行。
    for (text, media) in [("已有正文", false), ("", true)] {
      assert!(matches!(
        muse_chat_stream_terminal_outcome(err(400, b"bad"), text.to_string(), media, false),
        Some(ProtocolOutcome::SentUnconfirmed { .. })
      ));
    }
    // 发送后 Reset 无内容：待确认（不证明未送达）；有内容/已完成则不抢先结案。
    let reset = || MuseChatStreamTerminal::Reset {
      code: 2,
      reason: "stream closed".to_string(),
    };
    match muse_chat_stream_terminal_outcome(reset(), String::new(), false, false) {
      Some(ProtocolOutcome::SentUnconfirmed { reason, .. }) => {
        assert_eq!(reason, "Muse chat.stream 重置(2): stream closed")
      }
      other => panic!("Reset 无内容应待确认: {other:?}"),
    }
    assert!(muse_chat_stream_terminal_outcome(reset(), "正文".into(), false, false).is_none());
    assert!(muse_chat_stream_terminal_outcome(reset(), String::new(), false, true).is_none());
  }

  #[test]
  fn chat_stream_error_detail_is_truncated_and_scrubbed() {
    // JSON 只取已知字符串字段，不转储整包回显。
    assert_eq!(
      format_muse_chat_stream_error_detail(
        br#"{"error":{"message":"quota exceeded"},"echo":"SHOULD_NOT_LEAK"}"#
      ),
      "quota exceeded"
    );
    assert_eq!(
      format_muse_chat_stream_error_detail(br#"{"echo":"SHOULD_NOT_LEAK"}"#),
      ""
    );
    let scrubbed = format_muse_chat_stream_error_detail(
      b"denied cookie=FAKEVALUE Authorization: FAKEVALUE2 Bearer FAKEVALUE3 session expired",
    );
    assert!(!scrubbed.contains("FAKEVALUE"), "{scrubbed}");
    assert!(scrubbed.contains("session expired"), "{scrubbed}");
    assert_eq!(
      format_muse_chat_stream_error_detail(&vec![b'x'; 500]).chars().count(),
      180
    );
    assert_eq!(format_muse_chat_stream_error_detail(b""), "");
  }

  #[test]
  fn attachment_inline_limits_and_pure_attachment_prompt() {
    let mb = 1024 * 1024;
    assert!(muse_inline_image_fits("image/png", 2 * mb, 0));
    assert!(!muse_inline_image_fits("image/png", 2 * mb + 1, 0));
    // 本轮总 <=3MB：已内联 2MB 后再来 1MB 刚好，1MB+1 改走 file_ref。
    assert!(muse_inline_image_fits("image/jpeg", mb, 2 * mb));
    assert!(!muse_inline_image_fits("image/jpeg", mb + 1, 2 * mb));
    assert!(!muse_inline_image_fits("image/png", 0, 0));
    assert!(!muse_inline_image_fits("application/pdf", 10, 0));
    assert_eq!(MUSE_SINGLE_WRITE_FALLBACK_MAX, 8 * mb);

    assert_eq!(effective_muse_prompt("", true), "请查看并处理我上传的附件。");
    assert_eq!(effective_muse_prompt("  ", true), "请查看并处理我上传的附件。");
    assert_eq!(effective_muse_prompt("看这张图", true), "看这张图");
    assert_eq!(effective_muse_prompt("", false), "");
  }

  #[test]
  fn history_recovery_by_sent_node_id() {
    let hist = serde_json::json!({
      "data": {"chat_events": [
        {"event": "message.user", "payload": {"node_id": "other", "content": "旧问题"}},
        {"event": "message.assistant", "payload": {"content": "旧回复"}},
        {"event": "message.user", "payload": {"chat_context": {"device_id": "node-1"}, "metadata": {"root_message_execution_id": "exec-1"}, "content": "本轮问题"}},
        {"event": "message.assistant", "payload": {"metadata": {"root_message_execution_id": "exec-1"}, "content": [{"type": "thinking", "text": "想"}, {"type": "text", "text": "本轮回复"}]}},
        {"event": "message.assistant", "payload": {"metadata": {"root_message_execution_id": "exec-2"}, "content": "串轮回复"}},
        {"event": "message.user", "payload": {"node_id": "node-2", "content": "下一轮"}},
        {"event": "message.assistant", "payload": {"content": "下一轮回复"}}
      ]}
    });
    assert_eq!(
      extract_current_turn_history_reply_text(&hist, "node-1"),
      "本轮回复"
    );
    // 匹配不到本轮 user：不拿最后一轮冒充。
    assert_eq!(extract_current_turn_history_reply_text(&hist, "missing"), "");
    assert_eq!(extract_current_turn_history_reply_text(&hist, ""), "");
  }

  fn test_stream_state(
    text: &str,
    media_count: usize,
    saw_done: bool,
    sent_node_id: &str,
  ) -> MuseStreamState {
    MuseStreamState {
      reply_text: text.to_string(),
      media: (0..media_count)
        .map(|i| GroupMediaAttachment {
          kind: "image".to_string(),
          url: format!("https://example.com/{i}.png"),
          mime_type: None,
          name: None,
        })
        .collect(),
      seen_media_source_urls: HashSet::new(),
      last_emit_at: Instant::now(),
      last_emit_len: 0,
      last_text_at: Instant::now(),
      cur_msg_has_text: false,
      need_paragraph_sep: false,
      saw_message_done: saw_done,
      last_activity_code: String::new(),
      settle_deadline: None,
      sent_node_id: sent_node_id.to_string(),
      execution_id: None,
      session_id: None,
    }
  }

  #[test]
  fn merge_recovered_text_quadrants() {
    // 当前为空：直接采用历史；历史为空：保留当前。
    assert_eq!(merge_recovered_text("", "完整回复", false), "完整回复");
    assert_eq!(merge_recovered_text("  ", "完整回复", true), "完整回复");
    assert_eq!(merge_recovered_text("已有正文", "", false), "已有正文");
    assert_eq!(merge_recovered_text("已有正文", "  ", true), "已有正文");
    // 历史更长且包含当前：无论是否见 done 都替换（同一回复完整版）。
    assert_eq!(
      merge_recovered_text("部分", "部分加后续", true),
      "部分加后续"
    );
    assert_eq!(
      merge_recovered_text("部分", "部分加后续", false),
      "部分加后续"
    );
    // 历史更长但不包含当前：未见 done 替换（断连前只是部分），
    // 已见 done 保留（不拿另一条消息换掉已定版回复）。
    assert_eq!(
      merge_recovered_text("断连前片段", "历史里的完整另一形态", false),
      "历史里的完整另一形态"
    );
    assert_eq!(
      merge_recovered_text("已定版回复", "历史里的完整另一形态", true),
      "已定版回复"
    );
    // 历史不更长：不替换，哪怕包含关系成立或未见 done。
    assert_eq!(merge_recovered_text("较长的当前正文", "较短", false), "较长的当前正文");
    assert_eq!(merge_recovered_text("等长正文", "等长历史", false), "等长正文");
  }

  #[test]
  fn muse_settle_ms_boundary() {
    // 无媒体且 trim 后 <=100 字：5 秒；101 字：2 秒（按字符不按字节）。
    assert_eq!(muse_settle_ms(&test_stream_state("", 0, true, "n")), 5000);
    assert_eq!(
      muse_settle_ms(&test_stream_state(&"字".repeat(100), 0, true, "n")),
      5000
    );
    assert_eq!(
      muse_settle_ms(&test_stream_state(&"字".repeat(101), 0, true, "n")),
      2000
    );
    assert_eq!(
      muse_settle_ms(&test_stream_state(&format!("  {}  ", "字".repeat(100)), 0, true, "n")),
      5000
    );
    // 有媒体哪怕正文很短也只等 2 秒。
    assert_eq!(muse_settle_ms(&test_stream_state("短", 1, true, "n")), 2000);
    assert_eq!(muse_settle_ms(&test_stream_state("", 1, true, "n")), 2000);
  }

  #[test]
  fn should_final_history_recover_predicate() {
    // 空回复 / 断过连 / 没见 done：任一成立且有 sent_node 就恢复。
    assert!(should_final_history_recover(
      &test_stream_state("", 0, true, "node-1"),
      0
    ));
    assert!(should_final_history_recover(
      &test_stream_state("正文", 0, true, "node-1"),
      1
    ));
    assert!(should_final_history_recover(
      &test_stream_state("正文", 0, false, "node-1"),
      0
    ));
    assert!(should_final_history_recover(
      &test_stream_state("", 1, false, "node-1"),
      0
    ));
    // 有输出、见 done、没断连：不恢复。
    assert!(!should_final_history_recover(
      &test_stream_state("正文", 0, true, "node-1"),
      0
    ));
    assert!(!should_final_history_recover(
      &test_stream_state("", 1, true, "node-1"),
      0
    ));
    // 无 sent_node（审批恢复）：永不恢复，哪怕空回复又断连。
    assert!(!should_final_history_recover(
      &test_stream_state("", 0, false, ""),
      3
    ));
    assert!(!should_final_history_recover(
      &test_stream_state("", 0, false, "  "),
      0
    ));
  }

  #[test]
  fn history_media_extraction_dedupes_and_skips_user_and_subagent() {
    let hist = serde_json::json!({
      "data": {"chat_events": [
        {"event": "message.user", "payload": {"node_id": "node-1", "content": [
          {"type": "image", "url": "https://example.com/user-upload.png"},
          {"type": "text", "text": "看这张图"}
        ]}},
        {"event": "message.assistant", "payload": {"stream_lane": "subagent", "content": [
          {"type": "image", "url": "https://example.com/subagent.png"}
        ]}},
        {"event": "message.assistant", "payload": {"content": [
          {"type": "text", "text": "生成好了"},
          {"type": "image", "url": "https://example.com/gen.png"},
          {"type": "image", "url": "https://example.com/gen.png"},
          {"image_url": "https://example.com/seen.jpg"},
          {"type": "video", "href": "https://example.com/clip.mp4"},
          {"type": "link", "url": "https://example.com/article"}
        ]}},
        {"event": "message.user", "payload": {"node_id": "node-2", "content": "下一轮"}},
        {"event": "message.assistant", "payload": {"content": [
          {"type": "image", "url": "https://example.com/next-turn.png"}
        ]}}
      ]}
    });
    let seen: HashSet<String> = ["https://example.com/seen.jpg".to_string()]
      .into_iter()
      .collect();
    // 用户上传不回显、subagent 跳过、下一轮不串、源 URL 去重、
    // 实时已推送（seen）跳过、非媒体链接不算媒体。
    assert_eq!(
      extract_current_turn_history_media(&hist, "node-1", &seen),
      vec![
        ("image".to_string(), "https://example.com/gen.png".to_string()),
        ("video".to_string(), "https://example.com/clip.mp4".to_string()),
      ]
    );
    assert!(extract_current_turn_history_media(&hist, "missing", &HashSet::new()).is_empty());
    assert!(extract_current_turn_history_media(&hist, "", &HashSet::new()).is_empty());
  }
}
