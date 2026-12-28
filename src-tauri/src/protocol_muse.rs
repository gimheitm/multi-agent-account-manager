use crate::protocol_client::{
  build_fresh_protocol_http_client, build_protocol_http_client, classify_http_status_after_send,
  evict_protocol_http_client, fetch_media_as_data_url, is_waf_403_body, DirectUploadAttachment,
  ProtocolOutcome, ProtocolReply, ProtocolSendError, SendCertainty,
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
  muse_history_path_with_limit(session_id, 15)
}

fn muse_history_path_with_limit(session_id: Option<&str>, limit: u32) -> String {
  let limit = limit.clamp(1, 200).to_string();
  match session_id.map(str::trim).filter(|s| !s.is_empty()) {
    Some(sid) => {
      let encoded: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("limit", &limit)
        .append_pair("session_id", sid)
        .finish();
      format!("/chat/history?{encoded}")
    }
    None => format!("/chat/history?limit={limit}"),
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
    ProtocolOutcome::Blocked(msg) => return ProtocolOutcome::Blocked(msg),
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
    select_pending_muse_approval(&val, ignored_ids, clean_sid)
  }
}

/// /approvals 响应里所有审批条目（上游 v0.9.15 review 型审批）：
/// 旧四键之外加 pending_reviews/reviews/task_approvals，顶层与
/// data 下都收，全部合并而不是取第一个出现的键——review 卡常与
/// 普通审批并存于不同键，只取一键会漏。条目可被
/// approval/review/task_approval 包裹。
fn muse_approval_items(val: &Value) -> Vec<&Value> {
  const KEYS: [&str; 7] = [
    "pending_approvals",
    "pending",
    "approvals",
    "items",
    "pending_reviews",
    "reviews",
    "task_approvals",
  ];
  let mut out: Vec<&Value> = Vec::new();
  for holder in [Some(val), val.get("data")].into_iter().flatten() {
    for key in KEYS {
      if let Some(arr) = holder.get(key).and_then(|v| v.as_array()) {
        out.extend(arr.iter());
      }
    }
  }
  if out.is_empty() {
    if let Some(arr) = val.as_array() {
      out.extend(arr.iter());
    }
  }
  out
}

fn muse_approval_unwrap(raw_item: &Value) -> &Value {
  raw_item
    .get("approval")
    .or_else(|| raw_item.get("review"))
    .or_else(|| raw_item.get("task_approval"))
    .unwrap_or(raw_item)
}

/// 条目关联的全部会话号：review 型审批常挂子任务会话，本会话号
/// 在 parent/root/thread 字段里。收集全了才能精确匹配；不做
/// 上游的跨会话兜底（allow_newly_appeared_any_session），群聊
/// 里误抓别的会话的卡比漏卡更糟。
fn muse_approval_session_ids(item: &Value, raw_item: &Value) -> Vec<String> {
  const KEYS: [&str; 16] = [
    "session_id",
    "sessionId",
    "conversation_id",
    "conversationId",
    "parent_session_id",
    "parentSessionId",
    "root_session_id",
    "rootSessionId",
    "thread_id",
    "threadId",
    "parent_thread_id",
    "root_thread_id",
    "child_session_id",
    "subagent_session_id",
    "task_session_id",
    "origin_session_id",
  ];
  let mut out: Vec<String> = Vec::new();
  let mut push = |v: Option<&str>| {
    if let Some(v) = v.map(str::trim).filter(|v| !v.is_empty()) {
      if !out.iter().any(|x| x == v) {
        out.push(v.to_string());
      }
    }
  };
  for holder in [item, raw_item] {
    for key in KEYS {
      push(holder.get(key).and_then(|v| v.as_str()));
    }
    for key in ["session_ids", "sessionIds"] {
      if let Some(arr) = holder.get(key).and_then(|v| v.as_array()) {
        for v in arr {
          push(v.as_str());
        }
      }
    }
    for key in ["session", "thread", "parent_session", "root_session"] {
      if let Some(obj) = holder.get(key) {
        push(obj.get("id").and_then(|v| v.as_str()));
        push(obj.get("session_id").and_then(|v| v.as_str()));
      }
    }
  }
  out
}

fn select_pending_muse_approval(
  val: &Value,
  ignored_ids: &HashSet<String>,
  clean_sid: Option<&str>,
) -> Option<DirectApprovalRequest> {
  for raw_item in muse_approval_items(val) {
    let item = muse_approval_unwrap(raw_item);
    let st = ["status", "state", "review_state", "reviewState"]
      .iter()
      .find_map(|k| item.get(k).and_then(|v| v.as_str()))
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
    // 群聊专属会话只认本会话的审批：条目带了会话号且没有一个
    // 等于本会话就跳过，避免把主聊/别的旁聊的审批误抓进群回合。
    // 条目没带会话号时保持旧行为（服务端不保证都带）。
    if let Some(sid) = clean_sid {
      let sids = muse_approval_session_ids(item, raw_item);
      if !sids.is_empty() && !sids.iter().any(|x| x == sid) {
        continue;
      }
    }
    return Some(build_muse_approval_request(item, aid));
  }
  None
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
      | "superseded"
      | "withdrawn"
      | "closed"
      | "merged"
      | "skipped"
      | "ignored"
      | "stale"
  )
}

fn muse_approval_id_of(item: &Value) -> Option<String> {
  [
    "approval_id",
    "approvalId",
    "review_id",
    "reviewId",
    "task_approval_id",
    "id",
    "request_id",
  ]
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
  for key in [
    "approvals",
    "pending_approvals",
    "actions",
    "pending_reviews",
    "reviews",
    "task_approvals",
  ] {
    if let Some(arr) = payload.get(key).and_then(|v| v.as_array()) {
      candidates.extend(arr.iter());
    }
  }
  for cand in candidates {
    let item = muse_approval_unwrap(cand);
    let st = ["status", "state", "review_state", "reviewState"]
      .iter()
      .find_map(|k| item.get(k).and_then(|v| v.as_str()))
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
  let negative = [
    "deny", "reject", "decline", "block", "cancel", "never",
  ]
  .iter()
  .any(|kw| clean.contains(kw))
    || raw.contains("拒绝")
    || raw.contains("不允许")
    || raw.contains("不批准")
    || raw.contains("禁止")
    || raw.contains("取消");
  let (label, wire_decision, destructive) = match clean.as_str() {
    "allow" | "approve" | "grant" | "accept" | "confirm" => {
      ("允许", clean.clone(), false)
    }
    "allow_once" | "approve_once" | "allow_this_time" => {
      ("允许一次", clean.clone(), false)
    }
    "allow_session" => ("本次任务允许", "allow_session".to_string(), false),
    "allow_always" | "allow_always_scoped" => ("始终允许", "allow_always".to_string(), false),
    "deny" | "reject" | "decline" => ("拒绝", clean.clone(), true),
    "deny_once" => ("拒绝一次", "deny_once".to_string(), true),
    "deny_always" => ("始终拒绝", "deny_always".to_string(), true),
    _ => (raw.trim(), clean.clone(), negative),
  };
  DirectApprovalOption {
    label: label.to_string(),
    decision: wire_decision,
    destructive,
  }
}

fn muse_approval_str_field<'a>(item: &'a Value, keys: &[&str]) -> Option<&'a str> {
  keys
    .iter()
    .find_map(|k| item.get(k).and_then(|v| v.as_str()))
    .map(str::trim)
    .filter(|s| !s.is_empty())
}

/// display_hint 成套收集（上游 v0.9.12）：approval_type 之外带上
/// tool_name/action_type 等标识字段，高危词表才能命中
/// credential_selection_required / vault_preapproval /
/// stripe_link_checkout_approval / payment_checkout /
/// fill_envelope 这类只出现在类型/工具名里、摘要不提的操作。
fn muse_approval_hint(item: &Value) -> Option<String> {
  let mut parts: Vec<String> = Vec::new();
  let mut push = |val: Option<&str>| {
    if let Some(v) = val.map(str::trim).filter(|s| !s.is_empty()) {
      if !parts.iter().any(|p| p == v) {
        parts.push(v.to_string());
      }
    }
  };
  for key in [
    "approval_type",
    "approvalType",
    "display_hint",
    "displayHint",
    "tool_name",
    "toolName",
    "action_type",
    "actionType",
  ] {
    push(item.get(key).and_then(|v| v.as_str()));
  }
  if let Some(tool) = item.get("tool") {
    push(muse_approval_str_field(tool, &["name", "tool_name", "toolName", "type"]));
  }
  if let Some(action) = item.get("action") {
    push(muse_approval_str_field(
      action,
      &["type", "name", "action_type", "actionType"],
    ));
  }
  // 命令原文不进 summary/hint（会随 pending_approval 落盘，可能带
  // token/路径）；只提取高危命中词作标记，高危词表照样能拦。
  if let Some(cmd) = item.get("command").and_then(|v| v.as_str()) {
    let low = cmd.to_ascii_lowercase();
    for kw in ["delete", "remove", "password", "credential", "token", "secret", "payment", "checkout", "transfer", "删除", "密码", "支付", "转账"] {
      if low.contains(kw) || cmd.contains(kw) {
        push(Some(kw));
      }
    }
  }
  if let Some(host) = item.get("host").and_then(|v| v.as_str()) {
    push(Some(host));
  }
  if parts.is_empty() {
    None
  } else {
    Some(parts.join(" "))
  }
}

/// 单个 decision_option 条目解析（上游 v0.9.12 放宽）：条目可以是
/// 字符串，或 decision 值放在 kind/decision/value/id/type/action/
/// name/key 等字段、文案放在 label/text/title 等字段的对象。
/// 解析不出 decision 值就返回 None，绝不猜。
fn parse_muse_decision_option(opt: &Value) -> Option<DirectApprovalOption> {
  if opt.get("disabled").and_then(|v| v.as_bool()) == Some(true) {
    return None;
  }
  let raw = opt.as_str().or_else(|| {
    muse_approval_str_field(
      opt,
      &[
        "kind", "decision", "value", "id", "type", "action", "name", "key", "option", "choice",
      ],
    )
  })?;
  let mut mapped = map_muse_decision_option(raw);
  let label_override = muse_approval_str_field(
    opt,
    &["label", "text", "title", "display_label", "displayLabel", "caption"],
  )
  .or_else(|| {
    opt.get("label").and_then(|l| {
      muse_approval_str_field(l, &["text", "title", "label", "name"])
    })
  });
  if let Some(label) = label_override {
    mapped.label = label.to_string();
  }
  if ["destructive", "is_destructive", "isDestructive", "dangerous"]
    .iter()
    .any(|k| opt.get(k).and_then(|v| v.as_bool()) == Some(true))
  {
    mapped.destructive = true;
  }
  Some(mapped)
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
    .or_else(|| item.get("host"))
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

  // 选项容器多别名（上游 v0.9.12）：本体 / server_presentation /
  // display 下的 decision_options|options|choices，取第一个能解析
  // 出选项的容器。解析不到就保持空——绝不伪造 allow_once/deny：
  // 服务端没给的选项点了也未必生效，伪造还会让自动审批误批；
  // 空选项时前端提示切回网页端，自动审批直接跳过。
  let mut options: Vec<DirectApprovalOption> = Vec::new();
  let mut resolved_scope: Option<String> = None;
  let mut containers: Vec<&Vec<Value>> = Vec::new();
  for holder in [
    Some(item),
    item.get("server_presentation"),
    item.get("display"),
  ]
  .into_iter()
  .flatten()
  {
    for key in ["decision_options", "decisionOptions", "options", "choices"] {
      if let Some(arr) = holder.get(key).and_then(|v| v.as_array()) {
        containers.push(arr);
      }
    }
  }
  for arr in containers {
    let mut parsed: Vec<DirectApprovalOption> = Vec::new();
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
      if let Some(mapped) = parse_muse_decision_option(opt) {
        if !parsed.iter().any(|o| o.decision == mapped.decision) {
          parsed.push(mapped);
        }
      }
    }
    if !parsed.is_empty() {
      options = parsed;
      break;
    }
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
    display_hint: muse_approval_hint(item),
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

/// Noise 握手失败分类：机密实例是终态（重试没用，直接回退网页），
/// 其余（Msg1/2/3 发送读取解密失败、超时、首帧异常）整轮重试。
enum NoiseHandshakeErr {
  Retry(String),
  Confidential,
}

/// 在已连上的 WS 上跑完 XX 握手。Msg2 等待期间跳过 Ping/Text/Pong
/// 等非 Binary 帧（上游 v0.9.12：旧版只认第一帧，Ping 先到就整轮
/// 失败降级网页），Ping 回 Pong 保活；总时限 15 秒不变。
async fn muse_noise_handshake(
  mut ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
) -> Result<MuseNoiseConn, NoiseHandshakeErr> {
  let builder = snow::Builder::new(NOISE_PATTERN.parse().unwrap());
  let keypair = builder
    .generate_keypair()
    .map_err(|e| NoiseHandshakeErr::Retry(format!("Noise 密钥生成失败: {e}")))?;
  let mut hs = builder
    .local_private_key(&keypair.private)
    .build_initiator()
    .map_err(|e| NoiseHandshakeErr::Retry(format!("Noise 初始化失败: {e}")))?;

  let mut buf = vec![0u8; 65535];
  let len1 = hs
    .write_message(&[], &mut buf)
    .map_err(|e| NoiseHandshakeErr::Retry(format!("Noise Msg1 失败: {e}")))?;
  ws.send(Message::Binary(buf[..len1].to_vec().into()))
    .await
    .map_err(|_| NoiseHandshakeErr::Retry("Muse Noise Msg1 发送失败".to_string()))?;

  let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
  let msg2 = loop {
    let now = tokio::time::Instant::now();
    if now >= deadline {
      return Err(NoiseHandshakeErr::Retry(
        "Muse Noise Msg2 读取超时".to_string(),
      ));
    }
    match tokio::time::timeout(deadline - now, ws.next()).await {
      Ok(Some(Ok(Message::Binary(b)))) => break b,
      Ok(Some(Ok(Message::Ping(payload)))) => {
        let _ = ws.send(Message::Pong(payload)).await;
      }
      Ok(Some(Ok(Message::Text(_)))) | Ok(Some(Ok(Message::Pong(_)))) => {}
      _ => {
        return Err(NoiseHandshakeErr::Retry(
          "Muse Noise Msg2 读取失败".to_string(),
        ))
      }
    }
  };
  let len2 = hs
    .read_message(&msg2, &mut buf)
    .map_err(|e| NoiseHandshakeErr::Retry(format!("Noise Msg2 解密失败: {e}")))?;
  let payload2 = &buf[..len2];
  if payload2.windows(12).any(|w| w == b"confidential") {
    return Err(NoiseHandshakeErr::Confidential);
  }

  let len3 = hs
    .write_message(&[], &mut buf)
    .map_err(|e| NoiseHandshakeErr::Retry(format!("Noise Msg3 失败: {e}")))?;
  ws.send(Message::Binary(buf[..len3].to_vec().into()))
    .await
    .map_err(|_| NoiseHandshakeErr::Retry("Muse Noise Msg3 发送失败".to_string()))?;

  let transport = hs
    .into_stateless_transport_mode()
    .map_err(|e| NoiseHandshakeErr::Retry(format!("Noise 切换传输态失败: {e}")))?;

  Ok(MuseNoiseConn {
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

/// 整轮重试（上游 v0.9.12）：取凭据→WS 连接→Noise 握手算一轮，
/// 共 3 轮，轮间 800ms、凭据强制刷新、网关地址首轮用凭据里的、
/// 后续轮回退默认网关（与旧 WS 重试语义一致）。全程在发送提问
/// 之前，不触碰 sent-unconfirmed 不重发语义；NeedsAuth/Blocked/
/// 机密实例是终态不重试。
async fn connect_muse_noise(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<MuseNoiseConn> {
  let mut last_err: Option<String> = None;
  for attempt in 0..3 {
    if attempt > 0 {
      tokio::time::sleep(Duration::from_millis(800)).await;
    }
    let creds = match get_cached_or_fetch_creds(client, cookie_header, proxy_url, attempt > 0).await {
      ProtocolOutcome::Ok(c) => c,
      ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
      ProtocolOutcome::Blocked(m) => return ProtocolOutcome::Blocked(m),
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
      last_err = Some("Muse 网关地址缺少主机名".to_string());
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
        last_err = Some(format!("Muse Noise 代理隧道建立失败: {e}"));
        continue;
      }
    };

    let ws = match tokio::time::timeout(
      Duration::from_secs(12),
      tokio_tungstenite::client_async_tls(ws_url.as_str(), tcp_stream),
    )
    .await
    {
      Ok(Ok((ws, _))) => ws,
      Ok(Err(e)) => {
        last_err = Some(format!("Muse Noise WS 连接失败: {e}"));
        continue;
      }
      Err(_) => {
        last_err = Some("Muse Noise WS 连接超时".to_string());
        continue;
      }
    };

    match muse_noise_handshake(ws).await {
      Ok(conn) => return ProtocolOutcome::Ok(conn),
      Err(NoiseHandshakeErr::Confidential) => {
        return ProtocolOutcome::FallbackWebView("Muse CVM 机密实例需走网页端".to_string())
      }
      Err(NoiseHandshakeErr::Retry(msg)) => {
        last_err = Some(msg);
      }
    }
  }

  ProtocolOutcome::FallbackWebView(
    last_err.unwrap_or_else(|| "Muse Noise 连接失败".to_string()),
  )
}

fn is_muse_idle_activity(code: &str) -> bool {
  matches!(
    code,
    "" | "idle" | "ready" | "done" | "completed" | "finished" | "stopped" | "error" | "failed"
  )
}

fn is_muse_approval_activity(code: &str) -> bool {
  let low = code.to_ascii_lowercase();
  // v0.9.14 收窄：只认 permission/approval/egress（egress 留宽，
  // 艾莉丝复核确认合理），confirm/consent/authorize 泛词去掉。
  low.contains("approv") || low.contains("permission") || low.contains("egress")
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

fn muse_history_entries(hist_val: &Value) -> Vec<&Value> {
  let root = hist_val.get("data").unwrap_or(hist_val);
  root
    .get("chat_events")
    .or_else(|| root.get("messages"))
    .or_else(|| root.get("items"))
    .unwrap_or(root)
    .as_array()
    .map(|arr| arr.iter().collect())
    .unwrap_or_default()
}

/// 本轮原始窗口：唯一匹配的 user 条目之后、下一条 user 之前，
/// 不做 origin/execution 过滤。widget/presentation 条目常不带
/// origin 或带别的 origin，收集时扫原始窗口才不漏；正文/媒体
/// 仍走下面过滤版，防串轮。匹配多条/零条同过滤版放弃。
fn muse_history_turn_raw<'a>(hist_val: &'a Value, sent_node_id: &str) -> Vec<&'a Value> {
  let entries = muse_history_entries(hist_val);
  let node = sent_node_id.trim();
  if node.is_empty() {
    return Vec::new();
  }
  let mut matches = entries
    .iter()
    .enumerate()
    .filter(|(_, entry)| history_entry_role(entry) == "user" && muse_user_matches(entry, node));
  let Some((idx, _user)) = matches.next() else {
    return Vec::new();
  };
  if matches.next().is_some() {
    return Vec::new();
  }
  entries[idx + 1..]
    .iter()
    .take_while(|e| history_entry_role(e) != "user")
    .copied()
    .collect()
}

/// 本轮窗口：原始窗口再按 origin/execution/reply_to 过滤。
fn muse_history_turn<'a>(hist_val: &'a Value, sent_node_id: &str) -> Vec<&'a Value> {
  let entries = muse_history_entries(hist_val);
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
    .copied()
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

/// Muse widget/presentation（上游 v0.9.6 适配）：正文里只有
/// `[[hatch_widget:<id>]]` 占位符，数据在 delta.presentation
/// 事件或 history 条目的 widgets/presentations 容器里。解析成
/// 选项块（前端渲染可点按钮）/ 文本 / 空，定版时替换占位符，
/// 未解析残留一律剥离，绝不把占位符漏给用户。
#[derive(Debug, Clone, PartialEq, Eq)]
enum MuseWidget {
  Options(Vec<String>),
  Text(String),
  Empty,
}

impl MuseWidget {
  fn rank(&self) -> u8 {
    match self {
      MuseWidget::Options(_) => 3,
      MuseWidget::Text(_) => 2,
      MuseWidget::Empty => 1,
    }
  }
}

type MuseWidgets = HashMap<String, MuseWidget>;

fn muse_widget_id_of(entry: &Value) -> Option<String> {
  // id 字段优先级（上游口径）；数字 id 也认，转字符串与占位符对齐。
  for key in ["widget_id", "presentation_id", "id", "message_id"] {
    match entry.get(key) {
      Some(Value::String(s)) if !s.trim().is_empty() => {
        return Some(s.trim().to_string());
      }
      Some(Value::Number(n)) => return Some(n.to_string()),
      _ => {}
    }
  }
  None
}

fn muse_widget_str<'a>(obj: &'a Value, keys: &[&str]) -> Option<&'a str> {
  keys.iter().find_map(|k| {
    obj
      .get(k)
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
  })
}

/// 选项标签单行化：折叠空白、去重、保序；空标签丢弃。
fn muse_widget_option_label(item: &Value, extra_keys: &[&str]) -> Option<String> {
  let raw = match item {
    Value::String(s) => Some(s.as_str()),
    Value::Object(_) => {
      let mut keys = vec!["label", "text", "title", "value"];
      keys.extend_from_slice(extra_keys);
      muse_widget_str(item, &keys)
    }
    _ => None,
  }?;
  let single = raw.split_whitespace().collect::<Vec<_>>().join(" ");
  (!single.is_empty()).then_some(single)
}

fn muse_widget_options_from(
  data: &Value,
  entry: &Value,
  container_keys: &[&str],
  extra_label_keys: &[&str],
) -> Vec<String> {
  let mut out: Vec<String> = Vec::new();
  for source in [data, entry] {
    for key in container_keys {
      let Some(arr) = source.get(key).and_then(|v| v.as_array()) else {
        continue;
      };
      for item in arr {
        if let Some(label) = muse_widget_option_label(item, extra_label_keys) {
          if !out.contains(&label) {
            out.push(label);
          }
        }
      }
      if !out.is_empty() {
        return out;
      }
    }
  }
  out
}

fn muse_widget_fallback_text(data: &Value, entry: &Value) -> Option<String> {
  for source in [data, entry] {
    if let Some(t) = muse_widget_str(
      source,
      &["markdown", "fallback_text", "display_text", "title"],
    ) {
      return Some(t.to_string());
    }
  }
  for source in [data, entry] {
    if let Some(t) = muse_widget_str(source, &["text", "body", "content", "message"]) {
      return Some(t.to_string());
    }
  }
  None
}

fn muse_widget_list_text(data: &Value, entry: &Value) -> Option<String> {
  for source in [data, entry] {
    for key in ["ideas", "items", "list", "entries", "cards", "options"] {
      let Some(arr) = source.get(key).and_then(|v| v.as_array()) else {
        continue;
      };
      let mut lines: Vec<String> = Vec::new();
      for item in arr {
        let line = match item {
          Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| format!("- {t}"))
          }
          Value::Object(_) => {
            let title = muse_widget_str(item, &["title", "label", "name", "text", "heading"]);
            let desc = muse_widget_str(
              item,
              &["description", "subtitle", "summary", "body", "detail"],
            )
            .filter(|d| Some(*d) != title);
            let url = muse_widget_str(item, &["url", "href", "link"])
              .filter(|u| u.starts_with("http://") || u.starts_with("https://"));
            match (title, desc, url) {
              (Some(t), Some(d), Some(u)) => {
                Some(format!("- [{}]({u})：{d}", t.replace(['[', ']'], "")))
              }
              (Some(t), None, Some(u)) => {
                Some(format!("- [{}]({u})", t.replace(['[', ']'], "")))
              }
              (Some(t), Some(d), None) => Some(format!("- **{t}**：{d}")),
              (Some(t), None, None) => Some(format!("- {t}")),
              (None, Some(d), _) => Some(format!("- {d}")),
              _ => None,
            }
          }
          _ => None,
        };
        if let Some(line) = line {
          if !lines.contains(&line) {
            lines.push(line);
          }
        }
      }
      if !lines.is_empty() {
        return Some(lines.join("\n"));
      }
    }
  }
  None
}

fn muse_widget_text_with_button(data: &Value, entry: &Value) -> Option<String> {
  let mut lines: Vec<String> = Vec::new();
  for source in [data, entry] {
    if let Some(t) = muse_widget_str(
      source,
      &["markdown", "text", "body", "message", "title", "subtitle", "description"],
    ) {
      if !lines.iter().any(|l| l == t) {
        lines.push(t.to_string());
      }
      break;
    }
  }
  // 按钮：button 对象，或 button_label/button_text + button_url/url。
  let mut button: Option<(String, String)> = None;
  for source in [data, entry] {
    if let Some(btn) = source.get("button").filter(|b| b.is_object()) {
      if let (Some(label), Some(url)) = (
        muse_widget_str(btn, &["label", "text", "title", "value"]),
        muse_widget_str(btn, &["url", "href", "link"]),
      ) {
        button = Some((label.to_string(), url.to_string()));
        break;
      }
    }
    if let (Some(label), Some(url)) = (
      muse_widget_str(source, &["button_label", "button_text", "cta_label", "cta_text"]),
      muse_widget_str(source, &["button_url", "cta_url", "url", "href", "link"]),
    ) {
      button = Some((label.to_string(), url.to_string()));
      break;
    }
  }
  if let Some((label, url)) = button {
    if url.starts_with("http://") || url.starts_with("https://") {
      let md = format!("[{}]({url})", label.replace(['[', ']'], ""));
      if !lines.iter().any(|l| l.contains(&url)) {
        lines.push(md);
      }
    }
  }
  (!lines.is_empty()).then(|| lines.join("\n"))
}

/// 单条 widget 条目解析。data 可为对象或 JSON 字符串；字段可
/// 直接挂在条目上（无 data 包裹）。提取不到内容定 Empty，
/// 替换时删占位符，不留残片。
fn parse_muse_widget_entry(entry: &Value) -> Option<(String, MuseWidget)> {
  let id = muse_widget_id_of(entry)?;
  let parsed_data: Option<Value> = match entry.get("data") {
    Some(Value::String(s)) => serde_json::from_str::<Value>(s.trim()).ok(),
    Some(v @ Value::Object(_)) => Some(v.clone()),
    _ => None,
  };
  // data 是纯文本字符串且不是 JSON：当作文本兜底。
  let data_text: Option<String> = match entry.get("data") {
    Some(Value::String(s)) if parsed_data.is_none() && !s.trim().is_empty() => {
      Some(s.trim().to_string())
    }
    _ => None,
  };
  let empty_obj = Value::Object(Default::default());
  let data = parsed_data.as_ref().unwrap_or(&empty_obj);
  // data 里的 id 兜底（条目本体没 id 时 parse 已返回 None，
  // 这里只在条目有 id 时走到；kind 以显式 kind 字段优先于 type）。
  let kind = muse_widget_str(entry, &["kind", "presentation_kind", "widget_kind"])
    .or_else(|| muse_widget_str(data, &["kind", "presentation_kind", "widget_kind"]))
    .or_else(|| muse_widget_str(entry, &["type"]))
    .or_else(|| muse_widget_str(data, &["type"]))
    .unwrap_or("")
    .trim()
    .to_ascii_lowercase();
  let widget = match kind.as_str() {
    "option" | "options" | "choice" | "choices" | "quick_reply" | "quick_replies" => {
      let options = muse_widget_options_from(
        data,
        entry,
        &["options", "choices", "buttons", "items"],
        &[],
      );
      if !options.is_empty() {
        MuseWidget::Options(options)
      } else if let Some(t) = muse_widget_fallback_text(data, entry).or(data_text) {
        MuseWidget::Text(t)
      } else {
        MuseWidget::Empty
      }
    }
    "image_options" | "image_option" => {
      let options = muse_widget_options_from(
        data,
        entry,
        &["images", "options", "items"],
        &["name", "alt", "caption"],
      );
      if !options.is_empty() {
        MuseWidget::Options(options)
      } else if let Some(t) = muse_widget_fallback_text(data, entry).or(data_text) {
        MuseWidget::Text(t)
      } else {
        MuseWidget::Empty
      }
    }
    "idea" | "idea_group" | "generic_list" => {
      if let Some(t) = muse_widget_list_text(data, entry) {
        MuseWidget::Text(t)
      } else if let Some(t) = muse_widget_fallback_text(data, entry).or(data_text) {
        MuseWidget::Text(t)
      } else {
        MuseWidget::Empty
      }
    }
    "text_with_button" | "complimentary_subscription" => {
      if let Some(t) = muse_widget_text_with_button(data, entry) {
        MuseWidget::Text(t)
      } else if let Some(t) = muse_widget_fallback_text(data, entry).or(data_text) {
        MuseWidget::Text(t)
      } else {
        MuseWidget::Empty
      }
    }
    _ => {
      if let Some(t) = muse_widget_fallback_text(data, entry).or(data_text) {
        MuseWidget::Text(t)
      } else {
        MuseWidget::Empty
      }
    }
  };
  Some((id, widget))
}

fn merge_muse_widget(widgets: &mut MuseWidgets, id: String, widget: MuseWidget) {
  // 同 id 合并：Options > Text > Empty；同级取信息量大的
  // （presentation 更新时后到版本通常更全）。
  let replace = match widgets.get(&id) {
    None => true,
    Some(old) if widget.rank() != old.rank() => widget.rank() > old.rank(),
    Some(MuseWidget::Options(old)) => match &widget {
      MuseWidget::Options(new) => new.len() > old.len(),
      _ => false,
    },
    Some(MuseWidget::Text(old)) => match &widget {
      MuseWidget::Text(new) => new.chars().count() > old.chars().count(),
      _ => false,
    },
    Some(MuseWidget::Empty) => false,
  };
  if replace {
    widgets.insert(id, widget);
  }
}

fn muse_value_looks_like_widget_entry(val: &Value) -> bool {
  // 条目/payload 本体只有带 kind 类字段、或事件名含
  // presentation 时才当 widget 解析，避免把普通消息条目
  // （id + content）误收成 Text 顶掉真 widget。
  if muse_widget_str(val, &["kind", "presentation_kind", "widget_kind"]).is_some() {
    return true;
  }
  let ev = muse_event_name(val).to_ascii_lowercase();
  if ev.contains("presentation") || ev.contains("widget") {
    return true;
  }
  matches!(
    muse_widget_str(val, &["type"]).map(|t| t.to_ascii_lowercase()).as_deref(),
    Some("widget" | "presentation" | "option" | "choice" | "quick_reply" | "image_options")
  )
}

/// 从条目/payload 收集 widget：本体（像 widget 时）+
/// widgets/presentations/presentation/widget 容器。不深递归，
/// 防把正文里嵌套的无关对象误收。
fn collect_muse_widgets_from_value(val: &Value, widgets: &mut MuseWidgets) {
  let payload = val.get("payload").unwrap_or(&Value::Null);
  for container in [val, payload] {
    if !container.is_object() {
      continue;
    }
    if muse_value_looks_like_widget_entry(container) {
      if let Some((id, widget)) = parse_muse_widget_entry(container) {
        merge_muse_widget(widgets, id, widget);
      }
    }
    // data 本体就是 widget 条目、或 content/transcript 分片里
    // 挂着 widget 分片时浅扫一层（只认像 widget 的分片）。
    if let Some(data) = container.get("data").filter(|d| d.is_object()) {
      if muse_value_looks_like_widget_entry(data) {
        if let Some((id, widget)) = parse_muse_widget_entry(data) {
          merge_muse_widget(widgets, id, widget);
        }
      }
    }
    let mut parts: Vec<&Value> = Vec::new();
    if let Some(arr) = container.get("content").and_then(|c| c.as_array()) {
      parts.extend(arr.iter());
    }
    if let Some(msgs) = container
      .get("transcript")
      .and_then(|t| t.get("messages"))
      .and_then(|m| m.as_array())
    {
      for m in msgs {
        if let Some(arr) = m.get("content").and_then(|c| c.as_array()) {
          parts.extend(arr.iter());
        }
      }
    }
    for part in parts {
      if muse_value_looks_like_widget_entry(part)
        || part.get("widget_id").is_some()
        || part.get("presentation_id").is_some()
      {
        if let Some((id, widget)) = parse_muse_widget_entry(part) {
          merge_muse_widget(widgets, id, widget);
        }
      }
    }
    for key in ["widgets", "presentations", "presentation", "widget"] {
      match container.get(key) {
        Some(Value::Array(arr)) => {
          for item in arr {
            if let Some((id, widget)) = parse_muse_widget_entry(item) {
              merge_muse_widget(widgets, id, widget);
            }
          }
        }
        Some(obj @ Value::Object(_)) => {
          if let Some((id, widget)) = parse_muse_widget_entry(obj) {
            merge_muse_widget(widgets, id, widget);
          } else {
            // id -> 条目 的映射形态：键作 id 兜底。
            if let Some(map) = obj.as_object() {
              for (map_id, item) in map {
                if item.is_object() {
                  let mut with_id = item.clone();
                  if muse_widget_id_of(&with_id).is_none() {
                    if let Some(o) = with_id.as_object_mut() {
                      o.insert(
                        "widget_id".to_string(),
                        Value::String(map_id.clone()),
                      );
                    }
                  }
                  if let Some((id, widget)) = parse_muse_widget_entry(&with_id) {
                    merge_muse_widget(widgets, id, widget);
                  }
                }
              }
            }
          }
        }
        _ => {}
      }
    }
  }
}

fn collect_muse_widgets_from_entries<'a>(
  entries: impl IntoIterator<Item = &'a Value>,
  widgets: &mut MuseWidgets,
) {
  for entry in entries {
    let payload = entry.get("payload").unwrap_or(entry);
    if is_muse_subagent_event(entry, payload) {
      continue;
    }
    collect_muse_widgets_from_value(entry, widgets);
  }
}

/// 占位符替换：Options 展开成 [[muse_options]] 块（前端渲染
/// 按钮），Text 内联，Empty 删除。strip_unresolved=true 为定版
/// 口径：未知 id 与无闭合残片一律剥离；false 为流式进度口径，
/// 未知占位符原样保留（前端渲染时剥离），等 presentation 到达
/// 后 refresh 再替换。无占位符时原样返回，不动正文格式。
fn apply_muse_widget_replacements(
  text: &str,
  widgets: &MuseWidgets,
  strip_unresolved: bool,
) -> String {
  const MARKER: &str = "[[hatch_widget:";
  if !text.contains(MARKER) {
    return text.to_string();
  }
  let mut out = String::with_capacity(text.len());
  let mut rest = text;
  while let Some(pos) = rest.find(MARKER) {
    out.push_str(&rest[..pos]);
    let after = &rest[pos + MARKER.len()..];
    match after.find("]]") {
      Some(end) => {
        let id = after[..end].trim().trim_matches(['"', '\'']);
        match widgets.get(id) {
          Some(MuseWidget::Options(options)) => {
            out.push_str("\n[[muse_options]]\n");
            for opt in options {
              out.push_str("- ");
              out.push_str(opt);
              out.push('\n');
            }
            out.push_str("[[/muse_options]]\n");
          }
          Some(MuseWidget::Text(t)) => out.push_str(t),
          Some(MuseWidget::Empty) => {}
          None => {
            if !strip_unresolved {
              out.push_str(MARKER);
              out.push_str(&after[..end + 2]);
            }
          }
        }
        rest = &after[end + 2..];
      }
      None => {
        // 无闭合残片：定版剥离到下一个空白为止（保住其后正文），
        // 进度口径原样保留等后续文本拼齐。
        if strip_unresolved {
          let cut = after
            .find(|c: char| c.is_whitespace())
            .unwrap_or(after.len());
          rest = &after[cut..];
        } else {
          out.push_str(MARKER);
          out.push_str(after);
          rest = "";
        }
      }
    }
  }
  out.push_str(rest);
  // 折叠替换引入的多余空行并 trim；代码块内的空行同样被折，
  // 与上游定版口径一致（占位符回复里代码块罕见且无害）。
  let mut collapsed = String::with_capacity(out.len());
  let mut blank_run = 0usize;
  for line in out.lines() {
    if line.trim().is_empty() {
      blank_run += 1;
      if blank_run > 1 {
        continue;
      }
      collapsed.push('\n');
    } else {
      blank_run = 0;
      collapsed.push_str(line);
      collapsed.push('\n');
    }
  }
  collapsed.trim().to_string()
}

fn strip_unresolved_muse_widgets(text: &str) -> String {
  apply_muse_widget_replacements(text, &MuseWidgets::new(), true)
}

/// 异步媒体启发式（上游 v0.9.6 watcher 词表适配）：正文承诺
/// 异步生成/稍后完成时 watcher 挂长时（720s），否则短时（180s）。
pub(crate) fn muse_text_promises_async_media(text: &str) -> bool {
  let low = text.to_ascii_lowercase();
  const ZH: &[&str] = &[
    "正在生成",
    "生成中",
    "正在制作",
    "制作中",
    "正在绘制",
    "绘制中",
    "正在渲染",
    "渲染中",
    "正在处理",
    "处理中",
    "正在为你",
    "正在帮你",
    "已开始生成",
    "开始生成",
    "后台生成",
    "后台处理",
    "排队中",
    "正在排队",
    "稍等",
    "稍后",
    "等一下",
    "马上就好",
    "很快就好",
    "完成后",
    "好了会",
    "生成好了",
    "异步",
  ];
  const EN: &[&str] = &[
    "generating",
    "rendering",
    "working on it",
    "in progress",
    "please wait",
    "hang tight",
    "will be ready",
    "once it's ready",
    "once it is ready",
    "when it's done",
    "when it is done",
    "processing your",
    "shortly",
    "in the background",
  ];
  ZH.iter().any(|k| text.contains(k)) || EN.iter().any(|k| low.contains(k))
}

pub(crate) fn muse_text_mentions_media_kind(text: &str) -> bool {
  let low = text.to_ascii_lowercase();
  const ZH: &[&str] = &[
    "图片",
    "图像",
    "照片",
    "插画",
    "海报",
    "视频",
    "影片",
    "动画",
    "音频",
    "语音",
    "音乐",
    "歌曲",
    "文件",
    "文档",
    "表格",
    "演示文稿",
    "幻灯片",
  ];
  const EN: &[&str] = &[
    "image",
    "picture",
    "photo",
    "illustration",
    "poster",
    "video",
    "animation",
    "audio",
    "voice",
    "music",
    "song",
    "file",
    "document",
    "pdf",
    "spreadsheet",
    "presentation",
    "slides",
  ];
  ZH.iter().any(|k| text.contains(k)) || EN.iter().any(|k| low.contains(k))
}

/// 正文在等用户选择（choice card 的文字形态）：这类回合挂
/// watcher 只会把用户还没选的旧轮当异步完成写回，不挂。
pub(crate) fn muse_text_asks_user_choice(text: &str) -> bool {
  if text.contains("[[muse_options]]") {
    return true;
  }
  let low = text.to_ascii_lowercase();
  const ZH: &[&str] = &[
    "请选择",
    "请选",
    "选一个",
    "选哪",
    "哪一个",
    "哪一种",
    "哪种",
    "你希望",
    "你想要",
    "你想选",
    "回复数字",
    "输入数字选择",
    "告诉我选",
  ];
  if ZH.iter().any(|k| text.contains(k)) {
    return true;
  }
  if text.contains("还是") && (text.contains('？') || text.contains('?')) {
    return true;
  }
  const EN: &[&str] = &[
    "which would you",
    "which one",
    "please choose",
    "choose one",
    "pick one",
    "do you prefer",
    "would you prefer",
    "let me know which",
  ];
  EN.iter().any(|k| low.contains(k))
}

/// 正文像拒绝/报错（上游 v0.9.8 词表）：这类回合服务端不会
/// 再异步生成媒体，media watcher 挂着等纯属白等——还会把
/// 下一轮的产出误写回这一轮。判定偏宽（宁可少挂 watcher，
/// 正文/媒体已在定版里），只用于跳过等待、不改定版内容。
pub(crate) fn muse_text_looks_like_refusal_or_error(text: &str) -> bool {
  let lower = text.trim().to_ascii_lowercase();
  if lower.is_empty() {
    return false;
  }
  const KEYWORDS: &[&str] = &[
    "无法",
    "不能",
    "不支持",
    "没有权限",
    "拒绝",
    "违规",
    "报错",
    "失败",
    "出错",
    "错误",
    "抱歉",
    "sorry",
    "cannot",
    "can't",
    "unable",
    "refuse",
    "failed",
    "error",
  ];
  KEYWORDS.iter().any(|kw| lower.contains(kw))
}

/// 定版正文疑似截断（上游 v0.9.8）：太短、或不以句末标点
/// 收尾。流式定版（settle）前先读一次历史恢复，别把半截
/// 回复当完整回复交出去；历史里也没有更长版本时原样定版，
/// 只是多一次只读请求。空正文不算截断（走原有空回复恢复）。
fn muse_text_looks_truncated(text: &str) -> bool {
  let trimmed = text.trim();
  if trimmed.is_empty() {
    return false;
  }
  trimmed.chars().count() < 40
    || !matches!(
      trimmed.chars().last(),
      Some('。' | '！' | '？' | '.' | '!' | '?' | '`' | ')' | '）' | ']' | '】' | '"' | '”')
    )
}

/// media watcher 是否不该等这一轮：拒绝/报错、等用户选择、
/// 选项块占位都不会有异步媒体跟进（上游 v0.9.8
/// muse_awaiting_expected_media 的 hybrid 对应判定）。
pub(crate) fn muse_followup_watcher_should_skip(text: &str) -> bool {
  let trimmed = text.trim();
  !trimmed.is_empty()
    && (trimmed.contains("[[muse_options]]")
      || trimmed.contains("[[hatch_widget:")
      || muse_text_asks_user_choice(trimmed)
      || muse_text_looks_like_refusal_or_error(trimmed))
}

fn extract_current_turn_history_reply_text(hist_val: &Value, sent_node_id: &str) -> String {
  // widget 扫原始窗口（防 origin/execution 过滤把 presentation
  // 条目滤掉），正文仍走过滤窗口防串轮。
  let mut widgets = MuseWidgets::new();
  collect_muse_widgets_from_entries(
    muse_history_turn_raw(hist_val, sent_node_id),
    &mut widgets,
  );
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
  apply_muse_widget_replacements(&chunks.join("\n\n"), &widgets, true)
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
  if state.media.is_empty() && muse_final_reply_text(state).trim().chars().count() <= 100 {
    5000
  } else {
    2000
  }
}

/// 流结束是否值得再读一次历史：空回复、经历过断连重连、没见
/// message_done（可能只收到部分）、或定版正文疑似截断
/// （上游 v0.9.8，哪怕见过 done 也先恢复再定版）时恢复；
/// 无 sent_node_id（审批恢复）不定位本轮，永不恢复。
fn should_final_history_recover(state: &MuseStreamState, fatal_reconnects: u32) -> bool {
  !state.sent_node_id.trim().is_empty()
    && ((muse_final_reply_text(state).trim().is_empty() && state.media.is_empty())
      || fatal_reconnects > 0
      || !state.saw_message_done
      || muse_text_looks_truncated(&muse_final_reply_text(state)))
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
      // 历史里的 presentation 数据并入 state：恢复文本已替换，
      // 但合并保留实时原始正文时占位符靠这份 widget 解析。
      collect_muse_widgets_from_entries(
        muse_history_turn_raw(&hist_val, &state.sent_node_id),
        &mut state.widgets,
      );
      let recovered = extract_current_turn_history_reply_text(&hist_val, &state.sent_node_id);
      // 疑似截断时历史更长就采用，哪怕见过 done 且形态不包含
      // 当前半截（标点/分段差异）——merge_recovered_text 的
      // 「已定版不替换」防的是另一条消息，这里同轮锚点已定位，
      // 更长的历史只会是这一轮的完整版。
      if muse_text_looks_truncated(&muse_final_reply_text(state))
        && recovered.trim().chars().count() > state.reply_text.trim().chars().count()
      {
        state.reply_text = recovered;
      } else {
        state.reply_text =
          merge_recovered_text(&state.reply_text, &recovered, state.saw_message_done);
      }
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
  /// 原始正文（含 [[hatch_widget:]] 占位符）；进度/定版出口
  /// 经 apply_muse_widget_replacements 派生，不直接外发。
  reply_text: String,
  widgets: MuseWidgets,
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
  // waiting 活动信号预算（上游 v0.9.16 适配）：本轮 working 活动
  // 延长 idle 并给 hard 有上限顺延；异 execution 动静只算服务端
  // 活着，小额延长 idle、不顺延 hard。
  idle_deadline: tokio::time::Instant,
  hard_deadline: tokio::time::Instant,
  hard_cap_deadline: tokio::time::Instant,
  saw_working_activity: bool,
  disconnected: bool,
}

const MUSE_WAIT_IDLE_SECS: u64 = 75;
const MUSE_WAIT_HARD_SECS: u64 = 240;
const MUSE_WAIT_HARD_CAP_SECS: u64 = 420;
const MUSE_WAIT_OWN_HARD_EXTEND_SECS: u64 = 90;
const MUSE_WAIT_FOREIGN_IDLE_SECS: u64 = 20;

fn note_muse_own_activity(state: &mut MuseStreamState, working: bool) {
  let now = tokio::time::Instant::now();
  if working {
    state.saw_working_activity = true;
    state.hard_deadline = state
      .hard_deadline
      .max(now + Duration::from_secs(MUSE_WAIT_OWN_HARD_EXTEND_SECS))
      .min(state.hard_cap_deadline);
  }
  state.idle_deadline =
    (now + Duration::from_secs(MUSE_WAIT_IDLE_SECS)).min(state.hard_deadline);
}

fn note_muse_foreign_activity(state: &mut MuseStreamState) {
  let now = tokio::time::Instant::now();
  state.idle_deadline = state
    .idle_deadline
    .max((now + Duration::from_secs(MUSE_WAIT_FOREIGN_IDLE_SECS)).min(state.hard_deadline));
}

/// 空回复原因分类：超时（hard 到期）/ 断连 / 停滞（idle 到期）。
/// 文案不暗示可重发——消息可能已送达服务端。
fn muse_empty_reply_reason(
  hard_expired: bool,
  disconnected: bool,
  saw_working_activity: bool,
) -> String {
  if disconnected && !hard_expired {
    "Muse Noise 连接中断，恢复后仍未收到完整回复；消息可能已送达服务端，请勿重复发送，可稍后到该账号会话查看结果".to_string()
  } else if hard_expired {
    if saw_working_activity {
      "Muse Noise 等待超时：服务端长时间未返回完整回复（期间仍有活动信号，可能仍在处理）；消息可能已送达，请勿重复发送，可稍后到该账号会话查看结果".to_string()
    } else {
      "Muse Noise 等待超时：长时间未收到完整回复；消息可能已送达服务端，请勿重复发送，可稍后到该账号会话查看结果".to_string()
    }
  } else {
    "Muse Noise 回复停滞：一段时间内未收到新的回复内容或活动信号；消息可能已送达服务端，请勿重复发送，可稍后到该账号会话查看结果".to_string()
  }
}

/// 流式进度正文：已解析 widget 替换，未解析占位符保留
/// （前端渲染剥离），presentation 到达后 refresh 自然补上。
fn muse_progress_reply_text(state: &MuseStreamState) -> String {
  apply_muse_widget_replacements(&state.reply_text, &state.widgets, false)
}

/// 定版正文：替换 + 剥离未解析残留，占位符绝不外发。
fn muse_final_reply_text(state: &MuseStreamState) -> String {
  apply_muse_widget_replacements(&state.reply_text, &state.widgets, true)
}

fn take_final_reply_text(state: &mut MuseStreamState) -> String {
  let raw = std::mem::take(&mut state.reply_text);
  apply_muse_widget_replacements(&raw, &state.widgets, true)
}

fn emit_muse_progress(
  state: &mut MuseStreamState,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
) {
  if let Some(tx) = progress_tx {
    let _ = tx.send(muse_progress_reply_text(state));
    state.last_emit_at = Instant::now();
    state.last_emit_len = state.reply_text.len();
  }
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
      note_muse_foreign_activity(state);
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
      note_muse_own_activity(state, true);
      state.cur_msg_has_text = false;
      state.settle_deadline = None;
      None
    }
    "delta.text_append" => {
      note_muse_own_activity(state, true);
      if !is_muse_subagent_event(&ev, payload) {
        collect_muse_widgets_from_value(&ev, &mut state.widgets);
      }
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
            let _ = tx.send(muse_progress_reply_text(state));
            state.last_emit_at = Instant::now();
            state.last_emit_len = state.reply_text.len();
          }
        }
      }
      None
    }
    "delta.presentation" | "presentation" => {
      note_muse_own_activity(state, true);
      // widget 数据到达：收集后 refresh 进度（strip=false，
      // 未解析占位符前端渲染剥离）。subagent 的 presentation
      // 不进主回复。settle 不清：它通常紧跟正文收尾。
      if !is_muse_subagent_event(&ev, payload) {
        collect_muse_widgets_from_value(&ev, &mut state.widgets);
        if !state.reply_text.trim().is_empty() {
          emit_muse_progress(state, progress_tx);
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
      // thinking/working 等非 idle 活动码 = 本轮仍在处理；
      // waiting_for_subagents 同样算 working（子代理在跑）。
      note_muse_own_activity(state, !is_muse_idle_activity(&code));
      if is_muse_approval_activity(&code) {
        if let Some(approval) = conn.fetch_pending_approval(ignored_approval_ids, state.session_id.as_deref()).await {
          return Some(ProtocolOutcome::NeedsApproval {
            partial_text: take_final_reply_text(state),
            thread_url: None,
            approval,
          });
        }
      }
      if is_muse_idle_activity(&code)
        && state.saw_message_done
        && (!muse_final_reply_text(state).trim().is_empty() || !state.media.is_empty())
      {
        if let Some(approval) = conn.fetch_pending_approval(ignored_approval_ids, state.session_id.as_deref()).await {
          return Some(ProtocolOutcome::NeedsApproval {
            partial_text: take_final_reply_text(state),
            thread_url: None,
            approval,
          });
        }
        return Some(ProtocolOutcome::Ok(ProtocolReply {
          text: take_final_reply_text(state),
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
      note_muse_own_activity(state, true);
      if !is_muse_subagent_event(&ev, payload) {
        collect_muse_widgets_from_value(&ev, &mut state.widgets);
      }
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
        emit_muse_progress(state, progress_tx);
      } else if state.reply_text.contains("[[hatch_widget:") {
        // 正文没新增但 widget 数据可能刚到：refresh 让占位符
        // 在进度里就地展开成选项/文本。
        emit_muse_progress(state, progress_tx);
      }
      state.saw_message_done = true;
      state.cur_msg_has_text = false;
      state.need_paragraph_sep = !state.reply_text.trim().is_empty();

      if let Some(approval) = conn.fetch_pending_approval(ignored_approval_ids, state.session_id.as_deref()).await {
        return Some(ProtocolOutcome::NeedsApproval {
          partial_text: take_final_reply_text(state),
          thread_url: None,
          approval,
        });
      }

      if !muse_final_reply_text(state).trim().is_empty() || !state.media.is_empty() {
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
        note_muse_own_activity(state, true);
        state.settle_deadline = None;
      } else {
        note_muse_own_activity(state, false);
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
        "skipped",
        "ignored",
        "stale",
      ]
      .iter()
      .any(|kw| ev_low.contains(kw));
      let payload_status = payload
        .get("status")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
      let payload_is_terminal = is_muse_terminal_approval_status(&payload_status);
      let structured_ev = ev_low.contains("permission") || ev_low.contains("approval") || ev_low.contains("egress");
      // payload_hint 单独命中收紧：须 embedded 自带审批，或 payload
      // 明确非终态待处理状态，才拉取；终态先判顺序不变。
      let hint_pending = payload_hint.is_some()
        && matches!(
          payload_status.as_str(),
          "pending" | "waiting" | "waiting_approval" | "pending_approval"
            | "needs_approval" | "review" | "pending_review" | "in_progress"
        );
      if !is_terminal_approval_ev
        && !payload_is_terminal
        && (structured_ev || payload_hint.is_some())
      {
        // embedded 优先（事件自带审批），sentinel 兜底。
        if let Some(approval) = extract_embedded_muse_approval(payload, ignored_approval_ids) {
          return Some(ProtocolOutcome::NeedsApproval {
            partial_text: take_final_reply_text(state),
            thread_url: None,
            approval,
          });
        }
        if structured_ev || hint_pending {
          if let Some(approval) = conn.fetch_pending_approval(ignored_approval_ids, state.session_id.as_deref()).await {
            return Some(ProtocolOutcome::NeedsApproval {
              partial_text: take_final_reply_text(state),
              thread_url: None,
              approval,
            });
          }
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
    muse_final_reply_text(state),
    !state.media.is_empty(),
    state.saw_message_done,
  )
}

/// settle 定版前疑似截断先历史恢复（上游 v0.9.8）：只读一次
/// 本轮 history，恢复到更长正文就更新进度；恢复不到原样定版。
/// 无 sent_node_id 不定位本轮、跳过。只在 settle 到期调用
/// 一次，不进轮询热路径。
#[allow(clippy::too_many_arguments)]
async fn recover_muse_reply_if_truncated(
  conn: &mut MuseNoiseConn,
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  state: &mut MuseStreamState,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
) {
  if state.sent_node_id.trim().is_empty()
    || !muse_text_looks_truncated(&muse_final_reply_text(state))
  {
    return;
  }
  let before_len = state.reply_text.len();
  try_recover_muse_reply_from_history(conn, client, proxy_url, cookie_header, state).await;
  if state.reply_text.len() > before_len {
    if let Some(tx) = progress_tx {
      let _ = tx.send(muse_progress_reply_text(state));
      state.last_emit_at = Instant::now();
      state.last_emit_len = state.reply_text.len();
    }
  }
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
  let mut last_probe_at = Instant::now();
  let mut fatal_reconnects: u32 = 0;
  let mut state = MuseStreamState {
    reply_text: String::new(),
    widgets: MuseWidgets::new(),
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
    idle_deadline: started_at + Duration::from_secs(90),
    hard_deadline: started_at + Duration::from_secs(MUSE_WAIT_HARD_SECS),
    hard_cap_deadline: started_at + Duration::from_secs(MUSE_WAIT_HARD_CAP_SECS),
    saw_working_activity: false,
    disconnected: false,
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

  while tokio::time::Instant::now() < state.idle_deadline && tokio::time::Instant::now() < state.hard_deadline {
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
      state.idle_deadline = state.idle_deadline.min(tokio::time::Instant::now() + Duration::from_secs(10));
    }
    let now = tokio::time::Instant::now();
    if let Some(sd) = state.settle_deadline {
      if now >= sd {
        if let Some(approval) = conn.fetch_pending_approval(&ignored_approval_ids, state.session_id.as_deref()).await {
          return ProtocolOutcome::NeedsApproval {
            partial_text: take_final_reply_text(&mut state),
            thread_url: None,
            approval,
          };
        }
        if !muse_final_reply_text(&state).trim().is_empty() || !state.media.is_empty() {
          recover_muse_reply_if_truncated(
            conn,
            client,
            proxy_url,
            cookie_header,
            &mut state,
            &progress_tx,
          )
          .await;
          return ProtocolOutcome::Ok(ProtocolReply {
            text: take_final_reply_text(&mut state),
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
          partial_text: take_final_reply_text(&mut state),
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
                partial_text: take_final_reply_text(&mut state),
                thread_url: None,
                approval,
              };
            }
            if !muse_final_reply_text(&state).trim().is_empty() || !state.media.is_empty() {
              recover_muse_reply_if_truncated(
                conn,
                client,
                proxy_url,
                cookie_header,
                &mut state,
                &progress_tx,
              )
              .await;
              return ProtocolOutcome::Ok(ProtocolReply {
                text: take_final_reply_text(&mut state),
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
              partial_text: take_final_reply_text(&mut state),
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
        state.disconnected = true;
        if tokio::time::Instant::now() < state.hard_deadline && fatal_reconnects < 3 {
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
            if !muse_final_reply_text(&state).trim().is_empty() {
              if let Some(ref tx) = progress_tx {
                let _ = tx.send(muse_progress_reply_text(&state));
                state.last_emit_at = Instant::now();
                state.last_emit_len = state.reply_text.len();
              }
            }
            if (!muse_final_reply_text(&state).trim().is_empty() || !state.media.is_empty())
              && state.saw_message_done
            {
              // 已有完整输出又断过连：只再等 800ms 收尾巴，不陪满空闲期。
              state.settle_deadline =
                Some(tokio::time::Instant::now() + Duration::from_millis(800));
            }
            state.idle_deadline =
              (tokio::time::Instant::now() + Duration::from_secs(45)).min(state.hard_deadline);
            continue;
          }
        }
        break;
      }
    };
    // 活动信号分级：chat.stream 本轮数据 = 本轮活动；订阅字节
    // 交 process 按本轮/异轮次分类；未成行的字节只算服务端活着。
    if conn.observe_chat_stream(&ev) {
      note_muse_own_activity(&mut state, false);
    } else {
      match ev {
        MuseStreamEvent::Response { body, .. } => {
          if !body.is_empty() {
            note_muse_foreign_activity(&mut state);
          }
          conn.push_sub_bytes(&body)
        }
        MuseStreamEvent::BodyChunk { data, .. } => {
          if !data.is_empty() {
            note_muse_foreign_activity(&mut state);
          }
          conn.push_sub_bytes(&data)
        }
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
      partial_text: take_final_reply_text(&mut state),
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
    if muse_final_reply_text(&state).trim().is_empty() && state.media.is_empty() && fatal_reconnects > 0 {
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

  if !muse_final_reply_text(&state).trim().is_empty() || !state.media.is_empty() {
    ProtocolOutcome::Ok(ProtocolReply {
      text: take_final_reply_text(&mut state),
      media: state.media,
      thread_url: None,
    })
  } else {
    ProtocolOutcome::SentUnconfirmed {
      partial_text: take_final_reply_text(&mut state),
      thread_url: None,
      reason: muse_empty_reply_reason(
        tokio::time::Instant::now() >= state.hard_deadline,
        state.disconnected,
        state.saw_working_activity,
      ),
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
    ProtocolOutcome::Blocked(m) => return ProtocolOutcome::Blocked(m),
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
      // 定版兜底：已知 widget 已在 stream 出口替换，这里只剥
      // 任何漏网的未解析占位符残留。
      reply.text = strip_unresolved_muse_widgets(&reply.text);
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
      partial_text: strip_unresolved_muse_widgets(&partial_text),
      thread_url: thread_url.or(Some(url)),
      approval,
    },
    ProtocolOutcome::SentUnconfirmed {
      partial_text,
      thread_url,
      reason,
    } => ProtocolOutcome::SentUnconfirmed {
      partial_text: strip_unresolved_muse_widgets(&partial_text),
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
/// find-or-create，成功后立刻经 binding_tx 把 muse:// 绑定交
/// 调用方落盘（上游 v0.9.14 即时落盘切片，不等回合结束）；
/// 回合结束的 outcome 仍带 thread_url 兜底。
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
  binding_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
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
    ProtocolOutcome::Blocked(m) => return ProtocolOutcome::Blocked(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::SentUnconfirmed { reason, .. } => {
      return ProtocolOutcome::FallbackWebView(reason)
    }
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let bound_sid = bound_thread_url.and_then(parse_muse_session_id_from_thread_url);
  let had_bound_sid = bound_sid.is_some();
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

  // ensure 出的新专属会话（或重置标记后新建）立刻回传绑定，
  // 调用方守卫落盘；已有绑定不重复发。只发校验过的
  // muse://session/<id>，绝不发主聊/网页 URL。
  if !had_bound_sid {
    if let Some(tx) = &binding_tx {
      let url = format_muse_session_thread_url(&sid);
      if parse_muse_session_id_from_thread_url(&url).is_some() {
        let _ = tx.send(url);
      }
    }
  }
  drop(binding_tx);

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
    ProtocolOutcome::Blocked(m) => return ProtocolOutcome::Blocked(m),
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
      let items = muse_approval_items(val);
      if !items.is_empty() {
        for raw_item in items {
          let item = muse_approval_unwrap(raw_item);
          if muse_approval_id_of(item).as_deref() == Some(clean_aid)
            || muse_approval_id_of(raw_item).as_deref() == Some(clean_aid)
          {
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


/// 群 Muse 异步媒体 followup watcher（上游 v0.9.6 适配）：
/// 回合 Done 后服务端可能还在后台生成媒体/续写正文，协议流
/// 已收尾拿不到。watcher 只读轮询群专属会话 history，
/// 发现正文变化/媒体增加/待审批就发事件给会话层写回原气泡。
/// 不持账号协议锁（会话层保证）、不订阅事件流、不发送任何
/// 提问；Noise 连接复用，断了下轮重连。
#[derive(Debug)]
pub(crate) enum MuseFollowupEvent {
  Completed {
    text: String,
    media: Vec<GroupMediaAttachment>,
  },
  NeedsApproval {
    approval: DirectApprovalRequest,
    partial_text: String,
  },
}

/// 最新一轮 assistant 媒体窄提取：只扫最后一条 user 之后
/// assistant 非 subagent 条目的 content/transcript，复用
/// muse_media_candidate 口径，用户上传不回显。按源 URL 去重。
fn extract_latest_history_media(hist_val: &Value) -> Vec<(String, String)> {
  let entries = muse_history_entries(hist_val);
  let start = entries
    .iter()
    .rposition(|e| history_entry_role(e) == "user")
    .map(|i| i + 1)
    .unwrap_or(0);
  let mut out: Vec<(String, String)> = Vec::new();
  let mut seen: HashSet<String> = HashSet::new();
  for entry in &entries[start..] {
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
        if seen.insert(url.to_string()) {
          out.push((kind.to_string(), url.to_string()));
        }
      }
    }
  }
  out
}

/// 最新 user 条目标记（user 条数 + 标识）：watcher 基线防串轮，
/// 之后出现新 user（用户在别处又发了一轮）就退出，绝不把
/// 新一轮的正文/媒体写回旧气泡。
fn muse_history_latest_user_marker(hist_val: &Value) -> (usize, String) {
  let entries = muse_history_entries(hist_val);
  let users: Vec<&&Value> = entries
    .iter()
    .filter(|e| history_entry_role(e) == "user")
    .collect();
  let key = users
    .last()
    .map(|entry| {
      for field in ["user_seq", "seq", "sequence", "message_id", "id", "node_id"] {
        if let Some(v) = muse_field(entry, field) {
          return v.to_string();
        }
        let payload = entry.get("payload").unwrap_or(entry);
        if let Some(n) = payload
          .get(field)
          .or_else(|| entry.get(field))
          .and_then(|v| v.as_u64())
        {
          return n.to_string();
        }
      }
      // 无标识时用正文指纹兜底。
      let payload = entry.get("payload").unwrap_or(entry);
      let text = entry
        .get("content")
        .and_then(extract_muse_value_text)
        .or_else(|| payload.get("content").and_then(extract_muse_value_text))
        .unwrap_or_default();
      format!("text:{}:{}", text.chars().count(), text.chars().take(64).collect::<String>())
    })
    .unwrap_or_default();
  (users.len(), key)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_muse_session_followup_watcher(
  proxy_url: Option<url::Url>,
  cookie_header: String,
  session_id: String,
  initial_text: String,
  initial_media_count: usize,
  wants_async: bool,
  mut cancel_rx: tokio::sync::watch::Receiver<bool>,
  event_tx: tokio::sync::mpsc::UnboundedSender<MuseFollowupEvent>,
) {
  let clean_sid = session_id.trim().to_string();
  if clean_sid.is_empty() || cookie_header.trim().is_empty() {
    return;
  }
  // 拒绝/报错/等用户选择的回合不会有异步媒体跟进（上游
  // v0.9.8），不挂 watcher 白等 180/720s。
  if muse_followup_watcher_should_skip(&initial_text) {
    return;
  }
  let client = match build_protocol_http_client(proxy_url.as_ref(), 25) {
    Ok(c) => c,
    Err(_) => return,
  };
  let budget = if wants_async {
    Duration::from_secs(720)
  } else {
    Duration::from_secs(180)
  };
  let deadline = tokio::time::Instant::now() + budget;
  let hist_path = muse_history_path_with_limit(Some(&clean_sid), 40);
  let mut conn: Option<MuseNoiseConn> = None;
  let mut baseline: Option<(usize, String)> = None;
  let mut last_text = initial_text;
  let mut last_media_count = initial_media_count;
  let mut last_approval_id = String::new();
  let mut media_cache: HashMap<String, GroupMediaAttachment> = HashMap::new();

  loop {
    if *cancel_rx.borrow() || tokio::time::Instant::now() >= deadline {
      return;
    }
    // 一轮轮询；任何一步失败都落到轮末 sleep，不忙转。
    'poll: {
      if conn.is_none() {
        match connect_muse_noise(&client, proxy_url.as_ref(), &cookie_header).await {
          ProtocolOutcome::Ok(c) => conn = Some(c),
          // 登录失效再轮询也无用，直接退出；其余下轮重试。
          ProtocolOutcome::NeedsAuth(_) => return,
          _ => break 'poll,
        }
      }
      let Some(active) = conn.as_mut() else {
        break 'poll;
      };
      let (status, hist_val) = match active
        .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(10))
        .await
      {
        Ok(r) => r,
        Err(_) => {
          conn = None;
          break 'poll;
        }
      };
      if status == 401 || status == 403 {
        return;
      }
      if !(200..300).contains(&status) || unwrap_muse_api_result(&hist_val).is_err() {
        break 'poll;
      }
      let marker = muse_history_latest_user_marker(&hist_val);
      match &baseline {
        None => baseline = Some(marker),
        Some(base) => {
          // 新 user 出现 = 新一轮已开始，旧气泡不再跟随。
          // user 数变少是 limit 窗口滑动（旧条目被挤出），
          // 不是新一轮，更新基线继续。
          if marker.0 > base.0
            || (marker.0 == base.0 && !marker.1.is_empty() && marker.1 != base.1)
          {
            return;
          }
          if marker.0 < base.0 {
            baseline = Some(marker);
          }
        }
      }
      let text = extract_latest_history_reply_text(&hist_val);
      // 正文防缩水：历史最新轮可能比定版合并文本短（审批多轮
      // 合并等），短了就保留已定版，只让媒体增加触发写回。
      let effective_text = if text.trim().is_empty() {
        last_text.clone()
      } else if last_text.trim().is_empty()
        || text.chars().count() >= last_text.chars().count()
        || text.contains(last_text.trim())
      {
        text
      } else {
        last_text.clone()
      };
      // 待审批优先：有审批时只发 NeedsApproval，不发 Completed
      // 把审批清掉；审批消失后的下一轮再按变化发 Completed。
      if let Some(approval) = active
        .fetch_pending_approval(&HashSet::new(), Some(&clean_sid))
        .await
      {
        if approval.approval_id != last_approval_id {
          last_approval_id = approval.approval_id.clone();
          if event_tx
            .send(MuseFollowupEvent::NeedsApproval {
              approval,
              partial_text: effective_text,
            })
            .is_err()
          {
            return;
          }
        }
        break 'poll;
      }
      last_approval_id.clear();
      let candidates = extract_latest_history_media(&hist_val);
      let media_increased = candidates.len() > last_media_count;
      let text_changed =
        !effective_text.trim().is_empty() && effective_text.trim() != last_text.trim();
      // 轮询中正文定格为拒绝/报错/等选择且媒体没增加：不会再
      // 有异步产出，提前退出不陪满预算（上游 v0.9.8）。正文
      // 刚变的那轮先走下面写回，下一轮再从这里退出。
      if !media_increased && !text_changed && muse_followup_watcher_should_skip(&effective_text) {
        return;
      }
      if media_increased || text_changed {
        let mut media: Vec<GroupMediaAttachment> = Vec::new();
        for (kind, url) in &candidates {
          if let Some(cached) = media_cache.get(url) {
            media.push(cached.clone());
            continue;
          }
          let final_url = if kind == "image" {
            fetch_media_as_data_url(&client, &cookie_header, url, "image/png", 4 * 1024 * 1024)
              .await
              .unwrap_or_else(|| url.clone())
          } else {
            url.clone()
          };
          let att = GroupMediaAttachment {
            kind: kind.clone(),
            url: final_url,
            mime_type: None,
            name: None,
          };
          media_cache.insert(url.clone(), att.clone());
          media.push(att);
        }
        last_text = effective_text.clone();
        if media_increased {
          last_media_count = candidates.len();
        }
        if event_tx
          .send(MuseFollowupEvent::Completed {
            text: effective_text,
            media,
          })
          .is_err()
        {
          return;
        }
      }
    }
    // 每 8s 一轮；取消/到期立即醒。
    let sleep_for = Duration::from_secs(8)
      .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
    if sleep_for.is_zero() {
      return;
    }
    tokio::select! {
      _ = tokio::time::sleep(sleep_for) => {}
      changed = cancel_rx.changed() => {
        if changed.is_err() || *cancel_rx.borrow() {
          return;
        }
      }
    }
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
    ProtocolOutcome::Blocked(m) => return ProtocolOutcome::Blocked(m),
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
  let entries = muse_history_entries(hist_val);
  let start = entries
    .iter()
    .rposition(|e| history_entry_role(e) == "user")
    .map(|i| i + 1)
    .unwrap_or(0);
  // widget 扫最新轮原始条目（presentation 条目 role 可能不是
  // assistant），正文只取 assistant 非 subagent。
  let mut widgets = MuseWidgets::new();
  collect_muse_widgets_from_entries(entries[start..].iter().copied(), &mut widgets);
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
  apply_muse_widget_replacements(&chunks.join("\n\n"), &widgets, true)
}

#[cfg(test)]
mod tests {
  #[test]
  fn approval_activity_narrowed() {
    assert!(is_muse_approval_activity("waiting_for_approval"));
    assert!(is_muse_approval_activity("permission_required"));
    assert!(is_muse_approval_activity("egress_review"));
    assert!(is_muse_approval_activity("egress_approval"));
    assert!(!is_muse_approval_activity("waiting_for_confirmation"));
    assert!(!is_muse_approval_activity("consent_given"));
    assert!(!is_muse_approval_activity("authorize_done"));
  }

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
  fn muse_review_approval_recognized_with_exact_session_match() {
    // review 卡挂子任务会话，本会话在 parent_session_id；与普通
    // 审批键并存时两键都收。跨会话兜底不做：会话号全不匹配就跳过。
    let val = serde_json::json!({
      "pending_approvals": [],
      "pending_reviews": [{
        "review": {
          "review_id": "rv-1",
          "status": "pending_review",
          "session_id": "child-1",
          "parent_session_id": "sess-main",
          "decision_options": [{ "kind": "allow_once" }, { "kind": "deny" }]
        }
      }],
      "task_approvals": [{
        "task_approval_id": "ta-1",
        "review_state": "awaiting_review",
        "session_ids": ["other-1", "sess-main"],
        "decision_options": [{ "kind": "allow_once" }]
      }]
    });
    let req = select_pending_muse_approval(&val, &HashSet::new(), Some("sess-main"))
      .expect("review card recognized");
    assert_eq!(req.approval_id, "rv-1");
    // 本会话不在任何关联号里：不误抓。
    assert!(select_pending_muse_approval(&val, &HashSet::new(), Some("sess-else")).is_none());
    // 终态 review 跳过，落到 task_approvals。
    let val2 = serde_json::json!({
      "reviews": [{ "review_id": "rv-2", "status": "superseded", "session_id": "sess-main" }],
      "task_approvals": [{
        "task_approval_id": "ta-2",
        "session_id": "sess-main",
        "decision_options": [{ "kind": "allow_once" }]
      }]
    });
    let req2 = select_pending_muse_approval(&val2, &HashSet::new(), Some("sess-main"))
      .expect("task approval recognized");
    assert_eq!(req2.approval_id, "ta-2");
  }

  #[test]
  fn muse_approval_options_never_fabricated_and_hint_carries_tool_action() {
    // 解析不到选项：保持空，绝不伪造 allow_once/deny；hint 带
    // approval_type + tool_name + action_type 供高危词表命中。
    let item = serde_json::json!({
      "approval_id": "ap-2",
      "approval_type": "credential_selection_required",
      "tool_name": "vault_preapproval",
      "action_type": "fill_envelope",
      "summary": "需要确认"
    });
    let req = build_muse_approval_request(&item, "ap-2".to_string());
    assert!(req.options.is_empty(), "不得伪造选项: {:?}", req.options);
    let hint = req.display_hint.as_deref().unwrap_or("");
    assert!(hint.contains("credential_selection_required"), "{hint}");
    assert!(hint.contains("vault_preapproval"), "{hint}");
    assert!(hint.contains("fill_envelope"), "{hint}");

    // 选项多字段/多容器：decision/value/id + label/text，
    // server_presentation.choices 也认；重复 decision 去重。
    let item = serde_json::json!({
      "approval_id": "ap-3",
      "server_presentation": {
        "choices": [
          { "decision": "allow_once", "label": "允许一次" },
          { "value": "deny", "text": "拒绝" },
          { "id": "allow_session" },
          { "kind": "allow_once" },
          { "label": "没有 decision 值的条目" }
        ]
      }
    });
    let req = build_muse_approval_request(&item, "ap-3".to_string());
    let decisions: Vec<&str> = req.options.iter().map(|o| o.decision.as_str()).collect();
    assert_eq!(decisions, vec!["allow_once", "deny", "allow_session"]);
    assert_eq!(req.options[0].label, "允许一次");
    assert!(req.options[1].destructive);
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
      widgets: MuseWidgets::new(),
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
      idle_deadline: tokio::time::Instant::now() + Duration::from_secs(90),
      hard_deadline: tokio::time::Instant::now() + Duration::from_secs(MUSE_WAIT_HARD_SECS),
      hard_cap_deadline: tokio::time::Instant::now()
        + Duration::from_secs(MUSE_WAIT_HARD_CAP_SECS),
      saw_working_activity: false,
      disconnected: false,
    }
  }

  #[test]
  fn wait_budget_own_working_extends_hard_capped_foreign_does_not() {
    let mut st = test_stream_state("", 0, false, "node-1");
    let hard0 = st.hard_deadline;
    // 异轮次动静：不顺延 hard。
    note_muse_foreign_activity(&mut st);
    assert_eq!(st.hard_deadline, hard0);
    // 本轮非 working：不顺延 hard。
    note_muse_own_activity(&mut st, false);
    assert_eq!(st.hard_deadline, hard0);
    // 本轮 working：hard 顺延但不超过 cap。
    st.hard_deadline = st.hard_cap_deadline - Duration::from_secs(10);
    note_muse_own_activity(&mut st, true);
    assert_eq!(st.hard_deadline, st.hard_cap_deadline);
    assert!(st.saw_working_activity);
    assert!(st.idle_deadline <= st.hard_deadline);
  }

  #[test]
  fn empty_reply_reason_categories() {
    assert!(muse_empty_reply_reason(true, false, true).contains("等待超时"));
    assert!(muse_empty_reply_reason(false, true, false).contains("连接中断"));
    assert!(muse_empty_reply_reason(false, false, false).contains("回复停滞"));
    for r in [
      muse_empty_reply_reason(true, false, true),
      muse_empty_reply_reason(false, true, false),
      muse_empty_reply_reason(false, false, false),
    ] {
      assert!(r.contains("请勿重复发送"), "{r}");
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
    // 有完整输出（>=40 字且句末标点收尾）、见 done、没断连：不恢复。
    let complete = format!("{}。", "完整正文".repeat(12));
    assert!(!should_final_history_recover(
      &test_stream_state(&complete, 0, true, "node-1"),
      0
    ));
    // 疑似截断（太短 / 无句末标点）：见过 done 也先历史恢复。
    assert!(should_final_history_recover(
      &test_stream_state("正文", 0, true, "node-1"),
      0
    ));
    let no_period = "没有标点收尾的长正文".repeat(6);
    assert!(should_final_history_recover(
      &test_stream_state(&no_period, 0, true, "node-1"),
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
  fn truncated_and_refusal_watcher_skip_predicates() {
    assert!(!muse_text_looks_truncated(""));
    assert!(muse_text_looks_truncated("短回复。"));
    assert!(!muse_text_looks_truncated(&format!("{}。", "字".repeat(40))));
    assert!(muse_text_looks_truncated(&"字".repeat(60)));
    assert!(!muse_text_looks_truncated(&format!("{}！", "字".repeat(60))));
    assert!(muse_text_looks_like_refusal_or_error("抱歉，我无法生成这张图片"));
    assert!(muse_text_looks_like_refusal_or_error("Sorry, I cannot do that"));
    assert!(!muse_text_looks_like_refusal_or_error("图片已经生成好了"));
    assert!(muse_followup_watcher_should_skip("抱歉，生成失败了"));
    assert!(muse_followup_watcher_should_skip("请选择一个方案"));
    assert!(muse_followup_watcher_should_skip("[[muse_options]]"));
    assert!(!muse_followup_watcher_should_skip("正在为你生成图片，稍等一下"));
    assert!(!muse_followup_watcher_should_skip(""));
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

  #[test]
  fn muse_widget_option_parse_and_replace() {
    let ev = serde_json::json!({
      "event": "delta.presentation",
      "payload": {
        "presentation_id": "w1",
        "kind": "Option",
        "data": "{\"options\": [{\"label\": \"方案 A\"}, {\"text\": \"方案  B\"}, {\"label\": \"方案 A\"}, \"方案 C\", {\"value\": \"\"}]}"
      }
    });
    let mut widgets = MuseWidgets::new();
    collect_muse_widgets_from_value(&ev, &mut widgets);
    assert_eq!(
      widgets.get("w1"),
      Some(&MuseWidget::Options(vec![
        "方案 A".to_string(),
        "方案 B".to_string(),
        "方案 C".to_string(),
      ]))
    );
    assert_eq!(
      apply_muse_widget_replacements("选一个：\n[[hatch_widget:w1]]\n好", &widgets, true),
      "选一个：\n\n[[muse_options]]\n- 方案 A\n- 方案 B\n- 方案 C\n[[/muse_options]]\n\n好"
    );
    // image_options 取 images 的 label；id 优先级 widget_id 在前。
    let (id, w) = parse_muse_widget_entry(&serde_json::json!({
      "widget_id": "img1",
      "presentation_id": "other",
      "kind": "image_options",
      "data": {"images": [{"label": "猫", "url": "https://x/cat.png"}, {"alt": "狗"}]}
    }))
    .unwrap();
    assert_eq!(id, "img1");
    assert_eq!(
      w,
      MuseWidget::Options(vec!["猫".to_string(), "狗".to_string()])
    );
  }

  #[test]
  fn muse_widget_text_kinds_and_empty() {
    let (_, idea) = parse_muse_widget_entry(&serde_json::json!({
      "id": "i1",
      "kind": "idea_group",
      "data": {"items": [
        {"title": "标题一", "description": "说明", "url": "https://example.com/1"},
        {"title": "标题二"},
        "纯文本条目"
      ]}
    }))
    .unwrap();
    assert_eq!(
      idea,
      MuseWidget::Text(
        "- [标题一](https://example.com/1)：说明\n- 标题二\n- 纯文本条目".to_string()
      )
    );
    let (_, btn) = parse_muse_widget_entry(&serde_json::json!({
      "message_id": "b1",
      "kind": "text_with_button",
      "data": {
        "text": "订阅已续期",
        "button": {"label": "查看详情", "url": "https://example.com/sub"}
      }
    }))
    .unwrap();
    assert_eq!(
      btn,
      MuseWidget::Text("订阅已续期\n[查看详情](https://example.com/sub)".to_string())
    );
    // 未知 kind 走 markdown/fallback/title 兜底；提取不到 Empty。
    let (_, unk) = parse_muse_widget_entry(&serde_json::json!({
      "id": "u1", "kind": "mystery", "data": {"fallback_text": "兜底文本"}
    }))
    .unwrap();
    assert_eq!(unk, MuseWidget::Text("兜底文本".to_string()));
    let (_, empty) = parse_muse_widget_entry(&serde_json::json!({
      "id": "e1", "kind": "mystery", "data": {}
    }))
    .unwrap();
    assert_eq!(empty, MuseWidget::Empty);
    let mut widgets = MuseWidgets::new();
    widgets.insert("e1".to_string(), MuseWidget::Empty);
    assert_eq!(
      apply_muse_widget_replacements("前[[hatch_widget:e1]]后", &widgets, true),
      "前后"
    );
  }

  #[test]
  fn muse_widget_merge_priority_and_containers() {
    // 同 id：Empty 不顶 Text，Text 不顶 Options；容器不深递归。
    let hist_entry = serde_json::json!({
      "event": "message.assistant",
      "payload": {
        "content": "正文[[hatch_widget:w9]]",
        "widgets": [{"id": "w9", "kind": "mystery", "data": {}}],
        "presentations": [{
          "presentation_id": "w9",
          "kind": "quick_reply",
          "data": {"choices": [{"label": "是"}, {"label": "否"}]}
        }],
        "nested": {"widgets": [{"id": "deep", "kind": "option", "data": {"options": ["x"]}}]}
      }
    });
    let mut widgets = MuseWidgets::new();
    collect_muse_widgets_from_value(&hist_entry, &mut widgets);
    assert_eq!(
      widgets.get("w9"),
      Some(&MuseWidget::Options(vec!["是".to_string(), "否".to_string()]))
    );
    assert!(!widgets.contains_key("deep"));
    // 普通消息条目不被误收成 widget。
    let plain = serde_json::json!({
      "event": "message.assistant",
      "payload": {"message_id": "m1", "content": "普通回复"}
    });
    let mut w2 = MuseWidgets::new();
    collect_muse_widgets_from_value(&plain, &mut w2);
    assert!(w2.is_empty());
  }

  #[test]
  fn muse_widget_strip_unresolved_and_fragment() {
    let widgets = MuseWidgets::new();
    // 定版剥离未知占位符与无闭合残片，折叠空行 trim。
    assert_eq!(
      apply_muse_widget_replacements("你好\n\n\n[[hatch_widget:nope]]\n\n世界", &widgets, true),
      "你好\n\n世界"
    );
    assert_eq!(
      strip_unresolved_muse_widgets("正文 [[hatch_widget:abc"),
      "正文"
    );
    assert_eq!(
      strip_unresolved_muse_widgets("[[hatch_widget:abc 后续正文"),
      "后续正文"
    );
    // 进度口径保留未解析占位符等 presentation 到达。
    assert_eq!(
      apply_muse_widget_replacements("选：[[hatch_widget:w1]]", &widgets, false),
      "选：[[hatch_widget:w1]]"
    );
    // 无占位符原样返回，不动格式。
    assert_eq!(
      apply_muse_widget_replacements("a\n\n\nb", &widgets, true),
      "a\n\n\nb"
    );
  }

  #[test]
  fn muse_history_widget_replacement_scans_raw_entries() {
    // presentation 条目 role 非 assistant、origin 不匹配，
    // 仍应被原始窗口收集；正文走过滤窗口。
    let hist = serde_json::json!({
      "data": {"chat_events": [
        {"event": "message.user", "payload": {"node_id": "node-1", "content": "选风格"}},
        {"event": "delta.presentation", "payload": {
          "chat_context": {"device_id": "someone-else"},
          "presentation_id": "w1",
          "kind": "choice",
          "data": {"options": [{"label": "写实"}, {"label": "动漫"}]}
        }},
        {"event": "message.assistant", "payload": {"content": "选一个风格：[[hatch_widget:w1]]"}}
      ]}
    });
    assert_eq!(
      extract_current_turn_history_reply_text(&hist, "node-1"),
      "选一个风格：\n[[muse_options]]\n- 写实\n- 动漫\n[[/muse_options]]"
    );
    assert_eq!(
      extract_latest_history_reply_text(&hist),
      "选一个风格：\n[[muse_options]]\n- 写实\n- 动漫\n[[/muse_options]]"
    );
  }

  #[test]
  fn muse_followup_heuristics() {
    assert!(muse_text_promises_async_media("正在为你生成图片，稍等一下"));
    assert!(muse_text_promises_async_media(
      "Generating your video, please wait"
    ));
    assert!(!muse_text_promises_async_media("这是最终答案，没有后续了"));
    assert!(muse_text_mentions_media_kind("给你做了一张海报"));
    assert!(muse_text_mentions_media_kind("Here is the image"));
    assert!(!muse_text_mentions_media_kind("纯文字说明如下"));
    assert!(muse_text_asks_user_choice("请选择一个方案"));
    assert!(muse_text_asks_user_choice("要写实风还是动漫风？"));
    assert!(muse_text_asks_user_choice(
      "选：\n[[muse_options]]\n- A\n[[/muse_options]]"
    ));
    assert!(muse_text_asks_user_choice("Which one do you prefer?"));
    assert!(!muse_text_asks_user_choice("已经按写实风生成好了"));
  }

  #[test]
  fn muse_latest_history_media_and_user_marker() {
    let hist = serde_json::json!({
      "data": {"chat_events": [
        {"event": "message.user", "payload": {"user_seq": 3, "content": [
          {"type": "image", "url": "https://example.com/upload.png"}
        ]}},
        {"event": "message.assistant", "payload": {"content": [
          {"type": "text", "text": "好了"},
          {"type": "image", "url": "https://example.com/gen.png"},
          {"type": "image", "url": "https://example.com/gen.png"},
          {"type": "link", "url": "https://example.com/article"}
        ]}}
      ]}
    });
    assert_eq!(
      extract_latest_history_media(&hist),
      vec![("image".to_string(), "https://example.com/gen.png".to_string())]
    );
    assert_eq!(muse_history_latest_user_marker(&hist), (1, "3".to_string()));
    assert_eq!(
      muse_history_path_with_limit(Some("sess 1"), 40),
      "/chat/history?limit=40&session_id=sess+1"
    );
  }

}
