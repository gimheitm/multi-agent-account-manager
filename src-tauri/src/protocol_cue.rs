use crate::protocol_client::{
  build_protocol_http_client, extract_markdown_media, fetch_media_as_data_url, ProtocolOutcome,
  ProtocolReply,
};
use crate::storage::{GroupMediaAttachment, QuotaDetail};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio_tungstenite::tungstenite::{
  client::IntoClientRequest, http::HeaderValue, Message,
};
use uuid::Uuid;

const CUE_WEB_ORIGIN: &str = "https://cue.im";
const CUE_API_ORIGIN: &str = "https://api.manus.im";
const CUE_WS_URL: &str = "wss://api.manus.im/socket.io/";
const CUE_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct CueIdentity {
  pub user_id: String,
  pub email: Option<String>,
  pub name: Option<String>,
  pub avatar: Option<String>,
  pub quota_text: Option<String>,
  pub quota_percent: Option<u8>,
  pub quota_detail: Option<QuotaDetail>,
}

fn gen_cue_id22() -> String {
  use rand::Rng;
  const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  let mut rng = rand::thread_rng();
  (0..22)
    .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
    .collect()
}

fn now_ms() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

fn decode_cookie_value(raw: &str) -> String {
  let bytes = raw.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'%' && i + 2 < bytes.len() {
      if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
        if let Ok(val) = u8::from_str_radix(hex, 16) {
          out.push(val);
          i += 3;
          continue;
        }
      }
    }
    out.push(bytes[i]);
    i += 1;
  }
  String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

pub fn extract_cookie_value(cookie_header: &str, target_name: &str) -> Option<String> {
  for part in cookie_header.split(';') {
    let trimmed = part.trim();
    let Some((name, val)) = trimmed.split_once('=') else {
      continue;
    };
    if name.trim().eq_ignore_ascii_case(target_name) {
      let clean = val.trim().trim_matches('"');
      if !clean.is_empty() {
        return Some(decode_cookie_value(clean));
      }
    }
  }
  None
}

pub fn extract_cue_token(cookie_header: &str) -> Option<String> {
  extract_cookie_value(cookie_header, "cue_session_id")
    .or_else(|| extract_cookie_value(cookie_header, "session_id"))
}

pub fn extract_cue_callback_token(callback_url: &str, expected_nonce: Option<&str>) -> Result<String, String> {
  let parsed = url::Url::parse(callback_url.trim())
    .map_err(|_| "Cue 回调地址格式无效".to_string())?;
  if !matches!(parsed.scheme(), "cue" | "cuedev") {
    return Err("Cue 回调协议不匹配".to_string());
  }
  if let Some(err) = parsed
    .query_pairs()
    .find(|(k, _)| k == "error")
    .map(|(_, v)| v.trim().to_string())
    .filter(|s| !s.is_empty())
  {
    return Err(format!("Cue 登录未完成: {err}"));
  }
  if let Some(expected) = expected_nonce.filter(|s| !s.is_empty()) {
    let actual = parsed
      .query_pairs()
      .find(|(k, _)| k == "nonce")
      .map(|(_, v)| v.trim().to_string())
      .unwrap_or_default();
    if actual != expected {
      return Err("Cue 登录回调 nonce 校验失败".to_string());
    }
  }
  parsed
    .query_pairs()
    .find(|(k, _)| k == "token" || k == "login_code")
    .map(|(_, v)| decode_cookie_value(v.trim()))
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "Cue 登录回调缺少 token".to_string())
}

pub fn extract_cue_token_from_input(raw: &str) -> Option<String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return None;
  }
  if trimmed.starts_with("cue://") || trimmed.starts_with("cuedev://") {
    return extract_cue_callback_token(trimmed, None).ok();
  }
  if let Some(tok) = extract_cue_token(trimmed) {
    return Some(tok);
  }
  if !trimmed.starts_with('[')
    && !trimmed.starts_with('{')
    && !trimmed.contains('\n')
    && !trimmed.contains('\t')
    && !trimmed.contains(' ')
    && !trimmed.contains(';')
    && !trimmed.contains('=')
    && trimmed.len() >= 16
  {
    return Some(trimmed.to_string());
  }
  None
}

pub fn build_cue_cookie_specs(token: &str) -> Vec<crate::platform::ImportedCookieSpec> {
  let clean = token.trim().to_string();
  let max_age = Some(90 * 86_400);
  vec![
    crate::platform::ImportedCookieSpec {
      name: "cue_session_id".to_string(),
      value: clean.clone(),
      domain: ".cue.im".to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: false,
      same_site: Some("lax".to_string()),
      max_age_secs: max_age,
    },
    crate::platform::ImportedCookieSpec {
      name: "session_id".to_string(),
      value: clean.clone(),
      domain: ".manus.im".to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: false,
      same_site: Some("lax".to_string()),
      max_age_secs: max_age,
    },
    crate::platform::ImportedCookieSpec {
      name: "session_id".to_string(),
      value: clean,
      domain: "api.manus.im".to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: false,
      same_site: Some("lax".to_string()),
      max_age_secs: max_age,
    },
  ]
}

pub fn extract_session_uid_from_url(raw: &str) -> Option<String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return None;
  }
  if let Ok(parsed) = url::Url::parse(trimmed) {
    let segs: Vec<&str> = parsed
      .path_segments()
      .map(|s| s.filter(|p| !p.is_empty()).collect())
      .unwrap_or_default();
    if let Some(pos) = segs.iter().position(|s| *s == "chat" || *s == "session") {
      if let Some(uid) = segs.get(pos + 1) {
        if !uid.trim().is_empty() {
          return Some(uid.trim().to_string());
        }
      }
    }
    if let Some(q_uid) = parsed
      .query_pairs()
      .find(|(k, _)| k == "sessionId" || k == "sessionUid")
      .map(|(_, v)| v.trim().to_string())
      .filter(|v| !v.is_empty())
    {
      return Some(q_uid);
    }
  }
  if !trimmed.contains('/') && !trimmed.contains(':') && trimmed.len() >= 6 {
    return Some(trimmed.to_string());
  }
  None
}

fn cue_rpc_headers(cookie_header: &str, token: Option<&str>) -> reqwest::header::HeaderMap {
  let mut h = reqwest::header::HeaderMap::new();
  if !cookie_header.trim().is_empty() {
    if let Ok(v) = reqwest::header::HeaderValue::from_str(cookie_header) {
      h.insert(reqwest::header::COOKIE, v);
    }
  }
  if let Some(tok) = token.filter(|s| !s.trim().is_empty()) {
    if let Ok(v) = reqwest::header::HeaderValue::from_str(&format!("Bearer {tok}")) {
      h.insert(reqwest::header::AUTHORIZATION, v);
    }
  }
  h.insert(
    reqwest::header::ORIGIN,
    reqwest::header::HeaderValue::from_static(CUE_WEB_ORIGIN),
  );
  h.insert(
    reqwest::header::REFERER,
    reqwest::header::HeaderValue::from_static("https://cue.im/"),
  );
  h.insert(
    reqwest::header::CONTENT_TYPE,
    reqwest::header::HeaderValue::from_static("application/json"),
  );
  h.insert(
    reqwest::header::ACCEPT,
    reqwest::header::HeaderValue::from_static("application/json"),
  );
  h.insert(
    reqwest::header::USER_AGENT,
    reqwest::header::HeaderValue::from_static(CUE_UA),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("connect-protocol-version"),
    reqwest::header::HeaderValue::from_static("1"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("x-product-name"),
    reqwest::header::HeaderValue::from_static("manus-agents"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("x-client-type"),
    reqwest::header::HeaderValue::from_static("web"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("x-client-locale"),
    reqwest::header::HeaderValue::from_static("zh-CN"),
  );
  if let Ok(cid) = reqwest::header::HeaderValue::from_str(&Uuid::new_v4().to_string()) {
    h.insert(reqwest::header::HeaderName::from_static("x-client-id"), cid);
  }
  h
}

async fn cue_rpc_post(
  client: &reqwest::Client,
  cookie_header: &str,
  token: Option<&str>,
  service_method: &str,
  body: Value,
) -> ProtocolOutcome<Value> {
  let url = format!("{CUE_API_ORIGIN}/{service_method}");
  let resp = match client
    .post(&url)
    .headers(cue_rpc_headers(cookie_header, token))
    .json(&body)
    .send()
    .await
  {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Cue RPC 请求失败: {e}")),
  };

  let status = resp.status();
  let text = resp.text().await.unwrap_or_default();
  if status.as_u16() == 401 || status.as_u16() == 403 {
    return ProtocolOutcome::NeedsAuth(format!("Cue 登录已失效 (HTTP {})", status.as_u16()));
  }

  let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
  if !status.is_success() {
    let code = parsed
      .get("code")
      .and_then(|v| v.as_str())
      .unwrap_or("");
    let msg = parsed
      .get("message")
      .and_then(|v| v.as_str())
      .unwrap_or("");
    if code == "unauthenticated" || code == "permission_denied" {
      return ProtocolOutcome::NeedsAuth(if msg.is_empty() {
        format!("Cue 认证失效 ({code})")
      } else {
        format!("Cue 认证失效: {msg}")
      });
    }
    return ProtocolOutcome::FallbackWebView(if msg.is_empty() {
      format!("Cue RPC {service_method} 返回 HTTP {}", status.as_u16())
    } else {
      format!("Cue RPC {service_method}: {msg}")
    });
  }

  ProtocolOutcome::Ok(parsed)
}

#[cfg_attr(not(any(desktop, mobile)), allow(dead_code))]
pub async fn check_session(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<CueIdentity> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Cue 登录 Cookie".to_string());
  }
  let token = extract_cue_token(cookie_header);
  let client = match build_protocol_http_client(proxy_url, 20) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let data = match cue_rpc_post(
    &client,
    cookie_header,
    token.as_deref(),
    "user.v1.UserService/UserInfo",
    serde_json::json!({}),
  )
  .await
  {
    ProtocolOutcome::Ok(v) => v,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let user_id = data
    .get("userId")
    .or_else(|| data.get("user_id"))
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty());
  let Some(user_id) = user_id else {
    return ProtocolOutcome::NeedsAuth("Cue 用户登录态无效".to_string());
  };

  let email = data
    .get("email")
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_lowercase())
    .filter(|s| s.contains('@'));
  let name = data
    .get("displayname")
    .or_else(|| data.get("nickname"))
    .or_else(|| data.get("firstname"))
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty());
  let avatar = data
    .get("avatar")
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_string())
    .filter(|s| s.starts_with("http://") || s.starts_with("https://") || s.starts_with("data:"));

  let trace = std::env::var("MAAM_CUE_TRACE").as_deref() == Ok("1");
  let credits_val = match cue_rpc_post(
    &client,
    cookie_header,
    token.as_deref(),
    "user.v1.UserService/GetAvailableCredits",
    serde_json::json!({}),
  )
  .await
  {
    ProtocolOutcome::Ok(v) => Some(v),
    _ => None,
  };
  let free_quota_val = if credits_val.is_none() {
    match cue_rpc_post(
      &client,
      cookie_header,
      token.as_deref(),
      "user.v1.UserService/GetFreeQuota",
      serde_json::json!({}),
    )
    .await
    {
      ProtocolOutcome::Ok(v) => Some(v),
      _ => None,
    }
  } else {
    None
  };
  if trace {
    eprintln!("[cue-trace] UserInfo={data}");
    if let Some(ref cv) = credits_val {
      eprintln!("[cue-trace] GetAvailableCredits={cv}");
    }
    if let Some(ref fq) = free_quota_val {
      eprintln!("[cue-trace] GetFreeQuota={fq}");
    }
  }

  let (quota_text, quota_percent, quota_detail) =
    build_cue_quota(&data, credits_val.as_ref(), free_quota_val.as_ref());

  ProtocolOutcome::Ok(CueIdentity {
    user_id,
    email,
    name,
    avatar,
    quota_text,
    quota_percent,
    quota_detail,
  })
}

fn json_num(val: &Value, keys: &[&str]) -> Option<f64> {
  for k in keys {
    if let Some(v) = val.get(*k) {
      if let Some(n) = v.as_f64() {
        return Some(n);
      }
      if let Some(s) = v.as_str() {
        if let Ok(n) = s.trim().parse::<f64>() {
          return Some(n);
        }
      }
    }
  }
  None
}

fn build_cue_quota(
  user_info: &Value,
  credits: Option<&Value>,
  free_quota: Option<&Value>,
) -> (Option<String>, Option<u8>, Option<QuotaDetail>) {
  let Some(c) = credits else {
    if let Some(fq) = free_quota {
      if let Some(left) = json_num(fq, &["leftQuota", "left_quota"]) {
        let left_i = left.max(0.0).round() as i64;
        let used_pct = if left_i <= 0 { Some(100) } else { None };
        let plan_value = if left_i <= 0 {
          "已用尽（剩余 0）".to_string()
        } else {
          format!("余 {left_i} 积分")
        };
        let detail = QuotaDetail {
          plan_label: "免费额度".to_string(),
          plan_value: plan_value.clone(),
          plan_subtext: Some(format!("剩余 {left_i}")),
          plan_used_percent: used_pct,
          extra_label: None,
          extra_value: None,
          extra_subtext: None,
          extra_used_percent: None,
        };
        return (Some(plan_value), if left_i <= 0 { Some(0) } else { None }, Some(detail));
      }
    }
    return (None, None, None);
  };
  let total = json_num(c, &["totalCredits", "total_credits"]);
  let refresh = json_num(c, &["refreshCredits", "refresh_credits"]);
  let max_refresh = json_num(c, &["maxRefreshCredits", "max_refresh_credits"]);
  let periodic = json_num(
    c,
    &[
      "periodicCredits",
      "periodic_credits",
      "proMonthlyCredits",
      "pro_monthly_credits",
    ],
  );
  let free = json_num(c, &["freeCredits", "free_credits"]);
  let addon = json_num(
    c,
    &[
      "addonCredits",
      "addon_credits",
      "eventCredits",
      "event_credits",
      "giftCardCredits",
      "gift_card_credits",
    ],
  );
  let refresh_interval = c
    .get("refreshInterval")
    .or_else(|| c.get("refresh_interval"))
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .trim();
  let membership = user_info
    .get("membershipVersion")
    .or_else(|| user_info.get("membership_version"))
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .trim();

  let cap_daily = max_refresh.unwrap_or(0.0).max(0.0);
  if cap_daily > 0.0 {
    let rem_daily = refresh.unwrap_or(0.0).max(0.0);
    let used_pct = (((cap_daily - rem_daily).max(0.0) / cap_daily) * 100.0)
      .round()
      .clamp(0.0, 100.0) as u8;
    let rem_pct = 100u8.saturating_sub(used_pct);
    let rem_i = rem_daily.round() as i64;
    let cap_i = cap_daily.round() as i64;
    let plan_label = if refresh_interval == "daily" {
      "每日积分".to_string()
    } else if !membership.is_empty() {
      format!("{} 积分", membership.to_ascii_uppercase())
    } else {
      "周期积分".to_string()
    };
    let extra_pool = total
      .map(|t| (t - rem_daily).max(0.0))
      .unwrap_or_else(|| {
        (free.unwrap_or(0.0) + periodic.unwrap_or(0.0) + addon.unwrap_or(0.0)).max(0.0)
      });
    let extra_i = extra_pool.round() as i64;
    let plan_value = if rem_i <= 0 {
      "已用尽（剩余 0）".to_string()
    } else {
      format!("{used_pct}%（剩余 {rem_i}）")
    };
    let (extra_label, extra_value, extra_used_percent) = if extra_i > 0 {
      (
        Some("额外积分".to_string()),
        Some(format!("余 {extra_i}")),
        None,
      )
    } else {
      (None, None, None)
    };
    let detail = QuotaDetail {
      plan_label,
      plan_value: plan_value.clone(),
      plan_subtext: Some(format!("余 {rem_i}/{cap_i} 积分")),
      plan_used_percent: Some(used_pct),
      extra_label,
      extra_value,
      extra_subtext: total.map(|t| format!("总可用 {} 积分", t.round() as i64)),
      extra_used_percent,
    };
    return (Some(plan_value), Some(rem_pct), Some(detail));
  }

  let rem_total = total
    .unwrap_or_else(|| free.unwrap_or(0.0) + periodic.unwrap_or(0.0) + addon.unwrap_or(0.0))
    .max(0.0);
  if total.is_none() && free.is_none() && periodic.is_none() && addon.is_none() {
    return (None, None, None);
  }
  let rem_i = rem_total.round() as i64;
  let plan_label = if !membership.is_empty() {
    format!("{} 积分", membership.to_ascii_uppercase())
  } else {
    "可用积分".to_string()
  };
  let (plan_value, used_pct, rem_pct) = if rem_i <= 0 {
    ("已用尽（剩余 0）".to_string(), Some(100), Some(0))
  } else {
    (format!("余 {rem_i} 积分"), None, None)
  };
  let detail = QuotaDetail {
    plan_label,
    plan_value: plan_value.clone(),
    plan_subtext: Some(format!("剩余 {rem_i} 积分")),
    plan_used_percent: used_pct,
    extra_label: None,
    extra_value: None,
    extra_subtext: None,
    extra_used_percent: None,
  };
  (Some(plan_value), rem_pct, Some(detail))
}

async fn resolve_session_uid(
  client: &reqwest::Client,
  cookie_header: &str,
  token: Option<&str>,
  bound_thread_url: Option<&str>,
) -> ProtocolOutcome<(String, String)> {
  if let Some(bound) = bound_thread_url.and_then(extract_session_uid_from_url) {
    let url = format!("{CUE_WEB_ORIGIN}/chat/{bound}");
    return ProtocolOutcome::Ok((bound, url));
  }

  let list_val = match cue_rpc_post(
    client,
    cookie_header,
    token,
    "agents.v1.AgentsService/ListAgentsV2",
    serde_json::json!({
      "agentsOffset": 0,
      "agentsLimit": 100,
      "channelsOffset": 0,
      "channelsLimit": 1
    }),
  )
  .await
  {
    ProtocolOutcome::Ok(v) => v,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let agents = list_val
    .get("agents")
    .and_then(|v| v.as_array())
    .cloned()
    .unwrap_or_default();
  let preferred = agents
    .iter()
    .find(|a| {
      a.get("isManus").and_then(|v| v.as_bool()).unwrap_or(false)
        && a
          .get("sessionUid")
          .and_then(|v| v.as_str())
          .map(|s| !s.trim().is_empty())
          .unwrap_or(false)
    })
    .or_else(|| {
      agents.iter().find(|a| {
        a.get("sessionUid")
          .and_then(|v| v.as_str())
          .map(|s| !s.trim().is_empty())
          .unwrap_or(false)
      })
    });

  if let Some(uid) = preferred
    .and_then(|a| a.get("sessionUid"))
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_string())
  {
    let url = format!("{CUE_WEB_ORIGIN}/chat/{uid}");
    return ProtocolOutcome::Ok((uid, url));
  }

  let init_val = match cue_rpc_post(
    client,
    cookie_header,
    token,
    "agents.v1.AgentsService/InitManusAgent",
    serde_json::json!({}),
  )
  .await
  {
    ProtocolOutcome::Ok(v) => v,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  if let Some(uid) = init_val
    .get("agent")
    .and_then(|a| a.get("sessionUid"))
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
  {
    let url = format!("{CUE_WEB_ORIGIN}/chat/{uid}");
    return ProtocolOutcome::Ok((uid, url));
  }

  ProtocolOutcome::FallbackWebView("Cue 未找到可用 Agent 会话".to_string())
}

#[derive(Debug, Default)]
pub(crate) struct CueStreamAccumulator {
  streams: BTreeMap<String, String>,
  active_order: Vec<String>,
  seen_deltas: HashSet<String>,
  seen_attachments: HashSet<String>,
  attachments: Vec<(String, Option<String>, Option<String>)>,
  expected_user_msg_id: Option<String>,
  user_msg_acked: bool,
  seen_running: bool,
  settled: bool,
  error_msg: Option<String>,
}

impl CueStreamAccumulator {
  pub fn push_frame(&mut self, json_payload: &Value, target_session_id: &str) -> bool {
    let Some(obj) = json_payload.as_object() else {
      return false;
    };
    if let Some(sid) = obj.get("sessionId").and_then(|v| v.as_str()) {
      if !sid.is_empty() && sid != target_session_id {
        return false;
      }
    }

    let top_type = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
    if top_type == "agent_error" {
      let msg = obj
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or("Cue Agent 返回错误")
        .trim()
        .to_string();
      if !msg.is_empty() {
        self.error_msg = Some(msg);
      }
      self.settled = true;
      return true;
    }

    if top_type != "event" {
      return false;
    }

    let Some(ev) = obj.get("event").and_then(|v| v.as_object()) else {
      return false;
    };
    let ev_type = ev.get("type").and_then(|v| v.as_str()).unwrap_or("");
    if ev_type == "eventsNotifyEventsAfter" {
      return false;
    }
    match ev_type {
      "chatDelta" => {
        let delta_id = ev.get("id").and_then(|v| v.as_str()).unwrap_or("");
        if !delta_id.is_empty() && !self.seen_deltas.insert(delta_id.to_string()) {
          return false;
        }
        let sender = ev.get("sender").and_then(|v| v.as_str()).unwrap_or("assistant");
        if sender != "assistant" {
          return false;
        }
        let target_id = ev
          .get("targetEventId")
          .and_then(|v| v.as_str())
          .unwrap_or("_default")
          .to_string();
        let chunk = ev
          .get("delta")
          .and_then(|d| d.get("content"))
          .and_then(|c| c.as_str())
          .unwrap_or("");
        if chunk.is_empty() {
          return false;
        }
        self.seen_running = true;
        if !self.streams.contains_key(&target_id) {
          self.active_order.push(target_id.clone());
        }
        self.streams.entry(target_id).or_default().push_str(chunk);
        true
      }
      "chat" => {
        let sender = ev.get("sender").and_then(|v| v.as_str()).unwrap_or("");
        if sender == "user" {
          let ev_id = ev.get("id").and_then(|v| v.as_str()).unwrap_or("");
          if self.expected_user_msg_id.as_deref() == Some(ev_id) && !ev_id.is_empty() {
            self.user_msg_acked = true;
          }
          return false;
        }
        if sender != "assistant" {
          return false;
        }
        if ev.get("noRender").and_then(|v| v.as_bool()).unwrap_or(false) {
          return false;
        }
        let msg_id = ev
          .get("id")
          .and_then(|v| v.as_str())
          .or_else(|| obj.get("id").and_then(|v| v.as_str()))
          .unwrap_or("_default")
          .to_string();
        let content = ev.get("content").and_then(|v| v.as_str()).unwrap_or("");
        let mut changed = false;
        if !content.is_empty() {
          self.seen_running = true;
          if !self.streams.contains_key(&msg_id) {
            self.active_order.push(msg_id.clone());
          }
          let entry = self.streams.entry(msg_id).or_default();
          if content != entry.as_str() {
            *entry = content.to_string();
            changed = true;
          }
        }
        if let Some(atts) = ev.get("attachments").and_then(|v| v.as_array()) {
          for att in atts {
            let url = att
              .get("publicUrl")
              .or_else(|| att.get("url"))
              .and_then(|v| v.as_str())
              .map(str::trim)
              .filter(|s| s.starts_with("http://") || s.starts_with("https://"));
            if let Some(u) = url {
              if self.seen_attachments.insert(u.to_string()) {
                let name = att
                  .get("filename")
                  .or_else(|| att.get("fileName"))
                  .or_else(|| att.get("name"))
                  .and_then(|v| v.as_str())
                  .map(str::trim)
                  .map(ToString::to_string);
                let mime = att
                  .get("mimeType")
                  .or_else(|| att.get("contentType"))
                  .and_then(|v| v.as_str())
                  .map(str::trim)
                  .map(ToString::to_string);
                self.attachments.push((u.to_string(), mime, name));
                changed = true;
              }
            }
          }
        }
        if let Some(err_type) = ev.get("errorType").and_then(|v| v.as_str()) {
          if !err_type.trim().is_empty() && self.error_msg.is_none() {
            self.error_msg = Some(format!("Cue 响应异常: {err_type}"));
          }
        }
        changed
      }
      "statusUpdate" => {
        let st = ev.get("agentStatus").and_then(|v| v.as_str()).unwrap_or("");
        if matches!(st, "running" | "thinking" | "working" | "pending") {
          self.seen_running = true;
          return false;
        }
        if matches!(
          st,
          "stopped" | "waiting" | "completed" | "done" | "idle" | "finished"
        ) {
          if self.seen_running
            || !self.streams.is_empty()
            || !self.attachments.is_empty()
          {
            self.settled = true;
            return true;
          }
          return false;
        }
        if st == "error" {
          let desc = ev
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("Cue 任务运行出错")
            .trim()
            .to_string();
          if !desc.is_empty() {
            self.error_msg = Some(desc);
          }
          self.settled = true;
          return true;
        }
        false
      }
      _ => false,
    }
  }

  pub fn combined_text(&self) -> String {
    let parts: Vec<&str> = self
      .active_order
      .iter()
      .filter_map(|id| self.streams.get(id))
      .map(|s| s.trim())
      .filter(|s| !s.is_empty())
      .collect();
    parts.join("\n\n")
  }
}

pub(crate) fn parse_socketio_event_payload(text: &str) -> Option<(&str, Value)> {
  let rest = text.strip_prefix("42")?;
  let json_start = rest.find('[')?;
  let arr = serde_json::from_str::<Vec<Value>>(&rest[json_start..]).ok()?;
  if arr.len() >= 2 {
    let ev_name = arr[0].as_str()?;
    let ev_box = match ev_name {
      "message" => ("message", arr[1].clone()),
      _ => return None,
    };
    return Some(ev_box);
  }
  None
}

pub async fn send_and_stream_reply(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  timezone: Option<&str>,
  prompt: &str,
  bound_thread_url: Option<&str>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Cue 登录 Cookie".to_string());
  }
  let token = extract_cue_token(cookie_header);
  let client = match build_protocol_http_client(proxy_url, 25) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };

  let (session_uid, thread_url) =
    match resolve_session_uid(&client, cookie_header, token.as_deref(), bound_thread_url).await {
      ProtocolOutcome::Ok(pair) => pair,
      ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
      ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
      ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
    };
  let trace = std::env::var("MAAM_CUE_TRACE").as_deref() == Ok("1");
  if trace {
    eprintln!("[cue-trace] session_uid={} thread_url={} token_len={}", session_uid, thread_url, token.as_deref().map_or(0, |s| s.len()));
  }

  let mut ws_url = url::Url::parse(CUE_WS_URL).unwrap();
  {
    let tz = timezone
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .unwrap_or("Asia/Shanghai");
    let mut q = ws_url.query_pairs_mut();
    q.append_pair("EIO", "4");
    q.append_pair("transport", "websocket");
    q.append_pair("locale", "zh-CN");
    q.append_pair("tz", tz);
    q.append_pair("clientType", "web");
    q.append_pair("x-product-name", "manus-agents");
    q.append_pair("branch", "");
    q.append_pair("maxSessionSubscriptions", "16");
    q.append_pair("sessionViewUpdates", "1");
  }

  let mut req = match ws_url.as_str().into_client_request() {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Cue WS 请求构造失败: {e}")),
  };
  {
    let headers = req.headers_mut();
    if let Ok(v) = HeaderValue::from_str(cookie_header) {
      headers.insert("Cookie", v);
    }
    headers.insert("Origin", HeaderValue::from_static(CUE_WEB_ORIGIN));
    headers.insert("User-Agent", HeaderValue::from_static(CUE_UA));
  }

  let tcp_stream = match crate::proxy_bridge::connect_proxied_tcp(proxy_url, "api.manus.im", 443).await
  {
    Ok(s) => s,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Cue WS 代理连接失败: {e}")),
  };

  let (mut ws, _) = match tokio::time::timeout(
    Duration::from_secs(15),
    tokio_tungstenite::client_async_tls(req, tcp_stream),
  )
  .await
  {
    Ok(Ok(pair)) => pair,
    Ok(Err(e)) => return ProtocolOutcome::FallbackWebView(format!("Cue WS 握手失败: {e}")),
    Err(_) => return ProtocolOutcome::FallbackWebView("Cue WS 握手超时".to_string()),
  };

  let open_deadline = Instant::now() + Duration::from_secs(10);
  loop {
    let rem = open_deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
      return ProtocolOutcome::FallbackWebView("Cue Engine.IO open 超时".to_string());
    }
    match tokio::time::timeout(rem, ws.next()).await {
      Ok(Some(Ok(Message::Text(t)))) => {
        if t.starts_with('0') {
          break;
        }
        if t == "2" {
          let _ = ws.send(Message::Text("3".into())).await;
        }
      }
      Ok(Some(Ok(Message::Ping(p)))) => {
        let _ = ws.send(Message::Pong(p)).await;
      }
      Ok(Some(Ok(_))) => continue,
      _ => return ProtocolOutcome::FallbackWebView("Cue Engine.IO open 读取失败".to_string()),
    }
  }

  let connect_pkt = if let Some(ref tok) = token {
    format!("40{}", serde_json::json!({ "token": tok }))
  } else {
    "40".to_string()
  };
  if ws.send(Message::Text(connect_pkt.into())).await.is_err() {
    return ProtocolOutcome::FallbackWebView("Cue Socket.IO CONNECT 发送失败".to_string());
  }

  let ack_deadline = Instant::now() + Duration::from_secs(10);
  loop {
    let rem = ack_deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
      return ProtocolOutcome::FallbackWebView("Cue Socket.IO CONNECT 确认超时".to_string());
    }
    match tokio::time::timeout(rem, ws.next()).await {
      Ok(Some(Ok(Message::Text(t)))) => {
        if t == "2" {
          let _ = ws.send(Message::Text("3".into())).await;
          continue;
        }
        if t.starts_with("40") {
          break;
        }
        if t.starts_with("44") {
          return ProtocolOutcome::NeedsAuth(format!("Cue Socket.IO 鉴权失败: {t}"));
        }
      }
      Ok(Some(Ok(Message::Ping(p)))) => {
        let _ = ws.send(Message::Pong(p)).await;
      }
      Ok(Some(Ok(_))) => continue,
      _ => return ProtocolOutcome::FallbackWebView("Cue Socket.IO CONNECT Ack 失败".to_string()),
    }
  }

  let join_pkt = serde_json::json!([
    "message",
    {
      "id": gen_cue_id22(),
      "type": "join_session",
      "sessionId": session_uid,
      "lastMessageId": "new_session",
      "version": 2,
      "timestamp": now_ms()
    }
  ]);
  if ws
    .send(Message::Text(format!("42{join_pkt}").into()))
    .await
    .is_err()
  {
    return ProtocolOutcome::FallbackWebView("Cue join_session 发送失败".to_string());
  }

  let msg_id = gen_cue_id22();
  let user_msg_pkt = serde_json::json!([
    "message",
    {
      "id": msg_id,
      "type": "user_message",
      "sessionId": session_uid,
      "timestamp": now_ms(),
      "agentVersion": "agent",
      "messageType": "text",
      "content": prompt
    }
  ]);
  if ws
    .send(Message::Text(format!("42{user_msg_pkt}").into()))
    .await
    .is_err()
  {
    return ProtocolOutcome::FallbackWebView("Cue user_message 发送失败".to_string());
  }

  let mut acc = CueStreamAccumulator {
    expected_user_msg_id: Some(msg_id),
    ..CueStreamAccumulator::default()
  };
  let total_deadline = Instant::now() + Duration::from_secs(180);
  let mut settle_grace_deadline: Option<Instant> = None;
  let mut last_emitted = String::new();

  loop {
    let now = Instant::now();
    if now >= total_deadline {
      break;
    }
    let step_timeout = if let Some(grace) = settle_grace_deadline {
      if now >= grace {
        break;
      }
      grace.saturating_duration_since(now)
    } else {
      total_deadline.saturating_duration_since(now).min(Duration::from_secs(35))
    };

    match tokio::time::timeout(step_timeout, ws.next()).await {
      Ok(Some(Ok(Message::Text(t)))) => {
        if trace {
          eprintln!("[cue-trace] ws-in: {}", &t[..t.len().min(500)]);
        }
        if t == "2" {
          let _ = ws.send(Message::Text("3".into())).await;
          continue;
        }
        if let Some(("message", payload)) = parse_socketio_event_payload(&t) {
          let changed = acc.push_frame(&payload, &session_uid);
          if changed {
            let cur = acc.combined_text();
            if !cur.is_empty() && cur != last_emitted {
              last_emitted = cur.clone();
              if let Some(ref tx) = progress_tx {
                let _ = tx.send(cur);
              }
            }
          }
          if acc.settled && settle_grace_deadline.is_none() {
            let cur = acc.combined_text();
            if cur.is_empty() && acc.attachments.is_empty() {
              settle_grace_deadline = Some(Instant::now() + Duration::from_millis(800));
            } else {
              settle_grace_deadline = Some(Instant::now() + Duration::from_millis(250));
            }
          }
        }
      }
      Ok(Some(Ok(Message::Ping(p)))) => {
        let _ = ws.send(Message::Pong(p)).await;
      }
      Ok(Some(Ok(Message::Close(_)))) | Ok(None) => break,
      Ok(Some(Ok(_))) => continue,
      Ok(Some(Err(_))) => break,
      Err(_) => {
        if settle_grace_deadline.is_some() || !acc.combined_text().is_empty() {
          break;
        }
      }
    }
  }

  let _ = ws.close(None).await;

  let text = acc.combined_text();
  if text.is_empty() && acc.attachments.is_empty() {
    if let Some(err) = acc.error_msg {
      return ProtocolOutcome::FallbackWebView(err);
    }
    eprintln!(
      "[cue-ws] empty reply for session={} user_acked={} seen_running={} settled={}",
      session_uid, acc.user_msg_acked, acc.seen_running, acc.settled
    );
    return ProtocolOutcome::FallbackWebView("Cue 未返回有效回复".to_string());
  }

  let mut media: Vec<GroupMediaAttachment> = Vec::new();
  for (url, mime, name) in acc.attachments {
    let lower_mime = mime.as_deref().unwrap_or("").to_ascii_lowercase();
    let lower_url = url.to_ascii_lowercase();
    let kind = if lower_mime.starts_with("video/")
      || lower_url.ends_with(".mp4")
      || lower_url.ends_with(".webm")
      || lower_url.ends_with(".mov")
    {
      "video"
    } else if lower_mime.starts_with("audio/")
      || lower_url.ends_with(".mp3")
      || lower_url.ends_with(".wav")
      || lower_url.ends_with(".m4a")
    {
      "audio"
    } else {
      "image"
    };
    let final_url = if kind == "image" {
      fetch_media_as_data_url(
        &client,
        cookie_header,
        &url,
        mime.as_deref().unwrap_or("image/png"),
        4 * 1024 * 1024,
      )
      .await
      .unwrap_or_else(|| url.clone())
    } else {
      url.clone()
    };
    media.push(GroupMediaAttachment {
      kind: kind.to_string(),
      url: final_url,
      mime_type: mime,
      name,
    });
  }
  let md_media = extract_markdown_media(&text);
  for item in md_media {
    let dup = media.iter().any(|m| m.url == item.url);
    if !dup {
      media.push(item);
    }
  }

  ProtocolOutcome::Ok(ProtocolReply {
    text,
    media,
    thread_url: Some(thread_url),
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn extracts_session_id_cookie_and_uid_from_url() {
    assert_eq!(
      extract_cue_token("foo=1; cue_session_id=tok_cue%3D1; bar=2").as_deref(),
      Some("tok_cue=1")
    );
    assert_eq!(
      extract_cue_token("foo=1; session_id=tok_abc123; bar=2").as_deref(),
      Some("tok_abc123")
    );
    assert_eq!(
      extract_cue_callback_token(
        "cue://oauth/desktop-callback?token=tok_xyz&nonce=n123",
        Some("n123")
      )
      .unwrap(),
      "tok_xyz"
    );
    assert!(
      extract_cue_callback_token("cue://oauth/desktop-callback?token=tok_xyz&nonce=wrong", Some("n123")).is_err()
    );
    assert_eq!(
      extract_cue_token_from_input("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def").as_deref(),
      Some("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def")
    );
    assert_eq!(
      extract_session_uid_from_url("https://cue.im/chat/sess_987").as_deref(),
      Some("sess_987")
    );
    assert_eq!(
      extract_session_uid_from_url("sess_987").as_deref(),
      Some("sess_987")
    );
  }

  #[test]
  fn parses_socketio_message_and_accumulates_deltas() {
    let delta_pkt = r#"42["message",{"type":"event","sessionId":"s1","event":{"type":"chatDelta","id":"d1","targetEventId":"m1","sender":"assistant","delta":{"content":"Hello"}}}]"#;
    let (_, val1) = parse_socketio_event_payload(delta_pkt).unwrap();
    let delta_pkt2 = r#"42["message",{"type":"event","sessionId":"s1","event":{"type":"chatDelta","id":"d2","targetEventId":"m1","sender":"assistant","delta":{"content":" Cue"}}}]"#;
    let (_, val2) = parse_socketio_event_payload(delta_pkt2).unwrap();
    let done_pkt = r#"42["message",{"type":"event","sessionId":"s1","event":{"type":"statusUpdate","agentStatus":"stopped"}}]"#;
    let (_, val3) = parse_socketio_event_payload(done_pkt).unwrap();

    let mut acc = CueStreamAccumulator::default();
    assert!(acc.push_frame(&val1, "s1"));
    assert!(!acc.push_frame(&val1, "s1")); // deduplicated delta id
    assert!(acc.push_frame(&val2, "s1"));
    assert_eq!(acc.combined_text(), "Hello Cue");
    assert!(acc.push_frame(&val3, "s1"));
    assert!(acc.settled);
  }
}
