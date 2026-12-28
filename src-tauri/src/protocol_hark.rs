use crate::protocol_client::{
  build_protocol_http_client, classify_auth_status, classify_http_send_error,
  classify_http_status_after_send, fetch_media_as_data_url, AuthStatusClass,
  DirectUploadAttachment, ProtocolOutcome, ProtocolReply, ProtocolSendError,
};
use crate::storage::{DirectApprovalOption, DirectApprovalRequest, GroupMediaAttachment, QuotaDetail};
use base64::Engine as _;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const HARK_API_BASE: &str = "https://app.hark.com/api";

#[derive(Debug, Clone)]
pub struct HarkAccountStatus {
  pub email: Option<String>,
  pub name: Option<String>,
  pub quota_text: Option<String>,
  pub quota_percent: Option<u8>,
  pub quota_detail: Option<QuotaDetail>,
}

#[derive(Debug, Clone, Default)]
struct HarkMsgState {
  id: String,
  role: String,
  content: String,
  is_streaming: bool,
  job_status: String,
  error: Option<String>,
  artifacts: Vec<Value>,
  pending_approval: Option<DirectApprovalRequest>,
  /// 本地首次见到该消息的顺序（从 1 起）。服务端不保证多段回复的
  /// 到达顺序与 id 顺序一致，合并多段时按它排序；预轮询失败时也靠它
  /// 区分本轮回复与上一轮旧消息（防串话，上游 v0.9.2）。
  first_seen_order: u64,
}

/// 为 id 分配首次见到顺序：已存在且 >0 时保持原值（快照重放/upsert
/// 不改序），否则取现有最大值 +1（空表从 1 起，饱和不溢出）。
fn allocate_hark_seen_order(messages: &HashMap<String, HarkMsgState>, id: &str) -> u64 {
  if let Some(existing) = messages.get(id) {
    if existing.first_seen_order > 0 {
      return existing.first_seen_order;
    }
  }
  messages
    .values()
    .map(|m| m.first_seen_order)
    .max()
    .unwrap_or(0)
    .saturating_add(1)
}

fn hark_headers(cookie_header: &str) -> reqwest::header::HeaderMap {
  let mut h = reqwest::header::HeaderMap::new();
  if let Ok(v) = reqwest::header::HeaderValue::from_str(cookie_header) {
    h.insert(reqwest::header::COOKIE, v);
  }
  h.insert(
    reqwest::header::ORIGIN,
    reqwest::header::HeaderValue::from_static("https://app.hark.com"),
  );
  h.insert(
    reqwest::header::REFERER,
    reqwest::header::HeaderValue::from_static("https://app.hark.com/"),
  );
  h.insert(
    reqwest::header::ACCEPT,
    reqwest::header::HeaderValue::from_static("application/json"),
  );
  h
}

/// WAF 拦截统一文案：查节点，不是重登。
fn hark_waf_blocked_message(what: &str) -> String {
  format!("Hark {what}被风控拦截(403)，请检查代理节点后重试；登录态未清除")
}

/// 401/403 分类（上游 v0.9.14）：401 恒登出；403 且 body 是
/// HTML/WAF 页改判 Blocked（查节点）；403 JSON/空/未知保持登出。
/// 返回 None 表示不是鉴权类状态，调用方走原路径。调用方只在
/// 401/403 时读 body 传进来，成功路径不额外消费响应。
fn hark_auth_outcome<T>(status: u16, body: &str, what: &str) -> Option<ProtocolOutcome<T>> {
  match classify_auth_status(status, body)? {
    AuthStatusClass::WafBlocked => {
      Some(ProtocolOutcome::Blocked(hark_waf_blocked_message(what)))
    }
    AuthStatusClass::NeedsAuth => {
      Some(ProtocolOutcome::NeedsAuth("Hark 登录已过期".to_string()))
    }
  }
}

pub async fn check_session(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<bool> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Hark 登录 Cookie".to_string());
  }
  let Ok(client) = build_protocol_http_client(proxy_url, 15) else {
    return ProtocolOutcome::FallbackWebView("初始化协议客户端失败".to_string());
  };
  let resp = match client
    .get(format!("{HARK_API_BASE}/auth/get-session"))
    .headers(hark_headers(cookie_header))
    .send()
    .await
  {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Hark 会话检查请求失败: {e}")),
  };
  let status = resp.status().as_u16();
  let Ok(text) = resp.text().await else {
    return ProtocolOutcome::FallbackWebView("读取 Hark 会话响应失败".to_string());
  };
  if let Some(outcome) = hark_auth_outcome(status, &text, "会话检查") {
    return outcome;
  }
  if !(200..300).contains(&status) {
    return ProtocolOutcome::FallbackWebView(format!(
      "Hark 会话检查返回 HTTP {status}，请检查代理节点或稍后重试"
    ));
  }
  let trimmed = text.trim();
  if trimmed == "null" || trimmed.is_empty() {
    return ProtocolOutcome::NeedsAuth("Hark 未登录".to_string());
  }
  if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
    if v.get("user").is_some() || v.get("session").is_some() {
      return ProtocolOutcome::Ok(true);
    }
  }
  ProtocolOutcome::NeedsAuth("Hark 会话无效".to_string())
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
  let y = y - if m <= 2 { 1 } else { 0 };
  let era = if y >= 0 { y } else { y - 399 } / 400;
  let yoe = y - era * 400;
  let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  era * 146097 + doe - 719468
}

fn parse_iso8601_utc_secs(raw: &str) -> Option<i64> {
  let s = raw.trim();
  if s.len() < 16 {
    return None;
  }
  let y: i64 = s.get(0..4)?.parse().ok()?;
  let m: i64 = s.get(5..7)?.parse().ok()?;
  let d: i64 = s.get(8..10)?.parse().ok()?;
  let hh: i64 = s.get(11..13)?.parse().ok()?;
  let mm: i64 = s.get(14..16)?.parse().ok()?;
  let ss: i64 = s
    .get(17..19)
    .and_then(|v| if v.bytes().all(|b| b.is_ascii_digit()) { v.parse().ok() } else { None })
    .unwrap_or(0);
  if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
    return None;
  }
  let mut secs = days_from_civil(y, m, d) * 86400 + hh * 3600 + mm * 60 + ss;
  let tz_part = s.get(19..).unwrap_or("");
  if let Some(sign_pos) = tz_part.find(['+', '-']) {
    let tz = &tz_part[sign_pos..];
    let sign: i64 = if tz.starts_with('+') { 1 } else { -1 };
    let digits: String = tz[1..].chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 4 {
      let th: i64 = digits[0..2].parse().ok()?;
      let tm: i64 = digits[2..4].parse().ok()?;
      secs -= sign * (th * 3600 + tm * 60);
    }
  }
  Some(secs)
}

fn format_hark_reset_iso(iso: Option<&str>) -> Option<String> {
  let raw = iso.map(str::trim).filter(|s| !s.is_empty())?;
  let target_secs = parse_iso8601_utc_secs(raw)?;
  let now_secs = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs() as i64)
    .unwrap_or(0);
  let diff = target_secs - now_secs;
  if diff <= 60 {
    return Some("即将重置".to_string());
  }
  let mins = (diff + 59) / 60;
  if mins < 60 {
    return Some(format!("约 {mins} 分钟后重置"));
  }
  let hours = mins / 60;
  if hours < 24 {
    let rem_m = mins % 60;
    return if rem_m == 0 {
      Some(format!("约 {hours} 小时后重置"))
    } else {
      Some(format!("约 {hours}小时{rem_m}分 后重置"))
    };
  }
  let days = (hours + 11) / 24;
  Some(format!("约 {days} 天后重置"))
}

fn json_f64(v: &Value, keys: &[&str]) -> Option<f64> {
  for k in keys {
    if let Some(n) = v.get(*k).and_then(|x| x.as_f64()) {
      return Some(n);
    }
  }
  None
}

fn parse_hark_billing_summary(node: &Value) -> Option<(Option<String>, Option<u8>, QuotaDetail)> {
  let meters = node
    .get("meters")
    .and_then(|m| m.get("harkTokens").or(Some(m)))
    .or_else(|| node.get("harkTokens"))
    .or_else(|| {
      if node.get("dailyLimit").is_some() || node.get("poolLimit").is_some() {
        Some(node)
      } else {
        None
      }
    });

  if let Some(m) = meters {
    let daily_limit = m.get("dailyLimit").and_then(|v| v.as_f64()).filter(|v| *v > 0.0);
    let daily_used = m.get("dailyUsed").and_then(|v| v.as_f64());
    let pool_limit = m.get("poolLimit").and_then(|v| v.as_f64()).filter(|v| *v > 0.0);
    let pool_used = m.get("poolUsed").and_then(|v| v.as_f64());
    if daily_limit.and(daily_used).is_some() || pool_limit.and(pool_used).is_some() {
      let raw_plan = node
        .get("plan")
        .and_then(|p| p.get("name"))
        .or_else(|| node.get("planName"))
        .or_else(|| node.get("plan"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
      let short_plan = if raw_plan.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("hark ")) {
        raw_plan[5..].trim()
      } else {
        raw_plan
      };
      let daily_pct = daily_limit.zip(daily_used).map(|(lim, used)| {
        ((used / lim) * 100.0).round().clamp(0.0, 100.0) as u8
      });
      let monthly_pct = pool_limit.zip(pool_used).map(|(lim, used)| {
        ((used / lim) * 100.0).round().clamp(0.0, 100.0) as u8
      });
      if let Some(dp) = daily_pct {
        let plan_label = if short_plan.is_empty() {
          "每日上限".to_string()
        } else {
          format!("{short_plan} · 每日")
        };
        let plan_value = format!("已使用 {dp}%");
        let rem = 100u8.saturating_sub(dp);
        let detail = QuotaDetail {
          plan_label,
          plan_value: plan_value.clone(),
          plan_subtext: format_hark_reset_iso(m.get("dailyResetsAt").and_then(|v| v.as_str())),
          plan_used_percent: Some(dp),
          extra_label: monthly_pct.map(|_| "每月上限".to_string()),
          extra_value: monthly_pct.map(|mp| format!("已使用 {mp}%")),
          extra_subtext: monthly_pct
            .and_then(|_| format_hark_reset_iso(m.get("poolResetsAt").and_then(|v| v.as_str()))),
          extra_used_percent: monthly_pct,
        };
        return Some((Some(plan_value), Some(rem), detail));
      }
      if let Some(mp) = monthly_pct {
        let plan_label = if short_plan.is_empty() {
          "每月上限".to_string()
        } else {
          format!("{short_plan} · 每月")
        };
        let plan_value = format!("已使用 {mp}%");
        let rem = 100u8.saturating_sub(mp);
        let detail = QuotaDetail {
          plan_label,
          plan_value: plan_value.clone(),
          plan_subtext: format_hark_reset_iso(m.get("poolResetsAt").and_then(|v| v.as_str())),
          plan_used_percent: Some(mp),
          extra_label: None,
          extra_value: None,
          extra_subtext: None,
          extra_used_percent: None,
        };
        return Some((Some(plan_value), Some(rem), detail));
      }
    }
  }

  let u = node
    .get("usage")
    .or_else(|| node.get("billing"))
    .or_else(|| node.get("credits"))
    .or_else(|| node.get("subscription"))
    .unwrap_or(node);
  let rem = json_f64(
    u,
    &[
      "remaining",
      "remaining_credits",
      "remainingCredits",
      "credits_remaining",
      "creditsRemaining",
      "balance",
      "creditBalance",
      "left",
    ],
  );
  let tot = json_f64(
    u,
    &["total", "limit", "total_credits", "totalCredits", "max", "allowance"],
  );
  let used = json_f64(u, &["used", "used_credits", "usedCredits", "consumed"]);
  if rem.is_some() || used.is_some() {
    let plan_name = u
      .get("plan_name")
      .or_else(|| u.get("planName"))
      .or_else(|| u.get("plan"))
      .or_else(|| node.get("plan_name"))
      .or_else(|| node.get("planName"))
      .or_else(|| node.get("plan"))
      .or_else(|| node.get("tier"))
      .or_else(|| u.get("name"))
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .unwrap_or("Hark 额度");
    let mut used_pct = None;
    let mut rem_pct = None;
    let mut plan_val = String::new();
    if let Some(t) = tot.filter(|t| *t > 0.0) {
      let actual_used = used.unwrap_or_else(|| (t - rem.unwrap_or(0.0)).max(0.0));
      let up = ((actual_used / t) * 100.0).round().clamp(0.0, 100.0) as u8;
      used_pct = Some(up);
      rem_pct = Some(100u8.saturating_sub(up));
      plan_val = format!("已使用 {up}%");
    } else if let Some(r) = rem {
      plan_val = format!("剩余 {}", r.round() as i64);
    }
    let detail = QuotaDetail {
      plan_label: plan_name.to_string(),
      plan_value: if plan_val.is_empty() {
        plan_name.to_string()
      } else {
        plan_val.clone()
      },
      plan_subtext: format_hark_reset_iso(
        u.get("resets_at")
          .or_else(|| u.get("resetsAt"))
          .and_then(|v| v.as_str()),
      ),
      plan_used_percent: used_pct,
      extra_label: None,
      extra_value: None,
      extra_subtext: None,
      extra_used_percent: None,
    };
    return Some((Some(detail.plan_value.clone()), rem_pct, detail));
  }
  None
}

pub async fn fetch_account_status(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<HarkAccountStatus> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Hark 登录 Cookie".to_string());
  }
  let Ok(client) = build_protocol_http_client(proxy_url, 15) else {
    return ProtocolOutcome::FallbackWebView("初始化协议客户端失败".to_string());
  };
  let sess_resp = match client
    .get(format!("{HARK_API_BASE}/auth/get-session"))
    .headers(hark_headers(cookie_header))
    .send()
    .await
  {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("请求 Hark 会话失败: {e}")),
  };
  let sess_status = sess_resp.status().as_u16();
  let sess_text = sess_resp.text().await.unwrap_or_default();
  if let Some(outcome) = hark_auth_outcome(sess_status, &sess_text, "会话检查") {
    return outcome;
  }
  if !(200..300).contains(&sess_status) {
    return ProtocolOutcome::FallbackWebView(format!(
      "Hark 会话检查返回 HTTP {sess_status}，请检查代理节点或稍后重试"
    ));
  }
  let trimmed = sess_text.trim();
  if trimmed == "null" || trimmed.is_empty() {
    return ProtocolOutcome::NeedsAuth("Hark 未登录".to_string());
  }
  let Ok(sess_val) = serde_json::from_str::<Value>(trimmed) else {
    return ProtocolOutcome::NeedsAuth("Hark 会话无效".to_string());
  };
  if sess_val.get("user").is_none() && sess_val.get("session").is_none() {
    return ProtocolOutcome::NeedsAuth("Hark 会话无效".to_string());
  }
  let mut email = sess_val
    .get("user")
    .and_then(|u| u.get("email"))
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_ascii_lowercase())
    .filter(|s| s.contains('@'));
  let mut name = sess_val
    .get("user")
    .and_then(|u| u.get("name"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);

  let (mut quota_text, mut quota_percent, mut quota_detail) = (None, None, None);
  if let Ok(bill_resp) = client
    .get(format!("{HARK_API_BASE}/billing/summary"))
    .headers(hark_headers(cookie_header))
    .send()
    .await
  {
    let code = bill_resp.status().as_u16();
    let bill_success = bill_resp.status().is_success();
    if code == 401 || code == 403 {
      let bill_text = bill_resp.text().await.unwrap_or_default();
      if let Some(outcome) = hark_auth_outcome(code, &bill_text, "额度查询") {
        return outcome;
      }
      return ProtocolOutcome::NeedsAuth("Hark 登录已过期".to_string());
    }
    if bill_success {
      if let Ok(bill_val) = bill_resp.json::<Value>().await {
        if let Some((qt, qp, qd)) = parse_hark_billing_summary(&bill_val) {
          quota_text = qt;
          quota_percent = qp;
          quota_detail = Some(qd);
        }
      }
    }
  }

  if email.is_none() {
    if let Ok(prof_resp) = client
      .get(format!("{HARK_API_BASE}/profile"))
      .headers(hark_headers(cookie_header))
      .send()
      .await
    {
      if prof_resp.status().is_success() {
        if let Ok(prof_val) = prof_resp.json::<Value>().await {
          email = prof_val
            .get("email")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s.contains('@'));
          if name.is_none() {
            name = prof_val
              .get("name")
              .and_then(|v| v.as_str())
              .map(str::trim)
              .filter(|s| !s.is_empty())
              .map(ToString::to_string);
          }
        }
      }
    }
  }

  ProtocolOutcome::Ok(HarkAccountStatus {
    email,
    name,
    quota_text,
    quota_percent,
    quota_detail,
  })
}

fn hark_approval_str_field<'a>(
  obj: &'a serde_json::Map<String, Value>,
  keys: &[&str],
) -> Option<&'a str> {
  keys
    .iter()
    .find_map(|k| obj.get(*k).and_then(|v| v.as_str()))
    .map(str::trim)
    .filter(|s| !s.is_empty())
}

fn is_negative_hark_choice(text: &str) -> bool {
  let low = text.to_ascii_lowercase();
  low.contains("deny")
    || low.contains("reject")
    || low.contains("decline")
    || low.contains("block")
    || low.contains("cancel")
    || low.contains("never")
    || text.contains("拒绝")
    || text.contains("不允许")
    || text.contains("不批准")
    || text.contains("禁止")
    || text.contains("取消")
}

/// display_hint 成套收集（上游 v0.9.12）：displayHint 之外带上
/// tool_name/action_type/approval_type 等标识（请求对象与外层
/// dispatch 对象都看），高危词表才能命中只出现在类型/工具名里
/// 的 credential/vault/envelope/checkout 类操作。cardFill 本身
/// 就是填卡/填充信封，显式标注 fill_envelope。
fn hark_approval_hint(
  req_obj: &serde_json::Map<String, Value>,
  parent: &serde_json::Map<String, Value>,
) -> Option<String> {
  let mut parts: Vec<String> = Vec::new();
  let mut push = |val: Option<&str>| {
    if let Some(v) = val.map(str::trim).filter(|s| !s.is_empty()) {
      if !parts.iter().any(|p| p == v) {
        parts.push(v.to_string());
      }
    }
  };
  for obj in [req_obj, parent] {
    for key in [
      "displayHint",
      "display_hint",
      "approvalType",
      "approval_type",
      "toolName",
      "tool_name",
      "actionType",
      "action_type",
    ] {
      push(obj.get(key).and_then(|v| v.as_str()));
    }
  }
  // type/kind 只认请求对象自身的，避免把外层帧类型误当操作类型。
  for key in ["type", "kind"] {
    push(req_obj.get(key).and_then(|v| v.as_str()));
  }
  if req_obj.get("cardFill").is_some() || req_obj.get("card_fill").is_some() {
    push(Some("card_fill"));
    push(Some("fill_envelope"));
  }
  if parts.is_empty() {
    None
  } else {
    Some(parts.join(" "))
  }
}

/// 单个 choice 条目解析（上游 v0.9.12 放宽）：字符串即 label+decision
/// 原样回传；对象则 decision 值认 value/decision/id/kind/type/
/// action/name/key，文案认 label/text/title。解析不出返回 None。
fn parse_hark_choice(ch: &Value) -> Option<DirectApprovalOption> {
  if ch.get("disabled").and_then(|v| v.as_bool()) == Some(true) {
    return None;
  }
  if let Some(s) = ch.as_str().map(str::trim).filter(|s| !s.is_empty()) {
    return Some(DirectApprovalOption {
      label: s.to_string(),
      decision: s.to_string(),
      destructive: is_negative_hark_choice(s),
    });
  }
  let decision = [
    "value", "decision", "id", "kind", "type", "action", "name", "key",
  ]
  .iter()
  .find_map(|k| ch.get(k).and_then(|v| v.as_str()))
  .map(str::trim)
  .filter(|s| !s.is_empty())?;
  let label = ["label", "text", "title", "displayLabel", "display_label"]
    .iter()
    .find_map(|k| ch.get(k).and_then(|v| v.as_str()))
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or(decision);
  let destructive = is_negative_hark_choice(decision)
    || is_negative_hark_choice(label)
    || ["destructive", "is_destructive", "isDestructive", "dangerous"]
      .iter()
      .any(|k| ch.get(k).and_then(|v| v.as_bool()) == Some(true));
  Some(DirectApprovalOption {
    label: label.to_string(),
    decision: decision.to_string(),
    destructive,
  })
}

fn extract_hark_pending_approval_inner(
  val: &Value,
  cid: &str,
  ignored_request_ids: &HashSet<String>,
  parent_dispatch_id: Option<&str>,
  depth: u8,
) -> Option<DirectApprovalRequest> {
  if depth > 8 {
    return None;
  }
  match val {
    Value::Object(map) => {
      let own_dispatch = map
        .get("dispatchId")
        .or_else(|| map.get("dispatch_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(parent_dispatch_id);

      let obj_status = map
        .get("status")
        .and_then(|v| v.as_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
      let terminal = matches!(
        obj_status.as_str(),
        "completed" | "cancelled" | "canceled" | "failed" | "resolved" | "approved" | "denied" | "rejected" | "expired" | "dismissed" | "skipped" | "ignored" | "stale"
      );

      if !terminal
        && map
          .get("userInputResolution")
          .is_none_or(|v| v.is_null())
      {
        if let Some(req_obj) = map.get("userInputRequest").and_then(|v| v.as_object()) {
          let request_id = req_obj
            .get("requestId")
            .or_else(|| req_obj.get("id"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("")
            .to_string();
          if !request_id.is_empty() && !ignored_request_ids.contains(&request_id) {
            let dispatch_id = own_dispatch
              .or_else(|| {
                req_obj
                  .get("dispatchId")
                  .and_then(|v| v.as_str())
                  .map(str::trim)
                  .filter(|s| !s.is_empty())
              })
              .map(ToString::to_string);
            let display_hint = hark_approval_hint(req_obj, map);
            let summary = hark_approval_str_field(
              req_obj,
              &["prompt", "title", "summary", "description", "message"],
            )
            .unwrap_or("Hark 请求授权确认")
            .to_string();

            // 选项容器多别名，取第一个能解析出选项的；cardFill
            // 候选是真实解析到的填充选项。都解析不到就保持空——
            // 绝不伪造 approve/deny，空选项前端提示切回网页端、
            // 自动审批跳过。
            let mut options: Vec<DirectApprovalOption> = Vec::new();
            for key in ["choices", "options", "decisionOptions", "decision_options"] {
              let Some(choices) = req_obj.get(key).and_then(|v| v.as_array()) else {
                continue;
              };
              let mut parsed: Vec<DirectApprovalOption> = Vec::new();
              for ch in choices {
                if let Some(opt) = parse_hark_choice(ch) {
                  if !parsed.iter().any(|o| o.decision == opt.decision) {
                    parsed.push(opt);
                  }
                }
              }
              if !parsed.is_empty() {
                options = parsed;
                break;
              }
            }
            if options.is_empty() {
              if let Some(cand_arr) = req_obj
                .get("cardFill")
                .or_else(|| req_obj.get("card_fill"))
                .and_then(|c| c.get("candidates"))
                .and_then(|v| v.as_array())
              {
                if let Some(first_id) = cand_arr
                  .first()
                  .and_then(|c| {
                    c.get("secretId")
                      .or_else(|| c.get("secret_id"))
                      .or_else(|| c.get("id"))
                  })
                  .and_then(|v| v.as_str())
                  .map(str::trim)
                  .filter(|s| !s.is_empty())
                {
                  options.push(DirectApprovalOption {
                    label: "允许填充".to_string(),
                    decision: serde_json::json!({ "approved": true, "secretId": first_id }).to_string(),
                    destructive: false,
                  });
                  options.push(DirectApprovalOption {
                    label: "拒绝".to_string(),
                    decision: serde_json::json!({ "approved": false }).to_string(),
                    destructive: true,
                  });
                }
              }
            }

            return Some(DirectApprovalRequest {
              provider: "hark".to_string(),
              approval_id: request_id,
              conversation_id: if cid.is_empty() { None } else { Some(cid.to_string()) },
              dispatch_id,
              display_hint,
              message_revision: None,
              allow_always_scope: None,
              summary,
              options,
            });
          }
        }
      }

      for v in map.values() {
        if let Some(found) =
          extract_hark_pending_approval_inner(v, cid, ignored_request_ids, own_dispatch, depth + 1)
        {
          return Some(found);
        }
      }
      None
    }
    Value::Array(arr) => {
      for item in arr {
        if let Some(found) = extract_hark_pending_approval_inner(
          item,
          cid,
          ignored_request_ids,
          parent_dispatch_id,
          depth + 1,
        ) {
          return Some(found);
        }
      }
      None
    }
    _ => None,
  }
}

fn extract_hark_pending_approval(
  val: &Value,
  cid: &str,
  ignored_request_ids: &HashSet<String>,
) -> Option<DirectApprovalRequest> {
  extract_hark_pending_approval_inner(val, cid, ignored_request_ids, None, 0)
}

fn upsert_hark_approval_state(
  messages: &mut HashMap<String, HarkMsgState>,
  req: DirectApprovalRequest,
) {
  let id = format!("hark-approval-{}", req.approval_id);
  let first_seen_order = allocate_hark_seen_order(messages, &id);
  messages.insert(
    id.clone(),
    HarkMsgState {
      id,
      role: "assistant".to_string(),
      content: String::new(),
      is_streaming: false,
      job_status: "requires_approval".to_string(),
      error: None,
      artifacts: Vec::new(),
      pending_approval: Some(req),
      first_seen_order,
    },
  );
}

#[cfg(test)]
fn apply_hark_frame_val(parsed: &Value, messages: &mut HashMap<String, HarkMsgState>) {
  let empty = HashSet::new();
  apply_hark_frame_val_with_ctx(parsed, "", &empty, messages);
}

fn apply_hark_frame_val_with_ctx(
  parsed: &Value,
  cid: &str,
  ignored_request_ids: &HashSet<String>,
  messages: &mut HashMap<String, HarkMsgState>,
) {
  let kind = parsed.get("type").and_then(|v| v.as_str()).unwrap_or("");
  if kind == "snapshot" {
    let data = parsed.get("data").unwrap_or(parsed);
    if let Some(arr) = data.get("messages").and_then(|v| v.as_array()) {
      for m in arr {
        upsert_hark_msg_with_ctx(None, m, cid, ignored_request_ids, messages);
      }
    } else if let Some(obj) = data.get("messages").and_then(|v| v.as_object()) {
      for (id, m) in obj {
        upsert_hark_msg_with_ctx(Some(id.as_str()), m, cid, ignored_request_ids, messages);
      }
    }
    for extra_key in ["windows", "asks"] {
      if let Some(extra) = data.get(extra_key) {
        if let Some(req) = extract_hark_pending_approval(extra, cid, ignored_request_ids) {
          upsert_hark_approval_state(messages, req);
        }
      }
    }
  } else if kind == "patches" {
    let patches = parsed
      .get("data")
      .and_then(|v| v.as_array())
      .or_else(|| parsed.get("patches").and_then(|v| v.as_array()));
    if let Some(arr) = patches {
      for p in arr {
        let op = p.get("op").and_then(|v| v.as_str()).unwrap_or("");
        match op {
          "entry_add" | "message_add" => {
            if let Some(req) = extract_hark_pending_approval(p, cid, ignored_request_ids) {
              upsert_hark_approval_state(messages, req);
            }
            let entry_kind = p.get("entry").and_then(|v| v.as_str()).unwrap_or("message");
            if entry_kind != "message" {
              let kind_low = entry_kind.to_ascii_lowercase();
              if (kind_low.contains("approval")
                || kind_low.contains("permission")
                || kind_low.contains("confirm")
                || kind_low.contains("consent")
                || kind_low.contains("authorize"))
                && !messages
                  .values()
                  .any(|m| m.pending_approval.is_some())
              {
                let id = p
                  .get("id")
                  .or_else(|| p.get("entryId"))
                  .and_then(|v| v.as_str())
                  .unwrap_or("hark-approval-prompt")
                  .to_string();
                let first_seen_order = allocate_hark_seen_order(messages, &id);
                messages.insert(
                  id.clone(),
                  HarkMsgState {
                    id,
                    role: "assistant".to_string(),
                    content: String::new(),
                    is_streaming: false,
                    job_status: "requires_approval".to_string(),
                    error: Some("Hark 当前操作需要授权或交互确认，请切回「网页端」处理".to_string()),
                    artifacts: Vec::new(),
                    pending_approval: None,
                    first_seen_order,
                  },
                );
              }
              continue;
            }
            let id = p.get("id").or_else(|| p.get("messageId")).and_then(|v| v.as_str());
            if let Some(m) = p.get("value").or_else(|| p.get("message")) {
              upsert_hark_msg_with_ctx(id, m, cid, ignored_request_ids, messages);
            }
          }
          "message_update" => {
            let id = p.get("id").or_else(|| p.get("messageId")).and_then(|v| v.as_str()).unwrap_or("");
            let fields = p.get("fields").unwrap_or(p);
            let extracted_approval = extract_hark_pending_approval(fields, cid, ignored_request_ids);
            if let Some(existing) = messages.get_mut(id) {
              if let Some(c) = fields
                .get("content")
                .or_else(|| fields.get("text"))
                .or_else(|| fields.get("message"))
                .and_then(|v| v.as_str())
              {
                existing.content = c.to_string();
              }
              if let Some(delta) = fields.get("delta").and_then(|v| v.as_str()) {
                existing.content.push_str(delta);
              }
              if let Some(s) = fields.get("isStreaming").and_then(|v| v.as_bool()) {
                existing.is_streaming = s;
              }
              if let Some(js) = fields.get("jobStatus").and_then(|v| v.as_str()) {
                existing.job_status = js.to_string();
              }
              if let Some(err) = fields.get("error").and_then(|v| v.as_str()) {
                existing.error = Some(err.to_string());
              }
              if let Some(arts) = fields.get("artifacts").and_then(|v| v.as_array()) {
                existing.artifacts = arts.clone();
              }
              if let Some(req) = extracted_approval {
                existing.pending_approval = Some(req);
              }
            } else if let Some(req) = extracted_approval {
              upsert_hark_approval_state(messages, req);
            }
          }
          "panel_add" | "panel_update" | "tool_use_add" | "tool_use_update" => {
            if let Some(req) = extract_hark_pending_approval(p, cid, ignored_request_ids) {
              upsert_hark_approval_state(messages, req);
            } else {
              let resolved_status = p
                .get("fields")
                .and_then(|f| f.get("status"))
                .or_else(|| p.get("status"))
                .and_then(|v| v.as_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
              let has_res = p
                .get("fields")
                .and_then(|f| f.get("userInputResolution"))
                .or_else(|| p.get("userInputResolution"))
                .is_some_and(|v| !v.is_null());
              if has_res
                || matches!(
                  resolved_status.as_str(),
                  "resolved" | "approved" | "denied" | "cancelled" | "completed"
                )
              {
                let did = p
                  .get("dispatchId")
                  .or_else(|| p.get("fields").and_then(|f| f.get("dispatchId")))
                  .and_then(|v| v.as_str());
                let rid = p
                  .get("requestId")
                  .or_else(|| p.get("fields").and_then(|f| f.get("requestId")))
                  .and_then(|v| v.as_str());
                // 审批已解决/取消：只清 pending_approval，保留已生成正文；
                // 仅空正文的审批占位消息才整条删除（上游 v0.9.0）。
                let mut to_remove = Vec::new();
                for (k, m) in messages.iter_mut() {
                  let Some(ref pa) = m.pending_approval else {
                    continue;
                  };
                  let match_req = rid.is_some_and(|r| pa.approval_id == r);
                  let match_disp = did.is_some_and(|d| pa.dispatch_id.as_deref() == Some(d));
                  if match_req || match_disp {
                    if k.starts_with("hark-approval-") && m.content.trim().is_empty() {
                      to_remove.push(k.clone());
                    } else {
                      m.pending_approval = None;
                    }
                  }
                }
                for k in to_remove {
                  messages.remove(&k);
                }
              }
            }
          }
          _ => {}
        }
      }
    }
  }
}

#[cfg(test)]
fn apply_hark_frame(raw_frame: &str, messages: &mut HashMap<String, HarkMsgState>) {
  let Ok(parsed) = serde_json::from_str::<Value>(raw_frame) else {
    return;
  };
  apply_hark_frame_val(&parsed, messages);
}

fn apply_hark_frame_with_ctx(
  raw_frame: &str,
  cid: &str,
  ignored_request_ids: &HashSet<String>,
  messages: &mut HashMap<String, HarkMsgState>,
) {
  let Ok(parsed) = serde_json::from_str::<Value>(raw_frame) else {
    return;
  };
  apply_hark_frame_val_with_ctx(&parsed, cid, ignored_request_ids, messages);
}

fn upsert_hark_msg_with_ctx(
  fallback_id: Option<&str>,
  m: &Value,
  cid: &str,
  ignored_request_ids: &HashSet<String>,
  messages: &mut HashMap<String, HarkMsgState>,
) {
  let Some(id) = m.get("id").and_then(|v| v.as_str()).or(fallback_id) else {
    return;
  };
  let role = m.get("role").and_then(|v| v.as_str()).unwrap_or("").to_string();
  let content = m
    .get("content")
    .or_else(|| m.get("text"))
    .or_else(|| m.get("message"))
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .to_string();
  let is_streaming = m.get("isStreaming").and_then(|v| v.as_bool()).unwrap_or(false);
  let job_status = m.get("jobStatus").and_then(|v| v.as_str()).unwrap_or("").to_string();
  let error = m.get("error").and_then(|v| v.as_str()).map(ToString::to_string);
  let artifacts = m
    .get("artifacts")
    .and_then(|v| v.as_array())
    .cloned()
    .unwrap_or_default();
  let pending_approval = extract_hark_pending_approval(m, cid, ignored_request_ids);
  let first_seen_order = allocate_hark_seen_order(messages, id);
  messages.insert(
    id.to_string(),
    HarkMsgState {
      id: id.to_string(),
      role,
      content,
      is_streaming,
      job_status,
      error,
      artifacts,
      pending_approval,
      first_seen_order,
    },
  );
}

fn classify_media_kind(mime: Option<&str>, name_or_url: &str) -> &'static str {
  let lower = name_or_url.to_ascii_lowercase();
  if let Some(m) = mime {
    let ml = m.to_ascii_lowercase();
    if ml.starts_with("image/") {
      return "image";
    }
    if ml.starts_with("video/") {
      return "video";
    }
  }
  if lower.ends_with(".png")
    || lower.ends_with(".jpg")
    || lower.ends_with(".jpeg")
    || lower.ends_with(".webp")
    || lower.ends_with(".gif")
  {
    "image"
  } else if lower.ends_with(".mp4") || lower.ends_with(".webm") || lower.ends_with(".mov") {
    "video"
  } else {
    "file"
  }
}

pub fn parse_hark_cid_from_thread_url(raw: &str) -> Option<String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return None;
  }
  if let Ok(u) = url::Url::parse(trimmed) {
    if let Some(cid) = u
      .query_pairs()
      .find(|(k, _)| k == "cid" || k == "conversationId")
      .map(|(_, v)| v.trim().to_string())
      .filter(|s| !s.is_empty())
    {
      return Some(cid);
    }
    if let Some(mut segs) = u.path_segments() {
      while let Some(seg) = segs.next() {
        if matches!(seg, "chat" | "c" | "conversations") {
          if let Some(id) = segs.next().map(str::trim).filter(|s| !s.is_empty()) {
            if id != "main" && id != "new" {
              return Some(id.to_string());
            }
          }
        }
      }
    }
    return None;
  }
  if !trimmed.contains('/') && !trimmed.contains(' ') {
    return Some(trimmed.to_string());
  }
  None
}

async fn fetch_main_hark_conversation(
  client: &reqwest::Client,
  cookie_header: &str,
  tz: &str,
) -> ProtocolOutcome<String> {
  let main_resp = match client
    .get(format!("{HARK_API_BASE}/conversations/main"))
    .query(&[("timezone", tz)])
    .headers(hark_headers(cookie_header))
    .send()
    .await
  {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Hark 获取主会话失败: {e}")),
  };
  let main_status = main_resp.status().as_u16();
  let main_success = main_resp.status().is_success();
  if main_status == 401 || main_status == 403 {
    let main_text = main_resp.text().await.unwrap_or_default();
    if let Some(outcome) = hark_auth_outcome(main_status, &main_text, "获取主会话") {
      return outcome;
    }
    return ProtocolOutcome::NeedsAuth("Hark 登录已过期".to_string());
  }
  if !main_success {
    return ProtocolOutcome::FallbackWebView(format!(
      "Hark 主会话返回 HTTP {main_status}"
    ));
  }
  let Ok(main_json) = main_resp.json::<Value>().await else {
    return ProtocolOutcome::FallbackWebView("Hark 主会话 JSON 解析失败".to_string());
  };
  let Some(cid) = main_json
    .get("conversationId")
    .or_else(|| main_json.get("id"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
  else {
    return ProtocolOutcome::FallbackWebView("Hark 主会话缺少 conversationId".to_string());
  };
  ProtocolOutcome::Ok(cid.to_string())
}

async fn upload_hark_attachments(
  client: &reqwest::Client,
  cookie_header: &str,
  cid: &str,
  attachments: &[DirectUploadAttachment],
) -> Result<Vec<Value>, String> {
  let mut out = Vec::with_capacity(attachments.len());
  for att in attachments {
    let raw_bytes = base64::engine::general_purpose::STANDARD
      .decode(att.data_base64.trim())
      .map_err(|e| format!("解码附件「{}」失败: {e}", att.name))?;
    let byte_len = raw_bytes.len() as u64;
    let mime = if att.mime_type.trim().is_empty() {
      "application/octet-stream"
    } else {
      att.mime_type.trim()
    };
    let presign_resp = client
      .post(format!("{HARK_API_BASE}/files/upload/{cid}/presign"))
      .headers(hark_headers(cookie_header))
      .json(&serde_json::json!({
        "filename": att.name,
        "content_type": mime,
        "size": byte_len,
      }))
      .send()
      .await
      .map_err(|e| format!("Hark 申请上传签名失败: {e}"))?;
    let p_status = presign_resp.status().as_u16();
    let p_success = presign_resp.status().is_success();
    if p_status == 401 || p_status == 403 {
      let p_text = presign_resp.text().await.unwrap_or_default();
      return Err(match classify_auth_status(p_status, &p_text) {
        Some(AuthStatusClass::WafBlocked) => {
          format!("WAF_BLOCKED:{}", hark_waf_blocked_message("申请上传签名"))
        }
        _ => "NEEDS_AUTH:Hark 登录已过期".to_string(),
      });
    }
    if !p_success {
      return Err(format!("Hark 上传签名返回 HTTP {p_status}"));
    }
    let pj = presign_resp
      .json::<Value>()
      .await
      .map_err(|e| format!("Hark 上传签名 JSON 无效: {e}"))?;
    let upload_url = pj
      .get("upload_url")
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .ok_or_else(|| "Hark 预签名缺少 upload_url".to_string())?;
    let attachment_id = pj
      .get("attachment_id")
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .ok_or_else(|| "Hark 预签名缺少 attachment_id".to_string())?;
    let s3_key = pj
      .get("s3_key")
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .ok_or_else(|| "Hark 预签名缺少 s3_key".to_string())?;
    let path = pj
      .get("path")
      .and_then(|v| v.as_str())
      .unwrap_or("");
    let put_ct = pj
      .get("content_type")
      .and_then(|v| v.as_str())
      .filter(|s| !s.trim().is_empty())
      .unwrap_or(mime);

    let put_resp = client
      .put(upload_url)
      .header(reqwest::header::CONTENT_TYPE, put_ct)
      .body(raw_bytes)
      .send()
      .await
      .map_err(|e| format!("Hark S3 文件直传失败: {e}"))?;
    if !put_resp.status().is_success() {
      return Err(format!("Hark S3 上传返回 HTTP {}", put_resp.status().as_u16()));
    }

    let fin_resp = client
      .post(format!("{HARK_API_BASE}/files/{cid}/{attachment_id}/finalize"))
      .headers(hark_headers(cookie_header))
      .json(&serde_json::json!({
        "s3_key": s3_key,
        "path": path,
      }))
      .send()
      .await
      .map_err(|e| format!("Hark 上传确认失败: {e}"))?;
    if !fin_resp.status().is_success() {
      return Err(format!("Hark 上传确认返回 HTTP {}", fin_resp.status().as_u16()));
    }
    let fj = fin_resp.json::<Value>().await.unwrap_or(Value::Null);
    out.push(serde_json::json!({
      "attachment_id": fj.get("attachment_id").and_then(|v| v.as_str()).unwrap_or(attachment_id),
      "name": fj.get("name").and_then(|v| v.as_str()).unwrap_or(att.name.as_str()),
      "media_type": fj.get("media_type").and_then(|v| v.as_str()).unwrap_or(put_ct),
      "size": fj.get("size").and_then(|v| v.as_u64()).unwrap_or(byte_len),
      "path": fj.get("path").and_then(|v| v.as_str()).unwrap_or(path),
      "s3_key": fj.get("s3_key").and_then(|v| v.as_str()).unwrap_or(s3_key),
      "kind": "file",
    }));
  }
  Ok(out)
}

/// 发送前（预轮询/审批预轮询）poll 错误转 outcome：登录失效
/// NeedsAuth，WAF 拦截 Blocked 终止本轮（提问/决定确认未发，
/// 不回退网页、不清登录态）。
fn hark_pre_send_poll_outcome(err: &str) -> ProtocolOutcome<ProtocolReply> {
  if let Some(rest) = err.strip_prefix("WAF_BLOCKED:") {
    ProtocolOutcome::Blocked(rest.to_string())
  } else {
    let msg = err.strip_prefix("NEEDS_AUTH:").unwrap_or(err).to_string();
    ProtocolOutcome::NeedsAuth(msg)
  }
}

/// 单次 sync/poll。401 恒登录失效、403 JSON/空/未知同理，必须
/// 立刻上抛 NEEDS_AUTH（绝不能当普通轮询失败吞掉后超时误报
/// 「已发送待确认」）；403 HTML/WAF 页上抛 WAF_BLOCKED（查节点，
/// 上游 v0.9.14），调用方按发送前/后分别终止本轮；其他非 2xx、
/// 网络错误、JSON 解析失败都只是这一轮没拿到数据，返回 Ok(None)
/// 让调用方按原节奏重试/继续（上游 v0.9.2）。
async fn poll_hark_once(
  client: &reqwest::Client,
  cookie_header: &str,
  cid: &str,
  manager_id: &str,
) -> Result<Option<Value>, String> {
  let resp = match client
    .get(format!("{HARK_API_BASE}/sync/poll"))
    .query(&[
      ("conversationId", cid),
      ("manager", manager_id),
      ("v", "2"),
      ("mode", "in_tab"),
      ("dial", "initial"),
      ("first", "1"),
    ])
    .headers(hark_headers(cookie_header))
    .send()
    .await
  {
    Ok(r) => r,
    Err(_) => return Ok(None),
  };
  let status = resp.status().as_u16();
  let success = resp.status().is_success();
  if status == 401 || status == 403 {
    let body = resp.text().await.unwrap_or_default();
    return Err(match classify_auth_status(status, &body) {
      Some(AuthStatusClass::WafBlocked) => {
        format!("WAF_BLOCKED:{}", hark_waf_blocked_message("轮询"))
      }
      _ => "NEEDS_AUTH:Hark 登录已过期".to_string(),
    });
  }
  if !success {
    return Ok(None);
  }
  Ok(resp.json::<Value>().await.ok())
}

/// Complete 后还需连续多少轮「无变化」才真正收尾（防截断）：短回复
/// 在发送后 15 秒内最容易是工具调用前的过渡句，后续段落还没到，
/// 要求更长的稳定期；其余情况 3 轮即可（上游 v0.9.2）。
fn hark_required_settled_polls(text: &str, media_len: usize, elapsed: Duration) -> usize {
  if text.chars().count() <= 80 && media_len == 0 && elapsed < Duration::from_secs(15) {
    7
  } else {
    3
  }
}

async fn poll_hark_reply(
  client: &reqwest::Client,
  cookie_header: &str,
  cid: &str,
  manager_id: &str,
  before_ids: &HashSet<String>,
  mut messages: HashMap<String, HarkMsgState>,
  ignored_request_ids: &HashSet<String>,
  pre_texts: Option<HashMap<String, String>>,
  expected_response_id: Option<&str>,
  pre_poll_ok: bool,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  // 不变式：只在提问已被服务端接受（messages/send 2xx）、或审批决定
  // 已被接受后调用。所以轮询超时/任务报错一律是「已发送待确认」，
  // 绝不能回退网页把整轮重发一遍。
  let mut last_emitted = String::new();
  let mut saw_change = pre_texts.is_none();
  let started_at = Instant::now();
  let hard_deadline = started_at + Duration::from_secs(240);
  let mut idle_deadline = started_at + Duration::from_secs(90);
  // 防截断稳定计数：Complete 不立即返回，正文长度或媒体数一变就清零，
  // 连续稳定达到要求轮数才收尾（多段回复的后续段可能晚几轮才到）。
  let mut settled_polls = 0usize;
  let mut prev_media_len = 0usize;

  while Instant::now() < idle_deadline && Instant::now() < hard_deadline {
    match poll_hark_once(client, cookie_header, cid, manager_id).await {
      Err(e) => {
        // 提问已被服务端接受：WAF 拦轮询立刻终止本轮标待确认
        // （不清登录态/额度、不无限重试到超时），回复可能已在
        // 服务端，靠同步回复/前往查看；真登出仍 NeedsAuth。
        if let Some(rest) = e.strip_prefix("WAF_BLOCKED:") {
          return ProtocolOutcome::SentUnconfirmed {
            partial_text: last_emitted.clone(),
            thread_url: Some(format!("https://app.hark.com/chat/{cid}")),
            reason: rest.to_string(),
          };
        }
        let msg = e.strip_prefix("NEEDS_AUTH:").unwrap_or(&e).to_string();
        return ProtocolOutcome::NeedsAuth(msg);
      }
      Ok(Some(poll_json)) => {
        if let Some(frames) = poll_json.get("frames").and_then(|v| v.as_array()) {
          for fr in frames {
            if let Some(raw_str) = fr.as_str() {
              apply_hark_frame_with_ctx(raw_str, cid, ignored_request_ids, &mut messages);
            } else if fr.is_object() {
              apply_hark_frame_val_with_ctx(fr, cid, ignored_request_ids, &mut messages);
            }
          }
        }
      }
      Ok(None) => {}
    }

    let prev_emitted_len = last_emitted.len();
    let allow_unchanged = started_at.elapsed() >= Duration::from_secs(15);
    let guard = pre_texts
      .as_ref()
      .map(|pt| (pt, &mut saw_change, allow_unchanged));
    match evaluate_hark_poll_state_inner(
      &messages,
      before_ids,
      &mut last_emitted,
      &progress_tx,
      &mut idle_deadline,
      hard_deadline,
      guard,
      expected_response_id,
      pre_poll_ok,
    ) {
      Some(HarkPollDecision::NeedsApproval(partial_text, approval)) => {
        return ProtocolOutcome::NeedsApproval {
          partial_text,
          thread_url: Some(format!("https://app.hark.com/chat/{cid}")),
          approval,
        };
      }
      Some(HarkPollDecision::Error(msg)) => {
        return ProtocolOutcome::SentUnconfirmed {
          partial_text: last_emitted.clone(),
          thread_url: Some(format!("https://app.hark.com/chat/{cid}")),
          reason: msg,
        };
      }
      Some(HarkPollDecision::Complete(text, artifacts)) => {
        if last_emitted.len() != prev_emitted_len || artifacts.len() != prev_media_len {
          settled_polls = 0;
        } else {
          settled_polls += 1;
        }
        prev_media_len = artifacts.len();
        if settled_polls
          >= hark_required_settled_polls(&text, artifacts.len(), started_at.elapsed())
        {
          let mut media = Vec::new();
          for art in &artifacts {
            let raw_url = art
              .get("downloadUrl")
              .and_then(|v| v.as_str())
              .unwrap_or("");
            if raw_url.is_empty() {
              continue;
            }
            let full_url = if raw_url.starts_with("http") {
              raw_url.to_string()
            } else {
              format!("https://app.hark.com{raw_url}")
            };
            let mime = art
              .get("mimeType")
              .and_then(|v| v.as_str())
              .map(ToString::to_string);
            let name = art
              .get("name")
              .or_else(|| art.get("path"))
              .and_then(|v| v.as_str())
              .map(ToString::to_string);
            let kind = classify_media_kind(mime.as_deref(), name.as_deref().unwrap_or(&full_url));
            let resolved_url = if kind == "image" {
              fetch_media_as_data_url(
                client,
                cookie_header,
                &full_url,
                mime.as_deref().unwrap_or("image/png"),
                4 * 1024 * 1024,
              )
              .await
              .unwrap_or(full_url)
            } else {
              full_url
            };
            media.push(GroupMediaAttachment {
              kind: kind.to_string(),
              url: resolved_url,
              mime_type: mime,
              name,
            });
          }
          return ProtocolOutcome::Ok(ProtocolReply {
            text,
            media,
            thread_url: Some(format!("https://app.hark.com/chat/{cid}")),
          });
        }
        // 尚未稳定：继续轮询，等可能迟到的后续段落/媒体。
      }
      None => {
        settled_polls = 0;
      }
    }

    let sleep_ms = if !last_emitted.is_empty() { 300 } else { 450 };
    tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
  }

  ProtocolOutcome::SentUnconfirmed {
    partial_text: last_emitted,
    thread_url: Some(format!("https://app.hark.com/chat/{cid}")),
    reason: "Hark 协议拉取回复超时".to_string(),
  }
}

pub async fn send_and_poll_reply(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  timezone: Option<&str>,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  bound_thread_url: Option<&str>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Hark 登录 Cookie".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 60) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let tz = timezone.filter(|s| !s.trim().is_empty()).unwrap_or("Asia/Shanghai");

  let bound_cid = bound_thread_url.and_then(parse_hark_cid_from_thread_url);
  let mut cid = if let Some(ref c) = bound_cid {
    c.clone()
  } else {
    match fetch_main_hark_conversation(&client, cookie_header, tz).await {
      ProtocolOutcome::Ok(c) => c,
      ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
      ProtocolOutcome::Blocked(m) => return ProtocolOutcome::Blocked(m),
      ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
      // 取主会话在提问发出之前，实际不会待确认；保底回退。
      ProtocolOutcome::SentUnconfirmed { reason, .. } => {
        return ProtocolOutcome::FallbackWebView(reason)
      }
      ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
    }
  };

  let mut messages: HashMap<String, HarkMsgState> = HashMap::new();
  let mut before_ids: HashSet<String> = HashSet::new();
  let ignored_ids = HashSet::new();
  let manager_id = Uuid::new_v4().hyphenated().to_string();

  // 发送前预轮询（最多 2 次）：拿到历史快照才能把旧消息记进
  // before_ids。两次都失败时 pre_poll_ok=false，轮询阶段改靠
  // responseMessageId + first_seen_order 认本轮回复，防旧回复串话。
  // 预轮询就 401/403 说明登录已失效，提问还没发，直接 NeedsAuth。
  let mut pre_poll_ok = false;
  for _ in 0..2 {
    match poll_hark_once(&client, cookie_header, &cid, &manager_id).await {
      Err(e) => return hark_pre_send_poll_outcome(&e),
      Ok(Some(pre_json)) => {
        if let Some(frames) = pre_json.get("frames").and_then(|v| v.as_array()) {
          for fr in frames {
            if let Some(raw_str) = fr.as_str() {
              apply_hark_frame_with_ctx(raw_str, &cid, &ignored_ids, &mut messages);
            } else if fr.is_object() {
              apply_hark_frame_val_with_ctx(fr, &cid, &ignored_ids, &mut messages);
            }
          }
        }
        for id in messages.keys() {
          before_ids.insert(id.clone());
        }
        pre_poll_ok = true;
        break;
      }
      Ok(None) => {}
    }
  }

  let mut used_bound = bound_cid.is_some();
  let mut response_message_id = Uuid::new_v4().hyphenated().to_string();
  let mut send_ok = false;
  let mut last_send_err: Option<ProtocolSendError> = None;

  for attempt in 0..2 {
    if attempt > 0 {
      if !used_bound {
        break;
      }
      cid = match fetch_main_hark_conversation(&client, cookie_header, tz).await {
        ProtocolOutcome::Ok(c) => c,
        ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
        ProtocolOutcome::Blocked(m) => return ProtocolOutcome::Blocked(m),
        ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
        // 同上：绑定会话被 4xx 明确拒绝后才走到这里，提问确认没发。
        ProtocolOutcome::SentUnconfirmed { reason, .. } => {
          return ProtocolOutcome::FallbackWebView(reason)
        }
        ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
      };
      used_bound = false;
      response_message_id = Uuid::new_v4().hyphenated().to_string();
      // 换到主会话：绑定会话的历史快照/before_ids 全部作废，重新
      // 预轮询一次主会话；失败则 pre_poll_ok=false，靠新的
      // responseMessageId + first_seen_order 认本轮回复。
      messages.clear();
      before_ids.clear();
      pre_poll_ok = false;
      match poll_hark_once(&client, cookie_header, &cid, &manager_id).await {
        Err(e) => return hark_pre_send_poll_outcome(&e),
        Ok(Some(pre_json)) => {
          if let Some(frames) = pre_json.get("frames").and_then(|v| v.as_array()) {
            for fr in frames {
              if let Some(raw_str) = fr.as_str() {
                apply_hark_frame_with_ctx(raw_str, &cid, &ignored_ids, &mut messages);
              } else if fr.is_object() {
                apply_hark_frame_val_with_ctx(fr, &cid, &ignored_ids, &mut messages);
              }
            }
          }
          for id in messages.keys() {
            before_ids.insert(id.clone());
          }
          pre_poll_ok = true;
        }
        Ok(None) => {}
      }
    }

    let uploaded_atts = if attachments.is_empty() {
      Vec::new()
    } else {
      match upload_hark_attachments(&client, cookie_header, &cid, attachments).await {
        Ok(list) => list,
        Err(e) => {
          if let Some(rest) = e.strip_prefix("NEEDS_AUTH:") {
            return ProtocolOutcome::NeedsAuth(rest.to_string());
          }
          if let Some(rest) = e.strip_prefix("WAF_BLOCKED:") {
            return ProtocolOutcome::Blocked(rest.to_string());
          }
          return ProtocolOutcome::FallbackWebView(e);
        }
      }
    };

    let idempotency_key = Uuid::new_v4().hyphenated().to_string();
    let mut send_body = serde_json::json!({
      "timezone": tz,
      "conversationId": cid,
      "message": prompt,
      "idempotencyKey": idempotency_key,
      "responseMessageId": response_message_id,
    });
    if !uploaded_atts.is_empty() {
      send_body["attachments"] = Value::Array(uploaded_atts);
    }

    let send_resp = match client
      .post(format!("{HARK_API_BASE}/messages/send"))
      .query(&[("cid", cid.as_str())])
      .headers(hark_headers(cookie_header))
      .json(&send_body)
      .send()
      .await
    {
      Ok(r) => r,
      Err(e) => {
        // 连接阶段错误确认没发，可回退网页；超时/断连可能服务端已收下，
        // 标待确认，绝不自动重发（也不走下面绑定会话换主会话的重试）。
        return ProtocolOutcome::from_send_error(
          ProtocolSendError {
            certainty: classify_http_send_error(&e),
            message: format!("Hark 发送请求失败: {e}"),
          },
          String::new(),
          Some(format!("https://app.hark.com/chat/{cid}")),
        );
      }
    };
    let status = send_resp.status().as_u16();
    let send_success = send_resp.status().is_success();
    if status == 401 || status == 403 {
      // 服务端明确拒绝（提问未被接受）：WAF 页改判查节点终止
      // 本轮，不清登录态；JSON/空/未知保持登出。
      let send_text = send_resp.text().await.unwrap_or_default();
      if let Some(outcome) = hark_auth_outcome(status, &send_text, "发送") {
        return outcome;
      }
      return ProtocolOutcome::NeedsAuth("Hark 登录已过期".to_string());
    }
    if send_success {
      send_ok = true;
      break;
    }
    let body_snip: String = send_resp
      .text()
      .await
      .unwrap_or_default()
      .chars()
      .take(180)
      .collect();
    last_send_err = Some(ProtocolSendError {
      certainty: classify_http_status_after_send(status),
      message: if body_snip.is_empty() {
        format!("Hark 发送返回 HTTP {status}")
      } else {
        format!("Hark 发送返回 HTTP {status}: {body_snip}")
      },
    });
    // 只有绑定会话被 4xx 明确拒绝（确认没发）才换主会话重试一遍。
    if !(used_bound && matches!(status, 400 | 404 | 422)) {
      break;
    }
  }

  if !send_ok {
    return ProtocolOutcome::from_send_error(
      last_send_err
        .unwrap_or_else(|| ProtocolSendError::not_sent("Hark 发送失败".to_string())),
      String::new(),
      Some(format!("https://app.hark.com/chat/{cid}")),
    );
  }

  poll_hark_reply(
    &client,
    cookie_header,
    &cid,
    &manager_id,
    &before_ids,
    messages,
    &ignored_ids,
    None,
    Some(&response_message_id),
    pre_poll_ok,
    progress_tx,
  )
  .await
}

pub async fn resolve_approval_and_resume(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  conversation_id: &str,
  dispatch_id: &str,
  request_id: &str,
  decision_value: &str,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  resolve_approval_and_resume_with_ignored(
    proxy_url,
    cookie_header,
    conversation_id,
    dispatch_id,
    request_id,
    decision_value,
    progress_tx,
    &HashSet::new(),
  )
  .await
}

/// 上游 v0.9.5：extra_ignored_ids 传入外层已处理审批，续跑轮询
/// 不把旧审批又抛回来；提交 400/422 非否定决策时降级 allow/approve
/// 兜底（服务端明确拒绝才降级，传输错误仍按确定性落 SentUnconfirmed）。
#[allow(clippy::too_many_arguments)]
pub async fn resolve_approval_and_resume_with_ignored(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  conversation_id: &str,
  dispatch_id: &str,
  request_id: &str,
  decision_value: &str,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  extra_ignored_ids: &HashSet<String>,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Hark 登录 Cookie".to_string());
  }
  let cid = conversation_id.trim();
  if cid.is_empty() {
    return ProtocolOutcome::FallbackWebView("Hark 审批缺少会话 ID，请切回网页端处理".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 35) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };

  let mut ignored_ids: HashSet<String> = extra_ignored_ids.clone();
  if !request_id.trim().is_empty() {
    ignored_ids.insert(request_id.trim().to_string());
  }
  let mut messages: HashMap<String, HarkMsgState> = HashMap::new();
  let mut before_ids: HashSet<String> = HashSet::new();
  let mut pre_texts: HashMap<String, String> = HashMap::new();
  let mut latest_assistant_id: Option<String> = None;
  let manager_id = Uuid::new_v4().hyphenated().to_string();

  // 偏差（相对旧实现）：预轮询改走 poll_hark_once，401/403 在提交
  // 审批决定之前就返回 NeedsAuth，而不是等 tool-response 才暴露；
  // 决定尚未提交，用户重新登录后可安全重试审批。
  match poll_hark_once(&client, cookie_header, cid, &manager_id).await {
    Err(e) => return hark_pre_send_poll_outcome(&e),
    Ok(Some(pre_json)) => {
      if let Some(frames) = pre_json.get("frames").and_then(|v| v.as_array()) {
        for fr in frames {
          if let Some(raw_str) = fr.as_str() {
            apply_hark_frame_with_ctx(raw_str, cid, &ignored_ids, &mut messages);
          } else if fr.is_object() {
            apply_hark_frame_val_with_ctx(fr, cid, &ignored_ids, &mut messages);
          }
          if let Ok(val) = fr
            .as_str()
            .map(serde_json::from_str::<Value>)
            .transpose()
          {
            let v = val.as_ref().unwrap_or(fr);
            let kind = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
            if kind == "snapshot" {
              let data = v.get("data").unwrap_or(v);
              if let Some(arr) = data.get("messages").and_then(|m| m.as_array()) {
                for item in arr.iter().rev() {
                  if item.get("role").and_then(|r| r.as_str()) == Some("assistant") {
                    if let Some(id) = item.get("id").and_then(|x| x.as_str()) {
                      latest_assistant_id = Some(id.to_string());
                      break;
                    }
                  }
                }
              }
            } else if kind == "patches" {
              if let Some(arr) = v
                .get("data")
                .and_then(|x| x.as_array())
                .or_else(|| v.get("patches").and_then(|x| x.as_array()))
              {
                for p in arr {
                  let msg_val = p.get("value").or_else(|| p.get("message"));
                  if let Some(mv) = msg_val {
                    if mv.get("role").and_then(|r| r.as_str()) == Some("assistant") {
                      if let Some(id) = p
                        .get("id")
                        .or_else(|| p.get("messageId"))
                        .or_else(|| mv.get("id"))
                        .and_then(|x| x.as_str())
                      {
                        latest_assistant_id = Some(id.to_string());
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
      for (id, m) in &messages {
        if m.role.eq_ignore_ascii_case("assistant") {
          pre_texts.insert(id.clone(), m.content.clone());
        }
        let low = m.job_status.to_ascii_lowercase();
        let is_active = m.is_streaming
          || m.pending_approval.is_some()
          || matches!(
            low.as_str(),
            "running"
              | "pending"
              | "queued"
              | "generating"
              | "searching"
              | "processing"
              | "waiting_approval"
              | "requires_action"
              | "pending_approval"
              | "awaiting_confirmation"
              | "waiting_confirmation"
              | "approval_required"
              | "needs_approval"
              | "requires_approval"
          );
        let is_latest = latest_assistant_id.as_deref() == Some(id.as_str());
        if !is_active && !is_latest {
          before_ids.insert(id.clone());
        }
      }
    }
    Ok(None) => {}
  }

  let submit_decision = |value: String| {
    let client = client.clone();
    let cookie = cookie_header.to_string();
    let cid_owned = cid.to_string();
    let dispatch_owned = dispatch_id.to_string();
    let request_owned = request_id.to_string();
    async move {
      let body = serde_json::json!({
        "conversationId": cid_owned,
        "dispatchId": dispatch_owned,
        "requestId": request_owned,
        "type": "user_input",
        "value": value,
      });
      client
        .post(format!("{HARK_API_BASE}/messages/tool-response"))
        .headers(hark_headers(&cookie))
        .json(&body)
        .send()
        .await
    }
  };
  let mut resp = match submit_decision(decision_value.to_string()).await {
    Ok(r) => r,
    Err(e) => {
      return ProtocolOutcome::from_send_error(
        ProtocolSendError {
          certainty: classify_http_send_error(&e),
          message: format!("Hark 提交审批失败: {e}"),
        },
        String::new(),
        Some(format!("https://app.hark.com/chat/{cid}")),
      );
    }
  };
  // 400/422 = 服务端明确拒绝该决策词：非否定决策依次降级 allow、
  // approve 兜底。兜底请求的传输错误可能已达服务端，按确定性
  // 落 SentUnconfirmed，不吞错误冒充首发失败。
  if matches!(resp.status().as_u16(), 400 | 422) {
    let low = decision_value.trim().to_ascii_lowercase();
    let is_negative = ["deny", "reject", "cancel", "decline", "block", "never"]
      .iter()
      .any(|kw| low.contains(kw));
    if !is_negative {
      for fallback in ["allow", "approve"] {
        if low == fallback {
          continue;
        }
        match submit_decision(fallback.to_string()).await {
          Ok(r) => {
            let st = r.status().as_u16();
            resp = r;
            if (200..300).contains(&st) || matches!(st, 401 | 403 | 404 | 409 | 410) {
              break;
            }
          }
          Err(e) => {
            return ProtocolOutcome::from_send_error(
              ProtocolSendError {
                certainty: classify_http_send_error(&e),
                message: format!("Hark 审批兜底提交失败: {e}"),
              },
              String::new(),
              Some(format!("https://app.hark.com/chat/{cid}")),
            );
          }
        }
      }
    }
  }
  let status = resp.status().as_u16();
  let resp_success = resp.status().is_success();
  if status == 401 || status == 403 {
    // 决定被明确拒绝（未提交成功）：WAF 页改判查节点，不清
    // 登录态，用户换节点后可重试审批；其余保持登出。
    let resp_text = resp.text().await.unwrap_or_default();
    if let Some(outcome) = hark_auth_outcome(status, &resp_text, "提交审批") {
      return outcome;
    }
    return ProtocolOutcome::NeedsAuth("Hark 登录已过期".to_string());
  }
  // 404/409/410 = 审批已被服务端处理/取消，按已解决继续轮询，
  // 不能回退网页重发（上游 v0.9.0）。
  if !resp_success && !matches!(status, 404 | 409 | 410) {
    let snip: String = resp.text().await.unwrap_or_default().chars().take(160).collect();
    return ProtocolOutcome::from_send_error(
      ProtocolSendError {
        certainty: classify_http_status_after_send(status),
        message: if snip.is_empty() {
          format!("Hark 审批提交返回 HTTP {status}")
        } else {
          format!("Hark 审批提交返回 HTTP {status}: {snip}")
        },
      },
      String::new(),
      Some(format!("https://app.hark.com/chat/{cid}")),
    );
  }

  for m in messages.values_mut() {
    if m.pending_approval
      .as_ref()
      .is_some_and(|pa| ignored_ids.contains(&pa.approval_id))
    {
      m.pending_approval = None;
    }
    let low = m.job_status.to_ascii_lowercase();
    if matches!(
      low.as_str(),
      "waiting_approval"
        | "requires_action"
        | "pending_approval"
        | "awaiting_confirmation"
        | "waiting_confirmation"
        | "approval_required"
        | "needs_approval"
        | "requires_approval"
    ) {
      m.job_status.clear();
      m.error = None;
    }
  }

  poll_hark_reply(
    &client,
    cookie_header,
    cid,
    &manager_id,
    &before_ids,
    messages,
    &ignored_ids,
    Some(pre_texts),
    None,
    true,
    progress_tx,
  )
  .await
}

enum HarkPollDecision {
  NeedsApproval(String, DirectApprovalRequest),
  Error(String),
  Complete(String, Vec<Value>),
}

#[cfg(test)]
fn evaluate_hark_poll_state(
  messages: &HashMap<String, HarkMsgState>,
  before_ids: &HashSet<String>,
  last_emitted: &mut String,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
  idle_deadline: &mut Instant,
  hard_deadline: Instant,
) -> Option<HarkPollDecision> {
  evaluate_hark_poll_state_inner(
    messages,
    before_ids,
    last_emitted,
    progress_tx,
    idle_deadline,
    hard_deadline,
    None,
    None,
    true,
  )
}

fn evaluate_hark_poll_state_inner(
  messages: &HashMap<String, HarkMsgState>,
  before_ids: &HashSet<String>,
  last_emitted: &mut String,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
  idle_deadline: &mut Instant,
  hard_deadline: Instant,
  resume_guard: Option<(&HashMap<String, String>, &mut bool, bool)>,
  expected_response_id: Option<&str>,
  pre_poll_ok: bool,
) -> Option<HarkPollDecision> {
  // 防串话：预轮询失败（pre_poll_ok=false）时没有历史快照可排除旧
  // 消息，只能认本轮 responseMessageId 本身、以及在它之后首次见到
  // 的段落；expected 还没出现时只认它本身，旧回复一律不算数。
  let expected_order = expected_response_id
    .and_then(|id| messages.get(id))
    .map(|m| m.first_seen_order);
  let mut raw_candidates: Vec<&HarkMsgState> = messages
    .values()
    .filter(|m| {
      if !m.role.eq_ignore_ascii_case("assistant") || before_ids.contains(&m.id) {
        return false;
      }
      if pre_poll_ok {
        return true;
      }
      match expected_response_id {
        Some(exp) => {
          m.id == exp || expected_order.is_some_and(|order| m.first_seen_order > order)
        }
        None => false,
      }
    })
    .collect();

  if raw_candidates.is_empty() {
    return None;
  }

  // 多段回复按首次见到顺序合并（id 只作同序时的确定性 tie-break），
  // 不能再只挑最长一段，否则工具结论等后续段会被丢掉（防截断）。
  raw_candidates.sort_by(|a, b| {
    (a.first_seen_order, a.id.as_str()).cmp(&(b.first_seen_order, b.id.as_str()))
  });

  let new_assistant: Vec<&HarkMsgState> = if let Some((pre_texts, _, _)) = resume_guard.as_ref() {
    let brand_new: Vec<&HarkMsgState> = raw_candidates
      .iter()
      .copied()
      .filter(|m| !pre_texts.contains_key(&m.id))
      .collect();
    if !brand_new.is_empty() {
      brand_new
    } else {
      raw_candidates
    }
  } else {
    raw_candidates
  };

  // best_payload 只用来判断「有没有可交付内容」和空合并时的兜底，
  // 正文一律用多段合并文本。
  let best_payload = new_assistant
    .iter()
    .filter(|m| !m.content.trim().is_empty() || !m.artifacts.is_empty())
    .max_by_key(|m| (m.content.len(), m.artifacts.len()));

  let combined_text = {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut parts: Vec<&str> = Vec::new();
    for m in &new_assistant {
      let trimmed = m.content.trim();
      if trimmed.is_empty() || !seen.insert(trimmed) {
        continue;
      }
      parts.push(trimmed);
    }
    parts.join("\n\n")
  };
  let display_text = if combined_text.is_empty() {
    best_payload
      .map(|b| b.content.clone())
      .unwrap_or_default()
  } else {
    combined_text
  };

  let any_active = new_assistant.iter().any(|m| {
    let low = m.job_status.to_ascii_lowercase();
    m.is_streaming
      || matches!(
        low.as_str(),
        "running" | "pending" | "queued" | "generating" | "searching" | "processing"
      )
  });

  let defer_old_status = if let Some((pre_texts, saw_change, allow_unchanged)) = resume_guard {
    if any_active
      || new_assistant
        .iter()
        .any(|m| pre_texts.get(&m.id).is_none_or(|old| old != &m.content))
    {
      *saw_change = true;
    }
    (!*saw_change && !allow_unchanged, Some(pre_texts))
  } else {
    (false, None)
  };

  for m in &new_assistant {
    if let Some(ref req) = m.pending_approval {
      return Some(HarkPollDecision::NeedsApproval(
        display_text.clone(),
        req.clone(),
      ));
    }
    let low = m.job_status.to_ascii_lowercase();
    if matches!(
      low.as_str(),
      "waiting_approval"
        | "requires_action"
        | "pending_approval"
        | "awaiting_confirmation"
        | "waiting_confirmation"
        | "approval_required"
        | "needs_approval"
        | "requires_approval"
    ) {
      if defer_old_status.0 && defer_old_status.1.is_some_and(|pt| pt.contains_key(&m.id)) {
        continue;
      }
      return Some(HarkPollDecision::Error(
        m.error
          .clone()
          .unwrap_or_else(|| "Hark 当前操作需要授权或交互确认，请切回「网页端」处理".to_string()),
      ));
    }
    if matches!(low.as_str(), "failed" | "error" | "cancelled") || m.error.is_some() {
      return Some(HarkPollDecision::Error(
        m.error.clone().unwrap_or_else(|| format!("Hark 任务状态异常: {}", m.job_status)),
      ));
    }
  }

  if !any_active && defer_old_status.0 {
    return None;
  }

  if best_payload.is_some() {
    if !display_text.trim().is_empty() && display_text != *last_emitted {
      *last_emitted = display_text.clone();
      if let Some(ref tx) = progress_tx {
        let _ = tx.send(display_text.clone());
      }
      *idle_deadline = (Instant::now() + Duration::from_secs(75)).min(hard_deadline);
    } else if any_active {
      *idle_deadline = (Instant::now() + Duration::from_secs(60)).min(hard_deadline);
    }

    if !any_active {
      let mut all_artifacts = Vec::new();
      for m in &new_assistant {
        all_artifacts.extend(m.artifacts.iter().cloned());
      }
      return Some(HarkPollDecision::Complete(display_text, all_artifacts));
    }
  } else if any_active {
    *idle_deadline = (Instant::now() + Duration::from_secs(60)).min(hard_deadline);
  }

  None
}

#[cfg(any(desktop, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarkPkceStart {
  pub verifier: String,
  pub nonce: String,
}

#[cfg(any(desktop, test))]
#[derive(Debug, Clone)]
pub struct HarkSocialOAuthStart {
  pub browser_url: String,
  pub region: Option<String>,
  pub pkce: HarkPkceStart,
}

#[cfg(any(desktop, test))]
pub fn generate_hark_pkce() -> HarkPkceStart {
  use base64::Engine as _;
  use rand::RngCore as _;
  use sha2::Digest as _;

  let mut bytes = [0u8; 32];
  rand::thread_rng().fill_bytes(&mut bytes);
  let verifier = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
  let digest = sha2::Sha256::digest(verifier.as_bytes());
  let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
  HarkPkceStart {
    verifier,
    nonce: format!("pkce.{challenge}"),
  }
}

#[cfg(any(desktop, test))]
pub fn build_hark_callback_url(nonce: &str, loopback_port: Option<u16>) -> Result<String, String> {
  let mut cb = url::Url::parse("hark-desktop://sign-in")
    .map_err(|e| format!("构造 Hark 回调地址失败: {e}"))?;
  {
    let mut qp = cb.query_pairs_mut();
    qp.append_pair("nonce", nonce);
    if let Some(port) = loopback_port {
      qp.append_pair("loopback_port", &port.to_string());
    }
  }
  Ok(cb.to_string())
}

#[cfg(any(desktop, test))]
pub fn build_hark_expo_proxy_url(auth_url: &str, region: Option<&str>) -> Result<String, String> {
  let mut proxy = url::Url::parse("https://app.hark.com/api/auth/expo-authorization-proxy")
    .map_err(|e| format!("构造 Hark 授权代理地址失败: {e}"))?;
  {
    let mut qp = proxy.query_pairs_mut();
    qp.append_pair("authorizationURL", auth_url);
    if let Some(r) = region.map(str::trim).filter(|s| !s.is_empty()) {
      qp.append_pair("hark_region", r);
    }
  }
  Ok(proxy.to_string())
}

#[cfg(any(desktop, test))]
pub async fn start_hark_desktop_oauth(
  proxy_url: Option<&url::Url>,
  provider: &str,
  loopback_port: u16,
) -> Result<HarkSocialOAuthStart, String> {
  let pkce = generate_hark_pkce();
  let cb = build_hark_callback_url(&pkce.nonce, Some(loopback_port))?;
  let client = build_protocol_http_client(proxy_url, 20)?;
  let provider_clean = match provider.trim().to_ascii_lowercase().as_str() {
    "apple" => "apple",
    _ => "google",
  };
  let body = serde_json::json!({
    "provider": provider_clean,
    "callbackURL": cb,
    "errorCallbackURL": cb,
    "disableRedirect": true,
  });

  let resp = client
    .post(format!("{HARK_API_BASE}/auth/sign-in/social"))
    .header(reqwest::header::ORIGIN, "https://app.hark.com")
    .header(reqwest::header::REFERER, "https://app.hark.com/login")
    .json(&body)
    .send()
    .await
    .map_err(|e| format!("请求 Hark OAuth 启动接口失败: {e}"))?;

  let header_region = resp
    .headers()
    .get("x-hark-region")
    .and_then(|v| v.to_str().ok())
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty());
  let retry_after_secs = resp
    .headers()
    .get(reqwest::header::RETRY_AFTER)
    .and_then(|v| v.to_str().ok())
    .and_then(|s| s.trim().parse::<u64>().ok());
  let status = resp.status();
  let text = resp
    .text()
    .await
    .map_err(|e| format!("读取 Hark OAuth 启动响应失败: {e}"))?;
  if !status.is_success() {
    if status.as_u16() == 429 {
      let wait_hint = match retry_after_secs {
        Some(s) if s >= 60 => format!("，约需等待 {} 分钟，或更换该账号代理节点后重试", (s + 59) / 60),
        Some(s) => format!("，约需等待 {s} 秒，或更换该账号代理节点后重试"),
        None => "，请稍后或更换该账号代理节点后重试".to_string(),
      };
      return Err(format!("Hark 接口触发临时限流（HTTP 429{wait_hint}）"));
    }
    let msg = serde_json::from_str::<Value>(&text)
      .ok()
      .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(ToString::to_string))
      .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
    return Err(format!("Hark OAuth 启动失败: {msg}"));
  }

  let parsed: Value =
    serde_json::from_str(&text).map_err(|_| "Hark OAuth 启动响应格式异常".to_string())?;
  let auth_url = parsed
    .get("url")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "Hark OAuth 响应缺少授权地址".to_string())?;
  let region = header_region.or_else(|| Some("us".to_string()));
  let browser_url = build_hark_expo_proxy_url(auth_url, region.as_deref())?;
  Ok(HarkSocialOAuthStart {
    browser_url,
    region,
    pkce,
  })
}

#[cfg(any(desktop, test))]
fn push_set_cookie_string(raw_line: &str, out: &mut Vec<Value>, now_secs: i64) {
  let trimmed = raw_line.trim();
  if trimmed.is_empty() {
    return;
  }
  let mut parts = trimmed.split(';');
  let Some(kv) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
    return;
  };
  let Some((name, value)) = kv.split_once('=') else {
    return;
  };
  let name = name.trim();
  if name.is_empty() {
    return;
  }

  let mut domain = "app.hark.com".to_string();
  let mut path = "/".to_string();
  let mut secure = name.starts_with("__Secure-") || name.starts_with("__Host-");
  let mut http_only = false;
  let mut same_site: Option<String> = None;
  let mut expiration_date: Option<i64> = None;

  for attr in parts {
    let attr = attr.trim();
    if attr.is_empty() {
      continue;
    }
    if attr.eq_ignore_ascii_case("secure") {
      secure = true;
      continue;
    }
    if attr.eq_ignore_ascii_case("httponly") {
      http_only = true;
      continue;
    }
    let Some((k, v)) = attr.split_once('=') else {
      continue;
    };
    let k = k.trim();
    let v = v.trim();
    if k.eq_ignore_ascii_case("domain") && !v.is_empty() {
      let clean = v.trim_start_matches('.');
      if !clean.is_empty() {
        domain = if name.starts_with("__Host-") {
          clean.to_string()
        } else {
          format!(".{clean}")
        };
      }
    } else if k.eq_ignore_ascii_case("path") && !v.is_empty() {
      path = v.to_string();
    } else if k.eq_ignore_ascii_case("samesite") && !v.is_empty() {
      same_site = Some(v.to_ascii_lowercase());
    } else if k.eq_ignore_ascii_case("max-age") {
      if let Ok(secs) = v.parse::<i64>() {
        if secs <= 0 {
          return;
        }
        expiration_date = Some(now_secs + secs);
      }
    }
  }

  let mut obj = serde_json::json!({
    "name": name,
    "value": value.trim(),
    "domain": domain,
    "path": path,
    "secure": secure,
    "httpOnly": http_only,
  });
  if let Some(ss) = same_site {
    obj["sameSite"] = Value::String(ss);
  }
  if let Some(exp) = expiration_date {
    obj["expirationDate"] = Value::Number(exp.into());
  }
  out.push(obj);
}

#[cfg(any(desktop, test))]
pub fn serialize_hark_redeemed_cookies(
  set_cookies: &[String],
  body_json: Option<&Value>,
  now_secs: i64,
) -> Result<String, String> {
  let mut items = Vec::new();
  for line in set_cookies {
    push_set_cookie_string(line, &mut items, now_secs);
  }
  if let Some(body) = body_json {
    if let Some(arr) = body.get("cookies").and_then(|v| v.as_array()) {
      for entry in arr {
        if let Some(s) = entry.as_str() {
          push_set_cookie_string(s, &mut items, now_secs);
        } else if entry.is_object() {
          items.push(entry.clone());
        }
      }
    } else if let Some(raw) = body
      .get("cookies")
      .or_else(|| body.get("cookie"))
      .and_then(|v| v.as_str())
    {
      for line in raw.lines() {
        push_set_cookie_string(line, &mut items, now_secs);
      }
    }
  }
  if items.is_empty() {
    return Err("Hark 授权兑换响应中未包含有效 Cookie".to_string());
  }
  serde_json::to_string(&items).map_err(|e| format!("序列化 Hark Cookie 失败: {e}"))
}

#[cfg(any(desktop, test))]
pub async fn redeem_hark_desktop_code(
  proxy_url: Option<&url::Url>,
  code: &str,
  verifier: &str,
  region: Option<&str>,
) -> Result<String, String> {
  let client = build_protocol_http_client(proxy_url, 20)?;
  let mut redeem_url = url::Url::parse(&format!("{HARK_API_BASE}/auth/desktop-sign-in/redeem"))
    .map_err(|e| format!("构造 Hark 兑换地址失败: {e}"))?;
  let clean_region = region.map(str::trim).filter(|s| !s.is_empty());
  if let Some(r) = clean_region {
    redeem_url.query_pairs_mut().append_pair("hark_region", r);
  }
  let mut req = client
    .post(redeem_url)
    .header(reqwest::header::ORIGIN, "https://app.hark.com")
    .header(reqwest::header::REFERER, "https://app.hark.com/login")
    .json(&serde_json::json!({
      "code": code,
      "verifier": verifier,
      "setCookies": true,
    }));
  if let Some(r) = clean_region {
    req = req.header("X-Hark-Region", r);
  }
  let resp = req
    .send()
    .await
    .map_err(|e| format!("请求 Hark 授权兑换接口失败: {e}"))?;

  let status = resp.status();
  let set_cookies: Vec<String> = resp
    .headers()
    .get_all(reqwest::header::SET_COOKIE)
    .iter()
    .filter_map(|v| v.to_str().ok().map(ToString::to_string))
    .collect();
  let text = resp
    .text()
    .await
    .map_err(|e| format!("读取 Hark 兑换响应失败: {e}"))?;
  let body_json = serde_json::from_str::<Value>(&text).ok();
  if !status.is_success() {
    let msg = body_json
      .as_ref()
      .and_then(|v| v.get("message").or_else(|| v.get("code")).and_then(|m| m.as_str()))
      .map(ToString::to_string)
      .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
    return Err(format!("Hark 授权兑换被拒绝: {msg}"));
  }

  let now_secs = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs() as i64)
    .unwrap_or(0);
  serialize_hark_redeemed_cookies(&set_cookies, body_json.as_ref(), now_secs)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn apply_hark_snapshot_and_patch_extracts_text_and_artifacts() {
    let mut map = HashMap::new();
    let snap = serde_json::json!({
      "type": "snapshot",
      "messages": [{
        "id": "m1",
        "role": "assistant",
        "content": "生成中",
        "isStreaming": true,
        "jobStatus": "running"
      }]
    })
    .to_string();
    apply_hark_frame(&snap, &mut map);
    assert_eq!(map.get("m1").unwrap().content, "生成中");

    let patch = serde_json::json!({
      "type": "patches",
      "patches": [{
        "op": "message_update",
        "id": "m1",
        "content": "已完成图片生成",
        "isStreaming": false,
        "jobStatus": "completed",
        "artifacts": [{
          "name": "output.png",
          "path": "/tmp/output.png",
          "downloadUrl": "/api/files/download/output.png",
          "mimeType": "image/png"
        }]
      }]
    })
    .to_string();
    apply_hark_frame(&patch, &mut map);
    let m = map.get("m1").unwrap();
    assert!(!m.is_streaming);
    assert_eq!(m.content, "已完成图片生成");
    assert_eq!(m.artifacts.len(), 1);
    assert_eq!(
      parse_hark_cid_from_thread_url("https://app.hark.com/chat/abc-123"),
      Some("abc-123".to_string())
    );
    assert_eq!(
      parse_hark_cid_from_thread_url("https://app.hark.com/?cid=xyz-789"),
      Some("xyz-789".to_string())
    );
    assert_eq!(parse_hark_cid_from_thread_url("https://app.hark.com/"), None);

    let mut split_msgs = HashMap::new();
    split_msgs.insert(
      "job-msg".to_string(),
      HarkMsgState {
        id: "job-msg".to_string(),
        role: "assistant".to_string(),
        content: String::new(),
        is_streaming: false,
        job_status: "completed".to_string(),
        error: None,
        artifacts: Vec::new(),
        pending_approval: None,
        first_seen_order: 1,
      },
    );
    split_msgs.insert(
      "text-msg".to_string(),
      HarkMsgState {
        id: "text-msg".to_string(),
        role: "assistant".to_string(),
        content: "OK".to_string(),
        is_streaming: false,
        job_status: String::new(),
        error: None,
        artifacts: Vec::new(),
        pending_approval: None,
        first_seen_order: 2,
      },
    );
    let mut emitted = String::new();
    let hard = Instant::now() + Duration::from_secs(60);
    let mut idle = hard;
    let res = evaluate_hark_poll_state(
      &split_msgs,
      &std::collections::HashSet::new(),
      &mut emitted,
      &None,
      &mut idle,
      hard,
    );
    assert!(matches!(res, Some(HarkPollDecision::Complete(ref txt, _)) if txt == "OK"));
  }

  #[test]
  fn hark_approval_frame_triggers_error_state() {
    let mut msgs = HashMap::new();
    let patch = r#"{
      "type": "patches",
      "patches": [
        { "op": "entry_add", "entry": "tool_approval", "id": "ap1" }
      ]
    }"#;
    apply_hark_frame(patch, &mut msgs);
    let mut emitted = String::new();
    let hard = Instant::now() + Duration::from_secs(60);
    let mut idle = hard;
    let res = evaluate_hark_poll_state(
      &msgs,
      &std::collections::HashSet::new(),
      &mut emitted,
      &None,
      &mut idle,
      hard,
    );
    assert!(matches!(res, Some(HarkPollDecision::Error(ref msg)) if msg.contains("网页端")));
  }

  fn hark_test_msg(id: &str, order: u64, content: &str) -> HarkMsgState {
    HarkMsgState {
      id: id.to_string(),
      role: "assistant".to_string(),
      content: content.to_string(),
      is_streaming: false,
      job_status: "completed".to_string(),
      error: None,
      artifacts: Vec::new(),
      pending_approval: None,
      first_seen_order: order,
    }
  }

  fn eval_hark_inner(
    msgs: &HashMap<String, HarkMsgState>,
    expected: Option<&str>,
    pre_poll_ok: bool,
  ) -> Option<HarkPollDecision> {
    let mut emitted = String::new();
    let hard = Instant::now() + Duration::from_secs(60);
    let mut idle = hard;
    evaluate_hark_poll_state_inner(
      msgs,
      &HashSet::new(),
      &mut emitted,
      &None,
      &mut idle,
      hard,
      None,
      expected,
      pre_poll_ok,
    )
  }

  #[test]
  fn hark_multi_segment_anti_cross_talk_without_pre_poll() {
    // 预轮询失败、只有上一轮旧回复时绝不能把它当本轮结果（防串话）。
    let mut msgs = HashMap::new();
    msgs.insert(
      "old".to_string(),
      hark_test_msg("old", 1, "上一轮旧回复"),
    );
    assert!(eval_hark_inner(&msgs, Some("resp-1"), false).is_none());

    // 本轮 expected 段到达后只认它，旧回复仍被排除。
    msgs.insert(
      "resp-1".to_string(),
      hark_test_msg("resp-1", 2, "本轮准确回复"),
    );
    let res = eval_hark_inner(&msgs, Some("resp-1"), false);
    assert!(
      matches!(res, Some(HarkPollDecision::Complete(ref txt, _)) if txt == "本轮准确回复")
    );

    // expected 之后首次见到的后续段合并进来，旧回复依然排除。
    msgs.insert(
      "resp-2".to_string(),
      hark_test_msg("resp-2", 3, "第二段工具结论"),
    );
    let res = eval_hark_inner(&msgs, Some("resp-1"), false);
    assert!(matches!(
      res,
      Some(HarkPollDecision::Complete(ref txt, _))
        if txt == "本轮准确回复\n\n第二段工具结论"
    ));
  }

  #[test]
  fn hark_combined_text_trims_skips_empty_and_dedupes_exact() {
    let mut msgs = HashMap::new();
    for (id, order, content) in [
      ("s1", 1, "  第一段  "),
      ("s2", 2, ""),
      ("s3", 3, "   "),
      ("s4", 4, "第一段"),
      ("s5", 5, " 第二段\n"),
    ] {
      msgs.insert(id.to_string(), hark_test_msg(id, order, content));
    }
    let mut emitted = String::new();
    let hard = Instant::now() + Duration::from_secs(60);
    let mut idle = hard;
    let res = evaluate_hark_poll_state(
      &msgs,
      &HashSet::new(),
      &mut emitted,
      &None,
      &mut idle,
      hard,
    );
    assert!(matches!(
      res,
      Some(HarkPollDecision::Complete(ref txt, _)) if txt == "第一段\n\n第二段"
    ));
    assert_eq!(emitted, "第一段\n\n第二段");
  }

  #[test]
  fn hark_combined_text_orders_by_first_seen_not_id() {
    // id 字典序与到达顺序相反时，按 first_seen_order 合并。
    let mut msgs = HashMap::new();
    msgs.insert(
      "z-first".to_string(),
      hark_test_msg("z-first", 1, "先到"),
    );
    msgs.insert(
      "a-second".to_string(),
      hark_test_msg("a-second", 2, "后到"),
    );
    let res = eval_hark_inner(&msgs, None, true);
    assert!(matches!(
      res,
      Some(HarkPollDecision::Complete(ref txt, _)) if txt == "先到\n\n后到"
    ));

    // 同序时以 id 做确定性 tie-break。
    let mut tied = HashMap::new();
    tied.insert("b-msg".to_string(), hark_test_msg("b-msg", 1, "乙"));
    tied.insert("a-msg".to_string(), hark_test_msg("a-msg", 1, "甲"));
    let res = eval_hark_inner(&tied, None, true);
    assert!(matches!(
      res,
      Some(HarkPollDecision::Complete(ref txt, _)) if txt == "甲\n\n乙"
    ));

    // 流式中途的 progress 推送同样是合并文本。
    let mut streaming = HashMap::new();
    streaming.insert(
      "z-first".to_string(),
      hark_test_msg("z-first", 1, "先到"),
    );
    let mut second = hark_test_msg("a-second", 2, "后到中");
    second.is_streaming = true;
    second.job_status = "running".to_string();
    streaming.insert("a-second".to_string(), second);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mut emitted = String::new();
    let hard = Instant::now() + Duration::from_secs(60);
    let mut idle = hard;
    let res = evaluate_hark_poll_state_inner(
      &streaming,
      &HashSet::new(),
      &mut emitted,
      &Some(tx),
      &mut idle,
      hard,
      None,
      None,
      true,
    );
    assert!(res.is_none());
    assert_eq!(emitted, "先到\n\n后到中");
    assert_eq!(rx.try_recv().unwrap(), "先到\n\n后到中");
  }

  #[test]
  fn hark_approval_partial_uses_combined_text() {
    let mut msgs = HashMap::new();
    msgs.insert(
      "s1".to_string(),
      hark_test_msg("s1", 1, "第一段结论"),
    );
    let mut approval_msg = hark_test_msg("s2", 2, "");
    approval_msg.job_status = "requires_approval".to_string();
    approval_msg.pending_approval = Some(DirectApprovalRequest {
      provider: "hark".to_string(),
      approval_id: "req-1".to_string(),
      conversation_id: Some("cid-1".to_string()),
      dispatch_id: None,
      display_hint: None,
      message_revision: None,
      allow_always_scope: None,
      summary: "确认".to_string(),
      options: Vec::new(),
    });
    msgs.insert("s2".to_string(), approval_msg);
    let res = eval_hark_inner(&msgs, None, true);
    assert!(matches!(
      res,
      Some(HarkPollDecision::NeedsApproval(ref partial, ref req))
        if partial == "第一段结论" && req.approval_id == "req-1"
    ));
  }

  #[test]
  fn hark_approval_options_never_fabricated_and_hint_carries_tool_action() {
    // 解析不到选项：保持空，绝不伪造 approve/deny；hint 带
    // toolName/actionType 供高危词表命中。
    let val = serde_json::json!({
      "userInputRequest": {
        "requestId": "req-9",
        "prompt": "需要确认",
        "toolName": "stripe_link_checkout_approval",
        "actionType": "payment_checkout"
      }
    });
    let req = extract_hark_pending_approval(&val, "cid-1", &HashSet::new())
      .expect("应提取到审批");
    assert!(req.options.is_empty(), "不得伪造选项: {:?}", req.options);
    let hint = req.display_hint.as_deref().unwrap_or("");
    assert!(hint.contains("stripe_link_checkout_approval"), "{hint}");
    assert!(hint.contains("payment_checkout"), "{hint}");

    // choices 对象条目：value/label、decision/text 都认。
    let val = serde_json::json!({
      "userInputRequest": {
        "requestId": "req-10",
        "prompt": "确认？",
        "choices": [
          { "value": "approve", "label": "允许" },
          { "decision": "deny", "text": "拒绝" },
          { "label": "没有 decision 值的条目" }
        ]
      }
    });
    let req = extract_hark_pending_approval(&val, "cid-1", &HashSet::new())
      .expect("应提取到审批");
    let decisions: Vec<&str> = req.options.iter().map(|o| o.decision.as_str()).collect();
    assert_eq!(decisions, vec!["approve", "deny"]);
    assert!(req.options[1].destructive);
  }

  #[test]
  fn hark_first_seen_order_allocation_and_snapshot_replay() {
    let empty: HashMap<String, HarkMsgState> = HashMap::new();
    assert_eq!(allocate_hark_seen_order(&empty, "m1"), 1);

    let mut msgs = HashMap::new();
    msgs.insert("m1".to_string(), hark_test_msg("m1", 5, "x"));
    assert_eq!(allocate_hark_seen_order(&msgs, "m1"), 5);
    assert_eq!(allocate_hark_seen_order(&msgs, "m2"), 6);
    msgs.insert("m0".to_string(), hark_test_msg("m0", 0, "x"));
    assert_eq!(allocate_hark_seen_order(&msgs, "m0"), 6);

    // 快照重放不改已有顺序，新消息接在后面。
    let mut map = HashMap::new();
    let snap = serde_json::json!({
      "type": "snapshot",
      "messages": [
        { "id": "m1", "role": "assistant", "content": "一", "jobStatus": "completed" },
        { "id": "m2", "role": "assistant", "content": "二", "jobStatus": "completed" }
      ]
    })
    .to_string();
    apply_hark_frame(&snap, &mut map);
    assert_eq!(map.get("m1").unwrap().first_seen_order, 1);
    assert_eq!(map.get("m2").unwrap().first_seen_order, 2);

    let snap2 = serde_json::json!({
      "type": "snapshot",
      "messages": [
        { "id": "m1", "role": "assistant", "content": "一（更新）", "jobStatus": "completed" },
        { "id": "m3", "role": "assistant", "content": "三", "jobStatus": "completed" }
      ]
    })
    .to_string();
    apply_hark_frame(&snap2, &mut map);
    assert_eq!(map.get("m1").unwrap().first_seen_order, 1);
    assert_eq!(map.get("m1").unwrap().content, "一（更新）");
    assert_eq!(map.get("m3").unwrap().first_seen_order, 3);

    // entry_add 审批占位也分配顺序。
    let patch = r#"{
      "type": "patches",
      "patches": [
        { "op": "entry_add", "entry": "tool_approval", "id": "ap1" }
      ]
    }"#;
    apply_hark_frame(patch, &mut map);
    assert_eq!(map.get("ap1").unwrap().first_seen_order, 4);
  }

  #[test]
  fn hark_required_settled_polls_thresholds() {
    // 短回复 + 无媒体 + 发送后 15 秒内：7 轮稳定才收尾。
    assert_eq!(
      hark_required_settled_polls("短回复", 0, Duration::from_secs(3)),
      7
    );
    assert_eq!(
      hark_required_settled_polls(&"字".repeat(80), 0, Duration::from_secs(14)),
      7
    );
    // 任一条件不满足都是 3 轮。
    assert_eq!(
      hark_required_settled_polls(&"字".repeat(81), 0, Duration::from_secs(3)),
      3
    );
    assert_eq!(
      hark_required_settled_polls("短回复", 1, Duration::from_secs(3)),
      3
    );
    assert_eq!(
      hark_required_settled_polls("短回复", 0, Duration::from_secs(15)),
      3
    );
  }

  #[cfg(any(desktop, test))]
  #[test]
  fn hark_desktop_oauth_pkce_and_cookie_serialization() {
    use base64::Engine as _;
    use sha2::Digest as _;

    let pkce = generate_hark_pkce();
    assert!(pkce.nonce.starts_with("pkce."));
    let expected_hash = base64::engine::general_purpose::URL_SAFE_NO_PAD
      .encode(sha2::Sha256::digest(pkce.verifier.as_bytes()));
    assert_eq!(pkce.nonce, format!("pkce.{expected_hash}"));

    let cb = build_hark_callback_url(&pkce.nonce, Some(54321)).unwrap();
    let cb_parsed = url::Url::parse(&cb).unwrap();
    assert_eq!(cb_parsed.scheme(), "hark-desktop");
    assert_eq!(cb_parsed.host_str(), Some("sign-in"));
    let pairs: HashMap<_, _> = cb_parsed.query_pairs().into_owned().collect();
    assert_eq!(pairs.get("nonce"), Some(&pkce.nonce));
    assert_eq!(pairs.get("loopback_port").map(String::as_str), Some("54321"));

    let proxy = build_hark_expo_proxy_url("https://accounts.google.com/o/oauth2/v2/auth?a=1", Some("us")).unwrap();
    assert!(proxy.starts_with("https://app.hark.com/api/auth/expo-authorization-proxy?"));
    assert!(proxy.contains("hark_region=us"));

    let cookies_json = serialize_hark_redeemed_cookies(
      &[
        "__Secure-better-auth.session_token=tok123.sig; Max-Age=2592000; Domain=hark.com; Path=/; HttpOnly; Secure; SameSite=Lax".to_string(),
      ],
      None,
      1_700_000_000,
    )
    .unwrap();
    let parsed_vals: Vec<Value> = serde_json::from_str(&cookies_json).unwrap();
    assert_eq!(parsed_vals.len(), 1);
    assert_eq!(parsed_vals[0]["name"], "__Secure-better-auth.session_token");
    assert_eq!(parsed_vals[0]["value"], "tok123.sig");
    assert_eq!(parsed_vals[0]["domain"], ".hark.com");
    assert_eq!(parsed_vals[0]["httpOnly"], true);
    assert_eq!(parsed_vals[0]["secure"], true);
  }

  #[test]
  fn parse_hark_billing_summary_extracts_daily_and_monthly_meters() {
    let payload = serde_json::json!({
      "plan": { "name": "Hark Pro" },
      "meters": {
        "harkTokens": {
          "dailyLimit": 1000,
          "dailyUsed": 250,
          "dailyResetsAt": "2099-01-01T12:00:00Z",
          "poolLimit": 10000,
          "poolUsed": 800,
          "poolResetsAt": "2099-02-01T00:00:00Z"
        }
      }
    });
    let (qt, rem, detail) = parse_hark_billing_summary(&payload).expect("should parse meters");
    assert_eq!(qt.as_deref(), Some("已使用 25%"));
    assert_eq!(rem, Some(75));
    assert_eq!(detail.plan_label, "Pro · 每日");
    assert_eq!(detail.plan_used_percent, Some(25));
    assert_eq!(detail.extra_label.as_deref(), Some("每月上限"));
    assert_eq!(detail.extra_value.as_deref(), Some("已使用 8%"));
    assert_eq!(detail.extra_used_percent, Some(8));
  }
}
