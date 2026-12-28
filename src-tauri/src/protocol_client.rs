use crate::storage::GroupMediaAttachment;
use base64::Engine as _;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

pub const CHROME_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";

static PROTOCOL_CLIENT_CACHE: OnceLock<Mutex<HashMap<(String, u64, bool), reqwest::Client>>> =
  OnceLock::new();

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectUploadAttachment {
  pub name: String,
  pub mime_type: String,
  pub data_base64: String,
  #[serde(default)]
  pub size: usize,
  /// doc_extract 提取的文档文本（上游 v0.9.0）；协议成员拿到文件本体时
  /// 可忽略，拿不到本体的成员靠它看内容。旧数据无此字段，default 兼容。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub extracted_text: Option<String>,
}

#[derive(Debug)]
pub enum ProtocolOutcome<T> {
  Ok(T),
  NeedsAuth(String),
  NeedsApproval {
    partial_text: String,
    thread_url: Option<String>,
    approval: crate::storage::DirectApprovalRequest,
  },
  /// 确认请求没被服务端接受（发送前失败、连接未建立、服务端明确拒绝等），
  /// 调用方才可以自动回退网页发送。
  FallbackWebView(String),
  /// 请求可能或已经到达服务端，但没拿到完整结果（请求写出后超时/断连、
  /// 等回复超时、服务端已建任务后报错等）。绝不自动重发——不回退网页、
  /// 不重试协议发送、不自动换号——否则有副作用的任务可能执行两遍；
  /// 只能标「已发送待确认」让用户同步回复或手动决定。
  SentUnconfirmed {
    partial_text: String,
    thread_url: Option<String>,
    reason: String,
  },
  /// 被 WAF/风控拦截（403 HTML 挑战页，上游 v0.9.14）：请求确认
  /// 未被服务端接受（或审批决定确认未提交），但回退网页/换号重发
  /// 只会再撞同一节点。终止本轮并提示查节点；绝不清登录态/额度，
  /// 与 NeedsAuth 严格区分。已发送后的轮询被拦不走这里，走
  /// SentUnconfirmed（回复可能已在服务端）。
  Blocked(String),
}

/// 一次有副作用请求（提问、审批决定）失败时，到底发出去没有。
/// 边界在「请求字节开始写出」：写出前的错误是 NotSent，写出后拿不到
/// 确切结果的一律 MayHaveSent（宁可让用户确认，不赌服务端没收到）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendCertainty {
  NotSent,
  MayHaveSent,
}

#[derive(Debug, Clone)]
pub struct ProtocolSendError {
  pub certainty: SendCertainty,
  pub message: String,
}

impl ProtocolSendError {
  pub fn not_sent(message: String) -> Self {
    Self {
      certainty: SendCertainty::NotSent,
      message,
    }
  }

  pub fn may_have_sent(message: String) -> Self {
    Self {
      certainty: SendCertainty::MayHaveSent,
      message,
    }
  }
}

impl<T> ProtocolOutcome<T> {
  /// 按发送确定性分流：NotSent 才允许自动回退网页，MayHaveSent 标待确认。
  pub fn from_send_error(
    err: ProtocolSendError,
    partial_text: String,
    thread_url: Option<String>,
  ) -> Self {
    match err.certainty {
      SendCertainty::NotSent => ProtocolOutcome::FallbackWebView(err.message),
      SendCertainty::MayHaveSent => ProtocolOutcome::SentUnconfirmed {
        partial_text,
        thread_url,
        reason: err.message,
      },
    }
  }
}

fn classify_http_send_error_flags(is_connect: bool) -> SendCertainty {
  if is_connect {
    SendCertainty::NotSent
  } else {
    SendCertainty::MayHaveSent
  }
}

/// reqwest 发送错误分类：只有连接阶段错误（DNS/TCP/代理隧道/TLS 握手，
/// 请求字节还没写出）算确认没发出去；超时、断连、请求/响应体等其余
/// 错误都可能发生在请求已写出之后，一律按可能已发出处理。连接超时若被
/// reqwest 归成 timeout 而非 connect，也会落到 MayHaveSent——偏保守，
/// 代价只是少一次自动回退，不会重复执行。
pub fn classify_http_send_error(err: &reqwest::Error) -> SendCertainty {
  classify_http_send_error_flags(err.is_connect())
}

/// 已发出请求拿到非成功状态码时：4xx 是服务端明确拒绝（鉴权、参数、
/// 限流等，任务没被接受），算确认没发出去；5xx/3xx 等不保证服务端
/// 没先落库/建任务再出错，按可能已发出处理。
pub fn classify_http_status_after_send(status: u16) -> SendCertainty {
  if (400..500).contains(&status) {
    SendCertainty::NotSent
  } else {
    SendCertainty::MayHaveSent
  }
}

/// 403 是否为 WAF/风控拦截页（上游 v0.9.5 Muse 侧已有、v0.9.14
/// 推广到 Hark）：body 是 HTML/Cloudflare 挑战页才算。边界写死：
/// 401 恒为登录失效；403 且 body HTML/WAF 文案才改判「查节点」；
/// 403 JSON / 空 body / 未知文案一律保持 NeedsAuth，绝不把真登出
/// 豁免掉。JSON 里即使带 cloudflare 字样也不豁免（先排除 JSON）。
pub fn is_waf_403_body(body: &str) -> bool {
  let trimmed = body.trim_start();
  if trimmed.starts_with('{') || trimmed.starts_with('[') {
    return false;
  }
  let low = trimmed.to_ascii_lowercase();
  trimmed.starts_with('<')
    || low.contains("<!doctype html")
    || low.contains("<html")
    || low.contains("just a moment")
    || low.contains("cloudflare")
    || low.contains("attention required")
    || low.contains("captcha")
    || low.contains("access denied")
}

/// 鉴权类响应分类：401 恒登出；403 看 body（WAF 页改判查节点，
/// 其余保持登出）；其它状态不归这里管，返回 None 交调用方原路径。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthStatusClass {
  NeedsAuth,
  WafBlocked,
}

pub fn classify_auth_status(status: u16, body: &str) -> Option<AuthStatusClass> {
  match status {
    401 => Some(AuthStatusClass::NeedsAuth),
    403 if is_waf_403_body(body) => Some(AuthStatusClass::WafBlocked),
    403 => Some(AuthStatusClass::NeedsAuth),
    _ => None,
  }
}

/// 「已发送待确认」的统一用户文案（群聊可在此后补同步入口说明）。
pub fn sent_unconfirmed_message(reason: &str) -> String {
  format!(
    "已发送待确认：请求可能已到达服务端，但未拿到完整回复（{reason}）。为避免重复执行，未自动重发；请先确认服务端是否已执行，确定没执行后再手动重试。"
  )
}

#[derive(Debug, Clone)]
pub struct ProtocolReply {
  pub text: String,
  pub media: Vec<GroupMediaAttachment>,
  pub thread_url: Option<String>,
}

/// 不查缓存新建 client（同一代理）。网络错误后换掉可能已死的连接池用。
pub fn build_fresh_protocol_http_client(
  proxy_url: Option<&url::Url>,
  timeout_secs: u64,
) -> Result<reqwest::Client, String> {
  build_fresh_protocol_http_client_inner(proxy_url, timeout_secs, false)
}

fn build_fresh_protocol_http_client_inner(
  proxy_url: Option<&url::Url>,
  timeout_secs: u64,
  http1_only: bool,
) -> Result<reqwest::Client, String> {
  // no_proxy 必须在 .proxy(账号代理) 之前：它清掉全部已设代理，
  // 写后面会把账号代理一并清掉裸连（上游 v0.9.16）。
  let mut builder = reqwest::Client::builder()
    .no_proxy()
    .user_agent(CHROME_UA)
    .connect_timeout(Duration::from_secs(10))
    .timeout(Duration::from_secs(timeout_secs))
    .pool_idle_timeout(Duration::from_secs(30))
    .pool_max_idle_per_host(4)
    .tcp_keepalive(Duration::from_secs(30));
  if http1_only {
    builder = builder.http1_only();
  }

  if let Some(upstream) = proxy_url {
    let effective = crate::proxy_bridge::resolve_local_http_proxy(upstream)?;
    let proxy =
      reqwest::Proxy::all(effective.as_str()).map_err(|e| format!("构造协议代理失败: {e}"))?;
    builder = builder.proxy(proxy);
  }

  builder
    .build()
    .map_err(|e| format!("初始化协议 HTTP 客户端失败: {e}"))
}

/// 驱逐某代理的全部缓存 client（所有 timeout 变体）。已 clone 出去的 client 不受影响，
/// 调用方要自己换 fresh；之后的新构建不再复用可能已死的连接池。
/// 缓存键是原始 URL（直连/池本地桥地址都稳定唯一），evict 也只按原始 URL 删，
/// 不去 resolve_local_http_proxy（可能现起一座桥）。
pub fn evict_protocol_http_client(proxy_url: Option<&url::Url>) {
  let Some(upstream) = proxy_url else {
    return;
  };
  if let Some(cache) = PROTOCOL_CLIENT_CACHE.get() {
    if let Ok(mut guard) = cache.lock() {
      guard.retain(|(k, _, _), _| k != upstream.as_str());
    }
  }
}

pub fn build_protocol_http_client(
  proxy_url: Option<&url::Url>,
  timeout_secs: u64,
) -> Result<reqwest::Client, String> {
  build_protocol_http_client_inner(proxy_url, timeout_secs, false)
}

fn build_protocol_http_client_inner(
  proxy_url: Option<&url::Url>,
  timeout_secs: u64,
  http1_only: bool,
) -> Result<reqwest::Client, String> {
  // 无代理不缓存：系统代理/网络切换后不该继续用旧连接池（上游 v0.5.0）。
  let Some(upstream) = proxy_url else {
    return build_fresh_protocol_http_client_inner(None, timeout_secs, http1_only);
  };
  let cache_key = (upstream.as_str().to_string(), timeout_secs, http1_only);
  let cache = PROTOCOL_CLIENT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
  if let Ok(guard) = cache.lock() {
    if let Some(existing) = guard.get(&cache_key) {
      return Ok(existing.clone());
    }
  }

  let built = build_fresh_protocol_http_client_inner(Some(upstream), timeout_secs, http1_only)?;
  if let Ok(mut guard) = cache.lock() {
    if guard.len() > 32 {
      guard.clear();
    }
    guard.insert(cache_key, built.clone());
  }
  Ok(built)
}

pub fn extract_markdown_media(text: &str) -> Vec<GroupMediaAttachment> {
  let mut out = Vec::new();
  let mut seen = std::collections::HashSet::new();
  let bytes = text.as_bytes();
  let mut i = 0usize;
  while i + 3 < bytes.len() {
    if bytes[i] == b'!' && bytes[i + 1] == b'[' {
      if let Some(close_bracket) = text[i + 2..].find("](") {
        let alt_start = i + 2;
        let url_start = alt_start + close_bracket + 2;
        if let Some(close_paren) = text[url_start..].find(')') {
          let alt = text[alt_start..alt_start + close_bracket].trim();
          let raw_target = text[url_start..url_start + close_paren].trim();
          let url = raw_target
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(['<', '>']);
          if (url.starts_with("https://")
            || url.starts_with("http://")
            || url.starts_with("data:image/"))
            && seen.insert(url.to_string())
          {
            let lower = url.to_ascii_lowercase();
            // data URL 自带 MIME 时以它定 kind/mime_type（octet-stream
            // 的 data URL 交给 sanitize_group_media 按文件头纠正）；
            // 远程链接只能看扩展名，markdown 图片语法默认按图。
            let data_mime = lower
              .strip_prefix("data:")
              .and_then(|rest| rest.split([';', ',']).next())
              .and_then(|m| crate::mime_sniff::normalize_declared_mime(Some(m)));
            let kind = if let Some(mime) = &data_mime {
              crate::mime_sniff::media_kind_for_mime(mime)
            } else if [".mp4", ".webm", ".mov", ".m4v"]
              .iter()
              .any(|ext| lower.contains(ext))
            {
              "video"
            } else if [".m4a", ".mp3", ".wav", ".flac"]
              .iter()
              .any(|ext| lower.contains(ext))
            {
              "file"
            } else {
              "image"
            };
            out.push(GroupMediaAttachment {
              kind: kind.to_string(),
              url: url.to_string(),
              mime_type: data_mime,
              name: if alt.is_empty() {
                None
              } else {
                Some(alt.to_string())
              },
            });
          }
          i = url_start + close_paren + 1;
          continue;
        }
      }
    }
    i += 1;
  }
  out
}

pub async fn fetch_media_as_data_url(
  client: &reqwest::Client,
  cookie_header: &str,
  media_url: &str,
  fallback_mime: &str,
  max_bytes: usize,
) -> Option<String> {
  let mut req = client.get(media_url);
  if !cookie_header.trim().is_empty() {
    req = req.header(reqwest::header::COOKIE, cookie_header);
  }
  let resp = req.send().await.ok()?;
  if !resp.status().is_success() {
    return None;
  }
  let content_type = resp
    .headers()
    .get(reqwest::header::CONTENT_TYPE)
    .and_then(|v| v.to_str().ok())
    .map(|s| s.split(';').next().unwrap_or(s).trim().to_string())
    .filter(|s| !s.is_empty());
  if let Some(len) = resp.content_length() {
    if len as usize > max_bytes {
      return None;
    }
  }
  let bytes = resp.bytes().await.ok()?;
  if bytes.is_empty() || bytes.len() > max_bytes {
    return None;
  }
  // Content-Type 缺失/octet-stream/与文件头明显不符时以 magic
  // bytes 为准——调用方写死的 fallback（历史上是 image/png）
  // 只在文件头也认不出时才兜底，不再把真 JPEG 标成 png。
  let resolved = crate::mime_sniff::resolve_mime(content_type.as_deref(), &bytes);
  let mime = if resolved == "application/octet-stream" {
    crate::mime_sniff::normalize_declared_mime(Some(fallback_mime)).unwrap_or(resolved)
  } else {
    resolved
  };
  let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
  Some(format!("data:{mime};base64,{b64}"))
}

pub fn is_safe_public_url(raw: &str, require_https: bool) -> bool {
  let Ok(parsed) = url::Url::parse(raw.trim()) else {
    return false;
  };

  let scheme_ok = if require_https {
    parsed.scheme() == "https"
  } else {
    matches!(parsed.scheme(), "http" | "https")
  };

  if !scheme_ok {
    return false;
  }

  let is_forbidden_v4 = |ip: std::net::Ipv4Addr| -> bool {
    let oct = ip.octets();

    ip.is_loopback()
      || ip.is_private()
      || ip.is_link_local()
      || ip.is_unspecified()
      || ip.is_broadcast()
      || ip.is_multicast()
      || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64)
  };

  match parsed.host() {
    None => false,
    Some(url::Host::Domain(dom)) => {
      let host = dom.trim_end_matches('.').to_ascii_lowercase();

      !host.is_empty() && host != "localhost" && !host.ends_with(".localhost")
    }
    Some(url::Host::Ipv4(ip)) => !is_forbidden_v4(ip),
    Some(url::Host::Ipv6(ip)) => {
      if let Some(v4) = ip.to_ipv4_mapped() {
        return !is_forbidden_v4(v4);
      }

      let seg0 = ip.segments()[0];

      let is_ula = (seg0 & 0xfe00) == 0xfc00;

      let is_link_local = (seg0 & 0xffc0) == 0xfe80;

      !(ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_ula || is_link_local)
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn extract_markdown_media_deduplicates_and_classifies() {
    let md = "看图 ![img](https://cdn.example.com/a.png) 和 ![vid](https://cdn.example.com/b.mp4) 以及重复 ![dup](https://cdn.example.com/a.png)";
    let list = extract_markdown_media(md);
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].kind, "image");
    assert_eq!(list[0].url, "https://cdn.example.com/a.png");
    assert_eq!(list[1].kind, "video");
  }

  #[test]
  fn waf_403_classification_boundaries() {
    // 401 恒登出，哪怕 body 是 HTML。
    assert_eq!(
      classify_auth_status(401, "<html>Just a moment</html>"),
      Some(AuthStatusClass::NeedsAuth)
    );
    // 403 + HTML/WAF 页改判查节点。
    for body in [
      "<!DOCTYPE html><html>Just a moment...</html>",
      "<html><head><title>Attention Required! | Cloudflare</title></head></html>",
      "Access denied",
    ] {
      assert_eq!(
        classify_auth_status(403, body),
        Some(AuthStatusClass::WafBlocked),
        "body {body}"
      );
    }
    // 403 JSON / 空 / 未知文案保持登出，JSON 带 cloudflare 字样也不豁免。
    for body in [
      r#"{"error":"session expired"}"#,
      r#"{"error":"cloudflare blocked"}"#,
      "",
      "forbidden",
    ] {
      assert_eq!(
        classify_auth_status(403, body),
        Some(AuthStatusClass::NeedsAuth),
        "body {body}"
      );
    }
    assert_eq!(classify_auth_status(200, "<html>ok</html>"), None);
    assert_eq!(classify_auth_status(502, "<html>bad gateway</html>"), None);
  }

  #[test]
  fn send_certainty_classification_boundaries() {
    // 连接阶段错误：请求字节没写出；其余（超时/断连等）可能已写出。
    assert_eq!(classify_http_send_error_flags(true), SendCertainty::NotSent);
    assert_eq!(
      classify_http_send_error_flags(false),
      SendCertainty::MayHaveSent
    );
    // 4xx 明确拒绝；5xx/3xx 不保证没先建任务。
    for status in [400, 401, 403, 404, 422, 429, 499] {
      assert_eq!(
        classify_http_status_after_send(status),
        SendCertainty::NotSent,
        "status {status}"
      );
    }
    for status in [301, 500, 502, 503, 504] {
      assert_eq!(
        classify_http_status_after_send(status),
        SendCertainty::MayHaveSent,
        "status {status}"
      );
    }
  }

  #[test]
  fn from_send_error_only_falls_back_when_not_sent() {
    let not_sent = ProtocolOutcome::<ProtocolReply>::from_send_error(
      ProtocolSendError::not_sent("连接失败".to_string()),
      String::new(),
      None,
    );
    assert!(matches!(not_sent, ProtocolOutcome::FallbackWebView(m) if m == "连接失败"));

    let maybe = ProtocolOutcome::<ProtocolReply>::from_send_error(
      ProtocolSendError::may_have_sent("等待回复超时".to_string()),
      "部分正文".to_string(),
      Some("https://example.com/chat/1".to_string()),
    );
    match maybe {
      ProtocolOutcome::SentUnconfirmed {
        partial_text,
        thread_url,
        reason,
      } => {
        assert_eq!(partial_text, "部分正文");
        assert_eq!(thread_url.as_deref(), Some("https://example.com/chat/1"));
        assert_eq!(reason, "等待回复超时");
      }
      other => panic!("可能已发出绝不能回退网页: {other:?}"),
    }
    assert!(sent_unconfirmed_message("等待回复超时").starts_with("已发送待确认："));
  }
}
