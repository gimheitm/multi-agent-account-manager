use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProviderId(String);

impl ProviderId {
  pub fn muse() -> Self {
    Self("muse".to_string())
  }

  pub fn hark() -> Self {
    Self("hark".to_string())
  }

  pub fn gemini() -> Self {
    Self("gemini".to_string())
  }

  pub fn today() -> Self {
    Self("today".to_string())
  }

  pub fn api() -> Self {
    Self("api".to_string())
  }

  pub fn cli() -> Self {
    Self("cli".to_string())
  }

  pub fn as_str(&self) -> &str {
    &self.0
  }

  pub fn is_muse(&self) -> bool {
    self.0 == "muse"
  }

  pub fn is_hark(&self) -> bool {
    self.0 == "hark"
  }

  pub fn is_gemini(&self) -> bool {
    self.0 == "gemini"
  }

  pub fn is_today(&self) -> bool {
    self.0 == "today"
  }

  pub fn is_api(&self) -> bool {
    self.0 == "api"
  }

  pub fn is_cli(&self) -> bool {
    self.0 == "cli"
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  pub fn is_external(&self) -> bool {
    self.is_api() || self.is_cli()
  }

  pub fn is_builtin(&self) -> bool {
    self.is_muse() || self.is_hark() || self.is_gemini() || self.is_today()
  }

  pub fn parse(value: &str) -> Option<Self> {
    let clean = value.trim().to_ascii_lowercase();
    if clean == "muse" || clean == "hark" || clean == "gemini" || clean == "today" || clean == "api" || clean == "cli" {
      Some(Self(clean))
    } else {
      None
    }
  }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderInfo {
  pub id: ProviderId,
  pub name: String,
  pub short_name: String,
  pub enabled: bool,
  pub status_text: String,
  pub entry_url: String,
  pub homepage_url: String,
  pub callback_origins: Vec<String>,
  pub verified_methods: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ProviderSpec {
  pub info: ProviderInfo,
  pub allowed_hosts: Vec<String>,
}

pub fn builtin_provider_specs() -> Vec<ProviderSpec> {
  vec![
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::muse(),
        name: "Muse · Meta".to_string(),
        short_name: "Muse".to_string(),
        enabled: true,
        status_text: "已启用".to_string(),
        entry_url: "https://muse.ai/".to_string(),
        homepage_url: "https://muse.ai/".to_string(),
        callback_origins: vec![
          "https://muse.ai".to_string(),
          "https://www.muse.ai".to_string(),
        ],
        verified_methods: vec!["email".to_string(), "phone".to_string()],
      },
      allowed_hosts: vec![
        "muse.ai".to_string(),
        "meta.com".to_string(),
        "meta.ai".to_string(),
        "metaaiusercontent.com".to_string(),
        "ecto1usercontent.com".to_string(),
        "meta-agents-apps.workers.dev".to_string(),
        "facebook.com".to_string(),
        "fbsbx.com".to_string(),
        "fbcdn.net".to_string(),
        "instagram.com".to_string(),
        "cdninstagram.com".to_string(),
        "fb.com".to_string(),
        "appleid.apple.com".to_string(),
        "idmsa.apple.com".to_string(),
      ],
    },
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::hark(),
        name: "Hark".to_string(),
        short_name: "Hark".to_string(),
        enabled: true,
        status_text: "已启用".to_string(),
        entry_url: "https://app.hark.com/".to_string(),
        homepage_url: "https://hark.com/".to_string(),
        callback_origins: vec![
          "https://app.hark.com".to_string(),
          "https://hark.com".to_string(),
        ],
        verified_methods: vec![
          "email".to_string(),
          "phone".to_string(),
          "apple".to_string(),
        ],
      },
      allowed_hosts: vec![
        "app.hark.com".to_string(),
        "hark.com".to_string(),
        "appleid.apple.com".to_string(),
        "idmsa.apple.com".to_string(),
      ],
    },
    // Gemini 原生协议接入（上游 v0.9.1）：默认纯协议，系统浏览器
    // 登录回填 Cookie 后走协议发送；网页实验开启时复用同一隔离
    // profile 打开 entry_url，仍禁止内嵌 Google 登录（风控）。
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::gemini(),
        name: "Gemini · Google".to_string(),
        short_name: "Gemini".to_string(),
        enabled: true,
        status_text: "已启用".to_string(),
        entry_url: "https://gemini.google.com/app".to_string(),
        homepage_url: "https://gemini.google.com/app".to_string(),
        callback_origins: vec!["https://gemini.google.com".to_string()],
        verified_methods: vec!["cookie".to_string()],
      },
      allowed_hosts: vec![
        "gemini.google.com".to_string(),
        "google.com".to_string(),
        "accounts.google.com".to_string(),
        "googleusercontent.com".to_string(),
        "lh3.googleusercontent.com".to_string(),
        "content-push.googleapis.com".to_string(),
        "gstatic.com".to_string(),
        "googleapis.com".to_string(),
      ],
    },
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::today(),
        name: "Today AI".to_string(),
        short_name: "Today".to_string(),
        enabled: true,
        status_text: "已启用".to_string(),
        entry_url: "https://todayai.cn/".to_string(),
        homepage_url: "https://todayai.cn/".to_string(),
        callback_origins: vec!["https://todayai.cn".to_string()],
        verified_methods: vec!["phone".to_string()],
      },
      allowed_hosts: vec!["todayai.cn".to_string()],
    },
  ]
}

pub fn resolve_provider(id: &ProviderId) -> Option<ProviderSpec> {
  if !id.is_builtin() {
    return None;
  }
  builtin_provider_specs()
    .into_iter()
    .find(|p| &p.info.id == id)
}

pub fn all_provider_infos() -> Vec<ProviderInfo> {
  builtin_provider_specs()
    .into_iter()
    .map(|p| p.info)
    .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavigationDecision {
  AllowBlank,
  AllowHttps,
  ExternalGoogleOAuth,
  Deny,
}

pub fn host_matches(host: &str, domain: &str) -> bool {
  if host.eq_ignore_ascii_case(domain) {
    return true;
  }
  let suffix = format!(".{}", domain.to_ascii_lowercase());
  host.to_ascii_lowercase().ends_with(&suffix)
}

pub(crate) const EMBEDDED_WIDGET_HOSTS: &[&str] = &[
  "challenges.cloudflare.com",
  "turnstile.cloudflare.com",
  "hcaptcha.com",
  "recaptcha.net",
  "recaptcha.google.com",
  "gstatic.com",
  "fbsbx.com",
  "arkoselabs.com",
  "funcaptcha.com",
  "friendlycaptcha.com",
  "geetest.com",
  "captcha-delivery.com",
  "firebaseapp.com",
  "stripe.com",
  "stripecdn.com",
  // Gemini Canvas/报告卡片在 *.scf.usercontent.goog 沙箱 iframe
  // 里渲染；不放行时顶层跳转/卡片内链接会被当外链拦截，卡片
  // 只剩 “Couldn't load this content”。只进嵌入名单，不进
  // allowed_hosts，避免扩大 Cookie 读取/同步作用域。
  "usercontent.goog",
];

/// Gemini 回复里的 Google 文档/云端硬盘链接：顶层导航本就经
/// allowed_hosts 的 google.com 放行，但链接多为 target=_blank，
/// 走弹窗路径时会被 Gemini 弹窗拦截交系统浏览器——丢账号隔离
/// profile 登录态与账号代理，文档打不开/渲染错误。这两个域名
/// 改为同页导航（同 profile/代理/登录态）；不进 allowed_hosts
/// 新增项（google.com 已覆盖导航判定），Cookie 读取/同步作用域
/// 不扩大，accounts.google.com 登录拦截不变。
pub(crate) const GEMINI_WORKSPACE_HOSTS: &[&str] = &["docs.google.com", "drive.google.com"];

pub(crate) fn is_gemini_workspace_url(url: &Url) -> bool {
  url.scheme() == "https"
    && url
      .host_str()
      .is_some_and(|host| GEMINI_WORKSPACE_HOSTS.iter().any(|allowed| host_matches(host, allowed)))
}

fn is_embedded_widget_url(url: &Url, host: &str) -> bool {
  if EMBEDDED_WIDGET_HOSTS.iter().any(|allowed| host_matches(host, allowed)) {
    return true;
  }
  (host.eq_ignore_ascii_case("www.google.com") || host.eq_ignore_ascii_case("google.com"))
    && url.path().starts_with("/recaptcha")
}

pub fn classify_top_level_url(spec: &ProviderSpec, url: &Url, allow_blank: bool) -> NavigationDecision {
  let raw = url.as_str();
  if raw == "about:srcdoc"
    || raw.starts_with("blob:https://")
    || raw.starts_with("blob:null/")
  {
    return NavigationDecision::AllowBlank;
  }
  if allow_blank && raw == "about:blank" {
    return NavigationDecision::AllowBlank;
  }
  if url.scheme() != "https" {
    return NavigationDecision::Deny;
  }
  let Some(host) = url.host_str() else {
    return NavigationDecision::Deny;
  };
  if host_matches(host, "accounts.google.com") {
    return NavigationDecision::ExternalGoogleOAuth;
  }
  if spec.allowed_hosts.iter().any(|allowed| host_matches(host, allowed))
    || is_embedded_widget_url(url, host)
  {
    NavigationDecision::AllowHttps
  } else {
    NavigationDecision::Deny
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn gemini_canvas_usercontent_iframe_host_is_allowed() {
    let spec = resolve_provider(&ProviderId::gemini()).unwrap();
    let url = Url::parse("https://abc123.scf.usercontent.goog/card").unwrap();
    assert_eq!(
      classify_top_level_url(&spec, &url, false),
      NavigationDecision::AllowHttps
    );
    // 只进嵌入名单：Cookie 读取/同步作用域不扩大到该域。
    assert!(!spec
      .allowed_hosts
      .iter()
      .any(|h| host_matches("abc123.scf.usercontent.goog", h)));
    let evil = Url::parse("https://usercontent.goog.evil.example/card").unwrap();
    assert_eq!(
      classify_top_level_url(&spec, &evil, false),
      NavigationDecision::Deny
    );
  }

  #[test]
  fn gemini_workspace_docs_drive_urls_are_in_page() {
    let spec = resolve_provider(&ProviderId::gemini()).unwrap();
    for raw in [
      "https://docs.google.com/document/d/abc/edit",
      "https://drive.google.com/file/d/abc/view",
    ] {
      let url = Url::parse(raw).unwrap();
      assert!(is_gemini_workspace_url(&url), "{raw}");
      // 顶层导航本就放行（google.com），同页打开不新增作用域。
      assert_eq!(
        classify_top_level_url(&spec, &url, false),
        NavigationDecision::AllowHttps
      );
    }
    // 登录与仿冒域名不进同页路径。
    for raw in [
      "https://accounts.google.com/signin",
      "https://docs.google.com.evil.example/document/d/abc",
      "http://docs.google.com/document/d/abc",
      "https://gemini.google.com/app",
    ] {
      assert!(!is_gemini_workspace_url(&Url::parse(raw).unwrap()), "{raw}");
    }
  }
}

pub fn is_verified_callback_origin(spec: &ProviderSpec, url: &Url) -> bool {
  if url.scheme() != "https" {
    return false;
  }
  let origin = url.origin().ascii_serialization();
  spec
    .info
    .callback_origins
    .iter()
    .any(|allowed| allowed.eq_ignore_ascii_case(&origin))
}
