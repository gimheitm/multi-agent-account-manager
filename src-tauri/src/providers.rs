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

  /// 已移除/未知平台的休眠记录：不进任何活跃路径（无入口、无
  /// 协议、无网页、无保活），但账号/群成员/同步数据原样保留，
  /// 回滚到含该平台的版本即可继续用。删除平台 ≠ 删除数据。
  pub fn is_dormant(&self) -> bool {
    !self.is_builtin() && !self.is_external()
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
    self.is_muse() || self.is_hark() || self.is_today()
  }

  /// 活跃入口解析（命令/新建/切换）：只认当前平台，已移除的
  /// 平台（如 gemini）一律拒绝，休眠记录不能被重新激活。
  pub fn parse(value: &str) -> Option<Self> {
    let clean = value.trim().to_ascii_lowercase();
    if clean == "muse" || clean == "hark" || clean == "today" || clean == "api" || clean == "cli" {
      Some(Self(clean))
    } else {
      None
    }
  }

  /// 存储/同步包里的 provider 解析：未知/已移除平台也接受并
  /// 原样保留（休眠），只拒绝明显坏掉的标识（空/过长/非法字符），
  /// 避免加载或合并时把整条账号记录丢掉。
  pub fn from_stored(value: &str) -> Option<Self> {
    let clean = value.trim().to_ascii_lowercase();
    if clean.is_empty()
      || clean.len() > 32
      || !clean
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
      None
    } else {
      Some(Self(clean))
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
        // 上游 v0.9.5：Muse 备用域，进 allowed_hosts（导航+Cookie）。
        "museai.com".to_string(),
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
  // 上游 v0.9.5 新增媒体/嵌入域：按 hybrid 先例只进嵌入名单
  // （导航放行、不扩 Cookie 读取/同步作用域），不进 allowed_hosts。
  "d2wd4rtwmj1kpu.cloudfront.net",
  "youtube.com",
  "youtube-nocookie.com",
];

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
  fn removed_provider_is_dormant_and_not_parseable_as_active() {
    // 已移除平台：活跃入口拒绝，存储解析保留为休眠记录。
    assert!(ProviderId::parse("gemini").is_none());
    let stored = ProviderId::from_stored(" Gemini ").expect("stored gemini kept");
    assert_eq!(stored.as_str(), "gemini");
    assert!(stored.is_dormant());
    assert!(!stored.is_builtin());
    assert!(resolve_provider(&stored).is_none());
    // 未知平台同样休眠保留；坏标识拒绝。
    assert!(ProviderId::from_stored("some-future-ai").unwrap().is_dormant());
    assert!(ProviderId::from_stored("").is_none());
    assert!(ProviderId::from_stored("bad id!").is_none());
    // 活跃顺序 Muse / Hark / Today。
    let infos = all_provider_infos();
    let ids: Vec<&str> = infos.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, vec!["muse", "hark", "today"]);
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
