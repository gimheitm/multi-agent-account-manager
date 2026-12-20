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
  // 上游 v0.9.5 新增媒体/嵌入域：按 hybrid 先例只进嵌入名单
  // （导航放行、不扩 Cookie 读取/同步作用域），不进 allowed_hosts。
  "d2wd4rtwmj1kpu.cloudfront.net",
  "youtube.com",
  "youtube-nocookie.com",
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

/// Workspace 链接自带的账号序号：查询参数 `authuser=<n>` 或路径
/// `/u/<n>/` 形式（docs 的 /document/u/<n>/d/...、drive 的
/// /drive/u/<n>/...）。authuser 也可能是邮箱等非数字值，此时
/// 返回 None，但 has 判定仍为真（不覆盖链接自带身份）。
pub(crate) fn gemini_workspace_authuser(url: &Url) -> Option<u32> {
  for (key, value) in url.query_pairs() {
    if key == "authuser" {
      return value.parse::<u32>().ok();
    }
  }
  let segments: Vec<&str> = url.path_segments()?.collect();
  segments.windows(2).find_map(|pair| {
    if pair[0] == "u" {
      pair[1].parse::<u32>().ok()
    } else {
      None
    }
  })
}

pub(crate) fn gemini_workspace_has_authuser(url: &Url) -> bool {
  if url.query_pairs().any(|(key, _)| key == "authuser") {
    return true;
  }
  let Some(segments) = url.path_segments() else {
    return false;
  };
  let segments: Vec<&str> = segments.collect();
  segments
    .windows(2)
    .any(|pair| pair[0] == "u" && pair[1].parse::<u32>().is_ok())
}

/// 链接无 authuser 时补账号持久化序号：Gemini 入口走 /u/<n>/agent
/// 时，文档链接若不带序号，docs/drive 会按 profile 默认账号打开，
/// 序号与文档所属账号不一致时 Google 返回 401 错误页。已有
/// authuser（数字或邮箱）原样保留，不改链接自带身份；其余查询
/// 参数与 fragment 原样保留。只补查询参数形式，不改写路径为
/// /u/<n>/：docs/drive 两种形式都认，查询参数不动文档路径结构。
pub(crate) fn gemini_workspace_with_authuser(url: &Url, auth_user: u32) -> Url {
  let mut out = url.clone();
  if gemini_workspace_has_authuser(url) {
    return out;
  }
  out
    .query_pairs_mut()
    .append_pair("authuser", &auth_user.to_string());
  out
}

/// 去掉链接自带的 authuser（查询参数 + 路径 /u/<n>/ 段）：仅作
/// 401 兜底重试——链接序号与账号持久化序号不一致（或账号无持久
/// 化序号、入口走默认账号）时，序号指向 profile 里不存在的账号
/// 槽位正是 Google 401 的典型成因，去掉后按默认账号重试一次。
pub(crate) fn gemini_workspace_without_authuser(url: &Url) -> Url {
  let mut out = url.clone();
  let kept: Vec<(String, String)> = url
    .query_pairs()
    .filter(|(key, _)| key != "authuser")
    .map(|(key, value)| (key.into_owned(), value.into_owned()))
    .collect();
  if kept.is_empty() {
    out.set_query(None);
  } else {
    out
      .query_pairs_mut()
      .clear()
      .extend_pairs(kept.iter().map(|(key, value)| (key.as_str(), value.as_str())));
  }
  if let Some(segments) = url.path_segments() {
    let segments: Vec<&str> = segments.collect();
    if let Some(idx) = segments
      .windows(2)
      .position(|pair| pair[0] == "u" && pair[1].parse::<u32>().is_ok())
    {
      let mut kept_segments: Vec<&str> = segments[..idx].to_vec();
      kept_segments.extend_from_slice(&segments[idx + 2..]);
      let trailing_slash = url.path().ends_with('/') && !kept_segments.is_empty();
      let mut path = format!("/{}", kept_segments.join("/"));
      if trailing_slash && !path.ends_with('/') {
        path.push('/');
      }
      out.set_path(&path);
    }
  }
  out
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

  #[test]
  fn gemini_workspace_authuser_added_only_when_missing() {
    // 无序号：补持久化序号，其余参数与 fragment 保留。
    let url = Url::parse("https://docs.google.com/document/d/abc/edit?usp=sharing#heading=h.1")
      .unwrap();
    assert!(!gemini_workspace_has_authuser(&url));
    assert_eq!(gemini_workspace_authuser(&url), None);
    assert_eq!(
      gemini_workspace_with_authuser(&url, 2).as_str(),
      "https://docs.google.com/document/d/abc/edit?usp=sharing&authuser=2#heading=h.1"
    );
    // 已有查询序号：不改。
    let url = Url::parse("https://docs.google.com/document/d/abc/edit?authuser=1").unwrap();
    assert!(gemini_workspace_has_authuser(&url));
    assert_eq!(gemini_workspace_authuser(&url), Some(1));
    assert_eq!(gemini_workspace_with_authuser(&url, 2), url);
    // 路径 /u/<n>/ 形式（docs/drive 规范化后的形态）：不改。
    for (raw, idx) in [
      ("https://docs.google.com/document/u/3/d/abc/edit", 3),
      ("https://drive.google.com/drive/u/0/my-drive", 0),
    ] {
      let url = Url::parse(raw).unwrap();
      assert!(gemini_workspace_has_authuser(&url), "{raw}");
      assert_eq!(gemini_workspace_authuser(&url), Some(idx), "{raw}");
      assert_eq!(gemini_workspace_with_authuser(&url, 2), url, "{raw}");
    }
    // authuser 为邮箱：算已有身份，序号未知，不覆盖。
    let url = Url::parse("https://drive.google.com/file/d/abc/view?authuser=a%40b.example")
      .unwrap();
    assert!(gemini_workspace_has_authuser(&url));
    assert_eq!(gemini_workspace_authuser(&url), None);
    assert_eq!(gemini_workspace_with_authuser(&url, 2), url);
  }

  #[test]
  fn gemini_workspace_without_authuser_strips_query_and_path() {
    let url = Url::parse("https://docs.google.com/document/d/abc/edit?authuser=2&usp=sharing")
      .unwrap();
    assert_eq!(
      gemini_workspace_without_authuser(&url).as_str(),
      "https://docs.google.com/document/d/abc/edit?usp=sharing"
    );
    let url = Url::parse("https://docs.google.com/document/u/2/d/abc/edit").unwrap();
    assert_eq!(
      gemini_workspace_without_authuser(&url).as_str(),
      "https://docs.google.com/document/d/abc/edit"
    );
    let url = Url::parse("https://drive.google.com/drive/u/1/my-drive").unwrap();
    assert_eq!(
      gemini_workspace_without_authuser(&url).as_str(),
      "https://drive.google.com/drive/my-drive"
    );
    // 无序号时原样。
    let url = Url::parse("https://docs.google.com/document/d/abc/edit?usp=sharing").unwrap();
    assert_eq!(gemini_workspace_without_authuser(&url), url);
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
