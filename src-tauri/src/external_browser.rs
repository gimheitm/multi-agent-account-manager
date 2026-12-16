#![cfg_attr(not(windows), allow(dead_code))]

// 外部浏览器（Chrome/Edge）免登实验版，Windows 专用。
//
// 做法：每个账号一个独立 profile，启动 about:blank 后经 CDP 把叠号里已有的
// Cookie 逐条注入并读回自检，确认无误才导航到 Muse。浏览器进程独立于叠号
// 运行，叠号退出不杀它；Cookie 只从叠号单向注入，绝不回写。
//
// 调试通道取舍：用 --remote-debugging-address=127.0.0.1 --remote-debugging-port=0
// （系统随机分配端口，写在 profile/DevToolsActivePort）。另一条路
// --remote-debugging-pipe 在 Windows 上要继承句柄 + STARTUPINFOEX 拼装，本机
// 没有 Windows 真机可验证，实验版不冒这个险。代价如实记下：这个 CDP 端口在
// 本机无认证、浏览器运行期间常开（同机其他进程理论上能连），换来的是不用重启
// 浏览器就能保住 session cookie（重启会丢 session cookie，免登也就没意义了）。
// 端口只绑 127.0.0.1，不对局域网暴露。
//
// 分流方向（Boss 定的）：默认直连，只有 Muse 相关域 + Chrome 商店必需域走账号
// 代理。代理分支绝不带 ;DIRECT 兜底，代理挂了就报错，Muse 流量不许悄悄直连
// （fail-closed）；国内站不在名单里，自然直连，不会经美国节点异地登录。
//
// Cookie 值绝不进日志、错误信息或文件；错误里最多报域和数量。

use crate::platform::ImportedCookieSpec;
use base64::Engine as _;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

// 注意：故意不 derive Debug——里面有 Cookie 值，不给任何 {:?} 误打日志的机会。
pub struct LaunchRequest {
  pub account_key: String,
  pub uuid: String,
  pub app_data_dir: PathBuf,
  pub proxy: url::Url,
  pub cookies: Vec<ImportedCookieSpec>,
}

#[derive(Debug, Clone)]
pub struct LaunchOutcome {
  pub already_running: bool,
  pub browser_name: String,
  pub injected: usize,
  pub session_cookies: usize,
  pub persistent_cookies: usize,
  pub skipped: usize,
}

fn already_running_outcome(browser_name: &str) -> LaunchOutcome {
  LaunchOutcome {
    already_running: true,
    browser_name: browser_name.to_string(),
    injected: 0,
    session_cookies: 0,
    persistent_cookies: 0,
    skipped: 0,
  }
}

/// 代理白名单：命中（apex 或任意子域）走账号代理，其余一律直连。
///
/// 前一段与 providers.rs 的 Muse allowed_hosts 同源，另加 facebook.net
/// （Meta 静态/图床旧域）和 metaaivm.com——后者不在 providers 表里，但
/// protocol_muse.rs 证实 Muse 的 VM 网关就在 *.metaaivm.com（hatch.、
/// 区域子域），网页端连 VM 也走它；漏了它 Muse 页面的 VM 连接会直连，
/// fail-closed 就破了。官方扩展的后端大概率也在 muse.ai / Meta 域内，
/// 但这一点没有真机抓包验证过——如果扩展连不上，先查它到底请求了哪个域，
/// 再往这里加，不要凭猜扩大名单。whatsapp.net 之类用不上，不加。
///
/// 后一段是 Chrome 商店必需域，克制收录，绝不整域放行 google.com /
/// googleapis.com：
/// - chromewebstore.google.com：商店页面本身
/// - clients2.google.com：扩展 crx 下载/更新的旧通道
/// - update.googleapis.com：扩展/组件更新检查
/// - clients.google.com：商店与浏览器服务配置
/// - dl.google.com：下载通道
/// - googleusercontent.com：商店图标/截图（lh3 等子域）
/// - gstatic.com：静态资源与字体文件（www.gstatic.com、fonts.gstatic.com）
/// - fonts.googleapis.com：字体 CSS（只收这个子域，不整域 googleapis.com）
/// - accounts.google.com / oauth2.googleapis.com：免登失败时手动登 Google、
///   或扩展走 Google 登录要用；代价是这个 profile 里 Google 账号流量经账号
///   节点出口，实验版接受，介意可删这两条
const PROXY_DOMAINS: &[&str] = &[
  "muse.ai",
  "metaaivm.com",
  "meta.com",
  "meta.ai",
  "metaaiusercontent.com",
  "ecto1usercontent.com",
  "meta-agents-apps.workers.dev",
  "facebook.com",
  "facebook.net",
  "fbsbx.com",
  "fbcdn.net",
  "instagram.com",
  "cdninstagram.com",
  "fb.com",
  "appleid.apple.com",
  "idmsa.apple.com",
  "chromewebstore.google.com",
  "clients2.google.com",
  "update.googleapis.com",
  "clients.google.com",
  "dl.google.com",
  "googleusercontent.com",
  "gstatic.com",
  "fonts.googleapis.com",
  "accounts.google.com",
  "oauth2.googleapis.com",
];

fn normalize_host(host: &str) -> String {
  host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// 与 PAC 脚本同源的判定（PAC 里的 JS 是同一份名单、同一套匹配），供测试和
/// 将来的 UI 说明用。apex 本身或「.名单域」结尾才算命中，fakemuse.ai、
/// muse.ai.evil.com 都不算。
#[allow(dead_code)] // 目前只有测试在用（运行时判定在 PAC 的 JS 里）
fn host_goes_proxy(host: &str) -> bool {
  let host = normalize_host(host);
  PROXY_DOMAINS
    .iter()
    .any(|d| host == *d || host.strip_suffix(d).is_some_and(|p| p.ends_with('.')))
}

/// uuid 拼进 profile 路径前安全化：只留 [A-Za-z0-9-]，滤完为空视为无效。
fn sanitize_uuid(uuid: &str) -> Option<String> {
  let cleaned: String = uuid
    .chars()
    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
    .collect();
  if cleaned.is_empty() {
    None
  } else {
    Some(cleaned)
  }
}

/// 调用方保证 proxy 是 http 无账密的本机桥，这里再校验一遍：账密绝不能进
/// 命令行/PAC（同机进程都看得到）。返回 PAC 里用的 host:port。
fn validate_proxy(proxy: &url::Url) -> Result<String, String> {
  if proxy.scheme() != "http" {
    return Err("外部浏览器代理必须是 http 本机桥".to_string());
  }
  if !proxy.username().is_empty() || proxy.password().is_some() {
    return Err("外部浏览器代理不能带账密（应先经本机桥）".to_string());
  }
  let host = proxy
    .host_str()
    .ok_or_else(|| "外部浏览器代理缺少主机".to_string())?;
  let port = proxy.port_or_known_default().unwrap_or(80);
  Ok(format!("{host}:{port}"))
}

/// 生成 PAC 脚本。代理分支只有 "PROXY host:port"，绝不加 ;DIRECT 兜底；
/// 默认 "DIRECT"。不用 dnsDomainIs（它对 apex 的行为容易记错），自己写
/// 等于/后缀判定；脚本里不调 dnsResolve，免得代理域先在本机解析一遍泄漏
/// 查询——代理站的 DNS 由代理远端解析，直连站本机解析，正是想要的。
fn build_pac_script(proxy_authority: &str) -> String {
  let domains = PROXY_DOMAINS
    .iter()
    .map(|d| format!("\"{d}\""))
    .collect::<Vec<_>>()
    .join(",");
  format!(
    "function FindProxyForURL(url, host) {{\n\
     host = host.toLowerCase();\n\
     while (host.length > 0 && host.charAt(host.length - 1) === \".\") host = host.slice(0, -1);\n\
     var domains = [{domains}];\n\
     for (var i = 0; i < domains.length; i++) {{\n\
     var d = domains[i];\n\
     if (host === d || (host.length > d.length && host.slice(host.length - d.length - 1) === \".\" + d)) return \"PROXY {proxy_authority}\";\n\
     }}\n\
     return \"DIRECT\";\n\
     }}\n"
  )
}

/// PAC 用 data: URL 内嵌，不落文件。核对过 Chromium 源码
/// net/proxy_resolution/pac_file_fetcher_impl.cc：IsUrlSchemeAllowed 只放行
/// http/https/data，file:// 直接 ERR_DISALLOWED_URL_SCHEME（浏览器会静默
/// 当没有 PAC、全部直连——那正是 fail-closed 最怕的失败方式），而 data:
/// 是源码里明说支持的 base64 PAC 通道，扩展 proxy API 用的也是这个前缀。
/// 脚本由本模块生成且有测试盯着；若 PAC 本身不合法 Chrome 可能回退直连，
/// 所以名单/语法改动必须过下面的测试。
fn pac_data_url(script: &str) -> String {
  format!(
    "data:application/x-ns-proxy-autoconfig;base64,{}",
    base64::engine::general_purpose::STANDARD.encode(script)
  )
}

fn build_launch_args(profile_dir: &Path, pac_url: &str) -> Vec<String> {
  vec![
    format!("--user-data-dir={}", profile_dir.display()),
    "--remote-debugging-address=127.0.0.1".to_string(),
    "--remote-debugging-port=0".to_string(),
    format!("--proxy-pac-url={pac_url}"),
    "--no-first-run".to_string(),
    "--no-default-browser-check".to_string(),
    // QUIC 本应遵守代理设置，但实验版关掉省心，杜绝 Muse 流量绕 PAC 的
    // 疑点；代价是直连站也走 TCP，慢一点而已。
    "--disable-quic".to_string(),
    // 禁非代理 UDP：防页面用 WebRTC 探本机真实 IP（Muse 页面若能探到，
    // 代理就白走了）。代价如实记下：默认直连下国内站的 WebRTC 音视频
    // UDP 也会被禁，可能退 TCP 或不可用；实验版优先防泄漏，Boss 真碰到
    // 国内站音视频需求再议。
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
    "--disk-cache-size=268435456".to_string(),
    "about:blank".to_string(),
  ]
}

/// DevToolsActivePort 两行：端口号、/devtools/browser/<id> 路径。
fn parse_devtools_active_port(text: &str) -> Option<(u16, String)> {
  let mut lines = text.lines();
  let port: u16 = lines.next()?.trim().parse().ok()?;
  if port == 0 {
    return None;
  }
  let path = lines.next()?.trim();
  if !path.starts_with('/') {
    return None;
  }
  Some((port, path.to_string()))
}

/// 解析 `reg query <key> /ve` 输出里的默认值。中文 Windows 上值名可能是
/// 「(默认)」而不是 (Default)，所以认 REG_SZ / REG_EXPAND_SZ 类型列，
/// 不认值名。
fn parse_reg_default_value(output: &str) -> Option<String> {
  for line in output.lines() {
    for ty in ["REG_EXPAND_SZ", "REG_SZ"] {
      if let Some(idx) = line.find(ty) {
        let value = line[idx + ty.len()..].trim().trim_matches('"');
        if !value.is_empty() {
          return Some(value.to_string());
        }
      }
    }
  }
  None
}

fn effective_cookie_path(spec: &ImportedCookieSpec) -> &str {
  if spec.path.is_empty() {
    "/"
  } else {
    &spec.path
  }
}

fn cdp_same_site(spec: &ImportedCookieSpec) -> Option<&'static str> {
  match spec.same_site.as_deref() {
    Some("lax") => Some("Lax"),
    Some("strict") => Some("Strict"),
    Some("none") => Some("None"),
    _ => None,
  }
}

/// ImportedCookieSpec → CDP Network.CookieParam，语义原样搬，不「修正」：
/// - domain 前导点 = 域 Cookie，带 domain（保留前导点）；
/// - 无点 = host-only，不带 domain，改带 url 定位；
/// - max_age None = session cookie，不带 expires，绝不伪造过期时间。
/// __Host-/__Secure- 前缀不合规、SameSite=None 非 Secure 之类 Chrome 可能
/// 拒收的，靠逐条注入 + 读回自检计入 skipped，不在这里改语义蒙混。
fn cookie_param(spec: &ImportedCookieSpec, now_secs: i64) -> Value {
  let mut obj = serde_json::Map::new();
  obj.insert("name".to_string(), json!(spec.name));
  obj.insert("value".to_string(), json!(spec.value));
  obj.insert("path".to_string(), json!(effective_cookie_path(spec)));
  obj.insert("secure".to_string(), json!(spec.secure));
  obj.insert("httpOnly".to_string(), json!(spec.http_only));
  if spec.domain.starts_with('.') {
    obj.insert("domain".to_string(), json!(spec.domain));
  } else {
    let scheme = if spec.secure { "https" } else { "http" };
    obj.insert(
      "url".to_string(),
      json!(format!("{scheme}://{}/", spec.domain)),
    );
  }
  if let Some(same_site) = cdp_same_site(spec) {
    obj.insert("sameSite".to_string(), json!(same_site));
  }
  if let Some(max_age) = spec.max_age_secs {
    obj.insert(
      "expires".to_string(),
      json!((now_secs + max_age) as f64),
    );
  }
  Value::Object(obj)
}

/// 同 name+domain+path 重复时保留最后一条（Chrome 里本来也是后写覆盖，
/// 不去重的话读回自检会拿旧值比，误报失败）。
fn dedupe_cookies(cookies: Vec<ImportedCookieSpec>) -> Vec<ImportedCookieSpec> {
  let mut out: Vec<ImportedCookieSpec> = Vec::new();
  for spec in cookies {
    out.retain(|s| {
      !(s.name == spec.name
        && s.domain.eq_ignore_ascii_case(&spec.domain)
        && effective_cookie_path(s) == effective_cookie_path(&spec))
    });
    out.push(spec);
  }
  out
}

fn is_muse_cookie_domain(domain: &str) -> bool {
  let host = normalize_host(domain.trim_start_matches('.'));
  host == "muse.ai" || host.ends_with(".muse.ai")
}

/// 在 Storage.getCookies 读回结果里找 name+domain+path 相同的一条并逐字段
/// 核对。sameSite 宽容比较：任一侧缺失都不算失败（没设时 Chrome 可能回
/// 默认值，设了也可能不回），两侧都有才比。
fn cookie_readback_confirmed(spec: &ImportedCookieSpec, readback: &[Value]) -> bool {
  let Some(found) = readback.iter().find(|c| {
    c.get("name").and_then(Value::as_str) == Some(spec.name.as_str())
      && c
        .get("domain")
        .and_then(Value::as_str)
        .is_some_and(|d| d.eq_ignore_ascii_case(&spec.domain))
      && c.get("path").and_then(Value::as_str) == Some(effective_cookie_path(spec))
  }) else {
    return false;
  };
  if found.get("value").and_then(Value::as_str) != Some(spec.value.as_str()) {
    return false;
  }
  if found.get("secure").and_then(Value::as_bool) != Some(spec.secure) {
    return false;
  }
  if found.get("httpOnly").and_then(Value::as_bool) != Some(spec.http_only) {
    return false;
  }
  if found.get("session").and_then(Value::as_bool) != Some(spec.max_age_secs.is_none()) {
    return false;
  }
  if let (Some(expected), Some(actual)) =
    (cdp_same_site(spec), found.get("sameSite").and_then(Value::as_str))
  {
    if !expected.eq_ignore_ascii_case(actual) {
      return false;
    }
  }
  true
}

#[cfg(windows)]
pub fn is_running(account_key: &str) -> bool {
  imp::is_running(account_key)
}

#[cfg(not(windows))]
pub fn is_running(_account_key: &str) -> bool {
  false
}

#[cfg(windows)]
pub async fn launch(request: LaunchRequest) -> Result<LaunchOutcome, String> {
  imp::launch(request).await
}

#[cfg(not(windows))]
pub async fn launch(_request: LaunchRequest) -> Result<LaunchOutcome, String> {
  Err("外部浏览器免登实验版仅支持 Windows".to_string())
}

#[cfg(windows)]
mod imp {
  use super::*;
  use futures_util::{SinkExt, StreamExt};
  use std::collections::{BTreeMap, HashMap, HashSet};
  use std::os::windows::process::CommandExt;
  use std::process::{Child, Command, Stdio};
  use std::sync::{Mutex, OnceLock};
  use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
  use tokio_tungstenite::tungstenite::Message;

  const CREATE_NO_WINDOW: u32 = 0x0800_0000;
  const CDP_CALL_TIMEOUT: Duration = Duration::from_secs(10);

  #[derive(Clone, Copy)]
  struct BrowserKind {
    name: &'static str,
    slug: &'static str,
    exe_name: &'static str,
    relative_path: &'static str,
  }

  const CHROME: BrowserKind = BrowserKind {
    name: "Chrome",
    slug: "chrome",
    exe_name: "chrome.exe",
    relative_path: r"Google\Chrome\Application\chrome.exe",
  };
  const EDGE: BrowserKind = BrowserKind {
    name: "Edge",
    slug: "edge",
    exe_name: "msedge.exe",
    relative_path: r"Microsoft\Edge\Application\msedge.exe",
  };

  struct Running {
    child: Child,
    browser_name: String,
  }

  // account_key -> 本次叠号运行内拉起的浏览器。std Child 在 drop/进程退出时
  // 不杀子进程（没设 kill_on_drop，那是 tokio Child 的选项），所以叠号退出
  // 后浏览器照常跑；叠号重启后注册表为空，靠 DevToolsActivePort 探活认回。
  static RUNNING: OnceLock<Mutex<HashMap<String, Running>>> = OnceLock::new();
  static LAUNCHING: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

  fn running_map() -> &'static Mutex<HashMap<String, Running>> {
    RUNNING.get_or_init(|| Mutex::new(HashMap::new()))
  }

  fn launching_set() -> &'static Mutex<HashSet<String>> {
    LAUNCHING.get_or_init(|| Mutex::new(HashSet::new()))
  }

  /// 在跑则回浏览器名；进程已退出顺手清注册表。锁只在同步段里拿，绝不跨 await。
  fn running_browser_name(account_key: &str) -> Option<String> {
    let mut map = running_map().lock().unwrap_or_else(|e| e.into_inner());
    let alive_name = match map.get_mut(account_key) {
      Some(r) => match r.child.try_wait() {
        Ok(None) => Some(r.browser_name.clone()),
        _ => None,
      },
      None => return None,
    };
    if alive_name.is_none() {
      map.remove(account_key);
    }
    alive_name
  }

  pub fn is_running(account_key: &str) -> bool {
    // 只查本进程注册表（同步接口不做网络探活）；叠号重启前拉起的旧浏览器
    // 这里报 false，launch 时会探 DevToolsActivePort 认回，不会双启动。
    running_browser_name(account_key).is_some()
  }

  struct LaunchGuard(String);

  impl Drop for LaunchGuard {
    fn drop(&mut self) {
      launching_set()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&self.0);
    }
  }

  /// 同账号并发 launch 排队等前一个结束（等到后调用方复查注册表，多半直接
  /// already_running），不双启动。等太久明确报错，不无限挂。
  async fn claim_launch(account_key: &str) -> Result<LaunchGuard, String> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
      {
        let mut set = launching_set().lock().unwrap_or_else(|e| e.into_inner());
        if set.insert(account_key.to_string()) {
          return Ok(LaunchGuard(account_key.to_string()));
        }
      }
      if Instant::now() >= deadline {
        return Err("该账号的外部浏览器正在启动中，请稍后再试".to_string());
      }
      tokio::time::sleep(Duration::from_millis(200)).await;
    }
  }

  fn expand_env_vars(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('%') {
      out.push_str(&rest[..start]);
      let after = &rest[start + 1..];
      match after.find('%') {
        Some(end) if end > 0 => {
          let name = &after[..end];
          match std::env::var(name) {
            Ok(value) => out.push_str(&value),
            Err(_) => {
              out.push('%');
              out.push_str(name);
              out.push('%');
            }
          }
          rest = &after[end + 1..];
        }
        _ => {
          out.push('%');
          rest = after;
        }
      }
    }
    out.push_str(rest);
    out
  }

  fn registry_app_path(exe_name: &str) -> Option<PathBuf> {
    let keys = [
      format!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe_name}"),
      format!(r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe_name}"),
      format!(
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\{exe_name}"
      ),
    ];
    for key in keys {
      let output = Command::new("reg.exe")
        .args(["query", &key, "/ve"])
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output();
      let Ok(output) = output else { continue };
      if !output.status.success() {
        continue;
      }
      // reg.exe 输出是系统代码页；路径里的中文用户名经 from_utf8_lossy 可能
      // 变乱码，那种情况 is_file 不过、自动落到下面的常见路径探测。
      let text = String::from_utf8_lossy(&output.stdout);
      if let Some(value) = parse_reg_default_value(&text) {
        let path = PathBuf::from(expand_env_vars(&value));
        if path.is_file() {
          return Some(path);
        }
      }
    }
    None
  }

  fn locate(kind: BrowserKind) -> Option<PathBuf> {
    if let Some(path) = registry_app_path(kind.exe_name) {
      return Some(path);
    }
    for var in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
      if let Ok(base) = std::env::var(var) {
        let path = PathBuf::from(base).join(kind.relative_path);
        if path.is_file() {
          return Some(path);
        }
      }
    }
    None
  }

  // CDP 错误分两类：协议错误（Chrome 回了 error，如某条 Cookie 被拒）可以
  // 跳过继续；传输错误（超时/断开）必须立刻停，不然逐条注入会每条等满超时。
  enum CdpError {
    Protocol(String),
    Transport(String),
  }

  impl CdpError {
    fn into_message(self) -> String {
      match self {
        CdpError::Protocol(m) | CdpError::Transport(m) => m,
      }
    }
  }

  type Ws = tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
  >;

  struct Cdp {
    ws: Ws,
    next_id: u64,
  }

  impl Cdp {
    async fn connect(port: u16, path: &str) -> Result<Self, String> {
      // tungstenite 用 &str 建请求不带 Origin 头，所以不需要
      // --remote-allow-origins（那是给带 Origin 的网页客户端的）。
      let url = format!("ws://127.0.0.1:{port}{path}");
      let (ws, _) =
        tokio::time::timeout(Duration::from_secs(3), tokio_tungstenite::connect_async(url.as_str()))
          .await
          .map_err(|_| "连接浏览器调试通道超时".to_string())?
          .map_err(|e| format!("连接浏览器调试通道失败: {e}"))?;
      Ok(Cdp { ws, next_id: 0 })
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value, CdpError> {
      self.next_id += 1;
      let id = self.next_id;
      let request = json!({ "id": id, "method": method, "params": params }).to_string();
      self
        .ws
        .send(Message::Text(request.into()))
        .await
        .map_err(|e| CdpError::Transport(format!("调试通道发送失败: {e}")))?;
      let deadline = Instant::now() + CDP_CALL_TIMEOUT;
      loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
          return Err(CdpError::Transport(format!("调试通道调用 {method} 超时")));
        }
        let message = tokio::time::timeout(remaining, self.ws.next())
          .await
          .map_err(|_| CdpError::Transport(format!("调试通道调用 {method} 超时")))?;
        let Some(message) = message else {
          return Err(CdpError::Transport("调试通道已断开".to_string()));
        };
        let message =
          message.map_err(|e| CdpError::Transport(format!("调试通道读取失败: {e}")))?;
        let Message::Text(text) = message else {
          continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
          continue;
        };
        // 事件没有 id（或不是本次 id），跳过继续等本次响应。
        if value.get("id").and_then(Value::as_u64) != Some(id) {
          continue;
        }
        if let Some(error) = value.get("error") {
          // 只报错误码不报 message：Cookie 相关的报错文本不值得冒险带出来。
          let code = error.get("code").and_then(Value::as_i64).unwrap_or(0);
          return Err(CdpError::Protocol(format!(
            "调试通道调用 {method} 被浏览器拒绝（错误码 {code}）"
          )));
        }
        return Ok(value.get("result").cloned().unwrap_or(Value::Null));
      }
    }
  }

  fn page_targets(get_targets_result: &Value) -> Vec<(String, String)> {
    get_targets_result
      .get("targetInfos")
      .and_then(Value::as_array)
      .map(|infos| {
        infos
          .iter()
          .filter(|t| t.get("type").and_then(Value::as_str) == Some("page"))
          .filter_map(|t| {
            let id = t.get("targetId").and_then(Value::as_str)?;
            let url = t.get("url").and_then(Value::as_str).unwrap_or("");
            Some((id.to_string(), url.to_string()))
          })
          .collect()
      })
      .unwrap_or_default()
  }

  /// 叠号重启后认回旧浏览器：DevToolsActivePort 存在且 CDP 真能连通并回
  /// getTargets 才算在跑（路径里带浏览器实例 id，旧文件撞上别的进程基本
  /// 连不上）。尽量把 Muse 页置前——Windows 前台窗口限制下不保证成功。
  async fn probe_existing(profile_dir: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(profile_dir.join("DevToolsActivePort")) else {
      return false;
    };
    let Some((port, path)) = parse_devtools_active_port(&text) else {
      return false;
    };
    let Ok(mut cdp) = Cdp::connect(port, &path).await else {
      return false;
    };
    let Ok(result) = cdp.call("Target.getTargets", json!({})).await else {
      return false;
    };
    let pages = page_targets(&result);
    let target = pages
      .iter()
      .find(|(_, url)| url.starts_with("https://muse.ai"))
      .or_else(|| pages.first());
    if let Some((target_id, _)) = target {
      let _ = cdp
        .call("Target.activateTarget", json!({ "targetId": target_id }))
        .await;
    }
    true
  }

  struct InjectCounts {
    injected: usize,
    session_cookies: usize,
    persistent_cookies: usize,
    skipped: usize,
  }

  async fn wait_for_cdp(child: &mut Child, profile_dir: &Path) -> Result<Cdp, String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    let (port, path) = loop {
      if let Ok(Some(status)) = child.try_wait() {
        return Err(format!(
          "外部浏览器启动后很快退出（{status}），可能该 profile 已被一个调试通道不通的旧实例占用"
        ));
      }
      if let Ok(text) = std::fs::read_to_string(profile_dir.join("DevToolsActivePort")) {
        if let Some(found) = parse_devtools_active_port(&text) {
          break found;
        }
      }
      if Instant::now() >= deadline {
        return Err("等待外部浏览器调试通道超时（15 秒）".to_string());
      }
      tokio::time::sleep(Duration::from_millis(150)).await;
    };
    // 文件写出来到端口真能连之间可能差一瞬，短重试几次。
    let mut last_error = String::new();
    for _ in 0..10 {
      match Cdp::connect(port, &path).await {
        Ok(cdp) => return Ok(cdp),
        Err(e) => last_error = e,
      }
      tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Err(last_error)
  }

  async fn inject_and_navigate(
    child: &mut Child,
    profile_dir: &Path,
    cookies: Vec<ImportedCookieSpec>,
  ) -> Result<InjectCounts, String> {
    let mut cdp = wait_for_cdp(child, profile_dir).await?;
    let cookies = dedupe_cookies(cookies);
    let now_secs = SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .map(|d| d.as_secs() as i64)
      .unwrap_or(0);

    // 逐条注入：单条被 Chrome 拒（前缀不合规等）不拖垮全部，成败统一以
    // 下面的读回自检为准。
    for spec in &cookies {
      match cdp
        .call(
          "Storage.setCookies",
          json!({ "cookies": [cookie_param(spec, now_secs)] }),
        )
        .await
      {
        Ok(_) | Err(CdpError::Protocol(_)) => {}
        Err(e @ CdpError::Transport(_)) => return Err(e.into_message()),
      }
    }

    let result = cdp
      .call("Storage.getCookies", json!({}))
      .await
      .map_err(CdpError::into_message)?;
    let readback = result
      .get("cookies")
      .and_then(Value::as_array)
      .cloned()
      .unwrap_or_default();

    let mut counts = InjectCounts {
      injected: 0,
      session_cookies: 0,
      persistent_cookies: 0,
      skipped: 0,
    };
    let mut muse_failures: BTreeMap<String, usize> = BTreeMap::new();
    for spec in &cookies {
      if cookie_readback_confirmed(spec, &readback) {
        counts.injected += 1;
        if spec.max_age_secs.is_none() {
          counts.session_cookies += 1;
        } else {
          counts.persistent_cookies += 1;
        }
      } else if is_muse_cookie_domain(&spec.domain) {
        *muse_failures
          .entry(spec.domain.to_ascii_lowercase())
          .or_insert(0) += 1;
      } else {
        counts.skipped += 1;
      }
    }
    if !muse_failures.is_empty() {
      // Muse 的 Cookie 没注全就开浏览器只会看到登录页，还可能让用户在错误
      // 状态下操作；宁可整次失败（调用方杀进程）。只报域和数量。
      let detail = muse_failures
        .iter()
        .map(|(domain, n)| format!("{domain}×{n}"))
        .collect::<Vec<_>>()
        .join("、");
      return Err(format!("Muse Cookie 注入自检失败（{detail}），已关闭外部浏览器"));
    }

    // 注入确认后才导航。先记下旧 about:blank 页，开 Muse 后尽量关掉。
    let old_pages = cdp
      .call("Target.getTargets", json!({}))
      .await
      .map(|r| page_targets(&r))
      .unwrap_or_default();
    let created = cdp
      .call("Target.createTarget", json!({ "url": "https://muse.ai/" }))
      .await
      .map_err(CdpError::into_message)?;
    if let Some(target_id) = created.get("targetId").and_then(Value::as_str) {
      let _ = cdp
        .call("Target.activateTarget", json!({ "targetId": target_id }))
        .await;
    }
    for (target_id, url) in old_pages {
      if url == "about:blank" {
        let _ = cdp
          .call("Target.closeTarget", json!({ "targetId": target_id }))
          .await;
      }
    }
    // WS 在此断开（cdp drop），浏览器继续跑，调试端口保持常开（见文件头取舍）。
    Ok(counts)
  }

  pub async fn launch(request: LaunchRequest) -> Result<LaunchOutcome, String> {
    let proxy_authority = validate_proxy(&request.proxy)?;
    let safe_uuid = sanitize_uuid(&request.uuid)
      .ok_or_else(|| "账号 uuid 无效，无法建立外部浏览器 profile".to_string())?;

    if let Some(name) = running_browser_name(&request.account_key) {
      return Ok(already_running_outcome(&name));
    }
    let _guard = claim_launch(&request.account_key).await?;
    if let Some(name) = running_browser_name(&request.account_key) {
      return Ok(already_running_outcome(&name));
    }

    let profile_for = |kind: BrowserKind| {
      request
        .app_data_dir
        .join("external-browser")
        .join(kind.slug)
        .join(&safe_uuid)
    };

    // 叠号重启前拉起的旧实例：Chrome/Edge 两个 profile 都探（上次用的未必是
    // 这次会选的，比如 Chrome 后来被卸载），探到就置前认回，绝不双启动。
    for kind in [CHROME, EDGE] {
      if probe_existing(&profile_for(kind)).await {
        return Ok(already_running_outcome(kind.name));
      }
    }

    let (kind, exe) = match locate(CHROME) {
      Some(path) => (CHROME, path),
      None => match locate(EDGE) {
        Some(path) => (EDGE, path),
        None => {
          return Err("没找到 Chrome 也没找到 Edge，请先安装 Chrome".to_string());
        }
      },
    };
    let profile_dir = profile_for(kind);
    std::fs::create_dir_all(&profile_dir)
      .map_err(|e| format!("建立外部浏览器 profile 目录失败: {e}"))?;
    // 删旧端口文件，免得轮询读到上次实例的残留端口。
    let _ = std::fs::remove_file(profile_dir.join("DevToolsActivePort"));

    let pac_url = pac_data_url(&build_pac_script(&proxy_authority));
    let mut child = Command::new(&exe)
      .args(build_launch_args(&profile_dir, &pac_url))
      .stdin(Stdio::null())
      .stdout(Stdio::null())
      .stderr(Stdio::null())
      .spawn()
      .map_err(|e| format!("启动 {} 失败: {e}", kind.name))?;

    let counts = match inject_and_navigate(&mut child, &profile_dir, request.cookies).await {
      Ok(counts) => counts,
      Err(e) => {
        // 任何一步失败都收干净，不留一个没注好 Cookie 的浏览器在那儿。
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
      }
    };

    running_map()
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .insert(
        request.account_key,
        Running {
          child,
          browser_name: kind.name.to_string(),
        },
      );
    Ok(LaunchOutcome {
      already_running: false,
      browser_name: kind.name.to_string(),
      injected: counts.injected,
      session_cookies: counts.session_cookies,
      persistent_cookies: counts.persistent_cookies,
      skipped: counts.skipped,
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn spec(domain: &str) -> ImportedCookieSpec {
    ImportedCookieSpec {
      name: "fake_name".to_string(),
      value: "fake_value".to_string(),
      domain: domain.to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: None,
      max_age_secs: None,
    }
  }

  #[test]
  fn uuid_sanitization() {
    assert_eq!(
      sanitize_uuid("a1B2-c3d4").as_deref(),
      Some("a1B2-c3d4")
    );
    assert_eq!(sanitize_uuid(r"..\..\evil uuid!").as_deref(), Some("eviluuid"));
    assert_eq!(sanitize_uuid("///..."), None);
    assert_eq!(sanitize_uuid(""), None);
  }

  #[test]
  fn proxy_whitelist_routing() {
    assert!(host_goes_proxy("muse.ai"));
    assert!(host_goes_proxy("hatch.metaaivm.com"));
    assert!(host_goes_proxy("www.muse.ai"));
    assert!(host_goes_proxy("MUSE.AI."));
    assert!(host_goes_proxy("static.xx.fbcdn.net"));
    assert!(host_goes_proxy("chromewebstore.google.com"));
    assert!(host_goes_proxy("clients2.google.com"));
    assert!(host_goes_proxy("update.googleapis.com"));
    assert!(host_goes_proxy("accounts.google.com"));
    assert!(host_goes_proxy("lh3.googleusercontent.com"));
    assert!(host_goes_proxy("fonts.gstatic.com"));
    // 默认直连：国内站、任意 .cn、未收录 .com、整域 google 都不进代理。
    assert!(!host_goes_proxy("www.taobao.com"));
    assert!(!host_goes_proxy("anything.cn"));
    assert!(!host_goes_proxy("example.com"));
    assert!(!host_goes_proxy("www.google.com"));
    assert!(!host_goes_proxy("google.com"));
    assert!(!host_goes_proxy("maps.googleapis.com"));
    assert!(!host_goes_proxy("www.alibaba.com"));
    // 后缀伪装不算命中。
    assert!(!host_goes_proxy("fakemuse.ai"));
    assert!(!host_goes_proxy("muse.ai.evil.com"));
    assert!(!host_goes_proxy("localhost"));
    assert!(!host_goes_proxy("127.0.0.1"));
  }

  #[test]
  fn pac_is_fail_closed_with_direct_default() {
    let script = build_pac_script("127.0.0.1:18080");
    assert!(script.contains("return \"PROXY 127.0.0.1:18080\";"));
    assert!(!script.contains(";DIRECT"));
    assert!(!script.contains("; DIRECT"));
    assert!(script.contains("return \"DIRECT\";"));
    assert!(script.contains("\"muse.ai\""));
    assert!(!script.contains("taobao"));
    assert!(!script.contains("dnsResolve"));

    let url = pac_data_url(&script);
    let encoded = url
      .strip_prefix("data:application/x-ns-proxy-autoconfig;base64,")
      .expect("data PAC 前缀");
    let decoded = base64::engine::general_purpose::STANDARD
      .decode(encoded)
      .expect("base64 可解");
    assert_eq!(String::from_utf8(decoded).unwrap(), script);
  }

  #[test]
  fn proxy_validation() {
    let ok = url::Url::parse("http://127.0.0.1:18080").unwrap();
    assert_eq!(validate_proxy(&ok).as_deref(), Ok("127.0.0.1:18080"));
    assert!(validate_proxy(&url::Url::parse("https://127.0.0.1:18080").unwrap()).is_err());
    assert!(
      validate_proxy(&url::Url::parse("http://fakeuser:fakepass@127.0.0.1:18080").unwrap())
        .is_err()
    );
    assert!(validate_proxy(&url::Url::parse("socks5://127.0.0.1:1080").unwrap()).is_err());
  }

  #[test]
  fn launch_flags() {
    let pac = pac_data_url(&build_pac_script("127.0.0.1:18080"));
    let args = build_launch_args(Path::new(r"C:\fake\profile"), &pac);
    assert!(args
      .iter()
      .any(|a| a.starts_with("--proxy-pac-url=data:application/x-ns-proxy-autoconfig;base64,")));
    assert!(!args.iter().any(|a| a.starts_with("--proxy-server")));
    assert!(!args.iter().any(|a| a.contains("direct://")));
    assert!(args.iter().any(|a| a == "--disable-quic"));
    assert!(args
      .iter()
      .any(|a| a == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"));
    assert!(args.iter().any(|a| a == "--remote-debugging-port=0"));
    assert!(args.iter().any(|a| a == "--remote-debugging-address=127.0.0.1"));
    assert!(args.iter().any(|a| a == "--disk-cache-size=268435456"));
    assert_eq!(args.last().map(String::as_str), Some("about:blank"));
  }

  #[test]
  fn cookie_field_mapping() {
    // 域 Cookie + session：带 domain 保留前导点，不带 url、不带 expires。
    let mut s = spec(".muse.ai");
    s.same_site = Some("lax".to_string());
    let p = cookie_param(&s, 1_000);
    assert_eq!(p["domain"], json!(".muse.ai"));
    assert!(p.get("url").is_none());
    assert!(p.get("expires").is_none());
    assert_eq!(p["sameSite"], json!("Lax"));
    assert_eq!(p["secure"], json!(true));
    assert_eq!(p["httpOnly"], json!(true));

    // host-only + persistent：不带 domain，url 按 secure 选 scheme，
    // expires = now + max_age。
    let mut s = spec("muse.ai");
    s.max_age_secs = Some(3_600);
    s.same_site = Some("none".to_string());
    let p = cookie_param(&s, 1_000);
    assert!(p.get("domain").is_none());
    assert_eq!(p["url"], json!("https://muse.ai/"));
    assert_eq!(p["expires"].as_f64(), Some(4_600.0));
    assert_eq!(p["sameSite"], json!("None"));

    let mut s = spec("example.com");
    s.secure = false;
    s.same_site = Some("strict".to_string());
    s.path = String::new();
    let p = cookie_param(&s, 1_000);
    assert_eq!(p["url"], json!("http://example.com/"));
    assert_eq!(p["sameSite"], json!("Strict"));
    assert_eq!(p["path"], json!("/"));
  }

  #[test]
  fn cookie_readback_check() {
    let mut s = spec(".muse.ai");
    s.same_site = Some("lax".to_string());
    let good = json!({
      "name": "fake_name", "value": "fake_value", "domain": ".muse.ai",
      "path": "/", "secure": true, "httpOnly": true, "session": true
    });
    // 读回缺 sameSite 不算失败。
    assert!(cookie_readback_confirmed(&s, &[good.clone()]));

    let mut wrong_value = good.clone();
    wrong_value["value"] = json!("other");
    assert!(!cookie_readback_confirmed(&s, &[wrong_value]));

    let mut wrong_session = good.clone();
    wrong_session["session"] = json!(false);
    assert!(!cookie_readback_confirmed(&s, &[wrong_session]));

    let mut wrong_same_site = good.clone();
    wrong_same_site["sameSite"] = json!("Strict");
    assert!(!cookie_readback_confirmed(&s, &[wrong_same_site]));

    assert!(!cookie_readback_confirmed(&s, &[]));
    assert!(is_muse_cookie_domain(".muse.ai"));
    assert!(is_muse_cookie_domain("www.muse.ai"));
    assert!(!is_muse_cookie_domain(".facebook.com"));
    assert!(!is_muse_cookie_domain("fakemuse.ai"));
  }

  #[test]
  fn devtools_active_port_parsing() {
    assert_eq!(
      parse_devtools_active_port("54321\n/devtools/browser/fake-id\n"),
      Some((54321, "/devtools/browser/fake-id".to_string()))
    );
    assert_eq!(parse_devtools_active_port(""), None);
    assert_eq!(parse_devtools_active_port("0\n/devtools/browser/x\n"), None);
    assert_eq!(parse_devtools_active_port("54321\n"), None);
    assert_eq!(parse_devtools_active_port("abc\n/devtools/browser/x\n"), None);
  }

  #[test]
  fn reg_query_parsing() {
    let en = "\nHKEY_LOCAL_MACHINE\\SOFTWARE\\...\\chrome.exe\n    (Default)    REG_SZ    C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\n";
    assert_eq!(
      parse_reg_default_value(en).as_deref(),
      Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    );
    let expand = "    (默认)    REG_EXPAND_SZ    %LOCALAPPDATA%\\Google\\Chrome\\Application\\chrome.exe\n";
    assert_eq!(
      parse_reg_default_value(expand).as_deref(),
      Some(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe")
    );
    assert_eq!(parse_reg_default_value("ERROR: not found"), None);
  }
}
