#![cfg_attr(not(windows), allow(dead_code))]

// 外部浏览器（Chrome/Edge），Windows 专用。2026-12-16 真机验证：复用登录、
// Muse 走账号节点、其余走 CVR 系统代理规则、官方扩展侧边栏正常。
//
// 做法：每个账号一个独立 profile，启动 about:blank 后经 CDP 把叠号里已有的
// Cookie 逐条注入并读回自检，确认无误才导航到 Muse。浏览器进程独立于叠号
// 运行，叠号退出不杀它；Cookie 只从叠号单向注入，绝不回写。
//
// 调试通道取舍：用 --remote-debugging-address=127.0.0.1 --remote-debugging-port=0
// （系统随机分配端口，写在 profile/DevToolsActivePort）。另一条路
// --remote-debugging-pipe 在 Windows 上要继承句柄 + STARTUPINFOEX 拼装，本机
// 没有收益足以冒句柄拼装的风险，不采用。代价如实记下：这个 CDP 端口在
// 本机无认证、浏览器运行期间常开（同机其他进程理论上能连），换来的是不用重启
// 浏览器就能保住 session cookie（重启会丢 session cookie，免登也就没意义了）。
// 端口只绑 127.0.0.1，不对局域网暴露。
//
// 分流方向（Boss 定的）：只有 Muse 相关域 + Chrome 商店必需域走账号代理，
// 其余交回 Windows 系统代理（CVR 规则模式自己分国内直连/国外代理），无系统
// 代理才直连。Chrome 的 --proxy-pac-url 会覆盖系统代理，PAC 里写 DIRECT 就
// 绕过了 CVR——真机 Google 打不开正是这个（2026-12-16）。账号代理分支绝不带
// ;DIRECT 兜底，代理挂了就报错，Muse 流量不许悄悄直连（fail-closed）。
//
// Cookie 值绝不进日志、错误信息或文件；错误里最多报域和数量。

use crate::platform::ImportedCookieSpec;
use base64::Engine as _;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

// 注意：故意不 derive Debug——里面有 Cookie 值，不给任何 {:?} 误打日志的机会。
pub struct LaunchRequest {
  pub account_key: String,
  pub uuid: String,
  pub app_data_dir: PathBuf,
  pub proxy: url::Url,
  pub cookies: Vec<ImportedCookieSpec>,
  /// true = 用户已确认重启：先优雅关闭旧实例再正常启动重注 Cookie。
  pub restart: bool,
  /// true = 隐藏打开：Chrome 以最小化启动，任务栏藏好后才带前台，
  /// 避免窗口先闪现再被藏（2026-12-27 Boss 真机反馈）。
  pub hidden_start: bool,
}

/// 只探活不启动的请求：session 层在读 Cookie/关内页之前先问，
/// 已经开着/配置已过期时直接回结构化结果，不动内页。
pub struct ProbeRequest {
  pub account_key: String,
  pub uuid: String,
  pub app_data_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchStatus {
  Opened,
  AlreadyRunning,
  /// 旧实例还在跑，但启动指纹与当前配置不一致（分流名单/启动
  /// 参数/版本/系统代理模式已更新），旧配置继续生效，需完全
  /// 关闭重开才拾取新配置。
  Stale,
}

impl LaunchStatus {
  pub fn as_str(&self) -> &'static str {
    match self {
      LaunchStatus::Opened => "opened",
      LaunchStatus::AlreadyRunning => "already_running",
      LaunchStatus::Stale => "stale",
    }
  }
}

#[derive(Debug, Clone)]
pub struct LaunchOutcome {
  pub status: LaunchStatus,
  pub browser_name: String,
  pub system_proxy_used: bool,
  pub system_proxy_unsupported: bool,
}

fn running_outcome(status: LaunchStatus, browser_name: &str) -> LaunchOutcome {
  LaunchOutcome {
    status,
    browser_name: browser_name.to_string(),
    system_proxy_used: false,
    system_proxy_unsupported: false,
  }
}

/// 账号代理白名单：命中（apex 或任意子域）走账号代理，其余交系统代理/直连。
///
/// 前一段与 providers.rs 的 Muse allowed_hosts 同源（含备用域 museai.com，
/// 它曾只进 allowed_hosts、漏进这里——导航/Cookie 放行了却走系统代理，
/// 出口与 muse.ai 不一致），另加 facebook.net（Meta 静态/图床旧域）和
/// metaaivm.com——后者不在 providers 表里，但 protocol_muse.rs 证实 Muse
/// 的 VM 网关就在 *.metaaivm.com（hatch.、区域子域），网页端连 VM 也走它；
/// 漏了它 Muse 页面的 VM 连接会直连，fail-closed 就破了。官方扩展的后端
/// 大概率也在 muse.ai / Meta 域内，但这一点没有真机抓包验证过——如果扩展
/// 连不上，先查它到底请求了哪个域，再往这里加，不要凭猜扩大名单。
///
/// Meta 关联产品域（whatsapp / messenger / threads / oculus 等）是
/// accountscenter 修复（2026-12-21）补的：accountscenter.meta.com 本身早被
/// meta.com 覆盖，但账户中心页要连 WhatsApp / Messenger / Threads /
/// Horizon(Quest) 等关联账号的域，漏了它们就落到 CVR 系统代理、与
/// meta.com 不是同一个出口 IP，Meta 侧身份校验对不上，页面一直转圈加载
/// 不出（叠号内页全走账号代理所以正常）。收录只限 Meta 自有产品域，
/// 目的是让整条 Meta 身份链同出口；google / taobao / 国内站绝不收录，
/// 照旧交 CVR 规则。注意 PAC 是启动时写死的：已在运行的外部浏览器不会
/// 拾取新名单，必须完全关闭后重开才生效。
///
/// 后一段是 Chrome 商店必需域，留在账号白名单保底：有 CVR 时商店走账号
/// 节点也无妨，无系统代理降级直连时仍能装官方扩展。Google 搜索等其余站
/// 不收录，交 CVR 规则。克制收录，绝不整域放行 google.com / googleapis.com：
/// - chromewebstore.google.com：商店页面本身
/// - clients2.google.com：扩展 crx 下载/更新的旧通道
/// - update.googleapis.com：扩展/组件更新检查
/// - clients.google.com：商店与浏览器服务配置
/// - dl.google.com：下载通道
/// - googleusercontent.com：商店图标/截图（lh3 等子域）
/// - gstatic.com：静态资源与字体文件（www.gstatic.com、fonts.gstatic.com）
/// - fonts.googleapis.com：字体 CSS（只收这个子域，不整域 googleapis.com）
/// 注意 accounts.google.com / oauth2.googleapis.com 故意不收录
/// （2026-12-21 Boss 真机：外部浏览器里登 Google 被判「浏览器可能不安全」、
/// Hark 的 Google 登录也失败）。此前它们走账号节点：全新隔离 profile 无
/// Google 历史、出口又是 Muse 账号节点，与 Boss 平时登 Google 的出口不
/// 一致，风控叠满；Hark 本体走 CVR、OAuth 跳转却切账号节点，出口中途
/// 变更同样可疑。改交系统代理/CVR 后 Google 登录走 Boss 日常出口，
/// 与 Hark 本体同出口。Muse 免登靠注入 Cookie，不依赖 Google 登录出口。
const PROXY_DOMAINS: &[&str] = &[
  "muse.ai",
  "museai.com",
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
  // Meta 关联产品域：accountscenter 关联账号（WhatsApp / Messenger /
  // Threads / Horizon-Quest）依赖，须与 meta.com 同出口，见上方说明。
  "whatsapp.com",
  "whatsapp.net",
  "messenger.com",
  "threads.net",
  "threads.com",
  "oculus.com",
  "oculuscdn.com",
  "metaquest.com",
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

/// 系统代理检测结果。Unsupported = 系统配了 PAC（AutoConfigURL）或
/// ProxyServer 解析不了：不嵌套 PAC，如实降级直连并告诉用户。
#[derive(Debug, Clone, PartialEq, Eq)]
enum SystemProxy {
  Proxy(String),
  None,
  Unsupported,
}

/// 校验一个 host:port 代理地址。注册表内容要进 PAC 脚本，必须严：不收账密、
/// 路径、空格、引号、分号等任何能逃逸出字符串的东西；host 只认主机名/IP
/// 字符集，端口 1-65535。IPv6 字面量不收（CVR 系统代理是 127.0.0.1）。
fn validate_proxy_authority(text: &str) -> Option<String> {
  let text = text.trim();
  let text = text.strip_prefix("http://").unwrap_or(text);
  let text = text.strip_suffix('/').unwrap_or(text);
  let (host, port) = text.rsplit_once(':')?;
  if host.is_empty()
    || host.len() > 253
    || !host
      .chars()
      .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    || host.starts_with('.')
    || host.ends_with('.')
    || host.contains("..")
  {
    return None;
  }
  let port: u16 = port.parse().ok()?;
  if port == 0 {
    return None;
  }
  Some(format!("{}:{port}", host.to_ascii_lowercase()))
}

/// 解析 WinINET ProxyServer：可能是单个 "127.0.0.1:7890"，也可能是
/// "http=127.0.0.1:7890;https=127.0.0.1:7890;socks=..."。PAC 默认分支只能
/// 给一个代理，优先 https=、其次 http=，socks/ftp 不认。
fn parse_proxy_server(text: &str) -> Option<String> {
  let text = text.trim();
  if !text.contains('=') {
    return validate_proxy_authority(text);
  }
  let mut http = None;
  let mut https = None;
  for part in text.split(';') {
    if let Some((scheme, value)) = part.split_once('=') {
      match scheme.trim().to_ascii_lowercase().as_str() {
        "http" => http = validate_proxy_authority(value),
        "https" => https = validate_proxy_authority(value),
        _ => {}
      }
    }
  }
  https.or(http)
}

/// 由三项注册表读数判定系统代理，纯函数供测试。
fn classify_system_proxy(
  proxy_enable: Option<u32>,
  proxy_server: Option<&str>,
  auto_config_url: Option<&str>,
) -> SystemProxy {
  if proxy_enable == Some(1) {
    return match proxy_server.and_then(parse_proxy_server) {
      Some(authority) => SystemProxy::Proxy(authority),
      None => SystemProxy::Unsupported,
    };
  }
  if auto_config_url.is_some_and(|u| !u.trim().is_empty()) {
    return SystemProxy::Unsupported;
  }
  SystemProxy::None
}

/// 解析 `reg query ... /v ProxyEnable` 输出里的 REG_DWORD（0x1 形式）。
fn parse_reg_dword_value(output: &str) -> Option<u32> {
  for line in output.lines() {
    if let Some(idx) = line.find("REG_DWORD") {
      let value = line[idx + "REG_DWORD".len()..].trim();
      if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).ok();
      }
      return value.parse().ok();
    }
  }
  None
}

/// 生成 PAC 脚本。账号代理分支只有 "PROXY host:port"，绝不加 ;DIRECT 兜底；
/// 默认走系统代理（CVR 规则），无系统代理才 "DIRECT"。不用 dnsDomainIs（它对 apex 的行为容易记错），自己写
/// 等于/后缀判定；脚本里不调 dnsResolve，免得代理域先在本机解析一遍泄漏
/// 查询——代理站的 DNS 由代理远端解析，直连站本机解析，正是想要的。
fn build_pac_script(proxy_authority: &str, system_proxy: Option<&str>) -> String {
  // 默认分支：有系统代理就整段交回 CVR 规则（它自己分国内直连/国外代理），
  // 同样不带 ;DIRECT 兜底——CVR 没开时报错，和日常浏览器行为一致。
  let default_route = match system_proxy {
    Some(authority) => format!("PROXY {authority}"),
    None => "DIRECT".to_string(),
  };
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
     return \"{default_route}\";\n\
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

fn build_launch_args(profile_dir: &Path, pac_url: &str, hidden_start: bool) -> Vec<String> {
  let mut args = vec![
    format!("--user-data-dir={}", profile_dir.display()),
    "--remote-debugging-address=127.0.0.1".to_string(),
    "--remote-debugging-port=0".to_string(),
    format!("--proxy-pac-url={pac_url}"),
    // 我们从不传 --enable-automation、不改 UA；再关 AutomationControlled
    // 保证 navigator.webdriver 为 false，不给 Google 登录留自动化标记
    // （2026-12-21 真机被判「浏览器可能不安全」后补的保险，本身无副作用）。
    "--disable-blink-features=AutomationControlled".to_string(),
    "--no-first-run".to_string(),
    "--no-default-browser-check".to_string(),
    // QUIC 本应遵守代理设置，但关掉省心，杜绝 Muse 流量绕 PAC 的
    // 疑点；代价是直连站也走 TCP，慢一点而已。
    "--disable-quic".to_string(),
    // 禁非代理 UDP：防页面用 WebRTC 探本机真实 IP（Muse 页面若能探到，
    // 代理就白走了）。代价如实记下：其他网站的 WebRTC 音视频 UDP 也会
    // 被禁，可能退 TCP 或不可用；优先防泄漏，Boss 真碰到音视频需求再议。
    // 开关名按 Chromium 源码：完整 Chrome 是 chrome/common/chrome_switches.cc
    // 的 --webrtc-ip-handling-policy；--force- 变体是 content shell/headless
    // 的 content switch，完整 Chrome 很可能忽略，故只传正式名、不留双份。
    // 真机尚未做 WebRTC leak test 验证。
    "--webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
    "--disk-cache-size=268435456".to_string(),
    // 远程画面实验版：窗口最小化/被遮挡时也保持渲染与定时器节奏，
    // 否则 screencast 帧率会被后台节流压到近乎停更。
    "--disable-background-timer-throttling".to_string(),
    "--disable-renderer-backgrounding".to_string(),
    "--disable-backgrounding-occluded-windows".to_string(),
    "--enable-gpu-rasterization".to_string(),
  ];
  if hidden_start {
    // 先最小化启动：注 Cookie/导航都在后台完成，守护藏好任务栏后
    // 才还原带前台，窗口不闪现。普通外部浏览器不带此参数。
    args.push("--start-minimized".to_string());
  }
  args.push("about:blank".to_string());
  args
}


/// 启动指纹文件名：写在 profile 根目录，认回旧实例时比对。
pub const LAUNCH_FINGERPRINT_FILE: &str = "maam-launch-fingerprint.json";

fn system_proxy_mode(system_proxy: &SystemProxy) -> &'static str {
  // 只记模式不记 authority：系统代理端口变化不该误报 stale，
  // 账号代理桥端口更是每次启动都变，绝不进指纹。
  match system_proxy {
    SystemProxy::Proxy(_) => "proxy",
    SystemProxy::None => "none",
    SystemProxy::Unsupported => "unsupported",
  }
}

/// 归一化启动参数：剔除随 profile 路径/PAC 内容变化的两项
/// （PAC 内容已由分流名单+系统代理模式覆盖，authority 故意排除）。
fn normalize_launch_args(args: &[String]) -> Vec<String> {
  args
    .iter()
    .filter(|a| {
      !a.starts_with("--user-data-dir=")
        && !a.starts_with("--proxy-pac-url=")
        && a.as_str() != "--user-data-dir"
        && a.as_str() != "--proxy-pac-url"
        // 隐藏/普通打开只是窗口初始状态不同，不算配置变化，
        // 免得两种打开方式互相判 stale。
        && a.as_str() != "--start-minimized"
    })
    .cloned()
    .collect()
}

/// 启动指纹纯函数：SHA-256(v1 + 分流名单 + 归一化启动参数 +
/// 应用版本 + 系统代理模式)。名单/参数/版本/模式任一变化都翻，
/// profile 路径与代理 authority 变化不翻。
fn launch_fingerprint(
  domains: &[&str],
  args: &[String],
  version: &str,
  system_proxy_mode: &str,
) -> String {
  use sha2::{Digest, Sha256};
  let mut hasher = Sha256::new();
  hasher.update(b"v1\0");
  hasher.update(domains.join("\n").as_bytes());
  hasher.update(b"\0");
  hasher.update(normalize_launch_args(args).join("\n").as_bytes());
  hasher.update(b"\0");
  hasher.update(version.as_bytes());
  hasher.update(b"\0");
  hasher.update(system_proxy_mode.as_bytes());
  format!("{:x}", hasher.finalize())
}

fn current_launch_fingerprint(system_proxy: &SystemProxy) -> String {
  // profile 路径与 PAC URL 在归一化时被剔除，用占位值即可，
  // 保证指纹与账号/profile/桥端口无关。
  let args = build_launch_args(Path::new("profile"), "pac", false);
  launch_fingerprint(
    PROXY_DOMAINS,
    &args,
    env!("CARGO_PKG_VERSION"),
    system_proxy_mode(system_proxy),
  )
}

/// 读 profile 里的启动指纹；文件缺失/解析失败/字段为空都回 None，
/// 调用方一律判 stale（旧版本拉起的实例没有这个文件）。
fn read_launch_fingerprint(profile_dir: &Path) -> Option<String> {
  let text = std::fs::read_to_string(profile_dir.join(LAUNCH_FINGERPRINT_FILE)).ok()?;
  let value: Value = serde_json::from_str(&text).ok()?;
  let fp = value.get("fingerprint")?.as_str()?.trim();
  if fp.is_empty() {
    None
  } else {
    Some(fp.to_string())
  }
}

/// 原子写指纹文件：同目录临时文件 + rename，半写文件不会被读到。
fn write_launch_fingerprint(profile_dir: &Path, fingerprint: &str) -> Result<(), String> {
  let body = json!({ "version": 1, "fingerprint": fingerprint }).to_string();
  let tmp = profile_dir.join(format!(
    ".maam-launch-fingerprint.tmp.{}",
    std::process::id()
  ));
  std::fs::write(&tmp, body).map_err(|e| format!("写启动指纹失败: {e}"))?;
  std::fs::rename(&tmp, profile_dir.join(LAUNCH_FINGERPRINT_FILE)).map_err(|e| {
    let _ = std::fs::remove_file(&tmp);
    format!("写启动指纹失败: {e}")
  })
}

fn fingerprint_is_stale(stored: Option<&str>, current: &str) -> bool {
  stored != Some(current)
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
/// 拒收的，靠逐条注入 + 读回自检处理，不在这里改语义蒙混。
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

/// 注入后必须读回确认的登录态域：Muse 本体（含备用域 museai.com）+
/// Meta / Facebook 登录态。accountscenter 靠 meta.com / facebook.com 的
/// 登录 Cookie 认人，这两域的 Cookie 若被 Chrome 静默拒收，页面只会
/// 转圈/跳登录且无从排查（2026-12-21），所以有就必须验、失败就报错。
/// 「有则必验、无则不拦」：判定只针对注入集合里实际存在的 Cookie，
/// 纯 Muse 账号没有 facebook/meta 登录态时集合里就没有这两域的条目，
/// 不会因此打不开外部浏览器。其余域（instagram 等）被拒不拦。
const VERIFIED_COOKIE_DOMAINS: &[&str] =
  &["muse.ai", "museai.com", "meta.com", "facebook.com"];

fn cookie_domain_matches(domain: &str, apex: &str) -> bool {
  let host = normalize_host(domain.trim_start_matches('.'));
  host == apex
    || host
      .strip_suffix(apex)
      .is_some_and(|prefix| prefix.ends_with('.'))
}

fn is_verified_cookie_domain(domain: &str) -> bool {
  VERIFIED_COOKIE_DOMAINS
    .iter()
    .any(|apex| cookie_domain_matches(domain, apex))
}

/// 读回自检：只统计 VERIFIED_COOKIE_DOMAINS 内未确认的条目，按域计数
/// （错误信息只报域和数量，绝不带 Cookie 名/值）。返回空 = 自检通过，
/// 包括「集合里压根没有 meta/facebook Cookie」的纯 Muse 账号。
fn cookie_verification_failures(
  cookies: &[ImportedCookieSpec],
  readback: &[Value],
) -> BTreeMap<String, usize> {
  let mut failures: BTreeMap<String, usize> = BTreeMap::new();
  for spec in cookies {
    if is_verified_cookie_domain(&spec.domain) && !cookie_readback_confirmed(spec, readback) {
      *failures
        .entry(spec.domain.to_ascii_lowercase())
        .or_insert(0) += 1;
    }
  }
  failures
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
  Err("外部浏览器仅支持 Windows".to_string())
}

/// 探活认回旧实例：Some = 已经开着或配置过期（已尽量置前），
/// None = 没在跑、可以正常启动。不读 Cookie、不关任何页面。
#[cfg(windows)]
pub async fn probe_existing(request: ProbeRequest) -> Option<LaunchOutcome> {
  imp::probe_existing(request).await
}

#[cfg(not(windows))]
pub async fn probe_existing(_request: ProbeRequest) -> Option<LaunchOutcome> {
  None
}

#[cfg(windows)]
mod imp {
  use super::*;
  use futures_util::{SinkExt, StreamExt};
  use std::collections::{HashMap, HashSet};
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
    /// 拉起时的启动指纹：认回时与当前配置比对，不一致判 stale。
    fingerprint: String,
    profile_dir: PathBuf,
  }

  #[derive(Clone)]
  struct RunningInfo {
    browser_name: String,
    fingerprint: String,
    profile_dir: PathBuf,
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

  /// 在跑则回注册信息；进程已退出顺手清注册表。锁只在同步段里拿，绝不跨 await。
  fn running_info(account_key: &str) -> Option<RunningInfo> {
    let mut map = running_map().lock().unwrap_or_else(|e| e.into_inner());
    let alive = match map.get_mut(account_key) {
      Some(r) => match r.child.try_wait() {
        Ok(None) => Some(RunningInfo {
          browser_name: r.browser_name.clone(),
          fingerprint: r.fingerprint.clone(),
          profile_dir: r.profile_dir.clone(),
        }),
        _ => None,
      },
      None => return None,
    };
    if alive.is_none() {
      map.remove(account_key);
    }
    alive
  }

  pub fn is_running(account_key: &str) -> bool {
    // 只查本进程注册表（同步接口不做网络探活）；叠号重启前拉起的旧浏览器
    // 这里报 false，launch 时会探 DevToolsActivePort 认回，不会双启动。
    running_info(account_key).is_some()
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

  fn registry_value(key: &str, name: &str) -> Option<String> {
    let output = Command::new("reg.exe")
      .args(["query", key, "/v", name])
      .stdin(Stdio::null())
      .creation_flags(CREATE_NO_WINDOW)
      .output()
      .ok()?;
    if !output.status.success() {
      return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
  }

  /// 读 WinINET 系统代理（CVR 系统代理模式写这里）。不假设 Boss 是系统代理
  /// 还是 TUN：TUN 下这里多半没开，PAC 默认 DIRECT 后流量仍被 TUN 截获；
  /// 系统代理模式下把默认分支指回 CVR，规则照常生效。
  fn detect_system_proxy() -> SystemProxy {
    const KEY: &str =
      r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let enable = registry_value(KEY, "ProxyEnable")
      .as_deref()
      .and_then(parse_reg_dword_value);
    let server = registry_value(KEY, "ProxyServer")
      .as_deref()
      .and_then(parse_reg_default_value);
    let auto_config = registry_value(KEY, "AutoConfigURL")
      .as_deref()
      .and_then(parse_reg_default_value);
    classify_system_proxy(enable, server.as_deref(), auto_config.as_deref())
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

  impl Cdp {
    /// Browser.close 优雅关闭：浏览器关掉后 WS 直接断开、未必回
    /// 响应，所以发送后短等响应/断开都算已发出，退出与否由调用
    /// 方轮询确认。发送本身失败才报错。
    async fn call_browser_close(&mut self) -> Result<(), String> {
      self.next_id += 1;
      let id = self.next_id;
      let request =
        json!({ "id": id, "method": "Browser.close", "params": {} }).to_string();
      self
        .ws
        .send(Message::Text(request.into()))
        .await
        .map_err(|e| format!("调试通道发送关闭指令失败: {e}"))?;
      let deadline = Instant::now() + Duration::from_secs(2);
      loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
          return Ok(());
        }
        match tokio::time::timeout(remaining, self.ws.next()).await {
          // 超时没消息：指令已发出，交给轮询判退出。
          Err(_) => return Ok(()),
          // 断开/读错误：浏览器正在关，正常。
          Ok(None) | Ok(Some(Err(_))) => return Ok(()),
          Ok(Some(Ok(Message::Text(text)))) => {
            if let Ok(value) = serde_json::from_str::<Value>(&text) {
              if value.get("id").and_then(Value::as_u64) == Some(id) {
                return Ok(());
              }
            }
          }
          Ok(Some(Ok(_))) => {}
        }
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
  /// 连不上）。activate 时尽量把 Muse 页置前——Windows 前台窗口
  /// 限制下不保证成功。
  async fn probe_profile(profile_dir: &Path, activate: bool) -> bool {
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
    if !activate {
      return true;
    }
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
  ) -> Result<(), String> {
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

    // 登录态域（muse/museai/meta/facebook）有则必验：没注全就开浏览器
    // 只会看到登录页或 accountscenter 转圈，还可能让用户在错误状态下
    // 操作；宁可整次失败（调用方杀进程）。纯 Muse 账号没有 meta/
    // facebook 条目，不受影响。只报域和数量。
    let failures = cookie_verification_failures(&cookies, &readback);
    if !failures.is_empty() {
      let detail = failures
        .iter()
        .map(|(domain, n)| format!("{domain}×{n}"))
        .collect::<Vec<_>>()
        .join("、");
      return Err(format!(
        "登录 Cookie 注入自检失败（{detail}），已关闭外部浏览器"
      ));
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
    Ok(())
  }

  fn profile_dir_for(app_data_dir: &Path, kind: BrowserKind, safe_uuid: &str) -> PathBuf {
    app_data_dir
      .join("external-browser")
      .join(kind.slug)
      .join(safe_uuid)
  }

  /// 认回旧实例并比对指纹：注册表命中用内存指纹，DevToolsActivePort
  /// 探活命中用 profile 指纹文件；缺失/不一致判 stale。一致与
  /// stale 都尽量置前（不重启也能继续用旧浏览器）。
  async fn recognize_existing(
    account_key: &str,
    app_data_dir: &Path,
    safe_uuid: &str,
    current_fingerprint: &str,
  ) -> Option<LaunchOutcome> {
    if let Some(info) = running_info(account_key) {
      let _ = probe_profile(&info.profile_dir, true).await;
      let status = if fingerprint_is_stale(Some(&info.fingerprint), current_fingerprint) {
        LaunchStatus::Stale
      } else {
        LaunchStatus::AlreadyRunning
      };
      return Some(running_outcome(status, &info.browser_name));
    }
    // 叠号重启前拉起的旧实例：Chrome/Edge 两个 profile 都探（上次用的未必是
    // 这次会选的，比如 Chrome 后来被卸载），探到就置前认回，绝不双启动。
    for kind in [CHROME, EDGE] {
      let profile_dir = profile_dir_for(app_data_dir, kind, safe_uuid);
      if probe_profile(&profile_dir, true).await {
        let stored = read_launch_fingerprint(&profile_dir);
        let status = if fingerprint_is_stale(stored.as_deref(), current_fingerprint) {
          LaunchStatus::Stale
        } else {
          LaunchStatus::AlreadyRunning
        };
        return Some(running_outcome(status, kind.name));
      }
    }
    None
  }

  pub async fn probe_existing(request: ProbeRequest) -> Option<LaunchOutcome> {
    let safe_uuid = sanitize_uuid(&request.uuid)?;
    let system_proxy = detect_system_proxy();
    let fingerprint = current_launch_fingerprint(&system_proxy);
    recognize_existing(
      &request.account_key,
      &request.app_data_dir,
      &safe_uuid,
      &fingerprint,
    )
    .await
  }

  /// 经 CDP Browser.close 优雅关闭一个 profile 的旧实例，轮询确认
  /// CDP 不再应答。连不上/已不在跑视为已关闭。
  async fn close_profile_browser(profile_dir: &Path) -> Result<(), String> {
    let Ok(text) = std::fs::read_to_string(profile_dir.join("DevToolsActivePort")) else {
      return Ok(());
    };
    let Some((port, path)) = parse_devtools_active_port(&text) else {
      return Ok(());
    };
    let Ok(mut cdp) = Cdp::connect(port, &path).await else {
      return Ok(());
    };
    // 先确认真的是这个 profile 的实例在应答，再发关闭。
    if cdp.call("Target.getTargets", json!({})).await.is_err() {
      return Ok(());
    }
    cdp.call_browser_close().await?;
    drop(cdp);
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
      if !probe_profile(profile_dir, false).await {
        return Ok(());
      }
      if Instant::now() >= deadline {
        return Err(
          "旧外部浏览器未能自动关闭，请手动完全关闭该浏览器窗口后再试".to_string(),
        );
      }
      tokio::time::sleep(Duration::from_millis(250)).await;
    }
  }

  /// 重启前关闭旧实例：注册表命中先 CDP 优雅关闭、轮询子进程
  /// 退出，超时兜底 kill；另一个浏览器 profile 里探活到的旧
  /// 实例同样 CDP 关闭（无子进程句柄，关不掉就报错提示手动关，
  /// 绝不双启动）。清注册表后调用方正常启动。
  pub async fn close_existing(
    account_key: &str,
    app_data_dir: &Path,
    safe_uuid: &str,
  ) -> Result<(), String> {
    let registered = running_map()
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .remove(account_key);
    let mut registered_profile: Option<PathBuf> = None;
    if let Some(mut running) = registered {
      registered_profile = Some(running.profile_dir.clone());
      let _ = close_profile_browser(&running.profile_dir).await;
      let deadline = Instant::now() + Duration::from_secs(5);
      loop {
        match running.child.try_wait() {
          Ok(Some(_)) => break,
          Ok(None) => {
            if Instant::now() >= deadline {
              // 注册表兜底 kill：优雅关闭没退就强杀自己拉起的进程。
              let _ = running.child.kill();
              let _ = running.child.wait();
              break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
          }
          Err(_) => break,
        }
      }
    }
    for kind in [CHROME, EDGE] {
      let profile_dir = profile_dir_for(app_data_dir, kind, safe_uuid);
      if registered_profile.as_deref() == Some(profile_dir.as_path()) {
        continue;
      }
      if probe_profile(&profile_dir, false).await {
        close_profile_browser(&profile_dir).await?;
      }
    }
    Ok(())
  }


  pub async fn cdp_endpoint(
    app_data_dir: &Path,
    uuid: &str,
  ) -> Option<(u16, String, PathBuf)> {
    let safe_uuid = sanitize_uuid(uuid)?;
    for kind in [CHROME, EDGE] {
      let profile_dir = profile_dir_for(app_data_dir, kind, &safe_uuid);
      let Ok(text) = std::fs::read_to_string(profile_dir.join("DevToolsActivePort"))
      else {
        continue;
      };
      let Some((port, path)) = parse_devtools_active_port(&text) else {
        continue;
      };
      // 真连通才算数，避免旧端口文件误认。
      if let Ok(mut cdp) = Cdp::connect(port, &path).await {
        if cdp.call("Target.getTargets", json!({})).await.is_ok() {
          return Some((port, path, profile_dir));
        }
      }
    }
    None
  }

  pub async fn launch(request: LaunchRequest) -> Result<LaunchOutcome, String> {
    let proxy_authority = validate_proxy(&request.proxy)?;
    let safe_uuid = sanitize_uuid(&request.uuid)
      .ok_or_else(|| "账号 uuid 无效，无法建立外部浏览器 profile".to_string())?;
    let system_proxy = detect_system_proxy();
    let fingerprint = current_launch_fingerprint(&system_proxy);

    let _guard = claim_launch(&request.account_key).await?;
    if request.restart {
      close_existing(&request.account_key, &request.app_data_dir, &safe_uuid).await?;
    } else if let Some(outcome) = recognize_existing(
      &request.account_key,
      &request.app_data_dir,
      &safe_uuid,
      &fingerprint,
    )
    .await
    {
      return Ok(outcome);
    }

    let profile_for = |kind: BrowserKind| {
      profile_dir_for(&request.app_data_dir, kind, &safe_uuid)
    };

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

    let system_authority = match &system_proxy {
      SystemProxy::Proxy(authority) => Some(authority.as_str()),
      _ => None,
    };
    let pac_url = pac_data_url(&build_pac_script(&proxy_authority, system_authority));
    let mut child = Command::new(&exe)
      .args(build_launch_args(&profile_dir, &pac_url, request.hidden_start))
      .stdin(Stdio::null())
      .stdout(Stdio::null())
      .stderr(Stdio::null())
      .spawn()
      .map_err(|e| format!("启动 {} 失败: {e}", kind.name))?;

    match inject_and_navigate(&mut child, &profile_dir, request.cookies).await {
      Ok(()) => {}
      Err(e) => {
        // 任何一步失败都收干净，不留一个没注好 Cookie 的浏览器在那儿。
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
      }
    };

    // 启动成功后写指纹（原子写）；写失败不杀已打开的浏览器，
    // 本次运行内注册表指纹仍准，下次叠号重启认回时会判 stale
    // 提示重启，不会静默用旧配置。
    if let Err(e) = write_launch_fingerprint(&profile_dir, &fingerprint) {
      eprintln!("[external-browser] {e}");
    }
    running_map()
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .insert(
        request.account_key,
        Running {
          child,
          browser_name: kind.name.to_string(),
          fingerprint,
          profile_dir,
        },
      );
    Ok(LaunchOutcome {
      status: LaunchStatus::Opened,
      browser_name: kind.name.to_string(),
      system_proxy_used: matches!(system_proxy, SystemProxy::Proxy(_)),
      system_proxy_unsupported: matches!(system_proxy, SystemProxy::Unsupported),
    })
  }
}


/// 远程画面用：找该账号正在跑的外部浏览器 CDP 端点（127.0.0.1 随机端口）。
#[cfg(windows)]
pub async fn cdp_endpoint(
  app_data_dir: &Path,
  uuid: &str,
) -> Option<(u16, String, PathBuf)> {
  imp::cdp_endpoint(app_data_dir, uuid).await
}

#[cfg(not(windows))]
pub async fn cdp_endpoint(
  _app_data_dir: &Path,
  _uuid: &str,
) -> Option<(u16, String, PathBuf)> {
  None
}

/// 远程画面「关闭浏览器」：优雅关闭该账号外部浏览器并清注册表。
#[cfg(windows)]
pub async fn close_account_browser(
  account_key: &str,
  app_data_dir: &Path,
  uuid: &str,
) -> Result<(), String> {
  let safe_uuid =
    sanitize_uuid(uuid).ok_or_else(|| "账号 uuid 无效".to_string())?;
  imp::close_existing(account_key, app_data_dir, &safe_uuid).await
}

#[cfg(not(windows))]
pub async fn close_account_browser(
  _account_key: &str,
  _app_data_dir: &Path,
  _uuid: &str,
) -> Result<(), String> {
  Err("外部浏览器仅支持 Windows".to_string())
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
    assert!(host_goes_proxy("museai.com"));
    assert!(host_goes_proxy("www.museai.com"));
    assert!(host_goes_proxy("hatch.metaaivm.com"));
    assert!(host_goes_proxy("www.muse.ai"));
    assert!(host_goes_proxy("MUSE.AI."));
    assert!(host_goes_proxy("static.xx.fbcdn.net"));
    // accountscenter 本体与 Meta 关联产品依赖域必须与 meta.com 同出口。
    assert!(host_goes_proxy("accountscenter.meta.com"));
    assert!(host_goes_proxy("accountscenter.facebook.com"));
    assert!(host_goes_proxy("accountscenter.instagram.com"));
    assert!(host_goes_proxy("www.whatsapp.com"));
    assert!(host_goes_proxy("web.whatsapp.com"));
    assert!(host_goes_proxy("static.whatsapp.net"));
    assert!(host_goes_proxy("www.messenger.com"));
    assert!(host_goes_proxy("www.threads.net"));
    assert!(host_goes_proxy("www.threads.com"));
    assert!(host_goes_proxy("secure.oculus.com"));
    assert!(host_goes_proxy("scontent.oculuscdn.com"));
    assert!(host_goes_proxy("www.metaquest.com"));
    assert!(host_goes_proxy("chromewebstore.google.com"));
    assert!(host_goes_proxy("clients2.google.com"));
    assert!(host_goes_proxy("update.googleapis.com"));
    // Google 登录域故意不进账号代理，交 CVR 日常出口（见名单上方说明）。
    assert!(!host_goes_proxy("accounts.google.com"));
    assert!(!host_goes_proxy("oauth2.googleapis.com"));
    assert!(host_goes_proxy("lh3.googleusercontent.com"));
    assert!(host_goes_proxy("fonts.gstatic.com"));
    assert!(host_goes_proxy("fonts.googleapis.com"));
    // 其余交系统代理/直连：国内站、Google 搜索、未收录国外站都不进账号代理。
    assert!(!host_goes_proxy("www.taobao.com"));
    assert!(!host_goes_proxy("anything.cn"));
    assert!(!host_goes_proxy("example.com"));
    assert!(!host_goes_proxy("www.google.com"));
    assert!(!host_goes_proxy("google.com"));
    assert!(!host_goes_proxy("www.youtube.com"));
    assert!(!host_goes_proxy("www.alibaba.com"));
    // 后缀伪装不算命中。
    assert!(!host_goes_proxy("fakemuse.ai"));
    assert!(!host_goes_proxy("muse.ai.evil.com"));
    assert!(!host_goes_proxy("fakewhatsapp.com"));
    assert!(!host_goes_proxy("whatsapp.com.evil.com"));
    assert!(!host_goes_proxy("threads.net.evil.com"));
    assert!(!host_goes_proxy("fakemeta.com"));
    assert!(!host_goes_proxy("localhost"));
    assert!(!host_goes_proxy("127.0.0.1"));
  }

  #[test]
  fn pac_is_fail_closed_with_direct_default() {
    // 无系统代理：Muse 走账号桥，其余 DIRECT。
    let script = build_pac_script("127.0.0.1:18080", None);
    assert!(script.contains("return \"PROXY 127.0.0.1:18080\";"));
    assert!(!script.contains(";DIRECT"));
    assert!(!script.contains("; DIRECT"));
    assert!(script.contains("return \"DIRECT\";"));
    assert!(script.contains("\"muse.ai\""));
    assert!(script.contains("\"museai.com\""));
    assert!(script.contains("\"whatsapp.net\""));
    assert!(script.contains("\"messenger.com\""));
    assert!(script.contains("\"threads.net\""));
    assert!(script.contains("\"oculuscdn.com\""));
    assert!(!script.contains("taobao"));
    assert!(!script.contains("dnsResolve"));

    // 有系统代理（CVR）：默认分支交回 CVR，账号分支仍 fail-closed，
    // 两处都不带 DIRECT 兜底。taobao/google 不在名单，自然落默认分支。
    let script = build_pac_script("127.0.0.1:18080", Some("127.0.0.1:7890"));
    assert!(script.contains("return \"PROXY 127.0.0.1:18080\";"));
    assert!(script.contains("return \"PROXY 127.0.0.1:7890\";"));
    assert!(!script.contains("DIRECT"));
    assert!(!script.contains("taobao"));
    assert!(!script.contains("\"google.com\""));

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
    let pac = pac_data_url(&build_pac_script("127.0.0.1:18080", Some("127.0.0.1:7890")));
    let args = build_launch_args(Path::new(r"C:\fake\profile"), &pac, false);
    assert!(args
      .iter()
      .any(|a| a.starts_with("--proxy-pac-url=data:application/x-ns-proxy-autoconfig;base64,")));
    assert!(!args.iter().any(|a| a.starts_with("--proxy-server")));
    assert!(!args.iter().any(|a| a.contains("direct://")));
    assert!(args.iter().any(|a| a == "--disable-quic"));
    assert!(args
      .iter()
      .any(|a| a == "--disable-blink-features=AutomationControlled"));
    assert!(!args.iter().any(|a| a == "--enable-automation"));
    assert!(!args.iter().any(|a| a.starts_with("--user-agent")));
    assert!(args
      .iter()
      .any(|a| a == "--webrtc-ip-handling-policy=disable_non_proxied_udp"));
    assert!(!args.iter().any(|a| a.starts_with("--force-webrtc")));
    assert!(args.iter().any(|a| a == "--remote-debugging-port=0"));
    assert!(args.iter().any(|a| a == "--remote-debugging-address=127.0.0.1"));
    assert!(args.iter().any(|a| a == "--disk-cache-size=268435456"));
    assert_eq!(args.last().map(String::as_str), Some("about:blank"));
    assert!(!args.iter().any(|a| a == "--start-minimized"));
    // 隐藏打开：最小化启动，且指纹与普通打开一致（不互相判 stale）。
    let hidden = build_launch_args(Path::new(r"C:\fake\profile"), &pac, true);
    assert!(hidden.iter().any(|a| a == "--start-minimized"));
    assert_eq!(hidden.last().map(String::as_str), Some("about:blank"));
    assert_eq!(
      launch_fingerprint(PROXY_DOMAINS, &args, "0.3.0", "proxy"),
      launch_fingerprint(PROXY_DOMAINS, &hidden, "0.3.0", "proxy")
    );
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
    assert!(is_verified_cookie_domain(".muse.ai"));
    assert!(is_verified_cookie_domain("www.muse.ai"));
    assert!(is_verified_cookie_domain(".museai.com"));
    assert!(is_verified_cookie_domain(".meta.com"));
    assert!(is_verified_cookie_domain("accountscenter.meta.com"));
    assert!(is_verified_cookie_domain(".facebook.com"));
    assert!(is_verified_cookie_domain("www.facebook.com"));
    assert!(!is_verified_cookie_domain(".instagram.com"));
    assert!(!is_verified_cookie_domain("fakemuse.ai"));
    assert!(!is_verified_cookie_domain("meta.com.evil.com"));
    assert!(!is_verified_cookie_domain("fakefacebook.com"));
  }

  fn readback_for(spec: &ImportedCookieSpec) -> Value {
    json!({
      "name": spec.name, "value": spec.value, "domain": spec.domain,
      "path": effective_cookie_path(spec), "secure": spec.secure,
      "httpOnly": spec.http_only, "session": spec.max_age_secs.is_none()
    })
  }

  #[test]
  fn cookie_verification_scope() {
    let muse = spec(".muse.ai");
    // 纯 Muse 账号：没有 meta/facebook 条目，自检只验 Muse，不拦。
    assert!(cookie_verification_failures(&[muse.clone()], &[readback_for(&muse)]).is_empty());

    // 有 facebook/meta 登录态且读回确认：通过。
    let fb = spec(".facebook.com");
    let meta = spec(".meta.com");
    let cookies = vec![muse.clone(), fb.clone(), meta.clone()];
    let readback = vec![
      readback_for(&muse),
      readback_for(&fb),
      readback_for(&meta),
    ];
    assert!(cookie_verification_failures(&cookies, &readback).is_empty());

    // 有 facebook 登录态但注入被拒（读回缺失）：报错而非静默，按域计数。
    let failures = cookie_verification_failures(&cookies, &[readback_for(&muse)]);
    assert_eq!(failures.get(".facebook.com"), Some(&1));
    assert_eq!(failures.get(".meta.com"), Some(&1));
    assert_eq!(failures.len(), 2);

    // meta Cookie 读回值对不上同样算失败；museai.com 备用域也必验。
    let mut wrong_meta = readback_for(&meta);
    wrong_meta["value"] = json!("other");
    let failures = cookie_verification_failures(&[meta.clone()], &[wrong_meta]);
    assert_eq!(failures.get(".meta.com"), Some(&1));
    let museai = spec(".museai.com");
    let failures = cookie_verification_failures(&[museai], &[]);
    assert_eq!(failures.get(".museai.com"), Some(&1));

    // 非登录态域被拒不拦（instagram / 任意站）。
    let ig = spec(".instagram.com");
    let other = spec("example.com");
    assert!(cookie_verification_failures(&[ig, other], &[]).is_empty());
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
  fn system_proxy_parsing() {
    // 两种 ProxyServer 格式。
    assert_eq!(
      parse_proxy_server("127.0.0.1:7890").as_deref(),
      Some("127.0.0.1:7890")
    );
    assert_eq!(
      parse_proxy_server("http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892")
        .as_deref(),
      Some("127.0.0.1:7891")
    );
    assert_eq!(
      parse_proxy_server("http=127.0.0.1:7890").as_deref(),
      Some("127.0.0.1:7890")
    );
    // 注入/账密/非法一律拒绝。
    assert_eq!(parse_proxy_server("127.0.0.1:7890\"; return \"DIRECT"), None);
    assert_eq!(parse_proxy_server("user:pass@127.0.0.1:7890"), None);
    assert_eq!(parse_proxy_server("127.0.0.1:0"), None);
    assert_eq!(parse_proxy_server("127.0.0.1:99999"), None);
    assert_eq!(parse_proxy_server("socks=127.0.0.1:7890"), None);
    assert_eq!(parse_proxy_server(""), None);

    assert_eq!(
      classify_system_proxy(Some(1), Some("127.0.0.1:7890"), None),
      SystemProxy::Proxy("127.0.0.1:7890".to_string())
    );
    assert_eq!(classify_system_proxy(Some(0), Some("127.0.0.1:7890"), None), SystemProxy::None);
    assert_eq!(classify_system_proxy(None, None, None), SystemProxy::None);
    assert_eq!(
      classify_system_proxy(Some(0), None, Some("http://127.0.0.1:7890/pac")),
      SystemProxy::Unsupported
    );
    assert_eq!(classify_system_proxy(Some(1), Some("garbage"), None), SystemProxy::Unsupported);

    assert_eq!(
      parse_reg_dword_value("    ProxyEnable    REG_DWORD    0x1\n"),
      Some(1)
    );
    assert_eq!(
      parse_reg_dword_value("    ProxyEnable    REG_DWORD    0x0\n"),
      Some(0)
    );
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
  #[test]
  fn launch_fingerprint_stability_and_stale() {
    let args_a = build_launch_args(
      Path::new(r"C:\Users\a\profile"),
      &pac_data_url(&build_pac_script("127.0.0.1:1111", Some("127.0.0.1:7890"))),
      false,
    );
    // profile 路径、账号桥端口、系统代理 authority 都变：指纹不翻。
    let args_b = build_launch_args(
      Path::new(r"D:\other\profile"),
      &pac_data_url(&build_pac_script("127.0.0.1:2222", Some("127.0.0.1:9999"))),
      false,
    );
    let fp_a = launch_fingerprint(PROXY_DOMAINS, &args_a, "0.3.0", "proxy");
    let fp_b = launch_fingerprint(PROXY_DOMAINS, &args_b, "0.3.0", "proxy");
    assert_eq!(fp_a, fp_b);
    // 名单变化翻。
    let mut domains: Vec<&str> = PROXY_DOMAINS.to_vec();
    domains.push("example.com");
    assert_ne!(
      fp_a,
      launch_fingerprint(&domains, &args_a, "0.3.0", "proxy")
    );
    // 启动参数变化翻。
    let mut args_c = args_a.clone();
    args_c.push("--disable-gpu".to_string());
    assert_ne!(
      fp_a,
      launch_fingerprint(PROXY_DOMAINS, &args_c, "0.3.0", "proxy")
    );
    // 版本 / 系统代理模式变化翻。
    assert_ne!(
      fp_a,
      launch_fingerprint(PROXY_DOMAINS, &args_a, "0.3.1", "proxy")
    );
    assert_ne!(
      fp_a,
      launch_fingerprint(PROXY_DOMAINS, &args_a, "0.3.0", "none")
    );
    // 缺失/不一致判 stale，一致不判。
    assert!(fingerprint_is_stale(None, &fp_a));
    assert!(fingerprint_is_stale(Some("deadbeef"), &fp_a));
    assert!(!fingerprint_is_stale(Some(&fp_a), &fp_a));
    // 指纹文件往返；缺失与损坏都读成 None（判 stale）。
    let dir = std::env::temp_dir().join(format!(
      "maam-ext-fp-test-{}",
      std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    assert_eq!(read_launch_fingerprint(&dir), None);
    write_launch_fingerprint(&dir, &fp_a).unwrap();
    assert_eq!(read_launch_fingerprint(&dir).as_deref(), Some(fp_a.as_str()));
    std::fs::write(dir.join(LAUNCH_FINGERPRINT_FILE), "not json").unwrap();
    assert_eq!(read_launch_fingerprint(&dir), None);
    let _ = std::fs::remove_dir_all(&dir);
  }
}
