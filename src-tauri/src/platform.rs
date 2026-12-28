#[cfg(desktop)]
use std::path::Path;
#[cfg(desktop)]
use uuid::Uuid;

pub fn current_platform_name() -> &'static str {
  #[cfg(target_os = "macos")]
  {
    "macos"
  }
  #[cfg(windows)]
  {
    "windows"
  }
  #[cfg(target_os = "android")]
  {
    "android"
  }
  #[cfg(target_os = "ios")]
  {
    "ios"
  }
  #[cfg(all(
    not(target_os = "macos"),
    not(windows),
    not(target_os = "android"),
    not(target_os = "ios")
  ))]
  {
    "linux"
  }
}

#[cfg(desktop)]
pub fn open_external_browser(url: &str) -> Result<(), String> {
  let clean = url.trim();
  if clean.is_empty() {
    return Err("目标链接为空".to_string());
  }
  #[cfg(target_os = "macos")]
  {
    let out = std::process::Command::new("/usr/bin/open")
      .arg("-u")
      .arg(clean)
      .output();
    match out {
      Ok(o) if o.status.success() => return Ok(()),
      Ok(o) => {
        let out2 = std::process::Command::new("/usr/bin/open")
          .arg(clean)
          .output();
        if matches!(out2, Ok(ref o2) if o2.status.success()) {
          return Ok(());
        }
        let escaped = clean.replace('\\', "\\\\").replace('"', "\\\"");
        let out3 = std::process::Command::new("/usr/bin/osascript")
          .arg("-e")
          .arg(format!("open location \"{escaped}\""))
          .output();
        if matches!(out3, Ok(ref o3) if o3.status.success()) {
          return Ok(());
        }
        let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
        return Err(if err.is_empty() {
          format!("打开系统浏览器失败 (exit {})", o.status)
        } else {
          format!("打开系统浏览器失败: {err}")
        });
      }
      Err(_) => {}
    }
  }
  open::that_detached(clean).map_err(|e| format!("打开系统浏览器失败: {e}"))
}

pub const SUPPORTS_ACCOUNT_PROXY: bool = true;

pub fn parse_account_timezone(raw: &str) -> Result<Option<String>, String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Ok(None);
  }
  let invalid = || {
    "时区格式无效，请使用 IANA 时区名称（例如 America/New_York、Asia/Tokyo）".to_string()
  };
  if trimmed.len() > 64
    || !trimmed
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-' | b'/'))
  {
    return Err(invalid());
  }
  if trimmed.eq_ignore_ascii_case("UTC") || trimmed.eq_ignore_ascii_case("GMT") {
    return Ok(Some(trimmed.to_ascii_uppercase()));
  }
  if !trimmed.contains('/')
    || trimmed.starts_with('/')
    || trimmed.ends_with('/')
    || trimmed.contains("//")
    || trimmed.contains("..")
  {
    return Err(invalid());
  }
  Ok(Some(trimmed.to_string()))
}

#[cfg_attr(all(not(desktop), not(mobile)), allow(dead_code))]
pub fn build_timezone_override_init_js(timezone: &str) -> String {
  let tz_json = serde_json::to_string(timezone).unwrap_or_else(|_| "\"UTC\"".to_string());
  format!(
    r#"(() => {{
  const TZ = {tz_json};
  if (!TZ || window.__maamTimezoneOverride === TZ) return;
  const NativeDate = window.Date;
  const NativeIntl = window.Intl;
  if (!NativeDate || !NativeIntl || !NativeIntl.DateTimeFormat) return;
  const NativeDTF = NativeIntl.DateTimeFormat;
  try {{
    new NativeDTF('en-US', {{ timeZone: TZ }});
  }} catch (_) {{
    return;
  }}
  window.__maamTimezoneOverride = TZ;

  const nativeResolvedOptions = NativeDTF.prototype.resolvedOptions;
  const nativeFormat = NativeDTF.prototype.format;
  const nativeFormatToParts = NativeDTF.prototype.formatToParts;
  const nativeValueOf = NativeDate.prototype.valueOf;
  const nativeGetUTCFullYear = NativeDate.prototype.getUTCFullYear;
  const nativeGetUTCMonth = NativeDate.prototype.getUTCMonth;
  const nativeGetUTCDate = NativeDate.prototype.getUTCDate;
  const nativeGetUTCDay = NativeDate.prototype.getUTCDay;
  const nativeGetUTCHours = NativeDate.prototype.getUTCHours;
  const nativeGetUTCMinutes = NativeDate.prototype.getUTCMinutes;
  const nativeGetUTCSeconds = NativeDate.prototype.getUTCSeconds;
  const nativeGetUTCMilliseconds = NativeDate.prototype.getUTCMilliseconds;
  const nativeSetTime = NativeDate.prototype.setTime;
  const nativeToLocaleString = NativeDate.prototype.toLocaleString;
  const nativeToLocaleDateString = NativeDate.prototype.toLocaleDateString;
  const nativeToLocaleTimeString = NativeDate.prototype.toLocaleTimeString;

  const partsFmt = new NativeDTF('en-US', {{
    timeZone: TZ,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23'
  }});

  let longNameFmt = null;
  try {{
    longNameFmt = new NativeDTF('en-US', {{ timeZone: TZ, timeZoneName: 'long' }});
  }} catch (_) {{}}

  const getOffsetMinutes = (ms) => {{
    if (!Number.isFinite(ms)) return 0;
    const parts = nativeFormatToParts.call(partsFmt, new NativeDate(ms));
    let y = 1970, mo = 1, d = 1, h = 0, mi = 0, s = 0;
    for (let i = 0; i < parts.length; i++) {{
      const p = parts[i];
      if (p.type === 'year') y = Number(p.value);
      else if (p.type === 'month') mo = Number(p.value);
      else if (p.type === 'day') d = Number(p.value);
      else if (p.type === 'hour') h = Number(p.value) % 24;
      else if (p.type === 'minute') mi = Number(p.value);
      else if (p.type === 'second') s = Number(p.value);
    }}
    const wallUtc = NativeDate.UTC(y, mo - 1, d, h, mi, s);
    const realSec = Math.floor(ms / 1000) * 1000;
    return Math.round((realSec - wallUtc) / 60000);
  }};

  const shiftedUtcDate = (dateObj) => {{
    const ms = nativeValueOf.call(dateObj);
    if (!Number.isFinite(ms)) return null;
    const offsetMin = getOffsetMinutes(ms);
    return new NativeDate(ms - offsetMin * 60000);
  }};

  const injectTzOpt = (options) => {{
    if (!options || typeof options !== 'object') return {{ timeZone: TZ }};
    if (options.timeZone === undefined) return Object.assign({{}}, options, {{ timeZone: TZ }});
    return options;
  }};

  const WrappedDTF = function DateTimeFormat(locales, options) {{
    const nextOpts = injectTzOpt(options);
    if (new.target) {{
      return new NativeDTF(locales, nextOpts);
    }}
    return NativeDTF(locales, nextOpts);
  }};
  WrappedDTF.prototype = NativeDTF.prototype;
  WrappedDTF.supportedLocalesOf = NativeDTF.supportedLocalesOf.bind(NativeDTF);
  try {{
    Object.defineProperty(NativeIntl, 'DateTimeFormat', {{
      configurable: true,
      writable: true,
      value: WrappedDTF
    }});
  }} catch (_) {{}}

  const pad2 = (n) => (n < 10 ? '0' + n : String(n));
  const pad4 = (n) => {{
    const sign = n < 0 ? '-' : '';
    const abs = String(Math.abs(n)).padStart(4, '0');
    return sign + abs;
  }};
  const WEEKDAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

  const formatGmtSuffix = (ms) => {{
    const offsetMin = getOffsetMinutes(ms);
    const west = offsetMin;
    const total = Math.abs(west);
    const hh = pad2(Math.floor(total / 60));
    const mm = pad2(total % 60);
    const sign = west <= 0 ? '+' : '-';
    let tzLabel = TZ;
    if (longNameFmt) {{
      try {{
        const ps = nativeFormatToParts.call(longNameFmt, new NativeDate(ms));
        const tn = ps.find((x) => x.type === 'timeZoneName');
        if (tn && tn.value) tzLabel = tn.value;
      }} catch (_) {{}}
    }}
    return 'GMT' + sign + hh + mm + ' (' + tzLabel + ')';
  }};

  const dp = NativeDate.prototype;
  dp.getTimezoneOffset = function () {{
    const ms = nativeValueOf.call(this);
    if (!Number.isFinite(ms)) return NaN;
    return getOffsetMinutes(ms);
  }};
  dp.getFullYear = function () {{ const s = shiftedUtcDate(this); return s ? nativeGetUTCFullYear.call(s) : NaN; }};
  dp.getMonth = function () {{ const s = shiftedUtcDate(this); return s ? nativeGetUTCMonth.call(s) : NaN; }};
  dp.getDate = function () {{ const s = shiftedUtcDate(this); return s ? nativeGetUTCDate.call(s) : NaN; }};
  dp.getDay = function () {{ const s = shiftedUtcDate(this); return s ? nativeGetUTCDay.call(s) : NaN; }};
  dp.getHours = function () {{ const s = shiftedUtcDate(this); return s ? nativeGetUTCHours.call(s) : NaN; }};
  dp.getMinutes = function () {{ const s = shiftedUtcDate(this); return s ? nativeGetUTCMinutes.call(s) : NaN; }};
  dp.getSeconds = function () {{ const s = shiftedUtcDate(this); return s ? nativeGetUTCSeconds.call(s) : NaN; }};
  dp.getMilliseconds = function () {{ const s = shiftedUtcDate(this); return s ? nativeGetUTCMilliseconds.call(s) : NaN; }};

  const applyWallUpdate = (targetDate, y, m, d, h, mi, sec, msPart) => {{
    const guess = NativeDate.UTC(y, m, d, h, mi, sec, msPart);
    if (!Number.isFinite(guess)) return nativeSetTime.call(targetDate, NaN);
    const off1 = getOffsetMinutes(guess);
    const utc1 = guess + off1 * 60000;
    const off2 = getOffsetMinutes(utc1);
    return nativeSetTime.call(targetDate, guess + off2 * 60000);
  }};
  dp.setFullYear = function (y, m, d) {{
    const s = shiftedUtcDate(this);
    if (!s) return NaN;
    return applyWallUpdate(
      this,
      y,
      m === undefined ? nativeGetUTCMonth.call(s) : m,
      d === undefined ? nativeGetUTCDate.call(s) : d,
      nativeGetUTCHours.call(s),
      nativeGetUTCMinutes.call(s),
      nativeGetUTCSeconds.call(s),
      nativeGetUTCMilliseconds.call(s)
    );
  }};
  dp.setMonth = function (m, d) {{
    const s = shiftedUtcDate(this);
    if (!s) return NaN;
    return applyWallUpdate(
      this,
      nativeGetUTCFullYear.call(s),
      m,
      d === undefined ? nativeGetUTCDate.call(s) : d,
      nativeGetUTCHours.call(s),
      nativeGetUTCMinutes.call(s),
      nativeGetUTCSeconds.call(s),
      nativeGetUTCMilliseconds.call(s)
    );
  }};
  dp.setDate = function (d) {{
    const s = shiftedUtcDate(this);
    if (!s) return NaN;
    return applyWallUpdate(
      this,
      nativeGetUTCFullYear.call(s),
      nativeGetUTCMonth.call(s),
      d,
      nativeGetUTCHours.call(s),
      nativeGetUTCMinutes.call(s),
      nativeGetUTCSeconds.call(s),
      nativeGetUTCMilliseconds.call(s)
    );
  }};
  dp.setHours = function (h, mi, sec, msPart) {{
    const s = shiftedUtcDate(this);
    if (!s) return NaN;
    return applyWallUpdate(
      this,
      nativeGetUTCFullYear.call(s),
      nativeGetUTCMonth.call(s),
      nativeGetUTCDate.call(s),
      h,
      mi === undefined ? nativeGetUTCMinutes.call(s) : mi,
      sec === undefined ? nativeGetUTCSeconds.call(s) : sec,
      msPart === undefined ? nativeGetUTCMilliseconds.call(s) : msPart
    );
  }};
  dp.setMinutes = function (mi, sec, msPart) {{
    const s = shiftedUtcDate(this);
    if (!s) return NaN;
    return applyWallUpdate(
      this,
      nativeGetUTCFullYear.call(s),
      nativeGetUTCMonth.call(s),
      nativeGetUTCDate.call(s),
      nativeGetUTCHours.call(s),
      mi,
      sec === undefined ? nativeGetUTCSeconds.call(s) : sec,
      msPart === undefined ? nativeGetUTCMilliseconds.call(s) : msPart
    );
  }};

  dp.toDateString = function () {{
    const s = shiftedUtcDate(this);
    if (!s) return 'Invalid Date';
    return WEEKDAYS[nativeGetUTCDay.call(s)] + ' ' + MONTHS[nativeGetUTCMonth.call(s)] + ' ' + pad2(nativeGetUTCDate.call(s)) + ' ' + pad4(nativeGetUTCFullYear.call(s));
  }};
  dp.toTimeString = function () {{
    const ms = nativeValueOf.call(this);
    const s = shiftedUtcDate(this);
    if (!s || !Number.isFinite(ms)) return 'Invalid Date';
    return pad2(nativeGetUTCHours.call(s)) + ':' + pad2(nativeGetUTCMinutes.call(s)) + ':' + pad2(nativeGetUTCSeconds.call(s)) + ' ' + formatGmtSuffix(ms);
  }};
  dp.toString = function () {{
    const s = shiftedUtcDate(this);
    if (!s) return 'Invalid Date';
    return dp.toDateString.call(this) + ' ' + dp.toTimeString.call(this);
  }};
  dp.toLocaleString = function (locales, options) {{
    return nativeToLocaleString.call(this, locales, injectTzOpt(options));
  }};
  dp.toLocaleDateString = function (locales, options) {{
    return nativeToLocaleDateString.call(this, locales, injectTzOpt(options));
  }};
  dp.toLocaleTimeString = function (locales, options) {{
    return nativeToLocaleTimeString.call(this, locales, injectTzOpt(options));
  }};

  const _origResolved = nativeResolvedOptions;
  if (typeof _origResolved === 'function') {{
    NativeDTF.prototype.resolvedOptions = function () {{
      return _origResolved.call(this);
    }};
  }}
  void nativeFormat;
}})();"#
  )
}

pub fn parse_account_proxy(raw: &str) -> Result<Option<url::Url>, String> {
  let raw = raw.trim();
  if raw.is_empty() {
    return Ok(None);
  }
  if !SUPPORTS_ACCOUNT_PROXY {
    return Err("当前平台不支持账号代理".to_string());
  }
  let invalid = || "请输入有效的代理地址（http://、https:// 或 socks5://，支持 user:pass@主机:端口）".to_string();
  if raw.bytes().any(|byte| byte.is_ascii_whitespace()) {
    return Err(invalid());
  }
  let scheme_alias_owned;
  let raw = if raw
    .get(..10)
    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("socket5://"))
  {
    scheme_alias_owned = format!("socks5://{}", &raw[10..]);
    scheme_alias_owned.as_str()
  } else if raw
    .get(..8)
    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("socks://"))
  {
    scheme_alias_owned = format!("socks5://{}", &raw[8..]);
    scheme_alias_owned.as_str()
  } else {
    raw
  };
  let normalized_owned;
  let raw = if !raw.contains("://") {
    if !raw.contains('@') && !raw.starts_with('[') {
      let parts: Vec<&str> = raw.split(':').collect();
      if parts.len() == 4
        && !parts[0].is_empty()
        && !parts[1].is_empty()
        && parts[1].bytes().all(|b| b.is_ascii_digit())
        && !parts[2].is_empty()
        && !parts[3].is_empty()
      {
        normalized_owned = format!("http://{}:{}@{}:{}", parts[2], parts[3], parts[0], parts[1]);
      } else {
        normalized_owned = format!("http://{raw}");
      }
    } else {
      normalized_owned = format!("http://{raw}");
    }
    normalized_owned.as_str()
  } else {
    raw
  };
  let scheme_len = if raw.get(..7).is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://")) {
    7
  } else if raw.get(..8).is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://")) {
    8
  } else if raw.get(..9).is_some_and(|prefix| prefix.eq_ignore_ascii_case("socks5://")) {
    9
  } else if raw.get(..10).is_some_and(|prefix| prefix.eq_ignore_ascii_case("socks5h://")) {
    10
  } else {
    return Err(invalid());
  };
  let rest = &raw[scheme_len..];
  let authority_with_auth = rest.strip_suffix('/').unwrap_or(rest);
  let authority = authority_with_auth
    .rsplit_once('@')
    .map(|(_, host_port)| host_port)
    .unwrap_or(authority_with_auth);
  let explicit_port = if let Some(after_bracket) = authority.strip_prefix('[') {
    after_bracket.split_once("]:").map(|(_, port)| port)
  } else {
    authority.split_once(':').map(|(_, port)| port)
  };
  let has_explicit_port = explicit_port
    .is_some_and(|port| !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()));
  if !has_explicit_port {
    return Err(invalid());
  }
  let parsed = url::Url::parse(raw).map_err(|_| invalid())?;
  if !matches!(parsed.scheme(), "http" | "https" | "socks5" | "socks5h")
    || parsed.host().is_none()
    || !parsed.port_or_known_default().is_some_and(|port| port != 0)
    || !matches!(parsed.path(), "" | "/")
    || parsed.query().is_some()
    || parsed.fragment().is_some()
  {
    return Err(invalid());
  }
  if let Some(url::Host::Domain(host)) = parsed.host() {
    if !host
      .bytes()
      .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
    {
      return Err(invalid());
    }
  }
  Ok(Some(parsed))
}

fn sanitize_proxy_session_part(raw: &str, fallback: &str) -> String {
  let clean: String = raw
    .trim()
    .chars()
    .map(|ch| {
      if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
        ch
      } else {
        '_'
      }
    })
    .collect();
  let trimmed = clean.trim_matches('_');
  if trimmed.is_empty() {
    fallback.to_string()
  } else {
    trimmed.to_string()
  }
}

pub fn resolve_proxy_url_template(
  raw: &str,
  provider_id: &str,
  account_uuid: &str,
  account_alias: Option<&str>,
) -> String {
  let restored = raw
    .replace("%7B", "{")
    .replace("%7b", "{")
    .replace("%7D", "}")
    .replace("%7d", "}");
  if !restored.contains('{') {
    return restored;
  }
  let prov = sanitize_proxy_session_part(&provider_id.to_ascii_lowercase(), "agent");
  let uid = sanitize_proxy_session_part(account_uuid, "00000000");
  let short_uid: String = uid.chars().filter(|c| *c != '-').take(8).collect();
  let short_uid = if short_uid.is_empty() {
    uid.clone()
  } else {
    short_uid
  };
  let account_slug = format!("{prov}.{short_uid}");
  let alias_slug = account_alias
    .map(|a| sanitize_proxy_session_part(a, &short_uid))
    .unwrap_or_else(|| short_uid.clone());

  restored
    .replace("{account}", &account_slug)
    .replace("{provider}", &prov)
    .replace("{uuid}", &uid)
    .replace("{short_uuid}", &short_uid)
    .replace("{alias}", &alias_slug)
}

fn unescape_template_braces(s: &str) -> String {
  s.replace("%7B", "{")
    .replace("%7b", "{")
    .replace("%7D", "}")
    .replace("%7d", "}")
}

#[allow(dead_code)]
pub fn format_account_proxy(proxy: &url::Url) -> String {
  let scheme = match proxy.scheme() {
    "https" => "https",
    "socks5" | "socks5h" => "socks5",
    _ => "http",
  };
  // 上游 v0.9.8 panic 硬化：host 缺失时原样返回，不 expect 炸掉调用方；
  // 无已知默认端口时按 scheme 兜底。
  let Some(host) = proxy.host_str() else {
    return proxy.as_str().to_string();
  };
  let port = proxy.port_or_known_default().unwrap_or(match scheme {
    "https" => 443,
    "socks5" => 1080,
    _ => 80,
  });
  if !proxy.username().is_empty() || proxy.password().is_some() {
    let user = unescape_template_braces(proxy.username());
    if let Some(pass) = proxy.password() {
      let pass = unescape_template_braces(pass);
      format!("{scheme}://{user}:{pass}@{host}:{port}")
    } else {
      format!("{scheme}://{user}@{host}:{port}")
    }
  } else {
    format!("{scheme}://{host}:{port}")
  }
}

/// 账号视图统一启动参数（上游 v0.9.15 防后台节流三件）：warm/后台
/// 账号页的定时器与审批 watcher 不被 Chromium 后台节流拖慢。
/// 必须恒定挂到所有账号视图（含无代理、Cookie 临时页、探测页——
/// 它们共用同一 profile，参数不一致会让 WebView2 环境选项冲突）。
/// 注意 wry：一旦设了 additional_browser_args 就忽略 proxy_config，
/// 所以代理必须内嵌 --proxy-server，不能再走 builder.proxy_url，
/// 否则代理会被静默丢掉。effective 经本地桥后无凭据（https/socks5/
/// 带凭据 http 都已桥成本地 http），内嵌不泄凭据。
#[cfg(windows)]
pub const WINDOWS_ACCOUNT_BROWSER_ARGS: &str =
  "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection \
   --disable-background-timer-throttling \
   --disable-renderer-backgrounding \
   --disable-backgrounding-occluded-windows \
   --autoplay-policy=no-user-gesture-required";

#[cfg(windows)]
pub fn windows_proxy_browser_args(proxy: &url::Url) -> String {
  format!(
    "{WINDOWS_ACCOUNT_BROWSER_ARGS} --proxy-server={}",
    format_account_proxy(proxy)
  )
}

#[cfg(windows)]
pub fn with_windows_account_proxy(
  builder: tauri::webview::WebviewBuilder<tauri::Wry>,
  proxy: Option<&url::Url>,
  app_id: &str,
) -> Result<tauri::webview::WebviewBuilder<tauri::Wry>, String> {
  let Some(proxy) = proxy else {
    return Ok(builder.additional_browser_args(WINDOWS_ACCOUNT_BROWSER_ARGS));
  };
  check_windows_proxy_overrides(app_id)?;
  let effective = crate::proxy_bridge::resolve_local_http_proxy(proxy)?;
  Ok(builder.additional_browser_args(&windows_proxy_browser_args(&effective)))
}

#[cfg(windows)]
fn windows_browser_switch(arg: &str) -> Option<(&str, &str)> {
  let arg = arg.trim();
  let switch = arg.strip_prefix("--").or_else(|| arg.strip_prefix(['-', '/']))?;
  Some(switch.split_once('=').unwrap_or((switch, "")))
}

#[cfg(windows)]
fn check_windows_proxy_arguments(args: &str, source: &str) -> Result<(), String> {
  use windows::core::HSTRING;
  use windows::Win32::Foundation::{LocalFree, HLOCAL};
  use windows::Win32::UI::Shell::CommandLineToArgvW;

  if args.trim().is_empty() {
    return Ok(());
  }
  let command = HSTRING::from(format!("webview2 {args}"));
  let mut count = 0;
  let argv = unsafe { CommandLineToArgvW(&command, &mut count) };
  if argv.is_null() {
    return Err(format!("无法核对 Windows WebView2 启动参数（{source}），已阻止打开账号"));
  }
  let conflicts = unsafe { std::slice::from_raw_parts(argv, count as usize) }
    .iter()
    .skip(1)
    .any(|arg| {
      let arg = String::from_utf16_lossy(unsafe { arg.as_wide() });
      windows_browser_switch(&arg).is_some_and(|(name, _)| {
        let name = name.to_ascii_lowercase();
        name.starts_with("proxy-")
          || matches!(
            name.as_str(),
            "no-proxy-server" | "winhttp-proxy-resolver" | "edge-webview-switches"
          )
      })
    });
  unsafe { LocalFree(Some(HLOCAL(argv.cast()))) };
  if conflicts {
    return Err(format!(
      "Windows WebView2 启动参数（{source}）可能覆盖账号代理，已阻止打开账号"
    ));
  }
  Ok(())
}

#[cfg(windows)]
fn check_windows_proxy_overrides(app_id: &str) -> Result<(), String> {
  use windows::core::HSTRING;
  use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
  use windows::Win32::System::Registry::{
    RegGetValueW, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ,
  };
  use windows::Win32::UI::Shell::GetCurrentProcessExplicitAppUserModelID;

  const ENV_ARGS: &str = "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS";
  const POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments";

  if let Some(args) = std::env::var_os(ENV_ARGS) {
    check_windows_proxy_arguments(&args.to_string_lossy(), ENV_ARGS)?;
  }
  for arg in std::env::args_os().skip(1) {
    if let Some((name, value)) = windows_browser_switch(&arg.to_string_lossy()) {
      if name.eq_ignore_ascii_case("edge-webview-switches") {
        check_windows_proxy_arguments(value, "--edge-webview-switches")?;
      }
    }
  }

  let exe = std::env::current_exe().map_err(|err| format!("无法核对 Windows 应用名称: {err}"))?;
  let exe_name = exe.file_name().ok_or_else(|| "无法核对 Windows 应用名称".to_string())?;
  let explicit_id = unsafe { GetCurrentProcessExplicitAppUserModelID() }
    .ok()
    .map(|id| HSTRING::from(webview2_com::take_pwstr(id)));
  let names = [HSTRING::from(app_id), HSTRING::from(exe_name), HSTRING::from("*")];
  let policy_key = HSTRING::from(POLICY_KEY);
  let mut buffer = vec![0u16; 32_768];
  for (root, hive) in [(HKEY_LOCAL_MACHINE, "HKLM"), (HKEY_CURRENT_USER, "HKCU")] {
    for name in explicit_id.iter().chain(names.iter()).filter(|name| !name.is_empty()) {
      let mut size = (buffer.len() * size_of::<u16>()) as u32;
      let result = unsafe {
        RegGetValueW(
          root,
          &policy_key,
          name,
          RRF_RT_REG_SZ,
          None,
          Some(buffer.as_mut_ptr().cast()),
          Some(&mut size),
        )
      };
      if matches!(result, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
        continue;
      }
      let source = format!("{hive}\\{POLICY_KEY}\\{name}");
      result
        .ok()
        .map_err(|err| format!("无法核对 Windows WebView2 启动参数（{source}）: {err}"))?;
      let args = String::from_utf16_lossy(&buffer[..size as usize / size_of::<u16>()]);
      check_windows_proxy_arguments(args.trim_end_matches('\0'), &source)?;
    }
  }
  Ok(())
}

#[cfg(windows)]
pub fn windows_webview_options_in_use(error: &tauri::Error) -> bool {
  use windows::Win32::Foundation::ERROR_INVALID_STATE;

  let tauri::Error::Runtime(tauri_runtime::Error::CreateWebview(inner)) = error else {
    return false;
  };
  matches!(
    inner.downcast_ref::<wry::Error>(),
    Some(wry::Error::WebView2Error(webview2_com::Error::WindowsError(inner)))
      if inner.code() == ERROR_INVALID_STATE.to_hresult()
  )
}

/// 同一 WebView2 profile 的创建状态：创建串行锁 + 当前浏览器进程的退出通知。
///
/// WebView2 对同一 user data folder 只接受一组 environment options（代理等
/// 启动参数包含在内）：旧浏览器进程还没退出时用不同参数创建会直接报
/// `ERROR_INVALID_STATE`（见 `windows_webview_options_in_use`）。所以同一
/// profile 的账号页 / Cookie 临时页 / 身份探测页都必须经
/// `create_windows_account_webview` 串行创建，创建成功后登记该浏览器进程
/// 的 `BrowserProcessExited`，下次撞上 options 占用时等它真正退出再重试，
/// 而不是盲轮询。移植自上游 376382cc 的同名机制。
#[cfg(windows)]
#[derive(Default)]
struct WindowsAccountWebView {
  create_lock: tokio::sync::Mutex<()>,
  /// (浏览器进程 pid, 退出通知)；通知为 true 或发送端已丢弃即视为过期。
  browser_exit: std::sync::Mutex<Option<(u32, tokio::sync::watch::Receiver<bool>)>>,
}

#[cfg(windows)]
impl WindowsAccountWebView {
  /// 仍在运行的已登记浏览器进程的退出通知；无登记/已退出/发送端丢失时 None。
  fn live_browser_exit(&self) -> Option<tokio::sync::watch::Receiver<bool>> {
    self
      .browser_exit
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .as_ref()
      .filter(|(_, receiver)| !*receiver.borrow() && receiver.has_changed().is_ok())
      .map(|(_, receiver)| receiver.clone())
  }
}

/// Windows 账号 webview 的统一创建入口（上游 376382cc）。
///
/// - 按 `profile_dir`（调用方统一为 `app_data_dir/profiles/<uuid>`，原样作
///   键）取异步锁，同一 profile 的创建串行化，不同 profile 互不阻塞。
///   锁表每次取锁时顺带清理：只保留有人正在创建/排队、或已登记浏览器进程
///   仍在运行的条目，条目数至多为活跃 profile 数，不会无限增长。
/// - `build` 每次尝试都重新调用（builder 被 `add_child` 消费；调用方也
///   可借此在重试前做同步检查，如账号页的 alive_flag）。`build` 的错误
///   原样返回、不重试。
/// - 撞上 options 占用时：有已登记的旧浏览器进程就等其
///   `BrowserProcessExited`（单次最多等 500ms 就复查一次，防止事件丢失
///   或占用者不是已登记进程时干等）；没有登记（本进程启动后该 profile
///   还没经此入口创建过、或登记失败）则 200ms 间隔重试。自拿到创建锁起
///   最多等 12 秒，超时返回与原账号页重试相同的错误。注意排队等创建锁
///   的时间不计入 12 秒：前一个同 profile 创建者最长可占用约 12 秒等待
///   + 2 秒登记（`add_child` 本身的同步阻塞除外）。
/// - 非 options 占用的创建错误立即返回，不重试。
///
/// 创建成功后在放锁前登记新浏览器进程的退出事件（最长等 2 秒，登记失败
/// 只降级为下次盲重试，不影响本次创建）。std Mutex 只在取/放表项与读写
/// 登记时短暂持有，从不跨 await。
#[cfg(windows)]
pub async fn create_windows_account_webview(
  window: &tauri::Window,
  profile_dir: &Path,
  position: tauri::LogicalPosition<f64>,
  size: tauri::LogicalSize<f64>,
  mut build: impl FnMut() -> Result<tauri::webview::WebviewBuilder<tauri::Wry>, String>,
) -> Result<tauri::Webview, String> {
  use std::collections::HashMap;
  use std::path::PathBuf;
  use std::sync::{Arc, Mutex, OnceLock};

  static PROFILES: OnceLock<Mutex<HashMap<PathBuf, Arc<WindowsAccountWebView>>>> = OnceLock::new();
  let profile = {
    let mut profiles = PROFILES.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    // 表锁内完成清理+取项：排队/创建中的条目 strong_count > 1 必被保留，
    // 不会出现同一 profile 被清掉后又建出第二个锁的竞态。
    profiles.retain(|_, profile| {
      Arc::strong_count(profile) > 1 || profile.live_browser_exit().is_some()
    });
    Arc::clone(profiles.entry(profile_dir.to_path_buf()).or_default())
  };
  let _guard = profile.create_lock.lock().await;
  let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(12);
  loop {
    match window.add_child(build()?, position, size) {
      Ok(webview) => {
        register_windows_browser_exit(&webview, Arc::clone(&profile)).await;
        return Ok(webview);
      }
      Err(error) if windows_webview_options_in_use(&error) => {
        if tokio::time::Instant::now() >= deadline {
          return Err("该账号的旧 WebView2 会话尚未退出，请稍后重新打开账号".to_string());
        }
        if let Some(mut exit) = profile.live_browser_exit() {
          let _ = tokio::time::timeout_at(
            deadline.min(tokio::time::Instant::now() + std::time::Duration::from_millis(500)),
            exit.changed(),
          )
          .await;
        } else {
          tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
      }
      Err(error) => return Err(format!("创建独立账号视图失败: {error}")),
    }
  }
}

/// 登记刚创建的 webview 所属浏览器进程的 `BrowserProcessExited`。
///
/// tauri 2.12.6 的 `PlatformWebview::environment()` 直接暴露 wry 的
/// `ICoreWebView2Environment`，webview2-com 0.39 有
/// `ICoreWebView2Environment5::add_BrowserProcessExited` 与
/// `BrowserProcessExitedEventHandler`，所以是真实订阅，不是轮询伪装。
/// 同一 pid 已登记且仍在运行时跳过（同 profile 多个 webview 共用一个
/// 浏览器进程）；回调按 pid 过滤，触发后自摘除。只在创建锁内调用，
/// 登记本身不会并发。任何一步失败都静默降级：下次创建撞占用时走
/// 200ms 盲重试。等主线程回执最多 2 秒；超时后闭包若迟到执行，登记
/// 仍然生效（profile 状态是 Arc 共享的）。
#[cfg(windows)]
async fn register_windows_browser_exit(
  webview: &tauri::Webview,
  profile: std::sync::Arc<WindowsAccountWebView>,
) {
  use std::sync::atomic::{AtomicI64, Ordering};
  use std::sync::Arc;
  use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Environment5;
  use webview2_com::BrowserProcessExitedEventHandler;
  use windows::core::Interface;

  let (registered, ready) = tokio::sync::oneshot::channel();
  if webview
    .with_webview(move |view| unsafe {
      let register = || -> windows::core::Result<()> {
        let mut pid = 0;
        view.controller().CoreWebView2()?.BrowserProcessId(&mut pid)?;
        // 登记检查与回写各自短暂持锁，中间的 COM 调用不持 std Mutex：
        // 创建锁已保证同一 profile 的登记串行，不怕检查与回写之间被插队。
        if profile.browser_exit.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(
          |(previous_pid, receiver)| {
            *previous_pid == pid && !*receiver.borrow() && receiver.has_changed().is_ok()
          },
        ) {
          return Ok(());
        }
        let environment = view.environment().cast::<ICoreWebView2Environment5>()?;
        let (exited, receiver) = tokio::sync::watch::channel(false);
        let token_slot = Arc::new(AtomicI64::new(0));
        let handler_token_slot = Arc::clone(&token_slot);
        let handler_environment = environment.clone();
        let handler = BrowserProcessExitedEventHandler::create(Box::new(move |_, args| {
          let Some(args) = args else { return Ok(()) };
          let mut exited_pid = 0;
          args.BrowserProcessId(&mut exited_pid)?;
          if exited_pid == pid {
            exited.send_replace(true);
            let _ = handler_environment
              .remove_BrowserProcessExited(handler_token_slot.load(Ordering::Relaxed));
          }
          Ok(())
        }));
        let mut event_id = 0;
        environment.add_BrowserProcessExited(&handler, &mut event_id)?;
        token_slot.store(event_id, Ordering::Relaxed);
        *profile.browser_exit.lock().unwrap_or_else(|e| e.into_inner()) = Some((pid, receiver));
        Ok(())
      };
      let _ = registered.send(register());
    })
    .is_ok()
  {
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), ready).await;
  }
}

/// Windows 导航完成失败分类（脱敏，只回枚举 + HTTP 状态码）。
#[cfg(windows)]
#[derive(Debug, Clone, Copy)]
pub struct WindowsNavFailure {
  pub reason: &'static str,
  pub http_status: u16,
}

#[cfg(windows)]
pub async fn on_windows_navigation_completed(
  webview: &tauri::Webview,
  on_completed: impl Fn(Result<url::Url, WindowsNavFailure>) + Send + 'static,
) -> Result<(), String> {
  use webview2_com::Microsoft::Web::WebView2::Win32::{
    ICoreWebView2NavigationCompletedEventArgs2, COREWEBVIEW2_WEB_ERROR_STATUS_OPERATION_CANCELED,
    COREWEBVIEW2_WEB_ERROR_STATUS_UNKNOWN,
    COREWEBVIEW2_WEB_ERROR_STATUS_VALID_PROXY_AUTHENTICATION_REQUIRED,
  };
  use webview2_com::{take_pwstr, NavigationCompletedEventHandler};
  use windows::core::{Interface, BOOL, PWSTR};

  let (sender, receiver) = tokio::sync::oneshot::channel();
  webview
    .with_webview(move |platform_view| unsafe {
      let result = platform_view.controller().CoreWebView2().and_then(|core| {
        let handler = NavigationCompletedEventHandler::create(Box::new(move |view, args| {
          let (Some(view), Some(args)) = (view, args) else {
            return Ok(());
          };
          let mut success = BOOL::default();
          args.IsSuccess(&mut success)?;
          let mut status = Default::default();
          args.WebErrorStatus(&mut status)?;
          let mut http_status = 0;
          if !success.as_bool() {
            let _ = args
              .cast::<ICoreWebView2NavigationCompletedEventArgs2>()
              .and_then(|args| args.HttpStatusCode(&mut http_status));
          }
          if http_status == 407
            || status == COREWEBVIEW2_WEB_ERROR_STATUS_VALID_PROXY_AUTHENTICATION_REQUIRED
          {
            on_completed(Err(WindowsNavFailure {
              reason: "proxy_auth",
              http_status: u16::try_from(http_status).unwrap_or(0),
            }));
          } else if success.as_bool() || http_status != 0 {
            let mut source = PWSTR::null();
            view.Source(&mut source)?;
            if let Ok(url) = url::Url::parse(&take_pwstr(source)) {
              if url.as_str() != "about:blank" {
                on_completed(Ok(url));
              }
            }
          } else {
            // CANCELED / UNKNOWN 以前被吞掉：重定向链取消时
            // 页面可能已加载，却永远等不到完成回调、30 秒误判超时。
            // 现在把分类交回上层记录并触发页面状态探针救援。
            let reason = if status == COREWEBVIEW2_WEB_ERROR_STATUS_OPERATION_CANCELED {
              "canceled"
            } else if status == COREWEBVIEW2_WEB_ERROR_STATUS_UNKNOWN {
              "unknown_status"
            } else {
              "load_fail"
            };
            on_completed(Err(WindowsNavFailure {
              reason,
              http_status: u16::try_from(http_status).unwrap_or(0),
            }));
          }
          Ok(())
        }));
        core.add_NavigationCompleted(&handler, &mut 0)
      });
      let _ = sender.send(result);
    })
    .map_err(|err| format!("访问 Windows WebView2 失败: {err}"))?;
  receiver
    .await
    .map_err(|_| "注册 Windows WebView2 导航事件中断".to_string())?
    .map_err(|err| format!("注册 Windows WebView2 导航事件失败: {err}"))
}

#[cfg(target_os = "macos")]
unsafe fn apply_macos_proxy_to_wkwebview(
  view: &objc2_web_kit::WKWebView,
  proxy_url: Option<&url::Url>,
) -> Result<(), String> {
  use objc2_foundation::NSArray;

  let store = view.configuration().websiteDataStore();
  let configurations = proxy_url
    .map(create_http_connect_proxy)
    .transpose()?
    .map(|proxy| NSArray::arrayWithObject(&*proxy));
  let _: () = objc2::msg_send![&*store, setProxyConfigurations: configurations.as_deref()];
  Ok(())
}

#[cfg(target_os = "macos")]
pub async fn configure_desktop_proxy(
  webview: &tauri::Webview,
  proxy_url: Option<url::Url>,
) -> Result<(), String> {
  use objc2_web_kit::WKWebView;

  let resolved_proxy = proxy_url
    .as_ref()
    .map(crate::proxy_bridge::resolve_local_http_proxy)
    .transpose()?;
  let (sender, receiver) = tokio::sync::oneshot::channel();
  webview
    .with_webview(move |platform_view| unsafe {
      let view: &WKWebView = &*platform_view.inner().cast();
      let result = apply_macos_proxy_to_wkwebview(view, resolved_proxy.as_ref());
      let _ = sender.send(result);
    })
    .map_err(|err| format!("访问 macOS WebView 失败: {err}"))?;
  receiver
    .await
    .map_err(|_| "macOS 账号代理配置中断".to_string())?
}

#[cfg(target_os = "macos")]
fn should_fail_macos_navigation(domain: &str, code: isize) -> bool {
  !((domain == "NSURLErrorDomain" && code == -999)
    || (domain == "WebKitErrorDomain" && code == 102))
}

#[cfg(target_os = "macos")]
mod macos_nav_delegate {
  use super::should_fail_macos_navigation;
  use objc2::rc::{Retained, Weak};
  use objc2::runtime::{AnyObject, Bool, NSObject, NSObjectProtocol, Sel};
  use objc2::{define_class, msg_send, DefinedClass, MainThreadMarker, MainThreadOnly};
  use objc2_foundation::NSError;
  use objc2_web_kit::WKWebView;

  struct MaamNavigationDelegateIvars {
    inner: Option<Weak<AnyObject>>,
    on_fail: Box<dyn Fn()>,
  }

  define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = MaamNavigationDelegateIvars]
    struct MaamNavigationDelegateProxy;

    unsafe impl NSObjectProtocol for MaamNavigationDelegateProxy {}

    impl MaamNavigationDelegateProxy {
      #[unsafe(method(respondsToSelector:))]
      fn responds_to_selector(&self, sel: Sel) -> Bool {
        let base: Bool = unsafe { msg_send![super(self), respondsToSelector: sel] };
        if base.as_bool() {
          return Bool::YES;
        }
        if let Some(inner) = self.ivars().inner.as_ref().and_then(Weak::load) {
          let inner_responds: Bool = unsafe { msg_send![&*inner, respondsToSelector: sel] };
          return inner_responds;
        }
        Bool::NO
      }

      #[unsafe(method(forwardingTargetForSelector:))]
      fn forwarding_target_for_selector(&self, sel: Sel) -> *mut AnyObject {
        if let Some(inner) = self.ivars().inner.as_ref().and_then(Weak::load) {
          let inner_responds: Bool = unsafe { msg_send![&*inner, respondsToSelector: sel] };
          if inner_responds.as_bool() {
            return Retained::autorelease_return(inner);
          }
        }
        std::ptr::null_mut()
      }

      #[unsafe(method(webView:didFailProvisionalNavigation:withError:))]
      fn did_fail_provisional_navigation(
        &self,
        webview: *mut AnyObject,
        navigation: *mut AnyObject,
        error: *mut NSError,
      ) {
        if !error.is_null() {
          let err = unsafe { &*error };
          if should_fail_macos_navigation(&err.domain().to_string(), err.code()) {
            (self.ivars().on_fail)();
          }
        }
        if let Some(inner) = self.ivars().inner.as_ref().and_then(Weak::load) {
          let sel = objc2::sel!(webView:didFailProvisionalNavigation:withError:);
          let inner_responds: Bool = unsafe { msg_send![&*inner, respondsToSelector: sel] };
          if inner_responds.as_bool() {
            let _: () = unsafe {
              msg_send![&*inner, webView: webview, didFailProvisionalNavigation: navigation, withError: error]
            };
          }
        }
      }

      #[unsafe(method(webView:didFailNavigation:withError:))]
      fn did_fail_navigation(
        &self,
        webview: *mut AnyObject,
        navigation: *mut AnyObject,
        error: *mut NSError,
      ) {
        if !error.is_null() {
          let err = unsafe { &*error };
          if should_fail_macos_navigation(&err.domain().to_string(), err.code()) {
            (self.ivars().on_fail)();
          }
        }
        if let Some(inner) = self.ivars().inner.as_ref().and_then(Weak::load) {
          let sel = objc2::sel!(webView:didFailNavigation:withError:);
          let inner_responds: Bool = unsafe { msg_send![&*inner, respondsToSelector: sel] };
          if inner_responds.as_bool() {
            let _: () = unsafe {
              msg_send![&*inner, webView: webview, didFailNavigation: navigation, withError: error]
            };
          }
        }
      }

      #[unsafe(method(webView:didReceiveAuthenticationChallenge:completionHandler:))]
      fn did_receive_authentication_challenge(
        &self,
        _webview: *mut AnyObject,
        challenge: *mut AnyObject,
        completion_handler: &block2::Block<dyn Fn(isize, *mut AnyObject)>,
      ) {
        let is_proxy = if !challenge.is_null() {
          let space: Option<Retained<AnyObject>> =
            unsafe { msg_send![challenge, protectionSpace] };
          if let Some(space) = space {
            let proxy_flag: Bool = unsafe { msg_send![&*space, isProxy] };
            proxy_flag.as_bool()
          } else {
            false
          }
        } else {
          false
        };
        if is_proxy {
          completion_handler.call((2, std::ptr::null_mut()));
          (self.ivars().on_fail)();
        } else {
          completion_handler.call((1, std::ptr::null_mut()));
        }
      }
    }
  );

  static PROXY_DELEGATE_ASSOC_KEY: u8 = 0;

  pub(super) unsafe fn attach_macos_nav_failed_delegate(
    view: &WKWebView,
    on_failed: impl Fn() + Send + 'static,
  ) -> Result<(), String> {
    let mtm = MainThreadMarker::new().ok_or_else(|| "当前不在 macOS 主线程".to_string())?;
    let prev: Option<Retained<AnyObject>> = msg_send![view, navigationDelegate];
    let inner = prev.as_deref().map(Weak::new);
    let allocated = mtm.alloc::<MaamNavigationDelegateProxy>();
    let set = allocated.set_ivars(MaamNavigationDelegateIvars {
      inner,
      on_fail: Box::new(on_failed),
    });
    let proxy: Retained<MaamNavigationDelegateProxy> = msg_send![super(set), init];
    objc2::ffi::objc_setAssociatedObject(
      (view as *const WKWebView) as *mut AnyObject,
      (&raw const PROXY_DELEGATE_ASSOC_KEY).cast::<std::ffi::c_void>(),
      Retained::as_ptr(&proxy) as *mut AnyObject,
      objc2::ffi::OBJC_ASSOCIATION_RETAIN_NONATOMIC,
    );
    let _: () = msg_send![view, setNavigationDelegate: &*proxy];
    Ok(())
  }
}

#[cfg(target_os = "macos")]
pub fn raise_macos_webview_to_front(webview: &tauri::Webview) {
  let _ = webview.with_webview(|platform_wv| unsafe {
    let ns_view: &objc2_app_kit::NSView = &*platform_wv.inner().cast();
    if let Some(superview) = ns_view.superview() {
      superview.addSubview(ns_view);
    }
  });
}

#[cfg(windows)]
pub fn raise_windows_webview_to_front(webview: &tauri::Webview) {
  let _ = webview.with_webview(|platform_wv| unsafe {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{
      SetWindowPos, HWND_TOP, SWP_ASYNCWINDOWPOS, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOOWNERZORDER,
      SWP_NOSIZE,
    };

    let mut hwnd = HWND::default();
    if platform_wv.controller().ParentWindow(&mut hwnd).is_ok() && !hwnd.is_invalid() {
      let _ = SetWindowPos(
        hwnd,
        Some(HWND_TOP),
        0,
        0,
        0,
        0,
        SWP_ASYNCWINDOWPOS | SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOOWNERZORDER | SWP_NOSIZE,
      );
    }
  });
}

#[cfg(desktop)]
pub fn raise_desktop_webview_to_front(webview: &tauri::Webview) {
  #[cfg(target_os = "macos")]
  raise_macos_webview_to_front(webview);
  #[cfg(windows)]
  raise_windows_webview_to_front(webview);
  #[cfg(not(any(target_os = "macos", windows)))]
  let _ = webview;
}

/// 上游 v0.9.10+v0.9.11：Windows 上 tauri 的 set_focus 只激活宿主
/// 窗口，WebView2 内部键盘焦点未必跟上（点输入框打不了字），用
/// MoveFocus 把焦点送进 WebView2。v0.9.11 焦点抖动修复：只在根
/// 窗口是前台且活动窗口时才 MoveFocus，后台布局/弹窗不再抢焦点；
/// 不再 SetFocus 父窗口；焦点已在本 webview 内时直接返回，
/// 不抢正在输入的元素。
#[cfg(windows)]
pub fn focus_windows_webview(webview: &tauri::Webview) {
  let _ = webview.with_webview(|platform_wv| unsafe {
    use webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{
      GetAncestor, GetForegroundWindow, GetGUIThreadInfo, IsChild, GA_ROOT, GUITHREADINFO,
    };

    let controller = platform_wv.controller();
    let mut hwnd = HWND::default();
    if controller.ParentWindow(&mut hwnd).is_err() || hwnd.is_invalid() {
      return;
    }
    let root = GetAncestor(hwnd, GA_ROOT);
    if root.is_invalid() || GetForegroundWindow() != root {
      return;
    }
    let mut gui = GUITHREADINFO {
      cbSize: std::mem::size_of::<GUITHREADINFO>() as u32,
      ..Default::default()
    };
    if GetGUIThreadInfo(0, &mut gui).is_err() || gui.hwndActive != root {
      return;
    }
    let cur = gui.hwndFocus;
    if !cur.is_invalid() && (cur == hwnd || IsChild(hwnd, cur).as_bool()) {
      return;
    }
    let _ = controller.MoveFocus(COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC);
  });
}

pub fn focus_desktop_webview(webview: &tauri::Webview) {
  #[cfg(windows)]
  focus_windows_webview(webview);
  #[cfg(target_os = "macos")]
  {
    let _ = webview.set_focus();
  }
  #[cfg(not(any(target_os = "macos", windows)))]
  let _ = webview;
}

#[cfg(target_os = "macos")]
pub async fn is_macos_webview_loading(webview: &tauri::Webview) -> bool {
  let (tx, rx) = tokio::sync::oneshot::channel();
  if webview
    .with_webview(move |platform_wv| unsafe {
      let wk: &objc2_web_kit::WKWebView = &*platform_wv.inner().cast();
      let _ = tx.send(wk.isLoading());
    })
    .is_err()
  {
    return false;
  }
  match tokio::time::timeout(std::time::Duration::from_millis(300), rx).await {
    Ok(Ok(loading)) => loading,
    _ => false,
  }
}

#[cfg(target_os = "macos")]
pub async fn on_macos_navigation_failed(
  webview: &tauri::Webview,
  on_failed: impl Fn() + Send + 'static,
) -> Result<(), String> {
  use objc2_web_kit::WKWebView;

  let (sender, receiver) = tokio::sync::oneshot::channel();
  webview
    .with_webview(move |platform_view| unsafe {
      let view: &WKWebView = &*platform_view.inner().cast();
      let result = macos_nav_delegate::attach_macos_nav_failed_delegate(view, on_failed);
      let _ = sender.send(result);
    })
    .map_err(|err| format!("访问 macOS WebView 失败: {err}"))?;
  receiver
    .await
    .map_err(|_| "注册 macOS WebView 导航失败回调中断".to_string())?
}

#[cfg(target_os = "macos")]
fn create_http_connect_proxy(
  url: &url::Url,
) -> Result<objc2::rc::Retained<objc2_foundation::NSObject>, String> {
  use objc2::rc::Retained;
  use objc2_foundation::NSObject;
  use std::ffi::{c_char, CString};

  #[link(name = "Network", kind = "framework")]
  unsafe extern "C" {
    fn nw_endpoint_create_host(host: *const c_char, port: *const c_char) -> *mut NSObject;
    fn nw_proxy_config_create_http_connect(
      endpoint: *const NSObject,
      tls_options: *const NSObject,
    ) -> *mut NSObject;
    fn nw_proxy_config_set_failover_allowed(proxy: *const NSObject, allowed: bool);
  }

  let host = url.host_str().ok_or_else(|| "缺少代理主机".to_string())?;
  let port = url
    .port_or_known_default()
    .ok_or_else(|| "缺少代理端口".to_string())?;
  let host = CString::new(host.trim_matches(['[', ']'])).map_err(|_| "代理主机无效".to_string())?;
  let port = CString::new(port.to_string()).map_err(|_| "代理端口无效".to_string())?;
  unsafe {
    let endpoint = Retained::from_raw(nw_endpoint_create_host(host.as_ptr(), port.as_ptr()))
      .ok_or_else(|| "无法创建代理端点".to_string())?;
    let proxy = Retained::from_raw(nw_proxy_config_create_http_connect(&*endpoint, std::ptr::null()))
      .ok_or_else(|| "无法创建 HTTP CONNECT 代理配置".to_string())?;
    nw_proxy_config_set_failover_allowed(&*proxy, false);
    Ok(proxy)
  }
}

#[cfg(desktop)]
pub fn verify_desktop_profile_binding(
  webview: &tauri::Webview,
  expected_uuid: Uuid,
  expected_dir: &Path,
) -> impl std::future::Future<Output = Result<(), String>> + Send {
  #[cfg(target_os = "macos")]
  {
    let _ = expected_dir;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let res = webview
      .with_webview(move |platform_wv| unsafe {
        let wk: &objc2_web_kit::WKWebView = &*platform_wv.inner().cast();
        let store = wk.configuration().websiteDataStore();
        let check = match store.identifier() {
          Some(ns_uuid) => {
            let actual = ns_uuid.UUIDString().to_string();
            let expected = expected_uuid.hyphenated().to_string();
            if actual.eq_ignore_ascii_case(&expected) {
              Ok(())
            } else {
              Err(format!(
                "WKWebsiteDataStore 标识不匹配（期望 {expected}，实际 {actual}）"
              ))
            }
          }
          None => Err("WKWebsiteDataStore 未绑定独立 UUID（落入默认资料），已阻止加载".to_string()),
        };
        let _ = tx.send(check);
      });

    async move {
      res.map_err(|e| format!("访问 macOS WebView 失败: {e}"))?;
      rx
        .await
        .map_err(|_| "核对 macOS WKWebsiteDataStore 超时或中断".to_string())?
    }
  }

  #[cfg(windows)]
  {
    let _ = expected_uuid;
    let expected_owned = expected_dir.to_path_buf();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let res = webview
      .with_webview(move |platform_wv| unsafe {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
          ICoreWebView2Controller4, ICoreWebView2Environment7, ICoreWebView2_2,
        };
        use windows::core::Interface;

        let check = (|| -> Result<(), String> {
          let controller = platform_wv.controller();
          if let Ok(controller4) = controller.cast::<ICoreWebView2Controller4>() {
            let _ = controller4.SetAllowExternalDrop(true);
          }
          let core = controller
            .CoreWebView2()
            .map_err(|e| format!("获取 CoreWebView2 失败: {e}"))?;
          let core2: ICoreWebView2_2 = core
            .cast()
            .map_err(|e| format!("转换 ICoreWebView2_2 失败: {e}"))?;
          let env = core2
            .Environment()
            .map_err(|e| format!("获取 WebView2 Environment 失败: {e}"))?;
          let env7: ICoreWebView2Environment7 = env
            .cast()
            .map_err(|e| format!("转换 ICoreWebView2Environment7 失败: {e}"))?;
          let mut raw_folder = windows::core::PWSTR::null();
          env7
            .UserDataFolder(&mut raw_folder)
            .map_err(|e| format!("读取 WebView2 UserDataFolder 失败: {e}"))?;
          let actual_str = raw_folder
            .to_string()
            .map_err(|e| format!("解析 UserDataFolder 失败: {e}"))?;
          windows::Win32::System::Com::CoTaskMemFree(Some(raw_folder.0 as *const _));

          let actual_norm = normalize_win_path(Path::new(&actual_str));
          let expected_norm = normalize_win_path(&expected_owned);
          if actual_norm == expected_norm {
            Ok(())
          } else {
            Err(format!(
              "Windows WebView2 实际数据目录被系统配置覆盖（实际: {actual_str}），已阻止打开以防串号"
            ))
          }
        })();
        let _ = tx.send(check);
      });

    async move {
      res.map_err(|e| format!("访问 Windows WebView2 失败: {e}"))?;
      rx
        .await
        .map_err(|_| "核对 Windows WebView2 数据目录中断".to_string())?
    }
  }

  #[cfg(all(not(target_os = "macos"), not(windows)))]
  {
    let _ = (webview, expected_uuid, expected_dir);
    async move { Ok(()) }
  }
}

#[cfg(windows)]
pub async fn configure_windows_timezone(
  webview: &tauri::Webview,
  timezone: Option<&str>,
) -> Result<(), String> {
  let Some(tz) = timezone.map(str::trim).filter(|s| !s.is_empty()) else {
    return Ok(());
  };
  let params_json = serde_json::json!({ "timezoneId": tz }).to_string();
  let (tx, rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
  let tx_slot = std::sync::Arc::new(std::sync::Mutex::new(Some(tx)));

  webview
    .with_webview(move |platform_wv| unsafe {
      use webview2_com::CallDevToolsProtocolMethodCompletedHandler;
      use windows::core::{HSTRING, PCWSTR};

      let core = match platform_wv.controller().CoreWebView2() {
        Ok(core) => core,
        Err(e) => {
          if let Some(sender) = tx_slot.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = sender.send(Err(format!("获取 CoreWebView2 失败: {e}")));
          }
          return;
        }
      };

      let method_w = HSTRING::from("Emulation.setTimezoneOverride");
      let params_w = HSTRING::from(params_json);
      let tx_cb = std::sync::Arc::clone(&tx_slot);
      let handler =
        CallDevToolsProtocolMethodCompletedHandler::create(Box::new(move |err_code, _res_json| {
          let outcome = if err_code.is_ok() {
            Ok(())
          } else {
            Err(format!("设置 WebView2 时区失败: {err_code:?}"))
          };
          if let Some(sender) = tx_cb.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = sender.send(outcome);
          }
          Ok(())
        }));

      let method_ptr = PCWSTR(method_w.as_ptr());
      let params_ptr = PCWSTR(params_w.as_ptr());
      if let Err(e) = core.CallDevToolsProtocolMethod(method_ptr, params_ptr, &handler) {
        if let Some(sender) = tx_slot.lock().unwrap_or_else(|e| e.into_inner()).take() {
          let _ = sender.send(Err(format!("调用 WebView2 时区接口失败: {e}")));
        }
      }
    })
    .map_err(|e| format!("访问 Windows WebView2 失败: {e}"))?;

  match tokio::time::timeout(std::time::Duration::from_secs(3), rx).await {
    Ok(Ok(res)) => res,
    Ok(Err(_)) => Err("Windows WebView2 时区设置回调中断".to_string()),
    Err(_) => Err("Windows WebView2 时区设置超时".to_string()),
  }
}

#[cfg(windows)]
fn normalize_win_path(path: &Path) -> String {
  let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
  resolved
    .to_string_lossy()
    .trim_start_matches(r"\\?\")
    .trim_end_matches(['\\', '/'])
    .to_ascii_lowercase()
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieMeta {
  pub name: String,
  pub http_only: bool,
  pub session_only: bool,
  pub expires_at_ms: Option<u64>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CookieExpirySummary {
  pub expires_at_ms: Option<u64>,
  pub session_only: bool,
}

#[allow(dead_code)]
pub fn unix_secs_f64_to_ms(secs: f64) -> Option<u64> {
  if !secs.is_finite() || secs <= 0.0 {
    return None;
  }
  let ms = secs * 1000.0;
  if ms >= (u64::MAX as f64) {
    Some(u64::MAX)
  } else {
    Some(ms as u64)
  }
}

#[allow(dead_code)]
pub fn unix_secs_i64_to_ms(secs: i64) -> Option<u64> {
  if secs <= 0 {
    return None;
  }
  Some((secs as u64).saturating_mul(1000))
}

#[allow(dead_code)]
fn is_noise_cookie_name(name: &str) -> bool {
  let lower = name.trim().to_ascii_lowercase();
  if lower.is_empty() {
    return true;
  }
  const EXACT: &[&str] = &[
    "_ga",
    "_gid",
    "_gat",
    "_fbp",
    "_fbc",
    "_ttclid",
    "_uetsid",
    "_uetvid",
    "_clck",
    "_clsk",
    "__cf_bm",
    "cf_clearance",
    "__cfduid",
    "_cfuvid",
    "__cflb",
    "ak_bmsc",
    "bm_sz",
    "bm_sv",
    "_abck",
    "aws-waf-token",
    "hubspotutk",
    "_rdt_uuid",
    "_pin_unauth",
    "muc_ads",
    "locale",
    "lang",
    "theme",
    "color_scheme",
    "tz",
    "timezone",
    "dpr",
    "wd",
    "viewport",
    "datr",
    "sb",
    "fr",
    "oai-did",
    "device_id",
    "did",
    "client_id",
    "guest_id",
    "anon_id",
  ];
  if EXACT.contains(&lower.as_str()) {
    return true;
  }
  const PREFIXES: &[&str] = &[
    "_ga_",
    "_gid_",
    "_gat_",
    "_gcl_",
    "_hj",
    "_pk_",
    "_ym_",
    "_dd_s",
    "ajs_",
    "amplitude_",
    "mp_",
    "ph_",
    "intercom-",
    "__hs",
    "__cf",
    "cf_",
    "incap_ses_",
    "visid_incap_",
  ];
  if PREFIXES.iter().any(|prefix| lower.starts_with(prefix)) {
    return true;
  }
  const SUBSTRINGS: &[&str] = &[
    "csrf",
    "xsrf",
    "analytics",
    "telemetry",
    "sentry",
    "datadog",
    "intercom",
  ];
  SUBSTRINGS.iter().any(|part| lower.contains(part))
}

#[allow(dead_code)]
fn is_auth_cookie_name(name: &str) -> bool {
  let lower = name.trim().to_ascii_lowercase();
  const KEYWORDS: &[&str] = &[
    "session",
    "sess",
    "token",
    "auth",
    "jwt",
    "refresh",
    "oauth",
    "oidc",
    "sso",
    "login",
    "credential",
    "bearer",
  ];
  if KEYWORDS.iter().any(|kw| lower.contains(kw)) {
    return true;
  }
  matches!(lower.as_str(), "sid" | "c_user" | "xs")
    || lower.ends_with(".sid")
    || lower.ends_with("_sid")
    || lower.ends_with("-sid")
    || lower.starts_with("__secure-")
    || lower.starts_with("__host-")
}

#[allow(dead_code)]
pub fn summarize_cookie_expiry(cookies: &[CookieMeta], now_ms: u64) -> CookieExpirySummary {
  let valid: Vec<(bool, bool, Option<u64>)> = cookies
    .iter()
    .filter_map(|cookie| {
      let expires_at_ms = if cookie.session_only {
        None
      } else {
        cookie.expires_at_ms
      };
      if expires_at_ms.is_some_and(|exp| exp <= now_ms) {
        return None;
      }
      if is_noise_cookie_name(&cookie.name) {
        return None;
      }
      Some((cookie.http_only, is_auth_cookie_name(&cookie.name), expires_at_ms))
    })
    .collect();

  if valid.is_empty() {
    return CookieExpirySummary::default();
  }

  let pick_tier = |predicate: &dyn Fn(bool, bool) -> bool| -> Option<CookieExpirySummary> {
    let mut matched = false;
    let mut max_exp: Option<u64> = None;
    for &(http_only, auth, expires_at_ms) in &valid {
      if predicate(http_only, auth) {
        matched = true;
        if let Some(exp) = expires_at_ms {
          max_exp = Some(max_exp.map_or(exp, |prev| prev.max(exp)));
        }
      }
    }
    if !matched {
      return None;
    }
    Some(CookieExpirySummary {
      expires_at_ms: max_exp,
      session_only: max_exp.is_none(),
    })
  };

  pick_tier(&|http_only, auth| http_only && auth)
    .or_else(|| pick_tier(&|_, auth| auth))
    .or_else(|| pick_tier(&|http_only, _| http_only))
    .or_else(|| pick_tier(&|_, _| true))
    .unwrap_or_default()
}

#[cfg(target_os = "macos")]
pub async fn read_macos_cookies_for_url(
  app: &tauri::AppHandle,
  uuid: Uuid,
  url: url::Url,
) -> Result<(String, CookieExpirySummary), String> {
  use objc2::{AnyThread, MainThreadMarker};
  use objc2_foundation::{NSArray, NSHTTPCookie, NSString, NSUUID};
  use objc2_web_kit::WKWebsiteDataStore;
  use std::cell::RefCell;
  use std::ptr::NonNull;

  let host = url.host_str().ok_or_else(|| "服务域名无效".to_string())?.to_owned();
  let path = url.path().to_owned();
  let (sender, receiver) = tokio::sync::oneshot::channel();
  app
    .run_on_main_thread(move || {
      let identifier = NSString::from_str(&uuid.to_string());
      let Some(identifier) = NSUUID::initWithUUIDString(NSUUID::alloc(), &identifier) else {
        let _ = sender.send(Err("账号资料标识无效".to_string()));
        return;
      };
      let Some(main_thread) = MainThreadMarker::new() else {
        let _ = sender.send(Err("读取账号 Cookie 失败".to_string()));
        return;
      };
      let store = unsafe { WKWebsiteDataStore::dataStoreForIdentifier(&identifier, main_thread) };
      let sender = RefCell::new(Some(sender));
      let callback = block2::RcBlock::new(move |cookies: NonNull<NSArray<NSHTTPCookie>>| {
        let now_ms = crate::storage::now_ms();
        let mut pairs = Vec::new();
        let mut metas = Vec::new();
        for cookie in unsafe { cookies.as_ref() }.to_vec() {
          let domain = cookie.domain().to_string().to_ascii_lowercase();
          let domain_matches = match domain.strip_prefix('.') {
            Some(domain) => host == domain
              || host.strip_suffix(domain).is_some_and(|prefix| prefix.ends_with('.')),
            None => host == domain,
          };
          let cookie_path = cookie.path().to_string();
          let path_matches = path == cookie_path
            || path.strip_prefix(&cookie_path).is_some_and(|suffix| {
              cookie_path.ends_with('/') || suffix.starts_with('/')
            });
          let expires_at_ms = cookie
            .expiresDate()
            .and_then(|date| unix_secs_f64_to_ms(date.timeIntervalSince1970()));
          let expired = expires_at_ms.is_some_and(|exp| exp <= now_ms)
            || cookie.expiresDate().is_some_and(|date| date.timeIntervalSinceNow() <= 0.0);
          if domain_matches && path_matches && !expired {
            let name = cookie.name().to_string();
            let value = cookie.value().to_string();
            metas.push(CookieMeta {
              name: name.clone(),
              http_only: cookie.isHTTPOnly(),
              session_only: cookie.isSessionOnly(),
              expires_at_ms,
            });
            pairs.push((cookie_path.len(), format!("{name}={value}")));
          }
        }
        pairs.sort_by_key(|(path_len, _)| std::cmp::Reverse(*path_len));
        let header = pairs.into_iter().map(|(_, pair)| pair).collect::<Vec<_>>().join("; ");
        let summary = summarize_cookie_expiry(&metas, now_ms);
        if let Some(sender) = sender.borrow_mut().take() {
          let _ = sender.send(Ok((header, summary)));
        }
      });
  unsafe { store.httpCookieStore().getAllCookies(&callback) };
    })
    .map_err(|_| "读取账号 Cookie 失败".to_string())?;
  receiver.await.map_err(|_| "读取账号 Cookie 中断".to_string())?
}

#[cfg(target_os = "macos")]
pub async fn write_macos_cookies_to_store(
  app: &tauri::AppHandle,
  uuid: Uuid,
  specs: &[ImportedCookieSpec],
) -> Result<(), String> {
  use objc2::runtime::AnyObject;
  use objc2::{AnyThread, MainThreadMarker};
  use objc2_foundation::{
    ns_string, NSArray, NSDate, NSHTTPCookie, NSHTTPCookieDomain, NSHTTPCookieExpires,
    NSHTTPCookieName, NSHTTPCookiePath, NSHTTPCookiePropertyKey, NSHTTPCookieSameSiteLax,
    NSHTTPCookieSameSitePolicy, NSHTTPCookieSameSiteStrict, NSHTTPCookieSecure,
    NSHTTPCookieValue, NSMutableDictionary, NSString, NSUUID,
  };
  use objc2_web_kit::WKWebsiteDataStore;
  use std::cell::RefCell;
  use std::ptr::NonNull;

  if specs.is_empty() {
    return Ok(());
  }
  let specs_owned = specs.to_vec();
  let (sender, receiver) = tokio::sync::oneshot::channel();
  app
    .run_on_main_thread(move || {
      let identifier = NSString::from_str(&uuid.to_string());
      let Some(identifier) = NSUUID::initWithUUIDString(NSUUID::alloc(), &identifier) else {
        let _ = sender.send(Err("账号资料标识无效".to_string()));
        return;
      };
      let Some(main_thread) = MainThreadMarker::new() else {
        let _ = sender.send(Err("写入账号 Cookie 失败".to_string()));
        return;
      };
      let store = unsafe { WKWebsiteDataStore::dataStoreForIdentifier(&identifier, main_thread) };
      let cookie_store = unsafe { store.httpCookieStore() };

      let mut ns_cookies = Vec::with_capacity(specs_owned.len());
      let mut replace_conflicts: Vec<(String, String)> = Vec::new();
      for spec in &specs_owned {
        let name = NSString::from_str(&spec.name);
        let value = NSString::from_str(&spec.value);
        let path = NSString::from_str(&spec.path);
        let domain = NSString::from_str(&spec.domain);
        if let Some(bare) = spec.domain.strip_prefix('.') {
          replace_conflicts.push((spec.name.clone(), bare.to_ascii_lowercase()));
        } else {
          replace_conflicts.push((spec.name.clone(), format!(".{}", spec.domain.to_ascii_lowercase())));
        }

        let props: objc2::rc::Retained<NSMutableDictionary<NSHTTPCookiePropertyKey, AnyObject>> =
          unsafe {
            NSMutableDictionary::from_slices(
              &[
                NSHTTPCookieName,
                NSHTTPCookieValue,
                NSHTTPCookiePath,
                NSHTTPCookieDomain,
              ],
              &[&*name, &*value, &*path, &*domain],
            )
          };
        let ttl = spec
          .max_age_secs
          .unwrap_or(SESSION_COOKIE_FALLBACK_MAX_AGE_SECS)
          .clamp(60, 365 * 86_400);
        let expires_date = NSDate::dateWithTimeIntervalSinceNow(ttl as f64);
        unsafe {
          props.insert(NSHTTPCookieExpires, &*expires_date);
          if spec.secure {
            props.insert(NSHTTPCookieSecure, ns_string!("TRUE"));
          }
          if spec.http_only {
            props.insert(ns_string!("HttpOnly"), ns_string!("TRUE"));
          }
          if let Some(ss) = spec.same_site.as_deref() {
            match ss {
              "lax" => props.insert(NSHTTPCookieSameSitePolicy, NSHTTPCookieSameSiteLax),
              "strict" => props.insert(NSHTTPCookieSameSitePolicy, NSHTTPCookieSameSiteStrict),
              _ => {}
            }
          }
        }
        let Some(ck) = (unsafe { NSHTTPCookie::cookieWithProperties(&props) }) else {
          eprintln!("[cookie-import] macOS cookieWithProperties skipped: {} ({})", spec.name, spec.domain);
          continue;
        };
        ns_cookies.push(ck);
      }

      if ns_cookies.is_empty() {
        let _ = sender.send(Err("未能构造有效的 macOS Cookie，请检查粘贴格式".to_string()));
        return;
      }

      let ns_array = NSArray::from_retained_slice(&ns_cookies);
      let sender_cell = RefCell::new(Some(sender));
      let cookie_store_for_set = cookie_store.clone();
      let set_all_cb = block2::RcBlock::new(move |existing: NonNull<NSArray<NSHTTPCookie>>| {
        for old in unsafe { existing.as_ref() }.to_vec() {
          let old_name = old.name().to_string();
          let old_dom = old.domain().to_string().to_ascii_lowercase();
          if replace_conflicts
            .iter()
            .any(|(n, conflict_dom)| n == &old_name && &old_dom == conflict_dom)
          {
            unsafe { cookie_store_for_set.deleteCookie_completionHandler(&old, None) };
          }
        }
        let sender_done = RefCell::new(sender_cell.borrow_mut().take());
        let done_cb = block2::RcBlock::new(move || {
          if let Some(tx) = sender_done.borrow_mut().take() {
            let _ = tx.send(Ok(()));
          }
        });
        unsafe { cookie_store_for_set.setCookies_completionHandler(&ns_array, Some(&done_cb)) };
      });
      unsafe { cookie_store.getAllCookies(&set_all_cb) };
    })
    .map_err(|_| "写入账号 Cookie 失败".to_string())?;
  receiver.await.map_err(|_| "写入账号 Cookie 中断".to_string())?
}

#[cfg(target_os = "macos")]
#[allow(dead_code)]
pub async fn read_macos_cookie_header(
  app: &tauri::AppHandle,
  uuid: Uuid,
  url: url::Url,
) -> Result<String, String> {
  read_macos_cookies_for_url(app, uuid, url)
    .await
    .map(|(header, _)| header)
}

#[cfg(target_os = "macos")]
pub async fn read_macos_cookie_specs_for_hosts(
  app: &tauri::AppHandle,
  uuid: Uuid,
  allowed_hosts: Vec<String>,
) -> Result<Vec<ImportedCookieSpec>, String> {
  use objc2::{AnyThread, MainThreadMarker};
  use objc2_foundation::{NSArray, NSHTTPCookie, NSString, NSUUID};
  use objc2_web_kit::WKWebsiteDataStore;
  use std::cell::RefCell;
  use std::ptr::NonNull;

  let (sender, receiver) = tokio::sync::oneshot::channel();
  app
    .run_on_main_thread(move || {
      let identifier = NSString::from_str(&uuid.to_string());
      let Some(identifier) = NSUUID::initWithUUIDString(NSUUID::alloc(), &identifier) else {
        let _ = sender.send(Err("账号资料标识无效".to_string()));
        return;
      };
      let Some(main_thread) = MainThreadMarker::new() else {
        let _ = sender.send(Err("读取账号 Cookie 失败".to_string()));
        return;
      };
      let store = unsafe { WKWebsiteDataStore::dataStoreForIdentifier(&identifier, main_thread) };
      let sender = RefCell::new(Some(sender));
      let callback = block2::RcBlock::new(move |cookies: NonNull<NSArray<NSHTTPCookie>>| {
        let now_ms = crate::storage::now_ms();
        let mut out = Vec::new();
        for cookie in unsafe { cookies.as_ref() }.to_vec() {
          let raw_domain = cookie.domain().to_string();
          let domain_norm = raw_domain.trim().trim_start_matches('.').to_ascii_lowercase();
          if domain_norm.is_empty()
            || (!allowed_hosts.is_empty()
              && !allowed_hosts
                .iter()
                .any(|allowed| crate::providers::host_matches(&domain_norm, allowed)))
          {
            continue;
          }
          let expires_at_ms = cookie
            .expiresDate()
            .and_then(|date| unix_secs_f64_to_ms(date.timeIntervalSince1970()));
          let expired = expires_at_ms.is_some_and(|exp| exp <= now_ms)
            || cookie.expiresDate().is_some_and(|date| date.timeIntervalSinceNow() <= 0.0);
          if expired {
            continue;
          }
          let name = cookie.name().to_string();
          if name.is_empty() {
            continue;
          }
          let value = cookie.value().to_string();
          let path = cookie.path().to_string();
          let max_age_secs = expires_at_ms
            .map(|exp| ((exp.saturating_sub(now_ms)) / 1000).clamp(1, 365 * 86_400) as i64);
          let same_site = cookie.sameSitePolicy().and_then(|policy| {
            match policy.to_string().to_ascii_lowercase().as_str() {
              "lax" => Some("lax".to_string()),
              "strict" => Some("strict".to_string()),
              _ => None,
            }
          });
          out.push(ImportedCookieSpec {
            name,
            value,
            domain: if raw_domain.starts_with('.') {
              raw_domain.to_ascii_lowercase()
            } else {
              domain_norm
            },
            path: if path.is_empty() { "/".to_string() } else { path },
            secure: cookie.isSecure(),
            http_only: cookie.isHTTPOnly(),
            same_site,
            max_age_secs,
          });
        }
        if let Some(sender) = sender.borrow_mut().take() {
          let _ = sender.send(Ok(out));
        }
      });
  unsafe { store.httpCookieStore().getAllCookies(&callback) };
    })
    .map_err(|_| "读取账号 Cookie 失败".to_string())?;
  receiver.await.map_err(|_| "读取账号 Cookie 中断".to_string())?
}

#[cfg(any(target_os = "macos", windows))]
pub async fn write_cookie_clipboard(app: &tauri::AppHandle, header: String) -> Result<(), String> {
  #[cfg(target_os = "macos")]
  use arboard::SetExtApple;
  #[cfg(windows)]
  use arboard::SetExtWindows;

  if header.is_empty() {
    return Err("该账号暂无可复制的 Cookie，请先登录".to_string());
  }
  let (sender, receiver) = tokio::sync::oneshot::channel();
  app
    .run_on_main_thread(move || {
      let result = arboard::Clipboard::new().and_then(|mut clipboard| {
        let text = clipboard.set().exclude_from_history();
        #[cfg(windows)]
        let text = text.exclude_from_cloud().exclude_from_monitoring();
        text.text(header)
      });
      let _ = sender.send(result.map_err(|_| "无法写入系统剪贴板，请重试".to_string()));
    })
    .map_err(|_| "无法写入系统剪贴板，请重试".to_string())?;
  receiver.await.map_err(|_| "写入系统剪贴板中断".to_string())?
}

const SESSION_COOKIE_FALLBACK_MAX_AGE_SECS: i64 = 7 * 86_400;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedCookieSpec {
  pub name: String,
  pub value: String,
  pub domain: String,
  pub path: String,
  pub secure: bool,
  pub http_only: bool,
  pub same_site: Option<String>,
  pub max_age_secs: Option<i64>,
}

fn normalize_same_site(raw: Option<&str>) -> Option<String> {
  let s = raw?.trim().to_ascii_lowercase();
  match s.as_str() {
    "lax" => Some("lax".to_string()),
    "strict" => Some("strict".to_string()),
    "none" | "no_restriction" => Some("none".to_string()),
    _ => None,
  }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
  let y = y - i64::from(m <= 2);
  let era = if y >= 0 { y } else { y - 399 } / 400;
  let yoe = y - era * 400;
  let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  era * 146_097 + doe - 719_468
}

fn parse_iso8601_utc_secs(raw: &str) -> Option<i64> {
  let s = raw.trim();
  let (date_part, rest) = s.split_once('T')?;
  let mut dp = date_part.split('-');
  let y = dp.next()?.parse::<i64>().ok()?;
  let m = dp.next()?.parse::<i64>().ok()?;
  let d = dp.next()?.parse::<i64>().ok()?;
  if dp.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
    return None;
  }
  let time_core = rest.trim_end_matches('Z').split(['+', '-', '.']).next()?;
  let mut tp = time_core.split(':');
  let hh = tp.next()?.parse::<i64>().ok()?;
  let mm = tp.next()?.parse::<i64>().ok()?;
  let ss = tp.next().and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
  if !(0..=23).contains(&hh) || !(0..=59).contains(&mm) || !(0..=60).contains(&ss) {
    return None;
  }
  Some(days_from_civil(y, m, d) * 86_400 + hh * 3600 + mm * 60 + ss)
}

fn parse_cookie_expiry_secs(val: &serde_json::Value) -> Option<i64> {
  if let Some(raw_exp) = val.as_f64().filter(|n| n.is_finite() && *n > 0.0) {
    return Some(if raw_exp > 1_000_000_000_000.0 {
      (raw_exp / 1000.0) as i64
    } else {
      raw_exp as i64
    });
  }
  if let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
    if let Ok(raw_exp) = s.parse::<f64>() {
      if raw_exp.is_finite() && raw_exp > 0.0 {
        return Some(if raw_exp > 1_000_000_000_000.0 {
          (raw_exp / 1000.0) as i64
        } else {
          raw_exp as i64
        });
      }
    }
    return parse_iso8601_utc_secs(s);
  }
  None
}

#[allow(clippy::too_many_arguments)]
fn push_validated_imported_cookie(
  out: &mut Vec<ImportedCookieSpec>,
  seen: &mut std::collections::HashMap<(String, String, String), usize>,
  default_host: &str,
  allowed_hosts: &[String],
  raw_name: &str,
  raw_value: &str,
  raw_domain: Option<&str>,
  domain_cookie: Option<bool>,
  raw_path: Option<&str>,
  mut secure: bool,
  http_only: bool,
  same_site: Option<String>,
  max_age_secs: Option<i64>,
) {
  let name = raw_name.trim();
  if name.is_empty()
    || !name
      .bytes()
      .all(|b| b.is_ascii_graphic() && !matches!(b, b';' | b'='))
  {
    return;
  }
  if raw_value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
    return;
  }
  let value = raw_value.to_string();

  let default_clean = default_host.trim().to_ascii_lowercase();
  let mut domain = raw_domain
    .map(|d| d.trim().to_ascii_lowercase())
    .filter(|d| !d.is_empty())
    .unwrap_or_else(|| default_clean.clone());
  let check_host = domain.trim_start_matches('.');
  if check_host.is_empty()
    || (!crate::providers::host_matches(check_host, &default_clean)
      && !allowed_hosts
        .iter()
        .any(|allowed| crate::providers::host_matches(check_host, allowed)))
  {
    return;
  }

  let raw_p = raw_path.map(|p| p.trim()).unwrap_or("/");
  let mut path = if raw_p.is_empty() {
    "/".to_string()
  } else if raw_p.starts_with('/') {
    raw_p.to_string()
  } else {
    format!("/{raw_p}")
  };

  if same_site.as_deref() == Some("none") {
    secure = true;
  }

  if name.starts_with("__Host-") {
    domain = check_host.to_string();
    path = "/".to_string();
    secure = true;
  } else {
    // 明确标注优先于前导点：hostOnly=true 却带点（部分导出器）必须
    // 去点，否则写成 domain Cookie、和页面原有 host-only 并存两份；
    // hostOnly=false 无点要补点。没标注才按前导点/父域推断。
    let includes_subdomains = domain_cookie.unwrap_or_else(|| {
      domain.starts_with('.')
        || (raw_domain.is_some()
          && !check_host.eq_ignore_ascii_case(&default_clean)
          && crate::providers::host_matches(&default_clean, check_host))
    });
    domain = if includes_subdomains {
      format!(".{check_host}")
    } else {
      check_host.to_string()
    };
    if name.starts_with("__Secure-") {
      secure = true;
    }
  }

  let spec = ImportedCookieSpec {
    name: name.to_string(),
    value,
    domain: domain.clone(),
    path: path.clone(),
    secure,
    http_only,
    same_site,
    max_age_secs,
  };
  let key = (name.to_string(), domain, path);
  if let Some(&idx) = seen.get(&key) {
    out[idx] = spec;
  } else {
    let idx = out.len();
    seen.insert(key, idx);
    out.push(spec);
  }
}

pub fn format_exported_cookies_json(specs: &[ImportedCookieSpec], now_secs: i64) -> String {
  let items: Vec<serde_json::Value> = specs
    .iter()
    .map(|spec| {
      let mut obj = serde_json::Map::new();
      obj.insert("name".to_string(), serde_json::Value::from(spec.name.clone()));
      obj.insert("value".to_string(), serde_json::Value::from(spec.value.clone()));
      obj.insert("domain".to_string(), serde_json::Value::from(spec.domain.clone()));
      obj.insert(
        "hostOnly".to_string(),
        serde_json::Value::from(!spec.domain.starts_with('.')),
      );
      obj.insert("path".to_string(), serde_json::Value::from(spec.path.clone()));
      obj.insert("secure".to_string(), serde_json::Value::from(spec.secure));
      obj.insert("httpOnly".to_string(), serde_json::Value::from(spec.http_only));
      if let Some(ref ss) = spec.same_site {
        let mapped = if ss == "none" { "no_restriction" } else { ss.as_str() };
        obj.insert("sameSite".to_string(), serde_json::Value::from(mapped));
      }
      if let Some(max_age) = spec.max_age_secs {
        obj.insert("expirationDate".to_string(), serde_json::Value::from(now_secs + max_age));
      }
      serde_json::Value::Object(obj)
    })
    .collect();
  serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".to_string())
}

pub fn parse_imported_cookies(
  raw: &str,
  default_host: &str,
  allowed_hosts: &[String],
  now_secs: i64,
) -> Result<Vec<ImportedCookieSpec>, String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err("请先粘贴要导入的 Cookie 内容".to_string());
  }

  let mut out = Vec::new();
  let mut seen = std::collections::HashMap::new();

  if trimmed.starts_with('[') || trimmed.starts_with('{') {
    let val: serde_json::Value = serde_json::from_str(trimmed)
      .map_err(|_| "JSON 格式 Cookie 无法解析，请检查是否复制完整".to_string())?;
    let arr = if let Some(list) = val.as_array() {
      list.as_slice()
    } else if let Some(list) = val.get("cookies").and_then(|v| v.as_array()) {
      list.as_slice()
    } else {
      return Err("JSON Cookie 必须是数组或包含 cookies 数组的对象".to_string());
    };
    for item in arr {
      let Some(obj) = item.as_object() else {
        continue;
      };
      let Some(name) = obj.get("name").and_then(|v| v.as_str()) else {
        continue;
      };
      let Some(value) = obj.get("value").and_then(|v| v.as_str()) else {
        continue;
      };
      let exp_val = obj
        .get("expirationDate")
        .or_else(|| obj.get("expires"))
        .or_else(|| obj.get("expiry"));
      // expirationDate=0/负数（数值型 parse 已挡，ISO 型靠这里）按
      // 会话 Cookie 处理，不当成已过期丢掉。
      let max_age_secs = if let Some(exp_secs) = exp_val
        .and_then(parse_cookie_expiry_secs)
        .filter(|expiry| *expiry > 0)
      {
        if exp_secs <= now_secs {
          continue;
        }
        Some((exp_secs - now_secs).clamp(60, 365 * 86_400))
      } else {
        None
      };
      let domain = obj.get("domain").and_then(|v| v.as_str());
      let domain_cookie = obj
        .get("hostOnly")
        .or_else(|| obj.get("host_only"))
        .and_then(|v| v.as_bool())
        .map(|host_only| !host_only);
      let path = obj.get("path").and_then(|v| v.as_str());
      let secure = obj.get("secure").and_then(|v| v.as_bool()).unwrap_or(true);
      let http_only = obj
        .get("httpOnly")
        .or_else(|| obj.get("http_only"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      let same_site = normalize_same_site(
        obj
          .get("sameSite")
          .or_else(|| obj.get("same_site"))
          .and_then(|v| v.as_str()),
      );
      push_validated_imported_cookie(
        &mut out,
        &mut seen,
        default_host,
        allowed_hosts,
        name,
        value,
        domain,
        domain_cookie,
        path,
        secure,
        http_only,
        same_site,
        max_age_secs,
      );
    }
  } else {
    // 用 raw 而不是 trimmed：空值 Cookie 行尾就是一个 tab，trim 会
    // 把它吃掉变成 6 列整行丢弃；前导只去空格，不动 tab 列结构。
    let has_netscape_tabs = raw.lines().any(|line| {
      let l = line.trim_start_matches(' ');
      if l.is_empty() {
        return false;
      }
      let effective = l.strip_prefix("#HttpOnly_").unwrap_or(l);
      if effective.starts_with('#') {
        return false;
      }
      effective.matches('\t').count() >= 6
    });

    if has_netscape_tabs {
      for line in raw.lines() {
        let l = line.trim_start_matches(' ');
        if l.is_empty() {
          continue;
        }
        let (http_only, effective) = if let Some(rest) = l.strip_prefix("#HttpOnly_") {
          (true, rest)
        } else {
          if l.starts_with('#') {
            continue;
          }
          (false, l)
        };
        let parts: Vec<&str> = effective.splitn(7, '\t').collect();
        if parts.len() != 7 {
          continue;
        }
        let domain = parts[0].trim();
        let domain_cookie = parts[1].trim().eq_ignore_ascii_case("true");
        let path = parts[2].trim();
        let secure = parts[3].trim().eq_ignore_ascii_case("true") || parts[3].trim() == "1";
        let expiry = parts[4].trim().parse::<i64>().unwrap_or(0);
        if expiry > 0 && expiry <= now_secs {
          continue;
        }
        let max_age_secs = if expiry > now_secs {
          Some((expiry - now_secs).clamp(60, 365 * 86_400))
        } else {
          None
        };
        let name = parts[5];
        let value = parts[6];
        push_validated_imported_cookie(
          &mut out,
          &mut seen,
          default_host,
          allowed_hosts,
          name,
          value,
          Some(domain),
          Some(domain_cookie),
          Some(path),
          secure,
          http_only,
          None,
          max_age_secs,
        );
      }
    } else {
      for segment in trimmed.split([';', '\r', '\n']) {
        let mut s = segment.trim();
        if s.is_empty() {
          continue;
        }
        // get 而不是字节切片：中文开头时 s[..7] 落在字符中间会 panic。
        if s.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("cookie:")) {
          s = s[7..].trim();
        }
        let Some((raw_name, raw_val)) = s.split_once('=') else {
          continue;
        };
        let name_low = raw_name.trim().to_ascii_lowercase();
        if matches!(
          name_low.as_str(),
          "path"
            | "domain"
            | "expires"
            | "max-age"
            | "samesite"
            | "priority"
            | "partitioned"
            | "version"
            | "comment"
        ) {
          continue;
        }
        push_validated_imported_cookie(
          &mut out,
          &mut seen,
          default_host,
          allowed_hosts,
          raw_name,
          raw_val.trim(),
          None,
          Some(false),
          Some("/"),
          true,
          false,
          Some("lax".to_string()),
          Some(30 * 86_400),
        );
      }
    }
  }

  if out.is_empty() {
    return Err("未解析到适用于当前服务的有效 Cookie，请检查粘贴格式或域名".to_string());
  }
  Ok(out)
}

fn is_valid_identity_email_str(s: &str) -> bool {
  let Some((local, domain)) = s.split_once('@') else {
    return false;
  };
  if local.is_empty() || domain.len() < 4 || !domain.contains('.') {
    return false;
  }
  if !local
    .bytes()
    .all(|b| b.is_ascii_alphanumeric() || b"._%+-".contains(&b))
  {
    return false;
  }
  let mut parts = domain.split('.');
  let Some(last) = parts.clone().last() else {
    return false;
  };
  if last.len() < 2 || !last.bytes().all(|b| b.is_ascii_alphabetic()) {
    return false;
  }
  parts.all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn is_bad_identity_email(email: &str) -> bool {
  let lower = email.to_ascii_lowercase();
  let prefix_bad = [
    "support@",
    "privacy@",
    "help@",
    "legal@",
    "press@",
    "noreply@",
    "no-reply@",
    "info@",
    "security@",
    "contact@",
    "abuse@",
    "feedback@",
    "sales@",
    "terms@",
    "hello@",
    "team@",
    "admin@",
    "postmaster@",
    "notifications@",
  ];
  if prefix_bad.iter().any(|p| lower.starts_with(p)) {
    return true;
  }
  lower.ends_with("@example.com")
    || lower.ends_with("@sentry.io")
    || lower.ends_with("@wixpress.com")
}

fn is_provider_identity_email(email: &str) -> bool {
  let lower = email.to_ascii_lowercase();
  lower.ends_with("@muse.ai")
    || lower.ends_with("@mail.muse.ai")
    || lower.ends_with("@hark.com")
    || lower.ends_with("@meta.com")
    || lower.ends_with("@facebook.com")
}

fn push_email_candidates_from_text(text: &str, out: &mut Vec<String>) {
  let bytes = text.as_bytes();
  for (idx, &b) in bytes.iter().enumerate() {
    if b != b'@' {
      continue;
    }
    let mut start = idx;
    while start > 0 {
      let c = bytes[start - 1];
      if c.is_ascii_alphanumeric() || b"._%+-".contains(&c) {
        start -= 1;
      } else {
        break;
      }
    }
    let mut end = idx + 1;
    while end < bytes.len() {
      let c = bytes[end];
      if c.is_ascii_alphanumeric() || b".-".contains(&c) {
        end += 1;
      } else {
        break;
      }
    }
    let candidate = text[start..end].trim_matches('.').to_ascii_lowercase();
    if is_valid_identity_email_str(&candidate) && !is_bad_identity_email(&candidate) {
      out.push(candidate);
    }
  }
}

fn percent_decode_lossy(input: &str) -> String {
  let bytes = input.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'%' && i + 2 < bytes.len() {
      let h1 = (bytes[i + 1] as char).to_digit(16);
      let h2 = (bytes[i + 2] as char).to_digit(16);
      if let (Some(a), Some(b)) = (h1, h2) {
        out.push(((a << 4) | b) as u8);
        i += 3;
        continue;
      }
    }
    out.push(bytes[i]);
    i += 1;
  }
  String::from_utf8_lossy(&out).into_owned()
}

fn decode_base64_url_loose(input: &str) -> Option<Vec<u8>> {
  let clean = input.trim().trim_end_matches('=');
  if clean.len() < 4 {
    return None;
  }
  let mut out = Vec::with_capacity((clean.len() * 3) / 4);
  let mut buf: u32 = 0;
  let mut bits: u8 = 0;
  for b in clean.bytes() {
    let val = match b {
      b'A'..=b'Z' => b - b'A',
      b'a'..=b'z' => b - b'a' + 26,
      b'0'..=b'9' => b - b'0' + 52,
      b'-' | b'+' => 62,
      b'_' | b'/' => 63,
      _ => return None,
    };
    buf = (buf << 6) | (val as u32);
    bits += 6;
    if bits >= 8 {
      bits -= 8;
      out.push(((buf >> bits) & 0xff) as u8);
    }
  }
  Some(out)
}

fn extract_emails_from_json_value(val: &serde_json::Value, depth: u8, out: &mut Vec<String>) {
  if depth > 6 {
    return;
  }
  const EMAIL_KEYS: &[&str] = &[
    "email",
    "user_email",
    "userEmail",
    "contact_email",
    "contactEmail",
    "primary_email",
    "primaryEmail",
    "email_address",
    "emailAddress",
    "billing_email",
    "billingEmail",
    "customer_email",
    "customerEmail",
    "login_email",
    "loginEmail",
    "account_email",
    "accountEmail",
    "verified_email",
    "verifiedEmail",
    "display_label",
    "displayLabel",
    "contact_point",
    "contactPoint",
    "sub",
    "preferred_username",
    "upn",
  ];
  match val {
    serde_json::Value::Object(map) => {
      for k in EMAIL_KEYS {
        if let Some(s) = map.get(*k).and_then(|v| v.as_str()) {
          push_email_candidates_from_text(s, out);
        }
      }
      for v in map.values() {
        if v.is_object() || v.is_array() {
          extract_emails_from_json_value(v, depth + 1, out);
        }
      }
    }
    serde_json::Value::Array(arr) => {
      for item in arr.iter().take(20) {
        extract_emails_from_json_value(item, depth + 1, out);
      }
    }
    _ => {}
  }
}

pub fn extract_identity_hint_from_cookies(specs: &[ImportedCookieSpec]) -> Option<String> {
  let mut candidates = Vec::new();
  for spec in specs {
    let decoded = percent_decode_lossy(&spec.value);
    push_email_candidates_from_text(&spec.value, &mut candidates);
    if decoded != spec.value {
      push_email_candidates_from_text(&decoded, &mut candidates);
    }

    let mut b64_segments: Vec<&str> = Vec::new();
    let trimmed = decoded.trim();
    if trimmed.matches('.').count() >= 2 {
      for seg in trimmed.split('.').skip(1).take(2) {
        b64_segments.push(seg);
      }
    } else if !trimmed.contains('.') {
      b64_segments.push(trimmed);
    }

    for seg in b64_segments {
      if let Some(bytes) = decode_base64_url_loose(seg) {
        if let Ok(text) = std::str::from_utf8(&bytes) {
          if let Ok(json) = serde_json::from_str::<serde_json::Value>(text) {
            extract_emails_from_json_value(&json, 0, &mut candidates);
          } else if text.contains('@') {
            push_email_candidates_from_text(text, &mut candidates);
          }
        }
      }
    }
  }

  candidates
    .iter()
    .find(|e| !is_provider_identity_email(e))
    .cloned()
    .or_else(|| candidates.into_iter().next())
}

#[cfg(desktop)]
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
pub fn imported_cookie_to_tauri(
  spec: &ImportedCookieSpec,
) -> Result<tauri::webview::Cookie<'static>, String> {
  let max_age = spec
    .max_age_secs
    .unwrap_or(SESSION_COOKIE_FALLBACK_MAX_AGE_SECS)
    .clamp(60, 365 * 86_400);
  let mut template = format!("k=v; Domain={}; Path={}; Max-Age={max_age}", spec.domain, spec.path);
  if spec.secure {
    template.push_str("; Secure");
  }
  if spec.http_only {
    template.push_str("; HttpOnly");
  }
  if let Some(ss) = spec.same_site.as_deref() {
    match ss {
      "lax" => template.push_str("; SameSite=Lax"),
      "strict" => template.push_str("; SameSite=Strict"),
      "none" => template.push_str("; SameSite=None"),
      _ => {}
    }
  }
  let mut cookie =
    tauri::webview::Cookie::parse(template).map_err(|_| "Cookie 属性无效".to_string())?;
  cookie.set_name(spec.name.clone());
  cookie.set_value(spec.value.clone());
  Ok(cookie)
}

/// 写入前规范化：域名小写、空路径补 /、SameSite 归一（no_restriction
/// 等）、SameSite=None 强制 Secure。同步包里的规格不一定过导入解析，
/// 不先归一回读核对会误报、None+非 Secure 还会被 Chromium 直接丢。
#[cfg_attr(not(windows), allow(dead_code))]
fn normalize_cookie_specs_for_write(specs: &[ImportedCookieSpec]) -> Vec<ImportedCookieSpec> {
  specs
    .iter()
    .map(|spec| {
      let mut out = spec.clone();
      out.domain = out.domain.trim().to_ascii_lowercase();
      if out.path.trim().is_empty() {
        out.path = "/".to_string();
      }
      out.same_site = normalize_same_site(out.same_site.as_deref());
      if out.same_site.as_deref() == Some("none") {
        out.secure = true;
      }
      out
    })
    .collect()
}

/// 写后全量回读核对（纯逻辑）：按（名, 域名, 路径）对齐，同键以
/// 最后一条为准；值/Secure/HttpOnly/标注过的 SameSite 必须一致，
/// 过期按实际写入的钳制寿命容忍读写间隔。错误只报数量，绝不带
/// Cookie 名和值。边界：Chromium 若把域名再规范化（尾点、IDN
/// 转码等），这里会报缺失而不是假装成功——本站点域名都是普通
/// ASCII，正常导入/同步不该触发，真触发时宁可明确失败。
#[cfg_attr(not(windows), allow(dead_code))]
fn verify_written_cookie_specs(
  expected: &[ImportedCookieSpec],
  written: &[ImportedCookieSpec],
) -> Result<(), String> {
  let scope = |spec: &ImportedCookieSpec| {
    (
      spec.name.clone(),
      spec.domain.trim().to_ascii_lowercase(),
      if spec.path.is_empty() {
        "/".to_string()
      } else {
        spec.path.clone()
      },
    )
  };
  let written_by_scope: std::collections::HashMap<_, _> =
    written.iter().map(|spec| (scope(spec), spec)).collect();
  let mut expected_by_scope = std::collections::HashMap::new();
  for spec in expected {
    expected_by_scope.insert(scope(spec), spec);
  }
  let mut missing = 0usize;
  let mut mismatched = 0usize;
  for (key, spec) in &expected_by_scope {
    let Some(cookie) = written_by_scope.get(key) else {
      missing += 1;
      continue;
    };
    let expected_age = spec
      .max_age_secs
      .unwrap_or(SESSION_COOKIE_FALLBACK_MAX_AGE_SECS)
      .clamp(60, 365 * 86_400);
    let expiry_ok = cookie
      .max_age_secs
      .is_some_and(|age| age <= expected_age + 5 && age + 180 >= expected_age);
    if cookie.value != spec.value
      || cookie.secure != spec.secure
      || cookie.http_only != spec.http_only
      || !expiry_ok
      || spec
        .same_site
        .as_ref()
        .is_some_and(|same_site| cookie.same_site.as_ref() != Some(same_site))
    {
      mismatched += 1;
    }
  }
  if missing > 0 || mismatched > 0 {
    return Err(format!(
      "部分 Cookie 未写入 Windows 隔离资料（缺失 {missing} 个、不一致 {mismatched} 个）"
    ));
  }
  Ok(())
}

/// 原生 WebView2 CookieManager 写入（替代 Tauri set_cookie：它表达
/// 不了 host-only 与 domain 的区别，旧的相反作用域 Cookie 会并存，
/// 页面可能继续发旧值）。写入前删同名同路径、作用域相反的旧
/// Cookie（本次自己同时带了两份的不删）；保留 Secure/HttpOnly/
/// SameSite/过期；写后全量回读核对。超时沿用 hybrid 的约 12 秒，
/// 不收紧到上游的 6 秒。
#[cfg(windows)]
pub async fn write_windows_cookie_specs(
  webview: &tauri::Webview,
  specs: &[ImportedCookieSpec],
) -> Result<(), String> {
  use std::collections::HashSet;
  use webview2_com::Microsoft::Web::WebView2::Win32::{
    ICoreWebView2_2, COREWEBVIEW2_COOKIE_SAME_SITE_KIND_LAX,
    COREWEBVIEW2_COOKIE_SAME_SITE_KIND_NONE, COREWEBVIEW2_COOKIE_SAME_SITE_KIND_STRICT,
  };
  use webview2_com::{take_pwstr, GetCookiesCompletedHandler};
  use windows::core::{Interface, HSTRING, PCWSTR, PWSTR};

  let specs = normalize_cookie_specs_for_write(specs);
  let replace_conflicts: HashSet<(String, String, String)> = specs
    .iter()
    .filter_map(|spec| {
      let opposite = spec
        .domain
        .strip_prefix('.')
        .map(ToString::to_string)
        .unwrap_or_else(|| format!(".{}", spec.domain));
      let has_opposite = specs.iter().any(|other| {
        other.name == spec.name && other.domain == opposite && other.path == spec.path
      });
      (!has_opposite).then(|| (spec.name.clone(), opposite, spec.path.clone()))
    })
    .collect();

  let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
  let pending_specs = specs.clone();
  webview
    .with_webview(move |view| unsafe {
      let result = (|| {
        let core = view.controller().CoreWebView2()?.cast::<ICoreWebView2_2>()?;
        let manager = core.CookieManager()?;
        let apply_all = move |mgr: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2CookieManager,
                              items: Vec<ImportedCookieSpec>|
              -> Result<(), windows::core::Error> {
          let now = (crate::storage::now_ms() / 1000) as i64;
          // 先全部建好再逐个写：建 Cookie 出错时不留写一半的状态。
          let mut cookies = Vec::with_capacity(items.len());
          for spec in items {
            let cookie = mgr.CreateCookie(
              &HSTRING::from(&spec.name),
              &HSTRING::from(&spec.value),
              &HSTRING::from(&spec.domain),
              &HSTRING::from(&spec.path),
            )?;
            let max_age = spec
              .max_age_secs
              .unwrap_or(SESSION_COOKIE_FALLBACK_MAX_AGE_SECS)
              .clamp(60, 365 * 86_400);
            cookie.SetExpires((now + max_age) as f64)?;
            cookie.SetIsSecure(spec.secure)?;
            cookie.SetIsHttpOnly(spec.http_only)?;
            let same_site = match spec.same_site.as_deref() {
              Some("lax") => Some(COREWEBVIEW2_COOKIE_SAME_SITE_KIND_LAX),
              Some("strict") => Some(COREWEBVIEW2_COOKIE_SAME_SITE_KIND_STRICT),
              Some("none") => Some(COREWEBVIEW2_COOKIE_SAME_SITE_KIND_NONE),
              _ => None,
            };
            if let Some(same_site) = same_site {
              cookie.SetSameSite(same_site)?;
            }
            cookies.push(cookie);
          }
          for cookie in cookies {
            mgr.AddOrUpdateCookie(&cookie)?;
          }
          Ok(())
        };

        if replace_conflicts.is_empty() {
          apply_all(&manager, pending_specs)?;
          let _ = sender.send(Ok(()));
          return Ok::<(), windows::core::Error>(());
        }

        let mgr_cb = manager.clone();
        let completed = sender.clone();
        manager.GetCookies(
          PCWSTR::null(),
          &GetCookiesCompletedHandler::create(Box::new(move |status, existing_list| {
            let step = (|| {
              status?;
              if let Some(list) = existing_list {
                let mut count = 0;
                list.Count(&mut count)?;
                for index in 0..count {
                  let old = list.GetValueAtIndex(index)?;
                  let mut raw = PWSTR::null();
                  old.Name(&mut raw)?;
                  let name = take_pwstr(raw);
                  old.Domain(&mut raw)?;
                  let domain = take_pwstr(raw).to_ascii_lowercase();
                  old.Path(&mut raw)?;
                  let path = take_pwstr(raw);
                  let path = if path.is_empty() { "/".to_string() } else { path };
                  if replace_conflicts.contains(&(name, domain, path)) {
                    // 删除失败不吞：旧作用域还在就报失败，不假装写好。
                    mgr_cb.DeleteCookie(&old)?;
                  }
                }
              }
              apply_all(&mgr_cb, pending_specs.clone())
            })();
            let _ = completed.send(step.map_err(|error| format!("写入 Cookie 失败: {error}")));
            Ok(())
          })),
        )
      })();
      if let Err(error) = result {
        let _ = sender.send(Err(format!("写入 Cookie 失败: {error}")));
      }
    })
    .map_err(|error| format!("访问 Windows WebView2 失败: {error}"))?;
  tokio::time::timeout(std::time::Duration::from_secs(12), receiver.recv())
    .await
    .map_err(|_| "写入账号 Cookie 超时".to_string())?
    .ok_or_else(|| "写入账号 Cookie 中断".to_string())??;

  let written = read_windows_cookie_specs(webview, Vec::new()).await?;
  verify_written_cookie_specs(&specs, &written)
}

/// 原生全量读取（GetCookies 空 URI）：作用域/属性/过期都真实，
/// 读取错误直接返回，不再像旧实现那样 cookies() 失败就静默降级
/// 逐 URL 读、再失败就当没有。allowed_hosts 非空时按宿主过滤。
#[cfg(windows)]
pub async fn read_windows_cookie_specs(
  webview: &tauri::Webview,
  allowed_hosts: Vec<String>,
) -> Result<Vec<ImportedCookieSpec>, String> {
  use webview2_com::Microsoft::Web::WebView2::Win32::{
    ICoreWebView2_2, COREWEBVIEW2_COOKIE_SAME_SITE_KIND_LAX,
    COREWEBVIEW2_COOKIE_SAME_SITE_KIND_NONE, COREWEBVIEW2_COOKIE_SAME_SITE_KIND_STRICT,
  };
  use webview2_com::{take_pwstr, GetCookiesCompletedHandler};
  use windows::core::{Interface, BOOL, PCWSTR, PWSTR};

  let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
  webview
    .with_webview(move |view| unsafe {
      let result = (|| {
        let manager = view.controller().CoreWebView2()?.cast::<ICoreWebView2_2>()?.CookieManager()?;
        let completed = sender.clone();
        manager.GetCookies(
          PCWSTR::null(),
          &GetCookiesCompletedHandler::create(Box::new(move |status, cookies| {
            let result = (|| {
              status?;
              let mut specs = Vec::new();
              let Some(cookies) = cookies else { return Ok(specs) };
              let mut count = 0;
              cookies.Count(&mut count)?;
              let now = crate::storage::now_ms();
              for index in 0..count {
                let cookie = cookies.GetValueAtIndex(index)?;
                let mut raw_domain = PWSTR::null();
                cookie.Domain(&mut raw_domain)?;
                let domain = take_pwstr(raw_domain).to_ascii_lowercase();
                let host = domain.trim_start_matches('.');
                if host.is_empty()
                  || (!allowed_hosts.is_empty()
                    && !allowed_hosts.iter().any(|allowed| crate::providers::host_matches(host, allowed)))
                {
                  continue;
                }
                let mut expires = 0.0;
                let mut session = BOOL::default();
                cookie.Expires(&mut expires)?;
                cookie.IsSession(&mut session)?;
                let max_age_secs = if session.as_bool() {
                  None
                } else {
                  let Some(expiry) = unix_secs_f64_to_ms(expires).filter(|expiry| *expiry > now) else {
                    continue;
                  };
                  Some(((expiry - now) / 1000).clamp(1, 365 * 86_400) as i64)
                };
                let mut raw = PWSTR::null();
                cookie.Name(&mut raw)?;
                let name = take_pwstr(raw);
                if name.is_empty() {
                  continue;
                }
                cookie.Value(&mut raw)?;
                let value = take_pwstr(raw);
                cookie.Path(&mut raw)?;
                let path = take_pwstr(raw);
                let mut secure = BOOL::default();
                let mut http_only = BOOL::default();
                let mut same_site = COREWEBVIEW2_COOKIE_SAME_SITE_KIND_LAX;
                cookie.IsSecure(&mut secure)?;
                cookie.IsHttpOnly(&mut http_only)?;
                cookie.SameSite(&mut same_site)?;
                specs.push(ImportedCookieSpec {
                  name,
                  value,
                  domain,
                  path: if path.is_empty() { "/".to_string() } else { path },
                  secure: secure.as_bool(),
                  http_only: http_only.as_bool(),
                  same_site: match same_site {
                    COREWEBVIEW2_COOKIE_SAME_SITE_KIND_LAX => Some("lax".to_string()),
                    COREWEBVIEW2_COOKIE_SAME_SITE_KIND_STRICT => Some("strict".to_string()),
                    COREWEBVIEW2_COOKIE_SAME_SITE_KIND_NONE => Some("none".to_string()),
                    _ => None,
                  },
                  max_age_secs,
                });
              }
              Ok::<_, windows::core::Error>(specs)
            })();
            let _ = completed.send(result.map_err(|error| format!("读取账号 Cookie 失败: {error}")));
            Ok(())
          })),
        )
      })();
      if let Err(error) = result {
        let _ = sender.send(Err(format!("读取账号 Cookie 失败: {error}")));
      }
    })
    .map_err(|error| format!("访问 Windows WebView2 失败: {error}"))?;
  tokio::time::timeout(std::time::Duration::from_secs(12), receiver.recv())
    .await
    .map_err(|_| "读取账号 Cookie 超时".to_string())?
    .ok_or_else(|| "读取账号 Cookie 中断".to_string())?
}

#[cfg_attr(not(mobile), allow(dead_code))]
pub fn imported_cookie_to_set_cookie_header(spec: &ImportedCookieSpec) -> String {
  let max_age = spec
    .max_age_secs
    .unwrap_or(SESSION_COOKIE_FALLBACK_MAX_AGE_SECS)
    .clamp(60, 365 * 86_400);
  let mut header = format!("{}={}", spec.name, spec.value);
  if !spec.name.starts_with("__Host-") && spec.domain.starts_with('.') {
    header.push_str(&format!("; Domain={}", spec.domain));
  }
  header.push_str(&format!("; Path={}; Max-Age={max_age}", spec.path));
  if spec.secure {
    header.push_str("; Secure");
  }
  if spec.http_only {
    header.push_str("; HttpOnly");
  }
  if let Some(ss) = spec.same_site.as_deref() {
    match ss {
      "lax" => header.push_str("; SameSite=Lax"),
      "strict" => header.push_str("; SameSite=Strict"),
      "none" => header.push_str("; SameSite=None"),
      _ => {}
    }
  }
  header
}

#[cfg(desktop)]
pub async fn delete_desktop_profile(
  app: &tauri::AppHandle,
  app_data_dir: &Path,
  uuid_str: &str,
) -> Result<(), String> {
  let parsed = Uuid::parse_str(uuid_str).map_err(|e| format!("非法 UUID: {e}"))?;

  #[cfg(target_os = "macos")]
  {
    let _ = app_data_dir;
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
    let uuid_formatted = parsed.hyphenated().to_string();
    let tx_cell = std::sync::Arc::new(std::sync::Mutex::new(Some(tx)));

    app
      .run_on_main_thread(move || {
        use objc2::AnyThread;
        use objc2_foundation::{NSError, NSString, NSUUID};
        use objc2_web_kit::WKWebsiteDataStore;

        let ns_str = NSString::from_str(&uuid_formatted);
        let Some(ns_uuid) = NSUUID::initWithUUIDString(NSUUID::alloc(), &ns_str) else {
          if let Some(sender) = tx_cell.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = sender.send(Err("构造 NSUUID 失败".to_string()));
          }
          return;
        };

        let Some(mtm) = objc2::MainThreadMarker::new() else {
          if let Some(sender) = tx_cell.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = sender.send(Err("当前不在 macOS 主线程".to_string()));
          }
          return;
        };

        let tx_inner = tx_cell.clone();
        let block = block2::RcBlock::new(move |err: *mut NSError| {
          let outcome = if err.is_null() {
            Ok(())
          } else {
            let msg = unsafe { (&*err).localizedDescription().to_string() };
            if msg.to_ascii_lowercase().contains("not exist")
              || msg.to_ascii_lowercase().contains("not found")
            {
              Ok(())
            } else {
              Err(format!("移除 WKWebsiteDataStore 失败: {msg}"))
            }
          };
          if let Some(sender) = tx_inner.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = sender.send(outcome);
          }
        });

        unsafe {
          WKWebsiteDataStore::removeDataStoreForIdentifier_completionHandler(&ns_uuid, &block, mtm);
        }
      })
      .map_err(|e| format!("调度主线程清理 WKWebsiteDataStore 失败: {e}"))?;

    rx
      .await
      .map_err(|_| "等待 WKWebsiteDataStore 清理完成中断".to_string())?
  }

  #[cfg(not(target_os = "macos"))]
  {
    let _ = (app, parsed);
    let profile_dir = app_data_dir.join("profiles").join(uuid_str);
    if profile_dir.exists() {
      std::fs::remove_dir_all(&profile_dir)
        .map_err(|e| format!("清理资料目录被占用或失败: {e}"))?;
    }
    Ok(())
  }
}

#[cfg(desktop)]
static HARK_CALLBACK_SERVER_ONCE: tokio::sync::OnceCell<u16> = tokio::sync::OnceCell::const_new();

#[cfg(target_os = "macos")]
fn find_macos_app_bundle_for_current_exe() -> Option<std::path::PathBuf> {
  let exe = std::env::current_exe().ok()?;
  for ancestor in exe.ancestors() {
    if ancestor
      .extension()
      .and_then(|e| e.to_str())
      .is_some_and(|e| e.eq_ignore_ascii_case("app"))
    {
      return Some(ancestor.to_path_buf());
    }
  }
  None
}

#[cfg(desktop)]
pub fn focus_main_window(app: &tauri::AppHandle) {
  use tauri::Manager;
  #[cfg(target_os = "macos")]
  {
    let app_handle = app.clone();
    std::thread::spawn(move || {
      let activate_once = |app_ref: &tauri::AppHandle| {
        if let Some(bundle) = find_macos_app_bundle_for_current_exe() {
          let _ = std::process::Command::new("/usr/bin/open")
            .arg("-a")
            .arg(&bundle)
            .output();
        }
        let pid = std::process::id();
        let script = format!(
          "tell application \"System Events\" to set frontmost of first application process whose unix id is {pid} to true"
        );
        let _ = std::process::Command::new("/usr/bin/osascript")
          .args(["-e", &script])
          .output();
        let app_ui = app_ref.clone();
        let _ = app_ref.run_on_main_thread(move || {
          unsafe {
            use objc2::msg_send;
            use objc2::runtime::{AnyClass, AnyObject, Bool};
            if let Some(cls) = AnyClass::get(c"NSRunningApplication") {
              let current: *mut AnyObject = msg_send![cls, currentApplication];
              if !current.is_null() {
                let _: Bool = msg_send![current, activateWithOptions: 3usize];
              }
            }
            if let Some(ns_app_cls) = AnyClass::get(c"NSApplication") {
              let shared: *mut AnyObject = msg_send![ns_app_cls, sharedApplication];
              if !shared.is_null() {
                let _: () = msg_send![shared, activateIgnoringOtherApps: Bool::YES];
              }
            }
          }
          if let Some(win) = app_ui.get_window("main") {
            let _ = win.unminimize();
            let _ = win.show();
            let _ = win.set_focus();
          }
        });
      };
      activate_once(&app_handle);
      std::thread::sleep(std::time::Duration::from_millis(220));
      activate_once(&app_handle);
    });
  }
  #[cfg(not(target_os = "macos"))]
  {
    let app_handle = app.clone();
    let _ = app.run_on_main_thread(move || {
      if let Some(win) = app_handle.get_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
      }
    });
  }
}

#[cfg(desktop)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HarkOAuthCallbackPayload {
  pub nonce: Option<String>,
  pub code: Option<String>,
  pub region: Option<String>,
  pub cookie: Option<String>,
  pub error: Option<String>,
}

#[cfg(desktop)]
pub fn parse_hark_callback_request(raw_http: &str) -> Option<(bool, HarkOAuthCallbackPayload)> {
  let (head, body) = raw_http
    .split_once("\r\n\r\n")
    .or_else(|| raw_http.split_once("\n\n"))
    .unwrap_or((raw_http, ""));
  let first_line = head.lines().next()?.trim();
  let mut parts = first_line.split_whitespace();
  let method = parts.next()?;
  let target = parts.next()?;
  if method.eq_ignore_ascii_case("OPTIONS") {
    return Some((true, HarkOAuthCallbackPayload::default()));
  }
  if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("POST") {
    return None;
  }

  let mut payload = HarkOAuthCallbackPayload::default();
  if let Ok(parsed) = url::Url::parse(&format!("http://127.0.0.1{target}")) {
    for (k, v) in parsed.query_pairs() {
      let val = v.trim();
      if val.is_empty() {
        continue;
      }
      match k.as_ref() {
        "nonce" => payload.nonce = Some(val.to_string()),
        "code" => payload.code = Some(val.to_string()),
        "region" | "hark_region" => payload.region = Some(val.to_string()),
        "cookie" => payload.cookie = Some(val.to_string()),
        "error" | "error_description" if payload.error.is_none() => {
          payload.error = Some(val.to_string())
        }
        _ => {}
      }
    }
  }

  let trimmed_body = body.trim();
  if method.eq_ignore_ascii_case("POST") && !trimmed_body.is_empty() {
    if trimmed_body.starts_with('{') {
      if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed_body) {
        if payload.nonce.is_none() {
          payload.nonce = val.get("nonce").and_then(|v| v.as_str()).map(ToString::to_string);
        }
        if payload.code.is_none() {
          payload.code = val.get("code").and_then(|v| v.as_str()).map(ToString::to_string);
        }
        if payload.region.is_none() {
          payload.region = val
            .get("region")
            .or_else(|| val.get("hark_region"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        }
        if payload.cookie.is_none() {
          payload.cookie = val.get("cookie").and_then(|v| v.as_str()).map(ToString::to_string);
        }
        if payload.error.is_none() {
          payload.error = val
            .get("error")
            .or_else(|| val.get("error_description"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        }
      }
    } else {
      for (k, v) in url::form_urlencoded::parse(trimmed_body.as_bytes()) {
        let val = v.trim();
        if val.is_empty() {
          continue;
        }
        match k.as_ref() {
          "nonce" if payload.nonce.is_none() => payload.nonce = Some(val.to_string()),
          "code" if payload.code.is_none() => payload.code = Some(val.to_string()),
          "region" | "hark_region" if payload.region.is_none() => {
            payload.region = Some(val.to_string())
          }
          "cookie" if payload.cookie.is_none() => payload.cookie = Some(val.to_string()),
          "error" | "error_description" if payload.error.is_none() => {
            payload.error = Some(val.to_string())
          }
          _ => {}
        }
      }
    }
  }

  if payload.code.is_none() && payload.cookie.is_none() && payload.error.is_none() {
    return None;
  }
  Some((false, payload))
}

#[cfg(desktop)]
pub async fn ensure_hark_callback_listener<F, Fut>(on_callback: F) -> Result<u16, String>
where
  F: Fn(HarkOAuthCallbackPayload) -> Fut + Send + Sync + 'static,
  Fut: std::future::Future<Output = ()> + Send + 'static,
{
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  let callback_handler = std::sync::Arc::new(on_callback);
  HARK_CALLBACK_SERVER_ONCE
    .get_or_try_init(|| async move {
      let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("启动 Hark 本地回调服务失败: {e}"))?;
      let port = listener
        .local_addr()
        .map_err(|e| format!("读取 Hark 本地回调端口失败: {e}"))?
        .port();
      tauri::async_runtime::spawn(async move {
        loop {
          let Ok((mut socket, _)) = listener.accept().await else {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            continue;
          };
          let handler = callback_handler.clone();
          tauri::async_runtime::spawn(async move {
            let mut buf = [0u8; 16384];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
              return;
            }
            let req_text = String::from_utf8_lossy(&buf[..n]);
            let Some((is_preflight, payload)) = parse_hark_callback_request(&req_text) else {
              let _ = socket
                .write_all(
                  b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
              return;
            };
            if is_preflight {
              let _ = socket
                .write_all(
                  b"HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: *\r\nConnection: close\r\n\r\n",
                )
                .await;
              return;
            }
            let body_html = "<!doctype html><html><head><meta charset=\"utf-8\"><title>叠号</title></head><body style=\"font-family:-apple-system,BlinkMacSystemFont,sans-serif;text-align:center;padding:64px 20px;color:#111\"><h3>Hark 授权已完成</h3><p style=\"color:#666\">正在返回「叠号」，您可以关闭此页面。</p><script>setTimeout(function(){window.close()},500)</script></body></html>";
            let resp = format!(
              "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
              body_html.len(),
              body_html
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            handler(payload).await;
          });
        }
      });
      Ok(port)
    })
    .await
    .copied()
}

#[cfg(target_os = "macos")]
#[allow(dead_code)]
pub async fn authenticate_macos_web_session(
  app: &tauri::AppHandle,
  auth_url: String,
  callback_scheme: String,
  ephemeral: bool,
) -> Result<String, String> {
  use objc2::rc::Retained;
  use objc2::runtime::{AnyClass, AnyObject, Bool, NSObject, NSObjectProtocol};
  use objc2::{define_class, msg_send, DefinedClass, MainThreadMarker, MainThreadOnly};
  use objc2_foundation::{NSError, NSString};
  use tauri::Manager;

  #[link(name = "AuthenticationServices", kind = "framework")]
  unsafe extern "C" {}

  struct AuthAnchorIvars {
    window_ptr: usize,
  }

  define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = AuthAnchorIvars]
    struct MaamWebAuthAnchorProvider;

    unsafe impl NSObjectProtocol for MaamWebAuthAnchorProvider {}

    impl MaamWebAuthAnchorProvider {
      #[unsafe(method(presentationAnchorForWebAuthenticationSession:))]
      fn presentation_anchor(&self, _session: *mut AnyObject) -> *mut AnyObject {
        self.ivars().window_ptr as *mut AnyObject
      }
    }
  );

  let (tx, rx) = tokio::sync::oneshot::channel::<Result<String, String>>();
  let tx_cell = std::sync::Arc::new(std::sync::Mutex::new(Some(tx)));
  let app_for_main = app.clone();

  app
    .run_on_main_thread(move || {
      let Some(mtm) = MainThreadMarker::new() else {
        if let Some(s) = tx_cell.lock().unwrap_or_else(|e| e.into_inner()).take() {
          let _ = s.send(Err("当前不在 macOS 主线程".to_string()));
        }
        return;
      };
      let Some(nsurl_cls) = AnyClass::get(c"NSURL") else {
        if let Some(s) = tx_cell.lock().unwrap_or_else(|e| e.into_inner()).take() {
          let _ = s.send(Err("无法加载 NSURL".to_string()));
        }
        return;
      };
      let Some(auth_cls) = AnyClass::get(c"ASWebAuthenticationSession") else {
        if let Some(s) = tx_cell.lock().unwrap_or_else(|e| e.into_inner()).take() {
          let _ = s.send(Err("系统不支持 ASWebAuthenticationSession".to_string()));
        }
        return;
      };
      let ns_url_str = NSString::from_str(&auth_url);
      let ns_url: Option<Retained<AnyObject>> =
        unsafe { msg_send![nsurl_cls, URLWithString: &*ns_url_str] };
      let Some(ns_url) = ns_url else {
        if let Some(s) = tx_cell.lock().unwrap_or_else(|e| e.into_inner()).take() {
          let _ = s.send(Err("登录地址无效".to_string()));
        }
        return;
      };
      let ns_scheme = NSString::from_str(&callback_scheme);

      let win_ptr: usize = app_for_main
        .get_window("main")
        .and_then(|w| w.ns_window().ok())
        .map(|p| p as usize)
        .unwrap_or(0);
      if win_ptr == 0 {
        if let Some(s) = tx_cell.lock().unwrap_or_else(|e| e.into_inner()).take() {
          let _ = s.send(Err("无法定位主窗口以展示系统授权弹窗".to_string()));
        }
        return;
      }

      let anchor = mtm.alloc::<MaamWebAuthAnchorProvider>();
      let anchor = anchor.set_ivars(AuthAnchorIvars { window_ptr: win_ptr });
      let anchor: Retained<MaamWebAuthAnchorProvider> = unsafe { msg_send![super(anchor), init] };

      let session_ptr_cell = std::sync::Arc::new(std::sync::Mutex::new((0usize, 0usize)));
      let session_ptr_cleanup = session_ptr_cell.clone();
      let app_cleanup = app_for_main.clone();
      let tx_inner = tx_cell.clone();

      let completion = block2::RcBlock::new(move |callback_url: *mut AnyObject, error: *mut NSError| {
        let outcome = if !callback_url.is_null() {
          let abs_str: Retained<NSString> = unsafe { msg_send![callback_url, absoluteString] };
          Ok(abs_str.to_string())
        } else if !error.is_null() {
          let code: isize = unsafe { (&*error).code() };
          if code == 1 {
            Err("已取消系统浏览器登录".to_string())
          } else {
            let desc = unsafe { (&*error).localizedDescription().to_string() };
            Err(format!("系统浏览器登录失败: {desc}"))
          }
        } else {
          Err("未收到登录回调".to_string())
        };

        if let Some(s) = tx_inner.lock().unwrap_or_else(|e| e.into_inner()).take() {
          let _ = s.send(outcome);
        }

        let (raw_sess, raw_anchor) = {
          let mut guard = session_ptr_cleanup.lock().unwrap_or_else(|e| e.into_inner());
          let pair = *guard;
          *guard = (0, 0);
          pair
        };
        if raw_sess != 0 || raw_anchor != 0 {
          let _ = app_cleanup.run_on_main_thread(move || unsafe {
            if raw_sess != 0 {
              let _ = Retained::from_raw(raw_sess as *mut AnyObject);
            }
            if raw_anchor != 0 {
              let _ = Retained::from_raw(raw_anchor as *mut MaamWebAuthAnchorProvider);
            }
          });
        }
      });

      let alloc_sess: *mut AnyObject = unsafe { msg_send![auth_cls, alloc] };
      let raw_sess_init: *mut AnyObject = unsafe {
        msg_send![
          alloc_sess,
          initWithURL: &*ns_url,
          callbackURLScheme: &*ns_scheme,
          completionHandler: &*completion
        ]
      };
      let Some(session) = (unsafe { Retained::from_raw(raw_sess_init) }) else {
        if let Some(s) = tx_cell.lock().unwrap_or_else(|e| e.into_inner()).take() {
          let _ = s.send(Err("初始化系统认证会话失败".to_string()));
        }
        return;
      };

      unsafe {
        let _: () = msg_send![&*session, setPresentationContextProvider: &*anchor];
        let _: () = msg_send![&*session, setPrefersEphemeralWebBrowserSession: if ephemeral { Bool::YES } else { Bool::NO }];
      }

      let raw_sess = Retained::into_raw(session.clone()) as usize;
      let raw_anchor = Retained::into_raw(anchor) as usize;
      *session_ptr_cell.lock().unwrap_or_else(|e| e.into_inner()) = (raw_sess, raw_anchor);

      let started: Bool = unsafe { msg_send![&*session, start] };
      if !started.as_bool() {
        let (s_ptr, a_ptr) = {
          let mut g = session_ptr_cell.lock().unwrap_or_else(|e| e.into_inner());
          let pair = *g;
          *g = (0, 0);
          pair
        };
        unsafe {
          if s_ptr != 0 {
            let _ = Retained::from_raw(s_ptr as *mut AnyObject);
          }
          if a_ptr != 0 {
            let _ = Retained::from_raw(a_ptr as *mut MaamWebAuthAnchorProvider);
          }
        }
        if let Some(s) = tx_cell.lock().unwrap_or_else(|e| e.into_inner()).take() {
          let _ = s.send(Err("无法拉起 macOS 系统登录窗".to_string()));
        }
      }
    })
    .map_err(|e| format!("调度系统浏览器登录失败: {e}"))?;

  rx.await.map_err(|_| "系统浏览器登录被中断".to_string())?
}

#[cfg(windows)]
pub fn lock_windows_manager_webview_zoom(webview: &tauri::Webview) {
  let _ = webview.with_webview(|pwv| unsafe {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Settings5;
    use windows::core::Interface;

    let controller = pwv.controller();
    let _ = controller.SetZoomFactor(1.0);
    if let Ok(core) = controller.CoreWebView2() {
      if let Ok(settings) = core.Settings() {
        let _ = settings.SetIsZoomControlEnabled(false);
        if let Ok(settings5) = settings.cast::<ICoreWebView2Settings5>() {
          let _ = settings5.SetIsPinchZoomEnabled(false);
        }
      }
    }
  });
}

#[cfg(desktop)]
pub fn reveal_path_in_file_manager(path: &Path) -> Result<(), String> {
  #[cfg(target_os = "macos")]
  {
    if path.exists() {
      std::process::Command::new("open")
        .arg("-R")
        .arg(path)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("打开访达失败: {e}"))
    } else if let Some(parent) = path.parent().filter(|p| p.exists()) {
      open::that_detached(parent).map_err(|e| format!("打开文件夹失败: {e}"))
    } else {
      Err("文件已被移动或删除".to_string())
    }
  }
  #[cfg(windows)]
  {
    use std::os::windows::process::CommandExt;

    if path.exists() {
      let raw = path.to_string_lossy();
      let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
      std::process::Command::new("explorer.exe")
        .raw_arg(format!("/select,\"{clean}\""))
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("打开资源管理器失败: {e}"))
    } else if let Some(parent) = path.parent().filter(|p| p.exists()) {
      open::that_detached(parent).map_err(|e| format!("打开文件夹失败: {e}"))
    } else {
      Err("文件已被移动或删除".to_string())
    }
  }
  #[cfg(all(not(target_os = "macos"), not(windows)))]
  {
    if let Some(target) = path.parent().filter(|p| p.exists()) {
      open::that_detached(target).map_err(|e| format!("打开文件夹失败: {e}"))
    } else if path.exists() {
      open::that_detached(path).map_err(|e| format!("打开文件失败: {e}"))
    } else {
      Err("文件已被移动或删除".to_string())
    }
  }
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyTestResult {
  pub ok: bool,
  pub latency_ms: u64,
  pub status_code: Option<u16>,
  pub target_host: String,
  pub used_proxy: bool,
  pub message: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub exit_ip: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub exit_location: Option<String>,
}

/// 测速/出口 IP 共用 builder：no_proxy 清系统/环境代理，调用方
/// 随后 .proxy(账号代理) 叠加（顺序不可反，见 protocol_client）。
pub fn new_reqwest_client_builder() -> reqwest::ClientBuilder {
  reqwest::Client::builder().no_proxy()
}

/// 代理探测状态分类（上游 v0.4.1）：连通不等于可用。200/204/206/3xx/401/404 等
/// 都算连通；鉴权失败/拦截/限流/地区受限/5xx 判不可用，状态码必须留在文案里。
fn classify_proxy_probe_status(code: u16) -> Result<(), String> {
  match code {
    407 => Err("代理鉴权失败 (HTTP 407)".to_string()),
    451 => Err("地区受限不可用 (HTTP 451)".to_string()),
    // 无 Cookie 探测被 Cloudflare 等拦截也会 403，未必是代理断了——文案说清。
    403 => Err("目标站返回 HTTP 403（可能拦截无 Cookie 探测，未必是代理断）".to_string()),
    429 => Err("出口 IP 被限流 (HTTP 429)".to_string()),
    500..=599 => Err(format!("上游或目标站异常 (HTTP {code})")),
    _ => Ok(()),
  }
}

/// reqwest 错误整条 source 链拼成一段文本（分类与脱敏都吃它）。
fn collect_error_chain_text(err: &reqwest::Error) -> String {
  use std::error::Error as _;
  let mut parts = vec![err.to_string()];
  let mut cur = err.source();
  while let Some(src) = cur {
    parts.push(src.to_string());
    cur = src.source();
  }
  parts.join(" | ")
}

fn is_http2_protocol_error(err: &reqwest::Error) -> bool {
  let chain = collect_error_chain_text(err).to_ascii_lowercase();
  chain.contains("http2") || chain.contains("stream error") || chain.contains("protocol error")
}

/// 原始 proxy 是不是本机回环（本地代理软件）。必须判原始 proxy 而
/// 不是 effective：经桥后 effective 恒为 127.0.0.1，拿它判会把
/// 远程节点被拒误报成本地软件没开。
fn is_local_loopback_proxy(proxy_opt: &Option<url::Url>) -> bool {
  let Some(proxy) = proxy_opt else { return false };
  let Some(host) = proxy.host_str() else { return false };
  let host = host.trim_matches(['[', ']']);
  if host.eq_ignore_ascii_case("localhost") {
    return true;
  }
  host
    .parse::<std::net::IpAddr>()
    .map(|ip| ip.is_loopback())
    .unwrap_or(false)
}

/// 文本里有没有独立的 HTTP 状态码 token（"HTTP/1.1 407"、
/// "status: 502"、"(503)"），不误认端口/IP 段/更长的数字串。
fn has_http_status_token(text: &str, code: u16) -> bool {
  let needle = code.to_string();
  let bytes = text.as_bytes();
  let mut start = 0;
  while let Some(pos) = text[start..].find(&needle) {
    let idx = start + pos;
    let end = idx + needle.len();
    let before_ok = idx == 0
      || matches!(bytes[idx - 1], b' ' | b'(' | b'[' | b'=' | b'"' | b'\'' | b'\t');
    let after_ok = end == bytes.len()
      || matches!(
        bytes[end],
        b' ' | b')' | b']' | b',' | b'.' | b':' | b';' | b'"' | b'\'' | b'\t' | b'\r' | b'\n'
      );
    if before_ok && after_ok {
      return true;
    }
    start = idx + 1;
  }
  false
}

/// 兜底文案脱敏：去掉 URL、目标主机、IPv4 地址与 userinfo，
/// 只留类别可读的残片。桥原文/错误链可能带上游状态行与地址，
/// 一律不原样进 UI。
fn sanitize_probe_error_text(text: &str, target_host: &str) -> String {
  let mut out = String::with_capacity(text.len());
  for token in text.split_whitespace() {
    let lower = token.to_ascii_lowercase();
    if lower.contains("://") || lower.starts_with("url(") || lower.starts_with("(https") {
      continue;
    }
    if !target_host.is_empty() && lower.contains(&target_host.to_ascii_lowercase()) {
      continue;
    }
    // IPv4 / IPv4:port 整段丢弃。
    let host_part = token.trim_matches(['(', ')', '[', ']', ',', ';']);
    let ip_candidate = host_part.rsplit_once(':').map(|(h, _)| h).unwrap_or(host_part);
    if ip_candidate.parse::<std::net::Ipv4Addr>().is_ok() {
      continue;
    }
    if token.contains('@') {
      continue;
    }
    if !out.is_empty() {
      out.push(' ');
    }
    out.push_str(token);
  }
  out.chars().take(120).collect::<String>().trim().to_string()
}

struct ProbeErrorContext<'a> {
  is_timeout: bool,
  is_connect: bool,
  used_proxy: bool,
  is_local_proxy: bool,
  elapsed_ms: u64,
  connect_timeout_ms: u64,
  total_timeout_ms: u64,
  target_host: &'a str,
}

/// 对一段错误文本做具体分类；分不出具体类别返回 None 交给下一段
/// 文本（桥原文优先，其次 reqwest 链）或兜底。
fn classify_probe_error_text(
  text: &str,
  ctx: &ProbeErrorContext,
  allow_flag_timeout: bool,
) -> Option<String> {
  let lower = text.to_ascii_lowercase();
  let has = |needles: &[&str]| needles.iter().any(|n| lower.contains(n) || text.contains(n));

  // SOCKS 认证/握手（桥原文才有，reqwest 只看到 502）。
  if has(&["socks5 用户名或密码错误", "socks5 代理需要认证", "拒绝了所有认证方式"]) {
    return Some("SOCKS5 代理鉴权失败（检查用户名和密码）".to_string());
  }
  if has_http_status_token(text, 407)
    || has(&["proxy authentication", "proxy-authenticate"])
  {
    return Some("代理鉴权失败 (HTTP 407，检查代理用户名和密码)".to_string());
  }
  if has_http_status_token(text, 502) {
    return Some("代理返回 HTTP 502（上游节点连接目标失败或节点异常）".to_string());
  }
  if has_http_status_token(text, 503) {
    return Some("代理或上游暂时不可用 (HTTP 503)".to_string());
  }
  if has_http_status_token(text, 403) {
    // 保留 hybrid 文案：无 Cookie 探测被拦截未必是代理断。
    return Some("目标站返回 HTTP 403（可能拦截无 Cookie 探测，未必是代理断）".to_string());
  }

  // 桥原文只认文本里的超时标记：reqwest 侧 is_timeout 是整条链的
  // 标志，不能把桥记录的 refused/407 误判成超时。
  if (allow_flag_timeout && ctx.is_timeout) || has(&["timed out", "timeout", "超时"]) {
    if has(&["connect 响应超时", "connect response timeout"]) {
      return Some("代理 CONNECT 响应超时（上游节点无响应）".to_string());
    }
    if has(&["握手超时", "handshake timeout", "handshake timed out"]) {
      return Some("代理握手超时（上游节点无响应）".to_string());
    }
    // 连接阶段超时在 connect_timeout 处触发、等响应超时在总超时
    // 处触发，按耗时落点分档；文本明说 connect 的直接归连接。
    let connect_phase = has(&[
      "connection timed out",
      "connect timeout",
      "连接代理服务器超时",
      "连接目标主机超时",
      "直连目标主机超时",
    ]) || (ctx.is_timeout
      && ctx.elapsed_ms * 2 < ctx.connect_timeout_ms + ctx.total_timeout_ms);
    return Some(if connect_phase {
      if ctx.used_proxy {
        "连接代理超时（代理无响应或节点不可达）".to_string()
      } else {
        "连接目标服务器超时".to_string()
      }
    } else if ctx.used_proxy {
      "等待响应超时（代理已连通但目标迟迟不返回）".to_string()
    } else {
      "等待目标服务器响应超时".to_string()
    });
  }

  if has(&[
    "connection refused",
    "econnrefused",
    "os error 10061",
    "actively refused",
    "连接被拒绝",
  ]) {
    return Some(if !ctx.used_proxy {
      "目标服务器拒绝连接".to_string()
    } else if ctx.is_local_proxy {
      "本地代理拒绝连接（本地代理软件未运行或端口不对）".to_string()
    } else {
      "远程代理拒绝连接（节点未运行或端口不对）".to_string()
    });
  }

  if has(&[
    "failed to lookup",
    "dns",
    "no such host",
    "name or service not known",
    "nodename nor servname",
    "os error 11001",
    "域名解析",
  ]) {
    return Some("DNS 解析失败（代理或目标域名无法解析）".to_string());
  }

  if has(&[
    "certificate",
    "unknown issuer",
    "self-signed",
    "self signed",
    "证书",
  ]) {
    return Some("TLS 证书校验失败（证书过期、自签或被中间人替换）".to_string());
  }
  if !lower.contains("socks")
    && has(&["tls", "ssl", "handshake failure", "handshake failed", "握手失败"])
  {
    return Some("TLS 握手失败（与目标的加密协商被中断）".to_string());
  }

  if has(&["unsuccessful tunnel", "tunnel error", "拒绝 connect", "connect 失败"]) {
    if lower.contains("socks5") {
      return Some("SOCKS5 代理连接目标失败（节点无法到达目标）".to_string());
    }
    return Some("代理隧道建立失败（CONNECT 被拒绝或上游无响应）".to_string());
  }
  if lower.contains("socks5") && has(&["协议版本不匹配", "认证方式", "未知地址类型"]) {
    return Some("SOCKS5 握手失败（节点协议异常）".to_string());
  }

  if has(&[
    "connection reset",
    "reset by peer",
    "os error 10054",
    "broken pipe",
    "connection closed",
    "connection aborted",
    "unexpected eof",
    "连接被重置",
  ]) {
    if ctx.elapsed_ms <= 30 {
      return Some(if ctx.used_proxy {
        format!(
          "节点立即断开连接（{} ms，节点可能已失效或拒绝该出口）",
          ctx.elapsed_ms
        )
      } else {
        format!("目标服务器立即断开连接（{} ms）", ctx.elapsed_ms)
      });
    }
    return Some(if ctx.used_proxy {
      "连接被重置或中断（节点或目标中途断开）".to_string()
    } else {
      "连接被目标服务器重置或中断".to_string()
    });
  }

  if has(&[
    "network is unreachable",
    "host is unreachable",
    "no route to host",
    "os error 10051",
    "os error 10065",
    "网络不可达",
  ]) {
    return Some("网络不可达（路由不通或节点不可达）".to_string());
  }

  None
}

/// 探测失败原因文案：桥 recent-error 原文优先分类（真因在桥侧），
/// 其次 reqwest 错误链；都分不出时兜底只给类别 + 状态码 + 脱敏
/// 链前 120 字符，不带目标 URL/地址。
fn describe_proxy_probe_error(
  chain_text: &str,
  bridge_error: Option<&str>,
  ctx: &ProbeErrorContext,
) -> String {
  if let Some(bridge) = bridge_error {
    if let Some(reason) = classify_probe_error_text(bridge, ctx, false) {
      return reason;
    }
  }
  if let Some(reason) = classify_probe_error_text(chain_text, ctx, true) {
    return reason;
  }
  let category = if ctx.is_connect {
    if ctx.used_proxy {
      "代理连接失败"
    } else {
      "连接失败"
    }
  } else {
    "请求失败"
  };
  let status = [407u16, 403, 502, 503, 504, 429, 451]
    .into_iter()
    .find(|code| {
      has_http_status_token(chain_text, *code)
        || bridge_error.is_some_and(|b| has_http_status_token(b, *code))
    });
  let snippet = sanitize_probe_error_text(chain_text, ctx.target_host);
  match (status, snippet.is_empty()) {
    (Some(code), false) => format!("{category} (HTTP {code})：{snippet}"),
    (Some(code), true) => format!("{category} (HTTP {code})"),
    (None, false) => format!("{category}：{snippet}"),
    (None, true) => category.to_string(),
  }
}

/// 探测超时档位：手动测试给足慢节点时间；池健康/测速与账号健康
/// 检查是批量后台探测，保持短档不拖轮次。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeProfile {
  Manual,
  Health,
}

impl ProbeProfile {
  fn connect_timeout(self) -> std::time::Duration {
    match self {
      ProbeProfile::Manual => std::time::Duration::from_secs(12),
      ProbeProfile::Health => std::time::Duration::from_secs(4),
    }
  }
  fn total_timeout(self) -> std::time::Duration {
    match self {
      ProbeProfile::Manual => std::time::Duration::from_secs(15),
      ProbeProfile::Health => std::time::Duration::from_secs(6),
    }
  }
}

/// 返回 (client, effective proxy)：effective 是经本地桥后的实际
/// 地址（无代理为 None），错误分类时靠它定位桥端口取 recent-error，
/// is_local 判断则用原始 proxy，两者不能混。
fn build_probe_client(
  proxy_opt: &Option<url::Url>,
  http1_only: bool,
  profile: ProbeProfile,
) -> Result<(reqwest::Client, Option<url::Url>), String> {
  let mut builder = new_reqwest_client_builder()
    .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15")
    .connect_timeout(profile.connect_timeout())
    .timeout(profile.total_timeout())
    .pool_max_idle_per_host(1)
    .redirect(reqwest::redirect::Policy::none());
  if http1_only {
    builder = builder.http1_only();
  }
  let mut effective_opt = None;
  if let Some(proxy_url) = proxy_opt {
    let effective = crate::proxy_bridge::resolve_local_http_proxy(proxy_url)?;
    let proxy = reqwest::Proxy::all(effective.as_str())
      .map_err(|e| format!("构造代理客户端失败: {e}"))?;
    builder = builder.proxy(proxy);
    effective_opt = Some(effective);
  }
  let client = builder
    .build()
    .map_err(|e| format!("初始化测速客户端失败: {e}"))?;
  Ok((client, effective_opt))
}

pub async fn test_account_proxy(
  target_url: &str,
  raw_proxy: &str,
  profile: ProbeProfile,
) -> Result<ProxyTestResult, String> {
  let proxy_opt = parse_account_proxy(raw_proxy)?;
  let parsed_target = url::Url::parse(target_url.trim())
    .map_err(|_| "目标服务入口地址无效".to_string())?;
  let target_host = parsed_target
    .host_str()
    .filter(|h| !h.is_empty())
    .ok_or_else(|| "目标服务缺少主机名".to_string())?
    .to_string();
  let used_proxy = proxy_opt.is_some();


  let (client, effective_opt) = build_probe_client(&proxy_opt, false, profile)?;
  let send_probe = |use_get: bool| {
    if use_get {
      client
        .get(parsed_target.clone())
        .header(reqwest::header::RANGE, "bytes=0-0")
        .send()
    } else {
      client.head(parsed_target.clone()).send()
    }
  };
  // 原始 proxy 与 effective 分开传：is_local 判原始（防池桥把远程
  // 节点误报本地），桥错误按 effective 端口取。
  let probe_ctx = |started: std::time::Instant, effective: Option<url::Url>| ProbeAttemptContext {
    original_proxy: proxy_opt.clone(),
    effective_proxy: effective,
    started,
    profile,
  };

  let mut use_get = false;
  let start = std::time::Instant::now();
  let mut res = send_probe(false).await;
  // Google 等目标会 RST 掉 reqwest 的 HTTP/2 HEAD（浏览器同节点正常）：
  // 自动用 HTTP/1.1 GET 复测，不直接判代理不可用。真断网/鉴权/超时不走此路。
  if let Err(ref err) = res {
    if is_http2_protocol_error(err) {
      let (http1_client, http1_effective) = build_probe_client(&proxy_opt, true, profile)?;
      let target = parsed_target.clone();
      let send_http1 = move |_use_get: bool| {
        http1_client
          .get(target.clone())
          .header(reqwest::header::RANGE, "bytes=0-0")
          .send()
      };
      let retry_start = std::time::Instant::now();
      let retry_res = send_http1(true).await;
      let cold_ms = retry_start.elapsed().as_millis() as u64;
      return finish_two_phase_probe(
        retry_res,
        cold_ms,
        true,
        &send_http1,
        target_host,
        used_proxy,
        Some("HTTP/2 探测被目标站重置，已用 HTTP/1.1 复测"),
        probe_ctx(retry_start, http1_effective),
      )
      .await;
    }
  }
  if let Ok(ref resp) = res {
    let st = resp.status();
    if st == reqwest::StatusCode::METHOD_NOT_ALLOWED
      || st == reqwest::StatusCode::NOT_IMPLEMENTED
    {
      // HEAD 不支持（含 501，别让它落进 5xx 误判）：改 GET 并重新计时。
      use_get = true;
      let retry_start = std::time::Instant::now();
      let retry_res = send_probe(true).await;
      let cold_ms = retry_start.elapsed().as_millis() as u64;
      res = retry_res;
      return finish_two_phase_probe(
        res,
        cold_ms,
        use_get,
        &send_probe,
        target_host,
        used_proxy,
        None,
        probe_ctx(retry_start, effective_opt),
      )
      .await;
    }
  }
  let cold_ms = start.elapsed().as_millis() as u64;
  finish_two_phase_probe(
    res,
    cold_ms,
    use_get,
    &send_probe,
    target_host,
    used_proxy,
    None,
    probe_ctx(start, effective_opt),
  )
  .await
}

struct ProbeAttemptContext {
  original_proxy: Option<url::Url>,
  effective_proxy: Option<url::Url>,
  started: std::time::Instant,
  profile: ProbeProfile,
}

/// 冷/热两阶段（上游 v0.4.1）：冷请求分类不过判不可用；冷过了再发热请求（复用连接），
/// 热也过则 latency_ms = 热延迟；热失败/分类不过退回冷结果，不因第二次抖动判死。
async fn finish_two_phase_probe<F, Fut>(
  cold_res: Result<reqwest::Response, reqwest::Error>,
  cold_ms: u64,
  use_get: bool,
  send_probe: &F,
  target_host: String,
  used_proxy: bool,
  fallback_note: Option<&str>,
  attempt: ProbeAttemptContext,
) -> Result<ProxyTestResult, String>
where
  F: Fn(bool) -> Fut,
  Fut: std::future::Future<Output = Result<reqwest::Response, reqwest::Error>>,
{
  let prefix = if used_proxy { "代理连通" } else { "系统网络连通" };
  let err_prefix = if used_proxy { "代理不可用" } else { "连接失败" };

  let resp = match cold_res {
    Ok(r) => r,
    Err(err) => {
      // 错误分支顺序：桥 recent-error（真因）→ HTTP/2 专项 →
      // describe 分类。桥记录只在真经桥时取：effective 与原始
      // 不同，或 effective 端口本身是桥/池桥监听（池账号手动
      // 测试时原始就是池桥本地地址）。
      let chain_text = collect_error_chain_text(&err);
      let allow_generic = chain_text.to_ascii_lowercase().contains("unsuccessful tunnel")
        || has_http_status_token(&chain_text, 502);
      let bridge_error = attempt.effective_proxy.as_ref().and_then(|effective| {
        let port = effective.port()?;
        let via_bridge = attempt.original_proxy.as_ref() != Some(effective)
          || crate::proxy_bridge::is_bridge_port(port);
        if !via_bridge {
          return None;
        }
        crate::proxy_bridge::take_bridge_error(port, &target_host, attempt.started, allow_generic)
      });
      // 池桥本地地址不是「本地代理软件」：原始是回环但端口是池桥
      // 时，refused 说的是池后节点，不报本地软件未运行。
      let is_local_proxy = is_local_loopback_proxy(&attempt.original_proxy)
        && !attempt
          .effective_proxy
          .as_ref()
          .and_then(|e| e.port())
          .is_some_and(|port| {
            attempt.original_proxy.as_ref() == attempt.effective_proxy.as_ref()
              && crate::proxy_bridge::is_pool_bridge_port(port)
          });
      let reason = if bridge_error.is_none() && is_http2_protocol_error(&err) {
        if fallback_note.is_some() {
          "目标站重置了探测请求（HTTP/2 协议错误，HTTP/1.1 复测仍失败）".to_string()
        } else {
          "目标站重置了探测请求（HTTP/2 协议错误）".to_string()
        }
      } else {
        describe_proxy_probe_error(
          &chain_text,
          bridge_error.as_deref(),
          &ProbeErrorContext {
            is_timeout: err.is_timeout(),
            is_connect: err.is_connect(),
            used_proxy,
            is_local_proxy,
            elapsed_ms: cold_ms,
            connect_timeout_ms: attempt.profile.connect_timeout().as_millis() as u64,
            total_timeout_ms: attempt.profile.total_timeout().as_millis() as u64,
            target_host: &target_host,
          },
        )
      };
      return Ok(ProxyTestResult {
        ok: false,
        latency_ms: cold_ms,
        status_code: None,
        target_host,
        used_proxy,
        message: format!("{err_prefix}（{reason}，耗时 {cold_ms} ms）"),
        exit_ip: None,
        exit_location: None,
          });
    }
  };

  let code = resp.status().as_u16();
  // 排干响应体，连接才能回池给热请求复用（GET 最多读 64KiB）。
  let mut resp = resp;
  if !use_get {
    let _ = resp.bytes().await;
  } else {
    let mut drained = 0usize;
    while drained < 65_536 {
      match resp.chunk().await {
        Ok(Some(chunk)) => drained += chunk.len(),
        _ => break,
      }
    }
  }

  if let Err(reason) = classify_proxy_probe_status(code) {
    return Ok(ProxyTestResult {
      ok: false,
      latency_ms: cold_ms,
      status_code: Some(code),
      target_host,
      used_proxy,
      message: format!("{err_prefix} · {reason}（耗时 {cold_ms} ms）"),
      exit_ip: None,
      exit_location: None,
      });
  }

  let warm_start = std::time::Instant::now();
  let warm_res = send_probe(use_get).await;
  let warm_ms = warm_start.elapsed().as_millis() as u64;

  if let Ok(warm_resp) = warm_res {
    let warm_code = warm_resp.status().as_u16();
    if !use_get {
      let _ = warm_resp.bytes().await;
    } else {
      drop(warm_resp);
    }
    if classify_proxy_probe_status(warm_code).is_ok() {
      let latency_ms = warm_ms.max(1);
      return Ok(ProxyTestResult {
        ok: true,
        latency_ms,
        status_code: Some(warm_code),
        target_host: target_host.clone(),
        used_proxy,
        message: match fallback_note {
          Some(note) => format!(
            "{prefix} · {target_host} · 延迟 {latency_ms}ms（首连 {cold_ms}ms · HTTP {warm_code} · {note}）"
          ),
          None => format!(
            "{prefix} · {target_host} · 延迟 {latency_ms}ms（首连 {cold_ms}ms · HTTP {warm_code}）"
          ),
        },
        exit_ip: None,
        exit_location: None,
          });
    }
  }

  let latency_ms = cold_ms.max(1);
  Ok(ProxyTestResult {
    ok: true,
    latency_ms,
    status_code: Some(code),
    target_host: target_host.clone(),
    used_proxy,
    message: match fallback_note {
      Some(note) => format!("{prefix} · {target_host} · 首连 {latency_ms}ms (HTTP {code} · {note})"),
      None => format!("{prefix} · {target_host} · 首连 {latency_ms}ms (HTTP {code})"),
    },
    exit_ip: None,
    exit_location: None,
  })
}

// 池健康/测速曾经只探明文 HTTP generate_204（gstatic/cp.cloudflare）：
// 本地代理直接应答、规则直连或错误页（分类只挡 403/407/429/451/5xx，
// 400/404 等也算连通）都可能让真坏的节点显示正常，已整段移除。
// 现在统一走 test_account_proxy 的平台 HTTPS 入口探测。

fn validated_exit_ip(raw: &str) -> Option<String> {
  let ip: std::net::IpAddr = raw.trim().parse().ok()?;
  if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
    return None;
  }
  Some(ip.to_string())
}

fn parse_ipinfo_exit(val: &serde_json::Value) -> Option<(String, Option<String>)> {
  let ip = validated_exit_ip(val.get("ip")?.as_str()?)?;
  let country = val.get("country").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
  let city = val.get("city").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
  let loc = match (country.is_empty(), city.is_empty()) {
    (false, false) => Some(format!("{country} · {city}")),
    (false, true) => Some(country.to_string()),
    (true, false) => Some(city.to_string()),
    (true, true) => None,
  };
  Some((ip, loc))
}

fn parse_ipify_exit(val: &serde_json::Value) -> Option<(String, Option<String>)> {
  validated_exit_ip(val.get("ip")?.as_str()?).map(|ip| (ip, None))
}

/// Cloudflare trace：ip= / loc=（国家码，XX 为未知）行。
fn parse_trace_exit(body: &str) -> Option<(String, Option<String>)> {
  let mut ip = None;
  let mut loc = None;
  for line in body.lines() {
    if let Some(v) = line.strip_prefix("ip=") {
      ip = validated_exit_ip(v);
    } else if let Some(v) = line.strip_prefix("loc=") {
      let v = v.trim();
      if !v.is_empty() && v != "XX" {
        loc = Some(v.to_string());
      }
    }
  }
  ip.map(|ip| (ip, loc))
}

/// 出口 IP 三源并发（ipinfo 带位置 / 1.1.1.1 trace 带国家 /
/// ipify 只有 IP）：带位置的先到先胜出；只有无位置结果时等
/// 800ms grace 看带位置的能不能赶上；总 deadline 4 秒封顶。
/// 不做明文 HTTP fallback（旧 ip-api 明文可被中间人伪造出口）。
pub async fn probe_proxy_exit_ip(raw_proxy: &str) -> Option<(String, Option<String>)> {
  let proxy_opt = parse_account_proxy(raw_proxy).ok()?;
  let mut builder = new_reqwest_client_builder()
    .user_agent("curl/8.7.1")
    .connect_timeout(std::time::Duration::from_secs(3))
    .timeout(std::time::Duration::from_millis(3500))
    .redirect(reqwest::redirect::Policy::none());
  if let Some(ref proxy_url) = proxy_opt {
    let effective = crate::proxy_bridge::resolve_local_http_proxy(proxy_url).ok()?;
    let proxy = reqwest::Proxy::all(effective.as_str()).ok()?;
    builder = builder.proxy(proxy);
  }
  let client = builder.build().ok()?;

  let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Option<(String, Option<String>)>>();
  let mut handles = Vec::new();
  for source in 0..3 {
    let client = client.clone();
    let tx = tx.clone();
    handles.push(tokio::spawn(async move {
      let result = match source {
        0 => match client.get("https://ipinfo.io/json").send().await {
          Ok(resp) if resp.status().is_success() => resp
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|v| parse_ipinfo_exit(&v)),
          _ => None,
        },
        1 => match client.get("https://1.1.1.1/cdn-cgi/trace").send().await {
          Ok(resp) if resp.status().is_success() => resp
            .text()
            .await
            .ok()
            .and_then(|body| parse_trace_exit(&body)),
          _ => None,
        },
        _ => match client.get("https://api.ipify.org?format=json").send().await {
          Ok(resp) if resp.status().is_success() => resp
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|v| parse_ipify_exit(&v)),
          _ => None,
        },
      };
      let _ = tx.send(result);
    }));
  }
  drop(tx);

  let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(4);
  let mut pending = 3usize;
  let mut best_no_loc: Option<(String, Option<String>)> = None;
  let mut grace_until: Option<tokio::time::Instant> = None;
  let outcome = loop {
    if pending == 0 {
      break best_no_loc.take();
    }
    let wake = grace_until.map_or(deadline, |g| g.min(deadline));
    match tokio::time::timeout_at(wake, rx.recv()).await {
      Ok(Some(Some((ip, Some(loc))))) => break Some((ip, Some(loc))),
      Ok(Some(Some(no_loc))) => {
        pending -= 1;
        if best_no_loc.is_none() {
          best_no_loc = Some(no_loc);
          grace_until =
            Some(tokio::time::Instant::now() + std::time::Duration::from_millis(800));
        }
      }
      Ok(Some(None)) => pending -= 1,
      Ok(None) => break best_no_loc.take(),
      // grace 或总 deadline 到：用手头无位置结果（可能没有）。
      Err(_) => break best_no_loc.take(),
    }
  };
  for handle in handles {
    handle.abort();
  }
  outcome
}

#[cfg(mobile)]
pub use tauri_plugin_account_session as mobile;

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn classify_proxy_probe_status_rejects_blocked_and_gateway_errors() {
    for code in [200u16, 204, 206, 301, 302, 401, 404] {
      assert!(classify_proxy_probe_status(code).is_ok(), "HTTP {code} 应算连通");
    }
    for code in [403u16, 407, 429, 451, 500, 502, 503, 504] {
      let err = classify_proxy_probe_status(code).expect_err("应判不可用");
      assert!(err.contains(&code.to_string()), "文案须保留状态码: {err}");
    }
  }

  fn probe_ctx<'a>(
    is_timeout: bool,
    used_proxy: bool,
    is_local_proxy: bool,
    elapsed_ms: u64,
  ) -> ProbeErrorContext<'a> {
    ProbeErrorContext {
      is_timeout,
      is_connect: true,
      used_proxy,
      is_local_proxy,
      elapsed_ms,
      connect_timeout_ms: 4_000,
      total_timeout_ms: 6_000,
      target_host: "muse.ai",
    }
  }

  #[test]
  fn describe_proxy_probe_error_classifies_bridge_and_chain() {
    // 桥原文优先：reqwest 只看到 tunnel 502，真因是上游 407。
    let reason = describe_proxy_probe_error(
      "error sending request | unsuccessful tunnel",
      Some("上游 HTTP 代理拒绝 CONNECT: HTTP/1.1 407 Proxy Authentication Required"),
      &probe_ctx(false, true, false, 300),
    );
    assert!(reason.contains("407") && reason.contains("鉴权"), "{reason}");

    // SOCKS 认证、502、503、403（保留无 Cookie 文案）。
    assert!(describe_proxy_probe_error(
      "unsuccessful tunnel",
      Some("SOCKS5 用户名或密码错误"),
      &probe_ctx(false, true, false, 100),
    )
    .contains("SOCKS5"));
    assert!(describe_proxy_probe_error(
      "unsuccessful tunnel",
      Some("上游 HTTP 代理拒绝 CONNECT: HTTP/1.1 502 Bad Gateway"),
      &probe_ctx(false, true, false, 100),
    )
    .contains("502"));
    assert!(describe_proxy_probe_error(
      "status: 503",
      None,
      &probe_ctx(false, true, false, 100),
    )
    .contains("503"));
    let r403 = describe_proxy_probe_error(
      "HTTP/1.1 403 Forbidden",
      None,
      &probe_ctx(false, true, false, 100),
    );
    assert!(r403.contains("403") && r403.contains("无 Cookie"), "{r403}");

    // 超时分连接/响应：耗时落在 connect 档 vs 总档。
    assert!(describe_proxy_probe_error(
      "operation timed out",
      None,
      &probe_ctx(true, true, false, 4_000),
    )
    .contains("连接代理超时"));
    assert!(describe_proxy_probe_error(
      "operation timed out",
      None,
      &probe_ctx(true, true, false, 6_000),
    )
    .contains("等待响应超时"));
    assert!(describe_proxy_probe_error(
      "unsuccessful tunnel",
      Some("上游代理 CONNECT 响应超时"),
      &probe_ctx(true, true, false, 6_000),
    )
    .contains("CONNECT 响应超时"));

    // refused 分本地/远程/无代理（is_local 判原始 proxy）。
    let refused = "连接代理服务器失败: Connection refused (os error 10061)";
    assert!(describe_proxy_probe_error(
      "unsuccessful tunnel",
      Some(refused),
      &probe_ctx(false, true, true, 50),
    )
    .contains("本地代理"));
    assert!(describe_proxy_probe_error(
      "unsuccessful tunnel",
      Some(refused),
      &probe_ctx(false, true, false, 50),
    )
    .contains("远程代理"));
    assert!(describe_proxy_probe_error(
      "Connection refused (os error 10061)",
      None,
      &probe_ctx(false, false, false, 50),
    )
    .contains("目标服务器拒绝"));

    // DNS、证书 vs TLS、tunnel、reset 立即断开、unreachable。
    assert!(describe_proxy_probe_error(
      "failed to lookup address information",
      None,
      &probe_ctx(false, true, false, 100),
    )
    .contains("DNS"));
    assert!(describe_proxy_probe_error(
      "invalid peer certificate: UnknownIssuer",
      None,
      &probe_ctx(false, true, false, 100),
    )
    .contains("证书"));
    assert!(describe_proxy_probe_error(
      "tls handshake failure",
      None,
      &probe_ctx(false, true, false, 100),
    )
    .contains("TLS 握手"));
    assert!(describe_proxy_probe_error(
      "unsuccessful tunnel",
      None,
      &probe_ctx(false, true, false, 100),
    )
    .contains("隧道"));
    assert!(describe_proxy_probe_error(
      "connection reset by peer (os error 10054)",
      None,
      &probe_ctx(false, true, false, 12),
    )
    .contains("立即断开"));
    assert!(describe_proxy_probe_error(
      "connection reset by peer (os error 10054)",
      None,
      &probe_ctx(false, true, false, 900),
    )
    .contains("被重置"));
    assert!(describe_proxy_probe_error(
      "Network is unreachable (os error 10051)",
      None,
      &probe_ctx(false, true, false, 100),
    )
    .contains("不可达"));

    // 兜底脱敏：不带目标 URL/主机/IP，只类别 + 残片。
    let fallback = describe_proxy_probe_error(
      "error sending request for url (https://muse.ai/) via 203.0.113.7:7890 user:pass@host weird failure",
      None,
      &probe_ctx(false, true, false, 100),
    );
    assert!(!fallback.contains("muse.ai"), "{fallback}");
    assert!(!fallback.contains("203.0.113.7"), "{fallback}");
    assert!(!fallback.contains("pass"), "{fallback}");
    assert!(fallback.contains("代理连接失败"), "{fallback}");
  }

  #[test]
  fn http_status_token_and_local_loopback_detection() {
    assert!(has_http_status_token("HTTP/1.1 407 Proxy Authentication", 407));
    assert!(has_http_status_token("status: 502", 502));
    assert!(has_http_status_token("(503)", 503));
    assert!(!has_http_status_token("127.0.0.1:4070", 407));
    assert!(!has_http_status_token("10.0.0.407", 407));
    assert!(!has_http_status_token("port 1407", 407));

    let local = url::Url::parse("socks5://127.0.0.1:1080").unwrap();
    assert!(is_local_loopback_proxy(&Some(local)));
    let local6 = url::Url::parse("http://[::1]:7890").unwrap();
    assert!(is_local_loopback_proxy(&Some(local6)));
    let named = url::Url::parse("http://localhost:7890").unwrap();
    assert!(is_local_loopback_proxy(&Some(named)));
    let remote = url::Url::parse("socks5://203.0.113.7:1080").unwrap();
    assert!(!is_local_loopback_proxy(&Some(remote)));
    assert!(!is_local_loopback_proxy(&None));
  }

  #[test]
  fn exit_ip_source_parsing_validates_ip() {
    let ipinfo = serde_json::json!({"ip": "203.0.113.7", "country": "US", "city": "Ashburn"});
    assert_eq!(
      parse_ipinfo_exit(&ipinfo),
      Some(("203.0.113.7".to_string(), Some("US · Ashburn".to_string())))
    );
    assert_eq!(
      parse_ipify_exit(&serde_json::json!({"ip": "2001:db8::1"})),
      Some(("2001:db8::1".to_string(), None))
    );
    assert_eq!(
      parse_trace_exit("fl=1\nip=203.0.113.9\nloc=JP\n"),
      Some(("203.0.113.9".to_string(), Some("JP".to_string())))
    );
    assert_eq!(
      parse_trace_exit("ip=203.0.113.9\nloc=XX\n"),
      Some(("203.0.113.9".to_string(), None))
    );
    // 伪造/无效值不采用。
    assert!(parse_ipify_exit(&serde_json::json!({"ip": "not-an-ip"})).is_none());
    assert!(parse_ipify_exit(&serde_json::json!({"ip": "127.0.0.1"})).is_none());
    assert!(parse_trace_exit("loc=US\n").is_none());
  }

  #[test]
  fn parse_and_format_account_proxy_rules() {
    assert_eq!(parse_account_proxy("   "), Ok(None));

    if !SUPPORTS_ACCOUNT_PROXY {
      assert!(parse_account_proxy("http://127.0.0.1:7890").is_err());
      return;
    }

    let ipv4 = parse_account_proxy("  HTTP://127.0.0.1:7890/ ").unwrap().unwrap();
    assert_eq!(format_account_proxy(&ipv4), "http://127.0.0.1:7890");

    let ipv6 = parse_account_proxy("http://[::1]:10808").unwrap().unwrap();
    assert_eq!(format_account_proxy(&ipv6), "http://[::1]:10808");

    let domain = parse_account_proxy("http://proxy_1.example-host.local:80").unwrap().unwrap();
    assert_eq!(format_account_proxy(&domain), "http://proxy_1.example-host.local:80");

    let socks = parse_account_proxy("socks5://127.0.0.1:1080").unwrap().unwrap();
    assert_eq!(format_account_proxy(&socks), "socks5://127.0.0.1:1080");

    let socks_auth = parse_account_proxy("socks5h://alice:p%40ss@127.0.0.1:1080").unwrap().unwrap();
    assert_eq!(format_account_proxy(&socks_auth), "socks5://alice:p%40ss@127.0.0.1:1080");

    let http_auth = parse_account_proxy("http://user:pass@127.0.0.1:7890").unwrap().unwrap();
    assert_eq!(format_account_proxy(&http_auth), "http://user:pass@127.0.0.1:7890");

    let resin_tpl = parse_account_proxy("http://{account}:tok@127.0.0.1:2260").unwrap().unwrap();
    let formatted_tpl = format_account_proxy(&resin_tpl);
    assert_eq!(formatted_tpl, "http://{account}:tok@127.0.0.1:2260");
    assert_eq!(
      resolve_proxy_url_template(&formatted_tpl, "muse", "550e8400-e29b-41d4-a716-446655440000", Some("主力号 A")),
      "http://muse.550e8400:tok@127.0.0.1:2260"
    );
    assert_eq!(
      resolve_proxy_url_template(
        "socks5://{provider}.{short_uuid}:tok@127.0.0.1:2260",
        "hark",
        "1234abcd-0000-0000-0000-000000000000",
        Some("test_01"),
      ),
      "socks5://hark.1234abcd:tok@127.0.0.1:2260"
    );

    for invalid in [
      "http://127.0.0.1",
      "http://127.0.0.1/",
      "http://127.0.0.1:",
      "http://[::1]",
      "http://[::1]/",
      "http://127.0.0.1:0",
      "https://127.0.0.1:7890",
      "http://127.0.0.1:7890/path",
      "http://127.0.0.1:7890?a=1",
      "http://127.0.0.1:7890#frag",
      "http://127.0.0.1: 7890",
      "http://proxy!bad.local:7890",
    ] {
      assert!(parse_account_proxy(invalid).is_err(), "expected error for {invalid}");
    }
  }

  #[cfg(target_os = "macos")]
  #[test]
  fn macos_http_connect_proxy_and_nav_error_filter() {
    for raw in [
      "http://127.0.0.1:7890",
      "http://[::1]:10808",
      "http://proxy.internal:80",
    ] {
      let url = parse_account_proxy(raw).unwrap().unwrap();
      assert!(create_http_connect_proxy(&url).is_ok(), "failed for {raw}");
    }

    assert!(!should_fail_macos_navigation("NSURLErrorDomain", -999));
    assert!(!should_fail_macos_navigation("WebKitErrorDomain", 102));
    assert!(should_fail_macos_navigation("NSURLErrorDomain", -1004));
    assert!(should_fail_macos_navigation("NSURLErrorDomain", -1012));
    assert!(should_fail_macos_navigation("NSPOSIXErrorDomain", 61));
    assert!(should_fail_macos_navigation("WebKitErrorDomain", 101));
  }

  #[cfg(windows)]
  #[test]
  fn windows_proxy_args_and_error_matching() {
    let url80 = parse_account_proxy("http://proxy.local:80").unwrap().unwrap();
    let args80 = windows_proxy_browser_args(&url80);
    assert!(args80.contains("--proxy-server=http://proxy.local:80"));
    assert!(args80.contains("--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection"));
    assert!(args80.contains("--autoplay-policy=no-user-gesture-required"));
    for arg in [
      "--disable-background-timer-throttling",
      "--disable-renderer-backgrounding",
      "--disable-backgrounding-occluded-windows",
    ] {
      assert!(args80.contains(arg), "missing {arg}");
      assert!(WINDOWS_ACCOUNT_BROWSER_ARGS.contains(arg), "missing {arg}");
    }
    assert!(!WINDOWS_ACCOUNT_BROWSER_ARGS.contains("--proxy-server"));

    let ipv6 = parse_account_proxy("http://[::1]:7890").unwrap().unwrap();
    assert!(windows_proxy_browser_args(&ipv6).contains("--proxy-server=http://[::1]:7890"));

    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_STATE};
    let in_use_err = tauri::Error::Runtime(tauri_runtime::Error::CreateWebview(Box::new(
      wry::Error::WebView2Error(webview2_com::Error::from(ERROR_INVALID_STATE.to_hresult())),
    )));
    assert!(windows_webview_options_in_use(&in_use_err));

    let other_err = tauri::Error::Runtime(tauri_runtime::Error::CreateWebview(Box::new(
      wry::Error::WebView2Error(webview2_com::Error::from(ERROR_ACCESS_DENIED.to_hresult())),
    )));
    assert!(!windows_webview_options_in_use(&other_err));
  }

  #[test]
  fn summarize_cookie_expiry_prioritizes_auth_cookies_and_ignores_noise() {
    let now = 1_700_000_000_000;

    // 1. Filters expired and noise cookies; picks max among httpOnly+auth tier.
    let cookies = vec![
      CookieMeta {
        name: "_ga".to_string(),
        http_only: false,
        session_only: false,
        expires_at_ms: Some(now + 100_000_000),
      },
      CookieMeta {
        name: "cf_clearance".to_string(),
        http_only: true,
        session_only: false,
        expires_at_ms: Some(now + 90_000_000),
      },
      CookieMeta {
        name: "expired_session".to_string(),
        http_only: true,
        session_only: false,
        expires_at_ms: Some(now - 1_000),
      },
      CookieMeta {
        name: "access_token".to_string(),
        http_only: true,
        session_only: false,
        expires_at_ms: Some(now + 3_600_000),
      },
      CookieMeta {
        name: "refresh_token".to_string(),
        http_only: true,
        session_only: false,
        expires_at_ms: Some(now + 30 * 86_400_000),
      },
      CookieMeta {
        name: "ui_state".to_string(),
        http_only: false,
        session_only: false,
        expires_at_ms: Some(now + 365 * 86_400_000),
      },
    ];
    assert_eq!(
      summarize_cookie_expiry(&cookies, now),
      CookieExpirySummary {
        expires_at_ms: Some(now + 30 * 86_400_000),
        session_only: false,
      }
    );

    // 2. Falls back to auth without httpOnly before non-auth httpOnly.
    let auth_non_httponly = vec![
      CookieMeta {
        name: "opaque_pref".to_string(),
        http_only: true,
        session_only: false,
        expires_at_ms: Some(now + 10 * 86_400_000),
      },
      CookieMeta {
        name: "c_user".to_string(),
        http_only: false,
        session_only: false,
        expires_at_ms: Some(now + 90 * 86_400_000),
      },
    ];
    assert_eq!(
      summarize_cookie_expiry(&auth_non_httponly, now),
      CookieExpirySummary {
        expires_at_ms: Some(now + 90 * 86_400_000),
        session_only: false,
      }
    );

    // 3. Session-only auth cookies report session_only = true.
    let session_only = vec![
      CookieMeta {
        name: "__Host-next-auth.csrf-token".to_string(),
        http_only: true,
        session_only: false,
        expires_at_ms: Some(now + 86_400_000),
      },
      CookieMeta {
        name: "JSESSIONID".to_string(),
        http_only: true,
        session_only: true,
        expires_at_ms: None,
      },
    ];
    assert_eq!(
      summarize_cookie_expiry(&session_only, now),
      CookieExpirySummary {
        expires_at_ms: None,
        session_only: true,
      }
    );

    // 4. Noise-only returns empty summary.
    let noise_only = vec![CookieMeta {
      name: "__cf_bm".to_string(),
      http_only: true,
      session_only: false,
      expires_at_ms: Some(now + 1_800_000),
    }];
    assert_eq!(
      summarize_cookie_expiry(&noise_only, now),
      CookieExpirySummary::default()
    );
  }

  #[test]
  fn parse_imported_cookies_supports_json_header_netscape_and_filters_domains() {
    let allowed = vec!["muse.ai".to_string(), "meta.com".to_string()];
    let now = 1_700_000_000i64;

    assert!(parse_imported_cookies("   ", "muse.ai", &allowed, now).is_err());

    // 1. JSON array with __Host- normalization, expired skip, and unrelated domain skip
    let json_raw = r#"[
      {"name":"__Host-sess","value":"tok1","domain":".muse.ai","path":"/app","secure":false,"httpOnly":true,"sameSite":"lax","expirationDate":1700086400},
      {"name":"expired_ck","value":"dead","domain":"muse.ai","expirationDate":1699999999},
      {"name":"other_site","value":"bad","domain":"google.com","expirationDate":1700086400}
    ]"#;
    let parsed_json = parse_imported_cookies(json_raw, "muse.ai", &allowed, now).unwrap();
    assert_eq!(parsed_json.len(), 1);
    assert_eq!(parsed_json[0].name, "__Host-sess");
    assert_eq!(parsed_json[0].domain, "muse.ai");
    assert_eq!(parsed_json[0].path, "/");
    assert!(parsed_json[0].secure);
    assert!(parsed_json[0].http_only);
    assert_eq!(parsed_json[0].same_site.as_deref(), Some("lax"));
    assert_eq!(parsed_json[0].max_age_secs, Some(86_400));
    let header_line = imported_cookie_to_set_cookie_header(&parsed_json[0]);
    assert!(header_line.starts_with("__Host-sess=tok1; Path=/"));
    assert!(!header_line.contains("Domain="));

    // 2. HTTP Cookie header string
    let hdr = "Cookie: hatch_sess=abc==; pref=dark";
    let parsed_hdr = parse_imported_cookies(hdr, "muse.ai", &allowed, now).unwrap();
    assert_eq!(parsed_hdr.len(), 2);
    assert_eq!(parsed_hdr[0].name, "hatch_sess");
    assert_eq!(parsed_hdr[0].value, "abc==");
    assert_eq!(parsed_hdr[1].name, "pref");
    assert_eq!(parsed_hdr[1].value, "dark");

    // 3. Netscape cookies.txt (including #HttpOnly_ prefix)
    let netscape = format!(
      "# Netscape HTTP Cookie File\n#HttpOnly_.muse.ai\tTRUE\t/\tTRUE\t{}\thatch_sess\tval123\n.google.com\tTRUE\t/\tTRUE\t{}\tNID\tignored\n",
      now + 3600,
      now + 3600
    );
    let parsed_net = parse_imported_cookies(&netscape, "muse.ai", &allowed, now).unwrap();
    assert_eq!(parsed_net.len(), 1);
    assert_eq!(parsed_net[0].name, "hatch_sess");
    assert_eq!(parsed_net[0].value, "val123");
    assert!(parsed_net[0].http_only);

    // 4. All filtered out -> explicit error
    assert!(parse_imported_cookies(
      r#"[{"name":"SID","value":"x","domain":"google.com"}]"#,
      "muse.ai",
      &allowed,
      now
    )
    .is_err());

    #[cfg(desktop)]
    {
      let tauri_ck = imported_cookie_to_tauri(&parsed_json[0]).unwrap();
      assert_eq!(tauri_ck.name(), "__Host-sess");
      assert_eq!(tauri_ck.value(), "tok1");
    }
  }

  #[test]
  fn extract_identity_hint_from_cookies_handles_urlencoded_jwt_and_filters_noise() {
    let mk = |name: &str, value: &str| ImportedCookieSpec {
      name: name.to_string(),
      value: value.to_string(),
      domain: "muse.ai".to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: Some("lax".to_string()),
      max_age_secs: Some(3600),
    };

    assert_eq!(
      extract_identity_hint_from_cookies(&[
        mk("sys", "noreply%40muse.ai"),
        mk("login_hint", "User.Name%40Gmail.com"),
      ]),
      Some("user.name@gmail.com".to_string())
    );

    // Base64URL JWT payload {"email":"alice@example.org","sub":"123"} -> eyJlbWFpbCI6ImFsaWNlQGV4YW1wbGUub3JnIiwic3ViIjoiMTIzIn0
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJlbWFpbCI6ImFsaWNlQGV4YW1wbGUub3JnIiwic3ViIjoiMTIzIn0.sig";
    assert_eq!(
      extract_identity_hint_from_cookies(&[mk("id_token", jwt)]),
      Some("alice@example.org".to_string())
    );

    // System / placeholder emails only -> None
    assert_eq!(
      extract_identity_hint_from_cookies(&[
        mk("a", "support@muse.ai"),
        mk("b", "test@example.com"),
      ]),
      None
    );
  }

  #[cfg(desktop)]
  #[test]
  fn parse_hark_callback_request_supports_get_post_and_options() {
    let (pre, _) = parse_hark_callback_request("OPTIONS / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
    assert!(pre);

    let (pre2, p_get) = parse_hark_callback_request(
      "GET /callback?code=c_123&nonce=pkce.abc&region=us HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )
    .unwrap();
    assert!(!pre2);
    assert_eq!(p_get.code.as_deref(), Some("c_123"));
    assert_eq!(p_get.nonce.as_deref(), Some("pkce.abc"));
    assert_eq!(p_get.region.as_deref(), Some("us"));

    let (pre3, p_post) = parse_hark_callback_request(
      "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\r\n{\"code\":\"c_456\",\"nonce\":\"pkce.def\",\"hark_region\":\"eu\"}",
    )
    .unwrap();
    assert!(!pre3);
    assert_eq!(p_post.code.as_deref(), Some("c_456"));
    assert_eq!(p_post.nonce.as_deref(), Some("pkce.def"));
    assert_eq!(p_post.region.as_deref(), Some("eu"));
  }
  #[test]
  fn parse_imported_cookies_scope_expiry_and_netscape_edges() {
    let allowed = vec!["muse.ai".to_string()];
    let now = 1_700_000_000i64;
    // hostOnly 标注压过前导点；expirationDate=0/负数是会话不丢弃；
    // SameSite=None/no_restriction 强制 Secure。
    let parsed = parse_imported_cookies(
      r#"[
        {"name":"a","value":"1","domain":".muse.ai","hostOnly":true,"expirationDate":0},
        {"name":"b","value":"2","domain":"muse.ai","hostOnly":false,"expirationDate":-5},
        {"name":"c","value":"3","domain":"muse.ai","secure":false,"sameSite":"no_restriction","expirationDate":1700086400},
        {"name":"d","value":"4","domain":".muse.ai","expirationDate":1700086400}
      ]"#,
      "muse.ai",
      &allowed,
      now,
    )
    .unwrap();
    assert_eq!(parsed[0].domain, "muse.ai");
    assert_eq!(parsed[0].max_age_secs, None);
    assert_eq!(parsed[1].domain, ".muse.ai");
    assert_eq!(parsed[1].max_age_secs, None);
    assert_eq!(parsed[2].same_site.as_deref(), Some("none"));
    assert!(parsed[2].secure);
    assert_eq!(parsed[3].domain, ".muse.ai");

    // Netscape：前导空格、空值行尾 tab（最后一行也算）、FALSE 去点。
    let netscape = format!(
      "  .muse.ai\tFALSE\t/\tTRUE\t{}\ta\t1\n.muse.ai\tTRUE\t/\tTRUE\t{}\tempty\t",
      now + 3600,
      now + 3600
    );
    let parsed = parse_imported_cookies(&netscape, "muse.ai", &allowed, now).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].domain, "muse.ai");
    assert_eq!(parsed[1].name, "empty");
    assert_eq!(parsed[1].value, "");
    assert_eq!(parsed[1].domain, ".muse.ai");

    // 中文开头不 panic（旧字节切片 s[..7] 会炸），有效段照常解析。
    let parsed = parse_imported_cookies("备注说明文字; sess=abc", "muse.ai", &allowed, now).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].name, "sess");
  }

  #[test]
  fn verify_written_cookie_specs_catches_missing_and_mismatch() {
    let spec = |name: &str, value: &str| ImportedCookieSpec {
      name: name.to_string(),
      value: value.to_string(),
      domain: "muse.ai".to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: Some("lax".to_string()),
      max_age_secs: Some(3600),
    };
    let expected = vec![spec("a", "1"), spec("b", "2")];
    let mut written = expected.clone();
    written[0].max_age_secs = Some(3590); // 读写间隔内
    assert!(verify_written_cookie_specs(&expected, &written).is_ok());
    // 缺失
    let err = verify_written_cookie_specs(&expected, &written[..1]).unwrap_err();
    assert!(err.contains("缺失 1"), "{err}");
    assert!(!err.contains('2') || err.contains("不一致 0"), "错误不带值: {err}");
    // 作用域不同算缺失，不拿 domain 份冒充 host-only
    let mut wrong_scope = written.clone();
    wrong_scope[1].domain = ".muse.ai".to_string();
    assert!(verify_written_cookie_specs(&expected, &wrong_scope)
      .unwrap_err()
      .contains("缺失 1"));
    // 值/属性/过期不一致
    for mutate in [
      (|w: &mut Vec<ImportedCookieSpec>| w[0].value = "x".to_string()) as fn(&mut Vec<ImportedCookieSpec>),
      |w| w[0].http_only = false,
      |w| w[0].same_site = Some("strict".to_string()),
      |w| w[0].max_age_secs = Some(60),
      |w| w[0].max_age_secs = None,
    ] {
      let mut w = written.clone();
      mutate(&mut w);
      assert!(verify_written_cookie_specs(&expected, &w)
        .unwrap_err()
        .contains("不一致 1"));
    }
    // 写入前规范化
    let mut raw = spec("a", "1");
    raw.domain = " .MUSE.AI ".to_string();
    raw.path = String::new();
    raw.secure = false;
    raw.same_site = Some("no_restriction".to_string());
    let normalized = normalize_cookie_specs_for_write(&[raw]);
    assert_eq!(normalized[0].domain, ".muse.ai");
    assert_eq!(normalized[0].path, "/");
    assert!(normalized[0].secure);
    assert_eq!(normalized[0].same_site.as_deref(), Some("none"));
  }
}
