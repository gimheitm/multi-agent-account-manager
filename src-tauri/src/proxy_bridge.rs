use base64::Engine as _;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEADER_BYTES: usize = 32 * 1024;

const MAX_BRIDGE_ENTRIES: usize = 48;

struct BridgeEntry {
  local_url: url::Url,
  shutdown: Option<tokio::sync::oneshot::Sender<()>>,
  last_used_ms: Arc<AtomicU64>,
  alive: Arc<AtomicBool>,
}

/// accept 的瞬时错误：连接在被接走前就断了、或系统资源一时吃紧，
/// 监听本身没坏——旧实现一错就退出任务，缓存却留着死端口，之后
/// 每次 resolve 都把死端口发出去。上游的资源类错误码是 Unix 的
/// （EMFILE 24 / ENFILE 23 / ENOBUFS 55 / ENOMEM 12），Windows 上
/// 根本不会出现；这里按 WSA 码适配：WSAEMFILE 10024（套接字太多）、
/// WSAENOBUFS 10055（缓冲区不足）。WouldBlock/Interrupted/
/// ConnectionAborted/ConnectionReset/TimedOut 在 Windows 上分别由
/// WSAEWOULDBLOCK 10035 / WSAEINTR 10004 / WSAECONNABORTED 10053 /
/// WSAECONNRESET 10054 / WSAETIMEDOUT 10060 映射，ErrorKind 已覆盖。
fn is_transient_accept_error(err: &std::io::Error) -> bool {
  matches!(
    err.kind(),
    std::io::ErrorKind::WouldBlock
      | std::io::ErrorKind::Interrupted
      | std::io::ErrorKind::ConnectionAborted
      | std::io::ErrorKind::ConnectionReset
      | std::io::ErrorKind::TimedOut
      | std::io::ErrorKind::OutOfMemory
  ) || matches!(err.raw_os_error(), Some(10_024 | 10_055))
}

/// 连续瞬时错误重试上限：成功一次清零；连错到上限说明不是瞬时
/// 问题，退出任务并置 alive=false，下次 resolve 删缓存重建。
const MAX_CONSECUTIVE_ACCEPT_ERRS: u32 = 32;

static BRIDGE_MAP: OnceLock<Mutex<HashMap<String, BridgeEntry>>> = OnceLock::new();

trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> ProxyStream for S {}

/// 账号本地路由：排他分配的恰一个节点。失败即 502，永不试别人节点、
/// 永不直连；健康/冷却在 manager 层持久化，日常 resolve 不重置它。
#[derive(Debug, Clone)]
pub struct PoolRouteState {
  pub pool_id: String,
  pub upstream: url::Url,
}

struct PoolListenerEntry {
  local_url: url::Url,
  state: Arc<RwLock<PoolRouteState>>,
  shutdown: Option<tokio::sync::oneshot::Sender<()>>,
  alive: Arc<AtomicBool>,
}
static POOL_ACCOUNT_MAP: OnceLock<Mutex<HashMap<String, PoolListenerEntry>>> = OnceLock::new();

/// 页面状态观测的隧道上下文：只有池路由拿得到账号；非池桥（带账密
/// http / socks 的本地转发）与直连没有账号归属，是日志盲区。
struct TunnelObs {
  acct: String,
  host: &'static str,
  req: &'static str,
}

/// 上游指纹前缀（与代理池节点指纹同源），绝不记代理 URL / 凭据。
fn upstream_fp(upstream: &url::Url) -> String {
  crate::proxy_pool::manual_fingerprint(upstream.as_str())[..8].to_string()
}

fn log_upstream_changed(acct: &Option<String>, old: &url::Url, new: &url::Url) {
  if let Some(acct) = acct {
    if old != new {
      crate::page_obs::record_acct(
        acct,
        None,
        "bridge",
        "upstream_changed",
        serde_json::json!({ "from_fp": upstream_fp(old), "to_fp": upstream_fp(new) }),
      );
    }
  }
}

/// 连接失败原文可能带上游状态行 / 地址，只压成错误类别。
fn classify_bridge_error(err: &str) -> &'static str {
  let s = err.to_ascii_lowercase();
  if s.contains("超时") || s.contains("timeout") || s.contains("timed out") {
    "timeout"
  } else if s.contains("socks5") {
    "socks"
  } else if s.contains("certificate") || s.contains("tls") || s.contains("ssl") {
    "tls"
  } else if s.contains("拒绝 connect") || s.contains("状态码") {
    "rejected"
  } else if s.contains("refused") || s.contains("10061") {
    "refused"
  } else if s.contains("dns")
    || s.contains("lookup")
    || s.contains("11001")
    || s.contains("name or service")
    || s.contains("no such host")
  {
    "dns"
  } else if s.contains("reset") || s.contains("10054") {
    "reset"
  } else {
    "other"
  }
}

pub fn resolve_pool_http_proxy(
  account_key: &str,
  pool_id: &str,
  upstream: url::Url,
) -> Result<url::Url, String> {
  let map = POOL_ACCOUNT_MAP.get_or_init(|| Mutex::new(HashMap::new()));
  let mut guard = map.lock().map_err(|_| "代理池路由锁异常".to_string())?;
  let obs_acct = crate::page_obs::acct_for_route_key(account_key);
  if guard
    .get(account_key)
    .is_some_and(|entry| !entry.alive.load(Ordering::Acquire))
  {
    // 监听任务已退出：删死缓存，下面重建新端口。已打开的 WebView2
    // 仍绑着旧端口（代理在建页时定死），要等它重开/重载才走新桥；
    // 这里不硬刷任何页面。
    guard.remove(account_key);
  }
  if let Some(entry) = guard.get(account_key) {
    let url_clone = entry.local_url.clone();
    let pid = pool_id.to_string();
    match entry.state.try_write() {
      Ok(mut w) => {
        log_upstream_changed(&obs_acct, &w.upstream, &upstream);
        w.pool_id = pid;
        w.upstream = upstream;
      }
      Err(_) => {
        let state_clone = Arc::clone(&entry.state);
        tauri::async_runtime::spawn(async move {
          let mut w = state_clone.write().await;
          log_upstream_changed(&obs_acct, &w.upstream, &upstream);
          w.pool_id = pid;
          w.upstream = upstream;
        });
      }
    }
    return Ok(url_clone);
  }

  let std_listener = std::net::TcpListener::bind("127.0.0.1:0")
    .map_err(|e| format!("启动代理池本地路由失败: {e}"))?;
  std_listener
    .set_nonblocking(true)
    .map_err(|e| format!("配置代理池监听失败: {e}"))?;
  let local_addr = std_listener
    .local_addr()
    .map_err(|e| format!("获取代理池端口失败: {e}"))?;
  let local_url = url::Url::parse(&format!("http://127.0.0.1:{}", local_addr.port()))
    .map_err(|e| format!("生成代理池地址失败: {e}"))?;

  if let Some(acct) = &obs_acct {
    crate::page_obs::record_acct(
      acct,
      None,
      "bridge",
      "route_created",
      serde_json::json!({ "fp": upstream_fp(&upstream) }),
    );
  }
  let state_arc = Arc::new(RwLock::new(PoolRouteState {
    pool_id: pool_id.to_string(),
    upstream,
  }));
  let state_for_task = Arc::clone(&state_arc);
  let route_key_for_task: Arc<str> = Arc::from(account_key);
  let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
  let alive = Arc::new(AtomicBool::new(true));
  let alive_for_task = Arc::clone(&alive);
  tauri::async_runtime::spawn(async move {
    let Ok(listener) = TcpListener::from_std(std_listener) else {
      alive_for_task.store(false, Ordering::Release);
      return;
    };
    let mut consecutive_errs: u32 = 0;
    loop {
      tokio::select! {
        _ = &mut shutdown_rx => break,
        accepted = listener.accept() => {
          match accepted {
            Ok((stream, _)) => {
              consecutive_errs = 0;
              let st = Arc::clone(&state_for_task);
              let route_key = Arc::clone(&route_key_for_task);
              tauri::async_runtime::spawn(async move {
                let _ = handle_pool_client(stream, st, route_key).await;
              });
            }
            Err(err)
              if is_transient_accept_error(&err)
                && consecutive_errs < MAX_CONSECUTIVE_ACCEPT_ERRS =>
            {
              consecutive_errs += 1;
              tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(_) => break,
          }
        }
      }
    }
    alive_for_task.store(false, Ordering::Release);
  });

  guard.insert(
    account_key.to_string(),
    PoolListenerEntry {
      local_url: local_url.clone(),
      state: state_arc,
      shutdown: Some(shutdown_tx),
      alive,
    },
  );
  Ok(local_url)
}

/// 解绑/删池/删账号时回收账号本地监听，旧端口不再能借道旧节点。
pub fn remove_account_route(account_key: &str) {
  if let Some(map) = POOL_ACCOUNT_MAP.get() {
    if let Ok(mut guard) = map.lock() {
      if let Some(mut entry) = guard.remove(account_key) {
        if let Some(acct) = crate::page_obs::acct_for_route_key(account_key) {
          crate::page_obs::record_acct(
            &acct,
            None,
            "bridge",
            "route_removed",
            serde_json::json!({}),
          );
        }
        if let Some(tx) = entry.shutdown.take() {
          let _ = tx.send(());
        }
      }
    }
  }
}

pub async fn connect_proxied_tcp(
  proxy_url: Option<&url::Url>,
  target_host: &str,
  target_port: u16,
) -> Result<TcpStream, String> {
  let clean_host = target_host.trim_matches(['[', ']']);
  let Some(upstream) = proxy_url else {
    let addr = format!("{clean_host}:{target_port}");
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
      .await
      .map_err(|_| "直连目标主机超时".to_string())?
      .map_err(|e| format!("直连目标主机失败: {e}"))?;
    let _ = stream.set_nodelay(true);
    return Ok(stream);
  };

  let effective = resolve_local_http_proxy(upstream)?;
  let mut stream = connect_upstream_tcp(&effective).await?;
  let authority = authority_host_port(clean_host, target_port);
  let connect_req =
    format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
  stream
    .write_all(connect_req.as_bytes())
    .await
    .map_err(|e| format!("发送代理 CONNECT 失败: {e}"))?;
  let (resp_buf, resp_end) = read_http_head(&mut stream).await?;
  let status_line = std::str::from_utf8(&resp_buf[..resp_end])
    .unwrap_or_default()
    .lines()
    .next()
    .unwrap_or_default();
  let code = status_line
    .split_whitespace()
    .nth(1)
    .and_then(|s| s.parse::<u16>().ok())
    .unwrap_or(0);
  if !(200..300).contains(&code) {
    return Err(format!("代理拒绝 WebSocket CONNECT: {status_line}"));
  }
  Ok(stream)
}

fn needs_local_bridge(proxy: &url::Url) -> bool {
  match proxy.scheme() {
    "http" => !proxy.username().is_empty() || proxy.password().is_some(),
    "https" | "socks5" | "socks5h" => true,
    _ => false,
  }
}

pub fn resolve_local_http_proxy(upstream: &url::Url) -> Result<url::Url, String> {
  if !needs_local_bridge(upstream) {
    return Ok(upstream.clone());
  }

  let key = upstream.as_str().to_string();
  let map = BRIDGE_MAP.get_or_init(|| Mutex::new(HashMap::new()));
  let mut guard = map.lock().map_err(|_| "代理桥接缓存锁异常".to_string())?;
  if guard
    .get(&key)
    .is_some_and(|existing| !existing.alive.load(Ordering::Acquire))
  {
    // 同池路由：死桥删缓存重建；已打开页仍绑旧端口，重开才换新。
    guard.remove(&key);
  }
  if let Some(existing) = guard.get(&key) {
    existing
      .last_used_ms
      .store(crate::storage::now_ms(), Ordering::Relaxed);
    return Ok(existing.local_url.clone());
  }
  // LRU 上限：超限淘汰最久未用的桥并关监听（已建隧道不受影响）。
  while guard.len() >= MAX_BRIDGE_ENTRIES {
    let Some(victim) = guard
      .iter()
      .min_by_key(|(_, e)| e.last_used_ms.load(Ordering::Relaxed))
      .map(|(k, _)| k.clone())
    else {
      break;
    };
    if let Some(mut entry) = guard.remove(&victim) {
      if let Some(tx) = entry.shutdown.take() {
        let _ = tx.send(());
      }
    }
  }

  let std_listener = std::net::TcpListener::bind("127.0.0.1:0")
    .map_err(|e| format!("启动本地代理转发失败: {e}"))?;
  std_listener
    .set_nonblocking(true)
    .map_err(|e| format!("配置本地代理监听失败: {e}"))?;
  let local_addr = std_listener
    .local_addr()
    .map_err(|e| format!("获取本地代理端口失败: {e}"))?;
  let local_url = url::Url::parse(&format!("http://127.0.0.1:{}", local_addr.port()))
    .map_err(|e| format!("生成本地代理地址失败: {e}"))?;

  let upstream_owned = upstream.clone();
  let last_used_ms = Arc::new(AtomicU64::new(crate::storage::now_ms()));
  let last_used_task = Arc::clone(&last_used_ms);
  let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
  let alive = Arc::new(AtomicBool::new(true));
  let alive_for_task = Arc::clone(&alive);
  tauri::async_runtime::spawn(async move {
    let Ok(listener) = TcpListener::from_std(std_listener) else {
      alive_for_task.store(false, Ordering::Release);
      return;
    };
    let mut consecutive_errs: u32 = 0;
    loop {
      tokio::select! {
        _ = &mut shutdown_rx => break,
        accepted = listener.accept() => {
          match accepted {
            Ok((stream, _)) => {
              consecutive_errs = 0;
              last_used_task.store(crate::storage::now_ms(), Ordering::Relaxed);
              let upstream_clone = upstream_owned.clone();
              tauri::async_runtime::spawn(async move {
                let _ = handle_client(stream, upstream_clone).await;
              });
            }
            Err(err)
              if is_transient_accept_error(&err)
                && consecutive_errs < MAX_CONSECUTIVE_ACCEPT_ERRS =>
            {
              consecutive_errs += 1;
              tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(_) => break,
          }
        }
      }
    }
    alive_for_task.store(false, Ordering::Release);
  });

  guard.insert(
    key,
    BridgeEntry {
      local_url: local_url.clone(),
      shutdown: Some(shutdown_tx),
      last_used_ms,
      alive,
    },
  );
  Ok(local_url)
}

fn decode_url_component(raw: &str) -> String {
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
  String::from_utf8_lossy(&out).into_owned()
}

fn build_basic_auth_header(upstream: &url::Url) -> Option<String> {
  if upstream.username().is_empty() && upstream.password().is_none() {
    return None;
  }
  let user = decode_url_component(upstream.username());
  let pass = upstream.password().map(decode_url_component).unwrap_or_default();
  let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
  Some(format!("Basic {token}"))
}

async fn read_http_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(Vec<u8>, usize), String> {
  let mut buf = Vec::with_capacity(2048);
  let mut chunk = [0u8; 2048];
  loop {
    let n = stream
      .read(&mut chunk)
      .await
      .map_err(|e| format!("读取代理请求失败: {e}"))?;
    if n == 0 {
      return Err("客户端提前断开连接".to_string());
    }
    buf.extend_from_slice(&chunk[..n]);
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      return Ok((buf, pos + 4));
    }
    if buf.len() > MAX_HEADER_BYTES {
      return Err("HTTP 代理请求头过大".to_string());
    }
  }
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16), String> {
  let trimmed = authority.trim();
  if let Some(rest) = trimmed.strip_prefix('[') {
    let (host, after) = rest.split_once(']').ok_or_else(|| "IPv6 目标格式无效".to_string())?;
    let port = if let Some(p) = after.strip_prefix(':') {
      p.parse::<u16>().map_err(|_| "目标端口无效".to_string())?
    } else if after.is_empty() {
      default_port
    } else {
      return Err("IPv6 目标格式无效".to_string());
    };
    return Ok((host.to_string(), port));
  }
  if let Some((host, port_str)) = trimmed.rsplit_once(':') {
    let port = port_str.parse::<u16>().map_err(|_| "目标端口无效".to_string())?;
    return Ok((host.to_string(), port));
  }
  Ok((trimmed.to_string(), default_port))
}

async fn connect_upstream_tcp(upstream: &url::Url) -> Result<TcpStream, String> {
  let host = upstream.host_str().ok_or_else(|| "代理缺少主机".to_string())?;
  let port = upstream.port_or_known_default().ok_or_else(|| "代理缺少端口".to_string())?;
  // 元组走 ToSocketAddrs：拼字符串会把 IPv6 上游拼成 `::1:10808` 解析不了。
  let address = (host.trim_matches(['[', ']']), port);
  let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address))
    .await
    .map_err(|_| "连接代理服务器超时".to_string())?
    .map_err(|e| format!("连接代理服务器失败: {e}"))?;
  let _ = stream.set_nodelay(true);
  Ok(stream)
}

async fn connect_upstream(upstream: &url::Url) -> Result<Box<dyn ProxyStream>, String> {
  let stream = connect_upstream_tcp(upstream).await?;
  if upstream.scheme() != "https" {
    return Ok(Box::new(stream));
  }
  // HTTPS 代理：系统根证书校验，无 insecure/自签通道。
  #[cfg(desktop)]
  {
    let host = upstream
      .host_str()
      .ok_or_else(|| "代理缺少主机".to_string())?
      .trim_matches(['[', ']'])
      .to_string();
    let handshake = async {
      let tls = native_tls::TlsConnector::new().map_err(|e| e.to_string())?;
      tokio_native_tls::TlsConnector::from(tls)
        .connect(&host, stream)
        .await
        .map_err(|e| e.to_string())
    };
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, handshake)
      .await
      .map_err(|_| "HTTPS 代理握手超时".to_string())??;
    Ok(Box::new(stream))
  }
  #[cfg(not(desktop))]
  {
    let _ = stream;
    Err("当前平台不支持 HTTPS 代理，已阻止直连".to_string())
  }
}

fn authority_host_port(host: &str, port: u16) -> String {
  if host.contains(':') && !host.starts_with('[') {
    format!("[{host}]:{port}")
  } else {
    format!("{host}:{port}")
  }
}

async fn socks5_handshake_connect<S: AsyncRead + AsyncWrite + Unpin>(
  stream: &mut S,
  upstream: &url::Url,
  target_host: &str,
  target_port: u16,
) -> Result<(), String> {
  let has_auth = !upstream.username().is_empty() || upstream.password().is_some();
  if has_auth {
    stream
      .write_all(&[0x05, 0x02, 0x00, 0x02])
      .await
      .map_err(|e| format!("SOCKS5 握手发送失败: {e}"))?;
  } else {
    stream
      .write_all(&[0x05, 0x01, 0x00])
      .await
      .map_err(|e| format!("SOCKS5 握手发送失败: {e}"))?;
  }

  let mut method_resp = [0u8; 2];
  stream
    .read_exact(&mut method_resp)
    .await
    .map_err(|e| format!("SOCKS5 握手响应读取失败: {e}"))?;
  if method_resp[0] != 0x05 {
    return Err("SOCKS5 协议版本不匹配".to_string());
  }

  match method_resp[1] {
    0x00 => {}
    0x02 => {
      if !has_auth {
        return Err("SOCKS5 代理需要认证，请提供用户名和密码".to_string());
      }
      let user = decode_url_component(upstream.username());
      let pass = upstream.password().map(decode_url_component).unwrap_or_default();
      let ubytes = user.as_bytes();
      let pbytes = pass.as_bytes();
      if ubytes.len() > 255 || pbytes.len() > 255 {
        return Err("SOCKS5 用户名或密码过长".to_string());
      }
      let mut auth_req = Vec::with_capacity(3 + ubytes.len() + pbytes.len());
      auth_req.push(0x01);
      auth_req.push(ubytes.len() as u8);
      auth_req.extend_from_slice(ubytes);
      auth_req.push(pbytes.len() as u8);
      auth_req.extend_from_slice(pbytes);
      stream
        .write_all(&auth_req)
        .await
        .map_err(|e| format!("SOCKS5 认证发送失败: {e}"))?;
      let mut auth_resp = [0u8; 2];
      stream
        .read_exact(&mut auth_resp)
        .await
        .map_err(|e| format!("SOCKS5 认证响应读取失败: {e}"))?;
      if auth_resp[1] != 0x00 {
        return Err("SOCKS5 用户名或密码错误".to_string());
      }
    }
    0xFF => return Err("SOCKS5 服务端拒绝了所有认证方式".to_string()),
    other => return Err(format!("不支持的 SOCKS5 认证方式: {other}")),
  }

  let mut req = Vec::with_capacity(32 + target_host.len());
  req.extend_from_slice(&[0x05, 0x01, 0x00]);
  let clean_host = target_host.trim_matches(['[', ']']);
  if let Ok(ip) = clean_host.parse::<IpAddr>() {
    match ip {
      IpAddr::V4(v4) => {
        req.push(0x01);
        req.extend_from_slice(&v4.octets());
      }
      IpAddr::V6(v6) => {
        req.push(0x04);
        req.extend_from_slice(&v6.octets());
      }
    }
  } else {
    let hbytes = clean_host.as_bytes();
    if hbytes.is_empty() || hbytes.len() > 255 {
      return Err("目标域名长度无效".to_string());
    }
    req.push(0x03);
    req.push(hbytes.len() as u8);
    req.extend_from_slice(hbytes);
  }
  req.extend_from_slice(&target_port.to_be_bytes());

  stream
    .write_all(&req)
    .await
    .map_err(|e| format!("SOCKS5 CONNECT 发送失败: {e}"))?;

  let mut reply_head = [0u8; 4];
  stream
    .read_exact(&mut reply_head)
    .await
    .map_err(|e| format!("SOCKS5 CONNECT 响应读取失败: {e}"))?;
  if reply_head[0] != 0x05 || reply_head[1] != 0x00 {
    return Err(format!("SOCKS5 CONNECT 失败，状态码: {}", reply_head[1]));
  }
  match reply_head[3] {
    0x01 => {
      let mut skip = [0u8; 6];
      stream.read_exact(&mut skip).await.map_err(|e| e.to_string())?;
    }
    0x03 => {
      let mut len_buf = [0u8; 1];
      stream.read_exact(&mut len_buf).await.map_err(|e| e.to_string())?;
      let mut skip = vec![0u8; len_buf[0] as usize + 2];
      stream.read_exact(&mut skip).await.map_err(|e| e.to_string())?;
    }
    0x04 => {
      let mut skip = [0u8; 18];
      stream.read_exact(&mut skip).await.map_err(|e| e.to_string())?;
    }
    _ => return Err("SOCKS5 返回未知地址类型".to_string()),
  }
  Ok(())
}

async fn connect_upstream_for_request(
  upstream: &url::Url,
  head_str: &str,
  method: &str,
  target: &str,
  version: &str,
) -> Result<(Box<dyn ProxyStream>, bool, Vec<u8>), String> {
  if method.eq_ignore_ascii_case("CONNECT") {
    let (target_host, target_port) = split_host_port(target, 443)?;
    let mut remote = connect_upstream(upstream).await?;
    if matches!(upstream.scheme(), "http" | "https") {
      let authority = authority_host_port(&target_host, target_port);
      let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
      if let Some(auth) = build_basic_auth_header(upstream) {
        req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
      }
      req.push_str("\r\n");
      remote
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("发送上游 CONNECT 失败: {e}"))?;
      let (resp_buf, resp_end) =
        tokio::time::timeout(CONNECT_TIMEOUT, read_http_head(&mut remote))
          .await
          .map_err(|_| "上游代理 CONNECT 响应超时".to_string())??;
      let status_line = std::str::from_utf8(&resp_buf[..resp_end])
        .unwrap_or_default()
        .lines()
        .next()
        .unwrap_or_default();
      let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
      if !(200..300).contains(&code) {
        return Err(format!("上游 HTTP 代理拒绝 CONNECT: {status_line}"));
      }
      return Ok((remote, true, resp_buf[resp_end..].to_vec()));
    } else {
      tokio::time::timeout(
        CONNECT_TIMEOUT,
        socks5_handshake_connect(&mut remote, upstream, &target_host, target_port),
      )
      .await
      .map_err(|_| "SOCKS5 握手超时".to_string())??;
      return Ok((remote, true, Vec::new()));
    }
  }

  let parsed_target = url::Url::parse(target).map_err(|_| "不支持的明文代理请求目标".to_string())?;
  let target_host = parsed_target
    .host_str()
    .ok_or_else(|| "明文请求缺少目标主机".to_string())?
    .to_string();
  let target_port = parsed_target.port_or_known_default().unwrap_or(80);
  let mut remote = connect_upstream(upstream).await?;
  let mut lines = head_str.split("\r\n");
  let _ = lines.next();

  if matches!(upstream.scheme(), "http" | "https") {
    let mut rebuilt = format!("{method} {target} {version}\r\n");
    for line in lines {
      if line.is_empty() {
        break;
      }
      if line.to_ascii_lowercase().starts_with("proxy-authorization:") {
        continue;
      }
      rebuilt.push_str(line);
      rebuilt.push_str("\r\n");
    }
    if let Some(auth) = build_basic_auth_header(upstream) {
      rebuilt.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    rebuilt.push_str("\r\n");
    remote.write_all(rebuilt.as_bytes()).await.map_err(|e| e.to_string())?;
  } else {
    tokio::time::timeout(
        CONNECT_TIMEOUT,
        socks5_handshake_connect(&mut remote, upstream, &target_host, target_port),
      )
      .await
      .map_err(|_| "SOCKS5 握手超时".to_string())??;
    let path_and_query = match parsed_target.query() {
      Some(q) => format!("{}?{q}", parsed_target.path()),
      None => parsed_target.path().to_string(),
    };
    let mut rebuilt = format!("{method} {path_and_query} {version}\r\n");
    for line in lines {
      if line.is_empty() {
        break;
      }
      if line.to_ascii_lowercase().starts_with("proxy-connection:") {
        continue;
      }
      rebuilt.push_str(line);
      rebuilt.push_str("\r\n");
    }
    rebuilt.push_str("\r\n");
    remote.write_all(rebuilt.as_bytes()).await.map_err(|e| e.to_string())?;
  }

  Ok((remote, false, Vec::new()))
}

async fn finish_tunnel(
  mut client: TcpStream,
  mut remote: Box<dyn ProxyStream>,
  send_200: bool,
  extra_downstream: Vec<u8>,
  extra_upstream: &[u8],
  obs: Option<TunnelObs>,
) -> Result<(), String> {
  let started = std::time::Instant::now();
  if send_200 {
    client
      .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
      .await
      .map_err(|e| format!("响应本地 CONNECT 失败: {e}"))?;
  }
  if !extra_upstream.is_empty() {
    remote.write_all(extra_upstream).await.map_err(|e| e.to_string())?;
  }
  if !extra_downstream.is_empty() {
    client.write_all(&extra_downstream).await.map_err(|e| e.to_string())?;
  }
  let result = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
  if let Some(obs) = obs {
    // 只记长隧道（≥60 秒，实时通道量级）或 copy 出错的关闭：
    // 普通请求隧道高频短命，记了只会淹掉时间线。
    let ms = started.elapsed().as_millis() as u64;
    let (up, down, copy_err, err) = match &result {
      Ok((up, down)) => (*up, *down, false, "none"),
      Err(e) => (
        0,
        0,
        true,
        match e.kind() {
          std::io::ErrorKind::ConnectionReset => "reset",
          std::io::ErrorKind::ConnectionAborted => "abort",
          std::io::ErrorKind::BrokenPipe => "broken_pipe",
          std::io::ErrorKind::TimedOut => "timeout",
          _ => "other",
        },
      ),
    };
    // 长隧道关闭永不去抖（关键时间线）；短隧道 copy 出错可能是
    // 浏览器批量 abort，同类 30 秒去抖带计数。
    let tunnel_n = if ms >= 60_000 {
      Some(1)
    } else if copy_err {
      crate::page_obs::bridge_error_debounce(&format!(
        "tunnel|{}|{}|{err}",
        obs.acct, obs.host
      ))
    } else {
      None
    };
    if let Some(tunnel_n) = tunnel_n {
      crate::page_obs::record_acct(
        &obs.acct,
        None,
        "bridge",
        "tunnel_close",
        serde_json::json!({
          "host": obs.host,
          "req": obs.req,
          "ms": ms,
          "up": up,
          "down": down,
          "copy_err": copy_err,
          "err": err,
          "n": tunnel_n
        }),
      );
    }
  }
  Ok(())
}

async fn handle_client(mut client: TcpStream, upstream: url::Url) -> Result<(), String> {
  let _ = client.set_nodelay(true);
  // 读请求头 10s 超时：客户端连上不发头不能永久挂一个 task。
  // 只包请求头，不动 read_http_head 本体（它还读上游 CONNECT 响应头）。
  let (buf, head_end) = tokio::time::timeout(CONNECT_TIMEOUT, read_http_head(&mut client))
    .await
    .map_err(|_| "读取代理请求超时".to_string())??;
  let head_str = std::str::from_utf8(&buf[..head_end]).map_err(|_| "HTTP 请求头非 UTF-8".to_string())?;
  let request_line = head_str.split("\r\n").next().ok_or_else(|| "缺少 HTTP 请求行".to_string())?;
  let mut parts = request_line.split_whitespace();
  let method = parts.next().ok_or_else(|| "缺少 HTTP 方法".to_string())?;
  let target = parts.next().ok_or_else(|| "缺少请求目标".to_string())?;
  let version = parts.next().unwrap_or("HTTP/1.1");
  let extra_bytes = &buf[head_end..];

  match connect_upstream_for_request(&upstream, head_str, method, target, version).await {
    Ok((remote, send_200, extra_downstream)) => {
      finish_tunnel(client, remote, send_200, extra_downstream, extra_bytes, None).await
    }
    Err(err) => {
      if method.eq_ignore_ascii_case("CONNECT") {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
      }
      Err(err)
    }
  }
}

async fn handle_pool_client(
  mut client: TcpStream,
  state: Arc<RwLock<PoolRouteState>>,
  account_key: Arc<str>,
) -> Result<(), String> {
  let _ = client.set_nodelay(true);
  // 读请求头 10s 超时：客户端连上不发头不能永久挂一个 task。
  // 只包请求头，不动 read_http_head 本体（它还读上游 CONNECT 响应头）。
  let (buf, head_end) = tokio::time::timeout(CONNECT_TIMEOUT, read_http_head(&mut client))
    .await
    .map_err(|_| "读取代理请求超时".to_string())??;
  let head_str = std::str::from_utf8(&buf[..head_end]).map_err(|_| "HTTP 请求头非 UTF-8".to_string())?;
  let request_line = head_str.split("\r\n").next().ok_or_else(|| "缺少 HTTP 请求行".to_string())?;
  let mut parts = request_line.split_whitespace();
  let method = parts.next().ok_or_else(|| "缺少 HTTP 方法".to_string())?;
  let target = parts.next().ok_or_else(|| "缺少请求目标".to_string())?;
  let version = parts.next().unwrap_or("HTTP/1.1");
  let extra_bytes = &buf[head_end..];

  // 目标只压主机类别（CONNECT 权威 / 明文 URL 本身不落盘）。
  let obs = crate::page_obs::acct_for_route_key(&account_key).map(|acct| {
    let (host, req) = if method.eq_ignore_ascii_case("CONNECT") {
      (
        split_host_port(target, 443)
          .map(|(h, _)| crate::page_obs::host_cat(Some(&h)))
          .unwrap_or("unknown"),
        "connect",
      )
    } else {
      (
        url::Url::parse(target)
          .map(|u| crate::page_obs::url_host_cat(&u))
          .unwrap_or("unknown"),
        "plain",
      )
    };
    TunnelObs { acct, host, req }
  });
  let upstream = { state.read().await.upstream.clone() };
  match connect_upstream_for_request(&upstream, head_str, method, target, version).await {
    Ok((remote, send_200, extra_downstream)) => {
      finish_tunnel(client, remote, send_200, extra_downstream, extra_bytes, obs).await
    }
    Err(err) => {
      if let Some(obs) = &obs {
        crate::page_obs::record_bridge_connect_fail(
          &obs.acct,
          obs.host,
          obs.req,
          classify_bridge_error(&err),
        );
      }
      let _ = client
        .write_all(
          b"HTTP/1.1 502 Bad Gateway\r\nX-Proxy-Pool-Error: assigned-node-unavailable\r\n\r\n",
        )
        .await;
      Err("分配的代理节点连接失败，已阻止直连（周期探测会找空闲节点）".to_string())
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::net::SocketAddr;

  async fn spawn_mock_socks5(require_auth: Option<(&'static str, &'static str)>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
      let (mut sock, _) = listener.accept().await.unwrap();
      let mut head = [0u8; 2];
      sock.read_exact(&mut head).await.unwrap();
      let mut methods = vec![0u8; head[1] as usize];
      sock.read_exact(&mut methods).await.unwrap();
      if let Some((expected_user, expected_pass)) = require_auth {
        assert!(methods.contains(&0x02));
        sock.write_all(&[0x05, 0x02]).await.unwrap();
        let mut ver_ulen = [0u8; 2];
        sock.read_exact(&mut ver_ulen).await.unwrap();
        let mut u = vec![0u8; ver_ulen[1] as usize];
        sock.read_exact(&mut u).await.unwrap();
        let mut plen = [0u8; 1];
        sock.read_exact(&mut plen).await.unwrap();
        let mut p = vec![0u8; plen[0] as usize];
        sock.read_exact(&mut p).await.unwrap();
        let ok = u == expected_user.as_bytes() && p == expected_pass.as_bytes();
        sock.write_all(&[0x01, if ok { 0x00 } else { 0x01 }]).await.unwrap();
        if !ok {
          return;
        }
      } else {
        sock.write_all(&[0x05, 0x00]).await.unwrap();
      }
      let mut req_head = [0u8; 4];
      sock.read_exact(&mut req_head).await.unwrap();
      match req_head[3] {
        0x01 => {
          let mut skip = [0u8; 6];
          sock.read_exact(&mut skip).await.unwrap();
        }
        0x03 => {
          let mut len = [0u8; 1];
          sock.read_exact(&mut len).await.unwrap();
          let mut skip = vec![0u8; len[0] as usize + 2];
          sock.read_exact(&mut skip).await.unwrap();
        }
        _ => panic!("unexpected atyp"),
      }
      sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).await.unwrap();
      let mut payload = [0u8; 4];
      sock.read_exact(&mut payload).await.unwrap();
      assert_eq!(&payload, b"PING");
      sock.write_all(b"PONG").await.unwrap();
    });
    addr
  }

  #[tokio::test]
  async fn socks5_bridge_supports_no_auth_and_user_pass_auth() {
    for (auth, url_prefix) in [
      (None, "socks5://".to_string()),
      (Some(("alice", "s3cr@t")), "socks5://alice:s3cr%40t@".to_string()),
    ] {
      let mock_addr = spawn_mock_socks5(auth).await;
      let upstream = url::Url::parse(&format!("{url_prefix}{mock_addr}")).unwrap();
      let local_proxy = resolve_local_http_proxy(&upstream).unwrap();
      assert_eq!(local_proxy.scheme(), "http");

      let mut stream = TcpStream::connect(format!(
        "127.0.0.1:{}",
        local_proxy.port().unwrap()
      ))
      .await
      .unwrap();
      stream
        .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        .await
        .unwrap();
      let (resp, end) = read_http_head(&mut stream).await.unwrap();
      assert!(std::str::from_utf8(&resp[..end]).unwrap().contains("200"));

      stream.write_all(b"PING").await.unwrap();
      let mut pong = [0u8; 4];
      stream.read_exact(&mut pong).await.unwrap();
      assert_eq!(&pong, b"PONG");
    }
  }

  #[tokio::test]
  async fn pool_router_uses_assigned_node_and_blocks_direct_when_dead() {
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let live_addr = spawn_mock_socks5(None).await;
    let dead_url = url::Url::parse(&format!("socks5://{dead_addr}")).unwrap();
    let live_url = url::Url::parse(&format!("socks5://{live_addr}")).unwrap();

    let local_pool = resolve_pool_http_proxy(
      "acc-pool-test",
      "pool-1",
      live_url,
    )
    .unwrap();

    let mut stream = TcpStream::connect(format!("127.0.0.1:{}", local_pool.port().unwrap()))
      .await
      .unwrap();
    stream
      .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
      .await
      .unwrap();
    let (resp, end) = read_http_head(&mut stream).await.unwrap();
    assert!(std::str::from_utf8(&resp[..end]).unwrap().contains("200"));
    stream.write_all(b"PING").await.unwrap();
    let mut pong = [0u8; 4];
    stream.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"PONG");

    // 排他单节点死：502 拦截，不试别人、不直连。
    let _ = resolve_pool_http_proxy("acc-pool-test", "pool-1", dead_url).unwrap();
    let mut blocked_stream = TcpStream::connect(format!("127.0.0.1:{}", local_pool.port().unwrap()))
      .await
      .unwrap();
    blocked_stream
      .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
      .await
      .unwrap();
    let (fail_resp, fail_end) = read_http_head(&mut blocked_stream).await.unwrap();
    assert!(std::str::from_utf8(&fail_resp[..fail_end]).unwrap().contains("502"));
  }
  #[test]
  fn transient_accept_error_classification_is_windows_adapted() {
    use std::io::{Error, ErrorKind};
    for kind in [
      ErrorKind::WouldBlock,
      ErrorKind::Interrupted,
      ErrorKind::ConnectionAborted,
      ErrorKind::ConnectionReset,
      ErrorKind::TimedOut,
      ErrorKind::OutOfMemory,
    ] {
      assert!(is_transient_accept_error(&Error::from(kind)), "{kind:?}");
    }
    // WSAEMFILE / WSAENOBUFS：Windows 上 ErrorKind 不保证覆盖，按码认。
    for code in [10_024, 10_055] {
      assert!(is_transient_accept_error(&Error::from_raw_os_error(code)));
    }
    for kind in [
      ErrorKind::PermissionDenied,
      ErrorKind::AddrInUse,
      ErrorKind::InvalidInput,
      ErrorKind::NotFound,
    ] {
      assert!(!is_transient_accept_error(&Error::from(kind)), "{kind:?}");
    }
    // 上游 Unix 码在 Windows 上是别的含义（24=ERROR_BAD_LENGTH 等），不照抄。
    #[cfg(windows)]
    for code in [12, 23, 24, 55, 105] {
      assert!(!is_transient_accept_error(&Error::from_raw_os_error(code)));
    }
    assert_eq!(MAX_CONSECUTIVE_ACCEPT_ERRS, 32);
  }
}
