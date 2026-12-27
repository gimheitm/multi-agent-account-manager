#![cfg_attr(not(windows), allow(dead_code))]

// CDP 远程画面实验版（2026-12-27 Boss 批准）：外部 Chrome 后台/最小化
// 运行，叠号面板显示 Page.startScreencast 的 JPEG 帧，鼠标/键盘/滚轮
// 经 CDP Input 转发，扩展在真 Chrome 里完整运行。每账号一份会话：
// 切走只停推流（Page.stopScreencast），Chrome 与标签页保活；切回恢复
// 推流并先抓一帧静态图立即上屏。帧只 emit_to manager 窗口，绝不广播
// 给账号页；日志不记页面内容/URL 细节/Cookie。
// 安全取舍：CDP 本身无鉴权（既有外部浏览器同款），本机任意进程连上
// 调试端口即可控制该 Chrome。远程画面让 Chrome 长时间最小化保活，
// 暴露窗口比用完即关的外部浏览器更长；帧通道 token 只护帧流，不护
// CDP。靠 127.0.0.1 绑定 + 随机端口兜底，属已知取舍。

use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use tauri::{AppHandle, Emitter};

pub enum RemoteCommand {
  Pause,
  Resume,
  Resize { width: u32, height: u32, scale: f64 },
  Input(Value),
  Navigate { action: String, url: Option<String> },
  Stop,
}

struct Session {
  generation: u64,
  // None = 占位（start 进行中），防并发 open 双会话孤儿推流。
  tx: Option<tokio::sync::mpsc::UnboundedSender<RemoteCommand>>,
  ws_url: Option<String>,
  shutdown: Option<tokio::sync::watch::Sender<bool>>,
}

static NEXT_GENERATION: std::sync::atomic::AtomicU64 =
  std::sync::atomic::AtomicU64::new(1);

pub fn ws_url(uuid: &str) -> Option<String> {
  sessions()
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .get(uuid)
    .and_then(|s| s.ws_url.clone())
}

static SESSIONS: OnceLock<Mutex<HashMap<String, Session>>> = OnceLock::new();

fn sessions() -> &'static Mutex<HashMap<String, Session>> {
  SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn is_active(uuid: &str) -> bool {
  sessions()
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .contains_key(uuid)
}

pub fn send(uuid: &str, cmd: RemoteCommand) -> Result<(), String> {
  let map = sessions().lock().unwrap_or_else(|e| e.into_inner());
  let session = map
    .get(uuid)
    .ok_or_else(|| "该账号没有远程画面会话".to_string())?;
  session
    .tx
    .as_ref()
    .ok_or_else(|| "远程画面正在开启".to_string())?
    .send(cmd)
    .map_err(|_| "远程画面会话已结束".to_string())
}

pub fn stop(uuid: &str) {
  if let Some(session) = sessions()
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .remove(uuid)
  {
    // listener 与会话同生共死：关 listener、token 作废、断已连 WS。
    if let Some(shutdown) = &session.shutdown {
      let _ = shutdown.send(true);
    }
    if let Some(tx) = &session.tx {
      let _ = tx.send(RemoteCommand::Stop);
    }
  }
}

/// 后端兜底：show/open 一个账号时自动 pause 其他账号会话，
/// 不靠前端 handler 自觉（前端漏发/竞态时多路推流白吃 CPU）。
pub fn pause_others(except_uuid: &str) {
  let map = sessions().lock().unwrap_or_else(|e| e.into_inner());
  for (uuid, session) in map.iter() {
    if uuid != except_uuid {
      if let Some(tx) = &session.tx {
        let _ = tx.send(RemoteCommand::Pause);
      }
    }
  }
}

fn remove_if_generation(uuid: &str, generation: u64) {
  let mut map = sessions().lock().unwrap_or_else(|e| e.into_inner());
  if map.get(uuid).is_some_and(|s| s.generation == generation) {
    if let Some(session) = map.remove(uuid) {
      if let Some(shutdown) = &session.shutdown {
        let _ = shutdown.send(true);
      }
    }
  }
}

/// query 精确解析：只认 token=<value> 整段相等，不用 contains
/// （contains 会让 token 出现在任意参数值里也放行）。
fn query_token_matches(query: Option<&str>, token: &str) -> bool {
  query.is_some_and(|q| {
    q.split('&').any(|pair| {
      pair
        .split_once('=')
        .is_some_and(|(k, v)| k == "token" && v == token)
    })
  })
}

/// 地址栏输入归一化：无 scheme 时，含点且无空格按域名补 https，
/// 其余按搜索词交 Google（走 CVR 系统代理，与外部浏览器一致）。
pub fn normalize_nav_url(raw: &str) -> String {
  let text = raw.trim();
  if text.starts_with("http://") || text.starts_with("https://") || text.starts_with("about:") {
    return text.to_string();
  }
  if !text.contains(char::is_whitespace) && text.contains('.') {
    return format!("https://{text}");
  }
  let q: String = text
    .bytes()
    .map(|b| match b {
      b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
        (b as char).to_string()
      }
      b' ' => "+".to_string(),
      _ => format!("%{b:02X}"),
    })
    .collect();
  format!("https://www.google.com/search?q={q}")
}

#[cfg(windows)]
pub async fn start(
  app: AppHandle,
  uuid: String,
  app_data_dir: PathBuf,
  width: u32,
  height: u32,
  scale: f64,
) -> Result<String, String> {
  // entry 占位防并发 open：先占坑再 await，第二个 open 等第一份
  // 就绪后复用，不双开会话孤儿推流。
  let generation = loop {
    {
      let mut map = sessions().lock().unwrap_or_else(|e| e.into_inner());
      match map.get(&uuid) {
        Some(session) if session.tx.is_some() => {
          let url = session.ws_url.clone().unwrap_or_default();
          drop(map);
          pause_others(&uuid);
          send(&uuid, RemoteCommand::Resume)?;
          return Ok(url);
        }
        Some(_) => {}
        None => {
          let generation =
            NEXT_GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
          map.insert(
            uuid.clone(),
            Session {
              generation,
              tx: None,
              ws_url: None,
              shutdown: None,
            },
          );
          break generation;
        }
      }
    }
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
  };
  let result = start_claimed(&app, &uuid, generation, &app_data_dir, width, height, scale).await;
  if result.is_err() {
    remove_if_generation(&uuid, generation);
  }
  result
}

#[cfg(windows)]
async fn start_claimed(
  app: &AppHandle,
  uuid: &str,
  generation: u64,
  app_data_dir: &PathBuf,
  width: u32,
  height: u32,
  scale: f64,
) -> Result<String, String> {
  let (port, path, _profile) = crate::external_browser::cdp_endpoint(app_data_dir, uuid)
    .await
    .ok_or_else(|| "外部浏览器未运行，无法开启远程画面".to_string())?;
  // 本地回环二进制帧通道：只绑 127.0.0.1 随机端口 + OsRng 32 字节
  // token，帧走 WS binary，不走 base64/JSON 大包。
  let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
    .await
    .map_err(|e| format!("远程画面帧通道绑定失败: {e}"))?;
  let addr = listener
    .local_addr()
    .map_err(|e| format!("远程画面帧通道地址失败: {e}"))?;
  let token = {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
  };
  let ws_url = format!("ws://{addr}/frame?token={token}");
  let (frame_tx, frame_rx) =
    tokio::sync::watch::channel::<Option<std::sync::Arc<Vec<u8>>>>(None);
  let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
  let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
  {
    let mut map = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let session = map
      .get_mut(uuid)
      .filter(|s| s.generation == generation)
      .ok_or_else(|| "远程画面开启已被取消".to_string())?;
    session.tx = Some(tx);
    session.ws_url = Some(ws_url.clone());
    session.shutdown = Some(shutdown_tx.clone());
  }
  pause_others(uuid);
  tokio::spawn(imp::serve_frames(listener, token, frame_rx, shutdown_rx));
  tokio::spawn(imp::run(
    app.clone(),
    uuid.to_string(),
    generation,
    port,
    path,
    width,
    height,
    scale,
    rx,
    frame_tx,
    shutdown_tx,
  ));
  Ok(ws_url)
}

#[cfg(not(windows))]
pub async fn start(
  _app: AppHandle,
  _uuid: String,
  _app_data_dir: PathBuf,
  _width: u32,
  _height: u32,
  _scale: f64,
) -> Result<String, String> {
  Err("远程画面仅支持 Windows".to_string())
}

#[cfg(windows)]
mod imp {
  use super::*;
  use futures_util::{SinkExt, StreamExt};
  use std::collections::HashSet;
  use std::time::Duration;
  use tokio_tungstenite::tungstenite::Message;

  type Ws = tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
  >;

  struct Client {
    ws: Ws,
    next_id: u64,
    session_id: Option<String>,
    target_id: Option<String>,
  }

  impl Client {
    async fn send_call(
      &mut self,
      method: &str,
      params: Value,
      with_session: bool,
    ) -> Result<u64, String> {
      self.next_id += 1;
      let id = self.next_id;
      let mut req = json!({ "id": id, "method": method, "params": params });
      if with_session {
        if let Some(sid) = &self.session_id {
          req["sessionId"] = json!(sid);
        }
      }
      self
        .ws
        .send(Message::Text(req.to_string().into()))
        .await
        .map_err(|e| format!("远程画面通道发送失败: {e}"))?;
      Ok(id)
    }
  }

  /// 二进制帧服务：watch 通道只留最新帧（有界、过载丢旧），
  /// 每帧带 16 字节头（seq u64 + CDP metadata timestamp f64），
  /// 前端可测延迟。token 不对直接断开。
  pub async fn serve_frames(
    listener: tokio::net::TcpListener,
    token: String,
    frame_rx: tokio::sync::watch::Receiver<Option<std::sync::Arc<Vec<u8>>>>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
  ) {
    loop {
      let stream = tokio::select! {
        accepted = listener.accept() => match accepted {
          Ok((stream, _)) => stream,
          Err(_) => return,
        },
        _ = shutdown_rx.changed() => return,
      };
      if *shutdown_rx.borrow() {
        return;
      }
      let token = token.clone();
      let mut rx = frame_rx.clone();
      let mut conn_shutdown = shutdown_rx.clone();
      tokio::spawn(async move {
        let check = |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                     resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
          if query_token_matches(req.uri().query(), &token) {
            Ok(resp)
          } else {
            Err(tokio_tungstenite::tungstenite::handshake::server::ErrorResponse::new(
              Some("forbidden".to_string()),
            ))
          }
        };
        let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(stream, check).await else {
          return;
        };
        // 连上先发最后一帧（切号回来立即上屏，不等页面变化）。
        let initial = { rx.borrow().clone() };
        if let Some(frame) = initial {
          if ws.send(Message::Binary(frame.as_ref().clone().into())).await.is_err() {
            return;
          }
        }
        loop {
          tokio::select! {
            changed = rx.changed() => {
              if changed.is_err() {
                return;
              }
              let frame = { rx.borrow().clone() };
              if let Some(frame) = frame {
                if ws
                  .send(Message::Binary(frame.as_ref().clone().into()))
                  .await
                  .is_err()
                {
                  return;
                }
              }
            }
            _ = conn_shutdown.changed() => {
              // 会话结束：主动断开已连 WS，退出后拿不到帧。
              let _ = ws.close(None).await;
              return;
            }
          }
        }
      });
    }
  }

  /// 任务栏隐藏（2026-12-27 Boss 明确目标：不要太多任务栏图标切换）。
  /// 按 CDP 监听端口反查浏览器进程 PID（该 profile 独占端口），只动
  /// 该 PID 的顶层 Chrome 窗口，绝不误伤 Boss 自己的 Chrome：
  /// exstyle 加 WS_EX_TOOLWINDOW、去 WS_EX_APPWINDOW，窗口保持
  /// normal/minimized 状态，screencast 出帧不受影响（hide/show 只
  /// 在改样式瞬间闪一下）。退出远程/会话结束 Drop 恢复样式；
  /// 恢复前核 PID 防 HWND 被复用误改别的窗口。
  struct TaskbarHider {
    port: u16,
    pid: Option<u32>,
    hidden: HashMap<isize, isize>, // hwnd -> 原 exstyle
    attempts: u32,
    notified_fail: bool,
    notified_ok: bool,
  }

  impl TaskbarHider {
    fn new(port: u16) -> Self {
      Self {
        port,
        pid: None,
        hidden: HashMap::new(),
        attempts: 0,
        notified_fail: false,
        notified_ok: false,
      }
    }

    fn tick(&mut self, app: &AppHandle, uuid: &str) {
      use windows::Win32::Foundation::HWND;
      use windows::Win32::UI::WindowsAndMessaging::*;
      self.attempts += 1;
      let pid = match pid_listening_on(self.port) {
        Some(pid) => pid,
        None => {
          self.notify_fail(app, uuid, "没找到远程 Chrome 进程，任务栏图标可能还在");
          return;
        }
      };
      if self.pid != Some(pid) {
        // 浏览器重启换了进程：旧 HWND 记录作废（窗口已随旧进程消失）。
        self.hidden.clear();
        self.pid = Some(pid);
      }
      let hwnds = chrome_windows_of(pid);
      if hwnds.is_empty() {
        self.notify_fail(app, uuid, "没找到远程 Chrome 窗口，任务栏图标可能还在");
        return;
      }
      let mut failures = 0;
      for raw in hwnds {
        if self.hidden.contains_key(&raw) {
          continue;
        }
        let hwnd = HWND(raw as *mut core::ffi::c_void);
        unsafe {
          let orig = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
          let next = (orig | WS_EX_TOOLWINDOW.0 as isize)
            & !(WS_EX_APPWINDOW.0 as isize);
          let was_minimized = IsIconic(hwnd).as_bool();
          // 改 exstyle 后任务栏要 hide/show 一轮才刷新按钮。
          let _ = ShowWindow(hwnd, SW_HIDE);
          SetWindowLongPtrW(hwnd, GWL_EXSTYLE, next);
          let applied = GetWindowLongPtrW(hwnd, GWL_EXSTYLE) == next;
          let _ = ShowWindow(
            hwnd,
            if was_minimized { SW_SHOWMINNOACTIVE } else { SW_SHOWNA },
          );
          let _ = SetWindowPos(
            hwnd,
            None,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
          );
          if applied {
            self.hidden.insert(raw, orig);
          } else {
            failures += 1;
          }
        }
      }
      if failures > 0 {
        self.notify_fail(app, uuid, "远程 Chrome 任务栏图标隐藏失败，图标可能还在");
      } else if !self.hidden.is_empty() && !self.notified_ok {
        self.notified_ok = true;
        eprintln!("[remote-view] taskbar button hidden ({} window(s))", self.hidden.len());
        emit_state(app, uuid, json!({ "notice": "远程 Chrome 已从任务栏隐藏" }));
      }
    }

    fn notify_fail(&mut self, app: &AppHandle, uuid: &str, message: &str) {
      // 窗口刚启动可能还没建好：重试约 9 秒仍失败才提示，不刷屏。
      if self.attempts >= 10 && !self.notified_fail {
        self.notified_fail = true;
        eprintln!("[remote-view] taskbar hide failed: {message}");
        emit_state(app, uuid, json!({ "error": message }));
      }
    }
  }

  impl Drop for TaskbarHider {
    fn drop(&mut self) {
      use windows::Win32::Foundation::HWND;
      use windows::Win32::UI::WindowsAndMessaging::*;
      let Some(pid) = self.pid else { return };
      for (raw, orig) in self.hidden.drain() {
        let hwnd = HWND(raw as *mut core::ffi::c_void);
        unsafe {
          if !IsWindow(Some(hwnd)).as_bool() {
            continue; // Chrome 已关，样式随窗口消失。
          }
          let mut owner_pid = 0u32;
          GetWindowThreadProcessId(hwnd, Some(&mut owner_pid));
          if owner_pid != pid {
            continue; // HWND 已被别的进程复用，绝不误改。
          }
          // 恢复：清掉我们加的 TOOLWINDOW（上次崩溃残留的也一并清）。
          let restore = orig & !(WS_EX_TOOLWINDOW.0 as isize);
          let was_minimized = IsIconic(hwnd).as_bool();
          let _ = ShowWindow(hwnd, SW_HIDE);
          SetWindowLongPtrW(hwnd, GWL_EXSTYLE, restore);
          let _ = ShowWindow(
            hwnd,
            if was_minimized { SW_SHOWMINNOACTIVE } else { SW_SHOWNA },
          );
          let _ = SetWindowPos(
            hwnd,
            None,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
          );
        }
      }
    }
  }

  /// CDP 端口的监听进程 PID：profile 独占随机端口，借此锁定该
  /// profile 的浏览器主进程，不按窗口标题/类名猜（会误伤日常 Chrome）。
  fn pid_listening_on(port: u16) -> Option<u32> {
    use windows::Win32::NetworkManagement::IpHelper::*;
    unsafe {
      let mut size = 0u32;
      // AF_INET = 2；先探大小再取表。
      GetExtendedTcpTable(None, &mut size, false, 2, TCP_TABLE_OWNER_PID_LISTENER, 0);
      if size == 0 {
        return None;
      }
      let mut buf = vec![0u8; size as usize];
      let rc = GetExtendedTcpTable(
        Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
        &mut size,
        false,
        2,
        TCP_TABLE_OWNER_PID_LISTENER,
        0,
      );
      if rc != 0 {
        return None;
      }
      let count = u32::from_ne_bytes(buf[0..4].try_into().ok()?) as usize;
      let rows = std::slice::from_raw_parts(
        buf.as_ptr().add(4) as *const MIB_TCPROW_OWNER_PID,
        count,
      );
      rows
        .iter()
        .find(|row| u16::from_be(row.dwLocalPort as u16) == port)
        .map(|row| row.dwOwningPid)
    }
  }

  /// 该 PID 的顶层 Chrome 窗口（无 owner、Chrome_WidgetWin 类）。
  fn chrome_windows_of(pid: u32) -> Vec<isize> {
    use windows::core::BOOL;
    use windows::Win32::Foundation::{HWND, LPARAM};
    use windows::Win32::UI::WindowsAndMessaging::*;
    struct Ctx {
      pid: u32,
      out: Vec<isize>,
    }
    unsafe extern "system" fn collect(hwnd: HWND, lparam: LPARAM) -> BOOL {
      let ctx = &mut *(lparam.0 as *mut Ctx);
      let mut owner_pid = 0u32;
      GetWindowThreadProcessId(hwnd, Some(&mut owner_pid));
      if owner_pid != ctx.pid {
        return BOOL(1);
      }
      if GetWindow(hwnd, GW_OWNER).is_ok_and(|owner| !owner.0.is_null()) {
        return BOOL(1);
      }
      let mut class = [0u16; 64];
      let len = GetClassNameW(hwnd, &mut class);
      let name = String::from_utf16_lossy(&class[..len.max(0) as usize]);
      if name.starts_with("Chrome_WidgetWin") {
        ctx.out.push(hwnd.0 as isize);
      }
      BOOL(1)
    }
    let mut ctx = Ctx { pid, out: Vec::new() };
    unsafe {
      let _ = EnumWindows(Some(collect), LPARAM(&mut ctx as *mut Ctx as isize));
    }
    ctx.out
  }

  fn push_frame(
    frame_tx: &tokio::sync::watch::Sender<Option<std::sync::Arc<Vec<u8>>>>,
    seq: &mut u64,
    data_b64: &str,
    metadata: &Value,
  ) {
    use base64::Engine as _;
    let Ok(jpeg) = base64::engine::general_purpose::STANDARD.decode(data_b64) else {
      return;
    };
    *seq += 1;
    let ts = metadata
      .get("timestamp")
      .and_then(Value::as_f64)
      .unwrap_or(0.0);
    let mut frame = Vec::with_capacity(16 + jpeg.len());
    frame.extend_from_slice(&seq.to_le_bytes());
    frame.extend_from_slice(&ts.to_le_bytes());
    frame.extend_from_slice(&jpeg);
    // watch 只保留最新：发送端永不阻塞，ack 不等解码/渲染。
    let _ = frame_tx.send(Some(std::sync::Arc::new(frame)));
  }

  fn emit_state(app: &AppHandle, uuid: &str, state: Value) {
    let mut payload = state;
    payload["uuid"] = json!(uuid);
    let _ = app.emit_to("manager", "remote-view-state", payload);
  }

  async fn attach(
    client: &mut Client,
    pending: &mut HashMap<u64, Pending>,
    target_id: &str,
  ) -> Result<(), String> {
    let id = client
      .send_call(
        "Target.attachToTarget",
        json!({ "targetId": target_id, "flatten": true }),
        false,
      )
      .await?;
    pending.insert(id, Pending::Attach(target_id.to_string()));
    Ok(())
  }

  enum Pending {
    Attach(String),
    Targets,
    Screenshot,
    History(String),
    WindowForTarget,
    MinimizeCheck(u64, u8),
    BoundsVerify(u64, u8),
    Cursor,
  }

  pub async fn run(
    app: AppHandle,
    uuid: String,
    generation: u64,
    port: u16,
    path: String,
    mut width: u32,
    mut height: u32,
    mut scale: f64,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<RemoteCommand>,
    frame_tx: tokio::sync::watch::Sender<Option<std::sync::Arc<Vec<u8>>>>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
  ) {
    let result = run_inner(
      &app, &uuid, port, &path, &mut width, &mut height, &mut scale, &mut rx, &frame_tx,
    )
    .await;
    // 旧 run 结束只删自己那份（代次比对），不删重开的新会话；
    // listener 随会话关、token 作废、已连 WS 断开。
    let _ = shutdown_tx.send(true);
    remove_if_generation(&uuid, generation);
    match result {
      Ok(()) => emit_state(&app, &uuid, json!({ "ended": true })),
      Err(e) => emit_state(&app, &uuid, json!({ "ended": true, "error": e })),
    }
  }

  #[allow(clippy::too_many_arguments)]
  async fn run_inner(
    app: &AppHandle,
    uuid: &str,
    port: u16,
    path: &str,
    width: &mut u32,
    height: &mut u32,
    scale: &mut f64,
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<RemoteCommand>,
    frame_tx: &tokio::sync::watch::Sender<Option<std::sync::Arc<Vec<u8>>>>,
  ) -> Result<(), String> {
    eprintln!("[remote-view] connecting cdp port {port}");
    let url = format!("ws://127.0.0.1:{port}{path}");
    let (ws, _) = tokio::time::timeout(
      Duration::from_secs(3),
      tokio_tungstenite::connect_async(url.as_str()),
    )
    .await
    .map_err(|_| "连接远程画面通道超时".to_string())?
    .map_err(|e| format!("连接远程画面通道失败: {e}"))?;
    let mut client = Client {
      ws,
      next_id: 0,
      session_id: None,
      target_id: None,
    };
    let mut pending: HashMap<u64, Pending> = HashMap::new();
    let mut seen_targets: HashSet<String> = HashSet::new();
    let mut streaming = true;
    let mut last_state = String::new();
    let mut frame_seq: u64 = 0;
    // 锁高清（2026-12-27 Boss 决定）：恒定全尺寸 quality 90，不动态降质；
    // 降质切换是画面模糊+闪烁主因，本地回环带宽够，CPU 代价可接受。
    let mut last_mouse: Option<(i64, i64)> = None;
    let mut last_cursor_query = std::time::Instant::now() - Duration::from_secs(10);
    let mut last_cursor = String::new();
    let mut poll = tokio::time::interval(Duration::from_millis(900));
    let mut minimize_window: Option<u64> = None;
    let mut minimize_tries: u8 = 0;
    // 帧到达计数/无帧兜底：黑屏不能静默，3s 无帧换策略重试。
    let mut frames_total: u64 = 0;
    let mut last_frame_at = std::time::Instant::now();
    let mut streaming_since = std::time::Instant::now();
    let mut fallback_stage: u8 = 0; // 0 无 1 focus 仿真+重启推流 2 移出屏幕外
    let mut window_id_known: Option<u64> = None;
    let mut taskbar = TaskbarHider::new(port);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // 先拿标签页列表，attach 后由 Attach 响应驱动后续初始化。
    let id = client.send_call("Target.getTargets", json!({}), false).await?;
    pending.insert(id, Pending::Targets);

    loop {
      tokio::select! {
        cmd = rx.recv() => {
          let Some(cmd) = cmd else { return Ok(()) };
          match cmd {
            RemoteCommand::Stop => {
              if streaming {
                let _ = client.send_call("Page.stopScreencast", json!({}), true).await;
              }
              return Ok(());
            }
            RemoteCommand::Pause => {
              streaming = false;
              let _ = client.send_call("Page.stopScreencast", json!({}), true).await;
            }
            RemoteCommand::Resume => {
              streaming = true;
              streaming_since = std::time::Instant::now();
              last_frame_at = std::time::Instant::now();
              fallback_stage = 0;
              start_screencast(&mut client, *width, *height, *scale).await?;
              screenshot(&mut client, &mut pending).await?;
            }
            RemoteCommand::Resize { width: w, height: h, scale: s } => {
              *width = w.max(200); *height = h.max(200); *scale = s.clamp(0.5, 3.0);
              apply_metrics(&mut client, *width, *height, *scale).await?;
              if streaming {
                let _ = client.send_call("Page.stopScreencast", json!({}), true).await;
                start_screencast(&mut client, *width, *height, *scale).await?;
                screenshot(&mut client, &mut pending).await?;
              }
            }
            RemoteCommand::Input(event) => {
              let is_move = event.get("type").and_then(Value::as_str) == Some("mouseMoved");
              if is_move {
                last_mouse = Some((
                  event.get("x").and_then(Value::as_i64).unwrap_or(0),
                  event.get("y").and_then(Value::as_i64).unwrap_or(0),
                ));
              }
              forward_input(&mut client, &event).await?;
              // 光标样式跟随：节流查 elementFromPoint 的 computed cursor。
              if is_move && streaming && client.session_id.is_some()
                && last_cursor_query.elapsed() > Duration::from_millis(120)
              {
                if let Some((x, y)) = last_mouse {
                  last_cursor_query = std::time::Instant::now();
                  let expr = format!(
                    "(()=>{{const e=document.elementFromPoint({x},{y});return e?getComputedStyle(e).cursor:'default'}})()"
                  );
                  if let Ok(id) = client.send_call(
                    "Runtime.evaluate",
                    json!({ "expression": expr, "returnByValue": true }),
                    true,
                  ).await {
                    pending.insert(id, Pending::Cursor);
                  }
                }
              }
            }
            RemoteCommand::Navigate { action, url } => {
              match action.as_str() {
                "goto" => {
                  if let Some(raw) = url {
                    let target = normalize_nav_url(&raw);
                    client.send_call("Page.navigate", json!({ "url": target }), true).await?;
                  }
                }
                "reload" => { client.send_call("Page.reload", json!({}), true).await?; }
                "back" | "forward" => {
                  let id = client.send_call("Page.getNavigationHistory", json!({}), true).await?;
                  pending.insert(id, Pending::History(action));
                }
                _ => {}
              }
            }
          }
        }
        _ = poll.tick() => {
          // 任务栏隐藏：每轮复查，新弹窗/新窗口也一并藏（切号 pause 期间同样保持隐藏）。
          taskbar.tick(app, uuid);
          // 最小化未验证成功就重试（最多 5 次），失败明确提示不静默。
          if let Some(window_id) = minimize_window {
            if minimize_tries < 5 {
              minimize_tries += 1;
              let id = client.send_call(
                "Browser.setWindowBounds",
                json!({ "windowId": window_id, "bounds": { "windowState": "minimized" } }),
                false,
              ).await?;
              pending.insert(id, Pending::MinimizeCheck(window_id, minimize_tries));
            }
          }
          // 无帧兜底：streaming 且 3s 无帧，依次 focus 仿真+重启推流、
          // 移出屏幕外（最小化被合成器节流时窗口保持 normal 状态出帧）。
          if streaming && client.session_id.is_some()
            && last_frame_at.elapsed() > Duration::from_secs(3)
            && streaming_since.elapsed() > Duration::from_secs(3)
          {
            if fallback_stage == 0 {
              fallback_stage = 1;
              last_frame_at = std::time::Instant::now();
              eprintln!("[remote-view] no frames 3s, fallback focus-emulation");
              emit_state(app, uuid, json!({ "notice": "3 秒无画面，正在换策略重试…" }));
              let _ = client.send_call("Emulation.setFocusEmulationEnabled", json!({ "enabled": true }), true).await;
              let _ = client.send_call("Page.stopScreencast", json!({}), true).await;
              start_screencast(&mut client, *width, *height, *scale).await?;
              screenshot(&mut client, &mut pending).await?;
            } else if fallback_stage == 1 {
              fallback_stage = 2;
              last_frame_at = std::time::Instant::now();
              eprintln!("[remote-view] still no frames, fallback offscreen window");
              emit_state(app, uuid, json!({ "notice": "仍无画面，改把 Chrome 移出屏幕外重试…" }));
              if let Some(window_id) = window_id_known {
                let _ = client.send_call("Browser.setWindowBounds", json!({
                  "windowId": window_id,
                  "bounds": { "left": -32000, "top": -32000, "windowState": "normal" }
                }), false).await;
              }
              let _ = client.send_call("Page.stopScreencast", json!({}), true).await;
              start_screencast(&mut client, *width, *height, *scale).await?;
              screenshot(&mut client, &mut pending).await?;
            } else if fallback_stage == 2 {
              fallback_stage = 3;
              emit_state(app, uuid, json!({
                "error": "远程画面无帧：已重试 focus 仿真与移出屏幕外仍无画面，可点退出远程后重开，或看日志 [remote-view]"
              }));
            }
          }
          let id = client.send_call("Target.getTargets", json!({}), false).await?;
          pending.insert(id, Pending::Targets);
        }
        message = client.ws.next() => {
          let Some(message) = message else {
            return Err("远程画面通道已断开（浏览器可能已关闭）".to_string());
          };
          let message = message.map_err(|e| format!("远程画面通道读取失败: {e}"))?;
          let Message::Text(text) = message else { continue };
          let Ok(value) = serde_json::from_str::<Value>(&text) else { continue };
          if let Some(method) = value.get("method").and_then(Value::as_str) {
            if method == "Page.screencastFrame" {
              let params = value.get("params").cloned().unwrap_or(Value::Null);
              // ack 必须立即回：不等解码/渲染，否则帧率塌到个位数。
              if let Some(frame_id) = params.get("sessionId").cloned() {
                let _ = client.send_call(
                  "Page.screencastFrameAck",
                  json!({ "sessionId": frame_id }),
                  true,
                ).await;
              }
              if streaming {
                if let Some(data) = params.get("data").and_then(Value::as_str) {
                  frames_total += 1;
                  last_frame_at = std::time::Instant::now();
                  if frames_total == 1 || frames_total % 120 == 0 {
                    eprintln!("[remote-view] frames total {frames_total}");
                    emit_state(app, uuid, json!({ "frames": frames_total }));
                  }
                  push_frame(
                    frame_tx,
                    &mut frame_seq,
                    data,
                    params.get("metadata").unwrap_or(&Value::Null),
                  );
                }
              }
            }
            continue;
          }
          let Some(id) = value.get("id").and_then(Value::as_u64) else { continue };
          let Some(kind) = pending.remove(&id) else { continue };
          let result = value.get("result").cloned().unwrap_or(Value::Null);
          match kind {
            Pending::Attach(target_id) => {
              eprintln!("[remote-view] attached target");
              client.session_id = result
                .get("sessionId")
                .and_then(Value::as_str)
                .map(str::to_string);
              client.target_id = Some(target_id.clone());
              client.send_call("Page.enable", json!({}), true).await?;
              let _ = client.send_call("Emulation.setFocusEmulationEnabled", json!({ "enabled": true }), true).await;
              streaming_since = std::time::Instant::now();
              last_frame_at = std::time::Instant::now();
              apply_metrics(&mut client, *width, *height, *scale).await?;
              // 最小化真窗口：画面在叠号里看，任务栏不占位；失败不拦。
              let id = client.send_call(
                "Browser.getWindowForTarget",
                json!({ "targetId": target_id }),
                false,
              ).await?;
              pending.insert(id, Pending::WindowForTarget);
              if streaming {
                start_screencast(&mut client, *width, *height, *scale).await?;
                screenshot(&mut client, &mut pending).await?;
              }
            }
            Pending::WindowForTarget => {
              match result.get("windowId").and_then(Value::as_u64) {
                Some(window_id) => {
                  window_id_known = Some(window_id);
                  eprintln!("[remote-view] minimize window {window_id}");
                  minimize_window = Some(window_id);
                  minimize_tries = 1;
                  let id = client.send_call(
                    "Browser.setWindowBounds",
                    json!({ "windowId": window_id, "bounds": { "windowState": "minimized" } }),
                    false,
                  ).await?;
                  pending.insert(id, Pending::MinimizeCheck(window_id, 1));
                }
                None => {
                  eprintln!("[remote-view] getWindowForTarget no windowId: {result}");
                  emit_state(app, uuid, json!({
                    "error": "没找到外部 Chrome 窗口，无法最小化（画面仍可看）"
                  }));
                }
              }
            }
            Pending::MinimizeCheck(window_id, tries) => {
              let _ = window_id;
              if value.get("error").is_none() {
                // 接受不等于真最小化：查 bounds 状态验证。
                let id = client.send_call(
                  "Browser.getWindowBounds",
                  json!({ "windowId": window_id }),
                  false,
                ).await?;
                pending.insert(id, Pending::BoundsVerify(window_id, tries));
              } else {
                eprintln!("[remote-view] minimize rejected: {value}");
                if tries >= 5 {
                  minimize_window = None;
                  emit_state(app, uuid, json!({
                    "error": "外部 Chrome 最小化失败，可手动最小化它（画面仍可看）"
                  }));
                }
              }
            }
            Pending::BoundsVerify(window_id, tries) => {
              let state = result.get("bounds")
                .and_then(|b| b.get("windowState"))
                .and_then(Value::as_str)
                .unwrap_or("?");
              eprintln!("[remote-view] window state {state} (try {tries})");
              if state == "minimized" {
                minimize_window = None;
              } else if tries >= 5 {
                minimize_window = None;
                // 最小化压不住就移出屏幕外：不占屏不抢焦点，normal 状态出帧。
                eprintln!("[remote-view] minimize failed, move offscreen");
                let _ = client.send_call("Browser.setWindowBounds", json!({
                  "windowId": window_id,
                  "bounds": { "left": -32000, "top": -32000, "windowState": "normal" }
                }), false).await;
                emit_state(app, uuid, json!({
                  "notice": "外部 Chrome 最小化失败，已移到屏幕外（画面仍在叠号里）"
                }));
              }
            }
            Pending::Screenshot => {
              if streaming {
                if let Some(data) = result.get("data").and_then(Value::as_str) {
                  frames_total += 1;
                  last_frame_at = std::time::Instant::now();
                  eprintln!("[remote-view] screenshot frame total {frames_total}");
                  push_frame(frame_tx, &mut frame_seq, data, &Value::Null);
                }
              }
            }
            Pending::Cursor => {
              let cur = result.get("result").and_then(|r| r.get("value"))
                .and_then(Value::as_str).unwrap_or("default").to_string();
              let mapped = match cur.as_str() {
                "pointer" => "pointer",
                "text" | "vertical-text" => "text",
                _ => "default",
              };
              if mapped != last_cursor {
                last_cursor = mapped.to_string();
                emit_state(app, uuid, json!({ "cursor": mapped }));
              }
            }
            Pending::History(action) => {
              let current = result.get("currentIndex").and_then(Value::as_i64).unwrap_or(0);
              let entries = result.get("entries").and_then(Value::as_array).cloned().unwrap_or_default();
              let next = if action == "back" { current - 1 } else { current + 1 };
              if next >= 0 && (next as usize) < entries.len() {
                if let Some(entry_id) = entries[next as usize].get("id").cloned() {
                  client.send_call(
                    "Page.navigateToHistoryEntry",
                    json!({ "entryId": entry_id }),
                    true,
                  ).await?;
                }
              }
            }
            Pending::Targets => {
              let pages: Vec<(String, String, String)> = result
                .get("targetInfos")
                .and_then(Value::as_array)
                .map(|infos| {
                  infos.iter()
                    .filter(|t| t.get("type").and_then(Value::as_str) == Some("page"))
                    .filter_map(|t| Some((
                      t.get("targetId")?.as_str()?.to_string(),
                      t.get("url").and_then(Value::as_str).unwrap_or("").to_string(),
                      t.get("title").and_then(Value::as_str).unwrap_or("").to_string(),
                    )))
                    .collect()
                })
                .unwrap_or_default();
              if pages.is_empty() {
                return Err("远程浏览器没有打开的页面".to_string());
              }
              // 新标签/弹窗自动跟随；当前页被关则回落第一页。
              let fresh: Vec<&(String, String, String)> = pages.iter()
                .filter(|(tid, _, _)| !seen_targets.contains(tid))
                .collect();
              let current_alive = client.target_id.as_ref()
                .is_some_and(|tid| pages.iter().any(|(p, _, _)| p == tid));
              let want = if !seen_targets.is_empty() && !fresh.is_empty() {
                Some(fresh[fresh.len() - 1].0.clone())
              } else if !current_alive {
                Some(pages.iter()
                  .find(|(_, u, _)| u.starts_with("https://muse.ai"))
                  .unwrap_or(&pages[0]).0.clone())
              } else {
                None
              };
              seen_targets = pages.iter().map(|(tid, _, _)| tid.clone()).collect();
              if let Some(target_id) = want {
                if client.session_id.is_some() {
                  let _ = client.send_call("Page.stopScreencast", json!({}), true).await;
                }
                attach(&mut client, &mut pending, &target_id).await?;
              }
              if let Some((_, url, title)) = pages.iter()
                .find(|(tid, _, _)| Some(tid) == client.target_id.as_ref())
                .or_else(|| pages.first())
              {
                let state = json!({
                  "url": url, "title": title, "tabs": pages.len(), "streaming": streaming,
                });
                let key = state.to_string();
                if key != last_state {
                  last_state = key;
                  emit_state(app, uuid, state);
                }
              }
            }
          }
        }
      }
    }
  }

  async fn apply_metrics(
    client: &mut Client,
    width: u32,
    height: u32,
    scale: f64,
  ) -> Result<(), String> {
    client
      .send_call(
        "Emulation.setDeviceMetricsOverride",
        json!({
          "width": width, "height": height,
          "deviceScaleFactor": scale, "mobile": false,
        }),
        true,
      )
      .await?;
    Ok(())
  }

  async fn start_screencast(
    client: &mut Client,
    width: u32,
    height: u32,
    scale: f64,
  ) -> Result<(), String> {
    // 帧像素与面板实际像素 1:1（CSS 尺寸 × DPR），锁高清不降质。
    let factor = scale;
    client
      .send_call(
        "Page.startScreencast",
        json!({
          "format": "jpeg",
          "quality": 90,
          "maxWidth": ((width as f64) * factor) as u32,
          "maxHeight": ((height as f64) * factor) as u32,
          "everyNthFrame": 1,
          "sendLastFrame": true,
          "maxFramesInFlight": 2,
        }),
        true,
      )
      .await?;
    Ok(())
  }

  async fn screenshot(
    client: &mut Client,
    pending: &mut HashMap<u64, Pending>,
  ) -> Result<(), String> {
    let id = client
      .send_call(
        "Page.captureScreenshot",
        json!({ "format": "jpeg", "quality": 90 }),
        true,
      )
      .await?;
    pending.insert(id, Pending::Screenshot);
    Ok(())
  }

  async fn forward_input(client: &mut Client, event: &Value) -> Result<(), String> {
    let kind = event.get("kind").and_then(Value::as_str).unwrap_or("");
    match kind {
      "mouse" => {
        client
          .send_call(
            "Input.dispatchMouseEvent",
            json!({
              "type": event.get("type").cloned().unwrap_or(json!("mouseMoved")),
              "x": event.get("x").cloned().unwrap_or(json!(0)),
              "y": event.get("y").cloned().unwrap_or(json!(0)),
              "button": event.get("button").cloned().unwrap_or(json!("none")),
              "buttons": event.get("buttons").cloned().unwrap_or(json!(0)),
              "clickCount": event.get("clickCount").cloned().unwrap_or(json!(0)),
              "modifiers": event.get("modifiers").cloned().unwrap_or(json!(0)),
              "deltaX": event.get("deltaX").cloned().unwrap_or(json!(0)),
              "deltaY": event.get("deltaY").cloned().unwrap_or(json!(0)),
            }),
            true,
          )
          .await?;
      }
      "key" => {
        client
          .send_call(
            "Input.dispatchKeyEvent",
            json!({
              "type": event.get("type").cloned().unwrap_or(json!("keyDown")),
              "key": event.get("key").cloned().unwrap_or(json!("")),
              "code": event.get("code").cloned().unwrap_or(json!("")),
              "text": event.get("text").cloned().unwrap_or(json!("")),
              "unmodifiedText": event.get("text").cloned().unwrap_or(json!("")),
              "windowsVirtualKeyCode": event.get("keyCode").cloned().unwrap_or(json!(0)),
              "nativeVirtualKeyCode": event.get("keyCode").cloned().unwrap_or(json!(0)),
              "modifiers": event.get("modifiers").cloned().unwrap_or(json!(0)),
              "autoRepeat": event.get("repeat").cloned().unwrap_or(json!(false)),
            }),
            true,
          )
          .await?;
      }
      "text" => {
        // 中文输入法 composition 上屏走 insertText，一次整段插入。
        if let Some(text) = event.get("text").and_then(Value::as_str) {
          if !text.is_empty() {
            client
              .send_call("Input.insertText", json!({ "text": text }), true)
              .await?;
          }
        }
      }
      _ => {}
    }
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn query_token_exact_match() {
    assert!(query_token_matches(Some("token=abc"), "abc"));
    assert!(query_token_matches(Some("x=1&token=abc"), "abc"));
    assert!(!query_token_matches(Some("token=abcd"), "abc"));
    assert!(!query_token_matches(Some("x=abc"), "abc"));
    assert!(!query_token_matches(Some("token"), "abc"));
    assert!(!query_token_matches(None, "abc"));
  }

  #[test]
  fn nav_url_normalization() {
    assert_eq!(normalize_nav_url("https://muse.ai/"), "https://muse.ai/");
    assert_eq!(normalize_nav_url("example.com/x"), "https://example.com/x");
    assert_eq!(
      normalize_nav_url("淘宝 标题"),
      "https://www.google.com/search?q=%E6%B7%98%E5%AE%9D+%E6%A0%87%E9%A2%98"
    );
  }
}
