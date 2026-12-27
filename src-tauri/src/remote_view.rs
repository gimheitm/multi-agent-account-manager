#![cfg_attr(not(windows), allow(dead_code))]

// CDP 远程画面实验版（2026-12-27 Boss 批准）：外部 Chrome 后台/最小化
// 运行，叠号面板显示 Page.startScreencast 的 JPEG 帧，鼠标/键盘/滚轮
// 经 CDP Input 转发，扩展在真 Chrome 里完整运行。每账号一份会话：
// 切走只停推流（Page.stopScreencast），Chrome 与标签页保活；切回恢复
// 推流并先抓一帧静态图立即上屏。帧只 emit_to manager 窗口，绝不广播
// 给账号页；日志不记页面内容/URL 细节/Cookie。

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
  tx: tokio::sync::mpsc::UnboundedSender<RemoteCommand>,
  ws_url: String,
}

pub fn ws_url(uuid: &str) -> Option<String> {
  sessions()
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .get(uuid)
    .map(|s| s.ws_url.clone())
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
    .send(cmd)
    .map_err(|_| "远程画面会话已结束".to_string())
}

pub fn stop(uuid: &str) {
  if let Some(session) = sessions()
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .remove(uuid)
  {
    let _ = session.tx.send(RemoteCommand::Stop);
  }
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
  if is_active(&uuid) {
    send(&uuid, RemoteCommand::Resume)?;
    return Ok(ws_url(&uuid).unwrap_or_default());
  }
  let (port, path, _profile) = crate::external_browser::cdp_endpoint(&app_data_dir, &uuid)
    .await
    .ok_or_else(|| "外部浏览器未运行，无法开启远程画面".to_string())?;
  // 本地回环二进制帧通道：只绑 127.0.0.1 随机端口 + 一次性 token，
  // 帧走 WS binary，不走 base64/JSON 大包。
  let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
    .await
    .map_err(|e| format!("远程画面帧通道绑定失败: {e}"))?;
  let addr = listener
    .local_addr()
    .map_err(|e| format!("远程画面帧通道地址失败: {e}"))?;
  let token = {
    use sha2::{Digest, Sha256};
    let seed = format!(
      "{}-{}-{}",
      std::process::id(),
      uuid,
      std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
    );
    format!("{:x}", Sha256::digest(seed.as_bytes()))
  };
  let ws_url = format!("ws://{addr}/frame?token={token}");
  let (frame_tx, frame_rx) =
    tokio::sync::watch::channel::<Option<std::sync::Arc<Vec<u8>>>>(None);
  tokio::spawn(imp::serve_frames(listener, token, frame_rx));
  let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
  sessions().lock().unwrap_or_else(|e| e.into_inner()).insert(
    uuid.clone(),
    Session {
      tx,
      ws_url: ws_url.clone(),
    },
  );
  tokio::spawn(imp::run(
    app, uuid, port, path, width, height, scale, rx, frame_tx,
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
  ) {
    loop {
      let Ok((stream, _)) = listener.accept().await else {
        return;
      };
      let token = token.clone();
      let mut rx = frame_rx.clone();
      tokio::spawn(async move {
        let check = |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                     resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
          if req.uri().query().is_some_and(|q| q.contains(&token)) {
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
          if rx.changed().await.is_err() {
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
      });
    }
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
    Ignore,
  }

  pub async fn run(
    app: AppHandle,
    uuid: String,
    port: u16,
    path: String,
    mut width: u32,
    mut height: u32,
    mut scale: f64,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<RemoteCommand>,
    frame_tx: tokio::sync::watch::Sender<Option<std::sync::Arc<Vec<u8>>>>,
  ) {
    let result = run_inner(
      &app, &uuid, port, &path, &mut width, &mut height, &mut scale, &mut rx, &frame_tx,
    )
    .await;
    sessions()
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .remove(&uuid);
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
    // 动态画质：滚动/拖动降质降分辨率保帧率，停稳补高清。
    let mut low_quality = false;
    let mut last_motion = std::time::Instant::now() - Duration::from_secs(10);
    let mut last_quality_switch = std::time::Instant::now() - Duration::from_secs(10);
    let mut poll = tokio::time::interval(Duration::from_millis(900));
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
              start_screencast(&mut client, *width, *height, *scale, low_quality).await?;
              screenshot(&mut client, &mut pending).await?;
            }
            RemoteCommand::Resize { width: w, height: h, scale: s } => {
              *width = w.max(200); *height = h.max(200); *scale = s.clamp(0.5, 3.0);
              apply_metrics(&mut client, *width, *height, *scale).await?;
              if streaming {
                let _ = client.send_call("Page.stopScreencast", json!({}), true).await;
                start_screencast(&mut client, *width, *height, *scale, low_quality).await?;
                screenshot(&mut client, &mut pending).await?;
              }
            }
            RemoteCommand::Input(event) => {
              let motion = event.get("type").and_then(Value::as_str)
                .is_some_and(|t| t == "mouseWheel")
                || (event.get("type").and_then(Value::as_str) == Some("mouseMoved")
                  && event.get("buttons").and_then(Value::as_u64).unwrap_or(0) > 0);
              forward_input(&mut client, &event).await?;
              if motion {
                last_motion = std::time::Instant::now();
                if streaming && !low_quality
                  && last_quality_switch.elapsed() > Duration::from_millis(800)
                {
                  low_quality = true;
                  last_quality_switch = std::time::Instant::now();
                  let _ = client.send_call("Page.stopScreencast", json!({}), true).await;
                  start_screencast(&mut client, *width, *height, *scale, true).await?;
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
          if streaming && low_quality
            && last_motion.elapsed() > Duration::from_millis(700)
            && last_quality_switch.elapsed() > Duration::from_millis(800)
          {
            low_quality = false;
            last_quality_switch = std::time::Instant::now();
            let _ = client.send_call("Page.stopScreencast", json!({}), true).await;
            start_screencast(&mut client, *width, *height, *scale, false).await?;
            screenshot(&mut client, &mut pending).await?;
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
            Pending::Ignore => {}
            Pending::Attach(target_id) => {
              client.session_id = result
                .get("sessionId")
                .and_then(Value::as_str)
                .map(str::to_string);
              client.target_id = Some(target_id.clone());
              client.send_call("Page.enable", json!({}), true).await?;
              apply_metrics(&mut client, *width, *height, *scale).await?;
              // 最小化真窗口：画面在叠号里看，任务栏不占位；失败不拦。
              let id = client.send_call(
                "Browser.getWindowForTarget",
                json!({ "targetId": target_id }),
                false,
              ).await?;
              pending.insert(id, Pending::WindowForTarget);
              if streaming {
                start_screencast(&mut client, *width, *height, *scale, low_quality).await?;
                screenshot(&mut client, &mut pending).await?;
              }
            }
            Pending::WindowForTarget => {
              if let Some(window_id) = result.get("windowId").cloned() {
                let id = client.send_call(
                  "Browser.setWindowBounds",
                  json!({ "windowId": window_id, "bounds": { "windowState": "minimized" } }),
                  false,
                ).await?;
                pending.insert(id, Pending::Ignore);
              }
            }
            Pending::Screenshot => {
              if streaming {
                if let Some(data) = result.get("data").and_then(Value::as_str) {
                  push_frame(frame_tx, &mut frame_seq, data, &Value::Null);
                }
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
    low_quality: bool,
  ) -> Result<(), String> {
    // 帧像素与面板实际像素 1:1（CSS 尺寸 × DPR）；低质档降到 75%。
    let factor = scale * if low_quality { 0.75 } else { 1.0 };
    client
      .send_call(
        "Page.startScreencast",
        json!({
          "format": "jpeg",
          "quality": if low_quality { 55 } else { 88 },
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
        json!({ "format": "jpeg", "quality": 70 }),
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
  fn nav_url_normalization() {
    assert_eq!(normalize_nav_url("https://muse.ai/"), "https://muse.ai/");
    assert_eq!(normalize_nav_url("example.com/x"), "https://example.com/x");
    assert_eq!(
      normalize_nav_url("淘宝 标题"),
      "https://www.google.com/search?q=%E6%B7%98%E5%AE%9D+%E6%A0%87%E9%A2%98"
    );
  }
}
