#[cfg(desktop)]
mod browser_bridge;
mod doc_extract;
mod external_browser;
mod group_attachments;
mod group_context;
mod group_transport;
mod mime_sniff;
#[cfg_attr(not(desktop), allow(dead_code))]
mod page_obs;
mod platform;
mod protocol_client;
mod protocol_hark;
mod protocol_muse;
mod providers;
mod proxy_bridge;
mod proxy_pool;
mod hidden_browser;
mod session_manager;
mod site_adapters;
mod storage;
mod sync_bundle;
mod updater;

use platform::ProxyTestResult;
use session_manager::{
  ExternalBrowserOpenResult, ImportSyncBundleResponse, ManagerSnapshot, ScanQrResult,
  SessionManager, APP_TITLE,
};
use site_adapters::SiteAdaptersSnapshot;
use storage::{
  AccountKey, BrowserBridgeStatus, ExternalAgentKind, GroupMemberRole, GroupSharedSkill,
  GroupWorkflowMode,
};
use sync_bundle::{
  ExportSyncBundleResponse, LanSyncShareInfo, WebDavPushResult, WebDavTestResult,
};
#[cfg(desktop)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Manager, State};
use updater::{InstallUpdateOutcome, InstallUpdateRequest, UpdateCheckResult};

#[cfg(desktop)]
static QUIT_REQUESTED: AtomicBool = AtomicBool::new(false);

// Main-window geometry persistence ("window-state.json" in the app data dir).
// The window is restored after a full quit + relaunch: maximized or not, plus
// the restore rectangle (position + size in logical pixels) the user set.
// The manager child webview is laid out from the live window size, so a
// restored size is applied to it via one recompute after build (see setup).
#[cfg(desktop)]
const WINDOW_STATE_FILE: &str = "window-state.json";
#[cfg(desktop)]
const WINDOW_STATE_SAVE_THROTTLE_MS: u64 = 500;
#[cfg(desktop)]
const DEFAULT_WINDOW_WIDTH: f64 = 1240.0;
#[cfg(desktop)]
const DEFAULT_WINDOW_HEIGHT: f64 = 800.0;
#[cfg(desktop)]
const MIN_WINDOW_WIDTH: f64 = 760.0;
#[cfg(desktop)]
const MIN_WINDOW_HEIGHT: f64 = 520.0;

/// Unix millis of the last window-state write. Moved/Resized save at most
/// once per `WINDOW_STATE_SAVE_THROTTLE_MS`; real exits always save
/// immediately (CloseRequested and the tray quit action), so the throttled
/// save is only a crash / kill fallback.
#[cfg(desktop)]
static LAST_WINDOW_STATE_SAVE_MS: AtomicU64 = AtomicU64::new(0);
/// Resize 合并序号（上游 v0.9.1）：拖拽时 Resized 逐帧涌入，每次事件
/// 递增序号并延迟 16ms，只有最后一帧真正 recompute 布局。
#[cfg(desktop)]
static RESIZE_LAYOUT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Last known maximized state. Kept in sync by the window-event handler
/// (observed on every Resized/Moved) and the top-bar maximize button
/// (intent). Saves consult this instead of trusting `is_maximized()` alone:
/// tao applies maximize/unmaximize asynchronously (PostMessage to the
/// event-loop thread), so right after the user clicks maximize the live
/// query can still read false — and a quit in that gap would record the
/// wrong state. That is the fresh-install hole: with no earlier save on
/// disk, the quit save is the only record, and it can land before the
/// maximize applies. Seeded from the restored record at startup, because
/// a maximized restore fires no Resized event (build() maximizes before
/// the event handler is attached).
#[cfg(desktop)]
static WINDOW_STATE_MAXIMIZED: AtomicBool = AtomicBool::new(false);

/// When window_control last toggled maximize (ms, window_state_now_ms).
/// tao applies maximize/unmaximize asynchronously, so a Resized event can
/// fire while is_maximized() still reports the pre-click state; a flag
/// update from that stale read would clobber the fresh intent and the next
/// save would record the wrong maximized flag (quit maximized, reopen
/// restored). Within a short window after a toggle the intent flag is
/// authoritative and Resized-driven updates are skipped; save_window_state
/// trusts the intent flag in that window and the live state otherwise.
#[cfg(desktop)]
static WINDOW_STATE_TOGGLE_AT_MS: AtomicU64 = AtomicU64::new(0);

/// Persisted main-window geometry. The stored rectangle is the *restore*
/// rectangle: while the window is maximized we keep it untouched and only
/// flip `maximized` (outer_position/inner_size report the maximized
/// geometry, not the restore rectangle).
#[cfg(desktop)]
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
struct WindowState {
  x: f64,
  y: f64,
  width: f64,
  height: f64,
  maximized: bool,
}

#[cfg(desktop)]
fn window_state_path(app: &AppHandle) -> Option<std::path::PathBuf> {
  app
    .path()
    .app_data_dir()
    .ok()
    .map(|dir| dir.join(WINDOW_STATE_FILE))
}

#[cfg(desktop)]
fn window_state_now_ms() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}


/// (x, y, width, height); units are whatever the caller is consistent in
/// (logical for the persisted record, physical for the live window).
#[cfg(desktop)]
type WindowRect = (f64, f64, f64, f64);

#[cfg(desktop)]
fn rect_intersection(a: WindowRect, b: WindowRect) -> (f64, f64) {
  let w = (a.0 + a.2).min(b.0 + b.2) - a.0.max(b.0);
  let h = (a.1 + a.3).min(b.1 + b.3) - a.1.max(b.1);
  (w.max(0.0), h.max(0.0))
}

#[cfg(desktop)]
fn monitor_work_rect(m: &tauri::Monitor, logical: bool) -> Option<WindowRect> {
  let scale = if logical { m.scale_factor() } else { 1.0 };
  if !(scale > 0.0) || !scale.is_finite() {
    return None;
  }
  let area = m.work_area();
  Some((
    area.position.x as f64 / scale,
    area.position.y as f64 / scale,
    area.size.width as f64 / scale,
    area.size.height as f64 / scale,
  ))
}

/// True when the live main window is not usefully on any monitor: bad
/// coordinates (e.g. -32000 left behind by a stray drag), an implausibly
/// small frame, or almost no overlap with any work area. Maximized and
/// minimized windows are never "bad" here — a maximized window is on
/// screen by construction, and a minimized one legitimately reports
/// (-32000, -32000) until it is restored.
#[cfg(desktop)]
pub(crate) fn main_window_geometry_bad(app: &AppHandle, win: &tauri::Window) -> bool {
  if win.is_maximized().unwrap_or(false) || win.is_minimized().unwrap_or(false) {
    return false;
  }
  let (Ok(pos), Ok(size)) = (win.outer_position(), win.outer_size()) else {
    return false;
  };
  let rect = (
    pos.x as f64,
    pos.y as f64,
    size.width as f64,
    size.height as f64,
  );
  if rect.2 < 400.0 || rect.3 < 300.0 {
    return true;
  }
  let Ok(monitors) = app.available_monitors() else {
    return false;
  };
  if monitors.is_empty() {
    return false;
  }
  !monitors.iter().any(|m| {
    monitor_work_rect(m, false).is_some_and(|work| {
      let (w, h) = rect_intersection(rect, work);
      w >= 100.0 && h >= 40.0
    })
  })
}

#[cfg(desktop)]
fn reset_main_window_geometry(app: &AppHandle, win: &tauri::Window) {
  let monitor = app
    .primary_monitor()
    .ok()
    .flatten()
    .or_else(|| app.available_monitors().ok().and_then(|m| m.into_iter().next()));
  let Some(monitor) = monitor else {
    return;
  };
  let Some(work) = monitor_work_rect(&monitor, false) else {
    return;
  };
  let scale = monitor.scale_factor();
  let scale = if scale > 0.0 && scale.is_finite() { scale } else { 1.0 };
  // Default size, shrunk to fit a small work area, centered on it.
  let width = (DEFAULT_WINDOW_WIDTH * scale).min(work.2).max(1.0);
  let height = (DEFAULT_WINDOW_HEIGHT * scale).min(work.3).max(1.0);
  let _ = win.set_size(tauri::PhysicalSize::new(width as u32, height as u32));
  let _ = win.set_position(tauri::PhysicalPosition::new(
    (work.0 + (work.2 - width) / 2.0) as i32,
    (work.1 + (work.3 - height) / 2.0) as i32,
  ));
}

/// Tray / shortcut "show": always ends with a window the user can see and
/// grab. Unminimize, repair bad geometry (default size centered on the
/// primary monitor; maximized is left alone), then show and focus.
#[cfg(desktop)]
pub(crate) fn show_main_window_recovered(app: &AppHandle, win: &tauri::Window) {
  let was_minimized = win.is_minimized().unwrap_or(false);
  let _ = win.unminimize();
  if !was_minimized && main_window_geometry_bad(app, win) {
    reset_main_window_geometry(app, win);
  }
  let _ = win.show();
  let _ = win.set_focus();
  if was_minimized {
    // tao applies unminimize asynchronously off the event-loop thread, so
    // the frame still read (-32000, -32000) above and could not be judged.
    // Recheck once it has landed; a normally restored window is untouched.
    let app = app.clone();
    let win = win.clone();
    tauri::async_runtime::spawn(async move {
      tokio::time::sleep(std::time::Duration::from_millis(350)).await;
      if win.is_visible().unwrap_or(false)
        && !win.is_minimized().unwrap_or(false)
        && main_window_geometry_bad(&app, &win)
      {
        reset_main_window_geometry(&app, &win);
        let _ = win.show();
        let _ = win.set_focus();
      }
    });
  }
}

/// A start_dragging request travels through an async invoke; if the button
/// is already up by the time it lands, entering the native move loop is
/// exactly how a plain click used to carry the frameless window away.
#[cfg(all(desktop, windows))]
fn left_mouse_button_down() -> bool {
  extern "system" {
    fn GetAsyncKeyState(v_key: i32) -> i16;
  }
  // VK_LBUTTON; the high bit (sign) means currently down.
  unsafe { GetAsyncKeyState(0x01) < 0 }
}

#[cfg(desktop)]
fn load_window_state(app: &AppHandle) -> Option<WindowState> {
  let path = window_state_path(app)?;
  let raw = std::fs::read_to_string(path).ok()?;
  let mut state: WindowState = serde_json::from_str(&raw).ok()?;
  if !state.x.is_finite()
    || !state.y.is_finite()
    || !state.width.is_finite()
    || !state.height.is_finite()
    || state.width <= 0.0
    || state.height <= 0.0
  {
    return None;
  }
  // Clamp the restore rectangle into a work area that exists right now:
  // the monitor it overlaps most, or the primary when it overlaps none
  // (unplugged monitor, -32000 or other bad coordinates, a frame saved
  // mid-stray-drag). Size is kept where it fits, never below the minimum;
  // a maximized record stays maximized with a sane rectangle under it.
  let monitors = app.available_monitors().ok()?;
  let works: Vec<WindowRect> = monitors
    .iter()
    .filter_map(|m| monitor_work_rect(m, true))
    .collect();
  let primary = app
    .primary_monitor()
    .ok()
    .flatten()
    .and_then(|m| monitor_work_rect(&m, true));
  let rect = (state.x, state.y, state.width, state.height);
  let work = works
    .iter()
    .copied()
    .max_by(|a, b| {
      let area = |r: &WindowRect| {
        let (w, h) = rect_intersection(rect, *r);
        w * h
      };
      area(a).partial_cmp(&area(b)).unwrap_or(std::cmp::Ordering::Equal)
    })
    .filter(|r| {
      let (w, h) = rect_intersection(rect, *r);
      w > 0.0 && h > 0.0
    })
    .or(primary)
    .or_else(|| works.first().copied())?;
  state.width = state
    .width
    .clamp(MIN_WINDOW_WIDTH.min(work.2), work.2.max(MIN_WINDOW_WIDTH));
  state.height = state
    .height
    .clamp(MIN_WINDOW_HEIGHT.min(work.3), work.3.max(MIN_WINDOW_HEIGHT));
  let (iw, ih) = rect_intersection(rect, work);
  if iw < 100.0 || ih < 40.0 {
    // Almost nothing of it was on this monitor: center it instead of
    // pinning a sliver to an edge.
    state.x = work.0 + ((work.2 - state.width) / 2.0).max(0.0);
    state.y = work.1 + ((work.3 - state.height) / 2.0).max(0.0);
  } else {
    state.x = state.x.clamp(work.0, (work.0 + work.2 - state.width).max(work.0));
    state.y = state.y.clamp(work.1, (work.1 + work.3 - state.height).max(work.1));
  }
  Some(state)
}

#[cfg(desktop)]
fn save_window_state(app: &AppHandle, win: &tauri::Window) {
  // A minimized window reports (-32000, -32000); nothing it says about
  // geometry may overwrite the stored record, on any path.
  if win.is_minimized().unwrap_or(false) {
    return;
  }
  let Some(path) = window_state_path(app) else {
    return;
  };
  if let Some(parent) = path.parent() {
    let _ = std::fs::create_dir_all(parent);
  }
  let Ok(scale) = win.scale_factor() else {
    return;
  };
  if !(scale > 0.0) || !scale.is_finite() {
    return;
  }
  // Maximized state: the intent flag is authoritative only in a short
  // window after a window_control toggle (tao applies the change
  // asynchronously, so the live query lags the click). Outside that window
  // the live state is the truth — a Resized event can fire mid-transition
  // while is_maximized() still reports the old state, and a flag set from
  // that stale read must never overwrite a correct record. So: effective
  // maximized = intent if the toggle is fresh, else live.
  let intent_maximized = WINDOW_STATE_MAXIMIZED.load(Ordering::Relaxed);
  let live_maximized = win.is_maximized().unwrap_or(false);
  let toggle_recent = window_state_now_ms()
    .saturating_sub(WINDOW_STATE_TOGGLE_AT_MS.load(Ordering::Relaxed))
    < 1000;
  let effective_maximized = if toggle_recent {
    intent_maximized
  } else {
    live_maximized
  };
  if effective_maximized {
    // Maximized (or becoming maximized): keep the last stored restore
    // rectangle, only flip the flag. If nothing was ever stored, fall back
    // to the default rectangle (the load-time validation still applies on
    // the next start).
    let mut state: WindowState = std::fs::read_to_string(&path)
      .ok()
      .and_then(|raw| serde_json::from_str(&raw).ok())
      .unwrap_or(WindowState {
        x: 0.0,
        y: 0.0,
        width: DEFAULT_WINDOW_WIDTH,
        height: DEFAULT_WINDOW_HEIGHT,
        maximized: false,
      });
    state.maximized = true;
    if let Ok(json) = serde_json::to_string(&state) {
      let _ = std::fs::write(&path, json);
    }
    return;
  }
  if live_maximized {
    // Effective state says restored but the window is (still) maximized:
    // an unmaximize was just requested via window_control and has not
    // landed yet. Keep the stored restore rectangle and flip the flag
    // to false — never store the live (maximized) geometry as the restore
    // rectangle.
    let mut state: WindowState = std::fs::read_to_string(&path)
      .ok()
      .and_then(|raw| serde_json::from_str(&raw).ok())
      .unwrap_or(WindowState {
        x: 0.0,
        y: 0.0,
        width: DEFAULT_WINDOW_WIDTH,
        height: DEFAULT_WINDOW_HEIGHT,
        maximized: false,
      });
    state.maximized = false;
    if let Ok(json) = serde_json::to_string(&state) {
      let _ = std::fs::write(&path, json);
    }
    return;
  }
  // Steady restored state: record the live geometry, unless it is not
  // usefully on any monitor (stray drag, -32000) — then keep the stored
  // record instead of persisting a window nobody can find.
  if main_window_geometry_bad(app, win) {
    return;
  }
  let Ok(pos) = win.outer_position() else {
    return;
  };
  let Ok(size) = win.inner_size() else {
    return;
  };
  let state = WindowState {
    x: pos.x as f64 / scale,
    y: pos.y as f64 / scale,
    width: size.width as f64 / scale,
    height: size.height as f64 / scale,
    maximized: false,
  };
  if state.width < MIN_WINDOW_WIDTH - 20.0 || state.height < MIN_WINDOW_HEIGHT - 20.0 {
    return;
  }
  if let Ok(json) = serde_json::to_string(&state) {
    let _ = std::fs::write(&path, json);
  }
}

#[tauri::command]
async fn get_manager_state(mgr: State<'_, Arc<SessionManager>>) -> Result<ManagerSnapshot, String> {
  Ok(mgr.get_snapshot().await)
}

#[tauri::command]
async fn select_provider(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
) -> Result<ManagerSnapshot, String> {
  mgr.select_provider(&app, &provider_id).await
}

#[tauri::command]
async fn add_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  alias: String,
  proxy_url: Option<String>,
  timezone: Option<String>,
  raw_cookies: Option<String>,
) -> Result<ManagerSnapshot, String> {
  mgr
    .add_account(
      &app,
      &provider_id,
      &alias,
      proxy_url.as_deref(),
      timezone.as_deref(),
      raw_cookies.as_deref(),
    )
    .await
}

#[tauri::command]
async fn rename_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
  alias: String,
  proxy_url: Option<String>,
  timezone: Option<String>,
  custom_avatar_url: Option<String>,
  custom_still_avatar_url: Option<String>,
) -> Result<ManagerSnapshot, String> {
  mgr
    .update_account_settings(
      &app,
      &provider_id,
      &uuid,
      &alias,
      proxy_url.as_deref(),
      timezone.as_deref(),
      custom_avatar_url.as_deref(),
      custom_still_avatar_url.as_deref(),
    )
    .await
}

#[tauri::command]
async fn get_custom_avatar_video(
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
) -> Result<Option<String>, String> {
  mgr.get_custom_avatar_video(&provider_id, &uuid).await
}

#[tauri::command]
async fn copy_account_cookie(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以复制 Cookie".to_string());
  }
  mgr.copy_account_cookie(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn open_account_external_browser(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  restart: Option<bool>,
) -> Result<ExternalBrowserOpenResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开外部浏览器".to_string());
  }
  mgr
    .open_account_external_browser(&app, &provider_id, &uuid, restart.unwrap_or(false))
    .await
}


#[tauri::command]
async fn open_hidden_external_browser(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<String, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以隐藏打开浏览器".to_string());
  }
  mgr.open_hidden_external_browser(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn close_hidden_external_browser(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<String, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以关闭隐藏浏览器".to_string());
  }
  mgr.close_hidden_external_browser(&provider_id, &uuid).await
}

#[tauri::command]
async fn import_account_cookies(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  raw_cookies: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入 Cookie".to_string());
  }
  mgr
    .import_account_cookies(&app, &provider_id, &uuid, &raw_cookies)
    .await
}

#[tauri::command]
async fn reopen_hark_browser_login(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉起 Hark 登录".to_string());
  }
  mgr.reopen_hark_browser_login(&uuid).await
}

#[tauri::command]
async fn cancel_hark_browser_waiting(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以取消浏览器等待".to_string());
  }
  mgr.cancel_hark_browser_waiting(&app, &uuid).await
}

#[tauri::command]
async fn set_account_lightweight_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换轻量单聊模式".to_string());
  }
  mgr
    .set_account_lightweight_chat(&app, &provider_id, &uuid, enabled)
    .await
}

#[tauri::command]
async fn send_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  content: String,
  attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送单聊消息".to_string());
  }
  mgr
    .send_direct_message(&app, &provider_id, &uuid, &content, attachments)
    .await
}

#[tauri::command]
async fn resolve_direct_approval(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  msg_id: String,
  decision: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以处理单聊授权".to_string());
  }
  mgr
    .resolve_direct_approval(&app, &provider_id, &uuid, &msg_id, &decision)
    .await
}

#[tauri::command]
async fn clear_direct_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启新对话".to_string());
  }
  mgr.clear_direct_chat(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn cancel_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止单聊回复".to_string());
  }
  mgr
    .cancel_direct_message(&app, &provider_id, &uuid, &msg_id)
    .await
}

#[tauri::command]
async fn retry_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重试单聊回复".to_string());
  }
  mgr
    .retry_direct_message(&app, &provider_id, &uuid, &msg_id)
    .await
}

#[tauri::command]
async fn export_chat_markdown(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  filename: String,
  content: String,
) -> Result<session_manager::ExportChatMarkdownResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导出对话记录".to_string());
  }
  mgr.export_chat_markdown(&app, &filename, &content).await
}

#[tauri::command]
async fn set_protocol_capture_enabled(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换协议抓包诊断".to_string());
  }
  mgr.set_protocol_capture_enabled(&app, enabled).await
}

#[tauri::command]
async fn export_protocol_capture(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<session_manager::ExportProtocolCaptureResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导出协议抓包日志".to_string());
  }
  mgr.export_protocol_capture(&app).await
}

#[tauri::command]
async fn set_muse_page_state_log_enabled(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换页面状态日志".to_string());
  }
  mgr.set_muse_page_state_log_enabled(&app, enabled).await
}

#[tauri::command]
async fn get_muse_page_state_log_recent(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<page_obs::PageStateLogRecent, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以读取页面状态日志".to_string());
  }
  Ok(mgr.muse_page_state_log_recent().await)
}

#[tauri::command]
async fn clear_muse_page_state_log(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<page_obs::PageStateLogCleared, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以清空页面状态日志".to_string());
  }
  Ok(mgr.clear_muse_page_state_log().await)
}

#[tauri::command]
async fn remove_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.remove_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn reorder_accounts(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  ordered_uuids: Vec<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以调整账号顺序".to_string());
  }
  mgr.reorder_accounts(&provider_id, ordered_uuids).await
}

#[tauri::command]
async fn reveal_downloaded_file(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  download_id: u64,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开下载文件夹".to_string());
  }
  mgr.reveal_downloaded_file(download_id).await
}

#[tauri::command]
async fn switch_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.switch_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn prewarm_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以预热账号".to_string());
  }
  mgr.prewarm_account(&app, &provider_id, &uuid).await
}

/// 上游 v0.9.10：管理页点到可编辑元素时前端调用，把 Win32/WebView2
/// 键盘焦点真正送进 manager（可编辑元素守卫在前端，见 main.ts）。
#[tauri::command]
async fn focus_manager_webview(webview: tauri::Webview) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以请求焦点".to_string());
  }
  #[cfg(desktop)]
  platform::focus_desktop_webview(&webview);
  Ok(())
}

#[tauri::command]
async fn set_modal_active(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  active: bool,
) -> Result<(), String> {
  mgr.set_modal_active(&app, active).await
}

#[tauri::command]
async fn set_desktop_drawer_open(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  open: bool,
) -> Result<(), String> {
  mgr.set_desktop_drawer_open(&app, open).await
}

#[tauri::command]
async fn set_desktop_left_pane_width(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  width: f64,
  settle: Option<bool>,
) -> Result<(), String> {
  mgr
    .set_desktop_left_pane_width(&app, width, settle.unwrap_or(true))
    .await
}

#[tauri::command]
async fn set_split_view(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: Option<String>,
  uuid: Option<String>,
  ratio: Option<f64>,
  ratio_only: Option<bool>,
  settle: Option<bool>,
) -> Result<Option<ManagerSnapshot>, String> {
  mgr
    .set_split_view(
      &app,
      provider_id,
      uuid,
      ratio,
      ratio_only.unwrap_or(false),
      settle.unwrap_or(true),
    )
    .await
}

#[tauri::command]
async fn window_control(
  app: AppHandle,
  webview: tauri::Webview,
  action: String,
) -> Result<(), String> {
  // 管理页（manager）控制主窗口；链接弹窗（auth-popup-*）只能控制自己；其他一律拒绝。
  // 权限由 capability 授予，真正的边界在这里：弹窗拿不到主窗口，外部页面也拿不到任何窗口。
  let label = webview.label().to_string();
  let is_popup = label.starts_with("auth-popup-");
  if label != "manager" && !is_popup {
    return Err("无权控制窗口".to_string());
  }
  #[cfg(desktop)]
  {
    let win_opt = if is_popup {
      // get_window returns Option<Window>; get_webview_window would return
      // Option<WebviewWindow> and mismatch the other branch (E0308).
      // A WebviewWindow is registered as a window, so get_window finds it.
      app.get_window(&label)
    } else {
      app.get_window("main")
    };
    let Some(win) = win_opt else {
      return Ok(());
    };
    match action.as_str() {
      "start_dragging" => {
        // Drop late requests: the frontend only asks after real movement,
        // but the invoke is async and the button may be up by now.
        #[cfg(windows)]
        if !left_mouse_button_down() {
          return Ok(());
        }
        win.start_dragging().map_err(|e| format!("窗口拖拽失败: {e}"))?;
      }
      "minimize" => {
        win.minimize().map_err(|e| format!("最小化失败: {e}"))?;
      }
      "toggle_maximize" => {
        let max = win.is_maximized().unwrap_or(false);
        if max {
          win.unmaximize().map_err(|e| format!("还原窗口失败: {e}"))?;
        } else {
          win.maximize().map_err(|e| format!("最大化失败: {e}"))?;
        }
        // 只记录主窗口的最大化意图；弹窗不参与主窗口状态持久化。
        if !is_popup {
          WINDOW_STATE_MAXIMIZED.store(!max, Ordering::Relaxed);
          WINDOW_STATE_TOGGLE_AT_MS.store(window_state_now_ms(), Ordering::Relaxed);
          save_window_state(&app, &win);
        }
      }
      "close" => {
        win.close().map_err(|e| format!("关闭窗口失败: {e}"))?;
      }
      _ => {}
    }
  }
  #[cfg(not(desktop))]
  let _ = (app, action);
  Ok(())
}

#[tauri::command]
async fn open_official_site(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
) -> Result<ManagerSnapshot, String> {
  mgr.open_official_site(&app, &provider_id).await
}

#[tauri::command]
async fn resolve_uuid_conflict(
  mgr: State<'_, Arc<SessionManager>>,
  keep_provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.resolve_uuid_conflict(&keep_provider_id, &uuid).await
}

#[tauri::command]
async fn dismiss_notice(mgr: State<'_, Arc<SessionManager>>) -> Result<ManagerSnapshot, String> {
  Ok(mgr.dismiss_notice().await)
}

#[tauri::command]
async fn trigger_quota_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
) -> Result<ManagerSnapshot, String> {
  mgr.trigger_silent_sync(&app, true).await;
  Ok(mgr.get_snapshot().await)
}

#[tauri::command]
async fn test_account_proxy(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  proxy_url: String,
  uuid: Option<String>,
) -> Result<ProxyTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试代理连接".to_string());
  }
  mgr
    .test_account_proxy(&provider_id, &proxy_url, uuid.as_deref())
    .await
}

#[tauri::command]
async fn save_proxy_pool(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  name: String,
  raw_proxies: Vec<String>,
  raw_backup_proxies: Vec<String>,
  timezone: Option<String>,
  account_keys: Vec<AccountKey>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置代理池".to_string());
  }
  mgr
    .save_proxy_pool(&app, id.as_deref(), &name, &raw_proxies, &raw_backup_proxies, timezone.as_deref(), &account_keys)
    .await
}

#[tauri::command]
async fn delete_proxy_pool(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  pool_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除代理池".to_string());
  }
  mgr.delete_proxy_pool(&app, &pool_id).await
}

#[tauri::command]
async fn test_proxy_pool(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_ids: Vec<String>,
  raw_proxies: Vec<String>,
) -> Result<Vec<session_manager::ProxyPoolNodeTestResult>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测速代理池".to_string());
  }
  mgr.test_proxy_pool(&provider_ids, &raw_proxies).await
}

#[tauri::command]
async fn check_accounts_proxy_health(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
) -> Result<Vec<session_manager::AccountProxyHealthResult>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以检测代理延迟".to_string());
  }
  mgr.check_accounts_proxy_health(&app, &provider_id).await
}

#[tauri::command]
async fn proxy_assignment_action(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  action: String,
  provider_id: Option<String>,
  uuid: Option<String>,
  node_id: Option<String>,
  force: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以调整代理分配".to_string());
  }
  mgr
    .proxy_assignment_action(
      &app,
      &action,
      provider_id.as_deref(),
      uuid.as_deref(),
      node_id.as_deref(),
      force,
    )
    .await
}

#[tauri::command]
async fn preview_existing_proxy_migration(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<session_manager::ExistingProxyMigrationPreview, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以预览代理收池".to_string());
  }
  Ok(mgr.preview_existing_proxy_migration().await)
}

#[tauri::command]
async fn migrate_existing_proxies_to_pool(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  name: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以把独立代理收进池".to_string());
  }
  mgr.migrate_existing_proxies_to_pool(&app, name.as_deref()).await
}

#[tauri::command]
async fn reload_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以刷新账号".to_string());
  }
  mgr.reload_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn clear_account_data(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  force: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以清理账号缓存".to_string());
  }
  mgr
    .clear_account_data(&app, &provider_id, &uuid, force.unwrap_or(false))
    .await
}

#[tauri::command]
async fn update_app_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  minimize_to_tray: bool,
  global_shortcut: String,
  auto_approve: Option<bool>,
  isolate_same_proxy_keep_alive: Option<bool>,
  silent_sync_interval_mins: Option<u16>,
  enable_protocol_transport: Option<bool>,
  max_warm_desktop_views: Option<u8>,
  idle_reclaim_mins: Option<u16>,
  account_hotkeys_enabled: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改应用设置".to_string());
  }
  mgr
    .update_app_settings(
      &app,
      minimize_to_tray,
      &global_shortcut,
      auto_approve,
      isolate_same_proxy_keep_alive,
      silent_sync_interval_mins,
      enable_protocol_transport,
      max_warm_desktop_views,
      idle_reclaim_mins,
      account_hotkeys_enabled,
    )
    .await
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BrowserBridgeUpdateResponse {
  snapshot: ManagerSnapshot,
  status: BrowserBridgeStatus,
}

#[tauri::command]
async fn get_browser_bridge_status(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<BrowserBridgeStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看浏览器伴侣状态".to_string());
  }
  #[cfg(desktop)]
  {
    Ok(mgr.get_browser_bridge_status().await)
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Ok(BrowserBridgeStatus {
      supported: false,
      enabled: false,
      running: false,
      port: storage::DEFAULT_BROWSER_BRIDGE_PORT,
      connected_clients: 0,
      last_error: None,
      extension_dir: None,
    })
  }
}


#[tauri::command]
async fn update_browser_bridge_config(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
  port: u16,
  max_agent_steps: u8,
  require_approval_for_sensitive: bool,
  regenerate_token: Option<bool>,
) -> Result<BrowserBridgeUpdateResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置浏览器伴侣".to_string());
  }
  #[cfg(desktop)]
  {
    let (snapshot, status) = mgr
      .update_browser_bridge_config(
        &app,
        enabled,
        port,
        max_agent_steps,
        require_approval_for_sensitive,
        regenerate_token.unwrap_or(false),
      )
      .await?;
    Ok(BrowserBridgeUpdateResponse { snapshot, status })
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, enabled, port, max_agent_steps, require_approval_for_sensitive, regenerate_token);
    Err("浏览器伴侣仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn open_browser_extension_dir(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<String, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开浏览器扩展目录".to_string());
  }
  #[cfg(desktop)]
  {
    mgr.open_browser_extension_dir().await
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Err("浏览器伴侣仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn export_sync_bundle(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  passphrase: String,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
) -> Result<ExportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导出同步备份".to_string());
  }
  mgr
    .export_sync_bundle(
      &app,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
    )
    .await
}

#[tauri::command]
async fn import_sync_bundle(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  bundle_json: String,
  passphrase: String,
  include_proxy: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入同步备份".to_string());
  }
  mgr
    .import_sync_bundle(&app, bundle_json, passphrase, include_proxy.unwrap_or(false))
    .await
}

#[tauri::command]
async fn start_lan_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  passphrase: Option<String>,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
) -> Result<LanSyncShareInfo, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启局域网同步".to_string());
  }
  mgr
    .start_lan_sync_share(
      &app,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
    )
    .await
}

#[tauri::command]
async fn start_relay_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  relay_url: Option<String>,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
) -> Result<LanSyncShareInfo, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启加密中转同步".to_string());
  }
  mgr
    .start_relay_sync_share(
      &app,
      relay_url,
      include_proxy.unwrap_or(false),
      account_keys,
    )
    .await
}

#[tauri::command]
async fn stop_lan_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止同步共享".to_string());
  }
  mgr.stop_lan_sync_share(&app).await
}

#[tauri::command]
async fn pull_lan_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  address: String,
  passphrase: String,
  include_proxy: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取局域网同步".to_string());
  }
  mgr
    .pull_lan_sync_share(&app, address, passphrase, include_proxy.unwrap_or(false))
    .await
}

#[tauri::command]
async fn scan_sync_qr_code(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ScanQrResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以调用扫码同步".to_string());
  }
  mgr.scan_sync_qr_code(&app).await
}

#[tauri::command]
async fn test_webdav_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
) -> Result<WebDavTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试 WebDAV 同步".to_string());
  }
  mgr
    .test_webdav_sync(&app, url, username, password, filename)
    .await
}

#[tauri::command]
async fn push_webdav_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
  passphrase: String,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
) -> Result<WebDavPushResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以上传 WebDAV 同步".to_string());
  }
  mgr
    .push_webdav_sync(
      &app,
      url,
      username,
      password,
      filename,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
    )
    .await
}

#[tauri::command]
async fn pull_webdav_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
  passphrase: String,
  include_proxy: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取 WebDAV 同步".to_string());
  }
  mgr
    .pull_webdav_sync(
      &app,
      url,
      username,
      password,
      filename,
      passphrase,
      include_proxy.unwrap_or(false),
    )
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_webdav_auto_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
  passphrase: String,
  enabled: bool,
  pull_interval_mins: u16,
  include_proxy: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以设置 WebDAV 自动同步".to_string());
  }
  mgr
    .update_webdav_auto_sync(
      &app,
      url,
      username,
      password,
      filename,
      passphrase,
      enabled,
      pull_interval_mins,
      include_proxy,
    )
    .await
}

#[tauri::command]
async fn select_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换群聊".to_string());
  }
  mgr.select_group_chat(&app, group_id).await
}

#[tauri::command]
async fn create_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  name: String,
  members: Vec<AccountKey>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以创建群聊".to_string());
  }
  mgr.create_group_chat(&app, name, members).await
}

#[tauri::command]
async fn update_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  name: String,
  members: Vec<AccountKey>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以编辑群聊".to_string());
  }
  mgr.update_group_chat(&app, group_id, name, members).await
}

#[tauri::command]
async fn delete_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除群聊".to_string());
  }
  mgr.delete_group_chat(&app, group_id).await
}

#[tauri::command]
async fn send_group_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  content: String,
  target_members: Option<Vec<AccountKey>>,
  auto_channels: Option<Vec<String>>,
  reply_to_id: Option<String>,
  attachments: Option<Vec<crate::group_attachments::GroupUploadAttachment>>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送群聊消息".to_string());
  }
  mgr
    .send_group_message(
      &app,
      group_id,
      content,
      target_members,
      auto_channels,
      reply_to_id,
      attachments,
    )
    .await
}

#[tauri::command]
async fn get_group_attachment_thumbnail(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  attachment_id: String,
) -> Result<Option<String>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以读取群附件缩略图".to_string());
  }
  Ok(mgr.get_group_attachment_thumbnail(&attachment_id).await)
}

#[tauri::command]
async fn retry_group_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重试群聊消息".to_string());
  }
  mgr.retry_group_message(&app, group_id, msg_id).await
}

#[tauri::command]
async fn stop_group_relay(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止群聊接力".to_string());
  }
  mgr.stop_group_relay(&app, group_id).await
}

#[tauri::command]
async fn sync_group_message_reply(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以同步群聊回复".to_string());
  }
  mgr.sync_group_message_reply(&app, group_id, msg_id).await
}

#[tauri::command]
async fn clear_group_messages(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以清空群聊记录".to_string());
  }
  mgr.clear_group_messages(group_id).await
}

#[tauri::command]
async fn start_group_new_topic(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  keep_shared_context: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启新话题".to_string());
  }
  mgr.start_group_new_topic(group_id, keep_shared_context).await
}

#[tauri::command]
async fn update_group_knowledge(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  shared_context: String,
  shared_skills: Vec<GroupSharedSkill>,
  member_roles: Vec<GroupMemberRole>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存群聊知识配置".to_string());
  }
  mgr
    .update_group_knowledge(group_id, shared_context, shared_skills, member_roles)
    .await
}

#[tauri::command]
async fn append_group_shared_context(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  snippet: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以沉淀群聊上下文".to_string());
  }
  mgr.append_group_shared_context(group_id, snippet).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn upsert_external_agent(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  kind: ExternalAgentKind,
  name: String,
  base_url: String,
  api_key: String,
  model: String,
  command: String,
  args: Vec<String>,
  workdir: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以管理 API / CLI 成员".to_string());
  }
  mgr
    .upsert_external_agent(id, kind, name, base_url, api_key, model, command, args, workdir)
    .await
}

#[tauri::command]
async fn delete_external_agent(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除 API / CLI 成员".to_string());
  }
  mgr.delete_external_agent(id).await
}

#[tauri::command]
async fn update_group_workflow(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  workflow_mode: GroupWorkflowMode,
  max_relay_hops: u8,
  mutual_view_enabled: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改协作模式".to_string());
  }
  mgr
    .update_group_workflow(group_id, workflow_mode, max_relay_hops, mutual_view_enabled)
    .await
}

#[tauri::command]
async fn reset_group_thread_binding(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  member: AccountKey,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重置成员绑定会话".to_string());
  }
  mgr.reset_group_thread_binding(group_id, member).await
}

#[tauri::command]
async fn get_site_adapters(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<SiteAdaptersSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看站点适配规则".to_string());
  }
  Ok(mgr.get_site_adapters().await)
}

#[tauri::command]
async fn save_site_adapter_overrides(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  raw_json: String,
) -> Result<SiteAdaptersSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存站点适配规则".to_string());
  }
  mgr.save_site_adapter_overrides(raw_json).await
}

#[tauri::command]
async fn reset_site_adapter_overrides(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<SiteAdaptersSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重置站点适配规则".to_string());
  }
  mgr.reset_site_adapter_overrides().await
}

#[tauri::command]
async fn check_for_updates(app: AppHandle) -> Result<UpdateCheckResult, String> {
  updater::check_for_updates(&app).await
}

#[tauri::command]
async fn download_and_install_update(
  app: AppHandle,
  request: InstallUpdateRequest,
) -> Result<InstallUpdateOutcome, String> {
  updater::download_and_install_update(&app, request).await
}

#[tauri::command]
async fn open_external_url(app: AppHandle, url: String) -> Result<(), String> {
  updater::open_external_url(&app, &url).await
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
  let builder = tauri::Builder::default();

  // Single instance, registered first as the plugin requires: plugins set
  // up in registration order, and a second launch must be turned away
  // before any other plugin or our own setup runs (a second process would
  // otherwise open the same account data, proxies and tray). The second
  // launch hands off and exits; here we just bring the existing main
  // window back through the same recovery path as the tray / shortcut
  // "show" — unminimize, repair off-screen geometry, show, focus — never
  // the tray toggle, which would hide a window that is already up. If the
  // main window does not exist yet (second launch during startup), there
  // is nothing to do: this instance is about to show it anyway. No
  // capability entry is needed: the plugin exposes no frontend commands.
  #[cfg(desktop)]
  let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
    if let Some(win) = app.get_window("main") {
      show_main_window_recovered(app, &win);
    }
  }));

  #[cfg(desktop)]
  let builder = builder.plugin(tauri_plugin_global_shortcut::Builder::new().build());

  #[cfg(mobile)]
  let builder = builder.plugin(platform::mobile::init());

  builder
    .setup(|app| {
      let app_data_dir = app.path().app_data_dir()?;
      let session_mgr = Arc::new(SessionManager::new(app_data_dir));
      app.manage(Arc::clone(&session_mgr));

      #[cfg(desktop)]
      {
        use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
        use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

        let toggle_item = MenuItem::with_id(app, "tray_toggle", "显示 / 隐藏窗口", true, None::<&str>)?;
        let sep_item = PredefinedMenuItem::separator(app)?;
        let quit_item = MenuItem::with_id(app, "tray_quit", "退出叠号", true, None::<&str>)?;
        let tray_menu = Menu::with_items(app, &[&toggle_item, &sep_item, &quit_item])?;
        let tray_icon = match app.default_window_icon().cloned() {
          Some(icon) => icon,
          None => tauri::image::Image::from_bytes(include_bytes!("../icons/32x32.png"))?,
        };
        let _tray = TrayIconBuilder::with_id("main-tray")
          .icon(tray_icon)
          .menu(&tray_menu)
          .tooltip("叠号 · AI 助手账号切换器")
          .show_menu_on_left_click(false)
          .on_menu_event(|app_handle, event| match event.id().as_ref() {
            "tray_toggle" => SessionManager::toggle_main_window(app_handle),
            "tray_quit" => {
              // exit(0) ends the process directly: the window never gets a
              // CloseRequested, so persist the state here first.
              if let Some(win) = app_handle.get_window("main") {
                save_window_state(app_handle, &win);
              }
              QUIT_REQUESTED.store(true, Ordering::SeqCst);
              app_handle.exit(0);
            }
            _ => {}
          })
          .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
              button: MouseButton::Left,
              button_state: MouseButtonState::Up,
              ..
            } = event
            {
              SessionManager::toggle_main_window(tray.app_handle());
            }
          })
          .build(app)?;

        let restored_state = load_window_state(app.handle());
        // Seed the tracked maximized flag from the restored record: a
        // maximized restore fires no Resized event (build() maximizes
        // before the event handler below is attached), so without this
        // the flag would read false for the whole session and a quit
        // would record the window as restored.
        WINDOW_STATE_MAXIMIZED.store(
          restored_state.map(|s| s.maximized).unwrap_or(false),
          Ordering::Relaxed,
        );
        let (init_w, init_h) = restored_state
          .map(|s| (s.width, s.height))
          .unwrap_or((DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT));
        // Paint the window itself in the light-theme UI color (#f5f5f5, the
        // stage header bg; rail/list/stage all sit in the #ececec-#f7f7f7
        // range) so a maximized relaunch does not flash a black frame
        // around the manager webview before the first layout pass.
        // Dark-theme users still see a light flash here, same as the
        // previous white default, so no regression.
        let mut main_window_builder = tauri::window::WindowBuilder::new(app, "main")
          .title(APP_TITLE)
          .inner_size(init_w, init_h)
          .min_inner_size(MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT)
          .background_color(tauri::window::Color(245, 245, 245, 255));
        if let Some(state) = restored_state {
          main_window_builder = main_window_builder.position(state.x, state.y);
          if state.maximized {
            main_window_builder = main_window_builder.maximized(true);
          }
        }
        #[cfg(target_os = "macos")]
        let main_window_builder = main_window_builder
          .title_bar_style(tauri::TitleBarStyle::Overlay)
          .hidden_title(true);
        #[cfg(windows)]
        let main_window_builder = main_window_builder.decorations(false);
        let main_window = main_window_builder.build()?;

        // Same color for the webview itself (WebView2 default background):
        // without it the window flashes stark white until index.html
        // paints. The white rect is the restore-size webview inside the
        // maximized window; the black around it is the uncovered window
        // background — both now paint in the UI color, so the size snap
        // on a maximized relaunch is invisible.
        let manager_builder =
          tauri::webview::WebviewBuilder::new("manager", tauri::WebviewUrl::App("index.html".into()))
            .background_color(tauri::window::Color(245, 245, 245, 255))
            .disable_drag_drop_handler()
            .on_navigation(|url| {
              url.scheme() == "tauri"
                || url.domain() == Some("tauri.localhost")
                || (cfg!(dev) && url.host_str() == Some("localhost"))
            });

        // Size the child from the live window, not the saved restore rect:
        // when restoring maximized the window ends up maximized, so the
        // restore rect (e.g. 1240x800) is smaller than the window and the
        // manager webview would float in a frame until the post-build
        // layout pass resizes it. This read is best-effort only: tao
        // applies the maximize asynchronously, so inner_size() here can
        // still return the restore size; the post-build recompute below
        // is what guarantees the fill. Falls back to the restore rect
        // if the live size cannot be read.
        let (child_w, child_h) =
          match (main_window.inner_size(), main_window.scale_factor()) {
            (Ok(size), Ok(scale)) if scale > 0.0 && scale.is_finite() => {
              (size.width as f64 / scale, size.height as f64 / scale)
            }
            _ => (init_w, init_h),
          };
        let _manager_wv = main_window.add_child(
          manager_builder,
          tauri::LogicalPosition::new(0.0, 0.0),
          tauri::LogicalSize::new(child_w, child_h),
        )?;
        #[cfg(windows)]
        platform::lock_windows_manager_webview_zoom(&_manager_wv);

        let app_for_resize = app.handle().clone();
        let mgr_for_resize = Arc::clone(&session_mgr);
        main_window.on_window_event(move |event| match event {
          tauri::WindowEvent::Resized(_)
          | tauri::WindowEvent::Moved(_)
          | tauri::WindowEvent::ScaleFactorChanged { .. } => {
            // Keep the tracked maximized flag in sync with what the window
            // actually is (covers Win+Up, Snap, double-click title bar —
            // anything that is not the top-bar button). Skip the update
            // within 1s of a window_control toggle: tao applies the toggle
            // asynchronously, so a Resized event in that window can read
            // the pre-click state and clobber the fresh intent.
            if let Some(w) = app_for_resize.get_window("main") {
              let toggle_recent = window_state_now_ms().saturating_sub(
                WINDOW_STATE_TOGGLE_AT_MS.load(Ordering::Relaxed),
              ) < 1000;
              if !toggle_recent {
                WINDOW_STATE_MAXIMIZED
                  .store(w.is_maximized().unwrap_or(false), Ordering::Relaxed);
              }
            }
            let app_inner = app_for_resize.clone();
            let mgr_inner = Arc::clone(&mgr_for_resize);
            let seq = RESIZE_LAYOUT_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
            tauri::async_runtime::spawn(async move {
              tokio::time::sleep(std::time::Duration::from_millis(16)).await;
              if RESIZE_LAYOUT_SEQ.load(Ordering::SeqCst) == seq {
                mgr_inner.recompute_desktop_bounds(&app_inner).await;
              }
            });
            // Throttled best-effort save (crash / kill fallback): at most
            // once per 500ms, so a drag does not write the file on every
            // event. Real exits save immediately (CloseRequested below and
            // the tray quit action), so this only needs to stay fresh.
            let now = window_state_now_ms();
            if now.saturating_sub(LAST_WINDOW_STATE_SAVE_MS.load(Ordering::Relaxed))
              >= WINDOW_STATE_SAVE_THROTTLE_MS
            {
              LAST_WINDOW_STATE_SAVE_MS.store(now, Ordering::Relaxed);
              let app_save = app_for_resize.clone();
              tauri::async_runtime::spawn(async move {
                if let Some(win) = app_save.get_window("main") {
                  save_window_state(&app_save, &win);
                }
              });
            }
          }
          tauri::WindowEvent::Focused(focused) if *focused => {
            let app_inner = app_for_resize.clone();
            let mgr_inner = Arc::clone(&mgr_for_resize);
            mgr_inner.trigger_webdav_auto_pull_on_focus(&app_inner);
            tauri::async_runtime::spawn(async move {
              mgr_inner.trigger_silent_sync(&app_inner, false).await;
            });
          }
          tauri::WindowEvent::CloseRequested { api, .. } => {
            // Save immediately, on both paths: hiding to the tray (tray
            // minimize on) and really closing (tray minimize off). The
            // tray-quit action saves again before exit(0); this covers the
            // X button closing the window outright.
            if let Some(win) = app_for_resize.get_window("main") {
              save_window_state(&app_for_resize, &win);
              if !QUIT_REQUESTED.load(Ordering::SeqCst)
                && mgr_for_resize.minimize_to_tray_enabled()
              {
                api.prevent_close();
                let _ = win.hide();
              }
            }
          }
          _ => {}
        });

        // The restored window may be maximized, and the maximize happens
        // during build() — before the event handler above is attached — so
        // no Resized event will fix up the child webviews. Run one layout
        // pass explicitly once the window exists; it reads the live window
        // size and sizes the manager webview (and any warm account webview)
        // to fill it.
        let app_for_layout = app.handle().clone();
        let mgr_for_layout = Arc::clone(&session_mgr);
        tauri::async_runtime::spawn(async move {
          mgr_for_layout
            .recompute_desktop_bounds(&app_for_layout)
            .await;
        });
      }

      #[cfg(mobile)]
      {
        let _ = APP_TITLE;
        tauri::WebviewWindowBuilder::new(
          app,
          "manager",
          tauri::WebviewUrl::App("index.html".into()),
        )
        .build()?;
      }

      let app_for_boot = app.handle().clone();
      let mgr_for_boot = Arc::clone(&session_mgr);
      #[cfg(desktop)]
      if matches!(
        std::env::var("MAAM_PROTOCOL_SMOKE_TEST").as_deref(),
        Ok("1")
      ) {
        let app_smoke = app.handle().clone();
        let mgr_smoke = Arc::clone(&session_mgr);
        tauri::async_runtime::spawn(async move {
          mgr_smoke.run_protocol_smoke_test(&app_smoke).await;
        });
      }
      tauri::async_runtime::spawn(async move {
        mgr_for_boot.run_startup_tasks(&app_for_boot).await;
      });

      Ok(())
    })
    .invoke_handler(tauri::generate_handler![
      get_manager_state,
      select_provider,
      add_account,
      rename_account,
      get_custom_avatar_video,
      test_account_proxy,
      save_proxy_pool,
      delete_proxy_pool,
      test_proxy_pool,
      check_accounts_proxy_health,
      proxy_assignment_action,
      preview_existing_proxy_migration,
      migrate_existing_proxies_to_pool,
      copy_account_cookie,
      open_account_external_browser,
      open_hidden_external_browser,
      close_hidden_external_browser,
      import_account_cookies,
      reopen_hark_browser_login,
      cancel_hark_browser_waiting,
      set_account_lightweight_chat,
      send_direct_message,
      resolve_direct_approval,
      clear_direct_chat,
      cancel_direct_message,
      retry_direct_message,
      export_chat_markdown,
      set_protocol_capture_enabled,
      export_protocol_capture,
      set_muse_page_state_log_enabled,
      get_muse_page_state_log_recent,
      clear_muse_page_state_log,
      remove_account,
      reorder_accounts,
      reload_account,
      clear_account_data,
      reveal_downloaded_file,
      switch_account,
      prewarm_account,
      set_modal_active,
      focus_manager_webview,
      set_desktop_drawer_open,
      set_desktop_left_pane_width,
      set_split_view,
      window_control,
      open_official_site,
      resolve_uuid_conflict,
      dismiss_notice,
      trigger_quota_sync,
      update_app_settings,
      get_browser_bridge_status,
      update_browser_bridge_config,
      open_browser_extension_dir,
      select_group_chat,
      create_group_chat,
      update_group_chat,
      delete_group_chat,
      send_group_message,
      get_group_attachment_thumbnail,
      retry_group_message,
      stop_group_relay,
      sync_group_message_reply,
      clear_group_messages,
      start_group_new_topic,
      update_group_knowledge,
      append_group_shared_context,
      upsert_external_agent,
      delete_external_agent,
      update_group_workflow,
      reset_group_thread_binding,
      get_site_adapters,
      save_site_adapter_overrides,
      reset_site_adapter_overrides,
      check_for_updates,
      download_and_install_update,
      open_external_url,
      export_sync_bundle,
      import_sync_bundle,
      start_lan_sync_share,
      start_relay_sync_share,
      stop_lan_sync_share,
      pull_lan_sync_share,
      scan_sync_qr_code,
      test_webdav_sync,
      push_webdav_sync,
      pull_webdav_sync,
      update_webdav_auto_sync,
    ])
    .build(tauri::generate_context!())
    .expect("error while building tauri application")
    .run(|app_handle, event| {
      #[cfg(target_os = "macos")]
      if let tauri::RunEvent::Reopen {
        has_visible_windows: false,
        ..
      } = event
      {
        if let Some(win) = app_handle.get_window("main") {
          let _ = win.unminimize();
          let _ = win.show();
          let _ = win.set_focus();
        }
      }
      #[cfg(not(target_os = "macos"))]
      let _ = (app_handle, event);
    });
}
