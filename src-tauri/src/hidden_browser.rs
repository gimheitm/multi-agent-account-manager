#![cfg_attr(not(windows), allow(dead_code))]

// 隐藏打开浏览器（2026-12-27 Boss 决定，替代远程画面实验）：
// 按账号打开外部 Chrome（启动/Cookie 注入/分流复用 external_browser），
// 窗口藏任务栏（WS_EX_TOOLWINDOW），点按钮把该账号窗口带前台。
// 每账号一份守护任务：每 0.9s 复查，新弹窗/新窗口一并藏；
// 切账号各开各的、互不占任务栏。按 CDP 端口锁 PID，只动该
// profile 的 Chrome，绝不误伤 Boss 自己的 Chrome。日志不记页面内容。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

static REGISTRY: OnceLock<Mutex<HashMap<String, tokio::sync::watch::Sender<bool>>>> =
  OnceLock::new();

fn registry() -> &'static Mutex<HashMap<String, tokio::sync::watch::Sender<bool>>> {
  REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 该账号是否有隐藏守护在跑（隐藏打开的 Chrome 与叠号内页共存，
/// 预热抑制据此放行；普通外部浏览器仍抑制）。
pub fn is_guarded(uuid: &str) -> bool {
  registry()
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .contains_key(uuid)
}

/// 停掉该账号的隐藏守护并恢复任务栏样式（删账号/清缓存/同步覆盖时）。
pub fn stop(uuid: &str) {
  if let Some(tx) = registry()
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .remove(uuid)
  {
    let _ = tx.send(true);
  }
}

/// 确保该账号 Chrome 已藏任务栏并把窗口带前台。调用前须已走
/// external_browser 启动流程（Chrome 在跑、CDP 端口可探）。
#[cfg(windows)]
pub async fn ensure_hidden_and_front(
  app_data_dir: &PathBuf,
  uuid: &str,
) -> Result<String, String> {
  let (port, _path, _profile) = crate::external_browser::cdp_endpoint(app_data_dir, uuid)
    .await
    .ok_or_else(|| "外部浏览器未运行，无法隐藏任务栏".to_string())?;
  let already = is_guarded(uuid);
  // 全程 normal 状态且不 hide/show（2026-12-27 真机根治黑屏）：
  // 不最小化启动，守护只改 exstyle + DeleteTab 后带前台。
  eprintln!("[hidden-browser] ensure port={port} already_guarded={already} windows={:?}", imp::window_states(port));
  if !already {
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    registry()
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .insert(uuid.to_string(), stop_tx);
    let uuid_owned = uuid.to_string();
    tokio::spawn(async move {
      let mut hider = imp::TaskbarHider::new(port);
      // 最小差异（2026-12-27 #104 仍黑）：先让 Chrome 稳定出帧，
      // 延迟 3s 才首次 DeleteTab；守护降频 3s 重摘。
      tokio::time::sleep(std::time::Duration::from_secs(3)).await;
      let mut tick = tokio::time::interval(std::time::Duration::from_secs(3));
      tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
      loop {
        tokio::select! {
          _ = tick.tick() => { hider.tick(); }
          _ = stop_rx.changed() => break,
        }
        if *stop_rx.borrow() {
          break;
        }
      }
      // hider Drop 恢复样式；注册表只删自己这份（stop 已删则无操作）。
      drop(hider);
      let _ = uuid_owned;
    });
  }
  // 不等隐藏、不最小化：与普通打开同流程，窗口稳定后守护再摘按钮。
  imp::bring_to_front(port);
  eprintln!("[hidden-browser] fronted port={port} windows={:?}", imp::window_states(port));
  Ok("已隐藏打开浏览器：窗口在前台，任务栏图标数秒内隐藏；切号后点该账号按钮带回".to_string())
}

#[cfg(not(windows))]
pub async fn ensure_hidden_and_front(
  _app_data_dir: &PathBuf,
  _uuid: &str,
) -> Result<String, String> {
  Err("隐藏打开浏览器仅支持 Windows".to_string())
}

#[cfg(windows)]
mod imp {
  use std::collections::HashMap;

/// 任务栏隐藏（2026-12-27 Boss 明确目标：不要太多任务栏图标切换）。
/// 按 CDP 监听端口反查浏览器进程 PID（该 profile 独占端口），只动
/// 该 PID 的顶层 Chrome 窗口，绝不误伤 Boss 自己的 Chrome：
/// exstyle 加 WS_EX_TOOLWINDOW、去 WS_EX_APPWINDOW，全程不
/// hide/show（真机黑屏根源），任务栏按钮靠 DeleteTab 摘除。
/// stop/账号清理时 Drop 恢复样式；
/// 恢复前核 PID 防 HWND 被复用误改别的窗口。
pub struct TaskbarHider {
  port: u16,
  pid: Option<u32>,
  hidden: HashMap<isize, isize>, // hwnd -> 原 exstyle
  attempts: u32,
  notified_fail: bool,
  notified_ok: bool,
}

impl TaskbarHider {
  pub fn new(port: u16) -> Self {
    Self {
      port,
      pid: None,
      hidden: HashMap::new(),
      attempts: 0,
      notified_fail: false,
      notified_ok: false,
    }
  }

  pub fn tick(&mut self) -> bool {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::*;
    self.attempts += 1;
    let pid = match pid_listening_on(self.port) {
      Some(pid) => pid,
      None => {
        self.notify_fail("没找到该账号 Chrome 进程，任务栏图标可能还在");
        return false;
      }
    };
    if self.pid != Some(pid) {
      // 浏览器重启换了进程：旧 HWND 记录作废（窗口已随旧进程消失）。
      self.hidden.clear();
      self.pid = Some(pid);
    }
    // 只动可见窗口：隐藏的辅助窗口绝不碰（Show 出来就是黑窗口）。
    let hwnds: Vec<isize> = chrome_windows_of(pid).into_iter().filter(|raw| unsafe {
      IsWindowVisible(HWND(*raw as *mut core::ffi::c_void)).as_bool()
    }).collect();
    if hwnds.is_empty() {
      self.notify_fail("没找到该账号 Chrome 窗口，任务栏图标可能还在");
      return false;
    }
    let mut failures = 0;
    for raw in hwnds {
      let hwnd = HWND(raw as *mut core::ffi::c_void);
      // 每 tick 都 DeleteTab：shell 可能在窗口激活/新标签时把按钮加回。
      let tab_deleted = taskbar_tab(hwnd, false);
      if self.hidden.contains_key(&raw) {
        continue;
      }
      // 对照结论（2026-12-27 #103 真机仍黑）：去掉 hide/show 后仍黑，
      // 黑屏源头是改 exstyle（TOOLWINDOW）本身惊动 Chrome 合成器。
      // 改为只 DeleteTab 摘任务栏按钮，绝不碰 exstyle/可见性；
      // 每 tick 重摘防激活把按钮加回。Alt-Tab 仍可见（可接受）。
      unsafe {
        let orig = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        eprintln!("[hidden-browser] hide(delete-tab only) tab_deleted={tab_deleted} hwnd={raw:#x} iconic={} visible={} toolwindow={}", IsIconic(hwnd).as_bool(), IsWindowVisible(hwnd).as_bool(), orig & (WS_EX_TOOLWINDOW.0 as isize) != 0);
        if tab_deleted {
          self.hidden.insert(raw, orig);
        } else {
          failures += 1;
        }
      }
    }
    if failures > 0 {
      self.notify_fail("Chrome 任务栏图标隐藏失败，图标可能还在");
      false
    } else if self.hidden.is_empty() {
      false
    } else {
      if !self.notified_ok {
        self.notified_ok = true;
        eprintln!("[hidden-browser] taskbar button hidden ({} window(s))", self.hidden.len());
      }
      !self.hidden.is_empty()
    }
  }

  fn notify_fail(&mut self, message: &str) {
    // 窗口刚启动可能还没建好：重试约 9 秒仍失败才记日志，不刷屏。
    if self.attempts >= 10 && !self.notified_fail {
      self.notified_fail = true;
      eprintln!("[hidden-browser] taskbar hide failed: {message}");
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
        // 恢复：清掉旧版残留的 TOOLWINDOW（若有）并 AddTab 加回按钮。
        // 本版从不改 exstyle；仅当残留 TOOLWINDOW 时才还原一次。
        let cur = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        if cur & (WS_EX_TOOLWINDOW.0 as isize) != 0 {
          let restore = orig & !(WS_EX_TOOLWINDOW.0 as isize);
          SetWindowLongPtrW(hwnd, GWL_EXSTYLE, restore);
          let _ = SetWindowPos(hwnd, None, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        }
        let added = taskbar_tab(hwnd, true);
        eprintln!("[hidden-browser] restore(no hide/show) tab_added={added} hwnd={raw:#x} iconic={}", IsIconic(hwnd).as_bool());
      }
    }
  }
}


/// ITaskbarList 删/加任务栏按钮：不 hide/show 窗口，shell 侧直接
/// 摘按钮，Chrome 合成器不受惊动。COM 每调用现建现弃（tick 0.9s
/// 一次，量级可忽略），失败只回 false 由日志暴露。
fn taskbar_tab(hwnd: windows::Win32::Foundation::HWND, add: bool) -> bool {
  use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
  };
  use windows::Win32::UI::Shell::{ITaskbarList, TaskbarList};
  unsafe {
    let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
    let list: ITaskbarList = match CoCreateInstance(&TaskbarList, None, CLSCTX_INPROC_SERVER) {
      Ok(list) => list,
      Err(_) => return false,
    };
    if list.HrInit().is_err() {
      return false;
    }
    if add {
      list.AddTab(hwnd).is_ok()
    } else {
      list.DeleteTab(hwnd).is_ok()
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


  /// 该端口 Chrome 窗口是否存在（DeleteTab 无可查状态，守护 tick
  /// 持续摘按钮；窗口在即视为已进入隐藏守护）。
  pub fn is_hidden(port: u16) -> bool {
    let Some(pid) = pid_listening_on(port) else {
      return false;
    };
    !chrome_windows_of(pid).is_empty()
  }

  /// 把该端口 Chrome 的可见主窗口带到前台。绝不对隐藏窗口
  /// ShowWindow（2026-12-27 黑窗口根源：辅助窗口被 Show 出来
  /// 盖住正常窗口，标题空白、内容黑）；非最小化不发 ShowWindow。
  pub fn bring_to_front(port: u16) {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::*;
    let Some(pid) = pid_listening_on(port) else {
      return;
    };
    for raw in chrome_windows_of(pid) {
      let hwnd = HWND(raw as *mut core::ffi::c_void);
      unsafe {
        if !IsWindowVisible(hwnd).as_bool() && !IsIconic(hwnd).as_bool() {
          continue;
        }
        if IsIconic(hwnd).as_bool() {
          let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        let _ = BringWindowToTop(hwnd);
        let _ = SetForegroundWindow(hwnd);
      }
    }
  }
  /// 窗口状态快照（日志用，不记页面内容）。
  pub fn window_states(port: u16) -> Vec<String> {
    use windows::Win32::Foundation::{HWND, RECT};
    use windows::Win32::UI::WindowsAndMessaging::*;
    let Some(pid) = pid_listening_on(port) else {
      return vec!["no-pid".to_string()];
    };
    chrome_windows_of(pid)
      .iter()
      .map(|raw| {
        let hwnd = HWND(*raw as *mut core::ffi::c_void);
        unsafe {
          let mut rect = RECT::default();
          let _ = GetWindowRect(hwnd, &mut rect);
          format!(
            "hwnd={raw:#x} iconic={} visible={} toolwindow={} rect={}x{}@{},{}",
            IsIconic(hwnd).as_bool(),
            IsWindowVisible(hwnd).as_bool(),
            GetWindowLongPtrW(hwnd, GWL_EXSTYLE) & (WS_EX_TOOLWINDOW.0 as isize) != 0,
            rect.right - rect.left,
            rect.bottom - rect.top,
            rect.left,
            rect.top
          )
        }
      })
      .collect()
  }
}
