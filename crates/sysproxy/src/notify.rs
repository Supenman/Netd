use std::io;
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationLevel {
    Info,
    Warning,
    Error,
}

pub const NETD_AUMID: &str = "dev.netd.desktop";

pub type NotificationClickHandler = Arc<dyn Fn(String) + Send + Sync>;

static CLICK_HANDLER: OnceLock<Mutex<Option<NotificationClickHandler>>> = OnceLock::new();

fn click_handler_slot() -> &'static Mutex<Option<NotificationClickHandler>> {
    CLICK_HANDLER.get_or_init(|| Mutex::new(None))
}

pub fn set_notification_click_handler(handler: NotificationClickHandler) {
    if let Ok(mut guard) = click_handler_slot().lock() {
        *guard = Some(handler);
    }
}

pub fn sanitize_notification_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut prev_ws = false;
    for ch in raw.chars() {
        if ch.is_control() {
            if (ch == '\n' || ch == '\r' || ch == '\t') && !prev_ws && !out.is_empty() {
                out.push(' ');
                prev_ws = true;
            }
            continue;
        }
        if ch.is_whitespace() {
            if !prev_ws && !out.is_empty() {
                out.push(' ');
                prev_ws = true;
            }
            continue;
        }
        out.push(ch);
        prev_ws = false;
    }
    let trimmed = out.trim();
    if max_chars == 0 || trimmed.chars().count() <= max_chars {
        return trimmed.to_owned();
    }
    if max_chars <= 1 {
        return "…".to_owned();
    }
    let mut truncated: String = trimmed.chars().take(max_chars - 1).collect();
    while truncated.ends_with(' ') {
        truncated.pop();
    }
    truncated.push('…');
    truncated
}

pub fn encode_utf16_fixed<const N: usize>(value: &str) -> [u16; N] {
    let mut buf = [0u16; N];
    if N == 0 {
        return buf;
    }
    let mut idx = 0usize;
    for ch in value.chars() {
        let mut unit = [0u16; 2];
        let encoded = ch.encode_utf16(&mut unit);
        if idx + encoded.len() >= N {
            break;
        }
        buf[idx..idx + encoded.len()].copy_from_slice(encoded);
        idx += encoded.len();
    }
    buf[idx] = 0;
    buf
}

#[allow(dead_code)]
fn invoke_click_handler(tag: &str) {
    let handler = click_handler_slot()
        .lock()
        .ok()
        .and_then(|guard| guard.clone());
    if let Some(cb) = handler {
        cb(tag.to_owned());
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::HBRUSH;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        ExtractIconExW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_ERROR,
        NIIF_INFO, NIIF_RESPECT_QUIET_TIME, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY,
        NIN_BALLOONHIDE, NIN_BALLOONTIMEOUT, NIN_BALLOONUSERCLICK, NOTIFYICONDATAW,
        SetCurrentProcessExplicitAppUserModelID, Shell_NotifyIconW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyIcon, DispatchMessageW, GetMessageW, HICON,
        IDI_APPLICATION, KillTimer, LoadIconW, MSG, PostMessageW, RegisterClassExW, SetTimer,
        TranslateMessage, WM_APP, WM_DESTROY, WM_TIMER, WNDCLASSEXW, WS_OVERLAPPED,
    };

    const WM_NOTIFY_CALLBACK: u32 = WM_APP + 1;
    const WM_NOTIFY_ENQUEUE: u32 = WM_APP + 2;
    const TIMER_CLEANUP_ICON: usize = 1;
    const CLEANUP_TIMEOUT_MS: u32 = 12_000;
    const NOTIFY_ICON_ID: u32 = 0x4E54_4401;

    struct PendingNotification {
        title: String,
        body: String,
        tag: String,
        level: NotificationLevel,
    }

    struct WorkerHandle {
        hwnd: isize,
        queue: Arc<Mutex<VecDeque<PendingNotification>>>,
    }

    struct WorkerState {
        hwnd: HWND,
        hicon: HICON,
        owns_icon: bool,
        icon_added: bool,
        active_tag: String,
        queue: Arc<Mutex<VecDeque<PendingNotification>>>,
    }

    thread_local! {
        static WORKER_STATE: RefCell<Option<WorkerState>> = const { RefCell::new(None) };
    }

    static AUMID_REGISTERED: AtomicBool = AtomicBool::new(false);
    static WORKER: OnceLock<Result<WorkerHandle, String>> = OnceLock::new();

    fn to_wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain([0]).collect()
    }

    pub fn register_windows_app_user_model_id() -> io::Result<()> {
        if AUMID_REGISTERED.load(Ordering::Acquire) {
            return Ok(());
        }
        let wide_id = to_wide(NETD_AUMID);
        // SAFETY: `wide_id` is NUL-terminated UTF-16 valid for the call duration.
        let hr = unsafe { SetCurrentProcessExplicitAppUserModelID(wide_id.as_ptr()) };
        if hr < 0 {
            return Err(io::Error::from_raw_os_error(hr));
        }
        AUMID_REGISTERED.store(true, Ordering::Release);
        Ok(())
    }

    fn load_app_icon() -> (HICON, bool) {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(exe_str) = exe.to_str() {
                let wide_exe = to_wide(exe_str);
                let mut small_icon: HICON = null_mut();
                // SAFETY: valid NUL-terminated path and out pointer for 1 small icon.
                let extracted = unsafe {
                    ExtractIconExW(wide_exe.as_ptr(), 0, null_mut(), &mut small_icon, 1)
                };
                if extracted > 0 && !small_icon.is_null() {
                    return (small_icon, true);
                }
            }
        }
        // SAFETY: stock system icon ID does not allocate or require DestroyIcon.
        let stock = unsafe { LoadIconW(null_mut(), IDI_APPLICATION) };
        (stock, false)
    }

    fn build_base_nid(state: &WorkerState) -> NOTIFYICONDATAW {
        let mut nid = NOTIFYICONDATAW::default();
        nid.cbSize = core::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = state.hwnd;
        nid.uID = NOTIFY_ICON_ID;
        nid.uCallbackMessage = WM_NOTIFY_CALLBACK;
        nid.hIcon = state.hicon;
        nid.szTip = encode_utf16_fixed::<128>("Netd");
        nid
    }

    fn cleanup_transient_icon(state: &mut WorkerState) {
        if !state.hwnd.is_null() {
            // SAFETY: killing an inactive timer is harmless; hwnd stays valid on worker thread.
            unsafe {
                KillTimer(state.hwnd, TIMER_CLEANUP_ICON);
            }
        }
        if state.icon_added {
            let nid = build_base_nid(state);
            // SAFETY: valid NOTIFYICONDATAW identifying our registered icon.
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &nid);
            }
            state.icon_added = false;
        }
    }

    fn present_notification(state: &mut WorkerState, req: PendingNotification) {
        let title = sanitize_notification_text(&req.title, 63);
        let body = sanitize_notification_text(&req.body, 255);
        let tip = if title.is_empty() {
            "Netd".to_owned()
        } else {
            sanitize_notification_text(&format!("Netd - {title}"), 127)
        };
        let mut nid = build_base_nid(state);
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_INFO | NIF_SHOWTIP;
        nid.szTip = encode_utf16_fixed::<128>(&tip);
        nid.szInfoTitle = encode_utf16_fixed::<64>(if title.is_empty() { "Netd" } else { &title });
        nid.szInfo = encode_utf16_fixed::<256>(&body);
        nid.dwInfoFlags = match req.level {
            NotificationLevel::Info => NIIF_INFO,
            NotificationLevel::Warning => NIIF_WARNING,
            NotificationLevel::Error => NIIF_ERROR,
        } | NIIF_RESPECT_QUIET_TIME;

        let ok = if state.icon_added {
            // SAFETY: updating our active tray notification balloon.
            unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) != 0 }
        } else {
            // SAFETY: adding transient tray icon + showing balloon toast.
            let added = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) != 0 };
            if added {
                state.icon_added = true;
            }
            added
        };

        if ok {
            state.active_tag = req.tag;
            // SAFETY: resetting auto-cleanup timer on worker HWND.
            unsafe {
                SetTimer(state.hwnd, TIMER_CLEANUP_ICON, CLEANUP_TIMEOUT_MS, None);
            }
        }
    }

    fn drain_pending_notifications() {
        WORKER_STATE.with(|cell| {
            let mut slot = cell.borrow_mut();
            let Some(state) = slot.as_mut() else {
                return;
            };
            let mut latest: Option<PendingNotification> = None;
            if let Ok(mut queue) = state.queue.lock() {
                while let Some(item) = queue.pop_front() {
                    latest = Some(item);
                }
            }
            if let Some(req) = latest {
                present_notification(state, req);
            }
        });
    }

    unsafe extern "system" fn notify_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_NOTIFY_ENQUEUE => {
                drain_pending_notifications();
                0
            }
            WM_NOTIFY_CALLBACK => {
                let event = (lparam as u32) & 0xFFFF;
                if event == NIN_BALLOONUSERCLICK {
                    let tag = WORKER_STATE.with(|cell| {
                        let mut slot = cell.borrow_mut();
                        if let Some(state) = slot.as_mut() {
                            let clicked_tag = state.active_tag.clone();
                            cleanup_transient_icon(state);
                            clicked_tag
                        } else {
                            String::new()
                        }
                    });
                    invoke_click_handler(&tag);
                } else if event == NIN_BALLOONTIMEOUT || event == NIN_BALLOONHIDE {
                    WORKER_STATE.with(|cell| {
                        if let Some(state) = cell.borrow_mut().as_mut() {
                            cleanup_transient_icon(state);
                        }
                    });
                }
                0
            }
            WM_TIMER if wparam == TIMER_CLEANUP_ICON => {
                WORKER_STATE.with(|cell| {
                    if let Some(state) = cell.borrow_mut().as_mut() {
                        cleanup_transient_icon(state);
                    }
                });
                0
            }
            WM_DESTROY => {
                WORKER_STATE.with(|cell| {
                    if let Some(state) = cell.borrow_mut().as_mut() {
                        cleanup_transient_icon(state);
                        if state.owns_icon && !state.hicon.is_null() {
                            // SAFETY: `state.hicon` came from ExtractIconExW when `owns_icon` is true.
                            unsafe {
                                DestroyIcon(state.hicon);
                            }
                            state.hicon = null_mut();
                            state.owns_icon = false;
                        }
                    }
                });
                0
            }
            // SAFETY: forwarding unhandled window messages to default Win32 proc.
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    fn ensure_worker() -> io::Result<&'static WorkerHandle> {
        let init = WORKER.get_or_init(|| {
            let queue = Arc::new(Mutex::new(VecDeque::new()));
            let thread_queue = Arc::clone(&queue);
            let (tx, rx) = mpsc::sync_channel::<Result<isize, String>>(1);

            let spawn = std::thread::Builder::new()
                .name("netd-win-notify".to_owned())
                .spawn(move || {
                    let class_name = to_wide("NetdDesktopNotifyWindowClass");
                    let window_title = to_wide("Netd Notify Host");
                    // SAFETY: `GetModuleHandleW(null())` returns the current process module handle.
                    let hinstance = unsafe { GetModuleHandleW(null()) };
                    let wc = WNDCLASSEXW {
                        cbSize: core::mem::size_of::<WNDCLASSEXW>() as u32,
                        style: 0,
                        lpfnWndProc: Some(notify_wnd_proc),
                        cbClsExtra: 0,
                        cbWndExtra: 0,
                        hInstance: hinstance,
                        hIcon: null_mut(),
                        hCursor: null_mut(),
                        hbrBackground: null_mut() as HBRUSH,
                        lpszMenuName: null(),
                        lpszClassName: class_name.as_ptr(),
                        hIconSm: null_mut(),
                    };
                    // SAFETY: `wc` holds valid pointers during RegisterClassExW.
                    let atom = unsafe { RegisterClassExW(&wc) };
                    if atom == 0 {
                        let _ = tx.send(Err(io::Error::last_os_error().to_string()));
                        return;
                    }
                    // SAFETY: creating a hidden top-level helper window owned by this thread.
                    let hwnd = unsafe {
                        CreateWindowExW(
                            0,
                            class_name.as_ptr(),
                            window_title.as_ptr(),
                            WS_OVERLAPPED,
                            0,
                            0,
                            0,
                            0,
                            null_mut(),
                            null_mut(),
                            hinstance,
                            null::<c_void>(),
                        )
                    };
                    if hwnd.is_null() {
                        let _ = tx.send(Err(io::Error::last_os_error().to_string()));
                        return;
                    }
                    let (hicon, owns_icon) = load_app_icon();
                    WORKER_STATE.with(|cell| {
                        *cell.borrow_mut() = Some(WorkerState {
                            hwnd,
                            hicon,
                            owns_icon,
                            icon_added: false,
                            active_tag: String::new(),
                            queue: thread_queue,
                        });
                    });
                    let _ = tx.send(Ok(hwnd as isize));

                    let mut msg = MSG::default();
                    // SAFETY: standard Win32 message loop for the hidden notification HWND.
                    while unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) } > 0 {
                        // SAFETY: valid MSG initialized by GetMessageW.
                        unsafe {
                            TranslateMessage(&msg);
                            DispatchMessageW(&msg);
                        }
                    }
                });

            if let Err(err) = spawn {
                return Err(err.to_string());
            }
            match rx.recv() {
                Ok(Ok(hwnd)) => Ok(WorkerHandle { hwnd, queue }),
                Ok(Err(err)) => Err(err),
                Err(err) => Err(err.to_string()),
            }
        });

        match init {
            Ok(handle) => Ok(handle),
            Err(err) => Err(io::Error::new(io::ErrorKind::Other, err.clone())),
        }
    }

    pub fn show_windows_notification(
        title: &str,
        body: &str,
        tag: &str,
        level: NotificationLevel,
    ) -> io::Result<()> {
        let _ = register_windows_app_user_model_id();
        let handle = ensure_worker()?;
        if let Ok(mut queue) = handle.queue.lock() {
            queue.push_back(PendingNotification {
                title: title.to_owned(),
                body: body.to_owned(),
                tag: tag.to_owned(),
                level,
            });
        }
        let posted = unsafe {
            PostMessageW(handle.hwnd as HWND, WM_NOTIFY_ENQUEUE, 0, 0)
        };
        if posted == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn register_windows_app_user_model_id() -> io::Result<()> {
        Ok(())
    }

    pub fn show_windows_notification(
        _title: &str,
        _body: &str,
        _tag: &str,
        _level: NotificationLevel,
    ) -> io::Result<()> {
        Ok(())
    }
}

pub use imp::{register_windows_app_user_model_id, show_windows_notification};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_notification_text_strips_controls_and_truncates() {
        assert_eq!(
            sanitize_notification_text("  Hello\r\n\tworld\x07!  ", 64),
            "Hello world!"
        );
        assert_eq!(sanitize_notification_text("Netd MCP approval", 10), "Netd MCP…");
        assert_eq!(sanitize_notification_text("abc", 1), "…");
        assert_eq!(sanitize_notification_text("中文通知测试内容", 5), "中文通知…");
    }

    #[test]
    fn encode_utf16_fixed_nul_terminates_and_never_splits_surrogates() {
        let buf = encode_utf16_fixed::<6>("Hi😀!");
        // "Hi" = 2 units, "😀" = 2 units, "!" = 1 unit, NUL = 1 unit => fits in 6
        assert_eq!(buf[5], 0);
        let decoded = String::from_utf16_lossy(&buf[..5]);
        assert_eq!(decoded, "Hi😀!");

        // Now with size 5: "Hi" (2) + surrogate pair (2) + NUL (1) = 5; drops '!' cleanly
        let buf_tight = encode_utf16_fixed::<5>("Hi😀!");
        assert_eq!(buf_tight[4], 0);
        let decoded_tight = String::from_utf16_lossy(&buf_tight[..4]);
        assert_eq!(decoded_tight, "Hi😀");

        // Now with size 4: "Hi" (2) + remaining capacity 1 before NUL cannot hold 2-unit emoji
        let buf_no_split = encode_utf16_fixed::<4>("Hi😀!");
        assert_eq!(buf_no_split[2], 0);
        assert_eq!(String::from_utf16_lossy(&buf_no_split[..2]), "Hi");
    }

    #[test]
    fn aumid_matches_installer_constant() {
        assert_eq!(NETD_AUMID, "dev.netd.desktop");
    }

    #[test]
    fn click_handler_and_non_windows_stubs_behave_safely() {
        let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorded_clone = Arc::clone(&recorded);
        set_notification_click_handler(Arc::new(move |tag| {
            if let Ok(mut guard) = recorded_clone.lock() {
                guard.push(tag);
            }
        }));
        invoke_click_handler("mcp:req_1");
        let items = recorded.lock().unwrap();
        assert_eq!(items.as_slice(), ["mcp:req_1"]);

        #[cfg(not(windows))]
        {
            register_windows_app_user_model_id().unwrap();
            show_windows_notification("Title", "Body", "tag", NotificationLevel::Info).unwrap();
        }
    }
}
