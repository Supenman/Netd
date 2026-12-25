use std::env;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS},
    Networking::WinInet::{
        INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
        INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_FLAGS_UI,
        INTERNET_PER_CONN_OPTION_LISTW, INTERNET_PER_CONN_OPTIONW, INTERNET_PER_CONN_OPTIONW_0,
        INTERNET_PER_CONN_PROXY_BYPASS, INTERNET_PER_CONN_PROXY_SERVER, InternetQueryOptionW,
        InternetSetOptionW, PROXY_TYPE_AUTO_DETECT, PROXY_TYPE_AUTO_PROXY_URL, PROXY_TYPE_DIRECT,
        PROXY_TYPE_PROXY,
    },
    System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ,
        REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW,
    },
    UI::WindowsAndMessaging::{HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE},
};

use crate::{ProxyState, SysProxyBackend, robust_remove};

const INTERNET_SETTINGS_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

pub fn default_journal_path() -> io::Result<PathBuf> {
    let base = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "LOCALAPPDATA is not set"))?;
    Ok(base.join("Netd").join("sysproxy-journal.json"))
}

pub struct WindowsSysProxy;

impl WindowsSysProxy {
    pub fn new() -> Self {
        Self
    }
}

impl Default for WindowsSysProxy {
    fn default() -> Self {
        Self::new()
    }
}

fn query_existing_conn_flags() -> u32 {
    for opt_code in [INTERNET_PER_CONN_FLAGS_UI, INTERNET_PER_CONN_FLAGS] {
        let mut option = INTERNET_PER_CONN_OPTIONW {
            dwOption: opt_code,
            Value: INTERNET_PER_CONN_OPTIONW_0 { dwValue: 0 },
        };
        let mut list = INTERNET_PER_CONN_OPTION_LISTW {
            dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
            pszConnection: null_mut(),
            dwOptionCount: 1,
            dwOptionError: 0,
            pOptions: &mut option,
        };
        let mut len = size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32;
        // SAFETY: list and option are properly sized and initialized for flags query.
        let ok = unsafe {
            InternetQueryOptionW(
                null(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                std::ptr::from_mut(&mut list).cast(),
                &mut len,
            )
        };
        if ok != 0 {
            // SAFETY: INTERNET_PER_CONN_FLAGS(_UI) populates the dwValue union field.
            return unsafe { option.Value.dwValue };
        }
    }
    0
}

impl SysProxyBackend for WindowsSysProxy {
    fn read(&mut self) -> io::Result<ProxyState> {
        let key = RegKey::open(KEY_QUERY_VALUE)?;
        let enabled = key.read_dword("ProxyEnable")?.unwrap_or(0) != 0;
        let server = key.read_string("ProxyServer")?;
        let bypass = key.read_string("ProxyOverride")?;
        Ok(ProxyState {
            enabled,
            server,
            bypass,
        })
    }

    fn write(&mut self, state: &ProxyState) -> io::Result<()> {
        // Atomically update WinINet per-connection options (syncs both registry and
        // Connections\DefaultConnectionSettings so Chromium/Edge/Settings/UWP see it immediately),
        // preserving existing PAC / WPAD auto-config bits.
        let mut server_wide = wide(state.server.as_deref().unwrap_or(""));
        let mut bypass_wide = wide(state.bypass.as_deref().unwrap_or(""));
        let preserved_auto =
            query_existing_conn_flags() & (PROXY_TYPE_AUTO_DETECT | PROXY_TYPE_AUTO_PROXY_URL);
        let flags = preserved_auto
            | if state.enabled {
                PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY
            } else {
                PROXY_TYPE_DIRECT
            };
        let mut options = [
            INTERNET_PER_CONN_OPTIONW {
                dwOption: INTERNET_PER_CONN_FLAGS,
                Value: INTERNET_PER_CONN_OPTIONW_0 { dwValue: flags },
            },
            INTERNET_PER_CONN_OPTIONW {
                dwOption: INTERNET_PER_CONN_PROXY_SERVER,
                Value: INTERNET_PER_CONN_OPTIONW_0 {
                    pszValue: server_wide.as_mut_ptr(),
                },
            },
            INTERNET_PER_CONN_OPTIONW {
                dwOption: INTERNET_PER_CONN_PROXY_BYPASS,
                Value: INTERNET_PER_CONN_OPTIONW_0 {
                    pszValue: bypass_wide.as_mut_ptr(),
                },
            },
        ];
        let mut list = INTERNET_PER_CONN_OPTION_LISTW {
            dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
            pszConnection: null_mut(),
            dwOptionCount: options.len() as u32,
            dwOptionError: 0,
            pOptions: options.as_mut_ptr(),
        };
        // SAFETY: list, options, and wide string buffers stay alive across InternetSetOptionW.
        let ok = unsafe {
            InternetSetOptionW(
                null_mut(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                std::ptr::from_mut(&mut list).cast(),
                size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
            )
        };
        if ok == 0 {
            // Fallback to direct registry write if WinINet per-connection call fails.
            let key = RegKey::open(KEY_SET_VALUE)?;
            key.write_dword("ProxyEnable", u32::from(state.enabled))?;
            match &state.server {
                Some(value) => key.write_string("ProxyServer", value)?,
                None => key.delete_value("ProxyServer")?,
            }
            match &state.bypass {
                Some(value) => key.write_string("ProxyOverride", value)?,
                None => key.delete_value("ProxyOverride")?,
            }
        }
        notify_wininet()
    }
}

struct RegKey(HKEY);

impl RegKey {
    fn open(access: u32) -> io::Result<Self> {
        Self::open_subkey(INTERNET_SETTINGS_SUBKEY, access)
    }

    fn open_subkey(subkey_str: &str, access: u32) -> io::Result<Self> {
        Self::open_subkey_in_hive(HKEY_CURRENT_USER, subkey_str, access)
    }

    fn open_subkey_in_hive(hive: HKEY, subkey_str: &str, access: u32) -> io::Result<Self> {
        let subkey = wide(subkey_str);
        let mut handle: HKEY = null_mut();
        // SAFETY: subkey is NUL-terminated and handle points to writable HKEY storage.
        let status = unsafe {
            RegOpenKeyExW(hive, subkey.as_ptr(), 0, access, &mut handle)
        };
        check_reg(status)?;
        Ok(Self(handle))
    }

    fn read_dword(&self, name: &str) -> io::Result<Option<u32>> {
        let name = wide(name);
        let mut value: u32 = 0;
        let mut size = size_of::<u32>() as u32;
        let mut kind: REG_VALUE_TYPE = 0;
        // SAFETY: output buffers are valid for size bytes.
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                null_mut(),
                &mut kind,
                std::ptr::from_mut(&mut value).cast(),
                &mut size,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        check_reg(status)?;
        if kind != REG_DWORD {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "unexpected registry type for ProxyEnable",
            ));
        }
        Ok(Some(value))
    }

    fn read_string(&self, name: &str) -> io::Result<Option<String>> {
        const MAX_REG_STRING_BYTES: usize = 1024 * 1024;
        let name = wide(name);
        let mut size: u32 = 0;
        let mut kind: REG_VALUE_TYPE = 0;
        // SAFETY: querying required byte length with null data pointer.
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                null_mut(),
                &mut kind,
                null_mut(),
                &mut size,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        check_reg(status)?;
        if kind != REG_SZ && kind != REG_EXPAND_SZ {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "unexpected registry string value type",
            ));
        }
        for _attempt in 0..4 {
            let byte_cap = usize::try_from(size).map_err(|_| {
                io::Error::new(ErrorKind::InvalidData, "registry value size overflow")
            })?;
            if byte_cap > MAX_REG_STRING_BYTES {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "registry string value exceeds 1 MiB limit",
                ));
            }
            let words = byte_cap.div_ceil(2);
            let mut buffer = vec![0u16; words];
            let mut actual_size = u32::try_from(words * size_of::<u16>()).unwrap_or(u32::MAX);
            // SAFETY: buffer holds actual_size bytes.
            let status = unsafe {
                RegQueryValueExW(
                    self.0,
                    name.as_ptr(),
                    null_mut(),
                    &mut kind,
                    buffer.as_mut_ptr().cast(),
                    &mut actual_size,
                )
            };
            if status == ERROR_MORE_DATA {
                size = actual_size.max(size.saturating_mul(2));
                continue;
            }
            if status == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            check_reg(status)?;
            if kind != REG_SZ && kind != REG_EXPAND_SZ {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "unexpected registry string value type",
                ));
            }
            let returned_words = ((actual_size as usize) / size_of::<u16>()).min(buffer.len());
            let used = &buffer[..returned_words];
            let len = used.iter().position(|&c| c == 0).unwrap_or(used.len());
            let text = String::from_utf16(&used[..len])
                .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
            return Ok(Some(text));
        }
        Err(io::Error::from_raw_os_error(ERROR_MORE_DATA as i32))
    }

    fn write_dword(&self, name: &str, value: u32) -> io::Result<()> {
        let name = wide(name);
        let bytes = value.to_ne_bytes();
        // SAFETY: bytes is valid for 4 bytes and name is NUL-terminated.
        let status = unsafe {
            RegSetValueExW(
                self.0,
                name.as_ptr(),
                0,
                REG_DWORD,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        check_reg(status)
    }

    fn write_string(&self, name: &str, value: &str) -> io::Result<()> {
        let name = wide(name);
        let data = wide(value);
        let byte_len = (data.len() * size_of::<u16>()) as u32;
        // SAFETY: data is NUL-terminated UTF-16 and byte_len matches its byte size.
        let status = unsafe {
            RegSetValueExW(
                self.0,
                name.as_ptr(),
                0,
                REG_SZ,
                data.as_ptr().cast(),
                byte_len,
            )
        };
        check_reg(status)
    }

    fn delete_value(&self, name: &str) -> io::Result<()> {
        let _ = self.delete_value_present(name)?;
        Ok(())
    }

    fn delete_value_present(&self, name: &str) -> io::Result<bool> {
        let name = wide(name);
        // SAFETY: name is NUL-terminated.
        let status = unsafe { RegDeleteValueW(self.0, name.as_ptr()) };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        check_reg(status)?;
        Ok(true)
    }
}

pub fn force_disable_wininet_proxy() -> io::Result<bool> {
    let jpath = default_journal_path().ok();
    let _journal_lock = jpath
        .as_deref()
        .and_then(|p| crate::SysProxyJournal::open(p).ok());
    let mut backend = WindowsSysProxy::new();
    let state = backend.read()?;
    let existing_flags = query_existing_conn_flags();
    let has_auto_url = (existing_flags & PROXY_TYPE_AUTO_PROXY_URL) != 0;
    let cleared = if state.enabled || state.server.is_some() || has_auto_url {
        let mut empty_wide = wide("");
        let mut options = [
            INTERNET_PER_CONN_OPTIONW {
                dwOption: INTERNET_PER_CONN_FLAGS,
                Value: INTERNET_PER_CONN_OPTIONW_0 {
                    dwValue: PROXY_TYPE_DIRECT,
                },
            },
            INTERNET_PER_CONN_OPTIONW {
                dwOption: INTERNET_PER_CONN_PROXY_SERVER,
                Value: INTERNET_PER_CONN_OPTIONW_0 {
                    pszValue: empty_wide.as_mut_ptr(),
                },
            },
            INTERNET_PER_CONN_OPTIONW {
                dwOption: INTERNET_PER_CONN_PROXY_BYPASS,
                Value: INTERNET_PER_CONN_OPTIONW_0 {
                    pszValue: empty_wide.as_mut_ptr(),
                },
            },
        ];
        let mut list = INTERNET_PER_CONN_OPTION_LISTW {
            dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
            pszConnection: null_mut(),
            dwOptionCount: options.len() as u32,
            dwOptionError: 0,
            pOptions: options.as_mut_ptr(),
        };
        let ok = unsafe {
            InternetSetOptionW(
                null_mut(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                std::ptr::from_mut(&mut list).cast(),
                size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
            )
        };
        if ok == 0 {
            backend.write(&ProxyState {
                enabled: false,
                server: None,
                bypass: None,
            })?;
        }
        if let Ok(key) = RegKey::open(KEY_SET_VALUE) {
            let _ = key.delete_value("AutoConfigURL");
        }
        let _ = notify_wininet();
        true
    } else {
        false
    };
    drop(_journal_lock);
    if let Some(p) = jpath {
        let _ = robust_remove(&p);
    }
    Ok(cleared)
}

pub fn clear_user_proxy_env_vars() -> io::Result<Vec<String>> {
    const KEYS: &[&str] = &[
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ];
    let key = match RegKey::open_subkey("Environment", KEY_QUERY_VALUE | KEY_SET_VALUE) {
        Ok(k) => k,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut removed = Vec::new();
    for &name in KEYS {
        if key.delete_value_present(name)? {
            removed.push(name.to_owned());
        }
    }
    if !removed.is_empty() {
        let env_wide = wide("Environment");
        let mut result: usize = 0;
        // SAFETY: env_wide is NUL-terminated UTF-16 and result points to writable storage.
        unsafe {
            let _ = SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                env_wide.as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                1500,
                &mut result,
            );
        }
    }
    Ok(removed)
}

impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: handle was returned by RegOpenKeyExW.
        unsafe { RegCloseKey(self.0) };
    }
}

fn notify_wininet() -> io::Result<()> {
    // SAFETY: both option codes take a null handle and zero-length buffer.
    let changed = unsafe { InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0) };
    if changed == 0 {
        return Err(io::Error::last_os_error());
    }
    let refreshed = unsafe { InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0) };
    if refreshed == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn check_reg(status: u32) -> io::Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

pub fn is_valid_protocol_scheme(scheme: &str) -> bool {
    matches!(scheme, "netd" | "clash")
}

fn sanitize_protocol_exe_path(exe_path: &Path) -> io::Result<String> {
    if !exe_path.is_absolute() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "protocol handler executable path must be absolute",
        ));
    }
    let raw = exe_path.to_str().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "protocol handler executable path must be valid UTF-8",
        )
    })?;
    if raw.is_empty()
        || raw.contains('"')
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "protocol handler executable path contains invalid characters",
        ));
    }
    Ok(raw.to_owned())
}

pub fn protocol_command_for_exe(exe_path: &Path) -> String {
    format!("\"{}\" --deep-link \"%1\"", exe_path.display())
}

pub fn command_matches_exe(cmd: &str, exe_path: &Path) -> bool {
    let norm = |s: &str| s.replace('/', "\\").to_ascii_lowercase();
    let needle = norm(&exe_path.display().to_string());
    if needle.is_empty() {
        return false;
    }
    let hay = norm(cmd);
    let trimmed = hay.trim_start();
    let exe_token = if let Some(rest) = trimmed.strip_prefix('"') {
        let Some(end_quote) = rest.find('"') else {
            return false;
        };
        &rest[..end_quote]
    } else {
        let end = trimmed
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(trimmed.len());
        &trimmed[..end]
    };
    exe_token == needle
}

pub fn apply_win11_window_chrome(hwnd: *mut core::ffi::c_void, dark: bool) -> io::Result<()> {
    if hwnd.is_null() {
        return Ok(());
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Graphics::Dwm::{
            DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
            DwmSetWindowAttribute,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::IsWindow;
        // SAFETY: checking handle validity before invoking DWM APIs.
        if unsafe { IsWindow(hwnd) } == 0 {
            return Ok(());
        }
        let dark_val: i32 = i32::from(dark);
        let corner: i32 = DWMWCP_ROUND;
        // SAFETY: hwnd is a valid non-null HWND cast from Tauri's WebviewWindow.
        unsafe {
            let hr = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                std::ptr::from_ref(&dark_val).cast(),
                size_of::<i32>() as u32,
            );
            if hr < 0 {
                // Fallback for Windows 10 builds 18362/18363 where attribute 19 was used.
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    19,
                    std::ptr::from_ref(&dark_val).cast(),
                    size_of::<i32>() as u32,
                );
            }
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE as u32,
                std::ptr::from_ref(&corner).cast(),
                size_of::<i32>() as u32,
            );
        }
    }
    #[cfg(not(windows))]
    let _ = dark;
    Ok(())
}

#[cfg(windows)]
struct ClipboardGuard;

#[cfg(windows)]
impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        // SAFETY: paired with a successful OpenClipboard call.
        unsafe {
            windows_sys::Win32::System::DataExchange::CloseClipboard();
        }
    }
}

#[cfg(windows)]
struct GlobalLockGuard(windows_sys::Win32::Foundation::HGLOBAL);

#[cfg(windows)]
impl Drop for GlobalLockGuard {
    fn drop(&mut self) {
        // SAFETY: paired with a non-null GlobalLock return for self.0.
        unsafe {
            let _ = windows_sys::Win32::System::Memory::GlobalUnlock(self.0);
        }
    }
}

#[cfg(windows)]
struct GlobalAllocGuard(Option<windows_sys::Win32::Foundation::HGLOBAL>);

#[cfg(windows)]
impl GlobalAllocGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

#[cfg(windows)]
impl Drop for GlobalAllocGuard {
    fn drop(&mut self) {
        if let Some(hmem) = self.0 {
            // SAFETY: hmem was not transferred to SetClipboardData.
            unsafe {
                windows_sys::Win32::Foundation::GlobalFree(hmem);
            }
        }
    }
}

#[cfg(windows)]
fn open_clipboard_with_retry() -> io::Result<ClipboardGuard> {
    use windows_sys::Win32::System::DataExchange::OpenClipboard;
    for attempt in 0..5 {
        // SAFETY: null HWND opens the clipboard for the current thread.
        if unsafe { OpenClipboard(null_mut()) } != 0 {
            return Ok(ClipboardGuard);
        }
        if attempt < 4 {
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
    }
    Err(io::Error::last_os_error())
}

pub fn read_clipboard_text() -> io::Result<String> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::DataExchange::GetClipboardData;
        use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize};
        use windows_sys::Win32::System::Ole::CF_UNICODETEXT;

        let _guard = open_clipboard_with_retry()?;
        // SAFETY: clipboard is open and CF_UNICODETEXT returns an OS-owned memory handle.
        let handle = unsafe { GetClipboardData(u32::from(CF_UNICODETEXT)) };
        if handle.is_null() {
            return Ok(String::new());
        }
        // SAFETY: GlobalLock returns a locked pointer to NUL-terminated UTF-16LE text or null.
        let ptr = unsafe { GlobalLock(handle) }.cast::<u16>();
        if ptr.is_null() {
            return Ok(String::new());
        }
        let _lock = GlobalLockGuard(handle);
        const MAX_CLIPBOARD_U16: usize = 4 * 1024 * 1024;
        // SAFETY: GlobalSize queries allocation bounds for the locked HGLOBAL block.
        let byte_size = unsafe { GlobalSize(handle) };
        let max_u16 = (byte_size / size_of::<u16>()).min(MAX_CLIPBOARD_U16);
        let mut len = 0usize;
        // SAFETY: scans locked UTF-16 buffer within both GlobalSize and 4M char safety bounds.
        unsafe {
            while len < max_u16 && *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            Ok(String::from_utf16_lossy(slice))
        }
    }
    #[cfg(not(windows))]
    Err(io::Error::new(
        ErrorKind::Unsupported,
        "Win32 clipboard requires Windows",
    ))
}

pub fn write_clipboard_text(text: &str) -> io::Result<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::DataExchange::{EmptyClipboard, SetClipboardData};
        use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock};
        use windows_sys::Win32::System::Ole::CF_UNICODETEXT;

        // Pre-allocate and populate the clipboard payload before EmptyClipboard so
        // allocation/locking errors never wipe the user's existing clipboard.
        let utf16 = wide(text);
        let byte_len = utf16
            .len()
            .checked_mul(size_of::<u16>())
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "clipboard text too large"))?;
        // SAFETY: GMEM_MOVEABLE global block sized for utf16 including NUL terminator.
        let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) };
        if hmem.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut alloc_guard = GlobalAllocGuard(Some(hmem));
        {
            // SAFETY: hmem is newly allocated and holds byte_len bytes.
            let dst = unsafe { GlobalLock(hmem) }.cast::<u16>();
            if dst.is_null() {
                return Err(io::Error::last_os_error());
            }
            let _lock = GlobalLockGuard(hmem);
            // SAFETY: dst points to byte_len bytes and utf16.len() u16s fit cleanly.
            unsafe {
                std::ptr::copy_nonoverlapping(utf16.as_ptr(), dst, utf16.len());
            }
        }

        let _guard = open_clipboard_with_retry()?;
        // SAFETY: clipboard is open via _guard.
        if unsafe { EmptyClipboard() } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: SetClipboardData takes ownership of hmem on non-null return.
        if unsafe { SetClipboardData(u32::from(CF_UNICODETEXT), hmem) }.is_null() {
            return Err(io::Error::last_os_error());
        }
        alloc_guard.disarm();
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = text;
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "Win32 clipboard requires Windows",
        ))
    }
}

const DIB_MAX_DIMENSION: u32 = 8192;
const DIB_MAX_RGBA_BYTES: usize = 64 * 1024 * 1024;
const DIB_MAX_RAW_BYTES: usize = 64 * 1024 * 1024;

fn extract_masked_channel(pixel: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let norm_mask = mask >> shift;
    let bits = norm_mask.trailing_ones().max(1);
    let field_max = if bits >= 32 { u32::MAX } else { (1u32 << bits) - 1 };
    let val = (pixel >> shift) & field_max;
    if bits >= 8 {
        ((val >> (bits - 8)) & 0xFF) as u8
    } else {
        ((u64::from(val) * 255) / u64::from(field_max)) as u8
    }
}

/// Decodes a Windows DIB (`CF_DIB` / `CF_DIBV5` without `BITMAPFILEHEADER`) into straight-alpha RGBA8888.
pub fn decode_dib_to_rgba(dib: &[u8]) -> io::Result<(u32, u32, Vec<u8>)> {
    if dib.len() < 40 || dib.len() > DIB_MAX_RAW_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "DIB payload size is out of bounds",
        ));
    }
    let header_size = u32::from_le_bytes([dib[0], dib[1], dib[2], dib[3]]) as usize;
    if header_size < 40 || header_size > dib.len() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid DIB header size",
        ));
    }
    let width_i32 = i32::from_le_bytes([dib[4], dib[5], dib[6], dib[7]]);
    let height_i32 = i32::from_le_bytes([dib[8], dib[9], dib[10], dib[11]]);
    if width_i32 <= 0 || height_i32 == 0 || height_i32 == i32::MIN {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid DIB dimensions",
        ));
    }
    let width = width_i32 as u32;
    let height = height_i32.unsigned_abs();
    if width > DIB_MAX_DIMENSION || height > DIB_MAX_DIMENSION {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "DIB dimensions exceed 8192px limit",
        ));
    }
    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "DIB pixel count overflow"))?;
    let rgba_len = pixel_count
        .checked_mul(4)
        .filter(|&len| len <= DIB_MAX_RGBA_BYTES)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "DIB RGBA buffer exceeds 64 MiB"))?;

    let planes = u16::from_le_bytes([dib[12], dib[13]]);
    if planes != 1 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "unsupported DIB plane count",
        ));
    }
    let bpp = u16::from_le_bytes([dib[14], dib[15]]);
    let compression = u32::from_le_bytes([dib[16], dib[17], dib[18], dib[19]]);
    let clr_used = u32::from_le_bytes([dib[32], dib[33], dib[34], dib[35]]);

    const BI_RGB: u32 = 0;
    const BI_BITFIELDS: u32 = 3;

    let mut r_mask: u32 = 0x00FF_0000;
    let mut g_mask: u32 = 0x0000_FF00;
    let mut b_mask: u32 = 0x0000_00FF;
    let mut a_mask: u32 = 0xFF00_0000;
    let mut explicit_alpha_mask = false;
    let mut palette: Vec<[u8; 4]> = Vec::new();
    let mut pixel_offset = header_size;

    match (bpp, compression) {
        (32, BI_RGB) => {}
        (32, BI_BITFIELDS) => {
            if header_size == 40 {
                if dib.len() < 52 {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "truncated BI_BITFIELDS masks",
                    ));
                }
                r_mask = u32::from_le_bytes([dib[40], dib[41], dib[42], dib[43]]);
                g_mask = u32::from_le_bytes([dib[44], dib[45], dib[46], dib[47]]);
                b_mask = u32::from_le_bytes([dib[48], dib[49], dib[50], dib[51]]);
                a_mask = 0;
                pixel_offset = 52;
            } else if header_size >= 52 {
                r_mask = u32::from_le_bytes([dib[40], dib[41], dib[42], dib[43]]);
                g_mask = u32::from_le_bytes([dib[44], dib[45], dib[46], dib[47]]);
                b_mask = u32::from_le_bytes([dib[48], dib[49], dib[50], dib[51]]);
                a_mask = if header_size >= 56 {
                    u32::from_le_bytes([dib[52], dib[53], dib[54], dib[55]])
                } else {
                    0
                };
            } else {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "unsupported BI_BITFIELDS header size",
                ));
            }
            explicit_alpha_mask = true;
            if r_mask == 0 && g_mask == 0 && b_mask == 0 {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "all DIB channel bitmasks are zero",
                ));
            }
        }
        (24, BI_RGB) => {
            a_mask = 0;
            explicit_alpha_mask = true;
        }
        (8, BI_RGB) => {
            let entries = if clr_used == 0 { 256usize } else { clr_used as usize };
            if entries > 256 {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "invalid 8-bit DIB palette entry count",
                ));
            }
            let palette_bytes = entries * 4;
            let palette_end = header_size
                .checked_add(palette_bytes)
                .filter(|&end| end <= dib.len())
                .ok_or_else(|| {
                    io::Error::new(ErrorKind::InvalidData, "truncated 8-bit DIB color table")
                })?;
            palette.reserve(entries);
            for chunk in dib[header_size..palette_end].chunks_exact(4) {
                palette.push([chunk[2], chunk[1], chunk[0], 255]);
            }
            pixel_offset = palette_end;
            a_mask = 0;
            explicit_alpha_mask = true;
        }
        _ => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("unsupported DIB format: {bpp} bpp compression {compression}"),
            ));
        }
    }

    let row_bits = (width as usize)
        .checked_mul(usize::from(bpp))
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "DIB row bit count overflow"))?;
    let stride = row_bits
        .checked_add(31)
        .map(|bits| (bits / 32) * 4)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "DIB stride overflow"))?;
    let needed_bytes = stride
        .checked_mul(height as usize)
        .and_then(|rows| pixel_offset.checked_add(rows))
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "DIB pixel buffer overflow"))?;
    if needed_bytes > dib.len() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "truncated DIB pixel data",
        ));
    }

    let top_down = height_i32 < 0;
    let h = height as usize;
    let w = width as usize;
    let mut rgba = vec![0u8; rgba_len];
    let mut saw_nonzero_alpha = false;

    for y in 0..h {
        let src_row = if top_down { y } else { h - 1 - y };
        let row_start = pixel_offset + src_row * stride;
        let row = &dib[row_start..row_start + stride];
        let out_row = &mut rgba[y * w * 4..(y + 1) * w * 4];
        match bpp {
            32 => {
                for x in 0..w {
                    let base = x * 4;
                    let px = u32::from_le_bytes([row[base], row[base + 1], row[base + 2], row[base + 3]]);
                    let r = extract_masked_channel(px, r_mask);
                    let g = extract_masked_channel(px, g_mask);
                    let b = extract_masked_channel(px, b_mask);
                    let a = if a_mask == 0 {
                        255
                    } else {
                        let av = extract_masked_channel(px, a_mask);
                        if av != 0 {
                            saw_nonzero_alpha = true;
                        }
                        av
                    };
                    out_row[base] = r;
                    out_row[base + 1] = g;
                    out_row[base + 2] = b;
                    out_row[base + 3] = a;
                }
            }
            24 => {
                for x in 0..w {
                    let src = x * 3;
                    let dst = x * 4;
                    out_row[dst] = row[src + 2];
                    out_row[dst + 1] = row[src + 1];
                    out_row[dst + 2] = row[src];
                    out_row[dst + 3] = 255;
                }
            }
            8 => {
                for x in 0..w {
                    let idx = usize::from(row[x]);
                    let color = palette.get(idx).copied().ok_or_else(|| {
                        io::Error::new(ErrorKind::InvalidData, "DIB palette index out of range")
                    })?;
                    let dst = x * 4;
                    out_row[dst..dst + 4].copy_from_slice(&color);
                }
            }
            _ => unreachable!(),
        }
    }

    // Standard Win32 32-bit BI_RGB / BGRX bitmaps often leave the fourth byte zeroed.
    if bpp == 32 && a_mask != 0 && !saw_nonzero_alpha && (!explicit_alpha_mask || compression == BI_RGB)
    {
        for chunk in rgba.chunks_exact_mut(4) {
            chunk[3] = 255;
        }
    }

    Ok((width, height, rgba))
}

/// Reads an image (`CF_DIBV5` or `CF_DIB`) from the Windows clipboard as straight-alpha RGBA8888.
pub fn read_clipboard_image_rgba() -> io::Result<Option<(u32, u32, Vec<u8>)>> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::{
            DataExchange::{GetClipboardData, IsClipboardFormatAvailable},
            Memory::{GlobalLock, GlobalSize},
            Ole::{CF_DIB, CF_DIBV5},
        };

        let formats = [u32::from(CF_DIBV5), u32::from(CF_DIB)];
        if !formats
            .iter()
            .any(|&fmt| unsafe { IsClipboardFormatAvailable(fmt) } != 0)
        {
            return Ok(None);
        }

        let _guard = open_clipboard_with_retry()?;
        for fmt in formats {
            if unsafe { IsClipboardFormatAvailable(fmt) } == 0 {
                continue;
            }
            // SAFETY: clipboard is open via _guard and format is CF_DIBV5 / CF_DIB.
            let handle = unsafe { GetClipboardData(fmt) };
            if handle.is_null() {
                continue;
            }
            // SAFETY: handle comes from GetClipboardData for a global memory DIB object.
            let size = unsafe { GlobalSize(handle) };
            if size == 0 {
                continue;
            }
            if size > DIB_MAX_RAW_BYTES {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "clipboard DIB payload exceeds 64 MiB limit",
                ));
            }
            // SAFETY: handle is valid while clipboard is open.
            let ptr = unsafe { GlobalLock(handle) };
            if ptr.is_null() {
                return Err(io::Error::last_os_error());
            }
            let _lock = GlobalLockGuard(handle);
            // SAFETY: GlobalLock succeeded for `size` bytes while locked and clipboard is open.
            let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), size) };
            return decode_dib_to_rgba(bytes).map(Some);
        }
        Ok(None)
    }
    #[cfg(not(windows))]
    {
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "Win32 clipboard requires Windows",
        ))
    }
}

#[cfg(windows)]
impl RegKey {
    fn create_subkey(subkey_str: &str, access: u32) -> io::Result<Self> {
        use windows_sys::Win32::System::Registry::{REG_OPTION_NON_VOLATILE, RegCreateKeyExW};
        let subkey = wide(subkey_str);
        let mut handle: HKEY = null_mut();
        // SAFETY: subkey is NUL-terminated UTF-16 and handle points to writable HKEY.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                access,
                null(),
                &mut handle,
                null_mut(),
            )
        };
        check_reg(status)?;
        Ok(Self(handle))
    }
}

#[cfg(windows)]
fn notify_shell_assoc_changed() {
    use windows_sys::Win32::UI::Shell::{SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHChangeNotify};
    // SAFETY: notifying Windows Explorer that file/protocol associations changed.
    unsafe {
        SHChangeNotify(SHCNE_ASSOCCHANGED as i32, SHCNF_IDLIST, null(), null());
    }
}

pub fn is_url_protocol_registered(scheme: &str, exe_path: &Path) -> bool {
    if !is_valid_protocol_scheme(scheme) {
        return false;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Registry::HKEY_CLASSES_ROOT;
        let hkcu_subkey = format!("Software\\Classes\\{scheme}\\shell\\open\\command");
        match RegKey::open_subkey_in_hive(HKEY_CURRENT_USER, &hkcu_subkey, KEY_QUERY_VALUE) {
            Ok(key) => {
                return key
                    .read_string("")
                    .ok()
                    .flatten()
                    .is_some_and(|cmd| command_matches_exe(&cmd, exe_path));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return false,
        }
        let hkcr_subkey = format!("{scheme}\\shell\\open\\command");
        RegKey::open_subkey_in_hive(HKEY_CLASSES_ROOT, &hkcr_subkey, KEY_QUERY_VALUE)
            .ok()
            .and_then(|key| key.read_string("").ok().flatten())
            .is_some_and(|cmd| command_matches_exe(&cmd, exe_path))
    }
    #[cfg(not(windows))]
    {
        let _ = exe_path;
        false
    }
}

pub fn register_url_protocol(scheme: &str, exe_path: &Path, description: &str) -> io::Result<()> {
    if !is_valid_protocol_scheme(scheme) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "unsupported URL protocol scheme",
        ));
    }
    let clean_exe = sanitize_protocol_exe_path(exe_path)?;
    #[cfg(windows)]
    {
        let base = format!("Software\\Classes\\{scheme}");
        let root = RegKey::create_subkey(&base, KEY_SET_VALUE)?;
        root.write_string("", description)?;
        root.write_string("URL Protocol", "")?;

        let icon_key = RegKey::create_subkey(&format!("{base}\\DefaultIcon"), KEY_SET_VALUE)?;
        icon_key.write_string("", &format!("\"{clean_exe}\",0"))?;

        let cmd_key =
            RegKey::create_subkey(&format!("{base}\\shell\\open\\command"), KEY_SET_VALUE)?;
        cmd_key.write_string("", &protocol_command_for_exe(Path::new(&clean_exe)))?;
        notify_shell_assoc_changed();
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (clean_exe, description);
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "URL protocol registration requires Windows",
        ))
    }
}

pub fn unregister_url_protocol(scheme: &str) -> io::Result<()> {
    if !is_valid_protocol_scheme(scheme) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "unsupported URL protocol scheme",
        ));
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Registry::RegDeleteTreeW;
        let subkey = wide(&format!("Software\\Classes\\{scheme}"));
        // SAFETY: subkey is NUL-terminated UTF-16 under HKEY_CURRENT_USER.
        let status = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, subkey.as_ptr()) };
        if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
            if status == ERROR_SUCCESS {
                notify_shell_assoc_changed();
            }
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(status as i32))
        }
    }
    #[cfg(not(windows))]
    Err(io::Error::new(
        ErrorKind::Unsupported,
        "URL protocol registration requires Windows",
    ))
}

pub fn unregister_url_protocol_for_exe(scheme: &str, exe_path: &Path) -> io::Result<bool> {
    if !is_valid_protocol_scheme(scheme) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "unsupported URL protocol scheme",
        ));
    }
    #[cfg(windows)]
    {
        let subkey = format!("Software\\Classes\\{scheme}\\shell\\open\\command");
        let key = match RegKey::open_subkey_in_hive(HKEY_CURRENT_USER, &subkey, KEY_QUERY_VALUE) {
            Ok(k) => k,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let Some(cmd) = key.read_string("")? else {
            return Ok(false);
        };
        drop(key);
        if !command_matches_exe(&cmd, exe_path) {
            return Ok(false);
        }
        unregister_url_protocol(scheme)?;
        Ok(true)
    }
    #[cfg(not(windows))]
    {
        let _ = exe_path;
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "URL protocol registration requires Windows",
        ))
    }
}

pub fn open_external_url(url: &str) -> io::Result<()> {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        || !(lower.starts_with("https://") || lower.starts_with("http://"))
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "external URL must use http:// or https:// without whitespace or control characters",
        ));
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let op = wide("open");
        let target = wide(trimmed);
        // SAFETY: op and target are NUL-terminated UTF-16 URLs validated above.
        let hinst = unsafe {
            ShellExecuteW(
                null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                null(),
                null(),
                SW_SHOWNORMAL,
            )
        };
        let code = hinst as isize;
        if code <= 32 {
            return Err(io::Error::other(format!(
                "ShellExecuteW failed with code {code}"
            )));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    Err(io::Error::new(
        ErrorKind::Unsupported,
        "ShellExecuteW requires Windows",
    ))
}

pub fn list_running_process_names() -> io::Result<Vec<String>> {
    #[cfg(windows)]
    {
        use std::collections::BTreeSet;
        use windows_sys::Win32::Foundation::{
            CloseHandle, ERROR_NO_MORE_FILES, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        };

        struct SnapGuard(HANDLE);
        impl Drop for SnapGuard {
            fn drop(&mut self) {
                // SAFETY: handle returned by CreateToolhelp32Snapshot.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }

        // SAFETY: enumerating running processes with TH32CS_SNAPPROCESS.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let _guard = SnapGuard(snap);

        // SAFETY: PROCESSENTRY32W is POD and dwSize is set to exact struct size.
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut names = BTreeSet::new();
        // SAFETY: snap is valid and entry.dwSize is initialized.
        if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
                if !exe.is_empty() {
                    names.insert(exe);
                }
                entry.szExeFile.fill(0);
                // SAFETY: snap and entry remain valid across iteration.
                if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                    let err = unsafe { GetLastError() };
                    if err != ERROR_NO_MORE_FILES {
                        return Err(io::Error::from_raw_os_error(err as i32));
                    }
                    break;
                }
            }
        } else {
            let err = unsafe { GetLastError() };
            if err != ERROR_NO_MORE_FILES {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
        }
        Ok(names.into_iter().collect())
    }
    #[cfg(not(windows))]
    Ok(Vec::new())
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AdapterSnapshot {
    pub friendly_name: String,
    pub description: String,
    pub dns_suffix: String,
    pub cidrs: Vec<String>,
    pub oper_up: bool,
}

pub fn list_network_adapters() -> io::Result<Vec<AdapterSnapshot>> {
    #[cfg(windows)]
    {
        use std::net::{Ipv4Addr, Ipv6Addr};
        use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS};
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
            GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
        };
        use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
        use windows_sys::Win32::Networking::WinSock::{
            AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
        };

        unsafe fn pwstr_to_string(ptr: windows_sys::core::PWSTR) -> String {
            if ptr.is_null() {
                return String::new();
            }
            let mut len = 0usize;
            // SAFETY: Win32 PWSTR returned by GetAdaptersAddresses is NUL-terminated.
            while unsafe { *ptr.add(len) } != 0 && len < 1024 {
                len += 1;
            }
            // SAFETY: slice covers `len` initialized UTF-16 code units before the NUL terminator.
            let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
            String::from_utf16_lossy(slice).trim().to_owned()
        }

        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut buf_len: u32 = 16 * 1024;
        let mut storage: Vec<u64> = Vec::new();
        let mut ok = false;
        for _ in 0..3 {
            storage.resize(usize::try_from(buf_len).unwrap_or(16 * 1024).div_ceil(8), 0);
            let ptr = storage.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            // SAFETY: storage is 8-byte aligned and has at least `buf_len` bytes.
            let status = unsafe {
                GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, null_mut(), ptr, &mut buf_len)
            };
            if status == ERROR_SUCCESS {
                ok = true;
                break;
            }
            if status == ERROR_NO_DATA {
                return Ok(Vec::new());
            }
            if status == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        if !ok {
            return Err(io::Error::from_raw_os_error(ERROR_BUFFER_OVERFLOW as i32));
        }

        let mut out = Vec::new();
        let mut cur = storage.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !cur.is_null() {
            // SAFETY: `cur` points to an initialized node inside `storage`.
            let adapter = unsafe { &*cur };
            // SAFETY: strings live inside the Win32-populated buffer.
            let friendly_name = unsafe { pwstr_to_string(adapter.FriendlyName) };
            // SAFETY: description string lives inside the Win32-populated buffer.
            let description = unsafe { pwstr_to_string(adapter.Description) };
            // SAFETY: dns_suffix string lives inside the Win32-populated buffer.
            let dns_suffix = unsafe { pwstr_to_string(adapter.DnsSuffix) };
            let oper_up = adapter.OperStatus == IfOperStatusUp;

            let mut cidrs = Vec::new();
            let mut unicast = adapter.FirstUnicastAddress;
            while !unicast.is_null() {
                // SAFETY: `unicast` points to a valid IP_ADAPTER_UNICAST_ADDRESS_LH node.
                let ua = unsafe { &*unicast };
                let sa = ua.Address.lpSockaddr;
                let sa_len = ua.Address.iSockaddrLength;
                if !sa.is_null() && sa_len >= size_of::<SOCKADDR>() as i32 {
                    // SAFETY: `sa` points to at least `SOCKADDR` bytes.
                    let family = unsafe { (*sa).sa_family };
                    if family == AF_INET && sa_len >= size_of::<SOCKADDR_IN>() as i32 {
                        // SAFETY: `sa_family == AF_INET` and length covers `SOCKADDR_IN`.
                        let sin = unsafe { &*sa.cast::<SOCKADDR_IN>() };
                        // SAFETY: `sin_addr` is a populated IPv4 address from GetAdaptersAddresses.
                        let raw_v4 = unsafe { sin.sin_addr.S_un.S_addr };
                        let ip = Ipv4Addr::from(raw_v4.to_ne_bytes());
                        if !ip.is_loopback() && !ip.is_unspecified() {
                            let prefix = ua.OnLinkPrefixLength.min(32);
                            let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
                            let net = Ipv4Addr::from(u32::from(ip) & mask);
                            let cidr = format!("{net}/{prefix}");
                            if !cidrs.contains(&cidr) {
                                cidrs.push(cidr);
                            }
                        }
                    } else if family == AF_INET6 && sa_len >= size_of::<SOCKADDR_IN6>() as i32 {
                        // SAFETY: `sa_family == AF_INET6` and length covers `SOCKADDR_IN6`.
                        let sin6 = unsafe { &*sa.cast::<SOCKADDR_IN6>() };
                        // SAFETY: `sin6_addr` is a populated IPv6 address from GetAdaptersAddresses.
                        let raw_v6 = unsafe { sin6.sin6_addr.u.Byte };
                        let ip = Ipv6Addr::from(raw_v6);
                        if !ip.is_loopback() && !ip.is_unspecified() {
                            let prefix = ua.OnLinkPrefixLength.min(128);
                            let mask = u128::MAX.checked_shl(u32::from(128 - prefix)).unwrap_or(0);
                            let net = Ipv6Addr::from(u128::from(ip) & mask);
                            let cidr = format!("{net}/{prefix}");
                            if !cidrs.contains(&cidr) {
                                cidrs.push(cidr);
                            }
                        }
                    }
                }
                unicast = ua.Next;
            }
            out.push(AdapterSnapshot {
                friendly_name,
                description,
                dns_suffix,
                cidrs,
                oper_up,
            });
            cur = adapter.Next;
        }
        Ok(out)
    }
    #[cfg(not(windows))]
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_protocol_scheme_allowlist() {
        assert!(is_valid_protocol_scheme("netd"));
        assert!(is_valid_protocol_scheme("clash"));
        assert!(!is_valid_protocol_scheme("http"));
        assert!(!is_valid_protocol_scheme("javascript"));
        assert!(!is_valid_protocol_scheme("Netd"));
        assert!(!is_valid_protocol_scheme(""));
    }

    #[test]
    fn builds_matches_and_sanitizes_protocol_commands() {
        let exe = Path::new(r"C:\Program Files\Netd\netd-desktop.exe");
        let cmd = protocol_command_for_exe(exe);
        assert_eq!(cmd, r#""C:\Program Files\Netd\netd-desktop.exe" --deep-link "%1""#);
        assert!(command_matches_exe(&cmd, exe));
        assert!(command_matches_exe(
            r#""C:\Program Files\Netd\netd-desktop.exe" "%1""#,
            exe
        ));
        assert!(command_matches_exe(
            r#""c:/program files/netd/netd-desktop.exe" "%1""#,
            exe
        ));
        assert!(!command_matches_exe(
            r#""C:\Program Files\Netd\netd.exe" "%1""#,
            exe
        ));
        assert!(!command_matches_exe(
            r#""C:\Program Files\Netd\netd-desktop.exe.bak" "%1""#,
            exe
        ));
        assert!(!command_matches_exe(
            r#""C:\Evil\other.exe" --arg "C:\Program Files\Netd\netd-desktop.exe""#,
            exe
        ));
        assert!(sanitize_protocol_exe_path(Path::new("relative.exe")).is_err());
        assert!(sanitize_protocol_exe_path(Path::new(r#"C:\Bad"Path\netd.exe"#)).is_err());
        #[cfg(windows)]
        assert!(sanitize_protocol_exe_path(exe).is_ok());
        #[cfg(not(windows))]
        assert!(sanitize_protocol_exe_path(Path::new("/abs/netd-desktop")).is_ok());
    }

    fn make_dib_header(size: u32, width: i32, height: i32, bpp: u16, compression: u32, clr_used: u32) -> Vec<u8> {
        let mut hdr = vec![0u8; size as usize];
        hdr[0..4].copy_from_slice(&size.to_le_bytes());
        hdr[4..8].copy_from_slice(&width.to_le_bytes());
        hdr[8..12].copy_from_slice(&height.to_le_bytes());
        hdr[12..14].copy_from_slice(&1u16.to_le_bytes());
        hdr[14..16].copy_from_slice(&bpp.to_le_bytes());
        hdr[16..20].copy_from_slice(&compression.to_le_bytes());
        hdr[32..36].copy_from_slice(&clr_used.to_le_bytes());
        hdr
    }

    #[test]
    fn decodes_32bpp_bottom_up_and_top_down_dib_with_bgrx_alpha_fixup() {
        // 2x2 bottom-up BGRX (alpha byte = 0 -> normalized to 255)
        let mut dib = make_dib_header(40, 2, 2, 32, 0, 0);
        // bottom row first (y=1 in output): blue, green
        dib.extend_from_slice(&[0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00]);
        // top row second (y=0 in output): red, white
        dib.extend_from_slice(&[0x00, 0x00, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0x00]);
        let (w, h, rgba) = decode_dib_to_rgba(&dib).unwrap();
        assert_eq!((w, h), (2, 2));
        assert_eq!(
            rgba,
            vec![
                255, 0, 0, 255, 255, 255, 255, 255, // top row
                0, 0, 255, 255, 0, 255, 0, 255, // bottom row
            ]
        );

        // 2x2 top-down BI_BITFIELDS RGBA inside V5 header (124 bytes)
        let mut v5 = make_dib_header(124, 2, -2, 32, 3, 0);
        // R=0x000000FF, G=0x0000FF00, B=0x00FF0000, A=0xFF000000
        v5[40..44].copy_from_slice(&0x0000_00FFu32.to_le_bytes());
        v5[44..48].copy_from_slice(&0x0000_FF00u32.to_le_bytes());
        v5[48..52].copy_from_slice(&0x00FF_0000u32.to_le_bytes());
        v5[52..56].copy_from_slice(&0xFF00_0000u32.to_le_bytes());
        v5.extend_from_slice(&[10, 20, 30, 128, 40, 50, 60, 0, 1, 2, 3, 255, 4, 5, 6, 200]);
        let (w2, h2, rgba2) = decode_dib_to_rgba(&v5).unwrap();
        assert_eq!((w2, h2), (2, 2));
        assert_eq!(
            rgba2,
            vec![10, 20, 30, 128, 40, 50, 60, 0, 1, 2, 3, 255, 4, 5, 6, 200]
        );
    }

    #[test]
    fn decodes_24bpp_padded_and_8bpp_palette_dib_and_rejects_oversize() {
        // 3x1 top-down 24bpp -> row bytes = 9, 4-byte aligned stride = 12
        let mut dib24 = make_dib_header(40, 3, -1, 24, 0, 0);
        dib24.extend_from_slice(&[
            1, 2, 3, // BGR -> (3,2,1,255)
            4, 5, 6, // BGR -> (6,5,4,255)
            7, 8, 9, // BGR -> (9,8,7,255)
            0xAA, 0xBB, 0xCC, // row padding
        ]);
        let (w, h, rgba) = decode_dib_to_rgba(&dib24).unwrap();
        assert_eq!((w, h), (3, 1));
        assert_eq!(rgba, vec![3, 2, 1, 255, 6, 5, 4, 255, 9, 8, 7, 255]);

        // 2x1 top-down 8bpp with 2 palette colors
        let mut dib8 = make_dib_header(40, 2, -1, 8, 0, 2);
        dib8.extend_from_slice(&[0, 0, 255, 0, 255, 128, 0, 0]); // red, teal-ish blue
        dib8.extend_from_slice(&[0, 1, 0, 0]); // 2 pixels + 2 padding bytes
        let (w8, h8, rgba8) = decode_dib_to_rgba(&dib8).unwrap();
        assert_eq!((w8, h8), (2, 1));
        assert_eq!(rgba8, vec![255, 0, 0, 255, 0, 128, 255, 255]);

        // Reject > 64 MiB allocation (e.g. 5000x5000 = 100MB RGBA)
        let bad = make_dib_header(40, 5000, 5000, 32, 0, 0);
        assert!(decode_dib_to_rgba(&bad).is_err());
        let too_wide = make_dib_header(40, 9000, 1, 8, 0, 0);
        assert!(decode_dib_to_rgba(&too_wide).is_err());
    }
}
