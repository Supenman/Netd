use std::env;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS},
    Networking::WinInet::{
        INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
        INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_OPTION_LISTW,
        INTERNET_PER_CONN_OPTIONW, INTERNET_PER_CONN_OPTIONW_0, INTERNET_PER_CONN_PROXY_BYPASS,
        INTERNET_PER_CONN_PROXY_SERVER, InternetQueryOptionW, InternetSetOptionW,
        PROXY_TYPE_AUTO_DETECT, PROXY_TYPE_AUTO_PROXY_URL, PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
    },
    System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
        REG_VALUE_TYPE, RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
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
    let mut option = INTERNET_PER_CONN_OPTIONW {
        dwOption: INTERNET_PER_CONN_FLAGS,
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
    // SAFETY: list and option are properly sized and initialized for INTERNET_PER_CONN_FLAGS query.
    let ok = unsafe {
        InternetQueryOptionW(
            null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            std::ptr::from_mut(&mut list).cast(),
            &mut len,
        )
    };
    if ok != 0 {
        // SAFETY: INTERNET_PER_CONN_FLAGS populates the dwValue union field.
        unsafe { option.Value.dwValue }
    } else {
        0
    }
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
        let subkey = wide(subkey_str);
        let mut handle: HKEY = null_mut();
        // SAFETY: subkey is NUL-terminated and handle points to writable HKEY storage.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                access,
                &mut handle,
            )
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
        let words = (size as usize).div_ceil(2);
        let mut buffer = vec![0u16; words];
        // SAFETY: buffer holds at least size bytes.
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                null_mut(),
                &mut kind,
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
        check_reg(status)?;
        let len = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
        let text = String::from_utf16(&buffer[..len])
            .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
        Ok(Some(text))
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
    let mut backend = WindowsSysProxy::new();
    let state = backend.read()?;
    let cleared = if state.enabled || state.server.is_some() {
        backend.write(&ProxyState {
            enabled: false,
            server: None,
            bypass: None,
        })?;
        true
    } else {
        false
    };
    if let Ok(jpath) = default_journal_path() {
        let _ = robust_remove(&jpath);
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

pub fn protocol_command_for_exe(exe_path: &Path) -> String {
    format!("\"{}\" \"%1\"", exe_path.display())
}

pub fn command_matches_exe(cmd: &str, exe_path: &Path) -> bool {
    let norm = |s: &str| s.replace('/', "\\").to_ascii_lowercase();
    let needle = norm(&exe_path.display().to_string());
    if needle.is_empty() {
        return false;
    }
    let hay = norm(cmd);
    let Some(idx) = hay.find(&needle) else {
        return false;
    };
    let after = idx + needle.len();
    hay[after..]
        .chars()
        .next()
        .is_none_or(|c| c == '"' || c.is_ascii_whitespace())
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
        let dark_val: i32 = i32::from(dark);
        let corner: i32 = DWMWCP_ROUND;
        // SAFETY: hwnd is a valid non-null HWND cast from Tauri's WebviewWindow.
        unsafe {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                std::ptr::from_ref(&dark_val).cast(),
                size_of::<i32>() as u32,
            );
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
        use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};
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
        const MAX_CLIPBOARD_U16: usize = 4 * 1024 * 1024;
        let mut len = 0usize;
        // SAFETY: scans locked UTF-16 buffer until NUL terminator within 4M char safety bound.
        unsafe {
            while len < MAX_CLIPBOARD_U16 && *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let text = String::from_utf16_lossy(slice);
            let _ = GlobalUnlock(handle);
            Ok(text)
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
        use windows_sys::Win32::Foundation::GlobalFree;
        use windows_sys::Win32::System::DataExchange::{EmptyClipboard, SetClipboardData};
        use windows_sys::Win32::System::Memory::{
            GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
        };
        use windows_sys::Win32::System::Ole::CF_UNICODETEXT;

        let _guard = open_clipboard_with_retry()?;
        // SAFETY: clipboard is open via _guard.
        if unsafe { EmptyClipboard() } == 0 {
            return Err(io::Error::last_os_error());
        }
        let utf16 = wide(text);
        let byte_len = utf16.len() * size_of::<u16>();
        // SAFETY: GMEM_MOVEABLE global block sized for utf16 including NUL terminator.
        let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) };
        if hmem.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: hmem is newly allocated and holds byte_len bytes.
        let dst = unsafe { GlobalLock(hmem) }.cast::<u16>();
        if dst.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: hmem failed to lock and has not been transferred to clipboard.
            unsafe {
                GlobalFree(hmem);
            }
            return Err(err);
        }
        // SAFETY: dst points to byte_len bytes and utf16.len() u16s fit cleanly.
        unsafe {
            std::ptr::copy_nonoverlapping(utf16.as_ptr(), dst, utf16.len());
            let _ = GlobalUnlock(hmem);
        }
        // SAFETY: SetClipboardData takes ownership of hmem on non-null return; free on failure.
        if unsafe { SetClipboardData(u32::from(CF_UNICODETEXT), hmem) }.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: ownership did not transfer to clipboard.
            unsafe {
                GlobalFree(hmem);
            }
            return Err(err);
        }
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

pub fn is_url_protocol_registered(scheme: &str, exe_path: &Path) -> bool {
    if !is_valid_protocol_scheme(scheme) {
        return false;
    }
    #[cfg(windows)]
    {
        let subkey = format!("Software\\Classes\\{scheme}\\shell\\open\\command");
        RegKey::open_subkey(&subkey, KEY_QUERY_VALUE)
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
    #[cfg(windows)]
    {
        let base = format!("Software\\Classes\\{scheme}");
        let root = RegKey::create_subkey(&base, KEY_SET_VALUE)?;
        root.write_string("", description)?;
        root.write_string("URL Protocol", "")?;

        let icon_key = RegKey::create_subkey(&format!("{base}\\DefaultIcon"), KEY_SET_VALUE)?;
        icon_key.write_string("", &format!("\"{}\",0", exe_path.display()))?;

        let cmd_key =
            RegKey::create_subkey(&format!("{base}\\shell\\open\\command"), KEY_SET_VALUE)?;
        cmd_key.write_string("", &protocol_command_for_exe(exe_path))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (exe_path, description);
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

pub fn list_running_process_names() -> io::Result<Vec<String>> {
    #[cfg(windows)]
    {
        use std::collections::BTreeSet;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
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
                    break;
                }
            }
        }
        Ok(names.into_iter().collect())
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
    fn builds_and_matches_protocol_commands() {
        let exe = Path::new(r"C:\Program Files\Netd\netd-desktop.exe");
        let cmd = protocol_command_for_exe(exe);
        assert_eq!(cmd, r#""C:\Program Files\Netd\netd-desktop.exe" "%1""#);
        assert!(command_matches_exe(&cmd, exe));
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
    }
}
