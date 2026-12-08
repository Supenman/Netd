use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use serde::{Deserialize, Serialize};

use crate::hidden_command;

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct WebDavConfig {
    pub url: String,
    pub username: String,
    pub password: String,
}

pub fn default_webdav_config_path() -> io::Result<PathBuf> {
    Ok(crate::default_data_dir()?.join("webdav.json"))
}

const DPAPI_PREFIX: &str = "dpapi:";

#[cfg(windows)]
fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(windows)]
fn hex_decode(hex: &str) -> io::Result<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return Err(io::Error::new(ErrorKind::InvalidData, "invalid dpapi hex length"));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(chunk)
            .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
        let b = u8::from_str_radix(s, 16)
            .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
        out.push(b);
    }
    Ok(out)
}

#[cfg(windows)]
fn protect_password(plain: &str) -> io::Result<String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };
    if plain.is_empty() || plain.starts_with(DPAPI_PREFIX) {
        return Ok(plain.to_owned());
    }
    let mut input_bytes = plain.as_bytes().to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: input_bytes.len() as u32,
        pbData: input_bytes.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
    // SAFETY: valid input/output CRYPT_INTEGER_BLOB pointers; LocalFree releases out_blob.pbData.
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            null(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let encoded = format!("{DPAPI_PREFIX}{}", hex_encode(slice));
    unsafe { LocalFree(out_blob.pbData.cast()) };
    Ok(encoded)
}

#[cfg(windows)]
fn unprotect_password(stored: &str) -> io::Result<String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };
    let Some(hex) = stored.strip_prefix(DPAPI_PREFIX) else {
        return Ok(stored.to_owned());
    };
    let mut cipher = hex_decode(hex)?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cipher.len() as u32,
        pbData: cipher.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
    // SAFETY: valid input/output CRYPT_INTEGER_BLOB pointers; LocalFree releases out_blob.pbData.
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            null_mut(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let plain = String::from_utf8(slice.to_vec())
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, e));
    unsafe { LocalFree(out_blob.pbData.cast()) };
    plain
}

#[cfg(not(windows))]
fn protect_password(plain: &str) -> io::Result<String> {
    Ok(plain.to_owned())
}

#[cfg(not(windows))]
fn unprotect_password(stored: &str) -> io::Result<String> {
    Ok(stored.strip_prefix(DPAPI_PREFIX).unwrap_or(stored).to_owned())
}

impl WebDavConfig {
    pub fn load(path: &Path) -> io::Result<Self> {
        match fs::read(path) {
            Ok(bytes) => {
                let mut cfg: Self = serde_json::from_slice(&bytes)
                    .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
                if !cfg.password.is_empty() {
                    cfg.password = unprotect_password(&cfg.password)?;
                }
                Ok(cfg)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut to_store = self.clone();
        if !to_store.password.is_empty() {
            to_store.password = protect_password(&to_store.password)?;
        }
        let json = serde_json::to_string_pretty(&to_store).map_err(io::Error::other)?;
        fs::write(path, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub fn remote_backup_url(&self) -> io::Result<String> {
        let base = self.url.trim().trim_end_matches('/');
        if !(base.starts_with("https://") || base.starts_with("http://")) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "WebDAV 地址必须以 https:// 或 http:// 开头",
            ));
        }
        if base.ends_with(".json") {
            Ok(base.to_owned())
        } else {
            Ok(format!("{base}/netd-profiles-backup.json"))
        }
    }
}

fn curl_quote_config_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn webdav_staging_dir() -> io::Result<PathBuf> {
    let dir = crate::default_data_dir()?.join("tmp");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn webdav_upload_json(cfg: &WebDavConfig, json_body: &str) -> io::Result<String> {
    let remote = cfg.remote_backup_url()?;
    let tmp_dir = webdav_staging_dir()?;
    let tmp_file = tmp_dir.join(format!("webdav-upload-{}.json", std::process::id()));
    fs::write(&tmp_file, json_body)?;
    let auth = format!("{}:{}", cfg.username.trim(), cfg.password);
    let curl_cfg = format!("user = {}\n", curl_quote_config_value(&auth));
    let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut child = hidden_command(curl)
        .args([
            "-fsSL",
            "--max-time",
            "15",
            "-K",
            "-",
            "-T",
            &tmp_file.to_string_lossy(),
            "--",
            &remote,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(curl_cfg.as_bytes());
    }
    let output = child.wait_with_output();
    let _ = fs::remove_file(&tmp_file);
    let out = output?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "WebDAV 上传失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(remote)
}

pub fn webdav_download_json(cfg: &WebDavConfig) -> io::Result<String> {
    let remote = cfg.remote_backup_url()?;
    let auth = format!("{}:{}", cfg.username.trim(), cfg.password);
    let curl_cfg = format!("user = {}\n", curl_quote_config_value(&auth));
    let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut child = hidden_command(curl)
        .args(["-fsSL", "--max-time", "15", "-K", "-", "--", &remote])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(curl_cfg.as_bytes());
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "WebDAV 下载失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    String::from_utf8(out.stdout).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))
}
