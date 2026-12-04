use std::env;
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
    let base = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "LOCALAPPDATA is not set"))?;
    Ok(base.join("Netd").join("webdav.json"))
}

impl WebDavConfig {
    pub fn load(path: &Path) -> io::Result<Self> {
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| io::Error::new(ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self).map_err(io::Error::other)?;
        fs::write(path, json)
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
    let base = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir);
    let dir = base.join("Netd").join("tmp");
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
