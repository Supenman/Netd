use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::http::{HttpRequestOptions, basic_auth_header, http_get_text, http_put_bytes};
use crate::secrets::{
    decrypt_backup_payload, encrypt_backup_payload, is_encrypted_backup, protect_secret,
    unprotect_secret,
};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct WebDavConfig {
    pub url: String,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub passphrase: String,
}

pub fn default_webdav_config_path() -> io::Result<PathBuf> {
    Ok(crate::default_data_dir()?.join("webdav.json"))
}

impl WebDavConfig {
    pub fn load(path: &Path) -> io::Result<Self> {
        match fs::read(path) {
            Ok(bytes) => {
                let mut cfg: Self = serde_json::from_slice(&bytes)
                    .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
                if !cfg.password.is_empty() {
                    cfg.password = unprotect_secret(&cfg.password)?;
                }
                if !cfg.passphrase.is_empty() {
                    cfg.passphrase = unprotect_secret(&cfg.passphrase)?;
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
            to_store.password = protect_secret(&to_store.password)?;
        }
        if !to_store.passphrase.is_empty() {
            to_store.passphrase = protect_secret(&to_store.passphrase)?;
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
                "WebDAV URL must start with https:// or http://",
            ));
        }
        if base.ends_with(".json") {
            Ok(base.to_owned())
        } else {
            Ok(format!("{base}/netd-profiles-backup.json"))
        }
    }
}

pub fn webdav_upload_json(cfg: &WebDavConfig, json_body: &str) -> io::Result<String> {
    let remote = cfg.remote_backup_url()?;
    let payload = if !cfg.passphrase.trim().is_empty() {
        encrypt_backup_payload(json_body, cfg.passphrase.trim())?
    } else {
        json_body.to_owned()
    };
    let mut headers_owned: Vec<(&str, String)> = vec![(
        "Content-Type",
        "application/json; charset=utf-8".to_owned(),
    )];
    if !cfg.username.trim().is_empty() || !cfg.password.is_empty() {
        headers_owned.push((
            "Authorization",
            basic_auth_header(cfg.username.trim(), &cfg.password),
        ));
    }
    let header_refs: Vec<(&str, &str)> = headers_owned
        .iter()
        .map(|(k, v)| (*k, v.as_str()))
        .collect();
    let opts = HttpRequestOptions {
        proxy: None,
        direct: false,
        https_only: false,
        connect_timeout_ms: 10_000,
        timeout_ms: 20_000,
        max_bytes: None,
        user_agent: "Netd-Desktop",
        headers: &header_refs,
    };
    http_put_bytes(&remote, payload.as_bytes(), &opts)
        .map_err(|e| io::Error::other(format!("WebDAV upload failed: {e}")))?;
    Ok(remote)
}

pub fn webdav_download_json(cfg: &WebDavConfig) -> io::Result<String> {
    let remote = cfg.remote_backup_url()?;
    let mut headers_owned: Vec<(&str, String)> = Vec::new();
    if !cfg.username.trim().is_empty() || !cfg.password.is_empty() {
        headers_owned.push((
            "Authorization",
            basic_auth_header(cfg.username.trim(), &cfg.password),
        ));
    }
    let header_refs: Vec<(&str, &str)> = headers_owned
        .iter()
        .map(|(k, v)| (*k, v.as_str()))
        .collect();
    let opts = HttpRequestOptions {
        proxy: None,
        direct: false,
        https_only: false,
        connect_timeout_ms: 10_000,
        timeout_ms: 20_000,
        max_bytes: Some(32 * 1024 * 1024),
        user_agent: "Netd-Desktop",
        headers: &header_refs,
    };
    let text = http_get_text(&remote, &opts)
        .map_err(|e| io::Error::other(format!("WebDAV download failed: {e}")))?;
    if is_encrypted_backup(&text) {
        if cfg.passphrase.trim().is_empty() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "cloud backup is encrypted; enter backup passphrase",
            ));
        }
        return decrypt_backup_payload(&text, cfg.passphrase.trim());
    }
    Ok(text)
}
