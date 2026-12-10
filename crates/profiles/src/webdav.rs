use std::fs;
use std::io::{self, ErrorKind, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::http::{
    HttpRequestOptions, basic_auth_header, http_get_text, http_put_bytes, parse_http_url,
    redact_url_for_error,
};
#[cfg(windows)]
use crate::secrets::decrypt_backup_payload;
use crate::secrets::{
    encrypt_backup_payload, is_encrypted_backup, protect_secret, unprotect_secret, zeroize_bytes,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct WebDavConfig {
    pub url: String,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub passphrase: String,
}

impl std::fmt::Debug for WebDavConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDavConfig")
            .field("url", &redact_url_for_error(&self.url))
            .field("username", &self.username)
            .field(
                "password",
                &if self.password.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field(
                "passphrase",
                &if self.passphrase.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .finish()
    }
}

pub fn default_webdav_config_path() -> io::Result<PathBuf> {
    Ok(crate::default_data_dir()?.join("webdav.json"))
}

fn validate_webdav_credentials(username: &str, password: &str) -> io::Result<()> {
    if username.contains(':') || username.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "WebDAV username cannot contain ':' or control characters",
        ));
    }
    if password.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "WebDAV password cannot contain control characters",
        ));
    }
    Ok(())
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
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut to_store = self.clone();
        if !to_store.password.is_empty() {
            to_store.password = protect_secret(&to_store.password)?;
        }
        if !to_store.passphrase.is_empty() {
            to_store.passphrase = protect_secret(&to_store.passphrase)?;
        }
        let mut json_bytes = serde_json::to_vec_pretty(&to_store).map_err(io::Error::other)?;
        json_bytes.push(b'\n');

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        let write_result = (|| -> io::Result<()> {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp)?;
            file.write_all(&json_bytes)?;
            file.flush()?;
            file.sync_all()?;
            drop(file);
            crate::robust_rename_file(&tmp, path)
        })();
        zeroize_bytes(&mut json_bytes);
        if write_result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        write_result
    }

    pub fn remote_backup_url(&self) -> io::Result<String> {
        let base = self.url.trim().trim_end_matches('/');
        let parsed = parse_http_url(base, false)?;
        let is_loopback = parsed.host.eq_ignore_ascii_case("localhost")
            || parsed
                .host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if !parsed.is_https && !is_loopback {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "WebDAV URL must use https:// (http:// is allowed for localhost only)",
            ));
        }
        if base.contains('?') || base.contains('#') {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "WebDAV URL cannot include query parameters or fragments",
            ));
        }
        if base.to_ascii_lowercase().ends_with(".json") {
            Ok(base.to_owned())
        } else {
            Ok(format!("{base}/netd-profiles-backup.json"))
        }
    }
}

pub fn webdav_upload_json(cfg: &WebDavConfig, json_body: &str) -> io::Result<String> {
    webdav_upload_json_with_proxy(cfg, json_body, None)
}

pub fn webdav_upload_json_with_proxy(
    cfg: &WebDavConfig,
    json_body: &str,
    proxy: Option<&str>,
) -> io::Result<String> {
    let remote = cfg.remote_backup_url()?;
    validate_webdav_credentials(&cfg.username, &cfg.password)?;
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
    let https_only = remote.to_ascii_lowercase().starts_with("https://");
    let opts = HttpRequestOptions {
        proxy,
        direct: false,
        https_only,
        connect_timeout_ms: 10_000,
        timeout_ms: 20_000,
        max_bytes: Some(1024 * 1024),
        user_agent: "Netd-Desktop",
        headers: &header_refs,
    };
    http_put_bytes(&remote, payload.as_bytes(), &opts)
        .map_err(|e| io::Error::new(e.kind(), format!("WebDAV upload failed: {e}")))?;
    Ok(remote)
}

pub fn webdav_download_json(cfg: &WebDavConfig) -> io::Result<String> {
    webdav_download_json_with_proxy(cfg, None)
}

pub fn webdav_download_json_with_proxy(
    cfg: &WebDavConfig,
    proxy: Option<&str>,
) -> io::Result<String> {
    let remote = cfg.remote_backup_url()?;
    validate_webdav_credentials(&cfg.username, &cfg.password)?;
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
    let https_only = remote.to_ascii_lowercase().starts_with("https://");
    let opts = HttpRequestOptions {
        proxy,
        direct: false,
        https_only,
        connect_timeout_ms: 10_000,
        timeout_ms: 20_000,
        max_bytes: Some(32 * 1024 * 1024),
        user_agent: "Netd-Desktop",
        headers: &header_refs,
    };
    let text = http_get_text(&remote, &opts)
        .map_err(|e| io::Error::new(e.kind(), format!("WebDAV download failed: {e}")))?;
    decode_downloaded_backup(&text, &cfg.passphrase)
}

fn decode_downloaded_backup(text: &str, passphrase: &str) -> io::Result<String> {
    if is_encrypted_backup(text) {
        #[cfg(not(windows))]
        {
            let _ = passphrase;
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "encrypted cloud backup requires Windows CNG",
            ));
        }
        #[cfg(windows)]
        {
            if passphrase.trim().is_empty() {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "cloud backup is encrypted; enter backup passphrase",
                ));
            }
            return decrypt_backup_payload(text, passphrase.trim());
        }
    }
    if !passphrase.trim().is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "remote cloud backup is not encrypted, but a backup passphrase is configured",
        ));
    }
    Ok(text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_secrets_and_url_credentials() {
        let cfg = WebDavConfig {
            url: "https://user:s3cr3t@dav.example.com/dav?token=xyz".to_owned(),
            username: "alice".to_owned(),
            password: "pw-value".to_owned(),
            passphrase: "passphrase-value".to_owned(),
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("s3cr3t"));
        assert!(!dbg.contains("token=xyz"));
        assert!(!dbg.contains("pw-value"));
        assert!(!dbg.contains("passphrase-value"));
        assert!(dbg.contains("<redacted>"));
        assert!(dbg.contains("alice"));
    }

    #[test]
    fn remote_backup_url_enforces_https_except_loopback_and_preserves_path() {
        let cfg_https = WebDavConfig {
            url: "https://dav.example.com/netd/".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            cfg_https.remote_backup_url().unwrap(),
            "https://dav.example.com/netd/netd-profiles-backup.json"
        );

        let cfg_json = WebDavConfig {
            url: "https://dav.example.com/custom.json".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            cfg_json.remote_backup_url().unwrap(),
            "https://dav.example.com/custom.json"
        );

        let cfg_loopback = WebDavConfig {
            url: "http://127.0.0.1:8080/dav/netd".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            cfg_loopback.remote_backup_url().unwrap(),
            "http://127.0.0.1:8080/dav/netd/netd-profiles-backup.json"
        );

        let cfg_http_remote = WebDavConfig {
            url: "http://dav.example.com/netd".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            cfg_http_remote.remote_backup_url().unwrap_err().kind(),
            ErrorKind::InvalidInput
        );

        let cfg_query = WebDavConfig {
            url: "https://dav.example.com/netd?x=1".to_owned(),
            ..Default::default()
        };
        assert!(cfg_query.remote_backup_url().is_err());
    }

    #[test]
    fn credential_validation_rejects_colons_and_controls() {
        assert!(validate_webdav_credentials("alice", "pw").is_ok());
        assert!(validate_webdav_credentials("alice:bob", "pw").is_err());
        assert!(validate_webdav_credentials("alice\r\n", "pw").is_err());
        assert!(validate_webdav_credentials("alice", "pw\n").is_err());
    }

    #[test]
    fn download_decoder_rejects_downgrade_and_orders_non_windows_check() {
        assert_eq!(
            decode_downloaded_backup(r#"{"nodes":[]}"#, "configured-pass")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            decode_downloaded_backup(r#"{"nodes":[]}"#, "").unwrap(),
            r#"{"nodes":[]}"#
        );
        let enc = r#"{"format":"netd-encrypted-backup-v1","kdf":"pbkdf2-hmac-sha256","iterations":600000,"cipher":"aes-256-gcm","salt_b64":"AAAAAAAAAAAAAAAAAAAAAA==","nonce_b64":"AAAAAAAAAAAAAAAA","tag_b64":"AAAAAAAAAAAAAAAAAAAAAA==","ciphertext_b64":"AQID"}"#;
        #[cfg(not(windows))]
        assert_eq!(
            decode_downloaded_backup(enc, "").unwrap_err().kind(),
            ErrorKind::Unsupported
        );
        #[cfg(windows)]
        assert_eq!(
            decode_downloaded_backup(enc, "").unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn save_and_load_roundtrip_writes_restricted_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("webdav.json");
        let cfg = WebDavConfig {
            url: "https://dav.example.com/netd".to_owned(),
            username: "u1".to_owned(),
            password: "p1".to_owned(),
            passphrase: "pp1".to_owned(),
        };
        cfg.save(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let loaded = WebDavConfig::load(&path).unwrap();
        assert_eq!(loaded.url, cfg.url);
        assert_eq!(loaded.username, cfg.username);
        assert_eq!(loaded.password, cfg.password);
        assert_eq!(loaded.passphrase, cfg.passphrase);
    }
}
