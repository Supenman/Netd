#[cfg(any(windows, test))]
use std::io::ErrorKind;
use std::io;

use crate::parser::NodeKind;
use crate::store::ProfileStore;

pub const DPAPI_PREFIX: &str = "dpapi:";

#[cfg(any(windows, test))]
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(any(windows, test))]
pub(crate) fn hex_decode(hex: &str) -> io::Result<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid dpapi hex length",
        ));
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
pub(crate) fn protect_secret(plain: &str) -> io::Result<String> {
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
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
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
pub(crate) fn unprotect_secret(stored: &str) -> io::Result<String> {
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
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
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
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "DPAPI decryption failed (profile sealed by another Windows user/machine)",
        ));
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let plain = String::from_utf8(slice.to_vec())
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, e));
    unsafe { LocalFree(out_blob.pbData.cast()) };
    plain
}

#[cfg(not(windows))]
pub(crate) fn protect_secret(plain: &str) -> io::Result<String> {
    Ok(plain.to_owned())
}

#[cfg(not(windows))]
pub(crate) fn unprotect_secret(stored: &str) -> io::Result<String> {
    Ok(stored.strip_prefix(DPAPI_PREFIX).unwrap_or(stored).to_owned())
}

fn apply_str(val: &mut String, f: &mut impl FnMut(&str) -> io::Result<String>) -> io::Result<()> {
    if !val.is_empty() {
        *val = f(val)?;
    }
    Ok(())
}

fn apply_opt(
    val: &mut Option<String>,
    f: &mut impl FnMut(&str) -> io::Result<String>,
) -> io::Result<()> {
    if let Some(inner) = val.as_mut() {
        if !inner.is_empty() {
            *inner = f(inner)?;
        }
    }
    Ok(())
}

pub(crate) fn transform_store_secrets<F>(store: &mut ProfileStore, mut f: F) -> io::Result<()>
where
    F: FnMut(&str) -> io::Result<String>,
{
    for node in &mut store.nodes {
        match &mut node.kind {
            NodeKind::Socks5 { password, .. } | NodeKind::Http { password, .. } => {
                apply_opt(password, &mut f)?;
            }
            NodeKind::Vless { uuid, .. } | NodeKind::Vmess { uuid, .. } => {
                apply_str(uuid, &mut f)?;
            }
            NodeKind::Trojan { password, .. }
            | NodeKind::Shadowsocks { password, .. }
            | NodeKind::AnyTls { password, .. } => {
                apply_str(password, &mut f)?;
            }
            NodeKind::WireGuard { secret_key, .. } => {
                apply_str(secret_key, &mut f)?;
            }
            NodeKind::Hysteria2 {
                password,
                obfs_password,
                ..
            } => {
                apply_str(password, &mut f)?;
                apply_opt(obfs_password, &mut f)?;
            }
            NodeKind::Tuic { uuid, password, .. } => {
                apply_str(uuid, &mut f)?;
                apply_str(password, &mut f)?;
            }
            NodeKind::ShadowTls {
                password,
                inner_password,
                ..
            } => {
                apply_str(password, &mut f)?;
                apply_opt(inner_password, &mut f)?;
            }
            NodeKind::Hysteria1 { auth, .. } => {
                apply_str(auth, &mut f)?;
            }
            NodeKind::Ssh {
                password,
                private_key,
                private_key_passphrase,
                ..
            } => {
                apply_opt(password, &mut f)?;
                apply_opt(private_key, &mut f)?;
                apply_opt(private_key_passphrase, &mut f)?;
            }
            NodeKind::Masque { private_key, .. } => {
                apply_str(private_key, &mut f)?;
            }
        }
    }
    for sub in &mut store.subscriptions {
        apply_str(&mut sub.url, &mut f)?;
    }
    apply_opt(&mut store.routing.lan_auth_pass, &mut f)?;
    Ok(())
}

pub(crate) fn seal_store_secrets(store: &mut ProfileStore) -> io::Result<()> {
    transform_store_secrets(store, protect_secret)
}

pub(crate) fn unseal_store_secrets(store: &mut ProfileStore) -> io::Result<()> {
    transform_store_secrets(store, unprotect_secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::NodeProfile;
    use crate::store::SubscriptionSource;

    const MOCK_PREFIX: &str = "mock:";

    fn mock_seal(plain: &str) -> io::Result<String> {
        if plain.starts_with(MOCK_PREFIX) {
            return Ok(plain.to_owned());
        }
        Ok(format!("{MOCK_PREFIX}{}", hex_encode(plain.as_bytes())))
    }

    fn mock_unseal(stored: &str) -> io::Result<String> {
        let Some(hex) = stored.strip_prefix(MOCK_PREFIX) else {
            return Ok(stored.to_owned());
        };
        let bytes = hex_decode(hex)?;
        String::from_utf8(bytes).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))
    }

    #[test]
    fn transform_store_secrets_covers_all_node_kinds_subscriptions_and_lan_pass() {
        let mut store = ProfileStore::default();
        store.routing.lan_auth_user = Some("lanuser".to_owned());
        store.routing.lan_auth_pass = Some("lan-pass-123".to_owned());
        store.subscriptions.push(SubscriptionSource {
            id: "sub-1".to_owned(),
            name: "Sub".to_owned(),
            url: "https://example.com/sub?token=secret-sub-tok".to_owned(),
            last_updated_secs: 100,
            traffic: None,
            import_route_groups: true,
        });

        let base = |id: &str, kind: NodeKind| NodeProfile {
            id: id.to_owned(),
            name: format!("Node-{id}"),
            host: "edge.example.com".to_owned(),
            port: 443,
            source_id: Some("sub-1".to_owned()),
            dialer_proxy_id: None,
            kind,
        };

        store.nodes = vec![
            base(
                "n1",
                NodeKind::Socks5 {
                    username: Some("u-socks".to_owned()),
                    password: Some("pw-socks".to_owned()),
                    tls: false,
                    sni: None,
                    allow_insecure: false,
                },
            ),
            base(
                "n2",
                NodeKind::Vless {
                    uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
                    flow: None,
                    security: Some("tls".to_owned()),
                    sni: None,
                    network: None,
                    encryption: None,
                    alpn: Vec::new(),
                    xhttp_mode: None,
                    grpc_multi_mode: false,
                    public_key: None,
                    short_id: None,
                    fingerprint: None,
                    spider_x: None,
                    ws_path: None,
                    ws_host: None,
                    grpc_service_name: None,
                    allow_insecure: false,
                },
            ),
            base(
                "n3",
                NodeKind::Vmess {
                    uuid: "22222222-3333-4444-5555-666666666666".to_owned(),
                    alter_id: 0,
                    cipher: None,
                    security: None,
                    sni: None,
                    alpn: Vec::new(),
                    grpc_multi_mode: false,
                    network: None,
                    ws_path: None,
                    ws_host: None,
                    grpc_service_name: None,
                    fingerprint: None,
                    allow_insecure: false,
                },
            ),
            base(
                "n4",
                NodeKind::Trojan {
                    password: "pw-trojan".to_owned(),
                    sni: None,
                    alpn: Vec::new(),
                    grpc_multi_mode: false,
                    network: None,
                    ws_path: None,
                    ws_host: None,
                    grpc_service_name: None,
                    fingerprint: None,
                    allow_insecure: false,
                },
            ),
            base(
                "n5",
                NodeKind::Shadowsocks {
                    method: "aes-256-gcm".to_owned(),
                    password: "pw-ss".to_owned(),
                    plugin: None,
                    plugin_opts: None,
                    uot: false,
                },
            ),
            base(
                "n6",
                NodeKind::Http {
                    username: Some("u-http".to_owned()),
                    password: Some(String::new()),
                    tls: true,
                    sni: None,
                    allow_insecure: false,
                },
            ),
            base(
                "n7",
                NodeKind::WireGuard {
                    secret_key: "wg-priv-key".to_owned(),
                    public_key: "wg-pub-key".to_owned(),
                    local_address: None,
                    mtu: None,
                    reserved: None,
                },
            ),
            base(
                "n8",
                NodeKind::Hysteria2 {
                    password: "pw-hy2".to_owned(),
                    sni: None,
                    obfs: Some("salamander".to_owned()),
                    obfs_password: Some("pw-hy2-obfs".to_owned()),
                    mport: None,
                    up_mbps: None,
                    down_mbps: None,
                    pin_sha256: None,
                    allow_insecure: false,
                },
            ),
            base(
                "n9",
                NodeKind::AnyTls {
                    password: "pw-anytls".to_owned(),
                    sni: None,
                    alpn: Vec::new(),
                    fingerprint: None,
                    allow_insecure: false,
                    idle_session_check_interval: None,
                    idle_session_timeout: None,
                    min_idle_session: None,
                },
            ),
            base(
                "n10",
                NodeKind::Tuic {
                    uuid: "33333333-4444-5555-6666-777777777777".to_owned(),
                    password: "pw-tuic".to_owned(),
                    sni: None,
                    alpn: Vec::new(),
                    congestion_control: None,
                    udp_relay_mode: None,
                    zero_rtt: false,
                    allow_insecure: false,
                },
            ),
            base(
                "n11",
                NodeKind::ShadowTls {
                    version: 3,
                    password: "pw-stls".to_owned(),
                    sni: None,
                    fingerprint: None,
                    allow_insecure: false,
                    inner_method: Some("aes-256-gcm".to_owned()),
                    inner_password: Some("pw-stls-inner".to_owned()),
                },
            ),
            base(
                "n12",
                NodeKind::Hysteria1 {
                    auth: "auth-hy1".to_owned(),
                    sni: None,
                    obfs: None,
                    up_mbps: None,
                    down_mbps: None,
                    alpn: Vec::new(),
                    allow_insecure: false,
                },
            ),
            base(
                "n13",
                NodeKind::Ssh {
                    username: "root".to_owned(),
                    password: Some("pw-ssh".to_owned()),
                    private_key: Some("ssh-priv-pem".to_owned()),
                    private_key_passphrase: Some("ssh-passphrase".to_owned()),
                    host_key: Vec::new(),
                },
            ),
            base(
                "n14",
                NodeKind::Masque {
                    private_key: "masque-priv".to_owned(),
                    public_key: "masque-pub".to_owned(),
                    local_address: None,
                    mtu: None,
                    sni: None,
                },
            ),
        ];

        let original = store.clone();
        transform_store_secrets(&mut store, mock_seal).unwrap();
        let sealed_json = serde_json::to_string(&store).unwrap();

        for secret in [
            "pw-socks",
            "11111111-2222-3333-4444-555555555555",
            "22222222-3333-4444-5555-666666666666",
            "pw-trojan",
            "pw-ss",
            "wg-priv-key",
            "pw-hy2",
            "pw-hy2-obfs",
            "pw-anytls",
            "33333333-4444-5555-6666-777777777777",
            "pw-tuic",
            "pw-stls",
            "pw-stls-inner",
            "auth-hy1",
            "pw-ssh",
            "ssh-priv-pem",
            "ssh-passphrase",
            "masque-priv",
            "secret-sub-tok",
            "lan-pass-123",
        ] {
            assert!(!sealed_json.contains(secret), "secret `{secret}` leaked in sealed JSON");
        }
        // Non-secret fields and empty strings stay untouched.
        assert!(sealed_json.contains("u-socks"));
        assert!(sealed_json.contains("wg-pub-key"));
        assert!(sealed_json.contains("masque-pub"));
        assert!(sealed_json.contains("lanuser"));
        if let NodeKind::Http { password, .. } = &store.nodes[5].kind {
            assert_eq!(password.as_deref(), Some(""));
        } else {
            panic!("expected http node");
        }

        // Unseal restores exact original store (and idempotent on already-unsealed).
        transform_store_secrets(&mut store, mock_unseal).unwrap();
        assert_eq!(store, original);
        transform_store_secrets(&mut store, mock_unseal).unwrap();
        assert_eq!(store, original);
    }

    #[test]
    fn store_save_and_load_round_trip_with_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let mut store = ProfileStore::default();
        store.import_text("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443#V1").unwrap();
        store.upsert_subscription("Sub", "https://example.com/sub?t=abc").unwrap();
        store.routing.lan_auth_pass = Some("lanpw".to_owned());
        store.save(&path).unwrap();

        let loaded = ProfileStore::load(&path).unwrap();
        assert_eq!(loaded, store);
    }
}
