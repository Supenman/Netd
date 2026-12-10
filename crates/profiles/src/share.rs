use serde_json::json;

use crate::format_host_port;
use crate::parser::{NodeKind, NodeProfile};

fn percent_encode_component(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn push_param(params: &mut Vec<String>, key: &str, value: &str) {
    params.push(format!("{key}={}", percent_encode_component(value)));
}

impl NodeProfile {
    /// Generates a standard shareable URI across all supported protocols.
    pub fn to_share_uri(&self) -> Option<String> {
        let label = percent_encode_component(&self.name.replace('#', ""));
        let host_port = format_host_port(&self.host, self.port);
        match &self.kind {
            NodeKind::Vless {
                uuid,
                flow,
                security,
                sni,
                network,
                encryption,
                alpn,
                xhttp_mode,
                grpc_multi_mode,
                public_key,
                short_id,
                fingerprint,
                spider_x,
                ws_path,
                ws_host,
                grpc_service_name,
                allow_insecure,
            } => {
                let mut params = Vec::new();
                if let Some(enc) = encryption {
                    if !enc.is_empty() && enc != "none" {
                        push_param(&mut params, "encryption", enc);
                    }
                }
                if let Some(n) = network {
                    push_param(&mut params, "type", n);
                }
                if let Some(s) = security {
                    push_param(&mut params, "security", s);
                }
                if let Some(v) = sni {
                    push_param(&mut params, "sni", v);
                }
                if !alpn.is_empty() {
                    push_param(&mut params, "alpn", &alpn.join(","));
                }
                if let Some(v) = flow {
                    push_param(&mut params, "flow", v);
                }
                if let Some(v) = xhttp_mode {
                    push_param(&mut params, "mode", v);
                }
                if *grpc_multi_mode {
                    params.push("mode=multi".to_owned());
                }
                if let Some(v) = public_key {
                    push_param(&mut params, "pbk", v);
                }
                if let Some(v) = short_id {
                    push_param(&mut params, "sid", v);
                }
                if let Some(v) = fingerprint {
                    push_param(&mut params, "fp", v);
                }
                if let Some(v) = spider_x {
                    push_param(&mut params, "spx", v);
                }
                if let Some(v) = ws_path {
                    push_param(&mut params, "path", v);
                }
                if let Some(v) = ws_host {
                    push_param(&mut params, "host", v);
                }
                if let Some(v) = grpc_service_name {
                    push_param(&mut params, "serviceName", v);
                }
                if *allow_insecure {
                    params.push("allowInsecure=1".to_owned());
                }
                let q = if params.is_empty() {
                    String::new()
                } else {
                    format!("?{}", params.join("&"))
                };
                Some(format!(
                    "vless://{}@{host_port}{q}#{label}",
                    percent_encode_component(uuid)
                ))
            }
            NodeKind::Vmess {
                uuid,
                alter_id,
                cipher,
                security,
                sni,
                alpn,
                network,
                ws_path,
                ws_host,
                grpc_service_name,
                fingerprint,
                allow_insecure,
                ..
            } => {
                let mut obj = json!({
                    "v": "2",
                    "ps": self.name,
                    "add": self.host,
                    "port": self.port,
                    "id": uuid,
                    "aid": alter_id,
                    "scy": cipher.as_deref().unwrap_or("auto"),
                    "net": network.as_deref().unwrap_or("tcp"),
                    "tls": security.as_deref().unwrap_or(""),
                });
                if let Some(v) = sni {
                    obj["sni"] = json!(v);
                }
                if !alpn.is_empty() {
                    obj["alpn"] = json!(alpn.join(","));
                }
                if let Some(v) = ws_path {
                    obj["path"] = json!(v);
                }
                if let Some(v) = ws_host {
                    obj["host"] = json!(v);
                }
                if let Some(v) = grpc_service_name {
                    obj["path"] = json!(v);
                }
                if let Some(v) = fingerprint {
                    obj["fp"] = json!(v);
                }
                if *allow_insecure {
                    obj["skip-cert-verify"] = json!(true);
                }
                let encoded = encode_base64_std(obj.to_string().as_bytes());
                Some(format!("vmess://{encoded}"))
            }
            NodeKind::Trojan {
                password,
                sni,
                alpn,
                network,
                ws_path,
                ws_host,
                grpc_service_name,
                fingerprint,
                allow_insecure,
                ..
            } => {
                let mut params = Vec::new();
                if let Some(n) = network {
                    push_param(&mut params, "type", n);
                }
                if let Some(v) = sni {
                    push_param(&mut params, "sni", v);
                }
                if !alpn.is_empty() {
                    push_param(&mut params, "alpn", &alpn.join(","));
                }
                if let Some(v) = ws_path {
                    push_param(&mut params, "path", v);
                }
                if let Some(v) = ws_host {
                    push_param(&mut params, "host", v);
                }
                if let Some(v) = grpc_service_name {
                    push_param(&mut params, "serviceName", v);
                }
                if let Some(v) = fingerprint {
                    push_param(&mut params, "fp", v);
                }
                if *allow_insecure {
                    params.push("allowInsecure=1".to_owned());
                }
                let q = if params.is_empty() {
                    String::new()
                } else {
                    format!("?{}", params.join("&"))
                };
                Some(format!(
                    "trojan://{}@{host_port}{q}#{label}",
                    percent_encode_component(password)
                ))
            }
            NodeKind::Shadowsocks {
                method,
                password,
                plugin,
                plugin_opts,
                uot,
            } => {
                let mut params = Vec::new();
                if let Some(p) = plugin {
                    if !p.is_empty() {
                        let combined = match plugin_opts {
                            Some(po) if !po.is_empty() => format!("{p};{po}"),
                            _ => p.clone(),
                        };
                        push_param(&mut params, "plugin", &combined);
                    }
                }
                if *uot {
                    params.push("uot=1".to_owned());
                }
                let q = if params.is_empty() {
                    String::new()
                } else {
                    format!("?{}", params.join("&"))
                };
                Some(format!(
                    "ss://{}:{}@{host_port}{q}#{label}",
                    percent_encode_component(method),
                    percent_encode_component(password)
                ))
            }
            NodeKind::Socks5 {
                username,
                password,
                tls,
                sni,
                allow_insecure,
            } => {
                let scheme = if *tls { "socks5+tls" } else { "socks5" };
                let auth = match (username, password) {
                    (Some(u), Some(p)) => format!(
                        "{}:{}@",
                        percent_encode_component(u),
                        percent_encode_component(p)
                    ),
                    _ => String::new(),
                };
                let mut params = Vec::new();
                if let Some(v) = sni {
                    push_param(&mut params, "sni", v);
                }
                if *allow_insecure {
                    params.push("insecure=1".to_owned());
                }
                let q = if params.is_empty() {
                    String::new()
                } else {
                    format!("?{}", params.join("&"))
                };
                Some(format!("{scheme}://{auth}{host_port}{q}#{label}"))
            }
            NodeKind::Http {
                username,
                password,
                tls,
                sni,
                allow_insecure,
            } => {
                let scheme = if *tls { "https" } else { "http" };
                let auth = match (username, password) {
                    (Some(u), Some(p)) => format!(
                        "{}:{}@",
                        percent_encode_component(u),
                        percent_encode_component(p)
                    ),
                    (Some(u), None) => format!("{}@", percent_encode_component(u)),
                    _ => String::new(),
                };
                let mut params = Vec::new();
                if let Some(v) = sni {
                    push_param(&mut params, "sni", v);
                }
                if *allow_insecure {
                    params.push("insecure=1".to_owned());
                }
                let q = if params.is_empty() {
                    String::new()
                } else {
                    format!("?{}", params.join("&"))
                };
                Some(format!("{scheme}://{auth}{host_port}{q}#{label}"))
            }
            NodeKind::WireGuard {
                secret_key,
                public_key,
                local_address,
                mtu,
                reserved,
            } => {
                let mut params = Vec::new();
                push_param(&mut params, "publickey", public_key);
                if let Some(a) = local_address {
                    push_param(&mut params, "address", a);
                }
                if let Some(m) = mtu {
                    params.push(format!("mtu={m}"));
                }
                if let Some(r) = reserved {
                    if !r.is_empty() {
                        let rs = r.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
                        push_param(&mut params, "reserved", &rs);
                    }
                }
                Some(format!(
                    "wireguard://{}@{host_port}?{}#{label}",
                    percent_encode_component(secret_key),
                    params.join("&")
                ))
            }
            NodeKind::Hysteria2 {
                password,
                sni,
                obfs,
                obfs_password,
                mport,
                up_mbps,
                down_mbps,
                pin_sha256,
                allow_insecure,
            } => {
                let mut params = Vec::new();
                if let Some(v) = sni {
                    push_param(&mut params, "sni", v);
                }
                if let Some(v) = obfs {
                    push_param(&mut params, "obfs", v);
                }
                if let Some(v) = obfs_password {
                    push_param(&mut params, "obfs-password", v);
                }
                if let Some(v) = mport {
                    push_param(&mut params, "mport", v);
                }
                if let Some(v) = up_mbps {
                    params.push(format!("upmbps={v}"));
                }
                if let Some(v) = down_mbps {
                    params.push(format!("downmbps={v}"));
                }
                if let Some(v) = pin_sha256 {
                    push_param(&mut params, "pinSHA256", v);
                }
                if *allow_insecure {
                    params.push("insecure=1".to_owned());
                }
                let q = if params.is_empty() {
                    String::new()
                } else {
                    format!("?{}", params.join("&"))
                };
                Some(format!(
                    "hysteria2://{}@{host_port}{q}#{label}",
                    percent_encode_component(password)
                ))
            }
            NodeKind::AnyTls {
                password,
                sni,
                alpn,
                fingerprint,
                allow_insecure,
                ..
            } => {
                let mut params = Vec::new();
                if let Some(v) = sni {
                    push_param(&mut params, "sni", v);
                }
                if !alpn.is_empty() {
                    push_param(&mut params, "alpn", &alpn.join(","));
                }
                if let Some(v) = fingerprint {
                    push_param(&mut params, "fp", v);
                }
                if *allow_insecure {
                    params.push("insecure=1".to_owned());
                }
                let q = if params.is_empty() {
                    String::new()
                } else {
                    format!("?{}", params.join("&"))
                };
                Some(format!(
                    "anytls://{}@{host_port}{q}#{label}",
                    percent_encode_component(password)
                ))
            }
            NodeKind::Tuic {
                uuid,
                password,
                sni,
                alpn,
                congestion_control,
                udp_relay_mode,
                zero_rtt,
                allow_insecure,
            } => {
                let mut params = Vec::new();
                if let Some(v) = sni {
                    push_param(&mut params, "sni", v);
                }
                if !alpn.is_empty() {
                    push_param(&mut params, "alpn", &alpn.join(","));
                }
                if let Some(v) = congestion_control {
                    push_param(&mut params, "congestion_control", v);
                }
                if let Some(v) = udp_relay_mode {
                    push_param(&mut params, "udp_relay_mode", v);
                }
                if *zero_rtt {
                    params.push("reduce_rtt=1".to_owned());
                }
                if *allow_insecure {
                    params.push("allow_insecure=1".to_owned());
                }
                let q = if params.is_empty() {
                    String::new()
                } else {
                    format!("?{}", params.join("&"))
                };
                let auth = if password.is_empty() {
                    percent_encode_component(uuid)
                } else {
                    format!(
                        "{}:{}",
                        percent_encode_component(uuid),
                        percent_encode_component(password)
                    )
                };
                Some(format!("tuic://{auth}@{host_port}{q}#{label}"))
            }
            NodeKind::Hysteria1 {
                auth,
                sni,
                obfs,
                up_mbps,
                down_mbps,
                alpn,
                allow_insecure,
            } => {
                let mut params = Vec::new();
                push_param(&mut params, "auth", auth);
                if let Some(v) = sni {
                    push_param(&mut params, "peer", v);
                }
                if let Some(v) = obfs {
                    push_param(&mut params, "obfsParam", v);
                }
                if let Some(v) = up_mbps {
                    params.push(format!("upmbps={v}"));
                }
                if let Some(v) = down_mbps {
                    params.push(format!("downmbps={v}"));
                }
                if !alpn.is_empty() {
                    push_param(&mut params, "alpn", &alpn.join(","));
                }
                if *allow_insecure {
                    params.push("insecure=1".to_owned());
                }
                Some(format!("hysteria://{host_port}?{}#{label}", params.join("&")))
            }
            NodeKind::Ssh {
                username,
                password,
                ..
            } => {
                let user_enc = percent_encode_component(username);
                let auth = match password {
                    Some(p) if !p.is_empty() => {
                        format!("{user_enc}:{}@", percent_encode_component(p))
                    }
                    _ => format!("{user_enc}@"),
                };
                Some(format!("ssh://{auth}{host_port}#{label}"))
            }
            NodeKind::ShadowTls {
                version,
                password,
                sni,
                allow_insecure,
                ..
            } => {
                let mut params = vec![format!("version={version}")];
                if let Some(v) = sni {
                    push_param(&mut params, "sni", v);
                }
                if *allow_insecure {
                    params.push("insecure=1".to_owned());
                }
                Some(format!(
                    "shadowtls://{}@{host_port}?{}#{label}",
                    percent_encode_component(password),
                    params.join("&")
                ))
            }
            NodeKind::Masque { .. } => None,
        }
    }
}

pub(crate) fn encode_base64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_node_uri;

    #[test]
    fn share_uri_percent_encodes_reserved_delimiters_for_roundtrip() {
        let trojan = NodeProfile {
            id: "t-1".to_owned(),
            name: "HK node 1".to_owned(),
            host: "203.0.113.10".to_owned(),
            port: 443,
            source_id: None,
            dialer_proxy_id: None,
            kind: NodeKind::Trojan {
                password: "p@ss:word?x#y&z%1 ".to_owned(),
                sni: Some("edge.example.com".to_owned()),
                alpn: vec![],
                network: Some("ws".to_owned()),
                ws_path: Some("/ws?foo=bar&baz=1".to_owned()),
                ws_host: None,
                grpc_service_name: None,
                grpc_multi_mode: false,
                fingerprint: None,
                allow_insecure: false,
            },
        };
        let uri = trojan.to_share_uri().unwrap();
        let parsed = parse_node_uri(&uri).unwrap();
        assert_eq!(parsed.name, "HK node 1");
        match parsed.kind {
            NodeKind::Trojan {
                password, ws_path, ..
            } => {
                assert_eq!(password, "p@ss:word?x#y&z%1 ");
                assert_eq!(ws_path.as_deref(), Some("/ws?foo=bar&baz=1"));
            }
            other => panic!("unexpected kind: {other:?}"),
        }
    }
}
