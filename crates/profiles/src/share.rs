use serde_json::json;

use crate::parser::{NodeKind, NodeProfile};
use crate::format_host_port;

impl NodeProfile {
    /// Generates a standard shareable URI across all supported protocols.
    pub fn to_share_uri(&self) -> Option<String> {
        let label = self.name.replace('#', "").replace(' ', "%20");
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
                        params.push(format!("encryption={enc}"));
                    }
                }
                if let Some(n) = network { params.push(format!("type={n}")); }
                if let Some(s) = security { params.push(format!("security={s}")); }
                if let Some(v) = sni { params.push(format!("sni={v}")); }
                if !alpn.is_empty() { params.push(format!("alpn={}", alpn.join(","))); }
                if let Some(v) = flow { params.push(format!("flow={v}")); }
                if let Some(v) = xhttp_mode { params.push(format!("mode={v}")); }
                if *grpc_multi_mode { params.push("mode=multi".to_owned()); }
                if let Some(v) = public_key { params.push(format!("pbk={v}")); }
                if let Some(v) = short_id { params.push(format!("sid={v}")); }
                if let Some(v) = fingerprint { params.push(format!("fp={v}")); }
                if let Some(v) = spider_x { params.push(format!("spx={v}")); }
                if let Some(v) = ws_path { params.push(format!("path={v}")); }
                if let Some(v) = ws_host { params.push(format!("host={v}")); }
                if let Some(v) = grpc_service_name { params.push(format!("serviceName={v}")); }
                if *allow_insecure { params.push("allowInsecure=1".to_owned()); }
                let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
                Some(format!("vless://{uuid}@{host_port}{q}#{label}"))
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
                if let Some(v) = sni { obj["sni"] = json!(v); }
                if !alpn.is_empty() { obj["alpn"] = json!(alpn.join(",")); }
                if let Some(v) = ws_path { obj["path"] = json!(v); }
                if let Some(v) = ws_host { obj["host"] = json!(v); }
                if let Some(v) = grpc_service_name { obj["path"] = json!(v); }
                if let Some(v) = fingerprint { obj["fp"] = json!(v); }
                if *allow_insecure { obj["skip-cert-verify"] = json!(true); }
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
                if let Some(n) = network { params.push(format!("type={n}")); }
                if let Some(v) = sni { params.push(format!("sni={v}")); }
                if !alpn.is_empty() { params.push(format!("alpn={}", alpn.join(","))); }
                if let Some(v) = ws_path { params.push(format!("path={v}")); }
                if let Some(v) = ws_host { params.push(format!("host={v}")); }
                if let Some(v) = grpc_service_name { params.push(format!("serviceName={v}")); }
                if let Some(v) = fingerprint { params.push(format!("fp={v}")); }
                if *allow_insecure { params.push("allowInsecure=1".to_owned()); }
                let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
                Some(format!("trojan://{password}@{host_port}{q}#{label}"))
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
                        params.push(format!("plugin={combined}"));
                    }
                }
                if *uot {
                    params.push("uot=1".to_owned());
                }
                let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
                Some(format!("ss://{method}:{password}@{host_port}{q}#{label}"))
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
                    (Some(u), Some(p)) => format!("{u}:{p}@"),
                    _ => String::new(),
                };
                let mut params = Vec::new();
                if let Some(v) = sni { params.push(format!("sni={v}")); }
                if *allow_insecure { params.push("insecure=1".to_owned()); }
                let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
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
                    (Some(u), Some(p)) => format!("{u}:{p}@"),
                    _ => String::new(),
                };
                let mut params = Vec::new();
                if let Some(v) = sni { params.push(format!("sni={v}")); }
                if *allow_insecure { params.push("insecure=1".to_owned()); }
                let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
                Some(format!("{scheme}://{auth}{host_port}{q}#{label}"))
            }
            NodeKind::WireGuard {
                secret_key,
                public_key,
                local_address,
                mtu,
                reserved,
            } => {
                let mut params = vec![format!("publickey={public_key}")];
                if let Some(a) = local_address { params.push(format!("address={a}")); }
                if let Some(m) = mtu { params.push(format!("mtu={m}")); }
                if let Some(r) = reserved {
                    if !r.is_empty() {
                        let rs = r.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
                        params.push(format!("reserved={rs}"));
                    }
                }
                Some(format!("wireguard://{secret_key}@{host_port}?{}#{label}", params.join("&")))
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
                if let Some(v) = sni { params.push(format!("sni={v}")); }
                if let Some(v) = obfs { params.push(format!("obfs={v}")); }
                if let Some(v) = obfs_password { params.push(format!("obfs-password={v}")); }
                if let Some(v) = mport { params.push(format!("mport={v}")); }
                if let Some(v) = up_mbps { params.push(format!("upmbps={v}")); }
                if let Some(v) = down_mbps { params.push(format!("downmbps={v}")); }
                if let Some(v) = pin_sha256 { params.push(format!("pinSHA256={v}")); }
                if *allow_insecure { params.push("insecure=1".to_owned()); }
                let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
                Some(format!("hysteria2://{password}@{host_port}{q}#{label}"))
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
                if let Some(v) = sni { params.push(format!("sni={v}")); }
                if !alpn.is_empty() { params.push(format!("alpn={}", alpn.join(","))); }
                if let Some(v) = fingerprint { params.push(format!("fp={v}")); }
                if *allow_insecure { params.push("insecure=1".to_owned()); }
                let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
                Some(format!("anytls://{password}@{host_port}{q}#{label}"))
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
                if let Some(v) = sni { params.push(format!("sni={v}")); }
                if !alpn.is_empty() { params.push(format!("alpn={}", alpn.join(","))); }
                if let Some(v) = congestion_control { params.push(format!("congestion_control={v}")); }
                if let Some(v) = udp_relay_mode { params.push(format!("udp_relay_mode={v}")); }
                if *zero_rtt { params.push("reduce_rtt=1".to_owned()); }
                if *allow_insecure { params.push("allow_insecure=1".to_owned()); }
                let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
                let auth = if password.is_empty() { uuid.clone() } else { format!("{uuid}:{password}") };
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
                let mut params = vec![format!("auth={auth}")];
                if let Some(v) = sni { params.push(format!("peer={v}")); }
                if let Some(v) = obfs { params.push(format!("obfsParam={v}")); }
                if let Some(v) = up_mbps { params.push(format!("upmbps={v}")); }
                if let Some(v) = down_mbps { params.push(format!("downmbps={v}")); }
                if !alpn.is_empty() { params.push(format!("alpn={}", alpn.join(","))); }
                if *allow_insecure { params.push("insecure=1".to_owned()); }
                Some(format!("hysteria://{host_port}?{}#{label}", params.join("&")))
            }
            NodeKind::Ssh { username, password, .. } => {
                let auth = match password {
                    Some(p) if !p.is_empty() => format!("{username}:{p}@"),
                    _ => format!("{username}@"),
                };
                Some(format!("ssh://{auth}{host_port}#{label}"))
            }
            NodeKind::ShadowTls { version, password, sni, allow_insecure, .. } => {
                let mut params = vec![format!("version={version}")];
                if let Some(v) = sni { params.push(format!("sni={v}")); }
                if *allow_insecure { params.push("insecure=1".to_owned()); }
                Some(format!("shadowtls://{password}@{host_port}?{}#{label}", params.join("&")))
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
