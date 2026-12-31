use std::io::{self, ErrorKind};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum NodeKind {
    Socks5 {
        username: Option<String>,
        password: Option<String>,
        #[serde(default)]
        tls: bool,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        allow_insecure: bool,
    },
    Vless {
        uuid: String,
        flow: Option<String>,
        security: Option<String>,
        sni: Option<String>,
        network: Option<String>,
        #[serde(default)]
        encryption: Option<String>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        xhttp_mode: Option<String>,
        #[serde(default)]
        grpc_multi_mode: bool,
        #[serde(default)]
        public_key: Option<String>,
        #[serde(default)]
        short_id: Option<String>,
        #[serde(default)]
        fingerprint: Option<String>,
        #[serde(default)]
        spider_x: Option<String>,
        #[serde(default)]
        ws_path: Option<String>,
        #[serde(default)]
        ws_host: Option<String>,
        #[serde(default)]
        grpc_service_name: Option<String>,
        #[serde(default)]
        allow_insecure: bool,
    },
    Vmess {
        uuid: String,
        #[serde(default)]
        alter_id: u16,
        #[serde(default)]
        cipher: Option<String>,
        #[serde(default)]
        security: Option<String>,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        grpc_multi_mode: bool,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        ws_path: Option<String>,
        #[serde(default)]
        ws_host: Option<String>,
        #[serde(default)]
        grpc_service_name: Option<String>,
        #[serde(default)]
        fingerprint: Option<String>,
        #[serde(default)]
        allow_insecure: bool,
    },
    Trojan {
        password: String,
        sni: Option<String>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        grpc_multi_mode: bool,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        ws_path: Option<String>,
        #[serde(default)]
        ws_host: Option<String>,
        #[serde(default)]
        grpc_service_name: Option<String>,
        #[serde(default)]
        fingerprint: Option<String>,
        #[serde(default)]
        allow_insecure: bool,
    },
    Shadowsocks {
        method: String,
        password: String,
        #[serde(default)]
        plugin: Option<String>,
        #[serde(default)]
        plugin_opts: Option<String>,
        #[serde(default)]
        uot: bool,
    },
    Http {
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        tls: bool,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        allow_insecure: bool,
    },
    WireGuard {
        secret_key: String,
        public_key: String,
        #[serde(default)]
        local_address: Option<String>,
        #[serde(default)]
        mtu: Option<u16>,
        #[serde(default)]
        reserved: Option<Vec<u8>>,
    },
    Hysteria2 {
        password: String,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        obfs: Option<String>,
        #[serde(default)]
        obfs_password: Option<String>,
        #[serde(default)]
        mport: Option<String>,
        #[serde(default)]
        up_mbps: Option<u32>,
        #[serde(default)]
        down_mbps: Option<u32>,
        #[serde(default)]
        pin_sha256: Option<String>,
        #[serde(default)]
        allow_insecure: bool,
    },
    AnyTls {
        password: String,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        fingerprint: Option<String>,
        #[serde(default)]
        allow_insecure: bool,
        #[serde(default)]
        idle_session_check_interval: Option<String>,
        #[serde(default)]
        idle_session_timeout: Option<String>,
        #[serde(default)]
        min_idle_session: Option<u32>,
    },
    Tuic {
        uuid: String,
        #[serde(default)]
        password: String,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        congestion_control: Option<String>,
        #[serde(default)]
        udp_relay_mode: Option<String>,
        #[serde(default)]
        zero_rtt: bool,
        #[serde(default)]
        allow_insecure: bool,
    },
    ShadowTls {
        #[serde(default = "default_shadowtls_version")]
        version: u8,
        password: String,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        fingerprint: Option<String>,
        #[serde(default)]
        allow_insecure: bool,
        #[serde(default)]
        inner_method: Option<String>,
        #[serde(default)]
        inner_password: Option<String>,
    },
    Hysteria1 {
        auth: String,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        obfs: Option<String>,
        #[serde(default)]
        up_mbps: Option<u32>,
        #[serde(default)]
        down_mbps: Option<u32>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        allow_insecure: bool,
    },
    Ssh {
        username: String,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        private_key: Option<String>,
        #[serde(default)]
        private_key_passphrase: Option<String>,
        #[serde(default)]
        host_key: Vec<String>,
    },
    Masque {
        private_key: String,
        public_key: String,
        #[serde(default)]
        local_address: Option<String>,
        #[serde(default)]
        mtu: Option<u16>,
        #[serde(default)]
        sni: Option<String>,
    },
}

const fn default_shadowtls_version() -> u8 {
    3
}

impl NodeKind {
    /// Returns true if Netd can currently render configs to connect via this protocol.
    pub fn is_render_supported(&self) -> bool {
        !matches!(self, NodeKind::Masque { .. })
    }

    /// Returns true if this protocol requires the optional `sing-box` full-protocol extension engine.
    pub fn requires_singbox(&self) -> bool {
        match self {
            NodeKind::AnyTls { .. }
            | NodeKind::Tuic { .. }
            | NodeKind::ShadowTls { .. }
            | NodeKind::Hysteria1 { .. }
            | NodeKind::Ssh { .. } => true,
            NodeKind::Shadowsocks { plugin, uot, .. } => {
                plugin.as_deref().is_some_and(|p| !p.trim().is_empty()) || *uot
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct NodeProfile {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub source_id: Option<String>,
    /// Optional ID (or name) of a relay/front-hop proxy node for chained proxy (`dialerProxy` / `detour`).
    #[serde(default)]
    pub dialer_proxy_id: Option<String>,
    #[serde(flatten)]
    pub kind: NodeKind,
}

impl NodeProfile {
    /// Returns true if this node's protocol can currently be rendered and connected.
    pub fn is_render_supported(&self) -> bool {
        self.kind.is_render_supported()
    }
}

/// Parses either a newline-separated list of proxy URIs or a Base64-encoded
/// subscription payload into structured `NodeProfile` entries.
pub fn parse_subscription_with_report(input: &str) -> io::Result<(Vec<NodeProfile>, Vec<String>)> {
    let trimmed = input.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidInput, "subscription text is empty"));
    }
    let mut skipped = Vec::new();
    let mut nodes = Vec::new();
    if looks_like_json_or_jsonc(trimmed) {
        let (json_nodes, json_skipped) = parse_json_subscription_with_report(trimmed);
        nodes.extend(json_nodes);
        skipped.extend(json_skipped);
    }
    if nodes.is_empty() && trimmed.contains("[Interface]") && trimmed.contains("[Peer]") {
        if let Some(wg_node) = parse_wireguard_conf(trimmed) {
            nodes.push(wg_node);
        }
    }
    if nodes.is_empty() && trimmed.contains("[Proxy]") {
        let (surge_nodes, surge_skipped) = parse_surge_proxy_section(trimmed);
        nodes.extend(surge_nodes);
        skipped.extend(surge_skipped);
    }
    if nodes.is_empty() && (trimmed.contains("proxies:") || trimmed.contains("\"proxies\"")) {
        let (yaml_nodes, yaml_skipped) = parse_clash_yaml_proxies_with_report(trimmed);
        nodes.extend(yaml_nodes);
        skipped.extend(yaml_skipped);
    }
    if nodes.is_empty() {
        let decoded_raw = decode_base64_utf8(trimmed).unwrap_or_else(|_| trimmed.to_owned());
        let decoded = decoded_raw.trim_start_matches('\u{feff}').trim();
        if looks_like_json_or_jsonc(decoded) {
            let (json_nodes, json_skipped) = parse_json_subscription_with_report(decoded);
            nodes.extend(json_nodes);
            skipped.extend(json_skipped);
        }
        if nodes.is_empty() && decoded.contains("[Interface]") && decoded.contains("[Peer]") {
            if let Some(wg_node) = parse_wireguard_conf(decoded) {
                nodes.push(wg_node);
            }
        }
        if nodes.is_empty() && decoded.contains("[Proxy]") {
            let (surge_nodes, surge_skipped) = parse_surge_proxy_section(decoded);
            nodes.extend(surge_nodes);
            skipped.extend(surge_skipped);
        }
        if nodes.is_empty() && (decoded.contains("proxies:") || decoded.contains("\"proxies\"")) {
            let (yaml_nodes, yaml_skipped) = parse_clash_yaml_proxies_with_report(decoded);
            nodes.extend(yaml_nodes);
            skipped.extend(yaml_skipped);
        }
        if nodes.is_empty() {
            for line in decoded.lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') {
                    continue;
                }
                if let Err(err) = parse_node_uri(l).map(|n| nodes.push(n)) {
                    if err.kind() == ErrorKind::Unsupported {
                        if let Some((scheme, _)) = l.split_once("://") {
                            let s = scheme.to_ascii_lowercase();
                            if is_valid_uri_scheme(&s)
                                && !matches!(s.as_str(), "http" | "https")
                                && !skipped.iter().any(|x| x == &s)
                            {
                                skipped.push(s);
                            }
                        }
                    }
                }
            }
        }
    }
    skipped.sort();
    skipped.dedup();
    if nodes.is_empty() {
        let lower_head = trimmed.chars().take(256).collect::<String>().to_ascii_lowercase();
        let msg = if !skipped.is_empty() {
            format!("未找到可用代理节点（检测到暂不支持协议：{}）", skipped.join(", "))
        } else if lower_head.starts_with("<!doctype") || lower_head.starts_with("<html") || lower_head.contains("<head>") {
            "订阅链接返回了网页内容而非节点列表（可能链接已过期、被防火墙拦截或需要登录验证）".to_owned()
        } else if let Some(api_err) = extract_json_error_hint(trimmed) {
            format!("订阅返回了错误响应（{api_err}），未包含可用节点")
        } else {
            "未识别到可导入的代理节点（支持 Clash YAML/JSON / Sing-box / Xray JSON / SIP008 / Surge / WireGuard / Base64 / 节点 URI）".to_owned()
        };
        return Err(io::Error::new(ErrorKind::InvalidData, msg));
    }
    Ok((nodes, skipped))
}

fn is_valid_uri_scheme(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && s.len() <= 32
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn extract_json_error_hint(text: &str) -> Option<String> {
    if !text.starts_with('{') {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(text).ok()?;
    for key in ["message", "msg", "error", "detail"] {
        if let Some(s) = val.get(key).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
            let clean: String = s.chars().take(80).collect();
            return Some(clean);
        }
    }
    None
}

pub fn parse_subscription_text(input: &str) -> io::Result<Vec<NodeProfile>> {
    if input.trim_start_matches('\u{feff}').trim().is_empty() {
        return Ok(Vec::new());
    }
    parse_subscription_with_report(input).map(|(nodes, _)| nodes)
}

fn parse_alpn_list(raw: Option<&String>) -> Vec<String> {
    raw.map(|s| {
        s.trim_matches(|c| c == '[' || c == ']')
            .split(',')
            .map(|p| p.trim().trim_matches(|c| c == '"' || c == '\'').to_owned())
            .filter(|p| !p.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

fn parse_mbps(raw: Option<&String>) -> Option<u32> {
    let s = raw?.trim();
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok().filter(|&v| v > 0)
}

pub fn parse_node_uri(uri: &str) -> io::Result<NodeProfile> {
    let uri = uri.trim();
    let (scheme, rest) = uri
        .split_once("://")
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "missing URI scheme"))?;
    let (body, fragment) = match rest.split_once('#') {
        Some((b, f)) => (b, percent_decode(f)),
        None => (rest, String::new()),
    };

    match scheme.to_ascii_lowercase().as_str() {
        "socks" | "socks5" => parse_socks5(body, fragment, false),
        "socks5+tls" | "socks5s" | "socks5-tls" => parse_socks5(body, fragment, true),
        "vless" => parse_vless(body, fragment),
        "vmess" => parse_vmess(body, fragment),
        "trojan" => parse_trojan(body, fragment),
        "ss" => parse_shadowsocks(body, fragment),
        "http" => parse_http(body, fragment, false),
        "https" => parse_http(body, fragment, true),
        "hysteria2" | "hy2" => parse_hysteria2(body, fragment),
        "hysteria" | "hy" => parse_hysteria1(body, fragment),
        "anytls" => parse_anytls(body, fragment),
        "tuic" => parse_tuic(body, fragment),
        "ssh" => parse_ssh_uri(body, fragment),
        "shadowtls" => parse_shadowtls_uri(body, fragment),
        "wireguard" | "wg" => parse_wireguard_uri(body, fragment),
        _ => Err(io::Error::new(
            ErrorKind::Unsupported,
            format!("unsupported proxy scheme: {scheme}"),
        )),
    }
}

fn parse_hysteria2(body: &str, fragment: String) -> io::Result<NodeProfile> {
    let (authority_and_path, query) = match body.split_once('?') {
        Some((a, q)) => (a, q),
        None => (body, ""),
    };
    let authority = authority_and_path.split('/').next().unwrap_or(authority_and_path);
    let (password_raw, host_port) = authority
        .rsplit_once('@')
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "Hysteria2 URI missing password"))?;
    let (host, port) = split_host_port(host_port).or_else(|_| {
        let bare = host_port.trim().trim_matches(|c| c == '[' || c == ']');
        if bare.is_empty() {
            Err(io::Error::new(ErrorKind::InvalidData, "Hysteria2 URI missing host"))
        } else {
            Ok((bare.to_owned(), 443u16))
        }
    })?;
    let params = parse_query_params(query);
    let name = if fragment.is_empty() { format!("HY2 {host}:{port}") } else { fragment };
    let password = percent_decode(password_raw);
    if password.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidData, "Hysteria2 password is empty"));
    }
    let sni = params.get("sni").cloned().filter(|s| !s.is_empty());
    let obfs = params.get("obfs").cloned().filter(|s| !s.is_empty());
    let obfs_password = params.get("obfs-password").cloned().filter(|s| !s.is_empty());
    let mport = params
        .get("mport")
        .or_else(|| params.get("ports"))
        .cloned()
        .filter(|s| !s.is_empty());
    let up_mbps = parse_mbps(params.get("upmbps").or_else(|| params.get("up")));
    let down_mbps = parse_mbps(params.get("downmbps").or_else(|| params.get("down")));
    let pin_sha256 = params.get("pinsha256").cloned().filter(|s| !s.is_empty());
    let allow_insecure = params
        .get("insecure")
        .or_else(|| params.get("allowinsecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    Ok(NodeProfile {
        id: make_id_unique("hysteria2", &host, port, &format!("{name}|{password}")),
        name,
        host,
        port,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::Hysteria2 {
            password,
            sni,
            obfs,
            obfs_password,
            mport,
            up_mbps,
            down_mbps,
            pin_sha256,
            allow_insecure,
        },
    })
}

fn parse_hysteria1(body: &str, fragment: String) -> io::Result<NodeProfile> {
    let (authority_and_path, query) = split_query(body);
    let host_port = authority_and_path.split('/').next().unwrap_or(authority_and_path);
    let (host, port) = split_host_port(host_port)?;
    let params = parse_query_params(query);
    let auth = params
        .get("auth")
        .cloned()
        .unwrap_or_default();
    let name = if fragment.is_empty() { format!("HY1 {host}:{port}") } else { fragment };
    Ok(NodeProfile {
        id: make_id_unique("hysteria1", &host, port, &format!("{name}|{auth}")),
        name,
        host,
        port,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::Hysteria1 {
            auth,
            sni: params.get("peer").or_else(|| params.get("sni")).cloned().filter(|s| !s.is_empty()),
            obfs: params.get("obfsparam").or_else(|| params.get("obfs")).cloned().filter(|s| !s.is_empty()),
            up_mbps: parse_mbps(params.get("upmbps").or_else(|| params.get("up"))),
            down_mbps: parse_mbps(params.get("downmbps").or_else(|| params.get("down"))),
            alpn: parse_alpn_list(params.get("alpn")),
            allow_insecure: is_truthy(params.get("insecure").or_else(|| params.get("allowinsecure"))),
        },
    })
}

fn parse_anytls(body: &str, fragment: String) -> io::Result<NodeProfile> {
    let (main, query) = split_query(body);
    let authority = main.split('/').next().unwrap_or(main);
    let (pw_raw, host_port) = authority
        .rsplit_once('@')
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "AnyTLS URI missing password@host"))?;
    let password = percent_decode(pw_raw);
    if password.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidData, "AnyTLS password is empty"));
    }
    let (host, port) = split_host_port(host_port).or_else(|_| {
        let bare = host_port.trim().trim_matches(|c| c == '[' || c == ']');
        if bare.is_empty() {
            Err(io::Error::new(ErrorKind::InvalidData, "AnyTLS missing host"))
        } else {
            Ok((bare.to_owned(), 443u16))
        }
    })?;
    let params = parse_query_params(query);
    let name = if fragment.is_empty() { format!("AnyTLS {host}:{port}") } else { fragment };
    Ok(NodeProfile {
        id: make_id_unique("anytls", &host, port, &format!("{name}|{password}")),
        name,
        host,
        port,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::AnyTls {
            password,
            sni: params.get("sni").or_else(|| params.get("peer")).cloned().filter(|s| !s.is_empty()),
            alpn: parse_alpn_list(params.get("alpn")),
            fingerprint: params.get("fp").or_else(|| params.get("fingerprint")).cloned().filter(|s| !s.is_empty()),
            allow_insecure: is_truthy(params.get("insecure").or_else(|| params.get("allowinsecure"))),
            idle_session_check_interval: params.get("idle_session_check_interval").cloned(),
            idle_session_timeout: params.get("idle_session_timeout").cloned(),
            min_idle_session: params.get("min_idle_session").and_then(|v| v.parse().ok()),
        },
    })
}

fn parse_tuic(body: &str, fragment: String) -> io::Result<NodeProfile> {
    let (main, query) = split_query(body);
    let authority = main.split('/').next().unwrap_or(main);
    let (userinfo, host_port) = authority
        .rsplit_once('@')
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "TUIC URI missing uuid:password@host"))?;
    let (uuid_raw, pass_raw) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    let uuid = percent_decode(uuid_raw);
    let password = percent_decode(pass_raw);
    if uuid.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidData, "TUIC uuid is empty"));
    }
    let (host, port) = split_host_port(host_port)?;
    let params = parse_query_params(query);
    let name = if fragment.is_empty() { format!("TUIC {host}:{port}") } else { fragment };
    Ok(NodeProfile {
        id: make_id_unique("tuic", &host, port, &format!("{name}|{uuid}")),
        name,
        host,
        port,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::Tuic {
            uuid,
            password,
            sni: params.get("sni").cloned().filter(|s| !s.is_empty()),
            alpn: parse_alpn_list(params.get("alpn")),
            congestion_control: params.get("congestion_control").cloned().filter(|s| !s.is_empty()),
            udp_relay_mode: params.get("udp_relay_mode").cloned().filter(|s| !s.is_empty()),
            zero_rtt: is_truthy(params.get("reduce_rtt").or_else(|| params.get("zero_rtt_handshake"))),
            allow_insecure: is_truthy(params.get("allow_insecure").or_else(|| params.get("insecure")).or_else(|| params.get("allowinsecure"))),
        },
    })
}

fn parse_ssh_uri(body: &str, fragment: String) -> io::Result<NodeProfile> {
    let (main, query) = split_query(body);
    let authority = main.split('/').next().unwrap_or(main);
    let (userinfo, host_port) = authority
        .rsplit_once('@')
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "SSH URI missing user@host"))?;
    let (user_raw, pass_opt) = match userinfo.split_once(':') {
        Some((u, p)) => (u, Some(percent_decode(p))),
        None => (userinfo, None),
    };
    let username = percent_decode(user_raw);
    let (host, port) = split_host_port(host_port).or_else(|_| {
        let bare = host_port.trim().trim_matches(|c| c == '[' || c == ']');
        if bare.is_empty() {
            Err(io::Error::new(ErrorKind::InvalidData, "SSH missing host"))
        } else {
            Ok((bare.to_owned(), 22u16))
        }
    })?;
    let params = parse_query_params(query);
    let name = if fragment.is_empty() { format!("SSH {host}:{port}") } else { fragment };
    Ok(NodeProfile {
        id: make_id_unique("ssh", &host, port, &format!("{name}|{username}")),
        name,
        host,
        port,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::Ssh {
            username,
            password: pass_opt.filter(|s| !s.is_empty()),
            private_key: params.get("private_key").or_else(|| params.get("pk")).cloned(),
            private_key_passphrase: params.get("passphrase").cloned(),
            host_key: parse_alpn_list(params.get("host_key")),
        },
    })
}

fn parse_shadowtls_uri(body: &str, fragment: String) -> io::Result<NodeProfile> {
    let (main, query) = split_query(body);
    let authority = main.split('/').next().unwrap_or(main);
    let (pw_raw, host_port) = authority
        .rsplit_once('@')
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "ShadowTLS URI missing password@host"))?;
    let password = percent_decode(pw_raw);
    let (host, port) = split_host_port(host_port)?;
    let params = parse_query_params(query);
    let version = params
        .get("version")
        .and_then(|v| v.parse::<u8>().ok())
        .filter(|&v| (1..=3).contains(&v))
        .unwrap_or(3);
    let name = if fragment.is_empty() { format!("ShadowTLS {host}:{port}") } else { fragment };
    Ok(NodeProfile {
        id: make_id_unique("shadowtls", &host, port, &format!("{name}|{password}")),
        name,
        host,
        port,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::ShadowTls {
            version,
            password,
            sni: params.get("sni").or_else(|| params.get("host")).cloned().filter(|s| !s.is_empty()),
            fingerprint: params.get("fp").cloned(),
            allow_insecure: is_truthy(params.get("insecure").or_else(|| params.get("allowinsecure"))),
            inner_method: params.get("method").cloned(),
            inner_password: params.get("ss_password").cloned(),
        },
    })
}

fn parse_wireguard_uri(body: &str, fragment: String) -> io::Result<NodeProfile> {
    let (before_q, query) = body.split_once('?').unwrap_or((body, ""));
    let (priv_raw, host_port) = before_q.rsplit_once('@').ok_or_else(|| {
        io::Error::new(ErrorKind::InvalidInput, "wireguard URI missing private key")
    })?;
    let (host, port) = split_host_port(host_port)?;
    let q = parse_query_params(query);
    let private_key = percent_decode(priv_raw);
    let public_key = q
        .get("publickey")
        .or_else(|| q.get("public_key"))
        .or_else(|| q.get("peer_public_key"))
        .cloned()
        .unwrap_or_default();
    if private_key.is_empty() || public_key.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "wireguard URI missing privateKey or publicKey",
        ));
    }
    let address = q
        .get("address")
        .or_else(|| q.get("ip"))
        .cloned()
        .unwrap_or_else(|| "10.0.0.2/32".to_owned());
    let mtu = q.get("mtu").and_then(|s| s.parse::<u16>().ok());
    let reserved = q.get("reserved").map(|r| {
        r.split(',')
            .filter_map(|n| n.trim().parse::<u8>().ok())
            .collect::<Vec<u8>>()
    });
    let name = if fragment.is_empty() {
        format!("WG-{host}:{port}")
    } else {
        fragment
    };
    Ok(NodeProfile {
        id: make_id_unique("wg", &host, port, &name),
        name,
        host,
        port,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::WireGuard {
            secret_key: private_key,
            public_key,
            local_address: Some(address),
            mtu,
            reserved,
        },
    })
}

fn parse_wireguard_conf(text: &str) -> Option<NodeProfile> {
    let mut section = "";
    let mut private_key = String::new();
    let mut public_key = String::new();
    let mut address = String::from("10.0.0.2/32");
    let mut endpoint = String::new();
    let mut mtu: Option<u16> = None;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = &line[1..line.len() - 1];
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if section.eq_ignore_ascii_case("Interface") {
                match key.as_str() {
                    "privatekey" => private_key = val.to_owned(),
                    "address" => {
                        if let Some(first) = val.split(',').next() {
                            address = first.trim().to_owned();
                        }
                    }
                    "mtu" => mtu = val.parse::<u16>().ok(),
                    _ => {}
                }
            } else if section.eq_ignore_ascii_case("Peer") {
                match key.as_str() {
                    "publickey" => public_key = val.to_owned(),
                    "endpoint" => endpoint = val.to_owned(),
                    _ => {}
                }
            }
        }
    }
    if private_key.is_empty() || public_key.is_empty() || endpoint.is_empty() {
        return None;
    }
    let (host, port) = split_host_port(&endpoint).ok()?;
    let name = format!("WireGuard-{host}");
    Some(NodeProfile {
        id: make_id_unique("wg", &host, port, &name),
        name,
        host,
        port,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::WireGuard {
            secret_key: private_key,
            public_key,
            local_address: Some(address),
            mtu,
            reserved: None,
        },
    })
}

fn looks_like_json_or_jsonc(s: &str) -> bool {
    s.starts_with('{') || s.starts_with('[') || s.starts_with("//") || s.starts_with("/*")
}

fn strip_jsonc_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_str = false;
    let mut esc = false;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_str {
            let c = input[i..].chars().next().unwrap();
            no_comments.push(c);
            if esc {
                esc = false;
            } else if ch == b'\\' {
                esc = true;
            } else if ch == b'"' {
                in_str = false;
            }
            i += c.len_utf8();
            continue;
        }
        if ch == b'"' {
            in_str = true;
            no_comments.push('"');
            i += 1;
            continue;
        }
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        let c = input[i..].chars().next().unwrap();
        no_comments.push(c);
        i += c.len_utf8();
    }

    // Strip trailing commas before `}` or `]` outside string literals.
    let nb = no_comments.as_bytes();
    let mut out = String::with_capacity(no_comments.len());
    let mut j = 0;
    in_str = false;
    esc = false;
    while j < nb.len() {
        let ch = nb[j];
        if in_str {
            let c = no_comments[j..].chars().next().unwrap();
            out.push(c);
            if esc {
                esc = false;
            } else if ch == b'\\' {
                esc = true;
            } else if ch == b'"' {
                in_str = false;
            }
            j += c.len_utf8();
            continue;
        }
        if ch == b'"' {
            in_str = true;
            out.push('"');
            j += 1;
            continue;
        }
        if ch == b',' {
            let mut k = j + 1;
            while k < nb.len() && nb[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < nb.len() && (nb[k] == b'}' || nb[k] == b']') {
                j += 1;
                continue;
            }
        }
        let c = no_comments[j..].chars().next().unwrap();
        out.push(c);
        j += c.len_utf8();
    }
    out
}

fn json_u16(val: Option<&serde_json::Value>) -> u16 {
    match val {
        Some(serde_json::Value::Number(n)) => n.as_u64().and_then(|x| u16::try_from(x).ok()).unwrap_or(0),
        Some(serde_json::Value::String(s)) => s.trim().parse::<u16>().unwrap_or(0),
        _ => 0,
    }
}

fn first_port_from_mport(raw: &str) -> u16 {
    for part in raw.split(',') {
        let token = part.trim();
        let head = token.split(['-', ':']).next().unwrap_or("").trim();
        if let Ok(p) = head.parse::<u16>()
            && p > 0
        {
            return p;
        }
    }
    0
}

fn parse_xray_json_outbound(
    o: &serde_json::Value,
    fallback_name: Option<&str>,
    nodes: &mut Vec<NodeProfile>,
    skipped: &mut Vec<String>,
) -> bool {
    let Some(proto_raw) = o.get("protocol").and_then(|v| v.as_str()) else {
        return false;
    };
    let proto = proto_raw.trim().to_ascii_lowercase();
    if matches!(proto.as_str(), "freedom" | "blackhole" | "dns" | "direct" | "block" | "") {
        return true;
    }
    let tag = o
        .get("tag")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("proxy"));
    let settings = o.get("settings");
    let stream = o.get("streamSettings");
    let network = stream
        .and_then(|s| s.get("network"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let security = stream
        .and_then(|s| s.get("security"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
        .map(|s| s.to_ascii_lowercase());
    let tls_obj = stream.and_then(|s| s.get("tlsSettings"));
    let reality_obj = stream.and_then(|s| s.get("realitySettings"));
    let sec_obj = reality_obj.or(tls_obj);
    let sni = sec_obj
        .and_then(|t| t.get("serverName"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let fingerprint = sec_obj
        .and_then(|t| t.get("fingerprint"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let alpn: Vec<String> = tls_obj
        .and_then(|t| t.get("alpn"))
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    let allow_insecure = tls_obj
        .and_then(|t| t.get("allowInsecure"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let public_key = reality_obj
        .and_then(|r| r.get("publicKey"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let short_id = reality_obj
        .and_then(|r| r.get("shortId"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let spider_x = reality_obj
        .and_then(|r| r.get("spiderX"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let ws = stream.and_then(|s| s.get("wsSettings"));
    let hu = stream.and_then(|s| s.get("httpupgradeSettings"));
    let xh = stream.and_then(|s| s.get("xhttpSettings"));
    let h2 = stream.and_then(|s| s.get("httpSettings"));
    let ws_path = ws
        .or(hu)
        .or(xh)
        .or(h2)
        .and_then(|t| t.get("path"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let ws_host = ws
        .and_then(|t| t.get("headers").and_then(|h| h.get("Host")).or_else(|| t.get("host")))
        .or_else(|| hu.and_then(|t| t.get("host")))
        .or_else(|| xh.and_then(|t| t.get("host")))
        .and_then(|v| v.as_str())
        .or_else(|| {
            h2.and_then(|t| t.get("host"))
                .and_then(|v| v.as_array().and_then(|a| a.first()).and_then(|x| x.as_str()))
        })
        .map(str::to_owned);
    let xhttp_mode = xh
        .and_then(|t| t.get("mode"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let grpc = stream.and_then(|s| s.get("grpcSettings"));
    let grpc_service_name = grpc
        .and_then(|g| g.get("serviceName"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let grpc_multi_mode = grpc
        .and_then(|g| g.get("multiMode"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let dialer_proxy_id = stream
        .and_then(|s| s.get("sockopt"))
        .and_then(|so| so.get("dialerProxy"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    match proto.as_str() {
        "vless" | "vmess" => {
            if let Some(vnext) = settings.and_then(|s| s.get("vnext")).and_then(|v| v.as_array()) {
                for entry in vnext {
                    let host = entry.get("address").and_then(|v| v.as_str()).unwrap_or("").trim().to_owned();
                    let port = json_u16(entry.get("port"));
                    let user = entry.get("users").and_then(|u| u.as_array()).and_then(|a| a.first());
                    let uuid = user.and_then(|u| u.get("id")).and_then(|v| v.as_str()).unwrap_or("").trim().to_owned();
                    if host.is_empty() || port == 0 || uuid.is_empty() {
                        continue;
                    }
                    let name = fallback_name
                        .or(tag)
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("{host}:{port}"));
                    let kind = if proto == "vless" {
                        NodeKind::Vless {
                            uuid,
                            flow: user.and_then(|u| u.get("flow")).and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(str::to_owned),
                            security: security.clone(),
                            sni: sni.clone(),
                            network: network.clone(),
                            encryption: user.and_then(|u| u.get("encryption")).and_then(|v| v.as_str()).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none")).map(str::to_owned),
                            alpn: alpn.clone(),
                            xhttp_mode: xhttp_mode.clone(),
                            grpc_multi_mode,
                            public_key: public_key.clone(),
                            short_id: short_id.clone(),
                            fingerprint: fingerprint.clone(),
                            spider_x: spider_x.clone(),
                            ws_path: ws_path.clone(),
                            ws_host: ws_host.clone(),
                            grpc_service_name: grpc_service_name.clone(),
                            allow_insecure,
                        }
                    } else {
                        NodeKind::Vmess {
                            uuid,
                            alter_id: json_u16(user.and_then(|u| u.get("alterId"))),
                            cipher: user.and_then(|u| u.get("security")).and_then(|v| v.as_str()).map(str::to_owned),
                            security: security.clone(),
                            sni: sni.clone(),
                            alpn: alpn.clone(),
                            grpc_multi_mode,
                            fingerprint: fingerprint.clone(),
                            network: network.clone(),
                            ws_path: ws_path.clone(),
                            ws_host: ws_host.clone(),
                            grpc_service_name: grpc_service_name.clone(),
                            allow_insecure,
                        }
                    };
                    nodes.push(NodeProfile {
                        id: make_id_unique(&proto, &host, port, &name),
                        name,
                        host,
                        port,
                        source_id: None,
                        dialer_proxy_id: dialer_proxy_id.clone(),
                        kind,
                    });
                }
            }
        }
        "trojan" | "shadowsocks" | "socks" | "http" => {
            if let Some(servers) = settings.and_then(|s| s.get("servers")).and_then(|v| v.as_array()) {
                for srv in servers {
                    let host = srv.get("address").and_then(|v| v.as_str()).unwrap_or("").trim().to_owned();
                    let port = json_u16(srv.get("port"));
                    if host.is_empty() || port == 0 {
                        continue;
                    }
                    let name = fallback_name
                        .or(tag)
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("{host}:{port}"));
                    let kind = match proto.as_str() {
                        "trojan" => {
                            let password = srv.get("password").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                            if password.is_empty() { continue; }
                            NodeKind::Trojan {
                                password,
                                sni: sni.clone(),
                                alpn: alpn.clone(),
                                grpc_multi_mode,
                                fingerprint: fingerprint.clone(),
                                network: network.clone(),
                                ws_path: ws_path.clone(),
                                ws_host: ws_host.clone(),
                                grpc_service_name: grpc_service_name.clone(),
                                allow_insecure,
                            }
                        }
                        "shadowsocks" => {
                            let method = srv.get("method").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                            let password = srv.get("password").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                            if method.is_empty() { continue; }
                            NodeKind::Shadowsocks {
                                method,
                                password,
                                plugin: None,
                                plugin_opts: None,
                                uot: false,
                            }
                        }
                        "socks" => {
                            let u = srv.get("users").and_then(|v| v.as_array()).and_then(|a| a.first());
                            NodeKind::Socks5 {
                                username: u.and_then(|x| x.get("user")).and_then(|v| v.as_str()).map(str::to_owned),
                                password: u.and_then(|x| x.get("pass")).and_then(|v| v.as_str()).map(str::to_owned),
                                tls: security.is_some(),
                                sni: sni.clone(),
                                allow_insecure,
                            }
                        }
                        _ => {
                            let u = srv.get("users").and_then(|v| v.as_array()).and_then(|a| a.first());
                            NodeKind::Http {
                                username: u.and_then(|x| x.get("user")).and_then(|v| v.as_str()).map(str::to_owned),
                                password: u.and_then(|x| x.get("pass")).and_then(|v| v.as_str()).map(str::to_owned),
                                tls: security.is_some(),
                                sni: sni.clone(),
                                allow_insecure,
                            }
                        }
                    };
                    nodes.push(NodeProfile {
                        id: make_id_unique(&proto, &host, port, &name),
                        name,
                        host,
                        port,
                        source_id: None,
                        dialer_proxy_id: dialer_proxy_id.clone(),
                        kind,
                    });
                }
            }
        }
        other => {
            if !skipped.iter().any(|x| x == other) {
                skipped.push(other.to_owned());
            }
        }
    }
    true
}

fn parse_json_subscription_with_report(text: &str) -> (Vec<NodeProfile>, Vec<String>) {
    let stripped = strip_jsonc_comments(text);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&stripped) else {
        return (Vec::new(), Vec::new());
    };
    parse_json_value_with_report(&val, None)
}

fn parse_json_value_with_report(
    val: &serde_json::Value,
    fallback_name: Option<&str>,
) -> (Vec<NodeProfile>, Vec<String>) {
    let mut nodes = Vec::new();
    let mut skipped = Vec::new();

    // 0. Top-level JSON array: v2rayN/Hiddify/V2Box array of configs OR array of proxy objects
    if let Some(arr) = val.as_array() {
        for item in arr {
            let item_remark = item
                .get("remarks")
                .or_else(|| item.get("ps"))
                .or_else(|| item.get("name"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if item.get("outbounds").is_some()
                || item.get("servers").is_some()
                || item.get("endpoints").is_some()
                || item.get("proxies").is_some()
            {
                let (n, s) = parse_json_value_with_report(item, item_remark);
                nodes.extend(n);
                skipped.extend(s);
            } else if item.get("protocol").is_some() {
                parse_xray_json_outbound(item, item_remark, &mut nodes, &mut skipped);
            } else if item.get("server").is_some() && item.get("type").is_some() {
                let wrapped = serde_json::json!({ "outbounds": [item] });
                let (n, s) = parse_json_value_with_report(&wrapped, item_remark);
                nodes.extend(n);
                skipped.extend(s);
            }
        }
        return (nodes, skipped);
    }

    // 0b. Clash JSON: { "proxies": [ ... ] }
    if val.get("proxies").and_then(|v| v.as_array()).is_some() {
        if let Ok(serialized) = serde_json::to_string(val) {
            let (cn, cs) = parse_clash_yaml_proxies_with_report(&serialized);
            nodes.extend(cn);
            skipped.extend(cs);
            if !nodes.is_empty() {
                return (nodes, skipped);
            }
        }
    }

    // 1. SIP008 Shadowsocks JSON: { "servers": [ ... ] }
    if let Some(servers) = val.get("servers").and_then(|v| v.as_array()) {
        for s in servers {
            let host = s.get("server").and_then(|v| v.as_str()).unwrap_or("").trim().to_owned();
            let port = json_u16(s.get("server_port").or_else(|| s.get("port")));
            let method = s.get("method").and_then(|v| v.as_str()).unwrap_or("").trim().to_owned();
            let password = s.get("password").and_then(|v| v.as_str()).unwrap_or("").to_owned();
            if host.is_empty() || port == 0 || method.is_empty() {
                continue;
            }
            let name = s
                .get("remarks")
                .and_then(|v| v.as_str())
                .filter(|r| !r.trim().is_empty())
                .map(|r| r.trim().to_owned())
                .unwrap_or_else(|| format!("{host}:{port}"));
            nodes.push(NodeProfile {
                id: make_id_unique("ss", &host, port, &name),
                name,
                host,
                port,
                source_id: None,
                dialer_proxy_id: None,
                kind: NodeKind::Shadowsocks {
                    method,
                    password,
                    plugin: s.get("plugin").and_then(|v| v.as_str()).filter(|x| !x.is_empty()).map(str::to_owned),
                    plugin_opts: s.get("plugin_opts").and_then(|v| v.as_str()).filter(|x| !x.is_empty()).map(str::to_owned),
                    uot: false,
                },
            });
        }
        return (nodes, skipped);
    }

    let doc_remark = fallback_name.or_else(|| {
        val.get("remarks")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    });

    // 2. Sing-box JSON or Xray/V2Ray JSON: { "outbounds": [ ... ] }
    if let Some(outbounds) = val.get("outbounds").and_then(|v| v.as_array()) {
        for o in outbounds {
            if o.get("type").is_none() && o.get("protocol").is_some() {
                parse_xray_json_outbound(o, doc_remark, &mut nodes, &mut skipped);
                continue;
            }
            let ty = o.get("type").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
            if matches!(ty.as_str(), "direct" | "block" | "dns" | "selector" | "urltest" | "") {
                continue;
            }
            let tag = o.get("tag").and_then(|v| v.as_str()).unwrap_or("").trim().to_owned();
            let host = o.get("server").and_then(|v| v.as_str()).unwrap_or("").trim().to_owned();
            let mut port = json_u16(o.get("server_port").or_else(|| o.get("port")));
            if port == 0 {
                if let Some(sp) = o.get("server_ports") {
                    let joined = sp
                        .as_array()
                        .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","))
                        .or_else(|| sp.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    port = first_port_from_mport(&joined);
                }
            }
            if host.is_empty() || port == 0 {
                continue;
            }
            let name = if !tag.is_empty() {
                tag
            } else if let Some(rem) = doc_remark {
                rem.to_owned()
            } else {
                format!("{host}:{port}")
            };
            let dialer_proxy_id = o.get("detour").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(str::to_owned);
            let tls = o.get("tls");
            let tls_on = tls.and_then(|t| t.get("enabled")).and_then(|v| v.as_bool()).unwrap_or(false);
            let sni = tls.and_then(|t| t.get("server_name")).and_then(|v| v.as_str()).map(str::to_owned);
            let insecure = tls.and_then(|t| t.get("insecure")).and_then(|v| v.as_bool()).unwrap_or(false);
            let alpn: Vec<String> = tls
                .and_then(|t| t.get("alpn"))
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
                .unwrap_or_default();
            let fp = tls.and_then(|t| t.get("utls")).and_then(|u| u.get("fingerprint")).and_then(|v| v.as_str()).map(str::to_owned);
            let reality = tls.and_then(|t| t.get("reality"));
            let reality_on = reality.and_then(|r| r.get("enabled")).and_then(|v| v.as_bool()).unwrap_or(false);
            let pbk = reality.and_then(|r| r.get("public_key")).and_then(|v| v.as_str()).map(str::to_owned);
            let sid = reality.and_then(|r| r.get("short_id")).and_then(|v| v.as_str()).map(str::to_owned);
            let security = if reality_on {
                Some("reality".to_owned())
            } else if tls_on {
                Some("tls".to_owned())
            } else {
                None
            };
            let tr = o.get("transport");
            let net = tr.and_then(|t| t.get("type")).and_then(|v| v.as_str()).map(str::to_owned);
            let ws_path = tr.and_then(|t| t.get("path")).and_then(|v| v.as_str()).map(str::to_owned);
            let ws_host = tr
                .and_then(|t| t.get("headers"))
                .and_then(|h| h.get("Host"))
                .and_then(|v| v.as_str())
                .or_else(|| {
                    tr.and_then(|t| t.get("host")).and_then(|v| {
                        v.as_str().or_else(|| {
                            v.as_array()
                                .and_then(|arr| arr.iter().find_map(|item| item.as_str()))
                        })
                    })
                })
                .map(str::to_owned);
            let grpc_sn = tr.and_then(|t| t.get("service_name")).and_then(|v| v.as_str()).map(str::to_owned);

            let kind = match ty.as_str() {
                "vless" => {
                    let uuid = o.get("uuid").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                    if uuid.is_empty() { continue; }
                    let flow = o.get("flow").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(str::to_owned);
                    NodeKind::Vless {
                        uuid,
                        flow,
                        security,
                        sni,
                        network: net,
                        encryption: None,
                        alpn,
                        xhttp_mode: None,
                        grpc_multi_mode: false,
                        public_key: pbk,
                        short_id: sid,
                        fingerprint: fp,
                        spider_x: None,
                        ws_path,
                        ws_host,
                        grpc_service_name: grpc_sn,
                        allow_insecure: insecure,
                    }
                }
                "vmess" => {
                    let uuid = o.get("uuid").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                    if uuid.is_empty() { continue; }
                    let cipher = o.get("security").and_then(|v| v.as_str()).unwrap_or("auto").to_owned();
                    let alter_id = o.get("alter_id").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                    NodeKind::Vmess {
                        uuid,
                        alter_id,
                        cipher: Some(cipher),
                        security,
                        sni,
                        alpn,
                        grpc_multi_mode: false,
                        fingerprint: fp,
                        network: net,
                        ws_path,
                        ws_host,
                        grpc_service_name: grpc_sn,
                        allow_insecure: insecure,
                    }
                }
                "trojan" => {
                    let password = o.get("password").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                    if password.is_empty() { continue; }
                    NodeKind::Trojan {
                        password,
                        sni,
                        alpn,
                        grpc_multi_mode: false,
                        fingerprint: fp,
                        network: net,
                        ws_path,
                        ws_host,
                        grpc_service_name: grpc_sn,
                        allow_insecure: insecure,
                    }
                }
                "shadowsocks" => {
                    let method = o.get("method").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                    let password = o.get("password").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                    if method.is_empty() { continue; }
                    NodeKind::Shadowsocks {
                        method,
                        password,
                        plugin: o.get("plugin").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(str::to_owned),
                        plugin_opts: o.get("plugin_opts").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(str::to_owned),
                        uot: o.get("udp_over_tcp").and_then(|v| v.as_bool()).unwrap_or(false),
                    }
                }
                "hysteria2" => {
                    let password = o.get("password").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                    if password.is_empty() { continue; }
                    let obfs = o.get("obfs").and_then(|ob| ob.get("type")).and_then(|v| v.as_str()).map(str::to_owned);
                    let obfs_password = o.get("obfs").and_then(|ob| ob.get("password")).and_then(|v| v.as_str()).map(str::to_owned);
                    let mport = o
                        .get("server_ports")
                        .and_then(|v| {
                            v.as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|x| x.as_str())
                                        .map(|s| s.trim().replace(':', "-"))
                                        .collect::<Vec<_>>()
                                        .join(",")
                                })
                                .or_else(|| v.as_str().map(|s| s.trim().replace(':', "-")))
                        })
                        .filter(|s| !s.is_empty());
                    NodeKind::Hysteria2 {
                        password,
                        sni,
                        obfs,
                        obfs_password,
                        mport,
                        up_mbps: o.get("up_mbps").and_then(|v| v.as_u64()).map(|n| n as u32),
                        down_mbps: o.get("down_mbps").and_then(|v| v.as_u64()).map(|n| n as u32),
                        pin_sha256: None,
                        allow_insecure: insecure,
                    }
                }
                "hysteria" => {
                    let auth = o.get("auth_str").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                    NodeKind::Hysteria1 {
                        auth,
                        sni,
                        obfs: o.get("obfs").and_then(|v| v.as_str()).map(str::to_owned),
                        up_mbps: o.get("up_mbps").and_then(|v| v.as_u64()).map(|n| n as u32),
                        down_mbps: o.get("down_mbps").and_then(|v| v.as_u64()).map(|n| n as u32),
                        alpn,
                        allow_insecure: insecure,
                    }
                }
                "anytls" => {
                    let password = o.get("password").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                    if password.is_empty() { continue; }
                    NodeKind::AnyTls {
                        password,
                        sni,
                        alpn,
                        fingerprint: fp,
                        allow_insecure: insecure,
                        idle_session_check_interval: o.get("idle_session_check_interval").and_then(|v| v.as_str()).map(str::to_owned),
                        idle_session_timeout: o.get("idle_session_timeout").and_then(|v| v.as_str()).map(str::to_owned),
                        min_idle_session: o.get("min_idle_session").and_then(|v| v.as_u64()).map(|n| n as u32),
                    }
                }
                "tuic" => {
                    let uuid = o.get("uuid").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                    if uuid.is_empty() { continue; }
                    let password = o.get("password").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                    NodeKind::Tuic {
                        uuid,
                        password,
                        sni,
                        alpn,
                        congestion_control: o.get("congestion_control").and_then(|v| v.as_str()).map(str::to_owned),
                        udp_relay_mode: o.get("udp_relay_mode").and_then(|v| v.as_str()).map(str::to_owned),
                        zero_rtt: o.get("zero_rtt_handshake").and_then(|v| v.as_bool()).unwrap_or(false),
                        allow_insecure: insecure,
                    }
                }
                "shadowtls" => {
                    let password = o.get("password").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                    let version = o.get("version").and_then(|v| v.as_u64()).unwrap_or(3) as u8;
                    NodeKind::ShadowTls {
                        version,
                        password,
                        sni,
                        fingerprint: fp,
                        allow_insecure: insecure,
                        inner_method: None,
                        inner_password: None,
                    }
                }
                "ssh" => {
                    let username = o.get("user").and_then(|v| v.as_str()).unwrap_or("root").to_owned();
                    NodeKind::Ssh {
                        username,
                        password: o.get("password").and_then(|v| v.as_str()).map(str::to_owned),
                        private_key: o.get("private_key").and_then(|v| v.as_str()).map(str::to_owned),
                        private_key_passphrase: o.get("private_key_passphrase").and_then(|v| v.as_str()).map(str::to_owned),
                        host_key: Vec::new(),
                    }
                }
                "wireguard" => {
                    let private_key = o.get("private_key").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                    let public_key = o.get("peer_public_key").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                    if private_key.is_empty() || public_key.is_empty() { continue; }
                    let address = o
                        .get("local_address")
                        .and_then(|a| a.as_array())
                        .and_then(|arr| arr.first())
                        .and_then(|v| v.as_str())
                        .unwrap_or("10.0.0.2/32")
                        .to_owned();
                    let mtu = o.get("mtu").and_then(|v| v.as_u64()).map(|m| m as u16);
                    NodeKind::WireGuard { secret_key: private_key, public_key, local_address: Some(address), mtu, reserved: None }
                }
                "socks" => NodeKind::Socks5 {
                    username: o.get("username").and_then(|v| v.as_str()).map(str::to_owned),
                    password: o.get("password").and_then(|v| v.as_str()).map(str::to_owned),
                    tls: tls_on,
                    sni,
                    allow_insecure: insecure,
                },
                "http" => NodeKind::Http {
                    username: o.get("username").and_then(|v| v.as_str()).map(str::to_owned),
                    password: o.get("password").and_then(|v| v.as_str()).map(str::to_owned),
                    tls: tls_on,
                    sni,
                    allow_insecure: insecure,
                },
                other => {
                    if !skipped.iter().any(|x| x == other) {
                        skipped.push(other.to_owned());
                    }
                    continue;
                }
            };
            nodes.push(NodeProfile {
                id: make_id_unique(&ty, &host, port, &name),
                name,
                host,
                port,
                source_id: None,
                dialer_proxy_id,
                kind,
            });
        }
    }

    // 3. Sing-box v1.11+ top-level endpoints: [ ... ] (e.g. WireGuard endpoints)
    if let Some(endpoints) = val.get("endpoints").and_then(|v| v.as_array()) {
        for ep in endpoints {
            let ty = ep
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if ty.is_empty() {
                continue;
            }
            if ty != "wireguard" {
                if !skipped.iter().any(|x| x == &ty) {
                    skipped.push(ty);
                }
                continue;
            }
            let private_key = ep
                .get("private_key")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_owned();
            if private_key.is_empty() {
                continue;
            }
            let first_peer = ep
                .get("peers")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.first());
            let host = first_peer
                .and_then(|p| p.get("address"))
                .and_then(|v| v.as_str())
                .or_else(|| ep.get("server").and_then(|v| v.as_str()))
                .unwrap_or("")
                .trim()
                .to_owned();
            let port = {
                let p = json_u16(first_peer.and_then(|p| p.get("port")));
                if p > 0 { p } else { json_u16(ep.get("server_port")) }
            };
            let public_key = first_peer
                .and_then(|p| p.get("public_key"))
                .and_then(|v| v.as_str())
                .or_else(|| ep.get("peer_public_key").and_then(|v| v.as_str()))
                .unwrap_or("")
                .trim()
                .to_owned();
            if host.is_empty() || port == 0 || public_key.is_empty() {
                continue;
            }
            let tag = ep
                .get("tag")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_owned();
            let name = if tag.is_empty() {
                format!("{host}:{port}")
            } else {
                tag
            };
            let dialer_proxy_id = ep
                .get("detour")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let local_address = ep
                .get("address")
                .and_then(|a| a.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .or_else(|| ep.get("local_address").and_then(|v| v.as_str()).map(str::to_owned))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "10.0.0.2/32".to_owned());
            let mtu = ep.get("mtu").and_then(|v| v.as_u64()).map(|m| m as u16);
            let reserved = first_peer
                .and_then(|p| p.get("reserved"))
                .or_else(|| ep.get("reserved"))
                .and_then(|v| {
                    v.as_array().map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                            .collect::<Vec<u8>>()
                    })
                })
                .filter(|v| !v.is_empty());

            nodes.push(NodeProfile {
                id: make_id_unique("wg", &host, port, &name),
                name,
                host,
                port,
                source_id: None,
                dialer_proxy_id,
                kind: NodeKind::WireGuard {
                    secret_key: private_key,
                    public_key,
                    local_address: Some(local_address),
                    mtu,
                    reserved,
                },
            });
        }
    }
    (nodes, skipped)
}

fn parse_surge_proxy_section(text: &str) -> (Vec<NodeProfile>, Vec<String>) {
    let mut nodes = Vec::new();
    let mut skipped = Vec::new();
    let mut in_proxy = false;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_proxy = line.eq_ignore_ascii_case("[Proxy]");
            continue;
        }
        if !in_proxy {
            continue;
        }
        let Some((name_raw, spec)) = line.split_once('=') else { continue };
        let name = name_raw.trim().to_owned();
        let parts: Vec<&str> = spec.split(',').map(str::trim).collect();
        if parts.len() < 3 {
            continue;
        }
        let ty = parts[0].to_ascii_lowercase();
        let host = parts[1].to_owned();
        let Ok(port) = parts[2].parse::<u16>() else { continue };
        let mut kv = std::collections::HashMap::<String, String>::new();
        for p in &parts[3..] {
            if let Some((k, v)) = p.split_once('=') {
                kv.insert(k.trim().to_ascii_lowercase(), v.trim().trim_matches('"').to_owned());
            }
        }
        let sni = kv.get("sni").cloned();
        let insecure = kv.get("skip-cert-verify").is_some_and(|v| v == "true");
        let kind = match ty.as_str() {
            "ss" | "shadowsocks" => {
                let method = kv.get("encrypt-method").cloned().unwrap_or_default();
                let password = kv.get("password").cloned().unwrap_or_default();
                if method.is_empty() { continue; }
                let plugin = kv.get("obfs").map(|_| "obfs-local".to_owned());
                let plugin_opts = kv.get("obfs").map(|o| {
                    let mut s = format!("obfs={o}");
                    if let Some(h) = kv.get("obfs-host") {
                        s.push_str(&format!(";obfs-host={h}"));
                    }
                    s
                });
                NodeKind::Shadowsocks {
                    method,
                    password,
                    plugin,
                    plugin_opts,
                    uot: kv.get("udp-relay").is_some_and(|v| v == "true") && kv.get("uot").is_some_and(|v| v == "true"),
                }
            }
            "trojan" => {
                let password = kv.get("password").cloned().unwrap_or_default();
                if password.is_empty() { continue; }
                NodeKind::Trojan {
                    password,
                    sni,
                    alpn: parse_alpn_list(kv.get("alpn")),
                    grpc_multi_mode: false,
                    fingerprint: None,
                    network: kv.get("ws").filter(|v| *v == "true").map(|_| "ws".to_owned()),
                    ws_path: kv.get("ws-path").cloned(),
                    ws_host: None,
                    grpc_service_name: None,
                    allow_insecure: insecure,
                }
            }
            "vmess" => {
                let uuid = kv.get("username").cloned().unwrap_or_default();
                if uuid.is_empty() { continue; }
                NodeKind::Vmess {
                    uuid,
                    alter_id: 0,
                    cipher: Some("auto".to_owned()),
                    security: kv.get("tls").filter(|v| *v == "true").map(|_| "tls".to_owned()),
                    sni,
                    alpn: parse_alpn_list(kv.get("alpn")),
                    grpc_multi_mode: false,
                    fingerprint: None,
                    network: kv.get("ws").filter(|v| *v == "true").map(|_| "ws".to_owned()),
                    ws_path: kv.get("ws-path").cloned(),
                    ws_host: None,
                    grpc_service_name: None,
                    allow_insecure: insecure,
                }
            }
            "hysteria2" => {
                let password = kv.get("password").cloned().unwrap_or_default();
                if password.is_empty() { continue; }
                NodeKind::Hysteria2 {
                    password,
                    sni,
                    obfs: None,
                    obfs_password: None,
                    mport: kv.get("port-hopping").cloned(),
                    up_mbps: parse_mbps(kv.get("upload-bandwidth")),
                    down_mbps: parse_mbps(kv.get("download-bandwidth")),
                    pin_sha256: None,
                    allow_insecure: insecure,
                }
            }
            "tuic" | "tuic-v5" => {
                let uuid = kv.get("uuid").cloned().unwrap_or_default();
                let password = kv.get("password").cloned().unwrap_or_default();
                if uuid.is_empty() { continue; }
                NodeKind::Tuic {
                    uuid,
                    password,
                    sni,
                    alpn: parse_alpn_list(kv.get("alpn")),
                    congestion_control: kv.get("congestion-controller").cloned(),
                    udp_relay_mode: kv.get("udp-relay-mode").cloned(),
                    zero_rtt: kv.get("reduce-rtt").is_some_and(|v| v == "true"),
                    allow_insecure: insecure,
                }
            }
            "anytls" => {
                let password = kv.get("password").cloned().unwrap_or_default();
                if password.is_empty() { continue; }
                NodeKind::AnyTls {
                    password,
                    sni,
                    alpn: parse_alpn_list(kv.get("alpn")),
                    fingerprint: None,
                    allow_insecure: insecure,
                    idle_session_check_interval: None,
                    idle_session_timeout: None,
                    min_idle_session: None,
                }
            }
            "socks5" | "socks5-tls" => NodeKind::Socks5 {
                username: kv.get("username").cloned(),
                password: kv.get("password").cloned(),
                tls: ty == "socks5-tls",
                sni,
                allow_insecure: insecure,
            },
            "http" | "https" => NodeKind::Http {
                username: kv.get("username").cloned(),
                password: kv.get("password").cloned(),
                tls: ty == "https",
                sni,
                allow_insecure: insecure,
            },
            "direct" | "reject" => continue,
            other => {
                if !skipped.iter().any(|x| x == other) {
                    skipped.push(other.to_owned());
                }
                continue;
            }
        };
        nodes.push(NodeProfile {
            id: make_id_unique(&ty, &host, port, &name),
            name,
            host,
            port,
            source_id: None,
            dialer_proxy_id: kv.get("underlying-proxy").cloned(),
            kind,
        });
    }
    (nodes, skipped)
}

fn parse_socks5(body: &str, fragment: String, tls: bool) -> io::Result<NodeProfile> {
    let (main, query) = split_query(body);
    let (auth, hostport) = match main.rsplit_once('@') {
        Some((a, h)) => (Some(a), h),
        None => (None, main),
    };
    let (host, port) = split_host_port(hostport)?;
    let params = parse_query_params(query);
    let (username, password) = match auth {
        Some(a) => match a.split_once(':') {
            Some((u, p)) => (Some(percent_decode(u)), Some(percent_decode(p))),
            None => (Some(percent_decode(a)), Some(String::new())),
        },
        None => (None, None),
    };
    let name = fallback_name(fragment, &host, port);
    let id = match username.as_deref() {
        Some(user) => make_id_unique("socks5", &host, port, &format!("{user}:{name}")),
        None => make_id("socks5", &host, port),
    };
    Ok(NodeProfile {
        id,
        name,
        host: host.clone(),
        port,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::Socks5 {
            username,
            password,
            tls: tls || is_truthy(params.get("tls")),
            sni: params.get("sni").cloned().or_else(|| if tls { Some(host) } else { None }),
            allow_insecure: is_truthy(params.get("insecure").or_else(|| params.get("allowinsecure"))),
        },
    })
}

fn is_truthy(val: Option<&String>) -> bool {
    val.is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn parse_http(body: &str, fragment: String, tls: bool) -> io::Result<NodeProfile> {
    let (main, query) = split_query(body);
    let (auth, host_port) = match main.rsplit_once('@') {
        Some((a, hp)) => (Some(a), hp),
        None => (None, main),
    };
    let (host, port) = split_host_port(host_port.split('/').next().unwrap_or(host_port))?;
    let params = parse_query_params(query);
    let (username, password) = match auth {
        Some(a) => match a.split_once(':') {
            Some((u, p)) => (Some(percent_decode(u)), Some(percent_decode(p))),
            None => (Some(percent_decode(a)), None),
        },
        None => (None, None),
    };
    let tls_enabled = tls || is_truthy(params.get("tls"));
    let name = if fragment.is_empty() { format!("{host}:{port}") } else { fragment };
    Ok(NodeProfile {
        id: make_id_unique("http", &host, port, &name),
        name,
        host: host.clone(),
        port,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::Http {
            username,
            password,
            tls: tls_enabled,
            sni: params.get("sni").cloned().or_else(|| if tls_enabled { Some(host) } else { None }),
            allow_insecure: is_truthy(params.get("insecure").or_else(|| params.get("allowinsecure"))),
        },
    })
}

fn parse_vless(body: &str, fragment: String) -> io::Result<NodeProfile> {
    let (main, query) = split_query(body);
    let (uuid, hostport) = main
        .split_once('@')
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "vless URI missing uuid@host"))?;
    if uuid.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidData, "vless uuid is empty"));
    }
    let (host, port) = split_host_port(hostport)?;
    let params = parse_query_params(query);
    let name = fallback_name(fragment, &host, port);
    let public_key = params.get("pbk").cloned();
    let security = params.get("security").cloned().or_else(|| {
        if public_key.is_some() {
            Some("reality".to_owned())
        } else {
            None
        }
    });
    let network = params.get("type").map(|s| s.to_ascii_lowercase());
    let mode = params.get("mode").cloned();
    let grpc_multi_mode = network.as_deref() == Some("grpc")
        && mode.as_deref().is_some_and(|m| m.eq_ignore_ascii_case("multi"));
    let xhttp_mode = if matches!(network.as_deref(), Some("xhttp" | "splithttp")) {
        mode
    } else {
        None
    };
    Ok(NodeProfile {
        id: make_id_unique("vless", &host, port, &name),
        name,
        host,
        port,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::Vless {
            uuid: uuid.to_owned(),
            flow: params.get("flow").cloned(),
            security,
            sni: params.get("sni").cloned(),
            network,
            encryption: params.get("encryption").cloned().filter(|s| !s.is_empty() && s != "none"),
            alpn: parse_alpn_list(params.get("alpn")),
            xhttp_mode,
            grpc_multi_mode,
            public_key,
            short_id: params.get("sid").cloned(),
            fingerprint: params.get("fp").cloned(),
            spider_x: params.get("spx").cloned(),
            ws_path: params.get("path").cloned(),
            ws_host: params.get("host").cloned(),
            grpc_service_name: params.get("servicename").cloned(),
            allow_insecure: is_truthy(params.get("allowinsecure").or_else(|| params.get("insecure"))),
        },
    })
}

fn parse_vmess(body: &str, fragment: String) -> io::Result<NodeProfile> {
    let decoded = decode_base64_utf8(body.trim())?;
    let val: serde_json::Value = serde_json::from_str(&decoded)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("invalid vmess json: {e}")))?;
    let get_str = |k: &str| -> Option<String> {
        val.get(k)
            .and_then(|v| match v {
                serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                serde_json::Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_owned()),
                _ => None,
            })
    };
    let host = get_str("add")
        .map(|s| s.trim_matches(|c| c == '[' || c == ']').to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "vmess missing add"))?;
    let port: u16 = get_str("port")
        .and_then(|p| p.parse().ok())
        .filter(|&p| p > 0)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "vmess invalid port"))?;
    let uuid = get_str("id")
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "vmess missing id"))?;
    let alter_id: u16 = get_str("aid").and_then(|a| a.parse().ok()).unwrap_or(0);
    let network = get_str("net").map(|s| s.to_ascii_lowercase());
    let security = get_str("tls").and_then(|s| {
        if s.eq_ignore_ascii_case("tls") || s == "1" || s.eq_ignore_ascii_case("true") {
            Some("tls".to_owned())
        } else {
            None
        }
    });
    let path_val = get_str("path");
    let grpc_service_name = if network.as_deref() == Some("grpc") {
        get_str("serviceName").or_else(|| path_val.clone())
    } else {
        None
    };
    let ws_path = if matches!(
        network.as_deref(),
        Some("ws" | "httpupgrade" | "xhttp" | "splithttp" | "h2" | "http" | "kcp")
    ) {
        path_val
    } else {
        None
    };
    let name = fallback_name(get_str("ps").unwrap_or(fragment), &host, port);
    Ok(NodeProfile {
        id: make_id_unique("vmess", &host, port, &name),
        name,
        host,
        port,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::Vmess {
            uuid,
            alter_id,
            cipher: get_str("scy").or_else(|| get_str("security")),
            security,
            sni: get_str("sni").or_else(|| get_str("host")),
            alpn: parse_alpn_list(get_str("alpn").as_ref()),
            grpc_multi_mode: get_str("type").is_some_and(|t| t.eq_ignore_ascii_case("multi")),
            network,
            ws_path,
            ws_host: get_str("host"),
            grpc_service_name,
            fingerprint: get_str("fp"),
            allow_insecure: is_truthy(
                get_str("skip-cert-verify")
                    .or_else(|| get_str("allowInsecure"))
                    .or_else(|| get_str("insecure"))
                    .as_ref(),
            ),
        },
    })
}

fn parse_trojan(body: &str, fragment: String) -> io::Result<NodeProfile> {
    let (main, query) = split_query(body);
    let (password, hostport) = main
        .rsplit_once('@')
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "trojan URI missing password@host"))?;
    if password.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidData, "trojan password is empty"));
    }
    let (host, port) = split_host_port(hostport)?;
    let params = parse_query_params(query);
    let name = fallback_name(fragment, &host, port);
    Ok(NodeProfile {
        id: make_id_unique("trojan", &host, port, &name),
        name,
        host,
        port,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::Trojan {
            password: percent_decode(password),
            sni: params.get("sni").or_else(|| params.get("peer")).cloned(),
            alpn: parse_alpn_list(params.get("alpn")),
            grpc_multi_mode: params.get("mode").is_some_and(|m| m.eq_ignore_ascii_case("multi")),
            network: params.get("type").map(|s| s.to_ascii_lowercase()),
            ws_path: params.get("path").cloned(),
            ws_host: params.get("host").cloned(),
            grpc_service_name: params.get("servicename").cloned(),
            fingerprint: params.get("fp").cloned(),
            allow_insecure: is_truthy(params.get("allowinsecure").or_else(|| params.get("insecure"))),
        },
    })
}

fn parse_shadowsocks(body: &str, fragment: String) -> io::Result<NodeProfile> {
    let (main, query) = split_query(body);
    let (method, password, hostport) = if let Some((userinfo, hp)) = main.rsplit_once('@') {
        let pct_decoded = percent_decode(userinfo);
        let decoded = decode_base64_utf8(&pct_decoded).unwrap_or(pct_decoded);
        let (m, p) = decoded
            .split_once(':')
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid ss userinfo"))?;
        (m.to_owned(), p.to_owned(), hp.to_owned())
    } else {
        let trimmed_main = main.trim_end_matches('/');
        let decoded = decode_base64_utf8(trimmed_main)?;
        let (userinfo, hp) = decoded
            .rsplit_once('@')
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid legacy ss URI"))?;
        let (m, p) = userinfo
            .split_once(':')
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid ss method:password"))?;
        (m.to_owned(), p.to_owned(), hp.to_owned())
    };
    if method.trim().is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidData, "ss cipher method is empty"));
    }
    let (host, port) = split_host_port(&hostport)?;
    let params = parse_query_params(query);
    let (plugin, plugin_opts) = match params.get("plugin") {
        Some(raw) if !raw.is_empty() => match raw.split_once(';') {
            Some((p, opts)) => (Some(p.to_owned()), Some(opts.to_owned())),
            None => (Some(raw.clone()), None),
        },
        _ => (None, None),
    };
    let name = fallback_name(fragment, &host, port);
    Ok(NodeProfile {
        id: make_id_unique("ss", &host, port, &name),
        name,
        host,
        port,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::Shadowsocks {
            method,
            password,
            plugin,
            plugin_opts,
            uot: is_truthy(params.get("uot")),
        },
    })
}

fn split_query(s: &str) -> (&str, &str) {
    match s.split_once('?') {
        Some((main, q)) => (main, q),
        None => (s, ""),
    }
}

fn split_host_port(raw: &str) -> io::Result<(String, u16)> {
    let raw = raw.trim_end_matches('/');
    let (host, port_str) = if let Some(rest) = raw.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid IPv6 host:port"))?;
        (h, p)
    } else {
        raw.rsplit_once(':')
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "missing :port"))?
    };
    if host.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidData, "empty host"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid port"))?;
    if port == 0 {
        return Err(io::Error::new(ErrorKind::InvalidData, "port cannot be 0"));
    }
    Ok((host.to_owned(), port))
}

fn parse_query_params(query: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if !k.is_empty() && !v.is_empty() {
                map.insert(k.to_ascii_lowercase(), percent_decode(v));
            }
        }
    }
    map
}

fn fallback_name(fragment: String, host: &str, port: u16) -> String {
    if fragment.trim().is_empty() {
        format!("{host}:{port}")
    } else {
        fragment.trim().to_owned()
    }
}

fn make_id_unique(protocol: &str, host: &str, port: u16, discriminator: &str) -> String {
    let mut h: u32 = 2166136261;
    for b in discriminator.as_bytes() {
        h ^= u32::from(*b);
        h = h.wrapping_mul(16777619);
    }
    format!("{}-{}-{}-{:08x}", protocol, host.replace(':', "_"), port, h)
}

fn make_id(prefix: &str, host: &str, port: u16) -> String {
    let clean: String = host
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    format!("{prefix}-{clean}-{port}")
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_base64_utf8(input: &str) -> io::Result<String> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "invalid base64 character",
                ));
            }
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    let mut chunks = vals.chunks_exact(4);
    for c in &mut chunks {
        out.push((c[0] << 2) | (c[1] >> 4));
        out.push((c[1] << 4) | (c[2] >> 2));
        out.push((c[2] << 6) | c[3]);
    }
    let rem = chunks.remainder();
    match rem.len() {
        0 => {}
        2 => out.push((rem[0] << 2) | (rem[1] >> 4)),
        3 => {
            out.push((rem[0] << 2) | (rem[1] >> 4));
            out.push((rem[1] << 4) | (rem[2] >> 2));
        }
        _ => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid base64 length",
            ));
        }
    }
    String::from_utf8(out).map_err(|error| io::Error::new(ErrorKind::InvalidData, error))
}


pub(crate) fn parse_clash_proxy_maps_with_report(
    maps: &[std::collections::HashMap<String, String>],
) -> (Vec<NodeProfile>, Vec<String>) {
    let mut nodes = Vec::new();
    let mut skipped = Vec::new();
    for map in maps {
        if let Some(node) = map_to_node(map) {
            nodes.push(node);
        } else if let Some(t) = map.get("type") {
            let tl = t.to_ascii_lowercase();
            if !tl.is_empty() && !skipped.iter().any(|x| x == &tl) {
                skipped.push(tl);
            }
        }
    }
    (nodes, skipped)
}

/// Lightweight parser for standard Clash / mihomo YAML `proxies:` blocks
/// (supports both flow-style `- {name: ..., type: ss, ...}` and block-style items).
fn parse_clash_yaml_proxies_with_report(text: &str) -> (Vec<NodeProfile>, Vec<String>) {
    if let Some(maps) = crate::clash_yaml::extract_yaml_proxy_maps(text) {
        return parse_clash_proxy_maps_with_report(&maps);
    }
    let mut in_proxies = false;
    let mut nodes = Vec::new();
    let mut skipped = Vec::new();
    let mut current: Option<std::collections::HashMap<String, String>> = None;

    let flush = |cur: &mut Option<std::collections::HashMap<String, String>>,
                 out: &mut Vec<NodeProfile>,
                 skip: &mut Vec<String>| {
        if let Some(map) = cur.take() {
            if let Some(node) = map_to_node(&map) {
                out.push(node);
            } else if let Some(t) = map.get("type") {
                let tl = t.to_ascii_lowercase();
                if !tl.is_empty() && !skip.iter().any(|x| x == &tl) {
                    skip.push(tl);
                }
            }
        }
    };

    let mut proxy_indent: Option<usize> = None;
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.bytes().take_while(|b| *b == b' ' || *b == b'\t').count();
        if indent == 0 {
            if trimmed.starts_with("proxies:") || trimmed.starts_with("\"proxies\":") || trimmed.starts_with("'proxies':") {
                in_proxies = true;
                proxy_indent = None;
                continue;
            } else if in_proxies && !(trimmed == "-" || trimmed.starts_with("- ")) {
                flush(&mut current, &mut nodes, &mut skipped);
                break;
            }
        }
        if !in_proxies {
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("- ") {
            let expected = *proxy_indent.get_or_insert(indent);
            if indent > expected {
                // Nested YAML list inside the current proxy (e.g., `alpn:\n  - h2`); do not flush proxy!
                continue;
            }
            flush(&mut current, &mut nodes, &mut skipped);
            let rest = strip_unquoted_inline_comment(rest).trim();
            if rest.starts_with('{') && rest.ends_with('}') {
                let map = crate::clash_yaml::parse_single_yaml_proxy_map(rest)
                    .unwrap_or_else(|| parse_flow_map(&rest[1..rest.len() - 1]));
                if let Some(node) = map_to_node(&map) {
                    nodes.push(node);
                } else if let Some(t) = map.get("type") {
                    let tl = t.to_ascii_lowercase();
                    if !tl.is_empty() && !skipped.iter().any(|x| x == &tl) {
                        skipped.push(tl);
                    }
                }
            } else {
                let mut map = std::collections::HashMap::new();
                if let Some((k, v)) = parse_kv(rest) {
                    map.insert(k, v);
                }
                current = Some(map);
            }
        } else if let Some(map) = current.as_mut() {
            insert_kv_or_nested(map, trimmed);
        }
    }
    flush(&mut current, &mut nodes, &mut skipped);
    (nodes, skipped)
}

fn strip_unquoted_inline_comment(s: &str) -> &str {
    let mut in_quote: Option<char> = None;
    let bytes = s.as_bytes();
    for (i, ch) in s.char_indices() {
        match ch {
            '\'' | '"' if in_quote.is_none() => in_quote = Some(ch),
            q if in_quote == Some(q) => in_quote = None,
            '#' if in_quote.is_none() && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return s[..i].trim_end();
            }
            _ => {}
        }
    }
    s
}

fn parse_flow_map(inner: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let mut part = String::new();
    let mut in_quote: Option<char> = None;
    let mut brace_depth = 0usize;
    for ch in inner.chars() {
        match ch {
            '\'' | '"' if in_quote.is_none() => {
                in_quote = Some(ch);
                part.push(ch);
            }
            q if in_quote == Some(q) => {
                in_quote = None;
                part.push(ch);
            }
            '{' | '[' if in_quote.is_none() => {
                brace_depth += 1;
                part.push(ch);
            }
            '}' | ']' if in_quote.is_none() => {
                brace_depth = brace_depth.saturating_sub(1);
                part.push(ch);
            }
            ',' if in_quote.is_none() && brace_depth == 0 => {
                insert_kv_or_nested(&mut map, part.trim());
                part.clear();
            }
            _ => part.push(ch),
        }
    }
    insert_kv_or_nested(&mut map, part.trim());
    map
}

fn insert_kv_or_nested(map: &mut std::collections::HashMap<String, String>, entry: &str) {
    if let Some((k, v)) = parse_kv(entry) {
        let trimmed = v.trim();
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            let nested = parse_flow_map(&trimmed[1..trimmed.len() - 1]);
            for (nk, nv) in nested {
                map.entry(nk).or_insert(nv);
            }
        } else {
            map.insert(k, v);
        }
    }
}

fn parse_kv(line: &str) -> Option<(String, String)> {
    let (k, v) = line.split_once(':')?;
    let key = k.trim().trim_matches(|c| c == '"' || c == '\'').to_ascii_lowercase();
    let v_clean = strip_unquoted_inline_comment(v.trim());
    let val = if (v_clean.starts_with('"') && v_clean.ends_with('"') && v_clean.len() >= 2)
        || (v_clean.starts_with('\'') && v_clean.ends_with('\'') && v_clean.len() >= 2)
    {
        v_clean[1..v_clean.len() - 1].to_owned()
    } else {
        v_clean.to_owned()
    };
    if key.is_empty() || val.is_empty() {
        None
    } else {
        Some((key, val))
    }
}

fn map_to_node(map: &std::collections::HashMap<String, String>) -> Option<NodeProfile> {
    let kind_str = map.get("type")?.to_ascii_lowercase();
    let host = map.get("server")?.trim().to_owned();
    let port: u16 = map
        .get("port")
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .or_else(|| {
            map.get("ports")
                .or_else(|| map.get("mport"))
                .map(|raw| first_port_from_mport(raw))
                .filter(|&p| p > 0)
        })?;
    if host.is_empty() || port == 0 {
        return None;
    }
    let name = map
        .get("name")
        .cloned()
        .unwrap_or_else(|| format!("{host}:{port}"));
    let kind = match kind_str.as_str() {
        "socks5" => NodeKind::Socks5 {
            username: map.get("username").cloned(),
            password: map.get("password").cloned(),
            tls: is_truthy(map.get("tls")),
            sni: map.get("sni").or_else(|| map.get("servername")).cloned(),
            allow_insecure: is_truthy(map.get("skip-cert-verify")),
        },
        "ss" | "shadowsocks" => NodeKind::Shadowsocks {
            method: map.get("cipher").or_else(|| map.get("method"))?.clone(),
            password: map.get("password")?.clone(),
            plugin: map.get("plugin").cloned().filter(|s| !s.is_empty()),
            plugin_opts: map.get("plugin-opts").cloned().filter(|s| !s.is_empty()),
            uot: is_truthy(map.get("udp-over-tcp")),
        },
        "http" | "https" => NodeKind::Http {
            username: map.get("username").cloned(),
            password: map.get("password").cloned(),
            tls: kind_str == "https" || is_truthy(map.get("tls")),
            sni: map.get("sni").or_else(|| map.get("servername")).cloned(),
            allow_insecure: is_truthy(map.get("skip-cert-verify")),
        },
        "wireguard" | "wg" => {
            let local_address = match (
                map.get("ip").map(String::as_str).map(str::trim).filter(|s| !s.is_empty()),
                map.get("ipv6").map(String::as_str).map(str::trim).filter(|s| !s.is_empty()),
            ) {
                (Some(v4), Some(v6)) => Some(format!("{v4},{v6}")),
                (Some(v4), None) => Some(v4.to_owned()),
                (None, Some(v6)) => Some(v6.to_owned()),
                (None, None) => None,
            };
            NodeKind::WireGuard {
                secret_key: map.get("private-key")?.clone(),
                public_key: map.get("public-key")?.clone(),
                local_address,
                mtu: map.get("mtu").and_then(|v| v.parse().ok()),
                reserved: map.get("reserved").map(|s| {
                    s.trim_matches(|c| c == '[' || c == ']')
                        .split(',')
                        .filter_map(|x| x.trim().parse::<u8>().ok())
                        .collect()
                }),
            }
        }
        "hysteria2" | "hy2" => {
            let password = map.get("password").or_else(|| map.get("auth-str")).cloned().unwrap_or_default();
            if password.is_empty() {
                return None;
            }
            NodeKind::Hysteria2 {
                password,
                sni: map.get("sni").cloned().filter(|s| !s.is_empty()),
                obfs: map.get("obfs").cloned().filter(|s| !s.is_empty()),
                obfs_password: map.get("obfs-password").cloned().filter(|s| !s.is_empty()),
                mport: map.get("ports").or_else(|| map.get("mport")).cloned().filter(|s| !s.is_empty()),
                up_mbps: parse_mbps(map.get("up")),
                down_mbps: parse_mbps(map.get("down")),
                pin_sha256: map.get("fingerprint").cloned().filter(|s| !s.is_empty()),
                allow_insecure: is_truthy(map.get("skip-cert-verify")),
            }
        }
        "hysteria" | "hy" => NodeKind::Hysteria1 {
            auth: map.get("auth-str").or_else(|| map.get("auth_str")).or_else(|| map.get("auth")).cloned().unwrap_or_default(),
            sni: map.get("sni").cloned().filter(|s| !s.is_empty()),
            obfs: map.get("obfs").cloned().filter(|s| !s.is_empty()),
            up_mbps: parse_mbps(map.get("up")),
            down_mbps: parse_mbps(map.get("down")),
            alpn: parse_alpn_list(map.get("alpn")),
            allow_insecure: is_truthy(map.get("skip-cert-verify")),
        },
        "anytls" => {
            let password = map.get("password")?.clone();
            if password.is_empty() {
                return None;
            }
            NodeKind::AnyTls {
                password,
                sni: map.get("sni").or_else(|| map.get("servername")).cloned().filter(|s| !s.is_empty()),
                alpn: parse_alpn_list(map.get("alpn")),
                fingerprint: map.get("client-fingerprint").cloned(),
                allow_insecure: is_truthy(map.get("skip-cert-verify")),
                idle_session_check_interval: map.get("idle-session-check-interval").cloned(),
                idle_session_timeout: map.get("idle-session-timeout").cloned(),
                min_idle_session: map.get("min-idle-session").and_then(|v| v.parse().ok()),
            }
        }
        "tuic" => {
            let uuid = map.get("uuid")?.clone();
            if uuid.is_empty() {
                return None;
            }
            NodeKind::Tuic {
                uuid,
                password: map.get("password").cloned().unwrap_or_default(),
                sni: map.get("sni").or_else(|| map.get("servername")).cloned().filter(|s| !s.is_empty()),
                alpn: parse_alpn_list(map.get("alpn")),
                congestion_control: map.get("congestion-controller").or_else(|| map.get("congestion-control")).cloned(),
                udp_relay_mode: map.get("udp-relay-mode").cloned(),
                zero_rtt: is_truthy(map.get("reduce-rtt")),
                allow_insecure: is_truthy(map.get("skip-cert-verify")),
            }
        }
        "shadowtls" => NodeKind::ShadowTls {
            version: map.get("version").and_then(|v| v.parse().ok()).unwrap_or(3),
            password: map.get("password")?.clone(),
            sni: map.get("sni").or_else(|| map.get("servername")).cloned(),
            fingerprint: map.get("client-fingerprint").cloned(),
            allow_insecure: is_truthy(map.get("skip-cert-verify")),
            inner_method: None,
            inner_password: None,
        },
        "ssh" => NodeKind::Ssh {
            username: map.get("username").cloned().unwrap_or_else(|| "root".to_owned()),
            password: map.get("password").cloned(),
            private_key: map.get("private-key").cloned(),
            private_key_passphrase: map.get("private-key-passphrase").cloned(),
            host_key: parse_alpn_list(map.get("host-key")),
        },
        "trojan" => NodeKind::Trojan {
            password: map.get("password")?.clone(),
            sni: map.get("sni").or_else(|| map.get("servername")).cloned(),
            alpn: parse_alpn_list(map.get("alpn")),
            grpc_multi_mode: false,
            network: map.get("network").cloned(),
            ws_path: map.get("path").cloned(),
            ws_host: map.get("host").cloned(),
            grpc_service_name: map.get("grpc-service-name").cloned(),
            fingerprint: map.get("client-fingerprint").cloned(),
            allow_insecure: is_truthy(map.get("skip-cert-verify")),
        },
        "vless" => {
            let public_key = map.get("public-key").cloned();
            let security = if public_key.is_some() {
                Some("reality".to_owned())
            } else if is_truthy(map.get("tls")) {
                Some("tls".to_owned())
            } else {
                None
            };
            NodeKind::Vless {
                uuid: map.get("uuid")?.clone(),
                flow: map.get("flow").cloned(),
                security,
                sni: map.get("servername").or_else(|| map.get("sni")).cloned(),
                network: map.get("network").cloned(),
                encryption: map.get("encryption").cloned().filter(|s| !s.is_empty() && s != "none"),
                alpn: parse_alpn_list(map.get("alpn")),
                xhttp_mode: map.get("mode").cloned(),
                grpc_multi_mode: false,
                public_key,
                short_id: map.get("short-id").cloned(),
                fingerprint: map.get("client-fingerprint").cloned(),
                spider_x: map.get("spider-x").cloned(),
                ws_path: map.get("path").cloned(),
                ws_host: map.get("host").cloned(),
                grpc_service_name: map.get("grpc-service-name").cloned(),
                allow_insecure: is_truthy(map.get("skip-cert-verify")),
            }
        }
        "vmess" => NodeKind::Vmess {
            uuid: map.get("uuid")?.clone(),
            alter_id: map.get("alterid").and_then(|v| v.parse().ok()).unwrap_or(0),
            cipher: map.get("cipher").cloned(),
            security: if is_truthy(map.get("tls")) {
                Some("tls".to_owned())
            } else {
                None
            },
            sni: map.get("servername").or_else(|| map.get("sni")).cloned(),
            alpn: parse_alpn_list(map.get("alpn")),
            grpc_multi_mode: false,
            network: map.get("network").cloned(),
            ws_path: map.get("path").cloned(),
            ws_host: map.get("host").cloned(),
            grpc_service_name: map.get("grpc-service-name").cloned(),
            fingerprint: map.get("client-fingerprint").cloned(),
            allow_insecure: is_truthy(map.get("skip-cert-verify")),
        },
        _ => return None,
    };
    Some(NodeProfile {
        id: make_id_unique(&kind_str, &host, port, &name),
        name,
        host,
        port,
        source_id: None,
        dialer_proxy_id: map.get("dialer-proxy").cloned().filter(|s| !s.is_empty()),
        kind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_socks5_vless_trojan_and_shadowsocks_uris() {
        let list = "\
socks5://user:pass@198.51.100.1:1080#My%20Socks\n\
vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=tls&sni=example.com&type=tcp#Tokyo\n\
trojan://secret@203.0.113.11:443?sni=trojan.example.com#SG\n\
ss://YWVzLTI1Ni1nY206c2VjcmV0@203.0.113.12:8388#HK\n";
        let nodes = parse_subscription_text(list).unwrap();
        assert_eq!(nodes.len(), 4);
        assert_eq!(nodes[0].name, "My Socks");
        assert_eq!(nodes[1].name, "Tokyo");
        assert_eq!(nodes[2].name, "SG");
        assert_eq!(nodes[3].name, "HK");
        assert!(matches!(
            &nodes[3].kind,
            NodeKind::Shadowsocks { method, password, .. } if method == "aes-256-gcm" && password == "secret"
        ));
    }

    #[test]
    fn decodes_base64_subscription_payload() {
        // Base64 of "socks5://198.51.100.5:1080#NodeA"
        let b64 = "c29ja3M1Oi8vMTk4LjUxLjEwMC41OjEwODAjTm9kZUE=";
        let nodes = parse_subscription_text(b64).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].host, "198.51.100.5");
        assert_eq!(nodes[0].port, 1080);
        assert_eq!(nodes[0].name, "NodeA");
    }

    #[test]
    fn parses_clash_yaml_flow_and_block_proxies() {
        let yaml = r#"
proxies:
  - { name: "HK 01", type: ss, server: 203.0.113.20, port: 8388, cipher: aes-256-gcm, password: "secret" }
  - name: "JP Trojan"
    type: trojan
    server: 203.0.113.21
    port: 443
    password: "pw"
    sni: jp.example.com
proxy-groups:
  - name: AUTO
"#;
        let nodes = parse_subscription_text(yaml).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "HK 01");
        assert_eq!(nodes[1].name, "JP Trojan");
    }

    #[test]
    fn parses_vless_reality_ws_tls_and_vmess_uri_and_clash_yaml() {
        let vless_reality = "vless://11111111-2222-3333-4444-555555555555@203.0.113.30:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY123&sid=abcd1234&spx=%2F#RealityUS";
        let node = parse_node_uri(vless_reality).unwrap();
        assert_eq!(node.name, "RealityUS");
        assert!(matches!(
            &node.kind,
            NodeKind::Vless { security: Some(sec), public_key: Some(pk), short_id: Some(sid), fingerprint: Some(fp), .. }
            if sec == "reality" && pk == "PUBKEY123" && sid == "abcd1234" && fp == "chrome"
        ));

        // Base64 of {"v":"2","ps":"VMessWS","add":"203.0.113.31","port":443,"id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","aid":0,"scy":"auto","net":"ws","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"cdn.example.com"}
        let vmess_uri = "vmess://eyJ2IjoiMiIsInBzIjoiVk1lc3NXUyIsImFkZCI6IjIwMy4wLjExMy4zMSIsInBvcnQiOjQ0MywiaWQiOiJhYWFhYWFhYS1iYmJiLWNjY2MtZGRkZC1lZWVlZWVlZWVlZWUiLCJhaWQiOjAsInNjeSI6ImF1dG8iLCJuZXQiOiJ3cyIsImhvc3QiOiJjZG4uZXhhbXBsZS5jb20iLCJwYXRoIjoiL3dzIiwidGxzIjoidGxzIiwic25pIjoiY2RuLmV4YW1wbGUuY29tIn0=";
        let vmess = parse_node_uri(vmess_uri).unwrap();
        assert_eq!(vmess.name, "VMessWS");
        assert!(matches!(
            &vmess.kind,
            NodeKind::Vmess { network: Some(net), ws_path: Some(path), ws_host: Some(h), security: Some(sec), .. }
            if net == "ws" && path == "/ws" && h == "cdn.example.com" && sec == "tls"
        ));

        let yaml = r#"
proxies:
  - { name: "RealityFlow", type: vless, server: 203.0.113.32, port: 443, uuid: "11111111-2222-3333-4444-555555555555", flow: xtls-rprx-vision, servername: www.apple.com, client-fingerprint: chrome, reality-opts: { public-key: "PK_FLOW", short-id: "1234" } }
  - name: "VMessBlock"
    type: vmess
    server: 203.0.113.33
    port: 443
    uuid: "22222222-3333-4444-5555-666666666666"
    alterId: 0
    cipher: auto
    tls: true
    network: ws
    ws-opts:
      path: /clashws
      headers:
        Host: ws.example.com
"#;
        let nodes = parse_subscription_text(yaml).unwrap();
        assert_eq!(nodes.len(), 2);
        assert!(matches!(
            &nodes[0].kind,
            NodeKind::Vless { security: Some(sec), public_key: Some(pk), short_id: Some(sid), .. }
            if sec == "reality" && pk == "PK_FLOW" && sid == "1234"
        ));
        assert!(matches!(
            &nodes[1].kind,
            NodeKind::Vmess { network: Some(net), ws_path: Some(path), ws_host: Some(h), security: Some(sec), .. }
            if net == "ws" && path == "/clashws" && h == "ws.example.com" && sec == "tls"
        ));
    }

    #[test]
    fn parses_clash_yaml_nested_lists_inline_comments_and_bom() {
        let yaml = "\u{feff}proxies:\n  - name: \"HK-ALPN\"\n    type: trojan\n    server: hk.example.com # primary\n    port: 443 # https\n    alpn:\n      - h2\n      - http/1.1\n    password: \"p@ss#1\"\n    sni: hk.example.com\n";
        let nodes = parse_subscription_text(yaml).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "HK-ALPN");
        assert_eq!(nodes[0].host, "hk.example.com");
        assert_eq!(nodes[0].port, 443);
        assert!(matches!(
            &nodes[0].kind,
            NodeKind::Trojan { password, sni: Some(s), .. } if password == "p@ss#1" && s == "hk.example.com"
        ));
    }

    #[test]
    fn parses_hy2_allowinsecure_vmess_bool_tls_trojan_at_and_ss_pct_padding() {
        let hy = parse_node_uri("hysteria2://my-pw@hy.example.com?allowInsecure=1&sni=hy.example.com#HY").unwrap();
        assert_eq!(hy.port, 443);
        assert!(matches!(&hy.kind, NodeKind::Hysteria2 { allow_insecure: true, .. }));

        // Base64 of {"add":"[2001:db8::1]","port":443,"id":"11111111-2222-3333-4444-555555555555","net":"xhttp","path":"/xh","tls":true,"skip-cert-verify":true,"ps":"VM-XH"}
        let vmess_b64 = "eyJhZGQiOiJbMjAwMTpkYjg6OjFdIiwicG9ydCI6NDQzLCJpZCI6IjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU1NTU1NTU1NSIsIm5ldCI6InhodHRwIiwicGF0aCI6Ii94aCIsInRscyI6dHJ1ZSwic2tpcC1jZXJ0LXZlcmlmeSI6dHJ1ZSwicHMiOiJWTS1YSCJ9";
        let vm = parse_node_uri(&format!("vmess://{vmess_b64}")).unwrap();
        assert_eq!(vm.host, "2001:db8::1");
        assert!(matches!(
            &vm.kind,
            NodeKind::Vmess { security: Some(s), ws_path: Some(p), allow_insecure: true, .. }
            if s == "tls" && p == "/xh"
        ));

        let tr = parse_node_uri("trojan://p@ss@tr.example.com:443?type=WS#TR").unwrap();
        assert!(matches!(
            &tr.kind,
            NodeKind::Trojan { password, network: Some(n), .. } if password == "p@ss" && n == "ws"
        ));

        // Base64 of "aes-256-gcm:secret1" is "YWVzLTI1Ni1nY206c2VjcmV0MQ==" -> test with %3D%3D padding
        let ss = parse_node_uri("ss://YWVzLTI1Ni1nY206c2VjcmV0MQ%3D%3D@ss.example.com:8388#SS").unwrap();
        assert!(matches!(
            &ss.kind,
            NodeKind::Shadowsocks { method, password, .. } if method == "aes-256-gcm" && password == "secret1"
        ));
    }

    #[test]
    fn parses_full_protocol_suite_uris_and_clash_extensions() {
        let anytls = parse_node_uri("anytls://pw123@any.example.com:443?sni=s.example.com&alpn=h2,http/1.1&fp=chrome#Any1").unwrap();
        assert!(anytls.kind.requires_singbox());
        assert!(matches!(
            &anytls.kind,
            NodeKind::AnyTls { password, alpn, .. } if password == "pw123" && alpn == &["h2", "http/1.1"]
        ));

        let tuic = parse_node_uri("tuic://11111111-2222-3333-4444-555555555555:tpw@tuic.example.com:8443?congestion_control=bbr&udp_relay_mode=native&alpn=h3#Tuic1").unwrap();
        assert!(tuic.kind.requires_singbox());
        assert!(matches!(
            &tuic.kind,
            NodeKind::Tuic { uuid, password, congestion_control: Some(cc), .. }
            if uuid == "11111111-2222-3333-4444-555555555555" && password == "tpw" && cc == "bbr"
        ));

        let hy1 = parse_node_uri("hysteria://hy1.example.com:443?auth=secret&upmbps=50&downmbps=200&obfsParam=ob#Hy1").unwrap();
        assert!(hy1.kind.requires_singbox());
        assert!(matches!(
            &hy1.kind,
            NodeKind::Hysteria1 { auth, up_mbps: Some(50), down_mbps: Some(200), .. } if auth == "secret"
        ));

        let hy2 = parse_node_uri("hy2://pw@hy2.example.com:443?mport=20000-30000&upmbps=100&downmbps=500&pinSHA256=AABBCC#Hy2Hop").unwrap();
        assert!(!hy2.kind.requires_singbox());
        assert!(matches!(
            &hy2.kind,
            NodeKind::Hysteria2 { mport: Some(mp), up_mbps: Some(100), down_mbps: Some(500), pin_sha256: Some(pin), .. }
            if mp == "20000-30000" && pin == "AABBCC"
        ));

        let ssh = parse_node_uri("ssh://ops:hunter2@jump.example.com:22#Jump").unwrap();
        assert!(ssh.kind.requires_singbox());
        assert!(matches!(&ssh.kind, NodeKind::Ssh { username, password: Some(p), .. } if username == "ops" && p == "hunter2"));

        let vless_enc = parse_node_uri("vless://11111111-2222-3333-4444-555555555555@enc.example.com:443?encryption=mlkem768x25519plus.native.0rtt.KEY&type=xhttp&mode=packet-up&alpn=h2,h3#VlessEnc").unwrap();
        assert!(!vless_enc.kind.requires_singbox());
        assert!(matches!(
            &vless_enc.kind,
            NodeKind::Vless { encryption: Some(enc), xhttp_mode: Some(mode), alpn, .. }
            if enc.starts_with("mlkem768") && mode == "packet-up" && alpn == &["h2", "h3"]
        ));

        let clash = "\
proxies:
  - { name: Relay, type: vless, server: 198.51.100.1, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true }
  - { name: ExitAny, type: anytls, server: 203.0.113.1, port: 443, password: pw, sni: a.example.com, dialer-proxy: Relay }
  - { name: ExitSSUot, type: ss, server: 203.0.113.2, port: 8388, cipher: aes-256-gcm, password: pw, udp-over-tcp: true }
";
        let nodes = parse_subscription_text(clash).unwrap();
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[1].dialer_proxy_id.as_deref(), Some("Relay"));
        assert!(nodes[1].kind.requires_singbox());
        assert!(nodes[2].kind.requires_singbox());
    }

    #[test]
    fn inspects_partial_clash_route_conversion() {
        let yaml = "
proxy-groups:
  - {name: AI, type: fallback, proxies: [HK]}
  - {name: Unused, type: select, proxies: [HK]}
rules:
- DOMAIN,example.test,AI
- IP-CIDR,192.0.2.0/24,AI,no-resolve
- PROCESS-NAME,git.exe,AI
- DST-PORT,8000-8100,AI
- RULE-SET,external,AI
- DOMAIN,lan.test,DIRECT
- MATCH,AI
rule-providers:
  external: {}
";
        let report = inspect_clash_routes(yaml, &[]);
        assert_eq!(report.source_groups.len(), 2);
        assert_eq!(report.groups.len(), 1);
        let group = &report.groups[0];
        assert_eq!(group.action, crate::GroupAction::Fallback);
        assert_eq!(group.domains, ["full:example.test"]);
        assert_eq!(group.ips, ["192.0.2.0/24"]);
        assert_eq!(group.apps, ["git.exe"]);
        assert_eq!(group.ports, ["8000-8100"]);
        assert_eq!(report.skipped_rules, [
            "忽略规则选项：IP-CIDR,192.0.2.0/24,AI,no-resolve",
            "RULE-SET,external,AI",
            "DOMAIN,lan.test,DIRECT",
            "MATCH,AI",
        ]);
        assert!(report.has_rule_providers);
    }

    #[test]
    fn extracts_clash_rules_section_preserving_direct_reject_and_proxy_rules() {
        let yaml = "\
proxies:
  - {name: HK, type: ss, server: hk.example.com, port: 443, cipher: aes-256-gcm, password: pw}
rules:
  - DOMAIN-SUFFIX,corp.example.com,DIRECT
  - DOMAIN,ads.tracker.io,REJECT
  - DOMAIN-KEYWORD,openai,AI
  - IP-CIDR,10.20.0.0/16,DIRECT,no-resolve
  - IP-CIDR,198.51.100.0/24,PROXY
";
        let extracted = extract_clash_rules(yaml);
        assert!(extracted.direct_domains.contains(&"domain:corp.example.com".to_owned()));
        assert!(extracted.block_domains.contains(&"full:ads.tracker.io".to_owned()));
        assert!(extracted.proxy_domains.contains(&"keyword:openai".to_owned()));
        assert!(extracted.direct_ips.contains(&"10.20.0.0/16".to_owned()));
        assert!(extracted.proxy_ips.contains(&"198.51.100.0/24".to_owned()));
    }

    #[test]
    fn parses_hysteria_tuic_anytls_in_plain_and_base64_subscriptions() {
        let plain = "\
hysteria://203.0.113.10:36712?auth=pw1&upmbps=20&downmbps=100#Hy1
tuic://11111111-2222-3333-4444-555555555555:pw2@203.0.113.11:8443?congestion_control=bbr#Tuic1
anytls://pw3@203.0.113.12:443?sni=any.example.com#Any1
hy2://pw4@203.0.113.13:443?sni=hy2.example.com#Hy2
";
        let (nodes, skipped) = parse_subscription_with_report(plain).unwrap();
        assert_eq!(nodes.len(), 4);
        assert!(skipped.is_empty());

        let with_unknown = format!("{plain}snell://pw5@203.0.113.14:443#Snell\n");
        let b64 = crate::encode_base64_std(with_unknown.as_bytes());
        let (b64_nodes, b64_skipped) = parse_subscription_with_report(&b64).unwrap();
        assert_eq!(b64_nodes.len(), 4);
        assert_eq!(b64_skipped, vec!["snell".to_owned()]);
    }

    #[test]
    fn parses_singbox_v111_wireguard_endpoints() {
        let json = r#"{
            "endpoints": [
                {
                    "type": "wireguard",
                    "tag": "WG-Warp",
                    "address": ["172.16.0.2/32", "2606:4700:110::2/128"],
                    "private_key": "c2VjcmV0a2V5",
                    "mtu": 1280,
                    "detour": "Relay",
                    "peers": [
                        {
                            "address": "engage.cloudflareclient.com",
                            "port": 2408,
                            "public_key": "bm90YXJlYWxrZXk=",
                            "reserved": [12, 34, 56]
                        }
                    ]
                },
                {
                    "type": "tailscale",
                    "tag": "ts-main"
                }
            ]
        }"#;
        let (nodes, skipped) = parse_subscription_with_report(json).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(skipped, vec!["tailscale".to_owned()]);
        assert_eq!(nodes[0].name, "WG-Warp");
        assert_eq!(nodes[0].host, "engage.cloudflareclient.com");
        assert_eq!(nodes[0].port, 2408);
        assert_eq!(nodes[0].dialer_proxy_id.as_deref(), Some("Relay"));
        match &nodes[0].kind {
            NodeKind::WireGuard {
                secret_key,
                public_key,
                local_address,
                mtu,
                reserved,
            } => {
                assert_eq!(secret_key, "c2VjcmV0a2V5");
                assert_eq!(public_key, "bm90YXJlYWxrZXk=");
                assert_eq!(
                    local_address.as_deref(),
                    Some("172.16.0.2/32, 2606:4700:110::2/128")
                );
                assert_eq!(*mtu, Some(1280));
                assert_eq!(*reserved, Some(vec![12, 34, 56]));
            }
            other => panic!("expected WireGuard node, got {other:?}"),
        }
    }

    #[test]
    fn parses_multi_account_socks5_http_query_tls_and_vmess_http_kcp_paths() {
        let s1 = parse_node_uri("socks5://alice:p1@198.51.100.1:1080#S1").unwrap();
        let s2 = parse_node_uri("socks5://bob:p2@198.51.100.1:1080#S2").unwrap();
        assert_ne!(s1.id, s2.id);

        let http_tls = parse_node_uri(
            "http://u1:pw1@203.0.113.20:8443?tls=1&sni=proxy.example.com&insecure=true#HttpTls",
        )
        .unwrap();
        match http_tls.kind {
            NodeKind::Http {
                username,
                password,
                tls,
                sni,
                allow_insecure,
            } => {
                assert_eq!(username.as_deref(), Some("u1"));
                assert_eq!(password.as_deref(), Some("pw1"));
                assert!(tls);
                assert_eq!(sni.as_deref(), Some("proxy.example.com"));
                assert!(allow_insecure);
            }
            other => panic!("expected Http node, got {other:?}"),
        }

        for net in ["http", "kcp"] {
            let vmess_json = serde_json::json!({
                "v": "2",
                "ps": format!("V-{net}"),
                "add": "203.0.113.21",
                "port": 443,
                "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "aid": 0,
                "net": net,
                "path": "/custom-path"
            })
            .to_string();
            let encoded = crate::share::encode_base64_std(vmess_json.as_bytes());
            let parsed = parse_node_uri(&format!("vmess://{encoded}")).unwrap();
            match parsed.kind {
                NodeKind::Vmess { ws_path, .. } => {
                    assert_eq!(ws_path.as_deref(), Some("/custom-path"));
                }
                other => panic!("expected Vmess node, got {other:?}"),
            }
        }
    }
}

/// Structured rules extracted from a Clash / mihomo YAML `rules:` section.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClashImportedRules {
    pub direct_domains: Vec<String>,
    pub proxy_domains: Vec<String>,
    pub block_domains: Vec<String>,
    pub direct_ips: Vec<String>,
    pub proxy_ips: Vec<String>,
    pub block_ips: Vec<String>,
}

/// Parses a Clash/mihomo YAML `rules:` block (DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD,
/// IP-CIDR, IP-CIDR6) into Netd routing lists so imported Clash configs keep their rules.
pub fn extract_clash_rules(text: &str) -> ClashImportedRules {
    let mut out = ClashImportedRules::default();
    let mut in_rules = false;
    for raw_line in text.trim_start_matches('\u{feff}').lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        if indent == 0 {
            if in_rules && trimmed.starts_with('-') {
                // Valid YAML allows 0-indent sequence items directly under `rules:`.
            } else {
                in_rules = trimmed == "rules:"
                    || trimmed.starts_with("rules:#")
                    || trimmed.starts_with("rules: ");
                continue;
            }
        }
        if !in_rules {
            continue;
        }
        let Some(rest) = trimmed.strip_prefix('-') else {
            continue;
        };
        let entry = strip_unquoted_inline_comment(rest.trim())
            .trim()
            .trim_matches(|c| c == '\'' || c == '"');
        let parts: Vec<&str> = entry.split(',').map(str::trim).collect();
        if parts.len() < 3 {
            continue;
        }
        let rtype = parts[0].to_ascii_uppercase();
        let val = parts[1];
        let target = parts[2].to_ascii_uppercase();
        if val.is_empty() {
            continue;
        }
        let push_unique = |vec: &mut Vec<String>, item: String| {
            if !vec.contains(&item) {
                vec.push(item);
            }
        };
        let is_direct = target == "DIRECT";
        let is_block = target == "REJECT" || target == "REJECT-DROP" || target == "BLOCK";
        match rtype.as_str() {
            "DOMAIN-SUFFIX" => {
                let rule = format!("domain:{val}");
                if is_block {
                    push_unique(&mut out.block_domains, rule);
                } else if is_direct {
                    push_unique(&mut out.direct_domains, rule);
                } else {
                    push_unique(&mut out.proxy_domains, rule);
                }
            }
            "DOMAIN" => {
                let rule = format!("full:{val}");
                if is_block {
                    push_unique(&mut out.block_domains, rule);
                } else if is_direct {
                    push_unique(&mut out.direct_domains, rule);
                } else {
                    push_unique(&mut out.proxy_domains, rule);
                }
            }
            "DOMAIN-KEYWORD" => {
                let rule = format!("keyword:{val}");
                if is_block {
                    push_unique(&mut out.block_domains, rule);
                } else if is_direct {
                    push_unique(&mut out.direct_domains, rule);
                } else {
                    push_unique(&mut out.proxy_domains, rule);
                }
            }
            "IP-CIDR" | "IP-CIDR6" => {
                let rule = val.to_owned();
                if is_block {
                    push_unique(&mut out.block_ips, rule);
                } else if is_direct {
                    push_unique(&mut out.direct_ips, rule);
                } else {
                    push_unique(&mut out.proxy_ips, rule);
                }
            }
            _ => {}
        }
    }
    out
}

/// A parsed entry from a Clash / mihomo YAML `proxy-groups:` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashProxyGroup {
    pub name: String,
    pub group_type: String,
    pub proxies: Vec<String>,
    pub url: Option<String>,
    pub interval: Option<u32>,
    #[serde(default)]
    pub use_providers: Vec<String>,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub exclude_filter: Option<String>,
    #[serde(default)]
    pub include_all: bool,
    #[serde(default)]
    pub include_all_proxies: bool,
    #[serde(default)]
    pub include_all_providers: bool,
    #[serde(default)]
    pub tolerance: Option<u32>,
}

/// Parses a Clash / mihomo YAML `proxy-groups:` section (supports both block-style
/// and inline `{name: ..., type: ..., proxies: [...]}` entries).
pub fn extract_clash_proxy_groups(text: &str) -> Vec<ClashProxyGroup> {
    if let Some(groups) = crate::clash_yaml::extract_yaml_proxy_groups(text) {
        return groups;
    }
    let mut groups: Vec<ClashProxyGroup> = Vec::new();
    let mut in_section = false;
    let mut current: Option<ClashProxyGroup> = None;
    let mut active_list: Option<&'static str> = None;
    let mut item_indent: Option<usize> = None;

    let flush = |cur: &mut Option<ClashProxyGroup>, out: &mut Vec<ClashProxyGroup>| {
        if let Some(g) = cur.take() {
            if !g.name.is_empty() {
                out.push(g);
            }
        }
    };

    for raw_line in text.trim_start_matches('\u{feff}').lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        if indent == 0 {
            flush(&mut current, &mut groups);
            active_list = None;
            item_indent = None;
            in_section = trimmed == "proxy-groups:"
                || trimmed.starts_with("proxy-groups:#")
                || trimmed.starts_with("proxy-groups: ");
            continue;
        }
        if !in_section {
            continue;
        }

        // Start of a new group item (`- ...` at the top group indentation level)
        if let Some(after_dash) = trimmed.strip_prefix('-') {
            let is_top_item = match item_indent {
                None => true,
                Some(ind) => indent <= ind,
            };
            if is_top_item {
                flush(&mut current, &mut groups);
                active_list = None;
                item_indent = Some(indent);
                let rest = after_dash.trim();
                if rest.starts_with('{') && rest.ends_with('}') {
                    if let Some(g) = parse_inline_clash_group(rest) {
                        groups.push(g);
                    }
                    continue;
                }
                let mut g = ClashProxyGroup {
                    name: String::new(),
                    group_type: "select".to_owned(),
                    proxies: Vec::new(),
                    url: None,
                    interval: None,
                    use_providers: Vec::new(),
                    filter: None,
                    exclude_filter: None,
                    include_all: false,
                    include_all_proxies: false,
                    include_all_providers: false,
                    tolerance: None,
                };
                if let Some((k, v)) = rest.split_once(':') {
                    apply_group_kv(&mut g, k.trim(), v.trim(), &mut active_list);
                }
                current = Some(g);
                continue;
            }
            if let Some(list_kind) = active_list {
                if let Some(g) = current.as_mut() {
                    let val = strip_unquoted_inline_comment(after_dash.trim())
                        .trim()
                        .trim_matches(|c| c == '\'' || c == '"');
                    if !val.is_empty() {
                        if list_kind == "use" {
                            g.use_providers.push(val.to_owned());
                        } else {
                            g.proxies.push(val.to_owned());
                        }
                    }
                }
                continue;
            }
        }

        if let Some(g) = current.as_mut() {
            if let Some((k, v)) = trimmed.split_once(':') {
                active_list = None;
                apply_group_kv(g, k.trim(), v.trim(), &mut active_list);
            }
        }
    }
    flush(&mut current, &mut groups);
    groups
}

fn parse_inline_or_flag_list(
    raw_val: &str,
    dst: &mut Vec<String>,
    active_list: &mut Option<&'static str>,
    tag: &'static str,
) {
    let v = raw_val.trim();
    if v.starts_with('[') && v.ends_with(']') {
        for item in v[1..v.len() - 1].split(',') {
            let p = item.trim().trim_matches(|c| c == '\'' || c == '"');
            if !p.is_empty() {
                dst.push(p.to_owned());
            }
        }
    } else {
        *active_list = Some(tag);
    }
}

fn apply_group_kv(
    g: &mut ClashProxyGroup,
    key: &str,
    raw_val: &str,
    active_list: &mut Option<&'static str>,
) {
    let val = strip_unquoted_inline_comment(raw_val)
        .trim()
        .trim_matches(|c| c == '\'' || c == '"');
    match key {
        "name" => g.name = val.to_owned(),
        "type" => g.group_type = val.to_ascii_lowercase(),
        "url" => {
            if !val.is_empty() {
                g.url = Some(val.to_owned());
            }
        }
        "interval" => g.interval = val.parse::<u32>().ok(),
        "tolerance" => g.tolerance = val.parse::<u32>().ok(),
        "filter" => {
            if !val.is_empty() {
                g.filter = Some(val.to_owned());
            }
        }
        "exclude-filter" => {
            if !val.is_empty() {
                g.exclude_filter = Some(val.to_owned());
            }
        }
        "include-all" => g.include_all = val.eq_ignore_ascii_case("true"),
        "include-all-proxies" => g.include_all_proxies = val.eq_ignore_ascii_case("true"),
        "include-all-providers" => g.include_all_providers = val.eq_ignore_ascii_case("true"),
        "proxies" => parse_inline_or_flag_list(raw_val, &mut g.proxies, active_list, "proxies"),
        "use" => parse_inline_or_flag_list(raw_val, &mut g.use_providers, active_list, "use"),
        _ => {}
    }
}

fn parse_inline_clash_group(raw: &str) -> Option<ClashProxyGroup> {
    let inner = raw.trim().strip_prefix('{')?.strip_suffix('}')?;
    let mut g = ClashProxyGroup {
        name: String::new(),
        group_type: "select".to_owned(),
        proxies: Vec::new(),
        url: None,
        interval: None,
        use_providers: Vec::new(),
        filter: None,
        exclude_filter: None,
        include_all: false,
        include_all_proxies: false,
        include_all_providers: false,
        tolerance: None,
    };
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    let mut in_quote: Option<char> = None;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '\'' | '"' => {
                if in_quote == Some(ch) {
                    in_quote = None;
                } else if in_quote.is_none() {
                    in_quote = Some(ch);
                }
            }
            '[' | '{' if in_quote.is_none() => depth += 1,
            ']' | '}' if in_quote.is_none() => depth -= 1,
            ',' if in_quote.is_none() && depth == 0 => {
                parts.push(&inner[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&inner[start..]);
    let mut dummy = None;
    for part in parts {
        if let Some((k, v)) = part.split_once(':') {
            apply_group_kv(&mut g, k.trim(), v.trim(), &mut dummy);
        }
    }
    if g.name.is_empty() { None } else { Some(g) }
}

fn resolve_group_candidates(
    pg: &ClashProxyGroup,
    group_map: &std::collections::HashMap<String, &ClashProxyGroup>,
    nodes: &[NodeProfile],
    provider_node_names: &std::collections::HashMap<String, Vec<String>>,
    visiting: &mut std::collections::HashSet<String>,
) -> Vec<String> {
    let self_key = pg.name.to_ascii_lowercase();
    if !visiting.insert(self_key.clone()) {
        return Vec::new();
    }

    let mut out_ids = Vec::new();
    fn push_unique_id(out_ids: &mut Vec<String>, id: &str) {
        if !out_ids.iter().any(|existing| existing == id) {
            out_ids.push(id.to_owned());
        }
    }

    let passes_filters = |name: &str| -> bool {
        if let Some(pat) = pg.filter.as_deref()
            && !crate::clash_yaml::clash_filter_matches(pat, name)
        {
            return false;
        }
        if let Some(ex) = pg.exclude_filter.as_deref()
            && crate::clash_yaml::clash_filter_matches(ex, name)
        {
            return false;
        }
        true
    };

    let push_node_by_name = |out: &mut Vec<String>, name: &str, apply_filter: bool| {
        if let Some(node) = nodes.iter().find(|n| n.name.eq_ignore_ascii_case(name))
            && (!apply_filter || passes_filters(&node.name))
        {
            push_unique_id(out, &node.id);
        }
    };

    for member in &pg.proxies {
        let lower = member.to_ascii_lowercase();
        if matches!(lower.as_str(), "direct" | "reject" | "reject-drop" | "block") {
            continue;
        }
        if let Some(sub_group) = group_map.get(&lower) {
            for cid in
                resolve_group_candidates(sub_group, group_map, nodes, provider_node_names, visiting)
            {
                if let Some(node) = nodes.iter().find(|n| n.id == cid)
                    && passes_filters(&node.name)
                {
                    push_unique_id(&mut out_ids, &cid);
                }
            }
        } else {
            push_node_by_name(&mut out_ids, member, true);
        }
    }

    for prov in &pg.use_providers {
        if let Some(names) = provider_node_names.get(&prov.to_ascii_lowercase()) {
            for name in names {
                push_node_by_name(&mut out_ids, name, true);
            }
        }
    }

    if pg.include_all || pg.include_all_proxies {
        for node in nodes {
            if passes_filters(&node.name) {
                push_unique_id(&mut out_ids, &node.id);
            }
        }
    }

    if pg.include_all || pg.include_all_providers {
        for names in provider_node_names.values() {
            for name in names {
                push_node_by_name(&mut out_ids, name, true);
            }
        }
    }

    visiting.remove(&self_key);
    out_ids
}

/// Converts Clash `proxy-groups:` + `rules:` targeting those groups into Netd
/// purpose-based [`crate::RouteGroup`]s, mapping `url-test`/`load-balance`
/// to `GroupAction::AutoFastest`, `fallback` to `GroupAction::Fallback`,
/// and matching node names/providers to scoped `candidate_node_ids`.
pub fn extract_clash_route_groups(text: &str, nodes: &[NodeProfile]) -> Vec<crate::RouteGroup> {
    inspect_clash_routes(text, nodes).groups
}

/// Converts Clash `proxy-groups:` + `rules:` using optional expanded `proxy-providers:` names.
pub fn extract_clash_route_groups_with_providers(
    text: &str,
    nodes: &[NodeProfile],
    provider_node_names: &std::collections::HashMap<String, Vec<String>>,
) -> Vec<crate::RouteGroup> {
    inspect_clash_routes_with_providers(text, nodes, provider_node_names).groups
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ClashRouteImport {
    pub source_groups: Vec<ClashProxyGroup>,
    pub groups: Vec<crate::RouteGroup>,
    pub skipped_rules: Vec<String>,
    pub has_rule_providers: bool,
    #[serde(default)]
    pub mapped_load_balance_groups: Vec<String>,
}

/// Returns the converted rules and the original entries that cannot be converted.
pub fn inspect_clash_routes(text: &str, nodes: &[NodeProfile]) -> ClashRouteImport {
    inspect_clash_routes_with_providers(text, nodes, &std::collections::HashMap::new())
}

/// Returns converted rules while resolving `use:` proxy-providers and group candidate scopes.
pub fn inspect_clash_routes_with_providers(
    text: &str,
    nodes: &[NodeProfile],
    provider_node_names: &std::collections::HashMap<String, Vec<String>>,
) -> ClashRouteImport {
    let proxy_groups = extract_clash_proxy_groups(text);
    let group_names: std::collections::HashSet<String> =
        proxy_groups.iter().map(|g| g.name.to_ascii_lowercase()).collect();
    let group_map: std::collections::HashMap<String, &ClashProxyGroup> = proxy_groups
        .iter()
        .map(|g| (g.name.to_ascii_lowercase(), g))
        .collect();
    let mut skipped_rules = Vec::new();
    let mut has_rule_providers = false;

    #[derive(Default)]
    struct Selectors {
        domains: Vec<String>,
        ips: Vec<String>,
        apps: Vec<String>,
        ports: Vec<String>,
    }

    let mut groups = std::collections::HashMap::<String, Selectors>::new();
    let mut match_target_group: Option<String> = None;
    let mut in_rules = false;
    for raw_line in text.trim_start_matches('\u{feff}').lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        if indent == 0 && !(in_rules && trimmed.starts_with("- ")) {
            has_rule_providers |= trimmed.starts_with("rule-providers:");
            in_rules = false;
            if let Some(value) = trimmed.strip_prefix("rules:") {
                let value = strip_unquoted_inline_comment(value).trim();
                in_rules = value.is_empty();
                if !in_rules && value != "[]" {
                    skipped_rules.push(format!("行内规则列表：{value}"));
                }
            }
            continue;
        }
        if !in_rules {
            continue;
        }
        let Some(rest) = trimmed.strip_prefix('-') else {
            continue;
        };
        let entry = strip_unquoted_inline_comment(rest.trim())
            .trim()
            .trim_matches(|c| c == '\'' || c == '"');
        let parts: Vec<&str> = entry.split(',').map(str::trim).collect();
        if parts.len() >= 2
            && (parts[0].eq_ignore_ascii_case("MATCH") || parts[0].eq_ignore_ascii_case("FINAL"))
        {
            let match_key = parts[1].to_ascii_lowercase();
            if match_target_group.is_none() && group_names.contains(&match_key) {
                match_target_group = Some(match_key);
            }
            skipped_rules.push(entry.to_owned());
            continue;
        }
        if parts.len() < 3 {
            skipped_rules.push(entry.to_owned());
            continue;
        }
        let rtype = parts[0].to_ascii_uppercase();
        let val = parts[1];
        let target_key = parts[2].to_ascii_lowercase();
        if val.is_empty()
            || !group_names.contains(&target_key)
            || matches!(target_key.as_str(), "direct" | "reject" | "reject-drop" | "block")
        {
            skipped_rules.push(entry.to_owned());
            continue;
        }
        let group = groups.entry(target_key).or_default();
        let (rules, value) = match rtype.as_str() {
            "DOMAIN-SUFFIX" => (&mut group.domains, format!("domain:{val}")),
            "DOMAIN" => (&mut group.domains, format!("full:{val}")),
            "DOMAIN-KEYWORD" => (&mut group.domains, format!("keyword:{val}")),
            "IP-CIDR" | "IP-CIDR6" => (&mut group.ips, val.to_owned()),
            "PROCESS-NAME" if !val.contains(['\\', '/', ':']) && crate::routing::valid_app_selector(val) =>
                (&mut group.apps, val.to_owned()),
            "PROCESS-PATH" if val.contains(['\\', '/']) && crate::routing::valid_app_selector(val) =>
                (&mut group.apps, val.to_owned()),
            "DST-PORT" if crate::routing::parse_port_rule(val).is_some() =>
                (&mut group.ports, val.to_owned()),
            "GEOSITE" if val.eq_ignore_ascii_case("cn") || val.eq_ignore_ascii_case("category-ads-all") =>
                (&mut group.domains, format!("geosite:{}", val.to_ascii_lowercase())),
            "GEOIP" if val.eq_ignore_ascii_case("cn") || val.eq_ignore_ascii_case("private") =>
                (&mut group.ips, format!("geoip:{}", val.to_ascii_lowercase())),
            _ => {
                skipped_rules.push(entry.to_owned());
                continue;
            }
        };
        if parts.len() > 3 {
            skipped_rules.push(format!("忽略规则选项：{entry}"));
        }
        if !rules.contains(&value) {
            rules.push(value);
        }
    }

    // Collect the primary `select` chain anchored by `MATCH`/`FINAL` (e.g. ACL4SSR
    // `MATCH -> 🐟 漏网之鱼 (select) -> 🚀 节点选择 (select) -> ♻️ 自动选择 (url-test)`),
    // so main catch-all selectors follow the user's chosen active node in Netd instead of
    // hijacking traffic to another node via `AutoFastest`.
    let mut primary_select_groups = std::collections::HashSet::<String>::new();
    let mut cursor = match_target_group;
    while let Some(cur_key) = cursor {
        let Some(pg) = group_map.get(&cur_key).copied() else {
            break;
        };
        if pg.group_type != "select" || !primary_select_groups.insert(cur_key) {
            break;
        }
        cursor = pg
            .proxies
            .first()
            .map(|p| p.to_ascii_lowercase())
            .filter(|next| group_map.get(next).is_some_and(|sub| sub.group_type == "select"));
    }

    // Walk nested `select` groups' default (first) entry with a cycle guard so
    // ACL4SSR groups like `📺 哔哩哔哩 -> 🎯 全球直连 -> DIRECT` or
    // `🍃 应用净化 -> 🛑 全球拦截 -> REJECT` resolve to Direct/Block instead of a proxy node.
    fn resolve_select_default_target<'a>(
        pg: &'a ClashProxyGroup,
        group_map: &std::collections::HashMap<String, &'a ClashProxyGroup>,
        primary_select_groups: &std::collections::HashSet<String>,
        nodes: &[NodeProfile],
    ) -> (Option<crate::GroupAction>, bool) {
        let mut seen = std::collections::HashSet::new();
        seen.insert(pg.name.to_ascii_lowercase());
        let mut current = pg;
        loop {
            let first = current.proxies.first().map(String::as_str).unwrap_or("").trim();
            if first.is_empty() {
                return (None, false);
            }
            if first.eq_ignore_ascii_case("DIRECT") {
                return (Some(crate::GroupAction::Direct), false);
            }
            if first.eq_ignore_ascii_case("REJECT")
                || first.eq_ignore_ascii_case("REJECT-DROP")
                || first.eq_ignore_ascii_case("BLOCK")
            {
                return (Some(crate::GroupAction::Block), false);
            }
            let first_lower = first.to_ascii_lowercase();
            if let Some(sub) = group_map.get(&first_lower).copied() {
                if sub.group_type == "fallback" {
                    return (Some(crate::GroupAction::Fallback), false);
                }
                if sub.group_type == "url-test" {
                    return (Some(crate::GroupAction::AutoFastest), false);
                }
                if sub.group_type == "load-balance" {
                    return (Some(crate::GroupAction::AutoFastest), true);
                }
                if primary_select_groups.contains(&first_lower) {
                    return (Some(crate::GroupAction::DefaultProxy), false);
                }
                if !seen.insert(first_lower) {
                    return (None, false);
                }
                current = sub;
                continue;
            }
            if let Some(node) = nodes.iter().find(|n| n.name.eq_ignore_ascii_case(first)) {
                return (Some(crate::GroupAction::Node(node.id.clone())), false);
            }
            return (None, false);
        }
    }

    let mut mapped_load_balance_groups = Vec::new();
    let mut out = Vec::new();
    for pg in &proxy_groups {
        let key = pg.name.to_ascii_lowercase();
        let Some(Selectors { domains, ips, apps, ports }) = groups.remove(&key) else { continue };
        if domains.is_empty() && ips.is_empty() && apps.is_empty() && ports.is_empty() {
            continue;
        }
        let mut visiting = std::collections::HashSet::new();
        let mut candidate_node_ids =
            resolve_group_candidates(pg, &group_map, nodes, provider_node_names, &mut visiting);
        let first_proxy = pg.proxies.first().map(String::as_str).unwrap_or("");
        let first_nested = group_map.get(&first_proxy.to_ascii_lowercase()).copied();

        let is_match_primary_select =
            pg.group_type == "select" && primary_select_groups.contains(&key);
        let mut mapped_via_lb = false;
        let action = if is_match_primary_select {
            crate::GroupAction::DefaultProxy
        } else {
            match pg.group_type.as_str() {
                "fallback" => crate::GroupAction::Fallback,
                "url-test" => crate::GroupAction::AutoFastest,
                "load-balance" => {
                    mapped_via_lb = true;
                    crate::GroupAction::AutoFastest
                }
                _ => {
                    let (resolved, via_lb) =
                        resolve_select_default_target(pg, &group_map, &primary_select_groups, nodes);
                    mapped_via_lb = via_lb;
                    if let Some(act) = resolved {
                        act
                    } else if first_nested.is_some()
                        || !pg.use_providers.is_empty()
                        || pg.include_all
                        || pg.include_all_providers
                    {
                        if let Some(first_cand) = candidate_node_ids.first() {
                            crate::GroupAction::Node(first_cand.clone())
                        } else {
                            crate::GroupAction::DefaultProxy
                        }
                    } else {
                        crate::GroupAction::DefaultProxy
                    }
                }
            }
        };
        if mapped_via_lb && action != crate::GroupAction::DefaultProxy
            && !mapped_load_balance_groups.contains(&pg.name)
        {
            mapped_load_balance_groups.push(pg.name.clone());
        }

        // Preserve first nested subgroup probe URL if parent select group omitted its own.
        let raw_probe = pg
            .url
            .as_deref()
            .or_else(|| first_nested.and_then(|sub| sub.url.as_deref()))
            .map(str::trim)
            .filter(|u| {
                let lower = u.to_ascii_lowercase();
                (lower.starts_with("https://") || lower.starts_with("http://"))
                    && u.len() <= 2048
                    && !u.chars().any(|c| c.is_whitespace() || c.is_control())
            })
            .map(str::to_owned);
        let tolerance_ms = pg
            .tolerance
            .or_else(|| first_nested.and_then(|sub| sub.tolerance));
        let node_filter = pg
            .filter
            .as_deref()
            .or_else(|| first_nested.and_then(|sub| sub.filter.as_deref()))
            .map(str::to_owned);
        if candidate_node_ids.is_empty()
            && let Some(sub) = first_nested
        {
            let mut sub_visiting = std::collections::HashSet::new();
            candidate_node_ids = resolve_group_candidates(
                sub,
                &group_map,
                nodes,
                provider_node_names,
                &mut sub_visiting,
            );
        }

        let slug: String = pg
            .name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_owned();
        let id = if slug.is_empty() {
            format!("clash-grp-{}", out.len() + 1)
        } else {
            format!("clash-{slug}")
        };
        out.push(crate::RouteGroup {
            id,
            name: pg.name.clone(),
            domains,
            ips,
            apps,
            ports,
            action,
            enabled: true,
            exit_lock: false,
            candidate_node_ids,
            node_filter,
            probe_url: raw_probe,
            tolerance_ms,
        });
    }
    ClashRouteImport {
        source_groups: proxy_groups,
        groups: out,
        skipped_rules,
        has_rule_providers,
        mapped_load_balance_groups,
    }
}
