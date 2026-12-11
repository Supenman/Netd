use std::io::{self, ErrorKind};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::parser::{NodeKind, NodeProfile};
use crate::routing::{GroupAction, RouteGroup, validate_route_groups};
use crate::singbox;
use crate::xray::build_xray_config_with_nodes;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteMode {
    #[default]
    Global,
    BypassCn,
    Direct,
}

#[derive(Debug, Clone)]
pub struct RenderOptions {
    pub dns_server: String,
    pub strict_dns: bool,
    pub exit_lock: bool,
    pub auto_bypass_lan: bool,
    pub route_mode: RouteMode,
    pub direct_domains: Vec<String>,
    pub proxy_domains: Vec<String>,
    pub block_domains: Vec<String>,
    pub block_ips: Vec<String>,
    pub allow_lan: bool,
    /// Optional `(username, password)` credentials for LAN-exposed proxy listeners (`allow_lan = true`).
    pub lan_auth: Option<(String, String)>,
    /// Build local HTTP/SOCKS listeners even for a plain SOCKS5 upstream.
    pub serve_local_proxy: bool,
    pub sidecar_socks_port: u16,
    pub sidecar_http_port: Option<u16>,
    pub sidecar_manifest: String,
    pub xray_config_path: String,
    pub block_ads: bool,
    pub direct_ips: Vec<String>,
    pub proxy_ips: Vec<String>,
    pub bypass_apps: Vec<String>,
    pub bypass_cidrs: Vec<String>,
    /// Whether the generated tunnel uses process-based SOCKS inbounds.
    pub enable_app_routes: bool,
    pub route_groups: Vec<RouteGroup>,
    pub node_latencies: std::collections::HashMap<String, u64>,
    pub fake_ip: bool,
    pub fake_ip_excludes: Vec<String>,
    /// Optional loopback UDP port where Xray/sing-box exposes its DNS proxy inbound
    /// so TUN DNS queries use the sidecar's encrypted DoH/DoT/DoQ + split DNS engine.
    pub dns_proxy_port: Option<u16>,
    /// Optional Xray access log file path for live connection observability in
    /// System Proxy / Local Port mode.
    pub xray_access_log: Option<String>,
    /// Optional sing-box Clash API controller address (e.g. `127.0.0.1:19090`) for
    /// live connection listing & per-connection termination in System Proxy / Local Port mode.
    pub singbox_clash_api: Option<String>,
    /// Optional shared secret required by the sing-box Clash API (`experimental.clash_api.secret`).
    pub singbox_clash_secret: Option<String>,
    /// Optional explicit sing-box `experimental.cache_file.path` (only set for writable
    /// user-space local cores; omitted for daemon IPC / Low-IL TUN / ephemeral probes).
    pub singbox_cache_file: Option<String>,
    /// Optional directory containing pre-downloaded sing-box binary `.srs` rule-sets
    /// (`geosite-cn.srs`, `geoip-cn.srs`, `geosite-category-ads-all.srs`). When a
    /// `.srs` file exists here, sing-box uses `"type": "local"` for instant offline startup.
    pub singbox_ruleset_dir: Option<String>,
    /// The caller provisions the rule files before launch. The runtime may
    /// read this directory even when the process rendering the config cannot.
    pub singbox_managed_rulesets: bool,
}

impl Default for RenderOptions {
    fn default() -> Self {
        Self {
            dns_server: "1.1.1.1".to_owned(),
            strict_dns: true,
            exit_lock: false,
            auto_bypass_lan: true,
            route_mode: RouteMode::Global,
            direct_domains: Vec::new(),
            proxy_domains: Vec::new(),
            block_domains: Vec::new(),
            block_ips: Vec::new(),
            allow_lan: false,
            lan_auth: None,
            serve_local_proxy: false,
            sidecar_socks_port: 10808,
            sidecar_http_port: None,
            sidecar_manifest: "sidecars/xray.manifest.json".to_owned(),
            xray_config_path: r"C:\ProgramData\Netd\sidecars\xray.local.json".to_owned(),
            block_ads: false,
            direct_ips: Vec::new(),
            proxy_ips: Vec::new(),
            bypass_apps: Vec::new(),
            bypass_cidrs: Vec::new(),
            enable_app_routes: true,
            route_groups: Vec::new(),
            node_latencies: std::collections::HashMap::new(),
            fake_ip: false,
            fake_ip_excludes: Vec::new(),
            dns_proxy_port: None,
            xray_access_log: None,
            singbox_clash_api: None,
            singbox_clash_secret: None,
            singbox_cache_file: None,
            singbox_ruleset_dir: None,
            singbox_managed_rulesets: false,
        }
    }
}

impl RenderOptions {
    pub fn effective_http_port(&self) -> u16 {
        self.sidecar_http_port
            .filter(|&p| p != 0 && p != self.sidecar_socks_port)
            .unwrap_or_else(|| {
                if self.sidecar_socks_port < u16::MAX {
                    self.sidecar_socks_port + 1
                } else {
                    self.sidecar_socks_port - 1
                }
            })
    }

    pub fn lan_auth_ports(&self) -> (u16, u16) {
        let socks = self.sidecar_socks_port;
        let http = self.effective_http_port();
        let is_reserved = |p: u16| {
            p < 1024
                || p == socks
                || p == http
                || p == 10553
                || (11000..11128).contains(&p)
        };
        if let (Some(ls), Some(lh)) = (socks.checked_add(10), http.checked_add(10)) {
            if ls != lh && !is_reserved(ls) && !is_reserved(lh) {
                return (ls, lh);
            }
        }
        if let (Some(ls), Some(lh)) = (socks.checked_sub(10), http.checked_sub(10)) {
            if ls != lh && !is_reserved(ls) && !is_reserved(lh) {
                return (ls, lh);
            }
        }
        let mut picked = [0u16; 2];
        let mut idx = 0usize;
        for p in 20000u16..=65000 {
            if !is_reserved(p) {
                picked[idx] = p;
                idx += 1;
                if idx == 2 {
                    break;
                }
            }
        }
        (picked[0], picked[1])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    DirectSocks5,
    Xray,
    Hysteria2,
    SingBox,
}

#[derive(Debug, Clone)]
pub struct GeneratedConfigs {
    pub netd_toml: String,
    pub xray_json: Option<String>,
    pub engine: EngineKind,
}

/// Renders `netd.local.toml` (and `xray.local.json` when the node requires an
/// external sidecar core such as VLESS/Trojan/Shadowsocks).
pub fn render_node_configs(node: &NodeProfile, opts: &RenderOptions) -> io::Result<GeneratedConfigs> {
    render_node_configs_with_nodes(node, &[], opts)
}

/// Returns `true` if rendering `node` (together with its chained `dialer_proxy_id`
/// relays and any enabled `RouteGroup` target nodes) requires the optional `sing-box`
/// full-protocol extension core rather than the built-in MIT/MPL Xray/Hysteria2 cores.
impl NodeKind {
    /// Returns true for UDP-based proxy protocols whose reachability and latency
    /// cannot be accurately measured with a raw TCP handshake (`tcp_ping_ms`).
    pub fn is_udp_protocol(&self) -> bool {
        matches!(
            self,
            NodeKind::Hysteria2 { .. }
                | NodeKind::Hysteria1 { .. }
                | NodeKind::Tuic { .. }
                | NodeKind::WireGuard { .. }
                | NodeKind::Masque { .. }
        )
    }

    /// Returns true if this Hysteria2 node uses `allow_insecure: true` without
    /// a pinned certificate SHA-256 (Xray-core v26.11.9 removed `allowInsecure`,
    /// so unpinned self-signed Hy2 nodes fall back to `hysteria.exe` or `sing-box`).
    fn is_unpinned_insecure_hy2(&self) -> bool {
        matches!(
            self,
            NodeKind::Hysteria2 {
                allow_insecure: true,
                pin_sha256: None,
                ..
            }
        )
    }
}

impl NodeProfile {
    pub fn is_udp_protocol(&self) -> bool {
        self.kind.is_udp_protocol()
    }

    pub fn protocol_label(&self) -> &'static str {
        match &self.kind {
            NodeKind::Vless { .. } => "VLESS",
            NodeKind::Vmess { .. } => "VMess",
            NodeKind::Trojan { .. } => "Trojan",
            NodeKind::Shadowsocks { .. } => "SS",
            NodeKind::Socks5 { .. } => "SOCKS5",
            NodeKind::Http { .. } => "HTTP",
            NodeKind::WireGuard { .. } => "WireGuard",
            NodeKind::Hysteria2 { .. } => "Hysteria2",
            NodeKind::AnyTls { .. } => "AnyTLS",
            NodeKind::Tuic { .. } => "TUIC",
            NodeKind::ShadowTls { .. } => "ShadowTLS",
            NodeKind::Hysteria1 { .. } => "Hysteria1",
            NodeKind::Ssh { .. } => "SSH",
            NodeKind::Masque { .. } => "MASQUE",
        }
    }
}

pub fn needs_singbox(
    node: &NodeProfile,
    all_nodes: &[NodeProfile],
    opts: &RenderOptions,
) -> bool {
    let mut visited = std::collections::HashSet::new();
    let mut stack: Vec<&NodeProfile> = vec![node];
    let primary_is_legacy_hy2 = node.kind.is_unpinned_insecure_hy2();
    let mut has_secondary_node = false;
    let mut secondary_has_legacy_hy2 = false;

    for g in &opts.route_groups {
        if !g.applies_in(opts.route_mode) || !g.has_rules(opts.enable_app_routes) {
            continue;
        }
        match &g.action {
            GroupAction::Node(nid) if nid != &node.id => {
                if let Some(target) = all_nodes.iter().find(|n| n.id == *nid) {
                    has_secondary_node = true;
                    if target.kind.is_unpinned_insecure_hy2() {
                        secondary_has_legacy_hy2 = true;
                    }
                    stack.push(target);
                }
            }
            GroupAction::AutoFastest | GroupAction::Fallback => {
                let picked = if matches!(&g.action, GroupAction::Fallback) {
                    g.resolve_fallback(all_nodes, &opts.node_latencies, false)
                } else {
                    g.resolve_auto_fastest(all_nodes, &opts.node_latencies, false)
                };
                if let Some(target) = picked
                    && target.id != node.id
                {
                    has_secondary_node = true;
                    if target.kind.is_unpinned_insecure_hy2() {
                        secondary_has_legacy_hy2 = true;
                    }
                    stack.push(target);
                }
            }
            _ => {}
        }
    }

    if primary_is_legacy_hy2 && (node.dialer_proxy_id.is_some() || has_secondary_node) {
        return true;
    }
    if !primary_is_legacy_hy2 && secondary_has_legacy_hy2 {
        return true;
    }

    while let Some(cur) = stack.pop() {
        if !visited.insert(cur.id.as_str()) {
            continue;
        }
        if cur.kind.requires_singbox() {
            return true;
        }
        if let Some(relay_ref) = cur.dialer_proxy_id.as_deref() {
            let trimmed = relay_ref.trim();
            if let Some(relay) = all_nodes
                .iter()
                .find(|n| n.id == trimmed || n.name.eq_ignore_ascii_case(trimmed))
            {
                if matches!(relay.kind, NodeKind::Hysteria2 { .. }) {
                    return true;
                }
                stack.push(relay);
            }
        }
    }
    false
}

fn format_hy2_server(host: &str, port: u16, mport: Option<&str>) -> String {
    let base_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if let Some(mp) = mport.map(str::trim).filter(|s| !s.is_empty()) {
        format!("{base_host}:{port},{mp}")
    } else {
        format!("{base_host}:{port}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DnsUpstream {
    Plain(IpAddr),
    Doh {
        url: String,
        host: String,
        port: u16,
        path: String,
    },
    Dot {
        host: String,
        port: u16,
    },
    Doq {
        host: String,
        port: u16,
    },
}

impl DnsUpstream {
    pub(crate) fn fallback_ip(&self) -> IpAddr {
        match self {
            Self::Plain(ip) => *ip,
            Self::Doh { host, .. } | Self::Dot { host, .. } | Self::Doq { host, .. } => {
                host.trim_matches(|c| c == '[' || c == ']')
                    .parse::<IpAddr>()
                    .unwrap_or_else(|_| IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)))
            }
        }
    }

    pub(crate) fn xray_address(&self) -> String {
        match self {
            Self::Plain(ip) => ip.to_string(),
            Self::Doh { url, .. } => url.clone(),
            Self::Dot { host, port } => {
                if *port == 853 {
                    format!("tls://{host}")
                } else {
                    format!("tls://{host}:{port}")
                }
            }
            Self::Doq { host, port } => {
                if *port == 853 {
                    format!("quic://{host}")
                } else {
                    format!("quic://{host}:{port}")
                }
            }
        }
    }

    pub(crate) fn needs_bootstrap(&self) -> bool {
        match self {
            Self::Plain(_) => false,
            Self::Doh { host, .. } | Self::Dot { host, .. } | Self::Doq { host, .. } => {
                host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>().is_err()
            }
        }
    }
}

fn split_host_port_default(authority: &str, default_port: u16) -> io::Result<(String, u16)> {
    let a = authority.trim();
    if a.is_empty() || a.chars().any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '\\') {
        return Err(io::Error::new(ErrorKind::InvalidInput, "invalid DNS host"));
    }
    if let Some(rest) = a.strip_prefix('[') {
        let (h, tail) = rest
            .split_once(']')
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "unclosed IPv6 bracket in DNS"))?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "invalid DNS port"))?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid DNS authority"));
        };
        return Ok((h.to_owned(), port));
    }
    if let Some((h, p)) = a.rsplit_once(':') {
        if !h.is_empty() && !h.contains(':') {
            let port = p
                .parse::<u16>()
                .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "invalid DNS port"))?;
            return Ok((h.to_owned(), port));
        }
    }
    Ok((a.to_owned(), default_port))
}

/// Parses either a plain IPv4/IPv6 address or an encrypted DNS URL
/// (`https://...`, `tls://...`, `quic://...`).
pub(crate) fn parse_dns_upstream(raw: &str) -> io::Result<DnsUpstream> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidInput, "dns_server cannot be empty"));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(DnsUpstream::Plain(ip));
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("https://") {
        let after = &s["https://".len()..];
        let (auth, path) = match after.find('/') {
            Some(idx) => (&after[..idx], after[idx..].to_owned()),
            None => (after, "/dns-query".to_owned()),
        };
        let (host, port) = split_host_port_default(auth, 443)?;
        return Ok(DnsUpstream::Doh {
            url: s.to_owned(),
            host,
            port,
            path: if path.is_empty() { "/dns-query".to_owned() } else { path },
        });
    }
    if lower.starts_with("tls://") {
        let after = &s["tls://".len()..];
        let auth = after.split('/').next().unwrap_or(after);
        let (host, port) = split_host_port_default(auth, 853)?;
        return Ok(DnsUpstream::Dot { host, port });
    }
    if lower.starts_with("quic://") {
        let after = &s["quic://".len()..];
        let auth = after.split('/').next().unwrap_or(after);
        let (host, port) = split_host_port_default(auth, 853)?;
        return Ok(DnsUpstream::Doq { host, port });
    }
    Err(io::Error::new(
        ErrorKind::InvalidInput,
        "dns_server must be an IP address or https:// / tls:// / quic:// URL",
    ))
}

fn append_runtime_toml(
    toml: &mut String,
    node: &NodeProfile,
    all_nodes: &[NodeProfile],
    opts: &RenderOptions,
    supports_dns_proxy: bool,
) {
    append_bypass_toml(toml, opts);
    if opts.fake_ip {
        toml.push_str("fake_ip = true\n");
        let mut excludes: Vec<String> = Vec::new();
        let mut push_host = |h: &str| {
            let trimmed = h.trim().trim_matches(|c| c == '[' || c == ']');
            if !trimmed.is_empty()
                && trimmed.parse::<IpAddr>().is_err()
                && !excludes.iter().any(|e| e.eq_ignore_ascii_case(trimmed))
            {
                excludes.push(trimmed.to_owned());
            }
        };
        push_host(&node.host);
        if let Some(relay_ref) = node.dialer_proxy_id.as_deref() {
            if let Some(relay) = all_nodes
                .iter()
                .find(|n| n.id == relay_ref || n.name.eq_ignore_ascii_case(relay_ref))
            {
                push_host(&relay.host);
            }
        }
        for e in &opts.fake_ip_excludes {
            push_host(e);
        }
        if !excludes.is_empty() {
            let list = excludes
                .iter()
                .map(|e| format!("\"{}\"", escape_toml(e)))
                .collect::<Vec<_>>()
                .join(", ");
            toml.push_str(&format!("fake_ip_excludes = [{list}]\n"));
        }
    }
    if supports_dns_proxy {
        if let Some(port) = opts.dns_proxy_port.filter(|p| *p != 0) {
            toml.push_str(&format!("dns_proxy = \"127.0.0.1:{port}\"\n"));
        }
    }
}

fn app_listener_ports(opts: &RenderOptions) -> io::Result<Vec<Option<u16>>> {
    let mut available = (11000..11128).filter(|port| {
        *port != opts.sidecar_socks_port
            && *port != opts.sidecar_socks_port.saturating_add(1)
            && Some(*port) != opts.dns_proxy_port
    });
    opts.route_groups
        .iter()
        .map(|group| {
            if opts.enable_app_routes && group.applies_in(opts.route_mode) && !group.apps.is_empty() {
                available.next().map(Some).ok_or_else(|| {
                    io::Error::new(ErrorKind::InvalidInput, "启用应用规则的路由组过多")
                })
            } else {
                Ok(None)
            }
        })
        .collect()
}

fn append_app_routes(toml: &mut String, opts: &RenderOptions, ports: &[Option<u16>]) {
    for (group, port) in opts.route_groups.iter().zip(ports) {
        let Some(port) = port else { continue };
        let apps = group.apps.iter()
            .map(|app| format!("\"{}\"", escape_toml(app.trim())))
            .collect::<Vec<_>>()
            .join(", ");
        toml.push_str(&format!(
            "\n[[app_routes]]\nport = {port}\nname = \"{}\"\napps = [{apps}]\n",
            escape_toml(&group.name),
        ));
    }
}

/// Renders `netd.local.toml` and sidecar config (`xray.local.json`) with full awareness of
/// secondary nodes referenced by purpose-based `RouteGroup`s, chained `dialer_proxy_id`,
/// and automatic engine selection (`Xray` / `Hysteria2` / `DirectSocks5` / `SingBox`).
pub fn render_node_configs_with_nodes(
    node: &NodeProfile,
    all_nodes: &[NodeProfile],
    opts: &RenderOptions,
) -> io::Result<GeneratedConfigs> {
    let dns_upstream = parse_dns_upstream(&opts.dns_server)?;
    if node.host.is_empty()
        || node
            .host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\\')
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "node.host contains forbidden characters",
        ));
    }
    validate_route_groups(&opts.route_groups)?;
    let app_ports = app_listener_ports(opts)?;
    let has_extended_rules = opts.route_groups.iter().zip(&app_ports)
        .any(|(g, app_port)| app_port.is_some() || (g.applies_in(opts.route_mode) && !g.ports.is_empty()));
    let dns_str = dns_upstream.fallback_ip().to_string();

    if needs_singbox(node, all_nodes, opts) || (node.kind.is_unpinned_insecure_hy2() && has_extended_rules) {
        let (sb_val, bypass_ips) = singbox::build_singbox_config_with_nodes(node, all_nodes, opts, &app_ports)?;
        let sb_json = serde_json::to_string_pretty(&sb_val).map_err(io::Error::other)?;
        let mut toml = format!(
            "upstream = \"127.0.0.1:{}\"\ndns_server = \"{}\"\nstrict_dns = {}\nexit_lock = {}\nauto_bypass_lan = {}\n",
            opts.sidecar_socks_port,
            escape_toml(&dns_str),
            opts.strict_dns,
            opts.exit_lock,
            opts.auto_bypass_lan,
        );
        append_runtime_toml(&mut toml, node, all_nodes, opts, true);
        append_app_routes(&mut toml, opts, &app_ports);
        toml.push_str(&format!(
            "\n[sidecar]\nmanifest = \"sidecars/sing-box.manifest.json\"\nargs = [\"run\", \"-c\", \"{}\"]\n",
            escape_toml(&opts.xray_config_path),
        ));
        if !bypass_ips.is_empty() {
            let list = bypass_ips
                .iter()
                .map(|ip| format!("\"{ip}\""))
                .collect::<Vec<_>>()
                .join(", ");
            toml.push_str(&format!("extra_bypass_ips = [{list}]\n"));
        }
        return Ok(GeneratedConfigs {
            netd_toml: toml,
            xray_json: Some(sb_json),
            engine: EngineKind::SingBox,
        });
    }

    let requires_policy_engine = opts.route_mode != RouteMode::Global
        || opts.block_ads
        || !opts.block_domains.is_empty()
        || !opts.block_ips.is_empty()
        || !opts.direct_domains.is_empty()
        || !opts.direct_ips.is_empty()
        || !opts.proxy_domains.is_empty()
        || !opts.proxy_ips.is_empty()
        || opts.route_groups.iter().any(|group| {
            group.applies_in(opts.route_mode) && group.has_rules(opts.enable_app_routes)
        })
        || (opts.dns_proxy_port.is_some_and(|port| port != 0)
            && !matches!(dns_upstream, DnsUpstream::Plain(_)));

    match &node.kind {
        NodeKind::Socks5 {
            username,
            password,
            tls: false,
            ..
        } if node.dialer_proxy_id.is_none() && !opts.serve_local_proxy && !requires_policy_engine => {
            let upstream = format_host_port(&node.host, node.port);
            let mut toml = format!(
                "upstream = \"{}\"\ndns_server = \"{}\"\nstrict_dns = {}\nexit_lock = {}\nauto_bypass_lan = {}\n",
                escape_toml(&upstream),
                escape_toml(&dns_str),
                opts.strict_dns,
                opts.exit_lock,
                opts.auto_bypass_lan
            );
            if let (Some(u), Some(p)) = (username, password) {
                toml.push_str(&format!(
                    "username = \"{}\"\npassword = \"{}\"\n",
                    escape_toml(u),
                    escape_toml(p)
                ));
            }
            append_runtime_toml(&mut toml, node, all_nodes, opts, false);
            Ok(GeneratedConfigs {
                netd_toml: toml,
                xray_json: None,
                engine: EngineKind::DirectSocks5,
            })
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
        } if *allow_insecure && pin_sha256.is_none() && node.dialer_proxy_id.is_none() => {
            let http_port = opts.effective_http_port();
            let mut tls_obj = json!({
                "sni": sni.as_deref().unwrap_or(&node.host),
                "insecure": *allow_insecure,
            });
            if let Some(pin) = pin_sha256 {
                if !pin.trim().is_empty() {
                    tls_obj["pinSHA256"] = json!(pin.trim());
                }
            }
            let mut socks5_obj = json!({
                "listen": format!("{}:{}", if opts.allow_lan { "0.0.0.0" } else { "127.0.0.1" }, opts.sidecar_socks_port),
            });
            let mut http_obj = json!({
                "listen": format!("{}:{}", if opts.allow_lan { "0.0.0.0" } else { "127.0.0.1" }, http_port),
            });
            if opts.allow_lan {
                if let Some((user, pass)) = opts.lan_auth.as_ref() {
                    socks5_obj["username"] = json!(user);
                    socks5_obj["password"] = json!(pass);
                    http_obj["username"] = json!(user);
                    http_obj["password"] = json!(pass);
                }
            }
            let mut hy = json!({
                "server": format_hy2_server(&node.host, node.port, mport.as_deref()),
                "auth": password,
                "tls": tls_obj,
                "socks5": socks5_obj,
                "http": http_obj,
            });
            if up_mbps.is_some() || down_mbps.is_some() {
                let mut bw = serde_json::Map::new();
                if let Some(u) = up_mbps {
                    bw.insert("up".to_owned(), json!(format!("{u} mbps")));
                }
                if let Some(d) = down_mbps {
                    bw.insert("down".to_owned(), json!(format!("{d} mbps")));
                }
                hy["bandwidth"] = serde_json::Value::Object(bw);
            }
            if let Some(o) = obfs {
                if !o.is_empty() {
                    hy["obfs"] = json!({
                        "type": o,
                        "salamander": { "password": obfs_password.as_deref().unwrap_or("") }
                    });
                }
            }
            let acl_inline = build_hysteria2_acl(opts);
            if !acl_inline.is_empty() {
                hy["acl"] = json!({ "inline": acl_inline });
            }
            let hy_json = serde_json::to_string_pretty(&hy).map_err(io::Error::other)?;
            let mut toml = format!(
                "upstream = \"127.0.0.1:{}\"\ndns_server = \"{}\"\nstrict_dns = {}\nexit_lock = {}\nauto_bypass_lan = {}\n",
                opts.sidecar_socks_port,
                escape_toml(&dns_str),
                opts.strict_dns,
                opts.exit_lock,
                opts.auto_bypass_lan,
            );
            if opts.allow_lan {
                if let Some((user, pass)) = opts.lan_auth.as_ref() {
                    toml.push_str(&format!(
                        "username = \"{}\"\npassword = \"{}\"\n",
                        escape_toml(user),
                        escape_toml(pass)
                    ));
                }
            }
            append_runtime_toml(&mut toml, node, all_nodes, opts, false);
            toml.push_str(&format!(
                "\n[sidecar]\nmanifest = \"sidecars/hysteria.manifest.json\"\nargs = [\"client\", \"-c\", \"{}\"]\n",
                escape_toml(&opts.xray_config_path),
            ));
            let bypass_ips = resolve_host_bypass_ips(&node.host, node.port);
            if !bypass_ips.is_empty() {
                let list = bypass_ips
                    .iter()
                    .map(|ip| format!("\"{ip}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                toml.push_str(&format!("extra_bypass_ips = [{list}]\n"));
            }
            Ok(GeneratedConfigs {
                netd_toml: toml,
                xray_json: Some(hy_json),
                engine: EngineKind::Hysteria2,
            })
        }
        _ => {
            let (xray_val, bypass_ips) = build_xray_config_with_nodes(node, all_nodes, opts, &app_ports)?;
            let xray_json = serde_json::to_string_pretty(&xray_val).map_err(io::Error::other)?;
            let mut toml = format!(
                "upstream = \"127.0.0.1:{}\"\ndns_server = \"{}\"\nstrict_dns = {}\nexit_lock = {}\nauto_bypass_lan = {}\n",
                opts.sidecar_socks_port,
                escape_toml(&dns_str),
                opts.strict_dns,
                opts.exit_lock,
                opts.auto_bypass_lan,
            );
            append_runtime_toml(&mut toml, node, all_nodes, opts, true);
            append_app_routes(&mut toml, opts, &app_ports);
            toml.push_str(&format!(
                "\n[sidecar]\nmanifest = \"{}\"\nargs = [\"run\", \"-c\", \"{}\"]\n",
                escape_toml(&opts.sidecar_manifest),
                escape_toml(&opts.xray_config_path),
            ));
            if !bypass_ips.is_empty() {
                let list = bypass_ips
                    .iter()
                    .map(|ip| format!("\"{ip}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                toml.push_str(&format!("extra_bypass_ips = [{list}]\n"));
            }
            Ok(GeneratedConfigs {
                netd_toml: toml,
                xray_json: Some(xray_json),
                engine: EngineKind::Xray,
            })
        }
    }
}

fn format_hy2_domain_matcher(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with("geosite:") || s.starts_with("regexp:") || s.starts_with("keyword:") {
        return None;
    }
    if let Some(full) = s.strip_prefix("full:") {
        Some(full.trim().to_owned())
    } else if let Some(dom) = s.strip_prefix("domain:") {
        Some(format!("suffix:{}", dom.trim()))
    } else {
        Some(format!("suffix:{s}"))
    }
}

pub(crate) fn build_hysteria2_acl(opts: &RenderOptions) -> Vec<String> {
    let mut lines = Vec::new();
    if opts.route_mode == RouteMode::Direct {
        // Exit-locked groups still route through Hysteria2 or reject even in Direct mode.
        for g in &opts.route_groups {
            if !g.enabled || !g.exit_lock {
                continue;
            }
            let act = match g.action {
                GroupAction::Block => "reject",
                GroupAction::Direct => "direct",
                _ => "proxy",
            };
            for d in &g.domains {
                if let Some(m) = format_hy2_domain_matcher(d) {
                    lines.push(format!("{act}({m})"));
                }
            }
            for ip in &g.ips {
                let ip = ip.trim();
                if !ip.is_empty() {
                    lines.push(format!("{act}({ip})"));
                }
            }
        }
        lines.push("direct(all)".to_owned());
        return lines;
    }

    for ip in &opts.block_ips {
        if !ip.trim().is_empty() {
            lines.push(format!("reject({})", ip.trim()));
        }
    }
    for d in &opts.block_domains {
        if let Some(m) = format_hy2_domain_matcher(d) {
            lines.push(format!("reject({m})"));
        }
    }
    for ip in &opts.proxy_ips {
        if !ip.trim().is_empty() {
            lines.push(format!("proxy({})", ip.trim()));
        }
    }
    for d in &opts.proxy_domains {
        if let Some(m) = format_hy2_domain_matcher(d) {
            lines.push(format!("proxy({m})"));
        }
    }
    for cidr in crate::routing::valid_bypass_cidrs(&opts.bypass_cidrs) {
        lines.push(format!("direct({})", cidr));
    }
    for ip in &opts.direct_ips {
        if !ip.trim().is_empty() {
            lines.push(format!("direct({})", ip.trim()));
        }
    }
    for d in &opts.direct_domains {
        if let Some(m) = format_hy2_domain_matcher(d) {
            lines.push(format!("direct({m})"));
        }
    }
    for g in &opts.route_groups {
        if !g.enabled {
            continue;
        }
        let act = match g.action {
            GroupAction::Block => "reject",
            GroupAction::Direct => "direct",
            _ => "proxy",
        };
        for d in &g.domains {
            if let Some(m) = format_hy2_domain_matcher(d) {
                lines.push(format!("{act}({m})"));
            }
        }
        for ip in &g.ips {
            if !ip.trim().is_empty() {
                lines.push(format!("{act}({})", ip.trim()));
            }
        }
    }
    // Always keep LAN / private / Tailscale developer networks direct.
    for cidr in [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    ] {
        lines.push(format!("direct({cidr})"));
    }
    for suffix in ["local", "lan", "localhost", "internal", "ts.net"] {
        lines.push(format!("direct(suffix:{suffix})"));
    }
    if opts.route_mode == RouteMode::BypassCn {
        lines.push("direct(suffix:cn)".to_owned());
    }
    lines
}

pub(crate) fn resolve_host_bypass_ips(host: &str, port: u16) -> Vec<IpAddr> {
    let bare = host.trim().trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            Vec::new()
        } else {
            vec![ip]
        };
    }
    let mut out = Vec::new();
    if let Ok(addrs) = std::net::ToSocketAddrs::to_socket_addrs(&(bare, port)) {
        for addr in addrs {
            let ip = addr.ip();
            if !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !out.contains(&ip)
            {
                out.push(ip);
                if out.len() >= 8 {
                    break;
                }
            }
        }
    }
    out
}

fn append_bypass_toml(toml: &mut String, opts: &RenderOptions) {
    let valid_apps: Vec<String> = opts
        .bypass_apps
        .iter()
        .map(|s| s.trim())
        .filter(|s| s.len() > 3 && s.as_bytes().get(1) == Some(&b':'))
        .map(|s| format!("\"{}\"", escape_toml(s)))
        .collect();
    if !valid_apps.is_empty() {
        toml.push_str(&format!("dns_bypass_apps = [{}]\n", valid_apps.join(", ")));
    }
    let valid_cidrs: Vec<String> = opts
        .bypass_cidrs
        .iter()
        .map(|s| s.trim())
        .filter(|s| s.contains('/'))
        .map(|s| format!("\"{}\"", escape_toml(s)))
        .collect();
    if !valid_cidrs.is_empty() {
        toml.push_str(&format!("bypass_cidrs = [{}]\n", valid_cidrs.join(", ")));
    }
}

pub(crate) fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(crate) fn escape_toml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
