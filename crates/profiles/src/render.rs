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
    pub block_webrtc: bool,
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
    /// Optional controlled RFC 7396 Merge Patch or RFC 6902 JSON Patch applied
    /// to generated core JSON (after validation against protected paths).
    pub config_override_patch: Option<String>,
    /// When `sing-box` is installed, route TLS nodes with `allow_insecure: true`
    /// through `sing-box` because Xray-core v26.11.9 removed `allowInsecure`.
    pub prefer_singbox_for_insecure: bool,
    /// Optional directory containing `geoip.dat` and `geosite.dat` for cores that
    /// accept explicit GeoIP/GeoSite file paths (such as Hysteria2 ACL).
    pub geodata_dir: Option<String>,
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
            block_webrtc: false,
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
            config_override_patch: None,
            prefer_singbox_for_insecure: false,
            geodata_dir: None,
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

    /// Returns true if this node requires TLS certificate verification bypass
    /// (`allow_insecure: true`) on a protocol that Xray v26.11.9 no longer allows.
    pub fn has_allow_insecure(&self) -> bool {
        match self {
            NodeKind::Vless {
                security,
                allow_insecure: true,
                ..
            } => security
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("tls")),
            NodeKind::Vmess {
                security,
                allow_insecure: true,
                ..
            } => security
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("tls")),
            NodeKind::Trojan {
                allow_insecure: true,
                ..
            } => true,
            NodeKind::Http {
                tls: true,
                allow_insecure: true,
                ..
            } => true,
            NodeKind::Socks5 {
                tls: true,
                allow_insecure: true,
                ..
            } => true,
            _ => false,
        }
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

    if primary_is_legacy_hy2
        && (node.dialer_proxy_id.is_some()
            || has_secondary_node
            || (opts.prefer_singbox_for_insecure && opts.allow_lan && opts.lan_auth.is_some()))
    {
        return true;
    }
    if !primary_is_legacy_hy2 && secondary_has_legacy_hy2 {
        return true;
    }

    while let Some(cur) = stack.pop() {
        if !visited.insert(cur.id.as_str()) {
            continue;
        }
        if cur.kind.requires_singbox()
            || (opts.prefer_singbox_for_insecure && cur.kind.has_allow_insecure())
        {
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
                let h = if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]")
                } else {
                    host.clone()
                };
                if *port == 853 {
                    format!("tls://{h}")
                } else {
                    format!("tls://{h}:{port}")
                }
            }
            Self::Doq { host, port } => {
                let h = if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]")
                } else {
                    host.clone()
                };
                if *port == 853 {
                    format!("quic://{h}")
                } else {
                    format!("quic://{h}:{port}")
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
    let http_port = opts.effective_http_port();
    let mut available = (11000..11128).filter(|port| {
        *port != opts.sidecar_socks_port
            && *port != http_port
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
        let (mut sb_val, bypass_ips) = singbox::build_singbox_config_with_nodes(node, all_nodes, opts, &app_ports)?;
        if let Some(patch) = opts.config_override_patch.as_deref() {
            let _ = apply_config_override_patch(EngineKind::SingBox, &mut sb_val, patch)?;
        }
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
        || opts.block_webrtc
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
            && !matches!(dns_upstream, DnsUpstream::Plain(_)))
        || opts
            .config_override_patch
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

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
            if up_mbps.is_some_and(|u| u > 0) || down_mbps.is_some_and(|d| d > 0) {
                let mut bw = serde_json::Map::new();
                if let Some(u) = up_mbps.filter(|u| *u > 0) {
                    bw.insert("up".to_owned(), json!(format!("{u} mbps")));
                }
                if let Some(d) = down_mbps.filter(|d| *d > 0) {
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
            let geodata_dir = opts
                .geodata_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let acl_inline = build_hysteria2_acl(opts);
            if !acl_inline.is_empty() {
                let mut acl_obj = serde_json::Map::new();
                acl_obj.insert("inline".to_owned(), json!(acl_inline));
                if let Some(dir) = geodata_dir {
                    let base = std::path::Path::new(dir);
                    acl_obj.insert(
                        "geoip".to_owned(),
                        json!(base.join("geoip.dat").to_string_lossy()),
                    );
                    acl_obj.insert(
                        "geosite".to_owned(),
                        json!(base.join("geosite.dat").to_string_lossy()),
                    );
                }
                hy["acl"] = serde_json::Value::Object(acl_obj);
            }
            if let Some(patch) = opts.config_override_patch.as_deref() {
                let _ = apply_config_override_patch(EngineKind::Hysteria2, &mut hy, patch)?;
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
            let (mut xray_val, bypass_ips) = build_xray_config_with_nodes(node, all_nodes, opts, &app_ports)?;
            if let Some(patch) = opts.config_override_patch.as_deref() {
                let _ = apply_config_override_patch(EngineKind::Xray, &mut xray_val, patch)?;
            }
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

fn format_hy2_domain_matcher(raw: &str, allow_geosite: bool) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with("regexp:") || s.starts_with("keyword:") {
        return None;
    }
    if s.starts_with("geosite:") {
        return allow_geosite.then(|| s.to_owned());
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
    let has_geodata = opts
        .geodata_dir
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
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
                if let Some(m) = format_hy2_domain_matcher(d, has_geodata) {
                    lines.push(format!("{act}({m})"));
                }
            }
            for ip in &g.ips {
                let ip = ip.trim();
                if !ip.is_empty() && (has_geodata || !ip.starts_with("geoip:")) {
                    lines.push(format!("{act}({ip})"));
                }
            }
        }
        lines.push("direct(all)".to_owned());
        return lines;
    }

    for ip in &opts.block_ips {
        let ip = ip.trim();
        if !ip.is_empty() && (has_geodata || !ip.starts_with("geoip:")) {
            lines.push(format!("reject({ip})"));
        }
    }
    for d in &opts.block_domains {
        if let Some(m) = format_hy2_domain_matcher(d, has_geodata) {
            lines.push(format!("reject({m})"));
        }
    }
    for ip in &opts.proxy_ips {
        let ip = ip.trim();
        if !ip.is_empty() && (has_geodata || !ip.starts_with("geoip:")) {
            lines.push(format!("proxy({ip})"));
        }
    }
    for d in &opts.proxy_domains {
        if let Some(m) = format_hy2_domain_matcher(d, has_geodata) {
            lines.push(format!("proxy({m})"));
        }
    }
    for cidr in crate::routing::valid_bypass_cidrs(&opts.bypass_cidrs) {
        lines.push(format!("direct({})", cidr));
    }
    for ip in &opts.direct_ips {
        let ip = ip.trim();
        if !ip.is_empty() && (has_geodata || !ip.starts_with("geoip:")) {
            lines.push(format!("direct({ip})"));
        }
    }
    for d in &opts.direct_domains {
        if let Some(m) = format_hy2_domain_matcher(d, has_geodata) {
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
            if let Some(m) = format_hy2_domain_matcher(d, has_geodata) {
                lines.push(format!("{act}({m})"));
            }
        }
        for ip in &g.ips {
            let ip = ip.trim();
            if !ip.is_empty() && (has_geodata || !ip.starts_with("geoip:")) {
                lines.push(format!("{act}({ip})"));
            }
        }
    }
    if opts.block_ads && has_geodata {
        lines.push("reject(geosite:category-ads-all)".to_owned());
    }
    if opts.block_webrtc {
        for port in ["udp/3478", "udp/5349", "udp/19302"] {
            lines.push(format!("reject(all, {port})"));
        }
        for domain in [
            "stun.l.google.com",
            "stun1.l.google.com",
            "stun2.l.google.com",
            "stun3.l.google.com",
            "stun4.l.google.com",
            "stun.miwifi.com",
            "stun.qq.com",
            "stun.cloudflare.com",
            "global.stun.twilio.com",
        ] {
            lines.push(format!("reject(suffix:{domain})"));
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
        if has_geodata {
            lines.push("direct(geosite:cn)".to_owned());
            lines.push("direct(geoip:cn)".to_owned());
        }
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
        .filter(|s| crate::routing::valid_app_selector(s))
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

pub const CONFIG_PATCH_MAX_BYTES: usize = 32 * 1024;

pub fn protected_config_paths(engine: EngineKind) -> &'static [&'static str] {
    match engine {
        EngineKind::Xray | EngineKind::DirectSocks5 => &["/inbounds", "/api"],
        EngineKind::SingBox => &["/inbounds", "/experimental/clash_api"],
        EngineKind::Hysteria2 => &["/socks5", "/http"],
    }
}

fn unescape_json_pointer(raw: &str) -> io::Result<Vec<String>> {
    if raw.is_empty() || !raw.starts_with('/') {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("RFC 6902 patch path must start with '/': `{raw}`"),
        ));
    }
    let mut out = Vec::new();
    for seg in raw[1..].split('/') {
        let mut decoded = String::with_capacity(seg.len());
        let mut chars = seg.chars();
        while let Some(ch) = chars.next() {
            if ch == '~' {
                match chars.next() {
                    Some('1') => decoded.push('/'),
                    Some('0') => decoded.push('~'),
                    _ => {
                        return Err(io::Error::new(
                            ErrorKind::InvalidInput,
                            format!("invalid JSON Pointer escape in `{raw}`"),
                        ));
                    }
                }
            } else {
                decoded.push(ch);
            }
        }
        out.push(decoded);
    }
    Ok(out)
}

pub fn validate_config_override_patch(raw: &str) -> io::Result<Option<serde_json::Value>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > CONFIG_PATCH_MAX_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("config_override_patch exceeds {CONFIG_PATCH_MAX_BYTES} bytes limit"),
        ));
    }
    let val: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| io::Error::new(ErrorKind::InvalidInput, format!("invalid JSON patch: {e}")))?;
    match &val {
        serde_json::Value::Object(_) => Ok(Some(val)),
        serde_json::Value::Array(ops) => {
            for (idx, item) in ops.iter().enumerate() {
                let obj = item.as_object().ok_or_else(|| {
                    io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("RFC 6902 patch op #{idx} must be an object"),
                    )
                })?;
                let op = obj.get("op").and_then(|v| v.as_str()).ok_or_else(|| {
                    io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("RFC 6902 patch op #{idx} missing string `op`"),
                    )
                })?;
                if !matches!(op, "add" | "replace" | "remove") {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("unsupported RFC 6902 op `{op}` (allowed: add, replace, remove)"),
                    ));
                }
                let path = obj.get("path").and_then(|v| v.as_str()).ok_or_else(|| {
                    io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("RFC 6902 patch op #{idx} missing string `path`"),
                    )
                })?;
                let _ = unescape_json_pointer(path)?;
                if matches!(op, "add" | "replace") && !obj.contains_key("value") {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("RFC 6902 `{op}` op at `{path}` missing `value`"),
                    ));
                }
            }
            Ok(Some(val))
        }
        _ => Err(io::Error::new(
            ErrorKind::InvalidInput,
            "config override patch must be a JSON object (Merge Patch) or array (RFC 6902)",
        )),
    }
}

fn check_merge_patch_protected(
    map: &serde_json::Map<String, serde_json::Value>,
    segments: &[&str],
    full_path: &str,
) -> io::Result<()> {
    let Some((&head, tail)) = segments.split_first() else {
        return Ok(());
    };
    let Some(val) = map.get(head) else {
        return Ok(());
    };
    if tail.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("protected path `{full_path}` cannot be overridden"),
        ));
    }
    match val {
        serde_json::Value::Object(child) => check_merge_patch_protected(child, tail, full_path),
        _ => Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("protected path `{full_path}` cannot be removed or replaced via parent override"),
        )),
    }
}

fn check_patch_protected_paths(engine: EngineKind, patch: &serde_json::Value) -> io::Result<()> {
    let protected = protected_config_paths(engine);
    match patch {
        serde_json::Value::Object(map) => {
            for &prot in protected {
                let segs: Vec<&str> = prot.trim_start_matches('/').split('/').collect();
                check_merge_patch_protected(map, &segs, prot)?;
            }
        }
        serde_json::Value::Array(ops) => {
            for item in ops {
                let path = item.get("path").and_then(|v| v.as_str()).unwrap_or("");
                let segs = unescape_json_pointer(path)?;
                let norm = format!("/{}", segs.join("/"));
                for &prot in protected {
                    if norm == prot
                        || norm.starts_with(&format!("{prot}/"))
                        || (norm != "/" && prot.starts_with(&format!("{norm}/")))
                    {
                        return Err(io::Error::new(
                            ErrorKind::InvalidInput,
                            format!("protected path `{prot}` cannot be modified (`{path}`)"),
                        ));
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn apply_merge_patch(target: &mut serde_json::Value, patch: serde_json::Value) {
    match patch {
        serde_json::Value::Object(patch_map) => {
            if !target.is_object() {
                *target = serde_json::Value::Object(serde_json::Map::new());
            }
            if let Some(target_map) = target.as_object_mut() {
                for (k, v) in patch_map {
                    if v.is_null() {
                        target_map.remove(&k);
                    } else if let Some(existing) = target_map.get_mut(&k) {
                        apply_merge_patch(existing, v);
                    } else {
                        let mut fresh = serde_json::Value::Object(serde_json::Map::new());
                        if v.is_object() {
                            apply_merge_patch(&mut fresh, v);
                            target_map.insert(k, fresh);
                        } else {
                            target_map.insert(k, v);
                        }
                    }
                }
            }
        }
        other => *target = other,
    }
}

fn apply_rfc6902_op(
    root: &mut serde_json::Value,
    op: &str,
    path: &str,
    value: Option<serde_json::Value>,
) -> io::Result<()> {
    let segs = unescape_json_pointer(path)?;
    let Some((last, parents)) = segs.split_last() else {
        return Err(io::Error::new(ErrorKind::InvalidInput, "empty patch path"));
    };
    let mut cur = root;
    for seg in parents {
        cur = match cur {
            serde_json::Value::Object(map) => map.get_mut(seg).ok_or_else(|| {
                io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("patch parent segment `{seg}` not found for `{path}`"),
                )
            })?,
            serde_json::Value::Array(arr) => {
                let idx = seg.parse::<usize>().map_err(|_| {
                    io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("invalid array index `{seg}` in `{path}`"),
                    )
                })?;
                arr.get_mut(idx).ok_or_else(|| {
                    io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("array index {idx} out of bounds in `{path}`"),
                    )
                })?
            }
            _ => {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("cannot traverse scalar at `{seg}` for `{path}`"),
                ));
            }
        };
    }

    match cur {
        serde_json::Value::Object(map) => match op {
            "add" => {
                map.insert(last.clone(), value.unwrap_or(serde_json::Value::Null));
                Ok(())
            }
            "replace" => {
                if !map.contains_key(last) {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("replace target `{path}` does not exist"),
                    ));
                }
                map.insert(last.clone(), value.unwrap_or(serde_json::Value::Null));
                Ok(())
            }
            "remove" => {
                if map.remove(last).is_none() {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("remove target `{path}` does not exist"),
                    ));
                }
                Ok(())
            }
            _ => unreachable!(),
        },
        serde_json::Value::Array(arr) => match op {
            "add" => {
                let val = value.unwrap_or(serde_json::Value::Null);
                if last == "-" {
                    arr.push(val);
                    Ok(())
                } else {
                    let idx = last.parse::<usize>().map_err(|_| {
                        io::Error::new(ErrorKind::InvalidInput, format!("invalid index `{last}` in `{path}`"))
                    })?;
                    if idx > arr.len() {
                        return Err(io::Error::new(ErrorKind::InvalidInput, format!("index {idx} > len in `{path}`")));
                    }
                    arr.insert(idx, val);
                    Ok(())
                }
            }
            "replace" => {
                let idx = last.parse::<usize>().map_err(|_| {
                    io::Error::new(ErrorKind::InvalidInput, format!("invalid index `{last}` in `{path}`"))
                })?;
                if idx >= arr.len() {
                    return Err(io::Error::new(ErrorKind::InvalidInput, format!("index {idx} out of bounds in `{path}`")));
                }
                arr[idx] = value.unwrap_or(serde_json::Value::Null);
                Ok(())
            }
            "remove" => {
                let idx = last.parse::<usize>().map_err(|_| {
                    io::Error::new(ErrorKind::InvalidInput, format!("invalid index `{last}` in `{path}`"))
                })?;
                if idx >= arr.len() {
                    return Err(io::Error::new(ErrorKind::InvalidInput, format!("index {idx} out of bounds in `{path}`")));
                }
                arr.remove(idx);
                Ok(())
            }
            _ => unreachable!(),
        },
        _ => Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("patch parent of `{path}` is not an object or array"),
        )),
    }
}

pub fn apply_config_override_patch(
    engine: EngineKind,
    base: &mut serde_json::Value,
    raw_patch: &str,
) -> io::Result<bool> {
    let Some(parsed) = validate_config_override_patch(raw_patch)? else {
        return Ok(false);
    };
    check_patch_protected_paths(engine, &parsed)?;
    match parsed {
        serde_json::Value::Object(_) => apply_merge_patch(base, parsed),
        serde_json::Value::Array(ops) => {
            for item in ops {
                let mut obj = item.as_object().cloned().unwrap_or_default();
                let op = obj.get("op").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                let path = obj.get("path").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                let val = obj.remove("value");
                apply_rfc6902_op(base, &op, &path, val)?;
            }
        }
        _ => {}
    }
    Ok(true)
}
