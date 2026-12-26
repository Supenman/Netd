use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::{NodeProfile, RoutingPreferences};

fn default_true() -> bool {
    true
}

/// Developer & local network domain rules kept direct across modes (unless overridden
/// by explicit user proxy/block rules).
pub const DEV_NET_DOMAINS: &[&str] = &[
    "domain:localhost",
    "domain:local",
    "domain:lan",
    "domain:home.arpa",
    "domain:localdomain",
    "domain:internal",
    "domain:ts.net",
    "domain:test",
    "domain:nip.io",
    "domain:sslip.io",
];

/// Private, loopback, link-local, Tailscale CGNAT & ULA CIDRs kept direct.
pub const DEV_NET_CIDRS: &[&str] = &[
    "geoip:private",
    "100.64.0.0/10",
    "fd7a:115c:a1e0::/48",
];

/// Target outbound action for a purpose-based route group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum GroupAction {
    /// Route through the primary active node.
    #[default]
    DefaultProxy,
    /// Automatically pick the lowest-latency compatible node from measured latencies.
    AutoFastest,
    /// Automatically use the first healthy compatible candidate node in priority order.
    Fallback,
    /// Route through a specific node ID from `ProfileStore.nodes`.
    Node(String),
    /// Send directly via the physical underlay.
    Direct,
    /// Drop / blackhole matching connections.
    Block,
}

/// Returns a purpose-appropriate HTTP probe target URL for a route group.
pub fn group_probe_url(group_id: &str) -> &'static str {
    match group_id {
        "ai" => "https://chatgpt.com/robots.txt",
        "streaming" => "https://www.youtube.com/generate_204",
        "dev" => "https://api.github.com/zen",
        "social" => "https://x.com/robots.txt",
        _ => "https://www.gstatic.com/generate_204",
    }
}

/// Warning emitted when one routing rule shadows another or references an unusable node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleShadowWarning {
    pub severity: String, // "warning" | "error"
    pub affected: String,
    pub shadowed_by: String,
    pub message: String,
}

/// A purpose-based routing group (e.g., AI, Streaming, Dev) with independent
/// node selection and optional per-group Exit Lock.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RouteGroup {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub ips: Vec<String>,
    /// Windows executable filenames or absolute paths. Used by TUN.
    #[serde(default)]
    pub apps: Vec<String>,
    /// Destination ports or inclusive ranges (e.g. "443", "8000-8100").
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub action: GroupAction,
    /// When enabled, traffic for this group never falls back to direct:
    /// even in Direct mode it routes through its proxy node, and if the
    /// assigned node is unavailable it fails closed to `block`.
    #[serde(default)]
    pub exit_lock: bool,
    /// Optional ordered list of candidate node IDs (e.g., from Clash `proxies:` / `use:` providers).
    #[serde(default)]
    pub candidate_node_ids: Vec<String>,
    /// Optional Clash-style regex/keyword filter applied when selecting candidates.
    #[serde(default)]
    pub node_filter: Option<String>,
    /// Optional HTTP(S) probe URL specific to this group.
    #[serde(default)]
    pub probe_url: Option<String>,
    /// Optional latency hysteresis tolerance in milliseconds (e.g. from Clash `tolerance`).
    #[serde(default)]
    pub tolerance_ms: Option<u32>,
}

impl RouteGroup {
    pub(crate) fn applies_in(&self, mode: crate::RouteMode) -> bool {
        self.enabled && (mode != crate::RouteMode::Direct || self.exit_lock)
    }

    pub(crate) fn has_rules(&self, include_apps: bool) -> bool {
        !self.domains.is_empty() || !self.ips.is_empty() || !self.ports.is_empty()
            || (include_apps && !self.apps.is_empty())
    }

    pub fn candidate_nodes<'a>(&self, all_nodes: &'a [NodeProfile]) -> Vec<&'a NodeProfile> {
        let filter = self
            .node_filter
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if !self.candidate_node_ids.is_empty() {
            let mut scoped = Vec::new();
            for cid in &self.candidate_node_ids {
                if let Some(node) = all_nodes.iter().find(|n| n.id == *cid)
                    && !scoped.iter().any(|existing: &&NodeProfile| existing.id == node.id)
                {
                    scoped.push(node);
                }
            }
            if let Some(pat) = filter {
                return scoped
                    .into_iter()
                    .filter(|n| crate::clash_yaml::clash_filter_matches(pat, &n.name))
                    .collect();
            }
            return scoped;
        }
        if let Some(pat) = filter {
            return all_nodes
                .iter()
                .filter(|n| crate::clash_yaml::clash_filter_matches(pat, &n.name))
                .collect();
        }
        all_nodes.iter().collect()
    }

    pub fn resolve_auto_fastest<'a>(
        &self,
        all_nodes: &'a [NodeProfile],
        latencies: &std::collections::HashMap<String, u64>,
        xray_only: bool,
    ) -> Option<&'a NodeProfile> {
        self.candidate_nodes(all_nodes)
            .into_iter()
            .filter(|n| {
                !matches!(n.kind, crate::NodeKind::Masque { .. })
                    && (!xray_only || !n.kind.requires_singbox())
            })
            .min_by_key(|n| latencies.get(&n.id).copied().unwrap_or(u64::MAX))
    }

    pub fn resolve_fallback<'a>(
        &self,
        all_nodes: &'a [NodeProfile],
        latencies: &std::collections::HashMap<String, u64>,
        xray_only: bool,
    ) -> Option<&'a NodeProfile> {
        let compatible: Vec<&'a NodeProfile> = self
            .candidate_nodes(all_nodes)
            .into_iter()
            .filter(|n| {
                !matches!(n.kind, crate::NodeKind::Masque { .. })
                    && (!xray_only || !n.kind.requires_singbox())
            })
            .collect();
        compatible
            .iter()
            .copied()
            .find(|n| latencies.contains_key(&n.id))
            .or_else(|| compatible.into_iter().next())
    }
}

pub(crate) fn parse_port_rule(rule: &str) -> Option<(u16, u16)> {
    let rule = rule.trim();
    let (first, last) = rule.split_once('-').unwrap_or((rule, rule));
    let first: u16 = first.trim().parse().ok()?;
    let last: u16 = last.trim().parse().ok()?;
    (first != 0 && first <= last).then_some((first, last))
}

fn valid_probe_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    (lower.starts_with("https://") || lower.starts_with("http://"))
        && trimmed.len() <= 2048
        && !trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Validates selectors before storing or rendering a routing profile.
pub fn validate_route_groups(groups: &[RouteGroup]) -> std::io::Result<()> {
    for group in groups {
        if group.ports.iter().any(|port| parse_port_rule(port).is_none()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("路由组「{}」的目标端口必须在 1–65535 内，范围按从小到大填写", group.name),
            ));
        }
        if group.apps.iter().any(|app| !valid_app_selector(app)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("路由组「{}」的应用规则须填写文件名或 Windows 绝对路径", group.name),
            ));
        }
        if group.probe_url.as_deref().is_some_and(|u| !valid_probe_url(u)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("路由组「{}」的测速 URL 须以 http:// 或 https:// 开头且不含空白字符", group.name),
            ));
        }
    }
    Ok(())
}

pub(crate) fn valid_app_selector(raw: &str) -> bool {
    let app = raw.trim();
    if app.is_empty() || app.chars().any(|c| c.is_control() || matches!(c, '*' | '?' | '"' | '<' | '>' | '|')) {
        return false;
    }
    if !app.contains(['\\', '/', ':']) {
        return app != "." && app != "..";
    }
    let path = app.replace('/', "\\");
    let bytes = path.as_bytes();
    let drive_rooted = matches!(bytes, [letter, b':', b'\\', ..] if letter.is_ascii_alphabetic());
    let unc = path.strip_prefix("\\\\").is_some_and(|rest| rest.split('\\').filter(|p| !p.is_empty()).count() >= 3);
    (drive_rooted || unc) && path.rsplit('\\').next().is_some_and(|file| !matches!(file, "" | "." | ".."))
}

/// Built-in default route groups for common developer & daily-driver workloads.
pub fn default_route_groups() -> Vec<RouteGroup> {
    vec![
        RouteGroup {
            id: "ai".to_owned(),
            name: "AI 服务".to_owned(),
            enabled: true,
            domains: vec![
                "domain:openai.com",
                "domain:chatgpt.com",
                "domain:oaistatic.com",
                "domain:oaiusercontent.com",
                "domain:anthropic.com",
                "domain:claude.ai",
                "domain:gemini.google.com",
                "domain:generativelanguage.googleapis.com",
                "domain:aistudio.google.com",
                "domain:perplexity.ai",
                "domain:x.ai",
                "domain:grok.com",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            ips: Vec::new(),
            apps: Vec::new(),
            ports: Vec::new(),
            action: GroupAction::DefaultProxy,
            exit_lock: false,
            candidate_node_ids: Vec::new(),
            node_filter: None,
            probe_url: None,
            tolerance_ms: None,
        },
        RouteGroup {
            id: "streaming".to_owned(),
            name: "流媒体".to_owned(),
            enabled: true,
            domains: vec![
                "domain:netflix.com",
                "domain:nflxvideo.net",
                "domain:youtube.com",
                "domain:googlevideo.com",
                "domain:ytimg.com",
                "domain:disneyplus.com",
                "domain:spotify.com",
                "domain:twitch.tv",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            ips: Vec::new(),
            apps: Vec::new(),
            ports: Vec::new(),
            action: GroupAction::DefaultProxy,
            exit_lock: false,
            candidate_node_ids: Vec::new(),
            node_filter: None,
            probe_url: None,
            tolerance_ms: None,
        },
        RouteGroup {
            id: "dev".to_owned(),
            name: "开发与云".to_owned(),
            enabled: true,
            domains: vec![
                "domain:github.com",
                "domain:githubusercontent.com",
                "domain:githubassets.com",
                "domain:npmjs.org",
                "domain:crates.io",
                "domain:pypi.org",
                "domain:docker.io",
                "domain:ghcr.io",
                "domain:stackoverflow.com",
                "domain:huggingface.co",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            ips: Vec::new(),
            apps: Vec::new(),
            ports: Vec::new(),
            action: GroupAction::DefaultProxy,
            exit_lock: false,
            candidate_node_ids: Vec::new(),
            node_filter: None,
            probe_url: None,
            tolerance_ms: None,
        },
        RouteGroup {
            id: "social".to_owned(),
            name: "社交与通讯".to_owned(),
            enabled: true,
            domains: vec![
                "domain:telegram.org",
                "domain:t.me",
                "domain:x.com",
                "domain:twitter.com",
                "domain:twimg.com",
                "domain:discord.com",
                "domain:discordapp.com",
                "domain:reddit.com",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            ips: Vec::new(),
            apps: Vec::new(),
            ports: Vec::new(),
            action: GroupAction::DefaultProxy,
            exit_lock: false,
            candidate_node_ids: Vec::new(),
            node_filter: None,
            probe_url: None,
            tolerance_ms: None,
        },
    ]
}

/// Individual evaluation stage recorded while tracing how a target is routed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteTestStep {
    pub stage: String,          // "app_bypass" | "custom_rules" | "route_group" | "adblock" | "private_lan" | "mode_fallback"
    pub label: String,          // human-readable stage/group name
    pub outcome: String,        // "matched" | "shadowed" | "skipped" | "unmatched"
    pub rule: Option<String>,
    pub action: Option<String>, // "proxy" | "direct" | "block"
    pub note: Option<String>,
}

/// Structured result returned by the Route Hit Tester (`test_route_target`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteTestResult {
    pub target: String,
    pub action: String,       // "proxy" | "direct" | "block"
    pub matched_by: String,   // e.g. "路由组 · AI 服务", "自定义代理规则", "私有/开发者网络"
    pub matched_rule: String, // e.g. "domain:openai.com"
    pub node_name: Option<String>,
    pub exit_locked: bool,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub app: Option<String>,
    #[serde(default)]
    pub trace: Vec<RouteTestStep>,
}

/// Normalizes a user-entered URL, host:port, or IP into a bare lowercase target.
fn destination_port(input: &str) -> Option<u16> {
    let input = input.trim();
    let authority = if let Some((_, rest)) = input.split_once("://") { rest } else { input };
    let authority = authority.split(['/', '?', '#']).next()?;
    if let Some(v6) = authority.strip_prefix('[') {
        return v6.split_once(']')?.1.strip_prefix(':')?.parse().ok();
    }
    let (host, port) = authority.rsplit_once(':')?;
    (!host.contains(':')).then_some(port)?.parse().ok()
}

fn normalize_target(input: &str) -> String {
    let mut s = input.trim();
    if let Some((_, rest)) = s.split_once("://") {
        s = rest;
    }
    if let Some((host_port, _)) = s.split_once('/') {
        s = host_port;
    }
    if let Some((host_port, _)) = s.split_once('?') {
        s = host_port;
    }
    if let Some(stripped) = s.strip_prefix('[') {
        if let Some((v6, _)) = stripped.split_once(']') {
            return v6.to_ascii_lowercase();
        }
    }
    // Strip :port for IPv4 or hostname (but not bare IPv6 with multiple colons).
    if s.matches(':').count() == 1 {
        if let Some((h, _)) = s.split_once(':') {
            s = h;
        }
    }
    s.trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn app_matches_selector(selector: &str, app_input: &str) -> bool {
    let sel = selector.trim().replace('/', "\\");
    let inp = app_input.trim().replace('/', "\\");
    if sel.is_empty() || inp.is_empty() {
        return false;
    }
    if sel.contains('\\') || sel.contains(':') {
        sel.eq_ignore_ascii_case(&inp)
    } else {
        let inp_base = inp.rsplit('\\').next().unwrap_or(&inp);
        sel.eq_ignore_ascii_case(inp_base)
    }
}

fn domain_matches(rule: &str, host: &str) -> bool {
    let r = rule.trim().to_ascii_lowercase();
    if r.is_empty() {
        return false;
    }
    if let Some(full) = r.strip_prefix("full:") {
        return host == full;
    }
    if let Some(dom) = r.strip_prefix("domain:") {
        return host == dom || host.ends_with(&format!(".{dom}"));
    }
    if let Some(kw) = r.strip_prefix("keyword:") {
        return !kw.is_empty() && host.contains(kw);
    }
    if r.starts_with("geosite:") || r.starts_with("regexp:") {
        return false;
    }
    // Bare domain entry matches exact or subdomain.
    host == r || host.ends_with(&format!(".{r}"))
}

fn ip_matches_cidr(rule: &str, ip: IpAddr) -> bool {
    let r = rule.trim();
    if let Ok(exact) = r.parse::<IpAddr>() {
        return exact == ip;
    }
    let Some((net_str, prefix_str)) = r.split_once('/') else {
        return false;
    };
    let (Ok(net), Ok(prefix)) = (net_str.parse::<IpAddr>(), prefix_str.parse::<u8>()) else {
        return false;
    };
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(t)) if prefix <= 32 => {
            if prefix == 0 {
                true
            } else {
                let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
                (u32::from(n) & mask) == (u32::from(t) & mask)
            }
        }
        (IpAddr::V6(n), IpAddr::V6(t)) if prefix <= 128 => {
            if prefix == 0 {
                true
            } else {
                let mask = u128::MAX.checked_shl(u32::from(128 - prefix)).unwrap_or(0);
                (u128::from(n) & mask) == (u128::from(t) & mask)
            }
        }
        _ => false,
    }
}

fn parse_ip_or_cidr(input: &str) -> Option<(String, Option<String>)> {
    let unbracketed = input
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(input);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        let prefix = if ip.is_ipv4() { 32 } else { 128 };
        return Some((format!("{ip}/{prefix}"), Some(ip.to_string())));
    }
    let (net_str, prefix_str) = unbracketed.split_once('/')?;
    let net = net_str.parse::<IpAddr>().ok()?;
    let prefix = prefix_str.parse::<u8>().ok()?;
    let valid_prefix = (net.is_ipv4() && prefix <= 32) || (net.is_ipv6() && prefix <= 128);
    valid_prefix.then(|| (format!("{net}/{prefix}"), None))
}

/// Inserts or moves a host/domain/IP/CIDR rule into the requested custom rule tier
/// (`"proxy"`, `"direct"`, or `"block"`), deduplicating across tiers.
pub fn apply_custom_rule(
    routing: &mut RoutingPreferences,
    target: &str,
    action: &str,
) -> std::io::Result<String> {
    let action_norm = action.trim().to_ascii_lowercase();
    if !matches!(action_norm.as_str(), "proxy" | "direct" | "block") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "action must be one of: proxy, direct, block",
        ));
    }
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "rule target cannot be empty or contain whitespace/control characters",
        ));
    }

    if let Some((canonical_cidr, bare_ip)) = parse_ip_or_cidr(trimmed) {
        for list in [
            &mut routing.direct_ips,
            &mut routing.proxy_ips,
            &mut routing.block_ips,
        ] {
            list.retain(|item| {
                let t = item.trim();
                !t.eq_ignore_ascii_case(&canonical_cidr)
                    && bare_ip.as_deref().is_none_or(|bare| !t.eq_ignore_ascii_case(bare))
            });
        }
        match action_norm.as_str() {
            "direct" => routing.direct_ips.push(canonical_cidr.clone()),
            "block" => routing.block_ips.push(canonical_cidr.clone()),
            _ => routing.proxy_ips.push(canonical_cidr.clone()),
        }
        return Ok(canonical_cidr);
    }

    let lower = trimmed.to_ascii_lowercase();
    let canonical_domain = ["domain:", "full:", "keyword:", "geosite:", "regexp:"]
        .iter()
        .find_map(|prefix| {
            lower.starts_with(prefix).then(|| {
                let rest = trimmed[prefix.len()..].trim();
                if rest.is_empty() {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("domain rule missing value after `{prefix}`"),
                    ))
                } else if *prefix == "regexp:" {
                    Ok(format!("regexp:{rest}"))
                } else {
                    Ok(format!("{prefix}{}", rest.to_ascii_lowercase()))
                }
            })
        })
        .transpose()?
        .unwrap_or_else(|| {
            let norm = normalize_target(trimmed);
            if norm.is_empty() || norm.contains(':') || norm.contains('/') || norm.contains('\\') {
                String::new()
            } else {
                format!("domain:{norm}")
            }
        });
    if canonical_domain.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid domain or IP rule target: {trimmed}"),
        ));
    }
    let bare_domain = canonical_domain.strip_prefix("domain:").unwrap_or("");
    for list in [
        &mut routing.direct_domains,
        &mut routing.proxy_domains,
        &mut routing.block_domains,
    ] {
        list.retain(|item| {
            let t = item.trim();
            !t.eq_ignore_ascii_case(&canonical_domain)
                && (bare_domain.is_empty() || !t.eq_ignore_ascii_case(bare_domain))
        });
    }
    match action_norm.as_str() {
        "direct" => routing.direct_domains.push(canonical_domain.clone()),
        "block" => routing.block_domains.push(canonical_domain.clone()),
        _ => routing.proxy_domains.push(canonical_domain.clone()),
    }
    Ok(canonical_domain)
}

pub(crate) fn valid_bypass_cidrs(cidrs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in cidrs {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((canonical, _)) = parse_ip_or_cidr(trimmed) {
            if !out.iter().any(|existing: &String| existing.eq_ignore_ascii_case(&canonical)) {
                out.push(canonical);
            }
        }
    }
    out
}

/// Built-in Windows 11 developer/overlay network coexistence preset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevCoexistencePreset {
    pub id: String,
    pub name_zh: String,
    pub name_en: String,
    pub summary_zh: String,
    pub summary_en: String,
    pub cidrs: Vec<String>,
    pub domains: Vec<String>,
    pub apps: Vec<String>,
}

/// Returns built-in coexistence presets for WSL2, Docker, Hyper-V/VMs, corporate LANs, and overlay VPNs.
pub fn dev_coexistence_presets() -> Vec<DevCoexistencePreset> {
    vec![
        DevCoexistencePreset {
            id: "wsl2".to_owned(),
            name_zh: "WSL2 兼容".to_owned(),
            name_en: "WSL2 Coexistence".to_owned(),
            summary_zh: "放行 WSL2 虚拟网段与镜像/NAT DNS，避免拉库与内网解析断连".to_owned(),
            summary_en: "Bypass WSL2 virtual subnets and .mshome.net/.wsl.internal domains".to_owned(),
            cidrs: vec!["172.16.0.0/12".to_owned()],
            domains: vec!["domain:mshome.net".to_owned(), "domain:wsl.internal".to_owned()],
            apps: vec![
                "wsl.exe".to_owned(),
                "wslhost.exe".to_owned(),
                "wslservice.exe".to_owned(),
                "vmmemwsl.exe".to_owned(),
            ],
        },
        DevCoexistencePreset {
            id: "docker".to_owned(),
            name_zh: "Docker 容器".to_owned(),
            name_en: "Docker Desktop".to_owned(),
            summary_zh: "放行 Docker 默认网桥与宿主机域名，避免容器拉取与互访异常".to_owned(),
            summary_en: "Bypass Docker bridge subnets, host.docker.internal, and Docker helper processes".to_owned(),
            cidrs: vec![
                "172.17.0.0/16".to_owned(),
                "172.18.0.0/15".to_owned(),
                "172.20.0.0/14".to_owned(),
                "192.168.65.0/24".to_owned(),
            ],
            domains: vec![
                "domain:docker.internal".to_owned(),
                "full:host.docker.internal".to_owned(),
                "full:gateway.docker.internal".to_owned(),
            ],
            apps: vec![
                "docker.exe".to_owned(),
                "com.docker.backend.exe".to_owned(),
                "com.docker.build.exe".to_owned(),
                "dockerd.exe".to_owned(),
            ],
        },
        DevCoexistencePreset {
            id: "hyperv".to_owned(),
            name_zh: "虚拟机 / Hyper-V".to_owned(),
            name_en: "Hyper-V & VMs".to_owned(),
            summary_zh: "放行 Hyper-V Default Switch 与常见本地虚拟机网段及宿主机进程".to_owned(),
            summary_en: "Bypass Hyper-V Default Switch, VirtualBox/libvirt subnets, and VM hypervisors".to_owned(),
            cidrs: vec![
                "172.16.0.0/12".to_owned(),
                "192.168.56.0/24".to_owned(),
                "192.168.122.0/24".to_owned(),
            ],
            domains: vec!["domain:mshome.net".to_owned()],
            apps: vec![
                "vmwp.exe".to_owned(),
                "vmcompute.exe".to_owned(),
                "vmware-vmx.exe".to_owned(),
                "VirtualBoxVM.exe".to_owned(),
            ],
        },
        DevCoexistencePreset {
            id: "corp_lan".to_owned(),
            name_zh: "公司内网 / RFC1918".to_owned(),
            name_en: "Corporate Intranet".to_owned(),
            summary_zh: "显式放行私有网段与常见内网后缀，确保系统代理与 Wintun 均不误劫持".to_owned(),
            summary_en: "Explicitly bypass RFC1918 networks and internal suffixes across Wintun and System Proxy".to_owned(),
            cidrs: vec![
                "10.0.0.0/8".to_owned(),
                "172.16.0.0/12".to_owned(),
                "192.168.0.0/16".to_owned(),
            ],
            domains: vec![
                "domain:corp".to_owned(),
                "domain:intranet".to_owned(),
                "domain:internal".to_owned(),
                "domain:lan".to_owned(),
                "domain:home.arpa".to_owned(),
            ],
            apps: Vec::new(),
        },
        DevCoexistencePreset {
            id: "tailscale_warp".to_owned(),
            name_zh: "Tailscale / WARP / ZeroTier".to_owned(),
            name_en: "Tailscale / WARP / Overlay VPN".to_owned(),
            summary_zh: "放行 CGNAT 100.64/10、ts.net 与共存客户端进程，避免与 TUN 争抢路由".to_owned(),
            summary_en: "Bypass 100.64.0.0/10 CGNAT, Tailscale IPv6/ts.net, and overlay VPN daemons".to_owned(),
            cidrs: vec!["100.64.0.0/10".to_owned(), "fd7a:115c:a1e0::/48".to_owned()],
            domains: vec![
                "domain:ts.net".to_owned(),
                "domain:beta.tailscale.net".to_owned(),
            ],
            apps: vec![
                "tailscaled.exe".to_owned(),
                "tailscale-ipn.exe".to_owned(),
                "warp-svc.exe".to_owned(),
                "zerotier-one_x64.exe".to_owned(),
            ],
        },
    ]
}

/// Extracts `networkingMode` from the `[wsl2]` section of a `.wslconfig` file.
pub fn parse_wslconfig_networking_mode(contents: &str) -> Option<String> {
    let mut in_wsl2_section = false;
    for raw_line in contents.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') {
            if let Some(end) = trimmed.find(']') {
                let sec = trimmed[1..end].trim();
                in_wsl2_section = sec.eq_ignore_ascii_case("wsl2");
            } else {
                in_wsl2_section = false;
            }
            continue;
        }
        if !in_wsl2_section {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("networkingMode") {
            let cleaned = val
                .split(['#', ';'])
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase();
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
    }
    None
}

fn cidr_list_contains(list: &[String], target: &str) -> bool {
    let target_norm = parse_ip_or_cidr(target.trim())
        .map(|(c, _)| c)
        .unwrap_or_else(|| target.trim().to_owned());
    list.iter().any(|existing| {
        let existing_norm = parse_ip_or_cidr(existing.trim())
            .map(|(c, _)| c)
            .unwrap_or_else(|| existing.trim().to_owned());
        existing_norm.eq_ignore_ascii_case(&target_norm)
    })
}

fn domain_list_contains(list: &[String], canonical: &str) -> bool {
    let bare = canonical.strip_prefix("domain:").unwrap_or("");
    list.iter().any(|existing| {
        let t = existing.trim();
        t.eq_ignore_ascii_case(canonical) || (!bare.is_empty() && t.eq_ignore_ascii_case(bare))
    })
}

fn app_list_contains(list: &[String], app: &str) -> bool {
    list.iter()
        .any(|existing| app_matches_selector(existing, app) && app_matches_selector(app, existing))
        || list.iter().any(|existing| existing.trim().eq_ignore_ascii_case(app.trim()))
}

/// Returns true if every CIDR, domain, and app in `preset_id` is currently active in `routing`.
pub fn is_coexistence_preset_applied(routing: &RoutingPreferences, preset_id: &str) -> bool {
    let target_id = preset_id.trim();
    let Some(preset) = dev_coexistence_presets()
        .into_iter()
        .find(|p| p.id.eq_ignore_ascii_case(target_id))
    else {
        return false;
    };
    preset
        .cidrs
        .iter()
        .all(|c| cidr_list_contains(&routing.bypass_cidrs, c))
        && preset
            .domains
            .iter()
            .all(|d| domain_list_contains(&routing.direct_domains, d))
        && preset
            .apps
            .iter()
            .all(|a| app_list_contains(&routing.bypass_apps, a))
}

/// Applies or removes a built-in coexistence preset in `routing`, idempotently.
pub fn apply_coexistence_preset(
    routing: &mut RoutingPreferences,
    preset_id: &str,
    enable: bool,
) -> std::io::Result<DevCoexistencePreset> {
    let target_id = preset_id.trim();
    let all = dev_coexistence_presets();
    let Some(preset) = all
        .iter()
        .find(|p| p.id.eq_ignore_ascii_case(target_id))
        .cloned()
    else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("unknown coexistence preset: {preset_id}"),
        ));
    };

    if enable {
        for cidr in &preset.cidrs {
            if !cidr_list_contains(&routing.bypass_cidrs, cidr) {
                routing.bypass_cidrs.push(cidr.clone());
            }
        }
        for domain in &preset.domains {
            let _ = apply_custom_rule(routing, domain, "direct")?;
        }
        for app in &preset.apps {
            if !app_list_contains(&routing.bypass_apps, app) {
                routing.bypass_apps.push(app.clone());
            }
        }
    } else {
        let other_active: Vec<&DevCoexistencePreset> = all
            .iter()
            .filter(|other| other.id != preset.id && is_coexistence_preset_applied(routing, &other.id))
            .collect();

        routing.bypass_cidrs.retain(|item| {
            let matches_target = preset
                .cidrs
                .iter()
                .any(|c| cidr_list_contains(std::slice::from_ref(item), c));
            if !matches_target {
                return true;
            }
            other_active
                .iter()
                .any(|other| other.cidrs.iter().any(|c| cidr_list_contains(std::slice::from_ref(item), c)))
        });

        routing.direct_domains.retain(|item| {
            let matches_target = preset
                .domains
                .iter()
                .any(|d| domain_list_contains(std::slice::from_ref(item), d));
            if !matches_target {
                return true;
            }
            other_active
                .iter()
                .any(|other| other.domains.iter().any(|d| domain_list_contains(std::slice::from_ref(item), d)))
        });

        routing.bypass_apps.retain(|item| {
            let matches_target = preset
                .apps
                .iter()
                .any(|a| item.trim().eq_ignore_ascii_case(a));
            if !matches_target {
                return true;
            }
            other_active
                .iter()
                .any(|other| other.apps.iter().any(|a| item.trim().eq_ignore_ascii_case(a)))
        });
    }

    Ok(preset)
}

fn is_private_or_dev_target(target: &str, parsed_ip: Option<IpAddr>) -> Option<&'static str> {
    if let Some(ip) = parsed_ip {
        let is_priv = match ip {
            IpAddr::V4(v4) => {
                v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64) // 100.64.0.0/10 Tailscale/CGNAT
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                    || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
            }
        };
        if is_priv {
            return Some("geoip:private / Tailscale CGNAT");
        }
        let _ = (Ipv4Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED);
        return None;
    }
    if DEV_NET_DOMAINS.iter().any(|r| domain_matches(r, target)) {
        return Some("开发者 / 局域网 / Tailscale 域名");
    }
    None
}

/// Picks the fastest Xray-compatible node from `nodes` using optional measured latencies.
pub fn pick_fastest_xray_node<'a>(
    nodes: &'a [NodeProfile],
    latencies: &std::collections::HashMap<String, u64>,
) -> Option<&'a NodeProfile> {
    nodes
        .iter()
        .filter(|n| !n.kind.requires_singbox() && !matches!(n.kind, crate::NodeKind::Masque { .. }))
        .min_by_key(|n| latencies.get(&n.id).copied().unwrap_or(u64::MAX))
}

struct GroupEval {
    action: String,
    matched_by: String,
    matched_rule: String,
    node_name: Option<String>,
    exit_locked: bool,
    note: Option<String>,
}

struct RouteWinner {
    action: String,
    matched_by: String,
    matched_rule: String,
    node_name: Option<String>,
    exit_locked: bool,
}

/// Evaluates which rule, route group, and outbound node handles `target`.
pub fn test_route_target(
    target_input: &str,
    routing: &RoutingPreferences,
    nodes: &[NodeProfile],
    active_id: Option<&str>,
) -> RouteTestResult {
    test_route_target_with_app(target_input, None, routing, nodes, active_id)
}

/// Evaluates which rule, route group, and outbound node handles `target` (with optional
/// initiating process name or path) and returns the ordered evaluation trace.
pub fn test_route_target_with_app(
    target_input: &str,
    app_input: Option<&str>,
    routing: &RoutingPreferences,
    nodes: &[NodeProfile],
    active_id: Option<&str>,
) -> RouteTestResult {
    let target = normalize_target(target_input);
    let port = destination_port(target_input);
    let app = app_input
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let parsed_ip = target.parse::<IpAddr>().ok();
    let active_node = active_id.and_then(|id| nodes.iter().find(|n| n.id == id));
    let default_node_name = active_node.map(|n| n.name.clone());
    let is_direct_mode = routing.routing_mode == "direct";
    let route_mode = match routing.routing_mode.as_str() {
        "direct" => crate::RouteMode::Direct,
        "global" => crate::RouteMode::Global,
        "rule" => crate::RouteMode::BypassCn,
        _ => {
            if routing.bypass_cn {
                crate::RouteMode::BypassCn
            } else {
                crate::RouteMode::Global
            }
        }
    };
    let use_singbox = active_node.is_some_and(|active| {
        crate::needs_singbox(
            active,
            nodes,
            &crate::RenderOptions {
                route_mode,
                route_groups: routing.route_groups.clone(),
                node_latencies: routing.node_latencies.clone(),
                ..crate::RenderOptions::default()
            },
        )
    }) || routing.route_groups.iter().any(|g| {
        g.applies_in(route_mode)
            && g.has_rules(true)
            && match &g.action {
                GroupAction::Node(nid) => {
                    nodes.iter().any(|n| n.id == *nid && n.kind.requires_singbox())
                }
                GroupAction::AutoFastest => g
                    .resolve_auto_fastest(nodes, &routing.node_latencies, false)
                    .is_some_and(|n| n.kind.requires_singbox()),
                GroupAction::Fallback => g
                    .resolve_fallback(nodes, &routing.node_latencies, false)
                    .is_some_and(|n| n.kind.requires_singbox()),
                _ => false,
            }
    });

    let eval_group = |g: &RouteGroup, matched_rule: String| -> GroupEval {
        match &g.action {
            GroupAction::Direct => GroupEval {
                action: "direct".to_owned(),
                matched_by: format!("路由组 · {}", g.name),
                matched_rule,
                node_name: None,
                exit_locked: g.exit_lock,
                note: None,
            },
            GroupAction::Block => GroupEval {
                action: "block".to_owned(),
                matched_by: format!("路由组 · {}", g.name),
                matched_rule,
                node_name: None,
                exit_locked: g.exit_lock,
                note: None,
            },
            GroupAction::DefaultProxy => {
                let fail_closed = g.exit_lock && default_node_name.is_none();
                GroupEval {
                    action: if fail_closed { "block" } else { "proxy" }.to_owned(),
                    matched_by: format!("路由组 · {}", g.name),
                    matched_rule,
                    node_name: default_node_name.clone(),
                    exit_locked: g.exit_lock,
                    note: fail_closed.then(|| "no active node; exit_lock fails closed to block".to_owned()),
                }
            }
            GroupAction::AutoFastest => {
                let picked = g.resolve_auto_fastest(nodes, &routing.node_latencies, !use_singbox);
                let has_explicit_scope = !g.candidate_node_ids.is_empty()
                    || g.node_filter.as_deref().is_some_and(|s| !s.trim().is_empty());
                let resolved = picked
                    .map(|n| n.name.clone())
                    .or_else(|| (!has_explicit_scope).then(|| default_node_name.clone()).flatten());
                let fail_closed = g.exit_lock && resolved.is_none();
                GroupEval {
                    action: if fail_closed { "block" } else { "proxy" }.to_owned(),
                    matched_by: format!("路由组 · {}（自动最快）", g.name),
                    matched_rule,
                    node_name: resolved.or_else(|| default_node_name.clone()),
                    exit_locked: g.exit_lock,
                    note: fail_closed.then(|| "no compatible node; exit_lock fails closed to block".to_owned()),
                }
            }
            GroupAction::Fallback => {
                let picked = g.resolve_fallback(nodes, &routing.node_latencies, !use_singbox);
                let has_explicit_scope = !g.candidate_node_ids.is_empty()
                    || g.node_filter.as_deref().is_some_and(|s| !s.trim().is_empty());
                let resolved = picked
                    .map(|n| n.name.clone())
                    .or_else(|| (!has_explicit_scope).then(|| default_node_name.clone()).flatten());
                let fail_closed = g.exit_lock && resolved.is_none();
                GroupEval {
                    action: if fail_closed { "block" } else { "proxy" }.to_owned(),
                    matched_by: format!("路由组 · {}（故障转移）", g.name),
                    matched_rule,
                    node_name: resolved.or_else(|| default_node_name.clone()),
                    exit_locked: g.exit_lock,
                    note: fail_closed.then(|| "no compatible node; exit_lock fails closed to block".to_owned()),
                }
            }
            GroupAction::Node(nid) => {
                if let Some(n) = nodes.iter().find(|n| n.id == *nid) {
                    GroupEval {
                        action: "proxy".to_owned(),
                        matched_by: format!("路由组 · {}", g.name),
                        matched_rule,
                        node_name: Some(n.name.clone()),
                        exit_locked: g.exit_lock,
                        note: None,
                    }
                } else if g.exit_lock {
                    GroupEval {
                        action: "block".to_owned(),
                        matched_by: format!("路由组 · {}（出口锁生效：指定节点不可用）", g.name),
                        matched_rule,
                        node_name: None,
                        exit_locked: true,
                        note: Some("assigned node missing; exit_lock fails closed to block".to_owned()),
                    }
                } else {
                    GroupEval {
                        action: "proxy".to_owned(),
                        matched_by: format!("路由组 · {}（回退主节点）", g.name),
                        matched_rule,
                        node_name: default_node_name.clone(),
                        exit_locked: false,
                        note: Some("assigned node missing; falling back to active node".to_owned()),
                    }
                }
            }
        }
    };

    let matched_group_rule = |group: &RouteGroup| -> Option<String> {
        let host_rule = if let Some(ip) = parsed_ip {
            group.ips.iter().find(|rule| ip_matches_cidr(rule, ip))
        } else {
            group.domains.iter().find(|rule| domain_matches(rule, &target))
        };
        if let Some(rule) = host_rule {
            return Some(rule.clone());
        }
        if let Some(port_num) = port {
            if let Some(rule) = group.ports.iter().find(|rule| {
                parse_port_rule(rule).is_some_and(|(first, last)| (first..=last).contains(&port_num))
            }) {
                return Some(format!("port:{}", rule.trim()));
            }
        }
        if let Some(app_val) = app.as_deref() {
            if let Some(rule) = group.apps.iter().find(|sel| app_matches_selector(sel, app_val)) {
                return Some(format!("app:{}", rule.trim()));
            }
        }
        None
    };

    let mut winner: Option<RouteWinner> = None;
    let mut trace = Vec::new();

    let mut claim_or_shadow = |action: String,
                               matched_by: String,
                               matched_rule: String,
                               node_name: Option<String>,
                               exit_locked: bool|
     -> String {
        if winner.is_none() {
            winner = Some(RouteWinner {
                action,
                matched_by,
                matched_rule,
                node_name,
                exit_locked,
            });
            "matched".to_owned()
        } else {
            "shadowed".to_owned()
        }
    };

    if let Some(app_val) = app.as_deref() {
        if !routing.bypass_apps.is_empty() {
            if let Some(sel) = routing
                .bypass_apps
                .iter()
                .find(|sel| app_matches_selector(sel, app_val))
            {
                let rule = format!("app:{}", sel.trim());
                let outcome = claim_or_shadow(
                    "direct".to_owned(),
                    "应用进程直连绕过 (WFP)".to_owned(),
                    rule.clone(),
                    None,
                    false,
                );
                trace.push(RouteTestStep {
                    stage: "app_bypass".to_owned(),
                    label: "应用进程直连绕过 (WFP)".to_owned(),
                    outcome,
                    rule: Some(rule),
                    action: Some("direct".to_owned()),
                    note: None,
                });
            } else {
                trace.push(RouteTestStep {
                    stage: "app_bypass".to_owned(),
                    label: "应用进程直连绕过 (WFP)".to_owned(),
                    outcome: "unmatched".to_owned(),
                    rule: None,
                    action: None,
                    note: None,
                });
            }
        }
    }

    if let Some(ip) = parsed_ip {
        if !routing.bypass_cidrs.is_empty() {
            if let Some(cidr) = routing
                .bypass_cidrs
                .iter()
                .find(|rule| ip_matches_cidr(rule, ip))
            {
                let trimmed = cidr.trim().to_owned();
                let outcome = claim_or_shadow(
                    "direct".to_owned(),
                    "底层直连网段绕过 (Wintun / 共存)".to_owned(),
                    trimmed.clone(),
                    None,
                    false,
                );
                trace.push(RouteTestStep {
                    stage: "cidr_bypass".to_owned(),
                    label: "底层直连网段绕过 (Wintun / 共存)".to_owned(),
                    outcome,
                    rule: Some(trimmed),
                    action: Some("direct".to_owned()),
                    note: None,
                });
            } else {
                trace.push(RouteTestStep {
                    stage: "cidr_bypass".to_owned(),
                    label: "底层直连网段绕过 (Wintun / 共存)".to_owned(),
                    outcome: "unmatched".to_owned(),
                    rule: None,
                    action: None,
                    note: None,
                });
            }
        }
    }

    if is_direct_mode {
        for g in &routing.route_groups {
            let label = format!("路由组 · {}", g.name);
            if !g.enabled {
                trace.push(RouteTestStep {
                    stage: "route_group".to_owned(),
                    label,
                    outcome: "skipped".to_owned(),
                    rule: None,
                    action: None,
                    note: Some("disabled".to_owned()),
                });
                continue;
            }
            if !g.exit_lock {
                trace.push(RouteTestStep {
                    stage: "route_group".to_owned(),
                    label,
                    outcome: "skipped".to_owned(),
                    rule: None,
                    action: None,
                    note: Some("direct mode skips non-exit-locked groups".to_owned()),
                });
                continue;
            }
            if let Some(rule) = matched_group_rule(g) {
                let eval = eval_group(g, rule.clone());
                let outcome = claim_or_shadow(
                    eval.action.clone(),
                    eval.matched_by,
                    eval.matched_rule,
                    eval.node_name,
                    eval.exit_locked,
                );
                trace.push(RouteTestStep {
                    stage: "route_group".to_owned(),
                    label,
                    outcome,
                    rule: Some(rule),
                    action: Some(eval.action),
                    note: eval.note,
                });
            } else {
                trace.push(RouteTestStep {
                    stage: "route_group".to_owned(),
                    label,
                    outcome: "unmatched".to_owned(),
                    rule: None,
                    action: None,
                    note: None,
                });
            }
        }
        let outcome = claim_or_shadow(
            "direct".to_owned(),
            "全局直连模式".to_owned(),
            "Direct".to_owned(),
            None,
            false,
        );
        trace.push(RouteTestStep {
            stage: "mode_fallback".to_owned(),
            label: "全局直连模式".to_owned(),
            outcome,
            rule: Some("Direct".to_owned()),
            action: Some("direct".to_owned()),
            note: None,
        });
    } else {
        // Custom user rules: block > proxy > direct
        let mut any_custom = false;
        if let Some(ip) = parsed_ip {
            for (label, act, rules) in [
                ("自定义黑洞拦截 IP", "block", &routing.block_ips),
                ("自定义强制代理 IP", "proxy", &routing.proxy_ips),
                ("自定义强制直连 IP", "direct", &routing.direct_ips),
            ] {
                if let Some(r) = rules.iter().find(|r| ip_matches_cidr(r, ip)) {
                    any_custom = true;
                    let node_name = (act == "proxy").then(|| default_node_name.clone()).flatten();
                    let outcome = claim_or_shadow(
                        act.to_owned(),
                        label.to_owned(),
                        r.clone(),
                        node_name,
                        false,
                    );
                    trace.push(RouteTestStep {
                        stage: "custom_rules".to_owned(),
                        label: label.to_owned(),
                        outcome,
                        rule: Some(r.clone()),
                        action: Some(act.to_owned()),
                        note: None,
                    });
                }
            }
        } else {
            for (label, act, rules) in [
                ("自定义黑洞拦截域名", "block", &routing.block_domains),
                ("自定义强制代理域名", "proxy", &routing.proxy_domains),
                ("自定义强制直连域名", "direct", &routing.direct_domains),
            ] {
                if let Some(r) = rules.iter().find(|r| domain_matches(r, &target)) {
                    any_custom = true;
                    let node_name = (act == "proxy").then(|| default_node_name.clone()).flatten();
                    let outcome = claim_or_shadow(
                        act.to_owned(),
                        label.to_owned(),
                        r.clone(),
                        node_name,
                        false,
                    );
                    trace.push(RouteTestStep {
                        stage: "custom_rules".to_owned(),
                        label: label.to_owned(),
                        outcome,
                        rule: Some(r.clone()),
                        action: Some(act.to_owned()),
                        note: None,
                    });
                }
            }
        }
        if !any_custom {
            trace.push(RouteTestStep {
                stage: "custom_rules".to_owned(),
                label: "自定义规则".to_owned(),
                outcome: "unmatched".to_owned(),
                rule: None,
                action: None,
                note: None,
            });
        }

        // Purpose-based Route Groups (evaluated top-to-bottom)
        for g in &routing.route_groups {
            let label = format!("路由组 · {}", g.name);
            if !g.enabled {
                trace.push(RouteTestStep {
                    stage: "route_group".to_owned(),
                    label,
                    outcome: "skipped".to_owned(),
                    rule: None,
                    action: None,
                    note: Some("disabled".to_owned()),
                });
                continue;
            }
            if let Some(rule) = matched_group_rule(g) {
                let eval = eval_group(g, rule.clone());
                let outcome = claim_or_shadow(
                    eval.action.clone(),
                    eval.matched_by,
                    eval.matched_rule,
                    eval.node_name,
                    eval.exit_locked,
                );
                trace.push(RouteTestStep {
                    stage: "route_group".to_owned(),
                    label,
                    outcome,
                    rule: Some(rule),
                    action: Some(eval.action),
                    note: eval.note,
                });
            } else {
                trace.push(RouteTestStep {
                    stage: "route_group".to_owned(),
                    label,
                    outcome: "unmatched".to_owned(),
                    rule: None,
                    action: None,
                    note: None,
                });
            }
        }

        // AdBlock note (runtime GeoSite database inside core)
        if routing.block_ads && parsed_ip.is_none() {
            trace.push(RouteTestStep {
                stage: "adblock".to_owned(),
                label: "AdBlock (geosite:category-ads-all)".to_owned(),
                outcome: "skipped".to_owned(),
                rule: Some("geosite:category-ads-all".to_owned()),
                action: Some("block".to_owned()),
                note: Some("evaluated at runtime by core".to_owned()),
            });
        }

        // Private / LAN / Tailscale developer networks (respecting auto_bypass_lan)
        if let Some(reason) = is_private_or_dev_target(&target, parsed_ip) {
            if routing.auto_bypass_lan {
                let outcome = claim_or_shadow(
                    "direct".to_owned(),
                    "私有 / 开发者网络".to_owned(),
                    reason.to_owned(),
                    None,
                    false,
                );
                trace.push(RouteTestStep {
                    stage: "private_lan".to_owned(),
                    label: "私有 / 开发者网络".to_owned(),
                    outcome,
                    rule: Some(reason.to_owned()),
                    action: Some("direct".to_owned()),
                    note: None,
                });
            } else {
                trace.push(RouteTestStep {
                    stage: "private_lan".to_owned(),
                    label: "私有 / 开发者网络".to_owned(),
                    outcome: "skipped".to_owned(),
                    rule: Some(reason.to_owned()),
                    action: Some("direct".to_owned()),
                    note: Some("auto_bypass_lan is disabled".to_owned()),
                });
            }
        }

        // Built-in CN direct note (runtime GeoSite/GeoIP database inside core)
        if route_mode == crate::RouteMode::BypassCn && !target.ends_with(".cn") {
            trace.push(RouteTestStep {
                stage: "geosite_cn".to_owned(),
                label: "内置国内直连 (geosite:cn / geoip:cn)".to_owned(),
                outcome: "skipped".to_owned(),
                rule: Some("geosite:cn + geoip:cn".to_owned()),
                action: Some("direct".to_owned()),
                note: Some("evaluated at runtime by core".to_owned()),
            });
        }

        // Fallback by routing mode
        let (fb_action, fb_label, fb_rule, fb_node, fb_note) =
            if routing.routing_mode == "global" || !routing.bypass_cn {
                ("proxy", "全局代理兜底", "MATCH -> proxy", default_node_name, None)
            } else if target.ends_with(".cn") {
                ("direct", "智能分流（中国大陆后缀）", "geosite:cn", None, None)
            } else {
                (
                    "proxy",
                    "智能分流默认（非 CN 走主节点）",
                    "MATCH -> proxy",
                    default_node_name,
                    Some("if matched by geosite:cn / geoip:cn at runtime, routes direct"),
                )
            };
        let outcome = claim_or_shadow(
            fb_action.to_owned(),
            fb_label.to_owned(),
            fb_rule.to_owned(),
            fb_node,
            false,
        );
        trace.push(RouteTestStep {
            stage: "mode_fallback".to_owned(),
            label: fb_label.to_owned(),
            outcome,
            rule: Some(fb_rule.to_owned()),
            action: Some(fb_action.to_owned()),
            note: fb_note.map(str::to_owned),
        });
    }

    let final_winner = winner.unwrap_or(RouteWinner {
        action: "proxy".to_owned(),
        matched_by: "默认路由".to_owned(),
        matched_rule: "MATCH".to_owned(),
        node_name: None,
        exit_locked: false,
    });

    RouteTestResult {
        target,
        action: final_winner.action,
        matched_by: final_winner.matched_by,
        matched_rule: final_winner.matched_rule,
        node_name: final_winner.node_name,
        exit_locked: final_winner.exit_locked,
        port,
        app,
        trace,
    }
}

fn rule_bare_host(rule: &str) -> Option<String> {
    let r = rule.trim().to_ascii_lowercase();
    if r.is_empty() || r.starts_with("geosite:") || r.starts_with("regexp:") || r.starts_with("keyword:") {
        return None;
    }
    let bare = r
        .strip_prefix("full:")
        .or_else(|| r.strip_prefix("domain:"))
        .unwrap_or(&r);
    if bare.is_empty() {
        None
    } else {
        Some(bare.to_owned())
    }
}

/// Detects routing rule shadowing, conflicting priorities, and broken/incompatible
/// route group bindings (inspired by Bowel's shadow diagnostics).
pub fn detect_rule_shadows(
    routing: &RoutingPreferences,
    nodes: &[NodeProfile],
) -> Vec<RuleShadowWarning> {
    let mut warnings = Vec::new();

    // 1. Check custom rules conflicting with each other (block > proxy > direct).
    for d in &routing.direct_domains {
        let Some(host) = rule_bare_host(d) else { continue; };
        if let Some(upper) = routing.block_domains.iter().find(|r| domain_matches(r, &host)) {
            warnings.push(RuleShadowWarning {
                severity: "warning".to_owned(),
                affected: format!("直连域名 {d}"),
                shadowed_by: format!("拦截域名 {upper}"),
                message: format!("自定义直连规则 `{d}` 被更高优先级的拦截规则 `{upper}` 遮蔽"),
            });
        } else if let Some(upper) = routing.proxy_domains.iter().find(|r| domain_matches(r, &host)) {
            warnings.push(RuleShadowWarning {
                severity: "warning".to_owned(),
                affected: format!("直连域名 {d}"),
                shadowed_by: format!("强制代理域名 {upper}"),
                message: format!("自定义直连规则 `{d}` 被更高优先级的强制代理规则 `{upper}` 遮蔽"),
            });
        }
    }

    // 2. Check custom rules shadowing enabled route groups & group-vs-group shadows.
    let mut seen_group_domains: Vec<(String, String)> = Vec::new();
    for g in &routing.route_groups {
        if !g.enabled {
            continue;
        }
        // Check node binding health.
        if let GroupAction::Node(nid) = &g.action {
            if nodes.iter().find(|n| n.id == *nid).is_none() {
                warnings.push(RuleShadowWarning {
                    severity: if g.exit_lock { "error" } else { "warning" }.to_owned(),
                    affected: format!("路由组 · {}", g.name),
                    shadowed_by: "节点不存在".to_owned(),
                    message: if g.exit_lock {
                        format!("路由组「{}」开启了出口锁，但绑定节点已删除，该组流量将被阻断", g.name)
                    } else {
                        format!("路由组「{}」绑定的节点已删除，将自动回退到默认主节点", g.name)
                    },
                });
            }
        } else if matches!(g.action, GroupAction::AutoFastest | GroupAction::Fallback)
            && (!g.candidate_node_ids.is_empty()
                || g.node_filter.as_deref().is_some_and(|s| !s.trim().is_empty()))
            && g.candidate_nodes(nodes).is_empty()
        {
            warnings.push(RuleShadowWarning {
                severity: if g.exit_lock { "error" } else { "warning" }.to_owned(),
                affected: format!("路由组 · {}", g.name),
                shadowed_by: "无匹配候选节点".to_owned(),
                message: if g.exit_lock {
                    format!("路由组「{}」候选节点或过滤条件未匹配任何可用节点，出口锁生效时将阻断流量", g.name)
                } else {
                    format!("路由组「{}」候选节点或过滤条件未匹配任何可用节点，将回退到默认主节点", g.name)
                },
            });
        }

        for d in &g.domains {
            let Some(host) = rule_bare_host(d) else { continue; };
            if let Some(upper) = routing
                .block_domains
                .iter()
                .chain(routing.proxy_domains.iter())
                .chain(routing.direct_domains.iter())
                .find(|r| domain_matches(r, &host))
            {
                warnings.push(RuleShadowWarning {
                    severity: "warning".to_owned(),
                    affected: format!("路由组「{}」· {d}", g.name),
                    shadowed_by: format!("自定义规则 {upper}"),
                    message: format!(
                        "路由组「{}」中的 `{d}` 被更高优先级的自定义规则 `{upper}` 遮蔽",
                        g.name
                    ),
                });
            } else if let Some((prev_group, prev_rule)) = seen_group_domains
                .iter()
                .find(|(_, r)| domain_matches(r, &host))
            {
                warnings.push(RuleShadowWarning {
                    severity: "warning".to_owned(),
                    affected: format!("路由组「{}」· {d}", g.name),
                    shadowed_by: format!("路由组「{prev_group}」· {prev_rule}"),
                    message: format!(
                        "路由组「{}」中的 `{d}` 被排在前面的路由组「{prev_group}」规则 `{prev_rule}` 遮蔽",
                        g.name
                    ),
                });
            }
            seen_group_domains.push((g.name.clone(), d.clone()));
        }
    }

    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_node_uri;

    #[test]
    fn route_tester_matches_groups_exit_lock_and_private_nets() {
        let n1 = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@hk.example.com:443?type=tcp&security=tls#HK-Main",
        )
        .unwrap();
        let n2 = parse_node_uri(
            "vless://22222222-2222-3333-4444-555555555555@us.example.com:443?type=tcp&security=tls#US-AI",
        )
        .unwrap();
        let mut routing = RoutingPreferences::default();
        routing.route_groups[0].action = GroupAction::Node(n2.id.clone());
        routing.route_groups[0].exit_lock = true;

        let res = test_route_target(
            "https://api.openai.com/v1/chat",
            &routing,
            &[n1.clone(), n2.clone()],
            Some(&n1.id),
        );
        assert_eq!(res.action, "proxy");
        assert_eq!(res.node_name.as_deref(), Some("US-AI"));
        assert!(res.exit_locked);
        assert!(res.matched_by.contains("AI 服务"));

        // Direct mode still honors exit-locked AI group!
        routing.routing_mode = "direct".to_owned();
        let res_direct = test_route_target(
            "claude.ai",
            &routing,
            &[n1.clone(), n2.clone()],
            Some(&n1.id),
        );
        assert_eq!(res_direct.action, "proxy");
        assert_eq!(res_direct.node_name.as_deref(), Some("US-AI"));

        // If assigned node disappears while exit_lock is true, fail closed to block!
        let res_missing = test_route_target("claude.ai", &routing, &[n1.clone()], Some(&n1.id));
        assert_eq!(res_missing.action, "block");
        assert!(res_missing.exit_locked);

        // Private / Tailscale IP goes direct
        routing.routing_mode = "rule".to_owned();
        let ts = test_route_target("100.64.0.5", &routing, &[n1.clone()], Some(&n1.id));
        assert_eq!(ts.action, "direct");

        // AutoFastest picks lowest latency node
        routing.node_latencies.insert(n1.id.clone(), 120);
        routing.node_latencies.insert(n2.id.clone(), 35);
        routing.route_groups[0].action = GroupAction::AutoFastest;
        let auto = test_route_target("openai.com", &routing, &[n1.clone(), n2.clone()], Some(&n1.id));
        assert_eq!(auto.node_name.as_deref(), Some("US-AI"));
    }

    #[test]
    fn destination_port_rule_matches_ipv6_and_respects_direct_mode() {
        let mut routing = RoutingPreferences::default();
        let group = &mut routing.route_groups[0];
        group.domains.clear();
        group.ports = vec!["8000-8100".to_owned()];
        group.action = GroupAction::Block;

        assert_eq!(test_route_target("https://[2001:db8::1]:8080/", &routing, &[], None).matched_rule, "port:8000-8100");
        assert_ne!(test_route_target("https://[2001:db8::1]/", &routing, &[], None).matched_rule, "port:8000-8100");
        routing.routing_mode = "direct".to_owned();
        assert_eq!(test_route_target("example.com:8000", &routing, &[], None).action, "direct");
        routing.route_groups[0].exit_lock = true;
        assert_eq!(test_route_target("example.com:8100", &routing, &[], None).action, "block");
        routing.route_groups[0].ports = vec!["8100-8000".to_owned()];
        assert!(validate_route_groups(&routing.route_groups).is_err());
    }

    #[test]
    fn detects_rule_shadows_and_broken_locked_groups() {
        let mut routing = RoutingPreferences::default();
        routing.direct_domains.push("domain:openai.com".to_owned());
        routing.route_groups[0].action = GroupAction::Node("gone-node".to_owned());
        routing.route_groups[0].exit_lock = true;

        let warnings = detect_rule_shadows(&routing, &[]);
        assert!(warnings.iter().any(|w| w.severity == "error" && w.affected.contains("AI 服务")));
        assert!(warnings.iter().any(|w| w.shadowed_by.contains("domain:openai.com")));
    }

    #[test]
    fn route_trace_records_shadowed_groups_and_respects_auto_bypass_lan() {
        let mut routing = RoutingPreferences::default();
        routing.block_domains.push("domain:openai.com".to_owned());
        routing.direct_domains.push("domain:openai.com".to_owned());

        let res = test_route_target("https://api.openai.com:8443/v1/chat", &routing, &[], None);
        assert_eq!(res.action, "block");
        assert_eq!(res.port, Some(8443));
        assert!(res.trace.iter().any(|s| s.stage == "custom_rules" && s.outcome == "matched" && s.action.as_deref() == Some("block")));
        assert!(res.trace.iter().any(|s| s.stage == "custom_rules" && s.outcome == "shadowed" && s.action.as_deref() == Some("direct")));
        assert!(res.trace.iter().any(|s| s.stage == "route_group" && s.outcome == "shadowed" && s.label.contains("AI 服务")));

        let mut no_lan = RoutingPreferences::default();
        no_lan.auto_bypass_lan = false;
        let lan_res = test_route_target("10.0.0.5", &no_lan, &[], None);
        assert_eq!(lan_res.action, "proxy");
        assert!(lan_res.trace.iter().any(|s| s.stage == "private_lan" && s.outcome == "skipped" && s.note.as_deref() == Some("auto_bypass_lan is disabled")));
    }

    #[test]
    fn route_tester_matches_app_bypass_and_route_group_apps() {
        let mut routing = RoutingPreferences::default();
        routing.bypass_apps = vec!["WeChat.exe".to_owned()];
        routing.route_groups[1].apps = vec![r"C:\Apps\Player\mpv.exe".to_owned()];

        let wx = test_route_target_with_app(
            "example.org:443",
            Some(r"C:\Program Files\Tencent\WeChat\WeChat.exe"),
            &routing,
            &[],
            None,
        );
        assert_eq!(wx.action, "direct");
        assert_eq!(wx.app.as_deref(), Some(r"C:\Program Files\Tencent\WeChat\WeChat.exe"));
        assert!(wx.trace.iter().any(|s| s.stage == "app_bypass" && s.outcome == "matched"));

        let mpv = test_route_target_with_app(
            "stream.example.org",
            Some(r"c:/apps/player/mpv.exe"),
            &routing,
            &[],
            None,
        );
        assert_eq!(mpv.action, "proxy");
        assert!(mpv.matched_rule.starts_with("app:"));
        assert!(mpv.matched_by.contains("流媒体"));
    }

    #[test]
    fn apply_custom_rule_handles_domains_ips_cidrs_and_moves_between_lists() {
        let mut routing = RoutingPreferences::default();
        assert_eq!(apply_custom_rule(&mut routing, "https://Example.COM/path", "proxy").unwrap(), "domain:example.com");
        assert_eq!(routing.proxy_domains, vec!["domain:example.com".to_owned()]);
        assert_eq!(apply_custom_rule(&mut routing, "example.com", "direct").unwrap(), "domain:example.com");
        assert!(routing.proxy_domains.is_empty());
        assert_eq!(routing.direct_domains, vec!["domain:example.com".to_owned()]);

        assert_eq!(apply_custom_rule(&mut routing, "1.2.3.4", "block").unwrap(), "1.2.3.4/32");
        assert_eq!(routing.block_ips, vec!["1.2.3.4/32".to_owned()]);
        assert_eq!(apply_custom_rule(&mut routing, "[2001:db8::1]", "direct").unwrap(), "2001:db8::1/128");
        assert_eq!(routing.direct_ips, vec!["2001:db8::1/128".to_owned()]);

        assert!(apply_custom_rule(&mut routing, "domain:", "proxy").is_err());
        assert!(apply_custom_rule(&mut routing, "example.com", "invalid").is_err());
    }

    #[test]
    fn autofastest_filters_by_active_engine_compatibility() {
        let vless = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=tls#VlessSlow",
        )
        .unwrap();
        let hy2 = parse_node_uri("hy2://pw@203.0.113.11:443?sni=hy.example.com#Hy2Fast").unwrap();
        let anytls =
            parse_node_uri("anytls://pw@203.0.113.12:443?sni=any.example.com#AnyFastest").unwrap();
        let masque = NodeProfile {
            id: "masque-fastest".to_owned(),
            name: "MasqueFastest".to_owned(),
            host: "203.0.113.13".to_owned(),
            port: 443,
            source_id: None,
            dialer_proxy_id: None,
            kind: crate::NodeKind::Masque {
                private_key: "sk".to_owned(),
                public_key: "pk".to_owned(),
                local_address: None,
                mtu: None,
                sni: Some("masque.example.com".to_owned()),
            },
        };

        let mut routing = RoutingPreferences::default();
        routing.node_latencies.insert(vless.id.clone(), 120);
        routing.node_latencies.insert(hy2.id.clone(), 45);
        routing.node_latencies.insert(anytls.id.clone(), 12);
        routing.node_latencies.insert(masque.id.clone(), 5);
        routing.route_groups[0].action = GroupAction::AutoFastest;

        // Xray node picker excludes both sing-box-only (AnyTLS) and MASQUE nodes.
        let all_nodes = [vless.clone(), hy2.clone(), anytls.clone(), masque.clone()];
        let picked = pick_fastest_xray_node(&all_nodes, &routing.node_latencies).unwrap();
        assert_eq!(picked.name, "Hy2Fast");

        // Without sing-box-only nodes, AutoFastest picks Hy2Fast while skipping MASQUE.
        let xray_only = test_route_target(
            "openai.com",
            &routing,
            &[vless.clone(), hy2.clone(), masque.clone()],
            Some(&vless.id),
        );
        assert_eq!(xray_only.node_name.as_deref(), Some("Hy2Fast"));

        // When AnyTLS is present, needs_singbox upgrades to sing-box so AnyFastest is chosen.
        let sb_res = test_route_target(
            "openai.com",
            &routing,
            &[vless.clone(), hy2, anytls, masque],
            Some(&vless.id),
        );
        assert_eq!(sb_res.node_name.as_deref(), Some("AnyFastest"));
    }

    #[test]
    fn coexistence_presets_apply_remove_overlap_preserve_and_wslconfig_parse() {
        let presets = dev_coexistence_presets();
        assert_eq!(presets.len(), 5);
        assert!(presets.iter().all(|p| !p.id.is_empty() && !p.cidrs.is_empty()));

        assert_eq!(
            parse_wslconfig_networking_mode("[wsl2]\n# networkingMode=nat\nnetworkingMode = Mirrored # win11\n"),
            Some("mirrored".to_owned())
        );
        assert_eq!(
            parse_wslconfig_networking_mode("[experimental]\nnetworkingMode=mirrored\n[wsl2]\nmemory=8GB\n"),
            None
        );

        let mut routing = RoutingPreferences::default();
        assert!(!is_coexistence_preset_applied(&routing, "wsl2"));

        // Apply WSL2 idempotently
        apply_coexistence_preset(&mut routing, "wsl2", true).unwrap();
        let cidr_count = routing.bypass_cidrs.len();
        apply_coexistence_preset(&mut routing, "wsl2", true).unwrap();
        assert_eq!(routing.bypass_cidrs.len(), cidr_count);
        assert!(is_coexistence_preset_applied(&routing, "wsl2"));

        // Also apply Hyper-V (shares 172.16.0.0/12 & domain:mshome.net with WSL2)
        apply_coexistence_preset(&mut routing, "hyperv", true).unwrap();
        assert!(is_coexistence_preset_applied(&routing, "hyperv"));

        // Removing Hyper-V leaves shared rules needed by active WSL2 intact
        apply_coexistence_preset(&mut routing, "hyperv", false).unwrap();
        assert!(!is_coexistence_preset_applied(&routing, "hyperv"));
        assert!(is_coexistence_preset_applied(&routing, "wsl2"));

        // Removing WSL2 cleans up remaining WSL2 rules
        apply_coexistence_preset(&mut routing, "wsl2", false).unwrap();
        assert!(!is_coexistence_preset_applied(&routing, "wsl2"));
        assert!(routing.bypass_cidrs.is_empty());
        assert!(routing.direct_domains.is_empty());
        assert!(routing.bypass_apps.is_empty());

        // bypass_cidrs matches target in test_route_target_with_app before custom rules
        routing.proxy_ips.push("172.20.0.0/16".to_owned());
        routing.bypass_cidrs.push("172.16.0.0/12".to_owned());
        let hit = test_route_target_with_app("172.20.5.8", None, &routing, &[], None);
        assert_eq!(hit.action, "direct");
        assert_eq!(hit.matched_rule, "172.16.0.0/12");
        assert!(hit.trace.iter().any(|s| s.stage == "cidr_bypass" && s.outcome == "matched"));

        assert!(apply_coexistence_preset(&mut routing, "nonexistent", true).is_err());
    }
}

