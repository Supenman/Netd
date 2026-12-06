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
}

impl RouteGroup {
    pub(crate) fn applies_in(&self, mode: crate::RouteMode) -> bool {
        self.enabled && (mode != crate::RouteMode::Direct || self.exit_lock)
    }

    pub(crate) fn has_rules(&self, include_apps: bool) -> bool {
        !self.domains.is_empty() || !self.ips.is_empty() || !self.ports.is_empty()
            || (include_apps && !self.apps.is_empty())
    }
}

pub(crate) fn parse_port_rule(rule: &str) -> Option<(u16, u16)> {
    let rule = rule.trim();
    let (first, last) = rule.split_once('-').unwrap_or((rule, rule));
    let first: u16 = first.trim().parse().ok()?;
    let last: u16 = last.trim().parse().ok()?;
    (first != 0 && first <= last).then_some((first, last))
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
        },
    ]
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
        .filter(|n| !matches!(n.kind, crate::NodeKind::Hysteria2 { .. }))
        .min_by_key(|n| latencies.get(&n.id).copied().unwrap_or(u64::MAX))
}

/// Evaluates which rule, route group, and outbound node handles `target`.
pub fn test_route_target(
    target_input: &str,
    routing: &RoutingPreferences,
    nodes: &[NodeProfile],
    active_id: Option<&str>,
) -> RouteTestResult {
    let target = normalize_target(target_input);
    let port = destination_port(target_input);
    let parsed_ip = target.parse::<IpAddr>().ok();
    let default_node_name = active_id
        .and_then(|id| nodes.iter().find(|n| n.id == id))
        .map(|n| n.name.clone());
    let is_direct_mode = routing.routing_mode == "direct";

    // Helper for evaluating a single group match.
    let match_group = |g: &RouteGroup, matched_rule: String| -> RouteTestResult {
        match &g.action {
            GroupAction::Direct => RouteTestResult {
                target: target.clone(),
                action: "direct".to_owned(),
                matched_by: format!("路由组 · {}", g.name),
                matched_rule,
                node_name: None,
                exit_locked: g.exit_lock,
            },
            GroupAction::Block => RouteTestResult {
                target: target.clone(),
                action: "block".to_owned(),
                matched_by: format!("路由组 · {}", g.name),
                matched_rule,
                node_name: None,
                exit_locked: g.exit_lock,
            },
            GroupAction::DefaultProxy => {
                let fail_closed = g.exit_lock && default_node_name.is_none();
                RouteTestResult {
                    target: target.clone(),
                    action: if fail_closed { "block" } else { "proxy" }.to_owned(),
                    matched_by: format!("路由组 · {}", g.name),
                    matched_rule,
                    node_name: default_node_name.clone(),
                    exit_locked: g.exit_lock,
                }
            }
            GroupAction::AutoFastest => {
                let fastest = pick_fastest_xray_node(nodes, &routing.node_latencies)
                    .map(|n| n.name.clone())
                    .or_else(|| default_node_name.clone());
                let fail_closed = g.exit_lock && fastest.is_none();
                RouteTestResult {
                    target: target.clone(),
                    action: if fail_closed { "block" } else { "proxy" }.to_owned(),
                    matched_by: format!("路由组 · {}（自动最快）", g.name),
                    matched_rule,
                    node_name: fastest,
                    exit_locked: g.exit_lock,
                }
            }
            GroupAction::Node(nid) => {
                let found = nodes.iter().find(|n| n.id == *nid);
                if let Some(n) = found {
                    RouteTestResult {
                        target: target.clone(),
                        action: "proxy".to_owned(),
                        matched_by: format!("路由组 · {}", g.name),
                        matched_rule,
                        node_name: Some(n.name.clone()),
                        exit_locked: g.exit_lock,
                    }
                } else if g.exit_lock {
                    RouteTestResult {
                        target: target.clone(),
                        action: "block".to_owned(),
                        matched_by: format!("路由组 · {}（出口锁生效：指定节点不可用）", g.name),
                        matched_rule,
                        node_name: None,
                        exit_locked: true,
                    }
                } else {
                    RouteTestResult {
                        target: target.clone(),
                        action: "proxy".to_owned(),
                        matched_by: format!("路由组 · {}（回退主节点）", g.name),
                        matched_rule,
                        node_name: default_node_name.clone(),
                        exit_locked: false,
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
        let port = port?;
        group.ports.iter().find(|rule| {
            parse_port_rule(rule).is_some_and(|(first, last)| (first..=last).contains(&port))
        }).map(|rule| format!("port:{}", rule.trim()))
    };

    // 1. In Direct mode, only exit-locked route groups override direct.
    if is_direct_mode {
        for g in &routing.route_groups {
            if !g.enabled || !g.exit_lock {
                continue;
            }
            if let Some(rule) = matched_group_rule(g) {
                return match_group(g, rule);
            }
        }
        return RouteTestResult {
            target,
            action: "direct".to_owned(),
            matched_by: "全局直连模式".to_owned(),
            matched_rule: "Direct".to_owned(),
            node_name: None,
            exit_locked: false,
        };
    }

    // 2. Custom user rules (highest priority, matching build_xray_config).
    if let Some(ip) = parsed_ip {
        if let Some(r) = routing.block_ips.iter().find(|r| ip_matches_cidr(r, ip)) {
            return RouteTestResult {
                target,
                action: "block".to_owned(),
                matched_by: "自定义黑洞拦截 IP".to_owned(),
                matched_rule: r.clone(),
                node_name: None,
                exit_locked: false,
            };
        }
        if let Some(r) = routing.proxy_ips.iter().find(|r| ip_matches_cidr(r, ip)) {
            return RouteTestResult {
                target,
                action: "proxy".to_owned(),
                matched_by: "自定义强制代理 IP".to_owned(),
                matched_rule: r.clone(),
                node_name: default_node_name,
                exit_locked: false,
            };
        }
        if let Some(r) = routing.direct_ips.iter().find(|r| ip_matches_cidr(r, ip)) {
            return RouteTestResult {
                target,
                action: "direct".to_owned(),
                matched_by: "自定义强制直连 IP".to_owned(),
                matched_rule: r.clone(),
                node_name: None,
                exit_locked: false,
            };
        }
    } else {
        if let Some(r) = routing.block_domains.iter().find(|r| domain_matches(r, &target)) {
            return RouteTestResult {
                target,
                action: "block".to_owned(),
                matched_by: "自定义黑洞拦截域名".to_owned(),
                matched_rule: r.clone(),
                node_name: None,
                exit_locked: false,
            };
        }
        if let Some(r) = routing.proxy_domains.iter().find(|r| domain_matches(r, &target)) {
            return RouteTestResult {
                target,
                action: "proxy".to_owned(),
                matched_by: "自定义强制代理域名".to_owned(),
                matched_rule: r.clone(),
                node_name: default_node_name,
                exit_locked: false,
            };
        }
        if let Some(r) = routing.direct_domains.iter().find(|r| domain_matches(r, &target)) {
            return RouteTestResult {
                target,
                action: "direct".to_owned(),
                matched_by: "自定义强制直连域名".to_owned(),
                matched_rule: r.clone(),
                node_name: None,
                exit_locked: false,
            };
        }
    }

    // 3. Purpose-based Route Groups (evaluated top-to-bottom).
    for g in &routing.route_groups {
        if !g.enabled {
            continue;
        }
        if let Some(rule) = matched_group_rule(g) {
            return match_group(g, rule);
        }
    }

    // 4. Private / LAN / Tailscale developer networks.
    if let Some(reason) = is_private_or_dev_target(&target, parsed_ip) {
        return RouteTestResult {
            target,
            action: "direct".to_owned(),
            matched_by: "私有 / 开发者网络".to_owned(),
            matched_rule: reason.to_owned(),
            node_name: None,
            exit_locked: false,
        };
    }

    // 5. Fallback by routing mode.
    if routing.routing_mode == "global" || !routing.bypass_cn {
        RouteTestResult {
            target,
            action: "proxy".to_owned(),
            matched_by: "全局代理兜底".to_owned(),
            matched_rule: "MATCH -> proxy".to_owned(),
            node_name: default_node_name,
            exit_locked: false,
        }
    } else if target.ends_with(".cn") {
        RouteTestResult {
            target,
            action: "direct".to_owned(),
            matched_by: "智能分流（中国大陆后缀）".to_owned(),
            matched_rule: "geosite:cn".to_owned(),
            node_name: None,
            exit_locked: false,
        }
    } else {
        RouteTestResult {
            target,
            action: "proxy".to_owned(),
            matched_by: "智能分流默认（非 CN 走主节点）".to_owned(),
            matched_rule: "MATCH -> proxy".to_owned(),
            node_name: default_node_name,
            exit_locked: false,
        }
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
}
