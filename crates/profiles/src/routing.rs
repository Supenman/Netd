use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::{NodeProfile, RoutingPreferences};

fn default_true() -> bool {
    true
}

/// Target outbound action for a purpose-based route group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum GroupAction {
    /// Route through the primary active node.
    #[default]
    DefaultProxy,
    /// Route through a specific node ID from `ProfileStore.nodes`.
    Node(String),
    /// Send directly via the physical underlay.
    Direct,
    /// Drop / blackhole matching connections.
    Block,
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
    #[serde(default)]
    pub action: GroupAction,
    /// When enabled, traffic for this group never falls back to direct:
    /// even in Direct mode it routes through its proxy node, and if the
    /// assigned node is unavailable it fails closed to `block`.
    #[serde(default)]
    pub exit_lock: bool,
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
    if target == "localhost"
        || target.ends_with(".localhost")
        || target.ends_with(".local")
        || target.ends_with(".lan")
        || target.ends_with(".internal")
        || target.ends_with(".ts.net")
    {
        return Some("本地 / 局域网 / Tailscale 域名");
    }
    None
}

/// Evaluates which rule, route group, and outbound node handles `target`.
pub fn test_route_target(
    target_input: &str,
    routing: &RoutingPreferences,
    nodes: &[NodeProfile],
    active_id: Option<&str>,
) -> RouteTestResult {
    let target = normalize_target(target_input);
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

    // 1. In Direct mode, only exit-locked route groups override direct.
    if is_direct_mode {
        for g in &routing.route_groups {
            if !g.enabled || !g.exit_lock {
                continue;
            }
            if let Some(ip) = parsed_ip {
                if let Some(rule) = g.ips.iter().find(|r| ip_matches_cidr(r, ip)) {
                    return match_group(g, rule.clone());
                }
            } else if let Some(rule) = g.domains.iter().find(|r| domain_matches(r, &target)) {
                return match_group(g, rule.clone());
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
        if let Some(ip) = parsed_ip {
            if let Some(rule) = g.ips.iter().find(|r| ip_matches_cidr(r, ip)) {
                return match_group(g, rule.clone());
            }
        } else if let Some(rule) = g.domains.iter().find(|r| domain_matches(r, &target)) {
            return match_group(g, rule.clone());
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
    }
}
