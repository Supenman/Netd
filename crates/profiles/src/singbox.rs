//! sing-box v1.14+ configuration generator for Netd's optional full-protocol extension engine.
//!
//! Used automatically when the active node, any enabled route group target, or any
//! chained `dialer_proxy_id` relay uses a protocol that requires sing-box (`AnyTls`,
//! `Tuic`, `ShadowTls`, `Hysteria1`, `Ssh`, Shadowsocks with `plugin`/`uot`, or
//! multi-outbound `Hysteria2`).

use std::collections::HashSet;
use std::net::IpAddr;

use serde_json::{Map, Value, json};

use crate::parser::{NodeKind, NodeProfile};
use crate::routing::{DEV_NET_CIDRS, DEV_NET_DOMAINS, GroupAction};
use crate::{RenderOptions, RouteMode, resolve_host_bypass_ips, sanitize_outbound_tag};

const RULESET_GEOSITE_CN_TAG: &str = "geosite-cn";
const RULESET_GEOSITE_CN_URL: &str =
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs";
const RULESET_GEOIP_CN_TAG: &str = "geoip-cn";
const RULESET_GEOIP_CN_URL: &str =
    "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs";
const RULESET_ADS_TAG: &str = "geosite-category-ads-all";
const RULESET_ADS_URL: &str =
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs";

fn push_unique_ruleset(tags: &mut Vec<&'static str>, tag: &'static str) {
    if !tags.contains(&tag) {
        tags.push(tag);
    }
}

fn build_builtin_rulesets(tags: &[&'static str], opts: &RenderOptions) -> Vec<Value> {
    tags.iter()
        .filter_map(|tag| {
            let url = match *tag {
                RULESET_GEOSITE_CN_TAG => RULESET_GEOSITE_CN_URL,
                RULESET_GEOIP_CN_TAG => RULESET_GEOIP_CN_URL,
                RULESET_ADS_TAG => RULESET_ADS_URL,
                _ => return None,
            };
            Some(build_singbox_ruleset(tag, url, opts))
        })
        .collect()
}

fn apply_singbox_experimental(cfg: &mut Value, opts: &RenderOptions) {
    let mut experimental = serde_json::Map::new();
    if let Some(cache_path) = opts
        .singbox_cache_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        experimental.insert(
            "cache_file".to_owned(),
            json!({ "enabled": true, "path": cache_path }),
        );
    }
    if let Some(ctrl) = opts
        .singbox_clash_api
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut clash_api = json!({ "external_controller": ctrl });
        if let Some(secret) = opts
            .singbox_clash_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            clash_api["secret"] = json!(secret);
            clash_api["access_control_allow_origin"] = json!([]);
        }
        experimental.insert("clash_api".to_owned(), clash_api);
    }
    if !experimental.is_empty() {
        cfg["experimental"] = Value::Object(experimental);
    }
}

/// Builds a sing-box v1.14+ compliant JSON configuration (new typed DNS servers,
/// `route.rules` with `{ "action": "sniff" }` and `{ "action": "reject" }`,
/// `endpoints` for WireGuard, and `detour` chains for `dialer_proxy_id`).
pub fn build_singbox_config_with_nodes(
    node: &NodeProfile,
    all_nodes: &[NodeProfile],
    opts: &RenderOptions,
    app_ports: &[Option<u16>],
) -> std::io::Result<(Value, Vec<IpAddr>)> {
    let mut outbounds: Vec<Value> = Vec::new();
    let mut endpoints: Vec<Value> = Vec::new();
    let mut emitted_tags: HashSet<String> = HashSet::new();
    let mut bypass_ips: Vec<IpAddr> = Vec::new();

    // Emit the primary node (plus any chained dialer_proxy relays).
    let mut visiting = HashSet::new();
    let primary_ok = emit_node_with_chain(
        node,
        "proxy",
        all_nodes,
        &mut outbounds,
        &mut endpoints,
        &mut emitted_tags,
        &mut bypass_ips,
        &mut visiting,
    );
    if !primary_ok {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("sing-box cannot render primary node protocol: {}", node.protocol_label()),
        ));
    }

    // Build per-group routing rules and lazily materialize secondary node outbounds.
    let mut group_rules: Vec<Value> = Vec::new();
    let mut app_rules: Vec<Value> = Vec::new();
    let mut referenced_rule_sets: Vec<&'static str> = Vec::new();

    for (index, g) in opts.route_groups.iter().enumerate() {
        if !g.applies_in(opts.route_mode) || !g.has_rules(opts.enable_app_routes) {
            continue;
        }
        let target_action = match &g.action {
            GroupAction::DefaultProxy => GroupRouteTarget::Outbound("proxy".to_owned()),
            GroupAction::Direct => GroupRouteTarget::Outbound("direct".to_owned()),
            GroupAction::Block => GroupRouteTarget::Reject,
            GroupAction::AutoFastest | GroupAction::Fallback => {
                let picked = if matches!(&g.action, GroupAction::Fallback) {
                    g.resolve_fallback(all_nodes, &opts.node_latencies, false)
                } else {
                    g.resolve_auto_fastest(all_nodes, &opts.node_latencies, false)
                };
                match picked {
                    Some(target) if target.id == node.id => {
                        GroupRouteTarget::Outbound("proxy".to_owned())
                    }
                    Some(target) => {
                        let tag = format!("node-{}", sanitize_outbound_tag(&target.id));
                        let mut chain_visiting = HashSet::new();
                        if emit_node_with_chain(
                            target,
                            &tag,
                            all_nodes,
                            &mut outbounds,
                            &mut endpoints,
                            &mut emitted_tags,
                            &mut bypass_ips,
                            &mut chain_visiting,
                        ) {
                            GroupRouteTarget::Outbound(tag)
                        } else if g.exit_lock {
                            GroupRouteTarget::Reject
                        } else {
                            GroupRouteTarget::Outbound("proxy".to_owned())
                        }
                    }
                    None if g.exit_lock => GroupRouteTarget::Reject,
                    None => GroupRouteTarget::Outbound("proxy".to_owned()),
                }
            }
            GroupAction::Node(nid) => {
                if nid == &node.id {
                    GroupRouteTarget::Outbound("proxy".to_owned())
                } else if let Some(target) = all_nodes.iter().find(|n| n.id == *nid) {
                    let tag = format!("node-{}", sanitize_outbound_tag(&target.id));
                    let mut chain_visiting = HashSet::new();
                    if emit_node_with_chain(
                        target,
                        &tag,
                        all_nodes,
                        &mut outbounds,
                        &mut endpoints,
                        &mut emitted_tags,
                        &mut bypass_ips,
                        &mut chain_visiting,
                    ) {
                        GroupRouteTarget::Outbound(tag)
                    } else if g.exit_lock {
                        GroupRouteTarget::Reject
                    } else {
                        GroupRouteTarget::Outbound("proxy".to_owned())
                    }
                } else if g.exit_lock {
                    GroupRouteTarget::Reject
                } else {
                    GroupRouteTarget::Outbound("proxy".to_owned())
                }
            }
        };

        if let Some(port) = app_ports.get(index).copied().flatten() {
            let mut rule = Map::new();
            rule.insert("inbound".to_owned(), json!([format!("app-route-{port}")]));
            apply_target(&mut rule, &target_action);
            app_rules.push(Value::Object(rule));
        }
        group_rules.extend(build_domain_rule(
            &g.domains,
            &target_action,
            &mut referenced_rule_sets,
        ));
        group_rules.extend(build_ip_rule(
            &g.ips,
            &target_action,
            &mut referenced_rule_sets,
        ));
        let mut ports = Vec::new();
        let mut ranges = Vec::new();
        for port in g.ports.iter().filter_map(|rule| crate::routing::parse_port_rule(rule)) {
            if port.0 == port.1 {
                ports.push(port.0);
            } else {
                ranges.push(format!("{}:{}", port.0, port.1));
            }
        }
        for (key, values) in [("port", json!(ports)), ("port_range", json!(ranges))] {
            if values.as_array().is_some_and(|items| !items.is_empty()) {
                let mut rule = Map::new();
                rule.insert(key.to_owned(), values);
                apply_target(&mut rule, &target_action);
                group_rules.push(Value::Object(rule));
            }
        }
    }

    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let mut rules: Vec<Value> = vec![json!({ "action": "sniff" })];
    if opts.route_mode == RouteMode::Direct {
        rules.extend(app_rules);
        rules.extend(group_rules);
    } else {
        // 1. User custom rules take highest precedence (block > proxy > direct).
        if !opts.block_ips.is_empty() {
            rules.extend(build_ip_rule(
                &opts.block_ips,
                &GroupRouteTarget::Reject,
                &mut referenced_rule_sets,
            ));
        }
        if !opts.block_domains.is_empty() {
            rules.extend(build_domain_rule(
                &opts.block_domains,
                &GroupRouteTarget::Reject,
                &mut referenced_rule_sets,
            ));
        }
        if !opts.proxy_ips.is_empty() {
            rules.extend(build_ip_rule(
                &opts.proxy_ips,
                &GroupRouteTarget::Outbound("proxy".to_owned()),
                &mut referenced_rule_sets,
            ));
        }
        if !opts.proxy_domains.is_empty() {
            rules.extend(build_domain_rule(
                &opts.proxy_domains,
                &GroupRouteTarget::Outbound("proxy".to_owned()),
                &mut referenced_rule_sets,
            ));
        }
        let bypass_cidrs = crate::routing::valid_bypass_cidrs(&opts.bypass_cidrs);
        if !bypass_cidrs.is_empty() {
            rules.extend(build_ip_rule(
                &bypass_cidrs,
                &GroupRouteTarget::Outbound("direct".to_owned()),
                &mut referenced_rule_sets,
            ));
        }
        if !opts.direct_ips.is_empty() {
            rules.extend(build_ip_rule(
                &opts.direct_ips,
                &GroupRouteTarget::Outbound("direct".to_owned()),
                &mut referenced_rule_sets,
            ));
        }
        if !opts.direct_domains.is_empty() {
            rules.extend(build_domain_rule(
                &opts.direct_domains,
                &GroupRouteTarget::Outbound("direct".to_owned()),
                &mut referenced_rule_sets,
            ));
        }

        // 2. Purpose-based Route Groups.
        rules.extend(app_rules);
        rules.extend(group_rules);

        // 3. Private / LAN / Developer networks.
        if opts.auto_bypass_lan {
            let dev_doms: Vec<String> = DEV_NET_DOMAINS.iter().map(|s| (*s).to_owned()).collect();
            rules.extend(build_domain_rule(
                &dev_doms,
                &GroupRouteTarget::Outbound("direct".to_owned()),
                &mut referenced_rule_sets,
            ));
            let mut dev_cidrs: Vec<String> = Vec::new();
            let mut has_private = false;
            for c in DEV_NET_CIDRS {
                if *c == "geoip:private" {
                    has_private = true;
                } else {
                    dev_cidrs.push((*c).to_owned());
                }
            }
            if has_private {
                rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
            }
            if !dev_cidrs.is_empty() {
                rules.push(json!({ "ip_cidr": dev_cidrs, "outbound": "direct" }));
            }
        } else {
            rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
        }

        if opts.block_ads {
            push_unique_ruleset(&mut referenced_rule_sets, RULESET_ADS_TAG);
            rules.push(json!({
                "rule_set": [RULESET_ADS_TAG],
                "action": "reject"
            }));
        }
        if opts.block_webrtc {
            rules.push(json!({
                "network": "udp",
                "port": [3478, 5349, 19302],
                "action": "reject"
            }));
            rules.push(json!({
                "domain_keyword": ["stun."],
                "action": "reject"
            }));
        }

        if opts.route_mode == RouteMode::BypassCn {
            push_unique_ruleset(&mut referenced_rule_sets, RULESET_GEOSITE_CN_TAG);
            push_unique_ruleset(&mut referenced_rule_sets, RULESET_GEOIP_CN_TAG);
            rules.push(json!({
                "domain_suffix": [".cn"],
                "outbound": "direct"
            }));
            rules.push(json!({
                "rule_set": [RULESET_GEOSITE_CN_TAG],
                "outbound": "direct"
            }));
            // sing-box 1.11+ does not implicitly resolve domains for IP/GeoIP rules.
            // Resolve remaining unmatched domains here so unlisted domestic domains
            // resolving to CN/private IPs match `geoip-cn` / `ip_is_private` -> direct.
            rules.push(json!({
                "action": "resolve"
            }));
            rules.push(json!({
                "ip_is_private": true,
                "outbound": "direct"
            }));
            rules.push(json!({
                "rule_set": [RULESET_GEOIP_CN_TAG],
                "outbound": "direct"
            }));
        }

        let rule_sets = build_builtin_rulesets(&referenced_rule_sets, opts);
        let dns = build_singbox_dns(opts, opts.route_mode);

        let mut inbounds = build_singbox_proxy_inbounds(opts);
        append_app_inbounds(&mut inbounds, app_ports);
        if let Some(dns_port) = opts.dns_proxy_port.filter(|p| *p != 0) {
            inbounds.push(json!({
                "type": "direct",
                "tag": "dns-in",
                "listen": "127.0.0.1",
                "listen_port": dns_port
            }));
            rules.insert(0, json!({ "inbound": ["dns-in"], "action": "hijack-dns" }));
        }

        let final_outbound = "proxy";

        let mut route_obj = json!({
            "rules": rules,
            "final": final_outbound,
            "default_domain_resolver": "dns-direct"
        });
        if !rule_sets.is_empty() {
            route_obj["rule_set"] = Value::Array(rule_sets);
        }

        let mut cfg = json!({
            "log": { "level": "warn" },
            "dns": dns,
            "inbounds": inbounds,
            "outbounds": outbounds,
            "route": route_obj
        });
        apply_singbox_experimental(&mut cfg, opts);
        if !endpoints.is_empty() {
            cfg["endpoints"] = Value::Array(endpoints);
        }
        return Ok((cfg, bypass_ips));
    }

    let rule_sets = build_builtin_rulesets(&referenced_rule_sets, opts);
    let dns = build_singbox_dns(opts, RouteMode::Direct);
    let mut inbounds = build_singbox_proxy_inbounds(opts);
    append_app_inbounds(&mut inbounds, app_ports);
    if let Some(dns_port) = opts.dns_proxy_port.filter(|p| *p != 0) {
        inbounds.push(json!({
            "type": "direct",
            "tag": "dns-in",
            "listen": "127.0.0.1",
            "listen_port": dns_port
        }));
        rules.insert(0, json!({ "inbound": ["dns-in"], "action": "hijack-dns" }));
    }
    let mut route_obj = json!({
        "rules": rules,
        "final": "direct",
        "default_domain_resolver": "dns-direct"
    });
    if !rule_sets.is_empty() {
        route_obj["rule_set"] = Value::Array(rule_sets);
    }
    let mut cfg = json!({
        "log": { "level": "warn" },
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route_obj
    });
    apply_singbox_experimental(&mut cfg, opts);
    if !endpoints.is_empty() {
        cfg["endpoints"] = Value::Array(endpoints);
    }
    Ok((cfg, bypass_ips))
}

fn build_singbox_proxy_inbounds(opts: &RenderOptions) -> Vec<Value> {
    let http_port = opts.effective_http_port();
    let (lan_socks_port, lan_http_port) = opts.lan_auth_ports();
    if opts.allow_lan {
        if let Some((user, pass)) = opts.lan_auth.as_ref() {
            return vec![
                json!({
                    "type": "socks",
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "listen_port": opts.sidecar_socks_port
                }),
                json!({
                    "type": "http",
                    "tag": "http-in",
                    "listen": "127.0.0.1",
                    "listen_port": http_port
                }),
                json!({
                    "type": "socks",
                    "tag": "socks-lan",
                    "listen": "0.0.0.0",
                    "listen_port": lan_socks_port,
                    "users": [{ "username": user, "password": pass }]
                }),
                json!({
                    "type": "http",
                    "tag": "http-lan",
                    "listen": "0.0.0.0",
                    "listen_port": lan_http_port,
                    "users": [{ "username": user, "password": pass }]
                }),
            ];
        }
    }
    let listen = if opts.allow_lan {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    vec![
        json!({
            "type": "socks",
            "tag": "socks-in",
            "listen": listen,
            "listen_port": opts.sidecar_socks_port
        }),
        json!({
            "type": "http",
            "tag": "http-in",
            "listen": listen,
            "listen_port": http_port
        }),
    ]
}

fn append_app_inbounds(inbounds: &mut Vec<Value>, ports: &[Option<u16>]) {
    inbounds.extend(ports.iter().flatten().map(|port| json!({
        "tag": format!("app-route-{port}"),
        "type": "socks",
        "listen": "127.0.0.1",
        "listen_port": port,
    })));
}

fn build_singbox_ruleset(tag: &str, url: &str, opts: &RenderOptions) -> Value {
    if let Some(dir) = opts.singbox_ruleset_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let path = std::path::Path::new(dir).join(format!("{tag}.srs"));
        if opts.singbox_managed_rulesets
            || std::fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() >= 16)
        {
            return json!({
                "type": "local",
                "tag": tag,
                "format": "binary",
                "path": path.to_string_lossy()
            });
        }
    }
    json!({
        "type": "remote",
        "tag": tag,
        "format": "binary",
        "url": url,
        "download_detour": "proxy",
        "update_interval": "7d"
    })
}

fn build_singbox_dns(opts: &RenderOptions, route_mode: RouteMode) -> Value {
    let split_cn = route_mode == RouteMode::BypassCn;
    let parsed = crate::parse_dns_upstream(&opts.dns_server).ok();
    let needs_bootstrap = parsed
        .as_ref()
        .is_some_and(crate::DnsUpstream::needs_bootstrap);
    let remote_server = match parsed.as_ref() {
        Some(crate::DnsUpstream::Doh { host, port, path, .. }) => {
            let mut obj = json!({
                "type": "https",
                "tag": "dns-remote",
                "server": host,
                "server_port": port,
                "path": path,
                "detour": "proxy"
            });
            if needs_bootstrap {
                obj["domain_resolver"] = json!("dns-direct");
            }
            obj
        }
        Some(crate::DnsUpstream::Dot { host, port }) => {
            let mut obj = json!({
                "type": "tls",
                "tag": "dns-remote",
                "server": host,
                "server_port": port,
                "detour": "proxy"
            });
            if needs_bootstrap {
                obj["domain_resolver"] = json!("dns-direct");
            }
            obj
        }
        Some(crate::DnsUpstream::Doq { host, port }) => {
            let mut obj = json!({
                "type": "quic",
                "tag": "dns-remote",
                "server": host,
                "server_port": port,
                "detour": "proxy"
            });
            if needs_bootstrap {
                obj["domain_resolver"] = json!("dns-direct");
            }
            obj
        }
        _ => json!({
            "type": "udp",
            "tag": "dns-remote",
            "server": opts.dns_server,
            "detour": "proxy"
        }),
    };

    // Use explicit UDP DNS when `dns_proxy_port` is configured (TUN mode, where OS DNS
    // points into Wintun and `type: local` risks self-recursion), and `local` otherwise.
    // Never set `"detour": "direct"` on typed DNS servers (sing-box rejects empty direct detours).
    // Use `223.5.5.5` for direct TUN bootstrap so proxy hostnames resolve cleanly without
    // GFW UDP/53 poisoning of foreign resolvers.
    let use_udp_direct = opts.dns_proxy_port.is_some();
    let dns_direct = if use_udp_direct {
        json!({
            "type": "udp",
            "tag": "dns-direct",
            "server": "223.5.5.5"
        })
    } else {
        json!({
            "type": "local",
            "tag": "dns-direct"
        })
    };
    let mut servers = vec![remote_server, dns_direct];
    if route_mode == RouteMode::Direct {
        return json!({
            "servers": servers,
            "final": "dns-direct"
        });
    }
    if split_cn {
        let encrypted = parsed
            .as_ref()
            .is_some_and(|d| !matches!(d, crate::DnsUpstream::Plain(_)));
        if encrypted {
            servers.push(json!({
                "type": "https",
                "tag": "dns-local",
                "server": "223.5.5.5",
                "server_port": 443,
                "path": "/dns-query"
            }));
        } else if use_udp_direct {
            servers.push(json!({
                "type": "udp",
                "tag": "dns-local",
                "server": "223.5.5.5"
            }));
        } else {
            servers.push(json!({
                "type": "local",
                "tag": "dns-local"
            }));
        }
        json!({
            "servers": servers,
            "rules": [
                { "domain_suffix": [".cn"], "server": "dns-local" },
                { "rule_set": ["geosite-cn"], "server": "dns-local" }
            ],
            "final": "dns-remote"
        })
    } else {
        json!({
            "servers": servers,
            "final": "dns-remote"
        })
    }
}

#[derive(Debug, Clone)]
enum GroupRouteTarget {
    Outbound(String),
    Reject,
}

fn find_relay_node<'a>(relay_ref: &str, all_nodes: &'a [NodeProfile]) -> Option<&'a NodeProfile> {
    let trimmed = relay_ref.trim();
    if trimmed.is_empty() {
        return None;
    }
    all_nodes
        .iter()
        .find(|n| n.id == trimmed || n.name.eq_ignore_ascii_case(trimmed))
}

#[allow(clippy::too_many_arguments)]
fn emit_node_with_chain(
    node: &NodeProfile,
    tag: &str,
    all_nodes: &[NodeProfile],
    outbounds: &mut Vec<Value>,
    endpoints: &mut Vec<Value>,
    emitted_tags: &mut HashSet<String>,
    bypass_ips: &mut Vec<IpAddr>,
    visiting: &mut HashSet<String>,
) -> bool {
    if emitted_tags.contains(tag) {
        return true;
    }
    if !visiting.insert(node.id.clone()) {
        // Cycle guard for chained dialer_proxy_id references.
        return false;
    }

    let detour_tag = if let Some(relay_ref) = node.dialer_proxy_id.as_deref() {
        if let Some(relay) = find_relay_node(relay_ref, all_nodes) {
            if relay.id != node.id && !visiting.contains(&relay.id) {
                let rtag = format!("relay-{}", sanitize_outbound_tag(&relay.id));
                if emit_node_with_chain(
                    relay,
                    &rtag,
                    all_nodes,
                    outbounds,
                    endpoints,
                    emitted_tags,
                    bypass_ips,
                    visiting,
                ) {
                    Some(rtag)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let emitted = match &node.kind {
        NodeKind::WireGuard {
            secret_key,
            public_key,
            local_address,
            mtu,
            reserved,
        } => {
            let addrs: Vec<String> = local_address
                .as_deref()
                .unwrap_or("172.16.0.2/32")
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|a| {
                    if a.contains('/') {
                        a.to_owned()
                    } else if a.contains(':') {
                        format!("{a}/128")
                    } else {
                        format!("{a}/32")
                    }
                })
                .collect();
            let addrs = if addrs.is_empty() {
                vec!["172.16.0.2/32".to_owned()]
            } else {
                addrs
            };
            let mut peer = json!({
                "address": node.host,
                "port": node.port,
                "public_key": public_key,
                "allowed_ips": ["0.0.0.0/0", "::/0"]
            });
            if let Some(r) = reserved {
                if !r.is_empty() {
                    peer["reserved"] = json!(r);
                }
            }
            let mut ep = json!({
                "type": "wireguard",
                "tag": tag,
                "private_key": secret_key,
                "address": addrs,
                "mtu": mtu.unwrap_or(1420),
                "peers": [peer]
            });
            if let Some(dt) = &detour_tag {
                ep["detour"] = json!(dt);
            }
            endpoints.push(ep);
            emitted_tags.insert(tag.to_owned());
            true
        }
        NodeKind::ShadowTls {
            version,
            password,
            sni,
            fingerprint,
            allow_insecure,
            inner_method,
            inner_password,
        } => {
            let tls = build_sb_tls(
                &node.host,
                sni.as_deref(),
                &[],
                fingerprint.as_deref(),
                *allow_insecure,
                None,
                None,
            );
            let mut stls = json!({
                "type": "shadowtls",
                "server": node.host,
                "server_port": node.port,
                "version": version,
                "password": password,
                "tls": tls
            });
            if let Some(dt) = &detour_tag {
                stls["detour"] = json!(dt);
            }
            if let (Some(method), Some(inner_pw)) = (inner_method, inner_password) {
                let stls_tag = format!("{tag}-stls");
                stls["tag"] = json!(stls_tag);
                outbounds.push(stls);
                emitted_tags.insert(stls_tag.clone());
                outbounds.push(json!({
                    "type": "shadowsocks",
                    "tag": tag,
                    "method": method,
                    "password": inner_pw,
                    "detour": stls_tag
                }));
                emitted_tags.insert(tag.to_owned());
            } else {
                stls["tag"] = json!(tag);
                outbounds.push(stls);
                emitted_tags.insert(tag.to_owned());
            }
            true
        }
        _ => {
            if let Some(ob) = build_single_outbound(node, tag, detour_tag.as_deref()) {
                outbounds.push(ob);
                emitted_tags.insert(tag.to_owned());
                true
            } else {
                false
            }
        }
    };

    if emitted {
        for ip in resolve_host_bypass_ips(&node.host, node.port) {
            if !bypass_ips.contains(&ip) {
                bypass_ips.push(ip);
            }
        }
    }
    visiting.remove(&node.id);
    emitted
}

fn build_sb_tls(
    default_host: &str,
    sni: Option<&str>,
    alpn: &[String],
    fingerprint: Option<&str>,
    allow_insecure: bool,
    reality_pubkey: Option<&str>,
    reality_sid: Option<&str>,
) -> Value {
    let mut tls = json!({
        "enabled": true,
        "server_name": sni.unwrap_or(default_host)
    });
    if allow_insecure {
        tls["insecure"] = json!(true);
    }
    if !alpn.is_empty() {
        tls["alpn"] = json!(alpn);
    }
    if let Some(fp) = fingerprint {
        if !fp.is_empty() {
            tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
        }
    }
    if let Some(pk) = reality_pubkey {
        if !pk.is_empty() {
            tls["reality"] = json!({
                "enabled": true,
                "public_key": pk,
                "short_id": reality_sid.unwrap_or("")
            });
            if tls.get("utls").is_none() {
                tls["utls"] = json!({ "enabled": true, "fingerprint": "chrome" });
            }
        }
    }
    tls
}

fn build_sb_transport(
    network: Option<&str>,
    ws_path: Option<&str>,
    ws_host: Option<&str>,
    grpc_service_name: Option<&str>,
) -> Option<Value> {
    let net = network?.to_ascii_lowercase();
    match net.as_str() {
        "ws" => {
            let mut tr = json!({
                "type": "ws",
                "path": ws_path.unwrap_or("/")
            });
            if let Some(h) = ws_host {
                tr["headers"] = json!({ "Host": h });
            }
            Some(tr)
        }
        "httpupgrade" => {
            let mut tr = json!({
                "type": "httpupgrade",
                "path": ws_path.unwrap_or("/")
            });
            if let Some(h) = ws_host {
                tr["host"] = json!(h);
            }
            Some(tr)
        }
        "grpc" => Some(json!({
            "type": "grpc",
            "service_name": grpc_service_name.unwrap_or("")
        })),
        "h2" | "http" => {
            let mut tr = json!({
                "type": "http",
                "path": ws_path.unwrap_or("/")
            });
            if let Some(h) = ws_host {
                tr["host"] = json!([h]);
            }
            Some(tr)
        }
        _ => None,
    }
}

fn parse_singbox_server_ports(mport: &str) -> Vec<String> {
    mport
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|seg| {
            let norm = seg.replace('-', ":");
            if norm.contains(':') {
                norm
            } else {
                format!("{norm}:{norm}")
            }
        })
        .collect()
}

fn build_single_outbound(node: &NodeProfile, tag: &str, detour: Option<&str>) -> Option<Value> {
    let mut ob = match &node.kind {
        NodeKind::Vless {
            uuid,
            flow,
            security,
            sni,
            network,
            alpn,
            public_key,
            short_id,
            fingerprint,
            ws_path,
            ws_host,
            grpc_service_name,
            allow_insecure,
            ..
        } => {
            let mut v = json!({
                "type": "vless",
                "tag": tag,
                "server": node.host,
                "server_port": node.port,
                "uuid": uuid
            });
            if let Some(f) = flow {
                if !f.is_empty() {
                    v["flow"] = json!(f);
                }
            }
            if let Some(sec) = security {
                if sec.eq_ignore_ascii_case("tls") {
                    v["tls"] = build_sb_tls(
                        &node.host,
                        sni.as_deref().or(ws_host.as_deref()),
                        alpn,
                        fingerprint.as_deref(),
                        *allow_insecure,
                        None,
                        None,
                    );
                } else if sec.eq_ignore_ascii_case("reality") {
                    v["tls"] = build_sb_tls(
                        &node.host,
                        sni.as_deref(),
                        alpn,
                        fingerprint.as_deref(),
                        *allow_insecure,
                        public_key.as_deref(),
                        short_id.as_deref(),
                    );
                }
            }
            if let Some(tr) = build_sb_transport(
                network.as_deref(),
                ws_path.as_deref(),
                ws_host.as_deref(),
                grpc_service_name.as_deref(),
            ) {
                v["transport"] = tr;
            }
            v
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
            let mut v = json!({
                "type": "vmess",
                "tag": tag,
                "server": node.host,
                "server_port": node.port,
                "uuid": uuid,
                "alter_id": alter_id,
                "security": cipher.as_deref().unwrap_or("auto")
            });
            if security
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("tls"))
            {
                v["tls"] = build_sb_tls(
                    &node.host,
                    sni.as_deref().or(ws_host.as_deref()),
                    alpn,
                    fingerprint.as_deref(),
                    *allow_insecure,
                    None,
                    None,
                );
            }
            if let Some(tr) = build_sb_transport(
                network.as_deref(),
                ws_path.as_deref(),
                ws_host.as_deref(),
                grpc_service_name.as_deref(),
            ) {
                v["transport"] = tr;
            }
            v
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
            let mut v = json!({
                "type": "trojan",
                "tag": tag,
                "server": node.host,
                "server_port": node.port,
                "password": password,
                "tls": build_sb_tls(
                    &node.host,
                    sni.as_deref().or(ws_host.as_deref()),
                    alpn,
                    fingerprint.as_deref(),
                    *allow_insecure,
                    None,
                    None,
                )
            });
            if let Some(tr) = build_sb_transport(
                network.as_deref(),
                ws_path.as_deref(),
                ws_host.as_deref(),
                grpc_service_name.as_deref(),
            ) {
                v["transport"] = tr;
            }
            v
        }
        NodeKind::Shadowsocks {
            method,
            password,
            plugin,
            plugin_opts,
            uot,
        } => {
            let mut v = json!({
                "type": "shadowsocks",
                "tag": tag,
                "server": node.host,
                "server_port": node.port,
                "method": method,
                "password": password
            });
            if let Some(p) = plugin {
                let p_trim = p.trim();
                if !p_trim.is_empty() {
                    let mapped_plugin = if p_trim.eq_ignore_ascii_case("obfs") {
                        "obfs-local"
                    } else {
                        p_trim
                    };
                    v["plugin"] = json!(mapped_plugin);
                    if let Some(po) = plugin_opts {
                        let po_trim = po.trim();
                        if !po_trim.is_empty() {
                            let normalized = if mapped_plugin.eq_ignore_ascii_case("obfs-local") {
                                po_trim
                                    .split(';')
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(|part| {
                                        if let Some((k, val)) = part.split_once('=') {
                                            match k.trim().to_ascii_lowercase().as_str() {
                                                "mode" => format!("obfs={}", val.trim()),
                                                "host" => format!("obfs-host={}", val.trim()),
                                                _ => part.to_owned(),
                                            }
                                        } else {
                                            part.to_owned()
                                        }
                                    })
                                    .collect::<Vec<_>>()
                                    .join(";")
                            } else {
                                po_trim.to_owned()
                            };
                            v["plugin_opts"] = json!(normalized);
                        }
                    }
                }
            }
            if *uot {
                v["udp_over_tcp"] = json!(true);
            }
            v
        }
        NodeKind::Http {
            username,
            password,
            tls,
            sni,
            allow_insecure,
        } => {
            let mut v = json!({
                "type": "http",
                "tag": tag,
                "server": node.host,
                "server_port": node.port
            });
            if let Some(u) = username {
                v["username"] = json!(u);
                v["password"] = json!(password.as_deref().unwrap_or(""));
            }
            if *tls {
                v["tls"] = build_sb_tls(
                    &node.host,
                    sni.as_deref(),
                    &[],
                    None,
                    *allow_insecure,
                    None,
                    None,
                );
            }
            v
        }
        NodeKind::Socks5 {
            username, password, ..
        } => {
            let mut v = json!({
                "type": "socks",
                "tag": tag,
                "server": node.host,
                "server_port": node.port,
                "version": "5"
            });
            if let Some(u) = username {
                v["username"] = json!(u);
                v["password"] = json!(password.as_deref().unwrap_or(""));
            }
            v
        }
        NodeKind::Hysteria2 {
            password,
            sni,
            obfs,
            obfs_password,
            mport,
            up_mbps,
            down_mbps,
            allow_insecure,
            ..
        } => {
            let mut v = json!({
                "type": "hysteria2",
                "tag": tag,
                "server": node.host,
                "server_port": node.port,
                "password": password,
                "tls": build_sb_tls(
                    &node.host,
                    sni.as_deref(),
                    &[],
                    None,
                    *allow_insecure,
                    None,
                    None,
                )
            });
            if let Some(mp) = mport {
                let ports = parse_singbox_server_ports(mp);
                if !ports.is_empty() {
                    v["server_ports"] = json!(ports);
                }
            }
            if let Some(up) = up_mbps {
                v["up_mbps"] = json!(up);
            }
            if let Some(down) = down_mbps {
                v["down_mbps"] = json!(down);
            }
            if let Some(o) = obfs {
                if !o.is_empty() {
                    v["obfs"] = json!({
                        "type": o,
                        "password": obfs_password.as_deref().unwrap_or("")
                    });
                }
            }
            v
        }
        NodeKind::AnyTls {
            password,
            sni,
            alpn,
            fingerprint,
            allow_insecure,
            idle_session_check_interval,
            idle_session_timeout,
            min_idle_session,
        } => {
            let mut v = json!({
                "type": "anytls",
                "tag": tag,
                "server": node.host,
                "server_port": node.port,
                "password": password,
                "tls": build_sb_tls(
                    &node.host,
                    sni.as_deref(),
                    alpn,
                    fingerprint.as_deref(),
                    *allow_insecure,
                    None,
                    None,
                )
            });
            if let Some(iv) = idle_session_check_interval {
                v["idle_session_check_interval"] = json!(iv);
            }
            if let Some(to) = idle_session_timeout {
                v["idle_session_timeout"] = json!(to);
            }
            if let Some(m) = min_idle_session {
                v["min_idle_session"] = json!(m);
            }
            v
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
            let alpn_effective: Vec<String> = if alpn.is_empty() {
                vec!["h3".to_owned()]
            } else {
                alpn.clone()
            };
            let mut v = json!({
                "type": "tuic",
                "tag": tag,
                "server": node.host,
                "server_port": node.port,
                "uuid": uuid,
                "password": password,
                "congestion_control": congestion_control.as_deref().unwrap_or("bbr"),
                "udp_relay_mode": udp_relay_mode.as_deref().unwrap_or("native"),
                "zero_rtt_handshake": *zero_rtt,
                "tls": build_sb_tls(
                    &node.host,
                    sni.as_deref(),
                    &alpn_effective,
                    None,
                    *allow_insecure,
                    None,
                    None,
                )
            });
            if v["password"].as_str().is_some_and(str::is_empty) {
                v.as_object_mut().map(|m| m.remove("password"));
            }
            v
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
            let mut v = json!({
                "type": "hysteria",
                "tag": tag,
                "server": node.host,
                "server_port": node.port,
                "auth_str": auth,
                "up_mbps": up_mbps.unwrap_or(50),
                "down_mbps": down_mbps.unwrap_or(200),
                "tls": build_sb_tls(
                    &node.host,
                    sni.as_deref(),
                    alpn,
                    None,
                    *allow_insecure,
                    None,
                    None,
                )
            });
            if let Some(o) = obfs {
                if !o.is_empty() {
                    v["obfs"] = json!(o);
                }
            }
            v
        }
        NodeKind::Ssh {
            username,
            password,
            private_key,
            private_key_passphrase,
            host_key,
        } => {
            let mut v = json!({
                "type": "ssh",
                "tag": tag,
                "server": node.host,
                "server_port": node.port,
                "user": username
            });
            if let Some(pw) = password {
                if !pw.is_empty() {
                    v["password"] = json!(pw);
                }
            }
            if let Some(pk) = private_key {
                if !pk.is_empty() {
                    v["private_key"] = json!(pk);
                }
            }
            if let Some(pp) = private_key_passphrase {
                if !pp.is_empty() {
                    v["private_key_passphrase"] = json!(pp);
                }
            }
            if !host_key.is_empty() {
                v["host_key"] = json!(host_key);
            }
            v
        }
        NodeKind::WireGuard { .. } | NodeKind::ShadowTls { .. } | NodeKind::Masque { .. } => {
            return None;
        }
    };
    if let Some(dt) = detour {
        ob["detour"] = json!(dt);
    }
    Some(ob)
}

fn build_domain_rule(
    raw_rules: &[String],
    target: &GroupRouteTarget,
    rule_set_tags: &mut Vec<&'static str>,
) -> Vec<Value> {
    let mut exact = Vec::new();
    let mut suffix = Vec::new();
    let mut keyword = Vec::new();
    let mut regex = Vec::new();
    let mut local_rule_sets: Vec<&'static str> = Vec::new();
    for raw in raw_rules {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        if s.eq_ignore_ascii_case("geosite:cn") {
            push_unique_ruleset(&mut local_rule_sets, RULESET_GEOSITE_CN_TAG);
            push_unique_ruleset(rule_set_tags, RULESET_GEOSITE_CN_TAG);
            continue;
        }
        if s.eq_ignore_ascii_case("geosite:category-ads-all") {
            push_unique_ruleset(&mut local_rule_sets, RULESET_ADS_TAG);
            push_unique_ruleset(rule_set_tags, RULESET_ADS_TAG);
            continue;
        }
        if s.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("geosite:")) {
            continue;
        }
        if let Some(v) = s.strip_prefix("full:") {
            exact.push(v.trim().to_owned());
        } else if let Some(v) = s.strip_prefix("domain:") {
            suffix.push(v.trim().to_owned());
        } else if let Some(v) = s.strip_prefix("keyword:") {
            keyword.push(v.trim().to_owned());
        } else if let Some(v) = s.strip_prefix("regexp:") {
            regex.push(v.trim().to_owned());
        } else {
            suffix.push(s.to_owned());
        }
    }
    let mut out = Vec::new();
    if !local_rule_sets.is_empty() {
        let mut rule = Map::new();
        rule.insert("rule_set".to_owned(), json!(local_rule_sets));
        apply_target(&mut rule, target);
        out.push(Value::Object(rule));
    }
    for (key, vals) in [
        ("domain", exact),
        ("domain_suffix", suffix),
        ("domain_keyword", keyword),
        ("domain_regex", regex),
    ] {
        if !vals.is_empty() {
            let mut rule = Map::new();
            rule.insert(key.to_owned(), json!(vals));
            apply_target(&mut rule, target);
            out.push(Value::Object(rule));
        }
    }
    out
}

fn build_ip_rule(
    raw_ips: &[String],
    target: &GroupRouteTarget,
    rule_set_tags: &mut Vec<&'static str>,
) -> Vec<Value> {
    let mut cidrs = Vec::new();
    let mut is_private = false;
    let mut local_rule_sets: Vec<&'static str> = Vec::new();
    for raw in raw_ips {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        if s.eq_ignore_ascii_case("geoip:private") {
            is_private = true;
        } else if s.eq_ignore_ascii_case("geoip:cn") {
            push_unique_ruleset(&mut local_rule_sets, RULESET_GEOIP_CN_TAG);
            push_unique_ruleset(rule_set_tags, RULESET_GEOIP_CN_TAG);
        } else if s.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("geoip:")) {
            continue;
        } else if s.contains('/') {
            cidrs.push(s.to_owned());
        } else if let Ok(ip) = s.parse::<IpAddr>() {
            let prefix = if ip.is_ipv4() { 32 } else { 128 };
            cidrs.push(format!("{ip}/{prefix}"));
        }
    }
    let mut out = Vec::new();
    if !local_rule_sets.is_empty() {
        let mut rule = Map::new();
        rule.insert("rule_set".to_owned(), json!(local_rule_sets));
        apply_target(&mut rule, target);
        out.push(Value::Object(rule));
    }
    if !cidrs.is_empty() {
        let mut rule = Map::new();
        rule.insert("ip_cidr".to_owned(), json!(cidrs));
        apply_target(&mut rule, target);
        out.push(Value::Object(rule));
    }
    if is_private {
        let mut rule = Map::new();
        rule.insert("ip_is_private".to_owned(), json!(true));
        apply_target(&mut rule, target);
        out.push(Value::Object(rule));
    }
    out
}

fn apply_target(rule: &mut Map<String, Value>, target: &GroupRouteTarget) {
    match target {
        GroupRouteTarget::Outbound(tag) => {
            rule.insert("outbound".to_owned(), json!(tag));
        }
        GroupRouteTarget::Reject => {
            rule.insert("action".to_owned(), json!("reject"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_node_uri;
    use crate::routing::RouteGroup;

    #[test]
    fn renders_singbox_v114_config_for_anytls_tuic_shadowtls_and_chained_detour() {
        let relay = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?security=tls&sni=relay.example.com#RelayHK",
        )
        .unwrap();
        let mut anytls = parse_node_uri(
            "anytls://s3cr3t@203.0.113.50:443?sni=any.example.com&alpn=h2,http/1.1&fp=chrome#AnyJP",
        )
        .unwrap();
        anytls.dialer_proxy_id = Some(relay.id.clone());

        let tuic = parse_node_uri(
            "tuic://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:tuicpw@203.0.113.51:8443?sni=tuic.example.com&congestion_control=bbr&udp_relay_mode=native&alpn=h3#TuicUS",
        )
        .unwrap();

        let opts = RenderOptions {
            route_mode: RouteMode::BypassCn,
            route_groups: vec![RouteGroup {
                id: "ai".to_owned(),
                name: "AI".to_owned(),
                enabled: true,
                domains: vec!["domain:openai.com".to_owned()],
                ips: Vec::new(),
                apps: Vec::new(),
                ports: Vec::new(),
                action: GroupAction::Node(tuic.id.clone()),
                exit_lock: true,
                candidate_node_ids: Vec::new(),
                node_filter: None,
                probe_url: None,
                tolerance_ms: None,
            }],
            block_domains: vec!["full:ads.example.com".to_owned()],
            ..RenderOptions::default()
        };

        let all = vec![relay.clone(), anytls.clone(), tuic.clone()];
        let (cfg, bypass_ips) = build_singbox_config_with_nodes(&anytls, &all, &opts, &[]).unwrap();

        // Verify v1.14 typed DNS servers & rule #0 sniff & reject action
        assert_eq!(cfg["dns"]["servers"][0]["type"], "udp");
        assert_eq!(cfg["dns"]["servers"][0]["tag"], "dns-remote");
        assert_eq!(cfg["dns"]["servers"][0]["detour"], "proxy");
        assert_eq!(cfg["route"]["rules"][0]["action"], "sniff");
        assert_eq!(cfg["route"]["default_domain_resolver"], "dns-direct");

        // Verify chained detour + primary anytls + secondary tuic outbounds
        let outbounds = cfg["outbounds"].as_array().unwrap();
        let primary = outbounds.iter().find(|o| o["tag"] == "proxy").unwrap();
        assert_eq!(primary["type"], "anytls");
        assert_eq!(primary["password"], "s3cr3t");
        assert!(primary["detour"].as_str().unwrap().starts_with("relay-"));
        assert!(outbounds.iter().any(|o| o["type"] == "tuic"));
        assert!(outbounds.iter().any(|o| o["type"] == "vless"));

        // Verify block rule uses action: "reject"
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules
            .iter()
            .any(|r| r["action"] == "reject" && r["domain"] == json!(["ads.example.com"])));

        // Verify bypass IPs include primary, relay, and secondary TUIC server
        assert!(bypass_ips.contains(&"198.51.100.10".parse::<IpAddr>().unwrap()));
        assert!(bypass_ips.contains(&"203.0.113.50".parse::<IpAddr>().unwrap()));
        assert!(bypass_ips.contains(&"203.0.113.51".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn singbox_preserves_exit_lock_in_direct_mode_and_fails_closed_when_missing() {
        let ssh = parse_node_uri("ssh://root:pw@203.0.113.60:22#JumpBox").unwrap();
        let opts = RenderOptions {
            route_mode: RouteMode::Direct,
            route_groups: vec![RouteGroup {
                id: "ai".to_owned(),
                name: "AI".to_owned(),
                enabled: true,
                domains: vec!["domain:claude.ai".to_owned()],
                ips: Vec::new(),
                apps: Vec::new(),
                ports: Vec::new(),
                action: GroupAction::Node("missing-node".to_owned()),
                exit_lock: true,
                candidate_node_ids: Vec::new(),
                node_filter: None,
                probe_url: None,
                tolerance_ms: None,
            }],
            ..RenderOptions::default()
        };
        let (cfg, _) = build_singbox_config_with_nodes(&ssh, &[ssh.clone()], &opts, &[]).unwrap();
        assert_eq!(cfg["route"]["final"], "direct");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules
            .iter()
            .any(|r| r["action"] == "reject" && r["domain_suffix"] == json!(["claude.ai"])));
    }

    #[test]
    fn singbox_shadowtls_emits_two_hop_detour_and_wireguard_uses_endpoints() {
        let stls = NodeProfile {
            id: "stls-1".to_owned(),
            name: "STLS".to_owned(),
            host: "203.0.113.70".to_owned(),
            port: 443,
            source_id: None,
            dialer_proxy_id: None,
            kind: NodeKind::ShadowTls {
                version: 3,
                password: "stls-pw".to_owned(),
                sni: Some("www.apple.com".to_owned()),
                fingerprint: Some("chrome".to_owned()),
                allow_insecure: false,
                inner_method: Some("2022-blake3-aes-128-gcm".to_owned()),
                inner_password: Some("inner-key".to_owned()),
            },
        };
        let wg = NodeProfile {
            id: "wg-1".to_owned(),
            name: "WG".to_owned(),
            host: "203.0.113.71".to_owned(),
            port: 51820,
            source_id: None,
            dialer_proxy_id: None,
            kind: NodeKind::WireGuard {
                secret_key: "sk".to_owned(),
                public_key: "pk".to_owned(),
                local_address: Some("10.0.0.2/32".to_owned()),
                mtu: Some(1280),
                reserved: Some(vec![1, 2, 3]),
            },
        };
        let opts = RenderOptions {
            route_groups: vec![RouteGroup {
                id: "dev".to_owned(),
                name: "Dev".to_owned(),
                enabled: true,
                domains: vec!["domain:github.com".to_owned()],
                ips: Vec::new(),
                apps: Vec::new(),
                ports: Vec::new(),
                action: GroupAction::Node(wg.id.clone()),
                exit_lock: false,
                candidate_node_ids: Vec::new(),
                node_filter: None,
                probe_url: None,
                tolerance_ms: None,
            }],
            ..RenderOptions::default()
        };
        let (cfg, _) = build_singbox_config_with_nodes(&stls, &[stls.clone(), wg.clone()], &opts, &[]).unwrap();
        let outbounds = cfg["outbounds"].as_array().unwrap();
        assert!(outbounds
            .iter()
            .any(|o| o["tag"] == "proxy-stls" && o["type"] == "shadowtls" && o["version"] == 3));
        assert!(outbounds
            .iter()
            .any(|o| o["tag"] == "proxy" && o["type"] == "shadowsocks" && o["detour"] == "proxy-stls"));
        let endpoints = cfg["endpoints"].as_array().unwrap();
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0]["type"], "wireguard");
        assert_eq!(endpoints[0]["peers"][0]["reserved"], json!([1, 2, 3]));
    }

    #[test]
    fn singbox_bypass_cn_and_block_ads_emit_srs_rule_sets() {
        let node = parse_node_uri("anytls://pw@203.0.113.50:443?sni=a.example.com#A").unwrap();
        let mut opts = RenderOptions::default();
        opts.route_mode = RouteMode::BypassCn;
        opts.block_ads = true;
        let (cfg, _) = build_singbox_config_with_nodes(&node, &[node.clone()], &opts, &[]).unwrap();
        let rule_sets = cfg["route"]["rule_set"].as_array().unwrap();
        assert!(rule_sets.iter().any(|r| r["tag"] == "geosite-cn" && r["format"] == "binary"));
        assert!(rule_sets.iter().any(|r| r["tag"] == "geoip-cn" && r["format"] == "binary"));
        assert!(rule_sets.iter().any(|r| r["tag"] == "geosite-category-ads-all" && r["format"] == "binary"));
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["rule_set"] == json!(["geosite-category-ads-all"]) && r["action"] == "reject"));
        let geosite_idx = rules.iter().position(|r| r["rule_set"] == json!(["geosite-cn"]) && r["outbound"] == "direct").expect("geosite-cn direct rule");
        let resolve_idx = rules.iter().position(|r| r["action"] == "resolve").expect("resolve action before geoip-cn");
        let geoip_idx = rules.iter().position(|r| r["rule_set"] == json!(["geoip-cn"]) && r["outbound"] == "direct").expect("geoip-cn direct rule");
        assert!(geosite_idx < resolve_idx && resolve_idx < geoip_idx, "expected geosite-cn -> resolve -> geoip-cn order");
        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules.iter().any(|r| r["rule_set"] == json!(["geosite-cn"]) && r["server"] == "dns-local"));
    }

    #[test]
    fn singbox_regression_fixes_experimental_rules_wireguard_and_hy2_ports() {
        let hy2 = parse_node_uri(
            "hysteria2://pw@edge.example.com:443?sni=edge.example.com&mport=443,10000-10010#Hy2",
        )
        .unwrap();
        let wg = NodeProfile {
            id: "wg-dual".to_owned(),
            name: "WG-Dual".to_owned(),
            host: "203.0.113.72".to_owned(),
            port: 51820,
            source_id: None,
            dialer_proxy_id: None,
            kind: NodeKind::WireGuard {
                secret_key: "sk".to_owned(),
                public_key: "pk".to_owned(),
                local_address: Some("10.0.0.2/32, fd00::2/128".to_owned()),
                mtu: Some(1280),
                reserved: None,
            },
        };
        let mut opts = RenderOptions::default();
        opts.route_mode = RouteMode::BypassCn;
        opts.block_domains = vec!["full:ads.example.com".to_owned(), "domain:tracker.net".to_owned()];
        opts.route_groups = vec![RouteGroup {
            id: "wg-grp".to_owned(),
            name: "WG".to_owned(),
            enabled: true,
            domains: vec!["full:a.internal".to_owned(), "keyword:corp".to_owned()],
            ips: Vec::new(),
            apps: Vec::new(),
            ports: Vec::new(),
            action: GroupAction::Node(wg.id.clone()),
            exit_lock: false,
            candidate_node_ids: Vec::new(),
            node_filter: None,
            probe_url: None,
            tolerance_ms: None,
        }];
        let (cfg, _) = build_singbox_config_with_nodes(&hy2, &[hy2.clone(), wg.clone()], &opts, &[]).unwrap();
        // No `experimental` when both singbox_cache_file and singbox_clash_api are None
        assert!(cfg.get("experimental").is_none());
        // Direct non-detoured local dns-direct exists and is default_domain_resolver
        assert_eq!(cfg["route"]["default_domain_resolver"], "dns-direct");
        let dns_direct = cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "dns-direct")
            .unwrap();
        assert_eq!(dns_direct["type"], "local");
        assert!(dns_direct.get("detour").is_none());
        assert!(dns_direct.get("server").is_none());
        // Mixed domain matchers emit separate rule objects (OR semantics, never AND-combined)
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["action"] == "reject"
            && r["domain"] == json!(["ads.example.com"])
            && r.get("domain_suffix").is_none()));
        assert!(rules.iter().any(|r| r["action"] == "reject"
            && r["domain_suffix"] == json!(["tracker.net"])
            && r.get("domain").is_none()));
        // Single-port + range Hysteria2 server_ports formatted as start:end
        let proxy_ob = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "proxy")
            .unwrap();
        assert_eq!(proxy_ob["server_ports"], json!(["443:443", "10000:10010"]));
        // Dual-stack WireGuard local_address split into separate CIDR items
        let wg_ep = &cfg["endpoints"].as_array().unwrap()[0];
        assert_eq!(wg_ep["address"], json!(["10.0.0.2/32", "fd00::2/128"]));

        // Explicit singbox_cache_file emits experimental.cache_file with explicit path
        opts.singbox_cache_file = Some("/tmp/sb.cache.db".to_owned());
        let (cfg2, _) = build_singbox_config_with_nodes(&hy2, &[hy2.clone(), wg], &opts, &[]).unwrap();
        assert_eq!(cfg2["experimental"]["cache_file"]["enabled"], true);
        assert_eq!(cfg2["experimental"]["cache_file"]["path"], "/tmp/sb.cache.db");
    }

    #[test]
    fn singbox_uses_local_srs_rulesets_when_present_and_falls_back_to_remote() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["geosite-cn.srs", "geoip-cn.srs", "geosite-category-ads-all.srs"] {
            std::fs::write(dir.path().join(name), vec![b'S'; 32]).unwrap();
        }
        let node = parse_node_uri("anytls://pw@edge.example.com:443?sni=edge.example.com#A").unwrap();
        let mut opts = RenderOptions::default();
        opts.route_mode = RouteMode::BypassCn;
        opts.block_ads = true;
        opts.singbox_ruleset_dir = Some(dir.path().to_string_lossy().into_owned());

        let (cfg_local, _) = build_singbox_config_with_nodes(&node, std::slice::from_ref(&node), &opts, &[]).unwrap();
        let rs_local = cfg_local["route"]["rule_set"].as_array().unwrap();
        assert_eq!(rs_local.len(), 3);
        for entry in rs_local {
            assert_eq!(entry["type"], "local");
            assert_eq!(entry["format"], "binary");
            assert!(entry["path"].as_str().unwrap().ends_with(".srs"));
            assert!(entry.get("url").is_none());
            assert!(entry.get("download_detour").is_none());
        }

        let empty = tempfile::tempdir().unwrap();
        opts.singbox_ruleset_dir = Some(empty.path().to_string_lossy().into_owned());
        opts.singbox_managed_rulesets = true;
        let (cfg_managed, _) = build_singbox_config_with_nodes(&node, std::slice::from_ref(&node), &opts, &[]).unwrap();
        let rs_managed = cfg_managed["route"]["rule_set"].as_array().unwrap();
        assert_eq!(rs_managed.len(), 3);
        for entry in rs_managed {
            let name = format!("{}.srs", entry["tag"].as_str().unwrap());
            assert_eq!(entry["type"], "local");
            assert_eq!(entry["path"].as_str().unwrap(), empty.path().join(name).to_str().unwrap());
            assert!(entry.get("url").is_none());
        }

        opts.singbox_managed_rulesets = false;
        let (cfg_remote, _) = build_singbox_config_with_nodes(&node, std::slice::from_ref(&node), &opts, &[]).unwrap();
        let rs_remote = cfg_remote["route"]["rule_set"].as_array().unwrap();
        assert_eq!(rs_remote.len(), 3);
        for entry in rs_remote {
            assert_eq!(entry["type"], "remote");
            assert_eq!(entry["format"], "binary");
            assert_eq!(entry["download_detour"], "proxy");
            assert_eq!(entry["update_interval"], "7d");
        }
    }

    #[test]
    fn singbox_lan_auth_keeps_loopback_unauthenticated_and_adds_authenticated_lan_inbounds() {
        let node = parse_node_uri("anytls://pw@edge.example.com:443?sni=edge.example.com#A").unwrap();
        let opts = RenderOptions {
            allow_lan: true,
            lan_auth: Some(("lanuser".to_owned(), "lanpass".to_owned())),
            ..RenderOptions::default()
        };
        let (cfg, _) = build_singbox_config_with_nodes(&node, std::slice::from_ref(&node), &opts, &[]).unwrap();
        let inbounds = cfg["inbounds"].as_array().unwrap();
        let socks_in = inbounds.iter().find(|i| i["tag"] == "socks-in").unwrap();
        assert_eq!(socks_in["listen"], "127.0.0.1");
        assert_eq!(socks_in["listen_port"], 10808);
        assert!(socks_in.get("users").is_none());

        let socks_lan = inbounds.iter().find(|i| i["tag"] == "socks-lan").unwrap();
        assert_eq!(socks_lan["listen"], "0.0.0.0");
        assert_eq!(socks_lan["listen_port"], 10818);
        assert_eq!(socks_lan["users"][0]["username"], "lanuser");
        assert_eq!(socks_lan["users"][0]["password"], "lanpass");

        let http_lan = inbounds.iter().find(|i| i["tag"] == "http-lan").unwrap();
        assert_eq!(http_lan["listen"], "0.0.0.0");
        assert_eq!(http_lan["listen_port"], 10819);
        assert_eq!(http_lan["users"][0]["username"], "lanuser");
    }

    #[test]
    fn singbox_fails_closed_when_primary_node_is_unsupported() {
        let masque = NodeProfile {
            id: "masque-1".to_owned(),
            name: "MASQUE".to_owned(),
            host: "203.0.113.99".to_owned(),
            port: 443,
            source_id: None,
            dialer_proxy_id: None,
            kind: NodeKind::Masque {
                private_key: "sk".to_owned(),
                public_key: "pk".to_owned(),
                local_address: None,
                mtu: None,
                sni: Some("masque.example.com".to_owned()),
            },
        };
        let err = build_singbox_config_with_nodes(
            &masque,
            std::slice::from_ref(&masque),
            &RenderOptions::default(),
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
    }

    #[test]
    fn singbox_emits_clash_secret_udp_dns_when_tun_active_and_custom_rulesets() {
        let node = parse_node_uri("anytls://pw@203.0.113.50:443?sni=a.example.com#A").unwrap();
        let opts = RenderOptions {
            route_mode: RouteMode::Global,
            dns_server: "1.1.1.1".to_owned(),
            dns_proxy_port: Some(10553),
            singbox_clash_api: Some("127.0.0.1:19090".to_owned()),
            singbox_clash_secret: Some("top-secret-token".to_owned()),
            direct_domains: vec!["geosite:cn".to_owned(), "domain:intra.corp".to_owned()],
            direct_ips: vec!["geoip:cn".to_owned()],
            block_domains: vec!["geosite:category-ads-all".to_owned()],
            ..RenderOptions::default()
        };
        let (cfg, _) =
            build_singbox_config_with_nodes(&node, std::slice::from_ref(&node), &opts, &[])
                .unwrap();

        assert_eq!(
            cfg["experimental"]["clash_api"]["secret"],
            "top-secret-token"
        );
        assert_eq!(
            cfg["experimental"]["clash_api"]["access_control_allow_origin"],
            json!([])
        );

        let dns_direct = cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "dns-direct")
            .unwrap();
        assert_eq!(dns_direct["type"], "udp");
        assert_eq!(dns_direct["server"], "223.5.5.5");

        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|r| r["rule_set"] == json!(["geosite-cn"]) && r["outbound"] == "direct")
        );
        assert!(
            rules
                .iter()
                .any(|r| r["rule_set"] == json!(["geoip-cn"]) && r["outbound"] == "direct")
        );
        assert!(
            rules.iter().any(
                |r| r["rule_set"] == json!(["geosite-category-ads-all"]) && r["action"] == "reject"
            )
        );
        let rule_sets = cfg["route"]["rule_set"].as_array().unwrap();
        assert!(rule_sets.iter().any(|r| r["tag"] == "geosite-cn"));
        assert!(rule_sets.iter().any(|r| r["tag"] == "geoip-cn"));
        assert!(rule_sets
            .iter()
            .any(|r| r["tag"] == "geosite-category-ads-all"));
    }

    #[test]
    fn singbox_emits_referenced_rulesets_in_direct_mode_for_exit_locked_groups() {
        let node = parse_node_uri("anytls://pw@203.0.113.50:443?sni=a.example.com#A").unwrap();
        let opts = RenderOptions {
            route_mode: RouteMode::Direct,
            dns_server: "1.1.1.1".to_owned(),
            route_groups: vec![RouteGroup {
                id: "cn-block".to_owned(),
                name: "CN Block".to_owned(),
                enabled: true,
                domains: vec!["geosite:category-ads-all".to_owned()],
                ips: vec!["geoip:cn".to_owned()],
                apps: Vec::new(),
                ports: Vec::new(),
                action: GroupAction::Block,
                exit_lock: true,
                candidate_node_ids: Vec::new(),
                node_filter: None,
                probe_url: None,
                tolerance_ms: None,
            }],
            ..RenderOptions::default()
        };
        let (cfg, _) =
            build_singbox_config_with_nodes(&node, std::slice::from_ref(&node), &opts, &[])
                .unwrap();
        let rule_sets = cfg["route"]["rule_set"].as_array().unwrap();
        assert!(rule_sets
            .iter()
            .any(|r| r["tag"] == "geosite-category-ads-all"));
        assert!(rule_sets.iter().any(|r| r["tag"] == "geoip-cn"));
    }
}
