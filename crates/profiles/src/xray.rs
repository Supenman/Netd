use std::io::{self, ErrorKind};
use std::net::IpAddr;

use serde_json::json;

use crate::parser::{NodeKind, NodeProfile};
use crate::render::{DnsUpstream, RenderOptions, RouteMode, parse_dns_upstream, resolve_host_bypass_ips};
use crate::routing::{self, DEV_NET_CIDRS, DEV_NET_DOMAINS, GroupAction};

#[allow(clippy::too_many_arguments)]
fn build_stream_settings(
    default_host: &str,
    network: Option<&str>,
    security: Option<&str>,
    sni: Option<&str>,
    alpn: &[String],
    xhttp_mode: Option<&str>,
    grpc_multi_mode: bool,
    public_key: Option<&str>,
    short_id: Option<&str>,
    fingerprint: Option<&str>,
    spider_x: Option<&str>,
    ws_path: Option<&str>,
    ws_host: Option<&str>,
    grpc_service_name: Option<&str>,
    allow_insecure: bool,
    dialer_proxy: Option<&str>,
) -> serde_json::Value {
    let raw_net = network.unwrap_or("tcp");
    let net = if raw_net.eq_ignore_ascii_case("splithttp") || raw_net.eq_ignore_ascii_case("xhttp") {
        "xhttp"
    } else if raw_net.eq_ignore_ascii_case("h2") || raw_net.eq_ignore_ascii_case("http") {
        "http"
    } else if raw_net.eq_ignore_ascii_case("mkcp") || raw_net.eq_ignore_ascii_case("kcp") {
        "kcp"
    } else {
        raw_net
    };
    let mut stream = json!({ "network": net });
    if net == "ws" {
        let mut ws = json!({ "path": ws_path.unwrap_or("/") });
        if let Some(h) = ws_host {
            ws["headers"] = json!({ "Host": h });
        }
        stream["wsSettings"] = ws;
    } else if net == "httpupgrade" {
        let mut hu = json!({ "path": ws_path.unwrap_or("/") });
        if let Some(h) = ws_host {
            hu["host"] = json!(h);
        }
        stream["httpupgradeSettings"] = hu;
    } else if net == "xhttp" {
        let mut xh = json!({ "path": ws_path.unwrap_or("/") });
        if let Some(h) = ws_host {
            xh["host"] = json!(h);
        }
        if let Some(m) = xhttp_mode {
            if !m.is_empty() {
                xh["mode"] = json!(m);
            }
        }
        stream["xhttpSettings"] = xh;
    } else if net == "grpc" {
        let mut g = json!({ "serviceName": grpc_service_name.unwrap_or("") });
        if grpc_multi_mode {
            g["multiMode"] = json!(true);
        }
        stream["grpcSettings"] = g;
    } else if net == "http" {
        let mut h2 = json!({ "path": ws_path.unwrap_or("/") });
        if let Some(h) = ws_host {
            h2["host"] = json!([h]);
        }
        stream["httpSettings"] = h2;
    } else if net == "kcp" {
        let mut kcp = json!({ "congestion": true });
        if let Some(seed) = ws_path {
            if !seed.is_empty() {
                kcp["seed"] = json!(seed);
            }
        }
        stream["kcpSettings"] = kcp;
    }
    if let Some(sec) = security {
        stream["security"] = json!(sec);
        let server_name = sni.or(ws_host).unwrap_or(default_host);
        if sec == "tls" {
            let mut tls = json!({ "serverName": server_name });
            // Note: Xray-core v26.11.9 removed `allowInsecure` (fails startup with PrintRemovedFeatureError).
            let _ = allow_insecure;
            if !alpn.is_empty() {
                tls["alpn"] = json!(alpn);
            }
            if let Some(fp) = fingerprint {
                tls["fingerprint"] = json!(fp);
            }
            stream["tlsSettings"] = tls;
        } else if sec == "reality" {
            stream["realitySettings"] = json!({
                "serverName": server_name,
                "publicKey": public_key.unwrap_or(""),
                "shortId": short_id.unwrap_or(""),
                "fingerprint": fingerprint.unwrap_or("chrome"),
                "spiderX": spider_x.unwrap_or(""),
            });
        }
    }
    if let Some(dp) = dialer_proxy {
        stream["sockopt"] = json!({ "dialerProxy": dp });
    }
    stream
}

pub(crate) fn sanitize_outbound_tag(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    if cleaned.len() <= 40 {
        return cleaned;
    }
    let mut hash: u32 = 0x811c_9dc5;
    for b in raw.as_bytes() {
        hash ^= u32::from(*b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("{}-{hash:08x}", &cleaned[..31])
}

fn attach_xray_dialer_proxy(ob: &mut serde_json::Value, dialer_proxy: Option<&str>) {
    let Some(dp) = dialer_proxy else { return };
    if let Some(obj) = ob.as_object_mut() {
        let stream = obj.entry("streamSettings").or_insert_with(|| json!({}));
        if let Some(so) = stream.as_object_mut() {
            let sockopt = so.entry("sockopt").or_insert_with(|| json!({}));
            if let Some(sk) = sockopt.as_object_mut() {
                sk.insert("dialerProxy".to_owned(), json!(dp));
            }
        }
    }
}

fn build_node_outbound(
    node: &NodeProfile,
    tag: &str,
    dialer_proxy: Option<&str>,
) -> Option<serde_json::Value> {
    if node.host.is_empty()
        || node
            .host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\\')
    {
        return None;
    }
    let mut ob = match &node.kind {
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
            let enc = encryption
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("none");
            let mut user = json!({ "id": uuid, "encryption": enc });
            if let Some(f) = flow {
                user["flow"] = json!(f);
            }
            let stream = build_stream_settings(
                &node.host,
                network.as_deref(),
                security.as_deref(),
                sni.as_deref(),
                alpn,
                xhttp_mode.as_deref(),
                *grpc_multi_mode,
                public_key.as_deref(),
                short_id.as_deref(),
                fingerprint.as_deref(),
                spider_x.as_deref(),
                ws_path.as_deref(),
                ws_host.as_deref(),
                grpc_service_name.as_deref(),
                *allow_insecure,
                dialer_proxy,
            );
            json!({
                "tag": tag,
                "protocol": "vless",
                "settings": { "vnext": [{ "address": node.host, "port": node.port, "users": [user] }] },
                "streamSettings": stream
            })
        }
        NodeKind::Vmess {
            uuid,
            alter_id,
            cipher,
            security,
            sni,
            alpn,
            grpc_multi_mode,
            network,
            ws_path,
            ws_host,
            grpc_service_name,
            fingerprint,
            allow_insecure,
        } => {
            let stream = build_stream_settings(
                &node.host,
                network.as_deref(),
                security.as_deref(),
                sni.as_deref(),
                alpn,
                None,
                *grpc_multi_mode,
                None,
                None,
                fingerprint.as_deref(),
                None,
                ws_path.as_deref(),
                ws_host.as_deref(),
                grpc_service_name.as_deref(),
                *allow_insecure,
                dialer_proxy,
            );
            json!({
                "tag": tag,
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": node.host,
                        "port": node.port,
                        "users": [{
                            "id": uuid,
                            "alterId": alter_id,
                            "security": cipher.as_deref().unwrap_or("auto")
                        }]
                    }]
                },
                "streamSettings": stream
            })
        }
        NodeKind::Trojan {
            password,
            sni,
            alpn,
            grpc_multi_mode,
            network,
            ws_path,
            ws_host,
            grpc_service_name,
            fingerprint,
            allow_insecure,
        } => {
            let stream = build_stream_settings(
                &node.host,
                network.as_deref(),
                Some("tls"),
                sni.as_deref(),
                alpn,
                None,
                *grpc_multi_mode,
                None,
                None,
                fingerprint.as_deref(),
                None,
                ws_path.as_deref(),
                ws_host.as_deref(),
                grpc_service_name.as_deref(),
                *allow_insecure,
                dialer_proxy,
            );
            json!({
                "tag": tag,
                "protocol": "trojan",
                "settings": { "servers": [{ "address": node.host, "port": node.port, "password": password }] },
                "streamSettings": stream
            })
        }
        NodeKind::Shadowsocks { method, password, .. } => json!({
            "tag": tag,
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{ "address": node.host, "port": node.port, "method": method, "password": password }]
            }
        }),
        NodeKind::Http { username, password, tls, sni, allow_insecure } => {
            let mut srv = json!({ "address": node.host, "port": node.port });
            if let Some(u) = username {
                srv["users"] = json!([{ "user": u, "pass": password.as_deref().unwrap_or("") }]);
            }
            let mut out = json!({
                "tag": tag,
                "protocol": "http",
                "settings": { "servers": [srv] }
            });
            if *tls {
                out["streamSettings"] = build_stream_settings(
                    &node.host, Some("tcp"), Some("tls"), sni.as_deref(),
                    &[], None, false, None, None, None, None, None, None, None, *allow_insecure,
                    dialer_proxy,
                );
            }
            out
        }
        NodeKind::Socks5 { username, password, tls, sni, allow_insecure } => {
            let mut srv = json!({ "address": node.host, "port": node.port });
            if let Some(u) = username {
                srv["users"] = json!([{ "user": u, "pass": password.as_deref().unwrap_or("") }]);
            }
            let mut out = json!({
                "tag": tag,
                "protocol": "socks",
                "settings": { "servers": [srv] }
            });
            if *tls {
                out["streamSettings"] = build_stream_settings(
                    &node.host, Some("tcp"), Some("tls"), sni.as_deref(),
                    &[], None, false, None, None, None, None, None, None, None, *allow_insecure,
                    dialer_proxy,
                );
            }
            out
        }
        NodeKind::WireGuard { secret_key, public_key, local_address, mtu, reserved } => {
            let addrs: Vec<&str> = local_address
                .as_deref()
                .unwrap_or("172.16.0.2/32")
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            let addrs = if addrs.is_empty() { vec!["172.16.0.2/32"] } else { addrs };
            let mut settings = json!({
                "secretKey": secret_key,
                "address": addrs,
                "peers": [{
                    "publicKey": public_key,
                    "endpoint": crate::format_host_port(&node.host, node.port)
                }],
                "mtu": mtu.unwrap_or(1420)
            });
            if let Some(r) = reserved {
                if !r.is_empty() {
                    settings["reserved"] = json!(r);
                }
            }
            json!({
                "tag": tag,
                "protocol": "wireguard",
                "settings": settings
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
            allow_insecure: _,
        } => {
            let mut tls = json!({
                "serverName": sni.as_deref().unwrap_or(&node.host),
                "alpn": ["h3"],
            });
            if let Some(pin) = pin_sha256 {
                if !pin.trim().is_empty() {
                    tls["pinnedPeerCertSha256"] = json!(pin.trim());
                }
            }
            let mut stream = json!({
                "network": "hysteria",
                "hysteriaSettings": {
                    "version": 2,
                    "auth": password,
                },
                "security": "tls",
                "tlsSettings": tls,
            });
            let mut udp_masks: Vec<serde_json::Value> = Vec::new();
            if let (Some(o), Some(opw)) = (obfs, obfs_password) {
                if o.eq_ignore_ascii_case("salamander") && !opw.is_empty() {
                    udp_masks.push(json!({
                        "type": "salamander",
                        "settings": { "password": opw }
                    }));
                }
            }
            if let Some(mp) = mport {
                let mp_t = mp.trim();
                if !mp_t.is_empty() {
                    udp_masks.push(json!({
                        "type": "udphop",
                        "settings": {
                            "mode": "intervalremote",
                            "remotePorts": mp_t,
                            "interval": "30"
                        }
                    }));
                }
            }
            let mut finalmask = serde_json::Map::new();
            if !udp_masks.is_empty() {
                finalmask.insert("udp".to_owned(), serde_json::Value::Array(udp_masks));
            }
            let has_brutal_up = up_mbps.is_some_and(|u| u > 0);
            let has_brutal_down = down_mbps.is_some_and(|d| d > 0);
            if has_brutal_up || has_brutal_down {
                let mut qp = json!({ "congestion": "brutal" });
                if let Some(up) = up_mbps.filter(|u| *u > 0) {
                    qp["brutalUp"] = json!(format!("{up} mbps"));
                }
                if let Some(down) = down_mbps.filter(|d| *d > 0) {
                    qp["brutalDown"] = json!(format!("{down} mbps"));
                }
                finalmask.insert("quicParams".to_owned(), qp);
            }
            if !finalmask.is_empty() {
                stream["finalmask"] = serde_json::Value::Object(finalmask);
            }
            json!({
                "tag": tag,
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "address": node.host,
                    "port": node.port
                },
                "streamSettings": stream
            })
        }
        NodeKind::AnyTls { .. }
        | NodeKind::Tuic { .. }
        | NodeKind::ShadowTls { .. }
        | NodeKind::Hysteria1 { .. }
        | NodeKind::Ssh { .. }
        | NodeKind::Masque { .. } => return None,
    };
    attach_xray_dialer_proxy(&mut ob, dialer_proxy);
    Some(ob)
}

#[allow(clippy::too_many_arguments)]
fn emit_xray_node_with_chain(
    node: &NodeProfile,
    tag: &str,
    all_nodes: &[NodeProfile],
    outbounds: &mut Vec<serde_json::Value>,
    emitted_tags: &mut std::collections::HashSet<String>,
    bypass_ips: &mut Vec<IpAddr>,
    visiting: &mut std::collections::HashSet<String>,
) -> bool {
    if emitted_tags.contains(tag) {
        return true;
    }
    if !visiting.insert(node.id.clone()) {
        return false;
    }
    let relay_tag = if let Some(relay_ref) = node.dialer_proxy_id.as_deref() {
        let trimmed = relay_ref.trim();
        if let Some(relay) = all_nodes
            .iter()
            .find(|n| n.id == trimmed || n.name.eq_ignore_ascii_case(trimmed))
        {
            if relay.id != node.id && !visiting.contains(&relay.id) {
                let rtag = format!("relay-{}", sanitize_outbound_tag(&relay.id));
                if emit_xray_node_with_chain(
                    relay,
                    &rtag,
                    all_nodes,
                    outbounds,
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

    let ok = if let Some(ob) = build_node_outbound(node, tag, relay_tag.as_deref()) {
        emitted_tags.insert(tag.to_owned());
        outbounds.push(ob);
        for ip in resolve_host_bypass_ips(&node.host, node.port) {
            if !bypass_ips.contains(&ip) {
                bypass_ips.push(ip);
            }
        }
        true
    } else {
        false
    };
    visiting.remove(&node.id);
    ok
}

pub(crate) fn build_xray_config_with_nodes(
    node: &NodeProfile,
    all_nodes: &[NodeProfile],
    opts: &RenderOptions,
    app_ports: &[Option<u16>],
) -> io::Result<(serde_json::Value, Vec<IpAddr>)> {
    let mut outbounds = Vec::new();
    let mut emitted_tags = std::collections::HashSet::new();
    let mut bypass_ips = Vec::new();
    let mut visiting = std::collections::HashSet::new();

    let primary_ok = emit_xray_node_with_chain(
        node,
        "proxy",
        all_nodes,
        &mut outbounds,
        &mut emitted_tags,
        &mut bypass_ips,
        &mut visiting,
    );
    if !primary_ok {
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            format!(
                "node `{}` ({}) is not supported by the Xray renderer",
                node.name,
                node.protocol_label()
            ),
        ));
    }
    // Ensure "proxy" is outbound[0] (Xray's default outbound) even when a relay was emitted first.
    if let Some(pos) = outbounds.iter().position(|o| o["tag"] == "proxy") {
        if pos != 0 {
            let primary = outbounds.remove(pos);
            outbounds.insert(0, primary);
        }
    }

    // Build per-group routing rules and lazily materialize secondary node outbounds.
    let mut group_rules = Vec::new();
    let mut app_rules = Vec::new();

    for (index, g) in opts.route_groups.iter().enumerate() {
        if !g.applies_in(opts.route_mode) || !g.has_rules(opts.enable_app_routes) {
            continue;
        }
        let mut resolve_node_tag = |target: &NodeProfile, exit_lock: bool| -> String {
            if target.id == node.id {
                return "proxy".to_owned();
            }
            let tag = format!("node-{}", sanitize_outbound_tag(&target.id));
            let mut chain_visiting = std::collections::HashSet::new();
            if emit_xray_node_with_chain(
                target,
                &tag,
                all_nodes,
                &mut outbounds,
                &mut emitted_tags,
                &mut bypass_ips,
                &mut chain_visiting,
            ) {
                tag
            } else if exit_lock {
                "block".to_owned()
            } else {
                "proxy".to_owned()
            }
        };

        let outbound_tag = match &g.action {
            GroupAction::DefaultProxy => "proxy".to_owned(),
            GroupAction::Direct => "direct".to_owned(),
            GroupAction::Block => "block".to_owned(),
            GroupAction::AutoFastest => {
                if let Some(fastest) = g.resolve_auto_fastest(all_nodes, &opts.node_latencies, true) {
                    resolve_node_tag(fastest, g.exit_lock)
                } else if g.exit_lock {
                    "block".to_owned()
                } else {
                    "proxy".to_owned()
                }
            }
            GroupAction::Fallback => {
                if let Some(chosen) = g.resolve_fallback(all_nodes, &opts.node_latencies, true) {
                    resolve_node_tag(chosen, g.exit_lock)
                } else if g.exit_lock {
                    "block".to_owned()
                } else {
                    "proxy".to_owned()
                }
            }
            GroupAction::Node(nid) => {
                if nid == &node.id {
                    "proxy".to_owned()
                } else if let Some(target) = all_nodes.iter().find(|n| n.id == *nid) {
                    resolve_node_tag(target, g.exit_lock)
                } else if g.exit_lock {
                    "block".to_owned()
                } else {
                    "proxy".to_owned()
                }
            }
        };

        if let Some(port) = app_ports.get(index).copied().flatten() {
            app_rules.push(json!({
                "type": "field",
                "inboundTag": [format!("app-route-{port}")],
                "outboundTag": outbound_tag
            }));
        }
        if !g.domains.is_empty() {
            group_rules.push(json!({ "type": "field", "domain": g.domains, "outboundTag": outbound_tag }));
        }
        if !g.ips.is_empty() {
            group_rules.push(json!({ "type": "field", "ip": g.ips, "outboundTag": outbound_tag }));
        }
        if !g.ports.is_empty() {
            let ports = g.ports.iter().filter_map(|rule| routing::parse_port_rule(rule))
                .map(|(first, last)| if first == last { first.to_string() } else { format!("{first}-{last}") })
                .collect::<Vec<_>>().join(",");
            group_rules.push(json!({ "type": "field", "port": ports, "outboundTag": outbound_tag }));
        }
    }

    let direct_outbound = if opts.dns_proxy_port.is_some() {
        json!({ "tag": "direct", "protocol": "freedom", "settings": { "domainStrategy": "UseIP" } })
    } else {
        json!({ "tag": "direct", "protocol": "freedom" })
    };
    outbounds.push(direct_outbound);
    outbounds.push(json!({ "tag": "block", "protocol": "blackhole" }));

    let mut rules = Vec::new();
    if opts.route_mode == RouteMode::Direct {
        // In Direct mode, exit-locked route groups still enforce their designated proxy/block.
        rules.extend(app_rules);
        rules.extend(group_rules);
        rules.push(json!({
            "type": "field",
            "port": "0-65535",
            "outboundTag": "direct"
        }));
    } else {
        // 1. User custom rules take highest precedence (can override groups, AdBlock, and DevNet).
        if !opts.block_ips.is_empty() {
            rules.push(json!({
                "type": "field",
                "ip": opts.block_ips,
                "outboundTag": "block"
            }));
        }
        if !opts.block_domains.is_empty() {
            rules.push(json!({
                "type": "field",
                "domain": opts.block_domains,
                "outboundTag": "block"
            }));
        }
        if !opts.proxy_ips.is_empty() {
            rules.push(json!({
                "type": "field",
                "ip": opts.proxy_ips,
                "outboundTag": "proxy"
            }));
        }
        if !opts.proxy_domains.is_empty() {
            rules.push(json!({
                "type": "field",
                "domain": opts.proxy_domains,
                "outboundTag": "proxy"
            }));
        }
        let bypass_cidrs = routing::valid_bypass_cidrs(&opts.bypass_cidrs);
        if !bypass_cidrs.is_empty() {
            rules.push(json!({
                "type": "field",
                "ip": bypass_cidrs,
                "outboundTag": "direct"
            }));
        }
        if !opts.direct_ips.is_empty() {
            rules.push(json!({
                "type": "field",
                "ip": opts.direct_ips,
                "outboundTag": "direct"
            }));
        }
        if !opts.direct_domains.is_empty() {
            rules.push(json!({
                "type": "field",
                "domain": opts.direct_domains,
                "outboundTag": "direct"
            }));
        }
        // 2. Purpose-based Route Groups (evaluated top-to-bottom).
        rules.extend(app_rules);
        rules.extend(group_rules);

        // 3. Built-in AdBlock and private/LAN/Developer Network bypass (even in Global mode).
        if opts.block_ads {
            rules.push(json!({
                "type": "field",
                "domain": ["geosite:category-ads-all"],
                "outboundTag": "block"
            }));
        }
        if opts.block_webrtc {
            rules.push(json!({
                "type": "field",
                "network": "udp",
                "port": "3478,5349,19302",
                "outboundTag": "block"
            }));
            rules.push(json!({
                "type": "field",
                "domain": [
                    "domain:stun.l.google.com",
                    "domain:stun1.l.google.com",
                    "domain:stun2.l.google.com",
                    "domain:stun3.l.google.com",
                    "domain:stun4.l.google.com",
                    "domain:stun.miwifi.com",
                    "domain:stun.qq.com",
                    "domain:stun.cloudflare.com",
                    "domain:global.stun.twilio.com",
                    "stun."
                ],
                "outboundTag": "block"
            }));
        }
        if opts.auto_bypass_lan {
            rules.push(json!({
                "type": "field",
                "domain": DEV_NET_DOMAINS,
                "outboundTag": "direct"
            }));
            rules.push(json!({
                "type": "field",
                "ip": DEV_NET_CIDRS,
                "outboundTag": "direct"
            }));
        } else {
            rules.push(json!({
                "type": "field",
                "ip": ["geoip:private"],
                "outboundTag": "direct"
            }));
        }

        if opts.route_mode == RouteMode::BypassCn {
            rules.push(json!({
                "type": "field",
                "domain": ["domain:cn"],
                "outboundTag": "direct"
            }));
            rules.push(json!({
                "type": "field",
                "domain": ["geosite:cn"],
                "outboundTag": "direct"
            }));
            rules.push(json!({
                "type": "field",
                "ip": ["geoip:cn"],
                "outboundTag": "direct"
            }));
        }
    }

    let sniffing = json!({
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "routeOnly": true
    });
    let domain_strategy = if opts.route_mode == RouteMode::Global {
        "AsIs"
    } else {
        "IPIfNonMatch"
    };
    let parsed_dns = parse_dns_upstream(&opts.dns_server).ok();
    let remote_dns_addr = parsed_dns
        .as_ref()
        .map(DnsUpstream::xray_address)
        .unwrap_or_else(|| opts.dns_server.clone());
    let mut dns_servers: Vec<serde_json::Value> = Vec::new();
    if opts.route_mode == RouteMode::Direct {
        if opts.dns_proxy_port.is_some() {
            dns_servers.push(json!("223.5.5.5"));
            dns_servers.push(json!(remote_dns_addr));
        } else {
            dns_servers.push(json!("localhost"));
        }
    } else {
        if opts.route_mode == RouteMode::BypassCn {
            let cn_addr = if parsed_dns.as_ref().is_some_and(|d| !matches!(d, DnsUpstream::Plain(_))) {
                "https://223.5.5.5/dns-query"
            } else {
                "223.5.5.5"
            };
            dns_servers.push(json!({ "address": cn_addr, "domains": ["geosite:cn", "domain:cn"] }));
            // Deterministically force domestic AliDNS traffic (UDP 53 / DoH 443) onto the
            // `direct` (freedom) outbound so it exits via the physical underlay NIC even if
            // user/group rules or geoip data would otherwise redirect it.
            rules.insert(
                0,
                json!({
                    "type": "field",
                    "ip": ["223.5.5.5/32"],
                    "port": "53,443",
                    "outboundTag": "direct"
                }),
            );
        }
        dns_servers.push(json!(remote_dns_addr));
        if parsed_dns.as_ref().is_some_and(DnsUpstream::needs_bootstrap) {
            dns_servers.push(json!("1.1.1.1"));
        }
    }
    let dns = json!({ "servers": dns_servers });

    let http_port = opts.effective_http_port();
    let (lan_socks_port, lan_http_port) = opts.lan_auth_ports();
    let mut inbounds = if opts.allow_lan {
        if let Some((user, pass)) = opts.lan_auth.as_ref() {
            vec![
                json!({
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": opts.sidecar_socks_port,
                    "protocol": "socks",
                    "settings": { "auth": "noauth", "udp": true, "ip": "127.0.0.1" },
                    "sniffing": sniffing
                }),
                json!({
                    "tag": "http-in",
                    "listen": "127.0.0.1",
                    "port": http_port,
                    "protocol": "http",
                    "settings": { "allowTransparent": false },
                    "sniffing": sniffing
                }),
                json!({
                    "tag": "socks-lan",
                    "listen": "0.0.0.0",
                    "port": lan_socks_port,
                    "protocol": "socks",
                    "settings": {
                        "auth": "password",
                        "accounts": [{ "user": user, "pass": pass }],
                        "udp": true,
                        "ip": "0.0.0.0"
                    },
                    "sniffing": sniffing
                }),
                json!({
                    "tag": "http-lan",
                    "listen": "0.0.0.0",
                    "port": lan_http_port,
                    "protocol": "http",
                    "settings": {
                        "allowTransparent": false,
                        "accounts": [{ "user": user, "pass": pass }]
                    },
                    "sniffing": sniffing
                }),
            ]
        } else {
            vec![
                json!({
                    "tag": "socks-in",
                    "listen": "0.0.0.0",
                    "port": opts.sidecar_socks_port,
                    "protocol": "socks",
                    "settings": { "auth": "noauth", "udp": true, "ip": "0.0.0.0" },
                    "sniffing": sniffing
                }),
                json!({
                    "tag": "http-in",
                    "listen": "0.0.0.0",
                    "port": http_port,
                    "protocol": "http",
                    "settings": { "allowTransparent": false },
                    "sniffing": sniffing
                }),
            ]
        }
    } else {
        vec![
            json!({
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": opts.sidecar_socks_port,
                "protocol": "socks",
                "settings": { "auth": "noauth", "udp": true, "ip": "127.0.0.1" },
                "sniffing": sniffing
            }),
            json!({
                "tag": "http-in",
                "listen": "127.0.0.1",
                "port": http_port,
                "protocol": "http",
                "settings": { "allowTransparent": false },
                "sniffing": sniffing
            }),
        ]
    };

    inbounds.extend(app_ports.iter().flatten().map(|port| json!({
        "tag": format!("app-route-{port}"),
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "socks",
        "settings": { "auth": "noauth", "udp": true, "ip": "127.0.0.1" },
        "sniffing": sniffing
    })));

    if let Some(dns_port) = opts.dns_proxy_port.filter(|p| *p != 0) {
        inbounds.push(json!({
            "tag": "dns-in",
            "listen": "127.0.0.1",
            "port": dns_port,
            "protocol": "dokodemo-door",
            "settings": { "address": "1.1.1.1", "port": 53, "network": "udp" }
        }));
        outbounds.push(json!({ "tag": "dns-out", "protocol": "dns" }));
        rules.insert(
            0,
            json!({
                "type": "field",
                "inboundTag": ["dns-in"],
                "outboundTag": "dns-out"
            }),
        );
    }

    let log_obj = match opts.xray_access_log.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(path) => json!({ "access": path, "loglevel": "warning" }),
        None => json!({ "loglevel": "warning" }),
    };

    let cfg = json!({
        "log": log_obj,
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": domain_strategy,
            "rules": rules
        }
    });
    Ok((cfg, bypass_ips))
}
