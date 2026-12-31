use std::io::{self, ErrorKind};

use serde_json::json;
use super::*;
use tempfile::tempdir;

#[test]
fn generates_sidecar_netd_toml_and_xray_json_with_bypass_ip() {
    let node = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=tls&sni=edge.example.com#JP",
    )
    .unwrap();
    let rendered = render_node_configs(&node, &RenderOptions::default()).unwrap();
    assert!(rendered.netd_toml.contains("upstream = \"127.0.0.1:10808\""));
    assert!(rendered.netd_toml.contains("extra_bypass_ips = [\"203.0.113.10\"]"));
    let xray: serde_json::Value = serde_json::from_str(rendered.xray_json.as_deref().unwrap()).unwrap();
    assert_eq!(xray["outbounds"][0]["protocol"], "vless");
    assert_eq!(xray["inbounds"][0]["settings"]["udp"], true);
}

#[test]
fn profile_edit_preserves_concurrent_changes_and_rejects_stale_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profiles.json");
    let previous = ProfileStore::load(&path).unwrap();
    let mut stale = previous.clone();
    stale.routing.routing_mode = "direct".to_owned();

    ProfileStore::edit(&path, |store| {
        store.import_text("socks5://198.51.100.1:1080#New")?;
        Ok(())
    }).unwrap();
    assert_eq!(
        stale.save_if_unchanged(&path, &previous).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let (latest, ()) = ProfileStore::edit(&path, |store| {
        store.routing.routing_mode = "direct".to_owned();
        Ok(())
    }).unwrap();
    assert_eq!(latest.nodes.len(), 1);
    assert_eq!(latest.routing.routing_mode, "direct");
}

#[test]
fn profile_store_persists_and_deduplicates_nodes() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("profiles.json");
    let mut store = ProfileStore::load(&path).unwrap();
    assert_eq!(store.import_text("socks5://198.51.100.1:1080#One").unwrap(), 1);
    assert_eq!(store.import_text("socks5://198.51.100.1:1080#OneUpdated").unwrap(), 0);
    store.save(&path).unwrap();

    let reloaded = ProfileStore::load(&path).unwrap();
    assert_eq!(reloaded.nodes.len(), 1);
    assert_eq!(reloaded.nodes[0].name, "OneUpdated");
}

#[test]
fn bypass_cn_mode_emits_xray_geosite_and_geoip_direct_rules() {
    let node = parse_node_uri("trojan://secret@203.0.113.11:443#SG").unwrap();
    let opts = RenderOptions {
        route_mode: RouteMode::BypassCn,
        direct_domains: vec!["domain:example.local".to_owned()],
        ..RenderOptions::default()
    };
    let rendered = render_node_configs(&node, &opts).unwrap();
    let xray: serde_json::Value = serde_json::from_str(rendered.xray_json.as_deref().unwrap()).unwrap();
    let rules = xray["routing"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["domain"] == json!(["geosite:cn"])));
    assert!(rules.iter().any(|r| r["ip"] == json!(["geoip:cn"])));
    assert!(rules.iter().any(|r| r["domain"] == json!(["domain:example.local"])));
}

#[test]
fn manages_saved_subscriptions_with_dedup_and_validation() {
    let mut store = ProfileStore::default();
    assert!(store.upsert_subscription("bad", "ftp://example.com").is_err());
    let s1 = store.upsert_subscription("Main", "https://example.com/sub").unwrap();
    let s2 = store.upsert_subscription("Main Renamed", "https://example.com/sub").unwrap();
    assert_eq!(s1.id, s2.id);
    assert_eq!(store.subscriptions.len(), 1);
    assert_eq!(store.subscriptions[0].name, "Main Renamed");
    assert!(store.remove_subscription(&s1.id));
    assert!(store.subscriptions.is_empty());
}

#[test]
fn renders_vless_reality_and_vmess_ws_tls_xray_configs() {
    let reality = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.40:443?flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=TESTPBK&sid=99aa#R1",
    )
    .unwrap();
    let out1 = render_node_configs(&reality, &RenderOptions::default()).unwrap();
    let xray = out1.xray_json.unwrap();
    assert!(xray.contains("\"realitySettings\""));
    assert!(xray.contains("\"publicKey\": \"TESTPBK\""));
    assert!(xray.contains("\"shortId\": \"99aa\""));

    let vmess = parse_node_uri(
        "vmess://eyJ2IjoiMiIsInBzIjoiVjEiLCJhZGQiOiIyMDMuMC4xMTMuNDEiLCJwb3J0Ijo0NDMsImlkIjoiYWFhYWFhYWEtYmJiYi1jY2NjLWRkZGQtZWVlZWVlZWVlZWVlIiwiYWlkIjowLCJzY3kiOiJhdXRvIiwibmV0Ijoid3MiLCJob3N0IjoiY2RuLmV4YW1wbGUuY29tIiwicGF0aCI6Ii93cyIsInRscyI6InRscyJ9",
    )
    .unwrap();
    let out2 = render_node_configs(&vmess, &RenderOptions::default()).unwrap();
    let xray2 = out2.xray_json.unwrap();
    assert!(xray2.contains("\"protocol\": \"vmess\""));
    assert!(xray2.contains("\"wsSettings\""));
    assert!(xray2.contains("\"/ws\""));
    assert!(xray2.contains("\"Host\": \"cdn.example.com\""));
}

#[test]
fn parses_subscription_userinfo_headers_and_cloudflare_trace() {
    let raw = "HTTP/1.1 200 OK\r\nSubscription-Userinfo: upload=1048576; download=2097152; total=10737418240; expire=1800000000\r\n\r\nsocks5://198.51.100.5:1080#NodeA";
    let (body, traffic) = split_http_headers_and_body(raw);
    assert_eq!(body, "socks5://198.51.100.5:1080#NodeA");
    let t = traffic.unwrap();
    assert_eq!(t.upload, 1_048_576);
    assert_eq!(t.download, 2_097_152);
    assert_eq!(t.total, 10_737_418_240);
    assert_eq!(t.expire, Some(1_800_000_000));

    let trace = "fl=123\nip=203.0.113.88\nloc=HK\nNETD_TIME=0.142\n";
    let (ip, loc, ms) = parse_cloudflare_trace(trace);
    assert_eq!(ip.as_deref(), Some("203.0.113.88"));
    assert_eq!(loc.as_deref(), Some("HK"));
    assert_eq!(ms, Some(142));

    let (bytes, secs) = parse_curl_speed_output("10485760 0.800000").unwrap();
    assert_eq!(bytes, 10_485_760);
    assert!((secs - 0.8).abs() < 1e-6);

    let mut store = ProfileStore::default();
    assert!(store.toggle_pin("node-1"));
    assert_eq!(store.pinned_ids, vec!["node-1"]);
    assert!(!store.toggle_pin("node-1"));
    assert!(store.pinned_ids.is_empty());

    let hu = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.45:443?type=httpupgrade&security=tls&path=%2Fhu&host=edge.example.com#HU",
    )
    .unwrap();
    let rendered = render_node_configs(&hu, &RenderOptions::default()).unwrap();
    let xray = rendered.xray_json.unwrap();
    assert!(xray.contains("\"httpupgradeSettings\""));
    assert!(xray.contains("\"/hu\""));

    let wd = WebDavConfig {
        url: "https://dav.example.com/dav/netd/".to_owned(),
        username: "u".to_owned(),
        password: "p".to_owned(),
        passphrase: String::new(),
    };
    assert_eq!(wd.remote_backup_url().unwrap(), "https://dav.example.com/dav/netd/netd-profiles-backup.json");
}

#[test]
fn renders_vless_xhttp_splithttp_transport() {
    let node = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@xhttp.example.com:443?type=xhttp&security=tls&sni=xhttp.example.com&path=%2Fxh&host=cdn.example.com#XHTTP-HK",
    )
    .unwrap();
    let rendered = render_node_configs(&node, &RenderOptions::default()).unwrap();
    let j: serde_json::Value = serde_json::from_str(rendered.xray_json.as_deref().unwrap()).unwrap();
    let stream = &j["outbounds"][0]["streamSettings"];
    assert_eq!(stream["network"], "xhttp");
    assert_eq!(stream["xhttpSettings"]["path"], "/xh");
    assert_eq!(stream["xhttpSettings"]["host"], "cdn.example.com");
}

#[test]
fn parses_http_wireguard_cdn_duplicates_and_reports_skipped() {
    let yaml = r#"
proxies:
  - { name: "CDN-HK", type: vless, server: cdn.example.com, port: 443, uuid: "11111111-1111-1111-1111-111111111111", tls: true }
  - { name: "CDN-JP", type: vless, server: cdn.example.com, port: 443, uuid: "22222222-2222-2222-2222-222222222222", tls: true }
  - { name: "WG-01", type: wireguard, server: 198.51.100.8, port: 51820, private-key: "priv", public-key: "pub", ip: "10.0.0.2/32" }
  - { name: "HTTP-01", type: http, server: 198.51.100.9, port: 8080, username: "u", password: "p" }
  - { name: "HY2-01", type: hysteria2, server: 198.51.100.10, port: 443, password: "pw" }
  - { name: "Unknown-Skip", type: snell, server: 198.51.100.11, port: 443 }
"#;
    let (nodes, skipped) = parse_subscription_with_report(yaml).unwrap();
    assert_eq!(nodes.len(), 5);
    assert_ne!(nodes[0].id, nodes[1].id);
    assert_eq!(skipped, vec!["snell"]);

    let wg_cfg = render_node_configs(&nodes[2], &RenderOptions::default()).unwrap();
    assert!(wg_cfg.xray_json.unwrap().contains("\"wireguard\""));

    let mut store = ProfileStore::default();
    let sub = store.upsert_subscription("Old", "https://a.example.com/sub").unwrap();
    let updated = store.update_subscription(&sub.id, "主力机场", "https://b.example.com/sub").unwrap();
    assert_eq!(updated.name, "主力机场");
    assert_eq!(updated.url, "https://b.example.com/sub");
}

#[test]
fn renders_adblock_and_ip_cidr_rules_and_share_uri() {
    let node = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@hk.example.com:443?type=ws&security=tls&sni=hk.example.com&path=%2Fws#HK-01",
    )
    .unwrap();
    let uri = node.to_share_uri().unwrap();
    assert!(uri.starts_with("vless://11111111-2222-3333-4444-555555555555@hk.example.com:443?"));
    assert!(uri.contains("#HK-01"));

    let mut opts = RenderOptions::default();
    opts.block_ads = true;
    opts.direct_ips = vec!["198.51.100.0/24".to_owned()];
    opts.proxy_ips = vec!["203.0.113.0/24".to_owned()];
    let rendered = render_node_configs(&node, &opts).unwrap();
    let j: serde_json::Value = serde_json::from_str(rendered.xray_json.as_deref().unwrap()).unwrap();
    let rules = j["routing"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["outboundTag"] == "block"));
    assert!(rules.iter().any(|r| r["outboundTag"] == "direct" && r["ip"][0] == "198.51.100.0/24"));
    assert!(rules.iter().any(|r| r["outboundTag"] == "proxy" && r["ip"][0] == "203.0.113.0/24"));
}

#[test]
fn renders_custom_block_domains_to_blackhole() {
    let node = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?type=tcp&security=tls#HK",
    )
    .unwrap();
    let mut opts = RenderOptions::default();
    opts.block_domains = vec!["domain:tracker.example.com".to_owned()];
    let rendered = render_node_configs(&node, &opts).unwrap();
    let x = rendered.xray_json.unwrap();
    assert!(x.contains("domain:tracker.example.com"));
    assert!(x.contains("\"outboundTag\": \"block\""));
}

#[test]
fn renders_hysteria2_and_wfp_bypass_apps_and_cidrs() {
    let hy = parse_node_uri("hy2://secret123@hy.example.com:8443?sni=hy.example.com&obfs=salamander&obfs-password=obfspw&insecure=1#HK-HY2").unwrap();
    let mut opts = RenderOptions::default();
    opts.bypass_apps = vec![r"C:\Program Files\WeChat\WeChat.exe".to_owned()];
    opts.bypass_cidrs = vec!["10.20.0.0/16".to_owned()];
    let rendered = render_node_configs(&hy, &opts).unwrap();
    assert!(rendered.netd_toml.contains("hysteria.manifest.json"));
    let app_pos = rendered.netd_toml.find("dns_bypass_apps").unwrap();
    let cidr_pos = rendered.netd_toml.find("bypass_cidrs").unwrap();
    let sidecar_pos = rendered.netd_toml.find("[sidecar]").unwrap();
    assert!(app_pos < sidecar_pos, "dns_bypass_apps must be before [sidecar]");
    assert!(cidr_pos < sidecar_pos, "bypass_cidrs must be before [sidecar]");
    let j: serde_json::Value = serde_json::from_str(rendered.xray_json.as_deref().unwrap()).unwrap();
    assert_eq!(j["auth"], "secret123");
    assert_eq!(j["obfs"]["type"], "salamander");
    assert!(hy.to_share_uri().unwrap().starts_with("hysteria2://secret123@"));

    // Direct mode emits catch-all direct rule
    let vless = parse_node_uri("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#V").unwrap();
    let dir_opts = RenderOptions { route_mode: RouteMode::Direct, ..RenderOptions::default() };
    let dir_out = render_node_configs(&vless, &dir_opts).unwrap();
    let xj: serde_json::Value = serde_json::from_str(dir_out.xray_json.as_deref().unwrap()).unwrap();
    assert_eq!(xj["routing"]["rules"][0]["outboundTag"], "direct");
    assert_eq!(xj["routing"]["rules"][0]["port"], "0-65535");
}

#[test]
fn parses_singbox_sip008_wireguard_conf_and_surge_formats() {
    // 1. Sing-box JSON
    let sb = r#"{"outbounds":[
        {"type":"vless","tag":"SB-HK","server":"hk.sb.example","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":{"enabled":true,"server_name":"hk.sb.example"},"transport":{"type":"ws","path":"/ws"}},
        {"type":"hysteria2","tag":"SB-HY2","server":"jp.sb.example","server_port":8443,"password":"pw","tls":{"server_name":"jp.sb.example"}},
        {"type":"direct","tag":"direct"}
    ]}"#;
    let (sb_nodes, _) = parse_subscription_with_report(sb).unwrap();
    assert_eq!(sb_nodes.len(), 2);
    assert_eq!(sb_nodes[0].name, "SB-HK");
    assert_eq!(sb_nodes[1].name, "SB-HY2");

    // 2. SIP008 Shadowsocks JSON
    let sip = r#"{"version":1,"servers":[{"remarks":"SIP-SG","server":"sg.sip.example","server_port":8388,"password":"secret","method":"aes-256-gcm"}]}"#;
    let (sip_nodes, _) = parse_subscription_with_report(sip).unwrap();
    assert_eq!(sip_nodes.len(), 1);
    assert_eq!(sip_nodes[0].name, "SIP-SG");

    // 3. WireGuard .conf
    let wg_conf = "[Interface]
PrivateKey = privkey123
Address = 10.0.0.2/32
MTU = 1380

[Peer]
PublicKey = pubkey456
Endpoint = wg.example.com:51820
";
    let (wg_nodes, _) = parse_subscription_with_report(wg_conf).unwrap();
    assert_eq!(wg_nodes.len(), 1);
    assert_eq!(wg_nodes[0].host, "wg.example.com");
    assert_eq!(wg_nodes[0].port, 51820);

    // 4. Surge [Proxy]
    let surge = "[Proxy]
Surge-HK = trojan, hk.surge.example, 443, password=tpass, sni=hk.surge.example
Surge-SS = ss, jp.surge.example, 8388, encrypt-method=chacha20-ietf-poly1305, password=spass
";
    let (surge_nodes, _) = parse_subscription_with_report(surge).unwrap();
    assert_eq!(surge_nodes.len(), 2);
    assert_eq!(surge_nodes[0].name, "Surge-HK");
    assert_eq!(surge_nodes[1].name, "Surge-SS");

    // 5. wireguard:// URI
    let wg_uri = parse_node_uri("wireguard://priv123@wg2.example.com:51820?publickey=pub456&address=172.16.0.2/32&mtu=1280#WG-JP").unwrap();
    assert_eq!(wg_uri.name, "WG-JP");
    assert_eq!(wg_uri.port, 51820);
}

#[test]
fn rejects_toml_injection_and_escapes_control_chars() {
    let mut node = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?type=tcp&security=tls#HK",
    )
    .unwrap();
    let mut bad_dns = RenderOptions::default();
    bad_dns.dns_server = "1.1.1.1\"\n[sidecar]\nmanifest=\"evil\"".to_owned();
    assert_eq!(
        render_node_configs(&node, &bad_dns).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );

    node.host = "evil.com\"\n[sidecar]".to_owned();
    assert_eq!(
        render_node_configs(&node, &RenderOptions::default())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );

    assert_eq!(escape_toml("a\nb\rc\t\"\\"), "a\\nb\\rc\\t\\\"\\\\");

    let hy_ipv6 = NodeProfile {
        id: "hy-v6".to_owned(),
        name: "HY-V6".to_owned(),
        host: "2001:db8::1".to_owned(),
        port: 443,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::Hysteria2 {
            password: "pw".to_owned(),
            sni: Some("hy.example.com".to_owned()),
            obfs: None,
            obfs_password: None,
            mport: None,
            up_mbps: None,
            down_mbps: None,
            pin_sha256: None,
            allow_insecure: false,
        },
    };
    let rendered = render_node_configs(&hy_ipv6, &RenderOptions::default()).unwrap();
    let hy_json = rendered.xray_json.unwrap();
    assert!(hy_json.contains("\"2001:db8::1\""));
    assert!(rendered.netd_toml.contains("extra_bypass_ips = [\"2001:db8::1\"]"));
}

#[test]
fn renders_block_ips_to_blackhole() {
    let node = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?type=tcp&security=tls#HK",
    )
    .unwrap();
    let mut opts = RenderOptions::default();
    opts.block_ips = vec!["1.2.3.4/32".to_owned()];
    let rendered = render_node_configs(&node, &opts).unwrap();
    let x = rendered.xray_json.unwrap();
    assert!(x.contains("1.2.3.4/32") && x.contains("\"outboundTag\": \"block\""));
}

#[test]
fn enables_sniffing_split_dns_and_custom_rule_precedence() {
    let node = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?type=tcp&security=tls#HK",
    )
    .unwrap();
    let mut opts = RenderOptions::default();
    opts.route_mode = RouteMode::BypassCn;
    opts.block_ads = true;
    opts.proxy_domains = vec!["domain:allow.example.com".to_owned()];
    let rendered = render_node_configs(&node, &opts).unwrap();
    let v: serde_json::Value = serde_json::from_str(&rendered.xray_json.unwrap()).unwrap();
    assert_eq!(v["inbounds"][0]["sniffing"]["enabled"], true);
    assert_eq!(v["dns"]["servers"][0]["address"], "223.5.5.5");
    let rules = v["routing"]["rules"].as_array().unwrap();
    let proxy_pos = rules
        .iter()
        .position(|r| r["outboundTag"] == "proxy")
        .unwrap();
    let ads_pos = rules
        .iter()
        .position(|r| r["domain"] == json!(["geosite:category-ads-all"]))
        .unwrap();
    assert!(proxy_pos < ads_pos, "user proxy_domains must precede block_ads");

    opts.route_mode = RouteMode::Global;
    let global_v: serde_json::Value =
        serde_json::from_str(&render_node_configs(&node, &opts).unwrap().xray_json.unwrap())
            .unwrap();
    assert_eq!(global_v["routing"]["domainStrategy"], "AsIs");
}

#[test]
fn renders_app_and_port_routes_for_both_cores_and_local_mode() {
    let xray = parse_node_uri("socks5://192.0.2.2:1080#Primary").unwrap();
    let singbox = parse_node_uri("anytls://password@192.0.2.2:443#Primary").unwrap();
    let mut app_group = default_route_groups().remove(0);
    app_group.name = "Dev".to_owned();
    app_group.domains.clear();
    app_group.apps = vec!["git.exe".to_owned(), r"C:\Tools\npm.exe".to_owned()];
    app_group.action = GroupAction::Direct;
    let mut port_group = app_group.clone();
    port_group.id = "ports".to_owned();
    port_group.apps.clear();
    port_group.ports = vec!["8443".to_owned(), "9000-9100".to_owned()];
    port_group.action = GroupAction::Block;
    port_group.exit_lock = true;
    let mut opts = RenderOptions {
        route_groups: vec![app_group, port_group],
        ..RenderOptions::default()
    };

    let generated = render_node_configs_with_nodes(&xray, std::slice::from_ref(&xray), &opts).unwrap();
    assert_eq!(generated.engine, EngineKind::Xray);
    assert!(generated.netd_toml.contains("[[app_routes]]\nport = 11000"));
    assert!(generated.netd_toml.contains(r#""C:\\Tools\\npm.exe""#));
    let cfg: serde_json::Value = serde_json::from_str(generated.xray_json.as_deref().unwrap()).unwrap();
    assert!(cfg["inbounds"].as_array().unwrap().iter().any(|inbound|
        inbound["tag"] == "app-route-11000" && inbound["listen"] == "127.0.0.1" && inbound["settings"]["udp"] == true
    ));
    let rules = cfg["routing"]["rules"].as_array().unwrap();
    let app = rules.iter().position(|r| r["inboundTag"] == json!(["app-route-11000"]) && r["outboundTag"] == "direct").unwrap();
    let port = rules.iter().position(|r| r["port"] == "8443,9000-9100" && r["outboundTag"] == "block").unwrap();
    assert!(app < port);

    let generated = render_node_configs_with_nodes(&singbox, std::slice::from_ref(&singbox), &opts).unwrap();
    assert_eq!(generated.engine, EngineKind::SingBox);
    let cfg: serde_json::Value = serde_json::from_str(generated.xray_json.as_deref().unwrap()).unwrap();
    let rules = cfg["route"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["inbound"] == json!(["app-route-11000"]) && r["outbound"] == "direct"));
    assert!(rules.iter().any(|r| r["port"] == json!([8443]) && r["action"] == "reject"));
    assert!(rules.iter().any(|r| r["port_range"] == json!(["9000:9100"]) && r["action"] == "reject"));

    opts.enable_app_routes = false;
    let generated = render_node_configs_with_nodes(&xray, std::slice::from_ref(&xray), &opts).unwrap();
    assert!(!generated.netd_toml.contains("app_routes"));
    let config = generated.xray_json.unwrap();
    assert!(!config.contains("app-route-"));
    assert!(config.contains("8443,9000-9100"));

    opts.enable_app_routes = true;
    opts.route_mode = RouteMode::Direct;
    let generated = render_node_configs_with_nodes(&xray, std::slice::from_ref(&xray), &opts).unwrap();
    assert!(!generated.netd_toml.contains("app_routes"));
    assert!(generated.xray_json.unwrap().contains("8443,9000-9100"));
}

#[test]
fn renders_multi_outbound_route_groups_bypass_ips_and_exit_lock() {
    let main_node = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=tls#HK-Main",
    )
    .unwrap();
    let ai_node = parse_node_uri(
        "trojan://ai-pass@203.0.113.20:443?sni=us.example.com#US-AI",
    )
    .unwrap();
    let all_nodes = vec![main_node.clone(), ai_node.clone()];

    let mut opts = RenderOptions::default();
    opts.route_mode = RouteMode::BypassCn;
    opts.route_groups = vec![
        RouteGroup {
            id: "ai".to_owned(),
            name: "AI 服务".to_owned(),
            enabled: true,
            domains: vec!["domain:openai.com".to_owned()],
            ips: vec![],
            apps: Vec::new(),
            ports: Vec::new(),
            action: GroupAction::Node(ai_node.id.clone()),
            exit_lock: true,
            candidate_node_ids: Vec::new(),
            node_filter: None,
            probe_url: None,
            tolerance_ms: None,
        },
        RouteGroup {
            id: "broken-lock".to_owned(),
            name: "Locked Missing".to_owned(),
            enabled: true,
            domains: vec!["domain:locked.example.com".to_owned()],
            ips: vec![],
            apps: Vec::new(),
            ports: Vec::new(),
            action: GroupAction::Node("missing-node-id".to_owned()),
            exit_lock: true,
            candidate_node_ids: Vec::new(),
            node_filter: None,
            probe_url: None,
            tolerance_ms: None,
        },
    ];

    let rendered = render_node_configs_with_nodes(&main_node, &all_nodes, &opts).unwrap();
    assert!(rendered.netd_toml.contains("\"203.0.113.10\""));
    assert!(rendered.netd_toml.contains("\"203.0.113.20\""));

    let v: serde_json::Value = serde_json::from_str(&rendered.xray_json.unwrap()).unwrap();
    let outbounds = v["outbounds"].as_array().unwrap();
    let expected_tag = format!("node-{}", sanitize_outbound_tag(&ai_node.id));
    assert!(outbounds.iter().any(|o| o["tag"] == expected_tag && o["protocol"] == "trojan"));

    let rules = v["routing"]["rules"].as_array().unwrap();
    assert!(rules
        .iter()
        .any(|r| r["domain"] == json!(["domain:openai.com"]) && r["outboundTag"] == expected_tag));
    assert!(rules
        .iter()
        .any(|r| r["domain"] == json!(["domain:locked.example.com"]) && r["outboundTag"] == "block"));

    // Direct mode still preserves exit-locked groups ahead of catch-all direct.
    opts.route_mode = RouteMode::Direct;
    let direct_rendered = render_node_configs_with_nodes(&main_node, &all_nodes, &opts).unwrap();
    let dv: serde_json::Value =
        serde_json::from_str(&direct_rendered.xray_json.unwrap()).unwrap();
    let drules = dv["routing"]["rules"].as_array().unwrap();
    assert_eq!(drules[0]["outboundTag"], expected_tag);
    assert_eq!(drules[1]["outboundTag"], "block");
    assert_eq!(drules[2]["outboundTag"], "direct");
}

#[test]
fn tun_socks5_uses_xray_when_domain_policy_is_required() {
    let node = parse_node_uri("socks5://192.0.2.2:1080#Primary").unwrap();
    let opts = RenderOptions::default();
    assert_eq!(render_node_configs(&node, &opts).unwrap().engine, EngineKind::DirectSocks5);

    let opts = RenderOptions {
        block_domains: vec!["domain:blocked.example".to_owned()],
        ..opts
    };
    let rendered = render_node_configs(&node, &opts).unwrap();
    assert_eq!(rendered.engine, EngineKind::Xray);
    let config: serde_json::Value = serde_json::from_str(&rendered.xray_json.unwrap()).unwrap();
    assert!(config["routing"]["rules"].as_array().unwrap().iter().any(|rule| {
        rule["outboundTag"] == "block" && rule["domain"] == json!(["domain:blocked.example"])
    }));
}

#[test]
fn emits_devnet_rules_in_global_mode_auto_fastest_and_hy2_acl() {
    let slow = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=tls#Slow",
    )
    .unwrap();
    let fast = parse_node_uri(
        "trojan://pass@203.0.113.30:443?sni=fast.example.com#Fast",
    )
    .unwrap();
    let mut opts = RenderOptions::default();
    opts.route_mode = RouteMode::Global;
    opts.auto_bypass_lan = true;
    opts.node_latencies.insert(slow.id.clone(), 180);
    opts.node_latencies.insert(fast.id.clone(), 28);
    opts.route_groups = vec![RouteGroup {
        id: "dev".to_owned(),
        name: "Dev".to_owned(),
        enabled: true,
        domains: vec!["domain:github.com".to_owned()],
        ips: vec![],
        apps: Vec::new(),
        ports: Vec::new(),
        action: GroupAction::AutoFastest,
        exit_lock: false,
        candidate_node_ids: Vec::new(),
        node_filter: None,
        probe_url: None,
        tolerance_ms: None,
    }];
    let rendered = render_node_configs_with_nodes(&slow, &[slow.clone(), fast.clone()], &opts).unwrap();
    let v: serde_json::Value = serde_json::from_str(&rendered.xray_json.unwrap()).unwrap();
    let rules = v["routing"]["rules"].as_array().unwrap();
    let fast_tag = format!("node-{}", sanitize_outbound_tag(&fast.id));
    assert!(rules
        .iter()
        .any(|r| r["domain"] == json!(["domain:github.com"]) && r["outboundTag"] == fast_tag));
    assert!(rules
        .iter()
        .any(|r| r["domain"] == json!(DEV_NET_DOMAINS) && r["outboundTag"] == "direct"));
    assert!(rules
        .iter()
        .any(|r| r["ip"] == json!(DEV_NET_CIDRS) && r["outboundTag"] == "direct"));

    // Hysteria2 with valid TLS runs natively in Xray-core v26.11.9 with full geosite/geoip/block/direct routing
    let hy = parse_node_uri("hy2://pw@203.0.113.50:443/?sni=hy.example.com#HY").unwrap();
    let mut hy_opts = RenderOptions::default();
    hy_opts.route_mode = RouteMode::BypassCn;
    hy_opts.block_domains = vec!["domain:ads.example.com".to_owned()];
    hy_opts.direct_domains = vec!["full:intra.corp".to_owned()];
    let hy_rendered = render_node_configs_with_nodes(&hy, &[hy.clone()], &hy_opts).unwrap();
    assert_eq!(hy_rendered.engine, EngineKind::Xray);
    let hv: serde_json::Value = serde_json::from_str(&hy_rendered.xray_json.unwrap()).unwrap();
    let hy_rules = hv["routing"]["rules"].as_array().unwrap();
    assert!(hy_rules.iter().any(|r| r["domain"] == json!(["domain:ads.example.com"]) && r["outboundTag"] == "block"));
    assert!(hy_rules.iter().any(|r| r["domain"] == json!(["full:intra.corp"]) && r["outboundTag"] == "direct"));
    assert!(hy_rules.iter().any(|r| r["domain"] == json!(["geosite:cn"]) && r["outboundTag"] == "direct"));
    assert!(hy_rules.iter().any(|r| r["ip"] == json!(["geoip:cn"]) && r["outboundTag"] == "direct"));
}

#[test]
fn renders_dual_engine_chained_proxy_vless_encryption_and_hy2_advanced() {
    // 1. Xray chained proxy (dialerProxy) + VLESS Encryption + ALPN + XHTTP mode
    let relay = parse_node_uri(
        "trojan://relay-pw@198.51.100.20:443?sni=relay.example.com&alpn=h2,http/1.1#Relay",
    )
    .unwrap();
    let mut exit = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.80:443?encryption=mlkem768.native.0rtt.KEY&type=xhttp&mode=packet-up&security=tls&sni=exit.example.com&alpn=h2#Exit",
    )
    .unwrap();
    exit.dialer_proxy_id = Some(relay.id.clone());

    let xray_out = render_node_configs_with_nodes(
        &exit,
        &[relay.clone(), exit.clone()],
        &RenderOptions::default(),
    )
    .unwrap();
    assert_eq!(xray_out.engine, EngineKind::Xray);
    assert!(xray_out.netd_toml.contains("198.51.100.20"));
    assert!(xray_out.netd_toml.contains("203.0.113.80"));
    let xj: serde_json::Value = serde_json::from_str(&xray_out.xray_json.unwrap()).unwrap();
    assert_eq!(xj["outbounds"][0]["tag"], "proxy");
    assert_eq!(
        xj["outbounds"][0]["settings"]["vnext"][0]["users"][0]["encryption"],
        "mlkem768.native.0rtt.KEY"
    );
    assert_eq!(
        xj["outbounds"][0]["streamSettings"]["xhttpSettings"]["mode"],
        "packet-up"
    );
    assert_eq!(
        xj["outbounds"][0]["streamSettings"]["tlsSettings"]["alpn"],
        json!(["h2"])
    );
    assert!(xj["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"]
        .as_str()
        .unwrap()
        .starts_with("relay-"));

    // 2a. Hysteria2 with valid TLS or pinSHA256 runs natively in Xray-core v26.11.9 with full geosite/geoip routing
    let hy2 = parse_node_uri(
        "hy2://pw@203.0.113.81:443?mport=20000-30000&upmbps=100&downmbps=500&pinSHA256=DEADBEEF#HyAdv",
    )
    .unwrap();
    let hy_out = render_node_configs(&hy2, &RenderOptions::default()).unwrap();
    assert_eq!(hy_out.engine, EngineKind::Xray);
    let hj: serde_json::Value = serde_json::from_str(&hy_out.xray_json.unwrap()).unwrap();
    assert_eq!(hj["outbounds"][0]["protocol"], "hysteria");
    assert_eq!(hj["outbounds"][0]["streamSettings"]["network"], "hysteria");
    assert_eq!(hj["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"], "DEADBEEF");
    assert_eq!(hj["outbounds"][0]["streamSettings"]["finalmask"]["quicParams"]["brutalUp"], "100 mbps");
    assert_eq!(hj["outbounds"][0]["streamSettings"]["finalmask"]["quicParams"]["brutalDown"], "500 mbps");
    assert!(hj["outbounds"][0]["streamSettings"]["finalmask"]["udp"].as_array().unwrap().iter().any(|u| u["type"] == "udphop"));

    // 2b. Unpinned insecure=1 Hysteria2 falls back to built-in MIT hysteria.exe
    let hy2_insec = parse_node_uri("hy2://pw@203.0.113.81:443?insecure=1&upmbps=50#HyInsec").unwrap();
    let hy_insec_out = render_node_configs(&hy2_insec, &RenderOptions::default()).unwrap();
    assert_eq!(hy_insec_out.engine, EngineKind::Hysteria2);
    let hij: serde_json::Value = serde_json::from_str(&hy_insec_out.xray_json.unwrap()).unwrap();
    assert_eq!(hij["tls"]["insecure"], true);
    assert_eq!(hij["bandwidth"]["up"], "50 mbps");

    // 3. AnyTLS automatically switches to optional sing-box engine + manifest
    let anytls = parse_node_uri("anytls://pw@203.0.113.82:443?sni=any.example.com#Any").unwrap();
    let sb_out = render_node_configs(&anytls, &RenderOptions::default()).unwrap();
    assert_eq!(sb_out.engine, EngineKind::SingBox);
    assert!(sb_out.netd_toml.contains("sidecars/sing-box.manifest.json"));
    let sbj: serde_json::Value = serde_json::from_str(&sb_out.xray_json.unwrap()).unwrap();
    assert_eq!(sbj["outbounds"][0]["type"], "anytls");

    // 4. Share URI round-trip for AnyTLS, TUIC, and Hy2 advanced
    assert!(anytls.to_share_uri().unwrap().starts_with("anytls://pw@"));
    let tuic = parse_node_uri("tuic://11111111-2222-3333-4444-555555555555:pw@203.0.113.83:8443?congestion_control=bbr#T1").unwrap();
    let tuic_uri = tuic.to_share_uri().unwrap();
    assert!(tuic_uri.starts_with("tuic://11111111-2222-3333-4444-555555555555:pw@"));
    assert!(parse_node_uri(&tuic_uri).is_ok());
}

#[test]
fn renders_encrypted_dns_fakeip_dns_proxy_and_observability_for_xray_and_singbox() {
    let vless = parse_node_uri("vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?security=tls#V1").unwrap();
    let opts = RenderOptions {
        dns_server: "https://dns.google/dns-query".to_owned(),
        route_mode: RouteMode::BypassCn,
        fake_ip: true,
        fake_ip_excludes: vec!["corp.internal".to_owned()],
        dns_proxy_port: Some(10553),
        xray_access_log: Some("C:\\tmp\\xray.access.log".to_owned()),
        ..RenderOptions::default()
    };
    let xray_out = render_node_configs(&vless, &opts).unwrap();
    assert!(xray_out.netd_toml.contains("dns_server = \"1.1.1.1\""));
    assert!(xray_out.netd_toml.contains("fake_ip = true"));
    assert!(xray_out.netd_toml.contains("edge.example.com"));
    assert!(xray_out.netd_toml.contains("corp.internal"));
    assert!(xray_out.netd_toml.contains("dns_proxy = \"127.0.0.1:10553\""));
    let xj: serde_json::Value = serde_json::from_str(&xray_out.xray_json.unwrap()).unwrap();
    assert_eq!(xj["log"]["access"], "C:\\tmp\\xray.access.log");
    assert_eq!(xj["dns"]["servers"][0]["address"], "https://223.5.5.5/dns-query");
    assert_eq!(xj["dns"]["servers"][1], "https://dns.google/dns-query");
    assert_eq!(xj["dns"]["servers"][2], "1.1.1.1");
    assert!(xj["inbounds"].as_array().unwrap().iter().any(|i| i["tag"] == "dns-in" && i["port"] == 10553));
    assert_eq!(xj["routing"]["rules"][0]["outboundTag"], "dns-out");
    assert_eq!(xj["routing"]["rules"][1]["ip"], json!(["223.5.5.5/32"]));
    assert_eq!(xj["routing"]["rules"][1]["port"], "53,443");
    assert_eq!(xj["routing"]["rules"][1]["outboundTag"], "direct");

    let anytls = parse_node_uri("anytls://pw@203.0.113.82:443?sni=any.example.com#Any").unwrap();
    let sb_opts = RenderOptions {
        dns_server: "quic://dns.adguard-dns.com".to_owned(),
        route_mode: RouteMode::BypassCn,
        dns_proxy_port: Some(10553),
        singbox_clash_api: Some("127.0.0.1:19090".to_owned()),
        ..RenderOptions::default()
    };
    let sb_out = render_node_configs(&anytls, &sb_opts).unwrap();
    let sbj: serde_json::Value = serde_json::from_str(&sb_out.xray_json.unwrap()).unwrap();
    assert_eq!(sbj["dns"]["servers"][0]["type"], "quic");
    assert_eq!(sbj["dns"]["servers"][0]["server"], "dns.adguard-dns.com");
    assert_eq!(sbj["dns"]["servers"][0]["domain_resolver"], "dns-direct");
    assert_eq!(sbj["route"]["rules"][0]["action"], "hijack-dns");
    assert_eq!(sbj["experimental"]["clash_api"]["external_controller"], "127.0.0.1:19090");
}

#[test]
fn extracts_clash_proxy_groups_into_netd_route_groups() {
    let yaml = "\
proxies:
  - {name: US-01, type: ss, server: us.example.com, port: 443, cipher: aes-256-gcm, password: pw}
  - {name: JP-01, type: ss, server: jp.example.com, port: 443, cipher: aes-256-gcm, password: pw}
proxy-groups:
  - name: AutoFast
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    proxies:
      - US-01
      - JP-01
  - name: OpenAI
    type: select
    proxies:
      - US-01
      - AutoFast
  - {name: Media, type: fallback, proxies: [JP-01, US-01]}
rules:
  - DOMAIN-SUFFIX,openai.com,OpenAI
  - DOMAIN-SUFFIX,netflix.com,Media
  - IP-CIDR,198.51.100.0/24,AutoFast,no-resolve
";
    let nodes = parse_subscription_text(yaml).unwrap();
    let groups = extract_clash_route_groups(yaml, &nodes);
    assert_eq!(groups.len(), 3);
    let openai = groups.iter().find(|g| g.name == "OpenAI").unwrap();
    assert!(openai.domains.contains(&"domain:openai.com".to_owned()));
    assert!(matches!(openai.action, GroupAction::Node(_)));
    let media = groups.iter().find(|g| g.name == "Media").unwrap();
    assert!(matches!(media.action, GroupAction::Fallback));
    assert_eq!(media.candidate_node_ids.len(), 2);
    let auto = groups.iter().find(|g| g.name == "AutoFast").unwrap();
    assert!(auto.ips.contains(&"198.51.100.0/24".to_owned()));
    assert!(matches!(auto.action, GroupAction::AutoFastest));
    assert_eq!(auto.probe_url.as_deref(), Some("http://www.gstatic.com/generate_204"));
    assert_eq!(auto.candidate_node_ids.len(), 2);
}

#[test]
fn stress_500_nodes_clash_routing_and_render() {
    let mut yaml = String::from("proxies:\n");
    for i in 0..500 {
        yaml.push_str(&format!(
            "  - {{name: Node-{i:03}, type: trojan, server: 203.0.113.{}, port: {}, password: pw-{i}}}\n",
            (i % 250) + 1,
            10000 + i
        ));
    }
    yaml.push_str("proxy-groups:\n");
    for g in 0..12 {
        yaml.push_str(&format!(
            "  - {{name: Group-{g:02}, type: select, proxies: [Node-{:03}, Node-{:03}]}}\n",
            g * 10,
            g * 10 + 1
        ));
    }
    yaml.push_str("rules:\n");
    for r in 0..180 {
        yaml.push_str(&format!("  - DOMAIN-SUFFIX,svc-{r}.example.com,Group-{:02}\n", r % 12));
    }

    let nodes = parse_subscription_text(&yaml).unwrap();
    assert_eq!(nodes.len(), 500);
    let groups = extract_clash_route_groups(&yaml, &nodes);
    assert_eq!(groups.len(), 12);

    let mut store = ProfileStore::default();
    store.nodes = nodes.clone();
    store.active_id = Some(nodes[0].id.clone());
    store.routing.route_groups = groups.clone();
    store.routing.fake_ip = true;
    store.routing.dns_server = Some("https://1.1.1.1/dns-query".to_owned());

    // 1,000 route hit evaluations across domains, ports, and IPs
    for i in 0..1000 {
        let target = match i % 4 {
            0 => format!("api.svc-{}.example.com:443", i % 180),
            1 => format!("https://sub{i}.openai.com/v1"),
            2 => format!("198.51.100.{}", (i % 250) + 1),
            _ => format!("10.0.{}.{}", (i / 250) % 255, (i % 250) + 1),
        };
        let res = test_route_target(&target, &store.routing, &store.nodes, store.active_id.as_deref());
        assert!(!res.matched_by.is_empty());
    }

    // Render Xray & sing-box configs across all 3 route modes with 12 route groups + FakeIP + DoH
    let primary = &nodes[0];
    let sb_node = parse_node_uri("anytls://pw@203.0.113.99:443?sni=a.example.com#SB").unwrap();
    for mode in [RouteMode::BypassCn, RouteMode::Global, RouteMode::Direct] {
        let opts = RenderOptions {
            route_mode: mode,
            dns_server: "https://1.1.1.1/dns-query".to_owned(),
            fake_ip: true,
            dns_proxy_port: Some(10553),
            route_groups: groups.clone(),
            ..RenderOptions::default()
        };
        let xray = render_node_configs_with_nodes(primary, &nodes, &opts).unwrap();
        assert_eq!(xray.engine, EngineKind::Xray);
        let _: serde_json::Value = serde_json::from_str(xray.xray_json.as_deref().unwrap()).unwrap();

        let sb = render_node_configs_with_nodes(&sb_node, &nodes, &opts).unwrap();
        assert_eq!(sb.engine, EngineKind::SingBox);
        let _: serde_json::Value = serde_json::from_str(sb.xray_json.as_deref().unwrap()).unwrap();
    }
}

#[test]
fn masque_returns_unsupported_error_without_panicking() {
    let masque = NodeProfile {
        id: "masque-1".to_owned(),
        name: "MasqueTest".to_owned(),
        host: "203.0.113.50".to_owned(),
        port: 443,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::Masque {
            private_key: "priv".to_owned(),
            public_key: "pub".to_owned(),
            local_address: None,
            mtu: Some(1280),
            sni: None,
        },
    };
    let err = render_node_configs(&masque, &RenderOptions::default()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unsupported);
}

#[test]
fn lan_auth_keeps_loopback_open_and_exposes_authenticated_lan_ports() {
    let vless = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=tls#V1",
    )
    .unwrap();
    let opts = RenderOptions {
        allow_lan: true,
        lan_auth: Some(("lanuser".to_owned(), "lanpass".to_owned())),
        ..RenderOptions::default()
    };
    let xray_cfg = render_node_configs(&vless, &opts).unwrap();
    let v: serde_json::Value = serde_json::from_str(&xray_cfg.xray_json.unwrap()).unwrap();
    let inbounds = v["inbounds"].as_array().unwrap();
    let socks_in = inbounds.iter().find(|i| i["tag"] == "socks-in").unwrap();
    assert_eq!(socks_in["listen"], "127.0.0.1");
    assert_eq!(socks_in["port"], 10808);
    assert_eq!(socks_in["settings"]["auth"], "noauth");
    let socks_lan = inbounds.iter().find(|i| i["tag"] == "socks-lan").unwrap();
    assert_eq!(socks_lan["listen"], "0.0.0.0");
    assert_eq!(socks_lan["port"], 10818);
    assert_eq!(socks_lan["settings"]["auth"], "password");
    assert_eq!(socks_lan["settings"]["accounts"][0]["user"], "lanuser");
    let http_lan = inbounds.iter().find(|i| i["tag"] == "http-lan").unwrap();
    assert_eq!(http_lan["listen"], "0.0.0.0");
    assert_eq!(http_lan["port"], 10819);
    assert_eq!(http_lan["settings"]["accounts"][0]["user"], "lanuser");

    // Hysteria2 unpinned insecure fallback sets socks5/http auth and netd.local.toml credentials
    let hy2 = parse_node_uri("hy2://pw@203.0.113.80:443?insecure=1&sni=h.example.com#HyInsec").unwrap();
    let hy_cfg = render_node_configs(&hy2, &opts).unwrap();
    assert_eq!(hy_cfg.engine, EngineKind::Hysteria2);
    assert!(hy_cfg.netd_toml.contains("username = \"lanuser\""));
    assert!(hy_cfg.netd_toml.contains("password = \"lanpass\""));
    let hy_json: serde_json::Value = serde_json::from_str(&hy_cfg.xray_json.unwrap()).unwrap();
    assert_eq!(hy_json["socks5"]["username"], "lanuser");
    assert_eq!(hy_json["http"]["password"], "lanpass");
}

#[test]
fn remove_subscription_and_nodes_cleans_orphans_pins_relays_and_active() {
    let mut store = ProfileStore::default();
    let s1 = store.upsert_subscription("Sub1", "https://example.com/1").unwrap();
    let s2 = store.upsert_subscription("Sub2", "https://example.com/2").unwrap();
    let mut relay = parse_node_uri("trojan://pw1@203.0.113.1:443#Relay").unwrap();
    relay.source_id = Some(s1.id.clone());
    let mut exit = parse_node_uri("trojan://pw2@203.0.113.2:443#Exit").unwrap();
    exit.source_id = Some(s2.id.clone());
    exit.dialer_proxy_id = Some(relay.id.clone());
    let relay_id = relay.id.clone();
    let exit_id = exit.id.clone();
    store.nodes = vec![relay, exit];
    store.active_id = Some(relay_id.clone());
    store.pinned_ids = vec![relay_id.clone(), exit_id.clone()];

    let removed = store.remove_subscription_and_nodes(&s1.id);
    assert_eq!(removed, 1);
    assert_eq!(store.subscriptions.len(), 1);
    assert_eq!(store.nodes.len(), 1);
    assert_eq!(store.nodes[0].id, exit_id);
    assert_eq!(store.nodes[0].dialer_proxy_id, None);
    assert_eq!(store.active_id.as_deref(), Some(exit_id.as_str()));
    assert_eq!(store.pinned_ids, vec![exit_id]);
}

#[test]
fn remove_node_and_bulk_remove_clean_latencies_pins_and_named_relays() {
    let mut store = ProfileStore::default();
    let relay = parse_node_uri("trojan://pw1@203.0.113.1:443#RelayName").unwrap();
    let mut exit1 = parse_node_uri("trojan://pw2@203.0.113.2:443#Exit1").unwrap();
    exit1.dialer_proxy_id = Some("RelayName".to_owned());
    let mut exit2 = parse_node_uri("trojan://pw3@203.0.113.3:443#Exit2").unwrap();
    exit2.dialer_proxy_id = Some(exit1.id.clone());

    let relay_id = relay.id.clone();
    let exit1_id = exit1.id.clone();
    let exit2_id = exit2.id.clone();
    store.nodes = vec![relay, exit1, exit2];
    store.active_id = Some(relay_id.clone());
    store.pinned_ids = vec![relay_id.clone(), exit1_id.clone(), exit2_id.clone()];
    store.routing.node_latencies.insert(relay_id.clone(), 12);
    store.routing.node_latencies.insert(exit1_id.clone(), 20);
    store.routing.node_latencies.insert(exit2_id.clone(), 30);

    assert!(store.remove_node(&relay_id));
    assert!(!store.pinned_ids.contains(&relay_id));
    assert!(!store.routing.node_latencies.contains_key(&relay_id));
    assert_eq!(store.nodes[0].dialer_proxy_id, None);
    assert_eq!(store.active_id.as_deref(), Some(exit1_id.as_str()));

    assert_eq!(store.remove_nodes_by_ids(&[exit1_id.clone()]), 1);
    assert_eq!(store.pinned_ids, vec![exit2_id.clone()]);
    assert!(!store.routing.node_latencies.contains_key(&exit1_id));
    assert_eq!(store.routing.node_latencies.get(&exit2_id), Some(&30));
    assert_eq!(store.nodes[0].dialer_proxy_id, None);
    assert_eq!(store.active_id.as_deref(), Some(exit2_id.as_str()));
}

#[test]
fn masque_with_singbox_route_group_fails_closed_instead_of_leaking_direct() {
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
    let anytls = parse_node_uri("anytls://pw@203.0.113.50:443?sni=a.example.com#Any").unwrap();
    let opts = RenderOptions {
        route_groups: vec![RouteGroup {
            id: "ai".to_owned(),
            name: "AI".to_owned(),
            enabled: true,
            domains: vec!["domain:openai.com".to_owned()],
            ips: Vec::new(),
            apps: Vec::new(),
            ports: Vec::new(),
            action: GroupAction::Node(anytls.id.clone()),
            exit_lock: false,
            candidate_node_ids: Vec::new(),
            node_filter: None,
            probe_url: None,
            tolerance_ms: None,
        }],
        ..RenderOptions::default()
    };
    let err = render_node_configs_with_nodes(&masque, &[masque.clone(), anytls], &opts).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unsupported);
}

#[test]
fn custom_local_ports_render_and_validate_without_collisions() {
    let mut prefs = RoutingPreferences::default();
    assert_eq!(prefs.effective_socks_port(), 10808);
    assert_eq!(prefs.effective_http_port(), 10809);
    assert!(prefs.validate_local_ports().is_ok());

    prefs.local_socks_port = 10828;
    prefs.local_http_port = 10829;
    assert!(prefs.validate_local_ports().is_ok());

    let mut bad = prefs.clone();
    bad.local_http_port = 10828;
    assert!(bad.validate_local_ports().is_err());
    bad.local_http_port = 10553;
    assert!(bad.validate_local_ports().is_err());
    bad.local_http_port = 11005;
    assert!(bad.validate_local_ports().is_err());
    bad.local_socks_port = 80;
    bad.local_http_port = 81;
    assert!(bad.validate_local_ports().is_err());

    let vless = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=tls#V1",
    )
    .unwrap();
    let opts = RenderOptions {
        allow_lan: true,
        lan_auth: Some(("u".to_owned(), "p".to_owned())),
        sidecar_socks_port: 10828,
        sidecar_http_port: Some(10829),
        ..RenderOptions::default()
    };
    assert_eq!(opts.lan_auth_ports(), (10838, 10839));
    let xray_cfg = render_node_configs(&vless, &opts).unwrap();
    let v: serde_json::Value = serde_json::from_str(&xray_cfg.xray_json.unwrap()).unwrap();
    let inbounds = v["inbounds"].as_array().unwrap();
    assert_eq!(inbounds.iter().find(|i| i["tag"] == "socks-in").unwrap()["port"], 10828);
    assert_eq!(inbounds.iter().find(|i| i["tag"] == "http-in").unwrap()["port"], 10829);
    assert_eq!(inbounds.iter().find(|i| i["tag"] == "socks-lan").unwrap()["port"], 10838);
    assert_eq!(inbounds.iter().find(|i| i["tag"] == "http-lan").unwrap()["port"], 10839);

    // Avoid reserved 11000..11128 range when deriving LAN ports.
    let near_reserved = RenderOptions {
        sidecar_socks_port: 10990,
        sidecar_http_port: Some(10991),
        ..RenderOptions::default()
    };
    let (ls, lh) = near_reserved.lan_auth_ports();
    assert!(!(11000..11128).contains(&ls));
    assert!(!(11000..11128).contains(&lh));
    assert_ne!(ls, lh);
}

#[test]
fn extracts_cloudflare_trace_timestamp_and_computes_clock_skew() {
    let trace = "fl=1\nip=203.0.113.1\nts=1733840000.42\nloc=JP\n";
    let remote = crate::probe::parse_cloudflare_trace_ts(trace).unwrap();
    assert_eq!(remote, 1_733_840_000);
    assert_eq!(crate::probe::compute_clock_skew_secs(1_733_840_120, remote), 120);
    assert_eq!(crate::probe::compute_clock_skew_secs(1_733_839_900, remote), -100);
    assert_eq!(crate::probe::parse_cloudflare_trace_ts("ip=1.1.1.1\n"), None);
}

#[test]
fn clash_filter_matches_keywords_regex_and_negative_lookahead() {
    assert!(clash_filter_matches("(?i)🇭🇰|HK|香港", "香港 IEPL 01"));
    assert!(clash_filter_matches("(?i)hk.*iplc", "HK-01 IPLC BGP"));
    assert!(!clash_filter_matches("(?i)hk.*iplc", "JP-01 IPLC"));
    assert!(!clash_filter_matches("^(?!.*(官网|到期|剩余)).*$", "剩余流量 20GB"));
    assert!(clash_filter_matches("^(?!.*(官网|到期|剩余)).*$", "日本 东京 01"));
    assert!(clash_filter_matches("(?-i)US-AI", "Node US-AI 01"));
    assert!(!clash_filter_matches("(?-i)US-AI", "Node us-ai 01"));
}

#[test]
fn expands_clash_proxy_providers_and_resolves_scoped_fallback_groups() {
    let yaml = r#"
proxy-providers:
  Airport-Remote:
    type: http
    url: https://provider.example.test/nodes.yaml
    filter: "(?i)HK|US|JP"
    exclude-filter: "到期|官网"
    override:
      additional-prefix: "[AP] "
  Inline-Pool:
    type: inline
    payload:
      - {name: SG-Backup, type: ss, server: 203.0.113.80, port: 443, cipher: aes-256-gcm, password: pw}
  Broken-Prov:
    type: http
    url: https://provider.example.test/broken.yaml

proxy-groups:
  - name: AI
    type: url-test
    url: https://chatgpt.com/robots.txt
    tolerance: 45
    use:
      - Airport-Remote
    filter: "US"
  - name: Media-Failover
    type: fallback
    use:
      - Airport-Remote
      - Inline-Pool
    filter: "HK|SG"

rules:
  - DOMAIN-SUFFIX,openai.com,AI
  - DOMAIN-SUFFIX,netflix.com,Media-Failover
"#;

    let report = expand_clash_proxy_providers_with(yaml, |url| {
        if url.ends_with("nodes.yaml") {
            Ok(r#"
proxies:
  - {name: 官网地址, type: trojan, server: 203.0.113.1, port: 443, password: p0}
  - {name: HK-01, type: trojan, server: 203.0.113.11, port: 443, password: p1}
  - {name: US-01, type: trojan, server: 203.0.113.12, port: 443, password: p2}
  - {name: JP-01, type: trojan, server: 203.0.113.13, port: 443, password: p3}
"#
            .to_owned())
        } else {
            Err(io::Error::other("timeout"))
        }
    });

    assert_eq!(report.provider_names.len(), 3);
    assert_eq!(report.fetched_providers, 2);
    assert_eq!(report.failed_providers, vec!["Broken-Prov".to_owned()]);
    assert_eq!(report.imported_nodes.len(), 4);
    assert!(report.imported_nodes.iter().any(|n| n.name == "[AP] US-01"));
    assert!(report.imported_nodes.iter().any(|n| n.name == "SG-Backup"));
    assert!(!report.imported_nodes.iter().any(|n| n.name.contains("官网")));

    let import = inspect_clash_routes_with_providers(
        yaml,
        &report.imported_nodes,
        &report.provider_node_names,
    );
    let ai = import.groups.iter().find(|g| g.name == "AI").unwrap();
    assert_eq!(ai.action, GroupAction::AutoFastest);
    assert_eq!(ai.probe_url.as_deref(), Some("https://chatgpt.com/robots.txt"));
    assert_eq!(ai.tolerance_ms, Some(45));
    assert_eq!(ai.candidate_node_ids.len(), 1);
    let us_id = report
        .imported_nodes
        .iter()
        .find(|n| n.name == "[AP] US-01")
        .unwrap()
        .id
        .clone();
    assert_eq!(ai.candidate_node_ids[0], us_id);

    let media = import.groups.iter().find(|g| g.name == "Media-Failover").unwrap();
    assert_eq!(media.action, GroupAction::Fallback);
    assert_eq!(media.candidate_node_ids.len(), 2);

    let mut routing = RoutingPreferences::default();
    let hk_id = report
        .imported_nodes
        .iter()
        .find(|n| n.name == "[AP] HK-01")
        .unwrap()
        .id
        .clone();
    let sg_id = report
        .imported_nodes
        .iter()
        .find(|n| n.name == "SG-Backup")
        .unwrap()
        .id
        .clone();
    routing.node_latencies.insert(sg_id.clone(), 120);
    routing.node_latencies.insert(hk_id.clone(), 450);
    routing.route_groups = import.groups;

    // Fallback prioritizes first candidate with measured latency even if slower.
    let res1 = test_route_target("netflix.com", &routing, &report.imported_nodes, None);
    assert_eq!(res1.node_name.as_deref(), Some("[AP] HK-01"));

    // When HK-01 loses reachability (absent latency), Fallback promotes SG-Backup.
    routing.node_latencies.remove(&hk_id);
    let res2 = test_route_target("netflix.com", &routing, &report.imported_nodes, None);
    assert_eq!(res2.node_name.as_deref(), Some("SG-Backup"));

    // Xray render honors Fallback promotion and scoped AutoFastest.
    let mut opts = RenderOptions::default();
    opts.route_mode = RouteMode::BypassCn;
    opts.route_groups = routing.route_groups.clone();
    opts.node_latencies = routing.node_latencies.clone();
    let rendered = render_node_configs_with_nodes(
        &report.imported_nodes[0],
        &report.imported_nodes,
        &opts,
    )
    .unwrap();
    let xv: serde_json::Value = serde_json::from_str(&rendered.xray_json.unwrap()).unwrap();
    let sg_tag = format!("node-{}", sanitize_outbound_tag(&sg_id));
    assert!(
        xv["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["domain"] == json!(["domain:netflix.com"]) && r["outboundTag"] == sg_tag)
    );

    // AutoFastest scoped to AI stays on US-01 even when JP-01 is faster.
    let jp_id = report
        .imported_nodes
        .iter()
        .find(|n| n.name == "[AP] JP-01")
        .unwrap()
        .id
        .clone();
    routing.node_latencies.insert(jp_id, 5);
    let res3 = test_route_target("api.openai.com", &routing, &report.imported_nodes, None);
    assert_eq!(res3.node_name.as_deref(), Some("[AP] US-01"));

    // Pruning a node cleans candidate_node_ids.
    let mut store = ProfileStore::default();
    store.nodes = report.imported_nodes.clone();
    store.routing = routing;
    assert!(store.remove_node(&sg_id));
    let pruned_media = store
        .routing
        .route_groups
        .iter()
        .find(|g| g.name == "Media-Failover")
        .unwrap();
    assert!(!pruned_media.candidate_node_ids.contains(&sg_id));
}

#[test]
fn renders_bypass_cidrs_in_xray_singbox_and_hysteria2_acl_and_leaves_empty_unchanged() {
    let vless = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?type=tcp&security=tls#HK",
    )
    .unwrap();
    let anytls = parse_node_uri("anytls://pw@edge.example.com:443?sni=edge.example.com#SB").unwrap();
    let hy2 = parse_node_uri("hy2://pw@edge.example.com:8443?sni=edge.example.com#HY").unwrap();

    // Empty bypass_cidrs matches baseline output
    let base_opts = RenderOptions {
        route_mode: RouteMode::BypassCn,
        ..RenderOptions::default()
    };
    let mut active_opts = base_opts.clone();
    active_opts.bypass_cidrs = vec![
        "172.16.0.0/12".to_owned(),
        " 10.20.0.1 ".to_owned(),
        "invalid-not-cidr".to_owned(),
    ];

    let xray_base = render_node_configs(&vless, &base_opts).unwrap();
    let xray_bypass = render_node_configs(&vless, &active_opts).unwrap();
    assert_ne!(xray_base.xray_json, xray_bypass.xray_json);
    let xj: serde_json::Value = serde_json::from_str(xray_bypass.xray_json.as_deref().unwrap()).unwrap();
    assert!(xj["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["outboundTag"] == "direct" && r["ip"] == json!(["172.16.0.0/12", "10.20.0.1/32"])));

    let sb_bypass = render_node_configs(&anytls, &active_opts).unwrap();
    let sj: serde_json::Value = serde_json::from_str(sb_bypass.xray_json.as_deref().unwrap()).unwrap();
    assert!(sj["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["outbound"] == "direct" && r["ip_cidr"] == json!(["172.16.0.0/12", "10.20.0.1/32"])));

    assert!(render_node_configs(&hy2, &active_opts).is_ok());
    let hy_acl = crate::render::build_hysteria2_acl(&active_opts);
    assert!(hy_acl.iter().any(|l| l == "direct(172.16.0.0/12)"));
    assert!(hy_acl.iter().any(|l| l == "direct(10.20.0.1/32)"));
    assert!(!hy_acl.iter().any(|l| l.contains("invalid-not-cidr")));
}

#[test]
fn routing_defaults_favor_simple_sysproxy_and_config_patch_respects_guardrails() {
    let prefs = RoutingPreferences::default();
    assert!(!prefs.ui_advanced_mode);
    assert_eq!(prefs.takeover_mode, "sysproxy");
    assert_eq!(prefs.config_override_patch, None);

    let vless = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?type=tcp&security=tls#HK",
    )
    .unwrap();
    let anytls = parse_node_uri("anytls://pw@edge.example.com:443?sni=edge.example.com#SB").unwrap();
    let hy2 = parse_node_uri(
        "hy2://secret123@hy.example.com:8443?sni=hy.example.com&insecure=1#HY",
    )
    .unwrap();

    // Blank patch leaves Xray render identical.
    let base = render_node_configs(&vless, &RenderOptions::default()).unwrap();
    let mut blank_opts = RenderOptions::default();
    blank_opts.config_override_patch = Some("   \n ".to_owned());
    let blank = render_node_configs(&vless, &blank_opts).unwrap();
    assert_eq!(base.xray_json, blank.xray_json);

    // RFC 7396 Merge Patch updates Xray loglevel, SingBox loglevel, and Hysteria2 bandwidth/lazy.
    let mut merge_opts = RenderOptions::default();
    merge_opts.config_override_patch = Some(r#"{"log":{"loglevel":"debug"}}"#.to_owned());
    let patched_xray = render_node_configs(&vless, &merge_opts).unwrap();
    let xj: serde_json::Value = serde_json::from_str(patched_xray.xray_json.as_deref().unwrap()).unwrap();
    assert_eq!(xj["log"]["loglevel"], "debug");

    let patched_sb = render_node_configs(&anytls, &merge_opts).unwrap();
    let sj: serde_json::Value = serde_json::from_str(patched_sb.xray_json.as_deref().unwrap()).unwrap();
    assert_eq!(sj["log"]["loglevel"], "debug");

    let mut hy_opts = RenderOptions::default();
    hy_opts.config_override_patch = Some(r#"{"lazy":true,"bandwidth":{"up":"50 mbps"}}"#.to_owned());
    let patched_hy = render_node_configs(&hy2, &hy_opts).unwrap();
    let hj: serde_json::Value = serde_json::from_str(patched_hy.xray_json.as_deref().unwrap()).unwrap();
    assert_eq!(hj["lazy"], true);
    assert_eq!(hj["bandwidth"]["up"], "50 mbps");

    // RFC 6902 JSON Patch supports add (including array "-"), replace, and remove, and permits non-protected experimental keys.
    let mut patch_opts = RenderOptions::default();
    patch_opts.singbox_clash_api = Some("127.0.0.1:19090".to_owned());
    patch_opts.config_override_patch = Some(
        r#"[
            {"op":"replace","path":"/log/level","value":"info"},
            {"op":"add","path":"/experimental/cache_file","value":{"enabled":true,"temp":1}},
            {"op":"remove","path":"/experimental/cache_file/temp"},
            {"op":"add","path":"/route/rules/-","value":{"domain":["custom.internal"],"outbound":"direct"}}
        ]"#
        .to_owned(),
    );
    let sb_6902 = render_node_configs(&anytls, &patch_opts).unwrap();
    let s69: serde_json::Value = serde_json::from_str(sb_6902.xray_json.as_deref().unwrap()).unwrap();
    assert_eq!(s69["log"]["level"], "info");
    assert!(s69["experimental"]["cache_file"].get("temp").is_none());
    assert_eq!(s69["experimental"]["cache_file"]["enabled"], true);
    assert!(s69["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["domain"] == json!(["custom.internal"])));

    // Guardrail rejections.
    assert!(validate_config_override_patch("{bad json").is_err());
    assert!(validate_config_override_patch("123").is_err());
    assert!(validate_config_override_patch(&"a".repeat(CONFIG_PATCH_MAX_BYTES + 10)).is_err());
    assert!(validate_config_override_patch(r#"[{"op":"copy","path":"/log","from":"/log"}]"#).is_err());

    for bad_xray in [
        r#"{"inbounds":[]}"#,
        r#"{"api":{"tag":"x"}}"#,
        r#"[{"op":"replace","path":"/inbounds/0/port","value":9999}]"#,
    ] {
        let mut o = RenderOptions::default();
        o.config_override_patch = Some(bad_xray.to_owned());
        assert!(render_node_configs(&vless, &o).is_err(), "expected xray guardrail on {bad_xray}");
    }

    for bad_sb in [
        r#"{"experimental":{"clash_api":{"external_controller":"0.0.0.0:9090"}}}"#,
        r#"{"experimental":null}"#,
        r#"[{"op":"remove","path":"/experimental"}]"#,
        r#"[{"op":"replace","path":"/experimental/clash_api/secret","value":"oops"}]"#,
    ] {
        let mut o = RenderOptions::default();
        o.config_override_patch = Some(bad_sb.to_owned());
        assert!(render_node_configs(&anytls, &o).is_err(), "expected sing-box guardrail on {bad_sb}");
    }

    for bad_hy in [r#"{"socks5":{"listen":"0.0.0.0:1"}}"#, r#"[{"op":"remove","path":"/http"}]"#] {
        let mut o = RenderOptions::default();
        o.config_override_patch = Some(bad_hy.to_owned());
        assert!(render_node_configs(&hy2, &o).is_err(), "expected hy2 guardrail on {bad_hy}");
    }
}

#[test]
fn profile_sets_isolate_nodes_and_preserve_chrome_prefs_and_reject_last_delete() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path();

    let default_path = store_path_for_profile_in(data_dir, DEFAULT_PROFILE_ID).unwrap();
    ProfileStore::edit(&default_path, |store| {
        store.routing.theme = Some("dark".to_owned());
        store.routing.language = Some("en-US".to_owned());
        store.routing.ui_advanced_mode = true;
        store.routing.routing_mode = "global".to_owned();
        store.import_text("socks5://198.51.100.10:1080#DefaultNode")?;
        Ok(())
    })
    .unwrap();

    let (list1, work_store) = create_profile_set_in(data_dir, "Work", None, true).unwrap();
    assert_ne!(list1.active_id, DEFAULT_PROFILE_ID);
    assert_eq!(list1.profiles.len(), 2);
    assert!(work_store.nodes.is_empty());
    assert_eq!(work_store.routing.theme.as_deref(), Some("dark"));
    assert_eq!(work_store.routing.language.as_deref(), Some("en-US"));
    assert!(work_store.routing.ui_advanced_mode);
    assert_eq!(work_store.routing.routing_mode, "rule");

    let active_path = active_store_path_in(data_dir);
    assert_ne!(active_path, default_path);

    let (list2, imported_store, imported_count) = import_profile_set_in(
        data_dir,
        "Friend Share",
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.9:443?security=tls&sni=edge.example.com#FriendNode",
        true,
    )
    .unwrap();
    assert_eq!(imported_count, 1);
    assert_eq!(imported_store.nodes.len(), 1);
    assert_eq!(imported_store.routing.theme.as_deref(), Some("dark"));
    assert_eq!(list2.profiles.len(), 3);

    let renamed = rename_profile_set_in(data_dir, &list2.active_id, "Travel").unwrap();
    assert!(renamed.profiles.iter().any(|p| p.id == list2.active_id && p.name == "Travel"));

    let (switched, default_loaded) = switch_profile_set_in(data_dir, DEFAULT_PROFILE_ID).unwrap();
    assert_eq!(switched.active_id, DEFAULT_PROFILE_ID);
    assert_eq!(default_loaded.nodes.len(), 1);
    assert_eq!(default_loaded.nodes[0].name, "DefaultNode");

    let work_id = list1.active_id.clone();
    let travel_id = list2.active_id.clone();
    let (after_del1, _) = delete_profile_set_in(data_dir, &work_id).unwrap();
    let (after_del2, _) = delete_profile_set_in(data_dir, &travel_id).unwrap();
    assert_eq!(after_del2.profiles.len(), 1);
    assert_eq!(after_del1.profiles.len(), 2);

    let err = delete_profile_set_in(data_dir, DEFAULT_PROFILE_ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[test]
fn traffic_history_persists_prunes_merges_and_clears() {
    let dir = tempdir().unwrap();
    let path = traffic_history_path_in(dir.path());
    assert!(is_valid_date_key("2026-12-12"));
    assert!(!is_valid_date_key("2026-13-01"));
    assert!(!is_valid_date_key("bad-date"));

    TrafficHistory::edit(&path, |hist| {
        for day in 1..=35u8 {
            let key = if day <= 31 {
                format!("2026-10-{day:02}")
            } else {
                format!("2026-11-{:02}", day - 31)
            };
            hist.record(&key, 100, 50);
        }
        Ok(())
    })
    .unwrap();

    let reloaded = TrafficHistory::load(&path).unwrap();
    assert_eq!(reloaded.days.len(), 30);
    assert!(!reloaded.days.contains_key("2026-10-01"));
    assert!(reloaded.days.contains_key("2026-11-04"));

    let (recent, total) = reloaded.recent_summary(7);
    assert_eq!(recent.len(), 7);
    assert_eq!(total, DailyTraffic { rx: 700, tx: 350 });

    let mut legacy = std::collections::BTreeMap::new();
    legacy.insert("2026-11-04".to_owned(), DailyTraffic { rx: 900, tx: 20 });
    legacy.insert("not-a-date".to_owned(), DailyTraffic { rx: 999, tx: 999 });
    let mut merged = reloaded.clone();
    assert!(merged.merge_from(&legacy));
    assert_eq!(merged.days["2026-11-04"], DailyTraffic { rx: 900, tx: 50 });
    assert!(!merged.days.contains_key("not-a-date"));

    merged.clear();
    merged.save(&path).unwrap();
    assert!(TrafficHistory::load(&path).unwrap().days.is_empty());
}

#[test]
fn geodata_auto_update_cadence_and_protocol_render_status() {
    let mut routing = RoutingPreferences::default();
    assert_eq!(routing.geo_auto_update_days, 7);
    assert!(should_auto_update_geodata(
        1_700_000_000,
        routing.geo_last_updated_secs,
        routing.geo_auto_update_days
    ));

    routing.geo_last_updated_secs = 1_700_000_000;
    assert!(!should_auto_update_geodata(
        1_700_000_000 + 3 * 86_400,
        routing.geo_last_updated_secs,
        routing.geo_auto_update_days
    ));
    assert!(should_auto_update_geodata(
        1_700_000_000 + 7 * 86_400,
        routing.geo_last_updated_secs,
        routing.geo_auto_update_days
    ));

    routing.geo_auto_update_days = 0;
    assert!(!should_auto_update_geodata(
        1_800_000_000,
        routing.geo_last_updated_secs,
        routing.geo_auto_update_days
    ));

    let vless = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?security=tls#V",
    )
    .unwrap();
    assert!(vless.is_render_supported());

    let clash_yaml = r#"
proxies:
  - name: EdgeA
    type: vless
    server: 198.51.100.1
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
  - name: MasqueNode
    type: masque
    server: 198.51.100.2
    port: 443
    private-key: priv
    public-key: pub
proxy-groups:
  - name: Balanced
    type: load-balance
    proxies:
      - EdgeA
rules:
  - DOMAIN-SUFFIX,example.com,Balanced
"#;
    let (nodes, skipped_protocols) = parse_subscription_with_report(clash_yaml).unwrap();
    assert_eq!(nodes.len(), 1);
    assert!(skipped_protocols.iter().any(|p| p == "masque"));

    let masque = NodeProfile {
        id: "masque-status".to_owned(),
        name: "MasqueNode".to_owned(),
        host: "198.51.100.2".to_owned(),
        port: 443,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::Masque {
            private_key: "priv".to_owned(),
            public_key: "pub".to_owned(),
            local_address: None,
            mtu: Some(1280),
            sni: None,
        },
    };
    assert!(!masque.is_render_supported());
    assert!(!masque.kind.is_render_supported());

    let mut store = ProfileStore::default();
    store.nodes.push(masque);
    let added = store
        .import_text(
            "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?security=tls#Renderable",
        )
        .unwrap();
    assert_eq!(added, 1);
    assert_ne!(store.active_id.as_deref(), Some("masque-status"));

    let route_info = inspect_clash_routes_with_providers(
        clash_yaml,
        &nodes,
        &std::collections::HashMap::new(),
    );
    assert_eq!(route_info.mapped_load_balance_groups, vec!["Balanced".to_owned()]);
}

#[test]
fn match_primary_select_group_follows_user_active_node_while_purpose_groups_stay_scoped() {
    let yaml = r#"
proxies:
  - {name: TW-Residential, type: trojan, server: tw.example.com, port: 443, password: p1}
  - {name: JP-Fast, type: trojan, server: jp.example.com, port: 443, password: p2}
  - {name: US-AI, type: trojan, server: us.example.com, port: 443, password: p3}
proxy-groups:
  - name: 自动选择
    type: url-test
    proxies: [JP-Fast, TW-Residential]
  - name: 节点选择
    type: select
    proxies: [自动选择, TW-Residential, JP-Fast]
  - name: OpenAI
    type: select
    proxies: [US-AI, TW-Residential]
rules:
  - DOMAIN-SUFFIX,cloudflare.com,节点选择
  - DOMAIN-SUFFIX,openai.com,OpenAI
  - MATCH,节点选择
"#;
    let nodes = parse_subscription_text(yaml).unwrap();
    let tw_id = nodes.iter().find(|n| n.name == "TW-Residential").unwrap().id.clone();
    let jp_id = nodes.iter().find(|n| n.name == "JP-Fast").unwrap().id.clone();
    let us_id = nodes.iter().find(|n| n.name == "US-AI").unwrap().id.clone();

    let report = inspect_clash_routes(yaml, &nodes);
    let primary = report.groups.iter().find(|g| g.name == "节点选择").unwrap();
    assert_eq!(primary.action, GroupAction::DefaultProxy);

    let openai = report.groups.iter().find(|g| g.name == "OpenAI").unwrap();
    assert_eq!(openai.action, GroupAction::Node(us_id));

    let mut routing = RoutingPreferences::default();
    routing.route_groups = report.groups;
    routing.node_latencies.insert(jp_id, 39);
    routing.node_latencies.insert(tw_id.clone(), 236);

    let cf = test_route_target("cloudflare.com", &routing, &nodes, Some(tw_id.as_str()));
    assert_eq!(cf.node_name.as_deref(), Some("TW-Residential"));

    let ai = test_route_target("api.openai.com", &routing, &nodes, Some(tw_id.as_str()));
    assert_eq!(ai.node_name.as_deref(), Some("US-AI"));

    // ACL4SSR-style chained MATCH -> 🐟 漏网之鱼 (select) -> 🚀 节点选择 (select) -> ♻️ 自动选择 (url-test)
    let acl4ssr = r#"
proxies:
  - {name: TW-Residential, type: trojan, server: tw.example.com, port: 443, password: p1}
  - {name: JP-Fast, type: trojan, server: jp.example.com, port: 443, password: p2}
proxy-groups:
  - name: ♻️ 自动选择
    type: url-test
    proxies: [JP-Fast, TW-Residential]
  - name: 🚀 节点选择
    type: select
    proxies: [♻️ 自动选择, TW-Residential, JP-Fast]
  - name: 🐟 漏网之鱼
    type: select
    proxies: [🚀 节点选择, DIRECT]
rules:
  - DOMAIN-SUFFIX,cloudflare.com,🚀 节点选择
  - MATCH,🐟 漏网之鱼
"#;
    let acl_nodes = parse_subscription_text(acl4ssr).unwrap();
    let acl_report = inspect_clash_routes(acl4ssr, &acl_nodes);
    let sel = acl_report.groups.iter().find(|g| g.name == "🚀 节点选择").unwrap();
    assert_eq!(sel.action, GroupAction::DefaultProxy);
}

#[test]
fn batch1_p0_render_and_protocol_fixes() {
    // 1. Outbound tag sanitization prevents collisions beyond 40 chars
    let id_a = "vless-111111112222222233333333444444445555-node-alpha";
    let id_b = "vless-111111112222222233333333444444445555-node-beta";
    let tag_a = crate::sanitize_outbound_tag(id_a);
    let tag_b = crate::sanitize_outbound_tag(id_b);
    assert_ne!(tag_a, tag_b);
    assert!(tag_a.len() <= 40 && tag_b.len() <= 40);

    // 2. Bare .exe names are preserved in dns_bypass_apps
    let vless = parse_node_uri(
        "vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=tls&allowInsecure=1#InsecureVless",
    )
    .unwrap();
    let mut opts = RenderOptions {
        bypass_apps: vec!["WeChat.exe".to_owned(), r"C:\Apps\Game.exe".to_owned()],
        ..RenderOptions::default()
    };
    let rendered_xray = render_node_configs(&vless, &opts).unwrap();
    assert_eq!(rendered_xray.engine, EngineKind::Xray);
    assert!(rendered_xray.netd_toml.contains("\"WeChat.exe\""));
    assert!(rendered_xray.netd_toml.contains(r#""C:\\Apps\\Game.exe""#));

    // 3. prefer_singbox_for_insecure switches allow_insecure TLS nodes to sing-box
    opts.prefer_singbox_for_insecure = true;
    let rendered_sb = render_node_configs(&vless, &opts).unwrap();
    assert_eq!(rendered_sb.engine, EngineKind::SingBox);
    let sb_json: serde_json::Value =
        serde_json::from_str(rendered_sb.xray_json.as_deref().unwrap()).unwrap();
    assert_eq!(sb_json["outbounds"][0]["tls"]["insecure"], true);

    // 4. Hysteria2 + allow_lan + lan_auth routes to sing-box when sing-box is installed (avoids localhost 407)
    let hy2 = parse_node_uri("hy2://pw@198.51.100.2:443?insecure=1#Hy2").unwrap();
    let lan_opts = RenderOptions {
        allow_lan: true,
        lan_auth: Some(("user".to_owned(), "pass".to_owned())),
        prefer_singbox_for_insecure: true,
        ..RenderOptions::default()
    };
    assert!(needs_singbox(&hy2, &[], &lan_opts));

    // 5. Direct mode sing-box DNS uses dns-direct as final (not proxy-detoured dns-remote)
    let anytls = parse_node_uri("anytls://pw@198.51.100.3:443?sni=a.example.com#A").unwrap();
    let direct_opts = RenderOptions {
        route_mode: RouteMode::Direct,
        ..RenderOptions::default()
    };
    let direct_out = render_node_configs(&anytls, &direct_opts).unwrap();
    let direct_json: serde_json::Value =
        serde_json::from_str(direct_out.xray_json.as_deref().unwrap()).unwrap();
    assert_eq!(direct_json["dns"]["final"], "dns-direct");

    // 6. Shadowsocks Clash obfs plugin maps to obfs-local with obfs/obfs-host keys
    let ss_yaml = r#"
proxies:
  - name: SS-Obfs
    type: ss
    server: 198.51.100.4
    port: 8388
    cipher: aes-128-gcm
    password: secret
    plugin: obfs
    plugin-opts:
      mode: tls
      host: www.bing.com
"#;
    let ss_nodes = parse_subscription_text(ss_yaml).unwrap();
    let ss_out = render_node_configs(&ss_nodes[0], &RenderOptions::default()).unwrap();
    assert_eq!(ss_out.engine, EngineKind::SingBox);
    let ss_json: serde_json::Value =
        serde_json::from_str(ss_out.xray_json.as_deref().unwrap()).unwrap();
    assert_eq!(ss_json["outbounds"][0]["plugin"], "obfs-local");
    let po = ss_json["outbounds"][0]["plugin_opts"].as_str().unwrap();
    assert!(po.contains("obfs=tls") && po.contains("obfs-host=www.bing.com"));

    // 7. WireGuard Clash ipv6 + bare IP CIDR normalization + Xray IPv6 endpoint bracketing
    let wg_yaml = r#"
proxies:
  - name: WG-Dual
    type: wireguard
    server: 2001:db8::1
    port: 51820
    ip: 172.16.0.2
    ipv6: fd01::2
    private-key: privkey
    public-key: pubkey
"#;
    let wg_nodes = parse_subscription_text(wg_yaml).unwrap();
    let wg_xray = render_node_configs(&wg_nodes[0], &RenderOptions::default()).unwrap();
    let wg_xray_json: serde_json::Value =
        serde_json::from_str(wg_xray.xray_json.as_deref().unwrap()).unwrap();
    assert_eq!(
        wg_xray_json["outbounds"][0]["settings"]["peers"][0]["endpoint"],
        "[2001:db8::1]:51820"
    );
    let (wg_sb_json, _) = crate::singbox::build_singbox_config_with_nodes(
        &wg_nodes[0],
        &wg_nodes,
        &RenderOptions::default(),
        &[],
    )
    .unwrap();
    assert_eq!(
        wg_sb_json["endpoints"][0]["address"],
        serde_json::json!(["172.16.0.2/32", "fd01::2/128"])
    );
}

#[test]
fn batch2_p1_profiles_and_parser_fixes() {
    // 1. Sing-box JSON config imports cleanly into a new profile set (fallback from backup format)
    let tmp_dir = tempfile::tempdir().unwrap();
    let sb_payload = r#"{
      "outbounds": [
        {
          "type": "vless",
          "tag": "SB-H2",
          "server": "198.51.100.10",
          "server_port": 443,
          "uuid": "11111111-2222-3333-4444-555555555555",
          "tls": { "enabled": true, "server_name": "edge.example.com" },
          "transport": { "type": "http", "host": ["cdn.example.com"], "path": "/api" }
        },
        {
          "type": "hysteria2",
          "tag": "SB-Hy2",
          "server": "198.51.100.11",
          "server_port": 443,
          "server_ports": ["20000:30000"],
          "password": "secret"
        }
      ]
    }"#;
    let (_list, store, count) =
        import_profile_set_in(tmp_dir.path(), "SingBox Import", sb_payload, true).unwrap();
    assert_eq!(count, 2);
    let vless = store.nodes.iter().find(|n| n.name == "SB-H2").unwrap();
    if let NodeKind::Vless { ws_host, .. } = &vless.kind {
        assert_eq!(ws_host.as_deref(), Some("cdn.example.com"));
    } else {
        panic!("expected VLESS node");
    }
    let hy2 = store.nodes.iter().find(|n| n.name == "SB-Hy2").unwrap();
    if let NodeKind::Hysteria2 { mport, .. } = &hy2.kind {
        assert_eq!(mport.as_deref(), Some("20000-30000"));
    } else {
        panic!("expected Hysteria2 node");
    }

    // 2. Clash binary format: mrs rule-providers are skipped; 0-indent rules are parsed
    let yaml = "rule-providers:\n  bin:\n    type: http\n    behavior: domain\n    format: mrs\n    url: https://example.com/a.mrs\n  txt:\n    type: http\n    behavior: domain\n    format: yaml\n    url: https://example.com/a.yaml\nrules:\n- DOMAIN-SUFFIX,example.org,DIRECT\n- DOMAIN,blocked.test,REJECT\n";
    let providers = crate::clash_yaml::extract_rule_providers(yaml);
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0].name, "txt");
    let rules = extract_clash_rules(yaml);
    assert!(rules.direct_domains.iter().any(|d| d == "domain:example.org"));
    assert!(rules.block_domains.iter().any(|d| d == "full:blocked.test"));

    // 3. RouteGroup::candidate_nodes stays strictly inside candidate_node_ids when node_filter is also set
    let n1 = parse_node_uri("trojan://p1@198.51.100.1:443#JP-1").unwrap();
    let n2 = parse_node_uri("trojan://p2@198.51.100.2:443#US-1").unwrap();
    let group = RouteGroup {
        id: "scoped".to_owned(),
        name: "Scoped".to_owned(),
        enabled: true,
        domains: vec!["domain:example.com".to_owned()],
        ips: Vec::new(),
        apps: Vec::new(),
        ports: Vec::new(),
        action: GroupAction::AutoFastest,
        exit_lock: true,
        candidate_node_ids: vec![n1.id.clone()],
        node_filter: Some("US".to_owned()),
        probe_url: None,
        tolerance_ms: None,
    };
    assert!(group.candidate_nodes(&[n1.clone(), n2.clone()]).is_empty());

    // 4. Uppercase HTTPS:// subscription URL and pinned_ids preserved on JSON backup import
    let mut orig = ProfileStore::default();
    orig.nodes.push(n1.clone());
    orig.pinned_ids.push(n1.id.clone());
    orig.upsert_subscription("Sub", "HTTPS://EXAMPLE.COM/sub").unwrap();
    let backup = orig.export_json_pretty().unwrap();
    let mut restored = ProfileStore::default();
    restored.import_json_backup(&backup).unwrap();
    assert_eq!(restored.pinned_ids, vec![n1.id]);
    assert_eq!(restored.subscriptions.len(), 1);
}

#[test]
fn domestic_direct_routing_regression_fixes() {
    // 1. ACL4SSR nested select groups pointing to GlobalDirect -> DIRECT or AdBlock -> REJECT
    // must resolve to Direct/Block instead of hijacking traffic to a proxy node.
    let yaml = r#"
proxies:
  - { name: "🇭🇰 HK-01", type: trojan, server: 198.51.100.1, port: 443, password: p1 }
  - { name: "🇯🇵 JP-01", type: trojan, server: 198.51.100.2, port: 443, password: p2 }
proxy-groups:
  - { name: "🚀 节点选择", type: select, proxies: ["♻️ 自动选择", "🇭🇰 HK-01", "🇯🇵 JP-01"] }
  - { name: "♻️ 自动选择", type: url-test, proxies: ["🇭🇰 HK-01", "🇯🇵 JP-01"] }
  - { name: "🎯 全球直连", type: select, proxies: [DIRECT, "🚀 节点选择"] }
  - { name: "🛑 全球拦截", type: select, proxies: [REJECT, DIRECT] }
  - { name: "📺 哔哩哔哩", type: select, proxies: ["🎯 全球直连", "🇭🇰 HK-01"] }
  - { name: "🍃 应用净化", type: select, proxies: ["🛑 全球拦截", "🎯 全球直连"] }
  - { name: "🌍 国外媒体", type: select, proxies: ["🚀 节点选择", "🇯🇵 JP-01"] }
  - { name: "🐟 漏网之鱼", type: select, proxies: ["🚀 节点选择", "🎯 全球直连"] }
rules:
  - DOMAIN-SUFFIX,bilibili.com,📺 哔哩哔哩
  - DOMAIN-SUFFIX,ads.example.cn,🍃 应用净化
  - DOMAIN-SUFFIX,netflix.com,🌍 国外媒体
  - GEOSITE,cn,🎯 全球直连
  - GEOIP,CN,🎯 全球直连
  - MATCH,🐟 漏网之鱼
"#;
    let nodes = parse_subscription_text(yaml).unwrap();
    let groups = extract_clash_route_groups(yaml, &nodes);
    let bili = groups.iter().find(|g| g.name == "📺 哔哩哔哩").unwrap();
    assert_eq!(bili.action, GroupAction::Direct);
    let purify = groups.iter().find(|g| g.name == "🍃 应用净化").unwrap();
    assert_eq!(purify.action, GroupAction::Block);
    let media = groups.iter().find(|g| g.name == "🌍 国外媒体").unwrap();
    assert_eq!(media.action, GroupAction::DefaultProxy);
    let direct_grp = groups.iter().find(|g| g.name == "🎯 全球直连").unwrap();
    assert_eq!(direct_grp.action, GroupAction::Direct);
    assert!(direct_grp.domains.contains(&"geosite:cn".to_owned()));
    assert!(direct_grp.ips.contains(&"geoip:cn".to_owned()));

    // 2. Hysteria2 allow_insecure=true with geodata_dir emits geoip.dat/geosite.dat + CN/ads ACL rules
    let hy2 = parse_node_uri("hy2://pw@203.0.113.55:443?sni=hy.example.com&insecure=1#Hy2").unwrap();
    let rendered = render_node_configs_with_nodes(
        &hy2,
        std::slice::from_ref(&hy2),
        &RenderOptions {
            route_mode: RouteMode::BypassCn,
            block_ads: true,
            geodata_dir: Some(r"C:\ProgramData\Netd\sidecars".to_owned()),
            ..RenderOptions::default()
        },
    )
    .unwrap();
    assert_eq!(rendered.engine, EngineKind::Hysteria2);
    let hy_cfg: serde_json::Value = serde_json::from_str(rendered.xray_json.as_deref().unwrap()).unwrap();
    assert!(hy_cfg["acl"]["geoip"].as_str().unwrap().ends_with("geoip.dat"));
    assert!(hy_cfg["acl"]["geosite"].as_str().unwrap().ends_with("geosite.dat"));
    let inline = hy_cfg["acl"]["inline"].as_array().unwrap();
    assert!(inline.iter().any(|x| x == "direct(geosite:cn)"));
    assert!(inline.iter().any(|x| x == "direct(geoip:cn)"));
    assert!(inline.iter().any(|x| x == "reject(geosite:category-ads-all)"));

    // 3. Xray TUN mode uses UseIP on direct freedom outbound and includes domain:cn in BypassCn
    let trojan = parse_node_uri("trojan://pw@203.0.113.66:443#T1").unwrap();
    let xray_out = render_node_configs_with_nodes(
        &trojan,
        std::slice::from_ref(&trojan),
        &RenderOptions {
            route_mode: RouteMode::BypassCn,
            dns_proxy_port: Some(10553),
            ..RenderOptions::default()
        },
    )
    .unwrap();
    let xv: serde_json::Value = serde_json::from_str(xray_out.xray_json.as_deref().unwrap()).unwrap();
    let direct_ob = xv["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "direct").unwrap();
    assert_eq!(direct_ob["settings"]["domainStrategy"], "UseIP");
    assert!(xv["routing"]["rules"].as_array().unwrap().iter().any(|r| r["domain"] == json!(["domain:cn"]) && r["outboundTag"] == "direct"));

    // 4. Route tester surfaces runtime geosite:cn/geoip:cn evaluation for domestic .com domains
    let routing = RoutingPreferences::default();
    let res = test_route_target("baidu.com", &routing, std::slice::from_ref(&trojan), Some(&trojan.id));
    assert!(res.trace.iter().any(|s| s.stage == "geosite_cn" && s.action.as_deref() == Some("direct")));
}

#[test]
fn block_webrtc_emits_stun_udp_rules_for_all_engines() {
    let opts = RenderOptions {
        route_mode: RouteMode::BypassCn,
        block_webrtc: true,
        ..RenderOptions::default()
    };

    // Xray
    let vless = parse_node_uri("vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443?security=tls&sni=x.example.com#X1").unwrap();
    let xray_gen = render_node_configs_with_nodes(&vless, std::slice::from_ref(&vless), &opts).unwrap();
    let xv: serde_json::Value = serde_json::from_str(xray_gen.xray_json.as_deref().unwrap()).unwrap();
    let xrules = xv["routing"]["rules"].as_array().unwrap();
    assert!(xrules.iter().any(|r| r["network"] == "udp" && r["port"] == "3478,5349,19302" && r["outboundTag"] == "block"));
    assert!(xrules.iter().any(|r| r["outboundTag"] == "block" && r["domain"].to_string().contains("stun.miwifi.com")));

    // sing-box
    let anytls = parse_node_uri("anytls://pw@203.0.113.20:443?sni=sb.example.com#SB1").unwrap();
    let sb_gen = render_node_configs_with_nodes(&anytls, std::slice::from_ref(&anytls), &opts).unwrap();
    let sv: serde_json::Value = serde_json::from_str(sb_gen.xray_json.as_deref().unwrap()).unwrap();
    let srules = sv["route"]["rules"].as_array().unwrap();
    assert!(srules.iter().any(|r| r["network"] == "udp" && r["port"] == json!([3478, 5349, 19302]) && r["action"] == "reject"));
    assert!(srules.iter().any(|r| r["domain_keyword"] == json!(["stun."]) && r["action"] == "reject"));

    // Hysteria2 ACL (legacy unpinned insecure Hysteria2 uses native Hysteria2 engine + inline ACL)
    let hy2 = parse_node_uri("hysteria2://pw@203.0.113.30:443?sni=hy.example.com&insecure=1#HY1").unwrap();
    let hy_gen = render_node_configs_with_nodes(&hy2, std::slice::from_ref(&hy2), &opts).unwrap();
    let hv: serde_json::Value = serde_json::from_str(hy_gen.xray_json.as_deref().unwrap()).unwrap();
    let acl = hv["acl"]["inline"].as_array().unwrap();
    assert!(acl.iter().any(|x| x == "reject(all, udp/3478)"));
    assert!(acl.iter().any(|x| x == "reject(suffix:stun.miwifi.com)"));
}

#[test]
fn parses_clash_json_xray_json_and_singbox_jsonc_subscriptions() {
    // 1. Clash JSON with proxy-groups containing "url": "http://..."
    let clash_json = r#"{
        "proxies": [
            { "name": "HK-JSON", "type": "vless", "server": "203.0.113.10", "port": 443, "uuid": "11111111-1111-1111-1111-111111111111", "tls": true, "servername": "hk.example.com" },
            { "name": "JP-JSON", "type": "hysteria2", "server": "203.0.113.11", "port": 8443, "password": "pw", "sni": "jp.example.com" }
        ],
        "proxy-groups": [
            { "name": "Auto", "type": "url-test", "url": "http://www.gstatic.com/generate_204", "proxies": ["HK-JSON", "JP-JSON"] }
        ]
    }"#;
    let (clash_nodes, clash_skipped) = parse_subscription_with_report(clash_json).unwrap();
    assert_eq!(clash_nodes.len(), 2);
    assert_eq!(clash_nodes[0].name, "HK-JSON");
    assert_eq!(clash_nodes[1].name, "JP-JSON");
    assert!(clash_skipped.is_empty());

    // 2. Sing-box JSONC with leading comment, trailing commas, string server_port, and Hysteria2 server_ports omitting server_port
    let sb_jsonc = r#"// Generated sing-box subscription
    {
        /* outbound list */
        "outbounds": [
            {
                "type": "urltest",
                "tag": "auto",
                "url": "http://www.gstatic.com/generate_204",
                "outbounds": ["SB-HY2-Mport", "SB-StrPort"],
            },
            {
                "type": "hysteria2",
                "tag": "SB-HY2-Mport",
                "server": "hy2.example.com",
                "server_ports": ["20000:40000"],
                "password": "secret",
                "tls": { "enabled": true, "server_name": "hy2.example.com" },
            },
            {
                "type": "trojan",
                "tag": "SB-StrPort",
                "server": "tr.example.com",
                "server_port": "443",
                "password": "tpw",
                "tls": { "enabled": true, "server_name": "tr.example.com" },
            },
        ],
    }"#;
    let (sb_nodes, sb_skipped) = parse_subscription_with_report(sb_jsonc).unwrap();
    assert_eq!(sb_nodes.len(), 2);
    assert_eq!(sb_nodes[0].name, "SB-HY2-Mport");
    assert_eq!(sb_nodes[0].port, 20000);
    assert_eq!(sb_nodes[1].name, "SB-StrPort");
    assert_eq!(sb_nodes[1].port, 443);
    assert!(sb_skipped.is_empty());

    // 3. Xray / V2Ray JSON array of configs (v2rayN / Hiddify style)
    let xray_array = r#"[
        {
            "remarks": "Xray-VLESS-01",
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "203.0.113.20",
                            "port": 443,
                            "users": [{ "id": "22222222-2222-2222-2222-222222222222", "flow": "xtls-rprx-vision", "encryption": "none" }]
                        }]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": { "serverName": "www.microsoft.com", "publicKey": "PBK123", "shortId": "aa11", "fingerprint": "chrome" }
                    }
                },
                { "tag": "direct", "protocol": "freedom" }
            ]
        },
        {
            "remarks": "Xray-SS-02",
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "shadowsocks",
                    "settings": {
                        "servers": [{ "address": "203.0.113.21", "port": 8388, "method": "aes-256-gcm", "password": "sspw" }]
                    }
                }
            ]
        }
    ]"#;
    let (xray_nodes, xray_skipped) = parse_subscription_with_report(xray_array).unwrap();
    assert_eq!(xray_nodes.len(), 2);
    assert_eq!(xray_nodes[0].name, "Xray-VLESS-01");
    assert_eq!(xray_nodes[1].name, "Xray-SS-02");
    assert!(xray_skipped.is_empty());
}

#[test]
fn subscription_errors_never_report_json_url_fields_as_protocols() {
    let json_with_url = r#"{
        "proxy-groups": [
            { "name": "Auto", "type": "url-test", "url": "http://www.gstatic.com/generate_204" }
        ]
    }"#;
    let err = parse_subscription_with_report(json_with_url).unwrap_err().to_string();
    assert!(!err.contains("\"url\""), "unexpected scheme leak in error: {err}");
    assert!(!err.contains("http"), "unexpected http scheme leak in error: {err}");

    let api_err = r#"{ "code": 401, "message": "token expired", "url": "http://panel.example.com" }"#;
    let err2 = parse_subscription_with_report(api_err).unwrap_err().to_string();
    assert!(err2.contains("token expired"), "expected api message in error: {err2}");
    assert!(!err2.contains("\"url\""), "unexpected scheme leak in error: {err2}");

    let html = "<!DOCTYPE html><html><head><title>Just a moment</title></head><body>Check</body></html>";
    let err3 = parse_subscription_with_report(html).unwrap_err().to_string();
    assert!(err3.contains("网页"), "expected webpage hint in error: {err3}");
}

#[test]
fn parses_clash_verge_yaml_with_duplicate_keys_zero_indent_and_ports_only_hy2() {
    // Go yaml.v3 (Clash Verge / Mihomo) accepts duplicate keys in other sections,
    // zero-indent `- ` sequence items under `proxies:`, and Hysteria2 `ports` without `port`.
    let clash_verge_yaml = r#"
port: 7890
dns:
  enable: true
  enable: true
proxies:
- { "name": "HK-ZeroIndent", "type": "vless", "server": "203.0.113.50", "port": 443, "uuid": "11111111-1111-1111-1111-111111111111", "tls": true, "servername": "hk.example.com" }
- name: "JP-HY2-PortsOnly"
  type: hysteria2
  server: 203.0.113.51
  ports: 20000-40000
  password: secret
  sni: jp.example.com
proxy-groups:
- { "name": "Auto", "type": "url-test", "url": "http://www.gstatic.com/generate_204", "proxies": ["HK-ZeroIndent", "JP-HY2-PortsOnly"] }
"#;
    let (nodes, skipped) = parse_subscription_with_report(clash_verge_yaml).unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].name, "HK-ZeroIndent");
    assert_eq!(nodes[1].name, "JP-HY2-PortsOnly");
    assert_eq!(nodes[1].port, 20000);
    assert!(skipped.is_empty());

    let groups = extract_clash_proxy_groups(clash_verge_yaml);
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].name, "Auto");
}





