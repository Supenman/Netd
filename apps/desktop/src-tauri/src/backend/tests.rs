use super::*;

fn apply_fixture(store: &mut ProfileStore, body: &str) -> (usize, usize, Vec<String>) {
    let source = store.subscriptions[0].clone();
    let (nodes, skipped) = parse_subscription_with_report(body).unwrap();
    let update = SubscriptionRefresh {
        source,
        nodes,
        skipped,
        rules: Some(body.to_owned()),
        traffic: None,
    };
    apply_subscription_refresh(store, update).unwrap()
}

#[test]
fn refresh_prunes_removed_nodes_repairs_dangling_active_id_and_respects_route_flag() {
    let mut store = ProfileStore::default();
    store
        .upsert_subscription_meta("Airport", "https://example.com/sub", None)
        .unwrap();
    store.subscriptions[0].import_route_groups = false;
    let initial_yaml = "\
proxies:
  - {name: Old-Active, type: ss, server: old.example.com, port: 443, cipher: aes-256-gcm, password: pw}
  - {name: Keep-Node, type: ss, server: keep.example.com, port: 443, cipher: aes-256-gcm, password: pw}
";
    let (cnt, _, _) = apply_fixture(&mut store, initial_yaml);
    assert_eq!(cnt, 2);
    let old_id = store
        .nodes
        .iter()
        .find(|n| n.name == "Old-Active")
        .unwrap()
        .id
        .clone();
    store.active_id = Some(old_id.clone());

    // Subscription update removes Old-Active, adds New-Node, and includes a Clash proxy-group.
    let updated_yaml = "\
proxies:
  - {name: Keep-Node, type: ss, server: keep.example.com, port: 443, cipher: aes-256-gcm, password: pw}
  - {name: New-Node, type: ss, server: new.example.com, port: 443, cipher: aes-256-gcm, password: pw}
proxy-groups:
  - {name: Streaming, type: url-test, proxies: [Keep-Node, New-Node]}
rules:
  - DOMAIN-SUFFIX,netflix.com,Streaming
";
    let (cnt2, grps_disabled, _) = apply_fixture(&mut store, updated_yaml);
    assert_eq!(cnt2, 2);
    assert_eq!(grps_disabled, 0);
    assert!(!store.nodes.iter().any(|n| n.id == old_id));
    assert!(store.active_id.as_deref().is_some_and(|id| id != old_id && store.nodes.iter().any(|n| n.id == id)));

    store.subscriptions[0].import_route_groups = true;
    let (_, grps_enabled, _) = apply_fixture(&mut store, updated_yaml);
    assert_eq!(grps_enabled, 1);
    assert!(store.routing.route_groups.iter().any(|g| g.name == "Streaming"));
}

#[test]
fn remove_subscription_removes_owned_nodes_and_repairs_active() {
    let mut store = ProfileStore::default();
    let sub = store
        .upsert_subscription_meta("Airport", "https://example.com/sub", None)
        .unwrap();
    let mut n1 = netd_profiles::parse_node_uri("trojan://p1@203.0.113.10:443#N1").unwrap();
    n1.source_id = Some(sub.id.clone());
    let n2 = netd_profiles::parse_node_uri("trojan://p2@203.0.113.11:443#Manual").unwrap();
    let n1_id = n1.id.clone();
    let n2_id = n2.id.clone();
    store.nodes = vec![n1, n2];
    store.active_id = Some(n1_id.clone());

    let removed = store.remove_subscription_and_nodes(&sub.id);
    assert_eq!(removed, 1);
    assert!(store.subscriptions.is_empty());
    assert_eq!(store.nodes.len(), 1);
    assert_eq!(store.nodes[0].id, n2_id);
    assert_eq!(store.active_id.as_deref(), Some(n2_id.as_str()));
}

#[test]
fn single_instance_lock_authenticates_wake_rejects_wrong_token_and_recovers_stale() {
    let dir = std::env::temp_dir().join(format!(
        "netd-si-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    fs::create_dir_all(&dir).unwrap();
    let lock_path = dir.join("instance.lock");

    // 1. Stale lock pointing to an unused port recovers instead of exiting.
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    fs::write(&lock_path, format!("{dead_port} deadtoken\n")).unwrap();

    let handle = try_acquire_single_instance_at(lock_path.clone()).expect("must recover stale lock");
    let port = handle.listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    spawn_single_instance_listener(handle, tx);

    // 2. Unauthenticated / wrong-token probe does NOT wake window.
    {
        let mut bad = TcpStream::connect(("127.0.0.1", port)).unwrap();
        bad.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        bad.write_all(b"SHOW wrongtoken\n").unwrap();
        bad.flush().unwrap();
        let mut reply = [0u8; 16];
        let n = bad.read(&mut reply).unwrap_or(0);
        assert_eq!(n, 0);
    }
    assert!(rx.recv_timeout(Duration::from_millis(80)).is_err());

    // 3. Real second instance authenticates via lock file and wakes the first instance.
    assert!(try_acquire_single_instance_at(lock_path.clone()).is_none());
    assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), TrayAction::ShowWindow);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redact_support_text_strips_secrets_and_uuids() {
    let raw = r#"{"password":"p1","token": "tok1"} socks5://bob:pw2@1.2.3.4:1080 obfs-password=s3cr3t (11111111-2222-3333-4444-555555555555)"#;
    let out = redact_support_text(raw);
    assert!(!out.contains("p1"));
    assert!(!out.contains("tok1"));
    assert!(!out.contains("pw2"));
    assert!(!out.contains("s3cr3t"));
    assert!(!out.contains("11111111-2222-3333-4444-555555555555"));
    assert!(out.contains("socks5://[REDACTED]@1.2.3.4:1080"));
    assert!(out.contains("([REDACTED-UUID])"));
}

#[test]
fn failover_selector_prefers_non_cooled_down_peers_and_falls_back_when_all_cooled_down() {
    let now = std::time::Instant::now();
    let cooldown = Duration::from_secs(600);
    let results = vec![
        PingResult { id: "active".to_owned(), latency_ms: Some(10) },
        PingResult { id: "peer-dead".to_owned(), latency_ms: None },
        PingResult { id: "peer-cooled".to_owned(), latency_ms: Some(25) },
        PingResult { id: "peer-fresh".to_owned(), latency_ms: Some(60) },
    ];
    let mut cooldowns = std::collections::HashMap::new();
    cooldowns.insert("peer-cooled".to_owned(), now - Duration::from_secs(60));

    // Picks fastest peer NOT in cooldown even if cooled peer has lower latency.
    let picked = select_failover_peer(&results, "active", &cooldowns, now, cooldown).unwrap();
    assert_eq!(picked.id, "peer-fresh");

    // When all reachable peers are in cooldown, falls back to fastest reachable peer overall.
    cooldowns.insert("peer-fresh".to_owned(), now - Duration::from_secs(30));
    let fallback = select_failover_peer(&results, "active", &cooldowns, now, cooldown).unwrap();
    assert_eq!(fallback.id, "peer-cooled");
}

#[test]
fn auto_fastest_reload_respects_30ms_hysteresis() {
    let results = vec![
        PingResult { id: "a".to_owned(), latency_ms: Some(70) },
        PingResult { id: "b".to_owned(), latency_ms: Some(50) },
    ];
    assert!(should_reload_auto_fastest(None, &results));
    // Difference is 70 - 50 = 20ms <= 30ms -> do not churn active config.
    assert!(!should_reload_auto_fastest(Some(&("a".to_owned(), 55)), &results));
    // Difference exceeds 30ms -> reload.
    let bigger_gap = vec![
        PingResult { id: "a".to_owned(), latency_ms: Some(90) },
        PingResult { id: "b".to_owned(), latency_ms: Some(50) },
    ];
    assert!(should_reload_auto_fastest(Some(&("a".to_owned(), 55)), &bigger_gap));
}

#[test]
fn refresh_prunes_dangling_dialer_proxy_references() {
    let mut store = ProfileStore::default();
    store
        .upsert_subscription_meta("Sub", "https://example.com/sub", None)
        .unwrap();
    let initial_yaml = "\
proxies:
  - {name: Relay-Sub, type: ss, server: r.example.com, port: 443, cipher: aes-256-gcm, password: pw}
";
    apply_fixture(&mut store, initial_yaml);
    let mut manual_exit =
        netd_profiles::parse_node_uri("trojan://pw@e.example.com:443#ManualExit").unwrap();
    manual_exit.dialer_proxy_id = Some("Relay-Sub".to_owned());
    store.nodes.push(manual_exit);

    let updated_yaml = "\
proxies:
  - {name: Other-Sub, type: ss, server: o.example.com, port: 443, cipher: aes-256-gcm, password: pw}
";
    apply_fixture(&mut store, updated_yaml);
    let surviving_exit = store.nodes.iter().find(|n| n.name == "ManualExit").unwrap();
    assert_eq!(surviving_exit.dialer_proxy_id, None);
}

#[test]
fn sanitize_dns_for_support_strips_userinfo_query_and_custom_paths() {
    assert_eq!(sanitize_dns_for_support(None), None);
    assert_eq!(sanitize_dns_for_support(Some(" 1.1.1.1 ")), Some("1.1.1.1".to_owned()));
    assert_eq!(
        sanitize_dns_for_support(Some("https://1.1.1.1/dns-query")),
        Some("https://1.1.1.1/dns-query".to_owned())
    );
    assert_eq!(
        sanitize_dns_for_support(Some("https://bob:pw@dns.nextdns.io/a1b2c3/laptop?token=secret")),
        Some("https://[REDACTED]@dns.nextdns.io/[REDACTED]".to_owned())
    );
    assert_eq!(
        sanitize_dns_for_support(Some("quic://dns.example.com/profile-secret-123")),
        Some("quic://dns.example.com/[REDACTED]".to_owned())
    );
}
