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

#[test]
fn sha256_file_and_sum_parser_handle_formats_and_bom() {
    let dir = std::env::temp_dir().join(format!(
        "netd-sha-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("geoip.dat");
    fs::write(&sample, b"abc").unwrap();

    // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert_eq!(sha256_file(&sample).unwrap(), expected);

    // Single-line bare hash
    assert_eq!(parse_sha256sum_for(&format!("{expected}\n"), "geoip.dat").as_deref(), Some(expected));
    // BOM + asterisk binary flag + multi-line
    let multi = format!(
        "\u{feff}0000000000000000000000000000000000000000000000000000000000000000  other.dat\n\
         {expected} *./geoip.dat\n"
    );
    assert_eq!(parse_sha256sum_for(&multi, "geoip.dat").as_deref(), Some(expected));
    // Unmatched filename in multi-line returns None
    assert_eq!(parse_sha256sum_for(&multi, "geosite.dat"), None);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn windows_netstat_and_tasklist_parsers_extract_owner() {
    let netstat = "\
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    127.0.0.1:1080         0.0.0.0:0              LISTENING       4120
  TCP    127.0.0.1:10808        0.0.0.0:0              LISTENING       9528
  TCP    127.0.0.1:10809        127.0.0.1:52114        ESTABLISHED     9528
  TCP    [::1]:10809            [::]:0                 LISTENING       3312
";
    assert_eq!(parse_windows_netstat_pid(netstat, 10808), Some(9528));
    assert_eq!(parse_windows_netstat_pid(netstat, 10809), Some(3312));
    assert_eq!(parse_windows_netstat_pid(netstat, 1080), Some(4120));
    assert_eq!(parse_windows_netstat_pid(netstat, 80), None);

    assert_eq!(
        parse_tasklist_csv_name("\"v2rayN.exe\",\"9528\",\"Console\",\"1\",\"42,100 K\"\r\n"),
        Some("v2rayN.exe".to_owned())
    );
    assert_eq!(
        parse_tasklist_csv_name("INFO: No tasks are running which match the specified criteria.\r\n"),
        None
    );
    assert_eq!(parse_tasklist_csv_name("   \r\n"), None);
}

#[test]
fn crash_notice_ack_preserves_log_and_retriggers_on_new_crash() {
    let dir = std::env::temp_dir().join(format!(
        "netd-crash-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    fs::create_dir_all(&dir).unwrap();
    assert_eq!(pending_crash_notice_in(&dir), None);

    let crash_path = dir.join("crash.log");
    fs::write(
        &crash_path,
        "[1700000123] thread=main panic at src/main.rs:10: token=supersecretboom\nstack\n---\n",
    )
    .unwrap();
    let notice = pending_crash_notice_in(&dir).expect("expected crash notice");
    assert_eq!(notice.timestamp, Some(1700000123));
    assert!(notice.summary.contains("[REDACTED]"));
    assert!(!notice.summary.contains("supersecretboom"));

    dismiss_crash_notice_in(&dir).unwrap();
    assert_eq!(pending_crash_notice_in(&dir), None);
    assert!(crash_path.is_file(), "crash.log must stay intact for support bundle export");

    // Subsequent panic appends to crash.log -> stamp changes -> notice reappears.
    std::thread::sleep(std::time::Duration::from_millis(15));
    let mut f = fs::OpenOptions::new().append(true).open(&crash_path).unwrap();
    use std::io::Write as _;
    writeln!(f, "[1700000456] thread=worker panic at src/backend.rs:42: second panic\n---").unwrap();
    drop(f);
    let notice2 = pending_crash_notice_in(&dir).expect("new crash should re-trigger notice");
    assert_eq!(notice2.timestamp, Some(1700000456));
    assert!(notice2.summary.contains("second panic"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn network_rescue_options_default_enabled_and_report_localizes() {
    let opts: NetworkRescueOptions = serde_json::from_str("{}").unwrap();
    assert_eq!(opts, NetworkRescueOptions::default());
    assert!(opts.reset_wininet && opts.clear_env_proxies && opts.flush_dns && opts.recover_tun);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    set_ui_language("en-US");
    let report = rt.block_on(run_network_rescue(opts));
    assert!(!report.items.is_empty());
    assert!(report.summary.starts_with("Network rescue complete:"));
    assert!(report.items.iter().any(|it| it.id == "rules_and_cores"));
    set_ui_language("zh-CN");
}
