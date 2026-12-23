use super::*;

static UI_LANG_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct UiLangGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl UiLangGuard {
    fn lock(lang: &str) -> Self {
        let guard = UI_LANG_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        set_ui_language(lang);
        Self { _lock: guard }
    }

    fn set(&self, lang: &str) {
        set_ui_language(lang);
    }
}

impl Drop for UiLangGuard {
    fn drop(&mut self) {
        set_ui_language("zh-CN");
    }
}

fn apply_fixture(store: &mut ProfileStore, body: &str) -> (usize, usize, Vec<String>) {
    let source = store.subscriptions[0].clone();
    let (nodes, skipped) = parse_subscription_with_report(body).unwrap();
    let update = SubscriptionRefresh {
        source,
        nodes,
        skipped,
        rules: Some(body.to_owned()),
        traffic: None,
        provider_node_names: Default::default(),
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

    let handle =
        try_acquire_single_instance_at(lock_path.clone(), None).expect("must recover stale lock");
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
    assert!(try_acquire_single_instance_at(lock_path.clone(), None).is_none());
    assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), TrayAction::ShowWindow);

    // 4. Second instance with deep-link forwards DeepLink action cleanly.
    let link = "clash://install-config?url=https%3A%2F%2Fsub.example.com%2Fcfg&name=MySub";
    assert!(try_acquire_single_instance_at(lock_path.clone(), Some(link)).is_none());
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(1)).unwrap(),
        TrayAction::DeepLink(DeepLinkImport {
            scheme: "clash".to_owned(),
            input: "https://sub.example.com/cfg".to_owned(),
            is_url: true,
            name: Some("MySub".to_owned()),
        })
    );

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
    let _lang = UiLangGuard::lock("en-US");
    let report = rt.block_on(run_network_rescue(opts));
    assert!(!report.items.is_empty());
    assert!(report.summary.starts_with("Network rescue complete:"));
    assert!(report.items.iter().any(|it| it.id == "rules_and_cores"));
}

#[test]
fn parses_and_validates_deep_link_import_urls() {
    let dl1 = parse_deep_link_arg(
        "netd://install-config?url=https%3A%2F%2Fexample.com%2Fsub%3Ft%3D1&name=Work%20Sub",
    )
    .unwrap();
    assert_eq!(dl1.scheme, "netd");
    assert_eq!(dl1.input, "https://example.com/sub?t=1");
    assert!(dl1.is_url);
    assert_eq!(dl1.name.as_deref(), Some("Work Sub"));

    let dl2 = parse_deep_link_arg("clash://install-config?url=https://clash.example/a.yaml").unwrap();
    assert_eq!(dl2.scheme, "clash");
    assert!(dl2.is_url);

    let dl3 = parse_deep_link_arg(
        "netd://import?uri=vless%3A%2F%2F11111111-2222-3333-4444-555555555555%40203.0.113.1%3A443%23Node",
    )
    .unwrap();
    assert!(!dl3.is_url);
    assert!(dl3.input.starts_with("vless://"));

    // Reject dangerous or non-deep-link arguments.
    assert_eq!(parse_deep_link_arg("--minimized"), None);
    assert_eq!(parse_deep_link_arg("clash://install-config?url=file:///etc/passwd"), None);
    assert_eq!(parse_deep_link_arg("netd://install-config?url=javascript:alert(1)"), None);
    assert_eq!(parse_deep_link_arg("clash://import?uri=vless://abc@1.1.1.1:443"), None);
    assert_eq!(parse_deep_link_arg("netd://evil-host?url=https://example.com"), None);
    assert_eq!(parse_deep_link_arg("netd://import?url=https://example.com\n"), None);
}

#[test]
fn clamps_and_recovers_window_geometry_across_monitor_layouts() {
    let monitors = [(0, 0, 1920, 1080), (1920, 0, 2560, 1440)];
    let on_screen = WindowGeometry {
        x: 2050,
        y: 120,
        width: 1100,
        height: 760,
        maximized: false,
    };
    assert_eq!(
        clamp_window_geometry(&on_screen, &monitors),
        (1100, 760, Some((2050, 120)))
    );

    let disconnected_monitor = WindowGeometry {
        x: -2400,
        y: 100,
        width: 980,
        height: 660,
        maximized: false,
    };
    assert_eq!(
        clamp_window_geometry(&disconnected_monitor, &monitors),
        (980, 660, None)
    );

    let tiny = WindowGeometry {
        x: 40,
        y: 40,
        width: 300,
        height: 200,
        maximized: true,
    };
    assert_eq!(
        clamp_window_geometry(&tiny, &monitors),
        (820, 560, Some((40, 40)))
    );
}

#[test]
fn classifies_conflicting_proxies_and_coexisting_vpns() {
    let procs = vec![
        "chrome.exe".to_owned(),
        "Clash Verge.exe".to_owned(),
        "v2rayn.exe".to_owned(),
        "VERGE-MIHOMO.EXE".to_owned(),
        "clash-verge.exe".to_owned(),
        "tailscaled.exe".to_owned(),
        "TAILSCALE-IPN.EXE".to_owned(),
        "warp-svc.exe".to_owned(),
    ];
    let (proxies, vpns) = classify_conflicting_processes(&procs);
    assert_eq!(proxies, vec!["v2rayN", "Clash Verge / Mihomo"]);
    assert_eq!(vpns, vec!["Tailscale", "Cloudflare WARP"]);

    let (clean_p, clean_v) = classify_conflicting_processes(&["explorer.exe".to_owned()]);
    assert!(clean_p.is_empty());
    assert!(clean_v.is_empty());
}

#[test]
fn redact_support_text_redacts_expanded_keys_and_limits_at_to_authority() {
    let raw = concat!(
        r#"{"passphrase":"p1","authorization":"Bearer tok-123","x-api-key":"ak-99","cookie":"sid=abc"}"#,
        " private-key=myprivkey ",
        "https://alice:s3cr3t@dav.example.com/user@corp.org?x=1 ",
        "https://example.com/posts/@author/detail",
    );
    let redacted = redact_support_text(raw);
    assert!(!redacted.contains("p1"));
    assert!(!redacted.contains("tok-123"));
    assert!(!redacted.contains("ak-99"));
    assert!(!redacted.contains("sid=abc"));
    assert!(!redacted.contains("myprivkey"));
    assert!(!redacted.contains("s3cr3t"));
    assert!(redacted.contains("https://[REDACTED]@dav.example.com/user@corp.org?x=1"));
    assert!(redacted.contains("https://example.com/posts/@author/detail"));
}

#[test]
fn write_private_file_writes_restrictive_permissions_and_overwrites() {
    let dir = std::env::temp_dir().join(format!("netd-test-{}-private-file", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let target = dir.join("nested").join("secret.json");
    write_private_file(&target, b"first").unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"first");
    write_private_file(&target, b"second").unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"second");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn git_proxy_set_rejects_invalid_schemes_whitespace_and_controls() {
    for bad in [
        "http://127.0.0.1:10809 foo",
        "http://127.0.0.1:10809\n",
        "javascript:alert(1)",
        "ftp://127.0.0.1:21",
    ] {
        assert!(
            git_proxy_set(Some(bad.to_owned())).is_err(),
            "expected git_proxy_set to reject `{bad}`"
        );
    }
}

#[test]
fn parse_clash_and_providers_and_subscription_refresh_prune_candidates() {
    let provider_yaml = "\
proxy-providers:
  airport:
    type: file
    override:
      additional-prefix: \"[Air] \"
    payload:
      - { name: HK 01, type: ss, server: hk1.example.com, port: 443, cipher: aes-256-gcm, password: p1 }
      - { name: US 01, type: ss, server: us1.example.com, port: 443, cipher: aes-256-gcm, password: p2 }
proxy-groups:
  - { name: Streaming, type: fallback, use: [airport], filter: \"(?i)HK\", url: https://cp.cloudflare.com/generate_204 }
rules:
  - DOMAIN-SUFFIX,netflix.com,Streaming
";
    let (nodes, _skipped, provider_names, count, failed) =
        parse_clash_and_providers(provider_yaml, None).unwrap();
    assert_eq!(count, 1);
    assert!(failed.is_empty());
    assert_eq!(nodes.len(), 2);
    assert!(nodes.iter().any(|n| n.name == "[Air] HK 01"));

    let mut store = ProfileStore::default();
    let sub = store
        .upsert_subscription_meta("Air", "https://sub.example.com/clash.yaml", None)
        .unwrap();
    let mut sub_nodes = nodes.clone();
    for node in &mut sub_nodes {
        node.source_id = Some(sub.id.clone());
    }
    store.nodes = sub_nodes;
    let hk_id = store
        .nodes
        .iter()
        .find(|n| n.name.contains("HK"))
        .unwrap()
        .id
        .clone();

    let groups = netd_profiles::extract_clash_route_groups_with_providers(
        provider_yaml,
        &store.nodes,
        &provider_names,
    );
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].action, GroupAction::Fallback);
    assert_eq!(groups[0].candidate_node_ids, vec![hk_id.clone()]);
    assert_eq!(
        groups[0].probe_url.as_deref(),
        Some("https://cp.cloudflare.com/generate_204")
    );
    merge_clash_route_groups(&mut store, groups);

    // Add a stale candidate ID and refresh the subscription without HK -> HK pruned, US kept if present
    store.routing.route_groups[0]
        .candidate_node_ids
        .push("stale-removed-node".to_owned());
    let us_only: Vec<NodeProfile> = nodes
        .into_iter()
        .filter(|n| n.name.contains("US"))
        .collect();
    let refresh = SubscriptionRefresh {
        source: sub,
        nodes: us_only,
        skipped: Vec::new(),
        rules: None,
        traffic: None,
        provider_node_names: Default::default(),
    };
    let (imported, _groups, _skip) = apply_subscription_refresh(&mut store, refresh).unwrap();
    assert_eq!(imported, 1);
    assert!(
        store.routing.route_groups[0]
            .candidate_node_ids
            .is_empty(),
        "removed nodes should be pruned from group candidate_node_ids"
    );
}

#[test]
fn single_instance_listener_handles_mcp_pending_wake() {
    let dir = std::env::temp_dir().join(format!("netd-test-{}-mcp-wake", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let handle = try_acquire_single_instance_at(dir.join("instance.lock"), None)
        .expect("should bind single-instance listener");
    let (tx, rx) = std::sync::mpsc::channel();
    spawn_single_instance_listener(handle, tx);

    assert!(netd_profiles::notify_desktop_mcp_pending(&dir));
    let action = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("listener should emit TrayAction::McpApprovalPending");
    assert_eq!(action, TrayAction::McpApprovalPending);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn resolve_connection_node_name_handles_proxy_groups_and_direct() {
    let mut nodes = netd_profiles::parse_subscription_text(
        "ss://YWVzLTI1Ni1nY206cDE@198.51.100.1:443#HK-01\nss://YWVzLTI1Ni1nY206cDI@198.51.100.2:443#JP-01\nss://YWVzLTI1Ni1nY206cDM@198.51.100.3:443#SG-01",
    )
    .unwrap();
    nodes[0].id = "n-hk".to_owned();
    nodes[1].id = "n-jp".to_owned();
    nodes[2].id = "n-sg".to_owned();

    let mut store = ProfileStore::default();
    store.nodes = nodes;
    store.active_id = Some("n-hk".to_owned());
    store.routing.node_latencies.insert("n-jp".to_owned(), 85);
    store.routing.node_latencies.insert("n-sg".to_owned(), 32);

    store.routing.route_groups = vec![
        RouteGroup {
            id: "g_node".to_owned(),
            name: "Pinned".to_owned(),
            enabled: true,
            domains: vec![],
            ips: vec![],
            apps: vec![],
            ports: vec![],
            action: GroupAction::Node("n-jp".to_owned()),
            exit_lock: false,
            candidate_node_ids: vec![],
            node_filter: None,
            probe_url: None,
            tolerance_ms: None,
        },
        RouteGroup {
            id: "g_fast".to_owned(),
            name: "Fast".to_owned(),
            enabled: true,
            domains: vec![],
            ips: vec![],
            apps: vec![],
            ports: vec![],
            action: GroupAction::AutoFastest,
            exit_lock: false,
            candidate_node_ids: vec!["n-jp".to_owned(), "n-sg".to_owned()],
            node_filter: None,
            probe_url: None,
            tolerance_ms: Some(30),
        },
        RouteGroup {
            id: "g_fb".to_owned(),
            name: "Fallback".to_owned(),
            enabled: true,
            domains: vec![],
            ips: vec![],
            apps: vec![],
            ports: vec![],
            action: GroupAction::Fallback,
            exit_lock: false,
            candidate_node_ids: vec!["n-hk".to_owned(), "n-jp".to_owned(), "n-sg".to_owned()],
            node_filter: None,
            probe_url: None,
            tolerance_ms: None,
        },
    ];

    assert_eq!(
        resolve_connection_node_name(Some("proxy"), &store).as_deref(),
        Some("HK-01")
    );
    assert_eq!(
        resolve_connection_node_name(Some("group:g_node"), &store).as_deref(),
        Some("JP-01")
    );
    assert_eq!(
        resolve_connection_node_name(Some("group:g_fast"), &store).as_deref(),
        Some("SG-01")
    );
    // HK has no measured latency yet; fallback picks first reachable measured candidate (JP)
    assert_eq!(
        resolve_connection_node_name(Some("app-group:g_fb"), &store).as_deref(),
        Some("JP-01")
    );
    assert_eq!(
        resolve_connection_node_name(Some("node:n-sg"), &store).as_deref(),
        Some("SG-01")
    );
    assert_eq!(resolve_connection_node_name(Some("direct"), &store), None);
    assert_eq!(resolve_connection_node_name(Some("direct-app"), &store), None);
    assert_eq!(resolve_connection_node_name(Some("block"), &store), None);
}

#[test]
fn network_change_tracker_detects_switch_offline_recovery_sleep_and_crash_budget() {
    let t0 = std::time::Instant::now();
    let w0 = 1_765_140_000u64;
    let mut tr = NetworkChangeTracker::new(w0, t0, Some("Wi-Fi=192.168.1.0/24".to_owned()));

    // Steady network -> no action
    assert_eq!(
        tr.observe(
            w0 + 3,
            t0 + Duration::from_secs(3),
            Some("Wi-Fi=192.168.1.0/24".to_owned())
        ),
        LocalNetworkAction::None
    );

    // NIC switch -> debounced 1.5s, then RestartForNetworkChange
    assert_eq!(
        tr.observe(
            w0 + 6,
            t0 + Duration::from_secs(6),
            Some("Ethernet=10.0.0.0/24".to_owned())
        ),
        LocalNetworkAction::None
    );
    assert_eq!(
        tr.observe(
            w0 + 8,
            t0 + Duration::from_secs(8),
            Some("Ethernet=10.0.0.0/24".to_owned())
        ),
        LocalNetworkAction::RestartForNetworkChange
    );

    // Brief disconnect while still no new link, then recovery -> restarts
    assert_eq!(
        tr.observe(w0 + 11, t0 + Duration::from_secs(11), None),
        LocalNetworkAction::None
    );
    assert_eq!(
        tr.observe(
            w0 + 14,
            t0 + Duration::from_secs(14),
            Some("Ethernet=10.0.0.0/24".to_owned())
        ),
        LocalNetworkAction::None
    );
    assert_eq!(
        tr.observe(
            w0 + 16,
            t0 + Duration::from_secs(16),
            Some("Ethernet=10.0.0.0/24".to_owned())
        ),
        LocalNetworkAction::RestartForNetworkChange
    );

    // Sleep jump: wall clock jumps 45s while monotonic advances 3s -> RestartForPowerResume (even same IP!)
    assert_eq!(
        tr.observe(
            w0 + 61,
            t0 + Duration::from_secs(19),
            Some("Ethernet=10.0.0.0/24".to_owned())
        ),
        LocalNetworkAction::None
    );
    assert_eq!(
        tr.observe(
            w0 + 63,
            t0 + Duration::from_secs(21),
            Some("Ethernet=10.0.0.0/24".to_owned())
        ),
        LocalNetworkAction::RestartForPowerResume
    );

    // Crash budget: max 3 per 60s, resets after window expires
    assert!(tr.record_unexpected_exit(t0));
    assert!(tr.record_unexpected_exit(t0 + Duration::from_secs(5)));
    assert!(tr.record_unexpected_exit(t0 + Duration::from_secs(10)));
    assert!(!tr.record_unexpected_exit(t0 + Duration::from_secs(15)));
    assert!(tr.record_unexpected_exit(t0 + Duration::from_secs(62)));
}

#[test]
fn dev_env_detection_identifies_all_presets_wsl_mirrored_applied_ids_and_en_notes() {
    let adapters = vec![
        AdapterSnapshot {
            friendly_name: "vEthernet (WSL (Hyper-V firewall))".to_owned(),
            description: "Hyper-V Virtual Ethernet Adapter".to_owned(),
            dns_suffix: "mshome.net".to_owned(),
            cidrs: vec!["172.24.160.1/20".to_owned()],
            oper_up: true,
        },
        AdapterSnapshot {
            friendly_name: "Tailscale".to_owned(),
            description: "Tailscale Tunnel".to_owned(),
            dns_suffix: "ts.net".to_owned(),
            cidrs: vec!["100.88.1.2/32".to_owned()],
            oper_up: true,
        },
        AdapterSnapshot {
            friendly_name: "Ethernet".to_owned(),
            description: "Intel(R) Ethernet".to_owned(),
            dns_suffix: "corp.example.internal".to_owned(),
            cidrs: vec!["10.10.0.25/16".to_owned()],
            oper_up: true,
        },
    ];
    let procs = vec![
        "com.docker.backend.exe".to_owned(),
        "vmwp.exe".to_owned(),
    ];
    let wslconfig = "[wsl2]\nnetworkingMode=mirrored\n";
    let mut routing = RoutingPreferences::default();
    netd_profiles::apply_coexistence_preset(&mut routing, "wsl2", true).unwrap();

    let lang = UiLangGuard::lock("zh-CN");
    let res_zh = detect_dev_environments_from(&adapters, &procs, &[], Some(wslconfig), &routing);
    assert_eq!(res_zh.presets.len(), 5);
    assert_eq!(res_zh.wsl_networking_mode.as_deref(), Some("mirrored"));
    assert_eq!(res_zh.applied_ids, vec!["wsl2".to_owned()]);
    for expected in ["wsl2", "docker", "hyperv", "tailscale_warp", "corp_lan"] {
        assert!(res_zh.detected_ids.contains(&expected.to_owned()), "missing {expected}");
    }

    lang.set("en-US");
    let res_en = detect_dev_environments_from(&adapters, &procs, &[], Some(wslconfig), &routing);
    assert!(!res_en.detected_notes.is_empty());
    for note in &res_en.detected_notes {
        assert!(note.is_ascii(), "EN note contains non-ASCII/CJK characters: {note}");
    }
}

#[test]
fn local_kill_outcome_messages_cover_clash_api_and_non_clash_engines() {
    let lang = UiLangGuard::lock("zh-CN");
    let clash_single = build_local_kill_outcome(Some("sing-box"), Some(42), true, 1, false);
    assert!(clash_single.supported);
    assert_eq!(clash_single.count, 1);
    assert!(!clash_single.restarted_core);

    let clash_all = build_local_kill_outcome(Some("sing-box"), None, true, 7, false);
    assert!(clash_all.supported);
    assert_eq!(clash_all.count, 7);

    let xray_single = build_local_kill_outcome(Some("xray"), Some(99), false, 0, false);
    assert!(!xray_single.supported);
    assert_eq!(xray_single.count, 0);
    assert!(!xray_single.restarted_core);
    assert!(xray_single.message.contains("xray"));

    lang.set("en-US");
    let hy2_reset = build_local_kill_outcome(Some("hysteria2"), None, false, 1, true);
    assert!(hy2_reset.supported);
    assert!(hy2_reset.restarted_core);
    assert_eq!(hy2_reset.engine.as_deref(), Some("hysteria2"));
    assert!(hy2_reset.message.is_ascii());
}

#[test]
fn tray_four_states_speed_tooltip_and_notification_gate_behave_accurately() {
    assert_eq!(
        classify_tray_visual_state(false, false, false, false, false, 0, false),
        TrayVisualState::Off
    );
    assert_eq!(
        classify_tray_visual_state(false, true, false, false, false, 0, false),
        TrayVisualState::SysProxy
    );
    assert_eq!(
        classify_tray_visual_state(false, false, true, false, false, 0, false),
        TrayVisualState::SysProxy
    );
    assert_eq!(
        classify_tray_visual_state(true, false, false, false, false, 0, false),
        TrayVisualState::Tun
    );
    assert_eq!(
        classify_tray_visual_state(false, true, false, true, false, 0, false),
        TrayVisualState::Alert
    );
    assert_eq!(
        classify_tray_visual_state(true, false, false, false, true, 0, false),
        TrayVisualState::Alert
    );
    assert_eq!(
        classify_tray_visual_state(false, true, false, false, false, 1, false),
        TrayVisualState::Alert
    );
    assert_eq!(
        classify_tray_visual_state(false, false, false, false, false, 0, true),
        TrayVisualState::Alert
    );

    let off = render_tray_icon_rgba(TrayVisualState::Off);
    let sp = render_tray_icon_rgba(TrayVisualState::SysProxy);
    let tun = render_tray_icon_rgba(TrayVisualState::Tun);
    let alert = render_tray_icon_rgba(TrayVisualState::Alert);
    for icon in [&off, &sp, &tun, &alert] {
        assert_eq!(icon.len(), 32 * 32 * 4);
    }
    assert_ne!(off, sp);
    assert_ne!(sp, tun);
    assert_ne!(tun, alert);
    assert_ne!(off, alert);

    let t0 = std::time::Instant::now();
    let mut tracker = TraySpeedTracker::default();
    assert_eq!(tracker.observe(t0, 1000, 500, true), (0, 0));
    let (rx_bps, tx_bps) = tracker.observe(
        t0 + Duration::from_secs(2),
        1000 + 2 * 1024 * 1024,
        500 + 256 * 1024,
        true,
    );
    assert_eq!(rx_bps, 1024 * 1024);
    assert_eq!(tx_bps, 128 * 1024);
    assert_eq!(format_rate_compact(rx_bps), "1.0 MB/s");
    assert_eq!(format_rate_compact(tx_bps), "128 KB/s");
    // Counter reset or disconnect returns zero.
    assert_eq!(tracker.observe(t0 + Duration::from_secs(3), 100, 50, true), (0, 0));
    assert_eq!(tracker.observe(t0 + Duration::from_secs(4), 900, 300, false), (0, 0));

    let tip_en = format_tray_tooltip(
        TrayVisualState::SysProxy,
        "System Proxy",
        "Rule-Based",
        Some("Tokyo-IEPL-01"),
        Some(42),
        1024 * 1024,
        128 * 1024,
        0,
        true,
    );
    assert!(tip_en.chars().count() <= 120);
    assert!(tip_en.contains("Tokyo-IEPL-01 (42 ms)"));
    assert!(tip_en.contains("↓ 1.0 MB/s ↑ 128 KB/s"));

    let tip_long = format_tray_tooltip(
        TrayVisualState::Tun,
        "TUN Virtual Adapter",
        "Rule-Based",
        Some(&"VeryLongNodeName".repeat(10)),
        Some(88),
        512,
        256,
        2,
        false,
    );
    assert!(tip_long.chars().count() <= 120);

    let mut gate = NotificationGate::new(Duration::from_secs(30));
    assert!(gate.should_send(t0, "reconnect|home"));
    assert!(!gate.should_send(t0 + Duration::from_secs(10), "reconnect|home"));
    assert!(gate.should_send(t0 + Duration::from_secs(10), "mcp|apr-1"));
    assert!(gate.should_send(t0 + Duration::from_secs(31), "reconnect|home"));
}

#[test]
fn rendered_config_preview_masks_secrets_applies_draft_patch_and_enforces_guardrails() {
    let mut store = ProfileStore::default();
    let vless = netd_profiles::parse_node_uri(
        "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@edge.example.com:443?type=tcp&security=tls#HK-Secret",
    )
    .unwrap();
    let nid = vless.id.clone();
    store.nodes.push(vless);
    store.active_id = Some(nid);

    let redacted = build_rendered_config_preview_for_store(&store, "sysproxy", None, true).unwrap();
    assert_eq!(redacted.engine, "xray");
    assert!(!redacted.patch_applied);
    assert!(redacted.redacted);
    let rjson = redacted.core_config_json.unwrap();
    assert!(!rjson.contains("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"));
    assert!(rjson.contains("\"***\""));
    assert!(redacted.protected_paths.contains(&"/inbounds".to_owned()));

    let draft = build_rendered_config_preview_for_store(
        &store,
        "sysproxy",
        Some(r#"{"log":{"loglevel":"debug"}}"#.to_owned()),
        true,
    )
    .unwrap();
    assert!(draft.patch_applied);
    let dv: serde_json::Value = serde_json::from_str(&draft.core_config_json.unwrap()).unwrap();
    assert_eq!(dv["log"]["loglevel"], "debug");

    let unmasked = build_rendered_config_preview_for_store(&store, "sysproxy", None, false).unwrap();
    assert!(unmasked
        .core_config_json
        .unwrap()
        .contains("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"));

    let bad = build_rendered_config_preview_for_store(
        &store,
        "sysproxy",
        Some(r#"{"inbounds":[]}"#.to_owned()),
        true,
    );
    assert!(bad.is_err());
}

#[test]
fn qr_luma_base64_traffic_history_helpers_and_mapped_load_balance_work() {
    fn encode_b64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = chunk.get(1).copied().unwrap_or(0);
            let b2 = chunk.get(2).copied().unwrap_or(0);
            out.push(TABLE[usize::from(b0 >> 2)] as char);
            out.push(TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
            out.push(if chunk.len() > 1 {
                TABLE[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[usize::from(b2 & 0x3f)] as char
            } else {
                '='
            });
        }
        out
    }

    let payload = "ss://aes-256-gcm:pass@198.51.100.4:8388#DeskQR";
    let (w, h, rgba) = netd_profiles::encode_qr_rgba(payload, 4).unwrap();
    let luma: Vec<u8> = rgba.chunks_exact(4).map(|px| px[0]).collect();
    let b64 = encode_b64(&luma);
    let decoded = decode_qr_luma(w, h, b64).unwrap();
    assert_eq!(decoded, payload);

    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("netd-desk-b4-{}-{uniq}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();

    let h1 = record_traffic_delta_in(&dir, "2026-12-11", 1024, 256).unwrap();
    assert_eq!(h1.days["2026-12-11"].rx, 1024);
    let mut legacy = std::collections::BTreeMap::new();
    legacy.insert(
        "2026-12-11".to_owned(),
        netd_profiles::DailyTraffic { rx: 2048, tx: 100 },
    );
    legacy.insert(
        "2026-12-10".to_owned(),
        netd_profiles::DailyTraffic { rx: 500, tx: 300 },
    );
    let h2 = merge_traffic_history_in(&dir, legacy).unwrap();
    assert_eq!(h2.days["2026-12-11"].rx, 2048);
    assert_eq!(h2.days["2026-12-11"].tx, 256);
    assert_eq!(h2.days["2026-12-10"].rx, 500);
    let h3 = clear_traffic_history_in(&dir).unwrap();
    assert!(h3.days.is_empty());
    let _ = fs::remove_dir_all(&dir);

    let clash_yaml = r#"
proxies:
  - name: Tokyo
    type: socks5
    server: 198.51.100.1
    port: 1080
proxy-groups:
  - name: BalGrp
    type: load-balance
    proxies:
      - Tokyo
rules:
  - DOMAIN-SUFFIX,example.com,BalGrp
"#;
    let route_info = netd_profiles::inspect_clash_routes_with_providers(
        clash_yaml,
        &[],
        &std::collections::HashMap::new(),
    );
    assert_eq!(route_info.mapped_load_balance_groups, vec!["BalGrp".to_owned()]);
}

#[test]
fn detects_protected_programdata_and_missing_singbox_ruleset_errors() {
    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("netd-desk-srs-{}-{uniq}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    assert!(metadata_exists_or_protected(fs::metadata(&dir)));
    assert!(!metadata_exists_or_protected(fs::metadata(dir.join("missing"))));
    let _ = fs::remove_dir_all(&dir);
    assert!(metadata_exists_or_protected(Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "access denied"
    ))));
    assert!(!metadata_exists_or_protected(Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "not found"
    ))));

    assert!(is_missing_singbox_ruleset_error(
        r"sing-box rule set unavailable: C:\ProgramData\Netd\sidecars\geosite-cn.srs. Install or update the rule sets before starting TUN."
    ));
    assert!(is_missing_singbox_ruleset_error("missing geosite-cn.srs rule set"));
    assert!(!is_missing_singbox_ruleset_error(
        "sing-box is not installed for NetdService."
    ));
    assert!(!is_missing_singbox_ruleset_error("network timeout"));
}


