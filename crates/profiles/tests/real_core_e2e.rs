use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use netd_profiles::http::{HttpRequestOptions, http_download_to_file};
use netd_profiles::{
    EngineKind, NodeKind, NodeProfile, RenderOptions, RouteMode, fetch_subscription_with_meta_proxy,
    render_node_configs_with_nodes,
};

fn read_until_http_header_end(stream: &mut TcpStream) -> Vec<u8> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 32 * 1024 {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    buf
}

static NEXT_PORT_OFFSET: AtomicUsize = AtomicUsize::new(0);

fn pick_adjacent_free_ports() -> (u16, u16) {
    // Stay strictly outside both Windows (49152..65535) and Linux (32768..60999)
    // OS ephemeral ranges so parallel `TcpListener::bind("127.0.0.1:0")` calls
    // cannot grab `p1 + 1` in the window before Xray starts listening.
    const BASE: usize = 24_100;
    const SPAN: usize = 7_798;
    let seed = (std::process::id() as usize * 37) % SPAN;
    let offset = NEXT_PORT_OFFSET.fetch_add(4, Ordering::Relaxed);
    for step in 0..(SPAN / 2) {
        let p1 = (BASE + ((seed + offset + step * 2) % SPAN)) as u16;
        if let Ok(l1) = TcpListener::bind(("127.0.0.1", p1))
            && let Ok(l2) = TcpListener::bind(("127.0.0.1", p1 + 1))
        {
            drop(l2);
            drop(l1);
            return (p1, p1 + 1);
        }
    }
    panic!("failed to allocate adjacent free ports in 24100..31900");
}

#[test]
fn http_client_streams_with_progress_and_enforces_https_only() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();

    let srv = thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let _req = read_until_http_header_end(&mut conn);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = conn.write_all(hdr.as_bytes());
            for part in payload.chunks(16 * 1024) {
                let _ = conn.write_all(part);
                let _ = conn.flush();
            }
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("payload.bin");
    let url = format!("http://{addr}/payload.bin");

    // 1. https_only must fail closed on plain http:// before connecting.
    let err = http_download_to_file(
        &url,
        &dest,
        &HttpRequestOptions {
            direct: true,
            https_only: true,
            ..HttpRequestOptions::default()
        },
        |_, _| {},
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert!(!dest.exists());

    // 2. HTTP download streams monotonically with progress and writes exact bytes.
    let mut progress_points = Vec::new();
    let stats = http_download_to_file(
        &url,
        &dest,
        &HttpRequestOptions {
            direct: true,
            https_only: false,
            timeout_ms: 8_000,
            max_bytes: Some(1024 * 1024),
            ..HttpRequestOptions::default()
        },
        |downloaded, _total| progress_points.push(downloaded),
    )
    .unwrap();

    srv.join().unwrap();
    assert_eq!(stats.status, 200);
    assert_eq!(stats.bytes as usize, expected.len());
    assert!(!progress_points.is_empty());
    assert_eq!(*progress_points.last().unwrap(), expected.len() as u64);
    assert!(progress_points.windows(2).all(|w| w[0] <= w[1]));
    assert_eq!(std::fs::read(&dest).unwrap(), expected);
}

#[test]
fn subscription_fetch_parses_real_http_headers_and_body() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@node1.example.net:443#Node-One\n\
                trojan://secretpw@node2.example.net:443#Node-Two\n";

    let srv = thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let _req = read_until_http_header_end(&mut conn);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nSubscription-Userinfo: upload=1024; download=2048; total=1048576; expire=1893456000\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = conn.write_all(resp.as_bytes());
            let _ = conn.flush();
        }
    });

    let url = format!("http://{addr}/sub.txt");
    let fetched = fetch_subscription_with_meta_proxy(&url, None).unwrap();
    srv.join().unwrap();

    let traffic = fetched.traffic.expect("expected parsed subscription-userinfo");
    assert_eq!(traffic.upload, 1024);
    assert_eq!(traffic.download, 2048);
    assert_eq!(traffic.total, 1_048_576);
    assert_eq!(traffic.expire, Some(1_893_456_000));
    let nodes = netd_profiles::parse_subscription_text(&fetched.body).unwrap();
    assert_eq!(nodes.len(), 2);
}

#[test]
fn rendered_configs_target_custom_ports_and_blackhole_rules() {
    let node = NodeProfile {
        id: "n-e2e".to_owned(),
        name: "Local-Upstream".to_owned(),
        host: "127.0.0.1".to_owned(),
        port: 19001,
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::Socks5 {
            username: None,
            password: None,
            tls: false,
            sni: None,
            allow_insecure: false,
        },
    };
    let opts = RenderOptions {
        route_mode: RouteMode::Global,
        serve_local_proxy: true,
        sidecar_socks_port: 19010,
        sidecar_http_port: Some(19011),
        block_domains: vec!["full:blocked.netd.test".to_owned()],
        exit_lock: true,
        auto_bypass_lan: false,
        ..RenderOptions::default()
    };
    let rendered = render_node_configs_with_nodes(&node, std::slice::from_ref(&node), &opts).unwrap();
    assert_eq!(rendered.engine, EngineKind::Xray);
    let xray_val: serde_json::Value = serde_json::from_str(rendered.xray_json.as_deref().unwrap()).unwrap();
    let inbounds = xray_val["inbounds"].as_array().unwrap();
    assert!(inbounds.iter().any(|i| i["protocol"] == "socks" && i["port"] == 19010));
    assert!(inbounds.iter().any(|i| i["protocol"] == "http" && i["port"] == 19011));
    let rules = xray_val["routing"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| {
        r["outboundTag"] == "block"
            && r["domain"]
                .as_array()
                .is_some_and(|d| d.iter().any(|x| x == "full:blocked.netd.test"))
    }));
}

fn spawn_local_socks5_upstream(hits: Arc<AtomicUsize>, stop: Arc<AtomicBool>) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut client, _)) => {
                    let hits = hits.clone();
                    thread::spawn(move || {
                        let _ = client.set_nonblocking(false);
                        let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = client.set_write_timeout(Some(Duration::from_secs(5)));
                        // Greeting: VER NMETHODS [METHODS...]
                        let mut greet = [0u8; 2];
                        if client.read_exact(&mut greet).is_err() || greet[0] != 0x05 {
                            return;
                        }
                        let mut methods = vec![0u8; greet[1] as usize];
                        if client.read_exact(&mut methods).is_err() {
                            return;
                        }
                        if client.write_all(&[0x05, 0x00]).is_err() {
                            return;
                        }

                        // CONNECT request: VER CMD RSV ATYP
                        let mut hdr = [0u8; 4];
                        if client.read_exact(&mut hdr).is_err() || hdr[1] != 0x01 {
                            let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                            return;
                        }
                        let target = match hdr[3] {
                            0x01 => {
                                let mut ip = [0u8; 4];
                                let mut port_be = [0u8; 2];
                                if client.read_exact(&mut ip).is_err() || client.read_exact(&mut port_be).is_err() {
                                    return;
                                }
                                format!("{}:{}", Ipv4Addr::from(ip), u16::from_be_bytes(port_be))
                            }
                            0x03 => {
                                let mut len = [0u8; 1];
                                if client.read_exact(&mut len).is_err() {
                                    return;
                                }
                                let mut dom = vec![0u8; len[0] as usize];
                                let mut port_be = [0u8; 2];
                                if client.read_exact(&mut dom).is_err() || client.read_exact(&mut port_be).is_err() {
                                    return;
                                }
                                format!("{}:{}", String::from_utf8_lossy(&dom), u16::from_be_bytes(port_be))
                            }
                            _ => {
                                let _ = client.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                                return;
                            }
                        };

                        hits.fetch_add(1, Ordering::SeqCst);
                        let Ok(mut upstream) = TcpStream::connect(&target) else {
                            let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                            return;
                        };
                        let _ = upstream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = upstream.set_write_timeout(Some(Duration::from_secs(5)));
                        if client
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .is_err()
                        {
                            return;
                        }

                        if let (Ok(mut c_read), Ok(mut u_write)) = (client.try_clone(), upstream.try_clone()) {
                            let t = thread::spawn(move || {
                                let _ = std::io::copy(&mut c_read, &mut u_write);
                                let _ = u_write.shutdown(std::net::Shutdown::Write);
                            });
                            let _ = std::io::copy(&mut upstream, &mut client);
                            let _ = client.shutdown(std::net::Shutdown::Write);
                            let _ = t.join();
                        }
                    });
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(20)),
                Err(_) => break,
            }
        }
    });
    (addr, handle)
}

#[test]
fn real_xray_binary_routes_traffic_and_blocks_blackhole_domains() {
    let Ok(xray_bin) = std::env::var("NETD_E2E_XRAY") else {
        eprintln!("Skipping real_xray_binary_routes_traffic_and_blocks_blackhole_domains (NETD_E2E_XRAY unset)");
        return;
    };

    // 1. Start local HTTP echo server.
    let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_stop = Arc::new(AtomicBool::new(false));
    let echo_stop_srv = echo_stop.clone();
    echo_listener.set_nonblocking(true).unwrap();
    let echo_handle = thread::spawn(move || {
        while !echo_stop_srv.load(Ordering::Relaxed) {
            match echo_listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_nonblocking(false);
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = read_until_http_header_end(&mut conn);
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nNETD_ECHO_PASS";
                    let _ = conn.write_all(resp.as_bytes());
                    let _ = conn.flush();
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(20)),
                Err(_) => break,
            }
        }
    });

    // 2. Start local SOCKS5 upstream server.
    let socks_hits = Arc::new(AtomicUsize::new(0));
    let socks_stop = Arc::new(AtomicBool::new(false));
    let (socks_addr, socks_handle) = spawn_local_socks5_upstream(socks_hits.clone(), socks_stop.clone());

    // 3. Render real Netd Xray config targeting our local SOCKS5 upstream.
    let (local_socks_port, local_http_port) = pick_adjacent_free_ports();
    let node = NodeProfile {
        id: "e2e-upstream".to_owned(),
        name: "E2E-Upstream".to_owned(),
        host: socks_addr.ip().to_string(),
        port: socks_addr.port(),
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::Socks5 {
            username: None,
            password: None,
            tls: false,
            sni: None,
            allow_insecure: false,
        },
    };
    let opts = RenderOptions {
        route_mode: RouteMode::Global,
        serve_local_proxy: true,
        sidecar_socks_port: local_socks_port,
        sidecar_http_port: Some(local_http_port),
        proxy_ips: vec!["127.0.0.1/32".to_owned()],
        block_domains: vec!["full:blocked.netd.test".to_owned()],
        auto_bypass_lan: false,
        exit_lock: true,
        ..RenderOptions::default()
    };
    let rendered = render_node_configs_with_nodes(&node, std::slice::from_ref(&node), &opts).unwrap();
    assert_eq!(rendered.engine, EngineKind::Xray);

    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("xray-e2e.json");
    std::fs::write(&cfg_path, rendered.xray_json.unwrap()).unwrap();

    // 4. Launch real xray binary wrapped in RAII Drop guard.
    struct XrayChild(std::process::Child);
    impl XrayChild {
        fn stop_and_read_stderr(&mut self) -> String {
            let _ = self.0.kill();
            let _ = self.0.wait();
            let mut err = String::new();
            if let Some(mut pipe) = self.0.stderr.take() {
                let _ = pipe.read_to_string(&mut err);
            }
            err
        }
    }
    impl Drop for XrayChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let child = std::process::Command::new(&xray_bin)
        .args(["run", "-c", &cfg_path.to_string_lossy()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to launch NETD_E2E_XRAY binary");
    let mut guard = XrayChild(child);

    // 5. Wait for HTTP inbound readiness (up to 5s).
    let http_addr: SocketAddr = format!("127.0.0.1:{local_http_port}").parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(Some(exit)) = guard.0.try_wait() {
            let stderr = guard.stop_and_read_stderr();
            panic!("xray exited prematurely with {exit}; stderr: {stderr}");
        }
        if TcpStream::connect_timeout(&http_addr, Duration::from_millis(120)).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if !ready {
        let stderr = guard.stop_and_read_stderr();
        panic!("xray local HTTP inbound :{local_http_port} never became ready; stderr: {stderr}");
    }

    // 6. Allowed HTTP request routes through xray -> SOCKS5 upstream -> echo server.
    let mut allowed = TcpStream::connect(http_addr).unwrap();
    let _ = allowed.set_read_timeout(Some(Duration::from_secs(5)));
    let req = format!("GET http://{echo_addr}/check HTTP/1.1\r\nHost: {echo_addr}\r\nConnection: close\r\n\r\n");
    allowed.write_all(req.as_bytes()).unwrap();
    allowed.flush().unwrap();
    let mut resp_bytes = Vec::new();
    let _ = allowed.read_to_end(&mut resp_bytes);
    let resp_text = String::from_utf8_lossy(&resp_bytes);
    if !resp_text.contains("NETD_ECHO_PASS") {
        let stderr = guard.stop_and_read_stderr();
        panic!("unexpected response via xray: {resp_text}; stderr: {stderr}");
    }
    let hits_after_allowed = socks_hits.load(Ordering::SeqCst);
    assert!(hits_after_allowed >= 1, "expected SOCKS5 upstream hit >= 1");

    // 7. Blackholed domain must be blocked cleanly without reaching upstream SOCKS5.
    let mut blocked = TcpStream::connect(http_addr).unwrap();
    let _ = blocked.set_read_timeout(Some(Duration::from_secs(3)));
    let blk_req = "GET http://blocked.netd.test/ HTTP/1.1\r\nHost: blocked.netd.test\r\nConnection: close\r\n\r\n";
    let _ = blocked.write_all(blk_req.as_bytes());
    let _ = blocked.flush();
    let mut blk_bytes = Vec::new();
    let _ = blocked.read_to_end(&mut blk_bytes);
    let blk_text = String::from_utf8_lossy(&blk_bytes);
    assert!(!blk_text.contains("200 OK"), "blocked domain unexpectedly returned 200 OK: {blk_text}");
    assert_eq!(
        socks_hits.load(Ordering::SeqCst),
        hits_after_allowed,
        "blackholed domain leaked to upstream proxy"
    );

    drop(guard);
    echo_stop.store(true, Ordering::Relaxed);
    socks_stop.store(true, Ordering::Relaxed);
    let _ = echo_handle.join();
    let _ = socks_handle.join();
}

fn decode_chunked_for_e2e(mut input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let end = input.windows(2).position(|w| w == b"\r\n")?;
        let hex = std::str::from_utf8(&input[..end]).ok()?.split(';').next()?.trim();
        let size = usize::from_str_radix(hex, 16).ok()?;
        input = &input[end + 2..];
        if size == 0 {
            return Some(out);
        }
        if input.len() < size + 2 || &input[size..size + 2] != b"\r\n" {
            return None;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
}

#[test]
fn real_singbox_binary_routes_traffic_blocks_domains_and_serves_clash_api() {
    let Ok(sb_bin) = std::env::var("NETD_E2E_SINGBOX") else {
        eprintln!("Skipping real_singbox_binary_routes_traffic_blocks_domains_and_serves_clash_api (NETD_E2E_SINGBOX unset)");
        return;
    };

    // 1. Start local HTTP echo server.
    let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_stop = Arc::new(AtomicBool::new(false));
    let echo_stop_srv = echo_stop.clone();
    echo_listener.set_nonblocking(true).unwrap();
    let echo_handle = thread::spawn(move || {
        while !echo_stop_srv.load(Ordering::Relaxed) {
            match echo_listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_nonblocking(false);
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = read_until_http_header_end(&mut conn);
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\nNETD_SINGBOX_PASS";
                    let _ = conn.write_all(resp.as_bytes());
                    let _ = conn.flush();
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(20)),
                Err(_) => break,
            }
        }
    });

    // 2. Start local SOCKS5 upstream server.
    let socks_hits = Arc::new(AtomicUsize::new(0));
    let socks_stop = Arc::new(AtomicBool::new(false));
    let (socks_addr, socks_handle) = spawn_local_socks5_upstream(socks_hits.clone(), socks_stop.clone());

    // 3. Render real Netd sing-box v1.14+ config with Clash API + secret + blackhole rule.
    let (local_socks_port, local_http_port) = pick_adjacent_free_ports();
    let (clash_port, _) = pick_adjacent_free_ports();
    let clash_addr: SocketAddr = format!("127.0.0.1:{clash_port}").parse().unwrap();
    let clash_secret = "netd-e2e-clash-secret";
    let node = NodeProfile {
        id: "e2e-sb-upstream".to_owned(),
        name: "E2E-SB-Upstream".to_owned(),
        host: socks_addr.ip().to_string(),
        port: socks_addr.port(),
        source_id: None,
        dialer_proxy_id: None,
        kind: NodeKind::Socks5 {
            username: None,
            password: None,
            tls: false,
            sni: None,
            allow_insecure: false,
        },
    };
    let opts = RenderOptions {
        route_mode: RouteMode::Global,
        serve_local_proxy: true,
        sidecar_socks_port: local_socks_port,
        sidecar_http_port: Some(local_http_port),
        proxy_ips: vec!["127.0.0.1/32".to_owned()],
        block_domains: vec!["full:blocked.netd.test".to_owned()],
        auto_bypass_lan: false,
        exit_lock: true,
        singbox_clash_api: Some(clash_addr.to_string()),
        singbox_clash_secret: Some(clash_secret.to_owned()),
        ..RenderOptions::default()
    };
    let (sb_cfg, _) = netd_profiles::singbox::build_singbox_config_with_nodes(
        &node,
        std::slice::from_ref(&node),
        &opts,
        &[],
    )
    .expect("sing-box config should render cleanly");

    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("sing-box-e2e.json");
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&sb_cfg).unwrap()).unwrap();

    struct SbChild(std::process::Child);
    impl SbChild {
        fn stop_and_read_stderr(&mut self) -> String {
            let _ = self.0.kill();
            let _ = self.0.wait();
            let mut err = String::new();
            if let Some(mut pipe) = self.0.stderr.take() {
                let _ = pipe.read_to_string(&mut err);
            }
            err
        }
    }
    impl Drop for SbChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let child = std::process::Command::new(&sb_bin)
        .args(["run", "-c", &cfg_path.to_string_lossy()])
        .current_dir(dir.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to launch NETD_E2E_SINGBOX binary");
    let mut guard = SbChild(child);

    // 4. Wait for HTTP inbound & Clash API readiness (up to 6s).
    let http_addr: SocketAddr = format!("127.0.0.1:{local_http_port}").parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(Some(exit)) = guard.0.try_wait() {
            let stderr = guard.stop_and_read_stderr();
            panic!("sing-box exited prematurely with {exit}; stderr: {stderr}");
        }
        if TcpStream::connect_timeout(&http_addr, Duration::from_millis(120)).is_ok()
            && TcpStream::connect_timeout(&clash_addr, Duration::from_millis(120)).is_ok()
        {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if !ready {
        let stderr = guard.stop_and_read_stderr();
        panic!("sing-box HTTP/Clash API ports never became ready; stderr: {stderr}");
    }

    // 5. Allowed HTTP request routes through sing-box -> SOCKS5 upstream -> echo server.
    let mut allowed = TcpStream::connect(http_addr).unwrap();
    let _ = allowed.set_read_timeout(Some(Duration::from_secs(5)));
    let req = format!("GET http://{echo_addr}/check HTTP/1.1\r\nHost: {echo_addr}\r\nConnection: close\r\n\r\n");
    allowed.write_all(req.as_bytes()).unwrap();
    allowed.flush().unwrap();
    let mut resp_bytes = Vec::new();
    let _ = allowed.read_to_end(&mut resp_bytes);
    let resp_text = String::from_utf8_lossy(&resp_bytes);
    if !resp_text.contains("NETD_SINGBOX_PASS") {
        let stderr = guard.stop_and_read_stderr();
        panic!("unexpected response via sing-box: {resp_text}; stderr: {stderr}");
    }
    let hits_after_allowed = socks_hits.load(Ordering::SeqCst);
    assert!(hits_after_allowed >= 1, "expected SOCKS5 upstream hit >= 1 via sing-box");

    // 6. Blackholed domain must be rejected without reaching upstream SOCKS5.
    let mut blocked = TcpStream::connect(http_addr).unwrap();
    let _ = blocked.set_read_timeout(Some(Duration::from_secs(3)));
    let blk_req = "GET http://blocked.netd.test/ HTTP/1.1\r\nHost: blocked.netd.test\r\nConnection: close\r\n\r\n";
    let _ = blocked.write_all(blk_req.as_bytes());
    let _ = blocked.flush();
    let mut blk_bytes = Vec::new();
    let _ = blocked.read_to_end(&mut blk_bytes);
    let blk_text = String::from_utf8_lossy(&blk_bytes);
    assert!(!blk_text.contains("200 OK"), "blocked domain unexpectedly returned 200 OK via sing-box: {blk_text}");
    assert_eq!(
        socks_hits.load(Ordering::SeqCst),
        hits_after_allowed,
        "blackholed domain leaked to upstream proxy via sing-box"
    );

    // 7. Verify Clash API requires Bearer secret and returns parseable traffic totals.
    let mut unauth = TcpStream::connect(clash_addr).unwrap();
    let _ = unauth.set_read_timeout(Some(Duration::from_secs(3)));
    unauth
        .write_all(format!("GET /connections HTTP/1.1\r\nHost: {clash_addr}\r\nConnection: close\r\n\r\n").as_bytes())
        .unwrap();
    let mut unauth_raw = Vec::new();
    let _ = unauth.read_to_end(&mut unauth_raw);
    let unauth_str = String::from_utf8_lossy(&unauth_raw);
    assert!(
        unauth_str.starts_with("HTTP/1.1 401") || unauth_str.starts_with("HTTP/1.0 401"),
        "expected Clash API to reject unauthenticated request, got: {unauth_str}"
    );

    let mut api = TcpStream::connect(clash_addr).unwrap();
    let _ = api.set_read_timeout(Some(Duration::from_secs(3)));
    api.write_all(
        format!(
            "GET /connections HTTP/1.1\r\nHost: {clash_addr}\r\nAuthorization: Bearer {clash_secret}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let mut api_raw = Vec::new();
    let _ = api.read_to_end(&mut api_raw);
    let sep = api_raw.windows(4).position(|w| w == b"\r\n\r\n").expect("Clash API HTTP header separator");
    let hdrs = String::from_utf8_lossy(&api_raw[..sep]);
    assert!(hdrs.starts_with("HTTP/1.1 200") || hdrs.starts_with("HTTP/1.0 200"), "unexpected Clash API status: {hdrs}");
    let is_chunked = hdrs.to_ascii_lowercase().contains("transfer-encoding: chunked");
    let body_bytes = if is_chunked {
        decode_chunked_for_e2e(&api_raw[sep + 4..]).expect("valid chunked Clash API body")
    } else {
        api_raw[sep + 4..].to_vec()
    };
    let val: serde_json::Value = serde_json::from_slice(&body_bytes)
        .expect("Clash API /connections body must parse as JSON");
    let dl = val.get("downloadTotal").and_then(serde_json::Value::as_u64).unwrap_or(0);
    let ul = val.get("uploadTotal").and_then(serde_json::Value::as_u64).unwrap_or(0);
    assert!(dl > 0 && ul > 0, "expected non-zero sing-box Clash API traffic totals, got dl={dl} ul={ul}");

    drop(guard);
    echo_stop.store(true, Ordering::Relaxed);
    socks_stop.store(true, Ordering::Relaxed);
    let _ = echo_handle.join();
    let _ = socks_handle.join();
}

#[test]
fn webdav_http_put_and_get_roundtrip_with_basic_auth() {
    use netd_profiles::{WebDavConfig, webdav_download_json, webdav_upload_json};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stored_body = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let seen_put_auth = Arc::new(std::sync::Mutex::new(String::new()));
    let stored_srv = stored_body.clone();
    let auth_srv = seen_put_auth.clone();

    let server = thread::spawn(move || {
        let mut handled = 0usize;
        for _ in 0..8 {
            if handled >= 2 {
                break;
            }
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 2048];
            let mut zero_byte_probe = false;
            let hdr_end = loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 && raw.is_empty() {
                    zero_byte_probe = true;
                    break 0;
                }
                assert!(n > 0, "unexpected EOF reading WebDAV request headers");
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            if zero_byte_probe {
                continue;
            }
            let hdr_text = String::from_utf8_lossy(&raw[..hdr_end]).into_owned();
            let first_line = hdr_text.lines().next().unwrap_or("");
            let content_len = hdr_text
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            let mut body = raw[hdr_end..].to_vec();
            while body.len() < content_len {
                let n = stream.read(&mut buf).unwrap();
                assert!(n > 0, "unexpected EOF reading WebDAV request body");
                body.extend_from_slice(&buf[..n]);
            }
            body.truncate(content_len);

            if first_line.starts_with("PUT ") {
                let auth_val = hdr_text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("authorization")
                            .then(|| v.trim().to_owned())
                    })
                    .unwrap_or_default();
                *auth_srv.lock().unwrap() = auth_val;
                *stored_srv.lock().unwrap() = body;
                let _ = stream.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            } else if first_line.starts_with("GET ") {
                let data = stored_srv.lock().unwrap().clone();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    data.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&data);
            } else {
                panic!("unexpected HTTP method line: {first_line}");
            }
            let _ = stream.flush();
            handled += 1;
        }
        assert_eq!(handled, 2, "expected 2 WebDAV HTTP requests (PUT + GET)");
    });

    let cfg = WebDavConfig {
        url: format!("http://{addr}/dav/netd"),
        username: "alice".to_owned(),
        password: "secret-password".to_owned(),
        passphrase: String::new(),
    };
    let sample_json = r#"{"nodes":[{"id":"n1","name":"Node 1"}],"subscriptions":[]}"#;
    let uploaded_url = webdav_upload_json(&cfg, sample_json).unwrap();
    assert_eq!(
        uploaded_url,
        format!("http://{addr}/dav/netd/netd-profiles-backup.json")
    );
    // "alice:secret-password" in base64 is "YWxpY2U6c2VjcmV0LXBhc3N3b3Jk"
    assert_eq!(
        seen_put_auth.lock().unwrap().as_str(),
        "Basic YWxpY2U6c2VjcmV0LXBhc3N3b3Jk"
    );

    let downloaded = webdav_download_json(&cfg).unwrap();
    assert_eq!(downloaded, sample_json);

    server.join().unwrap();
}
