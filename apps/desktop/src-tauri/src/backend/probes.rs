use super::*;

fn pick_adjacent_free_ports() -> Option<u16> {
    for _ in 0..24 {
        let l1 = std::net::TcpListener::bind("127.0.0.1:0").ok()?;
        let p1 = l1.local_addr().ok()?.port();
        if p1 == 0 || p1 >= u16::MAX - 1 {
            continue;
        }
        if let Ok(l2) = std::net::TcpListener::bind(("127.0.0.1", p1 + 1)) {
            drop(l2);
            drop(l1);
            return Some(p1);
        }
    }
    None
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PingProgressEvent {
    pub id: String,
    pub latency_ms: Option<u64>,
    pub done: usize,
    pub total: usize,
}

enum EphemeralProxyError {
    DirectSocks5,
    MissingCore(String),
    Failed(String),
}

fn pct_encode_userinfo(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn direct_socks5_proxy_url(node: &NodeProfile) -> Option<String> {
    let NodeKind::Socks5 {
        username, password, ..
    } = &node.kind
    else {
        return None;
    };
    let host = if node.host.contains(':') && !node.host.starts_with('[') {
        format!("[{}]", node.host)
    } else {
        node.host.clone()
    };
    let auth = match (
        username.as_deref().filter(|s| !s.is_empty()),
        password.as_deref().filter(|s| !s.is_empty()),
    ) {
        (Some(u), Some(p)) => format!("{}:{}@", pct_encode_userinfo(u), pct_encode_userinfo(p)),
        (Some(u), None) => format!("{}@", pct_encode_userinfo(u)),
        _ => String::new(),
    };
    Some(format!("socks5h://{auth}{host}:{}", node.port))
}

/// Spawns an ephemeral localhost sidecar on free ports for a single node (never disrupting
/// the active proxy/TUN session), waits for the local HTTP inbound to become ready, runs
/// `f(&proxy_url)`, and tears the sidecar down cleanly via RAII + JobObject.
fn with_ephemeral_node_proxy_sync<T, F>(
    node: &NodeProfile,
    all_nodes: &[NodeProfile],
    f: F,
) -> Result<T, EphemeralProxyError>
where
    F: FnOnce(&str) -> T,
{
    struct ProbeChildGuard {
        child: std::process::Child,
        #[cfg(windows)]
        _job: Option<netd_sidecar::JobObject>,
        cfg_path: PathBuf,
    }

    impl Drop for ProbeChildGuard {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = fs::remove_file(&self.cfg_path);
        }
    }

    if matches!(node.kind, NodeKind::Masque { .. }) {
        return Err(EphemeralProxyError::Failed(
            bi(
                "该协议（MASQUE）暂不支持内核渲染",
                "MASQUE protocol is not supported for core rendering yet",
            )
            .to_owned(),
        ));
    }

    let socks_port = pick_adjacent_free_ports().ok_or_else(|| {
        EphemeralProxyError::Failed(
            bi("无法分配本地临时测速端口", "Failed to allocate temporary local probe ports")
                .to_owned(),
        )
    })?;
    let http_port = socks_port.saturating_add(1);
    let opts = RenderOptions {
        route_mode: RouteMode::Global,
        sidecar_socks_port: socks_port,
        serve_local_proxy: true,
        prefer_singbox_for_insecure: find_sidecar_exe("sing-box.exe").is_some(),
        ..RenderOptions::default()
    };
    let generated = render_node_configs_with_nodes(node, all_nodes, &opts)
        .map_err(|e| EphemeralProxyError::Failed(e.to_string()))?;
    if generated.engine == EngineKind::DirectSocks5 {
        return Err(EphemeralProxyError::DirectSocks5);
    }
    let cfg_json = generated.xray_json.ok_or_else(|| {
        EphemeralProxyError::Failed(
            bi("无法生成临时节点配置", "Failed to render temporary node config").to_owned(),
        )
    })?;
    let (exe_path, subcmd) = match generated.engine {
        EngineKind::Xray => (
            find_sidecar_exe("xray.exe").ok_or_else(|| {
                EphemeralProxyError::MissingCore(
                    bi("未找到 xray.exe 核心文件", "xray.exe sidecar binary not found").to_owned(),
                )
            })?,
            "run",
        ),
        EngineKind::Hysteria2 => (
            find_sidecar_exe("hysteria.exe")
                .or_else(|| find_sidecar_exe("hysteria-windows-amd64.exe"))
                .ok_or_else(|| {
                    EphemeralProxyError::MissingCore(
                        bi("未找到 hysteria 核心文件", "hysteria sidecar binary not found")
                            .to_owned(),
                    )
                })?,
            "client",
        ),
        EngineKind::SingBox => (
            find_sidecar_exe("sing-box.exe").ok_or_else(|| {
                EphemeralProxyError::MissingCore(
                    bi(
                        "该节点需先在「设置 → 维护」安装 sing-box 扩展核心",
                        "Install optional sing-box core in Settings -> Maintenance first",
                    )
                    .to_owned(),
                )
            })?,
            "run",
        ),
        EngineKind::DirectSocks5 => return Err(EphemeralProxyError::DirectSocks5),
    };

    let tmp_dir = private_user_work_dir("tmp");
    let _ = fs::create_dir_all(&tmp_dir);
    let cfg_path = tmp_dir.join(format!("probe-{}-{socks_port}.json", std::process::id()));
    write_private_file(&cfg_path, cfg_json.as_bytes())
        .map_err(|e| EphemeralProxyError::Failed(e.to_string()))?;

    let mut cmd = std::process::Command::new(&exe_path);
    cmd.args([subcmd, "-c", &cfg_path.to_string_lossy()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if generated.engine == EngineKind::SingBox {
        cmd.current_dir(&tmp_dir);
    } else if let Some(parent) = exe_path.parent() {
        cmd.current_dir(parent);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }

    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&cfg_path);
            return Err(EphemeralProxyError::Failed(e.to_string()));
        }
    };
    #[cfg(windows)]
    let job = {
        use std::os::windows::io::AsRawHandle;
        netd_sidecar::JobObject::new().ok().inspect(|j| {
            let _ = j.assign(child.as_raw_handle());
        })
    };
    let mut guard = ProbeChildGuard {
        child,
        #[cfg(windows)]
        _job: job,
        cfg_path,
    };

    // Wait briefly for the ephemeral HTTP inbound port to become ready.
    let deadline = std::time::Instant::now() + Duration::from_millis(2200);
    let mut ready = false;
    while std::time::Instant::now() < deadline {
        if guard.child.try_wait().ok().flatten().is_some() {
            break;
        }
        if std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], http_port)),
            Duration::from_millis(120),
        )
        .is_ok()
        {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    if !ready {
        return Err(EphemeralProxyError::Failed(
            bi("临时代理内核未能就绪", "Temporary probe sidecar did not become ready").to_owned(),
        ));
    }

    let proxy_url = format!("http://127.0.0.1:{http_port}");
    Ok(f(&proxy_url))
}

/// Measures true end-to-end HTTP 204 latency through the node proxy (validating credentials,
/// TLS/Reality handshakes, UDP/QUIC transport, and real internet reachability).
fn probe_node_real_latency_sync(node: &NodeProfile, all_nodes: &[NodeProfile]) -> Option<u64> {
    match with_ephemeral_node_proxy_sync(node, all_nodes, |proxy_url| {
        netd_profiles::probe_proxy_http_latency_ms(
            Some(proxy_url),
            "https://www.gstatic.com/generate_204",
        )
    }) {
        Ok(ms) => ms,
        Err(EphemeralProxyError::DirectSocks5) => {
            let proxy_url = direct_socks5_proxy_url(node)?;
            netd_profiles::probe_proxy_http_latency_ms(
                Some(&proxy_url),
                "https://www.gstatic.com/generate_204",
            )
        }
        Err(_) => None,
    }
}

pub async fn ping_all(nodes: Vec<NodeProfile>) -> Vec<PingResult> {
    ping_nodes_with_progress(nodes.clone(), nodes, |_| {}).await
}

pub async fn ping_nodes_with_progress<F>(
    targets: Vec<NodeProfile>,
    all_nodes: Vec<NodeProfile>,
    on_progress: F,
) -> Vec<PingResult>
where
    F: Fn(PingProgressEvent) + Send + Sync + 'static,
{
    let total = targets.len();
    if total == 0 {
        return Vec::new();
    }
    let all_ref = std::sync::Arc::new(all_nodes);
    let callback = std::sync::Arc::new(on_progress);
    let done_counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(6));

    let mut handles = Vec::with_capacity(total);
    for node in targets.iter().cloned() {
        let permit = sem.clone().acquire_owned().await;
        let all_nodes_ref = all_ref.clone();
        let cb = callback.clone();
        let counter = done_counter.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let id = node.id.clone();
            let ms = tokio::task::spawn_blocking(move || {
                probe_node_real_latency_sync(&node, &all_nodes_ref)
            })
            .await
            .ok()
            .flatten();
            let done = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            cb(PingProgressEvent {
                id: id.clone(),
                latency_ms: ms,
                done,
                total,
            });
            (id, ms)
        }));
    }

    let mut latency_map: std::collections::HashMap<String, Option<u64>> =
        std::collections::HashMap::with_capacity(total);
    for h in handles {
        if let Ok((id, ms)) = h.await {
            latency_map.insert(id, ms);
        }
    }

    let mut results: Vec<PingResult> = targets
        .iter()
        .map(|n| PingResult {
            id: n.id.clone(),
            latency_ms: latency_map.get(&n.id).copied().flatten(),
        })
        .collect();
    results.sort_by_key(|r| r.latency_ms.unwrap_or(u64::MAX));

    if let Ok(path) = default_store_path() {
        let _ = ProfileStore::edit(&path, |store| {
            for r in &results {
                set_node_latency(store, &r.id, r.latency_ms);
            }
            Ok(())
        });
    }
    results
}

fn set_node_latency(store: &mut ProfileStore, id: &str, latency: Option<u64>) {
    if let Some(ms) = latency.filter(|_| store.nodes.iter().any(|node| node.id == id)) {
        store.routing.node_latencies.insert(id.to_owned(), ms);
    } else {
        store.routing.node_latencies.remove(id);
    }
}

pub async fn ping_one(id: Option<String>, host: String, port: u16) -> Option<u64> {
    if let Some(ref node_id) = id
        && let Ok(store) = load_profiles()
        && let Some(node) = store.nodes.iter().find(|n| n.id == *node_id).cloned()
    {
        let all_nodes = store.nodes;
        let ms = tokio::task::spawn_blocking(move || {
            probe_node_real_latency_sync(&node, &all_nodes)
        })
        .await
        .ok()
        .flatten();
        if let Ok(path) = default_store_path() {
            let _ = ProfileStore::edit(&path, |store| {
                set_node_latency(store, node_id, ms);
                Ok(())
            });
        }
        return ms;
    }
    let ms = tcp_ping_ms(&host, port, Duration::from_secs(3)).await.ok();
    if let Some(ref node_id) = id {
        if let Ok(path) = default_store_path() {
            let _ = ProfileStore::edit(&path, |store| {
                set_node_latency(store, node_id, ms);
                Ok(())
            });
        }
    }
    ms
}

/// Runs a real end-to-end download speed test (up to 5 MiB / 6s) against a single node
/// using an isolated ephemeral sidecar so the active connection is never interrupted.
pub fn speed_test_node_sync(id: String) -> Result<SpeedTestResult, String> {
    let store = load_profiles()?;
    let node = store
        .nodes
        .iter()
        .find(|n| n.id == id)
        .cloned()
        .ok_or_else(|| bi("找不到该节点", "Node not found").to_owned())?;
    match with_ephemeral_node_proxy_sync(&node, &store.nodes, |proxy_url| {
        netd_profiles::measure_node_speed_with_proxy(Some(proxy_url))
    }) {
        Ok(res) => Ok(res),
        Err(EphemeralProxyError::DirectSocks5) => {
            let proxy_url = direct_socks5_proxy_url(&node).ok_or_else(|| {
                bi("无法构造 SOCKS5 代理地址", "Invalid SOCKS5 proxy address").to_owned()
            })?;
            Ok(netd_profiles::measure_node_speed_with_proxy(Some(&proxy_url)))
        }
        Err(EphemeralProxyError::MissingCore(msg)) | Err(EphemeralProxyError::Failed(msg)) => {
            Ok(SpeedTestResult {
                ok: false,
                mbps: 0.0,
                bytes: 0,
                elapsed_ms: 0,
                error: Some(msg),
            })
        }
    }
}

pub fn rule_shadows_sync() -> Result<Vec<netd_profiles::RuleShadowWarning>, String> {
    let store = load_profiles()?;
    Ok(netd_profiles::detect_rule_shadows(
        &store.routing,
        &store.nodes,
    ))
}

pub fn probe_group_latency_sync(group_id: String) -> Option<u64> {
    let proxy = active_http_proxy();
    let custom_url = load_profiles()
        .ok()
        .and_then(|store| {
            store
                .routing
                .route_groups
                .into_iter()
                .find(|g| g.id == group_id)
                .and_then(|g| g.probe_url)
        })
        .map(|u| u.trim().to_owned())
        .filter(|u| !u.is_empty() && (u.starts_with("http://") || u.starts_with("https://")));
    let url = custom_url
        .as_deref()
        .unwrap_or_else(|| netd_profiles::group_probe_url(&group_id));
    netd_profiles::probe_proxy_http_latency_ms(proxy.as_deref(), url)
}

pub fn probe_exit_sync() -> ExitProbeResult {
    let mut res = if is_local_core_running() {
        let proxy = format!("http://127.0.0.1:{}", local_core_ports().1);
        netd_profiles::probe_exit_connectivity_with_proxy(Some(&proxy))
    } else {
        // When local core is not running (e.g. TUN mode or direct check), probe directly
        // so stale external WinINet proxy/PAC entries cannot hijack the TUN exit check.
        netd_profiles::probe_exit_connectivity()
    };
    if res.reachable
        && let Ok(store) = load_profiles()
        && store.routing.routing_mode != "global"
    {
        let hit = netd_profiles::test_route_target(
            "cloudflare.com",
            &store.routing,
            &store.nodes,
            store.active_id.as_deref(),
        );
        let active_name = store
            .active_id
            .as_deref()
            .and_then(|aid| store.nodes.iter().find(|n| n.id == aid))
            .map(|n| n.name.as_str());
        let diverted_by_group = hit.matched_by.starts_with("路由组")
            && hit.node_name.as_deref() != active_name;
        if diverted_by_group {
            let group_name = hit
                .matched_by
                .strip_prefix("路由组 · ")
                .unwrap_or(&hit.matched_by);
            let target_node = hit
                .node_name
                .as_deref()
                .unwrap_or(if hit.action == "direct" { "DIRECT" } else { "-" });
            res.route_override = Some(if ui_is_en() {
                format!("Routed by group \"{group_name}\" -> {target_node}")
            } else {
                format!("当前出口由路由组「{group_name}」分流至 {target_node}")
            });
        }
    }
    res
}

pub fn speed_test_sync() -> SpeedTestResult {
    let proxy = if is_local_core_running() {
        Some(format!("http://127.0.0.1:{}", local_core_ports().1))
    } else {
        None
    };
    netd_profiles::measure_download_speed_with_proxy(proxy.as_deref())
}

pub(crate) fn parse_wininet_http_proxy(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains('=') {
        let mut https_val: Option<&str> = None;
        let mut http_val: Option<&str> = None;
        for part in trimmed.split(';') {
            let p = part.trim();
            if let Some((scheme, addr)) = p.split_once('=') {
                let scheme_l = scheme.trim().to_ascii_lowercase();
                let addr_t = addr.trim();
                if addr_t.is_empty() {
                    continue;
                }
                if scheme_l == "https" {
                    https_val = Some(addr_t);
                } else if scheme_l == "http" {
                    http_val = Some(addr_t);
                }
            }
        }
        let chosen = https_val.or(http_val)?;
        return Some(if chosen.contains("://") {
            chosen.to_owned()
        } else {
            format!("http://{chosen}")
        });
    }
    Some(if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("http://{trimmed}")
    })
}

pub(crate) fn active_http_proxy() -> Option<String> {
    if is_local_core_running() {
        return Some(format!("http://127.0.0.1:{}", local_core_ports().1));
    }
    sysproxy_status().ok().and_then(|sp| {
        if sp.enabled {
            sp.server.as_deref().and_then(parse_wininet_http_proxy)
        } else {
            None
        }
    })
}
