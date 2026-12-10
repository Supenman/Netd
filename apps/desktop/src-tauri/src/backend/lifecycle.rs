use super::*;

#[derive(Debug, Clone, serde::Serialize)]
pub struct SysProxyStatus {
    pub journal_active: bool,
    pub enabled: bool,
    pub server: Option<String>,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct EnvironmentStatus {
    pub wintun_ready: bool,
    pub xray_ready: bool,
    pub singbox_ready: bool,
    pub config_ready: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ShowWindow,
    ToggleTunnel,
    ModeBypassCn,
    ModeGlobal,
    SwitchFastest,
    Quit,
}

pub fn install_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let thread = std::thread::current();
        let thread_name = thread.name().unwrap_or("unnamed");
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_owned()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "<non-string panic payload>".to_owned()
        };
        let loc = info
            .location()
            .map_or_else(|| "<unknown>".to_owned(), |l| format!("{}:{}:{}", l.file(), l.line(), l.column()));
        let bt = std::backtrace::Backtrace::force_capture();
        let entry = format!("[{ts}] thread={thread_name} panic at {loc}: {payload}\n{bt}\n---\n");
        eprintln!("[{ts}] PANIC in thread={thread_name} at {loc}: {payload}");
        if let Ok(dir) = default_data_dir() {
            let _ = fs::create_dir_all(&dir);
            let crash_path = dir.join("crash.log");
            if let Ok(meta) = fs::metadata(&crash_path) {
                if meta.len() >= 256 * 1024 {
                    let backup = dir.join("crash.log.1");
                    let _ = fs::remove_file(&backup);
                    let _ = fs::rename(&crash_path, &backup);
                }
            }
            if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&crash_path) {
                let _ = file.write_all(entry.as_bytes());
            }
        }
        prev(info);
    }));
}

pub struct SingleInstanceHandle {
    pub listener: TcpListener,
    pub token: String,
    pub lock_path: PathBuf,
}

impl Drop for SingleInstanceHandle {
    fn drop(&mut self) {
        if let Ok(content) = fs::read_to_string(&self.lock_path) {
            if content.contains(&self.token) {
                let _ = fs::remove_file(&self.lock_path);
            }
        }
    }
}

fn generate_instance_token() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos()) as u64;
    let pid = u64::from(std::process::id());
    let mut h1 = std::collections::hash_map::RandomState::new().build_hasher();
    h1.write_u64(nanos);
    h1.write_u64(pid);
    let p1 = h1.finish();
    let mut h2 = std::collections::hash_map::RandomState::new().build_hasher();
    h2.write_u64(p1);
    h2.write_u64(nanos.wrapping_mul(6_364_136_223_846_793_005));
    let p2 = h2.finish();
    format!("{p1:016x}{p2:016x}")
}

fn parse_instance_lock(raw: &str) -> Option<(u16, String)> {
    let mut parts = raw.split_whitespace();
    let port: u16 = parts.next()?.parse().ok()?;
    let token = parts.next()?.trim();
    if port == 0 || token.is_empty() {
        return None;
    }
    Some((port, token.to_owned()))
}

pub fn try_acquire_single_instance_at(lock_path: PathBuf) -> Option<SingleInstanceHandle> {
    if let Ok(existing) = fs::read_to_string(&lock_path) {
        if let Some((port, token)) = parse_instance_lock(&existing) {
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(300)) {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
                if stream.write_all(format!("SHOW {token}\n").as_bytes()).is_ok()
                    && stream.flush().is_ok()
                {
                    let mut reply = [0u8; 16];
                    if let Ok(n) = stream.read(&mut reply) {
                        if n > 0 && reply[..n].starts_with(b"OK") {
                            return None;
                        }
                    }
                }
            }
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").ok()?;
    let port = listener.local_addr().ok()?.port();
    let token = generate_instance_token();
    if let Some(parent) = lock_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let payload = format!("{port} {token}\n");
    let tmp_path = lock_path.with_extension(format!("tmp.{}", std::process::id()));
    if fs::write(&tmp_path, payload.as_bytes()).is_ok() {
        #[cfg(unix)]
        let _ = fs::set_permissions(&tmp_path, PermissionsExt::from_mode(0o600));
        if fs::rename(&tmp_path, &lock_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            let _ = fs::write(&lock_path, payload.as_bytes());
        }
    } else {
        let _ = fs::write(&lock_path, payload.as_bytes());
    }
    #[cfg(unix)]
    let _ = fs::set_permissions(&lock_path, PermissionsExt::from_mode(0o600));

    Some(SingleInstanceHandle {
        listener,
        token,
        lock_path,
    })
}

pub fn try_acquire_single_instance() -> Option<SingleInstanceHandle> {
    let lock_path = default_data_dir().ok()?.join("instance.lock");
    try_acquire_single_instance_at(lock_path)
}

pub fn spawn_single_instance_listener(handle: SingleInstanceHandle, tx: mpsc::Sender<TrayAction>) {
    std::thread::spawn(move || {
        let expected = format!("SHOW {}", handle.token);
        for mut stream in handle.listener.incoming().flatten() {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
            let mut buf = [0u8; 128];
            if let Ok(n) = stream.read(&mut buf) {
                if std::str::from_utf8(&buf[..n]).is_ok_and(|t| t.trim() == expected) {
                    let _ = stream.write_all(b"OK\n");
                    let _ = stream.flush();
                    let _ = tx.send(TrayAction::ShowWindow);
                }
            }
        }
        drop(handle);
    });
}

pub fn spawn_background_subscription_updater(app: tauri::AppHandle) {
    std::thread::spawn(move || {
        let mut rt_opt: Option<tokio::runtime::Runtime> = None;
        loop {
            std::thread::sleep(Duration::from_secs(900));
            let Ok(path) = default_store_path() else { continue; };
            let Ok(store) = ProfileStore::load(&path) else { continue; };
            let hours = store.routing.sub_auto_update_hours;
            if hours == 0 || store.subscriptions.is_empty() {
                continue;
            }
            let before_active = store
                .active_id
                .as_deref()
                .and_then(|id| store.nodes.iter().find(|n| n.id == id).cloned());
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let interval = u64::from(hours) * 3600;
            let proxy = active_http_proxy();
            let mut any_updated = false;
            for sub in store.subscriptions.into_iter()
                .filter(|sub| now.saturating_sub(sub.last_updated_secs) >= interval)
            {
                if let Ok(update) = prepare_subscription_refresh(sub, proxy.as_deref()) {
                    if ProfileStore::edit(&path, |s| apply_subscription_refresh(s, update)).is_ok() {
                        any_updated = true;
                    }
                }
            }
            if !any_updated {
                continue;
            }
            let _ = app.emit("netd://sync", ());
            let Ok(fresh) = ProfileStore::load(&path) else { continue; };
            let after_active = fresh
                .active_id
                .as_deref()
                .and_then(|id| fresh.nodes.iter().find(|n| n.id == id).cloned());
            if before_active != after_active {
                if let Some(node) = after_active {
                    if rt_opt.is_none() {
                        rt_opt = tokio::runtime::Builder::new_current_thread().enable_all().build().ok();
                    }
                    if let Some(rt) = rt_opt.as_ref() {
                        let tun_active = rt
                            .block_on(fetch_diagnostics())
                            .is_ok_and(|d| d.phase == Phase::Active);
                        if tun_active || is_local_core_running() {
                            let _ = rt.block_on(switch_node_now(node.id, fresh.routing));
                            let _ = app.emit("netd://sync", ());
                            let _ = app.emit("netd://tray-sync", ());
                        }
                    }
                }
            }
        }
    });
}

const FAILOVER_PROBE_URL: &str = "https://www.gstatic.com/generate_204";
pub(crate) const FAILOVER_COOLDOWN: Duration = Duration::from_secs(600);

pub(crate) fn select_failover_peer<'a>(
    results: &'a [PingResult],
    active_id: &str,
    cooldowns: &std::collections::HashMap<String, std::time::Instant>,
    now: std::time::Instant,
    cooldown: Duration,
) -> Option<&'a PingResult> {
    results
        .iter()
        .filter(|r| r.id != active_id && r.latency_ms.is_some())
        .filter(|r| {
            cooldowns
                .get(&r.id)
                .is_none_or(|ts| now.duration_since(*ts) >= cooldown)
        })
        .min_by_key(|r| r.latency_ms.unwrap_or(u64::MAX))
        .or_else(|| {
            results
                .iter()
                .filter(|r| r.id != active_id && r.latency_ms.is_some())
                .min_by_key(|r| r.latency_ms.unwrap_or(u64::MAX))
        })
}

pub(crate) fn should_reload_auto_fastest(
    before_best: Option<&(String, u64)>,
    results: &[PingResult],
) -> bool {
    let Some(best) = results
        .iter()
        .filter(|r| r.latency_ms.is_some())
        .min_by_key(|r| r.latency_ms.unwrap_or(u64::MAX))
    else {
        return false;
    };
    let after_ms = best.latency_ms.unwrap_or(u64::MAX);
    match before_best {
        None => true,
        Some((prev_id, _)) if prev_id != &best.id => {
            let prev_new_ms = results
                .iter()
                .find(|r| &r.id == prev_id)
                .and_then(|r| r.latency_ms);
            prev_new_ms.map_or(true, |pms| pms > after_ms.saturating_add(30))
        }
        _ => false,
    }
}

/// Periodic background health-check & automatic failover loop.
/// When `routing.auto_failover` is enabled and proxy is active, probes the live
/// active proxy/TUN route (`generate_204`) on `failover_interval_secs` (default 300s).
/// On 2 consecutive failures, cools down the failed node, probes peers, and switches
/// to the fastest reachable non-cooled-down node; also reloads when an enabled
/// `AutoFastest` group's fastest node shifts by > 30ms.
pub fn spawn_background_auto_failover(app: tauri::AppHandle) {
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        let mut last_check = std::time::Instant::now()
            .checked_sub(Duration::from_secs(600))
            .unwrap_or_else(std::time::Instant::now);
        let mut failed_cooldowns: std::collections::HashMap<String, std::time::Instant> =
            std::collections::HashMap::new();
        loop {
            std::thread::sleep(Duration::from_secs(30));
            let Ok(path) = default_store_path() else {
                continue;
            };
            let Ok(store) = ProfileStore::load(&path) else {
                continue;
            };
            if !store.routing.auto_failover || store.nodes.len() < 2 {
                continue;
            }
            let interval_secs = u64::from(store.routing.failover_interval_secs.max(30));
            if last_check.elapsed() < Duration::from_secs(interval_secs) {
                continue;
            }
            let Some(active_id) = store.active_id.clone() else {
                continue;
            };
            if !store.nodes.iter().any(|n| n.id == active_id) {
                continue;
            }

            let tun_active = rt
                .block_on(fetch_diagnostics())
                .is_ok_and(|d| d.phase == Phase::Active);
            let local_active = is_local_core_running();
            if !tun_active && !local_active {
                continue;
            }
            last_check = std::time::Instant::now();

            let probe_live_route = || -> Option<u64> {
                if tun_active {
                    netd_profiles::probe_direct_http_latency_ms(FAILOVER_PROBE_URL)
                } else {
                    let proxy_url = format!("http://127.0.0.1:{}", local_core_ports().1);
                    netd_profiles::probe_proxy_http_latency_ms(
                        Some(&proxy_url),
                        FAILOVER_PROBE_URL,
                    )
                }
            };
            let mut active_ms = probe_live_route();
            if active_ms.is_none() {
                std::thread::sleep(Duration::from_secs(2));
                active_ms = probe_live_route();
            }

            let has_auto_group = store
                .routing
                .route_groups
                .iter()
                .any(|g| g.enabled && matches!(g.action, GroupAction::AutoFastest));

            if active_ms.is_some() && !has_auto_group {
                continue;
            }

            let before_best = if has_auto_group {
                store
                    .nodes
                    .iter()
                    .filter_map(|n| store.routing.node_latencies.get(&n.id).map(|ms| (n.id.clone(), *ms)))
                    .min_by_key(|(_, ms)| *ms)
            } else {
                None
            };

            let results = rt.block_on(ping_all(store.nodes.clone()));
            let Ok(fresh) = ProfileStore::load(&path) else {
                continue;
            };
            if fresh.active_id.as_deref() != Some(active_id.as_str()) || !fresh.routing.auto_failover {
                continue;
            }

            let now = std::time::Instant::now();
            failed_cooldowns.retain(|_, ts| now.duration_since(*ts) < FAILOVER_COOLDOWN);
            if active_ms.is_none() {
                failed_cooldowns.insert(active_id.clone(), now);
                if let Some(best) =
                    select_failover_peer(&results, &active_id, &failed_cooldowns, now, FAILOVER_COOLDOWN)
                {
                    let routing = fresh.routing.clone();
                    let _ = rt.block_on(switch_node_now(best.id.clone(), routing));
                    let _ = app.emit("netd://sync", ());
                    let _ = app.emit("netd://tray-sync", ());
                }
            } else if has_auto_group && should_reload_auto_fastest(before_best.as_ref(), &results) {
                let routing = fresh.routing.clone();
                let _ = rt.block_on(switch_node_now(active_id, routing));
                let _ = app.emit("netd://sync", ());
                let _ = app.emit("netd://tray-sync", ());
            }
        }
    });
}

#[cfg(windows)]
pub fn restore_sysproxy_if_active() {
    if let Ok(path) = default_journal_path() {
        if let Ok(mut journal) = SysProxyJournal::open(path) {
            if journal.is_active() {
                let mut backend = WindowsSysProxy::new();
                let _ = journal.restore(&mut backend);
            }
        }
    }
}

