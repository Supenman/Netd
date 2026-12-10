#![allow(dead_code)]
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::{Mutex, OnceLock, mpsc};
use std::time::Duration;

use tauri::Emitter;

use netd_profiles::{
    ClashProxyGroup, EngineKind, ExitProbeResult, GroupAction, McpApprovalTicket, McpAuditEntry,
    NodeKind, NodeProfile, PingResult, ProfileStore, RenderOptions, RouteGroup, RouteMode,
    RouteTestResult, RoutingPreferences, SpeedTestResult, SubscriptionTraffic, WebDavConfig,
    append_mcp_audit_in, decide_approval, default_data_dir, default_store_path,
    default_webdav_config_path, detect_rule_shadows, extract_clash_route_groups,
    fetch_subscription_with_meta_proxy, hidden_command, inspect_clash_routes,
    list_pending_approvals, normalize_mcp_policy, parse_subscription_with_report, ping_all_nodes,
    read_recent_mcp_audit_in, render_node_configs_with_nodes, tcp_ping_ms,
    test_route_target_with_app, validate_route_groups, webdav_download_json, webdav_upload_json,
};
use netd_protocol::{
    Command, ConnectionEntry, Diagnostics, LogEntry, Phase, Response,
};
#[cfg(windows)]
use netd_protocol::{PIPE_PATH, Request, request};
#[cfg(windows)]
use netd_sysproxy::{
    DEFAULT_BYPASS, ProxyState, SysProxyBackend, SysProxyJournal, WindowsSysProxy,
    default_journal_path,
};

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
const FAILOVER_COOLDOWN: Duration = Duration::from_secs(600);

fn select_failover_peer<'a>(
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

fn should_reload_auto_fastest(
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
                    netd_profiles::probe_proxy_http_latency_ms(
                        Some("http://127.0.0.1:10809"),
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

#[cfg(windows)]
pub async fn send_command(command: Command) -> Result<Response, String> {
    request(PIPE_PATH, &Request { command })
        .await
        .map_err(|e| format!("IPC 请求失败: {e}"))
}

#[cfg(windows)]
pub async fn fetch_diagnostics() -> Result<Diagnostics, String> {
    let mut diag = match send_command(Command::Diagnostics).await {
        Ok(Response::Diagnostics { diagnostics }) => diagnostics,
        Ok(Response::Ok { phase }) => Diagnostics {
            phase,
            uptime_secs: 0,
            bypass_routes: 0,
            pending_journal_changes: 0,
            last_error: None,
            strict_dns: false,
            exit_lock: false,
            sidecar_restarts: 0,
            engine: None,
            active_sessions: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            wintun_ready: false,
            xray_ready: false,
            config_ready: false,
        },
        Ok(Response::Error { message }) => return Err(message),
        Ok(_) => return Err("意外的响应类型".to_owned()),
        Err(err) => {
            if let Some((engine, uptime_secs, tx_bytes, rx_bytes)) = local_core_metrics() {
                let env = environment_status();
                return Ok(Diagnostics {
                    phase: Phase::Idle,
                    uptime_secs,
                    bypass_routes: 0,
                    pending_journal_changes: 0,
                    last_error: None,
                    strict_dns: false,
                    exit_lock: false,
                    sidecar_restarts: 0,
                    engine: Some(engine),
                    active_sessions: 0,
                    tx_bytes,
                    rx_bytes,
                    wintun_ready: env.wintun_ready,
                    xray_ready: true,
                    config_ready: env.config_ready,
                });
            }
            return Err(err);
        }
    };
    if diag.phase != Phase::Active {
        if let Some((engine, uptime_secs, tx_bytes, rx_bytes)) = local_core_metrics() {
            diag.engine = Some(engine);
            diag.uptime_secs = uptime_secs;
            diag.tx_bytes = tx_bytes;
            diag.rx_bytes = rx_bytes;
        }
    }
    Ok(diag)
}

pub async fn netd_start() -> Result<Phase, String> {
    match send_command(Command::Start).await? {
        Response::Ok { phase } => Ok(phase),
        Response::Diagnostics { diagnostics } => Ok(diagnostics.phase),
        Response::Error { message } => Err(message),
        _ => Err("启动响应异常".to_owned()),
    }
}

pub async fn netd_stop() -> Result<Phase, String> {
    match send_command(Command::Stop).await? {
        Response::Ok { phase } => Ok(phase),
        Response::Diagnostics { diagnostics } => Ok(diagnostics.phase),
        Response::Error { message } => Err(message),
        _ => Err("停止响应异常".to_owned()),
    }
}

pub async fn netd_recover() -> Result<Phase, String> {
    match send_command(Command::Recover).await? {
        Response::Ok { phase } => Ok(phase),
        Response::Diagnostics { diagnostics } => Ok(diagnostics.phase),
        Response::Error { message } => Err(message),
        _ => Err("恢复响应异常".to_owned()),
    }
}

#[derive(serde::Serialize)]
pub struct DesktopConnection {
    #[serde(flatten)]
    connection: ConnectionEntry,
    estimated_rule: Option<String>,
    outbound: Option<String>,
    from_access_log: bool,
}

fn estimated_connection_rule(connection: &ConnectionEntry, store: &ProfileStore) -> Option<String> {
    if connection.rule.is_some()
        || connection.route.as_deref().is_some_and(|route| route == "direct-app" || route.starts_with("app-group:"))
    {
        return None;
    }
    let destination = &connection.destination;
    let host = connection.host.as_deref().filter(|host| !host.is_empty());
    let target = if let Some(host) = host {
        if let Some(port) = destination.rsplit_once(':').and_then(|(_, port)| port.parse::<u16>().ok())
            .filter(|_| destination.parse::<std::net::IpAddr>().is_err())
        {
            format!("{host}:{port}")
        } else {
            host.to_owned()
        }
    } else {
        if matches!(destination.split(':').next(), Some("" | "?")) && !destination.starts_with("::") {
            return None;
        }
        destination.clone()
    };
    let app = connection.process_name.as_deref().filter(|p| *p != "local-proxy");
    Some(test_route_target_with_app(&target, app, &store.routing, &store.nodes, store.active_id.as_deref()).matched_rule)
}

pub async fn fetch_connections() -> Result<Vec<DesktopConnection>, String> {
    let mut connections = match send_command(Command::Connections).await {
        Ok(Response::Connections { connections }) => connections,
        Ok(Response::Error { message }) if !is_local_core_running() => return Err(message),
        _ => Vec::new(),
    };
    let use_local_core = connections.is_empty() && is_local_core_running();
    if use_local_core {
        connections = tokio::task::spawn_blocking(local_core_connections)
            .await
            .unwrap_or_default();
    }
    let store = load_profiles().ok();
    Ok(connections.into_iter().map(|connection| {
        let outbound = if use_local_core { connection.route.clone() } else { None };
        let estimated_rule = store.as_ref().and_then(|store| estimated_connection_rule(&connection, store));
        let from_access_log = use_local_core && connection.process_name.as_deref() == Some("local-proxy");
        DesktopConnection { connection, estimated_rule, outbound, from_access_log }
    }).collect())
}

pub async fn kill_connections(id: Option<u64>) -> Result<usize, String> {
    if let Ok(Response::ConnectionsKilled { count }) =
        send_command(Command::KillConnections { id }).await
    {
        if count > 0 || !is_local_core_running() {
            return Ok(count);
        }
    }
    if is_local_core_running() {
        return tokio::task::spawn_blocking(move || local_core_kill_connections(id))
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(0)
}

fn strip_ansi_codes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for ch in chars.by_ref() {
                if ch.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn recent_local_core_logs() -> Vec<LogEntry> {
    let path = private_user_work_dir("local-core").join("core.stderr.log");
    (|| {
        let mut file = fs::File::open(path).ok()?;
        let len = file.metadata().ok()?.len();
        file.seek(SeekFrom::Start(len.saturating_sub(16_384))).ok()?;
        let mut bytes = Vec::new();
        file.take(16_384).read_to_end(&mut bytes).ok()?;
        let clean = strip_ansi_codes(&String::from_utf8_lossy(&bytes));
        Some(
            clean
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(|line| {
                    let lower = line.to_ascii_lowercase();
                    let level = if lower.contains("fatal")
                        || lower.contains("error")
                        || lower.contains("failed")
                    {
                        "error"
                    } else if lower.contains("warn") {
                        "warn"
                    } else {
                        "info"
                    };
                    LogEntry {
                        timestamp_secs: 0,
                        level: level.to_owned(),
                        message: redact_support_text(line),
                    }
                })
                .collect(),
        )
    })()
    .unwrap_or_default()
}

#[cfg(windows)]
pub async fn fetch_logs() -> Result<Vec<LogEntry>, String> {
    let local_running = is_local_core_running();
    match send_command(Command::Logs).await {
        Ok(Response::Logs { mut entries }) => {
            if local_running {
                let local = tokio::task::spawn_blocking(recent_local_core_logs)
                    .await
                    .unwrap_or_default();
                if !local.is_empty() {
                    entries.extend(local);
                }
            }
            Ok(entries)
        }
        Ok(Response::Error { message }) => {
            let local = tokio::task::spawn_blocking(recent_local_core_logs)
                .await
                .unwrap_or_default();
            if !local.is_empty() {
                Ok(local)
            } else {
                Err(message)
            }
        }
        Ok(_) => Ok(tokio::task::spawn_blocking(recent_local_core_logs)
            .await
            .unwrap_or_default()),
        Err(_) => Ok(tokio::task::spawn_blocking(recent_local_core_logs)
            .await
            .unwrap_or_default()),
    }
}

#[cfg(target_os = "linux")]
pub async fn fetch_logs() -> Result<Vec<LogEntry>, String> {
    tokio::task::spawn_blocking(recent_local_core_logs)
        .await
        .map_err(|e| e.to_string())
}

pub fn load_profiles() -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("解析配置路径失败: {e}"))?;
    ProfileStore::load(&path).map_err(|e| format!("加载节点配置失败: {e}"))
}

pub fn save_routing_prefs(prefs: RoutingPreferences) -> Result<ProfileStore, String> {
    validate_route_groups(&prefs.route_groups).map_err(|e| e.to_string())?;
    let path = default_store_path().map_err(|e| format!("解析配置路径失败: {e}"))?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        store.routing = prefs;
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
}

#[cfg(windows)]
static WINDOWS_PROXY_OPERATION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(windows)]
fn tun_render_options(routing: RoutingPreferences) -> RenderOptions {
    RenderOptions {
        dns_server: routing.dns_server.clone().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "1.1.1.1".to_owned()),
        strict_dns: routing.strict_dns,
        exit_lock: routing.exit_lock,
        auto_bypass_lan: routing.auto_bypass_lan,
        allow_lan: routing.allow_lan,
        lan_auth: routing.lan_auth_pair(),
        route_mode: match routing.routing_mode.as_str() {
            "direct" => RouteMode::Direct,
            "global" => RouteMode::Global,
            "rule" => RouteMode::BypassCn,
            _ => if routing.bypass_cn { RouteMode::BypassCn } else { RouteMode::Global },
        },
        direct_domains: routing.direct_domains,
        proxy_domains: routing.proxy_domains,
        block_domains: routing.block_domains.clone(),
        block_ips: routing.block_ips.clone(),
        block_ads: routing.block_ads,
        direct_ips: routing.direct_ips,
        proxy_ips: routing.proxy_ips,
        bypass_apps: routing.bypass_apps,
        bypass_cidrs: routing.bypass_cidrs,
        route_groups: routing.route_groups,
        node_latencies: routing.node_latencies,
        fake_ip: routing.fake_ip,
        fake_ip_excludes: routing.fake_ip_excludes,
        dns_proxy_port: Some(10553),
        singbox_ruleset_dir: Some(r"C:\ProgramData\Netd\sidecars".to_owned()),
        singbox_managed_rulesets: true,
        ..RenderOptions::default()
    }
}

#[cfg(windows)]
pub async fn switch_node_now(id: String, routing: RoutingPreferences) -> Result<ProfileStore, String> {
    let _guard = WINDOWS_PROXY_OPERATION.lock().await;
    validate_route_groups(&routing.route_groups).map_err(|e| e.to_string())?;
    let path = default_store_path().map_err(|e| format!("解析配置路径失败: {e}"))?;
    let previous = ProfileStore::load(&path).map_err(|e| format!("加载配置失败: {e}"))?;
    let node = previous
        .nodes
        .iter()
        .find(|n| n.id == id)
        .cloned()
        .ok_or_else(|| "未找到目标节点".to_owned())?;
    let mut store = previous.clone();
    store.active_id = Some(id);
    store.routing = routing.clone();

    let opts = tun_render_options(routing);
    let rendered = render_node_configs_with_nodes(&node, &store.nodes, &opts)
        .map_err(|e| format!("渲染节点配置失败: {e}"))?;
    let tun_active = fetch_diagnostics()
        .await
        .is_ok_and(|d| d.phase == Phase::Active);
    let local_was_running = is_local_core_running();
    if local_was_running {
        let next_for_core = store.clone();
        let prev_for_core = previous.clone();
        tokio::task::spawn_blocking(move || {
            if let Err(error) = start_local_core_for_store(&next_for_core) {
                if !is_local_core_running() {
                    if let Err(restore) = start_local_core_for_store(&prev_for_core) {
                        return Err(format!("{error}；恢复原代理失败：{restore}"));
                    }
                }
                return Err(error);
            }
            Ok::<(), String>(())
        })
        .await
        .map_err(|e| e.to_string())??;
    }

    if let Err(error) = store.save_if_unchanged(&path, &previous) {
        if local_was_running {
            let prev_for_core = previous.clone();
            let restore_res = tokio::task::spawn_blocking(move || start_local_core_for_store(&prev_for_core))
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r);
            if let Err(restore) = restore_res {
                return Err(format!("保存配置失败: {error}；恢复原代理失败：{restore}"));
            }
        }
        return Err(format!("保存配置失败: {error}"));
    }

    if let Some(dir) = path.parent() {
        let _ = fs::write(dir.join("netd.draft.toml"), &rendered.netd_toml);
        if let Some(ref xray_json) = rendered.xray_json {
            let _ = fs::write(dir.join("xray.draft.json"), xray_json);
        }
    }
    match send_command(Command::ApplyConfig {
        netd_toml: rendered.netd_toml,
        xray_json: rendered.xray_json,
        restart_if_active: true,
    })
    .await
    {
        Ok(Response::Ok { .. } | Response::Diagnostics { .. }) => Ok(store),
        Ok(Response::Error { message }) => {
            if !tun_active || is_local_core_running() {
                Ok(store)
            } else {
                previous.save_if_unchanged(&path, &store)
                    .map_err(|restore| format!("恢复配置失败: {restore}"))?;
                Err(message)
            }
        }
        Ok(_) => {
            if !tun_active || is_local_core_running() {
                Ok(store)
            } else {
                previous.save_if_unchanged(&path, &store)
                    .map_err(|restore| format!("恢复配置失败: {restore}"))?;
                Err("热切换返回异常响应".to_owned())
            }
        }
        Err(e) => {
            if !tun_active || is_local_core_running() {
                Ok(store)
            } else {
                previous.save_if_unchanged(&path, &store)
                    .map_err(|restore| format!("恢复配置失败: {restore}"))?;
                Err(e)
            }
        }
    }
}

pub async fn apply_routing_now(routing: RoutingPreferences) -> Result<ProfileStore, String> {
    if let Some(active_id) = load_profiles()?.active_id {
        return switch_node_now(active_id, routing).await;
    }
    save_routing_prefs(routing)
}

pub fn test_route_sync(target: String, app: Option<String>) -> Result<RouteTestResult, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("请输入域名、URL 或 IP 地址".to_owned());
    }
    let store = load_profiles()?;
    Ok(test_route_target_with_app(
        trimmed,
        app.as_deref(),
        &store.routing,
        &store.nodes,
        store.active_id.as_deref(),
    ))
}

pub async fn maybe_auto_connect_on_startup() {
    let Ok(store) = load_profiles() else { return; };
    if !store.routing.auto_connect {
        return;
    }
    if store.active_id.is_none() {
        return;
    }
    #[cfg(windows)]
    let mode = match store.routing.takeover_mode.as_str() {
        "tun" => "tun",
        "port" => "port",
        _ => "sysproxy",
    };
    #[cfg(target_os = "linux")]
    let mode = "port";
    if mode == "tun" {
        let Ok(Response::Ok { phase }) = send_command(Command::Status).await else { return; };
        if phase != Phase::Idle {
            return;
        }
    }
    let _ = apply_takeover_mode(mode).await;
}

pub fn import_text(text: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("解析路径失败: {e}"))?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        store.import_text(&text)?;
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
}

pub fn import_url(url: String) -> Result<ProfileStore, String> {
    let proxy = active_http_proxy();
    let fetched = fetch_subscription_with_meta_proxy(&url, proxy.as_deref())
        .map_err(|e| format!("拉取订阅失败: {e}"))?;
    let path = default_store_path().map_err(|e| format!("解析路径失败: {e}"))?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        let sub = store
            .upsert_subscription_meta("", &url, fetched.traffic)
            ?;
        store
            .import_text_with_source(&fetched.body, Some(&sub.id))
            ?;
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
}

pub fn refresh_all_subscriptions() -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("解析路径失败: {e}"))?;
    let store = ProfileStore::load(&path).map_err(|e| e.to_string())?;
    if store.subscriptions.is_empty() {
        return Err("尚未保存任何订阅链接".to_owned());
    }
    let proxy = active_http_proxy();
    let mut succeeded = Vec::new();
    let mut failed = Vec::new();
    for sub in store.subscriptions {
        match prepare_subscription_refresh(sub, proxy.as_deref()) {
            Ok(update) => succeeded.push(update),
            Err(err) => failed.push(err.to_string()),
        }
    }
    if succeeded.is_empty() {
        return Err(failed.join("；"));
    }
    if !failed.is_empty() {
        eprintln!("partial subscription refresh failures: {}", failed.join("; "));
    }
    ProfileStore::edit(&path, |store| {
        for update in succeeded {
            if let Err(err) = apply_subscription_refresh(store, update) {
                eprintln!("skipping stale subscription refresh: {err}");
            }
        }
        Ok(())
    }).map(|(store, ())| store).map_err(|e| e.to_string())
}

pub fn remove_node(id: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("解析路径失败: {e}"))?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        store.remove_node(&id);
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
}

pub fn remove_subscription(id: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("解析路径失败: {e}"))?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        store.remove_subscription_and_nodes(&id);
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
}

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

/// Measures true end-to-end HTTP 204 latency for UDP-based proxy protocols
/// (Hysteria2, TUIC, WireGuard, Hysteria1, Masque), chained `dialer_proxy_id` relays,
/// or any node while TUN is active (avoiding fake 1ms local smoltcp SYN-ACK handshakes)
/// by spawning an ephemeral localhost sidecar on free ports, probing `generate_204`,
/// and tearing it down cleanly via RAII + JobObject.
fn probe_udp_node_via_sidecar_sync(
    node: &NodeProfile,
    all_nodes: &[NodeProfile],
) -> Option<u64> {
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

    let socks_port = pick_adjacent_free_ports()?;
    let http_port = socks_port.saturating_add(1);
    let opts = RenderOptions {
        route_mode: RouteMode::Global,
        sidecar_socks_port: socks_port,
        serve_local_proxy: true,
        ..RenderOptions::default()
    };
    let generated = render_node_configs_with_nodes(node, all_nodes, &opts).ok()?;
    let cfg_json = generated.xray_json?;
    let (exe_path, subcmd) = match generated.engine {
        EngineKind::Xray => (find_sidecar_exe("xray.exe")?, "run"),
        EngineKind::Hysteria2 => (
            find_sidecar_exe("hysteria.exe")
                .or_else(|| find_sidecar_exe("hysteria-windows-amd64.exe"))?,
            "client",
        ),
        EngineKind::SingBox => (find_sidecar_exe("sing-box.exe")?, "run"),
        EngineKind::DirectSocks5 => return None,
    };

    let tmp_dir = private_user_work_dir("tmp");
    let _ = fs::create_dir_all(&tmp_dir);
    let cfg_path = tmp_dir.join(format!("probe-{}-{socks_port}.json", std::process::id()));
    fs::write(&cfg_path, cfg_json).ok()?;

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

    #[cfg(target_os = "linux")]
    let spawned = spawn_local_child(cmd);
    #[cfg(windows)]
    let spawned = cmd.spawn();
    let child = match spawned {
        Ok(c) => c,
        Err(_) => {
            let _ = fs::remove_file(&cfg_path);
            return None;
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
    let deadline = std::time::Instant::now() + Duration::from_millis(1800);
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
        std::thread::sleep(Duration::from_millis(60));
    }

    if ready {
        let proxy_url = format!("http://127.0.0.1:{http_port}");
        netd_profiles::probe_proxy_http_latency_ms(
            Some(&proxy_url),
            "https://www.gstatic.com/generate_204",
        )
    } else {
        None
    }
}

pub async fn ping_all(nodes: Vec<NodeProfile>) -> Vec<PingResult> {
    let all_nodes = std::sync::Arc::new(nodes.clone());
    let tun_active = fetch_diagnostics()
        .await
        .is_ok_and(|d| d.phase == Phase::Active);

    // When TUN is active, raw TCP connects enter Wintun/smoltcp and return a fake ~1ms
    // local SYN-ACK handshake; UDP protocols and chained relays also require an actual
    // sidecar HTTP 204 probe to reflect true end-to-end latency.
    let (tcp_nodes, sidecar_nodes): (Vec<NodeProfile>, Vec<NodeProfile>) = if tun_active {
        (Vec::new(), nodes.clone())
    } else {
        (
            nodes
                .iter()
                .filter(|n| !n.is_udp_protocol() && n.dialer_proxy_id.is_none())
                .cloned()
                .collect(),
            nodes
                .iter()
                .filter(|n| n.is_udp_protocol() || n.dialer_proxy_id.is_some())
                .cloned()
                .collect(),
        )
    };

    let mut latency_map: std::collections::HashMap<String, Option<u64>> =
        std::collections::HashMap::with_capacity(nodes.len());

    if !tcp_nodes.is_empty() {
        let tcp_results = ping_all_nodes(&tcp_nodes, Duration::from_secs(3)).await;
        for r in tcp_results {
            latency_map.insert(r.id, r.latency_ms);
        }
    }

    if !sidecar_nodes.is_empty() {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
        let mut handles = Vec::with_capacity(sidecar_nodes.len());
        for node in sidecar_nodes {
            let permit = sem.clone().acquire_owned().await;
            let all_ref = all_nodes.clone();
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                let id = node.id.clone();
                let ms = tokio::task::spawn_blocking(move || {
                    probe_udp_node_via_sidecar_sync(&node, &all_ref)
                })
                .await
                .ok()
                .flatten();
                (id, ms)
            }));
        }
        for h in handles {
            if let Ok((id, ms)) = h.await {
                latency_map.insert(id, ms);
            }
        }
    }

    let mut results: Vec<PingResult> = nodes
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
    let tun_active = fetch_diagnostics()
        .await
        .is_ok_and(|d| d.phase == Phase::Active);
    if let Some(ref node_id) = id {
        if let Ok(store) = load_profiles() {
            if let Some(node) = store.nodes.iter().find(|n| n.id == *node_id).cloned() {
                if node.is_udp_protocol() || node.dialer_proxy_id.is_some() || tun_active {
                    let all_nodes = store.nodes;
                    let ms = tokio::task::spawn_blocking(move || {
                        probe_udp_node_via_sidecar_sync(&node, &all_nodes)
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
            }
        }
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

pub fn rule_shadows_sync() -> Result<Vec<netd_profiles::RuleShadowWarning>, String> {
    let store = load_profiles()?;
    Ok(netd_profiles::detect_rule_shadows(
        &store.routing,
        &store.nodes,
    ))
}

pub fn probe_group_latency_sync(group_id: String) -> Option<u64> {
    let proxy = active_http_proxy();
    let url = netd_profiles::group_probe_url(&group_id);
    netd_profiles::probe_proxy_http_latency_ms(proxy.as_deref(), url)
}

pub fn probe_exit_sync() -> ExitProbeResult {
    let proxy = active_http_proxy();
    netd_profiles::probe_exit_connectivity_with_proxy(proxy.as_deref())
}

pub fn speed_test_sync() -> SpeedTestResult {
    let proxy = active_http_proxy();
    netd_profiles::measure_download_speed_with_proxy(proxy.as_deref())
}

#[cfg(windows)]
pub fn environment_status() -> EnvironmentStatus {
    let data = PathBuf::from(r"C:\ProgramData\Netd");
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from));
    let local_sb = private_user_work_dir("sidecars").join("sing-box.exe").is_file();
    let progdata_sb = data.join("sidecars").join("sing-box.exe").is_file()
        && data.join("sidecars").join("sing-box.manifest.json").is_file();
    let bundled_wintun = exe_dir.as_ref().is_some_and(|d| d.join("wintun.dll").is_file());
    let bundled_xray = exe_dir
        .as_ref()
        .is_some_and(|d| d.join("sidecars").join("xray.exe").is_file());
    EnvironmentStatus {
        wintun_ready: data.join("wintun.dll").is_file() || bundled_wintun,
        xray_ready: (data.join("sidecars").join("xray.exe").is_file()
            && data.join("sidecars").join("xray.manifest.json").is_file())
            || bundled_xray,
        singbox_ready: progdata_sb || local_sb,
        config_ready: data.join("netd.local.toml").is_file(),
    }
}

fn curl_download_file(url: &str, dest: &std::path::Path, proxy: Option<&str>) -> Result<(), String> {
    let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = hidden_command(curl);
    cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--retry",
        "2",
        "--connect-timeout",
        "15",
        "--max-time",
        "120",
    ]);
    if let Some(p) = proxy {
        cmd.args(["--noproxy", "", "-x", p]);
    }
    cmd.args(["-o", &dest.to_string_lossy(), "--", url]);
    let out = cmd.output().map_err(|e| format!("调用 {curl} 失败: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(if err.is_empty() {
            format!("下载失败 ({url})")
        } else {
            format!("下载失败: {err}")
        });
    }
    Ok(())
}

fn download_url_short_timeout(
    url: &str,
    dest: &std::path::Path,
    direct: bool,
    proxy: Option<&str>,
) -> Result<(), String> {
    let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = hidden_command(curl);
    cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--connect-timeout",
        "6",
        "--max-time",
        "10",
    ]);
    if direct {
        cmd.args(["--noproxy", "*"]);
    } else if let Some(p) = proxy {
        cmd.args(["--noproxy", "", "-x", p]);
    }
    cmd.args(["-o", &dest.to_string_lossy(), "--", url]);
    let out = cmd.output().map_err(|e| format!("调用 {curl} 失败: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
    }
    Ok(())
}

/// Best-effort download/refresh of sing-box binary `.srs` rule-set files
/// (`geosite-cn.srs`, `geoip-cn.srs`, `geosite-category-ads-all.srs`) into `target_dir`
/// so sing-box starts instantly with `"type": "local"` without blocking on GitHub DNS/TLS.
fn ensure_singbox_rulesets(
    target_dir: &std::path::Path,
    proxy: Option<&str>,
    tags: &[&str],
    force_refresh: bool,
) -> usize {
    static RULESET_DOWNLOAD: Mutex<()> = Mutex::new(());
    let Ok(_guard) = RULESET_DOWNLOAD.lock() else {
        return 0;
    };
    if fs::create_dir_all(target_dir).is_err() {
        return 0;
    }
    let has_env_proxy = ["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
        .into_iter()
        .any(|key| std::env::var_os(key).is_some_and(|value| !value.is_empty()));
    let fallback = (proxy.is_some() || has_env_proxy).then_some((false, proxy));
    let mut ready = 0usize;
    for &tag in tags {
        let (repo, filename) = match tag {
            "geosite-cn" => ("sing-geosite", "geosite-cn.srs"),
            "geoip-cn" => ("sing-geoip", "geoip-cn.srs"),
            "geosite-category-ads-all" => ("sing-geosite", "geosite-category-ads-all.srs"),
            _ => continue,
        };
        let dst = target_dir.join(filename);
        if !force_refresh && is_srs_file(&dst) {
            ready += 1;
            continue;
        }
        let gh_url = format!("https://raw.githubusercontent.com/SagerNet/{repo}/rule-set/{filename}");
        let cdn_url = format!("https://cdn.jsdelivr.net/gh/SagerNet/{repo}@rule-set/{filename}");
        let tmp = dst.with_extension("srs.tmp");
        let mut ok = false;
        // An old WinINet entry can point at a stopped proxy. Use the host
        // connection first and retry through a working proxy when available.
        for (direct, proxy) in std::iter::once((true, None)).chain(fallback) {
            for url in [&cdn_url, &gh_url] {
                let _ = fs::remove_file(&tmp);
                if download_url_short_timeout(url, &tmp, direct, proxy).is_ok()
                    && is_srs_file(&tmp)
                    && fs::rename(&tmp, &dst).is_ok()
                {
                    ok = true;
                    break;
                }
            }
            if ok {
                break;
            }
        }
        let _ = fs::remove_file(&tmp);
        if ok {
            ready += 1;
        }
    }
    ready
}

fn is_srs_file(path: &std::path::Path) -> bool {
    use std::io::Read;
    let mut header = [0; 4];
    fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut header))
        .is_ok()
        && header.starts_with(b"SRS")
        && header[3] != 0
}

fn sha256_file_certutil(path: &std::path::Path) -> Result<String, String> {
    let out = hidden_command("certutil.exe")
        .args(["-hashfile", &path.to_string_lossy(), "SHA256"])
        .output()
        .map_err(|e| format!("计算 SHA-256 失败: {e}"))?;
    if !out.status.success() {
        return Err("certutil 校验返回失败".to_owned());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .map(str::trim)
        .find(|l| l.len() == 64 && l.chars().all(|c| c.is_ascii_hexdigit()))
        .map(|s| s.to_ascii_lowercase())
        .ok_or_else(|| "无法解析 SHA-256 输出".to_owned())
}

fn private_user_work_dir(subdir: &str) -> PathBuf {
    default_data_dir().unwrap_or_else(|_| std::env::temp_dir().join("Netd")).join(subdir)
}

#[cfg(windows)]
pub fn setup_all_elevated() -> Result<String, String> {
    const WINTUN_SHA256: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Netd"));

    let netd_exe = {
        let beside = exe_dir.join("netd.exe");
        let installed = PathBuf::from(r"C:\Program Files\Netd\netd.exe");
        if beside.is_file() {
            beside
        } else if installed.is_file() {
            installed
        } else {
            return Err("未找到 netd.exe 服务程序，请重新运行 Netd 安装包".to_owned());
        }
    };

    // Stage in the current user's private LOCALAPPDATA directory (never world-writable C:\Users\Public)
    let stage = private_user_work_dir("stage");
    let _ = fs::remove_dir_all(&stage);
    let stage_sidecars = stage.join("sidecars");
    fs::create_dir_all(&stage_sidecars).map_err(|e| format!("创建临时目录失败: {e}"))?;

    let active_proxy = active_http_proxy();

    // Step 1: Always stage bundled Wintun 0.14.1 next to exe (or download if not bundled)
    {
        let bundled_dll = exe_dir.join("wintun.dll");
        if bundled_dll.is_file() {
            let hash = sha256_file_certutil(&bundled_dll)?;
            if hash != WINTUN_SHA256 {
                return Err(format!("内置 Wintun SHA-256 校验失败: {hash}"));
            }
            fs::copy(&bundled_dll, stage.join("wintun.dll"))
                .map_err(|e| format!("复制内置 wintun.dll 失败: {e}"))?;
        } else {
            let zip = stage.join("wintun.zip");
            let extract_dir = stage.join("wintun_ext");
            let _ = fs::create_dir_all(&extract_dir);
            curl_download_file(
                "https://www.wintun.net/builds/wintun-0.14.1.zip",
                &zip,
                active_proxy.as_deref(),
            )?;
            let st = hidden_command("tar.exe")
                .args(["-xf", &zip.to_string_lossy(), "-C", &extract_dir.to_string_lossy()])
                .status()
                .map_err(|e| format!("解压 Wintun 失败: {e}"))?;
            if !st.success() {
                return Err("解压 wintun-0.14.1.zip 失败".to_owned());
            }
            let dll = extract_dir.join("wintun").join("bin").join("amd64").join("wintun.dll");
            if !dll.is_file() {
                return Err("压缩包中缺少 amd64/wintun.dll".to_owned());
            }
            let hash = sha256_file_certutil(&dll)?;
            if hash != WINTUN_SHA256 {
                return Err(format!("Wintun SHA-256 校验失败: {hash}"));
            }
            fs::copy(&dll, stage.join("wintun.dll")).map_err(|e| format!("暂存 wintun.dll 失败: {e}"))?;
        }
    }

    // Step 2: Always stage bundled Xray-core v26.11.9 next to exe (or download if not bundled)
    {
        let bundled_sidecars = exe_dir.join("sidecars");
        if bundled_sidecars.join("xray.exe").is_file() {
            for name in ["xray.exe", "geoip.dat", "geosite.dat", "xray.manifest.json", "hysteria.exe", "hysteria.manifest.json"] {
                let src = bundled_sidecars.join(name);
                if src.is_file() {
                    fs::copy(&src, stage_sidecars.join(name))
                        .map_err(|e| format!("复制内置 {name} 失败: {e}"))?;
                }
            }
        } else {
            let zip = stage.join("xray.zip");
            let extract_dir = stage.join("xray_ext");
            let _ = fs::create_dir_all(&extract_dir);
            curl_download_file(
                "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip",
                &zip,
                active_proxy.as_deref(),
            )?;
            let st = hidden_command("tar.exe")
                .args(["-xf", &zip.to_string_lossy(), "-C", &extract_dir.to_string_lossy()])
                .status()
                .map_err(|e| format!("解压 Xray 失败: {e}"))?;
            if !st.success() {
                return Err("解压 Xray-windows-64.zip 失败".to_owned());
            }
            for name in ["xray.exe", "geoip.dat", "geosite.dat"] {
                let src = extract_dir.join(name);
                if src.is_file() {
                    fs::copy(&src, stage_sidecars.join(name))
                        .map_err(|e| format!("暂存 {name} 失败: {e}"))?;
                }
            }
        }
        let xray_exe = stage_sidecars.join("xray.exe");
        if !xray_exe.is_file() {
            return Err("缺少 xray.exe".to_owned());
        }
        if !stage_sidecars.join("xray.manifest.json").is_file() {
            let sha256 = sha256_file_certutil(&xray_exe)?;
            let manifest = serde_json::json!({
                "name": "xray-core",
                "version": "26.11.9",
                "license": "MPL-2.0",
                "executable_rel_path": "sidecars/xray.exe",
                "sha256": sha256,
            });
            fs::write(
                stage_sidecars.join("xray.manifest.json"),
                serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?,
            )
            .map_err(|e| format!("写入 xray.manifest.json 失败: {e}"))?;
        }
    }

    // Also carry over any pre-downloaded sing-box .srs rule-sets into staged sidecars
    let user_sidecars = private_user_work_dir("sidecars");
    for srs in ["geosite-cn.srs", "geoip-cn.srs", "geosite-category-ads-all.srs"] {
        let src = user_sidecars.join(srs);
        if src.is_file() {
            let _ = fs::copy(&src, stage_sidecars.join(srs));
        }
    }

    // Step 3: Clean elevated PowerShell script using single-quoted literals only (no PS expansion)
    let ps1 = stage.join("install-netd-components.ps1");
    let err_log = stage.join("install-error.txt");
    let stage_esc = stage.display().to_string().replace('\'', "''");
    let sc_esc = stage_sidecars.display().to_string().replace('\'', "''");
    let netd_esc = netd_exe.display().to_string().replace('\'', "''");
    let err_esc = err_log.display().to_string().replace('\'', "''");
    let mut ps_lines = vec![
        "$ErrorActionPreference = 'Stop'".to_owned(),
        "try {".to_owned(),
        "  $svc = Get-Service -Name 'NetdService' -ErrorAction SilentlyContinue".to_owned(),
        "  if ($svc -and $svc.Status -ne 'Stopped') {".to_owned(),
        "    Stop-Service -Name 'NetdService' -Force -ErrorAction SilentlyContinue".to_owned(),
        "    try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15)) } catch {}".to_owned(),
        "  }".to_owned(),
        "  Get-Process -Name 'netd' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue".to_owned(),
        "  Start-Sleep -Milliseconds 300".to_owned(),
        "  New-Item -ItemType Directory -Path 'C:\\ProgramData\\Netd\\sidecars' -Force | Out-Null".to_owned(),
    ];
    if stage.join("wintun.dll").is_file() {
        ps_lines.push(format!("  Copy-Item -LiteralPath '{stage_esc}\\wintun.dll' -Destination 'C:\\ProgramData\\Netd\\wintun.dll' -Force"));
    }
    if stage_sidecars.join("xray.exe").is_file() {
        ps_lines.push(format!("  Get-ChildItem -LiteralPath '{sc_esc}' | Copy-Item -Destination 'C:\\ProgramData\\Netd\\sidecars' -Recurse -Force"));
    }
    ps_lines.push("  & icacls.exe 'C:\\ProgramData\\Netd' /setowner '*S-1-5-32-544' /T /C | Out-Null".to_owned());
    ps_lines.push("  if ($LASTEXITCODE -ne 0) { throw \"icacls /setowner failed ($LASTEXITCODE)\" }".to_owned());
    ps_lines.push("  & icacls.exe 'C:\\ProgramData\\Netd' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null".to_owned());
    ps_lines.push("  if ($LASTEXITCODE -ne 0) { throw \"icacls /grant failed ($LASTEXITCODE)\" }".to_owned());
    ps_lines.push("  Get-ChildItem -LiteralPath 'C:\\ProgramData\\Netd' -Force -ErrorAction SilentlyContinue | ForEach-Object { & icacls.exe $_.FullName /reset /T /C | Out-Null }".to_owned());
    // Copy netd.exe into protected Program Files\Netd so LocalSystem never executes from a user-writable portable folder
    ps_lines.push("  New-Item -ItemType Directory -Path 'C:\\Program Files\\Netd' -Force | Out-Null".to_owned());
    ps_lines.push(format!("  $srcNetd = '{netd_esc}'"));
    ps_lines.push("  $dstNetd = 'C:\\Program Files\\Netd\\netd.exe'".to_owned());
    ps_lines.push("  if ($srcNetd.ToLowerInvariant() -ne $dstNetd.ToLowerInvariant()) { Copy-Item -LiteralPath $srcNetd -Destination $dstNetd -Force }".to_owned());
    ps_lines.push("  if (-not (Test-Path -LiteralPath $dstNetd)) { throw \"Missing $dstNetd\" }".to_owned());
    ps_lines.push("  $quotedBin = '\"' + $dstNetd + '\"'".to_owned());
    ps_lines.push("  $recreate = $false".to_owned());
    ps_lines.push("  $wmiSvc = Get-CimInstance -ClassName Win32_Service -Filter \"Name='NetdService'\" -ErrorAction SilentlyContinue".to_owned());
    ps_lines.push("  if ($wmiSvc) {".to_owned());
    ps_lines.push("    $chg = Invoke-CimMethod -InputObject $wmiSvc -MethodName Change -Arguments @{ PathName = $quotedBin; StartMode = 'Automatic'; DisplayName = 'Netd Tunnel Service'; StartName = 'LocalSystem'; StartPassword = '' }".to_owned());
    ps_lines.push("    if (-not $chg -or $chg.ReturnValue -ne 0) { $recreate = $true }".to_owned());
    ps_lines.push("  } else { $recreate = $true }".to_owned());
    ps_lines.push("  if ($recreate) {".to_owned());
    ps_lines.push("    if (Get-Service -Name 'NetdService' -ErrorAction SilentlyContinue) {".to_owned());
    ps_lines.push("      & sc.exe delete NetdService | Out-Null".to_owned());
    ps_lines.push("      for ($i = 0; $i -lt 25; $i++) { if (-not (Get-Service -Name 'NetdService' -ErrorAction SilentlyContinue)) { break }; Start-Sleep -Milliseconds 200 }".to_owned());
    ps_lines.push("    }".to_owned());
    ps_lines.push("    New-Service -Name 'NetdService' -BinaryPathName $quotedBin -DisplayName 'Netd Tunnel Service' -StartupType Automatic | Out-Null".to_owned());
    ps_lines.push("  }".to_owned());
    ps_lines.push("  & sc.exe description NetdService 'Headless Windows TUN proxy daemon with journaled network recovery.' | Out-Null".to_owned());
    ps_lines.push("  & sc.exe failure NetdService reset= 86400 actions= restart/3000/restart/5000/restart/10000 | Out-Null".to_owned());
    ps_lines.push("  & sc.exe failureflag NetdService 1 | Out-Null".to_owned());
    ps_lines.push("  Remove-Item -LiteralPath 'C:\\ProgramData\\Netd\\service-error.log' -Force -ErrorAction SilentlyContinue".to_owned());
    ps_lines.push("  Start-Service -Name 'NetdService'".to_owned());
    ps_lines.push("  (Get-Service -Name 'NetdService').WaitForStatus('Running', [TimeSpan]::FromSeconds(15))".to_owned());
    ps_lines.push("} catch {".to_owned());
    ps_lines.push("  $parts = @($_.Exception.Message)".to_owned());
    ps_lines.push("  if ($_.Exception.InnerException -and $_.Exception.InnerException.Message) { $parts += $_.Exception.InnerException.Message }".to_owned());
    ps_lines.push("  $svcErrFile = 'C:\\ProgramData\\Netd\\service-error.log'".to_owned());
    ps_lines.push("  if (Test-Path -LiteralPath $svcErrFile) { $svcErr = (Get-Content -LiteralPath $svcErrFile -Raw -ErrorAction SilentlyContinue); if ($svcErr -and $svcErr.Trim()) { $parts += ('daemon: ' + $svcErr.Trim()) } }".to_owned());
    ps_lines.push("  try { $info = Get-CimInstance -ClassName Win32_Service -Filter \"Name='NetdService'\" -ErrorAction SilentlyContinue; if ($info) { $parts += \"Service(State=$($info.State), ExitCode=$($info.ExitCode), Specific=$($info.ServiceSpecificExitCode), Path=$($info.PathName))\" } } catch {}".to_owned());
    ps_lines.push("  try { $evts = Get-WinEvent -FilterHashtable @{ LogName = 'Application', 'System'; StartTime = (Get-Date).AddMinutes(-2) } -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'NetdService|Netd Tunnel Service' -or $_.ProviderName -eq 'NetdService' } | Select-Object -First 3; foreach ($ev in $evts) { if ($ev.Message) { $parts += ('Event: ' + ($ev.Message -replace '[\\r\\n]+', ' ').Trim()) } } } catch {}".to_owned());
    ps_lines.push(format!("  ($parts -join ' | ') | Out-File -FilePath '{err_esc}' -Encoding UTF8"));
    ps_lines.push("  exit 1".to_owned());
    ps_lines.push("}".to_owned());
    let ps_script = format!("\u{feff}{}", ps_lines.join("\r\n"));
    fs::write(&ps1, ps_script).map_err(|e| format!("生成安装脚本失败: {e}"))?;

    let ps1_esc = ps1.display().to_string().replace('\'', "''");
    let run_cmd = format!(
        "$p = Start-Process powershell.exe -Verb RunAs -PassThru -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"{ps1_esc}\"'; exit $p.ExitCode"
    );
    let st = hidden_command("powershell.exe")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &run_cmd])
        .status()
        .map_err(|e| format!("请求管理员权限失败: {e}"))?;
    let captured_err = fs::read_to_string(&err_log)
        .ok()
        .map(|s| s.trim().trim_start_matches('\u{feff}').to_owned())
        .filter(|s| !s.is_empty());
    let _ = fs::remove_dir_all(&stage);
    if !st.success() {
        if let Some(detail) = captured_err {
            return Err(format!("部署 NetdService 失败：{detail}"));
        }
        return Err("未完成管理员授权（请点击 UAC 弹窗中的“是”）".to_owned());
    }

    // Verify NetdService is actually online and reports wintun + xray ready over IPC
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("初始化校验运行时失败: {e}"))?;
    let mut last_err = String::new();
    for _ in 0..20 {
        match rt.block_on(send_command(Command::Diagnostics)) {
            Ok(Response::Diagnostics { diagnostics }) => {
                if diagnostics.wintun_ready && diagnostics.xray_ready {
                    return Ok("TUN 服务已就绪！".to_owned());
                }
                let mut missing = Vec::new();
                if !diagnostics.wintun_ready {
                    missing.push("Wintun");
                }
                if !diagnostics.xray_ready {
                    missing.push("Xray");
                }
                return Err(format!("NetdService 已启动，但仍缺少组件：{}", missing.join("、")));
            }
            Ok(_) => {}
            Err(e) => last_err = e,
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    Err(format!(
        "NetdService 未能建立 IPC 连接（{last_err}）。请查看 Windows 事件查看器或重新运行安装包。"
    ))
}

fn find_file_recursive(dir: &std::path::Path, target_name: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(target_name))
            {
                return Some(path);
            }
        } else if path.is_dir() {
            if let Some(found) = find_file_recursive(&path, target_name) {
                return Some(found);
            }
        }
    }
    None
}

/// On-demand installer for the optional `sing-box` v1.14.7 extension core (GPL-3.0).
/// Installs immediately to `%LOCALAPPDATA%\Netd\sidecars\sing-box.exe` for zero-UAC
/// System Proxy usage, and also deploys a SHA-256 verified manifest to
/// `C:\ProgramData\Netd\sidecars\` so TUN mode (`NetdService`) can launch it safely.
#[cfg(windows)]
pub fn install_singbox_sync(local_path: Option<String>) -> Result<String, String> {
    const SINGBOX_VERSION: &str = "1.14.7";
    let user_sidecars = private_user_work_dir("sidecars");
    fs::create_dir_all(&user_sidecars).map_err(|e| format!("创建扩展核心目录失败: {e}"))?;
    let user_exe = user_sidecars.join("sing-box.exe");

    let stage = private_user_work_dir("singbox-stage");
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage).map_err(|e| format!("创建临时目录失败: {e}"))?;

    let staged_exe = if let Some(raw_local) = local_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let src = PathBuf::from(raw_local.trim_matches('"'));
        if !src.is_file() {
            let _ = fs::remove_dir_all(&stage);
            return Err(format!("未找到本地文件: {}", src.display()));
        }
        src
    } else {
        let active_proxy = active_http_proxy();
        let zip = stage.join("sing-box.zip");
        let extract_dir = stage.join("ext");
        let _ = fs::create_dir_all(&extract_dir);
        const SINGBOX_ZIP_SHA256: &str =
            "61b1041bf371c8c275fca15987419110a1a4f4fae3221d89b40c6b4b84cb9924";
        let url = format!(
            "https://github.com/SagerNet/sing-box/releases/download/v{SINGBOX_VERSION}/sing-box-{SINGBOX_VERSION}-windows-amd64.zip"
        );
        curl_download_file(&url, &zip, active_proxy.as_deref())?;
        let zip_hash = sha256_file_certutil(&zip)?;
        if zip_hash != SINGBOX_ZIP_SHA256 {
            let _ = fs::remove_dir_all(&stage);
            return Err(format!(
                "sing-box v{SINGBOX_VERSION} 压缩包 SHA-256 校验失败: 预期 {SINGBOX_ZIP_SHA256}, 实际 {zip_hash}"
            ));
        }
        let st = hidden_command("tar.exe")
            .args(["-xf", &zip.to_string_lossy(), "-C", &extract_dir.to_string_lossy()])
            .status()
            .map_err(|e| format!("解压 sing-box 失败: {e}"))?;
        if !st.success() {
            let _ = fs::remove_dir_all(&stage);
            return Err("解压 sing-box 压缩包失败".to_owned());
        }
        find_file_recursive(&extract_dir, "sing-box.exe")
            .ok_or_else(|| "压缩包中未找到 sing-box.exe".to_owned())?
    };

    // Stop any running local core before replacing user_exe so Windows doesn't throw sharing violation (OS Error 32)
    stop_local_core();
    fs::copy(&staged_exe, &user_exe).map_err(|e| format!("写入 sing-box.exe 失败: {e}"))?;

    let active_proxy = active_http_proxy();
    let rules_ready = ensure_singbox_rulesets(
        &user_sidecars,
        active_proxy.as_deref(),
        &["geosite-cn", "geoip-cn", "geosite-category-ads-all"],
        false,
    ) == 3;
    let rules_status = if rules_ready {
        ""
    } else {
        "。部分规则集尚未下载，使用对应规则前请更新规则库或手动补齐 .srs 文件"
    };

    let sha256 = sha256_file_certutil(&user_exe)?;
    let manifest = serde_json::json!({
        "name": "sing-box",
        "version": SINGBOX_VERSION,
        "license": "GPL-3.0-or-later",
        "executable_rel_path": "sidecars/sing-box.exe",
        "sha256": sha256,
    });
    let manifest_stage = stage.join("sing-box.manifest.json");
    fs::write(
        &manifest_stage,
        serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("生成 sing-box.manifest.json 失败: {e}"))?;

    // Also deploy to C:\ProgramData\Netd\sidecars for TUN mode NetdService verification
    let ps1 = stage.join("deploy-singbox.ps1");
    let exe_esc = user_exe.display().to_string().replace('\'', "''");
    let mf_esc = manifest_stage.display().to_string().replace('\'', "''");
    let mut ps_lines = vec![
        "$ErrorActionPreference = 'Stop'".to_owned(),
        "$wasRunning = $false".to_owned(),
        "$svc = Get-Service -Name 'NetdService' -ErrorAction SilentlyContinue".to_owned(),
        "if ($svc -and $svc.Status -ne 'Stopped') { $wasRunning = ($svc.Status -eq 'Running'); Stop-Service -Name 'NetdService' -Force -ErrorAction SilentlyContinue; try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15)) } catch {} }".to_owned(),
        "New-Item -ItemType Directory -Path 'C:\\ProgramData\\Netd\\sidecars' -Force | Out-Null".to_owned(),
        "& icacls.exe 'C:\\ProgramData\\Netd' /setowner '*S-1-5-32-544' /T /C | Out-Null".to_owned(),
        "if ($LASTEXITCODE -ne 0) { throw \"icacls /setowner failed ($LASTEXITCODE)\" }".to_owned(),
        "& icacls.exe 'C:\\ProgramData\\Netd' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null".to_owned(),
        "if ($LASTEXITCODE -ne 0) { throw \"icacls /grant failed ($LASTEXITCODE)\" }".to_owned(),
        format!("Copy-Item -LiteralPath '{exe_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\sing-box.exe' -Force"),
        format!("Copy-Item -LiteralPath '{mf_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\sing-box.manifest.json' -Force"),
    ];
    for srs in ["geosite-cn.srs", "geoip-cn.srs", "geosite-category-ads-all.srs"] {
        let src = user_sidecars.join(srs);
        if is_srs_file(&src) {
            let src_esc = src.display().to_string().replace('\'', "''");
            ps_lines.push(format!(
                "if (Test-Path -LiteralPath '{src_esc}') {{ Copy-Item -LiteralPath '{src_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\{srs}' -Force }}"
            ));
        }
    }
    ps_lines.push("if ($wasRunning) { Start-Service -Name 'NetdService' -ErrorAction SilentlyContinue }".to_owned());
    fs::write(&ps1, format!("\u{feff}{}", ps_lines.join("\r\n")))
        .map_err(|e| format!("生成部署脚本失败: {e}"))?;

    let ps1_esc = ps1.display().to_string().replace('\'', "''");
    let run_cmd = format!(
        "$p = Start-Process powershell.exe -Verb RunAs -PassThru -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"{ps1_esc}\"'; exit $p.ExitCode"
    );
    let elevated_ok = hidden_command("powershell.exe")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &run_cmd])
        .status()
        .is_ok_and(|s| s.success());
    let _ = fs::remove_dir_all(&stage);

    if elevated_ok {
        Ok(format!(
            "sing-box v{SINGBOX_VERSION} 扩展核心已部署到 TUN 服务目录（SHA-256: {}...）{rules_status}",
            &sha256[..12]
        ))
    } else {
        Ok(format!(
            "sing-box v{SINGBOX_VERSION} 已安装到用户目录（如需 TUN 模式请授权 UAC 安装）{rules_status}"
        ))
    }
}



struct LocalCoreHandle {
    child: std::process::Child,
    #[cfg(windows)]
    _job: Option<netd_sidecar::JobObject>,
    engine: String,
    started_at: std::time::Instant,
    access_log_path: Option<PathBuf>,
    clash_api: Option<String>,
}

static LOCAL_CORE_CHILD: OnceLock<Mutex<Option<LocalCoreHandle>>> = OnceLock::new();
static LOCAL_CLASH_CONN_IDS: OnceLock<Mutex<std::collections::HashMap<u64, String>>> =
    OnceLock::new();
static SYSPROXY_OP_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn local_core_slot() -> &'static Mutex<Option<LocalCoreHandle>> {
    LOCAL_CORE_CHILD.get_or_init(|| Mutex::new(None))
}

fn clash_conn_ids_slot() -> &'static Mutex<std::collections::HashMap<u64, String>> {
    LOCAL_CLASH_CONN_IDS.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

fn sysproxy_op_lock() -> &'static Mutex<()> {
    SYSPROXY_OP_LOCK.get_or_init(|| Mutex::new(()))
}

fn fnv1a_u64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    if h == 0 { 1 } else { h }
}

fn http_loopback_request(addr: &str, method: &str, path: &str) -> Option<String> {
    let sock_addr: std::net::SocketAddr = addr.parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(400)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(400)));
    let req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let raw = String::from_utf8_lossy(&buf);
    let (_, body) = raw.split_once("\r\n\r\n")?;
    Some(body.to_owned())
}

fn xray_logged_outbound(accepted: &str) -> Option<&str> {
    let (_, tags) = accepted.split_once(" [")?;
    let (tags, _) = tags.split_once(']')?;
    let outbound = tags
        .split_once(" ==> ")
        .or_else(|| tags.split_once(" -> "))
        .or_else(|| tags.split_once(" >> "))
        .map_or(tags, |(_, outbound)| outbound)
        .trim();
    (!outbound.is_empty()).then_some(outbound)
}

#[cfg(test)]
mod connection_tests {
    use super::xray_logged_outbound;

    #[test]
    fn reads_xray_outbound_without_fabricating_a_default() {
        for tags in ["[in ==> exit]", "[in -> exit]", "[in >> exit]", "[exit]"] {
            let line = format!("tcp:[2001:db8::1]:443 {tags} email:example");
            assert_eq!(xray_logged_outbound(&line), Some("exit"));
        }
        assert_eq!(xray_logged_outbound("tcp:example.test:443"), None);
    }
}

fn parse_xray_access_log_connections(path: &std::path::Path) -> Vec<ConnectionEntry> {
    let Ok(mut file) = fs::File::open(path) else {
        return Vec::new();
    };
    let limit = 32 * 1024;
    let Ok(metadata) = file.metadata() else {
        return Vec::new();
    };
    let mut bytes = Vec::new();
    if file.seek(SeekFrom::Start(metadata.len().saturating_sub(limit))).is_err()
        || file.take(limit).read_to_end(&mut bytes).is_err()
    {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut out: Vec<ConnectionEntry> = Vec::new();
    for (idx, line) in text.lines().rev().enumerate() {
        if out.len() >= 64 {
            break;
        }
        let Some((_, after_acc)) = line.split_once(" accepted ") else {
            continue;
        };
        let mut tokens = after_acc.split_whitespace();
        let Some(target_tok) = tokens.next() else {
            continue;
        };
        let (proto, address) = if let Some(rest) = target_tok.strip_prefix("tcp:") {
            ("tcp", rest.to_owned())
        } else if let Some(rest) = target_tok.strip_prefix("udp:") {
            ("udp", rest.to_owned())
        } else if let Ok(url) = url::Url::parse(target_tok)
            && matches!(url.scheme(), "http" | "https")
            && let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default())
        {
            ("tcp", format!("{host}:{port}"))
        } else {
            ("tcp", target_tok.to_owned())
        };
        let host_only = address
            .rsplit_once(':')
            .map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']'))
            .unwrap_or(&address);
        let route = xray_logged_outbound(after_acc).map(str::to_owned);
        let host = if host_only.parse::<std::net::IpAddr>().is_err() && !host_only.is_empty() {
            Some(host_only.to_owned())
        } else {
            None
        };
        out.push(ConnectionEntry {
            id: 900_000 + (idx as u64),
            protocol: proto.to_owned(),
            destination: address,
            active: false,
            tx_bytes: 0,
            rx_bytes: 0,
            process_name: Some("local-proxy".to_owned()),
            host,
            route,
            rule: None,
        });
    }
    out.reverse();
    out
}

fn fetch_clash_api_connections(addr: &str) -> Vec<ConnectionEntry> {
    let Some(body) = http_loopback_request(addr, "GET", "/connections") else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) else {
        return Vec::new();
    };
    let Some(arr) = val.get("connections").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut id_map = std::collections::HashMap::new();
    let mut out = Vec::with_capacity(arr.len().min(64));
    for item in arr.iter().take(64) {
        let uuid = item.get("id").and_then(serde_json::Value::as_str).unwrap_or("");
        let id = fnv1a_u64(uuid);
        if !uuid.is_empty() {
            id_map.insert(id, uuid.to_owned());
        }
        let meta = item.get("metadata");
        let proto = meta
            .and_then(|m| m.get("network"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("tcp")
            .to_owned();
        let host = meta
            .and_then(|m| m.get("host"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let dst_ip = meta
            .and_then(|m| m.get("destinationIP"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let dst_port = meta
            .and_then(|m| m.get("destinationPort"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let dest_host = if !dst_ip.is_empty() {
            dst_ip
        } else {
            host.as_deref().unwrap_or("?")
        };
        let destination = if dst_port.is_empty() {
            dest_host.to_owned()
        } else if dest_host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{dest_host}]:{dst_port}")
        } else {
            format!("{dest_host}:{dst_port}")
        };
        let route = item
            .get("chains")
            .and_then(serde_json::Value::as_array)
            .and_then(|a| a.first())
            .and_then(serde_json::Value::as_str)
            .filter(|tag| !tag.is_empty())
            .map(str::to_owned);
        let rule = item
            .get("rule")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|r| {
                let payload = item
                    .get("rulePayload")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if payload.is_empty() {
                    r.to_owned()
                } else {
                    format!("{r} ({payload})")
                }
            });
        let proc_name = meta
            .and_then(|m| m.get("processPath"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .and_then(|p| std::path::Path::new(p).file_name())
            .map(|f| f.to_string_lossy().into_owned());
        out.push(ConnectionEntry {
            id,
            protocol: proto,
            destination,
            active: true,
            tx_bytes: item.get("upload").and_then(serde_json::Value::as_u64).unwrap_or(0),
            rx_bytes: item.get("download").and_then(serde_json::Value::as_u64).unwrap_or(0),
            process_name: proc_name,
            host,
            route,
            rule,
        });
    }
    if let Ok(mut guard) = clash_conn_ids_slot().lock() {
        *guard = id_map;
    }
    out
}

pub fn local_core_connections() -> Vec<ConnectionEntry> {
    let (clash_api, access_log) = {
        let Ok(guard) = local_core_slot().lock() else {
            return Vec::new();
        };
        match guard.as_ref() {
            Some(h) => (h.clash_api.clone(), h.access_log_path.clone()),
            None => (None, None),
        }
    };
    if let Some(addr) = clash_api {
        let list = fetch_clash_api_connections(&addr);
        if !list.is_empty() {
            return list;
        }
    }
    if let Some(path) = access_log {
        return parse_xray_access_log_connections(&path);
    }
    Vec::new()
}

pub fn local_core_kill_connections(id: Option<u64>) -> Result<usize, String> {
    let clash_api = {
        let guard = local_core_slot()
            .lock()
            .map_err(|_| "本地代理内核锁异常".to_owned())?;
        guard.as_ref().and_then(|h| h.clash_api.clone())
    };
    if let Some(addr) = clash_api {
        if let Some(cid) = id {
            let uuid = clash_conn_ids_slot()
                .lock()
                .ok()
                .and_then(|m| m.get(&cid).cloned());
            if let Some(u) = uuid {
                let _ = http_loopback_request(&addr, "DELETE", &format!("/connections/{u}"));
                return Ok(1);
            }
            return Ok(0);
        } else {
            let _ = http_loopback_request(&addr, "DELETE", "/connections");
            return Ok(1);
        }
    }
    // For Xray/Hysteria2 in local-core mode, closing all connections resets the local core cleanly.
    if id.is_none() {
        let store = load_profiles()?;
        start_local_core_for_store(&store)?;
        return Ok(1);
    }
    Ok(0)
}

#[cfg(windows)]
fn read_process_io_bytes(child: &std::process::Child) -> (u64, u64) {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }
    unsafe extern "system" {
        fn GetProcessIoCounters(
            h_process: *mut core::ffi::c_void,
            lp_io_counters: *mut IoCounters,
        ) -> i32;
    }
    let mut counters = IoCounters::default();
    let ok = unsafe { GetProcessIoCounters(child.as_raw_handle(), &mut counters) };
    if ok != 0 {
        // Each proxied byte traverses the local sidecar twice (client <-> core <-> remote).
        (
            counters.write_transfer_count / 2,
            counters.read_transfer_count / 2,
        )
    } else {
        (0, 0)
    }
}

#[cfg(not(windows))]
fn read_process_io_bytes(_child: &std::process::Child) -> (u64, u64) {
    (0, 0)
}

fn fetch_clash_api_totals(addr: &str) -> Option<(u64, u64)> {
    let body = http_loopback_request(addr, "GET", "/connections")?;
    let val: serde_json::Value = serde_json::from_str(&body).ok()?;
    let tx = val.get("uploadTotal").and_then(serde_json::Value::as_u64)?;
    let rx = val.get("downloadTotal").and_then(serde_json::Value::as_u64)?;
    Some((tx, rx))
}

/// Returns `(engine_name, uptime_secs, tx_bytes, rx_bytes)` when the local
/// System Proxy sidecar is alive.
pub fn local_core_metrics() -> Option<(String, u64, u64, u64)> {
    let (engine, uptime, mut tx, mut rx, clash_api) = {
        let mut guard = local_core_slot().lock().ok()?;
        let handle = guard.as_mut()?;
        if !matches!(handle.child.try_wait(), Ok(None)) {
            *guard = None;
            return None;
        }
        let (tx, rx) = read_process_io_bytes(&handle.child);
        (
            handle.engine.clone(),
            handle.started_at.elapsed().as_secs(),
            tx,
            rx,
            handle.clash_api.clone(),
        )
    };
    if let Some(addr) = clash_api {
        if let Some((api_tx, api_rx)) = fetch_clash_api_totals(&addr) {
            tx = api_tx;
            rx = api_rx;
        }
    }
    Some((engine, uptime, tx, rx))
}

/// Downloads the latest `geoip.dat` and `geosite.dat` from `Loyalsoldier/v2ray-rules-dat`
/// into `%LOCALAPPDATA%\Netd\sidecars\` (and elevates once to sync `C:\ProgramData\Netd\sidecars\`
/// if the TUN service directory exists).
#[cfg(windows)]
pub fn update_geodata_sync() -> Result<String, String> {
    let active_proxy = active_http_proxy();
    let user_sidecars = private_user_work_dir("sidecars");
    fs::create_dir_all(&user_sidecars).map_err(|e| format!("创建规则库目录失败: {e}"))?;
    let stage = private_user_work_dir("geo-stage");
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage).map_err(|e| format!("创建临时目录失败: {e}"))?;

    for name in ["geoip.dat", "geosite.dat"] {
        let url = format!(
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/{name}"
        );
        let dst = stage.join(name);
        curl_download_file(&url, &dst, active_proxy.as_deref())?;
        let meta = fs::metadata(&dst).map_err(|e| format!("读取 {name} 大小失败: {e}"))?;
        if meta.len() < 64 * 1024 {
            let _ = fs::remove_dir_all(&stage);
            return Err(format!("下载的 {name} 文件过小（{} 字节），已中止更新", meta.len()));
        }
        fs::copy(&dst, user_sidecars.join(name))
            .map_err(|e| format!("写入用户目录 {name} 失败: {e}"))?;
    }

    let srs_tags = ["geosite-cn", "geoip-cn", "geosite-category-ads-all"];
    let _ = ensure_singbox_rulesets(&user_sidecars, active_proxy.as_deref(), &srs_tags, true);

    let mut pd_synced = false;
    let pd_sidecars = PathBuf::from(r"C:\ProgramData\Netd\sidecars");
    if pd_sidecars.is_dir() {
        let geoip_esc = stage.join("geoip.dat").to_string_lossy().replace('\'', "''");
        let geosite_esc = stage.join("geosite.dat").to_string_lossy().replace('\'', "''");
        let ps1 = stage.join("sync-geo.ps1");
        let mut ps_lines = vec![
            "$ErrorActionPreference = 'Stop'".to_owned(),
            format!("Copy-Item -LiteralPath '{geoip_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\geoip.dat' -Force"),
            format!("Copy-Item -LiteralPath '{geosite_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\geosite.dat' -Force"),
        ];
        for srs in ["geosite-cn.srs", "geoip-cn.srs", "geosite-category-ads-all.srs"] {
            let src = user_sidecars.join(srs);
            if is_srs_file(&src) {
                let src_esc = src.display().to_string().replace('\'', "''");
                ps_lines.push(format!(
                    "if (Test-Path -LiteralPath '{src_esc}') {{ Copy-Item -LiteralPath '{src_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\{srs}' -Force }}"
                ));
            }
        }
        let script = format!("\u{feff}{}", ps_lines.join("\r\n"));
        if fs::write(&ps1, script).is_ok() {
            let ps1_esc = ps1.to_string_lossy().replace('\'', "''");
            let elevate_cmd = format!(
                "$p = Start-Process powershell.exe -Verb RunAs -PassThru -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"{ps1_esc}\"'; exit $p.ExitCode"
            );
            pd_synced = hidden_command("powershell.exe")
                .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &elevate_cmd])
                .status()
                .is_ok_and(|s| s.success());
        }
    }

    let _ = fs::remove_dir_all(&stage);
    if pd_sidecars.is_dir() && !pd_synced {
        Ok("已更新用户目录 GeoIP / GeoSite 规则库（系统代理立即生效；TUN 服务目录未授权同步）".to_owned())
    } else {
        Ok("已更新最新 GeoIP / GeoSite 规则库，下次切换节点或重启代理生效".to_owned())
    }
}

pub fn stop_local_core() {
    if let Ok(mut guard) = local_core_slot().lock() {
        if let Some(mut handle) = guard.take() {
            let _ = handle.child.kill();
            let _ = handle.child.wait();
        }
    }
}

pub fn is_local_core_running() -> bool {
    if let Ok(mut guard) = local_core_slot().lock() {
        if let Some(ref mut handle) = *guard {
            if matches!(handle.child.try_wait(), Ok(None)) {
                return true;
            }
            *guard = None;
        }
    }
    false
}

fn find_sidecar_exe(filename: &str) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    let filename = filename.trim_end_matches(".exe").trim_end_matches("-windows-amd64");
    let user_sc = private_user_work_dir("sidecars").join(filename);
    if user_sc.is_file() {
        return Some(user_sc);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join("sidecars").join(filename);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    #[cfg(windows)]
    {
    let pd = PathBuf::from(r"C:\ProgramData\Netd\sidecars").join(filename);
    if pd.is_file() {
        return Some(pd);
    }
    let pf = PathBuf::from(r"C:\Program Files\Netd\sidecars").join(filename);
    if pf.is_file() {
        return Some(pf);
    }
    }
    #[cfg(target_os = "linux")]
    if let Some(path) = std::env::var_os("PATH") {
        use std::os::unix::fs::PermissionsExt;
        return std::env::split_paths(&path)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(filename))
            .find(|file| file.metadata().is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0));
    }
    None
}

pub fn start_local_core_for_store(store: &ProfileStore) -> Result<(), String> {
    // 1. Validate node and render config BEFORE stopping any running core.
    let active_id = store
        .active_id
        .as_deref()
        .ok_or_else(|| "请先选择一个节点".to_owned())?;
    let node = store
        .nodes
        .iter()
        .find(|n| n.id == active_id)
        .ok_or_else(|| "当前选中节点不存在".to_owned())?;

    let local_dir = private_user_work_dir("local-core");
    fs::create_dir_all(&local_dir).map_err(|e| format!("创建本地内核目录失败: {e}"))?;
    let access_log_path = local_dir.join("xray.access.log");
    let _ = fs::write(&access_log_path, b"");
    let clash_api_addr = TcpListener::bind("127.0.0.1:0")
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| format!("127.0.0.1:{}", a.port()))
        .unwrap_or_else(|| "127.0.0.1:19090".to_owned());
    let singbox_cache_path = local_dir
        .join("sing-box.cache.db")
        .to_string_lossy()
        .into_owned();

    let user_sidecars = private_user_work_dir("sidecars");
    let routing = &store.routing;
    let opts = RenderOptions {
        dns_server: routing.dns_server.clone().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "1.1.1.1".to_owned()),
        strict_dns: routing.strict_dns,
        exit_lock: routing.exit_lock,
        auto_bypass_lan: routing.auto_bypass_lan,
        allow_lan: routing.allow_lan,
        lan_auth: routing.lan_auth_pair(),
        route_mode: match routing.routing_mode.as_str() {
            "direct" => RouteMode::Direct,
            "global" => RouteMode::Global,
            "rule" => RouteMode::BypassCn,
            _ => if routing.bypass_cn { RouteMode::BypassCn } else { RouteMode::Global },
        },
        direct_domains: routing.direct_domains.clone(),
        proxy_domains: routing.proxy_domains.clone(),
        block_domains: routing.block_domains.clone(),
        block_ips: routing.block_ips.clone(),
        block_ads: routing.block_ads,
        direct_ips: routing.direct_ips.clone(),
        proxy_ips: routing.proxy_ips.clone(),
        bypass_apps: routing.bypass_apps.clone(),
        bypass_cidrs: routing.bypass_cidrs.clone(),
        serve_local_proxy: true,
        enable_app_routes: false,
        route_groups: routing.route_groups.clone(),
        node_latencies: routing.node_latencies.clone(),
        xray_access_log: Some(access_log_path.to_string_lossy().into_owned()),
        singbox_clash_api: Some(clash_api_addr.clone()),
        singbox_cache_file: Some(singbox_cache_path),
        singbox_ruleset_dir: Some(user_sidecars.to_string_lossy().into_owned()),
        singbox_managed_rulesets: true,
        ..RenderOptions::default()
    };
    let generated = render_node_configs_with_nodes(node, &store.nodes, &opts)
        .map_err(|e| format!("生成代理配置失败: {e}"))?;
    let cfg_json = generated
        .xray_json
        .ok_or_else(|| "当前节点协议暂不支持系统代理直出，请改用 TUN 模式".to_owned())?;
    let http_port = opts.sidecar_socks_port.saturating_add(1);

    let (exe_path, cfg_path, subcmd) = match generated.engine {
        EngineKind::SingBox => {
            let exe = find_sidecar_exe("sing-box.exe").ok_or_else(|| {
                "当前节点（或路由组/链式代理）需要 sing-box 扩展核心；请前往「设置 → 维护与诊断」一键安装扩展核心 (sing-box) 或本地导入"
                    .to_owned()
            })?;
            (exe, local_dir.join("sing-box.local.json"), "run")
        }
        EngineKind::Hysteria2 => {
            let exe = find_sidecar_exe("hysteria.exe")
                .or_else(|| find_sidecar_exe("hysteria-windows-amd64.exe"))
                .ok_or_else(|| "未找到内置代理内核 hysteria.exe，请使用安装包安装或检查 sidecars 目录".to_owned())?;
            (exe, local_dir.join("hysteria.local.json"), "client")
        }
        EngineKind::Xray => {
            let exe = find_sidecar_exe("xray.exe")
                .ok_or_else(|| "未找到内置代理内核 xray.exe，请使用安装包安装或检查 sidecars 目录".to_owned())?;
            (exe, local_dir.join("xray.local.json"), "run")
        }
        EngineKind::DirectSocks5 => {
            return Err("当前节点协议暂不支持系统代理直出，请改用 TUN 模式".to_owned());
        }
    };

    if generated.engine == EngineKind::SingBox {
        let mut needed = Vec::new();
        if opts.route_mode == RouteMode::BypassCn {
            needed.extend(["geosite-cn", "geoip-cn"]);
        }
        if opts.block_ads && opts.route_mode != RouteMode::Direct {
            needed.push("geosite-category-ads-all");
        }
        if needed.iter().any(|tag| !is_srs_file(&user_sidecars.join(format!("{tag}.srs")))) {
            let proxy = active_http_proxy();
            ensure_singbox_rulesets(&user_sidecars, proxy.as_deref(), &needed, false);
            let missing: Vec<_> = needed.into_iter()
                .filter(|tag| !is_srs_file(&user_sidecars.join(format!("{tag}.srs"))))
                .map(|tag| format!("{tag}.srs"))
                .collect();
            if !missing.is_empty() {
                return Err(format!(
                    "sing-box 缺少规则集：{}。联网下载后放入 {}，再重试连接。",
                    missing.join("、"),
                    user_sidecars.display()
                ));
            }
        }
    }

    // 2. Serialize stop -> write -> spawn -> JobObject bind -> port probe under the lock.
    let mut guard = local_core_slot()
        .lock()
        .map_err(|_| "本地代理内核锁异常".to_owned())?;
    if let Some(mut old) = guard.take() {
        let _ = old.child.kill();
        let _ = old.child.wait();
    }
    for port in [opts.sidecar_socks_port, http_port] {
        TcpListener::bind(("127.0.0.1", port)).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AddrInUse {
                format!("本地端口 {port} 已被占用。请关闭占用该端口的应用，然后重试。")
            } else {
                format!("本地代理端口 {port} 不可用：{error}")
            }
        })?;
    }
    if generated.engine == EngineKind::SingBox {
        TcpListener::bind(&clash_api_addr)
            .map_err(|error| format!("连接诊断端口 {clash_api_addr} 不可用：{error}"))?;
    }
    fs::write(&cfg_path, cfg_json).map_err(|e| format!("写入本地内核配置失败: {e}"))?;

    let mut cmd = hidden_command(&exe_path.to_string_lossy());
    cmd.args([subcmd, "-c", &cfg_path.to_string_lossy()]);
    if generated.engine == EngineKind::SingBox {
        // Keep sing-box CWD inside the writable user directory (never read-only Program Files).
        cmd.current_dir(&local_dir);
    } else if let Some(sidecar_dir) = exe_path.parent() {
        cmd.current_dir(sidecar_dir);
    }
    if generated.engine == EngineKind::Xray {
        let user_sidecars = private_user_work_dir("sidecars");
        if user_sidecars.join("geoip.dat").is_file() && user_sidecars.join("geosite.dat").is_file() {
            cmd.env("XRAY_LOCATION_ASSET", &user_sidecars);
        }
    }
    let stderr_path = local_dir.join("core.stderr.log");
    let (stdout_stdio, stderr_stdio) = match fs::File::create(&stderr_path) {
        Ok(f) => {
            let out = f
                .try_clone()
                .map(std::process::Stdio::from)
                .unwrap_or_else(|_| std::process::Stdio::null());
            (out, std::process::Stdio::from(f))
        }
        Err(_) => (std::process::Stdio::null(), std::process::Stdio::null()),
    };
    cmd.stdin(std::process::Stdio::null())
        .stdout(stdout_stdio)
        .stderr(stderr_stdio);

    #[cfg(target_os = "linux")]
    let spawned = spawn_local_child(cmd);
    #[cfg(windows)]
    let spawned = cmd.spawn();
    let mut child = spawned.map_err(|e| format!("启动本地代理内核失败: {e}"))?;
    #[cfg(windows)]
    let job = {
        use std::os::windows::io::AsRawHandle;
        match netd_sidecar::JobObject::new() {
            Ok(j) => {
                let _ = j.assign(child.as_raw_handle());
                Some(j)
            }
            Err(_) => None,
        }
    };

    let read_core_err = || -> String {
        fs::read(&stderr_path)
            .ok()
            .map(|b| {
                let start = b.len().saturating_sub(600);
                let clean = strip_ansi_codes(&String::from_utf8_lossy(&b[start..]));
                clean
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .rev()
                    .take(2)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join(" | ")
            })
            .unwrap_or_default()
    };

    // Both inbound ports must be ready before reporting a successful start.
    // sing-box may fetch remote SRS rule-sets on first launch, so give it a generous window.
    let ports = [opts.sidecar_socks_port, http_port];
    let wait_secs = if generated.engine == EngineKind::SingBox { 18 } else { 4 };
    let deadline = std::time::Instant::now() + Duration::from_secs(wait_secs);
    let mut ready = false;
    while std::time::Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            let detail = read_core_err();
            let extra = if detail.is_empty() { String::new() } else { format!("：{detail}") };
            return Err(format!(
                "本地代理内核启动后立即退出（退出码 {:?}）{extra}",
                status.code()
            ));
        }
        if ports.iter().all(|port| {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], *port));
            TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok()
        }) {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    if !ready {
        let _ = child.kill();
        let _ = child.wait();
        let detail = read_core_err();
        let extra = if detail.is_empty() { String::new() } else { format!("：{detail}") };
        return Err(format!(
            "本地代理内核未能就绪（SOCKS5 {}、HTTP {http_port}）{extra}",
            opts.sidecar_socks_port
        ));
    }

    let engine_label = match generated.engine {
        EngineKind::Xray => "xray",
        EngineKind::Hysteria2 => "hysteria2",
        EngineKind::SingBox => "sing-box",
        EngineKind::DirectSocks5 => "socks5",
    }
    .to_owned();
    *guard = Some(LocalCoreHandle {
        child,
        #[cfg(windows)]
        _job: job,
        engine: engine_label,
        started_at: std::time::Instant::now(),
        access_log_path: if generated.engine == EngineKind::Xray {
            Some(access_log_path)
        } else {
            None
        },
        clash_api: if generated.engine == EngineKind::SingBox {
            Some(clash_api_addr)
        } else {
            None
        },
    });
    Ok(())
}

#[cfg(windows)]
pub async fn apply_takeover_mode(mode: &str) -> Result<String, String> {
    let _guard = WINDOWS_PROXY_OPERATION.lock().await;
    if mode == "off" {
        stop_local_core();
        if let Ok(d) = fetch_diagnostics().await {
            if d.phase == Phase::Active {
                netd_stop().await?;
            }
        }
        tokio::task::spawn_blocking(sysproxy_disable)
            .await
            .map_err(|e| e.to_string())??;
        // Preserve store.routing.takeover_mode ("sysproxy" or "tun") so the UI pill and power button stay aligned.
        return Ok("已断开接管，系统网络已还原".to_owned());
    }
    let store = load_profiles()?;
    let tun_config = if mode == "tun" {
        if let Some(id) = store.active_id.as_deref() {
            let node = store.nodes.iter().find(|node| node.id == id)
                .ok_or_else(|| "未找到当前节点".to_owned())?;
            let rendered = render_node_configs_with_nodes(
                node,
                &store.nodes,
                &tun_render_options(store.routing.clone()),
            )
            .map_err(|error| error.to_string())?;
            Some(rendered)
        } else {
            None
        }
    } else {
        None
    };

    let was_tun = fetch_diagnostics().await.is_ok_and(|d| d.phase == Phase::Active);
    let was_local = is_local_core_running();
    let previous_proxy = sysproxy_status()?;
    match change_takeover_mode(mode, &store, tun_config).await {
        Ok(message) => Ok(message),
        Err(error) if matches!(mode, "tun" | "port" | "sysproxy") => {
            match restore_takeover(&store, was_tun, was_local, previous_proxy).await {
                Ok(()) => Err(error),
                Err(restore) => Err(format!("{error}；恢复原接管状态失败：{restore}")),
            }
        }
        Err(error) => Err(error),
    }
}

#[cfg(windows)]
async fn restore_takeover(
    store: &ProfileStore,
    was_tun: bool,
    was_local: bool,
    previous_proxy: SysProxyStatus,
) -> Result<(), String> {
    let tun_active = fetch_diagnostics().await.is_ok_and(|d| d.phase == Phase::Active);
    if tun_active && !was_tun {
        netd_stop().await?;
    }
    if !was_local {
        stop_local_core();
    } else if !is_local_core_running() {
        let previous = store.clone();
        tokio::task::spawn_blocking(move || start_local_core_for_store(&previous))
            .await
            .map_err(|error| error.to_string())??;
    }
    tokio::task::spawn_blocking(move || {
        if previous_proxy.journal_active && previous_proxy.enabled {
            let server = previous_proxy.server.ok_or_else(|| "原系统代理地址缺失".to_owned())?;
            sysproxy_enable(server).map(|_| ())
        } else {
            sysproxy_disable().map(|_| ())
        }
    })
    .await
    .map_err(|error| error.to_string())??;
    if was_tun && !tun_active && netd_start().await? != Phase::Active {
        return Err("原 TUN 会话未恢复运行".to_owned());
    }
    let mut routing = load_profiles()?.routing;
    if routing.takeover_mode != store.routing.takeover_mode {
        routing.takeover_mode = store.routing.takeover_mode.clone();
        save_routing_prefs(routing)?;
    }
    Ok(())
}

#[cfg(windows)]
async fn change_takeover_mode(
    mode: &str,
    store: &ProfileStore,
    tun_config: Option<netd_profiles::GeneratedConfigs>,
) -> Result<String, String> {
    match mode {
        "sysproxy" => {
            if let Ok(d) = fetch_diagnostics().await {
                if d.phase == Phase::Active {
                    netd_stop().await?;
                }
            }
            let store_for_core = store.clone();
            tokio::task::spawn_blocking(move || {
                start_local_core_for_store(&store_for_core)?;
                if let Err(e) = sysproxy_enable("127.0.0.1:10809".to_owned()) {
                    stop_local_core();
                    return Err(e);
                }
                Ok::<(), String>(())
            })
            .await
            .map_err(|e| e.to_string())??;
            let mut routing = load_profiles()?.routing;
            routing.takeover_mode = "sysproxy".to_owned();
            save_routing_prefs(routing)?;
            Ok("已开启系统代理（127.0.0.1:10809 · 浏览器即时生效）".to_owned())
        }
        "port" => {
            if let Ok(d) = fetch_diagnostics().await {
                if d.phase == Phase::Active {
                    netd_stop().await?;
                }
            }
            let store_for_core = store.clone();
            tokio::task::spawn_blocking(move || {
                sysproxy_disable()?;
                start_local_core_for_store(&store_for_core)?;
                Ok::<(), String>(())
            })
            .await
            .map_err(|e| e.to_string())??;
            let mut routing = load_profiles()?.routing;
            routing.takeover_mode = "port".to_owned();
            save_routing_prefs(routing)?;
            Ok("已开启仅本地端口模式（SOCKS5 :10808 / HTTP :10809，不改系统代理）".to_owned())
        }
        "tun" => {
            if let Some(config) = tun_config {
                match send_command(Command::ApplyConfig {
                    netd_toml: config.netd_toml,
                    xray_json: config.xray_json,
                    restart_if_active: true,
                }).await? {
                    Response::Ok { .. } | Response::Diagnostics { .. } => {}
                    Response::Error { message } => return Err(message),
                    _ => return Err("应用 TUN 配置响应异常".to_owned()),
                }
            }
            stop_local_core();
            tokio::task::spawn_blocking(sysproxy_disable)
                .await
                .map_err(|error| error.to_string())??;
            if netd_start().await? != Phase::Active {
                return Err("TUN 未进入运行状态".to_owned());
            }
            let mut routing = load_profiles()?.routing;
            routing.takeover_mode = "tun".to_owned();
            save_routing_prefs(routing)?;
            Ok("已开启 TUN 虚拟网卡全系统接管".to_owned())
        }
        other => Err(format!("未知接管模式: {other}")),
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct QuickTakeoverState {
    pub sysproxy: SysProxyStatus,
    pub local_core_running: bool,
}

pub fn quick_takeover_state() -> QuickTakeoverState {
    QuickTakeoverState {
        sysproxy: sysproxy_status().unwrap_or(SysProxyStatus {
            enabled: false,
            server: None,
            journal_active: false,
        }),
        local_core_running: is_local_core_running(),
    }
}

#[cfg(windows)]
pub fn sysproxy_status() -> Result<SysProxyStatus, String> {
    let _op_guard = sysproxy_op_lock()
        .lock()
        .map_err(|_| "系统代理锁异常".to_owned())?;
    let mut backend = WindowsSysProxy::new();
    let journal = SysProxyJournal::open(
        default_journal_path().map_err(|e| format!("解析代理日志失败: {e}"))?,
    )
    .map_err(|e| format!("打开代理日志失败: {e}"))?;
    let state = backend.read().map_err(|e| format!("读取系统代理失败: {e}"))?;
    Ok(SysProxyStatus {
        journal_active: journal.is_active(),
        enabled: state.enabled,
        server: state.server,
    })
}

#[cfg(windows)]
pub fn sysproxy_enable(server: String) -> Result<SysProxyStatus, String> {
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return Err("代理地址不能为空".to_owned());
    }
    {
        let _op_guard = sysproxy_op_lock()
            .lock()
            .map_err(|_| "系统代理锁异常".to_owned())?;
        let mut backend = WindowsSysProxy::new();
        let mut journal = SysProxyJournal::open(
            default_journal_path().map_err(|e| format!("解析代理日志失败: {e}"))?,
        )
        .map_err(|e| format!("打开代理日志失败: {e}"))?;
        journal
            .apply(
                &mut backend,
                ProxyState {
                    enabled: true,
                    server: Some(trimmed.to_owned()),
                    bypass: Some(DEFAULT_BYPASS.to_owned()),
                },
            )
            .map_err(|e| format!("启用系统代理失败: {e}"))?;
    }
    sysproxy_status()
}

#[cfg(windows)]
pub fn sysproxy_disable() -> Result<SysProxyStatus, String> {
    {
        let _op_guard = sysproxy_op_lock()
            .lock()
            .map_err(|_| "系统代理锁异常".to_owned())?;
        let mut backend = WindowsSysProxy::new();
        let mut journal = SysProxyJournal::open(
            default_journal_path().map_err(|e| format!("解析代理日志失败: {e}"))?,
        )
        .map_err(|e| format!("打开代理日志失败: {e}"))?;
        journal
            .restore(&mut backend)
            .map_err(|e| format!("还原系统代理失败: {e}"))?;
    }
    sysproxy_status()
}

#[cfg(windows)]
pub fn uwp_status() -> Result<netd_sysproxy::uwp::UwpLoopbackStatus, String> {
    let path = netd_sysproxy::uwp::default_uwp_journal_path().map_err(|e| e.to_string())?;
    netd_sysproxy::uwp::status(&path).map_err(|e| e.to_string())
}

#[cfg(windows)]
pub fn uwp_exempt() -> Result<netd_sysproxy::uwp::UwpLoopbackStatus, String> {
    let path = netd_sysproxy::uwp::default_uwp_journal_path().map_err(|e| e.to_string())?;
    netd_sysproxy::uwp::exempt_all(&path).map_err(|e| e.to_string())
}

#[cfg(windows)]
pub fn autostart_status() -> bool {
    hidden_command("reg.exe")
        .args(["query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "NetdDesktop"])
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(windows)]
pub fn autostart_set(enabled: bool) -> Result<bool, String> {
    if enabled {
        let exe = std::env::current_exe().map_err(|e| format!("解析路径失败: {e}"))?;
        let cmd = format!("\"{}\" --minimized", exe.display());
        let st = hidden_command("reg.exe")
            .args([
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "NetdDesktop",
                "/t",
                "REG_SZ",
                "/d",
                &cmd,
                "/f",
            ])
            .status()
            .map_err(|e| format!("设置自启失败: {e}"))?;
        if !st.success() {
            return Err("写入注册表自启项失败".to_owned());
        }
        Ok(true)
    } else {
        let _ = hidden_command("reg.exe")
            .args([
                "delete",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "NetdDesktop",
                "/f",
            ])
            .status();
        Ok(false)
    }
}

pub fn git_proxy_status() -> Option<String> {
    let out = hidden_command("git")
        .args(["config", "--global", "--get", "http.proxy"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if val.is_empty() { None } else { Some(val) }
}

pub fn git_proxy_set(proxy: Option<String>) -> Result<Option<String>, String> {
    if let Some(url) = proxy.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        for key in ["http.proxy", "https.proxy"] {
            let st = hidden_command("git")
                .args(["config", "--global", key, &url])
                .status()
                .map_err(|e| format!("设置 git {key} 失败: {e}"))?;
            if !st.success() {
                return Err(format!("设置 git {key} 失败"));
            }
        }
        Ok(Some(url))
    } else {
        for key in ["http.proxy", "https.proxy"] {
            let _ = hidden_command("git")
                .args(["config", "--global", "--unset-all", key])
                .status();
        }
        Ok(None)
    }
}

pub fn export_backup() -> Result<String, String> {
    let path = default_store_path().map_err(|e| e.to_string())?;
    let store = ProfileStore::load(&path).map_err(|e| e.to_string())?;
    let json = store.export_json_pretty().map_err(|e| e.to_string())?;
    let out = path
        .parent()
        .ok_or_else(|| "missing parent dir".to_owned())?
        .join("netd-profiles-backup.json");
    fs::write(&out, json).map_err(|e| e.to_string())?;
    Ok(out.to_string_lossy().into_owned())
}

pub fn restore_default_backup() -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| e.to_string())?;
    let backup = path
        .parent()
        .ok_or_else(|| "missing parent dir".to_owned())?
        .join("netd-profiles-backup.json");
    if !backup.exists() {
        return Err(format!("未找到默认备份文件：{}", backup.display()));
    }
    let text = fs::read_to_string(&backup).map_err(|e| e.to_string())?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        store.import_json_backup(&text)?;
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
}

pub fn open_data_dir(sidecars: bool) -> Result<String, String> {
    let mut dir = default_data_dir().map_err(|e| e.to_string())?;
    if sidecars {
        dir.push("sidecars");
    }
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    StdCommand::new(if cfg!(windows) { "explorer.exe" } else { "xdg-open" })
        .arg(&dir)
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(dir.to_string_lossy().into_owned())
}

pub fn open_release_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if !netd_profiles::update::is_trusted_release_url(trimmed) {
        return Err("不支持的外部链接".to_owned());
    }
    #[cfg(target_os = "linux")]
    return StdCommand::new("xdg-open").arg(trimmed).spawn().map(|_| ()).map_err(|e| e.to_string());
    #[cfg(windows)]
    {
    let url_esc = trimmed.replace('\'', "''");
    hidden_command("powershell.exe")
        .args([
            "-NoProfile",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &format!("Start-Process -FilePath '{url_esc}'"),
        ])
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
    }
}

fn active_http_proxy() -> Option<String> {
    if is_local_core_running() {
        return Some("http://127.0.0.1:10809".to_owned());
    }
    sysproxy_status().ok().and_then(|sp| {
        if sp.enabled {
            sp.server
                .filter(|s| !s.trim().is_empty())
                .map(|s| if s.contains("://") { s } else { format!("http://{s}") })
        } else {
            None
        }
    })
}

pub fn check_updates_sync() -> Result<netd_profiles::update::UpdateInfo, String> {
    let proxy = active_http_proxy();
    netd_profiles::update::check_latest_release_with_proxy(env!("CARGO_PKG_VERSION"), proxy.as_deref())
        .map_err(|e| format!("检查更新失败: {e}"))
}

#[cfg(windows)]
pub fn download_and_install_update_sync(
    installer_url: String,
    sha256sums_url: Option<String>,
    filename: String,
) -> Result<String, String> {
    if !netd_profiles::update::is_trusted_asset_url(&installer_url) {
        return Err("拒绝下载非官方发布源的安装包".to_owned());
    }
    let sums_url = sha256sums_url
        .filter(|u| netd_profiles::update::is_trusted_asset_url(u))
        .ok_or_else(|| "缺少官方 SHA256SUMS.txt 校验清单，已拒绝安装未校验更新".to_owned())?;

    let safe_name = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .collect::<String>();
    if !safe_name.starts_with("Netd-Setup-") || !safe_name.ends_with(".exe") {
        return Err("无效的安装包文件名".to_owned());
    }
    let dir = private_user_work_dir("updates");
    fs::create_dir_all(&dir).map_err(|e| format!("创建更新目录失败: {e}"))?;
    let exe_path = dir.join(&safe_name);
    let sums_path = dir.join("SHA256SUMS.txt");
    let proxy = active_http_proxy();
    curl_download_file(&installer_url, &exe_path, proxy.as_deref())?;
    curl_download_file(&sums_url, &sums_path, proxy.as_deref()).map_err(|e| {
        let _ = fs::remove_file(&exe_path);
        format!("下载 SHA256SUMS.txt 失败，已中止更新: {e}")
    })?;

    let text = fs::read_to_string(&sums_path).map_err(|e| {
        let _ = fs::remove_file(&exe_path);
        format!("读取 SHA256SUMS.txt 失败: {e}")
    })?;
    let expected = text
        .lines()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            let hash = parts.next()?;
            let name = parts.next()?.trim_start_matches('*');
            (name == safe_name && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()))
                .then(|| hash.to_ascii_lowercase())
        })
        .ok_or_else(|| {
            let _ = fs::remove_file(&exe_path);
            format!("SHA256SUMS.txt 中未找到 {safe_name} 的校验值，已中止更新")
        })?;
    let actual = sha256_file_certutil(&exe_path).map_err(|e| {
        let _ = fs::remove_file(&exe_path);
        e
    })?;
    if actual != expected {
        let _ = fs::remove_file(&exe_path);
        return Err("安装包 SHA-256 校验不匹配，已中止更新".to_owned());
    }

    // Cleanly stop local core and restore WinINet system proxy before installer kills desktop
    stop_local_core();
    restore_sysproxy_if_active();

    let exe_esc = exe_path.display().to_string().replace('\'', "''");
    let launch_cmd = format!(
        "Start-Process -FilePath '{exe_esc}' -Verb RunAs -ArgumentList '/SILENT','/CLOSEAPPLICATIONS','/RESTARTAPPLICATIONS','/RELAUNCH'"
    );
    let st = hidden_command("powershell.exe")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &launch_cmd])
        .status()
        .map_err(|e| format!("启动安装程序失败: {e}"))?;
    if !st.success() {
        return Err("未完成更新授权（请在 UAC 弹窗点击“是”）".to_owned());
    }
    Ok("安装包已校验并启动覆盖升级，稍后将自动重启 Netd".to_owned())
}

#[cfg(windows)]
pub fn read_clipboard_sync() -> Result<String, String> {
    let out = hidden_command("powershell.exe")
        .args([
            "-NoProfile",
            "-Command",
            "[Console]::OutputEncoding = [Text.Encoding]::UTF8; Get-Clipboard -Raw",
        ])
        .output()
        .map_err(|e| format!("读取剪贴板失败: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn find_closing_quote_support(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

pub fn redact_support_text(raw: &str) -> String {
    const KEYS: &[&str] = &[
        "obfs_password",
        "obfs-password",
        "private_key",
        "public_key",
        "password",
        "passwd",
        "secret",
        "token",
        "auth",
        "pass",
        "uuid",
        "pbk",
        "sid",
    ];
    let bytes = raw.as_bytes();
    let lower = raw.to_ascii_lowercase();
    let lb = lower.as_bytes();
    let mut pass1 = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        let mut matched = false;
        if bytes[i] == b'"' {
            let ke = find_closing_quote_support(bytes, i + 1, b'"');
            if ke < bytes.len() && KEYS.iter().any(|k| *k == &lower[i + 1..ke]) {
                let mut j = ke + 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'"' {
                        let ve = find_closing_quote_support(bytes, j + 1, b'"');
                        pass1.push_str(&raw[i..=j]);
                        pass1.push_str("[REDACTED]");
                        if ve < bytes.len() {
                            pass1.push('"');
                            i = ve + 1;
                        } else {
                            i = bytes.len();
                        }
                        matched = true;
                    }
                }
            }
        }
        if !matched {
            let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_' && bytes[i - 1] != b'-');
            if prev_ok {
                for key in KEYS {
                    let klen = key.len();
                    if i + klen < lb.len() && &lb[i..i + klen] == key.as_bytes() {
                        let mut j = i + klen;
                        while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                            j += 1;
                        }
                        if j < bytes.len() && bytes[j] == b'=' {
                            j += 1;
                            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                                j += 1;
                            }
                            if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                                let q = bytes[j];
                                let ve = find_closing_quote_support(bytes, j + 1, q);
                                pass1.push_str(&raw[i..=j]);
                                pass1.push_str("[REDACTED]");
                                if ve < bytes.len() {
                                    pass1.push(q as char);
                                    i = ve + 1;
                                } else {
                                    i = bytes.len();
                                }
                            } else {
                                let mut ve = j;
                                while ve < bytes.len()
                                    && !bytes[ve].is_ascii_whitespace()
                                    && !matches!(bytes[ve], b'&' | b',' | b';' | b')' | b']' | b'}' | b'#' | b'"' | b'\'')
                                {
                                    ve += 1;
                                }
                                pass1.push_str(&raw[i..j]);
                                pass1.push_str("[REDACTED]");
                                i = ve;
                            }
                            matched = true;
                            break;
                        }
                    }
                }
            }
        }
        if !matched {
            let ch = raw[i..].chars().next().unwrap_or('\0');
            pass1.push(ch);
            i += ch.len_utf8();
        }
    }

    let mut out = String::with_capacity(pass1.len());
    let mut chars = pass1.char_indices().peekable();
    while let Some((start, ch)) = chars.peek().copied() {
        if ch.is_whitespace() {
            out.push(ch);
            chars.next();
            continue;
        }
        let mut end = pass1.len();
        while let Some((idx, c)) = chars.peek().copied() {
            if c.is_whitespace() {
                end = idx;
                break;
            }
            chars.next();
        }
        let tok = &pass1[start..end];
        if let Some(sp) = tok.find("://") {
            let rest = &tok[sp + 3..];
            if let Some(at) = rest.find('@') {
                out.push_str(&format!("{}://[REDACTED]@{}", &tok[..sp], &rest[at + 1..]));
                continue;
            }
        }
        let trim_pred = |c: char| !c.is_ascii_alphanumeric() && c != '-';
        let st = tok.find(|c: char| !trim_pred(c)).unwrap_or(tok.len());
        let en = tok.rfind(|c: char| !trim_pred(c)).map_or(st, |p| p + 1);
        let core = &tok[st..en];
        let is_uuid = core.len() == 36
            && core.as_bytes().iter().enumerate().all(|(idx, b)| {
                if matches!(idx, 8 | 13 | 18 | 23) { *b == b'-' } else { b.is_ascii_hexdigit() }
            });
        if en > st && is_uuid {
            out.push_str(&format!("{}[REDACTED-UUID]{}", &tok[..st], &tok[en..]));
        } else {
            out.push_str(tok);
        }
    }
    out
}

fn read_tail_redacted(path: &Path, max_bytes: usize) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let offset = len.saturating_sub(max_bytes as u64);
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = Vec::new();
    file.take(max_bytes as u64).read_to_end(&mut bytes).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(redact_support_text(trimmed))
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SupportBundleResult {
    pub path: String,
    pub size_bytes: u64,
    pub generated_at_secs: u64,
    pub included_sections: Vec<String>,
    pub redacted: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct McpDesktopState {
    pub policy: String,
    pub pending_approvals: Vec<McpApprovalTicket>,
    pub recent_audit: Vec<McpAuditEntry>,
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(crate) fn sanitize_dns_for_support(dns: Option<&str>) -> Option<String> {
    let raw = dns?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some((scheme, rest)) = raw.split_once("://") {
        let lower_scheme = scheme.to_ascii_lowercase();
        if matches!(lower_scheme.as_str(), "https" | "http" | "tls" | "quic" | "h3") {
            let (authority_raw, tail) = rest.split_once(['/', '?', '#']).map_or((rest, ""), |(a, _)| (a, &rest[a.len()..]));
            let host_only = authority_raw
                .rsplit_once('@')
                .map_or(authority_raw.to_owned(), |(_, host)| format!("[REDACTED]@{host}"));
            let path_part = tail.split(['?', '#']).next().unwrap_or("");
            let sanitized_path = if path_part.is_empty() || path_part == "/" {
                String::new()
            } else if path_part == "/dns-query" && !tail.contains('?') && !tail.contains('#') {
                "/dns-query".to_owned()
            } else {
                "/[REDACTED]".to_owned()
            };
            return Some(redact_support_text(&format!("{lower_scheme}://{host_only}{sanitized_path}")));
        }
    }
    Some(redact_support_text(raw))
}

pub async fn export_support_bundle() -> Result<SupportBundleResult, String> {
    let env_status = environment_status();
    let mut diag = fetch_diagnostics().await.ok();
    if let Some(d) = diag.as_mut() {
        d.last_error = d.last_error.as_deref().map(redact_support_text);
    }
    let conns = fetch_connections().await.unwrap_or_default();
    let mut logs = fetch_logs().await.unwrap_or_default();
    for entry in &mut logs {
        entry.message = redact_support_text(&entry.message);
    }
    let store = load_profiles().ok();
    let shadows_count = store
        .as_ref()
        .map(|s| detect_rule_shadows(&s.routing, &s.nodes).len())
        .unwrap_or(0);
    let routing_summary = store.as_ref().map(|s| {
        let r = &s.routing;
        serde_json::json!({
            "takeover_mode": r.takeover_mode,
            "routing_mode": r.routing_mode,
            "fake_ip": r.fake_ip,
            "allow_lan": r.allow_lan,
            "lan_auth_enabled": r.lan_auth_pair().is_some(),
            "strict_dns": r.strict_dns,
            "exit_lock": r.exit_lock,
            "auto_failover": r.auto_failover,
            "block_ads": r.block_ads,
            "nodes_count": s.nodes.len(),
            "subscriptions_count": s.subscriptions.len(),
            "route_groups_count": r.route_groups.len(),
            "rule_shadows_count": shadows_count,
            "mcp_write_policy": normalize_mcp_policy(&r.mcp_write_policy).unwrap_or("deny"),
            "dns_server": sanitize_dns_for_support(r.dns_server.as_deref()),
        })
    });
    let dir = default_data_dir().map_err(|e| e.to_string())?;
    let crash_log_tail = read_tail_redacted(&dir.join("crash.log"), 16 * 1024);
    let local_core_stderr_tail = read_tail_redacted(
        &private_user_work_dir("local-core").join("core.stderr.log"),
        8 * 1024,
    );
    let mcp_audit_tail = read_tail_redacted(&dir.join("mcp-audit.log"), 8 * 1024);

    #[cfg(windows)]
    let (service_error_log, journal_exists, journal_phase) = {
        let pd = Path::new(r"C:\ProgramData\Netd");
        let svc_err = read_tail_redacted(&pd.join("service-error.log"), 8 * 1024);
        let j_path = pd.join("journal.json");
        let j_exists = j_path.is_file();
        let j_phase = fs::read_to_string(&j_path)
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|v| v.get("phase").and_then(|p| p.as_str()).map(str::to_owned));
        (svc_err, Some(j_exists), j_phase)
    };
    #[cfg(not(windows))]
    let (service_error_log, journal_exists, journal_phase): (Option<String>, Option<bool>, Option<String>) =
        (None, None, None);

    let mut included_sections = vec!["environment".to_owned()];
    if routing_summary.is_some() {
        included_sections.push("routing_summary".to_owned());
    }
    if diag.is_some() {
        included_sections.push("diagnostics".to_owned());
    }
    if !conns.is_empty() {
        included_sections.push("connections".to_owned());
    }
    if !logs.is_empty() {
        included_sections.push("recent_logs".to_owned());
    }
    if crash_log_tail.is_some() {
        included_sections.push("crash_log".to_owned());
    }
    if local_core_stderr_tail.is_some() {
        included_sections.push("local_core_stderr".to_owned());
    }
    if mcp_audit_tail.is_some() {
        included_sections.push("mcp_audit".to_owned());
    }
    if service_error_log.is_some() {
        included_sections.push("service_error_log".to_owned());
    }
    if journal_exists.is_some() {
        included_sections.push("journal_status".to_owned());
    }

    let generated_at_secs = now_unix_secs();
    let bundle = serde_json::json!({
        "generated_at_secs": generated_at_secs,
        "app_version": env!("CARGO_PKG_VERSION"),
        "ui_engine": "tauri",
        "platform": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "wintun_ready": env_status.wintun_ready,
        "xray_ready": env_status.xray_ready,
        "singbox_ready": env_status.singbox_ready,
        "config_ready": env_status.config_ready,
        "routing_summary": routing_summary,
        "diagnostics": diag,
        "connections_count": conns.len(),
        "recent_logs": logs,
        "crash_log_tail": crash_log_tail,
        "local_core_stderr_tail": local_core_stderr_tail,
        "mcp_audit_tail": mcp_audit_tail,
        "service_error_log": service_error_log,
        "journal_exists": journal_exists,
        "journal_phase": journal_phase,
    });
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let out = dir.join("netd-support-bundle.json");
    let text = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
    let size_bytes = text.len() as u64;
    fs::write(&out, text).map_err(|e| e.to_string())?;
    Ok(SupportBundleResult {
        path: out.to_string_lossy().into_owned(),
        size_bytes,
        generated_at_secs,
        included_sections,
        redacted: true,
    })
}

pub fn get_mcp_state_sync() -> Result<McpDesktopState, String> {
    let store = load_profiles()?;
    let policy = normalize_mcp_policy(&store.routing.mcp_write_policy)
        .unwrap_or("deny")
        .to_owned();
    let dir = default_data_dir().map_err(|e| e.to_string())?;
    let pending_approvals = list_pending_approvals(&dir, now_unix_secs())?;
    let recent_audit = read_recent_mcp_audit_in(&dir, 20);
    Ok(McpDesktopState {
        policy,
        pending_approvals,
        recent_audit,
    })
}

pub fn set_mcp_policy_sync(policy: String) -> Result<McpDesktopState, String> {
    let norm = normalize_mcp_policy(&policy)
        .ok_or_else(|| "MCP policy must be deny, ask, or allow".to_owned())?;
    let mut store = load_profiles()?;
    store.routing.mcp_write_policy = norm.to_owned();
    let _ = save_routing_prefs(store.routing)?;
    let dir = default_data_dir().map_err(|e| e.to_string())?;
    append_mcp_audit_in(&dir, "netd_desktop", "UI_POLICY", &format!("mcp_write_policy={norm}"));
    get_mcp_state_sync()
}

pub fn decide_mcp_approval_sync(id: String, approve: bool) -> Result<McpDesktopState, String> {
    let dir = default_data_dir().map_err(|e| e.to_string())?;
    let ticket = decide_approval(&dir, &id, approve, now_unix_secs())?;
    append_mcp_audit_in(
        &dir,
        &ticket.tool,
        if approve { "UI_APPROVED" } else { "UI_DENIED" },
        &format!("{} {}", ticket.id, ticket.summary),
    );
    get_mcp_state_sync()
}

pub fn proto_label(kind: &NodeKind) -> &'static str {
    match kind {
        NodeKind::Vless { .. } => "VLESS",
        NodeKind::Vmess { .. } => "VMess",
        NodeKind::Trojan { .. } => "Trojan",
        NodeKind::Shadowsocks { .. } => "SS",
        NodeKind::Http { .. } => "HTTP",
        NodeKind::WireGuard { .. } => "WireGuard",
        NodeKind::Hysteria2 { .. } => "Hysteria2",
        NodeKind::Socks5 { .. } => "SOCKS5",
        NodeKind::AnyTls { .. } => "AnyTLS",
        NodeKind::Tuic { .. } => "TUIC",
        NodeKind::ShadowTls { .. } => "ShadowTLS",
        NodeKind::Hysteria1 { .. } => "Hysteria1",
        NodeKind::Ssh { .. } => "SSH",
        NodeKind::Masque { .. } => "MASQUE",
    }
}

pub fn proto_key(kind: &NodeKind) -> &'static str {
    match kind {
        NodeKind::Vless { .. } => "vless",
        NodeKind::Vmess { .. } => "vmess",
        NodeKind::Trojan { .. } => "trojan",
        NodeKind::Shadowsocks { .. } => "shadowsocks",
        NodeKind::Http { .. } => "http",
        NodeKind::WireGuard { .. } => "wireguard",
        NodeKind::Hysteria2 { .. } => "hysteria2",
        NodeKind::Socks5 { .. } => "socks5",
        NodeKind::AnyTls { .. } => "any_tls",
        NodeKind::Tuic { .. } => "tuic",
        NodeKind::ShadowTls { .. } => "shadow_tls",
        NodeKind::Hysteria1 { .. } => "hysteria1",
        NodeKind::Ssh { .. } => "ssh",
        NodeKind::Masque { .. } => "masque",
    }
}

pub fn detect_region(name: &str) -> &'static str {
    let u = name.to_ascii_uppercase();
    if name.contains("香港") || name.contains("🇭🇰") || u.contains("HK") || u.contains("HONG") {
        "香港"
    } else if name.contains("台湾") || name.contains("台灣") || name.contains("🇹🇼") || u.contains("TW") || u.contains("TAIWAN") {
        "台湾"
    } else if name.contains("日本") || name.contains("东京") || name.contains("大阪") || name.contains("🇯🇵") || u.contains("JP") || u.contains("JAPAN") || u.contains("TOKYO") {
        "日本"
    } else if name.contains("新加坡") || name.contains("狮城") || name.contains("🇸🇬") || u.contains("SG") || u.contains("SINGAPORE") {
        "新加坡"
    } else if name.contains("美国") || name.contains("美國") || name.contains("洛杉矶") || name.contains("硅谷") || name.contains("🇺🇸") || u.contains("US") || u.contains("USA") {
        "美国"
    } else if name.contains("韩国") || name.contains("韓國") || name.contains("首尔") || name.contains("🇰🇷") || u.contains("KR") || u.contains("KOREA") {
        "韩国"
    } else if name.contains("英国") || name.contains("德国") || name.contains("法国") || name.contains("荷兰") || name.contains("欧洲") || u.contains("UK") || u.contains("DE") || u.contains("FR") || u.contains("NL") {
        "欧洲"
    } else {
        "其他"
    }
}

pub fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut val = n as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if val >= 10.0 || idx == 0 {
        format!("{val:.0} {}", UNITS[idx])
    } else {
        format!("{val:.1} {}", UNITS[idx])
    }
}

pub fn format_uptime(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

pub fn detect_lan_ipv4() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) if !v4.is_loopback() => Some(v4.to_string()),
        _ => None,
    }
}

pub fn toggle_pin_node(id: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("解析路径失败: {e}"))?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        store.toggle_pin(&id);
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
}

#[cfg(windows)]
pub async fn run_network_health_check() -> Vec<(String, bool, String)> {
    let mut items = Vec::new();
    let diag_res = match send_command(Command::Diagnostics).await {
        Ok(Response::Diagnostics { diagnostics }) => Ok(diagnostics),
        Ok(Response::Error { message }) | Err(message) => Err(message),
        Ok(_) => Err("意外的诊断响应".to_owned()),
    };
    let (wintun_ok, xray_ok) = match &diag_res {
        Ok(d) => (d.wintun_ready, d.xray_ready),
        Err(_) => {
            let env = environment_status();
            (env.wintun_ready, env.xray_ready)
        }
    };
    items.push((
        "底层驱动与内核".to_owned(),
        wintun_ok && xray_ok,
        format!(
            "Wintun: {} · Xray: {}",
            if wintun_ok { "就绪" } else { "缺失" },
            if xray_ok { "就绪" } else { "缺失" }
        ),
    ));

    let tun_active = diag_res.as_ref().is_ok_and(|d| d.phase == Phase::Active);
    match diag_res {
        Ok(d) => {
            let restoring = d.phase == Phase::Restoring;
            let detail = if restoring {
                format!(
                    "在线，恢复阻塞 · 待恢复 {} 项{}",
                    d.pending_journal_changes,
                    d.last_error.as_deref().map_or(String::new(), |error| format!(" · {error}"))
                )
            } else {
                format!(
                    "在线（状态: {} · 严格 DNS: {} · 活跃会话: {}）",
                    d.phase,
                    if d.strict_dns { "开" } else { "关" },
                    d.active_sessions
                )
            };
            items.push(("NetdService 守护进程".to_owned(), !restoring, detail));
        }
        Err(e) => items.push(("NetdService 守护进程".to_owned(), false, format!("诊断不可用：{e}"))),
    }

    let local_running = is_local_core_running();
    let (path, proxy) = if tun_active {
        ("TUN（无显式代理）", None)
    } else if local_running {
        ("Netd 本地代理", Some("http://127.0.0.1:10809".to_owned()))
    } else if let Some(proxy) = active_http_proxy() {
        ("WinINet 配置的代理", Some(proxy))
    } else {
        ("系统路由（无显式代理）", None)
    };
    let probe = tokio::task::spawn_blocking(move || {
        match proxy.as_deref() {
            Some(proxy) => netd_profiles::probe_exit_connectivity_with_proxy(Some(proxy)),
            None => netd_profiles::probe_exit_connectivity(),
        }
    })
        .await
        .unwrap_or(ExitProbeResult {
            reachable: false,
            latency_ms: None,
            exit_ip: None,
            country: None,
            error: Some("检测任务异常".to_owned()),
        });
    if probe.reachable {
        items.push((
            format!("HTTPS 出口 · {path}"),
            true,
            format!(
                "连通 · {} ({}) · {} ms",
                probe.exit_ip.as_deref().unwrap_or("-"),
                probe.country.as_deref().unwrap_or("-"),
                probe.latency_ms.unwrap_or(0)
            ),
        ));
    } else {
        items.push((
            format!("HTTPS 出口 · {path}"),
            false,
            probe.error.unwrap_or_else(|| "不可达".to_owned()),
        ));
    }

    match sysproxy_status() {
        Ok(sp) => items.push((
            "WinINet 系统代理".to_owned(),
            true,
            if sp.journal_active {
                format!("由 Netd 接管：{}", sp.server.as_deref().unwrap_or("-"))
            } else if sp.enabled {
                format!("外部代理：{}", sp.server.as_deref().unwrap_or("-"))
            } else {
                "直连（纯 TUN 模式正常）".to_owned()
            },
        )),
        Err(e) => items.push(("WinINet 系统代理".to_owned(), false, e)),
    }

    items
}

pub fn clear_all_nodes() -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| e.to_string())?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        store.nodes.clear();
        store.pinned_ids.clear();
        store.routing.node_latencies.clear();
        store.active_id = None;
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
}

pub fn load_webdav_config() -> WebDavConfig {
    default_webdav_config_path()
        .ok()
        .and_then(|p| WebDavConfig::load(&p).ok())
        .unwrap_or_default()
}

pub fn webdav_sync_upload(cfg: WebDavConfig) -> Result<String, String> {
    let wd_path = default_webdav_config_path().map_err(|e| e.to_string())?;
    cfg.save(&wd_path).map_err(|e| e.to_string())?;
    let p_path = default_store_path().map_err(|e| e.to_string())?;
    let store = ProfileStore::load(&p_path).map_err(|e| e.to_string())?;
    let json = store.export_json_pretty().map_err(|e| e.to_string())?;
    webdav_upload_json(&cfg, &json).map_err(|e| e.to_string())
}

pub fn webdav_sync_download(cfg: WebDavConfig) -> Result<ProfileStore, String> {
    let wd_path = default_webdav_config_path().map_err(|e| e.to_string())?;
    cfg.save(&wd_path).map_err(|e| e.to_string())?;
    let text = webdav_download_json(&cfg).map_err(|e| e.to_string())?;
    let p_path = default_store_path().map_err(|e| e.to_string())?;
    ProfileStore::edit(&p_path, |store| store.import_json_backup(&text))
        .map(|(store, _)| store).map_err(|e| e.to_string())
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SettingsSnapshot {
    pub env_status: EnvironmentStatus,
    pub sysproxy: Option<SysProxyStatus>,
    pub autostart: bool,
    pub git_proxy: Option<String>,
}

pub fn load_settings_snapshot() -> SettingsSnapshot {
    SettingsSnapshot {
        env_status: environment_status(),
        sysproxy: sysproxy_status().ok(),
        autostart: autostart_status(),
        git_proxy: git_proxy_status(),
    }
}

fn upsert_nodes_into(store: &mut ProfileStore, nodes: Vec<NodeProfile>) {
    for node in nodes {
        if let Some(existing) = store.nodes.iter_mut().find(|n| n.id == node.id) {
            *existing = node;
        } else {
            store.nodes.push(node);
        }
    }
    if store.active_id.is_none() {
        store.active_id = store.nodes.first().map(|n| n.id.clone());
    }
}

fn merge_clash_route_groups(store: &mut ProfileStore, groups: Vec<RouteGroup>) -> usize {
    let count = groups.len();
    for g in groups {
        if let Some(existing) = store.routing.route_groups.iter_mut().find(|x| x.id == g.id) {
            existing.domains = g.domains;
            existing.ips = g.ips;
            existing.apps = g.apps;
            existing.ports = g.ports;
            existing.name = g.name;
        } else {
            store.routing.route_groups.push(g);
        }
    }
    count
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ImportOutcome {
    pub store: ProfileStore,
    pub imported_count: usize,
    pub imported_groups: usize,
    pub skipped_protocols: Vec<String>,
}

struct PreparedImport {
    text: String,
    nodes: Vec<NodeProfile>,
    skipped_protocols: Vec<String>,
    subscription: Option<(String, Option<SubscriptionTraffic>)>,
}

#[derive(PartialEq, serde::Serialize)]
struct ImportRoutes {
    source_groups: Vec<ClashProxyGroup>,
    groups: Vec<ImportRoute>,
    skipped_rules: Vec<String>,
    has_rule_providers: bool,
}

#[derive(PartialEq, serde::Serialize)]
struct ImportRoute {
    group: RouteGroup,
    existing: Option<RouteGroup>,
    exit: Option<String>,
}

#[derive(serde::Serialize)]
pub struct ImportPreview {
    ticket: u32,
    node_count: usize,
    skipped_protocols: Vec<String>,
    routes: Option<ImportRoutes>,
}

static PENDING_IMPORT: Mutex<Option<(ImportPreview, PreparedImport)>> = Mutex::new(None);
static IMPORT_TICKET: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

impl PreparedImport {
    fn add_nodes(&self, store: &mut ProfileStore, include_routes: Option<bool>) -> Result<(), String> {
        let mut nodes = self.nodes.clone();
        if let Some((url, traffic)) = &self.subscription {
            let sub = store
                .upsert_subscription_meta("", url, traffic.clone())
                .map_err(|e| e.to_string())?;
            if let Some(setting) = include_routes {
                if let Some(saved) = store.subscriptions.iter_mut().find(|s| s.id == sub.id) {
                    saved.import_route_groups = setting;
                }
            }
            for node in &mut nodes {
                node.source_id = Some(sub.id.clone());
            }
            store.nodes.retain(|n| n.source_id.as_deref() != Some(sub.id.as_str()));
        }
        upsert_nodes_into(store, nodes);
        if store.active_id.as_ref().is_some_and(|id| !store.nodes.iter().any(|n| &n.id == id)) {
            store.active_id = store.nodes.first().map(|node| node.id.clone());
        }
        Ok(())
    }

    fn routes(&self, store: &ProfileStore) -> Option<ImportRoutes> {
        let report = inspect_clash_routes(&self.text, &store.nodes);
        if report.source_groups.is_empty() && report.skipped_rules.is_empty()
            && !report.has_rule_providers
        {
            return None;
        }
        let groups = report.groups.into_iter().map(|group| {
            let existing = store.routing.route_groups.iter().find(|g| g.id == group.id).cloned();
            let effective = existing.as_ref().unwrap_or(&group);
            let exit = match &effective.action {
                GroupAction::Node(id) => store.nodes.iter().find(|n| &n.id == id).map(|n| n.name.clone()),
                _ => None,
            };
            ImportRoute { group, existing, exit }
        }).collect();
        Some(ImportRoutes {
            source_groups: report.source_groups,
            groups,
            skipped_rules: report.skipped_rules,
            has_rule_providers: report.has_rule_providers,
        })
    }
}

pub fn prepare_import(input: String, is_url: bool) -> Result<serde_json::Value, String> {
    let proxy = active_http_proxy();
    let (body, subscription) = if is_url {
        let fetched =
            fetch_subscription_with_meta_proxy(&input, proxy.as_deref()).map_err(|e| e.to_string())?;
        (fetched.body, Some((input, fetched.traffic)))
    } else {
        (input, None)
    };
    let body = if body.contains("rule-providers:") && body.contains("RULE-SET,") {
        netd_profiles::expand_clash_rule_providers(&body, proxy.as_deref()).0
    } else {
        body
    };
    let (nodes, skipped_protocols) = parse_subscription_with_report(&body).map_err(|e| e.to_string())?;
    let prepared = PreparedImport {
        text: body,
        nodes,
        skipped_protocols,
        subscription,
    };
    let path = default_store_path().map_err(|e| e.to_string())?;
    let mut store = ProfileStore::load(&path).map_err(|e| e.to_string())?;
    prepared.add_nodes(&mut store, None)?;
    let ticket = IMPORT_TICKET.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let preview = ImportPreview {
        ticket,
        node_count: prepared.nodes.len(),
        skipped_protocols: prepared.skipped_protocols.clone(),
        routes: prepared.routes(&store),
    };
    let response = serde_json::to_value(&preview).map_err(|e| e.to_string())?;
    *PENDING_IMPORT.lock().map_err(|e| e.to_string())? = Some((preview, prepared));
    Ok(response)
}

pub fn finish_import(ticket: u32, include_routes: Option<bool>) -> Result<Option<ImportOutcome>, String> {
    let mut pending = PENDING_IMPORT.lock().map_err(|e| e.to_string())?;
    let (preview, prepared) = pending.as_ref().filter(|(preview, _)| preview.ticket == ticket)
        .ok_or_else(|| "导入预览已失效，请重新导入".to_owned())?;
    let Some(include_routes) = include_routes else {
        *pending = None;
        return Ok(None);
    };
    let path = default_store_path().map_err(|e| e.to_string())?;
    let (store, imported_groups) = ProfileStore::edit(&path, |store| {
        prepared.add_nodes(store, Some(include_routes)).map_err(std::io::Error::other)?;
        let imported_groups = if include_routes {
            let routes = prepared.routes(store);
            if routes != preview.routes {
                return Err(std::io::Error::other("预览后相关配置已更改，请重新预览"));
            }
            let groups = routes.map(|r| r.groups.into_iter().map(|r| r.group).collect()).unwrap_or_default();
            merge_clash_route_groups(store, groups)
        } else {
            0
        };
        Ok(imported_groups)
    }).map_err(|e| e.to_string())?;
    let outcome = ImportOutcome {
        store,
        imported_count: prepared.nodes.len(),
        imported_groups,
        skipped_protocols: prepared.skipped_protocols.clone(),
    };
    *pending = None;
    Ok(Some(outcome))
}

pub fn update_subscription(id: String, name: String, url: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| e.to_string())?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        store.update_subscription(&id, &name, &url)?;
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
}

struct SubscriptionRefresh {
    source: netd_profiles::SubscriptionSource,
    nodes: Vec<NodeProfile>,
    skipped: Vec<String>,
    rules: Option<String>,
    traffic: Option<SubscriptionTraffic>,
}

fn prepare_subscription_refresh(
    source: netd_profiles::SubscriptionSource,
    proxy: Option<&str>,
) -> std::io::Result<SubscriptionRefresh> {
    let fetched = fetch_subscription_with_meta_proxy(&source.url, proxy)
        .map_err(|error| std::io::Error::other(format!("刷新 {} 失败: {error}", source.name)))?;
    let (nodes, skipped) = parse_subscription_with_report(&fetched.body)?;
    let rules = if source.import_route_groups {
        netd_profiles::expand_clash_rule_providers_for_refresh(&fetched.body, proxy)
    } else {
        None
    };
    Ok(SubscriptionRefresh { source, nodes, skipped, rules, traffic: fetched.traffic })
}

fn apply_subscription_refresh(
    store: &mut ProfileStore,
    mut update: SubscriptionRefresh,
) -> std::io::Result<(usize, usize, Vec<String>)> {
    let source = store.subscriptions.iter_mut().find(|sub| sub.id == update.source.id)
        .filter(|sub| sub.url == update.source.url
            && sub.last_updated_secs == update.source.last_updated_secs
            && sub.traffic == update.source.traffic)
        .ok_or_else(|| std::io::Error::other("订阅已被删除或更新，请重新刷新"))?;
    let import_routes = source.import_route_groups;
    source.last_updated_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        .max(source.last_updated_secs.saturating_add(1));
    if update.traffic.is_some() {
        source.traffic = update.traffic;
    }
    store.nodes.retain(|node| node.source_id.as_deref() != Some(update.source.id.as_str()));
    // A matching ID may already belong to a manual node or another subscription.
    let existing_ids: std::collections::HashSet<&str> =
        store.nodes.iter().map(|node| node.id.as_str()).collect();
    update.nodes.retain(|node| !existing_ids.contains(node.id.as_str()));
    let imported_count = update.nodes.len();
    for node in &mut update.nodes {
        node.source_id = Some(update.source.id.clone());
    }
    upsert_nodes_into(store, update.nodes);
    let live_ids: std::collections::HashSet<String> =
        store.nodes.iter().map(|node| node.id.clone()).collect();
    let live_names_lower: std::collections::HashSet<String> =
        store.nodes.iter().map(|node| node.name.trim().to_ascii_lowercase()).collect();
    store.pinned_ids.retain(|id| live_ids.contains(id));
    store.routing.node_latencies.retain(|id, _| live_ids.contains(id));
    for node in &mut store.nodes {
        if let Some(dp) = node.dialer_proxy_id.as_deref() {
            if !live_ids.contains(dp) && !live_names_lower.contains(&dp.trim().to_ascii_lowercase()) {
                node.dialer_proxy_id = None;
            }
        }
    }
    if store.active_id.as_ref().is_some_and(|id| !live_ids.contains(id)) {
        store.active_id = store.nodes.first().map(|node| node.id.clone());
    }
    let imported_groups = if let Some(rules) = update.rules.filter(|_| import_routes) {
        let groups = extract_clash_route_groups(&rules, &store.nodes);
        merge_clash_route_groups(store, groups)
    } else {
        0
    };
    Ok((imported_count, imported_groups, update.skipped))
}

pub fn refresh_one_subscription(id: String) -> Result<ImportOutcome, String> {
    let path = default_store_path().map_err(|e| e.to_string())?;
    let source = ProfileStore::load(&path).map_err(|e| e.to_string())?
        .subscriptions.into_iter().find(|sub| sub.id == id)
        .ok_or_else(|| "未找到该订阅源".to_owned())?;
    let proxy = active_http_proxy();
    let update = prepare_subscription_refresh(source, proxy.as_deref()).map_err(|e| e.to_string())?;
    let (store, (imported_count, imported_groups, skipped_protocols)) =
        ProfileStore::edit(&path, |store| apply_subscription_refresh(store, update))
            .map_err(|e| e.to_string())?;
    Ok(ImportOutcome { store, imported_count, imported_groups, skipped_protocols })
}

pub async fn update_node_now(node: NodeProfile, routing: RoutingPreferences) -> Result<ProfileStore, String> {
    let node_id = node.id.clone();
    let (store, is_active) = tokio::task::spawn_blocking(move || -> Result<(ProfileStore, bool), String> {
        let path = default_store_path().map_err(|e| e.to_string())?;
        ProfileStore::edit(&path, |store| {
            store.update_node(node)?;
            Ok(store.active_id.as_deref() == Some(node_id.as_str()))
        }).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    if is_active {
        if let Some(aid) = store.active_id.clone() {
            return switch_node_now(aid, routing).await;
        }
    }
    Ok(store)
}

pub fn remove_nodes_bulk(ids: Vec<String>) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| e.to_string())?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        store.remove_nodes_by_ids(&ids);
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
}

pub fn add_manual_node(mut node: NodeProfile) -> Result<ProfileStore, String> {
    if node.name.trim().is_empty() || node.host.trim().is_empty() || node.port == 0 {
        return Err("请填写有效的节点名称、地址和端口".to_owned());
    }
    if node.id.trim().is_empty() {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        node.id = format!("manual-{}-{}-{ts}", node.host.trim(), node.port);
    }
    let path = default_store_path().map_err(|e| e.to_string())?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        upsert_nodes_into(store, vec![node]);
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
}

pub fn export_node_uri(id: String) -> Result<String, String> {
    let path = default_store_path().map_err(|e| e.to_string())?;
    let store = ProfileStore::load(&path).map_err(|e| e.to_string())?;
    let node = store
        .nodes
        .iter()
        .find(|n| n.id == id)
        .ok_or_else(|| "未找到指定节点".to_owned())?;
    node.to_share_uri()
        .ok_or_else(|| "当前节点协议暂不支持标准分享链接，请改用复制地址".to_owned())
}


#[derive(Debug, Clone, serde::Serialize)]
pub struct DetectedApp {
    pub label: String,
    pub path: String,
}

pub fn detect_installed_apps() -> Vec<DetectedApp> {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_owned());
    let pf86 = std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".to_owned());
    let candidates: Vec<(&str, Vec<String>)> = vec![
        ("微信 (WeChat)", vec![
            format!(r"{pf}\Tencent\WeChat\WeChat.exe"),
            format!(r"{pf86}\Tencent\WeChat\WeChat.exe"),
            format!(r"{pf}\Tencent\Weixin\Weixin.exe"),
        ]),
        ("QQ", vec![
            format!(r"{pf}\Tencent\QQNT\QQ.exe"),
            format!(r"{pf86}\Tencent\QQ\Bin\QQ.exe"),
        ]),
        ("Steam", vec![
            format!(r"{pf86}\Steam\steam.exe"),
            format!(r"{pf}\Steam\steam.exe"),
        ]),
        ("网易云音乐", vec![
            format!(r"{pf86}\Netease\CloudMusic\cloudmusic.exe"),
            format!(r"{pf}\Netease\CloudMusic\cloudmusic.exe"),
        ]),
        ("迅雷", vec![
            format!(r"{pf86}\Thunder Network\Thunder\Program\Thunder.exe"),
            format!(r"{pf}\Thunder Network\Thunder\Program\Thunder.exe"),
        ]),
        ("钉钉", vec![
            format!(r"{pf86}\DingDing\DingtalkLauncher.exe"),
            format!(r"{local}\DingTalk\DingtalkLauncher.exe"),
        ]),
        ("飞书", vec![
            format!(r"{local}\Feishu\Feishu.exe"),
            format!(r"{pf}\Feishu\Feishu.exe"),
        ]),
    ];
    let mut found = Vec::new();
    for (label, paths) in candidates {
        if let Some(hit) = paths.into_iter().find(|p| std::path::Path::new(p).is_file()) {
            found.push(DetectedApp { label: label.to_owned(), path: hit });
        }
    }
    found
}


#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "linux")]
use linux::spawn_local_child;

#[cfg(test)]
mod subscription_refresh_tests {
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
}

