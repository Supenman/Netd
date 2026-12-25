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

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DeepLinkImport {
    pub scheme: String,
    pub input: String,
    pub is_url: bool,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct WindowGeometry {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub maximized: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayAction {
    ShowWindow,
    DeepLink(DeepLinkImport),
    McpApprovalPending,
    ToggleTunnel,
    ModeBypassCn,
    ModeGlobal,
    SwitchFastest,
    Quit,
}

pub fn parse_deep_link_arg(raw: &str) -> Option<DeepLinkImport> {
    if raw.len() > 4096 || raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "netd" | "clash") {
        return None;
    }
    let host = parsed.host_str().map(str::to_ascii_lowercase).unwrap_or_default();
    let path = parsed.path().to_ascii_lowercase();
    let valid_route = matches!(host.as_str(), "install-config" | "import")
        || path.starts_with("/install-config")
        || path.starts_with("/import");
    if !valid_route {
        return None;
    }

    let mut url_param: Option<String> = None;
    let mut uri_param: Option<String> = None;
    let mut name_param: Option<String> = None;
    for (k, v) in parsed.query_pairs() {
        match k.to_ascii_lowercase().as_str() {
            "url" if url_param.is_none() => url_param = Some(v.into_owned()),
            "uri" if uri_param.is_none() => uri_param = Some(v.into_owned()),
            "name" | "remarks" if name_param.is_none() => name_param = Some(v.into_owned()),
            _ => {}
        }
    }

    let name = name_param.and_then(|s| {
        let cleaned: String = s
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(80)
            .collect();
        (!cleaned.is_empty()).then_some(cleaned)
    });

    if let Some(sub_url) = url_param {
        let sub_trimmed = sub_url.trim().to_owned();
        let lower = sub_trimmed.to_ascii_lowercase();
        if (lower.starts_with("https://") || lower.starts_with("http://"))
            && sub_trimmed.len() <= 4096
            && !sub_trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Some(DeepLinkImport {
                scheme,
                input: sub_trimmed,
                is_url: true,
                name,
            });
        }
        return None;
    }

    if scheme == "netd"
        && let Some(node_uri) = uri_param
    {
        let uri_trimmed = node_uri.trim().to_owned();
        let lower = uri_trimmed.to_ascii_lowercase();
        const ALLOWED_URI_PREFIXES: &[&str] = &[
            "vless://",
            "vmess://",
            "trojan://",
            "ss://",
            "ssr://",
            "hy2://",
            "hysteria2://",
            "tuic://",
            "anytls://",
            "wireguard://",
            "wg://",
            "socks://",
            "socks5://",
            "http://",
            "https://",
        ];
        if ALLOWED_URI_PREFIXES.iter().any(|p| lower.starts_with(p))
            && uri_trimmed.len() <= 4096
            && !uri_trimmed.chars().any(char::is_control)
        {
            return Some(DeepLinkImport {
                scheme,
                input: uri_trimmed,
                is_url: false,
                name,
            });
        }
    }
    None
}

pub fn clamp_window_geometry(
    saved: &WindowGeometry,
    monitors: &[(i32, i32, u32, u32)],
) -> (u32, u32, Option<(i32, i32)>) {
    let w = saved.width.clamp(820, 3840);
    let h = saved.height.clamp(560, 2160);
    let sx1 = i64::from(saved.x);
    let sy1 = i64::from(saved.y);
    let sx2 = sx1 + i64::from(w);
    let sy2 = sy1 + i64::from(h);
    let visible = monitors.iter().any(|&(mx, my, mw, mh)| {
        let mx1 = i64::from(mx);
        let my1 = i64::from(my);
        let mx2 = mx1 + i64::from(mw);
        let my2 = my1 + i64::from(mh);
        let overlap_x = sx2.min(mx2) - sx1.max(mx1);
        let overlap_y = sy2.min(my2) - sy1.max(my1);
        overlap_x >= 120 && overlap_y >= 80
    });
    let pos = visible.then_some((saved.x, saved.y));
    (w, h, pos)
}

pub fn load_window_geometry() -> Option<WindowGeometry> {
    let path = default_data_dir().ok()?.join("window-state.json");
    let raw = fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

pub fn save_window_geometry(geom: &WindowGeometry) {
    let Ok(dir) = default_data_dir() else {
        return;
    };
    let _ = fs::create_dir_all(&dir);
    let path = dir.join("window-state.json");
    let Ok(json) = serde_json::to_string_pretty(geom) else {
        return;
    };
    let _ = write_private_file(&path, json.as_bytes());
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
        let safe_payload = redact_support_text(&payload);
        let loc = info
            .location()
            .map_or_else(|| "<unknown>".to_owned(), |l| format!("{}:{}:{}", l.file(), l.line(), l.column()));
        let bt = std::backtrace::Backtrace::force_capture();
        let entry = format!("[{ts}] thread={thread_name} panic at {loc}: {safe_payload}\n{bt}\n---\n");
        eprintln!("[{ts}] PANIC in thread={thread_name} at {loc}: {safe_payload}");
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
            let mut open_opts = fs::OpenOptions::new();
            open_opts.create(true).append(true);
            if let Ok(mut file) = open_opts.open(&crash_path) {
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

pub(crate) fn generate_instance_token() -> String {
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

pub fn try_acquire_single_instance_at(
    lock_path: PathBuf,
    deep_link: Option<&str>,
) -> Option<SingleInstanceHandle> {
    if let Ok(existing) = fs::read_to_string(&lock_path) {
        if let Some((port, token)) = parse_instance_lock(&existing) {
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(2000)) {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(2000)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(2000)));
                let cmd = match deep_link {
                    Some(raw)
                        if raw.len() <= 4096
                            && !raw.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) =>
                    {
                        format!("OPEN {token} {raw}\n")
                    }
                    _ => format!("SHOW {token}\n"),
                };
                if stream.write_all(cmd.as_bytes()).is_ok() && stream.flush().is_ok() {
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
    let payload = format!("{port} {token}\n");
    write_private_file(&lock_path, payload.as_bytes()).ok()?;

    Some(SingleInstanceHandle {
        listener,
        token,
        lock_path,
    })
}

pub fn try_acquire_single_instance(deep_link: Option<&str>) -> Option<SingleInstanceHandle> {
    let lock_path = default_data_dir().ok()?.join("instance.lock");
    try_acquire_single_instance_at(lock_path, deep_link)
}

pub fn spawn_single_instance_listener(handle: SingleInstanceHandle, tx: mpsc::Sender<TrayAction>) {
    std::thread::spawn(move || {
        let expected_show = format!("SHOW {}", handle.token);
        let expected_mcp = format!("MCP_PENDING {}", handle.token);
        let expected_open_prefix = format!("OPEN {} ", handle.token);
        for mut stream in handle.listener.incoming().flatten() {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
            let mut buf = Vec::with_capacity(512);
            let mut chunk = [0u8; 512];
            while buf.len() < 4608 {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.contains(&b'\n') {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if let Ok(text) = std::str::from_utf8(&buf) {
                let line = text.trim();
                if line == expected_show {
                    let _ = stream.write_all(b"OK\n");
                    let _ = stream.flush();
                    let _ = tx.send(TrayAction::ShowWindow);
                } else if line == expected_mcp {
                    let _ = stream.write_all(b"OK\n");
                    let _ = stream.flush();
                    let _ = tx.send(TrayAction::McpApprovalPending);
                } else if let Some(arg) = line.strip_prefix(&expected_open_prefix)
                    && let Some(dl) = parse_deep_link_arg(arg)
                {
                    let _ = stream.write_all(b"OK\n");
                    let _ = stream.flush();
                    let _ = tx.send(TrayAction::DeepLink(dl));
                }
            }
        }
        drop(handle);
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopNotificationLevel {
    Info,
    Warning,
    Error,
}

static NOTIFICATION_GATE: OnceLock<Mutex<NotificationGate>> = OnceLock::new();

pub fn notify_windows_if_enabled(
    title: &str,
    body: &str,
    tag: &str,
    level: DesktopNotificationLevel,
) -> bool {
    let enabled = load_profiles()
        .map(|s| s.routing.desktop_notifications)
        .unwrap_or(true);
    if !enabled {
        return false;
    }
    let gate = NOTIFICATION_GATE.get_or_init(|| Mutex::new(NotificationGate::default()));
    if let Ok(mut guard) = gate.lock() {
        let key = format!("{tag}|{title}|{body}");
        if !guard.should_send(std::time::Instant::now(), &key) {
            return false;
        }
    }
    let win_level = match level {
        DesktopNotificationLevel::Info => netd_sysproxy::NotificationLevel::Info,
        DesktopNotificationLevel::Warning => netd_sysproxy::NotificationLevel::Warning,
        DesktopNotificationLevel::Error => netd_sysproxy::NotificationLevel::Error,
    };
    netd_sysproxy::show_windows_notification(title, body, tag, win_level).is_ok()
}

pub fn send_test_notification_sync() -> Result<(), String> {
    netd_sysproxy::show_windows_notification(
        bi("Netd 通知测试", "Netd Notification Test"),
        bi(
            "Windows 原生通知已就绪，点击通知可回到 Netd 窗口。",
            "Windows native notifications are active. Click to focus Netd.",
        ),
        "settings",
        netd_sysproxy::NotificationLevel::Info,
    )
    .map_err(|e| e.to_string())
}

fn approvals_file_stamp(data_dir: &std::path::Path) -> Option<(u64, u128)> {
    let meta = fs::metadata(data_dir.join("mcp-approvals.json")).ok()?;
    let modified_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    Some((meta.len(), modified_ns))
}

pub fn spawn_mcp_approval_watcher(app: tauri::AppHandle, wake_rx: mpsc::Receiver<()>) {
    std::thread::spawn(move || {
        let mut last_ids: Vec<String> = Vec::new();
        let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut last_stamp: Option<(u64, u128)> = None;
        let mut initialized = false;
        let mut woke = false;

        loop {
            if let Ok(data_dir) = default_data_dir() {
                let stamp = approvals_file_stamp(&data_dir);
                if !initialized || woke || !last_ids.is_empty() || stamp != last_stamp {
                    initialized = true;
                    last_stamp = stamp;
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let pending = list_pending_approvals(&data_dir, now).unwrap_or_default();
                    let current_ids: Vec<String> = pending.iter().map(|t| t.id.clone()).collect();
                    if current_ids != last_ids {
                        let _ = app.emit("netd://mcp-pending", &pending);
                        let _ = app.emit("netd://tray-sync", ());
                        for ticket in &pending {
                            if seen_ids.insert(ticket.id.clone()) {
                                let body = format!("{}: {}", ticket.tool, ticket.summary);
                                notify_windows_if_enabled(
                                    bi("MCP 写操作待审批", "MCP Write Approval Needed"),
                                    &body,
                                    &format!("mcp:{}", ticket.id),
                                    DesktopNotificationLevel::Warning,
                                );
                            }
                        }
                        seen_ids.retain(|id| current_ids.contains(id));
                        last_ids = current_ids;
                    } else if woke && !pending.is_empty() {
                        let _ = app.emit("netd://mcp-pending", &pending);
                    }
                }
            }
            match wake_rx.recv_timeout(Duration::from_secs(3)) {
                Ok(()) => {
                    while wake_rx.try_recv().is_ok() {}
                    woke = true;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    woke = false;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });
}

pub fn spawn_background_subscription_updater(app: tauri::AppHandle) {
    std::thread::spawn(move || {
        let mut rt_opt: Option<tokio::runtime::Runtime> = None;
        loop {
            std::thread::sleep(Duration::from_secs(900));
            let Ok(path) = default_store_path() else { continue; };
            let Ok(store) = ProfileStore::load(&path) else { continue; };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());

            let hours = store.routing.sub_auto_update_hours;
            let before_active = store
                .active_id
                .as_deref()
                .and_then(|id| store.nodes.iter().find(|n| n.id == id).cloned());
            let before_groups = store.routing.route_groups.clone();
            let mut updated_names: Vec<String> = Vec::new();
            if hours > 0 && !store.subscriptions.is_empty() {
                let interval = u64::from(hours) * 3600;
                let proxy = active_http_proxy();
                for sub in store.subscriptions.iter()
                    .filter(|sub| now.saturating_sub(sub.last_updated_secs) >= interval)
                    .cloned()
                {
                    let sub_name = sub.name.clone();
                    if let Ok(update) = prepare_subscription_refresh(sub, proxy.as_deref()) {
                        if ProfileStore::edit(&path, |s| apply_subscription_refresh(s, update)).is_ok() {
                            updated_names.push(sub_name);
                        }
                    }
                }
            }

            let mut need_live_reload = false;
            if !updated_names.is_empty() {
                let summary_body = if ui_is_en() {
                    format!(
                        "Refreshed {} subscription(s): {}.",
                        updated_names.len(),
                        updated_names.join(", ")
                    )
                } else {
                    format!(
                        "已自动刷新 {} 个订阅源：{}",
                        updated_names.len(),
                        updated_names.join("、")
                    )
                };
                notify_windows_if_enabled(
                    bi("订阅已自动更新", "Subscriptions Updated"),
                    &summary_body,
                    "nodes",
                    DesktopNotificationLevel::Info,
                );
                let _ = app.emit("netd://sync", ());
                if let Ok(fresh) = ProfileStore::load(&path) {
                    let after_active = fresh
                        .active_id
                        .as_deref()
                        .and_then(|id| fresh.nodes.iter().find(|n| n.id == id).cloned());
                    if before_active != after_active || before_groups != fresh.routing.route_groups {
                        need_live_reload = true;
                    }
                }
            }

            if let Ok(geo_store) = ProfileStore::load(&path)
                && should_auto_update_geodata(
                    now,
                    geo_store.routing.geo_last_updated_secs,
                    geo_store.routing.geo_auto_update_days,
                )
            {
                if update_geodata_background(Some(&app)).is_ok() {
                    notify_windows_if_enabled(
                        bi("分流规则库已自动更新", "Routing Rules Auto-Updated"),
                        bi(
                            "GeoIP / GeoSite 与 .srs 规则集已按计划自动校验更新",
                            "GeoIP / GeoSite and .srs rule-sets were verified and updated on schedule",
                        ),
                        "settings",
                        DesktopNotificationLevel::Info,
                    );
                    let _ = app.emit("netd://sync", ());
                    need_live_reload = true;
                }
            }

            if need_live_reload {
                if let Ok(fresh) = ProfileStore::load(&path)
                    && let Some(node_id) = fresh
                        .active_id
                        .as_deref()
                        .and_then(|id| fresh.nodes.iter().find(|n| n.id == id && n.is_render_supported()))
                        .map(|n| n.id.clone())
                {
                    if rt_opt.is_none() {
                        rt_opt = tokio::runtime::Builder::new_current_thread().enable_all().build().ok();
                    }
                    if let Some(rt) = rt_opt.as_ref() {
                        let tun_active = rt
                            .block_on(fetch_diagnostics())
                            .is_ok_and(|d| d.phase == Phase::Active);
                        if tun_active || is_local_core_running() {
                            let _ = rt.block_on(switch_node_now(node_id, fresh.routing));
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

fn group_resolved_outbound(
    group: &RouteGroup,
    nodes: &[NodeProfile],
    latencies: &std::collections::HashMap<String, u64>,
    xray_only: bool,
) -> Option<String> {
    match &group.action {
        GroupAction::AutoFastest => group
            .resolve_auto_fastest(nodes, latencies, xray_only)
            .map(|n| n.id.clone()),
        GroupAction::Fallback => group
            .resolve_fallback(nodes, latencies, xray_only)
            .map(|n| n.id.clone()),
        _ => None,
    }
}

fn should_reload_policy_groups(store_before: &ProfileStore, results: &[PingResult]) -> bool {
    let xray_only = false;
    let mut after_lat = store_before.routing.node_latencies.clone();
    for r in results {
        match r.latency_ms {
            Some(ms) => {
                after_lat.insert(r.id.clone(), ms);
            }
            None => {
                after_lat.remove(&r.id);
            }
        }
    }
    for group in store_before.routing.route_groups.iter().filter(|g| g.enabled) {
        match group.action {
            GroupAction::Fallback => {
                let before_id = group_resolved_outbound(
                    group,
                    &store_before.nodes,
                    &store_before.routing.node_latencies,
                    xray_only,
                );
                let after_id =
                    group_resolved_outbound(group, &store_before.nodes, &after_lat, xray_only);
                if before_id != after_id {
                    return true;
                }
            }
            GroupAction::AutoFastest => {
                let before_id = group_resolved_outbound(
                    group,
                    &store_before.nodes,
                    &store_before.routing.node_latencies,
                    xray_only,
                );
                let after_id =
                    group_resolved_outbound(group, &store_before.nodes, &after_lat, xray_only);
                if before_id != after_id {
                    let tol = u64::from(group.tolerance_ms.unwrap_or(30));
                    match (before_id.as_deref(), after_id.as_deref()) {
                        (None, Some(_)) => return true,
                        (Some(bid), Some(aid)) => {
                            let bms = after_lat.get(bid).copied();
                            let ams = after_lat.get(aid).copied().unwrap_or(u64::MAX);
                            if bms.is_none_or(|b| b > ams.saturating_add(tol)) {
                                return true;
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Periodic background health-check & automatic failover loop.
/// When `routing.auto_failover` is enabled and proxy is active, probes the live
/// active proxy/TUN route (`generate_204`) on `failover_interval_secs` (default 300s).
/// On 2 consecutive failures, cools down the failed node, probes peers, and switches
/// to the fastest reachable non-cooled-down node; also reloads when an enabled
/// `AutoFastest` or `Fallback` policy group's effective exit shifts.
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
            if !store.routing.auto_failover
                || store.nodes.len() < 2
                || store.routing.routing_mode == "direct"
            {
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
                .any(|g| g.enabled && matches!(g.action, GroupAction::AutoFastest | GroupAction::Fallback));

            if active_ms.is_some() && !has_auto_group {
                continue;
            }

            let now = std::time::Instant::now();
            failed_cooldowns.retain(|_, ts| now.duration_since(*ts) < FAILOVER_COOLDOWN);

            // In TUN mode when the active node is dead, running `ping_all()` would route all
            // probes into the dead TUN adapter and fail 100%. Instead, keep TUN + Kill Switch
            // active and hot-switch through up to 3 renderable backup candidates, verifying
            // connectivity after each switch.
            if tun_active && active_ms.is_none() {
                failed_cooldowns.insert(active_id.clone(), now);
                let tun_sb_ready = is_tun_singbox_ready();
                let preview_opts = tun_render_options(store.routing.clone());
                let is_tun_usable = |n: &NodeProfile| {
                    n.id != active_id
                        && n.is_render_supported()
                        && (tun_sb_ready || !netd_profiles::needs_singbox(n, &store.nodes, &preview_opts))
                };
                let mut candidates: Vec<&NodeProfile> = store
                    .nodes
                    .iter()
                    .filter(|n| {
                        is_tun_usable(n)
                            && failed_cooldowns
                                .get(&n.id)
                                .is_none_or(|ts| now.duration_since(*ts) >= FAILOVER_COOLDOWN)
                    })
                    .collect();
                if candidates.is_empty() {
                    candidates = store.nodes.iter().filter(|n| is_tun_usable(n)).collect();
                }
                candidates.sort_by_key(|n| {
                    store
                        .routing
                        .node_latencies
                        .get(&n.id)
                        .copied()
                        .unwrap_or(u64::MAX)
                });
                let cand_ids: Vec<(String, String)> = candidates
                    .into_iter()
                    .take(3)
                    .map(|n| (n.id.clone(), n.name.clone()))
                    .collect();
                for (cand_id, cand_name) in cand_ids {
                    let Ok(fresh) = ProfileStore::load(&path) else {
                        break;
                    };
                    if !fresh.routing.auto_failover {
                        break;
                    }
                    let routing = fresh.routing.clone();
                    if rt.block_on(switch_node_now(cand_id.clone(), routing)).is_ok() {
                        std::thread::sleep(Duration::from_secs(1));
                        if let Some(ms) =
                            netd_profiles::probe_direct_http_latency_ms(FAILOVER_PROBE_URL)
                        {
                            notify_windows_if_enabled(
                                bi("已自动切换至备用节点", "Switched to Backup Node"),
                                &if ui_is_en() {
                                    format!(
                                        "Primary node timed out; switched to {cand_name} ({ms} ms)."
                                    )
                                } else {
                                    format!("当前主节点超时，已切换至 {cand_name}（{ms} ms）。")
                                },
                                "home",
                                DesktopNotificationLevel::Warning,
                            );
                            let _ = app.emit("netd://sync", ());
                            let _ = app.emit("netd://tray-sync", ());
                            break;
                        }
                    }
                    failed_cooldowns.insert(cand_id, std::time::Instant::now());
                }
                continue;
            }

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
                    let node_name = fresh
                        .nodes
                        .iter()
                        .find(|n| n.id == best.id)
                        .map_or(best.id.as_str(), |n| n.name.as_str())
                        .to_owned();
                    let ms_suffix = best
                        .latency_ms
                        .map_or_else(String::new, |ms| format!(" ({ms} ms)"));
                    let routing = fresh.routing.clone();
                    if rt.block_on(switch_node_now(best.id.clone(), routing)).is_ok() {
                        notify_windows_if_enabled(
                            bi("已自动切换至备用节点", "Switched to Backup Node"),
                            &if ui_is_en() {
                                format!("Primary node timed out; switched to {node_name}{ms_suffix}.")
                            } else {
                                format!("当前主节点超时，已切换至 {node_name}{ms_suffix}。")
                            },
                            "home",
                            DesktopNotificationLevel::Warning,
                        );
                        let _ = app.emit("netd://sync", ());
                        let _ = app.emit("netd://tray-sync", ());
                    }
                }
            } else if has_auto_group && should_reload_policy_groups(&store, &results) {
                let routing = fresh.routing.clone();
                if rt.block_on(switch_node_now(active_id, routing)).is_ok() {
                    let _ = app.emit("netd://sync", ());
                    let _ = app.emit("netd://tray-sync", ());
                }
            }
        }
    });
}

#[cfg(windows)]
pub fn restore_sysproxy_if_active() {
    let _op_guard = sysproxy_op_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Ok(path) = default_journal_path() {
        if let Ok(mut journal) = SysProxyJournal::open(path) {
            if journal.is_active() {
                let mut backend = WindowsSysProxy::new();
                let _ = journal.restore(&mut backend);
            }
        }
    }
}

const LOCAL_NET_DEBOUNCE: Duration = Duration::from_millis(1500);
const LOCAL_CRASH_WINDOW: Duration = Duration::from_secs(60);
const MAX_LOCAL_CRASH_RESTARTS: usize = 3;
const SLEEP_WALL_DELTA_EXTRA_SECS: u64 = 12;
const SLEEP_MONO_GAP_SECS: u64 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalNetworkAction {
    None,
    RestartForNetworkChange,
    RestartForPowerResume,
}

pub(crate) struct NetworkChangeTracker {
    last_wall_secs: u64,
    last_mono: std::time::Instant,
    last_fingerprint: Option<String>,
    pending_reason: Option<(LocalNetworkAction, std::time::Instant)>,
    crash_restarts: std::collections::VecDeque<std::time::Instant>,
}

impl NetworkChangeTracker {
    pub(crate) fn new(
        now_wall_secs: u64,
        now_mono: std::time::Instant,
        initial_fingerprint: Option<String>,
    ) -> Self {
        Self {
            last_wall_secs: now_wall_secs,
            last_mono: now_mono,
            last_fingerprint: initial_fingerprint,
            pending_reason: None,
            crash_restarts: std::collections::VecDeque::new(),
        }
    }

    pub(crate) fn observe(
        &mut self,
        now_wall_secs: u64,
        now_mono: std::time::Instant,
        fingerprint: Option<String>,
    ) -> LocalNetworkAction {
        let mono_delta = now_mono.saturating_duration_since(self.last_mono);
        let wall_delta = now_wall_secs.saturating_sub(self.last_wall_secs);
        self.last_mono = now_mono;
        self.last_wall_secs = now_wall_secs;

        let woke_from_sleep = wall_delta
            > mono_delta
                .as_secs()
                .saturating_add(SLEEP_WALL_DELTA_EXTRA_SECS)
            || mono_delta >= Duration::from_secs(SLEEP_MONO_GAP_SECS);
        let fp_changed = fingerprint.is_some() && fingerprint != self.last_fingerprint;
        if woke_from_sleep || fp_changed || fingerprint.is_none() {
            self.last_fingerprint = fingerprint.clone();
        }

        if woke_from_sleep {
            self.pending_reason = Some((LocalNetworkAction::RestartForPowerResume, now_mono));
        } else if fp_changed && self.pending_reason.is_none() {
            self.pending_reason = Some((LocalNetworkAction::RestartForNetworkChange, now_mono));
        }

        let Some((action, since)) = self.pending_reason else {
            return LocalNetworkAction::None;
        };
        if fingerprint.is_none() {
            return LocalNetworkAction::None;
        }
        if now_mono.saturating_duration_since(since) >= LOCAL_NET_DEBOUNCE {
            self.pending_reason = None;
            return action;
        }
        LocalNetworkAction::None
    }

    pub(crate) fn record_unexpected_exit(&mut self, now_mono: std::time::Instant) -> bool {
        while self
            .crash_restarts
            .front()
            .is_some_and(|ts| now_mono.saturating_duration_since(*ts) > LOCAL_CRASH_WINDOW)
        {
            self.crash_restarts.pop_front();
        }
        if self.crash_restarts.len() >= MAX_LOCAL_CRASH_RESTARTS {
            return false;
        }
        self.crash_restarts.push_back(now_mono);
        true
    }
}

#[cfg(windows)]
fn current_network_fingerprint() -> Option<String> {
    netd_sysproxy::list_network_adapters()
        .ok()
        .and_then(|adapters| netd_sysproxy::network_fingerprint_from_adapters(&adapters))
        .or_else(detect_lan_ipv4)
}

#[cfg(windows)]
pub fn spawn_local_network_watcher(app: tauri::AppHandle) {
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        let mut was_managing = false;
        let mut tracker: Option<NetworkChangeTracker> = None;

        loop {
            std::thread::sleep(Duration::from_secs(3));
            if INSTALLING_SINGBOX.load(std::sync::atomic::Ordering::SeqCst) {
                continue;
            }

            let local_running = is_local_core_running();
            let local_intended = is_local_core_intended();
            let sp_active = sysproxy_status().ok().is_some_and(|s| s.journal_active);
            if !local_running && !sp_active && !local_intended {
                was_managing = false;
                tracker = None;
                continue;
            }
            let tun_active = rt
                .block_on(fetch_diagnostics())
                .is_ok_and(|d| d.phase == Phase::Active);
            if tun_active {
                was_managing = false;
                tracker = None;
                continue;
            }

            let now_wall = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let now_mono = std::time::Instant::now();
            let fp = current_network_fingerprint();
            if !was_managing || tracker.is_none() {
                was_managing = true;
                tracker = Some(NetworkChangeTracker::new(now_wall, now_mono, fp.clone()));
            }
            let tr = tracker.as_mut().unwrap();

            if !local_running && (sp_active || local_intended) {
                let restarted_or_cleared = rt.block_on(async {
                    let _guard = WINDOWS_PROXY_OPERATION.lock().await;
                    let now_sp = sysproxy_status().ok().is_some_and(|s| s.journal_active);
                    let now_intended = is_local_core_intended();
                    if is_local_core_running()
                        || (!now_sp && !now_intended)
                        || fetch_diagnostics()
                            .await
                            .is_ok_and(|d| d.phase == Phase::Active)
                    {
                        return false;
                    }
                    if tr.record_unexpected_exit(std::time::Instant::now())
                        && let Ok(store) = load_profiles()
                        && start_local_core_for_store(&store).is_ok()
                    {
                        return true;
                    }
                    stop_local_core();
                    if now_sp {
                        let _ = sysproxy_disable();
                    }
                    notify_windows_if_enabled(
                        bi("本地代理内核已停止", "Local Proxy Core Stopped"),
                        bi(
                            "本地代理内核异常退出且未能恢复，已自动关闭系统代理以避免断网，请检查节点配置或日志。",
                            "Local proxy core stopped unexpectedly; system proxy was restored so your network stays online.",
                        ),
                        "home",
                        DesktopNotificationLevel::Error,
                    );
                    true
                });
                // Reset sleep tracker timestamps so time spent waiting on locks doesn't look like system sleep.
                tracker = None;
                if !is_local_core_running() {
                    was_managing = false;
                }
                if restarted_or_cleared {
                    let _ = app.emit("netd://sync", ());
                    let _ = app.emit("netd://tray-sync", ());
                }
                continue;
            }

            let action = tr.observe(now_wall, now_mono, fp);
            if action != LocalNetworkAction::None {
                let refreshed = rt.block_on(async {
                    let _guard = WINDOWS_PROXY_OPERATION.lock().await;
                    let still_tun = fetch_diagnostics()
                        .await
                        .is_ok_and(|d| d.phase == Phase::Active);
                    let still_sp = sysproxy_status().ok().is_some_and(|s| s.journal_active);
                    if still_tun || (!is_local_core_running() && !still_sp) {
                        return false;
                    }
                    let Ok(store) = load_profiles() else {
                        return false;
                    };
                    if start_local_core_for_store(&store).is_ok() {
                        if still_sp {
                            let http_port = store.routing.effective_http_port();
                            let expected = format!("127.0.0.1:{http_port}");
                            if sysproxy_status().is_ok_and(|s| {
                                s.journal_active
                                    && (!s.enabled || s.server.as_deref() != Some(expected.as_str()))
                            }) {
                                let _ = sysproxy_enable(expected);
                            }
                        }
                        return true;
                    }
                    false
                });
                tracker = None;
                if refreshed {
                    notify_windows_if_enabled(
                        bi("本地代理已自动恢复", "Local Proxy Reconnected"),
                        bi(
                            "检测到休眠唤醒或网络切换，已自动重建本地代理连接。",
                            "Network switch or wake from sleep detected; local proxy reconnected automatically.",
                        ),
                        "home",
                        DesktopNotificationLevel::Info,
                    );
                    let _ = app.emit("netd://sync", ());
                    let _ = app.emit("netd://tray-sync", ());
                }
            }
        }
    });
}

