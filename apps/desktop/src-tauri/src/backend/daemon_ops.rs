use super::*;

#[cfg(windows)]
pub async fn send_command(command: Command) -> Result<Response, String> {
    request(PIPE_PATH, &Request { command })
        .await
        .map_err(|e| format!("{}: {e}", bi("IPC 请求失败", "IPC request failed")))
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
            max_sessions: 0,
            dropped_sessions: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            wintun_ready: false,
            xray_ready: false,
            config_ready: false,
        },
        Ok(Response::Error { message }) => return Err(message),
        Ok(_) => return Err(bi("意外的响应类型", "Unexpected daemon response type").to_owned()),
        Err(err) => {
            if let Some((engine, uptime_secs, tx_bytes, rx_bytes, active_sessions)) = local_core_metrics() {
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
                    active_sessions,
                    max_sessions: 0,
                    dropped_sessions: 0,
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
        if let Some((engine, uptime_secs, tx_bytes, rx_bytes, active_sessions)) = local_core_metrics() {
            diag.engine = Some(engine);
            diag.uptime_secs = uptime_secs;
            diag.tx_bytes = tx_bytes;
            diag.rx_bytes = rx_bytes;
            diag.active_sessions = active_sessions;
            if diag.phase == Phase::Idle && diag.pending_journal_changes == 0 {
                diag.last_error = None;
            }
        }
    }
    Ok(diag)
}

pub async fn netd_start() -> Result<Phase, String> {
    match send_command(Command::Start).await? {
        Response::Ok { phase } => Ok(phase),
        Response::Diagnostics { diagnostics } => Ok(diagnostics.phase),
        Response::Error { message } => Err(message),
        _ => Err(bi("启动响应异常", "Unexpected start response").to_owned()),
    }
}

pub async fn netd_stop() -> Result<Phase, String> {
    match send_command(Command::Stop).await? {
        Response::Ok { phase } => Ok(phase),
        Response::Diagnostics { diagnostics } => Ok(diagnostics.phase),
        Response::Error { message } => Err(message),
        _ => Err(bi("停止响应异常", "Unexpected stop response").to_owned()),
    }
}

pub async fn netd_recover() -> Result<Phase, String> {
    match send_command(Command::Recover).await? {
        Response::Ok { phase } => Ok(phase),
        Response::Diagnostics { diagnostics } => Ok(diagnostics.phase),
        Response::Error { message } => Err(message),
        _ => Err(bi("恢复响应异常", "Unexpected recover response").to_owned()),
    }
}

#[derive(serde::Serialize)]
pub struct DesktopConnection {
    #[serde(flatten)]
    connection: ConnectionEntry,
    estimated_rule: Option<String>,
    outbound: Option<String>,
    from_access_log: bool,
    source: Option<String>,
    process_path: Option<String>,
    chains: Vec<String>,
    start_time: Option<String>,
    inbound_type: Option<String>,
    resolved_node: Option<String>,
    can_kill_single: bool,
}

pub(crate) fn resolve_connection_node_name(route: Option<&str>, store: &ProfileStore) -> Option<String> {
    let raw = route?.trim();
    if raw.is_empty() || matches!(raw, "direct" | "direct-app" | "block" | "dns-out") {
        return None;
    }
    let active_node = || {
        store
            .active_id
            .as_deref()
            .and_then(|id| store.nodes.iter().find(|n| n.id == id))
    };
    if raw == "proxy" {
        return active_node().map(|n| n.name.clone());
    }
    if let Some(gid) = raw
        .strip_prefix("group:")
        .or_else(|| raw.strip_prefix("app-group:"))
    {
        if let Some(group) = store.routing.route_groups.iter().find(|g| g.id == gid) {
            return match &group.action {
                GroupAction::Direct | GroupAction::Block => None,
                GroupAction::DefaultProxy => active_node().map(|n| n.name.clone()),
                GroupAction::Node(nid) => store
                    .nodes
                    .iter()
                    .find(|n| &n.id == nid)
                    .map(|n| n.name.clone()),
                GroupAction::AutoFastest => group
                    .resolve_auto_fastest(&store.nodes, &store.routing.node_latencies, false)
                    .or_else(|| active_node())
                    .map(|n| n.name.clone()),
                GroupAction::Fallback => group
                    .resolve_fallback(&store.nodes, &store.routing.node_latencies, false)
                    .or_else(|| active_node())
                    .map(|n| n.name.clone()),
            };
        }
        return None;
    }
    if let Some(nid) = raw.strip_prefix("node:") {
        return store
            .nodes
            .iter()
            .find(|n| n.id == nid)
            .map(|n| n.name.clone());
    }
    store
        .nodes
        .iter()
        .find(|n| n.id == raw || n.name == raw)
        .map(|n| n.name.clone())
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
    let daemon_connections = match send_command(Command::Connections).await {
        Ok(Response::Connections { connections }) => connections,
        Ok(Response::Error { message }) if !is_local_core_running() => return Err(message),
        _ => Vec::new(),
    };
    let use_local_core = daemon_connections.is_empty() && is_local_core_running();
    let local_connections = if use_local_core {
        tokio::task::spawn_blocking(local_core_connections)
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let store = load_profiles().ok();
    if use_local_core {
        let single_kill_supported = local_core_supports_single_kill();
        return Ok(local_connections
            .into_iter()
            .map(|lc| {
                let outbound = lc.entry.route.clone();
                let estimated_rule = store
                    .as_ref()
                    .and_then(|store| estimated_connection_rule(&lc.entry, store));
                let from_access_log = lc.entry.process_name.as_deref() == Some("local-proxy");
                let resolved_node = store
                    .as_ref()
                    .and_then(|store| resolve_connection_node_name(lc.entry.route.as_deref(), store));
                let can_kill_single = lc.entry.active && !from_access_log && single_kill_supported;
                DesktopConnection {
                    connection: lc.entry,
                    estimated_rule,
                    outbound,
                    from_access_log,
                    source: lc.source,
                    process_path: lc.process_path,
                    chains: lc.chains,
                    start_time: lc.start_time,
                    inbound_type: lc.inbound_type,
                    resolved_node,
                    can_kill_single,
                }
            })
            .collect());
    }
    Ok(daemon_connections
        .into_iter()
        .map(|connection| {
            let estimated_rule = store
                .as_ref()
                .and_then(|store| estimated_connection_rule(&connection, store));
            let chains = connection.route.clone().into_iter().collect();
            let resolved_node = store
                .as_ref()
                .and_then(|store| resolve_connection_node_name(connection.route.as_deref(), store));
            let can_kill_single = connection.active;
            DesktopConnection {
                connection,
                estimated_rule,
                outbound: None,
                from_access_log: false,
                source: None,
                process_path: None,
                chains,
                start_time: None,
                inbound_type: None,
                resolved_node,
                can_kill_single,
            }
        })
        .collect())
}

pub async fn kill_connections(id: Option<u64>) -> Result<KillConnectionsOutcome, String> {
    if let Ok(Response::ConnectionsKilled { count }) =
        send_command(Command::KillConnections { id }).await
    {
        if count > 0 || !is_local_core_running() {
            let message = if id.is_some() {
                if count > 0 {
                    bi("已断开该连接", "Connection closed").to_owned()
                } else {
                    bi("该连接已关闭", "Already closed").to_owned()
                }
            } else if count > 0 {
                if ui_is_en() {
                    format!("Closed {count} active connections")
                } else {
                    format!("已断开 {count} 条活跃连接")
                }
            } else {
                bi("当前无活跃连接需要断开", "No active connections to close").to_owned()
            };
            return Ok(KillConnectionsOutcome {
                count,
                supported: true,
                restarted_core: false,
                engine: Some("tun".to_owned()),
                message,
            });
        }
    }
    if is_local_core_running() {
        return tokio::task::spawn_blocking(move || local_core_kill_connections(id))
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(KillConnectionsOutcome {
        count: 0,
        supported: true,
        restarted_core: false,
        engine: None,
        message: bi("当前无活跃连接需要断开", "No active connections to close").to_owned(),
    })
}

pub(crate) fn strip_ansi_codes(s: &str) -> String {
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

pub fn load_profiles() -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| {
        format!(
            "{}: {e}",
            bi("解析配置路径失败", "Failed to resolve profile path")
        )
    })?;
    ProfileStore::load(&path).map_err(|e| {
        format!(
            "{}: {e}",
            bi("加载节点配置失败", "Failed to load profiles")
        )
    })
}

pub fn save_routing_prefs(prefs: RoutingPreferences) -> Result<ProfileStore, String> {
    prefs.validate_local_ports().map_err(|e| e.to_string())?;
    validate_route_groups(&prefs.route_groups).map_err(|e| e.to_string())?;
    if let Some(patch) = prefs.config_override_patch.as_deref() {
        let _ = validate_config_override_patch(patch).map_err(|e| e.to_string())?;
    }
    let path = default_store_path().map_err(|e| {
        format!(
            "{}: {e}",
            bi("解析配置路径失败", "Failed to resolve profile path")
        )
    })?;
    let mut active_preview_err = None;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        if let Some(patch) = prefs.config_override_patch.as_deref()
            && !patch.trim().is_empty()
            && let Some(active_id) = store.active_id.as_deref()
            && store.nodes.iter().any(|n| n.id == active_id)
        {
            let mut probe_store = store.clone();
            probe_store.routing = prefs.clone();
            if let Err(err) = build_rendered_config_preview_for_store(
                &probe_store,
                &prefs.takeover_mode,
                Some(patch.to_owned()),
                true,
            ) {
                active_preview_err = Some(err);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    active_preview_err.clone().unwrap_or_default(),
                ));
            }
        }
        store.routing = prefs;
        Ok(())
    }).map_err(|e| active_preview_err.unwrap_or_else(|| e.to_string()))?;
    Ok(store)
}

#[cfg(windows)]
pub(crate) static WINDOWS_PROXY_OPERATION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(windows)]
pub(crate) fn tun_render_options(routing: RoutingPreferences) -> RenderOptions {
    let socks_port = routing.effective_socks_port();
    let http_port = routing.effective_http_port();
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
        block_webrtc: routing.block_webrtc,
        direct_ips: routing.direct_ips,
        proxy_ips: routing.proxy_ips,
        bypass_apps: routing.bypass_apps,
        bypass_cidrs: routing.bypass_cidrs,
        sidecar_socks_port: socks_port,
        sidecar_http_port: Some(http_port),
        route_groups: routing.route_groups,
        node_latencies: routing.node_latencies,
        fake_ip: routing.fake_ip,
        fake_ip_excludes: routing.fake_ip_excludes,
        dns_proxy_port: Some(10553),
        singbox_ruleset_dir: Some(r"C:\ProgramData\Netd\sidecars".to_owned()),
        singbox_managed_rulesets: true,
        config_override_patch: routing.config_override_patch,
        prefer_singbox_for_insecure: is_tun_singbox_ready(),
        geodata_dir: {
            let pd = std::path::Path::new(r"C:\ProgramData\Netd\sidecars");
            (pd.join("geoip.dat").is_file() && pd.join("geosite.dat").is_file())
                .then(|| r"C:\ProgramData\Netd\sidecars".to_owned())
        },
        ..RenderOptions::default()
    }
}

#[cfg(windows)]
pub async fn switch_node_now(id: String, routing: RoutingPreferences) -> Result<ProfileStore, String> {
    let _guard = WINDOWS_PROXY_OPERATION.lock().await;
    routing.validate_local_ports().map_err(|e| e.to_string())?;
    validate_route_groups(&routing.route_groups).map_err(|e| e.to_string())?;
    let path = default_store_path().map_err(|e| {
        format!(
            "{}: {e}",
            bi("解析配置路径失败", "Failed to resolve profile path")
        )
    })?;
    let previous = ProfileStore::load(&path).map_err(|e| {
        format!(
            "{}: {e}",
            bi("加载配置失败", "Failed to load configuration")
        )
    })?;
    let node = previous
        .nodes
        .iter()
        .find(|n| n.id == id)
        .cloned()
        .ok_or_else(|| bi("未找到目标节点", "Target node not found").to_owned())?;
    if !node.is_render_supported() {
        return Err(bi(
            "该节点协议（MASQUE）暂不支持内核渲染，请改用其他协议节点",
            "This node protocol (MASQUE) is not yet supported for core rendering; please choose another node",
        )
        .to_owned());
    }
    let mut store = previous.clone();
    store.active_id = Some(id);
    store.routing = routing.clone();

    let opts = tun_render_options(routing);
    let rendered = render_node_configs_with_nodes(&node, &store.nodes, &opts).map_err(|e| {
        format!(
            "{}: {e}",
            bi("渲染节点配置失败", "Failed to render node configuration")
        )
    })?;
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
                        return Err(if ui_is_en() {
                            format!("{error}; failed to restore prior proxy: {restore}")
                        } else {
                            format!("{error}；恢复原代理失败：{restore}")
                        });
                    }
                }
                return Err(error);
            }
            if sysproxy_status().is_ok_and(|s| s.journal_active) {
                let expected = format!("127.0.0.1:{}", next_for_core.routing.effective_http_port());
                if sysproxy_status().is_ok_and(|s| {
                    s.journal_active && (!s.enabled || s.server.as_deref() != Some(expected.as_str()))
                }) {
                    let _ = sysproxy_enable(expected);
                }
            }
            Ok::<(), String>(())
        })
        .await
        .map_err(|e| e.to_string())??;
    }

    if let Err(error) = store.save_if_unchanged(&path, &previous) {
        if local_was_running {
            let prev_for_core = previous.clone();
            let restore_res = tokio::task::spawn_blocking(move || {
                let res = start_local_core_for_store(&prev_for_core);
                if res.is_ok() && sysproxy_status().is_ok_and(|s| s.journal_active) {
                    let expected = format!("127.0.0.1:{}", prev_for_core.routing.effective_http_port());
                    let _ = sysproxy_enable(expected);
                }
                res
            })
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r);
            if let Err(restore) = restore_res {
                return Err(if ui_is_en() {
                    format!("Failed to save profile: {error}; failed to restore prior proxy: {restore}")
                } else {
                    format!("保存配置失败: {error}；恢复原代理失败：{restore}")
                });
            }
        }
        return Err(format!(
            "{}: {error}",
            bi("保存配置失败", "Failed to save profile")
        ));
    }

    if let Some(dir) = path.parent() {
        let _ = write_private_file(&dir.join("netd.draft.toml"), rendered.netd_toml.as_bytes());
        if let Some(ref xray_json) = rendered.xray_json {
            let _ = write_private_file(&dir.join("xray.draft.json"), xray_json.as_bytes());
        }
    }
    if !tun_active && store.routing.takeover_mode != "tun" {
        return Ok(store);
    }
    let mut retried_srs = false;
    loop {
        match send_command(Command::ApplyConfig {
            netd_toml: rendered.netd_toml.clone(),
            xray_json: rendered.xray_json.clone(),
            restart_if_active: true,
        })
        .await
        {
            Ok(Response::Ok { .. } | Response::Diagnostics { .. }) => return Ok(store),
            Ok(Response::Error { message })
                if tun_active && !retried_srs && is_missing_singbox_ruleset_error(&message) =>
            {
                retried_srs = true;
                match tokio::task::spawn_blocking(sync_singbox_rulesets_to_programdata_sync).await {
                    Ok(Ok(_)) => continue,
                    Ok(Err(sync_err)) => {
                        let _ = previous.save_if_unchanged(&path, &store);
                        return Err(sync_err);
                    }
                    Err(join_err) => {
                        let _ = previous.save_if_unchanged(&path, &store);
                        return Err(join_err.to_string());
                    }
                }
            }
            Ok(Response::Error { message }) => {
                if !tun_active || is_local_core_running() {
                    return Ok(store);
                } else {
                    previous.save_if_unchanged(&path, &store).map_err(|restore| {
                        format!(
                            "{}: {restore}",
                            bi("恢复配置失败", "Failed to restore profile")
                        )
                    })?;
                    return Err(message);
                }
            }
            Ok(_) => {
                if !tun_active || is_local_core_running() {
                    return Ok(store);
                } else {
                    previous.save_if_unchanged(&path, &store).map_err(|restore| {
                        format!(
                            "{}: {restore}",
                            bi("恢复配置失败", "Failed to restore profile")
                        )
                    })?;
                    return Err(bi("热切换返回异常响应", "Unexpected response during hot reload").to_owned());
                }
            }
            Err(e) => {
                if !tun_active || is_local_core_running() {
                    return Ok(store);
                } else {
                    previous.save_if_unchanged(&path, &store).map_err(|restore| {
                        format!(
                            "{}: {restore}",
                            bi("恢复配置失败", "Failed to restore profile")
                        )
                    })?;
                    return Err(e);
                }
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

#[derive(Debug, Clone, serde::Serialize)]
pub struct ProfileSwitchOutcome {
    pub profile_sets: ProfileSetList,
    pub store: ProfileStore,
    pub reconnected: bool,
    pub disconnected: bool,
}

#[cfg(windows)]
async fn apply_switched_profile_live(
    list: ProfileSetList,
    store: ProfileStore,
) -> Result<ProfileSwitchOutcome, String> {
    let tun_active = fetch_diagnostics()
        .await
        .is_ok_and(|d| d.phase == Phase::Active);
    let local_running = is_local_core_running();
    if !tun_active && !local_running {
        return Ok(ProfileSwitchOutcome {
            profile_sets: list,
            store,
            reconnected: false,
            disconnected: false,
        });
    }
    let target_id = store
        .active_id
        .as_deref()
        .and_then(|aid| store.nodes.iter().find(|n| n.id == aid && n.is_render_supported()))
        .or_else(|| store.nodes.iter().find(|n| n.is_render_supported()))
        .map(|n| n.id.clone());
    if let Some(tid) = target_id {
        let updated = switch_node_now(tid, store.routing.clone()).await?;
        Ok(ProfileSwitchOutcome {
            profile_sets: list,
            store: updated,
            reconnected: true,
            disconnected: false,
        })
    } else {
        apply_takeover_mode("off").await?;
        Ok(ProfileSwitchOutcome {
            profile_sets: list,
            store,
            reconnected: false,
            disconnected: true,
        })
    }
}

#[cfg(windows)]
pub async fn switch_profile_set_live(id: String) -> Result<ProfileSwitchOutcome, String> {
    let (list, store) = tokio::task::spawn_blocking(move || -> Result<(ProfileSetList, ProfileStore), String> {
        let data_dir = default_data_dir().map_err(|e| e.to_string())?;
        switch_profile_set_in(&data_dir, &id).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    apply_switched_profile_live(list, store).await
}

#[cfg(windows)]
pub async fn create_profile_set_live(
    name: String,
    clone_from_id: Option<String>,
    switch_now: bool,
) -> Result<ProfileSwitchOutcome, String> {
    let (list, store) = create_profile_set(name, clone_from_id, switch_now)?;
    if switch_now {
        apply_switched_profile_live(list, store).await
    } else {
        Ok(ProfileSwitchOutcome {
            profile_sets: list,
            store,
            reconnected: false,
            disconnected: false,
        })
    }
}

#[cfg(windows)]
pub async fn import_profile_set_live(
    name: String,
    payload: String,
    switch_now: bool,
) -> Result<(ProfileSwitchOutcome, usize), String> {
    let (list, store, imported_count) = import_profile_set(name, payload, switch_now)?;
    let outcome = if switch_now {
        apply_switched_profile_live(list, store).await?
    } else {
        ProfileSwitchOutcome {
            profile_sets: list,
            store,
            reconnected: false,
            disconnected: false,
        }
    };
    Ok((outcome, imported_count))
}

#[cfg(windows)]
pub async fn delete_profile_set_live(id: String) -> Result<ProfileSwitchOutcome, String> {
    let prev_active = list_profile_sets().ok().map(|l| l.active_id);
    let (list, store) = tokio::task::spawn_blocking(move || -> Result<(ProfileSetList, ProfileStore), String> {
        let data_dir = default_data_dir().map_err(|e| e.to_string())?;
        delete_profile_set_in(&data_dir, &id).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    if prev_active.as_deref() != Some(list.active_id.as_str()) {
        apply_switched_profile_live(list, store).await
    } else {
        Ok(ProfileSwitchOutcome {
            profile_sets: list,
            store,
            reconnected: false,
            disconnected: false,
        })
    }
}

pub fn test_route_sync(target: String, app: Option<String>) -> Result<RouteTestResult, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(bi(
            "请输入域名、URL 或 IP 地址",
            "Please enter a domain, URL, or IP address",
        ).to_owned());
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
    let mode = match store.routing.takeover_mode.as_str() {
        "tun" => "tun",
        "port" => "port",
        _ => "sysproxy",
    };
    if mode == "tun" {
        let mut ready_phase = None;
        for attempt in 0..15 {
            match send_command(Command::Status).await {
                Ok(Response::Ok { phase }) => {
                    ready_phase = Some(phase);
                    break;
                }
                _ => {
                    if attempt < 14 {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }
        let Some(phase) = ready_phase else { return; };
        if phase != Phase::Idle {
            return;
        }
    }
    let _ = apply_takeover_mode(mode).await;
}

pub fn remove_node(id: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("{}: {e}", bi("解析路径失败", "Failed to resolve path")))?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        store.remove_node(&id);
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
}

pub fn remove_subscription(id: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("{}: {e}", bi("解析路径失败", "Failed to resolve path")))?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        store.remove_subscription_and_nodes(&id);
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
}

pub fn toggle_pin_node(id: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("{}: {e}", bi("解析路径失败", "Failed to resolve path")))?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        store.toggle_pin(&id);
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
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
        return Err(bi(
            "请填写有效的节点名称、地址和端口",
            "Please enter a valid node name, host, and port",
        ).to_owned());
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
        .ok_or_else(|| bi("未找到指定节点", "Node not found").to_owned())?;
    node.to_share_uri().ok_or_else(|| {
        bi(
            "当前节点协议暂不支持标准分享链接，请改用复制地址",
            "This node protocol does not support share URIs; copy the address instead",
        )
        .to_owned()
    })
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RenderedConfigPreview {
    pub engine: String,
    pub mode: String,
    pub node_name: String,
    pub patch_applied: bool,
    pub redacted: bool,
    pub core_config_json: Option<String>,
    pub netd_toml: String,
    pub protected_paths: Vec<String>,
}

fn mask_json_node(val: &mut serde_json::Value, under_users: bool) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let kl = k.to_ascii_lowercase();
                let is_secret_key = matches!(
                    kl.as_str(),
                    "password" | "auth" | "secret" | "private_key" | "privatekey" | "uuid"
                ) || (under_users && kl == "id");
                if is_secret_key {
                    if let Some(s) = v.as_str()
                        && !s.is_empty()
                    {
                        *v = serde_json::Value::String("***".to_owned());
                    }
                } else {
                    mask_json_node(v, kl == "users");
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                mask_json_node(item, under_users);
            }
        }
        _ => {}
    }
}

pub fn redact_config_json_value(val: &mut serde_json::Value) {
    mask_json_node(val, false);
}

pub fn redact_netd_toml(toml: &str) -> String {
    toml.lines()
        .map(|line| {
            let trimmed = line.trim_start();
            if trimmed.starts_with("password") && line.contains('=') {
                "password = \"***\"".to_owned()
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + if toml.ends_with('\n') { "\n" } else { "" }
}

pub fn build_rendered_config_preview_for_store(
    store: &ProfileStore,
    mode: &str,
    draft_patch: Option<String>,
    redact: bool,
) -> Result<RenderedConfigPreview, String> {
    let active_id = store
        .active_id
        .as_deref()
        .ok_or_else(|| bi("请先选择一个代理节点再预览配置", "Select an active node first to preview config").to_owned())?;
    let node = store
        .nodes
        .iter()
        .find(|n| n.id == active_id)
        .ok_or_else(|| bi("当前选中节点不存在", "Selected node not found").to_owned())?;

    let mut routing = store.routing.clone();
    if let Some(p) = draft_patch {
        routing.config_override_patch = if p.trim().is_empty() { None } else { Some(p) };
    }
    let patch_applied = routing
        .config_override_patch
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());

    let mode_norm = if mode.eq_ignore_ascii_case("tun") {
        "tun"
    } else {
        "sysproxy"
    };
    let mut opts = if mode_norm == "tun" {
        #[cfg(windows)]
        {
            tun_render_options(routing.clone())
        }
        #[cfg(not(windows))]
        {
            RenderOptions::default()
        }
    } else {
        let local_dir = private_user_work_dir("local-core");
        let user_sidecars = private_user_work_dir("sidecars");
        RenderOptions {
            dns_server: routing
                .dns_server
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "1.1.1.1".to_owned()),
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
        block_webrtc: routing.block_webrtc,
            direct_ips: routing.direct_ips.clone(),
            proxy_ips: routing.proxy_ips.clone(),
            bypass_apps: routing.bypass_apps.clone(),
            bypass_cidrs: routing.bypass_cidrs.clone(),
            serve_local_proxy: true,
            sidecar_socks_port: routing.effective_socks_port(),
            sidecar_http_port: Some(routing.effective_http_port()),
            enable_app_routes: false,
            route_groups: routing.route_groups.clone(),
            node_latencies: routing.node_latencies.clone(),
            xray_access_log: Some(local_dir.join("xray.access.log").to_string_lossy().into_owned()),
            singbox_clash_api: Some("127.0.0.1:19090".to_owned()),
            singbox_clash_secret: Some("preview-clash-secret".to_owned()),
            singbox_cache_file: Some(local_dir.join("sing-box.cache.db").to_string_lossy().into_owned()),
            singbox_ruleset_dir: Some(user_sidecars.to_string_lossy().into_owned()),
            singbox_managed_rulesets: true,
            config_override_patch: routing.config_override_patch.clone(),
            ..RenderOptions::default()
        }
    };
    if mode_norm == "tun" && patch_applied {
        opts.config_override_patch = routing.config_override_patch;
    }

    let rendered = render_node_configs_with_nodes(node, &store.nodes, &opts)
        .map_err(|e| e.to_string())?;
    let engine_lbl = match rendered.engine {
        EngineKind::Xray => "xray",
        EngineKind::Hysteria2 => "hysteria2",
        EngineKind::SingBox => "sing-box",
        EngineKind::DirectSocks5 => "socks5",
    }
    .to_owned();
    let protected_paths = protected_config_paths(rendered.engine)
        .iter()
        .map(|s| (*s).to_owned())
        .collect();

    let core_config_json = match rendered.xray_json {
        Some(raw) if redact => {
            let mut val: serde_json::Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            redact_config_json_value(&mut val);
            Some(serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?)
        }
        other => other,
    };
    let netd_toml = if redact {
        redact_netd_toml(&rendered.netd_toml)
    } else {
        rendered.netd_toml
    };

    Ok(RenderedConfigPreview {
        engine: engine_lbl,
        mode: mode_norm.to_owned(),
        node_name: node.name.clone(),
        patch_applied,
        redacted: redact,
        core_config_json,
        netd_toml,
        protected_paths,
    })
}

pub fn preview_rendered_config(
    mode: Option<String>,
    patch: Option<String>,
    redact: Option<bool>,
) -> Result<RenderedConfigPreview, String> {
    let store = load_profiles()?;
    let target_mode = mode
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| store.routing.takeover_mode.clone());
    build_rendered_config_preview_for_store(&store, &target_mode, patch, redact.unwrap_or(true))
}

