#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(not(windows))]
compile_error!("Netd desktop targets Windows 11 x64 only.");

mod backend;

use netd_profiles::{
    ExitProbeResult, NodeProfile, PingResult, ProfileStore, RouteTestResult, RoutingPreferences,
    SpeedTestResult, WebDavConfig,
};
use netd_protocol::{Diagnostics, LogEntry, Phase};
use serde::Serialize;
use tauri::image::Image;
#[cfg(windows)]
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
#[cfg(windows)]
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
#[cfg(windows)]
use tauri::Listener;
use tauri::{AppHandle, Emitter, Manager, WindowEvent};

#[derive(Debug, Clone, Serialize)]
struct HealthItem {
    name: String,
    ok: bool,
    detail: String,
}

use std::sync::atomic::{AtomicBool, Ordering};

static CLOSE_TO_TRAY: AtomicBool = AtomicBool::new(cfg!(windows));

#[derive(Debug, Clone, Serialize)]
struct AppBootstrap {
    platform: &'static str,
    env: backend::EnvironmentStatus,
    store: ProfileStore,
    profile_sets: netd_profiles::ProfileSetList,
    traffic_history: netd_profiles::TrafficHistory,
    settings: backend::SettingsSnapshot,
    local_core_running: bool,
    local_core_engine: Option<String>,
    uwp_text: String,
    webdav: WebDavConfig,
    lan_ip: Option<String>,
    crash_notice: Option<backend::CrashNotice>,
    protocol_status: backend::ProtocolRegistrationStatus,
    pending_deep_link: Option<backend::DeepLinkImport>,
    version: String,
}

struct PendingDeepLink(std::sync::Mutex<Option<backend::DeepLinkImport>>);
struct TrackedWindowGeom(std::sync::Mutex<Option<backend::WindowGeometry>>);

fn make_window_icon() -> Image<'static> {
    const RAW48: &[u8] = include_bytes!("../icons/icon48.rgba");
    Image::new_owned(RAW48.to_vec(), 48, 48)
}

struct McpWatcherWake(std::sync::Mutex<std::sync::mpsc::Sender<()>>);

#[cfg(windows)]
struct TrayMenuHandles {
    menu: Menu<tauri::Wry>,
    status_hdr: MenuItem<tauri::Wry>,
    take_toggle: MenuItem<tauri::Wry>,
    mcp_pending: MenuItem<tauri::Wry>,
    mcp_shown: AtomicBool,
    takeover_submenu: Submenu<tauri::Wry>,
    routing_submenu: Submenu<tauri::Wry>,
    take_sysproxy: CheckMenuItem<tauri::Wry>,
    take_port: CheckMenuItem<tauri::Wry>,
    take_tun: CheckMenuItem<tauri::Wry>,
    mode_rule: CheckMenuItem<tauri::Wry>,
    mode_global: CheckMenuItem<tauri::Wry>,
    mode_direct: CheckMenuItem<tauri::Wry>,
    nodes_submenu: Submenu<tauri::Wry>,
    copy_proxy: MenuItem<tauri::Wry>,
    copy_proxy_shown: AtomicBool,
    network_rescue: MenuItem<tauri::Wry>,
    show: MenuItem<tauri::Wry>,
    open_settings: MenuItem<tauri::Wry>,
    quit: MenuItem<tauri::Wry>,
}

#[cfg(windows)]
static TRAY_SPEED_TRACKER: std::sync::OnceLock<std::sync::Mutex<backend::TraySpeedTracker>> =
    std::sync::OnceLock::new();
#[cfg(windows)]
static LAST_TRAY_SYNC_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static QUITTING: AtomicBool = AtomicBool::new(false);

fn perform_safe_quit(app: AppHandle) {
    if QUITTING.swap(true, Ordering::SeqCst) {
        return;
    }
    flush_window_geometry(&app);
    tauri::async_runtime::spawn(async move {
        #[cfg(windows)]
        let _op_guard = tokio::time::timeout(
            std::time::Duration::from_secs(4),
            backend::WINDOWS_PROXY_OPERATION.lock(),
        )
        .await
        .ok();
        backend::stop_local_core();
        backend::restore_sysproxy_if_active();
        if let Ok(Ok(diag)) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            backend::fetch_diagnostics(),
        )
        .await
            && matches!(diag.phase, Phase::Active | Phase::Preparing)
        {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                backend::netd_stop(),
            )
            .await;
        }
        app.exit(0);
    });
}

#[cfg(windows)]
static LAST_TRAY_NODES_SIG: std::sync::OnceLock<std::sync::Mutex<String>> =
    std::sync::OnceLock::new();

#[cfg(windows)]
fn rebuild_tray_nodes_submenu(app: &AppHandle, sub: &Submenu<tauri::Wry>, store: &ProfileStore) {
    let mut ordered = store.nodes.clone();
    ordered.sort_by(|a, b| {
        let rank = |node: &NodeProfile| (
            store.active_id.as_deref() == Some(node.id.as_str()),
            store.pinned_ids.contains(&node.id),
        );
        rank(b).cmp(&rank(a))
    });
    let has_nodes = !ordered.is_empty();
    let top8: Vec<NodeProfile> = ordered.into_iter().take(8).collect();
    let fastest_label = if has_nodes {
        backend::bi("测速并选最快", "Benchmark & Select Fastest")
    } else {
        backend::bi("暂无可用节点", "No Nodes Available")
    };
    let mut sig = String::with_capacity(256);
    sig.push_str(fastest_label);
    sig.push('|');
    if let Some(aid) = store.active_id.as_deref() {
        sig.push_str(aid);
    }
    for n in &top8 {
        sig.push('|');
        sig.push_str(&n.id);
        sig.push(':');
        sig.push_str(&n.name);
        sig.push(':');
        sig.push_str(n.protocol_label());
    }
    let sig_slot = LAST_TRAY_NODES_SIG.get_or_init(|| std::sync::Mutex::new(String::new()));
    if let Ok(mut prev) = sig_slot.lock() {
        if *prev == sig {
            return;
        }
        *prev = sig;
    }

    if let Ok(existing) = sub.items() {
        for item in existing {
            let _ = sub.remove(&item);
        }
    }
    for n in top8 {
        let is_active = store.active_id.as_deref() == Some(n.id.as_str());
        let label = if is_active {
            format!("● {} [{}]", n.name, n.protocol_label())
        } else {
            format!("{} [{}]", n.name, n.protocol_label())
        };
        if let Ok(item) = MenuItem::with_id(app, format!("node:{}", n.id), label, true, None::<&str>) {
            let _ = sub.append(&item);
        }
    }
    if has_nodes {
        if let Ok(separator) = PredefinedMenuItem::separator(app) {
            let _ = sub.append(&separator);
        }
    }
    if let Ok(item) = MenuItem::with_id(app, "fastest", fastest_label, has_nodes, None::<&str>) {
        let _ = sub.append(&item);
    }
}

#[cfg(windows)]
fn sync_tray_state(app: &AppHandle, diag_opt: Option<&Diagnostics>) {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    LAST_TRAY_SYNC_MS.store(now_ms, Ordering::Relaxed);

    let tun_on = diag_opt.is_some_and(|d| d.phase == Phase::Active);
    let sp_on = backend::sysproxy_status().ok().is_some_and(|s| s.journal_active);
    let port_on = !tun_on && !sp_on && backend::is_local_core_running();
    let store = backend::load_profiles().unwrap_or_default();
    let rmode = match store.routing.routing_mode.as_str() {
        "direct" => "direct",
        "global" => "global",
        "rule" => "rule",
        _ => if store.routing.bypass_cn { "rule" } else { "global" },
    };
    let engaged = tun_on || sp_on || port_on;
    let restoring = diag_opt.is_some_and(|d| d.phase == Phase::Restoring);
    let has_error = diag_opt.is_some_and(|d| {
        d.last_error
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    });
    let preferred = match store.routing.takeover_mode.as_str() {
        "tun" => "tun",
        "port" => "port",
        _ => "sysproxy",
    };
    let preferred_label = match preferred {
        "tun" => "TUN",
        "port" => backend::bi("本地端口", "Local Port"),
        _ => backend::bi("系统代理", "System Proxy"),
    };
    let take_lbl = if tun_on {
        backend::bi("TUN 虚拟网卡", "TUN Virtual Adapter")
    } else if sp_on {
        backend::bi("系统代理", "System Proxy")
    } else if port_on {
        backend::bi("仅本地端口", "Local Ports Only")
    } else if restoring {
        backend::bi("TUN 待恢复", "TUN Recovery Pending")
    } else if diag_opt.is_none() && preferred == "tun" {
        backend::bi("服务离线", "Service Offline")
    } else {
        backend::bi("未接管", "Disconnected")
    };
    let mode_lbl = match rmode {
        "global" => backend::bi("全局模式", "Global Proxy"),
        "direct" => backend::bi("直连模式", "Direct"),
        _ => backend::bi("规则模式", "Rule-Based"),
    };

    let active_node = store
        .active_id
        .as_deref()
        .and_then(|id| store.nodes.iter().find(|n| n.id == id));
    let node_name = active_node.map(|n| n.name.as_str());
    let latency_ms = active_node.and_then(|n| store.routing.node_latencies.get(&n.id).copied());

    let mcp_pending_count = netd_profiles::default_data_dir()
        .ok()
        .and_then(|dir| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            netd_profiles::list_pending_approvals(&dir, now).ok()
        })
        .map_or(0, |v| v.len());

    let visual = backend::classify_tray_visual_state(
        tun_on,
        sp_on,
        port_on,
        restoring,
        has_error,
        mcp_pending_count,
        diag_opt.is_none() && preferred == "tun",
    );

    let tracker = TRAY_SPEED_TRACKER
        .get_or_init(|| std::sync::Mutex::new(backend::TraySpeedTracker::default()));
    let (rx_bps, tx_bps) = tracker
        .lock()
        .map(|mut t| {
            t.observe(
                std::time::Instant::now(),
                diag_opt.map_or(0, |d| d.rx_bytes),
                diag_opt.map_or(0, |d| d.tx_bytes),
                engaged,
            )
        })
        .unwrap_or((0, 0));

    let tooltip = backend::format_tray_tooltip(
        visual,
        take_lbl,
        mode_lbl,
        node_name,
        latency_ms,
        rx_bps,
        tx_bps,
        mcp_pending_count,
        backend::ui_is_en(),
    );

    if let Some(tray) = app.tray_by_id("main-tray") {
        let icon_buf = backend::render_tray_icon_rgba(visual);
        let _ = tray.set_icon(Some(Image::new_owned(icon_buf, 32, 32)));
        let _ = tray.set_tooltip(Some(tooltip));
    }
    if let Some(h) = app.try_state::<TrayMenuHandles>() {
        let short_node = node_name.map(|s| {
            let mut chars = s.chars();
            let head: String = chars.by_ref().take(18).collect();
            if chars.next().is_some() {
                format!("{head}…")
            } else {
                head
            }
        });
        let hdr_text = if engaged {
            let has_rate = rx_bps > 0 || tx_bps > 0;
            match (short_node.as_deref(), has_rate) {
                (Some(n), true) => format!(
                    "{take_lbl} · {n} · ↓{}",
                    backend::format_rate_compact(rx_bps)
                ),
                (Some(n), false) => format!("{take_lbl} · {n}"),
                (None, true) => format!(
                    "{take_lbl} · ↓ {} ↑ {}",
                    backend::format_rate_compact(rx_bps),
                    backend::format_rate_compact(tx_bps)
                ),
                (None, false) => take_lbl.to_owned(),
            }
        } else {
            match short_node.as_deref() {
                Some(n) => format!("{take_lbl} · {n}"),
                None => take_lbl.to_owned(),
            }
        };
        let _ = h.status_hdr.set_text(hdr_text);
        let toggle_label = if engaged {
            backend::bi("断开接管", "Disconnect").to_owned()
        } else if restoring && preferred == "tun" {
            backend::bi("前往网络恢复", "Open Network Recovery").to_owned()
        } else if backend::ui_is_en() {
            format!("Connect ({preferred_label})")
        } else {
            format!("连接（{preferred_label}）")
        };
        let _ = h.take_toggle.set_text(toggle_label);
        let want_mcp = mcp_pending_count > 0;
        if want_mcp {
            let mcp_lbl = if backend::ui_is_en() {
                format!("MCP Pending ({mcp_pending_count})")
            } else {
                format!("MCP 待审批 ({mcp_pending_count})")
            };
            let _ = h.mcp_pending.set_text(mcp_lbl);
            let _ = h.mcp_pending.set_enabled(true);
            if !h.mcp_shown.swap(true, Ordering::SeqCst) {
                let _ = h.menu.insert(&h.mcp_pending, 2);
            }
        } else if h.mcp_shown.swap(false, Ordering::SeqCst) {
            let _ = h.menu.remove(&h.mcp_pending);
        }
        let want_copy_proxy = store.routing.ui_advanced_mode;
        if want_copy_proxy {
            let _ = h.copy_proxy.set_text(backend::bi("复制终端代理命令", "Copy Terminal Proxy Cmd"));
            if !h.copy_proxy_shown.swap(true, Ordering::SeqCst) {
                let pos = h
                    .menu
                    .items()
                    .ok()
                    .and_then(|items| items.iter().position(|it| it.id().as_ref() == "network_rescue"))
                    .unwrap_or(6);
                let _ = h.menu.insert(&h.copy_proxy, pos);
            }
        } else if h.copy_proxy_shown.swap(false, Ordering::SeqCst) {
            let _ = h.menu.remove(&h.copy_proxy);
        }
        let _ = h.takeover_submenu.set_text(backend::bi("接管方式", "Takeover Mode"));
        let _ = h.take_sysproxy.set_text(backend::bi("系统代理", "System Proxy"));
        let _ = h.take_port.set_text(backend::bi("仅本地端口", "Local Ports Only"));
        let _ = h.take_tun.set_text(backend::bi("TUN 网卡", "TUN Adapter"));
        let _ = h.routing_submenu.set_text(if backend::ui_is_en() {
            format!("Routing: {mode_lbl}")
        } else {
            format!("分流：{mode_lbl}")
        });
        let _ = h.mode_rule.set_text(backend::bi("规则模式", "Rule-Based"));
        let _ = h.mode_global.set_text(backend::bi("全局模式", "Global Proxy"));
        let _ = h.mode_direct.set_text(backend::bi("直连模式", "Direct"));
        let _ = h.nodes_submenu.set_text(backend::bi("节点", "Nodes"));
        let _ = h.network_rescue.set_text(backend::bi("网络急救箱", "Network Rescue Kit"));
        let _ = h.show.set_text(backend::bi("打开 Netd", "Show Netd"));
        let _ = h.open_settings.set_text(backend::bi("设置", "Settings"));
        let _ = h.quit.set_text(backend::bi("安全退出（恢复网络）", "Safe Quit (Restore Network)"));
        let _ = h.take_tun.set_enabled(!restoring);
        let _ = h.take_sysproxy.set_checked(!tun_on && sp_on);
        let _ = h.take_port.set_checked(port_on);
        let _ = h.take_tun.set_checked(tun_on);
        let _ = h.mode_rule.set_checked(rmode == "rule");
        let _ = h.mode_global.set_checked(rmode == "global");
        let _ = h.mode_direct.set_checked(rmode == "direct");
        rebuild_tray_nodes_submenu(app, &h.nodes_submenu, &store);
    }
}

fn flush_window_geometry(app: &AppHandle) {
    if let Some(state) = app.try_state::<TrackedWindowGeom>()
        && let Ok(guard) = state.0.lock()
        && let Some(geom) = guard.as_ref()
    {
        backend::save_window_geometry(geom);
    }
}

#[tauri::command]
fn win_drag(window: tauri::WebviewWindow) -> Result<(), String> {
    window.start_dragging().map_err(|e| e.to_string())
}

#[tauri::command]
fn win_minimize(window: tauri::WebviewWindow) -> Result<(), String> {
    window.minimize().map_err(|e| e.to_string())
}

#[tauri::command]
fn win_toggle_maximize(window: tauri::WebviewWindow) -> Result<(), String> {
    if window.is_maximized().unwrap_or(false) {
        window.unmaximize().map_err(|e| e.to_string())
    } else {
        window.maximize().map_err(|e| e.to_string())
    }
}

#[tauri::command]
fn win_hide(window: tauri::WebviewWindow) -> Result<(), String> {
    window.hide().map_err(|e| e.to_string())
}

#[tauri::command]
fn win_quit(app: AppHandle) {
    perform_safe_quit(app);
}

#[tauri::command]
async fn get_bootstrap(pending: tauri::State<'_, PendingDeepLink>) -> Result<AppBootstrap, String> {
    let pending_dl = pending.0.lock().ok().and_then(|mut g| g.take());
    tokio::task::spawn_blocking(move || {
        let store = backend::load_profiles().unwrap_or_default();
        backend::set_ui_language(store.routing.language.as_deref().unwrap_or("zh-CN"));
        let settings = backend::load_settings_snapshot();
        let uwp_text = backend::uwp_status()
            .map(|u| {
                if backend::ui_is_en() {
                    format!(
                        "{}/{} UWP container(s) exempted ({} added by Netd)",
                        u.currently_exempt, u.total_containers, u.added_by_netd
                    )
                } else {
                    format!(
                        "已豁免 {}/{} 个 UWP 容器（Netd 新增 {}）",
                        u.currently_exempt, u.total_containers, u.added_by_netd
                    )
                }
            })
            .unwrap_or_else(|_| backend::bi("UWP 状态不可用", "UWP status unavailable").to_owned());
        let local_running = backend::is_local_core_running();
        AppBootstrap {
            platform: std::env::consts::OS,
            env: settings.env_status.clone(),
            store,
            profile_sets: backend::list_profile_sets().unwrap_or_default(),
            traffic_history: backend::load_traffic_history(),
            settings,
            local_core_running: local_running,
            local_core_engine: if local_running { backend::local_core_engine() } else { None },
            uwp_text,
            webdav: backend::load_webdav_config(),
            lan_ip: backend::detect_lan_ipv4(),
            crash_notice: backend::pending_crash_notice(),
            protocol_status: backend::protocol_registration_status(),
            pending_deep_link: pending_dl,
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn dismiss_crash_notice() -> Result<(), String> {
    tokio::task::spawn_blocking(backend::dismiss_crash_notice)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn set_language(app: AppHandle, lang: String) -> Result<(), String> {
    let normalized = if lang.trim().eq_ignore_ascii_case("en-US")
        || lang.trim().eq_ignore_ascii_case("en")
    {
        "en-US"
    } else {
        "zh-CN"
    };
    backend::set_ui_language(normalized);
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(path) = netd_profiles::default_store_path() {
            let _ = ProfileStore::edit(&path, |store| {
                store.routing.language = Some(normalized.to_owned());
                Ok(())
            });
        }
    })
    .await;
    let diag = backend::fetch_diagnostics().await.ok();
    sync_tray_state(&app, diag.as_ref());
    Ok(())
}

#[tauri::command]
async fn get_quick_state() -> Result<backend::QuickTakeoverState, String> {
    tokio::task::spawn_blocking(backend::quick_takeover_state)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn set_close_to_tray(enabled: bool) {
    CLOSE_TO_TRAY.store(enabled, Ordering::Relaxed);
}

#[tauri::command]
async fn get_diagnostics(_app: AppHandle) -> Result<Diagnostics, String> {
    let res = backend::fetch_diagnostics().await;
    #[cfg(windows)]
    sync_tray_state(&_app, res.as_ref().ok());
    res
}

#[tauri::command]
async fn set_takeover_mode(_app: AppHandle, mode: String) -> Result<String, String> {
    let msg = backend::apply_takeover_mode(&mode).await?;
    #[cfg(windows)]
    {
        let diag = backend::fetch_diagnostics().await.ok();
        sync_tray_state(&_app, diag.as_ref());
    }
    Ok(msg)
}

#[tauri::command]
async fn preview_rendered_config(
    mode: Option<String>,
    patch: Option<String>,
    redact: Option<bool>,
) -> Result<backend::RenderedConfigPreview, String> {
    tokio::task::spawn_blocking(move || backend::preview_rendered_config(mode, patch, redact))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_connections() -> Result<Vec<backend::DesktopConnection>, String> {
    backend::fetch_connections().await
}

#[tauri::command]
async fn kill_connections(id: Option<u64>) -> Result<backend::KillConnectionsOutcome, String> {
    backend::kill_connections(id).await
}

#[tauri::command]
async fn get_logs() -> Result<Vec<LogEntry>, String> {
    backend::fetch_logs().await
}

#[tauri::command]
async fn apply_routing(_app: AppHandle, routing: RoutingPreferences) -> Result<ProfileStore, String> {
    let res = backend::apply_routing_now(routing).await?;
    #[cfg(windows)]
    {
        let diag = backend::fetch_diagnostics().await.ok();
        sync_tray_state(&_app, diag.as_ref());
    }
    Ok(res)
}

#[tauri::command]
async fn save_routing(routing: RoutingPreferences) -> Result<ProfileStore, String> {
    tokio::task::spawn_blocking(move || backend::save_routing_prefs(routing))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn test_route(target: String, app: Option<String>) -> Result<RouteTestResult, String> {
    tokio::task::spawn_blocking(move || backend::test_route_sync(target, app))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_rule_shadows() -> Result<Vec<netd_profiles::RuleShadowWarning>, String> {
    tokio::task::spawn_blocking(backend::rule_shadows_sync)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn probe_group_latency(group_id: String) -> Result<Option<u64>, String> {
    tokio::task::spawn_blocking(move || backend::probe_group_latency_sync(group_id))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn switch_node(_app: AppHandle, id: String, routing: RoutingPreferences) -> Result<ProfileStore, String> {
    let res = backend::switch_node_now(id, routing).await?;
    #[cfg(windows)]
    {
        let diag = backend::fetch_diagnostics().await.ok();
        sync_tray_state(&_app, diag.as_ref());
    }
    Ok(res)
}

#[tauri::command]
async fn ping_node(id: Option<String>, host: String, port: u16) -> Option<u64> {
    backend::ping_one(id, host, port).await
}

#[tauri::command]
async fn ping_all_nodes(app: AppHandle, ids: Option<Vec<String>>) -> Result<Vec<PingResult>, String> {
    let store = backend::load_profiles()?;
    let targets = match ids {
        Some(list) if !list.is_empty() => {
            let wanted: std::collections::HashSet<&str> = list.iter().map(String::as_str).collect();
            store
                .nodes
                .iter()
                .filter(|n| wanted.contains(n.id.as_str()))
                .cloned()
                .collect()
        }
        _ => store.nodes.clone(),
    };
    let app_emit = app.clone();
    Ok(backend::ping_nodes_with_progress(targets, store.nodes, move |ev| {
        let _ = app_emit.emit("netd://ping-progress", ev);
    })
    .await)
}

#[tauri::command]
async fn toggle_pin(id: String) -> Result<ProfileStore, String> {
    tokio::task::spawn_blocking(move || backend::toggle_pin_node(id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn add_node(node: netd_profiles::NodeProfile) -> Result<ProfileStore, String> {
    tokio::task::spawn_blocking(move || backend::add_manual_node(node))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn export_node_uri(id: String) -> Result<String, String> {
    tokio::task::spawn_blocking(move || backend::export_node_uri(id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn remove_node(id: String) -> Result<ProfileStore, String> {
    tokio::task::spawn_blocking(move || backend::remove_node(id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn clear_nodes() -> Result<ProfileStore, String> {
    tokio::task::spawn_blocking(backend::clear_all_nodes)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn remove_subscription(id: String) -> Result<ProfileStore, String> {
    tokio::task::spawn_blocking(move || backend::remove_subscription(id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn update_subscription(id: String, name: String, url: String) -> Result<ProfileStore, String> {
    tokio::task::spawn_blocking(move || backend::update_subscription(id, name, url))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn refresh_one_subscription(id: String) -> Result<backend::ImportOutcome, String> {
    tokio::task::spawn_blocking(move || backend::refresh_one_subscription(id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn prepare_import(input: String, is_url: bool) -> Result<serde_json::Value, String> {
    tokio::task::spawn_blocking(move || backend::prepare_import(input, is_url))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn finish_import(ticket: u32, include_routes: Option<bool>) -> Result<Option<backend::ImportOutcome>, String> {
    tokio::task::spawn_blocking(move || backend::finish_import(ticket, include_routes))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn update_node(node: NodeProfile, routing: RoutingPreferences) -> Result<ProfileStore, String> {
    backend::update_node_now(node, routing).await
}

#[tauri::command]
async fn remove_nodes_bulk(ids: Vec<String>) -> Result<ProfileStore, String> {
    tokio::task::spawn_blocking(move || backend::remove_nodes_bulk(ids))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn refresh_subs() -> Result<ProfileStore, String> {
    tokio::task::spawn_blocking(backend::refresh_all_subscriptions)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn probe_exit() -> Result<ExitProbeResult, String> {
    tokio::task::spawn_blocking(backend::probe_exit_sync)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_speed_test() -> Result<SpeedTestResult, String> {
    tokio::task::spawn_blocking(backend::speed_test_sync)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn speed_test_node(id: String) -> Result<SpeedTestResult, String> {
    tokio::task::spawn_blocking(move || backend::speed_test_node_sync(id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn setup_all() -> Result<String, String> {
    tokio::task::spawn_blocking(backend::setup_all_elevated)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn install_singbox(local_path: Option<String>) -> Result<String, String> {
    tokio::task::spawn_blocking(move || backend::install_singbox_sync(local_path))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn update_geodata(app: AppHandle) -> Result<String, String> {
    tokio::task::spawn_blocking(move || backend::update_geodata_sync(Some(&app)))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn set_autostart(on: bool) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || backend::autostart_set(on))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn exempt_uwp() -> Result<String, String> {
    tokio::task::spawn_blocking(|| {
        let u = backend::uwp_exempt()?;
        Ok(if backend::ui_is_en() {
            format!(
                "{}/{} UWP container(s) exempted ({} added by Netd)",
                u.currently_exempt, u.total_containers, u.added_by_netd
            )
        } else {
            format!(
                "已豁免 {}/{} 个 UWP 容器（Netd 新增 {}）",
                u.currently_exempt, u.total_containers, u.added_by_netd
            )
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn set_git_proxy(url: Option<String>) -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(move || backend::git_proxy_set(url))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn webdav_upload(cfg: WebDavConfig) -> Result<String, String> {
    tokio::task::spawn_blocking(move || backend::webdav_sync_upload(cfg))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn webdav_download(cfg: WebDavConfig) -> Result<ProfileStore, String> {
    tokio::task::spawn_blocking(move || backend::webdav_sync_download(cfg))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn run_health_check() -> Result<Vec<HealthItem>, String> {
    let items = backend::run_network_health_check().await;
    Ok(items
        .into_iter()
        .map(|(name, ok, detail)| HealthItem { name, ok, detail })
        .collect())
}

#[tauri::command]
async fn backup_profiles() -> Result<String, String> {
    tokio::task::spawn_blocking(backend::export_backup)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn restore_backup() -> Result<ProfileStore, String> {
    tokio::task::spawn_blocking(backend::restore_default_backup)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn detect_installed_apps() -> Vec<backend::DetectedApp> {
    backend::detect_installed_apps()
}

#[tauri::command]
async fn detect_dev_environments() -> Result<backend::DevEnvDetection, String> {
    tokio::task::spawn_blocking(backend::detect_dev_environments)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn apply_coexistence_preset(
    _app: AppHandle,
    preset_id: String,
    enable: bool,
) -> Result<ProfileStore, String> {
    let mut store = backend::load_profiles()?;
    netd_profiles::apply_coexistence_preset(&mut store.routing, &preset_id, enable)
        .map_err(|e| e.to_string())?;
    let res = backend::apply_routing_now(store.routing).await?;
    #[cfg(windows)]
    {
        let diag = backend::fetch_diagnostics().await.ok();
        sync_tray_state(&_app, diag.as_ref());
    }
    Ok(res)
}

#[tauri::command]
fn open_data_dir(sidecars: Option<bool>) -> Result<String, String> {
    backend::open_data_dir(sidecars.unwrap_or(false))
}

#[tauri::command]
async fn check_updates() -> Result<netd_profiles::update::UpdateInfo, String> {
    tokio::task::spawn_blocking(backend::check_updates_sync)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn open_release_url(url: String) -> Result<(), String> {
    backend::open_release_url(&url)
}

#[tauri::command]
async fn download_and_install_update(
    app: AppHandle,
    installer_url: String,
    sha256sums_url: Option<String>,
    filename: String,
) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        backend::download_and_install_update_sync(Some(&app), installer_url, sha256sums_url, filename)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn read_clipboard() -> Result<String, String> {
    tokio::task::spawn_blocking(backend::read_clipboard_sync)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn export_support_bundle() -> Result<backend::SupportBundleResult, String> {
    backend::export_support_bundle().await
}

#[tauri::command]
async fn recover_network() -> Result<Phase, String> {
    backend::netd_recover().await
}

#[tauri::command]
async fn run_network_rescue(
    app: AppHandle,
    options: Option<backend::NetworkRescueOptions>,
) -> Result<backend::NetworkRescueReport, String> {
    let report = backend::run_network_rescue(options.unwrap_or_default()).await;
    #[cfg(windows)]
    {
        let diag = backend::fetch_diagnostics().await.ok();
        sync_tray_state(&app, diag.as_ref());
    }
    let _ = app.emit("netd://sync", ());
    Ok(report)
}

#[tauri::command]
async fn get_mcp_state() -> Result<backend::McpDesktopState, String> {
    tokio::task::spawn_blocking(backend::get_mcp_state_sync)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn set_mcp_policy(policy: String) -> Result<backend::McpDesktopState, String> {
    tokio::task::spawn_blocking(move || backend::set_mcp_policy_sync(policy))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn decide_mcp_approval(
    app: AppHandle,
    id: String,
    approve: bool,
) -> Result<backend::McpDesktopState, String> {
    let state = tokio::task::spawn_blocking(move || backend::decide_mcp_approval_sync(id, approve))
        .await
        .map_err(|e| e.to_string())??;
    if let Some(wake) = app.try_state::<McpWatcherWake>()
        && let Ok(tx) = wake.0.lock()
    {
        let _ = tx.send(());
    }
    let _ = app.emit("netd://mcp-pending", &state.pending_approvals);
    let _ = app.emit("netd://tray-sync", ());
    Ok(state)
}

#[tauri::command]
async fn send_test_notification() -> Result<(), String> {
    tokio::task::spawn_blocking(backend::send_test_notification_sync)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn sync_window_theme(window: tauri::WebviewWindow, dark: bool) -> Result<(), String> {
    let _ = window.set_theme(Some(if dark {
        tauri::Theme::Dark
    } else {
        tauri::Theme::Light
    }));
    let hwnd = window.hwnd().map_err(|e| e.to_string())?;
    netd_sysproxy::apply_win11_window_chrome(hwnd.0, dark).map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_protocol_status() -> Result<backend::ProtocolRegistrationStatus, String> {
    tokio::task::spawn_blocking(backend::protocol_registration_status)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_protocol_handler(
    scheme: String,
    enabled: bool,
) -> Result<backend::ProtocolRegistrationStatus, String> {
    tokio::task::spawn_blocking(move || backend::set_protocol_handler_sync(&scheme, enabled))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn list_profile_sets() -> Result<netd_profiles::ProfileSetList, String> {
    tokio::task::spawn_blocking(backend::list_profile_sets)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn create_profile_set(
    app: AppHandle,
    name: String,
    clone_from_id: Option<String>,
    switch_now: Option<bool>,
) -> Result<backend::ProfileSwitchOutcome, String> {
    let switch = switch_now.unwrap_or(false);
    let outcome = backend::create_profile_set_live(name, clone_from_id, switch).await?;
    if switch {
        backend::set_ui_language(outcome.store.routing.language.as_deref().unwrap_or("zh-CN"));
        let _ = app.emit("netd://sync", ());
        let _ = app.emit("netd://tray-sync", ());
    }
    Ok(outcome)
}

#[tauri::command]
async fn import_profile_set(
    app: AppHandle,
    name: String,
    payload: String,
    switch_now: Option<bool>,
) -> Result<serde_json::Value, String> {
    let switch = switch_now.unwrap_or(false);
    let (outcome, imported_count) =
        backend::import_profile_set_live(name, payload, switch).await?;
    if switch {
        backend::set_ui_language(outcome.store.routing.language.as_deref().unwrap_or("zh-CN"));
        let _ = app.emit("netd://sync", ());
        let _ = app.emit("netd://tray-sync", ());
    }
    Ok(serde_json::json!({
        "profile_sets": outcome.profile_sets,
        "store": outcome.store,
        "reconnected": outcome.reconnected,
        "disconnected": outcome.disconnected,
        "imported_count": imported_count,
    }))
}

#[tauri::command]
async fn rename_profile_set(id: String, name: String) -> Result<netd_profiles::ProfileSetList, String> {
    tokio::task::spawn_blocking(move || backend::rename_profile_set(id, name))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn switch_profile_set(
    app: AppHandle,
    id: String,
) -> Result<backend::ProfileSwitchOutcome, String> {
    let outcome = backend::switch_profile_set_live(id).await?;
    backend::set_ui_language(outcome.store.routing.language.as_deref().unwrap_or("zh-CN"));
    let _ = app.emit("netd://sync", ());
    let _ = app.emit("netd://tray-sync", ());
    Ok(outcome)
}

#[tauri::command]
async fn delete_profile_set(
    app: AppHandle,
    id: String,
) -> Result<backend::ProfileSwitchOutcome, String> {
    let outcome = backend::delete_profile_set_live(id).await?;
    backend::set_ui_language(outcome.store.routing.language.as_deref().unwrap_or("zh-CN"));
    let _ = app.emit("netd://sync", ());
    let _ = app.emit("netd://tray-sync", ());
    Ok(outcome)
}

#[tauri::command]
async fn export_node_qr(id: String) -> Result<backend::NodeQrExport, String> {
    tokio::task::spawn_blocking(move || backend::export_node_qr(id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn decode_clipboard_qr() -> Result<String, String> {
    tokio::task::spawn_blocking(backend::decode_clipboard_qr)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn decode_qr_luma(
    width: u32,
    height: u32,
    luma_base64: String,
) -> Result<String, String> {
    tokio::task::spawn_blocking(move || backend::decode_qr_luma(width, height, luma_base64))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_traffic_history() -> Result<netd_profiles::TrafficHistory, String> {
    tokio::task::spawn_blocking(backend::load_traffic_history)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn record_traffic_delta(
    date_key: String,
    rx_delta: u64,
    tx_delta: u64,
) -> Result<netd_profiles::TrafficHistory, String> {
    tokio::task::spawn_blocking(move || backend::record_traffic_delta(date_key, rx_delta, tx_delta))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn merge_traffic_history(
    days: std::collections::BTreeMap<String, netd_profiles::DailyTraffic>,
) -> Result<netd_profiles::TrafficHistory, String> {
    tokio::task::spawn_blocking(move || backend::merge_traffic_history(days))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn clear_traffic_history() -> Result<netd_profiles::TrafficHistory, String> {
    tokio::task::spawn_blocking(backend::clear_traffic_history)
        .await
        .map_err(|e| e.to_string())?
}

fn show_main_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

#[derive(Debug, Serialize)]
struct DesktopSmokeReport {
    version: String,
    context_version: String,
    assets_ok: bool,
    missing_assets: Vec<String>,
    tray_icons_ok: bool,
    window_icon_ok: bool,
    single_instance_ok: bool,
    profile_sets_ok: bool,
    traffic_history_ok: bool,
    qr_ok: bool,
    ipc_phase: Option<String>,
    dev_env_count: usize,
    ui_default_simple_mode: bool,
}

fn parse_smoke_test_arg<I>(args: I) -> Option<Option<String>>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().peekable();
    while let Some(arg) = iter.next() {
        if arg == "--smoke-test" {
            let next_path = iter
                .peek()
                .filter(|next| !next.starts_with("--"))
                .cloned();
            if next_path.is_some() {
                iter.next();
            }
            return Some(next_path);
        }
        if let Some(val) = arg.strip_prefix("--smoke-test=") {
            let trimmed = val.trim();
            return Some((!trimmed.is_empty()).then(|| trimmed.to_owned()));
        }
    }
    None
}

fn collect_desktop_smoke_report(check_ipc: bool) -> DesktopSmokeReport {
    use std::sync::atomic::AtomicU64;

    const REQUIRED_ASSETS: &[&str] = &[
        "index.html",
        "styles.css",
        "theme-init.js",
        "i18n.js",
        "app.js",
        "js/core.js",
        "js/views-home-nodes.js",
        "js/views-rules-activity.js",
        "js/views-settings.js",
        "js/actions.js",
    ];
    static SMOKE_LOCK_SEQ: AtomicU64 = AtomicU64::new(0);

    let version = env!("CARGO_PKG_VERSION").to_owned();
    let ctx: tauri::Context<tauri::Wry> = tauri::generate_context!();
    let context_version = ctx.package_info().version.to_string();

    let mut missing_assets = Vec::new();
    for path in REQUIRED_ASSETS {
        let key = tauri::utils::assets::AssetKey::from(*path);
        let ok = ctx.assets().get(&key).is_some_and(|bytes| !bytes.is_empty());
        if !ok {
            missing_assets.push((*path).to_owned());
        }
    }
    let assets_ok = missing_assets.is_empty();

    let tray_icons_ok = [
        backend::TrayVisualState::Off,
        backend::TrayVisualState::SysProxy,
        backend::TrayVisualState::Tun,
        backend::TrayVisualState::Alert,
    ]
    .into_iter()
    .all(|st| backend::render_tray_icon_rgba(st).len() == 32 * 32 * 4);
    let window_icon_ok = make_window_icon().rgba().len() == 48 * 48 * 4;

    let seq = SMOKE_LOCK_SEQ.fetch_add(1, Ordering::Relaxed);
    let lock_path = std::env::temp_dir().join(format!(
        "netd-smoke-{}-{seq}.lock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&lock_path);
    let handle = backend::try_acquire_single_instance_at(lock_path.clone(), None);
    let acquired = handle.is_some();
    drop(handle);
    let cleaned = !lock_path.exists();
    let _ = std::fs::remove_file(&lock_path);
    let single_instance_ok = acquired && cleaned;

    let profile_sets_ok =
        backend::load_profiles().is_ok() && backend::list_profile_sets().is_ok();
    let _traffic = backend::load_traffic_history();
    let traffic_history_ok = true;
    let qr_ok = netd_profiles::encode_qr_svg("socks5://127.0.0.1:1080#NetdSmoke")
        .is_ok_and(|svg| svg.contains("<svg"));
    let dev_env_count = backend::detect_dev_environments().presets.len();
    let ui_default_simple_mode = !RoutingPreferences::default().ui_advanced_mode;

    let ipc_phase = if check_ipc {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()
            .and_then(|rt| rt.block_on(backend::fetch_diagnostics()).ok())
            .map(|d| d.phase.to_string())
    } else {
        None
    };

    DesktopSmokeReport {
        version,
        context_version,
        assets_ok,
        missing_assets,
        tray_icons_ok,
        window_icon_ok,
        single_instance_ok,
        profile_sets_ok,
        traffic_history_ok,
        qr_ok,
        ipc_phase,
        dev_env_count,
        ui_default_simple_mode,
    }
}

fn run_desktop_smoke_test(report_path: Option<&str>) -> Result<(), String> {
    let report = collect_desktop_smoke_report(true);
    let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    if let Some(path) = report_path {
        let p = std::path::Path::new(path);
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(p, format!("{json}\n")).map_err(|e| e.to_string())?;
    }
    println!("{json}");

    let all_ok = report.version == report.context_version
        && report.assets_ok
        && report.tray_icons_ok
        && report.window_icon_ok
        && report.single_instance_ok
        && report.profile_sets_ok
        && report.traffic_history_ok
        && report.qr_ok
        && report.ui_default_simple_mode;

    if all_ok {
        Ok(())
    } else {
        Err(format!("desktop smoke test failed: {json}"))
    }
}

fn main() {
    backend::install_panic_hook();

    if let Some(report_path) = parse_smoke_test_arg(std::env::args().skip(1)) {
        match run_desktop_smoke_test(report_path.as_deref()) {
            Ok(()) => std::process::exit(0),
            Err(err) => {
                eprintln!("{err}");
                std::process::exit(1);
            }
        }
    }

    let mut raw_deep_link: Option<String> = None;
    let mut parsed_deep_link: Option<backend::DeepLinkImport> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let candidate = if arg == "--deep-link" {
            let Some(next_arg) = args.next() else {
                break;
            };
            next_arg
        } else if let Some(val) = arg.strip_prefix("--deep-link=") {
            val.to_owned()
        } else {
            arg
        };
        if let Some(dl) = backend::parse_deep_link_arg(&candidate) {
            raw_deep_link = Some(candidate);
            parsed_deep_link = Some(dl);
            break;
        }
    }

    let Some(instance_listener) = backend::try_acquire_single_instance(raw_deep_link.as_deref()) else {
        return;
    };

    backend::stop_local_core();
    backend::restore_sysproxy_if_active();

    let minimized = std::env::args().any(|a| a == "--minimized");

    tauri::Builder::default()
        .manage(PendingDeepLink(std::sync::Mutex::new(parsed_deep_link)))
        .manage(TrackedWindowGeom(std::sync::Mutex::new(
            backend::load_window_geometry(),
        )))
        .setup(move |app| {
            let startup_routing = backend::load_profiles().ok().map(|s| s.routing);
            let startup_lang = startup_routing
                .as_ref()
                .and_then(|r| r.language.clone())
                .unwrap_or_else(|| "zh-CN".to_owned());
            let startup_theme = startup_routing
                .as_ref()
                .and_then(|r| r.theme.clone())
                .unwrap_or_else(|| "light".to_owned());
            backend::set_ui_language(&startup_lang);
            let handle = app.handle().clone();
            {
                let _ = netd_sysproxy::register_windows_app_user_model_id();
                let h_click = handle.clone();
                netd_sysproxy::set_notification_click_handler(std::sync::Arc::new(move |tag| {
                    show_main_window(&h_click);
                    if tag.starts_with("mcp:") {
                        let _ = h_click.emit("netd://open-mcp", ());
                    } else if tag == "settings" {
                        let _ = h_click.emit("netd://open-settings", ());
                    } else if tag == "nodes" {
                        let _ = h_click.emit("netd://open-nodes", ());
                    }
                }));
            }
            let (mcp_wake_tx, mcp_wake_rx) = std::sync::mpsc::channel::<()>();
            app.manage(McpWatcherWake(std::sync::Mutex::new(mcp_wake_tx.clone())));
            backend::spawn_mcp_approval_watcher(handle.clone(), mcp_wake_rx);
            backend::spawn_background_subscription_updater(handle.clone());
            backend::spawn_background_auto_failover(handle.clone());
            backend::spawn_local_network_watcher(handle.clone());
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.set_icon(make_window_icon());
                if let Some(geom) = app
                    .try_state::<TrackedWindowGeom>()
                    .and_then(|s| s.0.lock().ok().and_then(|g| g.clone()))
                {
                    let monitors: Vec<(i32, i32, u32, u32)> = w
                        .available_monitors()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|m| {
                            let p = m.position();
                            let sz = m.size();
                            (p.x, p.y, sz.width, sz.height)
                        })
                        .collect();
                    let (bw, bh, pos_opt) = backend::clamp_window_geometry(&geom, &monitors);
                    let _ = w.set_size(tauri::PhysicalSize::new(bw, bh));
                    if let Some((px, py)) = pos_opt {
                        let _ = w.set_position(tauri::PhysicalPosition::new(px, py));
                    }
                    if geom.maximized {
                        let _ = w.maximize();
                    }
                }
                if let Ok(hwnd) = w.hwnd() {
                    let dark = startup_theme.eq_ignore_ascii_case("dark");
                    let _ = netd_sysproxy::apply_win11_window_chrome(hwnd.0, dark);
                }
                if minimized {
                    let _ = w.hide();
                }
            }

            // Single-instance handover listener -> bring main window to front or forward deep link
            let (tx, rx) = std::sync::mpsc::channel::<backend::TrayAction>();
            backend::spawn_single_instance_listener(instance_listener, tx);
            let h_si = handle.clone();
            std::thread::spawn(move || {
                while let Ok(act) = rx.recv() {
                    match act {
                        backend::TrayAction::ShowWindow => show_main_window(&h_si),
                        backend::TrayAction::DeepLink(dl) => {
                            show_main_window(&h_si);
                            let _ = h_si.emit("netd://deep-link", dl);
                        }
                        backend::TrayAction::McpApprovalPending => {
                            let _ = mcp_wake_tx.send(());
                        }
                        _ => {}
                    }
                }
            });

            // Auto-connect on startup if enabled
            let h_auto = handle.clone();
            tauri::async_runtime::spawn(async move {
                backend::maybe_auto_connect_on_startup().await;
                #[cfg(windows)]
                {
                    let diag = backend::fetch_diagnostics().await.ok();
                    sync_tray_state(&h_auto, diag.as_ref());
                }
                let _ = h_auto.emit("netd://sync", ());
            });

            #[cfg(windows)]
            {
            let status_hdr = MenuItem::with_id(app, "status_hdr", backend::bi("待机", "Standby"), false, None::<&str>)?;
            let take_toggle = MenuItem::with_id(app, "take_toggle", backend::bi("连接", "Connect"), true, None::<&str>)?;
            let mcp_pending = MenuItem::with_id(app, "mcp_pending", backend::bi("MCP 待审批：无", "MCP Approvals: None"), false, None::<&str>)?;
            let take_sysproxy = CheckMenuItem::with_id(app, "take_sysproxy", backend::bi("系统代理", "System Proxy"), true, false, None::<&str>)?;
            let take_port = CheckMenuItem::with_id(app, "take_port", backend::bi("仅本地端口", "Local Ports Only"), true, false, None::<&str>)?;
            let take_tun = CheckMenuItem::with_id(app, "take_tun", backend::bi("TUN 网卡", "TUN Adapter"), true, false, None::<&str>)?;
            let takeover_submenu = Submenu::with_items(
                app, backend::bi("接管方式", "Takeover Mode"), true, &[&take_sysproxy, &take_port, &take_tun],
            )?;
            let mode_rule = CheckMenuItem::with_id(app, "mode_rule", backend::bi("规则模式", "Rule-Based"), true, true, None::<&str>)?;
            let mode_global = CheckMenuItem::with_id(app, "mode_global", backend::bi("全局模式", "Global Proxy"), true, false, None::<&str>)?;
            let mode_direct = CheckMenuItem::with_id(app, "mode_direct", backend::bi("直连模式", "Direct"), true, false, None::<&str>)?;
            let routing_submenu = Submenu::with_items(
                app,
                backend::bi("分流：规则模式", "Routing: Rule-Based"),
                true,
                &[&mode_rule, &mode_global, &mode_direct],
            )?;
            let nodes_submenu = Submenu::with_id(app, "nodes_submenu", backend::bi("节点", "Nodes"), true)?;
            rebuild_tray_nodes_submenu(app.handle(), &nodes_submenu, &backend::load_profiles().unwrap_or_default());
            let copy_proxy = MenuItem::with_id(app, "copy_proxy", backend::bi("复制终端代理命令", "Copy Terminal Proxy Cmd"), true, None::<&str>)?;
            let network_rescue = MenuItem::with_id(app, "network_rescue", backend::bi("网络急救箱", "Network Rescue Kit"), true, None::<&str>)?;
            let show = MenuItem::with_id(app, "show", backend::bi("打开 Netd", "Show Netd"), true, None::<&str>)?;
            let open_settings = MenuItem::with_id(app, "open_settings", backend::bi("设置", "Settings"), true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", backend::bi("退出 Netd", "Quit Netd"), true, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[
                    &status_hdr, &take_toggle, &PredefinedMenuItem::separator(app)?,
                    &nodes_submenu, &takeover_submenu, &routing_submenu, &PredefinedMenuItem::separator(app)?,
                    &network_rescue, &PredefinedMenuItem::separator(app)?,
                    &show, &open_settings, &PredefinedMenuItem::separator(app)?, &quit,
                ],
            )?;
            app.manage(TrayMenuHandles {
                menu: menu.clone(),
                status_hdr,
                take_toggle,
                mcp_pending,
                mcp_shown: AtomicBool::new(false),
                takeover_submenu,
                routing_submenu,
                take_sysproxy,
                take_port,
                take_tun,
                mode_rule,
                mode_global,
                mode_direct,
                nodes_submenu,
                copy_proxy,
                copy_proxy_shown: AtomicBool::new(false),
                network_rescue,
                show,
                open_settings,
                quit,
            });

            TrayIconBuilder::with_id("main-tray")
                .icon(tauri::image::Image::new_owned(
                    backend::render_tray_icon_rgba(backend::TrayVisualState::Off),
                    32,
                    32,
                ))
                .tooltip(backend::bi("Netd — 瑞士精密系统级代理", "Netd — Swiss-Precision System Proxy"))
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, ev| match ev.id().as_ref() {
                    "show" => show_main_window(app),
                    "mcp_pending" => {
                        show_main_window(app);
                        let _ = app.emit("netd://open-mcp", ());
                    }
                    "open_settings" => {
                        show_main_window(app);
                        let _ = app.emit("netd://open-settings", ());
                    }
                    "copy_proxy" => {
                        let (socks, http) = backend::local_core_ports();
                        let cmd = format!(
                            "$env:HTTP_PROXY=\"http://127.0.0.1:{http}\"; $env:HTTPS_PROXY=\"http://127.0.0.1:{http}\"; $env:ALL_PROXY=\"socks5h://127.0.0.1:{socks}\""
                        );
                        let _ = backend::write_clipboard_sync(&cmd);
                    }
                    "network_rescue" => {
                        show_main_window(app);
                        let _ = app.emit("netd://open-rescue", ());
                    }
                    "take_toggle" | "take_sysproxy" | "take_port" | "take_tun" => {
                        let action = ev.id().as_ref().to_owned();
                        let h = app.clone();
                        tauri::async_runtime::spawn(async move {
                            let target = if action == "take_toggle" {
                                let diag = backend::fetch_diagnostics().await.ok();
                                let mode = backend::load_profiles().unwrap_or_default().routing.takeover_mode;
                                let quick = backend::quick_takeover_state();
                                if diag.as_ref().is_some_and(|d| d.phase == Phase::Active)
                                    || quick.sysproxy.journal_active || quick.local_core_running
                                {
                                    "off"
                                } else if mode == "tun" && diag.as_ref().is_some_and(|d| d.phase == Phase::Restoring) {
                                    show_main_window(&h);
                                    let _ = h.emit("netd://open-recovery", ());
                                    return;
                                } else {
                                    match mode.as_str() {
                                        "tun" => "tun",
                                        "port" => "port",
                                        _ => "sysproxy",
                                    }
                                }
                            } else {
                                action.strip_prefix("take_").unwrap_or("off")
                            };
                            let error = backend::apply_takeover_mode(target).await.err();
                            if let Some(ref err) = error {
                                backend::notify_windows_if_enabled(
                                    backend::bi("流量接管失败", "Takeover Failed"),
                                    err,
                                    "home",
                                    backend::DesktopNotificationLevel::Error,
                                );
                                show_main_window(&h);
                            } else {
                                let hidden = h
                                    .get_webview_window("main")
                                    .and_then(|w| w.is_visible().ok())
                                    .map(|v| !v)
                                    .unwrap_or(false);
                                if hidden {
                                    let (zh_msg, en_msg) = match target {
                                        "tun" => (
                                            "已切换到 TUN 全局接管模式。",
                                            "Switched to TUN takeover mode.",
                                        ),
                                        "sysproxy" => (
                                            "已切换到系统代理模式。",
                                            "Switched to System Proxy mode.",
                                        ),
                                        "port" => (
                                            "已切换到本地端口代理模式。",
                                            "Switched to Local Port mode.",
                                        ),
                                        _ => (
                                            "代理接管已关闭，本地网络已恢复直连。",
                                            "Proxy takeover turned off; direct connection restored.",
                                        ),
                                    };
                                    backend::notify_windows_if_enabled(
                                        backend::bi("模式已切换", "Mode Switched"),
                                        backend::bi(zh_msg, en_msg),
                                        "home",
                                        backend::DesktopNotificationLevel::Info,
                                    );
                                }
                            }
                            let _ = h.emit("netd://takeover-result", (target, error));
                            let diag = backend::fetch_diagnostics().await.ok();
                            sync_tray_state(&h, diag.as_ref());
                            let _ = h.emit("netd://sync", ());
                        });
                    }
                    "mode_rule" | "mode_global" | "mode_direct" => {
                        let rmode = ev.id().as_ref().strip_prefix("mode_").unwrap_or("rule").to_owned();
                        let h = app.clone();
                        tauri::async_runtime::spawn(async move {
                            if let Ok(mut store) = backend::load_profiles() {
                                store.routing.routing_mode = rmode.clone();
                                store.routing.bypass_cn = rmode == "rule";
                                let _ = backend::apply_routing_now(store.routing).await;
                            }
                            let diag = backend::fetch_diagnostics().await.ok();
                            sync_tray_state(&h, diag.as_ref());
                            let _ = h.emit("netd://sync", ());
                        });
                    }
                    "fastest" => {
                        let h = app.clone();
                        tauri::async_runtime::spawn(async move {
                            if let Ok(store) = backend::load_profiles() {
                                let res = backend::ping_all(store.nodes).await;
                                if let Some(best) = res
                                    .into_iter()
                                    .filter_map(|r| r.latency_ms.map(|ms| (ms, r.id)))
                                    .min_by_key(|(ms, _)| *ms)
                                {
                                    let fresh_routing = backend::load_profiles()
                                        .map(|s| s.routing)
                                        .unwrap_or(store.routing);
                                    let _ = backend::switch_node_now(best.1, fresh_routing).await;
                                    let diag = backend::fetch_diagnostics().await.ok();
                                    sync_tray_state(&h, diag.as_ref());
                                    let _ = h.emit("netd://sync", ());
                                }
                            }
                        });
                    }
                    "quit" => {
                        perform_safe_quit(app.clone());
                    }
                    other if other.starts_with("node:") => {
                        let node_id = other.strip_prefix("node:").unwrap_or("").to_owned();
                        let h = app.clone();
                        tauri::async_runtime::spawn(async move {
                            if let Ok(store) = backend::load_profiles() {
                                let _ = backend::switch_node_now(node_id, store.routing).await;
                                let diag = backend::fetch_diagnostics().await.ok();
                                sync_tray_state(&h, diag.as_ref());
                                let _ = h.emit("netd://sync", ());
                            }
                        });
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, ev| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = ev
                    {
                        show_main_window(tray.app_handle());
                    }
                })
                .build(app)?;

            let h_tray = handle.clone();
            app.listen("netd://tray-sync", move |_| {
                let h = h_tray.clone();
                tauri::async_runtime::spawn(async move {
                    let diag = backend::fetch_diagnostics().await.ok();
                    sync_tray_state(&h, diag.as_ref());
                });
            });
            let h_tray_loop = handle.clone();
            tauri::async_runtime::spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(3));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    if QUITTING.load(Ordering::Relaxed) {
                        break;
                    }
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                    let last = LAST_TRAY_SYNC_MS.load(Ordering::Relaxed);
                    if now_ms.saturating_sub(last) >= 2500 {
                        let diag = backend::fetch_diagnostics().await.ok();
                        sync_tray_state(&h_tray_loop, diag.as_ref());
                    }
                }
            });
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            match event {
                WindowEvent::Moved(_) | WindowEvent::Resized(_) => {
                    if !window.is_minimized().unwrap_or(false)
                        && let Some(state) = window.app_handle().try_state::<TrackedWindowGeom>()
                        && let Ok(mut guard) = state.0.lock()
                    {
                        let maximized = window.is_maximized().unwrap_or(false);
                        if maximized {
                            let existing = guard.clone().unwrap_or(backend::WindowGeometry {
                                x: 100,
                                y: 100,
                                width: 980,
                                height: 660,
                                maximized: true,
                            });
                            *guard = Some(backend::WindowGeometry {
                                maximized: true,
                                ..existing
                            });
                        } else if let (Ok(pos), Ok(size)) =
                            (window.outer_position(), window.inner_size())
                            && size.width >= 400
                            && size.height >= 300
                        {
                            *guard = Some(backend::WindowGeometry {
                                x: pos.x,
                                y: pos.y,
                                width: size.width,
                                height: size.height,
                                maximized: false,
                            });
                        }
                    }
                }
                WindowEvent::CloseRequested { api, .. } => {
                    flush_window_geometry(window.app_handle());
                    if CLOSE_TO_TRAY.load(Ordering::Relaxed) {
                        api.prevent_close();
                        let _ = window.hide();
                    } else {
                        api.prevent_close();
                        perform_safe_quit(window.app_handle().clone());
                    }
                }
                _ => {}
            }
        })
        .invoke_handler(tauri::generate_handler![
            win_drag,
            win_minimize,
            win_toggle_maximize,
            win_hide,
            win_quit,
            sync_window_theme,
            get_bootstrap,
            dismiss_crash_notice,
            set_language,
            get_quick_state,
            set_close_to_tray,
            get_diagnostics,
            get_connections,
            kill_connections,
            get_logs,
            set_takeover_mode,
            apply_routing,
            save_routing,
            test_route,
            get_rule_shadows,
            probe_group_latency,
            switch_node,
            ping_node,
            ping_all_nodes,
            toggle_pin,
            add_node,
            export_node_uri,
            remove_node,
            clear_nodes,
            remove_subscription,
            update_subscription,
            refresh_one_subscription,
            prepare_import,
            finish_import,
            update_node,
            remove_nodes_bulk,
            refresh_subs,
            probe_exit,
            run_speed_test,
            speed_test_node,
            setup_all,
            install_singbox,
            update_geodata,
            set_autostart,
            exempt_uwp,
            set_git_proxy,
            get_protocol_status,
            set_protocol_handler,
            webdav_upload,
            webdav_download,
            run_health_check,
            backup_profiles,
            restore_backup,
            detect_installed_apps,
            detect_dev_environments,
            apply_coexistence_preset,
            open_data_dir,
            preview_rendered_config,
            check_updates,
            open_release_url,
            download_and_install_update,
            read_clipboard,
            export_support_bundle,
            recover_network,
            run_network_rescue,
            get_mcp_state,
            set_mcp_policy,
            decide_mcp_approval,
            send_test_notification,
            list_profile_sets,
            create_profile_set,
            import_profile_set,
            rename_profile_set,
            switch_profile_set,
            delete_profile_set,
            export_node_qr,
            decode_clipboard_qr,
            decode_qr_luma,
            get_traffic_history,
            record_traffic_delta,
            merge_traffic_history,
            clear_traffic_history,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Netd desktop");
}

#[cfg(test)]
mod smoke_tests {
    use super::*;

    #[test]
    fn parse_smoke_test_arg_supports_bare_flag_split_path_and_equals() {
        assert_eq!(parse_smoke_test_arg(Vec::<String>::new()), None);
        assert_eq!(
            parse_smoke_test_arg(["--minimized".to_owned(), "--smoke-test".to_owned()]),
            Some(None)
        );
        assert_eq!(
            parse_smoke_test_arg([
                "--smoke-test".to_owned(),
                "--minimized".to_owned(),
            ]),
            Some(None)
        );
        assert_eq!(
            parse_smoke_test_arg([
                "--smoke-test".to_owned(),
                "C:\\Temp\\smoke.json".to_owned(),
            ]),
            Some(Some("C:\\Temp\\smoke.json".to_owned()))
        );
        assert_eq!(
            parse_smoke_test_arg(["--smoke-test=/tmp/smoke.json".to_owned()]),
            Some(Some("/tmp/smoke.json".to_owned()))
        );
        assert_eq!(
            parse_smoke_test_arg(["--smoke-test=".to_owned()]),
            Some(None)
        );
    }

    #[test]
    fn collect_desktop_smoke_report_validates_embedded_assets_icons_and_core_subsystems() {
        let report = collect_desktop_smoke_report(false);
        assert_eq!(report.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(report.context_version, report.version);
        assert!(report.assets_ok, "missing assets: {:?}", report.missing_assets);
        assert!(report.tray_icons_ok);
        assert!(report.window_icon_ok);
        assert!(report.single_instance_ok);
        assert!(report.profile_sets_ok);
        assert!(report.traffic_history_ok);
        assert!(report.qr_ok);
        assert!(report.ui_default_simple_mode);
        assert!(report.dev_env_count >= 1);
        assert_eq!(report.ipc_phase, None);
    }
}
