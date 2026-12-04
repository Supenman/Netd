#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod backend;

use netd_profiles::{
    ExitProbeResult, NodeProfile, PingResult, ProfileStore, RoutingPreferences, SpeedTestResult, WebDavConfig,
};
use netd_protocol::{ConnectionEntry, Diagnostics, LogEntry, Phase};
use serde::Serialize;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WindowEvent};

#[derive(Debug, Clone, Serialize)]
struct HealthItem {
    name: String,
    ok: bool,
    detail: String,
}

#[derive(Debug, Clone, Serialize)]
struct AppBootstrap {
    env: backend::EnvironmentStatus,
    store: ProfileStore,
    settings: backend::SettingsSnapshot,
    uwp_text: String,
    webdav: WebDavConfig,
    lan_ip: Option<String>,
    version: String,
}

fn make_window_icon() -> Image<'static> {
    const RAW48: &[u8] = include_bytes!("../icons/icon48.rgba");
    Image::new_owned(RAW48.to_vec(), 48, 48)
}

fn make_tray_rgba(state: &str) -> Image<'static> {
    const RAW32: &[u8] = include_bytes!("../icons/icon32.rgba");
    let mut rgba = RAW32.to_vec();
    // Overlay a crisp bottom-right live status badge dot on top of the brand icon
    let dot_col = match state {
        "active" => [16u8, 185, 129],  // Signal Jade
        "offline" => [255u8, 79, 23],  // International Orange
        _ => [130u8, 136, 148],        // Calm Slate
    };
    let cx = 25.5f32;
    let cy = 25.5f32;
    for y in 18..32usize {
        for x in 18..32usize {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * 32 + x) * 4;
            if dist <= 5.8 {
                let is_ring = dist > 4.2;
                rgba[idx] = if is_ring { 251 } else { dot_col[0] };
                rgba[idx + 1] = if is_ring { 250 } else { dot_col[1] };
                rgba[idx + 2] = if is_ring { 247 } else { dot_col[2] };
                rgba[idx + 3] = 255;
            }
        }
    }
    Image::new_owned(rgba, 32, 32)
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
    backend::restore_sysproxy_if_active();
    app.exit(0);
}

#[tauri::command]
async fn get_bootstrap() -> Result<AppBootstrap, String> {
    tokio::task::spawn_blocking(|| {
        let store = backend::load_profiles().unwrap_or_default();
        let settings = backend::load_settings_snapshot();
        let uwp_text = backend::uwp_status()
            .map(|u| {
                format!(
                    "已豁免 {}/{} 个 UWP 容器（Netd 新增 {}）",
                    u.currently_exempt, u.total_containers, u.added_by_netd
                )
            })
            .unwrap_or_else(|_| "UWP 状态不可用".to_owned());
        AppBootstrap {
            env: settings.env_status.clone(),
            store,
            settings,
            uwp_text,
            webdav: backend::load_webdav_config(),
            lan_ip: backend::detect_lan_ipv4(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_diagnostics(app: AppHandle) -> Result<Diagnostics, String> {
    let res = backend::fetch_diagnostics().await;
    let state = match &res {
        Ok(d) if d.phase == Phase::Active => "active",
        Ok(_) => "idle",
        Err(_) => "offline",
    };
    if let Some(tray) = app.tray_by_id("main-tray") {
        let _ = tray.set_icon(Some(make_tray_rgba(state)));
        let tip = match &res {
            Ok(d) if d.phase == Phase::Active => "Netd · TUN 隧道已保护",
            Ok(_) => "Netd · 已就绪待机",
            Err(_) => "Netd · 守护服务离线",
        };
        let _ = tray.set_tooltip(Some(tip));
    }
    res
}

#[tauri::command]
async fn get_connections() -> Result<Vec<ConnectionEntry>, String> {
    backend::fetch_connections().await
}

#[tauri::command]
async fn get_logs() -> Result<Vec<LogEntry>, String> {
    backend::fetch_logs().await
}

#[tauri::command]
async fn toggle_power(active: bool) -> Result<Phase, String> {
    if active {
        backend::netd_stop().await
    } else {
        backend::netd_start().await
    }
}

#[tauri::command]
async fn apply_routing(routing: RoutingPreferences) -> Result<ProfileStore, String> {
    backend::apply_routing_now(routing).await
}

#[tauri::command]
async fn save_routing(routing: RoutingPreferences) -> Result<ProfileStore, String> {
    tokio::task::spawn_blocking(move || backend::save_routing_prefs(routing))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn switch_node(id: String, routing: RoutingPreferences) -> Result<ProfileStore, String> {
    backend::switch_node_now(id, routing).await
}

#[tauri::command]
async fn ping_node(host: String, port: u16) -> Option<u64> {
    backend::ping_one(host, port).await
}

#[tauri::command]
async fn ping_all_nodes() -> Result<Vec<PingResult>, String> {
    let store = backend::load_profiles()?;
    Ok(backend::ping_all(store.nodes).await)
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
async fn import_url(url: String) -> Result<ProfileStore, String> {
    tokio::task::spawn_blocking(move || backend::import_url(url))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn import_text(text: String) -> Result<ProfileStore, String> {
    tokio::task::spawn_blocking(move || backend::import_text(text))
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
async fn import_url_report(url: String) -> Result<backend::ImportOutcome, String> {
    tokio::task::spawn_blocking(move || backend::import_url_report(url))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn import_text_report(text: String) -> Result<backend::ImportOutcome, String> {
    tokio::task::spawn_blocking(move || backend::import_text_report(text))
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
async fn setup_all() -> Result<String, String> {
    tokio::task::spawn_blocking(backend::setup_all_elevated)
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
async fn set_sysproxy(enable: bool, addr: String) -> Result<backend::SysProxyStatus, String> {
    tokio::task::spawn_blocking(move || {
        if enable {
            backend::sysproxy_enable(addr)
        } else {
            backend::sysproxy_disable()
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn exempt_uwp() -> Result<String, String> {
    tokio::task::spawn_blocking(|| {
        let u = backend::uwp_exempt()?;
        Ok(format!(
            "已豁免 {}/{} 个 UWP 容器（Netd 新增 {}）",
            u.currently_exempt, u.total_containers, u.added_by_netd
        ))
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
fn open_data_dir() -> Result<String, String> {
    backend::open_data_dir()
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
    installer_url: String,
    sha256sums_url: Option<String>,
    filename: String,
) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        backend::download_and_install_update_sync(installer_url, sha256sums_url, filename)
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
async fn export_support_bundle() -> Result<String, String> {
    backend::export_support_bundle().await
}

#[tauri::command]
async fn recover_network() -> Result<Phase, String> {
    backend::netd_recover().await
}

fn show_main_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn main() {
    let Some(instance_listener) = backend::try_acquire_single_instance() else {
        return;
    };

    backend::restore_sysproxy_if_active();
    backend::spawn_background_subscription_updater();

    let minimized = std::env::args().any(|a| a == "--minimized");

    tauri::Builder::default()
        .setup(move |app| {
            let handle = app.handle().clone();
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.set_icon(make_window_icon());
                if minimized {
                    let _ = w.hide();
                }
            }

            // Single-instance handover listener -> bring main window to front
            let (tx, rx) = std::sync::mpsc::channel::<backend::TrayAction>();
            backend::spawn_single_instance_listener(instance_listener, tx);
            let h_si = handle.clone();
            std::thread::spawn(move || {
                while let Ok(act) = rx.recv() {
                    if matches!(act, backend::TrayAction::ShowWindow) {
                        show_main_window(&h_si);
                    }
                }
            });

            // Auto-connect on startup if enabled
            tauri::async_runtime::spawn(async {
                backend::maybe_auto_connect_on_startup().await;
            });

            // Native System Tray with full quick controls & dynamic status icon
            let show = MenuItem::with_id(app, "show", "打开 Netd 主界面", true, None::<&str>)?;
            let sep1 = PredefinedMenuItem::separator(app)?;
            let toggle = MenuItem::with_id(app, "toggle", "开启 / 断开 TUN 隧道", true, None::<&str>)?;
            let mode_cn = MenuItem::with_id(app, "mode_cn", "模式：规则分流（绕过大陆）", true, None::<&str>)?;
            let mode_global = MenuItem::with_id(app, "mode_global", "模式：全局代理", true, None::<&str>)?;
            let fastest = MenuItem::with_id(app, "fastest", "自动测速并切最快节点", true, None::<&str>)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let quit = MenuItem::with_id(app, "quit", "退出 Netd", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &sep1, &toggle, &mode_cn, &mode_global, &fastest, &sep2, &quit])?;

            TrayIconBuilder::with_id("main-tray")
                .icon(make_tray_rgba("idle"))
                .tooltip("Netd — 瑞士精密系统级 TUN 代理")
                .menu(&menu)
                .on_menu_event(|app, ev| match ev.id().as_ref() {
                    "show" => show_main_window(app),
                    "toggle" => {
                        tauri::async_runtime::spawn(async {
                            if let Ok(d) = backend::fetch_diagnostics().await {
                                if d.phase == Phase::Active {
                                    let _ = backend::netd_stop().await;
                                } else {
                                    let _ = backend::netd_start().await;
                                }
                            }
                        });
                    }
                    "mode_cn" | "mode_global" => {
                        let bypass = ev.id().as_ref() == "mode_cn";
                        tauri::async_runtime::spawn(async move {
                            if let Ok(mut store) = backend::load_profiles() {
                                store.routing.bypass_cn = bypass;
                                let _ = backend::apply_routing_now(store.routing).await;
                            }
                        });
                    }
                    "fastest" => {
                        tauri::async_runtime::spawn(async {
                            if let Ok(store) = backend::load_profiles() {
                                let res = backend::ping_all(store.nodes).await;
                                if let Some(best) = res.into_iter().find(|r| r.latency_ms.is_some()) {
                                    let _ = backend::switch_node_now(best.id, store.routing).await;
                                }
                            }
                        });
                    }
                    "quit" => {
                        backend::restore_sysproxy_if_active();
                        app.exit(0);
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

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            win_drag,
            win_minimize,
            win_toggle_maximize,
            win_hide,
            win_quit,
            get_bootstrap,
            get_diagnostics,
            get_connections,
            get_logs,
            toggle_power,
            apply_routing,
            save_routing,
            switch_node,
            ping_node,
            ping_all_nodes,
            toggle_pin,
            add_node,
            export_node_uri,
            remove_node,
            clear_nodes,
            import_url,
            import_text,
            remove_subscription,
            update_subscription,
            refresh_one_subscription,
            import_url_report,
            import_text_report,
            update_node,
            remove_nodes_bulk,
            refresh_subs,
            probe_exit,
            run_speed_test,
            setup_all,
            set_autostart,
            set_sysproxy,
            exempt_uwp,
            set_git_proxy,
            webdav_upload,
            webdav_download,
            run_health_check,
            backup_profiles,
            restore_backup,
            detect_installed_apps,
            open_data_dir,
            check_updates,
            open_release_url,
            download_and_install_update,
            read_clipboard,
            export_support_bundle,
            recover_network,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Netd desktop");
}
