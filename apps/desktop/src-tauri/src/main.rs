#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use netd_protocol::{Command, Diagnostics, PIPE_PATH, Request, Response, request};
use netd_sysproxy::{
    DEFAULT_BYPASS, ProxyState, SysProxyBackend, SysProxyJournal, WindowsSysProxy,
    default_journal_path,
};
use std::fs;
use std::path::PathBuf;
use serde::{Deserialize, Serialize};
use tauri::{
    Manager, WindowEvent,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

#[derive(Debug, Serialize)]
struct SysProxyStatus {
    journal_active: bool,
    enabled: bool,
    server: Option<String>,
    bypass: Option<String>,
}

async fn send_command(command: Command) -> Result<Response, String> {
    request(PIPE_PATH, &Request { command })
        .await
        .map_err(|error| format!("IPC request failed: {error}"))
}

fn read_sysproxy_status() -> Result<SysProxyStatus, String> {
    let mut backend = WindowsSysProxy::new();
    let journal = SysProxyJournal::open(
        default_journal_path().map_err(|e| format!("resolve sysproxy journal: {e}"))?,
    )
    .map_err(|e| format!("open sysproxy journal: {e}"))?;
    let state = backend
        .read()
        .map_err(|e| format!("read WinINet proxy: {e}"))?;
    Ok(SysProxyStatus {
        journal_active: journal.is_active(),
        enabled: state.enabled,
        server: state.server,
        bypass: state.bypass,
    })
}

fn restore_sysproxy_if_active() {
    if let Ok(path) = default_journal_path() {
        if let Ok(mut journal) = SysProxyJournal::open(path) {
            if journal.is_active() {
                let mut backend = WindowsSysProxy::new();
                let _ = journal.restore(&mut backend);
            }
        }
    }
}

#[tauri::command]
async fn netd_status() -> Result<String, String> {
    match send_command(Command::Status).await? {
        Response::Ok { phase } => Ok(phase.to_string()),
        Response::Diagnostics { diagnostics } => Ok(diagnostics.phase.to_string()),
        Response::Error { message } => Err(message),
    }
}

#[tauri::command]
async fn netd_diagnostics() -> Result<Diagnostics, String> {
    match send_command(Command::Diagnostics).await? {
        Response::Diagnostics { diagnostics } => Ok(diagnostics),
        Response::Ok { phase } => Ok(Diagnostics {
            phase,
            uptime_secs: 0,
            bypass_routes: 0,
            pending_journal_changes: 0,
            last_error: None,
            strict_dns: false,
            sidecar_restarts: 0,
            engine: None,
            active_sessions: 0,
            tx_bytes: 0,
            rx_bytes: 0,
        }),
        Response::Error { message } => Err(message),
    }
}

#[tauri::command]
async fn netd_start() -> Result<String, String> {
    match send_command(Command::Start).await? {
        Response::Ok { phase } => Ok(phase.to_string()),
        Response::Diagnostics { diagnostics } => Ok(diagnostics.phase.to_string()),
        Response::Error { message } => Err(message),
    }
}

#[tauri::command]
async fn netd_stop() -> Result<String, String> {
    match send_command(Command::Stop).await? {
        Response::Ok { phase } => Ok(phase.to_string()),
        Response::Diagnostics { diagnostics } => Ok(diagnostics.phase.to_string()),
        Response::Error { message } => Err(message),
    }
}

#[tauri::command]
async fn netd_recover() -> Result<String, String> {
    match send_command(Command::Recover).await? {
        Response::Ok { phase } => Ok(phase.to_string()),
        Response::Diagnostics { diagnostics } => Ok(diagnostics.phase.to_string()),
        Response::Error { message } => Err(message),
    }
}

#[tauri::command]
fn sysproxy_status() -> Result<SysProxyStatus, String> {
    read_sysproxy_status()
}

#[tauri::command]
fn sysproxy_enable(server: String, bypass: Option<String>) -> Result<SysProxyStatus, String> {
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return Err("proxy server address cannot be empty".to_owned());
    }
    let mut backend = WindowsSysProxy::new();
    let mut journal = SysProxyJournal::open(
        default_journal_path().map_err(|e| format!("resolve sysproxy journal: {e}"))?,
    )
    .map_err(|e| format!("open sysproxy journal: {e}"))?;
    journal
        .apply(
            &mut backend,
            ProxyState {
                enabled: true,
                server: Some(trimmed.to_owned()),
                bypass: Some(bypass.unwrap_or_else(|| DEFAULT_BYPASS.to_owned())),
            },
        )
        .map_err(|e| format!("enable system proxy failed: {e}"))?;
    read_sysproxy_status()
}

#[tauri::command]
fn sysproxy_disable() -> Result<SysProxyStatus, String> {
    let mut backend = WindowsSysProxy::new();
    let mut journal = SysProxyJournal::open(
        default_journal_path().map_err(|e| format!("resolve sysproxy journal: {e}"))?,
    )
    .map_err(|e| format!("open sysproxy journal: {e}"))?;
    journal
        .restore(&mut backend)
        .map_err(|e| format!("restore system proxy failed: {e}"))?;
    read_sysproxy_status()
}


#[derive(Debug, Deserialize)]
struct ConfigDraft {
    upstream: String,
    dns_server: String,
    strict_dns: bool,
    bypass_lan: bool,
}

#[tauri::command]
fn save_config_draft(draft: ConfigDraft) -> Result<String, String> {
    let upstream = draft.upstream.trim();
    let dns = draft.dns_server.trim();
    if upstream.is_empty() || dns.is_empty() {
        return Err("upstream and dns_server are required".to_owned());
    }
    if upstream.contains('"') || upstream.contains('\n') || dns.contains('"') || dns.contains('\n') {
        return Err("invalid characters in upstream or dns_server".to_owned());
    }
    let mut toml = format!(
        "upstream = \"{upstream}\"\ndns_server = \"{dns}\"\nstrict_dns = {}\n",
        draft.strict_dns
    );
    if draft.bypass_lan {
        toml.push_str("bypass_cidrs = [\"10.0.0.0/8\", \"172.16.0.0/12\", \"192.168.0.0/16\"]\n");
    }
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| "LOCALAPPDATA is not set".to_owned())?;
    let dir = base.join("Netd");
    fs::create_dir_all(&dir).map_err(|e| format!("create draft dir: {e}"))?;
    let path = dir.join("netd.draft.toml");
    fs::write(&path, toml).map_err(|e| format!("write draft file: {e}"))?;
    Ok(path.to_string_lossy().into_owned())
}

fn main() {
    // Self-heal any leftover user-session system proxy state on UI startup.
    restore_sysproxy_if_active();

    tauri::Builder::default()
        .setup(|app| {
            let show = MenuItem::with_id(app, "show", "Open Netd", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit UI", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &quit])?;

            TrayIconBuilder::new()
                .menu(&menu)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                    "quit" => {
                        restore_sysproxy_if_active();
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        if let Some(window) = tray.app_handle().get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                })
                .build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            // Hide to tray instead of quitting UI; background NetdService stays unaffected.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            netd_status,
            netd_diagnostics,
            netd_start,
            netd_stop,
            netd_recover,
            sysproxy_status,
            sysproxy_enable,
            sysproxy_disable,
            save_config_draft,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Netd desktop UI");
}
