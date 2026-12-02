#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use netd_protocol::{Command, Diagnostics, PIPE_PATH, Request, Response, request};
use tauri::{
    Manager, WindowEvent,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

async fn send_command(command: Command) -> Result<Response, String> {
    request(PIPE_PATH, &Request { command })
        .await
        .map_err(|error| format!("IPC request failed: {error}"))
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

fn main() {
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
                    "quit" => app.exit(0),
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
        ])
        .run(tauri::generate_context!())
        .expect("error while running Netd desktop UI");
}
