#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::time::Duration;
use std::process::Command as StdCommand;
use netd_profiles::{ExitProbeResult, PingResult, ProfileStore, RenderOptions, RouteMode, RoutingPreferences, SpeedTestResult, default_store_path, fetch_subscription_with_meta, hidden_command, measure_download_speed, ping_all_nodes, probe_exit_connectivity, render_node_configs, tcp_ping_ms};
use netd_protocol::{Command, ConnectionEntry, Diagnostics, LogEntry, PIPE_PATH, Phase, Request, Response, request};
use netd_sysproxy::{
    DEFAULT_BYPASS, ProxyState, SysProxyBackend, SysProxyJournal, WindowsSysProxy,
    default_journal_path,
};
use std::fs;
use std::path::PathBuf;
use serde::{Deserialize, Serialize};
use tauri::{
    AppHandle, Manager, RunEvent, Theme, WebviewUrl, WebviewWindowBuilder,
    menu::{Menu, MenuItem, PredefinedMenuItem},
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
        Response::Connections { .. } | Response::Logs { .. } => Err("unexpected response variant".to_owned()),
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
            exit_lock: false,
            sidecar_restarts: 0,
            engine: None,
            active_sessions: 0,
            tx_bytes: 0,
            rx_bytes: 0,
        }),
        Response::Connections { .. } | Response::Logs { .. } => Err("unexpected response variant".to_owned()),
        Response::Error { message } => Err(message),
    }
}

#[tauri::command]
async fn netd_start() -> Result<String, String> {
    match send_command(Command::Start).await? {
        Response::Ok { phase } => Ok(phase.to_string()),
        Response::Diagnostics { diagnostics } => Ok(diagnostics.phase.to_string()),
        Response::Connections { .. } | Response::Logs { .. } => Err("unexpected response variant".to_owned()),
        Response::Error { message } => Err(message),
    }
}

#[tauri::command]
async fn netd_stop() -> Result<String, String> {
    match send_command(Command::Stop).await? {
        Response::Ok { phase } => Ok(phase.to_string()),
        Response::Diagnostics { diagnostics } => Ok(diagnostics.phase.to_string()),
        Response::Connections { .. } | Response::Logs { .. } => Err("unexpected response variant".to_owned()),
        Response::Error { message } => Err(message),
    }
}

#[tauri::command]
async fn netd_recover() -> Result<String, String> {
    match send_command(Command::Recover).await? {
        Response::Ok { phase } => Ok(phase.to_string()),
        Response::Diagnostics { diagnostics } => Ok(diagnostics.phase.to_string()),
        Response::Connections { .. } | Response::Logs { .. } => Err("unexpected response variant".to_owned()),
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



#[tauri::command]
fn uwp_status() -> Result<netd_sysproxy::uwp::UwpLoopbackStatus, String> {
    let path = netd_sysproxy::uwp::default_uwp_journal_path()
        .map_err(|e| format!("resolve uwp journal: {e}"))?;
    netd_sysproxy::uwp::status(&path).map_err(|e| format!("read uwp loopback status: {e}"))
}

#[tauri::command]
fn uwp_exempt() -> Result<netd_sysproxy::uwp::UwpLoopbackStatus, String> {
    let path = netd_sysproxy::uwp::default_uwp_journal_path()
        .map_err(|e| format!("resolve uwp journal: {e}"))?;
    netd_sysproxy::uwp::exempt_all(&path).map_err(|e| format!("exempt uwp apps failed: {e}"))
}

#[tauri::command]
fn uwp_restore() -> Result<netd_sysproxy::uwp::UwpLoopbackStatus, String> {
    let path = netd_sysproxy::uwp::default_uwp_journal_path()
        .map_err(|e| format!("resolve uwp journal: {e}"))?;
    netd_sysproxy::uwp::restore(&path).map_err(|e| format!("restore uwp apps failed: {e}"))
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
        toml.push_str("auto_bypass_lan = true\n");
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



#[tauri::command]
async fn netd_logs() -> Result<Vec<LogEntry>, String> {
    match send_command(Command::Logs).await? {
        Response::Logs { entries } => Ok(entries),
        Response::Error { message } => Err(message),
        _ => Ok(Vec::new()),
    }
}

#[tauri::command]
async fn profiles_ping_all() -> Result<Vec<PingResult>, String> {
    let path = default_store_path().map_err(|e| format!("resolve profiles path: {e}"))?;
    let store = ProfileStore::load(&path).map_err(|e| format!("load profiles: {e}"))?;
    Ok(ping_all_nodes(&store.nodes, Duration::from_secs(3)).await)
}

#[tauri::command]
fn routing_save(prefs: RoutingPreferences) -> Result<RoutingPreferences, String> {
    let path = default_store_path().map_err(|e| format!("resolve profiles path: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("load profiles: {e}"))?;
    store.routing = prefs.clone();
    store.save(&path).map_err(|e| format!("save profiles: {e}"))?;
    Ok(prefs)
}

#[tauri::command]
async fn netd_connections() -> Result<Vec<ConnectionEntry>, String> {
    match send_command(Command::Connections).await? {
        Response::Connections { connections } => Ok(connections),
        Response::Error { message } => Err(message),
        _ => Ok(Vec::new()),
    }
}



#[derive(Debug, Serialize)]
struct EnvironmentStatus {
    wintun_ready: bool,
    xray_ready: bool,
    config_ready: bool,
}


#[tauri::command]
fn check_for_updates() -> Result<netd_profiles::update::UpdateInfo, String> {
    netd_profiles::update::check_latest_release(env!("CARGO_PKG_VERSION"))
        .map_err(|e| format!("check updates: {e}"))
}

#[tauri::command]
fn profiles_export_backup() -> Result<String, String> {
    let path = default_store_path().map_err(|e| format!("resolve profiles path: {e}"))?;
    let store = ProfileStore::load(&path).map_err(|e| format!("load profiles: {e}"))?;
    let json = store.export_json_pretty().map_err(|e| format!("serialize backup: {e}"))?;
    let out = path
        .parent()
        .ok_or_else(|| "missing parent dir".to_owned())?
        .join("netd-profiles-backup.json");
    fs::write(&out, json).map_err(|e| format!("write backup: {e}"))?;
    Ok(out.to_string_lossy().into_owned())
}

#[tauri::command]
fn profiles_import_backup(file_path: String) -> Result<ProfileStore, String> {
    let text = fs::read_to_string(file_path.trim()).map_err(|e| format!("read backup file: {e}"))?;
    let path = default_store_path().map_err(|e| format!("resolve profiles path: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("load profiles: {e}"))?;
    store
        .import_json_backup(&text)
        .map_err(|e| format!("import backup: {e}"))?;
    store.save(&path).map_err(|e| format!("save profiles: {e}"))?;
    Ok(store)
}

#[tauri::command]
fn environment_status() -> EnvironmentStatus {
    let data = PathBuf::from(r"C:\ProgramData\Netd");
    EnvironmentStatus {
        wintun_ready: data.join("wintun.dll").is_file(),
        xray_ready: data.join("sidecars").join("xray.exe").is_file()
            && data.join("sidecars").join("xray.manifest.json").is_file(),
        config_ready: data.join("netd.local.toml").is_file(),
    }
}

#[tauri::command]
fn setup_component_elevated(component: String) -> Result<String, String> {
    let script_name = match component.as_str() {
        "wintun" => "setup-wintun.ps1",
        "xray" => "setup-xray.ps1",
        _ => return Err("unknown component; expected wintun or xray".to_owned()),
    };
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Netd"));
    let script = exe_dir.join("scripts").join(script_name);
    if !script.exists() {
        return Err(format!("未找到安装脚本：{}", script.display()));
    }
    let ps_args = format!(
        "-NoProfile -ExecutionPolicy Bypass -File \"{}\"",
        script.display()
    );
    let escaped = ps_args.replace('\'', "''");
    let cmd = format!(
        "$p = Start-Process powershell.exe -Verb RunAs -PassThru -Wait -ArgumentList '{escaped}'; exit $p.ExitCode"
    );
    let status = hidden_command("powershell.exe")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &cmd])
        .status()
        .map_err(|e| format!("launch setup helper failed: {e}"))?;
    if status.success() {
        Ok(format!("{component} 安装并校验完成"))
    } else {
        Err(format!("{component} 安装取消或失败"))
    }
}

#[tauri::command]
fn subscriptions_refresh_all() -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("resolve profiles path: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("load profiles: {e}"))?;
    let urls: Vec<(String, String)> = store
        .subscriptions
        .iter()
        .map(|s| (s.name.clone(), s.url.clone()))
        .collect();
    if urls.is_empty() {
        return Err("尚未保存任何订阅链接".to_owned());
    }
    for (name, url) in urls {
        let fetched = fetch_subscription_with_meta(&url).map_err(|e| format!("拉取 {name} 失败: {e}"))?;
        let sub = store
            .upsert_subscription_meta(&name, &url, fetched.traffic)
            .map_err(|e| format!("更新订阅元信息失败: {e}"))?;
        store
            .import_text_with_source(&fetched.body, Some(&sub.id))
            .map_err(|e| format!("解析 {name} 失败: {e}"))?;
    }
    store.save(&path).map_err(|e| format!("save profiles: {e}"))?;
    Ok(store)
}

#[tauri::command]
fn setup_all_elevated() -> Result<String, String> {
    let env = environment_status();
    if env.wintun_ready && env.xray_ready {
        return Ok("Wintun 与 Xray 均已就绪，无需重复安装".to_owned());
    }
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Netd"));
    let mut parts = Vec::new();
    if !env.wintun_ready {
        let s = exe_dir.join("scripts").join("setup-wintun.ps1");
        if !s.exists() {
            return Err(format!("未找到安装脚本：{}", s.display()));
        }
        parts.push(format!("& '{}'", s.display().to_string().replace('\'', "''")));
    }
    if !env.xray_ready {
        let s = exe_dir.join("scripts").join("setup-xray.ps1");
        if !s.exists() {
            return Err(format!("未找到安装脚本：{}", s.display()));
        }
        parts.push(format!("& '{}'", s.display().to_string().replace('\'', "''")));
    }
    let inner = format!("$ErrorActionPreference='Stop'; {}", parts.join("; "));
    let ps_args = format!("-NoProfile -ExecutionPolicy Bypass -Command \"{}\"", inner.replace('"', "`"));
    let escaped = ps_args.replace('\'', "''");
    let cmd = format!(
        "$p = Start-Process powershell.exe -Verb RunAs -PassThru -Wait -ArgumentList '{escaped}'; exit $p.ExitCode"
    );
    let status = hidden_command("powershell.exe")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &cmd])
        .status()
        .map_err(|e| format!("launch one-click setup failed: {e}"))?;
    if status.success() {
        Ok("底层运行组件已单次授权安装并校验完成".to_owned())
    } else {
        Err("一键初始化被取消或部分组件下载失败".to_owned())
    }
}

#[tauri::command]
async fn probe_exit() -> Result<ExitProbeResult, String> {
    tauri::async_runtime::spawn_blocking(probe_exit_connectivity)
        .await
        .map_err(|e| format!("probe task failed: {e}"))
}

#[tauri::command]
fn tray_sync_tooltip(app: AppHandle, text: String) {
    if let Some(tray) = app.tray_by_id("main-tray") {
        let _ = tray.set_tooltip(Some(text));
    }
}

#[tauri::command]
async fn export_support_bundle() -> Result<String, String> {
    let env_status = environment_status();
    let diag = netd_diagnostics().await.ok();
    let conns = netd_connections().await.unwrap_or_default();
    let logs = netd_logs().await.unwrap_or_default();
    let sp = read_sysproxy_status().ok();
    let uwp = netd_sysproxy::uwp::default_uwp_journal_path()
        .ok()
        .and_then(|p| netd_sysproxy::uwp::status(&p).ok());

    let bundle = serde_json::json!({
        "app_version": env!("CARGO_PKG_VERSION"),
        "environment": env_status,
        "diagnostics": diag,
        "connections_count": conns.len(),
        "sysproxy": sp,
        "uwp_loopback": uwp,
        "recent_logs": logs,
    });
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| "LOCALAPPDATA is not set".to_owned())?;
    let dir = base.join("Netd");
    fs::create_dir_all(&dir).map_err(|e| format!("create dir: {e}"))?;
    let out = dir.join("netd-support-bundle.json");
    let text = serde_json::to_string_pretty(&bundle).map_err(|e| format!("serialize: {e}"))?;
    fs::write(&out, text).map_err(|e| format!("write support bundle: {e}"))?;
    Ok(out.to_string_lossy().into_owned())
}

#[tauri::command]
fn profiles_import_url(url: String) -> Result<ProfileStore, String> {
    let fetched = fetch_subscription_with_meta(&url).map_err(|e| format!("fetch subscription: {e}"))?;
    let path = default_store_path().map_err(|e| format!("resolve profiles path: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("load profiles: {e}"))?;
    let sub = store
        .upsert_subscription_meta("", &url, fetched.traffic)
        .map_err(|e| format!("save subscription meta: {e}"))?;
    store
        .import_text_with_source(&fetched.body, Some(&sub.id))
        .map_err(|e| format!("parse subscription: {e}"))?;
    store.save(&path).map_err(|e| format!("save profiles: {e}"))?;
    Ok(store)
}

#[tauri::command]
fn autostart_status() -> Result<bool, String> {
    let out = hidden_command("reg.exe")
        .args(["query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "NetdDesktop"])
        .output()
        .map_err(|e| format!("query autostart: {e}"))?;
    Ok(out.status.success())
}

#[tauri::command]
fn autostart_set(enabled: bool) -> Result<bool, String> {
    if enabled {
        let exe = std::env::current_exe().map_err(|e| format!("resolve exe path: {e}"))?;
        let cmd = format!("\"{}\" --minimized", exe.display());
        let status = hidden_command("reg.exe")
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
            .map_err(|e| format!("enable autostart: {e}"))?;
        if !status.success() {
            return Err("failed to write HKCU Run key".to_owned());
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

#[tauri::command]
fn profiles_list() -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("resolve profiles path: {e}"))?;
    ProfileStore::load(&path).map_err(|e| format!("load profiles: {e}"))
}

#[tauri::command]
fn profiles_import(text: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("resolve profiles path: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("load profiles: {e}"))?;
    store
        .import_text(&text)
        .map_err(|e| format!("import nodes: {e}"))?;
    store.save(&path).map_err(|e| format!("save profiles: {e}"))?;
    Ok(store)
}

#[tauri::command]
async fn profile_ping(host: String, port: u16) -> Result<u64, String> {
    tcp_ping_ms(&host, port, Duration::from_secs(3))
        .await
        .map_err(|e| format!("ping failed: {e}"))
}

#[tauri::command]
fn profile_remove(id: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("resolve profiles path: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("load profiles: {e}"))?;
    store.remove_node(&id);
    store.save(&path).map_err(|e| format!("save profiles: {e}"))?;
    Ok(store)
}

#[tauri::command]
fn apply_draft_elevated() -> Result<String, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| "LOCALAPPDATA is not set".to_owned())?;
    let dir = base.join("Netd");
    let draft = dir.join("netd.draft.toml");
    if !draft.exists() {
        return Err("请先选中一个节点生成配置草稿".to_owned());
    }
    let xray_draft = dir.join("xray.draft.json");
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Netd"));
    let script = exe_dir.join("scripts").join("apply-config.ps1");
    if !script.exists() {
        return Err(format!("未找到应用脚本：{}", script.display()));
    }
    let mut ps_args = format!(
        "-NoProfile -ExecutionPolicy Bypass -File \"{}\" -ConfigFile \"{}\" -NetdExe \"{}\" -CliExe \"{}\" -RestartTunnel",
        script.display(),
        draft.display(),
        exe_dir.join("netd.exe").display(),
        exe_dir.join("netd-cli.exe").display(),
    );
    if xray_draft.exists() {
        ps_args.push_str(&format!(" -XrayConfigFile \"{}\"", xray_draft.display()));
    }
    let cmd = format!(
        "$p = Start-Process powershell.exe -Verb RunAs -PassThru -Wait -ArgumentList '{}'; exit $p.ExitCode",
        ps_args.replace('\'', "''")
    );
    let status = hidden_command("powershell.exe")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &cmd])
        .status()
        .map_err(|e| format!("launch UAC helper failed: {e}"))?;
    if status.success() {
        Ok("配置已通过校验并原子生效".to_owned())
    } else {
        Err("管理员授权被取消或配置校验未通过".to_owned())
    }
}

#[tauri::command]
fn profile_select_and_export(
    id: String,
    strict_dns: bool,
    exit_lock: bool,
    auto_bypass_lan: bool,
    bypass_cn: bool,
) -> Result<String, String> {
    let path = default_store_path().map_err(|e| format!("resolve profiles path: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("load profiles: {e}"))?;
    let node = store
        .nodes
        .iter()
        .find(|n| n.id == id)
        .cloned()
        .ok_or_else(|| "node not found".to_owned())?;
    store.active_id = Some(id);
    store.save(&path).map_err(|e| format!("save profiles: {e}"))?;

    store.routing.strict_dns = strict_dns;
    store.routing.exit_lock = exit_lock;
    store.routing.auto_bypass_lan = auto_bypass_lan;
    store.routing.bypass_cn = bypass_cn;
    store.save(&path).map_err(|e| format!("save profiles: {e}"))?;
    let opts = RenderOptions {
        strict_dns,
        exit_lock,
        auto_bypass_lan,
        route_mode: if bypass_cn { RouteMode::BypassCn } else { RouteMode::Global },
        direct_domains: store.routing.direct_domains.clone(),
        proxy_domains: store.routing.proxy_domains.clone(),
        ..RenderOptions::default()
    };
    let rendered = render_node_configs(&node, &opts).map_err(|e| format!("render config: {e}"))?;
    let dir = path
        .parent()
        .ok_or_else(|| "profiles path has no parent".to_owned())?;
    let toml_path = dir.join("netd.draft.toml");
    fs::write(&toml_path, &rendered.netd_toml).map_err(|e| format!("write netd.draft.toml: {e}"))?;
    if let Some(xray_json) = rendered.xray_json {
        fs::write(dir.join("xray.draft.json"), xray_json)
            .map_err(|e| format!("write xray.draft.json: {e}"))?;
    }
    Ok(toml_path.to_string_lossy().into_owned())
}

#[tauri::command]
async fn profile_switch_now(
    id: String,
    strict_dns: bool,
    exit_lock: bool,
    auto_bypass_lan: bool,
    bypass_cn: bool,
) -> Result<String, String> {
    let path = default_store_path().map_err(|e| format!("resolve profiles path: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("load profiles: {e}"))?;
    let node = store
        .nodes
        .iter()
        .find(|n| n.id == id)
        .cloned()
        .ok_or_else(|| "node not found".to_owned())?;
    store.active_id = Some(id);
    store.routing.strict_dns = strict_dns;
    store.routing.exit_lock = exit_lock;
    store.routing.auto_bypass_lan = auto_bypass_lan;
    store.routing.bypass_cn = bypass_cn;
    store.save(&path).map_err(|e| format!("save profiles: {e}"))?;

    let opts = RenderOptions {
        strict_dns,
        exit_lock,
        auto_bypass_lan,
        route_mode: if bypass_cn { RouteMode::BypassCn } else { RouteMode::Global },
        direct_domains: store.routing.direct_domains.clone(),
        proxy_domains: store.routing.proxy_domains.clone(),
        ..RenderOptions::default()
    };
    let rendered = render_node_configs(&node, &opts).map_err(|e| format!("render config: {e}"))?;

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
    .await?
    {
        Response::Ok { phase } => Ok(phase.to_string()),
        Response::Diagnostics { diagnostics } => Ok(diagnostics.phase.to_string()),
        Response::Error { message } => Err(message),
        _ => Err("unexpected response variant".to_owned()),
    }
}

#[tauri::command]
async fn routing_apply_now(
    strict_dns: bool,
    exit_lock: bool,
    auto_bypass_lan: bool,
    bypass_cn: bool,
) -> Result<String, String> {
    let path = default_store_path().map_err(|e| format!("resolve profiles path: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("load profiles: {e}"))?;
    store.routing.strict_dns = strict_dns;
    store.routing.exit_lock = exit_lock;
    store.routing.auto_bypass_lan = auto_bypass_lan;
    store.routing.bypass_cn = bypass_cn;
    store.save(&path).map_err(|e| format!("save profiles: {e}"))?;

    let Some(active_id) = store.active_id.clone() else {
        return Ok("saved".to_owned());
    };
    let Some(node) = store.nodes.iter().find(|n| n.id == active_id).cloned() else {
        return Ok("saved".to_owned());
    };
    let opts = RenderOptions {
        strict_dns,
        exit_lock,
        auto_bypass_lan,
        route_mode: if bypass_cn { RouteMode::BypassCn } else { RouteMode::Global },
        direct_domains: store.routing.direct_domains.clone(),
        proxy_domains: store.routing.proxy_domains.clone(),
        ..RenderOptions::default()
    };
    let rendered = render_node_configs(&node, &opts).map_err(|e| format!("render config: {e}"))?;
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
    .await?
    {
        Response::Ok { phase } => Ok(phase.to_string()),
        Response::Diagnostics { diagnostics } => Ok(diagnostics.phase.to_string()),
        Response::Error { message } => Err(message),
        _ => Err("unexpected response variant".to_owned()),
    }
}

#[tauri::command]
fn subscription_remove(id: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("resolve profiles path: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("load profiles: {e}"))?;
    store.subscriptions.retain(|s| s.id != id);
    store.save(&path).map_err(|e| format!("save profiles: {e}"))?;
    Ok(store)
}

#[tauri::command]
fn auto_connect_set(enabled: bool) -> Result<bool, String> {
    let path = default_store_path().map_err(|e| format!("resolve profiles path: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("load profiles: {e}"))?;
    store.routing.auto_connect = enabled;
    store.save(&path).map_err(|e| format!("save profiles: {e}"))?;
    Ok(enabled)
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://github.com/Supenman/Netd") {
        return Err("unsupported external URL".to_owned());
    }
    hidden_command("cmd.exe")
        .args(["/C", "start", "", trimmed])
        .spawn()
        .map_err(|e| format!("open browser failed: {e}"))?;
    Ok(())
}

async fn tray_toggle_tunnel() {
    let phase = match send_command(Command::Status).await {
        Ok(Response::Ok { phase }) => phase,
        Ok(Response::Diagnostics { diagnostics }) => diagnostics.phase,
        _ => return,
    };
    if phase == Phase::Active {
        let _ = send_command(Command::Stop).await;
    } else if phase == Phase::Idle {
        let _ = send_command(Command::Start).await;
    }
}

async fn tray_set_route_mode(bypass_cn: bool) {
    let Ok(path) = default_store_path() else { return; };
    let Ok(store) = ProfileStore::load(&path) else { return; };
    let _ = routing_apply_now(
        store.routing.strict_dns,
        store.routing.exit_lock,
        store.routing.auto_bypass_lan,
        bypass_cn,
    )
    .await;
}

async fn maybe_auto_connect_on_startup() {
    let Ok(path) = default_store_path() else { return; };
    let Ok(store) = ProfileStore::load(&path) else { return; };
    if !store.routing.auto_connect {
        return;
    }
    let Some(active_id) = store.active_id.clone() else { return; };
    let Some(node) = store.nodes.iter().find(|n| n.id == active_id).cloned() else { return; };
    let Ok(Response::Ok { phase }) = send_command(Command::Status).await else { return; };
    if phase != Phase::Idle {
        return;
    }
    let opts = RenderOptions {
        strict_dns: store.routing.strict_dns,
        exit_lock: store.routing.exit_lock,
        auto_bypass_lan: store.routing.auto_bypass_lan,
        route_mode: if store.routing.bypass_cn { RouteMode::BypassCn } else { RouteMode::Global },
        direct_domains: store.routing.direct_domains.clone(),
        proxy_domains: store.routing.proxy_domains.clone(),
        ..RenderOptions::default()
    };
    if let Ok(rendered) = render_node_configs(&node, &opts) {
        let _ = send_command(Command::ApplyConfig {
            netd_toml: rendered.netd_toml,
            xray_json: rendered.xray_json,
            restart_if_active: false,
        })
        .await;
    }
    let _ = send_command(Command::Start).await;
}

#[tauri::command]
fn sub_auto_update_set(hours: u32) -> Result<u32, String> {
    let path = default_store_path().map_err(|e| format!("resolve profiles path: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("load profiles: {e}"))?;
    store.routing.sub_auto_update_hours = hours;
    store.save(&path).map_err(|e| format!("save profiles: {e}"))?;
    Ok(hours)
}

#[tauri::command]
fn window_set_theme(app: AppHandle, theme: String) {
    if let Some(window) = app.get_webview_window("main") {
        let target = if theme.eq_ignore_ascii_case("light") {
            Theme::Light
        } else {
            Theme::Dark
        };
        let _ = window.set_theme(Some(target));
    }
}

fn spawn_background_subscription_updater() {
    std::thread::spawn(|| loop {
        std::thread::sleep(Duration::from_secs(900));
        let Ok(path) = default_store_path() else { continue; };
        let Ok(mut store) = ProfileStore::load(&path) else { continue; };
        let hours = store.routing.sub_auto_update_hours;
        if hours == 0 || store.subscriptions.is_empty() {
            continue;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let interval = u64::from(hours) * 3600;
        let due: Vec<(String, String)> = store
            .subscriptions
            .iter()
            .filter(|s| now.saturating_sub(s.last_updated_secs) >= interval)
            .map(|s| (s.name.clone(), s.url.clone()))
            .collect();
        if due.is_empty() {
            continue;
        }
        let mut changed = false;
        for (name, url) in due {
            if let Ok(fetched) = fetch_subscription_with_meta(&url) {
                if let Ok(sub) = store.upsert_subscription_meta(&name, &url, fetched.traffic) {
                    if store.import_text_with_source(&fetched.body, Some(&sub.id)).is_ok() {
                        changed = true;
                    }
                }
            }
        }
        if changed {
            let _ = store.save(&path);
        }
    });
}

#[tauri::command]
async fn speed_test_download() -> Result<SpeedTestResult, String> {
    tauri::async_runtime::spawn_blocking(measure_download_speed)
        .await
        .map_err(|e| format!("speed test task failed: {e}"))
}

#[tauri::command]
fn git_proxy_status() -> Result<Option<String>, String> {
    let out = hidden_command("git")
        .args(["config", "--global", "--get", "http.proxy"])
        .output()
        .map_err(|e| format!("未检测到 git 或调用失败: {e}"))?;
    if !out.status.success() {
        return Ok(None);
    }
    let val = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    Ok(if val.is_empty() { None } else { Some(val) })
}

#[tauri::command]
fn git_proxy_set(proxy: Option<String>) -> Result<Option<String>, String> {
    if let Some(url) = proxy.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        for key in ["http.proxy", "https.proxy"] {
            let status = hidden_command("git")
                .args(["config", "--global", key, &url])
                .status()
                .map_err(|e| format!("设置 git {key} 失败: {e}"))?;
            if !status.success() {
                return Err(format!("设置 git {key} 返回非零状态"));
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

#[tauri::command]
fn open_data_dir() -> Result<String, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| "LOCALAPPDATA is not set".to_owned())?;
    let dir = base.join("Netd");
    fs::create_dir_all(&dir).map_err(|e| format!("create data dir: {e}"))?;
    StdCommand::new("explorer.exe")
        .arg(&dir)
        .spawn()
        .map_err(|e| format!("open explorer failed: {e}"))?;
    Ok(dir.to_string_lossy().into_owned())
}

#[tauri::command]
fn profiles_restore_default_backup() -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("resolve profiles path: {e}"))?;
    let backup = path
        .parent()
        .ok_or_else(|| "missing parent dir".to_owned())?
        .join("netd-profiles-backup.json");
    if !backup.exists() {
        return Err(format!("未找到默认备份文件：{}", backup.display()));
    }
    profiles_import_backup(backup.to_string_lossy().into_owned())
}

const SINGLE_INSTANCE_ADDR: &str = "127.0.0.1:47891";

fn try_acquire_single_instance() -> Option<std::net::TcpListener> {
    match std::net::TcpListener::bind(SINGLE_INSTANCE_ADDR) {
        Ok(listener) => Some(listener),
        Err(_) => {
            if let Ok(mut stream) = std::net::TcpStream::connect(SINGLE_INSTANCE_ADDR) {
                let _ = std::io::Write::write_all(&mut stream, b"SHOW\n");
            }
            None
        }
    }
}

fn spawn_single_instance_listener(listener: std::net::TcpListener, app: AppHandle) {
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut buf = [0u8; 16];
            let mut s = stream;
            if let Ok(n) = std::io::Read::read(&mut s, &mut buf) {
                if std::str::from_utf8(&buf[..n]).is_ok_and(|t| t.contains("SHOW")) {
                    show_or_create_main_window(&app);
                }
            }
        }
    });
}

fn show_or_create_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.set_focus();
        return;
    }
    if let Ok(window) = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("Netd")
        .inner_size(940.0, 640.0)
        .min_inner_size(780.0, 540.0)
        .resizable(true)
        .theme(Some(Theme::Dark))
        .center()
        .build()
    {
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn main() {
    let Some(instance_listener) = try_acquire_single_instance() else {
        return;
    };

    // Self-heal any leftover user-session system proxy state on UI startup.
    restore_sysproxy_if_active();

    let mut listener_slot = Some(instance_listener);
    let app = tauri::Builder::default()
        .setup(move |app| {
            if let Some(listener) = listener_slot.take() {
                spawn_single_instance_listener(listener, app.handle().clone());
            }
            let show = MenuItem::with_id(app, "show", "打开 Netd 主界面", true, None::<&str>)?;
            let sep1 = PredefinedMenuItem::separator(app)?;
            let toggle = MenuItem::with_id(app, "toggle_tunnel", "开启 / 断开 TUN 隧道", true, None::<&str>)?;
            let mode_cn = MenuItem::with_id(app, "mode_bypass_cn", "切换模式：规则分流（绕过大陆）", true, None::<&str>)?;
            let mode_global = MenuItem::with_id(app, "mode_global", "切换模式：全局代理", true, None::<&str>)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let quit = MenuItem::with_id(app, "quit", "退出 Netd 托盘", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &sep1, &toggle, &mode_cn, &mode_global, &sep2, &quit])?;

            let mut tray = TrayIconBuilder::with_id("main-tray")
                .menu(&menu)
                .tooltip("Netd — 系统级 TUN 代理");
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.on_menu_event(|app, event| match event.id.as_ref() {
                "show" => show_or_create_main_window(app),
                "toggle_tunnel" => {
                    tauri::async_runtime::spawn(tray_toggle_tunnel());
                }
                "mode_bypass_cn" => {
                    tauri::async_runtime::spawn(tray_set_route_mode(true));
                }
                "mode_global" => {
                    tauri::async_runtime::spawn(tray_set_route_mode(false));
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
                    show_or_create_main_window(tray.app_handle());
                }
            })
            .build(app)?;
            if std::env::args().any(|arg| arg == "--minimized") {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.close();
                }
            }
            tauri::async_runtime::spawn(maybe_auto_connect_on_startup());
            spawn_background_subscription_updater();
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            netd_status,
            netd_diagnostics,
            netd_connections,
            netd_logs,
            profiles_ping_all,
            routing_save,
            profiles_list,
            profiles_import,
            environment_status,
            setup_component_elevated,
            setup_all_elevated,
            probe_exit,
            speed_test_download,
            git_proxy_status,
            git_proxy_set,
            open_data_dir,
            profiles_restore_default_backup,
            tray_sync_tooltip,
            profiles_import_url,
            subscriptions_refresh_all,
            export_support_bundle,
            check_for_updates,
            profiles_export_backup,
            profiles_import_backup,
            autostart_status,
            autostart_set,
            profile_ping,
            profile_remove,
            profile_select_and_export,
            profile_switch_now,
            routing_apply_now,
            subscription_remove,
            auto_connect_set,
            sub_auto_update_set,
            window_set_theme,
            open_external_url,
            apply_draft_elevated,
            netd_start,
            netd_stop,
            netd_recover,
            sysproxy_status,
            sysproxy_enable,
            sysproxy_disable,
            uwp_status,
            uwp_exempt,
            uwp_restore,
            save_config_draft,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Netd desktop UI");

    app.run(|_app_handle, event| {
        // When the user closes the main window, let WebView2 shut down to free
        // ~300 MiB of RAM while keeping the lightweight Rust tray process alive.
        if let RunEvent::ExitRequested { code: None, api, .. } = event {
            api.prevent_exit();
        }
    });
}
