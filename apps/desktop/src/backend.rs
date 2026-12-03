use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command as StdCommand;
use std::sync::mpsc;
use std::time::Duration;

use netd_profiles::{
    ExitProbeResult, NodeKind, NodeProfile, PingResult, ProfileStore, RenderOptions, RouteMode,
    RoutingPreferences, SpeedTestResult, WebDavConfig, default_store_path, default_webdav_config_path, webdav_download_json, webdav_upload_json, fetch_subscription_with_meta,
    hidden_command, measure_download_speed, ping_all_nodes, probe_exit_connectivity,
    render_node_configs, tcp_ping_ms,
};
use netd_protocol::{
    Command, ConnectionEntry, Diagnostics, LogEntry, PIPE_PATH, Phase, Request, Response, request,
};
use netd_sysproxy::{
    DEFAULT_BYPASS, ProxyState, SysProxyBackend, SysProxyJournal, WindowsSysProxy,
    default_journal_path,
};

pub const SINGLE_INSTANCE_ADDR: &str = "127.0.0.1:47891";

#[derive(Debug, Clone)]
pub struct SysProxyStatus {
    pub journal_active: bool,
    pub enabled: bool,
    pub server: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct EnvironmentStatus {
    pub wintun_ready: bool,
    pub xray_ready: bool,
    pub config_ready: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayVisualState {
    Active,
    Idle,
    Offline,
}

pub fn build_tray_icon(state: TrayVisualState) -> Option<tray_icon::Icon> {
    let (outer, inner) = match state {
        TrayVisualState::Active => ([45u8, 212, 168], [186u8, 247, 229]),   // Mint Emerald
        TrayVisualState::Idle => ([100u8, 116, 139], [203u8, 213, 225]),    // Calm Slate
        TrayVisualState::Offline => ([244u8, 108, 118], [254u8, 202, 202]), // Soft Coral
    };
    let mut rgba = vec![0u8; 32 * 32 * 4];
    for y in 0..32usize {
        for x in 0..32usize {
            let dx = x as f32 - 15.5;
            let dy = y as f32 - 15.5;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * 32 + x) * 4;
            if dist <= 13.5 {
                let col = if dist <= 7.5 { inner } else { outer };
                rgba[idx] = col[0];
                rgba[idx + 1] = col[1];
                rgba[idx + 2] = col[2];
                rgba[idx + 3] = 255;
            }
        }
    }
    tray_icon::Icon::from_rgba(rgba, 32, 32).ok()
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

pub fn load_cjk_fonts() -> Vec<Vec<u8>> {
    let mut loaded = Vec::new();
    for p in [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyhbd.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\segoeuib.ttf",
        r"C:\Windows\Fonts\georgia.ttf",
        r"C:\Windows\Fonts\georgiab.ttf",
        r"C:\Windows\Fonts\consola.ttf",
    ] {
        if let Ok(bytes) = fs::read(p) {
            loaded.push(bytes);
        }
    }
    loaded
}

pub fn try_acquire_single_instance() -> Option<TcpListener> {
    match TcpListener::bind(SINGLE_INSTANCE_ADDR) {
        Ok(listener) => Some(listener),
        Err(_) => {
            if let Ok(mut stream) = TcpStream::connect(SINGLE_INSTANCE_ADDR) {
                let _ = stream.write_all(b"SHOW\n");
            }
            None
        }
    }
}

pub fn spawn_single_instance_listener(listener: TcpListener, tx: mpsc::Sender<TrayAction>) {
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buf = [0u8; 16];
            if let Ok(n) = stream.read(&mut buf) {
                if std::str::from_utf8(&buf[..n]).is_ok_and(|t| t.contains("SHOW")) {
                    let _ = tx.send(TrayAction::ShowWindow);
                }
            }
        }
    });
}

pub fn init_system_tray(tx: mpsc::Sender<TrayAction>) -> Option<tray_icon::TrayIcon> {
    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

    let show = MenuItem::with_id("show", "打开 Netd 主界面", true, None);
    let sep1 = PredefinedMenuItem::separator();
    let toggle = MenuItem::with_id("toggle", "开启 / 断开 TUN 隧道", true, None);
    let mode_cn = MenuItem::with_id("mode_cn", "切换模式：规则分流（绕过大陆）", true, None);
    let mode_global = MenuItem::with_id("mode_global", "切换模式：全局代理", true, None);
    let fastest = MenuItem::with_id("fastest", "自动切换最快节点", true, None);
    let sep2 = PredefinedMenuItem::separator();
    let quit = MenuItem::with_id("quit", "退出 Netd 托盘", true, None);

    let menu = Menu::new();
    let _ = menu.append_items(&[&show, &sep1, &toggle, &mode_cn, &mode_global, &fastest, &sep2, &quit]);

    let icon = build_tray_icon(TrayVisualState::Idle)?;
    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("Netd — 纯 Rust 系统级 TUN 代理")
        .with_icon(icon)
        .build()
        .ok()?;

    let tx_menu = tx.clone();
    std::thread::spawn(move || {
        let rx = MenuEvent::receiver();
        while let Ok(ev) = rx.recv() {
            let action = match ev.id.0.as_str() {
                "show" => Some(TrayAction::ShowWindow),
                "toggle" => Some(TrayAction::ToggleTunnel),
                "mode_cn" => Some(TrayAction::ModeBypassCn),
                "mode_global" => Some(TrayAction::ModeGlobal),
                "fastest" => Some(TrayAction::SwitchFastest),
                "quit" => Some(TrayAction::Quit),
                _ => None,
            };
            if let Some(a) = action {
                let _ = tx_menu.send(a);
            }
        }
    });

    std::thread::spawn(move || {
        let rx = TrayIconEvent::receiver();
        while let Ok(ev) = rx.recv() {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = ev
            {
                let _ = tx.send(TrayAction::ShowWindow);
            }
        }
    });

    Some(tray)
}

pub fn spawn_background_subscription_updater() {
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

pub async fn send_command(command: Command) -> Result<Response, String> {
    request(PIPE_PATH, &Request { command })
        .await
        .map_err(|e| format!("IPC 请求失败: {e}"))
}

pub async fn fetch_diagnostics() -> Result<Diagnostics, String> {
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
        Response::Error { message } => Err(message),
        _ => Err("意外的响应类型".to_owned()),
    }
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

pub async fn fetch_connections() -> Result<Vec<ConnectionEntry>, String> {
    match send_command(Command::Connections).await? {
        Response::Connections { connections } => Ok(connections),
        Response::Error { message } => Err(message),
        _ => Ok(Vec::new()),
    }
}

pub async fn fetch_logs() -> Result<Vec<LogEntry>, String> {
    match send_command(Command::Logs).await? {
        Response::Logs { entries } => Ok(entries),
        Response::Error { message } => Err(message),
        _ => Ok(Vec::new()),
    }
}

pub fn load_profiles() -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("解析配置路径失败: {e}"))?;
    ProfileStore::load(&path).map_err(|e| format!("加载节点配置失败: {e}"))
}

pub fn save_routing_prefs(prefs: RoutingPreferences) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("解析配置路径失败: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("加载配置失败: {e}"))?;
    store.routing = prefs;
    store.save(&path).map_err(|e| format!("保存配置失败: {e}"))?;
    Ok(store)
}

pub async fn switch_node_now(id: String, routing: RoutingPreferences) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("解析配置路径失败: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("加载配置失败: {e}"))?;
    let node = store
        .nodes
        .iter()
        .find(|n| n.id == id)
        .cloned()
        .ok_or_else(|| "未找到目标节点".to_owned())?;
    store.active_id = Some(id);
    store.routing = routing.clone();
    store.save(&path).map_err(|e| format!("保存配置失败: {e}"))?;

    let opts = RenderOptions {
        dns_server: routing.dns_server.clone().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "1.1.1.1".to_owned()),
        strict_dns: routing.strict_dns,
        exit_lock: routing.exit_lock,
        auto_bypass_lan: routing.auto_bypass_lan,
        allow_lan: routing.allow_lan,
        route_mode: if routing.bypass_cn { RouteMode::BypassCn } else { RouteMode::Global },
        direct_domains: routing.direct_domains,
        proxy_domains: routing.proxy_domains,
        ..RenderOptions::default()
    };
    let rendered = render_node_configs(&node, &opts).map_err(|e| format!("渲染节点配置失败: {e}"))?;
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
        Response::Ok { .. } | Response::Diagnostics { .. } => Ok(store),
        Response::Error { message } => Err(message),
        _ => Err("热切换返回异常响应".to_owned()),
    }
}

pub async fn apply_routing_now(routing: RoutingPreferences) -> Result<ProfileStore, String> {
    let store = save_routing_prefs(routing.clone())?;
    if let Some(active_id) = store.active_id.clone() {
        return switch_node_now(active_id, routing).await;
    }
    Ok(store)
}

pub async fn maybe_auto_connect_on_startup() {
    let Ok(store) = load_profiles() else { return; };
    if !store.routing.auto_connect {
        return;
    }
    let Some(active_id) = store.active_id.clone() else { return; };
    let Ok(Response::Ok { phase }) = send_command(Command::Status).await else { return; };
    if phase != Phase::Idle {
        return;
    }
    let _ = switch_node_now(active_id, store.routing).await;
    let _ = netd_start().await;
}

pub fn import_text(text: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("解析路径失败: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("加载配置失败: {e}"))?;
    store.import_text(&text).map_err(|e| format!("解析节点失败: {e}"))?;
    store.save(&path).map_err(|e| format!("保存配置失败: {e}"))?;
    Ok(store)
}

pub fn import_url(url: String) -> Result<ProfileStore, String> {
    let fetched = fetch_subscription_with_meta(&url).map_err(|e| format!("拉取订阅失败: {e}"))?;
    let path = default_store_path().map_err(|e| format!("解析路径失败: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("加载配置失败: {e}"))?;
    let sub = store
        .upsert_subscription_meta("", &url, fetched.traffic)
        .map_err(|e| format!("保存订阅信息失败: {e}"))?;
    store
        .import_text_with_source(&fetched.body, Some(&sub.id))
        .map_err(|e| format!("解析订阅内容失败: {e}"))?;
    store.save(&path).map_err(|e| format!("保存配置失败: {e}"))?;
    Ok(store)
}

pub fn refresh_all_subscriptions() -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("解析路径失败: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("加载配置失败: {e}"))?;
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
            .map_err(|e| format!("更新订阅信息失败: {e}"))?;
        store
            .import_text_with_source(&fetched.body, Some(&sub.id))
            .map_err(|e| format!("解析 {name} 失败: {e}"))?;
    }
    store.save(&path).map_err(|e| format!("保存配置失败: {e}"))?;
    Ok(store)
}

pub fn remove_node(id: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("解析路径失败: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("加载配置失败: {e}"))?;
    store.remove_node(&id);
    store.save(&path).map_err(|e| format!("保存配置失败: {e}"))?;
    Ok(store)
}

pub fn remove_subscription(id: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("解析路径失败: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("加载配置失败: {e}"))?;
    store.subscriptions.retain(|s| s.id != id);
    store.save(&path).map_err(|e| format!("保存配置失败: {e}"))?;
    Ok(store)
}

pub async fn ping_all(nodes: Vec<NodeProfile>) -> Vec<PingResult> {
    ping_all_nodes(&nodes, Duration::from_secs(3)).await
}

pub async fn ping_one(host: String, port: u16) -> Option<u64> {
    tcp_ping_ms(&host, port, Duration::from_secs(3)).await.ok()
}

pub fn probe_exit_sync() -> ExitProbeResult {
    probe_exit_connectivity()
}

pub fn speed_test_sync() -> SpeedTestResult {
    measure_download_speed()
}

pub fn environment_status() -> EnvironmentStatus {
    let data = PathBuf::from(r"C:\ProgramData\Netd");
    EnvironmentStatus {
        wintun_ready: data.join("wintun.dll").is_file(),
        xray_ready: data.join("sidecars").join("xray.exe").is_file()
            && data.join("sidecars").join("xray.manifest.json").is_file(),
        config_ready: data.join("netd.local.toml").is_file(),
    }
}

fn curl_download_file(url: &str, dest: &std::path::Path, proxy: Option<&str>) -> Result<(), String> {
    let mut cmd = hidden_command("curl.exe");
    cmd.args(["-fsSL", "--retry", "2", "--connect-timeout", "15", "--max-time", "120"]);
    if let Some(p) = proxy {
        cmd.args(["-x", p]);
    }
    cmd.args(["-o", &dest.to_string_lossy(), url]);
    let out = cmd.output().map_err(|e| format!("调用 curl.exe 失败: {e}"))?;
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

pub fn setup_all_elevated() -> Result<String, String> {
    let env = environment_status();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Netd"));

    // Pure-ASCII staging dir avoids non-ASCII Windows username OEM codepage issues in cmd.exe
    let public_stage = PathBuf::from(r"C:\Users\Public\netd-stage");
    let stage = if fs::create_dir_all(&public_stage).is_ok() {
        public_stage
    } else {
        std::env::temp_dir().join("netd-stage")
    };
    let _ = fs::remove_dir_all(&stage);
    let stage_sidecars = stage.join("sidecars");
    fs::create_dir_all(&stage_sidecars).map_err(|e| format!("创建临时目录失败: {e}"))?;

    let active_proxy = sysproxy_status().ok().and_then(|sp| {
        if sp.enabled {
            sp.server
                .filter(|s| !s.trim().is_empty())
                .map(|s| if s.contains("://") { s } else { format!("http://{s}") })
        } else {
            None
        }
    });

    // Step 1: Prefer offline bundled Wintun 0.14.1 next to exe; fallback to curl download
    if !env.wintun_ready {
        let bundled_dll = exe_dir.join("wintun.dll");
        if bundled_dll.is_file() {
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
            if hash != "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce" {
                return Err(format!("Wintun SHA-256 校验失败: {hash}"));
            }
            fs::copy(&dll, stage.join("wintun.dll")).map_err(|e| format!("暂存 wintun.dll 失败: {e}"))?;
        }
    }

    // Step 2: Prefer offline bundled Xray-core v25.3.6 next to exe; fallback to curl download
    if !env.xray_ready {
        let bundled_sidecars = exe_dir.join("sidecars");
        if bundled_sidecars.join("xray.exe").is_file() {
            for name in ["xray.exe", "geoip.dat", "geosite.dat", "xray.manifest.json"] {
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
                "https://github.com/XTLS/Xray-core/releases/download/v25.3.6/Xray-windows-64.zip",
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
                "version": "25.3.6",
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

    // Step 3: Tiny 1-second elevated batch script to copy verified files into C:\ProgramData\Netd
    // and ensure NetdService is registered & started!
    let bat = stage.join("install-netd-components.bat");
    let netd_exe = exe_dir.join("netd.exe");
    let mut bat_lines = vec![
        "@echo off".to_owned(),
        r"mkdir C:\ProgramData\Netd\sidecars >nul 2>&1".to_owned(),
    ];
    if stage.join("wintun.dll").is_file() {
        bat_lines.push(format!(
            "copy /Y \"{}\" \"C:\\ProgramData\\Netd\\wintun.dll\" >nul",
            stage.join("wintun.dll").display()
        ));
    }
    if stage_sidecars.join("xray.exe").is_file() {
        bat_lines.push(format!(
            "xcopy /Y /Q \"{}\\*\" \"C:\\ProgramData\\Netd\\sidecars\\\" >nul",
            stage_sidecars.display()
        ));
    }
    if netd_exe.is_file() {
        bat_lines.push("sc.exe query NetdService >nul 2>&1".to_owned());
        bat_lines.push(format!(
            "if errorlevel 1 sc.exe create NetdService binPath= \"\\\"{}\\\"\" start= auto DisplayName= \"Netd Tunnel Service\" >nul",
            netd_exe.display()
        ));
        bat_lines.push("sc.exe start NetdService >nul 2>&1".to_owned());
    }
    fs::write(&bat, bat_lines.join("\r\n")).map_err(|e| format!("生成安装批处理失败: {e}"))?;

    let bat_esc = bat.display().to_string().replace('\'', "''");
    let ps_cmd = format!(
        "$p = Start-Process cmd.exe -Verb RunAs -PassThru -Wait -ArgumentList '/c','\"{bat_esc}\"'; exit $p.ExitCode"
    );
    let _ = hidden_command("powershell.exe")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps_cmd])
        .status()
        .map_err(|e| format!("请求管理员权限失败: {e}"))?;

    let after = environment_status();
    if after.wintun_ready && after.xray_ready {
        Ok("Wintun、Xray 与 NetdService 均已就绪！".to_owned())
    } else {
        Err(format!(
            "管理员拷贝未完成（Wintun: {}, Xray: {}），请确认已点击 UAC 允许",
            if after.wintun_ready { "就绪" } else { "缺失" },
            if after.xray_ready { "就绪" } else { "缺失" }
        ))
    }
}

pub fn sysproxy_status() -> Result<SysProxyStatus, String> {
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

pub fn sysproxy_enable(server: String) -> Result<SysProxyStatus, String> {
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return Err("代理地址不能为空".to_owned());
    }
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
    sysproxy_status()
}

pub fn sysproxy_disable() -> Result<SysProxyStatus, String> {
    let mut backend = WindowsSysProxy::new();
    let mut journal = SysProxyJournal::open(
        default_journal_path().map_err(|e| format!("解析代理日志失败: {e}"))?,
    )
    .map_err(|e| format!("打开代理日志失败: {e}"))?;
    journal
        .restore(&mut backend)
        .map_err(|e| format!("还原系统代理失败: {e}"))?;
    sysproxy_status()
}

pub fn uwp_status() -> Result<netd_sysproxy::uwp::UwpLoopbackStatus, String> {
    let path = netd_sysproxy::uwp::default_uwp_journal_path().map_err(|e| e.to_string())?;
    netd_sysproxy::uwp::status(&path).map_err(|e| e.to_string())
}

pub fn uwp_exempt() -> Result<netd_sysproxy::uwp::UwpLoopbackStatus, String> {
    let path = netd_sysproxy::uwp::default_uwp_journal_path().map_err(|e| e.to_string())?;
    netd_sysproxy::uwp::exempt_all(&path).map_err(|e| e.to_string())
}

pub fn autostart_status() -> bool {
    hidden_command("reg.exe")
        .args(["query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "NetdDesktop"])
        .output()
        .is_ok_and(|o| o.status.success())
}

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
    let mut store = ProfileStore::load(&path).map_err(|e| e.to_string())?;
    store.import_json_backup(&text).map_err(|e| e.to_string())?;
    store.save(&path).map_err(|e| e.to_string())?;
    Ok(store)
}

pub fn open_data_dir() -> Result<String, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| "LOCALAPPDATA is not set".to_owned())?;
    let dir = base.join("Netd");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    StdCommand::new("explorer.exe")
        .arg(&dir)
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(dir.to_string_lossy().into_owned())
}

pub fn open_release_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://github.com/Supenman/Netd") {
        return Err("不支持的外部链接".to_owned());
    }
    hidden_command("cmd.exe")
        .args(["/C", "start", "", trimmed])
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn check_updates_sync() -> Result<netd_profiles::update::UpdateInfo, String> {
    netd_profiles::update::check_latest_release(env!("CARGO_PKG_VERSION"))
        .map_err(|e| format!("检查更新失败: {e}"))
}

pub async fn export_support_bundle() -> Result<String, String> {
    let env_status = environment_status();
    let diag = fetch_diagnostics().await.ok();
    let conns = fetch_connections().await.unwrap_or_default();
    let logs = fetch_logs().await.unwrap_or_default();
    let bundle = serde_json::json!({
        "app_version": env!("CARGO_PKG_VERSION"),
        "ui_engine": "iced-pure-rust-no-webview",
        "wintun_ready": env_status.wintun_ready,
        "xray_ready": env_status.xray_ready,
        "config_ready": env_status.config_ready,
        "diagnostics": diag,
        "connections_count": conns.len(),
        "recent_logs": logs,
    });
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| "LOCALAPPDATA is not set".to_owned())?;
    let dir = base.join("Netd");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let out = dir.join("netd-support-bundle.json");
    let text = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
    fs::write(&out, text).map_err(|e| e.to_string())?;
    Ok(out.to_string_lossy().into_owned())
}

pub fn proto_label(kind: &NodeKind) -> &'static str {
    match kind {
        NodeKind::Vless { .. } => "VLESS",
        NodeKind::Vmess { .. } => "VMess",
        NodeKind::Trojan { .. } => "Trojan",
        NodeKind::Shadowsocks { .. } => "SS",
        NodeKind::Socks5 { .. } => "SOCKS5",
    }
}

pub fn proto_key(kind: &NodeKind) -> &'static str {
    match kind {
        NodeKind::Vless { .. } => "vless",
        NodeKind::Vmess { .. } => "vmess",
        NodeKind::Trojan { .. } => "trojan",
        NodeKind::Shadowsocks { .. } => "shadowsocks",
        NodeKind::Socks5 { .. } => "socks5",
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

pub fn build_window_icon() -> Option<iced::window::Icon> {
    let mut rgba = vec![0u8; 32 * 32 * 4];
    for y in 0..32usize {
        for x in 0..32usize {
            let dx = x as f32 - 15.5;
            let dy = y as f32 - 15.5;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * 32 + x) * 4;
            if dist <= 14.0 {
                let inner = dist <= 8.2;
                rgba[idx] = if inner { 16 } else { 59 };
                rgba[idx + 1] = if inner { 185 } else { 130 };
                rgba[idx + 2] = if inner { 129 } else { 246 };
                rgba[idx + 3] = 255;
            }
        }
    }
    iced::window::icon::from_rgba(rgba, 32, 32).ok()
}

pub fn toggle_pin_node(id: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("解析路径失败: {e}"))?;
    let mut store = ProfileStore::load(&path).map_err(|e| format!("加载配置失败: {e}"))?;
    store.toggle_pin(&id);
    store.save(&path).map_err(|e| format!("保存配置失败: {e}"))?;
    Ok(store)
}

pub async fn run_network_health_check() -> Vec<(String, bool, String)> {
    let mut items = Vec::new();
    let env = environment_status();
    items.push((
        "底层驱动与内核".to_owned(),
        env.wintun_ready && env.xray_ready,
        format!(
            "Wintun: {} · Xray: {}",
            if env.wintun_ready { "就绪" } else { "缺失" },
            if env.xray_ready { "就绪" } else { "缺失" }
        ),
    ));

    match fetch_diagnostics().await {
        Ok(d) => items.push((
            "NetdService 守护进程".to_owned(),
            true,
            format!(
                "在线（状态: {} · 严格 DNS: {} · 活跃会话: {}）",
                d.phase,
                if d.strict_dns { "开" } else { "关" },
                d.active_sessions
            ),
        )),
        Err(e) => items.push(("NetdService 守护进程".to_owned(), false, format!("离线：{e}"))),
    }

    let probe = tokio::task::spawn_blocking(probe_exit_sync)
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
            "端到端 HTTPS 出口".to_owned(),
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
            "端到端 HTTPS 出口".to_owned(),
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
    let mut store = ProfileStore::load(&path).map_err(|e| e.to_string())?;
    store.nodes.clear();
    store.pinned_ids.clear();
    store.active_id = None;
    store.save(&path).map_err(|e| e.to_string())?;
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
    let mut store = ProfileStore::load(&p_path).map_err(|e| e.to_string())?;
    store.import_json_backup(&text).map_err(|e| e.to_string())?;
    store.save(&p_path).map_err(|e| e.to_string())?;
    Ok(store)
}

#[derive(Debug, Clone)]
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
