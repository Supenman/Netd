use super::*;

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
        return Ok(bi("已断开接管，系统网络已还原", "Disconnected; system network restored").to_owned());
    }
    let store = load_profiles()?;
    let tun_config = if mode == "tun" {
        if let Some(id) = store.active_id.as_deref() {
            let node = store.nodes.iter().find(|node| node.id == id)
                .ok_or_else(|| bi("未找到当前节点", "Active node not found").to_owned())?;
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
                Err(restore) => Err(if ui_is_en() {
                    format!("{error}; failed to restore prior takeover: {restore}")
                } else {
                    format!("{error}；恢复原接管状态失败：{restore}")
                }),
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
            let server = previous_proxy.server.ok_or_else(|| {
                bi("原系统代理地址缺失", "Previous system proxy address missing").to_owned()
            })?;
            sysproxy_enable(server).map(|_| ())
        } else {
            sysproxy_disable().map(|_| ())
        }
    })
    .await
    .map_err(|error| error.to_string())??;
    if was_tun && !tun_active && netd_start().await? != Phase::Active {
        return Err(bi("原 TUN 会话未恢复运行", "Previous TUN session did not resume").to_owned());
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
    let socks_port = store.routing.effective_socks_port();
    let http_port = store.routing.effective_http_port();
    let proxy_addr = format!("127.0.0.1:{http_port}");
    match mode {
        "sysproxy" => {
            if let Ok(d) = fetch_diagnostics().await {
                if d.phase == Phase::Active {
                    netd_stop().await?;
                }
            }
            let store_for_core = store.clone();
            let proxy_for_enable = proxy_addr.clone();
            tokio::task::spawn_blocking(move || {
                start_local_core_for_store(&store_for_core)?;
                if let Err(e) = sysproxy_enable(proxy_for_enable) {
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
            Ok(if ui_is_en() {
                format!("System proxy enabled ({proxy_addr} · instant browser routing)")
            } else {
                format!("已开启系统代理（{proxy_addr} · 浏览器即时生效）")
            })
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
            Ok(if ui_is_en() {
                format!("Local proxy mode enabled (SOCKS5 :{socks_port} / HTTP :{http_port}, system proxy unchanged)")
            } else {
                format!("已开启仅本地端口模式（SOCKS5 :{socks_port} / HTTP :{http_port}，不改系统代理）")
            })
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
                    _ => {
                        return Err(bi(
                            "应用 TUN 配置响应异常",
                            "Unexpected response while applying TUN config",
                        ).to_owned())
                    }
                }
            }
            stop_local_core();
            tokio::task::spawn_blocking(sysproxy_disable)
                .await
                .map_err(|error| error.to_string())??;
            if netd_start().await? != Phase::Active {
                return Err(bi("TUN 未进入运行状态", "TUN failed to enter active state").to_owned());
            }
            let mut routing = load_profiles()?.routing;
            routing.takeover_mode = "tun".to_owned();
            save_routing_prefs(routing)?;
            Ok(bi("已开启 TUN 虚拟网卡全系统接管", "TUN full-system takeover enabled").to_owned())
        }
        other => Err(if ui_is_en() {
            format!("Unknown takeover mode: {other}")
        } else {
            format!("未知接管模式: {other}")
        }),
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
        .map_err(|_| bi("系统代理锁异常", "System proxy lock poisoned").to_owned())?;
    let mut backend = WindowsSysProxy::new();
    let journal = SysProxyJournal::open(
        default_journal_path()
            .map_err(|e| format!("{}: {e}", bi("解析代理日志失败", "Failed to resolve proxy journal path")))?,
    )
    .map_err(|e| format!("{}: {e}", bi("打开代理日志失败", "Failed to open proxy journal")))?;
    let state = backend
        .read()
        .map_err(|e| format!("{}: {e}", bi("读取系统代理失败", "Failed to read system proxy")))?;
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
        return Err(bi("代理地址不能为空", "Proxy server address cannot be empty").to_owned());
    }
    {
        let _op_guard = sysproxy_op_lock()
            .lock()
            .map_err(|_| bi("系统代理锁异常", "System proxy lock poisoned").to_owned())?;
        let mut backend = WindowsSysProxy::new();
        let mut journal = SysProxyJournal::open(
            default_journal_path()
                .map_err(|e| format!("{}: {e}", bi("解析代理日志失败", "Failed to resolve proxy journal path")))?,
        )
        .map_err(|e| format!("{}: {e}", bi("打开代理日志失败", "Failed to open proxy journal")))?;
        journal
            .apply(
                &mut backend,
                ProxyState {
                    enabled: true,
                    server: Some(trimmed.to_owned()),
                    bypass: Some(DEFAULT_BYPASS.to_owned()),
                },
            )
            .map_err(|e| format!("{}: {e}", bi("启用系统代理失败", "Failed to enable system proxy")))?;
    }
    sysproxy_status()
}

#[cfg(windows)]
pub fn sysproxy_disable() -> Result<SysProxyStatus, String> {
    {
        let _op_guard = sysproxy_op_lock()
            .lock()
            .map_err(|_| bi("系统代理锁异常", "System proxy lock poisoned").to_owned())?;
        let mut backend = WindowsSysProxy::new();
        let mut journal = SysProxyJournal::open(
            default_journal_path()
                .map_err(|e| format!("{}: {e}", bi("解析代理日志失败", "Failed to resolve proxy journal path")))?,
        )
        .map_err(|e| format!("{}: {e}", bi("打开代理日志失败", "Failed to open proxy journal")))?;
        journal
            .restore(&mut backend)
            .map_err(|e| format!("{}: {e}", bi("还原系统代理失败", "Failed to restore system proxy")))?;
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
        let exe = std::env::current_exe()
            .map_err(|e| format!("{}: {e}", bi("解析路径失败", "Failed to resolve executable path")))?;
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
            .map_err(|e| format!("{}: {e}", bi("设置自启失败", "Failed to set autostart")))?;
        if !st.success() {
            return Err(bi("写入注册表自启项失败", "Failed to write autostart registry entry").to_owned());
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
    if proxy
        .as_deref()
        .is_some_and(|raw| raw.chars().any(char::is_control))
    {
        return Err(bi(
            "Git 代理地址须以 http://、https://、socks5:// 或 socks5h:// 开头，且不能包含空白或控制字符",
            "Git proxy URL must start with http://, https://, socks5://, or socks5h:// without whitespace or control characters",
        )
        .to_owned());
    }
    if let Some(url) = proxy.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        let lower = url.to_ascii_lowercase();
        if url.chars().any(|c| c.is_whitespace() || c.is_control())
            || !(lower.starts_with("http://")
                || lower.starts_with("https://")
                || lower.starts_with("socks5://")
                || lower.starts_with("socks5h://"))
        {
            return Err(bi(
                "Git 代理地址须以 http://、https://、socks5:// 或 socks5h:// 开头，且不能包含空白或控制字符",
                "Git proxy URL must start with http://, https://, socks5://, or socks5h:// without whitespace or control characters",
            )
            .to_owned());
        }
        for key in ["http.proxy", "https.proxy"] {
            let st = hidden_command("git")
                .args(["config", "--global", key, &url])
                .status()
                .map_err(|e| {
                    if ui_is_en() {
                        format!("Failed to set git {key}: {e}")
                    } else {
                        format!("设置 git {key} 失败: {e}")
                    }
                })?;
            if !st.success() {
                return Err(if ui_is_en() {
                    format!("Failed to set git {key}")
                } else {
                    format!("设置 git {key} 失败")
                });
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
    write_private_file(&out, json.as_bytes()).map_err(|e| e.to_string())?;
    Ok(out.to_string_lossy().into_owned())
}

pub fn restore_default_backup() -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| e.to_string())?;
    let backup = path
        .parent()
        .ok_or_else(|| "missing parent dir".to_owned())?
        .join("netd-profiles-backup.json");
    if !backup.exists() {
        return Err(if ui_is_en() {
            format!("Default backup file not found: {}", backup.display())
        } else {
            format!("未找到默认备份文件：{}", backup.display())
        });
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
        return Err(bi("不支持的外部链接", "Unsupported external URL").to_owned());
    }
    #[cfg(target_os = "linux")]
    return StdCommand::new("xdg-open").arg(trimmed).spawn().map(|_| ()).map_err(|e| e.to_string());
    #[cfg(windows)]
    {
        netd_sysproxy::open_external_url(trimmed).map_err(|e| e.to_string())
    }
}

#[cfg(windows)]
pub fn read_clipboard_sync() -> Result<String, String> {
    netd_sysproxy::read_clipboard_text()
        .map_err(|e| format!("{}: {e}", bi("读取剪贴板失败", "Failed to read clipboard")))
}

#[cfg(windows)]
pub fn write_clipboard_sync(text: &str) -> Result<(), String> {
    netd_sysproxy::write_clipboard_text(text)
        .map_err(|e| format!("{}: {e}", bi("写入剪贴板失败", "Failed to write clipboard")))
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ProtocolRegistrationStatus {
    pub netd_registered: bool,
    pub clash_registered: bool,
}

pub fn protocol_registration_status() -> ProtocolRegistrationStatus {
    #[cfg(windows)]
    {
        let Ok(exe) = std::env::current_exe() else {
            return ProtocolRegistrationStatus::default();
        };
        ProtocolRegistrationStatus {
            netd_registered: netd_sysproxy::is_url_protocol_registered("netd", &exe),
            clash_registered: netd_sysproxy::is_url_protocol_registered("clash", &exe),
        }
    }
    #[cfg(not(windows))]
    ProtocolRegistrationStatus::default()
}

pub fn set_protocol_handler_sync(
    scheme: &str,
    enabled: bool,
) -> Result<ProtocolRegistrationStatus, String> {
    let normalized = scheme.trim().to_ascii_lowercase();
    if !matches!(normalized.as_str(), "netd" | "clash") {
        return Err(bi("不支持的 URL 协议类型", "Unsupported URL protocol scheme").to_owned());
    }
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        if enabled {
            let desc = if normalized == "netd" {
                "URL:Netd Protocol"
            } else {
                "URL:Clash Import Protocol (Netd)"
            };
            netd_sysproxy::register_url_protocol(&normalized, &exe, desc).map_err(|e| {
                if ui_is_en() {
                    format!("Failed to register {normalized}:// handler: {e}")
                } else {
                    format!("注册 {normalized}:// 协议失败：{e}")
                }
            })?;
        } else {
            netd_sysproxy::unregister_url_protocol_for_exe(&normalized, &exe).map_err(|e| {
                if ui_is_en() {
                    format!("Failed to unregister {normalized}:// handler: {e}")
                } else {
                    format!("取消 {normalized}:// 协议失败：{e}")
                }
            })?;
        }
        Ok(protocol_registration_status())
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Err(bi(
            "仅支持 Windows 端注册 URL 协议",
            "URL protocol registration is Windows-only",
        )
        .to_owned())
    }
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

pub fn load_webdav_config() -> WebDavConfig {
    default_webdav_config_path()
        .ok()
        .and_then(|p| WebDavConfig::load(&p).ok())
        .unwrap_or_default()
}

fn format_webdav_error(err: &std::io::Error) -> String {
    let msg = err.to_string();
    if err.kind() == std::io::ErrorKind::PermissionDenied || msg.contains("enter backup passphrase") {
        bi(
            "云端备份已加密，请输入备份加密口令",
            "Cloud backup is encrypted; enter backup passphrase",
        )
        .to_owned()
    } else if msg.contains("incorrect backup passphrase") {
        bi(
            "备份加密口令错误或云端数据已损坏",
            "Incorrect backup passphrase or corrupted encrypted backup",
        )
        .to_owned()
    } else if msg.contains("requires Windows CNG") {
        bi(
            "云端加密备份仅支持 Windows 端",
            "Encrypted cloud backup requires Windows",
        )
        .to_owned()
    } else if msg.contains("WebDAV URL must use https://") {
        bi(
            "WebDAV 云同步仅允许 https:// 地址（本地回环 localhost / 127.0.0.1 / [::1] 除外）",
            "WebDAV sync requires https:// (http:// is allowed for loopback only)",
        )
        .to_owned()
    } else if msg.contains("remote cloud backup is not encrypted") {
        bi(
            "远端云备份未加密，而本地已配置加密口令；为防降级已拒绝恢复",
            "Remote backup is not encrypted while a backup passphrase is set; downgrade rejected",
        )
        .to_owned()
    } else {
        msg
    }
}

pub fn webdav_sync_upload(cfg: WebDavConfig) -> Result<String, String> {
    let wd_path = default_webdav_config_path().map_err(|e| e.to_string())?;
    cfg.save(&wd_path).map_err(|e| e.to_string())?;
    let p_path = default_store_path().map_err(|e| e.to_string())?;
    let store = ProfileStore::load(&p_path).map_err(|e| e.to_string())?;
    let json = store.export_json_pretty().map_err(|e| e.to_string())?;
    let proxy = active_http_proxy();
    webdav_upload_json_with_proxy(&cfg, &json, proxy.as_deref())
        .map_err(|e| format_webdav_error(&e))
}

pub fn webdav_sync_download(cfg: WebDavConfig) -> Result<ProfileStore, String> {
    let wd_path = default_webdav_config_path().map_err(|e| e.to_string())?;
    cfg.save(&wd_path).map_err(|e| e.to_string())?;
    let proxy = active_http_proxy();
    let text = webdav_download_json_with_proxy(&cfg, proxy.as_deref())
        .map_err(|e| format_webdav_error(&e))?;
    let p_path = default_store_path().map_err(|e| e.to_string())?;
    ProfileStore::edit(&p_path, |store| store.import_json_backup(&text))
        .map(|(store, _)| store)
        .map_err(|e| e.to_string())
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

#[derive(Debug, Clone, serde::Serialize)]
pub struct DetectedApp {
    pub label: String,
    pub path: String,
}

pub fn detect_installed_apps() -> Vec<DetectedApp> {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let roaming = std::env::var("APPDATA").unwrap_or_default();
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_owned());
    let pf86 = std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".to_owned());
    let candidates: Vec<(&str, Vec<String>)> = vec![
        (bi("微信 (WeChat)", "WeChat"), vec![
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
        ("Epic Games", vec![
            format!(r"{pf86}\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe"),
            format!(r"{pf86}\Epic Games\Launcher\Portal\Binaries\Win32\EpicGamesLauncher.exe"),
            format!(r"{pf}\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe"),
        ]),
        ("Battle.net", vec![
            format!(r"{pf86}\Battle.net\Battle.net Launcher.exe"),
            format!(r"{pf86}\Battle.net\Battle.net.exe"),
        ]),
        ("VS Code", vec![
            format!(r"{local}\Programs\Microsoft VS Code\Code.exe"),
            format!(r"{pf}\Microsoft VS Code\Code.exe"),
        ]),
        ("Cursor", vec![
            format!(r"{local}\Programs\cursor\Cursor.exe"),
            format!(r"{local}\Programs\Cursor\Cursor.exe"),
        ]),
        ("Google Chrome", vec![
            format!(r"{pf}\Google\Chrome\Application\chrome.exe"),
            format!(r"{pf86}\Google\Chrome\Application\chrome.exe"),
            format!(r"{local}\Google\Chrome\Application\chrome.exe"),
        ]),
        ("Microsoft Edge", vec![
            format!(r"{pf86}\Microsoft\Edge\Application\msedge.exe"),
            format!(r"{pf}\Microsoft\Edge\Application\msedge.exe"),
        ]),
        ("Mozilla Firefox", vec![
            format!(r"{pf}\Mozilla Firefox\firefox.exe"),
            format!(r"{pf86}\Mozilla Firefox\firefox.exe"),
        ]),
        ("Discord", vec![
            format!(r"{local}\Discord\Update.exe"),
            format!(r"{local}\Discord\app-1.0.9163\Discord.exe"),
        ]),
        ("Telegram", vec![
            format!(r"{roaming}\Telegram Desktop\Telegram.exe"),
            format!(r"{pf}\Telegram Desktop\Telegram.exe"),
        ]),
        ("Spotify", vec![
            format!(r"{roaming}\Spotify\Spotify.exe"),
            format!(r"{local}\Microsoft\WindowsApps\Spotify.exe"),
        ]),
        ("Windows Terminal", vec![
            format!(r"{local}\Microsoft\WindowsApps\wt.exe"),
        ]),
        ("Docker Desktop", vec![
            format!(r"{pf}\Docker\Docker\Docker Desktop.exe"),
            format!(r"{local}\Docker\Docker Desktop.exe"),
        ]),
        ("Tailscale", vec![
            format!(r"{pf}\Tailscale\tailscaled.exe"),
            format!(r"{pf}\Tailscale\tailscale-ipn.exe"),
        ]),
        ("Cloudflare WARP", vec![
            format!(r"{pf}\Cloudflare\Cloudflare WARP\Cloudflare WARP.exe"),
        ]),
        ("Clash Verge", vec![
            format!(r"{pf}\Clash Verge\clash-verge.exe"),
            format!(r"{local}\Clash Verge\clash-verge.exe"),
        ]),
        ("OneDrive", vec![
            format!(r"{local}\Microsoft\OneDrive\OneDrive.exe"),
            format!(r"{pf}\Microsoft OneDrive\OneDrive.exe"),
        ]),
        (bi("百度网盘 (Baidu Netdisk)", "Baidu Netdisk"), vec![
            format!(r"{roaming}\baidu\BaiduNetdisk\BaiduNetdisk.exe"),
            format!(r"{pf86}\baidu\BaiduNetdisk\BaiduNetdisk.exe"),
            format!(r"{local}\baidu\BaiduNetdisk\BaiduNetdisk.exe"),
        ]),
        (bi("阿里云盘 (Aliyun Drive)", "Aliyun Drive"), vec![
            format!(r"{local}\Programs\aDrive\aDrive.exe"),
            format!(r"{pf}\aDrive\aDrive.exe"),
        ]),
        ("WPS Office", vec![
            format!(r"{local}\Kingsoft\WPS Office\ksolaunch.exe"),
            format!(r"{pf86}\Kingsoft\WPS Office\ksolaunch.exe"),
        ]),
        (bi("网易云音乐 (CloudMusic)", "NetEase CloudMusic"), vec![
            format!(r"{pf86}\Netease\CloudMusic\cloudmusic.exe"),
            format!(r"{pf}\Netease\CloudMusic\cloudmusic.exe"),
        ]),
        (bi("哔哩哔哩 (Bilibili)", "Bilibili"), vec![
            format!(r"{local}\Programs\bilibili\哔哩哔哩.exe"),
            format!(r"{pf}\bilibili\哔哩哔哩.exe"),
        ]),
        (bi("迅雷 (Thunder)", "Thunder"), vec![
            format!(r"{pf86}\Thunder Network\Thunder\Program\Thunder.exe"),
            format!(r"{pf}\Thunder Network\Thunder\Program\Thunder.exe"),
        ]),
        (bi("钉钉 (DingTalk)", "DingTalk"), vec![
            format!(r"{pf86}\DingDing\DingtalkLauncher.exe"),
            format!(r"{local}\DingTalk\DingtalkLauncher.exe"),
        ]),
        (bi("飞书 (Feishu/Lark)", "Feishu / Lark"), vec![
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
