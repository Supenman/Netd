use super::*;
use std::os::unix::{fs::DirBuilderExt, process::CommandExt};
use std::sync::{mpsc, OnceLock};

static LOCAL_PROXY_OPERATION: Mutex<()> = Mutex::new(());

pub fn initialize_linux() -> std::io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(default_data_dir()?)
}

pub(crate) fn spawn_local_child(mut command: StdCommand) -> std::io::Result<std::process::Child> {
    type SpawnResult = std::io::Result<std::process::Child>;
    type SpawnRequest = (StdCommand, mpsc::SyncSender<SpawnResult>);
    static SPAWNER: OnceLock<mpsc::Sender<SpawnRequest>> = OnceLock::new();

    // Linux associates the parent-death signal with the spawning thread.
    let spawner = SPAWNER.get_or_init(|| {
        let (requests, receiver) = mpsc::channel::<SpawnRequest>();
        std::thread::spawn(move || {
            for (mut command, reply) in receiver {
                let _ = reply.send(command.spawn());
            }
        });
        requests
    });
    let parent = std::process::id() as libc::pid_t;
    // The child must check again after prctl, in case its parent exited during fork.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
    let (reply, result) = mpsc::sync_channel(1);
    let unavailable = || std::io::Error::other("local core launcher is unavailable");
    spawner.send((command, reply)).map_err(|_| unavailable())?;
    result.recv().map_err(|_| unavailable())?
}

pub fn environment_status() -> EnvironmentStatus {
    EnvironmentStatus {
        wintun_ready: false,
        xray_ready: find_sidecar_exe("xray").is_some(),
        singbox_ready: find_sidecar_exe("sing-box").is_some(),
        config_ready: default_store_path().is_ok_and(|path| path.is_file()),
    }
}

pub async fn fetch_diagnostics() -> Result<Diagnostics, String> {
    let env = environment_status();
    let local = local_core_metrics();
    let active_sessions = if local.is_some() {
        local_core_connections().len()
    } else {
        0
    };
    Ok(Diagnostics {
        // Active denotes the privileged TUN service. Local listeners are reported by engine.
        phase: Phase::Idle,
        uptime_secs: local.as_ref().map_or(0, |(_, uptime, _, _)| *uptime),
        bypass_routes: 0,
        pending_journal_changes: 0,
        last_error: None,
        strict_dns: false,
        exit_lock: false,
        sidecar_restarts: 0,
        active_sessions,
        max_sessions: 0,
        dropped_sessions: 0,
        tx_bytes: local.as_ref().map_or(0, |(_, _, tx, _)| *tx),
        rx_bytes: local.as_ref().map_or(0, |(_, _, _, rx)| *rx),
        engine: local.map(|(engine, _, _, _)| engine),
        wintun_ready: false,
        xray_ready: env.xray_ready,
        config_ready: env.config_ready,
    })
}

pub async fn send_command(command: Command) -> Result<Response, String> {
    match command {
        Command::Stop | Command::Recover => {
            apply_takeover_mode("off").await?;
            Ok(Response::Ok { phase: Phase::Idle })
        }
        _ => Err(bi(
            "Linux 桌面版通过本地端口提供代理",
            "Linux desktop provides proxy via local ports",
        )
        .to_owned()),
    }
}

pub async fn apply_takeover_mode(mode: &str) -> Result<String, String> {
    let mode = mode.to_owned();
    tokio::task::spawn_blocking(move || {
        let _operation = LOCAL_PROXY_OPERATION.lock().map_err(|e| e.to_string())?;
        match mode.as_str() {
            "off" => {
                stop_local_core();
                Ok(bi("本地代理已停止", "Local proxy stopped").to_owned())
            }
            "port" => {
                if !is_local_core_running() {
                    start_local_core_for_store(&load_profiles()?)?;
                }
                Ok(bi("本地代理已开启", "Local proxy enabled").to_owned())
            }
            _ => Err(bi(
                "Linux 版当前支持本地端口模式",
                "Linux desktop currently supports local port mode",
            )
            .to_owned()),
        }
    }).await.map_err(|e| e.to_string())?
}

pub async fn switch_node_now(id: String, mut routing: RoutingPreferences) -> Result<ProfileStore, String> {
    tokio::task::spawn_blocking(move || {
        routing.validate_local_ports().map_err(|e| e.to_string())?;
        validate_route_groups(&routing.route_groups).map_err(|e| e.to_string())?;
        let _operation = LOCAL_PROXY_OPERATION.lock().map_err(|e| e.to_string())?;
        let path = default_store_path().map_err(|e| e.to_string())?;
        let previous = ProfileStore::load(&path).map_err(|e| e.to_string())?;
        if !previous.nodes.iter().any(|node| node.id == id) {
            return Err(bi("未找到目标节点", "Target node not found").to_owned());
        }

        routing.takeover_mode = "port".to_owned();
        let mut next = previous.clone();
        next.active_id = Some(id);
        next.routing = routing;
        let running = is_local_core_running();
        if running {
            if let Err(error) = start_local_core_for_store(&next) {
                if !is_local_core_running() {
                    if let Err(restore) = start_local_core_for_store(&previous) {
                        return Err(if ui_is_en() {
                            format!("{error}; failed to restore prior proxy: {restore}")
                        } else {
                            format!("{error}；恢复原代理失败：{restore}")
                        });
                    }
                }
                return Err(error);
            }
        }
        if let Err(error) = next.save_if_unchanged(&path, &previous) {
            if running {
                if let Err(restore) = start_local_core_for_store(&previous) {
                    return Err(if ui_is_en() {
                        format!("{error}; failed to restore prior proxy: {restore}")
                    } else {
                        format!("{error}；恢复原代理失败：{restore}")
                    });
                }
            }
            return Err(error.to_string());
        }
        Ok(next)
    }).await.map_err(|e| e.to_string())?
}

pub async fn run_network_health_check() -> Vec<(String, bool, String)> {
    let env = environment_status();
    let store = load_profiles().unwrap_or_default();
    let active_needs_sb = store
        .active_id
        .as_deref()
        .and_then(|id| store.nodes.iter().find(|n| n.id == id))
        .is_some_and(|node| {
            netd_profiles::needs_singbox(node, &store.nodes, &RenderOptions::default())
        });
    let engine_ok = if active_needs_sb {
        env.singbox_ready
    } else {
        env.xray_ready
    };
    let local_metrics = local_core_metrics();
    let local_running = local_metrics.is_some();
    let (socks_port, http_port) = local_core_ports();
    let local_detail = match &local_metrics {
        Some((engine, _, _, _)) => {
            if ui_is_en() {
                format!("Running ({engine}) · HTTP :{http_port} · SOCKS5 :{socks_port}")
            } else {
                format!("运行中（{engine}）· HTTP :{http_port} · SOCKS5 :{socks_port}")
            }
        }
        None => {
            if ui_is_en() {
                format!("Stopped · HTTP :{http_port} · SOCKS5 :{socks_port}")
            } else {
                format!("未启动 · HTTP :{http_port} · SOCKS5 :{socks_port}")
            }
        }
    };
    let mut items = vec![
        (
            bi("代理内核", "Proxy Cores").to_owned(),
            engine_ok,
            format!(
                "Xray: {} · sing-box: {}",
                if env.xray_ready { bi("就绪", "Ready") } else { bi("缺失", "Missing") },
                if env.singbox_ready { bi("就绪", "Ready") } else { bi("缺失", "Missing") },
            ),
        ),
        (bi("本地代理", "Local Proxy").to_owned(), local_running, local_detail),
    ];
    if local_running {
        if let Ok(result) = tokio::task::spawn_blocking(probe_exit_sync).await {
            let detail = if result.reachable {
                format!(
                    "{} · {} ({}) · {} ms",
                    bi("连通", "Reachable"),
                    result.exit_ip.as_deref().unwrap_or("-"),
                    result.country.as_deref().unwrap_or("-"),
                    result.latency_ms.unwrap_or(0)
                )
            } else {
                result.error.unwrap_or_else(|| bi("不可达", "Unreachable").to_owned())
            };
            items.push((bi("HTTPS 出口", "HTTPS Egress").to_owned(), result.reachable, detail));
        }
    }
    items
}

pub fn sysproxy_status() -> Result<SysProxyStatus, String> {
    Ok(SysProxyStatus { journal_active: false, enabled: false, server: None })
}

pub fn restore_sysproxy_if_active() {}

fn autostart_desktop_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("autostart").join("netd.desktop"))
}

fn autostart_status_at(path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    let mut hidden = false;
    let mut gnome_enabled = true;
    for line in text.lines().map(str::trim) {
        if let Some(val) = line.strip_prefix("Hidden=") {
            hidden = val.eq_ignore_ascii_case("true");
        } else if let Some(val) = line.strip_prefix("X-GNOME-Autostart-enabled=") {
            gnome_enabled = val.eq_ignore_ascii_case("true");
        }
    }
    !hidden && gnome_enabled
}

pub(crate) fn autostart_set_at(path: &Path, exe: &Path, enabled: bool) -> Result<bool, String> {
    if !enabled {
        match fs::remove_file(path) {
            Ok(()) => return Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(format!(
                    "{}: {e}",
                    bi("移除开机自启项失败", "Failed to remove autostart entry")
                ));
            }
        }
    }
    if let Some(parent) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| {
                format!(
                    "{}: {e}",
                    bi("创建 autostart 目录失败", "Failed to create autostart directory")
                )
            })?;
    }
    let raw_exe = exe.to_string_lossy();
    if raw_exe.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(bi(
            "程序路径包含非法控制字符，无法写入自启配置",
            "Executable path contains invalid control characters",
        )
        .to_owned());
    }
    let escaped_exec = raw_exe
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('`', "\\`")
        .replace('$', "\\$")
        .replace('%', "%%");
    let desktop = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name=Netd\n\
         Comment=Netd Desktop Proxy\n\
         Exec=\"{escaped_exec}\"\n\
         Terminal=false\n\
         Categories=Network;\n\
         X-GNOME-Autostart-enabled=true\n"
    );
    fs::write(path, desktop).map_err(|e| {
        format!(
            "{}: {e}",
            bi("写入开机自启配置失败", "Failed to write autostart entry")
        )
    })?;
    Ok(true)
}

pub fn autostart_status() -> bool {
    autostart_desktop_path().is_some_and(|p| autostart_status_at(&p))
}

pub fn autostart_set(enabled: bool) -> Result<bool, String> {
    let path = autostart_desktop_path().ok_or_else(|| {
        bi("无法定位用户 XDG autostart 目录", "Unable to locate XDG autostart directory").to_owned()
    })?;
    let exe = std::env::current_exe()
        .map_err(|e| format!("{}: {e}", bi("解析程序路径失败", "Failed to resolve executable path")))?;
    autostart_set_at(&path, &exe, enabled)
}

pub fn sysproxy_enable(_: String) -> Result<SysProxyStatus, String> {
    Err(bi(
        "请在使用代理的应用中设置本地 HTTP 或 SOCKS5 地址",
        "Configure the local HTTP or SOCKS5 proxy address in your application",
    )
    .to_owned())
}
pub fn sysproxy_disable() -> Result<SysProxyStatus, String> { sysproxy_status() }
pub fn setup_all_elevated() -> Result<String, String> {
    Err(bi(
        "请将 Linux 内核放入 Netd 配置目录的 sidecars 文件夹，或安装到 PATH",
        "Place the Linux core binaries into Netd's sidecars directory or install them on PATH",
    )
    .to_owned())
}
pub fn install_singbox_sync(_: Option<String>) -> Result<String, String> { setup_all_elevated() }
pub fn update_geodata_sync(app: Option<&tauri::AppHandle>) -> Result<String, String> {
    let active_proxy = active_http_proxy();
    let user_sidecars = private_user_work_dir("sidecars");
    fs::create_dir_all(&user_sidecars)
        .map_err(|e| format!("{}: {e}", bi("创建规则库目录失败", "Failed to create rule data directory")))?;
    let stage = private_user_work_dir("geo-stage");
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage)
        .map_err(|e| format!("{}: {e}", bi("创建临时目录失败", "Failed to create staging directory")))?;

    let download_res = (|| -> Result<(), String> {
        for name in ["geoip.dat", "geosite.dat"] {
            let verified_dst =
                super::verify_downloaded_geodata(name, &stage, active_proxy.as_deref(), app)?;
            fs::copy(&verified_dst, user_sidecars.join(name))
                .map_err(|e| format!("{} {name}: {e}", bi("写入用户目录失败", "Failed to write user data file")))?;
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&stage);
    download_res?;

    let srs_tags = ["geosite-cn", "geoip-cn", "geosite-category-ads-all"];
    let srs_ready =
        super::ensure_singbox_rulesets(&user_sidecars, active_proxy.as_deref(), &srs_tags, true);
    if let Some(handle) = app {
        let _ = handle.emit(
            "netd://geodata-progress",
            serde_json::json!({ "file": "", "stage": "done" }),
        );
    }
    Ok(if ui_is_en() {
        format!(
            "Verified & updated GeoIP/GeoSite and {srs_ready}/{} sing-box .srs rule-sets",
            srs_tags.len()
        )
    } else {
        format!(
            "已校验并更新最新 GeoIP / GeoSite 规则库及 {srs_ready}/{} 项 sing-box .srs 规则集",
            srs_tags.len()
        )
    })
}
pub fn download_and_install_update_sync(
    _: Option<&tauri::AppHandle>,
    _: String,
    _: Option<String>,
    _: String,
) -> Result<String, String> {
    Err(bi("此构建尚未提供应用内更新", "In-app installer updates are unavailable on this platform").to_owned())
}
pub fn read_clipboard_sync() -> Result<String, String> {
    for (program, args) in [("wl-paste", &["--no-newline"][..]), ("xclip", &["-selection", "clipboard", "-o"][..])] {
        if let Ok(output) = StdCommand::new(program).args(args).output() {
            if output.status.success() {
                return String::from_utf8(output.stdout).map_err(|e| e.to_string());
            }
        }
    }
    Err(bi(
        "无法读取剪贴板，可粘贴到导入框",
        "Failed to read clipboard; paste directly into the import box",
    )
    .to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xdg_autostart_round_trip_writes_and_removes_desktop_entry() {
        let dir = std::env::temp_dir().join(format!(
            "netd-linux-xdg-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let path = dir.join("autostart").join("netd.desktop");
        let exe = PathBuf::from("/opt/Netd App/netd-desktop");

        assert!(!autostart_status_at(&path));
        assert!(autostart_set_at(&path, &exe, true).unwrap());
        assert!(autostart_status_at(&path));
        let body = fs::read_to_string(&path).unwrap();
        assert!(body.contains("Exec=\"/opt/Netd App/netd-desktop\""));
        assert!(body.contains("X-GNOME-Autostart-enabled=true"));

        fs::write(&path, format!("{body}Hidden=true\n")).unwrap();
        assert!(!autostart_status_at(&path));

        assert!(!autostart_set_at(&path, &exe, false).unwrap());
        assert!(!path.exists());
        assert!(!autostart_status_at(&path));

        let _ = fs::remove_dir_all(&dir);
    }
}
