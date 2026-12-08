use super::*;
use std::io::{Seek, SeekFrom};
use std::os::unix::{fs::DirBuilderExt, process::CommandExt};
use std::sync::{mpsc, OnceLock};

static LOCAL_PROXY_OPERATION: Mutex<()> = Mutex::new(());

pub fn initialize_linux() -> std::io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(default_data_dir()?)
}

pub(super) fn spawn_local_child(mut command: StdCommand) -> std::io::Result<std::process::Child> {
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
        active_sessions: 0,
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
        _ => Err("Linux 桌面版通过本地端口提供代理".to_owned()),
    }
}

pub async fn apply_takeover_mode(mode: &str) -> Result<String, String> {
    let mode = mode.to_owned();
    tokio::task::spawn_blocking(move || {
        let _operation = LOCAL_PROXY_OPERATION.lock().map_err(|e| e.to_string())?;
        match mode.as_str() {
            "off" => {
                stop_local_core();
                Ok("本地代理已停止".to_owned())
            }
            "port" => {
                if !is_local_core_running() {
                    start_local_core_for_store(&load_profiles()?)?;
                }
                Ok("本地代理已开启".to_owned())
            }
            _ => Err("Linux 版当前支持本地端口模式".to_owned()),
        }
    }).await.map_err(|e| e.to_string())?
}

pub async fn switch_node_now(id: String, mut routing: RoutingPreferences) -> Result<ProfileStore, String> {
    tokio::task::spawn_blocking(move || {
        validate_route_groups(&routing.route_groups).map_err(|e| e.to_string())?;
        let _operation = LOCAL_PROXY_OPERATION.lock().map_err(|e| e.to_string())?;
        let path = default_store_path().map_err(|e| e.to_string())?;
        let previous = ProfileStore::load(&path).map_err(|e| e.to_string())?;
        if !previous.nodes.iter().any(|node| node.id == id) {
            return Err("未找到目标节点".to_owned());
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
                        return Err(format!("{error}；恢复原代理失败：{restore}"));
                    }
                }
                return Err(error);
            }
        }
        if let Err(error) = next.save_if_unchanged(&path, &previous) {
            if running {
                if let Err(restore) = start_local_core_for_store(&previous) {
                    return Err(format!("{error}；恢复原代理失败：{restore}"));
                }
            }
            return Err(error.to_string());
        }
        Ok(next)
    }).await.map_err(|e| e.to_string())?
}

pub async fn run_network_health_check() -> Vec<(String, bool, String)> {
    let env = environment_status();
    let mut items = vec![
        ("Xray".to_owned(), env.xray_ready, if env.xray_ready { "已找到" } else { "未找到可执行文件" }.to_owned()),
        ("本地代理".to_owned(), is_local_core_running(), "HTTP :10809 · SOCKS5 :10808".to_owned()),
    ];
    if is_local_core_running() {
        if let Ok(result) = tokio::task::spawn_blocking(probe_exit_sync).await {
            let detail = result.exit_ip.or(result.error).unwrap_or_default();
            items.push(("HTTPS 出口".to_owned(), result.reachable, detail));
        }
    }
    items
}

pub(super) fn recent_local_logs() -> Vec<LogEntry> {
    let path = private_user_work_dir("local-core").join("core.stderr.log");
    (|| {
        let mut file = fs::File::open(path).ok()?;
        let len = file.metadata().ok()?.len();
        file.seek(SeekFrom::Start(len.saturating_sub(8192))).ok()?;
        let mut bytes = Vec::new();
        file.take(8192).read_to_end(&mut bytes).ok()?;
        Some(String::from_utf8_lossy(&bytes).lines().filter(|line| !line.trim().is_empty())
            .map(|line| LogEntry { timestamp_secs: 0, level: "info".to_owned(), message: line.to_owned() })
            .collect())
    })().unwrap_or_default()
}

pub fn sysproxy_status() -> Result<SysProxyStatus, String> {
    Ok(SysProxyStatus { journal_active: false, enabled: false, server: None })
}

pub fn restore_sysproxy_if_active() {}
pub fn autostart_status() -> bool { false }
pub fn autostart_set(_: bool) -> Result<bool, String> {
    Err("此构建尚未提供系统自启动设置".to_owned())
}
pub fn sysproxy_enable(_: String) -> Result<SysProxyStatus, String> {
    Err("请在使用代理的应用中设置本地 HTTP 或 SOCKS5 地址".to_owned())
}
pub fn sysproxy_disable() -> Result<SysProxyStatus, String> { sysproxy_status() }
pub fn setup_all_elevated() -> Result<String, String> {
    Err("请将 Linux 内核放入 Netd 配置目录的 sidecars 文件夹，或安装到 PATH".to_owned())
}
pub fn install_singbox_sync(_: Option<String>) -> Result<String, String> { setup_all_elevated() }
pub fn update_geodata_sync() -> Result<String, String> {
    Err("请用安装内核时使用的包管理方式更新规则数据库".to_owned())
}
pub fn download_and_install_update_sync(_: String, _: Option<String>, _: String) -> Result<String, String> {
    Err("此构建尚未提供应用内更新".to_owned())
}
pub fn read_clipboard_sync() -> Result<String, String> {
    for (program, args) in [("wl-paste", &["--no-newline"][..]), ("xclip", &["-selection", "clipboard", "-o"][..])] {
        if let Ok(output) = StdCommand::new(program).args(args).output() {
            if output.status.success() {
                return String::from_utf8(output.stdout).map_err(|e| e.to_string());
            }
        }
    }
    Err("无法读取剪贴板，可粘贴到导入框".to_owned())
}
