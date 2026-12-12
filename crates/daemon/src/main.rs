mod control;
mod core_driver;
mod events;
mod fakeip;
mod forwarder;
mod ipc;
mod security;
mod service;
mod sidecar_manager;
mod socks5;
mod tunnel;

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use netd_netctl::JOURNAL_PATH;
use netd_protocol::PIPE_PATH;
use windows_sys::Win32::Foundation::ERROR_FAILED_SERVICE_CONTROLLER_CONNECT;

use control::{Control, PowerSignal};
use netd_sidecar::{SidecarManifest, verify_binary};
use tunnel::Config;
use ipc::Login;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let result = match args.as_slice() {
        [] => {
            events::init(false);
            service::dispatch().map_err(|error| {
                if error.raw_os_error() == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT as i32) {
                    io::Error::other("launch NetdService through the Service Control Manager, or run netd --console")
                } else {
                    error
                }
            })
        }
        [arg] if arg == "--console" => {
            events::init(true);
            run_console()
        }
        [arg] if arg == "--check-config" => {
            let path = Path::new(JOURNAL_PATH).with_file_name("netd.local.toml");
            check_config(&path)
        }
        [arg, path] if arg == "--check-config" => check_config(Path::new(path)),
        [arg] if arg == "--help" || arg == "-h" => {
            println!("Usage: netd [--console | --check-config [path]]");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("Usage: netd [--console | --check-config [path]]");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("netd: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_console() -> io::Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?
        .block_on(async {
            let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
            run(
                Login::Process,
                None,
                || {
                    println!("Netd listening on {PIPE_PATH}");
                    Ok(())
                },
                async {
                    ctrl_c.recv().await;
                    Ok(())
                },
            )
            .await
        })
}

async fn run(
    login: Login,
    power_signal: Option<tokio::sync::watch::Receiver<PowerSignal>>,
    ready: impl FnOnce() -> io::Result<()>,
    shutdown: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    let journal = Path::new(JOURNAL_PATH);
    security::ensure_journal_directory(journal, matches!(login, Login::ActiveConsole)).map_err(
        |error| {
            io::Error::new(
                error.kind(),
                format!("open protected journal directory: {error}"),
            )
        },
    )?;
    let mut control = Control::open(journal).await.map_err(|error| {
        io::Error::new(error.kind(), format!("open network recovery journal: {error}"))
    })?;
    let result = ipc::serve(PIPE_PATH, &mut control, login, power_signal, ready, shutdown).await;
    let recovery = control.recover().await;
    result.and(recovery)
}

fn check_config(path: &Path) -> io::Result<()> {
    let config = Config::read(path)?;
    if let Some(sidecar) = &config.sidecar {
        let protected_dir: PathBuf = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| Path::new(JOURNAL_PATH).parent().unwrap().to_path_buf());
        let manifest_path = protected_dir.join(&sidecar.manifest);
        let manifest = SidecarManifest::read(&manifest_path)?;
        if protected_dir.is_absolute() {
            let _ = verify_binary(&protected_dir, &manifest)?;
        }
        println!(
            "config ok (strict_dns={}, sidecar={} {})",
            config.strict_dns(),
            manifest.name,
            manifest.version
        );
    } else {
        println!("config ok (strict_dns={}, engine=external-socks5)", config.strict_dns());
    }
    Ok(())
}
