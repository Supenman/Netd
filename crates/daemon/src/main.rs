mod control;
mod core_driver;
mod events;
mod forwarder;
mod ipc;
mod security;
mod service;
mod sidecar_manager;
mod socks5;
mod tunnel;

use std::future::Future;
use std::io;
use std::path::Path;
use std::process::ExitCode;

use netd_netctl::JOURNAL_PATH;
use netd_protocol::PIPE_PATH;
use windows_sys::Win32::Foundation::ERROR_FAILED_SERVICE_CONTROLLER_CONNECT;

use control::Control;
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
        [arg] if arg == "--help" || arg == "-h" => {
            println!("Usage: netd [--console]");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("Usage: netd [--console]");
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
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
            run(
                Login::Process,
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
    let mut control = Control::open(journal).await?;
    let result = ipc::serve(PIPE_PATH, &mut control, login, ready, shutdown).await;
    let recovery = control.recover().await;
    result.and(recovery)
}
