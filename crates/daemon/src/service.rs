use std::ffi::OsString;
use std::io;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use tokio::sync::watch;
use windows_service::{
    define_windows_service,
    service::{
        PowerEventParam, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState,
        ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
};

use crate::{control::PowerSignal, ipc::Login, run};

pub const SERVICE_NAME: &str = "NetdService";
const WAIT_HINT: Duration = Duration::from_secs(30);
const RESUME_DEDUP_WINDOW: Duration = Duration::from_secs(5);

define_windows_service!(ffi_service_main, service_main);

pub fn dispatch() -> io::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(service_error)
}

fn service_error_log_path() -> std::path::PathBuf {
    std::path::Path::new(netd_netctl::JOURNAL_PATH).with_file_name("service-error.log")
}

fn service_main(_: Vec<OsString>) {
    if let Err(error) = run_service() {
        log::error!("{SERVICE_NAME}: {error}");
    }
}

fn run_service() -> io::Result<()> {
    let (stop, mut stopped) = watch::channel(());
    let (power_tx, power_rx) = watch::channel(PowerSignal::default());
    let last_resume = std::sync::Mutex::new(None::<std::time::Instant>);
    let status = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            stop.send_replace(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::PowerEvent(PowerEventParam::Suspend) => {
            if let Ok(mut ts) = last_resume.lock() {
                *ts = None;
            }
            power_tx.send_modify(|s| s.suspended = true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::PowerEvent(
            PowerEventParam::ResumeAutomatic
            | PowerEventParam::ResumeSuspend
            | PowerEventParam::ResumeCritical,
        ) => {
            let now = std::time::Instant::now();
            let duplicate = last_resume.lock().is_ok_and(|mut ts| {
                let dup = ts.is_some_and(|prev| now.duration_since(prev) < RESUME_DEDUP_WINDOW);
                if !dup {
                    *ts = Some(now);
                }
                dup
            });
            if !duplicate {
                power_tx.send_modify(|s| {
                    s.suspended = false;
                    s.resume_seq = s.resume_seq.wrapping_add(1);
                });
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::PowerEvent(_) | ServiceControl::Interrogate => {
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(service_error)?;

    let result = (|| {
        set_status(&status, ServiceState::StartPending, 0)?;
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()?
            .block_on(run(
                Login::ActiveConsole,
                Some(power_rx),
                || {
                    set_status(&status, ServiceState::Running, 0)?;
                    let _ = std::fs::remove_file(service_error_log_path());
                    Ok(())
                },
                async {
                    stopped.changed().await.map_err(io::Error::other)?;
                    set_status(&status, ServiceState::StopPending, 0)
                },
            ))
    })();
    if let Err(error) = &result {
        log::error!("{SERVICE_NAME} stopped: {error}");
        let journal = Path::new(netd_netctl::JOURNAL_PATH);
        if crate::security::ensure_journal_directory(journal, true).is_ok() {
            let log_path = service_error_log_path();
            if std::fs::symlink_metadata(&log_path).is_ok_and(|m| m.file_type().is_file()) {
                let _ = std::fs::remove_file(&log_path);
            }
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&log_path)
            {
                let detail = crate::events::sanitize_log_message(&error.to_string());
                let _ = writeln!(file, "{detail}");
            }
        }
    }
    let exit_code = u32::from(result.is_err());
    set_status(&status, ServiceState::Stopped, exit_code)
}

fn set_status(handle: &ServiceStatusHandle, state: ServiceState, exit_code: u32) -> io::Result<()> {
    let pending = matches!(
        state,
        ServiceState::StartPending | ServiceState::StopPending
    );
    let controls_accepted = if state == ServiceState::Running {
        ServiceControlAccept::STOP
            | ServiceControlAccept::SHUTDOWN
            | ServiceControlAccept::PRESHUTDOWN
            | ServiceControlAccept::POWER_EVENT
    } else {
        ServiceControlAccept::empty()
    };
    handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted,
            exit_code: ServiceExitCode::Win32(exit_code),
            checkpoint: u32::from(pending),
            wait_hint: if pending { WAIT_HINT } else { Duration::ZERO },
            process_id: None,
        })
        .map_err(service_error)
}

fn service_error(error: windows_service::Error) -> io::Error {
    match error {
        windows_service::Error::Winapi(error) => error,
        error => io::Error::other(error),
    }
}
