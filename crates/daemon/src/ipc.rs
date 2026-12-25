use std::future::Future;
use std::io;
use std::time::Duration;

use netd_protocol::{PIPE_CLIENT_ACCESS, Request, Response, read_frame, write_frame};
use tokio::io::AsyncReadExt;
use tokio::sync::watch;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::ERROR_PIPE_NOT_CONNECTED;

use crate::control::{Control, PowerSignal};
use crate::security::{SecurityDescriptor, active_console_user_sid, process_user_sid};

#[derive(Clone, Copy)]
pub enum Login {
    Process,
    ActiveConsole,
}

impl Login {
    fn sid(self) -> io::Result<Option<String>> {
        match self {
            Self::Process => process_user_sid().map(Some),
            Self::ActiveConsole => active_console_user_sid(),
        }
    }
}

pub async fn serve(
    path: &str,
    control: &mut Control,
    login: Login,
    mut power_signal: Option<watch::Receiver<PowerSignal>>,
    ready: impl FnOnce() -> io::Result<()>,
    shutdown: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    let mut sid = match login.sid() {
        Ok(s) => s,
        Err(err) if matches!(login, Login::ActiveConsole) => {
            log::warn!("initial console SID lookup failed (will retry): {err}");
            None
        }
        Err(err) => return Err(err),
    };
    let mut pipe = create_pipe(path, sid.as_deref()).map_err(|error| {
        io::Error::new(error.kind(), format!("create Netd control pipe: {error}"))
    })?;
    ready()?;
    tokio::pin!(shutdown);

    let mut refresh = tokio::time::interval(Duration::from_secs(1));
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut network = tokio::time::interval(Duration::from_millis(200));
    network.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            result = &mut shutdown => return result,
            _ = refresh.tick(), if matches!(login, Login::ActiveConsole) => {
                match login.sid() {
                    Ok(updated) if updated != sid => {
                        match pipe_descriptor(updated.as_deref())
                            .and_then(|d| d.set_pipe_dacl(&pipe))
                        {
                            Ok(()) => {
                                if let Err(err) = disconnect(&pipe) {
                                    log::warn!("named pipe disconnect during SID refresh failed: {err}");
                                }
                                sid = updated;
                            }
                            Err(err) => {
                                log::warn!("failed to refresh named pipe DACL: {err}");
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        log::debug!("transient console SID refresh error: {err}");
                    }
                }
            }
            Ok(signal) = async {
                match &mut power_signal {
                    Some(rx) => rx.changed().await.map(|()| *rx.borrow_and_update()).map_err(|_| ()),
                    None => std::future::pending().await,
                }
            } => control.handle_power_signal(signal),
            _ = network.tick(), if control.needs_maintenance() => control.maintain().await,
            result = pipe.connect() => {
                match result {
                    Ok(()) => {
                        // Finish a bounded command before processing service shutdown.
                        let _ = serve_client(&mut pipe, control, login, sid.as_deref()).await;
                    }
                    Err(err) => {
                        log::warn!("transient IPC pipe connect error (service stays online): {err}");
                    }
                }
                if let Err(err) = disconnect(&pipe) {
                    log::warn!("transient IPC pipe disconnect error: {err}");
                }
            }
        }
    }
}

fn pipe_descriptor(sid: Option<&str>) -> io::Result<SecurityDescriptor> {
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    if let Some(sid) = sid {
        sddl.push_str(&format!("(A;;0x{PIPE_CLIENT_ACCESS:x};;;{sid})"));
    }
    SecurityDescriptor::parse(&sddl)
}

fn create_pipe(path: &str, sid: Option<&str>) -> io::Result<NamedPipeServer> {
    let descriptor = pipe_descriptor(sid)?;
    let mut attributes = descriptor.attributes();
    // SAFETY: the attributes borrow a live descriptor and are used only by
    // the synchronous CreateNamedPipeW call.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(true)
            .max_instances(1)
            .reject_remote_clients(true)
            .write_dac(true)
            .create_with_security_attributes_raw(path, std::ptr::from_mut(&mut attributes).cast())
    }
}

fn disconnect(pipe: &NamedPipeServer) -> io::Result<()> {
    match pipe.disconnect() {
        Err(error) if error.raw_os_error() == Some(ERROR_PIPE_NOT_CONNECTED as i32) => Ok(()),
        result => result,
    }
}

async fn serve_client(
    pipe: &mut NamedPipeServer,
    control: &mut Control,
    login: Login,
    sid: Option<&str>,
) -> io::Result<()> {
    let request = tokio::time::timeout(Duration::from_secs(2), read_frame::<Request>(pipe))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC request read timed out"))?;
    // Reject a connection accepted under the previous user's ACL.
    if matches!(login, Login::ActiveConsole) && login.sid()?.as_deref() != sid {
        return Ok(());
    }
    let response = match request {
        Ok(request) => control.handle(request).await,
        Err(error) if error.kind() == io::ErrorKind::InvalidData => Response::Error {
            message: "invalid IPC request".to_owned(),
        },
        Err(error) => return Err(error),
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        write_frame(pipe, &response).await?;
        // DisconnectNamedPipe discards unread bytes. Let the client close first.
        let _ = pipe.read_u8().await;
        Ok(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC response timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use netd_netctl::Journal;
    use netd_protocol::{Command, Phase, open_pipe, request};
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn current_user_can_send_all_commands_over_the_named_pipe() {
        let directory = tempfile::tempdir().unwrap();
        let journal_path = directory.path().join("journal.json");
        Journal::open(&journal_path).unwrap().begin().unwrap();
        let mut control = Control::open(&journal_path).await.unwrap();
        assert!(!journal_path.exists());

        let path = format!(r"\\.\pipe\netd-test-{}-commands", std::process::id());
        let (ready, wait_for_ready) = oneshot::channel();
        let (stop, wait_for_stop) = oneshot::channel();
        let server_path = path.clone();
        let server = tokio::spawn(async move {
            serve(
                &server_path,
                &mut control,
                Login::Process,
                None,
                || {
                    ready
                        .send(())
                        .map_err(|_| io::Error::other("test dropped ready signal"))
                },
                async { wait_for_stop.await.map_err(io::Error::other) },
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(5), wait_for_ready)
            .await
            .unwrap()
            .unwrap();

        for command in [
            Command::Status,
            Command::Start,
            Command::Stop,
            Command::Recover,
            Command::Diagnostics,
            Command::Status,
        ] {
            let response = request(&path, &Request { command: command.clone() }).await.unwrap();
            match command {
                Command::Start => assert!(
                    matches!(response, Response::Error { message } if message.contains("read Netd configuration"))
                ),
                Command::Diagnostics => assert!(matches!(
                    response,
                    Response::Diagnostics { diagnostics }
                        if diagnostics.phase == Phase::Idle
                            && diagnostics.uptime_secs == 0
                            && diagnostics.bypass_routes == 0
                            && diagnostics.pending_journal_changes == 0
                            && diagnostics.last_error.is_none()
                )),
                _ => assert_eq!(response, Response::Ok { phase: Phase::Idle }),
            }
        }
        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
        assert!(open_pipe(&path).is_err());
        assert!(!journal_path.exists());
    }

    #[tokio::test]
    async fn acl_can_change_without_releasing_the_pipe_name() {
        let path = format!(r"\\.\pipe\netd-test-{}-acl", std::process::id());
        let sid = process_user_sid().unwrap();
        let pipe = create_pipe(&path, Some(&sid)).unwrap();
        assert!(create_pipe(&path, Some(&sid)).is_err());
        pipe_descriptor(None).unwrap().set_pipe_dacl(&pipe).unwrap();
        disconnect(&pipe).unwrap();
        pipe_descriptor(Some(&sid))
            .unwrap()
            .set_pipe_dacl(&pipe)
            .unwrap();

        // A disconnected instance only accepts clients again after ConnectNamedPipe.
        let (connected, client) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(pipe.connect(), async { open_pipe(&path) })
        })
        .await
        .unwrap();
        connected.unwrap();
        let client = client.unwrap();
        drop(client);
        disconnect(&pipe).unwrap();
    }
}
