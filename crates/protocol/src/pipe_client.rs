use std::fs::OpenOptions;
use std::io::{self, ErrorKind};
use std::os::windows::{
    fs::OpenOptionsExt,
    io::{AsRawHandle, IntoRawHandle},
};
use std::ptr::null_mut;
use std::time::Duration;

use tokio::net::windows::named_pipe::NamedPipeClient;
use windows_sys::Win32::{
    Foundation::{ERROR_PIPE_BUSY, LocalFree},
    Security::{
        Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT},
        IsWellKnownSid, OWNER_SECURITY_INFORMATION, WinBuiltinAdministratorsSid,
        WinLocalSystemSid,
    },
    Storage::FileSystem::{
        FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, READ_CONTROL,
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE,
    },
};

use crate::{Command, PIPE_PATH, Request, Response, read_frame, write_frame};

// GENERIC_WRITE includes FILE_CREATE_PIPE_INSTANCE on named pipes.
pub const PIPE_CLIENT_ACCESS: u32 =
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;

struct LocalFreeGuard(*mut core::ffi::c_void);

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: descriptor was allocated by GetSecurityInfo.
            unsafe { LocalFree(self.0) };
        }
    }
}

fn verify_privileged_pipe_owner(handle: *mut core::ffi::c_void) -> io::Result<()> {
    let mut owner_sid = null_mut();
    let mut security_descriptor = null_mut();
    // SAFETY: GetSecurityInfo writes an allocated descriptor and a pointer into it.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut security_descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _sd_guard = LocalFreeGuard(security_descriptor);
    let trusted = !owner_sid.is_null()
        && unsafe {
            IsWellKnownSid(owner_sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(owner_sid, WinBuiltinAdministratorsSid) != 0
        };
    if !trusted {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "Netd IPC pipe is not owned by SYSTEM or Administrators",
        ));
    }
    Ok(())
}

pub fn open_pipe(path: &str) -> io::Result<NamedPipeClient> {
    let file = OpenOptions::new()
        .access_mode(PIPE_CLIENT_ACCESS)
        .custom_flags(FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(path)?;
    if path.eq_ignore_ascii_case(PIPE_PATH) {
        verify_privileged_pipe_owner(file.as_raw_handle())?;
    }
    // SAFETY: this is an owned client handle opened for overlapped I/O.
    unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }
}

pub async fn request(path: &str, request: &Request) -> io::Result<Response> {
    let budget = match request.command {
        Command::Start
        | Command::ApplyConfig {
            restart_if_active: true,
            ..
        } => Duration::from_secs(40),
        _ => Duration::from_secs(10),
    };
    tokio::time::timeout(budget, async {
        let mut pipe = loop {
            match open_pipe(path) {
                Ok(pipe) => break pipe,
                Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(error) => return Err(error),
            }
        };
        write_frame(&mut pipe, request).await?;
        read_frame(&mut pipe).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Netd IPC request timed out"))?
}
