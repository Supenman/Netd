use std::fs::OpenOptions;
use std::io;
use std::os::windows::{fs::OpenOptionsExt, io::IntoRawHandle};
use std::time::Duration;

use tokio::net::windows::named_pipe::NamedPipeClient;
use windows_sys::Win32::{
    Foundation::ERROR_PIPE_BUSY,
    Storage::FileSystem::{
        FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA,
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE,
    },
};

use crate::{Command, Request, Response, read_frame, write_frame};

// GENERIC_WRITE includes FILE_CREATE_PIPE_INSTANCE on named pipes.
pub const PIPE_CLIENT_ACCESS: u32 =
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

pub fn open_pipe(path: &str) -> io::Result<NamedPipeClient> {
    let file = OpenOptions::new()
        .access_mode(PIPE_CLIENT_ACCESS)
        .custom_flags(FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(path)?;
    // SAFETY: this is an owned client handle opened for overlapped I/O.
    unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }
}

pub async fn request(path: &str, request: &Request) -> io::Result<Response> {
    let budget = match request.command {
        Command::Start => Duration::from_secs(40),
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
