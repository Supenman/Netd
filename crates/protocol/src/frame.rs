use std::io::{self, ErrorKind};

use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// The wire format is a little-endian u32 byte count followed by UTF-8 JSON.
pub async fn read_frame<T: DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin),
) -> io::Result<T> {
    let size = stream.read_u32_le().await? as usize;
    if !(1..=MAX_FRAME_BYTES).contains(&size) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid IPC frame length",
        ));
    }
    let mut payload = vec![0; size];
    stream.read_exact(&mut payload).await?;
    serde_json::from_slice(&payload).map_err(|error| io::Error::new(ErrorKind::InvalidData, error))
}

pub async fn write_frame<T: Serialize>(
    stream: &mut (impl AsyncWrite + Unpin),
    value: &T,
) -> io::Result<()> {
    let payload = serde_json::to_vec(value).map_err(io::Error::other)?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "IPC frame is too large",
        ));
    }
    stream.write_u32_le(payload.len() as u32).await?;
    stream.write_all(&payload).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Command, Request};

    #[tokio::test]
    async fn framing_round_trips_a_request() {
        let (mut writer, mut reader) = tokio::io::duplex(128);
        let request = Request {
            command: Command::Status,
        };
        write_frame(&mut writer, &request).await.unwrap();
        assert_eq!(read_frame::<Request>(&mut reader).await.unwrap(), request);
    }

    #[tokio::test]
    async fn framing_supports_large_apply_config_and_logs_payloads() {
        let (mut writer, mut reader) = tokio::io::duplex(128 * 1024);
        let large_json = format!("{{\"pad\":\"{}\"}}", "x".repeat(64 * 1024));
        let request = Request {
            command: Command::ApplyConfig {
                netd_toml: "upstream = \"127.0.0.1:10808\"\ndns_server = \"1.1.1.1\"\n".to_owned(),
                xray_json: Some(large_json),
                restart_if_active: true,
            },
        };
        write_frame(&mut writer, &request).await.unwrap();
        assert_eq!(read_frame::<Request>(&mut reader).await.unwrap(), request);
    }

    #[tokio::test]
    async fn oversized_frame_is_rejected_before_reading_the_body() {
        let (mut writer, mut reader) = tokio::io::duplex(8);
        writer.write_u32_le(u32::MAX).await.unwrap();
        let error = read_frame::<Request>(&mut reader).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn framing_supports_1024_populated_connections_snapshot() {
        use crate::{ConnectionEntry, Response};

        let entries: Vec<ConnectionEntry> = (1..=1024u64)
            .map(|id| ConnectionEntry {
                id,
                protocol: if id % 2 == 0 { "tcp".to_owned() } else { "udp".to_owned() },
                destination: format!("198.51.100.{}:443", (id % 250) + 1),
                active: id > 128,
                tx_bytes: id * 1024,
                rx_bytes: id * 4096,
                process_name: Some("chrome.exe".to_owned()),
                host: Some(format!("svc-{id}.example.com")),
                route: Some("proxy".to_owned()),
                rule: Some("MATCH -> proxy".to_owned()),
            })
            .collect();
        let expected = Response::Connections { connections: entries };

        let (mut writer, mut reader) = tokio::io::duplex(64 * 1024);
        let writer_task = tokio::spawn(async move {
            write_frame(&mut writer, &expected).await.unwrap();
            expected
        });
        let decoded: Response = read_frame(&mut reader).await.unwrap();
        let expected = writer_task.await.unwrap();
        assert_eq!(decoded, expected);
    }
}
