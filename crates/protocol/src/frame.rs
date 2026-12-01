use std::io::{self, ErrorKind};

use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_FRAME_BYTES: usize = 4096;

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
    stream.write_all(&payload).await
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
    async fn oversized_frame_is_rejected_before_reading_the_body() {
        let (mut writer, mut reader) = tokio::io::duplex(8);
        writer.write_u32_le(u32::MAX).await.unwrap();
        let error = read_frame::<Request>(&mut reader).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }
}
