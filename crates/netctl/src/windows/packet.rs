use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::thread::{self, JoinHandle};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;

pub struct PacketDevice {
    session: Arc<wintun::Session>,
    received: mpsc::Receiver<io::Result<wintun::Packet>>,
    reader: Option<JoinHandle<()>>,
    released: Option<oneshot::Sender<()>>,
    shutdown_signaled: bool,
}

impl PacketDevice {
    pub(super) fn new(session: Arc<wintun::Session>) -> io::Result<(Self, oneshot::Receiver<()>)> {
        let (packets, received) = mpsc::channel(512);
        let read_session = session.clone();
        let reader = thread::Builder::new()
            .name("netd-wintun-rx".to_owned())
            .spawn(move || {
                loop {
                    let packet = read_session.receive_blocking().map_err(io::Error::from);
                    let failed = packet.is_err();
                    if packets.blocking_send(packet).is_err() || failed {
                        break;
                    }
                }
            })?;
        let (released, wait_for_release) = oneshot::channel();
        Ok((
            Self {
                session,
                received,
                reader: Some(reader),
                released: Some(released),
                shutdown_signaled: false,
            },
            wait_for_release,
        ))
    }
}

impl AsyncRead for PacketDevice {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let Some(packet) = ready!(self.received.poll_recv(cx)) else {
            return Poll::Ready(Err(io::Error::other("Wintun reader exited")));
        };
        let packet = packet?;
        if packet.bytes().len() > buffer.remaining() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Wintun packet exceeds read buffer",
            )));
        }
        buffer.put_slice(packet.bytes());
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for PacketDevice {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let length = u16::try_from(bytes.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "oversized Wintun packet"))?;
        match self.session.allocate_send_packet(length) {
            Ok(mut packet) => {
                packet.bytes_mut().copy_from_slice(bytes);
                self.session.send_packet(packet);
                Poll::Ready(Ok(bytes.len()))
            }
            Err(wintun::Error::Io(error))
                if error.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) =>
            {
                // The ring is saturated. Drop the datagram as an IP-layer loss.
                Poll::Ready(Ok(bytes.len()))
            }
            Err(error) => Poll::Ready(Err(error.into())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_signaled {
            return Poll::Ready(Ok(()));
        }
        let result = self.session.shutdown().map_err(io::Error::from);
        if result.is_ok() {
            self.shutdown_signaled = true;
        }
        Poll::Ready(result)
    }
}

impl Drop for PacketDevice {
    fn drop(&mut self) {
        self.received.close();
        let mut shutdown_ok = self.shutdown_signaled;
        if !self.shutdown_signaled {
            match self.session.shutdown() {
                Ok(()) => {
                    self.shutdown_signaled = true;
                    shutdown_ok = true;
                }
                Err(error) => {
                    log::warn!("could not signal Wintun shutdown: {error}");
                }
            }
        }
        if shutdown_ok {
            if let Some(reader) = self.reader.take() {
                let _ = reader.join();
            }
        }
        if let Some(released) = self.released.take() {
            let _ = released.send(());
        }
    }
}
