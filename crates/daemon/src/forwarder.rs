use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use ipstack::{IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, IpStackUdpStream, TcpConfig};
use netd_netctl::PacketDevice;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

use crate::socks5;

const TCP_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_TIMEOUT: Duration = Duration::from_secs(30);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SESSIONS: usize = 1024;
const DNS_PORT: u16 = 53;

#[derive(Clone)]
pub struct ForwarderConfig {
    pub upstream: SocketAddr,
    pub dns_server: IpAddr,
    pub credentials: Option<(String, String)>,
}

impl ForwarderConfig {
    fn auth(&self) -> Option<(&str, &str)> {
        self.credentials
            .as_ref()
            .map(|(user, pass)| (user.as_str(), pass.as_str()))
    }
}

#[derive(Default)]
pub struct ForwarderStats {
    active_sessions: AtomicUsize,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TrafficSnapshot {
    pub active_sessions: usize,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

impl ForwarderStats {
    pub fn snapshot(&self) -> TrafficSnapshot {
        TrafficSnapshot {
            active_sessions: self.active_sessions.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
        }
    }

    fn record_tx(&self, bytes: u64) {
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    fn record_rx(&self, bytes: u64) {
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }
}

struct SessionGuard(Arc<ForwarderStats>);

impl SessionGuard {
    fn enter(stats: Arc<ForwarderStats>) -> Self {
        stats.active_sessions.fetch_add(1, Ordering::Relaxed);
        Self(stats)
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0.active_sessions.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct ForwarderHandle {
    shutdown: watch::Sender<bool>,
    stats: Arc<ForwarderStats>,
    task: Option<JoinHandle<io::Result<()>>>,
}

impl ForwarderHandle {
    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub fn traffic(&self) -> TrafficSnapshot {
        self.stats.snapshot()
    }

    pub async fn stop(&mut self) {
        let _ = self.shutdown.send(true);
        let Some(mut task) = self.task.take() else {
            return;
        };
        match tokio::time::timeout(Duration::from_secs(3), &mut task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(error))) => log::warn!("TUN forwarder stopped with an error: {error}"),
            Ok(Err(error)) => log::warn!("TUN forwarder task failed: {error}"),
            Err(_) => {
                task.abort();
                let _ = task.await;
                log::warn!("TUN forwarder exceeded its shutdown budget");
            }
        }
    }
}

impl Drop for ForwarderHandle {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub fn start_forwarder(
    device: PacketDevice,
    mtu: u16,
    config: &ForwarderConfig,
) -> io::Result<ForwarderHandle> {
    let mut stack_cfg = IpStackConfig::default();
    stack_cfg
        .mtu(mtu)
        .map_err(|error| io::Error::other(format!("configure ipstack MTU: {error}")))?;
    let mut tcp_cfg = TcpConfig::default();
    tcp_cfg.timeout = TCP_TIMEOUT;
    stack_cfg.with_tcp_config(tcp_cfg);
    stack_cfg.udp_timeout(UDP_TIMEOUT);

    let stack = IpStack::new(stack_cfg, device);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let config = Arc::new(config.clone());
    let stats = Arc::new(ForwarderStats::default());
    let task = tokio::spawn(run_loop(stack, config, stats.clone(), shutdown_rx));
    Ok(ForwarderHandle {
        shutdown: shutdown_tx,
        stats,
        task: Some(task),
    })
}

async fn run_loop(
    mut stack: IpStack,
    config: Arc<ForwarderConfig>,
    stats: Arc<ForwarderStats>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut sessions = JoinSet::new();
    let result = loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break Ok(());
                }
            }
            Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
            stream = stack.accept() => {
                let stream = match stream {
                    Ok(stream) => stream,
                    Err(error) => break Err(io::Error::other(format!("ipstack accept failed: {error}"))),
                };
                if sessions.len() >= MAX_SESSIONS {
                    log::warn!("dropping TUN session: active session limit ({MAX_SESSIONS}) reached");
                    continue;
                }
                let cfg = config.clone();
                let st = stats.clone();
                let stop = shutdown.clone();
                match stream {
                    IpStackStream::Tcp(tcp) => {
                        sessions.spawn(async move {
                            let _guard = SessionGuard::enter(st.clone());
                            if let Err(error) = handle_tcp(tcp, cfg, st).await {
                                log::debug!("TCP session closed: {error}");
                            }
                        });
                    }
                    IpStackStream::Udp(udp) => {
                        sessions.spawn(async move {
                            let _guard = SessionGuard::enter(st.clone());
                            if let Err(error) = handle_udp(udp, cfg, st, stop).await {
                                log::debug!("UDP session closed: {error}");
                            }
                        });
                    }
                    IpStackStream::UnknownTransport(_) | IpStackStream::UnknownNetwork(_) => {}
                }
            }
        }
    };
    sessions.abort_all();
    while sessions.join_next().await.is_some() {}
    drop(stack);
    result
}

async fn handle_tcp(
    local: IpStackTcpStream,
    config: Arc<ForwarderConfig>,
    stats: Arc<ForwarderStats>,
) -> io::Result<()> {
    let target = local.peer_addr();
    let remote = tokio::time::timeout(
        CONNECT_TIMEOUT,
        socks5::connect(config.upstream, config.auth(), target),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 TCP connect timed out"))??;
    pump_bidirectional(local, remote, stats).await
}

async fn pump_bidirectional<L, R>(local: L, remote: R, stats: Arc<ForwarderStats>) -> io::Result<()>
where
    L: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut local_rx, mut local_tx) = tokio::io::split(local);
    let (mut remote_rx, mut remote_tx) = tokio::io::split(remote);

    let tx_stats = stats.clone();
    let client_to_remote = async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = local_rx.read(&mut buf).await?;
            if n == 0 {
                let _ = remote_tx.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            remote_tx.write_all(&buf[..n]).await?;
            tx_stats.record_tx(n as u64);
        }
    };

    let rx_stats = stats;
    let remote_to_client = async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = remote_rx.read(&mut buf).await?;
            if n == 0 {
                let _ = tokio::time::timeout(Duration::from_millis(500), local_tx.shutdown()).await;
                return Ok::<(), io::Error>(());
            }
            local_tx.write_all(&buf[..n]).await?;
            rx_stats.record_rx(n as u64);
        }
    };

    let (tx_res, rx_res) = tokio::join!(client_to_remote, remote_to_client);
    tx_res.or(rx_res)
}

async fn handle_udp(
    mut local: IpStackUdpStream,
    config: Arc<ForwarderConfig>,
    stats: Arc<ForwarderStats>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let target = local.peer_addr();
    if target.port() == DNS_PORT {
        return handle_dns_over_tcp(local, config, stats).await;
    }

    let (mut control, relay) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        socks5::udp_associate(config.upstream, config.auth()),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 UDP associate timed out"))??;

    let bind_addr = if relay.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    socket.connect(relay).await?;

    let mut local_buf = vec![0u8; 65535];
    let mut remote_buf = vec![0u8; 65535];
    let mut control_buf = [0u8; 16];

    loop {
        tokio::select! {
            _ = shutdown.changed(), if *shutdown.borrow() => break,
            ctrl = control.read(&mut control_buf) => {
                match ctrl {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            read_res = tokio::time::timeout(UDP_TIMEOUT, local.read(&mut local_buf)) => {
                let n = match read_res {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => n,
                    Ok(Err(error)) => return Err(error),
                };
                let packet = socks5::encode_udp_datagram(target, &local_buf[..n]);
                socket.send(&packet).await?;
                stats.record_tx(n as u64);
            }
            recv_res = socket.recv(&mut remote_buf) => {
                let n = recv_res?;
                if let Ok((_, payload)) = socks5::decode_udp_datagram(&remote_buf[..n]) {
                    local.write_all(payload).await?;
                    stats.record_rx(payload.len() as u64);
                }
            }
        }
    }
    Ok(())
}

async fn handle_dns_over_tcp(
    mut local: IpStackUdpStream,
    config: Arc<ForwarderConfig>,
    stats: Arc<ForwarderStats>,
) -> io::Result<()> {
    let mut query_buf = vec![0u8; 4096];
    let n = tokio::time::timeout(DNS_TIMEOUT, local.read(&mut query_buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS query read timed out"))??;
    if n == 0 || n > u16::MAX as usize {
        return Ok(());
    }

    let dns_target = SocketAddr::new(config.dns_server, DNS_PORT);
    let mut remote = tokio::time::timeout(
        DNS_TIMEOUT,
        socks5::connect(config.upstream, config.auth(), dns_target),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS-over-TCP connect timed out"))??;

    let mut framed = Vec::with_capacity(2 + n);
    framed.extend_from_slice(&(n as u16).to_be_bytes());
    framed.extend_from_slice(&query_buf[..n]);
    remote.write_all(&framed).await?;
    stats.record_tx(n as u64);

    let mut len_buf = [0u8; 2];
    tokio::time::timeout(DNS_TIMEOUT, remote.read_exact(&mut len_buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS-over-TCP reply timed out"))??;
    let resp_len = usize::from(u16::from_be_bytes(len_buf));
    if resp_len == 0 || resp_len > 65535 {
        return Ok(());
    }
    let mut resp = vec![0u8; resp_len];
    tokio::time::timeout(DNS_TIMEOUT, remote.read_exact(&mut resp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS-over-TCP body timed out"))??;
    local.write_all(&resp).await?;
    stats.record_rx(resp.len() as u64);
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bidirectional_pump_records_live_tx_and_rx_across_half_close() {
        let (mut client, local_end) = tokio::io::duplex(4096);
        let (remote_end, mut server) = tokio::io::duplex(4096);
        let stats = Arc::new(ForwarderStats::default());

        let pump = tokio::spawn(pump_bidirectional(local_end, remote_end, stats.clone()));
        let echo_server = tokio::spawn(async move {
            let mut req = Vec::new();
            server.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"hello-half-close");
            server.write_all(&req).await.unwrap();
            server.shutdown().await.unwrap();
        });

        client.write_all(b"hello-half-close").await.unwrap();
        client.shutdown().await.unwrap();

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"hello-half-close");

        echo_server.await.unwrap();
        pump.await.unwrap().unwrap();

        let snap = stats.snapshot();
        assert_eq!(snap.tx_bytes, 16);
        assert_eq!(snap.rx_bytes, 16);
    }
}
