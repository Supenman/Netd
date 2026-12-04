use std::collections::{HashMap, VecDeque};
use std::sync::Mutex as StdMutex;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use netd_netctl::PacketDevice;
use netd_protocol::ConnectionEntry;
use netstack_smoltcp::{StackBuilder, TcpListener, TcpStream, UdpSocket, udp::UdpMsg};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket as TokioUdpSocket;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::socks5;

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

const MAX_TRACKED_CONNECTIONS: usize = 64;

#[derive(Default)]
pub struct ForwarderStats {
    active_sessions: AtomicUsize,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    next_conn_id: AtomicU64,
    connections: StdMutex<VecDeque<ConnectionEntry>>,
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

    pub fn connections(&self) -> Vec<ConnectionEntry> {
        self.connections
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn open_connection(&self, protocol: &str, destination: SocketAddr) -> u64 {
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1;
        if let Ok(mut q) = self.connections.lock() {
            if q.len() >= MAX_TRACKED_CONNECTIONS {
                q.pop_front();
            }
            q.push_back(ConnectionEntry {
                id,
                protocol: protocol.to_owned(),
                destination: destination.to_string(),
                active: true,
                tx_bytes: 0,
                rx_bytes: 0,
            });
        }
        id
    }

    fn record_conn_tx(&self, id: u64, bytes: u64) {
        self.record_tx(bytes);
        if let Ok(mut q) = self.connections.lock() {
            if let Some(entry) = q.iter_mut().rev().find(|e| e.id == id) {
                entry.tx_bytes = entry.tx_bytes.saturating_add(bytes);
            }
        }
    }

    fn record_conn_rx(&self, id: u64, bytes: u64) {
        self.record_rx(bytes);
        if let Ok(mut q) = self.connections.lock() {
            if let Some(entry) = q.iter_mut().rev().find(|e| e.id == id) {
                entry.rx_bytes = entry.rx_bytes.saturating_add(bytes);
            }
        }
    }

    fn close_connection(&self, id: u64) {
        if let Ok(mut q) = self.connections.lock() {
            if let Some(entry) = q.iter_mut().rev().find(|e| e.id == id) {
                entry.active = false;
            }
        }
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

    pub fn connections(&self) -> Vec<ConnectionEntry> {
        self.stats.connections()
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
    let (stack, runner, udp_socket, tcp_listener) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .mtu(usize::from(mtu))
        .build()?;
    let runner = runner.ok_or_else(|| io::Error::other("smoltcp runner unavailable"))?;
    let udp_socket = udp_socket.ok_or_else(|| io::Error::other("smoltcp UDP unavailable"))?;
    let tcp_listener =
        tcp_listener.ok_or_else(|| io::Error::other("smoltcp TCP listener unavailable"))?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let config = Arc::new(config.clone());
    let stats = Arc::new(ForwarderStats::default());
    let task = tokio::spawn(run_loop(
        device,
        mtu,
        stack,
        runner,
        tcp_listener,
        udp_socket,
        config,
        stats.clone(),
        shutdown_rx,
    ));
    Ok(ForwarderHandle {
        shutdown: shutdown_tx,
        stats,
        task: Some(task),
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_loop(
    device: PacketDevice,
    mtu: u16,
    stack: netstack_smoltcp::Stack,
    runner: netstack_smoltcp::Runner,
    mut tcp_listener: TcpListener,
    udp_socket: UdpSocket,
    config: Arc<ForwarderConfig>,
    stats: Arc<ForwarderStats>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let (mut dev_rx, mut dev_tx) = tokio::io::split(device);
    let (mut stack_sink, mut stack_stream) = stack.split();

    let mut runner_task = tokio::spawn(runner);
    let mut rx_bridge = tokio::spawn(async move {
        let mut buf = vec![0u8; usize::from(mtu).max(65535)];
        loop {
            let n = dev_rx.read(&mut buf).await?;
            if n == 0 {
                return Ok::<(), io::Error>(());
            }
            stack_sink.send(buf[..n].to_vec()).await?;
        }
    });
    let mut tx_bridge = tokio::spawn(async move {
        while let Some(pkt) = stack_stream.next().await {
            let pkt = pkt?;
            dev_tx.write_all(&pkt).await?;
        }
        Ok::<(), io::Error>(())
    });

    let udp_cfg = config.clone();
    let udp_stats = stats.clone();
    let udp_stop = shutdown.clone();
    let mut udp_task = tokio::spawn(run_udp_loop(udp_socket, udp_cfg, udp_stats, udp_stop));

    let mut sessions = JoinSet::new();
    let result = loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break Ok(());
                }
            }
            res = &mut rx_bridge => {
                break match res {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(error)) => Err(error),
                    Err(error) => Err(io::Error::other(format!("TUN RX bridge failed: {error}"))),
                };
            }
            res = &mut tx_bridge => {
                break match res {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(error)) => Err(error),
                    Err(error) => Err(io::Error::other(format!("TUN TX bridge failed: {error}"))),
                };
            }
            res = &mut runner_task => {
                break match res {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(error)) => Err(error),
                    Err(error) => Err(io::Error::other(format!("smoltcp runner failed: {error}"))),
                };
            }
            res = &mut udp_task => {
                break match res {
                    Ok(()) => Ok(()),
                    Err(error) => Err(io::Error::other(format!("UDP forwarder loop failed: {error}"))),
                };
            }
            Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
            accepted = tcp_listener.next() => {
                let Some((stream, _local_addr, remote_addr)) = accepted else {
                    break Ok(());
                };
                if sessions.len() >= MAX_SESSIONS {
                    log::warn!("dropping TCP session: active session limit ({MAX_SESSIONS}) reached");
                    continue;
                }
                let cfg = config.clone();
                let st = stats.clone();
                sessions.spawn(async move {
                    let _guard = SessionGuard::enter(st.clone());
                    if let Err(error) = handle_tcp(stream, remote_addr, cfg, st).await {
                        log::debug!("TCP session closed: {error}");
                    }
                });
            }
        }
    };

    rx_bridge.abort();
    tx_bridge.abort();
    runner_task.abort();
    udp_task.abort();
    sessions.abort_all();
    let _ = rx_bridge.await;
    let _ = tx_bridge.await;
    let _ = runner_task.await;
    let _ = udp_task.await;
    while sessions.join_next().await.is_some() {}
    result
}

struct ConnCloseGuard {
    stats: Arc<ForwarderStats>,
    conn_id: u64,
}

impl Drop for ConnCloseGuard {
    fn drop(&mut self) {
        self.stats.close_connection(self.conn_id);
    }
}

async fn handle_tcp(
    local: TcpStream,
    target: SocketAddr,
    config: Arc<ForwarderConfig>,
    stats: Arc<ForwarderStats>,
) -> io::Result<()> {
    let conn_id = stats.open_connection("tcp", target);
    let _conn_guard = ConnCloseGuard {
        stats: stats.clone(),
        conn_id,
    };
    let remote = tokio::time::timeout(
        CONNECT_TIMEOUT,
        socks5::connect(config.upstream, config.auth(), target),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 TCP connect timed out"))??;
    pump_bidirectional_tracked(local, remote, stats, Some(conn_id)).await
}

#[cfg(test)]
async fn pump_bidirectional<L, R>(local: L, remote: R, stats: Arc<ForwarderStats>) -> io::Result<()>
where
    L: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    pump_bidirectional_tracked(local, remote, stats, None).await
}

const HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(60);

async fn pump_bidirectional_tracked<L, R>(
    local: L,
    remote: R,
    stats: Arc<ForwarderStats>,
    conn_id: Option<u64>,
) -> io::Result<()>
where
    L: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut local_rx, mut local_tx) = tokio::io::split(local);
    let (mut remote_rx, mut remote_tx) = tokio::io::split(remote);

    let tx_stats = stats.clone();
    let client_to_remote = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = local_rx.read(&mut buf).await?;
            if n == 0 {
                let _ = tokio::time::timeout(Duration::from_secs(2), remote_tx.shutdown()).await;
                return Ok::<(), io::Error>(());
            }
            remote_tx.write_all(&buf[..n]).await?;
            match conn_id {
                Some(id) => tx_stats.record_conn_tx(id, n as u64),
                None => tx_stats.record_tx(n as u64),
            }
        }
    };

    let rx_stats = stats;
    let remote_to_client = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = remote_rx.read(&mut buf).await?;
            if n == 0 {
                let _ = tokio::time::timeout(Duration::from_secs(2), local_tx.shutdown()).await;
                return Ok::<(), io::Error>(());
            }
            local_tx.write_all(&buf[..n]).await?;
            match conn_id {
                Some(id) => rx_stats.record_conn_rx(id, n as u64),
                None => rx_stats.record_rx(n as u64),
            }
        }
    };

    tokio::pin!(client_to_remote);
    tokio::pin!(remote_to_client);

    tokio::select! {
        tx_res = &mut client_to_remote => {
            tx_res?;
            // Local side finished cleanly (half-close); allow remote a bounded window to finish.
            match tokio::time::timeout(HALF_CLOSE_TIMEOUT, &mut remote_to_client).await {
                Ok(rx_res) => rx_res,
                Err(_) => Ok(()),
            }
        }
        rx_res = &mut remote_to_client => {
            rx_res?;
            // Remote side finished cleanly (half-close); allow local a bounded window to finish.
            match tokio::time::timeout(HALF_CLOSE_TIMEOUT, &mut client_to_remote).await {
                Ok(tx_res) => tx_res,
                Err(_) => Ok(()),
            }
        }
    }
}

async fn run_udp_loop(
    udp_socket: UdpSocket,
    config: Arc<ForwarderConfig>,
    stats: Arc<ForwarderStats>,
    mut shutdown: watch::Receiver<bool>,
) {
    let (mut udp_rx, udp_tx) = udp_socket.split();
    let udp_tx = Arc::new(Mutex::new(udp_tx));
    let mut nat: HashMap<SocketAddr, mpsc::Sender<(SocketAddr, Vec<u8>)>> = HashMap::new();
    let mut tasks = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            item = udp_rx.next() => {
                let Some((payload, local_addr, remote_addr)) = item else {
                    break;
                };
                if remote_addr.port() == DNS_PORT {
                    if tasks.len() >= MAX_SESSIONS {
                        continue;
                    }
                    let cfg = config.clone();
                    let st = stats.clone();
                    let tx = udp_tx.clone();
                    tasks.spawn(async move {
                        let _guard = SessionGuard::enter(st.clone());
                        if let Err(error) = handle_dns_over_tcp(payload, local_addr, remote_addr, tx, cfg, st).await {
                            log::debug!("DNS-over-TCP closed: {error}");
                        }
                    });
                    continue;
                }

                nat.retain(|_, sender| !sender.is_closed());
                let payload = if let Some(sender) = nat.get(&local_addr) {
                    match sender.try_send((remote_addr, payload)) {
                        Ok(()) => continue,
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            // Backpressure: drop only this datagram and keep the live NAT association intact.
                            continue;
                        }
                        Err(mpsc::error::TrySendError::Closed((_, p))) => {
                            nat.remove(&local_addr);
                            p
                        }
                    }
                } else {
                    payload
                };
                if nat.len() >= MAX_SESSIONS / 2 || tasks.len() >= MAX_SESSIONS {
                    continue;
                }

                let (pkt_tx, pkt_rx) = mpsc::channel(256);
                let _ = pkt_tx.try_send((remote_addr, payload));
                nat.insert(local_addr, pkt_tx);

                let cfg = config.clone();
                let st = stats.clone();
                let tx = udp_tx.clone();
                let stop = shutdown.clone();
                tasks.spawn(async move {
                    let _guard = SessionGuard::enter(st.clone());
                    if let Err(error) = handle_udp_nat(local_addr, pkt_rx, tx, cfg, st, stop).await {
                        log::debug!("UDP NAT session closed: {error}");
                    }
                });
            }
        }
    }

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

async fn handle_udp_nat(
    local_addr: SocketAddr,
    mut pkt_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    udp_tx: Arc<Mutex<netstack_smoltcp::udp::WriteHalf>>,
    config: Arc<ForwarderConfig>,
    stats: Arc<ForwarderStats>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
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
    let socket = TokioUdpSocket::bind(bind_addr).await?;
    socket.connect(relay).await?;

    let mut remote_buf = vec![0u8; 65535];
    let mut control_buf = [0u8; 16];

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow_and_update() {
                    break;
                }
            }
            ctrl = control.read(&mut control_buf) => {
                match ctrl {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            next_pkt = tokio::time::timeout(UDP_TIMEOUT, pkt_rx.recv()) => {
                let Some((dst, payload)) = (match next_pkt {
                    Ok(Some(item)) => Some(item),
                    Ok(None) | Err(_) => None,
                }) else {
                    break;
                };
                let framed = socks5::encode_udp_datagram(dst, &payload);
                socket.send(&framed).await?;
                stats.record_tx(payload.len() as u64);
            }
            recv_res = socket.recv(&mut remote_buf) => {
                let n = match recv_res {
                    Ok(n) => n,
                    // Windows surfaces ICMP Port Unreachable on connected UDP sockets as WSAECONNRESET (10054).
                    Err(error) if error.raw_os_error() == Some(10054) => continue,
                    Err(error) => return Err(error),
                };
                if let Ok((src_addr, payload)) = socks5::decode_udp_datagram(&remote_buf[..n]) {
                    let msg: UdpMsg = (payload.to_vec(), src_addr, local_addr);
                    let mut sink = udp_tx.lock().await;
                    sink.send(msg).await?;
                    stats.record_rx(payload.len() as u64);
                }
            }
        }
    }
    Ok(())
}

async fn handle_dns_over_tcp(
    query: Vec<u8>,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    udp_tx: Arc<Mutex<netstack_smoltcp::udp::WriteHalf>>,
    config: Arc<ForwarderConfig>,
    stats: Arc<ForwarderStats>,
) -> io::Result<()> {
    if query.is_empty() || query.len() > u16::MAX as usize {
        return Ok(());
    }

    let dns_target = SocketAddr::new(config.dns_server, DNS_PORT);
    let mut remote = tokio::time::timeout(
        DNS_TIMEOUT,
        socks5::connect(config.upstream, config.auth(), dns_target),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS-over-TCP connect timed out"))??;

    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(&query);
    remote.write_all(&framed).await?;
    stats.record_tx(query.len() as u64);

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

    let mut sink = udp_tx.lock().await;
    sink.send((resp.clone(), remote_addr, local_addr)).await?;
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
