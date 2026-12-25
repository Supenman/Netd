use std::collections::{HashMap, VecDeque};
use std::sync::Mutex as StdMutex;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use netd_netctl::PacketDevice;
use netd_protocol::ConnectionEntry;
use netstack_smoltcp::{StackBuilder, TcpListener, TcpStream, UdpSocket, udp::UdpMsg};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket as TokioUdpSocket;
use tokio::sync::{Mutex, Notify, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::fakeip::{self, FakeIpPool};
use crate::socks5;

const UDP_TIMEOUT: Duration = Duration::from_secs(30);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_PROXY_TIMEOUT: Duration = Duration::from_secs(4);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_MAX_SESSIONS: usize = 2048;
const DNS_PORT: u16 = 53;
const TUN_GATEWAY_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const TUN_GATEWAY_V6: Ipv6Addr = Ipv6Addr::new(0xfd4e, 0x6574, 0x6400, 0, 0, 0, 0, 1);
const IP_PROTO_ICMPV4: u8 = 1;
const IP_PROTO_ICMPV6: u8 = 58;
const ICMPV4_TYPE_ECHO_REPLY: u8 = 0;
const ICMPV4_TYPE_ECHO_REQUEST: u8 = 8;
const ICMPV4_TYPE_TIME_EXCEEDED: u8 = 11;
const ICMPV6_TYPE_TIME_EXCEEDED: u8 = 3;
const ICMPV6_TYPE_ECHO_REQUEST: u8 = 128;
const ICMPV6_TYPE_ECHO_REPLY: u8 = 129;

#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppRoute {
    pub port: u16,
    pub name: String,
    pub apps: Vec<String>,
}

impl AppRoute {
    fn matches(&self, process: &netd_netctl::ProcessInfo) -> bool {
        let path = process.path.replace('/', "\\").to_lowercase();
        let name = process.name.to_lowercase();
        self.apps.iter().any(|app| {
            let selector = app.trim().replace('/', "\\").to_lowercase();
            if selector.contains('\\') {
                selector == path
            } else {
                selector == name
            }
        })
    }
}

#[derive(Clone)]
pub struct ForwarderConfig {
    pub upstream: SocketAddr,
    pub dns_server: IpAddr,
    pub credentials: Option<(String, String)>,
    pub bypass_apps: Vec<String>,
    pub app_routes: Vec<AppRoute>,
    pub underlay_if_index: Option<u32>,
    /// Loopback DNS inbound exposed by the sidecar core (split DNS / DoH / cache).
    /// `A`/`AAAA` queries go here first; others (and failures) use DNS-over-TCP via SOCKS5.
    pub dns_proxy: Option<SocketAddr>,
    /// FakeIP pool (TUN-only). `None` disables FakeIP.
    pub fake_ip: Option<Arc<FakeIpPool>>,
    pub max_sessions: usize,
}

impl ForwarderConfig {
    pub fn effective_max_sessions(&self) -> usize {
        if self.max_sessions == 0 {
            DEFAULT_MAX_SESSIONS
        } else {
            self.max_sessions
        }
    }

    fn auth(&self) -> Option<(&str, &str)> {
        self.credentials
            .as_ref()
            .map(|(user, pass)| (user.as_str(), pass.as_str()))
    }

    fn is_bypass_app(&self, path: &str) -> bool {
        let norm = path.trim().replace('/', "\\");
        let basename = norm.rsplit('\\').next().unwrap_or(&norm);
        self.bypass_apps.iter().any(|entry| {
            let e = entry.trim().replace('/', "\\");
            if e.is_empty() {
                return false;
            }
            if e.contains('\\') {
                e.eq_ignore_ascii_case(&norm)
            } else {
                e.eq_ignore_ascii_case(basename)
            }
        })
    }

    fn proxy_for(&self, owner: Option<&netd_netctl::ProcessInfo>) -> (SocketAddr, Option<(&str, &str)>, Option<&AppRoute>) {
        if let Some(route) = owner.and_then(|owner| self.app_routes.iter().find(|route| route.matches(owner))) {
            (SocketAddr::from((Ipv4Addr::LOCALHOST, route.port)), None, Some(route))
        } else {
            (self.upstream, self.auth(), None)
        }
    }

    /// `Some(Some(host))` for a mapped FakeIP, `Some(None)` for a stale FakeIP
    /// (pool reset / evicted), `None` for a real address.
    fn fake_host(&self, ip: IpAddr) -> Option<Option<String>> {
        let pool = self.fake_ip.as_ref()?;
        if !fakeip::is_fake_ip(ip) {
            return None;
        }
        Some(pool.lookup(ip))
    }
}

const MAX_CLOSED_HISTORY: usize = 256;
const MAX_REPORTED_CONNECTIONS: usize = 1024;
const UDP_NAT_CHANNEL_CAPACITY: usize = 64;
const UDP_RECV_BUF_SIZE: usize = 8192;
const UDP_NAT_SWEEP_INTERVAL: Duration = Duration::from_secs(10);
const UDP_NAT_EVICT_IDLE_AGE: Duration = Duration::from_secs(5);
const MAX_REAL_TO_FAKE_PER_SESSION: usize = 256;

pub(crate) struct TrackedConnection {
    id: u64,
    protocol: String,
    destination: String,
    process_name: Option<String>,
    route: Option<String>,
    host: StdMutex<Option<String>>,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    active: AtomicBool,
}

impl TrackedConnection {
    fn set_host_if_empty(&self, host: String) {
        if let Ok(mut guard) = self.host.lock()
            && guard.is_none()
        {
            *guard = Some(host);
        }
    }

    fn record_tx(&self, stats: &ForwarderStats, bytes: u64) {
        stats.record_tx(bytes);
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    fn record_rx(&self, stats: &ForwarderStats, bytes: u64) {
        stats.record_rx(bytes);
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    fn snapshot(&self, active: bool) -> ConnectionEntry {
        let host = self.host.lock().ok().and_then(|g| g.clone());
        ConnectionEntry {
            id: self.id,
            protocol: self.protocol.clone(),
            destination: self.destination.clone(),
            active,
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            process_name: self.process_name.clone(),
            host,
            route: self.route.clone(),
            rule: None,
        }
    }
}

#[derive(Default)]
pub struct ForwarderStats {
    active_sessions: AtomicUsize,
    max_sessions: AtomicUsize,
    dropped_sessions: AtomicU64,
    warned_saturation: AtomicBool,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    next_conn_id: AtomicU64,
    active_connections: StdMutex<HashMap<u64, Arc<TrackedConnection>>>,
    closed_connections: StdMutex<VecDeque<ConnectionEntry>>,
    kill_switches: StdMutex<HashMap<u64, Arc<Notify>>>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TrafficSnapshot {
    pub active_sessions: usize,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub max_sessions: usize,
    pub dropped_sessions: u64,
}

impl ForwarderStats {
    pub fn with_max_sessions(max_sessions: usize) -> Self {
        Self {
            max_sessions: AtomicUsize::new(max_sessions),
            ..Self::default()
        }
    }

    pub fn snapshot(&self) -> TrafficSnapshot {
        TrafficSnapshot {
            active_sessions: self.active_sessions.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            max_sessions: self.max_sessions.load(Ordering::Relaxed),
            dropped_sessions: self.dropped_sessions.load(Ordering::Relaxed),
        }
    }

    fn record_dropped(&self) {
        self.dropped_sessions.fetch_add(1, Ordering::Relaxed);
    }

    fn record_tx(&self, bytes: u64) {
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    fn record_rx(&self, bytes: u64) {
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn connections(&self) -> Vec<ConnectionEntry> {
        let mut active_list: Vec<ConnectionEntry> = self
            .active_connections
            .lock()
            .map(|map| {
                map.values()
                    .map(|conn| conn.snapshot(conn.active.load(Ordering::Relaxed)))
                    .collect()
            })
            .unwrap_or_default();
        active_list.sort_by_key(|entry| entry.id);
        if active_list.len() > MAX_REPORTED_CONNECTIONS {
            let drop_count = active_list.len() - MAX_REPORTED_CONNECTIONS;
            active_list.drain(..drop_count);
            return active_list;
        }
        let closed_budget = MAX_REPORTED_CONNECTIONS - active_list.len();
        let closed_tail: Vec<ConnectionEntry> = if closed_budget > 0 {
            self.closed_connections
                .lock()
                .map(|q| {
                    let skip = q.len().saturating_sub(closed_budget);
                    q.iter().skip(skip).cloned().collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut out = Vec::with_capacity(closed_tail.len() + active_list.len());
        out.extend(closed_tail);
        out.extend(active_list);
        out
    }

    /// Force-closes live connections. `None` closes every live connection.
    /// Returns how many connections were signalled.
    pub fn kill_connections(&self, id: Option<u64>) -> usize {
        let Ok(map) = self.kill_switches.lock() else {
            return 0;
        };
        let mut n = 0;
        for (cid, notify) in map.iter() {
            if id.is_none_or(|want| want == *cid) {
                notify.notify_one();
                n += 1;
            }
        }
        n
    }

    pub(crate) fn open_connection(
        &self,
        protocol: &str,
        destination: SocketAddr,
        process_name: Option<String>,
        route: Option<String>,
        host: Option<String>,
    ) -> (Arc<TrackedConnection>, Arc<Notify>) {
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1;
        let conn = Arc::new(TrackedConnection {
            id,
            protocol: protocol.to_owned(),
            destination: destination.to_string(),
            process_name,
            route,
            host: StdMutex::new(host),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            active: AtomicBool::new(true),
        });
        if let Ok(mut map) = self.active_connections.lock() {
            map.insert(id, conn.clone());
        }
        let notify = Arc::new(Notify::new());
        if let Ok(mut map) = self.kill_switches.lock() {
            map.insert(id, notify.clone());
        }
        (conn, notify)
    }

    fn close_connection(&self, id: u64) {
        if let Ok(mut map) = self.kill_switches.lock() {
            map.remove(&id);
        }
        let closed_entry = self.active_connections.lock().ok().and_then(|mut map| {
            map.remove(&id).map(|conn| {
                conn.active.store(false, Ordering::Relaxed);
                conn.snapshot(false)
            })
        });
        if let Some(entry) = closed_entry
            && let Ok(mut q) = self.closed_connections.lock()
        {
            while q.len() >= MAX_CLOSED_HISTORY {
                q.pop_front();
            }
            q.push_back(entry);
        }
    }
}

struct SessionGuard(Arc<ForwarderStats>);

impl SessionGuard {
    fn enter(stats: Arc<ForwarderStats>) -> Self {
        let active = stats.active_sessions.fetch_add(1, Ordering::Relaxed) + 1;
        let max = stats.max_sessions.load(Ordering::Relaxed);
        if max > 0
            && active >= (max * 85) / 100
            && !stats.warned_saturation.swap(true, Ordering::Relaxed)
        {
            log::warn!("TUN active sessions nearing limit ({active}/{max})");
        }
        Self(stats)
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let prev = self.0.active_sessions.fetch_sub(1, Ordering::Relaxed);
        let max = self.0.max_sessions.load(Ordering::Relaxed);
        if max > 0 && prev.saturating_sub(1) < (max * 70) / 100 {
            self.0.warned_saturation.store(false, Ordering::Relaxed);
        }
    }
}

pub struct ForwarderHandle {
    shutdown: watch::Sender<bool>,
    stats: Arc<ForwarderStats>,
    underlay_if_index: Arc<AtomicU32>,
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

    pub fn kill_connections(&self, id: Option<u64>) -> usize {
        self.stats.kill_connections(id)
    }

    pub fn set_underlay_if_index(&self, idx: Option<u32>) {
        self.underlay_if_index
            .store(idx.unwrap_or(0), Ordering::Relaxed);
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
        .stack_buffer_size(2048)
        .tcp_buffer_size(1024)
        .udp_buffer_size(1024)
        .tcp_recv_buffer_size(192 * 1024)
        .tcp_send_buffer_size(192 * 1024)
        .mtu(usize::from(mtu))
        .build()?;
    let runner = runner.ok_or_else(|| io::Error::other("smoltcp runner unavailable"))?;
    let udp_socket = udp_socket.ok_or_else(|| io::Error::other("smoltcp UDP unavailable"))?;
    let tcp_listener =
        tcp_listener.ok_or_else(|| io::Error::other("smoltcp TCP listener unavailable"))?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let max_sessions = config.effective_max_sessions();
    let config = Arc::new(config.clone());
    let stats = Arc::new(ForwarderStats::with_max_sessions(max_sessions));
    let underlay_if_index = Arc::new(AtomicU32::new(config.underlay_if_index.unwrap_or(0)));
    let task = tokio::spawn(run_loop(
        device,
        mtu,
        stack,
        runner,
        tcp_listener,
        udp_socket,
        config,
        stats.clone(),
        underlay_if_index.clone(),
        shutdown_rx,
    ));
    Ok(ForwarderHandle {
        shutdown: shutdown_tx,
        stats,
        underlay_if_index,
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
    underlay_if_index: Arc<AtomicU32>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let (mut dev_rx, mut dev_tx) = tokio::io::split(device);
    let (mut stack_sink, mut stack_stream) = stack.split();
    let (icmp_tx, mut icmp_rx) = mpsc::channel::<Vec<u8>>(128);

    let mut runner_task = tokio::spawn(runner);
    let rx_cfg = config.clone();
    let rx_stats = stats.clone();
    let mut rx_bridge = tokio::spawn(async move {
        let mut buf = vec![0u8; usize::from(mtu).max(65535)];
        loop {
            let n = dev_rx.read(&mut buf).await?;
            if n == 0 {
                return Ok::<(), io::Error>(());
            }
            let pkt = &buf[..n];
            if is_icmp_packet(pkt) {
                if let Some(reply) = handle_icmp_packet(pkt, &rx_cfg) {
                    rx_stats.record_tx(n as u64);
                    rx_stats.record_rx(reply.len() as u64);
                    let _ = icmp_tx.try_send(reply);
                }
                continue;
            }
            stack_sink.send(pkt.to_vec()).await?;
        }
    });
    let mut tx_bridge = tokio::spawn(async move {
        let mut stack_open = true;
        let mut icmp_open = true;
        while stack_open || icmp_open {
            tokio::select! {
                biased;
                pkt_opt = icmp_rx.recv(), if icmp_open => {
                    match pkt_opt {
                        Some(pkt) => dev_tx.write_all(&pkt).await?,
                        None => icmp_open = false,
                    }
                }
                pkt_opt = stack_stream.next(), if stack_open => {
                    match pkt_opt {
                        Some(pkt) => {
                            let pkt = pkt?;
                            dev_tx.write_all(&pkt).await?;
                        }
                        None => stack_open = false,
                    }
                }
            }
        }
        Ok::<(), io::Error>(())
    });

    let udp_cfg = config.clone();
    let udp_stats = stats.clone();
    let udp_uif = underlay_if_index.clone();
    let udp_stop = shutdown.clone();
    let mut udp_task = tokio::spawn(run_udp_loop(
        udp_socket,
        udp_cfg,
        udp_stats,
        udp_uif,
        udp_stop,
    ));

    let max_sessions = config.effective_max_sessions();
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
                let Some((stream, local_addr, remote_addr)) = accepted else {
                    break Ok(());
                };
                if sessions.len() >= max_sessions {
                    stats.record_dropped();
                    log::warn!("dropping TCP session: active session limit ({max_sessions}) reached");
                    continue;
                }
                let cfg = config.clone();
                let st = stats.clone();
                let uif = underlay_if_index.clone();
                sessions.spawn(async move {
                    let _guard = SessionGuard::enter(st.clone());
                    if let Err(error) = handle_tcp(stream, local_addr, remote_addr, cfg, st, uif).await {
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

fn is_icmp_packet(pkt: &[u8]) -> bool {
    if pkt.is_empty() {
        return false;
    }
    match pkt[0] >> 4 {
        4 => pkt.len() >= 20 && pkt[9] == IP_PROTO_ICMPV4,
        6 => pkt.len() >= 40 && pkt[6] == IP_PROTO_ICMPV6,
        _ => false,
    }
}

fn sum_16bit_words(sum: &mut u32, data: &[u8]) {
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        *sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&odd) = chunks.remainder().first() {
        *sum += u32::from(u16::from_be_bytes([odd, 0]));
    }
}

fn internet_checksum_fold(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum_16bit_words(&mut sum, data);
    internet_checksum_fold(sum)
}

fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum_16bit_words(&mut sum, &src.octets());
    sum_16bit_words(&mut sum, &dst.octets());
    sum_16bit_words(&mut sum, &(payload.len() as u32).to_be_bytes());
    sum_16bit_words(&mut sum, &[0, 0, 0, IP_PROTO_ICMPV6]);
    sum_16bit_words(&mut sum, payload);
    internet_checksum_fold(sum)
}

fn build_ipv4_icmp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    tos: u8,
    id: [u8; 2],
    ttl: u8,
    icmp_payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + icmp_payload.len()) as u16;
    let mut pkt = Vec::with_capacity(usize::from(total_len));
    pkt.push(0x45);
    pkt.push(tos);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&id);
    pkt.extend_from_slice(&[0, 0]);
    pkt.push(ttl);
    pkt.push(IP_PROTO_ICMPV4);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    let hdr_csum = internet_checksum(&pkt[..20]).to_be_bytes();
    pkt[10] = hdr_csum[0];
    pkt[11] = hdr_csum[1];
    pkt.extend_from_slice(icmp_payload);
    pkt
}

fn build_ipv6_icmp_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    hop_limit: u8,
    icmp_payload: &[u8],
) -> Vec<u8> {
    let payload_len = icmp_payload.len() as u16;
    let mut pkt = Vec::with_capacity(40 + icmp_payload.len());
    pkt.extend_from_slice(&[0x60, 0, 0, 0]);
    pkt.extend_from_slice(&payload_len.to_be_bytes());
    pkt.push(IP_PROTO_ICMPV6);
    pkt.push(hop_limit);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(icmp_payload);
    pkt
}

pub(crate) fn handle_icmp_packet(pkt: &[u8], config: &ForwarderConfig) -> Option<Vec<u8>> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 || pkt[9] != IP_PROTO_ICMPV4 {
                return None;
            }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if ihl < 20 || total_len < ihl + 8 || total_len > pkt.len() {
                return None;
            }
            if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff) != 0 {
                return None;
            }
            let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            if dst_ip.is_multicast() || dst_ip.is_broadcast() || dst_ip.is_unspecified() {
                return None;
            }
            let ttl = pkt[8];
            let icmp = &pkt[ihl..total_len];
            if icmp.len() < 8
                || internet_checksum(icmp) != 0
                || icmp[0] != ICMPV4_TYPE_ECHO_REQUEST
                || icmp[1] != 0
            {
                return None;
            }
            if dst_ip != TUN_GATEWAY_V4 && matches!(config.fake_host(IpAddr::V4(dst_ip)), Some(None))
            {
                return None;
            }
            if ttl <= 1 && dst_ip != TUN_GATEWAY_V4 {
                let quote_end = total_len.min(ihl + 8);
                let mut reply = Vec::with_capacity(8 + quote_end);
                reply.extend_from_slice(&[ICMPV4_TYPE_TIME_EXCEEDED, 0, 0, 0, 0, 0, 0, 0]);
                reply.extend_from_slice(&pkt[..quote_end]);
                let csum = internet_checksum(&reply).to_be_bytes();
                reply[2] = csum[0];
                reply[3] = csum[1];
                return Some(build_ipv4_icmp_packet(
                    TUN_GATEWAY_V4,
                    src_ip,
                    0,
                    [pkt[4], pkt[5]],
                    64,
                    &reply,
                ));
            }
            let mut reply = icmp.to_vec();
            reply[0] = ICMPV4_TYPE_ECHO_REPLY;
            reply[1] = 0;
            reply[2] = 0;
            reply[3] = 0;
            let csum = internet_checksum(&reply).to_be_bytes();
            reply[2] = csum[0];
            reply[3] = csum[1];
            Some(build_ipv4_icmp_packet(
                dst_ip,
                src_ip,
                pkt[1],
                [pkt[4], pkt[5]],
                64,
                &reply,
            ))
        }
        6 => {
            if pkt.len() < 40 || pkt[6] != IP_PROTO_ICMPV6 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            if payload_len < 8 || 40 + payload_len > pkt.len() {
                return None;
            }
            let src_octets: [u8; 16] = pkt[8..24].try_into().ok()?;
            let dst_octets: [u8; 16] = pkt[24..40].try_into().ok()?;
            let src_ip = Ipv6Addr::from(src_octets);
            let dst_ip = Ipv6Addr::from(dst_octets);
            if dst_ip.is_multicast() || dst_ip.is_unspecified() {
                return None;
            }
            let hop_limit = pkt[7];
            let icmp = &pkt[40..40 + payload_len];
            if icmp.len() < 8
                || icmpv6_checksum(src_ip, dst_ip, icmp) != 0
                || icmp[0] != ICMPV6_TYPE_ECHO_REQUEST
                || icmp[1] != 0
            {
                return None;
            }
            if hop_limit <= 1 && dst_ip != TUN_GATEWAY_V6 {
                const MAX_INVOKE_QUOTE: usize = 1280 - 40 - 8;
                let quote_len = (40 + payload_len).min(MAX_INVOKE_QUOTE);
                let mut reply = Vec::with_capacity(8 + quote_len);
                reply.extend_from_slice(&[ICMPV6_TYPE_TIME_EXCEEDED, 0, 0, 0, 0, 0, 0, 0]);
                reply.extend_from_slice(&pkt[..quote_len]);
                let csum = icmpv6_checksum(TUN_GATEWAY_V6, src_ip, &reply).to_be_bytes();
                reply[2] = csum[0];
                reply[3] = csum[1];
                return Some(build_ipv6_icmp_packet(TUN_GATEWAY_V6, src_ip, 64, &reply));
            }
            let mut reply = icmp.to_vec();
            reply[0] = ICMPV6_TYPE_ECHO_REPLY;
            reply[1] = 0;
            reply[2] = 0;
            reply[3] = 0;
            let csum = icmpv6_checksum(dst_ip, src_ip, &reply).to_be_bytes();
            reply[2] = csum[0];
            reply[3] = csum[1];
            Some(build_ipv6_icmp_packet(dst_ip, src_ip, 64, &reply))
        }
        _ => None,
    }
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
    local_addr: SocketAddr,
    target: SocketAddr,
    config: Arc<ForwarderConfig>,
    stats: Arc<ForwarderStats>,
    underlay_if_index: Arc<AtomicU32>,
) -> io::Result<()> {
    let fake_domain = match config.fake_host(target.ip()) {
        Some(Some(host)) => Some(host),
        Some(None) => {
            log::debug!("dropping TCP flow to unmapped FakeIP {target}");
            return Ok(());
        }
        None => None,
    };

    let owner = netd_netctl::lookup_tcp_owner(local_addr, target);
    let live_if_idx = underlay_if_index.load(Ordering::Relaxed);
    let bypass_direct = owner
        .as_ref()
        .is_some_and(|p| config.is_bypass_app(&p.path))
        && live_if_idx != 0;
    if target.port() == DNS_PORT && !bypass_direct {
        return handle_tcp_dns(local, config, stats).await;
    }
    let (upstream, auth, app_route) = config.proxy_for(owner.as_ref());
    let route_label = if bypass_direct {
        Some("direct-app".to_owned())
    } else if let Some(route) = app_route {
        Some(format!("app-group:{}", route.name))
    } else if fake_domain.is_some() {
        Some("fakeip".to_owned())
    } else {
        Some("proxy".to_owned())
    };
    let (conn, kill_notify) = stats.open_connection(
        "tcp",
        target,
        owner.as_ref().map(|p| p.name.clone()),
        route_label,
        fake_domain.clone(),
    );
    let _conn_guard = ConnCloseGuard {
        stats: stats.clone(),
        conn_id: conn.id,
    };
    let remote = if bypass_direct {
        let connect_target = if let Some(host) = fake_domain.as_deref() {
            let real_ip = resolve_real_ipv4(host, &config).await?;
            SocketAddr::new(IpAddr::V4(real_ip), target.port())
        } else {
            target
        };
        let if_idx = live_if_idx;
        let std_stream = tokio::task::spawn_blocking(move || {
            netd_netctl::connect_direct_on_interface(connect_target, if_idx, CONNECT_TIMEOUT)
        })
        .await
        .map_err(io::Error::other)??;
        tokio::net::TcpStream::from_std(std_stream)?
    } else if let Some(host) = fake_domain.as_deref() {
        tokio::time::timeout(
            CONNECT_TIMEOUT,
            socks5::connect_domain(upstream, auth, host, target.port()),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 FakeIP TCP connect timed out"))??
    } else {
        tokio::time::timeout(
            CONNECT_TIMEOUT,
            socks5::connect(upstream, auth, target),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 TCP connect timed out"))??
    };
    pump_bidirectional_tracked(local, remote, stats, Some(conn), Some(kill_notify)).await
}

/// Extracts the destination hostname from a TLS ClientHello SNI extension or an
/// HTTP/1.x `Host:` header for connection observability (non-destructive).
pub fn sniff_client_host(buf: &[u8]) -> Option<String> {
    if let Some(sni) = parse_tls_sni(buf) {
        return Some(sni);
    }
    parse_http_host(buf)
}

fn parse_tls_sni(buf: &[u8]) -> Option<String> {
    // TLS record header: 0x16 (Handshake), 2-byte version, 2-byte length
    if buf.len() < 43 || buf[0] != 0x16 {
        return None;
    }
    let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    let body = buf.get(5..5 + rec_len.min(buf.len() - 5))?;
    // Handshake: 0x01 (ClientHello), 3-byte length, 2-byte version, 32-byte random
    if body.len() < 39 || body[0] != 0x01 {
        return None;
    }
    let mut pos = 38;
    // Session ID
    let sid_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1 + sid_len)?;
    // Cipher suites
    let cs_len = usize::from(u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]));
    pos = pos.checked_add(2 + cs_len)?;
    // Compression methods
    let cm_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1 + cm_len)?;
    // Extensions length
    let ext_total = usize::from(u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]));
    pos += 2;
    let ext_end = pos.saturating_add(ext_total).min(body.len());
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // server_name_list: 2-byte list len, 1-byte name_type (0=host_name), 2-byte host len
            let mut epos = pos + 2;
            let eend = pos + ext_len;
            while epos + 3 <= eend {
                let name_type = body[epos];
                let name_len = usize::from(u16::from_be_bytes([body[epos + 1], body[epos + 2]]));
                epos += 3;
                if epos + name_len > eend {
                    break;
                }
                if name_type == 0 && name_len > 0 && name_len <= 253 {
                    if let Ok(host) = std::str::from_utf8(&body[epos..epos + name_len]) {
                        if host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
                            return Some(host.to_ascii_lowercase());
                        }
                    }
                }
                epos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

fn parse_http_host(buf: &[u8]) -> Option<String> {
    let head_len = buf.len().min(1024);
    let head = std::str::from_utf8(&buf[..head_len]).ok()?;
    let first_line = head.lines().next()?;
    let looks_http = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "]
        .iter()
        .any(|m| first_line.starts_with(m));
    if !looks_http {
        return None;
    }
    for line in head.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let raw = v.trim();
                let host = raw.split(':').next().unwrap_or(raw).trim();
                if !host.is_empty() && host.len() <= 253 {
                    return Some(host.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

#[cfg(test)]
async fn pump_bidirectional<L, R>(local: L, remote: R, stats: Arc<ForwarderStats>) -> io::Result<()>
where
    L: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    pump_bidirectional_tracked(local, remote, stats, None, None).await
}

const HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(60);

async fn pump_bidirectional_tracked<L, R>(
    local: L,
    remote: R,
    stats: Arc<ForwarderStats>,
    conn: Option<Arc<TrackedConnection>>,
    kill_notify: Option<Arc<Notify>>,
) -> io::Result<()>
where
    L: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut local_rx, mut local_tx) = tokio::io::split(local);
    let (mut remote_rx, mut remote_tx) = tokio::io::split(remote);

    let tx_stats = stats.clone();
    let conn_tx = conn.clone();
    let client_to_remote = async move {
        let mut buf = vec![0u8; 16 * 1024];
        let mut sniffed = false;
        loop {
            let n = local_rx.read(&mut buf).await?;
            if n == 0 {
                let _ = tokio::time::timeout(Duration::from_secs(2), remote_tx.shutdown()).await;
                return Ok::<(), io::Error>(());
            }
            if !sniffed {
                sniffed = true;
                if let (Some(c), Some(host)) = (conn_tx.as_ref(), sniff_client_host(&buf[..n])) {
                    c.set_host_if_empty(host);
                }
            }
            remote_tx.write_all(&buf[..n]).await?;
            match conn_tx.as_ref() {
                Some(c) => c.record_tx(&tx_stats, n as u64),
                None => tx_stats.record_tx(n as u64),
            }
        }
    };

    let rx_stats = stats;
    let conn_rx = conn;
    let remote_to_client = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = remote_rx.read(&mut buf).await?;
            if n == 0 {
                let _ = tokio::time::timeout(Duration::from_secs(2), local_tx.shutdown()).await;
                return Ok::<(), io::Error>(());
            }
            local_tx.write_all(&buf[..n]).await?;
            match conn_rx.as_ref() {
                Some(c) => c.record_rx(&rx_stats, n as u64),
                None => rx_stats.record_rx(n as u64),
            }
        }
    };

    tokio::pin!(client_to_remote);
    tokio::pin!(remote_to_client);

    let killed = async {
        match kill_notify.as_ref() {
            Some(n) => n.notified().await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(killed);

    tokio::select! {
        biased;
        _ = &mut killed => Ok(()),
        tx_res = &mut client_to_remote => {
            tx_res?;
            // Local side finished cleanly (half-close); allow remote a bounded window to finish.
            tokio::select! {
                biased;
                _ = &mut killed => Ok(()),
                res = tokio::time::timeout(HALF_CLOSE_TIMEOUT, &mut remote_to_client) => match res {
                    Ok(rx_res) => rx_res,
                    Err(_) => Ok(()),
                },
            }
        }
        rx_res = &mut remote_to_client => {
            rx_res?;
            // Remote side finished cleanly (half-close); allow local a bounded window to finish.
            tokio::select! {
                biased;
                _ = &mut killed => Ok(()),
                res = tokio::time::timeout(HALF_CLOSE_TIMEOUT, &mut client_to_remote) => match res {
                    Ok(tx_res) => tx_res,
                    Err(_) => Ok(()),
                },
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpNatKey {
    local: SocketAddr,
    fake_dst: Option<SocketAddr>,
}

impl UdpNatKey {
    fn for_flow(local: SocketAddr, remote: SocketAddr) -> Self {
        Self {
            local,
            fake_dst: fakeip::is_fake_ip(remote.ip()).then_some(remote),
        }
    }
}

struct UdpNatEntry {
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    last_seen: tokio::time::Instant,
}

#[derive(Default)]
struct UdpNatTable {
    map: HashMap<UdpNatKey, UdpNatEntry>,
}

enum UdpForwardOutcome {
    Forwarded,
    DroppedBackpressure,
    MissingOrClosed(Vec<u8>),
}

impl UdpNatTable {
    fn len(&self) -> usize {
        self.map.len()
    }

    fn try_forward(
        &mut self,
        key: UdpNatKey,
        dst: SocketAddr,
        payload: Vec<u8>,
        now: tokio::time::Instant,
    ) -> UdpForwardOutcome {
        let Some(entry) = self.map.get_mut(&key) else {
            return UdpForwardOutcome::MissingOrClosed(payload);
        };
        match entry.tx.try_send((dst, payload)) {
            Ok(()) => {
                entry.last_seen = now;
                UdpForwardOutcome::Forwarded
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                entry.last_seen = now;
                UdpForwardOutcome::DroppedBackpressure
            }
            Err(mpsc::error::TrySendError::Closed((_, p))) => {
                self.map.remove(&key);
                UdpForwardOutcome::MissingOrClosed(p)
            }
        }
    }

    fn sweep(&mut self) {
        self.map.retain(|_, entry| !entry.tx.is_closed());
        if self.map.capacity() > 256 && self.map.len() * 4 < self.map.capacity() {
            self.map.shrink_to(self.map.len().max(64));
        }
    }

    fn ensure_capacity(&mut self, max_udp_nat: usize, now: tokio::time::Instant) -> bool {
        if self.map.len() < max_udp_nat {
            return true;
        }
        self.sweep();
        if self.map.len() < max_udp_nat {
            return true;
        }
        let oldest_idle = self
            .map
            .iter()
            .filter(|(_, entry)| now.saturating_duration_since(entry.last_seen) >= UDP_NAT_EVICT_IDLE_AGE)
            .min_by_key(|(_, entry)| entry.last_seen)
            .map(|(&key, _)| key);
        if let Some(key) = oldest_idle {
            self.map.remove(&key);
            true
        } else {
            false
        }
    }

    fn insert(
        &mut self,
        key: UdpNatKey,
        tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
        now: tokio::time::Instant,
    ) {
        self.map.insert(key, UdpNatEntry { tx, last_seen: now });
    }
}

async fn run_udp_loop(
    udp_socket: UdpSocket,
    config: Arc<ForwarderConfig>,
    stats: Arc<ForwarderStats>,
    underlay_if_index: Arc<AtomicU32>,
    mut shutdown: watch::Receiver<bool>,
) {
    let (mut udp_rx, udp_tx) = udp_socket.split();
    let udp_tx = Arc::new(Mutex::new(udp_tx));
    let max_sessions = config.effective_max_sessions();
    let max_udp_nat = max_sessions / 2;
    let mut nat = UdpNatTable::default();
    let mut tasks = JoinSet::new();
    let mut sweep_tick = tokio::time::interval(UDP_NAT_SWEEP_INTERVAL);
    sweep_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            _ = sweep_tick.tick() => {
                nat.sweep();
            }
            item = udp_rx.next() => {
                let Some((payload, local_addr, remote_addr)) = item else {
                    break;
                };
                if remote_addr.port() == DNS_PORT {
                    if let Some(resp) = config.fake_ip.as_ref().and_then(|pool| pool.answer(&payload)) {
                        if tasks.len() >= max_sessions {
                            stats.record_dropped();
                            continue;
                        }
                        let tx = udp_tx.clone();
                        let st = stats.clone();
                        let qlen = payload.len() as u64;
                        tasks.spawn(async move {
                            st.record_tx(qlen);
                            let rlen = resp.len() as u64;
                            if tx.lock().await.send((resp, remote_addr, local_addr)).await.is_ok() {
                                st.record_rx(rlen);
                            }
                        });
                        continue;
                    }
                    if tasks.len() >= max_sessions {
                        stats.record_dropped();
                        continue;
                    }
                    let cfg = config.clone();
                    let st = stats.clone();
                    let tx = udp_tx.clone();
                    tasks.spawn(async move {
                        let _guard = SessionGuard::enter(st.clone());
                        if let Err(error) = handle_dns_query(payload, local_addr, remote_addr, tx, cfg, st).await {
                            log::debug!("DNS query closed: {error}");
                        }
                    });
                    continue;
                }

                let now = tokio::time::Instant::now();
                let nat_key = UdpNatKey::for_flow(local_addr, remote_addr);
                let payload = match nat.try_forward(nat_key, remote_addr, payload, now) {
                    UdpForwardOutcome::Forwarded | UdpForwardOutcome::DroppedBackpressure => continue,
                    UdpForwardOutcome::MissingOrClosed(p) => p,
                };
                if !nat.ensure_capacity(max_udp_nat, now) || tasks.len() >= max_sessions {
                    stats.record_dropped();
                    continue;
                }

                let (pkt_tx, pkt_rx) = mpsc::channel(UDP_NAT_CHANNEL_CAPACITY);
                let _ = pkt_tx.try_send((remote_addr, payload));
                nat.insert(nat_key, pkt_tx, now);

                let cfg = config.clone();
                let st = stats.clone();
                let uif = underlay_if_index.clone();
                let tx = udp_tx.clone();
                let stop = shutdown.clone();
                tasks.spawn(async move {
                    let _guard = SessionGuard::enter(st.clone());
                    if let Err(error) =
                        handle_udp_nat(local_addr, remote_addr, pkt_rx, tx, cfg, st, uif, stop)
                            .await
                    {
                        log::debug!("UDP NAT session closed: {error}");
                    }
                });
            }
        }
    }

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

#[allow(clippy::too_many_arguments)]
async fn handle_udp_nat(
    local_addr: SocketAddr,
    first_remote: SocketAddr,
    mut pkt_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    udp_tx: Arc<Mutex<netstack_smoltcp::udp::WriteHalf>>,
    config: Arc<ForwarderConfig>,
    stats: Arc<ForwarderStats>,
    underlay_if_index: Arc<AtomicU32>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let first_fake_host = match config.fake_host(first_remote.ip()) {
        Some(Some(host)) => Some(host),
        Some(None) => return Ok(()),
        None => None,
    };
    let owner = netd_netctl::lookup_udp_owner(local_addr);
    let live_if_idx = underlay_if_index.load(Ordering::Relaxed);
    let bypass_direct = owner
        .as_ref()
        .is_some_and(|p| config.is_bypass_app(&p.path))
        && live_if_idx != 0;
    let (upstream, auth, app_route) = config.proxy_for(owner.as_ref());
    let route_label = if bypass_direct {
        Some("direct-app".to_owned())
    } else if let Some(route) = app_route {
        Some(format!("app-group:{}", route.name))
    } else if first_fake_host.is_some() {
        Some("fakeip".to_owned())
    } else {
        Some("proxy".to_owned())
    };
    let pinned_fake_dst = first_fake_host.is_some();
    let (conn, kill_notify) = stats.open_connection(
        "udp",
        first_remote,
        owner.as_ref().map(|p| p.name.clone()),
        route_label,
        first_fake_host,
    );
    let _conn_guard = ConnCloseGuard {
        stats: stats.clone(),
        conn_id: conn.id,
    };

    if bypass_direct {
        const FAKE_REAL_CACHE_TTL: Duration = Duration::from_secs(300);
        let is_v6 = first_remote.is_ipv6();
        let std_sock = netd_netctl::bind_udp_direct_on_interface(is_v6, live_if_idx)?;
        let socket = TokioUdpSocket::from_std(std_sock)?;
        let mut remote_buf = vec![0u8; UDP_RECV_BUF_SIZE];
        let mut real_to_fake: HashMap<SocketAddr, SocketAddr> = HashMap::new();
        let mut fake_to_real: HashMap<IpAddr, (Ipv4Addr, tokio::time::Instant)> = HashMap::new();
        loop {
            tokio::select! {
                biased;
                _ = kill_notify.notified() => break,
                _ = shutdown.changed() => {
                    if *shutdown.borrow_and_update() {
                        break;
                    }
                }
                next_pkt = tokio::time::timeout(UDP_TIMEOUT, pkt_rx.recv()) => {
                    let Some((dst, payload)) = (match next_pkt {
                        Ok(Some(item)) => Some(item),
                        Ok(None) | Err(_) => None,
                    }) else {
                        break;
                    };
                    let send_dst = match config.fake_host(dst.ip()) {
                        Some(Some(host)) => {
                            let now = tokio::time::Instant::now();
                            let cached = fake_to_real
                                .get(&dst.ip())
                                .filter(|(_, ts)| now.saturating_duration_since(*ts) < FAKE_REAL_CACHE_TTL)
                                .map(|(ip, _)| *ip);
                            let real_ip = if let Some(ip) = cached {
                                ip
                            } else {
                                match resolve_real_ipv4(&host, &config).await {
                                    Ok(ip) => {
                                        if fake_to_real.len() >= MAX_REAL_TO_FAKE_PER_SESSION
                                            && !fake_to_real.contains_key(&dst.ip())
                                        {
                                            if let Some(evict) = fake_to_real.keys().next().copied() {
                                                fake_to_real.remove(&evict);
                                            }
                                        }
                                        fake_to_real.insert(dst.ip(), (ip, now));
                                        ip
                                    }
                                    Err(_) => continue,
                                }
                            };
                            let real = SocketAddr::new(IpAddr::V4(real_ip), dst.port());
                            if real_to_fake.len() >= MAX_REAL_TO_FAKE_PER_SESSION
                                && !real_to_fake.contains_key(&real)
                            {
                                if let Some(evict) = real_to_fake.keys().next().copied() {
                                    real_to_fake.remove(&evict);
                                }
                            }
                            real_to_fake.insert(real, dst);
                            real
                        }
                        Some(None) => continue,
                        None => dst,
                    };
                    if send_dst.is_ipv6() != is_v6 {
                        continue;
                    }
                    if let Err(err) = socket.send_to(&payload, send_dst).await {
                        log::debug!("direct UDP send_to {send_dst} failed: {err}");
                        continue;
                    }
                    conn.record_tx(&stats, payload.len() as u64);
                }
                recv_res = socket.recv_from(&mut remote_buf) => {
                    let (n, src_addr) = match recv_res {
                        Ok(v) => v,
                        Err(error) if matches!(error.raw_os_error(), Some(10040 | 10054)) => continue,
                        Err(error) => return Err(error),
                    };
                    let mapped_src = real_to_fake.get(&src_addr).copied().unwrap_or(src_addr);
                    let msg: UdpMsg = (remote_buf[..n].to_vec(), mapped_src, local_addr);
                    if udp_tx.lock().await.send(msg).await.is_err() {
                        break;
                    }
                    conn.record_rx(&stats, n as u64);
                }
            }
        }
        return Ok(());
    }

    let (mut control, relay) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        socks5::udp_associate(upstream, auth),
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

    let mut remote_buf = vec![0u8; UDP_RECV_BUF_SIZE];
    let mut control_buf = [0u8; 16];

    loop {
        tokio::select! {
            biased;
            _ = kill_notify.notified() => break,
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
                let framed = match config.fake_host(dst.ip()) {
                    Some(Some(host)) => {
                        match socks5::encode_udp_datagram_domain(&host, dst.port(), &payload) {
                            Ok(f) => f,
                            Err(_) => continue,
                        }
                    }
                    Some(None) => continue,
                    None => socks5::encode_udp_datagram(dst, &payload),
                };
                socket.send(&framed).await?;
                conn.record_tx(&stats, payload.len() as u64);
            }
            recv_res = socket.recv(&mut remote_buf) => {
                let n = match recv_res {
                    Ok(n) => n,
                    // Windows surfaces ICMP Port Unreachable (10054) or oversized datagram (10040) on connected UDP sockets.
                    Err(error) if matches!(error.raw_os_error(), Some(10040 | 10054)) => continue,
                    Err(error) => return Err(error),
                };
                if let Ok((src, payload)) = socks5::decode_udp_datagram_any(&remote_buf[..n]) {
                    let src_addr = match src {
                        socks5::UdpSource::Ip(addr) => {
                            if pinned_fake_dst && !fakeip::is_fake_ip(addr.ip()) {
                                first_remote
                            } else {
                                addr
                            }
                        }
                        socks5::UdpSource::Domain(host, port) => {
                            if let Some(ip) = config.fake_ip.as_ref().and_then(|p| p.existing(&host)) {
                                SocketAddr::new(IpAddr::V4(ip), port)
                            } else if pinned_fake_dst {
                                first_remote
                            } else {
                                continue;
                            }
                        }
                    };
                    let msg: UdpMsg = (payload.to_vec(), src_addr, local_addr);
                    let mut sink = udp_tx.lock().await;
                    sink.send(msg).await?;
                    conn.record_rx(&stats, payload.len() as u64);
                }
            }
        }
    }
    Ok(())
}

/// Resolves a FakeIP hostname to a real IPv4 address for per-app direct-bypass sockets.
async fn resolve_real_ipv4(host: &str, config: &ForwarderConfig) -> io::Result<Ipv4Addr> {
    let query = fakeip::build_a_query(0x4e44, host)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid hostname"))?;
    let resp = if let Some(proxy) = config.dns_proxy {
        match query_dns_udp_proxy(proxy, &query).await {
            Ok(r) => r,
            Err(_) => query_dns_over_tcp(&query, config).await?,
        }
    } else {
        query_dns_over_tcp(&query, config).await?
    };
    fakeip::first_a_record(&resp)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no A record for {host}")))
}

async fn query_dns_udp_proxy(proxy: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let bind_addr = if proxy.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    };
    let sock = TokioUdpSocket::bind(bind_addr).await?;
    sock.connect(proxy).await?;
    sock.send(query).await?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(DNS_PROXY_TIMEOUT, sock.recv(&mut buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "local DNS proxy timed out"))??;
    buf.truncate(n);
    Ok(buf)
}

async fn query_dns_over_tcp(query: &[u8], config: &ForwarderConfig) -> io::Result<Vec<u8>> {
    let dns_target = SocketAddr::new(config.dns_server, DNS_PORT);
    let mut remote = tokio::time::timeout(
        DNS_TIMEOUT,
        socks5::connect(config.upstream, config.auth(), dns_target),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS-over-TCP connect timed out"))??;

    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    remote.write_all(&framed).await?;

    let mut len_buf = [0u8; 2];
    tokio::time::timeout(DNS_TIMEOUT, remote.read_exact(&mut len_buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS-over-TCP reply timed out"))??;
    let resp_len = usize::from(u16::from_be_bytes(len_buf));
    if resp_len == 0 || resp_len > 65535 {
        return Ok(Vec::new());
    }
    let mut resp = vec![0u8; resp_len];
    tokio::time::timeout(DNS_TIMEOUT, remote.read_exact(&mut resp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS-over-TCP body timed out"))??;
    Ok(resp)
}

async fn handle_tcp_dns(
    mut local: TcpStream,
    config: Arc<ForwarderConfig>,
    stats: Arc<ForwarderStats>,
) -> io::Result<()> {
    loop {
        let mut len_buf = [0u8; 2];
        match tokio::time::timeout(DNS_TIMEOUT, local.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Ok(()),
        }
        let qlen = usize::from(u16::from_be_bytes(len_buf));
        if qlen == 0 {
            continue;
        }
        let mut query = vec![0u8; qlen];
        tokio::time::timeout(DNS_TIMEOUT, local.read_exact(&mut query))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP DNS query body timed out"))??;
        stats.record_tx((2 + qlen) as u64);

        let resp = if let Some(fake) = config.fake_ip.as_ref().and_then(|pool| pool.answer(&query)) {
            fake
        } else if let Some(proxy) = config.dns_proxy {
            match query_dns_udp_proxy(proxy, &query).await {
                Ok(r) if !r.is_empty() && (r.len() < 3 || (r[2] & 0x02) == 0) => r,
                _ => query_dns_over_tcp(&query, &config).await?,
            }
        } else {
            query_dns_over_tcp(&query, &config).await?
        };
        if resp.is_empty() || resp.len() > u16::MAX as usize {
            return Ok(());
        }
        let mut framed = Vec::with_capacity(2 + resp.len());
        framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        framed.extend_from_slice(&resp);
        tokio::time::timeout(DNS_TIMEOUT, local.write_all(&framed))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP DNS reply write timed out"))??;
        stats.record_rx(framed.len() as u64);
    }
}

/// Ensures a UDP DNS response fits within the Wintun L3 MTU (avoiding unfragmentable
/// smoltcp UDP datagrams that would crash `tx_bridge`). Oversized responses are
/// truncated cleanly with `TC=1` so the OS resolver (`dnscache`) retries over TCP.
fn truncate_udp_dns_response(query: &[u8], resp: Vec<u8>, max_udp_payload: usize) -> Vec<u8> {
    if resp.len() <= max_udp_payload || resp.len() < 12 {
        return resp;
    }
    let mut out = Vec::with_capacity(max_udp_payload.min(512));
    out.extend_from_slice(&resp[..12]);
    // Set TC (Truncated) bit in header flags byte 2.
    out[2] |= 0x02;
    // Clear ANCOUNT, NSCOUNT, ARCOUNT so the packet is syntactically valid.
    out[6..12].fill(0);
    if let Some(q) = fakeip::parse_query(query)
        && q.question_end <= query.len()
        && 12 + (q.question_end - 12) <= max_udp_payload
    {
        out[4..6].copy_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&query[12..q.question_end]);
    } else {
        out[4..6].copy_from_slice(&0u16.to_be_bytes());
    }
    out
}

async fn handle_dns_query(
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
    stats.record_tx(query.len() as u64);

    let resp = if let Some(proxy) = config.dns_proxy {
        match query_dns_udp_proxy(proxy, &query).await {
            Ok(r) if !r.is_empty() => r,
            _ => query_dns_over_tcp(&query, &config).await?,
        }
    } else {
        query_dns_over_tcp(&query, &config).await?
    };
    if resp.is_empty() {
        return Ok(());
    }

    // Standard Wintun MTU is 1400: leave room for IPv4 (20B) / IPv6 (40B) + UDP (8B) headers.
    let max_udp_payload = if remote_addr.is_ipv6() { 1352 } else { 1372 };
    let resp = truncate_udp_dns_response(&query, resp, max_udp_payload);
    let rlen = resp.len() as u64;
    let mut sink = udp_tx.lock().await;
    sink.send((resp, remote_addr, local_addr)).await?;
    stats.record_rx(rlen);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_route_selects_first_matching_executable_and_preserves_default_auth() {
        let config = ForwarderConfig {
            upstream: "192.0.2.1:1080".parse().unwrap(),
            dns_server: "192.0.2.53".parse().unwrap(),
            credentials: Some(("default".to_owned(), "secret".to_owned())),
            bypass_apps: Vec::new(),
            app_routes: vec![
                AppRoute {
                    port: 11000,
                    name: "Exact path".to_owned(),
                    apps: vec![r"C:\Tools\GIT.EXE".to_owned()],
                },
                AppRoute {
                    port: 11001,
                    name: "Filename".to_owned(),
                    apps: vec!["git.exe".to_owned()],
                },
            ],
            underlay_if_index: None,
            dns_proxy: None,
            fake_ip: None,
            max_sessions: DEFAULT_MAX_SESSIONS,
        };
        let mut process = netd_netctl::ProcessInfo {
            pid: 1,
            path: "c:/tools/git.exe".to_owned(),
            name: "git.exe".to_owned(),
        };
        let (upstream, auth, route) = config.proxy_for(Some(&process));
        assert_eq!(upstream, "127.0.0.1:11000".parse().unwrap());
        assert_eq!(route.unwrap().name, "Exact path");
        assert_eq!(auth, None);

        process.path = "c:/other/git.exe".to_owned();
        assert_eq!(config.proxy_for(Some(&process)).0.port(), 11001);
        process.name = "other-git.exe".to_owned();
        assert_eq!(config.proxy_for(Some(&process)).0, config.upstream);
        assert_eq!(config.proxy_for(None).1, Some(("default", "secret")));
    }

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

    #[test]
    fn sniffs_http_host_and_tls_sni_from_initial_packet() {
        let http = b"GET / HTTP/1.1\r\nHost: API.OpenAI.com:443\r\nUser-Agent: test\r\n\r\n";
        assert_eq!(sniff_client_host(http).as_deref(), Some("api.openai.com"));

        // Minimal synthetic TLS 1.2 ClientHello with SNI extension for "claude.ai"
        let host = b"claude.ai";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0u16.to_be_bytes()); // extension type = server_name
        let ext_data_len = 2 + 1 + 2 + host.len();
        sni_ext.extend_from_slice(&(ext_data_len as u16).to_be_bytes());
        sni_ext.extend_from_slice(&((1 + 2 + host.len()) as u16).to_be_bytes());
        sni_ext.push(0); // host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        ch.extend_from_slice(&[0u8; 32]); // random
        ch.push(0); // session id len
        ch.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        ch.extend_from_slice(&[0x13, 0x01]);
        ch.push(1); // compression methods len
        ch.push(0);
        ch.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        ch.extend_from_slice(&sni_ext);

        let mut hs = vec![0x01]; // ClientHello
        let ch_len = ch.len();
        hs.push(((ch_len >> 16) & 0xff) as u8);
        hs.push(((ch_len >> 8) & 0xff) as u8);
        hs.push((ch_len & 0xff) as u8);
        hs.extend_from_slice(&ch);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert_eq!(sniff_client_host(&rec).as_deref(), Some("claude.ai"));
    }

    #[test]
    fn udp_nat_key_separates_fakeip_targets_and_coalesces_real_targets() {
        let local: SocketAddr = "10.0.0.2:55000".parse().unwrap();
        let fake1: SocketAddr = "198.18.0.2:443".parse().unwrap();
        let fake2: SocketAddr = "198.18.0.3:443".parse().unwrap();
        let real1: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let real2: SocketAddr = "8.8.8.8:443".parse().unwrap();

        let k_f1 = UdpNatKey::for_flow(local, fake1);
        let k_f2 = UdpNatKey::for_flow(local, fake2);
        assert_ne!(k_f1, k_f2);
        assert_eq!(k_f1.fake_dst, Some(fake1));
        assert_eq!(k_f2.fake_dst, Some(fake2));

        let k_r1 = UdpNatKey::for_flow(local, real1);
        let k_r2 = UdpNatKey::for_flow(local, real2);
        assert_eq!(k_r1, k_r2);
        assert_eq!(k_r1.fake_dst, None);
    }

    fn test_forwarder_config(fake_ip: Option<Arc<FakeIpPool>>) -> ForwarderConfig {
        ForwarderConfig {
            upstream: "127.0.0.1:10808".parse().unwrap(),
            dns_server: "1.1.1.1".parse().unwrap(),
            credentials: None,
            bypass_apps: Vec::new(),
            app_routes: Vec::new(),
            underlay_if_index: None,
            dns_proxy: None,
            fake_ip,
            max_sessions: DEFAULT_MAX_SESSIONS,
        }
    }

    fn make_ipv4_echo(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        ttl: u8,
        id: u16,
        seq: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut icmp = Vec::with_capacity(8 + payload.len());
        icmp.extend_from_slice(&[ICMPV4_TYPE_ECHO_REQUEST, 0, 0, 0]);
        icmp.extend_from_slice(&id.to_be_bytes());
        icmp.extend_from_slice(&seq.to_be_bytes());
        icmp.extend_from_slice(payload);
        let csum = internet_checksum(&icmp).to_be_bytes();
        icmp[2] = csum[0];
        icmp[3] = csum[1];
        build_ipv4_icmp_packet(src, dst, 0, [0x12, 0x34], ttl, &icmp)
    }

    fn make_ipv6_echo(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        hop_limit: u8,
        id: u16,
        seq: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut icmp = Vec::with_capacity(8 + payload.len());
        icmp.extend_from_slice(&[ICMPV6_TYPE_ECHO_REQUEST, 0, 0, 0]);
        icmp.extend_from_slice(&id.to_be_bytes());
        icmp.extend_from_slice(&seq.to_be_bytes());
        icmp.extend_from_slice(payload);
        let csum = icmpv6_checksum(src, dst, &icmp).to_be_bytes();
        icmp[2] = csum[0];
        icmp[3] = csum[1];
        build_ipv6_icmp_packet(src, dst, hop_limit, &icmp)
    }

    #[test]
    fn handles_ipv4_icmp_echo_including_odd_payload_and_tracert_ttl_exceeded() {
        let cfg = test_forwarder_config(None);
        let src = Ipv4Addr::new(198, 18, 0, 1);
        let dst = Ipv4Addr::new(1, 1, 1, 1);

        // 1. Standard 32-byte Windows ping + odd 33-byte payload
        for payload in [
            b"abcdefghijklmnopqrstuvwabcdefghi".as_slice(),
            b"odd-length-windows-ping-payload-1".as_slice(),
        ] {
            let req = make_ipv4_echo(src, dst, 128, 0x0400, 7, payload);
            assert!(is_icmp_packet(&req));
            let reply = handle_icmp_packet(&req, &cfg).expect("expected ICMPv4 Echo Reply");
            assert_eq!(reply[0] >> 4, 4);
            assert_eq!(internet_checksum(&reply[..20]), 0);
            assert_eq!(&reply[12..16], &dst.octets());
            assert_eq!(&reply[16..20], &src.octets());
            assert_eq!(reply[8], 64);
            assert_eq!(reply[9], IP_PROTO_ICMPV4);
            let icmp = &reply[20..];
            assert_eq!(icmp[0], ICMPV4_TYPE_ECHO_REPLY);
            assert_eq!(icmp[1], 0);
            assert_eq!(internet_checksum(icmp), 0);
            assert_eq!(&icmp[4..6], &0x0400u16.to_be_bytes());
            assert_eq!(&icmp[6..8], &7u16.to_be_bytes());
            assert_eq!(&icmp[8..], payload);
        }

        // 2. TTL = 1 triggers Time Exceeded from TUN_GATEWAY_V4 quoting original header + 8 bytes
        let req_ttl1 = make_ipv4_echo(src, dst, 1, 0x0500, 1, b"1234567890");
        let reply_ttl = handle_icmp_packet(&req_ttl1, &cfg).expect("expected Time Exceeded");
        assert_eq!(internet_checksum(&reply_ttl[..20]), 0);
        assert_eq!(&reply_ttl[12..16], &TUN_GATEWAY_V4.octets());
        assert_eq!(&reply_ttl[16..20], &src.octets());
        let icmp = &reply_ttl[20..];
        assert_eq!(icmp[0], ICMPV4_TYPE_TIME_EXCEEDED);
        assert_eq!(icmp[1], 0);
        assert_eq!(internet_checksum(icmp), 0);
        assert_eq!(&icmp[4..8], &[0, 0, 0, 0]);
        assert_eq!(&icmp[8..], &req_ttl1[..28]);
    }

    #[test]
    fn icmp_respects_fakeip_pool_and_rejects_invalid_packets() {
        let pool = Arc::new(FakeIpPool::new(&[]));
        let mapped_ip = pool.allocate("example.com");
        let unmapped_ip = Ipv4Addr::new(198, 18, 0, 99);
        let cfg = test_forwarder_config(Some(pool));
        let src = TUN_GATEWAY_V4;

        // Mapped FakeIP succeeds; unmapped FakeIP is dropped; TUN gateway always replies even with ttl=1.
        assert!(handle_icmp_packet(&make_ipv4_echo(src, mapped_ip, 64, 1, 1, b"ok"), &cfg).is_some());
        assert!(handle_icmp_packet(&make_ipv4_echo(src, unmapped_ip, 64, 1, 1, b"no"), &cfg).is_none());
        let gw_reply = handle_icmp_packet(&make_ipv4_echo(src, TUN_GATEWAY_V4, 1, 2, 3, b"gw"), &cfg)
            .expect("gateway ping with ttl=1 should return echo reply");
        assert_eq!(gw_reply[20], ICMPV4_TYPE_ECHO_REPLY);

        // Echo Reply (type 0) is never answered; corrupted checksum & multicast/broadcast are rejected.
        let mut echo_reply_in = gw_reply.clone();
        assert!(handle_icmp_packet(&echo_reply_in, &cfg).is_none());
        echo_reply_in[20] = ICMPV4_TYPE_ECHO_REQUEST; // corrupts checksum!
        assert!(handle_icmp_packet(&echo_reply_in, &cfg).is_none());
        assert!(
            handle_icmp_packet(
                &make_ipv4_echo(src, Ipv4Addr::new(224, 0, 0, 1), 64, 1, 1, b"mc"),
                &cfg
            )
            .is_none()
        );
        assert!(handle_icmp_packet(&[0x45, 0, 0, 20], &cfg).is_none());
    }

    #[test]
    fn handles_ipv6_icmp_echo_and_hop_limit_exceeded() {
        let cfg = test_forwarder_config(None);
        let src = TUN_GATEWAY_V6;
        let dst: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();

        let req = make_ipv6_echo(src, dst, 64, 0x0a0b, 3, b"v6-ping");
        assert!(is_icmp_packet(&req));
        let reply = handle_icmp_packet(&req, &cfg).expect("expected ICMPv6 Echo Reply");
        assert_eq!(reply[0] >> 4, 6);
        assert_eq!(reply[6], IP_PROTO_ICMPV6);
        assert_eq!(reply[7], 64);
        assert_eq!(&reply[8..24], &dst.octets());
        assert_eq!(&reply[24..40], &src.octets());
        let icmp = &reply[40..];
        assert_eq!(icmp[0], ICMPV6_TYPE_ECHO_REPLY);
        assert_eq!(icmp[1], 0);
        assert_eq!(icmpv6_checksum(dst, src, icmp), 0);
        assert_eq!(&icmp[8..], b"v6-ping");

        // Hop limit = 1 -> ICMPv6 Time Exceeded (type 3, code 0) from TUN_GATEWAY_V6
        let req_hl1 = make_ipv6_echo(src, dst, 1, 0x0a0b, 4, b"tracert6");
        let reply_hl = handle_icmp_packet(&req_hl1, &cfg).expect("expected ICMPv6 Time Exceeded");
        assert_eq!(&reply_hl[8..24], &TUN_GATEWAY_V6.octets());
        assert_eq!(&reply_hl[24..40], &src.octets());
        let icmp_hl = &reply_hl[40..];
        assert_eq!(icmp_hl[0], ICMPV6_TYPE_TIME_EXCEEDED);
        assert_eq!(icmp_hl[1], 0);
        assert_eq!(icmpv6_checksum(TUN_GATEWAY_V6, src, icmp_hl), 0);
        assert_eq!(&icmp_hl[4..8], &[0, 0, 0, 0]);
        assert_eq!(&icmp_hl[8..], &req_hl1[..]);
    }

    #[tokio::test]
    async fn tracks_over_128_concurrent_connections_without_eviction_and_bounds_closed_history() {
        let stats = Arc::new(ForwarderStats::with_max_sessions(2048));
        let mut live = Vec::with_capacity(500);

        for idx in 1..=500u64 {
            let dst: SocketAddr = format!("203.0.113.{}:443", (idx % 200) + 1)
                .parse()
                .unwrap();
            let (conn, notify) = stats.open_connection(
                "tcp",
                dst,
                Some("app.exe".to_owned()),
                Some("proxy".to_owned()),
                Some(format!("host-{idx}.example.com")),
            );
            conn.record_tx(&stats, idx * 10);
            conn.record_rx(&stats, idx * 20);
            live.push((conn, notify));
        }

        let listed = stats.connections();
        assert_eq!(listed.len(), 500, "all 500 concurrent connections must remain visible");
        assert!(listed.iter().all(|c| c.active));

        // Kill a specific high-ID connection (> 128) and verify signal arrives only there.
        assert_eq!(stats.kill_connections(Some(350)), 1);
        tokio::time::timeout(Duration::from_millis(200), live[349].1.notified())
            .await
            .expect("connection 350 notify must fire");

        // Close all 500 and verify closed_connections is capped at MAX_CLOSED_HISTORY (256).
        for (conn, _) in &live {
            stats.close_connection(conn.id);
        }
        assert!(stats.kill_switches.lock().unwrap().is_empty());
        assert!(stats.active_connections.lock().unwrap().is_empty());

        let after = stats.connections();
        assert_eq!(after.len(), MAX_CLOSED_HISTORY);
        assert!(after.iter().all(|c| !c.active));
        assert_eq!(after.first().unwrap().id, 500 - (MAX_CLOSED_HISTORY as u64) + 1);
        assert_eq!(after.last().unwrap().id, 500);
    }

    #[test]
    fn udp_nat_table_sweeps_closed_shrinks_capacity_and_evicts_oldest_idle_on_saturation() {
        let mut table = UdpNatTable::default();
        let t0 = tokio::time::Instant::now();
        let dst: SocketAddr = "1.1.1.1:443".parse().unwrap();

        // Fill table above 256 slots to trigger shrink after closing most entries.
        let mut live_keepers = Vec::new();
        for port in 1000..1320u16 {
            let local: SocketAddr = format!("198.18.0.1:{port}").parse().unwrap();
            let key = UdpNatKey::for_flow(local, dst);
            let (tx, rx) = mpsc::channel(UDP_NAT_CHANNEL_CAPACITY);
            table.insert(key, tx, t0);
            if port < 1010 {
                live_keepers.push(rx);
            } else {
                drop(rx);
            }
        }
        let cap_before = table.map.capacity();
        assert!(cap_before > 256);
        table.sweep();
        assert_eq!(table.len(), 10);
        assert!(table.map.capacity() < cap_before, "table capacity should shrink after bulk cleanup");

        // Saturate at max_udp_nat = 3 and test O(1) forwarding + LRU eviction after idle threshold.
        let mut capped = UdpNatTable::default();
        let mut rxs = Vec::new();
        for (idx, port) in [2000u16, 2001, 2002].into_iter().enumerate() {
            let local: SocketAddr = format!("198.18.0.1:{port}").parse().unwrap();
            let key = UdpNatKey::for_flow(local, dst);
            let (tx, rx) = mpsc::channel(UDP_NAT_CHANNEL_CAPACITY);
            let ts = t0 + Duration::from_secs(idx as u64);
            capped.insert(key, tx, ts);
            rxs.push((key, rx));
        }
        // Still within idle threshold -> saturated and refuses new entry.
        let fresh_t = t0 + Duration::from_secs(3);
        assert!(!capped.ensure_capacity(3, fresh_t));

        // Refresh key 0 so key 1 becomes the oldest idle >= 5s.
        let refresh_t = t0 + Duration::from_secs(6);
        assert!(matches!(
            capped.try_forward(rxs[0].0, dst, b"ping".to_vec(), refresh_t),
            UdpForwardOutcome::Forwarded
        ));
        assert!(capped.ensure_capacity(3, refresh_t));
        assert_eq!(capped.len(), 2);
        assert!(capped.map.contains_key(&rxs[0].0));
        assert!(!capped.map.contains_key(&rxs[1].0));
        assert!(capped.map.contains_key(&rxs[2].0));
        let _ = &live_keepers;
    }

    #[test]
    fn bypass_app_matches_bare_exe_and_udp_dns_truncates_with_tc_bit() {
        let cfg = ForwarderConfig {
            upstream: "127.0.0.1:10808".parse().unwrap(),
            dns_server: "1.1.1.1".parse().unwrap(),
            credentials: None,
            bypass_apps: vec!["WeChat.exe".to_owned(), r"C:\Apps\Game.exe".to_owned()],
            app_routes: Vec::new(),
            underlay_if_index: Some(1),
            dns_proxy: None,
            fake_ip: None,
            max_sessions: DEFAULT_MAX_SESSIONS,
        };
        assert!(cfg.is_bypass_app(r"C:\Program Files\Tencent\WeChat\wechat.exe"));
        assert!(cfg.is_bypass_app(r"c:/apps/game.exe"));
        assert!(!cfg.is_bypass_app(r"C:\Program Files\Other\game.exe"));

        let query = fakeip::build_a_query(0x1234, "example.com").unwrap();
        let mut oversized = vec![0u8; 1500];
        oversized[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        oversized[2] = 0x81; // QR=1, RD=1
        oversized[3] = 0x80; // RA=1
        oversized[4..6].copy_from_slice(&1u16.to_be_bytes());
        oversized[6..8].copy_from_slice(&20u16.to_be_bytes());
        let truncated = truncate_udp_dns_response(&query, oversized, 1372);
        assert!(truncated.len() <= 1372);
        assert_ne!(truncated[2] & 0x02, 0, "TC bit must be set on truncated UDP DNS reply");
        assert_eq!(u16::from_be_bytes([truncated[4], truncated[5]]), 1);
        assert_eq!(u16::from_be_bytes([truncated[6], truncated[7]]), 0);
    }
}
