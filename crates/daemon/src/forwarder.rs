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
        self.bypass_apps.iter().any(|entry| {
            let e = entry.trim().replace('/', "\\");
            !e.is_empty() && e.eq_ignore_ascii_case(&norm)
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

const MAX_TRACKED_CONNECTIONS: usize = 128;

#[derive(Default)]
pub struct ForwarderStats {
    active_sessions: AtomicUsize,
    max_sessions: AtomicUsize,
    dropped_sessions: AtomicU64,
    warned_saturation: AtomicBool,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    next_conn_id: AtomicU64,
    connections: StdMutex<VecDeque<ConnectionEntry>>,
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
        self.connections
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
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

    fn open_connection(
        &self,
        protocol: &str,
        destination: SocketAddr,
        process_name: Option<String>,
        route: Option<String>,
        host: Option<String>,
    ) -> (u64, Arc<Notify>) {
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1;
        if let Ok(mut q) = self.connections.lock() {
            if q.len() >= MAX_TRACKED_CONNECTIONS {
                // Prefer evicting closed entries so live ones stay killable/visible.
                if let Some(pos) = q.iter().position(|e| !e.active) {
                    q.remove(pos);
                } else {
                    q.pop_front();
                }
            }
            q.push_back(ConnectionEntry {
                id,
                protocol: protocol.to_owned(),
                destination: destination.to_string(),
                active: true,
                tx_bytes: 0,
                rx_bytes: 0,
                process_name,
                host,
                route,
                rule: None,
            });
        }
        let notify = Arc::new(Notify::new());
        if let Ok(mut map) = self.kill_switches.lock() {
            map.insert(id, notify.clone());
        }
        (id, notify)
    }

    fn set_conn_host(&self, id: u64, host: String) {
        if let Ok(mut q) = self.connections.lock() {
            if let Some(entry) = q.iter_mut().rev().find(|e| e.id == id) {
                if entry.host.is_none() {
                    entry.host = Some(host);
                }
            }
        }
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
        if let Ok(mut map) = self.kill_switches.lock() {
            map.remove(&id);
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
    let (conn_id, kill_notify) = stats.open_connection(
        "tcp",
        target,
        owner.as_ref().map(|p| p.name.clone()),
        route_label,
        fake_domain.clone(),
    );
    let _conn_guard = ConnCloseGuard {
        stats: stats.clone(),
        conn_id,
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
    pump_bidirectional_tracked(local, remote, stats, Some(conn_id), Some(kill_notify)).await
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
    conn_id: Option<u64>,
    kill_notify: Option<Arc<Notify>>,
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
        let mut sniffed = false;
        loop {
            let n = local_rx.read(&mut buf).await?;
            if n == 0 {
                let _ = tokio::time::timeout(Duration::from_secs(2), remote_tx.shutdown()).await;
                return Ok::<(), io::Error>(());
            }
            if !sniffed {
                sniffed = true;
                if let (Some(id), Some(host)) = (conn_id, sniff_client_host(&buf[..n])) {
                    tx_stats.set_conn_host(id, host);
                }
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
    let mut nat: HashMap<UdpNatKey, mpsc::Sender<(SocketAddr, Vec<u8>)>> = HashMap::new();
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

                nat.retain(|_, sender| !sender.is_closed());
                let nat_key = UdpNatKey::for_flow(local_addr, remote_addr);
                let payload = if let Some(sender) = nat.get(&nat_key) {
                    match sender.try_send((remote_addr, payload)) {
                        Ok(()) => continue,
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            // Backpressure: drop only this datagram and keep the live NAT association intact.
                            continue;
                        }
                        Err(mpsc::error::TrySendError::Closed((_, p))) => {
                            nat.remove(&nat_key);
                            p
                        }
                    }
                } else {
                    payload
                };
                if nat.len() >= max_udp_nat || tasks.len() >= max_sessions {
                    stats.record_dropped();
                    continue;
                }

                let (pkt_tx, pkt_rx) = mpsc::channel(256);
                let _ = pkt_tx.try_send((remote_addr, payload));
                nat.insert(nat_key, pkt_tx);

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
    let (conn_id, kill_notify) = stats.open_connection(
        "udp",
        first_remote,
        owner.as_ref().map(|p| p.name.clone()),
        route_label,
        first_fake_host,
    );
    let _conn_guard = ConnCloseGuard {
        stats: stats.clone(),
        conn_id,
    };

    if bypass_direct {
        let is_v6 = first_remote.is_ipv6();
        let std_sock = netd_netctl::bind_udp_direct_on_interface(is_v6, live_if_idx)?;
        let socket = TokioUdpSocket::from_std(std_sock)?;
        let mut remote_buf = vec![0u8; 65535];
        let mut real_to_fake: HashMap<SocketAddr, SocketAddr> = HashMap::new();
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
                        Some(Some(host)) => match resolve_real_ipv4(&host, &config).await {
                            Ok(real_ip) => {
                                let real = SocketAddr::new(IpAddr::V4(real_ip), dst.port());
                                real_to_fake.insert(real, dst);
                                real
                            }
                            Err(_) => continue,
                        },
                        Some(None) => continue,
                        None => dst,
                    };
                    if send_dst.is_ipv6() != is_v6 {
                        continue;
                    }
                    socket.send_to(&payload, send_dst).await?;
                    stats.record_conn_tx(conn_id, payload.len() as u64);
                }
                recv_res = socket.recv_from(&mut remote_buf) => {
                    let (n, src_addr) = match recv_res {
                        Ok(v) => v,
                        Err(error) if error.raw_os_error() == Some(10054) => continue,
                        Err(error) => return Err(error),
                    };
                    let mapped_src = real_to_fake.get(&src_addr).copied().unwrap_or(src_addr);
                    let msg: UdpMsg = (remote_buf[..n].to_vec(), mapped_src, local_addr);
                    if udp_tx.lock().await.send(msg).await.is_err() {
                        break;
                    }
                    stats.record_conn_rx(conn_id, n as u64);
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

    let mut remote_buf = vec![0u8; 65535];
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
                stats.record_conn_tx(conn_id, payload.len() as u64);
            }
            recv_res = socket.recv(&mut remote_buf) => {
                let n = match recv_res {
                    Ok(n) => n,
                    // Windows surfaces ICMP Port Unreachable on connected UDP sockets as WSAECONNRESET (10054).
                    Err(error) if error.raw_os_error() == Some(10054) => continue,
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
                    stats.record_conn_rx(conn_id, payload.len() as u64);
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

    let mut sink = udp_tx.lock().await;
    sink.send((resp.clone(), remote_addr, local_addr)).await?;
    stats.record_rx(resp.len() as u64);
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
}
