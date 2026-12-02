use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use netd_netctl::{Journal, PacketDevice, RouteKey, RouteMonitor, WfpDnsGuard, WindowsNetwork};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tun2proxy::{ArgDns, Args, CancellationToken, ProxyParameters, ProxyType, UserKey};

const INIT_TIMEOUT: Duration = Duration::from_secs(4);
const ROUTE_DEBOUNCE: Duration = Duration::from_millis(350);
const ROUTE_RETRY_LIMIT: Duration = Duration::from_secs(5);
const ROUTE_METRIC: u32 = 0;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    upstream: SocketAddr,
    dns_server: IpAddr,
    username: Option<String>,
    password: Option<String>,
    #[serde(default)]
    strict_dns: bool,
}

impl Config {
    pub fn read(path: &Path) -> io::Result<Self> {
        let mut text = String::new();
        File::open(path)
            .map_err(|error| {
                io::Error::new(error.kind(), format!("read Netd configuration: {error}"))
            })?
            .take(16 * 1024 + 1)
            .read_to_string(&mut text)?;
        if text.len() > 16 * 1024 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "Netd configuration is too large",
            ));
        }
        // Parser errors can quote the input, which may include SOCKS5 credentials.
        let config: Self = toml::from_str(&text)
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid Netd configuration"))?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> io::Result<()> {
        let credentials_valid = match (&self.username, &self.password) {
            (None, None) => true,
            (Some(user), Some(pass)) => {
                (1..=255).contains(&user.len()) && (1..=255).contains(&pass.len())
            }
            _ => false,
        };
        if !credentials_valid {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "SOCKS5 username and password must both be set or omitted",
            ));
        }
        if self.upstream.port() == 0
            || self.upstream.ip().is_unspecified()
            || self.upstream.ip().is_multicast()
            || self.dns_server.is_unspecified()
            || self.dns_server.is_multicast()
            || self.dns_server.is_loopback()
            || self.dns_server == self.upstream.ip()
        {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid SOCKS5 upstream or DNS address",
            ));
        }
        Ok(())
    }

    fn credentials(&self) -> Option<UserKey> {
        self.username
            .as_ref()
            .zip(self.password.as_ref())
            .map(|(user, pass)| UserKey::new(user.clone(), pass.clone()))
    }

    pub async fn bypass_addresses(&self) -> io::Result<Vec<IpAddr>> {
        let auth = self
            .username
            .as_deref()
            .zip(self.password.as_deref());
        let relay = tokio::time::timeout(
            INIT_TIMEOUT,
            probe_socks5_udp_relay(self.upstream, auth),
        )
        .await
        .map_err(|_| {
            io::Error::new(ErrorKind::TimedOut, "SOCKS5 UDP ASSOCIATE probe timed out")
        })??;
        validate_relay(relay, self.dns_server)?;
        let mut bypass = vec![self.upstream.ip(), relay.ip()];
        bypass.retain(|ip| !ip.is_loopback());
        bypass.dedup();
        Ok(bypass)
    }

    pub fn dns_server(&self) -> IpAddr {
        self.dns_server
    }

    pub fn strict_dns(&self) -> bool {
        self.strict_dns
    }

    fn args(&self) -> Args {
        Args {
            proxy: ProxyParameters::new(
                ProxyType::Socks5,
                Some(self.upstream.into()),
                self.credentials(),
            ),
            dns: ArgDns::OverTcp,
            dns_addr: self.dns_server,
            ipv6_enabled: true,
            setup: false,
            exit_on_fatal_error: false,
            ..Default::default()
        }
    }
}

async fn probe_socks5_udp_relay(
    upstream: SocketAddr,
    credentials: Option<(&str, &str)>,
) -> io::Result<SocketAddr> {
    let mut stream = TcpStream::connect(upstream).await?;
    let method = if credentials.is_some() { 0x02 } else { 0x00 };
    stream.write_all(&[0x05, 0x01, method]).await?;

    let mut chosen = [0u8; 2];
    stream.read_exact(&mut chosen).await?;
    if chosen != [0x05, method] {
        return Err(io::Error::other(
            "SOCKS5 upstream rejected authentication method",
        ));
    }

    if let Some((username, password)) = credentials {
        let user_bytes = username.as_bytes();
        let pass_bytes = password.as_bytes();
        let mut auth = Vec::with_capacity(3 + user_bytes.len() + pass_bytes.len());
        auth.push(0x01);
        auth.push(user_bytes.len() as u8);
        auth.extend_from_slice(user_bytes);
        auth.push(pass_bytes.len() as u8);
        auth.extend_from_slice(pass_bytes);
        stream.write_all(&auth).await?;

        let mut auth_reply = [0u8; 2];
        stream.read_exact(&mut auth_reply).await?;
        if auth_reply != [0x01, 0x00] {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "SOCKS5 upstream rejected credentials",
            ));
        }
    }

    if upstream.is_ipv4() {
        stream
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
    } else {
        let mut request = [0u8; 22];
        request[0..4].copy_from_slice(&[0x05, 0x03, 0x00, 0x04]);
        stream.write_all(&request).await?;
    }

    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 || header[1] != 0x00 {
        return Err(io::Error::other("SOCKS5 upstream rejected UDP ASSOCIATE"));
    }

    let ip = match header[3] {
        0x01 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        0x04 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "SOCKS5 UDP relay must return an IP address",
            ));
        }
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(SocketAddr::new(ip, u16::from_be_bytes(port)))
}

fn validate_relay(relay: SocketAddr, dns: IpAddr) -> io::Result<()> {
    if relay.port() == 0
        || relay.ip().is_unspecified()
        || relay.ip().is_multicast()
        || relay.ip() == dns
    {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "SOCKS5 returned an unusable UDP relay endpoint",
        ));
    }
    Ok(())
}

pub struct Tunnel {
    interface: String,
    addresses: Vec<IpAddr>,
    bypasses: Vec<Bypass>,
    monitor: RouteMonitor,
    dns_guard: Option<WfpDnsGuard>,
    refresh: Option<Refresh>,
    started_at: Instant,
    cancel: CancellationToken,
    task: JoinHandle<tun2proxy::Result<usize>>,
    device_released: oneshot::Receiver<()>,
}

struct Bypass {
    key: RouteKey,
    owned: bool,
}

struct Refresh {
    since: Instant,
    due: Instant,
}

impl Tunnel {
    pub fn start(
        device: (PacketDevice, u16, oneshot::Receiver<()>),
        config: &Config,
        interface: String,
        addresses: Vec<IpAddr>,
    ) -> io::Result<Self> {
        let (device, mtu, device_released) = device;
        let monitor = RouteMonitor::new()?;
        let args = config.args();
        let cancel = CancellationToken::new();
        let task = tokio::spawn(tun2proxy::run(device, mtu, args, cancel.clone()));
        Ok(Self {
            interface,
            addresses,
            bypasses: Vec::new(),
            monitor,
            dns_guard: None,
            refresh: None,
            started_at: Instant::now(),
            cancel,
            task,
            device_released,
        })
    }

    pub fn failed(&self) -> bool {
        self.task.is_finished()
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn bypass_count(&self) -> usize {
        self.bypasses.len()
    }

    pub fn enable_strict_dns(&mut self) -> io::Result<()> {
        if self.dns_guard.is_none() {
            self.dns_guard = Some(WfpDnsGuard::enable(&self.interface)?);
        }
        Ok(())
    }

    pub async fn stop(mut self) {
        self.cancel.cancel();
        match tokio::time::timeout(Duration::from_secs(3), &mut self.task).await {
            Ok(Ok(Ok(_))) => {}
            Ok(Ok(Err(error))) => log::warn!("TUN forwarder stopped with an error: {error}"),
            Ok(Err(error)) => log::warn!("TUN forwarder task failed: {error}"),
            Err(_) => {
                self.task.abort();
                let _ = (&mut self.task).await;
                log::warn!("TUN forwarder exceeded its shutdown budget");
            }
        }
        // The IP stack owns the device in its own task. Wait for that task to
        // drop the session before synchronous adapter rollback.
        if !matches!(
            tokio::time::timeout(Duration::from_secs(2), &mut self.device_released).await,
            Ok(Ok(()))
        ) {
            log::warn!("Wintun device did not acknowledge shutdown");
        }
    }

    pub fn install_bypasses(
        &mut self,
        network: &mut WindowsNetwork,
        journal: &mut Journal,
    ) -> io::Result<()> {
        let excluded: Vec<_> = self
            .bypasses
            .iter()
            .filter(|row| row.owned)
            .map(|row| row.key.clone())
            .collect();
        let desired: Vec<_> = self
            .addresses
            .iter()
            .map(|&ip| network.bypass_route(ip, Some(&self.interface), &excluded))
            .collect::<io::Result<_>>()?;
        let mut new = Vec::new();
        for key in desired {
            let metric = network.route_metric(&key)?;
            let already_owned = self.bypasses.iter().any(|row| row.key == key && row.owned);
            if metric.is_none() {
                network.apply_route(journal, &key, Some(ROUTE_METRIC))?;
            }
            new.push(Bypass {
                key,
                owned: metric.is_none() || (metric == Some(ROUTE_METRIC) && already_owned),
            });
        }
        for row in self.bypasses.iter().filter(|row| row.owned) {
            if !new.iter().any(|current| current.key == row.key)
                && network.route_metric(&row.key)? == Some(ROUTE_METRIC)
            {
                network.apply_route(journal, &row.key, None)?;
            }
        }
        self.bypasses = new;
        Ok(())
    }

    pub fn refresh_routes(
        &mut self,
        network: &mut WindowsNetwork,
        journal: &mut Journal,
    ) -> io::Result<()> {
        let now = Instant::now();
        if self.monitor.take_change() {
            let refresh = self.refresh.get_or_insert(Refresh {
                since: now,
                due: now,
            });
            refresh.due = (now + ROUTE_DEBOUNCE).min(refresh.since + Duration::from_secs(1));
        }
        if self
            .refresh
            .as_ref()
            .is_none_or(|refresh| now < refresh.due)
        {
            return Ok(());
        }
        let refresh = self.refresh.take().unwrap();
        match self.install_bypasses(network, journal) {
            Ok(()) => Ok(()),
            Err(error)
                if error.kind() == ErrorKind::NetworkUnreachable
                    && now.duration_since(refresh.since) < ROUTE_RETRY_LIMIT =>
            {
                self.refresh = Some(Refresh {
                    since: refresh.since,
                    due: now + ROUTE_DEBOUNCE,
                });
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.task.abort();
    }
}

pub async fn wait_for_addresses(network: &WindowsNetwork, interface: &str) -> io::Result<()> {
    tokio::time::timeout(INIT_TIMEOUT, async {
        while !network.addresses_ready(interface)? {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    })
    .await
    .map_err(|_| {
        io::Error::new(
            ErrorKind::TimedOut,
            "Netd interface addresses did not become ready",
        )
    })?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_incomplete_credentials_and_unsafe_dns_addresses() {
        for text in [
            "upstream = '192.0.2.1:1080'\ndns_server = '192.0.2.53'\nusername = 'u'",
            "upstream = '192.0.2.1:1080'\ndns_server = '127.0.0.1'",
            "upstream = '192.0.2.1:1080'\ndns_server = '192.0.2.1'",
        ] {
            assert!(toml::from_str::<Config>(text).unwrap().validate().is_err());
        }
    }

    #[tokio::test]
    async fn udp_probe_accepts_the_numeric_endpoint_from_a_local_upstream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = server.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request[0..4], [5, 3, 0, 1]);
            let address = [5, 0, 0, 1, 192, 0, 2, 11, 4, 56];
            stream.write_all(&address).await.unwrap();
        });
        let config = Config {
            upstream,
            dns_server: "192.0.2.53".parse().unwrap(),
            username: None,
            password: None,
            strict_dns: false,
        };
        assert_eq!(
            config.bypass_addresses().await.unwrap(),
            ["192.0.2.11".parse::<IpAddr>().unwrap()]
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn udp_probe_supports_username_password_auth_and_ipv6_relay() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = server.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 2]);
            stream.write_all(&[5, 2]).await.unwrap();

            let mut auth = [0; 9];
            stream.read_exact(&mut auth).await.unwrap();
            assert_eq!(&auth, b"\x01\x03bob\x03pwd");
            stream.write_all(&[1, 0]).await.unwrap();

            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request[0..4], [5, 3, 0, 1]);

            let mut reply = [0u8; 22];
            reply[0..4].copy_from_slice(&[5, 0, 0, 4]);
            reply[4..20].copy_from_slice(&"2001:db8::9".parse::<Ipv6Addr>().unwrap().octets());
            reply[20..22].copy_from_slice(&1080u16.to_be_bytes());
            stream.write_all(&reply).await.unwrap();
        });
        let config = Config {
            upstream,
            dns_server: "192.0.2.53".parse().unwrap(),
            username: Some("bob".to_owned()),
            password: Some("pwd".to_owned()),
            strict_dns: false,
        };
        assert_eq!(
            config.bypass_addresses().await.unwrap(),
            ["2001:db8::9".parse::<IpAddr>().unwrap()]
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn udp_probe_rejects_domain_relay_endpoint() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = server.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            stream.write_all(&[5, 0, 0, 3, 4, b't', b'e', b's', b't', 4, 56]).await.unwrap();
        });
        let config = Config {
            upstream,
            dns_server: "192.0.2.53".parse().unwrap(),
            username: None,
            password: None,
            strict_dns: false,
        };
        let error = config.bypass_addresses().await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        server.await.unwrap();
    }
}
