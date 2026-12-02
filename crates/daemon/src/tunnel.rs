use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use netd_netctl::{Journal, PacketDevice, RouteKey, RouteMonitor, WfpDnsGuard, WindowsNetwork};
use serde::Deserialize;
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::forwarder::{ForwarderConfig, ForwarderHandle, TrafficSnapshot, start_forwarder};
use crate::sidecar_manager::SidecarConfig;
use crate::socks5;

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
    #[serde(default)]
    dns_bypass_apps: Vec<String>,
    #[serde(default)]
    bypass_cidrs: Vec<String>,
    pub sidecar: Option<SidecarConfig>,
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
        if let Some(sidecar) = &self.sidecar {
            sidecar.validate()?;
        }
        for app in &self.dns_bypass_apps {
            if !Path::new(app).is_absolute() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "dns_bypass_apps entries must be absolute executable paths",
                ));
            }
        }
        for cidr in &self.bypass_cidrs {
            let _ = parse_bypass_cidr(cidr)?;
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

    fn forwarder_config(&self) -> ForwarderConfig {
        ForwarderConfig {
            upstream: self.upstream,
            dns_server: self.dns_server,
            credentials: self
                .username
                .as_ref()
                .zip(self.password.as_ref())
                .map(|(user, pass)| (user.clone(), pass.clone())),
        }
    }

    pub async fn bypass_targets(&self) -> io::Result<Vec<(IpAddr, u8)>> {
        let auth = self
            .username
            .as_deref()
            .zip(self.password.as_deref());
        let (_, relay) = tokio::time::timeout(
            INIT_TIMEOUT,
            socks5::udp_associate(self.upstream, auth),
        )
        .await
        .map_err(|_| {
            io::Error::new(ErrorKind::TimedOut, "SOCKS5 UDP ASSOCIATE probe timed out")
        })??;
        validate_relay(relay, self.dns_server)?;
        let mut targets: Vec<(IpAddr, u8)> = Vec::new();
        for ip in [self.upstream.ip(), relay.ip()]
            .into_iter()
            .chain(
                self.sidecar
                    .iter()
                    .flat_map(|s| s.extra_bypass_ips.iter().copied()),
            )
        {
            if !ip.is_loopback() {
                let prefix = if ip.is_ipv4() { 32 } else { 128 };
                if !targets.contains(&(ip, prefix)) {
                    targets.push((ip, prefix));
                }
            }
        }
        for cidr in &self.bypass_cidrs {
            let entry = parse_bypass_cidr(cidr)?;
            if !targets.contains(&entry) {
                targets.push(entry);
            }
        }
        Ok(targets)
    }

    pub fn dns_server(&self) -> IpAddr {
        self.dns_server
    }

    pub fn strict_dns(&self) -> bool {
        self.strict_dns
    }

    pub fn dns_bypass_apps(&self) -> &[String] {
        &self.dns_bypass_apps
    }

}

fn parse_bypass_cidr(value: &str) -> io::Result<(IpAddr, u8)> {
    let (ip_str, prefix_str) = value.split_once('/').ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidData,
            "bypass_cidrs entries must use CIDR notation (e.g. 192.168.0.0/16)",
        )
    })?;
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid IP in bypass_cidrs"))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid prefix in bypass_cidrs"))?;
    let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
    // Must be more specific than Netd's /1 TUN routes.
    if prefix < 2 || prefix > max_prefix {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "bypass_cidrs prefix must be between 2 and address width",
        ));
    }
    let masked = match ip {
        IpAddr::V4(v4) => {
            let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let mask = u128::MAX.checked_shl(u32::from(128 - prefix)).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    };
    if masked.is_loopback() || masked.is_multicast() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "bypass_cidrs cannot target loopback or multicast ranges",
        ));
    }
    Ok((masked, prefix))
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
    targets: Vec<(IpAddr, u8)>,
    bypasses: Vec<Bypass>,
    monitor: RouteMonitor,
    dns_guard: Option<WfpDnsGuard>,
    refresh: Option<Refresh>,
    started_at: Instant,
    forwarder: ForwarderHandle,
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
        targets: Vec<(IpAddr, u8)>,
    ) -> io::Result<Self> {
        let (device, mtu, device_released) = device;
        let monitor = RouteMonitor::new()?;
        let forwarder = start_forwarder(device, mtu, &config.forwarder_config())?;
        Ok(Self {
            interface,
            targets,
            bypasses: Vec::new(),
            monitor,
            dns_guard: None,
            refresh: None,
            started_at: Instant::now(),
            forwarder,
            device_released,
        })
    }

    pub fn failed(&self) -> bool {
        self.forwarder.is_finished()
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn bypass_count(&self) -> usize {
        self.bypasses.len()
    }

    pub fn strict_dns_enabled(&self) -> bool {
        self.dns_guard.is_some()
    }

    pub fn traffic(&self) -> TrafficSnapshot {
        self.forwarder.traffic()
    }

    pub fn enable_strict_dns(&mut self, bypass_apps: &[String]) -> io::Result<()> {
        if self.dns_guard.is_none() {
            self.dns_guard = Some(WfpDnsGuard::enable(&self.interface, bypass_apps)?);
        }
        Ok(())
    }

    pub async fn stop(mut self) {
        self.forwarder.stop().await;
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
            .targets
            .iter()
            .map(|&(ip, prefix)| network.bypass_cidr(ip, prefix, Some(&self.interface), &excluded))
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
            dns_bypass_apps: Vec::new(),
            bypass_cidrs: Vec::new(),
            sidecar: None,
        };
        assert_eq!(
            config.bypass_targets().await.unwrap(),
            [("192.0.2.11".parse::<IpAddr>().unwrap(), 32)]
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn udp_probe_supports_username_password_auth_and_ipv6_relay() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use std::net::Ipv6Addr;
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
            dns_bypass_apps: Vec::new(),
            bypass_cidrs: Vec::new(),
            sidecar: None,
        };
        assert_eq!(
            config.bypass_targets().await.unwrap(),
            [("2001:db8::9".parse::<IpAddr>().unwrap(), 128)]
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
            dns_bypass_apps: Vec::new(),
            bypass_cidrs: Vec::new(),
            sidecar: None,
        };
        let error = config.bypass_targets().await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        server.await.unwrap();
    }

    #[test]
    fn parses_and_masks_bypass_cidrs_and_rejects_broad_or_invalid_entries() {
        assert_eq!(
            parse_bypass_cidr("192.168.1.42/16").unwrap(),
            ("192.168.0.0".parse::<IpAddr>().unwrap(), 16)
        );
        assert_eq!(
            parse_bypass_cidr("fc00:1234::1/7").unwrap(),
            ("fc00::".parse::<IpAddr>().unwrap(), 7)
        );
        for bad in ["0.0.0.0/0", "0.0.0.0/1", "127.0.0.0/8", "192.168.1.1", "10.0.0.0/33"] {
            assert!(parse_bypass_cidr(bad).is_err(), "expected error for {bad}");
        }
    }
}
