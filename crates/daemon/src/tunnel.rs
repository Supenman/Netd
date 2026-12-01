use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use netd_netctl::{Journal, PacketDevice, RouteKey, RouteMonitor, WindowsNetwork};
use serde::Deserialize;
use socks5_impl::client::SocksDatagram;
use tokio::net::{TcpStream, UdpSocket};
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
        let relay = tokio::time::timeout(INIT_TIMEOUT, async {
            let stream = TcpStream::connect(self.upstream).await?;
            let bind = if self.upstream.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let datagram = SocksDatagram::udp_associate(
                stream,
                UdpSocket::bind(bind).await?,
                self.credentials(),
            )
            .await
            .map_err(|_| io::Error::other("SOCKS5 upstream rejected UDP ASSOCIATE"))?;
            SocketAddr::try_from(datagram.proxy_addr()).map_err(|_| {
                io::Error::new(
                    ErrorKind::InvalidData,
                    "SOCKS5 UDP relay must return an IP address",
                )
            })
        })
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
    refresh: Option<Refresh>,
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
            refresh: None,
            cancel,
            task,
            device_released,
        })
    }

    pub fn failed(&self) -> bool {
        self.task.is_finished()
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
        };
        assert_eq!(
            config.bypass_addresses().await.unwrap(),
            ["192.0.2.11".parse::<IpAddr>().unwrap()]
        );
        server.await.unwrap();
    }
}
