use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use netd_netctl::{Journal, PacketDevice, RouteKey, RouteMonitor, WfpDnsGuard, WfpExitLock, WindowsNetwork};
use serde::Deserialize;
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::fakeip::FakeIpPool;
use crate::forwarder::{AppRoute, ForwarderConfig, ForwarderHandle, TrafficSnapshot, start_forwarder};
use crate::sidecar_manager::SidecarConfig;
use crate::socks5;

const INIT_TIMEOUT: Duration = Duration::from_secs(4);
const ROUTE_DEBOUNCE: Duration = Duration::from_millis(350);
const ROUTE_RETRY_LIMIT: Duration = Duration::from_secs(5);
const POWER_RESUME_DEBOUNCE: Duration = Duration::from_millis(800);
const POWER_RESUME_RETRY_LIMIT: Duration = Duration::from_secs(15);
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
    exit_lock: bool,
    #[serde(default)]
    dns_bypass_apps: Vec<String>,
    #[serde(default)]
    app_routes: Vec<AppRoute>,
    #[serde(default)]
    bypass_cidrs: Vec<String>,
    #[serde(default)]
    auto_bypass_lan: bool,
    #[serde(default)]
    fake_ip: bool,
    #[serde(default)]
    fake_ip_excludes: Vec<String>,
    #[serde(default)]
    dns_proxy: Option<SocketAddr>,
    #[serde(default = "default_max_sessions")]
    max_sessions: usize,
    pub sidecar: Option<SidecarConfig>,
}

const fn default_max_sessions() -> usize {
    crate::forwarder::DEFAULT_MAX_SESSIONS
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
        Self::parse_and_validate(&text)
    }

    pub fn parse_and_validate(text: &str) -> io::Result<Self> {
        if text.len() > 16 * 1024 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "Netd configuration is too large",
            ));
        }
        // Parser errors can quote the input, which may include SOCKS5 credentials.
        let config: Self = toml::from_str(text)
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
        if !(256..=8192).contains(&self.max_sessions) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "max_sessions must be between 256 and 8192",
            ));
        }
        if let Some(sidecar) = &self.sidecar {
            sidecar.validate()?;
        }
        let mut app_ports = std::collections::HashSet::new();
        if !self.app_routes.is_empty() && (!self.upstream.ip().is_loopback() || self.sidecar.is_none()) {
            return Err(io::Error::new(ErrorKind::InvalidInput, "app routes require a managed loopback core"));
        }
        for route in &self.app_routes {
            if !(11000..11128).contains(&route.port)
                || self.upstream.port() == route.port
                || self.upstream.port().checked_add(1) == Some(route.port)
                || self.dns_proxy.is_some_and(|dns| dns.port() == route.port)
                || !app_ports.insert(route.port)
                || route.apps.is_empty()
                || route.apps.iter().any(|app| app.trim().is_empty() || app.chars().any(char::is_control))
            {
                return Err(io::Error::new(ErrorKind::InvalidInput, "invalid application route"));
            }
        }
        for app in &self.dns_bypass_apps {
            let trimmed = app.trim();
            let is_abs = Path::new(trimmed).is_absolute();
            let is_bare_exe = !trimmed.is_empty()
                && !trimmed.contains(['/', '\\', ':', '\0'])
                && !trimmed.chars().any(char::is_control)
                && trimmed.to_ascii_lowercase().ends_with(".exe");
            if !is_abs && !is_bare_exe {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "dns_bypass_apps entries must be absolute executable paths or .exe process names",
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

    fn forwarder_config(&self, underlay_if_index: Option<u32>) -> ForwarderConfig {
        let fake_ip = if self.fake_ip {
            Some(Arc::new(FakeIpPool::new(&self.fake_ip_excludes)))
        } else {
            None
        };
        ForwarderConfig {
            upstream: self.upstream,
            dns_server: self.dns_server,
            credentials: self
                .username
                .as_ref()
                .zip(self.password.as_ref())
                .map(|(user, pass)| (user.clone(), pass.clone())),
            bypass_apps: self.dns_bypass_apps.clone(),
            app_routes: self.app_routes.clone(),
            underlay_if_index,
            dns_proxy: self.dns_proxy,
            fake_ip,
            max_sessions: self.max_sessions,
        }
    }

    pub async fn bypass_targets(&self) -> io::Result<Vec<BypassTarget>> {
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
        tokio::time::timeout(INIT_TIMEOUT, async {
            for route in &self.app_routes {
                let listener = SocketAddr::from((Ipv4Addr::LOCALHOST, route.port));
                tokio::net::TcpStream::connect(listener).await
                    .map_err(|error| io::Error::new(error.kind(), format!("application listener {listener}: {error}")))?;
            }
            Ok::<(), io::Error>(())
        }).await.map_err(|_| {
            io::Error::new(ErrorKind::TimedOut, "application listener readiness probe timed out")
        })??;
        let mut targets: Vec<BypassTarget> = Vec::new();
        for ip in [self.upstream.ip(), relay.ip()] {
            if !ip.is_loopback() {
                let prefix = if ip.is_ipv4() { 32 } else { 128 };
                let target = BypassTarget { ip, prefix, required: true };
                if !targets.iter().any(|t| t.ip == ip && t.prefix == prefix) {
                    targets.push(target);
                }
            }
        }
        let extra_ips: Vec<IpAddr> = self
            .sidecar
            .iter()
            .flat_map(|s| s.extra_bypass_ips.iter().copied())
            .filter(|ip| !ip.is_loopback())
            .collect();
        for target in build_extra_bypass_targets(&extra_ips) {
            if !targets.iter().any(|t| t.ip == target.ip && t.prefix == target.prefix) {
                targets.push(target);
            }
        }
        let lan_defaults: &[&str] = if self.auto_bypass_lan {
            &[
                "10.0.0.0/8",
                "100.64.0.0/10",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "fc00::/7",
            ]
        } else {
            &[]
        };
        for (cidr, required) in lan_defaults
            .iter()
            .map(|c| (*c, false))
            .chain(self.bypass_cidrs.iter().map(|c| (c.as_str(), false)))
        {
            let (ip, prefix) = parse_bypass_cidr(cidr)?;
            if !targets.iter().any(|t| t.ip == ip && t.prefix == prefix) {
                targets.push(BypassTarget { ip, prefix, required });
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

    pub fn exit_lock(&self) -> bool {
        self.exit_lock
    }

    pub fn dns_bypass_apps(&self) -> &[String] {
        &self.dns_bypass_apps
    }

}

fn build_extra_bypass_targets(extra_ips: &[IpAddr]) -> Vec<BypassTarget> {
    let has_ipv4 = extra_ips.iter().any(IpAddr::is_ipv4);
    let mut out = Vec::new();
    for &ip in extra_ips {
        if ip.is_loopback() {
            continue;
        }
        let prefix = if ip.is_ipv4() { 32 } else { 128 };
        // On IPv4-only networks (or when roaming from dual-stack Wi-Fi to IPv4-only hotspot),
        // an unreachable AAAA record must not abort TUN startup or block IPv4 route refresh.
        let required = ip.is_ipv4() || !has_ipv4;
        if !out.iter().any(|t: &BypassTarget| t.ip == ip && t.prefix == prefix) {
            out.push(BypassTarget { ip, prefix, required });
        }
    }
    out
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BypassTarget {
    pub ip: IpAddr,
    pub prefix: u8,
    pub required: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshReason {
    RouteChange,
    PowerResume,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshOutcome {
    NoChange,
    Rebound { alias: String, power_resume: bool },
    ResumedSameUnderlay { alias: Option<String> },
    NeedsTunnelRebuild { reason: String },
}

pub(crate) fn compute_refresh_backoff(elapsed: Duration, reason: RefreshReason) -> Duration {
    let limit = match reason {
        RefreshReason::RouteChange => ROUTE_RETRY_LIMIT,
        RefreshReason::PowerResume => POWER_RESUME_RETRY_LIMIT,
    };
    if elapsed < limit {
        ROUTE_DEBOUNCE
    } else {
        Duration::from_secs(2)
    }
}

pub(crate) fn classify_underlay_transition(
    prev_alias: Option<&str>,
    new_alias: Option<&str>,
    reason: RefreshReason,
) -> RefreshOutcome {
    if let Some(alias) = new_alias {
        let changed = prev_alias.is_none_or(|prev| !prev.eq_ignore_ascii_case(alias));
        if changed {
            return RefreshOutcome::Rebound {
                alias: alias.to_owned(),
                power_resume: reason == RefreshReason::PowerResume,
            };
        }
    }
    match reason {
        RefreshReason::PowerResume => RefreshOutcome::ResumedSameUnderlay {
            alias: new_alias.map(str::to_owned),
        },
        RefreshReason::RouteChange => RefreshOutcome::NoChange,
    }
}

pub struct Tunnel {
    interface: String,
    dns_server: IpAddr,
    ipv6_enabled: bool,
    targets: Vec<BypassTarget>,
    bypasses: Vec<Bypass>,
    wfp_apps: Vec<String>,
    monitor: RouteMonitor,
    dns_guard: Option<WfpDnsGuard>,
    exit_lock: Option<WfpExitLock>,
    refresh: Option<Refresh>,
    started_at: Instant,
    underlay_alias: Option<String>,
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
    reason: RefreshReason,
}

impl Tunnel {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        device: (PacketDevice, u16, oneshot::Receiver<()>),
        config: &Config,
        interface: String,
        ipv6_enabled: bool,
        targets: Vec<BypassTarget>,
        underlay_if_index: Option<u32>,
        underlay_alias: Option<String>,
    ) -> io::Result<Self> {
        let (device, mtu, device_released) = device;
        let monitor = RouteMonitor::new()?;
        let forwarder = start_forwarder(device, mtu, &config.forwarder_config(underlay_if_index))?;
        Ok(Self {
            interface,
            dns_server: config.dns_server(),
            ipv6_enabled,
            targets,
            bypasses: Vec::new(),
            wfp_apps: Vec::new(),
            monitor,
            dns_guard: None,
            exit_lock: None,
            refresh: None,
            started_at: Instant::now(),
            underlay_alias,
            forwarder,
            device_released,
        })
    }

    pub fn set_ipv6_enabled(&mut self, enabled: bool) {
        self.ipv6_enabled = enabled;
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

    pub fn exit_lock_enabled(&self) -> bool {
        self.exit_lock.is_some()
    }

    pub fn enable_exit_lock(&mut self, bypass_apps: &[String]) -> io::Result<()> {
        self.wfp_apps = bypass_apps.to_vec();
        if self.exit_lock.is_none() {
            let cidrs: Vec<(IpAddr, u8)> = self.targets.iter().map(|t| (t.ip, t.prefix)).collect();
            self.exit_lock = Some(WfpExitLock::enable(&self.interface, &cidrs, bypass_apps)?);
        }
        Ok(())
    }

    pub fn traffic(&self) -> TrafficSnapshot {
        self.forwarder.traffic()
    }

    pub fn connections(&self) -> Vec<netd_protocol::ConnectionEntry> {
        self.forwarder.connections()
    }

    pub fn kill_connections(&self, id: Option<u64>) -> usize {
        self.forwarder.kill_connections(id)
    }

    pub fn enable_strict_dns(&mut self, bypass_apps: &[String]) -> io::Result<()> {
        self.wfp_apps = bypass_apps.to_vec();
        if self.dns_guard.is_none() {
            self.dns_guard = Some(WfpDnsGuard::enable(&self.interface, bypass_apps)?);
        }
        Ok(())
    }

    pub fn rebuild_wfp(&mut self) -> io::Result<()> {
        if self.dns_guard.is_some() {
            let next = WfpDnsGuard::enable(&self.interface, &self.wfp_apps)?;
            self.dns_guard = Some(next);
        }
        if self.exit_lock.is_some() {
            let cidrs: Vec<(IpAddr, u8)> = self.targets.iter().map(|t| (t.ip, t.prefix)).collect();
            let next = WfpExitLock::enable(&self.interface, &cidrs, &self.wfp_apps)?;
            self.exit_lock = Some(next);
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
        let mut desired = Vec::new();
        for target in &self.targets {
            match network.bypass_cidr(target.ip, target.prefix, Some(&self.interface), &excluded) {
                Ok(route) => desired.push(route),
                Err(error)
                    if !target.required && error.kind() == ErrorKind::NetworkUnreachable => {}
                Err(error) => return Err(error),
            }
        }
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
            if !new.iter().any(|current| current.key == row.key) {
                match network.route_metric(&row.key) {
                    Ok(Some(ROUTE_METRIC)) => {
                        if let Err(err) = network.apply_route(journal, &row.key, None) {
                            log::debug!("ignoring stale bypass route removal error: {err}");
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        log::debug!("ignoring stale bypass route lookup error: {err}");
                    }
                }
            }
        }
        self.bypasses = new;
        Ok(())
    }

    pub fn trigger_power_resume_refresh(&mut self) {
        let now = Instant::now();
        let since = self.refresh.as_ref().map_or(now, |r| r.since);
        self.refresh = Some(Refresh {
            since,
            due: now + POWER_RESUME_DEBOUNCE,
            reason: RefreshReason::PowerResume,
        });
    }

    pub fn refresh_routes(
        &mut self,
        network: &mut WindowsNetwork,
        journal: &mut Journal,
    ) -> io::Result<RefreshOutcome> {
        let now = Instant::now();
        if self.monitor.take_change() {
            let refresh = self.refresh.get_or_insert(Refresh {
                since: now,
                due: now,
                reason: RefreshReason::RouteChange,
            });
            refresh.due = (now + ROUTE_DEBOUNCE).min(refresh.since + Duration::from_secs(1));
        }
        if self
            .refresh
            .as_ref()
            .is_none_or(|refresh| now < refresh.due)
        {
            return Ok(RefreshOutcome::NoChange);
        }
        let refresh = self.refresh.take().unwrap();
        let prev_bypass_keys: Vec<RouteKey> = self.bypasses.iter().map(|b| b.key.clone()).collect();
        match self.install_bypasses(network, journal) {
            Ok(()) => {
                let bypasses_changed = self.bypasses.len() != prev_bypass_keys.len()
                    || self
                        .bypasses
                        .iter()
                        .zip(&prev_bypass_keys)
                        .any(|(cur, prev)| cur.key != *prev);
                let new_idx = network.underlay_interface_index(Some(&self.interface)).ok();
                self.forwarder.set_underlay_if_index(new_idx);
                match network.addresses_ready(&self.interface, self.ipv6_enabled) {
                    Ok(true) => {}
                    Ok(false) => {
                        return Ok(RefreshOutcome::NeedsTunnelRebuild {
                            reason: "Wintun interface addresses missing after network/power change".to_owned(),
                        });
                    }
                    Err(error) if error.kind() == ErrorKind::NotFound => {
                        return Ok(RefreshOutcome::NeedsTunnelRebuild {
                            reason: format!("Wintun interface disappeared after network/power change: {error}"),
                        });
                    }
                    Err(error) => return Err(error),
                }
                if refresh.reason == RefreshReason::PowerResume || bypasses_changed {
                    if network.verify_and_restore_tunnel_routes(
                        journal,
                        &self.interface,
                        self.ipv6_enabled,
                    )? {
                        log::info!("restored missing /1 TUN routes after network/power change");
                    }
                    if network.verify_and_restore_dns(
                        journal,
                        &self.interface,
                        self.dns_server,
                        self.ipv6_enabled,
                    )? {
                        log::info!("restored Netd Wintun DNS settings after network/power change");
                    }
                    if refresh.reason == RefreshReason::PowerResume {
                        if let Err(error) = self.rebuild_wfp() {
                            return Ok(RefreshOutcome::NeedsTunnelRebuild {
                                reason: format!("WFP rebuild failed after resume: {error}"),
                            });
                        }
                    }
                }
                let new_alias = network.underlay_interface_alias(Some(&self.interface)).ok();
                let mut outcome = classify_underlay_transition(
                    self.underlay_alias.as_deref(),
                    new_alias.as_deref(),
                    refresh.reason,
                );
                // Even when the physical adapter alias stays "Wi-Fi" (e.g. roaming between
                // Wi-Fi APs or Modern Standby S0ix wake with a new DHCP gateway), a changed
                // bypass route next-hop means old TCP/UDP sockets must be flushed and rebound.
                if matches!(outcome, RefreshOutcome::NoChange) && bypasses_changed {
                    if let Some(alias) = new_alias.clone().or_else(|| self.underlay_alias.clone()) {
                        outcome = RefreshOutcome::Rebound {
                            alias,
                            power_resume: false,
                        };
                    }
                }
                if let Some(alias) = new_alias
                    && self
                        .underlay_alias
                        .as_deref()
                        .is_none_or(|prev| !prev.eq_ignore_ascii_case(&alias))
                {
                    log::info!(
                        "physical underlay interface changed: {:?} -> `{alias}`",
                        self.underlay_alias
                    );
                    self.underlay_alias = Some(alias);
                }
                Ok(outcome)
            }
            Err(error) if error.kind() == ErrorKind::NetworkUnreachable => {
                // Keep tunnel & WFP Kill Switch engaged while Wi-Fi / DHCP recovers after sleep/roaming.
                let backoff = compute_refresh_backoff(now.duration_since(refresh.since), refresh.reason);
                self.refresh = Some(Refresh {
                    since: refresh.since,
                    due: now + backoff,
                    reason: refresh.reason,
                });
                Ok(RefreshOutcome::NoChange)
            }
            Err(error) => Err(error),
        }
    }
}


pub async fn wait_for_addresses(
    network: &WindowsNetwork,
    interface: &str,
    check_ipv6: bool,
) -> io::Result<()> {
    tokio::time::timeout(INIT_TIMEOUT, async {
        while !network.addresses_ready(interface, check_ipv6)? {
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

    #[test]
    fn validates_dedicated_application_listeners() {
        let config = r#"
upstream = "127.0.0.1:10808"
dns_server = "192.0.2.53"
[[app_routes]]
port = 11000
name = "Development"
apps = ['git.exe', 'C:\Tools\npm.exe']
[sidecar]
manifest = "sidecars/xray.manifest.json"
args = ["run", "-c", 'C:\ProgramData\Netd\sidecars\xray.local.json']
"#;
        let parsed = Config::parse_and_validate(config).unwrap();
        assert_eq!(parsed.forwarder_config(None).app_routes[0].port, 11000);
        assert!(Config::parse_and_validate(&config.replace("port = 11000", "port = 10808")).is_err());
        assert!(Config::parse_and_validate(&config.replace("127.0.0.1:10808", "192.0.2.1:1080")).is_err());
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
            exit_lock: false,
            dns_bypass_apps: Vec::new(),
            app_routes: Vec::new(),
            bypass_cidrs: Vec::new(),
            auto_bypass_lan: false,
            fake_ip: false,
            fake_ip_excludes: Vec::new(),
            dns_proxy: None,
            max_sessions: crate::forwarder::DEFAULT_MAX_SESSIONS,
            sidecar: None,
        };
        assert_eq!(
            config.bypass_targets().await.unwrap(),
            [BypassTarget { ip: "192.0.2.11".parse::<IpAddr>().unwrap(), prefix: 32, required: true }]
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
            exit_lock: false,
            dns_bypass_apps: Vec::new(),
            app_routes: Vec::new(),
            bypass_cidrs: Vec::new(),
            auto_bypass_lan: false,
            fake_ip: false,
            fake_ip_excludes: Vec::new(),
            dns_proxy: None,
            max_sessions: crate::forwarder::DEFAULT_MAX_SESSIONS,
            sidecar: None,
        };
        assert_eq!(
            config.bypass_targets().await.unwrap(),
            [BypassTarget { ip: "2001:db8::9".parse::<IpAddr>().unwrap(), prefix: 128, required: true }]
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
            exit_lock: false,
            dns_bypass_apps: Vec::new(),
            app_routes: Vec::new(),
            bypass_cidrs: Vec::new(),
            auto_bypass_lan: false,
            fake_ip: false,
            fake_ip_excludes: Vec::new(),
            dns_proxy: None,
            max_sessions: crate::forwarder::DEFAULT_MAX_SESSIONS,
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

    #[test]
    fn validates_max_sessions_bounds() {
        let base = "upstream = '192.0.2.1:1080'\ndns_server = '192.0.2.53'\n";
        let default_cfg = Config::parse_and_validate(base).unwrap();
        assert_eq!(default_cfg.forwarder_config(None).effective_max_sessions(), 2048);

        let custom = Config::parse_and_validate(&format!("{base}max_sessions = 4096\n")).unwrap();
        assert_eq!(custom.forwarder_config(None).effective_max_sessions(), 4096);

        assert!(Config::parse_and_validate(&format!("{base}max_sessions = 64\n")).is_err());
        assert!(Config::parse_and_validate(&format!("{base}max_sessions = 99999\n")).is_err());
    }

    #[test]
    fn refresh_backoff_and_transition_classification_cover_roaming_and_sleep_resume() {
        assert_eq!(
            compute_refresh_backoff(Duration::from_secs(4), RefreshReason::RouteChange),
            ROUTE_DEBOUNCE
        );
        assert_eq!(
            compute_refresh_backoff(Duration::from_secs(6), RefreshReason::RouteChange),
            Duration::from_secs(2)
        );
        assert_eq!(
            compute_refresh_backoff(Duration::from_secs(14), RefreshReason::PowerResume),
            ROUTE_DEBOUNCE
        );
        assert_eq!(
            compute_refresh_backoff(Duration::from_secs(16), RefreshReason::PowerResume),
            Duration::from_secs(2)
        );

        assert_eq!(
            classify_underlay_transition(Some("Wi-Fi"), Some("wi-fi"), RefreshReason::RouteChange),
            RefreshOutcome::NoChange
        );
        assert_eq!(
            classify_underlay_transition(Some("Wi-Fi"), Some("Wi-Fi"), RefreshReason::PowerResume),
            RefreshOutcome::ResumedSameUnderlay {
                alias: Some("Wi-Fi".to_owned()),
            }
        );
        assert_eq!(
            classify_underlay_transition(Some("Wi-Fi"), Some("Ethernet"), RefreshReason::PowerResume),
            RefreshOutcome::Rebound {
                alias: "Ethernet".to_owned(),
                power_resume: true,
            }
        );
        assert_eq!(
            classify_underlay_transition(None, None, RefreshReason::PowerResume),
            RefreshOutcome::ResumedSameUnderlay { alias: None }
        );
    }
}
