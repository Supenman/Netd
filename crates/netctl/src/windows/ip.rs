use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::{addr_of, null_mut};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND},
    NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
    Networking::WinSock::*,
};
use windows_sys::core::GUID;

use crate::windows::{check, decode, encode, guid};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RouteKey {
    pub interface: String,
    pub destination: IpAddr,
    pub prefix: u8,
    pub gateway: IpAddr,
}

impl RouteKey {
    pub fn id(&self) -> io::Result<String> {
        serde_json::to_string(self).map_err(io::Error::other)
    }

    pub fn on_link(interface: &str, destination: IpAddr, prefix: u8) -> Self {
        let gateway = match destination {
            IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        Self {
            interface: interface.to_owned(),
            destination,
            prefix,
            gateway,
        }
    }

    fn native(&self) -> io::Result<MIB_IPFORWARD_ROW2> {
        if self.prefix > host_prefix(self.destination)
            || self.destination.is_ipv4() != self.gateway.is_ipv4()
        {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid route identity",
            ));
        }
        let mut row = MIB_IPFORWARD_ROW2::default();
        // SAFETY: row is allocated and writable. The initializer supplies approved defaults.
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = luid(&self.interface)?;
        row.DestinationPrefix = IP_ADDRESS_PREFIX {
            Prefix: native_address(self.destination),
            PrefixLength: self.prefix,
        };
        row.NextHop = native_address(self.gateway);
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.ValidLifetime = u32::MAX;
        row.PreferredLifetime = u32::MAX;
        Ok(row)
    }
}

#[derive(Deserialize, Serialize)]
pub struct AddressKey {
    pub interface: String,
    pub ip: IpAddr,
}

impl AddressKey {
    fn native(&self) -> io::Result<MIB_UNICASTIPADDRESS_ROW> {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        // SAFETY: the Win32 initializer writes to the allocated row.
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid = luid(&self.interface)?;
        row.Address = native_address(self.ip);
        row.PrefixOrigin = IpPrefixOriginManual;
        row.SuffixOrigin = IpSuffixOriginManual;
        row.ValidLifetime = u32::MAX;
        row.PreferredLifetime = u32::MAX;
        row.DadState = IpDadStatePreferred;
        Ok(row)
    }
}

#[derive(Deserialize, Serialize)]
pub struct DnsKey {
    pub interface: String,
    pub ipv6: bool,
}

impl DnsKey {
    fn settings(&self, flags: u32) -> DNS_INTERFACE_SETTINGS {
        let family = if self.ipv6 { DNS_SETTING_IPV6 } else { 0 };
        DNS_INTERFACE_SETTINGS {
            Version: DNS_SETTINGS_VERSION1,
            Flags: u64::from(flags | family),
            ..Default::default()
        }
    }
}

pub fn read_route(route: &RouteKey) -> io::Result<Option<u32>> {
    absent_if_missing(|| {
        let mut row = route.native()?;
        // SAFETY: row contains the key and is writable for the result.
        check(unsafe { GetIpForwardEntry2(&mut row) })?;
        Ok(row.Metric)
    })
}

pub fn write_route(route: &RouteKey, metric: Option<u32>) -> io::Result<()> {
    let mut row = match route.native() {
        Err(error) if metric.is_none() && error.kind() == ErrorKind::NotFound => return Ok(()),
        row => row?,
    };
    // SAFETY: row contains a fully initialized route key.
    let status = unsafe {
        match metric {
            None => DeleteIpForwardEntry2(&row),
            Some(metric) => {
                row.Metric = metric;
                CreateIpForwardEntry2(&row)
            }
        }
    };
    check(status)
}

pub fn read_address(address: &AddressKey) -> io::Result<Option<u8>> {
    absent_if_missing(|| {
        let mut row = address.native()?;
        // SAFETY: row contains the address key and is writable for the result.
        check(unsafe { GetUnicastIpAddressEntry(&mut row) })?;
        Ok(row.OnLinkPrefixLength)
    })
}

pub fn write_address(address: &AddressKey, prefix: Option<u8>) -> io::Result<()> {
    let mut row = match address.native() {
        Err(error) if prefix.is_none() && error.kind() == ErrorKind::NotFound => return Ok(()),
        row => row?,
    };
    // SAFETY: row has its interface and address populated.
    let status = unsafe {
        match prefix {
            None => DeleteUnicastIpAddressEntry(&row),
            Some(prefix) => {
                if prefix > host_prefix(address.ip) {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "invalid address prefix",
                    ));
                }
                row.OnLinkPrefixLength = prefix;
                CreateUnicastIpAddressEntry(&row)
            }
        }
    };
    check(status)
}

pub fn read_dns(key: &DnsKey) -> io::Result<Option<String>> {
    absent_if_missing(|| {
        let interface = guid(&key.interface)?;
        luid(&key.interface)?;
        let mut settings = key.settings(0);
        // SAFETY: settings is an initialized version-1 DNS structure.
        check(unsafe { GetInterfaceDnsSettings(interface, &mut settings) })?;
        // SAFETY: the returned NameServer buffer is allocated by IP Helper and NUL-terminated.
        let value = unsafe {
            let value = if settings.NameServer.is_null() {
                String::new()
            } else {
                let len = (0..)
                    .take_while(|&i| *settings.NameServer.add(i) != 0)
                    .count();
                String::from_utf16_lossy(std::slice::from_raw_parts(settings.NameServer, len))
            };
            FreeInterfaceDnsSettings(&mut settings);
            value
        };
        Ok(value)
    })
}

pub fn write_dns(key: &DnsKey, servers: &str) -> io::Result<()> {
    match luid(&key.interface) {
        Err(error) if servers.is_empty() && error.kind() == ErrorKind::NotFound => return Ok(()),
        result => {
            result?;
        }
    }
    let mut settings = key.settings(DNS_SETTING_NAMESERVER);
    let mut value: Vec<_> = servers.encode_utf16().chain([0]).collect();
    settings.NameServer = value.as_mut_ptr();
    // SAFETY: the version-1 structure and the NUL-terminated NameServer live through the call.
    check(unsafe { SetInterfaceDnsSettings(guid(&key.interface)?, &settings) })
}

pub fn address_ready(interface: &str, ip: IpAddr) -> io::Result<bool> {
    let mut row = AddressKey {
        interface: interface.to_owned(),
        ip,
    }
    .native()?;
    // SAFETY: row contains the address key and valid output storage.
    check(unsafe { GetUnicastIpAddressEntry(&mut row) })?;
    Ok(row.DadState == IpDadStatePreferred)
}

pub fn configure_interface_mtu_and_metric(
    interface: &str,
    mtu: u32,
    metric: u32,
) -> io::Result<()> {
    let iface_luid = luid(interface)?;
    for family in [AF_INET, AF_INET6] {
        let mut row = match interface_row(iface_luid, family) {
            Ok(row) => row,
            Err(_) if family == AF_INET6 => continue,
            Err(error) => return Err(error),
        };
        row.NlMtu = mtu;
        row.UseAutomaticMetric = false;
        row.Metric = metric;
        if family == AF_INET {
            // MSDN: SetIpInterfaceEntry requires SitePrefixLength == 0 for IPv4.
            row.SitePrefixLength = 0;
        }
        // SAFETY: row was populated by GetIpInterfaceEntry and modified with valid fields.
        if let Err(error) = check(unsafe { SetIpInterfaceEntry(&mut row) }) {
            if family == AF_INET6 {
                log::warn!("could not set IPv6 MTU/metric on Netd adapter: {error}");
            } else {
                return Err(error);
            }
        }
    }
    Ok(())
}

pub fn interface_mtu(interface: &str) -> io::Result<u16> {
    let iface_luid = luid(interface)?;
    let v4 = interface_row(iface_luid, AF_INET)?;
    let mtu = match interface_row(iface_luid, AF_INET6) {
        Ok(v6) => v4.NlMtu.min(v6.NlMtu),
        Err(_) => v4.NlMtu,
    };
    u16::try_from(mtu)
        .ok()
        .filter(|mtu| *mtu >= 1280)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "unsupported TUN MTU"))
}

fn bypass_route_max_prefix(
    ip: IpAddr,
    max_prefix: u8,
    tunnel: Option<&str>,
    exclude: &[RouteKey],
) -> io::Result<RouteKey> {
    let family = if ip.is_ipv4() { AF_INET } else { AF_INET6 };
    let mut table = null_mut();
    // SAFETY: the API fills the pointer and allocates the table.
    check(unsafe { GetIpForwardTable2(family, &mut table) })?;
    let table = RouteTable(table);
    let mut best = None;
    for row in table.rows() {
        let Some(destination) = address_of(&row.DestinationPrefix.Prefix) else {
            continue;
        };
        let prefix = row.DestinationPrefix.PrefixLength;
        if row.Loopback || prefix > max_prefix || !contains(destination, prefix, ip) {
            continue;
        }
        let Some(gateway) = address_of(&row.NextHop) else {
            continue;
        };
        let Ok(interface) = interface_guid(row.InterfaceLuid) else {
            continue;
        };
        if tunnel == Some(&interface) {
            continue;
        }
        let key = RouteKey {
            interface,
            destination,
            prefix,
            gateway,
        };
        if exclude.contains(&key) {
            continue;
        }
        let Ok(iface) = interface_row(row.InterfaceLuid, family) else {
            continue;
        };
        if !iface.Connected {
            continue;
        }
        let priority = (
            u8::MAX - prefix,
            u64::from(row.Metric) + u64::from(iface.Metric),
            row.InterfaceIndex,
        );
        if best.as_ref().is_none_or(|(current, _)| priority < *current) {
            best = Some((priority, key));
        }
    }
    let (_, mut key) = best.ok_or_else(|| {
        io::Error::new(
            ErrorKind::NetworkUnreachable,
            format!("no underlay route to {ip}"),
        )
    })?;
    key.destination = ip;
    key.prefix = host_prefix(ip);
    Ok(key)
}

pub fn bypass_route(
    ip: IpAddr,
    tunnel: Option<&str>,
    exclude: &[RouteKey],
) -> io::Result<RouteKey> {
    bypass_route_max_prefix(ip, host_prefix(ip), tunnel, exclude)
}

pub fn bypass_cidr(
    network: IpAddr,
    prefix: u8,
    tunnel: Option<&str>,
    exclude: &[RouteKey],
) -> io::Result<RouteKey> {
    if prefix > host_prefix(network) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "CIDR prefix length exceeds address width",
        ));
    }
    // Only match existing routes no more specific than `prefix` so a /24 on-link
    // LAN route (NextHop 0.0.0.0) is never widened to an entire /16 or /8 supernet.
    let mut key = bypass_route_max_prefix(network, prefix, tunnel, exclude)?;
    key.destination = network;
    key.prefix = prefix;
    Ok(key)
}

pub fn luid(interface: &str) -> io::Result<NET_LUID_LH> {
    let mut luid = NET_LUID_LH::default();
    // SAFETY: the input GUID and writable LUID live through the call.
    let status = unsafe { ConvertInterfaceGuidToLuid(&guid(interface)?, &mut luid) };
    if status == ERROR_INVALID_PARAMETER {
        // The arguments are valid; this API also uses this code for an unknown GUID.
        return Err(io::Error::from(ErrorKind::NotFound));
    }
    check(status)?;
    Ok(luid)
}

pub fn interface_guid(luid: NET_LUID_LH) -> io::Result<String> {
    let mut id = GUID::default();
    // SAFETY: id and luid are valid Win32 POD structures.
    check(unsafe { ConvertInterfaceLuidToGuid(&luid, &mut id) })?;
    let value = (u128::from(id.data1) << 96)
        | (u128::from(id.data2) << 80)
        | (u128::from(id.data3) << 64)
        | u128::from(u64::from_be_bytes(id.data4));
    Ok(format!("{value:032x}"))
}

pub fn interface_alias(luid: NET_LUID_LH) -> io::Result<String> {
    let mut buf = [0u16; 257];
    // SAFETY: buf is writable storage for the NUL-terminated UTF-16 interface alias.
    check(unsafe { ConvertInterfaceLuidToAlias(&luid, buf.as_mut_ptr(), buf.len()) })?;
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Ok(String::from_utf16_lossy(&buf[..len]))
}

pub fn interface_index_by_guid(interface: &str) -> io::Result<u32> {
    let iface_luid = luid(interface)?;
    let mut index = 0u32;
    // SAFETY: iface_luid is valid and index is writable.
    check(unsafe { ConvertInterfaceLuidToIndex(&iface_luid, &mut index) })?;
    Ok(index)
}

pub fn underlay_interface_guid(tunnel: Option<&str>) -> io::Result<String> {
    let v4_probe: IpAddr = "1.1.1.1".parse().unwrap();
    if let Ok(route) = bypass_route(v4_probe, tunnel, &[]) {
        return Ok(route.interface);
    }
    let v6_probe: IpAddr = "2606:4700:4700::1111".parse().unwrap();
    Ok(bypass_route(v6_probe, tunnel, &[])?.interface)
}

pub fn underlay_interface_alias(tunnel: Option<&str>) -> io::Result<String> {
    let guid = underlay_interface_guid(tunnel)?;
    let iface_luid = luid(&guid)?;
    interface_alias(iface_luid)
}

pub fn underlay_interface_index(tunnel: Option<&str>) -> io::Result<u32> {
    let guid = underlay_interface_guid(tunnel)?;
    interface_index_by_guid(&guid)
}

fn interface_row(luid: NET_LUID_LH, family: ADDRESS_FAMILY) -> io::Result<MIB_IPINTERFACE_ROW> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceLuid: luid,
        ..Default::default()
    };
    // SAFETY: row identifies the interface and accepts the Win32 result.
    check(unsafe { GetIpInterfaceEntry(&mut row) })?;
    Ok(row)
}

fn absent_if_missing<T>(read: impl FnOnce() -> io::Result<T>) -> io::Result<Option<T>> {
    match read() {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn missing(status: u32) -> bool {
    matches!(status, ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND)
}

struct RouteTable(*mut MIB_IPFORWARD_TABLE2);

impl RouteTable {
    fn rows(&self) -> &[MIB_IPFORWARD_ROW2] {
        // SAFETY: GetIpForwardTable2 returns NumEntries rows following the aligned header.
        unsafe {
            std::slice::from_raw_parts(
                addr_of!((*self.0).Table).cast(),
                (*self.0).NumEntries as usize,
            )
        }
    }
}

impl Drop for RouteTable {
    fn drop(&mut self) {
        // SAFETY: the table came from GetIpForwardTable2 and owns its allocation.
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

const fn host_prefix(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

fn contains(network: IpAddr, prefix: u8, target: IpAddr) -> bool {
    match (network, target) {
        (IpAddr::V4(network), IpAddr::V4(target)) if prefix <= 32 => {
            prefix == 0 || u32::from(network) >> (32 - prefix) == u32::from(target) >> (32 - prefix)
        }
        (IpAddr::V6(network), IpAddr::V6(target)) if prefix <= 128 => {
            prefix == 0
                || u128::from(network) >> (128 - prefix) == u128::from(target) >> (128 - prefix)
        }
        _ => false,
    }
}

fn native_address(address: IpAddr) -> SOCKADDR_INET {
    match address {
        IpAddr::V4(ip) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                ..Default::default()
            },
        },
        IpAddr::V6(ip) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                ..Default::default()
            },
        },
    }
}

fn address_of(address: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family occupies the same location in all variants and selects the active field.
    unsafe {
        match address.si_family {
            AF_INET => Some(Ipv4Addr::from(address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Some(Ipv6Addr::from(address.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

pub fn read_value<T: Serialize>(value: Option<T>) -> io::Result<Option<serde_json::Value>> {
    value.map(encode).transpose()
}

pub fn parse_key<T: serde::de::DeserializeOwned>(value: &str) -> io::Result<T> {
    serde_json::from_str(value).map_err(|error| io::Error::new(ErrorKind::InvalidData, error))
}

pub fn parse_value<T: serde::de::DeserializeOwned>(
    value: Option<&serde_json::Value>,
) -> io::Result<Option<T>> {
    value.map(decode).transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_round_trip_without_swapping_octets() {
        for ip in ["192.0.2.19", "2001:db8::1234"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(address_of(&native_address(ip)), Some(ip));
        }
    }

    #[test]
    fn prefix_matching_includes_default_and_host_routes() {
        for (network, prefix, ip, expected) in [
            ("0.0.0.0", 0, "192.0.2.19", true),
            ("192.0.2.19", 32, "192.0.2.19", true),
            ("192.0.2.19", 32, "192.0.2.20", false),
            ("::", 0, "2001:db8::1", true),
            ("2001:db8::", 32, "2001:db8::1", true),
            ("2001:db8::", 32, "2001:db9::1", false),
            ("::", 0, "192.0.2.19", false),
        ] {
            assert_eq!(
                contains(network.parse().unwrap(), prefix, ip.parse().unwrap()),
                expected
            );
        }
    }

    #[test]
    fn missing_interface_is_usable_during_recovery() {
        let error = luid("443458bb62e8441b98779f307dad2237").err().unwrap();
        assert_eq!(error.kind(), ErrorKind::NotFound);
    }
}
