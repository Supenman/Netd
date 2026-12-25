mod ip;
mod monitor;
mod packet;
mod proc;
mod wfp;

use std::fs::OpenOptions;
use std::io::{self, ErrorKind, Read};
use std::net::IpAddr;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, ERROR_OBJECT_ALREADY_EXISTS};
use windows_sys::Win32::{
    NetworkManagement::{IpHelper::ConvertInterfaceAliasToLuid, Ndis::NET_LUID_LH},
    Storage::FileSystem::FILE_SHARE_READ,
    System::{
        Com::CoCreateGuid,
        LibraryLoader::{LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32},
    },
};
use windows_sys::core::GUID;

use crate::{ChangeKind, Journal, NetworkBackend};
use ip::{AddressKey, DnsKey, parse_key, parse_value, read_value};

pub use ip::RouteKey;
pub use monitor::RouteMonitor;
pub use packet::PacketDevice;
pub use proc::{
    ProcessInfo, bind_udp_direct_on_interface, connect_direct_on_interface, lookup_tcp_owner,
    lookup_udp_owner,
};
pub use wfp::{WfpDnsGuard, WfpExitLock};

const OFFICIAL_WINTUN_AMD64_SHA256: &str =
    "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";

pub struct WindowsNetwork {
    dll: PathBuf,
    driver: Option<wintun::Wintun>,
    adapter: Option<(String, Arc<wintun::Adapter>)>,
}

impl WindowsNetwork {
    pub fn new(dll: PathBuf) -> Self {
        Self {
            dll,
            driver: None,
            adapter: None,
        }
    }

    pub fn create_adapter(&mut self, journal: &mut Journal) -> io::Result<String> {
        let mut id = GUID::default();
        // SAFETY: id is writable storage for CoCreateGuid.
        let result = unsafe { CoCreateGuid(&mut id) };
        if result < 0 {
            return Err(io::Error::other(format!(
                "CoCreateGuid failed ({result:#x})"
            )));
        }
        let encoded = (u128::from(id.data1) << 96)
            | (u128::from(id.data2) << 80)
            | (u128::from(id.data3) << 64)
            | u128::from(u64::from_be_bytes(id.data4));
        let key = format!("{encoded:032x}");
        if self.read(ChangeKind::Adapter, &key)?.is_some() {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                "Netd adapter identity is already in use",
            ));
        }
        journal.apply(self, ChangeKind::Adapter, &key, Some(json!(true)))?;
        let (_, adapter) = self
            .adapter
            .as_ref()
            .ok_or_else(|| io::Error::other("Netd adapter was not created"))?;
        ip::interface_guid(adapter.get_luid())
    }

    pub fn configure_addresses(
        &mut self,
        journal: &mut Journal,
        interface: &str,
    ) -> io::Result<bool> {
        let v4 = TUNNEL_IPV4;
        let v4_key = AddressKey {
            interface: interface.to_owned(),
            ip: IpAddr::V4(v4),
        };
        journal.apply(
            self,
            ChangeKind::InterfaceAddress,
            &key_id(&v4_key)?,
            Some(json!(32u8)),
        )?;

        let v6_key = AddressKey {
            interface: interface.to_owned(),
            ip: IpAddr::V6(TUNNEL_IPV6),
        };
        let ipv6_enabled = match journal.apply(
            self,
            ChangeKind::InterfaceAddress,
            &key_id(&v6_key)?,
            Some(json!(128u8)),
        ) {
            Ok(()) => true,
            Err(error) => {
                log::warn!(
                    "IPv6 unavailable on Netd adapter, continuing in IPv4-only TUN mode: {error}"
                );
                false
            }
        };

        if let Err(error) = ip::configure_interface_mtu_and_metric(interface, 1400, 1) {
            log::warn!("could not configure Wintun MTU/metric: {error}");
        }
        Ok(ipv6_enabled)
    }

    pub fn addresses_ready(&self, interface: &str, check_ipv6: bool) -> io::Result<bool> {
        if !ip::address_ready(interface, IpAddr::V4(TUNNEL_IPV4))? {
            return Ok(false);
        }
        if check_ipv6 && !ip::address_ready(interface, IpAddr::V6(TUNNEL_IPV6))? {
            return Ok(false);
        }
        Ok(true)
    }

    pub fn configure_dns(
        &mut self,
        journal: &mut Journal,
        interface: &str,
        server: IpAddr,
        ipv6_enabled: bool,
    ) -> io::Result<()> {
        let key = DnsKey {
            interface: interface.to_owned(),
            ipv6: server.is_ipv6(),
        };
        journal.apply(
            self,
            ChangeKind::InterfaceDns,
            &key_id(&key)?,
            Some(json!(server.to_string())),
        )?;
        if ipv6_enabled && server.is_ipv4() {
            // Set companion Wintun IPv6 DNS so Windows SMHNR directs AAAA queries into
            // the Wintun forwarder instead of leaking to the physical NIC's IPv6 DNS.
            let v6_dns = DnsKey {
                interface: interface.to_owned(),
                ipv6: true,
            };
            if let Err(error) = journal.apply(
                self,
                ChangeKind::InterfaceDns,
                &key_id(&v6_dns)?,
                Some(json!("fd4e:6574:6400::53")),
            ) {
                log::warn!("could not set companion IPv6 DNS on Netd adapter: {error}");
            }
        }
        Ok(())
    }

    pub fn verify_and_restore_dns(
        &mut self,
        journal: &mut Journal,
        interface: &str,
        server: IpAddr,
        ipv6_enabled: bool,
    ) -> io::Result<bool> {
        let primary_key = DnsKey {
            interface: interface.to_owned(),
            ipv6: server.is_ipv6(),
        };
        let expected_primary = server.to_string();
        let primary_ok = ip::read_dns(&primary_key)?
            .is_some_and(|val| val.trim() == expected_primary);

        let companion_ok = if ipv6_enabled && server.is_ipv4() {
            let v6_key = DnsKey {
                interface: interface.to_owned(),
                ipv6: true,
            };
            ip::read_dns(&v6_key)?
                .is_some_and(|val| val.trim() == "fd4e:6574:6400::53")
        } else {
            true
        };

        if !primary_ok || !companion_ok {
            self.configure_dns(journal, interface, server, ipv6_enabled)?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn verify_and_restore_tunnel_routes(
        &mut self,
        journal: &mut Journal,
        interface: &str,
        ipv6_enabled: bool,
    ) -> io::Result<bool> {
        let mut restored = false;
        for prefix in ["0.0.0.0", "128.0.0.0"] {
            let route = RouteKey::on_link(interface, prefix.parse().unwrap(), 1);
            if self.route_metric(&route)?.is_none() {
                self.apply_route(journal, &route, Some(0))?;
                restored = true;
            }
        }
        if ipv6_enabled {
            for prefix in ["::", "8000::"] {
                let route = RouteKey::on_link(interface, prefix.parse().unwrap(), 1);
                if self.route_metric(&route)?.is_none() {
                    if let Err(error) = self.apply_route(journal, &route, Some(0)) {
                        log::warn!("could not restore IPv6 /1 TUN route after resume: {error}");
                    } else {
                        restored = true;
                    }
                }
            }
        }
        Ok(restored)
    }

    pub fn open_device(
        &self,
        interface: &str,
    ) -> io::Result<(PacketDevice, u16, oneshot::Receiver<()>)> {
        let (_, adapter) = self
            .adapter
            .as_ref()
            .ok_or_else(|| io::Error::other("Netd adapter is unavailable"))?;
        let mtu = ip::interface_mtu(interface)?;
        let (device, released) = PacketDevice::new(adapter.start_session(0x400000)?)?;
        Ok((device, mtu, released))
    }

    pub fn bypass_route(
        &self,
        ip: IpAddr,
        interface: Option<&str>,
        exclude: &[RouteKey],
    ) -> io::Result<RouteKey> {
        ip::bypass_route(ip, interface, exclude)
    }

    pub fn bypass_cidr(
        &self,
        network: IpAddr,
        prefix: u8,
        interface: Option<&str>,
        exclude: &[RouteKey],
    ) -> io::Result<RouteKey> {
        ip::bypass_cidr(network, prefix, interface, exclude)
    }

    pub fn route_metric(&self, route: &RouteKey) -> io::Result<Option<u32>> {
        ip::read_route(route)
    }

    pub fn selected_interface(&self, destination: IpAddr) -> io::Result<String> {
        Ok(ip::bypass_route(destination, None, &[])?.interface)
    }

    pub fn underlay_interface_alias(&self, tunnel: Option<&str>) -> io::Result<String> {
        ip::underlay_interface_alias(tunnel)
    }

    pub fn underlay_interface_index(&self, tunnel: Option<&str>) -> io::Result<u32> {
        ip::underlay_interface_index(tunnel)
    }

    pub fn apply_route(
        &mut self,
        journal: &mut Journal,
        route: &RouteKey,
        metric: Option<u32>,
    ) -> io::Result<()> {
        journal.apply(
            self,
            ChangeKind::Route,
            &route.id()?,
            metric.map(|value| json!(value)),
        )
    }

    fn driver(&mut self) -> io::Result<&wintun::Wintun> {
        if self.driver.is_none() {
            self.driver = Some(load_official_driver(&self.dll)?);
        }
        Ok(self.driver.as_ref().unwrap())
    }

    fn write_adapter(&mut self, id: &str, value: Option<&Value>) -> io::Result<()> {
        let requested = id_to_u128(id)?;
        let name = adapter_name(id);
        if let Some(value) = value {
            if value != &json!(true) || self.adapter.is_some() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "invalid adapter creation",
                ));
            }
            let adapter = wintun::Adapter::create(self.driver()?, &name, "Netd", Some(requested))?;
            self.adapter = Some((id.to_owned(), adapter));
            return Ok(());
        }

        if self
            .adapter
            .as_ref()
            .is_some_and(|(active, _)| active == id)
        {
            drop(self.adapter.take());
        } else if adapter_exists(id)? {
            // Wintun schedules its orphan cleanup when opening a previously created adapter.
            // Never delete arbitrary devices by interface index or by driver type alone.
            if let Err(error) = wintun::Adapter::open(self.driver()?, &name) {
                log::debug!("waiting for Wintun orphan cleanup: {error}");
            }
        }
        let deadline = Instant::now() + Duration::from_secs(8);
        while adapter_exists(id)? {
            if Instant::now() >= deadline {
                return Err(io::Error::other(
                    "the journaled Wintun adapter is still present",
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }
}

impl NetworkBackend for WindowsNetwork {
    fn read(&mut self, kind: ChangeKind, id: &str) -> io::Result<Option<Value>> {
        match kind {
            ChangeKind::Adapter => Ok(adapter_exists(id)?.then_some(Value::Bool(true))),
            ChangeKind::Route => read_value(ip::read_route(&parse_key(id)?)?),
            ChangeKind::InterfaceAddress => read_value(ip::read_address(&parse_key(id)?)?),
            ChangeKind::InterfaceDns => read_value(ip::read_dns(&parse_key(id)?)?),
        }
    }

    fn write(&mut self, kind: ChangeKind, id: &str, value: Option<&Value>) -> io::Result<()> {
        match kind {
            ChangeKind::Adapter => self.write_adapter(id, value),
            ChangeKind::Route => ip::write_route(&parse_key(id)?, parse_value(value)?),
            ChangeKind::InterfaceAddress => ip::write_address(&parse_key(id)?, parse_value(value)?),
            ChangeKind::InterfaceDns => {
                let server: String = parse_value(value)?.unwrap_or_default();
                ip::write_dns(&parse_key(id)?, &server)
            }
        }
    }
}

fn adapter_name(id: &str) -> String {
    format!("Netd-{id}")
}

fn adapter_exists(id: &str) -> io::Result<bool> {
    id_to_u128(id)?;
    let name: Vec<_> = adapter_name(id).encode_utf16().chain([0]).collect();
    let mut luid = NET_LUID_LH::default();
    // SAFETY: the alias is NUL-terminated and the output LUID is writable.
    let status = unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) };
    if ip::missing(status) || status == ERROR_INVALID_PARAMETER {
        return Ok(false);
    }
    check(status)?;
    Ok(true)
}

fn load_official_driver(path: &Path) -> io::Result<wintun::Wintun> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Wintun DLL path must be absolute",
        ));
    }
    // Hold the file open without write/delete sharing until the loader takes it.
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)?;
    let mut bytes = Vec::new();
    (&mut file).take(4 * 1024 * 1024).read_to_end(&mut bytes)?;
    if format!("{:x}", Sha256::digest(&bytes)) != OFFICIAL_WINTUN_AMD64_SHA256 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "expected the official Wintun 0.14.1 amd64 DLL",
        ));
    }
    // SAFETY: the pinned DLL was verified while holding a read-only sharing handle.
    // The loader searches only the protected DLL directory and System32 for dependencies.
    let library = unsafe {
        libloading::os::windows::Library::load_with_flags(
            path,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    }
    .map_err(io::Error::other)?;
    // SAFETY: the pinned Wintun DLL implements the binding's published ABI.
    unsafe { wintun::load_from_library(library) }.map_err(io::Error::from)
}

const TUNNEL_IPV4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 18, 0, 1);
const TUNNEL_IPV6: std::net::Ipv6Addr =
    std::net::Ipv6Addr::new(0xfd4e, 0x6574, 0x6400, 0, 0, 0, 0, 1);

pub(super) fn check(status: u32) -> io::Result<()> {
    match status {
        0 => Ok(()),
        status if ip::missing(status) => Err(io::Error::new(
            ErrorKind::NotFound,
            io::Error::from_raw_os_error(status as i32),
        )),
        ERROR_OBJECT_ALREADY_EXISTS => Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "network resource already exists",
        )),
        status => Err(io::Error::from_raw_os_error(status as i32)),
    }
}

fn guid(id: &str) -> io::Result<GUID> {
    id_to_u128(id).map(GUID::from_u128)
}

fn id_to_u128(id: &str) -> io::Result<u128> {
    if id.len() != 32 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid interface GUID",
        ));
    }
    u128::from_str_radix(id, 16).map_err(|error| io::Error::new(ErrorKind::InvalidData, error))
}

fn key_id(value: &impl Serialize) -> io::Result<String> {
    serde_json::to_string(value).map_err(io::Error::other)
}

fn encode(value: impl Serialize) -> io::Result<Value> {
    serde_json::to_value(value).map_err(io::Error::other)
}

fn decode<T: DeserializeOwned>(value: &Value) -> io::Result<T> {
    T::deserialize(value).map_err(|error| io::Error::new(ErrorKind::InvalidData, error))
}

/// Best-effort flush of the Windows DNS Client (`dnscache`) resolver cache so
/// synthetic FakeIP entries (`198.18.0.0/15`) do not linger after TUN stops.
pub fn flush_dns_cache() {
    #[cfg(windows)]
    {
        unsafe {
            if let Ok(lib) = libloading::Library::new("dnsapi.dll") {
                if let Ok(func) =
                    lib.get::<unsafe extern "system" fn() -> i32>(b"DnsFlushResolverCache\0")
                {
                    let _ = func();
                }
            }
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unverified_dll_before_loading_it() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("wintun.dll");
        std::fs::write(&path, b"not the official driver").unwrap();
        let error = load_official_driver(&path).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert!(error.to_string().contains("official Wintun"));
    }
}
