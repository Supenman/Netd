use std::ffi::c_void;
use std::io;
use std::net::IpAddr;
use std::ptr::{null, null_mut};

use windows_sys::Win32::{
    Foundation::HANDLE,
    NetworkManagement::WindowsFilteringPlatform::{
        FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
        FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
        FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64,
        FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0,
        FWP_VALUE0_0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS,
        FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_REMOTE_ADDRESS,
        FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
        FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0,
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0,
        FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmTransactionAbort0,
        FwpmTransactionBegin0, FwpmTransactionCommit0,
    },
    System::{Com::CoCreateGuid, Rpc::RPC_C_AUTHN_DEFAULT},
};
use windows_sys::core::GUID;

use super::ip;

const DNS_PORTS: [u16; 2] = [53, 853];
const WEIGHT_PERMIT: u8 = 10;
const WEIGHT_BLOCK: u8 = 1;

/// Dynamic WFP session (`FWPM_SESSION_FLAG_DYNAMIC`) that blocks outbound DNS
/// (port 53) and DNS-over-TLS (port 853) outside the Netd Wintun interface and loopback.
///
/// Because the session is dynamic, the Windows Base Filtering Engine kernel
/// automatically removes the sublayer and all filters on `Drop` or if `netd`
/// is forcefully terminated (`taskkill /F`).
pub struct WfpDnsGuard {
    engine: HANDLE,
}

// SAFETY: the WFP engine handle is only owned by one WfpDnsGuard instance and
// closed on Drop; no concurrent calls are made through &self.
unsafe impl Send for WfpDnsGuard {}

impl WfpDnsGuard {
    pub fn enable(interface_guid: &str, bypass_apps: &[String]) -> io::Result<Self> {
        let luid = ip::luid(interface_guid)?;
        // SAFETY: Value is the u64 representation of NET_LUID_LH.
        let mut tun_luid: u64 = unsafe { luid.Value };

        let mut name = wide("Netd Strict DNS Guard");
        let mut desc = wide("Dynamic WFP session preventing DNS/DoT leaks outside Netd TUN");
        let session = FWPM_SESSION0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: desc.as_mut_ptr(),
            },
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };

        let mut engine: HANDLE = null_mut();
        // SAFETY: session and its wide string buffers remain alive through FwpmEngineOpen0.
        check_wfp(unsafe {
            FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_DEFAULT as u32,
                null(),
                &session,
                &mut engine,
            )
        })?;
        let guard = Self { engine };

        // SAFETY: engine is a valid open WFP handle.
        check_wfp(unsafe { FwpmTransactionBegin0(guard.engine, 0) })?;
        let install = (|| -> io::Result<()> {
            let sublayer_key = new_guid()?;
            let mut sl_name = wide("Netd DNS Guard Sublayer");
            let mut sl_desc = wide("Dynamic sublayer for Netd strict DNS/DoT leak prevention");
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: sublayer_key,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: sl_name.as_mut_ptr(),
                    description: sl_desc.as_mut_ptr(),
                },
                weight: u16::MAX,
                ..Default::default()
            };
            // SAFETY: sublayer and its display strings remain alive during FwpmSubLayerAdd0.
            check_wfp(unsafe { FwpmSubLayerAdd0(guard.engine, &sublayer, null_mut()) })?;

            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ] {
                for dns_port in DNS_PORTS {
                    // 1. Permit DNS/DoT over the Netd Wintun interface.
                    let mut permit_tun = [
                        cond_remote_port(dns_port),
                        cond_local_interface(&mut tun_luid),
                    ];
                    add_filter(
                        guard.engine,
                        layer,
                        sublayer_key,
                        "Netd Permit TUN DNS",
                        FWP_ACTION_PERMIT,
                        WEIGHT_PERMIT,
                        &mut permit_tun,
                    )?;

                    // 2. Permit loopback DNS/DoT (local stub resolvers).
                    let mut permit_loopback = [
                        cond_remote_port(dns_port),
                        cond_loopback(),
                    ];
                    add_filter(
                        guard.engine,
                        layer,
                        sublayer_key,
                        "Netd Permit Loopback DNS",
                        FWP_ACTION_PERMIT,
                        WEIGHT_PERMIT,
                        &mut permit_loopback,
                    )?;

                    // 3. Permit explicitly configured per-app DNS bypass executables.
                    for app_path in bypass_apps {
                        let app_id = match AppIdBlob::from_path(app_path) {
                            Ok(id) => id,
                            Err(error) => {
                                log::warn!("skipping missing WFP DNS bypass app `{app_path}`: {error}");
                                continue;
                            }
                        };
                        let mut permit_app = [
                            cond_remote_port(dns_port),
                            cond_app_id(app_id.as_ptr()),
                        ];
                        add_filter(
                            guard.engine,
                            layer,
                            sublayer_key,
                            "Netd Permit App DNS Bypass",
                            FWP_ACTION_PERMIT,
                            WEIGHT_PERMIT,
                            &mut permit_app,
                        )?;
                    }

                    // 4. Block all other outbound port-53/853 DNS traffic (SMHNR / DoT leak guard).
                    let mut block_other = [cond_remote_port(dns_port)];
                    add_filter(
                        guard.engine,
                        layer,
                        sublayer_key,
                        "Netd Block External DNS",
                        FWP_ACTION_BLOCK,
                        WEIGHT_BLOCK,
                        &mut block_other,
                    )?;
                }
            }
            Ok(())
        })();

        match install {
            Ok(()) => {
                // SAFETY: active transaction on valid engine handle.
                check_wfp(unsafe { FwpmTransactionCommit0(guard.engine) })?;
                Ok(guard)
            }
            Err(error) => {
                // SAFETY: aborting failed transaction before Drop closes engine.
                unsafe {
                    let _ = FwpmTransactionAbort0(guard.engine);
                }
                Err(error)
            }
        }
    }
}

impl Drop for WfpDnsGuard {
    fn drop(&mut self) {
        if !self.engine.is_null() {
            // SAFETY: engine was opened by FwpmEngineOpen0. Closing a dynamic
            // session instructs BFE to remove all session filters atomically.
            unsafe {
                let _ = FwpmEngineClose0(self.engine);
            }
            self.engine = null_mut();
        }
    }
}

fn add_filter(
    engine: HANDLE,
    layer: GUID,
    sublayer: GUID,
    label: &str,
    action_type: u32,
    weight: u8,
    conditions: &mut [FWPM_FILTER_CONDITION0],
) -> io::Result<()> {
    let mut name = wide(label);
    let filter = FWPM_FILTER0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: null_mut(),
        },
        layerKey: layer,
        subLayerKey: sublayer,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: weight },
        },
        numFilterConditions: conditions.len() as u32,
        filterCondition: conditions.as_mut_ptr(),
        action: FWPM_ACTION0 {
            r#type: action_type,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut filter_id = 0u64;
    // SAFETY: filter, display name, and condition buffers live through FwpmFilterAdd0.
    check_wfp(unsafe { FwpmFilterAdd0(engine, &filter, null_mut(), &mut filter_id) })
}

fn cond_remote_port(port: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
        },
    }
}

fn cond_local_interface(luid: &mut u64) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint64: luid },
        },
    }
}

fn cond_loopback() -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_FLAGS,
        matchType: FWP_MATCH_FLAGS_ALL_SET,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
            },
        },
    }
}

fn new_guid() -> io::Result<GUID> {
    let mut id = GUID::default();
    // SAFETY: id is writable storage for CoCreateGuid.
    let hr = unsafe { CoCreateGuid(&mut id) };
    if hr < 0 {
        return Err(io::Error::other(format!("CoCreateGuid failed ({hr:#x})")));
    }
    Ok(id)
}

fn check_wfp(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

struct AppIdBlob(*mut FWP_BYTE_BLOB);

impl AppIdBlob {
    fn from_path(path: &str) -> io::Result<Self> {
        let wide_path = wide(path);
        let mut blob: *mut FWP_BYTE_BLOB = null_mut();
        // SAFETY: wide_path is NUL-terminated and blob receives WFP-allocated memory.
        check_wfp(unsafe { FwpmGetAppIdFromFileName0(wide_path.as_ptr(), &mut blob) })?;
        if blob.is_null() {
            return Err(io::Error::other("FwpmGetAppIdFromFileName0 returned null"));
        }
        Ok(Self(blob))
    }

    fn as_ptr(&self) -> *mut FWP_BYTE_BLOB {
        self.0
    }
}

impl Drop for AppIdBlob {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut ptr: *mut c_void = self.0.cast();
            // SAFETY: pointer was allocated by FwpmGetAppIdFromFileName0.
            unsafe { FwpmFreeMemory0(&mut ptr) };
            self.0 = null_mut();
        }
    }
}

fn cond_app_id(blob: *mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_APP_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_BYTE_BLOB_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: blob },
        },
    }
}


/// Dynamic WFP Exit Lock (Kill Switch) session (`FWPM_SESSION_FLAG_DYNAMIC`).
/// Blocks all outbound IPv4/IPv6 connections outside the Netd Wintun interface,
/// loopback, and explicitly allowed bypass CIDRs / apps.
///
/// Automatically torn down by the Windows BFE kernel on `Drop` or `taskkill /F`.
pub struct WfpExitLock {
    engine: HANDLE,
}

// SAFETY: owned exclusively by one WfpExitLock instance and closed on Drop.
unsafe impl Send for WfpExitLock {}

impl WfpExitLock {
    pub fn enable(
        interface_guid: &str,
        allowed_cidrs: &[(IpAddr, u8)],
        allowed_apps: &[String],
    ) -> io::Result<Self> {
        let luid = ip::luid(interface_guid)?;
        // SAFETY: Value is the u64 representation of NET_LUID_LH.
        let mut tun_luid: u64 = unsafe { luid.Value };

        let mut name = wide("Netd Exit Lock");
        let mut desc = wide("Dynamic WFP session blocking direct outbound leaks outside Netd TUN");
        let session = FWPM_SESSION0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: desc.as_mut_ptr(),
            },
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };

        let mut engine: HANDLE = null_mut();
        // SAFETY: session and display buffers live through FwpmEngineOpen0.
        check_wfp(unsafe {
            FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_DEFAULT as u32,
                null(),
                &session,
                &mut engine,
            )
        })?;
        let guard = Self { engine };

        // SAFETY: engine is a valid open WFP handle.
        check_wfp(unsafe { FwpmTransactionBegin0(guard.engine, 0) })?;
        let install = (|| -> io::Result<()> {
            let sublayer_key = new_guid()?;
            let mut sl_name = wide("Netd Exit Lock Sublayer");
            let mut sl_desc = wide("Dynamic sublayer for Netd outbound exit lock");
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: sublayer_key,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: sl_name.as_mut_ptr(),
                    description: sl_desc.as_mut_ptr(),
                },
                weight: u16::MAX - 1,
                ..Default::default()
            };
            // SAFETY: sublayer lives through FwpmSubLayerAdd0.
            check_wfp(unsafe { FwpmSubLayerAdd0(guard.engine, &sublayer, null_mut()) })?;

            for (layer, dhcp_port) in [
                (FWPM_LAYER_ALE_AUTH_CONNECT_V4, 67u16),
                (FWPM_LAYER_ALE_AUTH_CONNECT_V6, 547u16),
            ] {
                // 1. Permit outbound traffic via Netd Wintun interface.
                let mut permit_tun = [cond_local_interface(&mut tun_luid)];
                add_filter(
                    guard.engine,
                    layer,
                    sublayer_key,
                    "Netd Exit Lock Permit TUN",
                    FWP_ACTION_PERMIT,
                    WEIGHT_PERMIT,
                    &mut permit_tun,
                )?;

                // 2. Permit loopback traffic.
                let mut permit_loopback = [cond_loopback()];
                add_filter(
                    guard.engine,
                    layer,
                    sublayer_key,
                    "Netd Exit Lock Permit Loopback",
                    FWP_ACTION_PERMIT,
                    WEIGHT_PERMIT,
                    &mut permit_loopback,
                )?;

                // 3. Permit explicitly allowed bypass apps.
                for app_path in allowed_apps {
                    let app_id = match AppIdBlob::from_path(app_path) {
                        Ok(id) => id,
                        Err(error) => {
                            log::warn!("skipping missing WFP exit-lock app `{app_path}`: {error}");
                            continue;
                        }
                    };
                    let mut permit_app = [cond_app_id(app_id.as_ptr())];
                    add_filter(
                        guard.engine,
                        layer,
                        sublayer_key,
                        "Netd Exit Lock Permit App",
                        FWP_ACTION_PERMIT,
                        WEIGHT_PERMIT,
                        &mut permit_app,
                    )?;
                }

                // 4. Permit DHCPv4 (port 67) / DHCPv6 (port 547) so lease renewal & Wi-Fi reconnect work.
                let mut permit_dhcp = [cond_remote_port(dhcp_port)];
                add_filter(
                    guard.engine,
                    layer,
                    sublayer_key,
                    "Netd Exit Lock Permit DHCP",
                    FWP_ACTION_PERMIT,
                    WEIGHT_PERMIT,
                    &mut permit_dhcp,
                )?;

                // 5. Block all other direct outbound traffic.
                add_filter(
                    guard.engine,
                    layer,
                    sublayer_key,
                    "Netd Exit Lock Block Direct",
                    FWP_ACTION_BLOCK,
                    WEIGHT_BLOCK,
                    &mut [],
                )?;
            }

            // 6. Permit pinned bypass CIDRs (upstream SOCKS5, UDP relay, LAN/VPN) + IPv6 link-local/NDP.
            let ndp_cidrs: [(IpAddr, u8); 2] = [
                ("fe80::".parse().unwrap(), 10),
                ("ff02::".parse().unwrap(), 16),
            ];
            for &(ip_addr, prefix) in allowed_cidrs.iter().chain(ndp_cidrs.iter()) {
                match ip_addr {
                    IpAddr::V4(v4) => {
                        let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
                        let mut addr_mask = FWP_V4_ADDR_AND_MASK {
                            addr: u32::from(v4) & mask,
                            mask,
                        };
                        let mut conds = [FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_V4_ADDR_MASK,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    v4AddrMask: &mut addr_mask,
                                },
                            },
                        }];
                        add_filter(
                            guard.engine,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                            sublayer_key,
                            "Netd Exit Lock Permit Bypass V4",
                            FWP_ACTION_PERMIT,
                            WEIGHT_PERMIT,
                            &mut conds,
                        )?;
                    }
                    IpAddr::V6(v6) => {
                        let mut addr_mask = FWP_V6_ADDR_AND_MASK {
                            addr: v6.octets(),
                            prefixLength: prefix,
                        };
                        let mut conds = [FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_V6_ADDR_MASK,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    v6AddrMask: &mut addr_mask,
                                },
                            },
                        }];
                        add_filter(
                            guard.engine,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                            sublayer_key,
                            "Netd Exit Lock Permit Bypass V6",
                            FWP_ACTION_PERMIT,
                            WEIGHT_PERMIT,
                            &mut conds,
                        )?;
                    }
                }
            }
            Ok(())
        })();

        match install {
            Ok(()) => {
                // SAFETY: active transaction on valid engine handle.
                check_wfp(unsafe { FwpmTransactionCommit0(guard.engine) })?;
                Ok(guard)
            }
            Err(error) => {
                // SAFETY: abort failed transaction before Drop closes engine.
                unsafe {
                    let _ = FwpmTransactionAbort0(guard.engine);
                }
                Err(error)
            }
        }
    }
}

impl Drop for WfpExitLock {
    fn drop(&mut self) {
        if !self.engine.is_null() {
            // SAFETY: dynamic session close removes all filters atomically.
            unsafe {
                let _ = FwpmEngineClose0(self.engine);
            }
            self.engine = null_mut();
        }
    }
}
