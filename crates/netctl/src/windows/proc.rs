use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::windows::io::{FromRawSocket, OwnedHandle, RawSocket};
use std::path::Path;
use std::ptr::null_mut;
use std::time::Duration;

use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{
        AF_INET, AF_INET6, FD_SET, FIONBIO, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0,
        INVALID_SOCKET, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPPROTO_TCP, IPPROTO_UDP,
        IPV6_UNICAST_IF, SOCK_DGRAM, SOCK_STREAM, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
        SOCKADDR_IN6_0, SOCKET_ERROR, SOL_SOCKET, SO_ERROR, TIMEVAL, WSAEWOULDBLOCK,
        WSAGetLastError, bind, closesocket, connect, getsockopt, ioctlsocket, select, setsockopt,
        socket,
    },
    System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    },
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

/// Resolves the Windows process owning a local TCP socket `(local, remote)` via
/// `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` + `QueryFullProcessImageNameW`.
pub fn lookup_tcp_owner(local: SocketAddr, remote: SocketAddr) -> Option<ProcessInfo> {
    let pid = match (local.ip(), remote.ip()) {
        (IpAddr::V4(lip), IpAddr::V4(rip)) => {
            lookup_tcp4_pid(lip, local.port(), rip, remote.port())?
        }
        (IpAddr::V6(lip), IpAddr::V6(rip)) => {
            lookup_tcp6_pid(lip, local.port(), rip, remote.port())?
        }
        _ => return None,
    };
    if pid == 0 {
        return None;
    }
    let path = query_process_image_path(pid)?;
    let name = Path::new(&path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.clone());
    Some(ProcessInfo { pid, name, path })
}

fn lookup_tcp4_pid(
    local_ip: Ipv4Addr,
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
) -> Option<u32> {
    let mut size: u32 = 0;
    // SAFETY: querying required buffer size.
    let status = unsafe {
        GetExtendedTcpTable(
            null_mut(),
            &mut size,
            0,
            u32::from(AF_INET),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR {
        return None;
    }
    let mut buf = vec![0u8; (size as usize).saturating_add(4096)];
    let mut buf_size = buf.len() as u32;
    // SAFETY: buf is large enough to hold MIB_TCPTABLE_OWNER_PID.
    let status = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut buf_size,
            0,
            u32::from(AF_INET),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status != NO_ERROR || (buf_size as usize) < size_of::<MIB_TCPTABLE_OWNER_PID>() {
        return None;
    }
    let local_ip_ne = u32::from_ne_bytes(local_ip.octets());
    let remote_ip_ne = u32::from_ne_bytes(remote_ip.octets());
    let local_port_be = u32::from(local_port.to_be());
    let remote_port_be = u32::from(remote_port.to_be());

    // SAFETY: GetExtendedTcpTable populated dwNumEntries MIB_TCPROW_OWNER_PID rows.
    unsafe {
        let table = &*(buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>());
        let count = table.dwNumEntries as usize;
        let rows_ptr = std::ptr::addr_of!(table.table).cast::<MIB_TCPROW_OWNER_PID>();
        let max_rows = (buf_size as usize - size_of::<u32>()) / size_of::<MIB_TCPROW_OWNER_PID>();
        let rows = std::slice::from_raw_parts(rows_ptr, count.min(max_rows));
        // Prefer exact 4-tuple match, fall back to matching local port + remote IP/port.
        if let Some(r) = rows.iter().find(|r| {
            r.dwLocalAddr == local_ip_ne
                && (r.dwLocalPort & 0xffff) == local_port_be
                && r.dwRemoteAddr == remote_ip_ne
                && (r.dwRemotePort & 0xffff) == remote_port_be
        }) {
            return Some(r.dwOwningPid);
        }
        rows.iter()
            .find(|r| {
                (r.dwLocalPort & 0xffff) == local_port_be
                    && r.dwRemoteAddr == remote_ip_ne
                    && (r.dwRemotePort & 0xffff) == remote_port_be
            })
            .map(|r| r.dwOwningPid)
    }
}

fn lookup_tcp6_pid(
    local_ip: Ipv6Addr,
    local_port: u16,
    remote_ip: Ipv6Addr,
    remote_port: u16,
) -> Option<u32> {
    let mut size: u32 = 0;
    // SAFETY: querying required buffer size.
    let status = unsafe {
        GetExtendedTcpTable(
            null_mut(),
            &mut size,
            0,
            u32::from(AF_INET6),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR {
        return None;
    }
    let mut buf = vec![0u8; (size as usize).saturating_add(4096)];
    let mut buf_size = buf.len() as u32;
    // SAFETY: buf is large enough to hold MIB_TCP6TABLE_OWNER_PID.
    let status = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut buf_size,
            0,
            u32::from(AF_INET6),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status != NO_ERROR || (buf_size as usize) < size_of::<MIB_TCP6TABLE_OWNER_PID>() {
        return None;
    }
    let local_bytes = local_ip.octets();
    let remote_bytes = remote_ip.octets();
    let local_port_be = u32::from(local_port.to_be());
    let remote_port_be = u32::from(remote_port.to_be());

    // SAFETY: GetExtendedTcpTable populated dwNumEntries MIB_TCP6ROW_OWNER_PID rows.
    unsafe {
        let table = &*(buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>());
        let count = table.dwNumEntries as usize;
        let rows_ptr = std::ptr::addr_of!(table.table).cast::<MIB_TCP6ROW_OWNER_PID>();
        let max_rows = (buf_size as usize - size_of::<u32>()) / size_of::<MIB_TCP6ROW_OWNER_PID>();
        let rows = std::slice::from_raw_parts(rows_ptr, count.min(max_rows));
        rows.iter()
            .find(|r| {
                r.ucLocalAddr == local_bytes
                    && (r.dwLocalPort & 0xffff) == local_port_be
                    && r.ucRemoteAddr == remote_bytes
                    && (r.dwRemotePort & 0xffff) == remote_port_be
            })
            .map(|r| r.dwOwningPid)
    }
}

fn query_process_image_path(pid: u32) -> Option<String> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    // SAFETY: OpenProcess returns null on failure or an owned process handle.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return None;
    }
    // SAFETY: raw is a valid newly opened handle.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: handle and buffer are valid.
    let ok = unsafe {
        QueryFullProcessImageNameW(handle.as_raw_handle(), 0, buf.as_mut_ptr(), &mut len)
    };
    if ok == 0 || len == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

/// Connects a TCP stream directly to `target` while pinning outbound packets to
/// `iface_index` via `IP_UNICAST_IF` / `IPV6_UNICAST_IF`, bypassing the Wintun `/1` routes.
pub fn connect_direct_on_interface(
    target: SocketAddr,
    iface_index: u32,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let family = match target {
        SocketAddr::V4(_) => i32::from(AF_INET),
        SocketAddr::V6(_) => i32::from(AF_INET6),
    };
    // SAFETY: WinSock is already initialized by Tokio/std networking in the daemon.
    let sock = unsafe { socket(family, SOCK_STREAM, IPPROTO_TCP) };
    if sock == INVALID_SOCKET {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }

    let bind_res = match target {
        SocketAddr::V4(_) => {
            // MSDN: IP_UNICAST_IF takes the interface index in network byte order (big-endian).
            let idx_be = iface_index.to_be();
            // SAFETY: sock and idx_be are valid for setsockopt(IP_UNICAST_IF).
            unsafe {
                setsockopt(
                    sock,
                    IPPROTO_IP,
                    IP_UNICAST_IF,
                    std::ptr::from_ref(&idx_be).cast(),
                    size_of::<u32>() as i32,
                )
            }
        }
        SocketAddr::V6(_) => {
            // MSDN: IPV6_UNICAST_IF takes the interface index in host byte order.
            let idx_ne = iface_index;
            // SAFETY: sock and idx_ne are valid for setsockopt(IPV6_UNICAST_IF).
            unsafe {
                setsockopt(
                    sock,
                    IPPROTO_IPV6,
                    IPV6_UNICAST_IF,
                    std::ptr::from_ref(&idx_ne).cast(),
                    size_of::<u32>() as i32,
                )
            }
        }
    };
    if bind_res == SOCKET_ERROR {
        let err = io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
        unsafe { closesocket(sock) };
        return Err(err);
    }

    // Switch to non-blocking mode for bounded connect timeout.
    let mut nonblocking: u32 = 1;
    if unsafe { ioctlsocket(sock, FIONBIO, &mut nonblocking) } == SOCKET_ERROR {
        let err = io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
        unsafe { closesocket(sock) };
        return Err(err);
    }

    let connect_rc = match target {
        SocketAddr::V4(v4) => {
            let sa = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: v4.port().to_be(),
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                },
                sin_zero: [0; 8],
            };
            // SAFETY: sa is a valid SOCKADDR_IN.
            unsafe {
                connect(
                    sock,
                    std::ptr::from_ref(&sa).cast::<SOCKADDR>(),
                    size_of::<SOCKADDR_IN>() as i32,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sa = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 {
                        Byte: v6.ip().octets(),
                    },
                },
                Anonymous: SOCKADDR_IN6_0 {
                    sin6_scope_id: v6.scope_id(),
                },
            };
            // SAFETY: sa is a valid SOCKADDR_IN6.
            unsafe {
                connect(
                    sock,
                    std::ptr::from_ref(&sa).cast::<SOCKADDR>(),
                    size_of::<SOCKADDR_IN6>() as i32,
                )
            }
        }
    };

    if connect_rc == SOCKET_ERROR {
        let code = unsafe { WSAGetLastError() };
        if code != WSAEWOULDBLOCK {
            unsafe { closesocket(sock) };
            return Err(io::Error::from_raw_os_error(code));
        }
        let mut write_fds = FD_SET {
            fd_count: 1,
            fd_array: [0; 64],
        };
        write_fds.fd_array[0] = sock;
        let mut except_fds = FD_SET {
            fd_count: 1,
            fd_array: [0; 64],
        };
        except_fds.fd_array[0] = sock;
        let tv = TIMEVAL {
            tv_sec: timeout.as_secs().min(i32::MAX as u64) as i32,
            tv_usec: timeout.subsec_micros() as i32,
        };
        // SAFETY: write_fds, except_fds, and tv are initialized.
        let ready = unsafe { select(0, null_mut(), &mut write_fds, &mut except_fds, &tv) };
        if ready <= 0 {
            unsafe { closesocket(sock) };
            return Err(if ready == 0 {
                io::Error::new(io::ErrorKind::TimedOut, "direct underlay TCP connect timed out")
            } else {
                io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
            });
        }
        let mut so_err: i32 = 0;
        let mut so_len = size_of::<i32>() as i32;
        // SAFETY: checking asynchronous connect result via SO_ERROR.
        if unsafe {
            getsockopt(
                sock,
                SOL_SOCKET,
                SO_ERROR,
                std::ptr::from_mut(&mut so_err).cast(),
                &mut so_len,
            )
        } == SOCKET_ERROR
            || so_err != 0
        {
            let err_code = if so_err != 0 {
                so_err
            } else {
                unsafe { WSAGetLastError() }
            };
            unsafe { closesocket(sock) };
            return Err(io::Error::from_raw_os_error(err_code));
        }
    }

    // SAFETY: sock is a connected non-blocking TCP socket owned solely by us.
    let stream = unsafe { TcpStream::from_raw_socket(sock as RawSocket) };
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Resolves the Windows process owning a local UDP socket via
/// `GetExtendedUdpTable(UDP_TABLE_OWNER_PID)` + `QueryFullProcessImageNameW`.
pub fn lookup_udp_owner(local: SocketAddr) -> Option<ProcessInfo> {
    let pid = match local.ip() {
        IpAddr::V4(lip) => lookup_udp4_pid(lip, local.port())?,
        IpAddr::V6(lip) => lookup_udp6_pid(lip, local.port())?,
    };
    if pid == 0 {
        return None;
    }
    let path = query_process_image_path(pid)?;
    let name = Path::new(&path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.clone());
    Some(ProcessInfo { pid, name, path })
}

fn lookup_udp4_pid(local_ip: Ipv4Addr, local_port: u16) -> Option<u32> {
    let mut size: u32 = 0;
    // SAFETY: querying required buffer size.
    let status = unsafe {
        GetExtendedUdpTable(
            null_mut(),
            &mut size,
            0,
            u32::from(AF_INET),
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR {
        return None;
    }
    let mut buf = vec![0u8; (size as usize).saturating_add(4096)];
    let mut buf_size = buf.len() as u32;
    // SAFETY: buf is large enough to hold MIB_UDPTABLE_OWNER_PID.
    let status = unsafe {
        GetExtendedUdpTable(
            buf.as_mut_ptr().cast(),
            &mut buf_size,
            0,
            u32::from(AF_INET),
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if status != NO_ERROR || (buf_size as usize) < size_of::<MIB_UDPTABLE_OWNER_PID>() {
        return None;
    }
    let local_ip_ne = u32::from_ne_bytes(local_ip.octets());
    let local_port_be = u32::from(local_port.to_be());

    // SAFETY: GetExtendedUdpTable populated dwNumEntries MIB_UDPROW_OWNER_PID rows.
    unsafe {
        let table = &*(buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>());
        let count = table.dwNumEntries as usize;
        let rows_ptr = std::ptr::addr_of!(table.table).cast::<MIB_UDPROW_OWNER_PID>();
        let max_rows = (buf_size as usize - size_of::<u32>()) / size_of::<MIB_UDPROW_OWNER_PID>();
        let rows = std::slice::from_raw_parts(rows_ptr, count.min(max_rows));
        let mut fallback = None;
        for row in rows {
            if (row.dwLocalPort & 0xFFFF) == local_port_be {
                if row.dwLocalAddr == local_ip_ne {
                    return Some(row.dwOwningPid);
                }
                if row.dwLocalAddr == 0 && fallback.is_none() {
                    fallback = Some(row.dwOwningPid);
                }
            }
        }
        fallback
    }
}

fn lookup_udp6_pid(local_ip: Ipv6Addr, local_port: u16) -> Option<u32> {
    let mut size: u32 = 0;
    // SAFETY: querying required buffer size.
    let status = unsafe {
        GetExtendedUdpTable(
            null_mut(),
            &mut size,
            0,
            u32::from(AF_INET6),
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR {
        return None;
    }
    let mut buf = vec![0u8; (size as usize).saturating_add(4096)];
    let mut buf_size = buf.len() as u32;
    // SAFETY: buf is large enough to hold MIB_UDP6TABLE_OWNER_PID.
    let status = unsafe {
        GetExtendedUdpTable(
            buf.as_mut_ptr().cast(),
            &mut buf_size,
            0,
            u32::from(AF_INET6),
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if status != NO_ERROR || (buf_size as usize) < size_of::<MIB_UDP6TABLE_OWNER_PID>() {
        return None;
    }
    let local_octets = local_ip.octets();
    let local_port_be = u32::from(local_port.to_be());

    // SAFETY: GetExtendedUdpTable populated dwNumEntries MIB_UDP6ROW_OWNER_PID rows.
    unsafe {
        let table = &*(buf.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>());
        let count = table.dwNumEntries as usize;
        let rows_ptr = std::ptr::addr_of!(table.table).cast::<MIB_UDP6ROW_OWNER_PID>();
        let max_rows = (buf_size as usize - size_of::<u32>()) / size_of::<MIB_UDP6ROW_OWNER_PID>();
        let rows = std::slice::from_raw_parts(rows_ptr, count.min(max_rows));
        let mut fallback = None;
        for row in rows {
            if (row.dwLocalPort & 0xFFFF) == local_port_be {
                if row.ucLocalAddr == local_octets {
                    return Some(row.dwOwningPid);
                }
                if row.ucLocalAddr == [0u8; 16] && fallback.is_none() {
                    fallback = Some(row.dwOwningPid);
                }
            }
        }
        fallback
    }
}

/// Binds a non-blocking UDP socket pinned to the physical underlay interface via
/// `IP_UNICAST_IF` / `IPV6_UNICAST_IF` so per-app bypassed UDP datagrams never
/// loop back into the Wintun `/1` routes.
pub fn bind_udp_direct_on_interface(is_ipv6: bool, iface_index: u32) -> io::Result<UdpSocket> {
    let family = if is_ipv6 {
        i32::from(AF_INET6)
    } else {
        i32::from(AF_INET)
    };
    // SAFETY: WinSock is initialized by Tokio/std networking in the daemon.
    let sock = unsafe { socket(family, SOCK_DGRAM, IPPROTO_UDP) };
    if sock == INVALID_SOCKET {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }

    let opt_res = if is_ipv6 {
        let idx_ne = iface_index;
        unsafe {
            setsockopt(
                sock,
                IPPROTO_IPV6,
                IPV6_UNICAST_IF,
                std::ptr::from_ref(&idx_ne).cast(),
                size_of::<u32>() as i32,
            )
        }
    } else {
        let idx_be = iface_index.to_be();
        unsafe {
            setsockopt(
                sock,
                IPPROTO_IP,
                IP_UNICAST_IF,
                std::ptr::from_ref(&idx_be).cast(),
                size_of::<u32>() as i32,
            )
        }
    };
    if opt_res == SOCKET_ERROR {
        let err = io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
        unsafe { closesocket(sock) };
        return Err(err);
    }

    let bind_res = if is_ipv6 {
        let sa = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: IN6_ADDR {
                u: IN6_ADDR_0 { Byte: [0u8; 16] },
            },
            Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
        };
        unsafe {
            bind(
                sock,
                std::ptr::from_ref(&sa).cast::<SOCKADDR>(),
                size_of::<SOCKADDR_IN6>() as i32,
            )
        }
    } else {
        let sa = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 { S_addr: 0 },
            },
            sin_zero: [0; 8],
        };
        unsafe {
            bind(
                sock,
                std::ptr::from_ref(&sa).cast::<SOCKADDR>(),
                size_of::<SOCKADDR_IN>() as i32,
            )
        }
    };
    if bind_res == SOCKET_ERROR {
        let err = io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
        unsafe { closesocket(sock) };
        return Err(err);
    }

    let mut nonblocking: u32 = 1;
    if unsafe { ioctlsocket(sock, FIONBIO, &mut nonblocking) } == SOCKET_ERROR {
        let err = io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
        unsafe { closesocket(sock) };
        return Err(err);
    }

    // SAFETY: sock is a bound non-blocking UDP socket owned solely by us.
    Ok(unsafe { UdpSocket::from_raw_socket(sock as RawSocket) })
}
