use super::*;

struct LocalCoreHandle {
    child: std::process::Child,
    #[cfg(windows)]
    _job: Option<netd_sidecar::JobObject>,
    engine: String,
    started_at: std::time::Instant,
    access_log_path: Option<PathBuf>,
    clash_api: Option<String>,
    clash_secret: Option<String>,
    socks_port: u16,
    http_port: u16,
}

static LOCAL_CORE_CHILD: OnceLock<Mutex<Option<LocalCoreHandle>>> = OnceLock::new();
static LOCAL_CLASH_CONN_IDS: OnceLock<Mutex<std::collections::HashMap<u64, String>>> =
    OnceLock::new();
static SYSPROXY_OP_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static LOCAL_CORE_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static LOCAL_CORE_INTENDED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn local_core_slot() -> &'static Mutex<Option<LocalCoreHandle>> {
    LOCAL_CORE_CHILD.get_or_init(|| Mutex::new(None))
}

fn clash_conn_ids_slot() -> &'static Mutex<std::collections::HashMap<u64, String>> {
    LOCAL_CLASH_CONN_IDS.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

pub(crate) fn sysproxy_op_lock() -> &'static Mutex<()> {
    SYSPROXY_OP_LOCK.get_or_init(|| Mutex::new(()))
}

pub(crate) fn is_local_core_intended() -> bool {
    LOCAL_CORE_INTENDED.load(std::sync::atomic::Ordering::SeqCst)
}

pub(crate) fn local_core_ports() -> (u16, u16) {
    if let Ok(guard) = local_core_slot().lock()
        && let Some(h) = guard.as_ref()
    {
        return (h.socks_port, h.http_port);
    }
    load_profiles()
        .ok()
        .map(|s| (s.routing.effective_socks_port(), s.routing.effective_http_port()))
        .unwrap_or((10808, 10809))
}

pub fn local_core_engine() -> Option<String> {
    let mut guard = local_core_slot().lock().ok()?;
    let handle = guard.as_mut()?;
    if handle.child.try_wait().ok().flatten().is_some() {
        *guard = None;
        return None;
    }
    Some(handle.engine.clone())
}

pub(crate) fn parse_windows_netstat_pid(output: &str, port: u16) -> Option<u32> {
    let suffix = format!(":{port}");
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        if !cols[3].eq_ignore_ascii_case("LISTENING") {
            continue;
        }
        if cols[1].ends_with(&suffix)
            && let Ok(pid) = cols[4].parse::<u32>()
            && pid > 0
        {
            return Some(pid);
        }
    }
    None
}

pub(crate) fn parse_tasklist_csv_name(output: &str) -> Option<String> {
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("INFO:") {
            continue;
        }
        if let Some(stripped) = line.strip_prefix('"') {
            if let Some(end) = stripped.find('"') {
                let name = stripped[..end].trim();
                if !name.is_empty() {
                    return Some(name.to_owned());
                }
            }
        } else if let Some((first, _)) = line.split_once(',') {
            let name = first.trim().trim_matches('"');
            if !name.is_empty() {
                return Some(name.to_owned());
            }
        }
    }
    None
}

pub(crate) fn find_port_owner(port: u16) -> Option<(u32, String)> {
    #[cfg(windows)]
    {
        let out = hidden_command("netstat")
            .args(["-ano", "-p", "tcp"])
            .output()
            .ok()?;
        let pid = parse_windows_netstat_pid(&String::from_utf8_lossy(&out.stdout), port)?;
        let tl = hidden_command("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .output()
            .ok();
        let name = tl
            .as_ref()
            .and_then(|o| parse_tasklist_csv_name(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_else(|| format!("PID {pid}"));
        Some((pid, name))
    }
}

fn fnv1a_u64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    if h == 0 { 1 } else { h }
}

const MAX_LOOPBACK_HTTP_BODY: usize = 2 * 1024 * 1024;

pub(crate) fn decode_http_chunked(mut input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = input.windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&input[..line_end]).ok()?;
        let hex = size_line.split(';').next()?.trim();
        if hex.is_empty() {
            return None;
        }
        let size = usize::from_str_radix(hex, 16).ok()?;
        input = &input[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if size > MAX_LOOPBACK_HTTP_BODY.saturating_sub(out.len()) {
            return None;
        }
        let chunk_end = size.checked_add(2)?;
        if input.len() < chunk_end || &input[size..chunk_end] != b"\r\n" {
            return None;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[chunk_end..];
    }
}

pub(crate) fn parse_http_loopback_body(raw: &[u8]) -> Option<String> {
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let header_bytes = &raw[..sep];
    let body_bytes = &raw[sep + 4..];
    let header_text = String::from_utf8_lossy(header_bytes);
    let mut lines = header_text.lines();
    let status_line = lines.next()?.trim();
    if !status_line.starts_with("HTTP/") {
        return None;
    }
    let status: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
    if !(200..300).contains(&status) {
        return None;
    }
    let is_chunked = lines.any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
        })
    });
    if is_chunked {
        let decoded = decode_http_chunked(body_bytes)?;
        Some(String::from_utf8_lossy(&decoded).into_owned())
    } else {
        Some(String::from_utf8_lossy(body_bytes).into_owned())
    }
}

fn http_loopback_request(
    addr: &str,
    method: &str,
    path: &str,
    bearer_secret: Option<&str>,
) -> Option<String> {
    let sock_addr: std::net::SocketAddr = addr.parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(400)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(400)));
    let auth_hdr = bearer_secret
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(String::new, |s| format!("Authorization: Bearer {s}\r\n"));
    let req =
        format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = Vec::new();
    let _ = stream.take(MAX_LOOPBACK_HTTP_BODY as u64).read_to_end(&mut buf);
    parse_http_loopback_body(&buf)
}

fn xray_logged_outbound(accepted: &str) -> Option<&str> {
    let (_, tags) = accepted.split_once(" [")?;
    let (tags, _) = tags.split_once(']')?;
    let outbound = tags
        .split_once(" ==> ")
        .or_else(|| tags.split_once(" -> "))
        .or_else(|| tags.split_once(" >> "))
        .map_or(tags, |(_, outbound)| outbound)
        .trim();
    (!outbound.is_empty()).then_some(outbound)
}

#[cfg(test)]
mod connection_tests {
    use super::{parse_http_loopback_body, xray_logged_outbound};

    #[test]
    fn reads_xray_outbound_without_fabricating_a_default() {
        for tags in ["[in ==> exit]", "[in -> exit]", "[in >> exit]", "[exit]"] {
            let line = format!("tcp:[2001:db8::1]:443 {tags} email:example");
            assert_eq!(xray_logged_outbound(&line), Some("exit"));
        }
        assert_eq!(xray_logged_outbound("tcp:example.test:443"), None);
    }

    #[test]
    fn parses_plain_and_chunked_loopback_http_responses() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"ok\":true}\n  ";
        assert_eq!(
            parse_http_loopback_body(plain).as_deref(),
            Some("{\"ok\":true}\n  ")
        );

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na;ext=1\r\n{\"download\r\n12\r\nTotal\":10485760,\"c\r\n0A\r\nonns\":[]}\n\r\n0\r\n\r\n";
        assert_eq!(
            parse_http_loopback_body(chunked).as_deref(),
            Some("{\"downloadTotal\":10485760,\"conns\":[]}\n")
        );

        let unauth = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\n\r\nno";
        assert_eq!(parse_http_loopback_body(unauth), None);

        let err500 = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\n\r\nerr";
        assert_eq!(parse_http_loopback_body(err500), None);

        let bad_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nbad\r\n0\r\n\r\n";
        assert_eq!(parse_http_loopback_body(bad_chunk), None);

        let truncated_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc";
        assert_eq!(parse_http_loopback_body(truncated_chunk), None);
    }
}

#[derive(Debug, Clone)]
pub struct LocalCoreConnection {
    pub entry: ConnectionEntry,
    pub source: Option<String>,
    pub process_path: Option<String>,
    pub chains: Vec<String>,
    pub start_time: Option<String>,
    pub inbound_type: Option<String>,
}

fn parse_xray_access_log_connections(path: &std::path::Path) -> Vec<LocalCoreConnection> {
    let Ok(mut file) = fs::File::open(path) else {
        return Vec::new();
    };
    let limit = 128 * 1024;
    let Ok(metadata) = file.metadata() else {
        return Vec::new();
    };
    let mut bytes = Vec::new();
    if file.seek(SeekFrom::Start(metadata.len().saturating_sub(limit))).is_err()
        || file.take(limit).read_to_end(&mut bytes).is_err()
    {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut out: Vec<LocalCoreConnection> = Vec::new();
    for (idx, line) in text.lines().rev().enumerate() {
        if out.len() >= 256 {
            break;
        }
        let Some((before_acc, after_acc)) = line.split_once(" accepted ") else {
            continue;
        };
        let mut tokens = after_acc.split_whitespace();
        let Some(target_tok) = tokens.next() else {
            continue;
        };
        let (proto, address) = if let Some(rest) = target_tok.strip_prefix("tcp:") {
            ("tcp", rest.to_owned())
        } else if let Some(rest) = target_tok.strip_prefix("udp:") {
            ("udp", rest.to_owned())
        } else if let Ok(url) = url::Url::parse(target_tok)
            && matches!(url.scheme(), "http" | "https")
            && let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default())
        {
            ("tcp", format!("{host}:{port}"))
        } else {
            ("tcp", target_tok.to_owned())
        };
        let host_only = address
            .rsplit_once(':')
            .map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']'))
            .unwrap_or(&address);
        let route = xray_logged_outbound(after_acc).map(str::to_owned);
        let host = if host_only.parse::<std::net::IpAddr>().is_err() && !host_only.is_empty() {
            Some(host_only.to_owned())
        } else {
            None
        };
        let before_tokens: Vec<&str> = before_acc.split_whitespace().collect();
        let start_time = if before_tokens.len() >= 3
            && (before_tokens[0].contains('/') || before_tokens[0].contains('-'))
            && before_tokens[1].contains(':')
        {
            Some(format!("{} {}", before_tokens[0], before_tokens[1]))
        } else {
            None
        };
        let source = before_tokens
            .last()
            .copied()
            .filter(|tok| *tok != "from")
            .map(|tok| {
                tok.strip_prefix("tcp:")
                    .or_else(|| tok.strip_prefix("udp:"))
                    .unwrap_or(tok)
                    .to_owned()
            })
            .filter(|s| !s.is_empty());
        let chains = route.clone().into_iter().collect();
        out.push(LocalCoreConnection {
            entry: ConnectionEntry {
                id: 900_000 + (idx as u64),
                protocol: proto.to_owned(),
                destination: address,
                active: false,
                tx_bytes: 0,
                rx_bytes: 0,
                process_name: Some("local-proxy".to_owned()),
                host,
                route,
                rule: None,
            },
            source,
            process_path: None,
            chains,
            start_time,
            inbound_type: Some("xray-access-log".to_owned()),
        });
    }
    out.reverse();
    out
}

fn fetch_clash_api_connections(addr: &str, secret: Option<&str>) -> Vec<LocalCoreConnection> {
    let Some(body) = http_loopback_request(addr, "GET", "/connections", secret) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) else {
        return Vec::new();
    };
    let Some(arr) = val.get("connections").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut id_map = std::collections::HashMap::new();
    let mut out = Vec::with_capacity(arr.len().min(512));
    for item in arr.iter().take(512) {
        let uuid = item.get("id").and_then(serde_json::Value::as_str).unwrap_or("");
        let id = fnv1a_u64(uuid);
        if !uuid.is_empty() {
            id_map.insert(id, uuid.to_owned());
        }
        let meta = item.get("metadata");
        let proto = meta
            .and_then(|m| m.get("network"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("tcp")
            .to_owned();
        let host = meta
            .and_then(|m| m.get("host"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let dst_ip = meta
            .and_then(|m| m.get("destinationIP"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let dst_port = meta
            .and_then(|m| m.get("destinationPort"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let dest_host = if !dst_ip.is_empty() {
            dst_ip
        } else {
            host.as_deref().unwrap_or("?")
        };
        let destination = if dst_port.is_empty() {
            dest_host.to_owned()
        } else if dest_host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{dest_host}]:{dst_port}")
        } else {
            format!("{dest_host}:{dst_port}")
        };
        let src_ip = meta
            .and_then(|m| m.get("sourceIP"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let src_port = meta
            .and_then(|m| m.get("sourcePort"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let source = src_ip.map(|ip| match src_port {
            Some(port) if ip.parse::<std::net::Ipv6Addr>().is_ok() => format!("[{ip}]:{port}"),
            Some(port) => format!("{ip}:{port}"),
            None => ip.to_owned(),
        });
        let chains: Vec<String> = item
            .get("chains")
            .and_then(serde_json::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let route = chains.first().cloned();
        let rule = item
            .get("rule")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|r| {
                let payload = item
                    .get("rulePayload")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if payload.is_empty() {
                    r.to_owned()
                } else {
                    format!("{r} ({payload})")
                }
            });
        let process_path = meta
            .and_then(|m| m.get("processPath"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let proc_name = process_path
            .as_deref()
            .and_then(|p| std::path::Path::new(p).file_name())
            .map(|f| f.to_string_lossy().into_owned());
        let start_time = item
            .get("start")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let inbound_type = meta
            .and_then(|m| m.get("type"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        out.push(LocalCoreConnection {
            entry: ConnectionEntry {
                id,
                protocol: proto,
                destination,
                active: true,
                tx_bytes: item.get("upload").and_then(serde_json::Value::as_u64).unwrap_or(0),
                rx_bytes: item.get("download").and_then(serde_json::Value::as_u64).unwrap_or(0),
                process_name: proc_name,
                host,
                route,
                rule,
            },
            source,
            process_path,
            chains,
            start_time,
            inbound_type,
        });
    }
    if let Ok(mut guard) = clash_conn_ids_slot().lock() {
        *guard = id_map;
    }
    out
}

pub fn local_core_connections() -> Vec<LocalCoreConnection> {
    let (clash_api, clash_secret, access_log) = {
        let Ok(guard) = local_core_slot().lock() else {
            return Vec::new();
        };
        match guard.as_ref() {
            Some(h) => (
                h.clash_api.clone(),
                h.clash_secret.clone(),
                h.access_log_path.clone(),
            ),
            None => (None, None, None),
        }
    };
    if let Some(addr) = clash_api {
        let list = fetch_clash_api_connections(&addr, clash_secret.as_deref());
        if !list.is_empty() {
            return list;
        }
    }
    if let Some(path) = access_log {
        return parse_xray_access_log_connections(&path);
    }
    Vec::new()
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct KillConnectionsOutcome {
    pub count: usize,
    pub supported: bool,
    pub restarted_core: bool,
    pub engine: Option<String>,
    pub message: String,
}

pub fn local_core_supports_single_kill() -> bool {
    local_core_slot()
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(|h| h.clash_api.is_some()))
        .unwrap_or(false)
}

pub(crate) fn build_local_kill_outcome(
    engine: Option<&str>,
    id: Option<u64>,
    has_clash_api: bool,
    deleted_count: usize,
    restarted_core: bool,
) -> KillConnectionsOutcome {
    let eng_owned = engine.map(str::to_owned);
    if has_clash_api {
        let message = if id.is_some() {
            if deleted_count > 0 {
                bi("已断开该连接", "Connection closed").to_owned()
            } else {
                bi("该连接已关闭", "Already closed").to_owned()
            }
        } else if deleted_count > 0 {
            if ui_is_en() {
                format!("Closed {deleted_count} active connections")
            } else {
                format!("已断开 {deleted_count} 条活跃连接")
            }
        } else {
            bi("当前无活跃连接需要断开", "No active connections to close").to_owned()
        };
        return KillConnectionsOutcome {
            count: deleted_count,
            supported: true,
            restarted_core: false,
            engine: eng_owned,
            message,
        };
    }

    if id.is_some() {
        let eng_zh = engine.unwrap_or("内核");
        let eng_en = engine.unwrap_or("proxy");
        return KillConnectionsOutcome {
            count: 0,
            supported: false,
            restarted_core: false,
            engine: eng_owned,
            message: if ui_is_en() {
                format!(
                    "Local {eng_en} System Proxy does not support closing a single connection; use \"Reset All Connections\" or switch to TUN mode."
                )
            } else {
                format!(
                    "本地 {eng_zh} 系统代理暂不支持精确断开单条连接，请使用“重置全部连接”或切换到 TUN 模式"
                )
            },
        };
    }

    if restarted_core {
        let eng_zh = engine.unwrap_or("代理");
        let eng_en = engine.unwrap_or("proxy");
        return KillConnectionsOutcome {
            count: 1,
            supported: true,
            restarted_core: true,
            engine: eng_owned,
            message: if ui_is_en() {
                format!("Reset local {eng_en} core; all connections were closed.")
            } else {
                format!("已重启本地 {eng_zh} 内核并重置全部连接")
            },
        };
    }

    KillConnectionsOutcome {
        count: 0,
        supported: false,
        restarted_core: false,
        engine: eng_owned,
        message: bi("当前无运行中的本地代理内核", "No running local proxy core").to_owned(),
    }
}

pub fn local_core_kill_connections(id: Option<u64>) -> Result<KillConnectionsOutcome, String> {
    let (engine, clash_api, clash_secret) = {
        let guard = local_core_slot()
            .lock()
            .map_err(|_| bi("本地代理内核锁异常", "Local proxy core lock poisoned").to_owned())?;
        guard
            .as_ref()
            .map_or((None, None, None), |h| (Some(h.engine.clone()), h.clash_api.clone(), h.clash_secret.clone()))
    };
    if let Some(addr) = clash_api {
        if let Some(cid) = id {
            let uuid = clash_conn_ids_slot()
                .lock()
                .ok()
                .and_then(|m| m.get(&cid).cloned());
            if let Some(u) = uuid {
                let _ = http_loopback_request(
                    &addr,
                    "DELETE",
                    &format!("/connections/{u}"),
                    clash_secret.as_deref(),
                );
                return Ok(build_local_kill_outcome(engine.as_deref(), id, true, 1, false));
            }
            return Ok(build_local_kill_outcome(engine.as_deref(), id, true, 0, false));
        } else {
            let active_count = fetch_clash_api_summary(&addr, clash_secret.as_deref())
                .map(|(_, _, active)| active)
                .unwrap_or(0);
            let _ = http_loopback_request(&addr, "DELETE", "/connections", clash_secret.as_deref());
            if let Ok(mut m) = clash_conn_ids_slot().lock() {
                m.clear();
            }
            return Ok(build_local_kill_outcome(engine.as_deref(), None, true, active_count, false));
        }
    }
    if id.is_some() {
        return Ok(build_local_kill_outcome(engine.as_deref(), id, false, 0, false));
    }
    if engine.is_some() {
        // For Xray/Hysteria2 in local-core mode, closing all connections resets the local core cleanly.
        let store = load_profiles()?;
        start_local_core_for_store(&store)?;
        return Ok(build_local_kill_outcome(engine.as_deref(), None, false, 1, true));
    }
    Ok(build_local_kill_outcome(None, None, false, 0, false))
}

#[cfg(windows)]
fn read_process_io_bytes(child: &std::process::Child) -> (u64, u64) {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }
    unsafe extern "system" {
        fn GetProcessIoCounters(
            h_process: *mut core::ffi::c_void,
            lp_io_counters: *mut IoCounters,
        ) -> i32;
    }
    let mut counters = IoCounters::default();
    let ok = unsafe { GetProcessIoCounters(child.as_raw_handle(), &mut counters) };
    if ok != 0 {
        // Each proxied byte traverses the local sidecar twice (client <-> core <-> remote).
        (
            counters.write_transfer_count / 2,
            counters.read_transfer_count / 2,
        )
    } else {
        (0, 0)
    }
}

fn fetch_clash_api_summary(addr: &str, secret: Option<&str>) -> Option<(u64, u64, usize)> {
    let body = http_loopback_request(addr, "GET", "/connections", secret)?;
    let val: serde_json::Value = serde_json::from_str(&body).ok()?;
    let tx = val.get("uploadTotal").and_then(serde_json::Value::as_u64)?;
    let rx = val.get("downloadTotal").and_then(serde_json::Value::as_u64)?;
    let active_sessions = val
        .get("connections")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    Some((tx, rx, active_sessions))
}

/// Returns `(engine_name, uptime_secs, tx_bytes, rx_bytes, active_sessions)` when the local
/// System Proxy sidecar is alive.
pub fn local_core_metrics() -> Option<(String, u64, u64, u64, usize)> {
    let (engine, uptime, mut tx, mut rx, clash_api, clash_secret) = {
        let mut guard = local_core_slot().lock().ok()?;
        let handle = guard.as_mut()?;
        if !matches!(handle.child.try_wait(), Ok(None)) {
            *guard = None;
            return None;
        }
        let (tx, rx) = read_process_io_bytes(&handle.child);
        (
            handle.engine.clone(),
            handle.started_at.elapsed().as_secs(),
            tx,
            rx,
            handle.clash_api.clone(),
            handle.clash_secret.clone(),
        )
    };
    let mut active_sessions = 0usize;
    if let Some(addr) = clash_api {
        if let Some((api_tx, api_rx, active)) =
            fetch_clash_api_summary(&addr, clash_secret.as_deref())
        {
            tx = api_tx;
            rx = api_rx;
            active_sessions = active;
        }
    }
    Some((engine, uptime, tx, rx, active_sessions))
}


pub fn stop_local_core() {
    LOCAL_CORE_INTENDED.store(false, std::sync::atomic::Ordering::SeqCst);
    LOCAL_CORE_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    if let Ok(mut guard) = local_core_slot().lock() {
        if let Some(mut handle) = guard.take() {
            let _ = handle.child.kill();
            let _ = handle.child.wait();
        }
    }
}

pub fn is_local_core_running() -> bool {
    if let Ok(mut guard) = local_core_slot().lock() {
        if let Some(ref mut handle) = *guard {
            if matches!(handle.child.try_wait(), Ok(None)) {
                return true;
            }
            *guard = None;
        }
    }
    false
}

pub(crate) fn find_sidecar_exe(filename: &str) -> Option<PathBuf> {
    let user_sc = private_user_work_dir("sidecars").join(filename);
    if user_sc.is_file() {
        return Some(user_sc);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join("sidecars").join(filename);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let pd = PathBuf::from(r"C:\ProgramData\Netd\sidecars").join(filename);
    if pd.is_file() {
        return Some(pd);
    }
    let pf = PathBuf::from(r"C:\Program Files\Netd\sidecars").join(filename);
    if pf.is_file() {
        return Some(pf);
    }
    None
}

pub(crate) fn find_geodata_dir() -> Option<String> {
    let mut candidates = vec![private_user_work_dir("sidecars")];
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("sidecars"));
    }
    candidates.push(PathBuf::from(r"C:\ProgramData\Netd\sidecars"));
    candidates.push(PathBuf::from(r"C:\Program Files\Netd\sidecars"));
    candidates
        .into_iter()
        .find(|dir| dir.join("geoip.dat").is_file() && dir.join("geosite.dat").is_file())
        .map(|dir| dir.to_string_lossy().into_owned())
}

pub fn start_local_core_for_store(store: &ProfileStore) -> Result<(), String> {
    // 1. Validate node, ports, and render config BEFORE stopping any running core.
    let active_id = store
        .active_id
        .as_deref()
        .ok_or_else(|| bi("请先选择一个节点", "Please select a node first").to_owned())?;
    let node = store
        .nodes
        .iter()
        .find(|n| n.id == active_id)
        .ok_or_else(|| bi("当前选中节点不存在", "Selected node no longer exists").to_owned())?;
    store.routing.validate_local_ports().map_err(|e| e.to_string())?;

    let local_dir = private_user_work_dir("local-core");
    fs::create_dir_all(&local_dir).map_err(|e| {
        format!(
            "{}: {e}",
            bi("创建本地内核目录失败", "Failed to create local core directory")
        )
    })?;
    let access_log_path = local_dir.join("xray.access.log");
    let _ = fs::write(&access_log_path, b"");
    let clash_api_addr = TcpListener::bind("127.0.0.1:0")
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| format!("127.0.0.1:{}", a.port()))
        .unwrap_or_else(|| "127.0.0.1:19090".to_owned());
    let clash_secret = generate_instance_token();
    let singbox_cache_path = local_dir
        .join("sing-box.cache.db")
        .to_string_lossy()
        .into_owned();

    let user_sidecars = private_user_work_dir("sidecars");
    let routing = &store.routing;
    let socks_port = routing.effective_socks_port();
    let http_port = routing.effective_http_port();
    let opts = RenderOptions {
        dns_server: routing
            .dns_server
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "1.1.1.1".to_owned()),
        strict_dns: routing.strict_dns,
        exit_lock: routing.exit_lock,
        auto_bypass_lan: routing.auto_bypass_lan,
        allow_lan: routing.allow_lan,
        lan_auth: routing.lan_auth_pair(),
        route_mode: match routing.routing_mode.as_str() {
            "direct" => RouteMode::Direct,
            "global" => RouteMode::Global,
            "rule" => RouteMode::BypassCn,
            _ => if routing.bypass_cn { RouteMode::BypassCn } else { RouteMode::Global },
        },
        direct_domains: routing.direct_domains.clone(),
        proxy_domains: routing.proxy_domains.clone(),
        block_domains: routing.block_domains.clone(),
        block_ips: routing.block_ips.clone(),
        block_ads: routing.block_ads,
        block_webrtc: routing.block_webrtc,
        direct_ips: routing.direct_ips.clone(),
        proxy_ips: routing.proxy_ips.clone(),
        bypass_apps: routing.bypass_apps.clone(),
        bypass_cidrs: routing.bypass_cidrs.clone(),
        serve_local_proxy: true,
        sidecar_socks_port: socks_port,
        sidecar_http_port: Some(http_port),
        enable_app_routes: false,
        route_groups: routing.route_groups.clone(),
        node_latencies: routing.node_latencies.clone(),
        xray_access_log: Some(access_log_path.to_string_lossy().into_owned()),
        singbox_clash_api: Some(clash_api_addr.clone()),
        singbox_clash_secret: Some(clash_secret.clone()),
        singbox_cache_file: Some(singbox_cache_path),
        singbox_ruleset_dir: Some(user_sidecars.to_string_lossy().into_owned()),
        singbox_managed_rulesets: true,
        config_override_patch: routing.config_override_patch.clone(),
        prefer_singbox_for_insecure: find_sidecar_exe("sing-box.exe").is_some(),
        geodata_dir: find_geodata_dir(),
        ..RenderOptions::default()
    };
    let generated = render_node_configs_with_nodes(node, &store.nodes, &opts).map_err(|e| {
        format!(
            "{}: {e}",
            bi("生成代理配置失败", "Failed to render proxy configuration")
        )
    })?;
    let cfg_json = generated.xray_json.ok_or_else(|| {
        bi(
            "当前节点协议暂不支持系统代理直出，请改用 TUN 模式",
            "This node protocol is not supported in local proxy mode; switch to TUN mode",
        )
        .to_owned()
    })?;
    let http_port = opts.effective_http_port();

    let (exe_path, cfg_path, subcmd) = match generated.engine {
        EngineKind::SingBox => {
            let exe = find_sidecar_exe("sing-box.exe").ok_or_else(|| {
                bi(
                    "当前节点（或路由组/链式代理）需要 sing-box 扩展核心；请前往「设置 → 维护与诊断」一键安装扩展核心 (sing-box) 或本地导入",
                    "This node (or route group / chain) requires sing-box; install it from Settings -> Maintenance & Diagnostics",
                )
                .to_owned()
            })?;
            (exe, local_dir.join("sing-box.local.json"), "run")
        }
        EngineKind::Hysteria2 => {
            let exe = find_sidecar_exe("hysteria.exe")
                .or_else(|| find_sidecar_exe("hysteria-windows-amd64.exe"))
                .ok_or_else(|| {
                    bi(
                        "未找到内置代理内核 hysteria.exe，请使用安装包安装或检查 sidecars 目录",
                        "Built-in core hysteria.exe not found; reinstall or check the sidecars folder",
                    )
                    .to_owned()
                })?;
            (exe, local_dir.join("hysteria.local.json"), "client")
        }
        EngineKind::Xray => {
            let exe = find_sidecar_exe("xray.exe").ok_or_else(|| {
                bi(
                    "未找到内置代理内核 xray.exe，请使用安装包安装或检查 sidecars 目录",
                    "Built-in core xray.exe not found; reinstall or check the sidecars folder",
                )
                .to_owned()
            })?;
            (exe, local_dir.join("xray.local.json"), "run")
        }
        EngineKind::DirectSocks5 => {
            return Err(bi(
                "当前节点协议暂不支持系统代理直出，请改用 TUN 模式",
                "This node protocol is not supported in local proxy mode; switch to TUN mode",
            )
            .to_owned());
        }
    };

    if generated.engine == EngineKind::SingBox {
        let mut needed: Vec<&'static str> = Vec::new();
        let mut push_needed = |tag: &'static str| {
            if !needed.contains(&tag) {
                needed.push(tag);
            }
        };
        if opts.route_mode == RouteMode::BypassCn {
            push_needed("geosite-cn");
            push_needed("geoip-cn");
        }
        if opts.block_ads && opts.route_mode != RouteMode::Direct {
            push_needed("geosite-category-ads-all");
        }
        let scan_domains = |list: &[String], push: &mut dyn FnMut(&'static str)| {
            for raw in list {
                let s = raw.trim();
                if s.eq_ignore_ascii_case("geosite:cn") {
                    push("geosite-cn");
                } else if s.eq_ignore_ascii_case("geosite:category-ads-all") {
                    push("geosite-category-ads-all");
                }
            }
        };
        let scan_ips = |list: &[String], push: &mut dyn FnMut(&'static str)| {
            for raw in list {
                if raw.trim().eq_ignore_ascii_case("geoip:cn") {
                    push("geoip-cn");
                }
            }
        };
        if opts.route_mode != RouteMode::Direct {
            scan_domains(&opts.block_domains, &mut push_needed);
            scan_domains(&opts.proxy_domains, &mut push_needed);
            scan_domains(&opts.direct_domains, &mut push_needed);
            scan_ips(&opts.block_ips, &mut push_needed);
            scan_ips(&opts.proxy_ips, &mut push_needed);
            scan_ips(&opts.direct_ips, &mut push_needed);
        }
        for g in &opts.route_groups {
            if g.enabled && (opts.route_mode != RouteMode::Direct || g.exit_lock) {
                scan_domains(&g.domains, &mut push_needed);
                scan_ips(&g.ips, &mut push_needed);
            }
        }
        if needed.iter().any(|tag| !is_srs_file(&user_sidecars.join(format!("{tag}.srs")))) {
            let proxy = active_http_proxy();
            ensure_singbox_rulesets(&user_sidecars, proxy.as_deref(), &needed, false);
            let missing: Vec<_> = needed.into_iter()
                .filter(|tag| !is_srs_file(&user_sidecars.join(format!("{tag}.srs"))))
                .map(|tag| format!("{tag}.srs"))
                .collect();
            if !missing.is_empty() {
                return Err(if ui_is_en() {
                    format!(
                        "sing-box is missing rule-sets: {}. Download and place them in {}, then reconnect.",
                        missing.join(", "),
                        user_sidecars.display()
                    )
                } else {
                    format!(
                        "sing-box 缺少规则集：{}。联网下载后放入 {}，再重试连接。",
                        missing.join("、"),
                        user_sidecars.display()
                    )
                });
            }
        }
    }

    // 2. Bump generation and stop any previous handle under a brief lock, then release
    // `local_core_slot()` before the up-to-18s readiness poll so UI/tray queries never block.
    let my_gen = LOCAL_CORE_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    {
        let mut guard = local_core_slot()
            .lock()
            .map_err(|_| bi("本地代理内核锁异常", "Local proxy core lock poisoned").to_owned())?;
        if let Some(mut old) = guard.take() {
            let _ = old.child.kill();
            let _ = old.child.wait();
        }
    }
    for port in [opts.sidecar_socks_port, http_port] {
        TcpListener::bind(("127.0.0.1", port)).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AddrInUse {
                if let Some((pid, name)) = find_port_owner(port) {
                    if ui_is_en() {
                        format!("Local port {port} is in use by {name} (PID {pid}). Close it or change ports in Settings -> General -> Advanced.")
                    } else {
                        format!("本地端口 {port} 已被 {name}（PID {pid}）占用。请关闭该进程或前往「设置 → 常规 → 高级」修改本地端口。")
                    }
                } else if ui_is_en() {
                    format!("Local port {port} is already in use. Close the conflicting app or change ports in Settings -> General -> Advanced.")
                } else {
                    format!("本地端口 {port} 已被占用。请关闭占用该端口的应用，或前往「设置 → 常规 → 高级」修改本地端口。")
                }
            } else if ui_is_en() {
                format!("Local proxy port {port} is unavailable: {error}")
            } else {
                format!("本地代理端口 {port} 不可用：{error}")
            }
        })?;
    }
    if generated.engine == EngineKind::SingBox {
        TcpListener::bind(&clash_api_addr).map_err(|error| {
            if ui_is_en() {
                format!("Diagnostics port {clash_api_addr} is unavailable: {error}")
            } else {
                format!("连接诊断端口 {clash_api_addr} 不可用：{error}")
            }
        })?;
    }
    write_private_file(&cfg_path, cfg_json.as_bytes()).map_err(|e| {
        format!(
            "{}: {e}",
            bi("写入本地内核配置失败", "Failed to write local core config")
        )
    })?;

    let mut cmd = hidden_command(&exe_path);
    cmd.args([subcmd, "-c", &cfg_path.to_string_lossy()]);
    if generated.engine == EngineKind::SingBox {
        // Keep sing-box CWD inside the writable user directory (never read-only Program Files).
        cmd.current_dir(&local_dir);
    } else if let Some(sidecar_dir) = exe_path.parent() {
        cmd.current_dir(sidecar_dir);
    }
    if generated.engine == EngineKind::Xray {
        let user_sidecars = private_user_work_dir("sidecars");
        if user_sidecars.join("geoip.dat").is_file() && user_sidecars.join("geosite.dat").is_file() {
            cmd.env("XRAY_LOCATION_ASSET", &user_sidecars);
        }
    }
    let stderr_path = local_dir.join("core.stderr.log");
    let (stdout_stdio, stderr_stdio) = match fs::File::create(&stderr_path) {
        Ok(f) => {
            let out = f
                .try_clone()
                .map(std::process::Stdio::from)
                .unwrap_or_else(|_| std::process::Stdio::null());
            (out, std::process::Stdio::from(f))
        }
        Err(_) => (std::process::Stdio::null(), std::process::Stdio::null()),
    };
    cmd.stdin(std::process::Stdio::null())
        .stdout(stdout_stdio)
        .stderr(stderr_stdio);

    let spawned = cmd.spawn();
    let mut child = spawned.map_err(|e| {
        format!(
            "{}: {e}",
            bi("启动本地代理内核失败", "Failed to start local proxy core")
        )
    })?;
    #[cfg(windows)]
    let job = {
        use std::os::windows::io::AsRawHandle;
        match netd_sidecar::JobObject::new() {
            Ok(j) => {
                let _ = j.assign(child.as_raw_handle());
                Some(j)
            }
            Err(_) => None,
        }
    };

    let read_core_err = || -> String {
        fs::read(&stderr_path)
            .ok()
            .map(|b| {
                let start = b.len().saturating_sub(600);
                let clean = strip_ansi_codes(&String::from_utf8_lossy(&b[start..]));
                clean
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .rev()
                    .take(2)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join(" | ")
            })
            .unwrap_or_default()
    };

    // Both inbound ports must be ready before reporting a successful start.
    // sing-box may fetch remote SRS rule-sets on first launch, so give it a generous window.
    let ports = [opts.sidecar_socks_port, http_port];
    let wait_secs = if generated.engine == EngineKind::SingBox { 18 } else { 4 };
    let poll_start = std::time::Instant::now();
    let deadline = poll_start + Duration::from_secs(wait_secs);
    let mut ready = false;
    while std::time::Instant::now() < deadline {
        if LOCAL_CORE_GEN.load(std::sync::atomic::Ordering::SeqCst) != my_gen {
            let _ = child.kill();
            let _ = child.wait();
            return Err(bi("本地代理内核启动已被取消", "Local proxy core startup was canceled").to_owned());
        }
        if let Ok(Some(status)) = child.try_wait() {
            let detail = read_core_err();
            let extra = if detail.is_empty() { String::new() } else { format!(" ({detail})") };
            return Err(if ui_is_en() {
                format!(
                    "Local proxy core exited immediately (code {:?}){extra}",
                    status.code()
                )
            } else {
                format!(
                    "本地代理内核启动后立即退出（退出码 {:?}）{extra}",
                    status.code()
                )
            });
        }
        if ports.iter().all(|port| {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], *port));
            TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok()
        }) {
            ready = true;
            break;
        }
        let step_ms = if poll_start.elapsed() < Duration::from_millis(500) { 35 } else { 80 };
        std::thread::sleep(Duration::from_millis(step_ms));
    }
    if !ready {
        let _ = child.kill();
        let _ = child.wait();
        let detail = read_core_err();
        let extra = if detail.is_empty() { String::new() } else { format!(" ({detail})") };
        return Err(if ui_is_en() {
            format!(
                "Local proxy core failed to become ready (SOCKS5 {}, HTTP {http_port}){extra}",
                opts.sidecar_socks_port
            )
        } else {
            format!(
                "本地代理内核未能就绪（SOCKS5 {}、HTTP {http_port}）{extra}",
                opts.sidecar_socks_port
            )
        });
    }

    let engine_label = match generated.engine {
        EngineKind::Xray => "xray",
        EngineKind::Hysteria2 => "hysteria2",
        EngineKind::SingBox => "sing-box",
        EngineKind::DirectSocks5 => "socks5",
    }
    .to_owned();
    let mut guard = local_core_slot()
        .lock()
        .map_err(|_| bi("本地代理内核锁异常", "Local proxy core lock poisoned").to_owned())?;
    if LOCAL_CORE_GEN.load(std::sync::atomic::Ordering::SeqCst) != my_gen {
        let _ = child.kill();
        let _ = child.wait();
        return Err(bi("本地代理内核启动已被取消", "Local proxy core startup was canceled").to_owned());
    }
    if let Some(mut old) = guard.take() {
        let _ = old.child.kill();
        let _ = old.child.wait();
    }
    *guard = Some(LocalCoreHandle {
        child,
        #[cfg(windows)]
        _job: job,
        engine: engine_label,
        started_at: std::time::Instant::now(),
        access_log_path: if generated.engine == EngineKind::Xray {
            Some(access_log_path)
        } else {
            None
        },
        clash_api: if generated.engine == EngineKind::SingBox {
            Some(clash_api_addr)
        } else {
            None
        },
        clash_secret: if generated.engine == EngineKind::SingBox {
            Some(clash_secret)
        } else {
            None
        },
        socks_port: opts.sidecar_socks_port,
        http_port,
    });
    LOCAL_CORE_INTENDED.store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}
