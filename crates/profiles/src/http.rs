//! HTTP/HTTPS client abstraction backed natively by Windows WinHTTP on Windows
//! (zero external `curl.exe` dependency for standard HTTP/HTTPS requests, with
//! chunked streaming progress and TLS 1.2/1.3 enforcement) and `curl` fallback
//! on non-Windows hosts or explicit SOCKS proxy overrides.

use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::hidden_command;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct HttpRequestOptions<'a> {
    pub proxy: Option<&'a str>,
    pub direct: bool,
    pub https_only: bool,
    pub connect_timeout_ms: u32,
    pub timeout_ms: u32,
    pub max_bytes: Option<u64>,
    pub user_agent: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
}

impl Default for HttpRequestOptions<'_> {
    fn default() -> Self {
        Self {
            proxy: None,
            direct: false,
            https_only: false,
            connect_timeout_ms: 15_000,
            timeout_ms: 15_000,
            max_bytes: None,
            user_agent: "Netd-Desktop",
            headers: &[],
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferStats {
    pub status: u16,
    pub bytes: u64,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedUrl {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WinHttpProxySpec {
    Direct,
    System,
    HttpProxy(String),
    FallbackCurl,
}

pub(crate) fn parse_http_url(url: &str, https_only: bool) -> io::Result<ParsedUrl> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(io::Error::new(ErrorKind::InvalidInput, "invalid URL"));
    }
    let lower = trimmed.to_ascii_lowercase();
    let (is_https, rest) = if lower.starts_with("https://") {
        (true, &trimmed["https://".len()..])
    } else if lower.starts_with("http://") {
        if https_only {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "HTTPS URL is required",
            ));
        }
        (false, &trimmed["http://".len()..])
    } else {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "URL must start with https:// or http://",
        ));
    };

    let split_idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..split_idx];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return Err(io::Error::new(ErrorKind::InvalidInput, "invalid URL host"));
    }
    let raw_tail = rest[split_idx..].split('#').next().unwrap_or("");
    let path_and_query = if raw_tail.is_empty() {
        "/".to_owned()
    } else if raw_tail.starts_with('?') {
        format!("/{raw_tail}")
    } else {
        raw_tail.to_owned()
    };

    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some(end) = after_bracket.find(']') else {
            return Err(io::Error::new(ErrorKind::InvalidInput, "unclosed IPv6 host"));
        };
        let host_part = &after_bracket[..end];
        if host_part.is_empty() || host_part.contains('[') || host_part.contains(']') {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid IPv6 host"));
        }
        let port_part = &after_bracket[end + 1..];
        let port = if port_part.is_empty() {
            default_port
        } else if let Some(digits) = port_part.strip_prefix(':') {
            digits
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "invalid URL port"))?
        } else {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid URL authority"));
        };
        (host_part.to_owned(), port)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid URL host"));
        }
        if let Some((h, digits)) = authority.rsplit_once(':') {
            if h.is_empty() || h.contains(':') {
                return Err(io::Error::new(ErrorKind::InvalidInput, "invalid URL host"));
            }
            let port = digits
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "invalid URL port"))?;
            (h.to_owned(), port)
        } else {
            (authority.to_owned(), default_port)
        }
    };

    Ok(ParsedUrl {
        is_https,
        host,
        port,
        path_and_query,
    })
}

pub(crate) fn validate_header(name: &str, value: &str) -> io::Result<()> {
    let n = name.trim();
    if n.is_empty() || n.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b':') {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid HTTP header name",
        ));
    }
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid HTTP header value",
        ));
    }
    Ok(())
}

fn validate_request_options(opts: &HttpRequestOptions<'_>) -> io::Result<()> {
    if opts.user_agent.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid HTTP user agent",
        ));
    }
    for (k, v) in opts.headers {
        validate_header(k, v)?;
    }
    Ok(())
}

pub(crate) fn redact_url_for_error(url: &str) -> String {
    let trimmed = url.trim();
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    if let Some(scheme_idx) = without_query.find("://") {
        let prefix = &without_query[..scheme_idx + 3];
        let rest = &without_query[scheme_idx + 3..];
        let path_idx = rest.find('/').unwrap_or(rest.len());
        let auth = &rest[..path_idx];
        let path = &rest[path_idx..];
        let host = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
        format!("{prefix}{host}{path}")
    } else {
        without_query.to_owned()
    }
}

#[allow(dead_code)]
pub(crate) fn normalize_winhttp_proxy(
    proxy: Option<&str>,
    direct: bool,
) -> io::Result<WinHttpProxySpec> {
    if direct {
        return Ok(WinHttpProxySpec::Direct);
    }
    let Some(raw) = proxy.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(WinHttpProxySpec::System);
    };
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid proxy specification",
        ));
    }
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("socks") || lower.starts_with("https://") || raw.contains('@') {
        return Ok(WinHttpProxySpec::FallbackCurl);
    }
    let stripped = if lower.starts_with("http://") {
        &raw["http://".len()..]
    } else {
        raw
    };
    let host_port = stripped.trim_end_matches('/');
    if host_port.is_empty() || host_port.contains('/') || host_port.contains('\\') {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "empty or malformed HTTP proxy host",
        ));
    }
    Ok(WinHttpProxySpec::HttpProxy(host_port.to_owned()))
}

pub(crate) fn parse_raw_http_headers(raw: &str) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("HTTP/") {
            continue;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            if !key.is_empty() {
                headers.push((key, value.trim().to_owned()));
            }
        }
    }
    headers
}

pub fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let target = name.trim().to_ascii_lowercase();
    headers
        .iter()
        .rev()
        .find(|(k, _)| *k == target)
        .map(|(_, v)| v.as_str())
}

pub fn http_get_response(url: &str, opts: &HttpRequestOptions<'_>) -> io::Result<HttpResponse> {
    transfer_with_options(url, opts, true, false)
}

pub fn http_get_text(url: &str, opts: &HttpRequestOptions<'_>) -> io::Result<String> {
    let resp = http_get_response(url, opts)?;
    String::from_utf8(resp.body).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))
}

pub fn http_probe_status(url: &str, opts: &HttpRequestOptions<'_>) -> io::Result<TransferStats> {
    let resp = transfer_with_options(url, opts, false, true)?;
    Ok(TransferStats {
        status: resp.status,
        bytes: resp.body.len() as u64,
        elapsed_ms: resp.elapsed_ms,
    })
}

pub fn http_download_to_writer<W: Write, F: FnMut(u64, Option<u64>)>(
    url: &str,
    opts: &HttpRequestOptions<'_>,
    writer: &mut W,
    on_progress: F,
) -> io::Result<TransferStats> {
    stream_with_options(url, opts, false, writer, on_progress)
}

pub fn http_download_to_file<F: FnMut(u64, Option<u64>)>(
    url: &str,
    dest: &Path,
    opts: &HttpRequestOptions<'_>,
    on_progress: F,
) -> io::Result<TransferStats> {
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        "{}.part.{}.{}",
        dest.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("download"),
        std::process::id(),
        seq
    );
    let tmp_path = dest.with_file_name(tmp_name);

    let res = (|| -> io::Result<TransferStats> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        let stats = stream_with_options(url, opts, false, &mut file, on_progress)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        crate::robust_rename_file(&tmp_path, dest)?;
        Ok(stats)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

pub fn basic_auth_header(username: &str, password: &str) -> String {
    let raw = format!("{username}:{password}");
    format!("Basic {}", crate::secrets::base64_encode(raw.as_bytes()))
}

pub fn http_put_bytes(
    url: &str,
    body: &[u8],
    opts: &HttpRequestOptions<'_>,
) -> io::Result<TransferStats> {
    let parsed = parse_http_url(url, opts.https_only)?;
    validate_request_options(opts)?;
    let proxy_spec = normalize_winhttp_proxy(opts.proxy, opts.direct)?;
    #[cfg(windows)]
    {
        if proxy_spec != WinHttpProxySpec::FallbackCurl {
            let (_handles, status, _cl, started) =
                winhttp_open_request(&parsed, opts, &proxy_spec, false, "PUT", Some(body))?;
            return Ok(TransferStats {
                status,
                bytes: body.len() as u64,
                elapsed_ms: started.elapsed().as_millis() as u64,
            });
        }
    }
    let _ = proxy_spec;
    curl_put_bytes(url.trim(), &parsed, body, opts)
}

fn transfer_with_options(
    url: &str,
    opts: &HttpRequestOptions<'_>,
    want_headers: bool,
    allow_3xx: bool,
) -> io::Result<HttpResponse> {
    let parsed = parse_http_url(url, opts.https_only)?;
    validate_request_options(opts)?;
    let proxy_spec = normalize_winhttp_proxy(opts.proxy, opts.direct)?;
    #[cfg(windows)]
    {
        if proxy_spec != WinHttpProxySpec::FallbackCurl {
            return winhttp_get_response(&parsed, opts, &proxy_spec, want_headers, allow_3xx);
        }
    }
    let _ = proxy_spec;
    curl_get_response(url.trim(), &parsed, opts, want_headers, allow_3xx)
}

fn stream_with_options<W: Write, F: FnMut(u64, Option<u64>)>(
    url: &str,
    opts: &HttpRequestOptions<'_>,
    allow_3xx: bool,
    writer: &mut W,
    on_progress: F,
) -> io::Result<TransferStats> {
    let parsed = parse_http_url(url, opts.https_only)?;
    validate_request_options(opts)?;
    let proxy_spec = normalize_winhttp_proxy(opts.proxy, opts.direct)?;
    #[cfg(windows)]
    {
        if proxy_spec != WinHttpProxySpec::FallbackCurl {
            return winhttp_stream_to_writer(
                &parsed,
                opts,
                &proxy_spec,
                allow_3xx,
                writer,
                on_progress,
            );
        }
    }
    let _ = proxy_spec;
    curl_stream_to_writer(url.trim(), &parsed, opts, allow_3xx, writer, on_progress)
}

#[cfg(windows)]
fn wide_checked(s: &str) -> io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    if s.contains('\0') {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "NUL byte in HTTP parameter",
        ));
    }
    Ok(std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect())
}

#[cfg(windows)]
struct WinHttpHandle(*mut core::ffi::c_void);

#[cfg(windows)]
impl WinHttpHandle {
    fn new(ptr: *mut core::ffi::c_void, ctx: &str) -> io::Result<Self> {
        if ptr.is_null() {
            // SAFETY: GetLastError takes no arguments and returns the calling thread's error code.
            let code = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            Err(io::Error::from_raw_os_error(code as i32))
                .map_err(|e| io::Error::new(e.kind(), format!("{ctx}: {e}")))
        } else {
            Ok(Self(ptr))
        }
    }
}

#[cfg(windows)]
impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: self.0 is a valid WinHTTP handle owned by this RAII wrapper.
            unsafe {
                windows_sys::Win32::Networking::WinHttp::WinHttpCloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
// Declaration order closes request handle before connection handle before session handle.
struct WinHttpRequestHandles {
    req: WinHttpHandle,
    _conn: WinHttpHandle,
    _session: WinHttpHandle,
}

#[cfg(windows)]
fn winhttp_last_error(ctx: &str) -> io::Error {
    // SAFETY: GetLastError has no preconditions.
    let code = unsafe { windows_sys::Win32::Foundation::GetLastError() };
    let base = io::Error::from_raw_os_error(code as i32);
    io::Error::new(base.kind(), format!("{ctx}: {base}"))
}

#[cfg(windows)]
fn winhttp_open_request(
    parsed: &ParsedUrl,
    opts: &HttpRequestOptions<'_>,
    proxy_spec: &WinHttpProxySpec,
    allow_3xx: bool,
    verb: &str,
    body: Option<&[u8]>,
) -> io::Result<(WinHttpRequestHandles, u16, Option<u64>, Instant)> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Networking::WinHttp::*;

    let started = Instant::now();
    let ua_w = wide_checked(if opts.user_agent.trim().is_empty() {
        "Netd-Desktop"
    } else {
        opts.user_agent
    })?;
    let proxy_w = match proxy_spec {
        WinHttpProxySpec::HttpProxy(p) => Some(wide_checked(p)?),
        _ => None,
    };

    // SAFETY: wide pointers remain valid for the duration of WinHttpOpen.
    let raw_session = unsafe {
        match proxy_spec {
            WinHttpProxySpec::Direct => {
                WinHttpOpen(ua_w.as_ptr(), WINHTTP_ACCESS_TYPE_NO_PROXY, null(), null(), 0)
            }
            WinHttpProxySpec::HttpProxy(_) => WinHttpOpen(
                ua_w.as_ptr(),
                WINHTTP_ACCESS_TYPE_NAMED_PROXY,
                proxy_w.as_ref().map_or(null(), |w| w.as_ptr()),
                null(),
                0,
            ),
            WinHttpProxySpec::System | WinHttpProxySpec::FallbackCurl => {
                let ptr = WinHttpOpen(
                    ua_w.as_ptr(),
                    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                    null(),
                    null(),
                    0,
                );
                if ptr.is_null() {
                    WinHttpOpen(
                        ua_w.as_ptr(),
                        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                        null(),
                        null(),
                        0,
                    )
                } else {
                    ptr
                }
            }
        }
    };
    let session = WinHttpHandle::new(raw_session, "WinHttpOpen")?;

    let conn_ms = opts.connect_timeout_ms.clamp(1_000, 120_000) as i32;
    let total_ms = opts.timeout_ms.clamp(1_000, 300_000) as i32;
    // SAFETY: session.0 is valid.
    unsafe {
        if WinHttpSetTimeouts(session.0, conn_ms, conn_ms, total_ms, total_ms) == 0 {
            return Err(winhttp_last_error("WinHttpSetTimeouts"));
        }
        let tls12_13 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
        if WinHttpSetOption(
            session.0,
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            std::ptr::from_ref(&tls12_13).cast(),
            size_of::<u32>() as u32,
        ) == 0
        {
            let tls12 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
            if WinHttpSetOption(
                session.0,
                WINHTTP_OPTION_SECURE_PROTOCOLS,
                std::ptr::from_ref(&tls12).cast(),
                size_of::<u32>() as u32,
            ) == 0
            {
                return Err(winhttp_last_error(
                    "WinHttpSetOption(WINHTTP_OPTION_SECURE_PROTOCOLS)",
                ));
            }
        }
    }

    let host_w = wide_checked(&parsed.host)?;
    // SAFETY: session.0 and host_w stay alive; WinHttpConnect returns owned handle.
    let conn = WinHttpHandle::new(
        unsafe { WinHttpConnect(session.0, host_w.as_ptr(), parsed.port, 0) },
        "WinHttpConnect",
    )?;

    let verb_w = wide_checked(verb)?;
    let path_w = wide_checked(&parsed.path_and_query)?;
    let flags = if parsed.is_https {
        WINHTTP_FLAG_SECURE
    } else {
        0
    };
    // SAFETY: conn.0, verb_w, and path_w are valid null-terminated UTF-16 strings.
    let req = WinHttpHandle::new(
        unsafe {
            WinHttpOpenRequest(
                conn.0,
                verb_w.as_ptr(),
                path_w.as_ptr(),
                null(),
                null(),
                null(),
                flags,
            )
        },
        "WinHttpOpenRequest",
    )?;

    let has_sensitive_header = opts.headers.iter().any(|(k, _)| {
        let k = k.trim();
        k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("cookie")
    });
    let allow_redirects = verb.eq_ignore_ascii_case("GET") && !has_sensitive_header;
    let redirect_policy = if !allow_redirects {
        WINHTTP_OPTION_REDIRECT_POLICY_NEVER
    } else if parsed.is_https || opts.https_only {
        WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP
    } else {
        WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS
    };
    // SAFETY: req.0 is valid and redirect_policy is a 4-byte DWORD.
    if unsafe {
        WinHttpSetOption(
            req.0,
            WINHTTP_OPTION_REDIRECT_POLICY,
            std::ptr::from_ref(&redirect_policy).cast(),
            size_of::<u32>() as u32,
        )
    } == 0
    {
        return Err(winhttp_last_error(
            "WinHttpSetOption(WINHTTP_OPTION_REDIRECT_POLICY)",
        ));
    }

    if !opts.headers.is_empty() {
        let mut combined = String::new();
        for (name, val) in opts.headers {
            combined.push_str(name.trim());
            combined.push_str(": ");
            combined.push_str(val.trim());
            combined.push_str("\r\n");
        }
        let hdr_w = wide_checked(&combined)?;
        // SAFETY: req.0 and hdr_w are valid; WINHTTP_ADDREQ_FLAG_ADD | REPLACE updates headers.
        if unsafe {
            WinHttpAddRequestHeaders(
                req.0,
                hdr_w.as_ptr(),
                u32::MAX,
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
            )
        } == 0
        {
            return Err(winhttp_last_error("WinHttpAddRequestHeaders"));
        }
    }

    let (opt_ptr, opt_len) = match body {
        Some(bytes) => {
            let len = u32::try_from(bytes.len()).map_err(|_| {
                io::Error::new(
                    ErrorKind::InvalidInput,
                    "request body exceeds WinHTTP u32 limit",
                )
            })?;
            let ptr = if bytes.is_empty() {
                null()
            } else {
                bytes.as_ptr().cast()
            };
            (ptr, len)
        }
        None => (null(), 0),
    };
    // SAFETY: req.0 and optional request body bytes stay valid for synchronous send + response.
    if unsafe { WinHttpSendRequest(req.0, null(), 0, opt_ptr, opt_len, opt_len, 0) } == 0 {
        return Err(winhttp_last_error("WinHttpSendRequest"));
    }
    if unsafe { WinHttpReceiveResponse(req.0, null_mut()) } == 0 {
        return Err(winhttp_last_error("WinHttpReceiveResponse"));
    }

    let mut status: u32 = 0;
    let mut status_len: u32 = size_of::<u32>() as u32;
    if unsafe {
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            std::ptr::from_mut(&mut status).cast(),
            &mut status_len,
            null_mut(),
        )
    } == 0
    {
        return Err(winhttp_last_error("WinHttpQueryHeaders(status)"));
    }

    let status_u16 = u16::try_from(status).unwrap_or(0);
    let ok = if allow_3xx {
        (200..400).contains(&status_u16) || matches!(status_u16, 403 | 429)
    } else {
        (200..300).contains(&status_u16)
    };
    if !ok {
        return Err(io::Error::other(format!("HTTP status {status_u16}")));
    }

    let mut cl_buf = [0u16; 64];
    let mut cl_bytes = (cl_buf.len() * size_of::<u16>()) as u32;
    let content_length = if unsafe {
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_CONTENT_LENGTH,
            null(),
            cl_buf.as_mut_ptr().cast(),
            &mut cl_bytes,
            null_mut(),
        )
    } != 0
    {
        let u16_len = (cl_bytes as usize) / size_of::<u16>();
        String::from_utf16_lossy(&cl_buf[..u16_len.min(cl_buf.len())])
            .trim_matches('\0')
            .trim()
            .parse::<u64>()
            .ok()
    } else {
        None
    };

    if let (Some(cl), Some(limit)) = (content_length, opts.max_bytes)
        && cl > limit
    {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("response Content-Length ({cl}) exceeds limit ({limit})"),
        ));
    }

    let handles = WinHttpRequestHandles {
        req,
        _conn: conn,
        _session: session,
    };
    Ok((handles, status_u16, content_length, started))
}

#[cfg(windows)]
fn winhttp_query_raw_headers(req: &WinHttpHandle) -> Vec<(String, String)> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError};
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_QUERY_RAW_HEADERS_CRLF, WinHttpQueryHeaders,
    };

    const MAX_RAW_HEADERS_BYTES: u32 = 1024 * 1024;
    let mut bytes_len: u32 = 0;
    // SAFETY: first call probes required buffer size in bytes.
    let sizing_ok = unsafe {
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_RAW_HEADERS_CRLF,
            null(),
            null_mut(),
            &mut bytes_len,
            null_mut(),
        )
    };
    if sizing_ok != 0
        || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
        || bytes_len == 0
        || bytes_len > MAX_RAW_HEADERS_BYTES
    {
        return Vec::new();
    }
    let u16_count = (bytes_len as usize).div_ceil(size_of::<u16>());
    let mut buf = vec![0u16; u16_count];
    // SAFETY: buf has capacity for at least bytes_len bytes.
    if unsafe {
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_RAW_HEADERS_CRLF,
            null(),
            buf.as_mut_ptr().cast(),
            &mut bytes_len,
            null_mut(),
        )
    } == 0
    {
        return Vec::new();
    }
    let actual_u16 = (bytes_len as usize) / size_of::<u16>();
    let raw = String::from_utf16_lossy(&buf[..actual_u16.min(buf.len())]);
    parse_raw_http_headers(&raw)
}

#[cfg(windows)]
fn winhttp_read_body<W: Write, F: FnMut(u64, Option<u64>)>(
    req: &WinHttpHandle,
    opts: &HttpRequestOptions<'_>,
    content_length: Option<u64>,
    started: Instant,
    writer: &mut W,
    mut on_progress: F,
) -> io::Result<u64> {
    use windows_sys::Win32::Networking::WinHttp::WinHttpReadData;

    let deadline =
        started + Duration::from_millis(u64::from(opts.timeout_ms.clamp(1_000, 300_000)));
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    let mut last_report_at = Instant::now();
    let mut last_report_bytes: u64 = 0;

    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "HTTP response body timed out",
            ));
        }
        let mut read_bytes: u32 = 0;
        // SAFETY: req.0 is open and buf is a valid mutable slice.
        if unsafe { WinHttpReadData(req.0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut read_bytes) }
            == 0
        {
            return Err(winhttp_last_error("WinHttpReadData"));
        }
        if read_bytes == 0 {
            break;
        }
        let n = read_bytes as usize;
        total = total.saturating_add(n as u64);
        if let Some(limit) = opts.max_bytes
            && total > limit
        {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("response size exceeds limit ({limit} bytes)"),
            ));
        }
        writer.write_all(&buf[..n])?;
        if last_report_at.elapsed() >= Duration::from_millis(100)
            || total.saturating_sub(last_report_bytes) >= 256 * 1024
        {
            on_progress(total, content_length);
            last_report_at = Instant::now();
            last_report_bytes = total;
        }
    }
    on_progress(total, content_length);
    Ok(total)
}

#[cfg(windows)]
fn winhttp_get_response(
    parsed: &ParsedUrl,
    opts: &HttpRequestOptions<'_>,
    proxy_spec: &WinHttpProxySpec,
    want_headers: bool,
    allow_3xx: bool,
) -> io::Result<HttpResponse> {
    let (handles, status, content_length, started) =
        winhttp_open_request(parsed, opts, proxy_spec, allow_3xx, "GET", None)?;
    let headers = if want_headers {
        winhttp_query_raw_headers(&handles.req)
    } else {
        Vec::new()
    };
    let mut body = Vec::new();
    let _ = winhttp_read_body(&handles.req, opts, content_length, started, &mut body, |_, _| {})?;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(HttpResponse {
        status,
        headers,
        body,
        elapsed_ms,
    })
}

#[cfg(windows)]
fn winhttp_stream_to_writer<W: Write, F: FnMut(u64, Option<u64>)>(
    parsed: &ParsedUrl,
    opts: &HttpRequestOptions<'_>,
    proxy_spec: &WinHttpProxySpec,
    allow_3xx: bool,
    writer: &mut W,
    on_progress: F,
) -> io::Result<TransferStats> {
    let (handles, status, content_length, started) =
        winhttp_open_request(parsed, opts, proxy_spec, allow_3xx, "GET", None)?;
    let bytes = winhttp_read_body(&handles.req, opts, content_length, started, writer, on_progress)?;
    Ok(TransferStats {
        status,
        bytes,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

fn curl_executable() -> std::path::PathBuf {
    #[cfg(windows)]
    {
        if let Some(root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("windir")) {
            let sys32 = Path::new(&root).join("System32").join("curl.exe");
            if sys32.is_file() {
                return sys32;
            }
        }
        std::path::PathBuf::from("curl.exe")
    }
    #[cfg(not(windows))]
    {
        std::path::PathBuf::from("curl")
    }
}

struct ChildGuard(Option<std::process::Child>);

impl ChildGuard {
    fn new(child: std::process::Child) -> Self {
        Self(Some(child))
    }

    fn child_mut(&mut self) -> io::Result<&mut std::process::Child> {
        self.0
            .as_mut()
            .ok_or_else(|| io::Error::other("child process already finished"))
    }

    fn wait(mut self) -> io::Result<std::process::ExitStatus> {
        if let Some(mut c) = self.0.take() {
            c.wait()
        } else {
            Err(io::Error::other("child process already finished"))
        }
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

struct TempFileGuard(Option<std::path::PathBuf>);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

fn escape_curl_config_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 2);
    out.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\0' => {}
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

pub(crate) fn build_curl_config(url: &str, opts: &HttpRequestOptions<'_>) -> String {
    use std::fmt::Write as _;
    let mut cfg = String::new();
    let ua = if opts.user_agent.trim().is_empty() {
        "Netd-Desktop"
    } else {
        opts.user_agent
    };
    let _ = writeln!(cfg, "user-agent = {}", escape_curl_config_value(ua));
    for (k, v) in opts.headers {
        let header_line = format!("{}: {}", k.trim(), v.trim());
        let _ = writeln!(cfg, "header = {}", escape_curl_config_value(&header_line));
    }
    if opts.direct {
        cfg.push_str("noproxy = \"*\"\n");
    } else if let Some(p) = opts.proxy.map(str::trim).filter(|s| !s.is_empty()) {
        cfg.push_str("noproxy = \"\"\n");
        let _ = writeln!(cfg, "proxy = {}", escape_curl_config_value(p));
    }
    let _ = writeln!(cfg, "url = {}", escape_curl_config_value(url.trim()));
    cfg
}

fn create_temp_curl_config(cfg: &str) -> io::Result<(TempFileGuard, std::path::PathBuf)> {
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("netd-curl-{}-{}.cfg", std::process::id(), seq));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path)?;
    let guard = TempFileGuard(Some(path.clone()));
    file.write_all(cfg.as_bytes())?;
    file.flush()?;
    Ok((guard, path))
}

fn build_curl_command(
    parsed: &ParsedUrl,
    opts: &HttpRequestOptions<'_>,
    is_get: bool,
    include_headers: bool,
    allow_3xx: bool,
    config_path: Option<&Path>,
    extra_args: &[&str],
) -> std::process::Command {
    let mut cmd = hidden_command(curl_executable());
    cmd.arg("-sS");
    let has_sensitive_header = opts.headers.iter().any(|(k, _)| {
        let k = k.trim();
        k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("cookie")
    });
    if is_get && !has_sensitive_header {
        cmd.args(["-L", "--max-redirs", "10"]);
    }
    if include_headers || allow_3xx {
        cmd.arg("-i");
    }
    if !allow_3xx {
        cmd.arg("-f");
    }
    let proto_spec = if opts.https_only { "=https" } else { "=http,https" };
    let proto_redir = if opts.https_only || parsed.is_https {
        "=https"
    } else {
        "=http,https"
    };
    let connect_secs = opts.connect_timeout_ms.div_ceil(1000).max(1).to_string();
    let max_secs = opts.timeout_ms.div_ceil(1000).max(1).to_string();
    cmd.args([
        "--tlsv1.2",
        "--proto",
        proto_spec,
        "--proto-redir",
        proto_redir,
        "--connect-timeout",
        &connect_secs,
        "--max-time",
        &max_secs,
    ]);
    if let Some(limit) = opts.max_bytes {
        cmd.args(["--max-filesize", &limit.to_string()]);
    }
    if let Some(path) = config_path {
        cmd.arg("-K").arg(path);
    } else {
        cmd.args(["-K", "-"]);
    }
    if !extra_args.is_empty() {
        cmd.args(extra_args);
    }
    cmd
}

fn sanitize_curl_error(url: &str, raw_stderr: &str, fallback_prefix: &str) -> String {
    let redacted = redact_url_for_error(url);
    let trimmed = raw_stderr.trim();
    if trimmed.is_empty() {
        format!("{fallback_prefix} ({redacted})")
    } else {
        let url_trimmed = url.trim();
        if !url_trimmed.is_empty() && trimmed.contains(url_trimmed) {
            trimmed.replace(url_trimmed, &redacted)
        } else {
            trimmed.to_owned()
        }
    }
}

fn spawn_curl_stderr_reader<'a>(
    scope: &'a std::thread::Scope<'a, '_>,
    stderr: Option<std::process::ChildStderr>,
) -> std::thread::ScopedJoinHandle<'a, String> {
    scope.spawn(move || {
        let mut buf = Vec::new();
        if let Some(se) = stderr {
            let _ = se.take(64 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).trim().to_owned()
    })
}

pub(crate) fn split_curl_include_headers(raw: &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut rest = raw;
    let mut last_status = 0u16;
    let mut last_headers = Vec::new();
    while rest.starts_with(b"HTTP/") {
        let crlf = rest.windows(4).position(|w| w == b"\r\n\r\n").map(|p| (p, 4usize));
        let lflf = rest.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2usize));
        let sep = match (crlf, lflf) {
            (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
            (a, b) => a.or(b),
        };
        let Some((hdr_end, sep_len)) = sep else {
            break;
        };
        let hdr_text = String::from_utf8_lossy(&rest[..hdr_end]);
        let Some(status_line) = hdr_text.lines().next() else {
            break;
        };
        let mut parts = status_line.split_whitespace();
        let Some(proto) = parts.next() else {
            break;
        };
        let Some(code_str) = parts.next() else {
            break;
        };
        let Ok(code) = code_str.parse::<u16>() else {
            break;
        };
        if !proto.starts_with("HTTP/") || code_str.len() != 3 || !(100..=599).contains(&code) {
            break;
        }
        last_status = code;
        last_headers = parse_raw_http_headers(&hdr_text);
        rest = &rest[hdr_end + sep_len..];
    }
    (last_status, last_headers, rest.to_vec())
}

fn curl_get_response(
    url: &str,
    parsed: &ParsedUrl,
    opts: &HttpRequestOptions<'_>,
    want_headers: bool,
    allow_3xx: bool,
) -> io::Result<HttpResponse> {
    const DEFAULT_MAX_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;
    let started = Instant::now();
    let include_headers = want_headers || allow_3xx;
    let cfg = build_curl_config(url, opts);
    let mut cmd = build_curl_command(parsed, opts, true, include_headers, allow_3xx, None, &[]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = ChildGuard::new(cmd.spawn()?);
    let mut stdin = child.child_mut()?.stdin.take();
    let mut stdout = child
        .child_mut()?
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing stdout pipe from curl"))?;
    let stderr = child.child_mut()?.stderr.take();

    let stream_limit = if include_headers {
        opts.max_bytes
            .unwrap_or(DEFAULT_MAX_RESPONSE_BYTES)
            .saturating_add(1024 * 1024)
    } else {
        opts.max_bytes.unwrap_or(DEFAULT_MAX_RESPONSE_BYTES)
    };

    let mut raw_stdout = Vec::new();
    let (read_res, stderr_msg) = std::thread::scope(|s| {
        let stdin_handle = s.spawn(move || {
            if let Some(mut st) = stdin.take() {
                match st.write_all(cfg.as_bytes()) {
                    Ok(()) => {}
                    Err(e) if e.kind() == ErrorKind::BrokenPipe => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        });
        let stderr_handle = spawn_curl_stderr_reader(s, stderr);

        let mut buf = [0u8; 64 * 1024];
        let mut r_res: io::Result<()> = Ok(());
        loop {
            match stdout.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let next_len = (raw_stdout.len() as u64).saturating_add(n as u64);
                    if next_len > stream_limit {
                        drop(stdout);
                        child.kill_and_wait();
                        r_res = Err(io::Error::new(
                            ErrorKind::InvalidData,
                            format!(
                                "response size exceeds limit ({} bytes)",
                                opts.max_bytes.unwrap_or(DEFAULT_MAX_RESPONSE_BYTES)
                            ),
                        ));
                        break;
                    }
                    raw_stdout.extend_from_slice(&buf[..n]);
                }
                Err(e) => {
                    drop(stdout);
                    child.kill_and_wait();
                    r_res = Err(e);
                    break;
                }
            }
        }
        let _ = stdin_handle.join();
        let se_msg = stderr_handle.join().unwrap_or_default();
        (r_res, se_msg)
    });

    read_res?;
    let status = child.wait()?;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    if !status.success() {
        return Err(io::Error::other(sanitize_curl_error(
            url,
            &stderr_msg,
            "HTTP request failed",
        )));
    }
    if include_headers {
        let (code_hdr, headers, body) = split_curl_include_headers(&raw_stdout);
        let code = if code_hdr == 0 { 200 } else { code_hdr };
        let ok = if allow_3xx {
            (200..400).contains(&code) || matches!(code, 403 | 429)
        } else {
            (200..300).contains(&code)
        };
        if !ok {
            return Err(io::Error::other(format!("HTTP status {code}")));
        }
        if let Some(limit) = opts.max_bytes
            && (body.len() as u64) > limit
        {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("response size exceeds limit ({limit} bytes)"),
            ));
        }
        Ok(HttpResponse {
            status: code,
            headers: if want_headers { headers } else { Vec::new() },
            body,
            elapsed_ms,
        })
    } else {
        if let Some(limit) = opts.max_bytes
            && (raw_stdout.len() as u64) > limit
        {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("response size exceeds limit ({limit} bytes)"),
            ));
        }
        Ok(HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: raw_stdout,
            elapsed_ms,
        })
    }
}

fn curl_stream_to_writer<W: Write, F: FnMut(u64, Option<u64>)>(
    url: &str,
    parsed: &ParsedUrl,
    opts: &HttpRequestOptions<'_>,
    allow_3xx: bool,
    writer: &mut W,
    mut on_progress: F,
) -> io::Result<TransferStats> {
    let started = Instant::now();
    let cfg = build_curl_config(url, opts);
    let mut cmd = build_curl_command(parsed, opts, true, false, allow_3xx, None, &[]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = ChildGuard::new(cmd.spawn()?);
    let mut stdin = child.child_mut()?.stdin.take();
    let mut stdout = child
        .child_mut()?
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing stdout pipe from curl"))?;
    let stderr = child.child_mut()?.stderr.take();

    let mut total: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    let mut last_report_at = Instant::now();
    let mut last_report_bytes: u64 = 0;

    let (stream_res, stderr_msg) = std::thread::scope(|s| {
        let stdin_handle = s.spawn(move || {
            if let Some(mut st) = stdin.take() {
                match st.write_all(cfg.as_bytes()) {
                    Ok(()) => {}
                    Err(e) if e.kind() == ErrorKind::BrokenPipe => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        });
        let stderr_handle = spawn_curl_stderr_reader(s, stderr);

        let mut res: io::Result<()> = Ok(());
        loop {
            match stdout.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    total = total.saturating_add(n as u64);
                    if let Some(limit) = opts.max_bytes
                        && total > limit
                    {
                        drop(stdout);
                        child.kill_and_wait();
                        res = Err(io::Error::new(
                            ErrorKind::InvalidData,
                            format!("response size exceeds limit ({limit} bytes)"),
                        ));
                        break;
                    }
                    if let Err(e) = writer.write_all(&buf[..n]) {
                        drop(stdout);
                        child.kill_and_wait();
                        res = Err(e);
                        break;
                    }
                    if last_report_at.elapsed() >= Duration::from_millis(100)
                        || total.saturating_sub(last_report_bytes) >= 256 * 1024
                    {
                        on_progress(total, None);
                        last_report_at = Instant::now();
                        last_report_bytes = total;
                    }
                }
                Err(e) => {
                    drop(stdout);
                    child.kill_and_wait();
                    res = Err(e);
                    break;
                }
            }
        }
        let _ = stdin_handle.join();
        let se_msg = stderr_handle.join().unwrap_or_default();
        (res, se_msg)
    });

    stream_res?;
    let status = child.wait()?;
    if !status.success() {
        return Err(io::Error::other(sanitize_curl_error(
            url,
            &stderr_msg,
            "HTTP download failed",
        )));
    }
    on_progress(total, None);
    Ok(TransferStats {
        status: 200,
        bytes: total,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

fn curl_put_bytes(
    url: &str,
    parsed: &ParsedUrl,
    body: &[u8],
    opts: &HttpRequestOptions<'_>,
) -> io::Result<TransferStats> {
    let started = Instant::now();
    let cfg = build_curl_config(url, opts);
    let (_cfg_guard, cfg_path) = create_temp_curl_config(&cfg)?;
    let mut cmd = build_curl_command(
        parsed,
        opts,
        false,
        false,
        false,
        Some(&cfg_path),
        &["-X", "PUT", "--data-binary", "@-"],
    );
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut raw_child = cmd.spawn()?;
    let mut stdin = raw_child.stdin.take();
    let (write_res, out_res) = std::thread::scope(|s| {
        let writer_handle = s.spawn(move || -> io::Result<()> {
            if let Some(mut st) = stdin.take() {
                match st.write_all(body) {
                    Ok(()) => {}
                    Err(e) if e.kind() == ErrorKind::BrokenPipe => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        });
        let wait_res = raw_child.wait_with_output();
        let w = writer_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("curl stdin writer panicked")));
        (w, wait_res)
    });
    let out = out_res?;
    if !out.status.success() {
        let stderr_msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(io::Error::other(sanitize_curl_error(
            url,
            &stderr_msg,
            "HTTP PUT failed",
        )));
    }
    write_res?;
    Ok(TransferStats {
        status: 200,
        bytes: body.len() as u64,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_and_https_urls_and_enforces_https_only() {
        let u1 = parse_http_url("https://api.github.com/repos/Supenman/Netd?per_page=10", true).unwrap();
        assert!(u1.is_https);
        assert_eq!(u1.host, "api.github.com");
        assert_eq!(u1.port, 443);
        assert_eq!(u1.path_and_query, "/repos/Supenman/Netd?per_page=10");

        let u2 = parse_http_url("http://127.0.0.1:8080/sub#frag", false).unwrap();
        assert!(!u2.is_https);
        assert_eq!(u2.host, "127.0.0.1");
        assert_eq!(u2.port, 8080);
        assert_eq!(u2.path_and_query, "/sub");

        let u3 = parse_http_url("http://[::1]:9000", false).unwrap();
        assert_eq!(u3.host, "::1");
        assert_eq!(u3.port, 9000);
        assert_eq!(u3.path_and_query, "/");

        assert!(parse_http_url("http://127.0.0.1/test", true).is_err());
        assert!(parse_http_url("file:///etc/passwd", false).is_err());
        assert!(parse_http_url("https://bad host/path", true).is_err());
        assert!(parse_http_url("https://evil.com\\@good.com/path", true).is_err());
        assert!(parse_http_url("https://[::1/path", true).is_err());
        assert!(parse_http_url("https://foo]bar/path", true).is_err());
        assert!(parse_http_url("https://::1:443/path", true).is_err());
    }

    #[test]
    fn normalizes_winhttp_proxy_modes() {
        assert_eq!(normalize_winhttp_proxy(None, true).unwrap(), WinHttpProxySpec::Direct);
        assert_eq!(
            normalize_winhttp_proxy(Some("http://127.0.0.1:10809"), true).unwrap(),
            WinHttpProxySpec::Direct
        );
        assert_eq!(normalize_winhttp_proxy(None, false).unwrap(), WinHttpProxySpec::System);
        assert_eq!(
            normalize_winhttp_proxy(Some("   "), false).unwrap(),
            WinHttpProxySpec::System
        );
        assert_eq!(
            normalize_winhttp_proxy(Some("http://127.0.0.1:10809/"), false).unwrap(),
            WinHttpProxySpec::HttpProxy("127.0.0.1:10809".to_owned())
        );
        assert_eq!(
            normalize_winhttp_proxy(Some("socks5h://127.0.0.1:10808"), false).unwrap(),
            WinHttpProxySpec::FallbackCurl
        );
        assert_eq!(
            normalize_winhttp_proxy(Some("socks=127.0.0.1:10808"), false).unwrap(),
            WinHttpProxySpec::FallbackCurl
        );
        assert_eq!(
            normalize_winhttp_proxy(Some("https://proxy.example:443"), false).unwrap(),
            WinHttpProxySpec::FallbackCurl
        );
        assert_eq!(
            normalize_winhttp_proxy(Some("user:pass@127.0.0.1:10809"), false).unwrap(),
            WinHttpProxySpec::FallbackCurl
        );
        assert!(normalize_winhttp_proxy(Some("http://"), false).is_err());
        assert!(normalize_winhttp_proxy(Some("bad\nproxy"), false).is_err());
        assert!(normalize_winhttp_proxy(Some("bad proxy:8080"), false).is_err());
    }

    #[test]
    fn validates_headers_and_redacts_urls_and_escapes_curl_config() {
        assert!(validate_header("Authorization", "Basic abc==").is_ok());
        assert!(validate_header("Bad:Name", "val").is_err());
        assert!(validate_header("X-Test", "line1\r\nInjected: yes").is_err());
        assert!(validate_header("", "val").is_err());

        assert_eq!(
            redact_url_for_error("https://user:secret@example.com/dav/backup.json?token=abc#frag"),
            "https://example.com/dav/backup.json"
        );
        let opts = HttpRequestOptions {
            proxy: Some("socks5h://127.0.0.1:1080"),
            user_agent: "Netd\"UA\\1",
            headers: &[("Authorization", "Basic secret")],
            ..Default::default()
        };
        let cfg = build_curl_config("https://example.com/sub?t=tok", &opts);
        assert!(cfg.contains("user-agent = \"Netd\\\"UA\\\\1\""));
        assert!(cfg.contains("header = \"Authorization: Basic secret\""));
        assert!(cfg.contains("url = \"https://example.com/sub?t=tok\""));
    }

    #[test]
    fn parses_raw_headers_and_curl_include_blocks() {
        let raw = "HTTP/1.1 302 Found\r\nLocation: https://next.example/sub\r\n\r\n\
                   HTTP/1.1 200 OK\r\nContent-Length: 5\r\nSubscription-Userinfo: upload=1; download=2; total=9\r\n\r\nhello";
        let (status, headers, body) = split_curl_include_headers(raw.as_bytes());
        assert_eq!(status, 200);
        assert_eq!(
            header_value(&headers, "subscription-userinfo"),
            Some("upload=1; download=2; total=9")
        );
        assert_eq!(header_value(&headers, "content-length"), Some("5"));
        assert_eq!(body, b"hello");

        let lf_raw = b"HTTP/1.1 200 OK\nContent-Type: text/plain\n\nbody\r\n\r\nmore";
        let (lf_status, lf_headers, lf_body) = split_curl_include_headers(lf_raw);
        assert_eq!(lf_status, 200);
        assert_eq!(header_value(&lf_headers, "content-type"), Some("text/plain"));
        assert_eq!(lf_body, b"body\r\n\r\nmore");

        let body_starts_http = b"HTTP/1.1 200 OK\r\n\r\nHTTP/not-a-header\r\n\r\ntail";
        let (b_status, _, b_body) = split_curl_include_headers(body_starts_http);
        assert_eq!(b_status, 200);
        assert_eq!(b_body, b"HTTP/not-a-header\r\n\r\ntail");
    }
}
