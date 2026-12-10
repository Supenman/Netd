//! HTTP/HTTPS client abstraction backed natively by Windows WinHTTP on Windows
//! (zero external `curl.exe` dependency for standard HTTP/HTTPS requests, with
//! chunked streaming progress and TLS 1.2/1.3 enforcement) and `curl` fallback
//! on non-Windows hosts or explicit SOCKS proxy overrides.

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use crate::hidden_command;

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
    if authority.is_empty() || authority.contains('@') {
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
        if host_part.is_empty() {
            return Err(io::Error::new(ErrorKind::InvalidInput, "empty IPv6 host"));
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
    } else if let Some((h, digits)) = authority.rsplit_once(':') {
        if h.is_empty() {
            return Err(io::Error::new(ErrorKind::InvalidInput, "empty URL host"));
        }
        let port = digits
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "invalid URL port"))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };

    Ok(ParsedUrl {
        is_https,
        host,
        port,
        path_and_query,
    })
}

#[allow(dead_code)]
pub(crate) fn normalize_winhttp_proxy(proxy: Option<&str>, direct: bool) -> WinHttpProxySpec {
    if direct {
        return WinHttpProxySpec::Direct;
    }
    let Some(raw) = proxy.map(str::trim).filter(|s| !s.is_empty()) else {
        return WinHttpProxySpec::System;
    };
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("socks") {
        return WinHttpProxySpec::FallbackCurl;
    }
    let stripped = if lower.starts_with("http://") {
        &raw["http://".len()..]
    } else if lower.starts_with("https://") {
        &raw["https://".len()..]
    } else {
        raw
    };
    let host_port = stripped.trim_end_matches('/');
    if host_port.is_empty() {
        WinHttpProxySpec::System
    } else {
        WinHttpProxySpec::HttpProxy(host_port.to_owned())
    }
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
    let tmp_name = format!(
        "{}.part.{}",
        dest.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("download"),
        std::process::id()
    );
    let tmp_path = dest.with_file_name(tmp_name);
    let _ = fs::remove_file(&tmp_path);

    let res = (|| -> io::Result<TransferStats> {
        let mut file = File::create(&tmp_path)?;
        let stats = stream_with_options(url, opts, false, &mut file, on_progress)?;
        file.flush()?;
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
    #[cfg(windows)]
    {
        if normalize_winhttp_proxy(opts.proxy, opts.direct) != WinHttpProxySpec::FallbackCurl {
            let (_session, _conn, req, status, _cl, started) =
                winhttp_open_request(&parsed, opts, false, "PUT", Some(body))?;
            drop(req);
            return Ok(TransferStats {
                status,
                bytes: body.len() as u64,
                elapsed_ms: started.elapsed().as_millis() as u64,
            });
        }
    }
    let _ = parsed;
    curl_put_bytes(url, body, opts)
}

fn transfer_with_options(
    url: &str,
    opts: &HttpRequestOptions<'_>,
    want_headers: bool,
    allow_3xx: bool,
) -> io::Result<HttpResponse> {
    let parsed = parse_http_url(url, opts.https_only)?;
    #[cfg(windows)]
    {
        if normalize_winhttp_proxy(opts.proxy, opts.direct) != WinHttpProxySpec::FallbackCurl {
            return winhttp_get_response(&parsed, opts, want_headers, allow_3xx);
        }
    }
    let _ = parsed;
    curl_get_response(url, opts, want_headers, allow_3xx)
}

fn stream_with_options<W: Write, F: FnMut(u64, Option<u64>)>(
    url: &str,
    opts: &HttpRequestOptions<'_>,
    allow_3xx: bool,
    writer: &mut W,
    on_progress: F,
) -> io::Result<TransferStats> {
    let parsed = parse_http_url(url, opts.https_only)?;
    #[cfg(windows)]
    {
        if normalize_winhttp_proxy(opts.proxy, opts.direct) != WinHttpProxySpec::FallbackCurl {
            return winhttp_stream_to_writer(&parsed, opts, allow_3xx, writer, on_progress);
        }
    }
    let _ = parsed;
    curl_stream_to_writer(url, opts, allow_3xx, writer, on_progress)
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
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
    allow_3xx: bool,
    verb: &str,
    body: Option<&[u8]>,
) -> io::Result<(
    WinHttpHandle,
    WinHttpHandle,
    WinHttpHandle,
    u16,
    Option<u64>,
    Instant,
)> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Networking::WinHttp::*;

    let started = Instant::now();
    let ua_w = wide(if opts.user_agent.trim().is_empty() {
        "Netd-Desktop"
    } else {
        opts.user_agent
    });
    let proxy_spec = normalize_winhttp_proxy(opts.proxy, opts.direct);
    let proxy_w = match &proxy_spec {
        WinHttpProxySpec::HttpProxy(p) => Some(wide(p)),
        _ => None,
    };

    // SAFETY: wide pointers remain valid for the duration of WinHttpOpen.
    let raw_session = unsafe {
        match &proxy_spec {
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
        WinHttpSetTimeouts(session.0, conn_ms, conn_ms, total_ms, total_ms);
        let tls12_13 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
        if WinHttpSetOption(
            session.0,
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            std::ptr::from_ref(&tls12_13).cast(),
            size_of::<u32>() as u32,
        ) == 0
        {
            let tls12 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
            let _ = WinHttpSetOption(
                session.0,
                WINHTTP_OPTION_SECURE_PROTOCOLS,
                std::ptr::from_ref(&tls12).cast(),
                size_of::<u32>() as u32,
            );
        }
    }

    let host_w = wide(&parsed.host);
    // SAFETY: session.0 and host_w stay alive; WinHttpConnect returns owned handle.
    let conn = WinHttpHandle::new(
        unsafe { WinHttpConnect(session.0, host_w.as_ptr(), parsed.port, 0) },
        "WinHttpConnect",
    )?;

    let verb_w = wide(verb);
    let path_w = wide(&parsed.path_and_query);
    let flags = if parsed.is_https {
        WINHTTP_FLAG_SECURE
    } else {
        0
    };
    // SAFETY: conn.0, verb_w, and path_w are valid null-terminated UTF-16 strings.
    let req = WinHttpHandle::new(
        unsafe { WinHttpOpenRequest(conn.0, verb_w.as_ptr(), path_w.as_ptr(), null(), null(), null(), flags) },
        "WinHttpOpenRequest",
    )?;

    let redirect_policy = if opts.https_only {
        WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP
    } else {
        WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS
    };
    // SAFETY: req.0 is valid and redirect_policy is a 4-byte DWORD.
    unsafe {
        let _ = WinHttpSetOption(
            req.0,
            WINHTTP_OPTION_REDIRECT_POLICY,
            std::ptr::from_ref(&redirect_policy).cast(),
            size_of::<u32>() as u32,
        );
    }

    if !opts.headers.is_empty() {
        let mut combined = String::new();
        for (name, val) in opts.headers {
            combined.push_str(name.trim());
            combined.push_str(": ");
            combined.push_str(val.trim());
            combined.push_str("\r\n");
        }
        let hdr_w = wide(&combined);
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
        (200..400).contains(&status_u16)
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

    Ok((session, conn, req, status_u16, content_length, started))
}

#[cfg(windows)]
fn winhttp_query_raw_headers(req: &WinHttpHandle) -> Vec<(String, String)> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError};
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_QUERY_RAW_HEADERS_CRLF, WinHttpQueryHeaders,
    };

    let mut bytes_len: u32 = 0;
    // SAFETY: first call probes required buffer size in bytes.
    let _ = unsafe {
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_RAW_HEADERS_CRLF,
            null(),
            null_mut(),
            &mut bytes_len,
            null_mut(),
        )
    };
    if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || bytes_len == 0 {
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
    writer: &mut W,
    mut on_progress: F,
) -> io::Result<u64> {
    use windows_sys::Win32::Networking::WinHttp::WinHttpReadData;

    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    let mut last_report_at = Instant::now();
    let mut last_report_bytes: u64 = 0;

    loop {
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
    want_headers: bool,
    allow_3xx: bool,
) -> io::Result<HttpResponse> {
    let (_session, _conn, req, status, content_length, started) =
        winhttp_open_request(parsed, opts, allow_3xx, "GET", None)?;
    let headers = if want_headers {
        winhttp_query_raw_headers(&req)
    } else {
        Vec::new()
    };
    let mut body = Vec::new();
    let _ = winhttp_read_body(&req, opts, content_length, &mut body, |_, _| {})?;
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
    allow_3xx: bool,
    writer: &mut W,
    on_progress: F,
) -> io::Result<TransferStats> {
    let (_session, _conn, req, status, content_length, started) =
        winhttp_open_request(parsed, opts, allow_3xx, "GET", None)?;
    let bytes = winhttp_read_body(&req, opts, content_length, writer, on_progress)?;
    Ok(TransferStats {
        status,
        bytes,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

fn build_curl_command(
    url: &str,
    opts: &HttpRequestOptions<'_>,
    include_headers: bool,
    allow_3xx: bool,
    extra_args: &[&str],
) -> std::process::Command {
    let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = hidden_command(curl);
    cmd.arg("-sS").arg("-L");
    if include_headers || allow_3xx {
        cmd.arg("-i");
    }
    if !allow_3xx {
        cmd.arg("-f");
    }
    let proto_spec = if opts.https_only { "=https" } else { "=http,https" };
    let connect_secs = opts.connect_timeout_ms.div_ceil(1000).max(1).to_string();
    let max_secs = opts.timeout_ms.div_ceil(1000).max(1).to_string();
    cmd.args([
        "--proto",
        proto_spec,
        "--proto-redir",
        proto_spec,
        "--connect-timeout",
        &connect_secs,
        "--max-time",
        &max_secs,
        "-A",
        if opts.user_agent.trim().is_empty() {
            "Netd-Desktop"
        } else {
            opts.user_agent
        },
    ]);
    if let Some(limit) = opts.max_bytes {
        cmd.args(["--max-filesize", &limit.to_string()]);
    }
    for (k, v) in opts.headers {
        cmd.args(["-H", &format!("{}: {}", k.trim(), v.trim())]);
    }
    if opts.direct {
        cmd.args(["--noproxy", "*"]);
    } else if let Some(p) = opts.proxy.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.args(["--noproxy", "", "-x", p]);
    }
    if !extra_args.is_empty() {
        cmd.args(extra_args);
    }
    cmd.args(["--", url]);
    cmd
}

pub(crate) fn split_curl_include_headers(raw: &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut rest = raw;
    let mut last_status = 0u16;
    let mut last_headers = Vec::new();
    while rest.starts_with(b"HTTP/") {
        let sep = rest
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| (p, 4usize))
            .or_else(|| rest.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2usize)));
        let Some((hdr_end, sep_len)) = sep else {
            break;
        };
        let hdr_text = String::from_utf8_lossy(&rest[..hdr_end]);
        if let Some(status_line) = hdr_text.lines().next() {
            let mut parts = status_line.split_whitespace();
            let _ = parts.next();
            if let Some(code_str) = parts.next()
                && let Ok(code) = code_str.parse::<u16>()
            {
                last_status = code;
            }
        }
        last_headers = parse_raw_http_headers(&hdr_text);
        rest = &rest[hdr_end + sep_len..];
    }
    (last_status, last_headers, rest.to_vec())
}

fn curl_get_response(
    url: &str,
    opts: &HttpRequestOptions<'_>,
    want_headers: bool,
    allow_3xx: bool,
) -> io::Result<HttpResponse> {
    let started = Instant::now();
    let include_headers = want_headers || allow_3xx;
    let out = build_curl_command(url, opts, include_headers, allow_3xx, &[]).output()?;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(io::Error::other(if msg.is_empty() {
            format!("HTTP request failed ({url})")
        } else {
            msg
        }));
    }
    if include_headers {
        let (status, headers, body) = split_curl_include_headers(&out.stdout);
        let code = if status == 0 { 200 } else { status };
        let ok = if allow_3xx {
            (200..400).contains(&code)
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
            && (out.stdout.len() as u64) > limit
        {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("response size exceeds limit ({limit} bytes)"),
            ));
        }
        Ok(HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: out.stdout,
            elapsed_ms,
        })
    }
}

fn curl_stream_to_writer<W: Write, F: FnMut(u64, Option<u64>)>(
    url: &str,
    opts: &HttpRequestOptions<'_>,
    allow_3xx: bool,
    writer: &mut W,
    mut on_progress: F,
) -> io::Result<TransferStats> {
    let started = Instant::now();
    let mut cmd = build_curl_command(url, opts, false, allow_3xx, &[]);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing stdout pipe from curl"))?;
    let mut stderr = child.stderr.take();

    let mut total: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    let mut last_report_at = Instant::now();
    let mut last_report_bytes: u64 = 0;
    let mut limit_err: Option<io::Error> = None;

    loop {
        let n = stdout.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if let Some(limit) = opts.max_bytes
            && total > limit
        {
            let _ = child.kill();
            limit_err = Some(io::Error::new(
                ErrorKind::InvalidData,
                format!("response size exceeds limit ({limit} bytes)"),
            ));
            break;
        }
        writer.write_all(&buf[..n])?;
        if last_report_at.elapsed() >= Duration::from_millis(100)
            || total.saturating_sub(last_report_bytes) >= 256 * 1024
        {
            on_progress(total, None);
            last_report_at = Instant::now();
            last_report_bytes = total;
        }
    }

    let status = child.wait()?;
    if let Some(err) = limit_err {
        return Err(err);
    }
    if !status.success() {
        let mut err_buf = String::new();
        if let Some(mut se) = stderr.take() {
            let _ = se.read_to_string(&mut err_buf);
        }
        let msg = err_buf.trim().to_owned();
        return Err(io::Error::other(if msg.is_empty() {
            format!("HTTP download failed ({url})")
        } else {
            msg
        }));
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
    body: &[u8],
    opts: &HttpRequestOptions<'_>,
) -> io::Result<TransferStats> {
    let started = Instant::now();
    let mut cmd = build_curl_command(url, opts, false, false, &["-X", "PUT", "--data-binary", "@-"]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(body)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(io::Error::other(if msg.is_empty() {
            format!("HTTP PUT failed ({url})")
        } else {
            msg
        }));
    }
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
    }

    #[test]
    fn normalizes_winhttp_proxy_modes() {
        assert_eq!(normalize_winhttp_proxy(None, true), WinHttpProxySpec::Direct);
        assert_eq!(
            normalize_winhttp_proxy(Some("http://127.0.0.1:10809"), true),
            WinHttpProxySpec::Direct
        );
        assert_eq!(normalize_winhttp_proxy(None, false), WinHttpProxySpec::System);
        assert_eq!(
            normalize_winhttp_proxy(Some("   "), false),
            WinHttpProxySpec::System
        );
        assert_eq!(
            normalize_winhttp_proxy(Some("http://127.0.0.1:10809/"), false),
            WinHttpProxySpec::HttpProxy("127.0.0.1:10809".to_owned())
        );
        assert_eq!(
            normalize_winhttp_proxy(Some("socks5h://127.0.0.1:10808"), false),
            WinHttpProxySpec::FallbackCurl
        );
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
    }
}
