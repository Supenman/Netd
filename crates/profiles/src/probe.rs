//! Active proxy HTTP 204 latency probing, Cloudflare trace exit probing, and download speed testing.

use std::io::{self, ErrorKind};

use serde::Serialize;

use crate::http::{HttpRequestOptions, header_value, http_download_to_writer, http_get_response, http_probe_status};
use crate::{FetchedSubscription, parse_subscription_userinfo};

#[derive(Debug, Clone, Serialize)]
pub struct SpeedTestResult {
    pub ok: bool,
    pub mbps: f64,
    pub bytes: u64,
    pub elapsed_ms: u64,
    pub error: Option<String>,
}

#[allow(dead_code)]
pub(crate) fn parse_curl_speed_output(raw: &str) -> Option<(u64, f64)> {
    let mut parts = raw.split_whitespace();
    let bytes: u64 = parts.next()?.parse().ok()?;
    let secs: f64 = parts.next()?.parse().ok()?;
    if bytes == 0 || !secs.is_finite() || secs <= 0.0 {
        return None;
    }
    Some((bytes, secs))
}

/// Measures real end-to-end download throughput (in MB/s) through the active route
/// using a 10 MiB Cloudflare edge payload.
pub fn measure_download_speed() -> SpeedTestResult {
    measure_download_speed_with_proxy(None)
}

pub fn measure_download_speed_with_proxy(proxy: Option<&str>) -> SpeedTestResult {
    run_download_speed_test(proxy, 10_485_760, 10_000, 15_000)
}

/// Measures single-node download throughput (in MB/s) through an ephemeral node proxy
/// using a lighter 5 MiB payload and 6s cap so users can compare individual nodes
/// quickly without burning excessive traffic or interrupting their active session.
pub fn measure_node_speed_with_proxy(proxy: Option<&str>) -> SpeedTestResult {
    run_download_speed_test(proxy, 5_242_880, 5_000, 6_000)
}

fn run_download_speed_test(
    proxy: Option<&str>,
    target_bytes: u64,
    connect_timeout_ms: u32,
    timeout_ms: u32,
) -> SpeedTestResult {
    let opts = HttpRequestOptions {
        proxy,
        direct: proxy.is_none(),
        https_only: true,
        connect_timeout_ms,
        timeout_ms,
        max_bytes: Some(target_bytes.saturating_mul(2).max(16 * 1024 * 1024)),
        user_agent: "Netd-Desktop",
        headers: &[],
    };
    let url = format!("https://speed.cloudflare.com/__down?bytes={target_bytes}");
    let started = std::time::Instant::now();
    let mut partial_bytes = 0u64;
    let mut sink = io::sink();
    match http_download_to_writer(
        &url,
        &opts,
        &mut sink,
        |downloaded, _| {
            partial_bytes = downloaded;
        },
    ) {
        Ok(stats) if stats.bytes > 0 => {
            let secs = (stats.elapsed_ms.max(1) as f64) / 1000.0;
            let mbps = (stats.bytes as f64 / 1_048_576.0) / secs;
            SpeedTestResult {
                ok: true,
                mbps: (mbps * 100.0).round() / 100.0,
                bytes: stats.bytes,
                elapsed_ms: stats.elapsed_ms,
                error: None,
            }
        }
        Ok(_) => SpeedTestResult {
            ok: false,
            mbps: 0.0,
            bytes: 0,
            elapsed_ms: 0,
            error: Some("测速返回空响应".to_owned()),
        },
        Err(e) => {
            let elapsed_ms = started.elapsed().as_millis() as u64;
            if partial_bytes >= 256 * 1024 && elapsed_ms >= 300 {
                let secs = (elapsed_ms as f64) / 1000.0;
                let mbps = (partial_bytes as f64 / 1_048_576.0) / secs;
                SpeedTestResult {
                    ok: true,
                    mbps: (mbps * 100.0).round() / 100.0,
                    bytes: partial_bytes,
                    elapsed_ms,
                    error: None,
                }
            } else {
                SpeedTestResult {
                    ok: false,
                    mbps: 0.0,
                    bytes: partial_bytes,
                    elapsed_ms,
                    error: Some(e.to_string()),
                }
            }
        }
    }
}

/// Fetches a remote HTTP(S) subscription URL and extracts optional
/// `subscription-userinfo` traffic/expiry metadata.
pub fn fetch_subscription_with_meta(url: &str) -> io::Result<FetchedSubscription> {
    fetch_subscription_with_meta_proxy(url, None)
}

pub fn fetch_subscription_with_meta_proxy(
    url: &str,
    proxy: Option<&str>,
) -> io::Result<FetchedSubscription> {
    fetch_subscription_with_meta_proxy_ua(url, proxy, "ClashMeta/1.18")
}

pub fn fetch_subscription_with_meta_proxy_ua(
    url: &str,
    proxy: Option<&str>,
    user_agent: &str,
) -> io::Result<FetchedSubscription> {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "subscription URL must start with https:// or http://",
        ));
    }
    let opts = HttpRequestOptions {
        proxy: proxy.map(str::trim).filter(|s| !s.is_empty()),
        direct: false,
        https_only: false,
        connect_timeout_ms: 10_000,
        timeout_ms: 15_000,
        max_bytes: Some(16_777_216),
        user_agent,
        headers: &[],
    };
    let resp = http_get_response(trimmed, &opts)
        .map_err(|e| io::Error::new(e.kind(), format!("fetch subscription failed: {e}")))?;
    let body = String::from_utf8_lossy(&resp.body).into_owned();
    let traffic = header_value(&resp.headers, "subscription-userinfo")
        .and_then(parse_subscription_userinfo);
    Ok(FetchedSubscription { body, traffic })
}

/// Fetches a remote HTTP(S) subscription URL body.
pub fn fetch_subscription_url(url: &str) -> io::Result<String> {
    fetch_subscription_with_meta(url).map(|f| f.body)
}

#[derive(Debug, Clone, Serialize)]
pub struct ExitProbeResult {
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    pub error: Option<String>,
    #[serde(default)]
    pub clock_skew_secs: Option<i64>,
    #[serde(default)]
    pub route_override: Option<String>,
}

pub(crate) fn parse_cloudflare_trace(raw: &str) -> (Option<String>, Option<String>, Option<u64>) {
    let mut ip = None;
    let mut country = None;
    let mut latency_ms = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("ip=") {
            ip = Some(val.to_owned());
        } else if let Some(val) = trimmed.strip_prefix("loc=") {
            country = Some(val.to_owned());
        } else if let Some(val) = trimmed.strip_prefix("NETD_TIME=") {
            if let Ok(secs) = val.trim().parse::<f64>() {
                latency_ms = Some((secs * 1000.0).round() as u64);
            }
        }
    }
    (ip, country, latency_ms)
}

pub(crate) fn parse_cloudflare_trace_ts(raw: &str) -> Option<i64> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("ts=") {
            if let Ok(secs) = val.trim().parse::<f64>() {
                if secs.is_finite() && secs > 0.0 && secs < 1e12 {
                    return Some(secs.round() as i64);
                }
            }
        }
    }
    None
}

pub fn compute_clock_skew_secs(local_unix_secs: i64, remote_unix_secs: i64) -> i64 {
    local_unix_secs.saturating_sub(remote_unix_secs)
}

/// Measures real end-to-end HTTPS round-trip latency (ms) against `url` (defaulting to
/// `generate_204`) through an optional local HTTP/SOCKS proxy. Unlike raw TCP ping, this
/// validates proxy credentials, TLS handshakes, UDP protocols (Hysteria2/WireGuard), and
/// target-site reachability (e.g. AI / streaming endpoints).
pub fn probe_proxy_http_latency_ms(proxy: Option<&str>, url: &str) -> Option<u64> {
    run_http_latency_probe(proxy, false, url)
}

/// Measures direct end-to-end HTTPS round-trip latency (ms) bypassing any ambient
/// proxy environment variables, intended for live TUN health checks.
pub fn probe_direct_http_latency_ms(url: &str) -> Option<u64> {
    run_http_latency_probe(None, true, url)
}

fn run_http_latency_probe(proxy: Option<&str>, bypass_env_proxy: bool, url: &str) -> Option<u64> {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return None;
    }
    let opts = HttpRequestOptions {
        proxy,
        direct: bypass_env_proxy && proxy.is_none(),
        https_only: false,
        connect_timeout_ms: 6_000,
        timeout_ms: 6_000,
        max_bytes: Some(256 * 1024),
        user_agent: "Netd-Desktop",
        headers: &[],
    };
    http_probe_status(trimmed, &opts).ok().map(|s| s.elapsed_ms)
}

/// Probes real end-to-end HTTPS connectivity, latency, and exit IP/country
/// through the currently active system route / TUN tunnel via Cloudflare trace.
pub fn probe_exit_connectivity() -> ExitProbeResult {
    run_exit_probe(None, true)
}

pub fn probe_exit_connectivity_with_proxy(proxy: Option<&str>) -> ExitProbeResult {
    run_exit_probe(proxy, false)
}

fn run_exit_probe(proxy: Option<&str>, bypass_env_proxy: bool) -> ExitProbeResult {
    let opts = HttpRequestOptions {
        proxy,
        direct: bypass_env_proxy && proxy.is_none(),
        https_only: true,
        connect_timeout_ms: 6_000,
        timeout_ms: 6_000,
        max_bytes: Some(64 * 1024),
        user_agent: "Netd-Desktop",
        headers: &[],
    };
    match http_get_response("https://cloudflare.com/cdn-cgi/trace", &opts) {
        Ok(resp) => {
            let text = String::from_utf8_lossy(&resp.body);
            let (exit_ip, country, parsed_lat) = parse_cloudflare_trace(&text);
            let latency_ms = parsed_lat.or(Some(resp.elapsed_ms));
            let local_now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|d| i64::try_from(d.as_secs()).ok());
            let clock_skew_secs = local_now
                .zip(parse_cloudflare_trace_ts(&text))
                .map(|(local, remote)| compute_clock_skew_secs(local, remote));
            ExitProbeResult {
                reachable: exit_ip.is_some(),
                latency_ms,
                exit_ip,
                country,
                error: None,
                clock_skew_secs,
                route_override: None,
            }
        }
        Err(e) => ExitProbeResult {
            reachable: false,
            latency_ms: None,
            exit_ip: None,
            country: None,
            error: Some(e.to_string()),
            clock_skew_secs: None,
            route_override: None,
        },
    }
}

