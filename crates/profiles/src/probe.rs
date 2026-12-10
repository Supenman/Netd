//! Active proxy HTTP 204 latency probing, Cloudflare trace exit probing, and download speed testing.

use std::io::{self, ErrorKind};

use serde::Serialize;

use crate::{FetchedSubscription, hidden_command, split_http_headers_and_body};

#[derive(Debug, Clone, Serialize)]
pub struct SpeedTestResult {
    pub ok: bool,
    pub mbps: f64,
    pub bytes: u64,
    pub elapsed_ms: u64,
    pub error: Option<String>,
}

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
/// using a 10 MiB Cloudflare edge payload with `CREATE_NO_WINDOW`.
pub fn measure_download_speed() -> SpeedTestResult {
    measure_download_speed_with_proxy(None)
}

pub fn measure_download_speed_with_proxy(proxy: Option<&str>) -> SpeedTestResult {
    let sink = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = hidden_command(curl);
    cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        "15",
        "-o",
        sink,
        "-w",
        "%{size_download} %{time_total}",
    ]);
    if let Some(p) = proxy {
        cmd.args(["--noproxy", "", "-x", p]);
    }
    cmd.args(["--", "https://speed.cloudflare.com/__down?bytes=10485760"]);
    let output = cmd.output();
    match output {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some((bytes, secs)) = parse_curl_speed_output(&text) {
                let mbps = (bytes as f64 / 1_048_576.0) / secs;
                SpeedTestResult {
                    ok: true,
                    mbps: (mbps * 100.0).round() / 100.0,
                    bytes,
                    elapsed_ms: (secs * 1000.0).round() as u64,
                    error: None,
                }
            } else {
                SpeedTestResult {
                    ok: false,
                    mbps: 0.0,
                    bytes: 0,
                    elapsed_ms: 0,
                    error: Some("无法解析测速输出".to_owned()),
                }
            }
        }
        Ok(out) => SpeedTestResult {
            ok: false,
            mbps: 0.0,
            bytes: 0,
            elapsed_ms: 0,
            error: Some(String::from_utf8_lossy(&out.stderr).trim().to_owned()),
        },
        Err(e) => SpeedTestResult {
            ok: false,
            mbps: 0.0,
            bytes: 0,
            elapsed_ms: 0,
            error: Some(e.to_string()),
        },
    }
}

/// Fetches a remote HTTP(S) subscription URL using `curl`
/// and extracts optional `subscription-userinfo` traffic/expiry metadata.
pub fn fetch_subscription_with_meta(url: &str) -> io::Result<FetchedSubscription> {
    fetch_subscription_with_meta_proxy(url, None)
}

pub fn fetch_subscription_with_meta_proxy(
    url: &str,
    proxy: Option<&str>,
) -> io::Result<FetchedSubscription> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "subscription URL must start with https:// or http://",
        ));
    }
    let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = hidden_command(curl);
    cmd.args([
        "-fsSL",
        "-i",
        "--proto",
        "=http,https",
        "--proto-redir",
        "=http,https",
        "--max-time",
        "15",
        "--max-filesize",
        "16777216",
        "-A",
        "ClashMeta/1.18",
    ]);
    if let Some(p) = proxy.filter(|s| !s.trim().is_empty()) {
        cmd.args(["--noproxy", "", "-x", p]);
    }
    cmd.args(["--", trimmed]);
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "fetch subscription failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let raw = String::from_utf8(output.stdout)
        .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
    let (body, traffic) = split_http_headers_and_body(&raw);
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

/// Measures real end-to-end HTTPS round-trip latency (ms) against `url` (defaulting to
/// `generate_204`) through an optional local HTTP/SOCKS proxy. Unlike raw TCP ping, this
/// validates proxy credentials, TLS handshakes, UDP protocols (Hysteria2/WireGuard), and
/// target-site reachability (e.g. AI / streaming endpoints).
pub fn probe_proxy_http_latency_ms(proxy: Option<&str>, url: &str) -> Option<u64> {
    run_http_latency_probe(proxy, false, url)
}

/// Measures direct end-to-end HTTPS round-trip latency (ms) bypassing any ambient
/// proxy environment variables (`--noproxy *`), intended for live TUN health checks.
pub fn probe_direct_http_latency_ms(url: &str) -> Option<u64> {
    run_http_latency_probe(None, true, url)
}

fn run_http_latency_probe(proxy: Option<&str>, bypass_env_proxy: bool, url: &str) -> Option<u64> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return None;
    }
    let sink = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = hidden_command(curl);
    cmd.args([
        "-sS",
        "-L",
        "--max-time",
        "6",
        "-o",
        sink,
        "-w",
        "%{http_code} %{time_total}",
    ]);
    if let Some(p) = proxy {
        cmd.args(["--noproxy", "", "-x", p]);
    } else if bypass_env_proxy {
        cmd.args(["--noproxy", "*"]);
    }
    cmd.args(["--", trimmed]);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut parts = text.split_whitespace();
    let code: u16 = parts.next()?.parse().ok()?;
    let secs: f64 = parts.next()?.parse().ok()?;
    if (200..400).contains(&code) && secs.is_finite() && secs >= 0.0 {
        Some((secs * 1000.0).round() as u64)
    } else {
        None
    }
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
    let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = hidden_command(curl);
    cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        "6",
        "-w",
        "\nNETD_TIME=%{time_total}\n",
    ]);
    if let Some(p) = proxy {
        cmd.args(["--noproxy", "", "-x", p]);
    } else if bypass_env_proxy {
        cmd.args(["--noproxy", "*"]);
    }
    cmd.args(["--", "https://cloudflare.com/cdn-cgi/trace"]);
    let output = cmd.output();
    match output {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            let (exit_ip, country, latency_ms) = parse_cloudflare_trace(&text);
            ExitProbeResult {
                reachable: exit_ip.is_some(),
                latency_ms,
                exit_ip,
                country,
                error: None,
            }
        }
        Ok(out) => ExitProbeResult {
            reachable: false,
            latency_ms: None,
            exit_ip: None,
            country: None,
            error: Some(String::from_utf8_lossy(&out.stderr).trim().to_owned()),
        },
        Err(e) => ExitProbeResult {
            reachable: false,
            latency_ms: None,
            exit_ip: None,
            country: None,
            error: Some(e.to_string()),
        },
    }
}

