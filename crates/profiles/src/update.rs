use std::io::{self, ErrorKind};

use serde::Serialize;

const RELEASES_API: &str = "https://api.github.com/repos/Supenman/Netd/releases/latest";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub installer_url: Option<String>,
    pub installer_name: Option<String>,
    pub installer_size: Option<u64>,
    pub sha256sums_url: Option<String>,
}

pub fn check_latest_release(current_version: &str) -> io::Result<UpdateInfo> {
    check_latest_release_with_proxy(current_version, None)
}

pub fn check_latest_release_with_proxy(
    current_version: &str,
    proxy: Option<&str>,
) -> io::Result<UpdateInfo> {
    let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = crate::hidden_command(curl);
    cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        "12",
        "-H",
        "Accept: application/vnd.github+json",
        "-H",
        "User-Agent: Netd-Desktop",
    ]);
    if let Some(p) = proxy {
        cmd.args(["-x", p]);
    }
    cmd.args(["--", RELEASES_API]);
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(io::Error::other("failed to query GitHub releases"));
    }
    let body: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
    let tag = body
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "missing tag_name"))?;
    let raw_url = body
        .get("html_url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("https://github.com/Supenman/Netd/releases");
    let url = if is_trusted_release_url(raw_url) {
        raw_url.to_owned()
    } else {
        "https://github.com/Supenman/Netd/releases".to_owned()
    };

    let mut installer_url = None;
    let mut installer_name = None;
    let mut installer_size = None;
    let mut sha256sums_url = None;
    if let Some(assets) = body.get("assets").and_then(serde_json::Value::as_array) {
        for a in assets {
            let name = a.get("name").and_then(serde_json::Value::as_str).unwrap_or("");
            let dl = a
                .get("browser_download_url")
                .and_then(serde_json::Value::as_str)
                .filter(|u| is_trusted_asset_url(u))
                .map(str::to_owned);
            if name.starts_with("Netd-Setup-") && name.ends_with(".exe") {
                installer_url = dl;
                installer_name = Some(name.to_owned());
                installer_size = a.get("size").and_then(serde_json::Value::as_u64);
            } else if name == "SHA256SUMS.txt" {
                sha256sums_url = dl;
            }
        }
    }

    let latest = tag.trim_start_matches('v').to_owned();
    let current = current_version.trim_start_matches('v').to_owned();
    let update_available = is_newer_semver(&latest, &current);
    Ok(UpdateInfo {
        current_version: current,
        latest_version: latest,
        update_available,
        release_url: url,
        installer_url,
        installer_name,
        installer_size,
        sha256sums_url,
    })
}

pub fn is_trusted_release_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '&' | '|' | '^' | '%' | '<' | '>' | '"' | '\'' | '`'))
    {
        return false;
    }
    trimmed == "https://github.com/Supenman/Netd"
        || trimmed.starts_with("https://github.com/Supenman/Netd/")
}

pub fn is_trusted_asset_url(url: &str) -> bool {
    let trimmed = url.trim();
    is_trusted_release_url(trimmed)
        && trimmed.starts_with("https://github.com/Supenman/Netd/releases/download/")
}

fn parse_semver(raw: &str) -> Option<((u64, u64, u64), Option<Vec<String>>)> {
    let no_v = raw.trim().trim_start_matches(['v', 'V']);
    let without_build = no_v.split('+').next()?.trim();
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) if !p.is_empty() => (c, Some(p)),
        Some((c, _)) => (c, None),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let pre_parts = pre.map(|p| {
        p.split('.')
            .filter(|seg| !seg.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>()
    });
    Some(((major, minor, patch), pre_parts))
}

fn cmp_prerelease_ident(a: &str, b: &str) -> std::cmp::Ordering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(na), Ok(nb)) => na.cmp(&nb),
        (Ok(_), Err(_)) => std::cmp::Ordering::Less,
        (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
        (Err(_), Err(_)) => a.cmp(b),
    }
}

pub fn is_newer_semver(candidate: &str, current: &str) -> bool {
    let (Some((cand_core, cand_pre)), Some((curr_core, curr_pre))) =
        (parse_semver(candidate), parse_semver(current))
    else {
        return false;
    };
    match cand_core.cmp(&curr_core) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => match (cand_pre, curr_pre) {
            (None, Some(_)) => true,
            (Some(_), None) | (None, None) => false,
            (Some(a), Some(b)) => {
                for (ai, bi) in a.iter().zip(b.iter()) {
                    let ord = cmp_prerelease_ident(ai, bi);
                    if ord != std::cmp::Ordering::Equal {
                        return ord == std::cmp::Ordering::Greater;
                    }
                }
                a.len() > b.len()
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semantic_versions_correctly() {
        assert!(is_newer_semver("v0.3.1", "0.3.0"));
        assert!(is_newer_semver("1.0.0", "0.9.9"));
        assert!(!is_newer_semver("0.3.0", "0.3.0"));
        assert!(!is_newer_semver("0.2.9", "0.3.0"));
        assert!(!is_newer_semver("invalid", "0.3.0"));
        assert!(is_newer_semver("1.6.1", "1.6.1-rc.5"));
        assert!(!is_newer_semver("1.6.1-rc.5", "1.6.1"));
        assert!(is_newer_semver("1.6.1-rc.10", "1.6.1-rc.2"));
        assert!(!is_newer_semver("1.6.1-rc.5", "1.6.1-rc.5"));
        assert!(!is_newer_semver("1.6.1+build.2", "1.6.1"));
    }

    #[test]
    fn validates_trusted_release_and_asset_urls() {
        assert!(is_trusted_release_url("https://github.com/Supenman/Netd/releases/tag/v1.2.2"));
        assert!(!is_trusted_release_url("https://github.com/Supenman/Netd.evil.com/releases"));
        assert!(!is_trusted_release_url("https://github.com/Supenman/Netd/releases&calc.exe"));
        assert!(is_trusted_asset_url(
            "https://github.com/Supenman/Netd/releases/download/v1.2.2/Netd-Setup-1.2.2-x64.exe"
        ));
        assert!(!is_trusted_asset_url("https://evil.example/Netd-Setup.exe"));
        assert!(!is_trusted_asset_url("file:///C:/Windows/System32/cmd.exe"));
    }
}
