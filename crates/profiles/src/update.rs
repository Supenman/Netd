use std::io::{self, ErrorKind};

use serde::Serialize;

const RELEASES_API: &str = "https://api.github.com/repos/Supenman/Netd/releases/latest";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
}

pub fn check_latest_release(current_version: &str) -> io::Result<UpdateInfo> {
    let output = std::process::Command::new("curl.exe")
        .args([
            "-fsSL",
            "--max-time",
            "10",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: Netd-Desktop",
            RELEASES_API,
        ])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other("failed to query GitHub releases"));
    }
    let body: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
    let tag = body
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "missing tag_name"))?;
    let url = body
        .get("html_url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("https://github.com/Supenman/Netd/releases")
        .to_owned();
    let latest = tag.trim_start_matches('v').to_owned();
    let current = current_version.trim_start_matches('v').to_owned();
    let update_available = is_newer_semver(&latest, &current);
    Ok(UpdateInfo {
        current_version: current,
        latest_version: latest,
        update_available,
        release_url: url,
    })
}

pub fn is_newer_semver(candidate: &str, current: &str) -> bool {
    let parse = |s: &str| -> Option<(u64, u64, u64)> {
        let core = s.trim_start_matches('v').split('-').next()?;
        let mut parts = core.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = parts.next()?.parse().ok()?;
        Some((major, minor, patch))
    };
    match (parse(candidate), parse(current)) {
        (Some(cand), Some(curr)) => cand > curr,
        _ => false,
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
    }
}
