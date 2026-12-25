use std::io::{self, ErrorKind};

use serde::Serialize;

use crate::http::{HttpRequestOptions, http_get_text};
use crate::normalize_update_channel;

const RELEASES_API: &str = "https://api.github.com/repos/Supenman/Netd/releases/latest";
const RELEASES_LIST_API: &str = "https://api.github.com/repos/Supenman/Netd/releases?per_page=10";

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
    #[serde(default)]
    pub release_notes: Option<String>,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub channel: String,
}

fn truncate_release_notes(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_owned();
    }
    let truncated: String = trimmed.chars().take(max_chars).collect();
    format!("{truncated}…")
}

pub fn check_latest_release(current_version: &str) -> io::Result<UpdateInfo> {
    check_release_for_channel(current_version, "stable", None)
}

pub fn check_latest_release_with_proxy(
    current_version: &str,
    proxy: Option<&str>,
) -> io::Result<UpdateInfo> {
    check_release_for_channel(current_version, "stable", proxy)
}

pub fn check_release_for_channel(
    current_version: &str,
    channel: &str,
    proxy: Option<&str>,
) -> io::Result<UpdateInfo> {
    let norm_channel = normalize_update_channel(channel);
    let url = if norm_channel == "prerelease" {
        RELEASES_LIST_API
    } else {
        RELEASES_API
    };
    let opts = HttpRequestOptions {
        proxy: proxy.map(str::trim).filter(|s| !s.is_empty()),
        direct: false,
        https_only: true,
        connect_timeout_ms: 10_000,
        timeout_ms: 12_000,
        max_bytes: Some(2 * 1024 * 1024),
        user_agent: "Netd-Desktop",
        headers: &[("Accept", "application/vnd.github+json")],
    };
    let text = http_get_text(url, &opts)
        .map_err(|e| io::Error::new(e.kind(), format!("failed to query GitHub releases: {e}")))?;
    let json: serde_json::Value = serde_json::from_str(&text)
        .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
    let mut info = if norm_channel == "prerelease" {
        let arr = json
            .as_array()
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "expected releases array"))?;
        let selected = select_release_for_channel(arr, norm_channel)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "no matching release found"))?;
        parse_release_info(current_version, selected)?
    } else {
        parse_release_info(current_version, &json)?
    };
    info.channel = norm_channel.to_owned();
    Ok(info)
}

pub(crate) fn select_release_for_channel<'a>(
    releases: &'a [serde_json::Value],
    channel: &str,
) -> Option<&'a serde_json::Value> {
    let norm = normalize_update_channel(channel);
    let mut best: Option<(&'a str, &'a serde_json::Value)> = None;
    for rel in releases {
        if rel.get("draft").and_then(serde_json::Value::as_bool).unwrap_or(false) {
            continue;
        }
        let is_pre = rel
            .get("prerelease")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if norm == "stable" && is_pre {
            continue;
        }
        let Some(tag) = rel.get("tag_name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if parse_semver(tag).is_none() {
            continue;
        }
        match best {
            None => best = Some((tag, rel)),
            Some((cur_tag, _)) => {
                if is_newer_semver(tag, cur_tag) {
                    best = Some((tag, rel));
                }
            }
        }
    }
    best.map(|(_, rel)| rel)
}

pub(crate) fn parse_release_info(
    current_version: &str,
    body: &serde_json::Value,
) -> io::Result<UpdateInfo> {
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
                let lower = name.to_ascii_lowercase();
                if lower.contains("arm64") || lower.contains("x86") {
                    continue;
                }
                if let Some(url) = dl {
                    let prefer = lower.contains("x64") || installer_url.is_none();
                    if prefer {
                        installer_url = Some(url);
                        installer_name = Some(name.to_owned());
                        installer_size = a.get("size").and_then(serde_json::Value::as_u64);
                    }
                }
            } else if name == "SHA256SUMS.txt" {
                sha256sums_url = dl;
            }
        }
    }

    let release_notes = body
        .get("body")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_release_notes(s, 1200));
    let published_at = body
        .get("published_at")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let prerelease = body
        .get("prerelease")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    let latest = tag.trim().trim_start_matches(['v', 'V']).to_owned();
    let current = current_version.trim().trim_start_matches(['v', 'V']).to_owned();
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
        release_notes,
        published_at,
        prerelease,
        channel: if prerelease { "prerelease" } else { "stable" }.to_owned(),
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

    #[test]
    fn parses_release_notes_and_truncates_utf8_safely() {
        let long_cjk = "中文更新说明".repeat(300);
        let payload = serde_json::json!({
            "tag_name": "v1.8.0-rc.1",
            "prerelease": true,
            "html_url": "https://github.com/Supenman/Netd/releases/tag/v1.8.0-rc.1",
            "published_at": "2026-12-10T12:00:00Z",
            "body": long_cjk,
            "assets": [{
                "name": "Netd-Setup-1.8.0-rc.1-x64.exe",
                "size": 123456,
                "browser_download_url": "https://github.com/Supenman/Netd/releases/download/v1.8.0-rc.1/Netd-Setup-1.8.0-rc.1-x64.exe"
            }]
        });
        let info = parse_release_info("1.7.0", &payload).unwrap();
        assert!(info.update_available);
        assert!(info.prerelease);
        assert_eq!(info.channel, "prerelease");
        assert_eq!(info.published_at.as_deref(), Some("2026-12-10T12:00:00Z"));
        let notes = info.release_notes.unwrap();
        assert!(notes.ends_with('…'));
        assert_eq!(notes.chars().count(), 1201);
    }

    #[test]
    fn selects_highest_release_respecting_channel_and_drafts() {
        let releases = vec![
            serde_json::json!({ "tag_name": "v2.0.0", "draft": true, "prerelease": false }),
            serde_json::json!({ "tag_name": "v1.8.0-rc.2", "draft": false, "prerelease": true }),
            serde_json::json!({ "tag_name": "v1.8.0-rc.10", "draft": false, "prerelease": true }),
            serde_json::json!({ "tag_name": "v1.7.0", "draft": false, "prerelease": false }),
            serde_json::json!({ "tag_name": "v1.6.1", "draft": false, "prerelease": false }),
        ];

        let stable = select_release_for_channel(&releases, "stable").unwrap();
        assert_eq!(stable.get("tag_name").and_then(|v| v.as_str()), Some("v1.7.0"));

        let pre = select_release_for_channel(&releases, "prerelease").unwrap();
        assert_eq!(pre.get("tag_name").and_then(|v| v.as_str()), Some("v1.8.0-rc.10"));
    }

    #[test]
    fn ignores_untrusted_installer_metadata() {
        let payload = serde_json::json!({
            "tag_name": "v1.8.0",
            "prerelease": false,
            "html_url": "https://github.com/Supenman/Netd/releases/tag/v1.8.0",
            "assets": [
                {
                    "name": "Netd-Setup-1.8.0-x64.exe",
                    "size": 999999,
                    "browser_download_url": "https://evil.example/Netd-Setup-1.8.0-x64.exe"
                },
                {
                    "name": "SHA256SUMS.txt",
                    "size": 256,
                    "browser_download_url": "https://github.com/Supenman/Netd/releases/download/v1.8.0/SHA256SUMS.txt"
                }
            ]
        });
        let info = parse_release_info("1.7.0", &payload).unwrap();
        assert!(info.installer_url.is_none());
        assert!(info.installer_name.is_none());
        assert!(info.installer_size.is_none());
        assert!(info.sha256sums_url.is_some());
    }
}
