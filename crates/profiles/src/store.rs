use std::env;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

use crate::parser::{NodeProfile, parse_subscription_text};
use crate::routing::{RouteGroup, default_route_groups};

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct SubscriptionTraffic {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    #[serde(default)]
    pub expire: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct SubscriptionSource {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub last_updated_secs: u64,
    #[serde(default)]
    pub traffic: Option<SubscriptionTraffic>,
    #[serde(default = "default_true")]
    pub import_route_groups: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RoutingPreferences {
    #[serde(default = "default_true")]
    pub strict_dns: bool,
    #[serde(default)]
    pub exit_lock: bool,
    #[serde(default = "default_true")]
    pub auto_bypass_lan: bool,
    #[serde(default = "default_true")]
    pub bypass_cn: bool,
    #[serde(default)]
    pub direct_domains: Vec<String>,
    #[serde(default)]
    pub proxy_domains: Vec<String>,
    #[serde(default)]
    pub block_domains: Vec<String>,
    #[serde(default)]
    pub block_ips: Vec<String>,
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default)]
    pub sub_auto_update_hours: u32,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default)]
    pub theme: Option<String>,
    #[serde(default)]
    pub dns_server: Option<String>,
    #[serde(default)]
    pub auto_failover: bool,
    #[serde(default)]
    pub block_ads: bool,
    #[serde(default)]
    pub block_webrtc: bool,
    #[serde(default)]
    pub direct_ips: Vec<String>,
    #[serde(default)]
    pub proxy_ips: Vec<String>,
    #[serde(default)]
    pub node_strategy: Option<String>,
    #[serde(default)]
    pub bypass_apps: Vec<String>,
    #[serde(default)]
    pub bypass_cidrs: Vec<String>,
    #[serde(default)]
    pub routing_mode: String,
    #[serde(default)]
    pub takeover_mode: String,
    #[serde(default = "default_route_groups")]
    pub route_groups: Vec<RouteGroup>,
    #[serde(default)]
    pub node_latencies: std::collections::HashMap<String, u64>,
    #[serde(default = "default_mcp_policy")]
    pub mcp_write_policy: String,
    #[serde(default)]
    pub fake_ip: bool,
    #[serde(default)]
    pub fake_ip_excludes: Vec<String>,
    #[serde(default = "default_failover_interval")]
    pub failover_interval_secs: u32,
    #[serde(default)]
    pub lan_auth_user: Option<String>,
    #[serde(default)]
    pub lan_auth_pass: Option<String>,
    #[serde(default = "default_socks_port")]
    pub local_socks_port: u16,
    #[serde(default = "default_http_port")]
    pub local_http_port: u16,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default = "default_update_channel")]
    pub update_channel: String,
    #[serde(default = "default_true")]
    pub desktop_notifications: bool,
    #[serde(default)]
    pub ui_advanced_mode: bool,
    #[serde(default)]
    pub config_override_patch: Option<String>,
    #[serde(default = "default_geo_auto_update_days")]
    pub geo_auto_update_days: u32,
    #[serde(default)]
    pub geo_last_updated_secs: u64,
}

const fn default_true() -> bool {
    true
}

const fn default_failover_interval() -> u32 {
    300
}

const fn default_socks_port() -> u16 {
    10808
}

const fn default_http_port() -> u16 {
    10809
}

const fn default_geo_auto_update_days() -> u32 {
    7
}

fn default_mcp_policy() -> String {
    "deny".to_owned()
}

fn default_update_channel() -> String {
    "stable".to_owned()
}

pub fn normalize_update_channel(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "prerelease" | "pre-release" | "beta" | "rc" => "prerelease",
        _ => "stable",
    }
}

pub fn should_auto_update_geodata(
    now_secs: u64,
    last_updated_secs: u64,
    interval_days: u32,
) -> bool {
    interval_days > 0 && now_secs.saturating_sub(last_updated_secs) >= u64::from(interval_days).saturating_mul(86_400)
}

impl Default for RoutingPreferences {
    fn default() -> Self {
        Self {
            strict_dns: true,
            exit_lock: false,
            auto_bypass_lan: true,
            bypass_cn: true,
            direct_domains: Vec::new(),
            proxy_domains: Vec::new(),
            block_domains: Vec::new(),
            block_ips: Vec::new(),
            auto_connect: false,
            sub_auto_update_hours: 0,
            allow_lan: false,
            theme: None,
            dns_server: None,
            auto_failover: false,
            block_ads: false,
            block_webrtc: false,
            direct_ips: Vec::new(),
            proxy_ips: Vec::new(),
            node_strategy: None,
            bypass_apps: Vec::new(),
            bypass_cidrs: Vec::new(),
            routing_mode: "rule".to_owned(),
            takeover_mode: "sysproxy".to_owned(),
            route_groups: default_route_groups(),
            node_latencies: std::collections::HashMap::new(),
            mcp_write_policy: default_mcp_policy(),
            fake_ip: false,
            fake_ip_excludes: Vec::new(),
            failover_interval_secs: default_failover_interval(),
            lan_auth_user: None,
            lan_auth_pass: None,
            local_socks_port: default_socks_port(),
            local_http_port: default_http_port(),
            language: None,
            update_channel: default_update_channel(),
            desktop_notifications: true,
            ui_advanced_mode: false,
            config_override_patch: None,
            geo_auto_update_days: default_geo_auto_update_days(),
            geo_last_updated_secs: 0,
        }
    }
}

impl RoutingPreferences {
    pub fn lan_auth_pair(&self) -> Option<(String, String)> {
        let user = self.lan_auth_user.as_deref()?.trim();
        let pass = self.lan_auth_pass.as_deref()?.trim();
        if user.is_empty() || pass.is_empty() {
            None
        } else {
            Some((user.to_owned(), pass.to_owned()))
        }
    }

    pub fn effective_socks_port(&self) -> u16 {
        if (1024..=65500).contains(&self.local_socks_port) {
            self.local_socks_port
        } else {
            default_socks_port()
        }
    }

    pub fn effective_http_port(&self) -> u16 {
        let socks = self.effective_socks_port();
        if (1024..=65500).contains(&self.local_http_port) && self.local_http_port != socks {
            self.local_http_port
        } else if socks < 65500 {
            socks + 1
        } else {
            socks - 1
        }
    }

    pub fn validate_local_ports(&self) -> io::Result<()> {
        for (label, port) in [
            ("local_socks_port", self.local_socks_port),
            ("local_http_port", self.local_http_port),
        ] {
            if !(1024..=65500).contains(&port) {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("{label} ({port}) must be between 1024 and 65500"),
                ));
            }
            if port == 10553 || (11000..11128).contains(&port) {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("{label} ({port}) conflicts with reserved internal ports (10553 or 11000-11127)"),
                ));
            }
        }
        if self.local_socks_port == self.local_http_port {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "local_socks_port and local_http_port cannot be the same",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct ProfileStore {
    pub active_id: Option<String>,
    pub nodes: Vec<NodeProfile>,
    #[serde(default)]
    pub subscriptions: Vec<SubscriptionSource>,
    #[serde(default)]
    pub routing: RoutingPreferences,
    #[serde(default)]
    pub pinned_ids: Vec<String>,
}

pub fn default_data_dir() -> io::Result<PathBuf> {
    #[cfg(windows)]
    {
        return env::var_os("LOCALAPPDATA")
            .map(|base| PathBuf::from(base).join("Netd"))
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "LOCALAPPDATA is not set"));
    }
    #[cfg(not(windows))]
    {
        if let Some(config) = env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|path| path.is_absolute()) {
            return Ok(config.join("netd"));
        }
        env::var_os("HOME").map(PathBuf::from).filter(|path| path.is_absolute())
            .map(|home| home.join(".config/netd"))
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "no absolute XDG_CONFIG_HOME or HOME"))
    }
}

pub fn default_store_path() -> io::Result<PathBuf> {
    Ok(crate::profile_sets::active_store_path_in(&default_data_dir()?))
}

impl ProfileStore {
    pub fn load(path: &Path) -> io::Result<Self> {
        match fs::read(path) {
            Ok(bytes) => {
                let mut store: Self = serde_json::from_slice(&bytes)
                    .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
                crate::secrets::unseal_store_secrets(&mut store)?;
                Ok(store)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    /// Read and update the latest store while holding the same lock across processes.
    pub fn edit<T>(
        path: &Path,
        edit: impl FnOnce(&mut Self) -> io::Result<T>,
    ) -> io::Result<(Self, T)> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("lock"))?;
        lock.lock()?;
        let mut store = Self::load(path)?;
        let result = edit(&mut store)?;
        store.save(path)?;
        Ok((store, result))
    }

    /// Commit a change prepared outside the lock only if its base is still current.
    pub fn save_if_unchanged(&self, path: &Path, previous: &Self) -> io::Result<()> {
        Self::edit(path, |current| {
            if serde_json::to_value(&*current)? != serde_json::to_value(previous)? {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "配置已被其他操作更新，请重试",
                ));
            }
            *current = self.clone();
            Ok(())
        })?;
        Ok(())
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut to_store = self.clone();
        crate::secrets::seal_store_secrets(&mut to_store)?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        let write_result = (|| -> io::Result<()> {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp)?;
            serde_json::to_writer_pretty(&mut file, &to_store).map_err(io::Error::other)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            drop(file);
            robust_rename_file(&tmp, path)
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        write_result
    }

    fn prune_removed_node_refs(
        &mut self,
        removed_ids: &std::collections::HashSet<String>,
        removed_names_lower: &std::collections::HashSet<String>,
    ) {
        self.pinned_ids.retain(|p| !removed_ids.contains(p));
        for id in removed_ids {
            self.routing.node_latencies.remove(id);
        }
        for group in &mut self.routing.route_groups {
            group.candidate_node_ids.retain(|cid| !removed_ids.contains(cid));
        }
        let surviving_names_lower: std::collections::HashSet<String> = self
            .nodes
            .iter()
            .map(|n| n.name.trim().to_ascii_lowercase())
            .collect();
        for node in &mut self.nodes {
            if let Some(dp) = node.dialer_proxy_id.as_deref() {
                let dp_lower = dp.trim().to_ascii_lowercase();
                let removed_by_id = removed_ids.contains(dp);
                let removed_by_name = removed_names_lower.contains(&dp_lower)
                    && !surviving_names_lower.contains(&dp_lower);
                if removed_by_id || removed_by_name {
                    node.dialer_proxy_id = None;
                }
            }
        }
        if self
            .active_id
            .as_deref()
            .is_some_and(|aid| removed_ids.contains(aid) || !self.nodes.iter().any(|n| n.id == aid))
        {
            self.active_id = self
                .nodes
                .iter()
                .find(|n| n.kind.is_render_supported())
                .or_else(|| self.nodes.first())
                .map(|n| n.id.clone());
        }
    }

    pub fn import_text(&mut self, input: &str) -> io::Result<usize> {
        self.import_text_with_source(input, None)
    }

    pub fn import_text_with_source(
        &mut self,
        input: &str,
        source_id: Option<&str>,
    ) -> io::Result<usize> {
        let imported = parse_subscription_text(input)?;
        let mut added = 0;
        for mut node in imported {
            if let Some(sid) = source_id {
                node.source_id = Some(sid.to_owned());
            }
            if let Some(existing) = self.nodes.iter_mut().find(|n| n.id == node.id) {
                *existing = node;
            } else {
                self.nodes.push(node);
                added += 1;
            }
        }
        if self.active_id.is_none() {
            self.active_id = self
                .nodes
                .iter()
                .find(|n| n.kind.is_render_supported())
                .or_else(|| self.nodes.first())
                .map(|n| n.id.clone());
        }
        Ok(added)
    }

    pub fn remove_node(&mut self, id: &str) -> bool {
        let mut removed_ids = std::collections::HashSet::new();
        let mut removed_names = std::collections::HashSet::new();
        self.nodes.retain(|n| {
            if n.id == id {
                removed_ids.insert(n.id.clone());
                removed_names.insert(n.name.trim().to_ascii_lowercase());
                false
            } else {
                true
            }
        });
        if removed_ids.is_empty() {
            return false;
        }
        self.prune_removed_node_refs(&removed_ids, &removed_names);
        true
    }

    pub fn toggle_pin(&mut self, id: &str) -> bool {
        if let Some(pos) = self.pinned_ids.iter().position(|p| p == id) {
            self.pinned_ids.remove(pos);
            false
        } else {
            self.pinned_ids.push(id.to_owned());
            true
        }
    }

    pub fn upsert_subscription(&mut self, name: &str, url: &str) -> io::Result<SubscriptionSource> {
        self.upsert_subscription_meta(name, url, None)
    }

    pub fn upsert_subscription_meta(
        &mut self,
        name: &str,
        url: &str,
        traffic: Option<SubscriptionTraffic>,
    ) -> io::Result<SubscriptionSource> {
        let trimmed_url = url.trim();
        let lower_url = trimmed_url.to_ascii_lowercase();
        if !(lower_url.starts_with("https://") || lower_url.starts_with("http://")) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "subscription URL must start with https:// or http://",
            ));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let label = if name.trim().is_empty() {
            trimmed_url
                .split("://")
                .nth(1)
                .and_then(|s| s.split('/').next())
                .filter(|s| !s.is_empty())
                .unwrap_or(trimmed_url)
                .to_owned()
        } else {
            name.trim().to_owned()
        };
        if let Some(existing) = self.subscriptions.iter_mut().find(|s| s.url == trimmed_url) {
            if !name.trim().is_empty() || existing.name.is_empty() {
                existing.name = label;
            }
            existing.last_updated_secs = now;
            if traffic.is_some() {
                existing.traffic = traffic;
            }
            return Ok(existing.clone());
        }
        let next_num = self
            .subscriptions
            .iter()
            .filter_map(|s| s.id.strip_prefix("sub-")?.parse::<u64>().ok())
            .max()
            .unwrap_or(0)
            + 1;
        let sub = SubscriptionSource {
            id: format!("sub-{next_num}"),
            name: label,
            url: trimmed_url.to_owned(),
            last_updated_secs: now,
            traffic,
            import_route_groups: true,
        };
        self.subscriptions.push(sub.clone());
        Ok(sub)
    }

    pub fn remove_subscription(&mut self, id: &str) -> bool {
        let before = self.subscriptions.len();
        self.subscriptions.retain(|s| s.id != id);
        if self.subscriptions.len() != before {
            for node in &mut self.nodes {
                if node.source_id.as_deref() == Some(id) {
                    node.source_id = None;
                }
            }
            true
        } else {
            false
        }
    }

    pub fn remove_subscription_and_nodes(&mut self, id: &str) -> usize {
        self.subscriptions.retain(|s| s.id != id);
        let mut removed_ids = std::collections::HashSet::new();
        let mut removed_names = std::collections::HashSet::new();
        self.nodes.retain(|n| {
            if n.source_id.as_deref() == Some(id) {
                removed_ids.insert(n.id.clone());
                removed_names.insert(n.name.trim().to_ascii_lowercase());
                false
            } else {
                true
            }
        });
        if removed_ids.is_empty() {
            return 0;
        }
        self.prune_removed_node_refs(&removed_ids, &removed_names);
        removed_ids.len()
    }

    pub fn update_subscription(&mut self, id: &str, name: &str, url: &str) -> io::Result<SubscriptionSource> {
        let trimmed_url = url.trim();
        let lower_url = trimmed_url.to_ascii_lowercase();
        if !(lower_url.starts_with("https://") || lower_url.starts_with("http://")) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "订阅链接必须以 https:// 或 http:// 开头",
            ));
        }
        let sub = self
            .subscriptions
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "未找到该订阅源"))?;
        if !name.trim().is_empty() {
            sub.name = name.trim().to_owned();
        }
        sub.url = trimmed_url.to_owned();
        Ok(sub.clone())
    }

    pub fn update_node(&mut self, updated: NodeProfile) -> io::Result<()> {
        let target = self
            .nodes
            .iter_mut()
            .find(|n| n.id == updated.id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "未找到该节点"))?;
        *target = updated;
        Ok(())
    }

    pub fn remove_nodes_by_ids(&mut self, ids: &[String]) -> usize {
        let mut removed_ids = std::collections::HashSet::new();
        let mut removed_names = std::collections::HashSet::new();
        self.nodes.retain(|n| {
            if ids.iter().any(|id| id == &n.id) {
                removed_ids.insert(n.id.clone());
                removed_names.insert(n.name.trim().to_ascii_lowercase());
                false
            } else {
                true
            }
        });
        if removed_ids.is_empty() {
            return 0;
        }
        self.prune_removed_node_refs(&removed_ids, &removed_names);
        removed_ids.len()
    }

    pub fn export_json_pretty(&self) -> io::Result<String> {
        serde_json::to_string_pretty(self).map_err(io::Error::other)
    }

    pub fn import_json_backup(&mut self, json_text: &str) -> io::Result<usize> {
        let mut incoming: ProfileStore = serde_json::from_str(json_text)
            .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
        crate::secrets::unseal_store_secrets(&mut incoming)?;
        let mut added = 0;
        for node in incoming.nodes {
            if let Some(existing) = self.nodes.iter_mut().find(|n| n.id == node.id) {
                *existing = node;
            } else {
                self.nodes.push(node);
                added += 1;
            }
        }
        for sub in incoming.subscriptions {
            if !self.subscriptions.iter().any(|s| s.url == sub.url) {
                self.subscriptions.push(sub);
            }
        }
        for pin in incoming.pinned_ids {
            if self.nodes.iter().any(|n| n.id == pin) && !self.pinned_ids.contains(&pin) {
                self.pinned_ids.push(pin);
            }
        }
        self.routing = incoming.routing;
        if self.active_id.is_none() {
            self.active_id = incoming.active_id.or_else(|| self.nodes.first().map(|n| n.id.clone()));
        }
        Ok(added)
    }

}

pub(crate) fn robust_rename_file(from: &Path, to: &Path) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut backoff = Duration::from_millis(1);
    loop {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(error)
                if matches!(error.raw_os_error(), Some(5 | 32)) && Instant::now() < deadline =>
            {
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_millis(100));
            }
            Err(error) => return Err(error),
        }
    }
}

/// Measures TCP handshake latency in milliseconds to a node's host:port.
pub async fn tcp_ping_ms(host: &str, port: u16, timeout: Duration) -> io::Result<u64> {
    let start = Instant::now();
    let _stream = tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| io::Error::new(ErrorKind::TimedOut, "TCP ping timed out"))??;
    Ok(start.elapsed().as_millis() as u64)
}

#[derive(Debug, Clone, Serialize)]
pub struct PingResult {
    pub id: String,
    pub latency_ms: Option<u64>,
}

/// Concurrently measures TCP handshake latency for all nodes and returns
/// results sorted fastest-first (timed-out/unreachable nodes last).
pub async fn ping_all_nodes(nodes: &[NodeProfile], timeout: Duration) -> Vec<PingResult> {
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(24));
    let mut set = tokio::task::JoinSet::new();
    for node in nodes {
        let id = node.id.clone();
        let host = node.host.clone();
        let port = node.port;
        let sem = sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let latency_ms = tcp_ping_ms(&host, port, timeout).await.ok();
            PingResult { id, latency_ms }
        });
    }
    let mut results = Vec::with_capacity(nodes.len());
    while let Some(res) = set.join_next().await {
        if let Ok(item) = res {
            results.push(item);
        }
    }
    results.sort_by_key(|r| r.latency_ms.unwrap_or(u64::MAX));
    results
}

#[derive(Debug, Clone)]
pub struct FetchedSubscription {
    pub body: String,
    pub traffic: Option<SubscriptionTraffic>,
}

/// Parses standard Clash/airport `subscription-userinfo` header values such as
/// `upload=123; download=456; total=10737418240; expire=1798761600`.
pub fn parse_subscription_userinfo(raw: &str) -> Option<SubscriptionTraffic> {
    let mut upload = 0u64;
    let mut download = 0u64;
    let mut total = 0u64;
    let mut expire = None;
    let mut matched = false;
    for part in raw.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val_str = v.trim();
            if let Ok(num) = val_str.parse::<u64>() {
                match key.as_str() {
                    "upload" => { upload = num; matched = true; }
                    "download" => { download = num; matched = true; }
                    "total" => { total = num; matched = true; }
                    "expire" if num > 0 => { expire = Some(num); matched = true; }
                    _ => {}
                }
            }
        }
    }
    if matched && (total > 0 || upload > 0 || download > 0 || expire.is_some()) {
        Some(SubscriptionTraffic { upload, download, total, expire })
    } else {
        None
    }
}

#[allow(dead_code)]
pub(crate) fn split_http_headers_and_body(raw: &str) -> (String, Option<SubscriptionTraffic>) {
    let mut rest = raw;
    let mut traffic = None;
    while rest.starts_with("HTTP/") {
        let sep = rest
            .find("\r\n\r\n")
            .map(|i| (i, 4))
            .or_else(|| rest.find("\n\n").map(|i| (i, 2)));
        let Some((idx, sep_len)) = sep else {
            break;
        };
        let headers = &rest[..idx];
        for line in headers.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("subscription-userinfo") {
                    if let Some(parsed) = parse_subscription_userinfo(v) {
                        traffic = Some(parsed);
                    }
                }
            }
        }
        rest = &rest[idx + sep_len..];
    }
    (rest.to_owned(), traffic)
}

/// Creates a `std::process::Command` that suppresses the Windows console window
/// flash (`CREATE_NO_WINDOW = 0x0800_0000`) when invoked from a GUI process.
pub fn hidden_command(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    #[allow(unused_mut)]
    let mut cmd = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}
