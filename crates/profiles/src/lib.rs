pub mod clash_yaml;
pub mod mcp;
pub mod parser;
mod probe;
pub mod routing;
pub mod singbox;
pub mod update;
pub mod webdav;

use std::env;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::net::TcpStream;

pub use clash_yaml::{
    ClashRuleProvider, expand_clash_rule_providers, expand_clash_rule_providers_with,
    expand_clash_rule_providers_for_refresh, extract_rule_providers,
};
pub use mcp::{
    MCP_APPROVAL_TTL_SECS, McpApprovalDecision, McpApprovalStatus, McpApprovalTicket,
    McpAuditEntry, append_mcp_audit_in, canonical_args_hash, decide_approval,
    list_pending_approvals, normalize_mcp_policy, read_recent_mcp_audit_in,
    request_or_consume_approval, sanitize_audit_field,
};
pub use probe::*;
pub use parser::{
    ClashImportedRules, ClashProxyGroup, ClashRouteImport, NodeKind, NodeProfile, extract_clash_proxy_groups,
    extract_clash_route_groups, extract_clash_rules, inspect_clash_routes, parse_node_uri, parse_subscription_text,
    parse_subscription_with_report,
};
pub use routing::{
    DEV_NET_CIDRS, DEV_NET_DOMAINS, GroupAction, RouteGroup, RouteTestResult, RouteTestStep,
    RuleShadowWarning, apply_custom_rule, default_route_groups, detect_rule_shadows,
    group_probe_url, pick_fastest_xray_node, test_route_target, test_route_target_with_app,
    validate_route_groups,
};
pub use webdav::{
    WebDavConfig, default_webdav_config_path, webdav_download_json, webdav_upload_json,
};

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
}

const fn default_true() -> bool {
    true
}

const fn default_failover_interval() -> u32 {
    300
}

fn default_mcp_policy() -> String {
    "deny".to_owned()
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
            direct_ips: Vec::new(),
            proxy_ips: Vec::new(),
            node_strategy: None,
            bypass_apps: Vec::new(),
            bypass_cidrs: Vec::new(),
            routing_mode: "rule".to_owned(),
            takeover_mode: "tun".to_owned(),
            route_groups: default_route_groups(),
            node_latencies: std::collections::HashMap::new(),
            mcp_write_policy: default_mcp_policy(),
            fake_ip: false,
            fake_ip_excludes: Vec::new(),
            failover_interval_secs: default_failover_interval(),
            lan_auth_user: None,
            lan_auth_pass: None,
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
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteMode {
    #[default]
    Global,
    BypassCn,
    Direct,
}

#[derive(Debug, Clone)]
pub struct RenderOptions {
    pub dns_server: String,
    pub strict_dns: bool,
    pub exit_lock: bool,
    pub auto_bypass_lan: bool,
    pub route_mode: RouteMode,
    pub direct_domains: Vec<String>,
    pub proxy_domains: Vec<String>,
    pub block_domains: Vec<String>,
    pub block_ips: Vec<String>,
    pub allow_lan: bool,
    /// Optional `(username, password)` credentials for LAN-exposed proxy listeners (`allow_lan = true`).
    pub lan_auth: Option<(String, String)>,
    /// Build local HTTP/SOCKS listeners even for a plain SOCKS5 upstream.
    pub serve_local_proxy: bool,
    pub sidecar_socks_port: u16,
    pub sidecar_manifest: String,
    pub xray_config_path: String,
    pub block_ads: bool,
    pub direct_ips: Vec<String>,
    pub proxy_ips: Vec<String>,
    pub bypass_apps: Vec<String>,
    pub bypass_cidrs: Vec<String>,
    /// Whether the generated tunnel uses process-based SOCKS inbounds.
    pub enable_app_routes: bool,
    pub route_groups: Vec<RouteGroup>,
    pub node_latencies: std::collections::HashMap<String, u64>,
    pub fake_ip: bool,
    pub fake_ip_excludes: Vec<String>,
    /// Optional loopback UDP port where Xray/sing-box exposes its DNS proxy inbound
    /// so TUN DNS queries use the sidecar's encrypted DoH/DoT/DoQ + split DNS engine.
    pub dns_proxy_port: Option<u16>,
    /// Optional Xray access log file path for live connection observability in
    /// System Proxy / Local Port mode.
    pub xray_access_log: Option<String>,
    /// Optional sing-box Clash API controller address (e.g. `127.0.0.1:19090`) for
    /// live connection listing & per-connection termination in System Proxy / Local Port mode.
    pub singbox_clash_api: Option<String>,
    /// Optional explicit sing-box `experimental.cache_file.path` (only set for writable
    /// user-space local cores; omitted for daemon IPC / Low-IL TUN / ephemeral probes).
    pub singbox_cache_file: Option<String>,
    /// Optional directory containing pre-downloaded sing-box binary `.srs` rule-sets
    /// (`geosite-cn.srs`, `geoip-cn.srs`, `geosite-category-ads-all.srs`). When a
    /// `.srs` file exists here, sing-box uses `"type": "local"` for instant offline startup.
    pub singbox_ruleset_dir: Option<String>,
    /// The caller provisions the rule files before launch. The runtime may
    /// read this directory even when the process rendering the config cannot.
    pub singbox_managed_rulesets: bool,
}

impl Default for RenderOptions {
    fn default() -> Self {
        Self {
            dns_server: "1.1.1.1".to_owned(),
            strict_dns: true,
            exit_lock: false,
            auto_bypass_lan: true,
            route_mode: RouteMode::Global,
            direct_domains: Vec::new(),
            proxy_domains: Vec::new(),
            block_domains: Vec::new(),
            block_ips: Vec::new(),
            allow_lan: false,
            lan_auth: None,
            serve_local_proxy: false,
            sidecar_socks_port: 10808,
            sidecar_manifest: "sidecars/xray.manifest.json".to_owned(),
            xray_config_path: r"C:\ProgramData\Netd\sidecars\xray.local.json".to_owned(),
            block_ads: false,
            direct_ips: Vec::new(),
            proxy_ips: Vec::new(),
            bypass_apps: Vec::new(),
            bypass_cidrs: Vec::new(),
            enable_app_routes: true,
            route_groups: Vec::new(),
            node_latencies: std::collections::HashMap::new(),
            fake_ip: false,
            fake_ip_excludes: Vec::new(),
            dns_proxy_port: None,
            xray_access_log: None,
            singbox_clash_api: None,
            singbox_cache_file: None,
            singbox_ruleset_dir: None,
            singbox_managed_rulesets: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    DirectSocks5,
    Xray,
    Hysteria2,
    SingBox,
}

#[derive(Debug, Clone)]
pub struct GeneratedConfigs {
    pub netd_toml: String,
    pub xray_json: Option<String>,
    pub engine: EngineKind,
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
    Ok(default_data_dir()?.join("profiles.json"))
}

impl NodeProfile {
    /// Generates a standard shareable URI across all supported protocols.
    pub fn to_share_uri(&self) -> Option<String> {
        let label = self.name.replace('#', "").replace(' ', "%20");
        let host_port = format_host_port(&self.host, self.port);
        match &self.kind {
            NodeKind::Vless {
                uuid,
                flow,
                security,
                sni,
                network,
                encryption,
                alpn,
                xhttp_mode,
                grpc_multi_mode,
                public_key,
                short_id,
                fingerprint,
                spider_x,
                ws_path,
                ws_host,
                grpc_service_name,
                allow_insecure,
            } => {
                let mut params = Vec::new();
                if let Some(enc) = encryption {
                    if !enc.is_empty() && enc != "none" {
                        params.push(format!("encryption={enc}"));
                    }
                }
                if let Some(n) = network { params.push(format!("type={n}")); }
                if let Some(s) = security { params.push(format!("security={s}")); }
                if let Some(v) = sni { params.push(format!("sni={v}")); }
                if !alpn.is_empty() { params.push(format!("alpn={}", alpn.join(","))); }
                if let Some(v) = flow { params.push(format!("flow={v}")); }
                if let Some(v) = xhttp_mode { params.push(format!("mode={v}")); }
                if *grpc_multi_mode { params.push("mode=multi".to_owned()); }
                if let Some(v) = public_key { params.push(format!("pbk={v}")); }
                if let Some(v) = short_id { params.push(format!("sid={v}")); }
                if let Some(v) = fingerprint { params.push(format!("fp={v}")); }
                if let Some(v) = spider_x { params.push(format!("spx={v}")); }
                if let Some(v) = ws_path { params.push(format!("path={v}")); }
                if let Some(v) = ws_host { params.push(format!("host={v}")); }
                if let Some(v) = grpc_service_name { params.push(format!("serviceName={v}")); }
                if *allow_insecure { params.push("allowInsecure=1".to_owned()); }
                let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
                Some(format!("vless://{uuid}@{host_port}{q}#{label}"))
            }
            NodeKind::Vmess {
                uuid,
                alter_id,
                cipher,
                security,
                sni,
                alpn,
                network,
                ws_path,
                ws_host,
                grpc_service_name,
                fingerprint,
                allow_insecure,
                ..
            } => {
                let mut obj = json!({
                    "v": "2",
                    "ps": self.name,
                    "add": self.host,
                    "port": self.port,
                    "id": uuid,
                    "aid": alter_id,
                    "scy": cipher.as_deref().unwrap_or("auto"),
                    "net": network.as_deref().unwrap_or("tcp"),
                    "tls": security.as_deref().unwrap_or(""),
                });
                if let Some(v) = sni { obj["sni"] = json!(v); }
                if !alpn.is_empty() { obj["alpn"] = json!(alpn.join(",")); }
                if let Some(v) = ws_path { obj["path"] = json!(v); }
                if let Some(v) = ws_host { obj["host"] = json!(v); }
                if let Some(v) = grpc_service_name { obj["path"] = json!(v); }
                if let Some(v) = fingerprint { obj["fp"] = json!(v); }
                if *allow_insecure { obj["skip-cert-verify"] = json!(true); }
                let encoded = encode_base64_std(obj.to_string().as_bytes());
                Some(format!("vmess://{encoded}"))
            }
            NodeKind::Trojan {
                password,
                sni,
                alpn,
                network,
                ws_path,
                ws_host,
                grpc_service_name,
                fingerprint,
                allow_insecure,
                ..
            } => {
                let mut params = Vec::new();
                if let Some(n) = network { params.push(format!("type={n}")); }
                if let Some(v) = sni { params.push(format!("sni={v}")); }
                if !alpn.is_empty() { params.push(format!("alpn={}", alpn.join(","))); }
                if let Some(v) = ws_path { params.push(format!("path={v}")); }
                if let Some(v) = ws_host { params.push(format!("host={v}")); }
                if let Some(v) = grpc_service_name { params.push(format!("serviceName={v}")); }
                if let Some(v) = fingerprint { params.push(format!("fp={v}")); }
                if *allow_insecure { params.push("allowInsecure=1".to_owned()); }
                let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
                Some(format!("trojan://{password}@{host_port}{q}#{label}"))
            }
            NodeKind::Shadowsocks {
                method,
                password,
                plugin,
                plugin_opts,
                uot,
            } => {
                let mut params = Vec::new();
                if let Some(p) = plugin {
                    if !p.is_empty() {
                        let combined = match plugin_opts {
                            Some(po) if !po.is_empty() => format!("{p};{po}"),
                            _ => p.clone(),
                        };
                        params.push(format!("plugin={combined}"));
                    }
                }
                if *uot {
                    params.push("uot=1".to_owned());
                }
                let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
                Some(format!("ss://{method}:{password}@{host_port}{q}#{label}"))
            }
            NodeKind::Socks5 {
                username,
                password,
                tls,
                sni,
                allow_insecure,
            } => {
                let scheme = if *tls { "socks5+tls" } else { "socks5" };
                let auth = match (username, password) {
                    (Some(u), Some(p)) => format!("{u}:{p}@"),
                    _ => String::new(),
                };
                let mut params = Vec::new();
                if let Some(v) = sni { params.push(format!("sni={v}")); }
                if *allow_insecure { params.push("insecure=1".to_owned()); }
                let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
                Some(format!("{scheme}://{auth}{host_port}{q}#{label}"))
            }
            NodeKind::Http {
                username,
                password,
                tls,
                sni,
                allow_insecure,
            } => {
                let scheme = if *tls { "https" } else { "http" };
                let auth = match (username, password) {
                    (Some(u), Some(p)) => format!("{u}:{p}@"),
                    _ => String::new(),
                };
                let mut params = Vec::new();
                if let Some(v) = sni { params.push(format!("sni={v}")); }
                if *allow_insecure { params.push("insecure=1".to_owned()); }
                let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
                Some(format!("{scheme}://{auth}{host_port}{q}#{label}"))
            }
            NodeKind::WireGuard {
                secret_key,
                public_key,
                local_address,
                mtu,
                reserved,
            } => {
                let mut params = vec![format!("publickey={public_key}")];
                if let Some(a) = local_address { params.push(format!("address={a}")); }
                if let Some(m) = mtu { params.push(format!("mtu={m}")); }
                if let Some(r) = reserved {
                    if !r.is_empty() {
                        let rs = r.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
                        params.push(format!("reserved={rs}"));
                    }
                }
                Some(format!("wireguard://{secret_key}@{host_port}?{}#{label}", params.join("&")))
            }
            NodeKind::Hysteria2 {
                password,
                sni,
                obfs,
                obfs_password,
                mport,
                up_mbps,
                down_mbps,
                pin_sha256,
                allow_insecure,
            } => {
                let mut params = Vec::new();
                if let Some(v) = sni { params.push(format!("sni={v}")); }
                if let Some(v) = obfs { params.push(format!("obfs={v}")); }
                if let Some(v) = obfs_password { params.push(format!("obfs-password={v}")); }
                if let Some(v) = mport { params.push(format!("mport={v}")); }
                if let Some(v) = up_mbps { params.push(format!("upmbps={v}")); }
                if let Some(v) = down_mbps { params.push(format!("downmbps={v}")); }
                if let Some(v) = pin_sha256 { params.push(format!("pinSHA256={v}")); }
                if *allow_insecure { params.push("insecure=1".to_owned()); }
                let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
                Some(format!("hysteria2://{password}@{host_port}{q}#{label}"))
            }
            NodeKind::AnyTls {
                password,
                sni,
                alpn,
                fingerprint,
                allow_insecure,
                ..
            } => {
                let mut params = Vec::new();
                if let Some(v) = sni { params.push(format!("sni={v}")); }
                if !alpn.is_empty() { params.push(format!("alpn={}", alpn.join(","))); }
                if let Some(v) = fingerprint { params.push(format!("fp={v}")); }
                if *allow_insecure { params.push("insecure=1".to_owned()); }
                let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
                Some(format!("anytls://{password}@{host_port}{q}#{label}"))
            }
            NodeKind::Tuic {
                uuid,
                password,
                sni,
                alpn,
                congestion_control,
                udp_relay_mode,
                zero_rtt,
                allow_insecure,
            } => {
                let mut params = Vec::new();
                if let Some(v) = sni { params.push(format!("sni={v}")); }
                if !alpn.is_empty() { params.push(format!("alpn={}", alpn.join(","))); }
                if let Some(v) = congestion_control { params.push(format!("congestion_control={v}")); }
                if let Some(v) = udp_relay_mode { params.push(format!("udp_relay_mode={v}")); }
                if *zero_rtt { params.push("reduce_rtt=1".to_owned()); }
                if *allow_insecure { params.push("allow_insecure=1".to_owned()); }
                let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
                let auth = if password.is_empty() { uuid.clone() } else { format!("{uuid}:{password}") };
                Some(format!("tuic://{auth}@{host_port}{q}#{label}"))
            }
            NodeKind::Hysteria1 {
                auth,
                sni,
                obfs,
                up_mbps,
                down_mbps,
                alpn,
                allow_insecure,
            } => {
                let mut params = vec![format!("auth={auth}")];
                if let Some(v) = sni { params.push(format!("peer={v}")); }
                if let Some(v) = obfs { params.push(format!("obfsParam={v}")); }
                if let Some(v) = up_mbps { params.push(format!("upmbps={v}")); }
                if let Some(v) = down_mbps { params.push(format!("downmbps={v}")); }
                if !alpn.is_empty() { params.push(format!("alpn={}", alpn.join(","))); }
                if *allow_insecure { params.push("insecure=1".to_owned()); }
                Some(format!("hysteria://{host_port}?{}#{label}", params.join("&")))
            }
            NodeKind::Ssh { username, password, .. } => {
                let auth = match password {
                    Some(p) if !p.is_empty() => format!("{username}:{p}@"),
                    _ => format!("{username}@"),
                };
                Some(format!("ssh://{auth}{host_port}#{label}"))
            }
            NodeKind::ShadowTls { version, password, sni, allow_insecure, .. } => {
                let mut params = vec![format!("version={version}")];
                if let Some(v) = sni { params.push(format!("sni={v}")); }
                if *allow_insecure { params.push("insecure=1".to_owned()); }
                Some(format!("shadowtls://{password}@{host_port}?{}#{label}", params.join("&")))
            }
            NodeKind::Masque { .. } => None,
        }
    }
}

pub(crate) fn encode_base64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

impl ProfileStore {
    pub fn load(path: &Path) -> io::Result<Self> {
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|error| io::Error::new(ErrorKind::InvalidData, error)),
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
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        let write_result = (|| -> io::Result<()> {
            let mut file = File::create(&tmp)?;
            serde_json::to_writer_pretty(&mut file, self).map_err(io::Error::other)?;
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
            self.active_id = self.nodes.first().map(|n| n.id.clone());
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
            self.active_id = self.nodes.first().map(|n| n.id.clone());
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
        if !(trimmed_url.starts_with("https://") || trimmed_url.starts_with("http://")) {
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
        if !(trimmed_url.starts_with("https://") || trimmed_url.starts_with("http://")) {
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
        let incoming: ProfileStore = serde_json::from_str(json_text)
            .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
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

/// Renders `netd.local.toml` (and `xray.local.json` when the node requires an
/// external sidecar core such as VLESS/Trojan/Shadowsocks).
pub fn render_node_configs(node: &NodeProfile, opts: &RenderOptions) -> io::Result<GeneratedConfigs> {
    render_node_configs_with_nodes(node, &[], opts)
}

/// Returns `true` if rendering `node` (together with its chained `dialer_proxy_id`
/// relays and any enabled `RouteGroup` target nodes) requires the optional `sing-box`
/// full-protocol extension core rather than the built-in MIT/MPL Xray/Hysteria2 cores.
impl NodeKind {
    /// Returns true for UDP-based proxy protocols whose reachability and latency
    /// cannot be accurately measured with a raw TCP handshake (`tcp_ping_ms`).
    pub fn is_udp_protocol(&self) -> bool {
        matches!(
            self,
            NodeKind::Hysteria2 { .. }
                | NodeKind::Hysteria1 { .. }
                | NodeKind::Tuic { .. }
                | NodeKind::WireGuard { .. }
                | NodeKind::Masque { .. }
        )
    }

    /// Returns true if this Hysteria2 node uses `allow_insecure: true` without
    /// a pinned certificate SHA-256 (Xray-core v26.11.9 removed `allowInsecure`,
    /// so unpinned self-signed Hy2 nodes fall back to `hysteria.exe` or `sing-box`).
    fn is_unpinned_insecure_hy2(&self) -> bool {
        matches!(
            self,
            NodeKind::Hysteria2 {
                allow_insecure: true,
                pin_sha256: None,
                ..
            }
        )
    }
}

impl NodeProfile {
    pub fn is_udp_protocol(&self) -> bool {
        self.kind.is_udp_protocol()
    }

    pub fn protocol_label(&self) -> &'static str {
        match &self.kind {
            NodeKind::Vless { .. } => "VLESS",
            NodeKind::Vmess { .. } => "VMess",
            NodeKind::Trojan { .. } => "Trojan",
            NodeKind::Shadowsocks { .. } => "SS",
            NodeKind::Socks5 { .. } => "SOCKS5",
            NodeKind::Http { .. } => "HTTP",
            NodeKind::WireGuard { .. } => "WireGuard",
            NodeKind::Hysteria2 { .. } => "Hysteria2",
            NodeKind::AnyTls { .. } => "AnyTLS",
            NodeKind::Tuic { .. } => "TUIC",
            NodeKind::ShadowTls { .. } => "ShadowTLS",
            NodeKind::Hysteria1 { .. } => "Hysteria1",
            NodeKind::Ssh { .. } => "SSH",
            NodeKind::Masque { .. } => "MASQUE",
        }
    }
}

pub fn needs_singbox(
    node: &NodeProfile,
    all_nodes: &[NodeProfile],
    opts: &RenderOptions,
) -> bool {
    let mut visited = std::collections::HashSet::new();
    let mut stack: Vec<&NodeProfile> = vec![node];
    let primary_is_legacy_hy2 = node.kind.is_unpinned_insecure_hy2();
    let mut has_secondary_node = false;
    let mut secondary_has_legacy_hy2 = false;

    for g in &opts.route_groups {
        if !g.applies_in(opts.route_mode) || !g.has_rules(opts.enable_app_routes) {
            continue;
        }
        match &g.action {
            GroupAction::Node(nid) if nid != &node.id => {
                if let Some(target) = all_nodes.iter().find(|n| n.id == *nid) {
                    has_secondary_node = true;
                    if target.kind.is_unpinned_insecure_hy2() {
                        secondary_has_legacy_hy2 = true;
                    }
                    stack.push(target);
                }
            }
            GroupAction::AutoFastest => {
                if let Some(fastest) = all_nodes
                    .iter()
                    .min_by_key(|n| opts.node_latencies.get(&n.id).copied().unwrap_or(u64::MAX))
                {
                    if fastest.id != node.id {
                        has_secondary_node = true;
                        if fastest.kind.is_unpinned_insecure_hy2() {
                            secondary_has_legacy_hy2 = true;
                        }
                        stack.push(fastest);
                    }
                }
            }
            _ => {}
        }
    }

    if primary_is_legacy_hy2 && (node.dialer_proxy_id.is_some() || has_secondary_node) {
        return true;
    }
    if !primary_is_legacy_hy2 && secondary_has_legacy_hy2 {
        return true;
    }

    while let Some(cur) = stack.pop() {
        if !visited.insert(cur.id.as_str()) {
            continue;
        }
        if cur.kind.requires_singbox() {
            return true;
        }
        if let Some(relay_ref) = cur.dialer_proxy_id.as_deref() {
            let trimmed = relay_ref.trim();
            if let Some(relay) = all_nodes
                .iter()
                .find(|n| n.id == trimmed || n.name.eq_ignore_ascii_case(trimmed))
            {
                if matches!(relay.kind, NodeKind::Hysteria2 { .. }) {
                    return true;
                }
                stack.push(relay);
            }
        }
    }
    false
}

fn format_hy2_server(host: &str, port: u16, mport: Option<&str>) -> String {
    let base_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if let Some(mp) = mport.map(str::trim).filter(|s| !s.is_empty()) {
        format!("{base_host}:{port},{mp}")
    } else {
        format!("{base_host}:{port}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DnsUpstream {
    Plain(IpAddr),
    Doh {
        url: String,
        host: String,
        port: u16,
        path: String,
    },
    Dot {
        host: String,
        port: u16,
    },
    Doq {
        host: String,
        port: u16,
    },
}

impl DnsUpstream {
    pub(crate) fn fallback_ip(&self) -> IpAddr {
        match self {
            Self::Plain(ip) => *ip,
            Self::Doh { host, .. } | Self::Dot { host, .. } | Self::Doq { host, .. } => {
                host.trim_matches(|c| c == '[' || c == ']')
                    .parse::<IpAddr>()
                    .unwrap_or_else(|_| IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)))
            }
        }
    }

    pub(crate) fn xray_address(&self) -> String {
        match self {
            Self::Plain(ip) => ip.to_string(),
            Self::Doh { url, .. } => url.clone(),
            Self::Dot { host, port } => {
                if *port == 853 {
                    format!("tls://{host}")
                } else {
                    format!("tls://{host}:{port}")
                }
            }
            Self::Doq { host, port } => {
                if *port == 853 {
                    format!("quic://{host}")
                } else {
                    format!("quic://{host}:{port}")
                }
            }
        }
    }

    pub(crate) fn needs_bootstrap(&self) -> bool {
        match self {
            Self::Plain(_) => false,
            Self::Doh { host, .. } | Self::Dot { host, .. } | Self::Doq { host, .. } => {
                host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>().is_err()
            }
        }
    }
}

fn split_host_port_default(authority: &str, default_port: u16) -> io::Result<(String, u16)> {
    let a = authority.trim();
    if a.is_empty() || a.chars().any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '\\') {
        return Err(io::Error::new(ErrorKind::InvalidInput, "invalid DNS host"));
    }
    if let Some(rest) = a.strip_prefix('[') {
        let (h, tail) = rest
            .split_once(']')
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "unclosed IPv6 bracket in DNS"))?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "invalid DNS port"))?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid DNS authority"));
        };
        return Ok((h.to_owned(), port));
    }
    if let Some((h, p)) = a.rsplit_once(':') {
        if !h.is_empty() && !h.contains(':') {
            let port = p
                .parse::<u16>()
                .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "invalid DNS port"))?;
            return Ok((h.to_owned(), port));
        }
    }
    Ok((a.to_owned(), default_port))
}

/// Parses either a plain IPv4/IPv6 address or an encrypted DNS URL
/// (`https://...`, `tls://...`, `quic://...`).
pub(crate) fn parse_dns_upstream(raw: &str) -> io::Result<DnsUpstream> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidInput, "dns_server cannot be empty"));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(DnsUpstream::Plain(ip));
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("https://") {
        let after = &s["https://".len()..];
        let (auth, path) = match after.find('/') {
            Some(idx) => (&after[..idx], after[idx..].to_owned()),
            None => (after, "/dns-query".to_owned()),
        };
        let (host, port) = split_host_port_default(auth, 443)?;
        return Ok(DnsUpstream::Doh {
            url: s.to_owned(),
            host,
            port,
            path: if path.is_empty() { "/dns-query".to_owned() } else { path },
        });
    }
    if lower.starts_with("tls://") {
        let after = &s["tls://".len()..];
        let auth = after.split('/').next().unwrap_or(after);
        let (host, port) = split_host_port_default(auth, 853)?;
        return Ok(DnsUpstream::Dot { host, port });
    }
    if lower.starts_with("quic://") {
        let after = &s["quic://".len()..];
        let auth = after.split('/').next().unwrap_or(after);
        let (host, port) = split_host_port_default(auth, 853)?;
        return Ok(DnsUpstream::Doq { host, port });
    }
    Err(io::Error::new(
        ErrorKind::InvalidInput,
        "dns_server must be an IP address or https:// / tls:// / quic:// URL",
    ))
}

fn append_runtime_toml(
    toml: &mut String,
    node: &NodeProfile,
    all_nodes: &[NodeProfile],
    opts: &RenderOptions,
    supports_dns_proxy: bool,
) {
    append_bypass_toml(toml, opts);
    if opts.fake_ip {
        toml.push_str("fake_ip = true\n");
        let mut excludes: Vec<String> = Vec::new();
        let mut push_host = |h: &str| {
            let trimmed = h.trim().trim_matches(|c| c == '[' || c == ']');
            if !trimmed.is_empty()
                && trimmed.parse::<IpAddr>().is_err()
                && !excludes.iter().any(|e| e.eq_ignore_ascii_case(trimmed))
            {
                excludes.push(trimmed.to_owned());
            }
        };
        push_host(&node.host);
        if let Some(relay_ref) = node.dialer_proxy_id.as_deref() {
            if let Some(relay) = all_nodes
                .iter()
                .find(|n| n.id == relay_ref || n.name.eq_ignore_ascii_case(relay_ref))
            {
                push_host(&relay.host);
            }
        }
        for e in &opts.fake_ip_excludes {
            push_host(e);
        }
        if !excludes.is_empty() {
            let list = excludes
                .iter()
                .map(|e| format!("\"{}\"", escape_toml(e)))
                .collect::<Vec<_>>()
                .join(", ");
            toml.push_str(&format!("fake_ip_excludes = [{list}]\n"));
        }
    }
    if supports_dns_proxy {
        if let Some(port) = opts.dns_proxy_port.filter(|p| *p != 0) {
            toml.push_str(&format!("dns_proxy = \"127.0.0.1:{port}\"\n"));
        }
    }
}

fn app_listener_ports(opts: &RenderOptions) -> io::Result<Vec<Option<u16>>> {
    let mut available = (11000..11128).filter(|port| {
        *port != opts.sidecar_socks_port
            && *port != opts.sidecar_socks_port.saturating_add(1)
            && Some(*port) != opts.dns_proxy_port
    });
    opts.route_groups
        .iter()
        .map(|group| {
            if opts.enable_app_routes && group.applies_in(opts.route_mode) && !group.apps.is_empty() {
                available.next().map(Some).ok_or_else(|| {
                    io::Error::new(ErrorKind::InvalidInput, "启用应用规则的路由组过多")
                })
            } else {
                Ok(None)
            }
        })
        .collect()
}

fn append_app_routes(toml: &mut String, opts: &RenderOptions, ports: &[Option<u16>]) {
    for (group, port) in opts.route_groups.iter().zip(ports) {
        let Some(port) = port else { continue };
        let apps = group.apps.iter()
            .map(|app| format!("\"{}\"", escape_toml(app.trim())))
            .collect::<Vec<_>>()
            .join(", ");
        toml.push_str(&format!(
            "\n[[app_routes]]\nport = {port}\nname = \"{}\"\napps = [{apps}]\n",
            escape_toml(&group.name),
        ));
    }
}

/// Renders `netd.local.toml` and sidecar config (`xray.local.json`) with full awareness of
/// secondary nodes referenced by purpose-based `RouteGroup`s, chained `dialer_proxy_id`,
/// and automatic engine selection (`Xray` / `Hysteria2` / `DirectSocks5` / `SingBox`).
pub fn render_node_configs_with_nodes(
    node: &NodeProfile,
    all_nodes: &[NodeProfile],
    opts: &RenderOptions,
) -> io::Result<GeneratedConfigs> {
    let dns_upstream = parse_dns_upstream(&opts.dns_server)?;
    if node.host.is_empty()
        || node
            .host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\\')
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "node.host contains forbidden characters",
        ));
    }
    validate_route_groups(&opts.route_groups)?;
    let app_ports = app_listener_ports(opts)?;
    let has_extended_rules = opts.route_groups.iter().zip(&app_ports)
        .any(|(g, app_port)| app_port.is_some() || (g.applies_in(opts.route_mode) && !g.ports.is_empty()));
    let dns_str = dns_upstream.fallback_ip().to_string();

    if needs_singbox(node, all_nodes, opts) || (node.kind.is_unpinned_insecure_hy2() && has_extended_rules) {
        let (sb_val, bypass_ips) = singbox::build_singbox_config_with_nodes(node, all_nodes, opts, &app_ports)?;
        let sb_json = serde_json::to_string_pretty(&sb_val).map_err(io::Error::other)?;
        let mut toml = format!(
            "upstream = \"127.0.0.1:{}\"\ndns_server = \"{}\"\nstrict_dns = {}\nexit_lock = {}\nauto_bypass_lan = {}\n",
            opts.sidecar_socks_port,
            escape_toml(&dns_str),
            opts.strict_dns,
            opts.exit_lock,
            opts.auto_bypass_lan,
        );
        append_runtime_toml(&mut toml, node, all_nodes, opts, true);
        append_app_routes(&mut toml, opts, &app_ports);
        toml.push_str(&format!(
            "\n[sidecar]\nmanifest = \"sidecars/sing-box.manifest.json\"\nargs = [\"run\", \"-c\", \"{}\"]\n",
            escape_toml(&opts.xray_config_path),
        ));
        if !bypass_ips.is_empty() {
            let list = bypass_ips
                .iter()
                .map(|ip| format!("\"{ip}\""))
                .collect::<Vec<_>>()
                .join(", ");
            toml.push_str(&format!("extra_bypass_ips = [{list}]\n"));
        }
        return Ok(GeneratedConfigs {
            netd_toml: toml,
            xray_json: Some(sb_json),
            engine: EngineKind::SingBox,
        });
    }

    let requires_policy_engine = opts.route_mode != RouteMode::Global
        || opts.block_ads
        || !opts.block_domains.is_empty()
        || !opts.block_ips.is_empty()
        || !opts.direct_domains.is_empty()
        || !opts.direct_ips.is_empty()
        || !opts.proxy_domains.is_empty()
        || !opts.proxy_ips.is_empty()
        || opts.route_groups.iter().any(|group| {
            group.applies_in(opts.route_mode) && group.has_rules(opts.enable_app_routes)
        })
        || (opts.dns_proxy_port.is_some_and(|port| port != 0)
            && !matches!(dns_upstream, DnsUpstream::Plain(_)));

    match &node.kind {
        NodeKind::Socks5 {
            username,
            password,
            tls: false,
            ..
        } if node.dialer_proxy_id.is_none() && !opts.serve_local_proxy && !requires_policy_engine => {
            let upstream = format_host_port(&node.host, node.port);
            let mut toml = format!(
                "upstream = \"{}\"\ndns_server = \"{}\"\nstrict_dns = {}\nexit_lock = {}\nauto_bypass_lan = {}\n",
                escape_toml(&upstream),
                escape_toml(&dns_str),
                opts.strict_dns,
                opts.exit_lock,
                opts.auto_bypass_lan
            );
            if let (Some(u), Some(p)) = (username, password) {
                toml.push_str(&format!(
                    "username = \"{}\"\npassword = \"{}\"\n",
                    escape_toml(u),
                    escape_toml(p)
                ));
            }
            append_runtime_toml(&mut toml, node, all_nodes, opts, false);
            Ok(GeneratedConfigs {
                netd_toml: toml,
                xray_json: None,
                engine: EngineKind::DirectSocks5,
            })
        }
        NodeKind::Hysteria2 {
            password,
            sni,
            obfs,
            obfs_password,
            mport,
            up_mbps,
            down_mbps,
            pin_sha256,
            allow_insecure,
        } if *allow_insecure && pin_sha256.is_none() && node.dialer_proxy_id.is_none() => {
            let http_port = opts.sidecar_socks_port.saturating_add(1);
            let mut tls_obj = json!({
                "sni": sni.as_deref().unwrap_or(&node.host),
                "insecure": *allow_insecure,
            });
            if let Some(pin) = pin_sha256 {
                if !pin.trim().is_empty() {
                    tls_obj["pinSHA256"] = json!(pin.trim());
                }
            }
            let mut socks5_obj = json!({
                "listen": format!("{}:{}", if opts.allow_lan { "0.0.0.0" } else { "127.0.0.1" }, opts.sidecar_socks_port),
            });
            let mut http_obj = json!({
                "listen": format!("{}:{}", if opts.allow_lan { "0.0.0.0" } else { "127.0.0.1" }, http_port),
            });
            if opts.allow_lan {
                if let Some((user, pass)) = opts.lan_auth.as_ref() {
                    socks5_obj["username"] = json!(user);
                    socks5_obj["password"] = json!(pass);
                    http_obj["username"] = json!(user);
                    http_obj["password"] = json!(pass);
                }
            }
            let mut hy = json!({
                "server": format_hy2_server(&node.host, node.port, mport.as_deref()),
                "auth": password,
                "tls": tls_obj,
                "socks5": socks5_obj,
                "http": http_obj,
            });
            if up_mbps.is_some() || down_mbps.is_some() {
                let mut bw = serde_json::Map::new();
                if let Some(u) = up_mbps {
                    bw.insert("up".to_owned(), json!(format!("{u} mbps")));
                }
                if let Some(d) = down_mbps {
                    bw.insert("down".to_owned(), json!(format!("{d} mbps")));
                }
                hy["bandwidth"] = serde_json::Value::Object(bw);
            }
            if let Some(o) = obfs {
                if !o.is_empty() {
                    hy["obfs"] = json!({
                        "type": o,
                        "salamander": { "password": obfs_password.as_deref().unwrap_or("") }
                    });
                }
            }
            let acl_inline = build_hysteria2_acl(opts);
            if !acl_inline.is_empty() {
                hy["acl"] = json!({ "inline": acl_inline });
            }
            let hy_json = serde_json::to_string_pretty(&hy).map_err(io::Error::other)?;
            let mut toml = format!(
                "upstream = \"127.0.0.1:{}\"\ndns_server = \"{}\"\nstrict_dns = {}\nexit_lock = {}\nauto_bypass_lan = {}\n",
                opts.sidecar_socks_port,
                escape_toml(&dns_str),
                opts.strict_dns,
                opts.exit_lock,
                opts.auto_bypass_lan,
            );
            if opts.allow_lan {
                if let Some((user, pass)) = opts.lan_auth.as_ref() {
                    toml.push_str(&format!(
                        "username = \"{}\"\npassword = \"{}\"\n",
                        escape_toml(user),
                        escape_toml(pass)
                    ));
                }
            }
            append_runtime_toml(&mut toml, node, all_nodes, opts, false);
            toml.push_str(&format!(
                "\n[sidecar]\nmanifest = \"sidecars/hysteria.manifest.json\"\nargs = [\"client\", \"-c\", \"{}\"]\n",
                escape_toml(&opts.xray_config_path),
            ));
            let bypass_ips = resolve_host_bypass_ips(&node.host, node.port);
            if !bypass_ips.is_empty() {
                let list = bypass_ips
                    .iter()
                    .map(|ip| format!("\"{ip}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                toml.push_str(&format!("extra_bypass_ips = [{list}]\n"));
            }
            Ok(GeneratedConfigs {
                netd_toml: toml,
                xray_json: Some(hy_json),
                engine: EngineKind::Hysteria2,
            })
        }
        _ => {
            let (xray_val, bypass_ips) = build_xray_config_with_nodes(node, all_nodes, opts, &app_ports)?;
            let xray_json = serde_json::to_string_pretty(&xray_val).map_err(io::Error::other)?;
            let mut toml = format!(
                "upstream = \"127.0.0.1:{}\"\ndns_server = \"{}\"\nstrict_dns = {}\nexit_lock = {}\nauto_bypass_lan = {}\n",
                opts.sidecar_socks_port,
                escape_toml(&dns_str),
                opts.strict_dns,
                opts.exit_lock,
                opts.auto_bypass_lan,
            );
            append_runtime_toml(&mut toml, node, all_nodes, opts, true);
            append_app_routes(&mut toml, opts, &app_ports);
            toml.push_str(&format!(
                "\n[sidecar]\nmanifest = \"{}\"\nargs = [\"run\", \"-c\", \"{}\"]\n",
                escape_toml(&opts.sidecar_manifest),
                escape_toml(&opts.xray_config_path),
            ));
            if !bypass_ips.is_empty() {
                let list = bypass_ips
                    .iter()
                    .map(|ip| format!("\"{ip}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                toml.push_str(&format!("extra_bypass_ips = [{list}]\n"));
            }
            Ok(GeneratedConfigs {
                netd_toml: toml,
                xray_json: Some(xray_json),
                engine: EngineKind::Xray,
            })
        }
    }
}

fn format_hy2_domain_matcher(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with("geosite:") || s.starts_with("regexp:") || s.starts_with("keyword:") {
        return None;
    }
    if let Some(full) = s.strip_prefix("full:") {
        Some(full.trim().to_owned())
    } else if let Some(dom) = s.strip_prefix("domain:") {
        Some(format!("suffix:{}", dom.trim()))
    } else {
        Some(format!("suffix:{s}"))
    }
}

fn build_hysteria2_acl(opts: &RenderOptions) -> Vec<String> {
    let mut lines = Vec::new();
    if opts.route_mode == RouteMode::Direct {
        // Exit-locked groups still route through Hysteria2 or reject even in Direct mode.
        for g in &opts.route_groups {
            if !g.enabled || !g.exit_lock {
                continue;
            }
            let act = match g.action {
                GroupAction::Block => "reject",
                GroupAction::Direct => "direct",
                _ => "proxy",
            };
            for d in &g.domains {
                if let Some(m) = format_hy2_domain_matcher(d) {
                    lines.push(format!("{act}({m})"));
                }
            }
            for ip in &g.ips {
                let ip = ip.trim();
                if !ip.is_empty() {
                    lines.push(format!("{act}({ip})"));
                }
            }
        }
        lines.push("direct(all)".to_owned());
        return lines;
    }

    for ip in &opts.block_ips {
        if !ip.trim().is_empty() {
            lines.push(format!("reject({})", ip.trim()));
        }
    }
    for d in &opts.block_domains {
        if let Some(m) = format_hy2_domain_matcher(d) {
            lines.push(format!("reject({m})"));
        }
    }
    for ip in &opts.proxy_ips {
        if !ip.trim().is_empty() {
            lines.push(format!("proxy({})", ip.trim()));
        }
    }
    for d in &opts.proxy_domains {
        if let Some(m) = format_hy2_domain_matcher(d) {
            lines.push(format!("proxy({m})"));
        }
    }
    for ip in &opts.direct_ips {
        if !ip.trim().is_empty() {
            lines.push(format!("direct({})", ip.trim()));
        }
    }
    for d in &opts.direct_domains {
        if let Some(m) = format_hy2_domain_matcher(d) {
            lines.push(format!("direct({m})"));
        }
    }
    for g in &opts.route_groups {
        if !g.enabled {
            continue;
        }
        let act = match g.action {
            GroupAction::Block => "reject",
            GroupAction::Direct => "direct",
            _ => "proxy",
        };
        for d in &g.domains {
            if let Some(m) = format_hy2_domain_matcher(d) {
                lines.push(format!("{act}({m})"));
            }
        }
        for ip in &g.ips {
            if !ip.trim().is_empty() {
                lines.push(format!("{act}({})", ip.trim()));
            }
        }
    }
    // Always keep LAN / private / Tailscale developer networks direct.
    for cidr in [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    ] {
        lines.push(format!("direct({cidr})"));
    }
    for suffix in ["local", "lan", "localhost", "internal", "ts.net"] {
        lines.push(format!("direct(suffix:{suffix})"));
    }
    if opts.route_mode == RouteMode::BypassCn {
        lines.push("direct(suffix:cn)".to_owned());
    }
    lines
}

pub(crate) fn resolve_host_bypass_ips(host: &str, port: u16) -> Vec<IpAddr> {
    let bare = host.trim().trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            Vec::new()
        } else {
            vec![ip]
        };
    }
    let mut out = Vec::new();
    if let Ok(addrs) = std::net::ToSocketAddrs::to_socket_addrs(&(bare, port)) {
        for addr in addrs {
            let ip = addr.ip();
            if !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !out.contains(&ip)
            {
                out.push(ip);
                if out.len() >= 8 {
                    break;
                }
            }
        }
    }
    out
}

fn append_bypass_toml(toml: &mut String, opts: &RenderOptions) {
    let valid_apps: Vec<String> = opts
        .bypass_apps
        .iter()
        .map(|s| s.trim())
        .filter(|s| s.len() > 3 && s.as_bytes().get(1) == Some(&b':'))
        .map(|s| format!("\"{}\"", escape_toml(s)))
        .collect();
    if !valid_apps.is_empty() {
        toml.push_str(&format!("dns_bypass_apps = [{}]\n", valid_apps.join(", ")));
    }
    let valid_cidrs: Vec<String> = opts
        .bypass_cidrs
        .iter()
        .map(|s| s.trim())
        .filter(|s| s.contains('/'))
        .map(|s| format!("\"{}\"", escape_toml(s)))
        .collect();
    if !valid_cidrs.is_empty() {
        toml.push_str(&format!("bypass_cidrs = [{}]\n", valid_cidrs.join(", ")));
    }
}

#[allow(clippy::too_many_arguments)]
fn build_stream_settings(
    default_host: &str,
    network: Option<&str>,
    security: Option<&str>,
    sni: Option<&str>,
    alpn: &[String],
    xhttp_mode: Option<&str>,
    grpc_multi_mode: bool,
    public_key: Option<&str>,
    short_id: Option<&str>,
    fingerprint: Option<&str>,
    spider_x: Option<&str>,
    ws_path: Option<&str>,
    ws_host: Option<&str>,
    grpc_service_name: Option<&str>,
    allow_insecure: bool,
    dialer_proxy: Option<&str>,
) -> serde_json::Value {
    let raw_net = network.unwrap_or("tcp");
    let net = if raw_net.eq_ignore_ascii_case("splithttp") || raw_net.eq_ignore_ascii_case("xhttp") {
        "xhttp"
    } else if raw_net.eq_ignore_ascii_case("h2") || raw_net.eq_ignore_ascii_case("http") {
        "http"
    } else if raw_net.eq_ignore_ascii_case("mkcp") || raw_net.eq_ignore_ascii_case("kcp") {
        "kcp"
    } else {
        raw_net
    };
    let mut stream = json!({ "network": net });
    if net == "ws" {
        let mut ws = json!({ "path": ws_path.unwrap_or("/") });
        if let Some(h) = ws_host {
            ws["headers"] = json!({ "Host": h });
        }
        stream["wsSettings"] = ws;
    } else if net == "httpupgrade" {
        let mut hu = json!({ "path": ws_path.unwrap_or("/") });
        if let Some(h) = ws_host {
            hu["host"] = json!(h);
        }
        stream["httpupgradeSettings"] = hu;
    } else if net == "xhttp" {
        let mut xh = json!({ "path": ws_path.unwrap_or("/") });
        if let Some(h) = ws_host {
            xh["host"] = json!(h);
        }
        if let Some(m) = xhttp_mode {
            if !m.is_empty() {
                xh["mode"] = json!(m);
            }
        }
        stream["xhttpSettings"] = xh;
    } else if net == "grpc" {
        let mut g = json!({ "serviceName": grpc_service_name.unwrap_or("") });
        if grpc_multi_mode {
            g["multiMode"] = json!(true);
        }
        stream["grpcSettings"] = g;
    } else if net == "http" {
        let mut h2 = json!({ "path": ws_path.unwrap_or("/") });
        if let Some(h) = ws_host {
            h2["host"] = json!([h]);
        }
        stream["httpSettings"] = h2;
    } else if net == "kcp" {
        let mut kcp = json!({ "congestion": true });
        if let Some(seed) = ws_path {
            if !seed.is_empty() {
                kcp["seed"] = json!(seed);
            }
        }
        stream["kcpSettings"] = kcp;
    }
    if let Some(sec) = security {
        stream["security"] = json!(sec);
        let server_name = sni.or(ws_host).unwrap_or(default_host);
        if sec == "tls" {
            let mut tls = json!({ "serverName": server_name });
            // Note: Xray-core v26.11.9 removed `allowInsecure` (fails startup with PrintRemovedFeatureError).
            let _ = allow_insecure;
            if !alpn.is_empty() {
                tls["alpn"] = json!(alpn);
            }
            if let Some(fp) = fingerprint {
                tls["fingerprint"] = json!(fp);
            }
            stream["tlsSettings"] = tls;
        } else if sec == "reality" {
            stream["realitySettings"] = json!({
                "serverName": server_name,
                "publicKey": public_key.unwrap_or(""),
                "shortId": short_id.unwrap_or(""),
                "fingerprint": fingerprint.unwrap_or("chrome"),
                "spiderX": spider_x.unwrap_or(""),
            });
        }
    }
    if let Some(dp) = dialer_proxy {
        stream["sockopt"] = json!({ "dialerProxy": dp });
    }
    stream
}

pub(crate) fn sanitize_outbound_tag(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .take(40)
        .collect()
}

fn attach_xray_dialer_proxy(ob: &mut serde_json::Value, dialer_proxy: Option<&str>) {
    let Some(dp) = dialer_proxy else { return };
    if let Some(obj) = ob.as_object_mut() {
        let stream = obj.entry("streamSettings").or_insert_with(|| json!({}));
        if let Some(so) = stream.as_object_mut() {
            let sockopt = so.entry("sockopt").or_insert_with(|| json!({}));
            if let Some(sk) = sockopt.as_object_mut() {
                sk.insert("dialerProxy".to_owned(), json!(dp));
            }
        }
    }
}

fn build_node_outbound(
    node: &NodeProfile,
    tag: &str,
    dialer_proxy: Option<&str>,
) -> Option<serde_json::Value> {
    if node.host.is_empty()
        || node
            .host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\\')
    {
        return None;
    }
    let mut ob = match &node.kind {
        NodeKind::Vless {
            uuid,
            flow,
            security,
            sni,
            network,
            encryption,
            alpn,
            xhttp_mode,
            grpc_multi_mode,
            public_key,
            short_id,
            fingerprint,
            spider_x,
            ws_path,
            ws_host,
            grpc_service_name,
            allow_insecure,
        } => {
            let enc = encryption
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("none");
            let mut user = json!({ "id": uuid, "encryption": enc });
            if let Some(f) = flow {
                user["flow"] = json!(f);
            }
            let stream = build_stream_settings(
                &node.host,
                network.as_deref(),
                security.as_deref(),
                sni.as_deref(),
                alpn,
                xhttp_mode.as_deref(),
                *grpc_multi_mode,
                public_key.as_deref(),
                short_id.as_deref(),
                fingerprint.as_deref(),
                spider_x.as_deref(),
                ws_path.as_deref(),
                ws_host.as_deref(),
                grpc_service_name.as_deref(),
                *allow_insecure,
                dialer_proxy,
            );
            json!({
                "tag": tag,
                "protocol": "vless",
                "settings": { "vnext": [{ "address": node.host, "port": node.port, "users": [user] }] },
                "streamSettings": stream
            })
        }
        NodeKind::Vmess {
            uuid,
            alter_id,
            cipher,
            security,
            sni,
            alpn,
            grpc_multi_mode,
            network,
            ws_path,
            ws_host,
            grpc_service_name,
            fingerprint,
            allow_insecure,
        } => {
            let stream = build_stream_settings(
                &node.host,
                network.as_deref(),
                security.as_deref(),
                sni.as_deref(),
                alpn,
                None,
                *grpc_multi_mode,
                None,
                None,
                fingerprint.as_deref(),
                None,
                ws_path.as_deref(),
                ws_host.as_deref(),
                grpc_service_name.as_deref(),
                *allow_insecure,
                dialer_proxy,
            );
            json!({
                "tag": tag,
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": node.host,
                        "port": node.port,
                        "users": [{
                            "id": uuid,
                            "alterId": alter_id,
                            "security": cipher.as_deref().unwrap_or("auto")
                        }]
                    }]
                },
                "streamSettings": stream
            })
        }
        NodeKind::Trojan {
            password,
            sni,
            alpn,
            grpc_multi_mode,
            network,
            ws_path,
            ws_host,
            grpc_service_name,
            fingerprint,
            allow_insecure,
        } => {
            let stream = build_stream_settings(
                &node.host,
                network.as_deref(),
                Some("tls"),
                sni.as_deref(),
                alpn,
                None,
                *grpc_multi_mode,
                None,
                None,
                fingerprint.as_deref(),
                None,
                ws_path.as_deref(),
                ws_host.as_deref(),
                grpc_service_name.as_deref(),
                *allow_insecure,
                dialer_proxy,
            );
            json!({
                "tag": tag,
                "protocol": "trojan",
                "settings": { "servers": [{ "address": node.host, "port": node.port, "password": password }] },
                "streamSettings": stream
            })
        }
        NodeKind::Shadowsocks { method, password, .. } => json!({
            "tag": tag,
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{ "address": node.host, "port": node.port, "method": method, "password": password }]
            }
        }),
        NodeKind::Http { username, password, tls, sni, allow_insecure } => {
            let mut srv = json!({ "address": node.host, "port": node.port });
            if let Some(u) = username {
                srv["users"] = json!([{ "user": u, "pass": password.as_deref().unwrap_or("") }]);
            }
            let mut out = json!({
                "tag": tag,
                "protocol": "http",
                "settings": { "servers": [srv] }
            });
            if *tls {
                out["streamSettings"] = build_stream_settings(
                    &node.host, Some("tcp"), Some("tls"), sni.as_deref(),
                    &[], None, false, None, None, None, None, None, None, None, *allow_insecure,
                    dialer_proxy,
                );
            }
            out
        }
        NodeKind::Socks5 { username, password, tls, sni, allow_insecure } => {
            let mut srv = json!({ "address": node.host, "port": node.port });
            if let Some(u) = username {
                srv["users"] = json!([{ "user": u, "pass": password.as_deref().unwrap_or("") }]);
            }
            let mut out = json!({
                "tag": tag,
                "protocol": "socks",
                "settings": { "servers": [srv] }
            });
            if *tls {
                out["streamSettings"] = build_stream_settings(
                    &node.host, Some("tcp"), Some("tls"), sni.as_deref(),
                    &[], None, false, None, None, None, None, None, None, None, *allow_insecure,
                    dialer_proxy,
                );
            }
            out
        }
        NodeKind::WireGuard { secret_key, public_key, local_address, mtu, reserved } => {
            let addrs: Vec<&str> = local_address
                .as_deref()
                .unwrap_or("172.16.0.2/32")
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            let addrs = if addrs.is_empty() { vec!["172.16.0.2/32"] } else { addrs };
            let mut settings = json!({
                "secretKey": secret_key,
                "address": addrs,
                "peers": [{
                    "publicKey": public_key,
                    "endpoint": format!("{}:{}", node.host, node.port)
                }],
                "mtu": mtu.unwrap_or(1420)
            });
            if let Some(r) = reserved {
                if !r.is_empty() {
                    settings["reserved"] = json!(r);
                }
            }
            json!({
                "tag": tag,
                "protocol": "wireguard",
                "settings": settings
            })
        }
        NodeKind::Hysteria2 {
            password,
            sni,
            obfs,
            obfs_password,
            mport,
            up_mbps,
            down_mbps,
            pin_sha256,
            allow_insecure: _,
        } => {
            let mut tls = json!({
                "serverName": sni.as_deref().unwrap_or(&node.host),
                "alpn": ["h3"],
            });
            if let Some(pin) = pin_sha256 {
                if !pin.trim().is_empty() {
                    tls["pinnedPeerCertSha256"] = json!(pin.trim());
                }
            }
            let mut stream = json!({
                "network": "hysteria",
                "hysteriaSettings": {
                    "version": 2,
                    "auth": password,
                },
                "security": "tls",
                "tlsSettings": tls,
            });
            let mut udp_masks: Vec<serde_json::Value> = Vec::new();
            if let (Some(o), Some(opw)) = (obfs, obfs_password) {
                if o.eq_ignore_ascii_case("salamander") && !opw.is_empty() {
                    udp_masks.push(json!({
                        "type": "salamander",
                        "settings": { "password": opw }
                    }));
                }
            }
            if let Some(mp) = mport {
                let mp_t = mp.trim();
                if !mp_t.is_empty() {
                    udp_masks.push(json!({
                        "type": "udphop",
                        "settings": {
                            "mode": "intervalremote",
                            "remotePorts": mp_t,
                            "interval": "30"
                        }
                    }));
                }
            }
            let mut finalmask = serde_json::Map::new();
            if !udp_masks.is_empty() {
                finalmask.insert("udp".to_owned(), serde_json::Value::Array(udp_masks));
            }
            if up_mbps.is_some() || down_mbps.is_some() {
                let mut qp = json!({ "congestion": "brutal" });
                if let Some(up) = up_mbps {
                    if *up > 0 {
                        qp["brutalUp"] = json!(format!("{up} mbps"));
                    }
                }
                if let Some(down) = down_mbps {
                    if *down > 0 {
                        qp["brutalDown"] = json!(format!("{down} mbps"));
                    }
                }
                finalmask.insert("quicParams".to_owned(), qp);
            }
            if !finalmask.is_empty() {
                stream["finalmask"] = serde_json::Value::Object(finalmask);
            }
            json!({
                "tag": tag,
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "address": node.host,
                    "port": node.port
                },
                "streamSettings": stream
            })
        }
        NodeKind::AnyTls { .. }
        | NodeKind::Tuic { .. }
        | NodeKind::ShadowTls { .. }
        | NodeKind::Hysteria1 { .. }
        | NodeKind::Ssh { .. }
        | NodeKind::Masque { .. } => return None,
    };
    attach_xray_dialer_proxy(&mut ob, dialer_proxy);
    Some(ob)
}

#[allow(clippy::too_many_arguments)]
fn emit_xray_node_with_chain(
    node: &NodeProfile,
    tag: &str,
    all_nodes: &[NodeProfile],
    outbounds: &mut Vec<serde_json::Value>,
    emitted_tags: &mut std::collections::HashSet<String>,
    bypass_ips: &mut Vec<IpAddr>,
    visiting: &mut std::collections::HashSet<String>,
) -> bool {
    if emitted_tags.contains(tag) {
        return true;
    }
    if !visiting.insert(node.id.clone()) {
        return false;
    }
    let relay_tag = if let Some(relay_ref) = node.dialer_proxy_id.as_deref() {
        let trimmed = relay_ref.trim();
        if let Some(relay) = all_nodes
            .iter()
            .find(|n| n.id == trimmed || n.name.eq_ignore_ascii_case(trimmed))
        {
            if relay.id != node.id && !visiting.contains(&relay.id) {
                let rtag = format!("relay-{}", sanitize_outbound_tag(&relay.id));
                if emit_xray_node_with_chain(
                    relay,
                    &rtag,
                    all_nodes,
                    outbounds,
                    emitted_tags,
                    bypass_ips,
                    visiting,
                ) {
                    Some(rtag)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let ok = if let Some(ob) = build_node_outbound(node, tag, relay_tag.as_deref()) {
        emitted_tags.insert(tag.to_owned());
        outbounds.push(ob);
        for ip in resolve_host_bypass_ips(&node.host, node.port) {
            if !bypass_ips.contains(&ip) {
                bypass_ips.push(ip);
            }
        }
        true
    } else {
        false
    };
    visiting.remove(&node.id);
    ok
}

fn build_xray_config_with_nodes(
    node: &NodeProfile,
    all_nodes: &[NodeProfile],
    opts: &RenderOptions,
    app_ports: &[Option<u16>],
) -> io::Result<(serde_json::Value, Vec<IpAddr>)> {
    let mut outbounds = Vec::new();
    let mut emitted_tags = std::collections::HashSet::new();
    let mut bypass_ips = Vec::new();
    let mut visiting = std::collections::HashSet::new();

    let primary_ok = emit_xray_node_with_chain(
        node,
        "proxy",
        all_nodes,
        &mut outbounds,
        &mut emitted_tags,
        &mut bypass_ips,
        &mut visiting,
    );
    if !primary_ok {
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            format!(
                "node `{}` ({}) is not supported by the Xray renderer",
                node.name,
                node.protocol_label()
            ),
        ));
    }
    // Ensure "proxy" is outbound[0] (Xray's default outbound) even when a relay was emitted first.
    if let Some(pos) = outbounds.iter().position(|o| o["tag"] == "proxy") {
        if pos != 0 {
            let primary = outbounds.remove(pos);
            outbounds.insert(0, primary);
        }
    }

    // Build per-group routing rules and lazily materialize secondary node outbounds.
    let mut group_rules = Vec::new();
    let mut app_rules = Vec::new();

    for (index, g) in opts.route_groups.iter().enumerate() {
        if !g.applies_in(opts.route_mode) || !g.has_rules(opts.enable_app_routes) {
            continue;
        }
        let mut resolve_node_tag = |target: &NodeProfile, exit_lock: bool| -> String {
            if target.id == node.id {
                return "proxy".to_owned();
            }
            let tag = format!("node-{}", sanitize_outbound_tag(&target.id));
            let mut chain_visiting = std::collections::HashSet::new();
            if emit_xray_node_with_chain(
                target,
                &tag,
                all_nodes,
                &mut outbounds,
                &mut emitted_tags,
                &mut bypass_ips,
                &mut chain_visiting,
            ) {
                tag
            } else if exit_lock {
                "block".to_owned()
            } else {
                "proxy".to_owned()
            }
        };

        let outbound_tag = match &g.action {
            GroupAction::DefaultProxy => "proxy".to_owned(),
            GroupAction::Direct => "direct".to_owned(),
            GroupAction::Block => "block".to_owned(),
            GroupAction::AutoFastest => {
                if let Some(fastest) = pick_fastest_xray_node(all_nodes, &opts.node_latencies) {
                    resolve_node_tag(fastest, g.exit_lock)
                } else {
                    "proxy".to_owned()
                }
            }
            GroupAction::Node(nid) => {
                if nid == &node.id {
                    "proxy".to_owned()
                } else if let Some(target) = all_nodes.iter().find(|n| n.id == *nid) {
                    resolve_node_tag(target, g.exit_lock)
                } else if g.exit_lock {
                    "block".to_owned()
                } else {
                    "proxy".to_owned()
                }
            }
        };

        if let Some(port) = app_ports.get(index).copied().flatten() {
            app_rules.push(json!({
                "type": "field",
                "inboundTag": [format!("app-route-{port}")],
                "outboundTag": outbound_tag
            }));
        }
        if !g.domains.is_empty() {
            group_rules.push(json!({ "type": "field", "domain": g.domains, "outboundTag": outbound_tag }));
        }
        if !g.ips.is_empty() {
            group_rules.push(json!({ "type": "field", "ip": g.ips, "outboundTag": outbound_tag }));
        }
        if !g.ports.is_empty() {
            let ports = g.ports.iter().filter_map(|rule| routing::parse_port_rule(rule))
                .map(|(first, last)| if first == last { first.to_string() } else { format!("{first}-{last}") })
                .collect::<Vec<_>>().join(",");
            group_rules.push(json!({ "type": "field", "port": ports, "outboundTag": outbound_tag }));
        }
    }

    outbounds.push(json!({ "tag": "direct", "protocol": "freedom" }));
    outbounds.push(json!({ "tag": "block", "protocol": "blackhole" }));

    let mut rules = Vec::new();
    if opts.route_mode == RouteMode::Direct {
        // In Direct mode, exit-locked route groups still enforce their designated proxy/block.
        rules.extend(app_rules);
        rules.extend(group_rules);
        rules.push(json!({
            "type": "field",
            "port": "0-65535",
            "outboundTag": "direct"
        }));
    } else {
        // 1. User custom rules take highest precedence (can override groups, AdBlock, and DevNet).
        if !opts.block_ips.is_empty() {
            rules.push(json!({
                "type": "field",
                "ip": opts.block_ips,
                "outboundTag": "block"
            }));
        }
        if !opts.block_domains.is_empty() {
            rules.push(json!({
                "type": "field",
                "domain": opts.block_domains,
                "outboundTag": "block"
            }));
        }
        if !opts.proxy_ips.is_empty() {
            rules.push(json!({
                "type": "field",
                "ip": opts.proxy_ips,
                "outboundTag": "proxy"
            }));
        }
        if !opts.proxy_domains.is_empty() {
            rules.push(json!({
                "type": "field",
                "domain": opts.proxy_domains,
                "outboundTag": "proxy"
            }));
        }
        if !opts.direct_ips.is_empty() {
            rules.push(json!({
                "type": "field",
                "ip": opts.direct_ips,
                "outboundTag": "direct"
            }));
        }
        if !opts.direct_domains.is_empty() {
            rules.push(json!({
                "type": "field",
                "domain": opts.direct_domains,
                "outboundTag": "direct"
            }));
        }
        // 2. Purpose-based Route Groups (evaluated top-to-bottom).
        rules.extend(app_rules);
        rules.extend(group_rules);

        // 3. Built-in AdBlock and private/LAN/Developer Network bypass (even in Global mode).
        if opts.block_ads {
            rules.push(json!({
                "type": "field",
                "domain": ["geosite:category-ads-all"],
                "outboundTag": "block"
            }));
        }
        if opts.auto_bypass_lan {
            rules.push(json!({
                "type": "field",
                "domain": DEV_NET_DOMAINS,
                "outboundTag": "direct"
            }));
            rules.push(json!({
                "type": "field",
                "ip": DEV_NET_CIDRS,
                "outboundTag": "direct"
            }));
        } else {
            rules.push(json!({
                "type": "field",
                "ip": ["geoip:private"],
                "outboundTag": "direct"
            }));
        }

        if opts.route_mode == RouteMode::BypassCn {
            rules.push(json!({
                "type": "field",
                "domain": ["geosite:cn"],
                "outboundTag": "direct"
            }));
            rules.push(json!({
                "type": "field",
                "ip": ["geoip:cn"],
                "outboundTag": "direct"
            }));
        }
    }

    let sniffing = json!({
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "routeOnly": true
    });
    let domain_strategy = if opts.route_mode == RouteMode::Global {
        "AsIs"
    } else {
        "IPIfNonMatch"
    };
    let parsed_dns = parse_dns_upstream(&opts.dns_server).ok();
    let remote_dns_addr = parsed_dns
        .as_ref()
        .map(DnsUpstream::xray_address)
        .unwrap_or_else(|| opts.dns_server.clone());
    let mut dns_servers: Vec<serde_json::Value> = Vec::new();
    if opts.route_mode == RouteMode::BypassCn {
        let cn_addr = if parsed_dns.as_ref().is_some_and(|d| !matches!(d, DnsUpstream::Plain(_))) {
            "https://223.5.5.5/dns-query"
        } else {
            "223.5.5.5"
        };
        dns_servers.push(json!({ "address": cn_addr, "domains": ["geosite:cn"] }));
        // Deterministically force domestic AliDNS traffic (UDP 53 / DoH 443) onto the
        // `direct` (freedom) outbound so it exits via the physical underlay NIC even if
        // user/group rules or geoip data would otherwise redirect it.
        rules.insert(
            0,
            json!({
                "type": "field",
                "ip": ["223.5.5.5/32"],
                "port": "53,443",
                "outboundTag": "direct"
            }),
        );
    }
    dns_servers.push(json!(remote_dns_addr));
    if parsed_dns.as_ref().is_some_and(DnsUpstream::needs_bootstrap) {
        dns_servers.push(json!("1.1.1.1"));
    }
    let dns = json!({ "servers": dns_servers });

    let mut inbounds = if opts.allow_lan {
        if let Some((user, pass)) = opts.lan_auth.as_ref() {
            vec![
                json!({
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": opts.sidecar_socks_port,
                    "protocol": "socks",
                    "settings": { "auth": "noauth", "udp": true, "ip": "127.0.0.1" },
                    "sniffing": sniffing
                }),
                json!({
                    "tag": "http-in",
                    "listen": "127.0.0.1",
                    "port": opts.sidecar_socks_port.saturating_add(1),
                    "protocol": "http",
                    "settings": { "allowTransparent": false },
                    "sniffing": sniffing
                }),
                json!({
                    "tag": "socks-lan",
                    "listen": "0.0.0.0",
                    "port": opts.sidecar_socks_port.saturating_add(10),
                    "protocol": "socks",
                    "settings": {
                        "auth": "password",
                        "accounts": [{ "user": user, "pass": pass }],
                        "udp": true,
                        "ip": "0.0.0.0"
                    },
                    "sniffing": sniffing
                }),
                json!({
                    "tag": "http-lan",
                    "listen": "0.0.0.0",
                    "port": opts.sidecar_socks_port.saturating_add(11),
                    "protocol": "http",
                    "settings": {
                        "allowTransparent": false,
                        "accounts": [{ "user": user, "pass": pass }]
                    },
                    "sniffing": sniffing
                }),
            ]
        } else {
            vec![
                json!({
                    "tag": "socks-in",
                    "listen": "0.0.0.0",
                    "port": opts.sidecar_socks_port,
                    "protocol": "socks",
                    "settings": { "auth": "noauth", "udp": true, "ip": "127.0.0.1" },
                    "sniffing": sniffing
                }),
                json!({
                    "tag": "http-in",
                    "listen": "0.0.0.0",
                    "port": opts.sidecar_socks_port.saturating_add(1),
                    "protocol": "http",
                    "settings": { "allowTransparent": false },
                    "sniffing": sniffing
                }),
            ]
        }
    } else {
        vec![
            json!({
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": opts.sidecar_socks_port,
                "protocol": "socks",
                "settings": { "auth": "noauth", "udp": true, "ip": "127.0.0.1" },
                "sniffing": sniffing
            }),
            json!({
                "tag": "http-in",
                "listen": "127.0.0.1",
                "port": opts.sidecar_socks_port.saturating_add(1),
                "protocol": "http",
                "settings": { "allowTransparent": false },
                "sniffing": sniffing
            }),
        ]
    };

    inbounds.extend(app_ports.iter().flatten().map(|port| json!({
        "tag": format!("app-route-{port}"),
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "socks",
        "settings": { "auth": "noauth", "udp": true, "ip": "127.0.0.1" },
        "sniffing": sniffing
    })));

    if let Some(dns_port) = opts.dns_proxy_port.filter(|p| *p != 0) {
        inbounds.push(json!({
            "tag": "dns-in",
            "listen": "127.0.0.1",
            "port": dns_port,
            "protocol": "dokodemo-door",
            "settings": { "address": "1.1.1.1", "port": 53, "network": "udp" }
        }));
        outbounds.push(json!({ "tag": "dns-out", "protocol": "dns" }));
        rules.insert(
            0,
            json!({
                "type": "field",
                "inboundTag": ["dns-in"],
                "outboundTag": "dns-out"
            }),
        );
    }

    let log_obj = match opts.xray_access_log.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(path) => json!({ "access": path, "loglevel": "warning" }),
        None => json!({ "loglevel": "warning" }),
    };

    let cfg = json!({
        "log": log_obj,
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": domain_strategy,
            "rules": rules
        }
    });
    Ok((cfg, bypass_ips))
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn escape_toml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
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

fn split_http_headers_and_body(raw: &str) -> (String, Option<SubscriptionTraffic>) {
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
pub fn hidden_command(program: &str) -> std::process::Command {
    #[allow(unused_mut)]
    let mut cmd = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn generates_sidecar_netd_toml_and_xray_json_with_bypass_ip() {
        let node = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=tls&sni=edge.example.com#JP",
        )
        .unwrap();
        let rendered = render_node_configs(&node, &RenderOptions::default()).unwrap();
        assert!(rendered.netd_toml.contains("upstream = \"127.0.0.1:10808\""));
        assert!(rendered.netd_toml.contains("extra_bypass_ips = [\"203.0.113.10\"]"));
        let xray: serde_json::Value = serde_json::from_str(rendered.xray_json.as_deref().unwrap()).unwrap();
        assert_eq!(xray["outbounds"][0]["protocol"], "vless");
        assert_eq!(xray["inbounds"][0]["settings"]["udp"], true);
    }

    #[test]
    fn profile_edit_preserves_concurrent_changes_and_rejects_stale_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let previous = ProfileStore::load(&path).unwrap();
        let mut stale = previous.clone();
        stale.routing.routing_mode = "direct".to_owned();

        ProfileStore::edit(&path, |store| {
            store.import_text("socks5://198.51.100.1:1080#New")?;
            Ok(())
        }).unwrap();
        assert_eq!(
            stale.save_if_unchanged(&path, &previous).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let (latest, ()) = ProfileStore::edit(&path, |store| {
            store.routing.routing_mode = "direct".to_owned();
            Ok(())
        }).unwrap();
        assert_eq!(latest.nodes.len(), 1);
        assert_eq!(latest.routing.routing_mode, "direct");
    }

    #[test]
    fn profile_store_persists_and_deduplicates_nodes() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let mut store = ProfileStore::load(&path).unwrap();
        assert_eq!(store.import_text("socks5://198.51.100.1:1080#One").unwrap(), 1);
        assert_eq!(store.import_text("socks5://198.51.100.1:1080#OneUpdated").unwrap(), 0);
        store.save(&path).unwrap();

        let reloaded = ProfileStore::load(&path).unwrap();
        assert_eq!(reloaded.nodes.len(), 1);
        assert_eq!(reloaded.nodes[0].name, "OneUpdated");
    }

    #[test]
    fn bypass_cn_mode_emits_xray_geosite_and_geoip_direct_rules() {
        let node = parse_node_uri("trojan://secret@203.0.113.11:443#SG").unwrap();
        let opts = RenderOptions {
            route_mode: RouteMode::BypassCn,
            direct_domains: vec!["domain:example.local".to_owned()],
            ..RenderOptions::default()
        };
        let rendered = render_node_configs(&node, &opts).unwrap();
        let xray: serde_json::Value = serde_json::from_str(rendered.xray_json.as_deref().unwrap()).unwrap();
        let rules = xray["routing"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["domain"] == json!(["geosite:cn"])));
        assert!(rules.iter().any(|r| r["ip"] == json!(["geoip:cn"])));
        assert!(rules.iter().any(|r| r["domain"] == json!(["domain:example.local"])));
    }

    #[test]
    fn manages_saved_subscriptions_with_dedup_and_validation() {
        let mut store = ProfileStore::default();
        assert!(store.upsert_subscription("bad", "ftp://example.com").is_err());
        let s1 = store.upsert_subscription("Main", "https://example.com/sub").unwrap();
        let s2 = store.upsert_subscription("Main Renamed", "https://example.com/sub").unwrap();
        assert_eq!(s1.id, s2.id);
        assert_eq!(store.subscriptions.len(), 1);
        assert_eq!(store.subscriptions[0].name, "Main Renamed");
        assert!(store.remove_subscription(&s1.id));
        assert!(store.subscriptions.is_empty());
    }

    #[test]
    fn renders_vless_reality_and_vmess_ws_tls_xray_configs() {
        let reality = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.40:443?flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=TESTPBK&sid=99aa#R1",
        )
        .unwrap();
        let out1 = render_node_configs(&reality, &RenderOptions::default()).unwrap();
        let xray = out1.xray_json.unwrap();
        assert!(xray.contains("\"realitySettings\""));
        assert!(xray.contains("\"publicKey\": \"TESTPBK\""));
        assert!(xray.contains("\"shortId\": \"99aa\""));

        let vmess = parse_node_uri(
            "vmess://eyJ2IjoiMiIsInBzIjoiVjEiLCJhZGQiOiIyMDMuMC4xMTMuNDEiLCJwb3J0Ijo0NDMsImlkIjoiYWFhYWFhYWEtYmJiYi1jY2NjLWRkZGQtZWVlZWVlZWVlZWVlIiwiYWlkIjowLCJzY3kiOiJhdXRvIiwibmV0Ijoid3MiLCJob3N0IjoiY2RuLmV4YW1wbGUuY29tIiwicGF0aCI6Ii93cyIsInRscyI6InRscyJ9",
        )
        .unwrap();
        let out2 = render_node_configs(&vmess, &RenderOptions::default()).unwrap();
        let xray2 = out2.xray_json.unwrap();
        assert!(xray2.contains("\"protocol\": \"vmess\""));
        assert!(xray2.contains("\"wsSettings\""));
        assert!(xray2.contains("\"/ws\""));
        assert!(xray2.contains("\"Host\": \"cdn.example.com\""));
    }

    #[test]
    fn parses_subscription_userinfo_headers_and_cloudflare_trace() {
        let raw = "HTTP/1.1 200 OK\r\nSubscription-Userinfo: upload=1048576; download=2097152; total=10737418240; expire=1800000000\r\n\r\nsocks5://198.51.100.5:1080#NodeA";
        let (body, traffic) = split_http_headers_and_body(raw);
        assert_eq!(body, "socks5://198.51.100.5:1080#NodeA");
        let t = traffic.unwrap();
        assert_eq!(t.upload, 1_048_576);
        assert_eq!(t.download, 2_097_152);
        assert_eq!(t.total, 10_737_418_240);
        assert_eq!(t.expire, Some(1_800_000_000));

        let trace = "fl=123\nip=203.0.113.88\nloc=HK\nNETD_TIME=0.142\n";
        let (ip, loc, ms) = parse_cloudflare_trace(trace);
        assert_eq!(ip.as_deref(), Some("203.0.113.88"));
        assert_eq!(loc.as_deref(), Some("HK"));
        assert_eq!(ms, Some(142));

        let (bytes, secs) = parse_curl_speed_output("10485760 0.800000").unwrap();
        assert_eq!(bytes, 10_485_760);
        assert!((secs - 0.8).abs() < 1e-6);

        let mut store = ProfileStore::default();
        assert!(store.toggle_pin("node-1"));
        assert_eq!(store.pinned_ids, vec!["node-1"]);
        assert!(!store.toggle_pin("node-1"));
        assert!(store.pinned_ids.is_empty());

        let hu = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.45:443?type=httpupgrade&security=tls&path=%2Fhu&host=edge.example.com#HU",
        )
        .unwrap();
        let rendered = render_node_configs(&hu, &RenderOptions::default()).unwrap();
        let xray = rendered.xray_json.unwrap();
        assert!(xray.contains("\"httpupgradeSettings\""));
        assert!(xray.contains("\"/hu\""));

        let wd = WebDavConfig {
            url: "https://dav.example.com/dav/netd/".to_owned(),
            username: "u".to_owned(),
            password: "p".to_owned(),
        };
        assert_eq!(wd.remote_backup_url().unwrap(), "https://dav.example.com/dav/netd/netd-profiles-backup.json");
    }

    #[test]
    fn renders_vless_xhttp_splithttp_transport() {
        let node = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@xhttp.example.com:443?type=xhttp&security=tls&sni=xhttp.example.com&path=%2Fxh&host=cdn.example.com#XHTTP-HK",
        )
        .unwrap();
        let rendered = render_node_configs(&node, &RenderOptions::default()).unwrap();
        let j: serde_json::Value = serde_json::from_str(rendered.xray_json.as_deref().unwrap()).unwrap();
        let stream = &j["outbounds"][0]["streamSettings"];
        assert_eq!(stream["network"], "xhttp");
        assert_eq!(stream["xhttpSettings"]["path"], "/xh");
        assert_eq!(stream["xhttpSettings"]["host"], "cdn.example.com");
    }

    #[test]
    fn parses_http_wireguard_cdn_duplicates_and_reports_skipped() {
        let yaml = r#"
proxies:
  - { name: "CDN-HK", type: vless, server: cdn.example.com, port: 443, uuid: "11111111-1111-1111-1111-111111111111", tls: true }
  - { name: "CDN-JP", type: vless, server: cdn.example.com, port: 443, uuid: "22222222-2222-2222-2222-222222222222", tls: true }
  - { name: "WG-01", type: wireguard, server: 198.51.100.8, port: 51820, private-key: "priv", public-key: "pub", ip: "10.0.0.2/32" }
  - { name: "HTTP-01", type: http, server: 198.51.100.9, port: 8080, username: "u", password: "p" }
  - { name: "HY2-01", type: hysteria2, server: 198.51.100.10, port: 443, password: "pw" }
  - { name: "Unknown-Skip", type: snell, server: 198.51.100.11, port: 443 }
"#;
        let (nodes, skipped) = parse_subscription_with_report(yaml).unwrap();
        assert_eq!(nodes.len(), 5);
        assert_ne!(nodes[0].id, nodes[1].id);
        assert_eq!(skipped, vec!["snell"]);

        let wg_cfg = render_node_configs(&nodes[2], &RenderOptions::default()).unwrap();
        assert!(wg_cfg.xray_json.unwrap().contains("\"wireguard\""));

        let mut store = ProfileStore::default();
        let sub = store.upsert_subscription("Old", "https://a.example.com/sub").unwrap();
        let updated = store.update_subscription(&sub.id, "主力机场", "https://b.example.com/sub").unwrap();
        assert_eq!(updated.name, "主力机场");
        assert_eq!(updated.url, "https://b.example.com/sub");
    }

    #[test]
    fn renders_adblock_and_ip_cidr_rules_and_share_uri() {
        let node = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@hk.example.com:443?type=ws&security=tls&sni=hk.example.com&path=%2Fws#HK-01",
        )
        .unwrap();
        let uri = node.to_share_uri().unwrap();
        assert!(uri.starts_with("vless://11111111-2222-3333-4444-555555555555@hk.example.com:443?"));
        assert!(uri.contains("#HK-01"));

        let mut opts = RenderOptions::default();
        opts.block_ads = true;
        opts.direct_ips = vec!["198.51.100.0/24".to_owned()];
        opts.proxy_ips = vec!["203.0.113.0/24".to_owned()];
        let rendered = render_node_configs(&node, &opts).unwrap();
        let j: serde_json::Value = serde_json::from_str(rendered.xray_json.as_deref().unwrap()).unwrap();
        let rules = j["routing"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["outboundTag"] == "block"));
        assert!(rules.iter().any(|r| r["outboundTag"] == "direct" && r["ip"][0] == "198.51.100.0/24"));
        assert!(rules.iter().any(|r| r["outboundTag"] == "proxy" && r["ip"][0] == "203.0.113.0/24"));
    }

    #[test]
    fn renders_custom_block_domains_to_blackhole() {
        let node = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?type=tcp&security=tls#HK",
        )
        .unwrap();
        let mut opts = RenderOptions::default();
        opts.block_domains = vec!["domain:tracker.example.com".to_owned()];
        let rendered = render_node_configs(&node, &opts).unwrap();
        let x = rendered.xray_json.unwrap();
        assert!(x.contains("domain:tracker.example.com"));
        assert!(x.contains("\"outboundTag\": \"block\""));
    }

    #[test]
    fn renders_hysteria2_and_wfp_bypass_apps_and_cidrs() {
        let hy = parse_node_uri("hy2://secret123@hy.example.com:8443?sni=hy.example.com&obfs=salamander&obfs-password=obfspw&insecure=1#HK-HY2").unwrap();
        let mut opts = RenderOptions::default();
        opts.bypass_apps = vec![r"C:\Program Files\WeChat\WeChat.exe".to_owned()];
        opts.bypass_cidrs = vec!["10.20.0.0/16".to_owned()];
        let rendered = render_node_configs(&hy, &opts).unwrap();
        assert!(rendered.netd_toml.contains("hysteria.manifest.json"));
        let app_pos = rendered.netd_toml.find("dns_bypass_apps").unwrap();
        let cidr_pos = rendered.netd_toml.find("bypass_cidrs").unwrap();
        let sidecar_pos = rendered.netd_toml.find("[sidecar]").unwrap();
        assert!(app_pos < sidecar_pos, "dns_bypass_apps must be before [sidecar]");
        assert!(cidr_pos < sidecar_pos, "bypass_cidrs must be before [sidecar]");
        let j: serde_json::Value = serde_json::from_str(rendered.xray_json.as_deref().unwrap()).unwrap();
        assert_eq!(j["auth"], "secret123");
        assert_eq!(j["obfs"]["type"], "salamander");
        assert!(hy.to_share_uri().unwrap().starts_with("hysteria2://secret123@"));

        // Direct mode emits catch-all direct rule
        let vless = parse_node_uri("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#V").unwrap();
        let dir_opts = RenderOptions { route_mode: RouteMode::Direct, ..RenderOptions::default() };
        let dir_out = render_node_configs(&vless, &dir_opts).unwrap();
        let xj: serde_json::Value = serde_json::from_str(dir_out.xray_json.as_deref().unwrap()).unwrap();
        assert_eq!(xj["routing"]["rules"][0]["outboundTag"], "direct");
        assert_eq!(xj["routing"]["rules"][0]["port"], "0-65535");
    }

    #[test]
    fn parses_singbox_sip008_wireguard_conf_and_surge_formats() {
        // 1. Sing-box JSON
        let sb = r#"{"outbounds":[
            {"type":"vless","tag":"SB-HK","server":"hk.sb.example","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":{"enabled":true,"server_name":"hk.sb.example"},"transport":{"type":"ws","path":"/ws"}},
            {"type":"hysteria2","tag":"SB-HY2","server":"jp.sb.example","server_port":8443,"password":"pw","tls":{"server_name":"jp.sb.example"}},
            {"type":"direct","tag":"direct"}
        ]}"#;
        let (sb_nodes, _) = parse_subscription_with_report(sb).unwrap();
        assert_eq!(sb_nodes.len(), 2);
        assert_eq!(sb_nodes[0].name, "SB-HK");
        assert_eq!(sb_nodes[1].name, "SB-HY2");

        // 2. SIP008 Shadowsocks JSON
        let sip = r#"{"version":1,"servers":[{"remarks":"SIP-SG","server":"sg.sip.example","server_port":8388,"password":"secret","method":"aes-256-gcm"}]}"#;
        let (sip_nodes, _) = parse_subscription_with_report(sip).unwrap();
        assert_eq!(sip_nodes.len(), 1);
        assert_eq!(sip_nodes[0].name, "SIP-SG");

        // 3. WireGuard .conf
        let wg_conf = "[Interface]
PrivateKey = privkey123
Address = 10.0.0.2/32
MTU = 1380

[Peer]
PublicKey = pubkey456
Endpoint = wg.example.com:51820
";
        let (wg_nodes, _) = parse_subscription_with_report(wg_conf).unwrap();
        assert_eq!(wg_nodes.len(), 1);
        assert_eq!(wg_nodes[0].host, "wg.example.com");
        assert_eq!(wg_nodes[0].port, 51820);

        // 4. Surge [Proxy]
        let surge = "[Proxy]
Surge-HK = trojan, hk.surge.example, 443, password=tpass, sni=hk.surge.example
Surge-SS = ss, jp.surge.example, 8388, encrypt-method=chacha20-ietf-poly1305, password=spass
";
        let (surge_nodes, _) = parse_subscription_with_report(surge).unwrap();
        assert_eq!(surge_nodes.len(), 2);
        assert_eq!(surge_nodes[0].name, "Surge-HK");
        assert_eq!(surge_nodes[1].name, "Surge-SS");

        // 5. wireguard:// URI
        let wg_uri = parse_node_uri("wireguard://priv123@wg2.example.com:51820?publickey=pub456&address=172.16.0.2/32&mtu=1280#WG-JP").unwrap();
        assert_eq!(wg_uri.name, "WG-JP");
        assert_eq!(wg_uri.port, 51820);
    }

    #[test]
    fn rejects_toml_injection_and_escapes_control_chars() {
        let mut node = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?type=tcp&security=tls#HK",
        )
        .unwrap();
        let mut bad_dns = RenderOptions::default();
        bad_dns.dns_server = "1.1.1.1\"\n[sidecar]\nmanifest=\"evil\"".to_owned();
        assert_eq!(
            render_node_configs(&node, &bad_dns).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );

        node.host = "evil.com\"\n[sidecar]".to_owned();
        assert_eq!(
            render_node_configs(&node, &RenderOptions::default())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );

        assert_eq!(escape_toml("a\nb\rc\t\"\\"), "a\\nb\\rc\\t\\\"\\\\");

        let hy_ipv6 = NodeProfile {
            id: "hy-v6".to_owned(),
            name: "HY-V6".to_owned(),
            host: "2001:db8::1".to_owned(),
            port: 443,
            source_id: None,
            dialer_proxy_id: None,
            kind: NodeKind::Hysteria2 {
                password: "pw".to_owned(),
                sni: Some("hy.example.com".to_owned()),
                obfs: None,
                obfs_password: None,
                mport: None,
                up_mbps: None,
                down_mbps: None,
                pin_sha256: None,
                allow_insecure: false,
            },
        };
        let rendered = render_node_configs(&hy_ipv6, &RenderOptions::default()).unwrap();
        let hy_json = rendered.xray_json.unwrap();
        assert!(hy_json.contains("\"2001:db8::1\""));
        assert!(rendered.netd_toml.contains("extra_bypass_ips = [\"2001:db8::1\"]"));
    }

    #[test]
    fn renders_block_ips_to_blackhole() {
        let node = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?type=tcp&security=tls#HK",
        )
        .unwrap();
        let mut opts = RenderOptions::default();
        opts.block_ips = vec!["1.2.3.4/32".to_owned()];
        let rendered = render_node_configs(&node, &opts).unwrap();
        let x = rendered.xray_json.unwrap();
        assert!(x.contains("1.2.3.4/32") && x.contains("\"outboundTag\": \"block\""));
    }

    #[test]
    fn enables_sniffing_split_dns_and_custom_rule_precedence() {
        let node = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?type=tcp&security=tls#HK",
        )
        .unwrap();
        let mut opts = RenderOptions::default();
        opts.route_mode = RouteMode::BypassCn;
        opts.block_ads = true;
        opts.proxy_domains = vec!["domain:allow.example.com".to_owned()];
        let rendered = render_node_configs(&node, &opts).unwrap();
        let v: serde_json::Value = serde_json::from_str(&rendered.xray_json.unwrap()).unwrap();
        assert_eq!(v["inbounds"][0]["sniffing"]["enabled"], true);
        assert_eq!(v["dns"]["servers"][0]["address"], "223.5.5.5");
        let rules = v["routing"]["rules"].as_array().unwrap();
        let proxy_pos = rules
            .iter()
            .position(|r| r["outboundTag"] == "proxy")
            .unwrap();
        let ads_pos = rules
            .iter()
            .position(|r| r["domain"] == json!(["geosite:category-ads-all"]))
            .unwrap();
        assert!(proxy_pos < ads_pos, "user proxy_domains must precede block_ads");

        opts.route_mode = RouteMode::Global;
        let global_v: serde_json::Value =
            serde_json::from_str(&render_node_configs(&node, &opts).unwrap().xray_json.unwrap())
                .unwrap();
        assert_eq!(global_v["routing"]["domainStrategy"], "AsIs");
    }

    #[test]
    fn renders_app_and_port_routes_for_both_cores_and_local_mode() {
        let xray = parse_node_uri("socks5://192.0.2.2:1080#Primary").unwrap();
        let singbox = parse_node_uri("anytls://password@192.0.2.2:443#Primary").unwrap();
        let mut app_group = default_route_groups().remove(0);
        app_group.name = "Dev".to_owned();
        app_group.domains.clear();
        app_group.apps = vec!["git.exe".to_owned(), r"C:\Tools\npm.exe".to_owned()];
        app_group.action = GroupAction::Direct;
        let mut port_group = app_group.clone();
        port_group.id = "ports".to_owned();
        port_group.apps.clear();
        port_group.ports = vec!["8443".to_owned(), "9000-9100".to_owned()];
        port_group.action = GroupAction::Block;
        port_group.exit_lock = true;
        let mut opts = RenderOptions {
            route_groups: vec![app_group, port_group],
            ..RenderOptions::default()
        };

        let generated = render_node_configs_with_nodes(&xray, std::slice::from_ref(&xray), &opts).unwrap();
        assert_eq!(generated.engine, EngineKind::Xray);
        assert!(generated.netd_toml.contains("[[app_routes]]\nport = 11000"));
        assert!(generated.netd_toml.contains(r#""C:\\Tools\\npm.exe""#));
        let cfg: serde_json::Value = serde_json::from_str(generated.xray_json.as_deref().unwrap()).unwrap();
        assert!(cfg["inbounds"].as_array().unwrap().iter().any(|inbound|
            inbound["tag"] == "app-route-11000" && inbound["listen"] == "127.0.0.1" && inbound["settings"]["udp"] == true
        ));
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let app = rules.iter().position(|r| r["inboundTag"] == json!(["app-route-11000"]) && r["outboundTag"] == "direct").unwrap();
        let port = rules.iter().position(|r| r["port"] == "8443,9000-9100" && r["outboundTag"] == "block").unwrap();
        assert!(app < port);

        let generated = render_node_configs_with_nodes(&singbox, std::slice::from_ref(&singbox), &opts).unwrap();
        assert_eq!(generated.engine, EngineKind::SingBox);
        let cfg: serde_json::Value = serde_json::from_str(generated.xray_json.as_deref().unwrap()).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["inbound"] == json!(["app-route-11000"]) && r["outbound"] == "direct"));
        assert!(rules.iter().any(|r| r["port"] == json!([8443]) && r["action"] == "reject"));
        assert!(rules.iter().any(|r| r["port_range"] == json!(["9000:9100"]) && r["action"] == "reject"));

        opts.enable_app_routes = false;
        let generated = render_node_configs_with_nodes(&xray, std::slice::from_ref(&xray), &opts).unwrap();
        assert!(!generated.netd_toml.contains("app_routes"));
        let config = generated.xray_json.unwrap();
        assert!(!config.contains("app-route-"));
        assert!(config.contains("8443,9000-9100"));

        opts.enable_app_routes = true;
        opts.route_mode = RouteMode::Direct;
        let generated = render_node_configs_with_nodes(&xray, std::slice::from_ref(&xray), &opts).unwrap();
        assert!(!generated.netd_toml.contains("app_routes"));
        assert!(generated.xray_json.unwrap().contains("8443,9000-9100"));
    }

    #[test]
    fn renders_multi_outbound_route_groups_bypass_ips_and_exit_lock() {
        let main_node = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=tls#HK-Main",
        )
        .unwrap();
        let ai_node = parse_node_uri(
            "trojan://ai-pass@203.0.113.20:443?sni=us.example.com#US-AI",
        )
        .unwrap();
        let all_nodes = vec![main_node.clone(), ai_node.clone()];

        let mut opts = RenderOptions::default();
        opts.route_mode = RouteMode::BypassCn;
        opts.route_groups = vec![
            RouteGroup {
                id: "ai".to_owned(),
                name: "AI 服务".to_owned(),
                enabled: true,
                domains: vec!["domain:openai.com".to_owned()],
                ips: vec![],
                apps: Vec::new(),
                ports: Vec::new(),
                action: GroupAction::Node(ai_node.id.clone()),
                exit_lock: true,
            },
            RouteGroup {
                id: "broken-lock".to_owned(),
                name: "Locked Missing".to_owned(),
                enabled: true,
                domains: vec!["domain:locked.example.com".to_owned()],
                ips: vec![],
                apps: Vec::new(),
                ports: Vec::new(),
                action: GroupAction::Node("missing-node-id".to_owned()),
                exit_lock: true,
            },
        ];

        let rendered = render_node_configs_with_nodes(&main_node, &all_nodes, &opts).unwrap();
        assert!(rendered.netd_toml.contains("\"203.0.113.10\""));
        assert!(rendered.netd_toml.contains("\"203.0.113.20\""));

        let v: serde_json::Value = serde_json::from_str(&rendered.xray_json.unwrap()).unwrap();
        let outbounds = v["outbounds"].as_array().unwrap();
        let expected_tag = format!("node-{}", sanitize_outbound_tag(&ai_node.id));
        assert!(outbounds.iter().any(|o| o["tag"] == expected_tag && o["protocol"] == "trojan"));

        let rules = v["routing"]["rules"].as_array().unwrap();
        assert!(rules
            .iter()
            .any(|r| r["domain"] == json!(["domain:openai.com"]) && r["outboundTag"] == expected_tag));
        assert!(rules
            .iter()
            .any(|r| r["domain"] == json!(["domain:locked.example.com"]) && r["outboundTag"] == "block"));

        // Direct mode still preserves exit-locked groups ahead of catch-all direct.
        opts.route_mode = RouteMode::Direct;
        let direct_rendered = render_node_configs_with_nodes(&main_node, &all_nodes, &opts).unwrap();
        let dv: serde_json::Value =
            serde_json::from_str(&direct_rendered.xray_json.unwrap()).unwrap();
        let drules = dv["routing"]["rules"].as_array().unwrap();
        assert_eq!(drules[0]["outboundTag"], expected_tag);
        assert_eq!(drules[1]["outboundTag"], "block");
        assert_eq!(drules[2]["outboundTag"], "direct");
    }

    #[test]
    fn tun_socks5_uses_xray_when_domain_policy_is_required() {
        let node = parse_node_uri("socks5://192.0.2.2:1080#Primary").unwrap();
        let opts = RenderOptions::default();
        assert_eq!(render_node_configs(&node, &opts).unwrap().engine, EngineKind::DirectSocks5);

        let opts = RenderOptions {
            block_domains: vec!["domain:blocked.example".to_owned()],
            ..opts
        };
        let rendered = render_node_configs(&node, &opts).unwrap();
        assert_eq!(rendered.engine, EngineKind::Xray);
        let config: serde_json::Value = serde_json::from_str(&rendered.xray_json.unwrap()).unwrap();
        assert!(config["routing"]["rules"].as_array().unwrap().iter().any(|rule| {
            rule["outboundTag"] == "block" && rule["domain"] == json!(["domain:blocked.example"])
        }));
    }

    #[test]
    fn emits_devnet_rules_in_global_mode_auto_fastest_and_hy2_acl() {
        let slow = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=tls#Slow",
        )
        .unwrap();
        let fast = parse_node_uri(
            "trojan://pass@203.0.113.30:443?sni=fast.example.com#Fast",
        )
        .unwrap();
        let mut opts = RenderOptions::default();
        opts.route_mode = RouteMode::Global;
        opts.auto_bypass_lan = true;
        opts.node_latencies.insert(slow.id.clone(), 180);
        opts.node_latencies.insert(fast.id.clone(), 28);
        opts.route_groups = vec![RouteGroup {
            id: "dev".to_owned(),
            name: "Dev".to_owned(),
            enabled: true,
            domains: vec!["domain:github.com".to_owned()],
            ips: vec![],
            apps: Vec::new(),
            ports: Vec::new(),
            action: GroupAction::AutoFastest,
            exit_lock: false,
        }];
        let rendered = render_node_configs_with_nodes(&slow, &[slow.clone(), fast.clone()], &opts).unwrap();
        let v: serde_json::Value = serde_json::from_str(&rendered.xray_json.unwrap()).unwrap();
        let rules = v["routing"]["rules"].as_array().unwrap();
        let fast_tag = format!("node-{}", sanitize_outbound_tag(&fast.id));
        assert!(rules
            .iter()
            .any(|r| r["domain"] == json!(["domain:github.com"]) && r["outboundTag"] == fast_tag));
        assert!(rules
            .iter()
            .any(|r| r["domain"] == json!(DEV_NET_DOMAINS) && r["outboundTag"] == "direct"));
        assert!(rules
            .iter()
            .any(|r| r["ip"] == json!(DEV_NET_CIDRS) && r["outboundTag"] == "direct"));

        // Hysteria2 with valid TLS runs natively in Xray-core v26.11.9 with full geosite/geoip/block/direct routing
        let hy = parse_node_uri("hy2://pw@203.0.113.50:443/?sni=hy.example.com#HY").unwrap();
        let mut hy_opts = RenderOptions::default();
        hy_opts.route_mode = RouteMode::BypassCn;
        hy_opts.block_domains = vec!["domain:ads.example.com".to_owned()];
        hy_opts.direct_domains = vec!["full:intra.corp".to_owned()];
        let hy_rendered = render_node_configs_with_nodes(&hy, &[hy.clone()], &hy_opts).unwrap();
        assert_eq!(hy_rendered.engine, EngineKind::Xray);
        let hv: serde_json::Value = serde_json::from_str(&hy_rendered.xray_json.unwrap()).unwrap();
        let hy_rules = hv["routing"]["rules"].as_array().unwrap();
        assert!(hy_rules.iter().any(|r| r["domain"] == json!(["domain:ads.example.com"]) && r["outboundTag"] == "block"));
        assert!(hy_rules.iter().any(|r| r["domain"] == json!(["full:intra.corp"]) && r["outboundTag"] == "direct"));
        assert!(hy_rules.iter().any(|r| r["domain"] == json!(["geosite:cn"]) && r["outboundTag"] == "direct"));
        assert!(hy_rules.iter().any(|r| r["ip"] == json!(["geoip:cn"]) && r["outboundTag"] == "direct"));
    }

    #[test]
    fn renders_dual_engine_chained_proxy_vless_encryption_and_hy2_advanced() {
        // 1. Xray chained proxy (dialerProxy) + VLESS Encryption + ALPN + XHTTP mode
        let relay = parse_node_uri(
            "trojan://relay-pw@198.51.100.20:443?sni=relay.example.com&alpn=h2,http/1.1#Relay",
        )
        .unwrap();
        let mut exit = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.80:443?encryption=mlkem768.native.0rtt.KEY&type=xhttp&mode=packet-up&security=tls&sni=exit.example.com&alpn=h2#Exit",
        )
        .unwrap();
        exit.dialer_proxy_id = Some(relay.id.clone());

        let xray_out = render_node_configs_with_nodes(
            &exit,
            &[relay.clone(), exit.clone()],
            &RenderOptions::default(),
        )
        .unwrap();
        assert_eq!(xray_out.engine, EngineKind::Xray);
        assert!(xray_out.netd_toml.contains("198.51.100.20"));
        assert!(xray_out.netd_toml.contains("203.0.113.80"));
        let xj: serde_json::Value = serde_json::from_str(&xray_out.xray_json.unwrap()).unwrap();
        assert_eq!(xj["outbounds"][0]["tag"], "proxy");
        assert_eq!(
            xj["outbounds"][0]["settings"]["vnext"][0]["users"][0]["encryption"],
            "mlkem768.native.0rtt.KEY"
        );
        assert_eq!(
            xj["outbounds"][0]["streamSettings"]["xhttpSettings"]["mode"],
            "packet-up"
        );
        assert_eq!(
            xj["outbounds"][0]["streamSettings"]["tlsSettings"]["alpn"],
            json!(["h2"])
        );
        assert!(xj["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"]
            .as_str()
            .unwrap()
            .starts_with("relay-"));

        // 2a. Hysteria2 with valid TLS or pinSHA256 runs natively in Xray-core v26.11.9 with full geosite/geoip routing
        let hy2 = parse_node_uri(
            "hy2://pw@203.0.113.81:443?mport=20000-30000&upmbps=100&downmbps=500&pinSHA256=DEADBEEF#HyAdv",
        )
        .unwrap();
        let hy_out = render_node_configs(&hy2, &RenderOptions::default()).unwrap();
        assert_eq!(hy_out.engine, EngineKind::Xray);
        let hj: serde_json::Value = serde_json::from_str(&hy_out.xray_json.unwrap()).unwrap();
        assert_eq!(hj["outbounds"][0]["protocol"], "hysteria");
        assert_eq!(hj["outbounds"][0]["streamSettings"]["network"], "hysteria");
        assert_eq!(hj["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"], "DEADBEEF");
        assert_eq!(hj["outbounds"][0]["streamSettings"]["finalmask"]["quicParams"]["brutalUp"], "100 mbps");
        assert_eq!(hj["outbounds"][0]["streamSettings"]["finalmask"]["quicParams"]["brutalDown"], "500 mbps");
        assert!(hj["outbounds"][0]["streamSettings"]["finalmask"]["udp"].as_array().unwrap().iter().any(|u| u["type"] == "udphop"));

        // 2b. Unpinned insecure=1 Hysteria2 falls back to built-in MIT hysteria.exe
        let hy2_insec = parse_node_uri("hy2://pw@203.0.113.81:443?insecure=1&upmbps=50#HyInsec").unwrap();
        let hy_insec_out = render_node_configs(&hy2_insec, &RenderOptions::default()).unwrap();
        assert_eq!(hy_insec_out.engine, EngineKind::Hysteria2);
        let hij: serde_json::Value = serde_json::from_str(&hy_insec_out.xray_json.unwrap()).unwrap();
        assert_eq!(hij["tls"]["insecure"], true);
        assert_eq!(hij["bandwidth"]["up"], "50 mbps");

        // 3. AnyTLS automatically switches to optional sing-box engine + manifest
        let anytls = parse_node_uri("anytls://pw@203.0.113.82:443?sni=any.example.com#Any").unwrap();
        let sb_out = render_node_configs(&anytls, &RenderOptions::default()).unwrap();
        assert_eq!(sb_out.engine, EngineKind::SingBox);
        assert!(sb_out.netd_toml.contains("sidecars/sing-box.manifest.json"));
        let sbj: serde_json::Value = serde_json::from_str(&sb_out.xray_json.unwrap()).unwrap();
        assert_eq!(sbj["outbounds"][0]["type"], "anytls");

        // 4. Share URI round-trip for AnyTLS, TUIC, and Hy2 advanced
        assert!(anytls.to_share_uri().unwrap().starts_with("anytls://pw@"));
        let tuic = parse_node_uri("tuic://11111111-2222-3333-4444-555555555555:pw@203.0.113.83:8443?congestion_control=bbr#T1").unwrap();
        let tuic_uri = tuic.to_share_uri().unwrap();
        assert!(tuic_uri.starts_with("tuic://11111111-2222-3333-4444-555555555555:pw@"));
        assert!(parse_node_uri(&tuic_uri).is_ok());
    }

    #[test]
    fn renders_encrypted_dns_fakeip_dns_proxy_and_observability_for_xray_and_singbox() {
        let vless = parse_node_uri("vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?security=tls#V1").unwrap();
        let opts = RenderOptions {
            dns_server: "https://dns.google/dns-query".to_owned(),
            route_mode: RouteMode::BypassCn,
            fake_ip: true,
            fake_ip_excludes: vec!["corp.internal".to_owned()],
            dns_proxy_port: Some(10553),
            xray_access_log: Some("C:\\tmp\\xray.access.log".to_owned()),
            ..RenderOptions::default()
        };
        let xray_out = render_node_configs(&vless, &opts).unwrap();
        assert!(xray_out.netd_toml.contains("dns_server = \"1.1.1.1\""));
        assert!(xray_out.netd_toml.contains("fake_ip = true"));
        assert!(xray_out.netd_toml.contains("edge.example.com"));
        assert!(xray_out.netd_toml.contains("corp.internal"));
        assert!(xray_out.netd_toml.contains("dns_proxy = \"127.0.0.1:10553\""));
        let xj: serde_json::Value = serde_json::from_str(&xray_out.xray_json.unwrap()).unwrap();
        assert_eq!(xj["log"]["access"], "C:\\tmp\\xray.access.log");
        assert_eq!(xj["dns"]["servers"][0]["address"], "https://223.5.5.5/dns-query");
        assert_eq!(xj["dns"]["servers"][1], "https://dns.google/dns-query");
        assert_eq!(xj["dns"]["servers"][2], "1.1.1.1");
        assert!(xj["inbounds"].as_array().unwrap().iter().any(|i| i["tag"] == "dns-in" && i["port"] == 10553));
        assert_eq!(xj["routing"]["rules"][0]["outboundTag"], "dns-out");
        assert_eq!(xj["routing"]["rules"][1]["ip"], json!(["223.5.5.5/32"]));
        assert_eq!(xj["routing"]["rules"][1]["port"], "53,443");
        assert_eq!(xj["routing"]["rules"][1]["outboundTag"], "direct");

        let anytls = parse_node_uri("anytls://pw@203.0.113.82:443?sni=any.example.com#Any").unwrap();
        let sb_opts = RenderOptions {
            dns_server: "quic://dns.adguard-dns.com".to_owned(),
            route_mode: RouteMode::BypassCn,
            dns_proxy_port: Some(10553),
            singbox_clash_api: Some("127.0.0.1:19090".to_owned()),
            ..RenderOptions::default()
        };
        let sb_out = render_node_configs(&anytls, &sb_opts).unwrap();
        let sbj: serde_json::Value = serde_json::from_str(&sb_out.xray_json.unwrap()).unwrap();
        assert_eq!(sbj["dns"]["servers"][0]["type"], "quic");
        assert_eq!(sbj["dns"]["servers"][0]["server"], "dns.adguard-dns.com");
        assert_eq!(sbj["dns"]["servers"][0]["domain_resolver"], "dns-direct");
        assert_eq!(sbj["route"]["rules"][0]["action"], "hijack-dns");
        assert_eq!(sbj["experimental"]["clash_api"]["external_controller"], "127.0.0.1:19090");
    }

    #[test]
    fn extracts_clash_proxy_groups_into_netd_route_groups() {
        let yaml = "\
proxies:
  - {name: US-01, type: ss, server: us.example.com, port: 443, cipher: aes-256-gcm, password: pw}
  - {name: JP-01, type: ss, server: jp.example.com, port: 443, cipher: aes-256-gcm, password: pw}
proxy-groups:
  - name: AutoFast
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    proxies:
      - US-01
      - JP-01
  - name: OpenAI
    type: select
    proxies:
      - US-01
      - AutoFast
  - {name: Media, type: fallback, proxies: [JP-01, US-01]}
rules:
  - DOMAIN-SUFFIX,openai.com,OpenAI
  - DOMAIN-SUFFIX,netflix.com,Media
  - IP-CIDR,198.51.100.0/24,AutoFast,no-resolve
";
        let nodes = parse_subscription_text(yaml).unwrap();
        let groups = extract_clash_route_groups(yaml, &nodes);
        assert_eq!(groups.len(), 3);
        let openai = groups.iter().find(|g| g.name == "OpenAI").unwrap();
        assert!(openai.domains.contains(&"domain:openai.com".to_owned()));
        assert!(matches!(openai.action, GroupAction::Node(_)));
        let media = groups.iter().find(|g| g.name == "Media").unwrap();
        assert!(matches!(media.action, GroupAction::AutoFastest));
        let auto = groups.iter().find(|g| g.name == "AutoFast").unwrap();
        assert!(auto.ips.contains(&"198.51.100.0/24".to_owned()));
        assert!(matches!(auto.action, GroupAction::AutoFastest));
    }

    #[test]
    fn stress_500_nodes_clash_routing_and_render() {
        let mut yaml = String::from("proxies:\n");
        for i in 0..500 {
            yaml.push_str(&format!(
                "  - {{name: Node-{i:03}, type: trojan, server: 203.0.113.{}, port: {}, password: pw-{i}}}\n",
                (i % 250) + 1,
                10000 + i
            ));
        }
        yaml.push_str("proxy-groups:\n");
        for g in 0..12 {
            yaml.push_str(&format!(
                "  - {{name: Group-{g:02}, type: select, proxies: [Node-{:03}, Node-{:03}]}}\n",
                g * 10,
                g * 10 + 1
            ));
        }
        yaml.push_str("rules:\n");
        for r in 0..180 {
            yaml.push_str(&format!("  - DOMAIN-SUFFIX,svc-{r}.example.com,Group-{:02}\n", r % 12));
        }

        let nodes = parse_subscription_text(&yaml).unwrap();
        assert_eq!(nodes.len(), 500);
        let groups = extract_clash_route_groups(&yaml, &nodes);
        assert_eq!(groups.len(), 12);

        let mut store = ProfileStore::default();
        store.nodes = nodes.clone();
        store.active_id = Some(nodes[0].id.clone());
        store.routing.route_groups = groups.clone();
        store.routing.fake_ip = true;
        store.routing.dns_server = Some("https://1.1.1.1/dns-query".to_owned());

        // 1,000 route hit evaluations across domains, ports, and IPs
        for i in 0..1000 {
            let target = match i % 4 {
                0 => format!("api.svc-{}.example.com:443", i % 180),
                1 => format!("https://sub{i}.openai.com/v1"),
                2 => format!("198.51.100.{}", (i % 250) + 1),
                _ => format!("10.0.{}.{}", (i / 250) % 255, (i % 250) + 1),
            };
            let res = test_route_target(&target, &store.routing, &store.nodes, store.active_id.as_deref());
            assert!(!res.matched_by.is_empty());
        }

        // Render Xray & sing-box configs across all 3 route modes with 12 route groups + FakeIP + DoH
        let primary = &nodes[0];
        let sb_node = parse_node_uri("anytls://pw@203.0.113.99:443?sni=a.example.com#SB").unwrap();
        for mode in [RouteMode::BypassCn, RouteMode::Global, RouteMode::Direct] {
            let opts = RenderOptions {
                route_mode: mode,
                dns_server: "https://1.1.1.1/dns-query".to_owned(),
                fake_ip: true,
                dns_proxy_port: Some(10553),
                route_groups: groups.clone(),
                ..RenderOptions::default()
            };
            let xray = render_node_configs_with_nodes(primary, &nodes, &opts).unwrap();
            assert_eq!(xray.engine, EngineKind::Xray);
            let _: serde_json::Value = serde_json::from_str(xray.xray_json.as_deref().unwrap()).unwrap();

            let sb = render_node_configs_with_nodes(&sb_node, &nodes, &opts).unwrap();
            assert_eq!(sb.engine, EngineKind::SingBox);
            let _: serde_json::Value = serde_json::from_str(sb.xray_json.as_deref().unwrap()).unwrap();
        }
    }

    #[test]
    fn masque_returns_unsupported_error_without_panicking() {
        let masque = NodeProfile {
            id: "masque-1".to_owned(),
            name: "MasqueTest".to_owned(),
            host: "203.0.113.50".to_owned(),
            port: 443,
            source_id: None,
            dialer_proxy_id: None,
            kind: NodeKind::Masque {
                private_key: "priv".to_owned(),
                public_key: "pub".to_owned(),
                local_address: None,
                mtu: Some(1280),
                sni: None,
            },
        };
        let err = render_node_configs(&masque, &RenderOptions::default()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
    }

    #[test]
    fn lan_auth_keeps_loopback_open_and_exposes_authenticated_lan_ports() {
        let vless = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=tls#V1",
        )
        .unwrap();
        let opts = RenderOptions {
            allow_lan: true,
            lan_auth: Some(("lanuser".to_owned(), "lanpass".to_owned())),
            ..RenderOptions::default()
        };
        let xray_cfg = render_node_configs(&vless, &opts).unwrap();
        let v: serde_json::Value = serde_json::from_str(&xray_cfg.xray_json.unwrap()).unwrap();
        let inbounds = v["inbounds"].as_array().unwrap();
        let socks_in = inbounds.iter().find(|i| i["tag"] == "socks-in").unwrap();
        assert_eq!(socks_in["listen"], "127.0.0.1");
        assert_eq!(socks_in["port"], 10808);
        assert_eq!(socks_in["settings"]["auth"], "noauth");
        let socks_lan = inbounds.iter().find(|i| i["tag"] == "socks-lan").unwrap();
        assert_eq!(socks_lan["listen"], "0.0.0.0");
        assert_eq!(socks_lan["port"], 10818);
        assert_eq!(socks_lan["settings"]["auth"], "password");
        assert_eq!(socks_lan["settings"]["accounts"][0]["user"], "lanuser");
        let http_lan = inbounds.iter().find(|i| i["tag"] == "http-lan").unwrap();
        assert_eq!(http_lan["listen"], "0.0.0.0");
        assert_eq!(http_lan["port"], 10819);
        assert_eq!(http_lan["settings"]["accounts"][0]["user"], "lanuser");

        // Hysteria2 unpinned insecure fallback sets socks5/http auth and netd.local.toml credentials
        let hy2 = parse_node_uri("hy2://pw@203.0.113.80:443?insecure=1&sni=h.example.com#HyInsec").unwrap();
        let hy_cfg = render_node_configs(&hy2, &opts).unwrap();
        assert_eq!(hy_cfg.engine, EngineKind::Hysteria2);
        assert!(hy_cfg.netd_toml.contains("username = \"lanuser\""));
        assert!(hy_cfg.netd_toml.contains("password = \"lanpass\""));
        let hy_json: serde_json::Value = serde_json::from_str(&hy_cfg.xray_json.unwrap()).unwrap();
        assert_eq!(hy_json["socks5"]["username"], "lanuser");
        assert_eq!(hy_json["http"]["password"], "lanpass");
    }

    #[test]
    fn remove_subscription_and_nodes_cleans_orphans_pins_relays_and_active() {
        let mut store = ProfileStore::default();
        let s1 = store.upsert_subscription("Sub1", "https://example.com/1").unwrap();
        let s2 = store.upsert_subscription("Sub2", "https://example.com/2").unwrap();
        let mut relay = parse_node_uri("trojan://pw1@203.0.113.1:443#Relay").unwrap();
        relay.source_id = Some(s1.id.clone());
        let mut exit = parse_node_uri("trojan://pw2@203.0.113.2:443#Exit").unwrap();
        exit.source_id = Some(s2.id.clone());
        exit.dialer_proxy_id = Some(relay.id.clone());
        let relay_id = relay.id.clone();
        let exit_id = exit.id.clone();
        store.nodes = vec![relay, exit];
        store.active_id = Some(relay_id.clone());
        store.pinned_ids = vec![relay_id.clone(), exit_id.clone()];

        let removed = store.remove_subscription_and_nodes(&s1.id);
        assert_eq!(removed, 1);
        assert_eq!(store.subscriptions.len(), 1);
        assert_eq!(store.nodes.len(), 1);
        assert_eq!(store.nodes[0].id, exit_id);
        assert_eq!(store.nodes[0].dialer_proxy_id, None);
        assert_eq!(store.active_id.as_deref(), Some(exit_id.as_str()));
        assert_eq!(store.pinned_ids, vec![exit_id]);
    }

    #[test]
    fn remove_node_and_bulk_remove_clean_latencies_pins_and_named_relays() {
        let mut store = ProfileStore::default();
        let relay = parse_node_uri("trojan://pw1@203.0.113.1:443#RelayName").unwrap();
        let mut exit1 = parse_node_uri("trojan://pw2@203.0.113.2:443#Exit1").unwrap();
        exit1.dialer_proxy_id = Some("RelayName".to_owned());
        let mut exit2 = parse_node_uri("trojan://pw3@203.0.113.3:443#Exit2").unwrap();
        exit2.dialer_proxy_id = Some(exit1.id.clone());

        let relay_id = relay.id.clone();
        let exit1_id = exit1.id.clone();
        let exit2_id = exit2.id.clone();
        store.nodes = vec![relay, exit1, exit2];
        store.active_id = Some(relay_id.clone());
        store.pinned_ids = vec![relay_id.clone(), exit1_id.clone(), exit2_id.clone()];
        store.routing.node_latencies.insert(relay_id.clone(), 12);
        store.routing.node_latencies.insert(exit1_id.clone(), 20);
        store.routing.node_latencies.insert(exit2_id.clone(), 30);

        assert!(store.remove_node(&relay_id));
        assert!(!store.pinned_ids.contains(&relay_id));
        assert!(!store.routing.node_latencies.contains_key(&relay_id));
        assert_eq!(store.nodes[0].dialer_proxy_id, None);
        assert_eq!(store.active_id.as_deref(), Some(exit1_id.as_str()));

        assert_eq!(store.remove_nodes_by_ids(&[exit1_id.clone()]), 1);
        assert_eq!(store.pinned_ids, vec![exit2_id.clone()]);
        assert!(!store.routing.node_latencies.contains_key(&exit1_id));
        assert_eq!(store.routing.node_latencies.get(&exit2_id), Some(&30));
        assert_eq!(store.nodes[0].dialer_proxy_id, None);
        assert_eq!(store.active_id.as_deref(), Some(exit2_id.as_str()));
    }

    #[test]
    fn masque_with_singbox_route_group_fails_closed_instead_of_leaking_direct() {
        let masque = NodeProfile {
            id: "masque-1".to_owned(),
            name: "MASQUE".to_owned(),
            host: "203.0.113.99".to_owned(),
            port: 443,
            source_id: None,
            dialer_proxy_id: None,
            kind: NodeKind::Masque {
                private_key: "sk".to_owned(),
                public_key: "pk".to_owned(),
                local_address: None,
                mtu: None,
                sni: Some("masque.example.com".to_owned()),
            },
        };
        let anytls = parse_node_uri("anytls://pw@203.0.113.50:443?sni=a.example.com#Any").unwrap();
        let opts = RenderOptions {
            route_groups: vec![RouteGroup {
                id: "ai".to_owned(),
                name: "AI".to_owned(),
                enabled: true,
                domains: vec!["domain:openai.com".to_owned()],
                ips: Vec::new(),
                apps: Vec::new(),
                ports: Vec::new(),
                action: GroupAction::Node(anytls.id.clone()),
                exit_lock: false,
            }],
            ..RenderOptions::default()
        };
        let err = render_node_configs_with_nodes(&masque, &[masque.clone(), anytls], &opts).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
    }
}

