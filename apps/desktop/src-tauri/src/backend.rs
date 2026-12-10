#![allow(dead_code, unused_imports)]
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, mpsc};
use std::time::Duration;

static UI_LANG_EN: AtomicBool = AtomicBool::new(false);

pub fn set_ui_language(lang: &str) {
    let trimmed = lang.trim();
    let en = trimmed.eq_ignore_ascii_case("en-US") || trimmed.eq_ignore_ascii_case("en");
    UI_LANG_EN.store(en, Ordering::Relaxed);
}

pub(crate) fn ui_is_en() -> bool {
    UI_LANG_EN.load(Ordering::Relaxed)
}

pub(crate) fn bi<'a>(zh: &'a str, en: &'a str) -> &'a str {
    if ui_is_en() { en } else { zh }
}

use tauri::Emitter;

use netd_profiles::{
    ClashProxyGroup, EngineKind, ExitProbeResult, GroupAction, McpApprovalTicket, McpAuditEntry,
    NodeKind, NodeProfile, PingResult, ProfileStore, RenderOptions, RouteGroup, RouteMode,
    RouteTestResult, RoutingPreferences, SpeedTestResult, SubscriptionTraffic, WebDavConfig,
    append_mcp_audit_in, decide_approval, default_data_dir, default_store_path,
    default_webdav_config_path, detect_rule_shadows, extract_clash_route_groups,
    fetch_subscription_with_meta_proxy, hidden_command, inspect_clash_routes,
    list_pending_approvals, normalize_mcp_policy, parse_subscription_with_report, ping_all_nodes,
    read_recent_mcp_audit_in, render_node_configs_with_nodes, tcp_ping_ms,
    test_route_target_with_app, validate_route_groups, webdav_download_json, webdav_upload_json,
};
use netd_protocol::{
    Command, ConnectionEntry, Diagnostics, LogEntry, Phase, Response,
};
#[cfg(windows)]
use netd_protocol::{PIPE_PATH, Request, request};
#[cfg(windows)]
use netd_sysproxy::{
    DEFAULT_BYPASS, ProxyState, SysProxyBackend, SysProxyJournal, WindowsSysProxy,
    default_journal_path,
};


mod daemon_ops;
mod imports;
mod lifecycle;
mod local_core;
mod probes;
mod setup;
mod support;
mod system;

pub use daemon_ops::*;
pub use imports::*;
pub use lifecycle::*;
pub use local_core::*;
pub use probes::*;
pub use setup::*;
pub use support::*;
pub use system::*;

pub(crate) use daemon_ops::strip_ansi_codes;
#[cfg(windows)]
pub(crate) use daemon_ops::{WINDOWS_PROXY_OPERATION, tun_render_options};
pub(crate) use imports::{
    SubscriptionRefresh, apply_subscription_refresh, prepare_subscription_refresh, upsert_nodes_into,
};
#[cfg(test)]
pub(crate) use lifecycle::{FAILOVER_COOLDOWN, select_failover_peer, should_reload_auto_fastest};
pub(crate) use local_core::{find_port_owner, find_sidecar_exe, local_core_ports};
#[cfg(test)]
pub(crate) use local_core::{parse_tasklist_csv_name, parse_windows_netstat_pid};
#[cfg(windows)]
pub(crate) use local_core::sysproxy_op_lock;
pub(crate) use probes::active_http_proxy;
pub(crate) use setup::{
    curl_download_file, ensure_singbox_rulesets, is_srs_file, parse_sha256sum_for,
    private_user_work_dir, sha256_file, verify_downloaded_geodata,
};
#[cfg(test)]
pub(crate) use support::{
    classify_conflicting_processes, dismiss_crash_notice_in, pending_crash_notice_in,
};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "linux")]
pub(crate) use linux::spawn_local_child;

#[cfg(test)]
#[path = "backend/tests.rs"]
mod subscription_refresh_tests;
