#![allow(dead_code, unused_imports)]
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, mpsc};
use std::time::Duration;

static UI_LANG_EN: AtomicBool = AtomicBool::new(false);
static PRIVATE_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let seq = PRIVATE_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("netd-private");
    let tmp = path.with_file_name(format!(".{file_name}.{}.{}.tmp", std::process::id(), seq));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        let mut file = opts.open(&tmp)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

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
    ClashProxyGroup, DailyTraffic, DevCoexistencePreset, EngineKind, ExitProbeResult, GroupAction,
    McpApprovalTicket, McpAuditEntry, NodeKind, NodeProfile, PingResult, ProfileSetList,
    ProfileStore, RenderOptions, RouteGroup, RouteMode, RouteTestResult, RoutingPreferences,
    SpeedTestResult, SubscriptionTraffic, TrafficHistory, WebDavConfig, append_mcp_audit_in,
    apply_coexistence_preset as apply_profile_coexistence_preset, apply_config_override_patch,
    create_profile_set_in, decide_approval, decode_qr_luma_base64, decode_qr_rgba,
    default_data_dir, default_store_path, default_traffic_history_path, default_webdav_config_path,
    delete_profile_set_in, detect_rule_shadows, dev_coexistence_presets, encode_qr_svg,
    extract_clash_route_groups, fetch_subscription_with_meta_proxy, hidden_command,
    import_profile_set_in, inspect_clash_routes, is_coexistence_preset_applied,
    list_pending_approvals, list_profile_sets_in, normalize_mcp_policy,
    parse_subscription_with_report, parse_wslconfig_networking_mode, ping_all_nodes,
    protected_config_paths, read_recent_mcp_audit_in, rename_profile_set_in,
    render_node_configs_with_nodes, should_auto_update_geodata, switch_profile_set_in, tcp_ping_ms,
    test_route_target_with_app, traffic_history_path_in, validate_config_override_patch,
    validate_route_groups, webdav_download_json, webdav_download_json_with_proxy,
    webdav_upload_json, webdav_upload_json_with_proxy,
};
use netd_protocol::{
    Command, ConnectionEntry, Diagnostics, LogEntry, Phase, Response,
};
#[cfg(windows)]
use netd_protocol::{PIPE_PATH, Request, request};
#[cfg(windows)]
use netd_sysproxy::{
    AdapterSnapshot, DEFAULT_BYPASS, ProxyState, SysProxyBackend, SysProxyJournal,
    WindowsSysProxy, default_journal_path, list_network_adapters, list_running_process_names,
};


mod daemon_ops;
mod imports;
mod lifecycle;
mod local_core;
mod probes;
mod setup;
mod support;
mod system;
mod tray;

pub use daemon_ops::*;
pub use imports::*;
pub use lifecycle::*;
pub use local_core::*;
pub use probes::*;
pub use setup::*;
pub use support::*;
pub use system::*;
pub use tray::*;

pub(crate) use daemon_ops::strip_ansi_codes;
#[cfg(test)]
pub(crate) use daemon_ops::resolve_connection_node_name;
#[cfg(windows)]
pub(crate) use daemon_ops::{WINDOWS_PROXY_OPERATION, tun_render_options};
pub(crate) use imports::{
    SubscriptionRefresh, apply_subscription_refresh, prepare_subscription_refresh, upsert_nodes_into,
};
#[cfg(test)]
pub(crate) use imports::{merge_clash_route_groups, parse_clash_and_providers};
pub(crate) use lifecycle::generate_instance_token;
#[cfg(test)]
pub(crate) use lifecycle::{
    FAILOVER_COOLDOWN, LocalNetworkAction, NetworkChangeTracker, select_failover_peer,
    should_reload_auto_fastest,
};
pub(crate) use local_core::{
    find_port_owner, find_sidecar_exe, is_local_core_intended, local_core_ports,
};
#[cfg(test)]
pub(crate) use local_core::{
    build_local_kill_outcome, parse_tasklist_csv_name, parse_windows_netstat_pid,
};
#[cfg(windows)]
pub(crate) use local_core::sysproxy_op_lock;
pub(crate) use probes::active_http_proxy;
pub(crate) use setup::{
    curl_download_file, ensure_singbox_rulesets, is_missing_singbox_ruleset_error, is_srs_file,
    metadata_exists_or_protected, parse_sha256sum_for, private_user_work_dir, sha256_file,
    update_geodata_background, verify_downloaded_geodata,
};
#[cfg(windows)]
pub(crate) use setup::{
    INSTALLING_SINGBOX, is_tun_singbox_ready, sync_singbox_rulesets_to_programdata_sync,
};
#[cfg(test)]
pub(crate) use support::{
    classify_conflicting_processes, dismiss_crash_notice_in, pending_crash_notice_in,
};

#[cfg(test)]
#[path = "backend/tests.rs"]
mod subscription_refresh_tests;
