pub mod clash_yaml;
pub mod http;
pub mod mcp;
pub mod parser;
mod probe;
pub mod profile_sets;
pub mod qr;
pub mod render;
pub mod routing;
mod secrets;
pub mod share;
pub mod singbox;
pub mod store;
pub mod traffic;
pub mod update;
pub mod webdav;
pub mod xray;

#[cfg(test)]
mod tests;

pub use clash_yaml::{
    ClashProxyProvider, ClashProxyProviderReport, ClashRuleProvider, clash_filter_matches,
    expand_clash_proxy_providers, expand_clash_proxy_providers_with, expand_clash_rule_providers,
    expand_clash_rule_providers_for_refresh, extract_proxy_providers, extract_rule_providers,
    expand_clash_rule_providers_with,
};
pub use mcp::{
    MCP_APPROVAL_TTL_SECS, McpApprovalDecision, McpApprovalStatus, McpApprovalTicket,
    McpAuditEntry, append_mcp_audit_in, canonical_args_hash, decide_approval,
    list_pending_approvals, normalize_mcp_policy, notify_desktop_mcp_pending,
    read_recent_mcp_audit_in, request_or_consume_approval, sanitize_audit_field,
};
pub use parser::{
    ClashImportedRules, ClashProxyGroup, ClashRouteImport, NodeKind, NodeProfile,
    extract_clash_proxy_groups, extract_clash_route_groups,
    extract_clash_route_groups_with_providers, extract_clash_rules, inspect_clash_routes,
    inspect_clash_routes_with_providers, parse_node_uri, parse_subscription_text,
    parse_subscription_with_report,
};
pub use probe::*;
pub use profile_sets::{
    DEFAULT_PROFILE_ID, PROFILES_SUBDIR, PROFILE_SETS_INDEX_FILE, ProfileSetIndex, ProfileSetList,
    ProfileSetMeta, ProfileSetSummary, active_store_path_in, create_profile_set_in,
    delete_profile_set_in, import_profile_set_in, is_valid_profile_set_id, list_profile_sets_in,
    rename_profile_set_in, store_path_for_profile_in, switch_profile_set_in,
};
pub use qr::{
    QrMatrix, decode_qr_luma, decode_qr_luma_base64, decode_qr_rgba, encode_qr_ascii,
    encode_qr_matrix, encode_qr_rgba, encode_qr_svg,
};
pub use render::{
    CONFIG_PATCH_MAX_BYTES, EngineKind, GeneratedConfigs, RenderOptions, RouteMode,
    apply_config_override_patch, needs_singbox, protected_config_paths, render_node_configs,
    render_node_configs_with_nodes, validate_config_override_patch,
};
#[allow(unused_imports)]
pub(crate) use render::{
    DnsUpstream, build_hysteria2_acl, escape_toml, format_host_port, parse_dns_upstream,
    resolve_host_bypass_ips,
};
pub use routing::{
    DEV_NET_CIDRS, DEV_NET_DOMAINS, DevCoexistencePreset, GroupAction, RouteGroup, RouteTestResult,
    RouteTestStep, RuleShadowWarning, apply_coexistence_preset, apply_custom_rule,
    default_route_groups, detect_rule_shadows, dev_coexistence_presets, group_probe_url,
    is_coexistence_preset_applied, parse_wslconfig_networking_mode, pick_fastest_xray_node,
    test_route_target, test_route_target_with_app, validate_route_groups,
};
pub use secrets::{decrypt_backup_payload, encrypt_backup_payload, is_encrypted_backup};
#[allow(unused_imports)]
pub(crate) use share::encode_base64_std;
pub use store::{
    FetchedSubscription, PingResult, ProfileStore, RoutingPreferences, SubscriptionSource,
    SubscriptionTraffic, default_data_dir, default_store_path, hidden_command,
    normalize_update_channel, parse_subscription_userinfo, ping_all_nodes,
    should_auto_update_geodata, tcp_ping_ms,
};
#[allow(unused_imports)]
pub(crate) use store::{robust_rename_file, split_http_headers_and_body};
pub use traffic::{
    DailyTraffic, TRAFFIC_HISTORY_FILE, TrafficHistory, default_traffic_history_path,
    is_valid_date_key, traffic_history_path_in,
};
pub use webdav::{
    WebDavConfig, default_webdav_config_path, webdav_download_json,
    webdav_download_json_with_proxy, webdav_upload_json, webdav_upload_json_with_proxy,
};
#[allow(unused_imports)]
pub(crate) use xray::{build_xray_config_with_nodes, sanitize_outbound_tag};
