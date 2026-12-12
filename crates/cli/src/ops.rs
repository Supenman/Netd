use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use netd_profiles::{
    McpApprovalTicket, McpAuditEntry, ProfileStore, RenderOptions, RouteMode, append_mcp_audit_in,
    apply_custom_rule, decide_approval, default_store_path, list_pending_approvals,
    normalize_mcp_policy, read_recent_mcp_audit_in, render_node_configs_with_nodes,
};
#[cfg(test)]
use netd_profiles::sanitize_audit_field;
use netd_protocol::{Command, Request, Response};
use serde_json::{Value, json};

pub async fn daemon_request(req: &Request) -> std::io::Result<Response> {
    #[cfg(windows)]
    {
        netd_protocol::request(netd_protocol::PIPE_PATH, req).await
    }
    #[cfg(not(windows))]
    {
        let _ = req;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "NetdService IPC is only available on Windows",
        ))
    }
}

pub fn data_dir_for(store_path: &Path) -> PathBuf {
    let parent = store_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent.file_name() == Some(std::ffi::OsStr::new(netd_profiles::PROFILES_SUBDIR))
        && store_path.file_name() != Some(std::ffi::OsStr::new("profiles.json"))
        && let Some(root) = parent.parent()
        && !root.as_os_str().is_empty()
    {
        return root.to_path_buf();
    }
    parent.to_path_buf()
}

pub fn profiles_list_in(data_dir: &Path) -> Result<serde_json::Value, String> {
    let list = netd_profiles::list_profile_sets_in(data_dir).map_err(|e| e.to_string())?;
    serde_json::to_value(&list).map_err(|e| e.to_string())
}

pub fn profiles_list() -> Result<serde_json::Value, String> {
    let data_dir = netd_profiles::default_data_dir().map_err(|e| e.to_string())?;
    profiles_list_in(&data_dir)
}

pub fn profiles_create_in(
    data_dir: &Path,
    name: &str,
    clone_from_id: Option<&str>,
    switch_now: bool,
) -> Result<serde_json::Value, String> {
    let (list, store) =
        netd_profiles::create_profile_set_in(data_dir, name, clone_from_id, switch_now)
            .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "active_id": list.active_id,
        "profiles": list.profiles,
        "active_node_id": store.active_id,
        "node_count": store.nodes.len(),
    }))
}

pub fn profiles_create(
    name: &str,
    clone_from_id: Option<&str>,
    switch_now: bool,
) -> Result<serde_json::Value, String> {
    let data_dir = netd_profiles::default_data_dir().map_err(|e| e.to_string())?;
    profiles_create_in(&data_dir, name, clone_from_id, switch_now)
}

pub fn profiles_rename_in(data_dir: &Path, id: &str, name: &str) -> Result<serde_json::Value, String> {
    let list = netd_profiles::rename_profile_set_in(data_dir, id, name).map_err(|e| e.to_string())?;
    serde_json::to_value(&list).map_err(|e| e.to_string())
}

pub fn profiles_rename(id: &str, name: &str) -> Result<serde_json::Value, String> {
    let data_dir = netd_profiles::default_data_dir().map_err(|e| e.to_string())?;
    profiles_rename_in(&data_dir, id, name)
}

pub fn profiles_switch_in(data_dir: &Path, id: &str) -> Result<serde_json::Value, String> {
    let (list, store) =
        netd_profiles::switch_profile_set_in(data_dir, id).map_err(|e| e.to_string())?;
    let active_node = store
        .active_id
        .as_deref()
        .and_then(|aid| store.nodes.iter().find(|n| n.id == aid));
    Ok(serde_json::json!({
        "active_id": list.active_id,
        "profiles": list.profiles,
        "active_node_id": store.active_id,
        "active_node_name": active_node.map(|n| n.name.clone()),
        "node_count": store.nodes.len(),
    }))
}

pub fn profiles_switch(id: &str) -> Result<serde_json::Value, String> {
    let data_dir = netd_profiles::default_data_dir().map_err(|e| e.to_string())?;
    profiles_switch_in(&data_dir, id)
}

pub fn profiles_delete_in(data_dir: &Path, id: &str) -> Result<serde_json::Value, String> {
    let (list, store) =
        netd_profiles::delete_profile_set_in(data_dir, id).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "active_id": list.active_id,
        "profiles": list.profiles,
        "active_node_id": store.active_id,
        "node_count": store.nodes.len(),
    }))
}

pub fn profiles_delete(id: &str) -> Result<serde_json::Value, String> {
    let data_dir = netd_profiles::default_data_dir().map_err(|e| e.to_string())?;
    profiles_delete_in(&data_dir, id)
}

pub fn traffic_summary_in(data_dir: &Path, days: usize) -> Result<serde_json::Value, String> {
    let clamped_days = days.clamp(1, 30);
    let path = netd_profiles::traffic_history_path_in(data_dir);
    let hist = netd_profiles::TrafficHistory::load(&path).map_err(|e| e.to_string())?;
    let (rows, total) = hist.recent_summary(clamped_days);
    let items: Vec<_> = rows
        .into_iter()
        .map(|(date, d)| {
            serde_json::json!({
                "date": date,
                "rx": d.rx,
                "tx": d.tx,
                "total": d.rx.saturating_add(d.tx),
            })
        })
        .collect();
    Ok(serde_json::json!({
        "days_requested": clamped_days,
        "days": items,
        "total_rx": total.rx,
        "total_tx": total.tx,
        "total": total.rx.saturating_add(total.tx),
    }))
}

pub fn traffic_summary(days: usize) -> Result<serde_json::Value, String> {
    let data_dir = netd_profiles::default_data_dir().map_err(|e| e.to_string())?;
    traffic_summary_in(&data_dir, days)
}

pub fn traffic_clear_in(data_dir: &Path) -> Result<serde_json::Value, String> {
    let path = netd_profiles::traffic_history_path_in(data_dir);
    netd_profiles::TrafficHistory::edit(&path, |hist| {
        hist.clear();
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "cleared": true }))
}

pub fn traffic_clear() -> Result<serde_json::Value, String> {
    let data_dir = netd_profiles::default_data_dir().map_err(|e| e.to_string())?;
    traffic_clear_in(&data_dir)
}

pub fn export_node_qr_in(store_path: &Path, target: Option<&str>) -> Result<serde_json::Value, String> {
    let store = netd_profiles::ProfileStore::load(store_path).map_err(|e| e.to_string())?;
    let wanted = target.map(str::trim).filter(|s| !s.is_empty());
    let node = match wanted {
        None | Some("active") => store
            .active_id
            .as_deref()
            .and_then(|aid| store.nodes.iter().find(|n| n.id == aid))
            .ok_or_else(|| "no active node selected".to_owned())?,
        Some(q) => store
            .nodes
            .iter()
            .find(|n| n.id == q || n.name.eq_ignore_ascii_case(q))
            .ok_or_else(|| format!("node `{q}` not found"))?,
    };
    let uri = node
        .to_share_uri()
        .ok_or_else(|| format!("node `{}` ({}) cannot be exported as a share link", node.name, node.protocol_label()))?;
    let matrix = netd_profiles::encode_qr_matrix(&uri).map_err(|e| e.to_string())?;
    let ascii = netd_profiles::encode_qr_ascii(&uri).map_err(|e| e.to_string())?;
    let svg = netd_profiles::encode_qr_svg(&uri).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "id": node.id,
        "name": node.name,
        "protocol": node.protocol_label(),
        "uri": uri,
        "version": matrix.version,
        "size": matrix.size,
        "ascii": ascii,
        "svg": svg,
    }))
}

pub fn export_node_qr(target: Option<&str>) -> Result<serde_json::Value, String> {
    let store_path = netd_profiles::default_store_path().map_err(|e| e.to_string())?;
    export_node_qr_in(&store_path, target)
}

#[cfg(test)]
mod block4_ops_tests {
    use super::*;

    #[test]
    fn data_dir_for_resolves_root_for_default_and_profile_subset_paths() {
        assert_eq!(
            data_dir_for(Path::new("/home/user/.config/Netd/profiles.json")),
            PathBuf::from("/home/user/.config/Netd")
        );
        assert_eq!(
            data_dir_for(Path::new("/home/user/.config/Netd/profiles/work.json")),
            PathBuf::from("/home/user/.config/Netd")
        );
    }

    #[test]
    fn profile_set_traffic_and_node_qr_ops_work_isolated_in_temp_dir() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();

        let listed = profiles_list_in(data_dir).unwrap();
        assert_eq!(listed["active_id"], "default");

        let created = profiles_create_in(data_dir, "Work", None, true).unwrap();
        assert_ne!(created["active_id"], "default");
        let work_id = created["active_id"].as_str().unwrap().to_owned();

        let renamed = profiles_rename_in(data_dir, &work_id, "Office").unwrap();
        assert!(renamed["profiles"].as_array().unwrap().iter().any(|p| p["id"] == work_id && p["name"] == "Office"));

        let work_store_path = netd_profiles::store_path_for_profile_in(data_dir, &work_id).unwrap();
        netd_profiles::ProfileStore::edit(&work_store_path, |s| {
            s.import_text("socks5://198.51.100.7:1080#OfficeExit")?;
            Ok(())
        })
        .unwrap();

        let qr = export_node_qr_in(&work_store_path, Some("OfficeExit")).unwrap();
        assert_eq!(qr["name"], "OfficeExit");
        assert!(qr["svg"].as_str().unwrap().contains("<svg"));
        assert!(!qr["ascii"].as_str().unwrap().is_empty());

        let switched_back = profiles_switch_in(data_dir, "default").unwrap();
        assert_eq!(switched_back["active_id"], "default");
        let after_del = profiles_delete_in(data_dir, &work_id).unwrap();
        assert_eq!(after_del["profiles"].as_array().unwrap().len(), 1);

        let th_path = netd_profiles::traffic_history_path_in(data_dir);
        netd_profiles::TrafficHistory::edit(&th_path, |h| {
            h.record("2026-12-10", 1000, 500);
            h.record("2026-12-11", 2000, 1500);
            Ok(())
        })
        .unwrap();
        let summary = traffic_summary_in(data_dir, 7).unwrap();
        assert_eq!(summary["total_rx"], 3000);
        assert_eq!(summary["total_tx"], 2000);
        assert_eq!(summary["days"].as_array().unwrap().len(), 2);

        traffic_clear_in(data_dir).unwrap();
        let cleared = traffic_summary_in(data_dir, 7).unwrap();
        assert_eq!(cleared["total"], 0);
        assert!(cleared["days"].as_array().unwrap().is_empty());
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn load_store_from(path: &Path) -> Result<ProfileStore, String> {
    ProfileStore::load(path).map_err(|e| format!("failed to load profiles: {e}"))
}

pub fn load_store() -> Result<(PathBuf, ProfileStore), String> {
    let path = default_store_path().map_err(|e| format!("failed to resolve store path: {e}"))?;
    let store = load_store_from(&path)?;
    Ok((path, store))
}

fn build_daemon_render_options(r: &netd_profiles::RoutingPreferences) -> RenderOptions {
    RenderOptions {
        dns_server: r
            .dns_server
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "1.1.1.1".to_owned()),
        strict_dns: r.strict_dns,
        exit_lock: r.exit_lock,
        auto_bypass_lan: r.auto_bypass_lan,
        allow_lan: r.allow_lan,
        lan_auth: r.lan_auth_pair(),
        route_mode: match r.routing_mode.as_str() {
            "direct" => RouteMode::Direct,
            "global" => RouteMode::Global,
            "rule" => RouteMode::BypassCn,
            _ => {
                if r.bypass_cn {
                    RouteMode::BypassCn
                } else {
                    RouteMode::Global
                }
            }
        },
        direct_domains: r.direct_domains.clone(),
        proxy_domains: r.proxy_domains.clone(),
        block_domains: r.block_domains.clone(),
        block_ips: r.block_ips.clone(),
        block_ads: r.block_ads,
        direct_ips: r.direct_ips.clone(),
        proxy_ips: r.proxy_ips.clone(),
        bypass_apps: r.bypass_apps.clone(),
        bypass_cidrs: r.bypass_cidrs.clone(),
        route_groups: r.route_groups.clone(),
        node_latencies: r.node_latencies.clone(),
        fake_ip: r.fake_ip,
        fake_ip_excludes: r.fake_ip_excludes.clone(),
        sidecar_socks_port: r.effective_socks_port(),
        sidecar_http_port: Some(r.effective_http_port()),
        dns_proxy_port: Some(10553),
        singbox_ruleset_dir: Some(r"C:\ProgramData\Netd\sidecars".to_owned()),
        singbox_managed_rulesets: true,
        config_override_patch: r.config_override_patch.clone(),
        ..RenderOptions::default()
    }
}

async fn apply_store_to_daemon(store: &ProfileStore) -> Result<String, String> {
    let Some(active_id) = store.active_id.as_deref() else {
        return Ok("saved (no active node selected)".to_owned());
    };
    let Some(node) = store.nodes.iter().find(|n| n.id == active_id) else {
        return Err(format!("active node `{active_id}` not found in profile store"));
    };
    let opts = build_daemon_render_options(&store.routing);
    let rendered = render_node_configs_with_nodes(node, &store.nodes, &opts)
        .map_err(|e| format!("failed to render node config: {e}"))?;
    match daemon_request(&Request {
        command: Command::ApplyConfig {
            netd_toml: rendered.netd_toml,
            xray_json: rendered.xray_json,
            restart_if_active: true,
        },
    })
    .await
    {
        Ok(Response::Ok { phase }) => Ok(format!("applied to NetdService (phase: {phase})")),
        Ok(Response::Error { message }) => Err(format!("NetdService rejected config: {message}")),
        Err(error) if error.kind() == std::io::ErrorKind::Unsupported => {
            Ok("saved locally (NetdService IPC unavailable on this platform)".to_owned())
        }
        Err(error) if error.raw_os_error() == Some(2) => {
            Ok(format!("saved locally (NetdService pipe unavailable: {error})"))
        }
        outcome => {
            let detail = match outcome {
                Ok(_) => "unexpected IPC reply".to_owned(),
                Err(error) => error.to_string(),
            };
            Ok(format!(
                "saved locally; NetdService apply unconfirmed: {detail}. Check diagnostics before retrying"
            ))
        }
    }
}

async fn save_and_apply(
    path: &Path,
    previous: &ProfileStore,
    next: &ProfileStore,
) -> Result<String, String> {
    next.save_if_unchanged(path, previous)
        .map_err(|error| format!("failed to save profiles: {error}"))?;
    finish_apply(path, previous, next, apply_store_to_daemon(next).await)
}

fn finish_apply(
    path: &Path,
    previous: &ProfileStore,
    next: &ProfileStore,
    outcome: Result<String, String>,
) -> Result<String, String> {
    outcome.map_err(|error| match previous.save_if_unchanged(path, next) {
        Ok(()) => format!("{error}; restored previous local profiles"),
        Err(rollback) => format!("{error}; could not restore previous local profiles: {rollback}"),
    })
}

pub async fn switch_node_at(path: &Path, query: &str) -> Result<Value, String> {
    let q = query.trim();
    if q.is_empty() {
        return Err("node id or name cannot be empty".to_owned());
    }
    let previous = load_store_from(path)?;
    let mut store = previous.clone();
    let target = store
        .nodes
        .iter()
        .find(|n| n.id == q || n.name.eq_ignore_ascii_case(q))
        .or_else(|| {
            let ql = q.to_ascii_lowercase();
            store
                .nodes
                .iter()
                .find(|n| n.name.to_ascii_lowercase().contains(&ql))
        })
        .cloned()
        .ok_or_else(|| format!("node matching `{q}` not found"))?;

    store.active_id = Some(target.id.clone());
    let apply_status = save_and_apply(path, &previous, &store).await?;
    Ok(json!({
        "active_id": target.id,
        "name": target.name,
        "host": target.host,
        "port": target.port,
        "apply": apply_status,
    }))
}

pub async fn switch_node(query: &str) -> Result<Value, String> {
    let path = default_store_path().map_err(|e| format!("failed to resolve store path: {e}"))?;
    switch_node_at(&path, query).await
}

pub async fn set_mode_at(path: &Path, mode: &str) -> Result<Value, String> {
    let m = mode.trim().to_ascii_lowercase();
    if !matches!(m.as_str(), "rule" | "global" | "direct") {
        return Err("mode must be one of: rule, global, direct".to_owned());
    }
    let previous = load_store_from(path)?;
    let mut store = previous.clone();
    store.routing.routing_mode = m.clone();
    store.routing.bypass_cn = m == "rule";
    let apply_status = save_and_apply(path, &previous, &store).await?;
    Ok(json!({
        "routing_mode": m,
        "apply": apply_status,
    }))
}

pub async fn set_mode(mode: &str) -> Result<Value, String> {
    let path = default_store_path().map_err(|e| format!("failed to resolve store path: {e}"))?;
    set_mode_at(&path, mode).await
}

pub async fn set_group_lock_at(path: &Path, group_id: &str, locked: bool) -> Result<Value, String> {
    let gid = group_id.trim();
    if gid.is_empty() {
        return Err("route group id cannot be empty".to_owned());
    }
    let previous = load_store_from(path)?;
    let mut store = previous.clone();
    let grp = store
        .routing
        .route_groups
        .iter_mut()
        .find(|g| g.id.eq_ignore_ascii_case(gid) || g.name.eq_ignore_ascii_case(gid))
        .ok_or_else(|| format!("route group `{gid}` not found"))?;
    grp.exit_lock = locked;
    let id = grp.id.clone();
    let name = grp.name.clone();
    let apply_status = save_and_apply(path, &previous, &store).await?;
    Ok(json!({
        "group_id": id,
        "name": name,
        "exit_lock": locked,
        "apply": apply_status,
    }))
}

pub async fn set_group_lock(group_id: &str, locked: bool) -> Result<Value, String> {
    let path = default_store_path().map_err(|e| format!("failed to resolve store path: {e}"))?;
    set_group_lock_at(&path, group_id, locked).await
}

pub async fn add_route_rule_at(
    path: &Path,
    target: &str,
    action: &str,
) -> Result<Value, String> {
    let previous = load_store_from(path)?;
    let mut store = previous.clone();
    let action_norm = action.trim().to_ascii_lowercase();
    let canonical = apply_custom_rule(&mut store.routing, target, &action_norm)
        .map_err(|e| e.to_string())?;
    let apply_status = save_and_apply(path, &previous, &store).await?;
    Ok(json!({
        "target": target.trim(),
        "rule": canonical,
        "action": action_norm,
        "apply": apply_status,
    }))
}

pub async fn add_route_rule(target: &str, action: &str) -> Result<Value, String> {
    let path = default_store_path().map_err(|e| format!("failed to resolve store path: {e}"))?;
    add_route_rule_at(&path, target, action).await
}

pub async fn set_chain_at(
    path: &Path,
    node_ref: &str,
    relay_ref: &str,
) -> Result<Value, String> {
    let node_q = node_ref.trim();
    if node_q.is_empty() {
        return Err("node id or name cannot be empty".to_owned());
    }
    let previous = load_store_from(path)?;
    let mut store = previous.clone();
    let Some(node_idx) = store
        .nodes
        .iter()
        .position(|n| n.id == node_q || n.name.eq_ignore_ascii_case(node_q))
    else {
        return Err(format!("node not found: {node_q}"));
    };
    let node_id = store.nodes[node_idx].id.clone();
    let node_name = store.nodes[node_idx].name.clone();

    let relay_trimmed = relay_ref.trim();
    let new_relay = if relay_trimmed.eq_ignore_ascii_case("none") || relay_trimmed.is_empty() {
        None
    } else {
        let Some(relay) = store
            .nodes
            .iter()
            .find(|n| n.id == relay_trimmed || n.name.eq_ignore_ascii_case(relay_trimmed))
        else {
            return Err(format!("relay node not found: {relay_trimmed}"));
        };
        if relay.id == node_id {
            return Err("a node cannot chain to itself".to_owned());
        }
        // Detect direct 2-node or multi-hop cycles before mutating.
        let mut cursor = relay.dialer_proxy_id.as_deref();
        for _ in 0..store.nodes.len() {
            let Some(next_id) = cursor else { break };
            if next_id == node_id {
                return Err(format!(
                    "relay chain loop detected between `{node_name}` and `{}`",
                    relay.name
                ));
            }
            cursor = store
                .nodes
                .iter()
                .find(|n| n.id == next_id)
                .and_then(|n| n.dialer_proxy_id.as_deref());
        }
        Some(relay.id.clone())
    };

    store.nodes[node_idx].dialer_proxy_id = new_relay.clone();
    let apply_status = save_and_apply(path, &previous, &store).await?;
    Ok(json!({
        "node_id": node_id,
        "node_name": node_name,
        "dialer_proxy_id": new_relay,
        "apply": apply_status,
    }))
}

pub async fn set_chain(node_ref: &str, relay_ref: &str) -> Result<Value, String> {
    let path = default_store_path().map_err(|e| format!("failed to resolve store path: {e}"))?;
    set_chain_at(&path, node_ref, relay_ref).await
}

pub fn set_mcp_policy_at(path: &Path, policy: &str) -> Result<Value, String> {
    let Some(p) = normalize_mcp_policy(policy) else {
        return Err("mcp-policy must be `deny`, `ask`, or `allow`".to_owned());
    };
    let previous = load_store_from(path)?;
    let mut store = previous.clone();
    store.routing.mcp_write_policy = p.to_owned();
    store
        .save_if_unchanged(path, &previous)
        .map_err(|e| format!("failed to save profiles: {e}"))?;
    append_mcp_audit_at(path, "netd_cli", "CLI_POLICY", &format!("mcp_write_policy={p}"));
    Ok(json!({ "mcp_write_policy": p }))
}

pub fn set_mcp_policy(policy: &str) -> Result<Value, String> {
    let path = default_store_path().map_err(|e| format!("failed to resolve store path: {e}"))?;
    set_mcp_policy_at(&path, policy)
}

pub fn get_mcp_policy() -> Result<Value, String> {
    let (_, store) = load_store()?;
    let policy = normalize_mcp_policy(&store.routing.mcp_write_policy).unwrap_or("deny");
    Ok(json!({ "mcp_write_policy": policy }))
}

pub fn list_mcp_pending() -> Result<Vec<McpApprovalTicket>, String> {
    let path = default_store_path().map_err(|e| format!("failed to resolve store path: {e}"))?;
    list_pending_approvals(&data_dir_for(&path), now_unix_secs())
}

pub fn decide_mcp_approval(id: &str, approve: bool) -> Result<McpApprovalTicket, String> {
    let path = default_store_path().map_err(|e| format!("failed to resolve store path: {e}"))?;
    let data_dir = data_dir_for(&path);
    let ticket = decide_approval(&data_dir, id, approve, now_unix_secs())?;
    append_mcp_audit_in(
        &data_dir,
        &ticket.tool,
        if approve { "CLI_APPROVED" } else { "CLI_DENIED" },
        &format!("{} {}", ticket.id, ticket.summary),
    );
    Ok(ticket)
}

pub fn read_mcp_audit(limit: usize) -> Result<Vec<McpAuditEntry>, String> {
    let path = default_store_path().map_err(|e| format!("failed to resolve store path: {e}"))?;
    Ok(read_recent_mcp_audit_in(&data_dir_for(&path), limit))
}

pub fn append_mcp_audit_at(store_path: &Path, tool: &str, outcome: &str, detail: &str) {
    append_mcp_audit_in(&data_dir_for(store_path), tool, outcome, detail);
}

#[cfg(test)]
mod tests {
    use super::*;
    use netd_profiles::parse_node_uri;

    #[test]
    fn daemon_render_options_preserve_fake_ip_and_dns_proxy() {
        let mut prefs = netd_profiles::RoutingPreferences::default();
        prefs.dns_server = Some("https://1.1.1.1/dns-query".to_owned());
        prefs.fake_ip = true;
        prefs.fake_ip_excludes = vec!["corp.internal".to_owned()];
        prefs.lan_auth_user = Some("alice".to_owned());
        prefs.lan_auth_pass = Some("secret".to_owned());
        let opts = build_daemon_render_options(&prefs);
        assert_eq!(opts.dns_server, "https://1.1.1.1/dns-query");
        assert!(opts.fake_ip);
        assert_eq!(opts.fake_ip_excludes, vec!["corp.internal".to_owned()]);
        assert_eq!(opts.dns_proxy_port, Some(10553));
        assert_eq!(opts.lan_auth, Some(("alice".to_owned(), "secret".to_owned())));
    }

    #[test]
    fn sanitize_audit_field_strips_control_chars_and_truncates_on_utf8_boundary() {
        assert_eq!(
            sanitize_audit_field("tool\twith\nnewlines\rand\x07bell", 64),
            "tool with newlines and bell"
        );
        let chinese = "节点测试".repeat(5); // 20 chars = 60 bytes
        let truncated = sanitize_audit_field(&chinese, 7);
        assert!(truncated.len() <= 7);
        assert_eq!(truncated, "节点");
    }

    #[test]
    fn rejected_apply_restores_previous_profiles_without_overwriting_new_edits() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profiles.json");
        let previous = ProfileStore::default();
        let mut next = previous.clone();
        next.routing.routing_mode = "global".to_owned();
        next.save(&path).unwrap();
        let reject = || Err("NetdService rejected config".to_owned());

        let error = finish_apply(&path, &previous, &next, reject()).unwrap_err();
        assert!(error.contains("restored previous local profiles"));
        assert_eq!(
            ProfileStore::load(&path).unwrap().routing.routing_mode,
            previous.routing.routing_mode
        );

        let mut concurrent = next.clone();
        concurrent.routing.routing_mode = "direct".to_owned();
        concurrent.save(&path).unwrap();
        let error = finish_apply(&path, &previous, &next, reject()).unwrap_err();
        assert!(error.contains("could not restore"));
        assert_eq!(
            ProfileStore::load(&path).unwrap().routing.routing_mode,
            "direct"
        );
    }

    #[tokio::test]
    async fn isolated_store_ops_add_rule_chain_and_mcp_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let n1 = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@hk.example.com:443?type=tcp&security=tls#HK-1",
        )
        .unwrap();
        let n2 = parse_node_uri(
            "vless://22222222-2222-3333-4444-555555555555@jp.example.com:443?type=tcp&security=tls#JP-1",
        )
        .unwrap();
        let mut store = ProfileStore::default();
        store.active_id = Some(n1.id.clone());
        store.nodes = vec![n1.clone(), n2.clone()];
        store.save(&path).unwrap();

        let rule_out = add_route_rule_at(&path, "openai.com", "direct").await.unwrap();
        assert_eq!(rule_out["rule"], "domain:openai.com");
        assert_eq!(rule_out["action"], "direct");
        assert!(load_store_from(&path).unwrap().routing.direct_domains.contains(&"domain:openai.com".to_owned()));

        let chain_ok = set_chain_at(&path, "HK-1", "JP-1").await.unwrap();
        assert_eq!(chain_ok["dialer_proxy_id"], n2.id);
        let loop_err = set_chain_at(&path, "JP-1", "HK-1").await.unwrap_err();
        assert!(loop_err.contains("loop"));
        let cleared = set_chain_at(&path, "HK-1", "none").await.unwrap();
        assert_eq!(cleared["dialer_proxy_id"], Value::Null);

        for pol in ["ask", "allow", "deny"] {
            let p = set_mcp_policy_at(&path, pol).unwrap();
            assert_eq!(p["mcp_write_policy"], pol);
        }
        assert!(set_mcp_policy_at(&path, "bogus").is_err());
        let audits = read_recent_mcp_audit_in(dir.path(), 5);
        assert_eq!(audits.len(), 3);
    }
}
