use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use netd_profiles::{
    ProfileStore, RenderOptions, RouteMode, default_store_path, render_node_configs_with_nodes,
};
use netd_protocol::{Command, PIPE_PATH, Request, Response, request};
use serde_json::{Value, json};

pub fn load_store() -> Result<(PathBuf, ProfileStore), String> {
    let path = default_store_path().map_err(|e| format!("failed to resolve store path: {e}"))?;
    let store = ProfileStore::load(&path).map_err(|e| format!("failed to load profiles: {e}"))?;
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
        dns_proxy_port: Some(10553),
        singbox_ruleset_dir: Some(r"C:\ProgramData\Netd\sidecars".to_owned()),
        singbox_managed_rulesets: true,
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
    match request(
        PIPE_PATH,
        &Request {
            command: Command::ApplyConfig {
                netd_toml: rendered.netd_toml,
                xray_json: rendered.xray_json,
                restart_if_active: true,
            },
        },
    )
    .await
    {
        Ok(Response::Ok { phase }) => Ok(format!("applied to NetdService (phase: {phase})")),
        Ok(Response::Error { message }) => Err(format!("NetdService rejected config: {message}")),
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

pub async fn switch_node(query: &str) -> Result<Value, String> {
    let q = query.trim();
    if q.is_empty() {
        return Err("node id or name cannot be empty".to_owned());
    }
    let (path, previous) = load_store()?;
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
    let apply_status = save_and_apply(&path, &previous, &store).await?;
    Ok(json!({
        "active_id": target.id,
        "name": target.name,
        "host": target.host,
        "port": target.port,
        "apply": apply_status,
    }))
}

pub async fn set_mode(mode: &str) -> Result<Value, String> {
    let m = mode.trim().to_ascii_lowercase();
    if !matches!(m.as_str(), "rule" | "global" | "direct") {
        return Err("mode must be one of: rule, global, direct".to_owned());
    }
    let (path, previous) = load_store()?;
    let mut store = previous.clone();
    store.routing.routing_mode = m.clone();
    store.routing.bypass_cn = m == "rule";
    let apply_status = save_and_apply(&path, &previous, &store).await?;
    Ok(json!({
        "routing_mode": m,
        "apply": apply_status,
    }))
}

pub async fn set_group_lock(group_id: &str, locked: bool) -> Result<Value, String> {
    let gid = group_id.trim();
    let (path, previous) = load_store()?;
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
    let apply_status = save_and_apply(&path, &previous, &store).await?;
    Ok(json!({
        "group_id": id,
        "name": name,
        "exit_lock": locked,
        "apply": apply_status,
    }))
}

pub fn set_mcp_policy(policy: &str) -> Result<Value, String> {
    let p = policy.trim().to_ascii_lowercase();
    if !matches!(p.as_str(), "deny" | "allow") {
        return Err("mcp-policy must be `deny` or `allow`".to_owned());
    }
    let (path, previous) = load_store()?;
    let mut store = previous.clone();
    store.routing.mcp_write_policy = p.clone();
    store
        .save_if_unchanged(&path, &previous)
        .map_err(|e| format!("failed to save profiles: {e}"))?;
    Ok(json!({ "mcp_write_policy": p }))
}

const MCP_AUDIT_MAX_BYTES: u64 = 1_048_576;

pub fn sanitize_audit_field(raw: &str, max_len: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() || c == '\t' { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= max_len {
        return trimmed.to_owned();
    }
    let mut end = max_len;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

pub fn append_mcp_audit(tool: &str, outcome: &str, detail: &str) {
    let Ok(store_path) = default_store_path() else {
        return;
    };
    let Some(dir) = store_path.parent() else {
        return;
    };
    let _ = fs::create_dir_all(dir);
    let log_path = dir.join("mcp-audit.log");
    if let Ok(meta) = fs::metadata(&log_path) {
        if meta.len() >= MCP_AUDIT_MAX_BYTES {
            let backup = dir.join("mcp-audit.log.1");
            let _ = fs::remove_file(&backup);
            let _ = fs::rename(&log_path, &backup);
        }
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let safe_tool = sanitize_audit_field(tool, 64);
    let safe_outcome = sanitize_audit_field(outcome, 64);
    let safe_detail = sanitize_audit_field(detail, 512);
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(file, "{ts}\t{safe_tool}\t{safe_outcome}\t{safe_detail}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
