use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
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

pub async fn apply_store_to_daemon(store: &ProfileStore) -> Result<String, String> {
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
        Ok(_) => Ok("applied".to_owned()),
        Err(e) => Ok(format!("saved locally (NetdService offline: {e})")),
    }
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
    store
        .save_if_unchanged(&path, &previous)
        .map_err(|e| format!("failed to save profiles: {e}"))?;
    let apply_status = apply_store_to_daemon(&store).await?;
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
    store
        .save_if_unchanged(&path, &previous)
        .map_err(|e| format!("failed to save profiles: {e}"))?;
    let apply_status = apply_store_to_daemon(&store).await?;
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
    store
        .save_if_unchanged(&path, &previous)
        .map_err(|e| format!("failed to save profiles: {e}"))?;
    let apply_status = apply_store_to_daemon(&store).await?;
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

pub fn append_mcp_audit(tool: &str, outcome: &str, detail: &str) {
    let Ok(store_path) = default_store_path() else {
        return;
    };
    let Some(dir) = store_path.parent() else {
        return;
    };
    let _ = fs::create_dir_all(dir);
    let log_path = dir.join("mcp-audit.log");
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(file, "{ts}\t{tool}\t{outcome}\t{detail}");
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
        let opts = build_daemon_render_options(&prefs);
        assert_eq!(opts.dns_server, "https://1.1.1.1/dns-query");
        assert!(opts.fake_ip);
        assert_eq!(opts.fake_ip_excludes, vec!["corp.internal".to_owned()]);
        assert_eq!(opts.dns_proxy_port, Some(10553));
    }
}
