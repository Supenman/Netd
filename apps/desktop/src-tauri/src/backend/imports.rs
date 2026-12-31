use super::*;

pub fn import_text(text: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("{}: {e}", bi("解析路径失败", "Failed to resolve profile path")))?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        store.import_text(&text)?;
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
}

pub fn import_url(url: String) -> Result<ProfileStore, String> {
    let proxy = active_http_proxy();
    let (_, traffic, nodes, _, _, _, _) = fetch_and_parse_subscription_url(&url, proxy.as_deref())
        .map_err(|e| format!("{}: {e}", bi("拉取订阅失败", "Failed to fetch subscription")))?;
    let path = default_store_path().map_err(|e| format!("{}: {e}", bi("解析路径失败", "Failed to resolve profile path")))?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        let sub = store.upsert_subscription_meta("", &url, traffic)?;
        let mut sourced = nodes;
        for node in &mut sourced {
            node.source_id = Some(sub.id.clone());
        }
        store.nodes.retain(|n| n.source_id.as_deref() != Some(sub.id.as_str()));
        upsert_nodes_into(store, sourced);
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
}

pub fn refresh_all_subscriptions() -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| format!("{}: {e}", bi("解析路径失败", "Failed to resolve profile path")))?;
    let store = ProfileStore::load(&path).map_err(|e| e.to_string())?;
    if store.subscriptions.is_empty() {
        return Err(bi("尚未保存任何订阅链接", "No saved subscription URLs yet").to_owned());
    }
    let proxy = active_http_proxy();
    let mut succeeded = Vec::new();
    let mut failed = Vec::new();
    for sub in store.subscriptions {
        match prepare_subscription_refresh(sub, proxy.as_deref()) {
            Ok(update) => succeeded.push(update),
            Err(err) => failed.push(err.to_string()),
        }
    }
    if succeeded.is_empty() {
        return Err(failed.join(bi("；", "; ")));
    }
    if !failed.is_empty() {
        eprintln!("partial subscription refresh failures: {}", failed.join("; "));
    }
    ProfileStore::edit(&path, |store| {
        for update in succeeded {
            if let Err(err) = apply_subscription_refresh(store, update) {
                eprintln!("skipping stale subscription refresh: {err}");
            }
        }
        Ok(())
    }).map(|(store, ())| store).map_err(|e| e.to_string())
}

pub(crate) fn upsert_nodes_into(store: &mut ProfileStore, nodes: Vec<NodeProfile>) {
    for node in nodes {
        if let Some(existing) = store.nodes.iter_mut().find(|n| n.id == node.id) {
            *existing = node;
        } else {
            store.nodes.push(node);
        }
    }
    if store.active_id.is_none() {
        store.active_id = store.nodes.first().map(|n| n.id.clone());
    }
}

pub(crate) fn merge_clash_route_groups(store: &mut ProfileStore, groups: Vec<RouteGroup>) -> usize {
    let count = groups.len();
    for g in groups {
        if let Some(existing) = store.routing.route_groups.iter_mut().find(|x| x.id == g.id) {
            existing.domains = g.domains;
            existing.ips = g.ips;
            existing.apps = g.apps;
            existing.ports = g.ports;
            existing.name = g.name;
            existing.candidate_node_ids = g.candidate_node_ids;
            existing.node_filter = g.node_filter;
            existing.probe_url = g.probe_url;
            existing.tolerance_ms = g.tolerance_ms;
        } else {
            store.routing.route_groups.push(g);
        }
    }
    count
}

type ParsedSubPayload = (
    Vec<NodeProfile>,
    Vec<String>,
    std::collections::HashMap<String, Vec<String>>,
    usize,
    Vec<String>,
);

pub(crate) fn parse_clash_and_providers(
    body: &str,
    proxy: Option<&str>,
) -> Result<ParsedSubPayload, String> {
    let provider_report = if body.contains("proxy-providers:") || body.contains("\"proxy-providers\"") {
        netd_profiles::expand_clash_proxy_providers(body, proxy)
    } else {
        netd_profiles::ClashProxyProviderReport::default()
    };
    let (mut nodes, mut skipped) = match parse_subscription_with_report(body) {
        Ok(res) => res,
        Err(_) if !provider_report.imported_nodes.is_empty() => (Vec::new(), Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    let mut seen_ids: std::collections::HashSet<String> =
        nodes.iter().map(|n| n.id.clone()).collect();
    for pnode in provider_report.imported_nodes {
        if seen_ids.insert(pnode.id.clone()) {
            nodes.push(pnode);
        }
    }
    for skip in provider_report.skipped_protocols {
        if !skipped.contains(&skip) {
            skipped.push(skip);
        }
    }
    Ok((
        nodes,
        skipped,
        provider_report.provider_node_names,
        provider_report.provider_names.len(),
        provider_report.failed_providers,
    ))
}

/// Fetches a subscription URL with the default `ClashMeta/1.18` UA, and if the
/// server responds with HTTP 4xx or a payload that yields no usable nodes (e.g.
/// airports tuned specifically for Clash Verge / Mihomo / v2rayN / sing-box),
/// automatically retries with compatible client User-Agents.
pub(crate) fn fetch_and_parse_subscription_url(
    url: &str,
    proxy: Option<&str>,
) -> Result<
    (
        String,
        Option<SubscriptionTraffic>,
        Vec<NodeProfile>,
        Vec<String>,
        std::collections::HashMap<String, Vec<String>>,
        usize,
        Vec<String>,
    ),
    String,
> {
    const FALLBACK_UAS: [&str; 4] = [
        "clash-verge/v2.0.3",
        "mihomo/1.19.0",
        "v2rayN/6.50",
        "sing-box/1.11.0",
    ];
    let (primary_err, primary_traffic) = match fetch_subscription_with_meta_proxy(url, proxy) {
        Ok(primary) => match parse_clash_and_providers(&primary.body, proxy) {
            Ok((nodes, skipped, provider_node_names, provider_count, provider_failed)) => {
                return Ok((
                    primary.body,
                    primary.traffic,
                    nodes,
                    skipped,
                    provider_node_names,
                    provider_count,
                    provider_failed,
                ));
            }
            Err(err) => (err, primary.traffic),
        },
        Err(err) => {
            let msg = err.to_string();
            // Only retry alternative User-Agents on HTTP 4xx rejection (fast server response),
            // not on network/DNS/timeout errors where retrying would multiply latency.
            if !(msg.contains("HTTP 400") || msg.contains("HTTP 403") || msg.contains("HTTP 406")) {
                return Err(msg);
            }
            (msg, None)
        }
    };
    for ua in FALLBACK_UAS {
        if let Ok(alt) = netd_profiles::fetch_subscription_with_meta_proxy_ua(url, proxy, ua) {
            if let Ok((nodes, skipped, provider_node_names, provider_count, provider_failed)) =
                parse_clash_and_providers(&alt.body, proxy)
            {
                return Ok((
                    alt.body,
                    alt.traffic.or(primary_traffic),
                    nodes,
                    skipped,
                    provider_node_names,
                    provider_count,
                    provider_failed,
                ));
            }
        }
    }
    Err(primary_err)
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ImportOutcome {
    pub store: ProfileStore,
    pub imported_count: usize,
    pub imported_groups: usize,
    pub skipped_protocols: Vec<String>,
    pub mapped_load_balance_groups: Vec<String>,
    pub unsupported_render_nodes: Vec<String>,
}

struct PreparedImport {
    text: String,
    nodes: Vec<NodeProfile>,
    skipped_protocols: Vec<String>,
    subscription: Option<(String, Option<SubscriptionTraffic>)>,
    provider_node_names: std::collections::HashMap<String, Vec<String>>,
    provider_count: usize,
    provider_failed: Vec<String>,
}

#[derive(PartialEq, serde::Serialize)]
struct ImportRoutes {
    source_groups: Vec<ClashProxyGroup>,
    groups: Vec<ImportRoute>,
    skipped_rules: Vec<String>,
    has_rule_providers: bool,
    mapped_load_balance_groups: Vec<String>,
}

#[derive(PartialEq, serde::Serialize)]
struct ImportRoute {
    group: RouteGroup,
    existing: Option<RouteGroup>,
    exit: Option<String>,
}

#[derive(serde::Serialize)]
pub struct ImportPreview {
    ticket: u32,
    node_count: usize,
    skipped_protocols: Vec<String>,
    unsupported_render_nodes: Vec<String>,
    routes: Option<ImportRoutes>,
    provider_count: usize,
    provider_failed: Vec<String>,
}

static PENDING_IMPORT: Mutex<Option<(ImportPreview, PreparedImport)>> = Mutex::new(None);
static IMPORT_TICKET: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

impl PreparedImport {
    fn add_nodes(&self, store: &mut ProfileStore, include_routes: Option<bool>) -> Result<(), String> {
        let mut nodes = self.nodes.clone();
        if let Some((url, traffic)) = &self.subscription {
            let sub = store
                .upsert_subscription_meta("", url, traffic.clone())
                .map_err(|e| e.to_string())?;
            if let Some(setting) = include_routes {
                if let Some(saved) = store.subscriptions.iter_mut().find(|s| s.id == sub.id) {
                    saved.import_route_groups = setting;
                }
            }
            for node in &mut nodes {
                node.source_id = Some(sub.id.clone());
            }
            store.nodes.retain(|n| n.source_id.as_deref() != Some(sub.id.as_str()));
        }
        upsert_nodes_into(store, nodes);
        if store.active_id.as_ref().is_some_and(|id| !store.nodes.iter().any(|n| &n.id == id)) {
            store.active_id = store
                .nodes
                .iter()
                .find(|node| node.is_render_supported())
                .or_else(|| store.nodes.first())
                .map(|node| node.id.clone());
        }
        Ok(())
    }

    fn routes(&self, store: &ProfileStore) -> Option<ImportRoutes> {
        let report = netd_profiles::inspect_clash_routes_with_providers(
            &self.text,
            &store.nodes,
            &self.provider_node_names,
        );
        if report.source_groups.is_empty() && report.skipped_rules.is_empty()
            && !report.has_rule_providers
        {
            return None;
        }
        let groups = report.groups.into_iter().map(|group| {
            let existing = store.routing.route_groups.iter().find(|g| g.id == group.id).cloned();
            let effective = existing.as_ref().unwrap_or(&group);
            let exit = match &effective.action {
                GroupAction::Node(id) => store.nodes.iter().find(|n| &n.id == id).map(|n| n.name.clone()),
                _ => None,
            };
            ImportRoute { group, existing, exit }
        }).collect();
        Some(ImportRoutes {
            source_groups: report.source_groups,
            groups,
            skipped_rules: report.skipped_rules,
            has_rule_providers: report.has_rule_providers,
            mapped_load_balance_groups: report.mapped_load_balance_groups,
        })
    }
}

pub fn prepare_import(input: String, is_url: bool) -> Result<serde_json::Value, String> {
    let proxy = active_http_proxy();
    let (body, subscription, nodes, skipped_protocols, provider_node_names, provider_count, provider_failed) = if is_url {
        let (raw_body, traffic, nodes, skipped, pnames, pcount, pfailed) =
            fetch_and_parse_subscription_url(&input, proxy.as_deref())?;
        let expanded = if (raw_body.contains("rule-providers:") || raw_body.contains("\"rule-providers\""))
            && raw_body.contains("RULE-SET,")
        {
            netd_profiles::expand_clash_rule_providers(&raw_body, proxy.as_deref()).0
        } else {
            raw_body
        };
        (expanded, Some((input, traffic)), nodes, skipped, pnames, pcount, pfailed)
    } else {
        let expanded = if (input.contains("rule-providers:") || input.contains("\"rule-providers\""))
            && input.contains("RULE-SET,")
        {
            netd_profiles::expand_clash_rule_providers(&input, proxy.as_deref()).0
        } else {
            input
        };
        let (nodes, skipped, pnames, pcount, pfailed) =
            parse_clash_and_providers(&expanded, proxy.as_deref())?;
        (expanded, None, nodes, skipped, pnames, pcount, pfailed)
    };
    let prepared = PreparedImport {
        text: body,
        nodes,
        skipped_protocols,
        subscription,
        provider_node_names,
        provider_count,
        provider_failed,
    };
    let path = default_store_path().map_err(|e| e.to_string())?;
    let mut store = ProfileStore::load(&path).map_err(|e| e.to_string())?;
    prepared.add_nodes(&mut store, None)?;
    let ticket = IMPORT_TICKET.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let unsupported_render_nodes: Vec<String> = prepared
        .nodes
        .iter()
        .filter(|n| !n.is_render_supported())
        .map(|n| n.name.clone())
        .collect();
    let preview = ImportPreview {
        ticket,
        node_count: prepared.nodes.len(),
        skipped_protocols: prepared.skipped_protocols.clone(),
        unsupported_render_nodes,
        routes: prepared.routes(&store),
        provider_count: prepared.provider_count,
        provider_failed: prepared.provider_failed.clone(),
    };
    let response = serde_json::to_value(&preview).map_err(|e| e.to_string())?;
    *PENDING_IMPORT.lock().map_err(|e| e.to_string())? = Some((preview, prepared));
    Ok(response)
}

pub fn finish_import(ticket: u32, include_routes: Option<bool>) -> Result<Option<ImportOutcome>, String> {
    let mut pending = PENDING_IMPORT.lock().map_err(|e| e.to_string())?;
    let (preview, prepared) = pending.as_ref().filter(|(preview, _)| preview.ticket == ticket)
        .ok_or_else(|| bi("导入预览已失效，请重新导入", "Import preview expired; please re-import").to_owned())?;
    let Some(include_routes) = include_routes else {
        *pending = None;
        return Ok(None);
    };
    let mapped_load_balance_groups = if include_routes {
        preview
            .routes
            .as_ref()
            .map(|r| r.mapped_load_balance_groups.clone())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let unsupported_render_nodes = preview.unsupported_render_nodes.clone();
    let path = default_store_path().map_err(|e| e.to_string())?;
    let (store, imported_groups) = ProfileStore::edit(&path, |store| {
        prepared.add_nodes(store, Some(include_routes)).map_err(std::io::Error::other)?;
        let imported_groups = if include_routes {
            let routes = prepared.routes(store);
            if routes != preview.routes {
                return Err(std::io::Error::other(bi(
                    "预览后相关配置已更改，请重新预览",
                    "Configuration changed after preview; please re-preview",
                )));
            }
            let groups = netd_profiles::extract_clash_route_groups_with_providers(
                &prepared.text,
                &store.nodes,
                &prepared.provider_node_names,
            );
            merge_clash_route_groups(store, groups)
        } else {
            0
        };
        Ok(imported_groups)
    }).map_err(|e| e.to_string())?;
    let outcome = ImportOutcome {
        store,
        imported_count: prepared.nodes.len(),
        imported_groups,
        skipped_protocols: prepared.skipped_protocols.clone(),
        mapped_load_balance_groups,
        unsupported_render_nodes,
    };
    *pending = None;
    Ok(Some(outcome))
}

pub fn update_subscription(id: String, name: String, url: String) -> Result<ProfileStore, String> {
    let path = default_store_path().map_err(|e| e.to_string())?;
    let (store, ()) = ProfileStore::edit(&path, |store| {
        store.update_subscription(&id, &name, &url)?;
        Ok(())
    }).map_err(|e| e.to_string())?;
    Ok(store)
}

pub(crate) struct SubscriptionRefresh {
    pub(crate) source: netd_profiles::SubscriptionSource,
    pub(crate) nodes: Vec<NodeProfile>,
    pub(crate) skipped: Vec<String>,
    pub(crate) rules: Option<String>,
    pub(crate) traffic: Option<SubscriptionTraffic>,
    pub(crate) provider_node_names: std::collections::HashMap<String, Vec<String>>,
}

pub(crate) fn prepare_subscription_refresh(
    source: netd_profiles::SubscriptionSource,
    proxy: Option<&str>,
) -> std::io::Result<SubscriptionRefresh> {
    let (body, traffic, nodes, skipped, provider_node_names, _, _) =
        fetch_and_parse_subscription_url(&source.url, proxy).map_err(|error| {
            std::io::Error::other(if ui_is_en() {
                format!("Failed to refresh {}: {error}", source.name)
            } else {
                format!("刷新 {} 失败: {error}", source.name)
            })
        })?;
    let rules = if source.import_route_groups {
        netd_profiles::expand_clash_rule_providers_for_refresh(&body, proxy)
    } else {
        None
    };
    Ok(SubscriptionRefresh {
        source,
        nodes,
        skipped,
        rules,
        traffic,
        provider_node_names,
    })
}

pub(crate) fn apply_subscription_refresh(
    store: &mut ProfileStore,
    mut update: SubscriptionRefresh,
) -> std::io::Result<(usize, usize, Vec<String>)> {
    let source = store.subscriptions.iter_mut().find(|sub| sub.id == update.source.id)
        .filter(|sub| sub.url == update.source.url
            && sub.last_updated_secs == update.source.last_updated_secs
            && sub.traffic == update.source.traffic)
        .ok_or_else(|| {
            std::io::Error::other(bi(
                "订阅已被删除或更新，请重新刷新",
                "Subscription was removed or updated; please refresh again",
            ))
        })?;
    let import_routes = source.import_route_groups;
    source.last_updated_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        .max(source.last_updated_secs.saturating_add(1));
    if update.traffic.is_some() {
        source.traffic = update.traffic;
    }
    store.nodes.retain(|node| node.source_id.as_deref() != Some(update.source.id.as_str()));
    // A matching ID may already belong to a manual node or another subscription.
    let existing_ids: std::collections::HashSet<&str> =
        store.nodes.iter().map(|node| node.id.as_str()).collect();
    update.nodes.retain(|node| !existing_ids.contains(node.id.as_str()));
    let imported_count = update.nodes.len();
    for node in &mut update.nodes {
        node.source_id = Some(update.source.id.clone());
    }
    upsert_nodes_into(store, update.nodes);
    let live_ids: std::collections::HashSet<String> =
        store.nodes.iter().map(|node| node.id.clone()).collect();
    let live_names_lower: std::collections::HashSet<String> =
        store.nodes.iter().map(|node| node.name.trim().to_ascii_lowercase()).collect();
    store.pinned_ids.retain(|id| live_ids.contains(id));
    store.routing.node_latencies.retain(|id, _| live_ids.contains(id));
    for group in &mut store.routing.route_groups {
        group.candidate_node_ids.retain(|id| live_ids.contains(id));
    }
    for node in &mut store.nodes {
        if let Some(dp) = node.dialer_proxy_id.as_deref() {
            if !live_ids.contains(dp) && !live_names_lower.contains(&dp.trim().to_ascii_lowercase()) {
                node.dialer_proxy_id = None;
            }
        }
    }
    if store.active_id.as_ref().is_some_and(|id| !live_ids.contains(id)) {
        store.active_id = store
            .nodes
            .iter()
            .find(|node| node.is_render_supported())
            .or_else(|| store.nodes.first())
            .map(|node| node.id.clone());
    }
    let imported_groups = if let Some(rules) = update.rules.filter(|_| import_routes) {
        let groups = netd_profiles::extract_clash_route_groups_with_providers(
            &rules,
            &store.nodes,
            &update.provider_node_names,
        );
        merge_clash_route_groups(store, groups)
    } else {
        0
    };
    Ok((imported_count, imported_groups, update.skipped))
}

pub fn refresh_one_subscription(id: String) -> Result<ImportOutcome, String> {
    let path = default_store_path().map_err(|e| e.to_string())?;
    let source = ProfileStore::load(&path).map_err(|e| e.to_string())?
        .subscriptions.into_iter().find(|sub| sub.id == id)
        .ok_or_else(|| bi("未找到该订阅源", "Subscription not found").to_owned())?;
    let proxy = active_http_proxy();
    let update = prepare_subscription_refresh(source, proxy.as_deref()).map_err(|e| e.to_string())?;
    let unsupported_render_nodes: Vec<String> = update
        .nodes
        .iter()
        .filter(|n| !n.is_render_supported())
        .map(|n| n.name.clone())
        .collect();
    let import_routes = update.source.import_route_groups;
    let rules_snapshot = update.rules.clone();
    let provider_names_snapshot = update.provider_node_names.clone();
    let (store, (imported_count, imported_groups, skipped_protocols)) =
        ProfileStore::edit(&path, |store| apply_subscription_refresh(store, update))
            .map_err(|e| e.to_string())?;
    let mapped_load_balance_groups = if import_routes && let Some(rules) = rules_snapshot.as_deref() {
        netd_profiles::inspect_clash_routes_with_providers(
            rules,
            &store.nodes,
            &provider_names_snapshot,
        )
        .mapped_load_balance_groups
    } else {
        Vec::new()
    };
    Ok(ImportOutcome {
        store,
        imported_count,
        imported_groups,
        skipped_protocols,
        mapped_load_balance_groups,
        unsupported_render_nodes,
    })
}
