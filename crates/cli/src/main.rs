mod mcp;
mod ops;

use std::process::ExitCode;

use netd_profiles::{detect_rule_shadows, test_route_target_with_app};
use netd_protocol::{Command, ConnectionEntry, Diagnostics, LogEntry, Request, Response};
use serde_json::json;

const USAGE: &str = "\
Usage:
  netd-cli [--help | -h | --version | -V]
  netd-cli [--json] <start|stop|status|recover|diagnostics|connections|logs>
  netd-cli [--json] kill-connections [connection-id]
  netd-cli [--json] nodes
  netd-cli [--json] switch <node-id-or-name>
  netd-cli [--json] chain <node-id-or-name> <relay-id-or-name|none>
  netd-cli [--json] singbox-status
  netd-cli [--json] mode <rule|global|direct>
  netd-cli [--json] route <test <target> [--app <app>] | add <proxy|direct|block> <target> | groups | lock <group> | unlock <group> | shadows>
  netd-cli [--json] mcp-policy [deny|ask|allow]
  netd-cli [--json] mcp-pending
  netd-cli [--json] mcp-approve <approval-id>
  netd-cli [--json] profiles [list | create <name> | rename <id> <name> | switch <id> | delete <id>]
  netd-cli [--json] traffic [--days <n>] | traffic clear
  netd-cli [--json] qr [<id-or-name>] [--svg]
  netd-cli [--json] mcp-deny <approval-id>
  netd-cli [--json] mcp-audit [--limit <n>]
  netd-cli mcp";

fn format_bytes_human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    format!("{val:.1} {}", UNITS[idx])
}

fn format_diagnostics_human(d: &Diagnostics) -> String {
    let mut lines = vec![
        format!("phase:           {}", d.phase),
        format!("engine:          {}", d.engine.as_deref().unwrap_or("-")),
        format!("uptime:          {}s", d.uptime_secs),
        format!("active_sessions: {}", d.active_sessions),
        format!(
            "traffic:         tx {} / rx {}",
            format_bytes_human(d.tx_bytes),
            format_bytes_human(d.rx_bytes)
        ),
        format!(
            "protection:      strict_dns={} exit_lock={}",
            d.strict_dns, d.exit_lock
        ),
        format!(
            "state:           bypass_routes={} pending_journal={} sidecar_restarts={}",
            d.bypass_routes, d.pending_journal_changes, d.sidecar_restarts
        ),
        format!(
            "readiness:       wintun={} xray={} config={}",
            d.wintun_ready, d.xray_ready, d.config_ready
        ),
    ];
    if d.max_sessions > 0 || d.dropped_sessions > 0 {
        lines.push(format!(
            "session_limits:  max={} dropped={}",
            d.max_sessions, d.dropped_sessions
        ));
    }
    if let Some(err) = d.last_error.as_deref().filter(|s| !s.trim().is_empty()) {
        lines.push(format!("last_error:      {err}"));
    }
    lines.join("\n")
}

fn format_connections_human(conns: &[ConnectionEntry]) -> String {
    if conns.is_empty() {
        return "(no active or recent connections)".to_owned();
    }
    conns
        .iter()
        .map(|c| {
            let state = if c.active { "ACTIVE" } else { "CLOSED" };
            let proc_s = c.process_name.as_deref().unwrap_or("-");
            let target = match c.host.as_deref().filter(|h| !h.is_empty()) {
                Some(host) => format!("{host} ({})", c.destination),
                None => c.destination.clone(),
            };
            let rule_s = c
                .rule
                .as_deref()
                .or(c.route.as_deref())
                .unwrap_or("-");
            format!(
                "#{} [{}] {:<4} {:<16} {} | up {} down {} | {}",
                c.id,
                state,
                c.protocol.to_ascii_uppercase(),
                proc_s,
                target,
                format_bytes_human(c.tx_bytes),
                format_bytes_human(c.rx_bytes),
                rule_s
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_logs_human(entries: &[LogEntry]) -> String {
    if entries.is_empty() {
        return "(no log entries)".to_owned();
    }
    entries
        .iter()
        .map(|l| format!("[{}] {:<5} {}", l.timestamp_secs, l.level.to_ascii_uppercase(), l.message))
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_route_test_human(res: &netd_profiles::RouteTestResult) -> String {
    let mut header = format!(
        "{} -> {} | {} ({})",
        res.target, res.action, res.matched_by, res.matched_rule
    );
    if let Some(port) = res.port {
        header.push_str(&format!(" | port={port}"));
    }
    if let Some(app) = res.app.as_deref() {
        header.push_str(&format!(" | app={app}"));
    }
    if let Some(node) = res.node_name.as_deref() {
        header.push_str(&format!(" | node={node}"));
    }
    if res.exit_locked {
        header.push_str(" [EXIT-LOCK]");
    }
    if res.trace.is_empty() {
        return header;
    }
    let mut lines = vec![header];
    for step in &res.trace {
        let tag = match step.outcome.as_str() {
            "matched" => "MATCH ",
            "shadowed" => "SHADOW",
            "skipped" => "SKIP  ",
            _ => "MISS  ",
        };
        let mut line = format!("  [{tag}] {}", step.label);
        if let Some(rule) = step.rule.as_deref() {
            line.push_str(&format!(" · {rule}"));
        }
        if let Some(action) = step.action.as_deref() {
            line.push_str(&format!(" -> {action}"));
        }
        if let Some(note) = step.note.as_deref() {
            line.push_str(&format!(" ({note})"));
        }
        lines.push(line);
    }
    lines.join("\n")
}

fn print_out(json_mode: bool, value: &serde_json::Value, human: &str) -> ExitCode {
    if json_mode {
        match serde_json::to_string_pretty(value) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("netd-cli: format json failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!("{human}");
    }
    ExitCode::SUCCESS
}

fn print_err(json_mode: bool, msg: &str) -> ExitCode {
    if json_mode {
        println!("{}", json!({ "result": "error", "message": msg }));
    } else {
        eprintln!("netd-cli: {msg}");
    }
    ExitCode::FAILURE
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    if raw_args.len() == 1 && (raw_args[0] == "--help" || raw_args[0] == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if raw_args.len() == 1 && raw_args[0] == "mcp" {
        return match mcp::serve_stdio().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("netd-cli mcp: {error}");
                ExitCode::FAILURE
            }
        };
    }

    let mut json_mode = false;
    let mut args = Vec::with_capacity(raw_args.len());
    for a in raw_args {
        if a == "--json" {
            json_mode = true;
        } else {
            args.push(a);
        }
    }
    if args.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }

    let strs: Vec<&str> = args.iter().map(String::as_str).collect();
    match strs.as_slice() {
        ["--version"] | ["-V"] => {
            let ver = env!("CARGO_PKG_VERSION");
            return print_out(
                json_mode,
                &json!({ "name": "netd-cli", "version": ver }),
                &format!("netd-cli {ver}"),
            );
        }
        ["profiles"] | ["profiles", "list"] => {
            return match ops::profiles_list() {
                Ok(v) => {
                    let active = v["active_id"].as_str().unwrap_or("");
                    let lines: Vec<String> = v["profiles"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .map(|p| {
                                    let id = p["id"].as_str().unwrap_or("");
                                    let mark = if id == active { "*" } else { " " };
                                    format!(
                                        "{mark} {id}\t{}\tnodes={} subs={}",
                                        p["name"].as_str().unwrap_or(""),
                                        p["node_count"].as_u64().unwrap_or(0),
                                        p["subscription_count"].as_u64().unwrap_or(0),
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    print_out(json_mode, &v, &lines.join("\n"))
                }
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["profiles", "create", name] => {
            return match ops::profiles_create(name, None, false) {
                Ok(v) => print_out(
                    json_mode,
                    &v,
                    &format!("created profile set (active={})", v["active_id"].as_str().unwrap_or("")),
                ),
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["profiles", "rename", id, name] => {
            return match ops::profiles_rename(id, name) {
                Ok(v) => print_out(json_mode, &v, &format!("renamed profile `{id}` to `{name}`")),
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["profiles", "switch", id] => {
            return match ops::profiles_switch(id) {
                Ok(v) => print_out(
                    json_mode,
                    &v,
                    &format!(
                        "active profile={}; nodes={}",
                        v["active_id"].as_str().unwrap_or(""),
                        v["node_count"].as_u64().unwrap_or(0),
                    ),
                ),
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["profiles", "delete", id] => {
            return match ops::profiles_delete(id) {
                Ok(v) => print_out(
                    json_mode,
                    &v,
                    &format!(
                        "deleted profile `{id}` (active={})",
                        v["active_id"].as_str().unwrap_or("")
                    ),
                ),
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["traffic", "clear"] => {
            return match ops::traffic_clear() {
                Ok(v) => print_out(json_mode, &v, "cleared persisted traffic history"),
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["traffic", rest @ ..] => {
            let days = match rest {
                [] => 7usize,
                ["--days", raw] => match raw.parse::<usize>() {
                    Ok(n) if n > 0 => n,
                    _ => return print_err(json_mode, "invalid --days value"),
                },
                [flag] if flag.starts_with("--days=") => {
                    match flag["--days=".len()..].parse::<usize>() {
                        Ok(n) if n > 0 => n,
                        _ => return print_err(json_mode, "invalid --days value"),
                    }
                }
                _ => {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                }
            };
            return match ops::traffic_summary(days) {
                Ok(v) => {
                    let mut lines = Vec::new();
                    if let Some(arr) = v["days"].as_array() {
                        for d in arr {
                            lines.push(format!(
                                "{}\trx={}\ttx={}\ttotal={}",
                                d["date"].as_str().unwrap_or(""),
                                d["rx"].as_u64().unwrap_or(0),
                                d["tx"].as_u64().unwrap_or(0),
                                d["total"].as_u64().unwrap_or(0),
                            ));
                        }
                    }
                    lines.push(format!(
                        "total\trx={}\ttx={}\ttotal={}",
                        v["total_rx"].as_u64().unwrap_or(0),
                        v["total_tx"].as_u64().unwrap_or(0),
                        v["total"].as_u64().unwrap_or(0),
                    ));
                    print_out(json_mode, &v, &lines.join("\n"))
                }
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["qr", rest @ ..] => {
            let mut target: Option<&str> = None;
            let mut svg_mode = false;
            for arg in rest {
                if *arg == "--svg" {
                    svg_mode = true;
                } else if !arg.starts_with('-') && target.is_none() {
                    target = Some(*arg);
                } else {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                }
            }
            return match ops::export_node_qr(target) {
                Ok(v) => {
                    let human = if svg_mode {
                        v["svg"].as_str().unwrap_or("").to_owned()
                    } else {
                        format!(
                            "{} ({})\n{}\n{}",
                            v["name"].as_str().unwrap_or(""),
                            v["protocol"].as_str().unwrap_or(""),
                            v["uri"].as_str().unwrap_or(""),
                            v["ascii"].as_str().unwrap_or(""),
                        )
                    };
                    print_out(json_mode, &v, &human)
                }
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["nodes"] => {
            let Ok((_, store)) = ops::load_store() else {
                return print_err(json_mode, "failed to load profile store");
            };
            let active = store.active_id.as_deref();
            let list: Vec<_> = store
                .nodes
                .iter()
                .map(|n| {
                    let lat = store.routing.node_latencies.get(&n.id).copied();
                    json!({
                        "id": n.id,
                        "name": n.name,
                        "protocol": n.protocol_label(),
                        "host": n.host,
                        "port": n.port,
                        "active": active == Some(n.id.as_str()),
                        "latency_ms": lat,
                        "is_udp": n.is_udp_protocol(),
                        "requires_singbox": n.kind.requires_singbox(),
                        "dialer_proxy_id": n.dialer_proxy_id,
                    })
                })
                .collect();
            let human = list
                .iter()
                .map(|n| {
                    let mark = if n["active"].as_bool().unwrap_or(false) { "*" } else { " " };
                    let lat = n["latency_ms"]
                        .as_u64()
                        .map(|m| format!("{m}ms"))
                        .unwrap_or_else(|| "-".to_owned());
                    let chain = n["dialer_proxy_id"]
                        .as_str()
                        .map(|c| format!(" [via:{c}]"))
                        .unwrap_or_default();
                    format!(
                        "{mark} {} [{}] ({}) {}:{} [{}]{chain}",
                        n["name"].as_str().unwrap_or(""),
                        n["protocol"].as_str().unwrap_or(""),
                        n["id"].as_str().unwrap_or(""),
                        n["host"].as_str().unwrap_or(""),
                        n["port"].as_u64().unwrap_or(0),
                        lat
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            return print_out(
                json_mode,
                &json!({ "active_id": store.active_id, "nodes": list }),
                if human.is_empty() { "(no nodes imported)" } else { &human },
            );
        }
        ["chain", node_ref, relay_ref] => {
            return match ops::set_chain(node_ref, relay_ref).await {
                Ok(v) => {
                    let node_name = v["node_name"].as_str().unwrap_or("");
                    let human = match v["dialer_proxy_id"].as_str() {
                        Some(r) => format!("chained `{node_name}` via `{r}` ({})", v["apply"].as_str().unwrap_or("")),
                        None => format!("cleared relay chain on `{node_name}` ({})", v["apply"].as_str().unwrap_or("")),
                    };
                    print_out(json_mode, &v, &human)
                }
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["singbox-status"] => {
            #[cfg(windows)]
            let (sysproxy_ready, tun_ready, detail) = {
                let user_exe = std::env::var_os("LOCALAPPDATA")
                    .map(|d| std::path::PathBuf::from(d).join("Netd").join("sidecars").join("sing-box.exe"))
                    .is_some_and(|p| p.is_file());
                let svc_exe = std::path::Path::new(r"C:\ProgramData\Netd\sidecars\sing-box.exe").is_file();
                let svc_manifest = std::path::Path::new(r"C:\ProgramData\Netd\sidecars\sing-box.manifest.json").is_file();
                let tun = svc_exe && svc_manifest;
                (
                    user_exe || svc_exe,
                    tun,
                    format!(
                        "sing-box extension core: sysproxy={}, tun={} (install via: scripts\\service\\setup-singbox.ps1)",
                        if user_exe || svc_exe { "ready" } else { "not-installed" },
                        if tun { "ready" } else { "not-installed" }
                    ),
                )
            };
            #[cfg(not(windows))]
            let (sysproxy_ready, tun_ready, detail) = {
                use std::os::unix::fs::PermissionsExt;
                let local_sidecar = netd_profiles::default_data_dir()
                    .ok()
                    .map(|d| d.join("sidecars").join("sing-box"))
                    .is_some_and(|p| p.is_file());
                let path_bin = std::env::var_os("PATH").is_some_and(|paths| {
                    std::env::split_paths(&paths)
                        .filter(|dir| dir.is_absolute())
                        .map(|dir| dir.join("sing-box"))
                        .any(|p| {
                            p.metadata()
                                .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
                        })
                });
                let ready = local_sidecar || path_bin;
                (
                    ready,
                    false,
                    format!(
                        "sing-box extension core: local_proxy={}, tun=windows-only",
                        if ready { "ready" } else { "not-installed" }
                    ),
                )
            };
            return print_out(
                json_mode,
                &json!({
                    "sysproxy_ready": sysproxy_ready,
                    "tun_ready": tun_ready,
                }),
                &detail,
            );
        }
        ["switch", target] => {
            return match ops::switch_node(target).await {
                Ok(v) => print_out(
                    json_mode,
                    &v,
                    &format!(
                        "switched to {} ({})",
                        v["name"].as_str().unwrap_or(""),
                        v["apply"].as_str().unwrap_or("")
                    ),
                ),
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["mode", mode] => {
            return match ops::set_mode(mode).await {
                Ok(v) => print_out(
                    json_mode,
                    &v,
                    &format!(
                        "routing_mode={} ({})",
                        v["routing_mode"].as_str().unwrap_or(""),
                        v["apply"].as_str().unwrap_or("")
                    ),
                ),
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["route", "test", rest @ ..] => {
            let mut target: Option<&str> = None;
            let mut app: Option<&str> = None;
            let mut idx = 0usize;
            while idx < rest.len() {
                match rest[idx] {
                    "--app" => {
                        let Some(val) = rest.get(idx + 1).copied() else {
                            return print_err(json_mode, "missing value after --app");
                        };
                        app = Some(val);
                        idx += 2;
                    }
                    other if other.starts_with("--app=") => {
                        app = Some(&other["--app=".len()..]);
                        idx += 1;
                    }
                    other if target.is_none() => {
                        target = Some(other);
                        idx += 1;
                    }
                    _ => {
                        eprintln!("{USAGE}");
                        return ExitCode::from(2);
                    }
                }
            }
            let Some(target_str) = target.filter(|s| !s.trim().is_empty()) else {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            };
            let Ok((_, store)) = ops::load_store() else {
                return print_err(json_mode, "failed to load profile store");
            };
            let res = test_route_target_with_app(
                target_str,
                app,
                &store.routing,
                &store.nodes,
                store.active_id.as_deref(),
            );
            let val = serde_json::to_value(&res).unwrap_or_else(|_| json!({}));
            return print_out(json_mode, &val, &format_route_test_human(&res));
        }
        ["route", "add", action, target] => {
            return match ops::add_route_rule(target, action).await {
                Ok(v) => print_out(
                    json_mode,
                    &v,
                    &format!(
                        "added {} rule `{}` ({})",
                        v["action"].as_str().unwrap_or(""),
                        v["rule"].as_str().unwrap_or(""),
                        v["apply"].as_str().unwrap_or("")
                    ),
                ),
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["route", "groups"] => {
            let Ok((_, store)) = ops::load_store() else {
                return print_err(json_mode, "failed to load profile store");
            };
            let val = serde_json::to_value(&store.routing.route_groups).unwrap_or_else(|_| json!([]));
            let human = store
                .routing
                .route_groups
                .iter()
                .map(|g| {
                    format!(
                        "[{}] {} ({}) rules={} action={:?}{}",
                        if g.enabled { "ON " } else { "OFF" },
                        g.id,
                        g.name,
                        g.domains.len() + g.ips.len() + g.apps.len() + g.ports.len(),
                        g.action,
                        if g.exit_lock { " [EXIT-LOCK]" } else { "" }
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            return print_out(json_mode, &val, &human);
        }
        ["route", "lock", gid] => {
            return match ops::set_group_lock(gid, true).await {
                Ok(v) => print_out(
                    json_mode,
                    &v,
                    &format!(
                        "locked route group {} ({})",
                        v["group_id"].as_str().unwrap_or(""),
                        v["apply"].as_str().unwrap_or("")
                    ),
                ),
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["route", "unlock", gid] => {
            return match ops::set_group_lock(gid, false).await {
                Ok(v) => print_out(
                    json_mode,
                    &v,
                    &format!(
                        "unlocked route group {} ({})",
                        v["group_id"].as_str().unwrap_or(""),
                        v["apply"].as_str().unwrap_or("")
                    ),
                ),
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["route", "shadows"] => {
            let Ok((_, store)) = ops::load_store() else {
                return print_err(json_mode, "failed to load profile store");
            };
            let list = detect_rule_shadows(&store.routing, &store.nodes);
            let val = serde_json::to_value(&list).unwrap_or_else(|_| json!([]));
            let human = if list.is_empty() {
                "no rule shadow warnings".to_owned()
            } else {
                list.iter()
                    .map(|w| format!("[{}] {}", w.severity.to_uppercase(), w.message))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            return print_out(json_mode, &val, &human);
        }
        ["kill-connections"] => {
            return run_daemon_command(Command::KillConnections { id: None }, json_mode).await;
        }
        ["kill-connections", raw_id] => {
            let Ok(id) = raw_id.parse::<u64>() else {
                return print_err(json_mode, &format!("invalid connection id: {raw_id}"));
            };
            return run_daemon_command(Command::KillConnections { id: Some(id) }, json_mode).await;
        }
        ["mcp-policy"] => {
            return match ops::get_mcp_policy() {
                Ok(v) => print_out(
                    json_mode,
                    &v,
                    &format!("mcp_write_policy={}", v["mcp_write_policy"].as_str().unwrap_or("")),
                ),
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["mcp-policy", policy] => {
            return match ops::set_mcp_policy(policy) {
                Ok(v) => print_out(
                    json_mode,
                    &v,
                    &format!("mcp_write_policy={}", v["mcp_write_policy"].as_str().unwrap_or("")),
                ),
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["mcp-pending"] => {
            return match ops::list_mcp_pending() {
                Ok(list) => {
                    let now = ops::now_unix_secs();
                    let val = serde_json::to_value(&list).unwrap_or_else(|_| json!([]));
                    let human = if list.is_empty() {
                        "(no pending MCP approvals)".to_owned()
                    } else {
                        list.iter()
                            .map(|t| {
                                let rem = t.expires_at_secs.saturating_sub(now);
                                format!("{} | {} | {} (expires in {}s)", t.id, t.tool, t.summary, rem)
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    };
                    print_out(json_mode, &val, &human)
                }
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["mcp-approve", id] => {
            return match ops::decide_mcp_approval(id, true) {
                Ok(t) => print_out(
                    json_mode,
                    &serde_json::to_value(&t).unwrap_or_else(|_| json!({})),
                    &format!("approved {} ({}: {})", t.id, t.tool, t.summary),
                ),
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["mcp-deny", id] => {
            return match ops::decide_mcp_approval(id, false) {
                Ok(t) => print_out(
                    json_mode,
                    &serde_json::to_value(&t).unwrap_or_else(|_| json!({})),
                    &format!("denied {} ({}: {})", t.id, t.tool, t.summary),
                ),
                Err(e) => print_err(json_mode, &e),
            };
        }
        ["mcp-audit", rest @ ..] => {
            let mut limit = 20usize;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i] {
                    "--limit" => {
                        let Some(v) = rest.get(i + 1).and_then(|s| s.parse::<usize>().ok()) else {
                            return print_err(json_mode, "invalid integer after --limit");
                        };
                        limit = v.clamp(1, 500);
                        i += 2;
                    }
                    other if other.starts_with("--limit=") => {
                        let Ok(v) = other["--limit=".len()..].parse::<usize>() else {
                            return print_err(json_mode, "invalid integer for --limit");
                        };
                        limit = v.clamp(1, 500);
                        i += 1;
                    }
                    _ => {
                        eprintln!("{USAGE}");
                        return ExitCode::from(2);
                    }
                }
            }
            return match ops::read_mcp_audit(limit) {
                Ok(entries) => {
                    let val = serde_json::to_value(&entries).unwrap_or_else(|_| json!([]));
                    let human = if entries.is_empty() {
                        "(no MCP audit entries)".to_owned()
                    } else {
                        entries
                            .iter()
                            .map(|e| format!("[{}] {} {} {}", e.timestamp_secs, e.tool, e.outcome, e.detail))
                            .collect::<Vec<_>>()
                            .join("\n")
                    };
                    print_out(json_mode, &val, &human)
                }
                Err(e) => print_err(json_mode, &e),
            };
        }
        [cmd_arg] => {
            let Ok(command) = cmd_arg.parse::<Command>() else {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            };
            return run_daemon_command(command, json_mode).await;
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    }
}

async fn run_daemon_command(command: Command, json_mode: bool) -> ExitCode {
    match ops::daemon_request(&Request { command }).await {
        Ok(response) if json_mode => {
            match serde_json::to_string_pretty(&response) {
                Ok(text) => println!("{text}"),
                Err(error) => {
                    eprintln!("netd-cli: format response failed: {error}");
                    return ExitCode::FAILURE;
                }
            }
            match response {
                Response::Error { .. } => ExitCode::FAILURE,
                _ => ExitCode::SUCCESS,
            }
        }
        Ok(Response::Ok { phase }) => {
            println!("{phase}");
            ExitCode::SUCCESS
        }
        Ok(Response::Diagnostics { diagnostics }) => {
            println!("{}", format_diagnostics_human(&diagnostics));
            ExitCode::SUCCESS
        }
        Ok(Response::Connections { connections }) => {
            println!("{}", format_connections_human(&connections));
            ExitCode::SUCCESS
        }
        Ok(Response::ConnectionsKilled { count }) => {
            println!("killed {count} connection(s)");
            ExitCode::SUCCESS
        }
        Ok(Response::Logs { entries }) => {
            println!("{}", format_logs_human(&entries));
            ExitCode::SUCCESS
        }
        Ok(Response::Error { message }) => print_err(false, &message),
        Err(error) => print_err(json_mode, &format!("IPC request to Netd failed: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use netd_profiles::{RouteTestResult, RouteTestStep};
    use netd_protocol::Phase;

    use super::*;

    #[test]
    fn human_formatters_render_readable_summaries_for_cli_outputs() {
        assert_eq!(format_bytes_human(512), "512 B");
        assert_eq!(format_bytes_human(1536), "1.5 KiB");

        let diag = Diagnostics {
            phase: Phase::Active,
            uptime_secs: 95,
            bypass_routes: 3,
            pending_journal_changes: 0,
            last_error: None,
            strict_dns: true,
            exit_lock: false,
            sidecar_restarts: 1,
            engine: Some("xray-core".to_owned()),
            active_sessions: 4,
            tx_bytes: 2048,
            rx_bytes: 4096,
            wintun_ready: true,
            xray_ready: true,
            config_ready: true,
            max_sessions: 2048,
            dropped_sessions: 0,
        };
        let d_txt = format_diagnostics_human(&diag);
        assert!(d_txt.contains("phase:           active"));
        assert!(d_txt.contains("tx 2.0 KiB / rx 4.0 KiB"));

        let conns_empty = format_connections_human(&[]);
        assert!(conns_empty.contains("no active"));
        let conn_txt = format_connections_human(&[ConnectionEntry {
            id: 7,
            protocol: "tcp".to_owned(),
            destination: "1.2.3.4:443".to_owned(),
            active: true,
            tx_bytes: 100,
            rx_bytes: 2048,
            process_name: Some("chrome.exe".to_owned()),
            host: Some("example.com".to_owned()),
            route: Some("proxy".to_owned()),
            rule: Some("domain:example.com".to_owned()),
        }]);
        assert!(conn_txt.contains("#7 [ACTIVE] TCP"));
        assert!(conn_txt.contains("example.com (1.2.3.4:443)"));

        let logs_txt = format_logs_human(&[LogEntry {
            timestamp_secs: 1700000000,
            level: "warn".to_owned(),
            message: "test warn".to_owned(),
        }]);
        assert!(logs_txt.contains("[1700000000] WARN  test warn"));

        let rt = format_route_test_human(&RouteTestResult {
            target: "openai.com".to_owned(),
            action: "proxy".to_owned(),
            matched_by: "路由组 · AI 服务".to_owned(),
            matched_rule: "domain:openai.com".to_owned(),
            node_name: Some("US-1".to_owned()),
            exit_locked: true,
            port: Some(443),
            app: Some("chrome.exe".to_owned()),
            trace: vec![RouteTestStep {
                stage: "route_group".to_owned(),
                label: "路由组 · AI 服务".to_owned(),
                outcome: "matched".to_owned(),
                rule: Some("domain:openai.com".to_owned()),
                action: Some("proxy".to_owned()),
                note: None,
            }],
        });
        assert!(rt.contains("openai.com -> proxy"));
        assert!(rt.contains("[MATCH ] 路由组 · AI 服务"));
    }
}
