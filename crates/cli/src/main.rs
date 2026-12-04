mod mcp;
mod ops;

use std::process::ExitCode;

use netd_profiles::{detect_rule_shadows, test_route_target};
use netd_protocol::{Command, PIPE_PATH, Request, Response, request};
use serde_json::json;

const USAGE: &str = "\
Usage:
  netd-cli [--json] <start|stop|status|recover|diagnostics|connections|logs>
  netd-cli [--json] nodes
  netd-cli [--json] switch <node-id-or-name>
  netd-cli [--json] mode <rule|global|direct>
  netd-cli [--json] route <test <target> | groups | lock <group> | unlock <group> | shadows>
  netd-cli [--json] mcp-policy <deny|allow>
  netd-cli mcp";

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
                        "host": n.host,
                        "port": n.port,
                        "active": active == Some(n.id.as_str()),
                        "latency_ms": lat,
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
                    format!(
                        "{mark} {} ({}) {}:{} [{}]",
                        n["name"].as_str().unwrap_or(""),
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
        ["route", "test", target] => {
            let Ok((_, store)) = ops::load_store() else {
                return print_err(json_mode, "failed to load profile store");
            };
            let res = test_route_target(
                target,
                &store.routing,
                &store.nodes,
                store.active_id.as_deref(),
            );
            let val = serde_json::to_value(&res).unwrap_or_else(|_| json!({}));
            let human = format!(
                "{} -> {} | {} ({}){}{}",
                res.target,
                res.action,
                res.matched_by,
                res.matched_rule,
                res.node_name
                    .as_deref()
                    .map(|n| format!(" | node={n}"))
                    .unwrap_or_default(),
                if res.exit_locked { " [EXIT-LOCK]" } else { "" }
            );
            return print_out(json_mode, &val, &human);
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
                        g.domains.len() + g.ips.len(),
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
    match request(PIPE_PATH, &Request { command }).await {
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
            match serde_json::to_string_pretty(&diagnostics) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("netd-cli: format diagnostics failed: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Response::Connections { connections }) => {
            match serde_json::to_string_pretty(&connections) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("netd-cli: format connections failed: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Response::Logs { entries }) => match serde_json::to_string_pretty(&entries) {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("netd-cli: format logs failed: {error}");
                ExitCode::FAILURE
            }
        },
        Ok(Response::Error { message }) => print_err(false, &message),
        Err(error) => print_err(json_mode, &format!("IPC request to Netd failed: {error}")),
    }
}
