use std::io::{self, BufRead, Read, Write};

use netd_profiles::{detect_rule_shadows, test_route_target};
use netd_protocol::{Command, PIPE_PATH, Request, Response, request};
use serde_json::{Value, json};

use crate::ops;

const PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_MCP_LINE_BYTES: usize = 64 * 1024;

fn read_bounded_stdin_line() -> io::Result<Option<String>> {
    let stdin = io::stdin();
    let mut handle = stdin.lock();
    let mut buf = Vec::new();
    let n = handle
        .by_ref()
        .take((MAX_MCP_LINE_BYTES + 1) as u64)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_MCP_LINE_BYTES {
        let mut discard = Vec::new();
        let _ = handle.read_until(b'\n', &mut discard);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "MCP JSON-RPC message exceeds 64 KiB limit",
        ));
    }
    let line = String::from_utf8(buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(line))
}

pub async fn serve_stdio() -> io::Result<()> {
    let mut stdout = io::stdout();

    loop {
        let next = tokio::task::spawn_blocking(read_bounded_stdin_line)
            .await
            .map_err(io::Error::other)?;
        let line = match next {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {error}") }
                });
                write_json_line(&mut stdout, &err)?;
                continue;
            }
            Err(error) => return Err(error),
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let message: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(error) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {error}") }
                });
                write_json_line(&mut stdout, &err)?;
                continue;
            }
        };
        if let Some(reply) = handle_message(&message).await {
            write_json_line(&mut stdout, &reply)?;
        }
    }
    Ok(())
}

fn write_json_line(stdout: &mut io::Stdout, value: &Value) -> io::Result<()> {
    let text = serde_json::to_string(value).map_err(io::Error::other)?;
    writeln!(stdout, "{text}")?;
    stdout.flush()
}

fn tool_ok(id: Value, payload: &Value) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": text }],
            "isError": false
        }
    })
}

fn tool_err(id: Value, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": message.into() }],
            "isError": true
        }
    })
}

fn check_write_allowed(tool: &str) -> Result<(), String> {
    let (_, store) = ops::load_store()?;
    if store.routing.mcp_write_policy.eq_ignore_ascii_case("allow") {
        Ok(())
    } else {
        ops::append_mcp_audit(tool, "DENIED", "mcp_write_policy != allow");
        Err(format!(
            "MCP write tool `{tool}` is blocked by policy (current: {}). Ask the user to run `netd-cli mcp-policy allow` in their own terminal if they wish to permit agent writes.",
            store.routing.mcp_write_policy
        ))
    }
}

async fn handle_message(msg: &Value) -> Option<Value> {
    let Some(obj) = msg.as_object() else {
        return Some(json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": { "code": -32600, "message": "invalid request: expected JSON object" }
        }));
    };
    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return id.map(|req_id| {
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32600, "message": "invalid request: missing method" }
            })
        });
    };

    // JSON-RPC notifications have no id and expect no response.
    let id = id?;

    let response = match method {
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "netd-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {
                        "name": "netd_status",
                        "description": "Read-only check of NetdService lifecycle phase (idle, preparing, active, restoring).",
                        "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                    },
                    {
                        "name": "netd_diagnostics",
                        "description": "Read-only diagnostics from NetdService (phase, engine, uptime, bypass routes, strict DNS, traffic bytes, sidecar restarts, last sanitized error).",
                        "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                    },
                    {
                        "name": "netd_connections",
                        "description": "Read-only list of active and recent forwarded connections (process_name, sniffed host, destination, route, tx/rx bytes).",
                        "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                    },
                    {
                        "name": "netd_logs",
                        "description": "Read-only recent sanitized warning/error log entries from NetdService (max 100 entries).",
                        "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                    },
                    {
                        "name": "netd_nodes",
                        "description": "Read-only list of imported proxy nodes, active node ID, and cached latencies (credentials redacted).",
                        "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                    },
                    {
                        "name": "netd_route_groups",
                        "description": "Read-only list of purpose-based route groups, bound actions, and per-group exit locks.",
                        "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                    },
                    {
                        "name": "netd_route_test",
                        "description": "Read-only route hit tester: evaluates which route group, rule, exit lock, and node handles a domain, URL, or IP.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "target": { "type": "string", "description": "Domain, URL, or IP address to test" }
                            },
                            "required": ["target"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "netd_route_shadows",
                        "description": "Read-only rule shadow & broken group binding analyzer.",
                        "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                    },
                    {
                        "name": "netd_switch_node",
                        "description": "Audited write tool (requires user-enabled `netd-cli mcp-policy allow`): switches active proxy node.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "node": { "type": "string", "description": "Node ID or name" }
                            },
                            "required": ["node"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "netd_set_mode",
                        "description": "Audited write tool (requires user-enabled `netd-cli mcp-policy allow`): sets routing mode (rule, global, direct).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "mode": { "type": "string", "enum": ["rule", "global", "direct"] }
                            },
                            "required": ["mode"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "netd_set_group_lock",
                        "description": "Audited write tool (requires user-enabled `netd-cli mcp-policy allow`): enables or disables exit lock on a route group.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "group_id": { "type": "string" },
                                "locked": { "type": "boolean" }
                            },
                            "required": ["group_id", "locked"],
                            "additionalProperties": false
                        }
                    }
                ]
            }
        }),
        "tools/call" => {
            let params = msg.get("params");
            let name = params
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let args = params.and_then(|p| p.get("arguments"));
            match name {
                "netd_status" | "netd_diagnostics" | "netd_connections" | "netd_logs" => {
                    let command = match name {
                        "netd_status" => Command::Status,
                        "netd_diagnostics" => Command::Diagnostics,
                        "netd_connections" => Command::Connections,
                        _ => Command::Logs,
                    };
                    match request(PIPE_PATH, &Request { command }).await {
                        Ok(resp) => {
                            let is_err = matches!(resp, Response::Error { .. });
                            let text = serde_json::to_string_pretty(&resp)
                                .unwrap_or_else(|_| "{}".to_owned());
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{ "type": "text", "text": text }],
                                    "isError": is_err
                                }
                            })
                        }
                        Err(error) => tool_err(id, format!("IPC failed: {error}")),
                    }
                }
                "netd_nodes" => match ops::load_store() {
                    Ok((_, store)) => {
                        let nodes: Vec<_> = store
                            .nodes
                            .iter()
                            .map(|n| {
                                json!({
                                    "id": n.id,
                                    "name": n.name,
                                    "protocol": n.protocol_label(),
                                    "host": n.host,
                                    "port": n.port,
                                    "active": store.active_id.as_deref() == Some(n.id.as_str()),
                                    "latency_ms": store.routing.node_latencies.get(&n.id).copied(),
                                    "is_udp": n.is_udp_protocol(),
                                    "requires_singbox": n.kind.requires_singbox(),
                                    "dialer_proxy_id": n.dialer_proxy_id,
                                })
                            })
                            .collect();
                        tool_ok(id, &json!({ "active_id": store.active_id, "nodes": nodes }))
                    }
                    Err(e) => tool_err(id, e),
                },
                "netd_route_groups" => match ops::load_store() {
                    Ok((_, store)) => tool_ok(
                        id,
                        &json!({
                            "routing_mode": store.routing.routing_mode,
                            "mcp_write_policy": store.routing.mcp_write_policy,
                            "route_groups": store.routing.route_groups,
                        }),
                    ),
                    Err(e) => tool_err(id, e),
                },
                "netd_route_test" => {
                    let target = args
                        .and_then(|a| a.get("target"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if target.is_empty() {
                        tool_err(id, "missing required argument: target")
                    } else {
                        match ops::load_store() {
                            Ok((_, store)) => {
                                let res = test_route_target(
                                    target,
                                    &store.routing,
                                    &store.nodes,
                                    store.active_id.as_deref(),
                                );
                                tool_ok(id, &serde_json::to_value(res).unwrap_or_else(|_| json!({})))
                            }
                            Err(e) => tool_err(id, e),
                        }
                    }
                }
                "netd_route_shadows" => match ops::load_store() {
                    Ok((_, store)) => {
                        let list = detect_rule_shadows(&store.routing, &store.nodes);
                        tool_ok(id, &json!({ "warnings": list }))
                    }
                    Err(e) => tool_err(id, e),
                },
                "netd_switch_node" => match check_write_allowed(name) {
                    Err(msg) => tool_err(id, msg),
                    Ok(()) => {
                        let node = args
                            .and_then(|a| a.get("node"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        match ops::switch_node(node).await {
                            Ok(v) => {
                                ops::append_mcp_audit(name, "ALLOWED", node);
                                tool_ok(id, &v)
                            }
                            Err(e) => {
                                ops::append_mcp_audit(name, "ERROR", &e);
                                tool_err(id, e)
                            }
                        }
                    }
                },
                "netd_set_mode" => match check_write_allowed(name) {
                    Err(msg) => tool_err(id, msg),
                    Ok(()) => {
                        let mode = args
                            .and_then(|a| a.get("mode"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        match ops::set_mode(mode).await {
                            Ok(v) => {
                                ops::append_mcp_audit(name, "ALLOWED", mode);
                                tool_ok(id, &v)
                            }
                            Err(e) => {
                                ops::append_mcp_audit(name, "ERROR", &e);
                                tool_err(id, e)
                            }
                        }
                    }
                },
                "netd_set_group_lock" => match check_write_allowed(name) {
                    Err(msg) => tool_err(id, msg),
                    Ok(()) => {
                        let gid = args
                            .and_then(|a| a.get("group_id"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let locked = args
                            .and_then(|a| a.get("locked"))
                            .and_then(Value::as_bool)
                            .unwrap_or(true);
                        match ops::set_group_lock(gid, locked).await {
                            Ok(v) => {
                                ops::append_mcp_audit(name, "ALLOWED", &format!("{gid}={locked}"));
                                tool_ok(id, &v)
                            }
                            Err(e) => {
                                ops::append_mcp_audit(name, "ERROR", &e);
                                tool_err(id, e)
                            }
                        }
                    }
                },
                _ => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": format!("unknown tool: {name}") }
                }),
            }
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("method not found: {method}") }
        }),
    };
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mcp_lists_tools_enforces_write_policy_and_protocol_rules() {
        let init = handle_message(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
            .await
            .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "netd-mcp");

        let list = handle_message(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
            .await
            .unwrap();
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 11);
        assert!(tools.iter().any(|t| t["name"] == "netd_route_test"));
        assert!(tools.iter().any(|t| t["name"] == "netd_switch_node"));

        let unknown = handle_message(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "netd_start"}}))
            .await
            .unwrap();
        assert_eq!(unknown["error"]["code"], -32602);

        let ping = handle_message(&json!({"jsonrpc": "2.0", "id": 4, "method": "ping"}))
            .await
            .unwrap();
        assert_eq!(ping["result"], json!({}));

        let invalid = handle_message(&json!({"jsonrpc": "2.0", "id": 5}))
            .await
            .unwrap();
        assert_eq!(invalid["error"]["code"], -32600);

        // Notifications must not emit a response.
        assert!(
            handle_message(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
                .await
                .is_none()
        );
    }
}
