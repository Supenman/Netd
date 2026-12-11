use std::io::{self, BufRead, Read, Write};
use std::path::Path;

use netd_profiles::{
    McpApprovalDecision, RoutingPreferences, append_mcp_audit_in, apply_custom_rule,
    canonical_args_hash, default_store_path, detect_rule_shadows, list_pending_approvals,
    normalize_mcp_policy, read_recent_mcp_audit_in, request_or_consume_approval,
    test_route_target_with_app,
};
use netd_protocol::{Command, Request, Response};
use serde_json::{Map, Value, json};

use crate::ops;

const PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_MCP_LINE_BYTES: usize = 64 * 1024;

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    let n = reader
        .by_ref()
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        if !buf.ends_with(b"\n") {
            loop {
                let avail = reader.fill_buf()?;
                if avail.is_empty() {
                    break;
                }
                if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                    reader.consume(pos + 1);
                    break;
                }
                let len = avail.len();
                reader.consume(len);
            }
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "MCP JSON-RPC message exceeds 64 KiB limit",
        ));
    }
    let line =
        String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(line))
}

fn read_bounded_stdin_line() -> io::Result<Option<String>> {
    let stdin = io::stdin();
    let mut handle = stdin.lock();
    read_bounded_line(&mut handle, MAX_MCP_LINE_BYTES)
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

fn jsonrpc_err(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message.into() }
    })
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

fn tool_err_json(id: Value, payload: &Value) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": text }],
            "isError": true
        }
    })
}

fn optional_str_arg<'a>(args: Option<&'a Map<String, Value>>, key: &str) -> Result<Option<&'a str>, String> {
    let Some(map) = args else {
        return Ok(None);
    };
    let Some(val) = map.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_str()
        .map(Some)
        .ok_or_else(|| format!("invalid argument `{key}`: expected string"))
}

fn required_nonempty_str(args: Option<&Map<String, Value>>, key: &str) -> Result<String, String> {
    let s = optional_str_arg(args, key)?
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing or empty required string argument: {key}"))?;
    Ok(s.to_owned())
}

fn authorize_write(
    id: &Value,
    store_path: &Path,
    tool: &str,
    summary: &str,
    canonical_args: &str,
    approval_id: Option<&str>,
) -> Result<Option<String>, Value> {
    let store = ops::load_store_from(store_path).map_err(|e| tool_err(id.clone(), e))?;
    let policy = normalize_mcp_policy(&store.routing.mcp_write_policy).unwrap_or("deny");
    let data_dir = ops::data_dir_for(store_path);

    match policy {
        "allow" => Ok(None),
        "ask" => {
            let hash = canonical_args_hash(tool, canonical_args);
            let decision = request_or_consume_approval(
                &data_dir,
                tool,
                summary,
                &hash,
                approval_id,
                ops::now_unix_secs(),
            )
            .map_err(|e| tool_err(id.clone(), e))?;
            match decision {
                McpApprovalDecision::ApprovedAndConsumed(ticket) => Ok(Some(ticket.id)),
                McpApprovalDecision::PendingCreated(ticket)
                | McpApprovalDecision::StillPending(ticket) => {
                    append_mcp_audit_in(
                        &data_dir,
                        tool,
                        "ASK_PENDING",
                        &format!("{} {}", ticket.id, summary),
                    );
                    let _ = netd_profiles::notify_desktop_mcp_pending(&data_dir);
                    Err(tool_err_json(
                        id.clone(),
                        &json!({
                            "approval_required": true,
                            "approval_id": ticket.id,
                            "tool": ticket.tool,
                            "summary": ticket.summary,
                            "expires_at_secs": ticket.expires_at_secs,
                            "instructions": format!(
                                "Run `netd-cli mcp-approve {}` (or approve in Netd Desktop -> Settings -> Dev & Sync), then retry this tool call with approval_id.",
                                ticket.id
                            ),
                        }),
                    ))
                }
                McpApprovalDecision::Rejected(reason) => {
                    append_mcp_audit_in(&data_dir, tool, "DENIED", &reason);
                    Err(tool_err(
                        id.clone(),
                        format!("MCP approval rejected: {reason}"),
                    ))
                }
            }
        }
        _ => {
            append_mcp_audit_in(&data_dir, tool, "DENIED", "policy=deny");
            Err(tool_err(
                id.clone(),
                format!(
                    "MCP write tool `{tool}` is blocked by policy (current: deny). Ask the user to run `netd-cli mcp-policy ask` or `netd-cli mcp-policy allow` (or update the policy in Netd Desktop -> Settings -> Dev & Sync) if they wish to permit agent writes."
                ),
            ))
        }
    }
}

fn finish_write(
    id: Value,
    store_path: &Path,
    tool: &str,
    summary: &str,
    approval_used: Option<String>,
    result: Result<Value, String>,
) -> Value {
    let data_dir = ops::data_dir_for(store_path);
    match result {
        Ok(val) => {
            let (outcome, detail) = match approval_used {
                Some(tid) => ("APPROVED_EXEC", format!("{tid} {summary}")),
                None => ("ALLOWED", summary.to_owned()),
            };
            append_mcp_audit_in(&data_dir, tool, outcome, &detail);
            tool_ok(id, &val)
        }
        Err(err) => {
            append_mcp_audit_in(&data_dir, tool, "ERROR", &err);
            tool_err(id, err)
        }
    }
}

async fn handle_message(msg: &Value) -> Option<Value> {
    let path = match default_store_path() {
        Ok(p) => p,
        Err(e) => {
            let id = msg.as_object().and_then(|o| o.get("id")).cloned()?;
            return Some(tool_err(id, format!("failed to resolve store path: {e}")));
        }
    };
    handle_message_at(msg, &path).await
}

pub(crate) async fn handle_message_at(msg: &Value, store_path: &Path) -> Option<Value> {
    let Some(obj) = msg.as_object() else {
        return Some(jsonrpc_err(
            Value::Null,
            -32600,
            "invalid request: expected JSON object",
        ));
    };
    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return id.map(|req_id| {
            jsonrpc_err(req_id, -32600, "invalid request: missing method")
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
                        "description": "Read-only route hit tester & evaluation trace: evaluates which stage, route group, rule, exit lock, and node handles a domain, URL, or IP (and optional initiating app).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "target": { "type": "string", "description": "Domain, URL, or IP address (optional :port) to test" },
                                "app": { "type": "string", "description": "Optional executable name or full path (e.g. chrome.exe)" }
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
                        "name": "netd_mcp_audit",
                        "description": "Read-only view of MCP write policy (`deny` | `ask` | `allow`), pending approval tickets, and recent MCP audit log entries.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "limit": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum audit entries to return (default 20)" }
                            },
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "netd_switch_node",
                        "description": "Audited write tool (governed by `mcp_write_policy`: `deny`, `ask`, or `allow`): switches active proxy node.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "node": { "type": "string", "description": "Node ID or name" },
                                "approval_id": { "type": "string", "description": "Approved ticket ID returned when policy is `ask`" }
                            },
                            "required": ["node"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "netd_set_mode",
                        "description": "Audited write tool (governed by `mcp_write_policy`: `deny`, `ask`, or `allow`): sets routing mode (rule, global, direct).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "mode": { "type": "string", "enum": ["rule", "global", "direct"] },
                                "approval_id": { "type": "string", "description": "Approved ticket ID returned when policy is `ask`" }
                            },
                            "required": ["mode"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "netd_set_group_lock",
                        "description": "Audited write tool (governed by `mcp_write_policy`: `deny`, `ask`, or `allow`): enables or disables exit lock on a route group.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "group_id": { "type": "string" },
                                "locked": { "type": "boolean" },
                                "approval_id": { "type": "string", "description": "Approved ticket ID returned when policy is `ask`" }
                            },
                            "required": ["group_id", "locked"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "netd_add_rule",
                        "description": "Audited write tool (governed by `mcp_write_policy`: `deny`, `ask`, or `allow`): adds or moves a domain, IP, or CIDR custom routing rule (proxy, direct, block).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "target": { "type": "string", "description": "Domain, URL, prefix rule (domain:/full:/keyword:/geosite:), IP, or CIDR" },
                                "action": { "type": "string", "enum": ["proxy", "direct", "block"] },
                                "approval_id": { "type": "string", "description": "Approved ticket ID returned when policy is `ask`" }
                            },
                            "required": ["target", "action"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "netd_set_chain",
                        "description": "Audited write tool (governed by `mcp_write_policy`: `deny`, `ask`, or `allow`): binds or clears a dialer relay proxy on a node.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "node": { "type": "string", "description": "Target node ID or name" },
                                "relay": { "type": "string", "description": "Front relay node ID/name, or `none` to clear" },
                                "approval_id": { "type": "string", "description": "Approved ticket ID returned when policy is `ask`" }
                            },
                            "required": ["node", "relay"],
                            "additionalProperties": false
                        }
                    }
                ]
            }
        }),
        "tools/call" => {
            let Some(params_obj) = obj.get("params").and_then(Value::as_object) else {
                return Some(jsonrpc_err(
                    id,
                    -32602,
                    "invalid params: expected object with tool name",
                ));
            };
            let Some(name) = params_obj
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Some(jsonrpc_err(
                    id,
                    -32602,
                    "invalid params: missing non-empty tool name",
                ));
            };
            let args_map = match params_obj.get("arguments") {
                None | Some(Value::Null) => None,
                Some(Value::Object(m)) => Some(m),
                Some(_) => {
                    return Some(jsonrpc_err(
                        id,
                        -32602,
                        "invalid params: arguments must be a JSON object",
                    ));
                }
            };

            match name {
                "netd_status" | "netd_diagnostics" | "netd_connections" | "netd_logs" => {
                    let command = match name {
                        "netd_status" => Command::Status,
                        "netd_diagnostics" => Command::Diagnostics,
                        "netd_connections" => Command::Connections,
                        _ => Command::Logs,
                    };
                    match ops::daemon_request(&Request { command }).await {
                        Ok(Response::Error { message }) => tool_err(id, message),
                        Ok(resp) => {
                            let val = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
                            tool_ok(id, &val)
                        }
                        Err(error) => tool_err(id, format!("IPC failed: {error}")),
                    }
                }
                "netd_nodes" => match ops::load_store_from(store_path) {
                    Ok(store) => {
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
                "netd_route_groups" => match ops::load_store_from(store_path) {
                    Ok(store) => tool_ok(
                        id,
                        &json!({
                            "routing_mode": store.routing.routing_mode,
                            "mcp_write_policy": normalize_mcp_policy(&store.routing.mcp_write_policy).unwrap_or("deny"),
                            "route_groups": store.routing.route_groups,
                        }),
                    ),
                    Err(e) => tool_err(id, e),
                },
                "netd_route_test" => {
                    let target = match required_nonempty_str(args_map, "target") {
                        Ok(v) => v,
                        Err(e) => return Some(tool_err(id, e)),
                    };
                    let app = match optional_str_arg(args_map, "app") {
                        Ok(v) => v.map(str::trim).filter(|s| !s.is_empty()),
                        Err(e) => return Some(tool_err(id, e)),
                    };
                    match ops::load_store_from(store_path) {
                        Ok(store) => {
                            let res = test_route_target_with_app(
                                &target,
                                app,
                                &store.routing,
                                &store.nodes,
                                store.active_id.as_deref(),
                            );
                            tool_ok(
                                id,
                                &serde_json::to_value(res).unwrap_or_else(|_| json!({})),
                            )
                        }
                        Err(e) => tool_err(id, e),
                    }
                }
                "netd_route_shadows" => match ops::load_store_from(store_path) {
                    Ok(store) => {
                        let list = detect_rule_shadows(&store.routing, &store.nodes);
                        tool_ok(id, &json!({ "warnings": list }))
                    }
                    Err(e) => tool_err(id, e),
                },
                "netd_mcp_audit" => {
                    let limit = match args_map.and_then(|m| m.get("limit")) {
                        None | Some(Value::Null) => 20usize,
                        Some(v) => match v.as_u64() {
                            Some(n) => (n.clamp(1, 100)) as usize,
                            None => {
                                return Some(tool_err(
                                    id,
                                    "invalid argument `limit`: expected positive integer",
                                ));
                            }
                        },
                    };
                    match ops::load_store_from(store_path) {
                        Ok(store) => {
                            let policy = normalize_mcp_policy(&store.routing.mcp_write_policy)
                                .unwrap_or("deny");
                            let data_dir = ops::data_dir_for(store_path);
                            let pending = list_pending_approvals(&data_dir, ops::now_unix_secs())
                                .unwrap_or_default();
                            let entries = read_recent_mcp_audit_in(&data_dir, limit);
                            tool_ok(
                                id,
                                &json!({
                                    "mcp_write_policy": policy,
                                    "pending_approvals": pending,
                                    "entries": entries,
                                }),
                            )
                        }
                        Err(e) => tool_err(id, e),
                    }
                }
                "netd_switch_node" => {
                    let node = match required_nonempty_str(args_map, "node") {
                        Ok(v) => v,
                        Err(e) => return Some(tool_err(id, e)),
                    };
                    let approval_id = match optional_str_arg(args_map, "approval_id") {
                        Ok(v) => v,
                        Err(e) => return Some(tool_err(id, e)),
                    };
                    let summary = format!("switch active node to `{node}`");
                    let canonical = format!("node={node}");
                    let approval_used = match authorize_write(
                        &id,
                        store_path,
                        name,
                        &summary,
                        &canonical,
                        approval_id,
                    ) {
                        Ok(v) => v,
                        Err(resp) => return Some(resp),
                    };
                    let res = ops::switch_node_at(store_path, &node).await;
                    finish_write(id, store_path, name, &summary, approval_used, res)
                }
                "netd_set_mode" => {
                    let mode_raw = match required_nonempty_str(args_map, "mode") {
                        Ok(v) => v,
                        Err(e) => return Some(tool_err(id, e)),
                    };
                    let mode = mode_raw.to_ascii_lowercase();
                    if !matches!(mode.as_str(), "rule" | "global" | "direct") {
                        return Some(tool_err(
                            id,
                            "invalid argument `mode`: expected rule, global, or direct",
                        ));
                    }
                    let approval_id = match optional_str_arg(args_map, "approval_id") {
                        Ok(v) => v,
                        Err(e) => return Some(tool_err(id, e)),
                    };
                    let summary = format!("set routing mode to `{mode}`");
                    let canonical = format!("mode={mode}");
                    let approval_used = match authorize_write(
                        &id,
                        store_path,
                        name,
                        &summary,
                        &canonical,
                        approval_id,
                    ) {
                        Ok(v) => v,
                        Err(resp) => return Some(resp),
                    };
                    let res = ops::set_mode_at(store_path, &mode).await;
                    finish_write(id, store_path, name, &summary, approval_used, res)
                }
                "netd_set_group_lock" => {
                    let gid = match required_nonempty_str(args_map, "group_id") {
                        Ok(v) => v,
                        Err(e) => return Some(tool_err(id, e)),
                    };
                    let Some(locked) = args_map
                        .and_then(|m| m.get("locked"))
                        .and_then(Value::as_bool)
                    else {
                        return Some(tool_err(
                            id,
                            "missing or invalid required boolean argument: locked",
                        ));
                    };
                    let approval_id = match optional_str_arg(args_map, "approval_id") {
                        Ok(v) => v,
                        Err(e) => return Some(tool_err(id, e)),
                    };
                    let summary = format!("set exit_lock={locked} on route group `{gid}`");
                    let canonical = format!("group_id={gid}&locked={locked}");
                    let approval_used = match authorize_write(
                        &id,
                        store_path,
                        name,
                        &summary,
                        &canonical,
                        approval_id,
                    ) {
                        Ok(v) => v,
                        Err(resp) => return Some(resp),
                    };
                    let res = ops::set_group_lock_at(store_path, &gid, locked).await;
                    finish_write(id, store_path, name, &summary, approval_used, res)
                }
                "netd_add_rule" => {
                    let target = match required_nonempty_str(args_map, "target") {
                        Ok(v) => v,
                        Err(e) => return Some(tool_err(id, e)),
                    };
                    let action_raw = match required_nonempty_str(args_map, "action") {
                        Ok(v) => v,
                        Err(e) => return Some(tool_err(id, e)),
                    };
                    let action = action_raw.to_ascii_lowercase();
                    let mut preview_prefs = RoutingPreferences::default();
                    if let Err(e) = apply_custom_rule(&mut preview_prefs, &target, &action) {
                        return Some(tool_err(id, e.to_string()));
                    }
                    let approval_id = match optional_str_arg(args_map, "approval_id") {
                        Ok(v) => v,
                        Err(e) => return Some(tool_err(id, e)),
                    };
                    let summary = format!("add {action} rule for `{target}`");
                    let canonical = format!("action={action}&target={target}");
                    let approval_used = match authorize_write(
                        &id,
                        store_path,
                        name,
                        &summary,
                        &canonical,
                        approval_id,
                    ) {
                        Ok(v) => v,
                        Err(resp) => return Some(resp),
                    };
                    let res = ops::add_route_rule_at(store_path, &target, &action).await;
                    finish_write(id, store_path, name, &summary, approval_used, res)
                }
                "netd_set_chain" => {
                    let node = match required_nonempty_str(args_map, "node") {
                        Ok(v) => v,
                        Err(e) => return Some(tool_err(id, e)),
                    };
                    let relay = match required_nonempty_str(args_map, "relay") {
                        Ok(v) => v,
                        Err(e) => return Some(tool_err(id, e)),
                    };
                    let approval_id = match optional_str_arg(args_map, "approval_id") {
                        Ok(v) => v,
                        Err(e) => return Some(tool_err(id, e)),
                    };
                    let summary = format!("set relay chain for `{node}` via `{relay}`");
                    let canonical = format!("node={node}&relay={relay}");
                    let approval_used = match authorize_write(
                        &id,
                        store_path,
                        name,
                        &summary,
                        &canonical,
                        approval_id,
                    ) {
                        Ok(v) => v,
                        Err(resp) => return Some(resp),
                    };
                    let res = ops::set_chain_at(store_path, &node, &relay).await;
                    finish_write(id, store_path, name, &summary, approval_used, res)
                }
                _ => jsonrpc_err(id, -32602, format!("unknown tool: {name}")),
            }
        }
        _ => jsonrpc_err(id, -32601, format!("method not found: {method}")),
    };
    Some(response)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use netd_profiles::{ProfileStore, decide_approval, parse_node_uri};

    use super::*;

    fn setup_store(dir: &Path, policy: &str) -> std::path::PathBuf {
        let store_path = dir.join("profiles.json");
        let n1 = parse_node_uri(
            "vless://11111111-2222-3333-4444-555555555555@hk.example.com:443?type=tcp&security=tls#HK-Main",
        )
        .unwrap();
        let n2 = parse_node_uri(
            "vless://22222222-2222-3333-4444-555555555555@jp.example.com:443?type=tcp&security=tls#JP-Relay",
        )
        .unwrap();
        let mut store = ProfileStore::default();
        store.active_id = Some(n1.id.clone());
        store.nodes = vec![n1, n2];
        store.routing.mcp_write_policy = policy.to_owned();
        store.save(&store_path).unwrap();
        store_path
    }

    #[test]
    fn read_bounded_line_enforces_limit_drains_tail_and_recovers() {
        let oversized = "x".repeat(40);
        let input = format!("{oversized}\n{{\"ok\":true}}\n");
        let mut cursor = Cursor::new(input.into_bytes());

        let err = read_bounded_line(&mut cursor, 16).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let next = read_bounded_line(&mut cursor, 64).unwrap().unwrap();
        assert_eq!(next, "{\"ok\":true}\n");

        // Boundary case: oversized line ending with \n right at max_bytes + 1
        let exact_plus_one = format!("{}\n{{\"second\":1}}\n", "y".repeat(16));
        let mut cursor2 = Cursor::new(exact_plus_one.into_bytes());
        assert!(read_bounded_line(&mut cursor2, 16).is_err());
        let next2 = read_bounded_line(&mut cursor2, 64).unwrap().unwrap();
        assert_eq!(next2, "{\"second\":1}\n");
    }

    #[tokio::test]
    async fn mcp_lists_all_14_tools_and_enforces_jsonrpc_rules() {
        let dir = tempfile::tempdir().unwrap();
        let store_path = setup_store(dir.path(), "deny");

        let init = handle_message_at(
            &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            &store_path,
        )
        .await
        .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "netd-mcp");

        let list = handle_message_at(
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            &store_path,
        )
        .await
        .unwrap();
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 14);
        for required in [
            "netd_route_test",
            "netd_mcp_audit",
            "netd_switch_node",
            "netd_add_rule",
            "netd_set_chain",
        ] {
            assert!(
                tools.iter().any(|t| t["name"] == required),
                "missing {required}"
            );
        }

        let unknown = handle_message_at(
            &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "netd_start"}}),
            &store_path,
        )
        .await
        .unwrap();
        assert_eq!(unknown["error"]["code"], -32602);

        let bad_args = handle_message_at(
            &json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "netd_nodes", "arguments": "bad"}}),
            &store_path,
        )
        .await
        .unwrap();
        assert_eq!(bad_args["error"]["code"], -32602);

        let ping = handle_message_at(
            &json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}),
            &store_path,
        )
        .await
        .unwrap();
        assert_eq!(ping["result"], json!({}));

        let invalid = handle_message_at(&json!({"jsonrpc": "2.0", "id": 6}), &store_path)
            .await
            .unwrap();
        assert_eq!(invalid["error"]["code"], -32600);

        assert!(
            handle_message_at(
                &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                &store_path
            )
            .await
            .is_none()
        );
    }

    #[tokio::test]
    async fn mcp_deny_policy_blocks_writes_and_validates_params_first() {
        let dir = tempfile::tempdir().unwrap();
        let store_path = setup_store(dir.path(), "deny");

        // Missing required boolean `locked` must fail validation BEFORE touching policy/audit
        let missing_locked = handle_message_at(
            &json!({
                "jsonrpc": "2.0", "id": 10, "method": "tools/call",
                "params": {"name": "netd_set_group_lock", "arguments": {"group_id": "ai"}}
            }),
            &store_path,
        )
        .await
        .unwrap();
        assert_eq!(missing_locked["result"]["isError"], true);
        let msg = missing_locked["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(msg.contains("locked"));
        assert!(read_recent_mcp_audit_in(dir.path(), 10).is_empty());

        // Valid write under deny policy fails and records DENIED audit
        let denied = handle_message_at(
            &json!({
                "jsonrpc": "2.0", "id": 11, "method": "tools/call",
                "params": {"name": "netd_set_mode", "arguments": {"mode": "global"}}
            }),
            &store_path,
        )
        .await
        .unwrap();
        assert_eq!(denied["result"]["isError"], true);
        let deny_text = denied["result"]["content"][0]["text"].as_str().unwrap();
        assert!(deny_text.contains("mcp-policy ask") && deny_text.contains("mcp-policy allow"));
        let audits = read_recent_mcp_audit_in(dir.path(), 10);
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].outcome, "DENIED");
    }

    #[tokio::test]
    async fn mcp_ask_policy_full_approval_consume_and_replay_protection() {
        let dir = tempfile::tempdir().unwrap();
        let store_path = setup_store(dir.path(), "ask");

        let pending_resp = handle_message_at(
            &json!({
                "jsonrpc": "2.0", "id": 20, "method": "tools/call",
                "params": {"name": "netd_set_mode", "arguments": {"mode": "global"}}
            }),
            &store_path,
        )
        .await
        .unwrap();
        assert_eq!(pending_resp["result"]["isError"], true);
        let payload: Value =
            serde_json::from_str(pending_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(payload["approval_required"], true);
        let approval_id = payload["approval_id"].as_str().unwrap().to_owned();

        // Approve the ticket
        decide_approval(dir.path(), &approval_id, true, ops::now_unix_secs()).unwrap();

        // Execute with matching approval_id succeeds
        let ok_resp = handle_message_at(
            &json!({
                "jsonrpc": "2.0", "id": 21, "method": "tools/call",
                "params": {
                    "name": "netd_set_mode",
                    "arguments": {"mode": "global", "approval_id": approval_id}
                }
            }),
            &store_path,
        )
        .await
        .unwrap();
        assert_eq!(ok_resp["result"]["isError"], false);
        assert_eq!(
            ops::load_store_from(&store_path)
                .unwrap()
                .routing
                .routing_mode,
            "global"
        );

        // Replaying the consumed approval_id is rejected
        let replay = handle_message_at(
            &json!({
                "jsonrpc": "2.0", "id": 22, "method": "tools/call",
                "params": {
                    "name": "netd_set_mode",
                    "arguments": {"mode": "global", "approval_id": approval_id}
                }
            }),
            &store_path,
        )
        .await
        .unwrap();
        assert_eq!(replay["result"]["isError"], true);
        assert!(replay["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("already been used"));
    }

    #[tokio::test]
    async fn mcp_allow_policy_executes_add_rule_set_mode_and_set_chain_with_audit() {
        let dir = tempfile::tempdir().unwrap();
        let store_path = setup_store(dir.path(), "allow");

        let add_rule = handle_message_at(
            &json!({
                "jsonrpc": "2.0", "id": 30, "method": "tools/call",
                "params": {"name": "netd_add_rule", "arguments": {"target": "example.org", "action": "proxy"}}
            }),
            &store_path,
        )
        .await
        .unwrap();
        assert_eq!(add_rule["result"]["isError"], false);

        let chain = handle_message_at(
            &json!({
                "jsonrpc": "2.0", "id": 31, "method": "tools/call",
                "params": {"name": "netd_set_chain", "arguments": {"node": "HK-Main", "relay": "JP-Relay"}}
            }),
            &store_path,
        )
        .await
        .unwrap();
        assert_eq!(chain["result"]["isError"], false);

        let route_test = handle_message_at(
            &json!({
                "jsonrpc": "2.0", "id": 32, "method": "tools/call",
                "params": {"name": "netd_route_test", "arguments": {"target": "https://sub.example.org/test"}}
            }),
            &store_path,
        )
        .await
        .unwrap();
        assert_eq!(route_test["result"]["isError"], false);
        let rt_val: Value =
            serde_json::from_str(route_test["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(rt_val["action"], "proxy");
        assert_eq!(rt_val["matched_rule"], "domain:example.org");
        assert!(rt_val["trace"].as_array().is_some_and(|t| !t.is_empty()));

        let audit = handle_message_at(
            &json!({
                "jsonrpc": "2.0", "id": 33, "method": "tools/call",
                "params": {"name": "netd_mcp_audit", "arguments": {"limit": 10}}
            }),
            &store_path,
        )
        .await
        .unwrap();
        assert_eq!(audit["result"]["isError"], false);
        let audit_val: Value =
            serde_json::from_str(audit["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(audit_val["mcp_write_policy"], "allow");
        assert_eq!(audit_val["entries"].as_array().unwrap().len(), 2);
    }
}
