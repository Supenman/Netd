use std::io::{self, BufRead, Write};

use netd_protocol::{Command, PIPE_PATH, Request, request};
use serde_json::{Value, json};

const PROTOCOL_VERSION: &str = "2024-11-05";

pub async fn serve_stdio() -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = line?;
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

async fn handle_message(msg: &Value) -> Option<Value> {
    let method = msg.get("method").and_then(Value::as_str)?;
    let id = msg.get("id").cloned();

    // JSON-RPC notifications have no id and expect no response.
    if id.is_none() {
        return None;
    }
    let id = id.unwrap();

    let response = match method {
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
                        "description": "Read-only list of active and recent forwarded connections (protocol, destination, tx/rx bytes).",
                        "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                    },
                    {
                        "name": "netd_logs",
                        "description": "Read-only recent warning/error log entries from NetdService (sanitized, max 100 entries).",
                        "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                    }
                ]
            }
        }),
        "tools/call" => {
            let name = msg
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let cmd = match name {
                "netd_status" => Some(Command::Status),
                "netd_diagnostics" => Some(Command::Diagnostics),
                "netd_connections" => Some(Command::Connections),
                "netd_logs" => Some(Command::Logs),
                _ => None,
            };
            match cmd {
                Some(command) => match request(PIPE_PATH, &Request { command }).await {
                    Ok(resp) => {
                        let text = serde_json::to_string_pretty(&resp)
                            .unwrap_or_else(|_| "{}".to_owned());
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": text }],
                                "isError": false
                            }
                        })
                    }
                    Err(error) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": format!("IPC failed: {error}") }],
                            "isError": true
                        }
                    }),
                },
                None => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": format!("unknown or non-readonly tool: {name}") }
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
    async fn mcp_exposes_only_readonly_tools_and_rejects_unknown_methods() {
        let init = handle_message(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
            .await
            .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "netd-mcp");

        let list = handle_message(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
            .await
            .unwrap();
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 4);
        assert_eq!(tools[0]["name"], "netd_status");
        assert_eq!(tools[1]["name"], "netd_diagnostics");

        let unknown = handle_message(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "netd_start"}}))
            .await
            .unwrap();
        assert_eq!(unknown["error"]["code"], -32602);

        // Notifications must not emit a response.
        assert!(
            handle_message(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
                .await
                .is_none()
        );
    }
}
