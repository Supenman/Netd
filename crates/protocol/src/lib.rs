mod frame;
#[cfg(windows)]
mod pipe_client;

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

pub use frame::{read_frame, write_frame};
#[cfg(windows)]
pub use pipe_client::{PIPE_CLIENT_ACCESS, open_pipe, request};

pub const PIPE_PATH: &str = r"\\.\pipe\netd-ipc";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Idle,
    Preparing,
    Active,
    Restoring,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Idle => "idle",
            Self::Preparing => "preparing",
            Self::Active => "active",
            Self::Restoring => "restoring",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    Start,
    Stop,
    Status,
    Recover,
    Diagnostics,
    Connections,
    Logs,
    ApplyConfig {
        netd_toml: String,
        #[serde(default)]
        xray_json: Option<String>,
        #[serde(default)]
        restart_if_active: bool,
    },
    KillConnections {
        #[serde(default)]
        id: Option<u64>,
    },
}

impl FromStr for Command {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "start" => Ok(Self::Start),
            "stop" => Ok(Self::Stop),
            "status" => Ok(Self::Status),
            "recover" => Ok(Self::Recover),
            "diagnostics" => Ok(Self::Diagnostics),
            "connections" => Ok(Self::Connections),
            "logs" => Ok(Self::Logs),
            _ => Err("expected start, stop, status, recover, diagnostics, connections, or logs"),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub command: Command,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostics {
    pub phase: Phase,
    pub uptime_secs: u64,
    pub bypass_routes: usize,
    pub pending_journal_changes: usize,
    pub last_error: Option<String>,
    #[serde(default)]
    pub strict_dns: bool,
    #[serde(default)]
    pub exit_lock: bool,
    #[serde(default)]
    pub sidecar_restarts: u32,
    #[serde(default)]
    pub engine: Option<String>,
    #[serde(default)]
    pub active_sessions: usize,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub wintun_ready: bool,
    #[serde(default)]
    pub xray_ready: bool,
    #[serde(default)]
    pub config_ready: bool,
    #[serde(default)]
    pub max_sessions: usize,
    #[serde(default)]
    pub dropped_sessions: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LogEntry {
    pub timestamp_secs: u64,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionEntry {
    pub id: u64,
    pub protocol: String,
    pub destination: String,
    pub active: bool,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub rule: Option<String>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    Ok { phase: Phase },
    Diagnostics { diagnostics: Diagnostics },
    Connections { connections: Vec<ConnectionEntry> },
    ConnectionsKilled { count: usize },
    Logs { entries: Vec<LogEntry> },
    Error { message: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_accepts_only_the_phase_one_commands() {
        for (name, command) in [
            ("start", Command::Start),
            ("stop", Command::Stop),
            ("status", Command::Status),
            ("recover", Command::Recover),
            ("diagnostics", Command::Diagnostics),
            ("connections", Command::Connections),
            ("logs", Command::Logs),
        ] {
            let json = format!(r#"{{"command":"{name}"}}"#);
            let request: Request = serde_json::from_str(&json).unwrap();
            assert_eq!(request.command, command);
            assert_eq!(name.parse::<Command>().unwrap(), command);
            assert_eq!(serde_json::to_string(&request).unwrap(), json);
        }
        assert!(serde_json::from_str::<Request>(r#"{"command":"exec"}"#).is_err());
        assert!(
            serde_json::from_str::<Request>(r#"{"command":"start","path":"override"}"#).is_err()
        );
    }

    #[test]
    fn response_preserves_the_lifecycle_phase() {
        let response = Response::Ok {
            phase: Phase::Restoring,
        };
        let json = serde_json::to_string(&response).unwrap();
        assert_eq!(json, r#"{"result":"ok","phase":"restoring"}"#);
        assert_eq!(serde_json::from_str::<Response>(&json).unwrap(), response);
    }

    #[test]
    fn diagnostics_response_round_trips_and_rejects_unknown_fields() {
        let response = Response::Diagnostics {
            diagnostics: Diagnostics {
                phase: Phase::Active,
                uptime_secs: 42,
                bypass_routes: 2,
                pending_journal_changes: 6,
                last_error: Some("route refresh timed out".to_owned()),
                strict_dns: true,
                exit_lock: false,
                sidecar_restarts: 1,
                engine: Some("xray-core".to_owned()),
                active_sessions: 3,
                tx_bytes: 1024,
                rx_bytes: 4096,
                wintun_ready: false,
                xray_ready: false,
                config_ready: false,
                max_sessions: 2048,
                dropped_sessions: 0,
            },
        };
        let json = serde_json::to_string(&response).unwrap();
        assert_eq!(serde_json::from_str::<Response>(&json).unwrap(), response);
        assert!(
            serde_json::from_str::<Response>(
                r#"{"result":"diagnostics","diagnostics":{"phase":"idle","uptime_secs":0,"bypass_routes":0,"pending_journal_changes":0,"last_error":null,"extra":1}}"#
            )
            .is_err()
        );
    }
}
