mod frame;
mod pipe_client;

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

pub use frame::{read_frame, write_frame};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    Start,
    Stop,
    Status,
    Recover,
}

impl FromStr for Command {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "start" => Ok(Self::Start),
            "stop" => Ok(Self::Stop),
            "status" => Ok(Self::Status),
            "recover" => Ok(Self::Recover),
            _ => Err("expected start, stop, status, or recover"),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub command: Command,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    Ok { phase: Phase },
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
}
