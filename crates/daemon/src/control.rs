use std::io;
use std::path::Path;

use netd_netctl::{ChangeKind, Journal, NetworkBackend};
use netd_protocol::{Command, Request, Response};
use serde_json::Value;

pub struct Control {
    journal: Journal,
}

impl Control {
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut control = Self {
            journal: Journal::open(path)?,
        };
        control.recover()?;
        Ok(control)
    }

    pub fn handle(&mut self, request: Request) -> Response {
        let result = match request.command {
            Command::Start => unavailable(),
            Command::Stop | Command::Recover => self.recover(),
            Command::Status => Ok(()),
        };
        match result {
            Ok(()) => Response::Ok {
                phase: self.journal.phase(),
            },
            Err(error) => Response::Error {
                message: error.to_string(),
            },
        }
    }

    pub fn recover(&mut self) -> io::Result<()> {
        let report = self.journal.restore(&mut UnavailableNetwork)?;
        if report.remaining != 0 {
            return Err(io::Error::other(format!(
                "recovery pending for {} network changes; the Win32 network backend is unavailable",
                report.remaining
            )));
        }
        Ok(())
    }
}

struct UnavailableNetwork;

impl NetworkBackend for UnavailableNetwork {
    fn read(&mut self, _: ChangeKind, _: &str) -> io::Result<Option<Value>> {
        unavailable()
    }

    fn write(&mut self, _: ChangeKind, _: &str, _: Option<&Value>) -> io::Result<()> {
        unavailable()
    }
}

fn unavailable<T>() -> io::Result<T> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TUN data plane is not available yet",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use netd_protocol::Phase;
    use serde_json::json;

    #[test]
    fn startup_preserves_network_changes_until_a_real_backend_can_recover_them() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("journal.json");
        let changes = json!([{
            "kind": "route",
            "resource_id": "pending",
            "old_value": null,
            "expected_value": {"metric": 10},
        }]);
        std::fs::write(
            &path,
            json!({"phase": "preparing", "changes": changes}).to_string(),
        )
        .unwrap();

        let Err(error) = Control::open(&path) else {
            panic!("startup must not report readiness after incomplete recovery");
        };
        assert!(error.to_string().contains("recovery pending"));
        assert_eq!(Journal::open(&path).unwrap().phase(), Phase::Restoring);
        let pending: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(pending["changes"], changes);
    }
}
