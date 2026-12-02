use std::io;
use std::path::{Path, PathBuf};

use netd_netctl::{Journal, RouteKey, WindowsNetwork};
use netd_protocol::{Command, Diagnostics, Phase, Request, Response};

use crate::tunnel::{Config, Tunnel, wait_for_addresses};

pub struct Control {
    journal: Journal,
    network: WindowsNetwork,
    config: PathBuf,
    tunnel: Option<Tunnel>,
    last_error: Option<String>,
}

impl Control {
    pub async fn open(path: &Path) -> io::Result<Self> {
        let mut control = Self {
            journal: Journal::open(path)?,
            network: WindowsNetwork::new(path.with_file_name("wintun.dll")),
            config: path.with_file_name("netd.local.toml"),
            tunnel: None,
            last_error: None,
        };
        control.recover().await?;
        Ok(control)
    }

    pub async fn handle(&mut self, request: Request) -> Response {
        if request.command == Command::Diagnostics {
            return Response::Diagnostics {
                diagnostics: self.diagnostics(),
            };
        }
        let result = match request.command {
            Command::Start => self.start().await,
            Command::Stop | Command::Recover => self.recover().await,
            Command::Status => Ok(()),
            Command::Diagnostics => unreachable!(),
        };
        match result {
            Ok(()) => {
                if matches!(request.command, Command::Start | Command::Recover) {
                    self.last_error = None;
                }
                Response::Ok {
                    phase: self.journal.phase(),
                }
            }
            Err(error) => {
                let message = error.to_string();
                self.last_error = Some(message.clone());
                Response::Error { message }
            }
        }
    }

    pub fn diagnostics(&self) -> Diagnostics {
        let (uptime_secs, bypass_routes) = self
            .tunnel
            .as_ref()
            .map_or((0, 0), |tunnel| (tunnel.uptime_secs(), tunnel.bypass_count()));
        Diagnostics {
            phase: self.journal.phase(),
            uptime_secs,
            bypass_routes,
            pending_journal_changes: self.journal.pending_changes(),
            last_error: self.last_error.clone(),
        }
    }

    async fn start(&mut self) -> io::Result<()> {
        if self.journal.phase() == Phase::Active {
            return Ok(());
        }
        if self.journal.phase() != Phase::Idle {
            return Err(io::Error::other(
                "recover the pending network journal before starting",
            ));
        }
        let config = Config::read(&self.config)?;
        let bypass = config.bypass_addresses().await?;
        self.journal.begin()?;
        if let Err(error) = self.prepare(&config, bypass).await {
            if let Err(recovery) = self.recover().await {
                log::warn!("automatic recovery after start failure: {recovery}");
                return Err(io::Error::other(format!(
                    "{error}; recovery pending: {recovery}"
                )));
            }
            return Err(error);
        }
        Ok(())
    }

    async fn prepare(&mut self, config: &Config, bypass: Vec<std::net::IpAddr>) -> io::Result<()> {
        let interface = self.network.create_adapter(&mut self.journal)?;
        self.network
            .configure_addresses(&mut self.journal, &interface)?;
        let device = self.network.open_device(&interface)?;
        self.tunnel = Some(Tunnel::start(device, config, interface.clone(), bypass)?);
        wait_for_addresses(&self.network, &interface).await?;
        let tunnel = self.tunnel.as_mut().unwrap();
        if tunnel.failed() {
            return Err(io::Error::other("TUN forwarder exited during preparation"));
        }
        tunnel.install_bypasses(&mut self.network, &mut self.journal)?;
        // A pair of more specific routes preserves the existing default gateway.
        for prefix in ["0.0.0.0", "128.0.0.0", "::", "8000::"] {
            let route = RouteKey::on_link(&interface, prefix.parse().unwrap(), 1);
            self.network
                .apply_route(&mut self.journal, &route, Some(0))?;
        }
        if self.network.selected_interface(config.dns_server())? != interface {
            return Err(io::Error::other(
                "the configured DNS server is routed outside the Netd adapter",
            ));
        }
        self.network
            .configure_dns(&mut self.journal, &interface, config.dns_server())?;
        if config.strict_dns() {
            self.tunnel.as_mut().unwrap().enable_strict_dns()?;
        }
        self.journal.activate()
    }

    pub fn needs_maintenance(&self) -> bool {
        self.tunnel.is_some()
    }

    pub async fn maintain(&mut self) {
        let Some(tunnel) = &mut self.tunnel else {
            return;
        };
        let result = if tunnel.failed() {
            Err(io::Error::other("TUN forwarder exited"))
        } else {
            tunnel.refresh_routes(&mut self.network, &mut self.journal)
        };
        if let Err(error) = result {
            let reason = error.to_string();
            log::warn!("stopping TUN after failure: {reason}");
            self.last_error = Some(reason);
            if let Err(error) = self.recover().await {
                log::error!("TUN recovery failed: {error}");
                self.last_error = Some(error.to_string());
            }
        }
    }

    pub async fn recover(&mut self) -> io::Result<()> {
        if let Some(tunnel) = self.tunnel.take() {
            tunnel.stop().await;
        }
        let report = self.journal.restore(&mut self.network)?;
        if report.remaining != 0 {
            return Err(io::Error::other(format!(
                "recovery pending for {} network changes",
                report.remaining
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[tokio::test]
    async fn startup_preserves_invalid_network_entries_for_explicit_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("journal.json");
        let changes = json!([{
            "kind": "route",
            "resource_id": "invalid",
            "old_value": null,
            "expected_value": 10,
        }]);
        std::fs::write(
            &path,
            json!({"phase": "preparing", "changes": changes}).to_string(),
        )
        .unwrap();
        let Err(error) = Control::open(&path).await else {
            panic!("startup must not report readiness after incomplete recovery");
        };
        assert!(error.to_string().contains("recovery pending"));
        assert_eq!(Journal::open(&path).unwrap().phase(), Phase::Restoring);
        let pending: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(pending["changes"], changes);
    }
}
