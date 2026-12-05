use std::io;
use std::path::PathBuf;

use crate::sidecar_manager::{SidecarConfig, SidecarSupervisor};

/// Unified control boundary for proxy engines managed by Netd.
/// Supports both unmanaged external SOCKS5 endpoints and supervised
/// restricted-token sidecar cores (e.g. MPL-2.0 Xray-core).
pub trait CoreDriver: Send {
    fn engine_name(&self) -> &str;
    fn maintain(&mut self) -> io::Result<()>;
    fn restart(&mut self) -> io::Result<()>;
    fn restarts(&self) -> u32;
    fn stop(self: Box<Self>);
}

pub struct ExternalSocks5Driver;

impl CoreDriver for ExternalSocks5Driver {
    fn engine_name(&self) -> &str {
        "external-socks5"
    }

    fn maintain(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn restart(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn restarts(&self) -> u32 {
        0
    }

    fn stop(self: Box<Self>) {}
}

pub struct ManagedSidecarDriver {
    name: String,
    supervisor: SidecarSupervisor,
}

impl ManagedSidecarDriver {
    pub fn start(protected_dir: PathBuf, config: SidecarConfig) -> io::Result<Self> {
        let supervisor = SidecarSupervisor::start(protected_dir, config)?;
        let name = supervisor.manifest_name().to_owned();
        Ok(Self { name, supervisor })
    }
}

impl CoreDriver for ManagedSidecarDriver {
    fn engine_name(&self) -> &str {
        &self.name
    }

    fn maintain(&mut self) -> io::Result<()> {
        self.supervisor.maintain()
    }

    fn restart(&mut self) -> io::Result<()> {
        self.supervisor.restart_for_rebind()
    }

    fn restarts(&self) -> u32 {
        self.supervisor.restarts()
    }

    fn stop(self: Box<Self>) {
        self.supervisor.stop();
    }
}
