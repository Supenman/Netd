use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use netd_sidecar::{SidecarManifest, SidecarProcess, SpawnConfig, verify_binary};
use serde::Deserialize;

const RESTART_WINDOW: Duration = Duration::from_secs(60);
const DEFAULT_MAX_RESTARTS: u32 = 5;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarConfig {
    /// Manifest JSON path relative to the protected Netd data directory.
    pub manifest: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Remote proxy server IPs that the sidecar dials directly so Netd pins
    /// underlay bypass routes for them and refreshes them on network changes.
    #[serde(default)]
    pub extra_bypass_ips: Vec<IpAddr>,
    #[serde(default = "default_max_restarts")]
    pub max_restarts: u32,
}

const fn default_max_restarts() -> u32 {
    DEFAULT_MAX_RESTARTS
}

impl SidecarConfig {
    pub fn validate(&self) -> io::Result<()> {
        let rel = Path::new(&self.manifest);
        if rel.is_absolute()
            || rel.as_os_str().is_empty()
            || !rel.components().all(|c| matches!(c, Component::Normal(_)))
            || !self.manifest.ends_with(".manifest.json")
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "sidecar.manifest must be a clean relative .manifest.json path under C:\\ProgramData\\Netd",
            ));
        }
        for ip in &self.extra_bypass_ips {
            if ip.is_unspecified() || ip.is_multicast() {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "sidecar.extra_bypass_ips contains an unusable address",
                ));
            }
        }
        Ok(())
    }

    /// Strict validation applied to configurations submitted over unprivileged IPC
    /// (`Command::ApplyConfig`) to prevent manifest forgery or arbitrary argument injection.
    pub fn validate_for_ipc(&self, protected_dir: &Path) -> io::Result<()> {
        self.validate()?;
        let normalized_manifest = self.manifest.replace('\\', "/");
        let expected_subcmd = match normalized_manifest.as_str() {
            "sidecars/xray.manifest.json" => "run",
            "sidecars/hysteria.manifest.json" => "client",
            _ => {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "IPC ApplyConfig only allows bundled xray or hysteria sidecar manifests",
                ));
            }
        };
        let expected_cfg = protected_dir.join("sidecars").join("xray.local.json");
        let valid_args = self.args.len() == 3
            && self.args[0] == expected_subcmd
            && self.args[1] == "-c"
            && (Path::new(&self.args[2]) == expected_cfg
                || self.args[2].replace('\\', "/") == "sidecars/xray.local.json");
        if !valid_args {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "IPC ApplyConfig only allows fixed sidecar config arguments",
            ));
        }
        Ok(())
    }
}

/// Supervises a hash-verified, restricted-token sidecar process bound to a
/// Windows Job Object. If the sidecar crashes while the TUN is active, the
/// supervisor restarts it in place so the Wintun interface stays online.
pub struct SidecarSupervisor {
    protected_dir: PathBuf,
    config: SidecarConfig,
    manifest_name: String,
    process: SidecarProcess,
    restart_times: VecDeque<Instant>,
    total_restarts: u32,
}

impl SidecarSupervisor {
    pub fn start(protected_dir: PathBuf, config: SidecarConfig) -> io::Result<Self> {
        config.validate()?;
        let (manifest_name, process) = spawn_verified(&protected_dir, &config)?;
        Ok(Self {
            protected_dir,
            config,
            manifest_name,
            process,
            restart_times: VecDeque::new(),
            total_restarts: 0,
        })
    }

    /// Checks whether the sidecar is still alive. If it exited unexpectedly,
    /// re-verifies its SHA-256 and restarts it within the configured budget
    /// without disturbing the active Wintun tunnel.
    pub fn maintain(&mut self) -> io::Result<()> {
        if self.process.is_running()? {
            return Ok(());
        }
        let now = Instant::now();
        while self
            .restart_times
            .front()
            .is_some_and(|ts| now.duration_since(*ts) > RESTART_WINDOW)
        {
            self.restart_times.pop_front();
        }
        if self.restart_times.len() as u32 >= self.config.max_restarts {
            return Err(io::Error::other(format!(
                "sidecar exceeded {} restarts within 60s",
                self.config.max_restarts
            )));
        }
        log::warn!(
            "sidecar process {} exited unexpectedly; restarting in place",
            self.process.pid()
        );
        let (manifest_name, process) = spawn_verified(&self.protected_dir, &self.config)?;
        self.manifest_name = manifest_name;
        self.process = process;
        self.restart_times.push_back(now);
        self.total_restarts = self.total_restarts.saturating_add(1);
        Ok(())
    }

    pub fn manifest_name(&self) -> &str {
        &self.manifest_name
    }

    pub fn restarts(&self) -> u32 {
        self.total_restarts
    }

    pub fn stop(self) {
        let _ = self.process.terminate();
    }
}

fn spawn_verified(
    protected_dir: &Path,
    config: &SidecarConfig,
) -> io::Result<(String, SidecarProcess)> {
    let manifest_path = protected_dir.join(&config.manifest);
    let manifest = SidecarManifest::read(&manifest_path)?;
    let verified = verify_binary(protected_dir, &manifest)?;
    let working_dir = verified
        .path
        .parent()
        .unwrap_or(protected_dir)
        .to_path_buf();
    let process = SidecarProcess::spawn_restricted(
        &verified,
        &SpawnConfig {
            args: config.args.clone(),
            working_dir,
        },
    )?;
    Ok((manifest.name, process))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_manifest_traversal_and_invalid_bypass_ips() {
        let bad_manifest = SidecarConfig {
            manifest: "..\\escape.json".to_owned(),
            args: Vec::new(),
            extra_bypass_ips: Vec::new(),
            max_restarts: 5,
        };
        assert_eq!(
            bad_manifest.validate().unwrap_err().kind(),
            ErrorKind::InvalidInput
        );

        let bad_ip = SidecarConfig {
            manifest: "sidecars/xray.manifest.json".to_owned(),
            args: Vec::new(),
            extra_bypass_ips: vec!["0.0.0.0".parse().unwrap()],
            max_restarts: 5,
        };
        assert_eq!(
            bad_ip.validate().unwrap_err().kind(),
            ErrorKind::InvalidData
        );

        let forged_manifest = SidecarConfig {
            manifest: "sidecars/xray.local.json".to_owned(),
            args: vec!["run".to_owned(), "-c".to_owned(), "sidecars/xray.local.json".to_owned()],
            extra_bypass_ips: Vec::new(),
            max_restarts: 5,
        };
        assert_eq!(
            forged_manifest.validate().unwrap_err().kind(),
            ErrorKind::InvalidInput
        );

        let injected_args = SidecarConfig {
            manifest: "sidecars/xray.manifest.json".to_owned(),
            args: vec!["run".to_owned(), "-c".to_owned(), "C:\\Users\\Public\\evil.json".to_owned()],
            extra_bypass_ips: Vec::new(),
            max_restarts: 5,
        };
        assert_eq!(
            injected_args
                .validate_for_ipc(Path::new(r"C:\ProgramData\Netd"))
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );

        let valid_ipc = SidecarConfig {
            manifest: "sidecars/xray.manifest.json".to_owned(),
            args: vec![
                "run".to_owned(),
                "-c".to_owned(),
                r"C:\ProgramData\Netd\sidecars\xray.local.json".to_owned(),
            ],
            extra_bypass_ips: Vec::new(),
            max_restarts: 5,
        };
        assert!(valid_ipc.validate_for_ipc(Path::new(r"C:\ProgramData\Netd")).is_ok());
    }
}
