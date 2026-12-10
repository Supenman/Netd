use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use netd_sidecar::{SidecarManifest, SidecarProcess, SpawnConfig, verify_binary};
use serde::Deserialize;

const RESTART_WINDOW: Duration = Duration::from_secs(60);
const HEALTHY_UPTIME: Duration = Duration::from_secs(10);
const DEFAULT_MAX_RESTARTS: u32 = 5;

fn compute_restart_backoff(recent_count: u32) -> Duration {
    Duration::from_secs(1u64 << recent_count.min(4))
}

fn should_clear_backoff(uptime: Duration) -> bool {
    uptime >= HEALTHY_UPTIME
}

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
            "sidecars/xray.manifest.json" | "sidecars/sing-box.manifest.json" => "run",
            "sidecars/hysteria.manifest.json" => "client",
            _ => {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "IPC ApplyConfig only allows verified xray, hysteria, or sing-box sidecar manifests",
                ));
            }
        };
        if self.args.len() != 3 {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "IPC ApplyConfig only allows fixed sidecar config arguments",
            ));
        }
        let legacy_cfg = protected_dir.join("sidecars").join("xray.local.json");
        let engine_cfg = protected_dir.join("sidecars").join("engine.local.json");
        let arg_path = Path::new(&self.args[2]);
        let arg_norm = self.args[2].replace('\\', "/");
        let valid_args = self.args[0] == expected_subcmd
            && self.args[1] == "-c"
            && (arg_path == legacy_cfg
                || arg_path == engine_cfg
                || arg_norm == "sidecars/xray.local.json"
                || arg_norm == "sidecars/engine.local.json");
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
    stderr_log: PathBuf,
    restart_times: VecDeque<Instant>,
    next_restart_at: Option<Instant>,
    last_started_at: Instant,
    total_restarts: u32,
}

impl SidecarSupervisor {
    pub fn start(protected_dir: PathBuf, config: SidecarConfig) -> io::Result<Self> {
        config.validate()?;
        let stderr_log = protected_dir.join("sidecars").join("sidecar.stderr.log");
        let (manifest_name, process) = spawn_verified(&protected_dir, &config, &stderr_log)?;
        Ok(Self {
            protected_dir,
            config,
            manifest_name,
            process,
            stderr_log,
            restart_times: VecDeque::new(),
            next_restart_at: None,
            last_started_at: Instant::now(),
            total_restarts: 0,
        })
    }

    /// Checks whether the sidecar is still alive. If it exited unexpectedly,
    /// captures its stderr tail, applies exponential backoff, re-verifies its
    /// SHA-256 and restarts it within the configured budget without disturbing
    /// the active Wintun tunnel.
    pub fn maintain(&mut self) -> io::Result<()> {
        if self.process.is_running()? {
            if should_clear_backoff(self.last_started_at.elapsed()) {
                self.next_restart_at = None;
            }
            return Ok(());
        }
        let now = Instant::now();
        if let Some(due) = self.next_restart_at {
            if now < due {
                return Ok(());
            }
        }
        while self
            .restart_times
            .front()
            .is_some_and(|ts| now.duration_since(*ts) > RESTART_WINDOW)
        {
            self.restart_times.pop_front();
        }
        let recent_count = self.restart_times.len() as u32;
        if recent_count >= self.config.max_restarts {
            let tail = read_stderr_tail(&self.stderr_log);
            let detail = if tail.is_empty() {
                String::new()
            } else {
                format!(": {tail}")
            };
            return Err(io::Error::other(format!(
                "sidecar exceeded {} restarts within 60s{detail}",
                self.config.max_restarts
            )));
        }
        let tail = read_stderr_tail(&self.stderr_log);
        if tail.is_empty() {
            log::warn!(
                "sidecar process {} exited unexpectedly; restarting in place",
                self.process.pid()
            );
        } else {
            log::error!(
                "sidecar process {} exited unexpectedly (stderr: {tail}); restarting in place",
                self.process.pid()
            );
        }
        let _ = self.process.terminate();
        let (manifest_name, process) =
            spawn_verified(&self.protected_dir, &self.config, &self.stderr_log)?;
        self.manifest_name = manifest_name;
        self.process = process;
        self.restart_times.push_back(now);
        self.last_started_at = now;
        self.total_restarts = self.total_restarts.saturating_add(1);
        self.next_restart_at = Some(now + compute_restart_backoff(recent_count));
        Ok(())
    }

    /// Cleanly restarts the managed sidecar after an underlay NIC change (e.g. Wi-Fi <-> Ethernet)
    /// without counting against the crash-loop restart budget.
    pub fn restart_for_rebind(&mut self) -> io::Result<()> {
        log::info!(
            "restarting sidecar {} (pid {}) to rebind updated physical underlay interface",
            self.manifest_name,
            self.process.pid()
        );
        let _ = self.process.terminate();
        let (manifest_name, process) =
            spawn_verified(&self.protected_dir, &self.config, &self.stderr_log)?;
        self.manifest_name = manifest_name;
        self.process = process;
        self.next_restart_at = None;
        self.last_started_at = Instant::now();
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

pub fn read_stderr_tail(path: &Path) -> String {
    let Ok(bytes) = std::fs::read(path) else {
        return String::new();
    };
    let start = bytes.len().saturating_sub(512);
    String::from_utf8_lossy(&bytes[start..])
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .rev()
        .take(3)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Injects the physical underlay interface into sidecar configs so outbound connections
/// (including `direct` / `freedom` rules) bind to the physical NIC via `IP_UNICAST_IF` /
/// `IPV6_UNICAST_IF` and never loop back into Wintun `/1` routes:
/// - sing-box configs (`route` object): sets `route.default_interface = <iface_alias>` and `route.auto_detect_interface = false`
/// - Xray configs (`outbounds` array): sets `streamSettings.sockopt.interface = <iface_alias>` on all non-blackhole outbounds
pub fn inject_xray_outbound_interface(cfg_path: &Path, iface_alias: &str) -> io::Result<bool> {
    let trimmed = iface_alias.trim();
    if trimmed.is_empty() || !cfg_path.exists() {
        return Ok(false);
    }
    let raw = std::fs::read_to_string(cfg_path)?;
    let mut doc: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };
    let mut modified = false;
    if let Some(route_obj) = doc.get_mut("route").and_then(serde_json::Value::as_object_mut) {
        route_obj.insert("default_interface".to_owned(), serde_json::json!(trimmed));
        route_obj.insert("auto_detect_interface".to_owned(), serde_json::json!(false));
        modified = true;
    } else if doc.get("server").is_some() && doc.get("socks5").is_some() {
        // Hysteria2 client config: bind direct ACL outbound to physical underlay device.
        // Check this BEFORE `outbounds` because subsequent rebinds find an existing `outbounds` array!
        if let Some(root) = doc.as_object_mut() {
            root.insert(
                "outbounds".to_owned(),
                serde_json::json!([{
                    "name": "direct",
                    "type": "direct",
                    "direct": { "bindDevice": trimmed }
                }]),
            );
            modified = true;
        }
    } else if let Some(outbounds) = doc
        .get_mut("outbounds")
        .and_then(serde_json::Value::as_array_mut)
    {
        for ob in outbounds {
            let Some(map) = ob.as_object_mut() else {
                continue;
            };
            if map
                .get("protocol")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|p| p.eq_ignore_ascii_case("blackhole") || p.eq_ignore_ascii_case("dns"))
            {
                continue;
            }
            let stream = map
                .entry("streamSettings")
                .or_insert_with(|| serde_json::json!({}));
            if let Some(stream_obj) = stream.as_object_mut() {
                let sockopt = stream_obj
                    .entry("sockopt")
                    .or_insert_with(|| serde_json::json!({}));
                if let Some(sockopt_obj) = sockopt.as_object_mut() {
                    sockopt_obj.insert("interface".to_owned(), serde_json::json!(trimmed));
                    modified = true;
                }
            }
        }
    }
    if modified {
        let rendered = serde_json::to_string_pretty(&doc).map_err(io::Error::other)?;
        let tmp = cfg_path.with_extension("json.ifbind.tmp");
        let write_res = (|| -> io::Result<()> {
            std::fs::write(&tmp, rendered)?;
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut backoff = Duration::from_millis(1);
            loop {
                match std::fs::rename(&tmp, cfg_path) {
                    Ok(()) => return Ok(()),
                    Err(e)
                        if matches!(e.raw_os_error(), Some(5 | 32)) && Instant::now() < deadline =>
                    {
                        std::thread::sleep(backoff);
                        backoff = (backoff * 2).min(Duration::from_millis(100));
                    }
                    Err(e) => return Err(e),
                }
            }
        })();
        if write_res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        write_res?;
    }
    Ok(modified)
}

fn spawn_verified(
    protected_dir: &Path,
    config: &SidecarConfig,
    stderr_log: &Path,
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
            stderr_log: Some(stderr_log.to_path_buf()),
        },
    )?;
    Ok((manifest.name, process))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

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

        let valid_sb_ipc = SidecarConfig {
            manifest: "sidecars/sing-box.manifest.json".to_owned(),
            args: vec![
                "run".to_owned(),
                "-c".to_owned(),
                r"C:\ProgramData\Netd\sidecars\xray.local.json".to_owned(),
            ],
            extra_bypass_ips: Vec::new(),
            max_restarts: 5,
        };
        assert!(valid_sb_ipc.validate_for_ipc(Path::new(r"C:\ProgramData\Netd")).is_ok());
    }

    #[test]
    fn injects_physical_interface_into_xray_and_singbox_configs() {
        let dir = tempdir().unwrap();
        let cfg = dir.path().join("xray.local.json");
        std::fs::write(
            &cfg,
            r#"{
              "outbounds": [
                { "tag": "proxy", "protocol": "vless", "streamSettings": { "network": "tcp" } },
                { "tag": "direct", "protocol": "freedom" },
                { "tag": "block", "protocol": "blackhole" },
                { "tag": "dns-out", "protocol": "dns" }
              ]
            }"#,
        )
        .unwrap();
        assert!(inject_xray_outbound_interface(&cfg, "Wi-Fi").unwrap());
        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(parsed["outbounds"][0]["streamSettings"]["sockopt"]["interface"], "Wi-Fi");
        assert_eq!(parsed["outbounds"][0]["streamSettings"]["network"], "tcp");
        assert_eq!(parsed["outbounds"][1]["streamSettings"]["sockopt"]["interface"], "Wi-Fi");
        assert!(parsed["outbounds"][2].get("streamSettings").is_none());
        assert!(parsed["outbounds"][3].get("streamSettings").is_none());

        let sb_cfg = dir.path().join("singbox.local.json");
        std::fs::write(
            &sb_cfg,
            r#"{
              "outbounds": [
                { "type": "anytls", "tag": "proxy" },
                { "type": "direct", "tag": "direct" }
              ],
              "route": { "rules": [{ "action": "sniff" }], "final": "proxy" }
            }"#,
        )
        .unwrap();
        assert!(inject_xray_outbound_interface(&sb_cfg, "Ethernet").unwrap());
        let sb_parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&sb_cfg).unwrap()).unwrap();
        assert_eq!(sb_parsed["route"]["default_interface"], "Ethernet");
        assert_eq!(sb_parsed["route"]["auto_detect_interface"], false);
        assert!(sb_parsed["outbounds"][0].get("streamSettings").is_none());

        let hy_cfg = dir.path().join("hysteria.local.json");
        std::fs::write(
            &hy_cfg,
            r#"{ "server": "1.2.3.4:443", "socks5": { "listen": "127.0.0.1:10808" } }"#,
        )
        .unwrap();
        assert!(inject_xray_outbound_interface(&hy_cfg, "Wi-Fi").unwrap());
        assert!(inject_xray_outbound_interface(&hy_cfg, "Ethernet").unwrap());
        let hy_parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&hy_cfg).unwrap()).unwrap();
        assert_eq!(hy_parsed["outbounds"][0]["direct"]["bindDevice"], "Ethernet");
        assert!(hy_parsed["outbounds"][0].get("streamSettings").is_none());
    }

    #[test]
    fn sidecar_backoff_scales_and_resets_after_healthy_uptime() {
        assert_eq!(compute_restart_backoff(0), Duration::from_secs(1));
        assert_eq!(compute_restart_backoff(1), Duration::from_secs(2));
        assert_eq!(compute_restart_backoff(2), Duration::from_secs(4));
        assert_eq!(compute_restart_backoff(3), Duration::from_secs(8));
        assert_eq!(compute_restart_backoff(4), Duration::from_secs(16));
        assert_eq!(compute_restart_backoff(10), Duration::from_secs(16));

        assert!(!should_clear_backoff(Duration::from_millis(200)));
        assert!(!should_clear_backoff(Duration::from_secs(9)));
        assert!(should_clear_backoff(Duration::from_secs(10)));
        assert!(should_clear_backoff(Duration::from_secs(60)));
    }
}
