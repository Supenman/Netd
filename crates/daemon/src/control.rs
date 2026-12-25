use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use netd_netctl::{Journal, RouteKey, WindowsNetwork};
use netd_protocol::{Command, Diagnostics, Phase, Request, Response};

use crate::core_driver::{CoreDriver, ExternalSocks5Driver, ManagedSidecarDriver};
use crate::tunnel::{BypassTarget, Config, RefreshOutcome, Tunnel, wait_for_addresses};

const AUTO_REBUILD_WINDOW: Duration = Duration::from_secs(120);
const MAX_AUTO_REBUILDS: usize = 2;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PowerSignal {
    pub suspended: bool,
    pub resume_seq: u64,
}

pub(crate) fn can_auto_rebuild(timestamps: &mut VecDeque<Instant>, now: Instant) -> bool {
    while timestamps
        .front()
        .is_some_and(|ts| now.duration_since(*ts) > AUTO_REBUILD_WINDOW)
    {
        timestamps.pop_front();
    }
    if timestamps.len() >= MAX_AUTO_REBUILDS {
        return false;
    }
    timestamps.push_back(now);
    true
}

pub struct Control {
    journal: Journal,
    network: WindowsNetwork,
    config: PathBuf,
    tunnel: Option<Tunnel>,
    driver: Option<Box<dyn CoreDriver>>,
    last_error: Option<String>,
    suspended: bool,
    last_resume_seq: u64,
    rebuild_timestamps: VecDeque<Instant>,
    rebuild_pending: Option<(String, Instant)>,
}

impl Control {
    pub async fn open(path: &Path) -> io::Result<Self> {
        let mut control = Self {
            journal: Journal::open(path)?,
            network: WindowsNetwork::new(path.with_file_name("wintun.dll")),
            config: path.with_file_name("netd.local.toml"),
            tunnel: None,
            driver: None,
            last_error: None,
            suspended: false,
            last_resume_seq: 0,
            rebuild_timestamps: VecDeque::new(),
            rebuild_pending: None,
        };
        if let Err(error) = control.recover().await {
            log::error!(
                "initial journal recovery failed (IPC remains online for manual recovery): {error}"
            );
            control.last_error = Some(format!("initial recovery pending: {error}"));
        }
        Ok(control)
    }

    pub async fn handle(&mut self, request: Request) -> Response {
        if request.command == Command::Diagnostics {
            return Response::Diagnostics {
                diagnostics: self.diagnostics(),
            };
        }
        if request.command == Command::Connections {
            return Response::Connections {
                connections: self.tunnel.as_ref().map_or_else(Vec::new, Tunnel::connections),
            };
        }
        if let Command::KillConnections { id } = request.command {
            let count = self
                .tunnel
                .as_ref()
                .map_or(0, |tunnel| tunnel.kill_connections(id));
            return Response::ConnectionsKilled { count };
        }
        if request.command == Command::Logs {
            return Response::Logs {
                entries: crate::events::recent_logs(),
            };
        }
        let clear_err = matches!(
            request.command,
            Command::Start | Command::Stop | Command::Recover | Command::ApplyConfig { .. }
        );
        let result = match request.command {
            Command::Start => {
                self.rebuild_pending = None;
                self.start().await
            }
            Command::Stop | Command::Recover => {
                self.rebuild_pending = None;
                self.recover().await
            }
            Command::Status => Ok(()),
            Command::ApplyConfig {
                netd_toml,
                xray_json,
                restart_if_active,
            } => {
                self.rebuild_pending = None;
                self.apply_config(&netd_toml, xray_json.as_deref(), restart_if_active)
                    .await
            }
            Command::Diagnostics
            | Command::Connections
            | Command::KillConnections { .. }
            | Command::Logs => unreachable!(),
        };
        match result {
            Ok(()) => {
                if clear_err {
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
        let (uptime_secs, bypass_routes, strict_dns, exit_lock, traffic) = self.tunnel.as_ref().map_or(
            (0, 0, false, false, Default::default()),
            |tunnel| {
                (
                    tunnel.uptime_secs(),
                    tunnel.bypass_count(),
                    tunnel.strict_dns_enabled(),
                    tunnel.exit_lock_enabled(),
                    tunnel.traffic(),
                )
            },
        );
        let data_dir = self
            .config
            .parent()
            .unwrap_or_else(|| std::path::Path::new(r"C:\ProgramData\Netd"));
        let wintun_ready = data_dir.join("wintun.dll").is_file();
        let xray_ready = data_dir.join("sidecars").join("xray.exe").is_file()
            && data_dir.join("sidecars").join("xray.manifest.json").is_file();
        let config_ready = data_dir.join("netd.local.toml").is_file();
        Diagnostics {
            phase: self.journal.phase(),
            uptime_secs,
            bypass_routes,
            pending_journal_changes: self.journal.pending_changes(),
            last_error: self.last_error.clone(),
            strict_dns,
            exit_lock,
            sidecar_restarts: self.driver.as_ref().map_or(0, |d| d.restarts()),
            engine: self.driver.as_ref().map(|d| d.engine_name().to_owned()),
            active_sessions: traffic.active_sessions,
            tx_bytes: traffic.tx_bytes,
            rx_bytes: traffic.rx_bytes,
            wintun_ready,
            xray_ready,
            config_ready,
            max_sessions: traffic.max_sessions,
            dropped_sessions: traffic.dropped_sessions,
        }
    }

    async fn apply_config(
        &mut self,
        netd_toml: &str,
        xray_json: Option<&str>,
        restart_if_active: bool,
    ) -> io::Result<()> {
        if !restart_if_active && self.journal.phase() == Phase::Active {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot overwrite active TUN configuration with restart_if_active = false",
            ));
        }
        // Validate before touching any file on disk.
        let parsed = Config::parse_and_validate(netd_toml)?;
        let protected_dir = self
            .config
            .parent()
            .ok_or_else(|| io::Error::other("Netd config has no parent directory"))?
            .to_path_buf();
        let mut cfg_dest = protected_dir.join("sidecars").join("xray.local.json");
        if let Some(sidecar) = parsed.sidecar.as_ref() {
            sidecar.validate_for_ipc(&protected_dir)?;
            let manifest_norm = sidecar.manifest.replace('\\', "/");
            if !protected_dir.join(&sidecar.manifest).is_file() {
                let msg = if manifest_norm == "sidecars/sing-box.manifest.json" {
                    "sing-box is not installed for NetdService. Install the extension core before using TUN with this node.".to_owned()
                } else {
                    format!(
                        "Required sidecar manifest `{manifest_norm}` is not installed for NetdService."
                    )
                };
                return Err(io::Error::new(io::ErrorKind::NotFound, msg));
            }
            if sidecar.args.get(2).is_some_and(|a| {
                a.replace('\\', "/").ends_with("/engine.local.json")
                    || a.replace('\\', "/") == "sidecars/engine.local.json"
            }) {
                cfg_dest = protected_dir.join("sidecars").join("engine.local.json");
            }
        }
        if let Some(xray) = xray_json {
            if xray.len() > 256 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Xray configuration is too large",
                ));
            }
            let val: serde_json::Value = serde_json::from_str(xray).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid Xray JSON configuration")
            })?;
            validate_sidecar_json_for_ipc(&val, &protected_dir)?;
            check_local_rule_files(&val)?;
        }

        let xray_path = cfg_dest;
        let previous_toml = read_optional(&self.config)?;
        let previous_xray = if xray_json.is_some() {
            read_optional(&xray_path)?
        } else {
            None
        };
        let mut replaced_xray = false;
        let mut replaced_toml = false;
        let mut restarting = false;
        let apply = async {
            if let Some(xray) = xray_json {
                std::fs::create_dir_all(protected_dir.join("sidecars"))?;
                replace_config(&xray_path, xray.as_bytes())?;
                replaced_xray = true;
            }
            replace_config(&self.config, netd_toml.as_bytes())?;
            replaced_toml = true;
            if restart_if_active && self.journal.phase() == Phase::Active {
                restarting = true;
                self.recover().await?;
                self.start().await?;
            }
            Ok::<(), io::Error>(())
        }
        .await;

        if let Err(error) = apply {
            let mut failures = Vec::new();
            if replaced_xray {
                if let Err(restore) = restore_config(&xray_path, previous_xray.as_deref()) {
                    failures.push(format!("sidecar config: {restore}"));
                }
            }
            if replaced_toml {
                if let Err(restore) = restore_config(&self.config, previous_toml.as_deref()) {
                    failures.push(format!("service config: {restore}"));
                }
            }
            if restarting && failures.is_empty() {
                if let Err(restore) = self.start().await {
                    failures.push(format!("previous TUN session: {restore}"));
                }
            }
            return if failures.is_empty() {
                Err(error)
            } else {
                Err(io::Error::other(format!(
                    "{error}; rollback failed: {}",
                    failures.join("; ")
                )))
            };
        }
        Ok(())
    }

    async fn start(&mut self) -> io::Result<()> {
        if self.journal.phase() == Phase::Active {
            return Ok(());
        }
        if self.journal.phase() == Phase::Restoring {
            log::warn!("attempting automatic recovery of pending journal before starting TUN");
            if let Err(err) = self.recover().await {
                return Err(io::Error::other(format!(
                    "recover the pending network journal before starting: {err}"
                )));
            }
            self.last_error = None;
        }
        if self.journal.phase() != Phase::Idle {
            return Err(io::Error::other(
                self.last_error.clone().unwrap_or_else(|| {
                    "recover the pending network journal before starting".to_owned()
                }),
            ));
        }
        let config = Config::read(&self.config)?;
        let driver: Box<dyn CoreDriver> = if let Some(sidecar_cfg) = config.sidecar.clone() {
            let protected_dir = self
                .config
                .parent()
                .ok_or_else(|| io::Error::other("Netd configuration has no parent directory"))?
                .to_path_buf();
            match self.network.underlay_interface_alias(None) {
                Ok(alias) => {
                    for cfg_name in ["engine.local.json", "xray.local.json"] {
                        let cfg_path = protected_dir.join("sidecars").join(cfg_name);
                        if cfg_path.exists() {
                            if let Err(err) =
                                crate::sidecar_manager::inject_xray_outbound_interface(&cfg_path, &alias)
                            {
                                log::warn!(
                                    "failed to bind sidecar `{cfg_name}` outbounds to underlay `{alias}`: {err}"
                                );
                            }
                        }
                    }
                }
                Err(err) => {
                    log::warn!("could not detect underlay interface alias before sidecar start: {err}");
                }
            }
            Box::new(ManagedSidecarDriver::start(protected_dir, sidecar_cfg)?)
        } else {
            Box::new(ExternalSocks5Driver)
        };
        let has_sidecar = config.sidecar.is_some();
        self.driver = Some(driver);
        let bypass = match self.probe_upstream_with_retry(&config, has_sidecar).await {
            Ok(bypass) => bypass,
            Err(error) => {
                if let Some(driver) = self.driver.take() {
                    driver.stop();
                }
                if has_sidecar {
                    if let Some(dir) = self.config.parent() {
                        let tail = crate::events::sanitize_log_message(
                            &crate::sidecar_manager::read_stderr_tail(
                                &dir.join("sidecars").join("sidecar.stderr.log"),
                            ),
                        );
                        if !tail.is_empty() {
                            return Err(io::Error::other(format!("{error} (sidecar: {tail})")));
                        }
                    }
                }
                return Err(error);
            }
        };
        if let Err(error) = self.journal.begin() {
            if let Some(driver) = self.driver.take() {
                driver.stop();
            }
            return Err(error);
        }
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

    async fn probe_upstream_with_retry(
        &mut self,
        config: &Config,
        has_sidecar: bool,
    ) -> io::Result<Vec<BypassTarget>> {
        if !has_sidecar {
            return config.bypass_targets().await;
        }
        let wait_secs = config
            .sidecar
            .as_ref()
            .filter(|s| s.manifest.to_ascii_lowercase().contains("sing-box"))
            .map_or(5, |_| 20);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(wait_secs);
        loop {
            match config.bypass_targets().await {
                Ok(bypass) => return Ok(bypass),
                Err(error) => {
                    if let Some(driver) = &mut self.driver {
                        driver.maintain()?;
                    }
                    if tokio::time::Instant::now() >= deadline {
                        return Err(error);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                }
            }
        }
    }

    async fn prepare(&mut self, config: &Config, bypass: Vec<BypassTarget>) -> io::Result<()> {
        let interface = self.network.create_adapter(&mut self.journal)?;
        let mut ipv6_enabled = self
            .network
            .configure_addresses(&mut self.journal, &interface)?;
        let device = self.network.open_device(&interface)?;
        let underlay_if_index = self.network.underlay_interface_index(Some(&interface)).ok();
        let underlay_alias = self.network.underlay_interface_alias(Some(&interface)).ok();
        self.tunnel = Some(Tunnel::start(
            device,
            config,
            interface.clone(),
            ipv6_enabled,
            bypass,
            underlay_if_index,
            underlay_alias,
        )?);
        wait_for_addresses(&self.network, &interface, ipv6_enabled).await?;
        let tunnel = self.tunnel.as_mut().unwrap();
        if tunnel.failed() {
            return Err(io::Error::other("TUN forwarder exited during preparation"));
        }
        tunnel.install_bypasses(&mut self.network, &mut self.journal)?;
        // A pair of more specific routes preserves the existing default gateway.
        for prefix in ["0.0.0.0", "128.0.0.0"] {
            let route = RouteKey::on_link(&interface, prefix.parse().unwrap(), 1);
            self.network
                .apply_route(&mut self.journal, &route, Some(0))?;
        }
        if ipv6_enabled {
            let mut applied_v6: Vec<RouteKey> = Vec::with_capacity(2);
            for prefix in ["::", "8000::"] {
                let route = RouteKey::on_link(&interface, prefix.parse().unwrap(), 1);
                if let Err(error) = self.network.apply_route(&mut self.journal, &route, Some(0)) {
                    log::warn!("skipping IPv6 /1 TUN route on this host: {error}");
                    for prev in applied_v6.drain(..) {
                        let _ = self.network.apply_route(&mut self.journal, &prev, None);
                    }
                    ipv6_enabled = false;
                    self.tunnel.as_mut().unwrap().set_ipv6_enabled(false);
                    break;
                }
                applied_v6.push(route);
            }
        }
        if self.network.selected_interface(config.dns_server())? != interface {
            return Err(io::Error::other(
                "the configured DNS server is routed outside the Netd adapter",
            ));
        }
        self.network.configure_dns(
            &mut self.journal,
            &interface,
            config.dns_server(),
            ipv6_enabled,
        )?;
        let mut wfp_apps: Vec<String> = config
            .dns_bypass_apps()
            .iter()
            .filter(|p| Path::new(p).is_absolute())
            .map(|p| p.replace('/', "\\"))
            .collect();
        if !config.dns_bypass_apps().is_empty() {
            if let Ok(self_exe) = std::env::current_exe() {
                let self_str = self_exe.to_string_lossy().into_owned();
                if !wfp_apps.iter().any(|p| p.eq_ignore_ascii_case(&self_str)) {
                    wfp_apps.push(self_str);
                }
            }
        }
        if let Some(sidecar_cfg) = config.sidecar.as_ref() {
            if let Some(protected_dir) = self.config.parent() {
                if let Ok(manifest) = netd_sidecar::SidecarManifest::read(protected_dir.join(&sidecar_cfg.manifest)) {
                    let exe_path = protected_dir.join(&manifest.executable_rel_path);
                    let exe_str = exe_path.to_string_lossy().replace('/', "\\");
                    if !wfp_apps.iter().any(|p| p.eq_ignore_ascii_case(&exe_str)) {
                        wfp_apps.push(exe_str);
                    }
                }
            }
        }
        if config.strict_dns() {
            self.tunnel.as_mut().unwrap().enable_strict_dns(&wfp_apps)?;
        }
        if config.exit_lock() {
            self.tunnel.as_mut().unwrap().enable_exit_lock(&wfp_apps)?;
        }
        self.suspended = false;
        self.journal.activate()
    }

    pub fn handle_power_signal(&mut self, signal: PowerSignal) {
        if signal.suspended != self.suspended {
            self.suspended = signal.suspended;
            if signal.suspended {
                log::info!("system suspending; pausing TUN failure teardown");
            }
        }
        if signal.resume_seq != self.last_resume_seq {
            self.last_resume_seq = signal.resume_seq;
            self.suspended = false;
            if let Some(tunnel) = &mut self.tunnel {
                log::warn!("system resumed from sleep; scheduling deep TUN recovery & underlay refresh");
                tunnel.trigger_power_resume_refresh();
            }
        }
    }

    pub fn needs_maintenance(&self) -> bool {
        self.tunnel.is_some() || self.rebuild_pending.is_some()
    }

    pub async fn maintain(&mut self) {
        if self.suspended {
            return;
        }
        if self.tunnel.is_none() {
            if let Some((reason, due)) = self.rebuild_pending.clone() {
                if Instant::now() < due {
                    return;
                }
                if can_auto_rebuild(&mut self.rebuild_timestamps, Instant::now()) {
                    log::warn!("retrying deferred TUN rebuild: {reason}");
                    match self.start().await {
                        Ok(()) => {
                            self.rebuild_pending = None;
                            self.last_error = None;
                        }
                        Err(err) => {
                            log::warn!("deferred TUN rebuild attempt failed: {err}");
                            self.last_error = Some(err.to_string());
                            self.rebuild_pending = Some((reason, Instant::now() + Duration::from_secs(4)));
                        }
                    }
                } else {
                    self.rebuild_pending = None;
                    self.last_error = Some(format!("TUN rebuild budget exhausted: {reason}"));
                }
            }
            return;
        }
        enum MaintainAction {
            Ok,
            RestartSidecar {
                alias: Option<String>,
                require_restart: bool,
            },
            Rebuild(String),
            Fail(io::Error),
        }

        let action = {
            let Some(tunnel) = &mut self.tunnel else {
                return;
            };
            let driver_result = match &mut self.driver {
                Some(driver) => driver.maintain(),
                None => Ok(()),
            };
            if let Err(error) = driver_result {
                MaintainAction::Fail(error)
            } else if tunnel.failed() {
                MaintainAction::Rebuild("TUN forwarder exited".to_owned())
            } else {
                match tunnel.refresh_routes(&mut self.network, &mut self.journal) {
                    Ok(RefreshOutcome::NoChange) => MaintainAction::Ok,
                    Ok(RefreshOutcome::Rebound {
                        alias,
                        power_resume,
                    }) => {
                        let killed = tunnel.kill_connections(None);
                        if killed > 0 {
                            log::info!(
                                "flushed {killed} active TUN connections after underlay transition to `{alias}`"
                            );
                        }
                        MaintainAction::RestartSidecar {
                            alias: Some(alias),
                            require_restart: power_resume,
                        }
                    }
                    Ok(RefreshOutcome::ResumedSameUnderlay { alias }) => {
                        let killed = tunnel.kill_connections(None);
                        if killed > 0 {
                            log::info!("flushed {killed} stale TUN connections after power resume");
                        }
                        MaintainAction::RestartSidecar {
                            alias,
                            require_restart: true,
                        }
                    }
                    Ok(RefreshOutcome::NeedsTunnelRebuild { reason }) => {
                        MaintainAction::Rebuild(reason)
                    }
                    Err(error) => MaintainAction::Fail(error),
                }
            }
        };

        let result: io::Result<()> = match action {
            MaintainAction::Ok => Ok(()),
            MaintainAction::RestartSidecar {
                alias,
                require_restart,
            } => {
                let mut rebound = false;
                if let (Some(new_alias), Some(protected_dir)) =
                    (alias.as_deref(), self.config.parent())
                {
                    for cfg_name in ["engine.local.json", "xray.local.json"] {
                        let cfg_path = protected_dir.join("sidecars").join(cfg_name);
                        if cfg_path.exists() {
                            match crate::sidecar_manager::inject_xray_outbound_interface(
                                &cfg_path,
                                new_alias,
                            ) {
                                Ok(true) => rebound = true,
                                Ok(false) => {}
                                Err(err) => {
                                    log::warn!(
                                        "failed to rebind `{cfg_name}` to underlay `{new_alias}`: {err}"
                                    );
                                }
                            }
                        }
                    }
                }
                if rebound || require_restart {
                    if let Some(driver) = &mut self.driver {
                        if let Err(err) = driver.restart() {
                            log::warn!(
                                "failed to restart sidecar after underlay/power transition ({alias:?}): {err}"
                            );
                        }
                    }
                }
                Ok(())
            }
            MaintainAction::Rebuild(reason) => {
                if can_auto_rebuild(&mut self.rebuild_timestamps, Instant::now()) {
                    log::warn!("rebuilding TUN session automatically: {reason}");
                    if let Err(err) = self.recover().await {
                        log::error!("pre-rebuild TUN cleanup failed: {err}");
                        self.last_error = Some(err.to_string());
                        return;
                    }
                    match self.start().await {
                        Ok(()) => {
                            self.rebuild_pending = None;
                            self.last_error = None;
                            return;
                        }
                        Err(err) => {
                            log::warn!("TUN rebuild start failed transiently; scheduling retry: {err}");
                            self.last_error = Some(err.to_string());
                            self.rebuild_pending =
                                Some((reason, Instant::now() + Duration::from_secs(3)));
                            return;
                        }
                    }
                } else {
                    Err(io::Error::other(format!(
                        "TUN rebuild budget exhausted: {reason}"
                    )))
                }
            }
            MaintainAction::Fail(error) => Err(error),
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
        if let Some(driver) = self.driver.take() {
            driver.stop();
        }
        let mut first_failure = None;
        let report = self.journal.restore_with_failures(&mut self.network, |kind, error| {
            first_failure.get_or_insert_with(|| format!("{kind:?}: {error}"));
        })?;
        netd_netctl::flush_dns_cache();
        if report.remaining != 0 {
            let detail = first_failure.as_deref().unwrap_or("unknown recovery error");
            return Err(io::Error::other(format!(
                "recovery pending for {} network changes: {detail}",
                report.remaining
            )));
        }
        Ok(())
    }
}

fn read_optional(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn replace_config(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("apply.tmp");
    let res = (|| -> io::Result<()> {
        std::fs::write(&tmp, bytes)?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut backoff = std::time::Duration::from_millis(2);
        loop {
            match std::fs::rename(&tmp, path) {
                Ok(()) => return Ok(()),
                Err(error)
                    if matches!(error.raw_os_error(), Some(5 | 32))
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(std::time::Duration::from_millis(100));
                }
                Err(error) => return Err(error),
            }
        }
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

fn restore_config(path: &Path, previous: Option<&[u8]>) -> io::Result<()> {
    if let Some(bytes) = previous {
        return replace_config(path, bytes);
    }
    match std::fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn get_ci<'a>(obj: &'a serde_json::Map<String, serde_json::Value>, key: &str) -> Option<&'a serde_json::Value> {
    obj.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}

fn check_local_rule_files(config: &serde_json::Value) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let Some(root) = config.as_object() else {
        return Ok(());
    };
    let Some(rules) = get_ci(root, "route")
        .and_then(serde_json::Value::as_object)
        .and_then(|r| get_ci(r, "rule_set"))
        .and_then(serde_json::Value::as_array)
    else {
        return Ok(());
    };
    for rule in rules.iter().filter(|rule| {
        rule.as_object()
            .and_then(|m| get_ci(m, "type"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|kind| kind.eq_ignore_ascii_case("local"))
    }) {
        // The IPC validator has already restricted the path to protected sidecars.
        let path = rule
            .as_object()
            .and_then(|m| get_ci(m, "path"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if !std::fs::symlink_metadata(path).is_ok_and(|metadata| {
            metadata.is_file() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
        }) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("sing-box rule set unavailable: {path}. Install or update the rule sets before starting TUN."),
            ));
        }
    }
    Ok(())
}

/// Rejects dangerous sidecar JSON fields (file read/write primitives, RPC API)
/// that must never be accepted from unprivileged IPC `Command::ApplyConfig`.
fn validate_sidecar_json_for_ipc(value: &serde_json::Value, protected_dir: &Path) -> io::Result<()> {
    let Some(obj) = value.as_object() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sidecar JSON root must be an object",
        ));
    };

    fn check_case_collisions(val: &serde_json::Value) -> io::Result<()> {
        match val {
            serde_json::Value::Object(map) => {
                let mut seen = std::collections::HashSet::with_capacity(map.len());
                for (k, v) in map {
                    if !seen.insert(k.to_ascii_lowercase()) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("duplicate case-colliding sidecar JSON key `{k}` is forbidden via IPC"),
                        ));
                    }
                    check_case_collisions(v)?;
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    check_case_collisions(item)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    check_case_collisions(value)?;

    if get_ci(obj, "api").is_some() || get_ci(obj, "experimental").is_some() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "sidecar API / experimental endpoint is forbidden via IPC",
        ));
    }
    if let Some(log_obj) = get_ci(obj, "log").and_then(serde_json::Value::as_object) {
        for field in ["access", "error", "output"] {
            if let Some(path) = get_ci(log_obj, field).and_then(serde_json::Value::as_str) {
                let trimmed = path.trim();
                if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("none") {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("sidecar log.{field} file output is forbidden via IPC"),
                    ));
                }
            }
        }
    }
    if let Some(rule_sets) = get_ci(obj, "route")
        .and_then(serde_json::Value::as_object)
        .and_then(|r| get_ci(r, "rule_set"))
        .and_then(serde_json::Value::as_array)
    {
        let sidecars_dir = protected_dir.join("sidecars");
        let sidecars_norm = sidecars_dir
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        let expected_prefix = format!("{sidecars_norm}/");
        for rs in rule_sets {
            let Some(rs_obj) = rs.as_object() else {
                continue;
            };
            if get_ci(rs_obj, "type")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("local"))
            {
                let Some(raw_path) = get_ci(rs_obj, "path").and_then(serde_json::Value::as_str) else {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "local rule_set requires an explicit path under protected sidecars directory",
                    ));
                };
                let trimmed = raw_path.trim();
                let path_obj = Path::new(trimmed);
                let has_parent_dir = path_obj
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                    || trimmed
                        .split(['\\', '/'])
                        .any(|seg| seg == ".." || seg == ".");
                let norm = trimmed.replace('\\', "/");
                let norm_lower = norm.to_ascii_lowercase();
                let is_direct_child_srs = norm_lower
                    .strip_prefix(&expected_prefix)
                    .is_some_and(|child| {
                        !child.is_empty()
                            && !child.contains('/')
                            && child.ends_with(".srs")
                            && !trimmed.chars().any(char::is_control)
                    });
                if trimmed.is_empty() || has_parent_dir || !is_direct_child_srs {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "local rule_set path must be a direct .srs file inside C:\\ProgramData\\Netd\\sidecars",
                    ));
                }
            }
        }
    }
    fn scan_forbidden_keys(val: &serde_json::Value, in_acl_or_masq: bool) -> io::Result<()> {
        match val {
            serde_json::Value::Object(map) => {
                for (k, v) in map {
                    let lower = k.to_ascii_lowercase();
                    if matches!(
                        lower.as_str(),
                        "certificatefile"
                            | "keyfile"
                            | "cafile"
                            | "certfile"
                            | "certificate_path"
                            | "key_path"
                            | "private_key_path"
                            | "config_path"
                            | "state_directory"
                            | "cache_file"
                            | "ca"
                            | "geoip"
                            | "geosite"
                    ) || (in_acl_or_masq && matches!(lower.as_str(), "file" | "dir"))
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("sidecar file path field `{k}` is forbidden via IPC"),
                        ));
                    }
                    let next_scope =
                        in_acl_or_masq || matches!(lower.as_str(), "acl" | "masquerade");
                    scan_forbidden_keys(v, next_scope)?;
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    scan_forbidden_keys(item, in_acl_or_masq)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    scan_forbidden_keys(value, false)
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
        let control = Control::open(&path)
            .await
            .expect("startup must keep IPC online so user/CLI can recover pending entries");
        let diag = control.diagnostics();
        assert_eq!(diag.phase, Phase::Restoring);
        assert!(
            diag.last_error
                .as_deref()
                .is_some_and(|m| m.contains("recovery pending"))
        );
        assert_eq!(diag.pending_journal_changes, 1);
        drop(control);
        assert_eq!(Journal::open(&path).unwrap().phase(), Phase::Restoring);
        let pending: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(pending["changes"], changes);
    }

    #[test]
    fn ipc_sidecar_json_validator_blocks_file_io_and_api() {
        let protected = Path::new(r"C:\ProgramData\Netd");
        assert!(validate_sidecar_json_for_ipc(&json!({
            "log": { "loglevel": "warning" },
            "inbounds": [],
            "outbounds": [],
            "route": {
                "rule_set": [
                    { "type": "local", "tag": "geosite-cn", "format": "binary", "path": r"C:\ProgramData\Netd\sidecars\geosite-cn.srs" }
                ]
            }
        }), protected)
        .is_ok());

        for bad in [
            json!({ "route": { "rule_set": [{ "type": "local", "tag": "bad", "format": "binary", "path": r"C:\Windows\win.ini" }] } }),
            json!({ "Route": { "Rule_Set": [{ "Type": "local", "tag": "bad-ci", "format": "binary", "Path": r"C:\Windows\win.ini" }] } }),
            json!({ "route": { "rule_set": [{ "type": "local", "tag": "trav", "format": "binary", "path": r"C:\ProgramData\Netd\sidecars\..\secret.srs" }] } }),
            json!({ "log": { "access": "C:\\Windows\\win.ini" } }),
            json!({ "LOG": { "Access": "C:\\Windows\\win.ini" } }),
            json!({ "api": { "tag": "api" } }),
            json!({ "API": { "tag": "api" } }),
            json!({ "Experimental": { "clash_api": {} } }),
            json!({ "log": {}, "LOG": {} }),
            json!({ "outbounds": [{ "streamSettings": { "tlsSettings": { "keyFile": "C:\\secret.pem" } } }] }),
            json!({ "outbounds": [{ "streamSettings": { "tlsSettings": { "KeyFile": "C:\\secret.pem" } } }] }),
            json!({ "acl": { "file": "C:\\secret.acl" } }),
            json!({ "tls": { "ech": { "Config_Path": "C:\\ech.pem" } } }),
        ] {
            assert_eq!(
                validate_sidecar_json_for_ipc(&bad, protected)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied,
                "expected PermissionDenied for {bad}"
            );
        }

        // Inline Hysteria2 ACL remains permitted.
        assert!(validate_sidecar_json_for_ipc(&json!({
            "server": "1.2.3.4:443",
            "socks5": { "listen": "127.0.0.1:10808" },
            "acl": { "inline": ["direct(geoip:cn)"] }
        }), protected)
        .is_ok());
    }

    #[test]
    fn auto_rebuild_allows_two_recoveries_per_window_and_resets_after_expiry() {
        let mut history = VecDeque::new();
        let t0 = Instant::now();
        assert!(can_auto_rebuild(&mut history, t0));
        assert!(can_auto_rebuild(&mut history, t0 + Duration::from_secs(10)));
        assert!(!can_auto_rebuild(&mut history, t0 + Duration::from_secs(20)));

        // Once the 120s window expires, old timestamps are pruned and rebuild recovers.
        assert!(can_auto_rebuild(&mut history, t0 + Duration::from_secs(135)));
    }
}
