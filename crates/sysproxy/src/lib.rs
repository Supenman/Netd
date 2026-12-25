pub mod notify;
pub mod uwp;
mod windows;

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

pub use notify::{
    NETD_AUMID, NotificationClickHandler, NotificationLevel, encode_utf16_fixed,
    register_windows_app_user_model_id, sanitize_notification_text,
    set_notification_click_handler, show_windows_notification,
};
pub use windows::{
    AdapterSnapshot, WindowsSysProxy, apply_win11_window_chrome, clear_user_proxy_env_vars,
    command_matches_exe, decode_dib_to_rgba, default_journal_path, force_disable_wininet_proxy,
    is_url_protocol_registered, is_valid_protocol_scheme, list_network_adapters,
    list_running_process_names, open_external_url, protocol_command_for_exe,
    read_clipboard_image_rgba, read_clipboard_text, register_url_protocol, unregister_url_protocol,
    unregister_url_protocol_for_exe, write_clipboard_text,
};

pub fn network_fingerprint_from_adapters(adapters: &[AdapterSnapshot]) -> Option<String> {
    let mut parts: Vec<String> = adapters
        .iter()
        .filter(|a| a.oper_up && !a.cidrs.is_empty())
        .filter(|a| {
            let name = a.friendly_name.to_ascii_lowercase();
            let desc = a.description.to_ascii_lowercase();
            !name.starts_with("netd-")
                && !name.contains("loopback")
                && !name.contains("vethernet")
                && !name.contains("wsl")
                && !name.contains("tailscale")
                && !name.contains("wireguard")
                && !name.contains("zerotier")
                && !name.contains("docker")
                && !desc.contains("wintun")
                && !desc.contains("hyper-v")
                && !desc.contains("vmware")
                && !desc.contains("virtualbox")
                && !desc.contains("tailscale")
                && !desc.contains("wireguard")
        })
        .filter_map(|a| {
            let mut cidrs: Vec<String> = a
                .cidrs
                .iter()
                .filter(|cidr| {
                    let ip_part = cidr.split('/').next().unwrap_or(cidr).to_ascii_lowercase();
                    !ip_part.starts_with("169.254.")
                        && !ip_part.starts_with("127.")
                        && !ip_part.starts_with("fe80:")
                        && ip_part != "::1"
                })
                .cloned()
                .collect();
            if cidrs.is_empty() {
                return None;
            }
            cidrs.sort();
            cidrs.dedup();
            Some(format!("{}={}", a.friendly_name, cidrs.join(",")))
        })
        .collect();
    if parts.is_empty() {
        None
    } else {
        parts.sort();
        Some(parts.join(";"))
    }
}

pub const DEFAULT_BYPASS: &str = "localhost;*.localhost;127.*;[::1];169.254.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;*.local;*.lan;*.internal;*.ts.net;*.home.arpa;<local>";

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyState {
    pub enabled: bool,
    pub server: Option<String>,
    pub bypass: Option<String>,
}

impl ProxyState {
    fn normalized(&self) -> Self {
        Self {
            enabled: self.enabled,
            server: self.server.clone().filter(|s| !s.is_empty()),
            bypass: self.bypass.clone().filter(|s| !s.is_empty()),
        }
    }
}

pub trait SysProxyBackend {
    fn read(&mut self) -> io::Result<ProxyState>;
    fn write(&mut self, state: &ProxyState) -> io::Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreOutcome {
    AlreadyIdle,
    Restored,
    SkippedExternalChange,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct JournalRecord {
    old_value: ProxyState,
    expected_value: ProxyState,
}

/// User-session journal for explicit WinINet system proxy settings.
/// Keeps a lock file and atomic JSON snapshot so abnormal exits can restore
/// the user's original proxy without overwriting external changes.
pub struct SysProxyJournal {
    path: PathBuf,
    record: Option<JournalRecord>,
    _lock: File,
}

impl SysProxyJournal {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("lock"))?;
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(_) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(error) => return Err(io::Error::from(error)),
            }
        }

        let record = match fs::read(&path) {
            Ok(bytes) => {
                let parsed: JournalRecord = serde_json::from_slice(&bytes)
                    .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
                Some(parsed)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };

        Ok(Self {
            path,
            record,
            _lock: lock,
        })
    }

    pub fn is_active(&self) -> bool {
        self.record.is_some()
    }

    pub fn apply(
        &mut self,
        backend: &mut impl SysProxyBackend,
        target: ProxyState,
    ) -> io::Result<()> {
        if target
            .server
            .as_deref()
            .is_some_and(|s| s.contains('\0'))
            || target
                .bypass
                .as_deref()
                .is_some_and(|s| s.contains('\0'))
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "system proxy settings cannot contain NUL bytes",
            ));
        }
        if target.enabled
            && target
                .server
                .as_deref()
                .is_none_or(|server| server.trim().is_empty())
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "enabled system proxy requires a non-empty server address",
            ));
        }

        let previous_record = self.record.take();
        let old_value = match &previous_record {
            Some(existing) => existing.old_value.clone(),
            None => backend.read()?,
        };
        let next = JournalRecord {
            old_value: old_value.clone(),
            expected_value: target.clone(),
        };
        if let Err(error) = self.save(&next) {
            self.record = previous_record;
            return Err(error);
        }
        if let Err(error) = backend.write(&target) {
            // Best-effort rollback so a partial write never leaves WinINet or journal inconsistent.
            match previous_record {
                Some(prev) => {
                    let _ = backend.write(&prev.expected_value);
                    let _ = self.save(&prev);
                    self.record = Some(prev);
                }
                None => {
                    let _ = backend.write(&old_value);
                    let _ = robust_remove(&self.path);
                    self.record = None;
                }
            }
            return Err(error);
        }
        self.record = Some(next);
        Ok(())
    }

    pub fn restore(&mut self, backend: &mut impl SysProxyBackend) -> io::Result<RestoreOutcome> {
        let Some(record) = &self.record else {
            return Ok(RestoreOutcome::AlreadyIdle);
        };
        let current = backend.read()?;
        let outcome = if current.normalized() == record.expected_value.normalized() {
            backend.write(&record.old_value)?;
            RestoreOutcome::Restored
        } else {
            RestoreOutcome::SkippedExternalChange
        };
        robust_remove(&self.path)?;
        self.record = None;
        Ok(outcome)
    }

    fn save(&self, record: &JournalRecord) -> io::Result<()> {
        let temporary = self.path.with_extension("json.tmp");
        let mut file = File::create(&temporary)?;
        serde_json::to_writer(&mut file, record).map_err(io::Error::other)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        robust_rename(&temporary, &self.path)
    }
}

const ROBUST_IO_BUDGET: Duration = Duration::from_secs(2);

fn is_transient_windows_lock(error: &io::Error) -> bool {
    // ERROR_ACCESS_DENIED (5) or ERROR_SHARING_VIOLATION (32) from AV/indexers.
    matches!(error.raw_os_error(), Some(5 | 32))
}

fn retry_while_busy(mut op: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    let deadline = Instant::now() + ROBUST_IO_BUDGET;
    let mut backoff = Duration::from_millis(1);
    loop {
        match op() {
            Ok(()) => return Ok(()),
            Err(error) if is_transient_windows_lock(&error) && Instant::now() < deadline => {
                thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_millis(100));
            }
            Err(error) => return Err(error),
        }
    }
}

pub(crate) fn robust_rename(from: &Path, to: &Path) -> io::Result<()> {
    retry_while_busy(|| fs::rename(from, to))
}

pub(crate) fn robust_remove(path: &Path) -> io::Result<()> {
    retry_while_busy(|| match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[derive(Default)]
    struct MockBackend {
        state: ProxyState,
        writes: usize,
    }

    impl SysProxyBackend for MockBackend {
        fn read(&mut self) -> io::Result<ProxyState> {
            Ok(self.state.clone())
        }

        fn write(&mut self, state: &ProxyState) -> io::Result<()> {
            self.state = state.clone();
            self.writes += 1;
            Ok(())
        }
    }

    #[test]
    fn apply_and_crash_recovery_restore_original_proxy() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("sysproxy-journal.json");
        let original = ProxyState {
            enabled: false,
            server: Some("corp.proxy:8080".to_owned()),
            bypass: Some("<local>".to_owned()),
        };
        let mut backend = MockBackend {
            state: original.clone(),
            writes: 0,
        };

        let mut journal = SysProxyJournal::open(&path).unwrap();
        journal
            .apply(
                &mut backend,
                ProxyState {
                    enabled: true,
                    server: Some("127.0.0.1:7890".to_owned()),
                    bypass: Some(DEFAULT_BYPASS.to_owned()),
                },
            )
            .unwrap();
        assert!(journal.is_active());
        assert!(backend.state.enabled);
        drop(journal);

        let mut recovered = SysProxyJournal::open(&path).unwrap();
        assert!(recovered.is_active());
        assert_eq!(
            recovered.restore(&mut backend).unwrap(),
            RestoreOutcome::Restored
        );
        assert_eq!(backend.state, original);
        assert!(!recovered.is_active());
        assert!(!path.exists());
    }

    #[test]
    fn restore_skips_overwrite_if_user_changed_proxy_externally() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("sysproxy-journal.json");
        let mut backend = MockBackend::default();

        let mut journal = SysProxyJournal::open(&path).unwrap();
        journal
            .apply(
                &mut backend,
                ProxyState {
                    enabled: true,
                    server: Some("127.0.0.1:7890".to_owned()),
                    bypass: Some("<local>".to_owned()),
                },
            )
            .unwrap();

        let external = ProxyState {
            enabled: true,
            server: Some("10.0.0.2:3128".to_owned()),
            bypass: Some("*.internal".to_owned()),
        };
        backend.state = external.clone();

        assert_eq!(
            journal.restore(&mut backend).unwrap(),
            RestoreOutcome::SkippedExternalChange
        );
        assert_eq!(backend.state, external);
        assert!(!path.exists());
    }

    #[test]
    fn only_one_instance_holds_the_sysproxy_journal_lock() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("sysproxy-journal.json");
        let journal = SysProxyJournal::open(&path).unwrap();
        assert!(SysProxyJournal::open(&path).is_err());
        drop(journal);
        assert!(!SysProxyJournal::open(&path).unwrap().is_active());
    }

    #[test]
    fn restore_treats_empty_string_and_none_equivalently() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("sysproxy-journal.json");
        let mut backend = MockBackend::default();

        let mut journal = SysProxyJournal::open(&path).unwrap();
        journal
            .apply(
                &mut backend,
                ProxyState {
                    enabled: true,
                    server: Some("127.0.0.1:10809".to_owned()),
                    bypass: None,
                },
            )
            .unwrap();
        // WinINet may report an unset bypass field as an empty string instead of None.
        backend.state.bypass = Some(String::new());
        assert_eq!(
            journal.restore(&mut backend).unwrap(),
            RestoreOutcome::Restored
        );
    }

    #[test]
    fn reapply_failure_rolls_back_backend_and_preserves_previous_journal_record() {
        struct FailSecondApplyBackend {
            state: ProxyState,
            fail_target_server: String,
        }
        impl SysProxyBackend for FailSecondApplyBackend {
            fn read(&mut self) -> io::Result<ProxyState> {
                Ok(self.state.clone())
            }
            fn write(&mut self, state: &ProxyState) -> io::Result<()> {
                if state.server.as_deref() == Some(self.fail_target_server.as_str()) {
                    return Err(io::Error::other("simulated write failure"));
                }
                self.state = state.clone();
                Ok(())
            }
        }

        let dir = tempdir().unwrap();
        let path = dir.path().join("sysproxy-journal.json");
        let original = ProxyState {
            enabled: false,
            server: Some("corp.proxy:8080".to_owned()),
            bypass: Some("<local>".to_owned()),
        };
        let first_target = ProxyState {
            enabled: true,
            server: Some("127.0.0.1:10809".to_owned()),
            bypass: Some("<local>".to_owned()),
        };
        let second_target = ProxyState {
            enabled: true,
            server: Some("127.0.0.1:10819".to_owned()),
            bypass: Some("<local>".to_owned()),
        };
        let mut backend = FailSecondApplyBackend {
            state: original.clone(),
            fail_target_server: "127.0.0.1:10819".to_owned(),
        };

        let mut journal = SysProxyJournal::open(&path).unwrap();
        journal.apply(&mut backend, first_target.clone()).unwrap();
        assert!(journal.apply(&mut backend, second_target).is_err());

        // Active state must remain rolled back to first_target (not original).
        assert_eq!(backend.state, first_target);

        // Re-opening from disk must still see first_target -> restore returns original.
        drop(journal);
        let mut recovered = SysProxyJournal::open(&path).unwrap();
        assert_eq!(
            recovered.restore(&mut backend).unwrap(),
            RestoreOutcome::Restored
        );
        assert_eq!(backend.state, original);
    }

    #[test]
    fn computes_deterministic_network_fingerprint_excluding_netd_and_down_nics() {
        let a = AdapterSnapshot {
            friendly_name: "Wi-Fi".to_owned(),
            description: "Intel Wi-Fi 6E".to_owned(),
            dns_suffix: "home.arpa".to_owned(),
            cidrs: vec!["192.168.1.0/24".to_owned()],
            oper_up: true,
        };
        let b = AdapterSnapshot {
            friendly_name: "Ethernet".to_owned(),
            description: "Realtek Gaming GbE".to_owned(),
            dns_suffix: String::new(),
            cidrs: vec!["10.0.0.0/24".to_owned()],
            oper_up: true,
        };
        let netd = AdapterSnapshot {
            friendly_name: "Netd-abcd".to_owned(),
            description: "Wintun Userspace Tunnel".to_owned(),
            dns_suffix: String::new(),
            cidrs: vec!["198.18.0.1/32".to_owned()],
            oper_up: true,
        };
        let down = AdapterSnapshot {
            friendly_name: "Bluetooth Network Connection".to_owned(),
            description: "Bluetooth PAN".to_owned(),
            dns_suffix: String::new(),
            cidrs: vec!["169.254.0.0/16".to_owned()],
            oper_up: false,
        };

        let fp1 = network_fingerprint_from_adapters(&[a.clone(), netd.clone(), b.clone(), down.clone()]);
        let fp2 = network_fingerprint_from_adapters(&[b, a]);
        assert_eq!(fp1, fp2);
        assert_eq!(
            fp1.as_deref(),
            Some("Ethernet=10.0.0.0/24;Wi-Fi=192.168.1.0/24")
        );
        assert_eq!(network_fingerprint_from_adapters(&[netd, down]), None);
    }
}
