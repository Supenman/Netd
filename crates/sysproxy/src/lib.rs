mod windows;

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub use windows::{WindowsSysProxy, default_journal_path};

pub const DEFAULT_BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyState {
    pub enabled: bool,
    pub server: Option<String>,
    pub bypass: Option<String>,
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

#[derive(Debug, Deserialize, Serialize)]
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
        lock.try_lock().map_err(io::Error::from)?;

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

        let old_value = match &self.record {
            Some(existing) => existing.old_value.clone(),
            None => backend.read()?,
        };
        let next = JournalRecord {
            old_value,
            expected_value: target.clone(),
        };
        self.save(&next)?;
        self.record = Some(next);
        backend.write(&target)
    }

    pub fn restore(&mut self, backend: &mut impl SysProxyBackend) -> io::Result<RestoreOutcome> {
        let Some(record) = &self.record else {
            return Ok(RestoreOutcome::AlreadyIdle);
        };
        let current = backend.read()?;
        let outcome = if current == record.expected_value {
            backend.write(&record.old_value)?;
            RestoreOutcome::Restored
        } else {
            RestoreOutcome::SkippedExternalChange
        };
        match fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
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
        fs::rename(temporary, &self.path)
    }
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
}
