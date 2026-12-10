use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use netd_protocol::Phase;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const JOURNAL_PATH: &str = r"C:\ProgramData\Netd\journal.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Adapter,
    InterfaceAddress,
    Route,
    InterfaceDns,
}

/// Values describe the exact resource identified by (kind, resource_id).
/// Use durable identifiers and return None for an absent resource. An ID used
/// to create a resource must belong to Netd so it can be deleted after a crash.
pub trait NetworkBackend {
    fn read(&mut self, kind: ChangeKind, resource_id: &str) -> io::Result<Option<Value>>;

    /// None deletes the resource. Deletion must be safe to repeat.
    /// A rejected creation can return AlreadyExists if it made no changes.
    fn write(
        &mut self,
        kind: ChangeKind,
        resource_id: &str,
        value: Option<&Value>,
    ) -> io::Result<()>;
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RestoreReport {
    pub restored: usize,
    pub skipped: usize,
    pub failed: usize,
    pub remaining: usize,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Change {
    kind: ChangeKind,
    resource_id: String,
    #[serde(deserialize_with = "Option::deserialize")]
    old_value: Option<Value>,
    #[serde(deserialize_with = "Option::deserialize")]
    expected_value: Option<Value>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    phase: Phase,
    changes: Vec<Change>,
}

pub struct Journal {
    path: PathBuf,
    snapshot: Snapshot,
    _lock: File,
}

impl Journal {
    /// The caller provisions the journal directory with restricted write access.
    /// Keep the lock file in place so all instances lock the same file.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("lock"))?;
        lock.try_lock().map_err(io::Error::from)?;

        let snapshot = match fs::read(&path) {
            Ok(bytes) => {
                let snapshot: Snapshot = serde_json::from_slice(&bytes)
                    .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
                if snapshot.phase == Phase::Idle {
                    if snapshot.changes.is_empty() {
                        log::warn!("removing stale empty idle journal {}", path.display());
                        let _ = robust_remove(&path);
                        snapshot
                    } else {
                        return Err(io::Error::new(
                            ErrorKind::InvalidData,
                            "unexpected idle journal",
                        ));
                    }
                } else {
                    snapshot
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Snapshot {
                phase: Phase::Idle,
                changes: Vec::new(),
            },
            Err(error) => return Err(error),
        };
        Ok(Self {
            path,
            snapshot,
            _lock: lock,
        })
    }

    pub fn phase(&self) -> Phase {
        self.snapshot.phase
    }

    pub fn pending_changes(&self) -> usize {
        self.snapshot.changes.len()
    }

    /// On daemon startup, call restore before serving commands or beginning a session.
    pub fn begin(&mut self) -> io::Result<()> {
        if self.phase() != Phase::Idle {
            return Err(io::Error::other(
                "the journal must be recovered before starting",
            ));
        }
        self.set_phase(Phase::Preparing)
    }

    pub fn activate(&mut self) -> io::Result<()> {
        if self.phase() != Phase::Preparing {
            return Err(io::Error::other("activation requires the preparing phase"));
        }
        self.set_phase(Phase::Active)
    }

    /// Record the intent before applying it. If the write fails, recover the
    /// pending transaction before using the network state.
    pub fn apply(
        &mut self,
        backend: &mut impl NetworkBackend,
        kind: ChangeKind,
        resource_id: &str,
        expected_value: Option<Value>,
    ) -> io::Result<()> {
        if !matches!(self.phase(), Phase::Preparing | Phase::Active) {
            return Err(io::Error::other(
                "network changes require a prepared session",
            ));
        }
        let old_value = backend.read(kind, resource_id)?;
        if old_value == expected_value {
            return Ok(());
        }

        // JSON null represents absence on disk.
        if old_value.as_ref().is_some_and(Value::is_null)
            || expected_value.as_ref().is_some_and(Value::is_null)
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "network value cannot be JSON null",
            ));
        }

        // Deleting a resource created by Netd in this session cancels its
        // creation entry instead of appending a delete that restore() would
        // later have to recreate on a possibly disconnected interface.
        if expected_value.is_none() {
            let created_index = {
                let mut matching = self
                    .snapshot
                    .changes
                    .iter()
                    .enumerate()
                    .filter(|(_, change)| {
                        change.kind == kind && change.resource_id == resource_id
                    });
                match (matching.next(), matching.next()) {
                    (Some((index, change)), None) if change.old_value.is_none() => Some(index),
                    _ => None,
                }
            };
            if let Some(index) = created_index {
                match backend.write(kind, resource_id, None) {
                    Ok(()) => {}
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
                let removed = self.snapshot.changes.remove(index);
                if let Err(error) = self.save() {
                    self.snapshot.changes.insert(index, removed);
                    return Err(error);
                }
                return Ok(());
            }
        }
        self.snapshot.changes.push(Change {
            kind,
            resource_id: resource_id.to_owned(),
            old_value,
            expected_value,
        });
        if let Err(error) = self.save() {
            self.snapshot.changes.pop();
            return Err(error);
        }
        let change = self.snapshot.changes.last().unwrap();
        let result = backend.write(kind, resource_id, change.expected_value.as_ref());
        if change.old_value.is_none()
            && result
                .as_ref()
                .is_err_and(|error| error.kind() == ErrorKind::AlreadyExists)
        {
            // The backend did not create this resource. Do not delete the competing one.
            let rejected = self.snapshot.changes.pop().unwrap();
            if let Err(error) = self.save() {
                self.snapshot.changes.push(rejected);
                return Err(error);
            }
        }
        result
    }

    /// Recover interrupted preparation, stop an active session, or retry a
    /// prior rollback. Keep failed entries in Restoring for a subsequent pass.
    pub fn restore(&mut self, backend: &mut impl NetworkBackend) -> io::Result<RestoreReport> {
        self.restore_with_failures(backend, |_, _| {})
    }

    pub fn restore_with_failures(
        &mut self,
        backend: &mut impl NetworkBackend,
        mut on_failure: impl FnMut(ChangeKind, &io::Error),
    ) -> io::Result<RestoreReport> {
        let mut report = RestoreReport::default();
        if self.phase() == Phase::Idle {
            return Ok(report);
        }
        if self.phase() != Phase::Restoring {
            self.set_phase(Phase::Restoring)?;
        }

        let mut failed_resources = HashSet::new();
        for index in (0..self.snapshot.changes.len()).rev() {
            let change = &self.snapshot.changes[index];
            let resource = (change.kind, change.resource_id.clone());
            // Retry earlier changes to this resource after the failed change.
            if failed_resources.contains(&resource) {
                continue;
            }
            match change.restore(backend) {
                Ok(true) => report.restored += 1,
                Ok(false) => report.skipped += 1,
                Err(error) => {
                    log::warn!(
                        "failed to restore {:?} {}: {error}",
                        change.kind,
                        change.resource_id
                    );
                    on_failure(change.kind, &error);
                    report.failed += 1;
                    failed_resources.insert(resource);
                    continue;
                }
            }
            let completed = self.snapshot.changes.remove(index);
            if let Err(error) = self.save() {
                self.snapshot.changes.insert(index, completed);
                return Err(error);
            }
        }
        report.remaining = self.snapshot.changes.len();
        if report.remaining == 0 {
            robust_remove(&self.path)?;
            self.snapshot.phase = Phase::Idle;
        }
        Ok(report)
    }

    fn set_phase(&mut self, phase: Phase) -> io::Result<()> {
        let previous = std::mem::replace(&mut self.snapshot.phase, phase);
        if let Err(error) = self.save() {
            self.snapshot.phase = previous;
            return Err(error);
        }
        Ok(())
    }

    fn save(&self) -> io::Result<()> {
        let temporary = self.path.with_extension("json.tmp");
        let mut file = File::create(&temporary)?;
        serde_json::to_writer(&mut file, &self.snapshot).map_err(io::Error::other)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        robust_rename(&temporary, &self.path)
    }
}

impl Change {
    fn restore(&self, backend: &mut impl NetworkBackend) -> io::Result<bool> {
        if self.old_value.is_some()
            && backend.read(self.kind, &self.resource_id)? != self.expected_value
        {
            return Ok(false);
        }

        match backend.write(self.kind, &self.resource_id, self.old_value.as_ref()) {
            Err(error) if self.old_value.is_none() && error.kind() == ErrorKind::NotFound => {
                Ok(true)
            }
            result => result.map(|()| true),
        }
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

fn robust_rename(from: &Path, to: &Path) -> io::Result<()> {
    retry_while_busy(|| fs::rename(from, to))
}

fn robust_remove(path: &Path) -> io::Result<()> {
    retry_while_busy(|| match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    })
}
