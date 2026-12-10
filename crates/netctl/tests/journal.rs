use std::collections::HashMap;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::PathBuf;

use netd_netctl::{ChangeKind, Journal, NetworkBackend, RestoreReport};
use netd_protocol::Phase;
use serde_json::{Value, json};
use tempfile::tempdir;

#[derive(Default)]
struct TestNetwork {
    values: HashMap<(ChangeKind, String), Value>,
    writes: Vec<String>,
    fail_write_for: Option<&'static str>,
    verify_intent_in: Option<PathBuf>,
    competing_create: bool,
}

impl NetworkBackend for TestNetwork {
    fn read(&mut self, kind: ChangeKind, id: &str) -> io::Result<Option<Value>> {
        Ok(self.values.get(&(kind, id.to_owned())).cloned())
    }

    fn write(&mut self, kind: ChangeKind, id: &str, value: Option<&Value>) -> io::Result<()> {
        if let Some(path) = &self.verify_intent_in {
            let disk: Value = serde_json::from_slice(&fs::read(path)?).unwrap();
            let change = disk["changes"].as_array().unwrap().last().unwrap();
            assert_eq!(change["resource_id"], id);
            assert_eq!(change["kind"], json!(kind));
            assert_eq!(change["old_value"], json!(self.read(kind, id)?));
            assert_eq!(change["expected_value"], json!(value));
        }

        self.writes.push(id.to_owned());
        if self.fail_write_for == Some(id) {
            return Err(io::Error::other("injected network write failure"));
        }
        let key = (kind, id.to_owned());
        if let Some(value) = value {
            if self.competing_create {
                self.values.insert(key, json!(99));
                return Err(io::Error::from(ErrorKind::AlreadyExists));
            }
            self.values.insert(key, value.clone());
        } else if self.values.remove(&key).is_none() {
            return Err(io::Error::from(ErrorKind::NotFound));
        }
        Ok(())
    }
}

#[test]
fn interrupted_preparing_recovers_committed_changes_in_reverse() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("journal.json");
    let mut network = TestNetwork::default();
    network
        .write(ChangeKind::InterfaceDns, "dns", Some(&json!(["original"])))
        .unwrap();
    network.verify_intent_in = Some(path.clone());

    let mut journal = Journal::open(&path).unwrap();
    journal.begin().unwrap();
    journal
        .apply(&mut network, ChangeKind::Route, "route", Some(json!(10)))
        .unwrap();
    journal
        .apply(
            &mut network,
            ChangeKind::InterfaceDns,
            "dns",
            Some(json!(["tun"])),
        )
        .unwrap();
    drop(journal);

    network.verify_intent_in = None;
    network.writes.clear();
    let mut journal = Journal::open(&path).unwrap();
    assert_eq!(journal.phase(), Phase::Preparing);
    assert!(journal.begin().is_err());
    let report = journal.restore(&mut network).unwrap();

    assert_eq!(
        report,
        RestoreReport {
            restored: 2,
            ..RestoreReport::default()
        }
    );
    assert_eq!(network.writes, ["dns", "route"]);
    assert_eq!(network.read(ChangeKind::Route, "route").unwrap(), None);
    assert_eq!(
        network.read(ChangeKind::InterfaceDns, "dns").unwrap(),
        Some(json!(["original"]))
    );
    assert_eq!(journal.phase(), Phase::Idle);
    assert!(!path.exists());
    assert!(!path.with_extension("json.tmp").exists());
}

#[test]
fn interrupted_preparing_before_network_write_recovers_an_absent_route() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("journal.json");
    let mut network = TestNetwork {
        fail_write_for: Some("route"),
        verify_intent_in: Some(path.clone()),
        ..TestNetwork::default()
    };
    let mut journal = Journal::open(&path).unwrap();
    journal.begin().unwrap();
    assert!(
        journal
            .apply(&mut network, ChangeKind::Route, "route", Some(json!(10)))
            .is_err()
    );
    drop(journal);

    network.verify_intent_in = None;
    network.fail_write_for = None;
    let mut journal = Journal::open(&path).unwrap();
    assert_eq!(journal.phase(), Phase::Preparing);
    let report = journal.restore(&mut network).unwrap();
    assert_eq!(report.remaining, 0);
    assert_eq!(network.read(ChangeKind::Route, "route").unwrap(), None);
    assert_eq!(journal.phase(), Phase::Idle);
    assert!(!path.exists());
}

#[test]
fn recovery_preserves_settings_changed_by_another_writer() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("journal.json");
    let mut journal = Journal::open(&path).unwrap();
    let mut network = TestNetwork::default();
    network
        .write(ChangeKind::InterfaceDns, "dns", Some(&json!(["original"])))
        .unwrap();
    journal.begin().unwrap();
    journal
        .apply(
            &mut network,
            ChangeKind::InterfaceDns,
            "dns",
            Some(json!(["tun"])),
        )
        .unwrap();
    journal.activate().unwrap();
    network
        .write(ChangeKind::InterfaceDns, "dns", Some(&json!(["external"])))
        .unwrap();
    drop(journal);

    let mut journal = Journal::open(&path).unwrap();
    assert_eq!(journal.phase(), Phase::Active);
    let report = journal.restore(&mut network).unwrap();
    assert_eq!(
        report,
        RestoreReport {
            skipped: 1,
            ..RestoreReport::default()
        }
    );
    assert_eq!(
        network.read(ChangeKind::InterfaceDns, "dns").unwrap(),
        Some(json!(["external"]))
    );
    assert_eq!(journal.phase(), Phase::Idle);
}

#[test]
fn rollback_continues_on_other_resources_and_retries_failed_changes() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("journal.json");
    let mut journal = Journal::open(&path).unwrap();
    let mut network = TestNetwork::default();
    journal.begin().unwrap();
    for (id, metric) in [("blocked", 10), ("independent", 20), ("blocked", 30)] {
        journal
            .apply(&mut network, ChangeKind::Route, id, Some(json!(metric)))
            .unwrap();
    }
    journal.activate().unwrap();
    network.writes.clear();
    network.fail_write_for = Some("blocked");
    let mut failures = Vec::new();
    let report = journal
        .restore_with_failures(&mut network, |kind, error| failures.push((kind, error.kind())))
        .unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].0, ChangeKind::Route);
    assert_eq!(
        report,
        RestoreReport {
            restored: 1,
            skipped: 0,
            failed: 1,
            remaining: 2
        }
    );
    assert_eq!(network.writes, ["blocked", "independent"]);
    assert_eq!(journal.phase(), Phase::Restoring);
    assert!(journal.begin().is_err());
    drop(journal);

    network.fail_write_for = None;
    let mut journal = Journal::open(&path).unwrap();
    assert_eq!(journal.phase(), Phase::Restoring);
    let report = journal.restore(&mut network).unwrap();
    assert_eq!(report.restored, 2);
    assert_eq!(report.remaining, 0);
    assert!(network.values.is_empty());
    assert_eq!(journal.phase(), Phase::Idle);
}

#[test]
fn failed_journal_save_prevents_network_write() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("journal.json");
    let mut journal = Journal::open(&path).unwrap();
    journal.begin().unwrap();
    fs::create_dir(path.with_extension("json.tmp")).unwrap();
    let mut network = TestNetwork::default();

    assert!(
        journal
            .apply(&mut network, ChangeKind::Route, "route", Some(json!(10)))
            .is_err()
    );
    assert!(network.writes.is_empty());
    let disk: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(disk["changes"], json!([]));
}

#[test]
fn recovery_reverses_route_replacement_while_active() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("journal.json");
    let mut journal = Journal::open(&path).unwrap();
    let mut network = TestNetwork::default();
    journal.begin().unwrap();
    journal
        .apply(
            &mut network,
            ChangeKind::Route,
            "old-bypass",
            Some(json!(10)),
        )
        .unwrap();
    journal.activate().unwrap();
    journal
        .apply(
            &mut network,
            ChangeKind::Route,
            "new-bypass",
            Some(json!(20)),
        )
        .unwrap();
    journal
        .apply(&mut network, ChangeKind::Route, "old-bypass", None)
        .unwrap();
    drop(journal);

    let mut journal = Journal::open(&path).unwrap();
    network.writes.clear();
    // Simulate an unplugged interface where recreating old-bypass would fail.
    network.fail_write_for = Some("old-bypass");
    let report = journal.restore(&mut network).unwrap();
    assert_eq!(report.restored, 1);
    assert_eq!(report.failed, 0);
    assert_eq!(network.writes, ["new-bypass"]);
    assert!(network.values.is_empty());
    assert_eq!(journal.phase(), Phase::Idle);
}

#[test]
fn only_one_instance_can_hold_the_journal() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("journal.json");
    let journal = Journal::open(&path).unwrap();
    assert!(Journal::open(&path).is_err());
    drop(journal);
    assert_eq!(Journal::open(&path).unwrap().phase(), Phase::Idle);
}

#[test]
fn a_rejected_creation_does_not_make_a_foreign_route_owned_by_netd() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("journal.json");
    let mut journal = Journal::open(&path).unwrap();
    let mut network = TestNetwork {
        competing_create: true,
        ..TestNetwork::default()
    };
    journal.begin().unwrap();
    assert_eq!(
        journal
            .apply(&mut network, ChangeKind::Route, "bypass", Some(json!(0)))
            .unwrap_err()
            .kind(),
        ErrorKind::AlreadyExists
    );
    drop(journal);
    let mut journal = Journal::open(&path).unwrap();
    assert_eq!(journal.restore(&mut network).unwrap().remaining, 0);
    assert_eq!(
        network.read(ChangeKind::Route, "bypass").unwrap(),
        Some(json!(99))
    );
}

#[test]
fn a_missing_old_value_is_invalid_instead_of_being_treated_as_creation() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("journal.json");
    let malformed = br#"{"phase":"preparing","changes":[{"kind":"route","resource_id":"route","expected_value":10}]}"#;
    fs::write(&path, malformed).unwrap();
    let Err(error) = Journal::open(&path) else {
        panic!("a damaged journal must fail to open");
    };
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert_eq!(fs::read(&path).unwrap(), malformed);
}
