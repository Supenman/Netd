use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null_mut;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS},
    System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_ENUMERATE_SUB_KEYS, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW,
    },
};

use crate::{robust_remove, robust_rename};

const APP_CONTAINER_MAPPINGS: &str =
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings";
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UwpLoopbackStatus {
    pub total_containers: usize,
    pub currently_exempt: usize,
    pub added_by_netd: usize,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UwpRecord {
    added_sids: BTreeSet<String>,
}

pub fn default_uwp_journal_path() -> io::Result<PathBuf> {
    let base = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "LOCALAPPDATA is not set"))?;
    Ok(base.join("Netd").join("uwp-loopback-journal.json"))
}

pub fn status(journal_path: &Path) -> io::Result<UwpLoopbackStatus> {
    let containers = list_app_containers()?;
    let exempt = list_exempt_sids()?;
    let record = load_record(journal_path)?;
    let currently_exempt = containers.iter().filter(|sid| exempt.contains(*sid)).count();
    Ok(UwpLoopbackStatus {
        total_containers: containers.len(),
        currently_exempt,
        added_by_netd: record.added_sids.len(),
    })
}

/// Exempts all non-exempt AppContainer SIDs via `CheckNetIsolation.exe` and
/// records ONLY the SIDs newly added by Netd so `restore()` never removes
/// exemptions configured by the user or other tools.
pub fn exempt_all(journal_path: &Path) -> io::Result<UwpLoopbackStatus> {
    let containers = list_app_containers()?;
    let exempt = list_exempt_sids()?;
    let mut record = load_record(journal_path)?;

    let missing = missing_sids(&containers, &exempt);
    let mut succeeded = 0usize;
    let mut first_err: Option<String> = None;
    for sid in &missing {
        match run_check_net_isolation(&["LoopbackExempt", "-a", &format!("-p={sid}")])? {
            Ok(()) => {
                record.added_sids.insert(sid.clone());
                succeeded += 1;
            }
            Err(msg) => {
                if first_err.is_none() {
                    first_err = Some(msg);
                }
            }
        }
    }
    save_record(journal_path, &record)?;
    if !missing.is_empty() && succeeded == 0 {
        let detail = first_err
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "administrator privileges required for CheckNetIsolation".to_owned());
        return Err(io::Error::new(ErrorKind::PermissionDenied, detail));
    }
    status(journal_path)
}

/// Removes ONLY the AppContainer loopback exemptions previously added by Netd.
pub fn restore(journal_path: &Path) -> io::Result<UwpLoopbackStatus> {
    let mut record = load_record(journal_path)?;
    let total = record.added_sids.len();
    let mut remaining = BTreeSet::new();
    let mut succeeded = 0usize;
    let mut first_err: Option<String> = None;
    for sid in record.added_sids {
        match run_check_net_isolation(&["LoopbackExempt", "-d", &format!("-p={sid}")])? {
            Ok(()) => succeeded += 1,
            Err(msg) => {
                if first_err.is_none() {
                    first_err = Some(msg);
                }
                remaining.insert(sid);
            }
        }
    }
    record.added_sids = remaining;
    if record.added_sids.is_empty() {
        robust_remove(journal_path)?;
    } else {
        save_record(journal_path, &record)?;
    }
    if total > 0 && succeeded == 0 {
        let detail = first_err
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "administrator privileges required for CheckNetIsolation".to_owned());
        return Err(io::Error::new(ErrorKind::PermissionDenied, detail));
    }
    status(journal_path)
}

fn missing_sids(containers: &BTreeSet<String>, exempt: &BTreeSet<String>) -> Vec<String> {
    containers
        .iter()
        .filter(|sid| !exempt.contains(*sid))
        .cloned()
        .collect()
}

fn list_app_containers() -> io::Result<BTreeSet<String>> {
    let subkey: Vec<u16> = APP_CONTAINER_MAPPINGS.encode_utf16().chain([0]).collect();
    let mut handle: HKEY = null_mut();
    // SAFETY: subkey is NUL-terminated and handle receives the opened HKEY.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_ENUMERATE_SUB_KEYS,
            &mut handle,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }

    let mut sids = BTreeSet::new();
    let mut index = 0u32;
    let mut name_buf = [0u16; 256];
    loop {
        let mut name_len = name_buf.len() as u32;
        // SAFETY: name_buf has capacity name_len UTF-16 code units.
        let res = unsafe {
            RegEnumKeyExW(
                handle,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if res == ERROR_NO_MORE_ITEMS {
            break;
        }
        if res != ERROR_SUCCESS {
            // SAFETY: handle was opened by RegOpenKeyExW.
            unsafe { RegCloseKey(handle) };
            return Err(io::Error::from_raw_os_error(res as i32));
        }
        if let Ok(name) = String::from_utf16(&name_buf[..name_len as usize]) {
            let trimmed = name.trim();
            if is_app_container_sid(trimmed) {
                sids.insert(trimmed.to_ascii_uppercase());
            }
        }
        index += 1;
    }
    // SAFETY: handle was opened by RegOpenKeyExW.
    unsafe { RegCloseKey(handle) };
    Ok(sids)
}

fn check_net_isolation_path() -> std::path::PathBuf {
    if let Some(root) = std::env::var_os("SystemRoot") {
        let candidate = std::path::PathBuf::from(root)
            .join("System32")
            .join("CheckNetIsolation.exe");
        if candidate.is_file() {
            return candidate;
        }
    }
    std::path::PathBuf::from(r"C:\Windows\System32\CheckNetIsolation.exe")
}

fn list_exempt_sids() -> io::Result<BTreeSet<String>> {
    let mut cmd = Command::new(check_net_isolation_path());
    cmd.args(["LoopbackExempt", "-s"]);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(io::Error::other("CheckNetIsolation LoopbackExempt -s failed"));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(parse_exempt_sids(&text))
}

fn run_check_net_isolation(args: &[&str]) -> io::Result<Result<(), String>> {
    let mut cmd = Command::new(check_net_isolation_path());
    cmd.args(args);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let output = cmd.output()?;
    if output.status.success() {
        Ok(Ok(()))
    } else {
        Ok(Err(String::from_utf8_lossy(&output.stderr).trim().to_owned()))
    }
}

fn is_app_container_sid(value: &str) -> bool {
    let upper = value.to_ascii_uppercase();
    upper.starts_with("S-1-15-2-")
        && upper.len() > 9
        && upper[9..]
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn parse_exempt_sids(output: &str) -> BTreeSet<String> {
    let mut sids = BTreeSet::new();
    for line in output.lines() {
        for token in line.split_whitespace() {
            let candidate = token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
            if is_app_container_sid(candidate) {
                sids.insert(candidate.to_ascii_uppercase());
            }
        }
    }
    sids
}

fn load_record(path: &Path) -> io::Result<UwpRecord> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|error| io::Error::new(ErrorKind::InvalidData, error)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(UwpRecord::default()),
        Err(error) => Err(error),
    }
}

fn save_record(path: &Path, record: &UwpRecord) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension("json.tmp");
    let mut file = File::create(&temporary)?;
    serde_json::to_writer(&mut file, record).map_err(io::Error::other)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);
    robust_rename(&temporary, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_app_container_sids_and_computes_only_missing_diff() {
        let sample = "\
[1] -----------------------------------------------------------------\n\
    Name: microsoft.windowsstore_8wekyb3d8bbwe\n\
    SID:  S-1-15-2-1609473798-1231923017-684268153-4268514328-882773646-2760585773-1760938157\n\
    SID:  S-1-5-21-12345\n";
        let exempt = parse_exempt_sids(sample);
        assert_eq!(exempt.len(), 1);
        let existing =
            "S-1-15-2-1609473798-1231923017-684268153-4268514328-882773646-2760585773-1760938157"
                .to_owned();
        let added = "S-1-15-2-111-222-333".to_owned();
        let containers = BTreeSet::from([existing, added.clone()]);
        assert_eq!(missing_sids(&containers, &exempt), vec![added]);
    }
}
