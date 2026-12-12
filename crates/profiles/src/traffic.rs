use std::collections::BTreeMap;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::store::{default_data_dir, robust_rename_file};

pub const TRAFFIC_HISTORY_FILE: &str = "traffic-history.json";
const MAX_STORED_DAYS: usize = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct DailyTraffic {
    #[serde(default)]
    pub rx: u64,
    #[serde(default)]
    pub tx: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct TrafficHistory {
    #[serde(default)]
    pub days: BTreeMap<String, DailyTraffic>,
}

pub fn traffic_history_path_in(data_dir: &Path) -> PathBuf {
    data_dir.join(TRAFFIC_HISTORY_FILE)
}

pub fn default_traffic_history_path() -> io::Result<PathBuf> {
    Ok(traffic_history_path_in(&default_data_dir()?))
}

pub fn is_valid_date_key(key: &str) -> bool {
    let b = key.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits = [&b[0..4], &b[5..7], &b[8..10]];
    if !digits.iter().all(|s| s.iter().all(u8::is_ascii_digit)) {
        return false;
    }
    let Ok(month) = key[5..7].parse::<u8>() else {
        return false;
    };
    let Ok(day) = key[8..10].parse::<u8>() else {
        return false;
    };
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

impl TrafficHistory {
    pub fn load(path: &Path) -> io::Result<Self> {
        match fs::read(path) {
            Ok(bytes) => {
                let mut parsed: Self = serde_json::from_slice(&bytes)
                    .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
                parsed.days.retain(|k, _| is_valid_date_key(k));
                parsed.prune();
                Ok(parsed)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        let write_result = (|| -> io::Result<()> {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp)?;
            serde_json::to_writer_pretty(&mut file, self).map_err(io::Error::other)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            drop(file);
            robust_rename_file(&tmp, path)
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        write_result
    }

    pub fn edit<T>(
        path: &Path,
        edit: impl FnOnce(&mut Self) -> io::Result<T>,
    ) -> io::Result<(Self, T)> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("lock"))?;
        lock.lock()?;
        let mut hist = Self::load(path)?;
        let res = edit(&mut hist)?;
        hist.prune();
        hist.save(path)?;
        Ok((hist, res))
    }

    fn prune(&mut self) {
        while self.days.len() > MAX_STORED_DAYS {
            let Some(oldest) = self.days.keys().next().cloned() else {
                break;
            };
            self.days.remove(&oldest);
        }
    }

    pub fn record(&mut self, date_key: &str, rx_delta: u64, tx_delta: u64) -> bool {
        if !is_valid_date_key(date_key) || (rx_delta == 0 && tx_delta == 0) {
            return false;
        }
        let entry = self.days.entry(date_key.to_owned()).or_default();
        entry.rx = entry.rx.saturating_add(rx_delta);
        entry.tx = entry.tx.saturating_add(tx_delta);
        self.prune();
        true
    }

    pub fn merge_from(&mut self, other: &BTreeMap<String, DailyTraffic>) -> bool {
        let mut changed = false;
        for (k, incoming) in other {
            if !is_valid_date_key(k) || (incoming.rx == 0 && incoming.tx == 0) {
                continue;
            }
            let entry = self.days.entry(k.clone()).or_default();
            let next_rx = entry.rx.max(incoming.rx);
            let next_tx = entry.tx.max(incoming.tx);
            if next_rx != entry.rx || next_tx != entry.tx {
                entry.rx = next_rx;
                entry.tx = next_tx;
                changed = true;
            }
        }
        if changed {
            self.prune();
        }
        changed
    }

    pub fn clear(&mut self) {
        self.days.clear();
    }

    pub fn recent_summary(&self, days_limit: usize) -> (Vec<(String, DailyTraffic)>, DailyTraffic) {
        if days_limit == 0 || self.days.is_empty() {
            return (Vec::new(), DailyTraffic::default());
        }
        let skip = self.days.len().saturating_sub(days_limit);
        let slice: Vec<(String, DailyTraffic)> = self
            .days
            .iter()
            .skip(skip)
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        let mut total = DailyTraffic::default();
        for (_, v) in &slice {
            total.rx = total.rx.saturating_add(v.rx);
            total.tx = total.tx.saturating_add(v.tx);
        }
        (slice, total)
    }
}
