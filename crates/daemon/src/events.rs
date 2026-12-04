use std::collections::VecDeque;
use std::ptr::{null, null_mut};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use netd_protocol::LogEntry;

use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_WARNING_TYPE, RegisterEventSourceW,
    ReportEventW,
};

use crate::{security::wide, service::SERVICE_NAME};


const MAX_RECENT_LOGS: usize = 100;

fn recent_buffer() -> &'static Mutex<VecDeque<LogEntry>> {
    static BUFFER: OnceLock<Mutex<VecDeque<LogEntry>>> = OnceLock::new();
    BUFFER.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_RECENT_LOGS)))
}

pub fn recent_logs() -> Vec<LogEntry> {
    recent_buffer()
        .lock()
        .map(|q| q.iter().cloned().collect())
        .unwrap_or_default()
}

fn push_recent(level: log::Level, message: String) {
    let timestamp_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let sanitized = sanitize_log_message(&message);
    if let Ok(mut q) = recent_buffer().lock() {
        if q.len() >= MAX_RECENT_LOGS {
            q.pop_front();
        }
        q.push_back(LogEntry {
            timestamp_secs,
            level: level.to_string(),
            message: sanitized,
        });
    }
}

/// Redacts inline credentials, bearer tokens, passwords, and UUIDs from log lines
/// before exposing them via IPC (`logs`) or MCP (`netd_logs`).
pub fn sanitize_log_message(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for (idx, token) in raw.split(' ').enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(&redact_token(token));
    }
    out
}

fn redact_token(tok: &str) -> String {
    let lower = tok.to_ascii_lowercase();
    for key in ["password=", "passwd=", "secret=", "token=", "auth=", "key="] {
        if let Some(pos) = lower.find(key) {
            let prefix = &tok[..pos + key.len()];
            return format!("{prefix}[REDACTED]");
        }
    }
    if let Some(scheme_pos) = tok.find("://") {
        let rest = &tok[scheme_pos + 3..];
        if let Some(at_pos) = rest.find('@') {
            return format!("{}://[REDACTED]@{}", &tok[..scheme_pos], &rest[at_pos + 1..]);
        }
    }
    if looks_like_uuid(tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-')) {
        return "[REDACTED-UUID]".to_owned();
    }
    tok.to_owned()
}

fn looks_like_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

pub fn init(console: bool) {
    static CONSOLE: Logger = Logger { console: true };
    static SERVICE: Logger = Logger { console: false };
    let _ = log::set_logger(if console { &CONSOLE } else { &SERVICE });
    log::set_max_level(log::LevelFilter::Warn);
}

struct Logger {
    console: bool,
}

impl log::Log for Logger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Warn
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let formatted = sanitize_log_message(&record.args().to_string());
        push_recent(record.level(), formatted.clone());
        if self.console {
            eprintln!("{} {}", record.level(), formatted);
            return;
        }
        let source = wide(SERVICE_NAME);
        let message = wide(formatted);
        let event_type = if record.level() == log::Level::Error {
            EVENTLOG_ERROR_TYPE
        } else {
            EVENTLOG_WARNING_TYPE
        };
        // SAFETY: the strings are NUL-terminated and live through the calls.
        unsafe {
            let event_log = RegisterEventSourceW(null(), source.as_ptr());
            if !event_log.is_null() {
                ReportEventW(
                    event_log,
                    event_type,
                    0,
                    1,
                    null_mut(),
                    1,
                    0,
                    &message.as_ptr(),
                    null(),
                );
                DeregisterEventSource(event_log);
            }
        }
    }

    fn flush(&self) {}
}

#[cfg(test)]
mod tests {
    use super::sanitize_log_message;

    #[test]
    fn redacts_credentials_and_uuids_in_logs() {
        let msg = "dial socks5://alice:s3cr3t@1.2.3.4:1080 password=topsecret uuid 11111111-2222-3333-4444-555555555555";
        let out = sanitize_log_message(msg);
        assert!(!out.contains("s3cr3t"));
        assert!(!out.contains("topsecret"));
        assert!(!out.contains("11111111-2222-3333-4444-555555555555"));
        assert!(out.contains("[REDACTED]@1.2.3.4:1080"));
    }
}
