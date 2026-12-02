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
    if let Ok(mut q) = recent_buffer().lock() {
        if q.len() >= MAX_RECENT_LOGS {
            q.pop_front();
        }
        q.push_back(LogEntry {
            timestamp_secs,
            level: level.to_string(),
            message,
        });
    }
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
        let formatted = record.args().to_string();
        push_recent(record.level(), formatted.clone());
        if self.console {
            eprintln!("{} {}", record.level(), record.args());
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
