use std::ptr::{null, null_mut};

use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_WARNING_TYPE, RegisterEventSourceW,
    ReportEventW,
};

use crate::{security::wide, service::SERVICE_NAME};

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
        if self.console {
            eprintln!("{} {}", record.level(), record.args());
            return;
        }
        let source = wide(SERVICE_NAME);
        let message = wide(record.args().to_string());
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
