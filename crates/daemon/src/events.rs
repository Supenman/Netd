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

/// Redacts inline credentials, bearer tokens, JSON/TOML secrets, query secrets,
/// and UUIDs from log lines before exposing them via IPC (`logs`) or MCP (`netd_logs`).
pub fn sanitize_log_message(raw: &str) -> String {
    let step1 = redact_json_secrets(raw);
    let step2 = redact_kv_secrets(&step1);
    let mut out = String::with_capacity(step2.len());
    let mut chars = step2.char_indices().peekable();
    while let Some((start, ch)) = chars.peek().copied() {
        if ch.is_whitespace() {
            out.push(ch);
            chars.next();
            continue;
        }
        let mut end = step2.len();
        while let Some((idx, c)) = chars.peek().copied() {
            if c.is_whitespace() {
                end = idx;
                break;
            }
            chars.next();
        }
        let tok = &step2[start..end];
        out.push_str(&redact_token(tok));
    }
    out
}

const JSON_SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pass",
    "secret",
    "token",
    "auth",
    "private_key",
    "public_key",
    "obfs_password",
    "obfs-password",
    "uuid",
    "pbk",
    "sid",
];

const KV_SECRET_KEYS: &[&str] = &[
    "obfs_password",
    "obfs-password",
    "private_key",
    "public_key",
    "password",
    "passwd",
    "secret",
    "token",
    "auth",
    "pass",
    "pbk",
    "sid",
    "key",
];

fn find_closing_quote(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn redact_json_secrets(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let key_end = find_closing_quote(bytes, i + 1, b'"');
            if key_end < bytes.len() {
                let key = &raw[i + 1..key_end];
                let lower = key.to_ascii_lowercase();
                if JSON_SECRET_KEYS.iter().any(|k| *k == lower) {
                    let mut j = key_end + 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b':' {
                        j += 1;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        if j < bytes.len() && bytes[j] == b'"' {
                            let val_end = find_closing_quote(bytes, j + 1, b'"');
                            out.push_str(&raw[i..=j]);
                            out.push_str("[REDACTED]");
                            if val_end < bytes.len() {
                                out.push('"');
                                i = val_end + 1;
                            } else {
                                i = bytes.len();
                            }
                            continue;
                        }
                    }
                }
            }
        }
        let ch = raw[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_kv_secrets(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let lower = raw.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_ok = i == 0
            || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_' && bytes[i - 1] != b'-');
        let mut matched = false;
        if prev_ok {
            for key in KV_SECRET_KEYS {
                let klen = key.len();
                if i + klen < lower_bytes.len() && &lower_bytes[i..i + klen] == key.as_bytes() {
                    let mut j = i + klen;
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'=' {
                        j += 1;
                        while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                            j += 1;
                        }
                        if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                            let quote = bytes[j];
                            let val_end = find_closing_quote(bytes, j + 1, quote);
                            out.push_str(&raw[i..=j]);
                            out.push_str("[REDACTED]");
                            if val_end < bytes.len() {
                                out.push(quote as char);
                                i = val_end + 1;
                            } else {
                                i = bytes.len();
                            }
                        } else {
                            let mut val_end = j;
                            while val_end < bytes.len()
                                && !bytes[val_end].is_ascii_whitespace()
                                && !matches!(
                                    bytes[val_end],
                                    b'&' | b',' | b';' | b')' | b']' | b'}' | b'#' | b'"' | b'\''
                                )
                            {
                                val_end += 1;
                            }
                            out.push_str(&raw[i..j]);
                            out.push_str("[REDACTED]");
                            i = val_end;
                        }
                        matched = true;
                        break;
                    }
                }
            }
        }
        if !matched {
            let ch = raw[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_token(tok: &str) -> String {
    if let Some(scheme_pos) = tok.find("://") {
        let rest = &tok[scheme_pos + 3..];
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if let Some(at_pos) = rest[..auth_end].rfind('@') {
            return format!("{}://[REDACTED]@{}", &tok[..scheme_pos], &rest[at_pos + 1..]);
        }
    }
    let trim_pred = |c: char| !c.is_ascii_alphanumeric() && c != '-';
    let start_trim = tok.find(|c: char| !trim_pred(c)).unwrap_or(tok.len());
    let end_trim = tok
        .rfind(|c: char| !trim_pred(c))
        .map_or(start_trim, |pos| pos + 1);
    if end_trim > start_trim && looks_like_uuid(&tok[start_trim..end_trim]) {
        return format!("{}[REDACTED-UUID]{}", &tok[..start_trim], &tok[end_trim..]);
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
        let msg = "dial socks5://alice:s3cr3t@1.2.3.4:1080 password=topsecret uuid (11111111-2222-3333-4444-555555555555)";
        let out = sanitize_log_message(msg);
        assert!(!out.contains("s3cr3t"));
        assert!(!out.contains("topsecret"));
        assert!(!out.contains("11111111-2222-3333-4444-555555555555"));
        assert!(out.contains("[REDACTED]@1.2.3.4:1080"));
        assert!(out.contains("([REDACTED-UUID])"));

        let json_toml = r#"{"password": "p1", "uuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "pbk":"pub1"} password = "p2" obfs-password=obfssecret ?pbk=k1&sid=s1 bypass=true"#;
        let sanitized = sanitize_log_message(json_toml);
        assert!(!sanitized.contains("p1"));
        assert!(!sanitized.contains("p2"));
        assert!(!sanitized.contains("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"));
        assert!(!sanitized.contains("pub1"));
        assert!(!sanitized.contains("obfssecret"));
        assert!(!sanitized.contains("k1"));
        assert!(!sanitized.contains("s1"));
        assert!(sanitized.contains("bypass=true"));
        assert!(sanitized.contains("?pbk=[REDACTED]&sid=[REDACTED]"));

        let at_pw = sanitize_log_message("connect trojan://p@ssw0rd@edge.example.com:443/ws?a@b");
        assert!(!at_pw.contains("p@ssw0rd"));
        assert!(!at_pw.contains("ssw0rd"));
        assert!(at_pw.contains("trojan://[REDACTED]@edge.example.com:443/ws?a@b"));
    }
}
