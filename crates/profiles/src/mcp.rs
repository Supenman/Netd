use std::collections::hash_map::RandomState;
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const MCP_APPROVAL_TTL_SECS: u64 = 120;
pub const MCP_AUDIT_MAX_BYTES: u64 = 1_048_576;
const APPROVAL_RETENTION_SECS: u64 = 3600;
const APPROVALS_FILE: &str = "mcp-approvals.json";
const APPROVALS_LOCK_FILE: &str = "mcp-approvals.lock";
const AUDIT_FILE: &str = "mcp-audit.log";

static TICKET_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum McpApprovalStatus {
    Pending,
    Approved,
    Denied,
    Consumed,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct McpApprovalTicket {
    pub id: String,
    pub tool: String,
    pub summary: String,
    pub args_hash: String,
    pub created_at_secs: u64,
    pub expires_at_secs: u64,
    pub status: McpApprovalStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpApprovalDecision {
    ApprovedAndConsumed(McpApprovalTicket),
    PendingCreated(McpApprovalTicket),
    StillPending(McpApprovalTicket),
    Rejected(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct McpAuditEntry {
    pub timestamp_secs: u64,
    pub tool: String,
    pub outcome: String,
    pub detail: String,
}

/// Normalizes an MCP write policy string (`deny` | `ask` | `allow`).
pub fn normalize_mcp_policy(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "deny" => Some("deny"),
        "ask" => Some("ask"),
        "allow" => Some("allow"),
        _ => None,
    }
}

fn fnv1a_64(seed: u64, parts: &[&[u8]]) -> u64 {
    const FNV_PRIME: u64 = 0x0000_0100_0000_01B3;
    let mut hash = seed;
    for part in parts {
        for &byte in *part {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    }
    hash
}

/// Computes a deterministic cross-process 128-bit digest for `(tool, canonical_args)`.
pub fn canonical_args_hash(tool: &str, canonical_args: &str) -> String {
    let h1 = fnv1a_64(
        0xCBF2_9CE4_8422_2325,
        &[b"v1-a\0", tool.as_bytes(), b"\0", canonical_args.as_bytes()],
    );
    let h2 = fnv1a_64(
        0x9E37_79B9_7F4A_7C15,
        &[b"v1-b\0", tool.as_bytes(), b"\0", canonical_args.as_bytes()],
    );
    format!("{h1:016x}{h2:016x}")
}

fn generate_ticket_id(now_secs: u64) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let seq = TICKET_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(now_secs);
    hasher.write_u64(nanos);
    hasher.write_u32(std::process::id());
    hasher.write_u64(seq);
    format!("apr-{:016x}", hasher.finish())
}

fn approvals_path(data_dir: &Path) -> PathBuf {
    data_dir.join(APPROVALS_FILE)
}

fn with_approvals_lock<T>(
    data_dir: &Path,
    f: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("failed to create data dir: {e}"))?;
    let lock_path = data_dir.join(APPROVALS_LOCK_FILE);
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let lock = opts
        .open(&lock_path)
        .map_err(|e| format!("failed to open MCP approvals lock: {e}"))?;
    lock.lock()
        .map_err(|e| format!("failed to lock MCP approvals: {e}"))?;
    f()
}

fn load_tickets(data_dir: &Path) -> Result<Vec<McpApprovalTicket>, String> {
    let path = approvals_path(data_dir);
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("failed to read MCP approvals: {e}"))?;
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&raw).map_err(|e| format!("failed to parse MCP approvals: {e}"))
}

fn save_tickets(data_dir: &Path, tickets: &[McpApprovalTicket], now_secs: u64) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("failed to create data dir: {e}"))?;
    let pruned: Vec<&McpApprovalTicket> = tickets
        .iter()
        .filter(|t| now_secs.saturating_sub(t.expires_at_secs) <= APPROVAL_RETENTION_SECS)
        .collect();
    let json = serde_json::to_string_pretty(&pruned)
        .map_err(|e| format!("failed to serialize MCP approvals: {e}"))?;

    let seq = TICKET_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = data_dir.join(format!("{APPROVALS_FILE}.{}.{seq}.tmp", std::process::id()));
    let dst = approvals_path(data_dir);

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(json.as_bytes())?;
        file.sync_all()?;
        drop(file);
        crate::robust_rename_file(&tmp, &dst)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to persist MCP approvals: {err}"));
    }
    Ok(())
}

/// Evaluates or consumes a human-approval ticket for an MCP write call under `ask` policy.
pub fn request_or_consume_approval(
    data_dir: &Path,
    tool: &str,
    summary: &str,
    args_hash: &str,
    approval_id: Option<&str>,
    now_secs: u64,
) -> Result<McpApprovalDecision, String> {
    with_approvals_lock(data_dir, || {
        let mut tickets = load_tickets(data_dir)?;
        let requested_id = approval_id.map(str::trim).filter(|s| !s.is_empty());

        if let Some(id) = requested_id {
            let Some(pos) = tickets.iter().position(|t| t.id == id) else {
                return Ok(McpApprovalDecision::Rejected(
                    "approval ticket not found".to_owned(),
                ));
            };
            let ticket = &mut tickets[pos];
            if ticket.tool != tool || ticket.args_hash != args_hash {
                return Ok(McpApprovalDecision::Rejected(
                    "approval ticket does not match requested tool/arguments".to_owned(),
                ));
            }
            match ticket.status {
                McpApprovalStatus::Consumed => {
                    return Ok(McpApprovalDecision::Rejected(
                        "approval ticket has already been used".to_owned(),
                    ));
                }
                McpApprovalStatus::Denied => {
                    return Ok(McpApprovalDecision::Rejected(
                        "approval ticket was denied by user".to_owned(),
                    ));
                }
                McpApprovalStatus::Pending | McpApprovalStatus::Approved
                    if now_secs > ticket.expires_at_secs =>
                {
                    return Ok(McpApprovalDecision::Rejected(
                        "approval ticket expired".to_owned(),
                    ));
                }
                McpApprovalStatus::Pending => {
                    return Ok(McpApprovalDecision::StillPending(ticket.clone()));
                }
                McpApprovalStatus::Approved => {
                    ticket.status = McpApprovalStatus::Consumed;
                    let consumed = ticket.clone();
                    save_tickets(data_dir, &tickets, now_secs)?;
                    return Ok(McpApprovalDecision::ApprovedAndConsumed(consumed));
                }
            }
        }

        if let Some(existing) = tickets.iter().find(|t| {
            t.status == McpApprovalStatus::Pending
                && t.tool == tool
                && t.args_hash == args_hash
                && now_secs <= t.expires_at_secs
        }) {
            return Ok(McpApprovalDecision::StillPending(existing.clone()));
        }

        let ticket = McpApprovalTicket {
            id: generate_ticket_id(now_secs),
            tool: tool.to_owned(),
            summary: sanitize_audit_field(summary, 240),
            args_hash: args_hash.to_owned(),
            created_at_secs: now_secs,
            expires_at_secs: now_secs.saturating_add(MCP_APPROVAL_TTL_SECS),
            status: McpApprovalStatus::Pending,
        };
        tickets.push(ticket.clone());
        save_tickets(data_dir, &tickets, now_secs)?;
        Ok(McpApprovalDecision::PendingCreated(ticket))
    })
}

/// Best-effort instant wake-up signal to a running Netd Desktop instance when an
/// MCP approval ticket is waiting in `mcp-approvals.json`.
pub fn notify_desktop_mcp_pending(data_dir: &Path) -> bool {
    let Ok(existing) = fs::read_to_string(data_dir.join("instance.lock")) else {
        return false;
    };
    let mut parts = existing.split_whitespace();
    let Some(port) = parts.next().and_then(|p| p.parse::<u16>().ok()).filter(|&p| p > 0) else {
        return false;
    };
    let Some(token) = parts.next().map(str::trim).filter(|t| !t.is_empty()) else {
        return false;
    };
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(200)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(200)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(200)));
    let cmd = format!("MCP_PENDING {token}\n");
    if stream.write_all(cmd.as_bytes()).is_err() || stream.flush().is_err() {
        return false;
    }
    let mut reply = [0u8; 16];
    matches!(std::io::Read::read(&mut stream, &mut reply), Ok(n) if n > 0 && reply[..n].starts_with(b"OK"))
}

/// Approves or denies a pending MCP approval ticket.
pub fn decide_approval(
    data_dir: &Path,
    id: &str,
    approve: bool,
    now_secs: u64,
) -> Result<McpApprovalTicket, String> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err("approval ticket ID cannot be empty".to_owned());
    }
    with_approvals_lock(data_dir, || {
        let mut tickets = load_tickets(data_dir)?;
        let Some(pos) = tickets.iter().position(|t| t.id == trimmed) else {
            return Err(format!("approval ticket `{trimmed}` not found"));
        };
        let ticket = &mut tickets[pos];
        if ticket.status != McpApprovalStatus::Pending {
            return Err(format!(
                "approval ticket `{trimmed}` is not pending (status: {:?})",
                ticket.status
            ));
        }
        if now_secs > ticket.expires_at_secs {
            return Err(format!("approval ticket `{trimmed}` has expired"));
        }
        ticket.status = if approve {
            McpApprovalStatus::Approved
        } else {
            McpApprovalStatus::Denied
        };
        let updated = ticket.clone();
        save_tickets(data_dir, &tickets, now_secs)?;
        Ok(updated)
    })
}

/// Returns active pending approval tickets (newest first).
pub fn list_pending_approvals(
    data_dir: &Path,
    now_secs: u64,
) -> Result<Vec<McpApprovalTicket>, String> {
    with_approvals_lock(data_dir, || {
        let mut pending: Vec<McpApprovalTicket> = load_tickets(data_dir)?
            .into_iter()
            .filter(|t| t.status == McpApprovalStatus::Pending && now_secs <= t.expires_at_secs)
            .collect();
        pending.reverse();
        Ok(pending)
    })
}

pub fn sanitize_audit_field(raw: &str, max_len: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() || c == '\t' { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= max_len {
        return trimmed.to_owned();
    }
    let mut end = max_len;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

pub fn append_mcp_audit_in(data_dir: &Path, tool: &str, outcome: &str, detail: &str) {
    let _ = fs::create_dir_all(data_dir);
    let log_path = data_dir.join(AUDIT_FILE);
    if let Ok(meta) = fs::metadata(&log_path) {
        if meta.len() >= MCP_AUDIT_MAX_BYTES {
            let backup = data_dir.join(format!("{AUDIT_FILE}.1"));
            let _ = fs::remove_file(&backup);
            let _ = fs::rename(&log_path, &backup);
        }
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let safe_tool = sanitize_audit_field(tool, 64);
    let safe_outcome = sanitize_audit_field(outcome, 64);
    let safe_detail = sanitize_audit_field(detail, 512);
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(file, "{ts}\t{safe_tool}\t{safe_outcome}\t{safe_detail}");
    }
}

/// Reads recent MCP audit entries from `mcp-audit.log`, ordered newest-first.
pub fn read_recent_mcp_audit_in(data_dir: &Path, limit: usize) -> Vec<McpAuditEntry> {
    if limit == 0 {
        return Vec::new();
    }
    let log_path = data_dir.join(AUDIT_FILE);
    let Ok(text) = fs::read_to_string(log_path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines().rev() {
        let mut parts = line.splitn(4, '\t');
        let (Some(ts_s), Some(tool), Some(outcome), Some(detail)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(timestamp_secs) = ts_s.trim().parse::<u64>() else {
            continue;
        };
        out.push(McpAuditEntry {
            timestamp_secs,
            tool: tool.to_owned(),
            outcome: outcome.to_owned(),
            detail: detail.to_owned(),
        });
        if out.len() >= limit {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_normalization_and_deterministic_args_hash() {
        assert_eq!(normalize_mcp_policy(" DENY "), Some("deny"));
        assert_eq!(normalize_mcp_policy("Ask"), Some("ask"));
        assert_eq!(normalize_mcp_policy("allow"), Some("allow"));
        assert_eq!(normalize_mcp_policy("other"), None);

        let h1 = canonical_args_hash("netd_switch_node", "node=hk-1");
        let h2 = canonical_args_hash("netd_switch_node", "node=hk-1");
        let h3 = canonical_args_hash("netd_switch_node", "node=jp-1");
        assert_eq!(h1.len(), 32);
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
    }

    #[test]
    fn ask_approval_lifecycle_handles_dedup_approve_consume_replay_mismatch_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let hash = canonical_args_hash("netd_set_mode", "mode=global");
        let other_hash = canonical_args_hash("netd_set_mode", "mode=direct");

        // 1. Initial call creates pending ticket
        let ticket = match request_or_consume_approval(
            dir.path(),
            "netd_set_mode",
            "Set mode to global",
            &hash,
            None,
            1_000,
        )
        .unwrap()
        {
            McpApprovalDecision::PendingCreated(t) => t,
            other => panic!("expected PendingCreated, got {other:?}"),
        };
        assert_eq!(ticket.expires_at_secs, 1_000 + MCP_APPROVAL_TTL_SECS);

        // 2. Duplicate unapproved request reuses still-pending ticket
        match request_or_consume_approval(
            dir.path(),
            "netd_set_mode",
            "Set mode to global",
            &hash,
            None,
            1_010,
        )
        .unwrap()
        {
            McpApprovalDecision::StillPending(t) => assert_eq!(t.id, ticket.id),
            other => panic!("expected StillPending, got {other:?}"),
        }

        // 3. Passing unapproved ticket ID returns StillPending
        assert_eq!(list_pending_approvals(dir.path(), 1_010).unwrap().len(), 1);
        match request_or_consume_approval(
            dir.path(),
            "netd_set_mode",
            "Set mode to global",
            &hash,
            Some(&ticket.id),
            1_015,
        )
        .unwrap()
        {
            McpApprovalDecision::StillPending(t) => assert_eq!(t.id, ticket.id),
            other => panic!("expected StillPending, got {other:?}"),
        }

        // 4. Approve ticket, verify mismatched args reject without consuming
        let approved = decide_approval(dir.path(), &ticket.id, true, 1_020).unwrap();
        assert_eq!(approved.status, McpApprovalStatus::Approved);
        assert!(list_pending_approvals(dir.path(), 1_020).unwrap().is_empty());

        match request_or_consume_approval(
            dir.path(),
            "netd_set_mode",
            "Set mode to direct",
            &other_hash,
            Some(&ticket.id),
            1_025,
        )
        .unwrap()
        {
            McpApprovalDecision::Rejected(msg) => assert!(msg.contains("does not match")),
            other => panic!("expected Rejected, got {other:?}"),
        }

        // 5. Consume with matching args succeeds, then replay rejects
        match request_or_consume_approval(
            dir.path(),
            "netd_set_mode",
            "Set mode to global",
            &hash,
            Some(&ticket.id),
            1_030,
        )
        .unwrap()
        {
            McpApprovalDecision::ApprovedAndConsumed(t) => {
                assert_eq!(t.status, McpApprovalStatus::Consumed)
            }
            other => panic!("expected ApprovedAndConsumed, got {other:?}"),
        }
        match request_or_consume_approval(
            dir.path(),
            "netd_set_mode",
            "Set mode to global",
            &hash,
            Some(&ticket.id),
            1_031,
        )
        .unwrap()
        {
            McpApprovalDecision::Rejected(msg) => assert!(msg.contains("already been used")),
            other => panic!("expected Rejected on replay, got {other:?}"),
        }

        // 6. Expiry & deny paths
        let ticket2 = match request_or_consume_approval(
            dir.path(),
            "netd_set_mode",
            "Set mode to direct",
            &other_hash,
            None,
            2_000,
        )
        .unwrap()
        {
            McpApprovalDecision::PendingCreated(t) => t,
            other => panic!("expected PendingCreated, got {other:?}"),
        };
        assert!(decide_approval(dir.path(), &ticket2.id, true, 2_000 + MCP_APPROVAL_TTL_SECS + 1).is_err());
        let denied = decide_approval(dir.path(), &ticket2.id, false, 2_010).unwrap();
        assert_eq!(denied.status, McpApprovalStatus::Denied);
        match request_or_consume_approval(
            dir.path(),
            "netd_set_mode",
            "Set mode to direct",
            &other_hash,
            Some(&ticket2.id),
            2_015,
        )
        .unwrap()
        {
            McpApprovalDecision::Rejected(msg) => assert!(msg.contains("denied")),
            other => panic!("expected Rejected on denied ticket, got {other:?}"),
        }
    }

    #[test]
    fn audit_log_sanitizes_reads_newest_first_and_rotates() {
        let dir = tempfile::tempdir().unwrap();
        append_mcp_audit_in(dir.path(), "netd_switch_node", "ALLOWED", "node\twith\ncontrol");
        append_mcp_audit_in(dir.path(), "netd_set_mode", "DENIED", "policy=deny");

        let entries = read_recent_mcp_audit_in(dir.path(), 10);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].tool, "netd_set_mode");
        assert_eq!(entries[1].detail, "node with control");

        // Trigger log rotation above 1 MiB
        let big = "a".repeat(MCP_AUDIT_MAX_BYTES as usize);
        fs::write(dir.path().join(AUDIT_FILE), big).unwrap();
        append_mcp_audit_in(dir.path(), "netd_add_rule", "ALLOWED", "after-rotate");
        assert!(dir.path().join(format!("{AUDIT_FILE}.1")).is_file());
        let after = read_recent_mcp_audit_in(dir.path(), 5);
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].detail, "after-rotate");
    }

    #[test]
    fn concurrent_consume_allows_exactly_one_winner() {
        let dir = tempfile::tempdir().unwrap();
        let hash = canonical_args_hash("netd_set_mode", "global");
        let ticket = match request_or_consume_approval(
            dir.path(),
            "netd_set_mode",
            "Set mode global",
            &hash,
            None,
            1_000,
        )
        .unwrap()
        {
            McpApprovalDecision::PendingCreated(t) => t,
            other => panic!("expected PendingCreated, got {other:?}"),
        };
        decide_approval(dir.path(), &ticket.id, true, 1_005).unwrap();

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let b = barrier.clone();
            let path = dir.path().to_path_buf();
            let id = ticket.id.clone();
            let h = hash.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                request_or_consume_approval(
                    &path,
                    "netd_set_mode",
                    "Set mode global",
                    &h,
                    Some(&id),
                    1_010,
                )
                .unwrap()
            }));
        }

        let mut winners = 0usize;
        let mut rejected = 0usize;
        for h in handles {
            match h.join().unwrap() {
                McpApprovalDecision::ApprovedAndConsumed(_) => winners += 1,
                McpApprovalDecision::Rejected(_) => rejected += 1,
                other => panic!("unexpected decision under contention: {other:?}"),
            }
        }
        assert_eq!(winners, 1);
        assert_eq!(rejected, 7);
    }
}
