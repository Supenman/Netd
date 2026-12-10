use super::*;

fn find_closing_quote_support(bytes: &[u8], start: usize, quote: u8) -> usize {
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

pub fn redact_support_text(raw: &str) -> String {
    const KEYS: &[&str] = &[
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
        "uuid",
        "pbk",
        "sid",
    ];
    let bytes = raw.as_bytes();
    let lower = raw.to_ascii_lowercase();
    let lb = lower.as_bytes();
    let mut pass1 = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        let mut matched = false;
        if bytes[i] == b'"' {
            let ke = find_closing_quote_support(bytes, i + 1, b'"');
            if ke < bytes.len() && KEYS.iter().any(|k| *k == &lower[i + 1..ke]) {
                let mut j = ke + 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'"' {
                        let ve = find_closing_quote_support(bytes, j + 1, b'"');
                        pass1.push_str(&raw[i..=j]);
                        pass1.push_str("[REDACTED]");
                        if ve < bytes.len() {
                            pass1.push('"');
                            i = ve + 1;
                        } else {
                            i = bytes.len();
                        }
                        matched = true;
                    }
                }
            }
        }
        if !matched {
            let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_' && bytes[i - 1] != b'-');
            if prev_ok {
                for key in KEYS {
                    let klen = key.len();
                    if i + klen < lb.len() && &lb[i..i + klen] == key.as_bytes() {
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
                                let q = bytes[j];
                                let ve = find_closing_quote_support(bytes, j + 1, q);
                                pass1.push_str(&raw[i..=j]);
                                pass1.push_str("[REDACTED]");
                                if ve < bytes.len() {
                                    pass1.push(q as char);
                                    i = ve + 1;
                                } else {
                                    i = bytes.len();
                                }
                            } else {
                                let mut ve = j;
                                while ve < bytes.len()
                                    && !bytes[ve].is_ascii_whitespace()
                                    && !matches!(bytes[ve], b'&' | b',' | b';' | b')' | b']' | b'}' | b'#' | b'"' | b'\'')
                                {
                                    ve += 1;
                                }
                                pass1.push_str(&raw[i..j]);
                                pass1.push_str("[REDACTED]");
                                i = ve;
                            }
                            matched = true;
                            break;
                        }
                    }
                }
            }
        }
        if !matched {
            let ch = raw[i..].chars().next().unwrap_or('\0');
            pass1.push(ch);
            i += ch.len_utf8();
        }
    }

    let mut out = String::with_capacity(pass1.len());
    let mut chars = pass1.char_indices().peekable();
    while let Some((start, ch)) = chars.peek().copied() {
        if ch.is_whitespace() {
            out.push(ch);
            chars.next();
            continue;
        }
        let mut end = pass1.len();
        while let Some((idx, c)) = chars.peek().copied() {
            if c.is_whitespace() {
                end = idx;
                break;
            }
            chars.next();
        }
        let tok = &pass1[start..end];
        if let Some(sp) = tok.find("://") {
            let rest = &tok[sp + 3..];
            if let Some(at) = rest.find('@') {
                out.push_str(&format!("{}://[REDACTED]@{}", &tok[..sp], &rest[at + 1..]));
                continue;
            }
        }
        let trim_pred = |c: char| !c.is_ascii_alphanumeric() && c != '-';
        let st = tok.find(|c: char| !trim_pred(c)).unwrap_or(tok.len());
        let en = tok.rfind(|c: char| !trim_pred(c)).map_or(st, |p| p + 1);
        let core = &tok[st..en];
        let is_uuid = core.len() == 36
            && core.as_bytes().iter().enumerate().all(|(idx, b)| {
                if matches!(idx, 8 | 13 | 18 | 23) { *b == b'-' } else { b.is_ascii_hexdigit() }
            });
        if en > st && is_uuid {
            out.push_str(&format!("{}[REDACTED-UUID]{}", &tok[..st], &tok[en..]));
        } else {
            out.push_str(tok);
        }
    }
    out
}

fn read_tail_redacted(path: &Path, max_bytes: usize) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let offset = len.saturating_sub(max_bytes as u64);
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = Vec::new();
    file.take(max_bytes as u64).read_to_end(&mut bytes).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(redact_support_text(trimmed))
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SupportBundleResult {
    pub path: String,
    pub size_bytes: u64,
    pub generated_at_secs: u64,
    pub included_sections: Vec<String>,
    pub redacted: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct McpDesktopState {
    pub policy: String,
    pub pending_approvals: Vec<McpApprovalTicket>,
    pub recent_audit: Vec<McpAuditEntry>,
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(crate) fn sanitize_dns_for_support(dns: Option<&str>) -> Option<String> {
    let raw = dns?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some((scheme, rest)) = raw.split_once("://") {
        let lower_scheme = scheme.to_ascii_lowercase();
        if matches!(lower_scheme.as_str(), "https" | "http" | "tls" | "quic" | "h3") {
            let (authority_raw, tail) = rest.split_once(['/', '?', '#']).map_or((rest, ""), |(a, _)| (a, &rest[a.len()..]));
            let host_only = authority_raw
                .rsplit_once('@')
                .map_or(authority_raw.to_owned(), |(_, host)| format!("[REDACTED]@{host}"));
            let path_part = tail.split(['?', '#']).next().unwrap_or("");
            let sanitized_path = if path_part.is_empty() || path_part == "/" {
                String::new()
            } else if path_part == "/dns-query" && !tail.contains('?') && !tail.contains('#') {
                "/dns-query".to_owned()
            } else {
                "/[REDACTED]".to_owned()
            };
            return Some(redact_support_text(&format!("{lower_scheme}://{host_only}{sanitized_path}")));
        }
    }
    Some(redact_support_text(raw))
}

pub async fn export_support_bundle() -> Result<SupportBundleResult, String> {
    let env_status = environment_status();
    let mut diag = fetch_diagnostics().await.ok();
    if let Some(d) = diag.as_mut() {
        d.last_error = d.last_error.as_deref().map(redact_support_text);
    }
    let conns = fetch_connections().await.unwrap_or_default();
    let mut logs = fetch_logs().await.unwrap_or_default();
    for entry in &mut logs {
        entry.message = redact_support_text(&entry.message);
    }
    let store = load_profiles().ok();
    let shadows_count = store
        .as_ref()
        .map(|s| detect_rule_shadows(&s.routing, &s.nodes).len())
        .unwrap_or(0);
    let routing_summary = store.as_ref().map(|s| {
        let r = &s.routing;
        serde_json::json!({
            "takeover_mode": r.takeover_mode,
            "routing_mode": r.routing_mode,
            "fake_ip": r.fake_ip,
            "allow_lan": r.allow_lan,
            "lan_auth_enabled": r.lan_auth_pair().is_some(),
            "strict_dns": r.strict_dns,
            "exit_lock": r.exit_lock,
            "auto_failover": r.auto_failover,
            "block_ads": r.block_ads,
            "nodes_count": s.nodes.len(),
            "subscriptions_count": s.subscriptions.len(),
            "route_groups_count": r.route_groups.len(),
            "rule_shadows_count": shadows_count,
            "mcp_write_policy": normalize_mcp_policy(&r.mcp_write_policy).unwrap_or("deny"),
            "dns_server": sanitize_dns_for_support(r.dns_server.as_deref()),
        })
    });
    let dir = default_data_dir().map_err(|e| e.to_string())?;
    let crash_log_tail = read_tail_redacted(&dir.join("crash.log"), 16 * 1024);
    let local_core_stderr_tail = read_tail_redacted(
        &private_user_work_dir("local-core").join("core.stderr.log"),
        8 * 1024,
    );
    let mcp_audit_tail = read_tail_redacted(&dir.join("mcp-audit.log"), 8 * 1024);

    #[cfg(windows)]
    let (service_error_log, journal_exists, journal_phase) = {
        let pd = Path::new(r"C:\ProgramData\Netd");
        let svc_err = read_tail_redacted(&pd.join("service-error.log"), 8 * 1024);
        let j_path = pd.join("journal.json");
        let j_exists = j_path.is_file();
        let j_phase = fs::read_to_string(&j_path)
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|v| v.get("phase").and_then(|p| p.as_str()).map(str::to_owned));
        (svc_err, Some(j_exists), j_phase)
    };
    #[cfg(not(windows))]
    let (service_error_log, journal_exists, journal_phase): (Option<String>, Option<bool>, Option<String>) =
        (None, None, None);

    let mut included_sections = vec!["environment".to_owned()];
    if routing_summary.is_some() {
        included_sections.push("routing_summary".to_owned());
    }
    if diag.is_some() {
        included_sections.push("diagnostics".to_owned());
    }
    if !conns.is_empty() {
        included_sections.push("connections".to_owned());
    }
    if !logs.is_empty() {
        included_sections.push("recent_logs".to_owned());
    }
    if crash_log_tail.is_some() {
        included_sections.push("crash_log".to_owned());
    }
    if local_core_stderr_tail.is_some() {
        included_sections.push("local_core_stderr".to_owned());
    }
    if mcp_audit_tail.is_some() {
        included_sections.push("mcp_audit".to_owned());
    }
    if service_error_log.is_some() {
        included_sections.push("service_error_log".to_owned());
    }
    if journal_exists.is_some() {
        included_sections.push("journal_status".to_owned());
    }

    let generated_at_secs = now_unix_secs();
    let bundle = serde_json::json!({
        "generated_at_secs": generated_at_secs,
        "app_version": env!("CARGO_PKG_VERSION"),
        "ui_engine": "tauri",
        "platform": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "wintun_ready": env_status.wintun_ready,
        "xray_ready": env_status.xray_ready,
        "singbox_ready": env_status.singbox_ready,
        "config_ready": env_status.config_ready,
        "routing_summary": routing_summary,
        "diagnostics": diag,
        "connections_count": conns.len(),
        "recent_logs": logs,
        "crash_log_tail": crash_log_tail,
        "local_core_stderr_tail": local_core_stderr_tail,
        "mcp_audit_tail": mcp_audit_tail,
        "service_error_log": service_error_log,
        "journal_exists": journal_exists,
        "journal_phase": journal_phase,
    });
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let out = dir.join("netd-support-bundle.json");
    let text = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
    let size_bytes = text.len() as u64;
    fs::write(&out, text).map_err(|e| e.to_string())?;
    Ok(SupportBundleResult {
        path: out.to_string_lossy().into_owned(),
        size_bytes,
        generated_at_secs,
        included_sections,
        redacted: true,
    })
}

pub fn get_mcp_state_sync() -> Result<McpDesktopState, String> {
    let store = load_profiles()?;
    let policy = normalize_mcp_policy(&store.routing.mcp_write_policy)
        .unwrap_or("deny")
        .to_owned();
    let dir = default_data_dir().map_err(|e| e.to_string())?;
    let pending_approvals = list_pending_approvals(&dir, now_unix_secs())?;
    let recent_audit = read_recent_mcp_audit_in(&dir, 20);
    Ok(McpDesktopState {
        policy,
        pending_approvals,
        recent_audit,
    })
}

pub fn set_mcp_policy_sync(policy: String) -> Result<McpDesktopState, String> {
    let norm = normalize_mcp_policy(&policy)
        .ok_or_else(|| "MCP policy must be deny, ask, or allow".to_owned())?;
    let mut store = load_profiles()?;
    store.routing.mcp_write_policy = norm.to_owned();
    let _ = save_routing_prefs(store.routing)?;
    let dir = default_data_dir().map_err(|e| e.to_string())?;
    append_mcp_audit_in(&dir, "netd_desktop", "UI_POLICY", &format!("mcp_write_policy={norm}"));
    get_mcp_state_sync()
}

pub fn decide_mcp_approval_sync(id: String, approve: bool) -> Result<McpDesktopState, String> {
    let dir = default_data_dir().map_err(|e| e.to_string())?;
    let ticket = decide_approval(&dir, &id, approve, now_unix_secs())?;
    append_mcp_audit_in(
        &dir,
        &ticket.tool,
        if approve { "UI_APPROVED" } else { "UI_DENIED" },
        &format!("{} {}", ticket.id, ticket.summary),
    );
    get_mcp_state_sync()
}

#[cfg(windows)]
pub async fn run_network_health_check() -> Vec<(String, bool, String)> {
    let mut items = Vec::new();
    let diag_res = match send_command(Command::Diagnostics).await {
        Ok(Response::Diagnostics { diagnostics }) => Ok(diagnostics),
        Ok(Response::Error { message }) | Err(message) => Err(message),
        Ok(_) => Err("意外的诊断响应".to_owned()),
    };
    let (wintun_ok, xray_ok) = match &diag_res {
        Ok(d) => (d.wintun_ready, d.xray_ready),
        Err(_) => {
            let env = environment_status();
            (env.wintun_ready, env.xray_ready)
        }
    };
    items.push((
        "底层驱动与内核".to_owned(),
        wintun_ok && xray_ok,
        format!(
            "Wintun: {} · Xray: {}",
            if wintun_ok { "就绪" } else { "缺失" },
            if xray_ok { "就绪" } else { "缺失" }
        ),
    ));

    let tun_active = diag_res.as_ref().is_ok_and(|d| d.phase == Phase::Active);
    match diag_res {
        Ok(d) => {
            let restoring = d.phase == Phase::Restoring;
            let detail = if restoring {
                format!(
                    "在线，恢复阻塞 · 待恢复 {} 项{}",
                    d.pending_journal_changes,
                    d.last_error.as_deref().map_or(String::new(), |error| format!(" · {error}"))
                )
            } else {
                format!(
                    "在线（状态: {} · 严格 DNS: {} · 活跃会话: {}）",
                    d.phase,
                    if d.strict_dns { "开" } else { "关" },
                    d.active_sessions
                )
            };
            items.push(("NetdService 守护进程".to_owned(), !restoring, detail));
        }
        Err(e) => items.push(("NetdService 守护进程".to_owned(), false, format!("诊断不可用：{e}"))),
    }

    let local_running = is_local_core_running();
    let (path, proxy) = if tun_active {
        ("TUN（无显式代理）", None)
    } else if local_running {
        ("Netd 本地代理", Some("http://127.0.0.1:10809".to_owned()))
    } else if let Some(proxy) = active_http_proxy() {
        ("WinINet 配置的代理", Some(proxy))
    } else {
        ("系统路由（无显式代理）", None)
    };
    let probe = tokio::task::spawn_blocking(move || {
        match proxy.as_deref() {
            Some(proxy) => netd_profiles::probe_exit_connectivity_with_proxy(Some(proxy)),
            None => netd_profiles::probe_exit_connectivity(),
        }
    })
        .await
        .unwrap_or(ExitProbeResult {
            reachable: false,
            latency_ms: None,
            exit_ip: None,
            country: None,
            error: Some("检测任务异常".to_owned()),
        });
    if probe.reachable {
        items.push((
            format!("HTTPS 出口 · {path}"),
            true,
            format!(
                "连通 · {} ({}) · {} ms",
                probe.exit_ip.as_deref().unwrap_or("-"),
                probe.country.as_deref().unwrap_or("-"),
                probe.latency_ms.unwrap_or(0)
            ),
        ));
    } else {
        items.push((
            format!("HTTPS 出口 · {path}"),
            false,
            probe.error.unwrap_or_else(|| "不可达".to_owned()),
        ));
    }

    match sysproxy_status() {
        Ok(sp) => items.push((
            "WinINet 系统代理".to_owned(),
            true,
            if sp.journal_active {
                format!("由 Netd 接管：{}", sp.server.as_deref().unwrap_or("-"))
            } else if sp.enabled {
                format!("外部代理：{}", sp.server.as_deref().unwrap_or("-"))
            } else {
                "直连（纯 TUN 模式正常）".to_owned()
            },
        )),
        Err(e) => items.push(("WinINet 系统代理".to_owned(), false, e)),
    }

    items
}
