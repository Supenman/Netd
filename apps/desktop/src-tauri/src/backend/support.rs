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
        "private-key",
        "public_key",
        "passphrase",
        "secret_key",
        "authorization",
        "x-api-key",
        "password",
        "passwd",
        "cookie",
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
            let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            if let Some(at) = rest[..auth_end].rfind('@') {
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

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub struct CrashNotice {
    pub timestamp: Option<u64>,
    pub summary: String,
    pub log_path: String,
}

fn crash_log_stamp(crash_path: &Path) -> Option<String> {
    let meta = fs::metadata(crash_path).ok()?;
    if meta.len() == 0 {
        return None;
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
    Some(format!("{}:{}:{}", meta.len(), mtime.0, mtime.1))
}

pub(crate) fn pending_crash_notice_in(dir: &Path) -> Option<CrashNotice> {
    let crash_path = dir.join("crash.log");
    let stamp = crash_log_stamp(&crash_path)?;
    let ack_path = dir.join("crash.ack");
    if let Ok(ack) = fs::read_to_string(&ack_path)
        && ack.trim() == stamp
    {
        return None;
    }
    let tail = read_tail_redacted(&crash_path, 8 * 1024)?;
    let mut header_line = None;
    let mut fallback_line = None;
    for line in tail.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "---" {
            continue;
        }
        if fallback_line.is_none() {
            fallback_line = Some(trimmed);
        }
        if trimmed.starts_with('[') && trimmed.contains("panic at ") {
            header_line = Some(trimmed);
            break;
        }
    }
    let raw_summary = header_line.or(fallback_line)?;
    let timestamp = raw_summary
        .strip_prefix('[')
        .and_then(|s| s.split_once(']'))
        .and_then(|(ts, _)| ts.trim().parse::<u64>().ok());
    let mut summary: String = raw_summary.chars().take(240).collect();
    if raw_summary.chars().count() > 240 {
        summary.push_str("...");
    }
    Some(CrashNotice {
        timestamp,
        summary,
        log_path: crash_path.to_string_lossy().into_owned(),
    })
}

pub fn pending_crash_notice() -> Option<CrashNotice> {
    let dir = default_data_dir().ok()?;
    pending_crash_notice_in(&dir)
}

pub(crate) fn dismiss_crash_notice_in(dir: &Path) -> Result<(), String> {
    let crash_path = dir.join("crash.log");
    if let Some(stamp) = crash_log_stamp(&crash_path) {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        fs::write(dir.join("crash.ack"), stamp).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn dismiss_crash_notice() -> Result<(), String> {
    let dir = default_data_dir().map_err(|e| e.to_string())?;
    dismiss_crash_notice_in(&dir)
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
    write_private_file(&out, text.as_bytes()).map_err(|e| e.to_string())?;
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

pub(crate) fn classify_conflicting_processes(
    proc_names: &[String],
) -> (Vec<&'static str>, Vec<&'static str>) {
    let mut proxy_conflicts = Vec::new();
    let mut vpn_coexist = Vec::new();
    for raw in proc_names {
        let exe = raw.trim().to_ascii_lowercase();
        let proxy_hit = match exe.as_str() {
            "clash-verge.exe" | "clash-verge-service.exe" | "verge-mihomo.exe" => {
                Some("Clash Verge / Mihomo")
            }
            "clash-nyanpasu.exe" => Some("Clash Nyanpasu"),
            "clash for windows.exe" | "clash-win64.exe" => Some("Clash for Windows"),
            "v2rayn.exe" => Some("v2rayN"),
            "flclash.exe" | "flclashcore.exe" => Some("FlClash"),
            "hiddify.exe" | "hiddifycli.exe" => Some("Hiddify"),
            "nekoray.exe" | "nekobox.exe" => Some("NekoBox / NekoRay"),
            "mihomo.exe" => Some("Mihomo"),
            _ => None,
        };
        if let Some(label) = proxy_hit
            && !proxy_conflicts.contains(&label)
        {
            proxy_conflicts.push(label);
        }
        let vpn_hit = match exe.as_str() {
            "tailscaled.exe" | "tailscale-ipn.exe" => Some("Tailscale"),
            "warp-svc.exe" | "cloudflare warp.exe" => Some("Cloudflare WARP"),
            "zerotier-one_x64.exe" | "zerotier-one_x86.exe" => Some("ZeroTier"),
            "wireguard.exe" => Some("WireGuard"),
            "openvpn.exe" | "openvpn-gui.exe" => Some("OpenVPN"),
            _ => None,
        };
        if let Some(label) = vpn_hit
            && !vpn_coexist.contains(&label)
        {
            vpn_coexist.push(label);
        }
    }
    (proxy_conflicts, vpn_coexist)
}

#[cfg(windows)]
pub async fn run_network_health_check() -> Vec<(String, bool, String)> {
    let mut items = Vec::new();
    let diag_res = match send_command(Command::Diagnostics).await {
        Ok(Response::Diagnostics { diagnostics }) => Ok(diagnostics),
        Ok(Response::Error { message }) | Err(message) => Err(message),
        Ok(_) => Err(bi("意外的诊断响应", "Unexpected diagnostics response").to_owned()),
    };
    let (wintun_ok, xray_ok) = match &diag_res {
        Ok(d) => (d.wintun_ready, d.xray_ready),
        Err(_) => {
            let env = environment_status();
            (env.wintun_ready, env.xray_ready)
        }
    };
    items.push((
        bi("底层驱动与内核", "Drivers & Core Binaries").to_owned(),
        wintun_ok && xray_ok,
        format!(
            "Wintun: {} · Xray: {}",
            if wintun_ok { bi("就绪", "Ready") } else { bi("缺失", "Missing") },
            if xray_ok { bi("就绪", "Ready") } else { bi("缺失", "Missing") }
        ),
    ));

    let tun_active = diag_res.as_ref().is_ok_and(|d| d.phase == Phase::Active);
    match diag_res {
        Ok(d) => {
            let restoring = d.phase == Phase::Restoring;
            let detail = if restoring {
                if ui_is_en() {
                    format!(
                        "Online, restore pending ({} journal item(s)){}",
                        d.pending_journal_changes,
                        d.last_error.as_deref().map_or(String::new(), |error| format!(" · {error}"))
                    )
                } else {
                    format!(
                        "在线，恢复阻塞 · 待恢复 {} 项{}",
                        d.pending_journal_changes,
                        d.last_error.as_deref().map_or(String::new(), |error| format!(" · {error}"))
                    )
                }
            } else if ui_is_en() {
                format!(
                    "Online (phase: {} · strict DNS: {} · active sessions: {})",
                    d.phase,
                    if d.strict_dns { "on" } else { "off" },
                    d.active_sessions
                )
            } else {
                format!(
                    "在线（状态: {} · 严格 DNS: {} · 活跃会话: {}）",
                    d.phase,
                    if d.strict_dns { "开" } else { "关" },
                    d.active_sessions
                )
            };
            items.push((
                bi("NetdService 守护进程", "NetdService Daemon").to_owned(),
                !restoring,
                detail,
            ));
        }
        Err(e) => items.push((
            bi("NetdService 守护进程", "NetdService Daemon").to_owned(),
            false,
            format!(
                "{}: {e}",
                bi("诊断不可用", "Diagnostics unavailable")
            ),
        )),
    }

    let (socks_port, http_port) = local_core_ports();
    let local_running = is_local_core_running();
    if local_running {
        items.push((
            bi("本地代理端口", "Local Proxy Ports").to_owned(),
            true,
            if ui_is_en() {
                format!("Listening on SOCKS5 :{socks_port} · HTTP :{http_port}")
            } else {
                format!("正在监听 SOCKS5 :{socks_port} · HTTP :{http_port}")
            },
        ));
    } else {
        let mut conflicts = Vec::new();
        for port in [socks_port, http_port] {
            if let Err(err) = TcpListener::bind(("127.0.0.1", port)) {
                if err.kind() == std::io::ErrorKind::AddrInUse {
                    if let Some((pid, name)) = find_port_owner(port) {
                        conflicts.push(format!(":{port} ({name} PID {pid})"));
                    } else {
                        conflicts.push(format!(":{port} ({})", bi("已占用", "in use")));
                    }
                } else {
                    conflicts.push(format!(":{port} ({err})"));
                }
            }
        }
        if conflicts.is_empty() {
            items.push((
                bi("本地代理端口", "Local Proxy Ports").to_owned(),
                true,
                if ui_is_en() {
                    format!("Available (SOCKS5 :{socks_port} · HTTP :{http_port})")
                } else {
                    format!("空闲可用（SOCKS5 :{socks_port} · HTTP :{http_port}）")
                },
            ));
        } else {
            items.push((
                bi("本地代理端口", "Local Proxy Ports").to_owned(),
                false,
                if ui_is_en() {
                    format!("Port conflict: {}", conflicts.join(", "))
                } else {
                    format!("端口被占用：{}", conflicts.join("、"))
                },
            ));
        }
    }

    let (path, proxy) = if tun_active {
        (bi("TUN（无显式代理）", "TUN (transparent)"), None)
    } else if local_running {
        (
            bi("Netd 本地代理", "Netd Local Proxy"),
            Some(format!("http://127.0.0.1:{http_port}")),
        )
    } else if let Some(proxy) = active_http_proxy() {
        (bi("WinINet 配置的代理", "WinINet Proxy"), Some(proxy))
    } else {
        (bi("系统路由（无显式代理）", "System Route (direct)"), None)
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
        clock_skew_secs: None,
        error: Some(bi("检测任务异常", "Probe task panicked").to_owned()),
    });
    if probe.reachable {
        items.push((
            format!("{} · {path}", bi("HTTPS 出口", "HTTPS Egress")),
            true,
            format!(
                "{} · {} ({}) · {} ms",
                bi("连通", "Reachable"),
                probe.exit_ip.as_deref().unwrap_or("-"),
                probe.country.as_deref().unwrap_or("-"),
                probe.latency_ms.unwrap_or(0)
            ),
        ));
    } else {
        items.push((
            format!("{} · {path}", bi("HTTPS 出口", "HTTPS Egress")),
            false,
            probe
                .error
                .unwrap_or_else(|| bi("不可达", "Unreachable").to_owned()),
        ));
    }

    match probe.clock_skew_secs {
        Some(skew) if skew.abs() > 90 => items.push((
            bi("系统时钟偏差", "System Clock Skew").to_owned(),
            false,
            if ui_is_en() {
                format!("Offset {skew:+}s (>90s threshold; Reality/VMess/TLS handshakes may fail)")
            } else {
                format!("偏差 {skew:+} 秒（超过 90 秒，可能导致 Reality/VMess/TLS 握手失败）")
            },
        )),
        Some(skew) => items.push((
            bi("系统时钟偏差", "System Clock Skew").to_owned(),
            true,
            if ui_is_en() {
                format!("Within 90s ({skew:+}s)")
            } else {
                format!("正常（偏差 {skew:+} 秒）")
            },
        )),
        None => items.push((
            bi("系统时钟偏差", "System Clock Skew").to_owned(),
            true,
            bi(
                "未测得（出口探针未返回时间戳）",
                "Not measured (exit probe returned no timestamp)",
            )
            .to_owned(),
        )),
    }

    let socks_tag = format!(":{socks_port}");
    let http_tag = format!(":{http_port}");
    let mut env_conflicts = Vec::new();
    let mut env_netd = 0usize;
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                continue;
            }
            if (trimmed.contains("127.0.0.1") || trimmed.contains("localhost"))
                && (trimmed.contains(&socks_tag) || trimmed.contains(&http_tag))
            {
                env_netd += 1;
            } else {
                env_conflicts.push(format!("{key}={}", redact_support_text(trimmed)));
            }
        }
    }
    if env_conflicts.is_empty() {
        items.push((
            bi("代理环境变量", "Proxy Environment Variables").to_owned(),
            true,
            if env_netd > 0 {
                bi("已指向 Netd 本地端口", "Points to Netd local ports").to_owned()
            } else {
                bi("无残留外部代理变量", "Clean (no external proxy env vars)").to_owned()
            },
        ));
    } else {
        items.push((
            bi("代理环境变量", "Proxy Environment Variables").to_owned(),
            false,
            if ui_is_en() {
                format!("External proxy env var(s) set: {}", env_conflicts.join(", "))
            } else {
                format!("检测到外部代理环境变量：{}", env_conflicts.join("，"))
            },
        ));
    }

    match sysproxy_status() {
        Ok(sp) => items.push((
            bi("WinINet 系统代理", "WinINet System Proxy").to_owned(),
            true,
            if sp.journal_active {
                if ui_is_en() {
                    format!("Managed by Netd: {}", sp.server.as_deref().unwrap_or("-"))
                } else {
                    format!("由 Netd 接管：{}", sp.server.as_deref().unwrap_or("-"))
                }
            } else if sp.enabled {
                if ui_is_en() {
                    format!("External proxy: {}", sp.server.as_deref().unwrap_or("-"))
                } else {
                    format!("外部代理：{}", sp.server.as_deref().unwrap_or("-"))
                }
            } else {
                bi("直连（纯 TUN 模式正常）", "Direct (normal in TUN mode)").to_owned()
            },
        )),
        Err(e) => items.push((bi("WinINet 系统代理", "WinINet System Proxy").to_owned(), false, e)),
    }

    if let Ok(procs) = tokio::task::spawn_blocking(netd_sysproxy::list_running_process_names)
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())))
    {
        let (proxy_conflicts, vpn_coexist) = classify_conflicting_processes(&procs);
        let (ok, detail) = if !proxy_conflicts.is_empty() {
            let vpns = if vpn_coexist.is_empty() {
                String::new()
            } else if ui_is_en() {
                format!(" · Active VPN(s): {}", vpn_coexist.join(", "))
            } else {
                format!(" · 同时检测到 VPN：{}", vpn_coexist.join("、"))
            };
            (
                false,
                if ui_is_en() {
                    format!(
                        "Conflicting proxy client(s) running: {}{vpns}",
                        proxy_conflicts.join(", ")
                    )
                } else {
                    format!(
                        "检测到冲突代理客户端：{}{vpns}",
                        proxy_conflicts.join("、")
                    )
                },
            )
        } else if !vpn_coexist.is_empty() {
            (
                true,
                if ui_is_en() {
                    format!(
                        "Active VPN/mesh ({}): check route coexistence if using TUN mode",
                        vpn_coexist.join(", ")
                    )
                } else {
                    format!(
                        "检测到共存 VPN/组网工具（{}）：TUN 模式下请注意路由共存",
                        vpn_coexist.join("、")
                    )
                },
            )
        } else {
            (
                true,
                bi(
                    "未发现冲突代理客户端或 VPN 进程",
                    "No conflicting proxy clients or VPN processes detected",
                )
                .to_owned(),
            )
        };
        items.push((
            bi("代理 / VPN 冲突检测", "Proxy / VPN Conflict Check").to_owned(),
            ok,
            detail,
        ));
    }

    items
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
pub struct NetworkRescueOptions {
    pub reset_wininet: bool,
    pub clear_env_proxies: bool,
    pub flush_dns: bool,
    pub recover_tun: bool,
}

impl Default for NetworkRescueOptions {
    fn default() -> Self {
        Self {
            reset_wininet: true,
            clear_env_proxies: true,
            flush_dns: true,
            recover_tun: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RescueActionItem {
    pub id: String,
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct NetworkRescueReport {
    pub items: Vec<RescueActionItem>,
    pub summary: String,
    pub all_ok: bool,
}

fn check_geodata_presence() -> (bool, bool) {
    let user_sc = private_user_work_dir("sidecars");
    let has_geoip = user_sc.join("geoip.dat").is_file()
        || Path::new(r"C:\ProgramData\Netd\sidecars\geoip.dat").is_file();
    let has_geosite = user_sc.join("geosite.dat").is_file()
        || Path::new(r"C:\ProgramData\Netd\sidecars\geosite.dat").is_file();
    (has_geoip, has_geosite)
}

pub async fn run_network_rescue(options: NetworkRescueOptions) -> NetworkRescueReport {
    let mut items = Vec::new();
    stop_local_core();

    #[cfg(windows)]
    {
        let _guard = WINDOWS_PROXY_OPERATION.lock().await;
        if options.reset_wininet {
            let wininet_res = tokio::task::spawn_blocking(|| {
                let journal_res = sysproxy_disable();
                let force_res = netd_sysproxy::force_disable_wininet_proxy()
                    .map_err(|e| e.to_string());
                match (journal_res, force_res) {
                    (Ok(_), Ok(true)) => Ok(bi(
                        "已停用并清除残留的 WinINet 系统代理设置",
                        "Cleared residual WinINet system proxy settings",
                    )
                    .to_owned()),
                    (Ok(_), Ok(false)) => Ok(bi(
                        "WinINet 系统代理已处于干净直连状态",
                        "WinINet system proxy is already clean",
                    )
                    .to_owned()),
                    (Err(e1), Ok(_)) => Err(e1),
                    (Ok(_), Err(e2)) => Err(e2),
                    (Err(e1), Err(e2)) => Err(format!("{e1}; {e2}")),
                }
            })
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
            match wininet_res {
                Ok(detail) => items.push(RescueActionItem {
                    id: "wininet".to_owned(),
                    name: bi("WinINet 系统代理清理", "WinINet System Proxy Reset").to_owned(),
                    ok: true,
                    detail,
                }),
                Err(err) => items.push(RescueActionItem {
                    id: "wininet".to_owned(),
                    name: bi("WinINet 系统代理清理", "WinINet System Proxy Reset").to_owned(),
                    ok: false,
                    detail: err,
                }),
            }
        }

        if options.recover_tun {
            let (ok, detail) = match send_command(Command::Diagnostics).await {
                Ok(Response::Diagnostics { diagnostics }) => {
                    if diagnostics.phase == Phase::Active
                        || diagnostics.phase == Phase::Restoring
                        || diagnostics.pending_journal_changes > 0
                    {
                        match netd_recover().await {
                            Ok(phase) => (
                                true,
                                if ui_is_en() {
                                    format!("TUN routes & WFP firewall restored (phase: {phase})")
                                } else {
                                    format!("已恢复 TUN 路由与 WFP 防火墙策略（状态: {phase}）")
                                },
                            ),
                            Err(err) => (false, err),
                        }
                    } else {
                        (
                            true,
                            bi("TUN 状态正常，无需恢复变更", "TUN state is clean; no pending changes")
                                .to_owned(),
                        )
                    }
                }
                Ok(_) => (
                    false,
                    bi("意外的诊断响应", "Unexpected diagnostics response").to_owned(),
                ),
                Err(_) => (
                    true,
                    bi(
                        "NetdService 未运行（无活跃 TUN 规则变更）",
                        "NetdService offline (no active TUN rules)",
                    )
                    .to_owned(),
                ),
            };
            items.push(RescueActionItem {
                id: "tun".to_owned(),
                name: bi("TUN 网卡与防火墙状态恢复", "TUN Adapter & WFP Recovery").to_owned(),
                ok,
                detail,
            });
        }

        if options.clear_env_proxies {
            let env_res = tokio::task::spawn_blocking(|| {
                netd_sysproxy::clear_user_proxy_env_vars().map_err(|e| e.to_string())
            })
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
            match env_res {
                Ok(removed) if removed.is_empty() => items.push(RescueActionItem {
                    id: "env_proxies".to_owned(),
                    name: bi("用户代理环境变量清理", "User Proxy Env Vars").to_owned(),
                    ok: true,
                    detail: bi(
                        "HKCU 环境变量中无残留 HTTP_PROXY / ALL_PROXY",
                        "No stale proxy env vars in HKCU\\Environment",
                    )
                    .to_owned(),
                }),
                Ok(removed) => items.push(RescueActionItem {
                    id: "env_proxies".to_owned(),
                    name: bi("用户代理环境变量清理", "User Proxy Env Vars").to_owned(),
                    ok: true,
                    detail: if ui_is_en() {
                        format!("Removed and notified shell: {}", removed.join(", "))
                    } else {
                        format!("已清除并广播刷新：{}", removed.join(", "))
                    },
                }),
                Err(err) => items.push(RescueActionItem {
                    id: "env_proxies".to_owned(),
                    name: bi("用户代理环境变量清理", "User Proxy Env Vars").to_owned(),
                    ok: false,
                    detail: err,
                }),
            }
        }

        if options.flush_dns {
            let dns_res = tokio::task::spawn_blocking(|| {
                hidden_command("ipconfig")
                    .arg("/flushdns")
                    .output()
                    .map_err(|e| e.to_string())
            })
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
            let (ok, detail) = match dns_res {
                Ok(out) if out.status.success() => (
                    true,
                    bi("已执行 ipconfig /flushdns 刷新 DNS 缓存", "DNS resolver cache flushed")
                        .to_owned(),
                ),
                Ok(out) => {
                    let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                    let fallback = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                    (
                        false,
                        if msg.is_empty() { fallback } else { msg },
                    )
                }
                Err(err) => (false, err),
            };
            items.push(RescueActionItem {
                id: "dns_cache".to_owned(),
                name: bi("系统 DNS 缓存刷新", "System DNS Cache Flush").to_owned(),
                ok,
                detail,
            });
        }
    }

    #[cfg(not(windows))]
    {
        let _ = &options;
        items.push(RescueActionItem {
            id: "local_core".to_owned(),
            name: bi("本地代理进程清理", "Local Proxy Core").to_owned(),
            ok: true,
            detail: bi(
                "已确保本地代理核心处于停止状态",
                "Verified local proxy core is stopped",
            )
            .to_owned(),
        });
        let env_set: Vec<&str> = [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ]
        .into_iter()
        .filter(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
        .collect();
        items.push(RescueActionItem {
            id: "env_proxies".to_owned(),
            name: bi("代理环境变量检查", "Proxy Env Var Check").to_owned(),
            ok: env_set.is_empty(),
            detail: if env_set.is_empty() {
                bi("未检测到残留代理环境变量", "No proxy env vars set").to_owned()
            } else if ui_is_en() {
                format!("Active shell env vars: {}", env_set.join(", "))
            } else {
                format!("当前环境存在代理变量：{}", env_set.join(", "))
            },
        });
    }

    let env = environment_status();
    let (has_geoip, has_geosite) = check_geodata_presence();
    let core_ok = env.xray_ready || env.singbox_ready;
    items.push(RescueActionItem {
        id: "rules_and_cores".to_owned(),
        name: bi("内核与规则库状态", "Core & Rule Databases").to_owned(),
        ok: core_ok && has_geoip && has_geosite,
        detail: format!(
            "Xray: {} · GeoIP: {} · GeoSite: {}",
            if env.xray_ready { bi("就绪", "Ready") } else { bi("缺失", "Missing") },
            if has_geoip { bi("就绪", "Ready") } else { bi("缺失", "Missing") },
            if has_geosite { bi("就绪", "Ready") } else { bi("缺失", "Missing") },
        ),
    });

    let all_ok = items.iter().all(|it| it.ok);
    let ok_count = items.iter().filter(|it| it.ok).count();
    let total = items.len();
    let summary = if ui_is_en() {
        format!("Network rescue complete: {ok_count}/{total} checks passed")
    } else {
        format!("网络急救完成：{ok_count}/{total} 项正常")
    };
    NetworkRescueReport {
        items,
        summary,
        all_ok,
    }
}
