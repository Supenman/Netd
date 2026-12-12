use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayVisualState {
    Off,
    SysProxy,
    Tun,
    Alert,
}

pub fn classify_tray_visual_state(
    tun_on: bool,
    sp_on: bool,
    port_on: bool,
    restoring: bool,
    has_error: bool,
    mcp_pending: usize,
    preferred_tun_offline: bool,
) -> TrayVisualState {
    if restoring
        || has_error
        || mcp_pending > 0
        || (!tun_on && !sp_on && !port_on && preferred_tun_offline)
    {
        TrayVisualState::Alert
    } else if tun_on {
        TrayVisualState::Tun
    } else if sp_on || port_on {
        TrayVisualState::SysProxy
    } else {
        TrayVisualState::Off
    }
}

fn stamp_status_dot(rgba: &mut [u8], fill: [u8; 3]) {
    if rgba.len() != 32 * 32 * 4 {
        return;
    }
    let cx = 25.0_f32;
    let cy = 25.0_f32;
    for y in 0..32 {
        for x in 0..32 {
            let dx = (x as f32) - cx;
            let dy = (y as f32) - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * 32 + x) * 4;
            if dist <= 4.1 {
                rgba[idx] = fill[0];
                rgba[idx + 1] = fill[1];
                rgba[idx + 2] = fill[2];
                rgba[idx + 3] = 255;
            } else if dist <= 5.5 {
                rgba[idx] = 15;
                rgba[idx + 1] = 23;
                rgba[idx + 2] = 42;
                rgba[idx + 3] = 255;
            }
        }
    }
}

pub fn render_tray_icon_rgba(state: TrayVisualState) -> Vec<u8> {
    const TRAY_ON: &[u8] = include_bytes!("../../icons/tray_on.rgba");
    const TRAY_OFF: &[u8] = include_bytes!("../../icons/tray_off.rgba");
    const TRAY_ERR: &[u8] = include_bytes!("../../icons/tray_err.rgba");

    match state {
        TrayVisualState::Off => TRAY_OFF.to_vec(),
        TrayVisualState::Tun => {
            let mut buf = TRAY_ON.to_vec();
            stamp_status_dot(&mut buf, [16, 185, 129]);
            buf
        }
        TrayVisualState::SysProxy => {
            let mut buf = TRAY_ON.to_vec();
            for chunk in buf.chunks_exact_mut(4) {
                let (r, g, b, a) = (chunk[0], chunk[1], chunk[2], chunk[3]);
                if a > 96 && g > r.saturating_add(25) && g > b {
                    chunk[0] = 28;
                    chunk[1] = 128;
                    chunk[2] = 245;
                }
            }
            stamp_status_dot(&mut buf, [37, 132, 245]);
            buf
        }
        TrayVisualState::Alert => {
            let mut buf = TRAY_ERR.to_vec();
            stamp_status_dot(&mut buf, [239, 68, 68]);
            buf
        }
    }
}

#[derive(Debug, Default)]
pub struct TraySpeedTracker {
    last: Option<(Instant, u64, u64)>,
    last_rx_bps: u64,
    last_tx_bps: u64,
}

impl TraySpeedTracker {
    pub fn observe(
        &mut self,
        now: Instant,
        rx_bytes: u64,
        tx_bytes: u64,
        engaged: bool,
    ) -> (u64, u64) {
        if !engaged {
            self.last = None;
            self.last_rx_bps = 0;
            self.last_tx_bps = 0;
            return (0, 0);
        }
        if let Some((prev_t, prev_rx, prev_tx)) = self.last {
            if rx_bytes < prev_rx || tx_bytes < prev_tx {
                self.last = Some((now, rx_bytes, tx_bytes));
                self.last_rx_bps = 0;
                self.last_tx_bps = 0;
                return (0, 0);
            }
            let dt = now.saturating_duration_since(prev_t).as_secs_f64();
            if dt >= 0.25 {
                self.last_rx_bps = ((rx_bytes - prev_rx) as f64 / dt).round() as u64;
                self.last_tx_bps = ((tx_bytes - prev_tx) as f64 / dt).round() as u64;
                self.last = Some((now, rx_bytes, tx_bytes));
            }
            (self.last_rx_bps, self.last_tx_bps)
        } else {
            self.last = Some((now, rx_bytes, tx_bytes));
            self.last_rx_bps = 0;
            self.last_tx_bps = 0;
            (0, 0)
        }
    }
}

pub fn format_rate_compact(bps: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let v = bps as f64;
    if v < KB {
        format!("{bps} B/s")
    } else if v < MB {
        format!("{:.0} KB/s", v / KB)
    } else if v < GB {
        let mb = v / MB;
        if mb >= 10.0 {
            format!("{mb:.0} MB/s")
        } else {
            format!("{mb:.1} MB/s")
        }
    } else {
        format!("{:.1} GB/s", v / GB)
    }
}

fn truncate_tooltip(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

pub fn format_tray_tooltip(
    visual: TrayVisualState,
    take_lbl: &str,
    mode_lbl: &str,
    node_name: Option<&str>,
    latency_ms: Option<u64>,
    rx_bps: u64,
    tx_bps: u64,
    mcp_pending: usize,
    en: bool,
) -> String {
    let mut parts = vec![format!("Netd · {take_lbl} · {mode_lbl}")];
    if let Some(name) = node_name.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(ms) = latency_ms {
            parts.push(format!("{name} ({ms} ms)"));
        } else {
            parts.push(name.to_owned());
        }
    }
    if matches!(visual, TrayVisualState::SysProxy | TrayVisualState::Tun) {
        parts.push(format!(
            "↓ {} ↑ {}",
            format_rate_compact(rx_bps),
            format_rate_compact(tx_bps)
        ));
    }
    if mcp_pending > 0 {
        parts.push(if en {
            format!("{mcp_pending} MCP pending")
        } else {
            format!("{mcp_pending} 条 MCP 待审批")
        });
    }
    truncate_tooltip(&parts.join(" · "), 120)
}

#[derive(Debug)]
pub struct NotificationGate {
    recent: HashMap<String, Instant>,
    cooldown: Duration,
}

impl Default for NotificationGate {
    fn default() -> Self {
        Self::new(Duration::from_secs(30))
    }
}

impl NotificationGate {
    pub fn new(cooldown: Duration) -> Self {
        Self {
            recent: HashMap::new(),
            cooldown,
        }
    }

    pub fn should_send(&mut self, now: Instant, key: &str) -> bool {
        let expiry = self.cooldown.saturating_mul(4);
        self.recent
            .retain(|_, ts| now.saturating_duration_since(*ts) < expiry);
        if self
            .recent
            .get(key)
            .is_some_and(|ts| now.saturating_duration_since(*ts) < self.cooldown)
        {
            return false;
        }
        self.recent.insert(key.to_owned(), now);
        true
    }
}
