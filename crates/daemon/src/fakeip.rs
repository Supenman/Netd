//! FakeIP (a.k.a. FakeDNS) for TUN mode.
//!
//! When enabled, `A` queries arriving on the Wintun DNS path are answered locally
//! with a synthetic address from `198.18.0.0/15` (RFC 2544 benchmark range) and the
//! name is remembered. Subsequent TCP/UDP flows towards that synthetic address are
//! forwarded to the sidecar core as a *domain-name* SOCKS5 target, so:
//! - first-packet latency drops (no real DNS round-trip before connecting);
//! - the core routes by the real hostname (accurate domain rules / geosite);
//! - the real resolution happens at the proxy exit (no local DNS leak).
//!
//! Names on the exclusion list (LAN, NCSI/NTP, proxy server hostnames, user list)
//! fall through to real DNS forwarding.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;

/// 198.18.0.0/15 — 131 072 addresses. `.0.0`/`.0.1` are reserved (network/gateway).
const POOL_BASE: u32 = u32::from_be_bytes([198, 18, 0, 0]);
const POOL_SIZE: u32 = 1 << 17;
const POOL_FIRST_OFFSET: u32 = 2;
const FAKE_TTL: u32 = 1;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_HTTPS: u16 = 65;
pub const QTYPE_SVCB: u16 = 64;

/// Built-in names that must always get real answers.
const DEFAULT_EXCLUDES: &[&str] = &[
    "lan",
    "local",
    "localhost",
    "localdomain",
    "home.arpa",
    "in-addr.arpa",
    "ip6.arpa",
    "msftconnecttest.com",
    "msftncsi.com",
    "time.windows.com",
    "time.apple.com",
    "ntp.org",
    "ntp.aliyun.com",
    "ntp.tencent.com",
    "stun.l.google.com",
    "stun.miwifi.com",
    "wpad",
];

pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let n = u32::from(v4);
            n >= POOL_BASE && n < POOL_BASE + POOL_SIZE
        }
        IpAddr::V6(_) => false,
    }
}

struct PoolInner {
    next: u32,
    by_name: HashMap<String, u32>,
    by_offset: HashMap<u32, String>,
}

pub struct FakeIpPool {
    inner: Mutex<PoolInner>,
    excludes: Vec<String>,
}

impl FakeIpPool {
    pub fn new(user_excludes: &[String]) -> Self {
        let mut excludes: Vec<String> = DEFAULT_EXCLUDES.iter().map(|s| (*s).to_owned()).collect();
        for e in user_excludes {
            let norm = normalize_name(e.trim().trim_start_matches("*.").trim_start_matches("+."));
            if !norm.is_empty() && !excludes.contains(&norm) {
                excludes.push(norm);
            }
        }
        Self {
            inner: Mutex::new(PoolInner {
                next: POOL_FIRST_OFFSET,
                by_name: HashMap::new(),
                by_offset: HashMap::new(),
            }),
            excludes,
        }
    }

    /// True if `name` (or one of its parent suffixes) is excluded, or is a
    /// single-label / IP-literal name that should never get a fake answer.
    pub fn is_excluded(&self, name: &str) -> bool {
        let name = normalize_name(name);
        if name.is_empty() || !name.contains('.') || name.parse::<IpAddr>().is_ok() {
            return true;
        }
        self.excludes
            .iter()
            .any(|e| name == *e || (name.len() > e.len() && name.ends_with(e.as_str()) && name.as_bytes()[name.len() - e.len() - 1] == b'.'))
    }

    /// Returns the stable fake address for `name`, allocating one if needed.
    pub fn allocate(&self, name: &str) -> Ipv4Addr {
        let name = normalize_name(name);
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(off) = inner.by_name.get(&name) {
            return Ipv4Addr::from(POOL_BASE + *off);
        }
        let off = inner.next;
        inner.next = if off + 1 >= POOL_SIZE - 1 { POOL_FIRST_OFFSET } else { off + 1 };
        if let Some(old) = inner.by_offset.remove(&off) {
            inner.by_name.remove(&old);
        }
        inner.by_offset.insert(off, name.clone());
        inner.by_name.insert(name, off);
        Ipv4Addr::from(POOL_BASE + off)
    }

    /// Reverse lookup: fake address → hostname.
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let IpAddr::V4(v4) = ip else { return None };
        let n = u32::from(v4);
        if !(POOL_BASE..POOL_BASE + POOL_SIZE).contains(&n) {
            return None;
        }
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.by_offset.get(&(n - POOL_BASE)).cloned()
    }

    /// Forward lookup without allocating (used to map domain-addressed UDP replies back).
    pub fn existing(&self, name: &str) -> Option<Ipv4Addr> {
        let name = normalize_name(name);
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.by_name.get(&name).map(|off| Ipv4Addr::from(POOL_BASE + *off))
    }

    /// Answers a DNS query locally when FakeIP applies:
    /// - `A` → synthetic `198.18.x.y` (TTL 1);
    /// - `AAAA` / `HTTPS` / `SVCB` → empty NOERROR (forces IPv4 FakeIP and prevents
    ///   real-address hints from leaking through HTTPS RR `ipv4hint`).
    ///
    /// Returns `None` when the query must be forwarded to real DNS.
    pub fn answer(&self, query: &[u8]) -> Option<Vec<u8>> {
        let q = parse_query(query)?;
        if self.is_excluded(&q.name) {
            return None;
        }
        match q.qtype {
            QTYPE_A => {
                let ip = self.allocate(&q.name);
                Some(build_response(query, q.question_end, Some(ip)))
            }
            QTYPE_AAAA | QTYPE_HTTPS | QTYPE_SVCB => Some(build_response(query, q.question_end, None)),
            _ => None,
        }
    }
}

fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Debug, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub question_end: usize,
}

/// Parses a standard single-question DNS query (QR=0, OPCODE=0, QDCOUNT=1, class IN).
pub fn parse_query(msg: &[u8]) -> Option<DnsQuestion> {
    if msg.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let is_response = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0x0f;
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if is_response || opcode != 0 || qdcount != 1 {
        return None;
    }
    let mut pos = 12;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = usize::from(*msg.get(pos)?);
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 || len > 63 {
            return None;
        }
        let label = msg.get(pos..pos + len)?;
        if !label.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_') {
            return None;
        }
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += len;
        if pos > 12 + 255 {
            return None;
        }
    }
    let qtype = u16::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]);
    let qclass = u16::from_be_bytes([*msg.get(pos + 2)?, *msg.get(pos + 3)?]);
    if qclass != 1 {
        return None;
    }
    Some(DnsQuestion {
        name: labels.join("."),
        qtype,
        question_end: pos + 4,
    })
}

/// Builds a response that echoes the original header ID/question and carries at
/// most one `A` answer (name compressed as a pointer to offset 12).
fn build_response(query: &[u8], question_end: usize, answer: Option<Ipv4Addr>) -> Vec<u8> {
    let mut out = Vec::with_capacity(question_end + 16);
    out.extend_from_slice(&query[0..2]);
    let rd = query[2] & 0x01;
    out.push(0x80 | 0x04 | rd); // QR=1, AA=1, RD copied
    out.push(0x80); // RA=1, RCODE=0
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&(u16::from(answer.is_some())).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT (drop EDNS OPT)
    out.extend_from_slice(&query[12..question_end]);
    if let Some(ip) = answer {
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&QTYPE_A.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&FAKE_TTL.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
    }
    out
}

/// Builds a minimal recursive `A` query for `name` (used to resolve FakeIP names
/// to real addresses for per-app bypass connections).
pub fn build_a_query(id: u16, name: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(18 + name.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // RD
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&QTYPE_A.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Some(out)
}

/// Extracts the first `A` record from a DNS response (handles compressed names).
pub fn first_a_record(resp: &[u8]) -> Option<Ipv4Addr> {
    if resp.len() < 12 || resp[3] & 0x0f != 0 {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]);
    let an = u16::from_be_bytes([resp[6], resp[7]]);
    let mut pos = 12;
    let skip_name = |mut p: usize| -> Option<usize> {
        loop {
            let len = *resp.get(p)?;
            if len & 0xc0 == 0xc0 {
                return Some(p + 2);
            }
            if len == 0 {
                return Some(p + 1);
            }
            p += 1 + usize::from(len);
        }
    };
    for _ in 0..qd {
        pos = skip_name(pos)? + 4;
    }
    for _ in 0..an {
        pos = skip_name(pos)?;
        let rtype = u16::from_be_bytes([*resp.get(pos)?, *resp.get(pos + 1)?]);
        let rdlen = usize::from(u16::from_be_bytes([*resp.get(pos + 8)?, *resp.get(pos + 9)?]));
        pos += 10;
        if rtype == QTYPE_A && rdlen == 4 {
            let b = resp.get(pos..pos + 4)?;
            return Some(Ipv4Addr::new(b[0], b[1], b[2], b[3]));
        }
        pos += rdlen;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_a_with_stable_fake_ip_and_reverse_maps() {
        let pool = FakeIpPool::new(&["proxy.example.net".to_owned()]);
        let q = build_a_query(0x1234, "www.Google.com").unwrap();
        let resp = pool.answer(&q).expect("fake answer");
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        let ip = first_a_record(&resp).unwrap();
        assert!(is_fake_ip(IpAddr::V4(ip)));
        assert_eq!(pool.lookup(IpAddr::V4(ip)).as_deref(), Some("www.google.com"));
        // Stable on repeat.
        let again = first_a_record(&pool.answer(&q).unwrap()).unwrap();
        assert_eq!(ip, again);
        assert_eq!(pool.existing("www.google.com"), Some(ip));
    }

    #[test]
    fn excluded_names_fall_through_to_real_dns() {
        let pool = FakeIpPool::new(&["*.proxy.example.net".to_owned()]);
        for name in ["edge.proxy.example.net", "www.msftconnecttest.com", "printer.lan", "nas", "time.windows.com"] {
            let q = build_a_query(1, name).unwrap();
            assert!(pool.answer(&q).is_none(), "{name} must not be faked");
        }
        let q = build_a_query(1, "notproxy.example.net.evil.com").unwrap();
        assert!(pool.answer(&q).is_some());
    }

    #[test]
    fn aaaa_and_https_get_empty_noerror() {
        let pool = FakeIpPool::new(&[]);
        let mut q = build_a_query(7, "chat.openai.com").unwrap();
        let n = q.len();
        q[n - 4..n - 2].copy_from_slice(&QTYPE_AAAA.to_be_bytes());
        let resp = pool.answer(&q).unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0);
        assert_eq!(resp[3] & 0x0f, 0);
        q[n - 4..n - 2].copy_from_slice(&QTYPE_HTTPS.to_be_bytes());
        assert!(pool.answer(&q).is_some());
        // MX is forwarded.
        q[n - 4..n - 2].copy_from_slice(&15u16.to_be_bytes());
        assert!(pool.answer(&q).is_none());
    }

    #[test]
    fn pool_wraps_and_evicts_oldest() {
        let pool = FakeIpPool::new(&[]);
        let first = pool.allocate("a0.example.com");
        {
            let mut inner = pool.inner.lock().unwrap();
            inner.next = POOL_SIZE - 2;
        }
        let _ = pool.allocate("last.example.com");
        let wrapped = pool.allocate("wrap.example.com");
        assert_eq!(wrapped, first);
        assert_eq!(pool.lookup(IpAddr::V4(first)).as_deref(), Some("wrap.example.com"));
        assert!(pool.existing("a0.example.com").is_none());
    }
}
