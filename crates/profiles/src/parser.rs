use std::io::{self, ErrorKind};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum NodeKind {
    Socks5 {
        username: Option<String>,
        password: Option<String>,
    },
    Vless {
        uuid: String,
        flow: Option<String>,
        security: Option<String>,
        sni: Option<String>,
        network: Option<String>,
    },
    Trojan {
        password: String,
        sni: Option<String>,
    },
    Shadowsocks {
        method: String,
        password: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct NodeProfile {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    #[serde(flatten)]
    pub kind: NodeKind,
}

/// Parses either a newline-separated list of proxy URIs or a Base64-encoded
/// subscription payload into structured `NodeProfile` entries.
pub fn parse_subscription_text(input: &str) -> io::Result<Vec<NodeProfile>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if looks_like_clash_yaml(trimmed) {
        let yaml_nodes = parse_clash_yaml_proxies(trimmed);
        if !yaml_nodes.is_empty() {
            return Ok(yaml_nodes);
        }
    }
    let decoded = if looks_like_uri_list(trimmed) {
        trimmed.to_owned()
    } else {
        decode_base64_utf8(trimmed).unwrap_or_else(|_| trimmed.to_owned())
    };
    if looks_like_clash_yaml(&decoded) {
        let yaml_nodes = parse_clash_yaml_proxies(&decoded);
        if !yaml_nodes.is_empty() {
            return Ok(yaml_nodes);
        }
    }

    let mut nodes = Vec::new();
    for (idx, line) in decoded.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(mut node) = parse_node_uri(line) {
            if node.id.is_empty() {
                node.id = format!("node-{}", idx + 1);
            }
            nodes.push(node);
        }
    }
    if nodes.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "no supported proxy URIs found (supports socks5://, vless://, trojan://, ss://)",
        ));
    }
    Ok(nodes)
}

pub fn parse_node_uri(uri: &str) -> io::Result<NodeProfile> {
    let uri = uri.trim();
    let (scheme, rest) = uri
        .split_once("://")
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "missing URI scheme"))?;
    let (body, fragment) = match rest.split_once('#') {
        Some((b, f)) => (b, percent_decode(f)),
        None => (rest, String::new()),
    };

    match scheme.to_ascii_lowercase().as_str() {
        "socks" | "socks5" => parse_socks5(body, fragment),
        "vless" => parse_vless(body, fragment),
        "trojan" => parse_trojan(body, fragment),
        "ss" => parse_shadowsocks(body, fragment),
        _ => Err(io::Error::new(
            ErrorKind::Unsupported,
            format!("unsupported proxy scheme: {scheme}"),
        )),
    }
}

fn parse_socks5(body: &str, fragment: String) -> io::Result<NodeProfile> {
    let (auth, hostport) = match body.rsplit_once('@') {
        Some((a, h)) => (Some(a), h),
        None => (None, body),
    };
    let (host, port) = split_host_port(hostport)?;
    let (username, password) = match auth {
        Some(a) => match a.split_once(':') {
            Some((u, p)) => (Some(percent_decode(u)), Some(percent_decode(p))),
            None => (Some(percent_decode(a)), Some(String::new())),
        },
        None => (None, None),
    };
    let name = fallback_name(fragment, &host, port);
    Ok(NodeProfile {
        id: make_id("socks5", &host, port),
        name,
        host,
        port,
        kind: NodeKind::Socks5 { username, password },
    })
}

fn parse_vless(body: &str, fragment: String) -> io::Result<NodeProfile> {
    let (main, query) = split_query(body);
    let (uuid, hostport) = main
        .split_once('@')
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "vless URI missing uuid@host"))?;
    if uuid.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidData, "vless uuid is empty"));
    }
    let (host, port) = split_host_port(hostport)?;
    let params = parse_query_params(query);
    let name = fallback_name(fragment, &host, port);
    Ok(NodeProfile {
        id: make_id("vless", &host, port),
        name,
        host,
        port,
        kind: NodeKind::Vless {
            uuid: uuid.to_owned(),
            flow: params.get("flow").cloned(),
            security: params.get("security").cloned(),
            sni: params.get("sni").cloned(),
            network: params.get("type").cloned(),
        },
    })
}

fn parse_trojan(body: &str, fragment: String) -> io::Result<NodeProfile> {
    let (main, query) = split_query(body);
    let (password, hostport) = main
        .split_once('@')
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "trojan URI missing password@host"))?;
    if password.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidData, "trojan password is empty"));
    }
    let (host, port) = split_host_port(hostport)?;
    let params = parse_query_params(query);
    let name = fallback_name(fragment, &host, port);
    Ok(NodeProfile {
        id: make_id("trojan", &host, port),
        name,
        host,
        port,
        kind: NodeKind::Trojan {
            password: percent_decode(password),
            sni: params.get("sni").cloned(),
        },
    })
}

fn parse_shadowsocks(body: &str, fragment: String) -> io::Result<NodeProfile> {
    let (main, _) = split_query(body);
    let (method, password, hostport) = if let Some((userinfo, hp)) = main.rsplit_once('@') {
        let decoded = decode_base64_utf8(userinfo).unwrap_or_else(|_| percent_decode(userinfo));
        let (m, p) = decoded
            .split_once(':')
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid ss userinfo"))?;
        (m.to_owned(), p.to_owned(), hp.to_owned())
    } else {
        let decoded = decode_base64_utf8(main)?;
        let (userinfo, hp) = decoded
            .rsplit_once('@')
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid legacy ss URI"))?;
        let (m, p) = userinfo
            .split_once(':')
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid ss method:password"))?;
        (m.to_owned(), p.to_owned(), hp.to_owned())
    };
    let (host, port) = split_host_port(&hostport)?;
    let name = fallback_name(fragment, &host, port);
    Ok(NodeProfile {
        id: make_id("ss", &host, port),
        name,
        host,
        port,
        kind: NodeKind::Shadowsocks { method, password },
    })
}

fn split_query(s: &str) -> (&str, &str) {
    match s.split_once('?') {
        Some((main, q)) => (main, q),
        None => (s, ""),
    }
}

fn split_host_port(raw: &str) -> io::Result<(String, u16)> {
    let raw = raw.trim_end_matches('/');
    let (host, port_str) = if let Some(rest) = raw.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid IPv6 host:port"))?;
        (h, p)
    } else {
        raw.rsplit_once(':')
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "missing :port"))?
    };
    if host.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidData, "empty host"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid port"))?;
    if port == 0 {
        return Err(io::Error::new(ErrorKind::InvalidData, "port cannot be 0"));
    }
    Ok((host.to_owned(), port))
}

fn parse_query_params(query: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if !k.is_empty() && !v.is_empty() {
                map.insert(k.to_ascii_lowercase(), percent_decode(v));
            }
        }
    }
    map
}

fn looks_like_uri_list(text: &str) -> bool {
    text.lines().any(|line| {
        let l = line.trim().to_ascii_lowercase();
        l.starts_with("socks5://")
            || l.starts_with("socks://")
            || l.starts_with("vless://")
            || l.starts_with("trojan://")
            || l.starts_with("ss://")
    })
}

fn fallback_name(fragment: String, host: &str, port: u16) -> String {
    if fragment.trim().is_empty() {
        format!("{host}:{port}")
    } else {
        fragment.trim().to_owned()
    }
}

fn make_id(prefix: &str, host: &str, port: u16) -> String {
    let clean: String = host
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    format!("{prefix}-{clean}-{port}")
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_base64_utf8(input: &str) -> io::Result<String> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "invalid base64 character",
                ));
            }
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    let mut chunks = vals.chunks_exact(4);
    for c in &mut chunks {
        out.push((c[0] << 2) | (c[1] >> 4));
        out.push((c[1] << 4) | (c[2] >> 2));
        out.push((c[2] << 6) | c[3]);
    }
    let rem = chunks.remainder();
    match rem.len() {
        0 => {}
        2 => out.push((rem[0] << 2) | (rem[1] >> 4)),
        3 => {
            out.push((rem[0] << 2) | (rem[1] >> 4));
            out.push((rem[1] << 4) | (rem[2] >> 2));
        }
        _ => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid base64 length",
            ));
        }
    }
    String::from_utf8(out).map_err(|error| io::Error::new(ErrorKind::InvalidData, error))
}


fn looks_like_clash_yaml(text: &str) -> bool {
    text.lines().any(|line| line.trim_start().starts_with("proxies:"))
}

/// Lightweight parser for standard Clash / mihomo YAML `proxies:` blocks
/// (supports both flow-style `- {name: ..., type: ss, ...}` and block-style items).
fn parse_clash_yaml_proxies(text: &str) -> Vec<NodeProfile> {
    let mut in_proxies = false;
    let mut nodes = Vec::new();
    let mut current: Option<std::collections::HashMap<String, String>> = None;

    let flush = |cur: &mut Option<std::collections::HashMap<String, String>>,
                 out: &mut Vec<NodeProfile>| {
        if let Some(map) = cur.take() {
            if let Some(node) = map_to_node(&map) {
                out.push(node);
            }
        }
    };

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') {
            if trimmed.starts_with("proxies:") {
                in_proxies = true;
                continue;
            } else if in_proxies {
                flush(&mut current, &mut nodes);
                break;
            }
        }
        if !in_proxies {
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("- ") {
            flush(&mut current, &mut nodes);
            let rest = rest.trim();
            if rest.starts_with('{') && rest.ends_with('}') {
                let inner = &rest[1..rest.len() - 1];
                let map = parse_flow_map(inner);
                if let Some(node) = map_to_node(&map) {
                    nodes.push(node);
                }
            } else {
                let mut map = std::collections::HashMap::new();
                if let Some((k, v)) = parse_kv(rest) {
                    map.insert(k, v);
                }
                current = Some(map);
            }
        } else if let Some(map) = current.as_mut() {
            if let Some((k, v)) = parse_kv(trimmed) {
                map.insert(k, v);
            }
        }
    }
    flush(&mut current, &mut nodes);
    nodes
}

fn parse_flow_map(inner: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let mut part = String::new();
    let mut in_quote: Option<char> = None;
    let mut brace_depth = 0usize;
    for ch in inner.chars() {
        match ch {
            '\'' | '"' if in_quote.is_none() => {
                in_quote = Some(ch);
                part.push(ch);
            }
            q if in_quote == Some(q) => {
                in_quote = None;
                part.push(ch);
            }
            '{' | '[' if in_quote.is_none() => {
                brace_depth += 1;
                part.push(ch);
            }
            '}' | ']' if in_quote.is_none() => {
                brace_depth = brace_depth.saturating_sub(1);
                part.push(ch);
            }
            ',' if in_quote.is_none() && brace_depth == 0 => {
                if let Some((k, v)) = parse_kv(part.trim()) {
                    map.insert(k, v);
                }
                part.clear();
            }
            _ => part.push(ch),
        }
    }
    if let Some((k, v)) = parse_kv(part.trim()) {
        map.insert(k, v);
    }
    map
}

fn parse_kv(line: &str) -> Option<(String, String)> {
    let (k, v) = line.split_once(':')?;
    let key = k.trim().trim_matches(|c| c == '"' || c == '\'').to_ascii_lowercase();
    let val = v.trim().trim_matches(|c| c == '"' || c == '\'').to_owned();
    if key.is_empty() || val.is_empty() {
        None
    } else {
        Some((key, val))
    }
}

fn map_to_node(map: &std::collections::HashMap<String, String>) -> Option<NodeProfile> {
    let kind_str = map.get("type")?.to_ascii_lowercase();
    let host = map.get("server")?.clone();
    let port: u16 = map.get("port")?.parse().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    let name = map
        .get("name")
        .cloned()
        .unwrap_or_else(|| format!("{host}:{port}"));
    let kind = match kind_str.as_str() {
        "socks5" => NodeKind::Socks5 {
            username: map.get("username").cloned(),
            password: map.get("password").cloned(),
        },
        "ss" => NodeKind::Shadowsocks {
            method: map.get("cipher")?.clone(),
            password: map.get("password")?.clone(),
        },
        "trojan" => NodeKind::Trojan {
            password: map.get("password")?.clone(),
            sni: map.get("sni").cloned(),
        },
        "vless" => NodeKind::Vless {
            uuid: map.get("uuid")?.clone(),
            flow: map.get("flow").cloned(),
            security: if map.get("tls").is_some_and(|v| v == "true") {
                Some("tls".to_owned())
            } else {
                None
            },
            sni: map.get("servername").or_else(|| map.get("sni")).cloned(),
            network: map.get("network").cloned(),
        },
        _ => return None,
    };
    Some(NodeProfile {
        id: make_id(&kind_str, &host, port),
        name,
        host,
        port,
        kind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_socks5_vless_trojan_and_shadowsocks_uris() {
        let list = "\
socks5://user:pass@198.51.100.1:1080#My%20Socks\n\
vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=tls&sni=example.com&type=tcp#Tokyo\n\
trojan://secret@203.0.113.11:443?sni=trojan.example.com#SG\n\
ss://YWVzLTI1Ni1nY206c2VjcmV0@203.0.113.12:8388#HK\n";
        let nodes = parse_subscription_text(list).unwrap();
        assert_eq!(nodes.len(), 4);
        assert_eq!(nodes[0].name, "My Socks");
        assert_eq!(nodes[1].name, "Tokyo");
        assert_eq!(nodes[2].name, "SG");
        assert_eq!(nodes[3].name, "HK");
        assert!(matches!(
            &nodes[3].kind,
            NodeKind::Shadowsocks { method, password } if method == "aes-256-gcm" && password == "secret"
        ));
    }

    #[test]
    fn decodes_base64_subscription_payload() {
        // Base64 of "socks5://198.51.100.5:1080#NodeA"
        let b64 = "c29ja3M1Oi8vMTk4LjUxLjEwMC41OjEwODAjTm9kZUE=";
        let nodes = parse_subscription_text(b64).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].host, "198.51.100.5");
        assert_eq!(nodes[0].port, 1080);
        assert_eq!(nodes[0].name, "NodeA");
    }

    #[test]
    fn parses_clash_yaml_flow_and_block_proxies() {
        let yaml = r#"
proxies:
  - { name: "HK 01", type: ss, server: 203.0.113.20, port: 8388, cipher: aes-256-gcm, password: "secret" }
  - name: "JP Trojan"
    type: trojan
    server: 203.0.113.21
    port: 443
    password: "pw"
    sni: jp.example.com
proxy-groups:
  - name: AUTO
"#;
        let nodes = parse_subscription_text(yaml).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "HK 01");
        assert_eq!(nodes[1].name, "JP Trojan");
    }
}
