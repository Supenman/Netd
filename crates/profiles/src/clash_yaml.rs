use std::collections::HashMap;
use std::io;

use serde_yaml_ng::{Mapping, Value};

use crate::parser::ClashProxyGroup;

const MAX_PROVIDER_RULES: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClashRuleProvider {
    pub name: String,
    pub url: String,
    pub behavior: String,
    pub format: String,
}

/// Parses a Clash YAML document with full YAML 1.2 + anchor/alias/merge (`&`/`*`/`<<:`) support.
pub fn parse_yaml_root(text: &str) -> Option<Mapping> {
    let cleaned = text.trim_start_matches('\u{feff}');
    let mut doc: Value = serde_yaml_ng::from_str(cleaned).ok()?;
    let _ = doc.apply_merge();
    match doc {
        Value::Mapping(map) => Some(map),
        _ => None,
    }
}

fn value_to_scalar(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn mapping_get<'a>(map: &'a Mapping, key: &str) -> Option<&'a Value> {
    map.get(Value::String(key.to_owned()))
}

/// Flattens a Clash proxy YAML mapping (including nested `ws-opts`, `grpc-opts`, `reality-opts`,
/// `h2-opts`, `alpn`, etc.) into the normalized key/value map consumed by `parser::map_to_node`.
pub fn flatten_proxy_mapping(map: &Mapping) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (k, v) in map {
        let Some(key_raw) = value_to_scalar(k) else {
            continue;
        };
        let key = key_raw.trim().to_ascii_lowercase();
        match v {
            Value::Mapping(sub) if key == "plugin-opts" => {
                let mut pairs: Vec<String> = Vec::new();
                for (sk, sv) in sub {
                    let Some(skey_raw) = value_to_scalar(sk) else {
                        continue;
                    };
                    let skey = skey_raw.trim();
                    if skey.is_empty() {
                        continue;
                    }
                    match sv {
                        Value::Bool(true) => pairs.push(skey.to_owned()),
                        Value::Bool(false) => {}
                        _ => {
                            if let Some(sv_s) = value_to_scalar(sv) {
                                pairs.push(format!("{skey}={sv_s}"));
                            }
                        }
                    }
                }
                pairs.sort();
                if !pairs.is_empty() {
                    out.insert(key, pairs.join(";"));
                }
            }
            Value::Mapping(sub) => {
                // Flatten nested transport/TLS option blocks (`ws-opts`, `grpc-opts`, `reality-opts`, etc.)
                for (sk, sv) in sub {
                    let Some(skey_raw) = value_to_scalar(sk) else {
                        continue;
                    };
                    let skey = skey_raw.trim().to_ascii_lowercase();
                    match sv {
                        Value::Mapping(headers) if skey == "headers" => {
                            for (hk, hv) in headers {
                                if let (Some(hk_s), Some(hv_s)) =
                                    (value_to_scalar(hk), value_to_scalar(hv))
                                {
                                    let hkl = hk_s.trim().to_ascii_lowercase();
                                    out.entry(hkl).or_insert(hv_s);
                                }
                            }
                        }
                        Value::Sequence(seq) => {
                            let items: Vec<String> = seq.iter().filter_map(value_to_scalar).collect();
                            if !items.is_empty() {
                                let joined = items.join(",");
                                out.entry(skey.clone()).or_insert_with(|| joined.clone());
                                out.insert(format!("{key}.{skey}"), joined);
                            }
                        }
                        _ => {
                            if let Some(sv_s) = value_to_scalar(sv) {
                                // Preserve specific dotted key and common flat alias
                                out.entry(skey.clone()).or_insert_with(|| sv_s.clone());
                                out.insert(format!("{key}.{skey}"), sv_s);
                            }
                        }
                    }
                }
            }
            Value::Sequence(seq) => {
                let items: Vec<String> = seq.iter().filter_map(value_to_scalar).collect();
                if !items.is_empty() {
                    out.insert(key, items.join(","));
                }
            }
            _ => {
                if let Some(s) = value_to_scalar(v) {
                    out.insert(key, s);
                }
            }
        }
    }
    out
}

/// Extracts `proxies:` entries using standard `serde_yaml_ng` (supporting YAML anchors/merges).
pub fn extract_yaml_proxy_maps(text: &str) -> Option<Vec<HashMap<String, String>>> {
    let root = parse_yaml_root(text)?;
    let proxies = mapping_get(&root, "proxies")?.as_sequence()?;
    let mut out = Vec::with_capacity(proxies.len());
    for item in proxies {
        if let Some(map) = item.as_mapping() {
            out.push(flatten_proxy_mapping(map));
        }
    }
    Some(out)
}

/// Extracts `proxy-groups:` entries using standard `serde_yaml_ng` (supporting YAML anchors/merges).
pub fn extract_yaml_proxy_groups(text: &str) -> Option<Vec<ClashProxyGroup>> {
    let root = parse_yaml_root(text)?;
    let groups = mapping_get(&root, "proxy-groups")?.as_sequence()?;
    let mut out = Vec::with_capacity(groups.len());
    for item in groups {
        let Some(map) = item.as_mapping() else {
            continue;
        };
        let Some(name) = mapping_get(map, "name").and_then(value_to_scalar) else {
            continue;
        };
        let group_type = mapping_get(map, "type")
            .and_then(value_to_scalar)
            .unwrap_or_else(|| "select".to_owned())
            .to_ascii_lowercase();
        let proxies = mapping_get(map, "proxies")
            .and_then(Value::as_sequence)
            .map(|seq| {
                seq.iter()
                    .filter_map(value_to_scalar)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if !name.trim().is_empty() {
            let url = mapping_get(map, "url").and_then(value_to_scalar);
            let interval = mapping_get(map, "interval")
                .and_then(value_to_scalar)
                .and_then(|s| s.parse::<u32>().ok());
            out.push(ClashProxyGroup {
                name: name.trim().to_owned(),
                group_type,
                proxies,
                url,
                interval,
            });
        }
    }
    Some(out)
}

/// Extracts Clash `rule-providers:` definitions from YAML.
pub fn extract_rule_providers(text: &str) -> Vec<ClashRuleProvider> {
    let Some(root) = parse_yaml_root(text) else {
        return Vec::new();
    };
    let Some(providers) = mapping_get(&root, "rule-providers").and_then(Value::as_mapping) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (k, v) in providers {
        let Some(name) = value_to_scalar(k) else {
            continue;
        };
        let Some(map) = v.as_mapping() else {
            continue;
        };
        let Some(url) = mapping_get(map, "url").and_then(value_to_scalar) else {
            continue;
        };
        let url = url.trim().to_owned();
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            continue;
        }
        let behavior = mapping_get(map, "behavior")
            .and_then(value_to_scalar)
            .unwrap_or_else(|| "classical".to_owned())
            .to_ascii_lowercase();
        let format = mapping_get(map, "format")
            .and_then(value_to_scalar)
            .unwrap_or_else(|| "yaml".to_owned())
            .to_ascii_lowercase();
        out.push(ClashRuleProvider {
            name: name.trim().to_owned(),
            url,
            behavior,
            format,
        });
    }
    out
}

fn parse_provider_payload_entries(body: &str, format: &str) -> Vec<String> {
    let cleaned = body.trim_start_matches('\u{feff}');
    if format != "text" {
        if let Ok(Value::Mapping(map)) = serde_yaml_ng::from_str::<Value>(cleaned) {
            if let Some(seq) = mapping_get(&map, "payload").and_then(Value::as_sequence) {
                return seq
                    .iter()
                    .filter_map(value_to_scalar)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty() && !s.starts_with('#'))
                    .take(MAX_PROVIDER_RULES)
                    .collect();
            }
        }
    }
    cleaned
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("payload:"))
        .map(|l| l.strip_prefix('-').unwrap_or(l).trim().trim_matches(|c| c == '\'' || c == '"').to_owned())
        .filter(|s| !s.is_empty())
        .take(MAX_PROVIDER_RULES)
        .collect()
}

fn convert_provider_entry(entry: &str, behavior: &str, target: &str) -> Option<String> {
    let e = entry.trim();
    if e.is_empty() {
        return None;
    }
    match behavior {
        "domain" => {
            if let Some(dom) = e.strip_prefix("+.").or_else(|| e.strip_prefix('.')) {
                let dom = dom.trim();
                if !dom.is_empty() {
                    return Some(format!("DOMAIN-SUFFIX,{dom},{target}"));
                }
            }
            Some(format!("DOMAIN,{e},{target}"))
        }
        "ipcidr" => {
            let kind = if e.contains(':') { "IP-CIDR6" } else { "IP-CIDR" };
            Some(format!("{kind},{e},{target}"))
        }
        _ => {
            // classical: entries look like `DOMAIN-SUFFIX,openai.com` or `IP-CIDR,1.2.3.0/24,no-resolve`
            let mut parts: Vec<&str> = e.split(',').map(str::trim).collect();
            if parts.len() < 2 {
                return None;
            }
            let rtype = parts[0].to_ascii_uppercase();
            let val = parts[1];
            if val.is_empty() {
                return None;
            }
            let has_no_resolve = parts.drain(2..).any(|p| p.eq_ignore_ascii_case("no-resolve"));
            if has_no_resolve {
                Some(format!("{rtype},{val},{target},no-resolve"))
            } else {
                Some(format!("{rtype},{val},{target}"))
            }
        }
    }
}

/// Expands `RULE-SET,<provider>,<target>` entries in Clash YAML using the supplied fetcher.
/// Returns `(expanded_yaml, expanded_rule_count)`.
pub fn expand_clash_rule_providers_with<F>(text: &str, mut fetch: F) -> (String, usize)
where
    F: FnMut(&str) -> io::Result<String>,
{
    let (body, count, _) = expand_rule_providers(text, &mut fetch);
    (body, count)
}

fn expand_rule_providers<F>(text: &str, mut fetch: F) -> (String, usize, bool)
where
    F: FnMut(&str) -> io::Result<String>,
{
    let providers = extract_rule_providers(text);
    let provider_map: HashMap<String, ClashRuleProvider> = providers
        .into_iter()
        .map(|p| (p.name.to_ascii_lowercase(), p))
        .collect();

    let mut cache: HashMap<String, Vec<String>> = HashMap::new();
    let mut expanded_count = 0usize;
    let mut complete = true;
    let mut out_lines = Vec::new();
    let mut in_rules = false;

    for raw_line in text.trim_start_matches('\u{feff}').lines() {
        let trimmed = raw_line.trim();
        let indent = raw_line.len() - raw_line.trim_start().len();
        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('#') && !(in_rules && trimmed.starts_with("- ")) {
            in_rules = trimmed.starts_with("rules:");
            out_lines.push(raw_line.to_owned());
            continue;
        }
        if in_rules {
            if let Some(rest) = trimmed.strip_prefix('-') {
                let entry = rest.trim().trim_matches(|c| c == '\'' || c == '"');
                let parts: Vec<&str> = entry.split(',').map(str::trim).collect();
                if parts.len() >= 3 && parts[0].eq_ignore_ascii_case("RULE-SET") {
                    let pname = parts[1].to_ascii_lowercase();
                    let target = parts[2];
                    if let Some(provider) = provider_map.get(&pname) {
                        let entries = cache.entry(pname.clone()).or_insert_with(|| {
                            fetch(&provider.url)
                                .map(|body| parse_provider_payload_entries(&body, &provider.format))
                                .unwrap_or_default()
                        });
                        if !entries.is_empty() {
                            let prefix = &raw_line[..indent];
                            let before = expanded_count;
                            for e in entries.iter() {
                                if let Some(rule) = convert_provider_entry(e, &provider.behavior, target) {
                                    out_lines.push(format!("{prefix}- {rule}"));
                                    expanded_count += 1;
                                }
                            }
                            if expanded_count > before {
                                continue;
                            }
                        }
                    }
                    complete = false;
                }
            }
        }
        out_lines.push(raw_line.to_owned());
    }

    if expanded_count == 0 {
        return (text.to_owned(), 0, complete);
    }
    (out_lines.join("\n"), expanded_count, complete)
}

fn fetch_rule_provider_url(url: &str, proxy: Option<&str>) -> io::Result<String> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "rule-provider URL must start with https:// or http://",
        ));
    }
    let opts = crate::http::HttpRequestOptions {
        proxy,
        direct: false,
        https_only: false,
        connect_timeout_ms: 8_000,
        timeout_ms: 12_000,
        max_bytes: Some(16 * 1024 * 1024),
        user_agent: "ClashMeta/1.18",
        headers: &[],
    };
    crate::http::http_get_text(trimmed, &opts)
}

/// Expand providers for a stored subscription only when all referenced providers returned rules.
pub fn expand_clash_rule_providers_for_refresh(text: &str, proxy: Option<&str>) -> Option<String> {
    let (expanded, _, complete) =
        expand_rule_providers(text, |url| fetch_rule_provider_url(url, proxy));
    complete.then_some(expanded)
}

/// Fetches and expands remote Clash `rule-providers` over HTTP(S).
pub fn expand_clash_rule_providers(text: &str, proxy: Option<&str>) -> (String, usize) {
    expand_clash_rule_providers_with(text, |url| fetch_rule_provider_url(url, proxy))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clash_yaml_anchors_and_merge_keys() {
        let yaml = r#"
x-common-tls: &tls_base
  tls: true
  skip-cert-verify: false
  network: ws
  ws-opts:
    path: /ray
    headers:
      Host: cdn.example.com

proxies:
  - name: Anchor-VLESS
    type: vless
    server: 203.0.113.42
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    <<: *tls_base

proxy-groups:
  - name: AI
    type: select
    proxies:
      - Anchor-VLESS
"#;
        let maps = extract_yaml_proxy_maps(yaml).unwrap();
        assert_eq!(maps.len(), 1);
        assert_eq!(maps[0].get("name").map(String::as_str), Some("Anchor-VLESS"));
        assert_eq!(maps[0].get("network").map(String::as_str), Some("ws"));
        assert_eq!(maps[0].get("path").map(String::as_str), Some("/ray"));
        assert_eq!(maps[0].get("host").map(String::as_str), Some("cdn.example.com"));

        let groups = extract_yaml_proxy_groups(yaml).unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name, "AI");
        assert_eq!(groups[0].proxies, vec!["Anchor-VLESS"]);
    }

    #[test]
    fn rule_provider_failure_marks_partial_expansion_incomplete() {
        let yaml = r#"
rule-providers:
  online:
    type: http
    behavior: domain
    url: https://example.test/online.yaml
  offline:
    type: http
    behavior: domain
    url: https://example.test/offline.yaml
rules:
  - RULE-SET,online,Proxy
  - RULE-SET,offline,Proxy
"#;
        let (body, count, complete) = expand_rule_providers(yaml, |url| {
            if url.ends_with("online.yaml") {
                Ok("payload:\n  - example.test\n".to_owned())
            } else {
                Err(io::Error::other("offline"))
            }
        });
        assert_eq!(count, 1);
        assert!(body.contains("RULE-SET,offline,Proxy"));
        assert!(!complete);
    }

    #[test]
    fn expands_domain_ipcidr_and_classical_rule_providers() {
        let yaml = r#"
rule-providers:
  ai-domains:
    type: http
    behavior: domain
    format: yaml
    url: https://rules.example.com/ai.yaml
  cn-ips:
    type: http
    behavior: ipcidr
    format: text
    url: https://rules.example.com/cn.txt
  dev-classic:
    type: http
    behavior: classical
    url: https://rules.example.com/dev.yaml

proxy-groups:
  - {name: AI, type: select, proxies: [US-01]}
  - {name: Dev, type: select, proxies: [US-01]}

rules:
  - RULE-SET,ai-domains,AI
  - RULE-SET,cn-ips,DIRECT
  - RULE-SET,dev-classic,Dev
"#;
        let (expanded, count) = expand_clash_rule_providers_with(yaml, |url| match url {
            "https://rules.example.com/ai.yaml" => Ok("payload:\n  - '+.openai.com'\n  - 'claude.ai'\n".to_owned()),
            "https://rules.example.com/cn.txt" => Ok("198.51.100.0/24\n2001:db8::/32\n".to_owned()),
            "https://rules.example.com/dev.yaml" => Ok("payload:\n  - DOMAIN-SUFFIX,github.com\n  - IP-CIDR,140.82.112.0/20,no-resolve\n".to_owned()),
            _ => Err(io::Error::other("unexpected url")),
        });
        assert_eq!(count, 6);
        assert!(expanded.contains("- DOMAIN-SUFFIX,openai.com,AI"));
        assert!(expanded.contains("- DOMAIN,claude.ai,AI"));
        assert!(expanded.contains("- IP-CIDR,198.51.100.0/24,DIRECT"));
        assert!(expanded.contains("- IP-CIDR6,2001:db8::/32,DIRECT"));
        assert!(expanded.contains("- DOMAIN-SUFFIX,github.com,Dev"));
        assert!(expanded.contains("- IP-CIDR,140.82.112.0/20,Dev,no-resolve"));
    }

    #[test]
    fn flattens_plugin_opts_mapping_and_nested_sequences() {
        let yaml = r#"
proxies:
  - name: ss-obfs
    type: ss
    server: 203.0.113.10
    port: 443
    cipher: aes-256-gcm
    password: secret
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      tls: true
      mux: false
      host: cdn.example.com
    h2-opts:
      host:
        - h2a.example.com
        - h2b.example.com
      path: /h2
"#;
        let maps = extract_yaml_proxy_maps(yaml).unwrap();
        assert_eq!(maps.len(), 1);
        let m = &maps[0];
        assert_eq!(
            m.get("plugin-opts").map(String::as_str),
            Some("host=cdn.example.com;mode=websocket;tls")
        );
        assert_eq!(
            m.get("h2-opts.host").map(String::as_str),
            Some("h2a.example.com,h2b.example.com")
        );
    }
}
