use std::collections::{HashMap, HashSet};
use std::io;

use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};

use crate::parser::{ClashProxyGroup, NodeProfile};

const MAX_PROVIDER_RULES: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClashRuleProvider {
    pub name: String,
    pub url: String,
    pub behavior: String,
    pub format: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashProxyProvider {
    pub name: String,
    pub provider_type: String,
    pub url: Option<String>,
    pub interval: Option<u32>,
    pub filter: Option<String>,
    pub exclude_filter: Option<String>,
    pub prefix: Option<String>,
    pub suffix: Option<String>,
    #[serde(skip)]
    pub inline_proxies: Vec<HashMap<String, String>>,
}

#[derive(Debug, Clone, Default)]
pub struct ClashProxyProviderReport {
    pub provider_names: Vec<String>,
    pub fetched_providers: usize,
    pub failed_providers: Vec<String>,
    pub imported_nodes: Vec<NodeProfile>,
    pub skipped_protocols: Vec<String>,
    pub provider_node_names: HashMap<String, Vec<String>>,
}

#[derive(Debug, Clone)]
enum FilterAtom {
    AnyChar,
    CharClass { negated: bool, ranges: Vec<(char, char)> },
    Literal(char),
    Whitespace,
    Digit,
    Word,
    Group(Vec<Vec<FilterItem>>),
}

#[derive(Debug, Clone)]
enum FilterItem {
    StartAnchor,
    EndAnchor,
    Atom(FilterAtom, FilterQuant),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterQuant {
    One,
    ZeroOrOne,
    ZeroOrMore,
    OneOrMore,
}

fn find_matching_paren(chars: &[char], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            i += 2;
            continue;
        }
        match chars[i] {
            '[' => {
                i += 1;
                while i < chars.len() {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        i += 2;
                        continue;
                    }
                    if chars[i] == ']' {
                        break;
                    }
                    i += 1;
                }
            }
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_filter_branches(chars: &[char]) -> Vec<Vec<FilterItem>> {
    let mut branches = Vec::new();
    let mut cur = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '|' => {
                branches.push(std::mem::take(&mut cur));
                i += 1;
                continue;
            }
            '^' => {
                cur.push(FilterItem::StartAnchor);
                i += 1;
                continue;
            }
            '$' => {
                cur.push(FilterItem::EndAnchor);
                i += 1;
                continue;
            }
            '(' => {
                if let Some(close) = find_matching_paren(chars, i) {
                    let mut inner_start = i + 1;
                    if chars.get(inner_start..inner_start + 2) == Some(&['?', ':']) {
                        inner_start += 2;
                    } else if chars.get(inner_start..inner_start + 4) == Some(&['?', 'i', ')']) {
                        // unreachable guard
                    }
                    let sub = parse_filter_branches(&chars[inner_start..close]);
                    i = close + 1;
                    let quant = match chars.get(i) {
                        Some('*') => { i += 1; FilterQuant::ZeroOrMore }
                        Some('+') => { i += 1; FilterQuant::OneOrMore }
                        Some('?') => { i += 1; FilterQuant::ZeroOrOne }
                        _ => FilterQuant::One,
                    };
                    cur.push(FilterItem::Atom(FilterAtom::Group(sub), quant));
                    continue;
                }
            }
            '[' => {
                let mut j = i + 1;
                let negated = chars.get(j) == Some(&'^');
                if negated {
                    j += 1;
                }
                let mut ranges = Vec::new();
                while j < chars.len() && chars[j] != ']' {
                    let c1 = if chars[j] == '\\' && j + 1 < chars.len() {
                        j += 1;
                        chars[j]
                    } else {
                        chars[j]
                    };
                    if chars.get(j + 1) == Some(&'-') && chars.get(j + 2).is_some_and(|&c| c != ']') {
                        let c2 = if chars[j + 2] == '\\' && j + 3 < chars.len() {
                            j += 1;
                            chars[j + 2]
                        } else {
                            chars[j + 2]
                        };
                        ranges.push((c1.min(c2), c1.max(c2)));
                        j += 3;
                    } else {
                        ranges.push((c1, c1));
                        j += 1;
                    }
                }
                if j < chars.len() && chars[j] == ']' {
                    i = j + 1;
                    let quant = match chars.get(i) {
                        Some('*') => { i += 1; FilterQuant::ZeroOrMore }
                        Some('+') => { i += 1; FilterQuant::OneOrMore }
                        Some('?') => { i += 1; FilterQuant::ZeroOrOne }
                        _ => FilterQuant::One,
                    };
                    cur.push(FilterItem::Atom(FilterAtom::CharClass { negated, ranges }, quant));
                    continue;
                }
            }
            _ => {}
        }

        let atom = if chars[i] == '\\' && i + 1 < chars.len() {
            let esc = chars[i + 1];
            i += 2;
            match esc {
                's' => FilterAtom::Whitespace,
                'd' => FilterAtom::Digit,
                'w' => FilterAtom::Word,
                other => FilterAtom::Literal(other),
            }
        } else if chars[i] == '.' {
            i += 1;
            FilterAtom::AnyChar
        } else {
            let ch = chars[i];
            i += 1;
            FilterAtom::Literal(ch)
        };
        let quant = match chars.get(i) {
            Some('*') => { i += 1; FilterQuant::ZeroOrMore }
            Some('+') => { i += 1; FilterQuant::OneOrMore }
            Some('?') => { i += 1; FilterQuant::ZeroOrOne }
            _ => FilterQuant::One,
        };
        cur.push(FilterItem::Atom(atom, quant));
    }
    branches.push(cur);
    branches
}

fn match_char_atom(atom: &FilterAtom, ch: char, case_insensitive: bool) -> bool {
    match atom {
        FilterAtom::AnyChar => true,
        FilterAtom::Whitespace => ch.is_whitespace(),
        FilterAtom::Digit => ch.is_ascii_digit(),
        FilterAtom::Word => ch.is_ascii_alphanumeric() || ch == '_',
        FilterAtom::Literal(expected) => {
            if case_insensitive {
                expected.to_lowercase().eq(ch.to_lowercase())
            } else {
                *expected == ch
            }
        }
        FilterAtom::CharClass { negated, ranges } => {
            let hit = ranges.iter().any(|&(lo, hi)| {
                if case_insensitive {
                    let lc = ch.to_ascii_lowercase();
                    lc >= lo.to_ascii_lowercase() && lc <= hi.to_ascii_lowercase()
                } else {
                    ch >= lo && ch <= hi
                }
            });
            if *negated { !hit } else { hit }
        }
        FilterAtom::Group(_) => false,
    }
}

fn match_seq<'a>(
    seq: &[FilterItem],
    text: &[char],
    pos: usize,
    ci: bool,
    steps: &mut usize,
) -> Vec<usize> {
    if *steps > 4096 {
        return Vec::new();
    }
    *steps += 1;
    let Some((first, rest)) = seq.split_first() else {
        return vec![pos];
    };
    match first {
        FilterItem::StartAnchor => {
            if pos == 0 {
                match_seq(rest, text, pos, ci, steps)
            } else {
                Vec::new()
            }
        }
        FilterItem::EndAnchor => {
            if pos == text.len() {
                match_seq(rest, text, pos, ci, steps)
            } else {
                Vec::new()
            }
        }
        FilterItem::Atom(atom, quant) => {
            let match_once = |p: usize, steps: &mut usize| -> Vec<usize> {
                match atom {
                    FilterAtom::Group(branches) => {
                        let mut outs = Vec::new();
                        for br in branches {
                            for end in match_seq(br, text, p, ci, steps) {
                                if !outs.contains(&end) {
                                    outs.push(end);
                                }
                            }
                        }
                        outs
                    }
                    _ => {
                        if p < text.len() && match_char_atom(atom, text[p], ci) {
                            vec![p + 1]
                        } else {
                            Vec::new()
                        }
                    }
                }
            };

            let mut results = Vec::new();
            let mut push_rest = |next_pos: usize, steps: &mut usize| {
                for final_pos in match_seq(rest, text, next_pos, ci, steps) {
                    if !results.contains(&final_pos) {
                        results.push(final_pos);
                    }
                }
            };

            match quant {
                FilterQuant::One => {
                    for p1 in match_once(pos, steps) {
                        push_rest(p1, steps);
                    }
                }
                FilterQuant::ZeroOrOne => {
                    for p1 in match_once(pos, steps) {
                        push_rest(p1, steps);
                    }
                    push_rest(pos, steps);
                }
                FilterQuant::ZeroOrMore | FilterQuant::OneOrMore => {
                    let mut frontier = Vec::new();
                    let mut seen = HashSet::new();
                    if *quant == FilterQuant::ZeroOrMore {
                        frontier.push(pos);
                        seen.insert(pos);
                    }
                    let mut stack = match_once(pos, steps);
                    while let Some(p) = stack.pop() {
                        if seen.insert(p) {
                            frontier.push(p);
                            if p > pos || matches!(atom, FilterAtom::Group(_)) {
                                for np in match_once(p, steps) {
                                    if !seen.contains(&np) && *steps <= 4096 {
                                        stack.push(np);
                                    }
                                }
                            }
                        }
                    }
                    frontier.sort_unstable_by(|a, b| b.cmp(a));
                    for p in frontier {
                        push_rest(p, steps);
                    }
                }
            }
            results
        }
    }
}

fn eval_positive_filter(pattern: &str, text_chars: &[char], ci: bool) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || trimmed == ".*" || trimmed == "^.*$" {
        return true;
    }
    let pat_chars: Vec<char> = trimmed.chars().collect();
    let branches = parse_filter_branches(&pat_chars);
    for br in branches {
        let mut steps = 0usize;
        let anchored_start = matches!(br.first(), Some(FilterItem::StartAnchor));
        let start_range = if anchored_start { 0..=0 } else { 0..=text_chars.len() };
        for start in start_range {
            if !match_seq(&br, text_chars, start, ci, &mut steps).is_empty() {
                return true;
            }
        }
    }
    false
}

/// Evaluates Clash / Mihomo `filter` and `exclude-filter` regex expressions cleanly
/// without adding external regex dependencies.
pub fn clash_filter_matches(pattern: &str, text: &str) -> bool {
    let mut pat = pattern.trim();
    if pat.is_empty() {
        return true;
    }
    let mut case_insensitive = true;
    if let Some(rest) = pat.strip_prefix("(?i)") {
        case_insensitive = true;
        pat = rest;
    } else if let Some(rest) = pat.strip_prefix("(?-i)") {
        case_insensitive = false;
        pat = rest;
    }
    let text_chars: Vec<char> = text.chars().collect();
    let pat_chars: Vec<char> = pat.chars().collect();
    let mut positive = String::with_capacity(pat.len());
    let mut i = 0usize;
    while i < pat_chars.len() {
        if pat_chars.get(i..i + 3) == Some(&['(', '?', '!']) {
            if let Some(close) = find_matching_paren(&pat_chars, i) {
                let mut neg_inner: String = pat_chars[i + 3..close].iter().collect();
                if let Some(stripped) = neg_inner.strip_prefix(".*") {
                    neg_inner = stripped.to_owned();
                }
                if !neg_inner.is_empty() && eval_positive_filter(&neg_inner, &text_chars, case_insensitive) {
                    return false;
                }
                i = close + 1;
                continue;
            }
        }
        positive.push(pat_chars[i]);
        i += 1;
    }
    eval_positive_filter(&positive, &text_chars, case_insensitive)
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

fn extract_top_level_yaml_section(text: &str, key: &str) -> Option<String> {
    let cleaned = text.trim_start_matches('\u{feff}');
    let mut lines = Vec::new();
    let mut capturing = false;
    let prefix_plain = format!("{key}:");
    let prefix_dq = format!("\"{key}\":");
    let prefix_sq = format!("'{key}':");
    for raw in cleaned.lines() {
        let trimmed = raw.trim();
        let is_zero_indent = !raw.starts_with(' ') && !raw.starts_with('\t');
        if is_zero_indent && !trimmed.is_empty() && !trimmed.starts_with('#') {
            if trimmed.starts_with(&prefix_plain)
                || trimmed.starts_with(&prefix_dq)
                || trimmed.starts_with(&prefix_sq)
            {
                capturing = true;
                lines.push(raw.to_owned());
                continue;
            }
            if capturing {
                if trimmed == "-" || trimmed.starts_with("- ") {
                    lines.push(raw.to_owned());
                    continue;
                }
                break;
            }
        } else if capturing {
            if raw.starts_with('\t') {
                let tab_count = raw.bytes().take_while(|&b| b == b'\t').count();
                lines.push(format!("{}{}", "  ".repeat(tab_count), &raw[tab_count..]));
            } else {
                lines.push(raw.to_owned());
            }
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

fn parse_yaml_section_root(text: &str, key: &str) -> Option<Mapping> {
    if let Some(root) = parse_yaml_root(text) {
        if mapping_get(&root, key).is_some() {
            return Some(root);
        }
    }
    let section = extract_top_level_yaml_section(text, key)?;
    parse_yaml_root(&section)
}

/// Parses a single YAML/JSON flow-style proxy object (`{ ... }`) into a flattened map.
pub fn parse_single_yaml_proxy_map(flow_item: &str) -> Option<HashMap<String, String>> {
    let val: Value = serde_yaml_ng::from_str(flow_item).ok()?;
    let map = val.as_mapping()?;
    Some(flatten_proxy_mapping(map))
}

/// Extracts `proxies:` entries using standard `serde_yaml_ng` (supporting YAML anchors/merges,
/// and falling back to an isolated `proxies:` slice when another section has non-strict YAML).
pub fn extract_yaml_proxy_maps(text: &str) -> Option<Vec<HashMap<String, String>>> {
    let root = parse_yaml_section_root(text, "proxies")?;
    let proxies = mapping_get(&root, "proxies")?.as_sequence()?;
    let mut out = Vec::with_capacity(proxies.len());
    for item in proxies {
        if let Some(map) = item.as_mapping() {
            out.push(flatten_proxy_mapping(map));
        }
    }
    Some(out)
}

fn scalar_list(val: Option<&Value>) -> Vec<String> {
    val.and_then(Value::as_sequence)
        .map(|seq| {
            seq.iter()
                .filter_map(value_to_scalar)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn value_is_true(val: Option<&Value>) -> bool {
    val.is_some_and(|v| match v {
        Value::Bool(b) => *b,
        Value::String(s) => s.trim().eq_ignore_ascii_case("true"),
        _ => false,
    })
}

/// Extracts `proxy-groups:` entries using standard `serde_yaml_ng` (supporting YAML anchors/merges).
pub fn extract_yaml_proxy_groups(text: &str) -> Option<Vec<ClashProxyGroup>> {
    let root = parse_yaml_section_root(text, "proxy-groups")?;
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
        let proxies = scalar_list(mapping_get(map, "proxies"));
        let use_providers = scalar_list(mapping_get(map, "use"));
        let filter = mapping_get(map, "filter")
            .and_then(value_to_scalar)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let exclude_filter = mapping_get(map, "exclude-filter")
            .and_then(value_to_scalar)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let include_all = value_is_true(mapping_get(map, "include-all"));
        let include_all_proxies = value_is_true(mapping_get(map, "include-all-proxies"));
        let include_all_providers = value_is_true(mapping_get(map, "include-all-providers"));
        let tolerance = mapping_get(map, "tolerance")
            .and_then(value_to_scalar)
            .and_then(|s| s.parse::<u32>().ok());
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
                use_providers,
                filter,
                exclude_filter,
                include_all,
                include_all_proxies,
                include_all_providers,
                tolerance,
            });
        }
    }
    Some(out)
}

/// Extracts Clash `proxy-providers:` definitions from YAML.
pub fn extract_proxy_providers(text: &str) -> Vec<ClashProxyProvider> {
    let Some(root) = parse_yaml_section_root(text, "proxy-providers") else {
        return Vec::new();
    };
    let Some(providers) = mapping_get(&root, "proxy-providers").and_then(Value::as_mapping) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (k, v) in providers {
        let Some(name) = value_to_scalar(k) else {
            continue;
        };
        let trimmed_name = name.trim().to_owned();
        if trimmed_name.is_empty() {
            continue;
        }
        let Some(map) = v.as_mapping() else {
            continue;
        };
        let inline_proxies: Vec<HashMap<String, String>> = mapping_get(map, "payload")
            .and_then(Value::as_sequence)
            .map(|seq| {
                seq.iter()
                    .filter_map(Value::as_mapping)
                    .map(flatten_proxy_mapping)
                    .collect()
            })
            .unwrap_or_default();
        let raw_url = mapping_get(map, "url")
            .and_then(value_to_scalar)
            .map(|s| s.trim().to_owned())
            .filter(|u| u.starts_with("https://") || u.starts_with("http://"));
        let provider_type = mapping_get(map, "type")
            .and_then(value_to_scalar)
            .unwrap_or_else(|| if !inline_proxies.is_empty() { "inline".to_owned() } else { "http".to_owned() })
            .to_ascii_lowercase();
        if raw_url.is_none() && inline_proxies.is_empty() {
            continue;
        }
        let interval = mapping_get(map, "interval")
            .and_then(value_to_scalar)
            .and_then(|s| s.parse::<u32>().ok());
        let filter = mapping_get(map, "filter")
            .and_then(value_to_scalar)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let exclude_filter = mapping_get(map, "exclude-filter")
            .and_then(value_to_scalar)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let override_map = mapping_get(map, "override").and_then(Value::as_mapping);
        let prefix = override_map
            .and_then(|om| mapping_get(om, "additional-prefix"))
            .and_then(value_to_scalar);
        let suffix = override_map
            .and_then(|om| mapping_get(om, "additional-suffix"))
            .and_then(value_to_scalar);
        out.push(ClashProxyProvider {
            name: trimmed_name,
            provider_type,
            url: raw_url,
            interval,
            filter,
            exclude_filter,
            prefix,
            suffix,
            inline_proxies,
        });
    }
    out
}

/// Expands Clash `proxy-providers:` using the supplied fetcher closure.
pub fn expand_clash_proxy_providers_with<F>(
    text: &str,
    mut fetch: F,
) -> ClashProxyProviderReport
where
    F: FnMut(&str) -> io::Result<String>,
{
    let providers = extract_proxy_providers(text);
    let mut report = ClashProxyProviderReport::default();
    let mut seen_ids = HashSet::new();

    for provider in providers {
        report.provider_names.push(provider.name.clone());
        let (mut parsed_nodes, skipped) = if !provider.inline_proxies.is_empty() {
            report.fetched_providers += 1;
            crate::parser::parse_clash_proxy_maps_with_report(&provider.inline_proxies)
        } else if let Some(url) = provider.url.as_deref() {
            match fetch(url) {
                Ok(body) => match crate::parser::parse_subscription_with_report(&body) {
                    Ok(res) => {
                        report.fetched_providers += 1;
                        res
                    }
                    Err(_) => {
                        report.failed_providers.push(provider.name.clone());
                        continue;
                    }
                },
                Err(_) => {
                    report.failed_providers.push(provider.name.clone());
                    continue;
                }
            }
        } else {
            report.failed_providers.push(provider.name.clone());
            continue;
        };

        for proto in skipped {
            if !report.skipped_protocols.iter().any(|x| x == &proto) {
                report.skipped_protocols.push(proto);
            }
        }

        if let Some(pat) = provider.filter.as_deref() {
            parsed_nodes.retain(|n| clash_filter_matches(pat, &n.name));
        }
        if let Some(ex) = provider.exclude_filter.as_deref() {
            parsed_nodes.retain(|n| !clash_filter_matches(ex, &n.name));
        }

        let key = provider.name.to_ascii_lowercase();
        let entry = report.provider_node_names.entry(key).or_default();
        for mut node in parsed_nodes {
            if let Some(prefix) = provider.prefix.as_deref() {
                node.name = format!("{prefix}{}", node.name);
            }
            if let Some(suffix) = provider.suffix.as_deref() {
                node.name = format!("{}{suffix}", node.name);
            }
            entry.push(node.name.clone());
            if seen_ids.insert(node.id.clone()) {
                report.imported_nodes.push(node);
            }
        }
    }

    report
}

/// Fetches and expands remote Clash `proxy-providers:` over HTTP(S).
pub fn expand_clash_proxy_providers(text: &str, proxy: Option<&str>) -> ClashProxyProviderReport {
    expand_clash_proxy_providers_with(text, |url| fetch_rule_provider_url(url, proxy))
}

/// Extracts Clash `rule-providers:` definitions from YAML.
pub fn extract_rule_providers(text: &str) -> Vec<ClashRuleProvider> {
    let Some(root) = parse_yaml_section_root(text, "rule-providers") else {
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
        if format == "mrs" {
            continue;
        }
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
