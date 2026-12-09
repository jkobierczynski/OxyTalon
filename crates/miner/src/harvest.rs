//! Names an application uses, taken from one recorded exchange: the
//! candidates the miner tries first on the same host.
//!
//! Only names are taken, never values, so nothing secret ends up in a
//! word list. From the request: query and form names, JSON keys, header
//! and cookie names. From the response: `Set-Cookie` names, JSON keys,
//! the names of HTML form fields, query names in links and scripts, and
//! `X-` response header names (many have a request twin).

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Names taken from one exchange, at most.
pub const MAX_PER_EXCHANGE: usize = 500;
/// Body bytes searched for names.
const SCAN_BODY: usize = 512 << 10;
/// Longest name kept.
const MAX_NAME: usize = 64;
/// JSON keys visited in one body, at most.
const MAX_JSON_KEYS: usize = 2_000;

/// What a harvested name is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WordKind {
    /// Query, form and JSON names.
    Param,
    Header,
    Cookie,
}

impl WordKind {
    pub const ALL: [WordKind; 3] = [WordKind::Param, WordKind::Header, WordKind::Cookie];

    pub fn as_str(self) -> &'static str {
        match self {
            WordKind::Param => "param",
            WordKind::Header => "header",
            WordKind::Cookie => "cookie",
        }
    }

    pub fn parse(s: &str) -> Option<WordKind> {
        WordKind::ALL
            .into_iter()
            .find(|k| k.as_str().eq_ignore_ascii_case(s.trim()))
    }
}

/// One recorded exchange, bodies decoded.
#[derive(Debug, Clone, Copy)]
pub struct Exchange<'a> {
    pub request_head: &'a [u8],
    pub request_body: &'a [u8],
    pub response_head: &'a [u8],
    pub response_body: &'a [u8],
}

/// Request headers every client sends: not worth trying as hidden ones.
const COMMON_HEADERS: &[&str] = &[
    "host",
    "user-agent",
    "accept",
    "accept-language",
    "accept-encoding",
    "connection",
    "content-type",
    "content-length",
    "cookie",
    "referer",
    "origin",
    "upgrade-insecure-requests",
    "cache-control",
    "pragma",
    "te",
    "priority",
    "dnt",
    "if-none-match",
    "if-modified-since",
    "transfer-encoding",
    "keep-alive",
    "upgrade",
    "authorization",
];

static QUERY_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:[?&]|&amp;|&#38;)([A-Za-z_][A-Za-z0-9_.\[\]-]{0,63})=").expect("regex")
});
static FIELD_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)<(?:input|select|textarea|button)\b[^>]*?\bname\s*=\s*["']?([^"'\s>]{1,64})"#)
        .expect("regex")
});
static JSON_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""([A-Za-z_][A-Za-z0-9_-]{0,63})"\s*:"#).expect("regex"));

/// Whether `n` is worth keeping as a name.
fn plausible(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= MAX_NAME
        && !n.bytes().all(|b| b.is_ascii_digit())
        && n.bytes().all(|b| b.is_ascii_graphic())
        && !n.contains([
            '=', '&', ';', ',', '"', '\'', '<', '>', '{', '}', '(', ')', '\\',
        ])
}

fn header_lines(head: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
    let first = lines.next().unwrap_or("");
    // An HTTP/2 rendered head has no start line: its first line is a header.
    let first_is_header = first.starts_with(':');
    std::iter::once(first)
        .filter(|_| first_is_header)
        .chain(lines)
        .filter(|l| !l.starts_with(':'))
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .filter(|(n, _)| !n.is_empty())
        .collect()
}

fn target(head: &[u8]) -> String {
    let text = String::from_utf8_lossy(head);
    let first = text.split('\n').next().unwrap_or("").trim_end_matches('\r');
    if first.starts_with(':') {
        text.split('\n')
            .map(|l| l.trim_end_matches('\r'))
            .find_map(|l| l.strip_prefix(":path:"))
            .unwrap_or("")
            .trim()
            .to_string()
    } else {
        first.split(' ').nth(1).unwrap_or("").to_string()
    }
}

fn media_type(headers: &[(String, String)]) -> String {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_default()
}

fn decode_name(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 3 <= b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn pair_names(s: &str, out: &mut BTreeSet<(WordKind, String)>, kind: WordKind) {
    for p in s.split(['&', ';']) {
        let n = decode_name(p.split('=').next().unwrap_or("").trim());
        if plausible(&n) {
            out.insert((kind, n));
        }
    }
}

fn json_keys(v: &Value, out: &mut BTreeSet<(WordKind, String)>, seen: &mut usize) {
    match v {
        Value::Object(o) => {
            for (k, child) in o {
                *seen += 1;
                if *seen > MAX_JSON_KEYS {
                    return;
                }
                if plausible(k) {
                    out.insert((WordKind::Param, k.clone()));
                }
                json_keys(child, out, seen);
            }
        }
        Value::Array(a) => {
            for child in a {
                if *seen > MAX_JSON_KEYS {
                    return;
                }
                json_keys(child, out, seen);
            }
        }
        _ => {}
    }
}

fn is_json(mt: &str) -> bool {
    mt == "application/json" || mt.ends_with("+json")
}

/// The names in `ex`, each with what it is for, at most
/// [`MAX_PER_EXCHANGE`], sorted.
pub fn harvest(ex: &Exchange<'_>) -> Vec<(WordKind, String)> {
    let mut out = BTreeSet::new();
    // The request.
    let req_headers = header_lines(ex.request_head);
    let t = target(ex.request_head);
    if let Some((_, q)) = t.split_once('?') {
        pair_names(q.split('#').next().unwrap_or(q), &mut out, WordKind::Param);
    }
    for (n, v) in &req_headers {
        let lower = n.to_ascii_lowercase();
        if lower == "cookie" {
            pair_names(v, &mut out, WordKind::Cookie);
        } else if !COMMON_HEADERS.contains(&lower.as_str())
            && !lower.starts_with("sec-")
            && plausible(n)
        {
            out.insert((WordKind::Header, n.clone()));
        }
    }
    let req_body = &ex.request_body[..ex.request_body.len().min(SCAN_BODY)];
    let req_mt = media_type(&req_headers);
    if req_mt == "application/x-www-form-urlencoded" {
        pair_names(
            &String::from_utf8_lossy(req_body),
            &mut out,
            WordKind::Param,
        );
    } else if is_json(&req_mt)
        && let Ok(v) = serde_json::from_slice::<Value>(req_body)
    {
        json_keys(&v, &mut out, &mut 0);
    }
    // The response.
    let resp_headers = header_lines(ex.response_head);
    for (n, v) in &resp_headers {
        let lower = n.to_ascii_lowercase();
        if lower == "set-cookie" {
            let name = v
                .split(';')
                .next()
                .unwrap_or("")
                .split('=')
                .next()
                .unwrap_or("");
            let name = name.trim();
            if plausible(name) {
                out.insert((WordKind::Cookie, name.to_string()));
            }
        } else if lower.starts_with("x-") && plausible(n) {
            out.insert((WordKind::Header, n.clone()));
        }
    }
    let resp_body = &ex.response_body[..ex.response_body.len().min(SCAN_BODY)];
    let resp_mt = media_type(&resp_headers);
    if is_json(&resp_mt) {
        if let Ok(v) = serde_json::from_slice::<Value>(resp_body) {
            json_keys(&v, &mut out, &mut 0);
        }
    } else if resp_mt.contains("html")
        || resp_mt.contains("javascript")
        || resp_mt.starts_with("text/")
    {
        let text = String::from_utf8_lossy(resp_body);
        for c in QUERY_NAME.captures_iter(&text) {
            out.insert((WordKind::Param, c[1].to_string()));
        }
        if resp_mt.contains("html") {
            for c in FIELD_NAME.captures_iter(&text) {
                let n = decode_name(&c[1]);
                if plausible(&n) {
                    out.insert((WordKind::Param, n));
                }
            }
        }
        if resp_mt.contains("javascript") || resp_mt.contains("html") {
            for c in JSON_KEY.captures_iter(&text) {
                out.insert((WordKind::Param, c[1].to_string()));
            }
        }
    }
    out.into_iter().take(MAX_PER_EXCHANGE).collect()
}
