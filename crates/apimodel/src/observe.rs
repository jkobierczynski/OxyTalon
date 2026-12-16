//! What one exchange tells about the operation it called: the documented
//! parameters it carried, and whether the response conforms to the
//! description (a documented status, a body that fits the response schema,
//! no properties the schema does not declare). Pure: the caller hands in
//! the bytes (bodies already decoded).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::schema::{Direction, Validator, Violation};
use crate::{Api, Operation, ParamLoc};

/// Most violations kept per response.
pub const MAX_KEPT_VIOLATIONS: usize = 20;
/// Bodies larger than this are not parsed for conformance.
pub const MAX_CHECKED_BODY: usize = 2 * 1024 * 1024;

/// One request and (when there was one) its response.
#[derive(Debug, Clone, Copy, Default)]
pub struct Exchange<'a> {
    pub method: &'a str,
    /// The request target (origin or absolute form).
    pub target: &'a str,
    /// The request head: HTTP/1.x, or the rendered HTTP/2 header block
    /// (`:method: GET` lines).
    pub request_head: &'a [u8],
    pub request_body: &'a [u8],
    pub status: Option<u16>,
    pub response_head: Option<&'a [u8]>,
    /// The decoded response body.
    pub response_body: Option<&'a [u8]>,
}

/// How a response measured up to the description.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conformance {
    /// The status is not among the documented responses (and the
    /// operation documents at least one).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub undocumented_status: bool,
    /// Where the body breaks the response schema.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violations: Vec<Violation>,
    /// Properties in the body the response schema never declares.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub undeclared: Vec<String>,
    /// The body was checked against a schema.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub schema_checked: bool,
}

impl Conformance {
    /// Nothing to report.
    pub fn is_clean(&self) -> bool {
        !self.undocumented_status && self.violations.is_empty() && self.undeclared.is_empty()
    }
}

/// Header lines of a head as (lower-case name, value): HTTP/1.x (the start
/// line skipped) or a rendered HTTP/2 block (pseudo-headers skipped).
pub fn headers(head: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
    let first_is_start = !text.starts_with(':');
    if first_is_start {
        lines.next();
    }
    let mut out = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            out.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    out
}

/// A header's value (the first of that name).
pub fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Percent-decode (`+` is a space), lossily.
fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => match (hex(b[i + 1]), hex(b[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h * 16 + l);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// The names of a query string or form body.
pub fn form_names(s: &str) -> Vec<String> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| pct_decode(p.split('=').next().unwrap_or("")))
        .filter(|n| !n.is_empty())
        .collect()
}

/// The query string of a target.
pub fn query_of(target: &str) -> &str {
    target
        .split_once('?')
        .map(|(_, q)| q.split('#').next().unwrap_or(q))
        .unwrap_or("")
}

fn cookie_names(headers: &[(String, String)]) -> Vec<String> {
    headers
        .iter()
        .filter(|(n, _)| n == "cookie")
        .flat_map(|(_, v)| v.split(';'))
        .filter_map(|c| c.split('=').next())
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect()
}

fn media(headers: &[(String, String)]) -> String {
    header(headers, "content-type")
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn is_json(media: &str, body: &[u8]) -> bool {
    media.ends_with("/json")
        || media.ends_with("+json")
        || (media.is_empty()
            && body
                .iter()
                .find(|b| !b.is_ascii_whitespace())
                .is_some_and(|b| *b == b'{' || *b == b'['))
}

/// The documented parameters a request carried, as `location:name`
/// (`path:petId`, `query:limit`, `header:x-api-key`, `cookie:sid`), and the
/// top-level body properties it sent as `body:name` (JSON objects and form
/// bodies). `path_params` are the values the router extracted.
pub fn present_params(
    op: &Operation,
    path_params: &[(String, String)],
    ex: &Exchange<'_>,
) -> Vec<String> {
    let mut out = BTreeSet::new();
    let hs = headers(ex.request_head);
    let query: BTreeSet<String> = form_names(query_of(ex.target)).into_iter().collect();
    let cookies: BTreeSet<String> = cookie_names(&hs).into_iter().collect();
    for p in &op.params {
        let present = match p.location {
            ParamLoc::Path => path_params
                .iter()
                .any(|(n, v)| *n == p.name && !v.is_empty()),
            ParamLoc::Query => query.contains(&p.name),
            ParamLoc::Header => hs.iter().any(|(n, _)| n.eq_ignore_ascii_case(&p.name)),
            ParamLoc::Cookie => cookies.contains(&p.name),
            // Read by the caller (`graphql::calls`, the gRPC decoder).
            ParamLoc::Argument | ParamLoc::Field => false,
        };
        if present {
            out.insert(format!("{}:{}", p.location.as_str(), p.name));
        }
    }
    if op.body.is_some() && !ex.request_body.is_empty() {
        let m = media(&hs);
        if m == "application/x-www-form-urlencoded" {
            for n in form_names(&String::from_utf8_lossy(ex.request_body)) {
                out.insert(format!("body:{n}"));
            }
        } else if is_json(&m, ex.request_body)
            && ex.request_body.len() <= MAX_CHECKED_BODY
            && let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(ex.request_body)
        {
            for k in map.keys() {
                out.insert(format!("body:{k}"));
            }
        }
    }
    out.into_iter().collect()
}

/// Query parameters a request sent that the operation does not document.
pub fn undocumented_query(op: &Operation, target: &str) -> Vec<String> {
    let documented: BTreeSet<&str> = op
        .params_at(ParamLoc::Query)
        .map(|p| p.name.as_str())
        .collect();
    let mut out: Vec<String> = form_names(query_of(target))
        .into_iter()
        .filter(|n| !documented.contains(n.as_str()))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Check a response against the operation's documented responses.
pub fn check_response(api: &Api, op: &Operation, ex: &Exchange<'_>) -> Conformance {
    let mut c = Conformance::default();
    let Some(status) = ex.status else {
        return c;
    };
    c.undocumented_status = !op.responses.is_empty() && !op.documents_status(status);
    let (Some(head), Some(body)) = (ex.response_head, ex.response_body) else {
        return c;
    };
    if body.is_empty() || body.len() > MAX_CHECKED_BODY {
        return c;
    }
    let hs = headers(head);
    let m = media(&hs);
    if !is_json(&m, body) {
        return c;
    }
    let lookup = if m.is_empty() { "application/json" } else { &m };
    let Some(schema) = op.response_schema(status, lookup) else {
        return c;
    };
    if schema.is_empty() {
        return c;
    }
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return c;
    };
    let mut v = Validator::new(&api.schemas);
    c.schema_checked = true;
    c.violations = v.validate(schema, &value, Direction::Response);
    c.violations.truncate(MAX_KEPT_VIOLATIONS);
    c.undeclared = v.undeclared(schema, &value);
    c
}

/// Whether a request carried credentials of any common kind: an
/// `Authorization` header, a cookie, or a header or query parameter one of
/// the API's API-key schemes names.
pub fn carries_credentials(api: &Api, ex: &Exchange<'_>) -> bool {
    let hs = headers(ex.request_head);
    if header(&hs, "authorization").is_some() || header(&hs, "cookie").is_some() {
        return true;
    }
    let query = form_names(query_of(ex.target));
    api.security_schemes.values().any(|s| match s {
        crate::SecurityScheme::ApiKey { location, name } => match location {
            ParamLoc::Header => header(&hs, name).is_some(),
            ParamLoc::Query => query.iter().any(|q| q == name),
            _ => false,
        },
        _ => false,
    })
}
