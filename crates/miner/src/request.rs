//! Raw requests: where names can go, and the request with names added.
//!
//! Works on the bytes OxyTalon stores: an HTTP/1.x request (`GET /a?b
//! HTTP/1.1` then headers) or an HTTP/2 rendered head (`:method: GET`,
//! `:path: /a?b`, then lower-case headers). Only the place a name goes
//! changes; every other byte stays as it was, except `Content-Length`,
//! which follows a body that grew.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The kinds of place a name can go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationKind {
    Query,
    Form,
    Json,
    Header,
    Cookie,
}

impl LocationKind {
    pub const ALL: [LocationKind; 5] = [
        LocationKind::Query,
        LocationKind::Form,
        LocationKind::Json,
        LocationKind::Header,
        LocationKind::Cookie,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            LocationKind::Query => "query",
            LocationKind::Form => "form",
            LocationKind::Json => "json",
            LocationKind::Header => "header",
            LocationKind::Cookie => "cookie",
        }
    }

    pub fn parse(s: &str) -> Option<LocationKind> {
        LocationKind::ALL
            .into_iter()
            .find(|l| l.as_str().eq_ignore_ascii_case(s.trim()))
    }
}

/// One place names go.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "path")]
pub enum Location {
    Query,
    Form,
    /// An object in a JSON body, by its keys from the top (empty: the top).
    Json(Vec<String>),
    Header,
    Cookie,
}

impl Location {
    pub fn kind(&self) -> LocationKind {
        match self {
            Location::Query => LocationKind::Query,
            Location::Form => LocationKind::Form,
            Location::Json(_) => LocationKind::Json,
            Location::Header => LocationKind::Header,
            Location::Cookie => LocationKind::Cookie,
        }
    }

    /// `query`, `form`, `json`, `json:user.address`, `header`, `cookie`.
    pub fn label(&self) -> String {
        match self {
            Location::Json(p) if !p.is_empty() => format!("json:{}", p.join(".")),
            l => l.kind().as_str().to_string(),
        }
    }

    /// The place a [`Location::label`] names.
    pub fn from_label(label: &str) -> Option<Location> {
        let label = label.trim();
        if let Some(path) = label.strip_prefix("json:") {
            return Some(Location::Json(
                path.split('.').map(str::to_string).collect(),
            ));
        }
        Some(match LocationKind::parse(label)? {
            LocationKind::Query => Location::Query,
            LocationKind::Form => Location::Form,
            LocationKind::Json => Location::Json(Vec::new()),
            LocationKind::Header => Location::Header,
            LocationKind::Cookie => Location::Cookie,
        })
    }

    /// Whether `name` can be sent here as it is.
    pub fn accepts(&self, name: &str) -> bool {
        if name.is_empty() || name.len() > 200 {
            return false;
        }
        match self {
            // Encoded on the way out.
            Location::Query | Location::Form => !name.bytes().any(|b| b < 0x20 || b == 0x7f),
            Location::Json(_) => !name.chars().any(char::is_control),
            Location::Header => name.bytes().all(is_tchar),
            Location::Cookie => name.bytes().all(is_tchar),
        }
    }
}

/// RFC 9110 token characters.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Most JSON objects mined in one body.
pub const MAX_JSON_OBJECTS: usize = 4;
/// Deepest JSON object mined.
const MAX_JSON_DEPTH: usize = 3;

/// A parsed request.
#[derive(Debug, Clone)]
pub struct Request {
    /// Head lines without line ends; the first is the request line (HTTP/1.x).
    lines: Vec<String>,
    eol: &'static str,
    body: Vec<u8>,
    /// An HTTP/2 rendered head.
    h2: bool,
}

/// Percent-encode for a query or form: unreserved characters and `[]` stay.
pub fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~[]".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl Request {
    pub fn parse(raw: &[u8]) -> Result<Request, String> {
        let (head, body, eol) = if let Some(i) = find(raw, b"\r\n\r\n") {
            (&raw[..i], &raw[i + 4..], "\r\n")
        } else if let Some(i) = find(raw, b"\n\n") {
            (&raw[..i], &raw[i + 2..], "\n")
        } else {
            (raw, &raw[raw.len()..], "\r\n")
        };
        let head = std::str::from_utf8(head).map_err(|_| "the request head is not UTF-8")?;
        let lines: Vec<String> = head
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
            .collect();
        let first = lines.first().cloned().unwrap_or_default();
        let h2 = first.starts_with(':');
        let r = Request {
            lines,
            eol,
            body: body.to_vec(),
            h2,
        };
        if h2 {
            if r.pseudo(":path").is_none() {
                return Err("the HTTP/2 head has no :path".into());
            }
        } else if first.split(' ').count() < 3 {
            return Err(format!("not an HTTP request line: {first:?}"));
        }
        Ok(r)
    }

    fn pseudo(&self, name: &str) -> Option<&str> {
        self.lines.iter().find_map(|l| {
            l.strip_prefix(name)
                .and_then(|r| r.strip_prefix(':'))
                .map(str::trim)
        })
    }

    pub fn method(&self) -> &str {
        if self.h2 {
            self.pseudo(":method").unwrap_or("GET")
        } else {
            self.lines[0].split(' ').next().unwrap_or("GET")
        }
    }

    /// The request target (path and query).
    pub fn target(&self) -> &str {
        if self.h2 {
            self.pseudo(":path").unwrap_or("/")
        } else {
            self.lines[0].split(' ').nth(1).unwrap_or("/")
        }
    }

    /// Header lines (not the request line or pseudo-headers) as (name, value).
    fn headers(&self) -> impl Iterator<Item = (usize, &str, &str)> {
        self.lines
            .iter()
            .enumerate()
            .skip(usize::from(!self.h2))
            .filter(|(_, l)| !l.starts_with(':'))
            .filter_map(|(i, l)| l.split_once(':').map(|(n, v)| (i, n.trim(), v.trim())))
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers()
            .find(|(_, n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, _, v)| v)
    }

    fn media_type(&self) -> String {
        self.header("content-type")
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    }

    fn chunked(&self) -> bool {
        self.header("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    }

    fn json_body(&self) -> Option<Value> {
        let mt = self.media_type();
        if !(mt == "application/json" || mt.ends_with("+json")) {
            return None;
        }
        serde_json::from_slice(&self.body).ok()
    }

    /// The places of the kinds asked for that this request has, and why
    /// the others are left.
    pub fn locations(&self, kinds: &[LocationKind]) -> (Vec<Location>, Vec<(String, String)>) {
        let mut found = Vec::new();
        let mut skipped = Vec::new();
        for k in kinds {
            match k {
                LocationKind::Query => found.push(Location::Query),
                LocationKind::Header => found.push(Location::Header),
                LocationKind::Cookie => found.push(Location::Cookie),
                LocationKind::Form => {
                    if self.media_type() != "application/x-www-form-urlencoded" {
                        skipped.push(("form".into(), "the request has no form body".into()));
                    } else if self.chunked() {
                        skipped.push(("form".into(), "chunked bodies are not edited".into()));
                    } else {
                        found.push(Location::Form);
                    }
                }
                LocationKind::Json => match self.json_body() {
                    Some(v) if v.is_object() && !self.chunked() => {
                        let mut paths = Vec::new();
                        object_paths(&v, &mut paths);
                        found.extend(paths.into_iter().map(Location::Json));
                    }
                    Some(_) if self.chunked() => {
                        skipped.push(("json".into(), "chunked bodies are not edited".into()));
                    }
                    Some(_) => {
                        skipped.push(("json".into(), "the JSON body is not an object".into()));
                    }
                    None => {
                        skipped.push(("json".into(), "the request has no JSON body".into()));
                    }
                },
            }
        }
        (found, skipped)
    }

    /// Names the request already has at `loc` (lower-case for headers).
    pub fn present(&self, loc: &Location) -> HashSet<String> {
        match loc {
            Location::Query => {
                let q = self.target().split_once('?').map_or("", |(_, q)| q);
                pair_names(q, '&')
            }
            Location::Form => pair_names(&String::from_utf8_lossy(&self.body), '&'),
            Location::Json(path) => self
                .json_body()
                .as_ref()
                .and_then(|v| at_path(v, path))
                .and_then(Value::as_object)
                .map(|o| o.keys().cloned().collect())
                .unwrap_or_default(),
            Location::Header => self
                .headers()
                .map(|(_, n, _)| n.to_ascii_lowercase())
                .collect(),
            Location::Cookie => self
                .headers()
                .filter(|(_, n, _)| n.eq_ignore_ascii_case("cookie"))
                .flat_map(|(_, _, v)| v.split(';'))
                .filter_map(|c| c.split('=').next())
                .map(|n| n.trim().to_string())
                .collect(),
        }
    }

    /// The request with `pairs` added at `loc`. No pairs: the request as it was.
    pub fn with(&self, loc: &Location, pairs: &[(String, String)]) -> Vec<u8> {
        if pairs.is_empty() {
            return self.render(&self.lines, &self.body);
        }
        let mut lines = self.lines.clone();
        let mut body = self.body.clone();
        let encoded = || {
            pairs
                .iter()
                .map(|(n, v)| format!("{}={}", form_encode(n), form_encode(v)))
                .collect::<Vec<_>>()
                .join("&")
        };
        match loc {
            Location::Query => {
                let target = self.target();
                let sep = if target.contains('?') {
                    if target.ends_with('?') || target.ends_with('&') {
                        ""
                    } else {
                        "&"
                    }
                } else {
                    "?"
                };
                let new_target = format!("{target}{sep}{}", encoded());
                if self.h2 {
                    if let Some(l) = lines.iter_mut().find(|l| l.starts_with(":path:")) {
                        *l = format!(":path: {new_target}");
                    }
                } else {
                    let parts: Vec<&str> = self.lines[0].splitn(3, ' ').collect();
                    lines[0] = format!("{} {new_target} {}", parts[0], parts[2]);
                }
            }
            Location::Form => {
                let sep = if body.is_empty() || body.ends_with(b"&") {
                    ""
                } else {
                    "&"
                };
                body.extend_from_slice(sep.as_bytes());
                body.extend_from_slice(encoded().as_bytes());
                self.fix_length(&mut lines, body.len());
            }
            Location::Json(path) => {
                if let Some(mut v) = self.json_body() {
                    if let Some(obj) = at_path_mut(&mut v, path).and_then(Value::as_object_mut) {
                        for (n, val) in pairs {
                            obj.insert(n.clone(), Value::String(val.clone()));
                        }
                    }
                    body = serde_json::to_vec(&v).unwrap_or(body);
                    self.fix_length(&mut lines, body.len());
                }
            }
            Location::Header => {
                for (n, v) in pairs {
                    let n = if self.h2 {
                        n.to_ascii_lowercase()
                    } else {
                        n.clone()
                    };
                    lines.push(format!("{n}: {v}"));
                }
            }
            Location::Cookie => {
                let add = pairs
                    .iter()
                    .map(|(n, v)| format!("{n}={v}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                let existing = (!self.h2)
                    .then(|| {
                        self.headers()
                            .find(|(_, n, _)| n.eq_ignore_ascii_case("cookie"))
                            .map(|(i, _, _)| i)
                    })
                    .flatten();
                match existing {
                    Some(i) => {
                        let l = lines[i].trim_end().to_string();
                        let sep = if l.ends_with(';') { " " } else { "; " };
                        lines[i] = format!("{l}{sep}{add}");
                    }
                    None => lines.push(format!(
                        "{}: {add}",
                        if self.h2 { "cookie" } else { "Cookie" }
                    )),
                }
            }
        }
        self.render(&lines, &body)
    }

    fn fix_length(&self, lines: &mut Vec<String>, len: usize) {
        let mut had = false;
        for (i, l) in lines.iter_mut().enumerate() {
            if (i > 0 || self.h2)
                && let Some((n, _)) = l.split_once(':')
                && n.trim().eq_ignore_ascii_case("content-length")
            {
                *l = format!("{}: {len}", n.trim());
                had = true;
            }
        }
        if !had && !self.h2 {
            lines.push(format!("Content-Length: {len}"));
        }
    }

    fn render(&self, lines: &[String], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + 512);
        for l in lines {
            out.extend_from_slice(l.as_bytes());
            out.extend_from_slice(self.eol.as_bytes());
        }
        out.extend_from_slice(self.eol.as_bytes());
        out.extend_from_slice(body);
        out
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn pair_names(s: &str, sep: char) -> HashSet<String> {
    s.split(sep)
        .filter_map(|p| p.split('=').next())
        .filter(|n| !n.is_empty())
        .map(|n| n.trim().to_string())
        .collect()
}

/// The paths of the objects in `v`, the top first, breadth before depth.
fn object_paths(v: &Value, out: &mut Vec<Vec<String>>) {
    let mut queue = std::collections::VecDeque::from([(v, Vec::<String>::new())]);
    while let Some((v, p)) = queue.pop_front() {
        if out.len() >= MAX_JSON_OBJECTS {
            break;
        }
        if let Value::Object(o) = v {
            out.push(p.clone());
            if p.len() < MAX_JSON_DEPTH {
                for (k, child) in o {
                    if child.is_object() {
                        let mut cp = p.clone();
                        cp.push(k.clone());
                        queue.push_back((child, cp));
                    }
                }
            }
        }
    }
}

fn at_path<'a>(v: &'a Value, path: &[String]) -> Option<&'a Value> {
    path.iter().try_fold(v, |v, k| v.get(k))
}

fn at_path_mut<'a>(v: &'a mut Value, path: &[String]) -> Option<&'a mut Value> {
    path.iter().try_fold(v, |v, k| v.get_mut(k))
}
