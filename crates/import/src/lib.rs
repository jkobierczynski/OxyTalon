//! API import: an API description or a HAR capture, turned into requests.
//!
//! [`parse`] reads OpenAPI 3.x and Swagger 2.0 descriptions (JSON or YAML),
//! HAR 1.2 captures, Postman collections (v2.x, with environment files
//! via [`parse_env`]) and GraphQL schemas (an introspection result or SDL
//! text) and gRPC schemas (`.proto` text, or a bundle of `.proto` files or
//! a descriptor set). Each API operation becomes one HTTP/1.1 request
//! with example values taken from its schema; each HAR entry becomes the
//! request it recorded, with its response when the capture has one.
//! Nothing here sends or stores anything: the engine records the result as
//! flows ("seed flows") that replay, fuzzing and scans start from.
//!
//! PUT, PATCH and DELETE operations from an API description are skipped
//! unless [`Options::include_unsafe`] is set, so a scan over an import does
//! not change or delete data by accident. HAR entries are traffic that was
//! already sent, so they are all kept.

mod example;
mod graphql;
mod grpc;
mod har;
mod openapi;
mod postman;
mod url;

use oxytalon_model::{Error, Scheme};
use serde::Serialize;
use serde_json::Value;

pub use grpc::from_schemas as grpc_from_schemas;
pub use postman::parse_env;
pub use url::BaseUrl;

/// Largest file [`parse`] reads.
pub const MAX_INPUT: usize = 32 << 20;
/// Most requests one import produces.
pub const MAX_OPERATIONS: usize = 10_000;
/// Methods that change or delete data: skipped unless asked for.
pub const UNSAFE_METHODS: &[&str] = &["PUT", "PATCH", "DELETE"];

/// How to import.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Where the requests go. Its scheme, host and port replace the file's;
    /// a path, when it has one, replaces the API's base path (OpenAPI and
    /// Swagger only). Needed when the file names no server.
    pub base_url: Option<BaseUrl>,
    /// Keep PUT, PATCH and DELETE operations from API descriptions.
    pub include_unsafe: bool,
    /// Postman environment values, overriding the collection's own
    /// `variable` entries (Postman only).
    pub env: Vec<(String, String)>,
}

/// What the file was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Har,
    OpenApi,
    Swagger,
    Postman,
    Graphql,
    Grpc,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Har => "har",
            Kind::OpenApi => "openapi",
            Kind::Swagger => "swagger",
            Kind::Postman => "postman",
            Kind::Graphql => "graphql",
            Kind::Grpc => "grpc",
        }
    }
}

/// One request to record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    /// The API model's operation key (`GET /pets/{petId}`, `query user`)
    /// for requests built from an API description; `None` otherwise.
    pub key: Option<String>,
    /// What it came from: `getPet: GET /pets/{petId}`, or a HAR entry's
    /// method and URL.
    pub label: String,
    pub method: String,
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    /// The request target as sent (`/path?query`).
    pub target: String,
    /// The request head, through the blank line: HTTP/1.1, or with
    /// `http2` the capture format of HTTP/2 heads (`:method: POST` ...).
    pub head: Vec<u8>,
    pub body: Vec<u8>,
    /// An HTTP/2 request (gRPC).
    pub http2: bool,
    /// The recorded response (HAR only).
    pub response: Option<Recorded>,
}

impl Operation {
    /// The request's URL (the port left out when it is the default).
    pub fn url(&self) -> String {
        format!(
            "{}://{}{}",
            self.scheme.as_str(),
            url::host_header(self.scheme, &self.host, self.port),
            self.target
        )
    }
}

/// A response from a HAR capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub status: u16,
    /// An HTTP/1.1 response head. The body is stored decoded, so
    /// `Content-Encoding` and `Transfer-Encoding` are left out and
    /// `Content-Length` is its length.
    pub head: Vec<u8>,
    pub body: Vec<u8>,
    /// Unix milliseconds when the request started.
    pub started_ms: Option<i64>,
    pub duration_ms: Option<i64>,
}

/// An operation or entry left out, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub label: String,
    pub reason: String,
}

/// The result of [`parse`].
#[derive(Debug, Clone)]
pub struct Parsed {
    pub kind: Kind,
    /// The API's title and version, or the HAR creator.
    pub title: Option<String>,
    pub operations: Vec<Operation>,
    pub skipped: Vec<Skipped>,
    /// The API model of an OpenAPI, Swagger or GraphQL description: `None`
    /// for other kinds, `Some(Err(reason))` when the requests were built but
    /// the model could not be.
    pub model: Option<Result<Model, String>>,
}

/// The API model an import describes (OpenAPI 3, Swagger 2, GraphQL).
#[derive(Debug, Clone)]
pub struct Model {
    pub api: oxytalon_apimodel::Api,
    /// What the model leaves out (external references, unusable parts).
    pub skipped: Vec<Skipped>,
}

/// Read an OpenAPI 3, Swagger 2 or HAR file.
pub fn parse(data: &[u8], opts: &Options) -> Result<Parsed, Error> {
    if data.len() > MAX_INPUT {
        return Err(Error::invalid(format!(
            "the file is larger than {} MiB",
            MAX_INPUT >> 20
        )));
    }
    if let Ok(text) = std::str::from_utf8(data)
        && grpc::looks_like_proto(text)
    {
        return grpc::parse_proto(text, opts);
    }
    if let Ok(text) = std::str::from_utf8(data)
        && graphql::looks_like_sdl(text)
    {
        return graphql::parse_sdl(text.trim_start_matches('\u{feff}'), opts);
    }
    let doc = read_document(data)?;
    let is_postman = doc.get("item").is_some()
        && doc.get("log").is_none()
        && doc.get("openapi").is_none()
        && doc.get("swagger").is_none();
    let mut parsed = if doc.get("grpc").is_some_and(Value::is_object) {
        grpc::parse_bundle(&doc, opts)?
    } else if doc.get("log").and_then(|l| l.get("entries")).is_some() {
        har::parse(&doc, opts)?
    } else if let Some(v) = doc.get("openapi").map(version) {
        if !v.starts_with("3.") {
            return Err(Error::invalid(format!(
                "OpenAPI {v} is not supported; use a 3.x description"
            )));
        }
        let mut p = openapi::parse(&doc, opts, Kind::OpenApi)?;
        p.model = Some(model(&doc, opts));
        p
    } else if let Some(v) = doc.get("swagger").map(version) {
        if !v.starts_with('2') {
            return Err(Error::invalid(format!(
                "Swagger {v} is not supported; use 2.0 or OpenAPI 3"
            )));
        }
        let mut p = openapi::parse(&doc, opts, Kind::Swagger)?;
        p.model = Some(model(&doc, opts));
        p
    } else if doc.get("data").and_then(|d| d.get("__schema")).is_some()
        || doc.get("__schema").is_some()
    {
        graphql::parse(&doc, opts, Kind::Graphql)?
    } else if is_postman {
        postman::parse(&doc, opts, Kind::Postman)?
    } else {
        return Err(Error::invalid(
            "not a HAR capture, OpenAPI 3, Swagger 2, Postman collection, GraphQL introspection result, GraphQL SDL, .proto file or gRPC bundle (no \"log\", \"openapi\", \"swagger\", \"item\", \"__schema\" or \"grpc\" at the top)",
        ));
    };
    if parsed.operations.len() > MAX_OPERATIONS {
        let extra = parsed.operations.len() - MAX_OPERATIONS;
        parsed.operations.truncate(MAX_OPERATIONS);
        parsed.skipped.push(Skipped {
            label: format!("{extra} more"),
            reason: format!("an import holds at most {MAX_OPERATIONS} requests"),
        });
    }
    Ok(parsed)
}

/// The API model of an OpenAPI or Swagger document. A base URL replaces
/// the servers as it replaces the requests' origin (and base path, when it
/// has one), so the model matches where the requests go.
fn model(doc: &Value, opts: &Options) -> Result<Model, String> {
    let converted = oxytalon_apimodel::openapi::from_openapi(doc).map_err(|e| e.message)?;
    let mut api = converted.api;
    if let Some(b) = &opts.base_url {
        let base_path = if b.path.is_empty() {
            api.servers
                .first()
                .map(|s| s.base_path.clone())
                .unwrap_or_default()
        } else {
            b.path.clone()
        };
        api.servers = vec![oxytalon_apimodel::Server {
            scheme: b.scheme.as_str().to_string(),
            host: b.host.to_ascii_lowercase(),
            port: b.port,
            base_path,
        }];
    }
    api.check().map_err(|e| e.message)?;
    Ok(Model {
        api,
        skipped: converted
            .skipped
            .into_iter()
            .map(|s| Skipped {
                label: s.label,
                reason: s.reason,
            })
            .collect(),
    })
}

/// A version field; YAML reads an unquoted `2.0` as a number.
fn version(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Parse JSON, or YAML when it is not JSON.
fn read_document(data: &[u8]) -> Result<Value, Error> {
    let text = std::str::from_utf8(data)
        .map_err(|_| Error::invalid("the file is not UTF-8 text"))?
        .trim_start_matches('\u{feff}');
    if text.trim_start().starts_with('{') {
        return serde_json::from_str(text)
            .map_err(|e| Error::invalid(format!("invalid JSON: {e}")));
    }
    let v: Value =
        serde_saphyr::from_str(text).map_err(|e| Error::invalid(format!("invalid YAML: {e}")))?;
    if !v.is_object() {
        return Err(Error::invalid(
            "the file does not hold a JSON or YAML object",
        ));
    }
    Ok(v)
}

/// Build an HTTP/1.1 request head. `headers` are written as given after
/// `Host`; `Content-Length` is added for a body, and for an empty one on
/// methods that normally carry one.
pub(crate) fn request_head(
    method: &str,
    target: &str,
    host_header: &str,
    headers: &[(String, String)],
    body_len: usize,
) -> Vec<u8> {
    let mut h = format!("{method} {target} HTTP/1.1\r\nHost: {host_header}\r\n");
    for (name, value) in headers {
        h.push_str(&format!("{name}: {}\r\n", one_line(value)));
    }
    if body_len > 0 || matches!(method, "POST" | "PUT" | "PATCH") {
        h.push_str(&format!("Content-Length: {body_len}\r\n"));
    }
    h.push_str("\r\n");
    h.into_bytes()
}

/// A request target with spaces and control characters percent-encoded,
/// so it stays one token of the request line.
pub(crate) fn clean_target(t: &str) -> String {
    let mut out = String::with_capacity(t.len());
    for c in t.chars() {
        if c.is_ascii_control() || c == ' ' {
            out.push_str(&format!("%{:02X}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// A header (or cookie) name: an HTTP token.
pub(crate) fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// A header value cannot hold a line break.
pub(crate) fn one_line(v: &str) -> String {
    v.replace(['\r', '\n'], " ")
}

/// Percent-encode all but unreserved characters and those in `keep`.
pub(crate) fn pct(s: &str, keep: &[u8]) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) || keep.contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Unix milliseconds from an RFC 3339 timestamp, as HAR files hold them
/// (`2024-05-01T10:20:30.123Z`, or with an offset).
pub(crate) fn rfc3339_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let mut rest = &s[19..];
    let mut ms = 0i64;
    if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
        let f = &frac[..digits];
        ms = format!("{:0<3}", &f[..f.len().min(3)]).parse().ok()?;
        rest = &frac[digits..];
    }
    let offset_min = match rest {
        "Z" | "z" | "" => 0,
        o if o.len() == 6 && (o.starts_with('+') || o.starts_with('-')) => {
            let oh: i64 = o[1..3].parse().ok()?;
            let om: i64 = o[4..6].parse().ok()?;
            let m = oh * 60 + om;
            if o.starts_with('-') { -m } else { m }
        }
        _ => return None,
    };
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if mo <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + h * 3600 + mi * 60 + sec - offset_min * 60;
    Some(secs * 1000 + ms)
}

#[cfg(test)]
mod tests;
