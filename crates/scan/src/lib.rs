//! The scanner: passive checks that look at recorded flows, and reports
//! over the findings they raise.
//!
//! A check implements [`Check`]: it describes itself ([`CheckInfo`]) and,
//! given one request and response ([`Exchange`]), pushes zero or more
//! [`Issue`]s. It never sends traffic, never touches the store and never
//! sees a refused flow; the engine (`oxytalon-core`) decides which flows
//! are scanned (stored, with a response, in scope), decodes their bodies,
//! runs the enabled checks off the proxy's path and stores the issues as
//! de-duplicated findings.
//!
//! Built-in checks are Rust ([`checks::builtin`]). The trait is the plug-in
//! point for the other sources the design names: declarative YAML checks
//! (including Nuclei-format templates) and WebAssembly plugins will be
//! further implementations of [`Check`], built from data at load time,
//! with their own `CheckInfo` (id, texts, defaults). Nothing in the engine,
//! the store or the API depends on a check being built in.
//!
//! Most built-in checks are ports of OWASP ZAP's passive scan rules
//! ([`zap`]); their [`CheckInfo::zap_ids`] name the ZAP plugin ids.

use std::net::IpAddr;
use std::sync::{LazyLock, OnceLock};

use oxytalon_model::{
    Confidence, Dedup, EVIDENCE_MAX, Evidence, Issue, Location, Scheme, Severity, Taxonomy, clip,
};

pub mod checks;
pub mod console;
pub mod redact;
pub mod report;
pub mod zap;

#[cfg(test)]
mod catalog;

/// Decoded bodies longer than this are checked up to this length.
pub const SCAN_BODY_MAX: usize = 1 << 20;

/// What recognises libraries and server software: Retire.js's patterns and
/// OxyTalon's own rules, compiled on first use.
///
/// # Panics
/// If an embedded data file is broken; the tests load both.
pub fn fingerprints() -> &'static oxytalon_vuln::fingerprint::Fingerprints {
    static BUILTIN: LazyLock<oxytalon_vuln::fingerprint::Fingerprints> = LazyLock::new(|| {
        oxytalon_vuln::fingerprint::Fingerprints::new(
            zap::data::get("jsrepository.json"),
            oxytalon_vuln::fingerprint::RULES,
        )
        .expect("the embedded fingerprints load")
    });
    &BUILTIN
}

/// Where a check comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckSource {
    /// Rust code in this crate.
    Builtin,
}

/// What a check is, for listings, documentation and the findings it raises.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CheckInfo {
    /// Stable id, lower-case with dashes (`cookie-httponly`).
    pub id: String,
    /// Short name.
    pub name: String,
    /// The usual severity of its findings (an issue can differ).
    pub severity: Severity,
    pub confidence: Confidence,
    pub dedup: Dedup,
    /// Copied into each finding: what the problem is.
    pub description: String,
    /// Copied into each finding: how to fix it.
    pub remediation: String,
    /// What exactly is checked, and when it is not raised.
    pub docs: String,
    pub source: CheckSource,
    /// The ZAP passive scan rules (plugin ids) this check is a port of,
    /// main one first; empty for OxyTalon's own checks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zap_ids: Vec<u32>,
    /// CWE, WASC and references of its main issue (`zap_alert` unset).
    #[serde(default, skip_serializing_if = "Taxonomy::is_empty")]
    pub taxonomy: Taxonomy,
}

impl CheckInfo {
    /// An issue with this check's defaults.
    pub fn issue(&self, title: impl Into<String>, evidence: Evidence) -> Issue {
        Issue {
            check_id: self.id.clone(),
            title: title.into(),
            severity: self.severity,
            confidence: self.confidence,
            dedup: self.dedup,
            param: None,
            description: self.description.clone(),
            remediation: self.remediation.clone(),
            evidence,
            taxonomy: self.taxonomy.clone(),
        }
    }
}

/// A passive check. Implementations must be cheap and bounded: they run on
/// every in-scope flow (on a worker thread, never on the proxy's path).
pub trait Check: Send + Sync {
    fn info(&self) -> &CheckInfo;
    fn run(&self, ex: &Exchange<'_>, out: &mut Vec<Issue>);
}

/// One header of a message: name and value as text (lossy for non-UTF-8
/// bytes) and the byte range of its line in the head.
#[derive(Debug, Clone)]
pub struct Header {
    pub name: String,
    pub value: String,
    pub start: usize,
    pub end: usize,
}

/// A message as checks see it: the head as captured, its headers, and the
/// body decoded (chunked framing and content codings undone), cut at
/// [`SCAN_BODY_MAX`].
#[derive(Debug, Clone)]
pub struct Message<'a> {
    pub head: &'a [u8],
    pub headers: Vec<Header>,
    pub body: &'a [u8],
    /// Media type, lower case, without parameters.
    pub content_type: Option<String>,
}

impl<'a> Message<'a> {
    /// Parse the head of an HTTP/1.x message or an HTTP/2 header block in
    /// the capture format (`:status: 200` lines). Pseudo-headers are skipped.
    pub fn new(head: &'a [u8], body: &'a [u8]) -> Self {
        let mut headers = Vec::new();
        let mut pos = 0;
        for (i, line) in head.split_inclusive(|b| *b == b'\n').enumerate() {
            let start = pos;
            pos += line.len();
            let text = line
                .strip_suffix(b"\n")
                .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
                .unwrap_or(line);
            if text.is_empty() {
                break;
            }
            // The start line of HTTP/1.x, and HTTP/2 pseudo-headers.
            if (i == 0 && !text.starts_with(b":")) || text.starts_with(b":") {
                continue;
            }
            let Some(colon) = text.iter().position(|b| *b == b':') else {
                continue;
            };
            headers.push(Header {
                name: String::from_utf8_lossy(text[..colon].trim_ascii()).into_owned(),
                value: String::from_utf8_lossy(text[colon + 1..].trim_ascii()).into_owned(),
                start,
                end: start + text.len(),
            });
        }
        let body = &body[..body.len().min(SCAN_BODY_MAX)];
        let mut m = Self {
            head,
            headers,
            body,
            content_type: None,
        };
        m.content_type = m.header("content-type").map(|h| {
            h.value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        });
        m
    }

    /// The first header called `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&Header> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
    }

    pub fn headers_named<'s>(&'s self, name: &'s str) -> impl Iterator<Item = &'s Header> + 's {
        self.headers
            .iter()
            .filter(move |h| h.name.eq_ignore_ascii_case(name))
    }

    pub fn has(&self, name: &str) -> bool {
        self.header(name).is_some()
    }

    /// An HTML document: by media type, or, without one, by its first bytes.
    pub fn is_html(&self) -> bool {
        match self.content_type.as_deref() {
            Some(ct) => ct == "text/html" || ct == "application/xhtml+xml",
            None => {
                let start = self.body.trim_ascii_start();
                let start = &start[..start.len().min(15)];
                start.to_ascii_lowercase().starts_with(b"<!doctype html")
                    || start.to_ascii_lowercase().starts_with(b"<html")
            }
        }
    }

    /// The first line of the head (start line, or the first pseudo-header).
    pub fn first_line(&self) -> String {
        let line = self.head.split(|b| *b == b'\n').next().unwrap_or_default();
        String::from_utf8_lossy(line.strip_suffix(b"\r").unwrap_or(line)).into_owned()
    }
}

/// One request and its response, as checks see it.
#[derive(Debug, Clone)]
pub struct Exchange<'a> {
    pub scheme: Scheme,
    /// As the client addressed it.
    pub host: &'a str,
    pub port: u16,
    /// The address connected to.
    pub ip: Option<IpAddr>,
    pub method: &'a str,
    /// Request target as sent.
    pub target: &'a str,
    /// Path without the query.
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub status: u16,
    pub request: Message<'a>,
    pub response: Message<'a>,
    /// Values computed once per exchange and shared by the checks.
    pub cache: ExchangeCache<'a>,
}

/// Per-exchange values the checks share (built on first use).
#[derive(Debug, Clone, Default)]
pub struct ExchangeCache<'a> {
    zap: OnceLock<zap::Message<'a>>,
}

impl<'a> Exchange<'a> {
    /// The exchange as the ported ZAP rules see it.
    pub fn zap_message(&self) -> &zap::Message<'a> {
        self.cache
            .zap
            .get_or_init(|| zap::Message::from_exchange(self))
    }
}

impl Exchange<'_> {
    pub fn https(&self) -> bool {
        self.scheme == Scheme::Https
    }

    /// The response has content worth judging: not 1xx, 204 or 304.
    pub fn has_content(&self) -> bool {
        !(self.status < 200 || self.status == 204 || self.status == 304)
    }

    /// `scheme://host[:port]` of the request.
    pub fn origin(&self) -> String {
        let default = matches!(
            (self.scheme, self.port),
            (Scheme::Http, 80) | (Scheme::Https, 443)
        );
        if default {
            format!("{}://{}", self.scheme.as_str(), self.host)
        } else {
            format!("{}://{}:{}", self.scheme.as_str(), self.host, self.port)
        }
    }
}

/// Evidence pointing at a header line; the excerpt goes through
/// [`redact::redact_secrets`].
pub fn header_evidence(location: Location, h: &Header) -> Evidence {
    evidence(
        location,
        Some((h.start, h.end)),
        &format!("{}: {}", h.name, h.value),
    )
}

/// Evidence for something missing from a head: the start line.
pub fn missing_evidence(location: Location, m: &Message<'_>) -> Evidence {
    let line = m.first_line();
    evidence(location, Some((0, line.len())), &line)
}

/// Evidence for a match in a body (or head): the match with some context.
pub fn match_evidence(location: Location, bytes: &[u8], start: usize, end: usize) -> Evidence {
    const CONTEXT: usize = 80;
    let mut from = start.saturating_sub(CONTEXT);
    let mut to = (end + CONTEXT).min(bytes.len());
    // Keep the excerpt on line-ish boundaries when that is close.
    if let Some(nl) = bytes[from..start].iter().rposition(|b| *b == b'\n') {
        from += nl + 1;
    }
    if let Some(nl) = bytes[end..to].iter().position(|b| *b == b'\n') {
        to = end + nl;
    }
    let text = String::from_utf8_lossy(&bytes[from..to]);
    evidence(location, Some((start, end)), &text)
}

/// Build evidence: secrets redacted, cut at [`EVIDENCE_MAX`].
pub fn evidence(location: Location, range: Option<(usize, usize)>, excerpt: &str) -> Evidence {
    let redacted = redact::redact_secrets(excerpt);
    Evidence {
        flow_id: None,
        location,
        start: range.map(|r| r.0 as u64),
        end: range.map(|r| r.1 as u64),
        excerpt: clip(redacted.trim(), EVIDENCE_MAX),
    }
}

/// Run `checks` on an exchange.
pub fn run_checks<'c>(
    checks: impl IntoIterator<Item = &'c dyn Check>,
    ex: &Exchange<'_>,
) -> Vec<Issue> {
    let mut out = Vec::new();
    for c in checks {
        c.run(ex, &mut out);
    }
    out
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// An exchange built from raw text, for check tests.
    pub struct Fixture {
        pub scheme: Scheme,
        pub host: String,
        pub ip: Option<IpAddr>,
        pub req_head: Vec<u8>,
        pub req_body: Vec<u8>,
        pub resp_head: Vec<u8>,
        pub resp_body: Vec<u8>,
        pub target: String,
    }

    /// `req` and `resp` are heads with `\n` line ends (turned into CRLF).
    pub fn fixture(
        scheme: Scheme,
        target: &str,
        req_headers: &str,
        resp: &str,
        body: &str,
    ) -> Fixture {
        let crlf = |s: &str| s.replace('\n', "\r\n").into_bytes();
        Fixture {
            scheme,
            host: "www.acme.test".into(),
            ip: Some("93.184.216.34".parse().unwrap()),
            req_head: crlf(&format!(
                "GET {target} HTTP/1.1\nHost: www.acme.test\n{req_headers}\n"
            )),
            req_body: Vec::new(),
            resp_head: crlf(&format!("{resp}\n\n")),
            resp_body: body.as_bytes().to_vec(),
            target: target.into(),
        }
    }

    impl Fixture {
        pub fn exchange(&self) -> Exchange<'_> {
            let (path, query) = match self.target.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (self.target.as_str(), None),
            };
            let response = Message::new(&self.resp_head, &self.resp_body);
            let status = response
                .first_line()
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(200);
            Exchange {
                scheme: self.scheme,
                host: &self.host,
                port: if self.scheme == Scheme::Https {
                    443
                } else {
                    80
                },
                ip: self.ip,
                method: "GET",
                target: &self.target,
                path,
                query,
                status,
                request: Message::new(&self.req_head, &self.req_body),
                response,
                cache: Default::default(),
            }
        }

        /// Issues of check `id`.
        pub fn run(&self, id: &str) -> Vec<Issue> {
            let all = checks::builtin();
            let c = all
                .iter()
                .find(|c| c.info().id == id)
                .unwrap_or_else(|| panic!("no check {id}"));
            let mut out = Vec::new();
            c.run(&self.exchange(), &mut out);
            for i in &out {
                assert_eq!(i.check_id, id);
                assert!(i.evidence.excerpt.len() <= EVIDENCE_MAX);
            }
            out
        }
    }

    pub fn https(resp: &str, body: &str) -> Fixture {
        fixture(Scheme::Https, "/", "", resp, body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_headers_http1_and_http2() {
        let head = b"HTTP/1.1 200 OK\r\nServer: x\r\nSet-Cookie: a=1\r\nset-cookie: b=2\r\n\r\n";
        let m = Message::new(head, b"");
        assert_eq!(m.headers.len(), 3);
        assert_eq!(m.header("SERVER").unwrap().value, "x");
        assert_eq!(m.headers_named("set-cookie").count(), 2);
        let h = m.header("server").unwrap();
        assert_eq!(&head[h.start..h.end], b"Server: x");
        let h2 = b":status: 200\r\ncontent-type: text/html; charset=utf-8\r\n\r\n";
        let m = Message::new(h2, b"<p>");
        assert_eq!(m.headers.len(), 1);
        assert_eq!(m.content_type.as_deref(), Some("text/html"));
        assert!(m.is_html());
        assert_eq!(m.first_line(), ":status: 200");
        let sniffed = Message::new(b"HTTP/1.1 200 OK\r\n\r\n", b"  <!DOCTYPE html><html>");
        assert!(sniffed.is_html());
    }

    #[test]
    fn every_builtin_check_is_documented_and_unique() {
        let all = checks::builtin();
        let mut ids: Vec<&str> = all.iter().map(|c| c.info().id.as_str()).collect();
        let n = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), n, "duplicate check id");
        for c in &all {
            let i = c.info();
            assert!(
                i.id.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "{}",
                i.id
            );
            assert!(!i.name.is_empty() && !i.description.is_empty(), "{}", i.id);
            assert!(!i.remediation.is_empty() && i.docs.len() > 40, "{}", i.id);
        }
    }

    #[test]
    fn evidence_is_capped_and_redacted() {
        let long = "x".repeat(5000);
        let e = evidence(Location::ResponseBody, None, &long);
        assert!(e.excerpt.len() <= EVIDENCE_MAX);
        let key = "token AKIAIOSFODNN7EXAMPLE here";
        let e = evidence(Location::ResponseBody, None, key);
        assert!(!e.excerpt.contains("AKIAIOSFODNN7EXAMPLE"), "{}", e.excerpt);
    }
}
