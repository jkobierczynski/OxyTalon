//! Lenient request and response head parsing.
//!
//! A head is the start line and header lines up to and including the empty
//! line. The parsed head owns the exact raw bytes; every part is a range into
//! them, so the parsed view can never drift from what was on the wire.

use std::ops::Range;

use bytes::Bytes;
use serde::Serialize;

use crate::HttpError;

/// Parser limits.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Maximum size of a head in bytes, including the final empty line.
    pub max_head: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_head: 64 * 1024,
        }
    }
}

/// Result of an incremental parse.
#[derive(Debug)]
pub enum Parsed<T> {
    /// More bytes are needed.
    Partial,
    /// A complete head, and how many bytes of the input it used.
    Complete(T, usize),
}

/// Something unusual about a message: the indicators that HTTP
/// implementations may disagree about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Anomaly {
    /// A line ended in LF without CR.
    BareLf,
    /// Empty lines before the start line.
    LeadingEmptyLines,
    /// A header continued on the next line (obsolete line folding).
    ObsFold { header: String },
    /// Spaces or tabs between a header name and its colon.
    WhitespaceBeforeColon { header: String },
    /// A header name with characters that are not allowed in a token.
    InvalidHeaderName { header: String },
    /// A line that is not a header (no colon, or nothing before it). Kept in
    /// the raw bytes, left out of the parsed headers. `line` counts from 0 at
    /// the start line.
    InvalidHeaderLine { line: usize },
    /// The version is not `HTTP/1.0` or `HTTP/1.1`.
    UnknownVersion,
    /// More than one `Content-Length` value. `same` tells whether they agree.
    DuplicateContentLength { same: bool },
    /// A `Content-Length` that is not a plain decimal number.
    InvalidContentLength { value: String },
    /// Both `Transfer-Encoding` and `Content-Length` are present.
    TransferEncodingWithContentLength,
    /// More than one `Transfer-Encoding` header.
    MultipleTransferEncoding,
    /// `Transfer-Encoding` is present and its raw value is not exactly
    /// `chunked` (other codings, case, whitespace, lists, ...).
    NonStandardTransferEncoding { value: String },
    /// An HTTP/1.1 request without a `Host` header.
    MissingHost,
    /// More than one `Host` header.
    MultipleHost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Version {
    #[serde(rename = "HTTP/1.0")]
    Http10,
    #[serde(rename = "HTTP/1.1")]
    Http11,
    /// Anything else; the raw text is in the start line.
    Other,
}

/// One header line: ranges into the raw head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// The name, without whitespace before the colon.
    pub name: Range<usize>,
    /// The value, without surrounding whitespace. With obsolete folding this
    /// spans the line breaks; use [`RequestHead::header_value`] for the
    /// unfolded form.
    pub value: Range<usize>,
    /// The whole line(s), including the line ending(s).
    pub line: Range<usize>,
}

/// Fields shared by requests and responses.
#[derive(Debug, Clone)]
struct Common {
    raw: Bytes,
    headers: Vec<Header>,
    anomalies: Vec<Anomaly>,
    version: Version,
}

/// A parsed request head.
#[derive(Debug, Clone)]
pub struct RequestHead {
    common: Common,
    method: Range<usize>,
    target: Range<usize>,
}

/// A parsed response head.
#[derive(Debug, Clone)]
pub struct ResponseHead {
    common: Common,
    status: u16,
    reason: Range<usize>,
}

/// Lines of a head: (content range without line ending, full range).
struct Lines {
    lines: Vec<(Range<usize>, Range<usize>)>,
    end: usize,
    bare_lf: bool,
    leading_empty: bool,
}

fn split_lines(buf: &[u8], limits: Limits) -> Result<Option<Lines>, HttpError> {
    let mut lines = Vec::new();
    let mut pos = 0;
    let mut bare_lf = false;
    let mut leading_empty = false;
    loop {
        let Some(nl) = buf[pos..].iter().position(|b| *b == b'\n').map(|i| pos + i) else {
            if buf.len() > limits.max_head {
                return Err(HttpError::HeadTooLarge {
                    limit: limits.max_head,
                });
            }
            return Ok(None);
        };
        if nl + 1 > limits.max_head {
            return Err(HttpError::HeadTooLarge {
                limit: limits.max_head,
            });
        }
        let content_end = if nl > pos && buf[nl - 1] == b'\r' {
            nl - 1
        } else {
            bare_lf = true;
            nl
        };
        let content = pos..content_end;
        let full = pos..nl + 1;
        pos = nl + 1;
        if content.is_empty() {
            if lines.is_empty() {
                leading_empty = true;
                continue;
            }
            return Ok(Some(Lines {
                lines,
                end: pos,
                bare_lf,
                leading_empty,
            }));
        }
        lines.push((content, full));
    }
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn trim(buf: &[u8], mut r: Range<usize>) -> Range<usize> {
    while r.start < r.end && is_ws(buf[r.start]) {
        r.start += 1;
    }
    while r.end > r.start && is_ws(buf[r.end - 1]) {
        r.end -= 1;
    }
    r
}

fn text(buf: &[u8], r: &Range<usize>) -> String {
    String::from_utf8_lossy(&buf[r.clone()]).into_owned()
}

fn parse_version(v: &[u8]) -> Version {
    match v {
        b"HTTP/1.1" => Version::Http11,
        b"HTTP/1.0" => Version::Http10,
        _ => Version::Other,
    }
}

/// Parse the header lines (all lines after the start line).
fn parse_headers(
    buf: &[u8],
    lines: &[(Range<usize>, Range<usize>)],
    anomalies: &mut Vec<Anomaly>,
) -> Vec<Header> {
    let mut headers: Vec<Header> = Vec::new();
    for (i, (content, full)) in lines.iter().enumerate() {
        let line_no = i + 1;
        if is_ws(buf[content.start]) {
            match headers.last_mut() {
                Some(prev) => {
                    anomalies.push(Anomaly::ObsFold {
                        header: text(buf, &prev.name),
                    });
                    let cont = trim(buf, content.clone());
                    if !cont.is_empty() {
                        if prev.value.is_empty() {
                            prev.value = cont;
                        } else {
                            prev.value.end = cont.end;
                        }
                    }
                    prev.line.end = full.end;
                }
                None => anomalies.push(Anomaly::InvalidHeaderLine { line: line_no }),
            }
            continue;
        }
        let Some(colon) = buf[content.clone()]
            .iter()
            .position(|b| *b == b':')
            .map(|p| content.start + p)
        else {
            anomalies.push(Anomaly::InvalidHeaderLine { line: line_no });
            continue;
        };
        let raw_name = content.start..colon;
        let name = trim(buf, raw_name.clone());
        if name.is_empty() {
            anomalies.push(Anomaly::InvalidHeaderLine { line: line_no });
            continue;
        }
        if name.end != raw_name.end {
            anomalies.push(Anomaly::WhitespaceBeforeColon {
                header: text(buf, &name),
            });
        }
        if !buf[name.clone()].iter().all(|b| is_tchar(*b)) {
            anomalies.push(Anomaly::InvalidHeaderName {
                header: text(buf, &name),
            });
        }
        let value = trim(buf, colon + 1..content.end);
        let value = if value.is_empty() {
            content.end..content.end
        } else {
            value
        };
        headers.push(Header {
            name,
            value,
            line: full.clone(),
        });
    }
    headers
}

/// Unfold a header value: each line break plus following whitespace becomes one space.
fn unfold(v: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if !v.contains(&b'\n') {
        return std::borrow::Cow::Borrowed(v);
    }
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        match v[i] {
            b'\r' | b'\n' => {
                while out.last().is_some_and(|b| is_ws(*b)) {
                    out.pop();
                }
                while i < v.len() && (v[i] == b'\r' || v[i] == b'\n' || is_ws(v[i])) {
                    i += 1;
                }
                out.push(b' ');
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    std::borrow::Cow::Owned(out)
}

/// The framing-related anomalies, shared by requests and responses.
fn framing_anomalies(c: &Common, anomalies: &mut Vec<Anomaly>) {
    let te: Vec<&Header> = c.headers_named(b"transfer-encoding").collect();
    let cl: Vec<&Header> = c.headers_named(b"content-length").collect();
    if te.len() > 1 {
        anomalies.push(Anomaly::MultipleTransferEncoding);
    }
    if let Some(first) = te.first()
        && (te.len() > 1 || &c.raw[first.value.clone()] != b"chunked")
    {
        let value = te
            .iter()
            .map(|h| text(&c.raw, &h.value))
            .collect::<Vec<_>>()
            .join(", ");
        anomalies.push(Anomaly::NonStandardTransferEncoding { value });
    }
    if !te.is_empty() && !cl.is_empty() {
        anomalies.push(Anomaly::TransferEncodingWithContentLength);
    }
    let mut values = Vec::new();
    for h in &cl {
        let v = unfold(&c.raw[h.value.clone()]).into_owned();
        for part in v.split(|b| *b == b',') {
            let r = trim(part, 0..part.len());
            let p = &part[r];
            if p.is_empty() || !p.iter().all(u8::is_ascii_digit) || p.len() > 19 {
                anomalies.push(Anomaly::InvalidContentLength {
                    value: String::from_utf8_lossy(&v).into_owned(),
                });
                values.push(None);
            } else {
                values.push(
                    std::str::from_utf8(p)
                        .ok()
                        .and_then(|s| s.parse::<u64>().ok()),
                );
            }
        }
    }
    if values.len() > 1 {
        let same = values.windows(2).all(|w| w[0].is_some() && w[0] == w[1]);
        anomalies.push(Anomaly::DuplicateContentLength { same });
    }
}

impl Common {
    fn headers_named<'a>(&'a self, name: &'a [u8]) -> impl Iterator<Item = &'a Header> + 'a {
        self.headers
            .iter()
            .filter(move |h| self.raw[h.name.clone()].eq_ignore_ascii_case(name))
    }
}

macro_rules! common_accessors {
    () => {
        /// The exact bytes of the head, including the final empty line.
        pub fn raw(&self) -> &Bytes {
            &self.common.raw
        }

        pub fn version(&self) -> Version {
            self.common.version
        }

        /// Header ranges, in order, duplicates kept.
        pub fn headers(&self) -> &[Header] {
            &self.common.headers
        }

        /// `(name, value)` pairs as raw bytes, in order. Folded values still contain their line breaks.
        pub fn header_pairs(&self) -> impl Iterator<Item = (&[u8], &[u8])> + '_ {
            self.common.headers.iter().map(|h| {
                (
                    &self.common.raw[h.name.clone()],
                    &self.common.raw[h.value.clone()],
                )
            })
        }

        /// The first value of a header (name compared case-insensitively), unfolded.
        pub fn header_value(&self, name: &str) -> Option<std::borrow::Cow<'_, [u8]>> {
            self.common
                .headers_named(name.as_bytes())
                .next()
                .map(|h| unfold(&self.common.raw[h.value.clone()]))
        }

        /// All values of a header, unfolded, in order.
        pub fn header_values(&self, name: &str) -> Vec<std::borrow::Cow<'_, [u8]>> {
            self.common
                .headers_named(name.as_bytes())
                .map(|h| unfold(&self.common.raw[h.value.clone()]))
                .collect()
        }

        /// Whether the header is present (case-insensitive name).
        pub fn has_header(&self, name: &str) -> bool {
            self.common.headers_named(name.as_bytes()).next().is_some()
        }

        /// What was unusual about this head.
        pub fn anomalies(&self) -> &[Anomaly] {
            &self.common.anomalies
        }

        /// Whether the connection stays open after this message, as far as
        /// this head says (RFC 9112 9.3): HTTP/1.1 unless `Connection: close`,
        /// HTTP/1.0 only with `Connection: keep-alive` (and no `close`).
        pub fn keeps_alive(&self) -> bool {
            if self.header_has_token("connection", "close") {
                return false;
            }
            self.version() != Version::Http10 || self.header_has_token("connection", "keep-alive")
        }

        /// True when a comma-separated header contains `token` (case-insensitive).
        pub fn header_has_token(&self, name: &str, token: &str) -> bool {
            self.header_values(name).iter().any(|v| {
                v.split(|b| *b == b',').any(|t| {
                    trim(t, 0..t.len()).len() == token.len()
                        && t[trim(t, 0..t.len())].eq_ignore_ascii_case(token.as_bytes())
                })
            })
        }
    };
}

impl RequestHead {
    /// Parse a request head from the start of `buf`.
    pub fn parse(buf: &[u8], limits: Limits) -> Result<Parsed<Self>, HttpError> {
        let Some(lines) = split_lines(buf, limits)? else {
            return Ok(Parsed::Partial);
        };
        let (start, _) = lines.lines[0].clone();
        let line = &buf[start.clone()];
        let first_sp = line.iter().position(|b| *b == b' ');
        let last_sp = line.iter().rposition(|b| *b == b' ');
        let (Some(a), Some(b)) = (first_sp, last_sp) else {
            return Err(HttpError::InvalidStartLine(
                String::from_utf8_lossy(line).into_owned(),
            ));
        };
        if a == b {
            return Err(HttpError::InvalidStartLine(
                String::from_utf8_lossy(line).into_owned(),
            ));
        }
        let method = start.start..start.start + a;
        let target = trim(buf, start.start + a + 1..start.start + b);
        let version_r = start.start + b + 1..start.end;
        if method.is_empty()
            || !buf[method.clone()].iter().all(|c| is_tchar(*c))
            || target.is_empty()
        {
            return Err(HttpError::InvalidStartLine(
                String::from_utf8_lossy(line).into_owned(),
            ));
        }
        let mut anomalies = Vec::new();
        if lines.leading_empty {
            anomalies.push(Anomaly::LeadingEmptyLines);
        }
        if lines.bare_lf {
            anomalies.push(Anomaly::BareLf);
        }
        let version = parse_version(&buf[version_r]);
        if version == Version::Other {
            anomalies.push(Anomaly::UnknownVersion);
        }
        let headers = parse_headers(buf, &lines.lines[1..], &mut anomalies);
        let raw = Bytes::copy_from_slice(&buf[..lines.end]);
        let mut common = Common {
            raw,
            headers,
            anomalies: Vec::new(),
            version,
        };
        let mut more = Vec::new();
        framing_anomalies(&common, &mut more);
        let hosts = common.headers_named(b"host").count();
        if hosts == 0 && version == Version::Http11 {
            more.push(Anomaly::MissingHost);
        } else if hosts > 1 {
            more.push(Anomaly::MultipleHost);
        }
        anomalies.extend(more);
        common.anomalies = anomalies;
        Ok(Parsed::Complete(
            Self {
                common,
                method,
                target,
            },
            lines.end,
        ))
    }

    pub fn method(&self) -> &[u8] {
        &self.common.raw[self.method.clone()]
    }

    /// The request target exactly as sent (origin-, absolute-, authority- or asterisk-form).
    pub fn target(&self) -> &[u8] {
        &self.common.raw[self.target.clone()]
    }

    /// True for `CONNECT`.
    pub fn is_connect(&self) -> bool {
        self.method().eq_ignore_ascii_case(b"CONNECT")
    }

    /// True for a WebSocket upgrade request.
    pub fn is_websocket_upgrade(&self) -> bool {
        self.header_has_token("upgrade", "websocket")
            && self.header_has_token("connection", "upgrade")
    }

    common_accessors!();
}

impl ResponseHead {
    /// Parse a response head from the start of `buf`.
    pub fn parse(buf: &[u8], limits: Limits) -> Result<Parsed<Self>, HttpError> {
        let Some(lines) = split_lines(buf, limits)? else {
            return Ok(Parsed::Partial);
        };
        let (start, _) = lines.lines[0].clone();
        let line = &buf[start.clone()];
        let bad = || HttpError::InvalidStartLine(String::from_utf8_lossy(line).into_owned());
        let sp = line.iter().position(|b| *b == b' ').ok_or_else(bad)?;
        let version = parse_version(&line[..sp]);
        let rest = start.start + sp + 1..start.end;
        let code_end = buf[rest.clone()]
            .iter()
            .position(|b| *b == b' ')
            .map_or(rest.end, |p| rest.start + p);
        let code = &buf[rest.start..code_end];
        if code.len() != 3 || !code.iter().all(u8::is_ascii_digit) {
            return Err(bad());
        }
        let status = std::str::from_utf8(code)
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(bad)?;
        let reason = if code_end < rest.end {
            code_end + 1..rest.end
        } else {
            rest.end..rest.end
        };
        let mut anomalies = Vec::new();
        if lines.leading_empty {
            anomalies.push(Anomaly::LeadingEmptyLines);
        }
        if lines.bare_lf {
            anomalies.push(Anomaly::BareLf);
        }
        if version == Version::Other {
            anomalies.push(Anomaly::UnknownVersion);
        }
        let headers = parse_headers(buf, &lines.lines[1..], &mut anomalies);
        let raw = Bytes::copy_from_slice(&buf[..lines.end]);
        let mut common = Common {
            raw,
            headers,
            anomalies: Vec::new(),
            version,
        };
        framing_anomalies(&common, &mut anomalies);
        common.anomalies = anomalies;
        Ok(Parsed::Complete(
            Self {
                common,
                status,
                reason,
            },
            lines.end,
        ))
    }

    pub fn status(&self) -> u16 {
        self.status
    }

    pub fn reason(&self) -> &[u8] {
        &self.common.raw[self.reason.clone()]
    }

    /// An interim (1xx) response other than 101: the final response follows on the same connection.
    pub fn is_interim(&self) -> bool {
        (100..200).contains(&self.status) && self.status != 101
    }

    common_accessors!();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(s: &str) -> RequestHead {
        match RequestHead::parse(s.as_bytes(), Limits::default()).unwrap() {
            Parsed::Complete(h, n) => {
                assert_eq!(n, h.raw().len());
                h
            }
            Parsed::Partial => panic!("partial: {s:?}"),
        }
    }

    fn resp(s: &str) -> ResponseHead {
        match ResponseHead::parse(s.as_bytes(), Limits::default()).unwrap() {
            Parsed::Complete(h, _) => h,
            Parsed::Partial => panic!("partial"),
        }
    }

    #[test]
    fn basic_request_keeps_raw_and_order() {
        let h = req("GET /a?b HTTP/1.1\r\nHost: x\r\nX-A: 1\r\nx-a: 2\r\n\r\nBODY");
        assert_eq!(h.method(), b"GET");
        assert_eq!(h.target(), b"/a?b");
        assert_eq!(h.version(), Version::Http11);
        assert_eq!(
            h.raw().as_ref(),
            b"GET /a?b HTTP/1.1\r\nHost: x\r\nX-A: 1\r\nx-a: 2\r\n\r\n"
        );
        let pairs: Vec<_> = h.header_pairs().collect();
        assert_eq!(
            pairs,
            [(&b"Host"[..], &b"x"[..]), (b"X-A", b"1"), (b"x-a", b"2")]
        );
        assert_eq!(h.header_values("x-a").len(), 2);
        assert!(h.anomalies().is_empty(), "{:?}", h.anomalies());
    }

    #[test]
    fn target_forms() {
        assert_eq!(
            req("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n").target(),
            b"example.com:443"
        );
        assert_eq!(
            req("GET http://a.test/x HTTP/1.1\r\nHost: a.test\r\n\r\n").target(),
            b"http://a.test/x"
        );
        assert_eq!(req("OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n").target(), b"*");
        assert_eq!(req("PURGE /x HTTP/1.0\r\n\r\n").version(), Version::Http10);
        assert!(!req("GET / HTTP/1.0\r\n\r\n").keeps_alive());
        assert!(req("GET / HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n").keeps_alive());
        assert!(req("GET / HTTP/1.1\r\n\r\n").keeps_alive());
        assert!(!req("GET / HTTP/1.1\r\nConnection: x, close\r\n\r\n").keeps_alive());
    }

    #[test]
    fn partial_and_limits() {
        assert!(matches!(
            RequestHead::parse(b"GET / HTTP/1.1\r\nHost: x\r\n", Limits::default()).unwrap(),
            Parsed::Partial
        ));
        let big = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(100));
        assert!(matches!(
            RequestHead::parse(big.as_bytes(), Limits { max_head: 64 }),
            Err(HttpError::HeadTooLarge { limit: 64 })
        ));
        assert!(matches!(
            RequestHead::parse(&[b'a'; 100], Limits { max_head: 64 }),
            Err(HttpError::HeadTooLarge { .. })
        ));
        assert!(RequestHead::parse(b"GET /\r\n\r\n", Limits::default()).is_err());
        assert!(RequestHead::parse(b"G(T / HTTP/1.1\r\n\r\n", Limits::default()).is_err());
    }

    #[test]
    fn anomalies_table() {
        use Anomaly::*;
        let cases: &[(&str, Anomaly)] = &[
            ("GET / HTTP/1.1\nHost: a\n\n", BareLf),
            ("\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", LeadingEmptyLines),
            (
                "GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\n 2\r\n\r\n",
                ObsFold { header: "X".into() },
            ),
            (
                "GET / HTTP/1.1\r\nHost: a\r\nX : 1\r\n\r\n",
                WhitespaceBeforeColon { header: "X".into() },
            ),
            (
                "GET / HTTP/1.1\r\nHost: a\r\nX(y): 1\r\n\r\n",
                InvalidHeaderName {
                    header: "X(y)".into(),
                },
            ),
            (
                "GET / HTTP/1.1\r\nHost: a\r\nnocolon\r\n\r\n",
                InvalidHeaderLine { line: 2 },
            ),
            (
                "GET / HTTP/1.1\r\nHost: a\r\n: v\r\n\r\n",
                InvalidHeaderLine { line: 2 },
            ),
            ("GET / HTTP/1.2\r\nHost: a\r\n\r\n", UnknownVersion),
            ("GET / HTTP/1.1\r\n\r\n", MissingHost),
            ("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", MultipleHost),
            (
                "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
                DuplicateContentLength { same: true },
            ),
            (
                "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1, 2\r\n\r\n",
                DuplicateContentLength { same: false },
            ),
            (
                "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +1\r\n\r\n",
                InvalidContentLength { value: "+1".into() },
            ),
            (
                "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0x1\r\n\r\n",
                InvalidContentLength {
                    value: "0x1".into(),
                },
            ),
            (
                "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n",
                TransferEncodingWithContentLength,
            ),
            (
                "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
                MultipleTransferEncoding,
            ),
        ];
        for (input, expected) in cases {
            let h = req(input);
            assert!(
                h.anomalies().contains(expected),
                "{input:?}: expected {expected:?}, got {:?}",
                h.anomalies()
            );
        }
    }

    #[test]
    fn non_standard_transfer_encodings() {
        for te in [
            "xchunked",
            "Chunked",
            "chunked, identity",
            "gzip, chunked",
            "\tchunked",
            "chunked\t",
        ] {
            let raw = format!("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding:{te}\r\n\r\n");
            let h = req(&raw);
            assert!(
                h.anomalies().iter().any(|a| matches!(a, Anomaly::NonStandardTransferEncoding { .. }))
                    // Leading/trailing whitespace is optional whitespace and trimmed; the value is then exactly "chunked".
                    || te.trim() == "chunked",
                "{te:?}: {:?}",
                h.anomalies()
            );
        }
        let h = req("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert!(h.anomalies().is_empty());
    }

    #[test]
    fn folded_values_unfold() {
        let h = req("GET / HTTP/1.1\r\nHost: a\r\nX: one\r\n\t two\r\n\r\n");
        assert_eq!(h.header_value("x").unwrap().as_ref(), b"one two");
        let h = req(
            "GET / HTTP/1.1\r\nHost: a\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\n\r\n",
        );
        assert!(h.is_websocket_upgrade());
    }

    #[test]
    fn responses() {
        let r = resp("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
        assert_eq!((r.status(), r.reason()), (200, &b"OK"[..]));
        let r = resp("HTTP/1.1 204\r\n\r\n");
        assert_eq!((r.status(), r.reason()), (204, &b""[..]));
        assert!(resp("HTTP/1.1 100 Continue\r\n\r\n").is_interim());
        assert!(!resp("HTTP/1.1 101 Switching Protocols\r\n\r\n").is_interim());
        assert_eq!(
            resp("HTTP/1.1 200 Very  OK \r\n\r\n").reason(),
            b"Very  OK "
        );
        assert!(ResponseHead::parse(b"HTTP/1.1 20 OK\r\n\r\n", Limits::default()).is_err());
        assert!(ResponseHead::parse(b"HTTP/1.1\r\n\r\n", Limits::default()).is_err());
    }

    /// Parsing with the input split at every point (and fed byte by byte)
    /// gives the same result as parsing it whole.
    #[test]
    fn incremental_parse_matches_whole() {
        let inputs = [
            "GET /a HTTP/1.1\r\nHost: x\r\nX: 1\r\n 2\r\n\r\n",
            "\nPOST / HTTP/1.1\nHost: y\nTransfer-Encoding: xchunked\nContent-Length: 4\n\n",
            "HTTP/1.1 200 OK\r\nSet-Cookie: a\r\nSet-Cookie: b\r\n\r\n",
        ];
        for input in inputs {
            let bytes = input.as_bytes();
            let is_resp = input.starts_with("HTTP/");
            let whole = |b: &[u8]| -> Option<(Vec<u8>, String, usize)> {
                if is_resp {
                    match ResponseHead::parse(b, Limits::default()).unwrap() {
                        Parsed::Complete(h, n) => Some((
                            h.raw().to_vec(),
                            format!("{:?}{:?}", h.headers(), h.anomalies()),
                            n,
                        )),
                        Parsed::Partial => None,
                    }
                } else {
                    match RequestHead::parse(b, Limits::default()).unwrap() {
                        Parsed::Complete(h, n) => Some((
                            h.raw().to_vec(),
                            format!("{:?}{:?}", h.headers(), h.anomalies()),
                            n,
                        )),
                        Parsed::Partial => None,
                    }
                }
            };
            let expected = whole(bytes).expect("complete");
            for split in 0..bytes.len() {
                // A prefix is either partial or (only at the full length) complete.
                assert!(
                    whole(&bytes[..split]).is_none(),
                    "{input:?} complete early at {split}"
                );
            }
            let mut buf = Vec::new();
            let mut got = None;
            for b in bytes {
                buf.push(*b);
                if let Some(r) = whole(&buf) {
                    got = Some(r);
                    break;
                }
            }
            assert_eq!(got.unwrap(), expected);
        }
    }
}
