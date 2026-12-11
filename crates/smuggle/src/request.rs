//! A tolerant view of an HTTP/1.x request, and a byte-exact writer.
//!
//! Smuggling probes must be emitted exactly as written — duplicate headers,
//! odd spacing and deliberately malformed `Transfer-Encoding` values and all
//! — so the writer takes raw header *lines*, never a normalised name/value
//! map. The parser is only used to read a captured base request: its method,
//! target, `Host` and body. It never rejects input it cannot understand; the
//! worst case is an empty field.

/// A base request a smuggling scan starts from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseRequest {
    pub method: String,
    /// The request-target as written (`/path?query`).
    pub target: String,
    /// `(name, value)` for each header line, names lower-cased for lookup is
    /// not done here; use [`BaseRequest::header`].
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// True when the head is a rendered HTTP/2 head (`:method: GET` ...). The
    /// HTTP/1 smuggling techniques do not apply; the engine skips these.
    pub is_h2: bool,
}

impl BaseRequest {
    /// Parse a captured request. Never fails on header shape; an unreadable
    /// head (not UTF-8) is the only error.
    pub fn parse(raw: &[u8]) -> Result<BaseRequest, String> {
        let (head, body) = match find(raw, b"\r\n\r\n") {
            Some(i) => (&raw[..i], raw[i + 4..].to_vec()),
            None => match find(raw, b"\n\n") {
                Some(i) => (&raw[..i], raw[i + 2..].to_vec()),
                None => (raw, Vec::new()),
            },
        };
        let head = std::str::from_utf8(head).map_err(|_| "the request head is not UTF-8")?;
        let mut lines = head.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
        let first = lines.next().unwrap_or_default();
        let is_h2 = first.starts_with(':');
        let (method, target) = if is_h2 {
            (
                pseudo(head, ":method").unwrap_or_else(|| "GET".into()),
                pseudo(head, ":path").unwrap_or_else(|| "/".into()),
            )
        } else {
            let mut parts = first.split(' ');
            (
                parts.next().unwrap_or("GET").to_string(),
                parts.next().unwrap_or("/").to_string(),
            )
        };
        let headers = lines
            .filter(|l| !l.is_empty() && !l.starts_with(':'))
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
            .collect();
        Ok(BaseRequest {
            method,
            target,
            headers,
            body,
            is_h2,
        })
    }

    /// The first header value with this name (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The `Host` (or HTTP/2 `:authority`) value, defaulting to `host`.
    pub fn host(&self) -> String {
        self.header("host").unwrap_or("").to_string()
    }
}

/// Finds the first occurrence of `needle` in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Reads an HTTP/2 rendered pseudo-header (`:method: GET`).
fn pseudo(head: &str, name: &str) -> Option<String> {
    head.lines()
        .filter_map(|l| l.split_once(": "))
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v.trim().to_string())
}

/// Builds a byte-exact HTTP/1.1 request. Header lines are written verbatim
/// (no `Host` is added; pass one if you want one), then a blank CRLF line,
/// then the body.
pub fn write_request(method: &str, target: &str, header_lines: &[String], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("{method} {target} HTTP/1.1\r\n").as_bytes());
    for line in header_lines {
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// A clean, well-formed `GET` to `target` on `host`, used as the victim and
/// the differential baseline. `Connection: close` is deliberately omitted so
/// the connection can carry the attack's follow-up.
pub fn clean_get(target: &str, host: &str) -> Vec<u8> {
    write_request(
        "GET",
        target,
        &[format!("Host: {host}"), "Accept: */*".into()],
        &[],
    )
}
