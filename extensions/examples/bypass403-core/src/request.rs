//! A request taken apart just enough to re-send it with a different method,
//! a different request-line target, or extra headers. Every other byte is
//! kept as it was received.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// An HTTP/1.x request (or an HTTP/2 one as OxyTalon shows it), kept so it
/// can be rendered again with small changes.
#[derive(Debug, Clone)]
pub struct Request {
    method: String,
    /// The request-line target as received: path and query, origin form.
    target: String,
    version: String,
    host: String,
    /// The scheme and authority, when the request line names a whole URL.
    origin: Option<String>,
    /// Header lines, as received (folded ones joined). `Host` included.
    headers: Vec<String>,
    body: String,
    notes: Vec<String>,
    original_len: usize,
}

impl Request {
    /// Read an HTTP/1.x request, or an HTTP/2 one as OxyTalon renders it
    /// (`:method: GET` lines), which becomes HTTP/1.1.
    pub fn parse(raw: &str) -> Result<Request, String> {
        let raw = raw.trim_start_matches(['\u{feff}', '\r', '\n']);
        if raw.trim().is_empty() {
            return Err("paste a request first".to_string());
        }
        if raw.contains('\u{fffd}') {
            return Err(
                "this request holds bytes that are not text, which cannot be sent back exactly"
                    .to_string(),
            );
        }
        let original_len = raw.len();
        let (head, body) = split_head(raw);
        let mut lines = unfold(head);
        let mut notes = Vec::new();

        let (method, target, version, headers);
        if lines.first().is_some_and(|l| l.starts_with(':')) {
            let pseudo = |name: &str| {
                lines
                    .iter()
                    .find_map(|l| l.strip_prefix(name))
                    .map(|v| v.trim().to_string())
            };
            method = pseudo(":method:").ok_or("no :method in the HTTP/2 head")?;
            target = pseudo(":path:").unwrap_or_else(|| "/".to_string());
            let authority = pseudo(":authority:");
            version = "HTTP/1.1".to_string();
            lines.retain(|l| !l.starts_with(':'));
            if let Some(h) = authority {
                lines.retain(|l| !name_of(l).eq_ignore_ascii_case("host"));
                lines.insert(0, format!("Host: {h}"));
            }
            headers = lines;
            notes.push("The HTTP/2 request is re-sent as HTTP/1.1.".to_string());
        } else {
            let start = lines.remove(0);
            let mut words = start.split_ascii_whitespace();
            method = words.next().unwrap_or("").to_string();
            target = words
                .next()
                .ok_or("no target in the request line")?
                .to_string();
            version = words.next().unwrap_or("HTTP/1.1").to_string();
            headers = lines;
        }
        if method.is_empty() || method.contains(':') {
            return Err("this does not start with a request line".to_string());
        }
        if method.eq_ignore_ascii_case("connect") {
            return Err("a CONNECT request cannot be tested this way".to_string());
        }

        let (origin, target) = split_origin(&target);
        let host = headers
            .iter()
            .find(|l| name_of(l).eq_ignore_ascii_case("host"))
            .map(|l| value_of(l).to_string())
            .unwrap_or_default();

        Ok(Request {
            method,
            target,
            version,
            host,
            origin,
            headers,
            body: body.to_string(),
            notes,
            original_len,
        })
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    /// Whether re-sending it many times should change nothing on the target.
    pub fn is_safe(&self) -> bool {
        is_safe_method(&self.method)
    }

    /// The request-line target as received (path and query).
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The path part of the target (without query or fragment).
    pub fn path(&self) -> &str {
        let end = self.target.find(['?', '#']).unwrap_or(self.target.len());
        &self.target[..end]
    }

    /// The query and fragment part of the target (`?...`), empty when none.
    pub fn query(&self) -> &str {
        let start = self.target.find(['?', '#']).unwrap_or(self.target.len());
        &self.target[start..]
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    pub fn original_len(&self) -> usize {
        self.original_len
    }

    /// The scheme and authority the request names, for scope and routing:
    /// from an absolute request line, else `https://` and the `Host` header.
    /// The path is the request's own, so a path-scoped engagement still
    /// matches. Returns `None` when there is nothing to go on.
    pub fn base_url(&self) -> Option<String> {
        let authority = match &self.origin {
            Some(o) => o.clone(),
            None if self.host.is_empty() => return None,
            None => format!("https://{}", self.host),
        };
        Some(format!("{authority}{}", self.path()))
    }

    /// Render the request with a changed method, request-line target and a
    /// set of extra headers (which replace any of the same name).
    pub fn render(&self, method: &str, target: &str, extra: &[(String, String)]) -> Vec<u8> {
        let line = match &self.origin {
            Some(o) => format!("{method} {o}{target} {}\r\n", self.version),
            None => format!("{method} {target} {}\r\n", self.version),
        };
        let mut out = line.into_bytes();
        for h in &self.headers {
            if extra
                .iter()
                .any(|(n, _)| name_of(h).eq_ignore_ascii_case(n))
            {
                continue;
            }
            out.extend_from_slice(h.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        for (n, v) in extra {
            out.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(self.body.as_bytes());
        out
    }
}

/// Methods that, repeated, should not change anything on the target.
pub fn is_safe_method(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS"
    )
}

/// Split an absolute request-line target (`http://host/p`) into its scheme
/// and authority and the path. An origin-form target is left as the path.
fn split_origin(target: &str) -> (Option<String>, String) {
    for scheme in ["http://", "https://"] {
        if let Some(rest) = target.strip_prefix(scheme) {
            let slash = rest.find('/').unwrap_or(rest.len());
            let authority = &rest[..slash];
            let path = &rest[slash..];
            let path = if path.is_empty() { "/" } else { path };
            return (Some(format!("{scheme}{authority}")), path.to_string());
        }
    }
    (None, target.to_string())
}

// ---- small helpers ---------------------------------------------------------

fn name_of(line: &str) -> &str {
    line.split(':').next().unwrap_or(line)
}

fn value_of(line: &str) -> &str {
    line.split_once(':').map_or("", |(_, v)| v.trim())
}

fn split_head(raw: &str) -> (&str, &str) {
    let crlf = raw.find("\r\n\r\n").map(|i| (i, 4));
    let lf = raw.find("\n\n").map(|i| (i, 2));
    let end = match (crlf, lf) {
        (Some(a), Some(b)) => Some(if a.0 < b.0 { a } else { b }),
        (a, b) => a.or(b),
    };
    match end {
        Some((i, n)) => (&raw[..i], &raw[i + n..]),
        None => (raw, ""),
    }
}

/// The head's lines, a folded header joined into one of them.
fn unfold(head: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in head.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        match out.last_mut() {
            Some(last) if line.starts_with([' ', '\t']) => {
                last.push_str("\r\n");
                last.push_str(line);
            }
            _ => out.push(line.to_string()),
        }
    }
    out
}

/// Build the raw request text from OxyTalon's captured head and body, so a
/// flow can be fed to [`Request::parse`]. Drops `Content-Encoding` (the
/// captured body is already decoded).
pub fn from_capture(head: &str, body: &str) -> String {
    let (head, _) = split_head(head);
    let mut out = String::with_capacity(head.len() + body.len() + 4);
    for line in unfold(head) {
        if !name_of(&line).eq_ignore_ascii_case("content-encoding") {
            out.push_str(&line);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    out.push_str(body);
    out
}
