//! Line-level views of raw HTTP messages, as replay and the proxy store
//! them: HTTP/1.x (`GET / HTTP/1.1` start line, then headers) or the
//! HTTP/2 capture format (`:method: GET` lines, no start line). Both end
//! the head with an empty line; the body follows.
//!
//! Everything works on byte offsets into the original message so edits can
//! replace exactly one span and leave every other byte as it was.

use std::ops::Range;

/// A raw message split into head and body.
#[derive(Debug, Clone, Copy)]
pub struct Message<'a> {
    pub raw: &'a [u8],
    /// Offset just past the empty line that ends the head; `raw.len()` when
    /// there is none (then there is no body either).
    pub head_end: usize,
    /// Offset of the empty line itself (where new header lines go), when
    /// the head is complete.
    pub blank_at: Option<usize>,
}

/// One header line: name and value spans (the value without the optional
/// whitespace around it) and the whole line without its line ending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderLine {
    pub name: Range<usize>,
    pub value: Range<usize>,
    pub line: Range<usize>,
}

impl<'a> Message<'a> {
    pub fn parse(raw: &'a [u8]) -> Self {
        let mut i = 0;
        let mut first = true;
        while i < raw.len() {
            let end = raw[i..]
                .iter()
                .position(|b| *b == b'\n')
                .map_or(raw.len(), |p| i + p);
            let line = &raw[i..end];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() && !first && end < raw.len() {
                return Self {
                    raw,
                    head_end: end + 1,
                    blank_at: Some(i),
                };
            }
            first = false;
            i = end + 1;
        }
        Self {
            raw,
            head_end: raw.len(),
            blank_at: None,
        }
    }

    pub fn head(&self) -> &'a [u8] {
        &self.raw[..self.head_end]
    }

    pub fn body(&self) -> &'a [u8] {
        &self.raw[self.head_end..]
    }

    /// The HTTP/2 capture format: the head starts with a pseudo-header.
    pub fn is_h2(&self) -> bool {
        self.raw.starts_with(b":")
    }

    /// `\r\n` unless the first line ends with a bare `\n`.
    pub fn eol(&self) -> &'static [u8] {
        match self.raw.iter().position(|b| *b == b'\n') {
            Some(p) if p > 0 && self.raw[p - 1] == b'\r' => b"\r\n",
            Some(_) => b"\n",
            None => b"\r\n",
        }
    }

    /// Lines of the head (without line endings), the empty line excluded.
    fn lines(&self) -> Vec<Range<usize>> {
        let end = self.blank_at.unwrap_or(self.head_end);
        let mut out = Vec::new();
        let mut i = 0;
        while i < end {
            let e = self.raw[i..end]
                .iter()
                .position(|b| *b == b'\n')
                .map_or(end, |p| i + p);
            let mut le = e;
            if le > i && self.raw[le - 1] == b'\r' {
                le -= 1;
            }
            out.push(i..le);
            i = e + 1;
        }
        out
    }

    /// The start line (HTTP/1.x only).
    pub fn start_line(&self) -> Option<Range<usize>> {
        if self.is_h2() {
            return None;
        }
        self.lines().into_iter().next()
    }

    /// Header lines in order: every head line but the HTTP/1.x start line,
    /// HTTP/2 pseudo-headers included (their names start with `:`).
    pub fn headers(&self) -> Vec<HeaderLine> {
        let skip = usize::from(!self.is_h2());
        self.lines()
            .into_iter()
            .skip(skip)
            .filter_map(|l| {
                let line = &self.raw[l.clone()];
                // A pseudo-header's name includes its leading ':'.
                let from = usize::from(line.starts_with(b":"));
                let colon = line[from..].iter().position(|b| *b == b':')? + from;
                let name = l.start..l.start + colon;
                let mut vs = l.start + colon + 1;
                let mut ve = l.end;
                while vs < ve && matches!(self.raw[vs], b' ' | b'\t') {
                    vs += 1;
                }
                while ve > vs && matches!(self.raw[ve - 1], b' ' | b'\t') {
                    ve -= 1;
                }
                Some(HeaderLine {
                    name,
                    value: vs..ve,
                    line: l,
                })
            })
            .collect()
    }

    /// Header lines named `name` (case-insensitive).
    pub fn headers_named(&self, name: &str) -> Vec<HeaderLine> {
        self.headers()
            .into_iter()
            .filter(|h| self.raw[h.name.clone()].eq_ignore_ascii_case(name.as_bytes()))
            .collect()
    }

    /// The first value of a header, as text.
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers_named(name)
            .first()
            .map(|h| String::from_utf8_lossy(&self.raw[h.value.clone()]).into_owned())
    }

    /// The span of the request target: the second word of the start line,
    /// or the value of `:path`.
    pub fn target_span(&self) -> Option<Range<usize>> {
        if self.is_h2() {
            return self.headers_named(":path").first().map(|h| h.value.clone());
        }
        let l = self.start_line()?;
        let line = &self.raw[l.clone()];
        let s = line.iter().position(|b| *b == b' ')? + 1;
        let mut s = s;
        while s < line.len() && line[s] == b' ' {
            s += 1;
        }
        let e = line[s..]
            .iter()
            .position(|b| *b == b' ')
            .map_or(line.len(), |p| s + p);
        (e > s).then(|| l.start + s..l.start + e)
    }

    /// The response status (`HTTP/1.1 200 OK` or `:status: 200`).
    pub fn status(&self) -> Option<u16> {
        let text = if self.is_h2() {
            self.header(":status")?
        } else {
            let l = self.lines().into_iter().next()?;
            let line = String::from_utf8_lossy(&self.raw[l]).into_owned();
            line.split_whitespace().nth(1)?.to_string()
        };
        text.trim().parse().ok()
    }

    /// Whether the body uses chunked transfer coding (HTTP/1.x).
    pub fn is_chunked(&self) -> bool {
        !self.is_h2()
            && self.headers_named("transfer-encoding").iter().any(|h| {
                String::from_utf8_lossy(&self.raw[h.value.clone()])
                    .to_ascii_lowercase()
                    .contains("chunked")
            })
    }
}

/// Replace spans of `raw` (sorted, not overlapping) with new bytes.
pub fn splice(raw: &[u8], edits: &[(Range<usize>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut at = 0;
    for (r, with) in edits {
        out.extend_from_slice(&raw[at..r.start]);
        out.extend_from_slice(with);
        at = r.end;
    }
    out.extend_from_slice(&raw[at..]);
    out
}

/// Host (lower case, no port, IPv6 without brackets) and path (no query)
/// that cookies are matched against: from `Host` or `:authority`, else
/// `fallback_host`, and the request target.
pub fn request_host_path(raw: &[u8], fallback_host: &str) -> (String, String) {
    let m = Message::parse(raw);
    let host = m
        .header(if m.is_h2() { ":authority" } else { "host" })
        .and_then(|h| host_of_authority(&h))
        .unwrap_or_else(|| fallback_host.to_ascii_lowercase());
    let target = m
        .target_span()
        .map(|r| String::from_utf8_lossy(&raw[r]).into_owned())
        .unwrap_or_else(|| "/".into());
    (host, path_of_target(&target))
}

fn host_of_authority(a: &str) -> Option<String> {
    let a = a.trim();
    let a = a.rsplit_once('@').map_or(a, |(_, h)| h);
    let host = if let Some(rest) = a.strip_prefix('[') {
        rest.split_once(']')?.0
    } else {
        a.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// The path of a request target: origin form, absolute form, or `*`.
pub fn path_of_target(t: &str) -> String {
    let t = match t.find("://") {
        Some(i) => {
            let rest = &t[i + 3..];
            rest.find('/').map_or("/", |p| &rest[p..])
        }
        None => t,
    };
    let p = t.split(['?', '#']).next().unwrap_or_default();
    if p.starts_with('/') {
        p.to_string()
    } else {
        "/".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_h1_and_h2() {
        let raw = b"POST /a?b=1 HTTP/1.1\r\nHost: x.test:8443\r\nX:  v \r\n\r\nbody";
        let m = Message::parse(raw);
        assert_eq!(m.body(), b"body");
        assert_eq!(m.blank_at, Some(raw.len() - 6));
        assert_eq!(&raw[m.target_span().unwrap()], b"/a?b=1");
        let h = m.headers();
        assert_eq!(h.len(), 2);
        assert_eq!(&raw[h[1].value.clone()], b"v");
        assert_eq!(m.eol(), b"\r\n");
        assert_eq!(
            request_host_path(raw, "fallback"),
            ("x.test".into(), "/a".into())
        );

        let raw = b":method: GET\r\n:path: /p?q\r\n:authority: [::1]:4\r\ncookie: a=b\r\n\r\n";
        let m = Message::parse(raw);
        assert!(m.is_h2());
        assert_eq!(&raw[m.target_span().unwrap()], b"/p?q");
        assert_eq!(m.headers().len(), 4);
        assert_eq!(m.body(), b"");
        assert_eq!(request_host_path(raw, "f"), ("::1".into(), "/p".into()));

        let m = Message::parse(b"HTTP/1.1 302 Found\nLocation: /\n\n");
        assert_eq!(m.status(), Some(302));
        assert_eq!(m.eol(), b"\n");
        assert_eq!(Message::parse(b":status: 403\r\n\r\n").status(), Some(403));
    }

    #[test]
    fn no_blank_line_means_no_body() {
        let m = Message::parse(b"GET / HTTP/1.1\r\nHost: a\r\n");
        assert_eq!(m.blank_at, None);
        assert_eq!(m.body(), b"");
        assert_eq!(m.headers().len(), 1);
        assert_eq!(path_of_target("http://a.test"), "/");
        assert_eq!(path_of_target("https://a.test/x/y?z"), "/x/y");
    }
}
