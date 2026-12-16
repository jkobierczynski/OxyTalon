//! Conversions to the flow model, and building requests from parts.

use oxytalon_model::{CapturedMessage, HttpVersion};

use crate::head::{RequestHead, ResponseHead, Version};

/// A captured message from a head and its captured wire body.
pub fn captured(head: &[u8], body: Vec<u8>, body_truncated: bool) -> CapturedMessage {
    CapturedMessage {
        head: head.to_vec(),
        body,
        body_truncated,
        trailers: Vec::new(),
    }
}

/// The flow model's version for a parsed head (`Other` is reported as HTTP/1.1,
/// the raw start line keeps the real text).
pub fn model_version(v: Version) -> HttpVersion {
    match v {
        Version::Http10 => HttpVersion::Http10,
        Version::Http11 | Version::Other => HttpVersion::Http11,
    }
}

/// Method and target of a request, as text for indexing.
pub fn request_summary(head: &RequestHead) -> (String, String) {
    (
        String::from_utf8_lossy(head.method()).into_owned(),
        String::from_utf8_lossy(head.target()).into_owned(),
    )
}

/// Status of a response, for indexing.
pub fn response_status(head: &ResponseHead) -> u16 {
    head.status()
}

/// Render an HTTP/2 header list in the `CapturedMessage::head` format:
/// pseudo-headers first, then regular headers, each in their original order,
/// as `name: value` lines with CRLF endings, then an empty line.
pub fn render_h2_head<'a>(pairs: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> Vec<u8> {
    let pairs: Vec<_> = pairs.into_iter().collect();
    let mut out = Vec::new();
    let pseudo = pairs.iter().filter(|(n, _)| n.starts_with(b":"));
    let regular = pairs.iter().filter(|(n, _)| !n.starts_with(b":"));
    for (name, value) in pseudo.chain(regular) {
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Builds a request from parts, writing exactly what the caller supplied: no
/// header is added, removed, reordered or re-cased, except `Content-Length`
/// when [`RequestBuilder::content_length`] asks for it.
#[derive(Debug, Clone)]
pub struct RequestBuilder {
    method: Vec<u8>,
    target: Vec<u8>,
    version: Vec<u8>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    body: Vec<u8>,
    add_content_length: bool,
}

impl RequestBuilder {
    pub fn new(method: impl Into<Vec<u8>>, target: impl Into<Vec<u8>>) -> Self {
        Self {
            method: method.into(),
            target: target.into(),
            version: b"HTTP/1.1".to_vec(),
            headers: Vec::new(),
            body: Vec::new(),
            add_content_length: false,
        }
    }

    pub fn version(mut self, v: impl Into<Vec<u8>>) -> Self {
        self.version = v.into();
        self
    }

    pub fn header(mut self, name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// Append a `Content-Length` matching the body.
    pub fn content_length(mut self) -> Self {
        self.add_content_length = true;
        self
    }

    /// The request bytes.
    pub fn build(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.body.len());
        out.extend_from_slice(&self.method);
        out.push(b' ');
        out.extend_from_slice(&self.target);
        out.push(b' ');
        out.extend_from_slice(&self.version);
        out.extend_from_slice(b"\r\n");
        for (n, v) in &self.headers {
            out.extend_from_slice(n);
            out.extend_from_slice(b": ");
            out.extend_from_slice(v);
            out.extend_from_slice(b"\r\n");
        }
        if self.add_content_length {
            out.extend_from_slice(format!("Content-Length: {}\r\n", self.body.len()).as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::head::{Limits, Parsed};

    #[test]
    fn h2_rendering_puts_pseudo_headers_first() {
        let pairs: [(&[u8], &[u8]); 4] = [
            (b"user-agent", b"x"),
            (b":method", b"GET"),
            (b":path", b"/"),
            (b"accept", b"*/*"),
        ];
        assert_eq!(
            render_h2_head(pairs),
            b":method: GET\r\n:path: /\r\nuser-agent: x\r\naccept: */*\r\n\r\n"
        );
    }

    #[test]
    fn builder_writes_exactly_what_was_given() {
        let raw = RequestBuilder::new("post", "/x")
            .header("hOsT", "a")
            .header("X-Dup", "1")
            .header("X-Dup", "2")
            .body("hi")
            .content_length()
            .build();
        assert_eq!(
            raw,
            b"post /x HTTP/1.1\r\nhOsT: a\r\nX-Dup: 1\r\nX-Dup: 2\r\nContent-Length: 2\r\n\r\nhi"
        );
        let Parsed::Complete(head, n) = RequestHead::parse(&raw, Limits::default()).unwrap() else {
            panic!()
        };
        assert_eq!(&raw[n..], b"hi");
        assert_eq!(
            request_summary(&head),
            ("post".to_string(), "/x".to_string())
        );
        let m = captured(head.raw(), raw[n..].to_vec(), false);
        assert_eq!(m.head, &raw[..n]);
    }
}
