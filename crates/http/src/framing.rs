//! Where a message body ends, per RFC 9112 section 6.3.

use crate::HttpError;
use crate::head::{RequestHead, ResponseHead};

/// How a message's body is delimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// No body.
    Empty,
    /// Exactly this many bytes.
    Length(u64),
    /// Chunked transfer coding.
    Chunked,
    /// Everything until the connection closes (responses only).
    CloseDelimited,
    /// The connection becomes an opaque tunnel (2xx to CONNECT, 101 Switching Protocols).
    Tunnel,
}

/// The single `Content-Length`, if the header is present. Several values that
/// all agree are accepted, as RFC 9110 allows; anything else is an error.
fn content_length(values: &[std::borrow::Cow<'_, [u8]>]) -> Result<Option<u64>, HttpError> {
    let mut found: Option<u64> = None;
    for v in values {
        for part in v.split(|b| *b == b',') {
            let part = trim_ws(part);
            if part.is_empty() || part.len() > 19 || !part.iter().all(u8::is_ascii_digit) {
                return Err(HttpError::InvalidContentLength);
            }
            let n: u64 = std::str::from_utf8(part)
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or(HttpError::InvalidContentLength)?;
            match found {
                Some(prev) if prev != n => return Err(HttpError::ConflictingContentLength),
                _ => found = Some(n),
            }
        }
    }
    Ok(found)
}

fn trim_ws(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

/// True when the final transfer coding is `chunked` (case-insensitive, as codings are).
fn final_coding_is_chunked(values: &[std::borrow::Cow<'_, [u8]>]) -> bool {
    values
        .iter()
        .flat_map(|v| v.split(|b| *b == b',').map(trim_ws).collect::<Vec<_>>())
        .rfind(|c| !c.is_empty())
        .is_some_and(|c| c.eq_ignore_ascii_case(b"chunked"))
}

/// Framing of a request body. `Transfer-Encoding` wins over `Content-Length`;
/// a request whose final coding is not `chunked` cannot be delimited and is an
/// error (the anomalies on the head explain why).
pub fn request_framing(head: &RequestHead) -> Result<Framing, HttpError> {
    let te = head.header_values("transfer-encoding");
    if !te.is_empty() {
        return if final_coding_is_chunked(&te) {
            Ok(Framing::Chunked)
        } else {
            Err(HttpError::UnsupportedTransferEncoding)
        };
    }
    Ok(
        match content_length(&head.header_values("content-length"))? {
            Some(0) | None => Framing::Empty,
            Some(n) => Framing::Length(n),
        },
    )
}

/// Framing of a response body, which depends on the request it answers.
pub fn response_framing(head: &ResponseHead, request_method: &[u8]) -> Result<Framing, HttpError> {
    let status = head.status();
    if status == 101 {
        return Ok(Framing::Tunnel);
    }
    if request_method.eq_ignore_ascii_case(b"CONNECT") && (200..300).contains(&status) {
        return Ok(Framing::Tunnel);
    }
    if request_method.eq_ignore_ascii_case(b"HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        return Ok(Framing::Empty);
    }
    let te = head.header_values("transfer-encoding");
    if !te.is_empty() {
        return Ok(if final_coding_is_chunked(&te) {
            Framing::Chunked
        } else {
            Framing::CloseDelimited
        });
    }
    Ok(
        match content_length(&head.header_values("content-length"))? {
            Some(0) => Framing::Empty,
            Some(n) => Framing::Length(n),
            None => Framing::CloseDelimited,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::head::{Limits, Parsed};

    fn req(s: &str) -> RequestHead {
        match RequestHead::parse(s.as_bytes(), Limits::default()).unwrap() {
            Parsed::Complete(h, _) => h,
            Parsed::Partial => panic!(),
        }
    }

    fn resp(s: &str) -> ResponseHead {
        match ResponseHead::parse(s.as_bytes(), Limits::default()).unwrap() {
            Parsed::Complete(h, _) => h,
            Parsed::Partial => panic!(),
        }
    }

    #[test]
    fn request_cases() {
        let f = |s: &str| request_framing(&req(&format!("POST / HTTP/1.1\r\nHost: a\r\n{s}\r\n")));
        assert_eq!(f("").unwrap(), Framing::Empty);
        assert_eq!(f("Content-Length: 5\r\n").unwrap(), Framing::Length(5));
        assert_eq!(
            f("Content-Length: 5\r\nContent-Length: 5\r\n").unwrap(),
            Framing::Length(5)
        );
        assert_eq!(f("Content-Length: 5, 5\r\n").unwrap(), Framing::Length(5));
        assert!(matches!(
            f("Content-Length: 5, 6\r\n"),
            Err(HttpError::ConflictingContentLength)
        ));
        assert!(matches!(
            f("Content-Length: -5\r\n"),
            Err(HttpError::InvalidContentLength)
        ));
        assert!(matches!(
            f("Content-Length: 99999999999999999999\r\n"),
            Err(HttpError::InvalidContentLength)
        ));
        assert_eq!(
            f("Transfer-Encoding: chunked\r\n").unwrap(),
            Framing::Chunked
        );
        assert_eq!(
            f("Transfer-Encoding: gzip, CHUNKED\r\n").unwrap(),
            Framing::Chunked
        );
        // Both present: Transfer-Encoding wins (and the head carries an anomaly).
        assert_eq!(
            f("Content-Length: 3\r\nTransfer-Encoding: chunked\r\n").unwrap(),
            Framing::Chunked
        );
        assert_eq!(
            f("Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n").unwrap(),
            Framing::Chunked
        );
        assert!(matches!(
            f("Transfer-Encoding: xchunked\r\n"),
            Err(HttpError::UnsupportedTransferEncoding)
        ));
        assert!(matches!(
            f("Transfer-Encoding: chunked, gzip\r\n"),
            Err(HttpError::UnsupportedTransferEncoding)
        ));
    }

    #[test]
    fn response_cases() {
        let f = |s: &str, m: &str| response_framing(&resp(s), m.as_bytes()).unwrap();
        assert_eq!(
            f("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", "HEAD"),
            Framing::Empty
        );
        assert_eq!(
            f(
                "HTTP/1.1 204 No Content\r\nContent-Length: 2\r\n\r\n",
                "GET"
            ),
            Framing::Empty
        );
        assert_eq!(
            f("HTTP/1.1 304 Not Modified\r\n\r\n", "GET"),
            Framing::Empty
        );
        assert_eq!(f("HTTP/1.1 100 Continue\r\n\r\n", "POST"), Framing::Empty);
        assert_eq!(
            f("HTTP/1.1 101 Switching Protocols\r\n\r\n", "GET"),
            Framing::Tunnel
        );
        assert_eq!(
            f("HTTP/1.1 200 Connection established\r\n\r\n", "CONNECT"),
            Framing::Tunnel
        );
        assert_eq!(
            f(
                "HTTP/1.1 407 Proxy Auth\r\nContent-Length: 3\r\n\r\n",
                "CONNECT"
            ),
            Framing::Length(3)
        );
        assert_eq!(
            f(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                "GET"
            ),
            Framing::Chunked
        );
        assert_eq!(
            f("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", "GET"),
            Framing::CloseDelimited
        );
        assert_eq!(f("HTTP/1.1 200 OK\r\n\r\n", "GET"), Framing::CloseDelimited);
        assert_eq!(
            f("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "GET"),
            Framing::Empty
        );
    }
}
