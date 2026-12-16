//! Flows: one request and its response, as captured. This is the contract
//! between producers (proxy, replay, fuzzer, scanner, crawler, agents) and the
//! store.
//!
//! Every message keeps two views. The raw bytes, exactly as seen on the wire,
//! live here; the parsed view is derived from them by `oxytalon-http` when
//! needed. Replay and fuzzing send the raw bytes.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::Origin;

/// Row id of a stored flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FlowId(pub i64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpVersion {
    #[serde(rename = "HTTP/1.0")]
    Http10,
    #[serde(rename = "HTTP/1.1")]
    Http11,
    #[serde(rename = "HTTP/2")]
    Http2,
}

impl HttpVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            HttpVersion::Http10 => "HTTP/1.0",
            HttpVersion::Http11 => "HTTP/1.1",
            HttpVersion::Http2 => "HTTP/2",
        }
    }
}

/// One message as captured.
///
/// For HTTP/1.x, `head` is the exact bytes of the start line and headers up to
/// and including the blank line, and `body` is the exact bytes that followed,
/// with any chunked framing still in place.
///
/// For HTTP/2, `head` is an HTTP/1.1-style rendering of the header block with
/// pseudo-headers first (`:method: GET`), one per line, CRLF line endings,
/// ending in a blank line; `body` is the concatenated DATA frame payloads;
/// `trailers` is the trailing header block, if any, rendered the same way.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedMessage {
    #[serde(with = "serde_bytes_as_string")]
    pub head: Vec<u8>,
    #[serde(with = "serde_bytes_as_string")]
    pub body: Vec<u8>,
    /// The body was cut at the capture limit; `body` holds the first part only.
    #[serde(default)]
    pub body_truncated: bool,
    /// HTTP/2 trailers (a header block after the body), rendered like `head`:
    /// `name: value` lines with CRLF endings and a blank line at the end.
    /// Empty when the message had none. HTTP/1.x trailers stay in `body`,
    /// inside the chunked framing.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "serde_bytes_as_string"
    )]
    pub trailers: Vec<u8>,
}

/// TLS details of the connection to the target.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsInfo {
    /// SNI sent to the target.
    pub sni: Option<String>,
    /// For example `TLSv1_3`.
    pub version: Option<String>,
    pub cipher: Option<String>,
    /// Negotiated ALPN protocol, for example `h2`.
    pub alpn: Option<String>,
}

/// A flow ready to be stored. Producers fill this; the store assigns the id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewFlow {
    /// Who caused it: the browser through the proxy, a CLI user, an agent, a scanner job.
    pub origin: Origin,
    pub scheme: Scheme,
    /// Host as the client addressed it (Host header, CONNECT target or SNI).
    pub host: String,
    pub port: u16,
    /// The address actually connected to, after the scope check.
    pub ip: Option<IpAddr>,
    pub http_version: HttpVersion,
    /// Request method, for indexing; the raw bytes are authoritative.
    pub method: String,
    /// Request target as sent (`/path?query`, or absolute-form for proxies).
    pub target: String,
    pub request: CapturedMessage,
    /// `None` when no response arrived (error, timeout, dropped by a hook).
    pub response: Option<CapturedMessage>,
    /// Response status code, for indexing.
    pub status: Option<u16>,
    /// Unix milliseconds when the request started.
    pub started_ms: i64,
    /// Milliseconds from request start to the first response byte.
    pub ttfb_ms: Option<i64>,
    /// Milliseconds from request start to the last response byte.
    pub duration_ms: Option<i64>,
    pub tls: Option<TlsInfo>,
    /// Why the flow did not complete, if it did not.
    pub error: Option<String>,
    /// The request as received from the client, when a hook stage changed
    /// it; `request` is then what was sent to the target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_request: Option<CapturedMessage>,
    /// The response as received from the target, when a hook stage changed
    /// it; `response` is then what was sent to the client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_response: Option<CapturedMessage>,
    /// What the hook pipeline did to this flow, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hooks: Vec<HookEvent>,
}

/// One thing a hook stage did to a flow: changed, held, forwarded or dropped
/// a message, or skipped it (for example because its body was too large).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookEvent {
    /// The stage, for example `match_replace` or `intercept`.
    pub stage: String,
    /// What it did, for example `modified`, `forwarded_edited`, `dropped`.
    pub action: String,
    /// `request` or `response`.
    pub direction: String,
    /// Who decided, for actions taken by a person or agent (intercept).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<Origin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Raw bytes serialise as a string when they are UTF-8, otherwise as
/// `{"base64": "..."}`, so JSON output stays readable for text traffic.
mod serde_bytes_as_string {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    #[serde(untagged)]
    enum Repr {
        Text(String),
        Binary { base64: String },
    }

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        match std::str::from_utf8(bytes) {
            Ok(text) => Repr::Text(text.to_owned()).serialize(s),
            Err(_) => Repr::Binary {
                base64: encode(bytes),
            }
            .serialize(s),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        match Repr::deserialize(d)? {
            Repr::Text(t) => Ok(t.into_bytes()),
            Repr::Binary { base64 } => decode(&base64).map_err(serde::de::Error::custom),
        }
    }

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    fn encode(input: &[u8]) -> String {
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(ALPHABET[(n >> (18 - 6 * i)) as usize & 63] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    fn decode(input: &str) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(input.len() / 4 * 3);
        let mut acc = 0u32;
        let mut bits = 0;
        for c in input.bytes().filter(|c| *c != b'=') {
            let v = ALPHABET
                .iter()
                .position(|a| *a == c)
                .ok_or("invalid base64")? as u32;
            acc = (acc << 6) | v;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        Ok(out)
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn base64_round_trip() {
            for input in [&b""[..], b"f", b"fo", b"foo", b"\xff\x00\x10binary"] {
                assert_eq!(super::decode(&super::encode(input)).unwrap(), input);
            }
            assert_eq!(super::encode(b"foobar"), "Zm9vYmFy");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_json_is_readable_for_text_and_safe_for_binary() {
        let m = CapturedMessage {
            head: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            body: vec![0xff, 0],
            body_truncated: false,
            trailers: Vec::new(),
        };
        let json = serde_json::to_value(&m).unwrap();
        assert_eq!(json["head"], "GET / HTTP/1.1\r\n\r\n");
        assert_eq!(json["body"]["base64"], "/wA=");
        assert_eq!(serde_json::from_value::<CapturedMessage>(json).unwrap(), m);
    }
}
