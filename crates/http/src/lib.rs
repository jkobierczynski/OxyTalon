//! HTTP/1.x for OxyTalon: the raw bytes as seen on the wire, and a parsed
//! view derived from them.
//!
//! Standard HTTP libraries normalise headers and reject malformed input. A
//! testing proxy must instead forward exactly what it received, and tell the
//! tester what was unusual about it. So this crate:
//!
//! - parses heads leniently, keeping the raw bytes and exposing the parts as
//!   offsets into them ([`head`]);
//! - records parser-differential indicators as [`Anomaly`] values (bare LF,
//!   obsolete folding, conflicting `Content-Length`, non-standard
//!   `Transfer-Encoding`, ...);
//! - decides message framing per RFC 9112 section 6.3 ([`framing`]);
//! - finds where a body ends without changing its bytes ([`body`]);
//! - forwards heads and bodies between async streams, capturing up to a
//!   limit ([`io`]);
//! - tells connection failures apart (closed, reset, TLS, ...) ([`failure`]);
//! - undoes chunked framing and content codings for reading and search,
//!   bounded and without touching the captured bytes ([`decode`]);
//! - builds uncompressed but valid gzip/deflate/br/zstd streams for test
//!   fixtures ([`stored`]);
//! - converts to the flow model and builds requests from parts ([`capture`]).

pub mod body;
pub mod capture;
pub mod curl;
pub mod decode;
pub mod failure;
pub mod framing;
pub mod head;
pub mod io;
pub mod paste;
pub mod stored;
pub mod ws;

pub use body::{BodyDecoder, Progress};
pub use decode::{DecodeInfo, DecodeLimits, Decoded, decode_message};
pub use framing::{Framing, request_framing, response_framing};
pub use head::{Anomaly, Header, Limits, Parsed, RequestHead, ResponseHead, Version};

/// Errors from parsing and forwarding.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("message head is larger than the {limit}-byte limit")]
    HeadTooLarge { limit: usize },
    #[error("invalid start line: {0}")]
    InvalidStartLine(String),
    #[error("invalid Content-Length")]
    InvalidContentLength,
    #[error("conflicting Content-Length values")]
    ConflictingContentLength,
    #[error("request Transfer-Encoding does not end in chunked")]
    UnsupportedTransferEncoding,
    #[error("invalid chunked body: {0}")]
    InvalidChunk(&'static str),
    #[error("connection closed before the message was complete")]
    UnexpectedEof,
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
}

impl From<HttpError> for oxytalon_model::Error {
    fn from(e: HttpError) -> Self {
        match e {
            HttpError::Io(_) | HttpError::UnexpectedEof => {
                oxytalon_model::Error::internal(e.to_string())
            }
            _ => oxytalon_model::Error::invalid(e.to_string()),
        }
    }
}
