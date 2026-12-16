//! gRPC message framing (the 5-byte length prefix), message compression,
//! gRPC-Web (binary and base64 text, trailers carried in the body) and the
//! status a call ends with.

use std::io::Read;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use serde::Serialize;

use crate::Limits;

/// Flag bit of a compressed message.
pub const FLAG_COMPRESSED: u8 = 0x01;
/// Flag bit of a gRPC-Web trailer frame.
pub const FLAG_TRAILER: u8 = 0x80;

/// How a body is carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Wire {
    /// `application/grpc`: HTTP/2, status in the HTTP trailers.
    Grpc,
    /// `application/grpc-web`: frames as is, trailers in a final frame.
    GrpcWeb,
    /// `application/grpc-web-text`: the gRPC-Web body in base64.
    GrpcWebText,
}

impl Wire {
    pub fn as_str(self) -> &'static str {
        match self {
            Wire::Grpc => "grpc",
            Wire::GrpcWeb => "grpc-web",
            Wire::GrpcWebText => "grpc-web-text",
        }
    }

    pub fn parse(name: &str) -> Option<Wire> {
        match name {
            "grpc" => Some(Wire::Grpc),
            "grpc-web" => Some(Wire::GrpcWeb),
            "grpc-web-text" => Some(Wire::GrpcWebText),
            _ => None,
        }
    }

    /// The content type a body of this wire and protobuf codec carries.
    pub fn content_type(self) -> &'static str {
        match self {
            Wire::Grpc => "application/grpc",
            Wire::GrpcWeb => "application/grpc-web+proto",
            Wire::GrpcWebText => "application/grpc-web-text+proto",
        }
    }
}

/// A gRPC content type: how it is carried and the message codec
/// (`proto` unless the subtype names another, such as `json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContentType {
    pub wire: Wire,
    pub codec: String,
}

impl ContentType {
    /// Reads a `Content-Type` value; `None` when it is not gRPC.
    pub fn parse(value: &str) -> Option<ContentType> {
        let base = value
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let rest = base.strip_prefix("application/")?;
        let (kind, codec) = match rest.split_once('+') {
            Some((k, c)) => (k, c.to_string()),
            None => (rest, "proto".to_string()),
        };
        let wire = match kind {
            "grpc" => Wire::Grpc,
            "grpc-web" => Wire::GrpcWeb,
            "grpc-web-text" => Wire::GrpcWebText,
            _ => return None,
        };
        if codec.is_empty() {
            return None;
        }
        Some(ContentType { wire, codec })
    }

    /// Whether messages are Protocol Buffers.
    pub fn is_proto(&self) -> bool {
        self.codec == "proto"
    }
}

/// One frame of a body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Frame {
    pub flags: u8,
    /// Offset of the frame (its prefix) in the framed bytes.
    pub offset: usize,
    /// The payload as carried (still compressed when the flag says so).
    #[serde(skip)]
    pub data: Vec<u8>,
    pub len: usize,
}

impl Frame {
    pub fn compressed(&self) -> bool {
        self.flags & FLAG_COMPRESSED != 0
    }

    pub fn trailer(&self) -> bool {
        self.flags & FLAG_TRAILER != 0
    }
}

/// The frames of a body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Frames {
    pub frames: Vec<Frame>,
    /// Bytes at the end that do not make a whole frame (a body cut at
    /// capture, or not gRPC at all).
    pub leftover: usize,
    pub notes: Vec<String>,
}

/// Splits framed bytes into frames. Never fails: what cannot be read is
/// counted in `leftover` and said in `notes`.
pub fn split_frames(bytes: &[u8], limits: &Limits) -> Frames {
    let mut out = Frames::default();
    let mut at = 0;
    while at < bytes.len() {
        if out.frames.len() >= limits.max_messages {
            out.notes
                .push(format!("stopped after {} messages", limits.max_messages));
            out.leftover = bytes.len() - at;
            return out;
        }
        if bytes.len() - at < 5 {
            out.notes.push(format!(
                "{} bytes at offset {at} are not a whole frame prefix",
                bytes.len() - at
            ));
            out.leftover = bytes.len() - at;
            return out;
        }
        let flags = bytes[at];
        let len = u32::from_be_bytes([bytes[at + 1], bytes[at + 2], bytes[at + 3], bytes[at + 4]])
            as usize;
        if len > limits.max_message {
            out.notes.push(format!(
                "frame at offset {at} declares {len} bytes, over the {} byte limit",
                limits.max_message
            ));
            out.leftover = bytes.len() - at;
            return out;
        }
        let start = at + 5;
        if bytes.len() - start < len {
            out.notes.push(format!(
                "frame at offset {at} declares {len} bytes but {} remain (cut?)",
                bytes.len() - start
            ));
            out.leftover = bytes.len() - at;
            return out;
        }
        if flags & !(FLAG_COMPRESSED | FLAG_TRAILER) != 0 {
            out.notes.push(format!(
                "frame at offset {at} has unknown flags {flags:#04x}"
            ));
        }
        out.frames.push(Frame {
            flags,
            offset: at,
            data: bytes[start..start + len].to_vec(),
            len,
        });
        at = start + len;
    }
    out
}

/// One framed message: the 5-byte prefix and the payload.
pub fn frame(flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(flags);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Frames messages for `wire`: each one compressed with `encoding` when
/// given (`gzip`, `deflate`), then a trailer frame for gRPC-Web when
/// `trailers` are given, all in base64 for gRPC-Web text.
pub fn encode_body(
    wire: Wire,
    messages: &[Vec<u8>],
    encoding: Option<&str>,
    trailers: Option<&[(String, String)]>,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for m in messages {
        match encoding {
            None | Some("identity") => out.extend(frame(0, m)),
            Some(enc) => out.extend(frame(FLAG_COMPRESSED, &compress(m, enc)?)),
        }
    }
    if let Some(t) = trailers
        && wire != Wire::Grpc
    {
        out.extend(frame(FLAG_TRAILER, &render_trailers(t)));
    }
    if wire == Wire::GrpcWebText {
        out = STANDARD.encode(&out).into_bytes();
    }
    Ok(out)
}

/// Compresses a message with a `grpc-encoding`.
pub fn compress(data: &[u8], encoding: &str) -> Result<Vec<u8>, String> {
    use std::io::Write;
    match encoding.trim().to_ascii_lowercase().as_str() {
        "identity" => Ok(data.to_vec()),
        "gzip" => {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(data).map_err(|e| e.to_string())?;
            e.finish().map_err(|e| e.to_string())
        }
        "deflate" => {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(data).map_err(|e| e.to_string())?;
            e.finish().map_err(|e| e.to_string())
        }
        other => Err(format!("unsupported grpc-encoding {other}")),
    }
}

/// Undoes a `grpc-encoding`, producing at most `limit` bytes.
pub fn decompress(data: &[u8], encoding: &str, limit: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let read = match encoding.trim().to_ascii_lowercase().as_str() {
        "identity" | "" => return Ok(data.to_vec()),
        "gzip" => flate2::read::GzDecoder::new(data)
            .take(limit as u64 + 1)
            .read_to_end(&mut out),
        "deflate" => flate2::read::ZlibDecoder::new(data)
            .take(limit as u64 + 1)
            .read_to_end(&mut out),
        other => return Err(format!("unsupported grpc-encoding {other}")),
    };
    read.map_err(|e| format!("{encoding}: {e}"))?;
    if out.len() > limit {
        return Err(format!(
            "decompressed message is over the {limit} byte limit"
        ));
    }
    Ok(out)
}

/// Decodes a gRPC-Web text body: base64, possibly several padded chunks one
/// after another (each flush of a stream), white space ignored.
pub fn decode_web_text(body: &[u8]) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = body
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < clean.len() {
        if clean[i] == b'=' {
            let mut end = i;
            while end < clean.len() && clean[end] == b'=' {
                end += 1;
            }
            decode_chunk(&clean[start..end], &mut out, start)?;
            start = end;
            i = end;
        } else {
            i += 1;
        }
    }
    if start < clean.len() {
        decode_chunk(&clean[start..], &mut out, start)?;
    }
    Ok(out)
}

fn decode_chunk(chunk: &[u8], out: &mut Vec<u8>, at: usize) -> Result<(), String> {
    let trimmed: Vec<u8> = chunk.iter().copied().filter(|b| *b != b'=').collect();
    let decoded = STANDARD_NO_PAD
        .decode(&trimmed)
        .map_err(|e| format!("grpc-web-text base64 at character {at}: {e}"))?;
    out.extend(decoded);
    Ok(())
}

/// Reads a trailer block (`name: value` lines, CRLF or LF) into pairs with
/// lower-case names. Lines without a colon are left out.
pub fn parse_trailers(block: &[u8]) -> Vec<(String, String)> {
    String::from_utf8_lossy(block)
        .lines()
        .filter_map(|l| {
            let l = l.trim_end_matches('\r');
            let (n, v) = l.split_once(':')?;
            let n = n.trim();
            if n.is_empty() {
                return None;
            }
            Some((n.to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect()
}

/// Renders trailers as a gRPC-Web trailer frame payload (`name:value\r\n`).
pub fn render_trailers(trailers: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (n, v) in trailers {
        out.extend_from_slice(n.to_ascii_lowercase().as_bytes());
        out.push(b':');
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// The status a call ended with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Status {
    pub code: u32,
    /// `OK`, `NOT_FOUND`, ... (`UNKNOWN_CODE` past 16).
    pub name: &'static str,
    /// `grpc-message`, percent-decoded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Whether rich error details (`grpc-status-details-bin`) were sent.
    pub details: bool,
}

const CODES: [&str; 17] = [
    "OK",
    "CANCELLED",
    "UNKNOWN",
    "INVALID_ARGUMENT",
    "DEADLINE_EXCEEDED",
    "NOT_FOUND",
    "ALREADY_EXISTS",
    "PERMISSION_DENIED",
    "RESOURCE_EXHAUSTED",
    "FAILED_PRECONDITION",
    "ABORTED",
    "OUT_OF_RANGE",
    "UNIMPLEMENTED",
    "INTERNAL",
    "UNAVAILABLE",
    "DATA_LOSS",
    "UNAUTHENTICATED",
];

/// The name of a status code.
pub fn code_name(code: u32) -> &'static str {
    CODES.get(code as usize).copied().unwrap_or("UNKNOWN_CODE")
}

/// The status from trailers (or, for a trailers-only answer, from the
/// response headers): `None` without `grpc-status`.
pub fn status(headers: &[(String, String)]) -> Option<Status> {
    let get = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let code: u32 = get("grpc-status")?.trim().parse().ok()?;
    Some(Status {
        code,
        name: code_name(code),
        message: get("grpc-message").map(percent_decode),
        details: get("grpc-status-details-bin").is_some(),
    })
}

/// Percent-decodes a `grpc-message` (invalid escapes are kept as written).
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}
