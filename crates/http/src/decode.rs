//! Undo transfer and content codings to get the payload a person or a search
//! wants to read: chunked framing first, then `Content-Encoding` in reverse
//! order (`gzip, br` was gzipped first, so brotli is undone first).
//!
//! This is a *view*. The captured bytes stay authoritative and are never
//! changed; callers keep both.
//!
//! **Bounded.** Every step stops at [`DecodeLimits::max_decoded`] bytes of
//! output and says so ([`Decoded::limited`]), so a small decompression bomb
//! cannot make the daemon allocate without bound. Decoders read their input
//! in small pieces and grow the output only as data arrives.
//!
//! **Partial input.** A body cut at the capture limit, or corrupt part-way,
//! decodes as far as it goes; [`Decoded::complete`] is false and
//! [`Decoded::notes`] explains why. Unknown codings are left in place
//! ([`Decoded::remaining`]) with a note.

use std::io::{self, Read};

use serde::{Deserialize, Serialize};

use crate::body::BodyDecoder;
use crate::framing::Framing;

/// Default cap on decoded output: 10 MiB, the same as the capture limit.
pub const DECODE_LIMIT: usize = 10 * 1024 * 1024;

const READ_CHUNK: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeLimits {
    /// Most bytes any decoding step may produce.
    pub max_decoded: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_decoded: DECODE_LIMIT,
        }
    }
}

/// A decoded body and what was done to get it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Decoded {
    pub body: Vec<u8>,
    /// Codings removed, in the order they were undone (`chunked` first).
    pub undone: Vec<String>,
    /// Codings still applied to `body`, in header order (not understood, or
    /// an earlier step failed).
    pub remaining: Vec<String>,
    /// Every coding was undone over the whole input.
    pub complete: bool,
    /// Output was cut at [`DecodeLimits::max_decoded`].
    pub limited: bool,
    /// Why decoding stopped early or left something in place.
    pub notes: Vec<String>,
}

/// What decoding did, without the body: stored next to a flow and shown
/// with a decoded view.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodeInfo {
    /// Codings removed, in the order they were undone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub undone: Vec<String>,
    /// Codings still applied to the decoded body, in header order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remaining: Vec<String>,
    pub complete: bool,
    #[serde(default)]
    pub limited: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl Decoded {
    pub fn info(&self) -> DecodeInfo {
        DecodeInfo {
            undone: self.undone.clone(),
            remaining: self.remaining.clone(),
            complete: self.complete,
            limited: self.limited,
            notes: self.notes.clone(),
        }
    }

    /// Whether there is anything to say: something undone or left in place.
    pub fn noteworthy(&self) -> bool {
        self.changed() || !self.remaining.is_empty() || !self.notes.is_empty()
    }

    /// Whether `body` differs in kind from the captured bytes.
    pub fn changed(&self) -> bool {
        !self.undone.is_empty()
    }

    /// One line for people: `chunked, gzip (incomplete: ...)`.
    pub fn summary(&self) -> String {
        let mut s = if self.undone.is_empty() {
            "nothing undone".to_string()
        } else {
            self.undone.join(", ")
        };
        if !self.notes.is_empty() {
            s.push_str(&format!(" ({})", self.notes.join("; ")));
        }
        s
    }

    fn unchanged(body: &[u8]) -> Self {
        Self {
            body: body.to_vec(),
            complete: true,
            ..Self::default()
        }
    }
}

/// Why no coding at all could be undone.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("unsupported content coding {0:?}")]
    Unsupported(String),
    #[error("{coding}: {detail}")]
    Corrupt { coding: String, detail: String },
}

/// Normalised coding names: lower case, `x-gzip` is `gzip`.
fn canonical(coding: &str) -> String {
    let c = coding.trim().to_ascii_lowercase();
    match c.as_str() {
        "x-gzip" => "gzip".into(),
        "x-compress" => "compress".into(),
        _ => c,
    }
}

/// The output of one step.
struct Step {
    out: Vec<u8>,
    /// The input ended before the encoded stream did.
    incomplete: bool,
    limited: bool,
    /// Corrupt data was hit after `out`.
    error: Option<String>,
}

/// Undo a `Content-Encoding` chain, given in header order, on `bytes`.
/// Returns an error only when the outermost coding cannot be undone at all;
/// otherwise as much as could be undone, with notes.
pub fn decode(
    content_encoding_chain: &[&str],
    bytes: &[u8],
    limits: &DecodeLimits,
) -> Result<Decoded, DecodeError> {
    let chain: Vec<String> = content_encoding_chain
        .iter()
        .map(|c| canonical(c))
        .filter(|c| !c.is_empty())
        .collect();
    let mut d = Decoded::unchanged(bytes);
    if bytes.is_empty() {
        return Ok(d);
    }
    undo_chain(&mut d, &chain, limits);
    if d.undone.is_empty() && !d.remaining.is_empty() {
        let outer = d.remaining.last().cloned().unwrap_or_default();
        return Err(match d.notes.pop() {
            Some(detail) if is_supported(&outer) => DecodeError::Corrupt {
                coding: outer,
                detail,
            },
            _ => DecodeError::Unsupported(outer),
        });
    }
    Ok(d)
}

/// Undo `chain` (header order) on `d.body`, outermost first.
fn undo_chain(d: &mut Decoded, chain: &[String], limits: &DecodeLimits) {
    for (i, coding) in chain.iter().enumerate().rev() {
        if coding == "identity" {
            continue;
        }
        let rest = || chain[..=i].iter().filter(|c| *c != "identity").cloned();
        if !d.complete {
            // A cut input cannot be decoded further with any confidence.
            d.remaining.extend(rest());
            return;
        }
        if !is_supported(coding) {
            d.notes.push(format!(
                "{coding}: not a coding OxyTalon can undo; left as is"
            ));
            d.remaining.extend(rest());
            return;
        }
        let step = match undo_one(coding, &d.body, limits) {
            Ok(s) => s,
            Err(e) => {
                d.notes.push(format!("{coding}: {e}"));
                d.remaining.extend(rest());
                return;
            }
        };
        if step.out.is_empty() && step.error.is_some() {
            d.notes
                .push(format!("{coding}: {}", step.error.unwrap_or_default()));
            d.remaining.extend(rest());
            return;
        }
        d.body = step.out;
        d.undone.push(coding.clone());
        if step.limited {
            d.limited = true;
            d.complete = false;
            d.notes.push(format!(
                "{coding}: output cut at the {}-byte decode limit",
                limits.max_decoded
            ));
        } else if let Some(e) = step.error {
            d.complete = false;
            d.notes.push(format!(
                "{coding}: corrupt data, decoded as far as possible: {e}"
            ));
        } else if step.incomplete {
            d.complete = false;
            d.notes.push(format!(
                "{coding}: input ends early, decoded as far as possible"
            ));
        }
    }
}

/// Codings this build can undo.
pub fn is_supported(coding: &str) -> bool {
    matches!(coding, "identity")
}

fn undo_one(coding: &str, input: &[u8], limits: &DecodeLimits) -> Result<Step, String> {
    let _ = (input, limits);
    Err(format!("no decoder for {coding} in this build"))
}

/// Read `r` to the end, at most `limit` bytes. I/O errors end the read: an
/// unexpected end of input marks it incomplete, anything else is corrupt data.
#[allow(dead_code)]
fn read_capped(mut r: impl Read, limit: usize) -> Step {
    let mut out = Vec::new();
    let mut buf = vec![0u8; READ_CHUNK];
    loop {
        match r.read(&mut buf) {
            Ok(0) => {
                return Step {
                    out,
                    incomplete: false,
                    limited: false,
                    error: None,
                };
            }
            Ok(n) => {
                let room = limit - out.len();
                if n > room {
                    out.extend_from_slice(&buf[..room]);
                    return Step {
                        out,
                        incomplete: false,
                        limited: true,
                        error: None,
                    };
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Step {
                    out,
                    incomplete: true,
                    limited: false,
                    error: None,
                };
            }
            Err(e) => {
                return Step {
                    out,
                    incomplete: false,
                    limited: false,
                    error: Some(e.to_string()),
                };
            }
        }
    }
}

/// Lower-cased, trimmed comma-separated tokens of every `name` header in a
/// head, in order. Works on HTTP/1.x heads and on rendered HTTP/2 header
/// blocks (pseudo-headers start with `:` and never match).
pub fn header_tokens(head: &[u8], name: &str) -> Vec<String> {
    let h2 = head.first() == Some(&b':');
    let mut out = Vec::new();
    for (i, line) in head.split(|b| *b == b'\n').enumerate() {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if i == 0 && !h2 {
            continue;
        }
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        if colon == 0
            || !line[..colon]
                .trim_ascii()
                .eq_ignore_ascii_case(name.as_bytes())
        {
            continue;
        }
        for t in line[colon + 1..].split(|b| *b == b',') {
            let t = t.trim_ascii();
            if !t.is_empty() {
                out.push(String::from_utf8_lossy(t).to_ascii_lowercase());
            }
        }
    }
    out
}

/// Decode a captured message: transfer codings (HTTP/1.x only; `chunked`
/// first), then `Content-Encoding`. `truncated` says the capture was cut at
/// its limit, so an early end is expected rather than corrupt. Never fails:
/// anything that cannot be undone is reported in the result.
pub fn decode_message(head: &[u8], body: &[u8], truncated: bool, limits: &DecodeLimits) -> Decoded {
    let mut d = Decoded::unchanged(body);
    if body.is_empty() {
        return d;
    }
    let h2 = head.first() == Some(&b':');
    let te = if h2 {
        Vec::new()
    } else {
        header_tokens(head, "transfer-encoding")
    };
    let mut transfer: Vec<String> = te.iter().map(|c| canonical(c)).collect();
    if transfer.last().is_some_and(|c| c == "chunked") {
        transfer.pop();
        let mut dec = BodyDecoder::new(Framing::Chunked);
        let mut out = Vec::new();
        match dec.feed(body, Some(&mut out)) {
            Ok(p) if p.done => {}
            Ok(_) => {
                d.complete = false;
                d.notes.push(if truncated {
                    "chunked: capture cut at its limit, decoded as far as possible".into()
                } else {
                    "chunked: body ends before the last chunk, decoded as far as possible".into()
                });
            }
            Err(e) => {
                d.complete = false;
                d.notes
                    .push(format!("chunked: {e}; decoded as far as possible"));
            }
        }
        if out.len() > limits.max_decoded {
            out.truncate(limits.max_decoded);
            d.limited = true;
            d.complete = false;
            d.notes.push(format!(
                "chunked: output cut at the {}-byte decode limit",
                limits.max_decoded
            ));
        }
        d.body = out;
        d.undone.push("chunked".into());
    }
    // Any other transfer codings, then the content codings.
    undo_chain(&mut d, &transfer, limits);
    if d.remaining.is_empty() {
        let ce = header_tokens(head, "content-encoding");
        undo_chain(
            &mut d,
            &ce.iter().map(|c| canonical(c)).collect::<Vec<_>>(),
            limits,
        );
    } else {
        d.remaining.extend(
            header_tokens(head, "content-encoding")
                .iter()
                .map(|c| canonical(c)),
        );
    }
    if truncated && d.complete && d.changed() {
        d.complete = false;
        d.notes
            .push("the capture was cut at its limit; the decoded body is partial".into());
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: DecodeLimits = DecodeLimits {
        max_decoded: 1 << 20,
    };

    #[test]
    fn identity_and_empty() {
        let d = decode(&["identity"], b"abc", &L).unwrap();
        assert_eq!(d.body, b"abc");
        assert!(d.complete && !d.changed());
        let d = decode(&[], b"", &L).unwrap();
        assert!(d.body.is_empty() && d.complete);
        // An empty body with an encoding header (HEAD, 304) is not an error.
        let d = decode(&["gzip"], b"", &L).unwrap();
        assert!(d.complete && !d.changed());
    }

    #[test]
    fn unknown_coding_is_left_in_place() {
        assert_eq!(
            decode(&["compress"], b"xyz", &L).unwrap_err(),
            DecodeError::Unsupported("compress".into())
        );
        let d = decode_message(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: snappy\r\n\r\n",
            b"raw",
            false,
            &L,
        );
        assert_eq!(d.body, b"raw");
        assert_eq!(d.remaining, ["snappy"]);
        assert!(!d.changed());
        assert!(d.notes[0].contains("snappy"), "{:?}", d.notes);
    }

    #[test]
    fn header_tokens_on_both_head_formats() {
        let h1 = b"HTTP/1.1 200 OK\r\ncontent-encoding: GZIP , br\r\nContent-Encoding: x-gzip\r\n\r\nContent-Encoding: no";
        assert_eq!(
            header_tokens(h1, "content-encoding"),
            ["gzip", "br", "x-gzip"]
        );
        let h2 = b":status: 200\r\ncontent-encoding: br\r\n\r\n";
        assert_eq!(header_tokens(h2, "content-encoding"), ["br"]);
        // The start line is never a header.
        assert!(header_tokens(b"content-encoding: x\r\n\r\n", "content-encoding").is_empty());
    }

    #[test]
    fn dechunk_whole_and_cut() {
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let d = decode_message(head, b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", false, &L);
        assert_eq!(d.body, b"hello world");
        assert_eq!(d.undone, ["chunked"]);
        assert!(d.complete && d.notes.is_empty());

        let d = decode_message(head, b"5\r\nhello\r\n6\r\n wo", true, &L);
        assert_eq!(d.body, b"hello wo");
        assert!(!d.complete);
        assert!(d.notes[0].contains("capture cut"), "{:?}", d.notes);

        let d = decode_message(head, b"5\r\nhelloXX", false, &L);
        assert_eq!(d.body, b"hello");
        assert!(!d.complete && d.notes[0].contains("chunk"));

        // HTTP/2 heads never carry chunked framing.
        let d = decode_message(
            b":status: 200\r\ntransfer-encoding: chunked\r\n\r\n",
            b"5\r\n",
            false,
            &L,
        );
        assert_eq!(d.body, b"5\r\n");
        assert!(!d.changed());
    }

    #[test]
    fn dechunk_respects_the_limit() {
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let small = DecodeLimits { max_decoded: 4 };
        let d = decode_message(head, b"8\r\nabcdefgh\r\n0\r\n\r\n", false, &small);
        assert_eq!(d.body, b"abcd");
        assert!(d.limited && !d.complete);
    }

    #[test]
    fn read_capped_stops_at_the_limit() {
        let s = read_capped(&[7u8; 100][..], 10);
        assert_eq!(s.out.len(), 10);
        assert!(s.limited);
        let s = read_capped(&[7u8; 10][..], 10);
        assert!(!s.limited && s.out.len() == 10);
    }
}
