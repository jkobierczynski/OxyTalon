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
/// Default cap on codings undone per message (chunked framing not counted).
/// Real traffic uses one, rarely two.
pub const MAX_CODINGS: usize = 4;

const READ_CHUNK: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeLimits {
    /// Most bytes any decoding step may produce.
    pub max_decoded: usize,
    /// Most content or transfer codings undone per message; the rest of a
    /// longer chain is left in place. Chunked framing does not count.
    pub max_codings: usize,
    /// Most bytes all decoding steps of one message may produce together,
    /// so a chain of layers that each expand to `max_decoded` stays bounded.
    pub max_total: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_decoded: DECODE_LIMIT,
            max_codings: MAX_CODINGS,
            max_total: MAX_CODINGS * DECODE_LIMIT,
        }
    }
}

/// What is left of a message's [`DecodeLimits`] while its chain is undone.
struct Budget {
    codings: usize,
    bytes: usize,
}

impl Budget {
    fn new(limits: &DecodeLimits) -> Self {
        Self {
            codings: limits.max_codings,
            bytes: limits.max_total,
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
    undo_chain(&mut d, &chain, limits, &mut Budget::new(limits));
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
fn undo_chain(d: &mut Decoded, chain: &[String], limits: &DecodeLimits, budget: &mut Budget) {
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
        if budget.codings == 0 {
            d.complete = false;
            d.notes.push(format!(
                "chain longer than {} codings; the rest left as is",
                limits.max_codings
            ));
            d.remaining.extend(rest());
            return;
        }
        if budget.bytes == 0 {
            d.complete = false;
            d.notes.push(format!(
                "{}-byte decode limit for the whole message reached; the rest left as is",
                limits.max_total
            ));
            d.remaining.extend(rest());
            return;
        }
        budget.codings -= 1;
        let cap = limits.max_decoded.min(budget.bytes);
        let step = match undo_one(coding, &d.body, cap) {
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
        budget.bytes -= step.out.len();
        d.body = step.out;
        d.undone.push(coding.clone());
        if step.limited {
            d.limited = true;
            d.complete = false;
            d.notes.push(if cap < limits.max_decoded {
                format!(
                    "{coding}: output cut at the {}-byte decode limit for the whole message",
                    limits.max_total
                )
            } else {
                format!(
                    "{coding}: output cut at the {}-byte decode limit",
                    limits.max_decoded
                )
            });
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
    matches!(coding, "identity" | "gzip" | "deflate" | "br" | "zstd")
}

/// Undo one coding, producing at most `max` bytes.
fn undo_one(coding: &str, input: &[u8], max: usize) -> Result<Step, String> {
    Ok(match coding {
        "gzip" => read_capped(flate2::read::MultiGzDecoder::new(input), max),
        "deflate" => {
            // `deflate` means zlib (RFC 9110), but raw DEFLATE is common.
            if is_zlib(input) {
                read_capped(flate2::read::ZlibDecoder::new(input), max)
            } else {
                read_capped(flate2::read::DeflateDecoder::new(input), max)
            }
        }
        "br" => read_capped(
            brotli_decompressor::Decompressor::new(input, READ_CHUNK),
            max,
        ),
        "zstd" => match ruzstd::decoding::StreamingDecoder::new(input) {
            Ok(d) => read_capped(d, max),
            Err(e) => return Err(e.to_string()),
        },
        _ => return Err(format!("no decoder for {coding}")),
    })
}

/// A zlib header: compression method 8 and a valid check value.
fn is_zlib(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] & 0x0f == 8 && (u16::from(b[0]) << 8 | u16::from(b[1])) % 31 == 0
}

/// Read `r` to the end, at most `limit` bytes. I/O errors end the read: an
/// unexpected end of input marks it incomplete, anything else is corrupt data.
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
    // Any other transfer codings, then the content codings, sharing one budget.
    let mut budget = Budget::new(limits);
    undo_chain(&mut d, &transfer, limits, &mut budget);
    if d.remaining.is_empty() {
        let ce = header_tokens(head, "content-encoding");
        undo_chain(
            &mut d,
            &ce.iter().map(|c| canonical(c)).collect::<Vec<_>>(),
            limits,
            &mut budget,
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
        max_codings: MAX_CODINGS,
        max_total: 4 << 20,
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
        let small = DecodeLimits {
            max_decoded: 4,
            ..DecodeLimits::default()
        };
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

    use crate::stored;
    use std::io::Write;

    const TEXT: &[u8] = b"<html>the quick brown fox, the secret password</html>\n";

    /// Real compression (flate2's encoder), not only stored blocks.
    fn gzip_real(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn zlib_real(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn raw_deflate_real(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn every_encoding() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("gzip", stored::gzip(TEXT)),
            ("gzip", gzip_real(TEXT)),
            ("x-gzip", gzip_real(TEXT)),
            ("GZIP", gzip_real(TEXT)),
            ("deflate", stored::zlib(TEXT)),
            ("deflate", zlib_real(TEXT)),
            ("deflate", stored::deflate_raw(TEXT)),
            ("deflate", raw_deflate_real(TEXT)),
            ("br", stored::brotli(TEXT)),
            ("zstd", stored::zstd(TEXT)),
            ("zstd", stored::zstd_rle(b'z', 5)),
            ("identity", TEXT.to_vec()),
        ];
        for (coding, bytes) in cases {
            let d = decode(&[coding], &bytes, &L).unwrap_or_else(|e| panic!("{coding}: {e}"));
            let want: &[u8] = if bytes.len() < 20 && coding == "zstd" {
                b"zzzzz"
            } else {
                TEXT
            };
            assert_eq!(d.body, want, "{coding}");
            assert!(
                d.complete && !d.limited && d.notes.is_empty(),
                "{coding}: {d:?}"
            );
            let canonical = super::canonical(coding);
            if canonical == "identity" {
                assert!(d.undone.is_empty());
            } else {
                assert_eq!(d.undone, [canonical], "{coding}");
            }
        }
        // Several gzip members are one body.
        let two = [gzip_real(b"one "), gzip_real(b"two")].concat();
        assert_eq!(decode(&["gzip"], &two, &L).unwrap().body, b"one two");
        // Large inputs span several stored blocks / meta-blocks.
        let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        for (c, b) in [
            ("gzip", stored::gzip(&big)),
            ("br", stored::brotli(&big)),
            ("zstd", stored::zstd(&big)),
        ] {
            assert_eq!(decode(&[c], &b, &L).unwrap().body, big, "{c}");
        }
    }

    #[test]
    fn chains_undo_in_reverse_order() {
        // `gzip, br`: gzipped first, then brotli.
        let wire = stored::brotli(&gzip_real(TEXT));
        let d = decode(&["gzip", "br"], &wire, &L).unwrap();
        assert_eq!(d.body, TEXT);
        assert_eq!(d.undone, ["br", "gzip"]);
        let wire = stored::zstd(&stored::zlib(&stored::gzip(TEXT)));
        let d = decode(&["gzip", "identity", "deflate", "zstd"], &wire, &L).unwrap();
        assert_eq!(d.body, TEXT);
        assert_eq!(d.undone, ["zstd", "deflate", "gzip"]);
        // Inside an unknown coding: the outer layers are undone, the rest stays.
        let wire = gzip_real(b"opaque");
        let d = decode(&["snappy", "gzip"], &wire, &L).unwrap();
        assert_eq!(
            (d.body.as_slice(), d.undone.as_slice()),
            (&b"opaque"[..], &["gzip".to_string()][..])
        );
        assert_eq!(d.remaining, ["snappy"]);
        assert!(d.notes[0].contains("snappy"));
        // Chunked framing first, then the content codings, from a head.
        let br = stored::brotli(TEXT);
        let mut body = format!("{:x}\r\n", br.len()).into_bytes();
        body.extend_from_slice(&br);
        body.extend_from_slice(b"\r\n0\r\n\r\n");
        let head = b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nTransfer-Encoding: chunked\r\n\r\n";
        let d = decode_message(head, &body, false, &L);
        assert_eq!(d.body, TEXT);
        assert_eq!(d.undone, ["chunked", "br"]);
        // A transfer coding before chunked is undone too.
        let gz = gzip_real(TEXT);
        body = [
            format!("{:x}\r\n", gz.len()).into_bytes(),
            gz,
            b"\r\n0\r\n\r\n".to_vec(),
        ]
        .concat();
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
        let d = decode_message(head, &body, false, &L);
        assert_eq!(d.body, TEXT);
        assert_eq!(d.undone, ["chunked", "gzip"]);
        // HTTP/2: content coding only.
        let d = decode_message(
            b":status: 200\r\ncontent-encoding: gzip\r\n\r\n",
            &gzip_real(TEXT),
            false,
            &L,
        );
        assert_eq!(d.body, TEXT);
    }

    #[test]
    fn corrupt_data_is_reported() {
        for (c, junk) in [
            ("gzip", &b"\x1f\x8b\x08\x00garbage garbage"[..]),
            ("gzip", b"not gzip at all"),
            ("deflate", b"\xff\xff\xff\xff\xff"),
            ("br", b"\xff\xff\xff\xff\xff\xff\xff\xff"),
            ("zstd", b"not zstd"),
        ] {
            match decode(&[c], junk, &L) {
                Err(DecodeError::Corrupt { coding, .. }) => assert_eq!(coding, c),
                Ok(d) => assert!(!d.complete && !d.notes.is_empty(), "{c}: {d:?}"),
                Err(e) => panic!("{c}: {e}"),
            }
        }
        // A bad CRC after good data: the data is kept, the error noted.
        let mut gz = stored::gzip(TEXT);
        let n = gz.len();
        gz[n - 6] ^= 0xff;
        let d = decode(&["gzip"], &gz, &L).unwrap();
        assert_eq!(d.body, TEXT);
        assert!(
            !d.complete && d.notes[0].contains("corrupt"),
            "{:?}",
            d.notes
        );
        // decode_message never fails: the raw body is kept with the reason.
        let head = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n";
        let d = decode_message(head, b"plain text", false, &L);
        assert_eq!(d.body, b"plain text");
        assert!(!d.changed() && d.remaining == ["gzip"] && !d.notes.is_empty());
    }

    /// Small inputs that expand past the cap stop at the cap.
    #[test]
    fn bombs_stop_at_the_limit() {
        let cap = DecodeLimits {
            max_decoded: 1 << 20,
            ..DecodeLimits::default()
        };
        let zeros = vec![0u8; 64 << 20];
        let gz = gzip_real(&zeros);
        assert!(gz.len() < 100 << 10, "{}", gz.len());
        let zst = stored::zstd_rle(0, 64 << 20);
        assert!(zst.len() < 4096, "{}", zst.len());
        // A chain where only the inner layer explodes.
        let br = stored::brotli(&gz);
        for (chain, wire) in [
            (&["gzip"][..], &gz),
            (&["zstd"], &zst),
            (&["gzip", "br"], &br),
        ] {
            let d = decode(chain, wire, &cap).unwrap();
            assert_eq!(d.body.len(), cap.max_decoded, "{chain:?}");
            assert!(d.limited && !d.complete, "{chain:?}");
            assert!(
                d.notes.iter().any(|n| n.contains("decode limit")),
                "{:?}",
                d.notes
            );
        }
        // The default limit is 10 MiB.
        let d = decode(&["zstd"], &zst, &DecodeLimits::default()).unwrap();
        assert_eq!(d.body.len(), DECODE_LIMIT);
    }

    /// A body cut at the capture limit decodes as far as it goes.
    #[test]
    fn truncated_input_decodes_partially() {
        let text: Vec<u8> = (0..200_000u32)
            .flat_map(|i| format!("line {i}\n").into_bytes())
            .collect();
        for (c, full) in [
            ("gzip", gzip_real(&text)),
            ("gzip", stored::gzip(&text)),
            ("deflate", zlib_real(&text)),
            ("br", stored::brotli(&text)),
            ("zstd", stored::zstd(&text)),
        ] {
            let cut = &full[..full.len() / 2];
            let head = format!("HTTP/1.1 200 OK\r\nContent-Encoding: {c}\r\n\r\n");
            let d = decode_message(head.as_bytes(), cut, true, &L);
            assert!(!d.complete, "{c}");
            assert!(d.changed(), "{c}: {d:?}");
            assert!(
                !d.body.is_empty() && d.body.len() < text.len(),
                "{c}: {}",
                d.body.len()
            );
            assert!(text.starts_with(&d.body), "{c}: decoded prefix");
            assert!(!d.notes.is_empty(), "{c}");
        }
    }

    /// A head can list thousands of codings: at most `max_codings` are
    /// undone, and the layers together stay within `max_total`.
    #[test]
    fn long_chains_are_capped() {
        let layers = 6;
        let mut body = TEXT.to_vec();
        for _ in 0..layers {
            body = stored::gzip(&body);
        }
        let chain = vec!["gzip"; 3000].join(", ");
        let head = format!("HTTP/1.1 200 OK\r\nContent-Encoding: {chain}\r\n\r\n");
        let started = std::time::Instant::now();
        let d = decode_message(head.as_bytes(), &body, false, &DecodeLimits::default());
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(d.undone.len(), MAX_CODINGS);
        assert_eq!(d.remaining.len(), 3000 - MAX_CODINGS);
        assert!(!d.complete);
        assert!(
            d.notes
                .iter()
                .any(|n| n.contains("chain longer than 4 codings")),
            "{:?}",
            d.notes
        );
        // Two layers are still gzip around the text.
        let mut rest = d.body;
        for _ in 0..layers - MAX_CODINGS {
            rest = decode(&["gzip"], &rest, &L).unwrap().body;
        }
        assert_eq!(rest, TEXT);
        // The same through `decode`, and chunked framing does not count.
        let tokens = vec!["gzip"; 10];
        let d = decode(&tokens, &body, &L).unwrap();
        assert_eq!(d.undone.len(), MAX_CODINGS);
        let mut chunked = format!("{:x}\r\n", body.len()).into_bytes();
        chunked.extend_from_slice(&body);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        let head = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: {chain}\r\n\r\n"
        );
        let d = decode_message(head.as_bytes(), &chunked, false, &L);
        assert_eq!(d.undone.len(), MAX_CODINGS + 1);
        assert_eq!(d.undone[0], "chunked");

        // Total work: three layers that each fit `max_decoded` but not together.
        let data = vec![b'a'; 900];
        let wire = stored::gzip(&stored::gzip(&stored::gzip(&data)));
        let limits = DecodeLimits {
            max_decoded: 1000,
            max_codings: MAX_CODINGS,
            max_total: 2000,
        };
        let d = decode(&["gzip", "gzip", "gzip"], &wire, &limits).unwrap();
        assert_eq!(d.undone.len(), 3);
        assert!(d.limited && !d.complete);
        assert_eq!(d.body.len(), 2000 - 946 - 923);
        assert!(
            d.notes.iter().any(|n| n.contains("for the whole message")),
            "{:?}",
            d.notes
        );
        // With the budget spent, further layers are left in place.
        let limits = DecodeLimits {
            max_total: 946 + 923,
            ..limits
        };
        let d = decode(&["gzip", "gzip", "gzip"], &wire, &limits).unwrap();
        assert_eq!(d.undone.len(), 2);
        assert_eq!(d.remaining, ["gzip"]);
    }
}
