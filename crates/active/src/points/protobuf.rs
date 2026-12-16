//! Protocol Buffers insertion points: the string and number fields of a
//! gRPC or bare protobuf request body, found without a schema.
//!
//! The body is read with `oxytalon_grpc`'s schema-less wire decoder
//! (`raw::decode`, which keeps every field's byte range): gRPC and gRPC-Web
//! bodies frame by frame (compressed and trailer frames left alone, at most
//! [`MAX_FRAMES`]), `application/x-protobuf` bodies as one message. Text
//! fields and varints become points, nested messages are followed. A point's
//! name is its field-number path (`2.1`, `3[1]` for the second of a repeated
//! field). Injecting replaces only the field's bytes and rewrites the length
//! prefixes of the messages around it and of its gRPC frame, so every other
//! byte of the body is sent as it was.
//!
//! A number field takes a number as a varint; any other payload is sent as
//! a length-delimited string in the same field number (the server's parser
//! sees a type mismatch, which is itself a probe).

use std::collections::HashMap;

use oxytalon_grpc::frame::{ContentType, Wire, split_frames};
use oxytalon_grpc::raw::{Field, RawValue, WireType, decode, put_varint};

/// Largest body read for points.
pub(super) const MAX_BODY: usize = 1 << 20;
/// Most insertion points made for one request.
pub(super) const MAX_POINTS: usize = 256;
/// Most gRPC frames read from one body.
pub(super) const MAX_FRAMES: usize = 32;

/// How a protobuf body is carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Carried {
    /// gRPC or gRPC-Web frames (5-byte prefix per message).
    Framed,
    /// One bare message (`application/x-protobuf` and friends).
    Bare,
}

/// The way a request body with this (lower-cased) content type carries
/// protobuf, if it does. gRPC-Web text (base64) is not attacked.
pub(super) fn carried(content_type: &str) -> Option<Carried> {
    if let Some(ct) = ContentType::parse(content_type) {
        return (ct.is_proto() && ct.wire != Wire::GrpcWebText).then_some(Carried::Framed);
    }
    let base = content_type.split(';').next().unwrap_or("").trim();
    matches!(
        base,
        "application/x-protobuf"
            | "application/protobuf"
            | "application/x-google-protobuf"
            | "application/vnd.google.protobuf"
    )
    .then_some(Carried::Bare)
}

/// One step of a point's path: a field, with its value's byte range in the
/// body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Step {
    pub(super) number: u32,
    pub(super) wire: WireType,
    pub(super) at: usize,
    pub(super) len: usize,
}

/// A point found in a body.
pub(super) struct Found {
    /// Index of its message among the body's frames, when the body has
    /// more than one.
    pub(super) message: Option<usize>,
    /// Offset of its frame's prefix in the body (framed bodies only).
    pub(super) frame: Option<usize>,
    pub(super) name: String,
    pub(super) value: String,
    /// The enclosing fields, outermost first, then the field itself.
    pub(super) path: Vec<Step>,
}

/// The points of a body.
pub(super) fn points(body: &[u8], how: Carried, max: usize) -> Vec<Found> {
    let mut out = Vec::new();
    if body.len() > MAX_BODY || max == 0 {
        return out;
    }
    let limits = oxytalon_grpc::Limits {
        max_message: MAX_BODY,
        max_messages: MAX_FRAMES,
        ..Default::default()
    };
    match how {
        Carried::Bare => message_points(body, 0, None, None, &mut out, max),
        Carried::Framed => {
            let frames = split_frames(body, &limits);
            let messages: Vec<_> = frames
                .frames
                .iter()
                .filter(|f| !f.compressed() && !f.trailer())
                .collect();
            let many = messages.len() > 1;
            for (i, f) in messages.into_iter().enumerate() {
                let start = f.offset + 5;
                message_points(
                    &body[start..start + f.len],
                    start,
                    many.then_some(i),
                    Some(f.offset),
                    &mut out,
                    max,
                );
            }
        }
    }
    out
}

fn message_points(
    bytes: &[u8],
    base: usize,
    message: Option<usize>,
    frame: Option<usize>,
    out: &mut Vec<Found>,
    max: usize,
) {
    let limits = oxytalon_grpc::Limits {
        max_message: MAX_BODY,
        max_messages: MAX_FRAMES,
        max_depth: 32,
        max_fields: 100_000,
    };
    let Ok(fields) = decode(bytes, &limits) else {
        return;
    };
    let mut cx = Walk {
        base,
        message,
        frame,
        out,
        max,
        chain: Vec::new(),
    };
    cx.fields(&fields, "");
}

struct Walk<'a> {
    base: usize,
    message: Option<usize>,
    frame: Option<usize>,
    out: &'a mut Vec<Found>,
    max: usize,
    chain: Vec<Step>,
}

impl Walk<'_> {
    fn fields(&mut self, fields: &[Field], prefix: &str) {
        let mut total: HashMap<u32, usize> = HashMap::new();
        for f in fields {
            *total.entry(f.number).or_default() += 1;
        }
        let mut seen: HashMap<u32, usize> = HashMap::new();
        for f in fields {
            if self.out.len() >= self.max {
                return;
            }
            let k = seen.entry(f.number).or_default();
            let name = if total[&f.number] > 1 {
                format!("{prefix}{}[{k}]", f.number)
            } else {
                format!("{prefix}{}", f.number)
            };
            *k += 1;
            let step = Step {
                number: f.number,
                wire: f.wire,
                at: self.base + f.at,
                len: f.len,
            };
            let leaf = match &f.value {
                RawValue::String { value } => Some(value.clone()),
                RawValue::Varint { signed, .. } => Some(signed.to_string()),
                RawValue::Message { fields } | RawValue::Group { fields } => {
                    self.chain.push(step.clone());
                    self.fields(fields, &format!("{name}."));
                    self.chain.pop();
                    None
                }
                _ => None,
            };
            if let Some(value) = leaf {
                let mut path = self.chain.clone();
                path.push(step);
                self.out.push(Found {
                    message: self.message,
                    frame: self.frame,
                    name,
                    value,
                    path,
                });
            }
        }
    }
}

/// Where the varint that ends just before `at` starts (a length prefix,
/// which always follows a tag whose last byte has its high bit clear).
fn varint_start(body: &[u8], at: usize) -> Option<usize> {
    if at == 0 || body.get(at - 1)? & 0x80 != 0 {
        return None;
    }
    let mut j = at - 1;
    while j > 0 && body[j - 1] & 0x80 != 0 && at - j < 10 {
        j -= 1;
    }
    Some(j)
}

fn read_varint(bytes: &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for (i, b) in bytes.iter().enumerate().take(10) {
        v |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return (i + 1 == bytes.len()).then_some(v);
        }
    }
    None
}

fn varint(v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    put_varint(v, &mut out);
    out
}

/// A payload as a varint, when it is a number (or `true`/`false`).
fn number(value: &str) -> Option<u64> {
    match value {
        "true" => Some(1),
        "false" => Some(0),
        v => v
            .parse::<i64>()
            .map(|n| n as u64)
            .ok()
            .or_else(|| v.parse::<u64>().ok()),
    }
}

/// The body with the field at the end of `path` set to `value`, its
/// enclosing length prefixes and frame prefix rewritten. `None` when the
/// bytes are not as the path says (the caller sends the body unchanged).
pub(super) fn inject(
    body: &[u8],
    frame: Option<usize>,
    path: &[Step],
    value: &str,
) -> Option<Vec<u8>> {
    let (leaf, outer) = path.split_last()?;
    if leaf.at + leaf.len > body.len() {
        return None;
    }
    let (start, end, repl) = match leaf.wire {
        WireType::Len => {
            let start = varint_start(body, leaf.at)?;
            if read_varint(&body[start..leaf.at])? != leaf.len as u64 {
                return None;
            }
            let mut repl = varint(value.len() as u64);
            repl.extend_from_slice(value.as_bytes());
            (start, leaf.at + leaf.len, repl)
        }
        WireType::Varint => match number(value) {
            Some(n) => (leaf.at, leaf.at + leaf.len, varint(n)),
            None => {
                let tag = varint(u64::from(leaf.number) << 3);
                let start = leaf.at.checked_sub(tag.len())?;
                if body[start..leaf.at] != tag[..] {
                    return None;
                }
                let mut repl = varint(u64::from(leaf.number) << 3 | 2);
                put_varint(value.len() as u64, &mut repl);
                repl.extend_from_slice(value.as_bytes());
                (start, leaf.at + leaf.len, repl)
            }
        },
        _ => return None,
    };
    let mut delta = repl.len() as i64 - (end - start) as i64;
    let mut edits = vec![(start, end, repl)];
    for anc in outer.iter().rev() {
        if anc.wire != WireType::Len {
            continue;
        }
        let lp = varint_start(body, anc.at)?;
        if read_varint(&body[lp..anc.at])? != anc.len as u64 {
            return None;
        }
        let new_len = u64::try_from(anc.len as i64 + delta).ok()?;
        let prefix = varint(new_len);
        delta += prefix.len() as i64 - (anc.at - lp) as i64;
        edits.push((lp, anc.at, prefix));
    }
    if let Some(off) = frame {
        let old = body.get(off + 1..off + 5)?;
        let old = u32::from_be_bytes([old[0], old[1], old[2], old[3]]);
        let new = u32::try_from(i64::from(old) + delta).ok()?;
        edits.push((off + 1, off + 5, new.to_be_bytes().to_vec()));
    }
    edits.sort_by_key(|e| std::cmp::Reverse(e.0));
    let mut out = body.to_vec();
    for (s, e, r) in edits {
        out.splice(s..e, r);
    }
    Some(out)
}
