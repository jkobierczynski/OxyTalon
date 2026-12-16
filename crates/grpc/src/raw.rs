//! A Protocol Buffers wire decoder that needs no schema, like
//! `protoc --decode_raw`: field numbers, wire types and values, with a guess
//! at what each length-delimited field holds (text, a nested message, or
//! bytes, which are also read as packed varints when they can be). Every
//! field keeps the byte range of its value, so a value can be replaced and
//! the message re-encoded with its lengths fixed ([`encode`]).

use serde::Serialize;

use crate::Limits;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WireType {
    Varint,
    I64,
    Len,
    Group,
    I32,
}

impl WireType {
    fn from_bits(bits: u64) -> Option<(WireType, bool)> {
        Some(match bits {
            0 => (WireType::Varint, false),
            1 => (WireType::I64, false),
            2 => (WireType::Len, false),
            3 => (WireType::Group, false),
            4 => (WireType::Group, true),
            5 => (WireType::I32, false),
            _ => return None,
        })
    }

    fn bits(self) -> u64 {
        match self {
            WireType::Varint => 0,
            WireType::I64 => 1,
            WireType::Len => 2,
            WireType::Group => 3,
            WireType::I32 => 5,
        }
    }
}

/// One field of a message.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Field {
    pub number: u32,
    pub wire: WireType,
    /// Where its value starts and how long it is, in the bytes given to
    /// [`decode`] (for a nested message, in the outermost bytes).
    pub at: usize,
    pub len: usize,
    pub value: RawValue,
}

/// A field's value, with the decoder's guess for length-delimited ones.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RawValue {
    /// A varint: unsigned, as a signed two's-complement number, and
    /// zigzag-decoded (`sint32`/`sint64`).
    Varint {
        value: u64,
        signed: i64,
        zigzag: i64,
    },
    I64 {
        bits: u64,
        double: f64,
    },
    I32 {
        bits: u32,
        float: f32,
    },
    /// Printable UTF-8 text.
    String {
        value: String,
    },
    /// Read cleanly as a message.
    Message {
        fields: Vec<Field>,
    },
    /// Anything else; `packed` when the bytes are a run of varints.
    Bytes {
        #[serde(serialize_with = "hex_bytes")]
        value: Vec<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        packed: Option<Vec<u64>>,
    },
    /// A (deprecated) group.
    Group {
        fields: Vec<Field>,
    },
}

fn hex_bytes<S: serde::Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
    let mut out = String::with_capacity(b.len() * 2);
    for x in b {
        out.push_str(&format!("{x:02x}"));
    }
    s.serialize_str(&out)
}

/// Why bytes are not a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawError {
    pub offset: usize,
    pub reason: String,
}

impl std::fmt::Display for RawError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} at byte {}", self.reason, self.offset)
    }
}

/// Decodes a message without a schema.
pub fn decode(bytes: &[u8], limits: &Limits) -> Result<Vec<Field>, RawError> {
    let mut budget = limits.max_fields;
    let mut r = Reader {
        bytes,
        pos: 0,
        end: bytes.len(),
    };
    r.fields(0, limits.max_depth, &mut budget, None)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    end: usize,
}

impl Reader<'_> {
    fn err(&self, offset: usize, reason: impl Into<String>) -> RawError {
        RawError {
            offset,
            reason: reason.into(),
        }
    }

    fn varint(&mut self) -> Result<u64, RawError> {
        let start = self.pos;
        let mut v: u64 = 0;
        for i in 0..10 {
            if self.pos >= self.end {
                return Err(self.err(start, "truncated varint"));
            }
            let b = self.bytes[self.pos];
            self.pos += 1;
            if i == 9 && b > 1 {
                return Err(self.err(start, "varint over 64 bits"));
            }
            v |= u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(self.err(start, "varint over 10 bytes"))
    }

    fn take(&mut self, n: usize) -> Result<usize, RawError> {
        if self.end - self.pos < n {
            return Err(self.err(
                self.pos,
                format!("needs {n} bytes, {} left", self.end - self.pos),
            ));
        }
        let at = self.pos;
        self.pos += n;
        Ok(at)
    }

    /// Fields until the end, or until the end tag of group `group`.
    fn fields(
        &mut self,
        depth: usize,
        max_depth: usize,
        budget: &mut usize,
        group: Option<u32>,
    ) -> Result<Vec<Field>, RawError> {
        let mut out = Vec::new();
        while self.pos < self.end {
            let tag_at = self.pos;
            let tag = self.varint()?;
            let number = tag >> 3;
            if number == 0 || number > 0x1fff_ffff {
                return Err(self.err(tag_at, format!("invalid field number {number}")));
            }
            let number = number as u32;
            let Some((wire, end_group)) = WireType::from_bits(tag & 7) else {
                return Err(self.err(tag_at, format!("invalid wire type {}", tag & 7)));
            };
            if end_group {
                return match group {
                    Some(g) if g == number => Ok(out),
                    _ => Err(self.err(tag_at, format!("unexpected end of group {number}"))),
                };
            }
            if *budget == 0 {
                return Err(self.err(tag_at, "too many fields"));
            }
            *budget -= 1;
            let (at, len, value) = match wire {
                WireType::Varint => {
                    let at = self.pos;
                    let value = self.varint()?;
                    (
                        at,
                        self.pos - at,
                        RawValue::Varint {
                            value,
                            signed: value as i64,
                            zigzag: ((value >> 1) as i64) ^ -((value & 1) as i64),
                        },
                    )
                }
                WireType::I64 => {
                    let at = self.take(8)?;
                    let mut b = [0u8; 8];
                    b.copy_from_slice(&self.bytes[at..at + 8]);
                    let bits = u64::from_le_bytes(b);
                    (
                        at,
                        8,
                        RawValue::I64 {
                            bits,
                            double: f64::from_bits(bits),
                        },
                    )
                }
                WireType::I32 => {
                    let at = self.take(4)?;
                    let mut b = [0u8; 4];
                    b.copy_from_slice(&self.bytes[at..at + 4]);
                    let bits = u32::from_le_bytes(b);
                    (
                        at,
                        4,
                        RawValue::I32 {
                            bits,
                            float: f32::from_bits(bits),
                        },
                    )
                }
                WireType::Len => {
                    let len_at = self.pos;
                    let n = self.varint()?;
                    let n = usize::try_from(n)
                        .ok()
                        .filter(|n| *n <= self.end - self.pos)
                        .ok_or_else(|| self.err(len_at, format!("length {n} past the end")))?;
                    let at = self.take(n)?;
                    (at, n, self.guess(at, n, depth, max_depth, budget))
                }
                WireType::Group => {
                    if depth >= max_depth {
                        return Err(self.err(tag_at, "nested too deep"));
                    }
                    let at = self.pos;
                    let fields = self.fields(depth + 1, max_depth, budget, Some(number))?;
                    (at, self.pos - at, RawValue::Group { fields })
                }
            };
            out.push(Field {
                number,
                wire,
                at,
                len,
                value,
            });
        }
        match group {
            Some(g) => Err(self.err(self.pos, format!("group {g} not ended"))),
            None => Ok(out),
        }
    }

    fn guess(
        &self,
        at: usize,
        len: usize,
        depth: usize,
        max_depth: usize,
        budget: &mut usize,
    ) -> RawValue {
        let bytes = &self.bytes[at..at + len];
        if let Ok(s) = std::str::from_utf8(bytes)
            && printable(s)
        {
            return RawValue::String {
                value: s.to_string(),
            };
        }
        if !bytes.is_empty() && depth < max_depth {
            let mut sub = Reader {
                bytes: self.bytes,
                pos: at,
                end: at + len,
            };
            let mut trial = *budget;
            if let Ok(fields) = sub.fields(depth + 1, max_depth, &mut trial, None) {
                *budget = trial;
                return RawValue::Message { fields };
            }
        }
        RawValue::Bytes {
            value: bytes.to_vec(),
            packed: packed(bytes),
        }
    }
}

/// Printable text: no control characters but tab, CR and LF.
fn printable(s: &str) -> bool {
    s.chars()
        .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
}

/// The bytes as a run of varints, when they are one (at most 1024).
fn packed(bytes: &[u8]) -> Option<Vec<u64>> {
    if bytes.is_empty() {
        return None;
    }
    let mut r = Reader {
        bytes,
        pos: 0,
        end: bytes.len(),
    };
    let mut out = Vec::new();
    while r.pos < r.end {
        if out.len() >= 1024 {
            return None;
        }
        out.push(r.varint().ok()?);
    }
    Some(out)
}

/// Encodes fields back to bytes, lengths computed from the values.
pub fn encode(fields: &[Field]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        encode_field(f, &mut out);
    }
    out
}

fn encode_field(f: &Field, out: &mut Vec<u8>) {
    let tag = |w: u64, out: &mut Vec<u8>| put_varint(u64::from(f.number) << 3 | w, out);
    match &f.value {
        RawValue::Varint { value, .. } => {
            tag(0, out);
            put_varint(*value, out);
        }
        RawValue::I64 { bits, .. } => {
            tag(1, out);
            out.extend_from_slice(&bits.to_le_bytes());
        }
        RawValue::I32 { bits, .. } => {
            tag(5, out);
            out.extend_from_slice(&bits.to_le_bytes());
        }
        RawValue::String { value } => {
            tag(2, out);
            put_varint(value.len() as u64, out);
            out.extend_from_slice(value.as_bytes());
        }
        RawValue::Bytes { value, .. } => {
            tag(2, out);
            put_varint(value.len() as u64, out);
            out.extend_from_slice(value);
        }
        RawValue::Message { fields } => {
            let inner = encode(fields);
            tag(2, out);
            put_varint(inner.len() as u64, out);
            out.extend(inner);
        }
        RawValue::Group { fields } => {
            tag(WireType::Group.bits(), out);
            for g in fields {
                encode_field(g, out);
            }
            tag(4, out);
        }
    }
}

/// Appends a varint.
pub fn put_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// The fields as `protoc --decode_raw` prints them.
pub fn to_text(fields: &[Field]) -> String {
    let mut out = String::new();
    text(fields, 0, &mut out);
    out
}

fn text(fields: &[Field], indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    for f in fields {
        match &f.value {
            RawValue::Varint { value, .. } => {
                out.push_str(&format!("{pad}{}: {value}\n", f.number))
            }
            RawValue::I64 { bits, .. } => {
                out.push_str(&format!("{pad}{}: 0x{bits:016x}\n", f.number))
            }
            RawValue::I32 { bits, .. } => {
                out.push_str(&format!("{pad}{}: 0x{bits:08x}\n", f.number))
            }
            RawValue::String { value } => out.push_str(&format!(
                "{pad}{}: \"{}\"\n",
                f.number,
                escape(value.as_bytes())
            )),
            RawValue::Bytes { value, .. } => {
                out.push_str(&format!("{pad}{}: \"{}\"\n", f.number, escape(value)))
            }
            RawValue::Message { fields } | RawValue::Group { fields } => {
                out.push_str(&format!("{pad}{} {{\n", f.number));
                text(fields, indent + 1, out);
                out.push_str(&format!("{pad}}}\n"));
            }
        }
    }
}

/// C-style escaping as protoc prints strings.
fn escape(b: &[u8]) -> String {
    let mut out = String::new();
    match std::str::from_utf8(b) {
        Ok(s) if printable(s) => {
            for c in s.chars() {
                match c {
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    c => out.push(c),
                }
            }
        }
        _ => {
            for x in b {
                match x {
                    b'\n' => out.push_str("\\n"),
                    b'\r' => out.push_str("\\r"),
                    b'\t' => out.push_str("\\t"),
                    b'"' => out.push_str("\\\""),
                    b'\\' => out.push_str("\\\\"),
                    0x20..=0x7e => out.push(*x as char),
                    _ => out.push_str(&format!("\\{x:03o}")),
                }
            }
        }
    }
    out
}
