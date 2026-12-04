//! Text encodings: URL, base64, hex, HTML entities and JavaScript escapes.
//! Every function works on bytes, so binary input and output stay exact.

use crate::{CodecError, Output};

const HEX: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

// ---- URL ---------------------------------------------------------------

/// `%XX` to bytes. A `%` not followed by two hex digits is kept as it is
/// (with a note); `+` is kept (it is a space only in form bodies).
pub fn url_decode(input: &[u8]) -> Output {
    let mut out = Vec::with_capacity(input.len());
    let mut kept = 0;
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        if b == b'%' {
            if let (Some(h), Some(l)) = (
                input.get(i + 1).copied().and_then(hex_val),
                input.get(i + 2).copied().and_then(hex_val),
            ) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
            kept += 1;
        }
        out.push(b);
        i += 1;
    }
    let mut o = Output::new(out);
    if kept > 0 {
        o.notes.push(format!(
            "{} not followed by two hex digits kept as is",
            plural(kept, "'%'", "'%' signs")
        ));
    }
    o
}

/// Percent-encode every byte except `keep` ones, upper-case hex.
fn url_encode_with(input: &[u8], keep: impl Fn(u8) -> bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() * 3);
    for &b in input {
        if keep(b) {
            out.push(b);
        } else {
            out.extend_from_slice(&[
                b'%',
                HEX_UPPER[usize::from(b >> 4)],
                HEX_UPPER[usize::from(b & 15)],
            ]);
        }
    }
    out
}

/// RFC 3986 unreserved characters.
fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// A query or path component: everything but the unreserved characters.
pub fn url_encode_component(input: &[u8]) -> Vec<u8> {
    url_encode_with(input, unreserved)
}

/// A whole URL, like JavaScript's `encodeURI`: keeps the characters that
/// give a URL its structure (`:/?#&=@` ...) and encodes the rest.
pub fn url_encode_full(input: &[u8]) -> Vec<u8> {
    url_encode_with(input, |b| {
        unreserved(b)
            || matches!(
                b,
                b';' | b','
                    | b'/'
                    | b'?'
                    | b':'
                    | b'@'
                    | b'&'
                    | b'='
                    | b'+'
                    | b'$'
                    | b'!'
                    | b'*'
                    | b'\''
                    | b'('
                    | b')'
                    | b'#'
            )
    })
}

// ---- Base64 --------------------------------------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base64_encode(input: &[u8], url: bool) -> Vec<u8> {
    let table = if url { B64URL } else { B64 };
    let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let n = chunk.len();
        let v = u32::from(chunk[0]) << 16
            | u32::from(*chunk.get(1).unwrap_or(&0)) << 8
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for k in 0..=n {
            out.push(table[(v >> (18 - 6 * k) & 63) as usize]);
        }
        if !url {
            out.extend(std::iter::repeat_n(b'=', 3 - n));
        }
    }
    out
}

/// Decode base64 (`url`: the `-_` alphabet). ASCII whitespace is skipped;
/// padding is optional but, when present, ends the data.
pub fn base64_decode(input: &[u8], url: bool) -> Result<Output, CodecError> {
    let table = if url { B64URL } else { B64 };
    let other = if url { B64 } else { B64URL };
    let mut out = Vec::with_capacity(input.len() / 4 * 3 + 3);
    let (mut acc, mut bits, mut digits) = (0u32, 0u32, 0usize);
    let mut padding_at = None;
    for (i, &b) in input.iter().enumerate() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            padding_at.get_or_insert(i);
            continue;
        }
        if let Some(p) = padding_at {
            return Err(CodecError::at(
                p,
                "data after '=' padding (two base64 strings joined?)",
            ));
        }
        let Some(v) = table.iter().position(|t| *t == b) else {
            let hint = if other.contains(&b) {
                if url {
                    "; it belongs to standard base64: use base64"
                } else {
                    "; it belongs to base64url: use base64url"
                }
            } else {
                ""
            };
            return Err(CodecError::at(
                i,
                format!("{} is not a base64 character{hint}", show_byte(b)),
            ));
        };
        acc = acc << 6 | v as u32;
        bits += 6;
        digits += 1;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if digits % 4 == 1 {
        return Err(CodecError::new(
            "base64 length is one character too long or too short (a group of 4 holds 3 bytes)",
        ));
    }
    let mut o = Output::new(out);
    if acc != 0 {
        o.notes
            .push("the last character has non-zero unused bits".into());
    }
    Ok(o)
}

fn show_byte(b: u8) -> String {
    if b.is_ascii_graphic() {
        format!("'{}'", b as char)
    } else {
        format!("byte 0x{b:02x}")
    }
}

// ---- Hex -------------------------------------------------------------------

pub fn hex_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() * 2);
    for &b in input {
        out.push(HEX[usize::from(b >> 4)]);
        out.push(HEX[usize::from(b & 15)]);
    }
    out
}

/// Hex digits to bytes. Whitespace and a leading `0x` are skipped.
pub fn hex_decode(input: &[u8]) -> Result<Output, CodecError> {
    let start = input
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(input.len());
    let skip = if input[start..].starts_with(b"0x") || input[start..].starts_with(b"0X") {
        start + 2
    } else {
        start
    };
    let mut out = Vec::with_capacity(input.len() / 2);
    let mut high: Option<(usize, u8)> = None;
    for (i, &b) in input.iter().enumerate().skip(skip) {
        if b.is_ascii_whitespace() {
            continue;
        }
        let v = hex_val(b)
            .ok_or_else(|| CodecError::at(i, format!("{} is not a hex digit", show_byte(b))))?;
        match high.take() {
            None => high = Some((i, v)),
            Some((_, h)) => out.push(h << 4 | v),
        }
    }
    if let Some((i, _)) = high {
        return Err(CodecError::at(i, "odd number of hex digits"));
    }
    Ok(Output::new(out))
}

// ---- HTML ------------------------------------------------------------------

const ENTITIES: &[(&str, &str)] = &[
    ("amp", "&"),
    ("lt", "<"),
    ("gt", ">"),
    ("quot", "\""),
    ("apos", "'"),
    ("nbsp", "\u{a0}"),
    ("tab", "\t"),
    ("newline", "\n"),
    ("sol", "/"),
    ("bsol", "\\"),
    ("lpar", "("),
    ("rpar", ")"),
    ("lsqb", "["),
    ("rsqb", "]"),
    ("lcub", "{"),
    ("rcub", "}"),
    ("grave", "`"),
    ("equals", "="),
    ("colon", ":"),
    ("semi", ";"),
    ("comma", ","),
    ("period", "."),
    ("excl", "!"),
    ("quest", "?"),
    ("num", "#"),
    ("percnt", "%"),
    ("dollar", "$"),
    ("plus", "+"),
    ("ast", "*"),
    ("commat", "@"),
    ("copy", "©"),
    ("reg", "®"),
    ("trade", "™"),
    ("euro", "€"),
    ("pound", "£"),
    ("yen", "¥"),
    ("cent", "¢"),
    ("sect", "§"),
    ("para", "¶"),
    ("deg", "°"),
    ("times", "×"),
    ("divide", "÷"),
    ("middot", "·"),
    ("bull", "•"),
    ("hellip", "…"),
    ("ndash", "–"),
    ("mdash", "—"),
    ("lsquo", "‘"),
    ("rsquo", "’"),
    ("ldquo", "“"),
    ("rdquo", "”"),
    ("laquo", "«"),
    ("raquo", "»"),
];

/// `&name;`, `&#NN;` and `&#xHH;` to UTF-8. Unknown or malformed entities
/// are kept as they are, with a note.
pub fn html_decode(input: &[u8]) -> Output {
    let mut out = Vec::with_capacity(input.len());
    let mut kept = 0;
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'&'
            && let Some(len) = input[i + 1..].iter().take(33).position(|b| *b == b';')
        {
            let name = &input[i + 1..i + 1 + len];
            if let Some(s) = entity(name) {
                out.extend_from_slice(s.as_bytes());
                i += len + 2;
                continue;
            }
            kept += 1;
        } else if input[i] == b'&' {
            kept += 1;
        }
        out.push(input[i]);
        i += 1;
    }
    let mut o = Output::new(out);
    if kept > 0 {
        o.notes.push(format!(
            "{} not recognised and kept as is",
            plural(kept, "'&'", "'&' signs")
        ));
    }
    o
}

fn entity(name: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(name).ok()?;
    if let Some(num) = name.strip_prefix('#') {
        let v = match num.strip_prefix(['x', 'X']) {
            Some(h) if !h.is_empty() && h.len() <= 8 => u32::from_str_radix(h, 16).ok()?,
            None if !num.is_empty()
                && num.len() <= 10
                && num.bytes().all(|b| b.is_ascii_digit()) =>
            {
                num.parse().ok()?
            }
            _ => return None,
        };
        return Some(char::from_u32(v).unwrap_or('\u{fffd}').to_string());
    }
    ENTITIES
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, s)| s.to_string())
}

/// `& < > " '` as entities; everything else unchanged.
pub fn html_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + 16);
    for &b in input {
        match b {
            b'&' => out.extend_from_slice(b"&amp;"),
            b'<' => out.extend_from_slice(b"&lt;"),
            b'>' => out.extend_from_slice(b"&gt;"),
            b'"' => out.extend_from_slice(b"&quot;"),
            b'\'' => out.extend_from_slice(b"&#x27;"),
            _ => out.push(b),
        }
    }
    out
}

// ---- JavaScript escapes -----------------------------------------------------

/// Undo JavaScript string escapes: `\uXXXX` (surrogate pairs joined),
/// `\u{X...}`, `\xNN` (as the byte NN, so binary survives), `\n \r \t \b
/// \f \v \0`, and `\` before any other character (dropped, as in JS).
pub fn js_decode(input: &[u8]) -> Result<Output, CodecError> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        if b != b'\\' {
            out.push(b);
            i += 1;
            continue;
        }
        let Some(&e) = input.get(i + 1) else {
            return Err(CodecError::at(i, "a lone '\\' at the end"));
        };
        match e {
            b'x' => {
                let v = hex_digits(input, i + 2, 2)
                    .ok_or_else(|| CodecError::at(i, "\\x needs two hex digits"))?;
                out.push(v as u8);
                i += 4;
            }
            b'u' if input.get(i + 2) == Some(&b'{') => {
                let end = input[i + 3..]
                    .iter()
                    .take(8)
                    .position(|b| *b == b'}')
                    .ok_or_else(|| CodecError::at(i, "\\u{ without a closing '}'"))?;
                let v = hex_digits(input, i + 3, end)
                    .filter(|_| end > 0)
                    .ok_or_else(|| CodecError::at(i, "\\u{...} needs hex digits"))?;
                let c = char::from_u32(v)
                    .ok_or_else(|| CodecError::at(i, format!("U+{v:X} is not a character")))?;
                push_char(&mut out, c);
                i += 4 + end;
            }
            b'u' => {
                let v = hex_digits(input, i + 2, 4)
                    .ok_or_else(|| CodecError::at(i, "\\u needs four hex digits"))?;
                i += 6;
                let c = if (0xD800..0xDC00).contains(&v) {
                    let low = (input.get(i..i + 2) == Some(b"\\u"))
                        .then(|| hex_digits(input, i + 2, 4))
                        .flatten()
                        .filter(|l| (0xDC00..0xE000).contains(l))
                        .ok_or_else(|| {
                            CodecError::at(i - 6, format!("lone high surrogate \\u{v:04x}"))
                        })?;
                    i += 6;
                    char::from_u32(0x10000 + ((v - 0xD800) << 10) + (low - 0xDC00))
                } else {
                    char::from_u32(v)
                };
                let c = c.ok_or_else(|| {
                    CodecError::at(i - 6, format!("lone low surrogate \\u{v:04x}"))
                })?;
                push_char(&mut out, c);
            }
            _ => {
                out.push(match e {
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'b' => 8,
                    b'f' => 12,
                    b'v' => 11,
                    b'0' => 0,
                    other => other,
                });
                i += 2;
            }
        }
    }
    Ok(Output::new(out))
}

fn hex_digits(input: &[u8], at: usize, n: usize) -> Option<u32> {
    let s = input.get(at..at + n)?;
    s.iter()
        .try_fold(0u32, |acc, b| Some(acc << 4 | u32::from(hex_val(*b)?)))
}

fn push_char(out: &mut Vec<u8>, c: char) {
    let mut buf = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum JsStyle {
    /// Escape only what must be: quotes, backslash, controls, non-ASCII.
    Minimal,
    /// Every character as `\uXXXX`.
    AllUnicode,
    /// Every byte as `\xNN`.
    AllBytes,
}

/// JavaScript string escapes. Bytes that are not valid UTF-8 become `\xNN`,
/// which [`js_decode`] turns back into the same byte.
pub fn js_encode(input: &[u8], style: JsStyle) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() * 2);
    let x = |out: &mut Vec<u8>, b: u8| {
        out.extend_from_slice(&[
            b'\\',
            b'x',
            HEX[usize::from(b >> 4)],
            HEX[usize::from(b & 15)],
        ])
    };
    if style == JsStyle::AllBytes {
        for &b in input {
            x(&mut out, b);
        }
        return out;
    }
    let u =
        |out: &mut Vec<u8>, unit: u16| out.extend_from_slice(format!("\\u{unit:04x}").as_bytes());
    for chunk in input.utf8_chunks() {
        for c in chunk.valid().chars() {
            if style == JsStyle::AllUnicode || !c.is_ascii() {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    u(&mut out, *unit);
                }
                continue;
            }
            match c {
                '\\' => out.extend_from_slice(b"\\\\"),
                '"' => out.extend_from_slice(b"\\\""),
                '\'' => out.extend_from_slice(b"\\'"),
                '\n' => out.extend_from_slice(b"\\n"),
                '\r' => out.extend_from_slice(b"\\r"),
                '\t' => out.extend_from_slice(b"\\t"),
                c if c.is_ascii_control() => x(&mut out, c as u8),
                c => out.push(c as u8),
            }
        }
        for &b in chunk.invalid() {
            x(&mut out, b);
        }
    }
    out
}
