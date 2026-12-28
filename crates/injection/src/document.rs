//! The text of documents: Office and OpenDocument files, PDF and RTF. Only
//! what is needed to find words in them; layout, and fonts with letters of
//! their own numbering in a PDF, are not read.

use std::io::Read;
use std::sync::LazyLock;

use regex::Regex;
use regex::bytes::Regex as Bytes;

/// Text read from one document at most.
const MAX_TEXT: usize = 2 << 20;
/// Parts of one document read at most.
const MAX_PARTS: usize = 200;

/// The text of `body` when it is a document this knows, by its first bytes.
/// Words that are cut in pieces in the file are whole in it.
pub fn text(body: &[u8]) -> Option<String> {
    let start = &body[..body.len().min(1024)];
    if body.starts_with(b"PK\x03\x04") {
        zip(body)
    } else if start.windows(5).any(|w| w == b"%PDF-") {
        Some(pdf(body))
    } else if body.starts_with(b"{\\rtf") {
        Some(rtf(&String::from_utf8_lossy(body)))
    } else {
        None
    }
}

fn inflate(deflated: &[u8], zlib: bool, room: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let max = room as u64;
    // A part that is cut or broken gives what came before.
    let _ = if zlib {
        flate2::read::ZlibDecoder::new(deflated)
            .take(max)
            .read_to_end(&mut out)
    } else {
        flate2::read::DeflateDecoder::new(deflated)
            .take(max)
            .read_to_end(&mut out)
    };
    out
}

/// The XML and text parts of a ZIP file, from its local headers.
fn zip(body: &[u8]) -> Option<String> {
    static NEXT: LazyLock<Bytes> =
        LazyLock::new(|| Bytes::new(r"(?-u)PK\x03\x04").expect("the pattern is fixed"));
    let mut out = String::new();
    let starts: Vec<usize> = NEXT
        .find_iter(body)
        .map(|m| m.start())
        .take(MAX_PARTS)
        .collect();
    let mut document = false;
    for (n, &at) in starts.iter().enumerate() {
        let h = body.get(at..at + 30)?;
        let u16_at = |i: usize| usize::from(u16::from_le_bytes([h[i], h[i + 1]]));
        let (method, name_len, extra) = (u16_at(8), u16_at(26), u16_at(28));
        let Some(name) = body.get(at + 30..at + 30 + name_len) else {
            break;
        };
        let name = String::from_utf8_lossy(name).to_ascii_lowercase();
        document |= name == "[content_types].xml" || name == "mimetype";
        if !name.ends_with(".xml") && !name.ends_with(".txt") && !name.contains("html") {
            continue;
        }
        let end = starts.get(n + 1).copied().unwrap_or(body.len());
        let Some(data) = body.get(at + 30 + name_len + extra..end) else {
            continue;
        };
        let room = MAX_TEXT.saturating_sub(out.len());
        let part = match method {
            0 => data[..data.len().min(room)].to_vec(),
            8 => inflate(data, false, room),
            _ => continue,
        };
        out.push_str(&xml(&String::from_utf8_lossy(&part)));
        out.push('\n');
        if out.len() >= MAX_TEXT {
            break;
        }
    }
    document.then_some(out)
}

/// XML with a space where a paragraph, cell or line ends. The other tags
/// stay, for the search to take out: a word can be cut by them.
fn xml(s: &str) -> String {
    static ENDS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"</(?:\w+:)?(?:p|h|si|c|row|tab|br)>|<(?:\w+:)?(?:br|tab|line-break|s)\b[^>]*/>",
        )
        .expect("the pattern is fixed")
    });
    ENDS.replace_all(s, " ").into_owned()
}

fn pdf(body: &[u8]) -> String {
    static STREAM: LazyLock<Bytes> =
        LazyLock::new(|| Bytes::new(r"(?-u)\bstream\r?\n").expect("the pattern is fixed"));
    let mut out = strings(body);
    for m in STREAM.find_iter(body).take(MAX_PARTS) {
        let room = MAX_TEXT.saturating_sub(out.len());
        if room == 0 {
            break;
        }
        let plain = inflate(&body[m.end()..], true, room);
        out.push_str(&strings(&plain));
    }
    out
}

/// The strings shown by a PDF's text operators. Pieces of one `TJ` belong
/// together unless the gap between them is as wide as a space.
fn strings(b: &[u8]) -> String {
    let mut out = String::new();
    let (mut i, mut list) = (0, false);
    while i < b.len() && out.len() < MAX_TEXT {
        match b[i] {
            b'(' => {
                let (s, next) = literal(b, i + 1);
                out.push_str(&s);
                i = next;
                if !list {
                    out.push(' ');
                }
                continue;
            }
            b'<' if b.get(i + 1) != Some(&b'<') => {
                let len = b[i + 1..].iter().position(|c| *c == b'>');
                let hex = &b[i + 1..i + 1 + len.unwrap_or(0)];
                if !hex.is_empty() && hex.iter().all(|c| c.is_ascii_hexdigit() || *c == b' ') {
                    let digits: Vec<u8> = hex.iter().copied().filter(|c| *c != b' ').collect();
                    let bytes: Vec<u8> = digits
                        .chunks(2)
                        .filter_map(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok())
                        .collect();
                    out.push_str(&pdf_text(&bytes));
                    if !list {
                        out.push(' ');
                    }
                    i += hex.len();
                }
            }
            b'[' => list = true,
            b']' => {
                list = false;
                out.push(' ');
            }
            b'-' if list => {
                let digits = b[i + 1..].iter().take_while(|c| c.is_ascii_digit());
                if digits.count() >= 3 {
                    out.push(' ');
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// A `(...)` string from just after its bracket, and where it ends.
fn literal(b: &[u8], mut i: usize) -> (String, usize) {
    let (mut depth, mut out) = (1, Vec::new());
    while let Some(&c) = b.get(i) {
        i += 1;
        match c {
            b'\\' => {
                let octal: Vec<u8> = b[i..]
                    .iter()
                    .take(3)
                    .copied()
                    .take_while(|c| (b'0'..=b'7').contains(c))
                    .collect();
                if octal.is_empty() {
                    match b.get(i) {
                        Some(b'n' | b'r' | b't' | b'b' | b'f') => out.push(b' '),
                        Some(b'\n' | b'\r') | None => {}
                        Some(c) => out.push(*c),
                    }
                    i += 1;
                } else {
                    let n = octal.iter().fold(0u32, |n, c| n * 8 + u32::from(c - b'0'));
                    out.push(n as u8);
                    i += octal.len();
                }
            }
            b'(' => {
                depth += 1;
                out.push(c);
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    (pdf_text(&out), i)
}

/// UTF-16 with its mark, or with a zero before every letter; else Latin.
fn pdf_text(b: &[u8]) -> String {
    let wide = b.strip_prefix(b"\xfe\xff").or_else(|| {
        let zeros =
            b.len() >= 2 && b.len().is_multiple_of(2) && b.iter().step_by(2).all(|c| *c == 0);
        zeros.then_some(b)
    });
    match wide {
        Some(w) => {
            let units = w.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]));
            String::from_utf16_lossy(&units.collect::<Vec<_>>())
        }
        None => b.iter().map(|c| char::from(*c)).collect(),
    }
}

fn rtf(s: &str) -> String {
    static CODES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\\'([0-9a-fA-F]{2})|\\u(-?\d{1,6})\??|\\(par|line|tab|cell)\b ?|\\[a-zA-Z]+-?\d* ?|\\[^a-zA-Z]|[{}\r\n]")
            .expect("the pattern is fixed")
    });
    let mut end = s.len().min(MAX_TEXT);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    let put = |c: &regex::Captures<'_>| {
        if let Some(h) = c.get(1) {
            let n = u8::from_str_radix(h.as_str(), 16).unwrap_or(b' ');
            return char::from(n).to_string();
        }
        if let Some(n) = c.get(2) {
            let n: i32 = n.as_str().parse().unwrap_or(0);
            let n = if n < 0 { n + 65536 } else { n };
            let c = u32::try_from(n).ok().and_then(char::from_u32);
            return c.map(String::from).unwrap_or_default();
        }
        if c.get(3).is_some() { " " } else { "" }.to_string()
    };
    CODES.replace_all(&s[..end], put).into_owned()
}
