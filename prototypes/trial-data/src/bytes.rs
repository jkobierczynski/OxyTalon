//! A one-character-per-byte view of raw HTTP bytes, so a plain text widget
//! can show and edit them exactly.
//!
//! - printable ASCII and LF are themselves (LF still breaks the line);
//! - other C0 controls, including CR and TAB, are Unicode control pictures
//!   (`␍`, `␉`, `␀` ...), DEL is `␡`;
//! - bytes 0x80..=0xFF are the Braille patterns U+2880..=U+28FF, whose dots
//!   spell the byte's bits.
//!
//! Decoding also accepts a real CR or TAB (from a paste or the Tab key) and
//! turns any other character into its UTF-8 bytes, so nothing typed is lost.
//! Because the mapping is one character per byte, the character index in the
//! editor is the byte offset in the hex view.

pub fn byte_to_char(b: u8) -> char {
    match b {
        b'\n' | 0x20..=0x7e => b as char,
        0x00..=0x1f => char::from_u32(0x2400 + b as u32).unwrap(),
        0x7f => '\u{2421}',
        _ => char::from_u32(0x2800 + b as u32).unwrap(),
    }
}

pub fn push_char(c: char, out: &mut Vec<u8>) {
    let u = c as u32;
    match u {
        0x09 | 0x0a | 0x0d | 0x20..=0x7e => out.push(u as u8),
        0x2400..=0x241f => out.push((u - 0x2400) as u8),
        0x2421 => out.push(0x7f),
        0x2880..=0x28ff => out.push((u - 0x2800) as u8),
        _ => {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
}

pub fn encode(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| byte_to_char(b)).collect()
}

pub fn decode(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        push_char(c, &mut out);
    }
    out
}

/// Byte offset in `decode(text)` of the character at `char_index`.
pub fn byte_offset(text: &str, char_index: usize) -> usize {
    let mut out = Vec::new();
    for c in text.chars().take(char_index) {
        push_char(c, &mut out);
    }
    out.len()
}

/// Characters drawn as markers rather than as text (highlighted in the UI).
pub fn is_marker(c: char) -> bool {
    matches!(c as u32, 0x2400..=0x241f | 0x2421 | 0x2880..=0x28ff)
}

pub fn hex_digit(c: char) -> Option<u8> {
    c.to_digit(16).map(|d| d as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_round_trips_one_char_each() {
        let all: Vec<u8> = (0..=255).collect();
        let text = encode(&all);
        assert_eq!(text.chars().count(), 256);
        assert_eq!(decode(&text), all);
        for s in crate::samples::REQUESTS {
            assert_eq!(decode(&encode(s.bytes)), s.bytes);
        }
    }

    #[test]
    fn typed_input_is_kept() {
        assert_eq!(decode("a\r\n\tb é"), b"a\r\n\tb \xc3\xa9");
        assert_eq!(byte_offset("é␍x", 2), 3);
    }
}
