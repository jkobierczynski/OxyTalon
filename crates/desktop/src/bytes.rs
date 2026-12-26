//! The exact-bytes model behind every raw view and editor.
//!
//! egui's text widget edits UTF-8 strings, so raw bytes are shown one
//! character per byte (adapted from `prototypes/trial-data/src/bytes.rs`):
//!
//! - printable ASCII and LF are themselves (LF still breaks the line);
//! - other C0 controls, including CR and TAB, are Unicode control pictures
//!   (`␍`, `␉`, `␀` ...), and DEL is `␡`;
//! - bytes 0x80..=0xFF are the Braille patterns U+2880..=U+28FF, whose dots
//!   spell the byte's bits, so invalid UTF-8 is shown and kept byte for byte.
//!
//! Because the mapping is one character per byte, a character index in the
//! editor is the byte offset in the hex view. Decoding also accepts a real
//! CR or TAB (from a paste or the Tab key) and turns any other character into
//! its UTF-8 bytes, so nothing typed is lost. Bytes the user did not touch
//! are never rewritten: [`ByteBuffer`] only ever splices the edited range.

use std::ops::Range;

pub fn byte_to_char(b: u8) -> char {
    match b {
        b'\n' | 0x20..=0x7e => b as char,
        0x00..=0x1f => char::from_u32(0x2400 + b as u32).unwrap_or('?'),
        0x7f => '\u{2421}',
        _ => char::from_u32(0x2800 + b as u32).unwrap_or('?'),
    }
}

/// Append the bytes a character in the editor stands for.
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

/// What copying `bytes` out of the editor puts on the clipboard: the text
/// itself, with only what other programs could not take still spelled as the
/// editor shows it. [`decode`] gives the same bytes back.
pub fn copied(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\r' | '\t' => out.push(c),
                c if c.is_ascii() => out.push(byte_to_char(c as u8)),
                // The markers' own characters would be read back as bytes.
                c if is_marker(c) => out.push_str(&encode(c.encode_utf8(&mut [0; 4]).as_bytes())),
                c => out.push(c),
            }
        }
        out.push_str(&encode(chunk.invalid()));
    }
    out
}

/// Characters drawn as markers rather than as text (highlighted in the UI).
pub fn is_marker(c: char) -> bool {
    matches!(c as u32, 0x2400..=0x241f | 0x2421 | 0x2880..=0x28ff)
}

pub fn hex_digit(c: char) -> Option<u8> {
    c.to_digit(16).map(|d| d as u8)
}

/// Raw bytes and their one-character-per-byte text, kept in step.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ByteBuffer {
    bytes: Vec<u8>,
    text: String,
}

impl ByteBuffer {
    pub fn new(bytes: Vec<u8>) -> Self {
        let text = encode(&bytes);
        ByteBuffer { bytes, text }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Take the text widget's edited string and splice only the changed
    /// characters back into the bytes. `cursor` is the widget's cursor as a
    /// character index into `edited`. Returns the new cursor as a byte offset
    /// (which is also its character index in the canonical text).
    ///
    /// With `enter_crlf`, a single LF typed by the Enter key becomes CR LF;
    /// existing bytes are never touched.
    pub fn apply_edit(&mut self, edited: &str, cursor: usize, enter_crlf: bool) -> usize {
        let old: Vec<char> = self.text.chars().collect();
        let new: Vec<char> = edited.chars().collect();
        let prefix = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
        let max_suffix = old.len().min(new.len()) - prefix;
        let suffix = old
            .iter()
            .rev()
            .zip(new.iter().rev())
            .take(max_suffix)
            .take_while(|(a, b)| a == b)
            .count();
        // Old characters prefix..old.len()-suffix (= the same byte range,
        // since the old text is canonical) are replaced by these new ones.
        let inserted = &new[prefix..new.len() - suffix];
        let removed = prefix..old.len() - suffix;
        let mut bytes = Vec::with_capacity(inserted.len());
        let typed_enter = enter_crlf && removed.is_empty() && inserted == ['\n'];
        let crlf_before = typed_enter && prefix > 0 && self.bytes[prefix - 1] == b'\r';
        if typed_enter && !crlf_before {
            bytes.push(b'\r');
        }
        // Map the cursor through the splice: characters before the edit are
        // bytes one to one; inside the edit, count the bytes they became.
        let mut new_cursor = None;
        for (k, &c) in inserted.iter().enumerate() {
            if prefix + k == cursor {
                new_cursor = Some(prefix + bytes.len());
            }
            push_char(c, &mut bytes);
        }
        let added = bytes.len();
        self.splice(removed.clone(), &bytes);
        match new_cursor {
            Some(c) => c,
            None if cursor < prefix => cursor,
            None if cursor <= prefix + inserted.len() => prefix + added,
            // After the edit: shift by the change in length.
            None => (cursor - inserted.len() + added).min(self.bytes.len()),
        }
    }

    /// Replace `range` with pasted `text`, character by character as typing
    /// would (so control pictures copied from this editor become their
    /// bytes again), but with every CR kept. Returns the cursor after it.
    pub fn paste(&mut self, range: Range<usize>, text: &str) -> usize {
        let bytes = decode(text);
        let start = range.start.min(self.bytes.len());
        self.splice(range, &bytes);
        start + bytes.len()
    }

    /// Replace `range` with `with`, updating the text for that range only.
    pub fn splice(&mut self, range: Range<usize>, with: &[u8]) {
        let range = range.start.min(self.bytes.len())..range.end.min(self.bytes.len());
        self.bytes.splice(range.clone(), with.iter().copied());
        // Byte offsets in the canonical text, from character indices.
        let start = char_to_byte(&self.text, range.start);
        let end = char_to_byte(&self.text, range.end);
        self.text.replace_range(start..end, &encode(with));
    }

    /// Overwrite one nibble of the byte at `at`.
    pub fn set_nibble(&mut self, at: usize, high: bool, value: u8) {
        let Some(&b) = self.bytes.get(at) else { return };
        let b = if high {
            (value << 4) | (b & 0x0f)
        } else {
            (b & 0xf0) | (value & 0x0f)
        };
        self.splice(at..at + 1, &[b]);
    }
}

/// UTF-8 byte offset of the character at `index` in `s` (or its end).
fn char_to_byte(s: &str, index: usize) -> usize {
    s.char_indices().nth(index).map_or(s.len(), |(b, _)| b)
}

/// Length of the body after the head's blank line (CRLF CRLF, or a bare
/// LF LF), for the editor's status line. `None` while the head is open.
pub fn body_len(raw: &[u8]) -> Option<usize> {
    find(raw, b"\r\n\r\n")
        .map(|i| raw.len() - i - 4)
        .or_else(|| find(raw, b"\n\n").map(|i| raw.len() - i - 2))
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Bytes as text for a clipboard that only takes strings: valid UTF-8 as
/// is, anything else lossy. Used by "Copy as text".
pub fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copied_text_is_plain_and_reads_back_as_the_same_bytes() {
        assert_eq!(copied(b"A: 1\r\n\tx"), "A: 1\r\n\tx");
        assert_eq!(
            copied("caf\u{e9} \u{20ac}".as_bytes()),
            "caf\u{e9} \u{20ac}"
        );
        assert_eq!(copied(b"\0\xff"), "\u{2400}\u{28ff}");
        let odd = "a\0\u{2400}\u{28ff}\u{e9}\r\n\u{7f}".as_bytes();
        for bytes in [odd, b"\xc3\x28\xff\r", b""] {
            assert_eq!(decode(&copied(bytes)), bytes);
        }
    }

    #[test]
    fn every_byte_round_trips_one_char_each() {
        let all: Vec<u8> = (0..=255).collect();
        let text = encode(&all);
        assert_eq!(text.chars().count(), 256);
        assert_eq!(decode(&text), all);
        let b = ByteBuffer::new(all.clone());
        assert_eq!(b.bytes(), &all[..]);
    }

    #[test]
    fn specials_are_visible_and_kept() {
        let raw = b"GET / HTTP/1.1\r\nX: a\tb\x00\x7f\xff\xc3\x28\n\n";
        let t = encode(raw);
        assert!(t.contains('␍') && t.contains('␉') && t.contains('␀') && t.contains('␡'));
        // Invalid UTF-8 (0xc3 0x28, 0xff) stays as separate bytes.
        assert!(t.contains('\u{28ff}') && t.contains('\u{28c3}'));
        assert_eq!(decode(&t), raw);
    }

    #[test]
    fn typed_input_is_kept() {
        assert_eq!(decode("a\r\n\tb é"), b"a\r\n\tb \xc3\xa9");
    }

    /// Simulate the text widget: insert `s` at char `at`, then apply.
    fn type_at(b: &mut ByteBuffer, at: usize, s: &str, crlf: bool) -> usize {
        let mut chars: Vec<char> = b.text().chars().collect();
        let n = s.chars().count();
        chars.splice(at..at, s.chars());
        let edited: String = chars.into_iter().collect();
        b.apply_edit(&edited, at + n, crlf)
    }

    #[test]
    fn editing_never_normalises_other_bytes() {
        let raw = b"POST /\r\nA: 1\n\x00\x7f\xc3\x28\r\r\n\nbody\xff".to_vec();
        let mut b = ByteBuffer::new(raw.clone());
        let at = 9; // inside "A: 1"
        let cursor = type_at(&mut b, at, "Z", false);
        assert_eq!(cursor, at + 1);
        let mut want = raw.clone();
        want.insert(at, b'Z');
        assert_eq!(b.bytes(), &want[..]);
        assert_eq!(b.text(), encode(&want));
        // Delete it again: identical to the original.
        let mut chars: Vec<char> = b.text().chars().collect();
        chars.remove(at);
        let edited: String = chars.into_iter().collect();
        assert_eq!(b.apply_edit(&edited, at, false), at);
        assert_eq!(b.bytes(), &raw[..]);
    }

    #[test]
    fn multi_byte_and_control_input() {
        let mut b = ByteBuffer::new(b"ab".to_vec());
        // A typed é is two bytes; the cursor lands after both.
        assert_eq!(type_at(&mut b, 1, "é", false), 3);
        assert_eq!(b.bytes(), b"a\xc3\xa9b");
        assert_eq!(b.text().chars().count(), 4);
        // A real TAB or CR (Tab key, paste) becomes its byte.
        let c = type_at(&mut b, 4, "\t\r", false);
        assert_eq!(b.bytes(), b"a\xc3\xa9b\t\r");
        assert_eq!(c, 6);
        // Typing a control picture is the byte it pictures.
        type_at(&mut b, 0, "␀", false);
        assert_eq!(b.bytes()[0], 0);
    }

    #[test]
    fn paste_keeps_cr_and_replaces_the_selection() {
        let mut b = ByteBuffer::new(b"GET / HTTP/1.1\r\nX: 1\r\n\r\n".to_vec());
        // Replace "X: 1" with two headers pasted with CRLF.
        let at = b.paste(16..20, "A: 1\r\nB: \u{2400}2");
        assert_eq!(b.bytes(), b"GET / HTTP/1.1\r\nA: 1\r\nB: \x002\r\n\r\n");
        assert_eq!(at, 16 + 11);
        assert_eq!(b.text(), encode(b.bytes()));
    }

    #[test]
    fn enter_inserts_crlf_only_when_asked() {
        let mut b = ByteBuffer::new(b"A: 1B: 2".to_vec());
        assert_eq!(type_at(&mut b, 4, "\n", true), 6);
        assert_eq!(b.bytes(), b"A: 1\r\nB: 2");
        let mut b = ByteBuffer::new(b"x".to_vec());
        type_at(&mut b, 1, "\n", false);
        assert_eq!(b.bytes(), b"x\n");
        // After a CR already there, Enter adds only the LF.
        let mut b = ByteBuffer::new(b"x\r".to_vec());
        type_at(&mut b, 2, "\n", true);
        assert_eq!(b.bytes(), b"x\r\n");
    }

    #[test]
    fn replacing_a_selection() {
        let mut b = ByteBuffer::new(b"a\x00\x01\x02z".to_vec());
        // Select the three controls (chars 1..4) and type "Q".
        let mut chars: Vec<char> = b.text().chars().collect();
        chars.splice(1..4, ['Q']);
        let edited: String = chars.into_iter().collect();
        assert_eq!(b.apply_edit(&edited, 2, false), 2);
        assert_eq!(b.bytes(), b"aQz");
    }

    #[test]
    fn nibbles_and_splice() {
        let mut b = ByteBuffer::new(b"\r\n".to_vec());
        b.set_nibble(0, true, 4);
        b.set_nibble(0, false, 1);
        assert_eq!(b.bytes(), b"A\n");
        assert_eq!(b.text(), "A\n");
        b.splice(1..1, b"\x7f\x00");
        assert_eq!(b.bytes(), b"A\x7f\x00\n");
        assert_eq!(b.text(), "A␡␀\n");
        b.set_nibble(99, true, 1); // out of range: ignored
        assert_eq!(b.len(), 4);
    }

    #[test]
    fn body_length() {
        assert_eq!(body_len(b"POST / HTTP/1.1\r\nA: b\r\n\r\nhello"), Some(5));
        assert_eq!(body_len(b"POST / HTTP/1.1\nA: b\n\nhi"), Some(2));
        assert_eq!(body_len(b"GET /"), None);
    }
}
