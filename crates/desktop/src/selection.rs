//! What the message editors' right-click menu and the Inspector's
//! **Selection** section do with selected bytes: convert them in place
//! (editable editors) and decode them for reading. Window-free, so it is
//! tested without a window; the codecs are `oxytalon-codec`'s, the same the
//! Decoder runs.

use oxytalon_codec::{Codec, Dir, Op};

/// The encodings the Selection section can read a selection as, in the
/// order its menu lists them: Burp's four first, then a few more.
pub const DECODINGS: [Codec; 7] = [
    Codec::Url,
    Codec::Html,
    Codec::Base64,
    Codec::Base64Url,
    Codec::Hex,
    Codec::Js,
    Codec::Jwt,
];

/// The name of a decoding as the Selection section shows it.
pub fn decoding_label(c: Codec) -> &'static str {
    match c {
        Codec::Url => "URL encoding",
        Codec::Html => "HTML encoding",
        Codec::Base64 => "Base64",
        Codec::Base64Url => "Base64 URL",
        Codec::Hex => "Hex",
        Codec::Js => "JavaScript escapes",
        Codec::Jwt => "JWT",
        other => other.name(),
    }
}

/// The steps of the right-click menu's **Convert selection** submenu:
/// id, label and step. Each one replaces the selection with its result, and
/// each can have a key (`keymap`, the action `convert.<id>`).
#[rustfmt::skip]
pub const CONVERSIONS: [(&str, &str, Op); 15] = [
    ("url-encode", "URL-encode", enc(Codec::Url)),
    ("url-encode-keep", "URL-encode (keep URL characters)", enc(Codec::UrlFull)),
    ("url-decode", "URL-decode", dec(Codec::Url)),
    ("html-encode", "HTML-encode", enc(Codec::Html)),
    ("html-decode", "HTML-decode", dec(Codec::Html)),
    ("base64-encode", "Base64-encode", enc(Codec::Base64)),
    ("base64-decode", "Base64-decode", dec(Codec::Base64)),
    ("base64url-encode", "Base64URL-encode", enc(Codec::Base64Url)),
    ("base64url-decode", "Base64URL-decode", dec(Codec::Base64Url)),
    ("hex-encode", "Hex-encode", enc(Codec::Hex)),
    ("hex-decode", "Hex-decode", dec(Codec::Hex)),
    ("js-escape", "JavaScript-escape", enc(Codec::Js)),
    ("js-escape-all", "JavaScript \\u-escape every character", enc(Codec::Unicode)),
    ("js-unescape", "JavaScript-unescape", dec(Codec::Js)),
    ("js-beautify", "Beautify JavaScript", dec(Codec::JsBeautify)),
];

const fn enc(codec: Codec) -> Op {
    Op {
        dir: Dir::Encode,
        codec,
    }
}

const fn dec(codec: Codec) -> Op {
    Op {
        dir: Dir::Decode,
        codec,
    }
}

/// Run one step on `bytes`; the error says why it does not fit.
pub fn convert(op: Op, bytes: &[u8]) -> Result<Vec<u8>, String> {
    oxytalon_codec::run(op, bytes)
        .map(|o| o.bytes)
        .map_err(|e| e.to_string())
}

/// As [`convert`], for a step that replaces the selection: a result equal to
/// the selection is an error that says why, or the step looks broken.
pub fn convert_or_say(op: Op, bytes: &[u8]) -> Result<Vec<u8>, String> {
    let out = convert(op, bytes)?;
    if out != bytes {
        return Ok(out);
    }
    Err(match (op.dir, op.codec) {
        (Dir::Encode, Codec::Url) => {
            "nothing to encode: letters, digits and - . _ ~ stay as they are"
        }
        (Dir::Encode, Codec::Html) => "nothing to encode: only & < > \" and ' are encoded",
        (Dir::Decode, Codec::Url) => "nothing to decode: the selection has no %XX",
        (Dir::Decode, Codec::Html) => "nothing to decode: the selection has no entity like &lt;",
        _ => "this leaves the selection as it is",
    }
    .to_string())
}

/// The selection decoded from `codec`. Decoding that changes nothing (no
/// `%XX` in "URL encoding", no entity in "HTML encoding") is an error too:
/// there was nothing to decode.
pub fn decode(codec: Codec, bytes: &[u8]) -> Result<Vec<u8>, String> {
    let out = convert(Op::decode(codec), bytes)?;
    if out == bytes {
        return Err(format!("nothing to decode as {}", decoding_label(codec)));
    }
    Ok(out)
}

/// The encoding the selection most likely is in, among [`DECODINGS`]
/// (the Decoder's smart decode guess, when it is one of them).
pub fn guess(bytes: &[u8]) -> Option<Codec> {
    let g = oxytalon_codec::guess(bytes)?;
    let c = match g.op.codec {
        Codec::UrlFull => Codec::Url,
        Codec::Unicode | Codec::JsHex => Codec::Js,
        c => c,
    };
    DECODINGS.contains(&c).then_some(c)
}

/// Bytes to show as text: the text when it is (nearly all) printable
/// UTF-8, else hex. The flag says which.
pub fn shown(bytes: &[u8]) -> (String, bool) {
    match std::str::from_utf8(bytes) {
        Ok(s) if printable(s) => (s.to_string(), true),
        _ => (crate::editor::hex_string(bytes), false),
    }
}

fn printable(s: &str) -> bool {
    let n = s.chars().count();
    n == 0
        || s.chars()
            .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
            .count()
            * 10
            >= n * 9
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_selection_is_guessed_and_decoded() {
        let url = b"%2Cnull%2C%5B%22CQu";
        assert_eq!(guess(url), Some(Codec::Url));
        assert_eq!(decode(Codec::Url, url).unwrap(), b",null,[\"CQu");
        let b64 = b"aGVsbG8gd29ybGQ=";
        assert_eq!(guess(b64), Some(Codec::Base64));
        assert_eq!(decode(Codec::Base64, b64).unwrap(), b"hello world");
        assert_eq!(decode(Codec::Html, b"a &amp; b").unwrap(), b"a & b");
        // Nothing to decode: said so, not shown as "decoded".
        assert!(decode(Codec::Url, b"plain").is_err());
        assert!(decode(Codec::Base64, b"!!!").is_err());
        assert_eq!(guess(b"plain words"), None);
    }

    #[test]
    fn conversions_round_trip() {
        let src = b"a b&<x>=\"1\"";
        let find = |label: &str| CONVERSIONS.iter().find(|c| c.1 == label).unwrap().2;
        for (enc, dec) in [
            ("URL-encode", "URL-decode"),
            ("HTML-encode", "HTML-decode"),
            ("Base64-encode", "Base64-decode"),
            ("Base64URL-encode", "Base64URL-decode"),
            ("Hex-encode", "Hex-decode"),
            ("JavaScript-escape", "JavaScript-unescape"),
        ] {
            let e = convert(find(enc), src).unwrap();
            assert_ne!(e, src, "{enc}");
            assert_eq!(convert(find(dec), &e).unwrap(), src, "{enc}");
        }
        assert_eq!(convert(find("URL-encode"), b"a b").unwrap(), b"a%20b");
        assert_eq!(
            convert(find("Beautify JavaScript"), b"a();b()").unwrap(),
            b"a();\nb()"
        );
    }

    #[test]
    fn binary_is_shown_as_hex() {
        assert_eq!(shown(b"hi\n"), ("hi\n".to_string(), true));
        assert_eq!(shown(&[0xde, 0xad, 0x00]), ("de ad 00".to_string(), false));
    }
}
