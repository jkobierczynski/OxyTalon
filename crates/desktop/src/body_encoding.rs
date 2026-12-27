//! "Change body encoding", like Burp's: the body of a request rewritten as a
//! URL-encoded form, JSON, multipart or XML, with `Content-Type` and
//! `Content-Length` to match. Window-free; the message editor's right-click
//! menu offers it (Replay, Stepper, held requests).
//!
//! The conversion is `content-type-core`, which the content-type converter
//! extension uses too, so both give the same body.

pub use content_type_core::Format;

/// The encodings offered, as the menu names them.
pub const OFFERED: [(Format, &str); 4] = [
    (Format::Form, "URL-encoded form"),
    (Format::Json, "JSON"),
    (Format::Multipart, "Multipart form"),
    (Format::Xml, "XML"),
];

/// Longest request read (what is written is bounded by the converter).
const MAX_INPUT: usize = 1 << 20;

fn text(raw: &[u8]) -> Result<&str, String> {
    if raw.len() > MAX_INPUT {
        return Err("the request is over 1 MiB".into());
    }
    std::str::from_utf8(raw)
        .map_err(|_| "the request holds bytes that are not text, which would be lost".into())
}

/// The encoding the body is in, or why it cannot be changed.
pub fn current(raw: &[u8]) -> Result<Format, String> {
    let raw = text(raw)?;
    // The method and the request line decide whether this is a request.
    if crate::method::target_method(raw.as_bytes()).is_none() {
        return Err("not a request with a body".into());
    }
    let body = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"));
    if body.is_none_or(|(_, b)| b.trim().is_empty()) {
        return Err("the request has no body".into());
    }
    content_type_core::format_of(raw, false)?
        .ok_or_else(|| "the body is not a form, JSON, multipart or XML".into())
}

/// The request with its body in another encoding, and what could not be
/// carried over exactly.
pub fn change(raw: &[u8], to: Format) -> Result<(Vec<u8>, Vec<String>), String> {
    let mut opts = content_type_core::Options::to(to);
    // An XML root stands for the message itself, not for a field of it.
    opts.drop_root = true;
    let done = content_type_core::convert(text(raw)?, &opts)?;
    Ok((done.text.into_bytes(), done.notes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FORM: &[u8] = b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 19\r\nX-Kept:  a\r\n\r\nuser=bob&role=a%20b";

    fn to(raw: &[u8], f: Format) -> String {
        String::from_utf8(change(raw, f).unwrap().0).unwrap()
    }

    #[test]
    fn a_form_goes_to_every_encoding_and_back() {
        assert_eq!(current(FORM), Ok(Format::Form));
        let json = to(FORM, Format::Json);
        assert!(
            json.contains("Content-Type: application/json\r\n"),
            "{json}"
        );
        assert!(json.contains("X-Kept:  a\r\n"), "{json}");
        let body = json.split_once("\r\n\r\n").unwrap().1;
        assert!(json.contains(&format!("Content-Length: {}\r\n", body.len())));
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(v, serde_json::json!({"user": "bob", "role": "a b"}));
        for (f, _) in OFFERED {
            if f == Format::Form {
                continue;
            }
            let other = to(FORM, f);
            assert_eq!(current(other.as_bytes()), Ok(f));
            let back = to(other.as_bytes(), Format::Form);
            assert!(
                back.contains("user=bob&role=a+b") || back.contains("user=bob&role=a%20b"),
                "{f:?}: {back}"
            );
        }
    }

    #[test]
    fn http2_heads_stay_lower_case() {
        let raw = b":method: POST\r\n:path: /a\r\ncontent-type: application/json\r\n\r\n{\"a\":1}";
        let out = to(raw, Format::Form);
        assert_eq!(
            out,
            ":method: POST\r\n:path: /a\r\ncontent-type: application/x-www-form-urlencoded\r\n\r\na=1"
        );
    }

    #[test]
    fn what_cannot_be_changed_says_why() {
        for (raw, why) in [
            (&b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"[..], "no body"),
            (b"HTTP/1.1 200 OK\r\n\r\n{\"a\":1}", "not a request"),
            (b"POST / HTTP/1.1\r\n\r\n\xff\xfe=1", "not text"),
            (b"POST / HTTP/1.1\r\n\r\nplain words", "not a form"),
            (
                b"POST / HTTP/1.1\r\nContent-Encoding: gzip\r\n\r\na=1",
                "compressed",
            ),
        ] {
            let e = current(raw).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
        assert!(change(b"POST / HTTP/1.1\r\n\r\n{\"a\":", Format::Form).is_err());
    }
}
