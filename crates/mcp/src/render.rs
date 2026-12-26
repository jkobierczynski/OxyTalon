//! Sizing results for a model's context window, and turning raw bytes into
//! text and back.
//!
//! Every tool result is at most [`MAX_RESULT_BYTES`] of JSON text. Message
//! heads and bodies are returned in slices of at most [`MAX_PART_BYTES`]
//! (default [`DEFAULT_PART_BYTES`]) with explicit markers: `truncated`, the
//! byte range shown, and a hint naming the call that reads on.

use oxytalon_api::pb;
use oxytalon_model::text::{has_hidden, replace_hidden};
use serde_json::{Value, json};

/// Hard cap on the JSON text of one tool result.
pub const MAX_RESULT_BYTES: usize = 24 * 1024;
/// Bytes of each head or body returned by default, and the most a call may ask for.
pub const DEFAULT_PART_BYTES: u32 = 4096;
pub const MAX_PART_BYTES: u32 = 16 * 1024;
/// Flows per page by default, and the most a call may ask for.
pub const DEFAULT_FLOWS: u32 = 20;
pub const MAX_FLOWS: u32 = 100;
/// Audit entries by default, and the most a call may ask for.
pub const DEFAULT_AUDIT: u32 = 20;
pub const MAX_AUDIT: u32 = 100;
/// Findings per `findings_list` page by default, and the most.
pub const DEFAULT_FINDINGS: u32 = 20;
pub const MAX_FINDINGS: u32 = 100;
/// Diff lines returned per message part.
pub const MAX_DIFF_LINES: usize = 300;
/// Longest single text field (URLs, errors, summaries) in listings.
pub const MAX_FIELD: usize = 512;

/// Printable text for some bytes, how it is encoded, and how many of the
/// bytes it covers. UTF-8 is returned as is (a character cut at the end is
/// left for the next slice), unless it holds characters nobody sees; those
/// and anything that is not text are escaped (`\r`, `\n`, `\t`, `\\`,
/// `\xNN`), so that sending the text back gives the same bytes.
pub fn bytes_text(b: &[u8]) -> (String, &'static str, usize) {
    match std::str::from_utf8(b) {
        Ok(s) => text(s),
        Err(e) if e.error_len().is_none() && e.valid_up_to() + 4 > b.len() => {
            text(std::str::from_utf8(&b[..e.valid_up_to()]).unwrap_or_default())
        }
        Err(_) => (escape(b), "escaped", b.len()),
    }
}

fn text(s: &str) -> (String, &'static str, usize) {
    if !has_hidden(s) {
        return (s.to_string(), "utf8", s.len());
    }
    let doubled = s.replace('\\', "\\\\");
    let shown = replace_hidden(&doubled, |c, out| {
        for b in c.encode_utf8(&mut [0; 4]).bytes() {
            out.push_str(&format!("\\x{b:02x}"));
        }
    });
    (shown.into_owned(), "escaped", s.len())
}

/// Escape bytes as printable ASCII (reversed by [`unescape`]).
pub fn escape(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len());
    for &c in b {
        match c {
            b'\\' => s.push_str("\\\\"),
            b'\r' => s.push_str("\\r"),
            b'\n' => s.push_str("\\n"),
            b'\t' => s.push_str("\\t"),
            0x20..=0x7e => s.push(c as char),
            _ => s.push_str(&format!("\\x{c:02x}")),
        }
    }
    s
}

/// Reverse [`escape`]: `\r`, `\n`, `\t`, `\\`, `\xNN`; other characters as
/// UTF-8.
pub fn unescape(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        match chars.next() {
            Some('r') => out.push(b'\r'),
            Some('n') => out.push(b'\n'),
            Some('t') => out.push(b'\t'),
            Some('\\') => out.push(b'\\'),
            Some('x') => {
                let h: String = chars.by_ref().take(2).collect();
                let v = u8::from_str_radix(&h, 16)
                    .ok()
                    .filter(|_| h.len() == 2)
                    .ok_or_else(|| format!("bad escape \\x{h}"))?;
                out.push(v);
            }
            Some(o) => return Err(format!("unknown escape \\{o}")),
            None => return Err("a lone \\ at the end".into()),
        }
    }
    Ok(out)
}

/// Make the head of a raw HTTP/1.x message use CRLF: every bare LF up to
/// and including the blank line that ends the head becomes CRLF, and a
/// missing blank line is added. The body is left exactly as given.
pub fn normalize_crlf(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len() + 32);
    let mut line_start = 0;
    for (i, &c) in b.iter().enumerate() {
        if c == b'\n' {
            let line = &b[line_start..i];
            let blank = line.is_empty() || line == b"\r";
            if !line.ends_with(b"\r") {
                out.push(b'\r');
            }
            out.push(b'\n');
            if blank {
                out.extend_from_slice(&b[i + 1..]);
                return out;
            }
            line_start = i + 1;
        } else {
            out.push(c);
        }
    }
    // No blank line: the input is all head.
    if !out.is_empty() {
        if !out.ends_with(b"\r\n") {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// A head or body slice as JSON, with explicit truncation markers. `more`
/// is the hint for reading on (`flow_get` with an offset...).
pub fn part(p: &pb::Part, more: impl Fn(u64) -> String) -> Value {
    let (text, encoding, used) = bytes_text(&p.data);
    let end = p.offset + used as u64;
    let truncated = p.truncated || used < p.data.len();
    let mut v = json!({
        "text": text,
        "encoding": encoding,
        "offset": p.offset,
        "total_len": p.total_len,
        "truncated": truncated,
    });
    if truncated {
        v["shown"] = json!(format!("bytes {}..{} of {}", p.offset, end, p.total_len));
        v["more"] = json!(more(end));
    }
    v
}

/// Cut a string to `max` bytes (on a character boundary) with a marker.
pub fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[cut: {} bytes in all]", &s[..end], s.len())
}

fn cut_strings(v: &mut Value, max: usize) {
    match v {
        Value::String(s) if s.len() > max => *s = clip(s, max),
        Value::Array(a) => a.iter_mut().for_each(|x| cut_strings(x, max)),
        Value::Object(m) => m.values_mut().for_each(|x| cut_strings(x, max)),
        _ => {}
    }
}

#[derive(Clone)]
enum Step {
    Key(String),
    Index(usize),
}

/// The path to the longest array (more than two items, so a cut always
/// shrinks it) in `v`.
fn longest_array(v: &Value, path: &mut Vec<Step>, best: &mut Option<(usize, Vec<Step>)>) {
    match v {
        Value::Array(a) => {
            if a.len() > 2 && best.as_ref().is_none_or(|(n, _)| a.len() > *n) {
                *best = Some((a.len(), path.clone()));
            }
            for (i, x) in a.iter().enumerate() {
                path.push(Step::Index(i));
                longest_array(x, path, best);
                path.pop();
            }
        }
        Value::Object(m) => {
            for (k, x) in m {
                path.push(Step::Key(k.clone()));
                longest_array(x, path, best);
                path.pop();
            }
        }
        _ => {}
    }
}

/// Halve the longest array, leaving a marker. Returns false when there is
/// none to cut.
fn cut_longest_array(v: &mut Value) -> bool {
    let mut best = None;
    longest_array(v, &mut Vec::new(), &mut best);
    let Some((_, path)) = best else {
        return false;
    };
    let mut cur = v;
    for step in path {
        cur = match step {
            Step::Key(k) => &mut cur[k.as_str()],
            Step::Index(i) => &mut cur[i],
        };
    }
    let Value::Array(a) = cur else {
        return false;
    };
    let keep = a.len() / 2;
    let dropped = a.len() - keep;
    a.truncate(keep);
    a.push(
        json!({ "truncated": format!("{dropped} more items not shown; narrow the query or page") }),
    );
    true
}

/// Make `v` fit in `max` bytes of JSON: first cut long strings, then halve
/// long arrays, each with a marker; as a last resort return the start of
/// the text.
pub fn cap(mut v: Value, max: usize) -> Value {
    let size = |v: &Value| serde_json::to_string(v).map_or(usize::MAX, |s| s.len());
    if size(&v) <= max {
        return v;
    }
    let mut limit = max / 4;
    while limit >= 64 {
        cut_strings(&mut v, limit);
        if size(&v) <= max {
            return v;
        }
        limit /= 2;
    }
    while size(&v) > max {
        if !cut_longest_array(&mut v) {
            let text = serde_json::to_string(&v).unwrap_or_default();
            return json!({
                "truncated": true,
                "note": "the result was too large and was cut; ask for less (smaller max_bytes or limit)",
                "start": clip(&text, max.saturating_sub(300)),
            });
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_round_trip() {
        assert_eq!(
            bytes_text(b"GET / HTTP/1.1\r\n"),
            ("GET / HTTP/1.1\r\n".into(), "utf8", 16)
        );
        let bin = [0u8, 0xff, b'\\', b'a', b'\r', b'\n', b'\t'];
        let (t, enc, n) = bytes_text(&bin);
        assert_eq!(
            (t.as_str(), enc, n),
            ("\\x00\\xff\\\\a\\r\\n\\t", "escaped", 7)
        );
        assert_eq!(unescape(&t).unwrap(), bin);
        assert_eq!(unescape("é\\x41").unwrap(), "éA".as_bytes());
        assert!(unescape("\\q").is_err());
        assert!(unescape("\\x4").is_err());
        assert!(unescape("x\\").is_err());
        // A character cut at the end of a slice is left for the next one.
        let s = "aé".as_bytes();
        assert_eq!(bytes_text(&s[..2]), ("a".into(), "utf8", 1));
    }

    #[test]
    fn hidden_characters_show_and_round_trip() {
        let raw = "GET /\\a HTTP/1.1\r\nX: ig\u{200b}nóre\u{1b}[2J\r\n\r\n".as_bytes();
        let (t, enc, n) = bytes_text(raw);
        assert_eq!((enc, n), ("escaped", raw.len()));
        assert_eq!(
            t,
            "GET /\\\\a HTTP/1.1\r\nX: ig\\xe2\\x80\\x8bnóre\\x1b[2J\r\n\r\n"
        );
        assert_eq!(unescape(&t).unwrap(), raw);
    }

    #[test]
    fn crlf_in_the_head_only() {
        assert_eq!(
            normalize_crlf(b"POST / HTTP/1.1\nHost: a\n\nx\ny"),
            b"POST / HTTP/1.1\r\nHost: a\r\n\r\nx\ny"
        );
        // Already CRLF: unchanged.
        let ok = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        assert_eq!(normalize_crlf(ok), ok);
        // Mixed, and a missing blank line.
        assert_eq!(
            normalize_crlf(b"GET / HTTP/1.1\r\nHost: a\n"),
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
        );
        assert_eq!(normalize_crlf(b"GET / HTTP/1.1"), b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(normalize_crlf(b""), b"");
    }

    #[test]
    fn parts_say_how_to_read_on() {
        let p = pb::Part {
            data: b"hello".to_vec(),
            offset: 10,
            total_len: 100,
            truncated: true,
        };
        let v = part(&p, |next| format!("offset={next}"));
        assert_eq!(v["text"], "hello");
        assert_eq!(v["truncated"], true);
        assert_eq!(v["shown"], "bytes 10..15 of 100");
        assert_eq!(v["more"], "offset=15");
        let whole = pb::Part {
            data: b"x".to_vec(),
            offset: 0,
            total_len: 1,
            truncated: false,
        };
        let v = part(&whole, |_| unreachable!());
        assert!(v.get("more").is_none());
    }

    #[test]
    fn cap_keeps_results_small_and_marks_cuts() {
        let small = json!({"a": 1});
        assert_eq!(cap(small.clone(), 100), small);

        let long = json!({ "body": "x".repeat(50_000), "id": 1 });
        let v = cap(long, 4096);
        let text = serde_json::to_string(&v).unwrap();
        assert!(text.len() <= 4096, "{}", text.len());
        assert!(text.contains("[cut: 50000 bytes in all]"));
        assert_eq!(v["id"], 1);

        let rows: Vec<Value> = (0..2000)
            .map(|i| json!({ "id": i, "host": "a.test" }))
            .collect();
        let v = cap(json!({ "flows": rows }), 4096);
        let text = serde_json::to_string(&v).unwrap();
        assert!(text.len() <= 4096, "{}", text.len());
        let flows = v["flows"].as_array().unwrap();
        assert!(
            flows.last().unwrap()["truncated"]
                .as_str()
                .unwrap()
                .contains("more items not shown")
        );
        assert_eq!(flows[0]["id"], 0);

        // Nothing left to cut: the start of the text, marked.
        let wide: serde_json::Map<String, Value> =
            (0..2000).map(|i| (format!("k{i}"), json!(i))).collect();
        let v = cap(Value::Object(wide), 1024);
        assert_eq!(v["truncated"], true);
        assert!(serde_json::to_string(&v).unwrap().len() <= 1024);
    }
}
