//! Put a value into a raw request: a query or body parameter's value, a
//! header's value, a cookie, or a `{{name}}` placeholder.
//!
//! Every edit replaces exactly the old value's bytes; everything else stays
//! byte for byte. When the body changed, the values of existing
//! `Content-Length` headers are set to the new length (none is added).
//! Bodies with chunked transfer coding are never edited.

use std::ops::Range;

use crate::message::{Message, splice};

/// Where an injection rule writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Into {
    /// A query parameter (every occurrence).
    Query,
    /// A body parameter: form-urlencoded, JSON (every key with that name,
    /// at any depth) or multipart form data.
    Body,
    /// Query and body.
    Param,
    /// A header's value; added when missing.
    Header,
    /// A cookie in the `Cookie` header; added when missing.
    Cookie,
}

/// What an edit did, for the flow's hook notes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Edited {
    pub bytes: Vec<u8>,
    /// Values replaced (or headers/cookies added).
    pub count: usize,
    pub body_changed: bool,
    /// Why nothing (or not everything) was done.
    pub note: Option<String>,
}

/// Percent-encode everything but `A-Z a-z 0-9 - . _ ~`.
pub fn url_encode(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn url_decode(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => match (hexval(b[i + 1]), hexval(b[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h << 4 | l);
                    i += 3;
                    continue;
                }
                _ => out.push(b'%'),
            },
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    out
}

fn hexval(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// JSON string contents for `v` (no quotes).
fn json_escape(v: &str) -> String {
    let s = serde_json::to_string(v).unwrap_or_default();
    s[1..s.len() - 1].to_string()
}

/// Value spans of `name=value` pairs named `name` in `a=1&b=2` (names
/// compared percent-decoded).
fn pair_values(s: &[u8], base: usize, name: &str) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut i = 0;
    for part in s.split(|b| *b == b'&') {
        let start = i;
        i += part.len() + 1;
        let Some(eq) = part.iter().position(|b| *b == b'=') else {
            continue;
        };
        if url_decode(&part[..eq]) == name.as_bytes() {
            out.push(base + start + eq + 1..base + start + part.len());
        }
    }
    out
}

/// Spans of values of JSON object members named `name`, at any depth.
/// Strings give the span inside the quotes (`true`), other values their
/// whole token (`false`).
fn json_values(b: &[u8], name: &str) -> Vec<(Range<usize>, bool)> {
    let mut out = Vec::new();
    let mut i = 0;
    let n = b.len();
    let skip_ws = |mut i: usize| {
        while i < n && b[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    // Index just past the string starting at `i` (a quote).
    let string_end = |mut i: usize| {
        i += 1;
        while i < n {
            match b[i] {
                b'\\' => i += 2,
                b'"' => return Some(i + 1),
                _ => i += 1,
            }
        }
        None
    };
    while i < n {
        if b[i] != b'"' {
            i += 1;
            continue;
        }
        let Some(end) = string_end(i) else { break };
        let key = &b[i + 1..end - 1];
        let after = skip_ws(end);
        if after < n && b[after] == b':' {
            let vs = skip_ws(after + 1);
            let decoded: Option<String> = serde_json::from_slice(&b[i..end]).ok();
            if decoded.as_deref() == Some(name) || key == name.as_bytes() {
                if vs < n && b[vs] == b'"' {
                    if let Some(ve) = string_end(vs) {
                        out.push((vs + 1..ve - 1, true));
                        i = ve;
                        continue;
                    }
                } else if vs < n && !matches!(b[vs], b'{' | b'[') {
                    let mut ve = vs;
                    while ve < n
                        && !matches!(b[ve], b',' | b'}' | b']')
                        && !b[ve].is_ascii_whitespace()
                    {
                        ve += 1;
                    }
                    if ve > vs {
                        out.push((vs..ve, false));
                    }
                }
            }
            i = after + 1;
        } else {
            i = end;
        }
    }
    out
}

/// The boundary of a multipart body, from `Content-Type`.
fn boundary(ct: &str) -> Option<String> {
    let lower = ct.to_ascii_lowercase();
    let p = lower.find("boundary=")? + "boundary=".len();
    let v = ct[p..].split(';').next()?.trim().trim_matches('"');
    (!v.is_empty()).then(|| v.to_string())
}

/// Content spans of multipart parts named `name`.
fn multipart_values(body: &[u8], boundary: &str, name: &str) -> Vec<Range<usize>> {
    let delim = format!("--{boundary}");
    let d = delim.as_bytes();
    let starts: Vec<usize> = find_all(body, d);
    let mut out = Vec::new();
    for w in starts.windows(2) {
        let part_start = w[0] + d.len();
        // The part ends at the line break before the next delimiter.
        let mut part_end = w[1];
        if body[..part_end].ends_with(b"\r\n") {
            part_end -= 2;
        } else if body[..part_end].ends_with(b"\n") {
            part_end -= 1;
        }
        let part = &body[part_start..part_end.max(part_start)];
        let m = Message::parse(part);
        if m.blank_at.is_none() {
            continue;
        }
        let disp = m.header("content-disposition").unwrap_or_default();
        let wanted = format!("name=\"{name}\"");
        let matched = disp.split(';').any(|p| p.trim() == wanted);
        if matched {
            out.push(part_start + m.head_end..part_end.max(part_start + m.head_end));
        }
    }
    out
}

fn find_all(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || hay.len() < needle.len() {
        return out;
    }
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            out.push(i);
            i += needle.len();
        } else {
            i += 1;
        }
    }
    out
}

/// Set the value of every `Content-Length` header to `len`.
fn fix_content_length(raw: Vec<u8>, len: usize) -> Vec<u8> {
    let m = Message::parse(&raw);
    let edits: Vec<(Range<usize>, Vec<u8>)> = m
        .headers_named("content-length")
        .into_iter()
        .map(|h| (h.value, len.to_string().into_bytes()))
        .collect();
    if edits.is_empty() {
        return raw;
    }
    splice(&raw, &edits)
}

/// Replace body spans and fix `Content-Length`.
fn edit_body(raw: &[u8], edits: Vec<(Range<usize>, Vec<u8>)>) -> Vec<u8> {
    let out = splice(raw, &edits);
    let m = Message::parse(&out);
    let len = m.body().len();
    fix_content_length(out, len)
}

/// Write `value` into `raw` at the place `into` and `name` say. `raw_value`
/// skips percent-encoding for query and form values.
pub fn inject(raw: &[u8], into: Into, name: &str, value: &str, raw_value: bool) -> Edited {
    let m = Message::parse(raw);
    let mut note = None;
    let mut head_edits: Vec<(Range<usize>, Vec<u8>)> = Vec::new();
    let mut body_edits: Vec<(Range<usize>, Vec<u8>)> = Vec::new();
    let encoded = if raw_value {
        value.to_string()
    } else {
        url_encode(value)
    };
    let unsafe_in_head = value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0);

    if matches!(into, Into::Query | Into::Param)
        && let Some(t) = m.target_span()
    {
        let target = &raw[t.clone()];
        if let Some(q) = target.iter().position(|b| *b == b'?') {
            let qs = &target[q + 1..];
            let qs = &qs[..qs.iter().position(|b| *b == b'#').unwrap_or(qs.len())];
            for r in pair_values(qs, t.start + q + 1, name) {
                head_edits.push((r, encoded.clone().into_bytes()));
            }
        }
    }
    if matches!(into, Into::Body | Into::Param) {
        let body = m.body();
        if !body.is_empty() && m.is_chunked() {
            note = Some("the body is chunked: not edited".to_string());
        } else if !body.is_empty() {
            let base = m.head_end;
            let ct = m
                .header("content-type")
                .unwrap_or_default()
                .to_ascii_lowercase();
            let trimmed = body.iter().find(|b| !b.is_ascii_whitespace()).copied();
            if ct.contains("multipart/") {
                if let Some(bd) = boundary(&m.header("content-type").unwrap_or_default()) {
                    for r in multipart_values(body, &bd, name) {
                        body_edits.push((base + r.start..base + r.end, value.as_bytes().to_vec()));
                    }
                }
            } else if ct.contains("json") || (ct.is_empty() && matches!(trimmed, Some(b'{' | b'[')))
            {
                for (r, quoted) in json_values(body, name) {
                    let v = if quoted {
                        json_escape(value)
                    } else {
                        format!("\"{}\"", json_escape(value))
                    };
                    body_edits.push((base + r.start..base + r.end, v.into_bytes()));
                }
            } else {
                for r in pair_values(body, base, name) {
                    body_edits.push((r, encoded.clone().into_bytes()));
                }
            }
        }
    }
    if into == Into::Header {
        if unsafe_in_head {
            return Edited {
                bytes: raw.to_vec(),
                note: Some("the value holds CR, LF or NUL: not put in a header".into()),
                ..Default::default()
            };
        }
        let hs = m.headers_named(name);
        if hs.is_empty() {
            return add_header(raw, &m, name, value);
        }
        for h in hs {
            head_edits.push((h.value, value.as_bytes().to_vec()));
        }
    }
    if into == Into::Cookie {
        if unsafe_in_head || value.contains(';') {
            return Edited {
                bytes: raw.to_vec(),
                note: Some("the value holds ';', CR, LF or NUL: not put in a cookie".into()),
                ..Default::default()
            };
        }
        return set_cookies(raw, &[(name.to_string(), value.to_string())]);
    }
    let count = head_edits.len() + body_edits.len();
    if count == 0 {
        return Edited {
            bytes: raw.to_vec(),
            note: note.or_else(|| Some(format!("no parameter {name:?} found"))),
            ..Default::default()
        };
    }
    let body_changed = !body_edits.is_empty();
    let mut edits = head_edits;
    edits.extend(body_edits);
    edits.sort_by_key(|(r, _)| r.start);
    let bytes = if body_changed {
        edit_body(raw, edits)
    } else {
        splice(raw, &edits)
    };
    Edited {
        bytes,
        count,
        body_changed,
        note,
    }
}

fn add_header(raw: &[u8], m: &Message<'_>, name: &str, value: &str) -> Edited {
    let Some(at) = m.blank_at else {
        return Edited {
            bytes: raw.to_vec(),
            note: Some("the head has no end: header not added".into()),
            ..Default::default()
        };
    };
    let name = if m.is_h2() {
        name.to_ascii_lowercase()
    } else {
        name.to_string()
    };
    let mut line = format!("{name}: {value}").into_bytes();
    line.extend_from_slice(m.eol());
    Edited {
        bytes: splice(raw, &[(at..at, line)]),
        count: 1,
        body_changed: false,
        note: None,
    }
}

/// Merge cookies into the request's `Cookie` header(s): a cookie already
/// there gets the new value in place, the others are appended to the first
/// `Cookie` header (or a new one, added at the end of the head). Cookies in
/// the request that are not in `cookies` stay.
pub fn set_cookies(raw: &[u8], cookies: &[(String, String)]) -> Edited {
    if cookies.is_empty() {
        return Edited {
            bytes: raw.to_vec(),
            ..Default::default()
        };
    }
    let m = Message::parse(raw);
    let headers = m.headers_named("cookie");
    let mut done = vec![false; cookies.len()];
    let mut edits: Vec<(Range<usize>, Vec<u8>)> = Vec::new();
    for h in &headers {
        let v = h.value.clone();
        let mut i = v.start;
        for pair in raw[v.clone()].split(|b| *b == b';') {
            let start = i;
            i += pair.len() + 1;
            let lead = pair.iter().take_while(|b| **b == b' ').count();
            let Some(eq) = pair.iter().position(|b| *b == b'=') else {
                continue;
            };
            let pname = String::from_utf8_lossy(&pair[lead..eq]);
            let pname = pname.trim_end();
            // A name given twice in the request gets the value each time.
            if let Some(k) = cookies.iter().position(|(n, _)| n == pname) {
                let mut ve = start + pair.len();
                while ve > start + eq + 1 && raw[ve - 1] == b' ' {
                    ve -= 1;
                }
                edits.push((start + eq + 1..ve, cookies[k].1.clone().into_bytes()));
                done[k] = true;
            }
        }
    }
    let rest: Vec<String> = cookies
        .iter()
        .zip(&done)
        .filter(|(_, d)| !**d)
        .map(|((n, v), _)| format!("{n}={v}"))
        .collect();
    let mut count = edits.len();
    if !rest.is_empty() {
        let joined = rest.join("; ");
        match headers.first() {
            Some(h) => {
                let at = h.value.end;
                let sep = if h.value.is_empty() { "" } else { "; " };
                edits.push((at..at, format!("{sep}{joined}").into_bytes()));
                count += rest.len();
            }
            None => {
                let mut e = {
                    let out = splice(raw, &edits);
                    let m2 = Message::parse(&out);
                    add_header(&out, &m2, "Cookie", &joined)
                };
                e.count = count + rest.len();
                return e;
            }
        }
    }
    edits.sort_by_key(|(r, _)| r.start);
    Edited {
        bytes: splice(raw, &edits),
        count,
        body_changed: false,
        note: None,
    }
}

/// Replace `{{name}}` (or `{{name|url}}`, percent-encoded) wherever a value
/// is known; unknown names stay as written and are returned. In a chunked
/// body nothing is replaced.
pub fn placeholders(raw: &[u8], lookup: &dyn Fn(&str) -> Option<String>) -> (Edited, Vec<String>) {
    let m = Message::parse(raw);
    let chunked = m.is_chunked();
    let mut edits: Vec<(Range<usize>, Vec<u8>)> = Vec::new();
    let mut unknown = Vec::new();
    let mut body_changed = false;
    let mut skipped_chunked = false;
    let mut i = 0;
    while let Some(p) = find_from(raw, b"{{", i) {
        let Some(e) = find_from(raw, b"}}", p + 2) else {
            break;
        };
        let inner = &raw[p + 2..e];
        let valid = !inner.is_empty()
            && inner.len() <= 80
            && inner
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'|'));
        if !valid {
            i = p + 2;
            continue;
        }
        let inner = String::from_utf8_lossy(inner).into_owned();
        let (name, enc) = match inner.split_once('|') {
            Some((n, "url")) => (n.to_string(), true),
            Some(_) => {
                i = e + 2;
                continue;
            }
            None => (inner.clone(), false),
        };
        match lookup(&name) {
            Some(v) => {
                let in_body = p >= m.head_end;
                if in_body && chunked {
                    skipped_chunked = true;
                } else {
                    let v = if enc { url_encode(&v) } else { v };
                    if !in_body && v.bytes().any(|b| b == b'\r' || b == b'\n') {
                        unknown.push(format!("{name} (CR/LF in a head value)"));
                    } else {
                        body_changed |= in_body;
                        edits.push((p..e + 2, v.into_bytes()));
                    }
                }
            }
            None => unknown.push(name),
        }
        i = e + 2;
    }
    let count = edits.len();
    let bytes = if body_changed {
        edit_body(raw, edits)
    } else {
        splice(raw, &edits)
    };
    (
        Edited {
            bytes,
            count,
            body_changed,
            note: skipped_chunked
                .then(|| "the body is chunked: placeholders in it not replaced".into()),
        },
        unknown,
    )
}

fn find_from(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `a` and `b` are equal except that `old` became `new` at the same place.
    fn only_changed(a: &[u8], b: &[u8], old: &[u8], new: &[u8]) {
        let at = a
            .windows(old.len())
            .position(|w| w == old)
            .unwrap_or_else(|| panic!("{:?} not in input", String::from_utf8_lossy(old)));
        let expect = [&a[..at], new, &a[at + old.len()..]].concat();
        assert_eq!(String::from_utf8_lossy(b), String::from_utf8_lossy(&expect));
    }

    #[test]
    fn query_params() {
        let raw = b"GET /p?a=1&csrf=OLD&csrf=OLD2&x HTTP/1.1\r\nHost:  h \r\nX-Odd:\tv\r\n\r\n";
        let e = inject(raw, Into::Query, "csrf", "n w/", false);
        assert_eq!(e.count, 2);
        assert_eq!(
            e.bytes,
            b"GET /p?a=1&csrf=n%20w%2F&csrf=n%20w%2F&x HTTP/1.1\r\nHost:  h \r\nX-Odd:\tv\r\n\r\n"
        );
        let e = inject(raw, Into::Query, "csrf", "n w/", true);
        assert!(e.bytes.starts_with(b"GET /p?a=1&csrf=n w/&csrf"));
        let e = inject(raw, Into::Query, "nope", "v", false);
        assert_eq!((e.count, e.bytes.as_slice()), (0, raw.as_slice()));
        assert!(e.note.unwrap().contains("nope"));
        // Encoded names match; the fragment is left alone.
        let raw = b"GET /p?cs%72f=1#csrf=2 HTTP/1.1\r\n\r\n";
        let e = inject(raw, Into::Query, "csrf", "Z", false);
        assert_eq!(e.bytes, b"GET /p?cs%72f=Z#csrf=2 HTTP/1.1\r\n\r\n");
        // HTTP/2 :path.
        let raw = b":method: GET\r\n:path: /x?csrf=1\r\n:authority: a\r\n\r\n";
        let e = inject(raw, Into::Param, "csrf", "2", false);
        assert_eq!(
            e.bytes,
            b":method: GET\r\n:path: /x?csrf=2\r\n:authority: a\r\n\r\n"
        );
    }

    #[test]
    fn form_body_and_content_length() {
        let raw = b"POST /login HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 26\r\n\r\nuser=bob&csrf=OLD&remember";
        let e = inject(raw, Into::Body, "csrf", "abc+/=", false);
        assert!(e.body_changed);
        let body = b"user=bob&csrf=abc%2B%2F%3D&remember";
        let expect = [
            b"POST /login HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: ".as_slice(),
            body.len().to_string().as_bytes(),
            b"\r\n\r\n",
            body,
        ]
        .concat();
        assert_eq!(
            String::from_utf8_lossy(&e.bytes),
            String::from_utf8_lossy(&expect)
        );
        // Same length: only the value changes.
        let e = inject(raw, Into::Param, "csrf", "NEW", false);
        only_changed(raw, &e.bytes, b"OLD", b"NEW");
        // No Content-Length header: none is added.
        let raw = b"POST / HTTP/1.1\r\n\r\ncsrf=1";
        assert_eq!(
            inject(raw, Into::Body, "csrf", "22", false).bytes,
            b"POST / HTTP/1.1\r\n\r\ncsrf=22"
        );
    }

    #[test]
    fn chunked_bodies_are_not_edited() {
        let raw = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n6\r\ncsrf=1\r\n0\r\n\r\n";
        let e = inject(raw, Into::Body, "csrf", "2", false);
        assert_eq!(e.bytes, raw);
        assert!(e.note.unwrap().contains("chunked"));
    }

    #[test]
    fn json_bodies() {
        let raw = b"POST /api HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 72\r\n\r\n{\"csrf\" : \"OLD\", \"nested\": {\"csrf\":12, \"s\":\"\\\"csrf\\\": 1\"}, \"list\":[1]}";
        let e = inject(raw, Into::Body, "csrf", "N\"V", false);
        assert_eq!(e.count, 2, "{}", String::from_utf8_lossy(&e.bytes));
        let text = String::from_utf8_lossy(&e.bytes);
        assert!(text.contains("{\"csrf\" : \"N\\\"V\", \"nested\": {\"csrf\":\"N\\\"V\", \"s\":\"\\\"csrf\\\": 1\"}"), "{text}");
        let m = Message::parse(&e.bytes);
        assert_eq!(
            m.header("content-length").unwrap(),
            m.body().len().to_string()
        );
        let v: serde_json::Value = serde_json::from_slice(m.body()).unwrap();
        assert_eq!(v["csrf"], "N\"V");
        // Same-length value: byte-exact elsewhere.
        let e = inject(raw, Into::Body, "csrf", "NEW", false);
        let text = String::from_utf8_lossy(&e.bytes);
        assert!(text.ends_with("\r\n\r\n{\"csrf\" : \"NEW\", \"nested\": {\"csrf\":\"NEW\", \"s\":\"\\\"csrf\\\": 1\"}, \"list\":[1]}"), "{text}");
    }

    #[test]
    fn multipart_bodies() {
        let body = b"--XX\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\nOLD\r\n--XX\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\n\r\ncsrf=1\r\n--XX--\r\n";
        let raw = [
            format!("POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=XX\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes(),
            body,
        ]
        .concat();
        let e = inject(&raw, Into::Body, "csrf", "NEW", false);
        assert_eq!(e.count, 1);
        only_changed(&raw, &e.bytes, b"OLD", b"NEW");
        let e = inject(&raw, Into::Body, "csrf", "LONGER", false);
        let m = Message::parse(&e.bytes);
        assert_eq!(
            m.header("content-length").unwrap(),
            m.body().len().to_string()
        );
    }

    #[test]
    fn headers() {
        let raw = b"GET / HTTP/1.1\r\nX-CSRF-Token:  old  \r\nx-csrf-token:old2\r\n\r\nbody";
        let e = inject(raw, Into::Header, "X-Csrf-Token", "new", false);
        assert_eq!(
            e.bytes,
            b"GET / HTTP/1.1\r\nX-CSRF-Token:  new  \r\nx-csrf-token:new\r\n\r\nbody"
        );
        let raw = b"GET / HTTP/1.1\nHost: a\n\nbody";
        let e = inject(raw, Into::Header, "X-Token", "v", false);
        assert_eq!(e.bytes, b"GET / HTTP/1.1\nHost: a\nX-Token: v\n\nbody");
        let raw = b":method: GET\r\n:path: /\r\n\r\n";
        let e = inject(raw, Into::Header, "X-Token", "v", false);
        assert_eq!(e.bytes, b":method: GET\r\n:path: /\r\nx-token: v\r\n\r\n");
        let e = inject(raw, Into::Header, "X-Token", "a\r\nInjected: 1", false);
        assert_eq!(e.bytes, raw);
    }

    #[test]
    fn cookies_merge() {
        let raw = b"GET / HTTP/1.1\r\nCookie: a=1; sid=OLD;b=2\r\nCookie: sid=X\r\n\r\n";
        let e = set_cookies(
            raw,
            &[("sid".into(), "NEW".into()), ("c".into(), "3".into())],
        );
        assert_eq!(
            e.bytes,
            b"GET / HTTP/1.1\r\nCookie: a=1; sid=NEW;b=2; c=3\r\nCookie: sid=NEW\r\n\r\n"
        );
        let raw = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        let e = set_cookies(raw, &[("sid".into(), "1".into()), ("c".into(), "3".into())]);
        assert_eq!(
            e.bytes,
            b"GET / HTTP/1.1\r\nHost: a\r\nCookie: sid=1; c=3\r\n\r\n"
        );
        let e = inject(raw, Into::Cookie, "sid", "a;b", false);
        assert_eq!(e.bytes, raw);
        // HTTP/2 heads get a lower-case header.
        let raw = b":method: GET\r\n\r\n";
        assert_eq!(
            set_cookies(raw, &[("a".into(), "b".into())]).bytes,
            b":method: GET\r\ncookie: a=b\r\n\r\n"
        );
    }

    #[test]
    fn placeholder_replacement() {
        let raw = b"POST /x?t={{csrf|url}} HTTP/1.1\r\nX-T: {{csrf}}\r\nContent-Length: 18\r\n\r\ntoken={{csrf}}&{{nope}}{{ {{a b}}";
        let vals = |n: &str| (n == "csrf").then(|| "a b".to_string());
        let (e, unknown) = placeholders(raw, &vals);
        assert_eq!(unknown, ["nope"]);
        assert_eq!(e.count, 3);
        let body = b"token=a b&{{nope}}{{ {{a b}}";
        let expect = [
            format!(
                "POST /x?t=a%20b HTTP/1.1\r\nX-T: a b\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
            body,
        ]
        .concat();
        assert_eq!(
            String::from_utf8_lossy(&e.bytes),
            String::from_utf8_lossy(&expect)
        );
        // Nothing known: the bytes are untouched (fuzzer § markers too).
        let raw = b"GET /\xc2\xa7x\xc2\xa7 HTTP/1.1\r\n\r\n{{zz}}";
        let (e, _) = placeholders(raw, &vals);
        assert_eq!(e.bytes, raw);
        assert!(!e.body_changed);
    }
}
