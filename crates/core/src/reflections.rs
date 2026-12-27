//! Reflections: where the values of a stored request come back in its
//! response, and how they were escaped on the way. What came back with its
//! special characters as they were sent is where markup injection starts.
//! A read of what is stored: nothing is sent, planted or audited.

use std::collections::BTreeMap;
use std::ops::Range;

use oxytalon_active::points::{PointOptions, points};
use oxytalon_model::Error;
use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::Engine;

/// Values shorter than this are not looked for: they are on every page.
pub const MIN_VALUE: usize = 3;
/// The same for values that are only digits.
pub const MIN_DIGITS: usize = 4;
/// A longer value is looked for by its first characters.
const MAX_VALUE: usize = 256;
/// A letters-and-digits value shorter than this counts only as a whole word.
const WHOLE_WORD: usize = 8;
const MAX_VALUES: usize = 300;
/// Places kept per value, and in all.
const MAX_HITS: usize = 50;
const MAX_ALL: usize = 1000;
/// Bytes of the decoded body searched.
const MAX_BODY: usize = 4 * 1024 * 1024;
/// Bytes shown around a hit.
const CONTEXT: usize = 40;

/// Headers whose values say nothing about where input goes: the browser
/// writes them alike for every request.
const DULL_HEADERS: &[&str] = &[
    "accept",
    "accept-encoding",
    "accept-language",
    "cache-control",
    "connection",
    "content-encoding",
    "content-length",
    "content-type",
    "cookie",
    "host",
    "keep-alive",
    "pragma",
    "priority",
    "te",
    "transfer-encoding",
    "upgrade",
    "upgrade-insecure-requests",
];

/// `FlowReflections`: one stored flow.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReflectionsReq {
    pub flow: i64,
}

/// The reflections of one flow.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Reflections {
    pub flow: i64,
    /// Values of the request that were looked for.
    pub values: usize,
    pub reflections: Vec<Reflection>,
    pub notes: Vec<String>,
}

/// One value that came back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reflection {
    /// Where the request has it: `query:q`, `cookie:lang`, `path`.
    pub from: Vec<String>,
    pub value: String,
    /// The value was cut to this for the search.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cut: bool,
    pub places: Vec<Place>,
    /// There are more places than those listed.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub more: bool,
}

/// One place in the response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Place {
    /// `response.head` or `response.body` (decoded).
    pub part: &'static str,
    pub offset: usize,
    pub length: usize,
    /// The special characters of the value that came back as they were sent.
    pub unescaped: String,
    /// How the others were written: `html`, `url`, `js`.
    pub escaped: Vec<&'static str>,
    pub before: String,
    pub text: String,
    pub after: String,
}

/// One way to write a character: its bytes, and the encoding (none: as it is).
struct Form {
    bytes: Vec<u8>,
    by: Option<&'static str>,
}

/// Every way `c` may come back.
fn forms(c: char) -> Vec<Form> {
    let mut out = Vec::new();
    let mut add = |by: Option<&'static str>, bytes: String| {
        out.push(Form {
            bytes: bytes.into_bytes(),
            by,
        });
    };
    if c.is_ascii_alphanumeric() {
        add(None, c.to_string());
        return out;
    }
    let n = c as u32;
    for name in match c {
        '<' => &["&lt;"][..],
        '>' => &["&gt;"],
        '"' => &["&quot;"],
        '\'' => &["&apos;"],
        '&' => &["&amp;"],
        _ => &[],
    } {
        add(Some("html"), name.to_string());
    }
    for r in [
        format!("&#{n};"),
        format!("&#0{n};"),
        format!("&#x{n:x};"),
        format!("&#x0{n:x};"),
    ] {
        add(Some("html"), r);
    }
    let mut utf8 = [0; 4];
    let percent: String = c
        .encode_utf8(&mut utf8)
        .bytes()
        .map(|b| format!("%{b:02x}"))
        .collect();
    add(Some("url"), percent);
    if c == ' ' {
        add(Some("url"), "+".into());
    }
    let mut units = [0; 2];
    let unicode: String = c
        .encode_utf16(&mut units)
        .iter()
        .map(|u| format!("\\u{u:04x}"))
        .collect();
    add(Some("js"), unicode);
    if n < 0x100 {
        add(Some("js"), format!("\\x{n:02x}"));
    }
    match c {
        '"' | '\'' | '/' | '\\' | '`' => add(Some("js"), format!("\\{c}")),
        '\n' => add(Some("js"), "\\n".into()),
        '\r' => add(Some("js"), "\\r".into()),
        '\t' => add(Some("js"), "\\t".into()),
        _ => {}
    }
    add(None, c.to_string());
    out
}

/// `s` starts with `f` (escapes in any case).
fn starts(s: &[u8], f: &Form) -> bool {
    match (s.get(..f.bytes.len()), f.by) {
        (Some(s), Some(_)) => s.eq_ignore_ascii_case(&f.bytes),
        (Some(s), None) => s == f.bytes,
        (None, _) => false,
    }
}

/// A value to look for.
struct Needle {
    forms: Vec<(char, Vec<Form>)>,
    re: Regex,
}

impl Needle {
    fn new(value: &str) -> Option<Needle> {
        let forms: Vec<_> = value.chars().map(|c| (c, forms(c))).collect();
        let mut p = String::new();
        let word = value.len() < WHOLE_WORD && value.bytes().all(|b| b.is_ascii_alphanumeric());
        if word {
            p.push_str("\\b");
        }
        for (_, f) in &forms {
            p.push_str("(?:");
            for (i, f) in f.iter().enumerate() {
                if i > 0 {
                    p.push('|');
                }
                p.push_str(if f.by.is_some() { "(?i:" } else { "(?:" });
                for b in &f.bytes {
                    match b.is_ascii_alphanumeric() {
                        true => p.push(char::from(*b)),
                        false => p.push_str(&format!("\\x{b:02x}")),
                    }
                }
                p.push(')');
            }
            p.push(')');
        }
        if word {
            p.push_str("\\b");
        }
        let re = RegexBuilder::new(&p)
            .unicode(false)
            .size_limit(4 << 20)
            .build()
            .ok()?;
        Some(Needle { forms, re })
    }

    /// How each character of `hit` was written: the ones as they were sent,
    /// and the encodings of the others.
    fn judge(&self, hit: &[u8]) -> (String, Vec<&'static str>) {
        // The form taken per character, tried in the pattern's order.
        let mut taken: Vec<usize> = Vec::new();
        let (mut at, mut from) = (vec![0usize], 0);
        while taken.len() < self.forms.len() || at.last() != Some(&hit.len()) {
            let here = *at.last().unwrap_or(&0);
            let next = self.forms.get(taken.len()).and_then(|(_, f)| {
                (from..f.len()).find(|&i| hit.get(here..).is_some_and(|s| starts(s, &f[i])))
            });
            match next {
                Some(i) => {
                    at.push(here + self.forms[taken.len()].1[i].bytes.len());
                    taken.push(i);
                    from = 0;
                }
                None => {
                    // Another way for the character before.
                    let Some(i) = taken.pop() else { break };
                    at.pop();
                    from = i + 1;
                }
            }
        }
        let mut raw = String::new();
        let mut by: Vec<&'static str> = Vec::new();
        for ((c, f), i) in self.forms.iter().zip(taken) {
            match f[i].by {
                Some(b) if !by.contains(&b) => by.push(b),
                Some(_) => {}
                None if is_special(*c) && !raw.contains(*c) => raw.push(*c),
                None => {}
            }
        }
        (raw, by)
    }
}

/// Characters that end a string, an attribute or a tag somewhere.
fn is_special(c: char) -> bool {
    "<>\"'`&\\/(){}[];=\r\n".contains(c)
}

/// A request with a rendered HTTP/2 head, written with a request line, which
/// is what the insertion points are read from.
fn with_request_line(request: &[u8]) -> Option<Vec<u8>> {
    if !request.starts_with(b":") {
        return None;
    }
    let (head, body) = oxytalon_active::raw::split_head_body(request);
    let (mut method, mut path, mut rest) = (&b""[..], &b""[..], Vec::new());
    for line in head.split_inclusive(|b| *b == b'\n') {
        if let Some(v) = line.strip_prefix(b":method: ") {
            method = v.trim_ascii();
        } else if let Some(v) = line.strip_prefix(b":path: ") {
            path = v.trim_ascii();
        } else if !line.starts_with(b":") {
            rest.extend_from_slice(line);
        }
    }
    let mut out = [method, b" ", path, b" HTTP/2\r\n"].concat();
    out.extend(rest);
    out.extend_from_slice(body);
    Some(out)
}

/// The values of a request (its body decoded) worth looking for, with the
/// places they are in.
fn values(request: &[u8]) -> Vec<(String, Vec<String>)> {
    let h2 = with_request_line(request);
    let request = h2.as_deref().unwrap_or(request);
    let (head, _) = oxytalon_active::raw::split_head_body(request);
    let head = String::from_utf8_lossy(head);
    let mut headers: Vec<String> = Vec::new();
    for line in head.split("\r\n").skip(1) {
        let Some((name, _)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let dull = DULL_HEADERS.contains(&name.as_str())
            || name.starts_with("sec-")
            || name.starts_with("if-");
        if !name.is_empty() && !dull && !headers.contains(&name) {
            headers.push(name);
        }
    }
    let found = points(
        request,
        &PointOptions {
            path: true,
            cookies: true,
            headers,
            ..Default::default()
        },
    );
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in found {
        let label = p.label();
        // A path is words the site chose; only what looks like input counts.
        let path = label.starts_with("path");
        let v = p.value.trim();
        let min = match v.bytes().all(|b| b.is_ascii_digit()) {
            true => MIN_DIGITS,
            false => MIN_VALUE,
        };
        if v.chars().count() < min
            || v.contains('\u{fffd}')
            || matches!(v, "true" | "false" | "null" | "undefined")
            || (path
                && v.chars()
                    .all(|c| c.is_ascii_alphabetic() || "-_.".contains(c)))
        {
            continue;
        }
        let from = out.entry(v.to_string()).or_default();
        if !from.contains(&label) {
            from.push(label);
        }
    }
    out.into_iter().collect()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Bytes around a hit, not cutting a character in two.
fn around(hay: &[u8], hit: &Range<usize>) -> (String, String) {
    let cont = |i: usize| hay.get(i).is_some_and(|b| b & 0xc0 == 0x80);
    let mut from = hit.start.saturating_sub(CONTEXT);
    while from < hit.start && cont(from) {
        from += 1;
    }
    let mut to = (hit.end + CONTEXT).min(hay.len());
    while to > hit.end && cont(to) {
        to -= 1;
    }
    (text(&hay[from..hit.start]), text(&hay[hit.end..to]))
}

/// Where the values of `request` are in a response; bodies decoded.
pub fn find(request: &[u8], head: &[u8], body: &[u8]) -> Reflections {
    let mut out = Reflections::default();
    let mut values = values(request);
    if values.len() > MAX_VALUES {
        out.notes.push(format!(
            "{} values in the request, the first {MAX_VALUES} looked for",
            values.len()
        ));
        values.truncate(MAX_VALUES);
    }
    if body.len() > MAX_BODY {
        out.notes
            .push(format!("the first {MAX_BODY} bytes of the body searched"));
    }
    let body = &body[..body.len().min(MAX_BODY)];
    out.values = values.len();
    let mut left = MAX_ALL;
    for (value, from) in values {
        let short: String = value.chars().take(MAX_VALUE).collect();
        let Some(needle) = Needle::new(&short) else {
            continue;
        };
        let mut r = Reflection {
            from,
            cut: short.len() < value.len(),
            value: short,
            places: Vec::new(),
            more: false,
        };
        for (part, hay) in [("response.head", head), ("response.body", body)] {
            for m in needle.re.find_iter(hay) {
                if r.places.len() >= MAX_HITS || left == 0 {
                    r.more = true;
                    break;
                }
                left -= 1;
                let (unescaped, escaped) = needle.judge(m.as_bytes());
                let (before, after) = around(hay, &m.range());
                r.places.push(Place {
                    part,
                    offset: m.start(),
                    length: m.len(),
                    unescaped,
                    escaped,
                    before,
                    text: text(m.as_bytes()),
                    after,
                });
            }
        }
        if !r.places.is_empty() {
            out.reflections.push(r);
        }
    }
    // What came back with its special characters first, then longer values.
    out.reflections.sort_by_key(|r| {
        let raw = r.places.iter().map(|p| p.unescaped.len()).max();
        std::cmp::Reverse((raw, r.value.len()))
    });
    out
}

impl Engine {
    /// `FlowReflections`: the values of a stored request in its response.
    pub fn flow_reflections(&self, r: &ReflectionsReq) -> Result<Reflections, Error> {
        let (flow, request_body, response_body) = {
            let reader = self.reader();
            let flow = reader.flow(r.flow)?;
            let request = reader.body(flow.request.body_hash.as_deref())?;
            let hash = flow.response.as_ref().and_then(|m| m.body_hash.as_deref());
            let response = reader.body(hash)?;
            (flow, request, response)
        };
        let Some(response) = &flow.response else {
            return Ok(Reflections {
                flow: r.flow,
                notes: vec!["the flow has no response".into()],
                ..Default::default()
            });
        };
        let limits = self.decode_limits();
        let mut request = flow.request.head.clone();
        request.extend(
            oxytalon_http::decode_message(
                &flow.request.head,
                &request_body,
                flow.request.body_truncated,
                &limits,
            )
            .body,
        );
        let decoded = oxytalon_http::decode_message(
            &response.head,
            &response_body,
            response.body_truncated,
            &limits,
        );
        let mut out = find(&request, &response.head, &decoded.body);
        if !decoded.info().complete {
            out.notes
                .push("the response body could not be decoded fully".into());
        }
        out.flow = r.flow;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places(value: &str, body: &str) -> Vec<(String, String, Vec<&'static str>)> {
        let q = oxytalon_active::encode::form_encode(value);
        let req = format!("GET /s?q={q} HTTP/1.1\r\nHost: a.test\r\n\r\n");
        let r = find(req.as_bytes(), b"HTTP/1.1 200 OK\r\n\r\n", body.as_bytes());
        let mut all = r.reflections.into_iter().filter(|r| r.from == ["query:q"]);
        let all = all.next().map(|r| r.places).unwrap_or_default();
        all.into_iter()
            .map(|p| (p.text, p.unescaped, p.escaped))
            .collect()
    }

    #[test]
    fn each_escaping_is_told_apart() {
        let v = "a<b>\"c d";
        let as_sent = places(v, "<p>a<b>\"c d</p>");
        assert_eq!(as_sent, [("a<b>\"c d".into(), "<>\"".into(), vec![])]);
        let html = places(v, "x a&lt;b&GT;&#34;c d");
        assert_eq!(html[0].1, "");
        assert_eq!(html[0].2, ["html"]);
        // Half of it escaped is the interesting case.
        let half = places(v, "x a&lt;b&gt;\"c d");
        assert_eq!((half[0].1.as_str(), &half[0].2[..]), ("\"", &["html"][..]));
        assert_eq!(places(v, "?q=a%3Cb%3e%22c+d")[0].2, ["url"]);
        assert_eq!(places(v, r#"{"q":"a\u003cb\u003E\"c d"}"#)[0].2, ["js"]);
        assert_eq!(
            places("naïve €", "na%C3%AFve%20&#8364;")[0].2,
            ["url", "html"]
        );
        assert_eq!(places("a\u{1F600}b", "a\\ud83d\\ude00b")[0].2, ["js"]);
        assert!(places(v, "a b c d").is_empty());
    }

    /// `&` and what it is escaped with start alike.
    #[test]
    fn a_value_that_looks_escaped_itself_is_read_right() {
        assert_eq!(places("x&amp;y", "x&amp;y")[0].1, "&;");
        let twice = places("x&amp;y", "x&amp;amp;y");
        assert_eq!((twice[0].1.as_str(), &twice[0].2[..]), (";", &["html"][..]));
    }

    #[test]
    fn values_that_are_everywhere_are_left_out() {
        assert!(places("ab", "ab ab").is_empty());
        assert!(places("123", "123").is_empty());
        assert_eq!(places("1234", "x=1234&y=91234").len(), 1);
        assert_eq!(places("cat", "concatenate cat, category").len(), 1);
        assert_eq!(places("canary99", "xcanary99x").len(), 1);
        assert!(places("true", "true").is_empty());
    }

    #[test]
    fn values_come_from_every_part_of_the_request() {
        let body = r#"{"user":{"name":"json-one"},"n":[12345]}"#;
        let req = format!(
            "POST /users/id-77/edit?q=canary HTTP/1.1\r\nHost: a.test\r\n\
             Accept: canary\r\nReferer: https://r.test/x\r\nX-Trace: trace-1\r\n\
             Cookie: lang=nl-NL; theme=canary\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let resp = "canary json-one 12345 https://r.test/x trace-1 nl-NL id-77 edit users";
        let r = find(
            req.as_bytes(),
            b"HTTP/1.1 200 OK\r\nX: canary\r\n\r\n",
            resp.as_bytes(),
        );
        let mut from: Vec<_> = r.reflections.iter().flat_map(|r| r.from.clone()).collect();
        from.sort();
        assert_eq!(from.len(), 8, "{from:?}");
        for want in ["query:q", "cookie:theme", "cookie:lang", "header:referer"] {
            assert!(from.iter().any(|f| f == want), "{want} in {from:?}");
        }
        let c = r.reflections.iter().find(|r| r.value == "canary").unwrap();
        assert_eq!(c.places[0].part, "response.head");
        assert_eq!((c.places[1].part, c.places[1].offset), ("response.body", 0));
    }

    #[test]
    fn http2_heads_are_read_too() {
        let req = b":method: GET\r\n:scheme: https\r\n:authority: canary.test\r\n\
            :path: /s?q=canary%3C\r\ncookie: a=token-9\r\n\r\n";
        let r = find(req, b":status: 200\r\n\r\n", b"canary< token-9");
        let from: Vec<_> = r.reflections.iter().map(|r| r.from.join(",")).collect();
        assert_eq!(from, ["query:q", "cookie:a"]);
        assert_eq!(r.reflections[0].places[0].unescaped, "<");
    }

    #[test]
    fn a_page_full_of_it_is_bounded() {
        let v = "<".repeat(2000);
        let r = places(&v, &"<".repeat(100_000));
        assert_eq!(r.len(), MAX_HITS);
        assert!(places(&"&".repeat(300), &"&amp;".repeat(2000)).len() <= MAX_HITS);
    }
}
