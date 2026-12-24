//! Pull a value out of a response: a regex group, an HTML form input's
//! value, a meta tag's content, a JSON path, a header, or a cookie set by
//! the response. Bodies are passed in decoded (content codings undone).

use regex::bytes::Regex;

use crate::message::Message;

/// Where an extraction rule looks.
#[derive(Debug, Clone)]
pub enum Extractor {
    /// The capture group (0: the whole match) of the first match in the
    /// head followed by the body.
    Regex { re: Regex, group: usize },
    /// `<input name="NAME" value="...">` (any attribute order and quoting).
    Form(String),
    /// `<meta name="NAME" content="...">` (or `property=`).
    Meta(String),
    /// A JSON path into the body (see [`json_path`]).
    Json(Vec<PathSeg>),
    /// A response header's value (the first one).
    Header(String),
    /// A cookie the response sets (`Set-Cookie`).
    Cookie(String),
}

impl Extractor {
    /// The value, or `None` when the response does not have it.
    pub fn extract(&self, head: &[u8], body: &[u8]) -> Option<String> {
        match self {
            Extractor::Regex { re, group } => {
                let mut all = Vec::with_capacity(head.len() + body.len());
                all.extend_from_slice(head);
                all.extend_from_slice(body);
                let c = re.captures(&all)?;
                let m = c.get(*group)?;
                Some(String::from_utf8_lossy(m.as_bytes()).into_owned())
            }
            Extractor::Form(name) => form_input(body, name),
            Extractor::Meta(name) => meta_content(body, name),
            Extractor::Json(path) => {
                let v: serde_json::Value = serde_json::from_slice(body).ok()?;
                json_value(&v, path)
            }
            Extractor::Header(name) => Message::parse(head).header(name),
            Extractor::Cookie(name) => {
                let m = Message::parse(head);
                m.headers_named("set-cookie")
                    .into_iter()
                    .rev()
                    .find_map(|h| {
                        let v = String::from_utf8_lossy(&head[h.value]).into_owned();
                        let pair = v.split(';').next()?;
                        let (n, val) = pair.split_once('=')?;
                        (n.trim() == name).then(|| val.trim().to_string())
                    })
            }
        }
    }
}

/// One step of a JSON path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathSeg {
    Key(String),
    Index(usize),
}

/// Parse a JSON path: `token`, `data.csrf`, `$.items[0].id`,
/// `["key.with.dots"]`, `a['b']`. Keys are taken literally.
pub fn json_path(path: &str) -> Result<Vec<PathSeg>, String> {
    let bad = |why: &str| format!("invalid JSON path {path:?}: {why}");
    let mut s = path.trim();
    if let Some(rest) = s.strip_prefix('$') {
        s = rest;
    }
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut first = true;
    while i < b.len() {
        match b[i] {
            b'.' => {
                i += 1;
                let start = i;
                while i < b.len() && b[i] != b'.' && b[i] != b'[' {
                    i += 1;
                }
                if i == start {
                    return Err(bad("empty key"));
                }
                if s[start..i].contains(']') {
                    return Err(bad("unexpected ']'"));
                }
                out.push(PathSeg::Key(s[start..i].to_string()));
            }
            b'[' => {
                i += 1;
                if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                    let q = b[i];
                    i += 1;
                    let start = i;
                    while i < b.len() && b[i] != q {
                        i += 1;
                    }
                    if i + 1 >= b.len() || b[i + 1] != b']' {
                        return Err(bad("unterminated quoted key"));
                    }
                    out.push(PathSeg::Key(s[start..i].to_string()));
                    i += 2;
                } else {
                    let start = i;
                    while i < b.len() && b[i].is_ascii_digit() {
                        i += 1;
                    }
                    if i == start || i >= b.len() || b[i] != b']' {
                        return Err(bad("use [N] for an index or [\"key\"] for a key"));
                    }
                    let n = s[start..i].parse().map_err(|_| bad("index too large"))?;
                    out.push(PathSeg::Index(n));
                    i += 1;
                }
            }
            _ if first => {
                let start = i;
                while i < b.len() && b[i] != b'.' && b[i] != b'[' {
                    i += 1;
                }
                if s[start..i].contains(']') {
                    return Err(bad("unexpected ']'"));
                }
                out.push(PathSeg::Key(s[start..i].to_string()));
            }
            b']' => return Err(bad("unexpected ']'")),
            _ => return Err(bad("expected '.' or '['")),
        }
        first = false;
    }
    if out.is_empty() {
        return Err(bad("empty"));
    }
    Ok(out)
}

/// The value at `path`: strings as they are, other scalars as JSON text,
/// objects and arrays as compact JSON; `None` for a missing key or `null`.
pub fn json_value(v: &serde_json::Value, path: &[PathSeg]) -> Option<String> {
    let mut cur = v;
    for seg in path {
        cur = match seg {
            PathSeg::Key(k) => cur.as_object()?.get(k)?,
            PathSeg::Index(n) => cur.as_array()?.get(*n)?,
        };
    }
    match cur {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

/// Undo the common HTML character references: named `amp lt gt quot apos
/// nbsp` and numeric ones.
pub fn html_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest[1..].find(';').map(|p| p + 1).filter(|p| *p <= 10);
        let decoded = end.and_then(|e| {
            let ent = &rest[1..e];
            let c = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some('\u{a0}'),
                _ => ent.strip_prefix('#').and_then(|n| {
                    let code = match n.strip_prefix(['x', 'X']) {
                        Some(h) => u32::from_str_radix(h, 16).ok(),
                        None => n.parse().ok(),
                    };
                    code.and_then(char::from_u32)
                }),
            };
            c.map(|c| (c, e))
        });
        match decoded {
            Some((c, e)) => {
                out.push(c);
                rest = &rest[e + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Tags named `tag` (case-insensitive) with their attributes (names lower
/// case, values unescaped).
pub fn tags(html: &[u8], tag: &str) -> Vec<Vec<(String, String)>> {
    let text = String::from_utf8_lossy(html);
    let lower = text.to_ascii_lowercase();
    let open = format!("<{tag}");
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(p) = lower[from..].find(&open) {
        let start = from + p + open.len();
        from = start;
        let next = lower.as_bytes().get(start).copied();
        if !matches!(next, Some(b' ' | b'\t' | b'\n' | b'\r' | b'/' | b'>')) {
            continue;
        }
        let (attrs, end) = attributes(&text[start..]);
        out.push(attrs);
        from = start + end;
    }
    out
}

/// Attributes of a tag up to its `>`; returns them and the bytes used.
fn attributes(s: &str) -> (Vec<(String, String)>, usize) {
    let b = s.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    loop {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        if i >= b.len() || b[i] == b'>' {
            return (out, (i + 1).min(b.len()));
        }
        let ns = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && !matches!(b[i], b'=' | b'>' | b'/') {
            i += 1;
        }
        let name = s[ns..i].to_ascii_lowercase();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                i += 1;
                let vs = i;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                value = html_unescape(&s[vs..i]);
                i = (i + 1).min(b.len());
            } else {
                let vs = i;
                while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
                    i += 1;
                }
                value = html_unescape(&s[vs..i]);
            }
        }
        if name.is_empty() {
            i += 1;
        } else {
            out.push((name, value));
        }
    }
}

/// An attribute's value (`name` in lower case).
pub fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// The value of the first `<input>` named `name` (empty when it has none).
pub fn form_input(html: &[u8], name: &str) -> Option<String> {
    tags(html, "input")
        .into_iter()
        .find(|a| attr(a, "name") == Some(name))
        .map(|a| attr(&a, "value").unwrap_or_default().to_string())
}

/// The content of the first `<meta>` whose `name` or `property` is `name`.
pub fn meta_content(html: &[u8], name: &str) -> Option<String> {
    tags(html, "meta")
        .into_iter()
        .find(|a| attr(a, "name") == Some(name) || attr(a, "property") == Some(name))
        .and_then(|a| attr(&a, "content").map(str::to_string))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nX-Csrf-Token: hdr\r\nSet-Cookie: sid=abc; Path=/\r\nset-cookie: other=1\r\n\r\n";

    #[test]
    fn form_inputs() {
        let html = br#"<form><INPUT type=hidden NAME="csrf" value='t&amp;1'>
            <input name=user value=bob/><input name="empty"><input name="csrf2" value="x">"#;
        assert_eq!(form_input(html, "csrf").as_deref(), Some("t&1"));
        assert_eq!(form_input(html, "user").as_deref(), Some("bob/"));
        assert_eq!(form_input(html, "empty").as_deref(), Some(""));
        assert_eq!(form_input(html, "missing"), None);
        // `value` before `name`, newlines in the tag, <inputs> is not <input>.
        let html = b"<inputs name=csrf value=no><input\n value=\"v1\"\n name=\"csrf\">";
        assert_eq!(form_input(html, "csrf").as_deref(), Some("v1"));
    }

    #[test]
    fn meta_tags() {
        let html = br#"<head><meta charset=utf-8><meta name="csrf-token" content="m&#x41;&#66;"><meta property="og:t" content=p>"#;
        assert_eq!(meta_content(html, "csrf-token").as_deref(), Some("mAB"));
        assert_eq!(meta_content(html, "og:t").as_deref(), Some("p"));
        assert_eq!(meta_content(html, "nope"), None);
    }

    #[test]
    fn json_paths() {
        let v: serde_json::Value = serde_json::from_str(
            r#"{"token":"t","data":{"items":[{"id":7},{"id":"x"}],"a.b":true,"n":null}}"#,
        )
        .unwrap();
        let get = |p: &str| json_value(&v, &json_path(p).unwrap());
        assert_eq!(get("token").as_deref(), Some("t"));
        assert_eq!(get("$.token").as_deref(), Some("t"));
        assert_eq!(get("data.items[0].id").as_deref(), Some("7"));
        assert_eq!(get("$.data.items[1].id").as_deref(), Some("x"));
        assert_eq!(get(r#"data["a.b"]"#).as_deref(), Some("true"));
        assert_eq!(get("data['a.b']").as_deref(), Some("true"));
        assert_eq!(get("data.items[0]").as_deref(), Some(r#"{"id":7}"#));
        assert_eq!(get("data.n"), None);
        assert_eq!(get("data.items[5]"), None);
        assert_eq!(get("token.x"), None);
        assert_eq!(
            json_path("$[0].a").unwrap(),
            vec![PathSeg::Index(0), PathSeg::Key("a".into())]
        );
        for bad in ["", "$", "a..b", "a[x]", "a[\"b]", "a]b", "a[1"] {
            assert!(json_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn headers_cookies_and_regex() {
        let body = b"token=abc123;";
        assert_eq!(
            Extractor::Header("x-csrf-token".into())
                .extract(HEAD, body)
                .as_deref(),
            Some("hdr")
        );
        assert_eq!(
            Extractor::Cookie("sid".into())
                .extract(HEAD, body)
                .as_deref(),
            Some("abc")
        );
        assert_eq!(Extractor::Cookie("nope".into()).extract(HEAD, body), None);
        let re = |p: &str, group| Extractor::Regex {
            re: Regex::new(p).unwrap(),
            group,
        };
        assert_eq!(
            re("token=([a-z0-9]+)", 1).extract(HEAD, body).as_deref(),
            Some("abc123")
        );
        // The head is searched too.
        assert_eq!(
            re("(?i)x-csrf-token: (\\w+)", 1)
                .extract(HEAD, body)
                .as_deref(),
            Some("hdr")
        );
        assert_eq!(re("token=([a-z]+)", 2).extract(HEAD, body), None);
        assert_eq!(re("zzz", 0).extract(HEAD, body), None);
    }

    #[test]
    fn entities() {
        assert_eq!(
            html_unescape("a&amp;b&lt;&#39;&#x27;&bogus;&"),
            "a&b<''&bogus;&"
        );
    }
}
