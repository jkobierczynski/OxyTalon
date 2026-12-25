//! What a response holds besides its text: the comments of its code, the
//! scripts it runs and the links it has. The project search lists and
//! searches these (kinds `code_comment`, `script` and `link`).
//!
//! Pure and bounded: the first [`BODY_MAX`] bytes, at most [`MAX_PARTS`]
//! parts. Nothing runs and nothing is fetched. HTML is read with a tag
//! scanner, not a parser, so markup that scripts write is not seen.

use std::borrow::Cow;
use std::ops::Range;

use oxytalon_jsminer::{is_js_type, lex, resolve_url};

use crate::response_mods::{find_ci, parse_tag, raw_text_end};

/// Bytes of a body that are read.
const BODY_MAX: usize = 8 * 1024 * 1024;
/// Parts of one kind taken from one body.
const MAX_PARTS: usize = 20_000;
const MAX_TOKENS: usize = 4_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PartKind {
    Comment,
    Script,
    Link,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Part {
    /// `HTML comment`, `inline script`, `onclick handler`, `href of <a>`...
    pub what: String,
    /// The comment's text, the code, or the link as an absolute URL.
    pub value: String,
    /// Where it is written, in bytes.
    pub at: Range<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Media {
    Html,
    Xml,
    Js,
    Css,
    Json,
    Other,
}

/// What a body is: by its content type, else by how it starts.
fn media(content_type: &str, body: &str) -> Media {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let start = body.trim_start_matches('\u{feff}').trim_start();
    let starts = |s: &str| {
        start
            .get(..s.len())
            .is_some_and(|x| x.eq_ignore_ascii_case(s))
    };
    if ct == "text/html" || ct == "application/xhtml+xml" {
        Media::Html
    } else if ct.contains("javascript") || ct.contains("ecmascript") {
        Media::Js
    } else if ct == "text/css" {
        Media::Css
    } else if ct.contains("json") {
        Media::Json
    } else if ct.ends_with("xml") {
        Media::Xml
    } else if (ct.is_empty() || ct == "text/plain") && (starts("<!doctype html") || starts("<html"))
    {
        Media::Html
    } else if (ct.is_empty() || ct.starts_with("text/")) && starts("<?xml") {
        Media::Xml
    } else {
        Media::Other
    }
}

/// The body as text with every byte in its place: one that is not UTF-8
/// becomes `?`.
fn same_length(body: &[u8]) -> Cow<'_, str> {
    if let Ok(s) = std::str::from_utf8(body) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(body.len());
    for c in body.utf8_chunks() {
        out.push_str(c.valid());
        out.extend(c.invalid().iter().map(|_| '?'));
    }
    Cow::Owned(out)
}

/// The parts of a kind in a response body fetched from `url`.
pub(crate) fn parts(kind: PartKind, url: &str, content_type: &str, body: &[u8]) -> Vec<Part> {
    let text = same_length(&body[..body.len().min(BODY_MAX)]);
    let mut r = Reader {
        kind,
        src: &text,
        base: url.to_string(),
        out: Vec::new(),
    };
    let all = 0..text.len();
    match media(content_type, &text) {
        Media::Html => r.html(),
        Media::Xml => {
            r.markup_comments("XML comment");
            r.plain_links(all);
        }
        Media::Js => {
            if kind == PartKind::Script {
                r.push("script file", &text, all);
            } else {
                r.js(all);
            }
        }
        Media::Css => r.css(all),
        Media::Json | Media::Other => r.plain_links(all),
    }
    r.out
}

/// The links in a response's head: `Location`, `Link` and the like.
pub(crate) fn head_links(url: &str, head: &[u8]) -> Vec<Part> {
    let text = same_length(head);
    let mut r = Reader {
        kind: PartKind::Link,
        src: &text,
        base: url.to_string(),
        out: Vec::new(),
    };
    let mut from = 0;
    for line in text.split_inclusive('\n') {
        let at = from;
        from += line.len();
        let Some((name, value)) = line.split_once(':').filter(|(n, _)| !n.is_empty()) else {
            continue;
        };
        let start = at + name.len() + 1;
        let what = format!("{name} header");
        match name.to_ascii_lowercase().as_str() {
            "location" | "content-location" | "sourcemap" | "x-sourcemap" => {
                r.link(&what, start..start + value.len(), false);
            }
            "refresh" => r.refresh(&what, start..start + value.len()),
            "link" => {
                let mut i = 0;
                while let Some(o) = value[i..].find('<') {
                    let Some(c) = value[i + o..].find('>') else {
                        break;
                    };
                    r.link(&what, start + i + o + 1..start + i + o + c, false);
                    i += o + c + 1;
                }
            }
            _ => {}
        }
    }
    r.out
}

struct Reader<'a> {
    kind: PartKind,
    src: &'a str,
    /// What links are relative to.
    base: String,
    out: Vec<Part>,
}

/// Attributes that hold one URL.
const URL_ATTRS: &[&str] = &[
    "href",
    "src",
    "action",
    "formaction",
    "xlink:href",
    "data",
    "poster",
    "background",
    "cite",
    "longdesc",
    "manifest",
    "ping",
    "codebase",
];

impl Reader<'_> {
    fn full(&self) -> bool {
        self.out.len() >= MAX_PARTS
    }

    fn push(&mut self, what: &str, value: &str, at: Range<usize>) {
        if !self.full() && !value.trim().is_empty() {
            self.out.push(Part {
                what: what.into(),
                value: value.trim().into(),
                at,
            });
        }
    }

    /// The written range `at` without the white space around it.
    fn trimmed(&self, at: Range<usize>) -> Range<usize> {
        let s = &self.src[at.clone()];
        let start = at.start + (s.len() - s.trim_start().len());
        start..start + s.trim().len()
    }

    /// A link as written at `at`, made absolute. `entities`: it is HTML.
    fn link(&mut self, what: &str, at: Range<usize>, entities: bool) {
        let at = self.trimmed(at);
        let raw = &self.src[at.clone()];
        let value: String = if entities && raw.contains('&') {
            let b = oxytalon_codec::text::html_decode(raw.as_bytes()).bytes;
            String::from_utf8_lossy(&b).into_owned()
        } else {
            raw.to_string()
        };
        self.link_value(what, &value, at);
    }

    fn link_value(&mut self, what: &str, value: &str, at: Range<usize>) {
        // Browsers leave these out of a URL.
        let value: String = value
            .chars()
            .filter(|c| !matches!(c, '\n' | '\r' | '\t'))
            .collect();
        let value = value.trim();
        if value.is_empty() || value.starts_with('#') {
            return;
        }
        let scheme = value
            .split_once(':')
            .map(|(s, _)| s.to_ascii_lowercase())
            .filter(|s| {
                s.starts_with(|c: char| c.is_ascii_alphabetic())
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
            });
        let url = match scheme.as_deref() {
            Some("javascript" | "data" | "about" | "blob") => return,
            Some(_) => value.to_string(),
            None => resolve_url(&self.base, value),
        };
        self.push(what, &url, at);
    }

    /// `5; url=/next`.
    fn refresh(&mut self, what: &str, at: Range<usize>) {
        let s = &self.src[at.clone()];
        if let Some(p) = find_ci(s.as_bytes(), 0, b"url=") {
            let v = s[p + 4..].trim_matches(|c: char| c.is_whitespace() || "'\"".contains(c));
            let start = at.start + (v.as_ptr() as usize - s.as_ptr() as usize);
            self.link(what, start..start + v.len(), true);
        }
    }

    fn html(&mut self) {
        let src = self.src.as_bytes();
        let mut based = false;
        let mut i = 0;
        while let Some(p) = self.src.get(i..).and_then(|s| s.find('<')) {
            if self.full() {
                return;
            }
            i += p;
            if src[i..].starts_with(b"<!--") {
                let end = self.src[i + 4..].find("-->").map(|e| i + 4 + e);
                let stop = end.unwrap_or(src.len());
                if self.kind == PartKind::Comment {
                    let at = self.trimmed(i + 4..stop);
                    self.push("HTML comment", &self.src[at.clone()], at);
                }
                i = end.map_or(src.len(), |e| e + 3);
                continue;
            }
            if !src.get(i + 1).is_some_and(u8::is_ascii_alphabetic) {
                i += 1;
                continue;
            }
            let Some(tag) = parse_tag(src, i) else {
                return;
            };
            let value = |name: &str| {
                tag.attrs
                    .iter()
                    .find(|a| a.name == name)
                    .and_then(|a| a.value.clone())
            };
            if tag.name == "base"
                && !based
                && let Some(v) = value("href")
            {
                based = true;
                self.base = resolve_url(&self.base, self.src[v].trim());
            }
            for a in &tag.attrs {
                let Some(v) = a.value.clone() else { continue };
                self.attribute(&tag.name, &a.name, v);
            }
            if tag.name == "meta"
                && self.kind == PartKind::Link
                && value("http-equiv").is_some_and(|v| self.src[v].eq_ignore_ascii_case("refresh"))
                && let Some(v) = value("content")
            {
                self.refresh("refresh of <meta>", v);
            }
            i = tag.end;
            if tag.self_closing
                || !matches!(tag.name.as_str(), "script" | "style" | "textarea" | "title")
            {
                continue;
            }
            let end = raw_text_end(src, tag.end, &tag.name);
            let close = format!("</{}", tag.name);
            let inner = tag.end
                ..src[tag.end..end]
                    .windows(close.len())
                    .rposition(|w| w.eq_ignore_ascii_case(close.as_bytes()))
                    .map_or(end, |p| tag.end + p);
            match tag.name.as_str() {
                "style" => self.css(inner),
                "script" if value("src").is_none() => {
                    let js = value("type").is_none_or(|v| is_js_type(&self.src[v]));
                    match self.kind {
                        PartKind::Script if js => {
                            let at = self.trimmed(inner);
                            self.push("inline script", &self.src[at.clone()], at);
                        }
                        _ if js => self.js(inner),
                        _ => self.plain_links(inner),
                    }
                }
                _ => {}
            }
            i = end;
        }
    }

    fn attribute(&mut self, tag: &str, name: &str, at: Range<usize>) {
        let url = URL_ATTRS.contains(&name) && !(name == "data" && tag != "object");
        match self.kind {
            PartKind::Link => {
                if url {
                    self.link(&format!("{name} of <{tag}>"), at, true);
                } else if name == "srcset" || name == "imagesrcset" {
                    let mut from = at.start;
                    let set = &self.src[at];
                    for c in set.split_inclusive(',') {
                        let start = from + (c.len() - c.trim_start().len());
                        from += c.len();
                        let u = c.split_whitespace().next().unwrap_or_default();
                        let u = u.trim_end_matches(',');
                        self.link(&format!("{name} of <{tag}>"), start..start + u.len(), true);
                    }
                } else if name == "style" {
                    self.css(at);
                }
            }
            PartKind::Script => {
                let at = self.trimmed(at);
                let decoded = || {
                    let b = oxytalon_codec::text::html_decode(self.src[at.clone()].as_bytes());
                    String::from_utf8_lossy(&b.bytes).into_owned()
                };
                if name.len() > 2 && name.starts_with("on") {
                    let code = decoded();
                    self.push(&format!("{name} handler of <{tag}>"), &code, at);
                } else if url {
                    let code = decoded();
                    if code
                        .get(..11)
                        .is_some_and(|s| s.eq_ignore_ascii_case("javascript:"))
                    {
                        self.push(&format!("javascript: URL in {name} of <{tag}>"), &code, at);
                    }
                }
            }
            PartKind::Comment => {}
        }
    }

    fn markup_comments(&mut self, what: &str) {
        if self.kind != PartKind::Comment {
            return;
        }
        let mut i = 0;
        while let Some(p) = self.src[i..].find("<!--") {
            let start = i + p + 4;
            let end = self.src[start..]
                .find("-->")
                .map_or(self.src.len(), |e| start + e);
            let at = self.trimmed(start..end);
            self.push(what, &self.src[at.clone()], at);
            i = (end + 3).min(self.src.len());
            if self.full() {
                return;
            }
        }
    }

    /// Comments, or the strings that are links, of a script.
    fn js(&mut self, at: Range<usize>) {
        if self.kind == PartKind::Script {
            return;
        }
        let code = &self.src[at.clone()];
        let lexed = lex::lex(code, MAX_TOKENS);
        if self.kind == PartKind::Comment {
            for c in &lexed.comments {
                let t = lexed.comment(c);
                // `//`, `/* */`, and `<!--` or `-->` in an old page's script.
                let open = if t.starts_with("<!--") {
                    4
                } else if t.starts_with("-->") {
                    3
                } else {
                    2
                };
                let inner = t.get(open..).unwrap_or_default();
                let inner = if t.starts_with("/*") {
                    inner.strip_suffix("*/").unwrap_or(inner)
                } else {
                    inner
                };
                let start = at.start + c.start + open.min(t.len());
                let r = self.trimmed(start..start + inner.len());
                self.push("JavaScript comment", &self.src[r.clone()], r);
            }
            return;
        }
        for t in &lexed.tokens {
            if matches!(t.kind, lex::Kind::Str | lex::Kind::Template) && is_code_link(&t.value) {
                let quoted = at.start + t.start + 1..(at.start + t.end).saturating_sub(1);
                if quoted.start <= quoted.end {
                    self.link_value("string in a script", &t.value, quoted);
                }
            }
        }
    }

    /// Comments, or `url(...)` and `@import`, of a style sheet.
    fn css(&mut self, at: Range<usize>) {
        if self.kind == PartKind::Script {
            return;
        }
        let b = self.src.as_bytes();
        let mut i = at.start;
        let mut import = false;
        while i < at.end && !self.full() {
            match b[i] {
                b'/' if b[i..at.end].starts_with(b"/*") => {
                    let end = self.src[i + 2..at.end]
                        .find("*/")
                        .map_or(at.end, |e| i + 2 + e);
                    if self.kind == PartKind::Comment {
                        let r = self.trimmed(i + 2..end);
                        self.push("CSS comment", &self.src[r.clone()], r);
                    }
                    i = (end + 2).min(at.end);
                }
                q @ (b'"' | b'\'') => {
                    let start = i + 1;
                    i = start;
                    while i < at.end && b[i] != q && b[i] != b'\n' {
                        i += if b[i] == b'\\' { 2 } else { 1 };
                    }
                    // A backslash may have stepped past the end or into a
                    // character.
                    i = i.min(at.end);
                    while !self.src.is_char_boundary(i) {
                        i += 1;
                    }
                    if import && self.kind == PartKind::Link {
                        self.link("@import", start.min(i)..i, false);
                    }
                    import = false;
                    i += 1;
                }
                b'@' if starts_ci(&b[i..at.end], b"@import") => {
                    import = true;
                    i += 7;
                }
                b'u' | b'U' if starts_ci(&b[i..at.end], b"url(") => {
                    let start = i + 4;
                    let end = self.src[start..at.end]
                        .find(')')
                        .map_or(at.end, |e| start + e);
                    if self.kind == PartKind::Link {
                        let r = self.trimmed(start..end);
                        let s = &self.src[r.clone()];
                        let quoted = s.len() >= 2
                            && (s.starts_with('"') && s.ends_with('"')
                                || s.starts_with('\'') && s.ends_with('\''));
                        let r = if quoted { r.start + 1..r.end - 1 } else { r };
                        self.link("url() in CSS", r, false);
                    }
                    import = false;
                    i = end + 1;
                }
                b';' => {
                    import = false;
                    i += 1;
                }
                _ => i += 1,
            }
        }
    }

    /// Absolute web addresses in text that is no code.
    fn plain_links(&mut self, at: Range<usize>) {
        if self.kind != PartKind::Link {
            return;
        }
        let mut i = at.start;
        while let Some(p) = self.src[i..at.end].find("://") {
            let colon = i + p;
            i = colon + 3;
            let before = &self.src[at.start..colon];
            let scheme = before.len()
                - before
                    .trim_end_matches(|c: char| c.is_ascii_alphabetic())
                    .len();
            let start = colon - scheme;
            if !matches!(
                self.src[start..colon].to_ascii_lowercase().as_str(),
                "http" | "https" | "ws" | "wss" | "ftp"
            ) {
                continue;
            }
            let end = self.src[i..at.end]
                .find(|c: char| c.is_whitespace() || "\"'<>\\`{}|^".contains(c))
                .map_or(at.end, |e| i + e);
            let end = start
                + self.src[start..end]
                    .trim_end_matches(['.', ',', ';', ')', ']'])
                    .len();
            if end > i {
                self.link("address in the text", start..end, true);
                i = end;
            }
            if self.full() {
                return;
            }
        }
    }
}

fn starts_ci(b: &[u8], with: &[u8]) -> bool {
    b.get(..with.len())
        .is_some_and(|x| x.eq_ignore_ascii_case(with))
}

/// Whether a string in a script is a link rather than text: an absolute
/// address, or a path that looks like one.
fn is_code_link(s: &str) -> bool {
    let plain = |s: &str| {
        !s.is_empty()
            && s.len() <= 2048
            && s.chars()
                .all(|c| !c.is_whitespace() && !c.is_control() && !"<>\"'`\\^|()*;".contains(c))
    };
    if let Some((scheme, rest)) = s.split_once("://") {
        return matches!(
            scheme.to_ascii_lowercase().as_str(),
            "http" | "https" | "ws" | "wss"
        ) && plain(rest);
    }
    let path = s
        .strip_prefix("//")
        .or_else(|| s.strip_prefix("../"))
        .or_else(|| s.strip_prefix("./"))
        .or_else(|| s.strip_prefix('/'));
    path.is_some_and(|p| p.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') && plain(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "https://a.test/shop/list?p=1";

    fn read(kind: PartKind, ct: &str, body: &str) -> Vec<(String, String)> {
        let parts = parts(kind, URL, ct, body.as_bytes());
        for p in &parts {
            // Every part names where it is written.
            assert!(body.get(p.at.clone()).is_some(), "{p:?}");
        }
        parts.into_iter().map(|p| (p.what, p.value)).collect()
    }

    fn values(kind: PartKind, ct: &str, body: &str) -> Vec<String> {
        read(kind, ct, body).into_iter().map(|p| p.1).collect()
    }

    const PAGE: &str = r##"<!DOCTYPE html><!-- TODO: remove /old -->
<head><base href="/app/"><link rel=stylesheet href=s.css>
<style>/* theme v2 */ body { background: url('img/b.png') } a::after { content: "/* no */" }</style>
<meta http-equiv="refresh" content="5; url=next.html">
<title><!-- not a comment --></title></head>
<body onload="start(&quot;x&quot;)" data="no">
<a href="x?a=1&amp;b=2">x</a> <a href="#top">t</a> <a href=" JavaScript:go(1)">g</a>
<img srcset="a.png 1x, /b.png 2x" src="//cdn.test/i.png">
<script>// build 12
var u = "/api/v1/users", s = "<!-- in a string -->", r = /\/\*x/; /* internal: db7 */</script>
<script type="application/json">{"u": "https://j.test/x"}</script>
<script src="app.js"></script>
</body>"##;

    #[test]
    fn comments_of_every_language_in_a_page() {
        assert_eq!(
            read(PartKind::Comment, "text/html; charset=utf-8", PAGE)
                .iter()
                .map(|(w, v)| format!("{w}|{v}"))
                .collect::<Vec<_>>(),
            [
                "HTML comment|TODO: remove /old",
                "CSS comment|theme v2",
                "JavaScript comment|build 12",
                "JavaScript comment|internal: db7",
            ]
        );
        let v = |ct, b| values(PartKind::Comment, ct, b);
        assert_eq!(
            v("application/xml", "<a><!-- one --><b/><!--two--></a>"),
            ["one", "two"]
        );
        assert_eq!(v("text/css", "/* x */a{}/*y"), ["x", "y"]);
        assert_eq!(v("application/javascript", "a(); // z"), ["z"]);
        assert_eq!(v("", "<html><!-- sniffed --></html>"), ["sniffed"]);
        // Text that only looks like a comment.
        assert!(v("text/plain", "/* x */ // y").is_empty());
        assert!(v("application/json", r#"{"a": "/* x */"}"#).is_empty());
    }

    #[test]
    fn scripts_are_inline_code_handlers_and_files() {
        assert_eq!(
            read(PartKind::Script, "text/html", PAGE)
                .iter()
                .map(|(w, v)| format!("{w}|{}", v.lines().next().unwrap()))
                .collect::<Vec<_>>(),
            [
                "onload handler of <body>|start(\"x\")",
                "javascript: URL in href of <a>|JavaScript:go(1)",
                "inline script|// build 12",
            ]
        );
        assert_eq!(
            read(PartKind::Script, "text/javascript", "a()\n"),
            [("script file".to_string(), "a()".to_string())]
        );
    }

    #[test]
    fn links_are_absolute() {
        assert_eq!(
            values(PartKind::Link, "text/html", PAGE),
            [
                // The base element's own address is read against itself.
                "https://a.test/app/",
                "https://a.test/app/s.css",
                "https://a.test/app/img/b.png",
                "https://a.test/app/next.html",
                "https://a.test/app/x?a=1&b=2",
                "https://a.test/app/a.png",
                "https://a.test/b.png",
                "https://cdn.test/i.png",
                "https://a.test/api/v1/users",
                "https://j.test/x",
                "https://a.test/app/app.js",
            ]
        );
        assert_eq!(
            values(
                PartKind::Link,
                "text/css",
                "@import 'x.css'; a{b:url( y.png )}"
            ),
            ["https://a.test/shop/x.css", "https://a.test/shop/y.png"]
        );
        assert_eq!(
            values(
                PartKind::Link,
                "application/json",
                r#"{"a":"https://x.test/1","b":"see http://y.test/2.","c":"file://z"}"#
            ),
            ["https://x.test/1", "http://y.test/2"]
        );
        let js = r#"f("/a/b", "a/b", "/", "// x", "//c.test/z", `/u/${id}/x`, "/^a$/", "</div>")"#;
        assert_eq!(
            values(PartKind::Link, "application/javascript", js),
            [
                "https://a.test/a/b",
                "https://c.test/z",
                "https://a.test/u/{id}/x"
            ]
        );
        let head = b"HTTP/1.1 302 Found\r\nLocation: ../login\r\nLink: </s.css>; rel=preload, <https://b.test/x>\r\nRefresh: 0;url=/r\r\nServer: https://no\r\n\r\n";
        let v: Vec<String> = head_links(URL, head).into_iter().map(|p| p.value).collect();
        assert_eq!(
            v,
            [
                "https://a.test/login",
                "https://a.test/s.css",
                "https://b.test/x",
                "https://a.test/r"
            ]
        );
    }

    #[test]
    fn broken_input_ends() {
        let mut bytes =
            b"<!-- a \xff\xfe b --><script>x = \"\xc3\x28\"; // caf\xe9\n</script>".to_vec();
        let c = parts(PartKind::Comment, URL, "text/html", &bytes);
        assert_eq!(
            c.iter().map(|p| p.value.as_str()).collect::<Vec<_>>(),
            ["a ?? b", "caf?"]
        );
        // Cut and changed anywhere, nothing panics.
        bytes.extend_from_slice(PAGE.as_bytes());
        bytes.extend_from_slice("<style>@import 'é\\é".as_bytes());
        for cut in 0..bytes.len() {
            for kind in [PartKind::Comment, PartKind::Script, PartKind::Link] {
                for ct in [
                    "text/html",
                    "text/css",
                    "application/javascript",
                    "text/xml",
                ] {
                    parts(kind, URL, ct, &bytes[cut..]);
                    parts(kind, URL, ct, &bytes[..cut]);
                }
            }
            head_links(URL, &bytes[cut..]);
        }
    }
}
