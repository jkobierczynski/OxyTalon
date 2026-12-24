//! Reading heads, and `<meta>` policies in a page.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// A message head: HTTP/1.x, HTTP/2 as OxyTalon renders it (`:status: 200`),
/// or header lines somebody pasted.
pub struct Head {
    /// Lower-case names; a folded line is joined to its header.
    fields: Vec<(String, String)>,
}

impl Head {
    pub fn parse(text: &str) -> Head {
        let mut fields: Vec<(String, String)> = Vec::new();
        for line in text.trim_start().lines() {
            if line.trim().is_empty() {
                break;
            }
            if line.starts_with([' ', '\t']) {
                if let Some((_, v)) = fields.last_mut() {
                    v.push(' ');
                    v.push_str(line.trim());
                }
                continue;
            }
            // A pseudo-header starts with a colon of its own.
            let skip = usize::from(line.starts_with(':'));
            let Some(i) = line[skip..].find(':') else {
                continue;
            };
            let (name, value) = line.split_at(i + skip);
            let name = name.trim();
            if name.is_empty() || name.contains(' ') {
                continue;
            }
            fields.push((name.to_ascii_lowercase(), value[1..].trim().to_string()));
        }
        Head { fields }
    }

    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.fields
            .iter()
            .filter(move |(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn get<'a>(&'a self, name: &'a str) -> Option<&'a str> {
        self.all(name).next()
    }

    /// The value of `name` when it is the only header.
    pub fn only(&self, name: &str) -> Option<&str> {
        match self.fields.as_slice() {
            [(n, v)] if n == name => Some(v),
            _ => None,
        }
    }

    /// Whether the response is an HTML page. Pasted headers without a
    /// content type count as one.
    pub fn is_page(&self) -> bool {
        match self.get("content-type") {
            Some(t) => {
                let t = t.to_ascii_lowercase();
                t.starts_with("text/html") || t.starts_with("application/xhtml+xml")
            }
            None => self.get("location").is_none(),
        }
    }
}

/// How much of a page is searched for `<meta>`; policies belong in its head.
pub const META_SEARCH: usize = 64 << 10;

fn find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

/// The policies in the page's `<meta http-equiv="Content-Security-Policy">`
/// elements. Comments and scripts are passed over; the search ends with the
/// page's head.
pub fn meta_policies(body: &str) -> Vec<String> {
    let bytes = &body.as_bytes()[..body.len().min(META_SEARCH)];
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(i) = bytes[at..].iter().position(|b| *b == b'<') {
        at += i;
        let rest = &bytes[at..];
        let starts = |tag: &[u8]| {
            rest.get(..tag.len())
                .is_some_and(|t| t.eq_ignore_ascii_case(tag))
        };
        let skip = |end: &[u8]| find_ci(rest, end).map_or(rest.len(), |e| e + end.len());
        if starts(b"<!--") {
            at += skip(b"-->");
        } else if starts(b"<script") {
            at += skip(b"</script");
        } else if starts(b"<style") {
            at += skip(b"</style");
        } else if starts(b"</head") || starts(b"<body") {
            break;
        } else if starts(b"<meta") {
            let (attrs, len) = attributes(&rest[5..]);
            let attr = |n: &str| attrs.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
            if attr("http-equiv")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("content-security-policy"))
                && let Some(content) = attr("content")
            {
                out.push(content.to_string());
            }
            at += 5 + len;
        } else {
            at += 1;
        }
    }
    out
}

/// A tag's attributes from after its name, and the length read.
fn attributes(b: &[u8]) -> (Vec<(String, String)>, usize) {
    let mut out = Vec::new();
    let mut i = 0;
    let text = |r: &[u8]| String::from_utf8_lossy(r).into_owned();
    while i < b.len() && b[i] != b'>' {
        if b[i].is_ascii_whitespace() || b[i] == b'/' {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && !b"=>/".contains(&b[i]) {
            i += 1;
        }
        let name = text(&b[start..i]).to_ascii_lowercase();
        let mut j = i;
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        if j >= b.len() || b[j] != b'=' {
            // `i` moves on even over a stray character.
            i = i.max(start + 1);
            out.push((name, String::new()));
            continue;
        }
        j += 1;
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        let (from, to, next) = match b.get(j) {
            Some(q @ (b'"' | b'\'')) => {
                let end = b[j + 1..]
                    .iter()
                    .position(|c| c == q)
                    .map_or(b.len(), |e| j + 1 + e);
                (j + 1, end, (end + 1).min(b.len()))
            }
            _ => {
                let end = b[j..]
                    .iter()
                    .position(|c| c.is_ascii_whitespace() || *c == b'>')
                    .map_or(b.len(), |e| j + e);
                (j, end, end)
            }
        };
        out.push((name, unescape(&text(&b[from.min(to)..to]))));
        i = next;
    }
    (out, i)
}

/// The character references a policy in an attribute may hold.
fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    [
        ("&#39;", "'"),
        ("&#x27;", "'"),
        ("&#X27;", "'"),
        ("&#039;", "'"),
        ("&apos;", "'"),
        ("&quot;", "\""),
        ("&#34;", "\""),
        ("&#x2F;", "/"),
        ("&amp;", "&"),
    ]
    .iter()
    .fold(s.to_string(), |s, (from, to)| s.replace(from, to))
}
