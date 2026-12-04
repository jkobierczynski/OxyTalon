//! Helpers for the ported ZAP rules: lenient HTML (start tags with
//! attributes, comments), HTTP dates, java.util.Base64 decoding, and test
//! builders.
//!
//! Adapted from brainproxy's `crates/core/src/scan/passive/util.rs` and
//! `crates/core/src/codec.rs` (https://github.com/r4nd0mth1ngs/brainproxy,
//! Apache License 2.0).

#[derive(Debug, Clone)]
pub struct Tag {
    /// Lower-case element name.
    pub name: String,
    /// Attributes with lower-case names, in source order. Values are unquoted
    /// and HTML-entity-decoded for the common entities.
    pub attrs: Vec<(String, String)>,
    /// Byte offset of `<` in the document.
    pub start: usize,
    /// Byte offset just past `>`.
    pub end: usize,
}

impl Tag {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn has(&self, name: &str) -> bool {
        self.attrs.iter().any(|(k, _)| k == name)
    }
}

/// All start tags in the document (comments, doctypes, and end tags skipped;
/// script/style contents are not parsed as tags).
pub fn tags(html: &str) -> Vec<Tag> {
    let b = html.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(off) = memchr(b'<', &b[i..]) {
        let start = i + off;
        let rest = &html[start..];
        if rest.starts_with("<!--") {
            i = match rest.find("-->") {
                Some(e) => start + e + 3,
                None => b.len(),
            };
            continue;
        }
        if rest.starts_with("<!") || rest.starts_with("<?") || rest.starts_with("</") {
            i = match rest.find('>') {
                Some(e) => start + e + 1,
                None => b.len(),
            };
            continue;
        }
        // A start tag's name begins with a letter: `<3` or `<-` is text, and read as a tag it
        // would swallow the next real tag up to that one's `>`.
        if !rest.as_bytes().get(1).is_some_and(u8::is_ascii_alphabetic) {
            i = start + 1;
            continue;
        }
        let name_len = rest[1..]
            .bytes()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b':')
            .count();
        let name = rest[1..1 + name_len].to_ascii_lowercase();
        let (attrs, end) = parse_attrs(html, start + 1 + name_len);
        out.push(Tag {
            name: name.clone(),
            attrs,
            start,
            end,
        });
        i = end;
        // Skip raw-text element bodies.
        if name == "script" || name == "style" || name == "textarea" || name == "title" {
            let close = format!("</{name}");
            i = find_ci(html, &close, i).unwrap_or(b.len());
        }
    }
    out
}

fn parse_attrs(html: &str, mut i: usize) -> (Vec<(String, String)>, usize) {
    let b = html.as_bytes();
    let mut attrs = Vec::new();
    loop {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        if i >= b.len() {
            return (attrs, b.len());
        }
        if b[i] == b'>' {
            return (attrs, i + 1);
        }
        let ns = i;
        while i < b.len()
            && !b[i].is_ascii_whitespace()
            && b[i] != b'='
            && b[i] != b'>'
            && !(b[i] == b'/' && b.get(i + 1) == Some(&b'>'))
        {
            i += 1;
        }
        let name = html[ns..i].to_ascii_lowercase();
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
                let vs = i + 1;
                let ve = memchr(q, &b[vs..]).map(|o| vs + o).unwrap_or(b.len());
                value = decode_entities(&html[vs..ve]);
                i = (ve + 1).min(b.len());
            } else {
                let vs = i;
                while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
                    i += 1;
                }
                value = decode_entities(&html[vs..i]);
            }
        }
        if !name.is_empty() {
            attrs.push((name, value));
        }
    }
}

/// Text of every `<!-- comment -->`.
pub fn comments(html: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(s) = html[i..].find("<!--") {
        let start = i + s + 4;
        // `<!-->` and `<!--->` are empty comments that end there (the HTML spec's abrupt
        // closing of an empty comment): looking for `-->` would take the page after them for
        // one. Left out, as they hold no text and callers find a comment's `-->` after its text.
        if let Some(close) = [">", "->"]
            .into_iter()
            .find(|c| html[start..].starts_with(c))
        {
            i = start + close.len();
            continue;
        }
        match html[start..].find("-->") {
            Some(e) => {
                out.push(&html[start..start + e]);
                i = start + e + 3;
            }
            None => {
                out.push(&html[start..]);
                break;
            }
        }
    }
    out
}

pub fn find_ci(hay: &str, needle: &str, from: usize) -> Option<usize> {
    let h = hay.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || from >= h.len() {
        return None;
    }
    h[from..]
        .windows(n.len())
        .position(|w| w.eq_ignore_ascii_case(n))
        .map(|p| from + p)
}

fn memchr(c: u8, b: &[u8]) -> Option<usize> {
    b.iter().position(|&x| x == c)
}

pub fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    html_decode(s)
}

/// HTML character references: the common named ones and numeric ones.
/// Linear: an entity is looked for only in the 13 bytes after each `&`.
fn html_decode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        let decoded = rest.as_bytes()[..rest.len().min(13)]
            .iter()
            .position(|&b| b == b';')
            .and_then(|semi| {
                let entity = rest.get(1..semi)?;
                let ch = match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some('\u{a0}'),
                    "hellip" => Some('\u{2026}'),
                    _ => entity
                        .strip_prefix("#x")
                        .or_else(|| entity.strip_prefix("#X"))
                        .and_then(|h| u32::from_str_radix(h, 16).ok())
                        .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                        .and_then(char::from_u32),
                };
                ch.map(|c| (c, semi))
            });
        match decoded {
            Some((c, semi)) => {
                out.push(c);
                rest = &rest[semi + 1..];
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

/// java.util.Base64's basic decoder: standard alphabet, padding optional,
/// no whitespace, trailing bits allowed. `None` for anything else.
pub fn java_base64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    let pad = s.iter().rev().take_while(|b| **b == b'=').count();
    if pad > 2 {
        return None;
    }
    let data = &s[..s.len() - pad];
    if pad > 0 && !(data.len() + pad).is_multiple_of(4) {
        return None;
    }
    if data.len() % 4 == 1 {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let mut out = Vec::with_capacity(data.len() * 3 / 4);
    for chunk in data.chunks(4) {
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            n |= val(*c)? << (18 - 6 * i);
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    Some(out)
}

/// Standard base64 with padding (for tests and evidence).
pub fn base64_encode(input: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let mut b = [0u8; 3];
        b[..chunk.len()].copy_from_slice(chunk);
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(A[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian; Howard
/// Hinnant's algorithm).
pub fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// The civil date (year, month, day) of a day count since 1970-01-01.
pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// The host of an absolute or protocol-relative URL, lower-cased.
pub fn url_host(url: &str) -> Option<String> {
    let rest = if let Some(r) = url.strip_prefix("//") {
        r
    } else {
        let (scheme, r) = url.split_once("://")?;
        if !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
        {
            return None;
        }
        r
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if host_port.starts_with('[') {
        host_port.split(']').next().map(|h| format!("{h}]"))?
    } else {
        host_port.split(':').next()?.to_string()
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizes_lenient_html() {
        let html = r#"<!DOCTYPE html><html><!-- secret: todo --><a HREF='/x?a=1&amp;b=2' target=_blank>x</a>
            <script src="https://cdn.test/a.js"></script><script>var a = "<b>";</script><img src=x.png alt>"#;
        let t = tags(html);
        let names: Vec<&str> = t.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["html", "a", "script", "script", "img"]);
        assert_eq!(t[1].attr("href"), Some("/x?a=1&b=2"));
        assert_eq!(t[1].attr("target"), Some("_blank"));
        assert!(t[4].has("alt"));
        assert_eq!(comments(html), [" secret: todo "]);
        assert_eq!(
            url_host("https://user@CDN.test:8443/x"),
            Some("cdn.test".into())
        );
        assert_eq!(url_host("//other.test/x"), Some("other.test".into()));
        assert_eq!(url_host("/relative"), None);
    }

    #[test]
    fn a_lt_sign_in_text_hides_no_tag() {
        for text in ["I <3", "x <- y", "a <: b", "1 < 2", "<"] {
            let html =
                format!("<p>{text} <script src=https://cdn.other.test/x.js></script><a href=/b>");
            let t = tags(&html);
            let names: Vec<&str> = t.iter().map(|t| t.name.as_str()).collect();
            assert_eq!(names, ["p", "script", "a"], "{text}");
            assert_eq!(t[1].attr("src"), Some("https://cdn.other.test/x.js"));
        }
    }

    #[test]
    fn abruptly_closed_empty_comments_end_where_they_close() {
        for empty in ["<!-->", "<!--->"] {
            let html = format!("<p>a{empty} TODO: visible text <!-- real --><img src=x>");
            assert_eq!(comments(&html), [" real "], "{empty}");
            let names: Vec<String> = tags(&html).into_iter().map(|t| t.name).collect();
            assert_eq!(names, ["p", "img"], "{empty}");
        }
        assert_eq!(comments("<!---->x<!-- -->"), ["", " "]);
    }
}

/// Parses an HTTP date (RFC 1123 `Thu, 01 Jan 1970 00:00:00 GMT`, the Netscape
/// cookie form `Thu, 01-Jan-1970 00:00:00 GMT`, or RFC 850) to Unix seconds.
pub fn parse_http_date(s: &str) -> Option<i64> {
    let s = s.trim();
    let rest = s.split_once(',').map(|(_, r)| r).unwrap_or(s).trim();
    let rest = rest.replace('-', " ");
    let mut it = rest.split_whitespace();
    let day: i64 = it.next()?.parse().ok()?;
    let month = match it.next()?.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let mut year: i64 = it.next()?.parse().ok()?;
    if year < 100 {
        year += if year < 70 { 2000 } else { 1900 };
    }
    let mut hms = it.next()?.split(':').map(|p| p.parse::<i64>().ok());
    let (h, m, sec) = (hms.next()??, hms.next()??, hms.next()??);
    Some(days_from_civil(year, month, day) * 86400 + h * 3600 + m * 60 + sec)
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// ZAP CookieUtils.isExpired: as RFC 6265 says, a valid Max-Age (`-?digits`)
/// decides (expired when zero or negative); otherwise the Expires attribute
/// does (expired when in the past or not a date); neither: not expired.
pub fn cookie_expired(c: &crate::zap::message::SetCookie) -> bool {
    let value = |name: &str| {
        c.attrs
            .iter()
            .find(|(k, v)| k == name && !v.is_empty())
            .map(|(_, v)| v.as_str())
    };
    if let Some(age) = value("max-age") {
        let digits = age.strip_prefix('-').unwrap_or(age);
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            return age.starts_with('-') || digits.bytes().all(|b| b == b'0');
        }
    }
    match value("expires") {
        None => false,
        Some(e) => parse_http_date(e).is_none_or(|t| t < now_unix()),
    }
}

#[cfg(test)]
mod cookie_tests {
    use super::cookie_expired;
    use crate::zap::message::SetCookie;

    #[test]
    fn max_age_decides_before_expires() {
        let expired = |raw: &str| cookie_expired(&SetCookie::parse(raw));
        assert!(expired("a=1; Max-Age=0"));
        assert!(expired("a=1; Max-Age=-5"));
        assert!(!expired("a=1; Max-Age=99999999999999999999999"));
        // A valid Max-Age wins over a past Expires.
        assert!(!expired(
            "a=1; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
        ));
        assert!(expired(
            "a=1; Max-Age=0; Expires=Fri, 01 Jan 2100 00:00:00 GMT"
        ));
        // An invalid Max-Age is ignored.
        assert!(expired(
            "a=1; Max-Age=soon; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
        ));
        assert!(!expired("a=1; Max-Age=1.5"));
        assert!(expired("a=1; Expires=not a date"));
        assert!(!expired("a=1; Expires=Fri, 01 Jan 2100 00:00:00 GMT"));
        assert!(!expired("a=1; Path=/"));
    }
}

/// ZAP CookieUtils.getSetCookiePlusName: "<header name as sent>: <cookie name>".
pub fn set_cookie_evidence(msg: &crate::zap::Message<'_>, raw_value: &str, name: &str) -> String {
    let header = msg
        .resp_headers
        .iter()
        .find(|(k, v)| {
            v == raw_value
                && (k.eq_ignore_ascii_case("set-cookie") || k.eq_ignore_ascii_case("set-cookie2"))
        })
        .map(|(k, _)| k.as_str())
        .unwrap_or("Set-Cookie");
    format!("{header}: {name}")
}

/// All Set-Cookie then Set-Cookie2 values, in order (ZAP order).
pub fn set_cookie_values<'m>(msg: &'m crate::zap::Message<'_>) -> Vec<&'m str> {
    msg.resp_headers_named("set-cookie")
        .chain(msg.resp_headers_named("set-cookie2"))
        .collect()
}

#[cfg(test)]
pub mod testing {
    //! Builders for rule unit tests.
    use crate::zap::{Finding, Message, PassiveRule};

    pub struct M {
        pub url: String,
        pub method: String,
        pub req_headers: Vec<(String, String)>,
        pub req_body: Vec<u8>,
        pub status: u16,
        pub resp_headers: Vec<(String, String)>,
        pub body: Vec<u8>,
    }

    /// A GET for `url` answered 200 with no headers and an empty body.
    pub fn msg(url: &str) -> M {
        M {
            url: url.into(),
            method: "GET".into(),
            req_headers: vec![],
            req_body: vec![],
            status: 200,
            resp_headers: vec![],
            body: vec![],
        }
    }

    impl M {
        pub fn method(mut self, m: &str) -> Self {
            self.method = m.into();
            self
        }
        pub fn req_header(mut self, k: &str, v: &str) -> Self {
            self.req_headers.push((k.into(), v.into()));
            self
        }
        pub fn req_body(mut self, b: &str) -> Self {
            self.req_body = b.as_bytes().to_vec();
            self
        }
        pub fn status(mut self, s: u16) -> Self {
            self.status = s;
            self
        }
        pub fn header(mut self, k: &str, v: &str) -> Self {
            self.resp_headers.push((k.into(), v.into()));
            self
        }
        pub fn html(self, body: &str) -> Self {
            self.header("Content-Type", "text/html; charset=utf-8")
                .body(body)
        }
        pub fn body(mut self, b: &str) -> Self {
            self.body = b.as_bytes().to_vec();
            self
        }
        pub fn build(&self) -> Message<'_> {
            let (scheme, after) = self.url.split_once("://").expect("absolute URL");
            let authority = after.split(['/', '?', '#']).next().unwrap_or("");
            let pq = &after[authority.len()..];
            let pq = if pq.is_empty() { "/" } else { pq };
            let (host, port) = match authority.rsplit_once(':') {
                Some((h, p)) if !h.ends_with(']') || authority.starts_with('[') => {
                    match p.parse() {
                        Ok(p) => (h.to_string(), p),
                        Err(_) => (authority.to_string(), 0),
                    }
                }
                _ => (authority.to_string(), 0),
            };
            let port = if port != 0 {
                port
            } else if scheme.eq_ignore_ascii_case("https") {
                443
            } else {
                80
            };
            let (path, query) = match pq.split_once('?') {
                Some((p, q)) => (p.to_string(), Some(q.to_string())),
                None => (pq.to_string(), None),
            };
            Message::new(
                self.method.clone(),
                self.url.clone(),
                scheme.to_ascii_lowercase(),
                host.to_ascii_lowercase(),
                port,
                path,
                query,
                self.req_headers.clone(),
                &self.req_body,
                self.status,
                self.resp_headers.clone(),
                &self.body,
            )
        }
        /// Runs `rule` on the message.
        pub fn scan(self, rule: &dyn PassiveRule) -> Vec<Finding> {
            let m = self.build();
            let mut out = Vec::new();
            rule.scan(&m, &mut out);
            out
        }
    }
}

#[cfg(test)]
mod codec_tests {
    use super::*;

    #[test]
    fn base64_and_dates() {
        assert_eq!(java_base64_decode("aGk"), Some(b"hi".to_vec()));
        assert_eq!(java_base64_decode("aGk="), Some(b"hi".to_vec()));
        assert_eq!(
            java_base64_decode("aGVsbG8gd29ybGQ="),
            Some(b"hello world".to_vec())
        );
        assert_eq!(java_base64_decode("a-_k"), None);
        assert_eq!(java_base64_decode("a"), None);
        assert_eq!(java_base64_decode("aGk==="), None);
        for v in [&b""[..], b"a", b"ab", b"abc", b"\xff\x01\x00binary"] {
            assert_eq!(java_base64_decode(&base64_encode(v)).as_deref(), Some(v));
        }
        assert_eq!(base64_encode(b"hi"), "aGk=");
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:10 GMT"), Some(10));
        assert_eq!(
            parse_http_date("Sun, 06-Nov-94 08:49:37 GMT"),
            Some(784111777)
        );
        for d in [-1, 0, 365, 11016, 20000, 50000] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d);
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(html_decode("a&amp;b&#x41;&#66;&bogus;"), "a&bAB&bogus;");
    }
}

/// SHA-1 of `data` as lower-case hex. Retire.js identifies some library
/// files by it; not used for anything security-relevant.
pub fn sha1_hex(data: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, v) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(v);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

#[cfg(test)]
mod sha1_tests {
    #[test]
    fn known_digests() {
        assert_eq!(
            super::sha1_hex(b""),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            super::sha1_hex(b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        let long = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(
            super::sha1_hex(long),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }
}
