//! Insertion points in a raw request.
//!
//! A [`Template`] is the request cut at its insertion points: `parts` are
//! the bytes between them, and each [`Point`] keeps the bytes it replaces
//! (its default). Rendering puts a payload, or the default, in each point
//! and joins the parts, so every byte outside the points goes out exactly as
//! written.
//!
//! Points come from a marker pair in the raw bytes ([`Markers`], `§` on both
//! sides by default; the markers are removed and what they enclose is the
//! default) or are found automatically ([`Template::auto`]).

use std::ops::Range;

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

/// The default marker: `§` (U+00A7), as UTF-8.
pub const DEFAULT_MARKER: &str = "\u{a7}";

/// Most insertion points in one template.
pub const MAX_POINTS: usize = 64;

/// Opening and closing marker. They may be the same string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Markers {
    pub start: Vec<u8>,
    pub end: Vec<u8>,
}

impl Default for Markers {
    fn default() -> Self {
        Self {
            start: DEFAULT_MARKER.as_bytes().to_vec(),
            end: DEFAULT_MARKER.as_bytes().to_vec(),
        }
    }
}

/// One insertion point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Point {
    /// `1`, `2`... for marked points; `query:id`, `json:$.user.name`,
    /// `cookie:session`... for automatic ones.
    pub name: String,
    /// The bytes the point replaces in the base request.
    #[serde(with = "lossy")]
    pub default: Vec<u8>,
    /// Where the default starts in the base request.
    pub offset: usize,
}

/// Points as text in JSON (lossy UTF-8; they are for people and agents).
mod lossy {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&String::from_utf8_lossy(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        Ok(String::deserialize(d)?.into_bytes())
    }
}

/// Where automatic insertion points are looked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoKind {
    /// Values of `name=value` pairs in the query string.
    Query,
    /// Values of an `application/x-www-form-urlencoded` body.
    Form,
    /// Scalar values (strings without their quotes, numbers, booleans, null)
    /// of a JSON body.
    Json,
    /// Values of `Cookie` header pairs.
    Cookie,
    /// Whole header values, except `Host`, `:authority`, `Content-Length`,
    /// `Transfer-Encoding`, `Connection` and `Cookie`.
    Header,
}

impl AutoKind {
    pub const ALL: [AutoKind; 5] = [
        AutoKind::Query,
        AutoKind::Form,
        AutoKind::Json,
        AutoKind::Cookie,
        AutoKind::Header,
    ];
    /// Used when no kinds are named: everything but whole header values.
    pub const DEFAULT: [AutoKind; 4] = [
        AutoKind::Query,
        AutoKind::Form,
        AutoKind::Json,
        AutoKind::Cookie,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            AutoKind::Query => "query",
            AutoKind::Form => "form",
            AutoKind::Json => "json",
            AutoKind::Cookie => "cookie",
            AutoKind::Header => "header",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or_else(|| {
                Error::invalid(format!(
                    "unknown insertion point kind {s:?}; use query, form, json, cookie or header"
                ))
            })
    }
}

/// A request cut at its insertion points.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Template {
    /// The bytes around the points: always `points.len() + 1` parts.
    #[serde(skip)]
    pub parts: Vec<Vec<u8>>,
    pub points: Vec<Point>,
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from > hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

impl Template {
    /// A template without points: every render is the request as is.
    pub fn plain(raw: &[u8]) -> Self {
        Self {
            parts: vec![raw.to_vec()],
            points: Vec::new(),
        }
    }

    /// Cut `raw` at marker pairs. Markers are removed; what each pair
    /// encloses is that point's default. A marker without its partner is an
    /// error, as is a start marker inside a point.
    pub fn parse(raw: &[u8], markers: &Markers) -> Result<Self, Error> {
        if markers.start.is_empty() || markers.end.is_empty() {
            return Err(Error::invalid("insertion point markers cannot be empty"));
        }
        let mut parts = Vec::new();
        let mut points = Vec::new();
        let mut base_len = 0;
        let mut at = 0;
        while let Some(s) = find(raw, &markers.start, at) {
            let inner = s + markers.start.len();
            let e = find(raw, &markers.end, inner).ok_or_else(|| {
                Error::invalid(format!(
                    "insertion point marker at byte {s} has no closing marker"
                ))
            })?;
            if markers.start != markers.end && find(&raw[..e], &markers.start, inner).is_some() {
                return Err(Error::invalid(format!(
                    "insertion points cannot nest (byte {s})"
                )));
            }
            parts.push(raw[at..s].to_vec());
            base_len += s - at;
            points.push(Point {
                name: (points.len() + 1).to_string(),
                default: raw[inner..e].to_vec(),
                offset: base_len,
            });
            base_len += e - inner;
            at = e + markers.end.len();
            if points.len() > MAX_POINTS {
                return Err(Error::invalid(format!(
                    "more than {MAX_POINTS} insertion points"
                )));
            }
        }
        if markers.start != markers.end && find(raw, &markers.end, at).is_some() {
            return Err(Error::invalid(
                "a closing insertion point marker has no opening marker",
            ));
        }
        parts.push(raw[at..].to_vec());
        Ok(Self { parts, points })
    }

    /// Cut `raw` at the given byte ranges (sorted, not overlapping).
    pub fn from_ranges(raw: &[u8], ranges: &[(String, Range<usize>)]) -> Result<Self, Error> {
        let mut parts = Vec::new();
        let mut points = Vec::new();
        let mut at = 0;
        for (name, r) in ranges {
            if r.start < at || r.end < r.start || r.end > raw.len() {
                return Err(Error::invalid(format!(
                    "insertion point {name} ({}..{}) overlaps another or lies outside the request",
                    r.start, r.end
                )));
            }
            parts.push(raw[at..r.start].to_vec());
            points.push(Point {
                name: name.clone(),
                default: raw[r.clone()].to_vec(),
                offset: r.start,
            });
            at = r.end;
        }
        if points.len() > MAX_POINTS {
            return Err(Error::invalid(format!(
                "more than {MAX_POINTS} insertion points"
            )));
        }
        parts.push(raw[at..].to_vec());
        Ok(Self { parts, points })
    }

    /// Find insertion points of the given kinds (see [`AutoKind`]). Works on
    /// HTTP/1.x requests and on HTTP/2 requests in the capture format
    /// (`:path: /x?a=1` lines). At most [`MAX_POINTS`], in request order.
    pub fn auto(raw: &[u8], kinds: &[AutoKind]) -> Result<Self, Error> {
        let kinds: &[AutoKind] = if kinds.is_empty() {
            &AutoKind::DEFAULT
        } else {
            kinds
        };
        let mut ranges = auto_ranges(raw, kinds);
        ranges.truncate(MAX_POINTS);
        Self::from_ranges(raw, &ranges)
    }

    /// The request with `values[i]` (or the default when `None`) in point `i`.
    pub fn render(&self, values: &[Option<&[u8]>]) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.parts.iter().map(Vec::len).sum::<usize>() + 64);
        for (i, part) in self.parts.iter().enumerate() {
            out.extend_from_slice(part);
            if let Some(p) = self.points.get(i) {
                out.extend_from_slice(values.get(i).copied().flatten().unwrap_or(&p.default));
            }
        }
        out
    }

    /// The request with every point at its default.
    pub fn base(&self) -> Vec<u8> {
        self.render(&[])
    }

    /// The base request with each point between `markers`, for display.
    pub fn marked(&self, markers: &Markers) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, part) in self.parts.iter().enumerate() {
            out.extend_from_slice(part);
            if let Some(p) = self.points.get(i) {
                out.extend_from_slice(&markers.start);
                out.extend_from_slice(&p.default);
                out.extend_from_slice(&markers.end);
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Automatic insertion points

/// A line of the head: its range without the line ending.
fn lines(raw: &[u8]) -> (Vec<Range<usize>>, Option<usize>) {
    let mut out = Vec::new();
    let mut start = 0;
    while let Some(i) = raw[start..].iter().position(|b| *b == b'\n') {
        let end = start + i;
        let trimmed = if end > start && raw[end - 1] == b'\r' {
            end - 1
        } else {
            end
        };
        if trimmed == start {
            return (out, Some(end + 1));
        }
        out.push(start..trimmed);
        start = end + 1;
    }
    if start < raw.len() {
        out.push(start..raw.len());
    }
    (out, None)
}

fn trim(raw: &[u8], mut r: Range<usize>) -> Range<usize> {
    while r.start < r.end && matches!(raw[r.start], b' ' | b'\t') {
        r.start += 1;
    }
    while r.end > r.start && matches!(raw[r.end - 1], b' ' | b'\t') {
        r.end -= 1;
    }
    r
}

fn text(raw: &[u8], r: &Range<usize>) -> String {
    String::from_utf8_lossy(&raw[r.clone()]).into_owned()
}

/// `name=value` pairs split on `sep`; returns (name, value range).
fn pairs(raw: &[u8], r: Range<usize>, sep: u8, trim_names: bool) -> Vec<(String, Range<usize>)> {
    let mut out = Vec::new();
    let mut start = r.start;
    while start <= r.end {
        let end = raw[start..r.end]
            .iter()
            .position(|b| *b == sep)
            .map_or(r.end, |i| start + i);
        if let Some(eq) = raw[start..end].iter().position(|b| *b == b'=') {
            let name_r = start..start + eq;
            let name_r = if trim_names {
                trim(raw, name_r)
            } else {
                name_r
            };
            if !name_r.is_empty() {
                out.push((text(raw, &name_r), start + eq + 1..end));
            }
        }
        start = end + 1;
    }
    out
}

fn auto_ranges(raw: &[u8], kinds: &[AutoKind]) -> Vec<(String, Range<usize>)> {
    let want = |k: AutoKind| kinds.contains(&k);
    let (head_lines, body_start) = lines(raw);
    let mut out: Vec<(String, Range<usize>)> = Vec::new();
    let mut content_type = String::new();
    let h2 = raw.starts_with(b":");
    for (n, line) in head_lines.iter().enumerate() {
        let l = &raw[line.clone()];
        // The request target: HTTP/1.x start line, or HTTP/2 `:path`.
        let target = if !h2 && n == 0 {
            let mut words = l.split(|b| *b == b' ');
            let m = words.next().map_or(0, <[u8]>::len);
            let t = words.next().map_or(0, <[u8]>::len);
            Some(line.start + m + 1..(line.start + m + 1 + t).min(line.end))
        } else if h2 && l.starts_with(b":path:") {
            Some(trim(raw, line.start + 6..line.end))
        } else {
            None
        };
        if let Some(t) = target {
            if want(AutoKind::Query)
                && let Some(q) = raw[t.clone()].iter().position(|b| *b == b'?')
            {
                let end = raw[t.clone()]
                    .iter()
                    .position(|b| *b == b'#')
                    .map_or(t.end, |i| t.start + i);
                for (name, r) in pairs(raw, t.start + q + 1..end, b'&', false) {
                    out.push((format!("query:{name}"), r));
                }
            }
            continue;
        }
        if n == 0 && !h2 {
            continue;
        }
        let from = usize::from(l.starts_with(b":"));
        let Some(colon) = l[from..].iter().position(|b| *b == b':').map(|i| i + from) else {
            continue;
        };
        let name = String::from_utf8_lossy(&l[..colon]).into_owned();
        let lower = name.to_ascii_lowercase();
        let value = trim(raw, line.start + colon + 1..line.end);
        match lower.as_str() {
            "content-type" => content_type = text(raw, &value).to_ascii_lowercase(),
            "cookie" if want(AutoKind::Cookie) => {
                for (c, r) in pairs(raw, value, b';', true) {
                    out.push((format!("cookie:{c}"), r));
                }
            }
            "host" | ":authority" | "content-length" | "transfer-encoding" | "connection"
            | "cookie" => {}
            _ if lower.starts_with(':') => {}
            _ if want(AutoKind::Header) => out.push((format!("header:{name}"), value)),
            _ => {}
        }
    }
    if let Some(b) = body_start.filter(|b| *b < raw.len()) {
        let body = b..raw.len();
        if want(AutoKind::Form) && content_type.starts_with("application/x-www-form-urlencoded") {
            // Up to a trailing line ending, which is framing, not a value.
            let mut end = body.end;
            while end > body.start && matches!(raw[end - 1], b'\r' | b'\n') {
                end -= 1;
            }
            for (name, r) in pairs(raw, body.start..end, b'&', false) {
                out.push((format!("form:{name}"), r));
            }
        } else if want(AutoKind::Json) && content_type.contains("json") {
            let mut j = Json {
                raw,
                at: body.start,
                end: body.end,
                out: &mut out,
                depth: 0,
            };
            j.value("$");
        }
    }
    out.sort_by_key(|(_, r)| r.start);
    out
}

/// A tolerant JSON walker recording the byte range of every scalar value.
/// Malformed input stops the walk; what was found until then is kept.
struct Json<'a> {
    raw: &'a [u8],
    at: usize,
    end: usize,
    out: &'a mut Vec<(String, Range<usize>)>,
    depth: usize,
}

impl Json<'_> {
    fn ws(&mut self) {
        while self.at < self.end && matches!(self.raw[self.at], b' ' | b'\t' | b'\r' | b'\n') {
            self.at += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        (self.at < self.end).then(|| self.raw[self.at])
    }

    /// A string's contents (without quotes); `at` ends after the closing quote.
    fn string(&mut self) -> Option<Range<usize>> {
        if self.peek() != Some(b'"') {
            return None;
        }
        let start = self.at + 1;
        let mut i = start;
        while i < self.end {
            match self.raw[i] {
                b'\\' => i += 2,
                b'"' => {
                    self.at = i + 1;
                    return Some(start..i);
                }
                _ => i += 1,
            }
        }
        None
    }

    fn value(&mut self, path: &str) -> Option<()> {
        self.depth += 1;
        if self.depth > 64 {
            return None;
        }
        self.ws();
        match self.peek()? {
            b'{' => {
                self.at += 1;
                self.ws();
                if self.peek() == Some(b'}') {
                    self.at += 1;
                } else {
                    loop {
                        self.ws();
                        let key = self.string()?;
                        let key = String::from_utf8_lossy(&self.raw[key]).into_owned();
                        self.ws();
                        (self.peek()? == b':').then_some(())?;
                        self.at += 1;
                        self.value(&format!("{path}.{key}"))?;
                        self.ws();
                        match self.peek()? {
                            b',' => self.at += 1,
                            b'}' => {
                                self.at += 1;
                                break;
                            }
                            _ => return None,
                        }
                    }
                }
            }
            b'[' => {
                self.at += 1;
                self.ws();
                if self.peek() == Some(b']') {
                    self.at += 1;
                } else {
                    let mut i = 0;
                    loop {
                        self.value(&format!("{path}[{i}]"))?;
                        i += 1;
                        self.ws();
                        match self.peek()? {
                            b',' => self.at += 1,
                            b']' => {
                                self.at += 1;
                                break;
                            }
                            _ => return None,
                        }
                    }
                }
            }
            b'"' => {
                let r = self.string()?;
                self.out.push((format!("json:{path}"), r));
            }
            _ => {
                let start = self.at;
                while self.at < self.end
                    && !matches!(
                        self.raw[self.at],
                        b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'
                    )
                {
                    self.at += 1;
                }
                if self.at == start {
                    return None;
                }
                self.out.push((format!("json:{path}"), start..self.at));
            }
        }
        self.depth -= 1;
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(s: &str, e: &str) -> Markers {
        Markers {
            start: s.as_bytes().to_vec(),
            end: e.as_bytes().to_vec(),
        }
    }

    #[test]
    fn marker_pairs() {
        let raw = "GET /a?id=§1§&x=§§ HTTP/1.1\r\nHost: h\r\n\r\n".as_bytes();
        let t = Template::parse(raw, &Markers::default()).unwrap();
        assert_eq!(t.points.len(), 2);
        assert_eq!(t.points[0].default, b"1");
        assert_eq!(t.points[1].default, b"");
        assert_eq!(t.points[0].name, "1");
        assert_eq!(t.base(), b"GET /a?id=1&x= HTTP/1.1\r\nHost: h\r\n\r\n");
        assert_eq!(t.points[0].offset, 10);
        assert_eq!(
            t.render(&[Some(b"9"), Some(b"z")]),
            b"GET /a?id=9&x=z HTTP/1.1\r\nHost: h\r\n\r\n"
        );
        assert_eq!(
            t.render(&[None, Some(b"z")]),
            b"GET /a?id=1&x=z HTTP/1.1\r\nHost: h\r\n\r\n"
        );
        assert_eq!(t.marked(&Markers::default()), raw);

        // Distinct markers, bytes outside points untouched (bare LF, odd spacing).
        let raw = b"POST /{{x}} HTTP/1.1\nA:  {{b}}\n\n{{c}}";
        let t = Template::parse(raw, &m("{{", "}}")).unwrap();
        assert_eq!(t.points.len(), 3);
        assert_eq!(t.base(), b"POST /x HTTP/1.1\nA:  b\n\nc");
        assert_eq!(t.points[2].offset, 24);

        // No markers: one part, no points.
        let t = Template::parse(b"GET / HTTP/1.1\r\n\r\n", &Markers::default()).unwrap();
        assert!(t.points.is_empty());
        assert_eq!(t.base(), b"GET / HTTP/1.1\r\n\r\n");
    }

    #[test]
    fn marker_errors() {
        let e = Template::parse("a§b".as_bytes(), &Markers::default()).unwrap_err();
        assert!(e.message.contains("no closing marker"), "{}", e.message);
        assert!(Template::parse(b"a{{b{{c}}", &m("{{", "}}")).is_err());
        assert!(Template::parse(b"a}}b", &m("{{", "}}")).is_err());
        assert!(Template::parse(b"a", &m("", "x")).is_err());
        let many = "§x§".repeat(MAX_POINTS + 1);
        assert!(Template::parse(many.as_bytes(), &Markers::default()).is_err());
    }

    fn names(t: &Template) -> Vec<(String, String)> {
        t.points
            .iter()
            .map(|p| {
                (
                    p.name.clone(),
                    String::from_utf8_lossy(&p.default).into_owned(),
                )
            })
            .collect()
    }

    #[test]
    fn auto_points() {
        let raw = b"POST /p?a=1&b=&c HTTP/1.1\r\nHost: h\r\nCookie: s=abc; t=1\r\nUser-Agent: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\nu=me&p=pw";
        let t = Template::auto(raw, &[]).unwrap();
        assert_eq!(
            names(&t),
            [
                ("query:a", "1"),
                ("query:b", ""),
                ("cookie:s", "abc"),
                ("cookie:t", "1"),
                ("form:u", "me"),
                ("form:p", "pw"),
            ]
            .map(|(a, b)| (a.to_string(), b.to_string()))
        );
        assert_eq!(t.base(), raw);
        let t = Template::auto(raw, &[AutoKind::Header]).unwrap();
        assert_eq!(names(&t), [("header:User-Agent".into(), "x".into())]);

        let raw = b"PUT /j HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"a\": \"x\\\"y\", \"n\": [1, true, null], \"o\": {\"k\": -2.5e3}}";
        let t = Template::auto(raw, &[AutoKind::Json]).unwrap();
        assert_eq!(
            names(&t),
            [
                ("json:$.a", "x\\\"y"),
                ("json:$.n[0]", "1"),
                ("json:$.n[1]", "true"),
                ("json:$.n[2]", "null"),
                ("json:$.o.k", "-2.5e3"),
            ]
            .map(|(a, b)| (a.to_string(), b.to_string()))
        );
        // Malformed JSON keeps what came before the error.
        let raw = b"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"a\": 1, \"b\": ";
        assert_eq!(Template::auto(raw, &[]).unwrap().points.len(), 1);

        // HTTP/2 capture format.
        let raw = b":method: GET\r\n:path: /s?q=find&x=2\r\n:authority: h\r\ncookie: id=7\r\n\r\n";
        let t = Template::auto(raw, &[]).unwrap();
        assert_eq!(
            names(&t),
            [("query:q", "find"), ("query:x", "2"), ("cookie:id", "7")]
                .map(|(a, b)| (a.to_string(), b.to_string()))
        );
        assert_eq!(
            t.render(&[Some(b"Z"), None, None]),
            b":method: GET\r\n:path: /s?q=Z&x=2\r\n:authority: h\r\ncookie: id=7\r\n\r\n"
        );
    }

    #[test]
    fn auto_kind_names() {
        for k in AutoKind::ALL {
            assert_eq!(AutoKind::parse(k.as_str()).unwrap(), k);
        }
        assert!(AutoKind::parse("path").is_err());
    }
}
