//! A request taken apart into the pieces that can be left out, and put
//! together again without some of them. Pieces that stay keep their bytes.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Nested JSON objects are taken apart this deep.
const JSON_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Header,
    Cookie,
    Query,
    Body,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Header => "header",
            Kind::Cookie => "cookie",
            Kind::Query => "query parameter",
            Kind::Body => "body parameter",
        }
    }
}

/// Something that can be left out.
#[derive(Debug)]
pub struct Piece {
    pub kind: Kind,
    pub name: String,
    /// The JSON object it is in, when that can be left out as a whole too.
    pub parent: Option<usize>,
}

#[derive(Debug)]
enum Line {
    /// Always sent.
    Fixed(String),
    Header(String, usize),
    /// The cookies that are left.
    Cookies,
    /// `Content-Length`, following the body.
    Length,
}

#[derive(Debug)]
enum Json {
    /// A value sent as it was written.
    Raw(String),
    /// Members: the key as written, the value, the piece.
    Object(Vec<(String, Json, usize)>),
}

#[derive(Debug)]
enum Body {
    None,
    /// A body that is not taken apart; it can only go as a whole.
    Whole(String, usize),
    Form(Vec<(String, usize)>),
    Multipart {
        parts: Vec<(String, usize)>,
        /// The closing boundary and what follows it.
        end: String,
    },
    Json {
        original: String,
        root: Json,
    },
}

#[derive(Debug)]
pub struct Request {
    method: String,
    path: String,
    query: Vec<(String, usize)>,
    version: String,
    host: String,
    /// From a request line that names a whole URL.
    origin: Option<String>,
    lines: Vec<Line>,
    cookies: Vec<(String, usize)>,
    body: Body,
    pieces: Vec<Piece>,
    notes: Vec<String>,
    original_len: usize,
}

struct Pieces(Vec<Piece>);

impl Pieces {
    fn add(&mut self, kind: Kind, name: &str, parent: Option<usize>) -> usize {
        self.0.push(Piece {
            kind,
            name: name.to_string(),
            parent,
        });
        self.0.len() - 1
    }
}

impl Request {
    /// Read an HTTP/1.x request, or an HTTP/2 one as OxyTalon shows it
    /// (`:method: GET` lines), which becomes HTTP/1.1.
    pub fn parse(raw: &str) -> Result<Request, String> {
        let raw = raw.trim_start_matches(['\u{feff}', '\r', '\n']);
        if raw.trim().is_empty() {
            return Err("paste a request first".to_string());
        }
        if raw.contains('\u{fffd}') {
            return Err(
                "this request holds bytes that are not text, which cannot be sent back exactly"
                    .to_string(),
            );
        }
        let (head, body) = split_head(raw);
        let mut lines = unfold(head);
        let mut notes = Vec::new();

        let (method, target, version, headers);
        if lines.first().is_some_and(|l| l.starts_with(':')) {
            let pseudo = |name: &str| {
                lines
                    .iter()
                    .find_map(|l| l.strip_prefix(name))
                    .map(|v| v.trim().to_string())
            };
            method = pseudo(":method:").ok_or("no :method in the HTTP/2 head")?;
            target = pseudo(":path:").unwrap_or_else(|| "/".to_string());
            let host = pseudo(":authority:");
            version = "HTTP/1.1".to_string();
            lines.retain(|l| !l.starts_with(':'));
            if let Some(h) = host {
                lines.retain(|l| !name_of(l).eq_ignore_ascii_case("host"));
                lines.insert(0, format!("Host: {h}"));
            }
            headers = lines;
            notes.push("The HTTP/2 request was sent as HTTP/1.1.".to_string());
        } else {
            let start = lines.remove(0);
            let mut words = start.split_ascii_whitespace();
            method = words.next().unwrap_or("").to_string();
            target = words
                .next()
                .ok_or("no target in the request line")?
                .to_string();
            version = words.next().unwrap_or("HTTP/1.1").to_string();
            headers = lines;
        }
        if method.is_empty() || method.contains(':') {
            return Err("this does not start with a request line".to_string());
        }
        if method.eq_ignore_ascii_case("connect") {
            return Err("a CONNECT request cannot be minimized".to_string());
        }

        let (origin, target) = split_origin(&target);
        let mut pieces = Pieces(Vec::new());
        let header = |name: &str| {
            headers
                .iter()
                .find(|l| name_of(l).eq_ignore_ascii_case(name))
                .map(|l| value_of(l))
        };
        let host = header("host").unwrap_or("").to_string();
        let coding = header("content-encoding").unwrap_or("").to_string();
        let content_type = header("content-type").unwrap_or("").to_string();
        let chunked = header("transfer-encoding").is_some();
        let reading = matches!(method.as_str(), "GET" | "HEAD");

        let mut out = Vec::new();
        let mut cookies = Vec::new();
        for line in &headers {
            let name = name_of(line).trim();
            let is = |n: &str| name.eq_ignore_ascii_case(n);
            if is("host") {
                out.push(Line::Fixed(line.clone()));
            } else if is("content-length") || is("transfer-encoding") {
                if !out.iter().any(|l| matches!(l, Line::Length)) {
                    out.push(Line::Length);
                }
            } else if is("cookie") {
                if !out.iter().any(|l| matches!(l, Line::Cookies)) {
                    out.push(Line::Cookies);
                }
                for c in value_of(line).split(';') {
                    let c = c.trim();
                    if !c.is_empty() {
                        let id = pieces.add(Kind::Cookie, before(c, '='), None);
                        cookies.push((c.to_string(), id));
                    }
                }
            } else if reading && (is("if-none-match") || is("if-modified-since")) {
                notes.push(format!(
                    "{name} was left out from the start: with it the target may answer 304 without \
                     a body to compare."
                ));
            } else {
                let id = pieces.add(Kind::Header, name, None);
                out.push(Line::Header(line.clone(), id));
            }
        }

        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p.to_string(), split_pairs(q, Kind::Query, &mut pieces)),
            None => (target, Vec::new()),
        };

        let body = if chunked {
            // OxyTalon shows a captured body with the framing already undone.
            dechunk(body).unwrap_or_else(|| body.to_string())
        } else {
            body.to_string()
        };
        let body = if coding.is_empty() || coding.eq_ignore_ascii_case("identity") {
            Body::parse(body, &content_type, &mut pieces)
        } else {
            Body::whole(body, &mut pieces)
        };
        if !matches!(body, Body::None) && !out.iter().any(|l| matches!(l, Line::Length)) {
            out.push(Line::Length);
        }

        Ok(Request {
            method,
            path,
            query,
            version,
            host,
            origin,
            lines: out,
            cookies,
            body,
            pieces: pieces.0,
            notes,
            original_len: raw.len(),
        })
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    /// Whether sending it many times should change nothing on the target.
    pub fn is_safe(&self) -> bool {
        matches!(self.method.as_str(), "GET" | "HEAD" | "OPTIONS")
    }

    /// The scheme and host the request names itself: from its request line,
    /// else https and the `Host` header.
    pub fn url(&self) -> Option<String> {
        match &self.origin {
            Some(o) => Some(o.clone()),
            None if self.host.is_empty() => None,
            None => Some(format!("https://{}/", self.host)),
        }
    }

    pub fn parts(&self) -> &[Piece] {
        &self.pieces
    }

    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    pub fn original_len(&self) -> usize {
        self.original_len
    }

    /// The pieces directly inside `parent`, one group per kind.
    pub fn groups(&self, parent: Option<usize>) -> Vec<Vec<usize>> {
        [Kind::Header, Kind::Cookie, Kind::Query, Kind::Body]
            .iter()
            .map(|k| {
                (0..self.pieces.len())
                    .filter(|&i| self.pieces[i].kind == *k && self.pieces[i].parent == parent)
                    .collect::<Vec<_>>()
            })
            .filter(|g| !g.is_empty())
            .collect()
    }

    /// The request without the pieces marked in `gone`.
    pub fn render(&self, gone: &[bool]) -> String {
        let (mut out, mut body) = (String::new(), String::new());
        self.render_into(gone, &mut out, &mut body);
        out
    }

    /// The same into buffers that are used again for every request of a run.
    pub fn render_into(&self, gone: &[bool], out: &mut String, body: &mut String) {
        body.clear();
        self.body.render(gone, body);
        out.clear();
        out.push_str(&self.method);
        out.push(' ');
        out.push_str(&self.path);
        join(&self.query, "?", "&", gone, out);
        out.push(' ');
        out.push_str(&self.version);
        out.push_str("\r\n");
        for line in &self.lines {
            match line {
                Line::Fixed(l) => out.push_str(l),
                Line::Header(l, id) if !gone[*id] => out.push_str(l),
                Line::Header(..) => continue,
                Line::Cookies => {
                    if !join(&self.cookies, "Cookie: ", "; ", gone, out) {
                        continue;
                    }
                }
                Line::Length => {
                    if body.is_empty() && self.is_safe() {
                        continue;
                    }
                    out.push_str("Content-Length: ");
                    out.push_str(&body.len().to_string());
                }
            }
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
        out.push_str(body);
    }
}

impl Body {
    fn whole(text: String, pieces: &mut Pieces) -> Body {
        if text.is_empty() {
            return Body::None;
        }
        let id = pieces.add(Kind::Body, "(the whole body)", None);
        Body::Whole(text, id)
    }

    fn parse(text: String, content_type: &str, pieces: &mut Pieces) -> Body {
        let base = before(content_type, ';').trim().to_ascii_lowercase();
        if text.trim().is_empty() {
            return Body::whole(text, pieces);
        }
        if base == "application/x-www-form-urlencoded" {
            // An editor may leave a line end after the last value.
            let text = text.trim_end_matches(['\r', '\n']);
            return Body::Form(split_pairs(text, Kind::Body, pieces));
        }
        if base == "multipart/form-data" {
            if let Some((parts, end)) = boundary(content_type).and_then(|b| multipart(&text, b)) {
                let parts = parts
                    .into_iter()
                    .map(|p| {
                        let id = pieces.add(Kind::Body, part_name(&p), None);
                        (p, id)
                    })
                    .collect();
                return Body::Multipart { parts, end };
            }
        } else if base == "application/json" || base.ends_with("+json") {
            let mark = pieces.0.len();
            let mut scan = Scan {
                text: &text,
                at: 0,
                pieces,
            };
            let root = scan.document();
            if let Some(root @ Json::Object(_)) = root {
                return Body::Json {
                    root,
                    original: text,
                };
            }
            // Not an object after all: forget what was noted on the way.
            pieces.0.truncate(mark);
        }
        Body::whole(text, pieces)
    }

    fn render(&self, gone: &[bool], out: &mut String) {
        match self {
            Body::None => {}
            Body::Whole(t, id) => {
                if !gone[*id] {
                    out.push_str(t);
                }
            }
            Body::Form(pairs) => {
                join(pairs, "", "&", gone, out);
            }
            Body::Multipart { parts, end } => {
                join(parts, "", "", gone, out);
                out.push_str(end);
            }
            Body::Json { original, root } => {
                if root.untouched(gone) {
                    out.push_str(original);
                } else {
                    root.write(gone, out);
                }
            }
        }
    }
}

impl Json {
    fn untouched(&self, gone: &[bool]) -> bool {
        match self {
            Json::Raw(_) => true,
            Json::Object(m) => m.iter().all(|(_, v, id)| !gone[*id] && v.untouched(gone)),
        }
    }

    fn write(&self, gone: &[bool], out: &mut String) {
        match self {
            Json::Raw(t) => out.push_str(t),
            Json::Object(members) => {
                out.push('{');
                let mut first = true;
                for (key, value, id) in members {
                    if gone[*id] {
                        continue;
                    }
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    out.push_str(key);
                    out.push(':');
                    value.write(gone, out);
                }
                out.push('}');
            }
        }
    }
}

/// Finds the members of JSON objects and keeps every value as written, so
/// long numbers and escapes survive.
struct Scan<'a, 'b> {
    text: &'a str,
    at: usize,
    pieces: &'b mut Pieces,
}

impl Scan<'_, '_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, b: u8) -> Option<()> {
        self.space();
        (self.peek()? == b).then(|| self.at += 1)
    }

    fn document(&mut self) -> Option<Json> {
        let v = self.value(None, "", 0)?;
        self.space();
        (self.at == self.text.len()).then_some(v)
    }

    fn string(&mut self) -> Option<&str> {
        self.space();
        let start = self.at;
        if self.peek()? != b'"' {
            return None;
        }
        self.at += 1;
        loop {
            match self.peek()? {
                b'\\' => self.at += 2,
                b'"' => {
                    self.at += 1;
                    return self.text.get(start..self.at);
                }
                _ => self.at += 1,
            }
        }
    }

    fn value(&mut self, parent: Option<usize>, path: &str, depth: usize) -> Option<Json> {
        self.space();
        if self.peek()? == b'{' && depth < JSON_DEPTH {
            return self.object(parent, path, depth);
        }
        let start = self.at;
        self.skip()?;
        Some(Json::Raw(self.text.get(start..self.at)?.to_string()))
    }

    fn object(&mut self, parent: Option<usize>, path: &str, depth: usize) -> Option<Json> {
        self.eat(b'{')?;
        let mut members = Vec::new();
        self.space();
        if self.peek()? == b'}' {
            self.at += 1;
            return Some(Json::Object(members));
        }
        loop {
            let key = self.string()?.to_string();
            let bare = key.trim_matches('"');
            let name: Box<str> = if path.is_empty() {
                bare.into()
            } else {
                format!("{path}.{bare}").into()
            };
            self.eat(b':')?;
            let id = self.pieces.add(Kind::Body, &name, parent);
            let value = self.value(Some(id), &name, depth + 1)?;
            members.push((key, value, id));
            self.space();
            self.at += 1;
            match self.text.as_bytes().get(self.at - 1)? {
                b',' => {}
                b'}' => return Some(Json::Object(members)),
                _ => return None,
            }
        }
    }

    /// Step over one value without looking inside it.
    fn skip(&mut self) -> Option<()> {
        let mut open = 0usize;
        loop {
            self.space();
            match self.peek()? {
                b'"' => {
                    self.string()?;
                }
                b'{' | b'[' => {
                    open += 1;
                    self.at += 1;
                    continue;
                }
                b'}' | b']' => {
                    open = open.checked_sub(1)?;
                    self.at += 1;
                }
                b',' | b':' if open > 0 => {
                    self.at += 1;
                    continue;
                }
                b',' | b':' => return None,
                _ => {
                    while !matches!(
                        self.peek(),
                        None | Some(
                            b',' | b':'
                                | b'}'
                                | b']'
                                | b'{'
                                | b'['
                                | b'"'
                                | b' '
                                | b'\t'
                                | b'\r'
                                | b'\n'
                        )
                    ) {
                        self.at += 1;
                    }
                }
            }
            if open == 0 {
                return Some(());
            }
        }
    }
}

/// The raw request of a captured one, whose body OxyTalon shows decoded: the
/// header that named the coding goes.
pub fn from_capture(head: &str, body: &str) -> String {
    let (head, _) = split_head(head);
    let mut out = String::with_capacity(head.len() + body.len() + 4);
    for line in unfold(head) {
        if !name_of(&line).eq_ignore_ascii_case("content-encoding") {
            out.push_str(&line);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    out.push_str(body);
    out
}

// ---- small helpers ---------------------------------------------------------

fn before(s: &str, sep: char) -> &str {
    s.split(sep).next().unwrap_or(s)
}

fn name_of(line: &str) -> &str {
    before(line, ':')
}

fn value_of(line: &str) -> &str {
    line.split_once(':').map_or("", |(_, v)| v.trim())
}

fn split_head(raw: &str) -> (&str, &str) {
    // Whichever blank line comes first ends the head.
    let crlf = raw.find("\r\n\r\n").map(|i| (i, 4));
    let lf = raw.find("\n\n").map(|i| (i, 2));
    let end = match (crlf, lf) {
        (Some(a), Some(b)) => Some(if a.0 < b.0 { a } else { b }),
        (a, b) => a.or(b),
    };
    match end {
        Some((i, n)) => (&raw[..i], &raw[i + n..]),
        None => (raw, ""),
    }
}

/// The head's lines, a folded header as one of them.
fn unfold(head: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in head.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        match out.last_mut() {
            Some(last) if line.starts_with([' ', '\t']) => {
                last.push_str("\r\n");
                last.push_str(line);
            }
            _ => out.push(line.to_string()),
        }
    }
    out
}

/// `http://host/path` as a request target: the origin and the path.
fn split_origin(target: &str) -> (Option<String>, String) {
    let Some(i) = target
        .find("://")
        .filter(|i| !target[..*i].contains(['/', '?']))
    else {
        return (None, target.to_string());
    };
    let rest = &target[i + 3..];
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let origin = format!("{}/", &target[..i + 3 + end]);
    let path = &rest[end..];
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    (Some(origin), path)
}

fn split_pairs(text: &str, kind: Kind, pieces: &mut Pieces) -> Vec<(String, usize)> {
    text.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| (p.to_string(), pieces.add(kind, before(p, '='), None)))
        .collect()
}

/// Write what is left of `items` after `start`; false when nothing is.
fn join(
    items: &[(String, usize)],
    start: &str,
    sep: &str,
    gone: &[bool],
    out: &mut String,
) -> bool {
    let mut any = false;
    for (text, id) in items {
        if !gone[*id] {
            out.push_str(if any { sep } else { start });
            out.push_str(text);
            any = true;
        }
    }
    any
}

fn boundary(content_type: &str) -> Option<&str> {
    content_type.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        let v = v.trim().trim_matches('"');
        (k.trim().eq_ignore_ascii_case("boundary") && !v.is_empty()).then_some(v)
    })
}

/// The parts, each with its opening boundary, and the closing boundary.
fn multipart(body: &str, boundary: &str) -> Option<(Vec<String>, String)> {
    let mark = format!("--{boundary}");
    // A boundary counts only at the start of a line.
    let starts: Vec<usize> = body
        .match_indices(&mark)
        .map(|(i, _)| i)
        .filter(|&i| i == 0 || body.as_bytes()[i - 1] == b'\n')
        .collect();
    let (&end, opening) = starts.split_last()?;
    if *starts.first()? != 0 || !body[end + mark.len()..].starts_with("--") {
        return None;
    }
    let parts = opening
        .iter()
        .zip(&starts[1..])
        .map(|(&a, &b)| body[a..b].to_string())
        .collect();
    Some((parts, body[end..].to_string()))
}

fn part_name(part: &str) -> &str {
    let (head, _) = split_head(part);
    head.split([';', '\r', '\n'])
        .find_map(|p| p.trim().strip_prefix("name="))
        .map_or("(unnamed part)", |v| v.trim_matches('"'))
}

fn dechunk(body: &str) -> Option<String> {
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    loop {
        let (size, after) = rest.split_once('\n')?;
        let size = usize::from_str_radix(before(size.trim(), ';').trim(), 16).ok()?;
        if size == 0 {
            return Some(out);
        }
        out.push_str(after.get(..size)?);
        rest = after.get(size..)?;
        rest = rest
            .strip_prefix("\r\n")
            .or_else(|| rest.strip_prefix('\n'))?;
    }
}
