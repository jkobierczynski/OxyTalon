//! Change one value the Inspector shows and put it back into the message,
//! encoded for where it stands. Window-free; `app/flow_view.rs` draws the
//! field.
//!
//! Only the value's own bytes change. Of a URL-encoded value, the characters
//! that stay the same keep their spelling (`%2f` stays `%2f`), so a small
//! change is a small change on the wire too. A `Content-Length` that was
//! right before follows the body; a wrong one was probably meant and stays.

use std::ops::Range;

use crate::inspector::url_decode;

/// A message with one value changed, and where the new value stands in it.
#[derive(Debug, PartialEq, Eq)]
pub struct Edited {
    pub message: Vec<u8>,
    pub at: Range<usize>,
}

/// Whether the values of a row can be changed at all.
pub fn editable(section: &str, name: &str) -> bool {
    match section {
        "req.attributes" => matches!(name, "Method" | "Path" | "Host" | "Authority"),
        "req.query" | "req.body" | "req.cookies" | "req.headers" | "resp.cookies"
        | "resp.headers" => true,
        _ => false,
    }
}

/// Give row `row` (called `name`) of a section the decoded value `new`.
/// `plain_body` says the body was already decoded, whatever the head says
/// about its coding (Intercept's **Decoded** view).
pub fn set(
    raw: &[u8],
    section: &str,
    row: usize,
    name: &str,
    new: &str,
    plain_body: bool,
) -> Result<Edited, String> {
    let m = Parts::read(raw);
    let (range, with) = match section {
        "req.attributes" => m.attribute(name, new)?,
        "req.query" => m.query(row, new)?,
        "req.cookies" => m.cookie(row, new)?,
        "resp.cookies" => m.set_cookie(row, new)?,
        "req.headers" | "resp.headers" => m.header_value(row, new)?,
        "req.body" => m.body_value(row, name, new, plain_body)?,
        _ => return Err("this value cannot be changed here".into()),
    };
    // Shown with replacement characters, so what was typed over it would
    // write those into the message.
    if std::str::from_utf8(&raw[range.clone()]).is_err() || new.contains('\u{fffd}') {
        return Err("this value holds bytes that are not text: change it in the message".into());
    }
    Ok(m.splice(range, &with))
}

/// How a value is written where it stands.
#[derive(Clone, Copy, PartialEq)]
enum Spelling {
    /// A form body: a space is `+`.
    Form,
    /// A query string: a space is `%20`, or `+` where the value has one.
    Query,
    Path,
    Cookie,
}

impl Spelling {
    fn plus(self) -> bool {
        matches!(self, Spelling::Form | Spelling::Query)
    }

    /// Whether a byte stands for itself.
    fn keeps(self, b: u8) -> bool {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            return true;
        }
        match self {
            Spelling::Form | Spelling::Query => b == b'*',
            Spelling::Path => b"/!$&'()*+,;=:@".contains(&b),
            Spelling::Cookie => b.is_ascii_graphic() && !b"\",;\\%".contains(&b),
        }
    }

    fn encode(self, bytes: &[u8], space_plus: bool, out: &mut Vec<u8>) {
        for &b in bytes {
            if self.keeps(b) {
                out.push(b);
            } else if b == b' ' && space_plus {
                out.push(b'+');
            } else {
                out.extend_from_slice(format!("%{b:02X}").as_bytes());
            }
        }
    }
}

/// `new` written over the encoded value `old`: what both have at their start
/// and end keeps the bytes it has.
fn respell(old: &[u8], new: &str, how: Spelling) -> Result<Vec<u8>, String> {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut decoded = Vec::new();
    let mut starts = Vec::new();
    let mut i = 0;
    while i < old.len() {
        starts.push(i);
        let pair = old.get(i + 1..i + 3).map(|p| (hex(p[0]), hex(p[1])));
        match (old[i], pair) {
            (b'%', Some((Some(h), Some(l)))) => {
                decoded.push(h << 4 | l);
                i += 3;
                continue;
            }
            (b'+', _) if how.plus() => decoded.push(b' '),
            (b, _) => decoded.push(b),
        }
        i += 1;
    }
    starts.push(old.len());
    if std::str::from_utf8(&decoded).is_err() {
        return Err("this value is not text: change it in the message".into());
    }
    let want = new.as_bytes();
    let same = |a: &mut dyn Iterator<Item = (&u8, &u8)>| a.take_while(|(x, y)| x == y).count();
    let mut head = same(&mut decoded.iter().zip(want));
    while !new.is_char_boundary(head) {
        head -= 1;
    }
    let mut tail = same(&mut decoded[head..].iter().rev().zip(want[head..].iter().rev()));
    while !new.is_char_boundary(want.len() - tail) {
        tail -= 1;
    }
    let space_plus = how == Spelling::Form || (how == Spelling::Query && old.contains(&b'+'));
    let mut out = old[..starts[head]].to_vec();
    how.encode(&want[head..want.len() - tail], space_plus, &mut out);
    out.extend_from_slice(&old[starts[decoded.len() - tail]..]);
    // A stray `%` that stood for itself can join what now follows it.
    if url_decode(&String::from_utf8_lossy(&out), how.plus()) != new {
        out.clear();
        how.encode(want, space_plus, &mut out);
    }
    Ok(out)
}

fn trim(raw: &[u8], mut r: Range<usize>) -> Range<usize> {
    while r.start < r.end && raw[r.start].is_ascii_whitespace() {
        r.start += 1;
    }
    while r.start < r.end && raw[r.end - 1].is_ascii_whitespace() {
        r.end -= 1;
    }
    r
}

fn find(raw: &[u8], r: Range<usize>, what: &[u8]) -> Option<usize> {
    raw[r.clone()]
        .windows(what.len())
        .position(|w| w == what)
        .map(|i| r.start + i)
}

/// The pieces of `r` between `sep` bytes.
fn split(raw: &[u8], r: Range<usize>, sep: u8) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut start = r.start;
    for i in r.clone().filter(|&i| raw[i] == sep) {
        out.push(start..i);
        start = i + 1;
    }
    out.push(start..r.end);
    out
}

struct Header {
    /// The whole line, without its line ending.
    line: Range<usize>,
    colon: Option<usize>,
    /// Goes on over the next line (obsolete folding).
    folded: bool,
}

/// Where everything stands in a message; the same reading as
/// `inspector::Message`, with byte ranges.
struct Parts<'a> {
    raw: &'a [u8],
    start: Option<Range<usize>>,
    pseudo: Vec<Range<usize>>,
    headers: Vec<Header>,
    body: Range<usize>,
}

type Change = (Range<usize>, Vec<u8>);

const GONE: &str = "the message no longer has this value";

impl<'a> Parts<'a> {
    fn read(raw: &'a [u8]) -> Parts<'a> {
        let crlf = find(raw, 0..raw.len(), b"\r\n\r\n").map(|i| (i, i + 4));
        let lf = find(raw, 0..raw.len(), b"\n\n").map(|i| (i, i + 2));
        let (head, body) = match (crlf, lf) {
            (Some(c), Some(l)) => c.min(l),
            (c, l) => c.or(l).unwrap_or((raw.len(), raw.len())),
        };
        let mut m = Parts {
            raw,
            start: None,
            pseudo: Vec::new(),
            headers: Vec::new(),
            body: body..raw.len(),
        };
        for (i, mut line) in split(raw, 0..head, b'\n').into_iter().enumerate() {
            if raw[line.clone()].ends_with(b"\r") {
                line.end -= 1;
            }
            let colon = |from: usize| find(raw, from..line.end, b":");
            if i == 0 && raw.first() != Some(&b':') {
                m.start = Some(line);
            } else if line.is_empty() {
                continue;
            } else if raw[line.start] == b':' {
                m.pseudo.push(line);
            } else if colon(line.start).is_none()
                && b" \t".contains(&raw[line.start])
                && let Some(last) = m.headers.last_mut()
            {
                last.folded = true;
            } else {
                m.headers.push(Header {
                    colon: colon(line.start),
                    line,
                    folded: false,
                });
            }
        }
        m
    }

    /// The message with `with` in the place of `range`.
    fn splice(&self, range: Range<usize>, with: &[u8]) -> Edited {
        let put = |to: &mut Vec<u8>, r: Range<usize>, w: &[u8]| {
            to.splice(r, w.iter().copied());
        };
        let mut message = self.raw.to_vec();
        put(&mut message, range.clone(), with);
        let mut at = range.start..range.start + with.len();
        if range.start >= self.body.start {
            let old = self.body.len().to_string();
            let new = (self.body.len() - range.len() + with.len()).to_string();
            for h in self.headers.iter().rev() {
                if self.named(h, "content-length")
                    && let Some(v) = self.value(h)
                    && self.raw[v.clone()] == *old.as_bytes()
                {
                    at.start = at.start + new.len() - old.len();
                    at.end = at.end + new.len() - old.len();
                    put(&mut message, v, new.as_bytes());
                }
            }
        }
        Edited { message, at }
    }

    fn named(&self, h: &Header, name: &str) -> bool {
        h.colon.is_some_and(|c| {
            self.raw[trim(self.raw, h.line.start..c)].eq_ignore_ascii_case(name.as_bytes())
        })
    }

    /// Where a header's value stands, without the space around it.
    fn value(&self, h: &Header) -> Option<Range<usize>> {
        h.colon.map(|c| trim(self.raw, c + 1..h.line.end))
    }

    fn first(&self, name: &str) -> Option<&[u8]> {
        let h = self.headers.iter().find(|h| self.named(h, name))?;
        self.value(h).map(|v| &self.raw[v])
    }

    /// Method and target.
    fn request_line(&self) -> Result<[Range<usize>; 2], String> {
        let missing = || "this is no request line".to_string();
        match &self.start {
            Some(s) => {
                let mut parts = split(self.raw, s.clone(), b' ').into_iter();
                let method = parts.next().ok_or_else(missing)?;
                Ok([method, parts.next().ok_or_else(missing)?])
            }
            None => Ok([self.pseudo(b":method:")?, self.pseudo(b":path:")?]),
        }
    }

    fn pseudo(&self, name: &[u8]) -> Result<Range<usize>, String> {
        self.pseudo
            .iter()
            .find(|l| self.raw[(*l).clone()].starts_with(name))
            .map(|l| trim(self.raw, l.start + name.len()..l.end))
            .ok_or_else(|| GONE.to_string())
    }

    /// The path of the target, and its query without the `?`.
    fn target(&self) -> Result<(Range<usize>, Range<usize>), String> {
        let [_, t] = self.request_line()?;
        let from = match find(self.raw, t.clone(), b"://") {
            Some(i) => (i + 3..t.end)
                .find(|&i| b"/?".contains(&self.raw[i]))
                .unwrap_or(t.end),
            None => t.start,
        };
        let to = |from: usize, stop: &[u8]| {
            (from..t.end)
                .find(|&i| stop.contains(&self.raw[i]))
                .unwrap_or(t.end)
        };
        let path = from..to(from, b"?#");
        let q = match self.raw.get(path.end) {
            Some(b'?') if path.end < t.end => path.end + 1..to(path.end + 1, b"#"),
            _ => path.end..path.end,
        };
        Ok((path, q))
    }

    fn attribute(&self, name: &str, new: &str) -> Result<Change, String> {
        match name {
            "Method" => {
                if new.is_empty() || !new.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err("a method is one word without spaces".into());
                }
                let [method, _] = self.request_line()?;
                Ok((method, new.into()))
            }
            "Path" => {
                let (path, _) = self.target()?;
                let with = respell(&self.raw[path.clone()], new, Spelling::Path)?;
                Ok((path, with))
            }
            "Authority" if self.pseudo(b":authority:").is_ok() => {
                one_line(new)?;
                Ok((self.pseudo(b":authority:")?, new.into()))
            }
            _ => {
                let host = self.headers.iter().position(|h| self.named(h, "host"));
                self.header_value(host.ok_or(GONE)?, new)
            }
        }
    }

    /// The change that gives the `name=value` at `pair` the value `new`.
    fn pair(&self, pair: Range<usize>, new: &str, how: Spelling) -> Result<Change, String> {
        match find(self.raw, pair.clone(), b"=") {
            Some(eq) => {
                let v = eq + 1..pair.end;
                let with = respell(&self.raw[v.clone()], new, how)?;
                Ok((v, with))
            }
            None => {
                let mut with = respell(b"", new, how)?;
                if !with.is_empty() {
                    with.insert(0, b'=');
                }
                Ok((pair.end..pair.end, with))
            }
        }
    }

    fn query(&self, row: usize, new: &str) -> Result<Change, String> {
        let (_, q) = self.target()?;
        let mut pairs = split(self.raw, q, b'&')
            .into_iter()
            .filter(|p| !p.is_empty());
        self.pair(pairs.nth(row).ok_or(GONE)?, new, Spelling::Query)
    }

    fn cookie(&self, row: usize, new: &str) -> Result<Change, String> {
        let pair = self
            .headers
            .iter()
            .filter(|h| self.named(h, "cookie"))
            .filter_map(|h| Some((h.folded, self.value(h)?)))
            .flat_map(|(folded, v)| {
                split(self.raw, v, b';')
                    .into_iter()
                    .map(move |c| (folded, c))
            })
            .map(|(folded, c)| (folded, trim(self.raw, c)))
            .filter(|(_, c)| !c.is_empty())
            .nth(row);
        self.cookie_pair(pair, new)
    }

    fn set_cookie(&self, row: usize, new: &str) -> Result<Change, String> {
        let pair = self
            .headers
            .iter()
            .filter(|h| self.named(h, "set-cookie"))
            .filter_map(|h| Some((h.folded, self.value(h)?)))
            .map(|(folded, v)| (folded, split(self.raw, v, b';').remove(0)))
            .map(|(folded, c)| (folded, trim(self.raw, c)))
            .nth(row);
        self.cookie_pair(pair, new)
    }

    fn cookie_pair(&self, pair: Option<(bool, Range<usize>)>, new: &str) -> Result<Change, String> {
        match pair {
            Some((false, c)) => self.pair(c, new, Spelling::Cookie),
            Some((true, _)) => Err(FOLDED.into()),
            None => Err(GONE.into()),
        }
    }

    fn header_value(&self, row: usize, new: &str) -> Result<Change, String> {
        one_line(new)?;
        let h = self.headers.get(row).ok_or(GONE)?;
        if h.folded {
            return Err(FOLDED.into());
        }
        let colon = h.colon.ok_or("this line has no colon, so no value")?;
        let v = trim(self.raw, colon + 1..h.line.end);
        if v.is_empty() {
            return Ok((colon + 1..h.line.end, format!(" {new}").into()));
        }
        Ok((v, new.into()))
    }

    fn body_value(
        &self,
        row: usize,
        name: &str,
        new: &str,
        plain_body: bool,
    ) -> Result<Change, String> {
        if !plain_body {
            if self.first("transfer-encoding").is_some() {
                return Err("the body is chunked: change it in the message".into());
            }
            let coding = self.first("content-encoding").unwrap_or_default();
            if !coding.is_empty() && !coding.eq_ignore_ascii_case(b"identity") {
                let coding = String::from_utf8_lossy(coding);
                return Err(format!("the body is compressed ({coding})"));
            }
        }
        let ct = self.first("content-type").unwrap_or_default();
        let ct = String::from_utf8_lossy(ct).into_owned();
        let lower = ct.to_ascii_lowercase();
        if lower.starts_with("application/x-www-form-urlencoded") {
            let mut b = self.body.clone();
            while !b.is_empty() && b"\r\n".contains(&self.raw[b.end - 1]) {
                b.end -= 1;
            }
            let mut pairs = split(self.raw, b, b'&')
                .into_iter()
                .filter(|p| !p.is_empty());
            return self.pair(pairs.nth(row).ok_or(GONE)?, new, Spelling::Form);
        }
        if lower.starts_with("multipart/form-data") {
            return self.multipart(row, new, &ct);
        }
        self.json(name, new)
    }

    fn json(&self, name: &str, new: &str) -> Result<Change, String> {
        let text = std::str::from_utf8(&self.raw[self.body.clone()])
            .map_err(|_| "the body is not UTF-8: change it in the message")?;
        serde_json::from_str::<serde_json::Value>(text.trim())
            .map_err(|e| format!("the body is not JSON: {e}"))?;
        let mut found = Vec::new();
        json_leaves(text.as_bytes(), &mut 0, String::new(), &mut found);
        let mut hits = found.into_iter().filter(|(p, _)| p == name);
        let (_, r) = hits.next().ok_or(GONE)?;
        if hits.next().is_some() {
            return Err(format!("the body has {name} twice: change it there"));
        }
        // A string stays one. In the place of a number or `true`, text that
        // is no JSON becomes a string.
        let string = text.as_bytes()[r.start] == b'"';
        let with = if !string && serde_json::from_str::<serde_json::Value>(new).is_ok() {
            new.trim().to_string()
        } else {
            serde_json::Value::from(new).to_string()
        };
        let at = self.body.start;
        Ok((at + r.start..at + r.end, with.into()))
    }

    fn multipart(&self, row: usize, new: &str, content_type: &str) -> Result<Change, String> {
        let raw = self.raw;
        let boundary = content_type
            .split(';')
            .filter_map(|p| p.trim().split_once('='))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case("boundary"))
            .map(|(_, v)| format!("--{}", v.trim().trim_matches('"')))
            .ok_or(GONE)?;
        let delim = boundary.as_bytes();
        let mut at = find(raw, self.body.clone(), delim).ok_or(GONE)? + delim.len();
        for _ in 0..row {
            at = find(raw, at..raw.len(), delim).ok_or(GONE)? + delim.len();
        }
        let end = find(raw, at..raw.len(), delim).unwrap_or(raw.len());
        if raw[at..].starts_with(b"--") {
            return Err(GONE.into());
        }
        let blank = find(raw, at..end, b"\r\n\r\n").map(|i| (i, i + 4));
        let blank = blank.or_else(|| find(raw, at..end, b"\n\n").map(|i| (i, i + 2)));
        let (head_end, from) = blank.ok_or("this part has no empty line after its head")?;
        // A file's row shows its name.
        for line in split(raw, at..head_end, b'\n') {
            let lower = raw[line.clone()].to_ascii_lowercase();
            if !lower.starts_with(b"content-disposition") {
                continue;
            }
            for p in split(raw, line, b';').into_iter().skip(1) {
                let Some(eq) = find(raw, p.clone(), b"=") else {
                    continue;
                };
                if !raw[trim(raw, p.start..eq)].eq_ignore_ascii_case(b"filename") {
                    continue;
                }
                one_line(new)?;
                if new.contains('"') {
                    return Err("a file name cannot hold a quote".into());
                }
                let mut v = trim(raw, eq + 1..p.end);
                if v.len() >= 2 && raw[v.start] == b'"' && raw[v.end - 1] == b'"' {
                    v = v.start + 1..v.end - 1;
                }
                return Ok((v, new.into()));
            }
        }
        if new.contains(&boundary) {
            return Err("the value holds the boundary between the parts".into());
        }
        let mut to = end;
        if raw[from..to].ends_with(b"\r\n") {
            to -= 2;
        } else if raw[from..to].ends_with(b"\n") {
            to -= 1;
        }
        Ok((from..to, new.into()))
    }
}

const FOLDED: &str = "this header goes on over several lines: change it in the message";

fn one_line(s: &str) -> Result<(), String> {
    match s.contains(['\r', '\n', '\0']) {
        true => Err("a line break would end the header: type it in the message".into()),
        false => Ok(()),
    }
}

/// The leaf values of valid JSON with their paths, named as
/// `inspector::inspect` names them.
fn json_leaves(b: &[u8], i: &mut usize, path: String, out: &mut Vec<(String, Range<usize>)>) {
    let space = |i: &mut usize| {
        while b.get(*i).is_some_and(|c| c.is_ascii_whitespace()) {
            *i += 1;
        }
    };
    let string = |i: &mut usize| {
        let from = *i;
        *i += 1;
        while b.get(*i).is_some_and(|c| *c != b'"') {
            *i += if b[*i] == b'\\' { 2 } else { 1 };
        }
        *i += 1;
        from..*i
    };
    space(i);
    let from = *i;
    let close = match b.get(*i) {
        Some(b'{') => b'}',
        Some(b'[') => b']',
        Some(b'"') => {
            let r = string(i);
            out.push((path_name(path), r));
            return;
        }
        _ => {
            while b
                .get(*i)
                .is_some_and(|c| !c.is_ascii_whitespace() && !b",]}".contains(c))
            {
                *i += 1;
            }
            out.push((path_name(path), from..*i));
            return;
        }
    };
    *i += 1;
    space(i);
    let mut n = 0;
    while b.get(*i).is_some_and(|c| *c != close) {
        let below = if close == b'}' {
            let key = string(i);
            let key: String = serde_json::from_slice(&b[key]).unwrap_or_default();
            space(i);
            *i += 1; // the colon
            match path.is_empty() {
                true => key,
                false => format!("{path}.{key}"),
            }
        } else {
            format!("{path}[{n}]")
        };
        json_leaves(b, i, below, out);
        n += 1;
        space(i);
        if b.get(*i) == Some(&b',') {
            *i += 1;
            space(i);
        }
    }
    *i += 1;
    if n == 0 {
        out.push((path_name(path), from..*i));
    }
}

fn path_name(path: String) -> String {
    match path.is_empty() {
        true => "(root)".into(),
        false => path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspector::{Row, inspect};

    fn rows(raw: &[u8], key: &str) -> Vec<Row> {
        let side = |s: &str| key.starts_with(s).then_some(raw);
        let all = inspect(side("req"), side("resp"));
        all.into_iter().find(|s| s.key == key).unwrap().rows
    }

    fn edit(raw: &[u8], key: &str, name: &str, new: &str) -> Result<Vec<u8>, String> {
        let before = rows(raw, key);
        let i = before.iter().position(|r| r.name == name).expect(name);
        let e = set(raw, key, i, name, new, false)?;
        // The Inspector shows what was typed, and nothing else changed.
        let after = rows(&e.message, key);
        assert_eq!(before.len(), after.len());
        for (k, (a, b)) in before.iter().zip(&after).enumerate() {
            if k == i {
                assert_eq!(b.decoded.as_deref().unwrap_or(&b.value), new);
            } else if !name.eq_ignore_ascii_case("content-length") && a.name != "Content-Length" {
                assert_eq!(a, b);
            }
        }
        Ok(e.message)
    }

    fn text(r: Result<Vec<u8>, String>) -> String {
        String::from_utf8(r.unwrap()).unwrap()
    }

    const GET: &[u8] =
        b"GET /a%2fb/c?q=a+b%2fc&flag&x=100%&t=\xc3\xa9 HTTP/1.1\r\nHost: a.test\r\n\
Cookie: sid=abc; role=user%3Aone\r\nX-Empty:\r\nCookie: last=1\r\n\r\n";

    #[test]
    fn a_query_value_keeps_the_spelling_of_what_stays() {
        let s = text(edit(GET, "req.query", "q", "a b/d&e"));
        assert!(s.contains("?q=a+b%2fd%26e&flag&"), "{s}");
        let s = text(edit(GET, "req.query", "flag", "a b"));
        assert!(s.contains("&flag=a%20b&"), "{s}");
        // `100%` followed by `41` would read as `100A`.
        let s = text(edit(GET, "req.query", "x", "100%41"));
        assert!(s.contains("&x=100%2541&"), "{s}");
        let s = text(edit(GET, "req.query", "t", "è"));
        assert!(s.contains("&t=%C3%A8 HTTP"), "{s}");
    }

    #[test]
    fn cookies_headers_and_the_request_line() {
        let s = text(edit(GET, "req.cookies", "role", "user:admin; x"));
        assert!(s.contains("role=user%3Aadmin%3B%20x\r\n"), "{s}");
        let s = text(edit(GET, "req.cookies", "last", "2=="));
        assert!(s.contains("Cookie: last=2==\r\n"), "{s}");
        let s = text(edit(GET, "req.headers", "X-Empty", "yes"));
        assert!(s.contains("X-Empty: yes\r\n"), "{s}");
        assert!(edit(GET, "req.headers", "Host", "a\r\nX: 1").is_err());
        let s = text(edit(GET, "req.attributes", "Path", "/a/b/../d e"));
        assert!(s.starts_with("GET /a%2fb/../d%20e?q="), "{s}");
        assert!(text(edit(GET, "req.attributes", "Method", "PUT")).starts_with("PUT /a%2f"));
        assert!(edit(GET, "req.attributes", "Method", "PUT /").is_err());
        assert!(text(edit(GET, "req.attributes", "Host", "b.test")).contains("\r\nHost: b.test\r"));
        assert!(!editable("req.attributes", "Protocol") && !editable("resp.attributes", "Status"));
    }

    #[test]
    fn bytes_that_are_not_text_are_left_alone() {
        let raw = b"GET /?a=%ff&b=1 HTTP/1.1\r\nX-Raw: \xff\xfe\r\nX-Text: y\r\n\r\n";
        assert!(edit(raw, "req.query", "a", "\u{fffd}x").is_err());
        assert!(edit(raw, "req.headers", "X-Raw", "z").is_err());
        assert!(edit(raw, "req.headers", "X-Text", "z").is_ok());
    }

    #[test]
    fn absolute_targets_http2_heads_and_responses() {
        let raw = b"GET http://a.test/x?a=1#f HTTP/1.1\r\nHost: a.test\r\n\r\n";
        assert!(text(edit(raw, "req.query", "a", "2")).starts_with("GET http://a.test/x?a=2#f "));
        let raw = b":method: GET\r\n:path: /p?a=1\r\n:authority: a.test\r\ncookie: s=1\r\n\r\n";
        assert!(text(edit(raw, "req.query", "a", "é")).contains(":path: /p?a=%C3%A9\r\n"));
        assert!(text(edit(raw, "req.attributes", "Authority", "b")).contains(":authority: b\r\n"));
        assert!(text(edit(raw, "req.cookies", "s", "2")).contains("cookie: s=2\r\n"));
        let raw = b"HTTP/1.1 200 OK\nSet-Cookie: s=1; Path=/\nSet-Cookie: t=2\n\nhi";
        let s = text(edit(raw, "resp.cookies", "s", "x y"));
        assert!(s.contains("Set-Cookie: s=x%20y; Path=/\n"), "{s}");
    }

    #[test]
    fn a_form_body_and_its_length() {
        let raw = b"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\
Content-Length: 7\r\n\r\na=1&b=2";
        let e = set(raw, "req.body", 0, "a", "x y&z longer", false).unwrap();
        assert_eq!(&e.message[e.at.clone()], b"x+y%26z+longer");
        let s = text(edit(raw, "req.body", "a", "x y&z longer"));
        assert!(
            s.ends_with("Content-Length: 20\r\n\r\na=x+y%26z+longer&b=2"),
            "{s}"
        );
        // A length that was wrong before was meant.
        let odd = String::from_utf8_lossy(raw).replace(": 7", ": 3");
        let s = text(edit(odd.as_bytes(), "req.body", "b", "22"));
        assert!(s.contains("Content-Length: 3\r\n"), "{s}");
    }

    #[test]
    fn json_values_keep_their_kind_and_everything_around_them() {
        let body = "{ \"b\": {\"n\": 5, \"s\": \"a\\\"b\"},\n \"a\": [true, {}, \"\\u00e9\"] }";
        let raw = format!(
            "POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let raw = raw.as_bytes();
        let body = |r: Result<Vec<u8>, String>| {
            let s = text(r);
            let (head, body) = s.split_once("\r\n\r\n").unwrap();
            assert!(head.ends_with(&format!(": {}", body.len())), "{s}");
            body.to_string()
        };
        assert!(body(edit(raw, "req.body", "b.n", "-1")).starts_with("{ \"b\": {\"n\": -1, "));
        assert!(body(edit(raw, "req.body", "b.n", "1 OR 1")).contains("\"n\": \"1 OR 1\","));
        assert!(body(edit(raw, "req.body", "b.s", "7\"")).contains("\"s\": \"7\\\"\"}"));
        assert!(body(edit(raw, "req.body", "a[0]", "false")).contains("[false, {}, \"\\u00e9\"]"));
        assert!(body(edit(raw, "req.body", "a[2]", "x")).ends_with("{}, \"x\"] }"));
        let twice = b"POST / HTTP/1.1\r\n\r\n{\"a\":1,\"a\":2}";
        assert!(edit(twice, "req.body", "a", "3").is_err());
    }

    #[test]
    fn multipart_fields_and_file_names() {
        let raw = b"POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=XX\r\n\r\n\
--XX\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\r\n\
--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\n\r\n\xff\x00\r\n--XX--\r\n";
        let at = |name, new| {
            let e = edit(raw, "req.body", name, new).unwrap();
            String::from_utf8_lossy(&e).into_owned()
        };
        assert!(at("a", "two\nlines").contains("\r\n\r\ntwo\nlines\r\n--XX\r\n"));
        assert!(at("f", "../a.php").contains("filename=\"../a.php\"\r\n"));
        assert!(edit(raw, "req.body", "a", "--XX").is_err());
        assert!(edit(raw, "req.body", "f", "a\"b").is_err());
    }

    #[test]
    fn what_cannot_be_put_back_is_refused_with_a_reason() {
        let raw = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\
Content-Type: application/x-www-form-urlencoded\r\nX-Long: a\r\n b\r\n\r\n3\r\na=1\r\n0\r\n\r\n";
        assert!(
            set(raw, "req.body", 0, "a", "2", false)
                .unwrap_err()
                .contains("chunked")
        );
        assert!(edit(raw, "req.headers", "X-Long", "c").is_err());
        let raw = b"POST / HTTP/1.1\r\nContent-Encoding: gzip\r\n\
Content-Type: application/x-www-form-urlencoded\r\n\r\na=1";
        assert!(
            set(raw, "req.body", 0, "a", "2", false)
                .unwrap_err()
                .contains("gzip")
        );
        assert!(
            set(raw, "req.body", 0, "a", "2", true)
                .unwrap()
                .message
                .ends_with(b"a=2")
        );
        let raw = b"GET /?a=%ff HTTP/1.1\r\n\r\n";
        assert!(set(raw, "req.query", 0, "a", "x", false).is_err());
        assert!(set(raw, "req.query", 4, "a", "x", false).is_err());
        for junk in [&b""[..], b"\n", b":", b"GET", b"a b", b"\r\n\r\n{"] {
            for key in [
                "req.attributes",
                "req.query",
                "req.cookies",
                "req.headers",
                "req.body",
            ] {
                let _ = set(junk, key, 0, "Path", "x", false);
            }
        }
    }
}
