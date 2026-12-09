//! The Inspector: every value of a request and its response as name/value
//! rows in sections (attributes, query and body parameters, cookies,
//! headers), like Burp's Inspector. Window-free; the app draws the
//! sections (`app/flow_view.rs`).
//!
//! It reads the bytes the History detail shows: an HTTP/1.x message, or the
//! rendered HTTP/2 head (`:method: GET` lines). Bodies should be decoded
//! (Content-Encoding undone) before they get here. Nothing is sent and
//! nothing is changed: it is a view.

/// At most this many rows per section; the rest is counted in `more`.
pub const MAX_ROWS: usize = 500;

/// One section of the Inspector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// Stable key (`req.query`), for the open/closed state.
    pub key: &'static str,
    pub title: &'static str,
    pub rows: Vec<Row>,
    /// Rows left out past [`MAX_ROWS`].
    pub more: usize,
}

/// One name/value pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub name: String,
    /// The value as it is in the message.
    pub value: String,
    /// The value URL-decoded, when that differs.
    pub decoded: Option<String>,
    /// More about it (cookie attributes, a file part's name and size).
    pub detail: Option<String>,
}

impl Row {
    fn plain(name: impl Into<String>, value: impl Into<String>) -> Row {
        Row {
            name: name.into(),
            value: value.into(),
            decoded: None,
            detail: None,
        }
    }

    /// A URL-encoded pair (query or form): names and values decoded with
    /// `+` as a space; the name is shown decoded, the value raw with its
    /// decoded form next to it.
    fn encoded(name: &str, value: &str) -> Row {
        let d = url_decode(value, true);
        Row {
            name: url_decode(name, true),
            value: value.to_string(),
            decoded: (d != value).then_some(d),
            detail: None,
        }
    }
}

/// The Inspector's sections for a request and its response (either may be
/// missing). Empty sections are kept, so the layout does not jump between
/// flows; the app may hide them.
pub fn inspect(request: Option<&[u8]>, response: Option<&[u8]>) -> Vec<Section> {
    let req = request.map(Message::parse);
    let resp = response.map(Message::parse);
    let mut out = Vec::new();
    if let Some(r) = &req {
        out.push(section(
            "req.attributes",
            "Request attributes",
            r.request_attributes(),
        ));
        out.push(section("req.query", "Request query parameters", r.query()));
        out.push(section(
            "req.body",
            "Request body parameters",
            r.body_params(),
        ));
        out.push(section("req.cookies", "Request cookies", r.cookies()));
        out.push(section("req.headers", "Request headers", r.header_rows()));
    }
    if let Some(r) = &resp {
        out.push(section(
            "resp.attributes",
            "Response attributes",
            r.response_attributes(),
        ));
        out.push(section("resp.cookies", "Response cookies", r.set_cookies()));
        out.push(section("resp.headers", "Response headers", r.header_rows()));
    }
    out
}

fn section(key: &'static str, title: &'static str, mut rows: Vec<Row>) -> Section {
    let more = rows.len().saturating_sub(MAX_ROWS);
    rows.truncate(MAX_ROWS);
    Section {
        key,
        title,
        rows,
        more,
    }
}

/// A message split into its start line, headers and body.
struct Message {
    /// `GET /x HTTP/1.1`, `HTTP/1.1 200 OK`; empty for an HTTP/2 head.
    start: String,
    /// Pseudo-headers of an HTTP/2 head, without the leading `:`.
    pseudo: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Message {
    fn parse(bytes: &[u8]) -> Message {
        let (head, body) = split_head(bytes);
        let text = String::from_utf8_lossy(head);
        let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
        let mut msg = Message {
            start: String::new(),
            pseudo: Vec::new(),
            headers: Vec::new(),
            body: body.to_vec(),
        };
        let h2 = text.starts_with(':');
        if !h2 {
            msg.start = lines.next().unwrap_or_default().to_string();
        }
        for line in lines {
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix(':') {
                if let Some((n, v)) = rest.split_once(':') {
                    msg.pseudo
                        .push((n.trim().to_string(), v.trim().to_string()));
                }
                continue;
            }
            match line.split_once(':') {
                Some((n, v)) => msg
                    .headers
                    .push((n.trim().to_string(), v.trim().to_string())),
                // An obsolete folded line continues the previous header.
                None if line.starts_with([' ', '\t']) => {
                    if let Some(last) = msg.headers.last_mut() {
                        last.1.push(' ');
                        last.1.push_str(line.trim());
                    }
                }
                None => msg.headers.push((line.trim().to_string(), String::new())),
            }
        }
        msg
    }

    fn pseudo(&self, name: &str) -> Option<&str> {
        self.pseudo
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Method, request target and protocol of a request.
    fn request_line(&self) -> (String, String, String) {
        if self.start.is_empty() {
            return (
                self.pseudo("method").unwrap_or_default().to_string(),
                self.pseudo("path").unwrap_or_default().to_string(),
                "HTTP/2".to_string(),
            );
        }
        let mut parts = self.start.splitn(3, ' ');
        let method = parts.next().unwrap_or_default().to_string();
        let target = parts.next().unwrap_or_default().to_string();
        let proto = parts.next().unwrap_or_default().trim().to_string();
        (method, target, proto)
    }

    /// The path and query of the request target, without scheme and
    /// authority (a proxy request's absolute form).
    fn path_and_query(&self) -> String {
        let (_, target, _) = self.request_line();
        if let Some(i) = target.find("://") {
            let rest = &target[i + 3..];
            return match rest.find(['/', '?']) {
                Some(j) => rest[j..].to_string(),
                None => "/".to_string(),
            };
        }
        target
    }

    fn request_attributes(&self) -> Vec<Row> {
        let (method, _, proto) = self.request_line();
        let pq = self.path_and_query();
        let path = pq.split(['?', '#']).next().unwrap_or_default();
        let mut rows = vec![Row::plain("Method", method)];
        let decoded = url_decode(path, false);
        rows.push(Row {
            decoded: (decoded != path).then_some(decoded),
            ..Row::plain("Path", path)
        });
        rows.push(Row::plain("Protocol", proto));
        if let Some(a) = self.pseudo("authority").or_else(|| self.header("host")) {
            rows.push(Row::plain(
                if self.start.is_empty() {
                    "Authority"
                } else {
                    "Host"
                },
                a,
            ));
        }
        if let Some(s) = self.pseudo("scheme") {
            rows.push(Row::plain("Scheme", s));
        }
        rows
    }

    fn response_attributes(&self) -> Vec<Row> {
        if self.start.is_empty() {
            return vec![
                Row::plain("Status", self.pseudo("status").unwrap_or_default()),
                Row::plain("Protocol", "HTTP/2"),
            ];
        }
        let mut parts = self.start.splitn(3, ' ');
        let proto = parts.next().unwrap_or_default();
        let status = parts.next().unwrap_or_default();
        let reason = parts.next().unwrap_or_default().trim();
        let mut rows = vec![Row::plain("Status", status)];
        if !reason.is_empty() {
            rows.push(Row::plain("Reason", reason));
        }
        rows.push(Row::plain("Protocol", proto));
        rows
    }

    fn query(&self) -> Vec<Row> {
        let pq = self.path_and_query();
        let q = match pq.split_once('?') {
            Some((_, q)) => q.split('#').next().unwrap_or_default(),
            None => return Vec::new(),
        };
        pairs(q, '&')
    }

    fn cookies(&self) -> Vec<Row> {
        let mut rows = Vec::new();
        for v in self.headers_named("cookie") {
            for c in v.split(';') {
                let c = c.trim();
                if c.is_empty() {
                    continue;
                }
                let (n, v) = c.split_once('=').unwrap_or((c, ""));
                rows.push(Row::encoded_cookie(n, v));
            }
        }
        rows
    }

    fn set_cookies(&self) -> Vec<Row> {
        self.headers_named("set-cookie")
            .map(|v| {
                let mut parts = v.split(';');
                let first = parts.next().unwrap_or_default().trim();
                let (n, val) = first.split_once('=').unwrap_or((first, ""));
                let attrs: Vec<&str> = parts.map(str::trim).filter(|a| !a.is_empty()).collect();
                Row {
                    detail: (!attrs.is_empty()).then(|| attrs.join("; ")),
                    ..Row::encoded_cookie(n, val)
                }
            })
            .collect()
    }

    fn header_rows(&self) -> Vec<Row> {
        self.headers
            .iter()
            .map(|(n, v)| Row::plain(n.clone(), v.clone()))
            .collect()
    }

    fn content_type(&self) -> String {
        self.header("content-type")
            .unwrap_or_default()
            .to_ascii_lowercase()
    }

    fn body_params(&self) -> Vec<Row> {
        if self.body.is_empty() {
            return Vec::new();
        }
        let ct = self.content_type();
        let text = String::from_utf8_lossy(&self.body);
        if ct.starts_with("application/x-www-form-urlencoded") {
            return pairs(text.trim_end_matches(['\r', '\n']), '&');
        }
        if ct.starts_with("multipart/form-data") {
            return multipart(&self.body, self.header("content-type").unwrap_or_default());
        }
        let trimmed = text.trim();
        let jsonish = ct.contains("json") || trimmed.starts_with('{') || trimmed.starts_with('[');
        if jsonish && let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            let mut rows = Vec::new();
            json_leaves(&v, String::new(), &mut rows);
            return rows;
        }
        Vec::new()
    }
}

impl Row {
    /// A cookie: shown as is, with its URL-decoded form when that differs
    /// (`+` stays a plus in cookies).
    fn encoded_cookie(name: &str, value: &str) -> Row {
        let d = url_decode(value, false);
        Row {
            name: name.trim().to_string(),
            value: value.trim().to_string(),
            decoded: (d != value.trim()).then(|| d.trim().to_string()),
            detail: None,
        }
    }
}

/// `a=1&b=2` as rows; a part without `=` is a name with an empty value.
fn pairs(s: &str, sep: char) -> Vec<Row> {
    s.split(sep)
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (n, v) = p.split_once('=').unwrap_or((p, ""));
            Row::encoded(n, v)
        })
        .collect()
}

/// Leaf values of a JSON document by path (`user.roles[0]`), at most a few
/// more than [`MAX_ROWS`] (the section counts the rest roughly).
fn json_leaves(v: &serde_json::Value, path: String, out: &mut Vec<Row>) {
    if out.len() > MAX_ROWS {
        return;
    }
    let name = |p: &str| {
        if p.is_empty() {
            "(root)".to_string()
        } else {
            p.to_string()
        }
    };
    match v {
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                out.push(Row::plain(name(&path), "{}"));
            }
            for (k, x) in map {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                json_leaves(x, p, out);
            }
        }
        serde_json::Value::Array(items) => {
            if items.is_empty() {
                out.push(Row::plain(name(&path), "[]"));
            }
            for (i, x) in items.iter().enumerate() {
                json_leaves(x, format!("{path}[{i}]"), out);
            }
        }
        serde_json::Value::String(s) => out.push(Row::plain(name(&path), s.clone())),
        other => out.push(Row::plain(name(&path), other.to_string())),
    }
}

/// The fields of a `multipart/form-data` body: a text field's value, or a
/// file's name and size in `detail`.
fn multipart(body: &[u8], content_type: &str) -> Vec<Row> {
    let Some(boundary) = content_type.split(';').find_map(|p| {
        let (k, v) = p.trim().split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("boundary")
            .then(|| v.trim().trim_matches('"').to_string())
    }) else {
        return Vec::new();
    };
    let delim = format!("--{boundary}");
    let text = String::from_utf8_lossy(body);
    let mut rows = Vec::new();
    for part in text.split(delim.as_str()).skip(1) {
        if part.starts_with("--") {
            break;
        }
        let part = part
            .strip_prefix("\r\n")
            .or_else(|| part.strip_prefix('\n'))
            .unwrap_or(part);
        let (head, value) = match part.find("\r\n\r\n") {
            Some(i) => (&part[..i], &part[i + 4..]),
            None => match part.find("\n\n") {
                Some(i) => (&part[..i], &part[i + 2..]),
                None => (part, ""),
            },
        };
        let value = value
            .strip_suffix("\r\n")
            .or_else(|| value.strip_suffix('\n'))
            .unwrap_or(value);
        let disposition = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("content-disposition"))
            .unwrap_or_default();
        let name = disposition_param(disposition, "name").unwrap_or_default();
        match disposition_param(disposition, "filename") {
            Some(file) => rows.push(Row {
                detail: Some(format!("file {file:?}, {} bytes", value.len())),
                ..Row::plain(name, file)
            }),
            None => rows.push(Row::plain(name, value)),
        }
    }
    rows
}

/// `name="x"` from a Content-Disposition line.
fn disposition_param(line: &str, key: &str) -> Option<String> {
    line.split(';').skip(1).find_map(|p| {
        let (k, v) = p.trim().split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case(key)
            .then(|| v.trim().trim_matches('"').to_string())
    })
}

/// Head and body: split at the first empty line (CRLF CRLF, or LF LF).
fn split_head(b: &[u8]) -> (&[u8], &[u8]) {
    let crlf = b.windows(4).position(|w| w == b"\r\n\r\n");
    let lf = b.windows(2).position(|w| w == b"\n\n");
    match (crlf, lf) {
        (Some(c), Some(l)) if l < c => (&b[..l], &b[l + 2..]),
        (Some(c), _) => (&b[..c], &b[c + 4..]),
        (None, Some(l)) => (&b[..l], &b[l + 2..]),
        (None, None) => (b, &[]),
    }
}

/// Percent-decode `s`; with `plus`, `+` is a space (query and form
/// encoding). Invalid escapes stay as they are; bytes that are not UTF-8
/// are replaced.
pub fn url_decode(s: &str, plus: bool) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => match (hex(b[i + 1]), hex(b[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h << 4 | l);
                    i += 3;
                    continue;
                }
                _ => out.push(b'%'),
            },
            b'+' if plus => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find<'a>(s: &'a [Section], key: &str) -> &'a Section {
        s.iter().find(|x| x.key == key).expect(key)
    }

    fn names(s: &Section) -> Vec<&str> {
        s.rows.iter().map(|r| r.name.as_str()).collect()
    }

    const REQ: &[u8] =
        b"GET /phpMyAdmin/phpmyadmin.css.php?lang=en-utf-8&token=5d17&q=a+b%2Fc&flag HTTP/1.1\r\n\
Host: 192.168.56.102\r\n\
User-Agent: Mozilla/5.0\r\n\
Cookie: pma_lang=en-utf-8; pmaUser-1=fyfvqYDhROg%3D; empty=\r\n\
\r\n";

    const RESP: &[u8] = b"HTTP/1.1 304 Not Modified\r\n\
Date: Wed, 09 Dec 2026 17:45:50 GMT\r\n\
Set-Cookie: pma_fontsize=deleted; expires=Tue, 09-Dec-2025 17:45:49 GMT; path=/phpMyAdmin/\r\n\
Set-Cookie: sid=abc\r\n\
\r\n";

    #[test]
    fn an_http1_request_and_response() {
        let s = inspect(Some(REQ), Some(RESP));
        let attrs = find(&s, "req.attributes");
        assert_eq!(attrs.rows[0], Row::plain("Method", "GET"));
        assert_eq!(attrs.rows[1].value, "/phpMyAdmin/phpmyadmin.css.php");
        assert_eq!(attrs.rows[2].value, "HTTP/1.1");
        assert_eq!(attrs.rows[3], Row::plain("Host", "192.168.56.102"));

        let q = find(&s, "req.query");
        assert_eq!(names(q), ["lang", "token", "q", "flag"]);
        assert_eq!(q.rows[2].value, "a+b%2Fc");
        assert_eq!(q.rows[2].decoded.as_deref(), Some("a b/c"));
        assert_eq!(q.rows[3].value, "");
        assert_eq!(q.rows[0].decoded, None);

        let c = find(&s, "req.cookies");
        assert_eq!(names(c), ["pma_lang", "pmaUser-1", "empty"]);
        assert_eq!(c.rows[1].decoded.as_deref(), Some("fyfvqYDhROg="));

        let h = find(&s, "req.headers");
        assert_eq!(names(h), ["Host", "User-Agent", "Cookie"]);
        assert!(find(&s, "req.body").rows.is_empty());

        let ra = find(&s, "resp.attributes");
        assert_eq!(ra.rows[0], Row::plain("Status", "304"));
        assert_eq!(ra.rows[1], Row::plain("Reason", "Not Modified"));
        let rc = find(&s, "resp.cookies");
        assert_eq!(names(rc), ["pma_fontsize", "sid"]);
        assert_eq!(
            rc.rows[0].detail.as_deref(),
            Some("expires=Tue, 09-Dec-2025 17:45:49 GMT; path=/phpMyAdmin/")
        );
        assert_eq!(rc.rows[1].detail, None);
        assert_eq!(find(&s, "resp.headers").rows.len(), 3);
    }

    #[test]
    fn an_absolute_form_target_is_reduced_to_its_path() {
        let s = inspect(
            Some(b"GET http://a.example:8080/x/y%20z?k=v HTTP/1.1\r\n\r\n"),
            None,
        );
        let attrs = find(&s, "req.attributes");
        assert_eq!(attrs.rows[1].value, "/x/y%20z");
        assert_eq!(attrs.rows[1].decoded.as_deref(), Some("/x/y z"));
        assert_eq!(names(find(&s, "req.query")), ["k"]);
        let s = inspect(Some(b"GET http://a.example?k=v HTTP/1.1\r\n\r\n"), None);
        assert_eq!(names(find(&s, "req.query")), ["k"]);
        assert!(!s.iter().any(|x| x.key.starts_with("resp.")));
    }

    #[test]
    fn an_http2_head() {
        let req = b":method: POST\n:scheme: https\n:authority: api.example\n:path: /v1/items?id=7\ncontent-type: application/json\ncookie: a=1\ncookie: b=2\n\n{\"user\":{\"name\":\"bob\",\"roles\":[\"admin\",1]},\"ok\":true,\"none\":null,\"e\":{}}";
        let resp = b":status: 201\nset-cookie: s=1; HttpOnly\n\n";
        let s = inspect(Some(req), Some(resp));
        let attrs = find(&s, "req.attributes");
        assert_eq!(attrs.rows[0].value, "POST");
        assert_eq!(attrs.rows[1].value, "/v1/items");
        assert_eq!(attrs.rows[2].value, "HTTP/2");
        assert_eq!(attrs.rows[3], Row::plain("Authority", "api.example"));
        assert_eq!(attrs.rows[4], Row::plain("Scheme", "https"));
        assert_eq!(names(find(&s, "req.query")), ["id"]);
        assert_eq!(names(find(&s, "req.cookies")), ["a", "b"]);
        // Pseudo-headers are attributes, not headers.
        assert_eq!(
            names(find(&s, "req.headers")),
            ["content-type", "cookie", "cookie"]
        );
        let body = find(&s, "req.body");
        // Keys come sorted (serde_json's map), array items in order.
        assert_eq!(
            names(body),
            [
                "e",
                "none",
                "ok",
                "user.name",
                "user.roles[0]",
                "user.roles[1]"
            ]
        );
        assert_eq!(body.rows[0].value, "{}");
        assert_eq!(body.rows[1].value, "null");
        assert_eq!(body.rows[3].value, "bob");
        assert_eq!(body.rows[5].value, "1");
        assert_eq!(
            find(&s, "resp.attributes").rows[0],
            Row::plain("Status", "201")
        );
        assert_eq!(
            find(&s, "resp.cookies").rows[0].detail.as_deref(),
            Some("HttpOnly")
        );
    }

    #[test]
    fn form_and_multipart_bodies() {
        let s = inspect(
            Some(b"POST /login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=bob&pass=a%26b+c\r\n"),
            None,
        );
        let b = find(&s, "req.body");
        assert_eq!(names(b), ["user", "pass"]);
        assert_eq!(b.rows[1].decoded.as_deref(), Some("a&b c"));

        let body = b"--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nabcd\r\n--XyZ--\r\n";
        let mut req =
            b"POST /up HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=\"XyZ\"\r\n\r\n"
                .to_vec();
        req.extend_from_slice(body);
        let s = inspect(Some(&req), None);
        let b = find(&s, "req.body");
        assert_eq!(names(b), ["title", "file"]);
        assert_eq!(b.rows[0].value, "hello");
        assert_eq!(b.rows[1].value, "a.txt");
        assert_eq!(b.rows[1].detail.as_deref(), Some("file \"a.txt\", 4 bytes"));
    }

    #[test]
    fn junk_never_panics_and_sections_are_bounded() {
        for junk in [
            &b""[..],
            b"\r\n\r\n",
            b"GET",
            b":",
            b"::\n:path\n",
            b"\xff\xfe\x00 / HTTP/1.1\r\nX\r\n folded\r\n\r\n\xff",
            b"GET /?%zz=%4&%=%%2 HTTP/1.1\r\n\r\n",
        ] {
            let _ = inspect(Some(junk), Some(junk));
        }
        let q: String = (0..800).map(|i| format!("p{i}=1&")).collect();
        let req = format!("GET /?{q} HTTP/1.1\r\n\r\n");
        let s = inspect(Some(req.as_bytes()), None);
        let q = find(&s, "req.query");
        assert_eq!(q.rows.len(), MAX_ROWS);
        assert_eq!(q.more, 300);
    }

    #[test]
    fn url_decoding() {
        assert_eq!(url_decode("a%20b+c", true), "a b c");
        assert_eq!(url_decode("a%20b+c", false), "a b+c");
        assert_eq!(url_decode("%zz%4", true), "%zz%4");
        assert_eq!(url_decode("100%", true), "100%");
        assert_eq!(url_decode("%e2%82%ac", true), "€");
    }
}
