//! "Change request method", like Burp's: a GET becomes a POST with its
//! query string moved into a form body, and any other method becomes a GET
//! with its form body moved into the query string. Window-free; the
//! message editor's right-click menu offers it (Replay, held requests).
//!
//! Works on HTTP/1.x requests and on the rendered HTTP/2 head (`:method:`
//! and `:path:` lines). Every byte it does not need to change is kept: the
//! other headers, their order and the head's line endings.

/// The method the request gets: `POST` for a GET, `GET` for anything else.
pub fn target_method(raw: &[u8]) -> Option<&'static str> {
    let req = Request::parse(raw).ok()?;
    Some(if req.method.eq_ignore_ascii_case(b"GET") {
        "POST"
    } else {
        "GET"
    })
}

/// The request with its method changed, or why it cannot be.
pub fn change_method(raw: &[u8]) -> Result<Vec<u8>, String> {
    let req = Request::parse(raw)?;
    let (path, query) = match req.target.iter().position(|&b| b == b'?') {
        Some(i) => (&req.target[..i], &req.target[i + 1..]),
        None => (req.target, &b""[..]),
    };
    if has_header(&req, "transfer-encoding") {
        return Err("the body is chunked (Transfer-Encoding): edit it by hand".into());
    }
    let to_post = req.method.eq_ignore_ascii_case(b"GET");
    let (method, target, body): (&[u8], Vec<u8>, Vec<u8>) = if to_post {
        if !req.body.is_empty() {
            return Err("this GET already has a body: edit it by hand".into());
        }
        (b"POST", path.to_vec(), query.to_vec())
    } else {
        if !req.body.is_empty() {
            let form = header(&req, "content-type").is_some_and(|v| {
                String::from_utf8_lossy(v)
                    .to_ascii_lowercase()
                    .contains("application/x-www-form-urlencoded")
            });
            if !form {
                return Err(
                    "the body is not a URL-encoded form, so it cannot go into the query string"
                        .into(),
                );
            }
        }
        let mut q = query.to_vec();
        if !req.body.is_empty() {
            if !q.is_empty() {
                q.push(b'&');
            }
            q.extend_from_slice(req.body);
        }
        let mut t = path.to_vec();
        if !q.is_empty() {
            t.push(b'?');
            t.extend_from_slice(&q);
        }
        (b"GET", t, Vec::new())
    };

    let eol = req.eol;
    let mut out = Vec::with_capacity(raw.len() + 64);
    let push_line = |out: &mut Vec<u8>, line: &[u8]| {
        out.extend_from_slice(line);
        out.extend_from_slice(eol);
    };
    let name = |n: &str| -> Vec<u8> {
        if req.h2 {
            n.to_ascii_lowercase().into_bytes()
        } else {
            n.as_bytes().to_vec()
        }
    };
    if !req.h2 {
        let mut start = method.to_vec();
        start.push(b' ');
        start.extend_from_slice(&target);
        if let Some(v) = req.version {
            start.push(b' ');
            start.extend_from_slice(v);
        }
        push_line(&mut out, &start);
    }
    for line in &req.lines {
        let lower = line_name(line).to_ascii_lowercase();
        if lower == b"content-type" || lower == b"content-length" {
            continue;
        }
        if req.h2 && lower == b":method" {
            push_line(&mut out, &[b":method: ", method].concat());
        } else if req.h2 && lower == b":path" {
            push_line(&mut out, &[&b":path: "[..], &target].concat());
        } else {
            push_line(&mut out, line);
        }
    }
    if to_post {
        let mut ct = name("Content-Type");
        ct.extend_from_slice(b": application/x-www-form-urlencoded");
        push_line(&mut out, &ct);
        let mut cl = name("Content-Length");
        cl.extend_from_slice(format!(": {}", body.len()).as_bytes());
        push_line(&mut out, &cl);
    }
    out.extend_from_slice(eol);
    out.extend_from_slice(&body);
    Ok(out)
}

struct Request<'a> {
    h2: bool,
    method: &'a [u8],
    target: &'a [u8],
    /// The HTTP/1 start line's version (`HTTP/1.1`).
    version: Option<&'a [u8]>,
    /// Header lines (for HTTP/2, the pseudo-headers too), no line endings.
    lines: Vec<&'a [u8]>,
    eol: &'static [u8],
    body: &'a [u8],
}

impl<'a> Request<'a> {
    fn parse(raw: &'a [u8]) -> Result<Request<'a>, String> {
        let (head, body, eol): (&[u8], &[u8], &'static [u8]) =
            if let Some(i) = find(raw, b"\r\n\r\n") {
                (&raw[..i], &raw[i + 4..], b"\r\n")
            } else if let Some(i) = find(raw, b"\n\n") {
                (&raw[..i], &raw[i + 2..], b"\n")
            } else {
                // A head with no blank line yet: all head, no body.
                let eol: &'static [u8] = if find(raw, b"\r\n").is_some() {
                    b"\r\n"
                } else {
                    b"\n"
                };
                let mut h = raw;
                while let Some(rest) = h.strip_suffix(b"\n") {
                    h = rest.strip_suffix(b"\r").unwrap_or(rest);
                }
                (h, &b""[..], eol)
            };
        let mut lines: Vec<&[u8]> = head
            .split(|&b| b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
            .collect();
        let first = lines.first().copied().unwrap_or_default();
        if first.is_empty() {
            return Err("not a request".into());
        }
        if first.starts_with(b":") {
            let pseudo = |n: &[u8]| {
                lines
                    .iter()
                    .find(|l| line_name(l).eq_ignore_ascii_case(n))
                    .map(|l| line_value(l))
            };
            let method = pseudo(b":method").ok_or("no :method line")?;
            let target = pseudo(b":path").ok_or("no :path line")?;
            if method.eq_ignore_ascii_case(b"CONNECT") {
                return Err("not for CONNECT".into());
            }
            return Ok(Request {
                h2: true,
                method,
                target,
                version: None,
                lines,
                eol,
                body,
            });
        }
        let start = lines.remove(0);
        let mut parts = start.split(|&b| b == b' ').filter(|p| !p.is_empty());
        let method = parts.next().ok_or("no method")?;
        let target = parts.next().ok_or("no request target")?;
        let version = parts.next();
        if version.is_some_and(|v| !v.starts_with(b"HTTP/")) || method.starts_with(b"HTTP/") {
            return Err("not a request".into());
        }
        if method.eq_ignore_ascii_case(b"CONNECT") {
            return Err("not for CONNECT".into());
        }
        Ok(Request {
            h2: false,
            method,
            target,
            version,
            lines,
            eol,
            body,
        })
    }
}

/// A header line's name (for `:method: GET`, `:method`).
fn line_name(line: &[u8]) -> &[u8] {
    let from = usize::from(line.first() == Some(&b':'));
    match line[from..].iter().position(|&b| b == b':') {
        Some(i) => trim(&line[..from + i]),
        None => trim(line),
    }
}

fn line_value(line: &[u8]) -> &[u8] {
    let name = line_name(line).len();
    let rest = &line[name.min(line.len())..];
    trim(rest.strip_prefix(b":").unwrap_or(rest).trim_ascii_start())
}

fn trim(b: &[u8]) -> &[u8] {
    b.trim_ascii()
}

fn header<'a>(req: &Request<'a>, name: &str) -> Option<&'a [u8]> {
    req.lines
        .iter()
        .find(|l| line_name(l).eq_ignore_ascii_case(name.as_bytes()))
        .map(|l| line_value(l))
}

fn has_header(req: &Request<'_>, name: &str) -> bool {
    header(req, name).is_some()
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_get_becomes_a_post_with_its_query_as_a_form() {
        let get = b"GET /search?q=a+b&n=1 HTTP/1.1\r\nHost: x\r\nAccept: */*\r\n\r\n";
        assert_eq!(target_method(get), Some("POST"));
        let post = change_method(get).unwrap();
        assert_eq!(
            post,
            b"POST /search HTTP/1.1\r\nHost: x\r\nAccept: */*\r\n\
              Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\nq=a+b&n=1"
        );
        // And back: the same GET.
        assert_eq!(target_method(&post), Some("GET"));
        assert_eq!(change_method(&post).unwrap(), get.to_vec());
    }

    #[test]
    fn a_get_without_a_query_gets_an_empty_form() {
        let post = change_method(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert_eq!(
            post,
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n\r\n"
        );
    }

    #[test]
    fn a_post_joins_its_form_to_the_existing_query() {
        let post = b"POST /a?x=1 HTTP/1.1\r\nHost: x\r\ncontent-type: application/x-www-form-urlencoded; charset=utf-8\r\nContent-Length: 3\r\n\r\ny=2";
        assert_eq!(
            change_method(post).unwrap(),
            b"GET /a?x=1&y=2 HTTP/1.1\r\nHost: x\r\n\r\n"
        );
    }

    #[test]
    fn other_methods_and_bodies() {
        // PUT without a body: GET.
        assert_eq!(
            change_method(b"PUT /r HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n").unwrap(),
            b"GET /r HTTP/1.1\r\nHost: x\r\n\r\n"
        );
        // A JSON body cannot go into a query string.
        let json = b"POST /r HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"a\":1}";
        assert!(
            change_method(json)
                .unwrap_err()
                .contains("not a URL-encoded form")
        );
        let chunked = b"POST /r HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(change_method(chunked).unwrap_err().contains("chunked"));
        assert!(change_method(b"GET /?a=1 HTTP/1.1\r\n\r\nbody").is_err());
        assert!(change_method(b"HTTP/1.1 200 OK\r\n\r\n").is_err());
        assert!(change_method(b"CONNECT x:443 HTTP/1.1\r\n\r\n").is_err());
        assert!(change_method(b"").is_err());
        assert_eq!(target_method(b"HTTP/1.1 200 OK\r\n\r\n"), None);
    }

    #[test]
    fn bare_line_feeds_and_an_open_head_are_kept() {
        assert_eq!(
            change_method(b"GET /p?a=1 HTTP/1.1\nHost: x\n\n").unwrap(),
            b"POST /p HTTP/1.1\nHost: x\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 3\n\na=1"
        );
        assert_eq!(
            change_method(b"GET /p?a=1 HTTP/1.1\r\nHost: x").unwrap(),
            b"POST /p HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\na=1"
        );
    }

    #[test]
    fn http2_heads_change_their_pseudo_headers() {
        let get = b":method: GET\r\n:scheme: https\r\n:authority: x\r\n:path: /s?q=1\r\naccept: */*\r\n\r\n";
        let post = change_method(get).unwrap();
        assert_eq!(
            post,
            b":method: POST\r\n:scheme: https\r\n:authority: x\r\n:path: /s\r\naccept: */*\r\ncontent-type: application/x-www-form-urlencoded\r\ncontent-length: 3\r\n\r\nq=1"
        );
        assert_eq!(change_method(&post).unwrap(), get.to_vec());
    }
}
