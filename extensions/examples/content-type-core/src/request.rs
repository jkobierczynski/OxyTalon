//! A request's head and body, and the head changed to fit another body. The
//! lines that stay keep their bytes.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[derive(Debug)]
pub struct Request {
    /// The start line and the headers, a folded header as one line.
    lines: Vec<String>,
    /// An HTTP/2 head as OxyTalon shows it (`:method: POST`).
    h2: bool,
    pub body: String,
}

/// Whether `text` starts like a request rather than a body.
pub fn is_request(text: &str) -> bool {
    let first = text
        .trim_start_matches(['\u{feff}', '\r', '\n'])
        .lines()
        .next()
        .unwrap_or("");
    first.starts_with(":method:")
        || first
            .rsplit_once(' ')
            .is_some_and(|(start, v)| v.trim_end().starts_with("HTTP/") && start.contains(' '))
}

impl Request {
    pub fn parse(text: &str, captured: bool) -> Result<Request, String> {
        let (head, body) = split_head(text.trim_start_matches(['\u{feff}', '\r', '\n']));
        let mut lines = unfold(head);
        let h2 = head.starts_with(':');
        let mut body = body.to_string();
        if captured {
            lines.retain(|l| !is(l, "content-encoding"));
        } else {
            if lines
                .iter()
                .any(|l| is(l, "content-encoding") && !value_of(l).eq_ignore_ascii_case("identity"))
            {
                return Err("the body is compressed; decode it first".to_string());
            }
            if lines.iter().any(|l| is(l, "transfer-encoding")) {
                body = dechunk(&body).ok_or("the chunked body cannot be read")?;
            }
        }
        lines.retain(|l| !is(l, "transfer-encoding"));
        Ok(Request { lines, h2, body })
    }

    pub fn content_type(&self) -> &str {
        self.lines
            .iter()
            .find(|l| is(l, "content-type"))
            .map_or("", |l| value_of(l))
    }

    /// The request with another body, its type and its length.
    pub fn with_body(&self, content_type: &str, body: &str) -> String {
        let length = body.len().to_string();
        let mut out = String::with_capacity(body.len() + 1024);
        let mut line = |name: &str, value: &str| {
            out.push_str(name);
            if !value.is_empty() {
                out.push_str(": ");
                out.push_str(value);
            }
            out.push_str("\r\n");
        };
        let (mut typed, mut sized) = (false, false);
        for l in &self.lines {
            if is(l, "content-type") {
                if !typed {
                    line(name_of(l), content_type);
                }
                typed = true;
            } else if is(l, "content-length") {
                if !sized {
                    line(name_of(l), &length);
                }
                sized = true;
            } else {
                line(l, "");
            }
        }
        if !typed {
            let name = if self.h2 {
                "content-type"
            } else {
                "Content-Type"
            };
            line(name, content_type);
        }
        // HTTP/2 frames say where the body ends.
        if !sized && !self.h2 {
            line("Content-Length", &length);
        }
        out.push_str("\r\n");
        out.push_str(body);
        out
    }
}

fn name_of(line: &str) -> &str {
    line.split(':').next().unwrap_or(line).trim_end()
}

fn value_of(line: &str) -> &str {
    line.split_once(':').map_or("", |(_, v)| v.trim())
}

fn is(line: &str, name: &str) -> bool {
    name_of(line).eq_ignore_ascii_case(name)
}

/// Head and body, parted by the first blank line. A head may be empty.
pub fn split_head(raw: &str) -> (&str, &str) {
    for blank in ["\r\n", "\n"] {
        if let Some(body) = raw.strip_prefix(blank) {
            return ("", body);
        }
    }
    let crlf = raw.find("\r\n\r\n").map(|i| (i, 4));
    let lf = raw.find("\n\n").map(|i| (i, 2));
    match crlf.into_iter().chain(lf).min() {
        Some((i, n)) => (&raw[..i], &raw[i + n..]),
        None => (raw, ""),
    }
}

fn unfold(head: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in head.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        match out.last_mut() {
            _ if line.is_empty() => {}
            Some(last) if line.starts_with([' ', '\t']) => {
                last.push_str("\r\n");
                last.push_str(line);
            }
            _ => out.push(line.to_string()),
        }
    }
    out
}

fn dechunk(body: &str) -> Option<String> {
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    loop {
        let (size, after) = rest.split_once('\n')?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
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
