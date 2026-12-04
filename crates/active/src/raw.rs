//! Minimal raw-request helpers for the insertion points. These work on the
//! byte-exact HTTP/1.x request the scanner attacks: splitting head from body,
//! reading and setting headers, and fixing `Content-Length` after an edit.
//! HTTP/2 requests are sent in the capture "rendered head" format (`:method:`,
//! `:path:` lines); the engine parses that back before sending.

/// The index after the first `\r\n\r\n` (end of the head), or the whole length.
pub fn head_end(raw: &[u8]) -> usize {
    find(raw, b"\r\n\r\n").map(|i| i + 4).unwrap_or(raw.len())
}

/// Split a raw request into (head, body); the head keeps its trailing CRLFCRLF.
pub fn split_head_body(raw: &[u8]) -> (&[u8], &[u8]) {
    let at = head_end(raw);
    (&raw[..at], &raw[at..])
}

/// First occurrence of `needle` in `hay`.
pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Split the request line `METHOD target VERSION` from `head` (a UTF-8 head).
pub fn request_line(head: &str) -> (&str, &str, &str) {
    let line = head.split("\r\n").next().unwrap_or("");
    let mut it = line.splitn(3, ' ');
    (
        it.next().unwrap_or(""),
        it.next().unwrap_or(""),
        it.next().unwrap_or(""),
    )
}

/// The request method (upper-cased input is not required).
pub fn method(raw: &[u8]) -> String {
    let head = String::from_utf8_lossy(split_head_body(raw).0);
    request_line(&head).0.to_string()
}

/// The request target (path and query) as sent.
pub fn target(raw: &[u8]) -> String {
    let head = String::from_utf8_lossy(split_head_body(raw).0);
    request_line(&head).1.to_string()
}

/// The first value of header `name` (case-insensitive).
pub fn header(raw: &[u8], name: &str) -> Option<String> {
    let head = String::from_utf8_lossy(split_head_body(raw).0);
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

/// Every value of header `name` (case-insensitive), in order.
pub fn header_values(raw: &[u8], name: &str) -> Vec<String> {
    let head = String::from_utf8_lossy(split_head_body(raw).0).into_owned();
    head.split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim().to_string())
        .collect()
}

/// The request with header `name` set to `value` (replacing the first match,
/// appended before the blank line otherwise). The body is kept byte for byte.
pub fn set_header(raw: &[u8], name: &str, value: &str) -> Vec<u8> {
    let (head_bytes, body) = split_head_body(raw);
    let head = String::from_utf8_lossy(head_bytes);
    let mut lines: Vec<String> = head
        .trim_end_matches("\r\n")
        .split("\r\n")
        .map(str::to_string)
        .collect();
    let mut done = false;
    for (n, line) in lines.iter_mut().enumerate() {
        if n == 0 {
            continue;
        }
        if let Some((k, _)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            *line = format!("{}: {value}", k.trim());
            done = true;
            break;
        }
    }
    if !done {
        lines.push(format!("{name}: {value}"));
    }
    [lines.join("\r\n").as_bytes(), b"\r\n\r\n", body].concat()
}

/// Rewrite every `Content-Length` header's value to the body length. No header
/// is added when there is none (a GET stays a GET). Chunked bodies keep their
/// own framing, so a `Transfer-Encoding: chunked` request is left unchanged.
pub fn update_content_length(raw: &[u8]) -> Vec<u8> {
    let (head_bytes, body) = split_head_body(raw);
    let head = String::from_utf8_lossy(head_bytes);
    let chunked = head
        .split("\r\n")
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .any(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        });
    if chunked {
        return raw.to_vec();
    }
    let mut lines: Vec<String> = head
        .trim_end_matches("\r\n")
        .split("\r\n")
        .map(str::to_string)
        .collect();
    for (n, line) in lines.iter_mut().enumerate() {
        if n == 0 {
            continue;
        }
        if let Some((k, _)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            *line = format!("{}: {}", k.trim(), body.len());
        }
    }
    [lines.join("\r\n").as_bytes(), b"\r\n\r\n", body].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_body_and_line() {
        let raw = b"POST /a?b=1 HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nxyz";
        let (head, body) = split_head_body(raw);
        assert_eq!(body, b"xyz");
        assert!(head.ends_with(b"\r\n\r\n"));
        let h = String::from_utf8_lossy(head);
        assert_eq!(request_line(&h), ("POST", "/a?b=1", "HTTP/1.1"));
        assert_eq!(method(raw), "POST");
        assert_eq!(target(raw), "/a?b=1");
        assert_eq!(header(raw, "host").as_deref(), Some("h"));
    }

    #[test]
    fn set_and_length() {
        let raw = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
        let out = set_header(raw, "User-Agent", "scan");
        assert_eq!(
            String::from_utf8_lossy(&out),
            "GET / HTTP/1.1\r\nHost: h\r\nUser-Agent: scan\r\n\r\n"
        );
        let out = set_header(&out, "host", "x");
        // The original header name's case is kept.
        assert!(String::from_utf8_lossy(&out).contains("Host: x\r\n"));

        let raw = b"POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\nhello";
        let out = update_content_length(raw);
        assert!(String::from_utf8_lossy(&out).contains("Content-Length: 5\r\n"));
        // No header, none added.
        let raw = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
        assert_eq!(update_content_length(raw), raw);
    }
}
