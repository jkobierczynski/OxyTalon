//! Canary helpers for rules that put a made-up host or marker into a request
//! and look for it reflected where the application builds a URL. Adapted from
//! brainproxy's `scan/active/canary.rs` (Apache-2.0).

use crate::probe::Response;
use crate::raw::{find, split_head_body};
use crate::util::rand_u64;

/// A fresh random host name under `.invalid` (RFC 6761: never resolves), so a
/// reflected value can only have come from the request and nothing connects to it.
pub fn canary() -> String {
    format!("ot{:016x}.invalid", rand_u64())
}

/// A fresh random query parameter `name=value` to key an attack on a URL
/// nobody else requests (cache busting).
pub fn cache_buster() -> String {
    format!("ot{:08x}={:08x}", rand_u64() as u32, rand_u64() as u32)
}

/// `request` with a fresh [`cache_buster`] appended to its request target's
/// query. A target of `*`, or a head that cannot be read, is left as it is.
pub fn bust(request: &[u8]) -> Vec<u8> {
    let line_end = request
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(request.len());
    let Ok(line) = std::str::from_utf8(&request[..line_end]) else {
        return request.to_vec();
    };
    let mut parts = line.splitn(3, ' ');
    let (Some(method), Some(target), Some(rest)) = (parts.next(), parts.next(), parts.next())
    else {
        return request.to_vec();
    };
    if target == "*" || target.is_empty() {
        return request.to_vec();
    }
    let sep = if target.contains('?') { '&' } else { '?' };
    let mut out = format!("{method} {target}{sep}{} {rest}", cache_buster()).into_bytes();
    out.extend_from_slice(&request[line_end..]);
    out
}

/// Whether `host` appears as the host of a URL (`//host` followed by the URL's
/// end, a port, a path, a query or a fragment), rather than just echoed text.
pub fn used_as_url_host(text: &str, host: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let needle = format!("//{}", host.to_ascii_lowercase());
    let mut from = 0;
    while let Some(i) = lower[from..].find(&needle) {
        let end = from + i + needle.len();
        let next = lower.as_bytes().get(end).copied();
        if next.is_none_or(|b| {
            matches!(
                b,
                b':' | b'/' | b'?' | b'#' | b'"' | b'\'' | b'>' | b'<' | b';' | b',' | b')'
            ) || b.is_ascii_whitespace()
        }) {
            return true;
        }
        from = end;
    }
    false
}

/// Headers whose value is a URL the client follows or loads.
const URL_HEADERS: &[&str] = &["location", "content-location", "refresh", "link"];

/// The first `name` header value naming `host` as a URL's host (Location and
/// the like), for evidence.
pub fn location_to(raw_response_headers: &[(String, String)], host: &str) -> Option<String> {
    raw_response_headers
        .iter()
        .find(|(k, v)| {
            URL_HEADERS.iter().any(|h| k.eq_ignore_ascii_case(h)) && used_as_url_host(v, host)
        })
        .map(|(k, v)| format!("{k}: {v}"))
}

/// The first URL in `text` whose host is `host`, with its scheme, for evidence:
/// `//host` followed by the URL's end, a port, a path, a query or a fragment.
pub fn url_around(text: &str, host: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let needle = format!("//{}", host.to_ascii_lowercase());
    let mut from = 0;
    while let Some(i) = lower.get(from..)?.find(&needle) {
        let start = from + i;
        let end = start + needle.len();
        let next = lower.as_bytes().get(end).copied();
        if next.is_none_or(|b| {
            matches!(
                b,
                b':' | b'/' | b'?' | b'#' | b'"' | b'\'' | b'>' | b'<' | b';' | b',' | b')'
            ) || b.is_ascii_whitespace()
        }) {
            // From the scheme (letters before `//`, and its `:`) to the URL's end.
            let begin = lower[..start]
                .strip_suffix(':')
                .map(|s| {
                    s.len()
                        - s.bytes()
                            .rev()
                            .take_while(|b| b.is_ascii_alphanumeric())
                            .count()
                })
                .unwrap_or(start);
            let stop = lower[end..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
                .map_or(lower.len(), |j| end + j);
            return text.get(begin..stop).map(str::to_string);
        }
        from = end;
    }
    None
}

/// Where `resp` uses `host` as the host of a URL it gives the browser: a URL
/// response header (`Location` and the like), or an absolute (or
/// scheme-relative) URL in the body, also with its slashes JSON-escaped
/// (`https:\/\/`). Returns the value that holds it, as evidence. The host has to
/// stand as a URL's host, so a page that only echoes the header's text does not
/// match. A lighter form of brainproxy's HTML-context version (no HTML parse).
pub fn reflected_in_link_context(resp: &Response, host: &str) -> Option<String> {
    if let Some(e) = location_to(&resp.headers, host) {
        return Some(e);
    }
    let body = resp.body_str();
    if !body
        .to_ascii_lowercase()
        .contains(&host.to_ascii_lowercase())
    {
        return None;
    }
    url_around(&body.replace("\\/", "/"), host)
}

/// Whether a raw request targets an absolute-form URL (helps a host-header rule
/// decide where to inject). Unused by the first rules but part of the toolkit.
pub fn is_absolute_form(raw: &[u8]) -> bool {
    let head = split_head_body(raw).0;
    let line_end = find(head, b"\r\n").unwrap_or(head.len());
    let line = String::from_utf8_lossy(&head[..line_end]);
    line.split(' ').nth(1).is_some_and(|t| t.contains("://"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_is_fresh_and_invalid() {
        let (a, b) = (canary(), canary());
        assert!(a.starts_with("ot") && a.ends_with(".invalid"));
        assert_ne!(a, b);
    }

    #[test]
    fn buster_appends_to_query() {
        let out = String::from_utf8(bust(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n")).unwrap();
        assert!(
            out.starts_with("GET /a?ot") && out.ends_with(" HTTP/1.1\r\nHost: x\r\n\r\n"),
            "{out}"
        );
        let out = String::from_utf8(bust(b"GET /a?q=1 HTTP/1.1\r\nHost: x\r\n\r\n")).unwrap();
        assert!(out.starts_with("GET /a?q=1&ot"), "{out}");
        assert_eq!(
            bust(b"OPTIONS * HTTP/1.1\r\n\r\n"),
            b"OPTIONS * HTTP/1.1\r\n\r\n"
        );
    }

    #[test]
    fn host_must_stand_as_a_url_host() {
        let h = "ot0123456789abcdef.invalid";
        assert!(used_as_url_host(&format!("<a href=\"https://{h}/x\">"), h));
        assert!(!used_as_url_host(&format!("<a href=\"/search?q={h}\">"), h));
        assert!(!used_as_url_host(&format!("see http://{h}.evil/"), h));
    }
}
