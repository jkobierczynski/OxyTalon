//! HAR 1.2 captures (browser developer tools, other proxies): each entry
//! becomes the request it recorded, with its response when there is one.

use base64::Engine as _;
use oxytalon_model::Error;
use serde_json::Value;

use crate::url::{Url, host_header};
use crate::{
    Kind, Operation, Options, Parsed, Recorded, Skipped, one_line, request_head, rfc3339_ms,
};

/// Request headers rebuilt rather than copied: the framing is recomputed
/// for the body as stored.
const REQUEST_DROP: &[&str] = &["host", "content-length", "transfer-encoding"];
/// Response headers that no longer apply to the decoded body as stored.
const RESPONSE_DROP: &[&str] = &["content-length", "transfer-encoding", "content-encoding"];

pub(crate) fn parse(root: &Value, opts: &Options) -> Result<Parsed, Error> {
    let log = &root["log"];
    let entries = log
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::invalid("the HAR \"log.entries\" is not a list"))?;
    let title = log.get("creator").map(|c| {
        let name = c.get("name").and_then(Value::as_str).unwrap_or("HAR");
        match c.get("version").and_then(Value::as_str) {
            Some(v) => format!("{name} {v}"),
            None => name.to_string(),
        }
    });
    let mut operations = Vec::new();
    let mut skipped = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let req = &e["request"];
        let method = req
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let url = req.get("url").and_then(Value::as_str).unwrap_or("");
        let label = format!("{method} {}", truncate(url, 200));
        if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
            skipped.push(Skipped {
                label: format!("entry {}", i + 1),
                reason: "no request method".into(),
            });
            continue;
        }
        match entry(e, method, url, opts) {
            Ok(mut op) => {
                op.label = label;
                operations.push(op);
            }
            Err(reason) => skipped.push(Skipped { label, reason }),
        }
    }
    Ok(Parsed {
        model: None,
        kind: Kind::Har,
        title,
        operations,
        skipped,
    })
}

fn entry(e: &Value, method: &str, url: &str, opts: &Options) -> Result<Operation, String> {
    let req = &e["request"];
    let mut u = Url::parse(url).map_err(|e| e.message)?;
    if let Some(b) = &opts.base_url {
        u.scheme = b.scheme;
        u.host = b.host.clone();
        u.port = b.port;
    }
    let mut headers = Vec::new();
    let mut has_cookie = false;
    for (name, value) in pairs(req.get("headers")) {
        let lower = name.to_ascii_lowercase();
        if name.starts_with(':') || REQUEST_DROP.contains(&lower.as_str()) {
            continue;
        }
        has_cookie |= lower == "cookie";
        headers.push((name, value));
    }
    if !has_cookie {
        let cookies: Vec<String> = pairs(req.get("cookies"))
            .into_iter()
            .map(|(n, v)| format!("{n}={v}"))
            .collect();
        if !cookies.is_empty() {
            headers.push(("Cookie".into(), cookies.join("; ")));
        }
    }
    let body = request_body(req.get("postData"), &mut headers);
    let host = host_header(u.scheme, &u.host, u.port);
    let head = request_head(method, &u.target, &host, &headers, body.len());
    Ok(Operation {
        key: None,
        label: String::new(),
        method: method.to_ascii_uppercase(),
        scheme: u.scheme,
        host: u.host,
        port: u.port,
        target: u.target,
        head,
        body,
        http2: false,
        response: response(e),
    })
}

/// The request body from `postData`: its text, or its params as a form.
fn request_body(post: Option<&Value>, headers: &mut Vec<(String, String)>) -> Vec<u8> {
    let Some(post) = post else {
        return Vec::new();
    };
    let mime = post.get("mimeType").and_then(Value::as_str).unwrap_or("");
    let body = match post.get("text").and_then(Value::as_str) {
        Some(t) => t.as_bytes().to_vec(),
        None => pairs(post.get("params"))
            .into_iter()
            .map(|(n, v)| format!("{}={}", crate::pct(&n, b""), crate::pct(&v, b"")))
            .collect::<Vec<_>>()
            .join("&")
            .into_bytes(),
    };
    if !body.is_empty()
        && !mime.is_empty()
        && !headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("content-type"))
    {
        headers.push(("Content-Type".into(), mime.to_string()));
    }
    body
}

/// The recorded response, when the entry has one (status 0 means it failed
/// or was blocked).
fn response(e: &Value) -> Option<Recorded> {
    let resp = e.get("response")?;
    let status = resp
        .get("status")
        .and_then(Value::as_u64)
        .filter(|s| (100..=999).contains(s))? as u16;
    let content = resp.get("content");
    let text = content
        .and_then(|c| c.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let body = match content
        .and_then(|c| c.get("encoding"))
        .and_then(Value::as_str)
    {
        Some(enc) if enc.eq_ignore_ascii_case("base64") => {
            base64::engine::general_purpose::STANDARD
                .decode(text.as_bytes())
                .unwrap_or_else(|_| text.as_bytes().to_vec())
        }
        _ => text.as_bytes().to_vec(),
    };
    let reason = resp.get("statusText").and_then(Value::as_str).unwrap_or("");
    let mut head = format!("HTTP/1.1 {status} {}\r\n", one_line(reason)).into_bytes();
    let mut has_type = false;
    for (name, value) in pairs(resp.get("headers")) {
        let lower = name.to_ascii_lowercase();
        if name.starts_with(':') || RESPONSE_DROP.contains(&lower.as_str()) {
            continue;
        }
        has_type |= lower == "content-type";
        head.extend_from_slice(format!("{name}: {}\r\n", one_line(&value)).as_bytes());
    }
    if !has_type
        && let Some(mime) = content
            .and_then(|c| c.get("mimeType"))
            .and_then(Value::as_str)
            .filter(|m| !m.is_empty() && !body.is_empty())
    {
        head.extend_from_slice(format!("Content-Type: {}\r\n", one_line(mime)).as_bytes());
    }
    head.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    Some(Recorded {
        status,
        head,
        body,
        started_ms: e
            .get("startedDateTime")
            .and_then(Value::as_str)
            .and_then(rfc3339_ms),
        duration_ms: e
            .get("time")
            .and_then(Value::as_f64)
            .filter(|t| *t >= 0.0)
            .map(|t| t.round() as i64),
    })
}

/// `[{name, value}]` as pairs; header names cannot hold `:` or line breaks.
fn pairs(v: Option<&Value>) -> Vec<(String, String)> {
    v.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|p| {
            let n = p.get("name")?.as_str()?.trim();
            let ok = n
                .strip_prefix(':')
                .map_or(crate::is_token(n), crate::is_token);
            let v = p.get("value").and_then(Value::as_str).unwrap_or("");
            ok.then(|| (n.to_string(), v.to_string()))
        })
        .collect()
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}
