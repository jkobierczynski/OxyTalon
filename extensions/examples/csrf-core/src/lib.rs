//! CSRF proof-of-concept logic for OxyTalon, pure and `no_std`.
//!
//! Given a request a tester captured, it builds the HTML a third-party page
//! would use to make a logged-in victim's browser replay that request. This
//! is the standard proof a cross-site request forgery finding needs: Burp and
//! Caido both ship one. It only *builds markup* — it sends nothing, and the
//! page it writes carries no exploit of its own, only the tester's request.
//!
//! Two techniques, picked by [`Style`]:
//!
//! * **Form** — an auto-posting HTML `<form>`. This is what actually proves
//!   CSRF: a top-level form submission is a cross-site request the browser
//!   attaches the victim's cookies to. It works for `GET`, and for `POST`
//!   with `application/x-www-form-urlencoded`, `multipart/form-data` or
//!   `text/plain` bodies — the three enctypes a form can produce.
//! * **Fetch** — a `fetch()` with `credentials: "include"`, for requests a
//!   form cannot reproduce (JSON bodies, `PUT`/`PATCH`/`DELETE`, custom
//!   headers). This is shown with the caveat that the browser's same-origin
//!   and CORS rules usually block it unless the target opts in, which the
//!   generator spells out in a warning.
//!
//! Everything here is unit-tested on the host; the WebAssembly glue is in the
//! `csrf-poc` crate beside it.

#![cfg_attr(not(test), no_std)]

extern crate alloc;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// A request taken apart far enough to rebuild it as a PoC.
type Headers = Vec<(String, String)>;

pub struct Request {
    pub method: String,
    /// The request target as sent (path and query).
    pub target: String,
    pub host: String,
    pub headers: Headers,
    pub body: String,
}

impl Request {
    /// The value of the first header with this name (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn content_type(&self) -> Option<&str> {
        self.header("content-type")
    }

    /// The content type without its parameters, lower-cased.
    fn base_content_type(&self) -> Option<String> {
        self.content_type().map(|ct| {
            ct.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
    }
}

/// Parse an HTTP/1.x request (or a rendered HTTP/2 head followed by a body).
/// Lenient: it never rejects odd header shapes, it just reads what it can.
pub fn parse_request(raw: &str) -> Result<Request, String> {
    let raw = raw.trim_start_matches(['\u{feff}', '\n', '\r']);
    // Head and body split on the first blank line.
    let (head, body) = match raw.find("\r\n\r\n") {
        Some(i) => (&raw[..i], &raw[i + 4..]),
        None => match raw.find("\n\n") {
            Some(i) => (&raw[..i], &raw[i + 2..]),
            None => (raw, ""),
        },
    };

    let mut lines = head.split(['\r', '\n']).filter(|l| !l.is_empty());
    let start = lines.next().ok_or("empty request")?;

    // The request line is "METHOD target HTTP/x". An HTTP/2 rendered head
    // instead starts with ":method: GET" pseudo-header lines.
    let (method, target, mut headers_from_pseudo) = if start.starts_with(':') {
        parse_h2_head(head)?
    } else {
        let mut parts = start.split_whitespace();
        let method = parts.next().ok_or("no method in request line")?.to_string();
        let target = parts.next().unwrap_or("/").to_string();
        (method, target, Vec::new())
    };

    let mut headers = Vec::new();
    headers.append(&mut headers_from_pseudo);
    if !start.starts_with(':') {
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
    }

    let host = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case(":authority"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();

    if method.is_empty() {
        return Err("could not read the request method".to_string());
    }

    Ok(Request {
        method: method.to_ascii_uppercase(),
        target,
        host,
        headers,
        body: body.to_string(),
    })
}

/// Read a rendered HTTP/2 head (":method: GET" / ":path: /x" / "name: value").
fn parse_h2_head(head: &str) -> Result<(String, String, Headers), String> {
    let mut method = String::new();
    let mut path = String::new();
    let mut headers = Vec::new();
    for line in head.split(['\r', '\n']).filter(|l| !l.is_empty()) {
        if let Some((k, v)) = line.split_once(':') {
            // A pseudo-header line is ":method: GET"; split_once on the first
            // ':' leaves the key empty, so re-split the remainder.
            if k.is_empty() {
                if let Some((pk, pv)) = v.trim_start().split_once(':') {
                    match pk {
                        "method" => method = pv.trim().to_string(),
                        "path" => path = pv.trim().to_string(),
                        "authority" => {
                            headers.push((":authority".to_string(), pv.trim().to_string()))
                        }
                        _ => {}
                    }
                }
            } else {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
    }
    if method.is_empty() {
        return Err("no :method in the HTTP/2 head".to_string());
    }
    Ok((method, path, headers))
}

/// Which PoC to build.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Style {
    /// Pick a form when the request allows one, otherwise fetch.
    Auto,
    /// Force an HTML form PoC.
    Form,
    /// Force a `fetch()` PoC.
    Fetch,
}

impl Style {
    pub fn parse(s: &str) -> Style {
        match s {
            "form" => Style::Form,
            "fetch" => Style::Fetch,
            _ => Style::Auto,
        }
    }
}

pub struct Options {
    pub style: Style,
    /// Submit the form (or run the fetch) as soon as the page loads.
    pub auto_submit: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            style: Style::Auto,
            auto_submit: true,
        }
    }
}

/// The built page and what the tester should know about it.
pub struct Poc {
    pub html: String,
    /// "form" or "fetch".
    pub technique: String,
    /// Things that may stop the PoC working (SameSite, tokens, CORS, ...).
    pub warnings: Vec<String>,
}

/// A name/value pair of a parameter.
struct Param {
    name: String,
    value: String,
}

/// Build the PoC for a request. `url` is the absolute URL the request went to
/// (from the flow, or rebuilt from the host and target when a request is
/// pasted on its own).
pub fn build_poc(req: &Request, url: &str, opts: &Options) -> Result<Poc, String> {
    if url.is_empty() {
        return Err("no target URL; paste the full request or give a URL".to_string());
    }
    let mut warnings = warnings_for(req);

    let base_ct = req.base_content_type();
    let form_ok = form_possible(req, base_ct.as_deref());
    let technique = match opts.style {
        Style::Form => {
            if !form_ok {
                warnings.push(
                    "A form cannot reproduce this request (its method or body type is not one \
                     a form produces); showing a fetch PoC instead."
                        .to_string(),
                );
                Technique::Fetch
            } else {
                Technique::Form
            }
        }
        Style::Fetch => Technique::Fetch,
        Style::Auto => {
            if form_ok {
                Technique::Form
            } else {
                Technique::Fetch
            }
        }
    };

    let html = match technique {
        Technique::Form => build_form(req, url, base_ct.as_deref(), opts, &mut warnings),
        Technique::Fetch => build_fetch(req, url, opts, &mut warnings),
    };

    Ok(Poc {
        html,
        technique: technique.name().to_string(),
        warnings,
    })
}

enum Technique {
    Form,
    Fetch,
}

impl Technique {
    fn name(&self) -> &'static str {
        match self {
            Technique::Form => "form",
            Technique::Fetch => "fetch",
        }
    }
}

/// Can an HTML form reproduce this request? Forms do GET and POST only, and a
/// POST body must be one of the three enctypes a form can produce.
fn form_possible(req: &Request, base_ct: Option<&str>) -> bool {
    match req.method.as_str() {
        "GET" => true,
        "POST" => matches!(
            base_ct,
            None | Some("application/x-www-form-urlencoded")
                | Some("multipart/form-data")
                | Some("text/plain")
        ),
        _ => false,
    }
}

// ---- form PoC --------------------------------------------------------------

fn build_form(
    req: &Request,
    url: &str,
    base_ct: Option<&str>,
    opts: &Options,
    warnings: &mut Vec<String>,
) -> String {
    let (action, params) = if req.method == "GET" {
        // GET: the browser builds the query from the inputs, so the action is
        // the URL without its query and the params come from the query string.
        let (base, query) = split_query(url);
        (base.to_string(), parse_urlencoded(query))
    } else {
        // POST: params come from the body (urlencoded or text/plain); a
        // multipart body is split into its named parts.
        let params = match base_ct {
            Some("multipart/form-data") => {
                parse_multipart(req.content_type().unwrap_or(""), &req.body, warnings)
            }
            Some("text/plain") => parse_text_plain(&req.body),
            _ => parse_urlencoded(&req.body),
        };
        (url.to_string(), params)
    };

    let enctype = match (req.method.as_str(), base_ct) {
        ("POST", Some("multipart/form-data")) => Some("multipart/form-data"),
        ("POST", Some("text/plain")) => Some("text/plain"),
        _ => None,
    };

    let mut form = String::new();
    form.push_str(&format!(
        "    <form action=\"{}\" method=\"{}\"",
        attr(&action),
        attr(&req.method)
    ));
    if let Some(enc) = enctype {
        form.push_str(&format!(" enctype=\"{enc}\""));
    }
    form.push_str(">\n");
    for p in &params {
        form.push_str(&format!(
            "      <input type=\"hidden\" name=\"{}\" value=\"{}\">\n",
            attr(&p.name),
            attr(&p.value)
        ));
    }
    form.push_str("      <input type=\"submit\" value=\"Submit\">\n");
    form.push_str("    </form>\n");

    let script = if opts.auto_submit {
        "    <script>document.forms[0].submit();</script>\n"
    } else {
        ""
    };

    page(&format!("{form}{script}"))
}

// ---- fetch PoC -------------------------------------------------------------

fn build_fetch(req: &Request, url: &str, opts: &Options, warnings: &mut Vec<String>) -> String {
    warnings.push(
        "This fetch PoC sends the victim's cookies (credentials: \"include\"), but the browser's \
         same-origin policy blocks a cross-site read, and a non-simple request (a JSON body or a \
         custom header) triggers a CORS preflight the target must allow. It proves CSRF only when \
         the target opts in to cross-origin requests."
            .to_string(),
    );

    // Headers a cross-site fetch may set. The browser forbids others
    // (Host, Cookie, Content-Length, ...); we keep Content-Type and any
    // non-forbidden custom header so the PoC matches the request, and note
    // that custom headers force a preflight.
    let mut headers: Vec<(&str, &str)> = Vec::new();
    for (k, v) in &req.headers {
        if is_settable_fetch_header(k) {
            headers.push((k.as_str(), v.as_str()));
        }
    }
    let has_custom = headers
        .iter()
        .any(|(k, _)| !k.eq_ignore_ascii_case("content-type") && !is_cors_safelisted(k));
    if has_custom {
        warnings.push(
            "The request carries custom headers a cross-site fetch cannot set without the target \
             allowing them in its CORS policy."
                .to_string(),
        );
    }

    let mut init = String::new();
    init.push_str(&format!("    method: {},\n", js_string(&req.method)));
    init.push_str("    credentials: \"include\",\n");
    init.push_str("    mode: \"cors\",\n");
    if !headers.is_empty() {
        init.push_str("    headers: {\n");
        for (k, v) in &headers {
            init.push_str(&format!("      {}: {},\n", js_string(k), js_string(v)));
        }
        init.push_str("    },\n");
    }
    if !req.body.is_empty() && req.method != "GET" && req.method != "HEAD" {
        init.push_str(&format!("    body: {},\n", js_string(&req.body)));
    }

    let run = if opts.auto_submit {
        "fetch"
    } else {
        "// click to send\n    window.send = () => fetch"
    };
    let script = format!(
        "    <script>\n    {run}({}, {{\n{init}    }});\n    </script>\n",
        js_string(url)
    );
    let button = if opts.auto_submit {
        String::new()
    } else {
        "    <button onclick=\"send()\">Send request</button>\n".to_string()
    };
    page(&format!("{button}{script}"))
}

/// Headers a page's `fetch` is allowed to set (the browser silently drops the
/// forbidden ones, so a PoC that lists them would mislead).
fn is_settable_fetch_header(name: &str) -> bool {
    const FORBIDDEN: &[&str] = &[
        "host",
        "cookie",
        "content-length",
        "connection",
        "origin",
        "referer",
        "user-agent",
        "accept-encoding",
        "accept-charset",
        "date",
        "dnt",
        "expect",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "via",
    ];
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("proxy-") || lower.starts_with("sec-") || lower.starts_with(':') {
        return false;
    }
    !FORBIDDEN.contains(&lower.as_str())
}

/// CORS-safelisted request headers (a fetch with only these avoids a preflight).
fn is_cors_safelisted(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "accept" | "accept-language" | "content-language" | "content-type"
    )
}

// ---- warnings --------------------------------------------------------------

fn warnings_for(req: &Request) -> Vec<String> {
    let mut w = Vec::new();

    // Anti-CSRF token in a parameter or header.
    if let Some(name) = token_in_request(req) {
        w.push(format!(
            "The request carries what looks like an anti-CSRF token ({name}). A static PoC uses a \
             stale value and will be rejected if the token is enforced — which is exactly what a \
             CSRF test checks. Remove it to see whether the server actually requires it."
        ));
    }

    // SameSite reminder: the request shows a Cookie header, but not the
    // cookie's attributes, so we can only remind.
    if req.header("cookie").is_some() {
        w.push(
            "The session cookie must be sent cross-site for this to work. A SameSite=Lax cookie is \
             still sent on a top-level form GET/POST but not on a fetch or a subresource; a \
             SameSite=Strict or SameSite=None-without-Secure cookie needs checking. Confirm the \
             cookie's SameSite attribute."
                .to_string(),
        );
    }

    // Methods a form cannot send.
    if !matches!(req.method.as_str(), "GET" | "POST") {
        w.push(format!(
            "A form cannot send a {} request; the fetch PoC can, but only where the target's CORS \
             policy allows a cross-site request.",
            req.method
        ));
    }

    w
}

/// A parameter or header name that looks like an anti-CSRF token.
fn token_in_request(req: &Request) -> Option<String> {
    const NEEDLES: &[&str] = &[
        "csrf",
        "xsrf",
        "_token",
        "authenticity",
        "nonce",
        "requestverificationtoken",
        "anticsrf",
        "csrfmiddlewaretoken",
    ];
    let looks_like = |name: &str| {
        let lower = name.to_ascii_lowercase();
        NEEDLES.iter().any(|n| lower.contains(n))
    };

    for (k, _) in &req.headers {
        if looks_like(k) {
            return Some(k.clone());
        }
    }
    // Query and urlencoded/text body parameter names.
    let (_, query) = split_query(&req.target);
    for p in parse_urlencoded(query) {
        if looks_like(&p.name) {
            return Some(p.name);
        }
    }
    if matches!(
        req.base_content_type().as_deref(),
        None | Some("application/x-www-form-urlencoded") | Some("text/plain")
    ) {
        for p in parse_urlencoded(&req.body) {
            if looks_like(&p.name) {
                return Some(p.name);
            }
        }
    }
    None
}

// ---- parameter parsing -----------------------------------------------------

fn split_query(s: &str) -> (&str, &str) {
    match s.split_once('?') {
        Some((base, q)) => {
            // Drop a fragment from the query.
            let q = q.split('#').next().unwrap_or(q);
            (base, q)
        }
        None => (s.split('#').next().unwrap_or(s), ""),
    }
}

fn parse_urlencoded(s: &str) -> Vec<Param> {
    let mut out = Vec::new();
    for pair in s.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.push(Param {
            name: url_decode(k),
            value: url_decode(v),
        });
    }
    out
}

/// text/plain bodies are `name=value` lines (what a form with
/// enctype="text/plain" produces), without percent-encoding.
fn parse_text_plain(body: &str) -> Vec<Param> {
    body.split(['\r', '\n'])
        .filter(|l| !l.is_empty())
        .map(|line| {
            let (k, v) = line.split_once('=').unwrap_or((line, ""));
            Param {
                name: k.to_string(),
                value: v.to_string(),
            }
        })
        .collect()
}

/// Split a multipart body into its named parts. File parts are kept as a field
/// with their filename as a hint; a form cannot auto-fill a file input, so we
/// warn when one is found.
fn parse_multipart(content_type: &str, body: &str, warnings: &mut Vec<String>) -> Vec<Param> {
    let boundary = content_type
        .split(';')
        .filter_map(|p| p.trim().strip_prefix("boundary="))
        .next()
        .map(|b| b.trim_matches('"'))
        .unwrap_or("");
    if boundary.is_empty() {
        warnings
            .push("The multipart body has no boundary; its fields could not be read.".to_string());
        return Vec::new();
    }
    let sep = format!("--{boundary}");
    let mut out = Vec::new();
    let mut saw_file = false;
    for part in body.split(sep.as_str()) {
        let part = part.trim_start_matches(['\r', '\n']);
        if part.is_empty() || part.starts_with("--") {
            continue;
        }
        let (phead, pbody) = match part.find("\r\n\r\n") {
            Some(i) => (&part[..i], &part[i + 4..]),
            None => match part.find("\n\n") {
                Some(i) => (&part[..i], &part[i + 2..]),
                None => continue,
            },
        };
        let disp = phead
            .split(['\r', '\n'])
            .find(|l| l.to_ascii_lowercase().starts_with("content-disposition:"))
            .unwrap_or("");
        let name = quoted_attr(disp, "name").unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        if quoted_attr(disp, "filename").is_some() {
            saw_file = true;
            out.push(Param {
                name,
                value: String::new(),
            });
        } else {
            out.push(Param {
                name,
                value: pbody.trim_end_matches(['\r', '\n']).to_string(),
            });
        }
    }
    if saw_file {
        warnings.push(
            "The request uploads a file. A form PoC cannot pre-fill a file input, so the file field \
             is left empty for the victim to choose, or you can script it with fetch."
                .to_string(),
        );
    }
    out
}

fn quoted_attr(s: &str, name: &str) -> Option<String> {
    let needle = format!("{name}=\"");
    let start = s.find(&needle)? + needle.len();
    let rest = &s[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

// ---- encoding helpers ------------------------------------------------------

/// Percent-decode, treating '+' as a space (form encoding).
pub fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => match (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push((h << 4) | l);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Escape a string for an HTML attribute value (and element text).
fn attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// A JSON/JS string literal (double-quoted), for safe embedding in a script.
fn js_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"), // so "</script>" cannot close the tag
            '>' => out.push_str("\\u003e"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn page(body: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html>\n  <head><title>CSRF PoC</title></head>\n  <body>\n{body}  </body>\n</html>\n"
    )
}

#[cfg(test)]
mod tests;
