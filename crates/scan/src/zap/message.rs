//! The parsed request/response pair that ported ZAP rules inspect.
//!
//! Adapted from brainproxy's `crates/core/src/scan/message.rs`
//! (https://github.com/r4nd0mth1ngs/brainproxy, Apache License 2.0), which
//! models ZAP's `HttpMessage` for its ported rules. Here it is built from an
//! OxyTalon [`Exchange`](crate::Exchange) and borrows its bodies.

use std::borrow::Cow;
use std::sync::OnceLock;

use crate::Exchange;

/// A captured exchange as the ported rules see it. Bodies are the decoded
/// ones (chunked framing and content codings undone), cut at
/// [`SCAN_BODY_MAX`](crate::SCAN_BODY_MAX).
#[derive(Debug, Clone, Default)]
pub struct Message<'a> {
    pub method: String,
    /// `scheme://host[:port]/path[?query]`.
    pub url: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: Option<String>,
    pub req_headers: Vec<(String, String)>,
    pub req_body: &'a [u8],
    pub status: u16,
    pub resp_headers: Vec<(String, String)>,
    pub resp_body: &'a [u8],
    text: OnceLock<Cow<'a, str>>,
}

impl<'a> Message<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        method: String,
        url: String,
        scheme: String,
        host: String,
        port: u16,
        path: String,
        query: Option<String>,
        req_headers: Vec<(String, String)>,
        req_body: &'a [u8],
        status: u16,
        resp_headers: Vec<(String, String)>,
        resp_body: &'a [u8],
    ) -> Self {
        Self {
            method,
            url,
            scheme,
            host,
            port,
            path,
            query,
            req_headers,
            req_body,
            status,
            resp_headers,
            resp_body,
            text: OnceLock::new(),
        }
    }

    /// The message of an exchange.
    pub fn from_exchange(ex: &Exchange<'a>) -> Self {
        let headers = |m: &crate::Message<'_>| {
            m.headers
                .iter()
                .map(|h| (h.name.clone(), h.value.clone()))
                .collect::<Vec<_>>()
        };
        // An absolute-form target (plain HTTP through a proxy) holds the URL.
        let path = if ex.path.starts_with('/') || ex.path == "*" {
            ex.path.to_string()
        } else {
            match ex.path.split_once("://") {
                Some((_, rest)) => rest
                    .find('/')
                    .map(|i| rest[i..].to_string())
                    .unwrap_or_else(|| "/".into()),
                None => format!("/{}", ex.path),
            }
        };
        let mut url = format!("{}{}", ex.origin(), path);
        if let Some(q) = ex.query {
            url.push('?');
            url.push_str(q);
        }
        Self::new(
            ex.method.to_string(),
            url,
            ex.scheme.as_str().to_string(),
            ex.host.to_string(),
            ex.port,
            path,
            ex.query.map(str::to_string),
            headers(&ex.request),
            ex.request.body,
            ex.status,
            headers(&ex.response),
            ex.response.body,
        )
    }

    /// Response body as text (lossy UTF-8).
    pub fn body(&self) -> &str {
        self.text
            .get_or_init(|| String::from_utf8_lossy(self.resp_body))
    }

    pub fn req_body_str(&self) -> String {
        String::from_utf8_lossy(self.req_body).into_owned()
    }

    pub fn resp_header(&self, name: &str) -> Option<&str> {
        header(&self.resp_headers, name)
    }

    pub fn resp_headers_named<'s>(&'s self, name: &'s str) -> impl Iterator<Item = &'s str> + 's {
        self.resp_headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn req_header(&self, name: &str) -> Option<&str> {
        header(&self.req_headers, name)
    }

    pub fn req_headers_named<'s>(&'s self, name: &'s str) -> impl Iterator<Item = &'s str> + 's {
        self.req_headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn content_type(&self) -> String {
        self.resp_header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase()
    }

    pub fn is_https(&self) -> bool {
        self.scheme.eq_ignore_ascii_case("https")
    }

    /// ZAP's isHtml: Content-Type mentions html.
    pub fn is_html(&self) -> bool {
        self.content_type().contains("html")
    }

    pub fn is_javascript(&self) -> bool {
        let ct = self.content_type();
        ct.contains("javascript") || ct.contains("ecmascript")
    }

    pub fn is_json(&self) -> bool {
        self.content_type().contains("json")
    }

    pub fn is_xml(&self) -> bool {
        self.content_type().contains("xml")
    }

    pub fn is_css(&self) -> bool {
        self.content_type().contains("css")
    }

    /// Text-like content (html, js, json, xml, css, text/*).
    pub fn is_text(&self) -> bool {
        let ct = self.content_type();
        ct.starts_with("text/")
            || ct.contains("javascript")
            || ct.contains("json")
            || ct.contains("xml")
            || ct.contains("html")
    }

    pub fn is_image(&self) -> bool {
        self.content_type().starts_with("image/")
    }

    pub fn is_redirect(&self) -> bool {
        (300..400).contains(&self.status)
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn is_client_error(&self) -> bool {
        (400..500).contains(&self.status)
    }

    pub fn is_server_error(&self) -> bool {
        (500..600).contains(&self.status)
    }

    /// URL-decoded query parameters, in order.
    pub fn query_params(&self) -> Vec<(String, String)> {
        self.query.as_deref().map(parse_form).unwrap_or_default()
    }

    /// URL-decoded form parameters from an application/x-www-form-urlencoded body.
    pub fn form_params(&self) -> Vec<(String, String)> {
        let ct = self
            .req_header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        if ct.contains("application/x-www-form-urlencoded") {
            parse_form(&self.req_body_str())
        } else {
            Vec::new()
        }
    }

    /// Query and form parameters together (ZAP's url + form params).
    pub fn params(&self) -> Vec<(String, String)> {
        let mut p = self.query_params();
        p.extend(self.form_params());
        p
    }

    /// Cookies sent with the request.
    pub fn request_cookies(&self) -> Vec<(String, String)> {
        self.req_headers_named("cookie")
            .flat_map(|v| v.split(';'))
            .filter_map(|c| {
                let (k, v) = c.split_once('=').unwrap_or((c, ""));
                let k = k.trim();
                (!k.is_empty()).then(|| (k.to_string(), v.trim().to_string()))
            })
            .collect()
    }

    /// Set-Cookie headers in the response.
    pub fn set_cookies(&self) -> Vec<SetCookie> {
        self.resp_headers_named("set-cookie")
            .map(SetCookie::parse)
            .collect()
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn parse_form(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (url_decode(k), url_decode(v))
        })
        .collect()
}

pub fn url_decode(s: &str) -> String {
    let plus: String = s.replace('+', " ");
    percent_decode(&plus)
}

/// A parsed Set-Cookie header.
#[derive(Debug, Clone)]
pub struct SetCookie {
    pub raw: String,
    pub name: String,
    pub value: String,
    /// Attribute names (lower-case) with their values.
    pub attrs: Vec<(String, String)>,
}

impl SetCookie {
    pub fn parse(raw: &str) -> Self {
        let mut parts = raw.split(';');
        let first = parts.next().unwrap_or("");
        let (name, value) = first.split_once('=').unwrap_or((first, ""));
        let attrs = parts
            .map(|a| {
                let (k, v) = a.split_once('=').unwrap_or((a, ""));
                (k.trim().to_ascii_lowercase(), v.trim().to_string())
            })
            .filter(|(k, _)| !k.is_empty())
            .collect();
        Self {
            raw: raw.to_string(),
            name: name.trim().to_string(),
            value: value.trim().to_string(),
            attrs,
        }
    }

    pub fn has(&self, attr: &str) -> bool {
        self.attrs.iter().any(|(k, _)| k == attr)
    }

    pub fn attr(&self, attr: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == attr)
            .map(|(_, v)| v.as_str())
    }

    /// Cookies being deleted (expired or empty) are usually ignored by rules.
    pub fn is_expired(&self) -> bool {
        if self.value.is_empty() {
            return true;
        }
        if let Some(age) = self.attr("max-age")
            && age.trim().parse::<i64>().map(|a| a <= 0).unwrap_or(false)
        {
            return true;
        }
        if let Some(exp) = self.attr("expires") {
            // Dates in the past: a cheap check for the common "Thu, 01 Jan 1970" form.
            if exp.contains("1970") {
                return true;
            }
        }
        false
    }
}

/// Percent-decoding (`%XX`), invalid escapes kept as they are, lossy UTF-8.
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%'
            && let (Some(h), Some(l)) = (
                b.get(i + 1).and_then(|c| hex(*c)),
                b.get(i + 2).and_then(|c| hex(*c)),
            )
        {
            out.push((h * 16 + l) as u8);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_params_and_cookies() {
        let m = Message::new(
            "POST".into(),
            "https://a.test/x?a=1&b=two+words".into(),
            "https".into(),
            "a.test".into(),
            443,
            "/x".into(),
            Some("a=1&b=two+words".into()),
            vec![
                (
                    "Content-Type".into(),
                    "application/x-www-form-urlencoded".into(),
                ),
                ("Cookie".into(), "s=1; t=2".into()),
            ],
            b"c=%3Cx%3E",
            200,
            vec![(
                "Set-Cookie".into(),
                "sid=abc; Path=/; HttpOnly; SameSite=Lax".into(),
            )],
            b"",
        );
        assert_eq!(
            m.params(),
            vec![
                ("a".into(), "1".into()),
                ("b".into(), "two words".into()),
                ("c".into(), "<x>".into())
            ]
        );
        assert_eq!(m.request_cookies().len(), 2);
        let c = &m.set_cookies()[0];
        assert_eq!(
            (c.name.as_str(), c.has("httponly"), c.attr("samesite")),
            ("sid", true, Some("Lax"))
        );
        assert_eq!(percent_decode("%41%zz%4"), "A%zz%4");
    }
}
