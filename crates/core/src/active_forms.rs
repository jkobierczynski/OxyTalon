//! Deriving active-scan targets from the forms on a page.
//!
//! The active scanner only attacks requests it has been given. A page it has
//! recorded a response for may hold HTML forms the scanner never saw sent —
//! the classic case is a GET page carrying a POST form (a DNS-lookup box, a
//! search, a login), whose body parameters are the real attack surface. When
//! `ActiveSpec::scan_forms` is on, each base target that is a recorded flow
//! with an HTML response has its forms turned into extra targets here, built
//! as HTTP/1.1 requests to the form's action with the page's own cookies, so
//! the injection, SQLi and traversal rules probe the form-body parameters.
//!
//! Scope is unchanged: a form target is only built for the page's own origin
//! (same scheme, host and port), so it reaches the same resolved IP the page
//! did, and every attack request still goes through the scope-checked
//! connector. Forms whose action or field names match the do-not-click list
//! (logout, delete, ...) are skipped, as in the browser crawler.

use std::collections::HashSet;

use oxytalon_crawl::spa::DoNotClick;
use oxytalon_crawl::{Form, Url};
use oxytalon_model::Scheme;
use oxytalon_store::{FlowReader, FlowRecord, SessionTarget};

use crate::active::ActiveTarget;

/// Fields read from one page's forms (a cap on a hostile page).
const MAX_FIELDS: usize = 200;

/// A fixed boundary for the multipart bodies this module builds. The parts it
/// writes never contain it (field values come from the page and are escaped
/// into the disposition, not the boundary).
const BOUNDARY: &str = "oxytalonFormBoundary7MA4YWxkTrZu0gW";

/// What every page in a scan shares when deriving form targets.
pub(crate) struct FormScan<'a> {
    pub reader: &'a FlowReader,
    pub decode: &'a oxytalon_http::DecodeLimits,
    pub dnc: &'a DoNotClick,
}

/// Build active-scan targets from the forms on one recorded page.
///
/// `base_request` is the page's own request bytes (for its `Host` and
/// `Cookie`), `target` its resolved [`SessionTarget`]. `seen` deduplicates
/// across every page of the scan (method + URL + body); `max` caps the forms
/// taken from this one page. Returns at most `max` targets.
pub(crate) fn form_targets(
    scan: &FormScan<'_>,
    flow: &FlowRecord,
    base_request: &[u8],
    target: &SessionTarget,
    seen: &mut HashSet<String>,
    max: usize,
) -> Vec<ActiveTarget> {
    let (reader, decode, dnc) = (scan.reader, scan.decode, scan.dnc);
    let Some(resp) = &flow.response else {
        return Vec::new();
    };
    if !resp
        .content_type
        .as_deref()
        .is_some_and(|ct| ct.contains("html"))
    {
        return Vec::new();
    }
    let body = match reader.body(resp.body_hash.as_deref()) {
        Ok(b) => b,
        Err(_) => return Vec::new(),
    };
    let decoded = oxytalon_http::decode_message(&resp.head, &body, resp.body_truncated, decode);
    let forms = oxytalon_crawl::scan(&decoded.body, MAX_FIELDS);
    if forms.forms.is_empty() {
        return Vec::new();
    }

    let Some(page_url) = page_url(flow) else {
        return Vec::new();
    };
    let cookie = header(base_request, "cookie");

    let mut out = Vec::new();
    for form in &forms.forms {
        if out.len() >= max {
            break;
        }
        if skipped(dnc, form) {
            continue;
        }
        // text/plain forms are rare and not a urlencoded/multipart body.
        if form.enctype == "text/plain" {
            continue;
        }
        let Some(action) = page_url.resolve(&action_of(form, &page_url)) else {
            continue;
        };
        // Same origin only: the attack request reaches the page's own IP.
        if !same_origin(&action, flow) {
            continue;
        }
        let Some((request, _)) = build_request(form, &action, cookie.as_deref()) else {
            continue;
        };
        let method = if form.method == "POST" { "POST" } else { "GET" };
        let key = format!("{method} {action}\0{}", request.len());
        if !seen.insert(key) {
            continue;
        }
        out.push(ActiveTarget {
            target: SessionTarget {
                // Built as HTTP/1.1 (the request bytes are HTTP/1.1); the host,
                // port and scheme are the page's, so scope is judged the same.
                http_version: oxytalon_model::HttpVersion::Http11,
                ..target.clone()
            },
            request,
        });
    }
    out
}

/// The page's absolute URL, from the flow's scheme, host, port and target.
fn page_url(flow: &FlowRecord) -> Option<Url> {
    let authority = match (flow.scheme, flow.port) {
        (Scheme::Http, 80) | (Scheme::Https, 443) => flow.host.clone(),
        _ => format!("{}:{}", flow.host, flow.port),
    };
    Url::parse(&format!(
        "{}://{}{}",
        flow.scheme.as_str(),
        authority,
        flow.target
    ))
}

/// The form's `action`, or the page itself when it is empty.
fn action_of(form: &Form, page: &Url) -> String {
    if form.action.trim().is_empty() {
        page.target()
    } else {
        form.action.clone()
    }
}

/// Whether `action` points at the same scheme, host and port as the page.
fn same_origin(action: &Url, flow: &FlowRecord) -> bool {
    action.scheme.as_str() == flow.scheme.as_str()
        && action.host.eq_ignore_ascii_case(&flow.host)
        && action.port == flow.port
}

/// Why a form is left alone, if it is: its action or any field name matches
/// the do-not-click list.
fn skipped(dnc: &DoNotClick, form: &Form) -> bool {
    if dnc.matches_text(&form.action).is_some() {
        return true;
    }
    form.fields
        .iter()
        .any(|(n, _)| dnc.matches_text(n).is_some())
}

/// Build the HTTP/1.1 request bytes for a form, and its content type (for
/// tests). `None` when the form has no fields to send.
fn build_request(form: &Form, action: &Url, cookie: Option<&str>) -> Option<(Vec<u8>, String)> {
    let post = form.method == "POST";
    let multipart = post && form.enctype == "multipart/form-data";

    let (line_target, body, content_type) = if post {
        if multipart {
            (
                action.target(),
                multipart_body(&form.fields),
                Some(format!("multipart/form-data; boundary={BOUNDARY}")),
            )
        } else {
            (
                action.target(),
                urlencoded(&form.fields).into_bytes(),
                Some("application/x-www-form-urlencoded".to_string()),
            )
        }
    } else {
        // GET: fields go in the query, replacing the action's own.
        let mut u = action.clone();
        u.query = urlencoded(&form.fields);
        (u.target(), Vec::new(), None)
    };

    let method = if post { "POST" } else { "GET" };
    let mut req = format!(
        "{method} {line_target} HTTP/1.1\r\nHost: {}\r\n",
        action.authority()
    );
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    if let Some(ct) = &content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if post {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    let mut bytes = req.into_bytes();
    bytes.extend_from_slice(&body);
    Some((bytes, content_type.unwrap_or_default()))
}

/// `a=1&b=2`, percent-encoding names and values.
fn urlencoded(fields: &[(String, String)]) -> String {
    fields
        .iter()
        .map(|(n, v)| format!("{}={}", percent(n), percent(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// A multipart/form-data body for the fields (text parts only; the HTML
/// scanner drops file inputs).
fn multipart_body(fields: &[(String, String)]) -> Vec<u8> {
    let mut s = String::new();
    for (n, v) in fields {
        s.push_str(&format!("--{BOUNDARY}\r\n"));
        s.push_str(&format!(
            "Content-Disposition: form-data; name=\"{}\"\r\n\r\n",
            n.replace('"', "%22").replace(['\r', '\n'], "")
        ));
        s.push_str(v);
        s.push_str("\r\n");
    }
    s.push_str(&format!("--{BOUNDARY}--\r\n"));
    s.into_bytes()
}

/// Percent-encode everything but the unreserved set.
fn percent(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The first value of header `name` (case-insensitive) in an HTTP/1.1 head.
fn header(raw: &[u8], name: &str) -> Option<String> {
    let head = String::from_utf8_lossy(raw);
    let head = head.split("\r\n\r\n").next().unwrap_or(&head);
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(method: &str, action: &str, fields: &[(&str, &str)]) -> Form {
        Form {
            method: method.to_string(),
            action: action.to_string(),
            enctype: String::new(),
            fields: fields
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn post_form_builds_a_urlencoded_body_with_cookies() {
        let f = form(
            "POST",
            "/mutillidae/index.php?page=dns-lookup.php",
            &[
                ("target_host", "8.8.8.8"),
                ("dns-lookup-php-submit-button", "Lookup DNS"),
            ],
        );
        let page = Url::parse("http://host/mutillidae/index.php?page=dns-lookup.php").unwrap();
        let action = page.resolve(&action_of(&f, &page)).unwrap();
        let (bytes, ct) = build_request(&f, &action, Some("PHPSESSID=abc")).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("POST /mutillidae/index.php?page=dns-lookup.php HTTP/1.1\r\n"));
        assert!(text.contains("Host: host\r\n"));
        assert!(text.contains("Cookie: PHPSESSID=abc\r\n"));
        assert!(text.contains("Content-Type: application/x-www-form-urlencoded\r\n"));
        assert!(text.ends_with("target_host=8.8.8.8&dns-lookup-php-submit-button=Lookup%20DNS"));
        assert_eq!(ct, "application/x-www-form-urlencoded");
    }

    #[test]
    fn get_form_puts_fields_in_the_query() {
        let f = form("GET", "/search", &[("q", "a b")]);
        let page = Url::parse("http://host/").unwrap();
        let action = page.resolve(&action_of(&f, &page)).unwrap();
        let (bytes, _) = build_request(&f, &action, None).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("GET /search?q=a%20b HTTP/1.1\r\n"));
        assert!(!text.contains("Content-Length"));
    }

    #[test]
    fn multipart_form_builds_a_multipart_body() {
        let mut f = form("POST", "/upload", &[("comment", "hi")]);
        f.enctype = "multipart/form-data".into();
        let page = Url::parse("http://host/").unwrap();
        let action = page.resolve(&action_of(&f, &page)).unwrap();
        let (bytes, ct) = build_request(&f, &action, None).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(ct.starts_with("multipart/form-data; boundary="));
        assert!(text.contains("Content-Disposition: form-data; name=\"comment\"\r\n\r\nhi\r\n"));
        assert!(text.trim_end().ends_with(&format!("--{BOUNDARY}--")));
    }

    #[test]
    fn do_not_click_skips_logout_and_delete_forms() {
        let dnc = DoNotClick::default();
        assert!(skipped(
            &dnc,
            &form("POST", "/account/logout", &[("csrf", "x")])
        ));
        assert!(skipped(
            &dnc,
            &form("POST", "/x", &[("delete_account", "1")])
        ));
        assert!(!skipped(
            &dnc,
            &form("POST", "/mutillidae/index.php", &[("target_host", "")])
        ));
    }

    #[test]
    fn cross_origin_actions_are_rejected_by_same_origin() {
        let flow = flow_at("host", 80, Scheme::Http);
        let a = Url::parse("http://host/x").unwrap();
        let b = Url::parse("http://other/x").unwrap();
        let c = Url::parse("https://host/x").unwrap();
        assert!(same_origin(&a, &flow));
        assert!(!same_origin(&b, &flow));
        assert!(!same_origin(&c, &flow));
    }

    fn flow_at(host: &str, port: u16, scheme: Scheme) -> FlowRecord {
        use oxytalon_model::HttpVersion;
        use oxytalon_store::StoredMessage;
        FlowRecord {
            id: oxytalon_model::FlowId(1),
            origin: oxytalon_model::Origin::Proxy,
            scheme,
            host: host.to_string(),
            port,
            ip: None,
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: "/".into(),
            path: "/".into(),
            status: Some(200),
            started_ms: 0,
            ttfb_ms: None,
            duration_ms: None,
            tls: None,
            error: None,
            request: StoredMessage {
                head: Vec::new(),
                content_type: None,
                body_len: 0,
                body_hash: None,
                body_truncated: false,
                trailers: Vec::new(),
            },
            response: None,
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
            person: None,
        }
    }
}
