//! External redirect (open redirect).
//!
//! Ported from OWASP ZAP's `ExternalRedirectScanRule` (zap-extensions
//! `ascanrules`, plugin 20019, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/params/external_redirect.rs` (Apache-2.0).
//!
//! Injects a made-up `.invalid` host (so a match cannot be a coincidence and
//! nothing resolves it) and detects it in the `Location` or `Refresh` header, a
//! `meta http-equiv` tag, or a JavaScript redirect outside comments.

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Severity};
use regex::Regex;

use super::super::common::{find_ci, tags};
use crate::policy::Strength;
use crate::probe::{BoxFuture, Response};
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::util::rand_u64;
use crate::verify::{Proof, ProofKind};

const DESCRIPTION: &str = "URL redirectors represent common functionality employed by web sites to forward an incoming \
    request to an alternate resource. URL redirectors do not necessarily represent a direct security vulnerability \
    but can be abused by attackers trying to social-engineer victims into believing they are navigating to a site \
    other than the true destination.";
const SOLUTION: &str = "Assume all input is malicious. Use an allow list of approved URLs or domains to be used for \
    redirection. When the set of acceptable objects is limited or known, create a mapping from a set of fixed input \
    values (such as numeric IDs) to the actual URLs, and reject all other inputs.";
const REFERENCES: &[&str] = &[
    "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
    "https://cwe.mitre.org/data/definitions/601.html",
];

macro_rules! alert {
    ($name:ident, $ref:literal) => {
        static $name: AlertDef = AlertDef {
            alert_ref: $ref,
            name: "External Redirect",
            severity: Severity::High,
            confidence: Confidence::Medium,
            cwe: 601,
            wasc: 38,
            description: DESCRIPTION,
            solution: SOLUTION,
            references: REFERENCES,
        };
    };
}

alert!(ALERT_LOCATION, "20019-1");
alert!(ALERT_REFRESH, "20019-2");
alert!(ALERT_META, "20019-3");
alert!(ALERT_JS, "20019-4");

static ALERTS: [&AlertDef; 4] = [&ALERT_LOCATION, &ALERT_REFRESH, &ALERT_META, &ALERT_JS];

const REASON_LOCATION_HEADER: &str = "The response contains a redirect in its Location header which allows an external Url to be set.";
const REASON_REFRESH_HEADER: &str = "The response contains a redirect in its Refresh header which allows an external Url to be set.";
const REASON_LOCATION_META: &str = "The response contains a redirect in its meta http-equiv tag for 'Location' which allows an external Url to be set.";
const REASON_REFRESH_META: &str = "The response contains a redirect in its meta http-equiv tag for 'Refresh' which allows an external Url to be set.";
const REASON_JAVASCRIPT: &str = "The response contains a redirect in its JavaScript code which allows an external Url to be set.";

const ORIGINAL_VALUE_PLACEHOLDER: &str = "@@@original@@@";

static REDIRECT_SITE: LazyLock<String> =
    LazyLock::new(|| format!("{}.redirect.invalid", rand_u64() >> 1));

static JS_PATTERNS: LazyLock<[Regex; 3]> = LazyLock::new(|| {
    let site = format!("https?://{}", *REDIRECT_SITE);
    [
        Regex::new(&format!(
            r#"(?i)location(?:\.href)?\s*=\s*['"]({site})['"]"#
        ))
        .unwrap(),
        Regex::new(&format!(
            r#"(?i)location\.(?:replace|reload|assign)\s*\(\s*['"]({site})['"]"#
        ))
        .unwrap(),
        Regex::new(&format!(
            r#"(?i)window\.(?:open|navigate)\s*\(\s*['"]({site})['"]"#
        ))
        .unwrap(),
    ]
});
static REFRESH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)^\s*\d+\s*;\s*url\s*=\s*["']?([^'"]*)["']?$"#).unwrap());
static LOCATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)^\s*url\s*=\s*["']?([^'"]*)["']?"#).unwrap());

fn payloads() -> Vec<(String, bool, String)> {
    let s = &*REDIRECT_SITE;
    let same = |p: String, ph: bool| (p.clone(), ph, p);
    vec![
        same(s.clone(), false),
        same(format!("https://{s}"), false),
        same(format!("https://{}", s.replace('.', "%2e")), false),
        (
            format!("5;URL='https://{s}'"),
            false,
            format!("https://{s}"),
        ),
        (format!("URL='http://{s}'"), false, format!("http://{s}")),
        same(format!("https://{s}/?{ORIGINAL_VALUE_PLACEHOLDER}"), true),
        (
            format!("5;URL='https://{s}/?{ORIGINAL_VALUE_PLACEHOLDER}'"),
            true,
            format!("https://{s}"),
        ),
        same(format!("https://\\{s}"), false),
        same(format!("http://\\{s}"), false),
        same(format!("http://{s}"), false),
        same(format!("//{s}"), false),
        same(format!("\\\\{s}"), false),
        same(format!("HtTpS://{s}"), false),
        same(format!("HtTp://{s}"), false),
    ]
}

fn payload_count(strength: Strength) -> usize {
    match strength {
        Strength::Low => 3,
        Strength::Medium => 9,
        Strength::High | Strength::Insane => 14,
    }
}

fn refresh_url(v: &str) -> Option<String> {
    REFRESH.captures(v).map(|c| c[1].to_string())
}

fn location_url(v: &str) -> Option<String> {
    LOCATION.captures(v).map(|c| c[1].to_string())
}

fn check_payload(v: Option<&str>) -> bool {
    let Some(v) = v else { return false };
    if !v.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("http")) {
        return false;
    }
    let Some((_, rest)) = v.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority
        .rsplit('@')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("");
    host.eq_ignore_ascii_case(&REDIRECT_SITE)
}

fn js_comments(src: &str) -> Vec<&str> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            q @ (b'"' | b'\'' | b'`') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = src[i..].find('\n').map(|e| i + e).unwrap_or(b.len());
                out.push(&src[i..end]);
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let end = src[i + 2..]
                    .find("*/")
                    .map(|e| i + 2 + e + 2)
                    .unwrap_or(b.len());
                out.push(&src[i..end]);
                i = end;
            }
            _ => i += 1,
        }
    }
    out
}

fn js_redirect(re: &Regex, script: &str) -> Option<String> {
    let present = |s: &str| {
        re.captures(s)
            .map(|c| c[1].to_string())
            .filter(|u| u.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("http")))
    };
    present(script)?;
    let mut stripped = script.to_string();
    for c in js_comments(script) {
        stripped = stripped.replace(c, "");
    }
    present(&stripped)
}

type Redirect = (&'static AlertDef, &'static str, String);

fn redirect_type(resp: &Response, payload: &str) -> Option<Redirect> {
    if let Some(v) = resp.header("location").filter(|v| check_payload(Some(v))) {
        return Some((&ALERT_LOCATION, REASON_LOCATION_HEADER, v.to_string()));
    }
    if let Some(url) = resp
        .header("refresh")
        .and_then(refresh_url)
        .filter(|u| check_payload(Some(u)))
    {
        return Some((&ALERT_REFRESH, REASON_REFRESH_HEADER, url));
    }
    let body = resp.body_str();
    for meta in tags(body, &["meta"]) {
        let Some(equiv) = meta.attr("http-equiv") else {
            continue;
        };
        let (url, reason) = if equiv.eq_ignore_ascii_case("location") {
            (
                meta.attr("content").and_then(|c| location_url(&c)),
                REASON_LOCATION_META,
            )
        } else if equiv.eq_ignore_ascii_case("refresh") {
            (
                meta.attr("content").and_then(|c| refresh_url(&c)),
                REASON_REFRESH_META,
            )
        } else {
            continue;
        };
        if let Some(url) = url.filter(|u| check_payload(Some(u))) {
            return Some((&ALERT_META, reason, url));
        }
    }
    if find_ci(body, payload, 0).is_some() {
        for script in tags(body, &["script"]) {
            let end = find_ci(body, "</script", script.end).unwrap_or(body.len());
            let content = &body[script.end.min(end)..end];
            if let Some(url) = JS_PATTERNS.iter().find_map(|re| js_redirect(re, content)) {
                return Some((&ALERT_JS, REASON_JAVASCRIPT, url));
            }
        }
    }
    None
}

fn attack(payload: &str, placeholder: bool, redirect_url: &str, value: &str) -> (String, String) {
    if placeholder {
        (
            payload.replace(ORIGINAL_VALUE_PLACEHOLDER, value),
            redirect_url.replace(ORIGINAL_VALUE_PLACEHOLDER, value),
        )
    } else {
        (payload.to_string(), redirect_url.to_string())
    }
}

/// How to re-test an open redirect independently: the winning injection with a
/// fresh canary host in place of the made-up `.redirect.invalid` one, which
/// must come back in the `Location`/`Refresh` header, a meta tag or a JS
/// redirect. A host the detector never sent, so a cached or fixed redirect to
/// the original made-up host cannot pass it. Skipped (left to the generic
/// proof) when the winning payload encoded the host (the `%2e` form), where the
/// literal host is not in the injection to swap.
fn redirect_proof(injection: &str, evidence: &str) -> Option<Proof> {
    const CANARY_HOST: &str = "{canary}.redirect.invalid";
    let site = REDIRECT_SITE.as_str();
    if !injection.contains(site) {
        return None;
    }
    let template = injection.replace(site, CANARY_HOST);
    let mut p = Proof::new(ProofKind::Reflection {
        template,
        marker: CANARY_HOST.to_string(),
        stored: false,
    });
    p.payload = Some(injection.to_string());
    p.evidence = Some(evidence.to_string());
    p.check().ok().map(|()| p)
}

pub struct ExternalRedirect;

impl ActiveRule for ExternalRedirect {
    fn id(&self) -> &'static str {
        "active/external-redirect"
    }
    fn name(&self) -> &'static str {
        "External Redirect"
    }
    fn zap_plugin_id(&self) -> u32 {
        20019
    }
    fn cwe(&self) -> u32 {
        601
    }
    fn wasc(&self) -> u32 {
        38
    }
    fn category(&self) -> Category {
        Category::Misconfiguration
    }
    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }
    fn scope(&self) -> RuleScope {
        RuleScope::Param
    }
    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let value = cx.point().value.clone();
            for (payload, placeholder, redirect_url) in
                payloads().into_iter().take(payload_count(cx.strength()))
            {
                if cx.stopped() {
                    return;
                }
                let (injection, redirect_url) =
                    attack(&payload, placeholder, &redirect_url, &value);
                let Ok(resp) = cx.send_payload(&injection).await else {
                    continue;
                };
                if let Some((alert, reason, evidence)) = redirect_type(&resp, &redirect_url) {
                    let f = alert
                        .raise(Some(cx.point().label()), evidence.clone())
                        .payload(injection.clone())
                        .other_info(reason);
                    let f = match redirect_proof(&injection, &evidence) {
                        Some(p) => f.proof(p),
                        None => f,
                    };
                    cx.report(f, &resp);
                    return;
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{PointKind, PointOptions, points};
    use crate::policy::Threshold;
    use crate::probe::FakeProbe;
    use crate::raw::target;

    fn resp_from(raw_http: &str) -> Response {
        // Parse a tiny HTTP response for tests.
        let (head, body) = raw_http.split_once("\r\n\r\n").unwrap_or((raw_http, ""));
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status = status_line
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(200);
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(": "))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Response::new(status, headers, body.as_bytes().to_vec())
    }

    #[test]
    fn detects_redirect_points() {
        let s = &*REDIRECT_SITE;
        let r = resp_from(&format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{s}\r\n\r\n"
        ));
        assert_eq!(
            redirect_type(&r, &format!("http://{s}"))
                .unwrap()
                .0
                .alert_ref,
            "20019-1"
        );
        let r = resp_from(&format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<meta http-equiv=\"refresh\" content=\"0;url=http://{s}\">"
        ));
        assert_eq!(
            redirect_type(&r, &format!("http://{s}"))
                .unwrap()
                .0
                .alert_ref,
            "20019-3"
        );
        let r = resp_from(&format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script>window.location='http://{s}';</script>"
        ));
        assert_eq!(
            redirect_type(&r, &format!("http://{s}"))
                .unwrap()
                .0
                .alert_ref,
            "20019-4"
        );
        let r = resp_from(&format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script>// location='http://{s}'\nvar a=1;</script>"
        ));
        assert!(redirect_type(&r, &format!("http://{s}")).is_none());
        let r = resp_from("HTTP/1.1 302 Found\r\nLocation: /home\r\n\r\n");
        assert!(redirect_type(&r, &format!("http://{s}")).is_none());
    }

    #[tokio::test]
    async fn open_redirect_is_found() {
        let raw = b"GET /r?url=next HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let point = points(&raw, &PointOptions::default())
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap();
        let probe = FakeProbe::new(|raw| {
            let t = target(raw);
            let v = crate::encode::url_decode(t.split("url=").nth(1).unwrap_or(""));
            // Vulnerable: redirects to whatever the url parameter says.
            Ok(Response::new(302, vec![("Location".into(), v)], Vec::new()))
        });
        let base = Response::new(200, vec![], b"ok".to_vec());
        let cx = Cx::new(
            &probe,
            raw,
            base,
            Some(point),
            Strength::High,
            Threshold::Low,
        );
        ExternalRedirect.scan(&cx).await;
        assert_eq!(cx.take_findings().len(), 1);
    }

    #[tokio::test]
    async fn safe_redirect_is_quiet() {
        let raw = b"GET /r?url=next HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let point = points(&raw, &PointOptions::default())
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap();
        let probe = FakeProbe::new(|_| {
            Ok(Response::new(
                302,
                vec![("Location".into(), "/home".into())],
                Vec::new(),
            ))
        });
        let base = Response::new(200, vec![], b"ok".to_vec());
        let cx = Cx::new(
            &probe,
            raw,
            base,
            Some(point),
            Strength::High,
            Threshold::Low,
        );
        ExternalRedirect.scan(&cx).await;
        assert_eq!(cx.take_findings().len(), 0);
    }

    #[test]
    fn urls_and_comments() {
        let s = &*REDIRECT_SITE;
        assert_eq!(
            refresh_url(&format!("0; url='https://{s}/'")).unwrap(),
            format!("https://{s}/")
        );
        assert!(check_payload(Some(&format!("HTTPS://{s}/x"))));
        assert!(!check_payload(Some(&format!("https://{s}.evil.test/"))));
        assert_eq!(
            js_comments("a = '//x'; // c\n/* d */ b"),
            ["// c", "/* d */"]
        );
        assert_eq!(payloads().len(), 14);
    }
}
