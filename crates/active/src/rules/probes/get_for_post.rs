//! GET for POST.
//!
//! Ported from OWASP ZAP's `GetForPostScanRule` (zap-extensions `ascanrules`,
//! plugin 10058, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/probes/get_for_post.rs` (Apache-2.0).
//!
//! A urlencoded POST is resent as a GET with the form fields in the query; an
//! answer that compares as the same page (commonlib `ComparableResponse`,
//! 0.95) means the endpoint takes either. Redirects are not followed.

use oxytalon_model::{Confidence, Severity};

use super::common::{ComparableResponse, base_path, request_for, request_line_of};
use crate::encode::{form_encode, url_decode};
use crate::raw::{header, method, split_head_body};
use crate::rule::{AlertDef, Cx};

static ALERT: AlertDef = AlertDef {
    alert_ref: "10058",
    name: "GET for POST",
    severity: Severity::Info,
    confidence: Confidence::High,
    cwe: 16,
    wasc: 20,
    description: "A request that was originally observed as a POST was also accepted as a GET. This issue does not \
        represent a security weakness unto itself, however, it may facilitate simplification of other attacks. For \
        example if the original POST is subject to Cross-Site Scripting (XSS), then this finding may indicate that a \
        simplified (GET based) XSS may also be possible.",
    solution: "Ensure that only POST is accepted where POST is expected.",
    references: &[],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// The required similarity ratio to consider GET and POST responses to be the same.
const REQUIRED_SIMILARITY: f32 = 0.95;

/// The query string carrying the form parameters, ordered like ZAP's TreeSet
/// of parameters (by name, then value).
fn query_from_form(body: &str) -> Option<String> {
    let mut params: Vec<(String, String)> = body
        .split('&')
        .filter_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (!k.is_empty()).then(|| (url_decode(k), url_decode(v)))
        })
        .collect();
    if params.is_empty() {
        return None;
    }
    params.sort();
    params.dedup();
    Some(
        params
            .iter()
            .map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v)))
            .collect::<Vec<_>>()
            .join("&"),
    )
}

async fn run(cx: &Cx<'_>) {
    let base = cx.base_request();
    let is_form = header(base, "content-type").is_some_and(|ct| {
        ct.to_ascii_lowercase()
            .contains("application/x-www-form-urlencoded")
    });
    if cx.stopped() || !method(base).eq_ignore_ascii_case("POST") || !is_form {
        return;
    }
    let body = String::from_utf8_lossy(split_head_body(base).1).into_owned();
    let Some(query) = query_from_form(&body) else {
        return;
    };
    let path = format!("{}?{query}", base_path(cx));
    let Ok(resp) = cx.send(request_for(cx, "GET", &path)).await else {
        return;
    };
    let orig = cx.base_response();
    let original = ComparableResponse::new(orig.status, orig.body_str(), &[], "");
    let get = ComparableResponse::new(resp.status, resp.body_str(), &[], "");
    if original.compare_with(&get) >= REQUIRED_SIMILARITY {
        cx.report(
            ALERT
                .raise(None::<String>, request_line_of(&resp))
                .payload(path),
            &resp,
        );
    }
}

probe_rule!(GetForPost, "active/get-for-post", "GET for POST", zap: 10058, cwe: 16, wasc: 20, Other, Page,
    ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;
    use crate::policy::Strength;

    fn post() -> Vec<u8> {
        b"POST /login HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\nuser=a&pass=b"
            .to_vec()
    }

    #[test]
    fn form_query() {
        assert_eq!(query_from_form("b=2&a=1&a=1").unwrap(), "a=1&b=2");
        assert!(query_from_form("").is_none());
    }

    #[tokio::test]
    async fn get_accepted_is_found() {
        let (f, sent) = run_with(
            &GetForPost,
            post(),
            html(200, "<html><p>Welcome a</p></html>"),
            Strength::Medium,
            |_| html(200, "<html><p>Welcome a</p></html>"),
        )
        .await;
        assert_eq!(f.len(), 1);
        assert!(sent[0].starts_with("GET /login?pass=b&user=a HTTP/1.1\r\n"));
    }

    #[tokio::test]
    async fn get_refused_is_quiet() {
        let (f, _) = run_with(
            &GetForPost,
            post(),
            html(200, "<html><p>Welcome a</p></html>"),
            Strength::Medium,
            |_| html(405, "Method Not Allowed"),
        )
        .await;
        assert!(f.is_empty());
    }
}
