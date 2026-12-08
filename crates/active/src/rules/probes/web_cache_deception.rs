//! Web Cache Deception.
//!
//! Ported from OWASP ZAP's `WebCacheDeceptionScanRule` (zap-extensions
//! `ascanrulesAlpha`, plugin 40039, Apache-2.0). A page-scoped rule: it appends
//! a made-up static file name to the authenticated page's URL
//! (`/account` -> `/account/oxytalon-wcd.css`). If the server ignores the extra
//! segment and still returns the private page, a caching layer keyed on the
//! `.css` suffix may store that page and later serve it to other users.

use oxytalon_model::{Confidence, Severity};

use super::common::{ComparableResponse, base_path, request_for};
use crate::raw::header;
use crate::rule::{AlertDef, Cx};

static ALERT: AlertDef = AlertDef {
    alert_ref: "40039",
    name: "Web Cache Deception",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 525,
    wasc: 13,
    description: "Appending a made-up static-file name to the page's URL still returned the authenticated page \
        content. A shared cache that stores responses by file extension (such as `.css`) may then cache this \
        private page and serve it to other users (web cache deception).",
    solution: "Make the origin reject or 404 requests with an extra path segment, and configure caches to cache by \
        the full normalised path and content type, not by a trailing extension. Do not cache responses to \
        authenticated requests.",
    references: &[
        "https://owasp.org/www-community/attacks/Web_Cache_Deception",
        "https://cwe.mitre.org/data/definitions/525.html",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// How similar the deception response must be to the base page to report.
const SIMILAR: f32 = 0.9;
const TEST_NAME: &str = "oxytalon-wcd.css";

async fn run(cx: &Cx<'_>) {
    // Only meaningful for an authenticated 200 page: a credential (Cookie or
    // Authorization) on the request, and a page body worth caching.
    let base = cx.base_request();
    let authed = header(base, "cookie").is_some() || header(base, "authorization").is_some();
    let base_resp = cx.base_response();
    if !authed || base_resp.status != 200 || base_resp.body.is_empty() || cx.stopped() {
        return;
    }
    let path = base_path(cx);
    let test = format!("{}/{TEST_NAME}", path.trim_end_matches('/'));
    let Ok(resp) = cx.send(request_for(cx, "GET", &test)).await else {
        return;
    };
    if resp.status != 200 {
        return;
    }
    let a = ComparableResponse::from_response(base_resp, "");
    let b = ComparableResponse::from_response(&resp, "");
    if a.compare_with(&b) >= SIMILAR {
        cx.report(
            ALERT
                .raise(None::<String>, resp.status_line.clone())
                .payload(test)
                .other_info(
                    "The made-up static path returned the same authenticated page as the base request.",
                ),
            &resp,
        );
    }
}

probe_rule!(WebCacheDeception, "active/web-cache-deception", "Web Cache Deception",
    zap: 40039, cwe: 525, wasc: 13, Misconfiguration, Page, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;
    use crate::policy::Strength;
    use crate::probe::Response;

    const PAGE: &str = "<html><body><h1>Your account</h1><p>balance 42</p></body></html>";

    async fn run_authed(
        answer: impl Fn(&Req) -> Response + Send + Sync + 'static,
    ) -> Vec<crate::rule::Finding> {
        let base =
            b"GET /account HTTP/1.1\r\nHost: h\r\nCookie: sid=secret\r\nUser-Agent: test\r\n\r\n"
                .to_vec();
        run_with(
            &WebCacheDeception,
            base,
            html(200, PAGE),
            Strength::Medium,
            answer,
        )
        .await
        .0
    }

    #[tokio::test]
    async fn deception_returns_the_page() {
        let f = run_authed(|r| {
            if r.path() == "/account/oxytalon-wcd.css" {
                html(200, PAGE)
            } else {
                not_found()
            }
        })
        .await;
        assert_eq!(f.len(), 1);
    }

    #[tokio::test]
    async fn server_404s_the_extra_segment() {
        let f = run_authed(|_| not_found()).await;
        assert!(f.is_empty());
    }

    #[tokio::test]
    async fn different_page_is_quiet() {
        let f = run_authed(|r| {
            if r.path() == "/account/oxytalon-wcd.css" {
                html(200, "<html><body>generic stylesheet landing</body></html>")
            } else {
                not_found()
            }
        })
        .await;
        assert!(f.is_empty());
    }

    #[tokio::test]
    async fn unauthenticated_is_skipped() {
        let f = scan_page(&WebCacheDeception, "/account", |_| html(200, PAGE)).await;
        assert!(
            f.is_empty(),
            "no credential on the request: nothing to deceive"
        );
    }
}
