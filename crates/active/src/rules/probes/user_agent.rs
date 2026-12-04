//! User agent fuzzer.
//!
//! Ported from OWASP ZAP's `UserAgentScanRule` (zap-extensions `ascanrules`,
//! plugin 10104, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/probes/user_agent.rs` (Apache-2.0).
//!
//! Resends the request with each of ZAP's User-Agent strings and reports one
//! that changes the status or body. Deviation: ZAP compares with the original
//! response only, so a page with any dynamic part differs for every agent; here
//! the original request is first resent unchanged, and when that already
//! differs from the original the page is too dynamic to compare and nothing is
//! raised.

use oxytalon_model::{Confidence, Severity};

use crate::raw::set_header;
use crate::rule::{AlertDef, Cx};

static ALERT: AlertDef = AlertDef {
    alert_ref: "10104",
    name: "User Agent Fuzzer",
    severity: Severity::Info,
    confidence: Confidence::Medium,
    cwe: 0,
    wasc: 0,
    description: "Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search \
        Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original \
        response.",
    // ZAP has no solution text; the engine requires one.
    solution: "Check that the different responses for these User-Agents (mobile sites, search engine \
        crawlers) are intended and do not expose content or functions other users cannot reach.",
    references: &["https://owasp.org/www-project-web-security-testing-guide/"],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

const PARAM_NAME: &str = "Header User-Agent";

const USER_AGENTS: [&str; 12] = [
    "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)",
    "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)",
    "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)",
    "Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/75.0.3739.0 Safari/537.36 Edg/75.0.109.0",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "msnbot/1.1 (+http://search.msn.com/msnbot.htm)",
    "Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp)",
    "Mozilla/5.0 (iPhone; U; CPU iPhone OS 3_0 like Mac OS X; en-us) AppleWebKit/528.18 (KHTML, like Gecko) Version/4.0 Mobile/7A341 Safari/528.16",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 8_0_2 like Mac OS X) AppleWebKit/600.1.4 (KHTML, like Gecko) Version/8.0 Mobile/12A366 Safari/600.1.4",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:93.0) Gecko/20100101 Firefox/91.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
];

/// Whether the fuzzed response differs from the original in status or body.
fn differs(orig_status: u16, orig_body: &[u8], status: u16, body: &[u8]) -> bool {
    orig_status != status || orig_body != body
}

async fn run(cx: &Cx<'_>) {
    let base = cx.base_request();
    let orig = cx.base_response();
    let Ok(again) = cx.send(base.to_vec()).await else {
        return;
    };
    if differs(orig.status, &orig.body, again.status, &again.body) {
        return;
    }
    for ua in USER_AGENTS {
        if cx.stopped() {
            return;
        }
        let Ok(resp) = cx.send(set_header(base, "User-Agent", ua)).await else {
            continue;
        };
        if differs(orig.status, &orig.body, resp.status, &resp.body) {
            cx.report(
                ALERT.raise(Some(PARAM_NAME.to_string()), "").payload(ua),
                &resp,
            );
        }
    }
}

probe_rule!(UserAgent, "active/user-agent", "User Agent Fuzzer", zap: 10104, cwe: 0, wasc: 0, Other, Page,
    ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    #[tokio::test]
    async fn crawler_gets_other_page() {
        let f = scan_page(&UserAgent, "/", |r| {
            let ua = r.header("user-agent").unwrap_or_default();
            if ua.contains("Googlebot") {
                html(200, "<p>seo page</p>")
            } else {
                html(200, "<html><body>home</body></html>")
            }
        })
        .await;
        assert_eq!(f.len(), 1);
        assert!(f[0].payload.contains("Googlebot"));
    }

    #[tokio::test]
    async fn same_page_for_all_is_quiet() {
        let f = scan_page(&UserAgent, "/", |_| {
            html(200, "<html><body>home</body></html>")
        })
        .await;
        assert!(f.is_empty());
    }

    #[tokio::test]
    async fn dynamic_page_is_quiet() {
        let n = std::sync::atomic::AtomicUsize::new(0);
        let f = scan_page(&UserAgent, "/", move |_| {
            let i = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            html(200, &format!("<p>token {i}</p>"))
        })
        .await;
        assert!(f.is_empty());
    }
}
