//! ELMAH (`elmah.axd`) information leak.
//!
//! Ported from OWASP ZAP's `ElmahScanRule` (zap-extensions `ascanrulesBeta`,
//! plugin 40028, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/probes/elmah.rs` (Apache-2.0).

use oxytalon_model::{Confidence, Severity};

use super::common::host_file_probe;
use crate::rule::{AlertDef, Cx};

static ALERT: AlertDef = AlertDef {
    alert_ref: "40028-1",
    name: "ELMAH Information Leak",
    severity: Severity::Medium,
    confidence: Confidence::High,
    cwe: 94,
    wasc: 14,
    description: "The Error Logging Modules and Handlers (ELMAH [elmah.axd]) HTTP Module was found to be available. \
        This module can leak a significant amount of valuable information.",
    solution: "Consider whether or not ELMAH is actually required in production, if it isn't then disable it. If it \
        is then ensure access to it requires authentication and authorization. See also: \
        https://elmah.github.io/a/securing-error-log-pages/",
    references: &[
        "https://www.troyhunt.com/aspnet-session-hijacking-with-google/",
        "https://www.nuget.org/packages/elmah",
        "https://elmah.github.io/",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

async fn run(cx: &Cx<'_>) {
    let Some(resp) = host_file_probe(cx, "/elmah.axd").await else {
        return;
    };
    if resp.body_str().contains("Error Log for") {
        cx.report(ALERT.raise(None::<String>, resp.status_line.clone()), &resp);
    }
}

probe_rule!(Elmah, "active/elmah", "ELMAH Information Leak", zap: 40028, cwe: 94, wasc: 14,
    Disclosure, Host, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    #[tokio::test]
    async fn elmah_is_found() {
        let f = scan_page(&Elmah, "/", |r| {
            if r.path() == "/elmah.axd" {
                html(200, "<h1>Error Log for ROOT on WEB01</h1>")
            } else {
                not_found()
            }
        })
        .await;
        assert_eq!(f.len(), 1);
    }

    #[tokio::test]
    async fn other_page_is_quiet() {
        let f = scan_page(&Elmah, "/", |_| html(200, "<h1>Hello</h1>")).await;
        assert!(f.is_empty());
    }
}
