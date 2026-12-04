//! ASP.NET `trace.axd` information leak.
//!
//! Ported from OWASP ZAP's `TraceAxdScanRule` (zap-extensions `ascanrulesBeta`,
//! plugin 40029, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/probes/trace_axd.rs` (Apache-2.0).

use oxytalon_model::{Confidence, Severity};

use super::common::app_file_probe;
use crate::rule::{AlertDef, Cx};

static ALERT: AlertDef = AlertDef {
    alert_ref: "40029-1",
    name: "Trace.axd Information Leak",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 215,
    wasc: 13,
    description: "The ASP.NET Trace Viewer (trace.axd) was found to be available. This component can leak a \
        significant amount of valuable information.",
    solution: "Consider whether or not Trace Viewer is actually required in production, if it isn't then disable \
        it. If it is then ensure access to it requires authentication and authorization.",
    references: &[
        "https://learn.microsoft.com/en-us/previous-versions/bb386420(v=vs.140)",
        "https://learn.microsoft.com/en-us/previous-versions/wwh16c6c(v=vs.140)",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

fn is_false_positive(body: &str) -> bool {
    !body.contains("Application Trace")
        && !body.contains("Request Details")
        && !body.contains("Trace Information")
}

async fn run(cx: &Cx<'_>) {
    let Some(resp) = app_file_probe(cx, "trace.axd").await else {
        return;
    };
    if !is_false_positive(resp.body_str()) {
        cx.report(ALERT.raise(None::<String>, resp.status_line.clone()), &resp);
    }
}

probe_rule!(TraceAxd, "active/trace-axd", "Trace.axd Information Leak", zap: 40029, cwe: 215, wasc: 13,
    Disclosure, Page, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    #[tokio::test]
    async fn trace_viewer_is_found() {
        let f = scan_page(&TraceAxd, "/a/b.aspx", |r| {
            if r.path() == "/a/trace.axd" {
                html(200, "<h1>Application Trace</h1>")
            } else {
                not_found()
            }
        })
        .await;
        assert_eq!(f.len(), 1);
    }

    #[tokio::test]
    async fn plain_200_is_quiet() {
        let f = scan_page(&TraceAxd, "/a/b.aspx", |_| html(200, "<h1>Welcome</h1>")).await;
        assert!(f.is_empty());
    }
}
