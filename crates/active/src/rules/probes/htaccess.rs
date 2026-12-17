//! `.htaccess` information leak.
//!
//! Ported from OWASP ZAP's `HtAccessScanRule` and commonlib
//! `AbstractAppFilePlugin` (zap-extensions `ascanrules`, plugin 40032,
//! Apache-2.0) by way of brainproxy's `scan/active/rules/probes/htaccess.rs`
//! (Apache-2.0).

use oxytalon_model::{Confidence, Severity};

use super::common::{app_file_probe, has_html_element, is_text_type};
use crate::probe::Response;
use crate::rule::{AlertDef, Cx};

static ALERT: AlertDef = AlertDef {
    alert_ref: "40032-1",
    name: ".htaccess Information Leak",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 94,
    wasc: 14,
    description: "htaccess files can be used to alter the configuration of the Apache Web Server software to \
        enable/disable additional functionality and features that the Apache Web Server software has to offer.",
    solution: "Ensure the .htaccess file is not accessible.",
    references: &[
        "https://developer.mozilla.org/en-US/docs/Learn_web_development/Extensions/Server-side/Apache_Configuration_htaccess",
        "https://httpd.apache.org/docs/2.4/howto/htaccess.html",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

const FILENAME: &str = ".htaccess";
const TEN_K: usize = 10 * 1024;
const COMMON_DIRECTIVES: [&str; 12] = [
    "addtype",
    "allow",
    "deny",
    "errordocument",
    "files",
    "limit",
    "options",
    "order",
    "redirect",
    "require",
    "rewritecond",
    "rewriterule",
];

fn is_false_positive(resp: &Response) -> bool {
    if resp.body.is_empty() {
        return true;
    }
    let ct = resp.content_type();
    if !is_text_type(&ct) || ct.contains("xml") || ct.contains("json") {
        return true;
    }
    let body = resp.body_str();
    has_html_element(body) || !has_directive(body)
}

/// A common directive at the start of a line (followed by whitespace) in the first 10k.
fn has_directive(body: &str) -> bool {
    let body10k: String = body.chars().take(TEN_K).collect::<String>().to_lowercase();
    if !COMMON_DIRECTIVES.iter().any(|d| body10k.contains(d)) {
        return false;
    }
    body10k.split('\n').any(|line| {
        let line = line.trim();
        COMMON_DIRECTIVES.iter().any(|d| {
            line.starts_with(d)
                && line[d.len()..]
                    .chars()
                    .next()
                    .is_some_and(char::is_whitespace)
        })
    })
}

async fn run(cx: &Cx<'_>) {
    let Some(resp) = app_file_probe(cx, FILENAME).await else {
        return;
    };
    if !is_false_positive(&resp) {
        let proof = crate::verify::Proof::new(crate::verify::ProofKind::Content {
            signature: r"(?im)^\s*(addtype|allow|deny|errordocument|files|limit|options|order|redirect|require|rewritecond|rewriterule)\s".to_string(),
        });
        cx.report(
            ALERT
                .raise(None::<String>, resp.status_line.clone())
                .proof(proof),
            &resp,
        );
    }
}

probe_rule!(HtAccess, "active/htaccess", ".htaccess Information Leak", zap: 40032, cwe: 94, wasc: 14,
    Disclosure, Page, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    #[test]
    fn directives() {
        assert!(has_directive("# comment\nOptions -Indexes\n"));
        assert!(has_directive(
            "<Files .env>\n\tOrder allow,deny\n\tDeny from all\n</Files>"
        ));
        assert!(!has_directive("Options"));
        assert!(!has_directive("this page explains the allowed options"));
    }

    #[tokio::test]
    async fn exposed_htaccess_is_found() {
        let f = scan_page(&HtAccess, "/", |r| {
            if r.path() == "/.htaccess" {
                text(200, "Options -Indexes\nDeny from all\n")
            } else {
                not_found()
            }
        })
        .await;
        assert_eq!(f.len(), 1);
    }

    #[tokio::test]
    async fn html_answer_is_quiet() {
        let f = scan_page(&HtAccess, "/", |_| {
            html(200, "<html><body>Options -Indexes</body></html>")
        })
        .await;
        assert!(f.is_empty());
    }
}
