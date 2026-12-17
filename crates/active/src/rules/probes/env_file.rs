//! `.env` information leak.
//!
//! Ported from OWASP ZAP's `EnvFileScanRule` and commonlib
//! `AbstractAppFilePlugin` (zap-extensions `ascanrules`, plugin 40034,
//! Apache-2.0) by way of brainproxy's `scan/active/rules/env_file.rs`
//! (Apache-2.0).

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Severity};
use regex::Regex;

use super::common::app_file_probe;
use crate::probe::Response;
use crate::rule::{AlertDef, Cx};

static ALERT: AlertDef = AlertDef {
    alert_ref: "40034-1",
    name: ".env Information Leak",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 215,
    wasc: 13,
    description: "One or more .env files seems to have been located on the server. These files often expose \
        infrastructure or administrative account credentials, API or APP keys, or other sensitive configuration \
        information.",
    solution: "Ensure the .env file is not accessible.",
    references: &["https://www.google.com/search?q=db_password+filetype%3Aenv"],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

const FILENAME: &str = ".env";
const RESPONSE_LEN_MAX: usize = 500;
static COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^#\s{0,10}\w+").unwrap());
static KEYVAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^\w+=\w+").unwrap());

fn is_false_positive(resp: &Response) -> bool {
    let body = resp.body_str();
    if body.chars().count() > RESPONSE_LEN_MAX {
        return true;
    }
    let ct = resp.content_type();
    let ct = ct.split(';').next().unwrap_or("").trim();
    if ct.is_empty() || ct == "application/octet-stream" || ct == "text/plain" {
        return !COMMENT.is_match(body) && !KEYVAL.is_match(body);
    }
    true
}

async fn run(cx: &Cx<'_>) {
    let Some(resp) = app_file_probe(cx, FILENAME).await else {
        return;
    };
    if !is_false_positive(&resp) {
        let proof = crate::verify::Proof::new(crate::verify::ProofKind::Content {
            signature: r"(?m)^(#\s{0,10}\w+|\w+=\w+)".to_string(),
        });
        cx.report(
            ALERT
                .raise(None::<String>, resp.status_line.clone())
                .proof(proof),
            &resp,
        );
    }
}

probe_rule!(EnvFile, "active/env-file", ".env Information Leak", zap: 40034, cwe: 215, wasc: 13,
    Disclosure, Page, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::common::testable_path;
    use super::super::testkit::*;
    use super::*;

    #[test]
    fn testable_paths() {
        assert_eq!(testable_path("/", ".env"), "/.env");
        assert_eq!(testable_path("/app/", ".env"), "/app/.env");
        assert_eq!(testable_path("/app/index.php", ".env"), "/app/.env");
        assert_eq!(testable_path("/index.php", ".env"), "/.env");
    }

    #[tokio::test]
    async fn exposed_env_is_found() {
        let f = run_rule(|r| {
            if r.path() == "/app/.env" {
                resp(200, &[], "DB_PASSWORD=hunter2\n")
            } else {
                not_found()
            }
        })
        .await;
        assert_eq!(f.len(), 1);
    }

    #[tokio::test]
    async fn html_page_is_quiet() {
        let f = run_rule(|_| html(200, "<html><body>DB_PASSWORD=x</body></html>")).await;
        assert!(f.is_empty());
    }

    async fn run_rule(
        answer: impl Fn(&Req) -> crate::probe::Response + Send + Sync + 'static,
    ) -> Vec<crate::rule::Finding> {
        super::super::testkit::scan_page(&EnvFile, "/app/index.php", answer).await
    }
}
