//! Directory browsing.
//!
//! Ported from OWASP ZAP's `DirectoryBrowsingScanRule` (zap-extensions
//! `ascanrules`, plugin 0, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/probes/directory_browsing.rs` (Apache-2.0).

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Severity};
use regex::Regex;

use super::common::{NotFound, base_path, request_for};
use crate::raw::method;
use crate::rule::{AlertDef, Cx};

static ALERT: AlertDef = AlertDef {
    alert_ref: "0",
    name: "Directory Browsing",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 548,
    wasc: 48,
    description: "It is possible to view the directory listing. Directory listing may reveal hidden scripts, include \
        files, backup source files, etc. which can be accessed to read sensitive information.",
    solution: "Disable directory browsing. If this is required, make sure the listed files does not induce risks.",
    references: &["https://httpd.apache.org/docs/current/mod/core.html#options"],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

static IIS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?im)Parent Directory").unwrap());
static APACHE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?im)\bDirectory Listing\b.*(Tomcat|Apache)").unwrap());
static GENERAL_DIR1: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?im)\bDirectory\b").unwrap());
static GENERAL_DIR2: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?im)[\s<]+IMG\s*=").unwrap());
static GENERAL_PARENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?im)Parent directory").unwrap());

fn directory_path(path: &str) -> String {
    match path.rfind('/') {
        Some(i) => path[..=i].to_string(),
        None => "/".into(),
    }
}

fn detect(body: &str) -> Option<(String, Confidence)> {
    if let Some(m) = IIS.find(body).or_else(|| APACHE.find(body)) {
        return Some((m.as_str().to_string(), Confidence::Medium));
    }
    if let Some(m) = GENERAL_PARENT.find(body) {
        return Some((m.as_str().to_string(), Confidence::Low));
    }
    if let Some(m) = GENERAL_DIR1.find(body)
        && GENERAL_DIR2.is_match(body)
    {
        return Some((m.as_str().to_string(), Confidence::Low));
    }
    None
}

async fn run(cx: &Cx<'_>) {
    if cx.stopped() {
        return;
    }
    let dir = directory_path(&base_path(cx));
    let m = method(cx.base_request());
    let Ok(resp) = cx.send(request_for(cx, &m, &dir)).await else {
        return;
    };
    if resp.status != 200 || NotFound::learn(cx).await.is(&resp) {
        return;
    }
    if let Some((evidence, confidence)) = detect(resp.body_str()) {
        let signature = format!("(?i){}", regex::escape(&evidence));
        cx.report(
            ALERT
                .raise(None::<String>, evidence)
                .payload(dir)
                .confidence(confidence)
                .proof(crate::verify::Proof::new(
                    crate::verify::ProofKind::Content { signature },
                )),
            &resp,
        );
    }
}

probe_rule!(DirectoryBrowsing, "active/directory-browsing", "Directory Browsing", zap: 0, cwe: 548, wasc: 48,
    Disclosure, Page, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    #[test]
    fn directories() {
        assert_eq!(directory_path("/a/b.html"), "/a/");
        assert_eq!(directory_path("/a/"), "/a/");
        assert_eq!(directory_path("/"), "/");
    }

    #[tokio::test]
    async fn listing_is_found() {
        let f = scan_page(&DirectoryBrowsing, "/files/report.pdf", |r| {
            if r.path() == "/files/" {
                html(
                    200,
                    "<title>Index of /files</title><a href=\"/\">Parent Directory</a>",
                )
            } else {
                not_found()
            }
        })
        .await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].confidence, Confidence::Medium);
    }

    #[tokio::test]
    async fn no_listing_is_quiet() {
        let f = scan_page(&DirectoryBrowsing, "/files/report.pdf", |r| {
            if r.path() == "/files/" {
                html(403, "Forbidden")
            } else {
                not_found()
            }
        })
        .await;
        assert!(f.is_empty());
    }
}
