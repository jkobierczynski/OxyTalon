//! Source code disclosure, CVE-2012-1823 (PHP-CGI `?-s`).
//!
//! Ported from OWASP ZAP's `SourceCodeDisclosureCve20121823ScanRule`
//! (zap-extensions `ascanrules`, plugin 20017, Apache-2.0) by way of
//! brainproxy's `scan/active/rules/probes/source_disclosure_cve_2012_1823.rs`
//! (Apache-2.0). Requests the page with the query `?-s`; a PHP-CGI that takes
//! it as a command-line switch answers with the highlighted source.

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Severity};
use regex::Regex;

use super::common::{NotFound, base_path, fresh_request, is_text_type, render_html_text};
use crate::probe::Response;
use crate::rule::{AlertDef, Cx};

static ALERT: AlertDef = AlertDef {
    alert_ref: "20017",
    name: "Source Code Disclosure - CVE-2012-1823",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 20,
    wasc: 20,
    description: "Some PHP versions, when configured to run using CGI, do not correctly handle query strings that lack \
        an unescaped \"=\" character, enabling PHP source code disclosure, and arbitrary code execution. In this case, \
        the contents of the PHP file were served directly to the web browser. This output will typically contain PHP, \
        although it may also contain straight HTML.",
    solution: "Upgrade to the latest stable version of PHP, or use the Apache web server and the mod_rewrite module to \
        filter out malicious requests using the \"RewriteCond\" and \"RewriteRule\" directives.",
    references: &[
        "https://owasp.org/www-community/vulnerabilities/Improper_Data_Validation",
        "https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html",
        "https://cwe.mitre.org/data/definitions/89.html",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

const ATTACK_PARAM: &str = "?-s";

// Rust's regex has no DOTALL-across-`.*` with `matches()` semantics, so we use
// `(?s)` for dotall and anchor the whole string; the capture is the tag itself.
static PHP_STANDARD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)^.*(<\?php.+?\?>).*$").unwrap());
static PHP_SHORT_ECHO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)^.*(<\?=.+?\?>).*$").unwrap());

/// The disclosed PHP tag found in the rendered body, if any.
fn php_tag(rendered: &str) -> Option<String> {
    if let Some(c) = PHP_STANDARD.captures(rendered) {
        return Some(c[1].to_string());
    }
    PHP_SHORT_ECHO.captures(rendered).map(|c| c[1].to_string())
}

/// Response contains non-whitespace control characters (ZAP responseContainsControlChars).
fn contains_control_chars(body: &str) -> bool {
    body.chars()
        .filter(|c| !c.is_whitespace())
        .any(|c| c.is_control())
}

/// Whether the page looks like JavaScript (ZAP ResourceIdentificationUtils).
fn is_javascript(cx: &Cx) -> bool {
    let ct = cx.base_response().content_type();
    if ct.contains("javascript") || ct.contains("ecmascript") {
        return true;
    }
    let p = base_path(cx).to_ascii_lowercase();
    p.ends_with(".js") || p.ends_with(".jsx")
}

fn matches(not_found: &NotFound, resp: &Response) -> Option<String> {
    if !not_found.page_200(resp) {
        return None;
    }
    let body = resp.body_str();
    let rendered = render_html_text(body);
    // The rendering must have changed something (ZAP: !responseBody.equals(decoded)).
    if rendered == body {
        return None;
    }
    php_tag(&rendered)
}

async fn run(cx: &Cx<'_>) {
    let base = cx.base_response();
    if !is_text_type(&base.content_type()) || contains_control_chars(base.body_str()) {
        return;
    }
    if is_javascript(cx) || php_tag(&render_html_text(base.body_str())).is_some() || cx.stopped() {
        return;
    }
    let not_found = NotFound::learn(cx).await;
    if not_found.is(base) {
        return;
    }
    let target = format!("{}{ATTACK_PARAM}", base_path(cx));
    let Ok(resp) = cx.send(fresh_request(cx, "GET", &target, &[])).await else {
        return;
    };
    if let Some(source) = matches(&not_found, &resp) {
        cx.report(
            ALERT
                .raise(None::<String>, source.clone())
                .payload(ATTACK_PARAM)
                .other_info(source)
                .proof(crate::verify::Proof::new(
                    crate::verify::ProofKind::Content {
                        // The disclosed PHP source shows a PHP open tag, highlighted
                        // (`&lt;?php`) or plain (`<?php`/`<?=`). A made-up `.php` name
                        // without `?-s` does not, so a catch-all is ruled out.
                        signature: r"(?i)(&lt;|<)\?(php|=)".to_string(),
                    },
                )),
            &resp,
        );
    }
}

probe_rule!(SourceDisclosureCve20121823, "active/source-code-disclosure-cve-2012-1823",
    "Source Code Disclosure - CVE-2012-1823", zap: 20017, cwe: 20, wasc: 20, Disclosure, Page, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    const HIGHLIGHTED: &str = "<code><span style=\"color: #000000\">&lt;?php&nbsp;echo&nbsp;'hi';&nbsp;?&gt;</span></code>";

    #[test]
    fn tags() {
        assert_eq!(php_tag("x <?php echo 1; ?> y").unwrap(), "<?php echo 1; ?>");
        assert_eq!(php_tag("<?= $a ?>").unwrap(), "<?= $a ?>");
        assert!(php_tag("<p>plain</p>").is_none());
    }

    #[tokio::test]
    async fn highlighted_source_is_found() {
        let f = scan_page(&SourceDisclosureCve20121823, "/index.php", |r| {
            match r.target.as_str() {
                "/index.php?-s" => html(200, HIGHLIGHTED),
                "/index.php" => html(200, "<html><body>home</body></html>"),
                _ => not_found(),
            }
        })
        .await;
        assert_eq!(f.len(), 1);
        assert!(f[0].evidence.starts_with("<?php"));
    }

    #[tokio::test]
    async fn patched_php_is_quiet() {
        let f = scan_page(&SourceDisclosureCve20121823, "/index.php", |r| {
            if r.path() == "/index.php" {
                html(200, "<html><body>home</body></html>")
            } else {
                not_found()
            }
        })
        .await;
        assert!(f.is_empty());
    }
}
