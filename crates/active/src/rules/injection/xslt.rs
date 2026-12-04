//! XSLT injection.
//!
//! Ported from OWASP ZAP's `XsltInjectionScanRule` (zap-extensions `ascanrules`,
//! plugin 90017, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/params/xslt_injection.rs` (Apache-2.0).
//!
//! Four checks: an XSLT error, the processor vendor name, a port-scan `document()`
//! against the target's own host, and command execution. The vendor check
//! confirms with a broken function name that must not keep returning the vendor.

use oxytalon_model::{Confidence, Severity};

use crate::policy::Strength;
use crate::probe::BoxFuture;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};

static ALERT: AlertDef = AlertDef {
    alert_ref: "90017",
    name: "XSLT Injection",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 91,
    wasc: 23,
    description: "Injection using XSL transformations may be possible, and may allow an attacker to read system \
        information, read and write files, or execute arbitrary code.",
    solution: "Sanitize and analyze every user input coming from any client-side.",
    references: &[
        "https://cheatsheetseries.owasp.org/cheatsheets/XSS_Prevention_Cheat_Sheet.html",
        "https://cwe.mitre.org/data/definitions/91.html",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

#[derive(Clone, Copy, PartialEq)]
enum Check {
    Error,
    Vendor,
    PortScan,
    Command,
}

impl Check {
    const ALL: [Check; 4] = [Check::Error, Check::Vendor, Check::PortScan, Check::Command];

    fn payloads(self, cx: &Cx) -> Vec<String> {
        let fixed: &[&str] = match self {
            Check::Error => &["<"],
            Check::Vendor => &[
                "<xsl:value-of select=\"system-property('xsl:vendor')\"/>",
                "system-property('xsl:vendor')/>",
                "\"/><xsl:value-of select=\"system-property('xsl:vendor')\"/><!--",
                "<xsl:value-of select=\"system-property('xsl:vendor')\"/><!--",
            ],
            Check::PortScan => {
                let host = crate::raw::header(cx.base_request(), "host").unwrap_or_default();
                let host = host.split(':').next().unwrap_or("").to_string();
                let host = if host.contains(':') {
                    format!("[{host}]")
                } else {
                    host
                };
                return vec![format!(
                    "<xsl:value-of select=\"document('http://{host}:22')\"/>"
                )];
            }
            Check::Command => &[
                "<xsl:variable name=\"rtobject\" select=\"runtime:getRuntime()\"/>\
                 <xsl:variable name=\"process\" select=\"runtime:exec($rtobject,'erroneous_command')\"/>\
                 <xsl:variable name=\"waiting\" select=\"process:waitFor($process)\"/>\
                 <xsl:value-of select=\"$process\"/>",
                "<xsl:value-of select=\"php:function('exec','erroneous_command 2>&amp;1')\"/>",
            ],
        };
        fixed.iter().map(|s| s.to_string()).collect()
    }

    fn evidences(self) -> &'static [&'static str] {
        match self {
            Check::Error => &[
                "compilation error",
                "XSLT compile error",
                "SAXParseException",
            ],
            Check::Vendor => &[
                "libxslt",
                "Microsoft",
                "Saxonica",
                "Apache",
                "Xalan",
                "SAXON",
                "Transformiix",
            ],
            Check::PortScan => &[
                "failed to open stream",
                "Invalid Http response",
                "Connection Refused",
                "No connection could be made because the target machine actively refused it",
                "Can not load requested doc",
            ],
            Check::Command => &["Cannot run program", "erroneous_command: not found"],
        }
    }

    fn other_info(self, evidence: &str) -> String {
        match self {
            Check::Error => {
                "The response to sending an XSLT token included error messages that may indicate a \
                vulnerability to XSLT injections."
                    .into()
            }
            Check::Vendor => {
                format!(
                    "The XSLT processor vendor name \"{evidence}\" was returned after an injection request."
                )
            }
            Check::PortScan => "Port scanning may be possible.".into(),
            Check::Command => "Command execution may be possible.".into(),
        }
    }
}

fn request_limit(strength: Strength) -> usize {
    match strength {
        Strength::Low => 6,
        Strength::Medium => 12,
        Strength::High | Strength::Insane => 24,
    }
}

pub struct XsltInjection;

impl ActiveRule for XsltInjection {
    fn id(&self) -> &'static str {
        "active/xslt-injection"
    }
    fn name(&self) -> &'static str {
        "XSLT Injection"
    }
    fn zap_plugin_id(&self) -> u32 {
        90017
    }
    fn cwe(&self) -> u32 {
        91
    }
    fn wasc(&self) -> u32 {
        23
    }
    fn category(&self) -> Category {
        Category::Injection
    }
    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }
    fn scope(&self) -> RuleScope {
        RuleScope::Param
    }
    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()> {
        Box::pin(run(cx))
    }
}

async fn run(cx: &Cx<'_>) {
    let original = cx.base_response().body_str().to_string();
    let limit = request_limit(cx.strength());
    let mut sent = 0;
    for check in Check::ALL {
        let relevant: Vec<&str> = check
            .evidences()
            .iter()
            .copied()
            .filter(|e| !original.contains(e))
            .collect();
        for payload in check.payloads(cx) {
            if cx.stopped() || sent >= limit {
                return;
            }
            let Ok(resp) = cx.send_payload(&payload).await else {
                continue;
            };
            sent += 1;
            let body = resp.body_str().to_string();
            let Some(evidence) = relevant.iter().find(|e| body.contains(**e)).copied() else {
                continue;
            };
            if check == Check::Vendor {
                let invalid = payload.replace("vendor", "vedor");
                let Ok(still) = cx.send_payload(&invalid).await else {
                    continue;
                };
                sent += 1;
                if still.body_str().contains(evidence) {
                    continue;
                }
            }
            let f = ALERT
                .raise(Some(cx.point().label()), evidence)
                .payload(&payload)
                .other_info(check.other_info(evidence));
            cx.report(f, &resp);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{PointKind, PointOptions, points};
    use crate::policy::Threshold;
    use crate::probe::{FakeProbe, Response};
    use crate::raw::target;

    fn html(body: &str) -> Response {
        Response::new(
            200,
            vec![("Content-Type".into(), "text/html".into())],
            body.as_bytes().to_vec(),
        )
    }

    async fn scan_rule(answer: impl Fn(&str) -> Response + Send + Sync + 'static) -> usize {
        let raw = b"GET /s?q=hi HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let pts = points(&raw, &PointOptions::default());
        let point = pts
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap();
        let probe = FakeProbe::new(move |raw| {
            let t = target(raw);
            let v = t.split("q=").nth(1).unwrap_or("");
            Ok(answer(&crate::encode::url_decode(v)))
        });
        let base = html("ok");
        let cx = Cx::new(
            &probe,
            raw,
            base,
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        run(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn vendor_reflection_is_found() {
        let n = scan_rule(|v| {
            if v.contains("system-property('xsl:vendor')") && !v.contains("vedor") {
                html("Transformed by libxslt 1.1")
            } else {
                html("nothing special")
            }
        })
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn vendor_false_positive_is_rejected() {
        // The vendor name is on the page regardless of the payload: not injection.
        let n = scan_rule(|_| html("Rendered with libxslt")).await;
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn safe_app_is_quiet() {
        let n = scan_rule(|v| html(&format!("<p>{v}</p>"))).await;
        assert_eq!(n, 0);
    }

    #[test]
    fn limits() {
        assert_eq!(request_limit(Strength::Medium), 12);
        assert_eq!(Check::Vendor.evidences().len(), 7);
    }
}
