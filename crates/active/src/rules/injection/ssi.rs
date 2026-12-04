//! Server-side include (SSI) injection.
//!
//! Ported from OWASP ZAP's `ServerSideIncludeScanRule` (zap-extensions
//! `ascanrules`, plugin 40009, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/params/server_side_include.rs` (Apache-2.0).
//!
//! Unix and Windows `<!--#EXEC cmd=...-->` payloads; a match in the response
//! that the original page lacked raises the alert.

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Severity};
use regex::Regex;

use crate::probe::BoxFuture;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};

static ALERT: AlertDef = AlertDef {
    alert_ref: "40009",
    name: "Server Side Include",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 97,
    wasc: 31,
    description: "Certain parameters may cause Server Side Include commands to be executed. This may allow database \
        connection or arbitrary code to be executed.",
    solution: "Do not trust client side input and enforce a tight check in the server side. Disable server side \
        includes. Use least privilege to run your web server or application server.",
    references: &["https://httpd.apache.org/docs/current/howto/ssi.html"],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

const SSI_UNIX: &str = "<!--#EXEC cmd=\"ls /\"-->";
const SSI_UNIX2: &str = "\"><!--#EXEC cmd=\"ls /\"--><";
const SSI_WIN: &str = "<!--#EXEC cmd=\"dir \\\"-->";
const SSI_WIN2: &str = "\"><!--#EXEC cmd=\"dir \\\"--><";

static UNIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?ims)\broot\b.*\busr\b").unwrap());
static WIN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?ims)\bprogram files\b.*\b(WINDOWS|WINNT)\b").unwrap());

pub struct ServerSideInclude;

impl ActiveRule for ServerSideInclude {
    fn id(&self) -> &'static str {
        "active/server-side-include"
    }
    fn name(&self) -> &'static str {
        "Server Side Include"
    }
    fn zap_plugin_id(&self) -> u32 {
        40009
    }
    fn cwe(&self) -> u32 {
        97
    }
    fn wasc(&self) -> u32 {
        31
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
        Box::pin(async move {
            let original = cx.base_response().body_str().to_string();
            for (pattern, payloads) in [
                (&*UNIX, [SSI_UNIX, SSI_UNIX2]),
                (&*WIN, [SSI_WIN, SSI_WIN2]),
            ] {
                if pattern.is_match(&original) {
                    continue;
                }
                for payload in payloads {
                    if cx.stopped() {
                        return;
                    }
                    let Ok(resp) = cx.send_payload(payload).await else {
                        continue;
                    };
                    if let Some(m) = pattern.find(resp.body_str()) {
                        let f = ALERT
                            .raise(Some(cx.point().label()), m.as_str())
                            .payload(payload);
                        cx.report(f, &resp);
                        return;
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{PointKind, PointOptions, points};
    use crate::policy::{Strength, Threshold};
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
        let point = points(&raw, &PointOptions::default())
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap();
        let probe = FakeProbe::new(move |raw| {
            let t = target(raw);
            let v = crate::encode::url_decode(t.split("q=").nth(1).unwrap_or(""));
            Ok(answer(&v))
        });
        let cx = Cx::new(
            &probe,
            raw,
            html("<p>ok</p>"),
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        ServerSideInclude.scan(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn executed_ssi_is_found() {
        let n = scan_rule(|v| {
            if v.contains("#EXEC cmd=\"ls /\"") {
                html("bin\nroot\nsbin\nusr\nvar")
            } else {
                html("<p>ok</p>")
            }
        })
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn echoed_payload_is_quiet() {
        let n = scan_rule(|v| html(&format!("<p>{v}</p>"))).await;
        assert_eq!(n, 0);
    }

    #[test]
    fn evidence_patterns() {
        assert_eq!(
            UNIX.find("bin\nROOT\nsbin\nusr\nvar").unwrap().as_str(),
            "ROOT\nsbin\nusr"
        );
        assert!(WIN.is_match("Program Files\r\nUsers\r\nWindows"));
    }
}
