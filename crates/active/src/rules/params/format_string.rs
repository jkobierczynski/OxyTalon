//! Format-string error.
//!
//! Ported from OWASP ZAP's `FormatStringScanRule` (zap-extensions `ascanrules`,
//! plugin 30002, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/params/format_string.rs` (Apache-2.0).
//!
//! ZAP runs this only when the C technology is in scope; OxyTalon has no
//! technology detection, so it always runs and, like brainproxy, only treats a
//! 500 as a finding when the format conversions cause it (a plain value and
//! escaped `%%` of the same length must not give a 500).

use oxytalon_model::{Confidence, Severity};

use crate::probe::BoxFuture;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};

static ALERT: AlertDef = AlertDef {
    alert_ref: "30002",
    name: "Format String Error",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 134,
    wasc: 6,
    description: "A Format String error occurs when the submitted data of an input string is evaluated as a command by \
        the application.",
    solution: "Rewrite the background program using proper deletion of bad character strings. This will require a \
        recompile of the background executable.",
    references: &["https://owasp.org/www-community/attacks/Format_string_attack"],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

const ERROR1: &str = "Potential Format String Error. The script closed the connection on a /%s.";
const ERROR2: &str =
    "Potential Format String Error. The script closed the connection on a /%s and /%x.";
const ERROR3: &str = "Potential Format String Error. The script closed the connection on a Microsoft format string error.";
const INITIAL: &str = "ZAP";

fn initial_attack() -> String {
    format!("{INITIAL}{}\n", "%n%s".repeat(20))
}

fn second_attack() -> String {
    format!("{INITIAL}{}\n", "%x".repeat(10))
}

fn controls(attack: &str) -> [String; 2] {
    let n = attack.len().saturating_sub(INITIAL.len() + 1);
    [
        format!("{INITIAL}{}\n", "a".repeat(n)),
        format!("{INITIAL}{}\n", "%%".repeat(n.div_ceil(2))),
    ]
}

fn microsoft_attack() -> String {
    let mut s = format!("{INITIAL} ");
    for i in 0..20 {
        s.push_str(&format!("%{}!s", i + 1));
    }
    for i in 20..40 {
        s.push_str(&format!("%{}!n", i + 1));
    }
    s.push('\n');
    s
}

async fn conversions_break_it(cx: &Cx<'_>, attack: &str) -> bool {
    if !cx.send_payload(attack).await.is_ok_and(|r| r.status == 500) {
        return false;
    }
    for control in controls(attack) {
        if cx.stopped()
            || !cx
                .send_payload(&control)
                .await
                .is_ok_and(|r| r.status != 500)
        {
            return false;
        }
    }
    true
}

pub struct FormatString;

impl ActiveRule for FormatString {
    fn id(&self) -> &'static str {
        "active/format-string"
    }
    fn name(&self) -> &'static str {
        "Format String Error"
    }
    fn zap_plugin_id(&self) -> u32 {
        30002
    }
    fn cwe(&self) -> u32 {
        134
    }
    fn wasc(&self) -> u32 {
        6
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
    if cx.stopped() || cx.base_response().status == 500 {
        return;
    }
    let param = cx.point().label();
    let Ok(initial) = cx.send_payload(INITIAL).await else {
        return;
    };
    if initial.status == 500 {
        return;
    }
    let attack = initial_attack();
    let Ok(resp) = cx.send_payload(&attack).await else {
        return;
    };
    if resp.status == 500 {
        if !conversions_break_it(cx, &attack).await {
            return;
        }
        let second = second_attack();
        let Ok(verify) = cx.send_payload(&second).await else {
            return;
        };
        let [plain, _] = controls(&second);
        let Ok(plain) = cx.send_payload(&plain).await else {
            return;
        };
        if verify.body.len() > plain.body.len() + 20 && verify.status == 200 {
            cx.report(
                ALERT
                    .raise(Some(param), "")
                    .payload(second)
                    .other_info(ERROR2),
                &verify,
            );
        } else {
            cx.report(
                ALERT
                    .raise(Some(param), "")
                    .payload(attack)
                    .other_info(ERROR1),
                &resp,
            );
        }
        return;
    }
    if cx.stopped() {
        return;
    }
    let ms = microsoft_attack();
    let Ok(resp) = cx.send_payload(&ms).await else {
        return;
    };
    if resp.status == 500 && conversions_break_it(cx, &ms).await {
        cx.report(
            ALERT.raise(Some(param), "").payload(ms).other_info(ERROR3),
            &resp,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{PointKind, PointOptions, points};
    use crate::policy::{Strength, Threshold};
    use crate::probe::{FakeProbe, Response};
    use crate::raw::target;

    fn resp(status: u16, body: &str) -> Response {
        Response::new(
            status,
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
            resp(200, "ok"),
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        FormatString.scan(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn conversion_crash_is_found() {
        let n = scan_rule(|v| {
            // Crashes only on real %n/%s conversions, not on a plain value or %%.
            if v.contains("%n%s") || v.contains("!n") {
                resp(500, "error")
            } else {
                resp(200, "ok")
            }
        })
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn plain_500_is_quiet() {
        // A server that 500s on any long value is not a format-string finding.
        let n = scan_rule(|v| {
            if v.len() > 10 {
                resp(500, "error")
            } else {
                resp(200, "ok")
            }
        })
        .await;
        assert_eq!(n, 0);
    }

    #[test]
    fn payloads() {
        assert!(initial_attack().starts_with("ZAP%n%s%n%s"));
        assert_eq!(second_attack(), "ZAP%x%x%x%x%x%x%x%x%x%x\n");
        assert!(microsoft_attack().ends_with("%40!n\n"));
    }
}
