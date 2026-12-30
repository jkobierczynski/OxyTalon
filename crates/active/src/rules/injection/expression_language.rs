//! Expression Language (EL) injection.
//!
//! Ported from OWASP ZAP's `ExpressionLanguageInjectionScanRule` (zap-extensions
//! `ascanrulesBeta`, plugin 90025, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/params/expression_language.rs` (Apache-2.0).
//!
//! Sends `${a+b}` with two random six-digit numbers whose sum the page does not
//! already show; the sum in the answer means an expression language (JSP EL,
//! Spring, OGNL) evaluated the input.

use oxytalon_model::{Confidence, Severity};

use crate::probe::BoxFuture;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::util::rand_u64;
use crate::verify::{ComputeOp, Proof, ProofKind};

static ALERT: AlertDef = AlertDef {
    alert_ref: "90025",
    name: "Expression Language Injection",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 917,
    wasc: 20,
    description: "The software constructs all or part of an expression language (EL) statement using \
        externally-influenced input from an upstream component, but it does not neutralize or incorrectly \
        neutralizes special elements that could modify the intended EL statement before it is executed. This can \
        expose the application to EL injection, which can lead to information disclosure or code execution.",
    solution: "Perform data validation against untrusted input and ensure that output encoding is applied when data \
        arrives on the EL layer, so that no metacharacter is found by the interpreter within the user content before \
        evaluation. The most obvious patterns to detect include ${ and #{.",
    references: &[
        "https://owasp.org/www-community/vulnerabilities/Expression_Language_Injection",
        "https://cwe.mitre.org/data/definitions/917.html",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

fn big() -> u64 {
    100_000 + rand_u64() % 900_000
}

fn operands(page: &str) -> (u64, u64) {
    let mut pair = (big(), big());
    for _ in 0..1000 {
        if !page.contains(&(pair.0 + pair.1).to_string()) {
            break;
        }
        pair = (big(), big());
    }
    pair
}

pub struct ExpressionLanguage;

impl ActiveRule for ExpressionLanguage {
    fn id(&self) -> &'static str {
        "active/expression-language"
    }
    fn name(&self) -> &'static str {
        "Expression Language Injection"
    }
    fn zap_plugin_id(&self) -> u32 {
        90025
    }
    fn cwe(&self) -> u32 {
        917
    }
    fn wasc(&self) -> u32 {
        20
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
            let (a, b) = operands(cx.base_response().body_str());
            let payload = format!("${{{a}+{b}}}");
            let sum = (a + b).to_string();
            let Ok(resp) = cx.send_payload(&payload).await else {
                return;
            };
            if resp.body_str().contains(&sum) {
                // Confirm with a fresh sum the detector never sent: a page that
                // only reflects the payload shows `${x+y}`, not the total. The
                // template's `{a}`/`{b}` are the verifier's placeholders, so the
                // literal braces stay single (no `format!`).
                let proof = Proof::new(ProofKind::Computed {
                    template: "${{a}+{b}}".to_string(),
                    op: ComputeOp::Add,
                    delimiter: String::new(),
                });
                cx.report(
                    ALERT
                        .raise(Some(cx.point().label()), sum)
                        .payload(payload)
                        .proof(proof),
                    &resp,
                );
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

    async fn scan_rule(eval: bool) -> usize {
        let raw = b"GET /el?name=bob HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let point = points(&raw, &PointOptions::default())
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap();
        let probe = FakeProbe::new(move |raw| {
            let t = target(raw);
            let v = crate::encode::url_decode(t.split("name=").nth(1).unwrap_or(""));
            let shown = if eval {
                if let Some(inner) = v.strip_prefix("${").and_then(|r| r.strip_suffix('}')) {
                    match inner
                        .split_once('+')
                        .map(|(a, b)| (a.parse::<u64>(), b.parse::<u64>()))
                    {
                        Some((Ok(a), Ok(b))) => (a + b).to_string(),
                        _ => v.clone(),
                    }
                } else {
                    v.clone()
                }
            } else {
                v.clone()
            };
            Ok(html(&format!("<p>Hello {shown}</p>")))
        });
        let cx = Cx::new(
            &probe,
            raw,
            html("<p>Hello bob</p>"),
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        ExpressionLanguage.scan(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn evaluated_input_is_found() {
        assert_eq!(scan_rule(true).await, 1);
    }

    #[tokio::test]
    async fn echoed_input_is_quiet() {
        assert_eq!(scan_rule(false).await, 0);
    }

    #[test]
    fn operands_avoid_the_page() {
        let (a, b) = operands("nothing");
        assert!((100_000..1_000_000).contains(&a) && (100_000..1_000_000).contains(&b));
    }
}
