//! Server-side code injection (PHP, ASP).
//!
//! Ported from OWASP ZAP's `CodeInjectionScanRule` (zap-extensions `ascanrules`,
//! plugin 90019, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/injection/code_injection.rs` (Apache-2.0).
//!
//! PHP payloads print a token assembled from `chr()` calls (so a plain
//! reflection of the payload does not match); ASP payloads multiply two random
//! numbers whose product must appear.

use oxytalon_model::{Confidence, Severity};

use super::super::common::point;
use crate::probe::BoxFuture;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::util::rand_u64;
use crate::verify::{ComputeOp, Proof, ProofKind};

const DESCRIPTION: &str = "A code injection may be possible including custom code that will be evaluated by the scripting engine.";
const SOLUTION: &str = "Do not trust client side input, even if there is client side validation in place.\n\
    In general, type check all data on the server side and escape all data received from the client.\n\
    Avoid the use of eval() functions combined with user input data.";
const REFERENCES: &[&str] = &[
    "https://cwe.mitre.org/data/definitions/94.html",
    "https://owasp.org/www-community/attacks/Direct_Dynamic_Code_Evaluation_Eval%20Injection",
];

static PHP_ALERT: AlertDef = AlertDef {
    alert_ref: "90019-1",
    name: "Server Side Code Injection - PHP Code Injection",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 94,
    wasc: 20,
    description: DESCRIPTION,
    solution: SOLUTION,
    references: REFERENCES,
};

static ASP_ALERT: AlertDef = AlertDef {
    alert_ref: "90019-2",
    name: "Server Side Code Injection - ASP Code Injection",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 94,
    wasc: 20,
    description: DESCRIPTION,
    solution: SOLUTION,
    references: REFERENCES,
};

static ALERTS: [&AlertDef; 2] = [&PHP_ALERT, &ASP_ALERT];

const PHP_CONTROL_TOKEN: &str = "zap_token";
const PHP_TOKEN: &str =
    "chr(122).chr(97).chr(112).chr(95).chr(116).chr(111).chr(107).chr(101).chr(110)";

fn php_payloads() -> [String; 5] {
    [
        format!("\";print({PHP_TOKEN});$var=\""),
        format!("';print({PHP_TOKEN});$var='"),
        format!("${{@print({PHP_TOKEN})}}"),
        format!("${{@print({PHP_TOKEN})}}\\"),
        format!(";print({PHP_TOKEN});"),
    ]
}

const ASP_PAYLOADS: [&str; 3] = [
    "\"+response.write({0}*{1})+\"",
    "'+response.write({0}*{1})+'",
    "response.write({0}*{1})",
];

const MAX_VALUE: u64 = 999_998;

fn asp_payload(template: &str, n1: u64, n2: u64) -> String {
    template
        .replace("{0}", &n1.to_string())
        .replace("{1}", &n2.to_string())
}

fn random_value() -> u64 {
    rand_u64() % MAX_VALUE + 1
}

pub struct CodeInjection;

impl ActiveRule for CodeInjection {
    fn id(&self) -> &'static str {
        "active/code-injection"
    }
    fn name(&self) -> &'static str {
        "Server Side Code Injection"
    }
    fn zap_plugin_id(&self) -> u32 {
        90019
    }
    fn cwe(&self) -> u32 {
        94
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
            if test_php(cx).await || cx.stopped() {
                return;
            }
            test_asp(cx).await;
        })
    }
}

async fn test_php(cx: &Cx<'_>) -> bool {
    let (param, _) = point(cx);
    for payload in php_payloads() {
        if cx.stopped() {
            break;
        }
        let Ok(resp) = cx.send_payload(&payload).await else {
            continue;
        };
        if resp.body_str().contains(PHP_CONTROL_TOKEN) {
            cx.report(
                PHP_ALERT
                    .raise(Some(param), PHP_CONTROL_TOKEN)
                    .payload(payload),
                &resp,
            );
            return true;
        }
    }
    false
}

async fn test_asp(cx: &Cx<'_>) -> bool {
    let (param, _) = point(cx);
    let (n1, n2) = (random_value(), random_value());
    let evidence = (n1 * n2).to_string();
    for template in ASP_PAYLOADS {
        if cx.stopped() {
            break;
        }
        let payload = asp_payload(template, n1, n2);
        let Ok(resp) = cx.send_payload(&payload).await else {
            continue;
        };
        if resp.body_str().contains(&evidence) {
            // Confirm with a fresh product the detector never sent: a page that
            // reflects the payload shows `response.write(x*y)`, not the result.
            // The verifier picks its own numbers, so `{0}`/`{1}` become its
            // `{a}`/`{b}` placeholders.
            let proof_template = template.replace("{0}", "{a}").replace("{1}", "{b}");
            let proof = Proof::new(ProofKind::Computed {
                template: proof_template,
                op: ComputeOp::Multiply,
                delimiter: String::new(),
            });
            cx.report(
                ASP_ALERT
                    .raise(Some(param), evidence)
                    .payload(payload)
                    .proof(proof),
                &resp,
            );
            return true;
        }
    }
    false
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
        let cx = Cx::new(
            &probe,
            raw,
            html("ok"),
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        CodeInjection.scan(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn php_eval_is_found() {
        // Vulnerable PHP eval: the chr() expression is evaluated and printed.
        let n = scan_rule(|v| {
            if v.contains("print(chr(122)") {
                html("<p>out: zap_token</p>")
            } else {
                html("<p>ok</p>")
            }
        })
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn asp_eval_is_found() {
        let n = scan_rule(|v| {
            if let Some(expr) = v
                .split("response.write(")
                .nth(1)
                .and_then(|s| s.split(')').next())
                && let Some((a, b)) = expr.split_once('*')
                && let (Ok(a), Ok(b)) = (a.parse::<u64>(), b.parse::<u64>())
            {
                return html(&format!("<p>{}</p>", a * b));
            }
            html("<p>ok</p>")
        })
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn safe_app_is_quiet() {
        let n = scan_rule(|v| html(&format!("<p>{v}</p>"))).await;
        assert_eq!(n, 0);
    }

    #[test]
    fn payloads() {
        assert!(
            php_payloads()
                .iter()
                .all(|p| !p.contains(PHP_CONTROL_TOKEN))
        );
        assert_eq!(
            asp_payload(ASP_PAYLOADS[1], 268327, 513977),
            "'+response.write(268327*513977)+'"
        );
        for _ in 0..100 {
            assert!((1..=MAX_VALUE).contains(&random_value()));
        }
    }
}
