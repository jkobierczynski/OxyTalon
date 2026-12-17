//! XPath injection.
//!
//! Ported from OWASP ZAP's `XpathInjectionScanRule` (zap-extensions
//! `ascanrules`, plugin 90021, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/params/xpath_injection.rs` (Apache-2.0).
//!
//! An error-based check (the default XPath error list) plus a boolean
//! differential (brainproxy's own, not in ZAP): an always-true and always-false
//! comparison that, read as plain data, give the same page but, built into an
//! XPath predicate, keep or change it. A pair that passes is confirmed with one
//! SQL cannot evaluate (`count(/*)`), so SQL injection, which reads the first
//! pair the same way, does not raise this rule.

use oxytalon_model::{Confidence, Severity};

use super::super::common::{Differential, Kept, by_strength};
use crate::policy::Strength;
use crate::probe::BoxFuture;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::verify::{Proof, ProofKind};

static ALERT: AlertDef = AlertDef {
    alert_ref: "90021",
    name: "XPath Injection",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 643,
    wasc: 39,
    description: "XPath Injection is an attack technique used to exploit applications that construct XPath (XML Path Language) \
        queries from user-supplied input to query or navigate XML documents. The syntax of XPath bears some \
        resemblance to an SQL query, and it is possible to form SQL-like queries on an XML document using XPath. If an \
        application uses run-time XPath query construction, embedding unsafe user input into the query, it may be \
        possible for the attacker to inject data into the query such that the newly formed query will be parsed in a \
        way differing from the programmer's intention.",
    solution: "Use parameterized XPath queries (e.g. using XQuery). This will help ensure separation between data plane and \
        control plane. Properly validate user input. Reject data where appropriate, filter where appropriate and \
        escape where appropriate. Make sure input that will be used in XPath queries is safe in that context.",
    references: &[
        "https://owasp.org/www-community/attacks/XPATH_Injection",
        "https://owasp.org/www-community/attacks/Blind_XPath_Injection",
        "https://cwe.mitre.org/data/definitions/643.html",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// Payloads able to generate an explicit XML error.
const XPATH_PAYLOADS: [&str; 3] = ["\"'", "<!--", "]]>"];

/// XPath errors (from the W3AF XPath injection plugin).
const DEFAULT_ERRORS: [&str; 29] = [
    "XPathException",
    "MS.Internal.Xml.",
    "Unknown error in XPath",
    "org.apache.xpath.XPath",
    "A closing bracket expected in",
    "An operand in Union Expression does not produce a node-set",
    "Cannot convert expression to a number",
    "Document Axis does not allow any context Location Steps",
    "Empty Path Expression",
    "Empty Relative Location Path",
    "Empty Union Expression",
    "Expected ')' in",
    "Expected node test or name specification after axis operator",
    "Incompatible XPath key",
    "Incorrect Variable Binding",
    "libxml2 library function failed",
    "libxml2",
    "xmlsec library function",
    "xmlsec",
    "error '80004005'",
    "A document must contain exactly one root element.",
    "<font face=\"Arial\" size=2>Expression must evaluate to a node-set.",
    "Expected token '\\]'",
    "<p>msxml4.dll</font>",
    "<p>msxml3.dll</font>",
    "4005 Notes error: Query is not understandable",
    "SimpleXMLElement::xpath()",
    "xmlXPathEval: evaluation failed",
    "Expression must evaluate to a node-set.",
];

/// The always-true and always-false values for `orig` closed with `quote`
/// (none: a number), joined with `op` (`and` or `or`).
fn pair(orig: &str, quote: &str, op: &str) -> (String, String) {
    let q = quote;
    (
        format!("{orig}{q} {op} {q}1{q}={q}1"),
        format!("{orig}{q} {op} {q}1{q}={q}2"),
    )
}

/// The XPath-only pair confirming `pair`: whether the document has a root element.
fn xpath_pair(orig: &str, quote: &str, op: &str) -> (String, String) {
    let q = quote;
    let rest = if op == "and" {
        format!("{q}1{q}={q}1")
    } else {
        format!("{q}1{q}={q}2")
    };
    (
        format!("{orig}{q} {op} count(/*)=1 {op} {rest}"),
        format!("{orig}{q} {op} count(/*)=0 {op} {rest}"),
    )
}

/// The quotes and operators to try, by strength: single quotes, then double quotes and numbers.
fn pairs(orig: &str, strength: Strength) -> Vec<(&'static str, &'static str)> {
    let numeric = !orig.is_empty() && orig.parse::<f64>().is_ok();
    let mut quotes = vec!["'"];
    if by_strength(strength, [false, true, true, true]) {
        quotes.push("\"");
        if numeric || by_strength(strength, [false, false, true, true]) {
            quotes.push("");
        }
    }
    quotes
        .into_iter()
        .flat_map(|q| ["and", "or"].map(|op| (q, op)))
        .collect()
}

fn boolean_info(t: &str, f: &str, xt: &str, kept: Kept) -> String {
    let how = match kept {
        Kept::ByTrue => "kept the original page and the FALSE one",
        Kept::ByFalse => "changed the original page and the FALSE one",
    };
    format!(
        "The TRUE condition [{t}] {how} [{f}] did the opposite, and so did the XPath-only [{xt}], so the value is \
         evaluated as part of an XPath expression. Taken as plain values, the two would give the same page; in SQL, \
         the XPath-only pair is a syntax error both ways."
    )
}

/// The first error found in `response` that is not in `original`.
fn new_error(response: &str, original: &str) -> Option<&'static str> {
    DEFAULT_ERRORS
        .into_iter()
        .find(|e| response.contains(e) && !original.contains(e))
}

pub struct XpathInjection;

impl ActiveRule for XpathInjection {
    fn id(&self) -> &'static str {
        "active/xpath-injection"
    }
    fn name(&self) -> &'static str {
        "XPath Injection"
    }
    fn zap_plugin_id(&self) -> u32 {
        90021
    }
    fn cwe(&self) -> u32 {
        643
    }
    fn wasc(&self) -> u32 {
        39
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
    for payload in XPATH_PAYLOADS {
        if let Ok(resp) = cx.send_payload(payload).await
            && let Some(error) = new_error(resp.body_str(), &original)
        {
            let mut proof = Proof::new(ProofKind::Error {
                signatures: vec![regex::escape(error)],
            });
            proof.payload = Some(payload.to_string());
            let mut f = ALERT
                .raise(Some(cx.point().label()), error)
                .payload(payload);
            if proof.check().is_ok() {
                f = f.proof(proof);
            }
            cx.report(f, &resp);
            return;
        }
        if cx.stopped() {
            return;
        }
    }
    let Some(diff) = Differential::new(cx).await else {
        return;
    };
    let orig = cx.point().value.clone();
    for (q, op) in pairs(&orig, cx.strength()) {
        if cx.stopped() {
            return;
        }
        let (t, f) = pair(&orig, q, op);
        let Some((kept, _)) = diff.test(&t, &f).await else {
            continue;
        };
        if cx.stopped() {
            return;
        }
        // SQL, which reads the first pair the same way, stops here.
        let (xt, xf) = xpath_pair(&orig, q, op);
        if let Some((xkept, resp)) = diff.test(&xt, &xf).await
            && xkept == kept
        {
            let finding = ALERT
                .raise(Some(cx.point().label()), "")
                .payload(xt.clone())
                .confidence(Confidence::Medium)
                .other_info(boolean_info(&t, &f, &xt, kept));
            cx.report(finding, &resp);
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

    fn html(status: u16, body: &str) -> Response {
        Response::new(
            status,
            vec![("Content-Type".into(), "text/html".into())],
            body.as_bytes().to_vec(),
        )
    }

    async fn scan_rule(
        answer: impl Fn(&str) -> Response + Send + Sync + 'static,
        base_body: &str,
    ) -> usize {
        let raw = b"GET /s?name=bob HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let pts = points(&raw, &PointOptions::default());
        let point = pts
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap();
        let probe = FakeProbe::new(move |raw| {
            let t = target(raw);
            let v = t.split("name=").nth(1).unwrap_or("");
            Ok(answer(&crate::encode::url_decode(v)))
        });
        let base = html(200, base_body);
        let cx = Cx::new(
            &probe,
            raw,
            base,
            Some(point),
            Strength::High,
            Threshold::Low,
        );
        run(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn error_based_is_found() {
        let n = scan_rule(
            |v| {
                if v.contains('\'') || v.contains("<!--") || v.contains("]]>") {
                    html(
                        500,
                        "Warning: SimpleXMLElement::xpath(): Invalid expression",
                    )
                } else {
                    html(200, "results")
                }
            },
            "results",
        )
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn safe_app_is_quiet() {
        let n = scan_rule(
            |v| html(200, &format!("<p>You searched for {v}</p>")),
            "<p>You searched for bob</p>",
        )
        .await;
        assert_eq!(n, 0);
    }

    #[test]
    fn errors_new_to_the_response() {
        assert_eq!(
            new_error("Warning: SimpleXMLElement::xpath(): Invalid expression", ""),
            Some("SimpleXMLElement::xpath()")
        );
        assert_eq!(new_error("libxml2 error", "powered by libxml2"), None);
    }

    #[test]
    fn boolean_pairs() {
        assert_eq!(
            pair("2", "'", "and"),
            ("2' and '1'='1".into(), "2' and '1'='2".into())
        );
        assert_eq!(pair("2", "", "or"), ("2 or 1=1".into(), "2 or 1=2".into()));
        assert_eq!(xpath_pair("2", "", "and").1, "2 and count(/*)=0 and 1=1");
        assert_eq!(pairs("bob", Strength::Low).len(), 2);
        assert_eq!(pairs("2", Strength::Medium).len(), 6);
        assert_eq!(pairs("bob", Strength::High).len(), 6);
    }
}
