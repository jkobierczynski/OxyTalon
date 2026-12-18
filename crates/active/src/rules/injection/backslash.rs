//! Backslash Powered Scanner: find server-side injection without known
//! payloads or error messages, by watching whether the server *parses* the
//! input rather than only storing or echoing it.
//!
//! OxyTalon's own rule, not a ZAP port. It follows the technique James Kettle
//! published in 2016 as "Backslash Powered Scanning"
//! (<https://portswigger.net/research/backslash-powered-scanning-hunting-unknown-vulnerability-classes>);
//! the code is OxyTalon's. The differential logic is in
//! [`crate::backslash`]; this file drives it through the scanner's probe and
//! turns a signal into a finding with a boolean proof the verification engine
//! re-runs.

use oxytalon_model::{Confidence, Severity};

use crate::backslash::{self, Backslash, Options, Role, Step};
use crate::policy::Strength;
use crate::probe::{BoxFuture, Response};
use crate::rule::{ActiveRule, AlertDef, Category, Cx, Finding, seen};
use oxytalon_verify::{Proof, ProofKind};

const DESC: &str = "The value is treated as code rather than data: a syntax-breaking input changed the \
    server's answer while an equivalent but inert input did not, and did so consistently. This is how \
    server-side injection shows up before any payload or error message is known — the exact class (SQL, a \
    template engine, an expression language, a shell or another parser) still has to be pinned down.";
const SOLN: &str = "Treat the value as data, not code. Use parameterised queries or the parser's safe \
    binding API, and reject or escape input at the boundary of whatever context consumes it.";
const REFS: &[&str] = &[
    "https://portswigger.net/research/backslash-powered-scanning-hunting-unknown-vulnerability-classes",
    "https://cwe.mitre.org/data/definitions/20.html",
];

static ALERT: AlertDef = AlertDef {
    // OxyTalon's own rule: no ZAP alert reference.
    alert_ref: "0",
    name: "Server-side injection (backslash-powered differential)",
    severity: Severity::Medium,
    // Low until a context-narrowing family pins the class (a later PR).
    confidence: Confidence::Low,
    cwe: 20,
    wasc: 20,
    description: DESC,
    solution: SOLN,
    references: REFS,
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// The rule.
pub struct BackslashPowered;

impl ActiveRule for BackslashPowered {
    fn id(&self) -> &'static str {
        "active/backslash"
    }

    fn name(&self) -> &'static str {
        ALERT.name
    }

    fn zap_plugin_id(&self) -> u32 {
        // OxyTalon's own rule, no ZAP equivalent. A private-range id (ZAP's own
        // ids stay well below this), distinct from directory_browsing's 0.
        1_000_001
    }

    fn cwe(&self) -> u32 {
        ALERT.cwe
    }

    fn wasc(&self) -> u32 {
        ALERT.wasc
    }

    fn category(&self) -> Category {
        Category::Injection
    }

    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }

    fn max_requests(&self) -> Option<u64> {
        // The worst case: the full narrowing set (run from Medium up).
        Some(Backslash::planned(options_for(Strength::Medium)) as u64)
    }

    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()> {
        Box::pin(async move { run(cx).await })
    }
}

/// A boolean proof that re-runs the differential of the family that fired: the
/// inert input (the "true" side, the control suffix) must answer like the
/// baseline and the syntax-breaking input (the "false" side, the break suffix)
/// must differ. `{a}`/`{b}` are fresh numbers the verifier fills in, so each
/// round carries its own marker; they sit before the suffix, so only the
/// suffix decides whether the input breaks the surrounding syntax. The engine
/// fills in the point and the original value from the finding, and injects
/// escaped as this rule does.
fn boolean_proof(original: &str, payload: &str, break_suffix: &str, control_suffix: &str) -> Proof {
    let true_template = format!("{original}{{a}}{{b}}{control_suffix}");
    let false_template = format!("{original}{{a}}{{b}}{break_suffix}");
    let mut p = Proof::new(ProofKind::Boolean {
        true_template,
        false_template,
    });
    p.payload = Some(payload.to_string());
    p
}

/// The family set for a strength: Low runs the core backslash pair only; from
/// Medium up the context-narrowing families (single/double quote, markup) are
/// added, so the finding can pin the class and rise to High confidence.
fn options_for(strength: Strength) -> Options {
    let families = if strength >= Strength::Medium {
        backslash::NARROWING
    } else {
        backslash::CORE
    };
    Options {
        families,
        ..Options::default()
    }
}

async fn run(cx: &Cx<'_>) {
    let original = cx.point().value.clone();
    let mut bp = Backslash::new(&original, options_for(cx.strength()));
    // Keep each probe's response so the finding can cite the real exchanges.
    let mut responses: Vec<(Role, Response)> = Vec::new();

    while let Step::Send(probe) = bp.step() {
        if cx.stopped() {
            bp.abort("the scan was stopped");
            break;
        }
        match cx.send_payload(&probe.value).await {
            Ok(resp) => {
                bp.record(probe.id, seen(&resp));
                responses.push((probe.role, resp));
            }
            Err(_) => {
                bp.abort("a probe did not get an answer");
                break;
            }
        }
    }

    let report = bp.report();
    if !report.signal {
        return;
    }

    // The evidence is the strongest pair, i.e. the last of each role sent.
    let last = |role: Role| {
        responses
            .iter()
            .rev()
            .find(|(r, _)| *r == role)
            .map(|(_, resp)| resp)
    };
    let (Some(break_resp), Some(control_resp)) = (last(Role::Break), last(Role::Control)) else {
        return;
    };

    let payload = report.break_value.clone().unwrap_or_default();
    // A narrowing family pinned the context: name it and trust it more.
    let confidence = if report.confident {
        Confidence::High
    } else {
        Confidence::Low
    };
    let mut finding: Finding = ALERT
        .raise(Some(cx.point().label()), report.note.clone())
        .payload(payload.clone())
        .confidence(confidence);
    if !report.families.is_empty() {
        finding = finding.other_info(format!("families: {}", report.families.join(", ")));
    }

    if let (Some(break_suffix), Some(control_suffix)) =
        (report.proof_break_suffix, report.proof_control_suffix)
    {
        let proof = boolean_proof(&original, &payload, break_suffix, control_suffix);
        if proof.check().is_ok() {
            finding = finding.proof(proof);
        }
    }

    // Cite the control exchange too, so both halves of the pair are kept.
    if let Some(id) = control_resp.flow_id
        && !finding.evidence_flow_ids.contains(&id)
    {
        finding.evidence_flow_ids.push(id);
    }

    cx.report(finding, break_resp);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{PointOptions, points};
    use crate::policy::{Strength, Threshold};
    use crate::probe::{BoxFuture, ProbeError};
    use std::sync::Mutex;

    /// A fake probe that answers each request from a closure over the value it
    /// carries at the query parameter `q`.
    struct Fake<F>(F);

    impl<F: Fn(&str) -> Response + Send + Sync> crate::probe::Probe for Fake<F> {
        fn send<'a>(&'a self, raw: &'a [u8]) -> BoxFuture<'a, Result<Response, ProbeError>> {
            let line = String::from_utf8_lossy(raw);
            // The decoded value of q=... on the request line.
            let value = line
                .split_whitespace()
                .nth(1)
                .and_then(|t| t.split("q=").nth(1))
                .map(percent_decode)
                .unwrap_or_default();
            let mut resp = self.0(&value);
            resp.request = raw.to_vec();
            Box::pin(async move { Ok(resp) })
        }
    }

    fn percent_decode(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%'
                && i + 2 < b.len()
                && let Ok(byte) = u8::from_str_radix(&s[i + 1..i + 3], 16)
            {
                out.push(byte);
                i += 3;
                continue;
            }
            out.push(b[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn ok(body: &str) -> Response {
        Response::new(200, vec![], body.as_bytes().to_vec())
    }

    async fn scan_with(answer: impl Fn(&str) -> Response + Send + Sync) -> Vec<Finding> {
        let probe = Fake(answer);
        let base = b"GET /search?q=widget HTTP/1.1\r\nHost: lab\r\n\r\n".to_vec();
        let pts = points(&base, &PointOptions::default());
        let point = pts
            .into_iter()
            .find(|p| p.label() == "query:q")
            .expect("a query point");
        let base_resp = ok("Results: apple, pear, plum");
        let cx = Cx::new(
            &probe,
            base,
            base_resp,
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        run(&cx).await;
        cx.take_findings()
    }

    /// A server that parses the value inside a quoted string: an odd number of
    /// trailing backslashes breaks the query; an even number is inert. It never
    /// echoes the value.
    fn parsing(value: &str) -> Response {
        let trailing = value.bytes().rev().take_while(|&b| b == b'\\').count();
        if trailing % 2 == 1 {
            let mut r = Response::new(500, vec![], b"Internal Server Error".to_vec());
            r.status_line = "HTTP/1.1 500 Internal Server Error".into();
            r
        } else {
            ok("Results: apple, pear, plum")
        }
    }

    #[tokio::test]
    async fn a_parsing_endpoint_is_reported_with_a_boolean_proof() {
        let findings = scan_with(parsing).await;
        assert_eq!(findings.len(), 1, "a parsing endpoint must be reported");
        let f = &findings[0];
        assert_eq!(f.alert.cwe, 20);
        assert_eq!(f.param.as_deref(), Some("query:q"));
        assert!(matches!(
            f.proof.as_ref().map(|p| &p.kind),
            Some(ProofKind::Boolean { .. })
        ));
        // The proof must validate.
        assert!(f.proof.as_ref().unwrap().check().is_ok());
    }

    /// A single-quoted-string parser: a lone trailing backslash or a lone
    /// single quote breaks it; doubled ones are inert. It never echoes.
    fn single_quote(value: &str) -> Response {
        let bs = value.bytes().rev().take_while(|&b| b == b'\\').count();
        let sq = value.bytes().rev().take_while(|&b| b == b'\'').count();
        if bs % 2 == 1 || sq % 2 == 1 {
            let mut r = Response::new(500, vec![], b"SQL error: unterminated string".to_vec());
            r.status_line = "HTTP/1.1 500 Internal Server Error".into();
            r
        } else {
            ok("Results: apple, pear, plum")
        }
    }

    #[tokio::test]
    async fn a_narrowing_family_pins_the_class_and_raises_confidence() {
        // scan_with drives the rule at Medium strength, so the narrowing
        // families run and the single-quote one fires.
        let findings = scan_with(single_quote).await;
        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        assert_eq!(f.confidence, Confidence::High, "the class was pinned");
        let info = f.other_info.as_deref().unwrap_or("");
        assert!(info.contains("backslash"), "{info}");
        assert!(info.contains("single-quote"), "{info}");
        // The payload backing the boolean proof is still the backslash pair.
        assert!(f.payload.ends_with('\\'));
        assert!(f.proof.as_ref().unwrap().check().is_ok());
    }

    #[tokio::test]
    async fn an_echoing_endpoint_is_not_reported() {
        let findings = scan_with(|v| ok(&format!("You searched for {v}. 12 results."))).await;
        assert!(findings.is_empty(), "a pure echo must not be reported");
    }

    #[tokio::test]
    async fn a_static_catch_all_is_not_reported() {
        let findings = scan_with(|_| ok("Welcome to the shop")).await;
        assert!(findings.is_empty());
    }

    #[tokio::test]
    async fn an_unstable_endpoint_is_not_reported() {
        let n = Mutex::new(0u32);
        let findings = scan_with(move |_| {
            let mut g = n.lock().unwrap();
            *g += 1;
            ok(&format!("banner {} {}", *g, "x".repeat(*g as usize * 40)))
        })
        .await;
        assert!(findings.is_empty(), "a noisy endpoint must be skipped");
    }
}
