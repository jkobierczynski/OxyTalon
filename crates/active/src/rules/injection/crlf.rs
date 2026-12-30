//! CRLF / HTTP response-splitting injection.
//!
//! Ported from OWASP ZAP's `CrlfInjectionScanRule` (zap-extensions `ascanrules`,
//! plugin 40003, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/crlf_injection.rs` (Apache-2.0).
//!
//! Injects a `Set-Cookie` header after a CRLF and looks for it in the response
//! head: a reflected header means the parameter can split the response.

use oxytalon_model::{Confidence, Severity};

use crate::probe::BoxFuture;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::util::rand_u64;
use crate::verify::{Proof, ProofKind};

static ALERT: AlertDef = AlertDef {
    alert_ref: "40003",
    name: "CRLF Injection",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 113,
    wasc: 25,
    description: "Cookie can be set via CRLF injection. It may also be possible to set arbitrary HTTP response \
        headers. In addition, by carefully crafting the injected response using cross-site script, cache poisoning \
        vulnerability may also exist.",
    solution: "Type check the submitted parameter carefully. Do not allow CRLF to be injected by filtering CRLF.",
    references: &[
        "https://owasp.org/www-community/vulnerabilities/CRLF_Injection",
        "https://cwe.mitre.org/data/definitions/113.html",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

fn uuid_like() -> String {
    let a = rand_u64();
    let b = rand_u64();
    format!(
        "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
        a >> 32,
        (a >> 16) & 0xffff,
        a & 0xfff,
        (b >> 48) & 0x3fff | 0x8000,
        b & 0xffff_ffff_ffff
    )
}

/// How to re-test a CRLF split independently: the winning attack with a fresh
/// canary in place of the marker, which must come back as a `Set-Cookie` line
/// in the response head. A value the detector never sent, so a cached or
/// static echo of the original marker cannot pass it.
fn crlf_proof(attack: &str, marker: &str, evidence: &str) -> Option<Proof> {
    const CANARY_MARKER: &str = "Tamper={canary}";
    let template = attack.replacen(marker, CANARY_MARKER, 1);
    if !template.contains(CANARY_MARKER) {
        return None;
    }
    let mut p = Proof::new(ProofKind::Reflection {
        template,
        marker: CANARY_MARKER.to_string(),
        stored: false,
    });
    p.payload = Some(attack.to_string());
    p.evidence = Some(evidence.to_string());
    p.check().ok().map(|()| p)
}

pub struct CrlfInjection;

impl ActiveRule for CrlfInjection {
    fn id(&self) -> &'static str {
        "active/crlf-injection"
    }
    fn name(&self) -> &'static str {
        "CRLF Injection"
    }
    fn zap_plugin_id(&self) -> u32 {
        40003
    }
    fn cwe(&self) -> u32 {
        113
    }
    fn wasc(&self) -> u32 {
        25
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
            let marker = format!("Tamper={}", uuid_like());
            let cookie = format!("Set-cookie: {marker}");
            let attacks = [
                cookie.clone(),
                format!("any\r\n{cookie}"),
                format!("any?\r\n{cookie}"),
                format!("any\n{cookie}"),
                format!("any?\n{cookie}"),
                format!("any\r\n{cookie}\r\n"),
                format!("any?\r\n{cookie}\r\n"),
            ];
            let needle = format!("\nset-cookie: {}", marker.to_ascii_lowercase());
            for attack in attacks {
                if cx.stopped() {
                    return;
                }
                let Ok(resp) = cx.send_payload(&attack).await else {
                    continue;
                };
                let head = resp.head_text();
                if let Some(i) = head.to_ascii_lowercase().find(&needle) {
                    let evidence = head[i + 1..i + needle.len()].to_string();
                    let finding = ALERT
                        .raise(Some(cx.point().label()), evidence.clone())
                        .payload(attack.clone())
                        .confidence(Confidence::Medium);
                    let finding = match crlf_proof(&attack, &marker, &evidence) {
                        Some(p) => finding.proof(p),
                        None => finding,
                    };
                    cx.report(finding, &resp);
                    return;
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

    fn with_headers(headers: Vec<(String, String)>) -> Response {
        Response::new(200, headers, b"ok".to_vec())
    }

    async fn scan_rule(reflect_header: bool) -> usize {
        let raw = b"GET /r?url=next HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let point = points(&raw, &PointOptions::default())
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap();
        let probe = FakeProbe::new(move |raw| {
            let t = target(raw);
            let v = crate::encode::url_decode(t.split("url=").nth(1).unwrap_or(""));
            // Vulnerable: the server decodes the value and splits it into header lines,
            // emitting any line after a CRLF as its own header.
            let mut headers = vec![("Location".to_string(), String::new())];
            if reflect_header {
                for line in v.split(['\r', '\n']).filter(|l| !l.is_empty()) {
                    if let Some((k, val)) = line.split_once(": ") {
                        headers.push((k.to_string(), val.to_string()));
                    } else {
                        headers[0].1 = line.to_string();
                    }
                }
            } else {
                headers[0].1 = v.replace(['\r', '\n'], "");
            }
            Ok(with_headers(headers))
        });
        let cx = Cx::new(
            &probe,
            raw,
            with_headers(vec![]),
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        CrlfInjection.scan(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn header_injection_is_found() {
        assert_eq!(scan_rule(true).await, 1);
    }

    #[tokio::test]
    async fn stripped_crlf_is_quiet() {
        assert_eq!(scan_rule(false).await, 0);
    }

    #[test]
    fn uuid_shape() {
        let u = uuid_like();
        assert_eq!(u.len(), 36);
        assert_eq!(u.as_bytes()[14], b'4');
    }
}
