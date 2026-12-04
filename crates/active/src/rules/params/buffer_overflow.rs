//! Buffer overflow.
//!
//! Ported from OWASP ZAP's `BufferOverflowScanRule` (zap-extensions
//! `ascanrules`, plugin 30001, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/params/buffer_overflow.rs` (Apache-2.0).
//!
//! Sends an over-long random value and treats a 500 with a closed connection as
//! a likely overflow. Intrusive (the large payload can crash the process).

use oxytalon_model::{Confidence, Severity};

use crate::probe::BoxFuture;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::util::rand_u64;

static ALERT: AlertDef = AlertDef {
    alert_ref: "30001",
    name: "Buffer Overflow",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 120,
    wasc: 7,
    description: "Buffer overflow errors are characterized by the overwriting of memory spaces of the background web \
        process, which should never have been modified. Overwriting values of the Instruction Pointer, Base Pointer \
        and other registers causes exceptions, segmentation faults, and other process errors to occur.",
    solution: "Rewrite the background program using proper return length checking. This will require a recompile of \
        the background executable.",
    references: &["https://owasp.org/www-community/attacks/Buffer_overflow_attack"],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

const OTHER: &str = "Potential Buffer Overflow. The script closed the connection and threw a 500 Internal Server Error.";
const CONNECTION_CLOSED: &str = "Connection: close";

fn random_letters(len: usize) -> String {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    (0..len)
        .map(|_| LETTERS[(rand_u64() % LETTERS.len() as u64) as usize] as char)
        .collect()
}

pub struct BufferOverflow;

impl ActiveRule for BufferOverflow {
    fn id(&self) -> &'static str {
        "active/buffer-overflow"
    }
    fn name(&self) -> &'static str {
        "Buffer Overflow"
    }
    fn zap_plugin_id(&self) -> u32 {
        30001
    }
    fn cwe(&self) -> u32 {
        120
    }
    fn wasc(&self) -> u32 {
        7
    }
    fn category(&self) -> Category {
        Category::Dos
    }
    fn intrusive(&self) -> bool {
        true
    }
    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }
    fn scope(&self) -> RuleScope {
        RuleScope::Param
    }
    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if cx.stopped() || cx.base_response().status == 500 {
                return;
            }
            let attack = random_letters(2100);
            let Ok(resp) = cx.send_payload(&attack).await else {
                return;
            };
            let head = resp.head_text().to_ascii_lowercase();
            if resp.status == 500 && head.contains("connection: close") {
                let f = ALERT
                    .raise(Some(cx.point().label()), CONNECTION_CLOSED)
                    .payload(attack)
                    .other_info(OTHER);
                cx.report(f, &resp);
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
        let base = Response::new(200, vec![], b"ok".to_vec());
        let cx = Cx::new(
            &probe,
            raw,
            base,
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        BufferOverflow.scan(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn overflow_crash_is_found() {
        let n = scan_rule(|v| {
            if v.len() > 2000 {
                Response::new(
                    500,
                    vec![("Connection".into(), "close".into())],
                    b"error".to_vec(),
                )
            } else {
                Response::new(200, vec![], b"ok".to_vec())
            }
        })
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn safe_app_is_quiet() {
        let n = scan_rule(|_| Response::new(200, vec![], b"ok".to_vec())).await;
        assert_eq!(n, 0);
    }

    #[test]
    fn letters_only() {
        let s = random_letters(2100);
        assert_eq!(s.len(), 2100);
        assert!(s.bytes().all(|b| b.is_ascii_alphabetic()));
    }
}
