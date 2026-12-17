//! Server-Side Request Forgery (SSRF), out-of-band.
//!
//! Ported from OWASP ZAP's `SsrfScanRule` (zap-extensions `ascanrulesBeta`,
//! plugin 40046, Apache License 2.0). The rule puts a unique out-of-band
//! callback URL (from the project's OAST backend) into a parameter; if the
//! server fetches it, the callback that arrives is proof the parameter drives a
//! server-side request. Each insertion point gets its own URL, so a callback
//! names the vulnerable parameter.
//!
//! Needs OAST configured (`oxytalon oast configure`); with none, the rule does
//! nothing. The callback can land after the rule has sent its payloads, so a
//! probe that has not called back yet is handed to the engine's end-of-scan
//! sweep via [`Cx::watch_oast`](crate::rule::Cx::watch_oast).

use oxytalon_model::{Confidence, Severity};

use crate::oast::{OastHit, OastProbe};
use crate::probe::BoxFuture;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, Finding, RuleScope};

const DESCRIPTION: &str = "The application made a server-side request to a URL taken from this parameter. An \
    attacker who controls it can make the server reach internal services, cloud metadata endpoints or arbitrary \
    hosts, and sometimes read the response (Server-Side Request Forgery).";
const SOLUTION: &str = "Do not build server-side requests from untrusted input. Use an allow list of permitted \
    hosts or URLs, resolve and check the address before connecting (reject loopback, link-local and internal \
    ranges), and do not follow redirects to disallowed hosts.";
const REFERENCES: &[&str] = &[
    "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
    "https://cwe.mitre.org/data/definitions/918.html",
];

static ALERT: AlertDef = AlertDef {
    alert_ref: "40046",
    name: "Server Side Request Forgery",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 918,
    wasc: 20,
    description: DESCRIPTION,
    solution: SOLUTION,
    references: REFERENCES,
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// A one-line note of the protocols a callback arrived over, sorted and unique.
fn kinds_note(hits: &[OastHit]) -> String {
    let mut kinds: Vec<&str> = hits.iter().map(|h| h.kind.as_str()).collect();
    kinds.sort_unstable();
    kinds.dedup();
    format!("out-of-band callback received ({})", kinds.join(", "))
}

/// The finding for this point and probe, before any callback note.
fn finding_for(label: &str, probe: &OastProbe) -> Finding {
    ALERT
        .raise(Some(label.to_string()), probe.url.clone())
        .payload(probe.url.clone())
        .other_info(format!(
            "The parameter was set to an out-of-band URL ({}) minted for this scan.",
            probe.url
        ))
}

async fn scan(cx: &Cx<'_>) {
    let Some(oast) = cx.oast() else {
        return;
    };
    if cx.stopped() {
        return;
    }
    let Ok(probe) = oast.register().await else {
        return;
    };

    // The full callback URL, and — when the host carries the id — a
    // scheme-relative form for sinks that take a bare host.
    let mut payloads = vec![probe.url.clone()];
    if probe.host_carries_id {
        payloads.push(format!("//{}", probe.host));
    }
    let label = cx.point().label();
    let mut last = None;
    for payload in &payloads {
        if cx.stopped() {
            return;
        }
        if let Ok(resp) = cx.send_payload_raw(payload).await {
            last = Some(resp);
        }
    }
    let Some(resp) = last else {
        return;
    };

    // A callback may already be in; otherwise watch for a late one.
    match oast.poll(&probe).await {
        Ok(hits) if !hits.is_empty() => {
            let finding = finding_for(&label, &probe).other_info(format!(
                "The parameter was set to an out-of-band URL ({}) minted for this scan. {}",
                probe.url,
                kinds_note(&hits)
            ));
            let finding = match crate::rules::common::oob_proof(&probe, &probe.url) {
                Some(p) => finding.proof_raw(p),
                None => finding,
            };
            cx.report(finding, &resp);
        }
        _ => cx.watch_oast(probe.clone(), finding_for(&label, &probe), &resp),
    }
}

pub struct Ssrf;

impl ActiveRule for Ssrf {
    fn id(&self) -> &'static str {
        "active/ssrf"
    }
    fn name(&self) -> &'static str {
        "Server Side Request Forgery"
    }
    fn zap_plugin_id(&self) -> u32 {
        40046
    }
    fn cwe(&self) -> u32 {
        918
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
    fn needs_oast(&self) -> bool {
        true
    }
    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()> {
        Box::pin(scan(cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oast::{Oast, OastHitKind};
    use crate::points::{PointKind, PointOptions, points};
    use crate::policy::{Strength, Threshold};
    use crate::probe::{FakeProbe, ProbeError, Response};
    use std::sync::Mutex;

    /// A fake OAST backend: mints sequential probes and reports a callback for
    /// any probe id it was told fired.
    struct FakeOast {
        next: Mutex<u32>,
        fired: Mutex<Vec<String>>,
        kind: OastHitKind,
    }

    impl FakeOast {
        fn new(kind: OastHitKind) -> Self {
            Self {
                next: Mutex::new(0),
                fired: Mutex::new(Vec::new()),
                kind,
            }
        }
        fn fire(&self, id: &str) {
            self.fired.lock().unwrap().push(id.to_string());
        }
    }

    impl Oast for FakeOast {
        fn register(&self) -> BoxFuture<'_, Result<OastProbe, String>> {
            let mut n = self.next.lock().unwrap();
            *n += 1;
            let id = format!("probe{n:02}");
            Box::pin(async move {
                Ok(OastProbe {
                    url: format!("http://{id}.oast.test"),
                    host: format!("{id}.oast.test"),
                    host_carries_id: true,
                    id,
                })
            })
        }
        fn poll<'a>(&'a self, probe: &'a OastProbe) -> BoxFuture<'a, Result<Vec<OastHit>, String>> {
            let hit = self.fired.lock().unwrap().contains(&probe.id);
            let kind = self.kind.clone();
            Box::pin(async move {
                Ok(if hit {
                    vec![OastHit {
                        kind,
                        remote_addr: Some("198.51.100.7".into()),
                    }]
                } else {
                    vec![]
                })
            })
        }
    }

    fn get(path: &str) -> Vec<u8> {
        format!("GET {path} HTTP/1.1\r\nHost: h\r\n\r\n").into_bytes()
    }

    fn query_point(raw: &[u8]) -> crate::points::InsertionPoint {
        points(raw, &PointOptions::default())
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap()
    }

    async fn run(
        oast: &dyn Oast,
        answer: impl Fn(&[u8]) -> Result<Response, ProbeError> + Send + Sync + 'static,
    ) -> (Vec<Finding>, Vec<(OastProbe, Finding)>) {
        let raw = get("/fetch?url=http://example.test/img");
        let point = query_point(&raw);
        let probe = FakeProbe::new(answer);
        let cx = Cx::new(
            &probe,
            raw,
            Response::new(200, vec![], Vec::new()),
            Some(point),
            Strength::Medium,
            Threshold::Low,
        )
        .with_oast(Some(oast));
        Ssrf.scan(&cx).await;
        (cx.take_findings(), cx.take_oob_watches())
    }

    #[tokio::test]
    async fn immediate_callback_is_reported() {
        let oast = FakeOast::new(OastHitKind::Http);
        // The server fetches the URL, so the first minted probe calls back.
        oast.fire("probe01");
        let (findings, watches) = run(&oast, |_| Ok(Response::new(200, vec![], Vec::new()))).await;
        assert_eq!(findings.len(), 1, "a callback should be reported");
        assert!(watches.is_empty(), "nothing left to sweep");
        assert_eq!(findings[0].confidence, Confidence::High);
        assert!(findings[0].other_info.as_deref().unwrap().contains("http"));
    }

    #[tokio::test]
    async fn no_callback_leaves_a_watch() {
        let oast = FakeOast::new(OastHitKind::Http);
        let (findings, watches) = run(&oast, |_| Ok(Response::new(200, vec![], Vec::new()))).await;
        assert!(findings.is_empty());
        assert_eq!(
            watches.len(),
            1,
            "the probe is left for the end-of-scan sweep"
        );
        assert_eq!(watches[0].1.confidence, Confidence::High);
    }

    #[tokio::test]
    async fn no_oast_does_nothing() {
        let raw = get("/fetch?url=http://example.test/img");
        let point = query_point(&raw);
        let sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let s2 = sent.clone();
        let probe = FakeProbe::new(move |_| {
            s2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Response::new(200, vec![], Vec::new()))
        });
        let cx = Cx::new(
            &probe,
            raw,
            Response::new(200, vec![], Vec::new()),
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        Ssrf.scan(&cx).await;
        assert!(cx.take_findings().is_empty());
        assert!(cx.take_oob_watches().is_empty());
        assert_eq!(
            sent.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no OAST configured: the rule sends nothing"
        );
    }
}
