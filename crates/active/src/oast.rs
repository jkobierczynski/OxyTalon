//! Out-of-band application security testing (OAST) for active rules, kept
//! I/O-free. The active crate only defines the shape a rule talks to; the
//! daemon (`crates/core`) adapts the real callback listener or interactsh
//! client (`crates/oast`) to it. When a project has no OAST configured the
//! handle is absent and out-of-band rules skip their checks.
//!
//! A rule mints a [`OastProbe`], puts its URL (or bare host) into a payload,
//! sends it, and looks for a callback two ways: an immediate [`Oast::poll`]
//! after sending, and — because a callback can arrive after the rule has
//! finished — a [`Cx::watch_oast`](crate::rule::Cx::watch_oast) that the engine
//! sweeps once at the end of the scan.

use crate::probe::BoxFuture;

/// A freshly minted callback target. A callback to it is out-of-band evidence
/// that the target fetched attacker-chosen input.
#[derive(Debug, Clone)]
pub struct OastProbe {
    /// The correlation id, a DNS-safe `[a-z0-9]` string.
    pub id: String,
    /// The full callback URL to drop into URL-like payloads.
    pub url: String,
    /// The callback host, for payloads that only control a host name.
    pub host: String,
    /// Whether [`host`](Self::host) carries the correlation id (false for a
    /// self-hosted listener in path mode, where only [`url`](Self::url) does).
    pub host_carries_id: bool,
}

/// The protocol a callback arrived over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OastHitKind {
    Http,
    Dns,
    Smtp,
    Other(String),
}

impl OastHitKind {
    pub fn as_str(&self) -> &str {
        match self {
            OastHitKind::Http => "http",
            OastHitKind::Dns => "dns",
            OastHitKind::Smtp => "smtp",
            OastHitKind::Other(s) => s,
        }
    }
}

/// One received interaction. The raw bytes are attacker-side and untrusted, so
/// they are deliberately not carried here: a hit means only "a callback to this
/// probe arrived", which is the evidence a rule needs.
#[derive(Debug, Clone)]
pub struct OastHit {
    pub kind: OastHitKind,
    /// The address the callback came from, when the backend knows it.
    pub remote_addr: Option<String>,
}

/// The OAST capability handed to rules through [`Cx`](crate::rule::Cx).
/// Implemented in the daemon over the real backend; a fake stands in for tests.
pub trait Oast: Send + Sync {
    /// Mint a fresh callback target.
    fn register(&self) -> BoxFuture<'_, Result<OastProbe, String>>;
    /// Interactions seen for `probe` since the last poll, each returned once.
    fn poll<'a>(&'a self, probe: &'a OastProbe) -> BoxFuture<'a, Result<Vec<OastHit>, String>>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Strength, Threshold};
    use crate::probe::{FakeProbe, Response};
    use crate::rule::{AlertDef, Cx};
    use oxytalon_model::{Confidence, Severity};

    static ALERT: AlertDef = AlertDef {
        alert_ref: "test",
        name: "Test out-of-band",
        severity: Severity::High,
        confidence: Confidence::High,
        cwe: 0,
        wasc: 0,
        description: "",
        solution: "",
        references: &[],
    };

    /// A fake OAST backend: hands out a fixed probe and returns the hits it was
    /// built with when polled.
    struct FakeOast {
        hits: Vec<OastHit>,
    }

    impl Oast for FakeOast {
        fn register(&self) -> BoxFuture<'_, Result<OastProbe, String>> {
            Box::pin(async {
                Ok(OastProbe {
                    id: "abc123".into(),
                    url: "http://abc123.oast.test".into(),
                    host: "abc123.oast.test".into(),
                    host_carries_id: true,
                })
            })
        }
        fn poll<'a>(
            &'a self,
            _probe: &'a OastProbe,
        ) -> BoxFuture<'a, Result<Vec<OastHit>, String>> {
            Box::pin(async { Ok(self.hits.clone()) })
        }
    }

    fn cx_with<'a>(
        probe: &'a FakeProbe,
        oast: Option<&'a dyn Oast>,
        threshold: Threshold,
    ) -> Cx<'a> {
        Cx::new(
            probe,
            b"GET / HTTP/1.1\r\nHost: h\r\n\r\n".to_vec(),
            Response::new(200, vec![], Vec::new()),
            None,
            Strength::Medium,
            threshold,
        )
        .with_oast(oast)
    }

    #[test]
    fn oast_is_none_unless_attached() {
        let probe = FakeProbe::new(|_| Ok(Response::new(200, vec![], Vec::new())));
        let cx = cx_with(&probe, None, Threshold::Low);
        assert!(cx.oast().is_none());
    }

    #[tokio::test]
    async fn register_and_poll_round_trip() {
        let probe = FakeProbe::new(|_| Ok(Response::new(200, vec![], Vec::new())));
        let oast = FakeOast {
            hits: vec![OastHit {
                kind: OastHitKind::Dns,
                remote_addr: Some("203.0.113.9".into()),
            }],
        };
        let cx = cx_with(&probe, Some(&oast), Threshold::Low);
        let handle = cx.oast().expect("attached");
        let p = handle.register().await.unwrap();
        assert_eq!(p.id, "abc123");
        assert!(p.host_carries_id);
        let hits = handle.poll(&p).await.unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].kind, OastHitKind::Dns);
    }

    #[tokio::test]
    async fn watch_is_kept_and_drained() {
        let probe = FakeProbe::new(|_| Ok(Response::new(200, vec![], Vec::new())));
        let oast = FakeOast { hits: vec![] };
        let cx = cx_with(&probe, Some(&oast), Threshold::Low);
        let p = cx.oast().unwrap().register().await.unwrap();
        let resp = Response::new(200, vec![], Vec::new());
        cx.watch_oast(p, ALERT.raise(None, "evidence"), &resp);
        let watches = cx.take_oob_watches();
        assert_eq!(watches.len(), 1);
        assert_eq!(watches[0].0.id, "abc123");
        // Draining empties the registry.
        assert!(cx.take_oob_watches().is_empty());
    }

    #[tokio::test]
    async fn watch_below_threshold_is_dropped() {
        let probe = FakeProbe::new(|_| Ok(Response::new(200, vec![], Vec::new())));
        let oast = FakeOast { hits: vec![] };
        // High threshold, a Low-confidence finding: counted, not watched.
        let cx = cx_with(&probe, Some(&oast), Threshold::High);
        let p = cx.oast().unwrap().register().await.unwrap();
        let resp = Response::new(200, vec![], Vec::new());
        let low = ALERT.raise(None, "evidence").confidence(Confidence::Low);
        cx.watch_oast(p, low, &resp);
        assert!(cx.take_oob_watches().is_empty());
        assert_eq!(cx.below_threshold(), 1);
    }
}
