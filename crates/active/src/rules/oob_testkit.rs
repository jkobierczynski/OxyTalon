//! Test harness for the out-of-band (OAST) active rules: a fake OAST backend
//! that mints sequential probes and can fire a callback, plus runners that
//! drive a param- or page-scoped rule and return its findings, the probes left
//! for the end-of-scan sweep, and the requests that were sent.

use std::sync::Mutex;

use crate::oast::{Oast, OastHit, OastHitKind, OastProbe};
use crate::points::{PointKind, PointOptions, points};
use crate::policy::{Strength, Threshold};
use crate::probe::{BoxFuture, FakeProbe, Response};
use crate::rule::{ActiveRule, Cx, Finding};

/// A fake OAST backend. Each `register` mints a fresh probe; `poll` reports a
/// callback for every probe when `fire` is set.
pub(crate) struct FakeOast {
    next: Mutex<u32>,
    fire: bool,
    kind: OastHitKind,
}

impl FakeOast {
    pub(crate) fn new(fire: bool) -> Self {
        Self {
            next: Mutex::new(0),
            fire,
            kind: OastHitKind::Dns,
        }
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
    fn poll<'a>(&'a self, _probe: &'a OastProbe) -> BoxFuture<'a, Result<Vec<OastHit>, String>> {
        let hits = if self.fire {
            vec![OastHit {
                kind: self.kind.clone(),
                remote_addr: Some("203.0.113.9".into()),
            }]
        } else {
            vec![]
        };
        Box::pin(async move { Ok(hits) })
    }
}

fn get(path_query: &str) -> Vec<u8> {
    format!("GET {path_query} HTTP/1.1\r\nHost: h\r\nUser-Agent: test\r\n\r\n").into_bytes()
}

/// Drive a param-scoped OAST rule against the first query insertion point of
/// `GET path_query`. Returns (findings, sweep watches, requests sent).
pub(crate) async fn run_param_oob(
    rule: &dyn ActiveRule,
    path_query: &str,
    fire: bool,
) -> (Vec<Finding>, Vec<(OastProbe, Finding)>, Vec<String>) {
    let raw = get(path_query);
    let point = points(&raw, &PointOptions::default())
        .into_iter()
        .find(|p| p.kind == PointKind::Query)
        .expect("a query insertion point");
    let probe = FakeProbe::new(|_| Ok(Response::new(200, vec![], Vec::new())));
    let oast = FakeOast::new(fire);
    let cx = Cx::new(
        &probe,
        raw,
        Response::new(200, vec![], Vec::new()),
        Some(point),
        Strength::Medium,
        Threshold::Low,
    )
    .with_oast(Some(&oast));
    rule.scan(&cx).await;
    (
        cx.take_findings(),
        cx.take_oob_watches(),
        probe.sent_strings(),
    )
}

/// Drive a page/host-scoped OAST rule for `GET path_query`. Returns (findings,
/// sweep watches, requests sent).
pub(crate) async fn run_page_oob(
    rule: &dyn ActiveRule,
    path_query: &str,
    fire: bool,
) -> (Vec<Finding>, Vec<(OastProbe, Finding)>, Vec<String>) {
    let raw = get(path_query);
    let probe = FakeProbe::new(|_| Ok(Response::new(200, vec![], Vec::new())));
    let oast = FakeOast::new(fire);
    let cx = Cx::new(
        &probe,
        raw,
        Response::new(200, vec![], Vec::new()),
        None,
        Strength::Medium,
        Threshold::Low,
    )
    .with_oast(Some(&oast));
    rule.scan(&cx).await;
    (
        cx.take_findings(),
        cx.take_oob_watches(),
        probe.sent_strings(),
    )
}
