//! Findings recorded by hand: what a person writes stands beside the
//! scanners' findings with its evidence found in the flow, an agent's word
//! waits for a person and never confirms, only findings written by hand can
//! be edited, and every change is in the audit log.

use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::agent::{Action, Outcome, Performed, PolicyMode};
use oxytalon_core::manual_finding::{EditFinding, RecordFinding};
use oxytalon_core::{Engine, EventKind, FindingFilter, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{
    CapturedMessage, Confidence, ErrorCode, HttpVersion, Location, NewFlow, Origin, Scheme, Scope,
    Severity, Tier,
};
use oxytalon_net::Resolver;
use oxytalon_store::{Finding, Store};

const BODY: &str = r#"{"order":7,"owner":"bob","total":12}"#;

fn flow(target: &str) -> NewFlow {
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: "shop.acme.test".into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: target.into(),
        request: CapturedMessage {
            head: format!("GET {target} HTTP/1.1\r\nHost: shop.acme.test\r\nX-User: alice\r\n\r\n")
                .into_bytes(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                BODY.len()
            )
            .into_bytes(),
            body: BODY.as_bytes().to_vec(),
            body_truncated: false,
            trailers: Vec::new(),
        }),
        status: Some(200),
        started_ms: oxytalon_store::now_ms(),
        ttfb_ms: Some(1),
        duration_ms: Some(2),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    }
}

fn engine(dir: &std::path::Path) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"host":"*.acme.test"}]}"#).unwrap();
    e.new_engagement(&me(), "acme", scope).unwrap();
    e
}

fn me() -> Origin {
    Origin::User("t".into())
}

fn agent() -> Origin {
    Origin::Agent("helper".into())
}

fn idor(flow: i64) -> RecordFinding {
    RecordFinding {
        flow,
        title: "Orders of other users can be read".into(),
        severity: "high".into(),
        description: "Alice reads Bob's order.".into(),
        cwe: Some(639),
        param: Some("id".into()),
        evidence: Some(r#""owner":"bob""#.into()),
        steps: vec!["Log in as alice".into(), "Ask for order 7".into()],
        ..Default::default()
    }
}

async fn add(e: &Arc<Engine>, r: RecordFinding) -> Result<Finding, oxytalon_model::Error> {
    match e.perform(&me(), Action::FindingAdd(Box::new(r))).await? {
        Performed::Done(o) => match o {
            Outcome::Finding(f) => Ok(*f),
            o => panic!("{o:?}"),
        },
        p => panic!("{p:?}"),
    }
}

async fn edit(e: &Arc<Engine>, c: EditFinding) -> Result<Finding, oxytalon_model::Error> {
    match e.perform(&me(), Action::FindingEdit(Box::new(c))).await? {
        Performed::Done(o) => match o {
            Outcome::Finding(f) => Ok(*f),
            o => panic!("{o:?}"),
        },
        p => panic!("{p:?}"),
    }
}

fn audited(e: &Engine, action: &str) -> usize {
    e.audit(100)
        .unwrap()
        .iter()
        .filter(|a| a.action == action)
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_records_and_edits_a_finding() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let id = e.record_flow(flow("/orders?id=7")).unwrap().0;
    let other = e.record_flow(flow("/orders?id=8")).unwrap().0;
    let mut events = e.subscribe();

    let mut r = idor(id);
    r.flows = vec![other, id];
    let f = add(&e, r.clone()).await.unwrap();
    assert_eq!(f.source, "manual");
    assert_eq!(f.check_id, "manual/orders-of-other-users-can-be-read");
    assert_eq!((f.severity, f.tier), (Severity::High, Tier::Confirmed));
    assert_eq!(f.confidence, Confidence::High);
    assert_eq!(
        (f.host.as_str(), f.param.as_deref()),
        ("shop.acme.test", Some("id"))
    );
    assert_eq!(f.evidence.location, Location::ResponseBody);
    let at = BODY.find("\"owner\"").unwrap() as u64;
    assert_eq!(f.evidence.start, Some(at));
    let mut flows = e
        .finding(f.id)
        .unwrap()
        .occurrences
        .iter()
        .map(|o| o.flow_id)
        .collect::<Vec<_>>();
    flows.sort_unstable();
    assert_eq!(flows, vec![id, other]);
    let ev = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let EventKind::FindingRaised { id, check_id, .. } = events.recv().await.unwrap().kind
                && check_id.starts_with("manual/")
            {
                break id;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(ev, f.id);

    // It shows how it was found, in the report too.
    let repro = e.reproduction(f.id, false).unwrap();
    assert_eq!(repro.steps, r.steps);

    // The same finding again is refused and names the one there is.
    let again = add(&e, idor(id)).await.unwrap_err();
    assert_eq!(again.code, ErrorCode::Conflict);
    assert!(
        again.message.contains(&format!("finding {}", f.id)),
        "{again}"
    );

    // Text in the request is found there; text that is nowhere is kept as
    // a person wrote it.
    let mut r = idor(id);
    r.title = "Trusts X-User".into();
    r.evidence = Some("X-User: alice".into());
    r.tier = Some("tentative".into());
    let g = add(&e, r.clone()).await.unwrap();
    assert_eq!(g.evidence.location, Location::RequestHead);
    assert_eq!((g.tier, g.confidence), (Tier::Tentative, Confidence::Low));
    // Copied from a view that lays the JSON out: kept as the message has it,
    // so that a retest finds it.
    r.title = "Seen laid out".into();
    r.evidence = Some("\"owner\": \"bob\",\n  \"total\": 12".into());
    let l = add(&e, r.clone()).await.unwrap();
    assert_eq!(
        (l.evidence.start, l.evidence.excerpt.as_str()),
        (Some(at), r#""owner":"bob","total":12"#)
    );
    r.title = "Seen by eye".into();
    r.evidence = Some("owner: bob".into());
    let h = add(&e, r).await.unwrap();
    assert_eq!(
        (h.evidence.start, h.evidence.excerpt.as_str()),
        (None, "owner: bob")
    );

    // Edits keep what they do not name, and what tells the finding apart.
    let c = EditFinding {
        id: f.id,
        title: Some("IDOR on orders".into()),
        severity: Some("critical".into()),
        cwe: Some(0),
        tier: Some("likely".into()),
        ..Default::default()
    };
    let f2 = edit(&e, c).await.unwrap();
    assert_eq!(f2.title, "IDOR on orders");
    assert_eq!((f2.severity, f2.tier), (Severity::Critical, Tier::Likely));
    assert_eq!(f2.taxonomy.cwe, None);
    assert_eq!((f2.check_id, f2.description), (f.check_id, f.description));
    assert!(
        edit(
            &e,
            EditFinding {
                id: f.id,
                ..Default::default()
            }
        )
        .await
        .is_err()
    );

    assert_eq!(audited(&e, "finding.create"), 4);
    assert_eq!(audited(&e, "finding.update"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_findings_store_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let id = e.record_flow(flow("/orders?id=7")).unwrap().0;
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    let scan = e.findings(&FindingFilter::default()).unwrap();
    assert!(!scan.is_empty(), "the passive checks raise something");

    let bad = |f: &dyn Fn(&mut RecordFinding)| {
        let mut r = idor(id);
        f(&mut r);
        r
    };
    for r in [
        bad(&|r| r.flow = 999),
        bad(&|r| r.title = " ".into()),
        bad(&|r| r.title = "a\nb".into()),
        bad(&|r| r.severity = "awful".into()),
        bad(&|r| r.severity = String::new()),
        bad(&|r| r.tier = Some("refuted".into())),
        bad(&|r| r.flows = vec![999]),
        bad(&|r| r.steps = vec!["x".into(); 51]),
    ] {
        assert!(add(&e, r.clone()).await.is_err(), "{r:?}");
    }
    assert_eq!(
        e.findings(&FindingFilter::default()).unwrap().len(),
        scan.len()
    );
    assert_eq!(audited(&e, "finding.create"), 0);

    // A scanner's finding is the record of what a check saw.
    let c = EditFinding {
        id: scan[0].id,
        severity: Some("info".into()),
        ..Default::default()
    };
    assert_eq!(
        edit(&e, c).await.unwrap_err().code,
        ErrorCode::InvalidArgument
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agents_finding_waits_and_never_confirms() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let id = e.record_flow(flow("/orders?id=7")).unwrap().0;
    let manual = |e: &Engine| {
        e.findings(&FindingFilter::default())
            .unwrap()
            .into_iter()
            .filter(|f| f.source == "manual")
            .collect::<Vec<_>>()
    };

    // Made-up evidence and a confirmed tier are refused before a person is
    // asked.
    let mut r = idor(id);
    r.evidence = Some("root:x:0:0".into());
    let made_up = e
        .perform(&agent(), Action::FindingAdd(Box::new(r)))
        .await
        .unwrap_err();
    assert!(made_up.message.contains("not in flow"), "{made_up}");
    let mut r = idor(id);
    r.tier = Some("confirmed".into());
    assert!(
        e.perform(&agent(), Action::FindingAdd(Box::new(r)))
            .await
            .is_err()
    );
    assert!(e.approvals(false).is_empty());

    let Performed::Pending(a) = e
        .perform(&agent(), Action::FindingAdd(Box::new(idor(id))))
        .await
        .unwrap()
    else {
        panic!("expected approval")
    };
    assert!(a.summary.contains("high finding"), "{}", a.summary);
    assert!(manual(&e).is_empty());
    e.approve(&me(), a.id).await.unwrap();
    let f = manual(&e).remove(0);
    assert_eq!((f.tier, f.confidence), (Tier::Likely, Confidence::Medium));

    // Rewriting one asks even when the policy lets agents run.
    e.set_agent_policy(&me(), Some(PolicyMode::Auto), None)
        .unwrap();
    let c = EditFinding {
        id: f.id,
        severity: Some("info".into()),
        ..Default::default()
    };
    assert!(matches!(
        e.perform(&agent(), Action::FindingEdit(Box::new(c)))
            .await
            .unwrap(),
        Performed::Pending(_)
    ));
    assert_eq!(manual(&e)[0].severity, Severity::High);
}
