//! False-positive suppression through the engine: a "suppress similar" rule
//! built from a finding, an agent's rules held for approval with nothing
//! changed before it, saved rules hiding stored and new findings (still
//! listed, refuted), and removing them giving the findings their tier back.

use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::agent::{Action, Performed};
use oxytalon_core::{Engine, EventKind, FindingFilter, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope, Tier};
use oxytalon_net::Resolver;
use oxytalon_store::{Store, SuppressAction};

fn flow(host: &str, target: &str) -> NewFlow {
    let body = "<html><body>hello</body></html>";
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: host.into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: target.into(),
        request: CapturedMessage {
            head: format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes(),
            body: body.as_bytes().to_vec(),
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

/// The finding of `check` on `host`.
fn finding(e: &Engine, check: &str, host: &str) -> oxytalon_store::Finding {
    e.findings(&FindingFilter::default())
        .unwrap()
        .into_iter()
        .find(|f| f.check_id == check && f.host == host)
        .unwrap_or_else(|| panic!("no {check} finding on {host}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rules_hide_findings_like_a_false_positive_and_give_them_back() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.record_flow(flow("www.acme.test", "/")).unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    let csp = finding(&e, "csp", "www.acme.test");
    let tier = csp.tier;
    assert_ne!(tier, Tier::Refuted);

    // "Suppress similar": the check on this host, nothing saved.
    let s = e.suggest_suppress_rule(csp.id).unwrap();
    assert_eq!(s.rule.check.as_deref(), Some("csp"));
    assert_eq!(s.rule.host.as_deref(), Some("www.acme.test"));
    assert_eq!(s.rule.action, SuppressAction::Hide);
    assert_eq!(s.test.finding_ids, vec![csp.id]);
    assert!(e.suppress_rules().unwrap().rules.is_empty());

    // An agent's rules wait for a person; nothing changes before.
    let mut rule = s.rule.clone();
    rule.host = Some("*.acme.test".into());
    let agent = Origin::Agent("triage".into());
    let r = e
        .perform(&agent, Action::SuppressRulesSet(vec![rule.clone()]))
        .await
        .unwrap();
    let Performed::Pending(a) = r else {
        panic!("expected approval")
    };
    assert_eq!(a.action, "findings.suppress.set");
    assert!(a.summary.contains("check=csp"), "{}", a.summary);
    assert_eq!(finding(&e, "csp", "www.acme.test").tier, tier);
    let mut events = e.subscribe();
    let decided = e.approve(&me(), a.id).await.unwrap();
    assert!(decided.outcome.unwrap().ok);
    let f = finding(&e, "csp", "www.acme.test");
    assert_eq!(f.tier, Tier::Refuted, "{:?}", f.tier_note);
    assert_eq!(f.suppressed_by.as_deref(), Some(rule.id.as_str()));
    let changed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(ev) = events.recv().await
                && matches!(ev.kind, EventKind::SuppressRulesChanged)
            {
                return ev;
            }
        }
    })
    .await
    .expect("an event");
    assert_eq!(changed.actor, agent.to_string());
    let audit = serde_json::to_string(&e.audit(50).unwrap()).unwrap();
    assert!(audit.contains("findings.suppress.set"), "{audit}");

    // A finding the rule matches later is suppressed as it is recorded;
    // refuted findings stay listed.
    e.record_flow(flow("api.acme.test", "/")).unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    let other = finding(&e, "csp", "api.acme.test");
    assert_eq!(other.tier, Tier::Refuted);
    let listed = e.findings(&FindingFilter::default()).unwrap();
    assert!(listed.iter().any(|f| f.id == other.id));
    let shown = e
        .findings(&FindingFilter {
            tiers: vec![Tier::Tentative, Tier::Likely, Tier::Confirmed],
            ..FindingFilter::default()
        })
        .unwrap();
    assert!(!shown.iter().any(|f| f.check_id == "csp"));
    let detail = e.finding(other.id).unwrap();
    assert_eq!(
        detail.verifications[0].verifier,
        format!("suppress:{}", rule.id)
    );

    // Removing the rule gives both their tier back.
    let back = e.set_suppress_rules(&me(), Vec::new()).unwrap();
    assert_eq!(back.applied.unwrap().restored, 2);
    assert_eq!(finding(&e, "csp", "www.acme.test").tier, tier);
    assert_eq!(finding(&e, "csp", "api.acme.test").suppressed_by, None);
}
