//! The Highlighter & Extractor: rules run on every scanned flow, colour it
//! (apart from the person's own highlight), keep the values they match and,
//! when asked, raise informational findings. In scope only; rule changes
//! are audited, an agent's change waits for approval, and the module
//! switch stops it.

use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::agent::{Action, Performed};
use oxytalon_core::{Engine, FindingFilter, SystemScopeSource};
use oxytalon_highlight::{Part, Rule};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{ExtractQuery, FlowMark, Store};

fn flow(host: &str, target: &str, body: &str) -> NewFlow {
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

fn row(e: &Engine, id: i64) -> oxytalon_store::FlowSummary {
    e.query_flows(&format!("id={id}"), 1, None, false)
        .unwrap()
        .flows
        .remove(0)
}

fn values(e: &Engine, rule: &str) -> Vec<String> {
    let rules = [rule.to_string()];
    e.extracts(&ExtractQuery {
        rules: &rules,
        limit: 100,
        ..Default::default()
    })
    .unwrap()
    .into_iter()
    .map(|v| v.value)
    .collect()
}

const LEAKY: &str = r#"<html>Contact ops@acme.test. Backend 10.0.0.7.
<script>var key = "AKIAABCDEFGHIJKLMNOP";</script></html>"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_default_rules_colour_flows_and_keep_values() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let leaky = e.record_flow(flow("www.acme.test", "/a", LEAKY)).unwrap().0;
    let plain = e
        .record_flow(flow("www.acme.test", "/b", "<html>hello</html>"))
        .unwrap()
        .0;
    // Out of scope: never looked at.
    let other = e.record_flow(flow("other.test", "/c", LEAKY)).unwrap().0;
    assert!(e.passive_idle(Duration::from_secs(10)).await);

    let r = row(&e, leaky);
    assert_eq!(r.auto_highlight.as_deref(), Some("red"));
    for id in ["email", "internal-ip", "aws-access-key"] {
        assert!(
            r.extracts.contains(&id.to_string()),
            "{id}: {:?}",
            r.extracts
        );
    }
    assert_eq!(values(&e, "email"), ["ops@acme.test"]);
    assert_eq!(values(&e, "internal-ip"), ["10.0.0.7"]);
    assert_eq!(row(&e, plain).auto_highlight, None);
    assert_eq!(row(&e, other).auto_highlight, None);
    assert!(row(&e, other).extracts.is_empty());

    // The query language finds them.
    let found = e
        .query_flows(r#"extract~",email,""#, 10, None, false)
        .unwrap()
        .flows;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, leaky);

    // The person's own highlight is kept apart and never overwritten.
    e.mark_flows(
        &me(),
        &[leaky],
        &FlowMark {
            highlight: Some("blue".into()),
            comment: None,
        },
    )
    .unwrap();
    e.rescan_passive(&me(), 1000, true).unwrap();
    let r = row(&e, leaky);
    assert_eq!(r.highlight.as_deref(), Some("blue"));
    assert_eq!(r.auto_highlight.as_deref(), Some("red"));
    // Rescans replace, never add.
    assert_eq!(values(&e, "email"), ["ops@acme.test"]);

    // No findings unless a rule asks for them.
    let raised = e
        .findings(&FindingFilter {
            source: Some("highlight".into()),
            ..Default::default()
        })
        .unwrap();
    assert!(raised.is_empty());
}

fn custom(id: &str, regex: &str, color: Option<&str>, finding: bool) -> Rule {
    Rule {
        id: id.into(),
        name: format!("Rule {id}"),
        group: "Lab".into(),
        part: Part::ResponseBody,
        regex: regex.into(),
        capture: 0,
        color: color.map(Into::into),
        when: None,
        finding,
        enabled: true,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_rules_filters_findings_and_audit() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    // The project starts with the defaults, not stored.
    let r = e.highlight_rules().unwrap();
    assert!(r.defaults);
    assert_eq!(r.rules, oxytalon_highlight::defaults());

    let mut admin = custom("admin-panel", r"(?i)admin panel", Some("green"), true);
    admin.when = Some("path~/admin".into());
    let set = e
        .set_highlight_rules(
            &me(),
            vec![admin, custom("build", r"build-\d+", None, false)],
        )
        .unwrap();
    assert!(!set.defaults);
    let audit = e.audit(50).unwrap();
    let entry = audit
        .iter()
        .find(|a| a.action == "highlight.rules.set")
        .unwrap();
    assert_eq!(entry.actor, "user:t");

    let hit = e
        .record_flow(flow("www.acme.test", "/admin/", "Admin Panel build-42"))
        .unwrap()
        .0;
    // `when` keeps the rule off other paths.
    let miss = e
        .record_flow(flow("www.acme.test", "/blog/", "admin panel build-43"))
        .unwrap()
        .0;
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    let r = row(&e, hit);
    assert_eq!(r.auto_highlight.as_deref(), Some("green"));
    assert_eq!(r.extracts, ["admin-panel", "build"]);
    let r = row(&e, miss);
    assert_eq!(r.auto_highlight, None);
    assert_eq!(r.extracts, ["build"]);
    let mut builds = values(&e, "build");
    builds.sort();
    assert_eq!(builds, ["build-42", "build-43"]);

    // The rule with `finding` raised one informational finding.
    let raised = e
        .findings(&FindingFilter {
            source: Some("highlight".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(raised.len(), 1, "{raised:?}");
    assert_eq!(raised[0].check_id, "highlight/admin-panel");
    assert_eq!(raised[0].severity, oxytalon_model::Severity::Info);

    // A test runs rules on a stored flow without storing anything.
    let t = e
        .test_highlight_rules(&[custom("blog", "blog", Some("pink"), false)], miss)
        .unwrap();
    assert!(t.matched.rules.is_empty(), "the body has no 'blog'");
    let t = e
        .test_highlight_rules(&[custom("panel", "panel", Some("pink"), false)], miss)
        .unwrap();
    assert_eq!(t.matched.color, Some("pink"));
    assert!(values(&e, "panel").is_empty());

    // Bad rules are refused and change nothing.
    let bad = e
        .set_highlight_rules(&me(), vec![custom("x", "(", None, false)])
        .unwrap_err();
    assert_eq!(bad.code, oxytalon_model::ErrorCode::InvalidArgument);
    let mut bad_when = custom("y", "y", None, false);
    bad_when.when = Some("nosuchfield:1".into());
    assert!(e.set_highlight_rules(&me(), vec![bad_when]).is_err());
    assert_eq!(e.highlight_rules().unwrap().rules.len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_changes_rules_only_with_approval_and_the_module_switch_stops_it() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let agent = Origin::Agent("hl".into());
    let rules = vec![custom("token", r"tok_[a-z]+", Some("orange"), false)];
    let r = e
        .perform(&agent, Action::HighlightRulesSet(rules))
        .await
        .unwrap();
    let Performed::Pending(a) = r else {
        panic!("expected approval")
    };
    assert_eq!(a.action, "highlight.rules.set");
    assert!(a.summary.contains("token"), "{}", a.summary);
    assert!(e.highlight_rules().unwrap().defaults, "nothing changed yet");
    let decided = e.approve(&me(), a.id).await.unwrap();
    assert!(decided.outcome.unwrap().ok);
    assert_eq!(e.highlight_rules().unwrap().rules[0].id, "token");

    // Module off: nothing is matched, and rules cannot be changed.
    e.set_module_enabled(&me(), "highlighter", false).unwrap();
    let id = e
        .record_flow(flow("www.acme.test", "/t", "tok_abc"))
        .unwrap()
        .0;
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    assert!(row(&e, id).extracts.is_empty());
    let off = e.set_highlight_rules(&me(), Vec::new()).unwrap_err();
    assert_eq!(off.code, oxytalon_model::ErrorCode::PermissionDenied);

    // On again: new flows are matched.
    e.set_module_enabled(&me(), "highlighter", true).unwrap();
    let id = e
        .record_flow(flow("www.acme.test", "/t2", "tok_def"))
        .unwrap()
        .0;
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    assert_eq!(row(&e, id).auto_highlight.as_deref(), Some("orange"));
    assert_eq!(values(&e, "token"), ["tok_def"]);
}
