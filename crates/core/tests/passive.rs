//! The passive scanner in the engine: recorded flows are checked after
//! storage, only when they have a response and are in scope; findings are
//! de-duplicated; rescans are idempotent; checks can be turned off; triage
//! by agents goes through the approval queue; reports render.

use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::agent::{Action, Outcome, Performed};
use oxytalon_core::{Engine, FindingFilter, ReportFormat, SystemScopeSource};
use oxytalon_http::stored;
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, FindingStatus, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;

const IP: &str = "93.184.216.34";

fn flow(host: &str, target: &str, resp_head: &str, body: &[u8]) -> NewFlow {
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: host.into(),
        port: 443,
        ip: Some(IP.parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: target.into(),
        request: CapturedMessage {
            head: format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nCookie: sid=1\r\n\r\n")
                .into_bytes(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: resp_head.replace('\n', "\r\n").into_bytes(),
            body: body.to_vec(),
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

/// A page with known problems: no security headers, a session cookie
/// without flags, a version banner, and (gzip-encoded) a stack trace and an
/// AWS key id.
fn bad_page(host: &str, target: &str) -> NewFlow {
    let body = stored::gzip(
        b"<html><body>java.lang.IllegalStateException\n\tat com.acme.Login.check(Login.java:42)\n key=AKIAIOSFODNN7EXAMPLE</body></html>",
    );
    let head = format!(
        "HTTP/1.1 200 OK\nContent-Type: text/html\nContent-Encoding: gzip\nServer: Apache/2.4.41\nSet-Cookie: SESSIONID=abcdef0123456789abcdef; Path=/\nContent-Length: {}\n\n",
        body.len()
    );
    flow(host, target, &head, &body)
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
    e.new_engagement(&Origin::User("t".into()), "acme <script>", scope)
        .unwrap();
    e
}

fn ids(e: &Engine, filter: &FindingFilter) -> Vec<String> {
    let mut v: Vec<String> = e
        .findings(filter)
        .unwrap()
        .into_iter()
        .map(|f| f.check_id)
        .collect();
    v.sort();
    v.dedup();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passive_scan_dedup_rescan_triage_and_reports() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let me = Origin::User("t".into());
    let mut events = e.subscribe();

    // In scope, with problems.
    let first = e.record_flow(bad_page("www.acme.test", "/login")).unwrap();
    // Refused: recorded without a response. Never scanned.
    let mut refused = bad_page("www.acme.test", "/refused");
    refused.response = None;
    refused.status = None;
    refused.ip = None;
    refused.error = Some("out of scope: ...".into());
    e.record_flow(refused).unwrap();
    // Out of scope now (another host): never scanned.
    e.record_flow(bad_page("other.test", "/x")).unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);

    let all = ids(&e, &FindingFilter::default());
    for want in [
        "cookie-httponly",
        "cookie-samesite",
        "cookie-secure",
        "csp",
        "frame-protection",
        "hsts",
        "referrer-policy",
        "secret-in-response",
        "server-banner",
        "stack-trace",
        "x-content-type-options",
    ] {
        assert!(
            all.contains(&want.to_string()),
            "{want} missing from {all:?}"
        );
    }
    let findings = e.findings(&FindingFilter::default()).unwrap();
    assert!(
        findings.iter().all(|f| f.host == "www.acme.test"),
        "only the in-scope flow"
    );
    assert!(findings.iter().all(|f| f.first_flow_id == Some(first.0)));
    // The secret is found in the decoded body and redacted.
    let secret = findings
        .iter()
        .find(|f| f.check_id == "secret-in-response")
        .unwrap();
    assert!(!secret.evidence.excerpt.contains("AKIAIOSFODNN7EXAMPLE"));
    assert_eq!(
        secret.evidence.location,
        oxytalon_model::Location::ResponseBody
    );
    let status = e.passive_status().unwrap();
    assert_eq!((status.scanned, status.skipped, status.dropped), (1, 2, 0));
    let n = findings.len();
    // New findings were announced.
    let mut raised = 0;
    while let Ok(ev) = events.try_recv() {
        if matches!(ev.kind, oxytalon_core::EventKind::FindingRaised { .. }) {
            raised += 1;
        }
    }
    assert_eq!(raised, n);

    // The same problems on many pages do not multiply host-wide findings.
    for i in 0..20 {
        e.record_flow(bad_page("www.acme.test", &format!("/p{i}")))
            .unwrap();
    }
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    let after = e.findings(&FindingFilter::default()).unwrap();
    let hsts = after.iter().find(|f| f.check_id == "hsts").unwrap();
    assert_eq!(hsts.occurrences, 21);
    // Per-path checks get one finding per path.
    let traces = after.iter().filter(|f| f.check_id == "stack-trace").count();
    assert_eq!(traces, 21);

    // Rescan: idempotent, resumable in batches.
    let before: Vec<(i64, u64)> = after.iter().map(|f| (f.id, f.occurrences)).collect();
    let mut p = e.rescan_passive(&me, 5, true).unwrap();
    assert_eq!((p.processed, p.cursor), (5, 5));
    while p.remaining > 0 {
        p = e.rescan_passive(&me, 5, false).unwrap();
    }
    assert_eq!(p.new_findings, 0);
    let again: Vec<(i64, u64)> = e
        .findings(&FindingFilter::default())
        .unwrap()
        .iter()
        .map(|f| (f.id, f.occurrences))
        .collect();
    assert_eq!(before, again, "rescan changed nothing");
    // At the end: nothing to do.
    assert_eq!(e.rescan_passive(&me, 5, false).unwrap().processed, 0);

    // Disable a check: new flows do not raise it.
    let r = e
        .perform(
            &me,
            Action::CheckSet {
                id: "server-banner".into(),
                enabled: false,
            },
        )
        .await
        .unwrap();
    assert!(matches!(r, Performed::Done(Outcome::Check(ref c)) if !c.enabled));
    assert!(
        !e.checks()
            .iter()
            .find(|c| c.info.id == "server-banner")
            .unwrap()
            .enabled
    );
    e.record_flow(bad_page("api.acme.test", "/")).unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    let api = FindingFilter {
        host: Some("api.acme.test".parse().unwrap()),
        ..Default::default()
    };
    let api_ids = ids(&e, &api);
    assert!(
        !api_ids.contains(&"server-banner".to_string()),
        "{api_ids:?}"
    );
    assert!(api_ids.contains(&"hsts".to_string()));
    let unknown = e
        .perform(
            &me,
            Action::CheckSet {
                id: "nope".into(),
                enabled: false,
            },
        )
        .await
        .err()
        .unwrap();
    assert_eq!(unknown.code, oxytalon_model::ErrorCode::NotFound);

    // Triage: an agent's change waits for approval (default policy "ask").
    let agent = Origin::Agent("triage".into());
    let id = hsts.id;
    let r = e
        .perform(
            &agent,
            Action::FindingSetStatus {
                id,
                status: FindingStatus::FalsePositive,
                note: Some("internal only".into()),
            },
        )
        .await
        .unwrap();
    let Performed::Pending(a) = r else {
        panic!("expected approval")
    };
    assert_eq!(a.action, "finding.set_status");
    assert_eq!(e.finding(id).unwrap().finding.status, FindingStatus::Open);
    let decided = e.approve(&me, a.id).await.unwrap();
    assert!(decided.outcome.unwrap().ok);
    let f = e.finding(id).unwrap().finding;
    assert_eq!(f.status, FindingStatus::FalsePositive);
    assert_eq!(f.status_by.as_deref(), Some("agent:triage"));
    // A person changes it directly; both are audited.
    e.perform(
        &me,
        Action::FindingSetStatus {
            id,
            status: FindingStatus::Confirmed,
            note: None,
        },
    )
    .await
    .unwrap();
    let audit = e.audit(200).unwrap();
    let changes: Vec<&str> = audit
        .iter()
        .filter(|a| a.action == "finding.set_status")
        .map(|a| a.actor.as_str())
        .collect();
    assert_eq!(changes, ["agent:triage", "user:t"]);
    assert!(audit.iter().any(|a| a.action == "scan.check.disable"));
    assert!(audit.iter().any(|a| a.action == "scan.passive.rescan"));

    // Reports in every format, filtered.
    for format in [
        ReportFormat::Markdown,
        ReportFormat::Html,
        ReportFormat::Json,
        ReportFormat::Sarif,
    ] {
        let r = e
            .report(
                &me,
                format,
                &FindingFilter::default(),
                oxytalon_model::Tier::Refuted,
            )
            .unwrap();
        // Components with known advisories are counted apart.
        assert_eq!(
            r.findings + r.components,
            e.findings(&FindingFilter::default()).unwrap().len()
        );
        assert!(r.components > 0);
        assert!(!r.content.contains("AKIAIOSFODNN7EXAMPLE"));
        if matches!(format, ReportFormat::Markdown | ReportFormat::Html) {
            assert!(
                !r.content.contains("acme <script>"),
                "{format:?}: name escaped"
            );
        }
    }
    let high = FindingFilter {
        min_severity: Some(oxytalon_model::Severity::High),
        ..Default::default()
    };
    let r = e
        .report(
            &me,
            ReportFormat::Json,
            &high,
            oxytalon_model::Tier::Refuted,
        )
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&r.content).unwrap();
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["severity"] == "high" || f["severity"] == "critical")
    );
    assert_eq!(v["report"]["audit"]["ok"], true);
    assert_eq!(v["report"]["engagement"], "acme <script>");
    assert!(
        e.audit(5)
            .unwrap()
            .iter()
            .any(|a| a.action == "report.generate")
    );
    e.verify_audit().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checks_see_the_response_the_target_sent() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    // A hook removed the HSTS header on the way to the client: the target did send it.
    let mut f = bad_page("www.acme.test", "/");
    let original = f.response.clone().unwrap();
    let mut sent = original.clone();
    let good = String::from_utf8(original.head.clone()).unwrap().replace(
        "\r\n\r\n",
        "\r\nStrict-Transport-Security: max-age=31536000\r\n\r\n",
    );
    f.original_response = Some(CapturedMessage {
        head: good.into_bytes(),
        ..original
    });
    sent.head = String::from_utf8(sent.head).unwrap().into_bytes();
    f.response = Some(sent);
    e.record_flow(f).unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    assert!(!ids(&e, &FindingFilter::default()).contains(&"hsts".to_string()));
}

/// The Logger traces a passive finding back to the proxied flow that
/// raised it, and the flow forward to the finding.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_logger_traces_a_finding_to_its_flow() {
    use oxytalon_core::logger::TimelineFilter;

    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let flow = e
        .record_flow(bad_page("www.acme.test", "/login"))
        .unwrap()
        .0;
    let again = e
        .record_flow(bad_page("www.acme.test", "/login"))
        .unwrap()
        .0;
    assert!(e.passive_idle(Duration::from_secs(10)).await);

    let page = e
        .timeline(&TimelineFilter {
            kinds: vec!["finding".into()],
            test: Some("stack-trace".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.entries.len(), 1, "{page:#?}");
    let f = &page.entries[0];
    assert_eq!(f.component.as_deref(), Some("passive"));
    assert_eq!(f.flow_id, Some(flow));

    let t = e.trace_finding(f.id).unwrap();
    assert_eq!(t.finding.id, f.id);
    let shown: Vec<i64> = t.flows.iter().map(|r| r.id).collect();
    assert!(shown.contains(&flow) && shown.contains(&again), "{shown:?}");
    let trace = t.trace.unwrap();
    assert_eq!(trace.request.id, flow);
    assert_eq!(trace.request.component.as_deref(), Some("proxy"));
    assert!(
        trace.findings.iter().any(|x| x.id == f.id && x.first),
        "{:#?}",
        trace.findings
    );
    let stages: Vec<&str> = trace.steps.iter().map(|s| s.stage.as_str()).collect();
    assert!(stages.contains(&"finding"), "{stages:?}");
    // The second flow showed it without raising it.
    let t2 = e.trace_flow(again).unwrap();
    assert!(t2.findings.iter().any(|x| x.id == f.id && !x.first));
    assert!(e.trace_finding(999_999).is_err());
}
