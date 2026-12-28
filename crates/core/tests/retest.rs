//! Retests (scanner verification V7): a finding's proof, or its passive
//! check, runs again against a lab that can be "fixed" in between.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use oxytalon_active::{PointOptions, Policy, RuleSetting};
use oxytalon_core::active::{ActiveLimits, ActiveSpec, ActiveTargetSel, VerifyLevel};
use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::retest::RetestSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{
    CapturedMessage, ErrorCode, FindingStatus, HttpVersion, NewFlow, Origin, Scheme, Scope, Tier,
};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, Store, VerifyOutcome, VerifyTrigger};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SQL_ERROR: &str = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use";
const TRACE: &str = "java.lang.IllegalStateException\n\tat com.acme.Login.check(Login.java:42)\n\tat com.acme.Login.run(Login.java:7)";

#[derive(Clone, Default)]
struct Lab {
    fixed: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
}

fn answer(lab: &Lab, method: &str, target: &str) -> (u16, String) {
    let fixed = lab.fixed.load(Ordering::SeqCst);
    let path = target.split('?').next().unwrap_or("/");
    let query = target.split_once('?').map_or("", |(_, q)| q);
    let decoded = query
        .replace("%27", "'")
        .replace("%22", "\"")
        .replace("%5B", "[")
        .replace("%5D", "]")
        .replace("%24", "$");
    match path {
        "/item" if !fixed && (decoded.contains('\'') || decoded.contains('"')) => {
            (500, format!("<html><body>{SQL_ERROR}</body></html>"))
        }
        "/item" => (200, "<html><body>A fine item.</body></html>".into()),
        "/page" if !fixed => (500, format!("<html><body><pre>{TRACE}</pre></body></html>")),
        "/page" => (200, format!("<html><body>{method} ok</body></html>")),
        // NoSQL operator lab: an operator on `user` dumps every user (the rule
        // raises no proof, so a retest must re-run the rule). `[$eq]`/`[$in]`
        // and the plain value behave like the baseline (the rule's counter
        // proof). Fixed: operators are ignored.
        "/login"
            if !fixed
                && (decoded.contains("user[$ne]")
                    || decoded.contains("user[$regex]")
                    || decoded.contains("user[$gt]")) =>
        {
            (200, "ALL USERS: admin, bob, carol".into())
        }
        "/login" => (200, "one user: admin".into()),
        _ => (404, "not found".into()),
    }
}

async fn origin(lab: Lab) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let lab = lab.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = c.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                lab.requests.fetch_add(1, Ordering::SeqCst);
                let line = String::from_utf8_lossy(buf.split(|b| *b == b'\r').next().unwrap())
                    .into_owned();
                let mut parts = line.split(' ');
                let method = parts.next().unwrap_or("GET").to_string();
                let target = parts.next().unwrap_or("/").to_string();
                let (status, body) = answer(&lab, &method, &target);
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

fn me() -> Origin {
    Origin::User("tester".into())
}

fn engine(dir: &Path, port: u16) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

fn sqli_spec(port: u16) -> ActiveSpec {
    let mut policy = Policy {
        enabled: false,
        ..Policy::default()
    };
    policy.rules.insert(
        "active/sql-injection".into(),
        RuleSetting {
            enabled: Some(true),
            ..Default::default()
        },
    );
    ActiveSpec {
        targets: ActiveTargetSel::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: b"GET /item?id=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            sni: None,
            http_version: None,
        },
        policy,
        points: PointOptions::default(),
        limits: ActiveLimits {
            concurrency: 4,
            rate_per_s: 1000.0,
            max_requests: 5_000,
            per_host: 5_000,
            timeout_ms: 10_000,
            max_duration_ms: None,
        },
        record_all: false,
        session: None,
        found_inputs: false,
        scan_forms: false,
        verification: VerifyLevel::Standard,
        pool: None,
    }
}

fn nosql_spec(port: u16) -> ActiveSpec {
    let mut spec = sqli_spec(port);
    let mut policy = Policy {
        enabled: false,
        ..Policy::default()
    };
    policy.rules.insert(
        "active/nosql-mongodb".into(),
        RuleSetting {
            enabled: Some(true),
            ..Default::default()
        },
    );
    spec.policy = policy;
    spec.targets = ActiveTargetSel::Raw {
        url: format!("http://127.0.0.1:{port}"),
        request: b"GET /login?user=admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
        sni: None,
        http_version: None,
    };
    // The NoSQL operator rule attaches no proof; keep scan-time verification
    // off so the finding is stored unverified and the retest must re-run the
    // rule itself.
    spec.verification = VerifyLevel::Off;
    spec
}

async fn wait_done(engine: &Engine, id: i64) -> JobRecord {
    let start = Instant::now();
    loop {
        let j = engine.get_job(id).unwrap();
        if !oxytalon_store::job_state_live(&j.state) {
            return j;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "job {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn quick(ids: Vec<i64>) -> RetestSpec {
    RetestSpec {
        findings: ids,
        rate: 1000.0,
        ..RetestSpec::default()
    }
}

async fn retest(engine: &Arc<Engine>, spec: RetestSpec) -> JobRecord {
    let job = engine.start_retest(&me(), spec).unwrap();
    assert_eq!(job.kind, "retest");
    let done = wait_done(engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    done
}

fn retests(engine: &Engine, id: i64) -> Vec<oxytalon_store::Verification> {
    engine
        .finding(id)
        .unwrap()
        .verifications
        .into_iter()
        .filter(|v| v.trigger == VerifyTrigger::Retest)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_active_finding_is_retested_with_its_proof_and_marked_fixed_only_when_asked() {
    let lab = Lab::default();
    let port = origin(lab.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let job = e.start_active(&me(), sqli_spec(port)).unwrap();
    assert_eq!(wait_done(&e, job.id).await.state, "done");
    let f = e
        .findings(&FindingFilter {
            source: Some("active".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(f.len(), 1, "{f:?}");
    let id = f[0].id;
    assert_eq!(f[0].tier, Tier::Confirmed);
    assert!(f[0].last_retest.is_none());

    // The plan: one finding, by its proof.
    let preview = e.preview_retest(&me(), &quick(vec![id])).unwrap();
    assert_eq!(preview.state, "preview");
    assert_eq!(preview.total, 1);
    assert!(preview.config["planned_requests"].as_u64().unwrap() > 0);

    // A profile that does not exist is refused by the preview already.
    let mut bad = quick(vec![id]);
    bad.session = Some(oxytalon_core::session::SessionSel::named("no-such-profile"));
    assert!(e.preview_retest(&me(), &bad).is_err());

    // Still vulnerable: still present, status untouched.
    let done = retest(&e, quick(vec![id])).await;
    let s = done.summary.clone().unwrap();
    assert_eq!(s["still_present"], 1, "{s}");
    let v = retests(&e, id);
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].outcome, VerifyOutcome::Confirmed);
    assert_eq!(v[0].verifier, "retest:error");
    assert_eq!(v[0].job_id, Some(done.id));
    assert!(!v[0].flows.is_empty());
    let verify_flows = e
        .query_flows("component:verify", 200, None, false)
        .unwrap()
        .flows;
    let flow_ids: Vec<i64> = verify_flows.iter().map(|f| f.id).collect();
    for fl in &v[0].flows {
        assert!(flow_ids.contains(fl), "{fl} not a verify flow");
    }
    let f = e.finding(id).unwrap().finding;
    let last = f.last_retest.clone().expect("the retest is on the finding");
    assert_eq!(last.verdict(), "still_present");
    assert_eq!(last.job_id, Some(done.id));
    assert_eq!(f.status, FindingStatus::Open);

    // Fixed: not reproduced. Without mark_fixed the status stays and so
    // does the tier.
    lab.fixed.store(true, Ordering::SeqCst);
    let done = retest(&e, quick(vec![id])).await;
    assert_eq!(done.summary.clone().unwrap()["not_reproduced"], 1);
    let f = e.finding(id).unwrap().finding;
    assert_eq!(f.last_retest.unwrap().outcome, VerifyOutcome::NotReproduced);
    assert_eq!(f.status, FindingStatus::Open);
    assert_eq!(f.tier, Tier::Confirmed);

    // With mark_fixed: fixed, audited.
    let mut s = quick(vec![id]);
    s.mark_fixed = true;
    let done = retest(&e, s).await;
    assert_eq!(done.summary.clone().unwrap()["marked_fixed"], 1);
    let f = e.finding(id).unwrap().finding;
    assert_eq!(f.status, FindingStatus::Fixed);
    assert!(
        f.status_note
            .as_deref()
            .unwrap_or("")
            .contains("not reproduced")
    );

    // It came back: reopened, even without mark_fixed.
    lab.fixed.store(false, Ordering::SeqCst);
    let done = retest(&e, quick(vec![id])).await;
    assert_eq!(done.summary.clone().unwrap()["reopened"], 1);
    assert_eq!(e.finding(id).unwrap().finding.status, FindingStatus::Open);
    let audit = e.audit(50).unwrap();
    assert!(
        audit
            .iter()
            .filter(|a| a.action == "finding.set_status")
            .count()
            >= 2
    );
    assert!(audit.iter().any(|a| a.action == "retest.start"));

    // The findings diff carries the newest retest.
    let all = e.findings(&FindingFilter::default()).unwrap();
    assert!(all.iter().any(|f| f.last_retest.is_some()));
}

/// A flow as the browser recorded it (passively scanned).
fn browser_flow(port: u16, method: &str, path: &str) -> NewFlow {
    let body = format!("<html><body><pre>{TRACE}</pre></body></html>");
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Http,
        host: "127.0.0.1".into(),
        port,
        ip: Some("127.0.0.1".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: method.into(),
        target: path.into(),
        request: CapturedMessage {
            head: format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: format!(
                "HTTP/1.1 500 X\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes(),
            body: body.into_bytes(),
            body_truncated: false,
            trailers: Vec::new(),
        }),
        status: Some(500),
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

async fn passive_finding(e: &Engine, method: &str) -> i64 {
    let start = Instant::now();
    loop {
        let f = e
            .findings(&FindingFilter {
                check_id: Some("stack-trace".into()),
                ..Default::default()
            })
            .unwrap();
        if let Some(f) = f.into_iter().next() {
            let _ = method;
            return f.id;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "no passive finding"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_passive_finding_is_retested_by_its_check_and_unsafe_methods_wait_for_an_opt_in() {
    let lab = Lab::default();
    let port = origin(lab.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.record_flow(browser_flow(port, "GET", "/page")).unwrap();
    let id = passive_finding(&e, "GET").await;

    let done = retest(&e, quick(vec![id])).await;
    assert_eq!(done.summary.clone().unwrap()["still_present"], 1);
    let v = retests(&e, id);
    assert_eq!(v[0].verifier, "retest:passive");
    assert_eq!(v[0].outcome, VerifyOutcome::Reproduced);

    lab.fixed.store(true, Ordering::SeqCst);
    let done = retest(&e, quick(vec![id])).await;
    assert_eq!(done.summary.clone().unwrap()["not_reproduced"], 1);
    lab.fixed.store(false, Ordering::SeqCst);

    // A finding on a POST page: skipped until allow_unsafe, and nothing is
    // sent for it.
    let other = tempfile::tempdir().unwrap();
    let e2 = engine(other.path(), port);
    e2.record_flow(browser_flow(port, "POST", "/page")).unwrap();
    let post = passive_finding(&e2, "POST").await;
    let before = lab.requests.load(Ordering::SeqCst);
    let err = e2.start_retest(&me(), quick(vec![post])).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument, "{err:?}");
    assert!(err.message.contains("allow_unsafe"), "{}", err.message);
    assert_eq!(lab.requests.load(Ordering::SeqCst), before);
    let mut s = quick(vec![post]);
    s.allow_unsafe = true;
    let preview = e2.preview_retest(&me(), &s).unwrap();
    assert!(preview.message.unwrap().contains("OPT-IN"));
    let done = retest(&e2, s).await;
    assert_eq!(done.summary.clone().unwrap()["still_present"], 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_retest_waits_for_approval_with_its_cost() {
    let lab = Lab::default();
    let port = origin(lab.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.record_flow(browser_flow(port, "GET", "/page")).unwrap();
    let id = passive_finding(&e, "GET").await;
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(10_000))
        .unwrap();
    let agent = Origin::Agent("bot".into());
    let before = lab.requests.load(Ordering::SeqCst);
    let mut s = quick(vec![id]);
    s.mark_fixed = true;
    let held = e
        .perform(&agent, Action::RetestStart(Box::new(s)))
        .await
        .unwrap();
    let a = match held {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(a.action, "retest.start");
    assert_eq!(a.cost, 2);
    assert!(a.summary.contains("MARKS FIXED"), "{}", a.summary);
    assert_eq!(lab.requests.load(Ordering::SeqCst), before);
    let outcome = e.approve(&me(), a.id).await.unwrap().outcome.unwrap();
    assert!(outcome.ok, "{outcome:?}");
    let job = outcome.result["job"]["id"]
        .as_i64()
        .unwrap_or_else(|| outcome.result["id"].as_i64().unwrap());
    let done = wait_done(&e, job).await;
    assert_eq!(done.state, "done");
    assert_eq!(done.summary.unwrap()["still_present"], 1);
    // Nothing to retest is refused.
    let err = e.plan_retest(&RetestSpec::default()).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finding_without_a_proof_is_retested_by_re_running_its_rule() {
    let lab = Lab::default();
    let port = origin(lab.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let job = e.start_active(&me(), nosql_spec(port)).unwrap();
    assert_eq!(wait_done(&e, job.id).await.state, "done");
    let f = e
        .findings(&FindingFilter {
            source: Some("active".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(f.len(), 1, "{f:?}");
    let id = f[0].id;
    assert_eq!(f[0].check_id, "active/nosql-mongodb");

    // No proof was attached, so this would once have been skipped. The plan
    // picks Rule mode (a positive request estimate, nothing sent yet).
    let preview = e.preview_retest(&me(), &quick(vec![id])).unwrap();
    assert_eq!(preview.total, 1);
    assert_eq!(
        preview.config["skipped"].as_array().map_or(1, |a| a.len()),
        0,
        "{preview:?}"
    );
    assert!(preview.config["planned_requests"].as_u64().unwrap() > 0);

    // Still vulnerable: the rule raises the alert again -> still present.
    let done = retest(&e, quick(vec![id])).await;
    assert_eq!(
        done.summary.clone().unwrap()["still_present"],
        1,
        "{:?}",
        done.summary
    );
    let v = retests(&e, id);
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].verifier, "retest:rule");
    assert_eq!(v[0].outcome, VerifyOutcome::Reproduced);
    assert!(!v[0].flows.is_empty());
    let verify_flows = e
        .query_flows("component:verify", 200, None, false)
        .unwrap()
        .flows;
    let ids: Vec<i64> = verify_flows.iter().map(|f| f.id).collect();
    for fl in &v[0].flows {
        assert!(ids.contains(fl), "{fl} not a verify flow");
    }

    // Fixed: the rule finds nothing -> not reproduced (tier kept, honest).
    lab.fixed.store(true, Ordering::SeqCst);
    let done = retest(&e, quick(vec![id])).await;
    assert_eq!(
        done.summary.clone().unwrap()["not_reproduced"],
        1,
        "{:?}",
        done.summary
    );
    let v = retests(&e, id);
    assert_eq!(v[0].verifier, "retest:rule");
    assert_eq!(v[0].outcome, VerifyOutcome::NotReproduced);
}
