//! The fuzzer under rate limits: a throttled answer is waited out and sent
//! again, never taken as a result; server errors are results; a job that
//! stopped on throttling (or was cancelled) is continued without sending
//! again what it already tested.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::agent::{Action, PolicyMode};
use oxytalon_core::jobs::{
    Attack, FuzzSpec, Grep, GrepKind, JobLimits, JobResultQuery, JobSource, Markers, PayloadSet,
    PointSpec, StopOn,
};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// How the origin answers request number `n` (from 0) to `target`:
/// status, extra header lines, body.
type Answer = dyn Fn(u64, &str) -> (u16, String, String) + Send + Sync;

struct Lab {
    port: u16,
    /// Targets answered 200, with how often.
    ok: Arc<Mutex<BTreeMap<String, u32>>>,
    count: Arc<AtomicU64>,
}

async fn lab(answer: Arc<Answer>) -> Lab {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let ok: Arc<Mutex<BTreeMap<String, u32>>> = Arc::default();
    let count = Arc::new(AtomicU64::new(0));
    let (ok2, count2) = (ok.clone(), count.clone());
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let (ok, count, answer) = (ok2.clone(), count2.clone(), answer.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = c.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let line = String::from_utf8_lossy(&buf)
                    .lines()
                    .next()
                    .unwrap()
                    .to_string();
                let target = line.split(' ').nth(1).unwrap_or("/").to_string();
                let n = count.fetch_add(1, Ordering::SeqCst);
                let (status, headers, body) = answer(n, &target);
                if status == 200 {
                    *ok.lock().unwrap().entry(target).or_default() += 1;
                }
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    Lab { port, ok, count }
}

fn engine(dir: &Path, port: u16) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::Static(Default::default()),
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

fn me() -> Origin {
    Origin::User("tester".into())
}

fn spec(port: u16, items: &[&str], limits: JobLimits) -> FuzzSpec {
    FuzzSpec {
        transform: false,
        flag_reflected: false,
        follow_redirects: oxytalon_core::jobs::FollowRedirects::Never,
        redirect_cookies: false,
        source: JobSource::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: b"GET /p/\xc2\xa7x\xc2\xa7 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            sni: None,
            http_version: None,
        },
        points: PointSpec::Markers(Markers::default()),
        attack: Attack::Sniper,
        copies: Vec::new(),
        recursive: None,
        pool: None,
        sets: vec![PayloadSet::list(
            items.iter().map(|s| s.as_bytes().to_vec()),
        )],
        limits,
        grep: vec![Grep {
            kind: GrepKind::Literal,
            pattern: "slow down".into(),
        }],
        update_content_length: false,
        baseline: false,
        session: None,
        payload_workflow: None,
        ws: None,
    }
}

async fn wait_done(engine: &Engine, id: i64) -> JobRecord {
    let start = Instant::now();
    loop {
        let j = engine.get_job(id).unwrap();
        if !oxytalon_store::job_state_live(&j.state) {
            return j;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "job {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn results(engine: &Engine, id: i64) -> Vec<oxytalon_store::JobResult> {
    engine
        .job_results(
            id,
            JobResultQuery {
                limit: 1000,
                ..Default::default()
            },
        )
        .unwrap()
        .results
}

#[tokio::test]
async fn a_throttled_answer_is_waited_out_and_never_a_result() {
    // The first two requests are throttled (seconds, then an HTTP-date in
    // the past: the backoff decides), then every one is answered.
    let lab = lab(Arc::new(|n, target: &str| match n {
        0 => (
            429,
            "Retry-After: 1\r\n".into(),
            "Too many requests, slow down".into(),
        ),
        1 => (
            429,
            "Retry-After: Thu, 01 Jan 1970 00:00:00 GMT\r\n".into(),
            "slow down".into(),
        ),
        _ => (200, String::new(), format!("hello {target}")),
    }))
    .await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), lab.port);
    let limits = JobLimits {
        concurrency: 2,
        rate_per_s: 1000.0,
        ..JobLimits::default()
    };
    let job = engine
        .start_fuzz(&me(), spec(lab.port, &["a", "b", "c", "d"], limits))
        .unwrap();
    let t0 = Instant::now();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    // Retry-After: 1 was honoured.
    assert!(
        t0.elapsed() >= Duration::from_millis(900),
        "{:?}",
        t0.elapsed()
    );
    let rs = results(&engine, job.id);
    assert_eq!(rs.len(), 4);
    for r in &rs {
        assert_eq!(r.status, Some(200), "{r:?}");
        assert_eq!(r.outcome.as_deref(), Some("tested"));
        // The throttled page said "slow down"; the answer that counts did not.
        assert_eq!(r.matches, vec![None]);
    }
    assert!(rs.iter().any(|r| {
        r.extra
            .as_ref()
            .is_some_and(|e| e["attempts"].as_u64() >= Some(2))
    }));
    // Every payload answered once; the throttled attempts are kept as flows.
    assert_eq!(lab.ok.lock().unwrap().values().sum::<u32>(), 4);
    assert_eq!(lab.count.load(Ordering::SeqCst), 6);
    let summary = done.summary.unwrap();
    assert_eq!(summary["throttled_answers"], 2, "{summary}");
    assert!(summary["retries"].as_u64() >= Some(2));
    assert_eq!(summary["outcomes"]["tested"], 4);
    assert_eq!(summary["untested"], 0);
    assert!(summary["slowdowns"].as_u64() >= Some(1));
    assert_eq!(done.errors, 0);
    // No anomaly hints, no errors.
    assert!(
        rs.iter()
            .all(|r| r.anomalies.is_empty() && r.error.is_none())
    );
}

#[tokio::test]
async fn server_errors_are_results_and_failures_are_told_apart() {
    let lab = lab(Arc::new(|_, target: &str| {
        if target.ends_with("/boom") {
            (500, String::new(), "Internal Server Error".into())
        } else if target.ends_with("/down") {
            (503, String::new(), "Service Unavailable".into())
        } else if target.ends_with("/waf") {
            (
                403,
                "Server: cloudflare\r\nCF-RAY: 1-AMS\r\n".into(),
                "Sorry, you have been blocked".into(),
            )
        } else {
            (200, String::new(), "ok".into())
        }
    }))
    .await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), lab.port);
    let job = engine
        .start_fuzz(
            &me(),
            spec(
                lab.port,
                &["boom", "down", "waf", "fine"],
                JobLimits {
                    rate_per_s: 1000.0,
                    ..JobLimits::default()
                },
            ),
        )
        .unwrap();
    let done = wait_done(&engine, job.id).await;
    let rs = results(&engine, job.id);
    let status: Vec<Option<u16>> = rs.iter().map(|r| r.status).collect();
    assert_eq!(status, vec![Some(500), Some(503), Some(403), Some(200)]);
    assert!(rs.iter().all(|r| r.outcome.as_deref() == Some("tested")));
    // Each sent once: nothing was retried.
    assert_eq!(lab.count.load(Ordering::SeqCst), 4);
    let summary = done.summary.unwrap();
    assert_eq!(summary["server_errors"], 2);
    assert_eq!(summary["retries"], 0);

    // A port nobody listens on: unreachable after its retries, never tested.
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{}","{closed}"]}}]}}"#,
        lab.port
    ))
    .unwrap();
    engine.new_engagement(&me(), "lab2", scope).unwrap();
    let job = engine
        .start_fuzz(
            &me(),
            spec(
                closed,
                &["x"],
                JobLimits {
                    max_retries: 1,
                    ..JobLimits::default()
                },
            ),
        )
        .unwrap();
    let done = wait_done(&engine, job.id).await;
    let rs = results(&engine, job.id);
    assert_eq!(rs[0].outcome.as_deref(), Some("unreachable"), "{rs:?}");
    assert!(
        rs[0].error.as_deref().unwrap().contains("not tested"),
        "{rs:?}"
    );
    assert_eq!(done.errors, 1);
    assert_eq!(done.summary.unwrap()["untested"], 1);
}

#[tokio::test]
async fn a_job_stopped_by_throttling_is_continued_without_repeating_tests() {
    // Two answers, then throttled until unblocked.
    let blocked = Arc::new(AtomicBool::new(false));
    let b = blocked.clone();
    let lab = lab(Arc::new(move |n, target: &str| {
        if n >= 2 && b.load(Ordering::SeqCst) {
            (429, "Retry-After: 0\r\n".into(), "rate limited".into())
        } else {
            (200, String::new(), format!("hello {target}"))
        }
    }))
    .await;
    blocked.store(true, Ordering::SeqCst);
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), lab.port);
    let items = ["1", "2", "3", "4", "5", "6", "7", "8"];
    let limits = JobLimits {
        concurrency: 1,
        rate_per_s: 1000.0,
        max_retries: 0,
        stop: StopOn {
            throttled: Some(3),
            ..StopOn::default()
        },
        ..JobLimits::default()
    };
    let job = engine
        .start_fuzz(&me(), spec(lab.port, &items, limits))
        .unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done");
    let msg = done.message.clone().unwrap();
    assert!(msg.contains("3 requests in a row were throttled"), "{msg}");
    let rs = results(&engine, job.id);
    let outcomes: Vec<&str> = rs.iter().map(|r| r.outcome.as_deref().unwrap()).collect();
    assert_eq!(
        outcomes,
        vec!["tested", "tested", "throttled", "throttled", "throttled"]
    );
    // Throttled: no anomaly, no match, not an error.
    assert!(
        rs[2..]
            .iter()
            .all(|r| r.anomalies.is_empty() && r.matches == vec![None])
    );
    assert_eq!(done.errors, 0);

    // Only a person (or the agent that started it) continues it.
    let agent = Origin::Agent("bot".into());
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Auto), None)
        .unwrap();
    let e = engine
        .perform(&agent, Action::FuzzContinue { id: job.id })
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    // Resume (for paused jobs) points to continue.
    let e = engine
        .control_job(&me(), job.id, oxytalon_core::jobs::JobOp::Resume)
        .unwrap_err();
    assert!(e.message.contains("fuzz continue"), "{}", e.message);

    let plan = engine.plan_continue_fuzz(&me(), job.id).unwrap();
    assert_eq!((plan.remaining, plan.retried), (6, 3));
    blocked.store(false, Ordering::SeqCst);
    engine.continue_fuzz(&me(), job.id).unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    assert_eq!((done.sent, done.total), (8, 8));
    let rs = results(&engine, job.id);
    assert_eq!(rs.len(), 8);
    assert!(
        rs.iter().all(|r| r.outcome.as_deref() == Some("tested")),
        "{rs:?}"
    );
    // Every payload was answered exactly once: 1 and 2 were not sent again.
    let ok = lab.ok.lock().unwrap().clone();
    assert_eq!(ok.len(), 8, "{ok:?}");
    assert!(ok.values().all(|n| *n == 1), "{ok:?}");
    assert_eq!(done.summary.unwrap()["continued"], 1);
    let audit = engine.audit(500).unwrap();
    let c = audit.iter().find(|a| a.action == "fuzz.continue").unwrap();
    assert_eq!(
        (c.args["remaining"].as_u64(), c.args["dropped"].as_u64()),
        (Some(6), Some(3))
    );

    // Nothing left: refused.
    let e = engine.continue_fuzz(&me(), job.id).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
}

#[tokio::test]
async fn a_cancelled_job_is_continued_and_an_agent_pays_for_what_is_left() {
    let lab = lab(Arc::new(|_, t: &str| {
        (200, String::new(), format!("hi {t}"))
    }))
    .await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), lab.port);
    let agent = Origin::Agent("bot".into());
    let items: Vec<String> = (0..10).map(|i| i.to_string()).collect();
    let refs: Vec<&str> = items.iter().map(String::as_str).collect();
    let limits = JobLimits {
        concurrency: 1,
        rate_per_s: 10.0,
        ..JobLimits::default()
    };
    let job = engine
        .start_fuzz(&agent, spec(lab.port, &refs, limits))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(350)).await;
    engine
        .control_job(&agent, job.id, oxytalon_core::jobs::JobOp::Cancel)
        .unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "cancelled");
    let before = results(&engine, job.id).len() as u64;
    assert!(before < 10, "{before}");

    // Held for approval at the cost of what is left.
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Ask), Some(100))
        .unwrap();
    let held = match engine
        .perform(&agent, Action::FuzzContinue { id: job.id })
        .await
        .unwrap()
    {
        oxytalon_core::agent::Performed::Pending(a) => a,
        o => panic!("{o:?}"),
    };
    assert_eq!(held.cost, 10 - before);
    assert!(held.summary.contains("not sent again"), "{}", held.summary);
    engine.approve(&me(), held.id).await.unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done");
    let rs = results(&engine, job.id);
    let seqs: Vec<u64> = rs.iter().map(|r| r.seq).collect();
    assert_eq!(seqs, (0..10).collect::<Vec<_>>());
    let ok = lab.ok.lock().unwrap().clone();
    assert_eq!(ok.len(), 10);
}
