//! Every active workflow run is a `workflow_run` job: progress, a job
//! result per request sent, a summary, cancel, and the Dashboard row. A
//! detached run returns the job at once; an agent's detached run is held
//! for approval with nothing sent.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use oxytalon_core::agent::{Action, Outcome, Performed, PolicyMode};
use oxytalon_core::jobs::JobOp;
use oxytalon_core::workflows::WorkflowRunSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, ResultQuery, Store};
use oxytalon_workflow::{RunStatus, Workflow};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn me() -> Origin {
    Origin::User("tester".into())
}

fn bot() -> Origin {
    Origin::Agent("bot".into())
}

/// `eyJhbGciOiJub25lIn0` is base64url of `{"alg":"none"}`.
const NONE_HEADER: &str = "eyJhbGciOiJub25lIn0";

async fn origin() -> (u16, Arc<AtomicU64>) {
    origin_with_delay(0).await
}

/// The lab origin; every answer waits `delay_ms` first.
async fn origin_with_delay(delay_ms: u64) -> (u16, Arc<AtomicU64>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(AtomicU64::new(0));
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                seen.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                let head = String::from_utf8_lossy(&buf).into_owned();
                let path = head.split(' ').nth(1).unwrap_or("/").to_string();
                let unsigned = head.contains(&format!("Bearer {NONE_HEADER}."));
                let (status, body) = match (path.as_str(), unsigned) {
                    ("/vuln/me", true) => (200, r#"{"user":"admin"}"#),
                    ("/safe/me", true) => (401, r#"{"error":"bad signature"}"#),
                    (_, false) => (200, r#"{"user":"ann"}"#),
                    _ => (404, "{}"),
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, seen)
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

/// The JWT "none" workflow: forge the input request's token, send it, and
/// raise a finding when the server still answers 200.
fn jwt_none() -> serde_json::Value {
    serde_json::json!({
        "name": "jwt-none-lab",
        "description": "Replay the request with an unsigned JWT",
        "max_sends": 1,
        "steps": [
            {"op": "extract", "from": "request", "header": "authorization",
             "regex": "Bearer [^.]+\\.([^.]+)\\.", "into": "claims"},
            {"op": "branch", "when": {"var": "claims", "exists": false}, "then": "end"},
            {"op": "set", "var": "forged", "value": format!("{NONE_HEADER}.{{{{claims}}}}.")},
            {"op": "replace", "input": "{{request}}", "regex": "Bearer \\S+",
             "with": "Bearer {{forged}}", "into": "attack"},
            {"op": "send", "request": "{{attack}}", "into": "reply"},
            {"op": "finding", "if": {"var": "reply.status", "equals": "200"},
             "check": "accepted", "title": "Unsigned JWT accepted at {{request.path}}",
             "severity": "high", "confidence": "high",
             "detail": "The server answered {{reply.status}} to a token with alg none.",
             "evidence": "{{forged}}"},
            {"id": "end", "op": "stop"}
        ]
    })
}

/// Record a flow as if the proxy captured it.
fn captured(e: &Engine, port: u16, path: &str) -> i64 {
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbm4ifQ.c2ln\r\n\r\n"
    );
    let body = r#"{"user":"ann","debug":"stack trace at Foo.bar"}"#;
    e.record_flow(NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Http,
        host: "127.0.0.1".into(),
        port,
        ip: Some(std::net::Ipv4Addr::LOCALHOST.into()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: path.into(),
        request: CapturedMessage {
            head: req.into_bytes(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n".to_vec(),
            body: body.as_bytes().to_vec(),
            body_truncated: false,
            trailers: Vec::new(),
        }),
        status: Some(200),
        started_ms: 1,
        ttfb_ms: Some(1),
        duration_ms: Some(1),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    })
    .unwrap()
    .0
}

/// Five requests to the same path, one after the other.
fn five_sends() -> serde_json::Value {
    let send = serde_json::json!({"op": "send", "request": "GET /slow HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "into": "r"});
    serde_json::json!({
        "name": "five", "max_sends": 5,
        "steps": [send, send, send, send, send]
    })
}

async fn until_ended(e: &Engine, id: i64) -> oxytalon_store::JobRecord {
    for _ in 0..200 {
        let j = e.get_job(id).unwrap();
        if !matches!(j.state.as_str(), "running" | "paused" | "queued") {
            return j;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("job {id} did not end");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_is_a_job_with_its_requests_as_results() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let vuln = captured(&e, port, "/vuln/me");

    let run = e
        .run_workflow(
            &me(),
            WorkflowRunSpec {
                definition: Some(jwt_none()),
                flow: Some(vuln),
                ..WorkflowRunSpec::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(run.report.status, RunStatus::Completed, "{:?}", run.report);
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    let id = run.job_id.expect("every run is a job");

    let job = e.get_job(id).unwrap();
    assert_eq!(job.kind, "workflow_run");
    assert_eq!(job.state, "done");
    assert_eq!(job.total, 1, "max_sends");
    assert_eq!(job.sent, 1);
    let summary = job.summary.expect("summary");
    assert_eq!(summary["workflow"], "jwt-none-lab");
    assert_eq!(summary["status"]["state"], "completed", "{summary}");
    assert_eq!(summary["sends"], 1);
    assert_eq!(summary["findings"].as_array().unwrap().len(), 1);
    assert_eq!(job.config["workflow"], "jwt-none-lab");
    assert_eq!(job.config["flow"], vuln);

    // The request it sent is the job's result, with its flow.
    let page = e.job_results(id, ResultQuery::default()).unwrap();
    assert_eq!(page.results.len(), 1);
    let r = &page.results[0];
    assert_eq!(r.status, Some(200));
    assert_eq!(r.flow_id, run.report.sends[0].flow_id);
    assert!(r.flow_id.is_some());

    // The finding is the job's: the Dashboard's Findings button lists it.
    let found = e
        .findings(&FindingFilter {
            job_id: Some(id),
            ..FindingFilter::default()
        })
        .unwrap();
    assert_eq!(found.len(), 1, "{found:?}");

    // A workflow that never sends is a job too, with no requests.
    let quiet = e
        .run_workflow(
            &me(),
            WorkflowRunSpec {
                definition: Some(serde_json::json!({
                    "name": "quiet", "max_sends": 0,
                    "steps": [{"op": "log", "message": "hello"}]
                })),
                flow: Some(vuln),
                ..WorkflowRunSpec::default()
            },
        )
        .await
        .unwrap();
    let job = e.get_job(quiet.job_id.unwrap()).unwrap();
    assert_eq!((job.state.as_str(), job.total, job.sent), ("done", 0, 0));

    // A run that fails ends its job as failed, naming the step.
    let failed = e
        .run_workflow(
            &me(),
            WorkflowRunSpec {
                definition: Some(serde_json::json!({
                    "name": "broken", "max_sends": 0,
                    "steps": [
                        {"op": "extract", "from": "response", "regex": "nowhere(\\d+)", "into": "x"},
                        {"op": "output", "value": "{{x}}"}
                    ]
                })),
                flow: Some(vuln),
                ..WorkflowRunSpec::default()
            },
        )
        .await
        .unwrap();
    assert!(matches!(failed.report.status, RunStatus::Failed { .. }));
    let job = e.get_job(failed.job_id.unwrap()).unwrap();
    assert_eq!(job.state, "failed", "{job:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detached_run_returns_at_once_and_can_be_cancelled() {
    let (port, seen) = origin_with_delay(400).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let job = e
        .start_workflow_run(
            &me(),
            WorkflowRunSpec {
                definition: Some(five_sends()),
                url: Some(format!("http://127.0.0.1:{port}")),
                detach: true,
                ..WorkflowRunSpec::default()
            },
        )
        .unwrap();
    assert_eq!(job.kind, "workflow_run");
    assert_eq!(job.total, 5);

    for _ in 0..100 {
        if seen.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(seen.load(Ordering::SeqCst) >= 1, "the run started");
    e.control_job(&me(), job.id, JobOp::Cancel).unwrap();
    let ended = until_ended(&e, job.id).await;
    assert_eq!(ended.state, "cancelled", "{ended:?}");
    let sent = seen.load(Ordering::SeqCst);
    assert!(
        sent < 5,
        "cancel stops the run before its next step ({sent} sent)"
    );
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        seen.load(Ordering::SeqCst),
        sent,
        "nothing more after cancel"
    );
    let page = e.job_results(job.id, ResultQuery::default()).unwrap();
    assert_eq!(page.results.len() as u64, sent);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agents_detached_run_is_held_then_runs_as_its_job() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(100))
        .unwrap();
    let def: Workflow = serde_json::from_value(jwt_none()).unwrap();
    e.save_workflow(&me(), &def).unwrap();
    let vuln = captured(&e, port, "/vuln/me");
    let spec = WorkflowRunSpec {
        workflow: Some("jwt-none-lab".into()),
        flow: Some(vuln),
        detach: true,
        ..WorkflowRunSpec::default()
    };

    // Without perform, an agent's sending run is refused.
    let err = e.start_workflow_run(&bot(), spec.clone()).unwrap_err();
    assert_eq!(err.code, oxytalon_model::ErrorCode::PermissionDenied);

    let Performed::Pending(a) = e
        .perform(&bot(), Action::WorkflowRun(Box::new(spec)))
        .await
        .unwrap()
    else {
        panic!("held for approval");
    };
    assert_eq!(
        seen.load(Ordering::SeqCst),
        0,
        "nothing sent before approval"
    );
    assert!(
        e.list_jobs(50)
            .unwrap()
            .iter()
            .all(|j| j.kind != "workflow_run"),
        "no job before approval"
    );
    let done = e.approve(&me(), a.id).await.unwrap();
    assert!(done.outcome.unwrap().ok);
    let job = e
        .list_jobs(50)
        .unwrap()
        .into_iter()
        .find(|j| j.kind == "workflow_run")
        .expect("the approved run is a job");
    assert_eq!(job.actor, bot().to_string());
    let ended = until_ended(&e, job.id).await;
    assert_eq!(ended.state, "done", "{ended:?}");
    assert_eq!(seen.load(Ordering::SeqCst), 1);

    // A person's detached run through perform returns the job too.
    let spec = WorkflowRunSpec {
        definition: Some(jwt_none()),
        flow: Some(vuln),
        detach: true,
        ..WorkflowRunSpec::default()
    };
    match e
        .perform(&me(), Action::WorkflowRun(Box::new(spec)))
        .await
        .unwrap()
    {
        Performed::Done(Outcome::Job(j)) => assert_eq!(j.kind, "workflow_run"),
        other => panic!("{other:?}"),
    }
}
