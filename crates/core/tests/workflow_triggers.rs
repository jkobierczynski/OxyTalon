//! Background workflow runs started by events (WP6): a lab whose
//! `/vuln/debug` answers a debug dump next to a twin whose `/safe/debug`
//! is not found. Tests that try to break it: an agent setting triggers, a
//! workflow saved again after it was pinned, a run past the daily cap,
//! triggers feeding each other, and the approval modes.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::agent::{ApprovalState, PolicyMode};
use oxytalon_core::workflow_triggers::Trigger;
use oxytalon_core::workflows::WorkflowRunSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, Store};
use oxytalon_workflow::Workflow;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn lab() -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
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
                let head = String::from_utf8_lossy(&buf).into_owned();
                let path = head.split(' ').nth(1).unwrap_or("/").to_string();
                seen.lock().unwrap().push(path.clone());
                let (status, body) = if path.starts_with("/vuln/debug") {
                    ("200 OK", "DEBUG=on stack: main.go:42")
                } else if path.ends_with("/debug") {
                    ("404 Not Found", "not found")
                } else {
                    ("200 OK", "hello")
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

fn me() -> Origin {
    Origin::User("tester".into())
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

/// A page as the browser's proxy records it.
fn page(port: u16, path: &str, origin: Origin) -> NewFlow {
    let body = "hello";
    NewFlow {
        origin,
        scheme: Scheme::Http,
        host: "127.0.0.1".into(),
        port,
        ip: Some("127.0.0.1".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: path.into(),
        request: CapturedMessage {
            head: format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").into_bytes(),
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

/// Probes `<path>debug` and raises a finding when it answers a dump.
fn probe(approval: &str, max_requests: u32, daily_cap: u32) -> Workflow {
    serde_json::from_value(serde_json::json!({
        "name": "debug-probe",
        "max_sends": 5,
        "policy": {"approval": approval, "max_requests": max_requests, "daily_cap": daily_cap},
        "steps": [
            {"op": "send", "request": "GET {{request.path}}debug HTTP/1.1\r\nHost: x\r\n\r\n", "into": "r"},
            {"op": "finding", "if": {"var": "r.body", "contains": "DEBUG=on"},
             "check": "debug-open", "title": "Debug dump at {{request.path}}debug",
             "severity": "medium", "evidence": "DEBUG=on"}
        ]
    }))
    .unwrap()
}

fn trigger(json: serde_json::Value) -> Trigger {
    serde_json::from_value(json).unwrap()
}

fn seen(s: &Mutex<Vec<String>>) -> Vec<String> {
    s.lock().unwrap().clone()
}

/// Wait until `f` holds (the worker runs on its own task).
async fn until(what: &str, f: impl Fn() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(15), "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn stats(e: &Engine, id: &str) -> serde_json::Value {
    let v = e.workflow_triggers_json().unwrap();
    v["triggers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == id)
        .cloned()
        .unwrap()
}

fn jobs_done(e: &Engine) -> bool {
    e.list_jobs(100)
        .unwrap()
        .iter()
        .filter(|j| j.kind == "workflow_run")
        .all(|j| !["running", "queued", "paused"].contains(&j.state.as_str()))
}

fn debug_findings(e: &Engine) -> usize {
    e.findings(&FindingFilter::default())
        .unwrap()
        .iter()
        .filter(|f| f.check_id == "workflow/debug-probe/debug-open")
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_endpoint_runs_a_workflow_in_the_background_up_to_its_daily_cap() {
    let (port, lab_seen) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.save_workflow(&me(), &probe("never", 1, 3)).unwrap();
    e.set_workflow_triggers(
        &me(),
        vec![trigger(serde_json::json!({
            "id": "new-endpoint", "workflow": "debug-probe", "on": "endpoint"
        }))],
    )
    .unwrap();

    // A browser page on the vulnerable path: probed in the background,
    // the finding raised, the run acting as the trigger.
    e.record_flow(page(port, "/vuln/", Origin::Proxy)).unwrap();
    until("the vulnerable probe", || debug_findings(&e) == 1).await;
    until("the job ends", || jobs_done(&e)).await;
    let job = e
        .list_jobs(10)
        .unwrap()
        .into_iter()
        .find(|j| j.kind == "workflow_run")
        .unwrap();
    assert_eq!(job.actor, "agent:trigger:new-endpoint");
    assert_eq!(job.state, "done");

    // The safe twin: probed, nothing raised.
    e.record_flow(page(port, "/safe/", Origin::Proxy)).unwrap();
    until("the twin probe", || {
        seen(&lab_seen).contains(&"/safe/debug".to_string())
    })
    .await;
    until("the job ends", || jobs_done(&e)).await;
    assert_eq!(debug_findings(&e), 1, "the safe twin raises nothing");

    // The same route again, a tool's own flow and an agent's flow: nothing.
    e.record_flow(page(port, "/vuln/", Origin::Proxy)).unwrap();
    e.record_flow(page(port, "/tool/", Origin::Agent("bot".into())))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(stats(&e, "new-endpoint")["stats"]["started"], 2);

    // A third route spends the daily cap of 3; the fourth sends nothing.
    e.record_flow(page(port, "/third/", Origin::Proxy)).unwrap();
    until("the third probe", || {
        seen(&lab_seen).contains(&"/third/debug".to_string())
    })
    .await;
    until("the job ends", || jobs_done(&e)).await;
    e.record_flow(page(port, "/fourth/", Origin::Proxy))
        .unwrap();
    until("the fourth is skipped", || {
        stats(&e, "new-endpoint")["stats"]["skipped"]["daily_cap"] == 1
    })
    .await;
    assert!(!seen(&lab_seen).contains(&"/fourth/debug".to_string()));
    assert_eq!(
        seen(&lab_seen)
            .iter()
            .filter(|p| p.ends_with("debug"))
            .count(),
        3
    );
    let t = stats(&e, "new-endpoint");
    assert_eq!(t["sent_today"], 3);
    assert_eq!(t["approval"], "never");
    assert_eq!(t["stale"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn always_holds_runs_and_over_budget_holds_what_the_cap_cannot_cover() {
    let (port, lab_seen) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    // A tiny agent budget: a background run's approval does not use it.
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(1))
        .unwrap();
    e.save_workflow(&me(), &probe("always", 2, 100)).unwrap();
    e.set_workflow_triggers(
        &me(),
        vec![trigger(serde_json::json!({
            "id": "pages", "workflow": "debug-probe", "on": "flow",
            "when": "path:/vuln/*"
        }))],
    )
    .unwrap();

    e.record_flow(page(port, "/safe/", Origin::Proxy)).unwrap();
    e.record_flow(page(port, "/vuln/", Origin::Proxy)).unwrap();
    until("held", || !e.approvals(true).is_empty()).await;
    let a = e.approvals(true).remove(0);
    assert_eq!(a.trigger.as_deref(), Some("pages"));
    assert_eq!(a.actor, "agent:trigger:pages");
    assert_eq!(a.cost, 2);
    assert!(a.budget_warning.is_none());
    // While it waits, another matching flow is skipped, not queued.
    e.record_flow(page(port, "/vuln/", Origin::Proxy)).unwrap();
    until("skipped while held", || {
        stats(&e, "pages")["stats"]["skipped"]["held"] == 1
    })
    .await;
    assert_eq!(e.approvals(true).len(), 1);
    assert!(seen(&lab_seen).is_empty(), "nothing sent before approval");

    // A person approves: the run goes, beyond the agent budget of 1.
    e.approve(&me(), a.id).await.unwrap();
    until("approved run", || debug_findings(&e) == 1).await;
    assert_eq!(seen(&lab_seen), vec!["/vuln/debug"]);
    assert_eq!(e.approval(a.id).unwrap().state, ApprovalState::Approved);

    // over_budget: a budget of 5 with 3 left today is held; one that fits
    // runs at once.
    until("the job ends", || jobs_done(&e)).await;
    let mut wf = probe("over_budget", 5, 4);
    wf.name = "debug-probe".into();
    e.save_workflow(&me(), &wf).unwrap();
    e.set_workflow_triggers(
        &me(),
        vec![trigger(serde_json::json!({
            "id": "pages", "workflow": "debug-probe", "on": "flow",
            "when": "path:/vuln/*"
        }))],
    )
    .unwrap();
    let before = e.approvals(true).len();
    e.record_flow(page(port, "/vuln/", Origin::Proxy)).unwrap();
    until("held over budget", || e.approvals(true).len() == before + 1).await;
    assert_eq!(seen(&lab_seen).len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn triggers_are_person_only_pinned_and_checked() {
    let (port, lab_seen) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.save_workflow(&me(), &probe("never", 1, 100)).unwrap();
    let t = || {
        vec![trigger(serde_json::json!({
            "id": "pages", "workflow": "debug-probe", "on": "flow"
        }))]
    };

    let err = e
        .set_workflow_triggers(&Origin::Agent("bot".into()), t())
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);

    // A sending workflow without its own policy cannot run in the background.
    let mut no_policy = probe("never", 1, 100);
    no_policy.name = "loose".into();
    no_policy.policy = None;
    e.save_workflow(&me(), &no_policy).unwrap();
    let err = e
        .set_workflow_triggers(
            &me(),
            vec![trigger(
                serde_json::json!({"id": "x", "workflow": "loose", "on": "flow"}),
            )],
        )
        .unwrap_err();
    assert!(err.message.contains("policy"), "{}", err.message);
    let err = e
        .set_workflow_triggers(
            &me(),
            vec![trigger(
                serde_json::json!({"id": "x", "workflow": "nope", "on": "flow"}),
            )],
        )
        .unwrap_err();
    assert!(err.message.contains("nope"), "{}", err.message);

    e.set_workflow_triggers(&me(), t()).unwrap();
    assert!(
        e.audit(20)
            .unwrap()
            .iter()
            .any(|a| a.action == "workflows.triggers.set" && a.actor == "user:tester")
    );
    let err = e.delete_workflow(&me(), "debug-probe").unwrap_err();
    assert!(err.message.contains("trigger"), "{}", err.message);

    // Saved again after it was pinned: the trigger skips it until a person
    // sets the triggers again.
    let mut changed = probe("never", 1, 100);
    changed.description = "edited".into();
    e.save_workflow(&me(), &changed).unwrap();
    e.record_flow(page(port, "/vuln/", Origin::Proxy)).unwrap();
    until("stale", || {
        stats(&e, "pages")["stats"]["skipped"]["stale"] == 1
    })
    .await;
    assert_eq!(stats(&e, "pages")["stale"], true);
    assert!(seen(&lab_seen).is_empty());

    e.set_workflow_triggers(&me(), t()).unwrap();
    assert_eq!(stats(&e, "pages")["stale"], false);
    e.record_flow(page(port, "/vuln/", Origin::Proxy)).unwrap();
    until("runs after pinning", || debug_findings(&e) == 1).await;

    // The kill switch stops background runs.
    until("the job ends", || jobs_done(&e)).await;
    e.stop_agents(&me(), "test").unwrap();
    e.record_flow(page(port, "/safe/", Origin::Proxy)).unwrap();
    until("stopped", || {
        stats(&e, "pages")["stats"]["skipped"]["stopped"] == 1
    })
    .await;
    assert_eq!(seen(&lab_seen), vec!["/vuln/debug"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn findings_and_ended_jobs_start_runs_that_never_start_each_other() {
    let (port, _lab_seen) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.save_workflow(&me(), &probe("never", 1, 100)).unwrap();
    // Colours the finding's flow; sends nothing, so it needs no approval.
    let mark: Workflow = serde_json::from_value(serde_json::json!({
        "name": "mark", "max_sends": 0,
        "steps": [{"op": "color", "color": "red"}]
    }))
    .unwrap();
    e.save_workflow(&me(), &mark).unwrap();
    let note: Workflow = serde_json::from_value(serde_json::json!({
        "name": "note", "max_sends": 0,
        "params": {"job_id": null, "job_state": null},
        "steps": [{"op": "log", "message": "job {{job_id}} {{job_state}}"}]
    }))
    .unwrap();
    e.save_workflow(&me(), &note).unwrap();
    e.set_workflow_triggers(
        &me(),
        vec![
            trigger(serde_json::json!({
                "id": "mark-debug", "workflow": "mark", "on": "finding",
                "check": "workflow/debug-probe/*", "severity": "low"
            })),
            trigger(serde_json::json!({
                "id": "after-runs", "workflow": "note", "on": "job",
                "kinds": ["workflow_run"]
            })),
        ],
    )
    .unwrap();

    // A person's run raises the finding and ends a job: both triggers run.
    let flow = e.record_flow(page(port, "/vuln/", Origin::Proxy)).unwrap();
    let run = e
        .run_workflow(
            &me(),
            WorkflowRunSpec {
                workflow: Some("debug-probe".into()),
                flow: Some(flow.0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let finding_flow = run.findings[0].flow_id;
    until("coloured", || {
        e.query_flows(&format!("id={finding_flow}"), 1, None, false)
            .unwrap()
            .flows
            .remove(0)
            .auto_highlight
            .as_deref()
            == Some("red")
    })
    .await;
    until("job trigger", || {
        stats(&e, "after-runs")["stats"]["started"] == 1
    })
    .await;
    until("the jobs end", || jobs_done(&e)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    // The background runs' own jobs did not fire the job trigger again.
    assert_eq!(stats(&e, "after-runs")["stats"]["started"], 1);
    assert_eq!(stats(&e, "mark-debug")["stats"]["started"], 1);
}
