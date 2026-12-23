//! Workflows end to end: a lab origin that accepts unsigned JWTs on one
//! path and refuses them on its safe twin. A workflow forges the token,
//! sends through the connector, and raises a finding only on the vulnerable
//! path; scope, saving, agent approval and the kill switch apply.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use oxytalon_core::agent::{Action, Outcome, Performed, PolicyMode};
use oxytalon_core::workflows::WorkflowRunSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, Store};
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

fn workflow_findings(e: &Engine) -> Vec<oxytalon_store::Finding> {
    e.findings(&FindingFilter {
        source: Some("workflow".into()),
        ..FindingFilter::default()
    })
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_workflow_finds_the_vulnerable_path_and_not_its_twin() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    let def: Workflow = serde_json::from_value(jwt_none()).unwrap();
    let saved = e.save_workflow(&me(), &def).unwrap();
    assert_eq!(saved.name, "jwt-none-lab");
    assert_eq!(e.workflows().unwrap().len(), 1);

    let vuln = captured(&e, port, "/vuln/me");
    let safe = captured(&e, port, "/safe/me");
    let run = |flow| WorkflowRunSpec {
        workflow: Some("jwt-none-lab".into()),
        flow: Some(flow),
        ..WorkflowRunSpec::default()
    };

    let r = e.run_workflow(&me(), run(vuln)).await.unwrap();
    assert_eq!(r.report.status, RunStatus::Completed, "{:?}", r.report);
    assert_eq!(r.report.sends.len(), 1);
    assert_eq!(r.report.sends[0].status, Some(200));
    assert_eq!(r.findings.len(), 1, "{r:?}");
    assert!(r.findings[0].new);
    let sent_flow = r.report.sends[0].flow_id.expect("recorded");
    assert_eq!(r.findings[0].flow_id, sent_flow);

    let f = workflow_findings(&e);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].check_id, "workflow/jwt-none-lab/accepted");
    assert_eq!(f[0].title, "Unsigned JWT accepted at /vuln/me");
    assert_eq!(f[0].path, "/vuln/me");
    assert_eq!(f[0].source, "workflow");
    // Evidence is redacted like every other source (a JWT is a secret).
    assert!(
        f[0].evidence.excerpt.contains("redacted"),
        "{}",
        f[0].evidence.excerpt
    );

    // The sent flow carries the forged token and is tagged as the
    // workflow's.
    let detail = e.get_flow(sent_flow, 0, 0).unwrap();
    assert_eq!(detail.flow.origin, me());
    let trace = e.trace_flow(sent_flow).unwrap();
    assert_eq!(trace.request.component.as_deref(), Some("workflow"));
    assert_eq!(trace.request.test.as_deref(), Some("jwt-none-lab #5"));

    // The safe twin refuses the token: a send, no finding.
    let r = e.run_workflow(&me(), run(safe)).await.unwrap();
    assert_eq!(r.report.sends[0].status, Some(401));
    assert!(r.findings.is_empty());
    assert_eq!(workflow_findings(&e).len(), 1);

    // Running again de-duplicates.
    let r = e.run_workflow(&me(), run(vuln)).await.unwrap();
    assert!(!r.findings[0].new);
    assert_eq!(workflow_findings(&e).len(), 1);
    assert_eq!(seen.load(Ordering::SeqCst), 3);

    // Every run is audited.
    let runs = e
        .audit(200)
        .unwrap()
        .into_iter()
        .filter(|a| a.action == "workflow.run")
        .count();
    assert_eq!(runs, 3);

    e.delete_workflow(&me(), "jwt-none-lab").unwrap();
    let err = e.run_workflow(&me(), run(vuln)).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sends_out_of_scope_are_refused_and_nothing_leaves() {
    let (port, seen) = origin().await;
    let (other, other_seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let spec = WorkflowRunSpec {
        definition: Some(serde_json::json!({
            "name": "escape", "max_sends": 2,
            "steps": [
                {"op": "send", "request": "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "into": "a"},
                {"op": "send", "target": format!("http://127.0.0.1:{other}"),
                 "request": "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "into": "b"},
                {"op": "log", "message": "after"}
            ]
        })),
        url: Some(format!("http://127.0.0.1:{port}")),
        ..WorkflowRunSpec::default()
    };
    let r = e.run_workflow(&me(), spec).await.unwrap();
    assert!(
        matches!(&r.report.status, RunStatus::OutOfScope { step, .. } if step == "#2"),
        "{:?}",
        r.report.status
    );
    assert!(r.report.log.is_empty());
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert_eq!(other_seen.load(Ordering::SeqCst), 0, "nothing left scope");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_only_workflow_raises_findings_on_its_input_flow() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let flow = captured(&e, port, "/vuln/me");
    let spec = WorkflowRunSpec {
        definition: Some(serde_json::json!({
            "name": "debug-leak", "max_sends": 0,
            "steps": [
                {"op": "extract", "from": "response", "json": "debug", "into": "debug"},
                {"op": "finding", "if": {"var": "debug", "matches": "stack trace"},
                 "check": "stack", "title": "Debug output", "severity": "low",
                 "evidence": "{{debug}}", "param": "debug"}
            ]
        })),
        flow: Some(flow),
        ..WorkflowRunSpec::default()
    };
    // An agent may run it directly: it never sends.
    let r = e.run_workflow(&bot(), spec.clone()).await.unwrap();
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].flow_id, flow);
    assert_eq!(seen.load(Ordering::SeqCst), 0);
    let f = workflow_findings(&e);
    assert_eq!(f[0].param.as_deref(), Some("debug"));
    assert_eq!(f[0].raised_by, "agent:bot");

    // A finding with no flow to attach to is reported, not stored.
    let spec = WorkflowRunSpec {
        definition: Some(serde_json::json!({
            "name": "nowhere", "max_sends": 0,
            "steps": [{"op": "finding", "check": "x", "title": "t"}]
        })),
        ..WorkflowRunSpec::default()
    };
    let r = e.run_workflow(&me(), spec).await.unwrap();
    assert!(r.findings.is_empty());
    assert_eq!(r.skipped_findings.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_run_waits_for_approval_and_respects_the_kill_switch() {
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
        ..WorkflowRunSpec::default()
    };

    // An agent cannot skip the approval path for a sending workflow.
    let err = e.run_workflow(&bot(), spec.clone()).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);

    let Performed::Pending(a) = e
        .perform(&bot(), Action::WorkflowRun(Box::new(spec.clone())))
        .await
        .unwrap()
    else {
        panic!("held for approval");
    };
    assert_eq!(a.cost, 1);
    assert!(
        a.summary.contains("run workflow \"jwt-none-lab\" on flow"),
        "{}",
        a.summary
    );
    assert!(a.request.is_some(), "the input request is shown");
    assert_eq!(
        seen.load(Ordering::SeqCst),
        0,
        "nothing sent before approval"
    );

    // The saved workflow changes; the approved run is the one approved.
    let mut changed = def.clone();
    changed.max_sends = 0;
    changed.steps = vec![serde_json::from_value(serde_json::json!({"op": "stop"})).unwrap()];
    e.save_workflow(&me(), &changed).unwrap();
    let done = e.approve(&me(), a.id).await.unwrap();
    let o = done.outcome.unwrap();
    assert!(o.ok, "{}", o.message);
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert_eq!(workflow_findings(&e).len(), 1);

    // Saving and deleting are changes an agent must ask for too.
    let Performed::Pending(_) = e
        .perform(
            &bot(),
            Action::WorkflowDelete {
                name: "jwt-none-lab".into(),
            },
        )
        .await
        .unwrap()
    else {
        panic!("held");
    };

    // Kill switch: refused outright.
    e.stop_agents(&me(), "test").unwrap();
    let err = e
        .perform(&bot(), Action::WorkflowRun(Box::new(spec)))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);

    // A person's run through perform runs at once.
    let spec = WorkflowRunSpec {
        definition: Some(jwt_none()),
        flow: Some(vuln),
        ..WorkflowRunSpec::default()
    };
    match e
        .perform(&me(), Action::WorkflowRun(Box::new(spec)))
        .await
        .unwrap()
    {
        Performed::Done(Outcome::WorkflowRan(r)) => assert_eq!(r.report.sends.len(), 1),
        other => panic!("{other:?}"),
    }
}

/// Raises a finding when the decoded response leaks a stack trace.
fn debug_leak() -> Workflow {
    Workflow::from_json(
        serde_json::json!({
            "name": "debug-leak", "max_sends": 0,
            "steps": [
                {"op": "extract", "from": "response", "json": "debug", "into": "debug"},
                {"op": "finding", "if": {"var": "debug", "matches": "stack trace"},
                 "check": "stack", "title": "Debug output at {{request.path}}",
                 "severity": "low", "evidence": "{{debug}}", "param": "debug"}
            ]
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap()
}

fn hook(name: &str, filter: Option<&str>) -> oxytalon_core::workflows::PassiveHook {
    oxytalon_core::workflows::PassiveHook {
        workflow: name.into(),
        filter: filter.map(str::to_string),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passive_hooks_run_on_scanned_flows_and_never_send() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.save_workflow(&me(), &debug_leak()).unwrap();
    let jwt = Workflow::from_json(jwt_none().to_string().as_bytes()).unwrap();
    e.save_workflow(&me(), &jwt).unwrap();

    // A workflow that sends cannot be a hook; agents cannot set hooks;
    // unknown workflows and bad filters are refused.
    let err = e
        .set_workflow_hooks(&me(), vec![hook("jwt-none-lab", None)])
        .unwrap_err();
    assert!(err.message.contains("must not send"), "{}", err.message);
    let err = e
        .set_workflow_hooks(&bot(), vec![hook("debug-leak", None)])
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert_eq!(
        e.set_workflow_hooks(&me(), vec![hook("nope", None)])
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    assert!(
        e.set_workflow_hooks(&me(), vec![hook("debug-leak", Some("path:("))])
            .is_err()
    );
    assert!(e.workflow_hooks().unwrap().is_empty());

    e.set_workflow_hooks(&me(), vec![hook("debug-leak", Some("path:/vuln/*"))])
        .unwrap();
    let vuln = captured(&e, port, "/vuln/me");
    captured(&e, port, "/safe/me");
    assert!(e.passive_idle(std::time::Duration::from_secs(10)).await);
    let f = workflow_findings(&e);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].check_id, "workflow/debug-leak/stack");
    assert_eq!(f[0].path, "/vuln/me");
    assert_eq!(f[0].raised_by, "system");
    assert_eq!(f[0].first_flow_id, Some(vuln));
    assert_eq!(seen.load(Ordering::SeqCst), 0, "a hook never sends");

    // While hooked, the workflow cannot gain a send step or be deleted.
    let mut v = serde_json::to_value(debug_leak()).unwrap();
    v["steps"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"op": "send", "request": "{{request}}", "into": "r"}));
    v["max_sends"] = 1.into();
    let changed = Workflow::from_json(v.to_string().as_bytes()).unwrap();
    let err = e.save_workflow(&me(), &changed).unwrap_err();
    assert!(err.message.contains("passive workflow"), "{}", err.message);
    assert!(e.delete_workflow(&me(), "debug-leak").is_err());

    // The change is audited; clearing the hooks frees the workflow.
    assert!(
        e.audit(200)
            .unwrap()
            .iter()
            .any(|a| a.action == "workflow.hooks.set")
    );
    e.set_workflow_hooks(&me(), Vec::new()).unwrap();
    e.delete_workflow(&me(), "debug-leak").unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_workflow_processes_fuzzer_payloads() {
    use oxytalon_core::jobs::{
        Attack, FuzzSpec, JobLimits, JobResultQuery, JobSource, Markers, PayloadSet,
        PayloadWorkflow, PointSpec,
    };
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let wrap = Workflow::from_json(
        br#"{"name":"wrap","steps":[
            {"op":"branch","when":{"var":"payload","equals":"skip"},"then":"end"},
            {"op":"codec","input":"{{payload}}","ops":["base64 encode"],"into":"b"},
            {"op":"output","value":"x{{b}}"},
            {"id":"end","op":"stop"}]}"#,
    )
    .unwrap();
    e.save_workflow(&me(), &wrap).unwrap();
    let jwt = Workflow::from_json(jwt_none().to_string().as_bytes()).unwrap();
    e.save_workflow(&me(), &jwt).unwrap();

    let spec = |name: &str| FuzzSpec {
        transform: false,
        flag_reflected: false,
        follow_redirects: oxytalon_core::jobs::FollowRedirects::Never,
        redirect_cookies: false,
        source: JobSource::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: b"GET /?q=\xc2\xa7a\xc2\xa7 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            sni: None,
            http_version: None,
        },
        points: PointSpec::Markers(Markers::default()),
        attack: Attack::Sniper,
        copies: Vec::new(),
        recursive: None,
        pool: None,
        sets: vec![PayloadSet::list([b"hi".to_vec(), b"skip".to_vec()])],
        limits: JobLimits {
            rate_per_s: 1000.0,
            ..JobLimits::default()
        },
        grep: Vec::new(),
        update_content_length: false,
        baseline: false,
        session: None,
        payload_workflow: Some(PayloadWorkflow {
            name: name.into(),
            definition: None,
        }),
        ws: None,
    };

    // A sending workflow is refused as a processor.
    let err = e.start_fuzz(&me(), spec("jwt-none-lab")).unwrap_err();
    assert!(err.message.contains("must not send"), "{}", err.message);
    assert!(
        e.preview_fuzz(&me(), &spec("wrap"))
            .unwrap()
            .message
            .unwrap()
            .contains("payloads processed by workflow \"wrap\"")
    );

    let job = e.start_fuzz(&me(), spec("wrap")).unwrap();
    let start = std::time::Instant::now();
    while oxytalon_store::job_state_live(&e.get_job(job.id).unwrap().state) {
        assert!(start.elapsed() < std::time::Duration::from_secs(20));
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let mut results = e
        .job_results(job.id, JobResultQuery::default())
        .unwrap()
        .results;
    results.sort_by_key(|r| r.seq);
    assert_eq!(results.len(), 2);
    // "hi" went out as its processed form; "skip" set no output and was
    // not sent.
    assert_eq!(results[0].payloads, vec![Some("xaGk=".to_string())]);
    assert!(results[0].flow_id.is_some() && results[0].error.is_none());
    assert!(results[1].flow_id.is_none());
    assert!(
        results[1]
            .error
            .as_deref()
            .unwrap()
            .contains("set no output"),
        "{:?}",
        results[1].error
    );
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    let flow = e
        .get_flow(results[0].flow_id.unwrap(), 4096, 0)
        .unwrap()
        .flow;
    assert!(flow.target.contains("q=xaGk="), "{}", flow.target);
}

fn debug_req(
    def: serde_json::Value,
    flow: i64,
    breakpoints: &[&str],
    pause: bool,
) -> oxytalon_core::workflow_debug::DebugStartReq {
    serde_json::from_value(serde_json::json!({
        "run": {"definition": def, "flow": flow},
        "breakpoints": breakpoints,
        "pause": pause,
    }))
    .unwrap()
}

fn control(id: &serde_json::Value, op: &str) -> oxytalon_core::workflow_debug::DebugControlReq {
    serde_json::from_value(serde_json::json!({"id": id, "op": op})).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_debug_session_steps_pauses_at_breakpoints_and_sends_only_when_told() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let flow = captured(&e, port, "/vuln/me");

    // Paused before the first step; nothing has run.
    let v = e
        .workflow_debug_start(&me(), debug_req(jwt_none(), flow, &[], true))
        .await
        .unwrap();
    let id = v["id"].clone();
    assert_eq!(v["status"], "paused");
    assert_eq!(v["at"]["step"], 0);
    assert_eq!(v["steps_run"], 0);
    assert_eq!(v["steps"].as_array().unwrap().len(), 7);
    assert!(
        v["vars"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["name"] == "request")
    );

    // One step: the extract ran and its output is in the trace.
    let v = e
        .workflow_debug_control(&me(), control(&id, "step"))
        .await
        .unwrap();
    assert_eq!(v["status"], "paused");
    assert_eq!(v["at"]["step"], 1);
    assert_eq!(v["trace"][0]["op"], "extract");
    assert_eq!(v["trace"][0]["outputs"][0]["name"], "claims");
    assert!(
        v["vars"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["name"] == "claims")
    );

    // A breakpoint on the send: continue stops before it, nothing sent.
    let bp: oxytalon_core::workflow_debug::DebugControlReq = serde_json::from_value(
        serde_json::json!({"id": id, "op": "breakpoints", "breakpoints": ["#5"]}),
    )
    .unwrap();
    let v = e.workflow_debug_control(&me(), bp).await.unwrap();
    assert_eq!(v["breakpoints"][0], "#5");
    let v = e
        .workflow_debug_control(&me(), control(&id, "continue"))
        .await
        .unwrap();
    assert_eq!(v["status"], "paused");
    assert_eq!(v["at"]["label"], "#5");
    assert_eq!(seen.load(Ordering::SeqCst), 0);
    // `since` gives only the new trace entries.
    let st: oxytalon_core::workflow_debug::DebugStateReq =
        serde_json::from_value(serde_json::json!({"id": id, "since": 2})).unwrap();
    let s = e.workflow_debug_state(&me(), st).unwrap();
    assert_eq!(s["trace_from"], 2);
    assert_eq!(s["trace"].as_array().unwrap().len(), 2);

    // Continue to the end: one send, the finding stored, the run audited.
    let v = e
        .workflow_debug_control(&me(), control(&id, "continue"))
        .await
        .unwrap();
    assert_eq!(v["status"], "finished");
    assert_eq!(v["result"]["report"]["status"]["state"], "completed");
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert_eq!(workflow_findings(&e).len(), 1);
    let send_step = v["trace"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["op"] == "send")
        .unwrap();
    assert_eq!(send_step["send"], 0);
    assert!(
        e.workflow_debug_control(&me(), control(&id, "step"))
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopped_session_sends_nothing_and_agents_debug_only_offline_workflows() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let flow = captured(&e, port, "/vuln/me");

    let v = e
        .workflow_debug_start(&me(), debug_req(jwt_none(), flow, &[], true))
        .await
        .unwrap();
    let v = e
        .workflow_debug_control(&me(), control(&v["id"], "stop"))
        .await
        .unwrap();
    assert_eq!(v["status"], "finished");
    assert_eq!(v["result"]["report"]["status"]["state"], "stopped");
    assert_eq!(seen.load(Ordering::SeqCst), 0);

    // An agent may not debug a workflow that sends...
    let err = e
        .workflow_debug_start(&bot(), debug_req(jwt_none(), flow, &[], true))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    // ...but may debug one that never sends, and only its own sessions.
    let offline = serde_json::to_value(debug_leak()).unwrap();
    let v = e
        .workflow_debug_start(&bot(), debug_req(offline, flow, &[], false))
        .await
        .unwrap();
    assert_eq!(v["status"], "finished");
    let other = e
        .workflow_debug_start(&me(), debug_req(jwt_none(), flow, &[], true))
        .await
        .unwrap();
    let st: oxytalon_core::workflow_debug::DebugStateReq =
        serde_json::from_value(serde_json::json!({"id": other["id"]})).unwrap();
    assert_eq!(
        e.workflow_debug_state(&bot(), st).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    // An unknown breakpoint is refused.
    let bad = e
        .workflow_debug_start(&me(), debug_req(jwt_none(), flow, &["nope"], true))
        .await
        .unwrap_err();
    assert_eq!(bad.code, ErrorCode::InvalidArgument);
}

fn auto_color(e: &Engine, id: i64) -> Option<String> {
    e.query_flows(&format!("id={id}"), 1, None, false)
        .unwrap()
        .flows
        .remove(0)
        .auto_highlight
}

/// Colours the flow, computes with JavaScript and runs a shell command
/// whose output becomes a finding's evidence.
fn painter() -> Workflow {
    Workflow::from_json(
        serde_json::json!({
            "name": "painter", "max_sends": 0,
            "steps": [
                {"op": "color", "color": "#123abc"},
                {"op": "javascript", "input": "{{response.body}}",
                 "code": "JSON.parse(input).user.toUpperCase()", "into": "who"},
                {"op": "shell", "command": "echo shell-ran", "into": "out"},
                {"op": "finding", "check": "who", "title": "User {{who}}",
                 "evidence": "{{out}}", "param": "user"}
            ]
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn color_javascript_and_shell_steps_with_the_shell_switch() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    // Shell steps are off by default: a workflow with one is not saved,
    // and only a person switches them on.
    assert!(!e.workflow_shell().unwrap());
    let err = e.save_workflow(&me(), &painter()).unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{}", err.message);
    assert_eq!(
        e.set_workflow_shell(&bot(), true).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    e.set_workflow_shell(&me(), true).unwrap();
    assert!(
        e.audit(200)
            .unwrap()
            .iter()
            .any(|a| a.action == "workflows.shell.set")
    );
    e.save_workflow(&me(), &painter()).unwrap();

    // An active run on a flow: coloured, computed, shell output kept.
    let flow = captured(&e, port, "/safe/me");
    // The passive scanner (and its Highlighter) has had its turn first.
    assert!(e.passive_idle(std::time::Duration::from_secs(10)).await);
    let run = e
        .run_workflow(
            &me(),
            WorkflowRunSpec {
                workflow: Some("painter".into()),
                flow: Some(flow),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(run.report.status, RunStatus::Completed, "{:?}", run.report);
    assert_eq!(auto_color(&e, flow).as_deref(), Some("#123abc"));
    let f = workflow_findings(&e);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].title, "User ANN");
    assert!(
        f[0].evidence.excerpt.contains("shell-ran"),
        "{:?}",
        f[0].evidence
    );

    // Agents never run (or save) workflows with shell steps.
    let err = e
        .run_workflow(
            &bot(),
            WorkflowRunSpec {
                workflow: Some("painter".into()),
                flow: Some(flow),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{}", err.message);
    assert!(e.save_workflow(&bot(), &painter()).is_err());

    // As a passive workflow, it colours the flows it is run on.
    e.set_workflow_hooks(&me(), vec![hook("painter", Some("path:/vuln/*"))])
        .unwrap();
    let vuln = captured(&e, port, "/vuln/me");
    let other = captured(&e, port, "/other");
    assert!(e.passive_idle(std::time::Duration::from_secs(10)).await);
    assert_eq!(auto_color(&e, vuln).as_deref(), Some("#123abc"));
    assert_ne!(auto_color(&e, other).as_deref(), Some("#123abc"));

    // Switched off, its shell step fails and the run ends there: the
    // colour step before it still ran.
    e.set_workflow_shell(&me(), false).unwrap();
    let again = captured(&e, port, "/vuln/again");
    assert!(e.passive_idle(std::time::Duration::from_secs(10)).await);
    assert_eq!(auto_color(&e, again).as_deref(), Some("#123abc"));
    assert_eq!(
        workflow_findings(&e).len(),
        2,
        "only the run before the switch"
    );
    assert_eq!(seen.load(Ordering::SeqCst), 0, "nothing was sent");
}

/// A `console` step opens a streaming console on the daemon's host. It is a
/// shell step, so it is gated by the `workflows.shell` switch and refused for
/// agents; a person's run starts a console that the Console view then shows.
fn opener() -> Workflow {
    Workflow::from_json(
        serde_json::json!({
            "name": "opener", "max_sends": 0,
            "steps": [
                {"op": "console", "command": "echo console-ran", "into": "cid"}
            ]
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_console_step_opens_a_console_gated_by_the_shell_switch() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    // A console step is a shell step: off by default, person-only switch.
    let err = e.save_workflow(&me(), &opener()).unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{}", err.message);
    e.set_workflow_shell(&me(), true).unwrap();
    e.save_workflow(&me(), &opener()).unwrap();

    // Agents can neither save nor run a workflow with a console step.
    assert!(e.save_workflow(&bot(), &opener()).is_err());
    let err = e
        .run_workflow(
            &bot(),
            WorkflowRunSpec {
                workflow: Some("opener".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{}", err.message);

    // A person's run opens a console the Console view can list.
    let run = e
        .run_workflow(
            &me(),
            WorkflowRunSpec {
                workflow: Some("opener".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(run.report.status, RunStatus::Completed, "{:?}", run.report);
    let consoles = e.list_consoles(&me()).unwrap();
    assert!(
        consoles.iter().any(|c| c.command == "echo console-ran"),
        "{consoles:?}"
    );
    // Agents cannot read consoles either.
    assert!(e.list_consoles(&bot()).is_err());
}
