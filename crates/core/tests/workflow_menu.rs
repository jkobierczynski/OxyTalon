//! The right-click "Run workflow" catalogue and target resolution: a
//! finding, a flow query (an endpoint or site-map node) and a job result
//! each resolve to the flow a run reads, with the context values they
//! supply for the workflow's parameters; resolution is idempotent, so an
//! agent's held run keeps the flow the person saw.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::workflows::WorkflowRunSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, Store};
use oxytalon_workflow::{MenuTarget, Workflow};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn me() -> Origin {
    Origin::User("tester".into())
}

fn bot() -> Origin {
    Origin::Agent("bot".into())
}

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
                let body = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

/// A workflow that never sends: it echoes the context it was given and
/// raises an informational finding on the input flow.
fn echo() -> Workflow {
    serde_json::from_value(serde_json::json!({
        "name": "echo",
        "description": "echo the target context",
        "max_sends": 0,
        "params": {"host": null, "path": null},
        "steps": [
            {"op": "output", "value": "host={{host}} path={{path}}"},
            {"op": "finding", "check": "seen", "title": "seen {{path}}", "severity": "info"},
            {"op": "stop"}
        ]
    }))
    .unwrap()
}

/// A workflow that sends the input request once (so an agent must ask).
fn probe() -> Workflow {
    serde_json::from_value(serde_json::json!({
        "name": "probe",
        "description": "send the request once",
        "max_sends": 1,
        "steps": [
            {"op": "send", "request": "{{request}}", "into": "r"},
            {"op": "stop"}
        ]
    }))
    .unwrap()
}

fn captured(e: &Engine, port: u16, path: &str) -> i64 {
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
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
            body: br#"{"ok":true}"#.to_vec(),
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

fn one_finding(e: &Engine) -> oxytalon_store::Finding {
    let f = e
        .findings(&FindingFilter {
            source: Some("workflow".into()),
            ..FindingFilter::default()
        })
        .unwrap();
    assert_eq!(f.len(), 1, "exactly one finding");
    f.into_iter().next().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_menu_marks_pinned_and_unpinned_and_shadows_builtins() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    let all = e.workflow_menu(None).unwrap();
    let find = |name: &str| all.iter().find(|m| m.name == name).cloned();

    // The two new starters declare a menu block, so they are pinned.
    let auth = find("test-authorization").expect("test-authorization in the menu");
    assert!(auth.pinned);
    assert_eq!(auth.source, "builtin");
    assert_eq!(auth.kind, "active");
    assert!(auth.on.contains(&MenuTarget::Request));
    assert!(auth.acts);

    let jwt = find("inspect-jwt").expect("inspect-jwt in the menu");
    assert!(jwt.pinned);
    assert!(!jwt.acts, "inspect-jwt is passive");

    // A starter without a menu block is offered everywhere, un-pinned.
    let none = find("jwt-none").expect("jwt-none builtin");
    assert!(!none.pinned);
    assert_eq!(none.on.len(), MenuTarget::ALL.len());

    // Filtering to one menu keeps only entries that belong there.
    let on_finding = e.workflow_menu(Some(MenuTarget::Finding)).unwrap();
    assert!(
        on_finding
            .iter()
            .all(|m| m.on.contains(&MenuTarget::Finding))
    );

    // A saved workflow with a menu block shadows a built-in of its name.
    let shadow: Workflow = serde_json::from_value(serde_json::json!({
        "name": "jwt-none",
        "description": "my own",
        "max_sends": 1,
        "menu": {"label": "My JWT", "on": ["request"]},
        "steps": [{"op": "send", "request": "{{request}}", "into": "r"}, {"op": "stop"}]
    }))
    .unwrap();
    e.save_workflow(&me(), &shadow).unwrap();
    let all = e.workflow_menu(None).unwrap();
    let hits: Vec<_> = all.iter().filter(|m| m.name == "jwt-none").collect();
    assert_eq!(hits.len(), 1, "the saved one shadows the built-in");
    assert_eq!(hits[0].source, "saved");
    assert!(hits[0].pinned);
    assert_eq!(hits[0].label, "My JWT");
    assert_eq!(hits[0].on, vec![MenuTarget::Request]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finding_resolves_to_its_flow_with_context() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.save_workflow(&me(), &echo()).unwrap();

    let flow = captured(&e, port, "/vuln/me");
    // Raise a finding on the flow by running the echo workflow on it.
    e.run_workflow(
        &me(),
        WorkflowRunSpec {
            workflow: Some("echo".into()),
            flow: Some(flow),
            ..WorkflowRunSpec::default()
        },
    )
    .await
    .unwrap();
    let fid = one_finding(&e).id;

    // Run again on the finding; it resolves to the finding's flow and
    // fills the host/path parameters from what the finding knows.
    let r = e
        .run_workflow(
            &me(),
            WorkflowRunSpec {
                workflow: Some("echo".into()),
                finding: Some(fid),
                ..WorkflowRunSpec::default()
            },
        )
        .await
        .unwrap();
    let out = String::from_utf8(r.report.output.clone().unwrap_or_default()).unwrap();
    assert!(out.contains("host=127.0.0.1"), "{out}");
    assert!(out.contains("path=/vuln/me"), "{out}");
    // It ran on the finding's flow (the finding stays on that flow).
    assert_eq!(one_finding(&e).first_flow_id, Some(flow));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_filter_resolves_to_the_newest_matching_flow() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.save_workflow(&me(), &echo()).unwrap();
    captured(&e, port, "/a");
    captured(&e, port, "/b");

    let r = e
        .run_workflow(
            &me(),
            WorkflowRunSpec {
                workflow: Some("echo".into()),
                filter: Some("path=\"/b\"".into()),
                ..WorkflowRunSpec::default()
            },
        )
        .await
        .unwrap();
    let out = String::from_utf8(r.report.output.clone().unwrap_or_default()).unwrap();
    assert!(out.contains("path=/b"), "{out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_url_only_target_fills_host_and_path() {
    // A site-map node runs a workflow with only a URL (no flow). The host and
    // path parameters are filled from the URL, so a console recon script can
    // use {{host}} without a captured flow.
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.save_workflow(&me(), &echo()).unwrap();

    let url = format!("http://127.0.0.1:{port}/node/here");
    let r = e
        .run_workflow(
            &me(),
            WorkflowRunSpec {
                workflow: Some("echo".into()),
                url: Some(url),
                ..WorkflowRunSpec::default()
            },
        )
        .await
        .unwrap();
    let out = String::from_utf8(r.report.output.clone().unwrap_or_default()).unwrap();
    assert!(out.contains("host=127.0.0.1"), "{out}");
    assert!(out.contains("path=/node/here"), "{out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_run_on_a_finding_is_resolved_before_approval() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(100))
        .unwrap();
    e.save_workflow(&me(), &echo()).unwrap();
    e.save_workflow(&me(), &probe()).unwrap();

    // Raise a finding on a captured flow.
    let flow = captured(&e, port, "/vuln/me");
    e.run_workflow(
        &me(),
        WorkflowRunSpec {
            workflow: Some("echo".into()),
            flow: Some(flow),
            ..WorkflowRunSpec::default()
        },
    )
    .await
    .unwrap();
    let fid = one_finding(&e).id;

    // An agent runs the sending `probe` on the finding: it is held, with
    // the resolved flow named, and nothing is sent before approval.
    let spec = WorkflowRunSpec {
        workflow: Some("probe".into()),
        finding: Some(fid),
        ..WorkflowRunSpec::default()
    };
    let Performed::Pending(a) = e
        .perform(&bot(), Action::WorkflowRun(Box::new(spec)))
        .await
        .unwrap()
    else {
        panic!("held for approval");
    };
    assert!(
        a.summary.contains(&format!("on flow {flow}")),
        "the approval names the resolved flow: {}",
        a.summary
    );
    assert_eq!(
        seen.load(Ordering::SeqCst),
        0,
        "nothing sent before approval"
    );

    // Approving runs it on that same flow.
    let done = e.approve(&me(), a.id).await.unwrap();
    assert!(done.outcome.unwrap().ok);
    assert_eq!(seen.load(Ordering::SeqCst), 1);
}
