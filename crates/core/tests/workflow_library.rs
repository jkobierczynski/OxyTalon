//! The built-in starter workflows: listed, copied into the saved set, run
//! by name (the saved set wins, the built-in is the fallback), and one
//! active probe (verb tampering, which uses the `each` loop) run end to end
//! against a lab that accepts every method on one path and forbids them on
//! another.

use std::path::Path;
use std::sync::Arc;

use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::workflows::WorkflowRunSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, Store};
use oxytalon_workflow::RunStatus;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn me() -> Origin {
    Origin::User("tester".into())
}

fn bot() -> Origin {
    Origin::Agent("bot".into())
}

/// A lab: `/open` answers 200 to every method; `/locked` answers 200 to GET
/// and 405 to anything else.
async fn origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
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
                let method = head.split(' ').next().unwrap_or("GET").to_string();
                let path = head.split(' ').nth(1).unwrap_or("/").to_string();
                let status = match path.as_str() {
                    "/open" => 200,
                    "/locked" if method == "GET" => 200,
                    "/locked" => 405,
                    _ => 404,
                };
                let body = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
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

/// Record a GET flow as if the proxy captured it.
fn captured(e: &Engine, port: u16, path: &str) -> i64 {
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: */*\r\n\r\n");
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

#[test]
fn the_catalogue_lists_starters_and_copy_saves_one() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), 1);
    let catalogue = e.builtin_workflows();
    assert!(catalogue.len() >= 10, "at least ten starters");
    assert!(catalogue.iter().any(|b| b.name == "jwt-none" && b.sends));
    assert!(
        catalogue
            .iter()
            .any(|b| b.name == "error-stack-trace" && !b.sends && b.kind == "passive")
    );

    // Copy one into the saved set under a new name; it becomes editable.
    let saved = e
        .copy_builtin_workflow(&me(), "jwt-none", Some("my-jwt"))
        .unwrap();
    assert_eq!(saved.name, "my-jwt");
    assert_eq!(e.workflows().unwrap().len(), 1);
    // A built-in that does not exist is refused.
    assert!(e.copy_builtin_workflow(&me(), "nope", None).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verb_tampering_flags_the_open_path_and_not_the_locked_one() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    let run_on = |flow| WorkflowRunSpec {
        // No saved "verb-tampering": the built-in is the fallback.
        workflow: Some("verb-tampering".into()),
        flow: Some(flow),
        ..WorkflowRunSpec::default()
    };

    let open = captured(&e, port, "/open");
    let r = e.run_workflow(&me(), run_on(open)).await.unwrap();
    assert_eq!(r.report.status, RunStatus::Completed, "{:?}", r.report);
    assert_eq!(r.report.sends.len(), 4, "POST, PUT, DELETE, PATCH");
    assert_eq!(r.findings.len(), 4, "every method accepted on /open");

    let locked = captured(&e, port, "/locked");
    let r = e.run_workflow(&me(), run_on(locked)).await.unwrap();
    assert_eq!(r.report.sends.len(), 4);
    assert!(r.findings.is_empty(), "405 on /locked: nothing flagged");

    let f = e
        .findings(&FindingFilter {
            source: Some("workflow".into()),
            ..FindingFilter::default()
        })
        .unwrap();
    assert_eq!(f.len(), 4);
    assert!(
        f.iter()
            .all(|f| f.check_id == "workflow/verb-tampering/verb-accepted")
    );
    assert!(f.iter().all(|f| f.path == "/open"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_runs_a_built_in_under_approval() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    // Budget big enough for the 4 sends; policy ask.
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(100))
        .unwrap();

    let open = captured(&e, port, "/open");
    let spec = WorkflowRunSpec {
        workflow: Some("verb-tampering".into()),
        flow: Some(open),
        ..WorkflowRunSpec::default()
    };
    // A built-in that sends is held for approval like any other run.
    let Performed::Pending(a) = e
        .perform(&bot(), Action::WorkflowRun(Box::new(spec)))
        .await
        .unwrap()
    else {
        panic!("held for approval");
    };
    let findings = || {
        e.findings(&FindingFilter {
            source: Some("workflow".into()),
            ..FindingFilter::default()
        })
        .unwrap()
        .len()
    };
    assert_eq!(findings(), 0, "nothing stored before approval");
    let done = e.approve(&me(), a.id).await.unwrap();
    let o = done.outcome.unwrap();
    assert!(o.ok, "{}", o.message);
    assert_eq!(findings(), 4);
}
