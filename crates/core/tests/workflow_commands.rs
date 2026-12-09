//! Workflows calling extension commands (M4d): a command step runs the
//! command as the workflow's actor; its sends count against the
//! workflow's max_sends (a command that may send more than is left does
//! not start); an agent's run of such a workflow waits for approval and
//! the approval names the commands; offline runs (hooks) refuse them.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::modules::Loadable;
use oxytalon_core::workflows::{PassiveHook, WorkflowRunSpec};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_ext::samples;
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use oxytalon_workflow::{RunStatus, Workflow};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn me() -> Origin {
    Origin::User("tester".into())
}

fn bot() -> Origin {
    Origin::Agent("bot".into())
}

/// Answers 200 and counts requests to `/ext`.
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
                if buf.starts_with(b"GET /ext ") {
                    seen.fetch_add(1, Ordering::SeqCst);
                }
                let _ = c
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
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
    e.set_module_loadable(
        &me(),
        Loadable {
            denied: Default::default(),
            allow_unsigned: true,
        },
    )
    .unwrap();
    // `ping` sends GET /ext to the URL it is given, at most twice.
    e.install_extension(
        &me(),
        &samples::sender_manifest("pinger", "send"),
        samples::sender_command().into_bytes(),
        true,
    )
    .unwrap();
    e.set_extension_enabled(&me(), "pinger", true).unwrap();
    e
}

fn pinging(port: u16, max_sends: u32) -> serde_json::Value {
    serde_json::json!({
        "name": "pinging", "max_sends": max_sends,
        "steps": [
            {"op": "command", "extension": "pinger", "command": "ping",
             "params": format!("\"http://127.0.0.1:{port}\""), "into": "out", "error": "why"},
            {"op": "output", "value": "{{out}}"}
        ]
    })
}

fn spec(def: serde_json::Value) -> WorkflowRunSpec {
    WorkflowRunSpec {
        definition: Some(def),
        ..WorkflowRunSpec::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_workflow_runs_an_extension_command_within_its_budget() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let r = e.run_workflow(&me(), spec(pinging(port, 2))).await.unwrap();
    assert_eq!(r.report.status, RunStatus::Completed, "{:?}", r.report);
    assert_eq!(r.report.output.as_deref(), Some(&b"\"sent\""[..]));
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert_eq!(r.report.sends.len(), 1, "the command's flow is listed");
    assert!(r.report.sends[0].flow_id.is_some());

    // The command may send twice; with one send left it does not start.
    let r = e.run_workflow(&me(), spec(pinging(port, 1))).await.unwrap();
    assert!(
        matches!(&r.report.status, RunStatus::Stopped { reason, .. } if reason.contains("max_sends")),
        "{:?}",
        r.report.status
    );
    assert_eq!(seen.load(Ordering::SeqCst), 1, "nothing more was sent");

    // A command out of scope: the extension sees the refusal, reported in
    // the error variable.
    let mut def = pinging(port, 2);
    def["steps"][0]["params"] = serde_json::json!("\"http://127.0.0.1:1\"");
    def["steps"][1]["value"] = serde_json::json!("{{why}}");
    let r = e.run_workflow(&me(), spec(def)).await.unwrap();
    assert_eq!(r.report.output.as_deref(), Some(&b"send refused"[..]));
    assert_eq!(seen.load(Ordering::SeqCst), 1);

    // Unknown extensions fail the run.
    let mut def = pinging(port, 2);
    def["steps"][0]["extension"] = serde_json::json!("nobody");
    let r = e.run_workflow(&me(), spec(def)).await.unwrap();
    assert!(
        matches!(r.report.status, RunStatus::Failed { .. }),
        "{:?}",
        r.report.status
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_needs_approval_and_hooks_refuse_commands() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(100))
        .unwrap();
    // Even with no send step, a command step makes the run an action.
    let err = e
        .run_workflow(&bot(), spec(pinging(port, 2)))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    let Performed::Pending(a) = e
        .perform(
            &bot(),
            Action::WorkflowRun(Box::new(spec(pinging(port, 2)))),
        )
        .await
        .unwrap()
    else {
        panic!("held for approval");
    };
    assert!(
        a.summary.contains("runs extension command(s) pinger/ping"),
        "{}",
        a.summary
    );
    assert_eq!(seen.load(Ordering::SeqCst), 0, "nothing before approval");
    let d = e.approve(&me(), a.id).await.unwrap();
    assert!(d.outcome.unwrap().ok);
    assert_eq!(seen.load(Ordering::SeqCst), 1);

    // A workflow with a command step cannot be a passive hook.
    let def: Workflow = serde_json::from_value(pinging(port, 2)).unwrap();
    e.save_workflow(&me(), &def).unwrap();
    let err = e
        .set_workflow_hooks(
            &me(),
            vec![PassiveHook {
                workflow: "pinging".into(),
                filter: None,
            }],
        )
        .unwrap_err();
    assert!(
        err.message.contains("extension commands"),
        "{}",
        err.message
    );
}
