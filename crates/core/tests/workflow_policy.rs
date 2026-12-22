//! Execution policies: what a workflow run may send. Tests that try to
//! break them: a request to another host, a POST under a GET-only policy,
//! a run past its budget and its daily cap, the rate, and agents that try
//! to widen a policy or skip its approval.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::workflows::WorkflowRunSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{ResultQuery, Store};
use oxytalon_workflow::{RunStatus, Workflow};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// The lab origin: records each request's method and path, answers 200.
async fn origin() -> (u16, Arc<Mutex<Vec<String>>>) {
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
                let line = head.lines().next().unwrap_or("").to_string();
                let mut words = line.split(' ');
                let m = words.next().unwrap_or("");
                let p = words.next().unwrap_or("");
                seen.lock().unwrap().push(format!("{m} {p}"));
                let body = "ok";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

fn bot() -> Origin {
    Origin::Agent("bot".into())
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

fn send(method: &str, path: &str, target: Option<&str>) -> serde_json::Value {
    let mut s = serde_json::json!({
        "op": "send",
        "request": format!("{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"),
        "into": "r"
    });
    if let Some(t) = target {
        s["target"] = t.into();
    }
    s
}

fn run_spec(def: serde_json::Value, port: u16) -> WorkflowRunSpec {
    WorkflowRunSpec {
        definition: Some(def),
        url: Some(format!("http://127.0.0.1:{port}")),
        ..WorkflowRunSpec::default()
    }
}

fn seen_list(seen: &Mutex<Vec<String>>) -> Vec<String> {
    seen.lock().unwrap().clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn methods_and_hosts_outside_the_policy_are_refused_and_counted() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    // The default policy: GET, HEAD and OPTIONS. A POST is refused, nothing
    // reaches the origin, and the run goes on to the GET after it.
    let def = serde_json::json!({
        "name": "verbs", "max_sends": 5,
        "steps": [send("POST", "/post", None), send("DELETE", "/del", None), send("GET", "/get", None)]
    });
    let run = e.run_workflow(&me(), run_spec(def, port)).await.unwrap();
    assert_eq!(run.report.status, RunStatus::Completed, "{:?}", run.report);
    assert_eq!(seen_list(&seen), vec!["GET /get"]);
    let job = e.get_job(run.job_id.unwrap()).unwrap();
    assert_eq!((job.sent, job.refused, job.errors), (1, 2, 0), "{job:?}");
    let summary = job.summary.unwrap();
    assert_eq!(summary["refused_by_policy"], 2);
    assert_eq!(
        summary["policy"]["methods"],
        serde_json::json!(["GET", "HEAD", "OPTIONS"])
    );
    let page = e.job_results(job.id, ResultQuery::default()).unwrap();
    assert!(page.results[0].refused);
    assert!(
        page.results[0]
            .error
            .as_deref()
            .unwrap()
            .contains("method POST"),
        "{:?}",
        page.results[0]
    );
    assert!(
        run.report
            .log
            .iter()
            .any(|l| l.contains("refused by policy"))
    );

    // Another host in scope (localhost resolves to 127.0.0.1) but not in
    // the policy's hosts: refused, never sent.
    seen.lock().unwrap().clear();
    let other = format!("http://localhost:{port}");
    let def = serde_json::json!({
        "name": "hosts", "max_sends": 5,
        "policy": {"hosts": ["127.0.0.1"]},
        "steps": [send("GET", "/other", Some(&other)), send("GET", "/mine", None)]
    });
    let run = e.run_workflow(&me(), run_spec(def, port)).await.unwrap();
    assert_eq!(run.report.status, RunStatus::Completed, "{:?}", run.report);
    assert_eq!(seen_list(&seen), vec!["GET /mine"]);
    assert!(
        run.report.sends[0]
            .error
            .as_deref()
            .unwrap()
            .contains("host localhost")
    );

    // stop_on_refusal ends the run at the first refusal.
    seen.lock().unwrap().clear();
    let def = serde_json::json!({
        "name": "strict", "max_sends": 5,
        "policy": {"stop_on_refusal": true},
        "steps": [send("PUT", "/put", None), send("GET", "/after", None)]
    });
    let run = e.run_workflow(&me(), run_spec(def, port)).await.unwrap();
    assert!(
        matches!(&run.report.status, RunStatus::Stopped { reason, .. } if reason.contains("stop_on_refusal")),
        "{:?}",
        run.report.status
    );
    assert!(seen_list(&seen).is_empty());

    // A policy that allows POST lets it through (a person may save it).
    seen.lock().unwrap().clear();
    let def: Workflow = serde_json::from_value(serde_json::json!({
        "name": "poster", "max_sends": 1,
        "policy": {"methods": ["POST"]},
        "steps": [send("POST", "/post", None)]
    }))
    .unwrap();
    e.save_workflow(&me(), &def).unwrap();
    let run = e
        .run_workflow(
            &me(),
            WorkflowRunSpec {
                workflow: Some("poster".into()),
                url: Some(format!("http://127.0.0.1:{port}")),
                ..WorkflowRunSpec::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(run.report.status, RunStatus::Completed, "{:?}", run.report);
    assert_eq!(seen_list(&seen), vec!["POST /post"]);

    // The policy is part of the saved definition's audit entry.
    let audit = e.audit(500).unwrap();
    let save = audit
        .iter()
        .find(|a| a.action == "workflow.save" && a.args["name"] == "poster")
        .unwrap();
    assert_eq!(save.args["policy"]["methods"], serde_json::json!(["POST"]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_budget_the_daily_cap_and_the_rate_hold() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let gets = |n: usize| -> Vec<serde_json::Value> {
        (0..n)
            .map(|i| send("GET", &format!("/{i}"), None))
            .collect()
    };

    // max_requests 2 under max_sends 5: the third request stops the run.
    let def = serde_json::json!({
        "name": "budget", "max_sends": 5, "policy": {"max_requests": 2},
        "steps": gets(4)
    });
    let run = e.run_workflow(&me(), run_spec(def, port)).await.unwrap();
    assert!(
        matches!(&run.report.status, RunStatus::Stopped { reason, .. } if reason.contains("budget of 2")),
        "{:?}",
        run.report.status
    );
    assert_eq!(seen_list(&seen).len(), 2);
    let job = e.get_job(run.job_id.unwrap()).unwrap();
    assert_eq!(job.total, 2, "the job's total is the policy's budget");

    // daily_cap 3 for all runs of the workflow together: the first run
    // sends 2, the second stops after 1.
    seen.lock().unwrap().clear();
    let capped = || {
        serde_json::json!({
            "name": "capped", "max_sends": 5, "policy": {"daily_cap": 3, "rate": 1000},
            "steps": gets(2)
        })
    };
    let first = e
        .run_workflow(&me(), run_spec(capped(), port))
        .await
        .unwrap();
    assert_eq!(first.report.status, RunStatus::Completed);
    let second = e
        .run_workflow(&me(), run_spec(capped(), port))
        .await
        .unwrap();
    assert!(
        matches!(&second.report.status, RunStatus::Stopped { reason, .. } if reason.contains("daily cap of 3")),
        "{:?}",
        second.report.status
    );
    assert_eq!(seen_list(&seen).len(), 3);
    assert_eq!(e.workflow_sent_today("capped"), 3);

    // A reopened engine counts today's requests from the stored flows.
    drop(e);
    let e = Engine::open(
        dir.path(),
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    let third = e
        .run_workflow(&me(), run_spec(capped(), port))
        .await
        .unwrap();
    assert!(
        matches!(&third.report.status, RunStatus::Stopped { reason, .. } if reason.contains("daily cap")),
        "{:?}",
        third.report.status
    );
    assert_eq!(seen_list(&seen).len(), 3, "nothing more after a restart");

    // rate 10/s: four requests take at least 300 ms.
    let def = serde_json::json!({
        "name": "paced", "max_sends": 4, "policy": {"rate": 10},
        "steps": gets(4)
    });
    let t = Instant::now();
    let run = e.run_workflow(&me(), run_spec(def, port)).await.unwrap();
    assert_eq!(run.report.status, RunStatus::Completed);
    assert!(
        t.elapsed() >= Duration::from_millis(290),
        "{:?}",
        t.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agents_cannot_widen_a_policy_or_skip_its_approval() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    // The agent policy would run sends at once.
    e.set_agent_policy(&me(), Some(PolicyMode::Auto), Some(1000))
        .unwrap();

    // Saving a policy that allows POST is for a person.
    let wide: Workflow = serde_json::from_value(serde_json::json!({
        "name": "wide", "max_sends": 1,
        "policy": {"methods": ["GET", "POST"], "approval": "never"},
        "steps": [send("POST", "/post", None)]
    }))
    .unwrap();
    let err = e
        .perform(&bot(), Action::WorkflowSave(Box::new(wide.clone())))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{err:?}");
    assert!(err.message.contains("method POST"), "{}", err.message);
    assert_eq!(
        e.save_workflow(&bot(), &wide).unwrap_err().code,
        ErrorCode::PermissionDenied
    );

    // The default policy's `approval: always` holds an agent's run even
    // under auto; the approval names the policy.
    let def = serde_json::json!({
        "name": "plain", "max_sends": 3, "policy": {"max_requests": 2},
        "steps": [send("GET", "/a", None)]
    });
    let Performed::Pending(a) = e
        .perform(&bot(), Action::WorkflowRun(Box::new(run_spec(def, port))))
        .await
        .unwrap()
    else {
        panic!("held: approval always");
    };
    assert_eq!(a.cost, 2, "the cost is the policy's budget");
    assert!(
        a.summary.contains("methods GET HEAD OPTIONS"),
        "{}",
        a.summary
    );
    assert!(seen_list(&seen).is_empty());

    // `approval: never` lets the agent policy decide: under auto it runs.
    let def = serde_json::json!({
        "name": "quick", "max_sends": 1, "policy": {"approval": "never"},
        "steps": [send("GET", "/quick", None)]
    });
    match e
        .perform(&bot(), Action::WorkflowRun(Box::new(run_spec(def, port))))
        .await
        .unwrap()
    {
        Performed::Done(_) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(seen_list(&seen), vec!["GET /quick"]);

    // An agent's own definition that widens the methods is held, whatever
    // its approval field says.
    let mut def = serde_json::to_value(&wide).unwrap();
    def["name"] = "wide2".into();
    match e
        .perform(&bot(), Action::WorkflowRun(Box::new(run_spec(def, port))))
        .await
        .unwrap()
    {
        Performed::Pending(a) => assert!(a.summary.contains("POST"), "{}", a.summary),
        other => panic!("{other:?}"),
    }
    assert_eq!(seen_list(&seen), vec!["GET /quick"], "nothing more sent");

    // A person-saved policy with POST and approval never: the person
    // decided, so the agent policy runs it.
    e.save_workflow(&me(), &wide).unwrap();
    match e
        .perform(
            &bot(),
            Action::WorkflowRun(Box::new(WorkflowRunSpec {
                workflow: Some("wide".into()),
                url: Some(format!("http://127.0.0.1:{port}")),
                ..WorkflowRunSpec::default()
            })),
        )
        .await
        .unwrap()
    {
        Performed::Done(_) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(seen_list(&seen), vec!["GET /quick", "POST /post"]);
}

#[test]
fn bad_policies_are_refused_when_saved() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), 9);
    for policy in [
        serde_json::json!({"max_requests": 0}),
        serde_json::json!({"methods": []}),
        serde_json::json!({"rate": -1}),
    ] {
        let def: Workflow = serde_json::from_value(serde_json::json!({
            "name": "bad", "max_sends": 1, "policy": policy,
            "steps": [send("GET", "/", None)]
        }))
        .unwrap();
        assert_eq!(
            e.save_workflow(&me(), &def).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }
}
