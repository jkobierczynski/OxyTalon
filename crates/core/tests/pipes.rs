//! Pipes (external tools, like Burp's Piper): off until a person switches
//! them on, never changed or run by agents, audited without the bytes; a
//! tool gets a selection, its part of a message (which comes back rebuilt)
//! or of a stored flow; and a workflow's `pipe` step obeys the same switch.

use std::sync::Arc;

use base64::Engine as _;
use oxytalon_core::pipes::{PipeTool, RunPipeReq};
use oxytalon_core::workflows::WorkflowRunSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use oxytalon_workflow::{RunStatus, Workflow};
use serde_json::{Value, json};

fn me() -> Origin {
    Origin::User("tester".into())
}

fn engine(dir: &std::path::Path) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap()
}

fn bot() -> Origin {
    Origin::Agent("bot".into())
}

fn flow() -> NewFlow {
    let body = br#"{"ok":true,"secret":"c2VjcmV0"}"#.to_vec();
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: "app.acme.test".into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: "/me".into(),
        request: CapturedMessage {
            head: b"GET /me HTTP/1.1\r\nHost: app.acme.test\r\n\r\n".to_vec(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes(),
            body,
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

/// Tools that work with `sh` and `cmd` alike.
fn tools() -> Vec<PipeTool> {
    serde_json::from_value(json!([
        {"id": "echo", "title": "Echo", "command": "echo piped"},
        {"id": "fails", "title": "Fails", "command": "exit 3"},
        {"id": "off", "title": "Off", "enabled": false, "command": "echo off"},
        {"id": "missing", "title": "Missing", "args": ["oxytalon-no-such-program"]},
    ]))
    .unwrap()
}

fn req(v: Value) -> RunPipeReq {
    serde_json::from_value(v).unwrap()
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// The audit entries of one action.
fn audited(e: &Engine, action: &str) -> Vec<String> {
    e.audit(500)
        .unwrap()
        .iter()
        .filter(|a| a.action == action)
        .map(|a| format!("{a:?}"))
        .collect()
}

#[test]
fn tools_run_only_for_a_person_who_switched_them_on() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    assert!(!e.pipes().unwrap().allowed);

    // Agents change nothing. People may save tools while they are off.
    let denied = |r: Result<(), oxytalon_model::Error>| {
        assert_eq!(r.unwrap_err().code, ErrorCode::PermissionDenied);
    };
    denied(e.set_pipes(&bot(), tools()).map(drop));
    denied(e.set_pipes_allowed(&bot(), true).map(drop));
    assert!(e.pipes().unwrap().tools.is_empty());
    e.set_pipes(&me(), tools()).unwrap();

    // Off: nothing runs, also not a draft.
    let echo = || req(json!({"tool": "echo", "data": ""}));
    let draft =
        || req(json!({"draft": {"id": "d", "title": "D", "command": "echo x"}, "data": ""}));
    denied(e.run_pipe(&me(), echo()).map(drop));
    denied(e.run_pipe(&me(), draft()).map(drop));

    e.set_pipes_allowed(&me(), true).unwrap();
    assert_eq!(e.run_pipe(&me(), echo()).unwrap()["text"], "piped");
    assert_eq!(e.run_pipe(&me(), draft()).unwrap()["text"], "x");
    // On: agents still run nothing.
    denied(e.run_pipe(&bot(), echo()).map(drop));
    denied(e.run_pipe(&bot(), draft()).map(drop));

    // The switch and the tools outlive the daemon, and off means off again.
    e.set_pipes_allowed(&me(), false).unwrap();
    denied(e.run_pipe(&me(), echo()).map(drop));
    assert_eq!(audited(&e, "pipes.set").len(), 1);
    assert_eq!(audited(&e, "pipes.allow").len(), 2);
    assert_eq!(audited(&e, "pipe.run").len(), 2, "refused runs run nothing");
}

#[test]
fn bad_tools_and_requests_are_refused_and_failures_reported() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let mut twice = tools();
    twice.push(twice[0].clone());
    let err = e.set_pipes(&me(), twice).unwrap_err();
    assert!(err.message.contains("listed twice"), "{}", err.message);
    e.set_pipes(&me(), tools()).unwrap();
    e.set_pipes_allowed(&me(), true).unwrap();

    for (r, why) in [
        (json!({"tool": "echo"}), "give one of"),
        (
            json!({"tool": "echo", "data": "", "flow": 1}),
            "give one of",
        ),
        (json!({"tool": "nope", "data": ""}), "no external tool"),
        (json!({"tool": "off", "data": ""}), "switched off"),
        (json!({"tool": "echo", "data": "%"}), "base64"),
        (
            json!({"draft": {"id": "d", "title": "D", "command": "echo {url}"}, "data": ""}),
            "only in args",
        ),
    ] {
        let err = e.run_pipe(&me(), req(r.clone())).unwrap_err();
        assert!(err.message.contains(why), "{r}: {}", err.message);
    }
    for tool in ["fails", "missing"] {
        let v = e
            .run_pipe(&me(), req(json!({"tool": tool, "data": ""})))
            .unwrap();
        assert_eq!(v["state"], "error", "{v}");
        assert!(v["error"].is_string() && v["text"].is_null(), "{v}");
    }
}

#[test]
fn a_message_comes_back_rebuilt_and_the_audit_keeps_no_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.set_pipes(&me(), tools()).unwrap();
    e.set_pipes_allowed(&me(), true).unwrap();
    let raw = b"POST /a HTTP/1.1\r\nHost: a.test\r\nContent-Length: 11\r\n\r\nhush-secret";
    let v = e
        .run_pipe(&me(), req(json!({"tool": "echo", "message": b64(raw)})))
        .unwrap();
    assert_eq!(
        v["text"],
        "POST /a HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\n\r\npiped"
    );
    let log = audited(&e, "pipe.run").join("\n");
    assert!(log.contains("echo piped"), "{log}");
    assert!(!log.contains("hush-secret"), "{log}");
}

/// Programs get the input on stdin or in a file, and a flow's URL, without
/// a shell seeing any of it.
#[cfg(unix)]
#[test]
fn programs_get_a_flows_part_its_url_and_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let id = e.record_flow(flow()).unwrap().0;
    let list = json!([
        {"id": "up", "title": "Up", "args": ["tr", "a-z", "A-Z"]},
        {"id": "head", "title": "Head", "part": "head", "args": ["head", "-n", "1"]},
        {"id": "file", "title": "File", "args": ["cat", "{file}"]},
        {"id": "url", "title": "Url", "args": ["printf", "%s", "{url}"]},
    ]);
    e.set_pipes(&me(), serde_json::from_value(list).unwrap())
        .unwrap();
    e.set_pipes_allowed(&me(), true).unwrap();
    let run = |v: Value| e.run_pipe(&me(), req(v)).unwrap();

    let v = run(json!({"tool": "up", "flow": id, "response": true}));
    assert_eq!(v["text"], r#"{"OK":TRUE,"SECRET":"C2VJCMV0"}"#, "{v}");
    let v = run(json!({"tool": "head", "flow": id}));
    assert_eq!(v["text"].as_str().unwrap().trim_end(), "GET /me HTTP/1.1");
    let v = run(json!({"tool": "file", "data": b64(b"in a file")}));
    assert_eq!(v["text"], "in a file", "{v}");
    let v = run(json!({"tool": "url", "flow": id}));
    assert!(
        v["text"]
            .as_str()
            .unwrap()
            .starts_with("https://app.acme.test"),
        "{v}"
    );
    let odd = "https://a.test/?q=$(id);`id` {file}";
    let v = run(json!({"tool": "url", "data": "", "url": odd}));
    assert_eq!(v["text"], odd, "{v}");
    let left = std::fs::read_dir(dir.path().join("run"))
        .unwrap()
        .filter(|f| {
            let name = f.as_ref().unwrap().file_name();
            name.to_string_lossy().starts_with("pipe-")
        })
        .count();
    assert_eq!(left, 0, "input files are removed");
}

fn workflow(tool: &str) -> Workflow {
    Workflow::from_json(
        json!({
            "name": "piped", "max_sends": 0,
            "steps": [
                {"op": "pipe", "tool": tool, "input": "{{response.body}}", "into": "out",
                 "error": "why"},
                {"op": "output", "value": "{{out}}", "if": {"var": "out", "exists": true}}
            ]
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_workflow_pipes_through_a_saved_tool() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let id = e.record_flow(flow()).unwrap().0;
    e.set_pipes(&me(), tools()).unwrap();
    let spec = || WorkflowRunSpec {
        workflow: Some("piped".into()),
        flow: Some(id),
        ..Default::default()
    };

    // It only names a tool, so a person may save it while tools are off;
    // running it is refused.
    e.save_workflow(&me(), &workflow("echo")).unwrap();
    let err = e.run_workflow(&me(), spec()).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{}", err.message);
    e.set_pipes_allowed(&me(), true).unwrap();

    let run = e.run_workflow(&me(), spec()).await.unwrap();
    assert_eq!(run.report.status, RunStatus::Completed, "{:?}", run.report);
    let report = serde_json::to_value(&run.report).unwrap();
    assert!(report.to_string().contains("piped"), "{report}");

    // Agents neither save nor run one.
    let err = e.run_workflow(&bot(), spec()).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{}", err.message);
    assert!(e.save_workflow(&bot(), &workflow("echo")).is_err());

    // Switched off after it was saved: the run is refused.
    e.set_pipes_allowed(&me(), false).unwrap();
    let err = e.run_workflow(&me(), spec()).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{}", err.message);
    e.set_pipes_allowed(&me(), true).unwrap();

    // A tool nobody saved is named before anything runs.
    e.save_workflow(&me(), &workflow("nope")).unwrap();
    let err = e.run_workflow(&me(), spec()).await.unwrap_err();
    assert!(err.message.contains("nope"), "{}", err.message);
}
