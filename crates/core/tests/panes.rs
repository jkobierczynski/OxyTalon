//! Message panes (Caido-style custom views of a message): the defaults are
//! listed until a person saves panes, agents may not change them, a change
//! is audited, panes run on a stored flow or on bytes sent with the call,
//! `when` and the view asking choose which run, a pane can hand its input
//! to a saved workflow that never sends, and a bad pane is refused by name.

use std::sync::Arc;

use base64::Engine as _;
use oxytalon_core::panes::{PaneDef, RunPanesReq};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use oxytalon_workflow::Workflow;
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

/// A JWT whose claims say `{"sub":"alice"}`.
const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2ln";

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
            head: format!(
                "GET /me HTTP/1.1\r\nHost: app.acme.test\r\nAuthorization: Bearer {JWT}\r\n\r\n"
            )
            .into_bytes(),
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

fn pane(v: Value) -> PaneDef {
    serde_json::from_value(v).unwrap()
}

fn shown<'a>(out: &'a Value, id: &str) -> Option<&'a Value> {
    out["panes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id)
}

fn text(p: &Value) -> String {
    p["text"].as_str().unwrap_or_default().to_string()
}

#[test]
fn defaults_run_on_a_stored_flow_until_a_person_saves_panes() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let id = e.record_flow(flow()).unwrap().0;

    let view = e.message_panes().unwrap();
    assert!(view.is_default);
    assert!(view.panes.iter().any(|p| p.id == "bearer-jwt"));

    let out = e
        .run_message_panes(
            &me(),
            RunPanesReq {
                flow: Some(id),
                ..Default::default()
            },
        )
        .unwrap();
    let jwt = shown(&out, "bearer-jwt").expect("the bearer pane runs");
    assert_eq!(jwt["state"], "ok", "{jwt}");
    assert!(text(jwt).contains("alice"), "{jwt}");
    // A pane whose `when` does not hold is left out.
    assert!(shown(&out, "token-jwt").is_none(), "{out}");

    // An agent may not change the panes; nothing changes.
    let custom = pane(json!({
        "id": "secret", "title": "Secret", "input": "response_body",
        "steps": [{"op": "json_path", "path": "secret"}, {"op": "decode", "codec": "base64"}]
    }));
    let err = e
        .set_message_panes(&Origin::Agent("bot".into()), Some(vec![custom.clone()]))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(e.message_panes().unwrap().is_default);

    // A person's panes replace the defaults, audited.
    let saved = e.set_message_panes(&me(), Some(vec![custom])).unwrap();
    assert!(!saved.is_default);
    let audit = serde_json::to_string(&e.audit(20).unwrap()).unwrap();
    assert!(audit.contains("panes.set"), "{audit}");
    let out = e
        .run_message_panes(
            &me(),
            RunPanesReq {
                flow: Some(id),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(shown(&out, "bearer-jwt").is_none());
    assert_eq!(text(shown(&out, "secret").unwrap()), "secret");

    // Reset brings the defaults back.
    assert!(e.set_message_panes(&me(), None).unwrap().is_default);
}

#[test]
fn panes_run_on_bytes_and_follow_the_view_and_their_workflow() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let f = flow();

    // A pane shown only in Replay, and one handing the body to a workflow.
    let wf = Workflow::from_json(
        br#"{"name":"upper","steps":[
            {"op":"codec","input":"{{payload}}","ops":["hex encode"],"into":"h"},
            {"op":"output","value":"hex:{{h}}"}]}"#,
    )
    .unwrap();
    e.save_workflow(&me(), &wf).unwrap();
    let panes = vec![
        pane(json!({
            "id": "replay-only", "title": "Replay only", "input": "request_head",
            "show_in": ["replay"], "steps": [{"op": "header", "name": "host"}]
        })),
        pane(json!({
            "id": "via-workflow", "title": "Workflow", "input": "response_body",
            "workflow": "upper"
        })),
    ];
    e.set_message_panes(&me(), Some(panes)).unwrap();

    let run = |location: &str| {
        e.run_message_panes(
            &me(),
            serde_json::from_value(json!({
                "request": b64(&[f.request.head.clone(), f.request.body.clone()].concat()),
                "response": b64(&[
                    f.response.as_ref().unwrap().head.clone(),
                    f.response.as_ref().unwrap().body.clone()
                ].concat()),
                "location": location,
            }))
            .unwrap(),
        )
        .unwrap()
    };
    let history = run("history");
    assert!(shown(&history, "replay-only").is_none(), "{history}");
    let wf_out = text(shown(&history, "via-workflow").unwrap());
    assert!(wf_out.starts_with("hex:7b22"), "{wf_out}");
    let replay = run("replay");
    assert_eq!(
        text(shown(&replay, "replay-only").unwrap()),
        "app.acme.test"
    );

    // A workflow that sends is refused when saved as a pane's.
    let sender = Workflow::from_json(
        br#"{"name":"sender","max_sends":1,"steps":[
            {"op":"send","request":"{{request}}","into":"r"}]}"#,
    )
    .unwrap();
    e.save_workflow(&me(), &sender).unwrap();
    let err = e
        .set_message_panes(
            &me(),
            Some(vec![pane(json!({
                "id": "bad", "title": "Bad", "input": "request", "workflow": "sender"
            }))]),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument, "{}", err.message);

    // A bad regex is refused, naming the pane.
    let err = e
        .set_message_panes(
            &me(),
            Some(vec![pane(json!({
                "id": "re", "title": "Re", "input": "request",
                "steps": [{"op": "regex", "pattern": "(", "group": 0}]
            }))]),
        )
        .unwrap_err();
    assert!(err.message.contains("re"), "{}", err.message);
}

#[cfg(unix)]
#[test]
fn shell_panes_need_a_person_to_switch_them_on_and_never_run_for_agents() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let id = e.record_flow(flow()).unwrap().0;
    let shell = pane(json!({
        "id": "rev", "title": "Rev", "input": "request_head",
        "steps": [{"op": "header", "name": "host"}, {"op": "shell", "command": "tr a-z A-Z"}]
    }));
    assert!(!e.message_panes().unwrap().shell_enabled);

    // Off: a shell pane cannot be saved, and a draft's shell step fails.
    let err = e
        .set_message_panes(&me(), Some(vec![shell.clone()]))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{}", err.message);
    let draft = |who: &Origin| {
        e.run_message_panes(
            who,
            RunPanesReq {
                flow: Some(id),
                panes: Some(vec![shell.clone()]),
                ..Default::default()
            },
        )
        .unwrap()
    };
    let out = draft(&me());
    let rev = shown(&out, "rev").unwrap();
    assert_eq!(rev["state"], "error", "{rev}");
    assert!(
        rev["error"].as_str().unwrap().contains("switched off"),
        "{rev}"
    );

    // Only a person switches it on, audited.
    let bot = Origin::Agent("bot".into());
    assert_eq!(
        e.set_pane_shell(&bot, true).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    assert!(e.set_pane_shell(&me(), true).unwrap().shell_enabled);
    let audit = serde_json::to_string(&e.audit(20).unwrap()).unwrap();
    assert!(audit.contains("panes.shell.set"), "{audit}");

    // On: saved and run for a person; never for an agent.
    e.set_message_panes(&me(), Some(vec![shell.clone()]))
        .unwrap();
    let run = |who: &Origin| {
        e.run_message_panes(
            who,
            RunPanesReq {
                flow: Some(id),
                ..Default::default()
            },
        )
        .unwrap()
    };
    let out = run(&me());
    assert_eq!(text(shown(&out, "rev").unwrap()), "APP.ACME.TEST");
    let out = run(&bot);
    let rev = shown(&out, "rev").unwrap();
    assert_eq!(rev["state"], "error", "{rev}");
    assert!(rev["error"].as_str().unwrap().contains("agents"), "{rev}");
    let out = draft(&bot);
    assert_eq!(shown(&out, "rev").unwrap()["state"], "error");

    // Off again: the saved pane stays and its shell step fails.
    assert!(!e.set_pane_shell(&me(), false).unwrap().shell_enabled);
    let out = run(&me());
    assert_eq!(shown(&out, "rev").unwrap()["state"], "error");
}
