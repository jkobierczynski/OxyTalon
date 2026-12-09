//! Extension views (M5a): a view's tree is rendered by the extension,
//! checked by the host (fixed vocabulary, buttons only for declared
//! commands) and listed in the registry; message views apply to the flows
//! their `when` matches and get the flow in their context; buttons run
//! commands through the normal command path.

use std::path::Path;
use std::sync::Arc;

use oxytalon_core::ext_views::ViewRequest;
use oxytalon_core::extensions::ExtCommandSpec;
use oxytalon_core::modules::Loadable;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_ext::samples;
use oxytalon_ext::ui::{self, Node};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use serde_json::{Map, Value, json};

fn me() -> Origin {
    Origin::User("tester".into())
}

fn engine(dir: &Path) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    e.set_module_loadable(
        &me(),
        Loadable {
            denied: Default::default(),
            allow_unsigned: true,
        },
    )
    .unwrap();
    e
}

fn install(e: &Engine, when: Option<&str>) {
    e.install_extension(
        &me(),
        &samples::view_manifest("echo", when),
        samples::view_sample().into_bytes(),
        true,
    )
    .unwrap();
    e.set_extension_enabled(&me(), "echo", true).unwrap();
}

fn flow(e: &Engine, path: &str) -> i64 {
    e.record_flow(NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Http,
        host: "127.0.0.1".into(),
        port: 8080,
        ip: Some(std::net::Ipv4Addr::LOCALHOST.into()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: path.into(),
        request: CapturedMessage {
            head: format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n").into_bytes(),
            body: Vec::new(),
            body_truncated: false,
        },
        response: Some(CapturedMessage {
            head: b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n".to_vec(),
            body: b"token=abc".to_vec(),
            body_truncated: false,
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

/// The context the sample put into its button's params.
fn ctx_of(tree: &Node) -> Value {
    let mut ctx = Value::Null;
    ui::walk(tree, &mut |n| {
        if let Node::Button { params, .. } = n {
            ctx = params.as_ref().unwrap()["ctx"].clone();
        }
    });
    ctx
}

fn req(view: &str, flow: Option<i64>) -> ViewRequest {
    ViewRequest {
        extension: "echo".into(),
        view: view.into(),
        flow,
        ..ViewRequest::default()
    }
}

#[test]
fn a_tool_view_renders_and_its_button_runs_the_command() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    install(&e, None);

    // The registry lists the tool views, not the message view.
    let m = e
        .modules()
        .into_iter()
        .find(|m| m.id == "ext:echo")
        .unwrap();
    let ids: Vec<&str> = m.views.iter().map(|v| v.id.as_str()).collect();
    assert_eq!(ids, ["ext:echo/main", "ext:echo/broken"]);
    assert_eq!(m.views[0].title, "Echo");

    let r = e.render_extension_view(&req("main", None)).unwrap();
    assert_eq!(r.title, "Echo");
    assert_eq!(r.form["q"], "hi");
    assert!(r.text.contains("== Echo =="), "{}", r.text);
    assert!(r.text.contains("<Run> runs echo"), "{}", r.text);
    let ctx = ctx_of(&r.tree);
    assert_eq!(ctx["view"], "main");
    assert_eq!(ctx["ui"], ui::UI_VERSION);
    assert!(ctx.get("flow").is_none());

    // The button: its params plus the form, through the command path.
    let mut button = None;
    ui::walk(&r.tree, &mut |n| {
        if let Node::Button {
            command, params, ..
        } = n
        {
            button = Some((command.clone(), params.clone()));
        }
    });
    let (command, params) = button.unwrap();
    let mut form = r.form.clone();
    form.insert("q".into(), json!("changed"));
    let params = ui::button_params(params.as_ref(), &form);
    let run = e
        .run_extension_command(
            &me(),
            ExtCommandSpec {
                id: "echo".into(),
                command,
                params: Value::Object(params).to_string(),
                resolved: None,
            },
        )
        .unwrap();
    let output: Value = serde_json::from_str(run.output.as_deref().unwrap()).unwrap();
    assert_eq!(output["form"]["q"], "changed");

    // Rendered again with the form and the result in its context.
    let again = e
        .render_extension_view(&ViewRequest {
            form,
            result: Some(json!({"command": "echo", "ok": true, "output": output})),
            ..req("main", None)
        })
        .unwrap();
    let ctx = ctx_of(&again.tree);
    assert_eq!(ctx["form"]["q"], "changed");
    assert_eq!(ctx["result"]["output"]["form"]["q"], "changed");

    // A tool view takes no flow.
    let id = flow(&e, "/x");
    let err = e.render_extension_view(&req("main", Some(id))).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

#[test]
fn a_tree_outside_the_vocabulary_is_refused_and_logged() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    install(&e, None);
    let err = e.render_extension_view(&req("broken", None)).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("does not declare"), "{}", err.message);
    let log = e.extension_log("echo", 10).unwrap();
    assert!(
        log.iter().any(|l| l.message.contains("view broken")),
        "{log:?}"
    );
    // Unknown views and oversized input are refused before the extension runs.
    assert_eq!(
        e.render_extension_view(&req("nope", None))
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    let mut big = Map::new();
    big.insert("q".into(), json!("x".repeat(2 << 20)));
    let err = e
        .render_extension_view(&ViewRequest {
            form: big,
            ..req("main", None)
        })
        .unwrap_err();
    assert!(err.message.contains("at most"), "{}", err.message);
}

#[test]
fn message_views_apply_to_the_flows_their_when_matches() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    install(&e, Some("path:/api*"));
    let api = flow(&e, "/api/user");
    let other = flow(&e, "/static/a.css");

    let views = e.extension_views_for_flow(api).unwrap();
    assert_eq!(views.len(), 1);
    assert_eq!(
        (views[0].extension.as_str(), views[0].view.as_str()),
        ("echo", "flowtab")
    );
    assert!(e.extension_views_for_flow(other).unwrap().is_empty());

    let r = e.render_extension_view(&req("flowtab", Some(api))).unwrap();
    let ctx = ctx_of(&r.tree);
    assert_eq!(ctx["flow"]["id"], api);
    assert_eq!(ctx["flow"]["url"], "http://127.0.0.1:8080/api/user");
    assert_eq!(ctx["flow"]["status"], 200);
    assert_eq!(ctx["flow"]["response"]["body"], "token=abc");
    assert!(
        ctx["flow"]["request"]["head"]
            .as_str()
            .unwrap()
            .starts_with("GET /api/user ")
    );

    // Not on a flow its when does not match, and never without a flow.
    let err = e
        .render_extension_view(&req("flowtab", Some(other)))
        .unwrap_err();
    assert!(err.message.contains("does not apply"), "{}", err.message);
    assert!(e.render_extension_view(&req("flowtab", None)).is_err());

    // Unloaded: no views on flows, no rendering; loaded again, both back.
    e.set_extension_enabled(&me(), "echo", false).unwrap();
    assert!(e.extension_views_for_flow(api).unwrap().is_empty());
    assert_eq!(
        e.render_extension_view(&req("flowtab", Some(api)))
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    e.set_extension_enabled(&me(), "echo", true).unwrap();
    assert_eq!(e.extension_views_for_flow(api).unwrap().len(), 1);
}

#[test]
fn a_view_with_a_bad_when_is_refused_at_install() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let err = e
        .install_extension(
            &me(),
            &samples::view_manifest("echo", Some("status:(")),
            samples::view_sample().into_bytes(),
            true,
        )
        .unwrap_err();
    assert!(err.message.contains("view flowtab"), "{}", err.message);
}
