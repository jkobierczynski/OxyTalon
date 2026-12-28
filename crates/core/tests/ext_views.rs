//! Extension views (M5a/M5b): a view's tree is rendered by the extension,
//! checked by the host (fixed vocabulary, buttons only for declared
//! commands) and listed in the registry; message views apply to the flows
//! their `when` matches and get the flow in their context; finding views
//! apply to the findings their check-id glob matches and get the finding;
//! settings views render like tool views (no flow, no finding) for the
//! extension's own configuration page; buttons run commands through the
//! normal command path.

use std::path::Path;
use std::sync::Arc;

use oxytalon_core::ext_views::{CellRequest, ViewRequest};
use oxytalon_core::extensions::ExtCommandSpec;
use oxytalon_core::modules::Loadable;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_ext::manifest::ViewKind;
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

fn new_flow(path: &str) -> NewFlow {
    NewFlow {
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
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n".to_vec(),
            body: b"token=abc".to_vec(),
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
    }
}

fn flow(e: &Engine, path: &str) -> i64 {
    e.record_flow(new_flow(path)).unwrap().0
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

fn req_finding(view: &str, finding: Option<i64>) -> ViewRequest {
    ViewRequest {
        extension: "echo".into(),
        view: view.into(),
        finding,
        ..ViewRequest::default()
    }
}

/// Raise at least one passive finding (the sample flow's response lacks the
/// usual security headers) and return the newest finding's id.
fn raise_finding(e: &Engine) -> i64 {
    // The passive scanner only checks in-scope flows.
    let scope: oxytalon_model::Scope =
        serde_json::from_str(r#"{"allow":[{"cidr":"127.0.0.1/32"}]}"#).unwrap();
    e.new_engagement(&me(), "ext views", scope).unwrap();
    flow(e, "/needs-headers");
    e.rescan_passive(&me(), 50, true).unwrap();
    let found = e
        .findings(&oxytalon_store::FindingFilter::default())
        .unwrap();
    assert!(!found.is_empty(), "the sample flow should raise findings");
    found[0].id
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
                tokens_approved: false,
                origins: Default::default(),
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

    // A plain-HTTP request to a proxy names the whole URL already.
    let proxied = flow(&e, "http://127.0.0.1:8080/api/user?a=b");
    let r = e
        .render_extension_view(&req("flowtab", Some(proxied)))
        .unwrap();
    assert_eq!(
        ctx_of(&r.tree)["flow"]["url"],
        "http://127.0.0.1:8080/api/user?a=b"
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
fn finding_views_apply_to_findings_and_get_the_finding() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    install(&e, None);
    let id = raise_finding(&e);
    let check = e.finding(id).unwrap().finding.check_id;

    // The finding view (no `when`) applies to the finding.
    let views = e.extension_views_for_finding(id).unwrap();
    assert_eq!(views.len(), 1);
    assert_eq!(
        (views[0].extension.as_str(), views[0].view.as_str()),
        ("echo", "findingtab")
    );

    // It renders with the finding in its context.
    let r = e
        .render_extension_view(&req_finding("findingtab", Some(id)))
        .unwrap();
    let ctx = ctx_of(&r.tree);
    assert_eq!(ctx["finding"]["id"], id);
    assert_eq!(ctx["finding"]["check_id"], check);
    assert!(ctx.get("flow").is_none());

    // A finding view needs a finding; a tool view takes none; a message view
    // takes a flow, not a finding.
    assert!(
        e.render_extension_view(&req_finding("findingtab", None))
            .is_err()
    );
    assert!(
        e.render_extension_view(&req_finding("main", Some(id)))
            .unwrap_err()
            .message
            .contains("takes no finding")
    );
    assert!(
        e.render_extension_view(&ViewRequest {
            finding: Some(id),
            ..req("flowtab", None)
        })
        .unwrap_err()
        .message
        .contains("takes no finding")
    );
}

#[test]
fn finding_views_filter_by_check_id_glob() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    // A `when` that cannot match any built-in check id: no view applies.
    e.install_extension(
        &me(),
        &samples::view_manifest("echo", None).replace(
            "name = \"findingtab\"\ntitle = \"Echo finding\"\nkind = \"finding\"\n",
            "name = \"findingtab\"\ntitle = \"Echo finding\"\nkind = \"finding\"\nwhen = \"ext:*\"\n",
        ),
        samples::view_sample().into_bytes(),
        true,
    )
    .unwrap();
    e.set_extension_enabled(&me(), "echo", true).unwrap();
    let id = raise_finding(&e);
    assert!(e.extension_views_for_finding(id).unwrap().is_empty());
    assert!(
        e.render_extension_view(&req_finding("findingtab", Some(id)))
            .unwrap_err()
            .message
            .contains("does not apply")
    );
}

#[test]
fn a_settings_view_renders_like_a_tool_view_and_is_not_a_tab() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    install(&e, None);

    // A settings view is not a main-tab-bar (tool) view.
    let m = e
        .modules()
        .into_iter()
        .find(|m| m.id == "ext:echo")
        .unwrap();
    let ids: Vec<&str> = m.views.iter().map(|v| v.id.as_str()).collect();
    assert_eq!(ids, ["ext:echo/main", "ext:echo/broken"]);

    // It renders with neither a flow nor a finding in its context.
    let r = e.render_extension_view(&req("settings", None)).unwrap();
    assert_eq!(r.title, "Echo settings");
    assert_eq!(r.kind, ViewKind::Settings);
    let ctx = ctx_of(&r.tree);
    assert_eq!(ctx["view"], "settings");
    assert!(ctx.get("flow").is_none());
    assert!(ctx.get("finding").is_none());

    // It takes no flow and no finding.
    let id = flow(&e, "/x");
    assert!(
        e.render_extension_view(&req("settings", Some(id)))
            .unwrap_err()
            .message
            .contains("takes no flow")
    );
    assert!(
        e.render_extension_view(&ViewRequest {
            finding: Some(1),
            ..req("settings", None)
        })
        .unwrap_err()
        .message
        .contains("takes no finding")
    );
}

#[test]
fn context_actions_surface_on_the_module_and_the_extension() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    install(&e, None);

    // The extension carries its actions.
    let x = e
        .extensions()
        .unwrap()
        .into_iter()
        .find(|x| x.stored.id == "echo")
        .unwrap();
    assert_eq!(x.actions.len(), 2);

    // The extension module lists each action with its command and target,
    // under the id ext:echo/<name>.
    let m = e
        .modules()
        .into_iter()
        .find(|m| m.id == "ext:echo")
        .unwrap();
    let flow = m
        .actions
        .iter()
        .find(|a| a.id == "ext:echo/on-flow")
        .unwrap();
    assert_eq!(flow.target, oxytalon_core::modules::ActionTarget::Flows);
    assert_eq!(flow.command.as_deref(), Some("echo"));
    assert_eq!(
        m.actions
            .iter()
            .find(|a| a.id == "ext:echo/on-finding")
            .unwrap()
            .target,
        oxytalon_core::modules::ActionTarget::Finding
    );

    // Triggering an action is just running its command with the target in
    // params — the normal (audited) command path.
    let run = e
        .run_extension_command(
            &me(),
            ExtCommandSpec {
                id: "echo".into(),
                command: "echo".into(),
                params: json!({ "finding": 1 }).to_string(),
                resolved: None,
                tokens_approved: false,
                origins: Default::default(),
            },
        )
        .unwrap();
    let out: Value = serde_json::from_str(run.output.as_deref().unwrap()).unwrap();
    assert_eq!(out["finding"], 1);
}

#[test]
fn columns_and_status_items_fill_from_a_read_command() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    install(&e, None);

    // The extension carries its column and status item.
    let x = e
        .extensions()
        .unwrap()
        .into_iter()
        .find(|x| x.stored.id == "echo")
        .unwrap();
    assert_eq!(x.columns.len(), 1);
    assert_eq!(x.columns[0].name, "echo-col");
    assert_eq!(x.statuses.len(), 1);
    assert_eq!(x.statuses[0].name, "echo-stat");

    // A column cell is filled with the flow in its params (echo returns it).
    let id = flow(&e, "/api/user");
    let cell = e
        .fill_extension_cell(&CellRequest {
            extension: "echo".into(),
            name: "echo-col".into(),
            flow: Some(id),
        })
        .unwrap();
    assert!(cell.starts_with(r#"{"flow":{"id":1"#), "{cell}");
    assert!(cell.contains("/api/user"), "{cell}");
    assert!(cell.chars().count() <= 240);

    // A status item is filled with no arguments (echo returns {}).
    let st = e
        .fill_extension_cell(&CellRequest {
            extension: "echo".into(),
            name: "echo-stat".into(),
            flow: None,
        })
        .unwrap();
    assert_eq!(st, "{}");

    // An unknown column or status item is not found.
    assert_eq!(
        e.fill_extension_cell(&CellRequest {
            extension: "echo".into(),
            name: "nope".into(),
            flow: Some(id),
        })
        .unwrap_err()
        .code,
        ErrorCode::NotFound
    );

    // Unloaded: no fill; loaded again, back.
    e.set_extension_enabled(&me(), "echo", false).unwrap();
    assert!(
        e.fill_extension_cell(&CellRequest {
            extension: "echo".into(),
            name: "echo-stat".into(),
            flow: None,
        })
        .is_err()
    );
    e.set_extension_enabled(&me(), "echo", true).unwrap();
    assert!(
        e.fill_extension_cell(&CellRequest {
            extension: "echo".into(),
            name: "echo-stat".into(),
            flow: None,
        })
        .is_ok()
    );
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

/// The flow query of each example's message view, run on real flows: a query
/// that parses but never matches (`method != "GET"` with spaces is three
/// search words) would leave the tab out everywhere, without an error.
#[test]
fn the_examples_message_views_match_the_flows_they_are_for() {
    let get = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let post = "POST / HTTP/1.1\r\nHost: a\r\n\r\n";
    let bearer = "GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer x.y.z\r\n\r\n";
    let cookie = "GET / HTTP/1.1\r\nHost: a\r\nCookie: session=x\r\n\r\n";
    let action = "POST / HTTP/1.1\r\nHost: a\r\nNext-Action: 40aa\r\n\r\n";
    let form =
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n";
    let h2 = ":method: PUT\r\n:path: /\r\ncontent-type: application/json\r\n\r\n";
    // `matches` below puts a request's body in the response.
    let wsdl = "GET /s?wsdl HTTP/1.1\r\nHost: a\r\n\r\n<definitions xmlns=\"http://schemas.xmlsoap.org/wsdl/\"/>";
    // A body that is a response of its own is taken as that.
    let page =
        "GET / HTTP/1.1\r\nHost: a\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    let sets = "GET / HTTP/1.1\r\nHost: a\r\n\r\nHTTP/1.1 302 Found\r\nSet-Cookie: a=b\r\n\r\n";
    let json = "GET / HTTP/1.1\r\nHost: a\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
    // Example, request heads its tab is shown on, and heads it is not.
    let cases = [
        ("jwt", vec![bearer], vec![get, post]),
        ("csrf-poc", vec![post], vec![get]),
        ("session-cookie", vec![cookie], vec![get, post]),
        ("modern-stack", vec![action], vec![get, post, bearer]),
        ("minimizer", vec![get, post, bearer], vec![]),
        ("content-type", vec![form, h2], vec![get, post, bearer]),
        ("wsdl", vec![wsdl], vec![get, post]),
        ("csp-auditor", vec![page, sets], vec![get, json, wsdl]),
    ];
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../extensions/examples");
    for (name, shown, hidden) in cases {
        let text =
            std::fs::read_to_string(examples.join(name).join("oxytalon-extension.toml")).unwrap();
        let manifest = oxytalon_ext::manifest::Manifest::parse(&text).unwrap();
        let view = manifest
            .views
            .iter()
            .find(|v| v.kind == ViewKind::Message)
            .unwrap();
        let when = view.when.as_deref().unwrap();
        let query = oxytalon_store::Query::parse(when).unwrap();
        let matches = |request: &str| {
            let end = request.find("\r\n\r\n").unwrap() + 4;
            let (head, body) = request.split_at(end);
            let mut f = new_flow("/");
            let line = head.lines().next().unwrap();
            let line = line.strip_prefix(":method: ").unwrap_or(line);
            f.method = line.split(' ').next().unwrap().into();
            f.request.head = head.as_bytes().to_vec();
            if !body.is_empty() {
                let (head, body) = match body.starts_with("HTTP/") {
                    true => (body, ""),
                    false => ("HTTP/1.1 200 OK\r\n\r\n", body),
                };
                f.response = Some(oxytalon_model::CapturedMessage {
                    head: head.as_bytes().to_vec(),
                    body: body.as_bytes().to_vec(),
                    ..Default::default()
                });
            }
            query.matches_flow(None, &f)
        };
        for head in shown {
            assert!(matches(head), "{name}: {when} leaves out {head:?}");
        }
        for head in hidden {
            assert!(!matches(head), "{name}: {when} takes {head:?}");
        }
    }
}
