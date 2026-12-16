//! `oxytalon highlight` and `oxytalon extracts` against a live daemon: the
//! default rules find values in recorded flows, rules are added, edited,
//! tested, exported, imported and reset, and `apply` runs them over stored
//! flows again.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};

/// Run the CLI with stdout in a file, not a pipe (see cli.rs).
fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let out_path = project.join(format!("out-{}.txt", std::process::id()));
    let stdout = std::fs::File::create(&out_path).unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(project)
        .arg("--no-start")
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .stdout(stdout)
        .status()
        .expect("run oxytalon");
    let text = std::fs::read_to_string(&out_path).unwrap();
    let json = serde_json::from_str(text.lines().last().unwrap_or("null"))
        .unwrap_or_else(|e| panic!("{args:?}: not JSON ({e}): {text}"));
    (status.code().unwrap_or(-1), json)
}

fn flow(target: &str, body: &str) -> NewFlow {
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Http,
        host: "localhost".into(),
        port: 8080,
        ip: Some("127.0.0.1".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: target.into(),
        request: CapturedMessage {
            head: format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").into_bytes(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n".to_vec(),
            body: body.as_bytes().to_vec(),
            body_truncated: false,
            trailers: Vec::new(),
        }),
        status: Some(200),
        started_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64,
        ttfb_ms: Some(1),
        duration_ms: Some(2),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn highlight_rules_and_extracts_from_the_cli() {
    // Short: Unix socket paths are limited to about 100 bytes.
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let engine = Engine::open(
        &p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        oxytalon_net::Resolver::System,
        "test",
    )
    .unwrap();
    let me = Origin::User("t".into());
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"cidr":"127.0.0.1/32"}]}"#).unwrap();
    engine.new_engagement(&me, "highlight e2e", scope).unwrap();
    let _server = tokio::spawn(oxytalon_api::serve_engine(engine.clone()));
    for _ in 0..100 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let a = engine
        .record_flow(flow("/a", "mail admin@lab.test, ticket TCK-1234"))
        .unwrap()
        .0;
    assert!(engine.passive_idle(Duration::from_secs(10)).await);
    let p2 = p.clone();
    let run = move |args: Vec<String>| {
        let p = p2.clone();
        async move {
            blocking(move || {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                oxy(&p, &args)
            })
            .await
        }
    };
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();

    // The defaults are in place and found the email.
    let (code, out) = run(v(&["highlight", "list"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["defaults"], true);
    let (code, out) = run(v(&["extracts", "--rule", "email"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["values"][0]["value"], "admin@lab.test");

    // A rule of our own, tested on the flow before saving.
    let (code, out) = run(v(&[
        "highlight",
        "test",
        "--flow",
        &a.to_string(),
        "--regex",
        r"TCK-\d+",
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["hits"][0]["value"], "TCK-1234");
    let (code, out) = run(v(&[
        "highlight",
        "add",
        "ticket",
        "--regex",
        r"TCK-(\d+)",
        "--capture",
        "1",
        "--color",
        "pink",
        "--group",
        "Lab",
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(v(&["highlight", "add", "ticket", "--regex", "x"])).await;
    assert_ne!(code, 0, "added twice: {out}");
    let (code, out) = run(v(&["highlight", "add", "bad", "--regex", "("])).await;
    assert_ne!(code, 0, "{out}");
    assert!(
        out["error"]["message"]
            .as_str()
            .unwrap()
            .contains("bad regex"),
        "{out}"
    );

    // Apply runs the rules over stored flows again.
    let (code, out) = run(v(&["highlight", "apply"])).await;
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(v(&["extracts", "--group", "lab"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["values"][0]["value"], "1234");
    let (_, out) = run(v(&["flows", "query", "extract~\",ticket,\""])).await;
    // Yellow (the email) is stronger than the ticket's pink.
    assert_eq!(out["data"]["flows"][0]["auto_highlight"], "yellow", "{out}");
    assert_eq!(out["data"]["flows"][0]["extracts"][1], "ticket", "{out}");

    // Edit, disable, export, import, reset.
    let (code, _) = run(v(&["highlight", "edit", "ticket", "--color", "none"])).await;
    assert_eq!(code, 0);
    let (_, out) = run(v(&["highlight", "show", "ticket"])).await;
    assert!(out["data"]["color"].is_null(), "{out}");
    let (code, _) = run(v(&["highlight", "disable", "ticket"])).await;
    assert_eq!(code, 0);
    let file = p.join("rules.json");
    let (code, _) = run(v(&["highlight", "export", "--out", file.to_str().unwrap()])).await;
    assert_eq!(code, 0);
    let exported = std::fs::read_to_string(&file).unwrap();
    assert!(exported.contains("\"ticket\""), "{exported}");
    let (code, _) = run(v(&["highlight", "reset"])).await;
    assert_eq!(code, 0);
    let (_, out) = run(v(&["highlight", "show", "ticket"])).await;
    assert_eq!(out["error"]["code"], "not_found", "{out}");
    let (code, _) = run(v(&["highlight", "import", file.to_str().unwrap()])).await;
    assert_eq!(code, 0);
    let (_, out) = run(v(&["highlight", "show", "ticket"])).await;
    assert_eq!(out["data"]["enabled"], false, "{out}");

    // Word-list output.
    let list = p.join("emails.txt");
    let (code, _) = run(v(&[
        "extracts",
        "--rule",
        "email",
        "--out",
        list.to_str().unwrap(),
    ]))
    .await;
    assert_eq!(code, 0);
    assert_eq!(std::fs::read_to_string(&list).unwrap(), "admin@lab.test\n");

    // Every change was audited.
    let audit = engine.audit(200).unwrap();
    let sets = audit
        .iter()
        .filter(|e| e.action == "highlight.rules.set")
        .count();
    assert!(sets >= 5, "{sets}");
}
