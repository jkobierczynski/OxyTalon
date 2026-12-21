//! `oxytalon panes` against a live daemon: the defaults listed, a pane added
//! with `--step`, run on a stored flow, disabled, removed, and the defaults
//! back after `reset`.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme};

fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let out_path = project.join(format!("out-{}-{n}.txt", std::process::id()));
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

fn flow() -> NewFlow {
    let body = br#"{"token":"aGVsbG8gcGFuZXM="}"#.to_vec();
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: "app.acme.test".into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: "/t".into(),
        request: CapturedMessage {
            head: b"GET /t HTTP/1.1\r\nHost: app.acme.test\r\n\r\n".to_vec(),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn message_panes_from_the_cli() {
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    let p = oxytalon_core::create_project_with(
        &dir.path().join("p"),
        &oxytalon_core::modules::ModuleChoice::Defaults,
    )
    .unwrap();
    let engine = Engine::open(
        &p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        oxytalon_net::Resolver::System,
        "test",
    )
    .unwrap();
    let id = engine.record_flow(flow()).unwrap().0.to_string();
    let _server = tokio::spawn(oxytalon_api::serve_engine(engine.clone()));
    for _ in 0..100 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let run = |args: Vec<String>| {
        let p = p.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                oxy(&p, &args)
            })
            .await
            .unwrap()
        }
    };
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();

    let (code, out) = run(v(&["panes", "list"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["is_default"], true, "{out}");

    let (code, out) = run(v(&[
        "panes",
        "add",
        "token",
        "--title",
        "Token",
        "--input",
        "response_body",
        "--step",
        "json:token",
        "--step",
        "decode:base64",
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["is_default"], false, "{out}");

    let (code, out) = run(v(&["panes", "run", "--flow", &id, "--pane", "token"])).await;
    assert_eq!(code, 0, "{out}");
    let panes = out["data"]["panes"].as_array().unwrap();
    assert_eq!(panes.len(), 1, "{out}");
    assert_eq!(panes[0]["text"], "hello panes", "{out}");

    let (code, out) = run(v(&["panes", "disable", "token"])).await;
    assert_eq!(code, 0, "{out}");
    let (_, out) = run(v(&["panes", "run", "--flow", &id, "--pane", "token"])).await;
    assert!(out["data"]["panes"].as_array().unwrap().is_empty(), "{out}");

    let (code, out) = run(v(&["panes", "rm", "nope"])).await;
    assert_ne!(code, 0, "{out}");
    let (code, out) = run(v(&[
        "panes", "add", "x", "--title", "X", "--input", "request", "--step", "bogus:1",
    ]))
    .await;
    assert_ne!(code, 0, "{out}");

    // Shell steps: refused while off, saved and run once a person switches
    // them on (this CLI is a person).
    let shell_pane = v(&[
        "panes",
        "add",
        "sh",
        "--title",
        "Sh",
        "--input",
        "response_body",
        "--step",
        "json:token",
        "--step",
        "shell:cat",
    ]);
    let (code, out) = run(v(&["panes", "shell", "show"])).await;
    assert_eq!(
        (code, &out["data"]["shell_enabled"]),
        (0, &serde_json::json!(false)),
        "{out}"
    );
    let (code, out) = run(shell_pane.clone()).await;
    assert_ne!(code, 0, "{out}");
    let (code, out) = run(v(&["panes", "shell", "on"])).await;
    assert_eq!(
        (code, &out["data"]["shell_enabled"]),
        (0, &serde_json::json!(true)),
        "{out}"
    );
    let (code, out) = run(shell_pane).await;
    assert_eq!(code, 0, "{out}");
    if cfg!(unix) {
        let (_, out) = run(v(&["panes", "run", "--flow", &id, "--pane", "sh"])).await;
        assert_eq!(out["data"]["panes"][0]["text"], "aGVsbG8gcGFuZXM=", "{out}");
    }
    let (code, _) = run(v(&["panes", "shell", "off"])).await;
    assert_eq!(code, 0);

    let (code, out) = run(v(&["panes", "reset"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["is_default"], true, "{out}");
}
