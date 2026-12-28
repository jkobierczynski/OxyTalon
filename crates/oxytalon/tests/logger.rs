//! `oxytalon logger table|columns|views|export` against a live daemon: fields,
//! a header and a captured value in columns, a view saved, used and deleted,
//! and a CSV file written on this machine.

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
    let body = br#"{"token":"abc,def"}"#.to_vec();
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
async fn the_request_table_from_the_cli() {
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

    let (code, out) = run(v(&[
        "logger",
        "table",
        "path~/t",
        "--column",
        "id",
        "--column",
        "resp:Content-Type",
        "--extract",
        "Token=response.body:\"token\":\"([^\"]+)\"",
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    let id: i64 = id.parse().unwrap();
    assert_eq!(
        out["data"]["rows"][0]["cells"],
        serde_json::json!([id, "application/json", "abc,def"]),
        "{out}"
    );
    let (code, out) = run(v(&["logger", "table", "--column", "nope"])).await;
    assert_eq!(code, 2, "{out}");
    let (code, out) = run(v(&["logger", "columns"])).await;
    assert_eq!(code, 0, "{out}");
    assert!(out["data"].as_array().unwrap().len() > 20, "{out}");

    let (code, out) = run(v(&[
        "logger",
        "views",
        "save",
        "json-ok",
        "content_type~json NOT #errors",
        "--column",
        "status",
        "--extract",
        "Token=response:token.*?(\\w+),",
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["is_default"], false, "{out}");
    let file = dir.path().join("log.csv");
    let file = file.to_str().unwrap();
    let export = v(&["logger", "export", "--view", "json-ok", "--out", file]);
    for (more, token) in [
        (None, "\"[redacted, 3 chars]\""),
        (Some("--include-credentials"), "abc"),
    ] {
        let args = export
            .iter()
            .cloned()
            .chain(more.map(String::from))
            .collect();
        let (code, out) = run(args).await;
        assert_eq!((code, &out["data"]["rows"]), (0, &1.into()), "{out}");
        assert_eq!(
            std::fs::read_to_string(file).unwrap(),
            format!("Status,Token\r\n200,{token}\r\n")
        );
    }

    // The browser's request is no send; one from Replay is, also when scope
    // refused it. The run's query finds it, and who sent it narrows.
    let (code, out) = run(v(&["logger", "sends"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["runs"], serde_json::json!([]), "{out}");
    let raw = dir.path().join("far.txt");
    std::fs::write(&raw, "http://127.0.0.1:9/x").unwrap();
    let raw = raw.to_str().unwrap();
    let new = v(&["replay", "new", "--from-text", raw, "--name", "far"]);
    let (code, out) = run(new).await;
    assert_eq!(code, 0, "{out}");
    let (code, _) = run(v(&["replay", "send", "far"])).await;
    assert_ne!(code, 0, "out of scope");
    let (code, out) = run(v(&["logger", "sends", "--origin", "user", "--since", "1h"])).await;
    assert_eq!(code, 0, "{out}");
    let sent = &out["data"]["runs"][0];
    assert_eq!(sent["kind"], "replay", "{out}");
    assert_eq!(sent["results"], serde_json::json!({"refused": 1}), "{out}");
    let query = sent["query"].as_str().unwrap();
    let (code, out) = run(v(&["flows", "query", query])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["flows"][0]["host"], "127.0.0.1", "{out}");
    let (_, out) = run(v(&["logger", "sends", "--origin", "agent"])).await;
    assert_eq!(out["data"]["runs"], serde_json::json!([]), "{out}");

    // The saved filter stands for itself in other flow queries too.
    let (code, out) = run(v(&["flows", "query", "#json-ok"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["flows"][0]["id"].as_i64(), Some(id), "{out}");
    let (code, out) = run(v(&["flows", "query", "#nothing"])).await;
    assert_eq!(code, 2, "{out}");
    let (code, out) = run(v(&["logger", "views", "rm", "json-ok"])).await;
    assert_eq!(code, 0, "{out}");
    let (code, _) = run(v(&["logger", "views", "rm", "json-ok"])).await;
    assert_eq!(code, 3);
    let (code, _) = run(v(&["logger", "views", "reset"])).await;
    assert_ne!(code, 0, "asks for --yes");
    let (code, out) = run(v(&["logger", "views", "reset", "--yes"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["is_default"], true, "{out}");
}
