//! `oxytalon search` against a live daemon: a search over several kinds of
//! data, regex and hex searches, the history, and a saved search whose
//! alert reports what is captured after it was saved.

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
    let json: serde_json::Value = serde_json::from_str(text.lines().last().unwrap_or("null"))
        .unwrap_or_else(|e| panic!("{args:?}: not JSON ({e}): {text}"));
    // What it answered, or the whole envelope of an error.
    let data = json.get("data").cloned().unwrap_or(json);
    (status.code().unwrap_or(-1), data)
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
async fn search_cli_end_to_end() {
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
    let id = engine.record_flow(flow()).unwrap();
    let _server = tokio::spawn(oxytalon_api::serve_engine(engine.clone()));
    for _ in 0..100 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let run = |args: &[&str]| {
        let p = p.clone();
        let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
        async move {
            tokio::task::spawn_blocking(move || {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                oxy(&p, &args)
            })
            .await
            .unwrap()
        }
    };

    // A Host header that repeats the URL's host is not a second result.
    let (code, v) = run(&["search", "find", "ACME.test"]).await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["counts"], serde_json::json!({"url": 1}), "{v}");
    let (_, v) = run(&["search", "find", "ACME.test", "-k", "url", "-m", "5"]).await;
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{v}");
    assert_eq!(items[0]["target"]["id"], id.0, "{v}");
    let (_, v) = run(&["search", "find", "aGVs[a-zA-Z]+", "-E", "-k", "response"]).await;
    assert_eq!(v["counts"]["response"], 1, "{v}");
    let (_, v) = run(&["search", "find", "7b 22 74 ?? 6b", "-x"]).await;
    assert_eq!(v["counts"]["response"], 1, "{v}");
    let (code, v) = run(&["search", "find", "((", "--regex"]).await;
    assert_eq!((code, &v["ok"]), (2, &serde_json::json!(false)), "{v}");

    // The four that ran are remembered, the last first.
    let (_, v) = run(&["search", "history"]).await;
    let h = v["history"].as_array().unwrap();
    assert_eq!(h.len(), 4, "{v}");
    assert_eq!(h[0]["spec"]["mode"], "hex", "{v}");
    let (_, v) = run(&["search", "history", "--clear"]).await;
    assert_eq!(v["cleared"], 4, "{v}");

    // A saved search that watches says what comes in after it was saved.
    let (code, v) = run(&[
        "search",
        "save",
        "hosts",
        "acme.test",
        "-k",
        "url",
        "--alert",
    ])
    .await;
    assert_eq!(code, 0, "{v}");
    let saved = v["id"].to_string();
    let (_, v) = run(&["search", "run", &saved]).await;
    assert_eq!(v["counts"]["url"], 1, "{v}");
    let mut later = flow();
    later.target = "/later".into();
    engine.record_flow(later).unwrap();
    let mut alerts = serde_json::Value::Null;
    for _ in 0..100 {
        alerts = run(&["search", "alerts", "--unseen"]).await.1;
        if alerts["unseen"] == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let a = &alerts["alerts"];
    assert_eq!(a.as_array().unwrap().len(), 1, "{alerts}");
    assert!(
        a[0]["item"]["title"].as_str().unwrap().contains("/later"),
        "{alerts}"
    );
    let (_, v) = run(&["search", "alerts", "--seen"]).await;
    assert_eq!(v["changed"], 1, "{v}");
    let (_, v) = run(&["search", "alert", &saved, "off"]).await;
    assert_eq!(v["alert"], false, "{v}");
    let (code, _) = run(&["search", "rm", &saved]).await;
    assert_eq!(code, 0);
    let (_, v) = run(&["search", "saved"]).await;
    assert_eq!(v["saved"], serde_json::json!([]), "{v}");
    let (code, _) = run(&["search", "run", &saved]).await;
    assert_ne!(code, 0);
}
