//! `oxytalon pipe` against a live daemon: a tool added, refused until a
//! person allows tools, run on a stored flow and on a message in a file,
//! exported, disabled and removed.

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
async fn external_tools_from_the_cli() {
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

    let (code, out) = run(v(&["pipe", "add", "echo", "--shell", "echo piped"])).await;
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(v(&["pipe", "list"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["allowed"], false, "{out}");
    assert_eq!(out["data"]["tools"][0]["command"], "echo piped", "{out}");

    let (code, out) = run(v(&["pipe", "run", "echo", "--flow", &id])).await;
    assert_ne!(code, 0, "off until allowed: {out}");
    let (code, out) = run(v(&["pipe", "allow", "on"])).await;
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(v(&["pipe", "run", "echo", "--flow", &id, "--response"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["text"], "piped", "{out}");

    // A whole message from a file comes back rebuilt, byte for byte.
    let input = dir.path().join("in.http");
    let output = dir.path().join("out.http");
    std::fs::write(&input, b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi").unwrap();
    let (code, out) = run(v(&[
        "pipe",
        "run",
        "echo",
        "--in",
        input.to_str().unwrap(),
        "--message",
        "--out",
        output.to_str().unwrap(),
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        std::fs::read(&output).unwrap(),
        b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\npiped"
    );

    // A program with arguments; a bad definition is refused by name.
    let (code, out) = run(v(&[
        "pipe",
        "add",
        "jq",
        "--part",
        "message",
        "--timeout",
        "30",
        "--",
        "jq",
        "-r",
        ".a",
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    let (_, out) = run(v(&["pipe", "show", "jq"])).await;
    assert_eq!(
        out["data"]["args"],
        serde_json::json!(["jq", "-r", ".a"]),
        "{out}"
    );
    let (code, _) = run(v(&["pipe", "add", "rel", "--", "./tool"])).await;
    assert_ne!(code, 0);

    // Export, remove, import: the same tools again.
    let file = dir.path().join("tools.json");
    let f = file.to_str().unwrap();
    let (code, out) = run(v(&["pipe", "export", "--out", f])).await;
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(v(&["pipe", "rm", "jq"])).await;
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(v(&["pipe", "import", f])).await;
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(v(&["pipe", "disable", "jq"])).await;
    assert_eq!(code, 0, "{out}");
    let (_, out) = run(v(&["pipe", "list"])).await;
    let tools = out["data"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 2, "{out}");
    assert_eq!(
        tools.iter().find(|t| t["id"] == "jq").unwrap()["enabled"],
        false
    );
}
