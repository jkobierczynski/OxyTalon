//! `oxytalon js` against a live daemon: a proxied script is mined, then
//! listed, shown by a hash prefix, its items read (and as a wordlist), and
//! analysed again on demand from the flow and from a file.

use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};

/// Run the CLI with stdout in a file, not a pipe (see cli.rs).
fn oxy(project: &Path, args: &[&str]) -> (i32, String) {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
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
    (status.code().unwrap_or(-1), text)
}

fn json(args: &[&str], text: &str) -> serde_json::Value {
    serde_json::from_str(text.lines().last().unwrap_or("null"))
        .unwrap_or_else(|e| panic!("{args:?}: not JSON ({e}): {text}"))
}

const SCRIPT: &str = r#"function load(id) {
  return fetch("/api/v1/users?id=" + id + "&expand=roles", { method: "POST" });
}
document.getElementById("out").innerHTML = location.hash;
//# sourceMappingURL=app.js.map
"#;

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
            head: b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n".to_vec(),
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
async fn js_miner_reads_from_the_cli() {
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
    engine.new_engagement(&me, "js e2e", scope).unwrap();
    let _server = tokio::spawn(oxytalon_api::serve_engine(engine.clone()));
    for _ in 0..100 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let id = engine.record_flow(flow("/app.js", SCRIPT)).unwrap().0;
    assert!(engine.passive_idle(Duration::from_secs(10)).await);
    let run = |args: Vec<String>| {
        let p = p.clone();
        async move {
            blocking(move || {
                let a: Vec<&str> = args.iter().map(String::as_str).collect();
                let (code, text) = oxy(&p, &a);
                (code, text, args)
            })
            .await
        }
    };
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();

    let (code, text, a) = run(v(&["js", "assets", "--kind", "script"])).await;
    assert_eq!(code, 0, "{text}");
    let out = json(&a.iter().map(String::as_str).collect::<Vec<_>>(), &text);
    let assets = out["data"]["assets"].as_array().unwrap();
    assert_eq!(assets.len(), 1, "{out}");
    assert_eq!(assets[0]["map_state"], "referenced");
    let hash = assets[0]["hash"].as_str().unwrap().to_string();

    let (code, text, _) = run(v(&["js", "asset", &hash[..12]])).await;
    assert_eq!(code, 0, "{text}");
    let out = json(&[], &text);
    assert_eq!(out["data"]["flows"], serde_json::json!([id]));

    let (code, text, _) = run(v(&["js", "items", "--kind", "param"])).await;
    assert_eq!(code, 0, "{text}");
    let out = json(&[], &text);
    let names: Vec<&str> = out["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["value"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"expand"), "{names:?}");

    let (code, text, _) = run(v(&["js", "items", "--kind", "param", "--values"])).await;
    assert_eq!(code, 0, "{text}");
    let out = json(&[], &text);
    assert!(
        out["data"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("id")),
        "{out}"
    );

    let (code, text, _) = run(v(&["js", "items", "--kind", "bogus"])).await;
    assert_ne!(code, 0, "{text}");

    let (code, text, _) = run(v(&["js", "analyze", "--flow", &id.to_string()])).await;
    assert_eq!(code, 0, "{text}");
    let out = json(&[], &text);
    assert_eq!(out["data"]["stored"]["hash"], hash.as_str());
    assert_eq!(
        out["data"]["report"]["map_url"],
        "http://localhost:8080/app.js.map"
    );

    // The map fetch, previewed: one referenced map, nothing sent.
    let (code, text, _) = run(v(&["js", "fetch-maps", "--dry-run"])).await;
    assert_eq!(code, 0, "{text}");
    let out = json(&[], &text);
    assert_eq!(out["data"]["state"], "preview", "{out}");
    assert_eq!(out["data"]["kind"], "js_map_fetch", "{out}");
    assert_eq!(out["data"]["total"], 1, "{out}");

    // The scripts loaded later, previewed: none here names one, which is
    // an error saying so.
    let (code, text, _) = run(v(&["js", "fetch-chunks", "--dry-run"])).await;
    assert_ne!(code, 0, "{text}");
    assert!(text.contains("names a file it loads later"), "{text}");
    engine
        .record_flow(flow(
            "/runtime.js",
            r#"var r={};r.u=e=>"js/"+{1:"admin"}[e]+".js";r.p="/";"#,
        ))
        .unwrap();
    assert!(engine.passive_idle(Duration::from_secs(10)).await);
    let (code, text, _) = run(v(&["js", "fetch-chunks", "--dry-run"])).await;
    assert_eq!(code, 0, "{text}");
    let out = json(&[], &text);
    assert_eq!(out["data"]["state"], "preview", "{out}");
    assert_eq!(out["data"]["kind"], "js_chunk_fetch", "{out}");
    assert!(out.to_string().contains("/js/admin.js"), "{out}");

    let file = dir.path().join("x.js");
    std::fs::write(
        &file,
        r#"axios.get("/api/v2/orders", { params: { page: 1 } })"#,
    )
    .unwrap();
    let (code, text, _) = run(v(&["js", "analyze", "--file", file.to_str().unwrap()])).await;
    assert_eq!(code, 0, "{text}");
    let out = json(&[], &text);
    assert!(out["data"]["stored"].is_null());

    assert!(
        out["data"]["report"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["kind"] == "endpoint"
                && i["value"].as_str().unwrap().starts_with("/api/v2/orders")),
        "{out}"
    );

    // Laid out for reading: a flow's response, a file, some lines of it.
    let (code, text, _) = run(v(&["js", "beautify", "--flow", &id.to_string()])).await;
    assert_eq!(code, 0, "{text}");
    let out = json(&[], &text);
    assert_eq!(out["data"]["url"], "http://localhost:8080/app.js");
    std::fs::write(&file, "function f(){a();b()}f();").unwrap();
    let path = file.to_str().unwrap();
    let to = dir.path().join("y.js");
    let args = [
        "js",
        "beautify",
        "--file",
        path,
        "--out",
        to.to_str().unwrap(),
    ];
    let (code, text, _) = run(v(&args)).await;
    assert_eq!((code, text.as_str()), (0, ""));
    assert_eq!(
        std::fs::read_to_string(&to).unwrap(),
        "function f() {\n  a();\n  b()\n}\nf();\n"
    );
    let args = [
        "js",
        "beautify",
        "--file",
        path,
        "--from-line",
        "2",
        "--lines",
        "1",
    ];
    let (code, text, _) = run(v(&args)).await;
    assert_eq!(code, 0, "{text}");
    let out = json(&[], &text);
    assert_eq!(out["data"]["text"], "  a();\n", "{out}");
    assert_eq!(out["data"]["next_line"], 3, "{out}");
    assert_eq!(out["data"]["total_lines"], 5, "{out}");

    // Taken apart: the modules of a bundle, one of them, all as files.
    std::fs::write(
        &file,
        r#"(self.webpackChunkshop=self.webpackChunkshop||[]).push([[4],{"../../src/a.js":(e,t,n)=>{n.r(t);t.open=()=>fetch("/admin")},7:(e,t,n)=>{t.id=1}}]);"#,
    )
    .unwrap();
    let (code, text, _) = run(v(&["js", "unpack", "--file", path])).await;
    assert_eq!(code, 0, "{text}");
    let out = json(&[], &text);
    assert_eq!(out["data"]["format"], "webpack", "{out}");
    let args = ["js", "unpack", "--file", path, "--contains", "/admin"];
    let (_, text, _) = run(v(&args)).await;
    let out = json(&[], &text);
    assert_eq!(out["data"]["matched_modules"], 1, "{out}");
    let name = out["data"]["modules"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let args = ["js", "unpack", "--file", path, "--module", &name];
    let (code, text, _) = run(v(&args)).await;
    assert_eq!(code, 0, "{text}");
    let out = json(&[], &text);
    assert!(out["data"]["text"].as_str().unwrap().contains("/admin"));
    // The target names its modules: no file leaves the directory.
    let to = dir.path().join("deep").join("modules");
    let args = [
        "js",
        "unpack",
        "--file",
        path,
        "--out",
        to.to_str().unwrap(),
    ];
    let (code, text, _) = run(v(&args)).await;
    assert_eq!(code, 0, "{text}");
    let code_of = std::fs::read_to_string(to.join("src").join("a.js")).unwrap();
    assert!(code_of.contains("fetch(\"/admin\")"), "{code_of}");
    assert!(!dir.path().join("src").exists());
    // Files that are there are not written over.
    let (code, text, err) = run(v(&args)).await;
    assert_ne!(code, 0);
    let said = format!("{text} {err:?}");
    assert!(said.contains("is not empty"), "{said}");
    let obfuscated = include_str!("../../jsminer/src/unpack/samples/v4-b64.js");
    std::fs::write(&file, obfuscated).unwrap();
    let (code, text, _) = run(v(&["js", "unpack", "--file", path, "--strings"])).await;
    assert_eq!(code, 0, "{text}");
    let out = json(&[], &text);
    let strings = out["data"].as_array().unwrap();
    assert!(strings.contains(&"session_token".into()), "{out}");
}
