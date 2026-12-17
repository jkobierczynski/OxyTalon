//! `oxytalon templates ...` end to end: the test serves an engine on the
//! project socket and drives the real binary against a local origin with a
//! planted issue, using project-local checks.

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(project)
        .arg("--no-start")
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run oxytalon");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json = serde_json::from_str(stdout.lines().last().unwrap_or("null")).unwrap_or_else(|e| {
        panic!(
            "{args:?}: not JSON ({e}): {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), json)
}

/// `/.env` leaks a database password; everything else is 404.
async fn origin(received: Arc<Mutex<Vec<String>>>) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let received = received.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let line =
                    String::from_utf8_lossy(got.split(|b| *b == b'\r').next().unwrap_or_default())
                        .into_owned();
                let (status, body) = if line.starts_with("GET /.env ") {
                    (200, "APP_ENV=prod\nDB_PASSWORD=s3cr3t-Pa55word-xyz\n")
                } else {
                    (404, "nothing here")
                };
                received.lock().unwrap().push(line);
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

const ENV_FILE: &str = r#"id: dotenv-exposed
info:
  name: Exposed .env file
  author: oxytalon
  severity: high
  tags: exposure,config
  classification:
    cwe-id: CWE-538
http:
  - method: GET
    path:
      - "{{BaseURL}}/.env"
    matchers-condition: and
    matchers:
      - type: regex
        regex:
          - "(?m)^[A-Z_]+="
      - type: status
        status:
          - 200
    extractors:
      - type: regex
        group: 1
        regex:
          - "DB_PASSWORD=(.+)"
"#;

const DNS: &str = "id: some-dns\ninfo:\n  name: DNS\n  author: x\n  severity: info\ndns:\n  - name: \"{{FQDN}}\"\n    type: A\n";

const BROKEN: &str =
    "id: broken\ninfo:\n  name: Broken\n  severity: info\nhttp:\n  - method: GET\n    path: [\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn templates_from_the_cli() {
    // Short: Unix socket paths are limited to about 100 bytes.
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    std::fs::create_dir_all(p.join("checks")).unwrap();
    std::fs::write(p.join("checks/dotenv.yaml"), ENV_FILE).unwrap();
    let other = dir.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("dns.yaml"), DNS).unwrap();
    std::fs::write(other.join("broken.yaml"), BROKEN).unwrap();
    std::fs::write(
        other.join("ok.yaml"),
        ENV_FILE.replace("dotenv-exposed", "dotenv-copy"),
    )
    .unwrap();

    let engine = Engine::open(
        &p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        oxytalon_net::Resolver::System,
        "test",
    )
    .unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let port = origin(received.clone()).await;
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    engine
        .new_engagement(&Origin::User("t".into()), "lab", scope)
        .unwrap();
    let server = tokio::spawn(oxytalon_api::serve_engine(engine.clone()));
    // The CLI needs the daemon listening.
    for _ in 0..250 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let url = format!("http://127.0.0.1:{port}/");
    let run = |args: Vec<String>| {
        let pp = p.clone();
        blocking(move || {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            oxy(&pp, &a)
        })
    };
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();

    // check: loaded, skipped by reason, errors with file and line.
    let o = other.to_str().unwrap().to_string();
    let (code, v) = run(s(&["templates", "check", &o])).await;
    assert_eq!(code, 0, "{v}");
    let d = &v["data"];
    assert_eq!(
        (d["files"].as_u64(), d["loaded"].as_u64()),
        (Some(3), Some(1)),
        "{v}"
    );
    assert_eq!(
        d["skipped"][0]["reason"],
        "protocol dns (only http is supported)"
    );
    assert_eq!(d["error_count"], 1);
    let err = &d["errors"][0];
    assert!(
        err["file"].as_str().unwrap().ends_with("broken.yaml"),
        "{v}"
    );
    assert!(err["line"].as_u64().is_some(), "{v}");

    // list: the project's checks/ directory is used by default.
    let (code, v) = run(s(&["templates", "list"])).await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["total"], 1);
    assert_eq!(v["data"]["templates"][0]["id"], "dotenv-exposed");
    assert_eq!(v["data"]["templates"][0]["cwe_ids"][0], 538);
    let (_, v) = run(s(&["templates", "list", "--severity", "low"])).await;
    assert_eq!(v["data"]["total"], 0);

    // run --dry-run: the plan, nothing sent.
    let (code, v) = run(s(&["templates", "run", "--url", &url, "--dry-run"])).await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["state"], "preview");
    assert_eq!(v["data"]["total"], 1);
    assert!(received.lock().unwrap().is_empty());

    // run --wait: one request, one match, one finding (no verification).
    let (code, v) = run(s(&[
        "templates",
        "run",
        "--url",
        &url,
        "--wait",
        "--rate",
        "100",
        "--verify",
        "off",
    ]))
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["state"], "done", "{v}");
    assert_eq!(v["data"]["sent"], 1);
    let id = v["data"]["id"].as_i64().unwrap().to_string();
    assert_eq!(*received.lock().unwrap(), ["GET /.env HTTP/1.1"]);

    let (code, v) = run(s(&["templates", "results", &id])).await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["matches"], 1);
    assert_eq!(v["data"]["results"][0]["template"], "dotenv-exposed");
    let (_, v) = run(s(&["templates", "results", &id, "--requests"])).await;
    assert_eq!(v["data"]["results"].as_array().unwrap().len(), 1, "{v}");
    let (code, v) = run(s(&["templates", "status", &id])).await;
    assert_eq!(
        (code, v["data"]["kind"].as_str()),
        (0, Some("template_scan"))
    );
    let (code, v) = run(s(&["templates", "cancel", &id])).await;
    assert_eq!(code, 1, "{v}");
    assert_eq!(v["error"]["code"], "conflict");

    let (code, v) = run(s(&["findings", "list", "--source", "template"])).await;
    assert_eq!(code, 0, "{v}");
    let f = &v["data"]["findings"][0];
    assert_eq!(f["check_id"], "template:dotenv-exposed");
    assert_eq!(f["source"], "template");
    assert_eq!(f["severity"], "high");
    assert!(!v.to_string().contains("s3cr3t-Pa55word"), "{v}");
    let (_, v) = run(s(&["findings", "list", "--source", "passive"])).await;
    assert!(
        v["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["source"] == "passive"),
        "{v}"
    );

    // Default directories: set, shown, cleared.
    let (code, v) = run(s(&["templates", "dirs", "--set", &o])).await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["dirs"][0], o.as_str());
    assert_eq!(v["data"]["project_dir_exists"], true);
    let (_, v) = run(s(&["templates", "list"])).await;
    assert_eq!(v["data"]["total"], 2, "{v}");
    let (_, v) = run(s(&["templates", "dirs", "--clear"])).await;
    assert_eq!(v["data"]["dirs"], serde_json::json!([]));

    // SecLists directories (`oxytalon wordlists`), on the same daemon.
    let sl = dir.path().join("sl");
    std::fs::create_dir_all(sl.join("Discovery").join("Web-Content")).unwrap();
    std::fs::write(
        sl.join("Discovery").join("Web-Content").join("common.txt"),
        "admin\n",
    )
    .unwrap();
    let sl = sl.to_string_lossy().into_owned();
    let (code, v) = run(s(&["wordlists", "dirs", "--set", &sl])).await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["dirs"][0], sl.as_str());
    let (code, v) = run(s(&["wordlists", "show"])).await;
    assert_eq!(code, 0, "{v}");
    if std::env::var_os("SECLISTS").is_none() {
        assert_eq!(v["data"]["root"], sl.as_str(), "{v}");
        let small_content = v["data"]["lists"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["kind"] == "content" && l["size"] == "small")
            .cloned()
            .unwrap();
        assert_eq!(small_content["complete"], true, "{v}");
    }
    let (_, v) = run(s(&["wordlists", "dirs", "--clear"])).await;
    assert_eq!(v["data"]["dirs"], serde_json::json!([]));

    engine.shutting_down(&Origin::System);
    server.abort();
    engine.verify_audit().unwrap();
}
