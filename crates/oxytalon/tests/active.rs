//! `oxytalon active ...` end to end: the test serves an engine on the
//! project socket and drives the real binary against a local origin with a
//! reflected-XSS search page.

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

/// `/search?q=` puts `q` into the page unescaped; `/slow` waits a second.
async fn origin(received: Arc<Mutex<usize>>) -> u16 {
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
                *received.lock().unwrap() += 1;
                let line =
                    String::from_utf8_lossy(got.split(|b| *b == b'\r').next().unwrap_or_default())
                        .into_owned();
                let target = line.split(' ').nth(1).unwrap_or("/").to_string();
                if target.contains("slow") {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
                let q = target.split_once("q=").map_or("", |(_, q)| q);
                let q = q.split('&').next().unwrap_or("");
                // Enough decoding for the XSS payloads.
                let q = q
                    .replace("%3C", "<")
                    .replace("%3c", "<")
                    .replace("%3E", ">")
                    .replace("%3e", ">")
                    .replace("%22", "\"")
                    .replace("%27", "'")
                    .replace("%2F", "/")
                    .replace("%2f", "/")
                    .replace("%28", "(")
                    .replace("%29", ")")
                    .replace("%3B", ";")
                    .replace("%3b", ";")
                    .replace("%3D", "=")
                    .replace("%3d", "=")
                    .replace('+', " ")
                    .replace("%20", " ");
                let body = format!("<html><body><p>Results for {q}</p></body></html>");
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s
                    .write_all(&[head.as_bytes(), body.as_bytes()].concat())
                    .await;
            });
        }
    });
    port
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn active_scan_from_the_cli() {
    // Short: Unix socket paths are limited to about 100 bytes.
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    let p = oxytalon_core::create_project_with(
        &dir.path().join("p"),
        &oxytalon_core::modules::ModuleChoice::All,
    )
    .unwrap();
    let engine = Engine::open(
        &p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        oxytalon_net::Resolver::System,
        "test",
    )
    .unwrap();
    let received = Arc::new(Mutex::new(0usize));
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

    let request = dir.path().join("req.txt");
    std::fs::write(
        &request,
        b"GET /search?q=shoes HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )
    .unwrap();
    let slow = dir.path().join("slow.txt");
    std::fs::write(
        &slow,
        b"GET /slow?q=a&b=1&c=2&d=3 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )
    .unwrap();
    let gql = dir.path().join("gql.txt");
    let gql_body = r#"{"query":"query Q($name: String!) { user(name: $name) { id } search(id: 7) { id } }","variables":{"name":"alice"}}"#;
    std::fs::write(
        &gql,
        format!(
            "POST /graphql HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{gql_body}",
            gql_body.len()
        ),
    )
    .unwrap();
    let pb = dir.path().join("pb.txt");
    std::fs::write(
        &pb,
        b"POST /lab.Users/Get HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-protobuf\r\nContent-Length: 9\r\n\r\n\x0a\x05alice\x10\x07",
    )
    .unwrap();
    let url = format!("http://127.0.0.1:{port}");
    let run = |args: Vec<String>| {
        let pp = p.clone();
        blocking(move || {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            oxy(&pp, &a)
        })
    };
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let req = request.to_str().unwrap();

    // The rules.
    let (code, v) = run(s(&["active", "rules"])).await;
    assert_eq!(code, 0, "{v}");
    let rules = v["data"]["rules"].as_array().unwrap();
    for id in [
        "active/xss-reflected",
        "active/sql-injection",
        "active/path-traversal",
        "active/command-injection",
    ] {
        assert!(
            rules.iter().any(|r| r["id"] == id && r["enabled"] == true),
            "{v}"
        );
    }

    // The policy: default, then set and shown.
    let (code, v) = run(s(&["active", "policy", "show"])).await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["strength"], "medium");
    let (code, v) = run(s(&[
        "active",
        "policy",
        "set",
        "--strength",
        "low",
        "--disable-rule",
        "active/command-injection",
    ]))
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["strength"], "low");
    let (_, v) = run(s(&["active", "rules"])).await;
    let cmdi = v["data"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "active/command-injection")
        .unwrap()
        .clone();
    assert_eq!(cmdi["enabled"], false, "{v}");
    let (code, v) = run(s(&["active", "policy", "set", "--strength", "bogus"])).await;
    assert_ne!(code, 0, "{v}");

    // Dry run: the plan, nothing sent.
    let (code, v) = run(s(&[
        "active",
        "scan",
        "--target",
        &url,
        "--raw",
        req,
        "--rule",
        "active/xss-reflected",
        "--dry-run",
    ]))
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["state"], "preview");
    assert_eq!(*received.lock().unwrap(), 0);

    // The new graphql point name is accepted and reaches the request plan.
    let (code, v) = run(s(&[
        "active",
        "scan",
        "--target",
        &url,
        "--raw",
        gql.to_str().unwrap(),
        "--rule",
        "active/xss-reflected",
        "--points",
        "graphql",
        "--dry-run",
    ]))
    .await;
    assert_eq!(code, 0, "{v}");
    let cfg: serde_json::Value =
        serde_json::from_str(v["data"]["config_json"].as_str().unwrap()).unwrap();
    let points = cfg["insertion_points"].as_array().unwrap();
    let labels: Vec<&str> = points.iter().filter_map(|p| p.as_str()).collect();
    assert!(labels.contains(&"graphql:var:name"), "{labels:?}\n{v}");
    assert!(labels.contains(&"graphql:arg:search.id"), "{labels:?}\n{v}");
    assert_eq!(*received.lock().unwrap(), 0);

    // The protobuf point name: a bare protobuf body's fields by number.
    let (code, v) = run(s(&[
        "active",
        "scan",
        "--target",
        &url,
        "--raw",
        pb.to_str().unwrap(),
        "--rule",
        "active/xss-reflected",
        "--points",
        "protobuf",
        "--dry-run",
    ]))
    .await;
    assert_eq!(code, 0, "{v}");
    let cfg: serde_json::Value =
        serde_json::from_str(v["data"]["config_json"].as_str().unwrap()).unwrap();
    let points = cfg["insertion_points"].as_array().unwrap();
    let labels: Vec<&str> = points.iter().filter_map(|p| p.as_str()).collect();
    assert_eq!(labels, ["protobuf:1", "protobuf:2"], "{v}");
    assert_eq!(*received.lock().unwrap(), 0);

    // A real scan, waited for, finds the XSS.
    let (code, v) = run(s(&[
        "active",
        "scan",
        "--target",
        &url,
        "--raw",
        req,
        "--rule",
        "active/xss-reflected",
    ]))
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["state"], "done", "{v}");
    let id = v["data"]["id"].as_i64().unwrap();
    assert!(*received.lock().unwrap() > 0);
    let (code, v) = run(s(&["active", "status", &id.to_string()])).await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["kind"], "active_scan");
    let (code, v) = run(s(&["active", "results"])).await;
    assert_eq!(code, 0, "{v}");
    let f = v["data"]["findings"].as_array().unwrap();
    assert!(
        f.iter()
            .any(|f| f["check_id"] == "active/xss-reflected" && f["source"] == "active"),
        "{v}"
    );
    let (code, v) = run(s(&["findings", "list", "--source", "active"])).await;
    assert_eq!(code, 0, "{v}");
    assert!(!v["data"]["findings"].as_array().unwrap().is_empty(), "{v}");
    // The scan's own findings, by its job id; another job has none of them.
    let (code, v) = run(s(&["findings", "list", "--job", &id.to_string()])).await;
    assert_eq!(code, 0, "{v}");
    let mine = v["data"]["findings"].as_array().unwrap();
    assert!(
        mine.iter().any(|f| f["check_id"] == "active/xss-reflected"),
        "{v}"
    );
    let (_, v) = run(s(&["findings", "list", "--job", &(id + 1000).to_string()])).await;
    assert!(
        v["data"]["findings"]
            .as_array()
            .is_none_or(|a| a.is_empty()),
        "{v}"
    );
    let (_, v) = run(s(&["findings", "list", "--source", "passive"])).await;
    assert!(
        v["data"]["findings"]
            .as_array()
            .is_none_or(|a| a.iter().all(|f| f["source"] != "active")),
        "{v}"
    );

    // Start without waiting, then cancel.
    let sl = slow.to_str().unwrap();
    let (code, v) = run(s(&[
        "active",
        "scan",
        "--target",
        &url,
        "--raw",
        sl,
        "--concurrency",
        "1",
        "--no-wait",
    ]))
    .await;
    assert_eq!(code, 0, "{v}");
    let id = v["data"]["id"].as_i64().unwrap().to_string();
    let (code, v) = run(s(&["active", "cancel", &id])).await;
    assert_eq!(code, 0, "{v}");
    let (_, v) = run(s(&["active", "status", &id, "--wait"])).await;
    assert_eq!(v["data"]["state"], "cancelled", "{v}");

    server.abort();
}
