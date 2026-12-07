//! `oxytalon compare ...` end to end: the test serves an engine on the
//! project socket and drives the real binary against a local origin with
//! an IDOR (any logged-in user reads alice's order) whose responses carry
//! dynamic request ids and timestamps. `compare files` runs with no daemon.

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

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

/// Alice's order for any `user` cookie; 401 without one.
async fn origin() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let n = Arc::new(AtomicU64::new(0));
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let n = n.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let i = n.fetch_add(1, Ordering::SeqCst);
                let head = String::from_utf8_lossy(&got).to_ascii_lowercase();
                let (status, body) = if head.contains("cookie: user=") {
                    (
                        200,
                        format!(
                            r#"{{"order":{{"id":17,"owner":"alice"}},"requestId":"{i:08x}-1111-2222-3333-{i:012x}","at":"2026-12-07T10:00:{:02}Z"}}"#,
                            i % 60
                        ),
                    )
                } else {
                    (401, r#"{"error":"login required"}"#.to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nX-Request-Id: r{i}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compare_from_the_cli() {
    // Short: Unix socket paths are limited to about 100 bytes.
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();

    // Two files need no project or daemon.
    let (fa, fb) = (dir.path().join("a.http"), dir.path().join("b.http"));
    std::fs::write(
        &fa,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: Mon, 07 Dec 2026 10:00:00 GMT\r\n\r\n{\"user\":\"alice\",\"role\":\"user\",\"ts\":1796595751}",
    )
    .unwrap();
    std::fs::write(
        &fb,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: Mon, 07 Dec 2026 10:00:09 GMT\r\n\r\n{\"user\":\"alice\",\"role\":\"admin\",\"ts\":1796595760}",
    )
    .unwrap();
    let nowhere = dir.path().join("none");
    let (a, b) = (fa.to_str().unwrap(), fb.to_str().unwrap());
    let (code, v) = oxy(&nowhere, &["--json", "compare", "files", a, b]);
    assert_eq!(code, 0, "{v}");
    let c = &v["data"]["rows"][1]["comparison"];
    assert_eq!(c["verdict"], "different", "{v}");
    // A value changed, not the shape: the body differs, the structure not.
    assert_eq!(c["differs"], serde_json::json!(["body"]), "{v}");
    assert!(
        c["summary"]
            .as_str()
            .unwrap()
            .contains("1 value(s) changed ($.role)"),
        "{v}"
    );
    assert_eq!(c["structure"]["value_changes"], 1, "{v}");
    let (code, v) = oxy(
        &nowhere,
        &["--json", "compare", "files", a, b, "--ignore-key", "role"],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(
        v["data"]["rows"][1]["comparison"]["verdict"], "equivalent",
        "{v}"
    );

    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let engine = Engine::open(
        &p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        oxytalon_net::Resolver::System,
        "test",
    )
    .unwrap();
    let port = origin().await;
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    engine
        .new_engagement(&Origin::User("t".into()), "lab", scope)
        .unwrap();
    let server = tokio::spawn(oxytalon_api::serve_engine(engine.clone()));
    for _ in 0..250 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let request = dir.path().join("req.txt");
    std::fs::write(
        &request,
        b"GET /api/orders/17 HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: user=alice\r\n\r\n",
    )
    .unwrap();
    let url = format!("http://127.0.0.1:{port}");
    let req = request.to_str().unwrap().to_string();
    let v = blocking(move || {
        let ok = |args: &[&str]| {
            let mut all = vec!["--json"];
            all.extend_from_slice(args);
            let (code, v) = oxy(&p, &all);
            assert_eq!(code, 0, "{args:?}: {v}");
            v
        };
        ok(&["session", "new", "bob"]);
        ok(&["session", "var", "set", "bob", "user", "bob"]);
        ok(&[
            "session",
            "rule",
            "add",
            "bob",
            "--inject",
            "user=cookie:user",
        ]);
        let v = ok(&[
            "compare",
            "identities",
            "--target",
            &url,
            "--raw",
            &req,
            "--identity",
            "bob",
            "--unauthenticated",
            "--repeat",
            "2",
        ]);
        // The stored flows compare again, without sending.
        let ids: Vec<String> = v["data"]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["flow_ids"][0].to_string())
            .collect();
        let mut args = vec!["compare", "flows"];
        args.extend(ids.iter().map(String::as_str));
        let again = ok(&args);
        (v, again)
    })
    .await;
    let (v, again) = v;
    let rows = v["data"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 3, "{v}");
    assert_eq!(rows[0]["label"], "as captured");
    assert_eq!(rows[0]["flow_ids"].as_array().unwrap().len(), 2, "{v}");
    // Bob reads alice's order: only dynamic values differ.
    assert_eq!(rows[1]["label"], "bob");
    assert_eq!(rows[1]["comparison"]["verdict"], "equivalent", "{v}");
    assert_eq!(rows[2]["label"], "unauthenticated");
    assert_eq!(rows[2]["status"], 401);
    assert_eq!(rows[2]["comparison"]["verdict"], "different", "{v}");
    let rows = again["data"]["rows"].as_array().unwrap();
    assert_eq!(again["data"]["mode"], "flows");
    assert_eq!(rows[1]["comparison"]["verdict"], "equivalent", "{again}");
    assert_eq!(rows[2]["comparison"]["verdict"], "different", "{again}");

    server.abort();
}
