//! `oxytalon sequencer ...` end to end: the test serves an engine on the
//! project socket and drives the real binary against a local origin whose
//! session cookie comes from a counter. `analyze FILE` runs with no daemon.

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

/// Sets `SID` from a counter that steps by 5.
async fn origin() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let n = Arc::new(AtomicU64::new(900_000));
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
                let sid = n.fetch_add(5, Ordering::SeqCst);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nSet-Cookie: SID=sess-{sid}; HttpOnly\r\nContent-Length: 0\r\n\r\n"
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
async fn capture_and_analyze_from_the_cli() {
    // Short: Unix socket paths are limited to about 100 bytes.
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();

    // A file of tokens needs no project or daemon.
    let tokens = dir.path().join("tokens.txt");
    let list: Vec<String> = (0..50).map(|i| format!("t{:06}", 1000 + i)).collect();
    std::fs::write(&tokens, list.join("\n")).unwrap();
    let nowhere = dir.path().join("none");
    let (code, v) = oxy(
        &nowhere,
        &["sequencer", "analyze", tokens.to_str().unwrap()],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["rating"], "predictable", "{v}");
    assert_eq!(v["data"]["samples"], 50);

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
        b"GET /login HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: SID=old\r\n\r\n",
    )
    .unwrap();
    let url = format!("http://127.0.0.1:{port}");
    let (pp, req, u) = (
        p.clone(),
        request.to_str().unwrap().to_string(),
        url.clone(),
    );
    let base = move |extra: &[&str]| -> Vec<String> {
        let mut a: Vec<String> = ["sequencer", "capture", "--target", &u, "--raw", &req]
            .iter()
            .map(|s| s.to_string())
            .collect();
        a.extend(extra.iter().map(|s| s.to_string()));
        a
    };

    // Dry run: described, nothing sent.
    let args = base(&["--cookie", "SID", "--samples", "40", "--dry-run"]);
    let (code, v) = blocking({
        let pp = pp.clone();
        move || oxy(&pp, &args.iter().map(String::as_str).collect::<Vec<_>>())
    })
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["state"], "preview", "{v}");

    // Where the token is must be said.
    let args = base(&["--samples", "40"]);
    let (code, _) = blocking({
        let pp = pp.clone();
        move || oxy(&pp, &args.iter().map(String::as_str).collect::<Vec<_>>())
    })
    .await;
    assert_ne!(code, 0);

    // Capture: waits, then the summary rates the counter.
    let args = base(&["--cookie", "SID", "--samples", "40", "--rate", "1000"]);
    let (code, v) = blocking({
        let pp = pp.clone();
        move || oxy(&pp, &args.iter().map(String::as_str).collect::<Vec<_>>())
    })
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["state"], "done", "{v}");
    let id = v["data"]["id"].as_i64().unwrap();
    let summary: serde_json::Value =
        serde_json::from_str(v["data"]["summary_json"].as_str().unwrap()).unwrap();
    assert_eq!(summary["captured"], 40);
    assert_eq!(summary["rating"], "predictable");

    let ids = id.to_string();
    let (code, v) = blocking({
        let pp = pp.clone();
        let ids = ids.clone();
        move || oxy(&pp, &["sequencer", "tokens", &ids])
    })
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"][0], "sess-900000");
    assert_eq!(v["data"].as_array().unwrap().len(), 40);

    let (code, v) = blocking({
        let pp = pp.clone();
        move || oxy(&pp, &["sequencer", "analyze", "--job", &ids])
    })
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["sequence"]["constant_delta"], "5", "{v}");

    let (code, v) =
        blocking(move || oxy(&pp, &["findings", "list", "--source", "sequencer"])).await;
    assert_eq!(code, 0, "{v}");
    assert!(v.to_string().contains("sequencer/weak-token"), "{v}");

    server.abort();
}
