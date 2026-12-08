//! `oxytalon discover ...` end to end: the test serves an engine on the
//! project socket and drives the real binary against a local origin with
//! a forbidden directory and an exposed .env.

use std::path::Path;
use std::process::{Command, Stdio};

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

async fn origin() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let line = String::from_utf8_lossy(&got)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let target = line.split(' ').nth(1).unwrap_or("/").to_string();
                let (status, body) = match target.as_str() {
                    "/admin/" => (403, "forbidden"),
                    "/.env" => (200, "SECRET_KEY=abc"),
                    _ => (404, "not found"),
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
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
async fn discover_from_the_cli() {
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

    let words = dir.path().join("words.txt");
    std::fs::write(&words, "# my list\nadmin\nbackup\n\n").unwrap();
    let url = format!("http://127.0.0.1:{port}/");
    let base: Vec<String> = [
        "discover",
        "start",
        &url,
        "--wordlist",
        words.to_str().unwrap(),
        "--list",
        "config",
        "--ext",
        "php",
        "--no-params",
        "--rate",
        "1000",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let run = |extra: &[&str]| {
        let mut a = base.clone();
        a.extend(extra.iter().map(|s| s.to_string()));
        let pp = p.clone();
        blocking(move || oxy(&pp, &a.iter().map(String::as_str).collect::<Vec<_>>()))
    };

    let (code, v) = run(&["--dry-run"]).await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["state"], "preview", "{v}");
    assert!(
        v["data"]["message"]
            .as_str()
            .unwrap()
            .contains("config, 2 custom words"),
        "{v}"
    );

    let (code, _) = run(&["--list", "nope"]).await;
    assert_ne!(code, 0, "an unknown list is refused");

    let (code, v) = run(&[]).await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["state"], "done", "{v}");
    let id = v["data"]["id"].as_i64().unwrap().to_string();

    let pp = p.clone();
    let (code, v) = blocking(move || oxy(&pp, &["discover", "results", &id])).await;
    assert_eq!(code, 0, "{v}");
    let urls: Vec<String> = v["data"]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let e: serde_json::Value =
                serde_json::from_str(r["extra_json"].as_str().unwrap()).unwrap();
            format!(
                "{} {}",
                e["url"].as_str().unwrap(),
                e["class"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(
        urls,
        [format!("{url}.env found"), format!("{url}admin/ forbidden")],
        "{v}"
    );

    server.abort();
}
