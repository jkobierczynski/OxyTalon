//! `oxytalon transform` against a live daemon: the tag list, the expansion
//! preview (nothing sent), and `replay send --transform` putting the
//! expanded request on the wire.

use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

/// Records each request's head and body (by Content-Length), answers 200.
async fn origin() -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = c.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if buf.len() >= i + 4 + len {
                            break;
                        }
                    }
                }
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).into_owned());
                let _ = c
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    (port, seen)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transform_tags_from_the_cli() {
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
    engine.new_engagement(&me, "transform e2e", scope).unwrap();
    let _server = tokio::spawn(oxytalon_api::serve_engine(engine.clone()));
    for _ in 0..100 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (port, seen) = origin().await;

    let p2 = p.clone();
    let run = move |args: Vec<String>| {
        let p = p2.clone();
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

    // The tag list, a category and one tag.
    let (code, out) = run(v(&["transform", "tags"])).await;
    assert_eq!(code, 0, "{out}");
    let tags = out["data"]["tags"].as_array().unwrap();
    assert!(tags.iter().any(|t| t["name"] == "urlencode"), "{out}");
    let (code, out) = run(v(&["transform", "tags", "--category", "hash"])).await;
    assert_eq!(code, 0, "{out}");
    assert!(
        out["data"]["tags"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["category"] == "hash")
    );
    let (code, out) = run(v(&["transform", "tags", "base64"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["form"], "wrap", "{out}");
    let (code, _) = run(v(&["transform", "tags", "md5"])).await;
    assert_eq!(code, 3, "an unknown tag name is not found");

    // The preview: layers, variables, a check, a tag error with its byte.
    let (code, out) = run(v(&[
        "transform",
        "expand",
        "<@urlencode><@base64><@get(u)/>:x y</@base64></@urlencode>",
        "--var",
        "u=admin",
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["text"], "YWRtaW46eCB5", "{out}");
    assert_eq!(out["data"]["tags"], 3, "{out}");
    let (code, out) = run(v(&["transform", "expand", "--check", "<@hex>a</@hex>"])).await;
    assert_eq!(
        (code, &out["data"]["tags"]),
        (0, &serde_json::json!(1)),
        "{out}"
    );
    let (code, out) = run(v(&["transform", "expand", "ab<@nope/>"])).await;
    assert_eq!(code, 2, "{out}");
    let msg = out["error"]["message"].as_str().unwrap();
    assert!(msg.contains("at byte 2"), "{msg}");

    // replay send --transform: the origin sees the expanded request.
    let req = p.join("req.txt");
    std::fs::write(
        &req,
        "POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 40\r\n\r\nuser=<@urlencode>a&b=c</@urlencode>",
    )
    .unwrap();
    let target = format!("http://127.0.0.1:{port}");
    let (code, out) = run(v(&[
        "replay",
        "new",
        "--target",
        &target,
        "--raw",
        req.to_str().unwrap(),
        "--name",
        "tagged",
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(v(&["replay", "send", "tagged", "--transform"])).await;
    assert_eq!(code, 0, "{out}");
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(
            seen[0].ends_with("Content-Length: 14\r\n\r\nuser=a%26b%3Dc"),
            "{}",
            seen[0]
        );
    }
    // Without the flag the tags go out as written.
    let (code, out) = run(v(&["replay", "send", "tagged"])).await;
    assert_eq!(code, 0, "{out}");
    assert!(seen.lock().unwrap()[1].contains("<@urlencode>"));
}
