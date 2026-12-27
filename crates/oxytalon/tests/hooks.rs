//! `oxytalon rules ...` and `oxytalon intercept ...` end to end: the test
//! serves an engine with a running proxy on the project socket, sends
//! traffic through it, and drives the real binary like any client.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn oxy_with(project: &Path, args: &[&str], stdin: &[u8]) -> (i32, Vec<u8>) {
    // Never start a daemon of our own: the test serves the engine.
    let no_start: &[&str] = if args.contains(&"--oneshot") {
        &[]
    } else {
        &["--no-start"]
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(project)
        .args(no_start)
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("run oxytalon");
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let out = child.wait_with_output().unwrap();
    (out.status.code().unwrap_or(-1), out.stdout)
}

fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let (code, out) = oxy_with(project, args, b"");
    let text = String::from_utf8_lossy(&out);
    let json = serde_json::from_str(text.lines().last().unwrap_or("null"))
        .unwrap_or_else(|e| panic!("{args:?}: not JSON ({e}): {text}"));
    (code, json)
}

/// An origin that records each request (head and Content-Length body) and
/// answers `ok PATH`.
async fn origin() -> (u16, Arc<Mutex<Vec<Vec<u8>>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen = s2.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        match s.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                        continue;
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .map_or(0, |v| v.trim().parse().unwrap());
                    while buf.len() < end + 4 + len {
                        match s.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let request: Vec<u8> = buf.drain(..end + 4 + len).collect();
                    let path = head.split(' ').nth(1).unwrap_or("").to_string();
                    seen.lock().unwrap().push(request);
                    let body = format!("ok {path}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if s.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, seen)
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rules_and_intercept_from_the_cli() {
    // Short: Unix socket paths are limited to about 100 bytes.
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();

    // Rules are stored in the project, so they work one-shot too.
    let pp = p.clone();
    blocking(move || {
        let p = pp.as_path();
        let (code, v) = oxy(
            p,
            &[
                "--oneshot",
                "rules",
                "add",
                "--name",
                "ua",
                "--part",
                "header",
                "--header",
                "User-Agent",
                "--regex",
                "--match",
                "^.*$",
                "--replace",
                "cli-agent",
            ],
        );
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["spec"]["part"], "header");
        assert_eq!(v["data"]["position"], 1);
        let (code, v) = oxy(
            p,
            &[
                "--oneshot",
                "rules",
                "add",
                "--name",
                "x",
                "--part",
                "body",
                "--match",
                "a",
            ],
        );
        assert_eq!(code, 0, "{v}");
        let (code, v) = oxy(p, &["--oneshot", "rules", "move", "2", "1"]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["rules"][0]["id"], 2);
        let (code, _) = oxy(p, &["--oneshot", "rules", "disable", "2"]);
        assert_eq!(code, 0);
        let (code, v) = oxy(p, &["--oneshot", "rules", "edit", "2", "--replace", "b"]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["spec"]["enabled"], false);
        assert_eq!(v["data"]["spec"]["replacement"], "b");
        let (code, _) = oxy(p, &["--oneshot", "rules", "rm", "2"]);
        assert_eq!(code, 0);
        let (code, v) = oxy(
            p,
            &[
                "--oneshot",
                "rules",
                "add",
                "--name",
                "bad",
                "--part",
                "body",
                "--regex",
                "--match",
                "(",
            ],
        );
        assert_eq!(code, 2, "{v}");
        // Parameter parts: requests only.
        let (code, v) = oxy(
            p,
            &[
                "--oneshot",
                "rules",
                "add",
                "--name",
                "pv",
                "--part",
                "param-value",
                "--match",
                "guest",
                "--replace",
                "admin",
            ],
        );
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["spec"]["part"], "param_value");
        let pv = v["data"]["id"].as_i64().unwrap().to_string();
        let (code, _) = oxy(
            p,
            &[
                "--oneshot",
                "rules",
                "add",
                "--name",
                "pr",
                "--part",
                "param-name",
                "--direction",
                "response",
                "--match",
                "a",
            ],
        );
        assert_eq!(code, 2);
        let (code, _) = oxy(p, &["--oneshot", "rules", "rm", &pv]);
        assert_eq!(code, 0);
        // Presets: listed, added switched off (or on), unknown ones refused.
        let (code, v) = oxy(p, &["--oneshot", "rules", "presets"]);
        assert_eq!(code, 0, "{v}");
        let ids: Vec<_> = v["data"]["presets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["id"].as_str().unwrap().to_string())
            .collect();
        for id in [
            "mobile-user-agent",
            "x-forwarded-for-localhost",
            "strip-csp",
            "decode-base64-params",
            "decode-base64-json-fields",
        ] {
            assert!(ids.iter().any(|i| i == id), "{ids:?}");
        }
        let (code, v) = oxy(
            p,
            &["--oneshot", "rules", "preset", "x-forwarded-for-localhost"],
        );
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["spec"]["enabled"], false);
        assert_eq!(v["data"]["spec"]["pattern"], "");
        assert_eq!(v["data"]["spec"]["part"], "header_line");
        let added = v["data"]["id"].as_i64().unwrap().to_string();
        let (code, v) = oxy(
            p,
            &["--oneshot", "rules", "preset", "strip-hsts", "--enable"],
        );
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["spec"]["enabled"], true);
        let hsts = v["data"]["id"].as_i64().unwrap().to_string();
        let (code, _) = oxy(p, &["--oneshot", "rules", "preset", "nope"]);
        assert_ne!(code, 0);
        // A transform in place of the text, changed and taken away by options.
        let (code, v) = oxy(
            p,
            &[
                "--oneshot",
                "rules",
                "add",
                "--name",
                "open",
                "--part",
                "param-value",
                "--regex",
                "--match",
                "^eyJ",
                "--transform",
                "d_url",
                "--transform",
                "d_base64",
                "--restore",
            ],
        );
        assert_eq!(code, 0, "{v}");
        let t = &v["data"]["spec"]["transform"];
        assert_eq!(t["steps"], serde_json::json!(["d_url", "d_base64"]));
        assert_eq!(t["restore"], true);
        let open = v["data"]["id"].as_i64().unwrap().to_string();
        let edit = |args: &[&str]| {
            let mut all = vec!["--oneshot", "rules", "edit", &open];
            all.extend(args);
            oxy(p, &all)
        };
        let (code, v) = edit(&["--back", "base64url"]);
        assert_eq!(code, 0, "{v}");
        let t = &v["data"]["spec"]["transform"];
        assert_eq!(t["back"], serde_json::json!(["base64url"]));
        assert_eq!(t["steps"], serde_json::json!(["d_url", "d_base64"]));
        // A hash cannot be undone, and an unknown step is named.
        let (code, v) = edit(&["--transform", "sha256", "--back", ""]);
        assert_eq!(code, 2, "{v}");
        let (code, v) = edit(&["--transform", "d_nope"]);
        assert_eq!(code, 2);
        assert!(v["error"]["message"].as_str().unwrap().contains("d_nope"));
        let (code, v) = edit(&["--transform", "", "--replace", "x"]);
        assert_eq!(code, 2, "one or the other: {v}");
        let (code, v) = edit(&["--transform", ""]);
        assert_eq!(code, 0, "{v}");
        assert!(v["data"]["spec"]["transform"].is_null(), "{v}");
        let (code, _) = oxy(p, &["--oneshot", "rules", "test", "--flow", "1"]);
        assert_eq!(code, 2, "a test needs a rule");
        let (code, v) = oxy(p, &["--oneshot", "rules", "test", &open, "--flow", "999"]);
        assert_ne!(code, 0);
        assert_eq!(v["error"]["code"], "not_found", "{v}");
        let (code, _) = oxy(p, &["--oneshot", "rules", "rm", &open]);
        assert_eq!(code, 0);
        // The empty-match form by hand; anything but `Name: value` is refused.
        let (code, v) = oxy(
            p,
            &[
                "--oneshot",
                "rules",
                "add",
                "--name",
                "h",
                "--part",
                "header-line",
                "--match",
                "",
                "--replace",
                "not a header",
            ],
        );
        assert_eq!(code, 2, "{v}");
        for id in [added, hsts] {
            let (code, _) = oxy(p, &["--oneshot", "rules", "rm", &id]);
            assert_eq!(code, 0);
        }
        let (_, v) = oxy(p, &["--oneshot", "rules", "list"]);
        assert_eq!(v["data"]["rules"].as_array().unwrap().len(), 1);
        let (code, _) = oxy(p, &["--oneshot", "intercept", "status"]);
        assert_eq!(code, 2, "intercept needs the daemon");
    })
    .await;

    // A daemon-style engine with a proxy.
    let ip = "127.0.0.1".parse().unwrap();
    let engine = Engine::open(
        &p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        oxytalon_net::Resolver::Static([("localhost".to_string(), vec![ip])].into()),
        "test",
    )
    .unwrap();
    let me = Origin::User("t".into());
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"cidr":"127.0.0.1/32"}]}"#).unwrap();
    engine.new_engagement(&me, "cli", scope).unwrap();
    let proxy = engine
        .start_proxy(&me, "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();
    let _server = tokio::spawn(oxytalon_api::serve_engine(engine.clone()));
    for _ in 0..100 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (port, seen) = origin().await;

    let pp = p.clone();
    let (code, v) = blocking(move || oxy(&pp, &["intercept", "on", "path:/held"])).await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["enabled"], true);
    assert_eq!(v["data"]["filter"], "path:/held");

    let client = tokio::spawn(async move {
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(
            format!(
                "POST http://localhost:{port}/held HTTP/1.1\r\nHost: localhost:{port}\r\nUser-Agent: curl\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        String::from_utf8(out).unwrap()
    });

    let pp = p.clone();
    let edited = blocking(move || {
        let p = pp.as_path();
        let mut id = 0;
        for _ in 0..200 {
            let (_, v) = oxy(p, &["intercept", "list"]);
            if let Some(item) = v["data"]["items"].get(0) {
                id = item["id"].as_u64().unwrap();
                assert_eq!(item["target"], format!("http://localhost:{port}/held"));
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_ne!(id, 0, "the request is held");
        let (_, v) = oxy(p, &["intercept", "status"]);
        assert_eq!(v["data"]["held"], 1);
        let id = id.to_string();
        // The rule ran before intercept: the held request already has its change.
        let (code, raw) = oxy_with(p, &["intercept", "show", &id, "--raw"], b"");
        assert_eq!(code, 0);
        let raw = String::from_utf8(raw).unwrap();
        assert!(raw.contains("User-Agent: cli-agent\r\n"), "{raw}");
        assert!(raw.ends_with("\r\n\r\nhi"), "{raw}");
        let edited = raw.replace("\r\n\r\nhi", "\r\n\r\nhello");
        let (code, out) = oxy_with(
            p,
            &[
                "intercept",
                "forward",
                &id,
                "--raw",
                "-",
                "--update-content-length",
                "--hold-response",
            ],
            edited.as_bytes(),
        );
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&out));
        let (code, _) = oxy(p, &["intercept", "drop", &id]);
        assert_eq!(code, 3, "no longer held");
        // Responses are not held, except this one, as asked.
        let mut response = None;
        for _ in 0..200 {
            let (_, v) = oxy(p, &["intercept", "list"]);
            if let Some(item) = v["data"]["items"].get(0) {
                assert_eq!(item["direction"], "response");
                response = Some(item["id"].as_u64().unwrap().to_string());
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let id = response.expect("the response is held");
        let (code, v) = oxy(p, &["intercept", "forward", &id, "--hold-response"]);
        assert_eq!(code, 2, "a response has no response: {v}");
        assert_eq!(oxy(p, &["intercept", "forward", &id]).0, 0);
        edited.replace("Content-Length: 2", "Content-Length: 5")
    })
    .await;

    let response = tokio::time::timeout(Duration::from_secs(10), client)
        .await
        .unwrap()
        .unwrap();
    assert!(response.ends_with("ok /held"), "{response}");
    assert_eq!(
        String::from_utf8(seen.lock().unwrap()[0].clone()).unwrap(),
        edited
    );

    let pp = p.clone();
    blocking(move || {
        let p = pp.as_path();
        let mut id = None;
        for _ in 0..200 {
            let (_, v) = oxy(p, &["flows", "query", "path=/held"]);
            if let Some(f) = v["data"]["flows"].get(0) {
                id = Some(f["id"].as_i64().unwrap().to_string());
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let id = id.expect("flow recorded");
        let (code, orig) = oxy_with(p, &["flows", "show", &id, "--raw", "original-request"], b"");
        assert_eq!(code, 0);
        let orig = String::from_utf8(orig).unwrap();
        assert!(
            orig.contains("User-Agent: curl\r\n") && orig.ends_with("hi"),
            "{orig}"
        );
        let (_, v) = oxy(p, &["flows", "show", &id]);
        let actions: Vec<&str> = v["data"]["hooks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["action"].as_str().unwrap())
            .collect();
        assert_eq!(actions, ["modified", "forwarded_edited", "forwarded"]);

        // Two more, dropped together; then nothing is left to forward.
        let clients: Vec<_> = (0..2)
            .map(|_| {
                std::thread::spawn(move || {
                    use std::io::{Read, Write};
                    let mut c = std::net::TcpStream::connect(proxy).unwrap();
                    let head = format!(
                        "GET http://localhost:{port}/held HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"
                    );
                    c.write_all(head.as_bytes()).unwrap();
                    let mut out = Vec::new();
                    c.read_to_end(&mut out).unwrap();
                })
            })
            .collect();
        for _ in 0..200 {
            let (_, v) = oxy(p, &["intercept", "status"]);
            if v["data"]["held"] == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let (code, v) = oxy(p, &["intercept", "drop", "--all"]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["released"].as_array().map(Vec::len), Some(2), "{v}");
        for c in clients {
            c.join().unwrap();
        }
        let (_, v) = oxy(p, &["intercept", "status"]);
        assert_eq!(v["data"]["held"], 0);

        // A Replay session from a pasted curl command.
        let curl = "curl 'http://localhost/api?x=1' -H 'X-Test: y' --data-raw 'a=b' -k";
        let (code, out) = oxy_with(p, &["replay", "new", "--from-text", "-"], curl.as_bytes());
        let out = String::from_utf8(out).unwrap();
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("localhost"), "{out}");
        let (code, out) = oxy_with(p, &["replay", "new", "--from-text", "-"], b"no request");
        assert_ne!(code, 0, "{}", String::from_utf8_lossy(&out));
        let (code, v) = oxy(p, &["intercept", "off"]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["enabled"], false);
    })
    .await;
}
