//! `oxytalon replay ...` and `oxytalon diff` end to end: the test serves an
//! engine on the project socket and drives the real binary against a local
//! origin that records exactly what it received.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn oxy_raw(project: &Path, args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(project)
        .arg("--no-start")
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run oxytalon");
    if let Some(input) = stdin {
        child.stdin.take().unwrap().write_all(input).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let out = oxy_raw(project, args, None);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json = serde_json::from_str(stdout.lines().last().unwrap_or("null")).unwrap_or_else(|e| {
        panic!(
            "{args:?}: not JSON ({e}): {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), json)
}

/// Answers every request with `you sent <request line>` and keeps what arrived.
async fn origin(received: Arc<Mutex<Vec<Vec<u8>>>>) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let received = received.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                // The requests here have no body: read to the end of the head.
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let line = got.split(|b| *b == b'\r').next().unwrap_or_default();
                let body = [b"you sent ".as_slice(), line].concat();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                received.lock().unwrap().push(got);
                let _ = s.write_all(&[head.as_bytes(), &body].concat()).await;
            });
        }
    });
    port
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_end_to_end() {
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
    let received = Arc::new(Mutex::new(Vec::new()));
    let port = origin(received.clone()).await;
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    engine
        .new_engagement(&Origin::User("t".into()), "lab", scope)
        .unwrap();
    // A captured flow with unusual bytes: bare LF, duplicate headers, odd spacing.
    let captured = b"GET  /login?x=1 HTTP/1.1\nHost: 127.0.0.1\nX-Dup: 1\r\nX-Dup:  2 \r\n\r\n";
    engine
        .record_flow(NewFlow {
            origin: Origin::Proxy,
            scheme: Scheme::Http,
            host: "127.0.0.1".into(),
            port,
            ip: None,
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: "/login?x=1".into(),
            request: CapturedMessage {
                head: captured.to_vec(),
                body: vec![],
                body_truncated: false,
                trailers: Vec::new(),
            },
            response: None,
            status: None,
            started_ms: 1,
            ttfb_ms: None,
            duration_ms: None,
            tls: None,
            error: Some("captured without response".into()),
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
        })
        .unwrap();
    let server = tokio::spawn(oxytalon_api::serve_engine(engine.clone()));
    for _ in 0..100 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let pp = p.clone();
    blocking(move || {
        let p = pp.as_path();
        let (code, v) = oxy(p, &["replay", "new", "--from-flow", "1", "--name", "login"]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["name"], "login");
        assert_eq!(v["data"]["target"]["port"], port);
        assert_eq!(
            v["data"]["request"],
            String::from_utf8_lossy(captured).as_ref()
        );

        // `flows show --raw request | replay new --target ... --raw -`
        let out = oxy_raw(p, &["flows", "show", "1", "--raw", "request"], None);
        assert_eq!(out.stdout, captured);
        let target = format!("http://127.0.0.1:{port}");
        let out = oxy_raw(
            p,
            &["replay", "new", "--target", &target, "--raw", "-"],
            Some(&out.stdout),
        );
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["data"]["name"], "replay", "{v}");
        let (_, v) = oxy(p, &["replay", "list"]);
        assert_eq!(v["data"]["sessions"].as_array().unwrap().len(), 2);

        // Burp's defaults normalize line endings and fix Content-Length;
        // turned off, sends are byte-exact.
        let (code, v) = oxy(p, &["replay", "settings", "--defaults"]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["normalize_line_endings"], true);
        assert_eq!(v["data"]["update_content_length"], true);
        assert_eq!(v["data"]["http2_reuse"], true);
        let (code, v) = oxy(
            p,
            &[
                "replay",
                "settings",
                "--defaults",
                "--set",
                "normalize_line_endings=false",
                "--set",
                "update_content_length=false",
            ],
        );
        assert_eq!(
            (code, &v["data"]["normalize_line_endings"]),
            (0, &serde_json::json!(false))
        );

        // Send: exactly the captured bytes reach the target.
        let (code, v) = oxy(p, &["replay", "send", "replay"]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(received.lock().unwrap().last().unwrap(), captured);
        assert_eq!(v["data"]["flow"]["status"], 200);
        // The origin echoes up to the first CR; the captured lines end in bare LF.
        let body = "you sent GET  /login?x=1 HTTP/1.1\nHost: 127.0.0.1\nX-Dup: 1";
        assert_eq!(v["data"]["response"]["body"]["data"], body);
        let first = v["data"]["flow"]["id"].as_i64().unwrap();

        // --raw prints exactly the response bytes.
        let out = oxy_raw(p, &["replay", "send", "login", "--raw"], None);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let mut want = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        want.extend_from_slice(body.as_bytes());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&want)
        );

        // Request options: these defaults keep the bare LFs; a session's own
        // options and a one-off --set normalize them; --reset goes back.
        let (code, v) = oxy(p, &["replay", "settings", "--defaults"]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["normalize_line_endings"], false);
        assert_eq!(v["data"]["follow_redirects"], "never");
        let crlf = |r: &[u8]| !r.windows(2).any(|w| w[1] == b'\n' && w[0] != b'\r');
        let (code, v) = oxy(
            p,
            &[
                "replay",
                "send",
                "login",
                "--set",
                "normalize_line_endings=true",
            ],
        );
        assert_eq!(code, 0, "{v}");
        assert!(crlf(received.lock().unwrap().last().unwrap()));
        assert_eq!(v["data"]["settings"]["normalize_line_endings"], true);
        let (code, v) = oxy(
            p,
            &[
                "replay",
                "settings",
                "login",
                "--set",
                "normalize_line_endings=on",
                "--set",
                "follow_redirects=on-site",
            ],
        );
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["follow_redirects"], "on_site");
        let (_, v) = oxy(p, &["replay", "show", "login"]);
        assert_eq!(
            v["data"]["session"]["settings"]["normalize_line_endings"],
            true
        );
        oxy(p, &["replay", "send", "login"]);
        assert!(crlf(received.lock().unwrap().last().unwrap()));
        let (code, v) = oxy(p, &["replay", "settings", "login", "--reset"]);
        assert_eq!(
            (code, &v["data"]["normalize_line_endings"]),
            (0, &serde_json::json!(false))
        );
        let (code, v) = oxy(p, &["replay", "settings", "login", "--set", "bogus=1"]);
        assert_eq!(
            (code, v["error"]["code"].as_str()),
            (2, Some("invalid_argument")),
            "{v}"
        );
        oxy(p, &["replay", "send", "login"]);
        assert_eq!(received.lock().unwrap().last().unwrap(), captured);

        // Edit from a file, show --raw round-trips it, send, diff.
        let file = p.join("req.txt");
        let edited = b"GET /other HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        std::fs::write(&file, edited).unwrap();
        let (code, v) = oxy(
            p,
            &["replay", "edit", "replay", "--raw", file.to_str().unwrap()],
        );
        assert_eq!(code, 0, "{v}");
        let out = oxy_raw(p, &["replay", "show", "replay", "--raw"], None);
        assert_eq!(out.stdout, edited);
        let (code, v) = oxy(p, &["replay", "send", "replay"]);
        assert_eq!(code, 0, "{v}");
        let second = v["data"]["flow"]["id"].as_i64().unwrap();
        let (code, v) = oxy(p, &["diff", &first.to_string(), &second.to_string()]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["identical"], false);
        assert_eq!(
            v["data"]["head"]["identical"], false,
            "Content-Length differs"
        );
        let lines = &v["data"]["body"]["kind"]["text"]["hunks"][0]["lines"];
        let ops: Vec<&str> = lines
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["op"].as_str().unwrap())
            .collect();
        assert_eq!(ops, ["remove", "remove", "remove", "add"], "{v}");
        assert_eq!(lines[3]["text"], "you sent GET /other HTTP/1.1");
        let (code, v) = oxy(
            p,
            &["diff", &first.to_string(), &first.to_string(), "--request"],
        );
        assert_eq!(
            (code, &v["data"]["identical"]),
            (0, &serde_json::json!(true))
        );

        let (code, v) = oxy(p, &["replay", "show", "replay"]);
        assert_eq!(code, 0);
        assert_eq!(v["data"]["sends"].as_array().unwrap().len(), 2);

        // Out of scope: exit 4, nothing sent, still on record.
        let before = received.lock().unwrap().len();
        let wrong = format!("http://127.0.0.1:{}", port.wrapping_add(1).max(1));
        let (code, _) = oxy(p, &["replay", "edit", "replay", "--target", &wrong]);
        assert_eq!(code, 0);
        let (code, v) = oxy(p, &["replay", "send", "replay", "--timeout", "2"]);
        assert_eq!(
            (code, v["error"]["code"].as_str()),
            (4, Some("out_of_scope")),
            "{v}"
        );
        assert_eq!(received.lock().unwrap().len(), before);
        let (_, v) = oxy(p, &["replay", "show", "replay"]);
        assert_eq!(v["data"]["sends"].as_array().unwrap().len(), 3);
        let (_, v) = oxy(p, &["audit", "--limit", "100"]);
        let sends: Vec<&serde_json::Value> = v["data"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["action"] == "replay.send")
            .collect();
        // The four sends above, and the three of `login` with request options.
        assert_eq!(sends.len(), 7);
        assert_eq!(sends[6]["result"], "out_of_scope");

        // Remove; then it is gone.
        let (code, _) = oxy(p, &["replay", "rm", "replay"]);
        assert_eq!(code, 0);
        let (code, v) = oxy(p, &["replay", "show", "replay"]);
        assert_eq!((code, v["error"]["code"].as_str()), (3, Some("not_found")));
        // It was only closed: it opens again with its sends.
        let (_, v) = oxy(p, &["replay", "closed"]);
        assert_eq!(v["data"]["sessions"][0]["name"], "replay");
        assert!(
            v["data"]["sessions"][0]["closed_ms"].is_string()
                || v["data"]["sessions"][0]["closed_ms"].is_number()
        );
        let (code, v) = oxy(p, &["replay", "reopen"]);
        assert_eq!((code, v["data"]["name"].as_str()), (0, Some("replay")));
        let (_, v) = oxy(p, &["replay", "show", "replay"]);
        assert_eq!(v["data"]["sends"].as_array().unwrap().len(), 3);
        // Until it is deleted for good.
        oxy(p, &["replay", "rm", "replay"]);
        let (code, v) = oxy(p, &["replay", "closed", "--forget-all"]);
        assert_eq!((code, v["data"]["forgotten"].as_u64()), (0, Some(1)));
        let (code, _) = oxy(p, &["replay", "reopen", "replay"]);
        assert_eq!(code, 3);
        let (code, _) = oxy(p, &["stop"]);
        assert_eq!(code, 0);
    })
    .await;
    server.await.unwrap().unwrap();
}
