//! `oxytalon flows ...` end to end. There is no traffic producer in this
//! phase, so the test opens the engine itself, records flows through
//! `Engine::record_flow`, and serves that engine on the project socket; the
//! real binary then talks to it like any client.

use std::io::BufRead;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme};

fn oxy_raw(project: &Path, args: &[&str]) -> Output {
    // Never start a daemon of our own: the test serves the engine.
    let no_start: &[&str] = if args.contains(&"--oneshot") {
        &[]
    } else {
        &["--no-start"]
    };
    Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(project)
        .args(no_start)
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .output()
        .expect("run oxytalon")
}

fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let out = oxy_raw(project, args);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json = serde_json::from_str(stdout.lines().last().unwrap_or("null")).unwrap_or_else(|e| {
        panic!(
            "{args:?}: not JSON ({e}): {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), json)
}

fn message(head: &str, body: &[u8]) -> CapturedMessage {
    CapturedMessage {
        head: head.as_bytes().to_vec(),
        body: body.to_vec(),
        body_truncated: false,
        trailers: Vec::new(),
    }
}

fn flow(host: &str, target: &str, req_body: &[u8], resp: Option<(u16, &str, &[u8])>) -> NewFlow {
    NewFlow {
        origin: Origin::User("tester".into()),
        scheme: Scheme::Https,
        host: host.into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "POST".into(),
        target: target.into(),
        request: message(
            &format!(
                "POST {target} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n",
                req_body.len()
            ),
            req_body,
        ),
        status: resp.map(|r| r.0),
        response: resp.map(|(status, ct, body)| {
            message(
                &format!("HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\n\r\n"),
                body,
            )
        }),
        started_ms: 1_700_000_000_000,
        ttfb_ms: Some(1),
        duration_ms: Some(2),
        tls: None,
        error: resp.is_none().then(|| "connection reset".into()),
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn flows_end_to_end() {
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

    // Every byte value, and a body bigger than one 512 KiB reply.
    let binary: Vec<u8> = (0..1_300_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe";
    let f1 = flow(
        "api.acme.test",
        "/login",
        b"user=a&pass=b",
        Some((200, "text/html", b"<h1>hi</h1>")),
    );
    let f2 = flow(
        "cdn.acme.test",
        "/upload?x=1",
        &binary,
        Some((201, "image/png", png)),
    );
    let f3 = flow(
        "api.acme.test",
        "/v1/err",
        b"",
        Some((500, "application/json", b"{\"e\":\"Stack trace: at Foo\"}")),
    );
    let f4 = flow("db.acme.test", "/", b"", None);
    for f in [&f1, &f2, &f3, &f4] {
        engine.record_flow(f.clone()).unwrap();
    }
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
        // Query: JSON envelope off a terminal, exact body matches, paging.
        let (code, v) = oxy(
            p,
            &[
                "flows",
                "query",
                "host:api.acme.test AND status>=500 AND resp.body~\"stack trace\"",
            ],
        );
        assert_eq!(code, 0, "{v}");
        let ids: Vec<i64> = v["data"]["flows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["id"].as_i64().unwrap())
            .collect();
        assert_eq!(ids, [3]);
        assert_eq!(v["data"]["flows"][0]["path"], "/v1/err");

        let (code, v) = oxy(p, &["flows", "query", "--limit", "2"]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["flows"][0]["id"], 4);
        assert_eq!(v["data"]["next_after_id"], 3);
        let (_, v) = oxy(p, &["flows", "query", "--limit", "2", "--after", "3"]);
        assert_eq!(v["data"]["flows"][0]["id"], 2);
        // In the order of a column: largest first, reversed, page by page.
        let order = |args: &[&str]| -> Vec<(i64, i64)> {
            let mut all = vec!["flows", "query", "--sort", "status"];
            all.extend(args);
            let (code, v) = oxy(p, &all);
            assert_eq!(code, 0, "{v}");
            let flows = v["data"]["flows"].as_array().unwrap();
            flows
                .iter()
                .map(|f| {
                    (
                        f["status"].as_i64().unwrap_or(-1),
                        f["id"].as_i64().unwrap(),
                    )
                })
                .collect()
        };
        let down = order(&[]);
        let mut want = down.clone();
        want.sort_by_key(|x| std::cmp::Reverse(*x));
        assert_eq!((down.len(), &down), (4, &want));
        let mut up = order(&["--ascending"]);
        assert_ne!(up, down);
        up.reverse();
        assert_eq!(up, down);
        let first = order(&["--limit", "3"]);
        let after = first[2].1.to_string();
        let rest = order(&["--limit", "3", "--after", &after]);
        assert_eq!([first, rest].concat(), down);
        let (code, v) = oxy(p, &["flows", "query", "--sort", "colour"]);
        assert_eq!(code, 2, "{v}");
        assert_eq!(v["error"]["code"], "invalid_argument");
        // Several arguments are ANDed.
        let (_, v) = oxy(p, &["flows", "query", "host:*.acme.test", "status=201"]);
        assert_eq!(v["data"]["flows"][0]["id"], 2);
        assert_eq!(v["data"]["flows"].as_array().unwrap().len(), 1);

        // Highlights and comments: set, found by the query language, cleared.
        let (code, v) = oxy(
            p,
            &[
                "flows",
                "mark",
                "2",
                "3",
                "99",
                "--highlight",
                "Orange",
                "--comment",
                "look at this",
            ],
        );
        assert_eq!((code, v["data"]["marked"].as_u64()), (0, Some(2)), "{v}");
        let (_, v) = oxy(p, &["flows", "query", "highlight:orange", "--oldest-first"]);
        assert_eq!(v["data"]["flows"][0]["highlight"], "orange");
        assert_eq!(v["data"]["flows"][1]["comment"], "look at this");
        let (_, v) = oxy(p, &["flows", "mark", "3", "--comment", ""]);
        assert_eq!(v["data"]["marked"], 1, "{v}");
        let (_, v) = oxy(p, &["flows", "query", "comment~look"]);
        assert_eq!(v["data"]["flows"].as_array().unwrap().len(), 1, "{v}");
        let (code, v) = oxy(p, &["flows", "mark", "2", "--highlight", "mauve"]);
        assert_eq!(
            (code, v["error"]["code"].as_str()),
            (2, Some("invalid_argument"))
        );
        let out = oxy_raw(p, &["flows", "mark", "2"]);
        assert!(
            !out.status.success(),
            "a mark needs --highlight or --comment"
        );
        // Header columns: request and response header values per row.
        let (code, v) = oxy(
            p,
            &[
                "flows",
                "query",
                "id=2",
                "--header",
                "req:host",
                "--header",
                "X-Missing",
            ],
        );
        assert_eq!(code, 0, "{v}");
        let h = &v["data"]["flows"][0]["headers"];
        assert!(h["req:host"].as_str().is_some_and(|s| !s.is_empty()), "{v}");
        assert!(h.get("X-Missing").is_none(), "{v}");
        let (code, v) = oxy(p, &["flows", "query", "--header", "bad name"]);
        assert_eq!(
            (code, v["error"]["code"].as_str()),
            (2, Some("invalid_argument"))
        );

        // The site map: hosts, then paths, parents before children.
        let (code, v) = oxy(p, &["sitemap"]);
        assert_eq!(code, 0, "{v}");
        let nodes = v["data"]["nodes"].as_array().unwrap();
        let tree: Vec<(u64, &str)> = nodes
            .iter()
            .map(|n| {
                (
                    n["level"].as_u64().unwrap_or(0),
                    n["name"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            tree,
            [
                (0, "api.acme.test"),
                (1, "login"),
                (1, "v1"),
                (0, "cdn.acme.test"),
                (1, "upload"),
                (0, "db.acme.test"),
                (1, "/"),
            ],
            "{v}"
        );
        assert_eq!(nodes[0]["flows"], 2);
        assert_eq!(nodes[0]["status_5xx"], 1);
        let (_, v) = oxy(
            p,
            &[
                "sitemap",
                "--host",
                "api.acme.test",
                "--under",
                "/v1",
                "--depth",
                "1",
            ],
        );
        assert_eq!(v["data"]["nodes"][0]["name"], "err");
        assert_eq!(
            v["data"]["nodes"][0]["query"],
            "host:\"api.acme.test\" AND (path=\"/v1/err\" OR path:\"/v1/err/*\")"
        );
        let (code, v) = oxy(p, &["sitemap", "--filter", "resp.body~x"]);
        assert_eq!(
            (code, v["error"]["code"].as_str()),
            (2, Some("invalid_argument"))
        );

        let (code, v) = oxy(p, &["flows", "query", "hots:x"]);
        assert_eq!(
            (code, v["error"]["code"].as_str()),
            (2, Some("invalid_argument")),
            "{v}"
        );
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("position 0")
        );

        // Show: capped JSON view with readable text and base64 for binary.
        // The password only when it is asked for, or in the exact bytes.
        let (code, v) = oxy(p, &["flows", "show", "1"]);
        assert_eq!(code, 0, "{v}");
        let body = &v["data"]["request"]["body"]["data"];
        assert_eq!(body, "user=a&pass=[redacted, 1 chars]");
        let (_, v) = oxy(p, &["flows", "grep", "user=a&pass=b", "--id", "1"]);
        let found = &v["data"]["matches"][0]["matched"];
        assert_eq!(found, "user=a&pass=[redacted, 1 chars]", "{v}");
        let (_, v) = oxy(p, &["flows", "show", "1", "--include-credentials"]);
        assert_eq!(v["data"]["request"]["body"]["data"], "user=a&pass=b");
        assert_eq!(v["data"]["response"]["body"]["data"], "<h1>hi</h1>");
        let (_, v) = oxy(p, &["flows", "show", "2", "--max-bytes", "16"]);
        let body = &v["data"]["request"]["body"];
        assert!(body["data"]["base64"].is_string(), "{body}");
        assert_eq!(body["truncated"], true);
        assert_eq!(body["total_len"], binary.len());

        // --raw writes exactly the captured bytes.
        let out = oxy_raw(p, &["flows", "show", "2", "--raw", "request"]);
        assert!(out.status.success());
        assert_eq!(out.stdout, [&f2.request.head[..], &binary].concat());
        let out = oxy_raw(p, &["flows", "show", "2", "--raw", "response"]);
        let resp = f2.response.as_ref().unwrap();
        assert_eq!(out.stdout, [&resp.head[..], &png[..]].concat());
        let out = oxy_raw(p, &["flows", "show", "3", "--raw", "request"]);
        assert_eq!(out.stdout, f3.request.head);

        // Errors in raw mode never land in the byte stream.
        let out = oxy_raw(p, &["flows", "show", "4", "--raw", "response"]);
        assert_eq!(out.status.code(), Some(3));
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("no response"));
        let (code, v) = oxy(p, &["flows", "show", "99"]);
        assert_eq!((code, v["error"]["code"].as_str()), (3, Some("not_found")));
    })
    .await;

    // Tail: only matching flows, as JSON lines.
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(&p)
        .args(["--no-start", "flows", "tail", "host:b.test status>=500"])
        .env("OXYTALON_LOG", "warn")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            if tx.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    // The tail subscribes asynchronously; keep recording until it reports.
    let mut lines = Vec::new();
    for _ in 0..100 {
        engine
            .record_flow(flow("a.test", "/", b"", Some((500, "text/plain", b""))))
            .unwrap();
        engine
            .record_flow(flow("b.test", "/ok", b"", Some((200, "text/plain", b""))))
            .unwrap();
        engine
            .record_flow(flow("b.test", "/boom", b"", Some((502, "text/plain", b""))))
            .unwrap();
        if let Ok(Some(line)) = tokio::time::timeout(Duration::from_millis(100), rx.recv()).await {
            lines.push(line);
            if lines.len() == 2 {
                break;
            }
        }
    }
    assert_eq!(lines.len(), 2, "tail printed {lines:?}");
    for line in &lines {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let f = &v["kind"]["flow_recorded"];
        assert_eq!(f["host"], "b.test", "{v}");
        assert_eq!(f["path"], "/boom", "{v}");
        assert_eq!(f["status"], 502, "{v}");
        assert_eq!(f["origin"], "user:tester", "{v}");
        assert_eq!(f["method"], "POST", "{v}");
    }

    // Stopping the daemon ends the tail.
    let pp = p.clone();
    let (code, v) = blocking(move || oxy(&pp, &["stop"])).await;
    assert_eq!(
        (code, v["data"]["stopped"].as_bool()),
        (0, Some(true)),
        "{v}"
    );
    let status = blocking(move || child.wait().unwrap()).await;
    assert!(status.success());
    server.await.unwrap().unwrap();
    crate::closed(engine).await;

    // One-shot: queries work, tail is refused.
    let pp = p.clone();
    blocking(move || {
        let (code, v) = oxy(&pp, &["--oneshot", "flows", "query", "status=201"]);
        assert_eq!(
            (code, v["data"]["flows"][0]["id"].as_i64()),
            (0, Some(2)),
            "{v}"
        );
        let (code, v) = oxy(&pp, &["--oneshot", "sitemap", "--depth", "1"]);
        assert_eq!(
            (code, v["data"]["nodes"].as_array().map(Vec::len)),
            (0, Some(5)),
            "{v}"
        );
        let (code, _) = oxy(&pp, &["--oneshot", "flows", "tail"]);
        assert_eq!(code, 2);
    })
    .await;
}

/// Decoded views from the CLI: `flows show --decoded`, `--raw ... --decoded`,
/// body search, `diff` (decoded by default, `--raw` for bytes) and
/// `flows reindex`, against flows with gzip and chunked br responses.
#[test]
fn decoded_views_end_to_end() {
    use oxytalon_http::stored;
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let text = |w: &str| format!("<p>\nhello {w}\nthe password is here\n</p>\n");
    let gz_head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\n\r\n";
    let mut flows = Vec::new();
    for w in ["alpha", "beta"] {
        let mut f = flow(
            "enc.test",
            &format!("/{w}"),
            b"",
            Some((200, "text/html", b"")),
        );
        f.response = Some(message(gz_head, &stored::gzip(text(w).as_bytes())));
        flows.push(f);
    }
    let br = stored::brotli(text("gamma").as_bytes());
    let mut chunked = format!("{:x}\r\n", br.len()).into_bytes();
    chunked.extend_from_slice(&br);
    chunked.extend_from_slice(b"\r\n0\r\n\r\n");
    let mut f = flow("enc.test", "/gamma", b"", Some((200, "text/html", b"")));
    f.response = Some(message(
        "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nTransfer-Encoding: chunked\r\n\r\n",
        &chunked,
    ));
    flows.push(f);
    {
        let engine = Engine::open(
            &p,
            SystemScopeSource::Fixed(SystemScope::Absent),
            oxytalon_net::Resolver::System,
            "test",
        )
        .unwrap();
        for f in &flows {
            engine.record_flow(f.clone()).unwrap();
        }
    }
    let p = p.as_path();
    let one = |args: &[&str]| oxy(p, &[&["--oneshot"], args].concat());

    let (code, v) = one(&["flows", "query", "resp.body~\"password is\""]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["flows"].as_array().unwrap().len(), 3, "{v}");

    // grep: matches in the decoded bodies (gzip, and br inside chunked),
    // with their line and context.
    let (code, v) = one(&[
        "flows",
        "grep",
        "PASSWORD",
        "--filter",
        "host:enc.test",
        "--part",
        "response.body",
        "-b",
        "4",
    ]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["total_hits"], 3, "{v}");
    let m = &v["data"]["matches"][0];
    assert_eq!(m["matched"], "password", "{v}");
    assert_eq!(m["before"], "the ", "{v}");
    assert_eq!(m["line"], 3, "{v}");
    let (code, v) = one(&[
        "flows",
        "grep",
        "-E",
        "hello (\\w+)",
        "-g",
        "1",
        "--id",
        "3",
    ]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["matches"][0]["group"], "gamma", "{v}");
    let (code, _) = one(&["flows", "grep", "x"]);
    assert_eq!(code, 2);
    let (code, v) = one(&["flows", "reflections", "3"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["flow"], 3, "{v}");

    // show: raw by default, decoded on request with what was undone.
    let (_, v) = one(&["flows", "show", "3"]);
    assert!(v["data"]["response"]["decoded_body"].is_null(), "{v}");
    let (_, v) = one(&["flows", "show", "3", "--decoded"]);
    let resp = &v["data"]["response"];
    assert_eq!(resp["decoded_body"]["data"], text("gamma"), "{v}");
    assert_eq!(
        resp["decoding"]["undone"],
        serde_json::json!(["chunked", "br"])
    );
    assert_eq!(resp["decoding"]["complete"], true);
    // The raw body is still there.
    assert_eq!(resp["body"]["total_len"], chunked.len());

    // --raw --decoded: the original head, then the decoded body.
    let out = oxy_raw(
        p,
        &[
            "--oneshot",
            "flows",
            "show",
            "1",
            "--raw",
            "response",
            "--decoded",
        ],
    );
    assert!(out.status.success());
    assert_eq!(
        out.stdout,
        [gz_head.as_bytes(), text("alpha").as_bytes()].concat()
    );
    let out = oxy_raw(p, &["--oneshot", "flows", "show", "1", "--raw", "response"]);
    assert_eq!(
        out.stdout,
        [gz_head.as_bytes(), &stored::gzip(text("alpha").as_bytes())].concat()
    );

    // diff: decoded text by default, bytes with --raw.
    let (code, v) = one(&["diff", "1", "2"]);
    assert_eq!(code, 0, "{v}");
    let body = &v["data"]["body"];
    assert_eq!(body["undone"], serde_json::json!(["gzip"]), "{v}");
    let lines = &body["kind"]["text"]["hunks"][0]["lines"];
    assert!(
        lines
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["op"] == "add" && l["text"] == "hello beta"),
        "{v}"
    );
    let (_, v) = one(&["diff", "1", "2", "--raw"]);
    assert_eq!(v["data"]["body"]["raw"], true, "{v}");
    assert!(v["data"]["body"]["kind"]["binary"].is_object(), "{v}");

    // Nothing recorded before decoded search: reindex has nothing to do.
    let (code, v) = one(&["flows", "reindex"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["remaining"], 0, "{v}");
}

/// HTTP/2 trailers (gRPC's status lives there) are shown and queryable.
#[tokio::test]
async fn http2_trailers_end_to_end() {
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
    let mut f = flow(
        "grpc.acme.test",
        "/pkg.Svc/Call",
        b"",
        Some((200, "application/grpc", b"\0")),
    );
    f.http_version = HttpVersion::Http2;
    f.response.as_mut().unwrap().trailers =
        b"grpc-status: 16\r\ngrpc-message: unauthenticated\r\n\r\n".to_vec();
    engine.record_flow(f).unwrap();
    engine
        .record_flow(flow(
            "grpc.acme.test",
            "/other",
            b"",
            Some((200, "text/plain", b"x")),
        ))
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
        let (code, v) = oxy(p, &["flows", "show", "1"]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(
            v["data"]["response"]["trailers"],
            "grpc-status: 16\r\ngrpc-message: unauthenticated\r\n\r\n"
        );
        let (_, v) = oxy(p, &["flows", "show", "2"]);
        assert_eq!(v["data"]["response"]["trailers"], "", "{v}");
        let (code, v) = oxy(p, &["flows", "query", "resp.trailers~\"grpc-status: 16\""]);
        assert_eq!(code, 0, "{v}");
        let ids: Vec<i64> = v["data"]["flows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["id"].as_i64().unwrap())
            .collect();
        assert_eq!(ids, [1]);
        let (code, _) = oxy(p, &["stop"]);
        assert_eq!(code, 0);
    })
    .await;
    server.await.unwrap().unwrap();
}
