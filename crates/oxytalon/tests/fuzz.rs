//! `oxytalon fuzz ...` and `oxytalon race` end to end: the test serves an
//! engine on the project socket and drives the real binary against a local
//! origin that records what it received.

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

/// Answers each request with its request line and keeps what arrived.
async fn origin(received: Arc<Mutex<Vec<Vec<u8>>>>) -> u16 {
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
                let line = got.split(|b| *b == b'\r').next().unwrap_or_default();
                let status = if line.windows(3).any(|w| w == b"404") {
                    404
                } else {
                    200
                };
                let body = [b"you sent ".as_slice(), line].concat();
                let head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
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
async fn fuzz_and_race_from_the_cli() {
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
        b"GET /item/\xc2\xa71\xc2\xa7 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )
    .unwrap();
    let words = dir.path().join("words.txt");
    std::fs::write(&words, b"a b\r\n404\n").unwrap();
    let url = format!("http://127.0.0.1:{port}");
    let pp = p.clone();
    let (req, w, u) = (
        request.to_str().unwrap().to_string(),
        format!("file:{}", words.display()),
        url.clone(),
    );

    // Dry run: what would be sent, nothing sent.
    let (code, v) = blocking({
        let (pp, req, w, u) = (pp.clone(), req.clone(), w.clone(), u.clone());
        move || {
            oxy(
                &pp,
                &[
                    "fuzz",
                    "start",
                    "--target",
                    &u,
                    "--raw",
                    &req,
                    "--payloads",
                    &w,
                    "--process",
                    "url",
                    "--dry-run",
                ],
            )
        }
    })
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["state"], "preview");
    assert_eq!(v["data"]["total"], 2);
    assert!(received.lock().unwrap().is_empty());

    // One pool at most is what every job uses that names none.
    for (args, default) in [
        (&["add", "team", "--default"][..], Some("team")),
        (&["add", "slow", "--default"], Some("slow")),
        (&["edit", "slow", "--default", "off"], None),
        (&["edit", "team", "--default", "on"], Some("team")),
        (&["rm", "team"], None),
    ] {
        let (code, v) = blocking({
            let pp = pp.clone();
            let args: Vec<_> = ["pools"].iter().chain(args).copied().collect();
            move || oxy(&pp, &args)
        })
        .await;
        assert_eq!(code, 0, "{args:?}: {v}");
        let pools = v["data"]["pools"].as_array().unwrap();
        let defaults: Vec<_> = pools
            .iter()
            .map(|p| &p["pool"])
            .filter(|p| p["default_pool"] == true)
            .filter_map(|p| p["name"].as_str())
            .collect();
        assert_eq!(defaults, Vec::from_iter(default), "{args:?}: {v}");
    }

    // A real run, waited for: file payloads, URL-encoded, a baseline.
    let (code, v) = blocking({
        let (pp, req, w, u) = (pp.clone(), req.clone(), w.clone(), u.clone());
        move || {
            oxy(
                &pp,
                &[
                    "fuzz",
                    "start",
                    "--target",
                    &u,
                    "--raw",
                    &req,
                    "--payloads",
                    &w,
                    "--process",
                    "url",
                    "--baseline",
                    "--rate",
                    "100",
                    "--wait",
                    "--grep",
                    "sent",
                ],
            )
        }
    })
    .await;
    assert_eq!(code, 0, "{v}");
    let job = v["data"]["id"].as_i64().unwrap();
    assert_eq!(v["data"]["state"], "done", "{v}");
    assert_eq!(v["data"]["sent"], 3);
    let mut got: Vec<String> = received
        .lock()
        .unwrap()
        .iter()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            "GET /item/1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            "GET /item/404 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            "GET /item/a%20b HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        ]
    );

    // Results: sorted, filtered with the flow query language, hints.
    let job_s = job.to_string();
    let (code, v) = blocking({
        let (pp, j) = (pp.clone(), job_s.clone());
        move || oxy(&pp, &["fuzz", "results", &j, "--sort", "status", "--desc"])
    })
    .await;
    assert_eq!(code, 0, "{v}");
    let results = v["data"]["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(results[0]["status"], 404);
    assert_eq!(
        results[0]["anomalies"],
        serde_json::json!(["status", "length"])
    );
    assert_eq!(results[0]["matches"][0]["value"], "sent");
    let (_, v) = blocking({
        let (pp, j) = (pp.clone(), job_s.clone());
        move || {
            oxy(
                &pp,
                &[
                    "fuzz",
                    "results",
                    &j,
                    "--filter",
                    "status:200 AND resp.body~a%20b",
                ],
            )
        }
    })
    .await;
    assert_eq!(v["data"]["results"].as_array().unwrap().len(), 1, "{v}");
    let (_, v) = blocking({
        let (pp, j) = (pp.clone(), job_s.clone());
        move || oxy(&pp, &["fuzz", "results", &j, "--anomalies"])
    })
    .await;
    // Both payloads change the echoed length; only 404 changes the status.
    assert_eq!(v["data"]["results"].as_array().unwrap().len(), 2, "{v}");

    // Every request was answered: all tested, none left to continue.
    let (_, v) = blocking({
        let (pp, j) = (pp.clone(), job_s.clone());
        move || oxy(&pp, &["fuzz", "results", &j, "--outcome", "tested"])
    })
    .await;
    let rows = v["data"]["results"].as_array().unwrap();
    assert!(rows.len() >= 2, "{v}");
    assert!(rows.iter().all(|r| r["outcome"] == "tested"), "{v}");
    let (_, v) = blocking({
        let (pp, j) = (pp.clone(), job_s.clone());
        move || oxy(&pp, &["fuzz", "results", &j, "--untested"])
    })
    .await;
    assert_eq!(v["data"]["results"].as_array().unwrap().len(), 0, "{v}");
    let (code, v) = blocking({
        let (pp, j) = (pp.clone(), job_s.clone());
        move || oxy(&pp, &["fuzz", "continue", &j])
    })
    .await;
    assert_ne!(code, 0, "{v}");
    assert!(v.to_string().contains("nothing to continue"), "{v}");

    // Clusters: the 404 is a kind of its own, compared with the baseline.
    let (code, v) = blocking({
        let (pp, j) = (pp.clone(), job_s.clone());
        move || oxy(&pp, &["fuzz", "clusters", &j, "--similarity", "0.5"])
    })
    .await;
    assert_eq!(code, 0, "{v}");
    let kinds = v["data"]["clusters"].as_array().unwrap();
    assert_eq!(kinds.len(), 2, "{v}");
    assert_eq!(kinds[0]["members"], serde_json::json!([0, 1]), "{v}");
    assert_eq!(kinds[1]["status"], 404);
    assert_eq!(kinds[1]["examples"][0]["payloads"][0], "404");
    assert!(
        kinds[1]["vs_reference"]["summary"]
            .as_str()
            .unwrap()
            .contains("200 → 404"),
        "{v}"
    );

    // Status, list, and control of a finished job.
    let (code, v) = blocking({
        let (pp, j) = (pp.clone(), job_s.clone());
        move || oxy(&pp, &["fuzz", "status", &j])
    })
    .await;
    assert_eq!((code, v["data"]["kind"].as_str()), (0, Some("fuzz")));
    let (code, v) = blocking({
        let (pp, j) = (pp.clone(), job_s.clone());
        move || oxy(&pp, &["fuzz", "cancel", &j])
    })
    .await;
    assert_eq!(code, 1, "{v}");
    assert_eq!(v["error"]["code"], "conflict");

    // Race: five copies, timing per request.
    received.lock().unwrap().clear();
    let (code, v) = blocking({
        let (pp, req, u) = (pp.clone(), req.clone(), u.clone());
        move || oxy(&pp, &["race", "--target", &u, "--raw", &req, "-n", "5"])
    })
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["job"]["state"], "done", "{v}");
    assert_eq!(v["data"]["job"]["sent"], 5);
    let summary: serde_json::Value =
        serde_json::from_str(v["data"]["job"]["summary_json"].as_str().unwrap()).unwrap();
    assert_eq!(summary["mode"], "last_byte");
    assert_eq!(v["data"]["results"]["results"].as_array().unwrap().len(), 5);
    assert_eq!(received.lock().unwrap().len(), 5);
    assert!(
        received
            .lock()
            .unwrap()
            .iter()
            .all(|r| r == b"GET /item/1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    );

    let (code, v) = blocking({
        let pp = pp.clone();
        move || oxy(&pp, &["fuzz", "list"])
    })
    .await;
    assert_eq!(code, 0);
    let kinds: Vec<&str> = v["data"]["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|j| j["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["race", "fuzz"]);

    // Remove the fuzz job by id, then everything finished.
    let (code, v) = blocking({
        let (pp, j) = (pp.clone(), job_s.clone());
        move || oxy(&pp, &["fuzz", "rm", &j])
    })
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["deleted"].as_array().unwrap().len(), 1, "{v}");
    let (code, v) = blocking({
        let pp = pp.clone();
        move || oxy(&pp, &["fuzz", "rm", "--all"])
    })
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["deleted"].as_array().unwrap().len(), 1, "{v}");
    let (_, v) = blocking({
        let pp = pp.clone();
        move || oxy(&pp, &["fuzz", "list"])
    })
    .await;
    assert!(
        v["data"]["jobs"].as_array().is_none_or(|j| j.is_empty()),
        "{v}"
    );

    // Bad input is an invalid-argument error, before anything is sent.
    let (code, v) = blocking({
        let (pp, req, u) = (pp.clone(), req.clone(), u.clone());
        move || {
            oxy(
                &pp,
                &[
                    "fuzz",
                    "start",
                    "--target",
                    &u,
                    "--raw",
                    &req,
                    "--payloads",
                    "list:a",
                    "--attack",
                    "zigzag",
                ],
            )
        }
    })
    .await;
    assert_eq!(
        (code, v["error"]["code"].as_str()),
        (2, Some("invalid_argument")),
        "{v}"
    );

    // Recursive grep: a preview, nothing sent; its cap is the request budget.
    received.lock().unwrap().clear();
    let (code, v) = blocking({
        let (pp, req, u) = (pp.clone(), req.clone(), u.clone());
        move || {
            oxy(
                &pp,
                &[
                    "fuzz",
                    "start",
                    "--target",
                    &u,
                    "--raw",
                    &req,
                    "--recursive-grep",
                    "next=([0-9]+)",
                    "--recursive-seed",
                    "0",
                    "--max-requests",
                    "5",
                    "--dry-run",
                ],
            )
        }
    })
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["state"], "preview", "{v}");
    assert_eq!(v["data"]["total"], 5, "{v}");
    assert!(received.lock().unwrap().is_empty(), "{v}");

    // The payload library: list the groups, show one, and fuzz from it.
    let (code, v) = blocking({
        let pp = pp.clone();
        move || oxy(&pp, &["payloads", "list"])
    })
    .await;
    assert_eq!(code, 0, "{v}");
    let groups = v["data"]["groups"].as_array().unwrap();
    let xss = groups
        .iter()
        .find(|g| g["id"] == "xss")
        .expect("built-in xss group is listed");
    assert_eq!(xss["source"], "builtin");

    let (code, v) = blocking({
        let pp = pp.clone();
        move || oxy(&pp, &["payloads", "show", "xss"])
    })
    .await;
    assert_eq!(code, 0, "{v}");
    let count = v["data"]["payloads"].as_array().unwrap().len();
    assert!(count >= 4, "the xss group should hold several payloads");

    // A fuzz drawing from lib:xss previews exactly that many requests.
    let (code, v) = blocking({
        let (pp, req, u) = (pp.clone(), req.clone(), url.clone());
        move || {
            oxy(
                &pp,
                &[
                    "fuzz",
                    "start",
                    "--target",
                    &u,
                    "--raw",
                    &req,
                    "--payloads",
                    "lib:xss",
                    "--dry-run",
                ],
            )
        }
    })
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["state"], "preview", "{v}");
    assert_eq!(v["data"]["total"], count as u64, "{v}");
    assert!(received.lock().unwrap().is_empty());

    // Scripted attack: a script queues two requests off the §-marked base and
    // judges each answer. A dry run previews; a real run sends both.
    let script = dir.path().join("script.js");
    std::fs::write(
        &script,
        b"engine({ concurrency: 1, maxRequests: 10 });\n\
          function handleResponse(req, resp) { log(\"status \" + resp.status); return true; }\n\
          queue('a');\n\
          queue('b');\n",
    )
    .unwrap();
    let sc = script.to_str().unwrap().to_string();

    received.lock().unwrap().clear();
    let (code, v) = blocking({
        let (pp, req, u, sc) = (pp.clone(), req.clone(), url.clone(), sc.clone());
        move || {
            oxy(
                &pp,
                &[
                    "script",
                    "--target",
                    &u,
                    "--raw",
                    &req,
                    "--script",
                    &sc,
                    "--dry-run",
                ],
            )
        }
    })
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["state"], "preview", "{v}");
    assert_eq!(v["data"]["kind"], "script_attack", "{v}");
    let cfg: serde_json::Value =
        serde_json::from_str(v["data"]["config_json"].as_str().unwrap()).unwrap();
    assert_eq!(cfg["queued_total"], 2, "{v}");
    assert_eq!(cfg["has_handler"], true, "{v}");
    assert!(received.lock().unwrap().is_empty(), "{v}");

    let (code, v) = blocking({
        let (pp, req, u, sc) = (pp.clone(), req.clone(), url.clone(), sc.clone());
        move || {
            oxy(
                &pp,
                &["script", "--target", &u, "--raw", &req, "--script", &sc],
            )
        }
    })
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["job"]["state"], "done", "{v}");
    assert_eq!(v["data"]["job"]["sent"], 2, "{v}");
    assert_eq!(v["data"]["results"]["results"].as_array().unwrap().len(), 2);
    let mut lines: Vec<Vec<u8>> = received.lock().unwrap().clone();
    lines.sort();
    assert_eq!(
        lines,
        vec![
            b"GET /item/a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            b"GET /item/b HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
        ]
    );

    engine.shutting_down(&Origin::System);
    server.abort();
    engine.verify_audit().unwrap();
}
