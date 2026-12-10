//! `oxytalon mine ...` end to end: the test serves an engine on the project
//! socket and drives the real binary against a local origin whose
//! `/items` switches on a debug listing for a hidden `debug` parameter.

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
                let mut buf = [0u8; 8192];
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
                let (path, query) = target.split_once('?').unwrap_or((&target, ""));
                let body = if path == "/items" {
                    let debug = query.split('&').any(|p| p.starts_with("debug="));
                    if debug {
                        "apple pear plum DEBUG: query took 3ms"
                    } else {
                        "apple pear plum"
                    }
                } else {
                    "not found"
                };
                let resp = format!(
                    "HTTP/1.1 200 X\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
async fn mine_from_the_cli() {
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

    let raw = dir.path().join("req.txt");
    std::fs::write(
        &raw,
        format!("GET /items?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    )
    .unwrap();
    let names = dir.path().join("names.txt");
    std::fs::write(&names, "# mine\npage\ndebug\nsort\n").unwrap();
    let url = format!("http://127.0.0.1:{port}");
    let base: Vec<String> = [
        "mine",
        "start",
        "--target",
        &url,
        "--raw",
        raw.to_str().unwrap(),
        "--locations",
        "query",
        "--params-file",
        names.to_str().unwrap(),
        "--no-builtin",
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
            .contains("3 given names"),
        "{v}"
    );

    let (code, _) = run(&["--locations", "nowhere"]).await;
    assert_ne!(code, 0, "an unknown place is refused");

    let (code, v) = run(&[]).await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["state"], "done", "{v}");
    assert_eq!(v["data"]["kind"], "param_mine", "{v}");
    let id = v["data"]["id"].as_i64().unwrap().to_string();

    let pp = p.clone();
    let i = id.clone();
    let (code, v) = blocking(move || oxy(&pp, &["mine", "results", &i])).await;
    assert_eq!(code, 0, "{v}");
    let names: Vec<String> = v["data"]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let e: serde_json::Value =
                serde_json::from_str(r["extra_json"].as_str().unwrap()).unwrap();
            format!(
                "{}:{}",
                e["location"].as_str().unwrap(),
                e["name"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(names, ["query:debug"], "{v}");

    let pp = p.clone();
    let (code, v) = blocking(move || oxy(&pp, &["mine", "inputs", "--path", "/items"])).await;
    assert_eq!(code, 0, "{v}");
    let inputs = v["data"]["inputs"].as_array().unwrap();
    assert_eq!(inputs.len(), 1, "{v}");
    assert_eq!(inputs[0]["name"], "debug");
    assert_eq!(inputs[0]["signal"], "body");

    let pp = p.clone();
    let (code, v) = blocking(move || oxy(&pp, &["mine", "words", "--kind", "param"])).await;
    assert_eq!(code, 0, "{v}");
    let pp = p.clone();
    let (code, _) = blocking(move || oxy(&pp, &["mine", "words", "--kind", "nope"])).await;
    assert_ne!(code, 0, "an unknown kind is refused");

    // Export the learned names as a wordlist: one per line, and the reported
    // count matches the file's non-empty lines.
    let export = p.join("words.txt");
    let pp = p.clone();
    let ep = export.to_str().unwrap().to_string();
    let (code, v) = blocking(move || oxy(&pp, &["mine", "words", "--out", ep.as_str()])).await;
    assert_eq!(code, 0, "{v}");
    let n = v["data"]["names"].as_u64().unwrap();
    let contents = std::fs::read_to_string(&export).unwrap();
    let lines = contents.lines().filter(|l| !l.is_empty()).count();
    assert_eq!(
        lines as u64, n,
        "the wordlist has one line per reported name: {v}"
    );

    let pp = p.clone();
    let (code, v) = blocking(move || oxy(&pp, &["findings", "list", "--source", "miner"])).await;
    assert_eq!(code, 0, "{v}");
    assert!(v.to_string().contains("Hidden parameter"), "{v}");

    // The automatic miner: off by default, switched on with settings.
    let cli = |args: &'static [&'static str]| {
        let pp = p.clone();
        blocking(move || oxy(&pp, args))
    };
    let (code, v) = cli(&["mine", "auto", "show"]).await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["settings"]["enabled"], false, "{v}");
    assert_eq!(v["data"]["settings"]["methods"][0], "GET", "{v}");
    let (code, v) = cli(&[
        "mine",
        "auto",
        "on",
        "--rate",
        "20",
        "--daily-cap",
        "900",
        "--methods",
        "get,head",
        "--locations",
        "query,header",
    ])
    .await;
    assert_eq!(code, 0, "{v}");
    let s = &v["data"]["settings"];
    assert_eq!(s["enabled"], true, "{v}");
    assert_eq!(s["rate_per_s"], 20.0, "{v}");
    assert_eq!(s["daily_cap"], 900, "{v}");
    assert_eq!(s["methods"], serde_json::json!(["GET", "HEAD"]), "{v}");
    assert_eq!(
        s["locations"],
        serde_json::json!(["query", "header"]),
        "{v}"
    );
    let (code, _) = cli(&["mine", "auto", "set", "--methods", "connect"]).await;
    assert_ne!(code, 0, "CONNECT is refused");
    let (code, v) = cli(&["mine", "auto", "set", "--locations", "all"]).await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(
        v["data"]["settings"]["enabled"], true,
        "set keeps it on: {v}"
    );
    assert_eq!(
        v["data"]["settings"]["locations"],
        serde_json::json!([]),
        "{v}"
    );
    let (code, v) = cli(&["mine", "queue"]).await;
    assert_eq!(code, 0, "{v}");
    let (code, v) = cli(&["mine", "queue", "--clear"]).await;
    assert_eq!(code, 0, "{v}");
    let (code, v) = cli(&["mine", "auto", "off"]).await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["settings"]["enabled"], false, "{v}");
    assert_eq!(
        v["data"]["settings"]["daily_cap"], 900,
        "off keeps the settings: {v}"
    );

    server.abort();
}
