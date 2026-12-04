//! Passive checks end to end: traffic through the proxy to a local origin
//! with known problems produces the expected findings (and a refused request
//! none), and `oxytalon findings|checks|scan|report` work against them.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: &str = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";

/// Run the CLI with stdout in a file, not a pipe (see cli.rs).
fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let out_path = project.join(format!("out-{}.txt", std::process::id()));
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

/// An origin with known problems, by path.
async fn origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let end = loop {
                    if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break end;
                    }
                    match s.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                };
                let head = String::from_utf8_lossy(&buf[..end]).to_string();
                let path = head.split(' ').nth(1).unwrap_or("/").to_string();
                let origin = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Origin: "))
                    .unwrap_or("")
                    .to_string();
                let (extra, body) = if path.starts_with("/files/") {
                    (
                        String::new(),
                        "<html><head><title>Index of /files</title></head><body><h1>Index of /files</h1></body></html>".to_string(),
                    )
                } else {
                    (
                        format!(
                            "Server: nginx/1.18.0\r\nSet-Cookie: session=0123456789abcdef; Path=/\r\nAccess-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n"
                        ),
                        format!(
                            "<html><body><p>error</p><pre>Traceback (most recent call last):\n  File \"app.py\", line 3\n</pre><script>var k=\"{TOKEN}\";</script><img src=\"x\" onerror=\"alert(1)\"></body></html>"
                        ),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

async fn get(proxy: std::net::SocketAddr, url: &str) -> String {
    let mut c = TcpStream::connect(proxy).await.unwrap();
    let host = url.split('/').nth(2).unwrap();
    c.write_all(
        format!(
            "GET {url} HTTP/1.1\r\nHost: {host}\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

fn check_ids(v: &serde_json::Value) -> Vec<String> {
    let mut ids: Vec<String> = v["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["check_id"].as_str().unwrap().to_string())
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn findings_checks_rescan_and_reports_from_the_cli() {
    // Short: Unix socket paths are limited to about 100 bytes.
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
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
    engine.new_engagement(&me, "findings e2e", scope).unwrap();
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
    let port = origin().await;

    let page = get(
        proxy,
        &format!("http://localhost:{port}/app?token=s3cr3tvalue"),
    )
    .await;
    assert!(page.contains("Traceback"), "{page}");
    get(proxy, &format!("http://localhost:{port}/files/")).await;
    // Out of scope: refused by the proxy, recorded without a response.
    let refused = get(proxy, "http://192.0.2.1:9/app").await;
    assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");
    // The proxy records flows after answering: wait until all three are checked.
    for _ in 0..500 {
        let s = engine.passive_status().unwrap();
        if s.scanned + s.skipped >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(engine.passive_idle(Duration::from_secs(10)).await);

    let pp = p.clone();
    blocking(move || {
        let p = pp.as_path();
        let (code, v) = oxy(p, &["scan", "passive"]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["scanned"], 2, "{v}");
        assert_eq!(v["data"]["skipped"], 1, "the refused flow: {v}");
        assert_eq!(v["data"]["dropped"], 0);

        let (code, v) = oxy(p, &["findings", "list", "--limit", "500"]);
        assert_eq!(code, 0, "{v}");
        let ids = check_ids(&v);
        for want in [
            "cookie-httponly",
            "cookie-samesite",
            "cors",
            "csp",
            "directory-listing",
            "frame-protection",
            "referrer-policy",
            "secret-in-response",
            "sensitive-url",
            "server-banner",
            "stack-trace",
            "x-content-type-options",
        ] {
            assert!(ids.contains(&want.to_string()), "{want} missing: {ids:?}");
        }
        // HTTP only: no HSTS or Secure-cookie findings; the refused host never appears.
        assert!(!ids.contains(&"hsts".to_string()), "{ids:?}");
        assert!(!ids.contains(&"cookie-secure".to_string()), "{ids:?}");
        let text = v.to_string();
        assert!(!text.contains("192.0.2.1"), "{text}");
        assert!(
            !text.contains(TOKEN) && !text.contains("s3cr3tvalue"),
            "{text}"
        );
        let total = v["data"]["counts"]["total"].as_u64().unwrap();
        let open = v["data"]["counts"]["open"].as_u64().unwrap();
        assert_eq!(total, open);

        let (_, v) = oxy(p, &["findings", "list", "--severity", "high"]);
        assert_eq!(check_ids(&v), ["secret-in-response"]);
        let secret = v["data"]["findings"][0]["id"].as_i64().unwrap().to_string();

        let (code, v) = oxy(p, &["findings", "show", &secret]);
        assert_eq!(code, 0, "{v}");
        let f = &v["data"]["finding"];
        assert_eq!(f["host"], "localhost");
        assert_eq!(f["param"], "github-token");
        let excerpt = f["evidence"]["excerpt"].as_str().unwrap();
        assert!(excerpt.contains("ghp_...[redacted, 40 chars]"), "{excerpt}");
        assert_eq!(v["data"]["occurrences"].as_array().unwrap().len(), 1);

        let (code, v) = oxy(
            p,
            &[
                "findings",
                "set-status",
                &secret,
                "false-positive",
                "--note",
                "test key",
            ],
        );
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["status"], "false_positive");
        assert_eq!(v["data"]["status_by"], "user:".to_string() + &whoami());
        let (code, _) = oxy(p, &["findings", "set-status", &secret, "bogus"]);
        assert_ne!(code, 0);
        let (code, _) = oxy(p, &["findings", "show", "999999"]);
        assert_eq!(code, 3, "not found");
        let (_, v) = oxy(p, &["findings", "list", "--status", "open"]);
        assert_eq!(
            v["data"]["findings"].as_array().unwrap().len() as u64,
            total - 1
        );

        // Checks: list, disable, enable.
        let (_, v) = oxy(p, &["checks", "list"]);
        let checks = v["data"]["checks"].as_array().unwrap();
        assert_eq!(checks.len(), 19);
        assert!(checks.iter().all(|c| c["enabled"] == true));
        let (code, v) = oxy(p, &["checks", "disable", "server-banner"]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["enabled"], false);
        let (code, _) = oxy(p, &["checks", "disable", "no-such-check"]);
        assert_eq!(code, 3);

        // Rescan: idempotent.
        let before = oxy(p, &["findings", "list", "--limit", "500"]).1["data"]["findings"].clone();
        for _ in 0..2 {
            let (code, v) = oxy(
                p,
                &["scan", "passive", "--rescan", "--restart", "--batch", "1"],
            );
            assert_eq!(code, 0, "{v}");
            assert_eq!(v["data"]["processed"], 3, "{v}");
            assert_eq!(v["data"]["scanned"], 2, "{v}");
            assert_eq!(v["data"]["new_findings"], 0, "{v}");
            assert_eq!(v["data"]["remaining"], 0, "{v}");
        }
        let after = oxy(p, &["findings", "list", "--limit", "500"]).1["data"]["findings"].clone();
        assert_eq!(before, after);
        let (code, _) = oxy(p, &["checks", "enable", "server-banner"]);
        assert_eq!(code, 0);

        // Reports in every format.
        for (format, file) in [
            ("md", "r.md"),
            ("html", "r.html"),
            ("json", "r.json"),
            ("sarif", "r.sarif"),
        ] {
            let path = p.join(file);
            let (code, v) = oxy(
                p,
                &[
                    "report",
                    "--format",
                    format,
                    "--out",
                    path.to_str().unwrap(),
                ],
            );
            assert_eq!(code, 0, "{v}");
            assert_eq!(v["data"]["findings"].as_u64().unwrap(), total);
            let content = std::fs::read_to_string(&path).unwrap();
            assert!(content.contains("findings e2e"), "{format}");
            assert!(!content.contains(TOKEN), "{format}: secret redacted");
            match format {
                "html" => {
                    assert!(content.starts_with("<!DOCTYPE html>"));
                    // The origin's markup appears only as escaped text.
                    assert!(!content.contains("<img"), "inert");
                    assert!(!content.contains("<script"), "inert");
                    assert!(!content.contains("src=\"http"), "self-contained");
                    assert!(content.contains("verified"), "audit result");
                }
                "json" | "sarif" => {
                    let v: serde_json::Value = serde_json::from_str(&content).unwrap();
                    if format == "sarif" {
                        assert_eq!(v["version"], "2.1.0");
                        let results = v["runs"][0]["results"].as_array().unwrap();
                        assert_eq!(results.len() as u64, total);
                        assert!(results.iter().any(|r| r["suppressions"].is_array()));
                    } else {
                        assert_eq!(v["report"]["audit"]["ok"], true);
                    }
                }
                _ => {}
            }
        }
        let path = p.join("high.json");
        let (_, v) = oxy(
            p,
            &[
                "report",
                "--format",
                "json",
                "--out",
                path.to_str().unwrap(),
                "--min-severity",
                "high",
            ],
        );
        assert_eq!(v["data"]["findings"], 1);
    })
    .await;

    let audit = engine.audit(500).unwrap();
    for action in [
        "finding.set_status",
        "scan.check.disable",
        "scan.check.enable",
        "scan.passive.rescan",
        "report.generate",
    ] {
        assert!(audit.iter().any(|a| a.action == action), "{action} audited");
    }
}

/// The actor the API server (in this process) names people by.
fn whoami() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "local".into())
}
