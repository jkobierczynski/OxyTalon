//! Passive checks end to end: traffic through the proxy to a local origin
//! with known problems produces the expected findings (and a refused request
//! none), and `oxytalon findings|checks|scan|report` work against them. The
//! `/zap` and `/go` pages trigger a representative set of the ZAP rule ports,
//! whose findings carry ZAP's alert id, CWE and WASC.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: &str = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
/// A test card number (Luhn-valid) and a bcrypt hash: ZAP's PII and hash
/// rules report them, redacted.
const CARD: &str = "4111111111111111";
const BCRYPT: &str = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";

/// A page for the ZAP rule ports: version headers, a debug token, scripts
/// from polyfill.io and an old jQuery, a TODO comment, a POST form without
/// an anti-CSRF token whose field echoes the `q` parameter, a card number,
/// a bcrypt hash and a SQL error.
fn zap_page() -> (String, String) {
    (
        "X-Powered-By: PHP/5.4.0\r\nX-AspNet-Version: 4.0.30319\r\nX-Debug-Token: 1a2b3c\r\n"
            .to_string(),
        format!(
            "<html><head><script src=\"https://polyfill.io/v3/polyfill.min.js\"></script>\
             <script src=\"/js/jquery-1.8.1.min.js\"></script></head><body>\
             <!-- TODO: remove the admin backdoor -->\
             <form method=\"post\" action=\"/login\"><input name=\"user\" value=\"hello123\">\
             <input type=\"password\" name=\"pw\"></form>\
             <p>Credit card number: {CARD}</p><p>Hash: {BCRYPT}</p>\
             <p>You have an error in your SQL syntax</p></body></html>"
        ),
    )
}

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
                if path.starts_with("/go?") {
                    // An open redirect: the target comes from the `url` parameter.
                    let resp = "HTTP/1.1 302 Found\r\nLocation: http://evil.example/landing\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = s.write_all(resp.as_bytes()).await;
                    return;
                }
                let (extra, body) = if path.starts_with("/zap") {
                    zap_page()
                } else if path.starts_with("/files/") {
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

/// The id of the csp finding.
fn v_csp(p: &Path) -> i64 {
    let (_, v) = oxy(p, &["findings", "list", "--limit", "500"]);
    v["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check_id"] == "csp")
        .unwrap_or_else(|| panic!("no csp finding: {v}"))["id"]
        .as_i64()
        .unwrap()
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
    let zap = get(
        proxy,
        &format!("http://localhost:{port}/zap;jsessionid=0123456789ABCDEF0123?q=hello123"),
    )
    .await;
    assert!(zap.contains("SQL syntax"), "{zap}");
    get(
        proxy,
        &format!("http://localhost:{port}/go?url=http://evil.example/landing"),
    )
    .await;
    // Out of scope: refused by the proxy, recorded without a response.
    let refused = get(proxy, "http://192.0.2.1:9/app").await;
    assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");
    // The proxy records flows after answering: wait until all five are checked.
    for _ in 0..500 {
        let s = engine.passive_status().unwrap();
        if s.scanned + s.skipped >= 5 {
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
        assert_eq!(v["data"]["scanned"], 4, "{v}");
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
            // ZAP rule ports, from /zap and /go.
            "application-error",
            "cross-domain-script",
            "csrf-token-missing",
            "hash-disclosure",
            "off-site-redirect",
            "pii",
            "polyfill-cdn",
            "session-id-in-url",
            "suspicious-comments",
            "user-controlled-html-attribute",
            "vuln/component",
            "x-aspnet-version",
            "x-debug-token",
            "x-powered-by",
        ] {
            assert!(ids.contains(&want.to_string()), "{want} missing: {ids:?}");
        }
        // The components' findings stand in for the version checks.
        for not in ["server-version-vulnerable", "vulnerable-js-library"] {
            assert!(!ids.contains(&not.to_string()), "{not}: {ids:?}");
        }
        // No check reports the same thing twice: one finding per check,
        // place, parameter and ZAP alert.
        let findings = v["data"]["findings"].as_array().unwrap();
        let mut keys: Vec<String> = findings
            .iter()
            .map(|f| {
                format!(
                    "{} {} {} {} {}",
                    f["check_id"], f["host"], f["path"], f["param"], f["zap_alert"]
                )
            })
            .collect();
        let n = keys.len();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), n, "duplicate findings: {v}");
        // ZAP ports carry ZAP's classification; OxyTalon's own checks don't.
        let csrf = findings
            .iter()
            .find(|f| f["check_id"] == "csrf-token-missing")
            .unwrap();
        assert_eq!(csrf["zap_alert"], "10202", "{csrf}");
        assert_eq!(csrf["cwe"], 352, "{csrf}");
        assert_eq!(csrf["wasc"], 9, "{csrf}");
        let trace = findings
            .iter()
            .find(|f| f["check_id"] == "stack-trace")
            .unwrap();
        assert!(trace["zap_alert"].is_null(), "{trace}");
        // HTTP only: no HSTS or Secure-cookie findings; the refused host never appears.
        assert!(!ids.contains(&"hsts".to_string()), "{ids:?}");
        assert!(!ids.contains(&"cookie-secure".to_string()), "{ids:?}");
        let text = v.to_string();
        assert!(!text.contains("192.0.2.1"), "{text}");
        assert!(
            !text.contains(TOKEN) && !text.contains("s3cr3tvalue"),
            "{text}"
        );
        assert!(
            !text.contains(CARD)
                && !text.contains(BCRYPT)
                && !text.contains("0123456789ABCDEF0123"),
            "card number, hash and session id redacted: {text}"
        );
        let total = v["data"]["counts"]["total"].as_u64().unwrap();
        let open = v["data"]["counts"]["open"].as_u64().unwrap();
        assert_eq!(total, open);

        let (_, v) = oxy(p, &["findings", "list", "--severity", "high"]);
        assert!(
            check_ids(&v).contains(&"secret-in-response".to_string()),
            "{v}"
        );
        let high = v["data"]["findings"].as_array().unwrap().len();
        let (_, v) = oxy(p, &["findings", "list", "--check", "secret-in-response"]);
        assert_eq!(check_ids(&v), ["secret-in-response"]);
        // Proxied traffic belongs to no job: a job filter lists none of it.
        let (code, none) = oxy(p, &["findings", "list", "--job", "999"]);
        assert_eq!(code, 0, "{none}");
        assert!(
            none["data"]["findings"]
                .as_array()
                .is_none_or(|a| a.is_empty()),
            "{none}"
        );
        let secret = v["data"]["findings"][0]["id"].as_i64().unwrap().to_string();

        // A ZAP port's finding in full: alert id, CWE, WASC and references.
        let (_, v) = oxy(p, &["findings", "list", "--check", "csrf-token-missing"]);
        let csrf = v["data"]["findings"][0]["id"].as_i64().unwrap().to_string();
        let (code, v) = oxy(p, &["findings", "show", &csrf]);
        assert_eq!(code, 0, "{v}");
        let f = &v["data"]["finding"];
        assert_eq!(f["zap_alert"], "10202", "{f}");
        assert!(
            f["references"].as_array().is_some_and(|r| !r.is_empty()),
            "{f}"
        );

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

        // Verification tiers: passive observations start likely or
        // tentative; nothing is confirmed or refuted before verification.
        let (_, v) = oxy(p, &["findings", "list", "--limit", "500"]);
        let all = v["data"]["findings"].as_array().unwrap().len();
        for f in v["data"]["findings"].as_array().unwrap() {
            assert!(
                matches!(f["tier"].as_str(), Some("likely" | "tentative")),
                "{f}"
            );
        }
        let counts = &v["data"]["counts"];
        assert_eq!(
            counts["likely"].as_u64().unwrap() + counts["tentative"].as_u64().unwrap(),
            counts["total"].as_u64().unwrap()
        );
        let (_, v) = oxy(p, &["findings", "list", "--tier", "confirmed"]);
        assert!(
            v["data"]["findings"]
                .as_array()
                .is_none_or(|a| a.is_empty()),
            "{v}"
        );
        let (_, v) = oxy(p, &["findings", "list", "--hide-refuted", "--limit", "500"]);
        assert_eq!(v["data"]["findings"].as_array().unwrap().len(), all);
        let (code, _) = oxy(p, &["findings", "list", "--tier", "certain"]);
        assert_ne!(code, 0);

        // Suppression rules: suggest from a finding, dry run, add (applied
        // to stored findings, which stay listed as refuted), export and
        // import, disable (tier back), clear.
        let csp = v_csp(p);
        let (code, v) = oxy(p, &["findings", "suppress", "similar", &csp.to_string()]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["rule"]["check"], "csp", "{v}");
        assert!(v["data"]["test"]["matches"].as_u64().unwrap() >= 1, "{v}");
        let (code, v) = oxy(
            p,
            &[
                "findings",
                "suppress",
                "add",
                "csp-ok",
                "--check",
                "csp",
                "--dry-run",
            ],
        );
        assert_eq!(code, 0, "{v}");
        let n = v["data"]["tests"][0]["matches"].as_u64().unwrap();
        assert!(n >= 1, "{v}");
        let (_, v) = oxy(p, &["findings", "suppress", "list"]);
        assert!(
            v["data"]["rules"].as_array().unwrap().is_empty(),
            "dry run saves nothing"
        );
        let (code, _) = oxy(
            p,
            &["findings", "suppress", "add", "nothing", "--note", "x"],
        );
        assert_ne!(code, 0, "a rule matching everything is refused");
        let (code, v) = oxy(
            p,
            &[
                "findings", "suppress", "add", "csp-ok", "--check", "csp", "--note", "accepted",
            ],
        );
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["applied"]["suppressed"].as_u64(), Some(n), "{v}");
        let (_, v) = oxy(p, &["findings", "show", &csp.to_string()]);
        assert_eq!(v["data"]["finding"]["tier"], "refuted", "{v}");
        assert_eq!(v["data"]["finding"]["suppressed_by"], "csp-ok", "{v}");
        let (_, v) = oxy(p, &["findings", "list", "--limit", "500"]);
        assert_eq!(v["data"]["findings"].as_array().unwrap().len(), all);
        let (_, v) = oxy(p, &["findings", "list", "--hide-refuted", "--limit", "500"]);
        assert_eq!(
            v["data"]["findings"].as_array().unwrap().len() as u64,
            all as u64 - n
        );
        let export = p.join("suppress.json");
        let (code, _) = oxy(
            p,
            &[
                "findings",
                "suppress",
                "export",
                "--out",
                export.to_str().unwrap(),
            ],
        );
        assert_eq!(code, 0);
        let (code, _) = oxy(p, &["findings", "suppress", "rm", "csp-ok"]);
        assert_eq!(code, 0);
        let (code, v) = oxy(
            p,
            &["findings", "suppress", "import", export.to_str().unwrap()],
        );
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["rules"][0]["id"], "csp-ok", "{v}");
        let (code, v) = oxy(p, &["findings", "suppress", "disable", "csp-ok"]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["applied"]["restored"].as_u64(), Some(n), "{v}");
        let (code, _) = oxy(p, &["findings", "suppress", "clear"]);
        assert_ne!(code, 0, "clear needs --yes");
        let (code, v) = oxy(p, &["findings", "suppress", "clear", "--yes"]);
        assert_eq!(code, 0, "{v}");
        assert!(v["data"]["rules"].as_array().unwrap().is_empty());

        // Written by hand: recorded with its evidence found in the flow,
        // changed in part, and in the report. A scanner's finding is not
        // one to edit.
        let (_, v) = oxy(p, &["findings", "show", &csp.to_string()]);
        let flow = v["data"]["finding"]["first_flow_id"]
            .as_i64()
            .unwrap_or_else(|| panic!("{v}"))
            .to_string();
        let note = p.join("why.txt");
        std::fs::write(&note, "Anyone can read it.").unwrap();
        let from_file = format!("@{}", note.display());
        let add = [
            "findings",
            "add",
            "--flow",
            &flow,
            "--title",
            "Page open to everyone",
            "--severity",
            "high",
            "--description",
            &from_file,
            "--evidence",
            "200 OK",
            "--step",
            "Open the page without logging in",
        ];
        let (code, v) = oxy(p, &add);
        assert_eq!(code, 0, "{v}");
        let own = v["data"]["id"].as_i64().unwrap().to_string();
        assert_eq!(v["data"]["source"], "manual", "{v}");
        assert_eq!(v["data"]["tier"], "confirmed", "{v}");
        assert_eq!(v["data"]["description"], "Anyone can read it.", "{v}");
        assert_eq!(v["data"]["evidence"]["location"], "response_head", "{v}");
        let (code, v) = oxy(p, &add);
        assert_eq!((code, v["error"]["code"].as_str()), (1, Some("conflict")));
        let (code, v) = oxy(p, &["findings", "edit", &own, "--severity", "low"]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["severity"], "low", "{v}");
        assert_eq!(v["data"]["title"], "Page open to everyone", "{v}");
        assert_ne!(
            oxy(p, &["findings", "edit", &own]).0,
            0,
            "nothing to change"
        );
        let (code, _) = oxy(
            p,
            &["findings", "edit", &csp.to_string(), "--severity", "low"],
        );
        assert_ne!(code, 0, "a scanner's finding");
        let (_, v) = oxy(p, &["findings", "list", "--source", "manual"]);
        assert_eq!(v["data"]["findings"].as_array().unwrap().len(), 1, "{v}");
        let total = total + 1;

        // Retest: needs ids, a filter or --all; a dry run plans the
        // passive check's re-sends and sends nothing.
        let (code, _) = oxy(p, &["findings", "retest"]);
        assert_ne!(code, 0, "nothing named");
        let (code, v) = oxy(p, &["findings", "retest", &csp.to_string(), "--dry-run"]);
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["state"], "preview", "{v}");
        assert_eq!(v["data"]["kind"], "retest", "{v}");
        let (code, v) = oxy(
            p,
            &[
                "findings",
                "retest",
                "--check",
                "csp",
                "--thorough",
                "--dry-run",
            ],
        );
        assert_eq!(code, 0, "{v}");
        assert!(v["data"]["total"].as_u64().unwrap() >= 1, "{v}");

        // Proof: how to reproduce it by hand, nothing sent.
        let (code, v) = oxy(
            p,
            &["findings", "proof", &csp.to_string(), "--format", "json"],
        );
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["data"]["finding_id"], csp, "{v}");
        assert_eq!(v["data"]["kind"], "evidence", "{v}");
        assert!(
            v["data"]["request"]["raw"]
                .as_str()
                .unwrap()
                .starts_with("GET "),
            "{v}"
        );
        assert!(
            v["data"]["request"]["curl"]
                .as_str()
                .unwrap()
                .starts_with("curl "),
            "{v}"
        );
        assert_eq!(v["data"]["request"]["redacted"], true, "{v}");
        let all = [
            "findings",
            "proof",
            &csp.to_string(),
            "--include-credentials",
        ];
        let (code, v) = oxy(p, &all);
        assert_eq!(code, 0, "{v}");
        assert!(v["data"]["request"]["redacted"].is_null(), "{v}");
        let (code, _) = oxy(p, &["findings", "proof", "999999"]);
        assert_eq!(code, 3, "unknown finding");

        // Checks: list, disable, enable.
        let (_, v) = oxy(p, &["checks", "list"]);
        let checks = v["data"]["checks"].as_array().unwrap();
        assert_eq!(checks.len(), 71);
        assert!(checks.iter().all(|c| c["enabled"] == true));
        let zap_ids = |id: &str| checks.iter().find(|c| c["id"] == id).unwrap()["zap_ids"].clone();
        assert_eq!(zap_ids("hsts"), serde_json::json!([10035]));
        assert_eq!(zap_ids("csp"), serde_json::json!([10038, 10055]));
        assert!(
            zap_ids("stack-trace")
                .as_array()
                .is_none_or(|a| a.is_empty())
        );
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
            assert_eq!(v["data"]["processed"], 5, "{v}");
            assert_eq!(v["data"]["scanned"], 4, "{v}");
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
                    "--min-tier",
                    "all",
                ],
            );
            assert_eq!(code, 0, "{v}");
            let components = v["data"]["components"].as_u64().unwrap();
            assert_eq!(v["data"]["findings"].as_u64().unwrap() + components, total);
            let content = std::fs::read_to_string(&path).unwrap();
            assert!(content.contains("findings e2e"), "{format}");
            assert!(!content.contains(TOKEN), "{format}: secret redacted");
            assert!(!content.contains(CARD), "{format}: card number redacted");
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
                        assert!(
                            content.contains("external/cwe/cwe-352"),
                            "CWE tags on ZAP rules"
                        );
                    } else {
                        assert_eq!(v["report"]["audit"]["ok"], true);
                    }
                }
                _ => {}
            }
        }
        // By default the body holds likely and confirmed findings and the
        // appendix the rest.
        let path = p.join("default.md");
        let (code, v) = oxy(
            p,
            &["report", "--format", "md", "--out", path.to_str().unwrap()],
        );
        assert_eq!(code, 0, "{v}");
        let body = v["data"]["findings"].as_u64().unwrap();
        let below = v["data"]["below_min_tier"].as_u64().unwrap();
        let components = v["data"]["components"].as_u64().unwrap();
        assert_eq!(
            components, 2,
            "nginx and PHP; jQuery by its file name only: {v}"
        );
        assert_eq!(body + below + components, total, "{v}");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("## Components with known advisories"),
            "{text}"
        );
        assert!(
            !text.contains("has known advisories (version only)"),
            "{text}"
        );
        components_from_the_cli(p);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap().contains("Appendix"),
            below > 0
        );
        let (code, _) = oxy(
            p,
            &[
                "report",
                "--format",
                "md",
                "--out",
                path.to_str().unwrap(),
                "--min-tier",
                "bogus",
            ],
        );
        assert_ne!(code, 0, "an unknown tier is refused");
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
                "--min-tier",
                "all",
            ],
        );
        assert_eq!(v["data"]["findings"].as_u64().unwrap() as usize, high);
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

/// `oxytalon vuln` on the project of the end-to-end test.
fn components_from_the_cli(p: &std::path::Path) {
    let (code, v) = oxy(p, &["vuln", "components", "--affected"]);
    assert_eq!(code, 0, "{v}");
    let list = v["data"]["components"].as_array().unwrap();
    assert_eq!(list.len(), 3, "{v}");
    let nginx = list.iter().find(|c| c["name"] == "nginx").unwrap();
    assert_eq!(nginx["version"], "1.18.0");
    let id = nginx["id"].to_string();
    let (code, v) = oxy(p, &["vuln", "show", &id]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["finding"]["severity"], "low", "{v}");
    let first = v["data"]["advisories"][0]["id"].as_str().unwrap();
    let (_, v) = oxy(p, &["vuln", "components", "--cve", first]);
    assert_eq!(v["data"]["components"][0]["name"], "nginx", "{v}");
    let (_, v) = oxy(p, &["findings", "list", "--source", "vuln"]);
    assert_eq!(check_ids(&v), ["vuln/component"]);
    let (_, v) = oxy(p, &["search", "find", first, "--kind", "component"]);
    assert_eq!(v["data"]["items"][0]["title"], "nginx 1.18.0", "{v}");

    let (code, v) = oxy(p, &["vuln", "lookup", "pkg:npm/lodash@4.17.20"]);
    assert_eq!(code, 0, "{v}");
    let found = v["data"]["results"][0]["advisories"].to_string();
    assert!(found.contains("CVE-2021-23337"), "{v}");
    let (code, v) = oxy(p, &["vuln", "lookup", "nothing-known", "1.0"]);
    assert_eq!(
        (code, v["error"]["code"].as_str()),
        (3, Some("not_found")),
        "{v}"
    );

    // The version probe plans without sending (dry run).
    let (code, v) = oxy(p, &["vuln", "probe", "scanme.lab", "--dry-run"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["kind"], "version_probe", "{v}");
    assert_eq!(v["data"]["state"], "preview", "{v}");
    assert_eq!(v["data"]["id"], 0, "{v}");
}

/// A keeper makes a feed without a project, and a project takes it in.
#[test]
fn a_vulnerability_feed_from_the_cli() {
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    let at = |name: &str| dir.path().join(name).display().to_string();
    let run = |args: &[&str]| -> serde_json::Value {
        let out = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
            .args(args)
            .env("OXYTALON_LOG", "warn")
            .env("OXYTALON_VULN_FEED", at("held"))
            .env("OXYTALON_PROJECT", at("p"))
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        serde_json::from_str(text.lines().last().unwrap_or("null"))
            .unwrap_or_else(|e| panic!("{args:?}: not JSON ({e}): {text}"))
    };
    let feed = at("feed");
    std::fs::create_dir_all(dir.path().join("feed/data")).unwrap();
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("../vuln/data/baseline.json.gz");
    std::fs::copy(shipped, dir.path().join("feed/data/all.json.gz")).unwrap();
    let about = r#"{"name":"Test feed","date":"2099-01-01"}"#;
    std::fs::write(dir.path().join("feed/feed.json"), about).unwrap();

    let (root, key, cert) = (at("root.pem"), at("feed.pem"), at("feed.cert"));
    let r = run(&["vuln", "feed", "keygen", "--out", &root]);
    let root_public = r["data"]["key"].as_str().unwrap().to_owned();
    let r = run(&["vuln", "feed", "keygen", "--out", &root]);
    assert_eq!(r["ok"], false, "a key is never overwritten: {r}");
    let r = run(&["vuln", "feed", "keygen", "--out", &key]);
    let public = r["data"]["key"].as_str().unwrap().to_owned();
    let certify = ["vuln", "feed", "certify", &public, "--root-key", &root];
    let r = run(&[&certify[..], &["--days", "91", "--out", &cert]].concat());
    assert_eq!(r["ok"], false, "{r}");
    let r = run(&[&certify[..], &["--out", &cert]].concat());
    assert_eq!(r["data"]["root"], root_public, "{r}");
    // The root key has no certificate of its own.
    let r = run(&[
        "vuln", "feed", "sign", &feed, "--key", &root, "--cert", &cert,
    ]);
    assert_eq!(r["ok"], false, "{r}");
    let r = run(&[
        "vuln", "feed", "sign", &feed, "--key", &key, "--cert", &cert,
    ]);
    assert_eq!(r["data"]["serial"], 1, "{r}");
    assert_eq!(r["data"]["changes"][0]["change"], "added", "{r}");
    let r = run(&["vuln", "feed", "check", &feed, "--key", &root_public]);
    assert_eq!(r["data"]["serial"], 1, "{r}");
    let r = run(&["vuln", "feed", "check", &feed, "--key", &public]);
    assert_eq!(r["ok"], false, "{r}");

    assert_eq!(run(&["init"])["ok"], true);
    let r = run(&["vuln", "feed", "add", &feed]);
    assert_eq!(r["data"]["added"], false, "{r}");
    assert_eq!(r["data"]["key"], root_public, "{r}");
    let r = run(&["vuln", "feed", "add", &feed, "--key", &root_public]);
    assert_eq!(r["data"]["using"]["name"], "feed 1 (2099-01-01)", "{r}");
    let r = run(&["vuln", "feed", "updates", "on"]);
    assert_eq!(r["data"]["feed"]["daily"], true, "{r}");
    let r = run(&["vuln", "feed", "refresh"]);
    assert_eq!(r["data"]["updated"], false, "{r}");
    let r = run(&["vuln", "lookup", "pkg:npm/lodash@4.17.20"]);
    assert_eq!(r["data"]["data"]["name"], "feed 1 (2099-01-01)", "{r}");
    let r = run(&["vuln", "feed", "rm"]);
    assert_eq!(r["data"]["feed"], serde_json::Value::Null, "{r}");
    let r = run(&["vuln", "feed", "status"]);
    assert_eq!(r["data"]["feed"], serde_json::Value::Null, "{r}");
    run(&["stop"]);
}
