//! The confirm job (module `vuln`): for the CVEs an advisory carries, it runs
//! the checks linked to them against the target through the active scanner. A
//! fired check demonstrates the CVE, so its advisory turns from a version
//! match into a confirmed vulnerability with the demonstrating finding; a
//! check that stays quiet records `not_reproduced` and the version match
//! stands. A patched twin confirms nothing.
//!
//! The one active rule used here is `active/source-code-disclosure-cve-2012-1823`
//! (CVE-2012-1823): a `GET <page>?-s` that comes back with PHP source. No
//! out-of-band callback, so the lab is a plain local origin.

use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use flate2::{Compression, write::GzEncoder};
use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::vuln_confirm::ConfirmReq;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_market::SecretKey;
use oxytalon_market::feed::Certificate;
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{
    CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme, Scope, Severity,
};
use oxytalon_net::Resolver;
use oxytalon_store::{SOURCE_VULN, Store};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::{closed, findings, me};

// PHP-CGI `?-s` discloses the source as HTML-highlighted markup (entity
// encoded inside `<code><span>`), the form the source-disclosure rule decodes
// and matches, as in its own unit test.
const SOURCE: &str = "<code><span style=\"color: #000000\">&lt;?php&nbsp;echo&nbsp;'secret';&nbsp;?&gt;</span></code>";

/// A local origin that fingerprints as Apache 2.4.49 on `/index.php`. When
/// `vulnerable`, `GET /index.php?-s` leaks the PHP source; the twin answers
/// the plain page either way.
async fn origin(vulnerable: bool) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = c.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let line = String::from_utf8_lossy(buf.split(|b| *b == b'\r').next().unwrap())
                    .into_owned();
                let target = line.split(' ').nth(1).unwrap_or("/").to_string();
                let path = target.split('?').next().unwrap_or("/");
                // A real 404 for unknown paths, so the active scanner learns a
                // genuine not-found page and does not take the index for one.
                let resp = if path != "/index.php" {
                    let body = "<html><body>not found</body></html>";
                    format!(
                        "HTTP/1.1 404 Not Found\r\nServer: Apache/2.4.49\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    let body = if target.contains("-s") && vulnerable {
                        SOURCE
                    } else {
                        "<html><body>Welcome to the application index page.</body></html>"
                    };
                    format!(
                        "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

fn engine(dir: &Path, port: u16) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let resolver =
        Resolver::Static([("site.lab".to_string(), vec!["127.0.0.1".parse().unwrap()])].into());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        resolver,
        "test",
    )
    .unwrap();
    // The `vuln` module is on by default; the active scanner is off by
    // default, so turn it on for the confirm job's child scan.
    e.set_module_enabled(&me(), "scanner.active", true).unwrap();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"host":"site.lab","ports":["{port}"]}},{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

/// A page captured through the proxy: fingerprints Apache and is the base
/// request the active rule re-sends live.
fn page_flow(port: u16) -> NewFlow {
    let body = "<html><body>home</body></html>";
    let message = |head: String, body: &str| CapturedMessage {
        head: head.into_bytes(),
        body: body.as_bytes().to_vec(),
        body_truncated: false,
        trailers: Vec::new(),
    };
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Http,
        host: "site.lab".into(),
        port,
        ip: Some("127.0.0.1".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: "/index.php".into(),
        request: message(
            "GET /index.php HTTP/1.1\r\nHost: site.lab\r\n\r\n".into(),
            "",
        ),
        response: Some(message(
            format!(
                "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n",
                body.len()
            ),
            body,
        )),
        status: Some(200),
        started_ms: oxytalon_store::now_ms(),
        ttfb_ms: Some(1),
        duration_ms: Some(2),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    }
}

/// Sign a one-advisory feed that lists CVE-2012-1823 for Apache, and load it,
/// so the captured Apache component carries that advisory.
async fn load_feed(e: &Arc<Engine>, feed_dir: &Path) {
    std::fs::create_dir_all(feed_dir.join("data")).unwrap();
    let advisory = json!({
        "id": "CVE-2012-1823",
        "title": "Apache/PHP CGI argument injection (source disclosure / RCE)",
        "affected": [{
            "package": "pkg:bitnami/apache",
            "ranges": [{ "events": [{ "introduced": "0" }, { "fixed": "9.0.0" }] }],
        }],
    });
    let doc = json!({
        "format": 1, "date": "2099-01-01", "sources": ["Test"], "advisories": [advisory],
    });
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(doc.to_string().as_bytes()).unwrap();
    std::fs::write(feed_dir.join("data/servers.json.gz"), gz.finish().unwrap()).unwrap();
    std::fs::write(
        feed_dir.join("feed.json"),
        json!({ "name": "Test feed", "date": "2099-01-01" }).to_string(),
    )
    .unwrap();

    let (root, key) = (
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    );
    let now = oxytalon_store::now_ms();
    let certificate = Certificate::issue(&root, key.public(), now, 90).unwrap();
    oxytalon_core::vuln_publish::sign(
        feed_dir,
        &key,
        certificate,
        oxytalon_core::vuln_publish::SignOptions {
            max_drop: 100,
            ..Default::default()
        },
        now,
    )
    .unwrap();

    let v = e
        .add_vuln_feed(
            &me(),
            oxytalon_core::vuln_feed::AddFeedReq {
                location: feed_dir.display().to_string(),
                key: Some(root.public().to_string()),
            },
        )
        .await
        .unwrap();
    assert_eq!(v["added"], true, "feed loaded: {v}");
}

async fn scanned(e: &Arc<Engine>) {
    assert!(e.passive_idle(Duration::from_secs(60)).await);
}

async fn wait_job(e: &Arc<Engine>, id: i64) -> Value {
    for _ in 0..600 {
        let j = e.get_job(id).unwrap();
        if !matches!(j.state.as_str(), "queued" | "running" | "paused") {
            return j.summary.unwrap_or(Value::Null);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("confirm job never finished");
}

fn confirm_req() -> ConfirmReq {
    ConfirmReq {
        component: None,
        host: Some("site.lab".into()),
        port: None,
        vulnerabilities: Vec::new(),
        dirs: Vec::new(),
        verification: Some("off".into()),
        rate: Some(1000.0),
        max_requests: Some(500),
        timeout_ms: Some(5000),
        max_duration_ms: None,
        session_profile: None,
        dry_run: false,
    }
}

/// The advisory for `cve` on the host, found across every component (no
/// assumption about the component's display name).
fn advisory_state(e: &Engine, cve: &str) -> Option<Value> {
    let v = e
        .vuln_components_json(oxytalon_core::vuln::ComponentsReq {
            host: Some("site.lab".into()),
            ..Default::default()
        })
        .unwrap();
    for c in v["components"].as_array()? {
        let Some(id) = c["id"].as_i64() else { continue };
        let got = e
            .vuln_component_json(oxytalon_core::vuln::ComponentReq { id })
            .unwrap();
        if let Some(a) = got["advisories"].as_array().and_then(|al| {
            al.iter().find(|a| {
                a["id"] == json!(cve)
                    || a["ids"]
                        .as_array()
                        .is_some_and(|ids| ids.contains(&json!(cve)))
            })
        }) {
            return Some(a.clone());
        }
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cve_is_confirmed_on_the_vulnerable_server() {
    let dir = tempfile::tempdir().unwrap();
    let feed = tempfile::tempdir().unwrap();
    let port = origin(true).await;
    let e = engine(dir.path(), port);
    e.use_vuln_feed_dir(feed.path().join("store"));
    e.record_flow(page_flow(port)).unwrap();
    scanned(&e).await;
    load_feed(&e, &feed.path().join("published")).await;

    // The version match is there first, Low and never confirmed.
    let before = findings(&e, Some(SOURCE_VULN));
    assert!(
        before
            .iter()
            .any(|f| f.check_id == oxytalon_core::vuln::CHECK && f.severity == Severity::Low),
        "version-level finding first: {before:?}"
    );

    // Preview: the plan names the active rule and sends nothing.
    let plan = e.preview_confirm(&me(), &confirm_req()).unwrap();
    assert_eq!(plan.id, 0);
    assert_eq!(plan.state, "preview");
    assert!(
        plan.config["active_rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "active/source-code-disclosure-cve-2012-1823"),
        "{:?}",
        plan.config
    );

    // Run it: the source-disclosure rule fires, so CVE-2012-1823 is confirmed.
    let job = e.start_confirm(&me(), confirm_req()).unwrap();
    let summary = wait_job(&e, job.id).await;
    assert_eq!(summary["confirmed"], 1, "{summary}");
    assert_eq!(summary["not_reproduced"], 0, "{summary}");

    // The active scanner raised the demonstrating finding. Its own tier is
    // whatever the scanner gave it (Tentative here: verification is off); the
    // demonstration is what turns the advisory confirmed.
    let active = findings(&e, Some("active"));
    let demo = active
        .iter()
        .find(|f| f.check_id == "active/source-code-disclosure-cve-2012-1823")
        .expect("source disclosure finding");

    // The advisory on the component is now confirmed and points at the
    // demonstrating finding.
    let adv = advisory_state(&e, "CVE-2012-1823").expect("advisory on apache");
    assert_eq!(adv["state"], "confirmed", "{adv}");
    assert_eq!(adv["finding_id"], json!(demo.id), "{adv}");

    closed(e).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_patched_twin_confirms_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let feed = tempfile::tempdir().unwrap();
    let port = origin(false).await;
    let e = engine(dir.path(), port);
    e.use_vuln_feed_dir(feed.path().join("store"));
    e.record_flow(page_flow(port)).unwrap();
    scanned(&e).await;
    load_feed(&e, &feed.path().join("published")).await;

    let job = e.start_confirm(&me(), confirm_req()).unwrap();
    let summary = wait_job(&e, job.id).await;
    assert_eq!(summary["confirmed"], 0, "{summary}");
    assert_eq!(summary["not_reproduced"], 1, "{summary}");

    assert!(
        findings(&e, Some("active")).is_empty(),
        "the twin raises no active finding"
    );
    let adv = advisory_state(&e, "CVE-2012-1823").expect("advisory on apache");
    assert_ne!(adv["state"], "confirmed", "stays version level: {adv}");

    closed(e).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_confirm_is_held_and_sends_nothing_first() {
    let dir = tempfile::tempdir().unwrap();
    let feed = tempfile::tempdir().unwrap();
    let port = origin(true).await;
    let e = engine(dir.path(), port);
    e.use_vuln_feed_dir(feed.path().join("store"));
    e.record_flow(page_flow(port)).unwrap();
    scanned(&e).await;
    load_feed(&e, &feed.path().join("published")).await;

    // Raise the hourly budget above the plan so the action is held for
    // approval, not refused for budget (the plan is a handful of requests).
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(100_000))
        .unwrap();
    let agent = Origin::Agent("scanner".into());
    let outcome = e
        .perform(&agent, Action::VulnConfirmStart(Box::new(confirm_req())))
        .await
        .unwrap();
    match outcome {
        Performed::Pending(a) => assert_eq!(a.action, "confirm.start", "{a:?}"),
        other => panic!("expected the confirm to be held for approval, got {other:?}"),
    }
    // Nothing was demonstrated before the person approves.
    assert!(findings(&e, Some("active")).is_empty());

    // With the module off, even a person is refused.
    e.set_module_enabled(&me(), "vuln", false).unwrap();
    let err = e.start_confirm(&me(), confirm_req()).unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{err:?}");

    closed(e).await;
}
