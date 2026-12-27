//! The version probe job (module `vuln`): it fetches a short list of files
//! that reveal a product version through the scope-checked connector and
//! feeds each response to the fingerprint engine, so a component and its
//! version-level finding are recorded. **A version match is never a confirmed
//! vulnerability**: the probe only records what the fingerprint shows. A twin
//! that gives nothing away stays unknown; a preview and an agent held before
//! approval send nothing; with the module off even a person is refused.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::vuln::ComponentsReq;
use oxytalon_core::vuln_probe::VersionProbeReq;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::{closed, me};

/// A local origin. When `reveals`, every answer carries a `Server` header
/// naming Apache 2.4.49, which the fingerprint engine reads as a version;
/// the twin gives a bare server banner that pins no version down.
async fn origin(reveals: bool) -> u16 {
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
                let server = if reveals { "Apache/2.4.49" } else { "nginx" };
                let body = "<html><body>home</body></html>";
                let (code, reason) = if path == "/" {
                    (200, "OK")
                } else {
                    // A real 404 for the other probed paths, as a server would.
                    (404, "Not Found")
                };
                let resp = format!(
                    "HTTP/1.1 {code} {reason}\r\nServer: {server}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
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
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"host":"site.lab","ports":["{port}"]}},{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

fn probe_req(port: u16) -> VersionProbeReq {
    VersionProbeReq {
        host: Some("site.lab".into()),
        port: Some(port),
        scheme: Some("http".into()),
        paths: Vec::new(),
        only_given: false,
        rate: Some(1000.0),
        max_requests: Some(50),
        timeout_ms: Some(5000),
        max_duration_ms: None,
        session_profile: None,
        dry_run: false,
    }
}

fn components(e: &Engine) -> Vec<Value> {
    e.vuln_components_json(ComponentsReq {
        host: Some("site.lab".into()),
        ..Default::default()
    })
    .unwrap()["components"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

async fn wait_job(e: &Arc<Engine>, id: i64) -> Value {
    for _ in 0..600 {
        let j = e.get_job(id).unwrap();
        if !matches!(j.state.as_str(), "queued" | "running" | "paused") {
            return j.summary.unwrap_or(Value::Null);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("version probe job never finished");
}

/// True when a recorded component names Apache (the version the probe read).
fn found_apache(e: &Engine) -> bool {
    components(e).iter().any(|c| {
        let name = c["name"].as_str().unwrap_or("").to_ascii_lowercase();
        let pkg = c["package"].as_str().unwrap_or("").to_ascii_lowercase();
        (name.contains("apache") || pkg.contains("apache"))
            && c["version"].as_str() == Some("2.4.49")
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_version_revealing_file_is_fingerprinted() {
    let dir = tempfile::tempdir().unwrap();
    let port = origin(true).await;
    let e = engine(dir.path(), port);

    // Preview sends nothing, so no component is recorded.
    let plan = e.preview_version_probe(&me(), &probe_req(port)).unwrap();
    assert_eq!(plan.id, 0);
    assert_eq!(plan.state, "preview");
    assert!(plan.total > 0, "the plan lists probes: {:?}", plan.config);
    assert!(components(&e).is_empty(), "preview sent nothing");

    // Run it: the server version is read and recorded.
    let job = e.start_version_probe(&me(), probe_req(port)).unwrap();
    let summary = wait_job(&e, job.id).await;
    assert!(summary["sent"].as_u64().unwrap_or(0) > 0, "{summary}");
    assert!(
        found_apache(&e),
        "Apache 2.4.49 recorded: {:?}",
        components(&e)
    );

    closed(e).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_twin_that_hides_its_version_records_no_version() {
    let dir = tempfile::tempdir().unwrap();
    let port = origin(false).await;
    let e = engine(dir.path(), port);

    let job = e.start_version_probe(&me(), probe_req(port)).unwrap();
    wait_job(&e, job.id).await;
    assert!(
        !found_apache(&e),
        "no Apache version pinned down: {:?}",
        components(&e)
    );

    closed(e).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_probe_is_held_and_sends_nothing_first() {
    let dir = tempfile::tempdir().unwrap();
    let port = origin(true).await;
    let e = engine(dir.path(), port);

    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(100_000))
        .unwrap();
    let agent = Origin::Agent("scanner".into());
    let outcome = e
        .perform(&agent, Action::VersionProbeStart(Box::new(probe_req(port))))
        .await
        .unwrap();
    match outcome {
        Performed::Pending(a) => assert_eq!(a.action, "vuln_probe.start", "{a:?}"),
        other => panic!("expected the probe to be held for approval, got {other:?}"),
    }
    // Nothing was fetched before the person approves.
    assert!(components(&e).is_empty(), "held, nothing sent");

    // With the module off, even a person is refused.
    e.set_module_enabled(&me(), "vuln", false).unwrap();
    let err = e.start_version_probe(&me(), probe_req(port)).unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{err:?}");

    closed(e).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_zero_timeout_falls_back_to_the_default() {
    // A JSON request with `timeout_ms: 0` must not plan a 0 ms timeout (every
    // probe then "timed out after 0 ms" and the probe did nothing); 0 means
    // "unset", like `rate`, so it falls back to the default.
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), 8080);
    let mut r = probe_req(8080);
    r.timeout_ms = Some(0);
    let spec = e.plan_version_probe(&r).unwrap();
    assert_eq!(spec.timeout_ms, 15_000, "0 must fall back to the default");

    // A real value is kept.
    r.timeout_ms = Some(2_000);
    assert_eq!(e.plan_version_probe(&r).unwrap().timeout_ms, 2_000);

    closed(e).await;
}
