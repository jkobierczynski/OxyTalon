//! SSRF active rule, end to end: a self-hosted OAST listener in the engine, a
//! deliberately vulnerable origin that fetches whatever URL a parameter gives
//! it, and an SSRF-only scan that confirms the vulnerability through the
//! out-of-band callback. Also checks that with OAST off the rule does nothing.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_active::{PointOptions, Policy, RuleSetting};
use oxytalon_core::active::{ActiveLimits, ActiveSpec, ActiveTargetSel};
use oxytalon_core::oast::{OastConfig, OastProvider};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, OastInteractionFilter, OastPayloadFilter, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn me() -> Origin {
    Origin::User("tester".into())
}

/// A free loopback port (bound then released). Good enough for a test.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The `url` query parameter's raw value (our payloads are inserted raw).
fn url_param(request_line: &str) -> Option<String> {
    let target = request_line.split(' ').nth(1)?;
    let q = target.split_once('?').map(|(_, q)| q).unwrap_or("");
    q.split('&')
        .find_map(|p| p.strip_prefix("url="))?
        .to_string()
        .into()
}

/// A vulnerable origin: `GET /fetch?url=X` makes a server-side GET to `X` (the
/// SSRF) and answers 200; anything else is a plain 200. Returns its port.
async fn vulnerable_origin() -> u16 {
    origin(None).await
}

/// Like [`vulnerable_origin`], but the server-side GET happens `delay` after
/// the reply (a queue worker, a webhook retry): a late callback.
async fn origin(delay: Option<Duration>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let line = head.lines().next().unwrap_or("").to_string();
                if line.starts_with("GET /fetch")
                    && let Some(url) = url_param(&line)
                {
                    match delay {
                        None => server_side_fetch(&url).await,
                        Some(d) => {
                            tokio::spawn(async move {
                                tokio::time::sleep(d).await;
                                server_side_fetch(&url).await;
                            });
                        }
                    }
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            });
        }
    });
    port
}

/// Fetch `http://host:port/path` once, discarding the reply. Only loopback
/// URLs occur in the test; anything else is ignored.
async fn server_side_fetch(url: &str) {
    let Some(rest) = url.strip_prefix("http://") else {
        return;
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a.to_string(), format!("/{p}")),
        None => (rest.to_string(), "/".to_string()),
    };
    let Ok(addr) = authority.parse::<SocketAddr>() else {
        return;
    };
    if let Ok(mut s) = TcpStream::connect(addr).await {
        let req = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
        let _ = s.write_all(req.as_bytes()).await;
        let mut sink = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut sink)).await;
    }
}

fn engine(dir: &Path, origin_port: u16) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    // The scan may reach the origin; the OAST listener receives on its own.
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{origin_port}"]}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

fn ssrf_only_policy() -> Policy {
    let mut p = Policy {
        enabled: false,
        ..Policy::default()
    };
    p.rules.insert(
        "active/ssrf".into(),
        RuleSetting {
            enabled: Some(true),
            ..Default::default()
        },
    );
    p
}

fn ssrf_spec(origin_port: u16) -> ActiveSpec {
    ActiveSpec {
        targets: ActiveTargetSel::Raw {
            url: format!("http://127.0.0.1:{origin_port}"),
            request: b"GET /fetch?url=http://example.test/img HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                .to_vec(),
            sni: None,
            http_version: None,
        },
        policy: ssrf_only_policy(),
        points: PointOptions::default(),
        limits: ActiveLimits {
            concurrency: 4,
            rate_per_s: 1000.0,
            max_requests: 1000,
            per_host: 1000,
            timeout_ms: 10_000,
            max_duration_ms: None,
        },
        record_all: false,
        session: None,
        found_inputs: false,
        scan_forms: false,
        verification: oxytalon_core::active::VerifyLevel::Off,
        pool: None,
    }
}

async fn wait_done(engine: &Engine, id: i64) -> JobRecord {
    let start = Instant::now();
    loop {
        let j = engine.get_job(id).unwrap();
        if !oxytalon_store::job_state_live(&j.state) {
            return j;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "scan still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn ssrf_findings(engine: &Engine) -> Vec<oxytalon_store::Finding> {
    engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_ACTIVE.into()),
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .filter(|f| f.check_id == "active/ssrf")
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssrf_is_confirmed_by_an_out_of_band_callback() {
    let origin_port = vulnerable_origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), origin_port);

    // Self-hosted OAST on a fixed loopback port, so the probe URL the origin
    // fetches reaches the listener (path mode: the id is in the path).
    let oast_port = free_port();
    let cfg = OastConfig {
        provider: OastProvider::SelfHosted,
        public_url: Some(format!("http://127.0.0.1:{oast_port}")),
        listen: Some(format!("127.0.0.1:{oast_port}")),
        ..OastConfig::default()
    };
    engine.configure_oast(&me(), cfg, None).unwrap();
    assert!(engine.oast_status(true).await.unwrap().running);

    let done = wait(&engine, ssrf_spec(origin_port)).await;
    assert_eq!(done.state, "done", "{done:?}");

    let found = ssrf_findings(&engine);
    assert_eq!(found.len(), 1, "SSRF confirmed once: {found:?}");
    assert!(
        found[0]
            .evidence
            .excerpt
            .contains(&format!("127.0.0.1:{oast_port}")),
        "evidence names the callback URL: {}",
        found[0].evidence.excerpt
    );

    // The Collaborator has every payload the scan minted, with its attempt,
    // and the callback, linked to the finding it confirmed.
    let payloads = engine
        .oast_payloads(&OastPayloadFilter {
            job_id: Some(done.id),
            limit: 100,
            ..Default::default()
        })
        .unwrap();
    assert!(!payloads.is_empty());
    assert!(payloads.iter().all(|p| p.payload.source == "active"
        && p.payload.rule_id.as_deref() == Some("active/ssrf")
        && p.payload.target.as_deref().is_some_and(|t| {
            t.starts_with(&format!("GET http://127.0.0.1:{origin_port}/fetch?"))
        })));
    let hit: Vec<_> = payloads
        .iter()
        .filter(|p| p.payload.interactions > 0)
        .collect();
    assert_eq!(hit.len(), 1, "{payloads:?}");
    assert_eq!(hit[0].payload.param.as_deref(), Some("query:url"));
    assert_eq!(hit[0].payload.finding_id, Some(found[0].id));
    let got = engine
        .oast_interactions(&OastInteractionFilter {
            job_id: Some(done.id),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(got.len(), 1);
    assert!(!got[0].late && got[0].kind == "http");
    // Payloads that got no callback are handed to the watcher.
    assert!(
        payloads
            .iter()
            .filter(|p| p.payload.interactions == 0)
            .all(|p| p.payload.watched)
    );
}

async fn self_hosted(engine: &Arc<Engine>) -> u16 {
    let oast_port = free_port();
    let cfg = OastConfig {
        provider: OastProvider::SelfHosted,
        public_url: Some(format!("http://127.0.0.1:{oast_port}")),
        listen: Some(format!("127.0.0.1:{oast_port}")),
        ..OastConfig::default()
    };
    engine.configure_oast(&me(), cfg, None).unwrap();
    assert!(engine.oast_status(true).await.unwrap().running);
    oast_port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delayed_callback_is_caught_by_the_end_of_scan_sweep() {
    let origin_port = origin(Some(Duration::from_secs(3))).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), origin_port);
    self_hosted(&engine).await;
    let done = wait(&engine, ssrf_spec(origin_port)).await;
    assert_eq!(done.state, "done", "{done:?}");
    let found = ssrf_findings(&engine);
    assert_eq!(found.len(), 1, "the sweep confirmed it: {found:?}");
    let payload = engine
        .oast_payloads(&OastPayloadFilter {
            job_id: Some(done.id),
            hit: true,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(payload.len(), 1);
    assert_eq!(payload[0].payload.finding_id, Some(found[0].id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_callback_after_the_scan_still_raises_its_finding() {
    // Later than the end-of-scan sweep (about 6 s).
    let origin_port = origin(Some(Duration::from_secs(9))).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), origin_port);
    self_hosted(&engine).await;
    let mut events = engine.subscribe();
    let done = wait(&engine, ssrf_spec(origin_port)).await;
    assert_eq!(done.state, "done", "{done:?}");
    assert!(ssrf_findings(&engine).is_empty(), "nothing yet");

    let start = Instant::now();
    let found = loop {
        let f = ssrf_findings(&engine);
        // The payload is linked to its finding just after that is stored.
        let linked = engine
            .oast_payloads(&OastPayloadFilter {
                job_id: Some(done.id),
                hit: true,
                limit: 10,
                ..Default::default()
            })
            .unwrap()
            .iter()
            .any(|p| p.payload.finding_id.is_some());
        if !f.is_empty() && linked {
            break f;
        }
        assert!(start.elapsed() < Duration::from_secs(20), "no late finding");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(found.len(), 1);
    assert!(
        found[0]
            .evidence
            .excerpt
            .contains("late out-of-band callback (http)"),
        "{}",
        found[0].evidence.excerpt
    );
    let got = engine
        .oast_interactions(&OastInteractionFilter {
            job_id: Some(done.id),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(got.len(), 1);
    assert!(got[0].late && got[0].delay_ms >= 8000, "{:?}", got[0]);
    assert_eq!(got[0].finding_id, Some(found[0].id));
    assert_eq!(got[0].rule_id.as_deref(), Some("active/ssrf"));
    // The finding is backed by the attack flow that carried the payload.
    let detail = engine.finding(found[0].id).unwrap();
    assert!(!detail.occurrences.is_empty());
    let mut saw = false;
    while let Ok(e) = events.try_recv() {
        if let oxytalon_core::EventKind::OastInteraction { late, job_id, .. } = e.kind {
            assert!(late && job_id == Some(done.id));
            saw = true;
        }
    }
    assert!(saw, "the callback was published");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_oast_off_ssrf_does_nothing() {
    let origin_port = vulnerable_origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), origin_port);

    // OAST stays off.
    assert!(engine.oast().await.unwrap().is_none());
    let done = wait(&engine, ssrf_spec(origin_port)).await;
    assert_eq!(done.state, "done");
    assert!(
        ssrf_findings(&engine).is_empty(),
        "no OAST: no SSRF finding"
    );
}

async fn wait(engine: &Arc<Engine>, s: ActiveSpec) -> JobRecord {
    let job = engine.start_active(&me(), s).unwrap();
    wait_done(engine, job.id).await
}
