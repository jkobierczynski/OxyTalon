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
use oxytalon_store::{FindingFilter, JobRecord, Store};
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
                    server_side_fetch(&url).await;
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
