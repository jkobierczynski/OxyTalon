//! Native DNS OAST end to end: a self-hosted provider with a DNS zone, a
//! Log4Shell-style origin whose only out-of-band trace is a DNS lookup of the
//! payload's host (it never connects), and a Log4Shell-only scan that is
//! confirmed by that lookup. A safe twin leaves no trace and no finding.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use oxytalon_active::{PointOptions, Policy, RuleSetting};
use oxytalon_core::active::{ActiveLimits, ActiveSpec, ActiveTargetSel};
use oxytalon_core::oast::{OastConfig, OastProvider};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, OastInteractionFilter, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

fn me() -> Origin {
    Origin::User("tester".into())
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The host of the first `${jndi:...://HOST...}` lookup in `text`, without
/// a port.
fn jndi_host(text: &str) -> Option<String> {
    let at = text.find("dap://").or_else(|| text.find("dns://"))?;
    let rest = &text[at + 6..];
    let end = rest.find(['/', '}', ' ', '&']).unwrap_or(rest.len());
    let host = &rest[..end];
    Some(host.split(':').next().unwrap_or(host).to_string())
}

/// A DNS A query for `name`.
fn a_query(name: &str) -> Vec<u8> {
    let mut p = vec![0x77, 0x01, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.') {
        p.push(l.len() as u8);
        p.extend_from_slice(l.as_bytes());
    }
    p.extend_from_slice(&[0, 0, 1, 0, 1]);
    p
}

/// An origin that answers 200 to everything. When `resolver` is set it plays
/// a vulnerable Log4j: a JNDI lookup in the request makes it resolve the
/// lookup's host, asking the OAST zone's server directly (as the target's
/// resolver would after following the delegation). It never connects.
async fn origin(resolver: Option<Arc<OnceLock<SocketAddr>>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let resolver = resolver.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let text = pct_decode(&String::from_utf8_lossy(&buf[..n]));
                if let (Some(r), Some(host)) = (resolver, jndi_host(&text))
                    && let Some(addr) = r.get()
                {
                    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let _ = s.send_to(&a_query(&host), addr).await;
                    let mut reply = [0u8; 512];
                    let _ = tokio::time::timeout(Duration::from_secs(2), s.recv(&mut reply)).await;
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            });
        }
    });
    port
}

fn engine(dir: &Path, ports: &[u16]) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    let ports: Vec<String> = ports.iter().map(|p| format!("\"{p}\"")).collect();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":[{}]}}]}}"#,
        ports.join(",")
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

fn spec(port: u16) -> ActiveSpec {
    let mut policy = Policy {
        enabled: false,
        ..Policy::default()
    };
    policy.rules.insert(
        "active/log4shell".into(),
        RuleSetting {
            enabled: Some(true),
            ..Default::default()
        },
    );
    ActiveSpec {
        targets: ActiveTargetSel::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: b"GET /search?q=shoes HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            sni: None,
            http_version: None,
        },
        policy,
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

async fn run(engine: &Arc<Engine>, s: ActiveSpec) -> JobRecord {
    let job = engine.start_active(&me(), s).unwrap();
    let start = Instant::now();
    loop {
        let j = engine.get_job(job.id).unwrap();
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

fn log4shell_findings(engine: &Engine) -> Vec<oxytalon_store::Finding> {
    engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_ACTIVE.into()),
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .filter(|f| f.check_id == "active/log4shell")
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dns_only_callback_confirms_log4shell_and_the_twin_stays_quiet() {
    let dns_addr = Arc::new(OnceLock::new());
    let vulnerable = origin(Some(dns_addr.clone())).await;
    let safe = origin(None).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), &[vulnerable, safe]);

    let cfg = OastConfig {
        provider: OastProvider::SelfHosted,
        public_url: Some("http://oast.test:8081".into()),
        listen: Some("127.0.0.1:0".into()),
        dns_domain: Some("oast.test".into()),
        dns_listen: Some("127.0.0.1:0".into()),
        ..OastConfig::default()
    };
    engine.configure_oast(&me(), cfg, None).unwrap();
    let status = engine.oast_status(true).await.unwrap();
    assert!(status.running, "{:?}", status.error);
    assert_eq!(status.protocols, ["dns", "http"]);
    let dns = status.dns.expect("the DNS listener runs");
    assert_eq!(dns.zone, "oast.test");
    assert_eq!(dns.answers, vec![std::net::IpAddr::from([127, 0, 0, 1])]);
    let sample = status.sample.unwrap();
    assert!(sample.host.ends_with(".oast.test:8081") && sample.host_carries_id());
    dns_addr.set(dns.udp).unwrap();

    // The safe twin first: nothing resolves, nothing is found.
    let done = run(&engine, spec(safe)).await;
    assert_eq!(done.state, "done", "{done:?}");
    assert!(log4shell_findings(&engine).is_empty());

    let done = run(&engine, spec(vulnerable)).await;
    assert_eq!(done.state, "done", "{done:?}");
    let found = log4shell_findings(&engine);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0]
            .payload
            .as_deref()
            .is_some_and(|p| p.contains(".oast.test")),
        "{:?}",
        found[0].payload
    );
    // A callback for the payload's own id is the proof: confirmed, in the
    // scan or from the end-of-scan sweep.
    assert_eq!(
        found[0].tier,
        oxytalon_model::Tier::Confirmed,
        "{:?}",
        found[0]
    );
    let v = &engine.finding(found[0].id).unwrap().verifications[0];
    assert!(v.verifier == "oob" || v.verifier == "oob-callback", "{v:?}");
    let got = engine
        .oast_interactions(&OastInteractionFilter {
            job_id: Some(done.id),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert!(!got.is_empty());
    assert!(got.iter().all(|i| i.kind == "dns"), "{got:?}");
    assert!(got[0].raw.starts_with("A? ") && got[0].raw.contains(".oast.test  udp"));

    let c = engine
        .oast_status(false)
        .await
        .unwrap()
        .dns
        .unwrap()
        .counters;
    assert!(c.matched >= 1 && c.last_query.is_some(), "{c:?}");
}

#[tokio::test]
async fn dns_settings_are_checked_when_configured() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), &[1]);
    let me = me();
    let bad = OastConfig {
        provider: OastProvider::SelfHosted,
        public_url: Some("http://other.test:8081".into()),
        listen: Some("127.0.0.1:0".into()),
        dns_domain: Some("oast.test".into()),
        dns_listen: Some("127.0.0.1:0".into()),
        ..OastConfig::default()
    };
    let e = engine.configure_oast(&me, bad, None).unwrap_err();
    assert!(e.message.contains("public URL's host"), "{}", e.message);
    // Nothing was stored.
    assert_eq!(
        engine.oast_settings().unwrap().config.provider,
        OastProvider::Off
    );
}
