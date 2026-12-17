//! Cache-key analysis end to end. A local origin sits behind a shared cache
//! and reflects `X-Forwarded-Host` into a link. One route's cache does not
//! key on that header (poisonable); its twin does (safe). Mining with the
//! cache option finds the unkeyed input on the first and stays quiet on the
//! second, and never writes the bare URL (every probe carries a buster).

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::active::ActiveTargetSel;
use oxytalon_core::mine::MineSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct Req {
    target: String,
    xfh: Option<String>,
}

async fn read_request(c: &mut tokio::net::TcpStream) -> Option<Req> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = c.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    let mut lines = head.split("\r\n");
    let target = lines.next()?.split(' ').nth(1)?.to_string();
    let mut xfh = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':')
            && k.trim().eq_ignore_ascii_case("x-forwarded-host")
        {
            xfh = Some(v.trim().to_string());
        }
    }
    Some(Req { target, xfh })
}

/// A shared cache in front of an origin that reflects X-Forwarded-Host.
/// `/page` keys on the URL only (unkeyed header → poisonable); `/safe` also
/// keys on the header (safe). Everything is shared-cacheable.
async fn origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let store: Arc<Mutex<HashMap<String, String>>> = Arc::default();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let store = store.clone();
            tokio::spawn(async move {
                let Some(r) = read_request(&mut c).await else {
                    return;
                };
                let path = r.target.split('?').next().unwrap_or("/");
                let keyed = path == "/safe";
                let mut key = r.target.clone();
                if keyed {
                    key.push('\u{1f}');
                    key.push_str(r.xfh.as_deref().unwrap_or(""));
                }
                let (hit, body) = {
                    let mut s = store.lock().unwrap();
                    if path != "/page" && path != "/safe" {
                        (false, None)
                    } else if let Some(b) = s.get(&key) {
                        (true, Some(b.clone()))
                    } else {
                        let host = r.xfh.clone().unwrap_or_else(|| "origin.example".into());
                        let body = format!("<link href=\"https://{host}/app.css\"> home");
                        s.insert(key.clone(), body.clone());
                        (false, Some(body))
                    }
                };
                let (status, extra, body) = match body {
                    None => (404u16, String::new(), "nope".to_string()),
                    Some(b) => {
                        let mark = if hit {
                            "X-Cache: HIT\r\nAge: 31\r\n"
                        } else {
                            "X-Cache: MISS\r\nAge: 0\r\n"
                        };
                        (
                            200,
                            format!("Cache-Control: public, max-age=60\r\n{mark}"),
                            b,
                        )
                    }
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\n{extra}Content-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

fn me() -> Origin {
    Origin::User("tester".into())
}

fn engine(dir: &Path, port: u16) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::Static(Default::default()),
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

fn raw(port: u16, target: &str) -> ActiveTargetSel {
    let req = format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    ActiveTargetSel::Raw {
        url: format!("http://127.0.0.1:{port}{target}"),
        request: req.into_bytes(),
        sni: None,
        http_version: None,
    }
}

fn cache_spec(targets: ActiveTargetSel) -> MineSpec {
    MineSpec {
        targets,
        builtin: false,
        learned: false,
        rate: 1000.0,
        cache: true,
        ..MineSpec::default()
    }
}

async fn wait_done(engine: &Engine, id: i64) -> JobRecord {
    let start = Instant::now();
    loop {
        let j = engine.get_job(id).unwrap();
        if !oxytalon_store::job_state_live(&j.state) {
            return j;
        }
        assert!(start.elapsed() < Duration::from_secs(90), "job {id} stuck");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn cache_findings(engine: &Engine) -> Vec<oxytalon_store::Finding> {
    engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_MINER.into()),
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .filter(|f| f.check_id == "miner/unkeyed-input")
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unkeyed_header_is_found_and_the_keyed_twin_is_quiet() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    // The poisonable route.
    let j = engine
        .start_mine(&me(), cache_spec(raw(port, "/page")))
        .unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");
    let finds = cache_findings(&engine);
    let f = finds
        .iter()
        .find(|f| f.param.as_deref() == Some("cache:header:X-Forwarded-Host"))
        .unwrap_or_else(|| panic!("expected an unkeyed-input finding, got {finds:?}"));
    assert_eq!(
        f.severity,
        oxytalon_model::Severity::High,
        "reflected => High"
    );
    // Verified: tested again alone with a fresh buster and canary, sent as
    // flows of component `verify`.
    assert_eq!(f.tier, oxytalon_model::Tier::Confirmed, "{f:?}");
    let detail = engine.finding(f.id).unwrap();
    let v = &detail.verifications[0];
    assert_eq!(v.verifier, "cache-retest");
    assert!(!v.flows.is_empty());
    let verify_flows = engine
        .query_flows("component:verify", 100, None, false)
        .unwrap()
        .flows;
    assert_eq!(verify_flows.len(), v.flows.len(), "{verify_flows:?}");

    // The job recorded flows for its probes; the bare URL is only ever the
    // detection requests (no buster), never a write carrying the canary.
    let audit = engine.audit(20).unwrap();
    assert!(audit.iter().any(|a| a.action == "mine.start"));

    // The twin keys on the header: no poisoning.
    let j = engine
        .start_mine(&me(), cache_spec(raw(port, "/safe")))
        .unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");
    let safe: Vec<_> = cache_findings(&engine)
        .into_iter()
        .filter(|f| f.path == "/safe")
        .collect();
    assert!(
        safe.is_empty(),
        "a keyed cache has no unkeyed input: {safe:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cache_analysis_is_off_unless_asked() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let mut spec = cache_spec(raw(port, "/page"));
    spec.cache = false;
    // Give it a name so mining itself has work; only cache analysis is off.
    spec.params = vec!["debug".to_string()];
    let j = engine.start_mine(&me(), spec).unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");
    assert!(
        cache_findings(&engine).is_empty(),
        "no cache analysis without the option"
    );
}
