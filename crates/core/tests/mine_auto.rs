//! The automatic miner end to end: off by default and person-only; while
//! on, new endpoints of proxied in-scope traffic (GET pages and data, not
//! static files, errors, redirects or POSTs) are queued once per route and
//! mined by `param_mine` jobs started by `system`, within a daily cap;
//! turning it off leaves new traffic alone.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::mine_auto::MinerAuto;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{MinerInputQuery, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<String>>>;

/// `/api/items` has a hidden `debug` parameter (in the built-in list).
async fn origin() -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let target = head.split(' ').nth(1).unwrap_or("/").to_string();
                seen.lock().unwrap().push(target.clone());
                let mut body = String::from("items: apple pear plum");
                if target.contains("debug=") {
                    body.push_str(" DEBUG TRACE: sql=select * from items");
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, seen)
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

fn me() -> Origin {
    Origin::User("tester".into())
}

/// A flow as the proxy records it.
fn flow(port: u16, method: &str, target: &str, status: u16, ct: &str) -> NewFlow {
    let body = "items: apple pear plum";
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Http,
        host: "127.0.0.1".into(),
        port,
        ip: Some("127.0.0.1".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: method.into(),
        target: target.into(),
        request: CapturedMessage {
            head: format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: format!(
                "HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes(),
            body: body.as_bytes().to_vec(),
            body_truncated: false,
            trailers: Vec::new(),
        }),
        status: Some(status),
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

fn on(rate: f64, daily_cap: u64) -> MinerAuto {
    MinerAuto {
        enabled: true,
        rate,
        daily_cap,
        ..MinerAuto::default()
    }
}

/// (state, method, route) of every endpoint the miner knows.
fn endpoints(e: &Engine) -> Vec<(String, String, String)> {
    let mut v: Vec<_> = e
        .miner_endpoints(None, 1000)
        .unwrap()
        .into_iter()
        .map(|x| (x.state, x.method, x.route))
        .collect();
    v.sort();
    v
}

async fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < Duration::from_secs(90), "{what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_endpoints_of_proxied_traffic_are_mined_automatically() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    // Off by default: traffic queues nothing, nothing is sent.
    let st = e.miner_auto_status().unwrap();
    assert!(!st.settings.enabled);
    assert!(st.idle.unwrap().contains("off"));
    e.record_flow(flow(port, "GET", "/api/items?x=1", 200, "text/plain"))
        .unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    assert!(endpoints(&e).is_empty());

    // Agents cannot switch it on.
    let err = e
        .set_miner_auto(&Origin::Agent("bot".into()), on(100.0, 20_000))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(!e.miner_auto_status().unwrap().settings.enabled);
    // Bad settings are refused.
    let mut bad = on(100.0, 20_000);
    bad.methods = vec!["CONNECT".into()];
    assert_eq!(
        e.set_miner_auto(&me(), bad).unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    let st = e.set_miner_auto(&me(), on(100.0, 20_000)).unwrap();
    assert!(st.settings.enabled && st.idle.is_none(), "{st:?}");
    assert!(
        e.audit(50)
            .unwrap()
            .iter()
            .any(|a| a.action == "miner.auto.set" && a.actor == "user:tester")
    );

    // Only GET pages and data are queued, once per route.
    for f in [
        flow(port, "GET", "/api/items?x=1", 200, "text/plain"),
        flow(port, "GET", "/api/items?y=2", 200, "text/plain"),
        flow(port, "GET", "/static/app.js", 200, "application/javascript"),
        flow(port, "GET", "/logo", 200, "image/png"),
        flow(port, "GET", "/gone", 404, "text/html"),
        flow(port, "GET", "/moved", 302, "text/html"),
        flow(port, "POST", "/api/items", 200, "application/json"),
    ] {
        e.record_flow(f).unwrap();
    }
    assert!(e.passive_idle(Duration::from_secs(10)).await);

    // Mined by a system job; the hidden parameter is in the inventory.
    wait_for("the endpoint was not mined", || {
        endpoints(&e) == [("done".into(), "GET".into(), "/api/items".into())]
    })
    .await;
    let inputs = e
        .miner_inputs(&MinerInputQuery {
            limit: 100,
            ..Default::default()
        })
        .unwrap();
    assert!(
        inputs
            .iter()
            .any(|i| i.location == "query" && i.name == "debug" && i.path == "/api/items"),
        "{inputs:?}"
    );
    let row = &e.miner_endpoints(Some("done"), 10).unwrap()[0];
    let job = e.get_job(row.job_id.unwrap()).unwrap();
    assert_eq!(
        (job.kind.as_str(), job.actor.as_str()),
        ("param_mine", "system")
    );
    let st = e.miner_auto_status().unwrap();
    assert!(
        st.used_today > 0 && st.queued == 0 && st.job_id.is_none(),
        "{st:?}"
    );
    // Nothing went to the paths that were not queued.
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .all(|t| t.starts_with("/api/items")),
        "{:?}",
        seen.lock().unwrap()
    );

    // Seen again: not mined again within remine_days.
    e.record_flow(flow(port, "GET", "/api/items?z=3", 200, "text/plain"))
        .unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    assert_eq!(e.miner_auto_status().unwrap().queued, 0);

    // Off: new traffic is left alone.
    e.set_miner_auto(
        &me(),
        MinerAuto {
            enabled: false,
            ..on(100.0, 20_000)
        },
    )
    .unwrap();
    e.record_flow(flow(port, "GET", "/api/other", 200, "application/json"))
        .unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    assert_eq!(endpoints(&e).len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daily_cap_stops_automatic_mining() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.set_miner_auto(&me(), on(100.0, 5)).unwrap();
    e.record_flow(flow(port, "GET", "/api/items?x=1", 200, "text/plain"))
        .unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    wait_for("the cap was not reached", || {
        e.miner_auto_status().unwrap().used_today >= 5
    })
    .await;
    wait_for("the job did not end", || {
        e.miner_auto_status().unwrap().job_id.is_none()
    })
    .await;
    let st = e.miner_auto_status().unwrap();
    assert_eq!(st.used_today, 5, "{st:?}");
    assert!(st.idle.unwrap().contains("cap"));
    // A new endpoint waits for tomorrow.
    e.record_flow(flow(port, "GET", "/api/more", 200, "application/json"))
        .unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(e.miner_auto_status().unwrap().queued, 1);
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .all(|t| !t.starts_with("/api/more")),
        "{:?}",
        seen.lock().unwrap()
    );
}
