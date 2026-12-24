//! History logging over a real proxy: pausing, refused requests, static
//! assets, the live capture limit, Proxy-* headers stripped, and held
//! messages forwarded when the proxy stops.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxytalon_core::logging::{HistoryLogging, StaticAssets};
use oxytalon_core::{Engine, EventKind, InterceptSettings, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

const WAIT: Duration = Duration::from_secs(10);

type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

fn me() -> Origin {
    Origin::User("tester".into())
}

/// A plain HTTP origin recording each request's head. `*.png` answers as
/// an image, `*.css` as a style sheet, `/big` with 5000 bytes, the rest
/// with a short page.
async fn origin() -> (SocketAddr, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Seen::default();
    let s2 = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen = s2.clone();
            tokio::spawn(async move {
                let mut buf = bytes::BytesMut::new();
                let limits = oxytalon_http::Limits::default();
                while let Ok(Some(head)) =
                    oxytalon_http::io::read_request_head(&mut s, &mut buf, limits).await
                {
                    seen.lock().unwrap().push(head.raw().to_vec());
                    let path = String::from_utf8_lossy(head.target()).into_owned();
                    let (ctype, body) = if path.ends_with(".png") {
                        ("image/png", "PNGDATA".to_string())
                    } else if path.ends_with(".css") {
                        ("text/css", "body{color:red}".to_string())
                    } else if path == "/big" {
                        ("text/html", "x".repeat(5000))
                    } else {
                        ("text/html", format!("page {path}"))
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if s.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, seen)
}

/// An engine whose engagement allows `localhost` on 127.0.0.1;
/// `internal-admin` resolves there too but is out of scope.
async fn start(project: &Path) -> (Arc<Engine>, SocketAddr) {
    drop(Store::create(project).unwrap());
    let ip = "127.0.0.1".parse().unwrap();
    let resolver = Resolver::Static(
        [
            ("localhost".to_string(), vec![ip]),
            ("internal-admin".to_string(), vec![ip]),
        ]
        .into(),
    );
    let engine = Engine::open(
        project,
        SystemScopeSource::Fixed(SystemScope::Absent),
        resolver,
        "test",
    )
    .unwrap();
    let scope: Scope =
        serde_json::from_str(r#"{"allow":[{"host":"localhost","cidr":"127.0.0.1/32"}]}"#).unwrap();
    engine.new_engagement(&me(), "logging", scope).unwrap();
    let proxy = engine
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();
    (engine, proxy)
}

/// Send one request through the proxy and read the answer's status.
async fn get(proxy: SocketAddr, host: &str, port: u16, path: &str, extra: &str) -> u16 {
    let mut c = TcpStream::connect(proxy).await.unwrap();
    c.write_all(
        format!("GET http://{host}:{port}{path} HTTP/1.1\r\nHost: {host}:{port}\r\n{extra}\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = bytes::BytesMut::new();
    let head =
        oxytalon_http::io::read_response_head(&mut c, &mut buf, oxytalon_http::Limits::default())
            .await
            .unwrap()
            .expect("a response");
    let framing = oxytalon_http::response_framing(&head, b"GET").unwrap();
    oxytalon_http::io::forward_body(
        &mut c,
        &mut buf,
        &mut tokio::io::sink(),
        framing,
        &mut Vec::new(),
        1 << 20,
    )
    .await
    .unwrap();
    head.status()
}

fn count(e: &Engine, q: &str) -> usize {
    e.query_flows(q, 100, None, false).unwrap().flows.len()
}

/// The flow matching `q`, once it is recorded.
async fn flow(e: &Engine, q: &str) -> oxytalon_core::FlowDetail {
    for _ in 0..500 {
        if let Some(f) = e.query_flows(q, 1, None, false).unwrap().flows.first() {
            return e.get_flow(f.id, 0, 0).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no flow for {q}");
}

/// Wait until `pick` of the not-recorded counters reaches `n`.
async fn not_recorded(e: &Engine, pick: fn(&oxytalon_core::logging::NotRecorded) -> u64, n: u64) {
    for _ in 0..500 {
        if pick(&e.proxy_logging().unwrap().not_recorded) >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("counter did not reach {n}");
}

fn set(e: &Engine, f: impl FnOnce(&mut HistoryLogging)) {
    let mut s = e.proxy_logging().unwrap().settings;
    f(&mut s);
    e.set_proxy_logging(&me(), s).unwrap();
}

/// Let go of the engine and wait until it is gone. Its background workers
/// hold it for a moment while they look for work, and the project stays
/// locked until the last one lets go.
async fn closed(e: Arc<Engine>) {
    let weak = Arc::downgrade(&e);
    drop(e);
    for _ in 0..1000 {
        if weak.strong_count() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the engine is still in use");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn history_logging_follows_its_settings() {
    let dir = tempfile::tempdir().unwrap();
    let (origin, seen) = origin().await;
    let port = origin.port();
    let (e, proxy) = start(dir.path()).await;
    let view = e.proxy_logging().unwrap();
    assert!(view.is_default);
    assert!(view.settings.record_refused && !view.settings.paused);

    // Proxy-* headers meant for this proxy never reach the origin; the
    // rest of the head arrives as sent, and the flow says what was removed.
    let extra = "Proxy-Connection: keep-alive\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\nX-Keep: Yes\r\n";
    assert_eq!(get(proxy, "localhost", port, "/a", extra).await, 200);
    let head = String::from_utf8(seen.lock().unwrap().last().unwrap().clone()).unwrap();
    assert!(!head.to_ascii_lowercase().contains("proxy-"), "{head}");
    assert!(head.contains("X-Keep: Yes\r\n"), "{head}");
    let f = flow(&e, "path=/a").await;
    assert!(
        f.flow
            .hooks
            .iter()
            .any(|h| h.stage == "proxy" && h.action == "stripped"),
        "{:?}",
        f.flow.hooks
    );

    // Refused requests are recorded by default, and counted when they are not.
    assert_eq!(get(proxy, "internal-admin", port, "/r1", "").await, 403);
    flow(&e, "path=/r1").await;
    set(&e, |s| s.record_refused = false);
    assert_eq!(get(proxy, "internal-admin", port, "/r2", "").await, 403);
    not_recorded(&e, |n| n.refused, 1).await;
    assert_eq!(count(&e, "path=/r2"), 0);

    // Paused: the proxy still forwards, nothing is stored, and the audit
    // log says when recording paused and resumed.
    set(&e, |s| s.paused = true);
    assert_eq!(get(proxy, "localhost", port, "/p", "").await, 200);
    not_recorded(&e, |n| n.paused, 1).await;
    assert_eq!(count(&e, "path=/p"), 0);
    set(&e, |s| s.paused = false);
    let audit: Vec<_> = e
        .audit(50)
        .unwrap()
        .into_iter()
        .filter(|a| a.action == "proxy.logging.set")
        .map(|a| a.args["recording"].clone())
        .collect();
    assert!(audit.contains(&serde_json::json!("paused")), "{audit:?}");
    assert!(audit.contains(&serde_json::json!("resumed")), "{audit:?}");

    // Static assets: skipped (by extension), or kept without bodies.
    set(&e, |s| s.static_assets = StaticAssets::Skip);
    assert_eq!(get(proxy, "localhost", port, "/logo.png", "").await, 200);
    not_recorded(&e, |n| n.static_assets, 1).await;
    assert_eq!(count(&e, "path=/logo.png"), 0);
    set(&e, |s| s.static_assets = StaticAssets::Heads);
    assert_eq!(get(proxy, "localhost", port, "/site.css", "").await, 200);
    let f = flow(&e, "path=/site.css").await;
    assert_eq!(f.response.unwrap().body.total_len, 0);
    assert!(f.flow.hooks.iter().any(|h| h.action == "body_not_stored"));
    // A page is not a static asset.
    assert_eq!(get(proxy, "localhost", port, "/page", "").await, 200);
    assert!(
        flow(&e, "path=/page")
            .await
            .response
            .unwrap()
            .body
            .total_len
            > 0
    );

    // The capture limit applies to a running proxy at once.
    set(&e, |s| s.capture_limit = 1024);
    assert_eq!(get(proxy, "localhost", port, "/big", "").await, 200);
    let r = flow(&e, "path=/big").await.response.unwrap();
    assert_eq!(r.body.total_len, 1024);
    assert!(r.body_capture_truncated);

    // Settings persist; bad ones change nothing; agents cannot change them.
    let before = e.proxy_logging().unwrap().settings;
    assert!(!e.proxy_logging().unwrap().is_default);
    let mut bad = before.clone();
    bad.static_extensions = vec!["p n g".into()];
    assert_eq!(
        e.set_proxy_logging(&me(), bad).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        e.set_proxy_logging(&Origin::Agent("bot".into()), HistoryLogging::default())
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(e.proxy_logging().unwrap().settings, before);
    e.shutting_down(&Origin::System);
    closed(e).await;
    let e = Engine::open(
        dir.path(),
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::Static([("localhost".to_string(), vec!["127.0.0.1".parse().unwrap()])].into()),
        "test",
    )
    .unwrap();
    assert_eq!(e.proxy_logging().unwrap().settings, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_messages_are_forwarded_when_the_proxy_stops() {
    let dir = tempfile::tempdir().unwrap();
    let (origin, _) = origin().await;
    let port = origin.port();
    let (e, proxy) = start(dir.path()).await;
    let mut events = e.subscribe();
    e.set_intercept(
        &me(),
        InterceptSettings {
            enabled: true,
            filter: None,
            responses: false,
            websockets: false,
        },
    )
    .unwrap();
    let client = tokio::spawn(async move { get(proxy, "localhost", port, "/held", "").await });
    loop {
        let ev = tokio::time::timeout(WAIT, events.recv())
            .await
            .expect("a message is held")
            .unwrap();
        if matches!(ev.kind, EventKind::InterceptHeld { .. }) {
            break;
        }
    }
    e.stop_proxy(&me()).await.unwrap();
    let status = tokio::time::timeout(WAIT, client).await.unwrap().unwrap();
    assert_eq!(status, 200);
}
