//! Collaborator Everywhere over a real proxy: the stage injects a unique
//! out-of-band payload into a trust header (here `Referer`, the URL form,
//! which works against a path-mode self-hosted backend) of in-scope proxy
//! traffic; a vulnerable origin that fetches the header's URL triggers an
//! HTTP callback, which the watcher correlates back to the flow and header
//! and raises a High, confirmed finding. A safe twin that ignores the
//! header leaves no trace and no finding. The header the stage added is
//! not kept in the flow's original request, and agents cannot change the
//! settings.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use oxytalon_core::collab_everywhere::CollabEverywhereSettings;
use oxytalon_core::oast::{OastConfig, OastProvider};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope, Severity, Tier};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, Store};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

fn me() -> Origin {
    Origin::User("tester".into())
}

#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    /// Every request head as it arrived at the origin.
    heads: Mutex<Vec<String>>,
}

/// A plain HTTP origin. When `oast` is set and a request carries a
/// `Referer:` header, it fetches that URL's path at the backend's bound
/// address — a back-end that trusts and follows the header (blind SSRF).
/// Without `oast` it ignores the header (the safe twin).
async fn origin(oast: Option<Arc<OnceLock<SocketAddr>>>) -> (SocketAddr, Arc<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            s2.connections.fetch_add(1, Ordering::SeqCst);
            let seen = s2.clone();
            let oast = oast.clone();
            tokio::spawn(async move {
                let mut buf = bytes::BytesMut::new();
                let limits = oxytalon_http::Limits::default();
                while let Ok(Some(head)) =
                    oxytalon_http::io::read_request_head(&mut s, &mut buf, limits).await
                {
                    let framing = oxytalon_http::request_framing(&head).unwrap();
                    oxytalon_http::io::forward_body(
                        &mut s,
                        &mut buf,
                        &mut Vec::new(),
                        framing,
                        &mut Vec::new(),
                        1 << 20,
                    )
                    .await
                    .unwrap();
                    let raw = String::from_utf8_lossy(head.raw()).into_owned();
                    seen.heads.lock().unwrap().push(raw.clone());
                    if let (Some(oast), Some(url)) = (&oast, referer(&raw))
                        && let Some(bound) = oast.get()
                    {
                        fetch(*bound, &url).await;
                    }
                    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                        Content-Length: 2\r\n\r\nok";
                    if s.write_all(resp).await.is_err() || !head.keeps_alive() {
                        return;
                    }
                }
            });
        }
    });
    (addr, seen)
}

/// The value of the first `Referer:` header, if any.
fn referer(head: &str) -> Option<String> {
    head.lines()
        .find(|l| l.to_ascii_lowercase().starts_with("referer:"))
        .map(|l| l[l.find(':').unwrap() + 1..].trim().to_string())
}

/// The path (and query) part of a URL.
fn url_path(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    match rest.find('/') {
        Some(i) => rest[i..].to_string(),
        None => "/".to_string(),
    }
}

/// Connect to the backend's bound address and GET the payload URL's path,
/// standing in for a back-end that fetched the header's URL.
async fn fetch(bound: SocketAddr, url: &str) {
    if let Ok(mut s) = TcpStream::connect(bound).await {
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: oast.example.test\r\nConnection: close\r\n\r\n",
            url_path(url)
        );
        let _ = s.write_all(req.as_bytes()).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            use tokio::io::AsyncReadExt;
            let mut b = Vec::new();
            let _ = s.read_to_end(&mut b).await;
        })
        .await;
    }
}

fn resolver() -> Resolver {
    Resolver::Static([("localhost".to_string(), vec!["127.0.0.1".parse().unwrap()])].into())
}

async fn start(project: &Path) -> (Arc<Engine>, SocketAddr) {
    drop(Store::create(project).unwrap());
    let engine = Engine::open(
        project,
        SystemScopeSource::Fixed(SystemScope::Absent),
        resolver(),
        "test",
    )
    .unwrap();
    let scope: Scope =
        serde_json::from_str(r#"{"allow":[{"host":"localhost","cidr":"127.0.0.1/32"}]}"#).unwrap();
    engine.new_engagement(&me(), "ce", scope).unwrap();
    let proxy = engine
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();
    (engine, proxy)
}

/// Configure a path-mode self-hosted backend and start it; its bound HTTP
/// address.
async fn start_oast(engine: &Arc<Engine>) -> SocketAddr {
    let cfg = OastConfig {
        provider: OastProvider::SelfHosted,
        public_url: Some("http://oast.example.test:8099".into()),
        listen: Some("127.0.0.1:0".into()),
        ..OastConfig::default()
    };
    engine.configure_oast(&me(), cfg, None).unwrap();
    let status = engine.oast_status(true).await.unwrap();
    assert!(status.running, "{:?}", status.error);
    status.listening.unwrap().parse().unwrap()
}

fn get(port: u16, path: &str) -> Vec<u8> {
    format!(
        "GET http://localhost:{port}{path} HTTP/1.1\r\n\
         Host: localhost:{port}\r\nAccept: */*\r\n\r\n"
    )
    .into_bytes()
}

/// Send one request through the proxy and read its response, discarding it.
async fn browse(proxy: SocketAddr, req: &[u8]) {
    let mut c = TcpStream::connect(proxy).await.unwrap();
    c.write_all(req).await.unwrap();
    let mut buf = bytes::BytesMut::new();
    let head = oxytalon_http::io::read_response_head(&mut c, &mut buf, Default::default())
        .await
        .unwrap()
        .expect("a response");
    let framing = oxytalon_http::response_framing(&head, b"GET").unwrap();
    oxytalon_http::io::forward_body(
        &mut c,
        &mut buf,
        &mut Vec::new(),
        framing,
        &mut Vec::new(),
        1 << 20,
    )
    .await
    .unwrap();
}

fn ce_findings(engine: &Engine) -> Vec<oxytalon_store::Finding> {
    engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_EVERYWHERE.into()),
            ..Default::default()
        })
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_callback_on_an_injected_trust_header_raises_a_confirmed_finding() {
    let bound = Arc::new(OnceLock::new());
    let (vuln, seen) = origin(Some(bound.clone())).await;
    let dir = tempfile::tempdir().unwrap();
    let (engine, proxy) = start(dir.path()).await;

    // The module is off by default in a fresh project (covered by the
    // modules unit test); this harness opens it with every module on, so
    // just confirm it is enabled before the stage can inject.
    engine
        .set_module_enabled(&me(), "collaborator-everywhere", true)
        .unwrap();
    assert!(engine.module_enabled("collaborator-everywhere"));

    let oast_addr = start_oast(&engine).await;
    bound.set(oast_addr).unwrap();

    // Browse the vulnerable origin; the stage injects Referer, the origin
    // follows it, the callback arrives and the watcher correlates it.
    browse(proxy, &get(vuln.port(), "/page")).await;

    // The finding is raised at its initial tier and then the callback's
    // verification bumps it to Confirmed (FindingRaised then FindingChanged):
    // wait for the settled state, not the first glimpse.
    let mut found = None;
    for _ in 0..600 {
        if let Some(f) = ce_findings(&engine).into_iter().next() {
            found = Some(f.clone());
            if f.tier == Tier::Confirmed {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let f = found.expect("a Collaborator Everywhere finding");
    assert_eq!(f.check_id, "collaborator-everywhere/out-of-band-header");
    assert_eq!(f.severity, Severity::High, "an HTTP callback is High");
    assert_eq!(f.tier, Tier::Confirmed, "the HTTP callback confirms it");
    assert_eq!(f.param.as_deref(), Some("Referer"));
    let flow_id = f.evidence.flow_id.expect("linked to its flow");

    // The origin saw the injected Referer, but the flow's original request
    // (as the browser sent it) carried none.
    let heads = seen.heads.lock().unwrap();
    assert!(
        heads.iter().any(|h| referer(h).is_some()),
        "the origin received the injected header"
    );
    drop(heads);
    let flow = engine.get_flow(flow_id, 0, 0).unwrap();
    let original = flow
        .original_request
        .as_ref()
        .expect("the request was changed, so the original is kept");
    assert!(
        !String::from_utf8_lossy(&original.head.data)
            .to_ascii_lowercase()
            .contains("referer:"),
        "the original request had no Referer"
    );

    // Agents cannot change the settings.
    let e = engine
        .set_collab_everywhere(
            &Origin::Agent("a".into()),
            CollabEverywhereSettings::default(),
        )
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_twin_that_ignores_the_header_stays_quiet() {
    let (twin, _seen) = origin(None).await;
    let dir = tempfile::tempdir().unwrap();
    let (engine, proxy) = start(dir.path()).await;
    engine
        .set_module_enabled(&me(), "collaborator-everywhere", true)
        .unwrap();
    let _ = start_oast(&engine).await;

    browse(proxy, &get(twin.port(), "/page")).await;

    // Give the watcher the same chance to poll; no callback, no finding.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(ce_findings(&engine).is_empty(), "no callback, no finding");
}
