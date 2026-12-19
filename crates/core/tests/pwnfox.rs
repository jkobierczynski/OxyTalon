//! PwnFox support over a real proxy: the `X-PwnFox-Color` header a
//! container tab adds never reaches the target, the flow is highlighted
//! with the container's colour (the request as received kept as the
//! original), switched off the header passes through, agents are refused,
//! and the setting is audited and kept.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxytalon_core::pwnfox::PwnFoxSettings;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

fn me() -> Origin {
    Origin::User("tester".into())
}

#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    /// Each request as it arrived: the head and the body.
    requests: Mutex<Vec<(String, String)>>,
}

/// A plain HTTP origin answering every request with a chunked
/// `hello world`, keeping the connection unless the request ends it.
async fn origin() -> (SocketAddr, Arc<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            s2.connections.fetch_add(1, Ordering::SeqCst);
            let seen = s2.clone();
            tokio::spawn(async move {
                let mut buf = bytes::BytesMut::new();
                let limits = oxytalon_http::Limits::default();
                while let Ok(Some(head)) =
                    oxytalon_http::io::read_request_head(&mut s, &mut buf, limits).await
                {
                    let framing = oxytalon_http::request_framing(&head).unwrap();
                    let mut body = Vec::new();
                    oxytalon_http::io::forward_body(
                        &mut s,
                        &mut buf,
                        &mut body,
                        framing,
                        &mut Vec::new(),
                        1 << 20,
                    )
                    .await
                    .unwrap();
                    seen.requests.lock().unwrap().push((
                        String::from_utf8_lossy(head.raw()).into_owned(),
                        plain(head.raw(), &body),
                    ));
                    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                        Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
                    if s.write_all(resp).await.is_err() || !head.keeps_alive() {
                        return;
                    }
                }
            });
        }
    });
    (addr, seen)
}

fn resolver() -> Resolver {
    Resolver::Static([("localhost".to_string(), vec!["127.0.0.1".parse().unwrap()])].into())
}

fn open(project: &Path) -> Arc<Engine> {
    Engine::open(
        project,
        SystemScopeSource::Fixed(SystemScope::Absent),
        resolver(),
        "test",
    )
    .unwrap()
}

async fn start(project: &Path) -> (Arc<Engine>, SocketAddr) {
    drop(Store::create(project).unwrap());
    let engine = open(project);
    let scope: Scope =
        serde_json::from_str(r#"{"allow":[{"host":"localhost","cidr":"127.0.0.1/32"}]}"#).unwrap();
    engine.new_engagement(&me(), "pwnfox", scope).unwrap();
    let proxy = engine
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();
    (engine, proxy)
}

/// Send one request on `c`; the response head and body as the client got them.
async fn send(c: &mut TcpStream, buf: &mut bytes::BytesMut, req: &[u8]) -> (String, String) {
    c.write_all(req).await.unwrap();
    let head = oxytalon_http::io::read_response_head(c, buf, oxytalon_http::Limits::default())
        .await
        .unwrap()
        .expect("a response");
    let framing = oxytalon_http::response_framing(&head, b"POST").unwrap();
    let mut body = Vec::new();
    oxytalon_http::io::forward_body(c, buf, &mut body, framing, &mut Vec::new(), 1 << 20)
        .await
        .unwrap();
    (
        String::from_utf8_lossy(head.raw()).into_owned(),
        plain(head.raw(), &body),
    )
}

/// A body as received, with its transfer coding undone.
fn plain(head: &[u8], body: &[u8]) -> String {
    let d = oxytalon_http::decode_message(head, body, false, &Default::default());
    String::from_utf8_lossy(&d.body).into_owned()
}

/// The newest flow of `q` once `n` are recorded.
async fn newest(e: &Engine, q: &str, n: usize) -> oxytalon_core::FlowDetail {
    for _ in 0..500 {
        let flows = e.query_flows(q, 10, None, false).unwrap().flows;
        if flows.len() == n {
            let id = flows.iter().map(|f| f.id).max().unwrap();
            return e.get_flow(id, 0, 0).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("flows not recorded for {q}");
}

fn get(port: u16, path: &str, color: Option<&str>) -> Vec<u8> {
    let extra = color.map_or(String::new(), |c| format!("X-PwnFox-Color: {c}\r\n"));
    format!(
        "GET http://localhost:{port}{path} HTTP/1.1\r\nHost: localhost:{port}\r\n{extra}Accept: */*\r\n\r\n"
    )
    .into_bytes()
}

/// The highlight of the one flow to `path`. The colour is set just after
/// the flow is stored (before `FlowRecorded` is published), so a reader
/// polling the store can see the flow a moment before its colour: wait a
/// little for one to appear.
async fn highlight_of(e: &Engine, path: &str) -> Option<String> {
    let mut last = None;
    for _ in 0..50 {
        let flows = e
            .query_flows(&format!("path:{path}"), 10, None, false)
            .unwrap()
            .flows;
        assert_eq!(flows.len(), 1, "{path}");
        last = flows[0].highlight.clone();
        if last.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    last
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn container_colours_highlight_flows_and_the_header_never_leaves() {
    let dir = tempfile::tempdir().unwrap();
    let (e, proxy) = start(dir.path()).await;
    assert!(e.pwnfox().unwrap().settings.enabled, "on by default");
    let (addr, seen) = origin().await;
    let port = addr.port();
    let mut c = TcpStream::connect(proxy).await.unwrap();
    let mut buf = bytes::BytesMut::new();

    let (head, body) = send(&mut c, &mut buf, &get(port, "/blue", Some("blue"))).await;
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
    assert_eq!(body, "hello world");
    let f = newest(&e, "path:/blue", 1).await;
    assert_eq!(highlight_of(&e, "/blue").await.as_deref(), Some("blue"));
    let sent = String::from_utf8_lossy(&f.request.head.data).into_owned();
    assert!(!sent.to_ascii_lowercase().contains("pwnfox"), "{sent}");
    assert!(sent.contains("Accept: */*\r\n"), "{sent}");
    let orig = f.original_request.expect("the request as received");
    assert!(String::from_utf8_lossy(&orig.head.data).contains("X-PwnFox-Color: blue"));

    send(&mut c, &mut buf, &get(port, "/purple", Some("purple"))).await;
    newest(&e, "path:/purple", 1).await;
    assert_eq!(
        highlight_of(&e, "/purple").await.as_deref(),
        Some("magenta")
    );

    // The name current Firefox builds of the extension send.
    let req = get(port, "/green", None);
    let req = String::from_utf8(req)
        .unwrap()
        .replace("Accept:", "X-PwnFoxy-Color: green\r\nAccept:");
    send(&mut c, &mut buf, req.as_bytes()).await;
    newest(&e, "path:/green", 1).await;
    assert_eq!(highlight_of(&e, "/green").await.as_deref(), Some("green"));

    send(&mut c, &mut buf, &get(port, "/odd", Some("chartreuse"))).await;
    newest(&e, "path:/odd", 1).await;
    assert_eq!(highlight_of(&e, "/odd").await, None);

    send(&mut c, &mut buf, &get(port, "/plain", None)).await;
    let f = newest(&e, "path:/plain", 1).await;
    assert_eq!(highlight_of(&e, "/plain").await, None);
    assert!(f.original_request.is_none());

    // What reached the origin: never the header.
    for (head, _) in seen.requests.lock().unwrap().iter() {
        assert!(!head.to_ascii_lowercase().contains("pwnfox"), "{head}");
    }

    // Off: the header passes through and nothing is coloured.
    e.set_pwnfox(&me(), PwnFoxSettings { enabled: false })
        .unwrap();
    send(&mut c, &mut buf, &get(port, "/off", Some("red"))).await;
    newest(&e, "path:/off", 1).await;
    assert_eq!(highlight_of(&e, "/off").await, None);
    let last = seen.requests.lock().unwrap().last().unwrap().0.clone();
    assert!(last.contains("X-PwnFox-Color: red\r\n"), "{last}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agents_are_refused_and_the_setting_is_audited_and_kept() {
    let dir = tempfile::tempdir().unwrap();
    let (e, _) = start(dir.path()).await;
    let off = PwnFoxSettings { enabled: false };
    assert_eq!(
        e.set_pwnfox(&Origin::Agent("bot".into()), off)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert!(e.pwnfox().unwrap().is_default);
    e.set_pwnfox(&me(), off).unwrap();
    let audit = serde_json::to_string(&e.audit(50).unwrap()).unwrap();
    assert!(audit.contains("proxy.pwnfox.set"), "{audit}");
    e.shutting_down(&Origin::System);
    drop(e);
    let e = open(dir.path());
    assert_eq!(e.pwnfox().unwrap().settings, off);
    assert!(!e.pwnfox().unwrap().is_default);
}
