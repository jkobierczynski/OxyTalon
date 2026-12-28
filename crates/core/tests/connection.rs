//! HTTP version and connection forcing over a real proxy: HTTP/1.0 requests
//! to the server (chunked bodies sent with a length), HTTP/1.0 responses to
//! the client, `Connection: close` on one side keeping the other side's
//! connection, agents refused, audit and persistence.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxytalon_core::connection::ConnectionSettings;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
    engine.new_engagement(&me(), "conn", scope).unwrap();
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

fn post(port: u16) -> Vec<u8> {
    format!(
        "POST http://localhost:{port}/p HTTP/1.1\r\nHost: localhost:{port}\r\n\
         Connection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n3\r\na=1\r\n0\r\n\r\n"
    )
    .into_bytes()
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

/// Whether the proxy closed the client connection (EOF within a second).
async fn closed(c: &mut TcpStream) -> bool {
    let mut b = [0u8; 1];
    matches!(
        tokio::time::timeout(Duration::from_secs(1), c.read(&mut b)).await,
        Ok(Ok(0))
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_1_0_is_forced_on_both_sides_with_bodies_dechunked() {
    let dir = tempfile::tempdir().unwrap();
    let (e, proxy) = start(dir.path()).await;
    let (addr, seen) = origin().await;
    let port = addr.port();

    // Off by default: HTTP/1.1 and chunked both ways, one upstream connection.
    let mut c = TcpStream::connect(proxy).await.unwrap();
    let mut buf = bytes::BytesMut::new();
    for _ in 0..2 {
        let (head, body) = send(&mut c, &mut buf, &post(port)).await;
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert!(head.contains("Transfer-Encoding: chunked"), "{head}");
        assert_eq!(body, "hello world");
    }
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
    assert!(
        seen.requests.lock().unwrap()[0]
            .0
            .starts_with("POST /p HTTP/1.1\r\n")
    );
    drop(c);
    // A flow is stored after its answer has gone out, and the newest one is
    // looked at below.
    newest(&e, "path=/p", 2).await;
    assert!(e.proxy_connection().unwrap().is_default);

    let v = e
        .set_proxy_connection(
            &me(),
            ConnectionSettings {
                http10_requests: true,
                http10_responses: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!v.is_default && v.settings.http10_requests);

    let mut c = TcpStream::connect(proxy).await.unwrap();
    let mut buf = bytes::BytesMut::new();
    let (head, body) = send(&mut c, &mut buf, &post(port)).await;
    assert!(head.starts_with("HTTP/1.0 200 OK\r\n"), "{head}");
    assert!(head.contains("Connection: close\r\n"), "{head}");
    assert!(head.contains("Content-Length: 11\r\n"), "{head}");
    assert!(!head.contains("Transfer-Encoding"), "{head}");
    assert_eq!(body, "hello world");
    assert!(
        closed(&mut c).await,
        "an HTTP/1.0 answer ends the client's connection"
    );

    let (req, rbody) = seen.requests.lock().unwrap().last().cloned().unwrap();
    assert!(req.starts_with("POST /p HTTP/1.0\r\n"), "{req}");
    assert!(req.contains("Connection: close\r\n"), "{req}");
    assert!(req.contains("Content-Length: 3\r\n"), "{req}");
    assert!(
        !req.contains("Transfer-Encoding") && !req.contains("keep-alive"),
        "{req}"
    );
    assert_eq!(rbody, "a=1");

    // History keeps what the client sent and the server answered.
    let f = newest(&e, "path=/p", 3).await;
    let orig = f.original_request.expect("original request kept");
    assert!(String::from_utf8_lossy(&orig.head.data).contains("HTTP/1.1"));
    let notes: Vec<_> = f
        .flow
        .hooks
        .iter()
        .filter(|h| h.stage == "connection")
        .map(|h| (h.direction.clone(), h.detail.clone().unwrap_or_default()))
        .collect();
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert!(
        notes.iter().all(|(_, d)| d.contains("sent as HTTP/1.0")),
        "{notes:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_one_side_keeps_the_other() {
    let dir = tempfile::tempdir().unwrap();
    let (e, proxy) = start(dir.path()).await;
    let (addr, seen) = origin().await;
    let port = addr.port();

    // Connection: close to the server only: the client's connection carries
    // both requests, each on a new upstream connection, still HTTP/1.1.
    e.set_proxy_connection(
        &me(),
        ConnectionSettings {
            close_requests: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mut c = TcpStream::connect(proxy).await.unwrap();
    let mut buf = bytes::BytesMut::new();
    for _ in 0..2 {
        let (head, body) = send(&mut c, &mut buf, &post(port)).await;
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert!(!head.contains("Connection"), "{head}");
        assert_eq!(body, "hello world");
    }
    assert_eq!(seen.connections.load(Ordering::SeqCst), 2);
    for (req, body) in seen.requests.lock().unwrap().iter() {
        assert!(req.starts_with("POST /p HTTP/1.1\r\n"), "{req}");
        assert!(req.contains("Connection: close\r\n"), "{req}");
        assert!(req.contains("Transfer-Encoding: chunked"), "{req}");
        assert_eq!(body, "a=1");
    }
    drop(c);

    // Connection: close to the client only: one request per client
    // connection, the server's still HTTP/1.1 and kept alive.
    e.set_proxy_connection(
        &me(),
        ConnectionSettings {
            close_responses: true,
            ..Default::default()
        },
    )
    .unwrap();
    for _ in 0..2 {
        let mut c = TcpStream::connect(proxy).await.unwrap();
        let mut buf = bytes::BytesMut::new();
        let (head, _) = send(&mut c, &mut buf, &post(port)).await;
        assert!(head.contains("Connection: close\r\n"), "{head}");
        assert!(closed(&mut c).await);
    }
    // Each client connection has its own upstream one.
    assert_eq!(seen.connections.load(Ordering::SeqCst), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agents_are_refused_and_settings_are_audited_and_kept() {
    let dir = tempfile::tempdir().unwrap();
    let (e, _) = start(dir.path()).await;
    let on = ConnectionSettings {
        http10_requests: true,
        close_responses: true,
        ..Default::default()
    };
    assert_eq!(
        e.set_proxy_connection(&Origin::Agent("bot".into()), on)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert!(e.proxy_connection().unwrap().is_default);
    e.set_proxy_connection(&me(), on).unwrap();
    let audit = serde_json::to_string(&e.audit(50).unwrap()).unwrap();
    assert!(audit.contains("proxy.connection.set"), "{audit}");
    e.shutting_down(&Origin::System);
    drop(e);
    let e = open(dir.path());
    assert_eq!(e.proxy_connection().unwrap().settings, on);
}
