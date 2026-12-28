//! The hook pipeline end to end: the engine's proxy over real sockets, with
//! match-and-replace rules and the intercept queue, for HTTP/1.1 and HTTP/2.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use h2::client::SendRequest;
use http::{Request, Response};
use oxytalon_core::{
    Engine, EventKind, InterceptSettings, MatchKind, RuleDirection, RulePart, RuleSpec,
    SystemScopeSource,
};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_proxy::CertificateAuthority;
use oxytalon_store::Store;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;

const WAIT: Duration = Duration::from_secs(10);

/// What an origin received: each request's raw bytes (HTTP/1.1) or its
/// rendered header list and body (HTTP/2).
type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn acceptor(alpn: &[&[u8]]) -> (tokio_rustls::TlsAcceptor, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let ca = CertificateAuthority::load_or_create(dir.path()).unwrap();
    let key = ca.leaf("localhost").unwrap();
    #[derive(Debug)]
    struct Fixed(Arc<rustls::sign::CertifiedKey>);
    impl rustls::server::ResolvesServerCert for Fixed {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixed(key)));
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    (tokio_rustls::TlsAcceptor::from(Arc::new(config)), dir)
}

/// HTTP/1.1 origin: records each request's exact bytes and answers
/// `hello secret world <path>` with a Content-Length.
async fn h1_serve<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, seen: Seen) {
    let mut buf = bytes::BytesMut::new();
    let limits = oxytalon_http::Limits::default();
    while let Ok(Some(head)) = oxytalon_http::io::read_request_head(&mut s, &mut buf, limits).await
    {
        let framing = oxytalon_http::request_framing(&head).unwrap();
        let mut wire = Vec::new();
        oxytalon_http::io::forward_body(
            &mut s,
            &mut buf,
            &mut tokio::io::sink(),
            framing,
            &mut wire,
            1 << 20,
        )
        .await
        .unwrap();
        seen.lock()
            .unwrap()
            .push([head.raw().as_ref(), &wire].concat());
        let body = format!(
            "hello secret world {}",
            String::from_utf8_lossy(head.target())
        );
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Origin: h1\r\n\r\n{body}",
            body.len()
        );
        if s.write_all(resp.as_bytes()).await.is_err() {
            return;
        }
    }
}

async fn plain_origin() -> (SocketAddr, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Seen::default();
    let s2 = seen.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(h1_serve(s, s2.clone()));
        }
    });
    (addr, seen)
}

/// TLS origin offering only `alpn`: `h2` answers like [`h1_serve`] over HTTP/2.
async fn tls_origin(alpn: &'static [u8]) -> (SocketAddr, Seen) {
    let (acceptor, dir) = acceptor(&[alpn]);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Seen::default();
    let s2 = seen.clone();
    tokio::spawn(async move {
        let _dir = dir;
        while let Ok((s, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            let seen = s2.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else {
                    return;
                };
                if alpn != b"h2" {
                    return h1_serve(tls, seen).await;
                }
                let mut conn = h2::server::handshake(tls).await.unwrap();
                while let Some(Ok((req, respond))) = conn.accept().await {
                    tokio::spawn(h2_answer(req, respond, seen.clone()));
                }
            });
        }
    });
    (addr, seen)
}

async fn h2_answer(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    seen: Seen,
) {
    let (parts, mut body) = req.into_parts();
    let mut data = Vec::new();
    while let Some(Ok(d)) = body.data().await {
        data.extend_from_slice(&d);
        let _ = body.flow_control().release_capacity(d.len());
    }
    let mut record = format!(
        ":method: {}\r\n:path: {}\r\n",
        parts.method,
        parts.uri.path()
    )
    .into_bytes();
    for (n, v) in &parts.headers {
        record.extend_from_slice(format!("{n}: ").as_bytes());
        record.extend_from_slice(v.as_bytes());
        record.extend_from_slice(b"\r\n");
    }
    record.extend_from_slice(b"\r\n");
    record.extend_from_slice(&data);
    seen.lock().unwrap().push(record);
    let resp = Response::builder()
        .status(200)
        .header("x-origin", "h2")
        .body(())
        .unwrap();
    let mut s = respond.send_response(resp, false).unwrap();
    let text = format!("hello secret world {}", parts.uri.path());
    s.send_data(Bytes::from(text), true).unwrap();
}

struct Harness {
    engine: Arc<Engine>,
    proxy: SocketAddr,
    events: broadcast::Receiver<oxytalon_core::Event>,
    _dir: tempfile::TempDir,
}

fn me() -> Origin {
    Origin::User("tester".into())
}

/// An engine whose engagement allows `localhost` (by name) on 127.0.0.1.
/// `internal-admin` resolves to the same address but is out of scope.
async fn start() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let project: &Path = dir.path();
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
    engine.new_engagement(&me(), "hooks", scope).unwrap();
    let proxy = engine
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();
    let events = engine.subscribe();
    Harness {
        engine,
        proxy,
        events,
        _dir: dir,
    }
}

fn rule(
    direction: RuleDirection,
    part: RulePart,
    header: Option<&str>,
    kind: MatchKind,
    pattern: &str,
    replacement: &str,
) -> RuleSpec {
    RuleSpec {
        enabled: true,
        name: format!("{pattern} -> {replacement}"),
        direction,
        part,
        header_name: header.map(str::to_string),
        match_kind: kind,
        pattern: pattern.into(),
        replacement: replacement.into(),
        filter: None,
        update_content_length: false,
        transform: None,
    }
}

/// The two rules of the match-and-replace tests.
fn add_rules(h: &Harness) {
    h.engine
        .add_match_replace_rule(
            &me(),
            rule(
                RuleDirection::Request,
                RulePart::Header,
                Some("user-agent"),
                MatchKind::Regex,
                "^.*$",
                "oxytalon-test",
            ),
        )
        .unwrap();
    let mut body = rule(
        RuleDirection::Response,
        RulePart::Body,
        None,
        MatchKind::Literal,
        "secret",
        "public!",
    );
    body.update_content_length = true;
    h.engine.add_match_replace_rule(&me(), body).unwrap();
}

/// Read one response (any framing) from a stream.
async fn read_response<S: AsyncRead + Unpin>(s: &mut S) -> (u16, String, String) {
    let mut buf = bytes::BytesMut::new();
    let head = oxytalon_http::io::read_response_head(s, &mut buf, oxytalon_http::Limits::default())
        .await
        .unwrap()
        .expect("a response");
    let framing = oxytalon_http::response_framing(&head, b"GET").unwrap();
    let mut body = Vec::new();
    oxytalon_http::io::forward_body(
        s,
        &mut buf,
        &mut tokio::io::sink(),
        framing,
        &mut body,
        1 << 20,
    )
    .await
    .unwrap();
    (
        head.status(),
        String::from_utf8_lossy(head.raw()).into_owned(),
        String::from_utf8(body).unwrap(),
    )
}

/// CONNECT through the proxy and complete TLS, trusting only the project CA.
async fn tunnel(
    h: &Harness,
    port: u16,
    alpn: &[&[u8]],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut c = TcpStream::connect(h.proxy).await.unwrap();
    c.write_all(format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = [0u8; 39];
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"HTTP/1.1 200 Connection established\r\n\r\n");
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(h.engine.ca().unwrap().cert_der().clone())
        .unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), c)
        .await
        .unwrap()
}

async fn h2_client(h: &Harness, port: u16) -> SendRequest<Bytes> {
    let tls = tunnel(h, port, &[b"h2"]).await;
    let (send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    send
}

/// Send a request and read the whole response.
async fn fetch(send: &SendRequest<Bytes>, req: Request<()>) -> (u16, http::HeaderMap, String) {
    let mut send = send.clone().ready().await.unwrap();
    let (resp, _) = send.send_request(req, true).unwrap();
    let (parts, mut body) = resp.await.unwrap().into_parts();
    let mut out = Vec::new();
    while let Some(d) = body.data().await {
        let d = d.unwrap();
        out.extend_from_slice(&d);
        let _ = body.flow_control().release_capacity(d.len());
    }
    (
        parts.status.as_u16(),
        parts.headers,
        String::from_utf8(out).unwrap(),
    )
}

fn get(uri: &str, ua: &str) -> Request<()> {
    Request::builder()
        .uri(uri)
        .header("user-agent", ua)
        .body(())
        .unwrap()
}

/// The stored flow whose path is `path`, once it is recorded.
async fn flow_at(h: &Harness, path: &str) -> oxytalon_core::FlowDetail {
    for _ in 0..500 {
        let page = h
            .engine
            .query_flows(&format!("path={path}"), 1, None, false)
            .unwrap();
        if let Some(f) = page.flows.first() {
            return h.engine.get_flow(f.id, 0, 0).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no flow for {path}");
}

/// The next InterceptHeld event's item id.
async fn held(h: &mut Harness) -> u64 {
    loop {
        let e = tokio::time::timeout(WAIT, h.events.recv())
            .await
            .expect("a message is held")
            .unwrap();
        if let EventKind::InterceptHeld { id, .. } = e.kind {
            return id;
        }
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Let go of the engine and wait until the project can be opened again. Its
/// background workers hold it while they are at work, which on a busy
/// machine takes long, and the project stays locked until the last one has
/// let go.
pub(crate) async fn closed(e: Arc<Engine>, project: &Path) {
    let lock = oxytalon_core::lock_path(project);
    let weak = Arc::downgrade(&e);
    drop(e);
    for _ in 0..6000 {
        // Nobody holds it a moment before its files are closed.
        if weak.strong_count() == 0 {
            let file = std::fs::File::options().write(true).open(&lock).unwrap();
            if file.try_lock().is_ok() {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the engine is still in use");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rules_rewrite_http1_request_header_and_response_body() {
    let (origin, seen) = plain_origin().await;
    let h = start().await;
    add_rules(&h);
    let port = origin.port();
    let mut c = TcpStream::connect(h.proxy).await.unwrap();
    c.write_all(
        format!(
            "GET http://localhost:{port}/one HTTP/1.1\r\nHost: localhost:{port}\r\nUser-Agent: curl/8\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let (status, head, body) = read_response(&mut c).await;
    assert_eq!(status, 200);
    assert_eq!(body, "hello public! world /one");
    assert!(head.contains("Content-Length: 24\r\n"), "{head}");
    // Keep-alive still works after a changed response.
    c.write_all(
        format!("GET http://localhost:{port}/two HTTP/1.1\r\nHost: localhost:{port}\r\nUser-Agent: x\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    assert_eq!(read_response(&mut c).await.2, "hello public! world /two");

    let got = text(&seen.lock().unwrap()[0]);
    assert_eq!(
        got,
        format!("GET /one HTTP/1.1\r\nHost: localhost:{port}\r\nUser-Agent: oxytalon-test\r\n\r\n")
    );
    let f = flow_at(&h, "/one").await;
    assert!(text(&f.request.head.data).contains("User-Agent: oxytalon-test"));
    let orig = f.original_request.expect("original request kept");
    assert!(text(&orig.head.data).contains("User-Agent: curl/8"));
    assert_eq!(
        text(&f.response.unwrap().body.data),
        "hello public! world /one"
    );
    let orig = f.original_response.expect("original response kept");
    assert_eq!(text(&orig.body.data), "hello secret world /one");
    let hooks: Vec<_> = f
        .flow
        .hooks
        .iter()
        .map(|h| format!("{} {} {}", h.stage, h.action, h.direction))
        .collect();
    assert_eq!(
        hooks,
        [
            "match_replace modified request",
            "match_replace modified response"
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rules_rewrite_http2_request_header_and_response_body() {
    let (h2_origin, h2_seen) = tls_origin(b"h2").await;
    let (h1_origin, h1_seen) = tls_origin(b"http/1.1").await;
    let h = start().await;
    add_rules(&h);

    // HTTP/2 client to an HTTP/2 target.
    let send = h2_client(&h, h2_origin.port()).await;
    let (status, _, body) = fetch(&send, get("https://localhost/h2", "curl/8")).await;
    assert_eq!((status, body.as_str()), (200, "hello public! world /h2"));
    let seen = text(&h2_seen.lock().unwrap()[0]);
    assert!(seen.contains("user-agent: oxytalon-test\r\n"), "{seen}");
    let f = flow_at(&h, "/h2").await;
    assert!(text(&f.original_request.unwrap().head.data).contains("user-agent: curl/8"));
    assert!(text(&f.request.head.data).contains("user-agent: oxytalon-test"));
    assert_eq!(
        text(&f.original_response.unwrap().body.data),
        "hello secret world /h2"
    );

    // HTTP/2 client to an HTTP/1.1 target (translated).
    let send = h2_client(&h, h1_origin.port()).await;
    let (status, headers, body) = fetch(&send, get("https://localhost/h1", "curl/8")).await;
    assert_eq!((status, body.as_str()), (200, "hello public! world /h1"));
    assert_eq!(headers.get("content-length").unwrap(), "23");
    let seen = text(&h1_seen.lock().unwrap()[0]);
    assert!(seen.contains("user-agent: oxytalon-test\r\n"), "{seen}");
    let f = flow_at(&h, "/h1").await;
    // Sent to the target: HTTP/1.1 bytes. Sent to the client: the changed HTTP/2 response.
    assert!(text(&f.request.head.data).starts_with("GET /h1 HTTP/1.1\r\n"));
    let resp = f.response.unwrap();
    assert!(text(&resp.head.data).starts_with(":status: 200\r\n"));
    assert_eq!(text(&resp.body.data), "hello public! world /h1");
    let orig = f.original_response.unwrap();
    assert!(text(&orig.head.data).starts_with("HTTP/1.1 200 OK\r\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn intercept_forward_edit_and_drop() {
    let (origin, seen) = plain_origin().await;
    let mut h = start().await;
    let port = origin.port();
    h.engine
        .set_intercept(
            &me(),
            InterceptSettings {
                enabled: true,
                filter: Some("path:/held*".into()),
                responses: false,
                websockets: false,
            },
        )
        .unwrap();
    let proxy = h.proxy;
    let send = |path: &str| {
        let req = format!(
            "POST http://localhost:{port}{path} HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Length: 3\r\n\r\nabc"
        );
        tokio::spawn(async move {
            let mut c = TcpStream::connect(proxy).await.unwrap();
            c.write_all(req.as_bytes()).await.unwrap();
            read_response(&mut c).await
        })
    };

    // Not matching the filter: not held.
    let free = send("/free").await.unwrap();
    assert_eq!(free.0, 200);

    // Forward unchanged.
    let client = send("/held1");
    let id = held(&mut h).await;
    let item = h.engine.intercepted_item(id).unwrap();
    assert_eq!(item.direction, "request");
    assert_eq!(
        text(&item.raw),
        format!("POST /held1 HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Length: 3\r\n\r\nabc")
    );
    assert_eq!(h.engine.intercepted().len(), 1);
    h.engine
        .forward_intercepted(&me(), id, None, false)
        .unwrap();
    assert_eq!(client.await.unwrap().0, 200);
    assert_eq!(seen.lock().unwrap().last().unwrap(), &item.raw);

    // Forward edited: the target receives exactly the edited bytes.
    let client = send("/held2");
    let id = held(&mut h).await;
    let raw = text(&h.engine.intercepted_item(id).unwrap().raw)
        .replace("/held2", "/edited")
        .replace("abc", "a longer body");
    h.engine
        .forward_intercepted(&me(), id, Some(raw.clone().into_bytes()), true)
        .unwrap();
    let (status, _, body) = client.await.unwrap();
    assert_eq!((status, body.as_str()), (200, "hello secret world /edited"));
    let expected = raw.replace("Content-Length: 3", "Content-Length: 13");
    assert_eq!(text(seen.lock().unwrap().last().unwrap()), expected);
    let f = flow_at(&h, "/edited").await;
    let orig = f.original_request.expect("original kept");
    assert!(text(&orig.head.data).starts_with("POST /held2 "));
    assert_eq!(orig.body.data, b"abc");
    assert_eq!(
        text(&[f.request.head.data.clone(), f.request.body.data.clone()].concat()),
        expected
    );
    let hook = &f.flow.hooks[0];
    assert_eq!(
        (
            hook.stage.as_str(),
            hook.action.as_str(),
            hook.actor.clone()
        ),
        ("intercept", "forwarded_edited", Some(me()))
    );
    // Written when the flow is stored, with its id.
    let mut entry = None;
    for _ in 0..500 {
        entry = h
            .engine
            .audit(100)
            .unwrap()
            .into_iter()
            .find(|e| e.action == "intercept.forward_edited");
        if entry.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let entry = entry.expect("audited");
    assert_eq!(entry.actor, "user:tester");
    assert_eq!(entry.args["flow"], f.flow.id.0);

    // Drop: the client gets the proxy's answer, the target nothing.
    let before = seen.lock().unwrap().len();
    let client = send("/held3");
    let id = held(&mut h).await;
    h.engine.drop_intercepted(&me(), id).unwrap();
    let (status, head, body) = client.await.unwrap();
    assert_eq!(status, 403);
    assert!(head.contains("X-OxyTalon: dropped"), "{head}");
    assert!(
        body.contains("dropped by intercept (user:tester)"),
        "{body}"
    );
    assert_eq!(seen.lock().unwrap().len(), before);
    let f = flow_at(&h, "/held3").await;
    assert!(f.flow.error.unwrap().contains("dropped by intercept"));
    assert!(f.response.is_none());

    let actions: Vec<String> = h
        .engine
        .audit(100)
        .unwrap()
        .into_iter()
        .map(|e| e.action)
        .filter(|a| a.starts_with("intercept."))
        .collect();
    assert_eq!(
        actions,
        [
            "intercept.set",
            "intercept.forward",
            "intercept.forward_edited",
            "intercept.drop"
        ]
    );
    assert!(h.engine.verify_audit().is_ok());
    assert!(h.engine.intercepted().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn holding_does_not_block_other_connections_or_streams() {
    let (origin, _) = plain_origin().await;
    let (h2_origin, _) = tls_origin(b"h2").await;
    let mut h = start().await;
    h.engine
        .set_intercept(
            &me(),
            InterceptSettings {
                enabled: true,
                filter: Some("path:/hold".into()),
                responses: false,
                websockets: false,
            },
        )
        .unwrap();
    let port = origin.port();
    let request = move |path: &str| {
        format!("GET http://localhost:{port}{path} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n")
    };

    // HTTP/1.1: one connection is held, another goes through.
    let mut held_conn = TcpStream::connect(h.proxy).await.unwrap();
    held_conn
        .write_all(request("/hold").as_bytes())
        .await
        .unwrap();
    let first = held(&mut h).await;
    let mut other = TcpStream::connect(h.proxy).await.unwrap();
    other.write_all(request("/free").as_bytes()).await.unwrap();
    let (status, _, _) = tokio::time::timeout(WAIT, read_response(&mut other))
        .await
        .expect("not blocked by the held request");
    assert_eq!(status, 200);

    // HTTP/2: one stream is held, another on the same connection goes through.
    let send = h2_client(&h, h2_origin.port()).await;
    let s2 = send.clone();
    let held_stream =
        tokio::spawn(async move { fetch(&s2, get("https://localhost/hold", "t")).await });
    let second = held(&mut h).await;
    let (status, _, body) =
        tokio::time::timeout(WAIT, fetch(&send, get("https://localhost/free", "t")))
            .await
            .expect("not blocked by the held stream");
    assert_eq!((status, body.as_str()), (200, "hello secret world /free"));
    assert_eq!(h.engine.intercepted().len(), 2);

    // Turning intercept off forwards everything held, unchanged.
    h.engine
        .set_intercept(&me(), InterceptSettings::default())
        .unwrap();
    assert!(h.engine.intercepted().is_empty());
    let (status, _, body) = tokio::time::timeout(WAIT, read_response(&mut held_conn))
        .await
        .unwrap();
    assert_eq!((status, body.as_str()), (200, "hello secret world /hold"));
    let (status, _, _) = tokio::time::timeout(WAIT, held_stream)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, 200);
    assert_ne!(first, second);
    let f = flow_at(&h, "/hold").await;
    assert!(
        f.flow
            .hooks
            .iter()
            .any(|e| e.action == "forwarded" && e.actor == Some(me()))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stages_cannot_send_traffic_out_of_scope() {
    let (origin, seen) = plain_origin().await;
    let (h2_origin, h2_seen) = tls_origin(b"h2").await;
    let h = start().await;
    let port = origin.port();
    // A Host header rewrite, and an absolute-form target, towards a host
    // that resolves to the same in-scope address but is out of scope by name.
    let mut host = rule(
        RuleDirection::Request,
        RulePart::Header,
        Some("host"),
        MatchKind::Literal,
        "localhost",
        "internal-admin",
    );
    host.filter = Some("path:/vhost".into());
    h.engine.add_match_replace_rule(&me(), host).unwrap();
    let mut target = rule(
        RuleDirection::Request,
        RulePart::StartLine,
        None,
        MatchKind::Regex,
        "^GET /absolute",
        "GET http://internal-admin/absolute",
    );
    target.filter = Some("path:/absolute".into());
    h.engine.add_match_replace_rule(&me(), target).unwrap();
    let authority = rule(
        RuleDirection::Request,
        RulePart::StartLine,
        None,
        MatchKind::Regex,
        "^:authority: localhost",
        ":authority: internal-admin",
    );
    h.engine.add_match_replace_rule(&me(), authority).unwrap();

    for path in ["/vhost", "/absolute"] {
        let mut c = TcpStream::connect(h.proxy).await.unwrap();
        c.write_all(
            format!("GET http://localhost:{port}{path} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let (status, _, body) = read_response(&mut c).await;
        assert_eq!(status, 403, "{path}: {body}");
        assert!(body.contains("out of scope: internal-admin"), "{body}");
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "nothing reached the target"
    );

    let send = h2_client(&h, h2_origin.port()).await;
    let (status, _, body) = fetch(
        &send,
        get(&format!("https://localhost:{}/h2", h2_origin.port()), "t"),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("out of scope: internal-admin"), "{body}");
    assert!(h2_seen.lock().unwrap().is_empty());
    let f = flow_at(&h, "/h2").await;
    assert!(f.flow.error.unwrap().contains("out of scope"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn responses_can_be_held_and_a_stopping_daemon_forwards_held_messages() {
    let (origin, _) = plain_origin().await;
    let mut h = start().await;
    let port = origin.port();
    h.engine
        .set_intercept(
            &me(),
            InterceptSettings {
                enabled: true,
                filter: Some("path:/r*".into()),
                responses: true,
                websockets: false,
            },
        )
        .unwrap();
    let proxy = h.proxy;
    let send = move |path: &'static str| {
        tokio::spawn(async move {
            let mut c = TcpStream::connect(proxy).await.unwrap();
            c.write_all(
                format!(
                    "GET http://localhost:{port}{path} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            read_response(&mut c).await
        })
    };

    // The request, then the response, are held; the response is edited.
    let client = send("/resp");
    let id = held(&mut h).await;
    h.engine
        .forward_intercepted(&me(), id, None, false)
        .unwrap();
    let id = held(&mut h).await;
    let item = h.engine.intercepted_item(id).unwrap();
    assert_eq!(
        (item.direction.as_str(), item.status),
        ("response", Some(200))
    );
    let edited = text(&item.raw).replace("secret", "edited secret");
    h.engine
        .forward_intercepted(&me(), id, Some(edited.into_bytes()), true)
        .unwrap();
    let (status, _, body) = client.await.unwrap();
    assert_eq!(
        (status, body.as_str()),
        (200, "hello edited secret world /resp")
    );
    let f = flow_at(&h, "/resp").await;
    assert_eq!(
        text(&f.original_response.unwrap().body.data),
        "hello secret world /resp"
    );

    // Stopping the daemon forwards what is held, unchanged, before the proxy closes.
    let client = send("/r2");
    held(&mut h).await;
    h.engine.drain_intercept(&Origin::System).await;
    h.engine.shutting_down(&Origin::System);
    let (status, _, body) = tokio::time::timeout(WAIT, client).await.unwrap().unwrap();
    assert_eq!((status, body.as_str()), (200, "hello secret world /r2"));
    assert!(!h.engine.intercept_settings().enabled);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_response_to_one_request_is_held_when_asked() {
    use oxytalon_core::ForwardOptions;
    let (origin, _) = plain_origin().await;
    let (h2_origin, _) = tls_origin(b"h2").await;
    let mut h = start().await;
    let port = origin.port();
    // Requests only, and a filter no response can match.
    h.engine
        .set_intercept(
            &me(),
            InterceptSettings {
                enabled: true,
                filter: Some("path:/one* AND method=GET".into()),
                ..Default::default()
            },
        )
        .unwrap();
    let with = |edited: Option<Vec<u8>>| ForwardOptions {
        edited,
        hold_response: true,
        ..Default::default()
    };
    let get_line = |path: &str| {
        format!("GET http://localhost:{port}{path} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n")
    };

    let client = send_raw(h.proxy, get_line("/one"));
    let id = held(&mut h).await;
    let raw = text(&h.engine.intercepted_item(id).unwrap().raw);
    let edited = raw.replace("\r\n\r\n", "\r\nX-Edited: 1\r\n\r\n");
    h.engine
        .forward_intercepted_with(&me(), id, with(Some(edited.into_bytes())))
        .unwrap();
    let id = held(&mut h).await;
    let item = h.engine.intercepted_item(id).unwrap();
    assert_eq!(item.direction, "response");
    // A response has no response of its own, and stays held.
    let err = h
        .engine
        .forward_intercepted_with(&me(), id, with(None))
        .unwrap_err();
    assert_eq!(err.code, oxytalon_model::ErrorCode::InvalidArgument);
    let body = text(&item.raw).replace("secret", "changed");
    h.engine
        .forward_intercepted(&me(), id, Some(body.into_bytes()), true)
        .unwrap();
    assert_eq!(client.await.unwrap().2, "hello changed world /one");

    // Only that one: the next response passes.
    let client = send_raw(h.proxy, get_line("/one-more"));
    let id = held(&mut h).await;
    h.engine
        .forward_intercepted(&me(), id, None, false)
        .unwrap();
    assert_eq!(client.await.unwrap().0, 200);
    assert!(h.engine.intercepted().is_empty());

    // Switched off meanwhile: nothing waits for a decision nobody will take.
    let client = send_raw(h.proxy, get_line("/one-off"));
    let id = held(&mut h).await;
    h.engine
        .set_intercept(&me(), InterceptSettings::default())
        .unwrap();
    assert!(
        h.engine
            .forward_intercepted_with(&me(), id, with(None))
            .is_err()
    );
    assert_eq!(client.await.unwrap().0, 200);

    // HTTP/2.
    h.engine
        .set_intercept(
            &me(),
            InterceptSettings {
                enabled: true,
                filter: None,
                ..Default::default()
            },
        )
        .unwrap();
    let send = h2_client(&h, h2_origin.port()).await;
    let uri = format!("https://localhost:{}/two", h2_origin.port());
    let answer = tokio::spawn(async move { fetch(&send, get(&uri, "t")).await });
    let id = held(&mut h).await;
    h.engine
        .forward_intercepted_with(&me(), id, with(None))
        .unwrap();
    let id = held(&mut h).await;
    assert_eq!(h.engine.intercepted_item(id).unwrap().direction, "response");
    h.engine
        .forward_intercepted(&me(), id, None, false)
        .unwrap();
    assert_eq!(answer.await.unwrap().0, 200);

    let audit = h.engine.audit(50).unwrap();
    assert!(
        audit.iter().any(
            |a| a.action == "intercept.forward" && a.args.to_string().contains("hold_response")
        )
    );
}

/// Wait until something is held, or `quiet` passes with nothing held.
async fn held_within(h: &mut Harness, quiet: Duration) -> Option<u64> {
    let deadline = tokio::time::Instant::now() + quiet;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, h.events.recv()).await {
            Err(_) => return None,
            Ok(Ok(e)) => {
                if let EventKind::InterceptHeld { id, .. } = e.kind {
                    return Some(id);
                }
            }
            Ok(Err(_)) => return None,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interception_rules_choose_what_is_held() {
    use oxytalon_core::intercept_rules::{InterceptRule, InterceptRules, Join, RuleField};
    let (origin, _) = plain_origin().await;
    let mut h = start().await;
    let port = origin.port();
    let rules = h.engine.intercept_rules().unwrap();
    assert!(rules.defaults);
    h.engine
        .set_intercept(
            &me(),
            InterceptSettings {
                enabled: true,
                filter: None,
                responses: true,
                websockets: false,
            },
        )
        .unwrap();
    let proxy = h.proxy;
    let send = move |path: &'static str| {
        tokio::spawn(async move {
            let mut c = TcpStream::connect(proxy).await.unwrap();
            c.write_all(
                format!(
                    "GET http://localhost:{port}{path} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            read_response(&mut c).await
        })
    };
    let quiet = Duration::from_millis(600);

    // Defaults: a static file is neither held nor is its response.
    let (status, _, _) = tokio::time::timeout(WAIT, send("/logo.png"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, 200);
    assert!(held_within(&mut h, quiet).await.is_none());

    // A page is held, then its response (its request was held).
    let client = send("/page");
    let id = held(&mut h).await;
    assert_eq!(h.engine.intercepted_item(id).unwrap().direction, "request");
    h.engine
        .forward_intercepted(&me(), id, None, false)
        .unwrap();
    let id = held(&mut h).await;
    assert_eq!(h.engine.intercepted_item(id).unwrap().direction, "response");
    h.engine
        .forward_intercepted(&me(), id, None, false)
        .unwrap();
    assert_eq!(client.await.unwrap().0, 200);

    // New tables: hold only requests with parameters, every response; the
    // change applies at once.
    let row = |join, field, negate, cond: &str| InterceptRule {
        enabled: true,
        join,
        field,
        negate,
        condition: cond.into(),
    };
    let mut next = InterceptRules::defaults();
    next.request = vec![row(Join::And, RuleField::HasParams, false, "")];
    next.response = vec![row(Join::And, RuleField::Status, false, "^2")];
    h.engine.set_intercept_rules(&me(), next.clone()).unwrap();
    assert_eq!(h.engine.intercept_rules().unwrap().rules, next);
    // `/plain` has no parameters: only its response is held.
    let client = send("/plain");
    let id = held(&mut h).await;
    assert_eq!(h.engine.intercepted_item(id).unwrap().direction, "response");
    h.engine
        .forward_intercepted(&me(), id, None, false)
        .unwrap();
    assert_eq!(client.await.unwrap().0, 200);
    // `/q?a=1` has: request, then response.
    let client = send("/q?a=1");
    let id = held(&mut h).await;
    assert_eq!(h.engine.intercepted_item(id).unwrap().direction, "request");
    h.engine
        .forward_intercepted(&me(), id, None, false)
        .unwrap();
    let id = held(&mut h).await;
    h.engine
        .forward_intercepted(&me(), id, None, false)
        .unwrap();
    assert_eq!(client.await.unwrap().0, 200);

    // A bad table is refused and changes nothing.
    let mut bad = next.clone();
    bad.request
        .push(row(Join::Or, RuleField::Status, false, "200"));
    let err = h.engine.set_intercept_rules(&me(), bad).unwrap_err();
    assert!(err.message.contains("request rule 2"), "{}", err.message);
    assert_eq!(h.engine.intercept_rules().unwrap().rules, next);

    // Audited, with the rules.
    let audit = h.engine.audit(50).unwrap();
    assert!(
        audit.iter().any(|a| a.action == "intercept.rules.set"),
        "{audit:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn interception_rules_persist_and_restore_intercept_at_start() {
    use oxytalon_core::intercept_rules::{InterceptRules, OnStart};
    let dir = tempfile::tempdir().unwrap();
    let project: &Path = dir.path();
    drop(Store::create(project).unwrap());
    let open = || {
        Engine::open(
            project,
            SystemScopeSource::Fixed(SystemScope::Absent),
            Resolver::System,
            "test",
        )
        .unwrap()
    };
    let on = InterceptSettings {
        enabled: true,
        filter: Some("host:localhost".into()),
        responses: true,
        websockets: false,
    };

    // Off at start by default, even after it was on.
    let e = open();
    e.set_intercept(&me(), on.clone()).unwrap();
    closed(e, dir.path()).await;
    let e = open();
    assert!(!e.intercept_settings().enabled);

    // With on_start restore, the last settings come back; the rules persist.
    let mut rules = InterceptRules::defaults();
    rules.on_start = OnStart::Restore;
    rules.request.truncate(1);
    e.set_intercept_rules(&me(), rules.clone()).unwrap();
    e.set_intercept(&me(), on.clone()).unwrap();
    closed(e, dir.path()).await;
    let e = open();
    assert_eq!(e.intercept_settings(), on);
    let stored = e.intercept_rules().unwrap();
    assert!(!stored.defaults);
    assert_eq!(stored.rules, rules);
    let audit = e.audit(50).unwrap();
    assert!(
        audit.iter().any(|a| a.action == "intercept.restore"),
        "{audit:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_changes_interception_rules_only_with_approval() {
    use oxytalon_core::agent::{Action, Performed};
    use oxytalon_core::intercept_rules::InterceptRules;
    let h = start().await;
    let agent = Origin::Agent("icpt".into());
    let mut rules = InterceptRules::defaults();
    rules.request.clear();
    let r = h
        .engine
        .perform(&agent, Action::InterceptRulesSet(rules.clone()))
        .await
        .unwrap();
    let Performed::Pending(a) = r else {
        panic!("expected approval")
    };
    assert_eq!(a.action, "intercept.rules.set");
    assert!(a.summary.contains("requests: none"), "{}", a.summary);
    assert!(
        h.engine.intercept_rules().unwrap().defaults,
        "nothing changed yet"
    );
    let decided = h.engine.approve(&me(), a.id).await.unwrap();
    assert!(decided.outcome.unwrap().ok);
    assert_eq!(h.engine.intercept_rules().unwrap().rules, rules);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edited_forwards_get_their_length_and_head_end_fixed_unless_switched_off() {
    let (origin, seen) = plain_origin().await;
    let mut h = start().await;
    let port = origin.port();
    h.engine
        .set_intercept(
            &me(),
            InterceptSettings {
                enabled: true,
                filter: Some("path:/held*".into()),
                responses: false,
                websockets: false,
            },
        )
        .unwrap();
    let proxy = h.proxy;
    let send = |path: &str| {
        let req = format!(
            "POST http://localhost:{port}{path} HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Length: 3\r\n\r\nabc"
        );
        tokio::spawn(async move {
            let mut c = TcpStream::connect(proxy).await.unwrap();
            c.write_all(req.as_bytes()).await.unwrap();
            read_response(&mut c).await
        })
    };

    // Defaults: a raw edit forwarded without asking for it still gets the
    // new Content-Length, and the hook note says so.
    let client = send("/held1");
    let id = held(&mut h).await;
    let raw = text(&h.engine.intercepted_item(id).unwrap().raw).replace("abc", "abcdefgh");
    h.engine
        .forward_intercepted(&me(), id, Some(raw.clone().into_bytes()), false)
        .unwrap();
    assert_eq!(client.await.unwrap().0, 200);
    assert_eq!(
        text(seen.lock().unwrap().last().unwrap()),
        raw.replace("Content-Length: 3", "Content-Length: 8")
    );
    let f = flow_at(&h, "/held1").await;
    assert!(
        f.flow.hooks[0]
            .detail
            .as_deref()
            .unwrap()
            .contains("Content-Length updated"),
        "{:?}",
        f.flow.hooks
    );

    // A head typed without its empty line is ended (and as a GET, needs no length).
    let client = send("/held2");
    let id = held(&mut h).await;
    let typed = format!("GET /held2b HTTP/1.1\r\nHost: localhost:{port}");
    h.engine
        .forward_intercepted(&me(), id, Some(typed.clone().into_bytes()), false)
        .unwrap();
    assert_eq!(client.await.unwrap().0, 200);
    assert_eq!(
        text(seen.lock().unwrap().last().unwrap()),
        format!("{typed}\r\n\r\n")
    );

    // Switched off: the edit goes as typed, a wrong length included.
    let mut rules = h.engine.intercept_rules().unwrap().rules;
    rules.update_content_length = false;
    rules.fix_newlines = false;
    h.engine.set_intercept_rules(&me(), rules).unwrap();
    let client = send("/held3");
    let id = held(&mut h).await;
    let raw = text(&h.engine.intercepted_item(id).unwrap().raw).replace("abc", "abcd");
    h.engine
        .forward_intercepted(&me(), id, Some(raw.clone().into_bytes()), false)
        .unwrap();
    assert_eq!(client.await.unwrap().0, 200);
    // The origin read the three bytes the head announced.
    assert_eq!(
        text(seen.lock().unwrap().last().unwrap()),
        raw.replace("abcd", "abc")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parameter_rules_rewrite_query_and_form_with_the_length_following() {
    let (origin, seen) = plain_origin().await;
    let h = start().await;
    let mut value = rule(
        RuleDirection::Request,
        RulePart::ParamValue,
        None,
        MatchKind::Literal,
        "guest",
        "admin user",
    );
    value.name = "role".into();
    h.engine.add_match_replace_rule(&me(), value).unwrap();
    let drop_debug = rule(
        RuleDirection::Request,
        RulePart::ParamName,
        None,
        MatchKind::Regex,
        "^debug$",
        "",
    );
    h.engine.add_match_replace_rule(&me(), drop_debug).unwrap();
    let port = origin.port();
    let body = "role=guest&debug=1&n=%41";
    let mut c = TcpStream::connect(h.proxy).await.unwrap();
    c.write_all(
        format!(
            "POST http://localhost:{port}/p?role=guest&debug=0 HTTP/1.1\r\nHost: localhost:{port}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let (status, ..) = read_response(&mut c).await;
    assert_eq!(status, 200);
    let got = text(&seen.lock().unwrap()[0]);
    let sent = "role=admin+user&n=%41";
    assert_eq!(
        got,
        format!(
            "POST /p?role=admin+user HTTP/1.1\r\nHost: localhost:{port}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{sent}",
            sent.len()
        )
    );
    let f = flow_at(&h, "/p").await;
    let orig = f.original_request.expect("original request kept");
    assert_eq!(text(&orig.body.data), body);
}

/// Base64 JSON in a query, a form and a JSON body, decoded for the rules
/// after it and for Intercept.
fn decode(part: RulePart, pattern: &str, group: u32) -> RuleSpec {
    RuleSpec {
        update_content_length: true,
        transform: Some(oxytalon_store::RuleTransform {
            steps: vec!["d_base64".into()],
            group,
            restore: true,
            back: Vec::new(),
        }),
        ..rule(
            RuleDirection::Request,
            part,
            None,
            MatchKind::Regex,
            pattern,
            "",
        )
    }
}

/// Send raw bytes through the proxy and give the status and body back.
fn send_raw(proxy: SocketAddr, raw: String) -> tokio::task::JoinHandle<(u16, String, String)> {
    tokio::spawn(async move {
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(raw.as_bytes()).await.unwrap();
        read_response(&mut c).await
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decoded_values_are_plain_in_intercept_and_encoded_on_the_way_out() {
    let (origin, seen) = plain_origin().await;
    let mut h = start().await;
    let port = origin.port();
    for spec in [
        decode(RulePart::ParamValue, r"^eyJ[A-Za-z0-9+/]+={0,2}$", 0),
        decode(RulePart::Body, r#""(eyJ[A-Za-z0-9+/]+={0,2})""#, 1),
    ] {
        h.engine.add_match_replace_rule(&me(), spec).unwrap();
    }
    h.engine
        .set_intercept(
            &me(),
            InterceptSettings {
                enabled: true,
                filter: None,
                responses: false,
                websockets: false,
            },
        )
        .unwrap();
    // {"role":"user"}; the first without the padding an encoder would add.
    let q = "eyJyb2xlIjoidXNlciJ9";
    let raw = |path: &str| {
        let body = format!(r#"{{"data":"{q}","n":1}}"#);
        format!(
            "POST http://localhost:{port}{path}?d={q}&x=1 HTTP/1.1\r\nHost: localhost:{port}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };

    // Forwarded as held: the target gets the bytes the client sent, and the
    // flow does not count as changed.
    let client = send_raw(h.proxy, raw("/same"));
    let id = held(&mut h).await;
    let item = text(&h.engine.intercepted_item(id).unwrap().raw);
    assert!(
        item.contains(
            r#"?d=<@urlencode_plus><@base64>{"role":"user"}</@base64></@urlencode_plus>&x=1 HTTP"#
        ),
        "{item}"
    );
    assert!(
        item.contains(r#"{"data":"<@base64>{"role":"user"}</@base64>","n":1}"#),
        "{item}"
    );
    h.engine
        .forward_intercepted(&me(), id, None, false)
        .unwrap();
    assert_eq!(client.await.unwrap().0, 200);
    let sent = raw("/same").replace(&format!("http://localhost:{port}/"), "/");
    assert_eq!(text(seen.lock().unwrap().last().unwrap()), sent);
    let f = flow_at(&h, "/same").await;
    assert!(f.original_request.is_none());
    let actions: Vec<_> = f.flow.hooks.iter().map(|k| k.action.as_str()).collect();
    assert_eq!(
        actions,
        ["modified", "forwarded", "restored"],
        "{:?}",
        f.flow.hooks
    );

    // Edited as plain text: encoded again, with the length right.
    let client = send_raw(h.proxy, raw("/edit"));
    let id = held(&mut h).await;
    let edit = text(&h.engine.intercepted_item(id).unwrap().raw)
        .replace(r#"{"role":"user"}"#, r#"{"role":"admin & co"}"#);
    h.engine
        .forward_intercepted(&me(), id, Some(edit.into_bytes()), true)
        .unwrap();
    assert_eq!(client.await.unwrap().0, 200);
    let got = text(seen.lock().unwrap().last().unwrap());
    // {"role":"admin & co"}
    let new = "eyJyb2xlIjoiYWRtaW4gJiBjbyJ9";
    let body = format!(r#"{{"data":"{new}","n":1}}"#);
    assert!(
        got.starts_with(&format!("POST /edit?d={new}&x=1 HTTP/1.1\r\n")),
        "{got}"
    );
    assert!(
        got.contains(&format!("Content-Length: {}\r\n", body.len())),
        "{got}"
    );
    assert!(got.ends_with(&body), "{got}");

    // An edit that breaks the tags is not sent.
    let before = seen.lock().unwrap().len();
    let client = send_raw(h.proxy, raw("/broken"));
    let id = held(&mut h).await;
    let edit = text(&h.engine.intercepted_item(id).unwrap().raw).replace("</@base64>", "");
    h.engine
        .forward_intercepted(&me(), id, Some(edit.into_bytes()), true)
        .unwrap();
    let (status, _, why) = client.await.unwrap();
    assert_ne!(status, 200);
    assert!(why.contains("could not be encoded again"), "{why}");
    assert_eq!(seen.lock().unwrap().len(), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn later_rules_work_on_decoded_text_and_workflows_undo_an_apps_own_encoding() {
    let (origin, seen) = plain_origin().await;
    let h = start().await;
    let port = origin.port();
    // The app's own scheme: base64 of the text turned around.
    for (name, code) in [
        ("app-open", "input.split('').reverse().join('')"),
        ("app-close", "input.split('').reverse().join('')"),
    ] {
        h.engine
            .save_workflow(
                &me(),
                &serde_json::from_value(serde_json::json!({
                    "name": name, "max_sends": 0,
                    "steps": [
                        { "op": "javascript", "code": code, "input": "{{payload}}", "into": "out" },
                        { "op": "output", "value": "{{out}}" }
                    ]
                }))
                .unwrap(),
            )
            .unwrap();
    }
    let mut open = decode(RulePart::ParamValue, "^[A-Za-z0-9+/]{8,}={0,2}$", 0);
    open.transform = Some(oxytalon_store::RuleTransform {
        steps: vec!["d_base64".into(), "workflow(app-open)".into()],
        group: 0,
        restore: true,
        back: vec!["workflow(app-close)".into(), "base64".into()],
    });
    // A workflow that is not there is refused when the rule is added.
    let mut missing = open.clone();
    missing.transform.as_mut().unwrap().steps[1] = "workflow(nope)".into();
    let e = h.engine.add_match_replace_rule(&me(), missing).unwrap_err();
    assert!(e.message.contains("nope"), "{e}");
    h.engine.add_match_replace_rule(&me(), open).unwrap();
    h.engine
        .add_match_replace_rule(
            &me(),
            rule(
                RuleDirection::Request,
                RulePart::ParamValue,
                None,
                MatchKind::Literal,
                "role=user",
                "role=root",
            ),
        )
        .unwrap();
    // "role=user;id=7" reversed, in base64; `q` is not touched.
    let raw = format!(
        "GET http://localhost:{port}/w?t=Nz1kaTtyZXN1PWVsb3I%3D&q=a%20b HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"
    );
    assert_eq!(send_raw(h.proxy, raw).await.unwrap().0, 200);
    let got = text(seen.lock().unwrap().last().unwrap());
    // "role=root;id=7" reversed, in base64.
    assert!(
        got.starts_with("GET /w?t=Nz1kaTt0b29yPWVsb3I%3D&q=a%20b HTTP/1.1\r\n"),
        "{got}"
    );
    // The transform module off: the value goes out as it came.
    h.engine
        .set_module_enabled(&me(), "transform", false)
        .unwrap();
    let raw = format!(
        "GET http://localhost:{port}/off?t=Nz1kaTtyZXN1PWVsb3I%3D HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"
    );
    assert_eq!(send_raw(h.proxy, raw).await.unwrap().0, 200);
    let got = text(seen.lock().unwrap().last().unwrap());
    assert!(
        got.starts_with("GET /off?t=Nz1kaTtyZXN1PWVsb3I%3D HTTP"),
        "{got}"
    );
    let f = flow_at(&h, "/off").await;
    assert_eq!(f.flow.hooks[0].action, "not_transformed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rule_is_tried_on_a_stored_flow() {
    let (origin, seen) = plain_origin().await;
    let h = start().await;
    let port = origin.port();
    let raw = format!(
        "GET http://localhost:{port}/t?d=eyJhIjoxfQ&e=eyJhIjoxfQ%3D%3D HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"
    );
    assert_eq!(send_raw(h.proxy, raw).await.unwrap().0, 200);
    let id = flow_at(&h, "/t").await.flow.id.0;
    let padded = decode(RulePart::ParamValue, r"^eyJ[A-Za-z0-9+/]+==$", 0);
    let t = h.engine.test_match_replace_rule(&padded, id).unwrap();
    assert!(t.changed);
    assert_eq!((t.decoded, t.encodes_the_same), (1, Some(true)));
    assert!(text(&t.head).contains(r#"<@base64>{"a":1}</@base64>"#));
    // Without padding it does not encode to the same bytes, and says so.
    let any = decode(RulePart::ParamValue, r"^eyJ[A-Za-z0-9+/]+={0,2}$", 0);
    let t = h.engine.test_match_replace_rule(&any, id).unwrap();
    assert_eq!((t.decoded, t.encodes_the_same), (2, Some(false)));
    assert!(!t.notes.is_empty());
    // A filter that leaves the flow out.
    let mut filtered = any;
    filtered.filter = Some("host:other.test".into());
    let t = h.engine.test_match_replace_rule(&filtered, id).unwrap();
    assert!(!t.changed && t.notes[0].contains("filter"));
    // Nothing was stored or sent.
    assert!(h.engine.match_replace_rules().unwrap().is_empty());
    assert_eq!(seen.lock().unwrap().len(), 1);
}

/// "Don't intercept this", and releasing several held messages at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_or_type_is_left_alone_and_several_messages_are_released() {
    use oxytalon_core::agent::{Action, Performed};
    use oxytalon_core::intercept_rules::Skip;
    let (origin, seen) = plain_origin().await;
    let mut h = start().await;
    let port = origin.port();
    let on = InterceptSettings {
        enabled: true,
        filter: None,
        responses: false,
        websockets: false,
    };
    h.engine.set_intercept(&me(), on).unwrap();
    let proxy = h.proxy;
    let send = |host: &str, path: &str| {
        let req = format!("GET http://{host}:{port}{path} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
        tokio::spawn(async move {
            let mut c = TcpStream::connect(proxy).await.unwrap();
            c.write_all(req.as_bytes()).await.unwrap();
            read_response(&mut c).await
        })
    };
    let rules_set = |h: &Harness| {
        let log = h.engine.audit(100).unwrap();
        log.iter()
            .filter(|a| a.action == "intercept.rules.set")
            .count()
    };

    // Three are held; two are forwarded with an id that is long gone.
    let mut clients = Vec::new();
    let mut ids = Vec::new();
    for path in ["/one", "/two", "/three.report"] {
        clients.push(send("localhost", path));
        ids.push(held(&mut h).await);
    }
    let r = h
        .engine
        .release_intercepted(&me(), &[ids[0], 9999, ids[1]], false)
        .unwrap();
    assert_eq!((r.released, r.gone), (vec![ids[0], ids[1]], vec![9999]));
    let third = clients.pop().unwrap();
    for c in clients {
        assert_eq!(c.await.unwrap().0, 200);
    }
    // An agent drops the third only once a person agrees.
    let agent = Origin::Agent("icpt".into());
    let drop_it = Action::InterceptRelease {
        ids: vec![ids[2]],
        drop: true,
    };
    let Performed::Pending(a) = h.engine.perform(&agent, drop_it).await.unwrap() else {
        panic!("expected approval")
    };
    assert!(h.engine.intercepted_item(ids[2]).is_ok(), "still held");
    assert!(
        h.engine
            .approve(&me(), a.id)
            .await
            .unwrap()
            .outcome
            .unwrap()
            .ok
    );
    assert_eq!(third.await.unwrap().0, 403);
    assert_eq!(seen.lock().unwrap().len(), 2, "the dropped one never left");
    let log = h.engine.audit(100).unwrap();
    let count = |action: &str| log.iter().filter(|a| a.action == action).count();
    assert_eq!(
        (count("intercept.forward"), count("intercept.drop")),
        (2, 1)
    );

    // A file type is left alone; other requests of the host are held.
    let ext = Skip::FileExtension("report".into());
    h.engine.skip_intercept(&me(), &ext).unwrap();
    assert_eq!(send("localhost", "/a.report").await.unwrap().0, 200);
    let client = send("localhost", "/four");
    let id = held(&mut h).await;
    let target = h.engine.intercepted_item(id).unwrap().target;
    assert!(target.ends_with("/four"), "{target}");
    h.engine.release_intercepted(&me(), &[id], false).unwrap();
    assert_eq!(client.await.unwrap().0, 200);
    // The same again writes nothing.
    let before = rules_set(&h);
    h.engine.skip_intercept(&me(), &ext).unwrap();
    assert_eq!(rules_set(&h), before);

    // A host, by an agent: only with approval.
    let skip = Action::InterceptSkip(Skip::Host("localhost".into()));
    let Performed::Pending(a) = h.engine.perform(&agent, skip).await.unwrap() else {
        panic!("expected approval")
    };
    assert_eq!(rules_set(&h), before, "nothing changed yet");
    let done = h.engine.approve(&me(), a.id).await.unwrap();
    assert!(done.outcome.unwrap().ok);
    assert_eq!(send("localhost", "/five").await.unwrap().0, 200);

    // What is no host and no extension is refused.
    for bad in ["", "a b", "x/y"] {
        assert!(
            h.engine
                .skip_intercept(&me(), &Skip::Host(bad.into()))
                .is_err()
        );
        let ext = Skip::FileExtension(bad.into());
        assert!(h.engine.skip_intercept(&me(), &ext).is_err());
    }
}
