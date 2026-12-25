//! HTTP/2 interception end to end over real sockets: an `h2` client through
//! CONNECT to an HTTP/2 origin and to an HTTP/1.1-only origin, per-stream
//! scope refusals, resets, and an HTTP/1.1 client on the same proxy.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use h2::Reason;
use h2::client::SendRequest;
use http::{Request, Response};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{HttpVersion, NewFlow, Origin, Scheme, Scope, ScopeLayers};
use oxytalon_net::{Connector, Resolver};
use oxytalon_proxy::{CertificateAuthority, FlowSink, Proxy, ProxyConfig};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

#[derive(Default)]
struct Sink(Mutex<Vec<NewFlow>>, Mutex<Vec<(String, Option<String>)>>);
impl FlowSink for Sink {
    fn record(&self, flow: NewFlow, label: Option<String>) {
        let target = flow.target.clone();
        self.1.lock().unwrap().push((target, label));
        self.0.lock().unwrap().push(flow);
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A TLS acceptor with a certificate from a CA the proxy does not trust.
fn origin_acceptor(alpn: &[&[u8]]) -> (tokio_rustls::TlsAcceptor, tempfile::TempDir) {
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

/// An HTTP/2-only origin. Answers `METHOD PATH body=N authority=A`;
/// `/big` answers 300 000 bytes, `/slow` never answers, `/reset` resets.
async fn h2_origin() -> SocketAddr {
    let (acceptor, dir) = origin_acceptor(&[b"h2"]);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let _dir = dir;
        while let Ok((s, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let tls = acceptor.accept(s).await.unwrap();
                assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
                let mut conn = h2::server::handshake(tls).await.unwrap();
                while let Some(Ok((req, respond))) = conn.accept().await {
                    tokio::spawn(h2_answer(req, respond));
                }
            });
        }
    });
    addr
}

async fn h2_answer(req: Request<h2::RecvStream>, mut respond: h2::server::SendResponse<Bytes>) {
    let (parts, mut body) = req.into_parts();
    let path = parts.uri.path().to_string();
    match path.as_str() {
        "/slow" => {
            tokio::time::sleep(Duration::from_secs(60)).await;
            return;
        }
        "/reset" => {
            respond.send_reset(Reason::REFUSED_STREAM);
            return;
        }
        _ => {}
    }
    let mut n = 0;
    while let Some(Ok(d)) = body.data().await {
        n += d.len();
        let _ = body.flow_control().release_capacity(d.len());
    }
    if path == "/grpc" {
        // A gRPC-shaped exchange: the status comes in trailers, after the
        // body, and the request's own trailer is echoed in them.
        let got = body.trailers().await.ok().flatten().unwrap_or_default();
        let resp = Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let mut s = respond.send_response(resp, false).unwrap();
        s.send_data(Bytes::from_static(b"\0\0\0\0\x02\x08\x01"), false)
            .unwrap();
        let mut t = http::HeaderMap::new();
        t.insert("grpc-status", "0".parse().unwrap());
        t.insert("grpc-message", "ok".parse().unwrap());
        if let Some(v) = got.get("x-request-trailer") {
            t.insert("x-echo", v.clone());
        }
        s.send_trailers(t).unwrap();
        return;
    }
    let mut text = format!(
        "{} {path} body={n} authority={}",
        parts.method,
        parts.uri.authority().map_or("-", |a| a.as_str())
    );
    if parts.headers.contains_key(oxytalon_proxy::PAGE_LABEL) {
        text.push_str(" LABELLED");
    }
    let payload = if path == "/big" {
        Bytes::from(vec![b'z'; 300_000])
    } else {
        Bytes::from(text)
    };
    let resp = Response::builder()
        .status(200)
        .header("x-origin", "h2")
        .body(())
        .unwrap();
    let mut s = respond.send_response(resp, false).unwrap();
    s.send_data(payload, true).unwrap();
}

/// An HTTP/1.1-only TLS origin. Answers `METHOD TARGET host=H te=T body=DECODED`
/// with Content-Length, or chunked for targets containing `chunked`.
async fn h1_origin() -> SocketAddr {
    let (acceptor, dir) = origin_acceptor(&[b"http/1.1"]);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let _dir = dir;
        while let Ok((s, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(s).await {
                    h1_serve(tls).await;
                }
            });
        }
    });
    addr
}

async fn h1_serve<S: AsyncRead + AsyncWrite + Unpin>(mut s: S) {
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
        let mut decoded = Vec::new();
        oxytalon_http::BodyDecoder::new(framing)
            .feed(&wire, Some(&mut decoded))
            .unwrap();
        let target = String::from_utf8_lossy(head.target()).into_owned();
        let text = format!(
            "{} {target} host={} te={} body={}",
            String::from_utf8_lossy(head.method()),
            String::from_utf8_lossy(&head.header_value("host").unwrap_or_default()),
            String::from_utf8_lossy(&head.header_value("transfer-encoding").unwrap_or_default()),
            String::from_utf8_lossy(&decoded),
        );
        let resp = if target.contains("chunked") {
            let (a, b) = text.split_at(text.len() / 2);
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\nX-Origin: h1\r\n\r\n{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
                a.len(),
                b.len()
            )
        } else {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Origin: h1\r\n\r\n{text}",
                text.len()
            )
        };
        if s.write_all(resp.as_bytes()).await.is_err() {
            return;
        }
    }
}

struct Harness {
    proxy: SocketAddr,
    ca: Arc<CertificateAuthority>,
    sink: Arc<Sink>,
    _dir: tempfile::TempDir,
}

async fn start(engagement: &str, capture_limit: usize) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let ca = Arc::new(CertificateAuthority::load_or_create(dir.path()).unwrap());
    let scope: Scope = serde_json::from_str(engagement).unwrap();
    let layers = ScopeLayers {
        system: SystemScope::Absent,
        engagement: Some(scope),
        working: None,
    };
    let (_tx, rx) = watch::channel(Arc::new(layers));
    let resolver = Resolver::Static(
        [
            ("localhost".to_string(), vec!["127.0.0.1".parse().unwrap()]),
            (
                "internal-admin".to_string(),
                vec!["127.0.0.1".parse().unwrap()],
            ),
        ]
        .into(),
    );
    let sink = Arc::new(Sink::default());
    let config = ProxyConfig {
        capture_limit,
        ..ProxyConfig::default()
    };
    let proxy = Proxy::new(
        ca.clone(),
        Connector::new(rx, resolver),
        sink.clone(),
        config,
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _tx = _tx;
        proxy.serve(listener, std::future::pending()).await
    });
    Harness {
        proxy: addr,
        ca,
        sink,
        _dir: dir,
    }
}

fn allow_local(port: u16) -> String {
    format!(r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#)
}

/// CONNECT through the proxy and complete TLS, trusting only the project CA.
async fn tunnel(
    h: &Harness,
    port: u16,
    alpn: &[&[u8]],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut c = TcpStream::connect(h.proxy).await.unwrap();
    c.write_all(
        format!("CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = [0u8; 39];
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"HTTP/1.1 200 Connection established\r\n\r\n");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(h.ca.cert_der().clone()).unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), c)
        .await
        .expect("minted leaf is trusted")
}

async fn h2_client(h: &Harness, port: u16) -> SendRequest<Bytes> {
    let tls = tunnel(h, port, &[b"h2", b"http/1.1"]).await;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(&b"h2"[..]),
        "proxy prefers h2"
    );
    let (send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    send
}

/// Send a request (with an optional body) and read the whole response.
async fn fetch(
    send: &SendRequest<Bytes>,
    req: Request<()>,
    body: Option<Bytes>,
) -> (u16, http::HeaderMap, Vec<u8>) {
    let mut send = send.clone().ready().await.unwrap();
    let (resp, mut stream) = send.send_request(req, body.is_none()).unwrap();
    if let Some(b) = body {
        stream.send_data(b, true).unwrap();
    }
    let (parts, mut body) = resp.await.unwrap().into_parts();
    let mut out = Vec::new();
    while let Some(d) = body.data().await {
        let d = d.unwrap();
        out.extend_from_slice(&d);
        let _ = body.flow_control().release_capacity(d.len());
    }
    (parts.status.as_u16(), parts.headers, out)
}

fn get(uri: &str) -> Request<()> {
    Request::builder().uri(uri).body(()).unwrap()
}

/// Flows are recorded when a stream finishes, just after the client sees its end.
async fn flows_of(h: &Harness, n: usize) -> Vec<NewFlow> {
    for _ in 0..200 {
        let flows = h.sink.0.lock().unwrap().clone();
        if flows.len() >= n {
            return flows;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("expected {n} flows, got {:#?}", h.sink.0.lock().unwrap());
}

fn by_target<'a>(flows: &'a [NewFlow], target: &str) -> &'a NewFlow {
    flows.iter().find(|f| f.target == target).unwrap()
}

#[tokio::test]
async fn h2_client_to_h2_origin() {
    let origin = h2_origin().await;
    let port = origin.port();
    let h = start(&allow_local(port), 100_000).await;
    let send = h2_client(&h, port).await;
    let base = format!("https://localhost:{port}");

    // Several concurrent streams on one connection, including a POST with a
    // body larger than the default windows and a large response.
    let post_body = Bytes::from(vec![b'p'; 200_000]);
    let post = Request::builder()
        .method("POST")
        .uri(format!("{base}/upload"))
        .header("content-type", "application/octet-stream")
        // A linked browser's label is for the proxy only: the origin says so
        // if it gets one, and no flow holds it.
        .header(oxytalon_proxy::PAGE_LABEL, "t-1")
        .header(oxytalon_proxy::PAGE_LABEL, "t-2")
        .body(())
        .unwrap();
    let mut tasks = Vec::new();
    for i in 0..5 {
        let (s, uri) = (send.clone(), format!("{base}/get/{i}?q={i}"));
        tasks.push(tokio::spawn(
            async move { fetch(&s, get(&uri), None).await },
        ));
    }
    let s = send.clone();
    tasks.push(tokio::spawn(async move {
        fetch(&s, post, Some(post_body)).await
    }));
    let s = send.clone();
    let big = get(&format!("{base}/big"));
    tasks.push(tokio::spawn(async move { fetch(&s, big, None).await }));

    let mut results = Vec::new();
    for t in tasks {
        results.push(t.await.unwrap());
    }
    for (i, (status, headers, body)) in results[..5].iter().enumerate() {
        assert_eq!(*status, 200);
        assert_eq!(headers["x-origin"], "h2");
        assert_eq!(
            String::from_utf8_lossy(body),
            format!("GET /get/{i} body=0 authority=localhost:{port}")
        );
    }
    assert_eq!(
        String::from_utf8_lossy(&results[5].2),
        format!("POST /upload body=200000 authority=localhost:{port}")
    );
    assert_eq!(results[6].2.len(), 300_000);

    let flows = flows_of(&h, 7).await;
    assert_eq!(flows.len(), 7);
    for f in &flows {
        assert_eq!(f.http_version, HttpVersion::Http2);
        assert_eq!((f.origin.clone(), f.scheme), (Origin::Proxy, Scheme::Https));
        assert_eq!(
            (f.host.as_str(), f.port, f.status),
            ("localhost", port, Some(200))
        );
        assert_eq!(f.ip, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(f.tls.as_ref().unwrap().alpn.as_deref(), Some("h2"));
        assert!(f.error.is_none(), "{:?}", f.error);
    }
    let f = by_target(&flows, "/get/3?q=3");
    let head = String::from_utf8(f.request.head.clone()).unwrap();
    assert!(
        head.starts_with(&format!(
            ":method: GET\r\n:scheme: https\r\n:authority: localhost:{port}\r\n:path: /get/3?q=3\r\n"
        )),
        "{head}"
    );
    let resp = f.response.as_ref().unwrap();
    assert!(resp.head.starts_with(b":status: 200\r\nx-origin: h2\r\n"));
    assert_eq!(
        String::from_utf8_lossy(&resp.body),
        format!("GET /get/3 body=0 authority=localhost:{port}")
    );

    let f = by_target(&flows, "/upload");
    assert_eq!(f.method, "POST");
    let head = String::from_utf8_lossy(&f.request.head);
    assert!(!head.contains(oxytalon_proxy::PAGE_LABEL), "{head}");
    for (target, label) in h.sink.1.lock().unwrap().iter() {
        let want = (target == "/upload").then_some("t-1");
        assert_eq!(label.as_deref(), want, "{target}");
    }
    assert_eq!(f.request.body.len(), 100_000, "capped at the capture limit");
    assert!(f.request.body_truncated);
    let f = by_target(&flows, "/big");
    let resp = f.response.as_ref().unwrap();
    assert_eq!((resp.body.len(), resp.body_truncated), (100_000, true));
}

#[tokio::test]
async fn h2_client_to_h1_origin_is_translated() {
    let origin = h1_origin().await;
    let port = origin.port();
    let h = start(&allow_local(port), 1 << 20).await;
    let send = h2_client(&h, port).await;
    let base = format!("https://localhost:{port}");

    let (status, headers, body) = fetch(
        &send,
        Request::builder()
            .uri(format!("{base}/a?x=1"))
            .header("cookie", "a=1")
            .header("cookie", "b=2")
            .body(())
            .unwrap(),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(headers["x-origin"], "h1");
    assert_eq!(
        String::from_utf8_lossy(&body),
        format!("GET /a?x=1 host=localhost:{port} te= body=")
    );

    // A body without Content-Length goes out chunked; one with it goes as is.
    // Concurrent streams use separate HTTP/1.1 connections.
    let chunked = Request::builder()
        .method("POST")
        .uri(format!("{base}/chunked-response"))
        .body(())
        .unwrap();
    let sized = Request::builder()
        .method("PUT")
        .uri(format!("{base}/sized"))
        .header("content-length", "5")
        .body(())
        .unwrap();
    let (a, b) = tokio::join!(
        fetch(&send, chunked, Some(Bytes::from_static(b"hello world"))),
        fetch(&send, sized, Some(Bytes::from_static(b"12345"))),
    );
    assert_eq!(
        String::from_utf8_lossy(&a.2),
        format!("POST /chunked-response host=localhost:{port} te=chunked body=hello world")
    );
    assert!(
        !a.1.contains_key("transfer-encoding"),
        "hop-by-hop header removed"
    );
    assert_eq!(
        String::from_utf8_lossy(&b.2),
        format!("PUT /sized host=localhost:{port} te= body=12345")
    );

    let flows = flows_of(&h, 3).await;
    for f in &flows {
        assert_eq!(f.http_version, HttpVersion::Http2);
        assert_eq!(f.status, Some(200));
        assert_eq!(f.tls.as_ref().unwrap().alpn.as_deref(), Some("http/1.1"));
    }
    // The capture is what the HTTP/1.1 target saw.
    let f = by_target(&flows, "/a?x=1");
    assert_eq!(
        String::from_utf8_lossy(&f.request.head),
        format!("GET /a?x=1 HTTP/1.1\r\nhost: localhost:{port}\r\ncookie: a=1; b=2\r\n\r\n")
    );
    let f = by_target(&flows, "/chunked-response");
    assert!(
        f.request
            .head
            .ends_with(b"transfer-encoding: chunked\r\n\r\n")
    );
    assert_eq!(f.request.body, b"b\r\nhello world\r\n0\r\n\r\n");
    let resp = f.response.as_ref().unwrap();
    assert!(
        resp.head
            .starts_with(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked")
    );
    assert!(
        resp.body.ends_with(b"\r\n0\r\n\r\n"),
        "wire body, framing kept"
    );
    let f = by_target(&flows, "/sized");
    assert_eq!(f.request.body, b"12345");

    // An HTTP/1.1 client through the same proxy still gets HTTP/1.1.
    let mut tls = tunnel(&h, port, &[b"http/1.1"]).await;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    tls.write_all(b"GET /h1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buf = bytes::BytesMut::new();
    let head = oxytalon_http::io::read_response_head(&mut tls, &mut buf, Default::default())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(head.status(), 200);
    let all = flows_of(&h, 4).await;
    assert_eq!(all.last().unwrap().http_version, HttpVersion::Http11);
}

#[tokio::test]
async fn out_of_scope_stream_is_refused_while_others_continue() {
    let origin = h2_origin().await;
    let port = origin.port();
    // Only `localhost` is in scope, and not under /secret.
    let h = start(
        &format!(
            r#"{{"allow":[{{"host":"localhost","cidr":"127.0.0.1/32","ports":["{port}"]}}],"deny":[{{"cidr":"127.0.0.1/32","path":"/secret"}}]}}"#
        ),
        1 << 20,
    )
    .await;
    let send = h2_client(&h, port).await;
    let base = format!("https://localhost:{port}");
    let (ok, path, authority) = tokio::join!(
        fetch(&send, get(&format!("{base}/ok")), None),
        fetch(
            &send,
            Request::builder()
                .method("POST")
                .uri(format!("{base}/secret"))
                .header("authorization", "Bearer s3cret")
                .body(())
                .unwrap(),
            Some(Bytes::from_static(b"secret body")),
        ),
        fetch(&send, get(&format!("https://internal-admin:{port}/")), None),
    );
    assert_eq!(ok.0, 200);
    assert_eq!(path.0, 403);
    assert_eq!(path.1["x-oxytalon"], "refused");
    assert!(String::from_utf8_lossy(&path.2).contains("out of scope"));
    assert_eq!(authority.0, 403);
    assert!(String::from_utf8_lossy(&authority.2).contains("internal-admin"));

    // The connection is still usable.
    assert_eq!(
        fetch(&send, get(&format!("{base}/again")), None).await.0,
        200
    );

    let flows = flows_of(&h, 4).await;
    assert_eq!(flows.len(), 4);
    for target in ["/secret", "/"] {
        let f = by_target(&flows, target);
        assert!(
            f.error.as_deref().unwrap().contains("out of scope"),
            "{f:?}"
        );
        assert!(f.response.is_none());
        assert_eq!(f.http_version, HttpVersion::Http2);
        // Only the pseudo-headers are kept: no headers, no body.
        let head = String::from_utf8_lossy(&f.request.head);
        assert!(head.starts_with(":method: "), "{head}");
        assert!(head.lines().all(|l| l.starts_with(':')), "{head}");
        assert!(f.request.body.is_empty(), "{f:?}");
    }
    assert!(
        !String::from_utf8_lossy(&by_target(&flows, "/secret").request.head).contains("s3cret")
    );
    assert!(by_target(&flows, "/ok").error.is_none());
}

#[tokio::test]
async fn resets_are_recorded_and_upstream_failures_are_502() {
    let origin = h2_origin().await;
    let port = origin.port();
    let h = start(&allow_local(port), 1 << 20).await;
    let send = h2_client(&h, port).await;
    let base = format!("https://localhost:{port}");

    // The target resets the stream: the client gets a 502.
    let (status, _, body) = fetch(&send, get(&format!("{base}/reset")), None).await;
    assert_eq!(status, 502, "{}", String::from_utf8_lossy(&body));

    // The client gives up on a stream: the flow records the reset.
    let mut s = send.clone().ready().await.unwrap();
    let (resp, _stream) = s.send_request(get(&format!("{base}/slow")), true).unwrap();
    let _ = tokio::time::timeout(Duration::from_millis(200), resp).await;
    drop(_stream);
    let flows = flows_of(&h, 2).await;
    let f = by_target(&flows, "/reset");
    assert!(f.error.as_deref().unwrap().contains("target"), "{f:?}");
    let f = by_target(&flows, "/slow");
    assert!(f.error.as_deref().unwrap().contains("client"), "{f:?}");

    // Other streams are unaffected.
    assert_eq!(
        fetch(&send, get(&format!("{base}/fine")), None).await.0,
        200
    );
}

#[tokio::test]
async fn h2_target_unreachable_is_502() {
    // In scope, but nothing listens there.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let h = start(&allow_local(port), 1 << 20).await;
    let send = h2_client(&h, port).await;
    let (status, _, _) = fetch(&send, get(&format!("https://localhost:{port}/")), None).await;
    assert_eq!(status, 502);
    let flows = flows_of(&h, 1).await;
    assert!(flows[0].error.is_some());
}

#[tokio::test]
async fn http2_trailers_are_captured_both_ways() {
    let origin = h2_origin().await;
    let port = origin.port();
    let h = start(&allow_local(port), 100_000).await;
    let send = h2_client(&h, port).await;

    let req = Request::builder()
        .method("POST")
        .uri(format!("https://localhost:{port}/grpc"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .unwrap();
    let mut send = send.ready().await.unwrap();
    let (resp, mut stream) = send.send_request(req, false).unwrap();
    stream
        .send_data(Bytes::from_static(b"\0\0\0\0\x01\x2a"), false)
        .unwrap();
    let mut t = http::HeaderMap::new();
    t.insert("x-request-trailer", "abc".parse().unwrap());
    stream.send_trailers(t).unwrap();
    let (parts, mut body) = resp.await.unwrap().into_parts();
    assert_eq!(parts.status, 200);
    while let Some(d) = body.data().await {
        let d = d.unwrap();
        let _ = body.flow_control().release_capacity(d.len());
    }
    let got = body
        .trailers()
        .await
        .unwrap()
        .expect("trailers reach the client");
    assert_eq!(got["grpc-status"], "0");
    assert_eq!(
        got["x-echo"], "abc",
        "the request's trailer reached the origin"
    );

    let flows = flows_of(&h, 1).await;
    let f = by_target(&flows, "/grpc");
    assert_eq!(f.request.body, b"\0\0\0\0\x01\x2a");
    assert_eq!(f.request.trailers, b"x-request-trailer: abc\r\n\r\n");
    let resp = f.response.as_ref().unwrap();
    assert_eq!(resp.body, b"\0\0\0\0\x02\x08\x01");
    assert_eq!(
        String::from_utf8_lossy(&resp.trailers),
        "grpc-status: 0\r\ngrpc-message: ok\r\nx-echo: abc\r\n\r\n"
    );

    // An ordinary response has none.
    let s = h2_client(&h, port).await;
    fetch(&s, get(&format!("https://localhost:{port}/plain")), None).await;
    let flows = flows_of(&h, 2).await;
    let f = by_target(&flows, "/plain");
    assert!(f.request.trailers.is_empty());
    assert!(f.response.as_ref().unwrap().trailers.is_empty());
}
