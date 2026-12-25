//! The proxy end to end over real sockets: plain HTTP, CONNECT with TLS
//! interception, SOCKS5, keep-alive, and scope refusals.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use oxytalon_model::scope::SystemScope;
use oxytalon_model::{NewFlow, Origin, Scheme, Scope, ScopeLayers};
use oxytalon_net::{Connector, Resolver};
use oxytalon_proxy::{CertificateAuthority, FlowSink, PAGE_LABEL, Proxy, ProxyConfig};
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

/// A tiny origin server: answers every request with its method and path,
/// keeping the connection open. Chunked request bodies are echoed back. A page
/// label that got through to the origin is reported in the answer.
async fn serve_origin<S: AsyncRead + AsyncWrite + Unpin>(mut s: S) {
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
        let body = format!(
            "{} {} body={}{}",
            String::from_utf8_lossy(head.method()),
            String::from_utf8_lossy(head.target()),
            wire.len(),
            if head.has_header(PAGE_LABEL) {
                " LABELLED"
            } else {
                ""
            }
        );
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Origin: yes\r\n\r\n{body}",
            body.len()
        );
        if s.write_all(resp.as_bytes()).await.is_err() {
            return;
        }
    }
}

async fn plain_origin() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(serve_origin(s));
        }
    });
    addr
}

/// An HTTPS origin with a certificate from a CA the proxy does not trust.
async fn tls_origin() -> SocketAddr {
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
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(Fixed(key)));
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let _dir = dir;
        while let Ok((s, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(s).await {
                    serve_origin(tls).await;
                }
            });
        }
    });
    addr
}

struct Harness {
    proxy: SocketAddr,
    ca: Arc<CertificateAuthority>,
    sink: Arc<Sink>,
    scope: watch::Sender<Arc<ScopeLayers>>,
    _dir: tempfile::TempDir,
}

async fn start(engagement: &str) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let ca = Arc::new(CertificateAuthority::load_or_create(dir.path()).unwrap());
    let scope: Scope = serde_json::from_str(engagement).unwrap();
    let layers = ScopeLayers {
        system: SystemScope::Absent,
        engagement: Some(scope),
        working: None,
    };
    let (tx, rx) = watch::channel(Arc::new(layers));
    let resolver =
        Resolver::Static([("localhost".to_string(), vec!["127.0.0.1".parse().unwrap()])].into());
    let sink = Arc::new(Sink::default());
    let proxy = Proxy::new(
        ca.clone(),
        Connector::new(rx, resolver),
        sink.clone(),
        ProxyConfig::default(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { proxy.serve(listener, std::future::pending()).await });
    Harness {
        proxy: addr,
        ca,
        sink,
        scope: tx,
        _dir: dir,
    }
}

/// Read one response with a Content-Length from a stream.
async fn read_response<S: AsyncRead + Unpin>(s: &mut S) -> (u16, String) {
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
    (head.status(), String::from_utf8(body).unwrap())
}

fn allow_local(ports: &[u16]) -> String {
    let ports: Vec<String> = ports.iter().map(|p| format!("\"{p}\"")).collect();
    format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":[{}]}}]}}"#,
        ports.join(",")
    )
}

#[tokio::test]
async fn plain_http_forward_proxy_with_keep_alive() {
    let origin = plain_origin().await;
    let h = start(&allow_local(&[origin.port()])).await;
    let mut c = TcpStream::connect(h.proxy).await.unwrap();
    let port = origin.port();
    c.write_all(
        format!("GET http://127.0.0.1:{port}/a?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    assert_eq!(
        read_response(&mut c).await,
        (200, "GET /a?x=1 body=0".into())
    );
    // Second request on the same connection, with a chunked body.
    c.write_all(
        format!("POST http://127.0.0.1:{port}/b HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    assert_eq!(read_response(&mut c).await, (200, "POST /b body=13".into()));

    let flows = h.sink.0.lock().unwrap().clone();
    assert_eq!(flows.len(), 2);
    let f = &flows[1];
    assert_eq!(
        (f.origin.clone(), f.scheme, f.method.as_str(), f.status),
        (Origin::Proxy, Scheme::Http, "POST", Some(200))
    );
    assert!(
        f.request.head.starts_with(b"POST /b HTTP/1.1\r\n"),
        "rewritten to origin-form"
    );
    assert_eq!(
        f.request.body, b"3\r\nabc\r\n0\r\n\r\n",
        "wire bytes, framing kept"
    );
    assert!(
        f.response
            .as_ref()
            .unwrap()
            .head
            .windows(11)
            .any(|w| w == b"X-Origin: y")
    );
}

/// A linked browser labels its requests for the proxy. Whoever sends such a
/// header, the target never gets it, no flow holds it, and it is no hook's
/// doing: the request is kept as the browser made it.
#[tokio::test]
async fn page_labels_never_leave_the_proxy() {
    let origin = plain_origin().await;
    let h = start(&allow_local(&[origin.port()])).await;
    let mut c = TcpStream::connect(h.proxy).await.unwrap();
    let port = origin.port();
    c.write_all(
        format!(
            "POST http://127.0.0.1:{port}/a HTTP/1.1\r\nx-oxytalon-page: t-1\r\nHost: 127.0.0.1:{port}\r\n\
             X-OxyTalon-Page : forged\r\n\tfolded\r\nContent-Length: 3\r\nX-OXYTALON-PAGE: t-2\r\n\r\nabc"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    assert_eq!(read_response(&mut c).await, (200, "POST /a body=3".into()));
    // A refused request is recorded without it too.
    c.write_all(
        b"GET http://127.0.0.1:1/no HTTP/1.1\r\nHost: 127.0.0.1:1\r\nX-OxyTalon-Page: t-3\r\n\r\n",
    )
    .await
    .unwrap();
    assert_eq!(read_response(&mut c).await.0, 403);

    let flows = h.sink.0.lock().unwrap().clone();
    assert_eq!(flows.len(), 2);
    assert_eq!(
        String::from_utf8_lossy(&flows[0].request.head),
        format!("POST /a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 3\r\n\r\n")
    );
    for f in &flows {
        assert!(f.original_request.is_none());
        assert!(f.hooks.is_empty(), "{:?}", f.hooks);
        let head = String::from_utf8_lossy(&f.request.head).to_ascii_lowercase();
        assert!(!head.contains(PAGE_LABEL), "{head}");
    }
    // The sink gets the (first) label beside the flow, never in it.
    let labels = h.sink.1.lock().unwrap().clone();
    let labels: Vec<_> = labels.iter().map(|(_, l)| l.as_deref()).collect();
    assert_eq!(labels, [Some("t-1"), Some("t-3")]);
}

#[tokio::test]
async fn connect_intercepts_tls_with_project_ca() {
    let origin = tls_origin().await;
    let h = start(&allow_local(&[origin.port()])).await;
    let mut c = TcpStream::connect(h.proxy).await.unwrap();
    let port = origin.port();
    c.write_all(
        format!("CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = [0u8; 39];
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"HTTP/1.1 200 Connection established\r\n\r\n");

    // The client trusts only the project CA, like the managed browser.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(h.ca.cert_der().clone()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), c)
        .await
        .expect("minted leaf is trusted");
    tls.write_all(b"GET /secret HTTP/1.1\r\nHost: localhost\r\nX-OxyTalon-Page: t-1\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(
        read_response(&mut tls).await,
        (200, "GET /secret body=0".into()),
        "a page label never reaches the target"
    );

    let flows = h.sink.0.lock().unwrap().clone();
    let f = flows.last().unwrap();
    assert_eq!(
        f.request.head, b"GET /secret HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "and is not recorded"
    );
    assert_eq!(
        (f.scheme, f.host.as_str(), f.port),
        (Scheme::Https, "localhost", port)
    );
    assert_eq!(f.ip, Some("127.0.0.1".parse().unwrap()));
    let tls = f.tls.as_ref().unwrap();
    assert_eq!(tls.sni.as_deref(), Some("localhost"));
    assert!(tls.version.is_some());
}

#[tokio::test]
async fn socks5_tunnel_to_plain_http() {
    let origin = plain_origin().await;
    let h = start(&allow_local(&[origin.port()])).await;
    let mut c = TcpStream::connect(h.proxy).await.unwrap();
    let mut req = vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&origin.port().to_be_bytes());
    c.write_all(&req).await.unwrap();
    let mut reply = [0u8; 12];
    c.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, 0, 5, 0]);
    c.write_all(b"GET /via-socks HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(
        read_response(&mut c).await,
        (200, "GET /via-socks body=0".into())
    );
}

#[tokio::test]
async fn out_of_scope_is_refused_and_recorded() {
    let origin = plain_origin().await;
    // Only a different port is in scope.
    let h = start(&allow_local(&[1])).await;
    let port = origin.port();

    let mut c = TcpStream::connect(h.proxy).await.unwrap();
    // Out-of-scope traffic may carry another program's credentials.
    c.write_all(
        format!(
            "POST http://127.0.0.1:{port}/v1/messages HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer s3cret\r\nContent-Length: 6\r\n\r\nsecret"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let (status, body) = read_response(&mut c).await;
    assert_eq!(status, 403);
    assert!(body.contains("out of scope"), "{body}");

    let mut c = TcpStream::connect(h.proxy).await.unwrap();
    c.write_all(
        format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nProxy-Authorization: Basic s3cret\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    assert_eq!(read_response(&mut c).await.0, 403);

    let mut c = TcpStream::connect(h.proxy).await.unwrap();
    let mut req = vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&port.to_be_bytes());
    c.write_all(&req).await.unwrap();
    let mut reply = [0u8; 4];
    c.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0, 5, 2], "SOCKS 'not allowed'");

    let flows = h.sink.0.lock().unwrap().clone();
    assert_eq!(flows.len(), 3);
    assert!(flows.iter().all(|f| {
        f.error
            .as_deref()
            .is_some_and(|e| e.contains("out of scope"))
            && f.response.is_none()
    }));
    // Only the request line is kept: no headers, no body.
    assert_eq!(
        flows[0].request.head,
        format!("POST http://127.0.0.1:{port}/v1/messages HTTP/1.1\r\n").as_bytes()
    );
    assert_eq!(
        flows[1].request.head,
        format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n").as_bytes()
    );
    for f in &flows {
        assert!(f.request.body.is_empty(), "{f:?}");
        assert!(
            !String::from_utf8_lossy(&f.request.head).contains("s3cret"),
            "{f:?}"
        );
    }
}

#[tokio::test]
async fn scope_narrowed_mid_connection_applies_to_next_request() {
    let origin = plain_origin().await;
    let port = origin.port();
    let h = start(&allow_local(&[port])).await;
    let mut c = TcpStream::connect(h.proxy).await.unwrap();
    let req = format!("GET http://127.0.0.1:{port}/one HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    c.write_all(req.as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut c).await.0, 200);

    // Narrow scope with a path rule while the connection stays open.
    let narrowed: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}],"deny":[{{"cidr":"127.0.0.1/32","path":"/two"}}]}}"#
    ))
    .unwrap();
    h.scope.send_modify(|l| {
        let mut next = (**l).clone();
        next.working = Some(narrowed);
        *l = Arc::new(next);
    });
    let req = format!("GET http://127.0.0.1:{port}/two HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    c.write_all(req.as_bytes()).await.unwrap();
    let (status, body) = read_response(&mut c).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("working scope"), "{body}");
}

#[tokio::test]
async fn host_header_naming_out_of_scope_vhost_is_refused() {
    let origin = tls_origin().await;
    let port = origin.port();
    // The connection target is in scope by name, but the Host header asks for another site.
    let h = start(&format!(
        r#"{{"allow":[{{"host":"localhost","cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .await;
    let mut c = TcpStream::connect(h.proxy).await.unwrap();
    c.write_all(format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = [0u8; 39];
    c.read_exact(&mut buf).await.unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(h.ca.cert_der().clone()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), c)
        .await
        .unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: internal-admin\r\n\r\n")
        .await
        .unwrap();
    let (status, body) = read_response(&mut tls).await;
    assert_eq!(status, 403);
    assert!(body.contains("internal-admin"), "{body}");
}
