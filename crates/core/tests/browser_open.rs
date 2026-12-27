//! Opening a stored message in a browser: the page load of a link becomes the
//! captured request, or is answered with the stored response.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use oxytalon_core::browser_open::OpenReq;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_proxy::CertificateAuthority;
use oxytalon_store::Store;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type Seen = Arc<Mutex<Vec<String>>>;

fn me() -> Origin {
    Origin::User("tester".into())
}

fn engine(project: &Path) -> Arc<Engine> {
    drop(Store::create(project).unwrap());
    let ip = "127.0.0.1".parse().unwrap();
    let e = Engine::open(
        project,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::Static([("localhost".to_string(), vec![ip])].into()),
        "test",
    )
    .unwrap();
    let scope: Scope =
        serde_json::from_str(r#"{"allow":[{"host":"localhost","cidr":"127.0.0.1/32"}]}"#).unwrap();
    e.new_engagement(&me(), "open", scope).unwrap();
    e
}

/// An origin that keeps each request as text and says how many it has had.
async fn origin() -> (SocketAddr, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Seen::default();
    let s2 = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen = s2.clone();
            tokio::spawn(async move {
                while let Some(req) = message(&mut s).await {
                    let n = {
                        let mut all = seen.lock().unwrap();
                        all.push(req);
                        all.len()
                    };
                    let body = format!("<p>answer {n}</p>");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Answer: {n}\r\n\
                         Content-Length: {}\r\n\r\n{body}",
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

/// One message with a `Content-Length` body or none.
async fn message(s: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse().unwrap());
            if buf.len() >= end + 4 + len {
                return Some(String::from_utf8_lossy(&buf[..end + 4 + len]).into_owned());
            }
        }
        if s.read_buf(&mut buf).await.ok()? == 0 {
            return None;
        }
    }
}

/// Send a request to the proxy and read the answer.
async fn ask(proxy: SocketAddr, req: String) -> String {
    let mut c = TcpStream::connect(proxy).await.unwrap();
    c.write_all(req.as_bytes()).await.unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(10), message(&mut c));
    answer.await.expect("an answer").expect("a whole answer")
}

/// What a browser sends for a page somebody opened.
fn page_load(url: &str) -> String {
    let host = url.split('/').nth(2).unwrap();
    format!(
        "GET {url} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Browser\r\n\
         Sec-Fetch-Dest: document\r\nAccept: text/html\r\nCookie: sid=of-the-browser\r\n\r\n"
    )
}

/// Where the proxy sends a browser that opens `link`.
async fn follow(proxy: SocketAddr, link: &str) -> String {
    let r = ask(proxy, page_load(link)).await;
    assert!(r.starts_with("HTTP/1.1 302"), "{r}");
    let at = r
        .lines()
        .find_map(|l| l.strip_prefix("Location: "))
        .unwrap_or_else(|| panic!("no address in {r}"));
    at.to_string()
}

fn req(json: serde_json::Value) -> OpenReq {
    serde_json::from_value(json).unwrap()
}

/// The newest flow of `path`, once `n` of them are stored.
async fn flow(e: &Engine, path: &str, n: usize) -> i64 {
    for _ in 0..500 {
        let q = format!("path={path}");
        let page = e.query_flows(&q, 0, None, false).unwrap();
        if page.flows.len() == n {
            return page.flows.iter().map(|f| f.id).max().unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("not {n} flows for {path}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_sends_the_request_or_shows_the_response_once() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let (addr, seen) = origin().await;
    let proxy = e
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();
    let url = format!("http://localhost:{}/transfer?step=2", addr.port());
    let posted = format!(
        "POST {url} HTTP/1.1\r\nHost: localhost:{}\r\nCookie: sid=captured\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\namount=10",
        addr.port()
    );
    ask(proxy, posted).await;
    let id = flow(&e, "/transfer", 1).await;

    // Nothing is sent by making a link, nor by following it.
    let open = serde_json::json!({ "flow": id });
    let v = e.open_in_browser_json(&me(), req(open)).await.unwrap();
    assert_eq!(v["opened"], serde_json::Value::Null, "{v}");
    assert_eq!(v["url"], url.as_str(), "{v}");
    let link = v["link"].as_str().unwrap().to_string();
    assert_eq!(follow(proxy, &link).await, url);
    assert_eq!(seen.lock().unwrap().len(), 1);

    // What the page also loads is left alone and does not use the link up.
    let icon = format!("http://localhost:{}/favicon.ico", addr.port());
    ask(
        proxy,
        page_load(&icon).replace("Dest: document", "Dest: image"),
    )
    .await;
    assert!(seen.lock().unwrap()[1].starts_with("GET /favicon.ico"));

    // The page load becomes the captured request, with its own cookies.
    let page = ask(proxy, page_load(&url)).await;
    assert!(page.contains("answer 3"), "{page}");
    let sent = seen.lock().unwrap()[2].clone();
    assert!(sent.starts_with("POST /transfer?step=2 HTTP/1.1"), "{sent}");
    assert!(sent.contains("sid=captured"), "{sent}");
    assert!(!sent.contains("of-the-browser"), "{sent}");
    assert!(sent.ends_with("\r\n\r\namount=10"), "{sent}");
    let shown = e.get_flow(flow(&e, "/transfer", 2).await, 0, 0).unwrap();
    assert!(
        shown.flow.hooks.iter().any(|h| h.stage == "browser_open"),
        "{:?}",
        shown.flow.hooks
    );

    // Once: loading the page again is the browser's own request.
    ask(proxy, page_load(&url)).await;
    let sent = seen.lock().unwrap()[3].clone();
    assert!(sent.starts_with("GET /transfer?step=2"), "{sent}");
    assert!(sent.contains("of-the-browser"), "{sent}");

    // The browser's session in place of the captured one.
    let v = serde_json::json!({ "flow": id, "cookies": "browser" });
    let v = e.open_in_browser_json(&me(), req(v)).await.unwrap();
    follow(proxy, v["link"].as_str().unwrap()).await;
    ask(proxy, page_load(&url)).await;
    let sent = seen.lock().unwrap()[4].clone();
    assert!(sent.starts_with("POST "), "{sent}");
    assert!(sent.contains("sid=of-the-browser"), "{sent}");
    assert!(!sent.contains("sid=captured"), "{sent}");

    // The stored answer: the target gets no request.
    let before = seen.lock().unwrap().len();
    let v = serde_json::json!({ "flow": id, "what": "response" });
    let v = e.open_in_browser_json(&me(), req(v)).await.unwrap();
    follow(proxy, v["link"].as_str().unwrap()).await;
    let page = ask(proxy, page_load(&url)).await;
    assert!(page.contains("answer 1"), "{page}");
    assert_eq!(seen.lock().unwrap().len(), before);

    // A link nobody was given.
    let r = ask(proxy, page_load("http://oxytalon/open/0123456789abcdef")).await;
    assert!(r.starts_with("HTTP/1.1 404"), "{r}");

    let audit = e.audit(100).unwrap();
    let opens = audit.iter().filter(|a| a.action == "browser.open").count();
    assert_eq!(opens, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_is_for_people_and_never_leaves_the_scope() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let (addr, seen) = origin().await;
    let proxy = e
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();
    let url = format!("http://localhost:{}/page", addr.port());
    ask(proxy, page_load(&url)).await;
    let id = flow(&e, "/page", 1).await;
    let open = || req(serde_json::json!({ "flow": id }));

    let agent = Origin::Agent("bot".into());
    let refused = e.open_in_browser_json(&agent, open()).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::PermissionDenied);
    let none = req(serde_json::json!({}));
    assert!(e.open_in_browser_json(&me(), none).await.is_err());

    // The scope that holds when the page loads is what counts.
    let v = e.open_in_browser_json(&me(), open()).await.unwrap();
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"host":"elsewhere.test"}]}"#).unwrap();
    e.new_engagement(&me(), "narrower", scope).unwrap();
    follow(proxy, v["link"].as_str().unwrap()).await;
    let r = ask(proxy, page_load(&url)).await;
    assert!(r.starts_with("HTTP/1.1 403"), "{r}");
    assert_eq!(seen.lock().unwrap().len(), 1);
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// An `h2` connection to `port` through the proxy.
async fn h2_client(e: &Engine, proxy: SocketAddr, port: u16) -> h2::client::SendRequest<Bytes> {
    let mut c = TcpStream::connect(proxy).await.unwrap();
    c.write_all(format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = [0u8; 39];
    c.read_exact(&mut buf).await.unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(e.ca().unwrap().cert_der().clone()).unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), c)
        .await
        .unwrap();
    let (send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(conn);
    send
}

/// An HTTP/2 origin that answers with the method, path and body it got.
async fn h2_origin() -> (SocketAddr, tempfile::TempDir) {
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
    let dir = tempfile::tempdir().unwrap();
    let ca = CertificateAuthority::load_or_create(dir.path()).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixed(ca.leaf("localhost").unwrap())));
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else {
                    return;
                };
                let mut conn = h2::server::handshake(tls).await.unwrap();
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    tokio::spawn(async move {
                        let (parts, mut body) = req.into_parts();
                        let mut text = format!("{} {} ", parts.method, parts.uri.path());
                        while let Some(Ok(d)) = body.data().await {
                            text.push_str(&String::from_utf8_lossy(&d));
                        }
                        let resp = http::Response::builder()
                            .header("content-type", "text/html")
                            .body(())
                            .unwrap();
                        let mut s = respond.send_response(resp, false).unwrap();
                        s.send_data(Bytes::from(text), true).unwrap();
                    });
                }
            });
        }
    });
    (addr, dir)
}

/// Send over HTTP/2 and read the body.
async fn fetch(
    send: &h2::client::SendRequest<Bytes>,
    method: &str,
    url: &str,
    body: &'static str,
) -> String {
    let mut send = send.clone().ready().await.unwrap();
    let r = http::Request::builder()
        .method(method)
        .uri(url)
        .header("sec-fetch-dest", "document")
        .body(())
        .unwrap();
    let (resp, mut out) = send.send_request(r, body.is_empty()).unwrap();
    if !body.is_empty() {
        out.send_data(Bytes::from_static(body.as_bytes()), true)
            .unwrap();
    }
    let mut body = resp.await.unwrap().into_body();
    let mut text = String::new();
    while let Some(d) = body.data().await {
        text.push_str(&String::from_utf8_lossy(&d.unwrap()));
    }
    text
}

#[tokio::test(flavor = "multi_thread")]
async fn links_work_over_http2() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let (addr, _ca) = h2_origin().await;
    let proxy = e
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();
    let url = format!("https://localhost:{}/form", addr.port());
    let send = h2_client(&e, proxy, addr.port()).await;
    assert_eq!(fetch(&send, "POST", &url, "a=1").await, "POST /form a=1");
    let id = flow(&e, "/form", 1).await;
    for (what, want) in [("request", 2), ("response", 3)] {
        let v = serde_json::json!({ "flow": id, "what": what });
        let v = e.open_in_browser_json(&me(), req(v)).await.unwrap();
        assert_eq!(follow(proxy, v["link"].as_str().unwrap()).await, url);
        assert_eq!(fetch(&send, "GET", &url, "").await, "POST /form a=1");
        let stored = e.get_flow(flow(&e, "/form", want).await, 0, 0).unwrap();
        assert!(!stored.flow.hooks.is_empty(), "{what}");
    }
    assert_eq!(fetch(&send, "GET", &url, "").await, "GET /form ");
}
