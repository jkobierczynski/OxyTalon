//! Decoded bodies end to end: the engine's proxy over real sockets, an
//! origin answering with gzip, br (chunked) and zstd bodies over HTTP/1.1
//! and gzip over HTTP/2. Search finds words inside them, body rules rewrite
//! them, intercept edits them decoded, and diff compares them decoded. The
//! fixtures are built in the test (`oxytalon_http::stored`).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::Request;
use oxytalon_core::replay::DiffSide;
use oxytalon_core::{
    Engine, EventKind, InterceptSettings, MatchKind, RuleDirection, RulePart, RuleSpec,
    SystemScopeSource,
};
use oxytalon_http::stored;
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_proxy::CertificateAuthority;
use oxytalon_replay::diff::BodyDiff;
use oxytalon_store::Store;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;

const WAIT: Duration = Duration::from_secs(10);

/// The page every encoded response carries, with the path's last segment.
fn page(word: &str) -> String {
    format!("<html>\nhello {word}\nthe secret is here\n</html>\n")
}

/// The response for a path: `/gzip/W`, `/br/W` (chunked), `/zstd/W`,
/// `/deflate/W` or anything else (plain).
fn response(path: &str) -> Vec<u8> {
    let (kind, word) = path
        .trim_start_matches('/')
        .split_once('/')
        .unwrap_or(("plain", path));
    let text = page(word);
    let (encoding, body) = match kind {
        "gzip" => ("gzip", stored::gzip(text.as_bytes())),
        "deflate" => ("deflate", stored::zlib(text.as_bytes())),
        "br" => ("br", stored::brotli(text.as_bytes())),
        "zstd" => ("zstd", stored::zstd(text.as_bytes())),
        _ => ("identity", text.into_bytes()),
    };
    let mut out =
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: {encoding}\r\n")
            .into_bytes();
    if kind == "br" {
        // Chunked too: two chunks, so framing and coding are both undone.
        let (a, b) = body.split_at(body.len() / 2);
        out.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
        for c in [a, b] {
            out.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
            out.extend_from_slice(c);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"0\r\n\r\n");
    } else {
        out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        out.extend_from_slice(&body);
    }
    out
}

async fn h1_serve<S: AsyncRead + AsyncWrite + Unpin>(mut s: S) {
    let mut buf = bytes::BytesMut::new();
    let limits = oxytalon_http::Limits::default();
    while let Ok(Some(head)) = oxytalon_http::io::read_request_head(&mut s, &mut buf, limits).await
    {
        let framing = oxytalon_http::request_framing(&head).unwrap();
        oxytalon_http::io::forward_body(
            &mut s,
            &mut buf,
            &mut tokio::io::sink(),
            framing,
            &mut Vec::new(),
            1 << 20,
        )
        .await
        .unwrap();
        let path = String::from_utf8_lossy(head.target()).into_owned();
        if s.write_all(&response(&path)).await.is_err() {
            return;
        }
    }
}

async fn origin() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(h1_serve(s));
        }
    });
    addr
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// TLS origin speaking HTTP/2: every response is gzip-encoded [`page`].
async fn h2_origin() -> SocketAddr {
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
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let _dir = dir;
        while let Ok((s, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else {
                    return;
                };
                let mut conn = h2::server::handshake(tls).await.unwrap();
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let word = req
                        .uri()
                        .path()
                        .rsplit('/')
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let body = stored::gzip(page(&word).as_bytes());
                    let resp = http::Response::builder()
                        .status(200)
                        .header("content-type", "text/html")
                        .header("content-encoding", "gzip")
                        .header("content-length", body.len())
                        .body(())
                        .unwrap();
                    let mut s = respond.send_response(resp, false).unwrap();
                    s.send_data(Bytes::from(body), true).unwrap();
                }
            });
        }
    });
    addr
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

async fn start() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let project: &Path = dir.path();
    drop(Store::create(project).unwrap());
    let ip = "127.0.0.1".parse().unwrap();
    let resolver = Resolver::Static([("localhost".to_string(), vec![ip])].into());
    let engine = Engine::open(
        project,
        SystemScopeSource::Fixed(SystemScope::Absent),
        resolver,
        "test",
    )
    .unwrap();
    let scope: Scope =
        serde_json::from_str(r#"{"allow":[{"host":"localhost","cidr":"127.0.0.1/32"}]}"#).unwrap();
    engine.new_engagement(&me(), "decoding", scope).unwrap();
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

/// GET through the proxy; returns the response head and body as received.
async fn get(proxy: SocketAddr, port: u16, path: &str) -> (String, Vec<u8>) {
    let mut c = TcpStream::connect(proxy).await.unwrap();
    c.write_all(
        format!(
            "GET http://localhost:{port}{path} HTTP/1.1\r\nHost: localhost:{port}\r\nAccept-Encoding: gzip, br, zstd\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = bytes::BytesMut::new();
    let head = tokio::time::timeout(
        WAIT,
        oxytalon_http::io::read_response_head(&mut c, &mut buf, oxytalon_http::Limits::default()),
    )
    .await
    .unwrap()
    .unwrap()
    .expect("a response");
    let framing = oxytalon_http::response_framing(&head, b"GET").unwrap();
    let mut body = Vec::new();
    oxytalon_http::io::forward_body(
        &mut c,
        &mut buf,
        &mut tokio::io::sink(),
        framing,
        &mut body,
        1 << 20,
    )
    .await
    .unwrap();
    (String::from_utf8_lossy(head.raw()).into_owned(), body)
}

/// The stored flow at `path`, once it is recorded.
async fn flow_at(h: &Harness, path: &str) -> i64 {
    for _ in 0..500 {
        let page = h
            .engine
            .query_flows(&format!("path={path}"), 1, None, false)
            .unwrap();
        if let Some(f) = page.flows.first() {
            return f.id;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no flow for {path}");
}

fn ids(h: &Harness, q: &str) -> Vec<i64> {
    let mut v: Vec<i64> = h
        .engine
        .query_flows(q, 100, None, true)
        .unwrap()
        .flows
        .iter()
        .map(|f| f.id)
        .collect();
    v.sort();
    v
}

fn body_rule(pattern: &str, replacement: &str) -> RuleSpec {
    RuleSpec {
        enabled: true,
        name: format!("{pattern} -> {replacement}"),
        direction: RuleDirection::Response,
        part: RulePart::Body,
        header_name: None,
        match_kind: MatchKind::Literal,
        pattern: pattern.into(),
        replacement: replacement.into(),
        filter: None,
        update_content_length: false,
        transform: None,
    }
}

fn header_has(head: &str, name: &str) -> bool {
    head.lines()
        .any(|l| l.to_ascii_lowercase().starts_with(&format!("{name}:")))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn search_and_views_see_decoded_bodies() {
    let port = origin().await.port();
    let h = start().await;
    let mut want = Vec::new();
    for path in ["/gzip/a", "/br/b", "/zstd/c", "/deflate/d"] {
        let (head, body) = get(h.proxy, port, path).await;
        // The client gets the encoded bytes untouched.
        assert!(header_has(&head, "content-encoding"), "{head}");
        assert_ne!(body, page("x").as_bytes());
        want.push(flow_at(&h, path).await);
    }
    want.sort();
    assert_eq!(ids(&h, "resp.body~\"secret is here\""), want);
    assert_eq!(ids(&h, "\"secret is here\""), want, "full-text index");
    assert_eq!(ids(&h, "resp.body~\"hello b\""), [want[1]]);

    // GetFlow: raw by default, decoded on request, with what was undone.
    let id = flow_at(&h, "/br/b").await;
    let raw = h.engine.get_flow(id, 0, 0).unwrap();
    let resp = raw.response.unwrap();
    assert!(resp.decoded_body.is_none() && resp.decoding.is_none());
    let view = h.engine.get_flow_view(id, 0, 0, true).unwrap();
    let resp = view.response.unwrap();
    assert_eq!(resp.decoded_body.unwrap().data, page("b").as_bytes());
    let d = resp.decoding.unwrap();
    assert_eq!(d.undone, ["chunked", "br"]);
    assert!(d.complete && d.remaining.is_empty());
    // The raw body is still the chunked brotli stream.
    assert!(resp.body.data.ends_with(b"0\r\n\r\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn body_rule_rewrites_encoded_responses() {
    let port = origin().await.port();
    let h = start().await;
    h.engine
        .add_match_replace_rule(&me(), body_rule("secret", "public"))
        .unwrap();
    h.engine
        .add_match_replace_rule(&me(), body_rule("never there", "x"))
        .unwrap();

    for path in ["/gzip/one", "/br/two"] {
        let (head, body) = get(h.proxy, port, path).await;
        let want = page(path.rsplit('/').next().unwrap()).replace("secret", "public");
        assert_eq!(String::from_utf8(body).unwrap(), want, "{path}");
        assert!(!header_has(&head, "content-encoding"), "{head}");
        assert!(!header_has(&head, "transfer-encoding"), "{head}");
        assert!(
            head.contains(&format!("Content-Length: {}\r\n", want.len())),
            "{head}"
        );
        let f = h.engine.get_flow(flow_at(&h, path).await, 0, 0).unwrap();
        let hook = &f.flow.hooks[0];
        assert_eq!(
            (hook.stage.as_str(), hook.action.as_str()),
            ("match_replace", "modified")
        );
        let detail = hook.detail.as_deref().unwrap();
        assert!(detail.contains("body decoded ("), "{detail}");
        assert!(detail.contains("without Content-Encoding"), "{detail}");
        // The response as received is kept, still encoded.
        let orig = f.original_response.unwrap();
        assert!(String::from_utf8_lossy(&orig.head.data).contains("Content-Encoding"));
    }

    // A rule that does not match leaves the message exactly as received.
    h.engine
        .delete_match_replace_rule(&me(), h.engine.match_replace_rules().unwrap()[0].id)
        .unwrap();
    let (head, body) = get(h.proxy, port, "/gzip/three").await;
    assert!(head.contains("Content-Encoding: gzip"), "{head}");
    assert_eq!(body, stored::gzip(page("three").as_bytes()));
    let f = h
        .engine
        .get_flow(flow_at(&h, "/gzip/three").await, 0, 0)
        .unwrap();
    assert!(f.flow.hooks.is_empty() && f.original_response.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn intercept_edits_a_response_decoded() {
    let port = origin().await.port();
    let mut h = start().await;
    h.engine
        .set_intercept(
            &me(),
            InterceptSettings {
                enabled: true,
                filter: Some("path:/gzip/*".into()),
                responses: true,
                websockets: false,
            },
        )
        .unwrap();
    let client = tokio::spawn(get(h.proxy, port, "/gzip/held"));
    let mut decided = 0;
    while decided < 2 {
        let e = tokio::time::timeout(WAIT, h.events.recv())
            .await
            .unwrap()
            .unwrap();
        let EventKind::InterceptHeld { id, direction, .. } = e.kind else {
            continue;
        };
        if direction == "request" {
            h.engine
                .forward_intercepted(&me(), id, None, false)
                .unwrap();
        } else {
            let item = h.engine.intercepted_item_view(id, true).unwrap();
            assert_eq!(item.decoding.as_ref().unwrap().undone, ["gzip"]);
            let raw = item.decoded_raw.unwrap();
            let text = String::from_utf8(raw).unwrap();
            // The head as held (still saying gzip), then the decoded body.
            assert!(text.contains("Content-Encoding: gzip"), "{text}");
            assert!(text.ends_with(&page("held")), "{text}");
            let edited = text.replace("secret is here", "edited in the queue");
            h.engine
                .forward_intercepted_as(&me(), id, Some(edited.into_bytes()), false, true)
                .unwrap();
        }
        decided += 1;
    }
    let (head, body) = client.await.unwrap();
    let want = page("held").replace("secret is here", "edited in the queue");
    assert_eq!(String::from_utf8(body).unwrap(), want);
    assert!(!header_has(&head, "content-encoding"), "{head}");
    assert!(
        head.contains(&format!("Content-Length: {}\r\n", want.len())),
        "{head}"
    );
    let f = h
        .engine
        .get_flow(flow_at(&h, "/gzip/held").await, 0, 0)
        .unwrap();
    let edit = f
        .flow
        .hooks
        .iter()
        .find(|e| e.action == "forwarded_edited")
        .unwrap();
    assert!(
        edit.detail.as_deref().unwrap().contains("edited decoded"),
        "{edit:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn diff_compares_gzip_bodies_decoded() {
    let port = origin().await.port();
    let h = start().await;
    get(h.proxy, port, "/gzip/alpha").await;
    get(h.proxy, port, "/gzip/beta").await;
    let a = flow_at(&h, "/gzip/alpha").await;
    let b = flow_at(&h, "/gzip/beta").await;
    let d = h.engine.diff_flows(a, b, DiffSide::Response).unwrap();
    assert_eq!(d.diff.decoding.undone, ["gzip"]);
    let BodyDiff::Text { diff, .. } = &d.diff.body else {
        panic!("decoded bodies are text: {:?}", d.diff.body);
    };
    assert_eq!((diff.added, diff.removed), (1, 1));
    let lines: Vec<String> = diff.hunks[0]
        .lines
        .iter()
        .filter(|l| l.op != oxytalon_replay::diff::LineOp::Keep)
        .map(|l| l.text.clone())
        .collect();
    assert_eq!(lines, ["hello alpha", "hello beta"]);
    // --raw: the compressed bytes, byte for byte.
    let raw = h
        .engine
        .diff_flows_with(a, b, DiffSide::Response, true)
        .unwrap();
    assert!(raw.diff.decoding.raw && raw.diff.decoding.undone.is_empty());
    assert!(matches!(raw.diff.body, BodyDiff::Binary(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http2_bodies_take_the_same_path() {
    let port = h2_origin().await.port();
    let h = start().await;
    let tls = {
        let mut c = TcpStream::connect(h.proxy).await.unwrap();
        c.write_all(format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut buf = [0u8; 39];
        c.read_exact(&mut buf).await.unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(h.engine.ca().unwrap().cert_der().clone())
            .unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), c)
            .await
            .unwrap()
    };
    let (send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let fetch = async |path: &str| {
        let mut send = send.clone().ready().await.unwrap();
        let req = Request::builder()
            .uri(format!("https://localhost:{port}{path}"))
            .body(())
            .unwrap();
        let (resp, _) = send.send_request(req, true).unwrap();
        let (parts, mut body) = resp.await.unwrap().into_parts();
        let mut out = Vec::new();
        while let Some(d) = body.data().await {
            let d = d.unwrap();
            out.extend_from_slice(&d);
            let _ = body.flow_control().release_capacity(d.len());
        }
        (parts, out)
    };
    // No rule: the client gets the gzip bytes, search sees the text.
    let (parts, out) = fetch("/h2/plain").await;
    assert_eq!(parts.headers.get("content-encoding").unwrap(), "gzip");
    assert_eq!(out, stored::gzip(page("plain").as_bytes()));
    let plain = flow_at(&h, "/h2/plain").await;
    assert_eq!(ids(&h, "resp.body~\"hello plain\""), [plain]);
    let f = h.engine.get_flow_view(plain, 0, 0, true).unwrap();
    assert_eq!(f.response.unwrap().decoding.unwrap().undone, ["gzip"]);

    h.engine
        .add_match_replace_rule(&me(), body_rule("secret", "public"))
        .unwrap();
    let (parts, out) = fetch("/h2/zed").await;
    let want = page("zed").replace("secret", "public");
    assert_eq!(String::from_utf8(out).unwrap(), want);
    assert!(parts.headers.get("content-encoding").is_none());
    assert_eq!(
        parts.headers.get("content-length").unwrap(),
        &want.len().to_string()
    );
    let id = flow_at(&h, "/h2/zed").await;
    let f = h.engine.get_flow_view(id, 0, 0, true).unwrap();
    let orig = f.original_response.unwrap();
    assert_eq!(orig.decoding.unwrap().undone, ["gzip"]);
    assert_eq!(orig.decoded_body.unwrap().data, page("zed").as_bytes());
}
