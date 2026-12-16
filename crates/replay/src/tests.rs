//! Sends against local origin servers that record exactly what they received.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Scope, ScopeLayers};
use oxytalon_net::Resolver;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};

use super::*;

/// A connector that allows 127.0.0.1 (and `a.test`, which resolves to it) on
/// `ports`, and denies `evil.test`.
fn connector(ports: &[u16]) -> Connector {
    let ports: Vec<String> = ports.iter().map(|p| format!("\"{p}\"")).collect();
    let ports = ports.join(",");
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":[{ports}]}}],"deny":[{{"host":"evil.test"}}]}}"#
    ))
    .unwrap();
    let layers = ScopeLayers {
        system: SystemScope::Absent,
        engagement: Some(scope),
        working: None,
    };
    let (tx, rx) = watch::channel(Arc::new(layers));
    // Keep the sender alive for the test's duration.
    std::mem::forget(tx);
    let map = [
        ("a.test".to_string(), vec!["127.0.0.1".parse().unwrap()]),
        ("evil.test".to_string(), vec!["127.0.0.1".parse().unwrap()]),
    ];
    Connector::new(rx, Resolver::Static(map.into()))
}

fn target(port: u16) -> Target {
    Target {
        scheme: Scheme::Http,
        host: "127.0.0.1".into(),
        port,
        sni: None,
        http_version: HttpVersion::Http11,
    }
}

fn opts() -> SendOptions {
    SendOptions::new(Origin::User("tester".into()))
}

/// An origin that reads until `expect` bytes arrived (or the client closes),
/// reports them, then writes `response` (unless it is `None`: never answer).
async fn origin(
    expect: usize,
    response: Option<&'static [u8]>,
) -> (SocketAddr, oneshot::Receiver<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        while got.len() < expect {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        let _ = tx.send(got);
        match response {
            Some(r) => {
                let _ = s.write_all(r).await;
                let _ = s.shutdown().await;
            }
            None => tokio::time::sleep(Duration::from_secs(60)).await,
        }
    });
    (addr, rx)
}

#[tokio::test]
async fn sends_exactly_the_bytes_written() {
    // Odd spacing, duplicate headers, bare LF, whitespace before a colon,
    // obsolete folding and lower-case method: none of it is touched.
    let raw: &[u8] = b"get  /a?b=1 HTTP/1.1\nHost: 127.0.0.1\nX-Dup: 1\r\nX-Dup: 2\nX-Space :  v  \r\nX-Fold: a\r\n  b\r\n\nbody?";
    let (addr, got) = origin(
        raw.len(),
        Some(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
    )
    .await;
    let sent = send(
        &connector(&[addr.port()]),
        &target(addr.port()),
        raw,
        &opts(),
    )
    .await
    .unwrap();
    assert_eq!(got.await.unwrap(), raw);
    let f = sent.flow;
    assert!(sent.refusal.is_none());
    assert_eq!(f.error, None);
    assert_eq!(f.status, Some(200));
    assert_eq!(
        [f.request.head.clone(), f.request.body.clone()].concat(),
        raw
    );
    let resp = f.response.unwrap();
    assert_eq!(resp.head, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n");
    assert_eq!(resp.body, b"ok");
    assert_eq!(f.origin, Origin::User("tester".into()));
    assert_eq!(f.ip, Some("127.0.0.1".parse().unwrap()));
    assert!(f.ttfb_ms.is_some() && f.duration_ms.is_some());
}

#[tokio::test]
async fn a_reset_is_told_apart_from_a_close() {
    // One origin resets the connection (RST, via SO_LINGER 0), the other
    // closes it (FIN); both after reading the request, without answering.
    async fn ender(reset: bool) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b).await;
            if reset {
                s.set_zero_linger().unwrap();
            }
            drop(s);
        });
        addr
    }
    let raw: &[u8] = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let mut errors = Vec::new();
    for reset in [true, false] {
        let addr = ender(reset).await;
        let sent = send(
            &connector(&[addr.port()]),
            &target(addr.port()),
            raw,
            &opts(),
        )
        .await
        .unwrap();
        errors.push(sent.flow.error.unwrap());
    }
    assert!(errors[0].contains("TCP RST"), "{}", errors[0]);
    assert!(errors[0].ends_with("[reset]"), "{}", errors[0]);
    assert!(errors[1].contains("TCP FIN"), "{}", errors[1]);
    assert!(errors[1].ends_with("[closed]"), "{}", errors[1]);
}

#[tokio::test]
async fn a_head_that_does_not_parse_is_still_sent() {
    let raw: &[u8] = b"\x00GARBAGE\r\nwith no end";
    let (addr, got) = origin(raw.len(), Some(b"nonsense back")).await;
    let sent = send(
        &connector(&[addr.port()]),
        &target(addr.port()),
        raw,
        &opts(),
    )
    .await
    .unwrap();
    assert_eq!(got.await.unwrap(), raw);
    // The garbage that came back is kept as the response.
    let f = sent.flow;
    // It never ended its head before closing: said so, with what arrived.
    let error = f.error.unwrap();
    assert!(error.contains("TCP FIN"), "{error}");
    assert!(error.contains("13 response bytes received"), "{error}");
    assert!(error.ends_with("[closed]"), "{error}");
    assert_eq!(f.response.unwrap().head, b"nonsense back");
}

#[tokio::test]
async fn update_content_length_changes_only_that_value() {
    let raw: &[u8] =
        b"POST /x HTTP/1.1\r\nHost: 127.0.0.1\r\ncontent-LENGTH:   1  \r\nX-A: Content-Length: 1\r\n\r\nhello world!";
    let want: &[u8] =
        b"POST /x HTTP/1.1\r\nHost: 127.0.0.1\r\ncontent-LENGTH:   12  \r\nX-A: Content-Length: 1\r\n\r\nhello world!";
    let (addr, got) = origin(want.len(), Some(b"HTTP/1.1 204 No Content\r\n\r\n")).await;
    let mut o = opts();
    o.update_content_length = true;
    let sent = send(&connector(&[addr.port()]), &target(addr.port()), raw, &o)
        .await
        .unwrap();
    assert_eq!(got.await.unwrap(), want);
    assert_eq!(sent.flow.request.body, b"hello world!");
    assert_eq!(sent.flow.status, Some(204));

    // Without a Content-Length header nothing is added.
    let raw: &[u8] = b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nabc";
    let (addr, got) = origin(
        raw.len(),
        Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
    )
    .await;
    send(&connector(&[addr.port()]), &target(addr.port()), raw, &o)
        .await
        .unwrap();
    assert_eq!(got.await.unwrap(), raw);

    // A head that does not parse cannot be updated.
    let e = send(&connector(&[1]), &target(1), b"nothing", &o)
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
}

#[tokio::test]
async fn out_of_scope_sends_are_refused_and_reported() {
    let (addr, got) = origin(1, Some(b"HTTP/1.1 200 OK\r\n\r\n")).await;
    let port = addr.port();
    // The port is not in scope.
    let sent = send(
        &connector(&[port.wrapping_add(1)]),
        &target(port),
        b"GET / HTTP/1.1\r\n\r\n",
        &opts(),
    )
    .await
    .unwrap();
    let e = sent.refusal.unwrap();
    assert_eq!(e.code, ErrorCode::OutOfScope);
    assert_eq!(sent.flow.error.as_deref(), Some(e.message.as_str()));
    assert!(sent.flow.response.is_none());

    // The address is in scope but the Host header names a denied host: the
    // connection is dropped before a byte is written.
    let raw = b"GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n";
    let sent = send(&connector(&[port]), &target(port), raw, &opts())
        .await
        .unwrap();
    let e = sent.refusal.unwrap();
    assert_eq!(e.code, ErrorCode::OutOfScope);
    assert!(e.message.contains("evil.test"), "{}", e.message);
    assert_eq!(got.await.unwrap(), b"", "nothing reached the target");

    // An SNI override is checked like a host.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let mut t = target(port);
    t.scheme = Scheme::Https;
    t.sni = Some("evil.test".into());
    let sent = send(&connector(&[port]), &t, b"GET / HTTP/1.1\r\n\r\n", &opts())
        .await
        .unwrap();
    assert_eq!(sent.refusal.unwrap().code, ErrorCode::OutOfScope);
}

#[tokio::test]
async fn a_target_that_never_answers_times_out() {
    let raw: &[u8] = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let (addr, got) = origin(raw.len(), None).await;
    let mut o = opts();
    o.timeout = Duration::from_millis(300);
    let t0 = Instant::now();
    let sent = send(&connector(&[addr.port()]), &target(addr.port()), raw, &o)
        .await
        .unwrap();
    assert!(t0.elapsed() < Duration::from_secs(5));
    assert_eq!(got.await.unwrap(), raw);
    assert!(sent.refusal.is_none());
    assert_eq!(sent.flow.error.as_deref(), Some("timed out after 300 ms"));
    assert!(sent.flow.response.is_none());

    // A response that stalls mid-body keeps what arrived.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    let sent = send(&connector(&[port]), &target(port), raw, &o)
        .await
        .unwrap();
    assert_eq!(sent.flow.status, Some(200));
    let resp = sent.flow.response.unwrap();
    assert_eq!(resp.body, b"abc");
    assert!(sent.flow.error.unwrap().contains("timed out"));
}

#[tokio::test]
async fn http2_over_tls() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Arc::new(oxytalon_proxy::CertificateAuthority::load_or_create(dir.path()).unwrap());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let (s, _) = l.accept().await.unwrap();
        let (tls, hello) = tls::accept(&ca, s, "localhost", &[tls::ALPN_H2])
            .await
            .unwrap();
        let mut conn = h2::server::handshake(tls).await.unwrap();
        let (req, mut respond) = conn.accept().await.unwrap().unwrap();
        tokio::spawn(async move { while conn.accept().await.is_some() {} });
        let (parts, mut body) = req.into_parts();
        let mut data = Vec::new();
        while let Some(Ok(d)) = body.data().await {
            data.extend_from_slice(&d);
        }
        let dups: Vec<_> = parts.headers.get_all("x-dup").iter().cloned().collect();
        let _ = tx.send((hello.sni, parts.method, parts.uri, dups, data));
        let resp = http::Response::builder()
            .status(201)
            .header("x-origin", "h2")
            .body(())
            .unwrap();
        let mut s = respond.send_response(resp, false).unwrap();
        s.send_data(Bytes::from_static(b"created"), false).unwrap();
        let mut t = http::HeaderMap::new();
        t.insert("grpc-status", "0".parse().unwrap());
        s.send_trailers(t).unwrap();
    });
    let t = Target {
        scheme: Scheme::Https,
        host: "a.test".into(),
        port,
        sni: None,
        http_version: HttpVersion::Http2,
    };
    let raw = b":method: PUT\r\n:path: /item?id=1\r\nx-dup: 1\r\nx-dup: 2\r\ncontent-length: 1\r\n\r\npayload";
    let mut o = opts();
    o.update_content_length = true;
    let sent = send(&connector(&[port]), &t, raw, &o).await.unwrap();
    let f = sent.flow;
    assert_eq!(f.error, None, "{f:?}");
    let (sni, method, uri, dups, data) = rx.await.unwrap();
    assert_eq!(sni.as_deref(), Some("a.test"));
    assert_eq!(method, http::Method::PUT);
    assert_eq!(uri.to_string(), format!("https://a.test:{port}/item?id=1"));
    assert_eq!(dups, ["1", "2"]);
    assert_eq!(data, b"payload");
    assert_eq!(f.http_version, HttpVersion::Http2);
    assert_eq!(
        (f.method.as_str(), f.target.as_str()),
        ("PUT", "/item?id=1")
    );
    assert!(
        f.request
            .head
            .starts_with(b":method: PUT\r\n:scheme: https\r\n")
    );
    assert!(
        f.request
            .head
            .windows(19)
            .any(|w| w == b"content-length: 7\r\n")
    );
    assert_eq!(f.status, Some(201));
    let resp = f.response.unwrap();
    assert_eq!(resp.head, b":status: 201\r\nx-origin: h2\r\n\r\n");
    assert_eq!(resp.body, b"created");
    assert_eq!(
        resp.trailers, b"grpc-status: 0\r\n\r\n",
        "trailers are captured"
    );
    assert_eq!(f.tls.unwrap().alpn.as_deref(), Some("h2"));

    // An HTTP/1.1-style head is refused for an HTTP/2 target before anything is sent.
    let e = send(&connector(&[port]), &t, b"GET / HTTP/1.1\r\n\r\n", &opts())
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
}

#[test]
fn target_urls() {
    let t = Target::from_url("https://a.test").unwrap();
    assert_eq!(
        (t.scheme, t.host.as_str(), t.port),
        (Scheme::Https, "a.test", 443)
    );
    assert_eq!(t.url(), "https://a.test");
    let t = Target::from_url("HTTP://[::1]:8080/ignored?x").unwrap();
    assert_eq!(
        (t.scheme, t.host.as_str(), t.port),
        (Scheme::Http, "::1", 8080)
    );
    assert_eq!(t.url(), "http://[::1]:8080");
    for bad in [
        "a.test",
        "ftp://a.test",
        "https://",
        "https://a.test:0",
        "https://a:b:c",
    ] {
        assert!(Target::from_url(bad).is_err(), "{bad}");
    }
}

#[test]
fn scope_paths() {
    assert_eq!(scope_path("/a?b"), "/a?b");
    assert_eq!(scope_path("http://h/x?y"), "/x?y");
    assert_eq!(scope_path("HTTPS://h?y"), "/?y");
    assert_eq!(scope_path("https://h"), "/");
    assert_eq!(scope_path("*"), "*");
}

/// An origin that answers every request on every connection with `response`
/// (keep-alive), closing each connection after `per_conn` requests.
/// Returns its address and the number of connections it accepted.
async fn keep_alive_origin(
    response: &'static [u8],
    per_conn: usize,
) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                let mut served = 0;
                while served < per_conn {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                    while let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        got.drain(..i + 4);
                        let _ = s.write_all(response).await;
                        served += 1;
                    }
                }
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, accepted)
}

#[tokio::test]
async fn normalizes_head_line_endings_when_asked() {
    let raw: &[u8] = b"POST / HTTP/1.1\nHost: 127.0.0.1\r\nX: 1\n\nline1\nline2";
    let want: &[u8] = b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nX: 1\r\n\r\nline1\nline2";
    let (addr, got) = origin(want.len(), Some(b"HTTP/1.1 204 No Content\r\n\r\n")).await;
    let mut o = opts();
    o.normalize_line_endings = true;
    let sent = send(&connector(&[addr.port()]), &target(addr.port()), raw, &o)
        .await
        .unwrap();
    assert_eq!(got.await.unwrap(), want);
    assert_eq!(
        sent.flow.request.head,
        b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nX: 1\r\n\r\n"
    );
    assert_eq!(sent.flow.status, Some(204));
}

#[tokio::test]
async fn reuses_http1_connections_and_replaces_closed_ones() {
    let raw: &[u8] = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let ok: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let (addr, accepted) = keep_alive_origin(ok, 2).await;
    let c = connector(&[addr.port()]);
    let mut o = opts();
    o.http1_reuse = true;
    o.pool = Some(Arc::new(Pool::new()));
    let n = || accepted.load(std::sync::atomic::Ordering::SeqCst);
    for _ in 0..2 {
        let f = send(&c, &target(addr.port()), raw, &o).await.unwrap().flow;
        assert_eq!((f.status, f.error), (Some(200), None));
    }
    assert_eq!(n(), 1, "the second send used the first connection");
    // The origin closed that connection after two requests: the next send
    // finds it dead and opens a new one.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let f = send(&c, &target(addr.port()), raw, &o).await.unwrap().flow;
    assert_eq!((f.status, f.error), (Some(200), None));
    assert_eq!(n(), 2);
    // Reuse off: a new connection per send.
    o.http1_reuse = false;
    send(&c, &target(addr.port()), raw, &o).await.unwrap();
    assert_eq!(n(), 3);
    // A request that asks to close is not pooled.
    o.http1_reuse = true;
    let close: &[u8] = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    let pool = o.pool.clone().unwrap();
    pool.clear();
    send(&c, &target(addr.port()), close, &o).await.unwrap();
    assert_eq!(pool.idle_count(), 0);
}

#[tokio::test]
async fn the_streaming_timeout_keeps_what_arrived() {
    let raw: &[u8] = b"GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    // Promises 100 bytes, sends 5, then stalls.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf).await;
        let _ = s
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 100\r\n\r\nhello")
            .await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let mut o = opts();
    o.stream_timeout = Some(Duration::from_millis(300));
    let t0 = Instant::now();
    let f = send(&connector(&[addr.port()]), &target(addr.port()), raw, &o)
        .await
        .unwrap()
        .flow;
    assert!(t0.elapsed() < Duration::from_secs(5));
    assert_eq!(f.error, None);
    assert_eq!(f.status, Some(200));
    let resp = f.response.unwrap();
    assert_eq!(resp.body, b"hello");
    assert!(resp.body_truncated);
}

#[tokio::test]
async fn reuses_http2_connections() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Arc::new(oxytalon_proxy::CertificateAuthority::load_or_create(dir.path()).unwrap());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let ca = ca.clone();
            tokio::spawn(async move {
                let (tls, _) = tls::accept(&ca, s, "localhost", &[tls::ALPN_H2])
                    .await
                    .unwrap();
                let mut conn = h2::server::handshake(tls).await.unwrap();
                while let Some(Ok((_req, mut respond))) = conn.accept().await {
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let mut s = respond.send_response(resp, false).unwrap();
                    s.send_data(Bytes::from_static(b"ok"), true).unwrap();
                }
            });
        }
    });
    let t = Target {
        scheme: Scheme::Https,
        host: "a.test".into(),
        port,
        sni: None,
        http_version: HttpVersion::Http2,
    };
    // A Connection header HTTP/2 forbids: stripped, so the request goes out.
    let raw = b":method: GET\r\n:path: /\r\nconnection: keep-alive\r\n\r\n";
    let mut o = opts();
    o.http2_reuse = true;
    o.strip_http2_connection = true;
    o.pool = Some(Arc::new(Pool::new()));
    for _ in 0..3 {
        let f = send(&connector(&[port]), &t, raw, &o).await.unwrap().flow;
        assert_eq!((f.status, f.error), (Some(200), None));
    }
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    // Without stripping, the h2 client refuses to send it; the flow says so.
    o.strip_http2_connection = false;
    let f = send(&connector(&[port]), &t, raw, &o).await.unwrap().flow;
    assert!(f.error.is_some() && f.status.is_none(), "{f:?}");
    // ...and the connection stays in use.
    o.strip_http2_connection = true;
    send(&connector(&[port]), &t, raw, &o).await.unwrap();
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
}
