//! Network settings: hostname resolution overrides reach the proxy and
//! every other tool through the connector, live; they persist, are audited,
//! are refused to agents, and cannot widen scope.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use oxytalon_core::network::HostOverride;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};

fn me() -> Origin {
    Origin::User("tester".into())
}

fn open(p: &std::path::Path) -> Arc<Engine> {
    Engine::open(
        p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Default::default(),
        "test",
    )
    .unwrap()
}

/// A plain HTTP origin that answers every request with `hello`.
fn origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                );
            });
        }
    });
    port
}

fn over(host: &str, ip: &str) -> HostOverride {
    HostOverride {
        host: host.into(),
        addresses: vec![ip.parse().unwrap()],
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn overrides_reach_targets_through_the_proxy_and_persist() {
    let dir = tempfile::tempdir().unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let port = origin();
    let e = open(&p);
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"host":"lab.test","cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "net", scope).unwrap();

    // Without an override the name does not resolve.
    let err = e.check("lab.test", port, None).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);

    let s = e
        .set_host_overrides(&me(), vec![over("LAB.test.", "127.0.0.1")])
        .unwrap();
    assert_eq!(s.hosts, vec![over("lab.test", "127.0.0.1")]);
    let r = e.check("lab.test", port, None).await.unwrap();
    assert!(r.overridden && r.any_allowed());
    let audit = e.audit(50).unwrap();
    let entry = audit
        .iter()
        .find(|a| a.action == "network.hosts.set")
        .expect("audited");
    assert_eq!(entry.actor, "user:tester");
    assert_eq!(entry.args["hosts"][0]["host"], "lab.test");

    // Reopened, the override is still in force.
    drop(e);
    let e = open(&p);
    assert_eq!(
        e.network_settings().unwrap().hosts,
        vec![over("lab.test", "127.0.0.1")]
    );

    // The proxy uses it: a browser asking for http://lab.test reaches the
    // origin on loopback.
    let proxy = e
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();
    let get = move || {
        let mut s = TcpStream::connect(proxy).unwrap();
        write!(
            s,
            "GET http://lab.test:{port}/ HTTP/1.1\r\nHost: lab.test:{port}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        String::from_utf8_lossy(&out).into_owned()
    };
    let body = tokio::task::spawn_blocking(get).await.unwrap();
    assert!(
        body.starts_with("HTTP/1.1 200") && body.ends_with("hello"),
        "{body}"
    );

    // Cleared, the name goes back to DNS, for the proxy too.
    e.set_host_overrides(&me(), Vec::new()).unwrap();
    assert!(e.check("lab.test", port, None).await.is_err());
    let body = tokio::task::spawn_blocking(get).await.unwrap();
    assert!(!body.starts_with("HTTP/1.1 200"), "{body}");
    e.stop_proxy(&me()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn overrides_cannot_widen_scope_and_agents_cannot_set_them() {
    let dir = tempfile::tempdir().unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let e = open(&p);
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"host":"*.acme.test"}]}"#).unwrap();
    e.new_engagement(&me(), "net", scope).unwrap();

    // An in-scope name pointed at loopback or the cloud metadata address
    // is refused like a rebinding DNS answer.
    e.set_host_overrides(
        &me(),
        vec![
            over("app.acme.test", "127.0.0.1"),
            over("meta.acme.test", "169.254.169.254"),
            over("other.test", "93.184.216.34"),
        ],
    )
    .unwrap();
    for host in ["app.acme.test", "meta.acme.test", "other.test"] {
        let r = e.check(host, 80, None).await.unwrap();
        assert!(r.overridden && !r.any_allowed(), "{host}");
        let err = e.connector().connect(host, 80).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::OutOfScope, "{host}");
    }

    // Agents cannot change them; nothing is written.
    let before = e.network_settings().unwrap();
    let err = e
        .set_host_overrides(&Origin::Agent("bot".into()), Vec::new())
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert_eq!(e.network_settings().unwrap(), before);

    // Bad input is refused whole.
    let err = e
        .set_host_overrides(&me(), vec![over("*.acme.test", "10.0.0.1")])
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert_eq!(e.network_settings().unwrap(), before);
}

/// A tunnelling HTTP proxy: answers `CONNECT host:port` (with the expected
/// credentials) and copies bytes both ways. Records each CONNECT line.
fn upstream_proxy(auth: &'static str) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let log = log.clone();
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if s.read_exact(&mut b).is_err() {
                        return;
                    }
                    head.push(b[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let line = head.lines().next().unwrap_or("").to_string();
                log.lock().unwrap().push(line.clone());
                if !head.contains(auth) {
                    let _ = s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
                    return;
                }
                let target = line.split_whitespace().nth(1).unwrap_or("").to_string();
                let Ok(up) = TcpStream::connect(&target) else {
                    let _ = s.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
                    return;
                };
                s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .unwrap();
                let (mut a, mut b2) = (s.try_clone().unwrap(), up.try_clone().unwrap());
                let (mut s, mut up) = (s, up);
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut a, &mut b2);
                    let _ = b2.shutdown(std::net::Shutdown::Write);
                });
                let _ = std::io::copy(&mut up, &mut s);
                let _ = s.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    (port, seen)
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_proxies_carry_proxy_traffic_to_the_checked_address() {
    use oxytalon_core::network::UpstreamInput;
    let dir = tempfile::tempdir().unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let port = origin();
    let (pport, seen) = upstream_proxy("Proxy-Authorization: Basic bWU6czNjcmV0\r\n");
    let e = open(&p);
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"host":"lab.test","cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "net", scope).unwrap();
    e.set_host_overrides(&me(), vec![over("lab.test", "127.0.0.1")])
        .unwrap();
    let s = e
        .set_upstream_proxies(
            &me(),
            vec![UpstreamInput {
                host: "*".into(),
                proxy: Some(format!("http://me:s3cret@127.0.0.1:{pport}")),
                keep_password: false,
            }],
        )
        .unwrap();
    assert_eq!(
        s.upstream[0].proxy.as_deref(),
        Some(format!("http://me@127.0.0.1:{pport}").as_str())
    );
    assert!(s.upstream[0].has_password);
    // The password is in neither the reply nor the audit log.
    let shown = serde_json::to_string(&s).unwrap();
    assert!(!shown.contains("s3cret"), "{shown}");
    let audit = serde_json::to_string(&e.audit(50).unwrap()).unwrap();
    assert!(audit.contains("network.upstream.set") && !audit.contains("s3cret"));

    let proxy = e
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();
    let get = move || {
        let mut s = TcpStream::connect(proxy).unwrap();
        write!(
            s,
            "GET http://lab.test:{port}/ HTTP/1.1\r\nHost: lab.test:{port}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        String::from_utf8_lossy(&out).into_owned()
    };
    let body = tokio::task::spawn_blocking(get).await.unwrap();
    assert!(
        body.starts_with("HTTP/1.1 200") && body.ends_with("hello"),
        "{body}"
    );
    // The upstream proxy was asked for the checked address, not the name.
    assert_eq!(
        seen.lock().unwrap().clone(),
        vec![format!("CONNECT 127.0.0.1:{port} HTTP/1.1")]
    );

    // Re-sent without the password but with keep_password, it still works;
    // a request to an out-of-scope port never reaches the upstream proxy.
    e.set_upstream_proxies(
        &me(),
        vec![UpstreamInput {
            host: "*".into(),
            proxy: Some(format!("http://me@127.0.0.1:{pport}")),
            keep_password: true,
        }],
    )
    .unwrap();
    let body = tokio::task::spawn_blocking(get).await.unwrap();
    assert!(body.ends_with("hello"), "{body}");
    let other = port.wrapping_add(1).max(1);
    let err = e.connector().connect("lab.test", other).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::OutOfScope);
    assert_eq!(seen.lock().unwrap().len(), 2);

    // Agents cannot change the rules.
    let err = e
        .set_upstream_proxies(&Origin::Agent("bot".into()), Vec::new())
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    e.stop_proxy(&me()).await.unwrap();
}

/// A TCP echo server standing in for a TLS origin a client pins.
fn echo() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = hits.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 || s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, hits)
}

/// CONNECT through the proxy, send bytes that start like a TLS record and
/// return what comes back (the proxy's 200 line stripped).
fn connect_and_send(proxy: std::net::SocketAddr, host: &str, port: u16) -> (String, Vec<u8>) {
    connect_and_send_bytes(proxy, host, port, b"\x16\x03\x01\x00\x05hello")
}

/// CONNECT through the proxy, send `hello` and read back as many bytes.
fn connect_and_send_bytes(
    proxy: std::net::SocketAddr,
    host: &str,
    port: u16,
    hello: &[u8],
) -> (String, Vec<u8>) {
    let mut s = TcpStream::connect(proxy).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    write!(
        s,
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
    )
    .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut b).unwrap_or(0) == 0 {
            break;
        }
        head.push(b[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    if !head.starts_with("HTTP/1.1 200") {
        return (head, Vec::new());
    }
    s.write_all(hello).unwrap();
    let mut back = vec![0u8; hello.len()];
    let got = s.read_exact(&mut back).map(|_| back).unwrap_or_default();
    (head, got)
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_passthrough_relays_matching_tunnels_untouched_and_unrecorded() {
    let dir = tempfile::tempdir().unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let (port, hits) = echo();
    let e = open(&p);
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"host":"*.lab.test","cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "net", scope).unwrap();
    e.set_host_overrides(
        &me(),
        vec![
            over("pinned.lab.test", "127.0.0.1"),
            over("other.lab.test", "127.0.0.1"),
        ],
    )
    .unwrap();
    let s = e
        .set_tls_passthrough(
            &me(),
            vec![format!("Pinned.lab.test:{port}"), "*.off.test".into()],
        )
        .unwrap();
    assert_eq!(s.passthrough[0], format!("pinned.lab.test:{port}"));
    let proxy = e
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();

    // A matching tunnel: the bytes reach the origin as sent and come back.
    let (head, back) =
        tokio::task::spawn_blocking(move || connect_and_send(proxy, "pinned.lab.test", port))
            .await
            .unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(back, b"\x16\x03\x01\x00\x05hello");
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Another host is intercepted: the proxy answers the TLS itself, so the
    // echo never sees the client's bytes.
    let (head, back) =
        tokio::task::spawn_blocking(move || connect_and_send(proxy, "other.lab.test", port))
            .await
            .unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_ne!(back, b"\x16\x03\x01\x00\x05hello");
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    // A pass-through rule does not open scope: an out-of-scope host is
    // refused at CONNECT.
    let (head, _) =
        tokio::task::spawn_blocking(move || connect_and_send(proxy, "x.off.test", port))
            .await
            .unwrap();
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");

    // Nothing from the pass-through tunnel was recorded.
    let page = e
        .query_flows("host:pinned.lab.test", 10, None, false)
        .unwrap();
    assert!(page.flows.is_empty(), "{:?}", page.flows);

    let audit = serde_json::to_string(&e.audit(50).unwrap()).unwrap();
    assert!(audit.contains("network.passthrough.set"));
    let err = e
        .set_tls_passthrough(&Origin::Agent("bot".into()), Vec::new())
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    e.stop_proxy(&me()).await.unwrap();
}

/// A real ClientHello for `name`, as a TLS client sends it.
fn client_hello(name: &str) -> Vec<u8> {
    let config = oxytalon_proxy::tls::upstream_config(&[b"http/1.1"]).unwrap();
    let name = rustls::pki_types::ServerName::try_from(name.to_string()).unwrap();
    let mut conn = rustls::ClientConnection::new(config, name).unwrap();
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out).unwrap();
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_passthrough_matches_the_client_hello_name_of_tunnels_by_address() {
    let dir = tempfile::tempdir().unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let (port, hits) = echo();
    let e = open(&p);
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "net", scope).unwrap();
    e.set_tls_passthrough(&me(), vec!["*.pinned.test".into()])
        .unwrap();
    let proxy = e
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();
    let hits_now = || hits.load(std::sync::atomic::Ordering::SeqCst);

    // A client tunnelling to an address, naming a pass-through host in its
    // ClientHello: relayed to that address as sent.
    let hello = client_hello("App.Pinned.test");
    let sent = hello.clone();
    let (head, back) = tokio::task::spawn_blocking(move || {
        connect_and_send_bytes(proxy, "127.0.0.1", port, &sent)
    })
    .await
    .unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(back, hello);
    assert_eq!(hits_now(), 1);

    // Another name over the same address is intercepted.
    let other = client_hello("other.test");
    let sent = other.clone();
    let (head, back) = tokio::task::spawn_blocking(move || {
        connect_and_send_bytes(proxy, "127.0.0.1", port, &sent)
    })
    .await
    .unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_ne!(back, other);
    assert_eq!(hits_now(), 1);

    // No rules: the hello is not waited on or read for a name.
    e.set_tls_passthrough(&me(), Vec::new()).unwrap();
    let hello = client_hello("app.pinned.test");
    tokio::task::spawn_blocking(move || connect_and_send_bytes(proxy, "127.0.0.1", port, &hello))
        .await
        .unwrap();
    assert_eq!(hits_now(), 1);
    e.stop_proxy(&me()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn client_certificates_are_stored_without_showing_the_key() {
    let dir = tempfile::tempdir().unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    // Any certificate and its key will do: a second CA's own pair.
    let other = tempfile::tempdir().unwrap();
    oxytalon_proxy::CertificateAuthority::load_or_create(other.path()).unwrap();
    let cert = std::fs::read_to_string(other.path().join("ca/ca.pem")).unwrap();
    let key = std::fs::read_to_string(other.path().join("ca/ca.key.pem")).unwrap();
    let key_body: String = key.lines().nth(1).unwrap().to_string();
    {
        let e = open(&p);
        let s = e
            .add_client_cert(&me(), "API.acme.test:443", &cert, &key)
            .unwrap();
        assert_eq!(s.client_certs.len(), 1);
        assert_eq!(s.client_certs[0].host, "api.acme.test:443");
        assert_eq!(s.client_certs[0].sha256.len(), 64);
        let shown = serde_json::to_string(&s).unwrap();
        assert!(!shown.contains(&key_body), "key shown: {shown}");
        let audit = serde_json::to_string(&e.audit(50).unwrap()).unwrap();
        assert!(audit.contains("network.client_cert.add"));
        assert!(!audit.contains(&key_body), "key audited");
        // The connector picks it for that destination only.
        let net = e.connector().net();
        assert!(net.client_cert_for("api.acme.test", 443).is_some());
        assert!(net.client_cert_for("api.acme.test", 8443).is_none());

        // Refused: a key that does not belong to the certificate, garbage,
        // a bad pattern, and agents.
        let third = tempfile::tempdir().unwrap();
        oxytalon_proxy::CertificateAuthority::load_or_create(third.path()).unwrap();
        let wrong = std::fs::read_to_string(third.path().join("ca/ca.key.pem")).unwrap();
        for (host, c, k) in [
            ("a.test", cert.as_str(), wrong.as_str()),
            ("a.test", "nope", key.as_str()),
            ("https://a.test", cert.as_str(), key.as_str()),
        ] {
            let err = e.add_client_cert(&me(), host, c, k).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument, "{host}");
        }
        let err = e
            .add_client_cert(&Origin::Agent("bot".into()), "a.test", &cert, &key)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert_eq!(e.network_settings().unwrap().client_certs.len(), 1);
    }
    // It persists, and is removed by pattern.
    let e = open(&p);
    assert_eq!(e.network_settings().unwrap().client_certs.len(), 1);
    let s = e.remove_client_cert(&me(), "api.acme.test:443").unwrap();
    assert!(s.client_certs.is_empty());
    assert!(e.connector().net().client_certs.is_empty());
    let err = e
        .remove_client_cert(&me(), "api.acme.test:443")
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);
}
