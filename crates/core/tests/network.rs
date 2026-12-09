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
    e.stop_proxy(&me()).unwrap();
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
