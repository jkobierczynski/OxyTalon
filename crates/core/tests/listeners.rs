//! The proxy listener table: several saved listeners run at once, start with
//! the daemon, follow changes to their rows, can refuse HTTP/2, and only a
//! person changes them.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use oxytalon_core::listeners::ListenerSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn me() -> Origin {
    Origin::User("tester".into())
}

fn open(project: &Path) -> Arc<Engine> {
    let ip = "127.0.0.1".parse().unwrap();
    Engine::open(
        project,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::Static([("localhost".to_string(), vec![ip])].into()),
        "test",
    )
    .unwrap()
}

fn engine(project: &Path) -> Arc<Engine> {
    drop(Store::create(project).unwrap());
    let e = open(project);
    let scope: Scope =
        serde_json::from_str(r#"{"allow":[{"host":"localhost","cidr":"127.0.0.1/32"}]}"#).unwrap();
    e.new_engagement(&me(), "listeners", scope).unwrap();
    e
}

fn row(name: &str, autostart: bool, http1_only: bool) -> ListenerSpec {
    ListenerSpec {
        name: name.into(),
        listen: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        start_with_daemon: autostart,
        http1_only,
        ca_page: true,
        person: None,
    }
}

fn running(e: &Engine, name: &str) -> Option<SocketAddr> {
    e.proxy_listeners()
        .unwrap()
        .listeners
        .into_iter()
        .find(|l| l.spec.name == name)
        .and_then(|l| l.running)
}

/// CONNECT through a listener and complete TLS offering h2 and HTTP/1.1;
/// the protocol the proxy chose.
async fn alpn(e: &Engine, proxy: SocketAddr) -> Option<Vec<u8>> {
    let mut c = TcpStream::connect(proxy).await.unwrap();
    c.write_all(b"CONNECT localhost:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 39];
    c.read_exact(&mut buf).await.unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(e.ca().unwrap().cert_der().clone()).unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), c)
        .await
        .unwrap();
    tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec)
}

#[tokio::test(flavor = "multi_thread")]
async fn saved_listeners_run_together_and_follow_their_rows() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    // An absent table: nothing listens.
    let l = e.proxy_listeners().unwrap();
    assert!(l.listeners.is_empty() && l.adhoc.is_none());

    e.set_proxy_listeners(
        &me(),
        vec![
            row("main", true, false),
            row("h1", true, true),
            row("spare", false, false),
        ],
    )
    .await
    .unwrap();
    // Saving does not start rows that are not running.
    assert!(e.proxy_listening().is_empty());
    e.start_saved_listeners().await;
    let main = running(&e, "main").expect("main started with the daemon");
    let h1 = running(&e, "h1").expect("h1 started with the daemon");
    assert_eq!(running(&e, "spare"), None, "not marked to start");
    assert_eq!(e.proxy_listening().len(), 2);

    // The HTTP/1.1-only listener offers no h2.
    assert_eq!(alpn(&e, main).await.as_deref(), Some(&b"h2"[..]));
    assert_eq!(alpn(&e, h1).await.as_deref(), Some(&b"http/1.1"[..]));

    // Start and stop one by name.
    let spare = e.start_listener(&me(), "spare").await.unwrap();
    assert!(
        spare
            .listeners
            .iter()
            .any(|l| l.spec.name == "spare" && l.running.is_some())
    );
    let err = e.start_listener(&me(), "spare").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    e.stop_listener(&me(), "spare").await.unwrap();
    assert_eq!(
        e.stop_listener(&me(), "spare").await.unwrap_err().code,
        ErrorCode::Conflict
    );
    assert_eq!(
        e.start_listener(&me(), "nope").await.unwrap_err().code,
        ErrorCode::NotFound
    );

    // A changed row restarts with its new settings; a removed row stops.
    e.set_proxy_listeners(
        &me(),
        vec![row("main", true, true), row("spare", false, false)],
    )
    .await
    .unwrap();
    let main = running(&e, "main").expect("main restarted");
    assert_eq!(alpn(&e, main).await.as_deref(), Some(&b"http/1.1"[..]));
    assert!(
        TcpStream::connect(h1).await.is_err(),
        "the removed listener no longer accepts"
    );
    assert_eq!(e.proxy_listening().len(), 1);

    // `proxy start` refuses while a listener runs; `proxy stop` stops all.
    let err = e
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert!(e.stop_proxy(&me()).await.unwrap());
    assert!(e.proxy_listening().is_empty());

    let audit = serde_json::to_string(&e.audit(100).unwrap()).unwrap();
    for action in ["proxy.listeners.set", "proxy.start", "proxy.stop"] {
        assert!(audit.contains(action), "{action}: {audit}");
    }
    assert!(audit.contains("\"name\":\"h1\""), "{audit}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_table_persists_and_starts_with_the_next_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.set_proxy_listeners(&me(), vec![row("main", true, true)])
        .await
        .unwrap();
    e.shutting_down(&Origin::System);
    drop(e);
    let e = open(dir.path());
    let l = e.proxy_listeners().unwrap();
    assert_eq!(l.listeners.len(), 1);
    assert!(l.listeners[0].spec.http1_only);
    e.start_saved_listeners().await;
    assert!(running(&e, "main").is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_person_changes_listeners_and_tables_are_checked() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let agent = Origin::Agent("bot".into());
    let err = e
        .set_proxy_listeners(&agent, vec![row("main", true, false)])
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{err}");
    e.set_proxy_listeners(&me(), vec![row("main", false, false)])
        .await
        .unwrap();
    for err in [
        e.start_listener(&agent, "main").await.unwrap_err(),
        e.stop_listener(&agent, "main").await.unwrap_err(),
    ] {
        assert_eq!(err.code, ErrorCode::PermissionDenied, "{err}");
    }
    assert!(e.proxy_listening().is_empty());

    let mut lan = row("lan", true, false);
    lan.listen = "0.0.0.0:0".parse().unwrap();
    let err = e
        .set_proxy_listeners(&me(), vec![lan.clone()])
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{err}");
    let err = e
        .set_proxy_listeners(&me(), vec![row("a", true, false), row("a", true, false)])
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument, "{err}");
    // Refused tables change nothing.
    assert_eq!(e.proxy_listeners().unwrap().listeners.len(), 1);
}
