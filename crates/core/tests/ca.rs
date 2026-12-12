//! The project CA: export with key, import and regenerate are person-only,
//! audited by certificate hash (never the key), and a running proxy signs
//! with the new CA at its next handshake.

use std::path::Path;
use std::sync::Arc;

use oxytalon_core::{Engine, EventKind, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn me() -> Origin {
    Origin::User("tester".into())
}

fn agent() -> Origin {
    Origin::Agent("bot".into())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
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
    e.new_engagement(&me(), "ca", scope).unwrap();
    e
}

/// A CA from outside OxyTalon, made with rcgen: certificate and PKCS#8 key.
fn outside_ca() -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "Example Pentest Ltd");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Example Interception CA");
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(2035, 1, 1);
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

/// CONNECT through the proxy and complete TLS trusting only `root`; the
/// chain the proxy presented.
async fn handshake(proxy: std::net::SocketAddr, root: CertificateDer<'static>) -> Vec<Vec<u8>> {
    let mut c = TcpStream::connect(proxy).await.unwrap();
    c.write_all(b"CONNECT localhost:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 39];
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"HTTP/1.1 200 Connection established\r\n\r\n");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), c)
        .await
        .expect("the proxy's leaf verifies against the CA in use");
    tls.get_ref()
        .1
        .peer_certificates()
        .unwrap()
        .iter()
        .map(|c| c.as_ref().to_vec())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_running_proxy_signs_with_an_imported_and_then_a_regenerated_ca() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let proxy = e
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();
    let mut events = e.subscribe();
    let first = e.ca().unwrap();
    let chain = handshake(proxy, first.cert_der().clone()).await;
    assert_eq!(chain[1], first.cert_der().as_ref());

    let (cert, key) = outside_ca();
    let info = e.import_ca(&me(), &cert, &key).unwrap();
    assert!(info.imported);
    assert_eq!(
        info.subject,
        "CN=Example Interception CA, O=Example Pentest Ltd"
    );
    assert_ne!(info.leaf_spki_sha256, first.leaf_spki_sha256());
    let imported = e.ca().unwrap();
    assert_eq!(imported.info(), info);
    let chain = handshake(proxy, imported.cert_der().clone()).await;
    assert_eq!(chain[1], imported.cert_der().as_ref(), "live, no restart");
    let ev = events.recv().await.unwrap();
    assert!(matches!(ev.kind, EventKind::CaChanged));

    let info = e.regenerate_ca(&me()).unwrap();
    assert!(!info.imported);
    let fresh = e.ca().unwrap();
    let chain = handshake(proxy, fresh.cert_der().clone()).await;
    assert_eq!(chain[1], fresh.cert_der().as_ref());

    // The export hands back the CA in use with its key.
    let (cert_pem, key_pem) = e.export_ca_key(&me()).unwrap();
    assert_eq!(cert_pem, fresh.cert_pem());
    assert!(key_pem.starts_with("-----BEGIN PRIVATE KEY-----"));

    // Audited by hash, never the key material.
    let audit = serde_json::to_string(&e.audit(50).unwrap()).unwrap();
    for action in ["ca.import", "ca.regenerate", "ca.export_key"] {
        assert!(audit.contains(action), "{action}: {audit}");
    }
    assert!(audit.contains(&hex(&imported.cert_sha256())));
    assert!(audit.contains(&hex(&fresh.cert_sha256())));
    assert!(!audit.contains("PRIVATE KEY"));
    let body = |pem: &str| pem.lines().nth(1).unwrap().to_string();
    assert!(!audit.contains(&body(&key)));
    assert!(!audit.contains(&body(&key_pem)));

    e.stop_proxy(&me()).await.ok();
    drop(e);
}

#[tokio::test(flavor = "multi_thread")]
async fn agents_cannot_touch_the_ca_and_bad_imports_change_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let before = e.ca_info().unwrap();
    let (cert, key) = outside_ca();
    for err in [
        e.export_ca_key(&agent()).map(|_| ()).unwrap_err(),
        e.import_ca(&agent(), &cert, &key).map(|_| ()).unwrap_err(),
        e.regenerate_ca(&agent()).map(|_| ()).unwrap_err(),
    ] {
        assert_eq!(err.code, ErrorCode::PermissionDenied, "{err}");
    }
    let (_, other_key) = outside_ca();
    let err = e.import_ca(&me(), &cert, &other_key).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    let err = e
        .import_ca(&me(), &cert, &"x".repeat(70 * 1024))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert_eq!(e.ca_info().unwrap(), before);
    let audit = serde_json::to_string(&e.audit(50).unwrap()).unwrap();
    assert!(!audit.contains("ca.import"), "{audit}");
}
