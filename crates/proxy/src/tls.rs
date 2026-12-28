//! TLS on both sides of an intercepted connection.
//!
//! Client side: read the ClientHello first, then answer with a leaf minted for
//! the name the client asked for (SNI), falling back to the CONNECT host when
//! there is no SNI (clients connecting to an IP address).
//!
//! Target side: a testing proxy must reach targets with self-signed, expired
//! or mismatched certificates, so the upstream connection does not reject
//! certificates. Handshake signatures are still verified, and the TLS details
//! are recorded on the flow.

use std::sync::Arc;

use oxytalon_model::{Error, TlsInfo};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

use crate::ca::CertificateAuthority;

pub const ALPN_H2: &[u8] = b"h2";
pub const ALPN_HTTP11: &[u8] = b"http/1.1";

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn tls_err(e: impl std::fmt::Display) -> Error {
    Error::internal(format!("tls: {e}"))
}

/// What the client asked for in its ClientHello.
#[derive(Debug, Clone, Default)]
pub struct ClientHelloInfo {
    pub sni: Option<String>,
    pub alpn: Vec<Vec<u8>>,
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// The most ClientHello bytes [`peek_sni`] is given before giving up.
pub const MAX_HELLO: usize = 32 * 1024;

/// What the first bytes of a TLS connection say about its server name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniPeek {
    /// The ClientHello is not complete yet: read more.
    More,
    /// A complete ClientHello, with its server name (lower case, no
    /// trailing dot), or none. Also `Done(None)` for bytes that are not a
    /// ClientHello at all.
    Done(Option<String>),
}

/// Read the server name from a client's first TLS bytes without answering
/// them: the bytes stay the caller's, to relay or to hand to [`accept`].
pub fn peek_sni(buf: &[u8]) -> SniPeek {
    if buf.len() > MAX_HELLO {
        return SniPeek::Done(None);
    }
    let mut acceptor = rustls::server::Acceptor::default();
    let mut cursor = std::io::Cursor::new(buf);
    while (cursor.position() as usize) < buf.len() {
        match acceptor.read_tls(&mut cursor) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => return SniPeek::Done(None),
        }
    }
    match acceptor.accept() {
        Ok(Some(accepted)) => SniPeek::Done(
            accepted
                .client_hello()
                .server_name()
                .map(|n| n.trim_end_matches('.').to_ascii_lowercase()),
        ),
        Ok(None) => SniPeek::More,
        Err(_) => SniPeek::Done(None),
    }
}

/// Complete a TLS handshake with a client, impersonating the host it asked for.
/// `supported_alpn` lists the protocols this proxy can speak, in preference order;
/// the client's offer is intersected with it.
pub async fn accept<S>(
    ca: &CertificateAuthority,
    stream: S,
    fallback_host: &str,
    supported_alpn: &[&[u8]],
) -> Result<(tokio_rustls::server::TlsStream<S>, ClientHelloInfo), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
    let start = acceptor.await.map_err(tls_err)?;
    let hello = start.client_hello();
    let info = ClientHelloInfo {
        sni: hello.server_name().map(str::to_owned),
        alpn: hello
            .alpn()
            .map(|a| a.map(<[u8]>::to_vec).collect())
            .unwrap_or_default(),
    };
    let host = info.sni.as_deref().unwrap_or(fallback_host);
    let key = ca.leaf(host)?;
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(tls_err)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixed(key)));
    config.alpn_protocols = supported_alpn
        .iter()
        .filter(|p| info.alpn.iter().any(|o| o == *p))
        .map(|p| p.to_vec())
        .collect();
    let tls = start.into_stream(Arc::new(config)).await.map_err(tls_err)?;
    Ok((tls, info))
}

/// Accepts any certificate chain; still checks handshake signatures.
#[derive(Debug)]
struct AcceptAnyCert(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Client configuration for connections to targets, offering `alpn`.
pub fn upstream_config(alpn: &[&[u8]]) -> Result<Arc<ClientConfig>, Error> {
    let provider = provider();
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(tls_err)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(config))
}

/// Presents one certificate whatever the server asks for.
#[derive(Debug)]
struct ClientCertResolver(Arc<CertifiedKey>);

impl rustls::client::ResolvesClientCert for ClientCertResolver {
    fn resolve(&self, _hints: &[&[u8]], _schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// What a client certificate holds, for display: never key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertSummary {
    /// SHA-256 of the leaf certificate (DER), hex.
    pub sha256: String,
    /// Certificates in the chain, leaf included.
    pub chain_len: usize,
}

/// Load a PEM chain (leaf first) and its PEM private key (PKCS#8, PKCS#1
/// or SEC1), checking that the key belongs to the leaf.
pub fn load_client_cert(
    chain_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Arc<CertifiedKey>, ClientCertSummary), Error> {
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::pem::PemObject;
    let (chain, summary) = client_chain(chain_pem)?;
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| {
        Error::invalid(format!(
            "client certificate: no usable PEM private key (PKCS#8, RSA or EC; unencrypted): {e}"
        ))
    })?;
    let certified = CertifiedKey::from_der(chain, key, &provider())
        .map_err(|e| Error::invalid(format!("client certificate: {e}")))?;
    Ok((Arc::new(certified), summary))
}

/// What a certificate chain is, without its key.
pub fn client_cert_summary(chain_pem: &[u8]) -> Result<ClientCertSummary, Error> {
    client_chain(chain_pem).map(|(_, s)| s)
}

fn client_chain(
    chain_pem: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, ClientCertSummary), Error> {
    use rustls::pki_types::pem::PemObject;
    use sha2::{Digest, Sha256};
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(chain_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| {
            Error::invalid(format!(
                "client certificate: not a PEM certificate chain: {e}"
            ))
        })?;
    let Some(leaf) = chain.first() else {
        return Err(Error::invalid(
            "client certificate: no CERTIFICATE block in the PEM (convert a .p12 with `openssl pkcs12 -in cert.p12 -out cert.pem -nodes`)",
        ));
    };
    let summary = ClientCertSummary {
        sha256: Sha256::digest(leaf.as_ref())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        chain_len: chain.len(),
    };
    Ok((chain, summary))
}

/// The client configuration for a TLS connection to `host:port`: `base`,
/// or `base` presenting the client certificate the network settings name
/// for that destination (with session resumption off, so a session made
/// without it is never resumed).
pub fn for_target(
    base: &Arc<ClientConfig>,
    connector: &oxytalon_net::Connector,
    host: &str,
    port: u16,
) -> Result<Arc<ClientConfig>, Error> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    type Cache = HashMap<(Arc<[u8]>, Arc<[u8]>), Arc<CertifiedKey>>;
    static KEYS: OnceLock<Mutex<Cache>> = OnceLock::new();
    let net = connector.net();
    let Some(cert) = net.client_cert_for(host, port) else {
        return Ok(base.clone());
    };
    if cert.key_pem.is_empty() {
        return Err(Error::new(
            oxytalon_model::ErrorCode::Conflict,
            format!(
                "client certificate for {}: its private key cannot be read, see `oxytalon status`",
                cert.dest
            ),
        ));
    }
    let cache_key = (cert.chain_pem.clone(), cert.key_pem.clone());
    let keys = KEYS.get_or_init(Default::default);
    let cached = keys
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&cache_key)
        .cloned();
    let key = match cached {
        Some(k) => k,
        None => {
            let (k, _) = load_client_cert(&cert.chain_pem, &cert.key_pem)?;
            let mut map = keys.lock().unwrap_or_else(|p| p.into_inner());
            if map.len() >= 64 {
                map.clear();
            }
            map.insert(cache_key, k.clone());
            k
        }
    };
    let mut config = (**base).clone();
    config.client_auth_cert_resolver = Arc::new(ClientCertResolver(key));
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

/// TLS handshake with a target over an already scope-checked TCP stream.
/// `sni` is sent unless it is an IP address.
pub async fn connect<S>(
    config: Arc<ClientConfig>,
    stream: S,
    sni: &str,
) -> Result<(tokio_rustls::client::TlsStream<S>, TlsInfo), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let host = sni.trim_start_matches('[').trim_end_matches(']');
    let name = ServerName::try_from(host.to_string())
        .map_err(|_| Error::invalid(format!("invalid TLS server name {sni:?}")))?;
    let send_sni = matches!(name, ServerName::DnsName(_));
    let tls = TlsConnector::from(config)
        .connect(name, stream)
        .await
        .map_err(tls_err)?;
    let (_, conn) = tls.get_ref();
    let info = TlsInfo {
        sni: send_sni.then(|| host.to_string()),
        version: conn.protocol_version().map(|v| format!("{v:?}")),
        cipher: conn
            .negotiated_cipher_suite()
            .map(|c| format!("{:?}", c.suite())),
        alpn: conn
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned()),
    };
    Ok((tls, info))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// The first bytes a rustls client sends to `name` (a ClientHello).
    fn hello_for(name: &str) -> Vec<u8> {
        let config = upstream_config(&[ALPN_HTTP11]).unwrap();
        let name = ServerName::try_from(name.to_string()).unwrap();
        let mut conn = rustls::ClientConnection::new(config, name).unwrap();
        let mut out = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut out).unwrap();
        }
        out
    }

    #[test]
    fn the_server_name_is_read_from_a_client_hello_in_pieces() {
        let hello = hello_for("App.Pinned.Test");
        assert_eq!(
            peek_sni(&hello),
            SniPeek::Done(Some("app.pinned.test".into()))
        );
        // Cut anywhere, the hello asks for more until it is whole.
        for cut in [1, 5, 6, hello.len() / 2, hello.len() - 1] {
            assert_eq!(peek_sni(&hello[..cut]), SniPeek::More, "cut at {cut}");
        }
        // A client connecting by address sends no name.
        assert_eq!(peek_sni(&hello_for("127.0.0.1")), SniPeek::Done(None));
        // Bytes that only look like a TLS record are not a ClientHello.
        assert_eq!(peek_sni(b"\x16\x03\x01\x00\x05hello"), SniPeek::Done(None));
        assert_eq!(peek_sni(&vec![0x16; MAX_HELLO + 1]), SniPeek::Done(None));
    }

    /// A client that trusts only the project CA, as a managed browser would.
    fn trusting_client(ca: &CertificateAuthority, alpn: &[&[u8]]) -> TlsConnector {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.cert_der().clone()).unwrap();
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        TlsConnector::from(Arc::new(config))
    }

    async fn intercept(
        host: &str,
        fallback: &str,
        alpn: &[&[u8]],
    ) -> (ClientHelloInfo, Option<Vec<u8>>) {
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(CertificateAuthority::load_or_create(dir.path()).unwrap());
        let (client_io, proxy_io) = tokio::io::duplex(1 << 16);
        let connector = trusting_client(&ca, alpn);
        let name = ServerName::try_from(host.to_string()).unwrap();
        let client = tokio::spawn(async move {
            let mut tls = connector
                .connect(name, client_io)
                .await
                .expect("client trusts the minted leaf");
            tls.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");
            tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec)
        });
        let (mut tls, info) = accept(&ca, proxy_io, fallback, &[ALPN_H2, ALPN_HTTP11])
            .await
            .unwrap();
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        tls.write_all(b"pong").await.unwrap();
        tls.flush().await.unwrap();
        (info, client.await.unwrap())
    }

    #[tokio::test]
    async fn client_trusting_the_ca_accepts_minted_leaf_for_sni() {
        let (info, alpn) = intercept("www.example.test", "ignored", &[ALPN_HTTP11]).await;
        assert_eq!(info.sni.as_deref(), Some("www.example.test"));
        assert_eq!(alpn.as_deref(), Some(ALPN_HTTP11));
    }

    #[tokio::test]
    async fn ip_target_without_sni_uses_connect_host() {
        let (info, alpn) = intercept("10.1.2.3", "10.1.2.3", &[]).await;
        assert_eq!(info.sni, None);
        assert_eq!(alpn, None);
    }

    #[tokio::test]
    async fn upstream_accepts_untrusted_target_certificate() {
        // A target with a certificate from a CA nobody trusts.
        let dir = tempfile::tempdir().unwrap();
        let target_ca = CertificateAuthority::load_or_create(dir.path()).unwrap();
        let mut server = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Fixed(target_ca.leaf("self-signed.test").unwrap())));
        server.alpn_protocols = vec![ALPN_H2.to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let (a, b) = tokio::io::duplex(1 << 16);
        let srv = tokio::spawn(async move {
            let mut tls = acceptor.accept(b).await.unwrap();
            tls.write_all(b"hi").await.unwrap();
            tls.flush().await.unwrap();
        });
        let (mut tls, info) = connect(
            upstream_config(&[ALPN_H2, ALPN_HTTP11]).unwrap(),
            a,
            "self-signed.test",
        )
        .await
        .unwrap();
        let mut buf = [0u8; 2];
        tls.read_exact(&mut buf).await.unwrap();
        srv.await.unwrap();
        assert_eq!(info.sni.as_deref(), Some("self-signed.test"));
        assert_eq!(info.alpn.as_deref(), Some("h2"));
        assert!(info.version.is_some() && info.cipher.is_some());
    }

    /// Requires a client certificate and records the leaf it got; accepts
    /// any (the test checks which one arrived).
    #[derive(Debug)]
    struct RecordClientCert(Arc<CryptoProvider>, Arc<std::sync::Mutex<Option<Vec<u8>>>>);

    impl rustls::server::danger::ClientCertVerifier for RecordClientCert {
        fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
            &[]
        }
        fn verify_client_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _now: UnixTime,
        ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
            *self.1.lock().unwrap() = Some(end_entity.to_vec());
            Ok(rustls::server::danger::ClientCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    fn client_identity(name: &str) -> (String, String) {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
        (cert.pem(), signing_key.serialize_pem())
    }

    /// Handshake with a server that requires a client certificate; returns
    /// whether it succeeded and the leaf the server saw.
    async fn mtls(config: Arc<ClientConfig>) -> (bool, Option<Vec<u8>>) {
        let dir = tempfile::tempdir().unwrap();
        let target_ca = CertificateAuthority::load_or_create(dir.path()).unwrap();
        let seen = Arc::new(std::sync::Mutex::new(None));
        let server = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(Arc::new(RecordClientCert(provider(), seen.clone())))
            .with_cert_resolver(Arc::new(Fixed(target_ca.leaf("mtls.test").unwrap())));
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let (a, b) = tokio::io::duplex(1 << 16);
        let srv = tokio::spawn(async move {
            let Ok(mut tls) = acceptor.accept(b).await else {
                return false;
            };
            tls.write_all(b"hi").await.is_ok() && tls.flush().await.is_ok()
        });
        let ok = match connect(config, a, "mtls.test").await {
            Ok((mut tls, _)) => {
                let mut buf = [0u8; 2];
                tls.read_exact(&mut buf).await.is_ok()
            }
            Err(_) => false,
        };
        let served = srv.await.unwrap();
        let leaf = seen.lock().unwrap().clone();
        (ok && served, leaf)
    }

    fn connector_with(certs: Vec<oxytalon_net::ClientCert>) -> oxytalon_net::Connector {
        let (_s, scope) = tokio::sync::watch::channel(Arc::new(oxytalon_model::ScopeLayers {
            system: oxytalon_model::scope::SystemScope::Absent,
            engagement: None,
            working: None,
        }));
        let (_n, net) = tokio::sync::watch::channel(Arc::new(oxytalon_net::NetConfig {
            client_certs: certs,
            ..Default::default()
        }));
        oxytalon_net::Connector::new(scope, Default::default()).with_net(net)
    }

    #[tokio::test]
    async fn the_matching_client_certificate_is_presented() {
        let (cert_pem, key_pem) = client_identity("tester");
        let (_, summary) = load_client_cert(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
        assert_eq!(summary.chain_len, 1);
        let c = connector_with(vec![oxytalon_net::ClientCert {
            dest: "*.mtls.test:443".parse().unwrap(),
            chain_pem: Arc::from(cert_pem.as_bytes()),
            key_pem: Arc::from(key_pem.as_bytes()),
        }]);
        let base = upstream_config(&[ALPN_HTTP11]).unwrap();
        // A matching destination: the server sees our leaf.
        let config = for_target(&base, &c, "api.mtls.test", 443).unwrap();
        let (ok, leaf) = mtls(config).await;
        assert!(ok, "handshake with the certificate");
        let leaf = leaf.expect("a certificate was presented");
        let sha: String = {
            use sha2::{Digest, Sha256};
            Sha256::digest(&leaf)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        assert_eq!(sha, summary.sha256);
        // Another port or host: no certificate, and a server that requires
        // one refuses the handshake.
        for (host, port) in [("api.mtls.test", 8443), ("other.test", 443)] {
            let config = for_target(&base, &c, host, port).unwrap();
            assert!(Arc::ptr_eq(&config, &base), "{host}:{port}");
            let (ok, leaf) = mtls(config).await;
            assert!(!ok && leaf.is_none(), "{host}:{port}");
        }
    }

    #[test]
    fn client_certificates_are_checked_when_loaded() {
        let (cert_a, key_a) = client_identity("a");
        let (_, key_b) = client_identity("b");
        // Both in one file works (cert blocks then key block).
        let both = format!("{cert_a}{key_a}");
        assert!(load_client_cert(both.as_bytes(), both.as_bytes()).is_ok());
        for (chain, key, why) in [
            ("", key_a.as_str(), "no certificate"),
            ("garbage", key_a.as_str(), "no certificate"),
            (cert_a.as_str(), "", "no key"),
            (
                cert_a.as_str(),
                key_b.as_str(),
                "a key of another certificate",
            ),
        ] {
            let err = load_client_cert(chain.as_bytes(), key.as_bytes()).unwrap_err();
            assert_eq!(
                err.code,
                oxytalon_model::ErrorCode::InvalidArgument,
                "{why}"
            );
            assert!(
                !err.message.contains("PRIVATE KEY-----\nM"),
                "{why}: no key echoed"
            );
        }
    }
}
