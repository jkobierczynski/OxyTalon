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
}
