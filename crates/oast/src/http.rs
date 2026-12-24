//! A minimal HTTP/1.1 client (hyper) for infrastructure: an interactsh
//! server, and the extension registries and the vulnerability feed a person
//! added.
//!
//! **Deliberately not scope-checked.** Every target-bound request in
//! OxyTalon leaves through `oxytalon-net`'s connector, which checks scope on
//! the resolved address. An OAST server, a registry or the feed is no target: it
//! is infrastructure a person chose, like the managed browser's own
//! connections, so traffic to it goes straight out with the system
//! resolver. Callers pass only configured servers, never an address from
//! traffic, an extension or a reply; redirects are not followed.
//!
//! HTTPS verifies the server against `SSL_CERT_FILE` when it is set, else the
//! operating system's trust store (`rustls-native-certs`: the Windows
//! certificate store, the macOS keychain, the usual Linux and BSD bundles).

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use oxytalon_model::Error;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;

use crate::{Result, ServerUrl};

/// Whole-request timeout: connect, TLS, request and reply.
pub const TIMEOUT: Duration = Duration::from_secs(15);
/// Largest reply body read (a poll with many interactions).
pub const MAX_REPLY: usize = 16 << 20;

/// The roots that verify a server: the PEM file in
/// `SSL_CERT_FILE` when set, else the operating system's trust store.
fn load_roots() -> std::result::Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(path) = std::env::var_os("SSL_CERT_FILE") {
        let iter = CertificateDer::pem_file_iter(&path)
            .map_err(|e| format!("cannot read SSL_CERT_FILE: {e}"))?;
        roots.add_parsable_certificates(iter.flatten());
    } else {
        let native = rustls_native_certs::load_native_certs();
        roots.add_parsable_certificates(native.certs);
    }
    if roots.is_empty() {
        return Err(
            "no CA certificates found to verify the server (set SSL_CERT_FILE to a PEM bundle, or name the server with http://)"
                .into(),
        );
    }
    Ok(roots)
}

/// The TLS client config, built once.
fn tls_config() -> Result<Arc<rustls::ClientConfig>> {
    static CONFIG: OnceLock<std::result::Result<Arc<rustls::ClientConfig>, String>> =
        OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let roots = load_roots()?;
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Ok(Arc::new(config))
        })
        .clone()
        .map_err(Error::internal)
}

/// A reply: status and body.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    /// Where a redirect points. It is not followed.
    pub location: Option<String>,
    pub body: Bytes,
}

/// Send one request and read the reply. `path` includes any query.
pub async fn request(
    server: &ServerUrl,
    method: http::Method,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Vec<u8>>,
) -> Result<Reply> {
    tokio::time::timeout(
        TIMEOUT,
        send(server, method, path, headers, body, MAX_REPLY),
    )
    .await
    .map_err(|_| Error::internal(format!("{server}: timed out after {TIMEOUT:?}")))?
}

/// Download a file of at most `max` bytes.
pub async fn get(server: &ServerUrl, path: &str, max: usize, timeout: Duration) -> Result<Reply> {
    tokio::time::timeout(
        timeout,
        send(server, http::Method::GET, path, &[], None, max),
    )
    .await
    .map_err(|_| Error::internal(format!("{server}: timed out after {timeout:?}")))?
}

async fn send(
    server: &ServerUrl,
    method: http::Method,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Vec<u8>>,
    max: usize,
) -> Result<Reply> {
    let err =
        |what: &str, e: &dyn std::fmt::Display| Error::internal(format!("{server}: {what}: {e}"));
    let tcp = TcpStream::connect((server.host.as_str(), server.port))
        .await
        .map_err(|e| err("connect", &e))?;
    let _ = tcp.set_nodelay(true);
    let mut req = http::Request::builder()
        .method(method)
        .uri(path)
        .header(http::header::HOST, server.authority())
        .header(
            http::header::USER_AGENT,
            concat!("oxytalon/", env!("CARGO_PKG_VERSION")),
        );
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = req
        .body(Full::new(Bytes::from(body.unwrap_or_default())))
        .map_err(|e| err("request", &e))?;
    if server.tls {
        let name =
            ServerName::try_from(server.host.clone()).map_err(|e| err("TLS server name", &e))?;
        let tls = tokio_rustls::TlsConnector::from(tls_config()?)
            .connect(name, tcp)
            .await
            .map_err(|e| err("TLS", &e))?;
        exchange(TokioIo::new(tls), req, server, max).await
    } else {
        exchange(TokioIo::new(tcp), req, server, max).await
    }
}

async fn exchange<I>(
    io: I,
    req: http::Request<Full<Bytes>>,
    server: &ServerUrl,
    max: usize,
) -> Result<Reply>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let err =
        |what: &str, e: &dyn std::fmt::Display| Error::internal(format!("{server}: {what}: {e}"));
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| err("handshake", &e))?;
    let conn = tokio::spawn(conn);
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| err("request", &e))?;
    let status = resp.status().as_u16();
    let location = resp
        .headers()
        .get(http::header::LOCATION)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
    let body = Limited::new(resp.into_body(), max)
        .collect()
        .await
        .map_err(|e| err("reply", &e))?
        .to_bytes();
    conn.abort();
    Ok(Reply {
        status,
        location,
        body,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_system_trust_store_has_roots() {
        // With SSL_CERT_FILE unset this reads the OS store: the Windows
        // certificate store, the macOS keychain or the Linux bundle. CI runs
        // it on all three.
        if std::env::var_os("SSL_CERT_FILE").is_some() {
            return;
        }
        let roots = super::load_roots().expect("the OS trust store loads");
        assert!(roots.len() > 10, "only {} roots", roots.len());
    }
}
