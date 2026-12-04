//! A minimal HTTP/1.1 client (hyper) for talking to an interactsh server.
//!
//! **Deliberately not scope-checked.** Every target-bound request in
//! OxyTalon leaves through `oxytalon-net`'s connector, which checks scope on
//! the resolved address. An OAST server is not a target: it is
//! infrastructure the tester chose (a public interactsh server or their
//! own), like the managed browser's own connections, so traffic to it goes
//! straight out with the system resolver. Nothing here can reach a host
//! other than the configured OAST servers.
//!
//! HTTPS verifies the server against the system's PEM bundle
//! (`SSL_CERT_FILE`, else the usual Linux, BSD and macOS paths). Windows has
//! no PEM bundle: set `SSL_CERT_FILE`, or name the server with `http://`.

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

/// Where the system's CA bundle usually is.
const BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/ssl/cert.pem",
    "/usr/local/etc/ssl/cert.pem",
    "/usr/local/share/certs/ca-root-nss.crt",
];

fn load_roots() -> std::result::Result<rustls::RootCertStore, String> {
    let env = std::env::var_os("SSL_CERT_FILE").map(std::path::PathBuf::from);
    let candidates = env
        .iter()
        .cloned()
        .chain(BUNDLES.iter().map(std::path::PathBuf::from));
    for path in candidates {
        let Ok(iter) = CertificateDer::pem_file_iter(&path) else {
            continue;
        };
        let mut roots = rustls::RootCertStore::empty();
        let (added, _) = roots.add_parsable_certificates(iter.flatten());
        if added > 0 {
            return Ok(roots);
        }
    }
    Err(
        "no CA bundle found to verify the interactsh server (set SSL_CERT_FILE to a PEM bundle, or name the server with http://)"
            .into(),
    )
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
    tokio::time::timeout(TIMEOUT, send(server, method, path, headers, body))
        .await
        .map_err(|_| Error::internal(format!("{server}: timed out after {TIMEOUT:?}")))?
}

async fn send(
    server: &ServerUrl,
    method: http::Method,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Vec<u8>>,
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
        exchange(TokioIo::new(tls), req, server).await
    } else {
        exchange(TokioIo::new(tcp), req, server).await
    }
}

async fn exchange<I>(io: I, req: http::Request<Full<Bytes>>, server: &ServerUrl) -> Result<Reply>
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
    let body = Limited::new(resp.into_body(), MAX_REPLY)
        .collect()
        .await
        .map_err(|e| err("reply", &e))?
        .to_bytes();
    conn.abort();
    Ok(Reply { status, body })
}
