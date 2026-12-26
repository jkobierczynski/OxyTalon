//! Replay: send a request again, exactly as written, and compare messages.
//!
//! [`send`] takes raw request bytes and a [`Target`] and returns the exchange
//! as a [`NewFlow`] for the caller to record. Nothing is normalised: for
//! HTTP/1.x the bytes go on the wire unchanged (malformed requests, bare LF,
//! duplicate headers and odd spacing included), so smuggling, header-injection
//! and parser-differential tests send what the tester wrote. The only opt-in
//! changes are the [`SendOptions`] a session turns on: rewriting the value
//! of existing `Content-Length` headers, and ending request-head lines with
//! CRLF.
//!
//! HTTP/2 requests are written in the capture format (`:method: GET` lines,
//! see `oxytalon_model::CapturedMessage`) and sent with the `h2` client.
//!
//! Every connection goes through [`Connector`], so scope is checked on the
//! resolved address; the request path, the `Host` header (or `:authority`)
//! and an SNI override are checked against scope too, as the proxy does.
//! A refused send still produces a flow, with the refusal as its error.
//!
//! [`diff`] compares two messages line by line, for any two flows.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use oxytalon_http::head::{Limits, Parsed, RequestHead};
use oxytalon_http::io::{forward_body, read_response_head};
use oxytalon_http::{Framing, failure, response_framing};
use oxytalon_model::{
    CapturedMessage, Error, ErrorCode, HttpVersion, NewFlow, Origin, ReplaySettings, Scheme,
    TlsInfo,
};
use oxytalon_net::Connector;
use oxytalon_proxy::tls;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

pub mod diff;
mod http2;
pub mod pool;
pub mod race;
pub mod redirect;
pub mod ws;

pub use pool::Pool;

/// How long a send may take, from connecting to the last response byte.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Where a replayed request goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    /// TLS server name to send instead of `host`. Checked against scope like
    /// the host.
    pub sni: Option<String>,
    /// `HTTP/2` sends with the `h2` client; anything else sends raw bytes.
    pub http_version: HttpVersion,
}

impl Target {
    /// `http://host`, `https://host:8443`, `https://[::1]:8443/ignored`. The
    /// path, if any, is ignored: the request target is in the raw request.
    pub fn from_url(url: &str) -> Result<Self, Error> {
        let bad = |why: &str| Error::invalid(format!("invalid target URL {url:?}: {why}"));
        let (scheme, rest) = url
            .split_once("://")
            .ok_or_else(|| bad("use http://host[:port] or https://host[:port]"))?;
        let (scheme, default_port) = match scheme.to_ascii_lowercase().as_str() {
            "http" => (Scheme::Http, 80),
            "https" => (Scheme::Https, 443),
            _ => return Err(bad("the scheme must be http or https")),
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];
        let (host, port) =
            parse_authority(authority, default_port).ok_or_else(|| bad("bad host or port"))?;
        if host.contains(':') && !authority.contains('[') {
            return Err(bad("put an IPv6 address in brackets: https://[::1]:8443"));
        }
        Ok(Self {
            scheme,
            host,
            port,
            sni: None,
            http_version: HttpVersion::Http11,
        })
    }

    /// `scheme://host[:port]`, the port left out when it is the default.
    pub fn url(&self) -> String {
        format!("{}://{}", self.scheme.as_str(), self.authority())
    }

    /// `host[:port]` as it would appear in a URL.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match (self.scheme, self.port) {
            (Scheme::Http, 80) | (Scheme::Https, 443) => host,
            _ => format!("{host}:{}", self.port),
        }
    }
}

/// How to send.
#[derive(Debug, Clone)]
pub struct SendOptions {
    /// Recorded on the flow: the user or agent that asked for the send.
    pub origin: Origin,
    /// Rewrite the value of every `Content-Length` header to the body length.
    /// No header is added when there is none.
    pub update_content_length: bool,
    pub timeout: Duration,
    /// Bytes of each body kept on the flow (the proxy's limit by default).
    pub capture_limit: usize,
    pub limits: Limits,
    /// HTTP/1: end every line of the request head with CRLF.
    pub normalize_line_endings: bool,
    /// HTTP/2: drop the connection-specific headers HTTP/2 forbids.
    pub strip_http2_connection: bool,
    /// HTTP/2: send even when TLS did not negotiate `h2`.
    pub http2_alpn_override: bool,
    /// Read a response body for at most this long after its head arrived,
    /// then keep what came (the capture is marked truncated).
    pub stream_timeout: Option<Duration>,
    /// Where connections are kept for reuse, with which versions use it.
    pub pool: Option<Arc<Pool>>,
    pub http1_reuse: bool,
    pub http2_reuse: bool,
}

impl SendOptions {
    pub fn new(origin: Origin) -> Self {
        let proxy = oxytalon_proxy::ProxyConfig::default();
        Self {
            origin,
            update_content_length: false,
            timeout: DEFAULT_TIMEOUT,
            capture_limit: proxy.capture_limit,
            limits: proxy.limits,
            normalize_line_endings: false,
            strip_http2_connection: false,
            http2_alpn_override: false,
            stream_timeout: None,
            pool: None,
            http1_reuse: false,
            http2_reuse: false,
        }
    }

    /// Take the send-time options of a replay session. `pool` is used when
    /// the settings reuse connections.
    pub fn apply(&mut self, s: &ReplaySettings, pool: &Arc<Pool>) {
        self.update_content_length = s.update_content_length;
        self.normalize_line_endings = s.normalize_line_endings;
        self.strip_http2_connection = s.strip_http2_connection;
        self.http2_alpn_override = s.http2_alpn_override;
        self.stream_timeout =
            (s.stream_timeout_ms > 0).then(|| Duration::from_millis(s.stream_timeout_ms.into()));
        self.http1_reuse = s.http1_reuse;
        self.http2_reuse = s.http2_reuse;
        self.pool = (s.http1_reuse || s.http2_reuse).then(|| pool.clone());
    }

    fn pool_for(&self, h2: bool) -> Option<&Arc<Pool>> {
        let wanted = if h2 {
            self.http2_reuse
        } else {
            self.http1_reuse
        };
        self.pool.as_ref().filter(|_| wanted)
    }
}

/// The result of [`send`].
#[derive(Debug)]
pub struct Sent {
    /// The exchange to record. Always present: a refused, failed or timed-out
    /// send is recorded with its `error` set.
    pub flow: NewFlow,
    /// Set when scope refused the send. Nothing was written to the target.
    pub refusal: Option<Error>,
}

/// Send `raw` to `target` and capture the response.
///
/// Returns `Err` only when the request cannot be sent at all (an HTTP/2 head
/// that does not parse, or `update_content_length` on a head that does not
/// parse); nothing has been sent then. Everything else, including scope
/// refusals, connection errors and timeouts, comes back as a [`Sent`] whose
/// flow carries the error.
pub async fn send(
    connector: &Connector,
    target: &Target,
    raw: &[u8],
    opts: &SendOptions,
) -> Result<Sent, Error> {
    let prepared = match target.http_version {
        HttpVersion::Http2 => Prepared::H2(http2::prepare(target, raw, opts)?),
        HttpVersion::Http10 | HttpVersion::Http11 => Prepared::H1(H1Request::prepare(raw, opts)?),
    };
    let started_ms = now_ms();
    let t0 = Instant::now();
    let mut flow = base_flow(target, &prepared, opts, started_ms);
    let mut p = Progress::default();
    let result = tokio::time::timeout(
        opts.timeout,
        exchange(connector, target, &prepared, opts, &mut p, t0),
    )
    .await;
    let refusal = finish_flow(&mut flow, result, p, opts, t0);
    Ok(Sent { flow, refusal })
}

/// The flow of a prepared request, before anything is sent.
fn base_flow(target: &Target, prepared: &Prepared, opts: &SendOptions, started_ms: i64) -> NewFlow {
    let (method, request_target, request) = match prepared {
        Prepared::H1(r) => (r.method.clone(), r.target.clone(), r.captured(opts)),
        Prepared::H2(r) => (r.method.to_string(), r.path(), r.captured(opts)),
    };
    NewFlow {
        origin: opts.origin.clone(),
        scheme: target.scheme,
        host: target.host.clone(),
        port: target.port,
        ip: None,
        http_version: target.http_version,
        method,
        target: request_target,
        request,
        response: None,
        status: None,
        started_ms,
        ttfb_ms: None,
        duration_ms: None,
        tls: None,
        error: None,
        // Replay sends exactly the session bytes: no hook stage runs.
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    }
}

/// Fill in what happened; returns the refusal when scope refused the send.
fn finish_flow(
    flow: &mut NewFlow,
    result: Result<Result<(), Error>, tokio::time::error::Elapsed>,
    p: Progress,
    opts: &SendOptions,
    t0: Instant,
) -> Option<Error> {
    let mut refusal = None;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            flow.error = Some(e.message.clone());
            if e.code == ErrorCode::OutOfScope {
                refusal = Some(e);
            }
        }
        Err(_) => {
            flow.error = Some(format!("timed out after {} ms", opts.timeout.as_millis()));
        }
    }
    flow.ip = p.ip;
    flow.tls = p.tls;
    flow.ttfb_ms = p.ttfb_ms;
    flow.status = p.status;
    flow.duration_ms = Some(t0.elapsed().as_millis() as i64);
    flow.response = p.response_head.map(|head| CapturedMessage {
        head,
        body: p.body,
        body_truncated: p.body_truncated,
        trailers: p.trailers,
    });
    refusal
}

/// What has happened so far; survives a timeout so a partial exchange is recorded.
#[derive(Default)]
struct Progress {
    ip: Option<IpAddr>,
    tls: Option<TlsInfo>,
    ttfb_ms: Option<i64>,
    /// When the first response byte arrived (race timing).
    ttfb_at: Option<Instant>,
    status: Option<u16>,
    response_head: Option<Vec<u8>>,
    body: Vec<u8>,
    body_truncated: bool,
    /// HTTP/2 response trailers, rendered (empty: none).
    trailers: Vec<u8>,
}

impl Progress {
    /// Append to the captured response body, up to `limit` bytes.
    fn capture(&mut self, data: &[u8], limit: usize) {
        let room = limit.saturating_sub(self.body.len());
        if data.len() > room {
            self.body_truncated = true;
        }
        self.body.extend_from_slice(&data[..data.len().min(room)]);
    }
}

enum Prepared {
    H1(H1Request),
    H2(http2::H2Request),
}

/// A raw HTTP/1.x request and what replay needs to know about it.
struct H1Request {
    bytes: Vec<u8>,
    /// Length of the head, when it parsed; otherwise the whole request is the head.
    head_len: usize,
    method: String,
    target: String,
    host_header: Option<String>,
    /// The request asks the server to close the connection after it.
    close: bool,
}

impl H1Request {
    fn prepare(raw: &[u8], opts: &SendOptions) -> Result<Self, Error> {
        let normalized;
        let raw = if opts.normalize_line_endings {
            normalized = normalize_head(raw);
            &normalized[..]
        } else {
            raw
        };
        // Any head size: the tester wrote it, the limit is for untrusted peers.
        let limits = Limits {
            max_head: raw.len().max(opts.limits.max_head),
        };
        match RequestHead::parse(raw, limits) {
            Ok(Parsed::Complete(head, n)) => {
                let (bytes, head_len) = if opts.update_content_length {
                    set_content_length(raw, &head, n)
                } else {
                    (raw.to_vec(), n)
                };
                Ok(Self {
                    bytes,
                    head_len,
                    method: String::from_utf8_lossy(head.method()).into_owned(),
                    target: String::from_utf8_lossy(head.target()).into_owned(),
                    host_header: head
                        .header_value("host")
                        .and_then(|h| parse_authority(&String::from_utf8_lossy(&h), 0))
                        .map(|(h, _)| h),
                    close: head.header_has_token("connection", "close")
                        || head.version() != oxytalon_http::head::Version::Http11,
                })
            }
            _ if opts.update_content_length => Err(Error::invalid(
                "cannot update Content-Length: the request head does not parse \
                 (send it without update_content_length to send it as written)",
            )),
            // Malformed on purpose: send it as is; method and target are best effort.
            _ => {
                let line = raw.split(|b| *b == b'\n').next().unwrap_or_default();
                let mut words = line
                    .split(|b| *b == b' ')
                    .filter(|w| !w.is_empty())
                    .map(|w| String::from_utf8_lossy(w.strip_suffix(b"\r").unwrap_or(w)));
                Ok(Self {
                    bytes: raw.to_vec(),
                    head_len: raw.len(),
                    method: words.next().unwrap_or_default().into_owned(),
                    target: words.next().unwrap_or_default().into_owned(),
                    host_header: None,
                    close: true,
                })
            }
        }
    }

    fn captured(&self, opts: &SendOptions) -> CapturedMessage {
        let body = &self.bytes[self.head_len..];
        CapturedMessage {
            head: self.bytes[..self.head_len].to_vec(),
            body: body[..body.len().min(opts.capture_limit)].to_vec(),
            body_truncated: body.len() > opts.capture_limit,
            trailers: Vec::new(),
        }
    }
}

/// End every line of a request head with CRLF; the body is left alone.
fn normalize_head(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 32);
    let mut start = 0;
    while let Some(i) = raw[start..].iter().position(|b| *b == b'\n') {
        let line = &raw[start..start + i];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
        start += i + 1;
        if line.is_empty() {
            break;
        }
    }
    out.extend_from_slice(&raw[start..]);
    out
}

/// Replace the value of each `Content-Length` header with the body length,
/// keeping everything around the value (name case, spacing, line endings).
/// Returns the new bytes and the new head length.
fn set_content_length(raw: &[u8], head: &RequestHead, head_len: usize) -> (Vec<u8>, usize) {
    let len = (raw.len() - head_len).to_string();
    let mut out = raw.to_vec();
    let mut new_head_len = head_len;
    let ranges: Vec<_> = head
        .headers()
        .iter()
        .filter(|h| raw[h.name.clone()].eq_ignore_ascii_case(b"content-length"))
        .map(|h| h.value.clone())
        .collect();
    // Back to front, so earlier ranges stay valid.
    for r in ranges.into_iter().rev() {
        new_head_len = new_head_len + len.len() - r.len();
        out.splice(r, len.bytes());
    }
    (out, new_head_len)
}

/// The path to check against path rules: origin-form as is, the path of an
/// absolute-form target, anything else (`*`, authority-form, garbage) as is,
/// which matches only rules without a path.
fn scope_path(target: &str) -> String {
    let lower = target.to_ascii_lowercase();
    for prefix in ["http://", "https://"] {
        if lower.starts_with(prefix) {
            let rest = &target[prefix.len()..];
            return match rest.find(['/', '?']) {
                Some(i) if rest[i..].starts_with('/') => rest[i..].to_string(),
                Some(i) => format!("/{}", &rest[i..]),
                None => "/".into(),
            };
        }
    }
    target.to_string()
}

pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Request-level scope: path rules, and every name the target will see.
fn check_request(
    connector: &Connector,
    target: &Target,
    ip: IpAddr,
    path: &str,
    names: &[&str],
) -> Result<(), Error> {
    let mut checked: Vec<&str> = vec![&target.host];
    checked.extend(target.sni.as_deref());
    checked.extend(names.iter().copied());
    for name in checked {
        let d = connector.decide(name, ip, target.port, Some(path));
        if !d.allowed {
            let layer = d.layer.map(|l| format!("{l} scope: ")).unwrap_or_default();
            return Err(Error::out_of_scope(format!(
                "out of scope: {name} ({ip}): {layer}{}",
                d.reason
            )));
        }
    }
    Ok(())
}

/// Connect through the connector, check the request against scope, and
/// complete TLS when the target needs it.
async fn connect(
    connector: &Connector,
    origin: &Origin,
    target: &Target,
    path: &str,
    names: &[&str],
    alpn: &[&[u8]],
    p: &mut Progress,
) -> Result<Box<dyn Io>, Error> {
    let (tcp, addr) = connector
        .connect_as(origin, &target.host, target.port)
        .await?;
    p.ip = Some(addr.ip());
    check_request(connector, target, addr.ip(), path, names)?;
    let _ = tcp.set_nodelay(true);
    match target.scheme {
        Scheme::Http => Ok(Box::new(tcp)),
        Scheme::Https => {
            let sni = target.sni.as_deref().unwrap_or(&target.host);
            let config = tls::for_target(
                &tls::upstream_config(alpn)?,
                connector,
                &target.host,
                target.port,
            )?;
            let (stream, info) = tls::connect(config, tcp, sni).await?;
            p.tls = Some(info);
            Ok(Box::new(stream))
        }
    }
}

async fn exchange(
    connector: &Connector,
    target: &Target,
    prepared: &Prepared,
    opts: &SendOptions,
    p: &mut Progress,
    t0: Instant,
) -> Result<(), Error> {
    match prepared {
        Prepared::H1(r) => {
            let names: Vec<&str> = r.host_header.as_deref().into_iter().collect();
            let path = scope_path(&r.target);
            let pool = opts.pool_for(false);
            let key = pool::key(target, false);
            if let Some(idle) = pool.and_then(|pool| pool.take(&key)) {
                check_request(connector, target, idle.ip, &path, &names)?;
                p.ip = Some(idle.ip);
                p.tls = idle.tls;
                let pool::Conn::H1(mut io) = idle.conn else {
                    unreachable!("HTTP/1 keys hold HTTP/1 connections")
                };
                match exchange_h1(&mut io, r, opts, p, t0).await {
                    Ok(reuse) => {
                        keep_h1(pool, key, io, reuse, p);
                        return Ok(());
                    }
                    // The server closed the idle connection: send on a new one.
                    Err(_) if p.response_head.is_none() => *p = Progress::default(),
                    Err(e) => return Err(e),
                }
            }
            let mut io = connect(
                connector,
                &opts.origin,
                target,
                &path,
                &names,
                &[tls::ALPN_HTTP11],
                p,
            )
            .await?;
            let reuse = exchange_h1(&mut io, r, opts, p, t0).await?;
            keep_h1(pool, key, io, reuse, p);
            Ok(())
        }
        Prepared::H2(r) => {
            let authority = r.uri.host().map(|h| h.trim_matches(['[', ']']));
            let names: Vec<&str> = authority.into_iter().collect();
            let pool = opts.pool_for(true);
            let key = pool::key(target, true);
            if let Some(idle) = pool.and_then(|pool| pool.take(&key)) {
                check_request(connector, target, idle.ip, &r.path(), &names)?;
                let pool::Conn::H2 { send, driver } = idle.conn else {
                    unreachable!("HTTP/2 keys hold HTTP/2 connections")
                };
                // A closed connection is replaced; anything else is this
                // request's own outcome, and the connection stays pooled.
                if send.clone().ready().await.is_ok() {
                    p.ip = Some(idle.ip);
                    p.tls = idle.tls.clone();
                    let result = http2::exchange_on(send.clone(), r, opts, p, t0).await;
                    if let Some(pool) = pool {
                        let conn = pool::Conn::H2 { send, driver };
                        pool.put(key, pool::Idle::new(conn, idle.ip, idle.tls));
                    }
                    return result;
                }
            }
            let io = connect(
                connector,
                &opts.origin,
                target,
                &r.path(),
                &names,
                &[tls::ALPN_H2],
                p,
            )
            .await?;
            if target.scheme == Scheme::Https && !opts.http2_alpn_override {
                let alpn = p.tls.as_ref().and_then(|t| t.alpn.as_deref());
                if alpn != Some("h2") {
                    return Err(Error::internal(format!(
                        "the target did not negotiate HTTP/2 (ALPN: {}); \
                         allow the HTTP/2 ALPN override to send it anyway",
                        alpn.unwrap_or("none")
                    )));
                }
            }
            let (send, driver) = http2::handshake(io, opts).await?;
            http2::exchange_on(send.clone(), r, opts, p, t0).await?;
            if let (Some(pool), Some(ip)) = (pool, p.ip) {
                let conn = pool::Conn::H2 { send, driver };
                pool.put(key, pool::Idle::new(conn, ip, p.tls.clone()));
            }
            Ok(())
        }
    }
}

/// Keep an HTTP/1 connection for the next send when it can take one.
fn keep_h1(pool: Option<&Arc<Pool>>, key: String, io: Box<dyn Io>, reuse: bool, p: &Progress) {
    if let (Some(pool), Some(ip), true) = (pool, p.ip, reuse) {
        pool.put(key, pool::Idle::new(pool::Conn::H1(io), ip, p.tls.clone()));
    }
}

/// Send `r` on `io` and read the response; true when the connection can
/// carry another request.
async fn exchange_h1(
    io: &mut Box<dyn Io>,
    r: &H1Request,
    opts: &SendOptions,
    p: &mut Progress,
    t0: Instant,
) -> Result<bool, Error> {
    let io_err = |e: std::io::Error| {
        Error::internal(failure::io_failure(
            "sending the request",
            &e,
            failure::When {
                elapsed_ms: Some(t0.elapsed().as_millis()),
                received: None,
            },
        ))
    };
    io.write_all(&r.bytes).await.map_err(io_err)?;
    io.flush().await.map_err(io_err)?;
    receive_h1(io, r, opts, p, t0).await
}

/// Read the response to `r` from `io` into `p`; true when the connection
/// can carry another request.
async fn receive_h1(
    io: &mut Box<dyn Io>,
    r: &H1Request,
    opts: &SendOptions,
    p: &mut Progress,
    t0: Instant,
) -> Result<bool, Error> {
    let mut buf = BytesMut::new();
    let resp = receive_head(io, &mut buf, opts, p, t0).await?;
    let (framing, delimited) = match response_framing(&resp, r.method.as_bytes()) {
        // A 101 or a 2xx to CONNECT starts a tunnel: there is no body to read.
        Ok(Framing::Tunnel) => (Framing::Empty, false),
        Ok(Framing::CloseDelimited) => (Framing::CloseDelimited, false),
        Ok(f) => (f, true),
        // Undelimitable: read to close; the anomalies are in the head.
        Err(_) => (Framing::CloseDelimited, false),
    };
    let complete = receive_body(io, &mut buf, framing, opts, p).await?;
    let keep_alive = resp.version() == oxytalon_http::head::Version::Http11
        && !resp.header_has_token("connection", "close");
    Ok(delimited && complete && keep_alive && !r.close && buf.is_empty())
}

/// Read a final response head into `p`; bytes after it stay in `buf`.
async fn receive_head(
    io: &mut Box<dyn Io>,
    buf: &mut BytesMut,
    opts: &SendOptions,
    p: &mut Progress,
    t0: Instant,
) -> Result<oxytalon_http::head::ResponseHead, Error> {
    let resp = loop {
        match read_response_head(io, buf, opts.limits).await {
            Ok(Some(h)) if h.is_interim() => continue,
            Ok(Some(h)) => break h,
            Ok(None) => {
                return Err(Error::internal(failure::no_response(failure::When {
                    elapsed_ms: Some(t0.elapsed().as_millis()),
                    received: Some(0),
                })));
            }
            Err(e) => {
                // Keep what arrived: a broken response is often the finding.
                if !buf.is_empty() {
                    p.response_head = Some(buf.to_vec());
                }
                return Err(Error::internal(failure::failure(
                    "reading the response",
                    &e,
                    failure::When {
                        elapsed_ms: Some(t0.elapsed().as_millis()),
                        received: Some(buf.len()),
                    },
                )));
            }
        }
    };
    p.ttfb_ms = Some(t0.elapsed().as_millis() as i64);
    p.ttfb_at = Some(Instant::now());
    p.status = Some(resp.status());
    p.response_head = Some(resp.raw().to_vec());
    Ok(resp)
}

/// Read a response body with `framing` into `p`. False when the streaming
/// response timeout cut it short.
async fn receive_body(
    io: &mut Box<dyn Io>,
    buf: &mut BytesMut,
    framing: Framing,
    opts: &SendOptions,
    p: &mut Progress,
) -> Result<bool, Error> {
    let mut sink = tokio::io::sink();
    // Capture straight into `p`, so a timeout mid-body keeps what arrived.
    let body = forward_body(io, buf, &mut sink, framing, &mut p.body, opts.capture_limit);
    let result = match opts.stream_timeout {
        Some(limit) => match tokio::time::timeout(limit, body).await {
            Ok(r) => r,
            Err(_) => {
                p.body_truncated = true;
                return Ok(false);
            }
        },
        None => body.await,
    };
    match result {
        Ok(f) => {
            p.body_truncated = f.truncated;
            Ok(true)
        }
        Err(e) => Err(Error::internal(failure::failure(
            "receiving the response body",
            &e,
            failure::When {
                elapsed_ms: None,
                received: Some(p.body.len()),
            },
        ))),
    }
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// `host`, `host:port`, `[v6]` or `[v6]:port`; userinfo is dropped. A port of
/// 0 means "use the default".
pub(crate) fn parse_authority(a: &str, default_port: u16) -> Option<(String, u16)> {
    let a = a.trim();
    let a = a.rsplit_once('@').map_or(a, |(_, h)| h);
    let (host, port) = if let Some(v6) = a.strip_prefix('[') {
        let (h, rest) = v6.split_once(']')?;
        (h, rest.strip_prefix(':'))
    } else if a.matches(':').count() == 1 {
        let (h, p) = a.split_once(':')?;
        (h, Some(p))
    } else {
        (a, None)
    };
    if host.is_empty() {
        return None;
    }
    let port = match port {
        Some(p) => p.parse().ok().filter(|p| *p != 0)?,
        None => default_port,
    };
    Some((host.to_string(), port))
}

#[cfg(test)]
mod tests;
