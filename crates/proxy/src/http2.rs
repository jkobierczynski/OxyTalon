//! HTTP/2 interception inside a TLS tunnel.
//!
//! When an intercepted client negotiates `h2`, the connection is served with
//! `h2::server`. Each stream is one flow and runs in its own task, so a slow
//! or refused stream never holds up the others.
//!
//! **Upstream.** All streams of one client connection share one target
//! connection, opened lazily through the scope-checked [`Connector`] and
//! offering `h2` and `http/1.1`:
//!
//! - If the target picks `h2`, streams are forwarded over one `h2::client`
//!   connection. A replacement is opened if it dies (GOAWAY, I/O error).
//! - If the target picks `http/1.1`, each stream is translated to an HTTP/1.1
//!   request (request line from `:method` and `:path`, `Host` from
//!   `:authority`, regular headers in order, `Content-Length` or chunked body
//!   framing) and the response is translated back. HTTP/1.1 cannot multiplex,
//!   so concurrent streams use a small pool of keep-alive connections (at most
//!   [`H1_CONNECTIONS`] per client connection), each opened through the
//!   connector and offering only `http/1.1`.
//!
//! **Scope.** Every stream is checked with [`Connector::decide`] against the
//! connection's host, the `:authority` host and the `Host` header (when they
//! differ), with the `:path`, before anything is sent. A refused stream gets a
//! 403 on that stream only and is recorded with the reason.
//!
//! **Flow control.** Bodies are never buffered whole: each DATA chunk is
//! forwarded once the receiving side grants capacity, and only then is the
//! sender's window released. Memory per stream is bounded by the windows.
//!
//! **Capture.** Every stream produces one [`NewFlow`] with
//! [`HttpVersion::Http2`]. With an `h2` target, heads are rendered with
//! [`render_h2_head`] (pseudo-headers first) and bodies are the concatenated
//! DATA payloads, capped at [`crate::ProxyConfig::capture_limit`]. With an
//! HTTP/1.1 target, the flow holds the HTTP/1.1 bytes actually sent to and
//! received from the target (request line, headers and wire body, chunked
//! framing included), because those are what the target saw. Trailers are
//! forwarded but not captured: the capture model has no place for them yet.
//!
//! [`Connector`]: oxytalon_net::Connector
//! [`Connector::decide`]: oxytalon_net::Connector::decide

use std::future::poll_fn;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use bytes::{Buf, Bytes, BytesMut};
use h2::client::SendRequest;
use h2::server::SendResponse;
use h2::{Reason, RecvStream, SendStream};
use http::request::Parts;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use oxytalon_http::capture::render_h2_head;
use oxytalon_http::io::read_response_head;
use oxytalon_http::{BodyDecoder, Framing, response_framing};
use oxytalon_model::{
    CapturedMessage, Error, ErrorCode, HttpVersion, NewFlow, Origin, Scheme, TlsInfo,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};

use crate::server::{Inner, Io, now_ms, parse_authority};
use crate::tls::{self, ALPN_H2};

/// Concurrent streams a client may open on one connection.
const MAX_STREAMS: u32 = 100;
/// HTTP/1.1 connections to the target per client connection, when the target
/// does not speak HTTP/2. Further streams wait for one to become free.
pub(crate) const H1_CONNECTIONS: usize = 6;
/// Per-stream and per-connection receive windows. The connection window
/// bounds the body bytes buffered for a connection, whatever the stream count.
const STREAM_WINDOW: u32 = 256 * 1024;
const CONNECTION_WINDOW: u32 = 1024 * 1024;
/// How long streams may take to finish after the client connection ends.
const DRAIN: std::time::Duration = std::time::Duration::from_secs(5);
/// Reads from an HTTP/1.1 target.
const READ_CHUNK: usize = 16 * 1024;

fn h2_err(e: h2::Error) -> Error {
    Error::internal(format!("http/2: {e}"))
}

/// Serve an intercepted client connection that negotiated `h2`. `host` and
/// `port` are the tunnel target, `sni` the name to send upstream.
pub(crate) async fn serve<C>(
    inner: Arc<Inner>,
    client: C,
    host: String,
    port: u16,
    sni: String,
) -> Result<(), Error>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let max_header_list = u32::try_from(inner.config.limits.max_head).unwrap_or(u32::MAX);
    let mut conn = h2::server::Builder::new()
        .max_concurrent_streams(MAX_STREAMS)
        .max_header_list_size(max_header_list)
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .handshake::<_, Bytes>(client)
        .await
        .map_err(h2_err)?;
    let shared = Arc::new(Connection {
        inner,
        host,
        port,
        sni,
        upstream: Mutex::new(Upstream::Unknown),
        h1_slots: Arc::new(Semaphore::new(H1_CONNECTIONS)),
    });
    let mut streams = JoinSet::new();
    let result = loop {
        tokio::select! {
            Some(_) = streams.join_next(), if !streams.is_empty() => {}
            next = conn.accept() => match next {
                Some(Ok((req, respond))) => {
                    let shared = shared.clone();
                    streams.spawn(async move { shared.stream(req, respond).await });
                }
                Some(Err(e)) => break Err(h2_err(e)),
                None => break Ok(()),
            },
        }
    };
    // The connection is gone, so open streams fail quickly; let them record their flows.
    let _ = tokio::time::timeout(DRAIN, async {
        while streams.join_next().await.is_some() {}
    })
    .await;
    result
}

/// State shared by the streams of one client connection.
struct Connection {
    inner: Arc<Inner>,
    host: String,
    port: u16,
    sni: String,
    upstream: Mutex<Upstream>,
    h1_slots: Arc<Semaphore>,
}

/// The target connection(s), once the target's protocol is known.
enum Upstream {
    Unknown,
    H2(H2Upstream),
    /// Idle keep-alive connections.
    H1(Vec<H1Conn>),
}

#[derive(Clone)]
struct H2Upstream {
    send: SendRequest<Bytes>,
    ip: IpAddr,
    tls: TlsInfo,
    /// Set when the connection task ends.
    dead: Arc<AtomicBool>,
    _task: Arc<AbortOnDrop>,
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct H1Conn {
    io: Box<dyn Io>,
    buf: BytesMut,
    ip: IpAddr,
    tls: TlsInfo,
}

impl H1Conn {
    /// True if the idle connection can carry a request: nothing unread, and
    /// the target has not closed it. Polls once without waiting.
    fn is_fresh(&mut self) -> bool {
        if !self.buf.is_empty() {
            return false;
        }
        let mut cx = Context::from_waker(Waker::noop());
        let mut byte = [0u8; 1];
        let mut rb = ReadBuf::new(&mut byte);
        matches!(
            Pin::new(&mut self.io).poll_read(&mut cx, &mut rb),
            Poll::Pending
        )
    }
}

/// What a stream is forwarded over.
enum Lease {
    H2 {
        send: SendRequest<Bytes>,
        ip: IpAddr,
        tls: TlsInfo,
    },
    H1 {
        conn: H1Conn,
        _permit: OwnedSemaphorePermit,
    },
}

impl Lease {
    fn ip(&self) -> IpAddr {
        match self {
            Lease::H2 { ip, .. } => *ip,
            Lease::H1 { conn, .. } => conn.ip,
        }
    }
    fn tls(&self) -> TlsInfo {
        match self {
            Lease::H2 { tls, .. } => tls.clone(),
            Lease::H1 { conn, .. } => conn.tls.clone(),
        }
    }
}

/// A body capture, capped at the configured limit.
struct Capture {
    body: Vec<u8>,
    limit: usize,
    truncated: bool,
}

impl Capture {
    fn new(limit: usize) -> Self {
        Self {
            body: Vec::new(),
            limit,
            truncated: false,
        }
    }
    fn push(&mut self, data: &[u8]) {
        let room = self.limit.saturating_sub(self.body.len());
        if data.len() > room {
            self.truncated = true;
        }
        self.body.extend_from_slice(&data[..data.len().min(room)]);
    }
    fn into_message(self, head: Vec<u8>) -> CapturedMessage {
        CapturedMessage {
            head,
            body: self.body,
            body_truncated: self.truncated,
        }
    }
}

impl Connection {
    /// One stream: forward it, answer it, and record exactly one flow.
    async fn stream(self: Arc<Self>, req: Request<RecvStream>, mut respond: SendResponse<Bytes>) {
        let t0 = Instant::now();
        let (parts, body) = req.into_parts();
        let mut f = NewFlow {
            origin: Origin::Proxy,
            scheme: Scheme::Https,
            host: self.host.clone(),
            port: self.port,
            ip: None,
            http_version: HttpVersion::Http2,
            method: parts.method.as_str().to_string(),
            target: path_of(&parts.uri).to_string(),
            request: CapturedMessage {
                head: render_request(&parts.method, &parts.uri, &parts.headers),
                body: Vec::new(),
                body_truncated: false,
            },
            response: None,
            status: None,
            started_ms: now_ms(),
            ttfb_ms: None,
            duration_ms: None,
            tls: None,
            error: None,
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
        };
        if let Err(msg) = self.exchange(&parts, body, &mut respond, &mut f, t0).await {
            f.error = Some(msg);
        }
        if f.ip.is_some() {
            f.duration_ms = Some(t0.elapsed().as_millis() as i64);
        }
        self.inner.sink.record(f);
    }

    /// Check scope, pick the upstream, forward. Errors are the flow's error;
    /// the client has been answered (or the stream reset) by then.
    async fn exchange(
        &self,
        parts: &Parts,
        body: RecvStream,
        respond: &mut SendResponse<Bytes>,
        f: &mut NewFlow,
        t0: Instant,
    ) -> Result<(), String> {
        if parts.method == Method::CONNECT {
            let msg = "CONNECT over HTTP/2 is not supported".to_string();
            refuse(respond, 501, &msg);
            return Err(msg);
        }
        // Connect (or reuse); the connector checks scope.
        let lease = match self.lease().await {
            Ok(l) => l,
            Err(e) => {
                let code = if e.code == ErrorCode::OutOfScope {
                    403
                } else {
                    502
                };
                refuse(respond, code, &e.message);
                return Err(e.message);
            }
        };
        f.ip = Some(lease.ip());
        f.tls = Some(lease.tls());

        // Per-stream scope: path rules, `:authority`, `Host`, and live scope changes.
        if let Err(msg) = self.check_scope(lease.ip(), parts) {
            refuse(respond, 403, &msg);
            if let Lease::H1 { conn, .. } = lease {
                self.give_back(conn).await;
            }
            return Err(msg);
        }

        // Like HTTP/1.1, the proxy answers `Expect: 100-continue` itself.
        if !body.is_end_stream()
            && parts
                .headers
                .get(http::header::EXPECT)
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"))
        {
            let _ = respond
                .send_informational(Response::builder().status(100).body(()).unwrap_or_default());
        }

        match lease {
            Lease::H2 { send, .. } => self.forward_h2(send, parts, body, respond, f, t0).await,
            Lease::H1 { conn, _permit } => {
                let reusable = self.forward_h1(conn, parts, body, respond, f, t0).await?;
                if let Some(conn) = reusable {
                    self.give_back(conn).await;
                }
                Ok(())
            }
        }
    }

    fn check_scope(&self, ip: IpAddr, parts: &Parts) -> Result<(), String> {
        let mut names = vec![self.host.clone()];
        let host_header = parts.headers.get(http::header::HOST).map(|v| v.as_bytes());
        let authority = parts.uri.authority().map(|a| a.as_str().as_bytes());
        for a in [authority, host_header].into_iter().flatten() {
            if let Some((name, _)) = parse_authority(a, self.port)
                && !names.iter().any(|n| n.eq_ignore_ascii_case(&name))
            {
                names.push(name);
            }
        }
        let path = path_of(&parts.uri);
        for name in &names {
            let d = self.inner.connector.decide(name, ip, self.port, Some(path));
            if !d.allowed {
                let layer = d.layer.map(|l| format!("{l} scope: ")).unwrap_or_default();
                return Err(format!("out of scope: {name} ({ip}): {layer}{}", d.reason));
            }
        }
        Ok(())
    }

    /// The upstream for one stream: the shared HTTP/2 connection, or an
    /// HTTP/1.1 connection from the pool.
    async fn lease(&self) -> Result<Lease, Error> {
        for _ in 0..3 {
            let mut state = self.upstream.lock().await;
            match &mut *state {
                Upstream::H2(up) if !up.dead.load(Ordering::Acquire) => {
                    let up = up.clone();
                    drop(state);
                    match up.send.clone().ready().await {
                        Ok(send) => {
                            return Ok(Lease::H2 {
                                send,
                                ip: up.ip,
                                tls: up.tls,
                            });
                        }
                        // GOAWAY or a broken connection: open a new one.
                        Err(_) => up.dead.store(true, Ordering::Release),
                    }
                }
                Upstream::H1(_) => {
                    drop(state);
                    let permit = self
                        .h1_slots
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| Error::internal("connection pool closed"))?;
                    if let Upstream::H1(idle) = &mut *self.upstream.lock().await {
                        while let Some(mut conn) = idle.pop() {
                            if conn.is_fresh() {
                                return Ok(Lease::H1 {
                                    conn,
                                    _permit: permit,
                                });
                            }
                        }
                    }
                    let tls_config = self.inner.upstream_tls.clone();
                    let (conn, _) = self.connect(tls_config).await?;
                    return Ok(Lease::H1 {
                        conn,
                        _permit: permit,
                    });
                }
                // First stream, or the HTTP/2 connection died. Connect while
                // holding the lock so concurrent streams share the result.
                _ => {
                    let tls_config = self.inner.upstream_tls_h2.clone();
                    let (conn, h2) = self.connect(tls_config).await?;
                    *state = if h2 {
                        Upstream::H2(start_h2(conn, self.inner.config.limits.max_head).await?)
                    } else {
                        Upstream::H1(vec![conn])
                    };
                }
            }
        }
        Err(Error::internal(
            "the target keeps closing its HTTP/2 connection",
        ))
    }

    /// Open a TLS connection to the tunnel target through the connector.
    /// Returns it and whether the target chose `h2`.
    async fn connect(&self, config: Arc<rustls::ClientConfig>) -> Result<(H1Conn, bool), Error> {
        let (tcp, addr) = self.inner.connector.connect(&self.host, self.port).await?;
        let _ = tcp.set_nodelay(true);
        let (stream, info) = tls::connect(config, tcp, &self.sni).await?;
        let h2 = stream.get_ref().1.alpn_protocol() == Some(ALPN_H2);
        Ok((
            H1Conn {
                io: Box::new(stream),
                buf: BytesMut::new(),
                ip: addr.ip(),
                tls: info,
            },
            h2,
        ))
    }

    async fn give_back(&self, conn: H1Conn) {
        if let Upstream::H1(idle) = &mut *self.upstream.lock().await
            && idle.len() < H1_CONNECTIONS
        {
            idle.push(conn);
        }
    }

    /// The `:authority` to use when the client sent none.
    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// Forward a stream over the shared HTTP/2 connection. The request body
    /// and the response run concurrently (HTTP/2 is full duplex).
    async fn forward_h2(
        &self,
        mut send: SendRequest<Bytes>,
        parts: &Parts,
        mut body: RecvStream,
        respond: &mut SendResponse<Bytes>,
        f: &mut NewFlow,
        t0: Instant,
    ) -> Result<(), String> {
        let limit = self.inner.config.capture_limit;
        let mut req = Request::new(());
        *req.method_mut() = parts.method.clone();
        *req.uri_mut() = match self.upstream_uri(&parts.uri) {
            Ok(u) => u,
            Err(msg) => {
                refuse(respond, 400, &msg);
                return Err(msg);
            }
        };
        *req.headers_mut() = parts.headers.clone();
        f.request.head = render_request(req.method(), req.uri(), req.headers());
        let end = body.is_end_stream();
        let (response, up_send) = match send.send_request(req, end) {
            Ok(r) => r,
            Err(e) => {
                let msg = format!("target: {e}");
                refuse(respond, 502, &msg);
                return Err(msg);
            }
        };

        let mut req_cap = Capture::new(limit);
        let request_side = async {
            if end {
                return Ok(());
            }
            pump(&mut body, up_send, &mut req_cap, "client", "target").await
        };

        let mut resp_cap = Capture::new(limit);
        let mut resp_head = None;
        let mut ttfb = None;
        let response_side = async {
            let resp = tokio::select! {
                r = response => r,
                r = poll_fn(|cx| respond.poll_reset(cx)) => {
                    return Err(format!("client: {}", reset_text(r)));
                }
            };
            let resp = match resp {
                Ok(r) => r,
                Err(e) => {
                    let msg = format!("target: {e}");
                    refuse(respond, 502, &msg);
                    return Err(msg);
                }
            };
            ttfb = Some(t0.elapsed().as_millis() as i64);
            let (rparts, mut rbody) = resp.into_parts();
            resp_head = Some((
                rparts.status,
                render_response(rparts.status, &rparts.headers),
            ));
            let mut out = Response::new(());
            *out.status_mut() = rparts.status;
            *out.headers_mut() = rparts.headers;
            let rend = rbody.is_end_stream();
            let to_client = respond
                .send_response(out, rend)
                .map_err(|e| format!("client: {e}"))?;
            if rend {
                return Ok(());
            }
            pump(&mut rbody, to_client, &mut resp_cap, "target", "client").await
        };

        let (req_res, resp_res) = tokio::join!(request_side, response_side);
        f.request.body = req_cap.body;
        f.request.body_truncated = req_cap.truncated;
        f.ttfb_ms = ttfb;
        if let Some((status, head)) = resp_head {
            f.status = Some(status.as_u16());
            f.response = Some(resp_cap.into_message(head));
        }
        // The request side's error names the cause; the response side then
        // only sees the reset that followed.
        req_res.and(resp_res)
    }

    /// The URI sent upstream: the client's, with scheme and authority filled in.
    fn upstream_uri(&self, uri: &Uri) -> Result<Uri, String> {
        if uri.scheme().is_some() && uri.authority().is_some() {
            return Ok(uri.clone());
        }
        let authority = uri
            .authority()
            .map(|a| a.as_str().to_string())
            .unwrap_or_else(|| self.authority());
        Uri::builder()
            .scheme(uri.scheme_str().unwrap_or("https"))
            .authority(authority)
            .path_and_query(path_of(uri))
            .build()
            .map_err(|e| format!("invalid request target: {e}"))
    }

    /// Forward a stream as HTTP/1.1. Returns the connection if it can be reused.
    ///
    /// The request is sent completely before the response is read, as on the
    /// HTTP/1.1 path. The captured messages are the HTTP/1.1 bytes on the
    /// wire to the target.
    async fn forward_h1(
        &self,
        mut conn: H1Conn,
        parts: &Parts,
        mut body: RecvStream,
        respond: &mut SendResponse<Bytes>,
        f: &mut NewFlow,
        t0: Instant,
    ) -> Result<Option<H1Conn>, String> {
        let limit = self.inner.config.capture_limit;
        let limits = self.inner.config.limits;

        // Body framing. Without END_STREAM or Content-Length, wait for the
        // first DATA frame: a stream that ends without data has no body.
        let mut first = None;
        let mut trailers = None;
        let framing = if body.is_end_stream() {
            ReqBody::None
        } else if parts.headers.contains_key(http::header::CONTENT_LENGTH) {
            ReqBody::Length
        } else {
            match body.data().await {
                Some(Ok(d)) => {
                    first = Some(d);
                    ReqBody::Chunked
                }
                Some(Err(e)) => return Err(format!("client: {e}")),
                None => match body.trailers().await {
                    Ok(Some(t)) => {
                        trailers = Some(t);
                        ReqBody::Chunked
                    }
                    Ok(None) => ReqBody::None,
                    Err(e) => return Err(format!("client: {e}")),
                },
            }
        };
        let head = h1_request_head(parts, &self.authority(), framing == ReqBody::Chunked);
        f.request.head = head.clone();

        let mut req_cap = Capture::new(limit);
        let sent = send_h1_body(
            &mut conn.io,
            &head,
            &mut body,
            framing,
            first,
            trailers,
            &mut req_cap,
        )
        .await;
        f.request.body = req_cap.body;
        f.request.body_truncated = req_cap.truncated;
        if let Err(e) = sent {
            if e.starts_with("target") {
                refuse(respond, 502, &e);
            }
            return Err(e);
        }

        // Response, skipping interim 1xx responses.
        let resp = loop {
            let read = tokio::select! {
                r = read_response_head(&mut conn.io, &mut conn.buf, limits) => r,
                r = poll_fn(|cx| respond.poll_reset(cx)) => {
                    return Err(format!("client: {}", reset_text(r)));
                }
            };
            match read {
                Ok(Some(r)) if r.is_interim() => {}
                Ok(Some(r)) => break r,
                Ok(None) | Err(_) => {
                    let msg =
                        "target closed the connection or sent an invalid response".to_string();
                    refuse(respond, 502, &msg);
                    return Err(msg);
                }
            }
        };
        f.ttfb_ms = Some(t0.elapsed().as_millis() as i64);
        f.status = Some(resp.status());
        let rframing = response_framing(&resp, parts.method.as_str().as_bytes())
            .unwrap_or(Framing::CloseDelimited);
        let mut resp_cap = Capture::new(limit);
        let result = async {
            if rframing == Framing::Tunnel {
                let msg = "the target switched protocols, which HTTP/2 cannot carry".to_string();
                refuse(respond, 502, &msg);
                return Err(msg);
            }
            let Some(out) = h1_response_to_h2(&resp) else {
                let msg = format!("invalid status {} from target", resp.status());
                refuse(respond, 502, &msg);
                return Err(msg);
            };
            let end = rframing == Framing::Empty;
            let mut to_client = respond
                .send_response(out, end)
                .map_err(|e| format!("client: {e}"))?;
            if end {
                return Ok(());
            }
            let mut decoder = BodyDecoder::new(rframing);
            loop {
                if !conn.buf.is_empty() {
                    let mut decoded = Vec::new();
                    let p = decoder
                        .feed(&conn.buf, Some(&mut decoded))
                        .map_err(|e| format!("target: {e}"))?;
                    resp_cap.push(&conn.buf[..p.consumed]);
                    conn.buf.advance(p.consumed);
                    if !decoded.is_empty() {
                        send_all(&mut to_client, Bytes::from(decoded))
                            .await
                            .map_err(|e| format!("client: {e}"))?;
                    }
                }
                if decoder.is_done() {
                    break;
                }
                conn.buf.reserve(READ_CHUNK);
                let n = tokio::select! {
                    r = conn.io.read_buf(&mut conn.buf) => r.map_err(|e| format!("target: {e}"))?,
                    r = poll_fn(|cx| to_client.poll_reset(cx)) => {
                        return Err(format!("client: {}", reset_text(r)));
                    }
                };
                if n == 0 {
                    decoder.finish_eof().map_err(|e| format!("target: {e}"))?;
                    break;
                }
            }
            to_client
                .send_data(Bytes::new(), true)
                .map_err(|e| format!("client: {e}"))
        }
        .await;
        f.response = Some(resp_cap.into_message(resp.raw().to_vec()));
        result?;
        let reusable =
            rframing != Framing::CloseDelimited && !resp.header_has_token("connection", "close");
        Ok(reusable.then_some(conn))
    }
}

/// Start an HTTP/2 client on a target connection that negotiated `h2`.
async fn start_h2(conn: H1Conn, max_header_list: usize) -> Result<H2Upstream, Error> {
    let (send, connection) = h2::client::Builder::new()
        .enable_push(false)
        .max_header_list_size(u32::try_from(max_header_list).unwrap_or(u32::MAX))
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .handshake::<_, Bytes>(conn.io)
        .await
        .map_err(h2_err)?;
    let dead = Arc::new(AtomicBool::new(false));
    let flag = dead.clone();
    let task = tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::debug!(error = %e, "upstream http/2 connection ended");
        }
        flag.store(true, Ordering::Release);
    });
    Ok(H2Upstream {
        send,
        ip: conn.ip,
        tls: conn.tls,
        dead,
        _task: Arc::new(AbortOnDrop(task)),
    })
}

/// How a translated request body is framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReqBody {
    None,
    /// The client gave `content-length`; h2 checks the DATA frames match it.
    Length,
    Chunked,
}

/// Write the head and body of a translated request, capturing the wire body.
async fn send_h1_body(
    io: &mut Box<dyn Io>,
    head: &[u8],
    body: &mut RecvStream,
    framing: ReqBody,
    mut first: Option<Bytes>,
    mut trailers: Option<HeaderMap>,
    cap: &mut Capture,
) -> Result<(), String> {
    let target = |e: std::io::Error| format!("target: {e}");
    io.write_all(head).await.map_err(target)?;
    io.flush().await.map_err(target)?;
    if framing == ReqBody::None {
        return Ok(());
    }
    loop {
        let data = match first.take() {
            Some(d) => d,
            None if trailers.is_some() => break,
            None => match body.data().await {
                Some(Ok(d)) => d,
                Some(Err(e)) => return Err(format!("client: {e}")),
                None => {
                    trailers = body.trailers().await.map_err(|e| format!("client: {e}"))?;
                    break;
                }
            },
        };
        let n = data.len();
        if n == 0 {
            continue;
        }
        if framing == ReqBody::Chunked {
            let size = format!("{n:x}\r\n");
            cap.push(size.as_bytes());
            io.write_all(size.as_bytes()).await.map_err(target)?;
        }
        cap.push(&data);
        io.write_all(&data).await.map_err(target)?;
        if framing == ReqBody::Chunked {
            cap.push(b"\r\n");
            io.write_all(b"\r\n").await.map_err(target)?;
        }
        io.flush().await.map_err(target)?;
        let _ = body.flow_control().release_capacity(n);
    }
    if framing == ReqBody::Chunked {
        // Trailers go in the chunked trailer section; with Content-Length they are dropped.
        let mut end = b"0\r\n".to_vec();
        for (name, value) in trailers.iter().flatten() {
            end.extend_from_slice(name.as_str().as_bytes());
            end.extend_from_slice(b": ");
            end.extend_from_slice(value.as_bytes());
            end.extend_from_slice(b"\r\n");
        }
        end.extend_from_slice(b"\r\n");
        cap.push(&end);
        io.write_all(&end).await.map_err(target)?;
    }
    io.flush().await.map_err(target)
}

/// The HTTP/1.1 head for an HTTP/2 request: request line from `:method` and
/// `:path`, `Host` first (from `:authority`, else the client's `host` header,
/// else the tunnel target), then the regular headers in order. Cookie fields,
/// which HTTP/2 may split, are joined with `"; "` (RFC 9113 section 8.2.3).
/// `te` is hop-by-hop and dropped.
fn h1_request_head(parts: &Parts, default_authority: &str, chunked: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(parts.method.as_str().as_bytes());
    out.push(b' ');
    out.extend_from_slice(path_of(&parts.uri).as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    let host = match parts.uri.authority() {
        Some(a) => Some(a.as_str().as_bytes()),
        None if parts.headers.contains_key(http::header::HOST) => None,
        None => Some(default_authority.as_bytes()),
    };
    if let Some(h) = host {
        out.extend_from_slice(b"host: ");
        out.extend_from_slice(h);
        out.extend_from_slice(b"\r\n");
    }
    let mut cookies_done = false;
    for (name, value) in &parts.headers {
        let value = if *name == http::header::COOKIE {
            if cookies_done {
                continue;
            }
            cookies_done = true;
            let all: Vec<&[u8]> = parts
                .headers
                .get_all(http::header::COOKIE)
                .iter()
                .map(HeaderValue::as_bytes)
                .collect();
            all.join(&b"; "[..])
        } else if *name == http::header::TE || (*name == http::header::HOST && host.is_some()) {
            continue;
        } else {
            value.as_bytes().to_vec()
        };
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(&value);
        out.extend_from_slice(b"\r\n");
    }
    if chunked {
        out.extend_from_slice(b"transfer-encoding: chunked\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// An HTTP/1.1 response head as an HTTP/2 response. Connection-specific
/// headers (and those named in `Connection`) are dropped, as HTTP/2 forbids
/// them; so is `Content-Length` when `Transfer-Encoding` decides the length.
/// Headers that are not valid HTTP/2 fields (bad names, folded values) are
/// dropped too; the captured HTTP/1.1 head still has them. `None` if the
/// status is not a valid code.
fn h1_response_to_h2(resp: &oxytalon_http::ResponseHead) -> Option<Response<()>> {
    let status = StatusCode::from_u16(resp.status()).ok()?;
    let mut hop: Vec<Vec<u8>> = [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    for v in resp.header_values("connection") {
        hop.extend(
            v.split(|b| *b == b',')
                .map(|t| t.trim_ascii().to_ascii_lowercase())
                .filter(|t| !t.is_empty()),
        );
    }
    if resp.has_header("transfer-encoding") {
        hop.push(b"content-length".to_vec());
    }
    let mut out = Response::new(());
    *out.status_mut() = status;
    for (name, value) in resp.header_pairs() {
        if hop.iter().any(|h| h.eq_ignore_ascii_case(name)) {
            continue;
        }
        if let (Ok(n), Ok(v)) = (HeaderName::from_bytes(name), HeaderValue::from_bytes(value)) {
            out.headers_mut().append(n, v);
        }
    }
    Some(out)
}

/// Copy one body from `src` to `dst`: each DATA chunk is sent once `dst`
/// has capacity, then `src`'s window is released, so nothing piles up.
/// Trailers are forwarded but not captured. A reset on either side is
/// passed on to the other.
async fn pump(
    src: &mut RecvStream,
    mut dst: SendStream<Bytes>,
    cap: &mut Capture,
    from: &str,
    to: &str,
) -> Result<(), String> {
    enum Step {
        Reset(Result<Reason, h2::Error>),
        Data(Option<Result<Bytes, h2::Error>>),
    }
    loop {
        let step = poll_fn(|cx| {
            if let Poll::Ready(r) = dst.poll_reset(cx) {
                return Poll::Ready(Step::Reset(r));
            }
            src.poll_data(cx).map(Step::Data)
        })
        .await;
        match step {
            // The receiver does not want the rest; not an error.
            Step::Reset(Ok(Reason::NO_ERROR)) => return Ok(()),
            Step::Reset(r) => return Err(format!("{to}: {}", reset_text(r))),
            Step::Data(None) => break,
            Step::Data(Some(Err(e))) => {
                dst.send_reset(reason_of(&e));
                return Err(format!("{from}: {e}"));
            }
            Step::Data(Some(Ok(data))) => {
                let n = data.len();
                cap.push(&data);
                if let Err(e) = send_all(&mut dst, data).await {
                    return if e.reason() == Some(Reason::NO_ERROR) {
                        Ok(())
                    } else {
                        Err(format!("{to}: {e}"))
                    };
                }
                let _ = src.flow_control().release_capacity(n);
            }
        }
    }
    let end = match src.trailers().await {
        Ok(Some(t)) => dst.send_trailers(t),
        Ok(None) => dst.send_data(Bytes::new(), true),
        Err(e) => {
            dst.send_reset(reason_of(&e));
            return Err(format!("{from}: {e}"));
        }
    };
    end.map_err(|e| format!("{to}: {e}"))
}

/// Send `data` as capacity is granted.
async fn send_all(dst: &mut SendStream<Bytes>, mut data: Bytes) -> Result<(), h2::Error> {
    while !data.is_empty() {
        dst.reserve_capacity(data.len());
        let granted = poll_fn(|cx| {
            if let Poll::Ready(r) = dst.poll_reset(cx) {
                return Poll::Ready(Some(r.map(h2::Error::from).and_then(Err)));
            }
            dst.poll_capacity(cx)
        })
        .await;
        match granted {
            None => return Err(Reason::STREAM_CLOSED.into()),
            Some(Err(e)) => return Err(e),
            Some(Ok(0)) => {}
            Some(Ok(n)) => {
                let part = data.split_to(n.min(data.len()));
                dst.send_data(part, false)?;
            }
        }
    }
    Ok(())
}

/// The reset code to pass on for an error on the other side.
fn reason_of(e: &h2::Error) -> Reason {
    match e.reason() {
        Some(Reason::NO_ERROR) | None => Reason::CANCEL,
        Some(r) => r,
    }
}

fn reset_text(r: Result<Reason, h2::Error>) -> String {
    match r {
        Ok(reason) => format!("stream reset ({reason})"),
        Err(e) => e.to_string(),
    }
}

/// A response the proxy itself sends on one stream.
fn refuse(respond: &mut SendResponse<Bytes>, code: u16, message: &str) {
    let body = Bytes::from(format!("OxyTalon: {message}\n"));
    let resp = Response::builder()
        .status(code)
        .header("content-type", "text/plain; charset=utf-8")
        .header("x-oxytalon", "refused")
        .header("content-length", body.len())
        .body(());
    if let Ok(resp) = resp
        && let Ok(mut stream) = respond.send_response(resp, false)
    {
        let _ = stream.send_data(body, true);
    }
}

fn path_of(uri: &Uri) -> &str {
    uri.path_and_query().map_or("/", |p| p.as_str())
}

/// A request header block in the capture format: pseudo-headers in the
/// order `:method`, `:scheme`, `:authority`, `:path`, then regular headers.
fn render_request(method: &Method, uri: &Uri, headers: &HeaderMap) -> Vec<u8> {
    let mut pairs: Vec<(&[u8], &[u8])> = vec![(b":method", method.as_str().as_bytes())];
    if let Some(s) = uri.scheme_str() {
        pairs.push((b":scheme", s.as_bytes()));
    }
    if let Some(a) = uri.authority() {
        pairs.push((b":authority", a.as_str().as_bytes()));
    }
    pairs.push((b":path", path_of(uri).as_bytes()));
    pairs.extend(
        headers
            .iter()
            .map(|(n, v)| (n.as_str().as_bytes(), v.as_bytes())),
    );
    render_h2_head(pairs)
}

fn render_response(status: StatusCode, headers: &HeaderMap) -> Vec<u8> {
    let mut pairs: Vec<(&[u8], &[u8])> = vec![(b":status", status.as_str().as_bytes())];
    pairs.extend(
        headers
            .iter()
            .map(|(n, v)| (n.as_str().as_bytes(), v.as_bytes())),
    );
    render_h2_head(pairs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(req: Request<()>) -> Parts {
        req.into_parts().0
    }

    #[test]
    fn translated_head_has_host_first_and_joined_cookies() {
        let p = parts(
            Request::builder()
                .method("POST")
                .uri("https://a.test:8443/x?y=1")
                .header("cookie", "a=1")
                .header("user-agent", "t")
                .header("cookie", "b=2")
                .header("te", "trailers")
                .header("host", "ignored")
                .body(())
                .unwrap(),
        );
        let head = h1_request_head(&p, "fallback", true);
        assert_eq!(
            String::from_utf8(head).unwrap(),
            "POST /x?y=1 HTTP/1.1\r\nhost: a.test:8443\r\ncookie: a=1; b=2\r\nuser-agent: t\r\ntransfer-encoding: chunked\r\n\r\n"
        );
        let p = parts(Request::builder().uri("/").body(()).unwrap());
        assert_eq!(
            h1_request_head(&p, "t.test", false),
            b"GET / HTTP/1.1\r\nhost: t.test\r\n\r\n"
        );
    }

    #[test]
    fn translated_response_drops_connection_headers() {
        let raw = b"HTTP/1.1 200 OK\r\nConnection: keep-alive, X-Hop\r\nX-Hop: 1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nX-Keep: yes\r\n\r\n";
        let oxytalon_http::Parsed::Complete(head, _) =
            oxytalon_http::ResponseHead::parse(raw, oxytalon_http::Limits::default()).unwrap()
        else {
            panic!("complete head")
        };
        let resp = h1_response_to_h2(&head).unwrap();
        let names: Vec<_> = resp.headers().keys().map(|k| k.as_str()).collect();
        assert_eq!(names, ["x-keep"]);
    }
}
