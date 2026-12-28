//! The proxy listener: explicit HTTP proxy (absolute-form and CONNECT) and
//! SOCKS5 on one port, with TLS interception inside tunnels.
//!
//! Every target connection goes through the scope-checked [`Connector`], and
//! every request is checked again before it is sent (path rules, the `Host`
//! header, and scope changes made while a connection is open). Refused
//! requests get a 403 from the proxy and are recorded with the reason.
//!
//! Intercepted TLS offers `h2` and `http/1.1`; HTTP/2 connections are handled
//! in [`crate::http2`], HTTP/1.1 ones here.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use bytes::{Buf, BytesMut};
use oxytalon_http::capture::{captured, model_version, request_summary};
use oxytalon_http::io::{forward_body, read_request_head, read_response_head, tunnel};
use oxytalon_http::{BodyDecoder, Framing, Limits, RequestHead, request_framing, response_framing};
use oxytalon_http::{Parsed, ResponseHead};
use oxytalon_model::{CapturedMessage, Error, ErrorCode, NewFlow, Origin, Scheme, TlsInfo};
use oxytalon_net::Connector;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use crate::ca::{CaHandle, CertificateAuthority};
use crate::ca_page;
use crate::http2;
use crate::open::{self, OPEN_PATH, OpenLinks};
use crate::pipeline::{
    BODY_LIMIT, Buffered, Direction, Interest, Message, Pipeline, Ran, buffer_body, forward_rest,
    note,
};
use crate::socks5;
use crate::tls::{self, ALPN_H2, ALPN_HTTP11};

/// Where captured flows go. The engine implements this with its flow store.
pub trait FlowSink: Send + Sync + 'static {
    /// `label` is what a linked browser called the request
    /// ([`PAGE_LABEL`]); it is not part of the flow.
    fn record(&self, flow: NewFlow, label: Option<String>);

    /// Record the handshake of a WebSocket connection (`101` with
    /// `Upgrade: websocket`) and return where its messages go, or `None` to
    /// relay it without capture. The default does the latter.
    fn record_websocket(
        &self,
        flow: NewFlow,
        label: Option<String>,
    ) -> Option<Box<dyn crate::ws::WsSink>> {
        self.record(flow, label);
        None
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ProxyConfig {
    /// Bytes of each body kept in history; the rest is forwarded but not stored.
    pub capture_limit: usize,
    pub limits: Limits,
    /// Caps decoded (decompressed) bodies: for search, decoded views and
    /// body rules on encoded messages.
    pub decode: oxytalon_http::DecodeLimits,
    /// Offer clients only `http/1.1` in TLS (no HTTP/2).
    pub http1_only: bool,
    /// Serve the CA download page (`http://oxytalon/`, or the proxy's own
    /// address) to loopback clients.
    pub ca_page: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            capture_limit: 10 * 1024 * 1024,
            limits: Limits::default(),
            decode: oxytalon_http::DecodeLimits::default(),
            http1_only: false,
            ca_page: true,
        }
    }
}

pub(crate) struct Inner {
    pub(crate) ca: Arc<CaHandle>,
    pub(crate) connector: Connector,
    pub(crate) sink: Arc<dyn FlowSink>,
    pub(crate) config: ProxyConfig,
    /// A capture limit the engine can change while the proxy runs; when
    /// unset, `config.capture_limit`.
    pub(crate) capture_limit: Option<Arc<AtomicUsize>>,
    pub(crate) pipeline: Pipeline,
    /// Links that open a stored message (see [`crate::open`]).
    pub(crate) open: Option<Arc<dyn OpenLinks>>,
    /// Offers only `http/1.1`: for HTTP/1.1 clients, and for extra
    /// connections once a target is known to speak only HTTP/1.1.
    pub(crate) upstream_tls: Arc<rustls::ClientConfig>,
    /// Offers `h2` and `http/1.1`: the first connection for an HTTP/2 client.
    pub(crate) upstream_tls_h2: Arc<rustls::ClientConfig>,
}

#[derive(Clone)]
pub struct Proxy {
    inner: Arc<Inner>,
}

impl Inner {
    /// Bytes of each body kept in history.
    pub(crate) fn capture_limit(&self) -> usize {
        self.capture_limit
            .as_ref()
            .map_or(self.config.capture_limit, |l| l.load(Ordering::Relaxed))
    }
}

pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl Proxy {
    pub fn new(
        ca: Arc<CertificateAuthority>,
        connector: Connector,
        sink: Arc<dyn FlowSink>,
        config: ProxyConfig,
    ) -> Result<Self, Error> {
        Self::with_pipeline(ca, connector, sink, config, Pipeline::default())
    }

    /// A proxy whose messages pass through `pipeline` (see [`crate::pipeline`]).
    pub fn with_pipeline(
        ca: Arc<CertificateAuthority>,
        connector: Connector,
        sink: Arc<dyn FlowSink>,
        config: ProxyConfig,
        pipeline: Pipeline,
    ) -> Result<Self, Error> {
        let ca = Arc::new(CaHandle::new(ca));
        Self::with_ca_handle(ca, connector, sink, config, pipeline)
    }

    /// Like [`Proxy::with_pipeline`], with a CA that can be swapped while the
    /// proxy runs (new handshakes use the CA in the handle at that moment).
    pub fn with_ca_handle(
        ca: Arc<CaHandle>,
        connector: Connector,
        sink: Arc<dyn FlowSink>,
        config: ProxyConfig,
        pipeline: Pipeline,
    ) -> Result<Self, Error> {
        // HTTP/1.1 clients are forwarded as HTTP/1.1, so their targets are
        // offered only that; HTTP/2 clients may get either upstream.
        let upstream_tls = tls::upstream_config(&[ALPN_HTTP11])?;
        let upstream_tls_h2 = tls::upstream_config(&[ALPN_H2, ALPN_HTTP11])?;
        Ok(Self {
            inner: Arc::new(Inner {
                ca,
                connector,
                sink,
                config,
                capture_limit: None,
                pipeline,
                open: None,
                upstream_tls,
                upstream_tls_h2,
            }),
        })
    }

    /// Read the capture limit from `limit` for every message, so a change
    /// applies to running connections at their next message.
    pub fn with_capture_limit(mut self, limit: Arc<AtomicUsize>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.capture_limit = Some(limit);
        }
        self
    }

    /// Answer links to stored messages (`http://oxytalon/open/ID`).
    pub fn with_open_links(mut self, links: Arc<dyn OpenLinks>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.open = Some(links);
        }
        self
    }

    /// Accept connections until `shutdown` completes, then close them all.
    pub async fn serve(&self, listener: TcpListener, shutdown: impl Future<Output = ()>) {
        let mut tasks = tokio::task::JoinSet::new();
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = listener.accept() => match accepted {
                    Ok((stream, peer)) => {
                        let inner = self.inner.clone();
                        tasks.spawn(async move {
                            if let Err(e) = handle_client(inner, stream).await {
                                tracing::debug!(%peer, error = %e, "proxy connection ended");
                            }
                        });
                    }
                    Err(e) => tracing::warn!(error = %e, "proxy accept failed"),
                },
            }
        }
        tasks.abort_all();
    }
}

async fn handle_client(inner: Arc<Inner>, mut client: TcpStream) -> Result<(), Error> {
    let _ = client.set_nodelay(true);
    let mut first = [0u8; 1];
    if client.peek(&mut first).await.map_err(io_err)? == 0 {
        return Ok(());
    }
    if first[0] == socks5::VERSION {
        let req = socks5::handshake(&mut client).await?;
        let res = inner.connector.check(&req.host, req.port, None).await;
        if !res.as_ref().is_ok_and(|r| r.any_allowed()) {
            let _ = socks5::reply(&mut client, socks5::Reply::NotAllowed).await;
            let reason = match res {
                Ok(r) => r.refusal().message,
                Err(e) => e.message,
            };
            record_refusal(
                &inner,
                Scheme::Http,
                &req.host,
                req.port,
                "CONNECT",
                &format!("{}:{}", req.host, req.port),
                None,
                reason,
            );
            return Ok(());
        }
        socks5::reply(&mut client, socks5::Reply::Succeeded).await?;
        return tunnel_target(inner, client, BytesMut::new(), req.host, req.port).await;
    }

    let mut buf = BytesMut::new();
    let Some(head) = read_request_head(&mut client, &mut buf, inner.config.limits)
        .await
        .map_err(Error::from)?
    else {
        return Ok(());
    };
    if head.is_connect() {
        let Some((host, port)) = parse_authority(head.target(), 443) else {
            client
                .write_all(&refusal(
                    400,
                    "Bad Request",
                    "CONNECT target must be host:port",
                ))
                .await
                .map_err(io_err)?;
            return Ok(());
        };
        let res = inner.connector.check(&host, port, None).await;
        if !res.as_ref().is_ok_and(|r| r.any_allowed()) {
            let reason = match res {
                Ok(r) => r.refusal().message,
                Err(e) => e.message,
            };
            client
                .write_all(&refusal(403, "Forbidden", &reason))
                .await
                .map_err(io_err)?;
            let (m, t) = request_summary(&head);
            record_refusal(
                &inner,
                Scheme::Https,
                &host,
                port,
                &m,
                &t,
                Some(&head),
                reason,
            );
            return Ok(());
        }
        client
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .map_err(io_err)?;
        return tunnel_target(inner, client, buf, host, port).await;
    }
    let addrs = client.local_addr().ok().zip(client.peer_addr().ok());
    let mut session = Session::new(inner, Mode::Forward);
    session.addrs = addrs;
    session.run(client, buf, Some(head)).await
}

/// Inside a CONNECT or SOCKS tunnel: intercept TLS, or proxy plain HTTP.
async fn tunnel_target(
    inner: Arc<Inner>,
    mut client: TcpStream,
    mut buf: BytesMut,
    host: String,
    port: u16,
) -> Result<(), Error> {
    if buf.is_empty() && client.read_buf(&mut buf).await.map_err(io_err)? == 0 {
        return Ok(());
    }
    if buf[0] == 0x16 {
        let net = inner.connector.net();
        if net.passes_through(&host, port) {
            return pass_through(&inner, client, buf, &host, port, None).await;
        }
        if !net.passthrough.is_empty()
            && let Some(sni) = read_sni(&mut client, &mut buf).await
            && sni != host
            && net.passes_through(&sni, port)
        {
            return pass_through(&inner, client, buf, &host, port, Some(&sni)).await;
        }
    }
    if buf[0] == 0x16 {
        let stream = Prefixed {
            prefix: buf,
            inner: client,
        };
        let alpn: &[&[u8]] = if inner.config.http1_only {
            &[ALPN_HTTP11]
        } else {
            &[ALPN_H2, ALPN_HTTP11]
        };
        let (tls, hello) = tls::accept(&inner.ca.get(), stream, &host, alpn).await?;
        let sni = hello.sni.clone().unwrap_or_else(|| host.clone());
        if tls.get_ref().1.alpn_protocol() == Some(ALPN_H2) {
            return http2::serve(inner, tls, host, port, sni).await;
        }
        let mode = Mode::Fixed {
            scheme: Scheme::Https,
            host,
            port,
            sni: Some(sni),
        };
        Session::new(inner, mode)
            .run(tls, BytesMut::new(), None)
            .await
    } else {
        let mode = Mode::Fixed {
            scheme: Scheme::Http,
            host,
            port,
            sni: None,
        };
        Session::new(inner, mode).run(client, buf, None).await
    }
}

/// How long a client may take to finish its ClientHello once it started it.
const HELLO_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The server name of the ClientHello that starts `buf`, reading more of
/// it from the client as needed (up to [`tls::MAX_HELLO`] bytes and
/// [`HELLO_WAIT`]). Everything read stays in `buf`. `None` without one.
async fn read_sni(client: &mut TcpStream, buf: &mut BytesMut) -> Option<String> {
    loop {
        match tls::peek_sni(buf) {
            tls::SniPeek::Done(sni) => return sni,
            tls::SniPeek::More if buf.len() >= tls::MAX_HELLO => return None,
            tls::SniPeek::More => {}
        }
        match tokio::time::timeout(HELLO_WAIT, client.read_buf(buf)).await {
            Ok(Ok(n)) if n > 0 => {}
            _ => return None,
        }
    }
}

/// TLS pass-through: relay the tunnel's bytes to the target without
/// interception or capture. The connector checks scope (and picks the
/// upstream proxy) as for every connection. `sni` is the ClientHello's
/// server name when that, not the tunnel's destination, matched a rule:
/// the bytes still go to the destination, never to the name.
async fn pass_through(
    inner: &Inner,
    mut client: TcpStream,
    buf: BytesMut,
    host: &str,
    port: u16,
    sni: Option<&str>,
) -> Result<(), Error> {
    let (mut up, addr) = match inner.connector.connect(host, port).await {
        Ok(c) => c,
        Err(e) => {
            tracing::info!(%host, port, error = %e.message, "TLS pass-through refused");
            return Ok(());
        }
    };
    tracing::debug!(%host, port, %addr, ?sni, "TLS pass-through");
    let _ = up.set_nodelay(true);
    up.write_all(&buf).await.map_err(io_err)?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
    Ok(())
}

/// Where requests on a client connection go.
enum Mode {
    /// All requests go to one target (inside a tunnel).
    Fixed {
        scheme: Scheme,
        host: String,
        port: u16,
        sni: Option<String>,
    },
    /// Plain proxy requests: each names its target (absolute-form or `Host`).
    Forward,
}

struct Upstream {
    key: (Scheme, String, u16),
    io: Box<dyn Io>,
    buf: BytesMut,
    ip: IpAddr,
    tls: Option<TlsInfo>,
}

struct Session {
    inner: Arc<Inner>,
    mode: Mode,
    upstream: Option<Upstream>,
    /// The listener's own address and the client's, for requests addressed
    /// to the proxy itself (forward mode only).
    addrs: Option<(SocketAddr, SocketAddr)>,
}

/// One request's destination.
struct Dest {
    scheme: Scheme,
    host: String,
    port: u16,
    /// The head to send: the original, or with the request line rewritten to
    /// origin-form and the headers meant for this proxy removed.
    head: Vec<u8>,
    /// `Proxy-*` headers removed from a request addressed to the proxy.
    stripped: Vec<String>,
}

impl Session {
    fn new(inner: Arc<Inner>, mode: Mode) -> Self {
        Self {
            inner,
            mode,
            upstream: None,
            addrs: None,
        }
    }

    async fn run<C: AsyncRead + AsyncWrite + Unpin + Send>(
        mut self,
        mut client: C,
        mut cbuf: BytesMut,
        mut first: Option<RequestHead>,
    ) -> Result<(), Error> {
        let limits = self.inner.config.limits;
        loop {
            let head = match first.take() {
                Some(h) => h,
                None => match read_request_head(&mut client, &mut cbuf, limits).await {
                    Ok(Some(h)) => h,
                    Ok(None) => return Ok(()),
                    Err(e) => {
                        let _ = client
                            .write_all(&refusal(400, "Bad Request", &e.to_string()))
                            .await;
                        return Err(e.into());
                    }
                },
            };
            match self.exchange(&mut client, &mut cbuf, head).await? {
                Next::Continue => {}
                Next::Close => return Ok(()),
            }
        }
    }

    /// One request and its response.
    async fn exchange<C: AsyncRead + AsyncWrite + Unpin + Send>(
        &mut self,
        client: &mut C,
        cbuf: &mut BytesMut,
        head: RequestHead,
    ) -> Result<Next, Error> {
        let inner = self.inner.clone();
        let started_ms = now_ms();
        let t0 = Instant::now();
        let (head, label) = without_page_label(head, inner.config.limits);
        let (method, target) = request_summary(&head);
        let flow = |scheme: Scheme, host: &str, port: u16| NewFlow {
            origin: Origin::Proxy,
            scheme,
            host: host.to_string(),
            port,
            ip: None,
            http_version: model_version(head.version()),
            method: method.clone(),
            target: target.clone(),
            request: captured(head.raw(), Vec::new(), false),
            response: None,
            status: None,
            started_ms,
            ttfb_ms: None,
            duration_ms: None,
            tls: None,
            error: None,
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
        };

        let dest = match self.destination(&head) {
            Ok(d) => d,
            Err(msg) => {
                client
                    .write_all(&refusal(400, "Bad Request", &msg))
                    .await
                    .map_err(io_err)?;
                let mut f = flow(Scheme::Http, "", 0);
                f.error = Some(msg);
                inner.sink.record(f, label);
                return Ok(Next::Close);
            }
        };
        if let Some((local, peer)) = self.addrs
            && (inner.config.ca_page || inner.open.is_some())
            && dest.scheme == Scheme::Http
            && ca_page::is_for_proxy(&dest.host, dest.port, local)
        {
            // The proxy's own pages: answered here, never sent on and never
            // recorded.
            let path = head.target().to_vec();
            let path = String::from_utf8_lossy(&path);
            let path = match path.find("://") {
                Some(i) => {
                    let rest = &path[i + 3..];
                    rest.find('/').map_or("/", |j| &rest[j..]).to_string()
                }
                None => path.to_string(),
            };
            let loopback = ca_page::is_loopback(peer.ip());
            let page = match &inner.open {
                Some(links) if path.starts_with(OPEN_PATH) => {
                    Some(open::respond(&method, &path, links.as_ref(), loopback))
                }
                _ if inner.config.ca_page => {
                    Some(ca_page::respond(&method, &path, &inner.ca.get(), loopback))
                }
                _ => None,
            };
            if let Some(page) = page {
                client.write_all(&page).await.map_err(io_err)?;
                return Ok(Next::Close);
            }
        }
        let mut f = flow(dest.scheme, &dest.host, dest.port);
        if !dest.stripped.is_empty() {
            f.hooks.push(note(
                "proxy",
                "stripped",
                Direction::Request,
                &format!(
                    "removed {} (meant for this proxy)",
                    dest.stripped.join(", ")
                ),
            ));
        }

        let framing = match request_framing(&head) {
            Ok(fr) => fr,
            Err(e) => {
                // The body cannot be delimited, so the request cannot be forwarded safely.
                let msg = format!("cannot forward request: {e}");
                client
                    .write_all(&refusal(400, "Bad Request", &msg))
                    .await
                    .map_err(io_err)?;
                f.error = Some(msg);
                inner.sink.record(f, label);
                return Ok(Next::Close);
            }
        };

        // Connect (or reuse) the upstream connection; the connector checks scope.
        if let Err(e) = self.ensure_upstream(&dest).await {
            let (code, reason) = if e.code == ErrorCode::OutOfScope {
                (403, "Forbidden")
            } else {
                (502, "Bad Gateway")
            };
            client
                .write_all(&refusal(code, reason, &e.message))
                .await
                .map_err(io_err)?;
            if e.code == ErrorCode::OutOfScope {
                redact_out_of_scope(&mut f);
            }
            f.error = Some(e.message);
            inner.sink.record(f, label);
            return Ok(Next::Close);
        }
        let ip = self.upstream.as_ref().expect("connected").ip;
        f.ip = Some(ip);
        f.tls = self.upstream.as_ref().expect("connected").tls.clone();

        // Per-request scope: path rules, the Host header, and live scope changes.
        if let Err(msg) = self.request_scope(&dest, ip, &head) {
            redact_out_of_scope(&mut f);
            return fail(&inner, client, (f, label), 403, "Forbidden", "refused", msg).await;
        }

        if framing != Framing::Empty && head.header_has_token("expect", "100-continue") {
            client
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .map_err(io_err)?;
        }

        // Request stages. What is sent: `send_head`, then a buffered body,
        // the rest of an over-limit body, or the client's body as it streams.
        let limit = inner.capture_limit();
        let mut send_head = dest.head.clone();
        let mut send_body: Option<Vec<u8>> = None;
        let mut over: Option<(Vec<u8>, BodyDecoder)> = None;
        let mut req_method = head.method().to_vec();
        let mut close_after = false;
        // Whether the request as sent lets the upstream connection stay open.
        let mut sent_keeps = head.keeps_alive();
        let mut msg = Message {
            direction: Direction::Request,
            version: model_version(head.version()),
            scheme: dest.scheme,
            host: dest.host.clone(),
            port: dest.port,
            ip: Some(ip),
            person: inner.pipeline.person(),
            method: method.clone(),
            target: target.clone(),
            request: None,
            head: dest.head.clone(),
            body: None,
            request_hooks: Vec::new(),
            request_modified: false,
            handoff: Default::default(),
        };
        let interest = inner.pipeline.interest(&msg);
        if interest == Interest::Body {
            match buffer_body(client, cbuf, framing, BODY_LIMIT, None).await {
                Ok(Buffered::Complete(b)) => msg.body = Some(b),
                Ok(Buffered::Over { partial, decoder }) => {
                    f.hooks.push(over_limit(Direction::Request));
                    over = Some((partial, decoder));
                }
                Err(e) => {
                    let msg = format!("reading request body: {e}");
                    return fail(
                        &inner,
                        client,
                        (f, label),
                        400,
                        "Bad Request",
                        "refused",
                        msg,
                    )
                    .await;
                }
            }
        }
        if interest != Interest::None && over.is_none() {
            let original = msg.clone();
            match inner.pipeline.run(&mut msg, &mut f.hooks).await {
                Ran::Dropped(reason) => {
                    f.request = captured(&original.head, original.body.unwrap_or_default(), false);
                    return fail(
                        &inner,
                        client,
                        (f, label),
                        403,
                        "Forbidden",
                        "dropped",
                        reason,
                    )
                    .await;
                }
                Ran::Respond { head, mut body } => {
                    // Nothing goes to the target: the client gets this.
                    f.request = captured(&original.head, original.body.unwrap_or_default(), false);
                    f.status = parse_response(&head, inner.config.limits)
                        .ok()
                        .map(|h| h.status());
                    client.write_all(&head).await.map_err(io_err)?;
                    client.write_all(&body).await.map_err(io_err)?;
                    f.duration_ms = Some(t0.elapsed().as_millis() as i64);
                    let limit = inner.capture_limit();
                    let cut = body.len() > limit;
                    body.truncate(limit);
                    f.response = Some(captured(&head, body, cut));
                    inner.sink.record(f, label);
                    return Ok(Next::Close);
                }
                Ran::Forward { changed } => {
                    let parsed = match parse_request(&msg.head, inner.config.limits) {
                        Ok(h) => h,
                        Err(e) => {
                            let e = format!("a hook stage produced an invalid request head: {e}");
                            return fail(
                                &inner,
                                client,
                                (f, label),
                                400,
                                "Bad Request",
                                "refused",
                                e,
                            )
                            .await;
                        }
                    };
                    if changed {
                        (f.method, f.target) = request_summary(&parsed);
                        f.original_request = Some(captured(
                            &original.head,
                            original.body.unwrap_or_default(),
                            false,
                        ));
                        close_after = !consistent(
                            request_framing(&parsed).ok(),
                            msg.body.as_deref(),
                            framing,
                        );
                    }
                    // The target may have closed the connection while the request was held.
                    if !self.upstream_fresh() {
                        self.upstream = None;
                        if let Err(e) = self.ensure_upstream(&dest).await {
                            let code = if e.code == ErrorCode::OutOfScope {
                                redact_out_of_scope(&mut f);
                                403
                            } else {
                                502
                            };
                            let reason = if code == 403 {
                                "Forbidden"
                            } else {
                                "Bad Gateway"
                            };
                            return fail(
                                &inner,
                                client,
                                (f, label),
                                code,
                                reason,
                                "refused",
                                e.message,
                            )
                            .await;
                        }
                    }
                    let ip = self.upstream.as_ref().expect("connected").ip;
                    f.ip = Some(ip);
                    // Scope again, on what will actually be sent, and as it is now.
                    if let Err(e) = self.request_scope(&dest, ip, &parsed) {
                        redact_out_of_scope(&mut f);
                        return fail(&inner, client, (f, label), 403, "Forbidden", "refused", e)
                            .await;
                    }
                    req_method = parsed.method().to_vec();
                    sent_keeps = parsed.keeps_alive();
                    send_head = msg.head;
                    send_body = msg.body;
                }
            }
        }

        // Request.
        let up = self.upstream.as_mut().expect("connected");
        let mut req_body = Vec::new();
        let sent = send_request(
            client,
            cbuf,
            &mut up.io,
            &send_head,
            send_body,
            over,
            framing,
            &mut req_body,
            limit,
        )
        .await;
        f.request = captured(&send_head, std::mem::take(&mut req_body), false);
        match sent {
            Ok(truncated) => f.request.body_truncated = truncated,
            Err(e) => {
                f.error = Some(format!("sending request: {e}"));
                inner.sink.record(f, label);
                self.upstream = None;
                return Ok(Next::Close);
            }
        }

        // Response, after any interim 1xx responses (forwarded as they come).
        let resp = loop {
            match read_response_head(&mut up.io, &mut up.buf, inner.config.limits).await {
                Ok(Some(r)) if r.is_interim() => {
                    client.write_all(r.raw()).await.map_err(io_err)?;
                }
                Ok(Some(r)) => break r,
                Ok(None) => {
                    let msg = oxytalon_http::failure::no_response(oxytalon_http::failure::When {
                        elapsed_ms: Some(t0.elapsed().as_millis()),
                        received: Some(0),
                    });
                    client
                        .write_all(&refusal(502, "Bad Gateway", &msg))
                        .await
                        .map_err(io_err)?;
                    f.error = Some(msg);
                    f.duration_ms = Some(t0.elapsed().as_millis() as i64);
                    inner.sink.record(f, label);
                    self.upstream = None;
                    return Ok(Next::Close);
                }
                Err(e) => {
                    let msg = oxytalon_http::failure::failure(
                        "reading the response",
                        &e,
                        oxytalon_http::failure::When {
                            elapsed_ms: Some(t0.elapsed().as_millis()),
                            received: Some(up.buf.len()),
                        },
                    );
                    client
                        .write_all(&refusal(502, "Bad Gateway", &msg))
                        .await
                        .map_err(io_err)?;
                    f.error = Some(msg);
                    f.duration_ms = Some(t0.elapsed().as_millis() as i64);
                    inner.sink.record(f, label);
                    self.upstream = None;
                    return Ok(Next::Close);
                }
            }
        };
        f.ttfb_ms = Some(t0.elapsed().as_millis() as i64);
        f.status = Some(resp.status());
        // An undelimitable response is read to close; its anomalies are on the head.
        let rframing = response_framing(&resp, &req_method).unwrap_or(Framing::CloseDelimited);

        // Response stages (not for upgraded connections).
        let mut out_head = resp.raw().to_vec();
        // Whether the response as sent to the client lets its connection stay open.
        let mut out_keeps = resp.keeps_alive();
        let mut out_body: Option<Vec<u8>> = None;
        let mut rover: Option<(Vec<u8>, BodyDecoder)> = None;
        let mut rmsg = Message {
            direction: Direction::Response,
            version: model_version(resp.version()),
            request: Some(f.request.clone()),
            head: out_head.clone(),
            body: None,
            person: inner.pipeline.person(),
            ..msg_meta(&f)
        };
        let rinterest = if rframing == Framing::Tunnel {
            Interest::None
        } else {
            inner.pipeline.interest(&rmsg)
        };
        if rinterest == Interest::Body {
            match buffer_body(&mut up.io, &mut up.buf, rframing, BODY_LIMIT, None).await {
                Ok(Buffered::Complete(b)) => rmsg.body = Some(b),
                Ok(Buffered::Over { partial, decoder }) => {
                    f.hooks.push(over_limit(Direction::Response));
                    rover = Some((partial, decoder));
                }
                Err(e) => {
                    self.upstream = None;
                    f.response = Some(captured(resp.raw(), Vec::new(), false));
                    let msg = oxytalon_http::failure::failure(
                        "receiving the response body",
                        &e,
                        oxytalon_http::failure::When::default(),
                    );
                    return fail(
                        &inner,
                        client,
                        (f, label),
                        502,
                        "Bad Gateway",
                        "refused",
                        msg,
                    )
                    .await;
                }
            }
        }
        if rinterest != Interest::None && rover.is_none() {
            let original = rmsg.clone();
            match inner.pipeline.run(&mut rmsg, &mut f.hooks).await {
                Ran::Respond { .. } => unreachable!("only requests are answered"),
                Ran::Dropped(reason) => {
                    self.upstream = None;
                    f.response = Some(captured(
                        &original.head,
                        original.body.unwrap_or_default(),
                        false,
                    ));
                    f.duration_ms = Some(t0.elapsed().as_millis() as i64);
                    return fail(
                        &inner,
                        client,
                        (f, label),
                        403,
                        "Forbidden",
                        "dropped",
                        reason,
                    )
                    .await;
                }
                Ran::Forward { changed } => {
                    if changed {
                        f.original_response = Some(captured(
                            &original.head,
                            original.body.unwrap_or_default(),
                            false,
                        ));
                        match parse_response(&rmsg.head, inner.config.limits) {
                            Ok(h) => {
                                f.status = Some(h.status());
                                out_keeps = h.keeps_alive();
                                close_after |= !consistent(
                                    response_framing(&h, &req_method).ok(),
                                    rmsg.body.as_deref(),
                                    rframing,
                                );
                            }
                            Err(_) => close_after = true,
                        }
                    }
                    out_head = rmsg.head;
                    out_body = rmsg.body;
                }
            }
        }

        client.write_all(&out_head).await.map_err(io_err)?;
        let mut resp_body = Vec::new();
        let result = send_response(
            &mut up.io,
            &mut up.buf,
            client,
            out_body,
            rover,
            rframing,
            &mut resp_body,
            limit,
        )
        .await;
        let mut response = captured(&out_head, resp_body, false);
        f.duration_ms = Some(t0.elapsed().as_millis() as i64);
        let next = match result {
            Ok(truncated) => {
                response.body_truncated = truncated;
                f.response = Some(response);
                let websocket = rframing == Framing::Tunnel
                    && resp.status() == 101
                    && resp.header_has_token("upgrade", "websocket");
                let ws_sink = if websocket {
                    inner.sink.record_websocket(f, label)
                } else {
                    inner.sink.record(f, label);
                    None
                };
                if rframing == Framing::Tunnel {
                    let up = self.upstream.as_mut().expect("connected");
                    match ws_sink {
                        // WebSocket: relay and capture the messages.
                        Some(sink) => {
                            let ext = resp.header_values("sec-websocket-extensions");
                            let ext: Vec<&[u8]> = ext.iter().map(|v| v.as_ref()).collect();
                            let (to_server, to_client) = oxytalon_http::ws::negotiated(&ext);
                            let _ = crate::ws::relay(
                                client,
                                cbuf,
                                &mut up.io,
                                &mut up.buf,
                                to_server,
                                to_client,
                                sink.as_ref(),
                            )
                            .await;
                        }
                        // Another upgraded protocol: relay without capture.
                        None => {
                            let _ = tunnel(client, cbuf, &mut up.io, &mut up.buf).await;
                        }
                    }
                    Next::Close
                } else if close_after
                    || rframing == Framing::CloseDelimited
                    || !out_keeps
                    || !head.keeps_alive()
                {
                    Next::Close
                } else {
                    // The client's connection stays; the target's only when
                    // both the request sent and its response allow it (an
                    // HTTP/1.0 exchange without keep-alive ends it).
                    if !sent_keeps || !resp.keeps_alive() {
                        self.upstream = None;
                    }
                    Next::Continue
                }
            }
            Err(e) => {
                f.error = Some(format!("receiving response: {e}"));
                f.response = Some(response);
                inner.sink.record(f, label);
                Next::Close
            }
        };
        if next == Next::Close {
            self.upstream = None;
        }
        Ok(next)
    }

    /// Check one request against scope: the connection's host, the `Host`
    /// header and an absolute-form target's host, with the path, on the
    /// address connected to.
    fn request_scope(&self, dest: &Dest, ip: IpAddr, head: &RequestHead) -> Result<(), String> {
        let (authority, path) = split_target(head.target());
        let mut names = vec![dest.host.clone()];
        let host_header = head.header_value("host").map(|h| h.into_owned());
        for a in [host_header, authority].into_iter().flatten() {
            if let Some((name, _)) = parse_authority(&a, dest.port)
                && !names.iter().any(|n| n.eq_ignore_ascii_case(&name))
            {
                names.push(name);
            }
        }
        for name in &names {
            let d = self
                .inner
                .connector
                .decide(name, ip, dest.port, Some(&path));
            if !d.allowed {
                let layer = d.layer.map(|l| format!("{l} scope: ")).unwrap_or_default();
                return Err(format!("out of scope: {name} ({ip}): {layer}{}", d.reason));
            }
        }
        Ok(())
    }

    /// True if the idle upstream connection can carry a request: nothing
    /// unread, and the target has not closed it. Polls once without waiting.
    fn upstream_fresh(&mut self) -> bool {
        let Some(up) = self.upstream.as_mut() else {
            return false;
        };
        if !up.buf.is_empty() {
            return false;
        }
        let mut cx = Context::from_waker(Waker::noop());
        let mut byte = [0u8; 1];
        let mut rb = ReadBuf::new(&mut byte);
        matches!(
            Pin::new(&mut up.io).poll_read(&mut cx, &mut rb),
            Poll::Pending
        )
    }

    fn destination(&self, head: &RequestHead) -> Result<Dest, String> {
        let target = head.target();
        match &self.mode {
            Mode::Fixed {
                scheme, host, port, ..
            } => Ok(Dest {
                scheme: *scheme,
                host: host.clone(),
                port: *port,
                head: head.raw().to_vec(),
                stripped: Vec::new(),
            }),
            Mode::Forward => {
                if let Some(rest) = strip_prefix_ci(target, b"http://") {
                    let end = rest
                        .iter()
                        .position(|b| matches!(b, b'/' | b'?' | b'#'))
                        .unwrap_or(rest.len());
                    let (host, port) = parse_authority(&rest[..end], 80)
                        .ok_or("invalid host in request target")?;
                    let path = match &rest[end..] {
                        [] => b"/".to_vec(),
                        [b'?', ..] => [b"/".as_slice(), &rest[end..]].concat(),
                        p => p.to_vec(),
                    };
                    let raw = head.raw();
                    let line_end = raw.iter().position(|b| *b == b'\n').unwrap_or(raw.len());
                    let target_start = head.method().len() + 1;
                    let target_end = target_start + target.len();
                    // Rewrite only the request target, to origin-form; everything else is sent as received.
                    let mut out = Vec::with_capacity(raw.len());
                    out.extend_from_slice(&raw[..target_start]);
                    out.extend_from_slice(&path);
                    out.extend_from_slice(&raw[target_end.min(line_end)..]);
                    let (head, stripped) = strip_proxy_headers(&out);
                    Ok(Dest {
                        scheme: Scheme::Http,
                        host,
                        port,
                        head,
                        stripped,
                    })
                } else if target.starts_with(b"/") {
                    let h = head
                        .header_value("host")
                        .ok_or("request has no Host header")?;
                    let (host, port) = parse_authority(&h, 80).ok_or("invalid Host header")?;
                    let (head, stripped) = strip_proxy_headers(head.raw());
                    Ok(Dest {
                        scheme: Scheme::Http,
                        host,
                        port,
                        head,
                        stripped,
                    })
                } else {
                    Err("this proxy forwards http:// requests; use CONNECT for https".into())
                }
            }
        }
    }

    async fn ensure_upstream(&mut self, dest: &Dest) -> Result<(), Error> {
        let key = (dest.scheme, dest.host.to_ascii_lowercase(), dest.port);
        if self.upstream.as_ref().is_some_and(|u| u.key == key) {
            return Ok(());
        }
        self.upstream = None;
        let (tcp, addr) = self.inner.connector.connect(&dest.host, dest.port).await?;
        let _ = tcp.set_nodelay(true);
        let (io, tls): (Box<dyn Io>, _) = match dest.scheme {
            Scheme::Http => (Box::new(tcp), None),
            Scheme::Https => {
                let sni = match &self.mode {
                    Mode::Fixed { sni: Some(s), .. } => s.clone(),
                    _ => dest.host.clone(),
                };
                let config = tls::for_target(
                    &self.inner.upstream_tls,
                    &self.inner.connector,
                    &dest.host,
                    dest.port,
                )?;
                let (stream, info) = tls::connect(config, tcp, &sni).await?;
                (Box::new(stream), Some(info))
            }
        };
        self.upstream = Some(Upstream {
            key,
            io,
            buf: BytesMut::new(),
            ip: addr.ip(),
            tls,
        });
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    Continue,
    Close,
}

/// Answer the client with a proxy response, record the flow with `msg` as its error.
#[allow(clippy::too_many_arguments)]
async fn fail<C: AsyncWrite + Unpin>(
    inner: &Inner,
    client: &mut C,
    (mut f, label): (NewFlow, Option<String>),
    code: u16,
    reason: &str,
    tag: &str,
    msg: String,
) -> Result<Next, Error> {
    let written = client
        .write_all(&proxy_response(code, reason, tag, &msg))
        .await;
    f.error = Some(msg);
    inner.sink.record(f, label);
    written.map_err(io_err)?;
    Ok(Next::Close)
}

pub(crate) fn over_limit(direction: Direction) -> oxytalon_model::HookEvent {
    note(
        "pipeline",
        "not_processed",
        direction,
        &format!("body larger than the {BODY_LIMIT}-byte hook limit; forwarded unmodified"),
    )
}

/// Flow metadata for a pipeline message.
fn msg_meta(f: &NewFlow) -> Message {
    Message {
        direction: Direction::Request,
        version: f.http_version,
        scheme: f.scheme,
        host: f.host.clone(),
        port: f.port,
        ip: f.ip,
        person: None,
        method: f.method.clone(),
        target: f.target.clone(),
        request: None,
        head: Vec::new(),
        body: None,
        request_hooks: f.hooks.clone(),
        request_modified: f.original_request.is_some(),
        handoff: Default::default(),
    }
}

/// The header a linked managed browser puts on each request, so that the
/// request can be matched with what the browser says about it. It is for the
/// proxy only: it is removed from every request, whoever sent it.
pub const PAGE_LABEL: &str = "x-oxytalon-page";

/// Headers a client sends to the proxy itself, never forwarded to a target.
const PROXY_HEADERS: [&str; 2] = ["proxy-connection", "proxy-authorization"];

/// The head without the [`PROXY_HEADERS`] lines, and the names removed as sent.
fn strip_proxy_headers(head: &[u8]) -> (Vec<u8>, Vec<String>) {
    strip_headers(head, &PROXY_HEADERS)
}

/// The request as the browser made it, without the [`PAGE_LABEL`] lines a
/// linked browser adds, and the label. Done as soon as the head is read, whoever sent it,
/// so no label is stored, shown to a stage or sent to a target.
fn without_page_label(head: RequestHead, limits: Limits) -> (RequestHead, Option<String>) {
    let Some(label) = head.header_value(PAGE_LABEL) else {
        return (head, None);
    };
    let label = String::from_utf8_lossy(label.as_ref()).into_owned();
    let (bytes, _) = strip_headers(head.raw(), &[PAGE_LABEL]);
    // Whole header lines were removed, so what parsed before still parses.
    (parse_request(&bytes, limits).unwrap_or(head), Some(label))
}

/// The head without the header lines of these names (and their obs-fold
/// continuation lines), and the names removed as sent. Every other byte is
/// kept as received.
fn strip_headers(head: &[u8], names: &[&str]) -> (Vec<u8>, Vec<String>) {
    let mut out = Vec::with_capacity(head.len());
    let mut removed = Vec::new();
    let mut dropping = false;
    for (i, line) in head.split_inclusive(|&b| b == b'\n').enumerate() {
        if i > 0 && matches!(line.first(), Some(b' ' | b'\t')) {
            if !dropping {
                out.extend_from_slice(line);
            }
            continue;
        }
        let name = line
            .iter()
            .position(|&b| b == b':')
            .map(|c| line[..c].trim_ascii_end());
        dropping = i > 0
            && name.is_some_and(|n| names.iter().any(|p| n.eq_ignore_ascii_case(p.as_bytes())));
        if dropping {
            let n = String::from_utf8_lossy(name.unwrap_or_default()).into_owned();
            if !removed.contains(&n) {
                removed.push(n);
            }
        } else {
            out.extend_from_slice(line);
        }
    }
    (out, removed)
}

fn parse_request(head: &[u8], limits: Limits) -> Result<RequestHead, String> {
    match RequestHead::parse(head, limits) {
        Ok(Parsed::Complete(h, _)) => Ok(h),
        Ok(_) => Err("the head does not end with an empty line".into()),
        Err(e) => Err(e.to_string()),
    }
}

pub(crate) fn parse_response(head: &[u8], limits: Limits) -> Result<ResponseHead, String> {
    match ResponseHead::parse(head, limits) {
        Ok(Parsed::Complete(h, _)) => Ok(h),
        Ok(_) => Err("the head does not end with an empty line".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Whether a changed head still frames the body that is sent with it the
/// way the original did, so the connection can be reused afterwards.
fn consistent(new: Option<Framing>, body: Option<&[u8]>, old: Framing) -> bool {
    match (new, body) {
        (Some(Framing::Length(n)), Some(b)) => n == b.len() as u64,
        (Some(Framing::Empty), Some(b)) => b.is_empty(),
        (Some(fr), _) => fr == old,
        (None, _) => false,
    }
}

/// An absolute-form target's authority, and the path (origin-form part).
fn split_target(target: &[u8]) -> (Option<Vec<u8>>, String) {
    let rest = strip_prefix_ci(target, b"http://").or_else(|| strip_prefix_ci(target, b"https://"));
    match rest {
        Some(rest) => {
            let end = rest
                .iter()
                .position(|b| matches!(b, b'/' | b'?' | b'#'))
                .unwrap_or(rest.len());
            let path = match &rest[end..] {
                [] => "/".to_string(),
                [b'/', ..] => String::from_utf8_lossy(&rest[end..]).into_owned(),
                p => format!("/{}", String::from_utf8_lossy(p)),
            };
            (Some(rest[..end].to_vec()), path)
        }
        None => (None, String::from_utf8_lossy(target).into_owned()),
    }
}

/// Write the request head and body upstream: a buffered body, the rest of an
/// over-limit one, or the client's body as it streams. Returns whether the
/// capture was cut.
#[allow(clippy::too_many_arguments)]
async fn send_request<C, U>(
    client: &mut C,
    cbuf: &mut BytesMut,
    up: &mut U,
    head: &[u8],
    body: Option<Vec<u8>>,
    over: Option<(Vec<u8>, BodyDecoder)>,
    framing: Framing,
    capture: &mut Vec<u8>,
    limit: usize,
) -> Result<bool, std::io::Error>
where
    C: AsyncRead + Unpin,
    U: AsyncWrite + Unpin,
{
    up.write_all(head).await?;
    send_body(client, cbuf, up, body, over, framing, capture, limit).await
}

/// Write a response body to the client (see [`send_request`]).
#[allow(clippy::too_many_arguments)]
async fn send_response<U, C>(
    up: &mut U,
    ubuf: &mut BytesMut,
    client: &mut C,
    body: Option<Vec<u8>>,
    over: Option<(Vec<u8>, BodyDecoder)>,
    framing: Framing,
    capture: &mut Vec<u8>,
    limit: usize,
) -> Result<bool, std::io::Error>
where
    U: AsyncRead + Unpin,
    C: AsyncWrite + Unpin,
{
    send_body(up, ubuf, client, body, over, framing, capture, limit).await
}

#[allow(clippy::too_many_arguments)]
async fn send_body<R, W>(
    r: &mut R,
    rbuf: &mut BytesMut,
    w: &mut W,
    body: Option<Vec<u8>>,
    over: Option<(Vec<u8>, BodyDecoder)>,
    framing: Framing,
    capture: &mut Vec<u8>,
    limit: usize,
) -> Result<bool, std::io::Error>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match (body, over) {
        (Some(b), _) => {
            w.write_all(&b).await?;
            w.flush().await?;
            let truncated = b.len() > limit;
            capture.extend_from_slice(&b[..b.len().min(limit)]);
            Ok(truncated)
        }
        (None, Some((partial, decoder))) => {
            w.write_all(&partial).await?;
            *capture = partial;
            forward_rest(r, rbuf, w, decoder, capture, limit)
                .await
                .map_err(std::io::Error::other)
        }
        (None, None) => forward_body(r, rbuf, w, framing, capture, limit)
            .await
            .map(|fw| fw.truncated)
            .map_err(std::io::Error::other),
    }
}

/// Strip a flow refused by scope down to its request line (and, for HTTP/2,
/// the pseudo-headers), before it is recorded. Out-of-scope traffic may never
/// have been meant for this tool: a local program that talks to a port the
/// proxy happens to listen on sends its own credentials in its headers. The
/// target, method and refusal reason are kept; headers and bodies are not.
pub(crate) fn redact_out_of_scope(f: &mut NewFlow) {
    f.request = request_line_only(&f.request.head);
    f.original_request = None;
    f.response = None;
    f.original_response = None;
}

fn request_line_only(head: &[u8]) -> CapturedMessage {
    let mut kept = Vec::new();
    for (i, line) in head.split_inclusive(|&b| b == b'\n').enumerate() {
        if i > 0 && !line.starts_with(b":") {
            break;
        }
        kept.extend_from_slice(line);
    }
    CapturedMessage {
        head: kept,
        body: Vec::new(),
        body_truncated: false,
        trailers: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn record_refusal(
    inner: &Inner,
    scheme: Scheme,
    host: &str,
    port: u16,
    method: &str,
    target: &str,
    head: Option<&RequestHead>,
    reason: String,
) {
    let mut f = NewFlow {
        origin: Origin::Proxy,
        scheme,
        host: host.to_string(),
        port,
        ip: None,
        http_version: head
            .map(|h| model_version(h.version()))
            .unwrap_or(oxytalon_model::HttpVersion::Http11),
        method: method.to_string(),
        target: target.to_string(),
        request: head
            .map(|h| captured(h.raw(), Vec::new(), false))
            .unwrap_or_default(),
        response: None,
        status: None,
        started_ms: now_ms(),
        ttfb_ms: None,
        duration_ms: None,
        tls: None,
        error: Some(reason),
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    };
    redact_out_of_scope(&mut f);
    inner.sink.record(f, None);
}

/// A response the proxy itself sends for a refused request.
fn refusal(code: u16, reason: &str, message: &str) -> Vec<u8> {
    proxy_response(code, reason, "refused", message)
}

/// A response the proxy itself sends; `tag` is the `X-OxyTalon` value
/// (`refused` or `dropped`).
fn proxy_response(code: u16, reason: &str, tag: &str, message: &str) -> Vec<u8> {
    let body = format!("OxyTalon: {message}\n");
    format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nX-OxyTalon: {tag}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn io_err(e: std::io::Error) -> Error {
    Error::internal(format!("connection: {e}"))
}

fn strip_prefix_ci<'a>(s: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    (s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix))
        .then(|| &s[prefix.len()..])
}

/// `host`, `host:port`, `[v6]` or `[v6]:port`; userinfo is dropped.
pub(crate) fn parse_authority(a: &[u8], default_port: u16) -> Option<(String, u16)> {
    let a = std::str::from_utf8(a).ok()?.trim();
    let a = a.rsplit_once('@').map_or(a, |(_, h)| h);
    let (host, port) = if let Some(v6) = a.strip_prefix('[') {
        let (h, rest) = v6.split_once(']')?;
        (h, rest.strip_prefix(':'))
    } else if a.matches(':').count() == 1 {
        let (h, p) = a.split_once(':')?;
        (h, Some(p))
    } else {
        // A bare name, or a bare IPv6 address (several colons).
        (a, None)
    };
    let port = match port {
        Some(p) => p.parse().ok().filter(|p| *p != 0)?,
        None => default_port,
    };
    (!host.is_empty()).then(|| (host.to_string(), port))
}

/// A stream with some already-read bytes put back in front.
struct Prefixed<S> {
    prefix: BytesMut,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..n]);
            self.prefix.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Bind a listener. Kept here so callers need no Tokio networking imports.
pub async fn bind(addr: SocketAddr) -> Result<TcpListener, Error> {
    TcpListener::bind(addr)
        .await
        .map_err(|e| Error::internal(format!("cannot listen on {addr}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_headers_are_stripped_and_the_rest_kept_exactly() {
        let head = b"GET / HTTP/1.1\r\nHost: a.test\r\nProxy-Connection: keep-alive\r\nX-A:  1 \r\nPROXY-AUTHORIZATION : Basic dTpw\r\n  folded\r\nproxy-authorization: Basic eDp5\r\nX-Proxy-Thing: keep\r\n\r\n";
        let (out, removed) = strip_proxy_headers(head);
        assert_eq!(
            out,
            b"GET / HTTP/1.1\r\nHost: a.test\r\nX-A:  1 \r\nX-Proxy-Thing: keep\r\n\r\n"
        );
        assert_eq!(
            removed,
            [
                "Proxy-Connection",
                "PROXY-AUTHORIZATION",
                "proxy-authorization"
            ]
        );
        let clean = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
        assert_eq!(strip_proxy_headers(clean), (clean.to_vec(), Vec::new()));
    }

    #[test]
    fn page_labels_are_removed_from_the_head_on_receipt() {
        let limits = Limits::default();
        let strip = |raw: &[u8]| {
            let head = parse_request(raw, limits).unwrap();
            without_page_label(head, limits).0.raw().to_vec()
        };
        // Any case, repeated, folded, with space before the colon; the other
        // bytes are kept as received.
        assert_eq!(
            strip(
                b"GET /a HTTP/1.1\r\nX-OxyTalon-Page: t-1\r\nHost: a.test\r\nX-A:  1 \r\nx-oxytalon-page : t-2\r\n  folded\r\nX-OXYTALON-PAGE:\r\nX-OxyTalon-Pages: keep\r\n\r\n"
            ),
            b"GET /a HTTP/1.1\r\nHost: a.test\r\nX-A:  1 \r\nX-OxyTalon-Pages: keep\r\n\r\n"
        );
        let clean = b"GET / HTTP/1.1\nhost: a.test\n\n";
        assert_eq!(strip(clean), clean);
    }

    #[test]
    fn authorities() {
        assert_eq!(
            parse_authority(b"a.test:8443", 443),
            Some(("a.test".into(), 8443))
        );
        assert_eq!(
            parse_authority(b"a.test", 443),
            Some(("a.test".into(), 443))
        );
        assert_eq!(parse_authority(b"[::1]:80", 443), Some(("::1".into(), 80)));
        assert_eq!(
            parse_authority(b"u:p@a.test", 80),
            Some(("a.test".into(), 80))
        );
        assert_eq!(parse_authority(b"a.test:0", 80), None);
        assert_eq!(parse_authority(b":80", 80), None);
    }
}
