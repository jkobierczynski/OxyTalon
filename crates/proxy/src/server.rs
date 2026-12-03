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
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::{Buf, BytesMut};
use oxytalon_http::capture::{captured, model_version, request_summary};
use oxytalon_http::io::{forward_body, read_request_head, read_response_head, tunnel};
use oxytalon_http::{Framing, Limits, RequestHead, request_framing, response_framing};
use oxytalon_model::{CapturedMessage, Error, ErrorCode, NewFlow, Origin, Scheme, TlsInfo};
use oxytalon_net::Connector;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use crate::ca::CertificateAuthority;
use crate::http2;
use crate::socks5;
use crate::tls::{self, ALPN_H2, ALPN_HTTP11};

/// Where captured flows go. The engine implements this with its flow store.
pub trait FlowSink: Send + Sync + 'static {
    fn record(&self, flow: NewFlow);
}

#[derive(Debug, Clone, Copy)]
pub struct ProxyConfig {
    /// Bytes of each body kept in history; the rest is forwarded but not stored.
    pub capture_limit: usize,
    pub limits: Limits,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            capture_limit: 10 * 1024 * 1024,
            limits: Limits::default(),
        }
    }
}

pub(crate) struct Inner {
    pub(crate) ca: Arc<CertificateAuthority>,
    pub(crate) connector: Connector,
    pub(crate) sink: Arc<dyn FlowSink>,
    pub(crate) config: ProxyConfig,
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
                upstream_tls,
                upstream_tls_h2,
            }),
        })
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
    Session::new(inner, Mode::Forward)
        .run(client, buf, Some(head))
        .await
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
        let stream = Prefixed {
            prefix: buf,
            inner: client,
        };
        let (tls, hello) = tls::accept(&inner.ca, stream, &host, &[ALPN_H2, ALPN_HTTP11]).await?;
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
}

/// One request's destination.
struct Dest {
    scheme: Scheme,
    host: String,
    port: u16,
    path: String,
    /// The head to send: the original, or with the request line rewritten to origin-form.
    head: Vec<u8>,
}

impl Session {
    fn new(inner: Arc<Inner>, mode: Mode) -> Self {
        Self {
            inner,
            mode,
            upstream: None,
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
                inner.sink.record(f);
                return Ok(Next::Close);
            }
        };
        let mut f = flow(dest.scheme, &dest.host, dest.port);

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
                inner.sink.record(f);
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
            f.error = Some(e.message);
            inner.sink.record(f);
            return Ok(Next::Close);
        }
        let up = self.upstream.as_mut().expect("connected");
        f.ip = Some(up.ip);
        f.tls = up.tls.clone();

        // Per-request scope: path rules, the Host header, and live scope changes.
        let mut names = vec![dest.host.clone()];
        if let Some(h) = head.header_value("host")
            && let Some((name, _)) = parse_authority(&h, dest.port)
            && !name.eq_ignore_ascii_case(&dest.host)
        {
            names.push(name);
        }
        for name in &names {
            let d = inner
                .connector
                .decide(name, up.ip, dest.port, Some(&dest.path));
            if !d.allowed {
                let layer = d.layer.map(|l| format!("{l} scope: ")).unwrap_or_default();
                let msg = format!("out of scope: {name} ({}): {layer}{}", up.ip, d.reason);
                client
                    .write_all(&refusal(403, "Forbidden", &msg))
                    .await
                    .map_err(io_err)?;
                f.error = Some(msg);
                inner.sink.record(f);
                return Ok(Next::Close);
            }
        }

        if framing != Framing::Empty && head.header_has_token("expect", "100-continue") {
            client
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .map_err(io_err)?;
        }

        // Request.
        let limit = inner.config.capture_limit;
        let mut req_body = Vec::new();
        let sent = async {
            up.io.write_all(&dest.head).await?;
            forward_body(client, cbuf, &mut up.io, framing, &mut req_body, limit)
                .await
                .map_err(std::io::Error::other)
        }
        .await;
        f.request = captured(&dest.head, std::mem::take(&mut req_body), false);
        match sent {
            Ok(fw) => f.request.body_truncated = fw.truncated,
            Err(e) => {
                f.error = Some(format!("sending request: {e}"));
                inner.sink.record(f);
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
                Ok(None) | Err(_) => {
                    let msg =
                        "target closed the connection or sent an invalid response".to_string();
                    client
                        .write_all(&refusal(502, "Bad Gateway", &msg))
                        .await
                        .map_err(io_err)?;
                    f.error = Some(msg);
                    f.duration_ms = Some(t0.elapsed().as_millis() as i64);
                    inner.sink.record(f);
                    self.upstream = None;
                    return Ok(Next::Close);
                }
            }
        };
        f.ttfb_ms = Some(t0.elapsed().as_millis() as i64);
        f.status = Some(resp.status());
        // An undelimitable response is read to close; its anomalies are on the head.
        let rframing = response_framing(&resp, head.method()).unwrap_or(Framing::CloseDelimited);
        client.write_all(resp.raw()).await.map_err(io_err)?;
        let mut resp_body = Vec::new();
        let result = forward_body(
            &mut up.io,
            &mut up.buf,
            client,
            rframing,
            &mut resp_body,
            limit,
        )
        .await;
        let mut response = CapturedMessage {
            head: resp.raw().to_vec(),
            body: resp_body,
            body_truncated: false,
        };
        f.duration_ms = Some(t0.elapsed().as_millis() as i64);
        let next = match result {
            Ok(fw) => {
                response.body_truncated = fw.truncated;
                f.response = Some(response);
                inner.sink.record(f);
                if rframing == Framing::Tunnel {
                    // WebSocket or another upgraded protocol: relay without capture.
                    let up = self.upstream.as_mut().expect("connected");
                    let _ = tunnel(client, cbuf, &mut up.io, &mut up.buf).await;
                    Next::Close
                } else if rframing == Framing::CloseDelimited
                    || resp.header_has_token("connection", "close")
                    || head.header_has_token("connection", "close")
                {
                    Next::Close
                } else {
                    Next::Continue
                }
            }
            Err(e) => {
                f.error = Some(format!("receiving response: {e}"));
                f.response = Some(response);
                inner.sink.record(f);
                Next::Close
            }
        };
        if next == Next::Close {
            self.upstream = None;
        }
        Ok(next)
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
                path: String::from_utf8_lossy(target).into_owned(),
                head: head.raw().to_vec(),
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
                    Ok(Dest {
                        scheme: Scheme::Http,
                        host,
                        port,
                        path: String::from_utf8_lossy(&path).into_owned(),
                        head: out,
                    })
                } else if target.starts_with(b"/") {
                    let h = head
                        .header_value("host")
                        .ok_or("request has no Host header")?;
                    let (host, port) = parse_authority(&h, 80).ok_or("invalid Host header")?;
                    Ok(Dest {
                        scheme: Scheme::Http,
                        host,
                        port,
                        path: String::from_utf8_lossy(target).into_owned(),
                        head: head.raw().to_vec(),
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
                let (stream, info) =
                    tls::connect(self.inner.upstream_tls.clone(), tcp, &sni).await?;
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
    inner.sink.record(NewFlow {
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
    });
}

/// A response the proxy itself sends.
fn refusal(code: u16, reason: &str, message: &str) -> Vec<u8> {
    let body = format!("OxyTalon: {message}\n");
    format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nX-OxyTalon: refused\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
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
