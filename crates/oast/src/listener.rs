//! A self-hosted OAST listener: plain HTTP on an address we bind (for
//! example on a VPS), reached through a public URL the payloads carry.
//!
//! Every inbound request whose host name or first path segment carries a
//! known probe id becomes an [`Interaction`] for that probe. The id goes in
//! the host name (`http://{id}.oast.example.com`) when `*.oast.example.com`
//! resolves to the listener (`wildcard`), otherwise in the path
//! (`http://203.0.113.7:8081/{id}`), which needs nothing but a reachable IP.
//! Every request gets the same empty `200`, known id or not.
//!
//! It only receives: nothing here connects anywhere.
//!
//! TODO(dns): a DNS listener (authoritative for the wildcard domain) would
//! feed the same [`State`] with `InteractionKind::Dns` from a UDP/TCP 53
//! socket started next to the HTTP one in [`SelfHostedListener::bind`]. It
//! needs a DNS wire-format parser (deferred with the dependency decision).

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use oxytalon_model::{Error, ErrorCode};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot};

mod dns;

pub use dns::{DnsCounters, DnsStatus};

use crate::config::DnsSettings;
use crate::{
    BoxFuture, Interaction, InteractionKind, MAX_PENDING_PER_ID, Oast, Probe, Provider, Result,
    ServerUrl, ids,
};

/// Longest raw request kept per interaction (head and body); the rest is cut
/// with a marker.
pub const MAX_RAW: usize = 64 << 10;
/// Most probes remembered; registering more forgets the oldest.
pub const MAX_PROBES: usize = 65_536;
/// Most connections served at once; more wait for a slot.
const MAX_CONNECTIONS: usize = 256;
/// Time to send the request head, and then the body.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Cut `s` to [`MAX_RAW`] bytes on a character boundary, with a marker.
pub(crate) fn cap_raw(mut s: String) -> String {
    if s.len() > MAX_RAW {
        let mut end = MAX_RAW;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push_str("\n[... truncated]");
    }
    s
}

/// What a listener needs: where payloads point and where to bind.
#[derive(Debug, Clone)]
pub struct ListenerConfig {
    pub public_url: ServerUrl,
    pub listen: SocketAddr,
    pub wildcard: bool,
    /// The DNS listener, when a zone is delegated to it. Implies `wildcard`.
    pub dns: Option<DnsSettings>,
}

impl ListenerConfig {
    fn wildcard(&self) -> bool {
        self.wildcard || self.dns.is_some()
    }
}

#[derive(Default)]
struct State {
    /// Registered probe ids and their undelivered interactions.
    probes: HashMap<String, VecDeque<Interaction>>,
    /// Probe ids, oldest first.
    order: VecDeque<String>,
}

impl State {
    fn add(&mut self, id: String) {
        while self.order.len() >= MAX_PROBES {
            if let Some(old) = self.order.pop_front() {
                self.probes.remove(&old);
            }
        }
        self.order.push_back(id.clone());
        self.probes.insert(id, VecDeque::new());
    }

    /// Record `i` for `id` if it is a known probe.
    fn record(&mut self, id: &str, i: Interaction) -> bool {
        let Some(q) = self.probes.get_mut(id) else {
            return false;
        };
        if q.len() >= MAX_PENDING_PER_ID {
            q.pop_front();
        }
        q.push_back(i);
        true
    }
}

type Shared = Arc<Mutex<State>>;

fn lock(s: &Shared) -> std::sync::MutexGuard<'_, State> {
    s.lock().unwrap_or_else(|p| p.into_inner())
}

/// A running listener. Dropping it (or [`Oast::close`]) stops accepting.
pub struct SelfHostedListener {
    config: ListenerConfig,
    provider: String,
    local_addr: SocketAddr,
    state: Shared,
    stop: Mutex<Option<oneshot::Sender<()>>>,
    /// Fires once the serving task has ended and dropped the socket, so
    /// `close` returns only when the port can be bound again.
    done: Mutex<Option<oneshot::Receiver<()>>>,
    closed: AtomicBool,
    /// The DNS server and its bound UDP and TCP addresses.
    dns: Option<(Arc<dns::Dns>, SocketAddr, SocketAddr)>,
    dns_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl SelfHostedListener {
    /// Bind and start serving. Must be called inside a Tokio runtime. The
    /// caller decides whether a non-loopback address is allowed.
    pub async fn bind(config: ListenerConfig) -> Result<Self> {
        // DNS first: nothing serves until both have bound.
        let dns_bound = match &config.dns {
            Some(d) => Some(dns::bind(d.listen).await?),
            None => None,
        };
        let listener = TcpListener::bind(config.listen).await.map_err(|e| {
            let code = if e.kind() == std::io::ErrorKind::AddrInUse {
                ErrorCode::Conflict
            } else {
                ErrorCode::Internal
            };
            Error::new(
                code,
                format!("OAST listener: cannot bind {}: {e}", config.listen),
            )
        })?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| Error::internal(e.to_string()))?;
        let state = Shared::default();
        let (stop, stopped) = oneshot::channel();
        let (done_tx, done) = oneshot::channel();
        let (dns, dns_tasks) = match (dns_bound, &config.dns) {
            (Some(bound), Some(settings)) => {
                let (udp, tcp) = (bound.udp_addr(), bound.tcp_addr());
                let (dns, tasks) = bound.serve(settings.clone(), state.clone());
                tracing::info!(%udp, %tcp, zone = %settings.zone, "OAST DNS listener started");
                (Some((dns, udp, tcp)), tasks)
            }
            _ => (None, Vec::new()),
        };
        let serving = serve(listener, state.clone(), config.wildcard(), stopped);
        tokio::spawn(async move {
            serving.await;
            let _ = done_tx.send(());
        });
        tracing::info!(%local_addr, public = %config.public_url, "OAST listener started");
        Ok(Self {
            provider: format!("self-hosted ({})", config.public_url),
            config,
            local_addr,
            state,
            stop: Mutex::new(Some(stop)),
            done: Mutex::new(Some(done)),
            closed: AtomicBool::new(false),
            dns,
            dns_tasks: Mutex::new(dns_tasks),
        })
    }

    /// The DNS listener's bound addresses (UDP, TCP), when it runs.
    pub fn dns_addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        self.dns.as_ref().map(|(_, u, t)| (*u, *t))
    }

    /// The address actually bound (the port when 0 was asked for).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn public_url(&self) -> &ServerUrl {
        &self.config.public_url
    }

    fn stop(&self) {
        self.closed.store(true, Ordering::Release);
        if let Some(stop) = self.stop.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = stop.send(());
            tracing::info!(local_addr = %self.local_addr, "OAST listener stopped");
        }
        for t in self
            .dns_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
        {
            t.abort();
        }
    }
}

impl SelfHostedListener {
    /// The probe for `id` under this listener's public URL.
    fn probe(&self, id: String) -> Probe {
        let public = &self.config.public_url;
        if self.config.wildcard() {
            let host = format!("{id}.{}", public.authority());
            Probe {
                url: format!("{}://{host}", public.scheme()),
                host,
                id,
            }
        } else {
            Probe {
                url: format!("{public}/{id}"),
                host: public.authority(),
                id,
            }
        }
    }
}

impl Drop for SelfHostedListener {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Oast for SelfHostedListener {
    fn register(&self) -> BoxFuture<'_, Result<Probe>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    "the OAST listener was stopped",
                ));
            }
            let probe = self.probe(ids::correlation_id());
            lock(&self.state).add(probe.id.clone());
            Ok(probe)
        })
    }

    fn protocols(&self) -> &'static [&'static str] {
        if self.dns.is_some() {
            &["dns", "http"]
        } else {
            &["http"]
        }
    }

    fn dns_status(&self) -> Option<DnsStatus> {
        self.dns.as_ref().map(|(d, udp, tcp)| d.status(*udp, *tcp))
    }

    fn adopt(&self, probe: &Probe) -> bool {
        let valid = probe.id.len() == ids::CORRELATION_ID_LEN
            && probe
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if self.closed.load(Ordering::Acquire) || !valid || self.probe(probe.id.clone()) != *probe {
            return false;
        }
        let mut st = lock(&self.state);
        if !st.probes.contains_key(&probe.id) {
            st.add(probe.id.clone());
        }
        true
    }

    fn poll<'a>(&'a self, probe: &'a Probe) -> BoxFuture<'a, Result<Vec<Interaction>>> {
        Box::pin(async move {
            Ok(lock(&self.state)
                .probes
                .get_mut(&probe.id)
                .map(|q| q.drain(..).collect())
                .unwrap_or_default())
        })
    }

    fn provider(&self) -> &str {
        &self.provider
    }

    fn kind(&self) -> Provider {
        Provider::SelfHosted
    }

    fn close(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.stop();
            let done = self.done.lock().unwrap_or_else(|p| p.into_inner()).take();
            if let Some(done) = done {
                let _ = done.await;
            }
            let tasks: Vec<_> = self
                .dns_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .drain(..)
                .collect();
            for t in tasks {
                let _ = t.await;
            }
        })
    }
}

async fn serve(
    listener: TcpListener,
    state: Shared,
    wildcard: bool,
    mut stopped: oneshot::Receiver<()>,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let permit = tokio::select! {
            _ = &mut stopped => return,
            p = slots.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => return,
            },
        };
        let (stream, peer) = tokio::select! {
            _ = &mut stopped => return,
            a = listener.accept() => match a {
                Ok(a) => a,
                Err(e) => {
                    tracing::debug!(error = %e, "OAST listener: accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let state = state.clone();
        tokio::spawn(async move {
            // Record the interaction straight off the socket, by peeking the
            // request without consuming it, *before* handing the connection to
            // hyper. A blind callback often sends its request and closes at
            // once without reading the reply; with unread response bytes
            // pending that close is an abortive RST, and hyper can drop the
            // connection — losing the interaction — before it dispatches the
            // service. Peeking first captures the request regardless of
            // whether the client ever reads the response, so hyper only has to
            // produce the reply (for the clients that do read it).
            let recorded = Arc::new(AtomicBool::new(false));
            peek_record(&stream, peer, &state, wildcard, &recorded).await;
            let rec = recorded.clone();
            let service = hyper::service::service_fn(move |req| {
                let state = state.clone();
                let rec = rec.clone();
                async move { Ok::<_, Infallible>(handle(req, peer, &state, wildcard, &rec).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(READ_TIMEOUT)
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service)
                .await;
            drop(permit);
        });
    }
}

/// The probe id a request carries: a host label (with a wildcard domain)
/// or the first path segment.
fn find_id<'a>(host: &'a str, path: &'a str, wildcard: bool) -> Vec<String> {
    let mut out = Vec::new();
    if wildcard {
        let name = host.rsplit_once(':').map_or(host, |(h, p)| {
            if p.bytes().all(|b| b.is_ascii_digit()) {
                h
            } else {
                host
            }
        });
        out.extend(name.split('.').map(str::to_ascii_lowercase));
    }
    if let Some(seg) = path.trim_start_matches('/').split(['/', '?', '#']).next()
        && !seg.is_empty()
    {
        out.push(seg.to_ascii_lowercase());
    }
    out
}

/// Peek the request off the socket without consuming it, parse its head, and
/// record the interaction if it carries a known probe id — before hyper sees
/// the connection. This is what makes a send-and-close callback (one that
/// never reads the reply) record reliably: it does not depend on hyper driving
/// the connection to completion. Sets `recorded` so [`handle`] does not record
/// it a second time. Best effort: a request that has not fully arrived, or
/// that carries no known id, is left to hyper.
async fn peek_record(
    stream: &TcpStream,
    peer: SocketAddr,
    state: &Shared,
    wildcard: bool,
    recorded: &AtomicBool,
) {
    let mut buf = vec![0u8; MAX_RAW];
    // Peek until the header block has arrived (or the buffer is full, or we
    // time out). `peek` does not consume, so hyper still reads the whole
    // request afterwards; between peeks we yield so this does not spin.
    let n = match tokio::time::timeout(READ_TIMEOUT, async {
        loop {
            match stream.peek(&mut buf).await {
                Ok(0) => return 0usize,
                Ok(n) => {
                    if n == buf.len() || find_header_end(&buf[..n]).is_some() {
                        return n;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(_) => return 0,
            }
        }
    })
    .await
    {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let bytes = &buf[..n];
    let Some((method, uri, version, headers)) = parse_request_head(bytes) else {
        return;
    };
    let host = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.clone())
        .or_else(|| {
            // An absolute-form request-target carries the authority in the URI.
            uri.split("://")
                .nth(1)
                .map(|rest| rest.split('/').next().unwrap_or("").to_string())
        })
        .unwrap_or_default();
    let path = uri
        .split_once("://")
        .map(|(_, rest)| rest.split_once('/').map_or("/", |(_, p)| p))
        .map(|p| {
            if p.starts_with('/') {
                p.to_string()
            } else {
                format!("/{p}")
            }
        })
        .unwrap_or_else(|| uri.clone());
    let candidates = find_id(&host, &path, wildcard);
    let known = {
        let s = lock(state);
        candidates.into_iter().find(|c| s.probes.contains_key(c))
    };
    let Some(id) = known else {
        return;
    };
    let mut raw = format!("{method} {uri} {version}\r\n");
    for (k, v) in &headers {
        // Lower-case the header name to match how hyper records it (the http
        // crate normalises header names), so a recorded request reads the same
        // whichever path captured it.
        raw.push_str(&k.to_ascii_lowercase());
        raw.push_str(": ");
        raw.push_str(v);
        raw.push_str("\r\n");
    }
    raw.push_str("\r\n");
    // Whatever body bytes already arrived in the peek.
    if let Some(end) = find_header_end(bytes) {
        raw.push_str(&String::from_utf8_lossy(&bytes[end..]));
    }
    let i = Interaction {
        kind: InteractionKind::Http,
        remote_addr: peer.to_string(),
        at: SystemTime::now(),
        raw: cap_raw(raw),
    };
    lock(state).record(&id, i);
    recorded.store(true, Ordering::SeqCst);
    tracing::debug!(%peer, "OAST listener: interaction recorded (peek)");
}

/// The byte just past the `\r\n\r\n` that ends a request head, if present.
fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

/// Parse a request head into method, target, version and header pairs. Lenient
/// (this only feeds id matching and the recorded raw); hyper remains the real
/// parser for the response.
#[allow(clippy::type_complexity)]
fn parse_request_head(bytes: &[u8]) -> Option<(String, String, String, Vec<(String, String)>)> {
    let end = find_header_end(bytes)?;
    let head = std::str::from_utf8(&bytes[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let start = lines.next()?;
    let mut parts = start.split(' ');
    let method = parts.next()?.to_string();
    let uri = parts.next()?.to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    if method.is_empty() || uri.is_empty() {
        return None;
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Some((method, uri, version, headers))
}

async fn handle(
    req: hyper::Request<Incoming>,
    peer: SocketAddr,
    state: &Shared,
    wildcard: bool,
    recorded: &AtomicBool,
) -> hyper::Response<Full<Bytes>> {
    let host = req
        .headers()
        .get(http::header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(|a| a.to_string()))
        .unwrap_or_default();
    let candidates = find_id(&host, req.uri().path(), wildcard);
    let known = {
        let s = lock(state);
        candidates.into_iter().find(|c| s.probes.contains_key(c))
    };
    // `peek_record` may already have recorded this interaction off the raw
    // socket; don't record it twice.
    if let Some(id) = known
        && !recorded.swap(true, Ordering::SeqCst)
    {
        let mut raw = format!("{} {} {:?}\r\n", req.method(), req.uri(), req.version());
        for (k, v) in req.headers() {
            raw.push_str(k.as_str());
            raw.push_str(": ");
            raw.push_str(&String::from_utf8_lossy(v.as_bytes()));
            raw.push_str("\r\n");
        }
        raw.push_str("\r\n");
        let body = tokio::time::timeout(READ_TIMEOUT, read_capped(req.into_body()))
            .await
            .unwrap_or_default();
        raw.push_str(&String::from_utf8_lossy(&body));
        let i = Interaction {
            kind: InteractionKind::Http,
            remote_addr: peer.to_string(),
            at: SystemTime::now(),
            raw: cap_raw(raw),
        };
        lock(state).record(&id, i);
        tracing::debug!(%peer, "OAST listener: interaction recorded");
    }
    let mut resp = hyper::Response::new(Full::new(Bytes::new()));
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain"),
    );
    resp
}

/// Read a body, keeping at most [`MAX_RAW`] bytes.
async fn read_capped(mut body: Incoming) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(Ok(frame)) = body.frame().await {
        if let Some(d) = frame.data_ref() {
            let room = MAX_RAW.saturating_sub(out.len());
            out.extend_from_slice(&d[..d.len().min(room)]);
            if out.len() >= MAX_RAW {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn send(addr: SocketAddr, req: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    fn config(wildcard: bool) -> ListenerConfig {
        ListenerConfig {
            public_url: crate::validate_public_url("http://oast.example.com:8081").unwrap(),
            listen: "127.0.0.1:0".parse().unwrap(),
            wildcard,
            dns: None,
        }
    }

    #[tokio::test]
    async fn path_mode_records_known_ids_over_loopback() {
        let l = SelfHostedListener::bind(config(false)).await.unwrap();
        let addr = l.local_addr();
        let p = l.register().await.unwrap();
        assert_eq!(p.url, format!("http://oast.example.com:8081/{}", p.id));
        assert_eq!(p.host, "oast.example.com:8081");
        assert!(!p.host_carries_id());
        assert!(l.poll(&p).await.unwrap().is_empty());

        let reply = send(
            addr,
            &format!(
                "POST /{}/x?y=1 HTTP/1.1\r\nHost: oast.example.com\r\nContent-Length: 5\r\n\r\nhello",
                p.id.to_uppercase()
            ),
        )
        .await;
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        // Unknown id: the same reply, nothing recorded.
        let reply = send(addr, "GET /nope HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");

        let got = l.poll(&p).await.unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].kind, InteractionKind::Http);
        assert!(got[0].remote_addr.starts_with("127.0.0.1:"));
        assert!(got[0].raw.starts_with("POST /"), "{}", got[0].raw);
        assert!(got[0].raw.ends_with("\r\n\r\nhello"), "{}", got[0].raw);
        // Drained.
        assert!(l.poll(&p).await.unwrap().is_empty());

        l.close().await;
        assert!(l.register().await.is_err());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());
    }

    #[tokio::test]
    async fn a_client_that_closes_without_reading_is_recorded() {
        // A blind callback often sends its request and closes the socket at
        // once, never reading the reply (`s.send(); s.close()`). With unread
        // response bytes pending, that close is an abortive RST, not a clean
        // FIN. The interaction must still be recorded.
        let l = SelfHostedListener::bind(config(false)).await.unwrap();
        let addr = l.local_addr();
        let p = l.register().await.unwrap();

        for _ in 0..5 {
            let s = tokio::net::TcpStream::connect(addr).await.unwrap();
            // Reset, not a graceful close, on drop (set_linger(0) sends an RST,
            // which is what loses the interaction with a hyper-only reader).
            #[allow(deprecated)]
            s.set_linger(Some(Duration::ZERO)).unwrap();
            let req = format!("GET /{} HTTP/1.1\r\nHost: oast.example.com\r\n\r\n", p.id);
            s.try_write(req.as_bytes()).unwrap();
            // Let the listener accept and peek the request off the socket before
            // the RST. Without this pause Windows discards the unread receive
            // buffer the instant the RST arrives (a kernel behaviour, not a
            // reader bug), so no reader could see the bytes; the peek just has to
            // win the race, which a real callback's close always loses.
            tokio::time::sleep(Duration::from_millis(30)).await;
            // Drop without reading the response.
            drop(s);
        }

        // The listener needs a moment to accept and parse each connection.
        let mut got = Vec::new();
        for _ in 0..50 {
            got.extend(l.poll(&p).await.unwrap());
            if got.len() >= 5 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            got.len(),
            5,
            "every send-and-close callback must be recorded, got {}",
            got.len()
        );
    }

    #[tokio::test]
    async fn wildcard_mode_takes_the_id_from_the_host() {
        let l = SelfHostedListener::bind(config(true)).await.unwrap();
        let p = l.register().await.unwrap();
        let other = l.register().await.unwrap();
        assert_eq!(p.host, format!("{}.oast.example.com:8081", p.id));
        assert_eq!(p.url, format!("http://{}", p.host));
        assert!(p.host_carries_id());
        let req = format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", p.host);
        send(l.local_addr(), &req).await;
        send(l.local_addr(), &req).await;
        assert_eq!(l.poll(&p).await.unwrap().len(), 2);
        assert!(l.poll(&other).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_restarted_listener_adopts_its_old_probes() {
        let first = SelfHostedListener::bind(config(true)).await.unwrap();
        let p = first.register().await.unwrap();
        let q = first.register().await.unwrap();
        first.close().await;

        let l = SelfHostedListener::bind(config(true)).await.unwrap();
        assert_eq!(l.protocols(), ["http"]);
        assert!(l.adopt(&p) && l.adopt(&q));
        assert!(l.adopt(&p), "adopting twice is harmless");
        // Another public URL, mode or a forged id: refused.
        let path = SelfHostedListener::bind(config(false)).await.unwrap();
        assert!(!path.adopt(&p));
        let mut forged = p.clone();
        forged.id = "../etc".into();
        assert!(!l.adopt(&forged));

        let req = |h: &str| format!("GET /x HTTP/1.1\r\nHost: {h}\r\n\r\n");
        send(l.local_addr(), &req(&p.host)).await;
        send(l.local_addr(), &req(&q.host)).await;
        send(l.local_addr(), &req(&q.host)).await;
        let got = l.poll_many(&[p.clone(), q.clone()]).await.unwrap();
        let ids: Vec<&str> = got.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, [&p.id, &q.id, &q.id]);
        assert!(l.poll_many(&[p, q]).await.unwrap().is_empty());
    }

    fn dns_config() -> ListenerConfig {
        ListenerConfig {
            dns: Some(DnsSettings {
                zone: "oast.example.com".into(),
                listen: "127.0.0.1:0".parse().unwrap(),
                v4: Some(std::net::Ipv4Addr::LOCALHOST),
                v6: None,
            }),
            ..config(false)
        }
    }

    /// A DNS query packet (id 0x4242, RD set).
    fn dns_query(name: &str, qtype: u16) -> Vec<u8> {
        let mut p = vec![0x42, 0x42, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            p.push(l.len() as u8);
            p.extend_from_slice(l.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&[0, 1]);
        p
    }

    async fn udp(addr: SocketAddr, packet: &[u8]) -> Vec<u8> {
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.send_to(packet, addr).await.unwrap();
        let mut buf = vec![0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(5), s.recv(&mut buf))
            .await
            .expect("an answer")
            .unwrap();
        buf.truncate(n);
        buf
    }

    async fn tcp(addr: SocketAddr, packet: &[u8]) -> Vec<u8> {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(&crate::dns::tcp_frame(packet)).await.unwrap();
        let mut len = [0u8; 2];
        s.read_exact(&mut len).await.unwrap();
        let mut out = vec![0u8; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut out).await.unwrap();
        out
    }

    fn rcode(reply: &[u8]) -> u8 {
        reply[3] & 0x0F
    }

    #[tokio::test]
    async fn one_id_is_caught_over_dns_and_http() {
        let l = SelfHostedListener::bind(dns_config()).await.unwrap();
        assert_eq!(l.protocols(), ["dns", "http"]);
        let (udp_addr, tcp_addr) = l.dns_addrs().unwrap();
        assert_eq!(udp_addr.port(), tcp_addr.port(), "one port for both");
        let p = l.register().await.unwrap();
        let other = l.register().await.unwrap();
        // DNS implies the wildcard form.
        assert_eq!(p.host, format!("{}.oast.example.com:8081", p.id));
        assert!(p.host_carries_id());

        // Data before the id (exfiltration), letter case randomised.
        let name = format!("root-box.{}.OAST.example.com", p.id.to_uppercase());
        let reply = udp(udp_addr, &dns_query(&name, 1)).await;
        assert_eq!(rcode(&reply), 0);
        assert!(reply.ends_with(&[127, 0, 0, 1]), "{reply:?}");
        // The answer leads the HTTP request to the same probe.
        let req = format!("GET /x HTTP/1.1\r\nHost: {}\r\n\r\n", p.host);
        send(l.local_addr(), &req).await;
        let reply = tcp(
            tcp_addr,
            &dns_query(&format!("{}.oast.example.com", p.id), 28),
        )
        .await;
        assert_eq!(rcode(&reply), 0, "AAAA without an IPv6 address: NODATA");

        let got = l.poll(&p).await.unwrap();
        let kinds: Vec<&str> = got.iter().map(|i| i.kind.as_str()).collect();
        assert_eq!(kinds, ["dns", "http", "dns"]);
        assert!(
            got[0]
                .raw
                .starts_with(&format!("A? {name}  udp  id=0x4242")),
            "{}",
            got[0].raw
        );
        assert!(got[0].remote_addr.starts_with("127.0.0.1:"));
        assert!(got[2].raw.starts_with("AAAA? ") && got[2].raw.contains("  tcp  "));
        assert!(l.poll(&other).await.unwrap().is_empty());

        let st = l.dns_status().unwrap();
        assert_eq!(st.zone, "oast.example.com");
        assert_eq!(st.answers, vec![IpAddr::from([127, 0, 0, 1])]);
        assert_eq!((st.counters.queries, st.counters.matched), (2, 2));
        assert!(st.counters.last_query.is_some());
        l.close().await;
    }

    #[tokio::test]
    async fn other_names_are_answered_counted_and_not_recorded() {
        let l = SelfHostedListener::bind(dns_config()).await.unwrap();
        let (addr, _) = l.dns_addrs().unwrap();
        let p = l.register().await.unwrap();
        // Unknown id, the apex, ns1: answered, not recorded.
        for n in [
            "zzzz.oast.example.com",
            "oast.example.com",
            "ns1.oast.example.com",
        ] {
            assert_eq!(rcode(&udp(addr, &dns_query(n, 1)).await), 0, "{n}");
        }
        // Outside the zone: refused, never resolved.
        assert_eq!(rcode(&udp(addr, &dns_query("example.org", 1)).await), 5);
        // Malformed: two questions.
        let mut bad = dns_query("x.oast.example.com", 1);
        bad[5] = 2;
        assert_eq!(rcode(&udp(addr, &bad).await), 1);
        assert!(l.poll(&p).await.unwrap().is_empty());
        let c = l.dns_status().unwrap().counters;
        assert_eq!(
            (c.queries, c.matched, c.unmatched, c.refused, c.malformed),
            (4, 0, 3, 1, 1)
        );
        l.close().await;
    }

    #[tokio::test]
    async fn the_rate_limit_drops_floods_from_one_source() {
        let l = SelfHostedListener::bind(dns_config()).await.unwrap();
        let (addr, _) = l.dns_addrs().unwrap();
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let q = dns_query("x.oast.example.com", 1);
        for _ in 0..300 {
            s.send_to(&q, addr).await.unwrap();
        }
        // Wait until the listener has read them all.
        for _ in 0..100 {
            let c = l.dns_status().unwrap().counters;
            if c.queries + c.rate_limited >= 300 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let c = l.dns_status().unwrap().counters;
        assert!(c.rate_limited > 0, "{c:?}");
        assert!(c.queries <= 150, "burst plus a little refill: {c:?}");
        l.close().await;
    }

    #[tokio::test]
    async fn a_restarted_dns_listener_adopts_and_frees_its_port() {
        let first = SelfHostedListener::bind(dns_config()).await.unwrap();
        let p = first.register().await.unwrap();
        let (addr, _) = first.dns_addrs().unwrap();
        first.close().await;
        // The port is free again once closed.
        drop(
            tokio::net::UdpSocket::bind(addr)
                .await
                .expect("UDP port freed"),
        );

        let l = SelfHostedListener::bind(dns_config()).await.unwrap();
        assert!(l.adopt(&p));
        let (addr, _) = l.dns_addrs().unwrap();
        udp(addr, &dns_query(&p.host.replace(":8081", ""), 1)).await;
        assert_eq!(l.poll(&p).await.unwrap().len(), 1);
        l.close().await;
    }

    #[tokio::test]
    async fn a_dns_port_in_use_is_a_conflict_and_nothing_starts() {
        let taken = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut c = dns_config();
        c.dns.as_mut().unwrap().listen = taken.local_addr().unwrap();
        let err = SelfHostedListener::bind(c).await.err().expect("refused");
        assert_eq!(err.code, ErrorCode::Conflict);
        assert!(err.message.contains("already listens"), "{}", err.message);
    }

    #[test]
    fn raw_is_capped() {
        let s = cap_raw("é".repeat(MAX_RAW));
        assert!(s.len() <= MAX_RAW + 20 && s.ends_with("[... truncated]"));
        assert_eq!(cap_raw("x".into()), "x");
        assert_eq!(find_id("A.b.c:80", "/", true), ["a", "b", "c"]);
        assert_eq!(find_id("h", "/ID/z", false), ["id"]);
    }
}
