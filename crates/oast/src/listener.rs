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
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, oneshot};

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
}

impl SelfHostedListener {
    /// Bind and start serving. Must be called inside a Tokio runtime. The
    /// caller decides whether a non-loopback address is allowed.
    pub async fn bind(config: ListenerConfig) -> Result<Self> {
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
        let serving = serve(listener, state.clone(), config.wildcard, stopped);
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
        })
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
    }
}

impl SelfHostedListener {
    /// The probe for `id` under this listener's public URL.
    fn probe(&self, id: String) -> Probe {
        let public = &self.config.public_url;
        if self.config.wildcard {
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
        &["http"]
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
            let service = hyper::service::service_fn(move |req| {
                let state = state.clone();
                async move { Ok::<_, Infallible>(handle(req, peer, &state, wildcard).await) }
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

async fn handle(
    req: hyper::Request<Incoming>,
    peer: SocketAddr,
    state: &Shared,
    wildcard: bool,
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
    if let Some(id) = known {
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

    #[test]
    fn raw_is_capped() {
        let s = cap_raw("é".repeat(MAX_RAW));
        assert!(s.len() <= MAX_RAW + 20 && s.ends_with("[... truncated]"));
        assert_eq!(cap_raw("x".into()), "x");
        assert_eq!(find_id("A.b.c:80", "/", true), ["a", "b", "c"]);
        assert_eq!(find_id("h", "/ID/z", false), ["id"]);
    }
}
