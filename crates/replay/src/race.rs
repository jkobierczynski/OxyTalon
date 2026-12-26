//! Race mode: send N requests so they arrive at the target together.
//!
//! - **HTTP/1.x, last-byte sync.** One connection per request. Each request
//!   is written except its last byte; then the last bytes are written back
//!   to back on every connection. The server cannot act on a request before
//!   its last byte arrives, so all N complete within the time it takes to
//!   write N single bytes.
//! - **HTTP/2, single packet.** One connection, one stream per request. The
//!   header blocks (and all but the last body byte) go first; then every
//!   stream's final DATA frame (END_STREAM set) is released in one write.
//!   `h2` decides when to write frames, so the connection runs over a
//!   [`Gate`]: while it is closed, writes are buffered instead of sent; once
//!   the buffer holds every stream's final frame, it is written to the socket
//!   in a single call (one TLS record, one TCP segment for small requests).
//!
//! Every connection goes through the [`Connector`] and the same request
//! checks as [`crate::send`]; a refused request is not sent and its flow
//! carries the refusal.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use oxytalon_model::{Error, HttpVersion, NewFlow};
use oxytalon_net::Connector;
use oxytalon_proxy::tls;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::JoinSet;

use crate::http2::{self, AbortOnDrop, H2Request, h2_err};
use crate::{
    H1Request, Io, Prepared, Progress, SendOptions, Target, base_flow, check_request, connect,
    finish_flow, now_ms, receive_h1, scope_path,
};
use oxytalon_http::failure;

/// Most requests in one race.
pub const MAX_RACE: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RaceMode {
    /// HTTP/1.x: N connections, last byte held back.
    LastByte,
    /// HTTP/2: N streams, final frames in one write.
    SinglePacket,
}

impl RaceMode {
    pub fn as_str(self) -> &'static str {
        match self {
            RaceMode::LastByte => "last_byte",
            RaceMode::SinglePacket => "single_packet",
        }
    }
}

/// When each request went out and came back, relative to the release (the
/// moment the first held-back bytes were written).
#[derive(Debug, Clone, Default, Serialize)]
pub struct RaceTiming {
    /// When the request's final bytes were handed to the socket. All the
    /// same for a single-packet race.
    pub release_offset_us: Option<u64>,
    /// First response byte, after the release.
    pub ttfb_us: Option<u64>,
    /// Last response byte, after the release.
    pub done_us: Option<u64>,
}

#[derive(Debug)]
pub struct RaceItem {
    pub flow: NewFlow,
    pub refusal: Option<Error>,
    pub timing: RaceTiming,
}

/// What a race did.
#[derive(Debug)]
pub struct RaceReport {
    pub mode: RaceMode,
    pub items: Vec<RaceItem>,
    /// Between the first and the last request's release, in microseconds.
    pub release_spread_us: u64,
    /// Single packet: write calls the final frames took (1 when it worked).
    pub final_writes: Option<u32>,
    /// Single packet: bytes in the final write.
    pub final_bytes: Option<usize>,
    /// Single packet: header blocks were sent before the release (`false`
    /// means some went out with the final frames, still in one write).
    pub presend_complete: Option<bool>,
}

/// Race `requests` (raw, as for [`crate::send`]) against `target`.
/// `Err` only when a request cannot be prepared; nothing was sent then.
pub async fn race(
    connector: &Connector,
    target: &Target,
    requests: &[Vec<u8>],
    opts: &SendOptions,
) -> Result<RaceReport, Error> {
    if requests.len() < 2 || requests.len() > MAX_RACE {
        return Err(Error::invalid(format!(
            "a race sends 2 to {MAX_RACE} requests; {} given",
            requests.len()
        )));
    }
    match target.http_version {
        HttpVersion::Http2 => race_h2(connector, target, requests, opts).await,
        _ => race_h1(connector, target, requests, opts).await,
    }
}

fn micros(d: Duration) -> u64 {
    d.as_micros().min(u128::from(u64::MAX)) as u64
}

async fn race_h1(
    connector: &Connector,
    target: &Target,
    requests: &[Vec<u8>],
    opts: &SendOptions,
) -> Result<RaceReport, Error> {
    let prepared = requests
        .iter()
        .map(|r| H1Request::prepare(r, opts))
        .collect::<Result<Vec<_>, _>>()?;
    if prepared.iter().any(|r| r.bytes.is_empty()) {
        return Err(Error::invalid("a race request is empty"));
    }
    let started_ms = now_ms();
    let t0 = Instant::now();
    let mut flows: Vec<NewFlow> = Vec::new();
    let mut prepared: Vec<Option<H1Request>> = prepared
        .into_iter()
        .map(|r| {
            let p = Prepared::H1(r);
            flows.push(base_flow(target, &p, opts, started_ms));
            match p {
                Prepared::H1(r) => Some(r),
                Prepared::H2(_) => None,
            }
        })
        .collect();

    // Connect and write everything but the last byte, all connections at once.
    let mut set = JoinSet::new();
    for (i, r) in prepared.iter().enumerate() {
        let r = r.as_ref().expect("prepared");
        let (connector, target, opts) = (connector.clone(), target.clone(), opts.clone());
        let host: Vec<String> = r.host_header.iter().cloned().collect();
        let path = scope_path(&r.target);
        let head = r.bytes[..r.bytes.len() - 1].to_vec();
        set.spawn(async move {
            let mut p = Progress::default();
            let r = tokio::time::timeout(opts.timeout, async {
                let names: Vec<&str> = host.iter().map(String::as_str).collect();
                let mut io = connect(
                    &connector,
                    &opts.origin,
                    &target,
                    &path,
                    &names,
                    &[tls::ALPN_HTTP11],
                    &mut p,
                )
                .await?;
                let io_err = |e: std::io::Error| {
                    Error::internal(failure::io_failure(
                        "sending the request",
                        &e,
                        failure::When::default(),
                    ))
                };
                io.write_all(&head).await.map_err(io_err)?;
                io.flush().await.map_err(io_err)?;
                Ok::<_, Error>(io)
            })
            .await;
            (i, p, r)
        });
    }
    let n = requests.len();
    let mut conns: Vec<Option<Box<dyn Io>>> = (0..n).map(|_| None).collect();
    let mut progress: Vec<Progress> = (0..n).map(|_| Progress::default()).collect();
    let mut timings = vec![RaceTiming::default(); n];
    let mut done: Vec<Option<Option<Error>>> = (0..n).map(|_| None).collect();
    while let Some(j) = set.join_next().await {
        let (i, p, r) = j.map_err(|e| Error::internal(e.to_string()))?;
        match r {
            Ok(Ok(io)) => {
                conns[i] = Some(io);
                progress[i] = p;
            }
            Ok(Err(e)) => done[i] = Some(finish_flow(&mut flows[i], Ok(Err(e)), p, opts, t0)),
            Err(elapsed) => done[i] = Some(finish_flow(&mut flows[i], Err(elapsed), p, opts, t0)),
        }
    }

    // The release: last bytes back to back.
    let release = Instant::now();
    let mut released = Vec::new();
    for i in 0..n {
        let Some(io) = conns[i].as_mut() else {
            continue;
        };
        let r = prepared[i].as_ref().expect("prepared");
        let last = &r.bytes[r.bytes.len() - 1..];
        let wrote = async {
            io.write_all(last).await?;
            io.flush().await
        }
        .await;
        let at = release.elapsed();
        match wrote {
            Ok(()) => {
                timings[i].release_offset_us = Some(micros(at));
                released.push(at);
            }
            Err(e) => {
                let p = std::mem::take(&mut progress[i]);
                let e = Error::internal(failure::io_failure(
                    "sending the request",
                    &e,
                    failure::When::default(),
                ));
                done[i] = Some(finish_flow(&mut flows[i], Ok(Err(e)), p, opts, t0));
                conns[i] = None;
            }
        }
    }
    let spread = match (released.iter().min(), released.iter().max()) {
        (Some(a), Some(b)) => micros(*b - *a),
        _ => 0,
    };

    // Read every response concurrently.
    let mut set = JoinSet::new();
    for (i, io) in conns.iter_mut().enumerate() {
        let Some(mut io) = io.take() else { continue };
        let r = prepared[i].take().expect("prepared");
        let mut p = std::mem::take(&mut progress[i]);
        let opts = opts.clone();
        set.spawn(async move {
            let res = tokio::time::timeout(
                opts.timeout,
                receive_h1(&mut io, &r, &opts, &mut p, release),
            )
            .await
            .map(|r| r.map(|_reusable| ()));
            (i, p, res, release.elapsed())
        });
    }
    while let Some(j) = set.join_next().await {
        let (i, p, res, took) = j.map_err(|e| Error::internal(e.to_string()))?;
        timings[i].done_us = Some(micros(took));
        timings[i].ttfb_us = p
            .ttfb_at
            .map(|t| micros(t.saturating_duration_since(release)));
        done[i] = Some(finish_flow(&mut flows[i], res, p, opts, t0));
    }
    let items = flows
        .into_iter()
        .zip(done)
        .zip(timings)
        .map(|((flow, refusal), timing)| RaceItem {
            flow,
            refusal: refusal.flatten(),
            timing,
        })
        .collect();
    Ok(RaceReport {
        mode: RaceMode::LastByte,
        items,
        release_spread_us: spread,
        final_writes: None,
        final_bytes: None,
        presend_complete: None,
    })
}

// ---------------------------------------------------------------------------
// HTTP/2 single packet

struct GateInner {
    io: Box<dyn Io>,
    /// Writes are buffered while closed.
    closed: bool,
    buf: Vec<u8>,
    /// Bytes passed to the socket.
    written: u64,
    /// Write calls the release took.
    release_writes: u32,
}

/// An I/O wrapper whose writes can be held back and released at once.
#[derive(Clone)]
struct Gate(Arc<Mutex<GateInner>>);

impl Gate {
    fn new(io: Box<dyn Io>) -> Self {
        Self(Arc::new(Mutex::new(GateInner {
            io,
            closed: false,
            buf: Vec::new(),
            written: 0,
            release_writes: 0,
        })))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, GateInner> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Write everything held in as few calls as the socket allows (one for
    /// small races), flush, and open the gate.
    async fn release(&self) -> std::io::Result<()> {
        std::future::poll_fn(|cx| {
            let mut g = self.lock();
            let g = &mut *g;
            while !g.buf.is_empty() {
                match Pin::new(&mut g.io).poll_write(cx, &g.buf) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
                    }
                    Poll::Ready(Ok(n)) => {
                        g.buf.drain(..n);
                        g.written += n as u64;
                        g.release_writes += 1;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            match Pin::new(&mut g.io).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    g.closed = false;
                    Poll::Ready(Ok(()))
                }
                other => other,
            }
        })
        .await
    }
}

impl AsyncRead for Gate {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.lock().io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Gate {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut g = self.lock();
        if g.closed {
            g.buf.extend_from_slice(data);
            return Poll::Ready(Ok(data.len()));
        }
        let r = Pin::new(&mut g.io).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = r {
            g.written += n as u64;
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut g = self.lock();
        if g.closed {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut g.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.lock().io).poll_shutdown(cx)
    }
}

/// HTTP/2 frames in `buf`: (DATA frames with END_STREAM, HEADERS frames).
fn frames(buf: &[u8]) -> (usize, usize) {
    let (mut ends, mut headers, mut at) = (0, 0, 0);
    while at + 9 <= buf.len() {
        let len = (usize::from(buf[at]) << 16)
            | (usize::from(buf[at + 1]) << 8)
            | usize::from(buf[at + 2]);
        match (buf[at + 3], buf[at + 4] & 1) {
            (0, 1) => ends += 1,
            (1, _) => headers += 1,
            _ => {}
        }
        at += 9 + len;
    }
    (ends, headers)
}

/// Wait until nothing has been written for `quiet`, at most `max`.
async fn settle(gate: &Gate, quiet: Duration, max: Duration) {
    let start = Instant::now();
    let mut last = gate.lock().written;
    let mut since = Instant::now();
    while start.elapsed() < max {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let now = gate.lock().written;
        if now != last {
            last = now;
            since = Instant::now();
        } else if since.elapsed() >= quiet {
            return;
        }
    }
}

async fn race_h2(
    connector: &Connector,
    target: &Target,
    requests: &[Vec<u8>],
    opts: &SendOptions,
) -> Result<RaceReport, Error> {
    let prepared = requests
        .iter()
        .map(|r| http2::prepare(target, r, opts))
        .collect::<Result<Vec<_>, _>>()?;
    let n = prepared.len();
    let started_ms = now_ms();
    let t0 = Instant::now();
    let mut prepared: Vec<Option<H2Request>> = prepared.into_iter().map(Some).collect();
    let mut flows: Vec<NewFlow> = Vec::with_capacity(n);
    for r in &mut prepared {
        let p = Prepared::H2(r.take().expect("prepared"));
        flows.push(base_flow(target, &p, opts, started_ms));
        if let Prepared::H2(h) = p {
            *r = Some(h);
        }
    }
    let mut done: Vec<Option<Option<Error>>> = (0..n).map(|_| None).collect();
    let mut timings = vec![RaceTiming::default(); n];
    let finish_all = |flows: &mut Vec<NewFlow>,
                      done: &mut Vec<Option<Option<Error>>>,
                      p: &Progress,
                      e: &Error| {
        for (i, f) in flows.iter_mut().enumerate() {
            if done[i].is_none() {
                let p = Progress {
                    ip: p.ip,
                    tls: p.tls.clone(),
                    ..Progress::default()
                };
                let e = Error::new(e.code, e.message.clone());
                done[i] = Some(finish_flow(f, Ok(Err(e)), p, opts, t0));
            }
        }
    };

    // One connection, checked for the first request; every other request's
    // path and authority are checked against the same address.
    let mut p0 = Progress::default();
    let first = prepared[0].as_ref().expect("prepared");
    let authority = first
        .uri
        .host()
        .map(|h| h.trim_matches(['[', ']']).to_string());
    let names: Vec<&str> = authority.iter().map(String::as_str).collect();
    let io = tokio::time::timeout(
        opts.timeout,
        connect(
            connector,
            &opts.origin,
            target,
            &first.path(),
            &names,
            &[tls::ALPN_H2],
            &mut p0,
        ),
    )
    .await
    .unwrap_or_else(|_| Err(Error::internal("timed out connecting")));
    let io = match io {
        Ok(io) => io,
        Err(e) => {
            finish_all(&mut flows, &mut done, &p0, &e);
            return Ok(report_h2(flows, done, timings, None, None, None));
        }
    };
    if target.scheme == oxytalon_model::Scheme::Https {
        let alpn = p0.tls.as_ref().and_then(|t| t.alpn.as_deref());
        if alpn != Some("h2") {
            let e = Error::internal(format!(
                "the target did not negotiate HTTP/2 (ALPN: {})",
                alpn.unwrap_or("none")
            ));
            finish_all(&mut flows, &mut done, &p0, &e);
            return Ok(report_h2(flows, done, timings, None, None, None));
        }
    }
    let ip = p0.ip.expect("connected");
    for (i, r) in prepared.iter().enumerate().skip(1) {
        let r = r.as_ref().expect("prepared");
        let host = r.uri.host().map(|h| h.trim_matches(['[', ']']).to_string());
        let names: Vec<&str> = host.iter().map(String::as_str).collect();
        if let Err(e) = check_request(connector, target, ip, &r.path(), &names) {
            let p = Progress {
                ip: p0.ip,
                tls: p0.tls.clone(),
                ..Progress::default()
            };
            done[i] = Some(finish_flow(&mut flows[i], Ok(Err(e)), p, opts, t0));
        }
    }

    let gate = Gate::new(io);
    let result = tokio::time::timeout(opts.timeout, async {
        let (send, connection) = h2::client::Builder::new()
            .enable_push(false)
            .max_header_list_size(u32::try_from(opts.limits.max_head).unwrap_or(u32::MAX))
            .handshake::<_, Bytes>(gate.clone())
            .await
            .map_err(|e| h2_err("http/2 handshake", e))?;
        let driver = AbortOnDrop(tokio::spawn(async move {
            if let Err(e) = connection.await {
                tracing::debug!(error = %e, "race http/2 connection ended");
            }
        }));
        // Header blocks and all but the last body byte.
        let mut streams = Vec::new();
        let mut send = send;
        for (i, r) in prepared.iter().enumerate() {
            if done[i].is_some() {
                continue;
            }
            let r = r.as_ref().expect("prepared");
            send = tokio::time::timeout(Duration::from_secs(5), send.ready())
                .await
                .map_err(|_| {
                    Error::internal(format!(
                        "the target allows fewer than {n} concurrent HTTP/2 streams"
                    ))
                })?
                .map_err(|e| h2_err("http/2 connection", e))?;
            let (response, mut stream) = send
                .send_request(http2::request_of(r), false)
                .map_err(|e| h2_err("sending request", e))?;
            let last = if r.body.is_empty() {
                Bytes::new()
            } else {
                let cut = r.body.len() - 1;
                stream
                    .send_data(r.body.slice(..cut), false)
                    .map_err(|e| h2_err("sending request body", e))?;
                r.body.slice(cut..)
            };
            streams.push((i, response, stream, last));
        }
        settle(&gate, Duration::from_millis(50), Duration::from_secs(2)).await;
        gate.lock().closed = true;
        for (_, _, stream, last) in &mut streams {
            stream
                .send_data(std::mem::take(last), true)
                .map_err(|e| h2_err("sending request", e))?;
        }
        // Wait until every final frame is held, then release them together.
        let want = streams.len();
        let deadline = Instant::now() + Duration::from_secs(2);
        let (ends, headers, bytes) = loop {
            let (ends, headers, bytes) = {
                let g = gate.lock();
                let (e, h) = frames(&g.buf);
                (e, h, g.buf.len())
            };
            if ends >= want || Instant::now() >= deadline {
                break (ends, headers, bytes);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        };
        let release = Instant::now();
        gate.release().await.map_err(|e| {
            Error::internal(failure::io_failure(
                "sending the request",
                &e,
                failure::When::default(),
            ))
        })?;
        let writes = gate.lock().release_writes;
        if ends < want {
            tracing::warn!(
                ends,
                want,
                "not every final frame was held before the release"
            );
        }
        Ok::<_, Error>((driver, streams, release, writes, bytes, headers == 0))
    })
    .await
    .unwrap_or_else(|_| Err(Error::internal("timed out sending the race")));
    let (driver, streams, release, writes, bytes, presend) = match result {
        Ok(r) => r,
        Err(e) => {
            finish_all(&mut flows, &mut done, &p0, &e);
            return Ok(report_h2(flows, done, timings, None, None, None));
        }
    };

    let mut set = JoinSet::new();
    for (i, response, _stream, _) in streams {
        timings[i].release_offset_us = Some(0);
        let opts = opts.clone();
        let mut p = Progress {
            ip: p0.ip,
            tls: p0.tls.clone(),
            ..Progress::default()
        };
        set.spawn(async move {
            let res = tokio::time::timeout(
                opts.timeout,
                http2::receive(response, &opts, &mut p, release),
            )
            .await;
            (i, p, res, release.elapsed())
        });
    }
    while let Some(j) = set.join_next().await {
        let (i, p, res, took) = j.map_err(|e| Error::internal(e.to_string()))?;
        timings[i].done_us = Some(micros(took));
        timings[i].ttfb_us = p
            .ttfb_at
            .map(|t| micros(t.saturating_duration_since(release)));
        done[i] = Some(finish_flow(&mut flows[i], res, p, opts, t0));
    }
    drop(driver);
    Ok(report_h2(
        flows,
        done,
        timings,
        Some(writes),
        Some(bytes),
        Some(presend),
    ))
}

fn report_h2(
    flows: Vec<NewFlow>,
    done: Vec<Option<Option<Error>>>,
    timings: Vec<RaceTiming>,
    final_writes: Option<u32>,
    final_bytes: Option<usize>,
    presend_complete: Option<bool>,
) -> RaceReport {
    RaceReport {
        mode: RaceMode::SinglePacket,
        items: flows
            .into_iter()
            .zip(done)
            .zip(timings)
            .map(|((flow, refusal), timing)| RaceItem {
                flow,
                refusal: refusal.flatten(),
                timing,
            })
            .collect(),
        release_spread_us: 0,
        final_writes,
        final_bytes,
        presend_complete,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_final_frames() {
        // DATA len 1 END_STREAM, HEADERS len 0, DATA len 0 no flags, DATA len 0 END_STREAM.
        let mut b = vec![0, 0, 1, 0, 1, 0, 0, 0, 1, b'x'];
        b.extend([0, 0, 0, 1, 4, 0, 0, 0, 3]);
        b.extend([0, 0, 0, 0, 0, 0, 0, 0, 5]);
        b.extend([0, 0, 0, 0, 1, 0, 0, 0, 7]);
        assert_eq!(frames(&b), (2, 1));
        // A cut frame header is ignored.
        assert_eq!(frames(&b[..5]), (0, 0));
    }
}
