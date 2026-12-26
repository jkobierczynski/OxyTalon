//! WebSocket replay: open a new connection with a handshake, send messages
//! on it, and capture everything that comes back.
//!
//! The handshake is an HTTP/1.1 request sent like any replayed request:
//! as written, through the scope-checked [`Connector`], with the same path,
//! `Host` and SNI checks. When the target answers `101 Switching
//! Protocols`, each message is sent as one masked, uncompressed frame (a
//! client may always send uncompressed frames, even with permessage-deflate
//! negotiated), then the server's messages are read until it has been quiet
//! for the settle time. Pings are answered with pongs. At the end the
//! connection is closed with code 1000.
//!
//! The result is the handshake as a flow plus every message both ways, in
//! order, for the caller to record under that flow.

use std::time::{Duration, Instant};

use bytes::BytesMut;
use oxytalon_http::ws::{Decoder, encode_frame, negotiated};
use oxytalon_model::{Error, HttpVersion, NewFlow, NewWsMessage, WsDirection, WsOpcode};
use oxytalon_net::Connector;
use oxytalon_proxy::{WS_CAPTURE_LIMIT, tls};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    H1Request, Io, Prepared, Progress, SendOptions, Target, base_flow, connect, finish_flow,
    now_ms, receive_body, receive_head, scope_path,
};

/// Quiet time after a message before the next is sent, by default.
pub const DEFAULT_SETTLE: Duration = Duration::from_millis(1000);
/// Longest settle time.
pub const MAX_SETTLE: Duration = Duration::from_secs(30);
/// A message's replies are read for at most this many settle times, even
/// when the server never goes quiet.
const SETTLE_ROUNDS: u32 = 10;
/// Most messages one replay sends.
pub const MAX_STEPS: usize = 100;

/// One message to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsStep {
    /// Text or binary.
    pub opcode: WsOpcode,
    pub payload: Vec<u8>,
}

/// The result of [`exchange`].
#[derive(Debug)]
pub struct WsSent {
    /// The handshake. Always present: a refused, failed or timed-out
    /// connection is recorded with its `error` set.
    pub flow: NewFlow,
    /// Set when scope refused the handshake. Nothing was sent.
    pub refusal: Option<Error>,
    /// Every message both ways, in order: those sent (including pongs and
    /// the close) and those received.
    pub messages: Vec<NewWsMessage>,
    /// Index in `messages` of the last step sent, when any was.
    pub last_sent: Option<usize>,
}

impl WsSent {
    /// The server's messages after the last step sent: its answer to it.
    pub fn replies(&self) -> impl Iterator<Item = &NewWsMessage> {
        let from = self.last_sent.map_or(self.messages.len(), |i| i + 1);
        self.messages[from..]
            .iter()
            .filter(|m| m.direction == WsDirection::ToClient)
    }
}

/// What has happened so far; survives a timeout.
#[derive(Default)]
struct WsProgress {
    p: Progress,
    messages: Vec<NewWsMessage>,
    last_sent: Option<usize>,
}

impl WsProgress {
    fn record(&mut self, direction: WsDirection, opcode: WsOpcode, payload: &[u8]) -> usize {
        let keep = payload.len().min(WS_CAPTURE_LIMIT);
        self.messages.push(NewWsMessage {
            direction,
            opcode,
            payload: payload[..keep].to_vec(),
            length: payload.len() as u64,
            truncated: keep < payload.len(),
            compressed: false,
            decode_error: None,
            at_ms: now_ms(),
            hook: None,
            original: None,
        });
        self.messages.len() - 1
    }
}

/// Check what [`exchange`] would send, without sending.
pub fn check(target: &Target, steps: &[WsStep], settle: Duration) -> Result<(), Error> {
    if target.http_version == HttpVersion::Http2 {
        return Err(Error::invalid(
            "a WebSocket handshake is replayed over HTTP/1.1; use an HTTP/1.1 target",
        ));
    }
    if steps.len() > MAX_STEPS {
        return Err(Error::invalid(format!(
            "at most {MAX_STEPS} messages per connection"
        )));
    }
    if let Some(s) = steps.iter().find(|s| !s.opcode.is_data()) {
        return Err(Error::invalid(format!(
            "messages are text or binary, not {}",
            s.opcode.as_str()
        )));
    }
    if settle.is_zero() || settle > MAX_SETTLE {
        return Err(Error::invalid(format!(
            "the settle time must be between 1 ms and {} s",
            MAX_SETTLE.as_secs()
        )));
    }
    Ok(())
}

/// Open a WebSocket with `handshake` and send `steps`, waiting `settle` of
/// quiet after each. `opts.timeout` bounds the whole connection.
///
/// Returns `Err` only when nothing can be sent (see [`check`]). Scope
/// refusals, connection errors, a handshake the target does not accept and
/// timeouts come back as a [`WsSent`] whose flow carries the error.
pub async fn exchange(
    connector: &Connector,
    target: &Target,
    handshake: &[u8],
    steps: &[WsStep],
    settle: Duration,
    opts: &SendOptions,
) -> Result<WsSent, Error> {
    check(target, steps, settle)?;
    let prepared = Prepared::H1(H1Request::prepare(handshake, opts)?);
    let Prepared::H1(r) = &prepared else {
        unreachable!("prepared as HTTP/1.1")
    };
    let started_ms = now_ms();
    let t0 = Instant::now();
    let mut flow = base_flow(target, &prepared, opts, started_ms);
    let mut w = WsProgress::default();
    let result = tokio::time::timeout(
        opts.timeout,
        run(connector, target, r, steps, settle, opts, &mut w, t0),
    )
    .await;
    let refusal = finish_flow(&mut flow, result, std::mem::take(&mut w.p), opts, t0);
    Ok(WsSent {
        flow,
        refusal,
        messages: w.messages,
        last_sent: w.last_sent,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run(
    connector: &Connector,
    target: &Target,
    r: &H1Request,
    steps: &[WsStep],
    settle: Duration,
    opts: &SendOptions,
    w: &mut WsProgress,
    t0: Instant,
) -> Result<(), Error> {
    let io_err = |what: &str, e: std::io::Error| Error::internal(format!("{what}: {e}"));
    let names: Vec<&str> = r.host_header.as_deref().into_iter().collect();
    let mut io = connect(
        connector,
        &opts.origin,
        target,
        &scope_path(&r.target),
        &names,
        &[tls::ALPN_HTTP11],
        &mut w.p,
    )
    .await?;
    io.write_all(&r.bytes)
        .await
        .map_err(|e| io_err("sending the handshake", e))?;
    io.flush()
        .await
        .map_err(|e| io_err("sending the handshake", e))?;
    let mut buf = BytesMut::new();
    let resp = receive_head(&mut io, &mut buf, opts, &mut w.p, t0).await?;
    if resp.status() != 101 {
        let framing = oxytalon_http::response_framing(&resp, r.method.as_bytes())
            .unwrap_or(oxytalon_http::Framing::CloseDelimited);
        receive_body(&mut io, &mut buf, framing, opts, &mut w.p).await?;
        return Err(Error::internal(format!(
            "the target answered {} instead of 101 Switching Protocols",
            resp.status()
        )));
    }
    let ext = resp.header_values("sec-websocket-extensions");
    let ext: Vec<&[u8]> = ext.iter().map(|v| v.as_ref()).collect();
    let (_, to_client) = negotiated(&ext);
    let mut conn = Conn {
        io,
        decoder: Decoder::new(WsDirection::ToClient, to_client, WS_CAPTURE_LIMIT),
        closed: false,
        close_sent: false,
    };
    let early = buf.split().to_vec();
    conn.take(&early, w).await?;
    for step in steps {
        if conn.closed {
            break;
        }
        conn.send(step.opcode, &step.payload).await?;
        w.last_sent = Some(w.record(WsDirection::ToServer, step.opcode, &step.payload));
        conn.collect(settle, w).await?;
    }
    if !conn.closed {
        conn.close(w).await?;
        conn.collect(settle, w).await?;
    }
    Ok(())
}

/// An open connection, from the client side.
struct Conn {
    io: Box<dyn Io>,
    decoder: Decoder,
    /// The server closed (or the connection ended).
    closed: bool,
    close_sent: bool,
}

impl Conn {
    async fn send(&mut self, opcode: WsOpcode, payload: &[u8]) -> Result<(), Error> {
        let frame = encode_frame(opcode, payload, false, Some(rand::random()));
        self.io
            .write_all(&frame)
            .await
            .map_err(|e| Error::internal(format!("sending a message: {e}")))
    }

    async fn close(&mut self, w: &mut WsProgress) -> Result<(), Error> {
        let payload = 1000u16.to_be_bytes();
        self.send(WsOpcode::Close, &payload).await?;
        self.close_sent = true;
        w.record(WsDirection::ToServer, WsOpcode::Close, &payload);
        Ok(())
    }

    /// Read until the server has been quiet for `settle` (at most
    /// [`SETTLE_ROUNDS`] settle times), or closes.
    async fn collect(&mut self, settle: Duration, w: &mut WsProgress) -> Result<(), Error> {
        let deadline = tokio::time::Instant::now() + settle * SETTLE_ROUNDS;
        let mut chunk = vec![0u8; 16 * 1024];
        while !self.closed {
            let quiet = (tokio::time::Instant::now() + settle).min(deadline);
            let n = match tokio::time::timeout_at(quiet, self.io.read(&mut chunk)).await {
                Err(_) => return Ok(()),
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(Error::internal(format!("receiving: {e}"))),
            };
            if n == 0 {
                self.closed = true;
                return Ok(());
            }
            let data = chunk[..n].to_vec();
            self.take(&data, w).await?;
        }
        Ok(())
    }

    /// Decode received bytes: record each message, answer pings and a close.
    async fn take(&mut self, bytes: &[u8], w: &mut WsProgress) -> Result<(), Error> {
        if bytes.is_empty() {
            return Ok(());
        }
        for m in self.decoder.feed(bytes, now_ms()) {
            let (opcode, payload) = (m.opcode, m.payload.clone());
            w.messages.push(m);
            match opcode {
                WsOpcode::Ping => {
                    self.send(WsOpcode::Pong, &payload).await?;
                    w.record(WsDirection::ToServer, WsOpcode::Pong, &payload);
                }
                WsOpcode::Close => {
                    if !self.close_sent {
                        let code = payload.get(..2).unwrap_or(&[0x03, 0xe8]).to_vec();
                        self.send(WsOpcode::Close, &code).await?;
                        self.close_sent = true;
                        w.record(WsDirection::ToServer, WsOpcode::Close, &code);
                    }
                    self.closed = true;
                }
                _ => {}
            }
        }
        if let Some(why) = self.decoder.failed() {
            self.closed = true;
            return Err(Error::internal(format!(
                "could not decode the server's frames: {why}"
            )));
        }
        Ok(())
    }
}
