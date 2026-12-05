//! Relay an upgraded WebSocket connection while capturing its messages, and
//! hold messages for intercept.
//!
//! Each direction runs on its own, both at once. A copy of the bytes goes
//! through one [`Decoder`] per direction and every whole message is handed
//! to a [`WsSink`]. A decoding problem only stops capture (and holding) for
//! that direction; the relay goes on copying bytes.
//!
//! While the sink [holds](WsSink::holds) a direction, its data messages are
//! buffered whole and the sink decides each one: forward it as sent, send a
//! replacement, or drop it. Control frames (ping, pong, close) are never
//! held, but a held message stalls everything behind it in that direction,
//! pings included. Otherwise bytes pass through exactly as they arrive.
//!
//! A replacement goes out as one uncompressed frame (permessage-deflate
//! allows that). When a direction keeps its compression context across
//! messages, replacing or dropping a compressed message would leave the
//! receiver's context out of step, so from then on that direction's
//! compressed messages are sent decompressed instead.

use bytes::BytesMut;
use oxytalon_http::ws::{Compression, Decoder, Event, encode_frame};
use oxytalon_model::{NewWsMessage, WsDirection};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::BoxFuture;
use crate::server::now_ms;

/// Most payload bytes kept per captured message; the full length is still
/// recorded.
pub const WS_CAPTURE_LIMIT: usize = 1024 * 1024;

/// Largest message held for intercept; a bigger one passes through as sent.
pub const WS_HOLD_LIMIT: usize = 16 * 1024 * 1024;

/// What to do with a held message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsAction {
    /// Send it as it came.
    Forward,
    /// Send this payload instead, with the same opcode.
    Replace(Vec<u8>),
    /// Send nothing.
    Drop,
}

/// A decision on a held message, with a note recorded on the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsVerdict {
    pub action: WsAction,
    pub note: Option<String>,
}

impl WsVerdict {
    pub fn forward() -> Self {
        Self {
            action: WsAction::Forward,
            note: None,
        }
    }
}

/// Where the messages of one WebSocket connection go. Dropped when the
/// connection ends.
pub trait WsSink: Send + Sync {
    /// A message as it was sent on (after any intercept decision).
    fn message(&self, message: NewWsMessage);

    /// Whether data messages in this direction are held now.
    fn holds(&self, _direction: WsDirection) -> bool {
        false
    }

    /// Decide a held message. Dropping the future (the connection ended)
    /// abandons it.
    fn hold(&self, _message: &NewWsMessage) -> BoxFuture<'static, WsVerdict> {
        Box::pin(std::future::ready(WsVerdict::forward()))
    }
}

/// Keep at most [`WS_CAPTURE_LIMIT`] payload bytes for the record.
fn clip(mut m: NewWsMessage) -> NewWsMessage {
    if m.payload.len() > WS_CAPTURE_LIMIT {
        m.payload.truncate(WS_CAPTURE_LIMIT);
        m.truncated = true;
    }
    if let Some(o) = m.original.as_mut() {
        o.truncate(WS_CAPTURE_LIMIT);
    }
    m
}

/// One direction's relay state.
struct Side {
    direction: WsDirection,
    compression: Compression,
    decoder: Decoder,
    /// Decided when the decoder is between messages: buffer data messages
    /// (to ask the sink, or because the direction is tainted).
    buffer: bool,
    /// Ask the sink about data messages.
    ask: bool,
    /// Replaced or dropped a compressed message with context takeover: the
    /// receiver's context no longer matches the sender's.
    tainted: bool,
    /// The current data message, as received.
    in_message: bool,
    holding: bool,
    asking: bool,
    overflow: bool,
    data: Vec<u8>,
    /// The current control frame, while a message is held.
    control: Vec<u8>,
}

impl Side {
    fn new(direction: WsDirection, compression: Compression) -> Self {
        Self {
            direction,
            compression,
            decoder: Decoder::new(direction, compression, WS_CAPTURE_LIMIT),
            buffer: false,
            ask: false,
            tainted: false,
            in_message: false,
            holding: false,
            asking: false,
            overflow: false,
            data: Vec::new(),
            control: Vec::new(),
        }
    }

    /// Relay one chunk read from the sender.
    async fn chunk<W>(&mut self, to: &mut W, bytes: &[u8], sink: &dyn WsSink) -> std::io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if self.decoder.failed().is_some() {
            return to.write_all(bytes).await;
        }
        if self.decoder.idle() {
            self.ask = self.compression != Compression::Opaque && sink.holds(self.direction);
            self.buffer = self.ask || self.tainted;
            self.decoder.set_cap(if self.buffer {
                WS_HOLD_LIMIT
            } else {
                WS_CAPTURE_LIMIT
            });
        }
        let mut out = Vec::with_capacity(bytes.len());
        let mut consumed = 0;
        for event in self.decoder.feed_events(bytes, now_ms()) {
            match event {
                Event::Bytes { range, control } => {
                    consumed = range.end;
                    let b = &bytes[range];
                    if control {
                        if self.holding {
                            self.control.extend_from_slice(b);
                        } else {
                            out.extend_from_slice(b);
                        }
                        continue;
                    }
                    if !self.in_message {
                        self.in_message = true;
                        self.holding = self.buffer;
                        self.asking = self.ask;
                    }
                    if self.holding && !self.overflow {
                        self.data.extend_from_slice(b);
                        if self.data.len() > WS_HOLD_LIMIT {
                            out.append(&mut self.data);
                            self.overflow = true;
                        }
                    } else {
                        out.extend_from_slice(b);
                    }
                }
                Event::Message(m) if !m.opcode.is_data() => {
                    out.append(&mut self.control);
                    sink.message(clip(m));
                }
                Event::Message(m) => {
                    let held = std::mem::take(&mut self.data);
                    let (holding, asking, overflow) = (self.holding, self.asking, self.overflow);
                    self.in_message = false;
                    self.holding = false;
                    self.asking = false;
                    self.overflow = false;
                    if !holding || overflow || m.truncated {
                        out.extend_from_slice(&held);
                        sink.message(clip(m));
                        continue;
                    }
                    let verdict = if asking {
                        // Everything before the held message goes first.
                        to.write_all(&out).await?;
                        out.clear();
                        sink.hold(&m).await
                    } else {
                        WsVerdict::forward()
                    };
                    let m = self.send(m, held, verdict, &mut out);
                    sink.message(clip(m));
                }
            }
        }
        if self.decoder.failed().is_some() {
            // Stop holding: whatever was buffered, then the rest, as it came.
            out.append(&mut self.data);
            out.append(&mut self.control);
            out.extend_from_slice(&bytes[consumed..]);
            self.in_message = false;
            self.holding = false;
        }
        to.write_all(&out).await
    }

    /// Put a held message's bytes for `verdict` into `out`; returns the
    /// message as recorded.
    fn send(
        &mut self,
        mut m: NewWsMessage,
        held: Vec<u8>,
        verdict: WsVerdict,
        out: &mut Vec<u8>,
    ) -> NewWsMessage {
        let mask = || (self.direction == WsDirection::ToServer).then(rand::random::<[u8; 4]>);
        let context = m.compressed && self.compression == Compression::Deflate { reset: false };
        match verdict.action {
            WsAction::Forward if self.tainted && m.compressed && m.decode_error.is_none() => {
                out.extend(encode_frame(m.opcode, &m.payload, false, mask()));
                m.compressed = false;
            }
            WsAction::Forward => out.extend(held),
            WsAction::Replace(payload) => {
                out.extend(encode_frame(m.opcode, &payload, false, mask()));
                m.length = payload.len() as u64;
                m.original = Some(std::mem::replace(&mut m.payload, payload));
                m.compressed = false;
                m.decode_error = None;
                self.tainted |= context;
            }
            WsAction::Drop => self.tainted |= context,
        }
        m.hook = verdict.note;
        m
    }

    /// The sender closed: pass on anything still buffered.
    fn rest(&mut self) -> Vec<u8> {
        let mut out = std::mem::take(&mut self.data);
        out.append(&mut self.control);
        out
    }
}

/// Copy one direction, decoding a copy of the bytes and holding messages
/// while the sink asks.
async fn pump<R, W>(
    mut from: R,
    mut to: W,
    leftover: Vec<u8>,
    mut side: Side,
    sink: &dyn WsSink,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if !leftover.is_empty() {
        side.chunk(&mut to, &leftover, sink).await?;
    }
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            to.write_all(&side.rest()).await?;
            // Half-close: pass the end on, as a plain tunnel does.
            let _ = to.shutdown().await;
            if let Some(why) = side.decoder.failed() {
                tracing::debug!(reason = why, "websocket capture stopped early");
            }
            return Ok(());
        }
        side.chunk(&mut to, &buf[..n], sink).await?;
    }
}

/// Relay `client` <-> `upstream` until both sides close (or either fails),
/// capturing messages. `*_buf` hold bytes already read from each side.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay<A, B>(
    client: &mut A,
    client_buf: &mut BytesMut,
    upstream: &mut B,
    upstream_buf: &mut BytesMut,
    to_server: Compression,
    to_client: Compression,
    sink: &dyn WsSink,
) -> std::io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let early_client = client_buf.split().to_vec();
    let early_upstream = upstream_buf.split().to_vec();
    let (cr, cw) = tokio::io::split(client);
    let (ur, uw) = tokio::io::split(upstream);
    let up = pump(
        cr,
        uw,
        early_client,
        Side::new(WsDirection::ToServer, to_server),
        sink,
    );
    let down = pump(
        ur,
        cw,
        early_upstream,
        Side::new(WsDirection::ToClient, to_client),
        sink,
    );
    tokio::try_join!(up, down).map(|_| ())
}
