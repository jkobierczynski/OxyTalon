//! Relay an upgraded WebSocket connection while capturing its messages.
//!
//! The bytes are forwarded exactly as they arrive, both ways at once; a copy
//! goes through one [`Decoder`] per direction and every whole message is
//! handed to a [`WsSink`]. Capture never changes or delays what is relayed
//! beyond the decode of a chunk, and a decoding problem only stops capture
//! for that direction (the relay goes on).

use bytes::BytesMut;
use oxytalon_http::ws::{Compression, Decoder};
use oxytalon_model::{NewWsMessage, WsDirection};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::server::now_ms;

/// Most payload bytes kept per captured message; the full length is still
/// recorded.
pub const WS_CAPTURE_LIMIT: usize = 1024 * 1024;

/// Where the messages of one WebSocket connection go. Dropped when the
/// connection ends.
pub trait WsSink: Send + Sync {
    fn message(&self, message: NewWsMessage);
}

/// Copy one direction, decoding a copy of the bytes.
async fn pump<R, W>(
    mut from: R,
    mut to: W,
    leftover: Vec<u8>,
    mut decoder: Decoder,
    sink: &dyn WsSink,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let seen = |bytes: &[u8], decoder: &mut Decoder| {
        if decoder.failed().is_none() {
            for m in decoder.feed(bytes, now_ms()) {
                sink.message(m);
            }
        }
    };
    if !leftover.is_empty() {
        to.write_all(&leftover).await?;
        seen(&leftover, &mut decoder);
    }
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            // Half-close: pass the end on, as a plain tunnel does.
            let _ = to.shutdown().await;
            if let Some(why) = decoder.failed() {
                tracing::debug!(reason = why, "websocket capture stopped early");
            }
            return Ok(());
        }
        to.write_all(&buf[..n]).await?;
        seen(&buf[..n], &mut decoder);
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
        Decoder::new(WsDirection::ToServer, to_server, WS_CAPTURE_LIMIT),
        sink,
    );
    let down = pump(
        ur,
        cw,
        early_upstream,
        Decoder::new(WsDirection::ToClient, to_client, WS_CAPTURE_LIMIT),
        sink,
    );
    tokio::try_join!(up, down).map(|_| ())
}
