//! Async helpers for a proxy: read heads from a stream and forward bodies
//! byte-exact while capturing them.
//!
//! Each connection keeps one [`BytesMut`] buffer across messages. Bytes read
//! past the end of a head or body stay in it for the next message, so
//! pipelined requests are split exactly.

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::HttpError;
use crate::body::BodyDecoder;
use crate::framing::Framing;
use crate::head::{Limits, Parsed, RequestHead, ResponseHead};

const READ_CHUNK: usize = 16 * 1024;

async fn read_head<R, T>(
    r: &mut R,
    buf: &mut BytesMut,
    limits: Limits,
    parse: impl Fn(&[u8], Limits) -> Result<Parsed<T>, HttpError>,
) -> Result<Option<T>, HttpError>
where
    R: AsyncRead + Unpin,
{
    loop {
        if !buf.is_empty()
            && let Parsed::Complete(head, n) = parse(buf, limits)?
        {
            buf.advance(n);
            return Ok(Some(head));
        }
        buf.reserve(READ_CHUNK);
        if r.read_buf(buf).await? == 0 {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err(HttpError::UnexpectedEof)
            };
        }
    }
}

/// Read one request head. `None` means the peer closed the connection cleanly
/// between messages.
pub async fn read_request_head<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut BytesMut,
    limits: Limits,
) -> Result<Option<RequestHead>, HttpError> {
    read_head(r, buf, limits, RequestHead::parse).await
}

/// Read one response head. `None` means the peer closed before sending anything.
pub async fn read_response_head<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut BytesMut,
    limits: Limits,
) -> Result<Option<ResponseHead>, HttpError> {
    read_head(r, buf, limits, ResponseHead::parse).await
}

/// What [`forward_body`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Forwarded {
    /// Wire bytes of the body that were forwarded.
    pub wire_len: u64,
    /// The capture stopped at the limit; forwarding continued.
    pub truncated: bool,
}

/// Forward exactly one message body from `r` (starting with whatever is in
/// `buf`) to `w`, appending up to `capture_limit` wire bytes to `capture`.
/// Large bodies stream; only the captured part is kept. Bytes after the body
/// are left in `buf`.
pub async fn forward_body<R, W>(
    r: &mut R,
    buf: &mut BytesMut,
    w: &mut W,
    framing: Framing,
    capture: &mut Vec<u8>,
    capture_limit: usize,
) -> Result<Forwarded, HttpError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut decoder = BodyDecoder::new(framing);
    let mut out = Forwarded {
        wire_len: 0,
        truncated: false,
    };
    loop {
        if !buf.is_empty() {
            let p = decoder.feed(buf, None)?;
            let part = &buf[..p.consumed];
            w.write_all(part).await?;
            let room = capture_limit.saturating_sub(capture.len());
            if part.len() > room {
                out.truncated = true;
            }
            capture.extend_from_slice(&part[..part.len().min(room)]);
            out.wire_len += p.consumed as u64;
            buf.advance(p.consumed);
        }
        if decoder.is_done() {
            w.flush().await?;
            return Ok(out);
        }
        buf.reserve(READ_CHUNK);
        if r.read_buf(buf).await? == 0 {
            decoder.finish_eof()?;
            w.flush().await?;
            return Ok(out);
        }
    }
}

/// Copy bytes both ways until either side closes, for tunnels (CONNECT
/// without interception, WebSocket after 101). Leftover buffered bytes from
/// each side are sent first.
pub async fn tunnel<A, B>(
    a: &mut A,
    a_buf: &mut BytesMut,
    b: &mut B,
    b_buf: &mut BytesMut,
) -> Result<(u64, u64), HttpError>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    if !a_buf.is_empty() {
        b.write_all(a_buf).await?;
        a_buf.clear();
    }
    if !b_buf.is_empty() {
        a.write_all(b_buf).await?;
        b_buf.clear();
    }
    Ok(tokio::io::copy_bidirectional(a, b).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pipelined_requests_split_exactly() {
        let wire: &[u8] = b"POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc\
GET /b HTTP/1.1\r\nHost: x\r\n\r\n\
POST /c HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nz\r\n0\r\n\r\n";
        let (mut client, mut server) = tokio::io::duplex(8);
        let writer = tokio::spawn(async move {
            client.write_all(wire).await.unwrap();
        });
        let mut buf = BytesMut::new();
        let mut forwarded = Vec::new();
        let mut targets = Vec::new();
        while let Some(head) = read_request_head(&mut server, &mut buf, Limits::default())
            .await
            .unwrap()
        {
            forwarded.extend_from_slice(head.raw());
            targets.push(String::from_utf8_lossy(head.target()).into_owned());
            let framing = crate::request_framing(&head).unwrap();
            let mut cap = Vec::new();
            forward_body(
                &mut server,
                &mut buf,
                &mut forwarded,
                framing,
                &mut cap,
                1024,
            )
            .await
            .unwrap();
        }
        writer.await.unwrap();
        assert_eq!(targets, ["/a", "/b", "/c"]);
        assert_eq!(forwarded, wire, "forwarded bytes are exactly the input");
    }

    #[tokio::test]
    async fn capture_truncates_but_forwarding_continues() {
        let body = vec![b'x'; 100_000];
        let mut wire = b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n".to_vec();
        wire.extend_from_slice(&body);
        let mut reader = &wire[..];
        let mut buf = BytesMut::new();
        let head = read_response_head(&mut reader, &mut buf, Limits::default())
            .await
            .unwrap()
            .unwrap();
        let framing = crate::response_framing(&head, b"GET").unwrap();
        let (mut sink, mut cap) = (Vec::new(), Vec::new());
        let f = forward_body(&mut reader, &mut buf, &mut sink, framing, &mut cap, 1000)
            .await
            .unwrap();
        assert_eq!(
            f,
            Forwarded {
                wire_len: 100_000,
                truncated: true
            }
        );
        assert_eq!(sink, body);
        assert_eq!(cap.len(), 1000);
    }

    #[tokio::test]
    async fn eof_mid_body_is_an_error_but_close_delimited_is_not() {
        let mut short: &[u8] = b"ab";
        let mut buf = BytesMut::new();
        let r = forward_body(
            &mut short,
            &mut buf,
            &mut Vec::new(),
            Framing::Length(5),
            &mut Vec::new(),
            10,
        )
        .await;
        assert!(matches!(r, Err(HttpError::UnexpectedEof)));
        let mut all: &[u8] = b"until close";
        let mut buf = BytesMut::new();
        let mut cap = Vec::new();
        forward_body(
            &mut all,
            &mut buf,
            &mut Vec::new(),
            Framing::CloseDelimited,
            &mut cap,
            100,
        )
        .await
        .unwrap();
        assert_eq!(cap, b"until close");
    }

    #[tokio::test]
    async fn clean_close_and_truncated_head() {
        let mut empty: &[u8] = b"";
        assert!(
            read_request_head(&mut empty, &mut BytesMut::new(), Limits::default())
                .await
                .unwrap()
                .is_none()
        );
        let mut cut: &[u8] = b"GET / HTTP/1.1\r\nHo";
        assert!(matches!(
            read_request_head(&mut cut, &mut BytesMut::new(), Limits::default()).await,
            Err(HttpError::UnexpectedEof)
        ));
    }
}
