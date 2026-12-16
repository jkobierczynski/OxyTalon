//! HTTP/2 sends. The request is written in the capture format: one
//! `name: value` line per header, pseudo-headers (`:method`, `:scheme`,
//! `:authority`, `:path`) included, a blank line, then the body.
//!
//! The `h2` client validates and lower-cases header names and groups repeated
//! names, so HTTP/2 sends are not byte-exact the way HTTP/1.x sends are. The
//! flow records the header block as it was handed to `h2`.

use std::time::Instant;

use bytes::Bytes;
use http::header::CONTENT_LENGTH;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use oxytalon_http::capture::render_h2_head;
use oxytalon_model::{CapturedMessage, Error};

use crate::{Io, Progress, SendOptions, Target};

pub(crate) struct H2Request {
    pub(crate) method: Method,
    pub(crate) uri: Uri,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Bytes,
    /// The header block as it is sent.
    head: Vec<u8>,
}

impl H2Request {
    pub(crate) fn path(&self) -> String {
        self.uri
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .to_string()
    }

    pub(crate) fn captured(&self, opts: &SendOptions) -> CapturedMessage {
        CapturedMessage {
            head: self.head.clone(),
            body: self.body[..self.body.len().min(opts.capture_limit)].to_vec(),
            body_truncated: self.body.len() > opts.capture_limit,
            trailers: Vec::new(),
        }
    }
}

fn bad(why: impl std::fmt::Display) -> Error {
    Error::invalid(format!("HTTP/2 request: {why}"))
}

/// Split a rendered header block from its body: the lines before the first
/// empty line (CRLF or bare LF), and the bytes after it.
pub(crate) fn split_head(raw: &[u8]) -> Option<(Vec<&[u8]>, &[u8])> {
    let mut lines = Vec::new();
    let mut start = 0;
    while let Some(i) = raw[start..].iter().position(|b| *b == b'\n') {
        let line = &raw[start..start + i];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        start += i + 1;
        if line.is_empty() {
            return Some((lines, &raw[start..]));
        }
        lines.push(line);
    }
    None
}

/// `name: value`; a pseudo-header's name includes its leading colon.
pub(crate) fn split_line(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let from = usize::from(line.starts_with(b":"));
    let i = from + line[from..].iter().position(|b| *b == b':')?;
    let value = &line[i + 1..];
    let start = value
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t'))
        .map_or(start, |e| e + 1);
    Some((&line[..i], &value[start..end.max(start)]))
}

/// Parse a rendered HTTP/2 request into what the `h2` client needs.
pub(crate) fn prepare(target: &Target, raw: &[u8], opts: &SendOptions) -> Result<H2Request, Error> {
    if !raw.starts_with(b":") {
        return Err(bad(
            "write the header block as `:method: GET` lines (pseudo-headers first), as HTTP/2 flows are captured",
        ));
    }
    let (lines, body) =
        split_head(raw).ok_or_else(|| bad("no empty line ends the header block"))?;
    let (mut method, mut scheme, mut authority, mut path) = (None, None, None, None);
    let mut headers = HeaderMap::new();
    for line in lines {
        let (name, value) = split_line(line).ok_or_else(|| {
            bad(format!(
                "not a `name: value` line: {:?}",
                String::from_utf8_lossy(line)
            ))
        })?;
        let text = || String::from_utf8_lossy(value).into_owned();
        match name {
            b":method" => method = Some(value),
            b":scheme" => scheme = Some(text()),
            b":authority" => authority = Some(text()),
            b":path" => path = Some(text()),
            n if n.starts_with(b":") => {
                return Err(bad(format!(
                    "unknown pseudo-header {}",
                    String::from_utf8_lossy(n)
                )));
            }
            n => {
                let name = HeaderName::from_bytes(n).map_err(|_| {
                    bad(format!(
                        "invalid header name {:?}",
                        String::from_utf8_lossy(n)
                    ))
                })?;
                let value = HeaderValue::from_bytes(value)
                    .map_err(|_| bad(format!("invalid value for header {name}")))?;
                headers.append(name, value);
            }
        }
    }
    if opts.strip_http2_connection {
        strip_connection_headers(&mut headers);
    }
    if opts.update_content_length && headers.contains_key(CONTENT_LENGTH) {
        headers.insert(CONTENT_LENGTH, HeaderValue::from(body.len()));
    }
    let method = Method::from_bytes(method.ok_or_else(|| bad(":method is missing"))?)
        .map_err(|_| bad("invalid :method"))?;
    let uri = Uri::builder()
        .scheme(
            scheme
                .as_deref()
                .unwrap_or(target.scheme.as_str())
                .as_bytes(),
        )
        .authority(authority.unwrap_or_else(|| target.authority()))
        .path_and_query(path.unwrap_or_else(|| "/".into()))
        .build()
        .map_err(|e| bad(format!("invalid :scheme, :authority or :path: {e}")))?;
    let head = render(&method, &uri, &headers);
    Ok(H2Request {
        method,
        uri,
        headers,
        body: Bytes::copy_from_slice(body),
        head,
    })
}

/// The header block in the capture format, pseudo-headers first.
fn render(method: &Method, uri: &Uri, headers: &HeaderMap) -> Vec<u8> {
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    let mut pairs: Vec<(&[u8], &[u8])> = vec![(b":method", method.as_str().as_bytes())];
    if let Some(s) = uri.scheme_str() {
        pairs.push((b":scheme", s.as_bytes()));
    }
    if let Some(a) = uri.authority() {
        pairs.push((b":authority", a.as_str().as_bytes()));
    }
    pairs.push((b":path", path.as_bytes()));
    pairs.extend(
        headers
            .iter()
            .map(|(n, v)| (n.as_str().as_bytes(), v.as_bytes())),
    );
    render_h2_head(pairs)
}

pub(crate) fn h2_err(what: &str, e: h2::Error) -> Error {
    Error::internal(format!("{what}: {e}"))
}

/// Stops the connection task when the exchange ends or is cancelled.
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Start an HTTP/2 connection on `io`; the driver runs until it is dropped.
pub(crate) async fn handshake(
    io: Box<dyn Io>,
    opts: &SendOptions,
) -> Result<(h2::client::SendRequest<Bytes>, AbortOnDrop), Error> {
    let (send, connection) = h2::client::Builder::new()
        .enable_push(false)
        .max_header_list_size(u32::try_from(opts.limits.max_head).unwrap_or(u32::MAX))
        .handshake::<_, Bytes>(io)
        .await
        .map_err(|e| h2_err("http/2 handshake", e))?;
    let driver = AbortOnDrop(tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::debug!(error = %e, "replay http/2 connection ended");
        }
    }));
    Ok((send, driver))
}

/// Send `r` on an open connection and read the response into `p`.
pub(crate) async fn exchange_on(
    send: h2::client::SendRequest<Bytes>,
    r: &H2Request,
    opts: &SendOptions,
    p: &mut Progress,
    t0: Instant,
) -> Result<(), Error> {
    let mut send = send
        .ready()
        .await
        .map_err(|e| h2_err("http/2 connection", e))?;
    let req = request_of(r);
    let end = r.body.is_empty();
    let (response, mut stream) = send
        .send_request(req, end)
        .map_err(|e| h2_err("sending request", e))?;
    if !end {
        // h2 buffers what the peer's window does not take yet.
        stream
            .send_data(r.body.clone(), true)
            .map_err(|e| h2_err("sending request body", e))?;
    }
    receive(response, opts, p, t0).await
}

/// The `http::Request` h2 sends for `r` (headers only).
pub(crate) fn request_of(r: &H2Request) -> http::Request<()> {
    let mut req = http::Request::new(());
    *req.method_mut() = r.method.clone();
    *req.uri_mut() = r.uri.clone();
    *req.headers_mut() = r.headers.clone();
    req
}

/// Read a response (head and body) into `p`.
pub(crate) async fn receive(
    response: h2::client::ResponseFuture,
    opts: &SendOptions,
    p: &mut Progress,
    t0: Instant,
) -> Result<(), Error> {
    let resp = response
        .await
        .map_err(|e| h2_err("receiving response", e))?;
    p.ttfb_ms = Some(t0.elapsed().as_millis() as i64);
    p.ttfb_at = Some(Instant::now());
    let (parts, mut body) = resp.into_parts();
    p.status = Some(parts.status.as_u16());
    let mut pairs: Vec<(&[u8], &[u8])> = vec![(b":status", parts.status.as_str().as_bytes())];
    pairs.extend(
        parts
            .headers
            .iter()
            .map(|(n, v)| (n.as_str().as_bytes(), v.as_bytes())),
    );
    p.response_head = Some(render_h2_head(pairs));
    let read = async {
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|e| h2_err("receiving response body", e))?;
            p.capture(&chunk, opts.capture_limit);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        // Trailers end the stream; gRPC's status is in them.
        if let Ok(Some(t)) = body.trailers().await {
            p.trailers =
                render_h2_head(t.iter().map(|(n, v)| (n.as_str().as_bytes(), v.as_bytes())));
        }
        Ok::<(), Error>(())
    };
    match opts.stream_timeout {
        // Cut short: the stream is reset when `body` drops; the connection stays.
        Some(limit) => match tokio::time::timeout(limit, read).await {
            Ok(r) => r,
            Err(_) => {
                p.body_truncated = true;
                Ok(())
            }
        },
        None => read.await,
    }
}

/// Headers HTTP/2 forbids (RFC 9113 §8.2.2), which the `h2` client refuses
/// to send: `Connection` and every header it names, `Keep-Alive`,
/// `Proxy-Connection`, `Transfer-Encoding`, `Upgrade`, and `TE` other than
/// `trailers`.
fn strip_connection_headers(headers: &mut HeaderMap) {
    let named: Vec<String> = headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    for n in named {
        headers.remove(n.as_str());
    }
    for n in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(n);
    }
    let te_ok = headers
        .get_all(http::header::TE)
        .iter()
        .all(|v| v.as_bytes().eq_ignore_ascii_case(b"trailers"));
    if !te_ok {
        headers.remove(http::header::TE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_model::{HttpVersion, Origin, Scheme};

    fn target() -> Target {
        Target {
            scheme: Scheme::Https,
            host: "a.test".into(),
            port: 8443,
            sni: None,
            http_version: HttpVersion::Http2,
        }
    }

    #[test]
    fn parses_a_rendered_head() {
        let raw = b":method: POST\r\n:path: /x?y=1\r\nx-dup: 1\r\nX-Dup: 2\r\ncontent-length: 1\r\n\r\nhello";
        let mut opts = SendOptions::new(Origin::System);
        let r = prepare(&target(), raw, &opts).unwrap();
        assert_eq!(r.method, Method::POST);
        assert_eq!(r.uri.to_string(), "https://a.test:8443/x?y=1");
        assert_eq!(r.headers.get_all("x-dup").iter().count(), 2);
        assert_eq!(&r.body[..], b"hello");
        assert_eq!(
            r.head,
            b":method: POST\r\n:scheme: https\r\n:authority: a.test:8443\r\n:path: /x?y=1\r\nx-dup: 1\r\nx-dup: 2\r\ncontent-length: 1\r\n\r\n"
        );
        opts.update_content_length = true;
        let r = prepare(&target(), raw, &opts).unwrap();
        assert_eq!(r.headers["content-length"], "5");

        // Bare LF, explicit authority.
        let r = prepare(&target(), b":method: GET\n:authority: b.test\n\n", &opts).unwrap();
        assert_eq!(r.uri.to_string(), "https://b.test/");
    }

    #[test]
    fn strips_connection_headers_when_asked() {
        let raw = b":method: GET\r\n:path: /\r\nconnection: keep-alive, x-hop\r\nx-hop: 1\r\nkeep-alive: 5\r\nupgrade: h2c\r\nte: gzip\r\nx-keep: 1\r\n\r\n";
        let mut opts = SendOptions::new(Origin::System);
        let r = prepare(&target(), raw, &opts).unwrap();
        assert!(r.headers.contains_key("connection"), "off by default");
        opts.strip_http2_connection = true;
        let r = prepare(&target(), raw, &opts).unwrap();
        let names: Vec<&str> = r.headers.keys().map(|k| k.as_str()).collect();
        assert_eq!(names, ["x-keep"]);
        assert_eq!(
            r.head,
            b":method: GET\r\n:scheme: https\r\n:authority: a.test:8443\r\n:path: /\r\nx-keep: 1\r\n\r\n"
        );
        let r = prepare(&target(), b":method: GET\r\nte: trailers\r\n\r\n", &opts).unwrap();
        assert_eq!(r.headers["te"], "trailers");
    }

    #[test]
    fn rejects_what_h2_cannot_send() {
        let opts = SendOptions::new(Origin::System);
        for raw in [
            &b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            b":method: GET\r\n",
            b":path: /\r\n\r\n",
            b":method: GET\r\n:bogus: 1\r\n\r\n",
            b":method: GET\r\nbad name: 1\r\n\r\n",
            b":method: GET\r\nnocolon\r\n\r\n",
        ] {
            let e = prepare(&target(), raw, &opts).err().unwrap();
            assert_eq!(
                e.code,
                oxytalon_model::ErrorCode::InvalidArgument,
                "{raw:?}"
            );
        }
    }
}
