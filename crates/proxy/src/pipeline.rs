//! The hook pipeline: ordered stages that see every request before it is
//! sent and every response before it is returned to the client.
//!
//! The proxy defines the interface; the engine installs the stages
//! (match-and-replace, intercept, later plugins and the passive scanner).
//! Scope is not a stage: the proxy checks it before the pipeline runs and
//! again after it, on whatever the stages produced, so no stage can send
//! traffic out of scope.
//!
//! **Messages.** HTTP/1.x messages are the exact head bytes and the body as
//! on the wire (chunked framing and content coding in place). HTTP/2
//! messages use the capture format of [`oxytalon_model::CapturedMessage`]:
//! the head is the rendered header block (`:method: GET` lines, pseudo-headers
//! first) and the body is the DATA payload. A changed HTTP/2 head is parsed
//! back into a header list.
//!
//! **Bodies.** Each stage declares its [`Interest`] from the head alone. When
//! none needs the body it streams as before. Otherwise it is buffered up to
//! [`BODY_LIMIT`]; a larger body passes through unprocessed (no stage runs)
//! and the flow records that.
//!
//! **Outcomes.** A stage passes, replaces the message, holds it (a future the
//! proxy awaits; other connections and streams are not affected) or drops it,
//! in which case the proxy answers the client itself and records the reason.

use std::any::Any;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use bytes::{Buf, BytesMut};
use oxytalon_http::{BodyDecoder, Framing, HttpError};
use oxytalon_model::{CapturedMessage, HookEvent, HttpVersion, Scheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Bodies larger than this are not buffered for stages.
pub const BODY_LIMIT: usize = 10 * 1024 * 1024;

const READ_CHUNK: usize = 16 * 1024;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Request,
    Response,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Direction::Request => "request",
            Direction::Response => "response",
        }
    }
}

/// What a stage needs to see of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Interest {
    /// Not this message.
    None,
    /// The head; the body may stream past.
    Head,
    /// The head and the whole body.
    Body,
}

/// A message on its way through the pipeline.
#[derive(Debug, Clone)]
pub struct Message {
    pub direction: Direction,
    /// [`HttpVersion::Http2`] means `head` is a rendered HTTP/2 header block.
    pub version: HttpVersion,
    pub scheme: Scheme,
    /// The target as the client addressed it.
    pub host: String,
    pub port: u16,
    /// The address connected to.
    pub ip: Option<IpAddr>,
    /// Whose listener it comes through (see [`Pipeline::of`]); `None` for a
    /// shared one. It does not say who used that listener.
    pub person: Option<Arc<str>>,
    /// The request's method and target (for responses too).
    pub method: String,
    pub target: String,
    /// For responses: the request as sent.
    pub request: Option<CapturedMessage>,
    pub head: Vec<u8>,
    /// `None` while the body is not buffered (no stage asked for it).
    pub body: Option<Vec<u8>>,
    /// For responses: what the stages did to the request (its hook notes),
    /// so response stages can tell whether it was held or changed.
    pub request_hooks: Vec<HookEvent>,
    /// For responses: whether the stages changed the request.
    pub request_modified: bool,
    /// What one stage leaves for a later one on this message.
    pub handoff: Handoff,
}

/// A value one stage leaves for a later one while a message goes through
/// the pipeline. Clones of a [`Message`] share it.
#[derive(Clone, Default)]
pub struct Handoff(Arc<Mutex<Option<Arc<dyn Any + Send + Sync>>>>);

impl Handoff {
    pub fn set<T: Any + Send + Sync>(&self, value: T) {
        *self.0.lock().unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(value));
    }

    /// The value, when one of this type was left.
    pub fn get<T: Any + Send + Sync>(&self) -> Option<Arc<T>> {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()?
            .downcast()
            .ok()
    }
}

impl std::fmt::Debug for Handoff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Handoff(..)")
    }
}

impl Message {
    pub fn is_h2(&self) -> bool {
        self.version == HttpVersion::Http2
    }

    /// Head and body as one byte string.
    pub fn raw(&self) -> Vec<u8> {
        let mut out = self.head.clone();
        out.extend_from_slice(self.body.as_deref().unwrap_or_default());
        out
    }

    /// The status of a response (`HTTP/1.1 200 OK` or `:status: 200`).
    pub fn status(&self) -> Option<u16> {
        if self.direction != Direction::Response {
            return None;
        }
        let first = self.head.split(|b| *b == b'\n').next()?;
        let text = std::str::from_utf8(first).ok()?.trim();
        let code = match text.strip_prefix(":status:") {
            Some(rest) => rest.trim(),
            None => text.split_ascii_whitespace().nth(1)?,
        };
        code.parse().ok()
    }
}

/// What a stage decided.
pub enum Outcome {
    Pass,
    /// Replace the head, and the body when `body` is set (only possible
    /// when the body was buffered).
    Replace {
        head: Vec<u8>,
        body: Option<Vec<u8>>,
    },
    /// Wait for a decision; the proxy awaits the future. If the client goes
    /// away first the future is dropped.
    Hold(BoxFuture<'static, Verdict>),
    /// Do not forward. The proxy answers the client with `reason`.
    Drop {
        reason: String,
    },
    /// For requests: do not forward, answer the client with this HTTP/1.1
    /// response (its body as it is, `Content-Length` set by the stage). Later
    /// stages do not see the request, and no stage sees the response.
    Respond {
        head: Vec<u8>,
        body: Vec<u8>,
    },
}

/// An outcome and what to note on the flow about it.
pub struct Verdict {
    pub outcome: Outcome,
    pub event: Option<HookEvent>,
}

impl Verdict {
    pub fn pass() -> Self {
        Self {
            outcome: Outcome::Pass,
            event: None,
        }
    }
}

/// One stage of the pipeline. Implemented by the engine.
pub trait Stage: Send + Sync + 'static {
    /// Short name used in flow notes, for example `intercept`.
    fn name(&self) -> &'static str;
    /// Decide from the head (the body is not buffered yet) what to see.
    fn interest(&self, msg: &Message) -> Interest;
    /// Process a message. The body is buffered if this stage asked for it.
    fn process<'a>(&'a self, msg: &'a Message) -> BoxFuture<'a, Verdict>;
}

/// The installed stages, in order.
#[derive(Clone, Default)]
pub struct Pipeline {
    stages: Vec<Arc<dyn Stage>>,
    person: Option<Arc<str>>,
}

/// The result of running the pipeline over a message.
pub(crate) enum Ran {
    /// Forward the message (`changed` says whether it differs from what the
    /// first stage saw).
    Forward { changed: bool },
    /// A stage dropped it.
    Dropped(String),
    /// A stage answered it itself: an HTTP/1.1 head and a body.
    Respond { head: Vec<u8>, body: Vec<u8> },
}

impl Pipeline {
    pub fn new(stages: Vec<Arc<dyn Stage>>) -> Self {
        Self {
            stages,
            person: None,
        }
    }

    /// The same stages for the listener of `person`: every message says so.
    pub fn of(mut self, person: Option<&str>) -> Self {
        self.person = person.map(Arc::from);
        self
    }

    pub(crate) fn person(&self) -> Option<Arc<str>> {
        self.person.clone()
    }

    pub fn is_empty(&self) -> bool {
        self.stages.is_empty()
    }

    /// The strongest interest of any stage.
    pub(crate) fn interest(&self, msg: &Message) -> Interest {
        self.stages
            .iter()
            .map(|s| s.interest(msg))
            .max()
            .unwrap_or(Interest::None)
    }

    /// Run the stages in order over `msg`, changing it in place. Notes go to `events`.
    pub(crate) async fn run(&self, msg: &mut Message, events: &mut Vec<HookEvent>) -> Ran {
        // The head and body as received, moved here when first replaced.
        let mut head_was: Option<Vec<u8>> = None;
        let mut body_was: Option<Vec<u8>> = None;
        for stage in &self.stages {
            let interest = stage.interest(msg);
            if interest == Interest::None || (interest == Interest::Body && msg.body.is_none()) {
                continue;
            }
            let mut verdict = stage.process(msg).await;
            loop {
                if let Some(e) = verdict.event.take() {
                    events.push(e);
                }
                match verdict.outcome {
                    Outcome::Hold(decision) => verdict = decision.await,
                    Outcome::Pass => break,
                    Outcome::Drop { reason } => return Ran::Dropped(reason),
                    Outcome::Respond { head, body } if msg.direction == Direction::Request => {
                        return Ran::Respond { head, body };
                    }
                    Outcome::Respond { .. } => {
                        return Ran::Dropped(format!("{} answered a response", stage.name()));
                    }
                    Outcome::Replace { head, body } => {
                        let old = std::mem::replace(&mut msg.head, head);
                        head_was.get_or_insert(old);
                        match (body, msg.body.is_some()) {
                            (Some(b), true) => {
                                let old = msg.body.replace(b).unwrap_or_default();
                                body_was.get_or_insert(old);
                            }
                            (Some(_), false) => events.push(note(
                                stage.name(),
                                "body_change_ignored",
                                msg.direction,
                                "the body was not buffered",
                            )),
                            (None, _) => {}
                        }
                        break;
                    }
                }
            }
        }
        Ran::Forward {
            changed: head_was.is_some_and(|h| h != msg.head)
                || body_was.is_some_and(|b| Some(&b) != msg.body.as_ref()),
        }
    }
}

/// A note from the proxy itself.
pub(crate) fn note(stage: &str, action: &str, direction: Direction, detail: &str) -> HookEvent {
    HookEvent {
        stage: stage.to_string(),
        action: action.to_string(),
        direction: direction.as_str().to_string(),
        actor: None,
        detail: (!detail.is_empty()).then(|| detail.to_string()),
    }
}

/// A body read for the stages: whole, or cut off at the limit.
pub(crate) enum Buffered {
    Complete(Vec<u8>),
    /// Over the limit: the wire bytes read so far, and the decoder positioned after them.
    Over {
        partial: Vec<u8>,
        decoder: BodyDecoder,
    },
}

/// Read one HTTP/1.x body (wire bytes) into memory, up to `max` bytes.
/// Decoded payload bytes are appended to `decoded` when given.
pub(crate) async fn buffer_body<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut BytesMut,
    framing: Framing,
    max: usize,
    mut decoded: Option<&mut Vec<u8>>,
) -> Result<Buffered, HttpError> {
    let mut decoder = BodyDecoder::new(framing);
    if let Framing::Length(n) = framing
        && n > max as u64
    {
        return Ok(Buffered::Over {
            partial: Vec::new(),
            decoder,
        });
    }
    let mut out = Vec::new();
    loop {
        if !buf.is_empty() {
            let p = decoder.feed(buf, decoded.as_deref_mut())?;
            out.extend_from_slice(&buf[..p.consumed]);
            buf.advance(p.consumed);
        }
        if decoder.is_done() {
            return Ok(Buffered::Complete(out));
        }
        if out.len() > max {
            return Ok(Buffered::Over {
                partial: out,
                decoder,
            });
        }
        buf.reserve(READ_CHUNK);
        if r.read_buf(buf).await? == 0 {
            decoder.finish_eof()?;
            return Ok(Buffered::Complete(out));
        }
    }
}

/// Forward the rest of a body after [`Buffered::Over`], continuing the
/// capture. Returns whether the capture was cut at `limit`.
pub(crate) async fn forward_rest<R, W>(
    r: &mut R,
    buf: &mut BytesMut,
    w: &mut W,
    mut decoder: BodyDecoder,
    capture: &mut Vec<u8>,
    limit: usize,
) -> Result<bool, HttpError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut truncated = capture.len() > limit;
    capture.truncate(limit);
    loop {
        if !buf.is_empty() {
            let p = decoder.feed(buf, None)?;
            let part = &buf[..p.consumed];
            w.write_all(part).await?;
            let room = limit.saturating_sub(capture.len());
            truncated |= part.len() > room;
            capture.extend_from_slice(&part[..part.len().min(room)]);
            buf.advance(p.consumed);
        }
        if decoder.is_done() {
            w.flush().await?;
            return Ok(truncated);
        }
        buf.reserve(READ_CHUNK);
        if r.read_buf(buf).await? == 0 {
            decoder.finish_eof()?;
            w.flush().await?;
            return Ok(truncated);
        }
    }
}

/// Split raw message bytes at the end of the head (the first empty line).
/// Without an empty line everything is head.
pub fn split_raw(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut i = 0;
    while let Some(nl) = raw[i..].iter().position(|b| *b == b'\n') {
        let end = i + nl + 1;
        let line = &raw[i..end];
        if line == b"\n" || line == b"\r\n" {
            return (raw[..end].to_vec(), raw[end..].to_vec());
        }
        i = end;
    }
    (raw.to_vec(), Vec::new())
}

/// A head as lines, without line endings and without the final empty line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadLines {
    pub lines: Vec<Vec<u8>>,
    /// Whether to end lines with CRLF (else LF) when rendering.
    pub crlf: bool,
}

impl HeadLines {
    pub fn parse(head: &[u8]) -> Self {
        let crlf = !head.contains(&b'\n') || head.windows(2).any(|w| w == b"\r\n");
        let mut lines = Vec::new();
        for line in head.split(|b| *b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                break;
            }
            lines.push(line.to_vec());
        }
        Self { lines, crlf }
    }

    pub fn render(&self) -> Vec<u8> {
        let eol: &[u8] = if self.crlf { b"\r\n" } else { b"\n" };
        let mut out = Vec::new();
        for l in &self.lines {
            out.extend_from_slice(l);
            out.extend_from_slice(eol);
        }
        out.extend_from_slice(eol);
        out
    }

    /// The name of a header line (`name: value`, `:path: /` for HTTP/2).
    pub fn name(line: &[u8]) -> &[u8] {
        let from = usize::from(line.first() == Some(&b':'));
        match line[from..].iter().position(|b| *b == b':') {
            Some(i) => &line[..from + i],
            None => line,
        }
    }
}

/// Set every `Content-Length` header to `len`. With none, one is added when
/// the message has a body and no `Transfer-Encoding`. HTTP/2 heads (starting
/// with `:`) get a lower-case name.
pub fn set_content_length(head: &[u8], len: usize) -> Vec<u8> {
    let mut h = HeadLines::parse(head);
    let h2 = head.first() == Some(&b':');
    let mut found = false;
    let mut chunked = false;
    for (i, line) in h.lines.iter_mut().enumerate() {
        if i == 0 && !h2 {
            continue;
        }
        let name = HeadLines::name(line);
        if name.eq_ignore_ascii_case(b"content-length") {
            let mut new = name.to_vec();
            new.extend_from_slice(format!(": {len}").as_bytes());
            *line = new;
            found = true;
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            chunked = true;
        }
    }
    if !found && !chunked && len > 0 {
        let name = if h2 {
            "content-length"
        } else {
            "Content-Length"
        };
        h.lines.push(format!("{name}: {len}").into_bytes());
    }
    h.render()
}

/// A header name and value.
pub type HeaderPair = (Vec<u8>, Vec<u8>);

/// Parse a rendered HTTP/2 header block into `(name, value)` pairs, in order.
pub fn parse_h2_head(head: &[u8]) -> Result<Vec<HeaderPair>, String> {
    let mut out = Vec::new();
    for line in HeadLines::parse(head).lines {
        let name = HeadLines::name(&line);
        if name.len() == line.len() || name.is_empty() || name == b":" {
            return Err(format!(
                "header line {:?} is not `name: value`",
                String::from_utf8_lossy(&line)
            ));
        }
        let value = line[name.len() + 1..].trim_ascii();
        out.push((name.to_vec(), value.to_vec()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_lines() {
        let (h, b) = split_raw(b"GET / HTTP/1.1\r\nA: b\r\n\r\nbody\r\n\r\nmore");
        assert_eq!(h, b"GET / HTTP/1.1\r\nA: b\r\n\r\n");
        assert_eq!(b, b"body\r\n\r\nmore");
        assert_eq!(split_raw(b"x\n\ny").0, b"x\n\n");
        assert_eq!(split_raw(b"no end").1, b"");
        let l = HeadLines::parse(b"GET / HTTP/1.1\r\nA: b\r\n\r\n");
        assert_eq!(l.lines.len(), 2);
        assert_eq!(l.render(), b"GET / HTTP/1.1\r\nA: b\r\n\r\n");
        assert_eq!(HeadLines::name(b":path: /x"), b":path");
        assert_eq!(HeadLines::name(b"Host: a:1"), b"Host");
    }

    #[test]
    fn content_length_is_set_or_added() {
        assert_eq!(
            set_content_length(b"POST / HTTP/1.1\r\nContent-Length: 3\r\nX: y\r\n\r\n", 10),
            b"POST / HTTP/1.1\r\nContent-Length: 10\r\nX: y\r\n\r\n"
        );
        assert_eq!(
            set_content_length(b"POST / HTTP/1.1\r\nHost: a\r\n\r\n", 2),
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\n"
        );
        let chunked = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(set_content_length(chunked, 2), chunked);
        assert_eq!(
            set_content_length(b":method: POST\r\n:path: /\r\n\r\n", 4),
            b":method: POST\r\n:path: /\r\ncontent-length: 4\r\n\r\n"
        );
    }

    #[test]
    fn h2_heads_parse_back() {
        let pairs = parse_h2_head(b":method: GET\r\n:path: /a:b\r\nx-y:  z \r\n\r\n").unwrap();
        assert_eq!(
            pairs,
            vec![
                (b":method".to_vec(), b"GET".to_vec()),
                (b":path".to_vec(), b"/a:b".to_vec()),
                (b"x-y".to_vec(), b"z".to_vec()),
            ]
        );
        assert!(parse_h2_head(b":method GET\r\n\r\n").is_err());
        assert!(parse_h2_head(b": x\r\n\r\n").is_err());
    }

    #[test]
    fn response_status() {
        let mut m = Message {
            direction: Direction::Response,
            version: HttpVersion::Http11,
            scheme: Scheme::Http,
            host: "a".into(),
            port: 80,
            ip: None,
            person: None,
            method: "GET".into(),
            target: "/".into(),
            request: None,
            head: b"HTTP/1.1 404 Not Found\r\n\r\n".to_vec(),
            body: None,
            request_hooks: Vec::new(),
            request_modified: false,
            handoff: Handoff::default(),
        };
        assert_eq!(m.status(), Some(404));
        m.head = b":status: 201\r\nx: y\r\n\r\n".to_vec();
        assert_eq!(m.status(), Some(201));
    }
}
