//! HTTP version and connection forcing (Burp's "Miscellaneous" proxy
//! options): a pipeline stage, last for requests and responses, that can
//! send requests to the server as HTTP/1.0, answer the client in HTTP/1.0,
//! and turn keep-alive off on either side with `Connection: close`.
//!
//! Every switch is off by default. They apply to HTTP/1.x messages only
//! (HTTP/2 heads start with `:` and are left alone, as are upgrade requests
//! such as WebSocket handshakes, interim responses and `101`). Forcing
//! HTTP/1.0 rewrites the start line's version and sets `Connection: close`
//! (other `Connection` tokens are kept, `keep-alive` and the `Keep-Alive`
//! header dropped); a `chunked` body, which HTTP/1.0 does not have, is sent
//! de-chunked with `Content-Length` (trailers dropped, and said so). A body
//! that cannot be de-chunked (cut, corrupt, other transfer codings, or over
//! the proxy's 10 MiB buffering limit) leaves the message as it is, with a
//! note. The proxy then closes the connection on the side the message says
//! to, and keeps the other: an HTTP/1.0 request without keep-alive ends
//! the target's connection after its response, not the client's.
//!
//! Setting `proxy.connection`, person-only, audited `proxy.connection.set`,
//! event `ProxyConnectionChanged`.

use std::sync::{Mutex, Weak};

use oxytalon_http::{BodyDecoder, Framing};
use oxytalon_model::{Error, HookEvent, Origin};
use oxytalon_proxy::pipeline::{HeadLines, set_content_length};
use oxytalon_proxy::{BoxFuture, Direction, Interest, Message, Outcome, Stage, Verdict};
use serde::{Deserialize, Serialize};

use crate::{Engine, EventKind};

pub(crate) const SETTING: &str = "proxy.connection";

/// The switches. All off by default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectionSettings {
    /// Send requests to the server as HTTP/1.0 without keep-alive.
    pub http10_requests: bool,
    /// Answer the client in HTTP/1.0 without keep-alive.
    pub http10_responses: bool,
    /// Set `Connection: close` on requests to the server.
    pub close_requests: bool,
    /// Set `Connection: close` on responses to the client.
    pub close_responses: bool,
}

impl ConnectionSettings {
    fn any_for(&self, d: Direction) -> bool {
        match d {
            Direction::Request => self.http10_requests || self.close_requests,
            Direction::Response => self.http10_responses || self.close_responses,
        }
    }

    fn http10(&self, d: Direction) -> bool {
        match d {
            Direction::Request => self.http10_requests,
            Direction::Response => self.http10_responses,
        }
    }
}

/// The settings with whether any are stored.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionView {
    pub settings: ConnectionSettings,
    /// No setting is stored: everything is off.
    pub is_default: bool,
}

/// The engine's live copy.
#[derive(Default)]
pub(crate) struct ConnectionState(Mutex<ConnectionSettings>);

impl ConnectionState {
    fn get(&self) -> ConnectionSettings {
        *self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn set(&self, s: ConnectionSettings) {
        *self.0.lock().unwrap_or_else(|p| p.into_inner()) = s;
    }
}

impl Engine {
    fn stored_connection(&self) -> Result<Option<ConnectionSettings>, Error> {
        match self.store().setting(SETTING)? {
            None => Ok(None),
            Some(v) => serde_json::from_value(v)
                .map(Some)
                .map_err(|e| Error::internal(format!("{SETTING}: {e}"))),
        }
    }

    /// Read the stored settings into the live copy (at open).
    pub(crate) fn load_connection(&self) -> Result<(), Error> {
        let s = self.stored_connection()?.unwrap_or_default();
        self.connection.set(s);
        Ok(())
    }

    /// The HTTP version and connection settings. A read.
    pub fn proxy_connection(&self) -> Result<ConnectionView, Error> {
        Ok(ConnectionView {
            settings: self.connection.get(),
            is_default: self.stored_connection()?.is_none(),
        })
    }

    /// Replace the HTTP version and connection settings (person-only,
    /// audited `proxy.connection.set`). They apply to the next message.
    pub fn set_proxy_connection(
        &self,
        actor: &Origin,
        settings: ConnectionSettings,
    ) -> Result<ConnectionView, Error> {
        crate::agent::human_only(
            actor,
            "change the proxy's HTTP version and connection settings",
        )?;
        let v = serde_json::to_value(settings).map_err(|e| Error::internal(e.to_string()))?;
        self.store()
            .set_setting(actor, SETTING, &v, "proxy.connection.set", &v)?;
        self.connection.set(settings);
        self.publish(actor, EventKind::ProxyConnectionChanged);
        self.proxy_connection()
    }

    pub(crate) fn connection_settings(&self) -> ConnectionSettings {
        self.connection.get()
    }
}

// ---------------------------------------------------------------------------
// The stage

pub(crate) struct ConnectionStage(pub(crate) Weak<Engine>);

impl ConnectionStage {
    fn settings(&self) -> ConnectionSettings {
        self.0
            .upgrade()
            .map(|e| e.connection_settings())
            .unwrap_or_default()
    }
}

/// Values of a header, by name, case-insensitive, in order; folded
/// continuation lines are joined to their header's value.
fn values(lines: &HeadLines, name: &[u8]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut current = false;
    for l in lines.lines.iter().skip(1) {
        if matches!(l.first(), Some(b' ' | b'\t')) {
            if current && let Some(v) = out.last_mut() {
                v.push(b' ');
                v.extend_from_slice(l.trim_ascii());
            }
            continue;
        }
        let n = HeadLines::name(l);
        current = n.trim_ascii().eq_ignore_ascii_case(name) && n.len() < l.len();
        if current {
            out.push(l[n.len() + 1..].trim_ascii().to_vec());
        }
    }
    out
}

fn tokens(lines: &HeadLines, name: &[u8]) -> Vec<String> {
    values(lines, name)
        .iter()
        .flat_map(|v| v.split(|b| *b == b','))
        .map(|t| String::from_utf8_lossy(t.trim_ascii()).into_owned())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Whether the stage leaves this message alone whatever the settings.
fn exempt(msg: &Message) -> bool {
    if msg.is_h2() {
        return true;
    }
    let lines = HeadLines::parse(&msg.head);
    match msg.direction {
        Direction::Request => {
            !values(&lines, b"upgrade").is_empty() || msg.method.eq_ignore_ascii_case("CONNECT")
        }
        Direction::Response => msg.status().is_none_or(|s| s < 200),
    }
}

fn is_chunked(lines: &HeadLines) -> bool {
    !values(lines, b"transfer-encoding").is_empty()
}

impl Stage for ConnectionStage {
    fn name(&self) -> &'static str {
        "connection"
    }

    fn interest(&self, msg: &Message) -> Interest {
        let s = self.settings();
        if !s.any_for(msg.direction) || exempt(msg) {
            return Interest::None;
        }
        if s.http10(msg.direction) && is_chunked(&HeadLines::parse(&msg.head)) {
            Interest::Body
        } else {
            Interest::Head
        }
    }

    fn process<'a>(&'a self, msg: &'a Message) -> BoxFuture<'a, Verdict> {
        let s = self.settings();
        let verdict = if !s.any_for(msg.direction) || exempt(msg) {
            Verdict::pass()
        } else {
            let r = force(
                &msg.head,
                msg.body.as_deref(),
                msg.direction,
                s.http10(msg.direction),
            );
            match r.head {
                None => Verdict::pass(),
                Some(head) => Verdict {
                    outcome: Outcome::Replace { head, body: r.body },
                    event: Some(HookEvent {
                        stage: "connection".into(),
                        action: "modified".into(),
                        direction: msg.direction.as_str().into(),
                        actor: None,
                        detail: Some(r.notes.join("; ")),
                    }),
                },
            }
        };
        Box::pin(std::future::ready(verdict))
    }
}

/// What [`force`] made of a message: a new head (`None`: unchanged), a new
/// body (`None`: as it was), and what it did.
#[derive(Debug, Default)]
pub struct Forced {
    pub head: Option<Vec<u8>>,
    pub body: Option<Vec<u8>>,
    pub notes: Vec<String>,
}

/// Rewrite an HTTP/1.x head (and a chunked body, for HTTP/1.0) so the
/// message is HTTP/1.0 (`http10`) or only closes its connection. `body` is
/// the body as received, needed only when it is chunked and `http10`.
pub fn force(head: &[u8], body: Option<&[u8]>, direction: Direction, http10: bool) -> Forced {
    let mut out = Forced::default();
    let mut lines = HeadLines::parse(head);
    if lines.lines.is_empty() {
        return out;
    }
    let mut new_body = None;
    let mut downgrade = http10;
    if http10 && is_chunked(&lines) {
        match dechunk(&lines, body) {
            Ok((b, trailers)) => {
                lines.lines.retain(|l| {
                    !HeadLines::name(l)
                        .trim_ascii()
                        .eq_ignore_ascii_case(b"transfer-encoding")
                });
                let mut n = format!("body de-chunked ({} bytes)", b.len());
                if trailers {
                    n.push_str(", trailers dropped");
                }
                out.notes.push(n);
                new_body = Some(b);
            }
            Err(why) => {
                out.notes.push(format!("kept HTTP/1.1: {why}"));
                downgrade = false;
            }
        }
    }
    if downgrade {
        let start = &lines.lines[0];
        let new = match direction {
            Direction::Request => match start.iter().rposition(|b| *b == b' ') {
                Some(i) if start[i + 1..] != *b"HTTP/1.0" => {
                    Some([&start[..=i], b"HTTP/1.0".as_slice()].concat())
                }
                _ => None,
            },
            Direction::Response => match start.iter().position(|b| *b == b' ') {
                Some(i) if start[..i] != *b"HTTP/1.0" => {
                    Some([b"HTTP/1.0".as_slice(), &start[i..]].concat())
                }
                _ => None,
            },
        };
        if let Some(new) = new {
            lines.lines[0] = new;
            out.notes.push("sent as HTTP/1.0".into());
        }
    }
    // `Connection: close`, keeping the other hop-by-hop names it lists.
    let conn = tokens(&lines, b"connection");
    let has_close = conn.iter().any(|t| t.eq_ignore_ascii_case("close"));
    let rest: Vec<&String> = conn
        .iter()
        .filter(|t| !t.eq_ignore_ascii_case("close") && !t.eq_ignore_ascii_case("keep-alive"))
        .collect();
    let keep_alive_header = !values(&lines, b"keep-alive").is_empty();
    if !has_close || rest.len() + 1 != conn.len() || keep_alive_header {
        let mut kept = Vec::with_capacity(lines.lines.len() + 1);
        let mut dropping = false;
        for (i, l) in lines.lines.iter().enumerate() {
            if i > 0 && matches!(l.first(), Some(b' ' | b'\t')) {
                // A folded continuation belongs to the line before it.
                if !dropping {
                    kept.push(l.clone());
                }
                continue;
            }
            let n = HeadLines::name(l).trim_ascii();
            dropping = i > 0
                && (n.eq_ignore_ascii_case(b"connection") || n.eq_ignore_ascii_case(b"keep-alive"));
            if !dropping {
                kept.push(l.clone());
            }
        }
        let mut value = String::from("close");
        for t in rest {
            value.push_str(", ");
            value.push_str(t);
        }
        kept.push(format!("Connection: {value}").into_bytes());
        lines.lines = kept;
        out.notes.push("Connection: close".into());
    }
    if out.notes.iter().all(|n| n.starts_with("kept ")) {
        // Nothing changed (a note may still say why nothing could).
        return Forced {
            notes: out.notes,
            ..Forced::default()
        };
    }
    let mut rendered = lines.render();
    if let Some(b) = &new_body {
        rendered = set_content_length(&rendered, b.len());
        if b.is_empty() && direction == Direction::Response {
            // An empty body still needs its length, or the client reads to close.
            let mut l = HeadLines::parse(&rendered);
            if values(&l, b"content-length").is_empty() {
                l.lines.push(b"Content-Length: 0".to_vec());
                rendered = l.render();
            }
        }
    }
    out.head = Some(rendered);
    out.body = new_body;
    out
}

/// The body of a `Transfer-Encoding: chunked` message, and whether it had
/// trailers. Only plain `chunked` is undone.
fn dechunk(lines: &HeadLines, body: Option<&[u8]>) -> Result<(Vec<u8>, bool), String> {
    let te = tokens(lines, b"transfer-encoding");
    if te.len() != 1 || !te[0].eq_ignore_ascii_case("chunked") {
        return Err(format!("transfer coding {} is not undone", te.join(", ")));
    }
    let Some(raw) = body else {
        return Err("the chunked body was not buffered (over the 10 MiB limit)".into());
    };
    let mut dec = BodyDecoder::new(Framing::Chunked);
    let mut out = Vec::new();
    let consumed = match dec.feed(raw, Some(&mut out)) {
        Ok(p) if p.done => p.consumed,
        Ok(_) => return Err("the chunked body ends before its last chunk".into()),
        Err(e) => return Err(format!("the chunked body is invalid: {e}")),
    };
    // Without trailers the line before the final empty line is the last
    // chunk's size line (`0`, perhaps with extensions).
    let lines: Vec<&[u8]> = raw[..consumed]
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .collect();
    let last = lines
        .iter()
        .rev()
        .find(|l| !l.is_empty())
        .copied()
        .unwrap_or_default();
    let size = last
        .split(|b| *b == b';')
        .next()
        .unwrap_or_default()
        .trim_ascii();
    let trailers = size.is_empty() || !size.iter().all(|b| *b == b'0');
    Ok((out, trailers))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(head: &str, body: Option<&str>, d: Direction, http10: bool) -> (String, String, String) {
        let r = force(head.as_bytes(), body.map(str::as_bytes), d, http10);
        (
            r.head
                .map(|h| String::from_utf8(h).unwrap())
                .unwrap_or_default(),
            r.body
                .map(|b| String::from_utf8(b).unwrap())
                .unwrap_or_default(),
            r.notes.join("; "),
        )
    }

    #[test]
    fn requests_are_downgraded_and_closed() {
        let (h, b, n) = f(
            "GET /a HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, TE\r\nKeep-Alive: 5\r\nTE: trailers\r\n\r\n",
            None,
            Direction::Request,
            true,
        );
        assert_eq!(
            h,
            "GET /a HTTP/1.0\r\nHost: x\r\nTE: trailers\r\nConnection: close, TE\r\n\r\n"
        );
        assert!(b.is_empty());
        assert_eq!(n, "sent as HTTP/1.0; Connection: close");
    }

    #[test]
    fn close_only_keeps_the_version_and_an_already_closed_head_is_left() {
        let (h, _, n) = f(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n",
            None,
            Direction::Response,
            false,
        );
        assert_eq!(
            h,
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(n, "Connection: close");
        let r = force(
            b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\n",
            None,
            Direction::Response,
            true,
        );
        assert!(r.head.is_none() && r.notes.is_empty());
    }

    #[test]
    fn chunked_bodies_are_sent_with_a_length() {
        let (h, b, n) = f(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            Some("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"),
            Direction::Response,
            true,
        );
        assert_eq!(
            h,
            "HTTP/1.0 200 OK\r\nConnection: close\r\nContent-Length: 11\r\n\r\n"
        );
        assert_eq!(b, "hello world");
        assert!(
            n.starts_with("body de-chunked (11 bytes); sent as HTTP/1.0"),
            "{n}"
        );

        let (h, b, n) = f(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            Some("0\r\nX-T: 1\r\n\r\n"),
            Direction::Response,
            true,
        );
        assert!(h.contains("Content-Length: 0\r\n"), "{h}");
        assert!(b.is_empty());
        assert!(n.contains("trailers dropped"), "{n}");

        let (h, b, _) = f(
            "POST /f HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n",
            Some("3\r\na=1\r\n0\r\n\r\n"),
            Direction::Request,
            true,
        );
        assert_eq!(
            h,
            "POST /f HTTP/1.0\r\nHost: x\r\nConnection: close\r\nContent-Length: 3\r\n\r\n"
        );
        assert_eq!(b, "a=1");
    }

    #[test]
    fn a_body_that_cannot_be_dechunked_keeps_http_1_1_but_still_closes() {
        let (h, b, n) = f(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            Some("0\r\n\r\n"),
            Direction::Response,
            true,
        );
        assert!(
            h.starts_with("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n"),
            "{h}"
        );
        assert!(h.ends_with("Connection: close\r\n\r\n"));
        assert!(b.is_empty());
        assert!(
            n.starts_with("kept HTTP/1.1: transfer coding gzip, chunked"),
            "{n}"
        );

        let (_, _, n) = f(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            Some("5\r\nhel"),
            Direction::Response,
            true,
        );
        assert!(n.contains("ends before its last chunk"), "{n}");
    }

    #[test]
    fn folded_connection_lines_go_with_their_header() {
        let (h, _, _) = f(
            "GET / HTTP/1.1\r\nConnection: keep-alive,\r\n Foo\r\nX: 1\r\n\r\n",
            None,
            Direction::Request,
            false,
        );
        assert_eq!(
            h,
            "GET / HTTP/1.1\r\nX: 1\r\nConnection: close, Foo\r\n\r\n"
        );
    }
}
