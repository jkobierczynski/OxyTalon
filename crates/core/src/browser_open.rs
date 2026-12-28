//! Open a stored request or response in a browser, live: scripts run and
//! links work, unlike the Render tab's picture.
//!
//! A person asks for a link ([`Engine::open_in_browser_json`]). A browser
//! that uses the proxy follows it (`http://oxytalon/open/ID`, served by the
//! proxy to loopback clients only), is redirected to the address the message
//! belongs to, and the page load that follows there becomes the stored
//! message: a **request** is sent in place of the browser's own (with its
//! method, headers and body), a **response** is answered from the project,
//! so the target gets nothing. That happens once per visit of the link.
//!
//! It is ordinary proxied traffic from there on: scope is checked on the
//! connection and again on the result, the other stages run, and the flow is
//! recorded. What the opened page loads itself goes to the target as always.
//!
//! People only: a page that opens this way runs its scripts and may use the
//! person's own login.

use std::collections::VecDeque;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use oxytalon_http::capture::render_h2_head;
use oxytalon_http::{BodyDecoder, DecodeLimits, Framing};
use oxytalon_model::page_state::{PageAnswer, PageAsk};
use oxytalon_model::{Error, ErrorCode, HookEvent, HttpVersion, Origin, Scheme};
use oxytalon_proxy::pipeline::{HeadLines, parse_h2_head, set_content_length, split_raw};
use oxytalon_proxy::{
    BoxFuture, Direction, Interest, Message, OPEN_PATH, OpenLinks, Outcome, Stage, Verdict,
};
use oxytalon_store::SessionTarget;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Engine;
use crate::replay::{ReplaySource, full};

/// How long a link works.
const LINK_LIFE: Duration = Duration::from_secs(10 * 60);
/// How long after a visit the page load may come.
const ARMED: Duration = Duration::from_secs(15);
/// Most links kept; the oldest go first.
const MAX_LINKS: usize = 100;

/// `OpenInBrowser`: which message, by flow or by Replay session.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OpenReq {
    pub flow: Option<i64>,
    /// A Replay session's name or id: its saved request, or the response to
    /// its last send.
    pub replay: Option<String>,
    pub what: What,
    /// Whose cookies a request carries.
    pub cookies: Cookies,
    /// Only make the link: do not open it in a linked browser.
    pub link_only: bool,
    /// Do not use a browser that is open: the client starts one, because it
    /// must be isolated and those may not be.
    pub new_browser: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum What {
    #[default]
    Request,
    Response,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cookies {
    /// Those of the stored request.
    #[default]
    Request,
    /// Those the browser has for the page now.
    Browser,
}

/// What a page load becomes.
enum Show {
    Request { raw: Vec<u8>, cookies: Cookies },
    Response { head: Vec<u8>, body: Vec<u8> },
}

struct Link {
    id: String,
    made: Instant,
    url: String,
    scheme: Scheme,
    host: String,
    port: u16,
    /// What it shows, in words, for the flow's hook note.
    label: String,
    show: Show,
}

impl Link {
    fn is_for(&self, m: &Message) -> bool {
        self.scheme == m.scheme && self.port == m.port && self.host.eq_ignore_ascii_case(&m.host)
    }
}

/// The links given out, and those visited whose page load is still to come.
#[derive(Default)]
pub(crate) struct Opens {
    links: VecDeque<Arc<Link>>,
    armed: Vec<(Instant, Arc<Link>)>,
}

impl Opens {
    fn add(&mut self, link: Link) {
        self.links.retain(|l| l.made.elapsed() < LINK_LIFE);
        while self.links.len() >= MAX_LINKS {
            self.links.pop_front();
        }
        self.links.push_back(Arc::new(link));
    }

    fn visit(&mut self, id: &str) -> Option<String> {
        self.links.retain(|l| l.made.elapsed() < LINK_LIFE);
        let link = self.links.iter().find(|l| l.id == id)?.clone();
        self.armed
            .retain(|(at, l)| at.elapsed() < ARMED && l.id != link.id);
        self.armed.push((Instant::now(), link.clone()));
        Some(link.url.clone())
    }

    fn waits_for(&self, m: &Message) -> bool {
        self.armed
            .iter()
            .any(|(at, l)| at.elapsed() < ARMED && l.is_for(m))
    }

    /// The link visited last that `m` is the page load of; it is used up.
    fn take(&mut self, m: &Message) -> Option<Arc<Link>> {
        self.armed.retain(|(at, _)| at.elapsed() < ARMED);
        let i = self.armed.iter().rposition(|(_, l)| l.is_for(m))?;
        Some(self.armed.remove(i).1)
    }
}

/// The value of the first header `name` of a head, HTTP/1.x or rendered.
fn header<'a>(head: &'a HeadLines, name: &str) -> Option<&'a [u8]> {
    head.lines
        .iter()
        .find(|l| HeadLines::name(l).eq_ignore_ascii_case(name.as_bytes()))
        .and_then(|l| l.get(name.len() + 1..))
        .map(<[u8]>::trim_ascii)
}

/// Whether a browser asks for a page, and not for something in one.
/// `Sec-Fetch-Dest` says so on secure origins; elsewhere `Accept` does.
fn is_page_load(m: &Message) -> bool {
    if m.direction != Direction::Request || !m.method.eq_ignore_ascii_case("GET") {
        return false;
    }
    let head = HeadLines::parse(&m.head);
    match header(&head, "sec-fetch-dest") {
        Some(dest) => dest.eq_ignore_ascii_case(b"document"),
        None => header(&head, "accept")
            .is_some_and(|a| a.windows(9).any(|w| w.eq_ignore_ascii_case(b"text/html"))),
    }
}

/// Headers of one HTTP/1.x connection, which HTTP/2 does not have.
const CONNECTION_HEADERS: [&str; 7] = [
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
];

fn is_one_of(name: &[u8], of: &[&str]) -> bool {
    of.iter().any(|n| name.eq_ignore_ascii_case(n.as_bytes()))
}

fn dechunked(head: &HeadLines, body: Vec<u8>) -> Result<Vec<u8>, String> {
    let Some(te) = header(head, "transfer-encoding") else {
        return Ok(body);
    };
    if !te.eq_ignore_ascii_case(b"chunked") {
        return Err("its body has a transfer coding HTTP/2 cannot carry".into());
    }
    let mut out = Vec::new();
    match BodyDecoder::new(Framing::Chunked).feed(&body, Some(&mut out)) {
        Ok(p) if p.done => Ok(out),
        _ => Err("its chunked body is not complete".into()),
    }
}

/// An HTTP/1.x request as a rendered HTTP/2 head and its body.
fn to_h2(head: &[u8], body: Vec<u8>, scheme: Scheme) -> Result<(Vec<u8>, Vec<u8>), String> {
    let lines = HeadLines::parse(head);
    let start = lines.lines.first().ok_or("it has no request line")?;
    let mut words = start.split(|b| *b == b' ').filter(|w| !w.is_empty());
    let (Some(method), Some(target)) = (words.next(), words.next()) else {
        return Err("its request line has no method and target".into());
    };
    let body = dechunked(&lines, body)?;
    let mut pairs = vec![
        (b":method".to_vec(), method.to_vec()),
        (b":scheme".to_vec(), scheme.as_str().as_bytes().to_vec()),
        (
            b":authority".to_vec(),
            header(&lines, "host").unwrap_or_default().to_vec(),
        ),
        (b":path".to_vec(), target.to_vec()),
    ];
    for l in &lines.lines[1..] {
        let name = HeadLines::name(l);
        if name.is_empty() || name.len() == l.len() || is_one_of(name, &CONNECTION_HEADERS) {
            continue;
        }
        pairs.push((
            name.trim_ascii().to_ascii_lowercase(),
            l[name.len() + 1..].trim_ascii().to_vec(),
        ));
    }
    let head = render_h2_head(pairs.iter().map(|(n, v)| (&n[..], &v[..])));
    Ok((set_content_length(&head, body.len()), body))
}

/// A rendered HTTP/2 request as an HTTP/1.1 head.
fn to_h1(head: &[u8], body: &[u8]) -> Result<Vec<u8>, String> {
    let pairs = parse_h2_head(head)?;
    let pseudo = |n: &str| {
        pairs
            .iter()
            .find(|(k, _)| k == n.as_bytes())
            .map(|(_, v)| v.clone())
    };
    let line = |a: &[u8], b: &[u8]| [a, b": ", b].concat();
    let method = pseudo(":method").ok_or("it has no :method")?;
    let path = pseudo(":path").ok_or("it has no :path")?;
    let mut lines = vec![[&method[..], b" ", &path[..], b" HTTP/1.1"].concat()];
    if let Some(a) = pseudo(":authority") {
        lines.push(line(b"Host", &a));
    }
    for (n, v) in &pairs {
        if !n.starts_with(b":") {
            lines.push(line(n, v));
        }
    }
    let head = HeadLines { lines, crlf: true }.render();
    Ok(set_content_length(&head, body.len()))
}

/// The stored request `raw` as the message `m`, in the version `m` has.
/// Conditional headers go, since a `304` would show nothing.
fn request_as(
    raw: &[u8],
    cookies: Cookies,
    m: &Message,
) -> Result<(Vec<u8>, Vec<u8>, bool), String> {
    let (head, body) = split_raw(raw);
    let (head, body) = match (head.starts_with(b":"), m.is_h2()) {
        (true, false) => (to_h1(&head, &body)?, body),
        (false, true) => to_h2(&head, body, m.scheme)?,
        _ => (head, body),
    };
    let mut lines = HeadLines::parse(&head);
    let before = lines.lines.len();
    let conditional = ["if-none-match", "if-modified-since"];
    lines
        .lines
        .retain(|l| !is_one_of(HeadLines::name(l), &conditional));
    let unconditional = lines.lines.len() < before;
    if cookies == Cookies::Browser {
        let is_cookie = |l: &Vec<u8>| is_one_of(HeadLines::name(l), &["cookie"]);
        let own = HeadLines::parse(&m.head).lines;
        lines.lines.retain(|l| !is_cookie(l));
        lines.lines.extend(own.into_iter().filter(is_cookie));
    }
    if !unconditional && cookies == Cookies::Request {
        return Ok((head, body, false));
    }
    Ok((lines.render(), body, unconditional))
}

/// A head, a body, and what differs from the stored message.
type Shown = (Vec<u8>, Vec<u8>, Vec<String>);

/// A stored response as the HTTP/1.1 response the browser gets: its body
/// decoded, `Content-Length` to match. `Err` when there is no page in it.
fn response_as(head: &[u8], raw_body: &[u8], cut: bool) -> Result<Shown, String> {
    let mut notes = Vec::new();
    let decoded = oxytalon_http::decode_message(head, raw_body, cut, &DecodeLimits::default());
    let lines = HeadLines::parse(head);
    let (start, rest) = if head.starts_with(b":") {
        let status = header(&lines, ":status").ok_or("it has no :status")?;
        ([b"HTTP/1.1 ", status, b" "].concat(), &lines.lines[1..])
    } else {
        let first = lines.lines.first().ok_or("it has no status line")?;
        let after = first.iter().position(|b| *b == b' ');
        let after = after.ok_or("it has no status")?;
        ([b"HTTP/1.1", &first[after..]].concat(), &lines.lines[1..])
    };
    let status: u16 = std::str::from_utf8(&start[9..])
        .ok()
        .and_then(|s| s.trim_start().get(..3)?.parse().ok())
        .ok_or("its status is not a number")?;
    match status {
        304 => return Err("it is a 304 Not Modified, so there is no page in it".into()),
        100..=199 | 204 | 205 => {
            return Err(format!("it is a {status}, so there is no page in it"));
        }
        300..=399 => notes.push(format!(
            "the response is a {status}: the browser follows it to the target"
        )),
        _ => {}
    }
    if cut {
        notes.push("the body was cut when it was captured, so the page ends early".into());
    }
    let mut drop = vec![
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "trailer",
        "upgrade",
        "alt-svc",
    ];
    // A coding that could not be undone is left to the browser.
    if decoded.remaining.is_empty() {
        drop.push("content-encoding");
    }
    let mut out = vec![start];
    out.extend(
        rest.iter()
            .filter(|l| !is_one_of(HeadLines::name(l), &drop) && !l.starts_with(b":"))
            .cloned(),
    );
    out.push(format!("Content-Length: {}", decoded.body.len()).into_bytes());
    let head = HeadLines {
        lines: out,
        crlf: true,
    }
    .render();
    Ok((head, decoded.body, notes))
}

/// The proxy's stage: turns the page load after a visited link into the
/// stored message. First of all, so every other stage sees what is sent.
pub(crate) struct OpenStage(pub(crate) Weak<Engine>);

fn note(action: &str, detail: String) -> Option<HookEvent> {
    Some(HookEvent {
        stage: "browser_open".into(),
        action: action.into(),
        direction: Direction::Request.as_str().into(),
        actor: None,
        detail: Some(detail),
    })
}

impl Stage for OpenStage {
    fn name(&self) -> &'static str {
        "browser_open"
    }

    fn interest(&self, msg: &Message) -> Interest {
        let waits = |e: Arc<Engine>| e.opens().waits_for(msg);
        if msg.direction == Direction::Request
            && self.0.upgrade().is_some_and(waits)
            && is_page_load(msg)
        {
            Interest::Body
        } else {
            Interest::None
        }
    }

    fn process<'a>(&'a self, msg: &'a Message) -> BoxFuture<'a, Verdict> {
        let link = self.0.upgrade().and_then(|e| e.opens().take(msg));
        let verdict = link.map_or_else(Verdict::pass, |l| shown(&l, msg));
        Box::pin(std::future::ready(verdict))
    }
}

fn shown(link: &Link, msg: &Message) -> Verdict {
    match &link.show {
        Show::Response { head, body } => Verdict {
            outcome: Outcome::Respond {
                head: head.clone(),
                body: body.clone(),
            },
            event: note(
                "answered",
                format!("{}; nothing was sent to the target", link.label),
            ),
        },
        Show::Request { raw, cookies } => match request_as(raw, *cookies, msg) {
            Ok((head, body, unconditional)) => {
                let mut detail = format!("{} in place of the browser's own request", link.label);
                if *cookies == Cookies::Browser {
                    detail.push_str("; with the browser's cookies");
                }
                if unconditional {
                    detail.push_str("; without If-None-Match and If-Modified-Since");
                }
                Verdict {
                    outcome: Outcome::Replace {
                        head,
                        body: Some(body),
                    },
                    event: note("replaced", detail),
                }
            }
            // Never the browser's bare GET: it is not what was asked for.
            Err(why) => Verdict {
                outcome: Outcome::Drop {
                    reason: format!("OxyTalon could not send {}: {why}", link.label),
                },
                event: note("not_sent", why),
            },
        },
    }
}

/// The links as the proxy sees them.
pub(crate) struct Links(pub(crate) Weak<Engine>);

impl OpenLinks for Links {
    fn follow(&self, id: &str) -> Option<String> {
        let engine = self.0.upgrade()?;
        engine.require_module("browser").ok()?;
        engine.opens().visit(id)
    }
}

/// The address a request belongs to, as a browser takes it.
fn page_url(scheme: Scheme, host: &str, port: u16, raw: &[u8]) -> String {
    let lines = HeadLines::parse(&split_raw(raw).0);
    let target = if raw.starts_with(b":") {
        header(&lines, ":path").unwrap_or(b"/").to_vec()
    } else {
        let first = lines.lines.first().cloned().unwrap_or_default();
        let word = first.split(|b| *b == b' ').nth(1);
        word.unwrap_or(b"/").to_vec()
    };
    // Absolute form names the host once more; the target decides.
    let path = match target.windows(3).position(|w| w == b"://") {
        Some(i) if !target.starts_with(b"/") => {
            let rest = &target[i + 3..];
            let slash = rest.iter().position(|b| *b == b'/');
            slash.map_or(&b"/"[..], |s| &rest[s..])
        }
        _ if target.starts_with(b"/") => &target[..],
        _ => b"/",
    };
    let mut url = crate::workflows::origin_url(scheme.as_str(), host, port);
    for &b in path {
        match b {
            b'#' => url.push_str("%23"),
            _ if b.is_ascii_graphic() => url.push(char::from(b)),
            _ => url.push_str(&format!("%{b:02X}")),
        }
    }
    url
}

impl Engine {
    fn opens(&self) -> std::sync::MutexGuard<'_, Opens> {
        self.opens.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `OpenInBrowser`: a link that shows the message, opened in a linked
    /// browser when there is one (`opened`). Without one the client starts a
    /// browser with it, or a person pastes it into one that uses the proxy.
    pub async fn open_in_browser_json(&self, actor: &Origin, r: OpenReq) -> Result<Value, Error> {
        crate::agent::person_only(
            actor,
            oxytalon_model::Role::Tester,
            "open a message in a browser",
        )?;
        self.require_module("browser")?;
        let (link, mut notes) = self.open_link(&r)?;
        let (id, url) = (link.id.clone(), link.url.clone());
        let audit = json!({
            "flow": r.flow,
            "replay": r.replay,
            "what": match r.what { What::Request => "request", What::Response => "response" },
            "host": link.host,
            "port": link.port,
        });
        self.store()
            .append_audit(actor, "browser.open", &audit, "ok")?;
        self.opens().add(link);
        let link = format!("http://oxytalon{OPEN_PATH}{id}");
        let mut opened = Value::Null;
        // The browser linked last is the one in use.
        let last = self
            .linked_browsers()
            .pop()
            .filter(|_| !r.link_only && !r.new_browser);
        if let Some((number, name)) = last {
            match self
                .ask_browser(number, PageAsk::Open { url: link.clone() })
                .await
            {
                Ok(PageAnswer::Opened) => opened = json!({ "browser": number, "name": name }),
                Ok(_) => notes.push(format!("browser {number} gave another answer")),
                Err(e) => notes.push(format!("browser {number}: {}", e.message)),
            }
        }
        Ok(json!({
            "link": link,
            "url": url,
            "valid_minutes": LINK_LIFE.as_secs() / 60,
            "opened": opened,
            "notes": notes,
        }))
    }

    fn open_link(&self, r: &OpenReq) -> Result<(Link, Vec<String>), Error> {
        let mut notes = Vec::new();
        let (target, raw, response_of, what) = match (r.flow, &r.replay) {
            (Some(id), None) => {
                let (target, raw, _, _) = self.replay_source(ReplaySource::Flow(id))?;
                (target, raw, Some(id), format!("flow {id}"))
            }
            (None, Some(s)) => {
                let d = self.get_replay_session(s)?;
                let last = d.sends.last().map(|s| s.flow_id);
                let name = format!("Replay session {}", d.session.name);
                (d.session.target, d.session.request, last, name)
            }
            _ => return Err(Error::invalid("name a flow or a Replay session")),
        };
        let SessionTarget {
            mut scheme,
            mut host,
            mut port,
            http_version,
            ..
        } = target;
        let mut url = page_url(scheme, &host, port, &raw);
        let (show, label) = match r.what {
            What::Request => {
                let head = HeadLines::parse(&split_raw(&raw).0);
                if header(&head, "upgrade").is_some() {
                    return Err(Error::invalid(
                        "a WebSocket handshake is not a page a browser can open",
                    ));
                }
                if r.flow.is_some_and(|id| self.request_was_cut(id)) {
                    return Err(Error::invalid(
                        "the request's body was cut when it was captured, so it cannot be sent whole",
                    ));
                }
                (
                    Show::Request {
                        raw,
                        cookies: r.cookies,
                    },
                    format!("sent the request of {what}"),
                )
            }
            What::Response => {
                let no_page = |why: String| {
                    Error::invalid(format!("the response of {what} cannot be opened: {why}"))
                };
                let id = response_of.ok_or_else(|| no_page("it was not sent yet".into()))?;
                let reader = self.reader();
                let flow = reader.flow(id)?;
                let resp = flow
                    .response
                    .as_ref()
                    .ok_or_else(|| no_page("there is none".into()))?;
                let (head, body) = full(&reader, resp)?;
                let (head, body, more) =
                    response_as(&head, &body, resp.body_truncated).map_err(no_page)?;
                notes.extend(more);
                // The page's own address, also when the draft changed since.
                (scheme, host, port) = (flow.scheme, flow.host.clone(), flow.port);
                url = page_url(scheme, &host, port, &full(&reader, &flow.request)?.0);
                (
                    Show::Response { head, body },
                    format!("showed the stored response of flow {id}"),
                )
            }
        };
        if self.net_tx.borrow().passes_through(&host, port) {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "{host}:{port} is under TLS pass-through, so the proxy cannot change its traffic"
                ),
            ));
        }
        if http_version == HttpVersion::Http10 {
            notes.push("the request is HTTP/1.0; it is sent as it is".into());
        }
        let id: [u8; 16] = rand::random();
        Ok((
            Link {
                id: id.iter().map(|b| format!("{b:02x}")).collect(),
                made: Instant::now(),
                url,
                scheme,
                host,
                port,
                label,
                show,
            },
            notes,
        ))
    }

    fn request_was_cut(&self, flow: i64) -> bool {
        self.reader()
            .flow(flow)
            .is_ok_and(|f| f.request.body_truncated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(head: &str) -> Message {
        let h2 = head.starts_with(':');
        Message {
            direction: Direction::Request,
            version: if h2 {
                HttpVersion::Http2
            } else {
                HttpVersion::Http11
            },
            scheme: Scheme::Https,
            host: "a.test".into(),
            port: 443,
            ip: None,
            person: None,
            method: "GET".into(),
            target: "/".into(),
            request: None,
            head: head.as_bytes().to_vec(),
            body: Some(Vec::new()),
            request_hooks: Vec::new(),
            request_modified: false,
            handoff: Default::default(),
        }
    }

    const H1: &str =
        "GET / HTTP/1.1\r\nHost: a.test\r\nAccept: text/html,*/*\r\nCookie: b=2\r\n\r\n";
    const H2: &str = ":method: GET\r\n:scheme: https\r\n:authority: a.test\r\n:path: /\r\n\
                      cookie: b=2\r\nsec-fetch-dest: document\r\n\r\n";

    fn text(b: Vec<u8>) -> String {
        String::from_utf8(b).unwrap()
    }

    #[test]
    fn only_a_page_load_takes_the_message() {
        assert!(is_page_load(&load(H1)));
        assert!(is_page_load(&load(H2)));
        for other in [
            &H2.replace("document", "image"),
            &H2.replace("document", "iframe"),
            &H1.replace("text/html,*/*", "image/png"),
            "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n",
        ] {
            assert!(!is_page_load(&load(other)), "{other}");
        }
        let post = Message {
            method: "POST".into(),
            ..load(H1)
        };
        assert!(!is_page_load(&post));
    }

    #[test]
    fn requests_take_the_version_of_the_page_load() {
        let raw = b"POST /p?x=1 HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\nX-Up: 1\r\n\
                    Transfer-Encoding: chunked\r\nCookie: a=1\r\n\r\n3\r\na=b\r\n0\r\n\r\n";
        let (same, body, _) = request_as(raw, Cookies::Request, &load(H1)).unwrap();
        assert_eq!([same, body].concat(), raw);
        let (head, body, _) = request_as(raw, Cookies::Browser, &load(H2)).unwrap();
        assert_eq!(
            text(head),
            ":method: POST\r\n:scheme: https\r\n:authority: a.test\r\n:path: /p?x=1\r\n\
             x-up: 1\r\ncontent-length: 3\r\ncookie: b=2\r\n\r\n"
        );
        assert_eq!(body, b"a=b");
        let h2 = b":method: PUT\r\n:scheme: https\r\n:authority: a.test\r\n:path: /q\r\n\
                   if-none-match: \"e\"\r\nx-a: 1\r\n\r\nhello";
        let (head, body, changed) = request_as(h2, Cookies::Request, &load(H1)).unwrap();
        assert!(changed);
        assert_eq!(
            text(head),
            "PUT /q HTTP/1.1\r\nHost: a.test\r\nx-a: 1\r\nContent-Length: 5\r\n\r\n"
        );
        assert_eq!(body, b"hello");
        // What cannot be carried over is refused, not sent changed.
        let cut = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab";
        assert!(request_as(cut, Cookies::Request, &load(H2)).is_err());
    }

    #[test]
    fn responses_are_answered_decoded_with_their_length() {
        let chunked =
            b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\
                        Set-Cookie: s=1\r\n\r\n";
        let (head, body, notes) = response_as(chunked, b"3\r\n<p>\r\n0\r\n\r\n", false).unwrap();
        assert_eq!(
            text(head),
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: s=1\r\nContent-Length: 3\r\n\r\n"
        );
        assert_eq!((&body[..], notes.len()), (&b"<p>"[..], 0));
        let h2 = b":status: 404\r\ncontent-type: text/html\r\n\r\n";
        let (head, _, notes) = response_as(h2, b"no", true).unwrap();
        assert_eq!(
            text(head),
            "HTTP/1.1 404 \r\ncontent-type: text/html\r\nContent-Length: 2\r\n\r\n"
        );
        assert_eq!(notes.len(), 1);
        for none in ["304 Not Modified", "204 No Content"] {
            let head = format!("HTTP/1.1 {none}\r\n\r\n");
            assert!(response_as(head.as_bytes(), b"", false).is_err());
        }
    }

    #[test]
    fn addresses_cannot_end_a_header_line() {
        let u = |raw: &[u8]| page_url(Scheme::Https, "a.test", 443, raw);
        assert_eq!(
            u(b"GET /a?b=1#c HTTP/1.1\r\n\r\n"),
            "https://a.test:443/a?b=1%23c"
        );
        assert_eq!(
            u(b"GET http://z/x HTTP/1.1\r\n\r\n"),
            "https://a.test:443/x"
        );
        assert_eq!(
            u(b":method: GET\r\n:path: /\xff\r\n\r\n"),
            "https://a.test:443/%FF"
        );
        assert_eq!(u(b"OPTIONS * HTTP/1.1\r\n\r\n"), "https://a.test:443/");
    }
}
