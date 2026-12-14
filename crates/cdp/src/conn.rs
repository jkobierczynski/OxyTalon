//! A DevTools Protocol connection over a byte pipe: commands with ids,
//! their replies, and the events in between.
//!
//! Two plain threads move the bytes (the pipe ends are blocking files on
//! every platform), so the async side never blocks: [`Connection::call`]
//! sends a command and awaits its reply, [`Events::recv`] awaits the next
//! event. With flattened sessions (`Target.attachToTarget` with
//! `flatten: true`) one connection serves every page; commands and events
//! carry the page's `sessionId`.

use std::collections::HashMap;
use std::fmt;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use crate::framing::{self, Framer};

/// How long a command waits for its reply by default.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Events held for a reader that is not keeping up; later ones are dropped
/// and counted ([`Connection::events_dropped`]).
pub const MAX_QUEUED_EVENTS: usize = 100_000;

/// Why a command failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CdpError {
    /// The browser answered with an error.
    Protocol {
        method: String,
        code: i64,
        message: String,
    },
    /// A script the page ran threw (`Runtime.evaluate`).
    Script(String),
    /// The pipe is closed (the browser exited, or the connection was shut).
    Closed(String),
    /// No reply in time.
    Timeout { method: String, after: Duration },
}

impl fmt::Display for CdpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CdpError::Protocol {
                method,
                code,
                message,
            } => write!(f, "browser: {method}: {message} ({code})"),
            CdpError::Script(m) => write!(f, "browser: the page's script threw: {m}"),
            CdpError::Closed(why) => write!(f, "browser: DevTools pipe closed: {why}"),
            CdpError::Timeout { method, after } => write!(
                f,
                "browser: {method}: no reply within {} ms",
                after.as_millis()
            ),
        }
    }
}

impl std::error::Error for CdpError {}

impl From<CdpError> for oxytalon_model::Error {
    fn from(e: CdpError) -> Self {
        oxytalon_model::Error::internal(e.to_string())
    }
}

/// An event the browser sent.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub method: String,
    pub params: Value,
    /// The page (flattened session) it is about; `None` for the browser.
    pub session_id: Option<String>,
}

type Reply = Result<Value, CdpError>;

#[derive(Default)]
struct State {
    pending: HashMap<u64, (String, oneshot::Sender<Reply>)>,
    /// Set once the pipe is gone; every later call fails with it.
    closed: Option<String>,
}

struct Inner {
    out: Mutex<Option<std::sync::mpsc::Sender<Vec<u8>>>>,
    state: Mutex<State>,
    next: AtomicU64,
    dropped: AtomicU64,
}

impl Inner {
    fn close(&self, why: String) {
        let pending = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if st.closed.is_none() {
                st.closed = Some(why.clone());
            }
            std::mem::take(&mut st.pending)
        };
        for (_, (_, tx)) in pending {
            let _ = tx.send(Err(CdpError::Closed(why.clone())));
        }
        self.out.lock().unwrap_or_else(|p| p.into_inner()).take();
    }

    fn dispatch(&self, msg: &[u8], events: &mpsc::UnboundedSender<Event>, queued: &AtomicUsize) {
        let Ok(v) = serde_json::from_slice::<Value>(msg) else {
            return;
        };
        if let Some(id) = v.get("id").and_then(Value::as_u64) {
            let entry = self
                .state
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .pending
                .remove(&id);
            if let Some((method, tx)) = entry {
                let reply = match v.get("error") {
                    Some(e) => Err(CdpError::Protocol {
                        method,
                        code: e.get("code").and_then(Value::as_i64).unwrap_or(0),
                        message: e
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("error")
                            .to_string(),
                    }),
                    None => Ok(v.get("result").cloned().unwrap_or(Value::Null)),
                };
                let _ = tx.send(reply);
            }
            return;
        }
        let Some(method) = v.get("method").and_then(Value::as_str) else {
            return;
        };
        if queued.load(Ordering::Relaxed) >= MAX_QUEUED_EVENTS {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let ev = Event {
            method: method.to_string(),
            params: v.get("params").cloned().unwrap_or(Value::Null),
            session_id: v
                .get("sessionId")
                .and_then(Value::as_str)
                .map(str::to_string),
        };
        if events.send(ev).is_ok() {
            queued.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The command side of a connection. Cheap to clone.
#[derive(Clone)]
pub struct Connection {
    inner: Arc<Inner>,
}

/// The event side of a connection (one reader).
pub struct Events {
    rx: mpsc::UnboundedReceiver<Event>,
    queued: Arc<AtomicUsize>,
}

impl Events {
    /// The next event; `None` once the pipe is closed and every event read.
    pub async fn recv(&mut self) -> Option<Event> {
        let e = self.rx.recv().await;
        if e.is_some() {
            self.queued.fetch_sub(1, Ordering::Relaxed);
        }
        e
    }

    /// The next event if one is waiting.
    pub fn try_recv(&mut self) -> Option<Event> {
        let e = self.rx.try_recv().ok();
        if e.is_some() {
            self.queued.fetch_sub(1, Ordering::Relaxed);
        }
        e
    }
}

impl Connection {
    /// Start a connection over the two ends of a pipe: `read` gives the
    /// browser's messages, `write` takes ours.
    pub fn start<R, W>(read: R, write: W) -> (Connection, Events)
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let (out_tx, out_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let inner = Arc::new(Inner {
            out: Mutex::new(Some(out_tx)),
            state: Mutex::new(State::default()),
            next: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        });
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let queued = Arc::new(AtomicUsize::new(0));

        let w_inner = Arc::clone(&inner);
        std::thread::Builder::new()
            .name("oxytalon-cdp-write".into())
            .spawn(move || {
                let mut write = write;
                for msg in out_rx {
                    if let Err(e) = write.write_all(&msg).and_then(|()| write.flush()) {
                        w_inner.close(format!("write failed: {e}"));
                        break;
                    }
                }
                // Dropping `write` closes our end: the browser sees EOF.
            })
            .expect("spawn the DevTools writer thread");

        let r_inner = Arc::clone(&inner);
        let r_queued = Arc::clone(&queued);
        std::thread::Builder::new()
            .name("oxytalon-cdp-read".into())
            .spawn(move || {
                let mut read = read;
                let mut framer = Framer::default();
                let mut buf = vec![0u8; 64 << 10];
                let why = loop {
                    match read.read(&mut buf) {
                        Ok(0) => break "the browser closed it".to_string(),
                        Ok(n) => match framer.push(&buf[..n]) {
                            Ok(msgs) => {
                                for m in msgs {
                                    r_inner.dispatch(&m, &ev_tx, &r_queued);
                                }
                            }
                            Err(_) => {
                                break format!(
                                    "a message was larger than {} bytes",
                                    framing::MAX_MESSAGE
                                );
                            }
                        },
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => break format!("read failed: {e}"),
                    }
                };
                r_inner.close(why);
            })
            .expect("spawn the DevTools reader thread");

        (Connection { inner }, Events { rx: ev_rx, queued })
    }

    /// Send a browser-level command and await its result.
    pub async fn call(&self, method: &str, params: Value) -> Result<Value, CdpError> {
        self.call_in(None, method, params, DEFAULT_TIMEOUT).await
    }

    /// Send a command, to a page's session when `session` is given, and
    /// await its result for at most `timeout`.
    pub async fn call_in(
        &self,
        session: Option<&str>,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, CdpError> {
        let id = self.inner.next.fetch_add(1, Ordering::Relaxed) + 1;
        let mut msg = json!({ "id": id, "method": method, "params": params });
        if let Some(s) = session {
            msg["sessionId"] = Value::String(s.to_string());
        }
        let bytes = framing::frame(&serde_json::to_vec(&msg).unwrap_or_default());
        let (tx, rx) = oneshot::channel();
        {
            let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(why) = &st.closed {
                return Err(CdpError::Closed(why.clone()));
            }
            st.pending.insert(id, (method.to_string(), tx));
        }
        let sent = self
            .inner
            .out
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .is_some_and(|out| out.send(bytes).is_ok());
        if !sent {
            self.forget(id);
            return Err(CdpError::Closed(
                self.close_reason()
                    .unwrap_or_else(|| "the connection was shut".into()),
            ));
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(_)) => Err(CdpError::Closed("the connection was dropped".into())),
            Err(_) => {
                self.forget(id);
                Err(CdpError::Timeout {
                    method: method.to_string(),
                    after: timeout,
                })
            }
        }
    }

    fn forget(&self, id: u64) {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pending
            .remove(&id);
    }

    /// Stop sending: our end of the pipe is closed once queued commands are
    /// written, and pending and later calls fail.
    pub fn shutdown(&self) {
        self.inner.close("shut down by OxyTalon".into());
    }

    /// Why the connection is closed, if it is.
    pub fn close_reason(&self) -> Option<String> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .closed
            .clone()
    }

    pub fn is_closed(&self) -> bool {
        self.close_reason().is_some()
    }

    /// Events dropped because the reader fell [`MAX_QUEUED_EVENTS`] behind.
    pub fn events_dropped(&self) -> u64 {
        self.inner.dropped.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};

    /// A fake browser on the other end of two pipes: answers each command
    /// with `answer(method, params)` and, for `Page.navigate`, first sends
    /// an event.
    fn fake(answer: fn(&str, &Value) -> Value) -> (Connection, Events) {
        let (from_us, to_browser) = std::io::pipe().unwrap();
        let (from_browser, to_us) = std::io::pipe().unwrap();
        std::thread::spawn(move || {
            let mut r = BufReader::new(from_us);
            let mut w = to_us;
            loop {
                let mut msg = Vec::new();
                if r.read_until(0, &mut msg).unwrap_or(0) == 0 {
                    break;
                }
                msg.pop();
                let v: Value = serde_json::from_slice(&msg).unwrap();
                let method = v["method"].as_str().unwrap().to_string();
                if method == "Quit" {
                    break;
                }
                if method == "Page.navigate" {
                    let ev = json!({"method": "Page.frameNavigated", "params": {"url": v["params"]["url"]}, "sessionId": v["sessionId"]});
                    w.write_all(&framing::frame(ev.to_string().as_bytes()))
                        .unwrap();
                }
                let mut reply = answer(&method, &v["params"]);
                if reply.get("id").is_none() {
                    reply["id"] = v["id"].clone();
                }
                w.write_all(&framing::frame(reply.to_string().as_bytes()))
                    .unwrap();
            }
        });
        Connection::start(from_browser, to_browser)
    }

    fn answer(method: &str, params: &Value) -> Value {
        match method {
            "Browser.getVersion" => json!({"result": {"product": "Fake/1"}}),
            "Page.navigate" => json!({"result": {"frameId": "F", "echo": params["url"]}}),
            _ => json!({"error": {"code": -32601, "message": format!("'{method}' wasn't found")}}),
        }
    }

    #[tokio::test]
    async fn replies_errors_and_events() {
        let (c, mut ev) = fake(answer);
        let v = c.call("Browser.getVersion", json!({})).await.unwrap();
        assert_eq!(v["product"], "Fake/1");
        let e = c.call("No.such", json!({})).await.unwrap_err();
        assert_eq!(
            e,
            CdpError::Protocol {
                method: "No.such".into(),
                code: -32601,
                message: "'No.such' wasn't found".into()
            }
        );
        let v = c
            .call_in(
                Some("S1"),
                "Page.navigate",
                json!({"url": "http://a.test/"}),
                DEFAULT_TIMEOUT,
            )
            .await
            .unwrap();
        assert_eq!(v["echo"], "http://a.test/");
        let e = ev.recv().await.unwrap();
        assert_eq!(e.method, "Page.frameNavigated");
        assert_eq!(e.session_id.as_deref(), Some("S1"));
        assert_eq!(e.params["url"], "http://a.test/");
        assert!(ev.try_recv().is_none());
    }

    #[tokio::test]
    async fn concurrent_calls_get_their_own_replies() {
        let (c, _ev) = fake(answer);
        let calls = (0..50).map(|i| {
            let c = c.clone();
            async move {
                let url = format!("http://a.test/{i}");
                let v = c
                    .call_in(
                        Some("S"),
                        "Page.navigate",
                        json!({ "url": url }),
                        DEFAULT_TIMEOUT,
                    )
                    .await
                    .unwrap();
                assert_eq!(v["echo"], url);
            }
        });
        let handles: Vec<_> = calls.map(tokio::spawn).collect();
        for h in handles {
            h.await.unwrap();
        }
    }

    #[tokio::test]
    async fn timeouts_and_a_closed_pipe_fail_calls() {
        fn silent(method: &str, _: &Value) -> Value {
            if method == "Slow" {
                // An answer to some other id: the call never gets one.
                json!({"result": {}, "id": 999_999})
            } else {
                answer(method, &Value::Null)
            }
        }
        let (c, mut ev) = fake(silent);
        let e = c
            .call_in(None, "Slow", json!({}), Duration::from_millis(100))
            .await
            .unwrap_err();
        assert!(matches!(e, CdpError::Timeout { .. }), "{e:?}");
        // The fake browser exits: pending and later calls fail as closed.
        let quit = c.call_in(None, "Quit", json!({}), Duration::from_secs(10));
        assert!(matches!(quit.await, Err(CdpError::Closed(_))));
        assert!(c.is_closed());
        assert!(matches!(
            c.call("Browser.getVersion", json!({})).await,
            Err(CdpError::Closed(_))
        ));
        assert!(ev.recv().await.is_none());
    }

    #[tokio::test]
    async fn shutdown_closes_our_end() {
        let (c, _ev) = fake(answer);
        c.call("Browser.getVersion", json!({})).await.unwrap();
        c.shutdown();
        assert!(matches!(
            c.call("Browser.getVersion", json!({})).await,
            Err(CdpError::Closed(why)) if why.contains("shut down")
        ));
    }
}
