//! The `Probe`: the one way an active rule talks to a target. Rules never do
//! I/O themselves; they hand raw request bytes to a `Probe` and get a
//! [`Response`] back. The engine's probe sends through
//! `oxytalon_replay::send` with the scope-checked connector, so scope is
//! enforced after DNS and nothing leaves that path. Tests use [`FakeProbe`].

use std::future::Future;
use std::pin::Pin;
use std::sync::OnceLock;
use std::time::Duration;

/// A future a rule awaits; boxed so [`Probe`] stays object-safe without a
/// proc-macro dependency.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Why a probe did not get an answer from the target.
#[derive(Debug, Clone)]
pub enum ProbeError {
    /// Scope refused the request after DNS resolution. Nothing was sent.
    OutOfScope(String),
    /// A connection error, timeout, or a request that could not be built.
    Failed(String),
}

impl ProbeError {
    pub fn message(&self) -> &str {
        match self {
            ProbeError::OutOfScope(m) | ProbeError::Failed(m) => m,
        }
    }

    pub fn is_out_of_scope(&self) -> bool {
        matches!(self, ProbeError::OutOfScope(_))
    }
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::OutOfScope(m) => write!(f, "out of scope: {m}"),
            ProbeError::Failed(m) => write!(f, "{m}"),
        }
    }
}

/// A response a probe received. Bodies are already decoded (content and
/// transfer codings undone by the engine before the rule sees them).
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    /// The status line, e.g. `HTTP/1.1 200 OK`.
    pub status_line: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub duration: Duration,
    /// The request exactly as sent.
    pub request: Vec<u8>,
    /// The raw response bytes (head + body as received).
    pub raw: Vec<u8>,
    /// The history flow this exchange was recorded as, when the engine recorded
    /// it. `None` in tests and before recording.
    pub flow_id: Option<i64>,
    text: OnceLock<String>,
}

impl Response {
    /// Build a response from its parts.
    pub fn new(status: u16, headers: Vec<(String, String)>, body: Vec<u8>) -> Self {
        Self {
            status,
            status_line: format!("HTTP/1.1 {status}"),
            headers,
            body,
            duration: Duration::ZERO,
            request: Vec::new(),
            raw: Vec::new(),
            flow_id: None,
            text: OnceLock::new(),
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The response head as text (status line and headers).
    pub fn head_text(&self) -> String {
        let mut s = self.status_line.clone();
        s.push_str("\r\n");
        for (k, v) in &self.headers {
            s.push_str(&format!("{k}: {v}\r\n"));
        }
        s.push_str("\r\n");
        s
    }

    /// Decoded body as lossy UTF-8 text (cached).
    pub fn body_str(&self) -> &str {
        self.text
            .get_or_init(|| String::from_utf8_lossy(&self.body).into_owned())
    }

    pub fn content_type(&self) -> String {
        self.header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase()
    }

    /// Whether the evidence is in the head or the decoded body.
    pub fn shows(&self, evidence: &str) -> bool {
        !evidence.is_empty()
            && (self.head_text().contains(evidence) || self.body_str().contains(evidence))
    }
}

/// Something a rule can send requests through. One method, plus a cancellation
/// hook the engine wires to the job's cancel/deadline.
pub trait Probe: Send + Sync {
    /// Send `raw` to the target this probe is bound to and capture the response.
    fn send<'a>(&'a self, raw: &'a [u8]) -> BoxFuture<'a, Result<Response, ProbeError>>;

    /// Send `raw`, allowing at least `at_least` for the response before giving
    /// up. A time-based rule asks a server to pause for a chosen delay, so its
    /// probe must wait longer than that delay plus a normal response time —
    /// otherwise the deliberate pause is read as a connection timeout and the
    /// finding is lost. The default ignores `at_least` (a fake probe answers at
    /// once); the engine's probe raises its read timeout to cover it.
    fn send_within<'a>(
        &'a self,
        raw: &'a [u8],
        at_least: Duration,
    ) -> BoxFuture<'a, Result<Response, ProbeError>> {
        let _ = at_least;
        self.send(raw)
    }

    /// True once the scan was asked to stop or ran out of time.
    fn stopped(&self) -> bool {
        false
    }
}

#[cfg(test)]
pub use fake::FakeProbe;

#[cfg(test)]
mod fake {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    type Answer = Box<dyn Fn(&[u8]) -> Result<Response, ProbeError> + Send + Sync>;

    /// A test probe: a closure answers each request, and every request sent is
    /// recorded so a test can assert on what went out.
    pub struct FakeProbe {
        answer: Answer,
        pub sent: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        count: AtomicUsize,
        stop: AtomicBool,
    }

    impl FakeProbe {
        pub fn new(
            answer: impl Fn(&[u8]) -> Result<Response, ProbeError> + Send + Sync + 'static,
        ) -> Self {
            Self {
                answer: Box::new(answer),
                sent: Arc::new(std::sync::Mutex::new(Vec::new())),
                count: AtomicUsize::new(0),
                stop: AtomicBool::new(false),
            }
        }

        /// How many requests were sent.
        pub fn count(&self) -> usize {
            self.count.load(Ordering::SeqCst)
        }

        /// The requests sent, as strings.
        pub fn sent_strings(&self) -> Vec<String> {
            self.sent
                .lock()
                .unwrap()
                .iter()
                .map(|r| String::from_utf8_lossy(r).into_owned())
                .collect()
        }

        pub fn stop(&self) {
            self.stop.store(true, Ordering::SeqCst);
        }
    }

    impl Probe for FakeProbe {
        fn send<'a>(&'a self, raw: &'a [u8]) -> BoxFuture<'a, Result<Response, ProbeError>> {
            self.count.fetch_add(1, Ordering::SeqCst);
            self.sent.lock().unwrap().push(raw.to_vec());
            let mut r = (self.answer)(raw);
            if let Ok(resp) = &mut r {
                resp.request = raw.to_vec();
            }
            Box::pin(async move { r })
        }

        fn stopped(&self) -> bool {
            self.stop.load(Ordering::SeqCst)
        }
    }
}
