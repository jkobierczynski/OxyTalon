//! What the Dashboard lists besides jobs: the requests a person or an agent
//! had OxyTalon send outside any job (`ListSends`), each line a run of
//! requests of one tool to one host.

use std::collections::BTreeMap;
use std::sync::mpsc::{Receiver, TryRecvError};

use serde::Deserialize;

/// A run whose last request is this recent is still going on.
const SENDING_MS: i64 = 15_000;
/// How many flows a listing reads: the first, and after each "Load older".
const BUDGETS: [usize; 3] = [5_000, 20_000, 50_000];

/// A run as the daemon gives it (`oxytalon_store::SendRun`).
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Run {
    pub kind: String,
    pub actor: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub first_ms: i64,
    pub last_ms: i64,
    pub requests: u64,
    pub results: BTreeMap<String, u64>,
    pub labels: Vec<String>,
    pub identities: Vec<String>,
    pub last_method: String,
    pub last_path: String,
    pub query: String,
}

impl Run {
    pub fn is_live(&self, now_ms: i64) -> bool {
        now_ms - self.last_ms < SENDING_MS
    }

    fn count(&self, result: &str) -> u64 {
        self.results.get(result).copied().unwrap_or(0)
    }

    pub fn refused(&self) -> u64 {
        self.count("refused")
    }

    /// The State cell; the words are colored by [`super::dashboard`].
    pub fn state(&self, now_ms: i64) -> &'static str {
        if self.refused() == self.requests {
            "refused"
        } else if self.is_live(now_ms) {
            "sending"
        } else if self.refused() + self.count("error") == self.requests {
            "failed"
        } else {
            "sent"
        }
    }

    /// Host and port, the port left out where the scheme implies it.
    pub fn target(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match (self.scheme.as_str(), self.port) {
            ("http", 80) | ("https", 443) => host,
            (_, port) => format!("{host}:{port}"),
        }
    }

    /// The "Name / target" cell.
    pub fn name(&self) -> String {
        match self.labels.as_slice() {
            [] => self.target(),
            [one] => format!("{one} · {}", self.target()),
            [first, rest @ ..] => {
                format!("{first} and {} more · {}", rest.len(), self.target())
            }
        }
    }

    /// The results in one line: `2xx: 3, refused: 1`.
    pub fn results_line(&self) -> String {
        let mut out: Vec<String> = Vec::new();
        for (what, n) in &self.results {
            out.push(format!("{what}: {n}"));
        }
        out.join(", ")
    }

    /// What the name leaves out, for its hover text.
    pub fn details(&self) -> String {
        let mut out = vec![format!(
            "Last request: {} {}",
            self.last_method, self.last_path
        )];
        if self.labels.len() > 1 {
            out.push(format!("Names: {}", self.labels.join(", ")));
        }
        if !self.identities.is_empty() {
            out.push(format!("Sent as: {}", self.identities.join(", ")));
        }
        out.join("\n")
    }
}

/// How a run's tool reads in the Kind column.
pub fn kind_label(kind: &str) -> String {
    match kind {
        "access" => "access check".into(),
        "compare" => "compare identities".into(),
        "macro" => "session macro".into(),
        "session-check" => "session check".into(),
        "session-token" => "session token".into(),
        "workflow" => "workflow debug".into(),
        other => match other.strip_prefix("ext:") {
            Some(id) => format!("extension {id}"),
            None => other.replace(['_', '-'], " "),
        },
    }
}

type Answer = Receiver<Result<serde_json::Value, String>>;

#[derive(Default)]
pub struct Sends {
    pub runs: Vec<Run>,
    /// There are older ones than those listed.
    more: bool,
    /// Index into [`BUDGETS`].
    budget: usize,
    pub error: Option<String>,
    asked: Option<Answer>,
}

impl Sends {
    /// Whether to ask again: not while an answer is on its way.
    pub fn idle(&self) -> bool {
        self.asked.is_none()
    }

    pub fn request(&self) -> serde_json::Value {
        serde_json::json!({ "flows": BUDGETS[self.budget] })
    }

    pub fn ask(&mut self, answer: Answer) {
        self.asked = Some(answer);
    }

    pub fn poll(&mut self) {
        let Some(rx) = &self.asked else { return };
        match rx.try_recv() {
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => {}
            Ok(Err(e)) => self.error = Some(e),
            Ok(Ok(v)) => self.take(v),
        }
        self.asked = None;
    }

    fn take(&mut self, mut v: serde_json::Value) {
        match serde_json::from_value(v["runs"].take()) {
            Ok(runs) => {
                self.runs = runs;
                self.more = !v["next"].is_null();
                self.error = None;
            }
            Err(e) => self.error = Some(format!("the daemon's list of sends: {e}")),
        }
    }

    /// There are older sends and they can be listed here.
    pub fn can_load_older(&self) -> bool {
        self.more && self.budget + 1 < BUDGETS.len()
    }

    /// There are older sends than this list can hold.
    pub fn full(&self) -> bool {
        self.more && self.budget + 1 == BUDGETS.len()
    }

    /// Read further back from the next request on.
    pub fn load_older(&mut self) {
        if self.can_load_older() {
            self.budget += 1;
            self.asked = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run() -> Run {
        serde_json::from_value(serde_json::json!({
            "kind": "replay", "actor": "agent:claude", "scheme": "https", "host": "shop.test",
            "port": 443, "first_ms": 1_000, "last_ms": 50_000, "requests": 3,
            "results": {"2xx": 2, "refused": 1}, "labels": ["login", "cart"],
            "identities": ["alice"], "last_flow": 9, "last_method": "POST",
            "last_path": "/login", "query": "id=9"
        }))
        .unwrap()
    }

    #[test]
    fn a_run_reads_as_a_line() {
        let mut r = run();
        assert_eq!(r.name(), "login and 1 more · shop.test");
        assert_eq!(r.results_line(), "2xx: 2, refused: 1");
        assert!(r.details().contains("POST /login"));
        assert!(r.details().contains("alice"));
        r.port = 8443;
        r.labels.truncate(1);
        assert_eq!(r.name(), "login · shop.test:8443");
        r.host = "::1".into();
        r.labels.clear();
        assert_eq!(r.name(), "[::1]:8443");
    }

    #[test]
    fn a_run_is_live_shortly_after_its_last_request() {
        let mut r = run();
        assert_eq!(r.state(51_000), "sending");
        assert_eq!(r.state(500_000), "sent");
        r.results = [("error".to_string(), 3)].into();
        assert_eq!(r.state(500_000), "failed");
        // Nothing left this computer, however recent.
        r.results = [("refused".to_string(), 3)].into();
        assert_eq!(r.state(51_000), "refused");
    }

    #[test]
    fn kinds_have_names() {
        assert_eq!(kind_label("replay"), "replay");
        assert_eq!(kind_label("session-check"), "session check");
        assert_eq!(kind_label("ext:jwt"), "extension jwt");
    }

    #[test]
    fn older_sends_are_read_until_the_list_is_full() {
        let mut s = Sends::default();
        let page = |next: serde_json::Value| serde_json::json!({"runs": [], "next": next});
        s.take(page(serde_json::json!(5)));
        for flows in [20_000, 50_000] {
            assert!(s.can_load_older() && !s.full());
            s.load_older();
            assert_eq!(s.request()["flows"], flows);
        }
        assert!(!s.can_load_older() && s.full());
        s.take(page(serde_json::Value::Null));
        assert!(!s.full());
        // A list that cannot be read is said, and the one before stays.
        s.runs = vec![run()];
        s.take(serde_json::json!({"runs": "x"}));
        assert!(s.error.is_some() && s.runs.len() == 1);
    }
}
