//! The name search: which of a list of names changes an endpoint's answer.
//!
//! A [`Search`] knows nothing about where a name goes (query, header,
//! cookie, ...). It hands out [`Ask`]s, each a list of `(name, value)`
//! pairs to add to the request (empty for the unchanged request), and
//! judges the [`Observation`] that came back. The caller builds and sends
//! the request.
//!
//! Order of work:
//! 1. **Baseline**: the request unchanged.
//! 2. **Controls**: two requests with a full batch of random names. They
//!    must answer alike (else the endpoint is unstable and left), and like
//!    the baseline (else the batch is halved and the controls run again;
//!    at one name the endpoint rejects any unknown name and is left).
//!    They also say what varies on its own (headers that come and go, a
//!    body that is not byte-identical) and whether the endpoint echoes
//!    unknown names or values back.
//! 3. **Batches** of names, each with a random canary value. A canary
//!    found in the answer names its input at once (reflection). A batch
//!    whose answer differs from the controls is cut in halves until one
//!    name is left.
//! 4. **Confirm**: that name alone, twice, with fresh values. It is kept
//!    only when both answers differ too.
//! 5. **Value passes**: the names not found, again with each fixed value
//!    (`1` by default), after one control with random names and that value.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use oxytalon_compare::Masker;
use oxytalon_compare::mask::DYNAMIC_HEADERS;
use serde::{Deserialize, Serialize};

/// Response headers that only say how the body is framed or the connection
/// kept: a longer request can flip an answer from `Content-Length` to
/// chunked without the input meaning anything, so they are never a signal.
pub const FRAMING_HEADERS: &[&str] = &["transfer-encoding", "connection", "keep-alive"];

/// Word similarity at or above which two bodies count as alike, where
/// byte-identical bodies cannot be expected.
pub const SIMILARITY: f64 = 0.9;
/// Body bytes compared.
const COMPARE_BODY: usize = 64 << 10;
/// Length of a random canary value (after its `oxt` prefix).
const CANARY_LEN: usize = 9;
/// Length of a random control name.
const CONTROL_NAME_LEN: usize = 10;
/// Confirmations a single name needs.
const CONFIRMS: u8 = 2;

/// What came back. `status: None`: no response (refused, failed).
#[derive(Debug, Clone, Copy)]
pub struct Observation<'a> {
    pub status: Option<u16>,
    /// Response headers, as received.
    pub headers: &'a [(String, String)],
    /// Decoded body.
    pub body: &'a [u8],
}

/// How much one request may carry, and how many requests a search may make.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Names per request.
    pub max_names: usize,
    /// Bytes of names and values per request (each pair counts its name,
    /// its value and two bytes).
    pub max_bytes: usize,
    /// Requests in all.
    pub max_requests: usize,
}

/// Why a name counts as found.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Signal {
    /// Its value came back in the body or a header.
    Reflected { in_headers: bool },
    /// The status changed (`from` is the controls' status).
    Status { from: u16, to: u16 },
    /// Response headers appeared or went away.
    Headers {
        added: Vec<String>,
        removed: Vec<String>,
    },
    /// The body changed.
    Body,
}

impl Signal {
    pub fn as_str(&self) -> &'static str {
        match self {
            Signal::Reflected { .. } => "reflected",
            Signal::Status { .. } => "status",
            Signal::Headers { .. } => "headers",
            Signal::Body => "body",
        }
    }

    /// One line on what `name` does.
    pub fn reason(&self, name: &str) -> String {
        match self {
            Signal::Reflected { in_headers: false } => {
                format!("the value of {name} is reflected in the response body")
            }
            Signal::Reflected { in_headers: true } => {
                format!("the value of {name} is reflected in the response headers")
            }
            Signal::Status { from, to } => {
                format!("{name} changes the status from {from} to {to}")
            }
            Signal::Headers { added, removed } => {
                let mut parts = Vec::new();
                if !added.is_empty() {
                    parts.push(format!("adds the response header {}", added.join(", ")));
                }
                if !removed.is_empty() {
                    parts.push(format!(
                        "removes the response header {}",
                        removed.join(", ")
                    ));
                }
                format!("{name} {}", parts.join(" and "))
            }
            Signal::Body => format!("{name} changes the response body"),
        }
    }
}

/// A name found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hit {
    pub name: String,
    /// The value it was sent with when the signal was seen.
    pub value: String,
    pub signal: Signal,
    pub reason: String,
    /// The [`Ask`] whose answer shows it.
    pub ask: u64,
}

/// What an [`Ask`] is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AskKind {
    Baseline,
    Control,
    Batch,
    Confirm,
}

impl AskKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AskKind::Baseline => "baseline",
            AskKind::Control => "control",
            AskKind::Batch => "batch",
            AskKind::Confirm => "confirm",
        }
    }
}

/// A request to make: the base request with these pairs added.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    /// Pass it back to [`Search::record`].
    pub id: u64,
    pub kind: AskKind,
    pub pairs: Vec<(String, String)>,
}

impl Ask {
    /// A short label: the name, or the batch's size and first name.
    pub fn label(&self) -> String {
        match (self.kind, self.pairs.as_slice()) {
            (AskKind::Baseline, _) => "baseline".into(),
            (AskKind::Control, p) => format!("control ({} random names)", p.len()),
            (_, [(n, _)]) => n.clone(),
            (_, p) => format!(
                "{} names ({}…)",
                p.len(),
                p.first().map_or("", |(n, _)| n.as_str())
            ),
        }
    }
}

/// What to do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    Ask(Ask),
    /// Nothing to send until an answer comes back.
    Wait,
    Done,
}

/// An answer kept as it came: status, headers, body.
type Raw = (Option<u16>, Vec<(String, String)>, Vec<u8>);

/// The comparable parts of an answer.
#[derive(Debug, Clone, PartialEq)]
struct Print {
    status: u16,
    headers: BTreeSet<String>,
    body: String,
}

#[derive(Debug, Clone)]
enum Flight {
    Baseline,
    Control {
        pairs: Vec<(String, String)>,
    },
    /// The control of a value pass.
    PassControl {
        pairs: Vec<(String, String)>,
    },
    Batch {
        pairs: Vec<(String, String)>,
    },
    Confirm {
        name: String,
        value: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Start,
    Baseline,
    Controls,
    PassControl,
    Running,
    Done,
}

#[derive(Debug, Clone)]
struct Confirming {
    signal: Signal,
    sent: u8,
    ok: u8,
    answered: u8,
    /// The last confirming ask and its value, for the hit's evidence.
    ask: u64,
    value: String,
}

/// Counts for a report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    pub requests: usize,
    pub names: usize,
    pub found: usize,
    /// Names that changed a batch but not their confirmations.
    pub flaky: usize,
    /// Names per request after the controls.
    pub batch: usize,
    /// The endpoint echoes unknown names or values.
    pub echoes: bool,
    /// Names that something in front of the endpoint refuses (see
    /// [`Search::blocked`]): not tested.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<String>,
    /// Why the search ended early, if it did.
    pub stopped: Option<String>,
}

/// The search for one list of names at one place in one request.
pub struct Search {
    limits: Limits,
    values: Vec<String>,
    masker: Masker,
    rng: u64,
    next_id: u64,
    phase: Phase,
    names: Vec<String>,
    /// Names still to batch in this pass.
    pending: VecDeque<String>,
    /// Batches to send: halves of a changed batch go first.
    queue: VecDeque<Vec<String>>,
    in_flight: HashMap<u64, Flight>,
    baseline: Option<Print>,
    /// The baseline answer, printed again once the controls say whether
    /// the endpoint echoes.
    baseline_raw: Option<Raw>,
    controls: Vec<Print>,
    reference: Option<Print>,
    /// Body equality can be expected (the controls were identical).
    exact: bool,
    /// Header names that came and went between the controls.
    noisy_headers: BTreeSet<String>,
    /// Unknown names or values are echoed: reflection says nothing and
    /// bodies are compared by similarity.
    echoes: bool,
    batch: usize,
    bytes: usize,
    /// 0: random canaries; `k`: `values[k - 1]`.
    pass: usize,
    found: HashSet<String>,
    confirming: HashMap<String, Confirming>,
    hits: Vec<Hit>,
    stats: Stats,
}

impl Search {
    /// Search `names` (repeats and empty names dropped). `values`: fixed
    /// values tried after the random pass. `seed` seeds the random names.
    pub fn new(names: Vec<String>, limits: Limits, values: Vec<String>, seed: u64) -> Search {
        let mut seen = HashSet::new();
        let names: Vec<String> = names
            .into_iter()
            .filter(|n| !n.is_empty() && seen.insert(n.clone()))
            .collect();
        let limits = Limits {
            max_names: limits.max_names.max(1),
            max_bytes: limits.max_bytes.max(32),
            max_requests: limits.max_requests,
        };
        Search {
            stats: Stats {
                names: names.len(),
                ..Stats::default()
            },
            pending: names.iter().cloned().collect(),
            names,
            batch: limits.max_names,
            bytes: limits.max_bytes,
            limits,
            values: values.into_iter().filter(|v| !v.is_empty()).collect(),
            masker: Masker::new(true, &[], &[]).expect("the built-in masks compile"),
            rng: seed | 1,
            next_id: 1,
            phase: Phase::Start,
            queue: VecDeque::new(),
            in_flight: HashMap::new(),
            baseline: None,
            baseline_raw: None,
            controls: Vec::new(),
            reference: None,
            exact: false,
            noisy_headers: BTreeSet::new(),
            echoes: false,
            pass: 0,
            found: HashSet::new(),
            confirming: HashMap::new(),
            hits: Vec::new(),
        }
    }

    pub fn hits(&self) -> &[Hit] {
        &self.hits
    }

    pub fn stats(&self) -> Stats {
        let mut s = self.stats.clone();
        s.found = self.hits.len();
        s.batch = self.batch;
        s.echoes = self.echoes;
        s
    }

    pub fn is_done(&self) -> bool {
        self.phase == Phase::Done && self.in_flight.is_empty()
    }

    /// Stop: [`Self::step`] sends nothing more.
    pub fn stop(&mut self, why: &str) {
        self.phase = Phase::Done;
        self.stats.stopped.get_or_insert_with(|| why.to_string());
    }

    fn random(&mut self, len: usize, digits: bool) -> String {
        const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let n = if digits { ALNUM.len() } else { 26 };
        (0..len)
            .map(|_| {
                // xorshift64
                self.rng ^= self.rng << 13;
                self.rng ^= self.rng >> 7;
                self.rng ^= self.rng << 17;
                ALNUM[(self.rng % n as u64) as usize] as char
            })
            .collect()
    }

    fn value(&mut self) -> String {
        match self.pass {
            0 => format!("oxt{}", self.random(CANARY_LEN, true)),
            k => self.values[k - 1].clone(),
        }
    }

    fn cost(name: &str, value: &str) -> usize {
        name.len() + value.len() + 2
    }

    fn random_pairs(&mut self) -> Vec<(String, String)> {
        let mut pairs = Vec::new();
        let mut bytes = 0;
        while pairs.len() < self.batch {
            let n = self.random(CONTROL_NAME_LEN, false);
            let v = self.value();
            let c = Self::cost(&n, &v);
            if !pairs.is_empty() && bytes + c > self.bytes {
                break;
            }
            bytes += c;
            pairs.push((n, v));
        }
        pairs
    }

    fn ask(&mut self, kind: AskKind, pairs: Vec<(String, String)>, flight: Flight) -> Next {
        let id = self.next_id;
        self.next_id += 1;
        self.stats.requests += 1;
        self.in_flight.insert(id, flight);
        Next::Ask(Ask { id, kind, pairs })
    }

    fn waiting(&self) -> Next {
        if self.in_flight.is_empty() {
            Next::Done
        } else {
            Next::Wait
        }
    }

    /// The next request, [`Next::Wait`] while answers are needed first,
    /// or [`Next::Done`].
    pub fn step(&mut self) -> Next {
        if self.phase == Phase::Done {
            return self.waiting();
        }
        if self.stats.requests >= self.limits.max_requests {
            self.stop(&format!(
                "request budget reached ({})",
                self.limits.max_requests
            ));
            return self.waiting();
        }
        match self.phase {
            Phase::Start => {
                if self.names.is_empty() {
                    self.phase = Phase::Done;
                    return Next::Done;
                }
                self.phase = Phase::Baseline;
                self.ask(AskKind::Baseline, Vec::new(), Flight::Baseline)
            }
            Phase::Baseline | Phase::PassControl => Next::Wait,
            Phase::Controls => {
                let sent = self
                    .in_flight
                    .values()
                    .filter(|f| matches!(f, Flight::Control { .. }))
                    .count()
                    + self.controls.len();
                if sent < 2 {
                    let pairs = self.random_pairs();
                    self.ask(AskKind::Control, pairs.clone(), Flight::Control { pairs })
                } else {
                    Next::Wait
                }
            }
            Phase::Running => self.step_running(),
            Phase::Done => self.waiting(),
        }
    }

    fn step_running(&mut self) -> Next {
        // Confirmations first: they finish what a batch started.
        let due = self
            .confirming
            .iter()
            .filter(|(_, c)| c.sent < CONFIRMS)
            .map(|(n, _)| n.clone())
            .min();
        if let Some(name) = due {
            let value = self.value();
            let id = self.next_id;
            if let Some(c) = self.confirming.get_mut(&name) {
                c.sent += 1;
                c.ask = id;
                c.value = value.clone();
            }
            return self.ask(
                AskKind::Confirm,
                vec![(name.clone(), value.clone())],
                Flight::Confirm { name, value },
            );
        }
        let batch = match self.queue.pop_front() {
            Some(b) => Some(b),
            None => self.take_batch(),
        };
        if let Some(names) = batch {
            let names: Vec<String> = names
                .into_iter()
                .filter(|n| !self.found.contains(n))
                .collect();
            let mut pairs = Vec::with_capacity(names.len());
            for n in names {
                let v = self.value();
                pairs.push((n, v));
            }
            if pairs.is_empty() {
                return self.step_running();
            }
            return self.ask(AskKind::Batch, pairs.clone(), Flight::Batch { pairs });
        }
        if !self.in_flight.is_empty() || !self.confirming.is_empty() {
            return Next::Wait;
        }
        // This pass is over: the next value, or done. Fixed values cannot
        // be told apart from echoes, so an echoing endpoint gets none.
        if self.pass < self.values.len() && !self.echoes {
            self.pass += 1;
            self.pending = self
                .names
                .iter()
                .filter(|n| !self.found.contains(*n))
                .cloned()
                .collect();
            if self.pending.is_empty() {
                self.phase = Phase::Done;
                return Next::Done;
            }
            self.phase = Phase::PassControl;
            let pairs = self.random_pairs();
            return self.ask(
                AskKind::Control,
                pairs.clone(),
                Flight::PassControl { pairs },
            );
        }
        self.phase = Phase::Done;
        Next::Done
    }

    /// The next batch of pending names, within the size limits.
    fn take_batch(&mut self) -> Option<Vec<String>> {
        let mut names = Vec::new();
        let mut bytes = 0;
        // Values are about as long as a canary.
        let vlen = match self.pass {
            0 => CANARY_LEN + 3,
            k => self.values[k - 1].len(),
        };
        while let Some(n) = self.pending.front() {
            if self.found.contains(n) {
                self.pending.pop_front();
                continue;
            }
            let c = n.len() + vlen + 2;
            if names.len() >= self.batch || (!names.is_empty() && bytes + c > self.bytes) {
                break;
            }
            bytes += c;
            names.push(self.pending.pop_front().expect("front"));
        }
        (!names.is_empty()).then_some(names)
    }

    fn print(&self, obs: &Observation<'_>, pairs: &[(String, String)]) -> Print {
        let headers = obs
            .headers
            .iter()
            .map(|(n, _)| n.to_ascii_lowercase())
            .filter(|n| {
                !DYNAMIC_HEADERS.contains(&n.as_str()) && !FRAMING_HEADERS.contains(&n.as_str())
            })
            .collect();
        let mut text =
            String::from_utf8_lossy(&obs.body[..obs.body.len().min(COMPARE_BODY)]).into_owned();
        for (n, v) in pairs {
            if v.len() >= 4 {
                text = text.replace(v.as_str(), "⟪value⟫");
            }
            if self.echoes && n.len() >= 4 {
                text = text.replace(n.as_str(), "⟪name⟫");
            }
        }
        let mut body = self.masker.mask(&text).text;
        if self.echoes {
            // Echoed names and values make a body grow with every name
            // sent: leave out every word that holds one.
            body = body
                .replace('<', " <")
                .replace('>', "> ")
                .split_whitespace()
                .filter(|w| !w.contains("⟪value⟫") && !w.contains("⟪name⟫"))
                .collect::<Vec<_>>()
                .join(" ");
        }
        Print {
            status: obs.status.unwrap_or(0),
            headers,
            body,
        }
    }

    fn alike(a: &str, b: &str) -> bool {
        if a == b {
            return true;
        }
        let (la, lb) = (a.len().max(1) as f64, b.len().max(1) as f64);
        if la / lb > 2.0 || lb / la > 2.0 {
            return false;
        }
        // A yes/no at the threshold, not the exact ratio: a word-multiset
        // bound then a capped word edit script, so an endpoint that echoes
        // into large pages cannot make one comparison run the full O(n²)
        // diff.
        oxytalon_compare::words::similar_at_least(a, b, SIMILARITY)
    }

    /// How `p` differs from `r`, if it does.
    fn differs(&self, p: &Print, r: &Print) -> Option<Signal> {
        if p.status != r.status {
            return Some(Signal::Status {
                from: r.status,
                to: p.status,
            });
        }
        let added: Vec<String> = p
            .headers
            .difference(&r.headers)
            .filter(|h| !self.noisy_headers.contains(*h))
            .cloned()
            .collect();
        let removed: Vec<String> = r
            .headers
            .difference(&p.headers)
            .filter(|h| !self.noisy_headers.contains(*h))
            .cloned()
            .collect();
        if !added.is_empty() || !removed.is_empty() {
            return Some(Signal::Headers { added, removed });
        }
        let changed = if self.exact && !self.echoes {
            p.body != r.body
        } else {
            !Self::alike(&p.body, &r.body)
        };
        changed.then_some(Signal::Body)
    }

    /// Where a value of `pairs` came back, if any: `(index, in_headers)`.
    fn reflected(obs: &Observation<'_>, pairs: &[(String, String)]) -> Vec<(usize, bool)> {
        let body = String::from_utf8_lossy(obs.body);
        pairs
            .iter()
            .enumerate()
            .filter(|(_, (_, v))| v.len() >= 8)
            .filter_map(|(i, (_, v))| {
                if body.contains(v.as_str()) {
                    Some((i, false))
                } else if obs.headers.iter().any(|(_, hv)| hv.contains(v.as_str())) {
                    Some((i, true))
                } else {
                    None
                }
            })
            .collect()
    }

    /// Whether a random name of `pairs` comes back.
    fn names_echoed(obs: &Observation<'_>, pairs: &[(String, String)]) -> bool {
        let body = String::from_utf8_lossy(obs.body);
        pairs.iter().any(|(n, _)| {
            body.contains(n.as_str()) || obs.headers.iter().any(|(_, hv)| hv.contains(n.as_str()))
        })
    }

    fn hit(&mut self, name: &str, value: &str, signal: Signal, ask: u64) {
        if !self.found.insert(name.to_string()) {
            return;
        }
        self.hits.push(Hit {
            name: name.to_string(),
            value: value.to_string(),
            reason: signal.reason(name),
            signal,
            ask,
        });
    }

    /// Record the answer to ask `id`; returns the names found by it.
    pub fn record(&mut self, id: u64, obs: &Observation<'_>) -> Vec<Hit> {
        let Some(flight) = self.in_flight.remove(&id) else {
            return Vec::new();
        };
        let before = self.hits.len();
        if obs.status.is_none() {
            match flight {
                Flight::Confirm { name, .. } => {
                    // A lost confirmation: the name is not confirmed.
                    if let Some(c) = self.confirming.get_mut(&name) {
                        c.answered += 1;
                    }
                    self.settle(&name);
                }
                Flight::Batch { .. } => {}
                _ => self.stop("no response to a baseline or control request"),
            }
            return self.hits[before..].to_vec();
        }
        match flight {
            Flight::Baseline => {
                self.baseline = Some(self.print(obs, &[]));
                self.baseline_raw = Some((
                    obs.status,
                    obs.headers.to_vec(),
                    obs.body[..obs.body.len().min(COMPARE_BODY)].to_vec(),
                ));
                self.phase = Phase::Controls;
            }
            Flight::Control { pairs } => {
                if !Self::reflected(obs, &pairs).is_empty() || Self::names_echoed(obs, &pairs) {
                    self.echoes = true;
                }
                let p = self.print(obs, &pairs);
                self.controls.push(p);
                if self.controls.len() == 2 {
                    self.judge_controls();
                }
            }
            Flight::PassControl { pairs } => {
                let p = self.print(obs, &pairs);
                let reference = self.reference.clone().expect("running");
                if self.differs(&p, &reference).is_some() {
                    // This value changes the answer whatever the name.
                    self.pending.clear();
                }
                self.phase = Phase::Running;
            }
            Flight::Batch { pairs } => self.judge_batch(id, obs, pairs),
            Flight::Confirm { name, value } => {
                let p = self.print(obs, &[(name.clone(), value)]);
                let reference = self.reference.clone().expect("running");
                let changed = self.differs(&p, &reference);
                if let Some(c) = self.confirming.get_mut(&name) {
                    c.answered += 1;
                    if let Some(s) = changed {
                        c.ok += 1;
                        // Keep the signal the confirmation saw.
                        if c.ok == 1 {
                            c.signal = s;
                        }
                    }
                }
                self.settle(&name);
            }
        }
        self.hits[before..].to_vec()
    }

    /// Ask `id` was refused by something in front of the endpoint (a web
    /// application firewall), so its answer says nothing about the endpoint.
    /// A refused batch is cut in halves, so that one name a filter dislikes
    /// does not take the others with it; a name refused by itself is left as
    /// not tested ([`Stats::blocked`]).
    pub fn blocked(&mut self, id: u64) {
        let Some(flight) = self.in_flight.remove(&id) else {
            return;
        };
        match flight {
            Flight::Baseline => self.stop("the request itself is blocked"),
            Flight::Control { .. } if self.batch > 1 => self.halve(),
            Flight::Control { .. } => self.stop("a request with any unknown name is blocked"),
            Flight::PassControl { .. } => {
                // This value is refused whatever the name.
                self.pending.clear();
                self.phase = Phase::Running;
            }
            Flight::Confirm { name, .. } => {
                self.confirming.remove(&name);
                self.leave(name);
            }
            Flight::Batch { pairs } => {
                let mut names: Vec<String> = pairs.into_iter().map(|(n, _)| n).collect();
                if names.len() == 1 {
                    self.leave(names.remove(0));
                } else {
                    let rest = names.split_off(names.len().div_ceil(2));
                    self.queue.push_front(rest);
                    self.queue.push_front(names);
                }
            }
        }
    }

    /// Try `name` no more: it cannot be tested.
    fn leave(&mut self, name: String) {
        if self.found.insert(name.clone()) {
            self.stats.blocked.push(name);
        }
    }

    /// Too many names at once, perhaps: run the controls with half as many.
    fn halve(&mut self) {
        self.batch = (self.batch / 2).max(1);
        self.bytes = (self.bytes / 2).max(32);
        self.controls.clear();
        // The other control of the larger size says nothing any more.
        self.in_flight
            .retain(|_, f| !matches!(f, Flight::Control { .. }));
        self.echoes = false;
        self.phase = Phase::Controls;
    }

    fn judge_controls(&mut self) {
        let (c0, c1) = (self.controls[0].clone(), self.controls[1].clone());
        // Header names that come and go on their own.
        self.noisy_headers = c0
            .headers
            .symmetric_difference(&c1.headers)
            .cloned()
            .collect();
        self.exact = c0.body == c1.body;
        if c0.status != c1.status || !Self::alike(&c0.body, &c1.body) {
            self.stop("unstable: two alike requests got different answers");
            return;
        }
        if self.echoes
            && let Some((status, headers, body)) = &self.baseline_raw
        {
            let obs = Observation {
                status: *status,
                headers,
                body,
            };
            self.baseline = Some(self.print(&obs, &[]));
        }
        let baseline = self.baseline.clone().expect("baseline first");
        if self.differs(&c0, &baseline).is_some() {
            if self.batch > 1 {
                self.halve();
            } else {
                self.stop("the endpoint answers any unknown name differently");
            }
            return;
        }
        self.reference = Some(c0);
        self.phase = Phase::Running;
    }

    fn judge_batch(&mut self, id: u64, obs: &Observation<'_>, pairs: Vec<(String, String)>) {
        if !self.echoes && self.pass == 0 {
            for (i, in_headers) in Self::reflected(obs, &pairs) {
                let (n, v) = pairs[i].clone();
                self.confirming.remove(&n);
                self.hit(&n, &v, Signal::Reflected { in_headers }, id);
            }
        }
        let p = self.print(obs, &pairs);
        let reference = self.reference.clone().expect("running");
        let Some(signal) = self.differs(&p, &reference) else {
            return;
        };
        let unresolved: Vec<String> = pairs
            .iter()
            .map(|(n, _)| n.clone())
            .filter(|n| !self.found.contains(n) && !self.confirming.contains_key(n))
            .collect();
        match unresolved.len() {
            0 => {}
            1 => {
                self.confirming.insert(
                    unresolved[0].clone(),
                    Confirming {
                        signal,
                        sent: 0,
                        ok: 0,
                        answered: 0,
                        ask: id,
                        value: String::new(),
                    },
                );
            }
            n => {
                let (a, b) = unresolved.split_at(n.div_ceil(2));
                self.queue.push_front(b.to_vec());
                self.queue.push_front(a.to_vec());
            }
        }
    }

    /// Decide a name once its confirmations are all answered.
    fn settle(&mut self, name: &str) {
        let Some(c) = self.confirming.get(name) else {
            return;
        };
        if c.answered < CONFIRMS {
            return;
        }
        let c = self.confirming.remove(name).expect("present");
        if c.ok >= CONFIRMS {
            self.hit(name, &c.value, c.signal, c.ask);
        } else {
            self.stats.flaky += 1;
        }
    }
}
