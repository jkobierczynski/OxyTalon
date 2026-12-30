//! Cache-key analysis for one endpoint: is it cached, what is a safe cache
//! buster, and which inputs change the cached response for everyone (an
//! unkeyed input, i.e. web cache poisoning).
//!
//! Pure and bounded, like the rest of this crate: it hands out requests to
//! send ([`Cache::step`]) and takes their answers ([`Cache::record`]); the
//! engine does the I/O. Safety is built in: every probe carries its own
//! random cache buster, so a response it writes to the cache sits only at a
//! URL nobody else requests and expires with the cache's own TTL. The bare
//! URL is never written to.
//!
//! What it does, in order:
//! 1. **Is there a cache?** Two identical requests, plus the usual response
//!    headers (`Age`, `X-Cache`, `CF-Cache-Status`, `Cache-Control`, ...).
//! 2. **A cache buster.** A query parameter, then `Accept-Encoding`, then
//!    `Origin`: the first that the cache keys on (a changed value misses).
//! 3. **Keyed or unkeyed**, per input. With a fresh buster `B`: a request
//!    carrying the input with a canary writes the cache entry for `B`; a
//!    second request with `B` but not the input reads it back. If the canary
//!    (or the change the input made) comes back, the cache served a response
//!    shaped by an input it did not key on: the entry is poisonable.
//!
//! The inputs tested are those mining already found, plus the usual unkeyed
//! suspects (`X-Forwarded-Host` and friends).

use std::collections::HashSet;

use oxytalon_compare::Masker;
use oxytalon_compare::mask::DYNAMIC_HEADERS;
use serde::{Deserialize, Serialize};

use crate::request::{Location, Request};

/// Body bytes compared.
const COMPARE_BODY: usize = 64 << 10;
/// The prefix every canary and buster value carries, so a reflected one is
/// easy to find and never collides with real content.
const MARK: &str = "oxc";

/// Headers that often reach a cache key or the origin's output unkeyed.
/// Each takes a host-like or URL-like value that tends to be reflected (in
/// the body, a `Location`, or an absolute link).
const SUSPECTS: &[&str] = &[
    "X-Forwarded-Host",
    "X-Forwarded-Server",
    "X-Host",
    "X-Forwarded-Scheme",
    "X-Forwarded-Proto",
    "X-Original-URL",
    "X-Rewrite-URL",
    "X-Forwarded-Prefix",
];

/// Cache busters tried, in order. Each is (location, name); the value is a
/// fresh random token. A query parameter the page does not use is safest
/// (it never reaches the origin's logic); the header busters cover caches
/// that key on them through `Vary`.
fn buster_candidates() -> Vec<(Location, &'static str)> {
    vec![
        (Location::Query, "oxycb"),
        (Location::Header, "Accept-Encoding"),
        (Location::Header, "Origin"),
    ]
}

/// A request for the engine to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheProbe {
    /// Pass it back to [`Cache::record`].
    pub id: u64,
    pub raw: Vec<u8>,
    /// A short note for the flow's label.
    pub note: String,
}

/// The answer to a [`CacheProbe`]. `elapsed_ms` lets a hit be told from a
/// miss when no cache header does.
#[derive(Debug, Clone, Copy)]
pub struct CacheObs<'a> {
    pub status: Option<u16>,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
    pub elapsed_ms: u64,
}

/// What to do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheStep {
    Send(CacheProbe),
    /// Waiting for the answer to the probe already sent.
    Wait,
    Done,
}

/// An input the cache does not key on: a request carrying it changes the
/// response the cache then serves to everyone who shares the key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unkeyed {
    /// The input's location label (`header`, `query`, ...).
    pub location: String,
    pub name: String,
    /// The canary value sent.
    pub value: String,
    /// `reflected` (the canary came back in the cached body or a redirect),
    /// `header` (only in a response header), or `changed` (the input's
    /// effect, e.g. a status change, persisted without the input).
    pub signal: String,
    pub reason: String,
    /// The probe (the second request) that read the poisoned entry back.
    pub probe: u64,
}

/// The analysis result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheReport {
    pub cached: bool,
    /// Why it is (or is not) judged cached.
    pub cache_evidence: String,
    /// The buster in use (`query oxycb`, `header Accept-Encoding`), if any.
    pub buster: Option<String>,
    pub findings: Vec<Unkeyed>,
    /// Requests sent.
    pub requests: usize,
    /// Inputs not tested, because something in front of the endpoint refuses
    /// them (see [`Cache::refused`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused: Vec<String>,
    pub stopped: Option<String>,
}

/// An input to test, named by the mining step or a built-in suspect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub location: Location,
    pub name: String,
}

/// Where the state machine is.
enum Phase {
    /// Two identical requests to judge caching; `first` holds the first's print.
    Detect {
        first: Option<Print>,
    },
    /// Trying buster candidate `idx`; `first` is the print of its first value.
    Buster {
        idx: usize,
        sent: u8,
        first: Option<Print>,
    },
    /// Testing candidate `idx`; `step` 0 writes with the input, 1 reads back.
    Test {
        idx: usize,
        step: u8,
        canary: String,
        /// The buster value shared by the write and the read-back, so both
        /// address the same cache key.
        buster_val: String,
        /// The print of the write (step 0), to compare the read against.
        wrote: Option<Print>,
    },
    Done,
}

/// A masked view of a response, for comparing without dynamic noise.
#[derive(Clone, PartialEq, Eq)]
struct Print {
    status: u16,
    /// Header names present (minus dynamic ones), sorted.
    headers: Vec<String>,
    body: String,
}

/// Cache-key analysis of one endpoint.
pub struct Cache {
    request: Request,
    candidates: Vec<Candidate>,
    phase: Phase,
    report: CacheReport,
    masker: Masker,
    rng: u64,
    next_id: u64,
    /// The in-flight probe's id, and the buster value it carries.
    flight: Option<u64>,
    /// The baseline print (first detection response).
    baseline: Option<Print>,
    /// The chosen buster (location, name).
    buster: Option<(Location, String)>,
    max_requests: usize,
    tested: HashSet<String>,
}

impl Cache {
    /// Analyse the endpoint of `raw`. `found` are inputs mining already
    /// found here (tested first); the built-in suspects follow. `seed`
    /// seeds the random busters and canaries; `max_requests` caps it.
    pub fn new(
        raw: &[u8],
        found: &[Candidate],
        seed: u64,
        max_requests: usize,
    ) -> Result<Cache, String> {
        let request = Request::parse(raw)?;
        let mut candidates: Vec<Candidate> = Vec::new();
        let mut seen: HashSet<(String, String)> = HashSet::new();
        for c in found {
            if seen.insert((c.location.label(), c.name.to_ascii_lowercase())) {
                candidates.push(c.clone());
            }
        }
        for name in SUSPECTS {
            if seen.insert(("header".into(), name.to_ascii_lowercase())) {
                candidates.push(Candidate {
                    location: Location::Header,
                    name: (*name).to_string(),
                });
            }
        }
        Ok(Cache {
            request,
            candidates,
            phase: Phase::Detect { first: None },
            report: CacheReport::default(),
            masker: Masker::new(true, &[], &[]).expect("built-in masks compile"),
            rng: seed | 1,
            next_id: 1,
            flight: None,
            baseline: None,
            buster: None,
            max_requests: max_requests.max(2),
            tested: HashSet::new(),
        })
    }

    /// Test `candidate` alone again (no built-in suspects): a retest of
    /// an unkeyed input with fresh busters and canaries from `seed`.
    pub fn retest(
        raw: &[u8],
        candidate: Candidate,
        seed: u64,
        max_requests: usize,
    ) -> Result<Cache, String> {
        let mut c = Cache::new(raw, &[], seed, max_requests)?;
        c.candidates = vec![candidate];
        Ok(c)
    }

    pub fn report(&self) -> CacheReport {
        let mut r = self.report.clone();
        r.buster = self
            .buster
            .as_ref()
            .map(|(l, n)| format!("{} {n}", l.label()));
        r
    }

    /// The next request, or `Wait`/`Done`.
    pub fn step(&mut self) -> CacheStep {
        if self.flight.is_some() {
            return CacheStep::Wait;
        }
        if self.report.requests >= self.max_requests {
            self.report
                .stopped
                .get_or_insert_with(|| format!("request budget reached ({})", self.max_requests));
            self.phase = Phase::Done;
        }
        match &self.phase {
            Phase::Done => CacheStep::Done,
            Phase::Detect { .. } => {
                self.emit(self.request.with(&Location::Query, &[]), "cache: detect")
            }
            Phase::Buster { idx, .. } => {
                let (loc, name) = self.candidate_buster(*idx);
                let val = self.token();
                let raw = self.request.with(&loc, &[(name.clone(), val.clone())]);
                self.emit(raw, &format!("cache: buster {name}"))
            }
            Phase::Test {
                idx,
                step,
                canary,
                buster_val,
                ..
            } => {
                let (idx, step, canary, buster_val) =
                    (*idx, *step, canary.clone(), buster_val.clone());
                let c = self.candidates[idx].clone();
                let bname = self.buster.clone().expect("a buster is set before tests").1;
                let b = (bname, buster_val);
                let pairs = if step == 0 {
                    vec![b, (c.name.clone(), canary.clone())]
                } else {
                    vec![b]
                };
                // Group pairs by location: the buster and the input may
                // live in different places.
                let raw = self.with_pairs(&c.location, &pairs, &canary);
                let note = format!(
                    "cache: {} {} ({})",
                    c.location.label(),
                    c.name,
                    if step == 0 { "poison" } else { "read-back" }
                );
                self.emit(raw, &note)
            }
        }
    }

    /// Hand back the answer to the probe `step` returned.
    pub fn record(&mut self, id: u64, obs: &CacheObs<'_>) {
        if self.flight != Some(id) {
            return;
        }
        self.flight = None;
        let print = self.print(obs);
        let state = cache_state(obs);
        match &mut self.phase {
            Phase::Done => {}
            Phase::Detect { first } => {
                if first.is_none() {
                    *first = Some(print);
                } else {
                    let first = first.take();
                    self.baseline = first.clone();
                    let (cached, why) = detect(obs, state, first.as_ref(), &print);
                    self.report.cached = cached;
                    self.report.cache_evidence = why;
                    self.phase = if cached {
                        Phase::Buster {
                            idx: 0,
                            sent: 0,
                            first: None,
                        }
                    } else {
                        Phase::Done
                    };
                }
            }
            Phase::Buster { idx, sent, first } => {
                if *sent == 0 {
                    *sent = 1;
                    *first = Some(print);
                } else {
                    // Both values of this buster were misses (not served
                    // from the shared entry): the cache keys on it.
                    let works = state == State::Miss
                        || first.as_ref().is_some_and(|f| f != &print)
                        || self.baseline.as_ref().is_some_and(|b| b != &print);
                    let idx = *idx;
                    if works {
                        let (loc, name) = self.candidate_buster(idx);
                        self.buster = Some((loc, name.to_string()));
                        self.start_tests();
                    } else {
                        let next = idx + 1;
                        if next >= buster_candidates().len() {
                            self.report.stopped =
                                Some("no cache buster found; cannot test safely".into());
                            self.phase = Phase::Done;
                        } else {
                            self.phase = Phase::Buster {
                                idx: next,
                                sent: 0,
                                first: None,
                            };
                        }
                    }
                }
            }
            Phase::Test {
                idx,
                step,
                canary,
                wrote,
                ..
            } => {
                if *step == 0 {
                    *wrote = Some(print);
                    *step = 1;
                } else {
                    let idx = *idx;
                    let canary = canary.clone();
                    let wrote = wrote.take();
                    self.judge(idx, &canary, wrote.as_ref(), obs, id);
                    self.next_test(idx + 1);
                }
            }
        }
    }

    /// Probe `id` was refused by something in front of the endpoint (a web
    /// application firewall). A refusal that comes back from the cache is
    /// recorded like any answer, because everybody gets it then; otherwise
    /// the input is left as not tested ([`CacheReport::refused`]).
    pub fn refused(&mut self, id: u64, obs: &CacheObs<'_>) {
        if self.flight != Some(id) {
            return;
        }
        let Phase::Test { idx, step, .. } = &self.phase else {
            self.flight = None;
            self.report.stopped = Some("the endpoint's requests are refused".into());
            self.phase = Phase::Done;
            return;
        };
        let (idx, wrote) = (*idx, *step == 0);
        if wrote || cache_state(obs) != State::Hit {
            let c = &self.candidates[idx];
            let what = format!("{} {}", c.location.label(), c.name);
            if self.report.refused.last() != Some(&what) {
                self.report.refused.push(what);
            }
        }
        if wrote || cache_state(obs) == State::Hit {
            self.record(id, obs);
        } else {
            self.flight = None;
            self.next_test(idx + 1);
        }
    }

    // --- internals ---

    fn emit(&mut self, raw: Vec<u8>, note: &str) -> CacheStep {
        let id = self.next_id;
        self.next_id += 1;
        self.flight = Some(id);
        self.report.requests += 1;
        CacheStep::Send(CacheProbe {
            id,
            raw,
            note: note.to_string(),
        })
    }

    fn candidate_buster(&self, idx: usize) -> (Location, String) {
        let (loc, name) = buster_candidates()[idx].clone();
        (loc, name.to_string())
    }

    /// Build the request for a test step. The buster and the input can be
    /// in different locations, so apply them in turn.
    fn with_pairs(
        &self,
        input_loc: &Location,
        pairs: &[(String, String)],
        _canary: &str,
    ) -> Vec<u8> {
        let (bloc, _) = self.buster.clone().expect("buster set");
        // `pairs[0]` is always the buster; the rest (if any) is the input.
        let buster = &pairs[0..1];
        let base = self.request.with(&bloc, buster);
        if pairs.len() > 1 {
            // Re-parse so the input goes in on top of the buster.
            match Request::parse(&base) {
                Ok(r) => r.with(input_loc, &pairs[1..]),
                Err(_) => base,
            }
        } else {
            base
        }
    }

    fn start_tests(&mut self) {
        self.next_test(0);
    }

    fn next_test(&mut self, mut idx: usize) {
        while idx < self.candidates.len() {
            let (loc, name) = {
                let c = &self.candidates[idx];
                (c.location.clone(), c.name.clone())
            };
            // Headers and the few locations the base request supports.
            if loc.accepts(&name) && self.tested.insert(loc.label() + "\x1f" + &name) {
                let canary = self.canary(&loc, &name);
                let buster_val = self.token();
                self.phase = Phase::Test {
                    idx,
                    step: 0,
                    canary,
                    buster_val,
                    wrote: None,
                };
                return;
            }
            idx += 1;
        }
        self.phase = Phase::Done;
    }

    /// Decide whether input `idx` is unkeyed from the read-back response.
    fn judge(
        &mut self,
        idx: usize,
        canary: &str,
        wrote: Option<&Print>,
        read: &CacheObs<'_>,
        probe: u64,
    ) {
        let c = &self.candidates[idx];
        // The read-back carried neither the input nor the canary. If the
        // canary is in it, the cache served a response shaped by the input.
        let in_body = contains(&read.body[..read.body.len().min(COMPARE_BODY)], canary);
        let in_header = read.headers.iter().any(|(n, v)| {
            v.contains(canary) || (n.eq_ignore_ascii_case("location") && v.contains(canary))
        });
        let read_print = self.print(read);
        let changed = wrote.is_some_and(|w| {
            Some(w) != self.baseline.as_ref()
                && read_print == *w
                && read_print != *self.baseline.as_ref().unwrap_or(&read_print)
        });
        let (signal, reason) = if in_body {
            (
                "reflected",
                format!(
                    "the cache served the canary from {} {} to a request that did not send it",
                    c.location.label(),
                    c.name
                ),
            )
        } else if in_header {
            (
                "header",
                format!(
                    "{} {} reached a response header the cache then served to others",
                    c.location.label(),
                    c.name
                ),
            )
        } else if changed {
            (
                "changed",
                format!(
                    "the change from {} {} persisted in the cached response without it",
                    c.location.label(),
                    c.name
                ),
            )
        } else {
            return;
        };
        self.report.findings.push(Unkeyed {
            location: c.location.label(),
            name: c.name.clone(),
            value: canary.to_string(),
            signal: signal.to_string(),
            reason,
            probe,
        });
    }

    /// A canary value for a location: a bare token, or a host/URL for the
    /// header suspects that expect one.
    fn canary(&mut self, loc: &Location, name: &str) -> String {
        let t = self.token();
        match loc {
            Location::Header => {
                let lower = name.to_ascii_lowercase();
                if lower.contains("host") || lower.contains("server") {
                    format!("{t}.oxycache.example")
                } else if lower.contains("url")
                    || lower.contains("prefix")
                    || lower.contains("rewrite")
                {
                    format!("/{t}")
                } else if lower.contains("scheme") || lower.contains("proto") {
                    // Not token-reflectable; a plain token still shows a change.
                    t
                } else {
                    t
                }
            }
            _ => t,
        }
    }

    fn token(&mut self) -> String {
        let mut s = String::from(MARK);
        for _ in 0..10 {
            self.rng ^= self.rng << 13;
            self.rng ^= self.rng >> 7;
            self.rng ^= self.rng << 17;
            s.push(ALNUM[(self.rng % ALNUM.len() as u64) as usize] as char);
        }
        s
    }

    /// A masked print of a response, so comparisons ignore dynamic noise.
    fn print(&self, obs: &CacheObs<'_>) -> Print {
        let mut headers: Vec<String> = obs
            .headers
            .iter()
            .map(|(n, _)| n.to_ascii_lowercase())
            .filter(|n| !DYNAMIC_HEADERS.contains(&n.as_str()))
            .collect();
        headers.sort();
        headers.dedup();
        let text =
            String::from_utf8_lossy(&obs.body[..obs.body.len().min(COMPARE_BODY)]).into_owned();
        Print {
            status: obs.status.unwrap_or(0),
            headers,
            body: self.masker.mask(&text).text,
        }
    }
}

const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

fn contains(hay: &[u8], needle: &str) -> bool {
    let n = needle.as_bytes();
    !n.is_empty() && hay.windows(n.len()).any(|w| w == n)
}

/// A cache's own word for how it served a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Hit,
    Miss,
    Unknown,
}

fn header<'a>(obs: &'a CacheObs<'_>, name: &str) -> Option<&'a str> {
    obs.headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Read the cache-status markers.
fn cache_state(obs: &CacheObs<'_>) -> State {
    for h in [
        "X-Cache",
        "CF-Cache-Status",
        "X-Cache-Status",
        "X-Served-By",
        "X-Drupal-Cache",
    ] {
        if let Some(v) = header(obs, h) {
            let v = v.to_ascii_lowercase();
            if v.contains("hit") {
                return State::Hit;
            }
            if v.contains("miss")
                || v.contains("expired")
                || v.contains("pass")
                || v.contains("dynamic")
            {
                return State::Miss;
            }
        }
    }
    match header(obs, "Age").and_then(|a| a.trim().parse::<u64>().ok()) {
        Some(0) => State::Miss,
        Some(_) => State::Hit,
        None => State::Unknown,
    }
}

/// Whether a response could be stored by a shared cache at all.
fn cacheable(obs: &CacheObs<'_>) -> bool {
    if let Some(cc) = header(obs, "Cache-Control") {
        let cc = cc.to_ascii_lowercase();
        if cc.contains("no-store") || cc.contains("private") {
            return false;
        }
        if cc.contains("public") || cc.contains("s-maxage") || cc.contains("max-age") {
            return true;
        }
    }
    // A cache marker or an Age header is itself proof of caching.
    header(obs, "Age").is_some()
        || header(obs, "X-Cache").is_some()
        || header(obs, "CF-Cache-Status").is_some()
}

/// Decide whether the endpoint is cached. `first` is the first request's
/// print, `second` the repeat's.
fn detect(
    obs: &CacheObs<'_>,
    second_state: State,
    first: Option<&Print>,
    second: &Print,
) -> (bool, String) {
    // A hit marker on the repeat is the clearest sign.
    if second_state == State::Hit {
        return (
            true,
            "the repeat was a cache hit (Age or a hit marker)".into(),
        );
    }
    if !cacheable(obs) {
        return (
            false,
            "no cache markers and the response is not shared-cacheable".into(),
        );
    }
    // Cacheable, and the repeat looks identical: treat as cached, cautiously.
    if first.is_some_and(|f| f == second) {
        return (
            true,
            "the response is shared-cacheable and the repeat matched it".into(),
        );
    }
    (
        false,
        "the response is cacheable but the repeat was not a hit".into(),
    )
}

#[cfg(test)]
mod tests;
