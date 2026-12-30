//! The fuzzer's reliability under rate limits: retries, backoff, adaptive
//! concurrency, per-host and per-endpoint pacing, what became of each
//! request, and continuing a job that ended before it tested everything.
//!
//! The rules are pure, in [`oxytalon_fuzz::throttle`]; this module holds
//! the job's shared state and the engine side.
//!
//! - A throttled answer (429; a 503 with `Retry-After` or rate-limit words;
//!   a WAF's rate-limit page) is never a result: the request waits (the
//!   server's `Retry-After`, else exponential backoff with jitter) and is
//!   sent again, up to `max_retries` times. Its flows are kept (they are
//!   traffic), its result is the last attempt's. When every attempt was
//!   throttled, the result's outcome is `throttled`: no grep matches, no
//!   anomaly hints, not counted as an error.
//! - A request that never reached the target (connect or TLS failure) is
//!   retried the same way and ends `unreachable`. One that went out and got
//!   no answer (timeout, reset) is `failed`: that may be the payload's
//!   effect, so it is not sent again.
//! - Throttling halves the job's concurrency and rate ([`Adaptive`]); a run
//!   of good answers grows them back to what the job asked for. A throttled
//!   endpoint (method and route) pauses alone; a WAF, or several endpoints
//!   throttled at once, pause the host, for every fuzz job sending to it.
//! - A fuzz job keeps what it needs to be continued (`jobs.resume_json`).
//!   [`Engine::continue_fuzz`] sends again every request without a result
//!   and every one that ended `throttled` or `unreachable`, after the job
//!   ended for any reason (interrupted, stopped on throttling, cancelled).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine as _;
use oxytalon_fuzz::throttle::{self, PauseScope, Ready};
use oxytalon_fuzz::{Adaptive, Attack, AutoKind, Grep, Markers, Outcome, Pacer, PayloadSet};
use oxytalon_fuzz::{Processor, Source};
use oxytalon_model::{Error, ErrorCode, FollowRedirects, HttpVersion, Origin, Scheme};
use oxytalon_store::{JobRecord, ResultQuery, SessionTarget};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};

use crate::Engine;
use crate::jobs::{
    Baseline, Control, FuzzSpec, JobLimits, JobSource, PayloadWorkflow, PointSpec, WsFuzzSpec,
    cancelled,
};
use crate::session::SessionSel;

/// Hosts paused by a throttle (`host:port` to until when), shared by every
/// fuzz job of the engine.
pub type HostPauses = HashMap<String, Instant>;

/// Requests in a row that end throttled before a job stops, by default
/// (`StopOn::throttled`; 0 never stops).
pub const DEFAULT_STOP_THROTTLED: u64 = 50;

/// Requests in flight, with a limit that can change while they run.
pub(crate) struct Gate {
    state: Mutex<(u32, u32)>,
    notify: Notify,
}

pub(crate) struct GatePermit(Arc<Gate>);

impl Drop for GatePermit {
    fn drop(&mut self) {
        let mut s = self.0.state.lock().unwrap_or_else(|p| p.into_inner());
        s.0 = s.0.saturating_sub(1);
        drop(s);
        self.0.notify.notify_waiters();
    }
}

impl Gate {
    pub(crate) fn new(limit: u32) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new((0, limit.max(1))),
            notify: Notify::new(),
        })
    }

    pub(crate) async fn acquire(self: &Arc<Self>) -> GatePermit {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
                if s.0 < s.1 {
                    s.0 += 1;
                    return GatePermit(self.clone());
                }
            }
            notified.await;
        }
    }

    pub(crate) fn set_limit(&self, limit: u32) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).1 = limit.max(1);
        self.notify.notify_waiters();
    }

    /// Requests in flight now and the current ceiling.
    pub(crate) fn snapshot(&self) -> (u32, u32) {
        let s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        (s.0, s.1)
    }
}

/// Counters a fuzz job reports in its summary.
#[derive(Debug, Default)]
pub(crate) struct Stats {
    pub(crate) outcomes: BTreeMap<&'static str, u64>,
    pub(crate) retries: u64,
    pub(crate) throttled_answers: u64,
    pub(crate) endpoint_pauses: u64,
    pub(crate) host_pauses: u64,
    pub(crate) waited_ms: u64,
    pub(crate) server_errors: u64,
    pub(crate) waf: Option<&'static str>,
    pub(crate) last_throttle: Option<String>,
    pub(crate) continued: u64,
}

/// What an attempt came to.
pub(crate) enum Judged {
    /// The target answered (any status that is not throttling).
    Answer,
    /// The payload went out and no answer came.
    Failed,
    /// A throttled answer.
    Throttled(throttle::Throttle),
    /// The target could not be reached.
    Unreachable(String),
}

/// Judge one attempt's exchange.
pub(crate) fn judge(sent: &oxytalon_replay::Sent) -> Judged {
    let flow = &sent.flow;
    if let (Some(status), Some(resp)) = (flow.status, &flow.response) {
        return match throttle::classify(status, &resp.head, &resp.body, SystemTime::now()) {
            Some(t) => Judged::Throttled(t),
            None => Judged::Answer,
        };
    }
    let Some(err) = &flow.error else {
        return Judged::Answer;
    };
    let e = err.to_ascii_lowercase();
    if flow.ip.is_none()
        || e.starts_with("cannot connect")
        || e.starts_with("upstream proxy")
        || e.starts_with("tls")
    {
        Judged::Unreachable(err.clone())
    } else {
        Judged::Failed
    }
}

/// The endpoint a request goes to: method and route (ids collapsed), so
/// payloads in the path share their endpoint's pace.
pub(crate) fn endpoint_key(raw: &[u8]) -> String {
    let head = String::from_utf8_lossy(&raw[..raw.len().min(8192)]);
    let mut lines = head.lines();
    let first = lines.next().unwrap_or_default();
    let (method, target) = if first.starts_with(':') {
        // A rendered HTTP/2 head.
        let mut method = "";
        let mut path = "/";
        for l in std::iter::once(first).chain(lines) {
            if l.is_empty() {
                break;
            }
            if let Some(v) = l.strip_prefix(":method:") {
                method = v.trim();
            } else if let Some(v) = l.strip_prefix(":path:") {
                path = v.trim();
            }
        }
        (method.to_string(), path.to_string())
    } else {
        let mut it = first.split(' ');
        (
            it.next().unwrap_or_default().to_string(),
            it.next().unwrap_or("/").to_string(),
        )
    };
    let path = target.split(['?', '#']).next().unwrap_or("/");
    format!(
        "{} {}",
        method.to_ascii_uppercase(),
        oxytalon_apimodel::infer_route(path)
    )
}

/// The project's default pool (`ResourcePool::default`), as it is now: the
/// budget every job draws from that names no pool, on top of its own limits.
/// One place that all of them look at, so a default that is set, changed or
/// taken away while they run is felt at their next request.
#[derive(Clone, Default)]
pub(crate) struct Team(Arc<Mutex<Option<Arc<PoolBudget>>>>);

impl Team {
    fn current(&self) -> Option<Arc<PoolBudget>> {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub(crate) fn set(&self, budget: Option<Arc<PoolBudget>>) {
        *self.0.lock().unwrap_or_else(|p| p.into_inner()) = budget;
    }

    /// Whether there is a default pool.
    pub(crate) fn is_set(&self) -> bool {
        self.current().is_some()
    }

    /// Whether `budget` is the default pool's.
    pub(crate) fn is(&self, budget: &Arc<PoolBudget>) -> bool {
        self.current().is_some_and(|b| Arc::ptr_eq(&b, budget))
    }

    /// Running jobs whose own budget is tied to this one.
    pub(crate) fn jobs(&self) -> u32 {
        // One Arc is the engine's.
        (Arc::strong_count(&self.0) as u32).saturating_sub(1)
    }

    /// Wait for the default pool's pace, if there is a default pool.
    pub(crate) async fn pace(&self, stopped: &(dyn Fn() -> bool + Sync)) {
        if let Some(b) = self.current() {
            b.pace_own("", stopped).await;
        }
    }
}

/// A slot of a budget and, for a job without a pool, one of the default
/// pool's. Both are free again when it drops.
pub(crate) struct Slot {
    _own: GatePermit,
    _team: Option<GatePermit>,
}

/// A concurrency and rate budget: how many requests are in flight at once
/// (the [`Gate`]), the pace to the host and per endpoint (the [`Pacer`]) and
/// the adaptive control that halves and grows them under throttling. A fuzz
/// job that names no resource pool owns one of these privately (a pool of
/// one); jobs assigned to a pool share the pool's, so they draw from one
/// budget (see [`crate::pools`]).
pub(crate) struct PoolBudget {
    pub(crate) gate: Arc<Gate>,
    pub(crate) pacer: Mutex<Pacer>,
    pub(crate) adaptive: Mutex<Adaptive>,
    pub(crate) adaptive_on: bool,
    /// The default pool, which a job's private budget stays under as well.
    /// `None` for a pool's own budget.
    team: Option<Team>,
}

impl PoolBudget {
    pub(crate) fn new(
        concurrency: u32,
        rate_per_s: f64,
        endpoint_rate: Option<f64>,
        adaptive: bool,
        team: Option<Team>,
    ) -> Arc<Self> {
        Arc::new(Self {
            gate: Gate::new(concurrency),
            pacer: Mutex::new(Pacer::new(rate_per_s, endpoint_rate)),
            adaptive: Mutex::new(Adaptive::new(concurrency, rate_per_s)),
            adaptive_on: adaptive,
            team,
        })
    }

    /// A private budget sized from a job's own limits.
    pub(crate) fn from_limits(limits: &JobLimits, team: Team) -> Arc<Self> {
        Self::new(
            limits.concurrency,
            limits.rate_per_s,
            limits.endpoint_rate,
            limits.adaptive,
            Some(team),
        )
    }

    /// Reset the shared ceilings when a pool's configuration changes. The
    /// adaptive controller is told the new ceiling too, so a slowed pool can
    /// grow back up to it.
    pub(crate) fn retune(&self, concurrency: u32, rate_per_s: f64) {
        self.gate.set_limit(concurrency);
        self.pacer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .set_rate(rate_per_s);
        self.adaptive
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retune(concurrency, rate_per_s);
    }

    /// Requests in flight and the current adaptive concurrency and rate.
    pub(crate) fn snapshot(&self) -> BudgetSnapshot {
        let (in_flight, _limit) = self.gate.snapshot();
        let a = self.adaptive.lock().unwrap_or_else(|p| p.into_inner());
        BudgetSnapshot {
            in_flight,
            concurrency: a.concurrency(),
            rate_per_s: a.rate(),
        }
    }

    /// Take one concurrency slot of the budget, held until the permit drops.
    /// Jobs other than the fuzzer use this in place of their own semaphore, so
    /// every job on one pool competes for the pool's slots.
    pub(crate) async fn slot(self: &Arc<Self>) -> Slot {
        let own = self.gate.acquire().await;
        let team = match self.team.as_ref().and_then(Team::current) {
            Some(b) => Some(b.gate.acquire().await),
            None => None,
        };
        Slot {
            _own: own,
            _team: team,
        }
    }

    /// Wait until a request keyed `key` (the target host, say) may be sent,
    /// pacing it through the shared rate limiter, for jobs other than the
    /// fuzzer. Unlike [`Reliability::turn`] it leaves the engine's host
    /// pauses alone; it does honour a pause set on the pacer, by
    /// [`PoolBudget::slow_down`] or by another job on the same pool. `stopped` ends the wait early, checked at least every
    /// 250 ms so a cancelled job does not wait out a long pause.
    pub(crate) async fn pace(&self, key: &str, stopped: &(dyn Fn() -> bool + Sync)) {
        self.pace_own(key, stopped).await;
        if let Some(team) = &self.team {
            team.pace(stopped).await;
        }
    }

    /// A request was throttled: hold the next ones to `key` back for `wait`
    /// and halve the concurrency and rate, once for all the requests that
    /// were under way together. Says whether they went down.
    pub(crate) fn slow_down(&self, key: &str, wait: Duration) -> bool {
        let same_burst = {
            let mut p = self.pacer.lock().unwrap_or_else(|p| p.into_inner());
            let now = Instant::now();
            let paused = p.is_paused(key, now);
            p.throttled(key, false, wait, now);
            paused
        };
        if same_burst {
            return false;
        }
        self.adapt(|a| {
            let before = (a.concurrency(), a.rate());
            a.throttled();
            before != (a.concurrency(), a.rate())
        })
    }

    /// A request got an ordinary answer: after enough of them the
    /// concurrency and rate grow back.
    pub(crate) fn answered(&self) {
        self.adapt(Adaptive::answered);
    }

    fn adapt(&self, change: impl FnOnce(&mut Adaptive) -> bool) -> bool {
        if !self.adaptive_on {
            return false;
        }
        let (c, rate) = {
            let mut a = self.adaptive.lock().unwrap_or_else(|p| p.into_inner());
            if !change(&mut a) {
                return false;
            }
            (a.concurrency(), a.rate())
        };
        self.gate.set_limit(c);
        self.pacer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .set_rate(rate);
        true
    }

    /// The pace of this budget alone.
    async fn pace_own(&self, key: &str, stopped: &(dyn Fn() -> bool + Sync)) {
        loop {
            if stopped() {
                return;
            }
            let (wait, go) = {
                let mut p = self.pacer.lock().unwrap_or_else(|p| p.into_inner());
                match p.ready(key, Instant::now()) {
                    Ready::Go(d) => (d, true),
                    Ready::Paused(d) => (d, false),
                }
            };
            sleep_in_slices(wait, stopped).await;
            if go {
                // The slot is already reserved; the wait is spent, send now.
                return;
            }
            // Paused: the slot was not taken, so wait and ask again.
        }
    }
}

/// Sleep for `wait`, in slices of at most 250 ms, so a `stopped` job stops
/// waiting promptly instead of sleeping out a long host pause.
async fn sleep_in_slices(wait: Duration, stopped: &(dyn Fn() -> bool + Sync)) {
    let mut left = wait;
    let slice = Duration::from_millis(250);
    while !left.is_zero() {
        if stopped() {
            return;
        }
        let step = left.min(slice);
        tokio::time::sleep(step).await;
        left -= step;
    }
}

/// A read of a live pool budget's current state.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BudgetSnapshot {
    pub(crate) in_flight: u32,
    pub(crate) concurrency: u32,
    pub(crate) rate_per_s: f64,
}

/// A fuzz job's throttling state, shared by its tasks. The concurrency and
/// rate budget ([`PoolBudget`]) is either the job's own or a resource pool's,
/// shared with every other job on that pool; the rest (the retry count, the
/// stop-on-throttling counter, the summary counters) is per job.
pub(crate) struct Reliability {
    pub(crate) engine: Arc<Engine>,
    pub(crate) host_key: String,
    pub(crate) budget: Arc<PoolBudget>,
    pub(crate) stats: Mutex<Stats>,
    pub(crate) max_retries: u32,
    pub(crate) stop_throttled: u64,
    pub(crate) in_a_row: AtomicU64,
}

impl Reliability {
    pub(crate) fn new(engine: Arc<Engine>, host_key: String, limits: &JobLimits) -> Arc<Self> {
        let budget = PoolBudget::from_limits(limits, engine.team.clone());
        Self::with_budget(engine, host_key, limits, budget)
    }

    /// Build a job's reliability state over a given budget (a resource pool's
    /// shared one). The budget's concurrency and rate are the pool's, not the
    /// job's `limits`; the retry and stop settings stay the job's.
    pub(crate) fn with_budget(
        engine: Arc<Engine>,
        host_key: String,
        limits: &JobLimits,
        budget: Arc<PoolBudget>,
    ) -> Arc<Self> {
        Arc::new(Self {
            engine,
            host_key,
            budget,
            stats: Mutex::new(Stats::default()),
            max_retries: limits.max_retries,
            stop_throttled: limits.stop.throttled.unwrap_or(DEFAULT_STOP_THROTTLED),
            in_a_row: AtomicU64::new(0),
        })
    }

    pub(crate) fn stats(&self) -> std::sync::MutexGuard<'_, Stats> {
        self.stats.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Wait until a request to `key` may go. `false` when the job was
    /// cancelled meanwhile.
    pub(crate) async fn turn(&self, key: &str, ctl: &watch::Receiver<Control>) -> bool {
        loop {
            let now = Instant::now();
            let shared = {
                let mut p = self
                    .engine
                    .host_pauses
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                p.retain(|_, u| *u > now);
                p.get(&self.host_key).copied()
            };
            let ready = {
                let mut pacer = self.budget.pacer.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(u) = shared {
                    pacer.pause_host_until(u);
                }
                pacer.ready(key, now)
            };
            let (wait, done) = match ready {
                Ready::Paused(d) => (d, false),
                Ready::Go(d) => (d, true),
            };
            if !wait.is_zero() {
                if !done {
                    self.stats().waited_ms += wait.as_millis() as u64;
                }
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = cancelled(ctl.clone()) => return false,
                }
            }
            if done {
                let stop = || *ctl.borrow() == Control::Cancel;
                if let Some(team) = &self.budget.team {
                    team.pace(&stop).await;
                }
                return !stop();
            }
        }
    }

    /// An attempt was throttled (or did not reach the target): pause, slow
    /// down, and say how long until it may be sent again.
    pub(crate) fn backoff(&self, key: &str, judged: &Judged, attempt: u32) -> Duration {
        let r: u64 = rand::random();
        let now = Instant::now();
        let (wait, waf) = match judged {
            Judged::Throttled(t) => (throttle::wait_after(t, attempt, r), t.waf.is_some()),
            _ => (throttle::backoff(attempt, r), false),
        };
        let mut stats = self.stats();
        stats.retries += 1;
        if let Judged::Throttled(t) = judged {
            stats.throttled_answers += 1;
            stats.last_throttle = Some(t.reason.clone());
            if t.waf.is_some() {
                stats.waf = t.waf;
            }
            let scope = self
                .budget
                .pacer
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .throttled(key, waf, wait, now);
            match scope {
                PauseScope::Endpoint => stats.endpoint_pauses += 1,
                PauseScope::Host => {
                    stats.host_pauses += 1;
                    let mut p = self
                        .engine
                        .host_pauses
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    let until = now + wait;
                    let e = p.entry(self.host_key.clone()).or_insert(until);
                    if *e < until {
                        *e = until;
                    }
                }
            }
            drop(stats);
            if self.budget.adaptive_on {
                let (c, rate) = {
                    let mut a = self
                        .budget
                        .adaptive
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    a.throttled();
                    (a.concurrency(), a.rate())
                };
                self.budget.gate.set_limit(c);
                self.budget
                    .pacer
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .set_rate(rate);
            }
        }
        wait
    }

    /// The final outcome of one request: counted, and the stop condition on
    /// throttling checked. Returns the stop reason when it is met.
    pub(crate) fn settle(&self, outcome: Outcome, status: Option<u16>) -> Option<String> {
        {
            let mut s = self.stats();
            *s.outcomes.entry(outcome.as_str()).or_default() += 1;
            if outcome == Outcome::Tested && status.is_some_and(|s| s >= 500) {
                s.server_errors += 1;
            }
        }
        if outcome == Outcome::Tested && self.budget.adaptive_on {
            let grown = {
                let mut a = self
                    .budget
                    .adaptive
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                a.answered().then(|| (a.concurrency(), a.rate()))
            };
            if let Some((c, rate)) = grown {
                self.budget.gate.set_limit(c);
                self.budget
                    .pacer
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .set_rate(rate);
            }
        }
        if outcome == Outcome::Throttled {
            let n = self.in_a_row.fetch_add(1, Ordering::SeqCst) + 1;
            if self.stop_throttled > 0 && n >= self.stop_throttled {
                return Some(format!(
                    "stopped: {n} requests in a row were throttled{}; the target is rate limiting. Continue the job later (oxytalon fuzz continue) to send what was not tested",
                    self.stats()
                        .last_throttle
                        .as_ref()
                        .map(|r| format!(" ({r})"))
                        .unwrap_or_default()
                ));
            }
        } else if outcome.tested() {
            self.in_a_row.store(0, Ordering::SeqCst);
        }
        None
    }

    /// The summary's reliability part.
    pub(crate) fn summary(&self) -> serde_json::Value {
        let s = self.stats();
        let (c, rate) = {
            let a = self
                .budget
                .adaptive
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            (a.concurrency(), a.rate())
        };
        let untested: u64 = s
            .outcomes
            .iter()
            .filter(|(k, _)| Outcome::parse(k).is_some_and(|o| !o.tested()))
            .map(|(_, n)| *n)
            .sum();
        serde_json::json!({
            "outcomes": s.outcomes,
            "untested": untested,
            "retries": s.retries,
            "throttled_answers": s.throttled_answers,
            "server_errors": s.server_errors,
            "endpoint_pauses": s.endpoint_pauses,
            "host_pauses": s.host_pauses,
            "waited_ms": s.waited_ms,
            "waf": s.waf,
            "last_throttle": s.last_throttle,
            "concurrency": c,
            "rate_per_s": rate,
            "slowdowns": self.budget.adaptive.lock().unwrap_or_else(|p| p.into_inner()).slowdowns,
            "continued": s.continued,
        })
    }
}

// ---------------------------------------------------------------------------
// Continuing a job.

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn unb64(s: &str) -> Result<Vec<u8>, Error> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| Error::internal(format!("stored job request: {e}")))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum StoredSource {
    Resolved {
        scheme: Scheme,
        host: String,
        port: u16,
        sni: Option<String>,
        http_version: HttpVersion,
        request: String,
    },
    Flow {
        id: i64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum StoredItems {
    List { items: Vec<String> },
    Other { source: Source },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSet {
    sources: Vec<StoredItems>,
    processors: Vec<Processor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredWorkflow {
    name: String,
    definition: Option<oxytalon_workflow::Workflow>,
}

/// What continuing a fuzz job needs, stored with it when it starts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ResumeDoc {
    version: u32,
    source: StoredSource,
    markers: Option<Markers>,
    auto: Option<Vec<AutoKind>>,
    attack: Attack,
    sets: Vec<StoredSet>,
    #[serde(default)]
    copies: Vec<Option<usize>>,
    limits: JobLimits,
    grep: Vec<Grep>,
    update_content_length: bool,
    baseline: bool,
    session: Option<String>,
    ws_settle_ms: Option<u64>,
    ws_message: Option<String>,
    payload_workflow: Option<StoredWorkflow>,
    transform: bool,
    #[serde(default)]
    flag_reflected: bool,
    #[serde(default)]
    follow_redirects: FollowRedirects,
    #[serde(default)]
    redirect_cookies: bool,
    #[serde(default)]
    recursive: Option<oxytalon_fuzz::RecursiveGrep>,
    #[serde(default)]
    pool: Option<String>,
}

impl ResumeDoc {
    /// The spec as it ran: the base request resolved (an edited replay
    /// session does not change a continued job), the payload workflow's
    /// definition fixed.
    pub(crate) fn of(
        engine: &Engine,
        spec: &FuzzSpec,
        target: &SessionTarget,
        request: &[u8],
    ) -> Result<Self, Error> {
        let source = match (&spec.ws, &spec.source) {
            (Some(_), JobSource::Flow(id)) => StoredSource::Flow { id: *id },
            _ => StoredSource::Resolved {
                scheme: target.scheme,
                host: target.host.clone(),
                port: target.port,
                sni: target.sni.clone(),
                http_version: target.http_version,
                request: b64(request),
            },
        };
        let (markers, auto) = match &spec.points {
            PointSpec::Markers(m) => (Some(m.clone()), None),
            PointSpec::Auto(k) => (None, Some(k.clone())),
        };
        let sets = spec
            .sets
            .iter()
            .map(|s| StoredSet {
                sources: s
                    .sources
                    .iter()
                    .map(|src| match src {
                        Source::List { items } => StoredItems::List {
                            items: items.iter().map(|i| b64(i)).collect(),
                        },
                        other => StoredItems::Other {
                            source: other.clone(),
                        },
                    })
                    .collect(),
                processors: s.processors.clone(),
            })
            .collect();
        let payload_workflow = match &spec.payload_workflow {
            Some(pw) => Some(StoredWorkflow {
                name: pw.name.clone(),
                definition: Some(match &pw.definition {
                    Some(d) => (**d).clone(),
                    None => engine.resolve_workflow(&crate::workflows::WorkflowRunSpec {
                        workflow: Some(pw.name.clone()),
                        ..Default::default()
                    })?,
                }),
            }),
            None => None,
        };
        Ok(Self {
            version: 1,
            source,
            markers,
            auto,
            attack: spec.attack,
            sets,
            copies: spec.copies.clone(),
            limits: spec.limits.clone(),
            grep: spec.grep.clone(),
            update_content_length: spec.update_content_length,
            baseline: spec.baseline,
            session: spec.session.as_ref().map(|s| s.profile.clone()),
            ws_settle_ms: spec.ws.as_ref().map(|w| w.settle.as_millis() as u64),
            ws_message: spec.ws.as_ref().and_then(|w| w.message.as_deref()).map(b64),
            payload_workflow,
            transform: spec.transform,
            flag_reflected: spec.flag_reflected,
            follow_redirects: spec.follow_redirects,
            redirect_cookies: spec.redirect_cookies,
            recursive: spec.recursive.clone(),
            pool: spec.pool.clone(),
        })
    }

    pub(crate) fn spec(&self) -> Result<FuzzSpec, Error> {
        let source = match &self.source {
            StoredSource::Flow { id } => JobSource::Flow(*id),
            StoredSource::Resolved {
                scheme,
                host,
                port,
                sni,
                http_version,
                request,
            } => JobSource::Resolved {
                target: SessionTarget {
                    scheme: *scheme,
                    host: host.clone(),
                    port: *port,
                    sni: sni.clone(),
                    http_version: *http_version,
                },
                request: unb64(request)?,
            },
        };
        let points = match (&self.markers, &self.auto) {
            (Some(m), _) => PointSpec::Markers(m.clone()),
            (None, Some(k)) => PointSpec::Auto(k.clone()),
            (None, None) => PointSpec::default(),
        };
        let mut sets = Vec::new();
        for s in &self.sets {
            let mut sources = Vec::new();
            for src in &s.sources {
                sources.push(match src {
                    StoredItems::List { items } => Source::List {
                        items: items.iter().map(|i| unb64(i)).collect::<Result<_, _>>()?,
                    },
                    StoredItems::Other { source } => source.clone(),
                });
            }
            sets.push(PayloadSet {
                sources,
                processors: s.processors.clone(),
            });
        }
        Ok(FuzzSpec {
            source,
            points,
            attack: self.attack,
            sets,
            copies: self.copies.clone(),
            limits: self.limits.clone(),
            grep: self.grep.clone(),
            update_content_length: self.update_content_length,
            baseline: self.baseline,
            session: self.session.clone().map(SessionSel::named),
            ws: match self.ws_settle_ms {
                Some(ms) => Some(WsFuzzSpec {
                    settle: Duration::from_millis(ms),
                    message: self.ws_message.as_deref().map(unb64).transpose()?,
                }),
                None => None,
            },
            payload_workflow: self.payload_workflow.as_ref().map(|w| PayloadWorkflow {
                name: w.name.clone(),
                definition: w.definition.clone().map(Box::new),
            }),
            transform: self.transform,
            flag_reflected: self.flag_reflected,
            follow_redirects: self.follow_redirects,
            redirect_cookies: self.redirect_cookies,
            recursive: self.recursive.clone(),
            pool: self.pool.clone(),
        })
    }
}

/// What a continued job starts from.
pub(crate) struct Resumed {
    pub(crate) done: HashSet<u64>,
    pub(crate) baseline: Baseline,
    pub(crate) outcomes: BTreeMap<&'static str, u64>,
    pub(crate) record: JobRecord,
    pub(crate) continued: u64,
}

/// A fuzz job ready to continue: its spec and what is left.
pub struct ContinuePlan {
    pub job: JobRecord,
    pub spec: FuzzSpec,
    /// Requests that will be sent: those without a result, and those that
    /// ended throttled or unreachable.
    pub remaining: u64,
    /// Of them, sent before and never tested.
    pub retried: u64,
}

impl Engine {
    /// What continuing fuzz job `id` would send. An agent may only
    /// continue its own jobs.
    pub fn plan_continue_fuzz(&self, actor: &Origin, id: i64) -> Result<ContinuePlan, Error> {
        let job = self.store().job(id)?;
        if job.kind != "fuzz" {
            return Err(Error::invalid(format!(
                "job {id} is a {} job; only fuzz jobs can be continued",
                job.kind
            )));
        }
        if matches!(actor, Origin::Agent(_)) && job.actor != actor.to_string() {
            return Err(Error::permission_denied(format!(
                "job {id} was started by {}; an agent can only continue its own jobs",
                job.actor
            )));
        }
        if oxytalon_store::job_state_live(&job.state) {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "job {id} is {}; resume or cancel it, it can be continued once it has ended",
                    job.state
                ),
            ));
        }
        let doc = self.store().job_resume(id)?.ok_or_else(|| {
            Error::invalid(format!(
                "job {id} was started before jobs could be continued; start it again"
            ))
        })?;
        let doc: ResumeDoc = serde_json::from_str(&doc)
            .map_err(|e| Error::internal(format!("job {id}: stored spec: {e}")))?;
        let spec = doc.spec()?;
        if spec.recursive.is_some() {
            return Err(Error::invalid(format!(
                "job {id} is a recursive-grep chain; its requests depend on each other and cannot be continued. Start it again"
            )));
        }
        let prep = self.prepare_fuzz(&spec)?;
        if prep.planned != job.total {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "job {id} planned {} requests and would now plan {}; start it again",
                    job.total, prep.planned
                ),
            ));
        }
        let done = self.store().job_seqs_done(id)?;
        let done_n = done.iter().filter(|s| **s < prep.planned).count() as u64;
        let remaining = prep.planned.saturating_sub(done_n);
        let retried = self
            .store()
            .job_outcome_counts(id)?
            .into_iter()
            .filter(|(o, _)| oxytalon_store::RETRY_OUTCOMES.contains(&o.as_str()))
            .map(|(_, n)| n)
            .sum();
        if remaining == 0 {
            return Err(Error::invalid(format!(
                "job {id} has tested every request; nothing to continue"
            )));
        }
        Ok(ContinuePlan {
            job,
            spec,
            remaining,
            retried,
        })
    }

    /// Continue fuzz job `id` as `actor`: send every request it has not
    /// tested (no result yet, or it ended throttled or unreachable), with
    /// the job's own spec. Requests already tested are not sent again.
    /// Audited `fuzz.continue`.
    pub fn continue_fuzz(self: &Arc<Self>, actor: &Origin, id: i64) -> Result<JobRecord, Error> {
        let plan = self.plan_continue_fuzz(actor, id)?;
        let ContinuePlan {
            spec,
            remaining,
            retried,
            ..
        } = plan;
        let prep = self.prepare_fuzz(&spec)?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let (record, dropped) = self.store().continue_job(
            actor,
            id,
            "fuzz.continue",
            &serde_json::json!({ "remaining": remaining, "retried": retried }),
        )?;
        let done: HashSet<u64> = self.store().job_seqs_done(id)?.into_iter().collect();
        let mut baseline = None;
        if spec.baseline && done.contains(&0) {
            let page = self.job_results(
                id,
                ResultQuery {
                    limit: 1,
                    ..Default::default()
                },
            )?;
            if let Some(r) = page.results.first().filter(|r| r.seq == 0 && !r.refused) {
                baseline = Some((r.status, r.length));
            }
        }
        let mut outcomes = BTreeMap::new();
        for (o, n) in self.store().job_outcome_counts(id)? {
            if let Some(o) = Outcome::parse(&o) {
                outcomes.insert(o.as_str(), n);
            }
        }
        let continued = record
            .summary
            .as_ref()
            .and_then(|s| s.get("continued"))
            .and_then(|c| c.as_u64())
            .unwrap_or(0)
            + 1;
        tracing::info!(job = id, remaining, dropped, "continuing a fuzz job");
        let resumed = Resumed {
            done,
            baseline,
            outcomes,
            record: record.clone(),
            continued,
        };
        self.spawn_fuzz(actor, id, prep, spec, session, Some(resumed));
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_are_method_and_route() {
        assert_eq!(
            endpoint_key(b"GET /users/123?x=1 HTTP/1.1\r\nHost: a\r\n\r\n"),
            endpoint_key(b"get /users/456 HTTP/1.1\r\n\r\n")
        );
        assert_ne!(
            endpoint_key(b"GET /users/1 HTTP/1.1\r\n\r\n"),
            endpoint_key(b"POST /users/1 HTTP/1.1\r\n\r\n")
        );
        assert_eq!(
            endpoint_key(b":method: POST\r\n:path: /login?a=1\r\n:authority: a\r\n\r\n"),
            endpoint_key(b"POST /login HTTP/1.1\r\n\r\n")
        );
    }

    #[tokio::test]
    async fn the_gate_follows_its_limit() {
        let g = Gate::new(2);
        let a = g.acquire().await;
        let _b = g.acquire().await;
        let g2 = g.clone();
        let waiting = tokio::spawn(async move { g2.acquire().await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiting.is_finished());
        drop(a);
        let _c = tokio::time::timeout(Duration::from_secs(2), waiting)
            .await
            .unwrap()
            .unwrap();
        g.set_limit(4);
        let _d = tokio::time::timeout(Duration::from_secs(2), g.acquire())
            .await
            .unwrap();
    }
}
