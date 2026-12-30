//! Active scanning: the engine side of `oxytalon_active`.
//!
//! The pure engine (`crates/active`) decides what to send and what a response
//! means; this module sends it. [`ActiveProbe`] implements
//! `oxytalon_active::Probe` by calling `oxytalon_replay::send` with the
//! engine's scope-checked connector, so every attack request is scope-checked
//! after DNS and nothing leaves that path. Redirects are never followed.
//!
//! A probe buffers the exchanges it makes; after a rule finishes one insertion
//! point, the job persists the exchanges that back a finding (or all of them
//! with `record: all`), tags them to the job, and records the finding in the
//! shared findings store with source `active`, the rule id, the ZAP alert,
//! CWE, WASC, the insertion point and the payload.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use oxytalon_active::{self as av, ActiveRule, PointOptions, Policy};
use oxytalon_model::{Dedup, Error, Evidence, Issue, NewFlow, Origin, Taxonomy};
use oxytalon_replay::{SendOptions, Target};
use oxytalon_store::{JobResult, MinerInputQuery, SessionTarget};

use crate::Engine;
use crate::replay::{ReplaySource, target_of};

/// A target of an active scan: where the attack requests go, and the base
/// request to vary.
#[derive(Debug, Clone)]
pub struct ActiveTarget {
    pub target: SessionTarget,
    pub request: Vec<u8>,
}

/// How the scan's targets are chosen.
#[derive(Debug, Clone)]
pub enum ActiveTargetSel {
    /// Specific recorded flows.
    Flows(Vec<i64>),
    /// Every flow under a site-map subtree (host and path prefix), newest per route.
    Subtree { host: String, path: String },
    /// A raw request with its URL.
    Raw {
        url: String,
        request: Vec<u8>,
        sni: Option<String>,
        http_version: Option<oxytalon_model::HttpVersion>,
    },
    /// The seed flows of a stored API model's operations (module `api`).
    Api {
        api: i64,
        filter: crate::apis::ApiFilter,
    },
}

/// Limits that bound an active scan (shared with the jobs limits).
#[derive(Debug, Clone)]
pub struct ActiveLimits {
    pub concurrency: u32,
    pub rate_per_s: f64,
    pub max_requests: u64,
    pub per_host: u64,
    pub timeout_ms: u64,
    pub max_duration_ms: Option<u64>,
}

impl Default for ActiveLimits {
    /// Conservative: 4 in flight, 10 requests/s, at most 5,000 requests,
    /// no extra per-host cap, 15 s per request, no time limit.
    fn default() -> Self {
        ActiveLimits {
            concurrency: 4,
            rate_per_s: 10.0,
            max_requests: 5_000,
            per_host: 5_000,
            timeout_ms: crate::jobs::DEFAULT_JOB_TIMEOUT_MS,
            max_duration_ms: None,
        }
    }
}

/// An active scan as asked for.
#[derive(Debug, Clone)]
pub struct ActiveSpec {
    pub targets: ActiveTargetSel,
    pub policy: Policy,
    pub points: PointOptions,
    pub limits: ActiveLimits,
    /// Record every probe as a flow, not only those that back a finding.
    pub record_all: bool,
    pub session: Option<crate::session::SessionSel>,
    /// Also attack the hidden inputs Param Miner found on each target (added
    /// as insertion points): "mine, then scan".
    pub found_inputs: bool,
    /// Also scan the HTML forms found on each recorded page as extra targets,
    /// so form-body parameters are probed even when only the page (not the
    /// submitted form) was recorded. On by default.
    pub scan_forms: bool,
    /// How hard findings are re-tested before they are recorded: `standard`
    /// verifies Medium and above within a fifth of the request budget,
    /// `thorough` everything within half of it, `off` nothing.
    pub verification: VerifyLevel,
    /// A resource pool to draw concurrency and rate from, shared with every
    /// other job on it; `None` uses the scan's own `limits`.
    pub pool: Option<String>,
}

/// How hard a scan verifies its findings.
pub use oxytalon_verify::Level as VerifyLevel;

/// The share of a scan's request budget verification may use.
pub(crate) fn verify_share(level: VerifyLevel) -> (u64, u64) {
    match level {
        VerifyLevel::Off => (0, 1),
        VerifyLevel::Standard => (1, 5),
        VerifyLevel::Thorough => (1, 2),
    }
}

/// Requests verification may send in a scan with this budget.
pub(crate) fn verify_budget(level: VerifyLevel, max_requests: u64) -> u64 {
    let (n, d) = verify_share(level);
    max_requests * n / d
}

/// At most this many form targets are derived from one page.
const MAX_FORMS_PER_PAGE: usize = 20;
/// At most this many form targets are derived across a whole scan.
const MAX_FORM_TARGETS: usize = 200;

/// One unit of scanning work: a rule run at one insertion point of one target.
#[derive(Debug, Clone, Copy)]
pub struct ActiveUnit {
    pub target: usize,
    pub rule: usize,
    /// The insertion point index, or None for a page/host-scoped rule.
    pub point: Option<usize>,
}

/// An active scan resolved against the project: what it will do.
pub struct PreparedActive {
    pub targets: Vec<ActiveTarget>,
    pub rules: Vec<Box<dyn ActiveRule>>,
    /// Insertion points per target.
    pub points: Vec<Vec<av::InsertionPoint>>,
    pub units: Vec<ActiveUnit>,
    /// Estimated requests (rough, before sending).
    pub estimated_requests: u64,
    /// Whether any enabled rule is intrusive.
    pub has_intrusive: bool,
    pub verification: VerifyLevel,
    /// Of `estimated_requests`, what verification is expected to add.
    pub verify_reserve: u64,
}

/// How many requests one rule unit is expected to send, by scope — a rough
/// estimate for the plan and the agent approval.
pub(crate) fn est_requests(rule: &dyn ActiveRule, strength: av::Strength) -> u64 {
    if let Some(n) = rule.max_requests() {
        return n;
    }
    let base = strength.pick([6u64, 12, 24, 48]);
    // Injection and traversal rules send more variants than a single probe.
    match rule.category() {
        av::Category::Injection | av::Category::Traversal => base,
        av::Category::Xss => base,
        _ => base / 2,
    }
}

impl PreparedActive {
    /// One line for approvals and logs.
    pub fn summary(&self) -> String {
        let rule_names: Vec<&str> = self.rules.iter().map(|r| r.name()).collect();
        let intrusive: Vec<&str> = self
            .rules
            .iter()
            .filter(|r| r.intrusive())
            .map(|r| r.id())
            .collect();
        let opt_in = if intrusive.is_empty() {
            String::new()
        } else {
            format!("OPT-IN to intrusive rules ({}); ", intrusive.join(", "))
        };
        format!(
            "{opt_in}active scan: {} target(s), {} rule(s) ({}), {} insertion point(s); ~{} request(s){}{}",
            self.targets.len(),
            self.rules.len(),
            rule_names.join(", "),
            self.points.iter().map(Vec::len).sum::<usize>(),
            self.estimated_requests,
            if self.verification == VerifyLevel::Off {
                "; verification off".to_string()
            } else {
                format!(
                    " (verification {}: up to ~{} of them)",
                    self.verification.as_str(),
                    self.verify_reserve
                )
            },
            if self.has_intrusive {
                "; includes INTRUSIVE rules"
            } else {
                ""
            },
        )
    }

    /// The plan as JSON for `dry_run` and the stored config.
    pub fn plan(&self) -> serde_json::Value {
        serde_json::json!({
            "targets": self.targets.iter().map(|t| target_text(&t.target)).collect::<Vec<_>>(),
            "rules": self.rules.iter().map(|r| serde_json::json!({
                "id": r.id(),
                "name": r.name(),
                "zap_plugin_id": r.zap_plugin_id(),
                "category": r.category().as_str(),
                "intrusive": r.intrusive(),
            })).collect::<Vec<_>>(),
            "insertion_points": self.points.iter().flatten().map(|p| p.label()).collect::<Vec<_>>(),
            "units": self.units.len(),
            "estimated_requests": self.estimated_requests,
            "has_intrusive": self.has_intrusive,
            "verification": self.verification.as_str(),
            "verify_reserve": self.verify_reserve,
        })
    }
}

fn target_text(t: &SessionTarget) -> String {
    let host = if t.host.contains(':') {
        format!("[{}]", t.host)
    } else {
        t.host.clone()
    };
    format!(
        "{}://{host}:{} {}",
        t.scheme.as_str(),
        t.port,
        t.http_version.as_str()
    )
}

/// Build the active-scan `Response` the rules see from a recorded exchange,
/// decoding the response body as the passive scanner does.
pub(crate) fn response_from_flow(
    flow: &NewFlow,
    limits: &oxytalon_http::DecodeLimits,
) -> av::Response {
    let request = [flow.request.head.clone(), flow.request.body.clone()].concat();
    let (status, status_line, headers, body, raw) = match &flow.response {
        Some(resp) => {
            let decoded =
                oxytalon_http::decode_message(&resp.head, &resp.body, resp.body_truncated, limits);
            let (status, status_line, mut headers) = parse_response_head(&resp.head);
            let raw = [resp.head.clone(), resp.body.clone()].concat();
            let mut body = decoded.body;
            grpc_trailers(&resp.trailers, &mut headers, &mut body);
            (status, status_line, headers, body, raw)
        }
        None => (
            flow.status.unwrap_or(0),
            String::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ),
    };
    let mut r = av::Response::new(status, headers, body);
    r.status_line = if status_line.is_empty() {
        format!("HTTP/1.1 {status}")
    } else {
        status_line
    };
    r.request = request;
    r.raw = raw;
    r.duration = Duration::from_millis(flow.duration_ms.unwrap_or(0).max(0) as u64);
    r
}

/// HTTP/2 trailers join the headers the rules see. A gRPC answer's error
/// message (`grpc-message`, in the trailers or in a trailers-only head,
/// percent-decoded) is also added to the end of the body on a line of its
/// own: a gRPC body is binary and the error text is what an error-based rule
/// must find (a SQL error in `grpc-message`, say).
fn grpc_trailers(trailers: &[u8], headers: &mut Vec<(String, String)>, body: &mut Vec<u8>) {
    headers.extend(oxytalon_grpc::frame::parse_trailers(trailers));
    let grpc = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type")
            && oxytalon_grpc::frame::ContentType::parse(v).is_some()
    });
    if let Some(message) = headers
        .iter()
        .find(|(k, _)| grpc && k.eq_ignore_ascii_case("grpc-message"))
        .map(|(_, v)| oxytalon_grpc::frame::percent_decode(v))
        .filter(|m| !m.is_empty())
    {
        body.push(b'\n');
        body.extend_from_slice(message.as_bytes());
    }
}

/// Parse a response head into (status, status line, headers).
fn parse_response_head(head: &[u8]) -> (u16, String, Vec<(String, String)>) {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("").to_string();
    let status = status_line
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .take_while(|l| !l.is_empty())
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        })
        .collect();
    (status, status_line, headers)
}

/// State shared by every probe of one active scan.
pub(crate) struct ActiveShared {
    pub engine: std::sync::Arc<Engine>,
    /// The concurrency and rate budget: the scan's own, or a resource pool's
    /// shared with every other job on it.
    pub budget: std::sync::Arc<crate::fuzz_run::PoolBudget>,
    pub sent: AtomicU64,
    pub refused: AtomicU64,
    pub failed: AtomicU64,
    /// Probes re-sent on a fresh connection after a transient drop. Each retry
    /// is an extra request counted in `sent` but backs no separate flow, so the
    /// summary reports it.
    pub retried: AtomicU64,
    /// Failed-probe reasons (normalised) and how many probes hit each, so the
    /// summary can say *why* probes failed, not only how many.
    pub failures: Mutex<HashMap<String, u64>>,
    /// A sample of the failing requests themselves (reason and start line),
    /// bounded, so the summary can show *which* probes the target dropped — a
    /// filter that eats every `/etc/passwd` probe is then visible, not a bare
    /// count. At most [`MAX_FAILURE_SAMPLES`] are kept.
    pub failure_samples: Mutex<Vec<(String, String)>>,
    /// Notes about targets the scan could not probe properly: a baseline that
    /// failed, was refused, or was a redirect (an unauthenticated scan).
    pub baseline_notes: Mutex<Vec<String>>,
    pub max_requests: u64,
    pub per_host: u64,
    pub host_counts: Mutex<HashMap<String, u64>>,
    pub deadline: Option<Instant>,
    pub stopped: AtomicBool,
    pub opts: SendOptions,
    /// When set, every probe goes through this session profile (cookies,
    /// variables and due macros), so the scan can be authenticated.
    pub session: Option<std::sync::Arc<crate::session::SessionUse>>,
    /// The out-of-band callback backend handed to rules that need it, started
    /// only when a rule in the scan asks for OAST and the project has it on.
    pub oast: Option<std::sync::Arc<RuleOast>>,
    /// Requests verification has sent, and the most it may.
    pub verify_sent: AtomicU64,
    pub verify_budget: u64,
    /// Verifications by verdict, for the summary.
    pub verdicts: Mutex<std::collections::BTreeMap<&'static str, u64>>,
    /// What stood in front of the target, and what it kept from being tested.
    pub waf: crate::scan_waf::WafState,
    /// The session profile's logged-out check, compiled, when it has one. A
    /// probe answer that it reads as logged out sets `logged_out`, so the scan
    /// logs the profile in again before it carries on (see [`run_active`]).
    pub check: Option<oxytalon_session::CompiledCheck>,
    /// A probe answer said the session was logged out since the last re-login.
    pub logged_out: AtomicBool,
    /// Times the scan logged the profile in again, the requests that took, and
    /// how often logging in again failed, for the summary.
    pub relogins: AtomicU64,
    pub relogin_requests: AtomicU64,
    pub relogin_failures: AtomicU64,
    pub relogin_notes: Mutex<Vec<String>>,
}

/// The most times one active scan logs its session profile in again, so a
/// target that logs the scanner out on every request cannot loop forever.
pub(crate) const MAX_RELOGINS: u64 = 20;

/// Adapts the daemon's OAST backend to the active crate's I/O-free
/// [`av::oast::Oast`] shape. An [`av::oast::OastProbe`] carries the id, url
/// and host, so it reconstructs the backend probe to poll. With a sink (a
/// scan's job), every probe is stored as a Collaborator payload and every
/// callback polled is recorded against it.
pub(crate) struct RuleOast {
    backend: std::sync::Arc<dyn oxytalon_oast::Oast>,
    sink: Option<ScanSink>,
}

/// Where a scan's probes and callbacks are recorded.
pub(crate) struct ScanSink {
    pub engine: std::sync::Weak<Engine>,
    pub job_id: i64,
    pub actor: Origin,
}

/// What carried a probe: the rule, the request and the insertion point.
#[derive(Debug, Clone, Default)]
pub(crate) struct Attempt {
    pub rule_id: String,
    pub target: String,
    pub param: Option<String>,
}

impl RuleOast {
    pub fn new(backend: std::sync::Arc<dyn oxytalon_oast::Oast>) -> Self {
        Self {
            backend,
            sink: None,
        }
    }

    pub fn with_sink(mut self, sink: ScanSink) -> Self {
        self.sink = Some(sink);
        self
    }

    pub fn backend(&self) -> &std::sync::Arc<dyn oxytalon_oast::Oast> {
        &self.backend
    }

    async fn register_as(&self, attempt: Option<&Attempt>) -> Result<av::oast::OastProbe, String> {
        let p = self.backend.register().await.map_err(|e| e.message)?;
        if let Some(sink) = &self.sink
            && let Some(engine) = sink.engine.upgrade()
        {
            let new = oxytalon_store::NewOastPayload {
                id: p.id.clone(),
                source: oxytalon_store::OAST_SOURCE_ACTIVE.into(),
                url: p.url.clone(),
                host: p.host.clone(),
                provider: self.backend.provider().to_string(),
                job_id: Some(sink.job_id),
                rule_id: attempt.map(|a| a.rule_id.clone()),
                target: attempt.map(|a| crate::cut(a.target.clone())),
                param: attempt.and_then(|a| a.param.clone()),
                watched: false,
                ..Default::default()
            };
            let actor = sink.actor.clone();
            let stored = tokio::task::spawn_blocking(move || {
                engine.store().insert_oast_payload(&actor, &new)
            })
            .await;
            if let Ok(Err(e)) = stored {
                tracing::warn!(error = %e.message, "active scan: cannot record an OAST payload");
            }
        }
        Ok(av::oast::OastProbe {
            host_carries_id: p.host_carries_id(),
            id: p.id,
            url: p.url,
            host: p.host,
        })
    }
}

fn backend_probe(p: &av::oast::OastProbe) -> oxytalon_oast::Probe {
    oxytalon_oast::Probe {
        id: p.id.clone(),
        url: p.url.clone(),
        host: p.host.clone(),
    }
}

impl av::oast::Oast for RuleOast {
    fn register(&self) -> av::probe::BoxFuture<'_, Result<av::oast::OastProbe, String>> {
        Box::pin(self.register_as(None))
    }

    fn poll<'a>(
        &'a self,
        probe: &'a av::oast::OastProbe,
    ) -> av::probe::BoxFuture<'a, Result<Vec<av::oast::OastHit>, String>> {
        Box::pin(async move {
            let backend = backend_probe(probe);
            let hits = self.backend.poll(&backend).await.map_err(|e| e.message)?;
            let out = hits
                .iter()
                .map(|i| av::oast::OastHit {
                    kind: match &i.kind {
                        oxytalon_oast::InteractionKind::Http => av::oast::OastHitKind::Http,
                        oxytalon_oast::InteractionKind::Dns => av::oast::OastHitKind::Dns,
                        oxytalon_oast::InteractionKind::Smtp => av::oast::OastHitKind::Smtp,
                        oxytalon_oast::InteractionKind::Other(s) => {
                            av::oast::OastHitKind::Other(s.clone())
                        }
                    },
                    remote_addr: Some(i.remote_addr.clone()).filter(|s| !s.is_empty()),
                })
                .collect();
            if !hits.is_empty()
                && let Some(engine) = self.sink.as_ref().and_then(|s| s.engine.upgrade())
            {
                let tagged = hits.into_iter().map(|i| (probe.id.clone(), i)).collect();
                let _ = tokio::task::spawn_blocking(move || {
                    if let Err(e) = engine.record_oast_hits(tagged, false) {
                        tracing::warn!(error = %e.message, "active scan: cannot record OAST callbacks");
                    }
                })
                .await;
            }
            Ok(out)
        })
    }
}

/// One unit's view of the scan's [`RuleOast`]: probes it registers are
/// recorded with the unit's rule, request and insertion point.
pub(crate) struct UnitOast<'a> {
    pub oast: &'a RuleOast,
    pub attempt: Attempt,
    /// The ids registered, to link the findings they back.
    pub registered: Mutex<Vec<String>>,
}

impl av::oast::Oast for UnitOast<'_> {
    fn register(&self) -> av::probe::BoxFuture<'_, Result<av::oast::OastProbe, String>> {
        Box::pin(async move {
            let p = self.oast.register_as(Some(&self.attempt)).await?;
            self.registered
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(p.id.clone());
            Ok(p)
        })
    }

    fn poll<'a>(
        &'a self,
        probe: &'a av::oast::OastProbe,
    ) -> av::probe::BoxFuture<'a, Result<Vec<av::oast::OastHit>, String>> {
        self.oast.poll(probe)
    }
}

impl ActiveShared {
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst) || self.deadline.is_some_and(|d| Instant::now() >= d)
    }

    /// Count a probe that failed (no response or a send error), grouped by a
    /// short normalised reason, so the summary can say *why* probes failed, and
    /// keep a bounded sample of the failing request so it can say *which*.
    pub fn note_failure(&self, msg: &str, raw: &[u8]) {
        self.failed.fetch_add(1, Ordering::SeqCst);
        let reason = failure_reason(msg);
        *self
            .failures
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(reason.clone())
            .or_insert(0) += 1;
        let mut samples = self
            .failure_samples
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if samples.len() < MAX_FAILURE_SAMPLES {
            samples.push((reason, request_label(raw)));
        }
    }

    /// Record a note about a target the scan could not probe properly (a
    /// baseline that failed, was refused, or redirected). At most
    /// [`MAX_BASELINE_NOTES`] are kept, so one broken host cannot flood them.
    pub fn note_baseline(&self, note: String) {
        let mut notes = self
            .baseline_notes
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if notes.len() < MAX_BASELINE_NOTES && !notes.contains(&note) {
            notes.push(note);
        }
    }
}

/// The most baseline notes a scan keeps in its summary.
pub(crate) const MAX_BASELINE_NOTES: usize = 50;

/// The most failing-request samples a scan keeps in its summary.
pub(crate) const MAX_FAILURE_SAMPLES: usize = 50;

/// A short "METHOD /path" label for a target, from its request's start line,
/// for baseline notes. Rendered HTTP/2 heads start with `:method`/`:path`
/// pseudo-header lines; HTTP/1.x with a request line.
pub(crate) fn request_label(raw: &[u8]) -> String {
    let head = &raw[..raw.len().min(4096)];
    let text = String::from_utf8_lossy(head);
    if text.starts_with(':') {
        // HTTP/2 rendered head: pull :method and :path.
        let mut method = "";
        let mut path = "";
        for line in text.lines() {
            if let Some(v) = line.strip_prefix(":method:") {
                method = v.trim();
            } else if let Some(v) = line.strip_prefix(":path:") {
                path = v.trim();
            }
            if line.is_empty() {
                break;
            }
        }
        format!("{method} {path}").trim().chars().take(80).collect()
    } else {
        let line = text.lines().next().unwrap_or("");
        // "METHOD target HTTP/1.1" → "METHOD target".
        let label = line.rsplit_once(' ').map(|(l, _)| l).unwrap_or(line);
        label.trim().chars().take(80).collect()
    }
}

/// Reduce a failure message to a short, stable reason for grouping. The
/// connection-failure tags from `oxytalon_http::failure` (`[closed]`,
/// `[reset]`, `[tls]`, `[timeout]`, `[invalid]`, `[io]`, `[aborted]`) are the
/// most useful grouping, so prefer a trailing bracketed tag; otherwise fall
/// back to a few leading words of the message.
pub(crate) fn failure_reason(msg: &str) -> String {
    // A connection-failure tag like "... [reset]".
    if let Some(open) = msg.rfind('[')
        && let Some(close) = msg[open..].find(']')
    {
        let tag = &msg[open + 1..open + close];
        if !tag.is_empty() && tag.chars().all(|c| c.is_ascii_lowercase()) {
            return tag.to_string();
        }
    }
    // Common connect-time prefixes kept whole.
    let lower = msg.to_ascii_lowercase();
    for prefix in [
        "cannot connect",
        "upstream proxy",
        "no response",
        "the request budget",
        "the per-host",
        "the scan was stopped",
    ] {
        if lower.starts_with(prefix) {
            return prefix.to_string();
        }
    }
    if lower.starts_with("tls") {
        return "tls".to_string();
    }
    // Otherwise the first few words, bounded, so unlike messages still group.
    let short: String = msg.split_whitespace().take(4).collect::<Vec<_>>().join(" ");
    let short = short.trim_end_matches([':', '.', ',']);
    if short.is_empty() {
        "other".to_string()
    } else {
        short.chars().take(60).collect()
    }
}

/// A probe bound to one target, buffering the exchanges it makes so the job can
/// record the ones that back a finding.
pub(crate) struct ActiveProbe {
    pub shared: std::sync::Arc<ActiveShared>,
    pub target: Target,
    pub host: String,
    /// The target's own request, before any insertion point was attacked. A
    /// probe's raw bytes are compared against it so the session profile leaves
    /// a cookie or header the rule set its own value for alone (see
    /// [`session_send_keep`](crate::Engine::session_send_keep)).
    pub base: Vec<u8>,
    pub buffer: Mutex<Vec<NewFlow>>,
    /// The target's ordinary request and answer.
    pub ordinary: crate::scan_waf::Ordinary,
    pub tally: Mutex<crate::scan_waf::Tally>,
    /// Answers of a WAF or rate limiter to record as evidence of it.
    pub kept: Mutex<Vec<crate::scan_waf::Kept>>,
    pub record_all: bool,
}

/// Attempts a probe makes: the send, plus one retry when a fresh connection is
/// dropped before the target answers.
const PROBE_ATTEMPTS: u32 = 2;

/// A connection that dropped before the target answered, worth one retry on a
/// fresh connection: an overloaded or fragile server (the kind a scan hits)
/// resets connections at random, which would otherwise silently lose the probe
/// and the finding it might prove. Deterministic failures (TLS, a malformed
/// request) and timeouts are not retried.
fn transient_drop(msg: &str) -> bool {
    ["[closed]", "[reset]", "[aborted]", "[io]"]
        .iter()
        .any(|t| msg.contains(t))
}

impl av::Probe for ActiveProbe {
    fn send<'a>(
        &'a self,
        raw: &'a [u8],
    ) -> av::BoxFuture<'a, Result<av::Response, av::ProbeError>> {
        Box::pin(self.send_with(raw, None))
    }

    fn send_within<'a>(
        &'a self,
        raw: &'a [u8],
        at_least: Duration,
    ) -> av::BoxFuture<'a, Result<av::Response, av::ProbeError>> {
        Box::pin(self.send_with(raw, Some(at_least)))
    }

    fn stopped(&self) -> bool {
        self.shared.is_stopped()
    }
}

impl ActiveProbe {
    /// Send through the scan's limits; `timeout` replaces the scan's read
    /// timeout (timing verification waits longer than its delay).
    pub(crate) async fn send_with(
        &self,
        raw: &[u8],
        timeout: Option<Duration>,
    ) -> Result<av::Response, av::ProbeError> {
        let custom;
        let opts = match timeout {
            Some(t) => {
                let mut o = self.shared.opts.clone();
                o.timeout = t.max(o.timeout);
                custom = o;
                &custom
            }
            None => &self.shared.opts,
        };
        let mut drops = 0;
        let mut held_up = 0;
        loop {
            let sent = self.transmit(raw, opts).await?;
            if sent.flow.response.is_none() {
                let msg = sent
                    .flow
                    .error
                    .clone()
                    .unwrap_or_else(|| "no response".into());
                // A fresh connection dropped before responding: try once more
                // so a flaky target does not cost the probe its finding.
                drops += 1;
                if drops < PROBE_ATTEMPTS && transient_drop(&msg) && !self.shared.is_stopped() {
                    self.shared.retried.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
                self.shared.note_failure(&msg, raw);
                return Err(av::ProbeError::Failed(msg));
            }
            let mut resp = response_from_flow(&sent.flow, &self.shared.engine.decode_limits());
            // A block page, a challenge or a rate limit is no answer of the
            // target: a rule never judges it.
            if let Some(i) = self.interference(&sent.flow, &resp).await {
                if held_up < crate::scan_waf::retries(i.kind) && !self.shared.is_stopped() {
                    self.slow_down(&i, held_up);
                    held_up += 1;
                    continue;
                }
                return Err(self.give_up(i, sent.flow).await);
            }
            self.note_answered();
            // When the profile has a logged-out check, a probe answer it reads
            // as logged out raises the flag the scan loop watches, so the
            // profile is logged in again before the next units go out.
            if let Some(check) = &self.shared.check
                && !check.logged_in(resp.status, &resp.raw, &resp.body)
            {
                self.shared.logged_out.store(true, Ordering::SeqCst);
            }
            let idx = {
                let mut buf = self.buffer.lock().unwrap_or_else(|p| p.into_inner());
                buf.push(sent.flow);
                buf.len() - 1
            };
            resp.flow_id = Some(idx as i64);
            return Ok(resp);
        }
    }

    /// Send one request within the scan's limits: stop, budget, per-host cap,
    /// concurrency and rate. The answer may be missing (`flow.error`).
    pub(crate) async fn transmit(
        &self,
        raw: &[u8],
        opts: &SendOptions,
    ) -> Result<oxytalon_replay::Sent, av::ProbeError> {
        if self.shared.is_stopped() {
            return Err(av::ProbeError::Failed("the scan was stopped".into()));
        }
        if self.shared.sent.fetch_add(1, Ordering::SeqCst) >= self.shared.max_requests {
            self.shared.stopped.store(true, Ordering::SeqCst);
            return Err(av::ProbeError::Failed(
                "the request budget was reached".into(),
            ));
        }
        {
            let mut hc = self
                .shared
                .host_counts
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let c = hc.entry(self.host.clone()).or_insert(0);
            if *c >= self.shared.per_host {
                return Err(av::ProbeError::Failed(
                    "the per-host request cap was reached".into(),
                ));
            }
            *c += 1;
        }
        // A concurrency slot and the shared rate, from the scan's own
        // budget or a resource pool's. Held across the send.
        let _slot = self.shared.budget.slot().await;
        let stop = || self.shared.is_stopped();
        self.shared.budget.pace(&self.host, &stop).await;
        let sent = match &self.shared.session {
            Some(u) => {
                // Leave the cookies and headers this probe set its own value
                // for (the attacked insertion point) alone, so the attack
                // reaches the target while the rest of the session is kept.
                let keep = oxytalon_session::Keep::from_diff(&self.base, raw);
                self.shared
                    .engine
                    .session_send_keep(u, &opts.origin, &self.target, raw, opts, true, &keep)
                    .await
                    .map(|s| (s.sent, s.links))
            }
            None => oxytalon_replay::send(self.shared.engine.connector(), &self.target, raw, opts)
                .await
                .map(|s| (s, Vec::new())),
        };
        // A request that would not even send (malformed head with
        // update_content_length): deterministic, so never retried.
        let (sent, links) = match sent {
            Ok(v) => v,
            Err(e) => {
                self.shared.note_failure(&e.message, raw);
                return Err(av::ProbeError::Failed(e.message));
            }
        };
        if !links.is_empty() {
            // Macro flows are already recorded; associate them (not tied
            // to a single probe flow, which is buffered until a finding).
            let _ = self.shared.engine.link_session(&links, None);
        }
        if let Some(r) = &sent.refusal {
            self.shared.refused.fetch_add(1, Ordering::SeqCst);
            return Err(av::ProbeError::OutOfScope(r.message.clone()));
        }
        Ok(sent)
    }
}

/// A finding mapped to the store, ready to record.
pub(crate) struct ActiveResult {
    pub issue: Issue,
    pub payload: Option<String>,
    /// Local buffer indices of the exchanges that back it.
    pub evidence: Vec<usize>,
}

/// Map a rule's finding to a store [`Issue`], redacting the evidence and payload.
pub(crate) fn to_result(f: &av::Finding, rule_id: &str) -> ActiveResult {
    use oxytalon_scan::redact::redact_secrets;
    let alert = f.alert;
    let evidence = Evidence {
        flow_id: None,
        location: f.location,
        start: None,
        end: None,
        excerpt: oxytalon_model::clip(&redact_secrets(&f.evidence), oxytalon_model::EVIDENCE_MAX),
    };
    let issue = Issue {
        check_id: rule_id.to_string(),
        title: alert.name.to_string(),
        severity: alert.severity,
        confidence: f.confidence,
        dedup: Dedup::Path,
        param: f.param.clone(),
        description: alert.description.to_string(),
        remediation: alert.solution.to_string(),
        evidence,
        taxonomy: Taxonomy {
            zap_alert: Some(alert.alert_ref.to_string()),
            cwe: Some(alert.cwe),
            wasc: Some(alert.wasc),
            references: alert.references.iter().map(|s| s.to_string()).collect(),
        },
    };
    ActiveResult {
        issue,
        payload: (!f.payload.is_empty()).then(|| redact_secrets(&f.payload).into_owned()),
        evidence: f.evidence_flow_ids.iter().map(|&i| i as usize).collect(),
    }
}

/// The finding's `check_id`: the active rule id for the alert. We key it on the
/// ZAP alert so every rule and its sub-alerts stay distinct.
/// Most flows a subtree target expands to.
const MAX_SUBTREE_TARGETS: usize = 200;
/// Flows scanned when expanding a subtree (newest first).
const SUBTREE_WINDOW: usize = 5000;

impl Engine {
    /// The newest flow per route under a host and path prefix, as targets.
    fn subtree_flow_ids(&self, host: &str, path: &str) -> Result<Vec<i64>, Error> {
        let reader = self.store().flow_reader()?;
        let q = oxytalon_store::Query::parse(&format!("host:{host}"))
            .map_err(|e| Error::invalid(format!("subtree host: {}", e.message)))?;
        let page = oxytalon_store::Page {
            after: None,
            limit: SUBTREE_WINDOW,
            oldest_first: false,
        };
        let rows = reader.query(&q, page)?;
        let prefix = path.trim_end_matches('/');
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for row in rows {
            let p = oxytalon_store::path_of(&row.target);
            let under = prefix.is_empty() || p == prefix || p.starts_with(&format!("{prefix}/"));
            if !under {
                continue;
            }
            // One target per method + route (query "pages" kept apart), newest
            // first (rows arrive newest first).
            let key = format!(
                "{} {}",
                row.method,
                av::points::route_with_query(&row.target)
            );
            if seen.insert(key) {
                out.push(row.id);
                if out.len() >= MAX_SUBTREE_TARGETS {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Resolve an active scan's targets to base requests.
    pub fn resolve_active_targets(
        &self,
        sel: &ActiveTargetSel,
    ) -> Result<Vec<ActiveTarget>, Error> {
        let mut out = Vec::new();
        match sel {
            ActiveTargetSel::Flows(ids) => {
                for &id in ids {
                    let (target, request, _, _) = self.replay_source(ReplaySource::Flow(id))?;
                    if !request.is_empty() {
                        out.push(ActiveTarget { target, request });
                    }
                }
            }
            ActiveTargetSel::Raw {
                url,
                request,
                sni,
                http_version,
            } => {
                let (target, request, _, _) = self.replay_source(ReplaySource::Raw {
                    url: url.clone(),
                    request: request.clone(),
                    sni: sni.clone(),
                    http_version: *http_version,
                })?;
                if !request.is_empty() {
                    out.push(ActiveTarget { target, request });
                }
            }
            ActiveTargetSel::Api { api, filter } => {
                for id in self.api_flow_ids(*api, filter)? {
                    let (target, request, _, _) = self.replay_source(ReplaySource::Flow(id))?;
                    if !request.is_empty() {
                        out.push(ActiveTarget { target, request });
                    }
                }
            }
            ActiveTargetSel::Subtree { host, path } => {
                for id in self.subtree_flow_ids(host, path)? {
                    if let Ok((target, request, _, _)) = self.replay_source(ReplaySource::Flow(id))
                        && !request.is_empty()
                    {
                        out.push(ActiveTarget { target, request });
                    }
                }
            }
        }
        if out.is_empty() {
            return Err(Error::invalid("no targets to scan"));
        }
        Ok(out)
    }

    /// Resolve, select rules, find insertion points and estimate the request
    /// count without sending anything.
    pub fn prepare_active(&self, spec: &ActiveSpec) -> Result<PreparedActive, Error> {
        self.require_module("scanner.active")?;
        validate_active_limits(&spec.limits)?;
        if let Some(name) = &spec.pool {
            self.pool(name)?;
        }
        let mut targets = self.resolve_active_targets(&spec.targets)?;
        let policy = spec.policy.clone();
        let rules: Vec<Box<dyn ActiveRule>> = self
            .all_active_rules()
            .into_iter()
            .filter(|r| policy.effective(r.as_ref()).enabled)
            .collect();
        if rules.is_empty() {
            return Err(Error::invalid("the policy enables no active rules"));
        }
        if spec.scan_forms {
            self.add_form_targets(&spec.targets, &mut targets);
        }
        let mut points: Vec<Vec<av::InsertionPoint>> = targets
            .iter()
            .map(|t| av::points(&t.request, &spec.points))
            .collect();
        if spec.found_inputs {
            self.add_found_points(&targets, &mut points)?;
        }
        let mut units = Vec::new();
        let mut estimated = 0u64;
        for (ti, pts) in points.iter().enumerate() {
            for (ri, rule) in rules.iter().enumerate() {
                let strength = policy.effective(rule.as_ref()).strength;
                match rule.scope() {
                    av::RuleScope::Param => {
                        for pi in 0..pts.len() {
                            units.push(ActiveUnit {
                                target: ti,
                                rule: ri,
                                point: Some(pi),
                            });
                            estimated += est_requests(rule.as_ref(), strength);
                        }
                    }
                    _ => {
                        units.push(ActiveUnit {
                            target: ti,
                            rule: ri,
                            point: None,
                        });
                        estimated += est_requests(rule.as_ref(), strength);
                    }
                }
            }
        }
        // Each target is probed once for its baseline, too.
        estimated += targets.len() as u64;
        // Verification re-tests findings: a share of the rules' requests,
        // at most its share of the budget.
        let (n, d) = verify_share(spec.verification);
        let verify_reserve = (estimated * n)
            .div_ceil(d)
            .min(verify_budget(spec.verification, spec.limits.max_requests));
        let estimated = (estimated + verify_reserve).min(spec.limits.max_requests);
        let has_intrusive = rules.iter().any(|r| r.intrusive());
        Ok(PreparedActive {
            targets,
            rules,
            points,
            units,
            estimated_requests: estimated,
            has_intrusive,
            verification: spec.verification,
            verify_reserve,
        })
    }

    /// Add the hidden inputs Param Miner found on each target as extra
    /// insertion points, so the scan attacks inputs the request does not
    /// Append targets built from the HTML forms on each recorded page of the
    /// scan. Only flow-based targets (Flows and Subtree) have a recorded
    /// response to read forms from; a raw request has none. Bounded per page
    /// and across the scan; same-origin forms only. Errors reading one flow
    /// are skipped, never fatal.
    fn add_form_targets(&self, sel: &ActiveTargetSel, targets: &mut Vec<ActiveTarget>) {
        let ids: Vec<i64> = match sel {
            ActiveTargetSel::Flows(ids) => ids.clone(),
            ActiveTargetSel::Subtree { host, path } => {
                self.subtree_flow_ids(host, path).unwrap_or_default()
            }
            ActiveTargetSel::Api { api, filter } => {
                self.api_flow_ids(*api, filter).unwrap_or_default()
            }
            ActiveTargetSel::Raw { .. } => return,
        };
        let dnc = oxytalon_crawl::spa::DoNotClick::default();
        let decode = self.decode_limits();
        let mut seen = std::collections::HashSet::new();
        let mut extra = Vec::new();
        for id in ids {
            if extra.len() >= crate::active::MAX_FORM_TARGETS {
                break;
            }
            // replay_source takes the reader lock, so resolve the base request
            // before holding the reader for the form derivation below.
            let Ok((target, request, _, _)) = self.replay_source(ReplaySource::Flow(id)) else {
                continue;
            };
            let room = crate::active::MAX_FORM_TARGETS - extra.len();
            let reader = self.reader();
            let Ok(flow) = reader.flow(id) else { continue };
            let scan = crate::active_forms::FormScan {
                reader: &reader,
                decode: &decode,
                dnc: &dnc,
            };
            let got = crate::active_forms::form_targets(
                &scan,
                &flow,
                &request,
                &target,
                &mut seen,
                MAX_FORMS_PER_PAGE.min(room),
            );
            drop(reader);
            extra.extend(got);
        }
        targets.extend(extra);
    }

    /// Add the hidden inputs Param Miner found on each target as extra
    /// insertion points, so the scan attacks inputs the request does not
    /// carry. Query, form, header and cookie inputs only (added as HTTP/1.x);
    /// JSON and others, and HTTP/2 rendered heads, are left to the request's
    /// own points. Bounded per target; duplicates of a point already present
    /// are skipped.
    fn add_found_points(
        &self,
        targets: &[ActiveTarget],
        points: &mut [Vec<av::InsertionPoint>],
    ) -> Result<(), Error> {
        const MAX_FOUND: usize = 50;
        let reader = self.reader();
        for (ti, t) in targets.iter().enumerate() {
            // HTTP/1.x request lines only (an h2 rendered head starts with ':').
            if t.request.first() == Some(&b':') {
                continue;
            }
            let method = av::raw::method(&t.request);
            let full = av::raw::target(&t.request);
            let path = full.split('?').next().unwrap_or("").to_string();
            if path.is_empty() {
                continue;
            }
            let host = t.target.host.to_ascii_lowercase();
            let found = reader.miner_inputs(&MinerInputQuery {
                host: Some(&host),
                path: Some(&path),
                location: None,
                job_id: None,
                limit: MAX_FOUND * 4,
            })?;
            let mut present: HashSet<String> = points[ti].iter().map(|p| p.label()).collect();
            let mut added = 0usize;
            for inp in found {
                if added >= MAX_FOUND {
                    break;
                }
                // Exact endpoint only (the query also returns sub-paths).
                if inp.path != path || !inp.method.eq_ignore_ascii_case(&method) {
                    continue;
                }
                let kind = match inp.location.as_str() {
                    "query" => av::PointKind::Query,
                    "form" => av::PointKind::Form,
                    "header" => av::PointKind::Header,
                    "cookie" => av::PointKind::Cookie,
                    // json / json:a.b and anything else: left to normal points.
                    _ => continue,
                };
                let Some(pt) = av::InsertionPoint::added(kind, &inp.name, &inp.value) else {
                    continue;
                };
                if present.insert(pt.label()) {
                    points[ti].push(pt);
                    added += 1;
                }
            }
        }
        Ok(())
    }

    /// Store answers of a WAF or rate limiter as flows and job results, so a
    /// person can see what stood in the way.
    pub(crate) fn record_waf_answers(
        &self,
        job_id: i64,
        rule_id: &str,
        kept: &[crate::scan_waf::Kept],
        result_seq: &AtomicU64,
    ) -> Result<(), Error> {
        for k in kept {
            let flow_id = self.store().insert_flow(&k.flow)?.0;
            self.store().insert_job_result(&JobResult {
                job_id,
                seq: result_seq.fetch_add(1, Ordering::SeqCst),
                flow_id: Some(flow_id),
                payloads: vec![None],
                status: k.flow.status,
                length: k.flow.response.as_ref().map(|r| r.body.len() as u64),
                time_ms: k.flow.duration_ms,
                words: None,
                lines: None,
                matches: Vec::new(),
                anomalies: Vec::new(),
                error: Some(format!("not tested: {}", k.reason)),
                refused: false,
                extra: Some(serde_json::json!({ "rule": rule_id })),
                outcome: None,
            })?;
        }
        Ok(())
    }

    /// Persist the probe flows that back a unit's findings and out-of-band
    /// watches (or all, with `record_all`), tag them to the job, and record
    /// the findings. Each watch's `evidence_flow_ids` become real flow ids.
    /// Runs on a blocking thread (store access).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_active_unit(
        &self,
        job_id: i64,
        actor: &Origin,
        target: &ActiveTarget,
        base: Option<oxytalon_store::FindingBase>,
        buffer: Vec<NewFlow>,
        rule_id: &str,
        findings: Vec<av::Finding>,
        verified: Vec<Option<crate::scan_verify::Verified>>,
        watches: &mut [av::Finding],
        record_all: bool,
        result_seq: &AtomicU64,
    ) -> Result<ActiveRecorded, Error> {
        let results: Vec<ActiveResult> = findings.iter().map(|f| to_result(f, rule_id)).collect();
        // Which buffered flows to persist: those backing a finding, or all.
        let mut wanted: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
        for r in &results {
            wanted.extend(r.evidence.iter().copied());
        }
        for w in watches.iter() {
            wanted.extend(w.evidence_flow_ids.iter().map(|&i| i as usize));
        }
        if record_all {
            wanted.extend(0..buffer.len());
        }
        // Verification exchanges are recorded on their own (component
        // `verify`), never as the rule's probes.
        let verify_idx: std::collections::BTreeSet<usize> = verified
            .iter()
            .flatten()
            .flat_map(|v| v.flows.iter().map(|(i, _)| *i))
            .collect();
        wanted.retain(|i| !verify_idx.contains(i));
        // Persist and remember local index -> real flow id.
        let mut ids: HashMap<usize, i64> = HashMap::new();
        for idx in wanted {
            if let Some(flow) = buffer.get(idx) {
                let id = self.store().insert_flow(flow)?.0;
                let seq = result_seq.fetch_add(1, Ordering::SeqCst);
                let payload = results
                    .iter()
                    .find(|r| r.evidence.contains(&idx))
                    .and_then(|r| r.payload.clone())
                    .or_else(|| {
                        watches
                            .iter()
                            .find(|w| w.evidence_flow_ids.contains(&(idx as i64)))
                            .map(|w| oxytalon_scan::redact::redact_secrets(&w.payload).into_owned())
                    });
                self.store().insert_job_result(&JobResult {
                    job_id,
                    seq,
                    flow_id: Some(id),
                    payloads: vec![payload],
                    status: flow.status,
                    length: flow.response.as_ref().map(|r| r.body.len() as u64),
                    time_ms: flow.duration_ms,
                    words: None,
                    lines: None,
                    matches: Vec::new(),
                    anomalies: Vec::new(),
                    error: flow.error.clone(),
                    refused: false,
                    extra: None,
                    outcome: None,
                })?;
                ids.insert(idx, id);
            }
        }
        for w in watches.iter_mut() {
            w.evidence_flow_ids = w
                .evidence_flow_ids
                .iter()
                .filter_map(|i| ids.get(&(*i as usize)).copied())
                .collect();
        }
        let mut verify_ids: HashMap<usize, i64> = HashMap::new();
        for v in verified.iter().flatten() {
            for (idx, note) in &v.flows {
                let Some(flow) = buffer.get(*idx) else {
                    continue;
                };
                let source = oxytalon_store::FlowSource {
                    component: "verify".into(),
                    job_id: Some(job_id),
                    identity: None,
                    test: Some(format!("{rule_id}: {note}").chars().take(200).collect()),
                    person: None,
                };
                verify_ids.insert(*idx, self.store_flow_as(flow, source)?);
            }
        }
        let mut out = ActiveRecorded::default();
        let (scheme, host, port, path) = finding_place(target);
        let mut verified = verified.into_iter();
        for (f, r) in findings.iter().zip(&results) {
            let v = verified.next().flatten();
            let flow_ids: Vec<i64> = f
                .evidence_flow_ids
                .iter()
                .filter_map(|i| ids.get(&(*i as usize)).copied())
                .collect();
            let flow_ids = if flow_ids.is_empty() {
                ids.values().copied().take(1).collect()
            } else {
                flow_ids
            };
            let pending = crate::collaborator::PendingFinding {
                job_id,
                actor: actor.clone(),
                issue: r.issue.clone(),
                payload: r.payload.clone(),
                flow_ids,
                scheme,
                host: host.clone(),
                port,
                path: path.clone(),
                source: oxytalon_store::OAST_SOURCE_ACTIVE.to_string(),
                base: base.clone(),
            };
            let (new, first) = self.record_pending_finding(&pending)?;
            if let (Some(fid), Some(v)) = (first, v) {
                self.record_scan_verification(job_id, actor, fid, &v, &verify_ids)?;
            }
            out.new += new;
            out.finding_ids.push(first);
        }
        Ok(out)
    }
}

impl Engine {
    /// Keep a finding's proof and record its verification (which sets the
    /// tier).
    fn record_scan_verification(
        &self,
        job_id: i64,
        actor: &Origin,
        finding_id: i64,
        v: &crate::scan_verify::Verified,
        flow_ids: &HashMap<usize, i64>,
    ) -> Result<(), Error> {
        use oxytalon_active::verify::Verdict;
        use oxytalon_store::{NewVerification, VerifyOutcome, VerifyTrigger};
        let flows: Vec<i64> = v
            .flows
            .iter()
            .filter_map(|(i, _)| flow_ids.get(i).copied())
            .collect();
        let outcome = match v.outcome.verdict {
            Verdict::Confirmed => VerifyOutcome::Confirmed,
            Verdict::Reproduced => VerifyOutcome::Reproduced,
            Verdict::Inconclusive => VerifyOutcome::Inconclusive,
            Verdict::Refuted => VerifyOutcome::Refuted,
        };
        let mut store = self.store();
        store.set_finding_proof(finding_id, &v.proof_json)?;
        store.record_verification(&NewVerification {
            finding_id,
            actor,
            job_id: Some(job_id),
            trigger: VerifyTrigger::Scan,
            verifier: &v.outcome.verifier,
            outcome,
            tier: None,
            flows: &flows,
            note: Some(&v.outcome.note),
        })?;
        Ok(())
    }
}

/// What [`Engine::record_active_unit`] recorded.
#[derive(Debug, Default)]
pub(crate) struct ActiveRecorded {
    /// New findings raised.
    pub new: u64,
    /// Each finding's id, in order (`None` when it had no flow to attach to).
    pub finding_ids: Vec<Option<i64>>,
}

/// Where an active finding is recorded: scheme, host, port and path.
pub(crate) fn finding_place(
    target: &ActiveTarget,
) -> (oxytalon_model::Scheme, String, u16, String) {
    let path = oxytalon_store::path_of(&request_target(&target.request)).to_string();
    let path = path.split(';').next().unwrap_or("/").to_string();
    (
        target.target.scheme,
        target.target.host.clone(),
        target.target.port,
        path,
    )
}

/// The request target (path and query) of a raw request's start line.
pub(crate) fn request_target(raw: &[u8]) -> String {
    let head = raw.split(|&b| b == b'\n').next().unwrap_or(raw);
    let line = String::from_utf8_lossy(head);
    line.split(' ').nth(1).unwrap_or("/").to_string()
}

fn validate_active_limits(l: &ActiveLimits) -> Result<(), Error> {
    if l.concurrency == 0 || l.concurrency > crate::jobs::MAX_CONCURRENCY {
        return Err(Error::invalid(format!(
            "concurrency must be 1 to {}",
            crate::jobs::MAX_CONCURRENCY
        )));
    }
    if !(l.rate_per_s > 0.0 && l.rate_per_s <= crate::jobs::MAX_RATE) {
        return Err(Error::invalid(format!(
            "the rate must be above 0 and at most {}/s",
            crate::jobs::MAX_RATE
        )));
    }
    if l.max_requests == 0 || l.max_requests > crate::jobs::MAX_MAX_REQUESTS {
        return Err(Error::invalid(format!(
            "max_requests must be 1 to {}",
            crate::jobs::MAX_MAX_REQUESTS
        )));
    }
    if l.per_host == 0 {
        return Err(Error::invalid("the per-host cap must be at least 1"));
    }
    Ok(())
}

/// Build a replay target from a session target.
pub(crate) fn target_for(t: &SessionTarget) -> Target {
    target_of(t)
}

/// The settings key for the project's default active-scan policy.
pub const ACTIVE_POLICY_KEY: &str = "active.policy";

/// One active rule, for listings (`oxytalon active rules`).
#[derive(Debug, Clone, serde::Serialize)]
pub struct ActiveRuleInfo {
    pub id: String,
    pub name: String,
    pub zap_plugin_id: u32,
    pub cwe: u32,
    pub wasc: u32,
    pub category: String,
    pub intrusive: bool,
    pub scope: String,
    /// Whether the project's default policy runs this rule.
    pub enabled: bool,
    /// The alert refs the rule can raise.
    pub alerts: Vec<String>,
}

impl Engine {
    /// Every active rule, with how the project's default policy runs it.
    pub fn active_rules(&self) -> Result<Vec<ActiveRuleInfo>, Error> {
        let policy = self.active_policy()?;
        Ok(self
            .all_active_rules()
            .into_iter()
            .map(|r| {
                let scope = match r.scope() {
                    av::RuleScope::Param => "param",
                    av::RuleScope::Page => "page",
                    av::RuleScope::Host => "host",
                };
                ActiveRuleInfo {
                    id: r.id().to_string(),
                    name: r.name().to_string(),
                    zap_plugin_id: r.zap_plugin_id(),
                    cwe: r.cwe(),
                    wasc: r.wasc(),
                    category: r.category().as_str().to_string(),
                    intrusive: r.intrusive(),
                    scope: scope.to_string(),
                    enabled: policy.effective(r.as_ref()).enabled,
                    alerts: r.alerts().iter().map(|a| a.alert_ref.to_string()).collect(),
                }
            })
            .collect())
    }

    /// The project's default active-scan policy (the built-in default when
    /// none is stored).
    pub fn active_policy(&self) -> Result<Policy, Error> {
        match self.store().setting(ACTIVE_POLICY_KEY)? {
            Some(v) => serde_json::from_value(v)
                .map_err(|e| Error::internal(format!("stored active policy is corrupt: {e}"))),
            None => Ok(Policy::default()),
        }
    }

    /// Store the project's default active-scan policy (people only; audited
    /// as `active.policy.set`). The policy is validated against the known
    /// rules.
    pub fn set_active_policy(&self, actor: &Origin, policy: Policy) -> Result<Policy, Error> {
        self.require_module("scanner.active")?;
        crate::agent::human_only(actor, "change the active-scan policy")?;
        let policy = policy
            .validate(&self.all_active_rules())
            .map_err(Error::invalid)?;
        let value = serde_json::to_value(&policy).map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            ACTIVE_POLICY_KEY,
            &value,
            "active.policy.set",
            &serde_json::json!({}),
        )?;
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in intrusive rule with a stable id for the opt-in assertions.
    struct Heavy;
    impl ActiveRule for Heavy {
        fn id(&self) -> &'static str {
            "test/heavy"
        }
        fn name(&self) -> &'static str {
            "Heavy"
        }
        fn zap_plugin_id(&self) -> u32 {
            0
        }
        fn cwe(&self) -> u32 {
            0
        }
        fn wasc(&self) -> u32 {
            0
        }
        fn category(&self) -> av::Category {
            av::Category::Other
        }
        fn alerts(&self) -> &'static [&'static av::AlertDef] {
            &[]
        }
        fn intrusive(&self) -> bool {
            true
        }
        fn scan<'a>(&'a self, _cx: &'a av::Cx<'a>) -> av::BoxFuture<'a, ()> {
            Box::pin(async {})
        }
    }

    fn prepared(rules: Vec<Box<dyn ActiveRule>>) -> PreparedActive {
        let has_intrusive = rules.iter().any(|r| r.intrusive());
        PreparedActive {
            targets: Vec::new(),
            rules,
            points: Vec::new(),
            units: Vec::new(),
            estimated_requests: 7,
            has_intrusive,
            verification: VerifyLevel::Standard,
            verify_reserve: 1,
        }
    }

    #[test]
    fn approvals_flag_intrusive_rules_as_an_opt_in() {
        let p = prepared(vec![Box::new(Heavy)]);
        assert!(
            p.summary()
                .starts_with("OPT-IN to intrusive rules (test/heavy); "),
            "{}",
            p.summary()
        );
        assert_eq!(p.plan()["has_intrusive"], true);
        // A set with no intrusive rule does not flag an opt-in.
        let non_intrusive: Vec<Box<dyn ActiveRule>> = av::all_rules()
            .into_iter()
            .filter(|r| !r.intrusive())
            .collect();
        let p = prepared(non_intrusive);
        assert!(!p.summary().contains("OPT-IN"), "{}", p.summary());
        assert!(p.summary().contains("~7 request(s)"));
        // The default policy leaves an intrusive rule off; opting in turns it on.
        let mut policy = Policy::default();
        assert!(!policy.effective(&Heavy).enabled);
        policy.include_intrusive = true;
        assert!(policy.effective(&Heavy).enabled);
    }

    #[test]
    fn findings_map_to_the_rule_id_with_redacted_evidence() {
        static A: av::AlertDef = av::AlertDef {
            alert_ref: "40018",
            name: "SQL Injection",
            severity: oxytalon_model::Severity::High,
            confidence: oxytalon_model::Confidence::Medium,
            cwe: 89,
            wasc: 19,
            description: "d",
            solution: "s",
            references: &[],
        };
        let mut f = A.raise(Some("query:id".into()), "near key AKIAIOSFODNN7EXAMPLE");
        f.payload = "1'".into();
        f.evidence_flow_ids = vec![0];
        let r = to_result(&f, "active/sql-injection");
        assert_eq!(r.issue.check_id, "active/sql-injection");
        assert_eq!(r.issue.param.as_deref(), Some("query:id"));
        assert_eq!(r.issue.taxonomy.zap_alert.as_deref(), Some("40018"));
        assert_eq!(r.issue.taxonomy.cwe, Some(89));
        assert_eq!(r.payload.as_deref(), Some("1'"));
        assert_eq!(r.evidence, vec![0]);
        assert!(
            !r.issue.evidence.excerpt.contains("AKIAIOSFODNN7EXAMPLE"),
            "{}",
            r.issue.evidence.excerpt
        );
    }

    #[test]
    fn failure_reasons_group_by_connection_tag_then_prefix() {
        // A trailing connection-failure tag is the reason.
        assert_eq!(failure_reason("read from target failed [reset]"), "reset");
        assert_eq!(
            failure_reason("target closed the connection [closed]"),
            "closed"
        );
        assert_eq!(failure_reason("handshake failed [tls]"), "tls");
        // Connect-time prefixes are kept whole.
        assert_eq!(failure_reason("cannot connect: refused"), "cannot connect");
        assert_eq!(failure_reason("no response"), "no response");
        assert_eq!(failure_reason("tls: certificate verify failed"), "tls");
        // An uppercase bracketed value is not a tag; fall back to words.
        assert_eq!(
            failure_reason("weird [ABORT] thing happened now"),
            "weird [ABORT] thing happened"
        );
        // Empty message groups as "other".
        assert_eq!(failure_reason("   "), "other");
    }

    #[test]
    fn request_label_reads_the_start_line() {
        assert_eq!(
            request_label(b"POST /dns-lookup.php HTTP/1.1\r\nHost: x\r\n\r\n"),
            "POST /dns-lookup.php"
        );
        assert_eq!(
            request_label(b":method: GET\r\n:path: /admin\r\n:authority: x\r\n\r\n"),
            "GET /admin"
        );
    }
}

#[cfg(test)]
mod oast_adapter_tests {
    use super::RuleOast;
    use oxytalon_active::oast::{Oast as _, OastHitKind};
    use oxytalon_oast::{
        BoxFuture, Interaction, InteractionKind, Oast as BackendOast, Probe, Provider,
    };
    use std::sync::Arc;
    use std::time::SystemTime;

    /// A fake backend: one probe, and a poll that returns one interaction of a
    /// chosen protocol so the adapter's kind mapping can be checked.
    struct FakeBackend {
        protocol: &'static str,
    }

    impl BackendOast for FakeBackend {
        fn protocols(&self) -> &'static [&'static str] {
            &["dns", "http"]
        }
        fn register(&self) -> BoxFuture<'_, oxytalon_oast::Result<Probe>> {
            Box::pin(async {
                Ok(Probe {
                    id: "deadbeef".into(),
                    url: "http://deadbeef.oast.test".into(),
                    host: "deadbeef.oast.test".into(),
                })
            })
        }
        fn poll<'a>(
            &'a self,
            _probe: &'a Probe,
        ) -> BoxFuture<'a, oxytalon_oast::Result<Vec<Interaction>>> {
            let kind = InteractionKind::parse(self.protocol);
            Box::pin(async move {
                Ok(vec![Interaction {
                    kind,
                    remote_addr: "203.0.113.5".into(),
                    at: SystemTime::now(),
                    raw: "ignored".into(),
                }])
            })
        }
        fn provider(&self) -> &str {
            "fake"
        }
        fn kind(&self) -> Provider {
            Provider::Interactsh
        }
        fn close(&self) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    #[tokio::test]
    async fn adapts_register_and_maps_the_hit_kind() {
        let adapter = RuleOast::new(Arc::new(FakeBackend { protocol: "dns" }));
        let probe = adapter.register().await.unwrap();
        assert_eq!(probe.id, "deadbeef");
        assert!(probe.host_carries_id, "host contains the id");
        let hits = adapter.poll(&probe).await.unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].kind, OastHitKind::Dns);
        assert_eq!(hits[0].remote_addr.as_deref(), Some("203.0.113.5"));
    }

    #[tokio::test]
    async fn maps_an_unknown_protocol_to_other() {
        let adapter = RuleOast::new(Arc::new(FakeBackend { protocol: "ldap" }));
        let probe = adapter.register().await.unwrap();
        let hits = adapter.poll(&probe).await.unwrap();
        assert_eq!(hits[0].kind, OastHitKind::Other("ldap".into()));
    }
}
