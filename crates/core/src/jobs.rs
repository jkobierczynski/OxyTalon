//! Jobs: fuzz runs and races, with state, progress, pause and cancel.
//!
//! A job is created in the store (state `queued`, audited as `fuzz.start`
//! or `race.start`) and run by a task on the engine's runtime. Every state
//! change and, at most every [`PROGRESS_EVERY`], its progress go on the
//! event bus as [`EventKind::JobUpdated`] and into the store. A job ends
//! `done` (all requests sent, or a stop condition met: see `message`),
//! `cancelled`, `failed`, or `interrupted` (the daemon stopped; a restarted
//! daemon marks jobs left live that way too).
//!
//! Each request goes through `oxytalon_replay::send` (or its race variant):
//! the scope-checked connector and the replay request checks (path, `Host`
//! or `:authority`, SNI). A request scope refuses is never sent; it is
//! counted (`refused`) and listed as a result without a flow. Sent requests
//! are recorded as flows with the job's actor as origin and linked to the
//! job by their result row, which holds only metadata.
//!
//! Agents start jobs through [`Engine::perform`]: one approval for the
//! whole job, showing the base request, the insertion points, the payload
//! counts and the limits, and the budget counts every planned request.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_fuzz::grep::{MAX_GREPS, Matcher};
use oxytalon_fuzz::{Plan, Template, count_lines, count_words};
use oxytalon_model::{
    Error, ErrorCode, HttpVersion, NewFlow, NewWsMessage, Origin, ReplaySettings, WsDirection,
    WsOpcode,
};
use oxytalon_replay::SendOptions;
use oxytalon_replay::race::{MAX_RACE, RaceReport};
use oxytalon_store::{
    JobProgress, JobRecord, JobResult, ResultPage, ResultQuery, SessionRef, SessionTarget, now_ms,
};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::active::{
    ActiveProbe, ActiveShared, ActiveSpec, PreparedActive, RuleOast, response_from_flow, target_for,
};
use crate::replay::{ReplaySource, target_of};
use crate::session::{SessionSel, SessionUse};
pub use crate::ws::WsStep;
use crate::ws::{DEFAULT_SETTLE, MAX_STEPS, WsQuery};
use crate::{Engine, EventKind};
pub use oxytalon_fuzz::{
    Attack, AutoKind, CaseMode, DateUnit, Grep, GrepKind, Markers, PayloadSet, Processor,
    RecursiveGrep, Source, VariantKind,
};
pub use oxytalon_model::FollowRedirects;
pub use oxytalon_replay::race::MAX_RACE as MAX_RACE_REQUESTS;
pub use oxytalon_store::ws::{MAX_WS_LIMIT, WsMessage};
pub use oxytalon_store::{
    JobRecord as Job, JobResult as JobResultRow, ResultPage as JobResultPage,
    ResultQuery as JobResultQuery, ResultSort,
};

/// Requests in flight at once, by default and at most.
pub const DEFAULT_CONCURRENCY: u32 = 4;
pub const MAX_CONCURRENCY: u32 = 64;
/// Requests per second, by default and at most (0 is refused: there is
/// always a limit).
pub const DEFAULT_RATE: f64 = 10.0;
pub const MAX_RATE: f64 = 1000.0;
/// Requests per job, by default and at most.
pub const DEFAULT_MAX_REQUESTS: u64 = 10_000;
pub const MAX_MAX_REQUESTS: u64 = 1_000_000;
/// Timeout per request, by default and at most.
pub const DEFAULT_JOB_TIMEOUT_MS: u64 = 15_000;
pub const MAX_JOB_TIMEOUT_MS: u64 = 600_000;
/// Requests an error-rate stop condition waits for before it applies.
pub const MIN_ERROR_SAMPLES: u64 = 20;
/// How often progress is published while a job runs.
pub const PROGRESS_EVERY: Duration = Duration::from_millis(250);
/// Job listings: default and maximum page.
pub const DEFAULT_JOB_LIMIT: usize = 50;
pub const MAX_JOB_LIMIT: usize = 1000;
/// Result pages: default and maximum.
pub const DEFAULT_RESULT_LIMIT: usize = 100;
pub const MAX_RESULT_LIMIT: usize = 1000;
/// Payload text kept per insertion point in a result.
const PAYLOAD_TEXT_MAX: usize = 256;

/// Where a job's base request comes from.
#[derive(Debug, Clone)]
pub enum JobSource {
    Flow(i64),
    /// A replay session, by name or id.
    Session(String),
    Raw {
        url: String,
        request: Vec<u8>,
        sni: Option<String>,
        http_version: Option<HttpVersion>,
    },
    /// Already resolved: what an approval holds, so the approved job sends
    /// exactly what the person saw.
    Resolved {
        target: SessionTarget,
        request: Vec<u8>,
    },
}

/// How insertion points are chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PointSpec {
    /// Marked in the request with a marker pair; the markers are removed.
    Markers(Markers),
    /// Found automatically (an empty list means the default kinds).
    Auto(Vec<AutoKind>),
}

impl Default for PointSpec {
    fn default() -> Self {
        PointSpec::Markers(Markers::default())
    }
}

/// Conditions that end a job early (state `done`, with the reason).
#[derive(Debug, Clone, Default, PartialEq, Serialize, serde::Deserialize)]
#[serde(default)]
pub struct StopOn {
    /// Stop when a response has one of these status codes.
    pub statuses: Vec<u16>,
    /// Stop when failed requests (connection errors, timeouts; not scope
    /// refusals) reach this share of those sent, once [`MIN_ERROR_SAMPLES`]
    /// were sent. 0 to 1.
    pub error_rate: Option<f64>,
    /// Stop when a response takes at least this long.
    pub max_time_ms: Option<u64>,
    /// Stop the job when this many requests in a row end throttled (every
    /// retry throttled). Fuzz jobs only; `None` means
    /// [`crate::fuzz_run::DEFAULT_STOP_THROTTLED`], 0 never. A job stopped
    /// so can be continued later.
    pub throttled: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
#[serde(default)]
pub struct JobLimits {
    /// Requests in flight at most.
    pub concurrency: u32,
    /// Requests per second to the target host at most.
    pub rate_per_s: f64,
    /// The hard cap on requests (baseline included; retries not counted).
    pub max_requests: u64,
    pub timeout_ms: u64,
    pub stop: StopOn,
    /// Fuzz jobs: times a throttled or unreachable request is sent again
    /// (after `Retry-After` or exponential backoff with jitter).
    pub max_retries: u32,
    /// Fuzz jobs: requests per second to one endpoint (method and route) at
    /// most, if limited.
    pub endpoint_rate: Option<f64>,
    /// Fuzz jobs: halve concurrency and rate on throttling and grow them
    /// back while answers are good (never above `concurrency` and
    /// `rate_per_s`).
    pub adaptive: bool,
}

impl Default for JobLimits {
    fn default() -> Self {
        Self {
            concurrency: DEFAULT_CONCURRENCY,
            rate_per_s: DEFAULT_RATE,
            max_requests: DEFAULT_MAX_REQUESTS,
            timeout_ms: DEFAULT_JOB_TIMEOUT_MS,
            stop: StopOn::default(),
            max_retries: oxytalon_fuzz::throttle::DEFAULT_MAX_RETRIES,
            endpoint_rate: None,
            adaptive: true,
        }
    }
}

impl JobLimits {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.concurrency == 0 || self.concurrency > MAX_CONCURRENCY {
            return Err(Error::invalid(format!(
                "concurrency must be 1 to {MAX_CONCURRENCY}"
            )));
        }
        if !(self.rate_per_s > 0.0 && self.rate_per_s <= MAX_RATE) {
            return Err(Error::invalid(format!(
                "the rate must be above 0 and at most {MAX_RATE} requests per second"
            )));
        }
        if self.max_requests == 0 || self.max_requests > MAX_MAX_REQUESTS {
            return Err(Error::invalid(format!(
                "max_requests must be 1 to {MAX_MAX_REQUESTS}"
            )));
        }
        if self.timeout_ms == 0 || self.timeout_ms > MAX_JOB_TIMEOUT_MS {
            return Err(Error::invalid(format!(
                "the timeout must be 1 ms to {} s",
                MAX_JOB_TIMEOUT_MS / 1000
            )));
        }
        if let Some(r) = self.stop.error_rate
            && !(0.0..=1.0).contains(&r)
        {
            return Err(Error::invalid("the error rate must be between 0 and 1"));
        }
        if self.max_retries > oxytalon_fuzz::throttle::MAX_RETRIES {
            return Err(Error::invalid(format!(
                "max_retries must be 0 to {}",
                oxytalon_fuzz::throttle::MAX_RETRIES
            )));
        }
        if let Some(r) = self.endpoint_rate
            && !(r > 0.0 && r <= MAX_RATE)
        {
            return Err(Error::invalid(format!(
                "the endpoint rate must be above 0 and at most {MAX_RATE} requests per second"
            )));
        }
        Ok(())
    }
}

/// A fuzz job, as asked for.
#[derive(Debug, Clone)]
pub struct FuzzSpec {
    pub source: JobSource,
    pub points: PointSpec,
    pub attack: Attack,
    pub sets: Vec<PayloadSet>,
    /// Per insertion point, `Some(q)` makes the point copy the payload
    /// placed at point `q` ("copy other payload"); empty or all-`None`
    /// means no copies. Pitchfork or cluster bomb, one set per point.
    pub copies: Vec<Option<usize>>,
    pub limits: JobLimits,
    pub grep: Vec<Grep>,
    /// Rewrite `Content-Length` values to the body length in each request.
    pub update_content_length: bool,
    /// Send the base request (every point at its default) first, as result
    /// 0; anomaly hints compare against it.
    pub baseline: bool,
    /// Send every request with this session profile (applied after the
    /// payloads are placed).
    pub session: Option<SessionSel>,
    /// Fuzz a WebSocket message instead of an HTTP request: the source is a
    /// captured WebSocket handshake flow, the template is that connection's
    /// last client message, and every payload goes out on a new connection
    /// after the client's earlier messages. `None` means HTTP.
    pub ws: Option<WsFuzzSpec>,
    /// Run every payload through this workflow (after the set's
    /// processors): its `payload` variable is the payload and its `output`
    /// is what goes in. It must not send. A run that fails or sets no
    /// output means that request is not sent (its result says why).
    pub payload_workflow: Option<PayloadWorkflow>,
    /// Expand transform tags (`<@base64>..</@base64>`) in every request after
    /// its payloads are placed; the flow keeps the tagged request as
    /// `original_request`. HTTP only.
    pub transform: bool,
    /// Flag a result `reflected` (an anomaly) when one of the request's
    /// processed payloads is found in the response (Burp's "grep payloads").
    pub flag_reflected: bool,
    /// Follow redirects in each response (`Never` means no). Every hop is a
    /// send of its own, scope-checked and recorded as a flow; the final
    /// response is the one graded. HTTP only.
    pub follow_redirects: FollowRedirects,
    /// While following redirects, send the cookies each response sets.
    pub redirect_cookies: bool,
    /// Recursive grep ("payload chaining"): run one request at a time, the
    /// first with the seed, each next with the grep extract of the previous
    /// response. Needs exactly one insertion point and no payload sets; the
    /// request cap is `limits.max_requests`. HTTP only (no WebSocket, no
    /// race, no redirects, no payload workflow or transform tags). `None`
    /// means an ordinary (concurrent) fuzz.
    pub recursive: Option<RecursiveGrep>,
    /// Draw concurrency and rate from this named resource pool, shared with
    /// every other job on it, instead of the job's own `limits.concurrency`
    /// and `limits.rate_per_s` (`crate::pools`). `None` means the job keeps
    /// its own budget.
    pub pool: Option<String>,
}

/// A workflow as a fuzzer payload processor.
#[derive(Debug, Clone)]
pub struct PayloadWorkflow {
    /// A saved workflow's name.
    pub name: String,
    /// The definition, fixed when an agent's job is held for approval.
    pub definition: Option<Box<oxytalon_workflow::Workflow>>,
}

/// The WebSocket part of a fuzz spec.
#[derive(Debug, Clone)]
pub struct WsFuzzSpec {
    /// Quiet time to wait for the server's replies after the payload
    /// message; zero means the default.
    pub settle: Duration,
    /// Send this message instead of the connection's last client message
    /// (the insertion points are marked in it). Empty or `None` means the
    /// captured message.
    pub message: Option<Vec<u8>>,
}

/// A race, as asked for.
#[derive(Debug, Clone)]
pub struct RaceSpec {
    pub source: JobSource,
    /// Copies to send (2 to 100). With `payloads`, ignored: one request per
    /// payload, put in every marked point.
    pub count: u32,
    pub markers: Markers,
    pub payloads: Option<PayloadSet>,
    pub update_content_length: bool,
    pub timeout_ms: u64,
    /// Prepare the requests with this session profile: the macros due run
    /// once before the race and every copy gets the same values.
    pub session: Option<SessionSel>,
    /// Expand transform tags in each copy before the race (every copy is
    /// expanded on its own, so random tags differ between copies).
    pub transform: bool,
}

/// A fuzz spec resolved against the project: what the job will send.
#[derive(Debug, Clone)]
pub struct PreparedFuzz {
    pub target: SessionTarget,
    pub template: Template,
    /// The markers used to show the points (the spec's, or the default).
    pub markers: Markers,
    pub plan: Plan,
    /// Requests the attack makes.
    pub attack_count: u64,
    /// Requests the job will send: baseline plus attack, capped.
    pub planned: u64,
    pub matchers: Vec<Matcher>,
    /// Set when the job fuzzes a WebSocket message.
    pub ws: Option<PreparedWs>,
    /// The payload processor workflow, checked.
    pub payload_workflow: Option<Arc<oxytalon_workflow::Compiled>>,
    /// Set when the job is a recursive-grep chain: the compiled extract rule
    /// and the seed. The chain runs sequentially in `run_recursive`.
    pub recursive: Option<RecursivePrep>,
}

/// A resolved recursive-grep chain: the compiled extract rule and the first
/// request's payload.
#[derive(Debug, Clone)]
pub struct RecursivePrep {
    pub matcher: Matcher,
    pub seed: Vec<u8>,
}

/// A resolved WebSocket fuzz: what opens every connection and what is sent
/// before the payload.
#[derive(Debug, Clone)]
pub struct PreparedWs {
    /// The handshake, as captured (a session profile rewrites it later).
    pub handshake: Vec<u8>,
    /// The client's earlier messages, in order.
    pub prior: Vec<WsStep>,
    /// The fuzzed message's opcode.
    pub opcode: WsOpcode,
    /// Quiet time to wait for the server's replies.
    pub settle: Duration,
}

/// A race spec resolved against the project.
#[derive(Debug, Clone)]
pub struct PreparedRace {
    pub target: SessionTarget,
    /// The request as given, points marked.
    pub request: Vec<u8>,
    pub requests: Vec<Vec<u8>>,
}

/// Pause, resume or cancel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobOp {
    Pause,
    Resume,
    Cancel,
}

impl JobOp {
    pub fn as_str(self) -> &'static str {
        match self {
            JobOp::Pause => "pause",
            JobOp::Resume => "resume",
            JobOp::Cancel => "cancel",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Control {
    Run,
    Pause,
    Cancel,
}

/// A running job's handle.
pub(crate) struct LiveJob {
    pub(crate) actor: Origin,
    pub(crate) control: watch::Sender<Control>,
    /// The daemon is stopping: end as `interrupted`.
    interrupted: AtomicBool,
    /// Why it was cancelled, when not by a person's cancel.
    pub(crate) reason: Mutex<Option<String>>,
}

pub(crate) type LiveJobs = HashMap<i64, Arc<LiveJob>>;

pub(crate) fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

pub(crate) fn target_text(t: &SessionTarget) -> String {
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

fn payload_text(p: &[u8]) -> String {
    let s = String::from_utf8_lossy(&p[..p.len().min(PAYLOAD_TEXT_MAX)]);
    s.into_owned()
}

/// What a set looks like in a job's configuration: sizes and processors,
/// not the payloads.
fn set_json(s: &PayloadSet) -> serde_json::Value {
    serde_json::json!({
        "len": s.len(),
        "sources": s.sources.iter().map(|src| match src {
            oxytalon_fuzz::Source::List { items } => serde_json::json!({ "type": "list", "len": items.len() }),
            oxytalon_fuzz::Source::Variants { variant, base, .. } => serde_json::json!({
                "type": variant.name(),
                "variant": variant,
                "base_len": base.len(),
                "len": src.len(),
            }),
            oxytalon_fuzz::Source::Library { group, params, .. } => serde_json::json!({
                "type": "library",
                "group": group,
                "params": params,
                "len": src.len(),
            }),
            other => serde_json::to_value(other).unwrap_or_default(),
        }).collect::<Vec<_>>(),
        "processors": s.processors.iter().map(|p| p.label()).collect::<Vec<_>>(),
    })
}

impl PreparedFuzz {
    /// The base request with its points marked.
    pub fn marked(&self) -> Vec<u8> {
        self.template.marked(&self.markers)
    }

    /// The job's configuration as stored and shown (no payload bytes).
    pub fn config(&self, spec: &FuzzSpec) -> serde_json::Value {
        serde_json::json!({
            "attack": self.plan.attack.as_str(),
            "points": self.template.points,
            "sets": self.plan.sets.iter().map(set_json).collect::<Vec<_>>(),
            "copies": self.plan.copies,
            "attack_requests": self.attack_count,
            "planned": self.planned,
            "capped": self.attack_count.saturating_add(u64::from(spec.baseline)) > self.planned,
            "baseline": spec.baseline,
            "limits": spec.limits,
            "grep": spec.grep,
            "update_content_length": spec.update_content_length,
            "transform": spec.transform,
            "flag_reflected": spec.flag_reflected,
            "follow_redirects": spec.follow_redirects.as_str(),
            "redirect_cookies": spec.redirect_cookies,
            "session": spec.session.as_ref().map(|s| &s.profile),
            "markers": [String::from_utf8_lossy(&self.markers.start), String::from_utf8_lossy(&self.markers.end)],
            "websocket": self.ws.as_ref().map(|w| serde_json::json!({
                "prior_messages": w.prior.len(),
                "settle_ms": w.settle.as_millis() as u64,
            })),
            "payload_workflow": self.payload_workflow.as_ref().map(|w| serde_json::json!({
                "name": w.def.name,
                "steps": w.def.steps.len(),
            })),
            "recursive": self.recursive.as_ref().map(|r| serde_json::json!({
                "pattern": r.matcher.rule().pattern,
                "regex": matches!(r.matcher.rule().kind, GrepKind::Regex),
                "seed_len": r.seed.len(),
                "cap": self.planned,
            })),
        })
    }

    /// One line for approvals and logs.
    pub fn summary(&self, spec: &FuzzSpec) -> String {
        if let Some(r) = &self.recursive {
            return format!(
                "fuzz {} recursive grep: 1 insertion point ({}), chain the {} extract {:?} from each response, up to {} request(s); {}/s{}",
                target_text(&self.target),
                self.template
                    .points
                    .first()
                    .map(|p| p.name.as_str())
                    .unwrap_or_default(),
                if matches!(r.matcher.rule().kind, GrepKind::Regex) {
                    "regex"
                } else {
                    "literal"
                },
                r.matcher.rule().pattern,
                self.planned,
                spec.limits.rate_per_s,
                spec.session
                    .as_ref()
                    .map(|s| format!("; session profile {}", s.profile))
                    .unwrap_or_default(),
            );
        }
        let sizes: Vec<String> = self.plan.sets.iter().map(|s| s.len().to_string()).collect();
        format!(
            "fuzz {} {}: {} insertion point(s) ({}), payloads {}, {} request(s){}; {} concurrent, {}/s",
            target_text(&self.target),
            self.plan.attack.as_str(),
            self.template.points.len(),
            self.template
                .points
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            sizes.join(" x "),
            self.planned,
            if self.attack_count.saturating_add(u64::from(spec.baseline)) > self.planned {
                format!(" (capped from {})", self.attack_count)
            } else {
                String::new()
            },
            spec.limits.concurrency,
            spec.limits.rate_per_s,
        ) + &self
            .ws
            .as_ref()
            .map(|w| {
                format!(
                    "; websocket: {} earlier message(s) sent first on each connection",
                    w.prior.len()
                )
            })
            .unwrap_or_default()
            + &spec
                .session
                .as_ref()
                .map(|s| format!("; session profile {}", s.profile))
                .unwrap_or_default()
            + &self
                .payload_workflow
                .as_ref()
                .map(|w| {
                    format!(
                        "; payloads processed by workflow {:?} ({} step(s))",
                        w.def.name,
                        w.def.steps.len()
                    )
                })
                .unwrap_or_default()
    }
}

/// Run a payload through the processor workflow: its `output`, or why
/// the request cannot be sent.
pub(crate) fn process_payload(
    wf: &oxytalon_workflow::Compiled,
    payload: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let report = oxytalon_workflow::run_offline(
        wf,
        oxytalon_workflow::RunInput {
            payload: Some(payload),
            ..Default::default()
        },
    );
    match report.status {
        oxytalon_workflow::RunStatus::Completed => report.output.ok_or_else(|| {
            format!(
                "payload workflow {:?} set no output; the request was not sent",
                wf.def.name
            )
        }),
        oxytalon_workflow::RunStatus::Failed { step, error }
        | oxytalon_workflow::RunStatus::Stopped {
            step,
            reason: error,
        }
        | oxytalon_workflow::RunStatus::OutOfScope {
            step,
            reason: error,
        } => Err(format!(
            "payload workflow {:?} failed at {step}: {error}; the request was not sent",
            wf.def.name
        )),
    }
}

impl Engine {
    fn live_jobs(&self) -> std::sync::MutexGuard<'_, LiveJobs> {
        self.jobs.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Resolve a job source into its target and request bytes.
    pub fn resolve_job_source(&self, s: &JobSource) -> Result<(SessionTarget, Vec<u8>), Error> {
        let (target, request) = match s {
            JobSource::Resolved { target, request } => (target.clone(), request.clone()),
            JobSource::Session(name) => {
                let r = SessionRef::parse(name)?;
                let session = self.store().replay_session(&r)?;
                (session.target, session.request)
            }
            JobSource::Flow(id) => {
                let (t, r, _, _) = self.replay_source(ReplaySource::Flow(*id))?;
                (t, r)
            }
            JobSource::Raw {
                url,
                request,
                sni,
                http_version,
            } => {
                let (t, r, _, _) = self.replay_source(ReplaySource::Raw {
                    url: url.clone(),
                    request: request.clone(),
                    sni: sni.clone(),
                    http_version: *http_version,
                })?;
                (t, r)
            }
        };
        if request.is_empty() {
            return Err(Error::invalid("the request is empty"));
        }
        Ok((target, request))
    }

    /// Check a fuzz spec and work out what it will send, without sending.
    pub fn prepare_fuzz(&self, spec: &FuzzSpec) -> Result<PreparedFuzz, Error> {
        spec.limits.validate()?;
        if let Some(name) = &spec.pool {
            self.pool(name)?;
        }
        if spec.transform {
            self.require_module(crate::transform::MODULE)?;
            if spec.ws.is_some() {
                return Err(Error::invalid(
                    "transform tags apply to HTTP requests, not WebSocket messages",
                ));
            }
        }
        if spec.grep.len() > MAX_GREPS {
            return Err(Error::invalid(format!("at most {MAX_GREPS} grep rules")));
        }
        let matchers = spec
            .grep
            .iter()
            .map(Grep::compile)
            .collect::<Result<Vec<_>, _>>()?;
        let (target, request, ws) = match &spec.ws {
            None => {
                let (target, request) = self.resolve_job_source(&spec.source)?;
                (target, request, None)
            }
            Some(w) => {
                let (target, request, ws) = self.prepare_ws(spec, w)?;
                (target, request, Some(ws))
            }
        };
        let (template, markers) = match (&spec.points, &ws) {
            (PointSpec::Markers(m), _) => (Template::parse(&request, m)?, m.clone()),
            (PointSpec::Auto(kinds), None) => {
                (Template::auto(&request, kinds)?, Markers::default())
            }
            (PointSpec::Auto(_), Some(_)) => {
                return Err(Error::invalid(
                    "a WebSocket fuzz marks its points in the message; do not use auto points",
                ));
            }
        };
        if let Some(rg) = &spec.recursive {
            return self.prepare_recursive(spec, target, template, markers, matchers, rg);
        }
        let mut sets = spec.sets.clone();
        self.resolve_payload_sources(&mut sets)?;
        let plan = Plan::with_copies(
            spec.attack,
            template.points.len(),
            sets,
            spec.copies.clone(),
        )?;
        let attack_count = plan.count();
        if attack_count == 0 {
            return Err(Error::invalid(
                "the payload sets are empty: nothing to send",
            ));
        }
        let planned = attack_count
            .saturating_add(u64::from(spec.baseline))
            .min(spec.limits.max_requests);
        let payload_workflow = match &spec.payload_workflow {
            Some(pw) => Some(Arc::new(self.payload_workflow(pw)?)),
            None => None,
        };
        Ok(PreparedFuzz {
            target,
            template,
            markers,
            plan,
            attack_count,
            planned,
            matchers,
            ws,
            payload_workflow,
            recursive: None,
        })
    }

    /// Check and resolve a recursive-grep ("payload chaining") chain: one
    /// insertion point, no payload sets, HTTP only. The chain runs
    /// sequentially (see [`run_recursive`]); the request cap is
    /// `limits.max_requests`, which is also the planned (worst-case) count.
    fn prepare_recursive(
        &self,
        spec: &FuzzSpec,
        target: SessionTarget,
        template: Template,
        markers: Markers,
        matchers: Vec<Matcher>,
        rg: &RecursiveGrep,
    ) -> Result<PreparedFuzz, Error> {
        if spec.ws.is_some() {
            return Err(Error::invalid(
                "recursive grep fuzzes HTTP requests, not WebSocket messages",
            ));
        }
        if spec.transform {
            return Err(Error::invalid(
                "recursive grep cannot expand transform tags",
            ));
        }
        if spec.payload_workflow.is_some() {
            return Err(Error::invalid(
                "recursive grep cannot use a payload workflow",
            ));
        }
        if spec.follow_redirects != FollowRedirects::Never {
            return Err(Error::invalid("recursive grep does not follow redirects"));
        }
        if !spec.sets.is_empty() {
            return Err(Error::invalid(
                "recursive grep draws its own payloads from the chain: give no payload sets",
            ));
        }
        if template.points.len() != 1 {
            return Err(Error::invalid(format!(
                "recursive grep needs exactly one insertion point, found {}",
                template.points.len()
            )));
        }
        let matcher = rg.grep.compile()?;
        // A one-request sniper plan over the seed keeps the stored config and
        // the summary readable; the chain itself runs in run_recursive, not
        // from the plan.
        let plan = Plan::with_copies(
            Attack::Sniper,
            1,
            vec![PayloadSet {
                sources: vec![Source::List {
                    items: vec![rg.seed.clone()],
                }],
                processors: Vec::new(),
            }],
            Vec::new(),
        )?;
        let planned = spec.limits.max_requests.max(1);
        Ok(PreparedFuzz {
            target,
            template,
            markers,
            plan,
            attack_count: planned,
            planned,
            matchers,
            ws: None,
            payload_workflow: None,
            recursive: Some(RecursivePrep {
                matcher,
                seed: rg.seed.clone(),
            }),
        })
    }

    /// Resolve a WebSocket fuzz: the handshake flow, the client's earlier
    /// messages (sent first on every connection), and the message whose
    /// payload carries the points.
    fn prepare_ws(
        &self,
        spec: &FuzzSpec,
        w: &WsFuzzSpec,
    ) -> Result<(SessionTarget, Vec<u8>, PreparedWs), Error> {
        let flow_id = match &spec.source {
            JobSource::Flow(id) => *id,
            _ => {
                return Err(Error::invalid(
                    "a WebSocket fuzz takes a captured WebSocket handshake flow as its source",
                ));
            }
        };
        let (raw_target, handshake, _, _) = self.replay_source(ReplaySource::Flow(flow_id))?;
        let target = target_of(&raw_target);
        let messages = self.ws_messages(
            flow_id,
            &WsQuery {
                direction: Some(WsDirection::ToServer),
                limit: MAX_WS_LIMIT,
                ..Default::default()
            },
        )?;
        let data: Vec<&WsMessage> = messages.iter().filter(|m| m.opcode.is_data()).collect();
        let Some(last) = data.last() else {
            return Err(Error::invalid(
                "the connection has no client messages to fuzz",
            ));
        };
        if let Some(m) = data.iter().find(|m| m.truncated) {
            return Err(Error::invalid(format!(
                "client message {} was cut at the capture limit; it cannot be replayed exactly",
                m.seq
            )));
        }
        let prior: Vec<WsStep> = data[..data.len() - 1]
            .iter()
            .map(|m| WsStep {
                opcode: m.opcode,
                payload: m.payload.clone(),
            })
            .collect();
        if prior.len() + 1 > MAX_STEPS {
            return Err(Error::invalid(format!(
                "at most {MAX_STEPS} messages per connection; the fuzz would send {}",
                prior.len() + 1
            )));
        }
        let settle = if w.settle.is_zero() {
            DEFAULT_SETTLE
        } else {
            w.settle
        };
        // The HTTP-version and settle-time checks (each payload re-sends the
        // handshake plus the earlier messages, then the payload).
        oxytalon_replay::ws::check(&target, &prior, settle)?;
        let message = match w.message.as_deref() {
            Some(m) if !m.is_empty() => m.to_vec(),
            _ => last.payload.clone(),
        };
        Ok((
            raw_target,
            message,
            PreparedWs {
                handshake,
                prior,
                opcode: last.opcode,
                settle,
            },
        ))
    }

    /// Resolve and check a payload processor workflow.
    fn payload_workflow(&self, pw: &PayloadWorkflow) -> Result<oxytalon_workflow::Compiled, Error> {
        let def = match &pw.definition {
            Some(d) => (**d).clone(),
            None => self.resolve_workflow(&crate::workflows::WorkflowRunSpec {
                workflow: Some(pw.name.clone()),
                ..Default::default()
            })?,
        };
        crate::workflows::offline(def, "payload processor")
    }

    /// Check a race spec and build its requests.
    pub fn prepare_race(&self, spec: &RaceSpec) -> Result<PreparedRace, Error> {
        if spec.timeout_ms == 0 || spec.timeout_ms > MAX_JOB_TIMEOUT_MS {
            return Err(Error::invalid(format!(
                "the timeout must be 1 ms to {} s",
                MAX_JOB_TIMEOUT_MS / 1000
            )));
        }
        let (target, request) = self.resolve_job_source(&spec.source)?;
        let template = Template::parse(&request, &spec.markers)?;
        let payloads = match &spec.payloads {
            Some(set) => {
                let mut sets = [set.clone()];
                self.resolve_payload_sources(&mut sets)?;
                let [set] = sets;
                Some(set)
            }
            None => None,
        };
        let requests: Vec<Vec<u8>> = match &payloads {
            Some(set) => {
                set.validate()?;
                if template.points.is_empty() {
                    return Err(Error::invalid(
                        "race variants need insertion points: mark where each payload goes",
                    ));
                }
                let n = set.len();
                if !(2..=MAX_RACE as u64).contains(&n) {
                    return Err(Error::invalid(format!(
                        "a race sends 2 to {MAX_RACE} requests; the payloads give {n}"
                    )));
                }
                (0..n)
                    .map(|i| {
                        // Every copy of a race is sent: a payload a processor
                        // would leave out is refused up front.
                        let p = set.get(i).map_err(|why| {
                            Error::invalid(format!("race payload {}: {why}", i + 1))
                        })?;
                        let values = vec![Some(p.as_slice()); template.points.len()];
                        Ok(template.render(&values))
                    })
                    .collect::<Result<_, Error>>()?
            }
            None => {
                let n = spec.count as usize;
                if !(2..=MAX_RACE).contains(&n) {
                    return Err(Error::invalid(format!(
                        "a race sends 2 to {MAX_RACE} requests; {n} asked for"
                    )));
                }
                vec![template.base(); n]
            }
        };
        let requests = if spec.transform {
            self.require_module(crate::transform::MODULE)?;
            let options = self
                .transform_options(requests.iter().any(|r| crate::transform::runs_workflows(r)));
            requests
                .into_iter()
                .map(|r| {
                    oxytalon_transform::expand_request(&r, &options, true)
                        .map(|e| e.bytes)
                        .map_err(crate::transform::tag_error)
                })
                .collect::<Result<Vec<_>, _>>()?
        } else {
            requests
        };
        Ok(PreparedRace {
            target,
            request,
            requests,
        })
    }

    pub(crate) fn register_job(
        &self,
        id: i64,
        actor: &Origin,
    ) -> (Arc<LiveJob>, watch::Receiver<Control>) {
        let (tx, rx) = watch::channel(Control::Run);
        let live = Arc::new(LiveJob {
            actor: actor.clone(),
            control: tx,
            interrupted: AtomicBool::new(false),
            reason: Mutex::new(None),
        });
        self.live_jobs().insert(id, live.clone());
        (live, rx)
    }

    /// Start a fuzz job now, as `actor` (agents come through
    /// [`Engine::perform`]). Returns the job as created.
    pub fn start_fuzz(
        self: &Arc<Self>,
        actor: &Origin,
        mut spec: FuzzSpec,
    ) -> Result<JobRecord, Error> {
        self.resolve_payload_sources(&mut spec.sets)?;
        let prep = self.prepare_fuzz(&spec)?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let marked = prep.marked();
        let config = prep.config(&spec);
        let args = serde_json::json!({
            "target": target_text(&prep.target),
            "attack": prep.plan.attack.as_str(),
            "points": prep.template.points.iter().map(|p| &p.name).collect::<Vec<_>>(),
            "payloads": prep.plan.sets.iter().map(|s| s.len()).collect::<Vec<_>>(),
            "planned": prep.planned,
            "limits": spec.limits,
            "request_len": marked.len(),
            "request_sha256": sha256_hex(&marked),
            "session": spec.session.as_ref().map(|s| &s.profile),
            "websocket": prep.ws.as_ref().map(|w| serde_json::json!({
                "prior_messages": w.prior.len(),
                "settle_ms": w.settle.as_millis() as u64,
            })),
        });
        let resume = crate::fuzz_run::ResumeDoc::of(self, &spec, &prep.target, &{
            let (_, request) = match &spec.ws {
                None => self.resolve_job_source(&spec.source)?,
                Some(_) => (prep.target.clone(), Vec::new()),
            };
            request
        })?;
        let job = self.store().create_job(
            actor,
            "fuzz",
            &target_text(&prep.target),
            &marked,
            &config,
            prep.planned,
            "fuzz.start",
            &args,
        )?;
        match serde_json::to_string(&resume) {
            Ok(r) => self.store().set_job_resume(job.id, &r)?,
            Err(e) => tracing::warn!(job = job.id, error = %e, "fuzz job cannot be continued"),
        }
        self.spawn_fuzz(actor, job.id, prep, spec, session, None);
        Ok(job)
    }

    /// Run a created (or continued) fuzz job.
    pub(crate) fn spawn_fuzz(
        self: &Arc<Self>,
        actor: &Origin,
        id: i64,
        prep: PreparedFuzz,
        spec: FuzzSpec,
        session: Option<Arc<SessionUse>>,
        resumed: Option<crate::fuzz_run::Resumed>,
    ) {
        let (live, rx) = self.register_job(id, actor);
        crate::session::use_for_job(&session, id);
        if let Ok(job) = self.store().job(id) {
            self.publish_job(&job.actor, id, "fuzz", &progress_of(&job));
        }
        let engine = self.clone();
        tokio::spawn(async move {
            if prep.recursive.is_some() {
                run_recursive(engine, id, Arc::new(prep), spec, session, live, rx).await;
            } else {
                run_fuzz(engine, id, Arc::new(prep), spec, session, live, rx, resumed).await;
            }
        });
    }

    /// Start a race now, as `actor`.
    pub fn start_race(
        self: &Arc<Self>,
        actor: &Origin,
        mut spec: RaceSpec,
    ) -> Result<JobRecord, Error> {
        if let Some(set) = &mut spec.payloads {
            let mut sets = [std::mem::take(set)];
            self.resolve_payload_sources(&mut sets)?;
            let [resolved] = sets;
            *set = resolved;
        }
        let prep = self.prepare_race(&spec)?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let n = prep.requests.len() as u64;
        let mode = if prep.target.http_version == HttpVersion::Http2 {
            "single_packet"
        } else {
            "last_byte"
        };
        let config = serde_json::json!({
            "requests": n,
            "mode": mode,
            "variants": spec.payloads.as_ref().map(set_json),
            "timeout_ms": spec.timeout_ms,
            "update_content_length": spec.update_content_length,
            "session": spec.session.as_ref().map(|s| &s.profile),
        });
        let args = serde_json::json!({
            "target": target_text(&prep.target),
            "requests": n,
            "mode": mode,
            "session": spec.session.as_ref().map(|s| &s.profile),
            "request_len": prep.request.len(),
            "request_sha256": sha256_hex(&prep.request),
        });
        let job = self.store().create_job(
            actor,
            "race",
            &target_text(&prep.target),
            &prep.request,
            &config,
            n,
            "race.start",
            &args,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, "race", &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run_race(engine, id, prep, spec, session, live, rx).await;
        });
        Ok(job)
    }

    /// Start an active scan now, as `actor` (agents come through
    /// [`crate::Engine::perform`]).
    pub fn start_active(
        self: &Arc<Self>,
        actor: &Origin,
        spec: ActiveSpec,
    ) -> Result<JobRecord, Error> {
        let prep = self.prepare_active(&spec)?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let target_text = format!("{} target(s)", prep.targets.len());
        let request = prep
            .targets
            .first()
            .map(|t| t.request.clone())
            .unwrap_or_default();
        let config = prep.plan();
        let args = serde_json::json!({
            "targets": prep.targets.len(),
            "rules": prep.rules.iter().map(|r| r.id()).collect::<Vec<_>>(),
            "estimated_requests": prep.estimated_requests,
            "has_intrusive": prep.has_intrusive,
            "record_all": spec.record_all,
            "session": spec.session.as_ref().map(|s| &s.profile),
        });
        let job = self.store().create_job(
            actor,
            "active_scan",
            &target_text,
            &request,
            &config,
            prep.units.len() as u64,
            "active.start",
            &args,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, "active_scan", &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run_active(engine, id, prep, spec, session, live, rx).await;
        });
        Ok(job)
    }

    /// What [`Self::start_active`] would start, without sending or storing
    /// anything: id 0, state `preview`. The plan is in `config`.
    pub fn preview_active(&self, actor: &Origin, spec: &ActiveSpec) -> Result<JobRecord, Error> {
        let prep = self.prepare_active(spec)?;
        Ok(JobRecord {
            id: 0,
            kind: "active_scan".into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: format!("{} target(s)", prep.targets.len()),
            request_len: 0,
            request: Vec::new(),
            config: prep.plan(),
            total: prep.units.len() as u64,
            sent: 0,
            refused: 0,
            errors: 0,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            message: Some(prep.summary()),
            summary: None,
        })
    }

    /// What [`Self::start_fuzz`] would start, without sending or storing
    /// anything: id 0, state `preview`.
    pub fn preview_fuzz(&self, actor: &Origin, spec: &FuzzSpec) -> Result<JobRecord, Error> {
        let prep = self.prepare_fuzz(spec)?;
        let request = prep.marked();
        Ok(JobRecord {
            id: 0,
            kind: "fuzz".into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: target_text(&prep.target),
            request_len: request.len() as u64,
            request,
            config: prep.config(spec),
            total: prep.planned,
            sent: 0,
            refused: 0,
            errors: 0,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            message: Some(prep.summary(spec)),
            summary: None,
        })
    }

    /// What [`Self::start_race`] would start, without sending or storing anything.
    pub fn preview_race(&self, actor: &Origin, spec: &RaceSpec) -> Result<JobRecord, Error> {
        let prep = self.prepare_race(spec)?;
        Ok(JobRecord {
            id: 0,
            kind: "race".into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: target_text(&prep.target),
            request_len: prep.request.len() as u64,
            config: serde_json::json!({
                "requests": prep.requests.len(),
                "mode": if prep.target.http_version == HttpVersion::Http2 { "single_packet" } else { "last_byte" },
            }),
            request: prep.request,
            total: prep.requests.len() as u64,
            sent: 0,
            refused: 0,
            errors: 0,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            message: None,
            summary: None,
        })
    }

    /// Jobs, newest first. `limit` 0 means [`DEFAULT_JOB_LIMIT`].
    pub fn list_jobs(&self, limit: usize) -> Result<Vec<JobRecord>, Error> {
        self.list_jobs_before(limit, None)
    }

    /// Jobs older than `before` (an id), newest first: the next page back.
    /// `None` starts at the newest.
    pub fn list_jobs_before(
        &self,
        limit: usize,
        before: Option<i64>,
    ) -> Result<Vec<JobRecord>, Error> {
        let limit = match limit {
            0 => DEFAULT_JOB_LIMIT,
            n => n.min(MAX_JOB_LIMIT),
        };
        self.store().jobs_before(limit, before)
    }

    /// One job with its (marked) request bytes.
    pub fn get_job(&self, id: i64) -> Result<JobRecord, Error> {
        self.store().job(id)
    }

    /// A page of a job's results. `limit` 0 means [`DEFAULT_RESULT_LIMIT`].
    pub fn job_results(&self, id: i64, mut q: ResultQuery) -> Result<ResultPage, Error> {
        self.store().job(id)?;
        q.limit = match q.limit {
            0 => DEFAULT_RESULT_LIMIT,
            n => n.min(MAX_RESULT_LIMIT),
        };
        self.reader().job_results(id, &q)
    }

    /// Pause, resume or cancel a live job. An agent may only control the
    /// jobs it started.
    pub fn control_job(&self, actor: &Origin, id: i64, op: JobOp) -> Result<JobRecord, Error> {
        let job = self.store().job(id)?;
        if matches!(actor, Origin::Agent(_)) && job.actor != actor.to_string() {
            return Err(Error::permission_denied(format!(
                "job {id} was started by {}; an agent can only control its own jobs",
                job.actor
            )));
        }
        let live = self.live_jobs().get(&id).cloned();
        let Some(live) = live.filter(|_| oxytalon_store::job_state_live(&job.state)) else {
            let hint = if job.kind == "fuzz" && op == JobOp::Resume {
                "; to send what it has not tested, continue it (oxytalon fuzz continue)"
            } else {
                ""
            };
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "job {id} is {}; only live jobs can be controlled{hint}",
                    job.state
                ),
            ));
        };
        let next = match op {
            JobOp::Pause => Control::Pause,
            JobOp::Resume => Control::Run,
            JobOp::Cancel => Control::Cancel,
        };
        let changed = live.control.send_if_modified(|c| {
            if *c == Control::Cancel || *c == next {
                return false;
            }
            *c = next;
            true
        });
        self.store().append_audit(
            actor,
            &format!("job.{}", op.as_str()),
            &serde_json::json!({ "job_id": id, "kind": job.kind, "changed": changed }),
            "ok",
        )?;
        self.store().job(id)
    }

    /// Remove finished jobs and their results (`ids`), or every finished
    /// job (`None`; live ones are left and listed). An agent removes only
    /// the jobs it started. Audited `job.delete`; the flows stay.
    pub fn delete_jobs(
        &self,
        actor: &Origin,
        ids: Option<&[i64]>,
    ) -> Result<oxytalon_store::JobsDeleted, Error> {
        if ids.is_some_and(|i| i.is_empty()) {
            return Err(Error::invalid("name the jobs to remove, or remove all"));
        }
        let owner = matches!(actor, Origin::Agent(_)).then(|| actor.to_string());
        // A job the engine still runs is live whatever its row says.
        let running: Vec<i64> = self.live_jobs().keys().copied().collect();
        if let Some(id) = ids.and_then(|i| i.iter().find(|id| running.contains(id))) {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("job {id} is still running; cancel it before removing it"),
            ));
        }
        self.store().delete_jobs(actor, ids, owner.as_deref())
    }

    /// Cancel the live jobs of the agents that `which` names; the kill switch
    /// names all.
    pub(crate) fn cancel_agent_jobs(&self, reason: &str, which: impl Fn(&Origin) -> bool) {
        for live in self.live_jobs().values() {
            if matches!(live.actor, Origin::Agent(_)) && which(&live.actor) {
                *live.reason.lock().unwrap_or_else(|p| p.into_inner()) = Some(reason.to_string());
                live.control.send_replace(Control::Cancel);
            }
        }
    }

    /// The daemon stops: end every live job as `interrupted`.
    pub(crate) fn interrupt_jobs(&self) {
        for live in self.live_jobs().values() {
            live.interrupted.store(true, Ordering::SeqCst);
            live.control.send_replace(Control::Cancel);
        }
        let _ = self.store().interrupt_jobs();
    }

    pub(crate) fn publish_job(&self, actor: &str, id: i64, kind: &str, p: &JobProgress) {
        let actor = parse_actor(actor);
        self.publish(
            &actor,
            EventKind::JobUpdated {
                id,
                kind: kind.to_string(),
                state: p.state.clone(),
                total: p.total,
                sent: p.sent,
                refused: p.refused,
                errors: p.errors,
                message: p.message.clone(),
            },
        );
    }

    pub(crate) fn agents_stopped(&self) -> bool {
        self.agent_policy().policy.stopped
    }
}

/// Check result outcome names (`not-sent` is taken for `not_sent`).
pub fn parse_outcomes(names: &[String]) -> Result<Vec<String>, Error> {
    names
        .iter()
        .map(|n| {
            oxytalon_fuzz::Outcome::parse(n.trim())
                .map(|o| o.as_str().to_string())
                .ok_or_else(|| {
                    Error::invalid(format!(
                        "unknown outcome {n:?}; use tested, failed, throttled, unreachable, not_sent or refused"
                    ))
                })
        })
        .collect()
}

pub(crate) fn parse_actor(s: &str) -> Origin {
    match s.split_once(':') {
        Some(("agent", n)) => Origin::Agent(n.into()),
        Some(("user", n)) => Origin::User(n.into()),
        _ => Origin::System,
    }
}

pub(crate) fn progress_of(j: &JobRecord) -> JobProgress {
    JobProgress {
        state: j.state.clone(),
        sent: j.sent,
        refused: j.refused,
        errors: j.errors,
        total: j.total,
        started_ms: j.started_ms,
        finished_ms: j.finished_ms,
        message: j.message.clone(),
        summary: j.summary.clone(),
    }
}

/// A job's progress, shared by its tasks.
pub(crate) struct Tracker {
    pub(crate) engine: Arc<Engine>,
    pub(crate) id: i64,
    pub(crate) kind: &'static str,
    pub(crate) actor: String,
    pub(crate) p: Mutex<JobProgress>,
    pub(crate) last: Mutex<Instant>,
    /// Set by a stop condition.
    pub(crate) stop: Mutex<Option<String>>,
}

impl Tracker {
    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, JobProgress> {
        self.p.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Write to the store and publish; unless `force`, at most every [`PROGRESS_EVERY`].
    pub(crate) fn flush(&self, force: bool) {
        {
            let mut last = self.last.lock().unwrap_or_else(|p| p.into_inner());
            if !force && last.elapsed() < PROGRESS_EVERY {
                return;
            }
            *last = Instant::now();
        }
        let p = self.lock().clone();
        if let Err(e) = self.engine.store().update_job(self.id, &p) {
            tracing::warn!(job = self.id, error = %e, "job progress not stored");
        }
        self.engine.publish_job(&self.actor, self.id, self.kind, &p);
    }

    pub(crate) fn set_state(&self, state: &str) {
        self.lock().state = state.to_string();
        self.flush(true);
    }

    pub(crate) fn stop_reason(&self) -> Option<String> {
        self.stop.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub(crate) fn request_stop(&self, why: String) {
        let mut s = self.stop.lock().unwrap_or_else(|p| p.into_inner());
        if s.is_none() {
            *s = Some(why);
        }
    }

    /// End the job: final state, audit, publish, and forget the handle.
    pub(crate) fn finish(&self, live: &LiveJob, cancelled: bool, failure: Option<String>) {
        let reason = live
            .reason
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let (state, message) = if live.interrupted.load(Ordering::SeqCst) {
            (
                "interrupted",
                Some("the daemon stopped while the job was live".to_string()),
            )
        } else if let Some(f) = failure {
            ("failed", Some(f))
        } else if cancelled || *live.control.borrow() == Control::Cancel {
            // A cancel can end the last runs before the job loop sees it
            // (both become ready together); it still counts as cancelled.
            (
                "cancelled",
                Some(reason.unwrap_or_else(|| "cancelled".into())),
            )
        } else {
            ("done", self.stop_reason())
        };
        let p = {
            let mut p = self.lock();
            p.state = state.to_string();
            p.finished_ms = Some(now_ms());
            p.message = message;
            p.clone()
        };
        self.flush(true);
        let _ = self.engine.store().append_audit(
            &parse_actor(&self.actor),
            "job.finish",
            &serde_json::json!({
                "job_id": self.id,
                "kind": self.kind,
                "state": state,
                "sent": p.sent,
                "refused": p.refused,
                "errors": p.errors,
                "total": p.total,
                "message": p.message,
            }),
            state,
        );
        self.engine.live_jobs().remove(&self.id);
    }
}

/// Wait until the job may send. `false` when it was cancelled.
pub(crate) async fn runnable(ctl: &mut watch::Receiver<Control>, t: &Tracker) -> bool {
    let c = *ctl.borrow_and_update();
    match c {
        Control::Run => return true,
        Control::Cancel => return false,
        Control::Pause => t.set_state("paused"),
    }
    loop {
        if ctl.changed().await.is_err() {
            return false;
        }
        let c = *ctl.borrow_and_update();
        match c {
            Control::Pause => continue,
            Control::Run => {
                t.set_state("running");
                return true;
            }
            Control::Cancel => return false,
        }
    }
}

/// Wait while the job is paused (the job loop reports the state). `false`
/// when it was cancelled.
pub(crate) async fn until_running(mut ctl: watch::Receiver<Control>) -> bool {
    matches!(
        ctl.wait_for(|c| *c != Control::Pause).await.map(|c| *c),
        Ok(Control::Run)
    )
}

pub(crate) async fn cancelled(mut ctl: watch::Receiver<Control>) {
    let _ = ctl.wait_for(|c| *c == Control::Cancel).await;
}

/// The baseline's status and length.
pub(crate) type Baseline = Option<(Option<u16>, Option<u64>)>;

/// Send one WebSocket fuzz payload on its own connection: the handshake
/// (rewritten by the session profile when there is one), the client's
/// earlier messages, then the payload; count and grep the server's replies.
/// Records the connection and its messages like a captured one. Returns
/// `None` when the job was cancelled mid-payload.
#[allow(clippy::too_many_arguments)]
async fn ws_payload(
    engine: &Arc<Engine>,
    ws: &PreparedWs,
    session: Option<&Arc<SessionUse>>,
    target: &oxytalon_replay::Target,
    payload: Vec<u8>,
    mut result: JobResult,
    matchers: &[Matcher],
    baseline: Arc<Mutex<Baseline>>,
    is_baseline: bool,
    opts: &SendOptions,
    ctl: &watch::Receiver<Control>,
) -> Result<Option<JobResult>, Error> {
    let mut handshake = ws.handshake.clone();
    let mut links = Vec::new();
    if let Some(u) = session {
        let (mut prepared, l, _) = engine
            .session_prepare_batch(
                u,
                &opts.origin,
                target,
                std::slice::from_ref(&handshake),
                opts,
            )
            .await?;
        handshake = prepared.remove(0);
        links = l;
    }
    let mut steps = ws.prior.clone();
    steps.push(WsStep {
        opcode: ws.opcode,
        payload,
    });
    let started = Instant::now();
    let sent = match tokio::select! {
        r = oxytalon_replay::ws::exchange(
            engine.connector(),
            target,
            &handshake,
            &steps,
            ws.settle,
            opts,
        ) => r,
        _ = cancelled(ctl.clone()) => return Ok(None),
    } {
        Ok(s) => s,
        // The exchange refuses to run (only a check that prepare already
        // made): nothing was sent.
        Err(e) => {
            result.refused = e.code == ErrorCode::OutOfScope;
            result.error = Some(e.message.clone());
            let engine2 = engine.clone();
            let r = result.clone();
            tokio::task::spawn_blocking(move || engine2.store().insert_job_result(&r))
                .await
                .map_err(|e| Error::internal(e.to_string()))??;
            return Ok(Some(result));
        }
    };
    let base = *baseline.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(r) = &sent.refusal {
        result.refused = true;
        result.error = Some(r.message.clone());
    } else {
        let replies: Vec<&NewWsMessage> = sent.replies().collect();
        let mut text: Vec<u8> = Vec::new();
        for m in &replies {
            if m.opcode == WsOpcode::Text {
                text.extend_from_slice(&m.payload);
            }
        }
        result.status = sent.flow.status;
        result.length = Some(replies.iter().map(|m| m.length).sum());
        result.time_ms = Some(i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX));
        result.words = Some(count_words(&text));
        result.lines = Some(count_lines(&text));
        result.matches = matchers.iter().map(|m| m.find(&text)).collect();
        result.error = sent.flow.error.clone();
        result.extra = Some(json!({ "replies": replies.len() }));
        if is_baseline {
            *baseline.lock().unwrap_or_else(|p| p.into_inner()) =
                Some((result.status, result.length));
        } else if let Some((bs, bl)) = base {
            if result.status != bs {
                result.anomalies.push("status".into());
            }
            if result.length != bl {
                result.anomalies.push("length".into());
            }
        }
    }
    let refused = result.refused;
    let flow = sent.flow;
    let messages = sent.messages;
    let engine2 = engine.clone();
    let r2 = result.clone();
    result.flow_id = tokio::task::spawn_blocking(move || -> Result<Option<i64>, Error> {
        let id = if refused {
            None
        } else {
            Some(engine2.record_job_flow(flow, r2.job_id)?)
        };
        if let Some(id) = id {
            engine2.store().insert_ws_messages(id, 0, &messages)?;
        }
        engine2.store().insert_job_result(&r2)?;
        Ok(id)
    })
    .await
    .map_err(|e| Error::internal(e.to_string()))??;
    if !links.is_empty() {
        let engine2 = engine.clone();
        let main = result.flow_id;
        tokio::task::spawn_blocking(move || engine2.link_session(&links, main))
            .await
            .map_err(|e| Error::internal(e.to_string()))??;
    }
    Ok(Some(result))
}

/// Metrics of a recorded exchange.
struct Metrics {
    status: Option<u16>,
    length: Option<u64>,
    time_ms: Option<i64>,
    words: Option<u64>,
    lines: Option<u64>,
    matches: Vec<Option<String>>,
    /// A `reflect` needle was found in the response (grep payloads).
    reflected: bool,
}

/// Bytes worth looking for: non-empty, and not so short that they match
/// almost any page.
const MIN_REFLECT: usize = 3;

fn metrics(
    flow: &NewFlow,
    matchers: &[Matcher],
    reflect: &[Vec<u8>],
    limits: &oxytalon_http::DecodeLimits,
) -> Metrics {
    let Some(resp) = &flow.response else {
        return Metrics {
            status: flow.status,
            length: None,
            time_ms: flow.duration_ms,
            words: None,
            lines: None,
            matches: matchers.iter().map(|_| None).collect(),
            reflected: false,
        };
    };
    let decoded =
        oxytalon_http::decode_message(&resp.head, &resp.body, resp.body_truncated, limits);
    let body = &decoded.body;
    let contains = |hay: &[u8], needle: &[u8]| {
        needle.len() >= MIN_REFLECT && hay.windows(needle.len()).any(|w| w == needle)
    };
    Metrics {
        status: flow.status,
        length: Some(resp.body.len() as u64),
        time_ms: flow.duration_ms,
        words: Some(count_words(body)),
        lines: Some(count_lines(body)),
        matches: matchers
            .iter()
            .map(|m| m.find(&resp.head).or_else(|| m.find(body)))
            .collect(),
        reflected: reflect
            .iter()
            .any(|p| contains(&resp.head, p) || contains(body, p)),
    }
}

/// Record one sent (or refused) request: its flow and its result row.
/// Returns the result.
pub(crate) async fn record(
    engine: &Arc<Engine>,
    sent: oxytalon_replay::Sent,
    result: JobResult,
    matchers: &[Matcher],
    baseline: Baseline,
) -> Result<JobResult, Error> {
    record_reflecting(engine, sent, result, matchers, &[], baseline).await
}

/// Like [`record`], flagging a result `reflected` when one of `reflect`
/// (the request's processed payloads) is found in the response.
pub(crate) async fn record_reflecting(
    engine: &Arc<Engine>,
    sent: oxytalon_replay::Sent,
    mut result: JobResult,
    matchers: &[Matcher],
    reflect: &[Vec<u8>],
    baseline: Baseline,
) -> Result<JobResult, Error> {
    // A throttled answer is not a test: no grep matches, no anomaly hints.
    let throttled = result.outcome.as_deref() == Some("throttled");
    if let Some(e) = &sent.refusal {
        result.refused = true;
        result.error = Some(e.message.clone());
        if result.outcome.is_some() {
            result.outcome = Some("refused".into());
        }
    } else {
        let reflect: &[Vec<u8>] = if throttled { &[] } else { reflect };
        let m = metrics(&sent.flow, matchers, reflect, &engine.decode_limits());
        result.status = m.status;
        result.length = m.length;
        result.time_ms = m.time_ms;
        result.words = m.words;
        result.lines = m.lines;
        if throttled {
            result.matches = matchers.iter().map(|_| None).collect();
        } else {
            result.matches = m.matches;
            if m.reflected {
                result.anomalies.push("reflected".into());
            }
        }
        if result.error.is_none() {
            result.error = sent.flow.error.clone();
        }
        if let Some((status, length)) = baseline.filter(|_| !throttled) {
            if result.status != status {
                result.anomalies.push("status".into());
            }
            if result.length != length {
                result.anomalies.push("length".into());
            }
        }
    }
    let engine = engine.clone();
    let flow = sent.flow;
    tokio::task::spawn_blocking(move || {
        if !result.refused {
            // Refused requests were never sent: no flow, the result says why.
            result.flow_id = Some(engine.record_job_flow(flow, result.job_id)?);
        }
        engine.store().insert_job_result(&result)?;
        Ok(result)
    })
    .await
    .map_err(|e| Error::internal(e.to_string()))?
}

/// The status and response head of a flow that may be a redirect.
fn fuzz_redirect_of(flow: &NewFlow) -> Option<(u16, Vec<u8>)> {
    if flow.error.is_some() {
        return None;
    }
    Some((flow.status?, flow.response.as_ref()?.head.clone()))
}

/// Follow the redirects from `sent` (which answered `first_request` sent to
/// `first_target`). Each hop is a send of its own, scope-checked by
/// [`oxytalon_replay::send`] and recorded as a flow; the redirect being left
/// is stored as an intermediate hop and the final response is returned for the
/// caller to grade. The chain stops at [`MAX_REDIRECTS`], a redirect the
/// settings do not follow, or a hop that is refused or fails (with a note).
/// HTTP only (the `next_hop` builder rewrites HTTP/1.x and HTTP/2 heads).
async fn follow_fuzz(
    engine: &Arc<Engine>,
    job: i64,
    opts: &SendOptions,
    first_target: &oxytalon_replay::Target,
    first_request: &[u8],
    mut sent: oxytalon_replay::Sent,
    settings: &ReplaySettings,
) -> Result<(oxytalon_replay::Sent, Vec<i64>, Option<String>), Error> {
    use oxytalon_replay::redirect::{Jar, Next, next_hop};
    let mut hops: Vec<i64> = Vec::new();
    let mut note = None;
    let mut jar = Jar::default();
    let (mut hop_target, mut hop_request) = (first_target.clone(), first_request.to_vec());
    let mut last = fuzz_redirect_of(&sent.flow);
    while let Some((status, head)) = last.take() {
        let hop = match next_hop(&hop_target, &hop_request, status, &head, settings, &mut jar) {
            Next::Done => break,
            Next::Stop(why) => {
                note = Some(why);
                break;
            }
            Next::Follow(hop) => hop,
        };
        if hops.len() >= oxytalon_model::MAX_REDIRECTS {
            note = Some(format!(
                "stopped after {} redirects; the next goes to {}",
                oxytalon_model::MAX_REDIRECTS,
                hop.url
            ));
            break;
        }
        let next = match oxytalon_replay::send(engine.connector(), &hop.target, &hop.request, opts)
            .await
        {
            Ok(s) => s,
            Err(e) => {
                note = Some(format!(
                    "not following the redirect to {}: {}",
                    hop.url, e.message
                ));
                break;
            }
        };
        if let Some(e) = &next.refusal {
            note = Some(format!(
                "not following the redirect to {}: {}",
                hop.url, e.message
            ));
            break;
        }
        // Record the redirect we are leaving as an intermediate hop flow; the
        // newest response takes its place and the caller grades the last one.
        let leaving = std::mem::replace(&mut sent, next).flow;
        let engine2 = engine.clone();
        let id = tokio::task::spawn_blocking(move || engine2.record_job_flow(leaving, job))
            .await
            .map_err(|e| Error::internal(e.to_string()))??;
        hops.push(id);
        last = fuzz_redirect_of(&sent.flow);
        (hop_target, hop_request) = (hop.target, hop.request);
    }
    Ok((sent, hops, note))
}

/// Like [`record`], for a tool's own probe (a verification): the flow is
/// stored with `source` (not passively scanned).
pub(crate) async fn record_as(
    engine: &Arc<Engine>,
    sent: oxytalon_replay::Sent,
    mut result: JobResult,
    source: oxytalon_store::FlowSource,
) -> Result<JobResult, Error> {
    if let Some(e) = &sent.refusal {
        result.refused = true;
        result.error = Some(e.message.clone());
    } else {
        let m = metrics(&sent.flow, &[], &[], &engine.decode_limits());
        result.status = m.status;
        result.length = m.length;
        result.time_ms = m.time_ms;
        result.words = m.words;
        result.lines = m.lines;
        result.error = sent.flow.error.clone();
    }
    let engine = engine.clone();
    let flow = sent.flow;
    tokio::task::spawn_blocking(move || {
        if !result.refused {
            result.flow_id = Some(engine.store_flow_as(&flow, source)?);
        }
        engine.store().insert_job_result(&result)?;
        Ok(result)
    })
    .await
    .map_err(|e| Error::internal(e.to_string()))?
}

pub(crate) fn empty_result(job_id: i64, seq: u64, payloads: Vec<Option<String>>) -> JobResult {
    JobResult {
        job_id,
        seq,
        flow_id: None,
        payloads,
        status: None,
        length: None,
        time_ms: None,
        words: None,
        lines: None,
        matches: Vec::new(),
        anomalies: Vec::new(),
        error: None,
        refused: false,
        extra: None,
        outcome: None,
    }
}

/// Count a result and check the stop conditions. With an outcome, only
/// `failed` and `unreachable` count as errors (a throttled answer is not).
pub(crate) fn account(t: &Tracker, r: &JobResult, stop: &StopOn) {
    let errored = match r.outcome.as_deref() {
        Some(o) => matches!(o, "failed" | "unreachable"),
        None => !r.refused && r.error.is_some(),
    };
    let (sent, errors) = {
        let mut p = t.lock();
        if r.refused {
            p.refused += 1;
        } else {
            p.sent += 1;
        }
        if errored {
            p.errors += 1;
        }
        (p.sent, p.errors)
    };
    if let Some(s) = r.status.filter(|s| stop.statuses.contains(s)) {
        t.request_stop(format!("stopped: status {s} on request {}", r.seq));
    }
    if let (Some(max), Some(ms)) = (stop.max_time_ms, r.time_ms)
        && ms >= 0
        && ms as u64 >= max
    {
        t.request_stop(format!(
            "stopped: request {} took {ms} ms (limit {max} ms)",
            r.seq
        ));
    }
    if let Some(rate) = stop.error_rate
        && sent >= MIN_ERROR_SAMPLES
        && errors as f64 / sent as f64 >= rate
    {
        t.request_stop(format!(
            "stopped: {errors} of {sent} requests failed (limit {:.0}%)",
            rate * 100.0
        ));
    }
    t.flush(false);
}

#[allow(clippy::too_many_arguments)]
async fn run_fuzz(
    engine: Arc<Engine>,
    id: i64,
    prep: Arc<PreparedFuzz>,
    spec: FuzzSpec,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    mut ctl: watch::Receiver<Control>,
    resumed: Option<crate::fuzz_run::Resumed>,
) {
    use crate::fuzz_run::{Judged, Reliability, endpoint_key, judge};
    use oxytalon_fuzz::Outcome;

    let mut progress = JobProgress {
        state: "running".into(),
        total: prep.planned,
        started_ms: Some(now_ms()),
        ..Default::default()
    };
    if let Some(r) = &resumed {
        progress.sent = r.record.sent;
        progress.refused = r.record.refused;
        progress.errors = r.record.errors;
        progress.started_ms = r.record.started_ms.or(progress.started_ms);
    }
    let t = Arc::new(Tracker {
        engine: engine.clone(),
        id,
        kind: "fuzz",
        actor: live.actor.to_string(),
        p: Mutex::new(progress),
        last: Mutex::new(Instant::now()),
        stop: Mutex::new(None),
    });
    let rel = engine.fuzz_reliability(
        format!(
            "{}:{}",
            prep.target.host.to_ascii_lowercase(),
            prep.target.port
        ),
        &spec.limits,
        spec.pool.as_deref(),
    );
    let (done, start_baseline) = match resumed {
        Some(r) => {
            let mut st = rel.stats();
            st.outcomes = r.outcomes;
            st.continued = r.continued;
            drop(st);
            (r.done, r.baseline)
        }
        None => (Default::default(), None),
    };
    let summary = |rel: &Reliability, baseline: Baseline| {
        let mut s = rel.summary();
        if let (Some((status, length)), Some(m)) = (baseline, s.as_object_mut()) {
            m.insert(
                "baseline".into(),
                json!({ "status": status, "length": length }),
            );
        }
        s
    };
    t.lock().summary = Some(summary(&rel, start_baseline));
    t.flush(true);
    let is_agent = matches!(live.actor, Origin::Agent(_));
    let mut opts = SendOptions::new(live.actor.clone());
    opts.update_content_length = spec.update_content_length;
    opts.timeout = Duration::from_millis(spec.limits.timeout_ms);
    let opts = Arc::new(opts);
    // How redirects are followed (if at all); each hop is its own send.
    let settings = Arc::new(ReplaySettings {
        follow_redirects: spec.follow_redirects,
        redirect_cookies: spec.redirect_cookies,
        enforce_protocol: false,
        update_content_length: spec.update_content_length,
        ..ReplaySettings::default()
    });
    let target = Arc::new(target_of(&prep.target));
    let baseline: Arc<Mutex<Baseline>> = Arc::new(Mutex::new(start_baseline));
    let mut set: JoinSet<Result<(), Error>> = JoinSet::new();
    let mut was_cancelled = false;
    let mut failure = None;

    for seq in 0..prep.planned {
        if done.contains(&seq) {
            continue;
        }
        if !runnable(&mut ctl, &t).await {
            was_cancelled = true;
            break;
        }
        if t.stop_reason().is_some() {
            break;
        }
        if is_agent && engine.agents_stopped() {
            *live.reason.lock().unwrap_or_else(|p| p.into_inner()) =
                Some("agents were stopped (kill switch)".into());
            was_cancelled = true;
            break;
        }
        // Requests in flight wait out a pause holding their slot: show the
        // pause while waiting for one.
        let permit = loop {
            tokio::select! {
                p = rel.budget.slot() => break Some(p),
                c = ctl.changed() => {
                    if c.is_err() || !runnable(&mut ctl, &t).await {
                        break None;
                    }
                }
            }
        };
        let Some(permit) = permit else {
            was_cancelled = true;
            break;
        };
        // A pause, a cancel or a stop condition may have come while waiting.
        if !runnable(&mut ctl, &t).await {
            was_cancelled = true;
            break;
        }
        if t.stop_reason().is_some() {
            break;
        }
        let is_baseline = spec.baseline && seq == 0;
        let payloads = if is_baseline {
            Ok(vec![None; prep.template.points.len()])
        } else {
            prep.plan.payloads(seq - u64::from(spec.baseline))
        };
        let task = {
            let (engine, prep, t, opts, target, baseline, ctl, session, rel, settings) = (
                engine.clone(),
                prep.clone(),
                t.clone(),
                opts.clone(),
                target.clone(),
                baseline.clone(),
                ctl.clone(),
                session.clone(),
                rel.clone(),
                settings.clone(),
            );
            let stop = spec.limits.stop.clone();
            let transform = spec.transform;
            let flag_reflected = spec.flag_reflected;
            async move {
                let _permit = permit;
                // Count a result that was never sent and store it.
                let not_sent = |mut result: JobResult, e: String, refused: bool| {
                    let (engine, t, rel, stop) =
                        (engine.clone(), t.clone(), rel.clone(), stop.clone());
                    async move {
                        let o = if refused {
                            Outcome::Refused
                        } else {
                            Outcome::NotSent
                        };
                        result.refused = refused;
                        result.error = Some(e);
                        result.outcome = Some(o.as_str().into());
                        let r = result.clone();
                        tokio::task::spawn_blocking(move || engine.store().insert_job_result(&r))
                            .await
                            .map_err(|e| Error::internal(e.to_string()))??;
                        rel.settle(o, None);
                        account(&t, &result, &stop);
                        Ok::<(), Error>(())
                    }
                };
                // A processor left a payload out (skip:REGEX): not sent.
                let payloads = match payloads {
                    Ok(p) => p,
                    Err(why) => {
                        let texts =
                            prep.plan
                                .assignment(seq - u64::from(spec.baseline))
                                .into_iter()
                                .map(|a| match a {
                                    oxytalon_fuzz::Slot::Set { set, index } => {
                                        Some(payload_text(&prep.plan.sets[set].raw(index)))
                                    }
                                    oxytalon_fuzz::Slot::Default
                                    | oxytalon_fuzz::Slot::Copy { .. } => None,
                                })
                                .collect();
                        return not_sent(empty_result(id, seq, texts), why, false).await;
                    }
                };
                let payloads = match &prep.payload_workflow {
                    Some(wf) => {
                        let processed: Result<Vec<Option<Vec<u8>>>, String> = payloads
                            .iter()
                            .map(|p| p.clone().map(|p| process_payload(wf, p)).transpose())
                            .collect();
                        match processed {
                            Ok(p) => p,
                            Err(e) => {
                                let texts = payloads
                                    .iter()
                                    .map(|p| p.as_deref().map(payload_text))
                                    .collect();
                                return not_sent(empty_result(id, seq, texts), e, false).await;
                            }
                        }
                    }
                    None => payloads,
                };
                let refs: Vec<Option<&[u8]>> = payloads.iter().map(|p| p.as_deref()).collect();
                // The payloads actually placed, for grep payloads (reflection).
                let reflect: Vec<Vec<u8>> = if flag_reflected {
                    payloads.iter().flatten().cloned().collect()
                } else {
                    Vec::new()
                };
                let mut bytes = prep.template.render(&refs);
                let texts: Vec<Option<String>> = payloads
                    .iter()
                    .map(|p| p.as_deref().map(payload_text))
                    .collect();
                let mut result = empty_result(id, seq, texts);
                let transformed = if transform {
                    match engine.transform_request(&bytes) {
                        Ok(t) => t,
                        // A payload made the tags invalid: not sent.
                        Err(e) => return not_sent(result, e.message, false).await,
                    }
                } else {
                    None
                };
                if let Some(x) = &transformed {
                    bytes = x.sent.clone();
                }
                let result = if let Some(ws) = &prep.ws {
                    // One WebSocket connection per payload: the handshake,
                    // the client's earlier messages, then the payload.
                    let mut r = match ws_payload(
                        &engine,
                        ws,
                        session.as_ref(),
                        &target,
                        bytes,
                        result,
                        &prep.matchers,
                        baseline.clone(),
                        is_baseline,
                        &opts,
                        &ctl,
                    )
                    .await?
                    {
                        Some(r) => r,
                        None => return Ok::<(), Error>(()),
                    };
                    let o = if r.refused {
                        Outcome::Refused
                    } else if r.error.is_some() && r.status.is_none() {
                        Outcome::Failed
                    } else {
                        Outcome::Tested
                    };
                    r.outcome = Some(o.as_str().into());
                    rel.settle(o, r.status);
                    r
                } else {
                    let key = endpoint_key(&bytes);
                    let mut attempt = 0u32;
                    loop {
                        if !rel.turn(&key, &ctl).await || !until_running(ctl.clone()).await {
                            return Ok(());
                        }
                        let send = async {
                            match &session {
                                Some(u) => engine
                                    .session_send(u, &opts.origin, &target, &bytes, &opts, true)
                                    .await
                                    .map(|s| (s.sent, s.links)),
                                None => oxytalon_replay::send(
                                    engine.connector(),
                                    &target,
                                    &bytes,
                                    &opts,
                                )
                                .await
                                .map(|s| (s, Vec::new())),
                            }
                        };
                        let sent = tokio::select! {
                            r = send => r,
                            _ = cancelled(ctl.clone()) => return Ok::<(), Error>(()),
                        };
                        let (mut sent, links) = match sent {
                            Ok(s) => s,
                            // The request cannot be built (an HTTP/2 head that
                            // does not parse with this payload), or a session
                            // macro step was refused: the request was not sent.
                            Err(e) => {
                                let refused = e.code == ErrorCode::OutOfScope;
                                return not_sent(result, e.message, refused).await;
                            }
                        };
                        if let Some(x) = &transformed {
                            x.mark(&mut sent.flow, opts.capture_limit);
                        }
                        let judged = if sent.refusal.is_some() {
                            Judged::Answer
                        } else {
                            judge(&sent)
                        };
                        let again = matches!(judged, Judged::Throttled(_) | Judged::Unreachable(_))
                            && attempt < rel.max_retries
                            // A status the job stops on is not waited out.
                            && !sent.flow.status.is_some_and(|s| stop.statuses.contains(&s))
                            && t.stop_reason().is_none()
                            && *ctl.borrow() != Control::Cancel;
                        if again {
                            // Keep the attempt's flow (it is traffic), then
                            // wait and send again.
                            let wait = rel.backoff(&key, &judged, attempt);
                            attempt += 1;
                            let engine2 = engine.clone();
                            let flow = sent.flow;
                            tokio::task::spawn_blocking(move || {
                                let main = engine2.record_job_flow(flow, id)?;
                                if !links.is_empty() {
                                    engine2.link_session(&links, Some(main))?;
                                }
                                Ok::<(), Error>(())
                            })
                            .await
                            .map_err(|e| Error::internal(e.to_string()))??;
                            if matches!(judged, Judged::Unreachable(_)) {
                                // Not a throttle: no pause was set, so wait here.
                                tokio::select! {
                                    _ = tokio::time::sleep(wait) => {}
                                    _ = cancelled(ctl.clone()) => return Ok(()),
                                }
                            }
                            continue;
                        }
                        let outcome = match &judged {
                            _ if sent.refusal.is_some() => Outcome::Refused,
                            Judged::Answer => Outcome::Tested,
                            Judged::Failed => Outcome::Failed,
                            Judged::Throttled(_) => Outcome::Throttled,
                            Judged::Unreachable(_) => Outcome::Unreachable,
                        };
                        if let Judged::Throttled(th) = &judged {
                            // Count the last throttled answer too.
                            rel.backoff(&key, &judged, attempt);
                            result.error = Some(format!(
                                "throttled ({}){}; not tested",
                                th.reason,
                                if attempt > 0 {
                                    format!(" on all {} attempts", attempt + 1)
                                } else {
                                    String::new()
                                }
                            ));
                        }
                        if let Judged::Unreachable(e) = &judged
                            && attempt > 0
                        {
                            result.error =
                                Some(format!("{e} (on all {} attempts); not tested", attempt + 1));
                        }
                        if attempt > 0 {
                            result.extra = Some(json!({ "attempts": attempt + 1 }));
                        }
                        result.outcome = Some(outcome.as_str().into());
                        // Follow redirects: each hop is a send of its own,
                        // recorded as a flow; the final response is graded.
                        if outcome == Outcome::Tested
                            && settings.follow_redirects != FollowRedirects::Never
                            && fuzz_redirect_of(&sent.flow).is_some()
                        {
                            let (final_sent, hops, note) =
                                follow_fuzz(&engine, id, &opts, &target, &bytes, sent, &settings)
                                    .await?;
                            sent = final_sent;
                            if !hops.is_empty() || note.is_some() {
                                let extra = result.extra.get_or_insert_with(|| json!({}));
                                if let Some(o) = extra.as_object_mut() {
                                    o.insert("redirect_hops".into(), json!(hops));
                                    if let Some(n) = note {
                                        o.insert("redirect_note".into(), json!(n));
                                    }
                                }
                            }
                        }
                        let base = *baseline.lock().unwrap_or_else(|p| p.into_inner());
                        let r = record_reflecting(
                            &engine,
                            sent,
                            result,
                            &prep.matchers,
                            &reflect,
                            base,
                        )
                        .await?;
                        if !links.is_empty() {
                            let (engine, main) = (engine.clone(), r.flow_id);
                            tokio::task::spawn_blocking(move || engine.link_session(&links, main))
                                .await
                                .map_err(|e| Error::internal(e.to_string()))??;
                        }
                        if is_baseline && outcome == Outcome::Tested {
                            *baseline.lock().unwrap_or_else(|p| p.into_inner()) =
                                Some((r.status, r.length));
                        }
                        if let Some(why) = rel.settle(outcome, r.status) {
                            t.request_stop(why);
                        }
                        break r;
                    }
                };
                account(&t, &result, &stop);
                Ok(())
            }
        };
        if is_baseline {
            // Anomaly hints need the baseline before anything else is sent.
            if let Err(e) = task.await {
                failure = Some(e.message);
                break;
            }
        } else {
            set.spawn(task);
        }
        while let Some(done) = set.try_join_next() {
            if let Ok(Err(e)) = done {
                failure = Some(e.message);
            }
        }
        if failure.is_some() {
            break;
        }
        let b = *baseline.lock().unwrap_or_else(|p| p.into_inner());
        t.lock().summary = Some(summary(&rel, b));
    }
    // Let requests in flight finish, unless cancelled.
    loop {
        if was_cancelled || failure.is_some() {
            set.abort_all();
        }
        tokio::select! {
            next = set.join_next() => match next {
                None => break,
                Some(Ok(Err(e))) => failure = Some(e.message),
                Some(_) => {}
            },
            _ = cancelled(ctl.clone()), if !was_cancelled => was_cancelled = true,
        }
    }
    let b = *baseline.lock().unwrap_or_else(|p| p.into_inner());
    t.lock().summary = Some(summary(&rel, b));
    t.finish(&live, was_cancelled, failure);
}

/// The recursive-grep extract of a response: the matcher applied to the
/// decoded response (the head first, then the body), as the fuzzer's grep
/// reads it. `None` when there is no response or no match.
fn recursive_extract(
    flow: &NewFlow,
    matcher: &Matcher,
    limits: &oxytalon_http::DecodeLimits,
) -> Option<String> {
    let resp = flow.response.as_ref()?;
    let decoded =
        oxytalon_http::decode_message(&resp.head, &resp.body, resp.body_truncated, limits);
    matcher
        .find(&resp.head)
        .or_else(|| matcher.find(&decoded.body))
}

/// Run a recursive-grep ("payload chaining") fuzz job: one request at a time,
/// the first with the seed, each next with the grep extract of the previous
/// response. The chain ends when the extract is empty, unchanged from the
/// value just used, a request fails or is throttled, the cap
/// (`prep.planned` = `limits.max_requests`) is reached, or the job is
/// cancelled or hits a stop condition.
async fn run_recursive(
    engine: Arc<Engine>,
    id: i64,
    prep: Arc<PreparedFuzz>,
    spec: FuzzSpec,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    mut ctl: watch::Receiver<Control>,
) {
    use crate::fuzz_run::{Judged, Reliability, endpoint_key, judge};
    use oxytalon_fuzz::Outcome;

    let rp = prep.recursive.clone().expect("a recursive-grep prep");
    let t = Arc::new(Tracker {
        engine: engine.clone(),
        id,
        kind: "fuzz",
        actor: live.actor.to_string(),
        p: Mutex::new(JobProgress {
            state: "running".into(),
            total: prep.planned,
            started_ms: Some(now_ms()),
            ..Default::default()
        }),
        last: Mutex::new(Instant::now()),
        stop: Mutex::new(None),
    });
    let rel = engine.fuzz_reliability(
        format!(
            "{}:{}",
            prep.target.host.to_ascii_lowercase(),
            prep.target.port
        ),
        &spec.limits,
        spec.pool.as_deref(),
    );
    let note: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let chain = Arc::new(AtomicU64::new(0));
    let summary = {
        let note = note.clone();
        let chain = chain.clone();
        move |rel: &Reliability| {
            let mut s = rel.summary();
            if let Some(m) = s.as_object_mut() {
                m.insert(
                    "recursive_requests".into(),
                    json!(chain.load(Ordering::SeqCst)),
                );
                if let Some(n) = note.lock().unwrap_or_else(|p| p.into_inner()).clone() {
                    m.insert("recursive_note".into(), json!(n));
                }
            }
            s
        }
    };
    t.lock().summary = Some(summary(&rel));
    t.flush(true);
    let is_agent = matches!(live.actor, Origin::Agent(_));
    let mut opts = SendOptions::new(live.actor.clone());
    opts.update_content_length = spec.update_content_length;
    opts.timeout = Duration::from_millis(spec.limits.timeout_ms);
    let opts = Arc::new(opts);
    let target = target_of(&prep.target);
    let stop = spec.limits.stop.clone();
    let matcher = rp.matcher;
    let mut current = rp.seed;
    let mut was_cancelled = false;
    let mut failure: Option<String> = None;

    enum Done {
        Sent(
            Box<oxytalon_replay::Sent>,
            Vec<crate::session::SessionFlowLink>,
            Outcome,
        ),
        NotSent(bool, String),
        Stopped,
    }

    'chain: for seq in 0..prep.planned {
        if !runnable(&mut ctl, &t).await {
            was_cancelled = true;
            break;
        }
        if t.stop_reason().is_some() {
            break;
        }
        if is_agent && engine.agents_stopped() {
            *live.reason.lock().unwrap_or_else(|p| p.into_inner()) =
                Some("agents were stopped (kill switch)".into());
            was_cancelled = true;
            break;
        }
        let refs: Vec<Option<&[u8]>> = vec![Some(current.as_slice())];
        let bytes = prep.template.render(&refs);
        let mut result = empty_result(id, seq, vec![Some(payload_text(&current))]);
        let key = endpoint_key(&bytes);
        let mut attempt = 0u32;
        let done = loop {
            if !rel.turn(&key, &ctl).await || !until_running(ctl.clone()).await {
                break Done::Stopped;
            }
            let send = async {
                match &session {
                    Some(u) => engine
                        .session_send(u, &opts.origin, &target, &bytes, &opts, true)
                        .await
                        .map(|s| (s.sent, s.links)),
                    None => oxytalon_replay::send(engine.connector(), &target, &bytes, &opts)
                        .await
                        .map(|s| (s, Vec::new())),
                }
            };
            let sent = tokio::select! {
                r = send => r,
                _ = cancelled(ctl.clone()) => break Done::Stopped,
            };
            let (sent, links) = match sent {
                Ok(s) => s,
                Err(e) => break Done::NotSent(e.code == ErrorCode::OutOfScope, e.message),
            };
            let judged = if sent.refusal.is_some() {
                Judged::Answer
            } else {
                judge(&sent)
            };
            let again = matches!(judged, Judged::Throttled(_) | Judged::Unreachable(_))
                && attempt < rel.max_retries
                && !sent.flow.status.is_some_and(|s| stop.statuses.contains(&s))
                && t.stop_reason().is_none()
                && *ctl.borrow() != Control::Cancel;
            if again {
                // Keep the attempt's flow (it is traffic), then wait and retry.
                let wait = rel.backoff(&key, &judged, attempt);
                attempt += 1;
                let engine2 = engine.clone();
                let flow = sent.flow;
                let links2 = links.clone();
                if let Err(e) = tokio::task::spawn_blocking(move || {
                    let fid = engine2.record_job_flow(flow, id)?;
                    if !links2.is_empty() {
                        engine2.link_session(&links2, Some(fid))?;
                    }
                    Ok::<(), Error>(())
                })
                .await
                .map_err(|e| Error::internal(e.to_string()))
                .and_then(|r| r)
                {
                    failure = Some(e.message);
                    break 'chain;
                }
                if matches!(judged, Judged::Unreachable(_)) {
                    tokio::select! {
                        _ = tokio::time::sleep(wait) => {}
                        _ = cancelled(ctl.clone()) => break Done::Stopped,
                    }
                }
                continue;
            }
            let outcome = match &judged {
                _ if sent.refusal.is_some() => Outcome::Refused,
                Judged::Answer => Outcome::Tested,
                Judged::Failed => Outcome::Failed,
                Judged::Throttled(_) => Outcome::Throttled,
                Judged::Unreachable(_) => Outcome::Unreachable,
            };
            if let Judged::Throttled(th) = &judged {
                rel.backoff(&key, &judged, attempt);
                result.error = Some(format!("throttled ({}); not tested", th.reason));
            }
            if attempt > 0 {
                result.extra = Some(json!({ "attempts": attempt + 1 }));
            }
            break Done::Sent(Box::new(sent), links, outcome);
        };
        match done {
            Done::Stopped => {
                was_cancelled = true;
                break;
            }
            Done::NotSent(refused, msg) => {
                let o = if refused {
                    Outcome::Refused
                } else {
                    Outcome::NotSent
                };
                result.refused = refused;
                result.error = Some(msg.clone());
                result.outcome = Some(o.as_str().into());
                let r = result.clone();
                let engine2 = engine.clone();
                if let Err(e) =
                    tokio::task::spawn_blocking(move || engine2.store().insert_job_result(&r))
                        .await
                        .map_err(|e| Error::internal(e.to_string()))
                        .and_then(|r| r)
                {
                    failure = Some(e.message);
                    break;
                }
                rel.settle(o, None);
                account(&t, &result, &stop);
                *note.lock().unwrap_or_else(|p| p.into_inner()) =
                    Some(format!("chain stopped at request {seq}: {msg}"));
                break;
            }
            Done::Sent(sent, links, outcome) => {
                // Read the next payload before the response is moved away.
                let extract = if outcome == Outcome::Tested {
                    recursive_extract(&sent.flow, &matcher, &engine.decode_limits())
                } else {
                    None
                };
                result.outcome = Some(outcome.as_str().into());
                let r = match record_reflecting(&engine, *sent, result, &prep.matchers, &[], None)
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        failure = Some(e.message);
                        break;
                    }
                };
                if !links.is_empty() {
                    let engine2 = engine.clone();
                    let main = r.flow_id;
                    if let Err(e) =
                        tokio::task::spawn_blocking(move || engine2.link_session(&links, main))
                            .await
                            .map_err(|e| Error::internal(e.to_string()))
                            .and_then(|r| r)
                    {
                        failure = Some(e.message);
                        break;
                    }
                }
                if let Some(why) = rel.settle(outcome, r.status) {
                    t.request_stop(why);
                }
                account(&t, &r, &stop);
                chain.fetch_add(1, Ordering::SeqCst);
                t.lock().summary = Some(summary(&rel));
                t.flush(false);
                // Decide the next request's payload, or end the chain.
                if outcome != Outcome::Tested {
                    *note.lock().unwrap_or_else(|p| p.into_inner()) = Some(format!(
                        "chain stopped at request {seq}: the response was {}",
                        outcome.as_str()
                    ));
                    break;
                }
                match extract {
                    None => {
                        *note.lock().unwrap_or_else(|p| p.into_inner()) = Some(format!(
                            "chain ended: request {seq} had no extract to feed the next request"
                        ));
                        break;
                    }
                    Some(e) if e.is_empty() => {
                        *note.lock().unwrap_or_else(|p| p.into_inner()) = Some(format!(
                            "chain ended: request {seq} extracted an empty value"
                        ));
                        break;
                    }
                    Some(e) if e.as_bytes() == current.as_slice() => {
                        *note.lock().unwrap_or_else(|p| p.into_inner()) = Some(format!(
                            "chain ended at request {seq}: the extract repeated the value just used"
                        ));
                        break;
                    }
                    Some(e) => current = e.into_bytes(),
                }
            }
        }
        if t.stop_reason().is_some() {
            break;
        }
    }
    if note.lock().unwrap_or_else(|p| p.into_inner()).is_none()
        && !was_cancelled
        && failure.is_none()
        && t.stop_reason().is_none()
    {
        *note.lock().unwrap_or_else(|p| p.into_inner()) = Some(format!(
            "reached the request cap of {}; raise limits.max_requests to chain further",
            prep.planned
        ));
    }
    t.lock().summary = Some(summary(&rel));
    t.finish(&live, was_cancelled, failure);
}

async fn run_race(
    engine: Arc<Engine>,
    id: i64,
    prep: PreparedRace,
    spec: RaceSpec,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    ctl: watch::Receiver<Control>,
) {
    let t = Tracker {
        engine: engine.clone(),
        id,
        kind: "race",
        actor: live.actor.to_string(),
        p: Mutex::new(JobProgress {
            state: "running".into(),
            total: prep.requests.len() as u64,
            started_ms: Some(now_ms()),
            ..Default::default()
        }),
        last: Mutex::new(Instant::now()),
        stop: Mutex::new(None),
    };
    t.flush(true);
    let mut opts = SendOptions::new(live.actor.clone());
    opts.update_content_length = spec.update_content_length;
    opts.timeout = Duration::from_millis(spec.timeout_ms);
    let target = target_of(&prep.target);
    let mut requests = prep.requests.clone();
    let mut links = Vec::new();
    let mut session_note = None;
    if let Some(u) = &session {
        let batch = tokio::select! {
            r = engine.session_prepare_batch(u, &live.actor, &target, &prep.requests, &opts) => r,
            _ = cancelled(ctl.clone()) => {
                t.finish(&live, true, None);
                return;
            }
        };
        match batch {
            Ok((r, l, note)) => {
                requests = r;
                links = l;
                session_note = Some(note);
            }
            Err(e) => {
                t.finish(&live, false, Some(e.message));
                return;
            }
        }
    }
    let report = tokio::select! {
        r = oxytalon_replay::race::race(engine.connector(), &target, &requests, &opts) => r,
        _ = cancelled(ctl) => {
            t.finish(&live, true, None);
            return;
        }
    };
    let report: RaceReport = match report {
        Ok(r) => r,
        Err(e) => {
            t.finish(&live, false, Some(e.message));
            return;
        }
    };
    let variants = spec.payloads.as_ref();
    let mut failure = None;
    let mut offsets = Vec::new();
    for (i, item) in report.items.into_iter().enumerate() {
        let payloads = vec![variants.map(|s| payload_text(&s.get(i as u64).unwrap_or_default()))];
        let mut r = empty_result(id, i as u64, payloads);
        r.extra = serde_json::to_value(&item.timing).ok();
        if let Some(o) = item.timing.release_offset_us {
            offsets.push(o);
        }
        let mut flow = item.flow;
        if let Some(u) = &session {
            if item.refusal.is_none() {
                engine.session_learn_response(u, &requests[i], &target, &flow);
            }
            if let Some(n) = &session_note {
                flow.hooks.push(oxytalon_model::HookEvent {
                    stage: "session".into(),
                    action: "applied".into(),
                    direction: "request".into(),
                    actor: None,
                    detail: Some(n.clone()),
                });
            }
            if requests[i] != prep.requests[i] {
                let m = oxytalon_session::Message::parse(&prep.requests[i]);
                flow.original_request = Some(oxytalon_model::CapturedMessage {
                    head: m.head().to_vec(),
                    body: m.body().to_vec(),
                    body_truncated: false,
                    trailers: Vec::new(),
                });
            }
        }
        let sent = oxytalon_replay::Sent {
            flow,
            refusal: item.refusal,
        };
        match record(&engine, sent, r, &[], None).await {
            Ok(r) => {
                if !links.is_empty() {
                    let l = std::mem::take(&mut links);
                    let _ = engine.link_session(&l, r.flow_id);
                }
                account(&t, &r, &StopOn::default())
            }
            Err(e) => {
                failure = Some(e.message);
                break;
            }
        }
    }
    t.lock().summary = Some(serde_json::json!({
        "mode": report.mode.as_str(),
        "release_spread_us": report.release_spread_us,
        "final_writes": report.final_writes,
        "final_bytes": report.final_bytes,
        "presend_complete": report.presend_complete,
        "released": offsets.len(),
    }));
    t.finish(&live, false, failure);
}

/// A probe whose callback may land after the rule that sent its payload has
/// finished, with everything needed to record the finding when it does.
struct OobWatch {
    probe: oxytalon_active::oast::OastProbe,
    finding: oxytalon_active::Finding,
    target: crate::active::ActiveTarget,
    rule_id: &'static str,
    base: Option<oxytalon_store::FindingBase>,
}

/// How many times the end-of-scan sweep polls each outstanding probe, and how
/// long it waits between polls: about 6 s for a late callback to arrive.
const OOB_SWEEP_ROUNDS: usize = 4;
const OOB_SWEEP_INTERVAL: Duration = Duration::from_secs(2);

/// Fold the received callbacks into the finding: note which protocols called
/// back. The raw callback bytes are untrusted and deliberately not included.
fn oob_finding(
    mut finding: oxytalon_active::Finding,
    hits: &[oxytalon_active::oast::OastHit],
) -> oxytalon_active::Finding {
    let mut kinds: Vec<&str> = hits.iter().map(|h| h.kind.as_str()).collect();
    kinds.sort_unstable();
    kinds.dedup();
    let note = format!("out-of-band callback received ({})", kinds.join(", "));
    finding.other_info = Some(match finding.other_info.take() {
        Some(s) if !s.is_empty() => format!("{s} {note}"),
        _ => note,
    });
    finding
}

/// Between two units of an active scan with a session profile that has a
/// logged-out check, run the check (when it is due or a probe answer read as
/// logged out) and log the profile in again through the check's login macro.
/// It reuses the browser crawler's re-login path ([`Engine::session_relogin`]),
/// is capped at [`crate::active::MAX_RELOGINS`] per scan, and the requests it
/// sends count against the scan's budget. A re-login the budget cannot afford
/// is skipped, not truncated.
async fn active_relogin(
    engine: &Arc<Engine>,
    shared: &Arc<ActiveShared>,
    session: &Arc<SessionUse>,
    probe_units: u64,
) {
    let Some(check) = &shared.check else { return };
    let due = check.check.due(probe_units) || shared.logged_out.load(Ordering::SeqCst);
    if !due || shared.relogins.load(Ordering::SeqCst) >= crate::active::MAX_RELOGINS {
        return;
    }
    let need = session.compiled().config.relogin_requests();
    let room = shared
        .max_requests
        .saturating_sub(shared.sent.load(Ordering::SeqCst));
    if room < need {
        return;
    }
    let signal = crate::session::ReloginSignal {
        check: true,
        ..Default::default()
    };
    let note = |shared: &ActiveShared, s: String| {
        let mut n = shared
            .relogin_notes
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if n.len() < crate::active::MAX_BASELINE_NOTES {
            n.push(s);
        }
    };
    match engine
        .session_relogin(session, &shared.opts.origin, &shared.opts, &signal)
        .await
    {
        Ok(r) => {
            shared.logged_out.store(false, Ordering::SeqCst);
            shared.sent.fetch_add(r.requests, Ordering::SeqCst);
            shared
                .relogin_requests
                .fetch_add(r.requests, Ordering::SeqCst);
            if r.relogged {
                shared.relogins.fetch_add(1, Ordering::SeqCst);
                note(shared, r.notes.join("; "));
            }
        }
        Err(e) => {
            shared.relogin_failures.fetch_add(1, Ordering::SeqCst);
            note(shared, format!("logging in again failed: {}", e.message));
        }
    }
}

async fn run_active(
    engine: Arc<Engine>,
    id: i64,
    prep: PreparedActive,
    spec: ActiveSpec,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    mut ctl: watch::Receiver<Control>,
) {
    let t = Arc::new(Tracker {
        engine: engine.clone(),
        id,
        kind: "active_scan",
        actor: live.actor.to_string(),
        p: Mutex::new(JobProgress {
            state: "running".into(),
            total: prep.units.len() as u64,
            started_ms: Some(now_ms()),
            ..Default::default()
        }),
        last: Mutex::new(Instant::now()),
        stop: Mutex::new(None),
    });
    t.flush(true);

    let is_agent = matches!(live.actor, Origin::Agent(_));
    let mut opts = SendOptions::new(live.actor.clone());
    opts.timeout = Duration::from_millis(spec.limits.timeout_ms);
    let deadline = spec
        .limits
        .max_duration_ms
        .map(|ms| Instant::now() + Duration::from_millis(ms));
    // Start OAST only when a rule in this scan needs out-of-band callbacks and
    // the project has it configured. A start failure is logged, not fatal: the
    // out-of-band rules then skip their checks.
    let oast = if prep.rules.iter().any(|r| r.needs_oast()) {
        match engine.oast().await {
            Ok(backend) => backend.map(|b| {
                Arc::new(RuleOast::new(b).with_sink(crate::active::ScanSink {
                    engine: Arc::downgrade(&engine),
                    job_id: id,
                    actor: live.actor.clone(),
                }))
            }),
            Err(e) => {
                tracing::warn!(error = %e.message, "active scan: OAST unavailable, skipping out-of-band checks");
                None
            }
        }
    } else {
        None
    };
    let budget = engine.job_budget(
        spec.pool.as_deref(),
        spec.limits.concurrency,
        spec.limits.rate_per_s,
    );
    let shared = Arc::new(ActiveShared {
        engine: engine.clone(),
        budget,
        sent: std::sync::atomic::AtomicU64::new(0),
        refused: std::sync::atomic::AtomicU64::new(0),
        failed: std::sync::atomic::AtomicU64::new(0),
        retried: std::sync::atomic::AtomicU64::new(0),
        failures: Mutex::new(HashMap::new()),
        failure_samples: Mutex::new(Vec::new()),
        baseline_notes: Mutex::new(Vec::new()),
        max_requests: spec.limits.max_requests,
        per_host: spec.limits.per_host,
        host_counts: Mutex::new(HashMap::new()),
        deadline,
        stopped: AtomicBool::new(false),
        opts,
        session: session.clone(),
        oast: oast.clone(),
        verify_sent: std::sync::atomic::AtomicU64::new(0),
        verify_budget: crate::active::verify_budget(spec.verification, spec.limits.max_requests),
        verdicts: Mutex::new(std::collections::BTreeMap::new()),
        waf: crate::scan_waf::WafState::default(),
        check: session.as_ref().and_then(|u| u.check().cloned()),
        logged_out: AtomicBool::new(false),
        relogins: std::sync::atomic::AtomicU64::new(0),
        relogin_requests: std::sync::atomic::AtomicU64::new(0),
        relogin_failures: std::sync::atomic::AtomicU64::new(0),
        relogin_notes: Mutex::new(Vec::new()),
    });
    let prep = Arc::new(prep);
    let spec = Arc::new(spec);
    let result_seq = Arc::new(std::sync::atomic::AtomicU64::new(0));
    // Probes to sweep for late out-of-band callbacks once the scan's units
    // finish. Empty unless an out-of-band rule registered a watch.
    let oob: Arc<Mutex<Vec<OobWatch>>> = Arc::new(Mutex::new(Vec::new()));

    // One baseline exchange per target (direct, scope-checked).
    let mut baselines: Vec<Option<oxytalon_active::Response>> =
        Vec::with_capacity(prep.targets.len());
    // Targets whose ordinary request something in front of them blocks.
    let mut refused_targets = vec![false; prep.targets.len()];
    for (at, tgt) in prep.targets.iter().enumerate() {
        let target = target_for(&tgt.target);
        let mut attempt = 0;
        // A rate limit or a challenge is waited out like a probe's.
        let (sent, hindrance) = loop {
            shared.sent.fetch_add(1, Ordering::SeqCst);
            let sent = match &session {
                Some(u) => engine
                    .session_send(
                        u,
                        &shared.opts.origin,
                        &target,
                        &tgt.request,
                        &shared.opts,
                        true,
                    )
                    .await
                    .map(|s| s.sent),
                None => {
                    oxytalon_replay::send(engine.connector(), &target, &tgt.request, &shared.opts)
                        .await
                }
            };
            let hindrance = match &sent {
                Ok(s) if s.flow.response.is_some() => crate::scan_waf::judge(
                    &s.flow,
                    &response_from_flow(&s.flow, &engine.decode_limits()),
                ),
                _ => None,
            };
            let Some(i) = &hindrance else {
                break (sent, None);
            };
            shared.waf.saw(i);
            if attempt >= crate::scan_waf::retries(i.kind) || shared.is_stopped() {
                break (sent, hindrance);
            }
            tokio::select! {
                _ = tokio::time::sleep(crate::scan_waf::wait_after(i, attempt)) => {}
                _ = cancelled(ctl.clone()) => break (sent, hindrance),
            }
            attempt += 1;
        };
        let label = crate::active::request_label(&tgt.request);
        let base = match sent {
            Ok(s) if s.refusal.is_none() && s.flow.response.is_some() => {
                let resp = response_from_flow(&s.flow, &engine.decode_limits());
                if let Some(i) = &hindrance {
                    shared.note_baseline(format!(
                        "{label}: the ordinary request itself is not let through ({}), \
                         so this target was not tested",
                        i.reason
                    ));
                    refused_targets[at] = true;
                    // Getting past a block is what one rule is about; a rate
                    // limit or challenge leaves nothing to compare with.
                    baselines.push((!i.kind.passes_later()).then_some(resp));
                    continue;
                }
                // A baseline that redirects usually means an unauthenticated
                // scan (a login redirect), so the attack requests the rules
                // send will be judged against the login page, not the target.
                if (300..400).contains(&resp.status) && session.is_none() {
                    shared.note_baseline(format!(
                        "{label}: baseline redirected ({}); the scan may be \
                         unauthenticated — try a session profile (--session-profile)",
                        resp.status
                    ));
                }
                Some(resp)
            }
            Ok(s) if s.refusal.is_some() => {
                shared.refused.fetch_add(1, Ordering::SeqCst);
                shared.note_baseline(format!(
                    "{label}: baseline refused ({}) — out of scope, so this \
                     target was not probed",
                    s.refusal.map(|r| r.message).unwrap_or_default()
                ));
                None
            }
            Err(e) if e.code == oxytalon_model::ErrorCode::OutOfScope => {
                shared.refused.fetch_add(1, Ordering::SeqCst);
                shared.note_baseline(format!(
                    "{label}: baseline refused ({}) — out of scope, so this \
                     target was not probed",
                    e.message
                ));
                None
            }
            Ok(s) => {
                let msg = s.flow.error.clone().unwrap_or_else(|| "no response".into());
                shared.note_failure(&msg, &tgt.request);
                shared.note_baseline(format!(
                    "{label}: baseline failed ({msg}) — this target was not probed"
                ));
                None
            }
            Err(e) => {
                shared.note_failure(&e.message, &tgt.request);
                shared.note_baseline(format!(
                    "{label}: baseline failed ({}) — this target was not probed",
                    e.message
                ));
                None
            }
        };
        baselines.push(base);
    }
    let baselines = Arc::new(baselines);

    let sem = Arc::new(Semaphore::new(spec.limits.concurrency as usize));
    let record_all = spec.record_all;
    let mut set: JoinSet<()> = JoinSet::new();
    let mut was_cancelled = false;
    let done = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let new_findings = Arc::new(std::sync::atomic::AtomicU64::new(0));
    // Probe units dispatched so far, for the session check's `every` count.
    let mut probe_units: u64 = 0;

    for unit in &prep.units {
        let unit = *unit;
        if !runnable(&mut ctl, &t).await {
            was_cancelled = true;
            break;
        }
        if shared.is_stopped() {
            if let Some(why) = stop_message(&shared) {
                t.request_stop(why);
            }
            break;
        }
        if is_agent && engine.agents_stopped() {
            *live.reason.lock().unwrap_or_else(|p| p.into_inner()) =
                Some("agents were stopped (kill switch)".into());
            was_cancelled = true;
            break;
        }
        if refused_targets[unit.target]
            && (baselines[unit.target].is_none()
                || prep.rules[unit.rule].id() != crate::scan_waf::FORBIDDEN_BYPASS)
        {
            shared.waf.skip();
            done.fetch_add(1, Ordering::SeqCst);
            continue;
        }
        if baselines[unit.target].is_none() {
            done.fetch_add(1, Ordering::SeqCst);
            continue;
        }
        // Before a real probe unit, when the profile has a logged-out check,
        // log it in again if the check is due or a probe answer read as logged
        // out, so the units that follow are authenticated.
        if let Some(u) = &session {
            probe_units += 1;
            active_relogin(&engine, &shared, u, probe_units).await;
        }
        let permit = tokio::select! {
            p = sem.clone().acquire_owned() => p.expect("the semaphore stays open"),
            _ = cancelled(ctl.clone()) => { was_cancelled = true; break; }
        };
        let (engine, prep, spec, shared, baselines, t, result_seq, done, new_findings, actor, oob) = (
            engine.clone(),
            prep.clone(),
            spec.clone(),
            shared.clone(),
            baselines.clone(),
            t.clone(),
            result_seq.clone(),
            done.clone(),
            new_findings.clone(),
            live.actor.clone(),
            oob.clone(),
        );
        set.spawn(async move {
            let _permit = permit;
            let tgt = &prep.targets[unit.target];
            let base = baselines[unit.target].clone().expect("checked above");
            let rule = &prep.rules[unit.rule];
            let rule_id: &'static str = rule.id();
            let eff = spec.policy.effective(rule.as_ref());
            let point = unit.point.map(|pi| prep.points[unit.target][pi].clone());
            let unit_point = point.clone();
            let probe = ActiveProbe {
                shared: shared.clone(),
                target: target_for(&tgt.target),
                host: tgt.target.host.clone(),
                base: tgt.request.clone(),
                buffer: Mutex::new(Vec::new()),
                ordinary: crate::scan_waf::Ordinary {
                    request: tgt.request.clone(),
                    status: base.status,
                    body: base.body.clone(),
                },
                tally: Mutex::default(),
                kept: Mutex::default(),
                record_all,
            };
            let unit_oast = shared.oast.as_deref().map(|o| crate::active::UnitOast {
                oast: o,
                attempt: crate::active::Attempt {
                    rule_id: rule_id.to_string(),
                    target: attempt_target(tgt),
                    param: point.as_ref().map(|p| p.label()),
                },
                registered: Mutex::new(Vec::new()),
            });
            let (findings, watches) = {
                let oast = unit_oast
                    .as_ref()
                    .map(|r| r as &dyn oxytalon_active::oast::Oast);
                let cx = oxytalon_active::Cx::new(
                    &probe,
                    tgt.request.clone(),
                    base,
                    point,
                    eff.strength,
                    eff.threshold,
                )
                .with_oast(oast);
                rule.scan(&cx).await;
                (cx.take_findings(), cx.take_oob_watches())
            };
            // Taken before the re-tests: they say nothing about coverage.
            shared.waf.unit_done(
                rule_id,
                &attempt_target(tgt),
                unit_point.as_ref().map(|p| p.label()),
                probe.tally_so_far(),
            );
            // Re-test each finding with its proof before it is recorded.
            let mut verified = Vec::with_capacity(findings.len());
            for (i, f) in findings.iter().enumerate() {
                let shown = evidence_shown(&probe, f, &engine.decode_limits());
                let seed = crate::scan_verify::seed(id, unit.target << 16 | unit.rule, i);
                let v = crate::scan_verify::verify(
                    &probe,
                    spec.verification,
                    &tgt.request,
                    unit_point.as_ref(),
                    f,
                    shown,
                    seed,
                )
                .await;
                if let Some(v) = &v {
                    *shared
                        .verdicts
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .entry(v.outcome.verdict.as_str())
                        .or_insert(0) += 1;
                }
                verified.push(v);
            }
            let registered = unit_oast
                .map(|u| u.registered.into_inner().unwrap_or_else(|p| p.into_inner()))
                .unwrap_or_default();
            // Which of this unit's OAST payloads each finding carries.
            let carried: Vec<Vec<String>> = findings
                .iter()
                .map(|f| {
                    registered
                        .iter()
                        .filter(|id| {
                            f.payload.contains(id.as_str()) || f.evidence.contains(id.as_str())
                        })
                        .cloned()
                        .collect()
                })
                .collect();
            let (probes, mut watch_findings): (Vec<_>, Vec<_>) = watches.into_iter().unzip();
            let buffer =
                std::mem::take(&mut *probe.buffer.lock().unwrap_or_else(|p| p.into_inner()));
            let kept = std::mem::take(&mut *probe.kept.lock().unwrap_or_else(|p| p.into_inner()));
            if !kept.is_empty() {
                let (engine, result_seq) = (engine.clone(), result_seq.clone());
                let stored = tokio::task::spawn_blocking(move || {
                    engine.record_waf_answers(id, rule_id, &kept, &result_seq)
                })
                .await;
                if let Ok(Err(e)) = stored {
                    tracing::warn!(job = id, "blocked answers not stored: {e}");
                }
            }
            if !findings.is_empty() || !watch_findings.is_empty() || record_all {
                let tgt2 = tgt.clone();
                let recorded = tokio::task::spawn_blocking(move || {
                    // Kept with the findings, so a retest can run the rule
                    // again from the same request.
                    let base = engine
                        .store()
                        .keep_finding_base(&tgt2.request, eff.strength.as_str())
                        .map_err(|e| tracing::warn!(job = id, "base request not kept: {e}"))
                        .ok();
                    let r = engine.record_active_unit(
                        id,
                        &actor,
                        &tgt2,
                        base.clone(),
                        buffer,
                        rule_id,
                        findings,
                        verified,
                        &mut watch_findings,
                        record_all,
                        &result_seq,
                    );
                    if let Ok(r) = &r {
                        for (ids, fid) in carried.iter().zip(&r.finding_ids) {
                            for pid in ids {
                                if let Some(fid) = fid {
                                    let _ = engine.store().set_oast_finding(pid, *fid);
                                }
                            }
                        }
                    }
                    (r, watch_findings, base)
                })
                .await;
                if let Ok((r, watch_findings, base)) = recorded {
                    if let Ok(r) = r {
                        new_findings.fetch_add(r.new, Ordering::SeqCst);
                    }
                    let mut g = oob.lock().unwrap_or_else(|p| p.into_inner());
                    for (probe, finding) in probes.into_iter().zip(watch_findings) {
                        g.push(OobWatch {
                            probe,
                            finding,
                            target: tgt.clone(),
                            rule_id,
                            base: base.clone(),
                        });
                    }
                }
            }
            done.fetch_add(1, Ordering::SeqCst);
            update_active_progress(&t, &shared, &done, &new_findings);
        });
        while set.try_join_next().is_some() {}
    }
    loop {
        if was_cancelled {
            shared.stopped.store(true, Ordering::SeqCst);
            set.abort_all();
        }
        tokio::select! {
            next = set.join_next() => if next.is_none() { break },
            _ = cancelled(ctl.clone()), if !was_cancelled => was_cancelled = true,
        }
    }
    // The last units may be the ones that stopped the scan.
    if let Some(why) = shared.waf.stop_reason() {
        t.request_stop(why);
    }
    // Sweep for out-of-band callbacks that land after a rule finished
    // sending; then hand what is still waiting to the Collaborator, which
    // raises the finding if a callback comes later.
    if let Some(oast) = &oast {
        let mut pending = std::mem::take(&mut *oob.lock().unwrap_or_else(|p| p.into_inner()));
        if !was_cancelled {
            pending = sweep_oob(
                &engine,
                &live.actor,
                id,
                oast.as_ref(),
                pending,
                &new_findings,
                &mut ctl,
            )
            .await;
        }
        let items = pending
            .into_iter()
            .map(|w| {
                let probe = oxytalon_oast::Probe {
                    id: w.probe.id.clone(),
                    url: w.probe.url.clone(),
                    host: w.probe.host.clone(),
                };
                (probe, oob_pending(id, &live.actor, &w, &[]))
            })
            .collect();
        let (engine, backend) = (engine.clone(), oast.backend().clone());
        let _ = tokio::task::spawn_blocking(move || engine.oast_hand_over(&backend, items)).await;
    }
    update_active_progress(&t, &shared, &done, &new_findings);
    t.finish(&live, was_cancelled, None);
}

/// The finding a watched probe raises when it gets a callback.
fn oob_pending(
    job_id: i64,
    actor: &Origin,
    w: &OobWatch,
    hits: &[oxytalon_active::oast::OastHit],
) -> crate::collaborator::PendingFinding {
    let finding = if hits.is_empty() {
        w.finding.clone()
    } else {
        oob_finding(w.finding.clone(), hits)
    };
    let r = crate::active::to_result(&finding, w.rule_id);
    let (scheme, host, port, path) = crate::active::finding_place(&w.target);
    crate::collaborator::PendingFinding {
        job_id,
        actor: actor.clone(),
        issue: r.issue,
        payload: r.payload,
        flow_ids: finding.evidence_flow_ids.clone(),
        scheme,
        host,
        port,
        path,
        source: oxytalon_store::OAST_SOURCE_ACTIVE.to_string(),
        base: w.base.clone(),
    }
}

/// Poll each outstanding probe a few times and record a finding for every one
/// that got a callback. A callback can arrive after the rule that sent the
/// payload has finished, so this runs once the scan's units are done.
/// Returns the probes still without a callback.
async fn sweep_oob(
    engine: &Arc<Engine>,
    actor: &Origin,
    id: i64,
    oast: &RuleOast,
    mut pending: Vec<OobWatch>,
    new_findings: &Arc<std::sync::atomic::AtomicU64>,
    ctl: &mut watch::Receiver<Control>,
) -> Vec<OobWatch> {
    use oxytalon_active::oast::Oast as _;
    for round in 0..OOB_SWEEP_ROUNDS {
        if pending.is_empty() {
            break;
        }
        if round > 0 {
            tokio::select! {
                _ = tokio::time::sleep(OOB_SWEEP_INTERVAL) => {}
                _ = cancelled(ctl.clone()) => return pending,
            }
        }
        let mut still = Vec::new();
        for w in pending {
            let hits = oast.poll(&w.probe).await.unwrap_or_default();
            if hits.is_empty() {
                still.push(w);
                continue;
            }
            let p = oob_pending(id, actor, &w, &hits);
            let mut kinds: Vec<String> = hits.iter().map(|h| h.kind.as_str().to_string()).collect();
            kinds.sort_unstable();
            kinds.dedup();
            let (engine, probe_id) = (engine.clone(), w.probe.id.clone());
            let recorded = tokio::task::spawn_blocking(move || {
                let r = engine.record_pending_finding(&p)?;
                if let (_, Some(fid)) = r {
                    engine.store().set_oast_finding(&probe_id, fid)?;
                    engine.note_oob_callback(fid, &p, &kinds.join(", "));
                }
                Ok::<_, oxytalon_model::Error>(r)
            })
            .await;
            if let Ok(Ok((n, _))) = recorded {
                new_findings.fetch_add(n, Ordering::SeqCst);
            }
        }
        pending = still;
    }
    pending
}

/// How an attempt's request is shown: `GET https://host:port/path?q`.
fn attempt_target(t: &crate::active::ActiveTarget) -> String {
    let method = t
        .request
        .split(|&b| b == b' ')
        .next()
        .map(String::from_utf8_lossy)
        .unwrap_or_default();
    let scheme = t.target.scheme.as_str();
    let port = match (scheme, t.target.port) {
        ("http", 80) | ("https", 443) => String::new(),
        (_, p) => format!(":{p}"),
    };
    format!(
        "{method} {scheme}://{}{port}{}",
        t.target.host,
        crate::active::request_target(&t.request)
    )
}

fn stop_message(shared: &ActiveShared) -> Option<String> {
    if let Some(why) = shared.waf.stop_reason() {
        Some(why)
    } else if shared.deadline.is_some_and(|d| Instant::now() >= d) {
        Some("stopped: the scan reached its time limit".into())
    } else if shared.sent.load(Ordering::SeqCst) >= shared.max_requests {
        Some("stopped: the request budget was reached".into())
    } else {
        None
    }
}

/// Whether a finding's evidence shows in the answer that backs it (head or
/// decoded body), so a generic re-test can look for it.
fn evidence_shown(
    probe: &ActiveProbe,
    f: &oxytalon_active::Finding,
    limits: &oxytalon_http::DecodeLimits,
) -> bool {
    let ev = f.evidence.trim();
    if ev.is_empty() {
        return false;
    }
    let buf = probe.buffer.lock().unwrap_or_else(|p| p.into_inner());
    f.evidence_flow_ids.iter().any(|&i| {
        buf.get(i as usize).is_some_and(|flow| {
            let r = response_from_flow(flow, limits);
            r.body_str().contains(ev)
                || r.status_line.contains(ev)
                || r.headers
                    .iter()
                    .any(|(k, v)| v.contains(ev) || format!("{k}: {v}").contains(ev))
        })
    })
}

fn update_active_progress(
    t: &Tracker,
    shared: &ActiveShared,
    done: &std::sync::atomic::AtomicU64,
    new_findings: &std::sync::atomic::AtomicU64,
) {
    {
        let mut p = t.lock();
        p.sent = done.load(Ordering::SeqCst);
        p.refused = shared.refused.load(Ordering::SeqCst);
        p.errors = shared.failed.load(Ordering::SeqCst);
        // Why probes failed, grouped by a short reason (highest first).
        let failures = {
            let map = shared.failures.lock().unwrap_or_else(|p| p.into_inner());
            let mut v: Vec<(String, u64)> = map.iter().map(|(k, n)| (k.clone(), *n)).collect();
            v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            v.into_iter()
                .map(|(reason, count)| serde_json::json!({ "reason": reason, "count": count }))
                .collect::<Vec<_>>()
        };
        // Which probes the target dropped (reason and request start line), so a
        // filter that eats a specific payload is visible, not a bare count.
        let failure_samples = {
            let samples = shared
                .failure_samples
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            samples
                .iter()
                .map(
                    |(reason, request)| serde_json::json!({ "reason": reason, "request": request }),
                )
                .collect::<Vec<_>>()
        };
        let baseline_notes = shared
            .baseline_notes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        p.summary = Some(serde_json::json!({
            "requests_sent": shared.sent.load(Ordering::SeqCst),
            "refused": shared.refused.load(Ordering::SeqCst),
            "failed": shared.failed.load(Ordering::SeqCst),
            "retried": shared.retried.load(Ordering::SeqCst),
            "failures": failures,
            "failure_samples": failure_samples,
            "baseline_notes": baseline_notes,
            "waf": shared.waf.summary(),
            "new_findings": new_findings.load(Ordering::SeqCst),
            "verification": {
                "requests": shared.verify_sent.load(Ordering::SeqCst).min(shared.verify_budget),
                "budget": shared.verify_budget,
                "verdicts": shared.verdicts.lock().unwrap_or_else(|p| p.into_inner()).clone(),
            },
            "relogins": shared.relogins.load(Ordering::SeqCst),
            "relogin_requests": shared.relogin_requests.load(Ordering::SeqCst),
            "relogin_failures": shared.relogin_failures.load(Ordering::SeqCst),
            "relogin_notes": shared.relogin_notes.lock().unwrap_or_else(|p| p.into_inner()).clone(),
        }));
    }
    t.flush(false);
}

#[cfg(test)]
mod oob_tests {
    use super::oob_finding;
    use oxytalon_active::oast::{OastHit, OastHitKind};
    use oxytalon_active::rule::AlertDef;
    use oxytalon_model::{Confidence, Severity};

    static ALERT: AlertDef = AlertDef {
        alert_ref: "test",
        name: "Test",
        severity: Severity::High,
        confidence: Confidence::High,
        cwe: 0,
        wasc: 0,
        description: "",
        solution: "",
        references: &[],
    };

    fn hit(kind: OastHitKind) -> OastHit {
        OastHit {
            kind,
            remote_addr: None,
        }
    }

    #[test]
    fn notes_the_callback_protocols_sorted_and_unique() {
        let f = oob_finding(
            ALERT.raise(None, "evidence"),
            &[
                hit(OastHitKind::Http),
                hit(OastHitKind::Dns),
                hit(OastHitKind::Dns),
            ],
        );
        assert_eq!(
            f.other_info.as_deref(),
            Some("out-of-band callback received (dns, http)")
        );
    }

    #[test]
    fn keeps_existing_other_info() {
        let base = ALERT
            .raise(None, "evidence")
            .other_info("sent to http://x.oast");
        let f = oob_finding(base, &[hit(OastHitKind::Http)]);
        let info = f.other_info.unwrap();
        assert!(info.starts_with("sent to http://x.oast"));
        assert!(info.ends_with("out-of-band callback received (http)"));
    }
}
