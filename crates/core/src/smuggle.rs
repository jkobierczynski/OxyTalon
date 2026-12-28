//! The `smuggle_scan` job: HTTP request smuggling detection, differential
//! testing and reproducible verification.
//!
//! It drives [`oxytalon_smuggle::Smuggle`], one scan per target endpoint. For
//! each technique (CL.TE, TE.CL and the TE.TE obfuscations) it first sends a
//! **timing** probe — safe, because a desync only stalls the scanner's own
//! connection — and, when that is delayed, a **differential** probe: an attack
//! request that smuggles a benign prefix, then the scanner's own follow-up
//! `GET` on the same connection. A follow-up that draws a different response
//! than the clean baseline is the confirmation, re-checked a few times for
//! reproducibility. Every connection goes through the scope-checked
//! [`Connector`]; nothing is sent to another host and no state-changing request
//! is ever smuggled.
//!
//! A Send-class job: audited `smuggle.start`, gated by the `smuggler` module
//! (off by default), the agent budget counts its probe estimate.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use oxytalon_http::head::Limits as HeadLimits;
use oxytalon_http::io::{forward_body, read_response_head};
use oxytalon_http::{Framing, response_framing};
use oxytalon_model::{
    CapturedMessage, Confidence, Dedup, Error, Evidence, Issue, Location as EvLocation, NewFlow,
    Origin, Scheme, Taxonomy,
};
use oxytalon_replay::Target;
use oxytalon_smuggle::detect::{Limits as DetectLimits, SmuggleObs, StepObs};
use oxytalon_smuggle::technique::{Technique, catalogue};
use oxytalon_smuggle::{Finding, Smuggle, SmuggleProbe, SmuggleReport, SmuggleStep};
use oxytalon_store::{
    FindingFlow, FlowSource, JobProgress, JobRecord, JobResult, VerifyOutcome, now_ms,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

use crate::Engine;
use crate::active::{ActiveTargetSel, target_for};

use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
pub use oxytalon_smuggle::TechniqueInfo;

/// A raw byte stream to a target (plain TCP or a TLS stream over it).
trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

pub(crate) const MODULE: &str = "smuggler";
const COMPONENT: &str = "smuggle";
const DEFAULT_RATE: f64 = 5.0;
const DEFAULT_MAX_REQUESTS: u64 = 1_000;
/// The hard cap on probes one scan may send.
pub const MAX_REQUESTS: u64 = 5_000;
const DEFAULT_PER_ENDPOINT: usize = 200;
const DEFAULT_TIMING_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_DIFF_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_VERIFY_ROUNDS: usize = 2;
/// Body kept per probe response.
const BODY_CAP: usize = 64 * 1024;

/// What to scan and how.
#[derive(Debug, Clone)]
pub struct SmuggleSpec {
    pub targets: ActiveTargetSel,
    /// Technique ids to try (`cl.te`, `te.cl`, `te.te/space-before-colon`, …);
    /// empty means every technique in the catalogue.
    pub techniques: Vec<String>,
    pub rate: f64,
    pub max_requests: u64,
    /// At most this many requests per endpoint.
    pub per_endpoint: usize,
    pub timing_timeout_ms: u64,
    pub diff_timeout_ms: u64,
    /// Extra differential rounds required to confirm a finding.
    pub verify_rounds: usize,
    pub max_duration_ms: u64,
    /// A resource pool to draw concurrency and rate from, shared with every
    /// other job on it; `None` uses the scan's own `rate`.
    pub pool: Option<String>,
}

impl Default for SmuggleSpec {
    fn default() -> Self {
        SmuggleSpec {
            targets: ActiveTargetSel::Flows(Vec::new()),
            techniques: Vec::new(),
            rate: DEFAULT_RATE,
            max_requests: DEFAULT_MAX_REQUESTS,
            per_endpoint: DEFAULT_PER_ENDPOINT,
            timing_timeout_ms: DEFAULT_TIMING_TIMEOUT_MS,
            diff_timeout_ms: DEFAULT_DIFF_TIMEOUT_MS,
            verify_rounds: DEFAULT_VERIFY_ROUNDS,
            max_duration_ms: 0,
            pool: None,
        }
    }
}

impl SmuggleSpec {
    fn effective_rate(&self) -> f64 {
        if self.rate <= 0.0 {
            DEFAULT_RATE
        } else {
            self.rate
        }
    }

    fn per_endpoint(&self) -> usize {
        if self.per_endpoint == 0 {
            DEFAULT_PER_ENDPOINT
        } else {
            self.per_endpoint.min(MAX_REQUESTS as usize)
        }
    }

    fn verify_rounds(&self) -> usize {
        self.verify_rounds.min(10)
    }

    fn detect_limits(&self) -> DetectLimits {
        let base = DetectLimits::default();
        DetectLimits {
            timing_timeout_ms: if self.timing_timeout_ms == 0 {
                base.timing_timeout_ms
            } else {
                self.timing_timeout_ms
            },
            diff_timeout_ms: if self.diff_timeout_ms == 0 {
                base.diff_timeout_ms
            } else {
                self.diff_timeout_ms
            },
            verify_rounds: self.verify_rounds(),
            max_requests: self.per_endpoint(),
            ..base
        }
    }
}

/// The resolved plan for a scan.
pub struct SmugglePlan {
    pub targets: Vec<PlanTarget>,
    pub techniques: Vec<Technique>,
    pub estimated_requests: u64,
}

pub struct PlanTarget {
    target: Target,
    host: String,
    request_target: String,
    /// True when the base request was captured over HTTP/2: only the
    /// HTTP/2-downgrade techniques apply (the engine speaks HTTP/2 to it).
    is_h2: bool,
}

impl SmugglePlan {
    /// The most probes this scan may send (its agent-budget cost).
    fn budget(&self, spec: &SmuggleSpec) -> u64 {
        let cap = if spec.max_requests == 0 {
            DEFAULT_MAX_REQUESTS
        } else {
            spec.max_requests.min(MAX_REQUESTS)
        };
        self.estimated_requests.min(cap)
    }

    fn config(&self, spec: &SmuggleSpec) -> serde_json::Value {
        serde_json::json!({
            "targets": self.targets.len(),
            "techniques": self.techniques.iter().map(|t| t.id()).collect::<Vec<_>>(),
            "estimated_requests": self.estimated_requests,
            "budget": self.budget(spec),
            "rate_per_s": spec.effective_rate(),
            "per_endpoint": spec.per_endpoint(),
            "verify_rounds": spec.verify_rounds(),
            "pool": spec.pool,
        })
    }

    fn summary(&self, spec: &SmuggleSpec) -> String {
        format!(
            "request-smuggling scan of {} endpoint(s) with {} technique(s), up to {} requests",
            self.targets.len(),
            self.techniques.len(),
            self.budget(spec),
        )
    }
}

impl Engine {
    /// Resolve targets and techniques and estimate the request count without
    /// sending anything.
    pub fn prepare_smuggle(&self, spec: &SmuggleSpec) -> Result<SmugglePlan, Error> {
        self.require_module(MODULE)?;
        if let Some(name) = &spec.pool {
            self.pool(name)?;
        }
        let all = catalogue();
        let techniques: Vec<Technique> = if spec.techniques.is_empty() {
            all
        } else {
            let mut out = Vec::new();
            for id in &spec.techniques {
                match all.iter().find(|t| &t.id() == id) {
                    Some(t) => out.push(t.clone()),
                    None => return Err(Error::invalid(format!("unknown technique {id:?}"))),
                }
            }
            out
        };
        if techniques.is_empty() {
            return Err(Error::invalid("no techniques to run"));
        }
        let have_h1 = techniques.iter().any(|t| !t.is_h2());
        let have_h2 = techniques.iter().any(|t| t.is_h2());
        let resolved = self.resolve_active_targets(&spec.targets)?;
        let mut targets = Vec::new();
        for t in &resolved {
            let target = target_for(&t.target);
            let base = oxytalon_smuggle::BaseRequest::parse(&t.request)
                .map_err(|e| Error::invalid(format!("base request: {e}")))?;
            // A base captured over HTTP/2 is tested with the HTTP/2-downgrade
            // techniques (the engine speaks HTTP/2 to the front-end); an
            // HTTP/1.x base with the HTTP/1 techniques. Skip a target whose
            // protocol none of the chosen techniques cover.
            let is_h2 = base.is_h2 || target.http_version == oxytalon_model::HttpVersion::Http2;
            if (is_h2 && !have_h2) || (!is_h2 && !have_h1) {
                continue;
            }
            let host = if base.host().is_empty() {
                target.authority()
            } else {
                base.host()
            };
            targets.push(PlanTarget {
                request_target: base.target.clone(),
                host,
                target,
                is_h2,
            });
        }
        if targets.is_empty() {
            return Err(Error::invalid(
                "no targets to scan: the HTTP/1 techniques need an HTTP/1.x base request and the \
                 HTTP/2-downgrade techniques an HTTP/2 base request",
            ));
        }
        // Worst case per endpoint: baseline + per technique a timing probe and
        // (verify_rounds + 1) differential probes, each two requests.
        let per_endpoint =
            1 + techniques.len() as u64 * (1 + (spec.verify_rounds() as u64 + 1) * 2);
        let estimated_requests = (targets.len() as u64)
            .saturating_mul(per_endpoint)
            .min(targets.len() as u64 * spec.per_endpoint() as u64);
        Ok(SmugglePlan {
            targets,
            techniques,
            estimated_requests,
        })
    }

    /// The technique catalogue (CL.TE, TE.CL and the TE.TE obfuscations), for
    /// listing. A read, gated by the `smuggler` module.
    pub fn smuggle_techniques(&self) -> Result<Vec<oxytalon_smuggle::TechniqueInfo>, Error> {
        self.require_module(MODULE)?;
        Ok(oxytalon_smuggle::technique_catalogue())
    }

    /// Start a request-smuggling scan now, as `actor` (agents come through
    /// [`crate::Engine::perform`]).
    pub fn start_smuggle(
        self: &Arc<Self>,
        actor: &Origin,
        spec: SmuggleSpec,
    ) -> Result<JobRecord, Error> {
        let plan = self.prepare_smuggle(&spec)?;
        let target_text = format!("{} endpoint(s)", plan.targets.len());
        let config = plan.config(&spec);
        let total = plan.budget(&spec);
        let job = self.store().create_job(
            actor,
            "smuggle_scan",
            &target_text,
            &[],
            &config,
            total,
            "smuggle.start",
            &config,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        self.publish_job(&job.actor, job.id, "smuggle_scan", &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run_smuggle(engine, id, spec, plan, live, rx).await;
        });
        Ok(job)
    }

    /// What [`Self::start_smuggle`] would start, without sending or storing
    /// anything: id 0, state `preview`.
    pub fn preview_smuggle(&self, actor: &Origin, spec: &SmuggleSpec) -> Result<JobRecord, Error> {
        let plan = self.prepare_smuggle(spec)?;
        Ok(JobRecord {
            id: 0,
            kind: "smuggle_scan".into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: format!("{} endpoint(s)", plan.targets.len()),
            request_len: 0,
            request: Vec::new(),
            config: plan.config(spec),
            total: plan.budget(spec),
            sent: 0,
            refused: 0,
            errors: 0,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            message: Some(plan.summary(spec)),
            summary: None,
        })
    }

    /// The most requests a scan sends (its cost for the agent budget).
    pub(crate) fn smuggle_planned(&self, spec: &SmuggleSpec) -> Result<u64, Error> {
        let plan = self.prepare_smuggle(spec)?;
        Ok(plan.budget(spec))
    }
}

async fn run_smuggle(
    engine: Arc<Engine>,
    id: i64,
    spec: SmuggleSpec,
    plan: SmugglePlan,
    live: Arc<LiveJob>,
    mut ctl: watch::Receiver<Control>,
) {
    let budget = plan.budget(&spec);
    let t = Tracker {
        engine: engine.clone(),
        id,
        kind: "smuggle_scan",
        actor: live.actor.to_string(),
        p: std::sync::Mutex::new(JobProgress {
            state: "running".into(),
            total: budget,
            started_ms: Some(now_ms()),
            ..Default::default()
        }),
        last: std::sync::Mutex::new(Instant::now()),
        stop: std::sync::Mutex::new(None),
    };
    t.flush(true);

    let limits = engine.decode_limits();
    let rate = spec.effective_rate();
    // Concurrency and rate: the scan's own budget, or a resource pool's shared
    // with every other job on it. The scan is sequential, so a private budget
    // is a gate of one paced at `rate` — exactly the old single rate limiter.
    let pool_budget = engine.job_budget(spec.pool.as_deref(), 1, rate);
    let deadline = (spec.max_duration_ms > 0)
        .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms));
    let detect_limits = spec.detect_limits();

    let (mut sent, mut refused, mut errors) = (0u64, 0u64, 0u64);
    let mut tally = Tally::default();
    let mut was_cancelled = false;
    let mut seq = 0u64;

    'targets: for (ti, pt) in plan.targets.iter().enumerate() {
        // Only the techniques matching this target's protocol.
        let techs: Vec<Technique> = plan
            .techniques
            .iter()
            .filter(|t| t.is_h2() == pt.is_h2)
            .cloned()
            .collect();
        if techs.is_empty() {
            continue;
        }
        let scheme = match pt.target.scheme {
            Scheme::Https => "https",
            Scheme::Http => "http",
        };
        let mut scan = Smuggle::new(
            &pt.host,
            &pt.request_target,
            scheme,
            techs,
            detect_limits.clone(),
            ti as u64 + 1,
        );
        // probe id (within this endpoint) -> stored flow id
        let mut flows: HashMap<u64, i64> = HashMap::new();

        loop {
            if !runnable(&mut ctl, &t).await {
                was_cancelled = true;
                break 'targets;
            }
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                t.request_stop("time limit reached".into());
                break 'targets;
            }
            if matches!(live.actor, Origin::Agent(_)) && engine.agents_stopped() {
                was_cancelled = true;
                break 'targets;
            }
            // Step first: a step that only finalises a technique (recording its
            // finding) sends nothing, so it must run even at the budget.
            let probe = match scan.step() {
                SmuggleStep::Done => break,
                SmuggleStep::Wait => {
                    // The stepper never asks to wait when we feed every probe
                    // synchronously; treat it as done to avoid a busy loop.
                    break;
                }
                SmuggleStep::Send(p) => p,
            };
            if sent >= budget {
                t.request_stop(format!("request budget reached ({budget})"));
                break 'targets;
            }
            let n_sends = probe
                .sends
                .iter()
                .filter(|s| s.read_response)
                .count()
                .max(1) as u64;

            let _slot = tokio::select! {
                p = pool_budget.slot() => p,
                _ = cancelled(ctl.clone()) => { was_cancelled = true; break 'targets; }
            };
            {
                let stop = || *ctl.borrow() == Control::Cancel || t.stop_reason().is_some();
                pool_budget.pace(&pt.host, &stop).await;
                if stop() {
                    was_cancelled = true;
                    break 'targets;
                }
            }

            let run = run_probe(
                engine.connector(),
                &live.actor,
                &pt.target,
                &pt.request_target,
                &probe,
                &limits,
            )
            .await;
            sent += n_sends;

            let flow = probe_flow(&pt.target, &live.actor, &probe, &run);
            let label = probe.note.clone();
            let flow_id = match engine.store_flow_as(
                &flow,
                FlowSource {
                    component: COMPONENT.into(),
                    job_id: Some(id),
                    identity: None,
                    test: Some(label.chars().take(200).collect()),
                    person: None,
                },
            ) {
                Ok(fid) => Some(fid),
                Err(e) => {
                    tracing::warn!(job = id, "smuggle: could not store a probe flow: {e}");
                    None
                }
            };
            if let Some(fid) = flow_id {
                flows.insert(probe.id, fid);
            }

            if run.refused {
                refused += 1;
            }
            if run.error.is_some() && !run.refused {
                errors += 1;
            }

            seq += 1;
            let _ = engine.store().insert_job_result(&JobResult {
                job_id: id,
                seq,
                flow_id,
                payloads: vec![Some(label.clone())],
                status: run.status.filter(|s| *s != 0),
                length: run.response.as_ref().map(|r| r.1.len() as u64),
                time_ms: Some(run.duration_ms),
                words: None,
                lines: None,
                matches: Vec::new(),
                anomalies: Vec::new(),
                error: run.error.clone(),
                refused: run.refused,
                extra: Some(serde_json::json!({
                    "endpoint": format!("{} {}", pt.target.url(), pt.request_target),
                    "probe": label,
                    "timed_out": run.obs.steps.iter().any(|s| s.timed_out),
                })),
                outcome: None,
            });

            scan.record(probe.id, &run.obs);

            {
                let mut p = t.lock();
                p.sent = sent;
                p.refused = refused;
                p.errors = errors;
            }
            t.flush(false);

            // A scope refusal means nothing on this endpoint will get through.
            if run.refused {
                break;
            }
        }

        let report = scan.report();
        record_findings(
            &engine,
            &live.actor,
            pt,
            &report,
            &flows,
            (id, &mut seq),
            &mut tally,
        );
    }

    {
        let mut p = t.lock();
        p.sent = sent;
        p.refused = refused;
        p.errors = errors;
        p.summary = Some(serde_json::json!({
            "endpoints": plan.targets.len(),
            "techniques": plan.techniques.iter().map(|t| t.id()).collect::<Vec<_>>(),
            "requests_sent": sent,
            "refused": refused,
            "errors": errors,
            "confirmed": tally.confirmed,
            "possible": tally.possible,
            "candidates": tally.candidates,
            "findings_recorded": tally.recorded,
            "verdicts": tally.verdicts,
            "note": tally.note(),
        }));
    }
    t.finish(&live, was_cancelled, None);
}

/// Most per-technique verdicts listed in the job summary.
const MAX_VERDICTS: usize = 200;

/// How sure a smuggling result is, from how many verification rounds
/// reproduced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Every differential round reproduced it (High).
    Confirmed,
    /// Some differential rounds reproduced it (Medium).
    Possible,
    /// Only the timing probe was delayed; nothing reproduced (Low).
    Candidate,
}

impl Verdict {
    pub(crate) fn of(f: &Finding) -> Self {
        match f.confidence {
            Confidence::High => Self::Confirmed,
            Confidence::Medium => Self::Possible,
            Confidence::Low => Self::Candidate,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Possible => "possible",
            Self::Candidate => "candidate",
        }
    }
}

/// What a scan found, by verdict, for the job summary.
#[derive(Debug, Default)]
struct Tally {
    confirmed: u64,
    possible: u64,
    candidates: u64,
    recorded: u64,
    verdicts: Vec<serde_json::Value>,
}

impl Tally {
    fn add(&mut self, v: Verdict) {
        match v {
            Verdict::Confirmed => self.confirmed += 1,
            Verdict::Possible => self.possible += 1,
            Verdict::Candidate => self.candidates += 1,
        }
    }

    /// One line an operator reads first.
    fn note(&self) -> String {
        format!(
            "{} confirmed (reproduced in every round), {} possible (some rounds), \
             {} candidates (timing only, not reproduced: confirm by hand before reporting)",
            self.confirmed, self.possible, self.candidates
        )
    }
}

/// Turn one endpoint's report into findings, counted by verdict, with one
/// job result per finding (`extra.kind = "finding"`) after the probes, so
/// the results tell confirmed desyncs from timing-only candidates.
fn record_findings(
    engine: &Arc<Engine>,
    actor: &Origin,
    pt: &PlanTarget,
    report: &SmuggleReport,
    flows: &HashMap<u64, i64>,
    (job_id, seq): (i64, &mut u64),
    tally: &mut Tally,
) {
    for f in &report.findings {
        let flow_id = f
            .evidence_probes
            .iter()
            .find_map(|pid| flows.get(pid).copied());
        let Some(flow_id) = flow_id else { continue };
        let verdict = Verdict::of(f);
        tally.add(verdict);
        let endpoint = format!("{} {}", pt.target.url(), pt.request_target);
        if tally.verdicts.len() < MAX_VERDICTS {
            tally.verdicts.push(serde_json::json!({
                "endpoint": endpoint,
                "technique": f.technique,
                "verdict": verdict.as_str(),
                "signal": f.signal,
                "rounds": f.verified_rounds,
            }));
        }
        let path = pt.request_target.split(['?', '#']).next().unwrap_or("/");
        let path = if path.is_empty() { "/" } else { path };
        let flow = FindingFlow {
            id: flow_id,
            scheme: pt.target.scheme,
            host: &pt.target.host,
            port: pt.target.port,
            path,
            started_ms: now_ms(),
        };
        let issue = smuggle_issue(f, flow_id);
        let payload = Some(String::from_utf8_lossy(&f.proof_request).into_owned());
        // Bound first: the store's guard must be gone before the arms use it.
        let recorded = engine.store().record_smuggle_issues(
            &flow,
            std::slice::from_ref(&issue),
            std::slice::from_ref(&payload),
            actor,
        );
        match recorded {
            Ok(rec) => {
                tally.recorded += 1;
                // The rounds the stepper ran are the verification: every
                // round reproduced confirms it; fewer, or timing alone,
                // leave its tier (tentative) and say why.
                let evidence: Vec<i64> = f
                    .evidence_probes
                    .iter()
                    .filter_map(|p| flows.get(p).copied())
                    .collect();
                let (outcome, note) = match verdict {
                    Verdict::Confirmed => (
                        VerifyOutcome::Confirmed,
                        format!(
                            "the desync reproduced in every one of {} differential rounds",
                            f.verified_rounds
                        ),
                    ),
                    Verdict::Possible => (VerifyOutcome::Inconclusive, f.detail.clone()),
                    Verdict::Candidate => (
                        VerifyOutcome::Inconclusive,
                        "timing only: the differential did not reproduce".to_string(),
                    ),
                };
                if let Some(r) = rec.first() {
                    crate::scan_verify::note_verification(
                        engine,
                        r.finding_id,
                        actor,
                        Some(job_id),
                        "smuggle-rounds",
                        outcome,
                        &evidence,
                        &note,
                    );
                }
            }
            Err(e) => tracing::warn!("smuggle: could not record a finding: {e}"),
        }
        *seq += 1;
        let _ = engine.store().insert_job_result(&JobResult {
            job_id,
            seq: *seq,
            flow_id: Some(flow_id),
            payloads: vec![Some(format!("{}: {}", verdict.as_str(), f.label))],
            status: None,
            length: None,
            time_ms: None,
            words: None,
            lines: None,
            matches: Vec::new(),
            anomalies: Vec::new(),
            error: None,
            refused: false,
            extra: Some(serde_json::json!({
                "kind": "finding",
                "endpoint": endpoint,
                "technique": f.technique,
                "verdict": verdict.as_str(),
                "confidence": f.confidence,
                "signal": f.signal,
                "rounds": f.verified_rounds,
            })),
            outcome: None,
        });
    }
}

fn smuggle_issue(f: &Finding, flow_id: i64) -> Issue {
    Issue {
        check_id: format!("smuggle/{}", f.technique),
        title: match Verdict::of(f) {
            Verdict::Confirmed => format!("HTTP request smuggling ({})", f.label),
            Verdict::Possible => format!(
                "Possible HTTP request smuggling ({}): partly reproduced",
                f.label
            ),
            Verdict::Candidate => format!(
                "HTTP request smuggling candidate ({}): timing only, unconfirmed",
                f.label
            ),
        },
        severity: f.severity,
        confidence: f.confidence,
        dedup: Dedup::Path,
        param: Some(f.technique.clone()),
        description: format!(
            "{}\n\nThe front-end and back-end servers disagree on where this request ends \
             (an HTTP desync). An attacker who can poison the shared connection between them \
             can prepend bytes to another user's request, bypass front-end controls, or \
             capture other users' requests. OxyTalon detected this with a {} signal and only \
             ever sent crafted requests on its own connection; it did not smuggle any \
             state-changing request.",
            f.detail, f.signal,
        ),
        remediation: "Make the whole request chain agree on request framing: prefer HTTP/2 \
             end to end, or ensure every hop rejects requests that carry both Content-Length \
             and Transfer-Encoding, rejects malformed Transfer-Encoding values, and does not \
             reuse a back-end connection after a framing error."
            .to_string(),
        evidence: Evidence {
            flow_id: Some(flow_id),
            location: EvLocation::RequestHead,
            start: None,
            end: None,
            excerpt: f.detail.chars().take(400).collect(),
        },
        taxonomy: Taxonomy {
            zap_alert: None,
            // CWE-444: inconsistent interpretation of HTTP requests.
            cwe: Some(f.cwe),
            wasc: None,
            references: vec!["https://portswigger.net/web-security/request-smuggling".to_string()],
        },
    }
}

/// The outcome of running one [`SmuggleProbe`] on a fresh connection.
struct ProbeRun {
    obs: SmuggleObs,
    /// The first send's bytes (the attack or timing request).
    request: Vec<u8>,
    /// The last awaited response: raw head, wire body, truncated.
    response: Option<(Vec<u8>, Vec<u8>, bool)>,
    status: Option<u16>,
    ip: Option<IpAddr>,
    duration_ms: i64,
    error: Option<String>,
    refused: bool,
    /// The probe ran over HTTP/2 (the flow is stored as HTTP/2).
    is_h2: bool,
}

/// Run one probe: open a fresh scope-checked connection, send each request in
/// order, and read the awaited responses with the probe's read timeout. A
/// read that times out is the desync hang signal.
async fn run_probe(
    connector: &oxytalon_net::Connector,
    actor: &Origin,
    target: &Target,
    request_target: &str,
    probe: &SmuggleProbe,
    limits: &oxytalon_http::DecodeLimits,
) -> ProbeRun {
    let is_h2 = probe.sends.iter().any(|s| s.h2.is_some());
    let request = if is_h2 {
        probe
            .sends
            .first()
            .and_then(|s| s.h2.as_ref())
            .map(|r| {
                let mut v = r.render_head();
                v.extend_from_slice(b"\r\n");
                v.extend_from_slice(&r.body);
                v
            })
            .unwrap_or_default()
    } else {
        probe
            .sends
            .first()
            .map(|s| s.raw.clone())
            .unwrap_or_default()
    };
    let t0 = Instant::now();
    let mut run = ProbeRun {
        obs: SmuggleObs::default(),
        request,
        response: None,
        status: None,
        ip: None,
        duration_ms: 0,
        error: None,
        refused: false,
        is_h2,
    };

    // Connect through the one outbound path.
    let (tcp, addr) = match connector.connect_as(actor, &target.host, target.port).await {
        Ok(v) => v,
        Err(e) => {
            run.refused = e.code == oxytalon_model::ErrorCode::OutOfScope;
            run.error = Some(e.message);
            run.duration_ms = t0.elapsed().as_millis() as i64;
            return run;
        }
    };
    run.ip = Some(addr.ip());
    // Request-level scope on the resolved IP.
    let path = request_target.split(['?', '#']).next().unwrap_or("/");
    let path = if path.is_empty() { "/" } else { path }.to_string();
    let mut names: Vec<&str> = vec![&target.host];
    names.extend(target.sni.as_deref());
    for name in names {
        let d = connector.decide(name, addr.ip(), target.port, Some(&path));
        if !d.allowed {
            run.refused = true;
            run.error = Some(format!("out of scope: {name}: {}", d.reason));
            run.duration_ms = t0.elapsed().as_millis() as i64;
            return run;
        }
    }
    let _ = tcp.set_nodelay(true);

    let alpn: &[u8] = if is_h2 {
        oxytalon_proxy::tls::ALPN_H2
    } else {
        oxytalon_proxy::tls::ALPN_HTTP11
    };
    let (mut io, negotiated): (Box<dyn Io>, Option<String>) = match target.scheme {
        Scheme::Http => (Box::new(tcp), None),
        Scheme::Https => {
            let base = match oxytalon_proxy::tls::upstream_config(&[alpn]) {
                Ok(c) => c,
                Err(e) => {
                    run.error = Some(e.message);
                    run.duration_ms = t0.elapsed().as_millis() as i64;
                    return run;
                }
            };
            let config = match oxytalon_proxy::tls::for_target(
                &base,
                connector,
                &target.host,
                target.port,
            ) {
                Ok(c) => c,
                Err(e) => {
                    run.error = Some(e.message);
                    run.duration_ms = t0.elapsed().as_millis() as i64;
                    return run;
                }
            };
            let sni = target.sni.as_deref().unwrap_or(&target.host);
            match oxytalon_proxy::tls::connect(config, tcp, sni).await {
                Ok((s, info)) => (Box::new(s), info.alpn),
                Err(e) => {
                    run.error = Some(e.message);
                    run.duration_ms = t0.elapsed().as_millis() as i64;
                    return run;
                }
            }
        }
    };

    // HTTP/2-downgrade probes run over HTTP/2: h2c (prior knowledge) on plain
    // HTTP, ALPN-negotiated h2 on HTTPS. A server that will not speak HTTP/2
    // cannot be downgrade-smuggled, so report it and stop.
    if is_h2 {
        if target.scheme == Scheme::Https && negotiated.as_deref() != Some("h2") {
            run.error = Some("the target did not negotiate HTTP/2 (no downgrade to test)".into());
            run.duration_ms = t0.elapsed().as_millis() as i64;
            return run;
        }
        run_h2_exchange(&mut io, probe, limits, &mut run).await;
        run.duration_ms = t0.elapsed().as_millis() as i64;
        return run;
    }

    let head_limits = HeadLimits::default();
    let read_to = Duration::from_millis(probe.read_timeout_ms.max(1));
    let mut buf = BytesMut::new();

    // Phase 1 — write the whole batch. Every request goes onto the connection
    // before any response is read, so an attack that leaves the back-end
    // waiting for more bytes is completed by the follow-up on the same
    // connection; a write-then-read loop would block on the attack's response
    // and never send the follow-up. Flush once, after the last write.
    let mut written = 0usize;
    for send in &probe.sends {
        if let Err(e) = io.write_all(&send.raw).await {
            // The peer reset mid-batch (e.g. closed after an earlier request).
            // What we did write may still draw responses, so read those.
            run.error.get_or_insert(oxytalon_http::failure::io_failure(
                "sending the request",
                &e,
                oxytalon_http::failure::When::default(),
            ));
            break;
        }
        written += 1;
    }
    if written > 0 {
        let _ = io.flush().await;
    }

    // Phase 2 — read one response per read-response send, in send order, so
    // step `i` is the response to send `i` even when the connection is
    // desynchronised (HTTP/1.1 keeps responses in request order). A timeout
    // (the desync hang) or a close stops the reads; the remaining awaited
    // sends get a marker step so the step indices stay aligned with the sends.
    let mut stop: Option<StepObs> = None;
    for (i, send) in probe.sends.iter().enumerate() {
        if !send.read_response {
            continue;
        }
        if i >= written {
            // This request never reached the wire: no response to expect.
            run.obs.steps.push(StepObs::default());
            continue;
        }
        if let Some(pad) = &stop {
            run.obs.steps.push(pad.clone());
            continue;
        }
        let method = request_method(&send.raw);
        let step_t = Instant::now();
        // Read the head within the timeout; a timeout here is the hang signal.
        let head =
            match tokio::time::timeout(read_to, read_response_head(&mut io, &mut buf, head_limits))
                .await
            {
                Err(_) => {
                    // Hung: nothing after it can arrive in order, so the rest
                    // of the batch is hung too.
                    run.obs.steps.push(StepObs {
                        elapsed_ms: step_t.elapsed().as_millis() as u64,
                        timed_out: true,
                        ..Default::default()
                    });
                    stop = Some(StepObs {
                        timed_out: true,
                        ..Default::default()
                    });
                    continue;
                }
                Ok(Ok(Some(h))) => h,
                Ok(Ok(None)) => {
                    // The peer closed without (another) response. This is not a
                    // hang: mark the rest "no response" (status None), which the
                    // detector does not count as a differential.
                    run.obs.steps.push(StepObs {
                        elapsed_ms: step_t.elapsed().as_millis() as u64,
                        ..Default::default()
                    });
                    stop = Some(StepObs::default());
                    continue;
                }
                Ok(Err(e)) => {
                    run.obs.error.get_or_insert(oxytalon_http::failure::failure(
                        "reading the response",
                        &e,
                        oxytalon_http::failure::When {
                            elapsed_ms: Some(step_t.elapsed().as_millis()),
                            received: Some(buf.len()),
                        },
                    ));
                    run.obs.steps.push(StepObs::default());
                    stop = Some(StepObs::default());
                    continue;
                }
            };
        let status = head.status();
        let head_raw = head.raw().to_vec();
        let framing = match response_framing(&head, method.as_bytes()) {
            Ok(Framing::Tunnel) => Framing::Empty,
            Ok(f) => f,
            Err(_) => Framing::CloseDelimited,
        };
        let mut wire = Vec::new();
        let mut sink = tokio::io::sink();
        let body = forward_body(&mut io, &mut buf, &mut sink, framing, &mut wire, BODY_CAP);
        let truncated = match tokio::time::timeout(read_to, body).await {
            Ok(Ok(f)) => f.truncated,
            Ok(Err(_)) | Err(_) => true,
        };
        let decoded = oxytalon_http::decode_message(&head_raw, &wire, truncated, limits);
        // Keep the last awaited response as the stored flow's response.
        run.status = Some(status);
        run.obs.steps.push(StepObs {
            status: Some(status),
            head: head_raw.clone(),
            body: decoded.body,
            elapsed_ms: step_t.elapsed().as_millis() as u64,
            timed_out: false,
        });
        run.response = Some((head_raw, wire, truncated));
    }

    run.duration_ms = t0.elapsed().as_millis() as i64;
    run
}

/// Per-stream state while reading an HTTP/2 connection.
#[derive(Default)]
struct H2Stream {
    hdr_block: Vec<u8>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    headers_done: bool,
    data: Vec<u8>,
    done: bool,
}

/// Run an HTTP/2-downgrade probe: open the connection with the client preface,
/// then run each send as its own stream (attack on stream 1, follow-up on
/// stream 3, …) on the one shared connection, reading each response.
///
/// Every header block is HPACK-decoded in arrival order so the dynamic table
/// stays in sync; a read that times out is the desync hang signal, exactly as
/// over HTTP/1.
async fn run_h2_exchange(
    io: &mut Box<dyn Io>,
    probe: &SmuggleProbe,
    limits: &oxytalon_http::DecodeLimits,
    run: &mut ProbeRun,
) {
    use oxytalon_smuggle::h2;
    // Client preface and our (empty) SETTINGS.
    let mut preamble = h2::PREFACE.to_vec();
    preamble.extend_from_slice(&h2::settings_empty());
    if let Err(e) = io.write_all(&preamble).await.and(io.flush().await) {
        run.error = Some(format!("h2 preface: {e}"));
        return;
    }

    let mut buf: Vec<u8> = Vec::new();
    let mut dec = h2::HpackDecoder::default();
    let mut streams: HashMap<u32, H2Stream> = HashMap::new();
    let mut stream_id = 1u32;

    for send in &probe.sends {
        let Some(req) = &send.h2 else {
            run.obs.steps.push(StepObs::default());
            stream_id += 2;
            continue;
        };
        if let Err(e) = io
            .write_all(&req.frames(stream_id))
            .await
            .and(io.flush().await)
        {
            run.error = Some(format!("sending h2 request: {e}"));
            break;
        }
        if !send.read_response {
            run.obs.steps.push(StepObs::default());
            stream_id += 2;
            continue;
        }
        let read_to = Duration::from_millis(probe.read_timeout_ms.max(1));
        let step_t = Instant::now();
        let timed_out =
            await_h2_stream(io, &mut buf, &mut dec, &mut streams, stream_id, read_to).await;
        let elapsed = step_t.elapsed().as_millis() as u64;
        if timed_out {
            run.obs.steps.push(StepObs {
                elapsed_ms: elapsed,
                timed_out: true,
                ..Default::default()
            });
            break;
        }
        let st = streams.remove(&stream_id).unwrap_or_default();
        let status = h2_status(&st.headers);
        let head_raw = synth_head(status, &st.headers);
        let wire = st.data;
        let decoded = oxytalon_http::decode_message(&head_raw, &wire, false, limits);
        run.status = status;
        run.obs.steps.push(StepObs {
            status,
            head: head_raw.clone(),
            body: decoded.body,
            elapsed_ms: elapsed,
            timed_out: false,
        });
        run.response = Some((head_raw, wire, false));
        stream_id += 2;
    }
}

/// Read frames until `want`'s stream completes (END_STREAM or RST) or the
/// timeout elapses. Services SETTINGS/PING, decodes every HEADERS block to keep
/// HPACK in sync, and accumulates DATA per stream. Returns `true` on timeout.
async fn await_h2_stream(
    io: &mut Box<dyn Io>,
    buf: &mut Vec<u8>,
    dec: &mut oxytalon_smuggle::h2::HpackDecoder,
    streams: &mut HashMap<u32, H2Stream>,
    want: u32,
    read_to: Duration,
) -> bool {
    use oxytalon_smuggle::h2;
    let deadline = Instant::now() + read_to;
    loop {
        // Drain whole frames already buffered.
        while let Some(f) = h2::take_frame(buf) {
            match f.typ {
                h2::FRAME_SETTINGS if f.flags & h2::FLAG_ACK == 0 => {
                    let _ = io
                        .write_all(&h2::settings_ack())
                        .await
                        .and(io.flush().await);
                }
                h2::FRAME_PING if f.flags & h2::FLAG_ACK == 0 => {
                    let _ = io
                        .write_all(&h2::ping_ack(&f.payload))
                        .await
                        .and(io.flush().await);
                }
                h2::FRAME_GOAWAY => {
                    // The connection is going away; the wanted stream will not
                    // complete. Mark it done so we stop waiting.
                    streams.entry(want).or_default().done = true;
                }
                h2::FRAME_HEADERS | h2::FRAME_CONTINUATION => {
                    let s = streams.entry(f.stream).or_default();
                    if f.typ == h2::FRAME_HEADERS {
                        s.hdr_block = h2::headers_block(&f);
                    } else {
                        s.hdr_block.extend_from_slice(&f.payload);
                    }
                    if f.flags & h2::FLAG_END_HEADERS != 0 && !s.headers_done {
                        let block = std::mem::take(&mut s.hdr_block);
                        // Decode on the shared table in arrival order.
                        let pairs = dec.decode(&block);
                        let s = streams.entry(f.stream).or_default();
                        s.headers = pairs;
                        s.headers_done = true;
                    }
                    if f.flags & h2::FLAG_END_STREAM != 0 {
                        streams.entry(f.stream).or_default().done = true;
                    }
                }
                h2::FRAME_DATA => {
                    let s = streams.entry(f.stream).or_default();
                    if s.data.len() < BODY_CAP {
                        let room = BODY_CAP - s.data.len();
                        s.data
                            .extend_from_slice(&f.payload[..f.payload.len().min(room)]);
                    }
                    if f.flags & h2::FLAG_END_STREAM != 0 {
                        s.done = true;
                    }
                }
                h2::FRAME_RST_STREAM => {
                    streams.entry(f.stream).or_default().done = true;
                }
                _ => {} // WINDOW_UPDATE and anything else: ignore.
            }
            if streams.get(&want).is_some_and(|s| s.done) {
                return false;
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return true;
        }
        let mut chunk = [0u8; 8192];
        match tokio::time::timeout(remaining, io.read(&mut chunk)).await {
            Err(_) => return true,
            Ok(Ok(0)) => {
                // Peer closed: the wanted stream either completed already or
                // never will.
                return !streams.get(&want).is_some_and(|s| s.done)
                    && streams
                        .get(&want)
                        .map(|s| s.headers.is_empty())
                        .unwrap_or(true);
            }
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) => return true,
        }
    }
}

/// The numeric `:status` from decoded response headers.
fn h2_status(headers: &[(Vec<u8>, Vec<u8>)]) -> Option<u16> {
    headers
        .iter()
        .find(|(n, _)| n == b":status")
        .and_then(|(_, v)| std::str::from_utf8(v).ok())
        .and_then(|s| s.trim().parse().ok())
}

/// Build an HTTP/1-style response head from decoded HTTP/2 headers, so the same
/// masked comparison as the HTTP/1 path can judge the differential.
fn synth_head(status: Option<u16>, headers: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {}\r\n", status.unwrap_or(0)).into_bytes();
    for (n, v) in headers {
        if n.first() == Some(&b':') {
            continue; // skip pseudo-headers
        }
        out.extend_from_slice(n);
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Build a flow to store as the probe's evidence: the attack/timing request
/// and the last response read.
fn probe_flow(target: &Target, actor: &Origin, probe: &SmuggleProbe, run: &ProbeRun) -> NewFlow {
    let raw = &run.request;
    let (req_head, req_body) = split_message(raw);
    let (http_version, method, request_target) = if run.is_h2 {
        (
            oxytalon_model::HttpVersion::Http2,
            h2_pseudo(raw, ":method").unwrap_or_else(|| "GET".into()),
            h2_pseudo(raw, ":path").unwrap_or_else(|| "/".into()),
        )
    } else {
        (
            oxytalon_model::HttpVersion::Http11,
            request_method(raw),
            scope_path_full(raw),
        )
    };
    let response = run
        .response
        .as_ref()
        .map(|(head, body, truncated)| CapturedMessage {
            head: head.clone(),
            body: body.clone(),
            body_truncated: *truncated,
            trailers: Vec::new(),
        });
    NewFlow {
        origin: actor.clone(),
        scheme: target.scheme,
        host: target.host.clone(),
        port: target.port,
        ip: run.ip,
        http_version,
        method,
        target: request_target,
        request: CapturedMessage {
            head: req_head,
            body: req_body,
            body_truncated: false,
            trailers: Vec::new(),
        },
        response,
        status: run.status,
        started_ms: now_ms(),
        ttfb_ms: None,
        duration_ms: Some(run.duration_ms),
        tls: None,
        error: run.error.clone().filter(|_| !probe.sends.is_empty()),
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    }
}

/// Split a raw HTTP message into head and body at the blank line.
fn split_message(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    if let Some(i) = find(raw, b"\r\n\r\n") {
        (raw[..i + 2].to_vec(), raw[i + 4..].to_vec())
    } else {
        (raw.to_vec(), Vec::new())
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn request_method(raw: &[u8]) -> String {
    raw.split(|&b| b == b' ')
        .next()
        .map(|m| String::from_utf8_lossy(m).trim().to_string())
        .unwrap_or_else(|| "GET".into())
}

fn scope_path_full(raw: &[u8]) -> String {
    let line = raw.split(|&b| b == b'\n').next().unwrap_or(raw);
    let line = std::str::from_utf8(line).unwrap_or("");
    line.split(' ').nth(1).unwrap_or("/").to_string()
}

/// Read a pseudo-header (`:method`, `:path`) from a rendered HTTP/2 head.
fn h2_pseudo(head: &[u8], name: &str) -> Option<String> {
    let text = std::str::from_utf8(head).ok()?;
    text.lines()
        .filter_map(|l| l.split_once(": "))
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v.trim().to_string())
}
