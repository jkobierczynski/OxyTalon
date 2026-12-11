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
    CapturedMessage, Dedup, Error, Evidence, Issue, Location as EvLocation, NewFlow, Origin,
    Scheme, Taxonomy,
};
use oxytalon_replay::Target;
use oxytalon_smuggle::detect::{Limits as DetectLimits, SmuggleObs, StepObs};
use oxytalon_smuggle::technique::{Technique, catalogue};
use oxytalon_smuggle::{Finding, Smuggle, SmuggleProbe, SmuggleReport, SmuggleStep};
use oxytalon_store::{FindingFlow, FlowSource, JobProgress, JobRecord, JobResult, now_ms};
use tokio::io::AsyncWriteExt;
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
        let resolved = self.resolve_active_targets(&spec.targets)?;
        let mut targets = Vec::new();
        for t in &resolved {
            let target = target_for(&t.target);
            if target.http_version != oxytalon_model::HttpVersion::Http11
                && target.http_version != oxytalon_model::HttpVersion::Http10
            {
                // HTTP/2 downgrade smuggling is a later technique; skip h2 bases.
                continue;
            }
            let base = oxytalon_smuggle::BaseRequest::parse(&t.request)
                .map_err(|e| Error::invalid(format!("base request: {e}")))?;
            if base.is_h2 {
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
            });
        }
        if targets.is_empty() {
            return Err(Error::invalid(
                "no HTTP/1.x targets to scan (request smuggling needs an HTTP/1.1 base request)",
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
    let min_interval = Duration::from_secs_f64(1.0 / rate.max(0.001));
    let deadline = (spec.max_duration_ms > 0)
        .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms));
    let detect_limits = spec.detect_limits();

    let (mut sent, mut refused, mut errors, mut confirmed) = (0u64, 0u64, 0u64, 0u64);
    let mut was_cancelled = false;
    let mut last_send = Instant::now() - min_interval;
    let mut seq = 0u64;

    'targets: for (ti, pt) in plan.targets.iter().enumerate() {
        let mut scan = Smuggle::new(
            &pt.host,
            &pt.request_target,
            plan.techniques.clone(),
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

            let wait = min_interval.saturating_sub(last_send.elapsed());
            if !wait.is_zero() {
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = cancelled(ctl.clone()) => { was_cancelled = true; break 'targets; }
                }
            }
            last_send = Instant::now();

            let run = run_probe(engine.connector(), &pt.target, &probe, &limits).await;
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
        confirmed += record_findings(&engine, &live.actor, pt, &report, &flows);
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
            "findings": confirmed,
        }));
    }
    t.finish(&live, was_cancelled, None);
}

/// Turn one endpoint's report into findings; returns how many were recorded.
fn record_findings(
    engine: &Arc<Engine>,
    actor: &Origin,
    pt: &PlanTarget,
    report: &SmuggleReport,
    flows: &HashMap<u64, i64>,
) -> u64 {
    let mut n = 0;
    for f in &report.findings {
        let flow_id = f
            .evidence_probes
            .iter()
            .find_map(|pid| flows.get(pid).copied());
        let Some(flow_id) = flow_id else { continue };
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
        match engine.store().record_smuggle_issues(
            &flow,
            std::slice::from_ref(&issue),
            std::slice::from_ref(&payload),
            actor,
        ) {
            Ok(_) => n += 1,
            Err(e) => tracing::warn!("smuggle: could not record a finding: {e}"),
        }
    }
    n
}

fn smuggle_issue(f: &Finding, flow_id: i64) -> Issue {
    Issue {
        check_id: format!("smuggle/{}", f.technique),
        title: format!("HTTP request smuggling ({})", f.label),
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
}

/// Run one probe: open a fresh scope-checked connection, send each request in
/// order, and read the awaited responses with the probe's read timeout. A
/// read that times out is the desync hang signal.
async fn run_probe(
    connector: &oxytalon_net::Connector,
    target: &Target,
    probe: &SmuggleProbe,
    limits: &oxytalon_http::DecodeLimits,
) -> ProbeRun {
    let request = probe
        .sends
        .first()
        .map(|s| s.raw.clone())
        .unwrap_or_default();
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
    };

    // Connect through the one outbound path.
    let (tcp, addr) = match connector.connect(&target.host, target.port).await {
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
    let path = scope_path(
        &probe
            .sends
            .first()
            .map(|s| s.raw.clone())
            .unwrap_or_default(),
    );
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

    let mut io: Box<dyn Io> = match target.scheme {
        Scheme::Http => Box::new(tcp),
        Scheme::Https => {
            let base =
                match oxytalon_proxy::tls::upstream_config(&[oxytalon_proxy::tls::ALPN_HTTP11]) {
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
                Ok((s, _)) => Box::new(s),
                Err(e) => {
                    run.error = Some(e.message);
                    run.duration_ms = t0.elapsed().as_millis() as i64;
                    return run;
                }
            }
        }
    };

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
            run.error.get_or_insert(format!("sending request: {e}"));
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
                    run.obs
                        .error
                        .get_or_insert(format!("invalid response: {e}"));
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

/// Build a flow to store as the probe's evidence: the attack/timing request
/// and the last response read.
fn probe_flow(target: &Target, actor: &Origin, probe: &SmuggleProbe, run: &ProbeRun) -> NewFlow {
    let raw = &run.request;
    let (req_head, req_body) = split_message(raw);
    let method = request_method(raw);
    let request_target = scope_path_full(raw);
    let response = run
        .response
        .as_ref()
        .map(|(head, body, truncated)| CapturedMessage {
            head: head.clone(),
            body: body.clone(),
            body_truncated: *truncated,
        });
    NewFlow {
        origin: actor.clone(),
        scheme: target.scheme,
        host: target.host.clone(),
        port: target.port,
        ip: run.ip,
        http_version: oxytalon_model::HttpVersion::Http11,
        method,
        target: request_target,
        request: CapturedMessage {
            head: req_head,
            body: req_body,
            body_truncated: false,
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

/// The request-target (path and query) for scope checks.
fn scope_path(raw: &[u8]) -> String {
    let full = scope_path_full(raw);
    full.split(['?', '#']).next().unwrap_or("/").to_string()
}

fn scope_path_full(raw: &[u8]) -> String {
    let line = raw.split(|&b| b == b'\n').next().unwrap_or(raw);
    let line = std::str::from_utf8(line).unwrap_or("");
    line.split(' ').nth(1).unwrap_or("/").to_string()
}
