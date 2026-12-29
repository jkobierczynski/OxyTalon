//! The `upload_scan` job (U2): the Upload Scanner's engine side.
//!
//! It drives [`oxytalon_upload::UploadScan`] against one or more captured
//! multipart file-upload requests. For each target it builds upload variants
//! that probe for:
//!
//! - **served-active** and **filename-traversal**, judged from the response
//!   alone (parity with the existing `active/file-upload` rule);
//! - **extension-bypass**, **content-type-bypass**, **xxe-upload** and
//!   **ssrf-url**, which carry a harmless per-variant OAST token and are
//!   **confirmed only by an out-of-band callback** keyed to that token.
//!
//! The hard rule (Jurgen, 2026-12-25): a filter bypass that lands a file is
//! **not** proven execution. The OAST variants are recorded at `tentative`
//! tier with low confidence until a callback keyed to the variant's token
//! arrives; only then does [`crate::scan_verify::note_verification`] raise the
//! finding to `confirmed`. When OAST is not configured (or the backend cannot
//! carry a correlation id in the callback host), those techniques are simply
//! not run — nothing is ever reported as exploitable without a demonstration.
//!
//! A Send-class job: audited `upload.start`, gated by the `upload` module, the
//! agent budget counts its probe count. Every probe is a scope-checked send
//! through the connector, stored as a flow (component `upload`).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_active::Strength;
use oxytalon_model::{
    Confidence, Dedup, Error, Evidence, Issue, Location as EvLocation, Origin, Severity, Taxonomy,
};
use oxytalon_replay::SendOptions;
use oxytalon_store::{
    FindingFlow, FlowSource, JobProgress, JobRecord, JobResult, VerifyOutcome, now_ms,
};
use oxytalon_upload::{
    FindingKind, OastTarget, Obs, Options, Step, Technique, UploadFinding, UploadScan,
};

use crate::Engine;
use crate::active::{ActiveTarget, ActiveTargetSel, response_from_flow, target_for};
use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::session::{SessionSel, SessionUse};

pub use oxytalon_upload::TechniqueInfo;

/// The module that gates the Upload Scanner.
pub const MODULE: &str = "upload";
const COMPONENT: &str = "upload";
const DEFAULT_RATE: f64 = 10.0;
const DEFAULT_MAX_REQUESTS: u64 = 2_000;
/// The hard cap on probes a single scan may send.
pub const MAX_REQUESTS: u64 = 20_000;
const DEFAULT_TIMEOUT_MS: u64 = 15_000;
/// Probes one target's scan may emit (uploads + retrievals).
const PER_TARGET_PROBES: usize = 300;
/// How many times the out-of-band sweep polls after the sends finish.
const OOB_SWEEP_ROUNDS: usize = 4;
/// How long between out-of-band sweep polls.
const OOB_SWEEP_INTERVAL: Duration = Duration::from_secs(2);

/// What to scan and how.
#[derive(Debug, Clone)]
pub struct UploadSpec {
    /// The captured upload requests to vary.
    pub targets: ActiveTargetSel,
    /// The multipart field to attack; `None` = the first field with a filename.
    pub field: Option<String>,
    /// Techniques to run by id; empty = all.
    pub techniques: Vec<String>,
    pub strength: Strength,
    pub rate: f64,
    pub max_requests: u64,
    pub timeout_ms: u64,
    pub max_duration_ms: u64,
    pub session: Option<SessionSel>,
}

impl Default for UploadSpec {
    fn default() -> Self {
        UploadSpec {
            targets: ActiveTargetSel::Flows(Vec::new()),
            field: None,
            techniques: Vec::new(),
            strength: Strength::Medium,
            rate: DEFAULT_RATE,
            max_requests: DEFAULT_MAX_REQUESTS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_duration_ms: 0,
            session: None,
        }
    }
}

impl UploadSpec {
    fn effective_rate(&self) -> f64 {
        if self.rate <= 0.0 {
            DEFAULT_RATE
        } else {
            self.rate
        }
    }

    fn cap(&self) -> u64 {
        if self.max_requests == 0 {
            DEFAULT_MAX_REQUESTS
        } else {
            self.max_requests.min(MAX_REQUESTS)
        }
    }

    /// The techniques chosen, by enum; an unknown id is an error.
    fn chosen(&self) -> Result<Vec<Technique>, Error> {
        let mut out = Vec::new();
        for id in &self.techniques {
            match Technique::from_id(id) {
                Some(t) => out.push(t),
                None => return Err(Error::invalid(format!("unknown upload technique {id:?}"))),
            }
        }
        Ok(out)
    }

    /// Options for building the scans. The `oast` target here is a placeholder
    /// when estimating, so the count includes the out-of-band variants; the run
    /// uses the real target (or drops them when there is none).
    fn options(&self, oast: Option<OastTarget>) -> Result<Options, Error> {
        Ok(Options {
            field: self.field.clone(),
            techniques: self.chosen()?,
            oast,
            strength: self.strength,
            max_probes: PER_TARGET_PROBES,
        })
    }

    fn budget(&self, plan: &Plan) -> u64 {
        (plan.est as u64).min(self.cap())
    }

    fn config(&self, plan: &Plan) -> serde_json::Value {
        serde_json::json!({
            "targets": plan.targets.len(),
            "skipped": plan.skipped,
            "techniques": self.chosen().unwrap_or_default().iter().map(|t| t.id()).collect::<Vec<_>>(),
            "probes": plan.est,
            "rate_per_s": self.effective_rate(),
            "max_requests": self.budget(plan),
            "session": self.session.as_ref().map(|s| s.profile.clone()),
        })
    }

    fn describe(&self, plan: &Plan) -> String {
        let chosen = self.chosen().unwrap_or_default();
        let techniques = if chosen.is_empty() {
            "all techniques".to_string()
        } else {
            chosen.iter().map(|t| t.id()).collect::<Vec<_>>().join(", ")
        };
        format!(
            "upload scan of {} multipart request(s) ({techniques}): up to {} probes{}",
            plan.targets.len(),
            self.budget(plan),
            if plan.skipped > 0 {
                format!(", {} non-multipart target(s) skipped", plan.skipped)
            } else {
                String::new()
            },
        )
    }
}

/// The resolved plan: the scannable targets and the request estimate.
struct Plan {
    targets: Vec<ActiveTarget>,
    skipped: usize,
    est: usize,
}

impl Engine {
    fn plan_upload(&self, spec: &UploadSpec) -> Result<Plan, Error> {
        // A placeholder target so the estimate includes the out-of-band
        // variants; the run uses the real OAST target or drops them.
        let opts = spec.options(Some(OastTarget::Host("oast.invalid".into())))?;
        let resolved = self.resolve_active_targets(&spec.targets)?;
        let mut targets = Vec::new();
        let mut skipped = 0usize;
        let mut est = 0usize;
        for t in resolved {
            match UploadScan::new(&t.request, &opts) {
                Ok(scan) => {
                    est += scan.planned();
                    targets.push(t);
                }
                Err(_) => skipped += 1,
            }
        }
        if targets.is_empty() {
            return Err(Error::invalid(
                "no multipart file-upload request among the targets (a part with a filename)",
            ));
        }
        Ok(Plan {
            targets,
            skipped,
            est,
        })
    }

    /// Start a file-upload scan.
    pub fn start_upload_scan(
        self: &Arc<Self>,
        actor: &Origin,
        spec: UploadSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module(MODULE)?;
        let plan = self.plan_upload(&spec)?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let total = spec.budget(&plan);
        let target_text = format!("{} upload request(s)", plan.targets.len());
        let config = spec.config(&plan);
        let job = self.store().create_job(
            actor,
            "upload_scan",
            &target_text,
            &[],
            &config,
            total,
            "upload.start",
            &config,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, "upload_scan", &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run_upload(engine, id, spec, plan, session, live, rx).await;
        });
        Ok(job)
    }

    /// What [`Self::start_upload_scan`] would start, without sending or storing
    /// anything: id 0, state `preview`.
    pub fn preview_upload_scan(
        &self,
        actor: &Origin,
        spec: &UploadSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module(MODULE)?;
        let plan = self.plan_upload(spec)?;
        Ok(JobRecord {
            id: 0,
            kind: "upload_scan".into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: format!("{} upload request(s)", plan.targets.len()),
            request_len: 0,
            request: Vec::new(),
            config: spec.config(&plan),
            total: spec.budget(&plan),
            sent: 0,
            refused: 0,
            errors: 0,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            message: Some(spec.describe(&plan)),
            summary: None,
        })
    }

    /// The most requests a scan sends (its cost for the agent budget).
    pub(crate) fn upload_planned(&self, spec: &UploadSpec) -> Result<u64, Error> {
        let plan = self.plan_upload(spec)?;
        Ok(spec.budget(&plan))
    }

    /// The Upload Scanner's technique catalogue.
    pub fn upload_techniques(&self) -> Result<Vec<oxytalon_upload::TechniqueInfo>, Error> {
        self.require_module(MODULE)?;
        Ok(oxytalon_upload::techniques())
    }
}

/// An awaiting-callback finding: the OAST token to watch and the finding it
/// should confirm.
struct Awaiting {
    token: String,
    finding_id: i64,
    flow_id: i64,
}

#[allow(clippy::too_many_arguments)]
async fn run_upload(
    engine: Arc<Engine>,
    id: i64,
    spec: UploadSpec,
    plan: Plan,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    mut ctl: tokio::sync::watch::Receiver<Control>,
) {
    let budget = spec.budget(&plan);
    let t = Tracker {
        engine: engine.clone(),
        id,
        kind: "upload_scan",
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

    // Register one OAST probe, when any out-of-band technique may run and the
    // project has a backend. A wildcard/subdomain backend carries the id in the
    // callback host, so each variant uses its own token as a subdomain label; a
    // path-mode self-hosted listener (no wildcard domain) carries the id in the
    // URL path, so each variant's token is a path segment under the probe's
    // correlation path. One backend probe catches every variant either way. A
    // failure is not fatal: the out-of-band techniques are then dropped and only
    // the response-judged ones run.
    let chosen = spec.chosen().unwrap_or_default();
    let may_oob = chosen.is_empty() || chosen.iter().any(|t| t.needs_oast());
    let mut oast_backend = None;
    let mut oast_target: Option<OastTarget> = None;
    if may_oob {
        match engine.oast().await {
            Ok(Some(backend)) => match backend.register().await {
                Ok(probe) => {
                    let target = if probe.host_carries_id() {
                        Some(OastTarget::Host(probe.host.clone()))
                    } else if probe.url.contains(&probe.id) {
                        // Path mode: the probe host is the plain authority and
                        // the id is a path segment. The listener correlates on
                        // the first path segment, so each token goes under
                        // `<authority>/<id>/`.
                        Some(OastTarget::Path(format!("{}/{}", probe.host, probe.id)))
                    } else {
                        None
                    };
                    match target {
                        Some(t) => {
                            oast_target = Some(t);
                            oast_backend = Some((backend, probe));
                        }
                        None => tracing::info!(
                            job = id,
                            "upload: OAST backend carries no id, skipping out-of-band techniques"
                        ),
                    }
                }
                Err(e) => tracing::warn!(job = id, "upload: OAST register failed: {}", e.message),
            },
            Ok(None) => {}
            Err(e) => tracing::warn!(job = id, "upload: OAST unavailable: {}", e.message),
        }
    }

    let opts = match spec.options(oast_target) {
        Ok(o) => o,
        Err(e) => {
            t.request_stop(e.message);
            t.finish(&live, false, None);
            return;
        }
    };

    let mut send_opts = SendOptions::new(live.actor.clone());
    send_opts.timeout = Duration::from_millis(if spec.timeout_ms == 0 {
        DEFAULT_TIMEOUT_MS
    } else {
        spec.timeout_ms
    });
    let limits = engine.decode_limits();
    let rate = spec.effective_rate();
    let min_interval = Duration::from_secs_f64(1.0 / rate.max(0.001));
    let deadline = (spec.max_duration_ms > 0)
        .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms));

    let (mut sent, mut refused, mut errors) = (0u64, 0u64, 0u64);
    let mut was_cancelled = false;
    let mut last_send = Instant::now() - min_interval;
    let mut seq = 0u64;
    let mut findings = 0u64;
    let mut awaiting: Vec<Awaiting> = Vec::new();
    // When a global limit (budget, deadline, cancel) is hit we stop sending but
    // still record the findings gathered for the current target, then end.
    let mut stop_all = false;

    'targets: for ut in &plan.targets {
        let target = target_for(&ut.target);
        let mut scan = match UploadScan::new(&ut.request, &opts) {
            Ok(s) => s,
            Err(_) => continue,
        };
        // Pending per-probe flow ids, by probe id.
        let mut flows: HashMap<u64, i64> = HashMap::new();

        loop {
            if !runnable(&mut ctl, &t).await {
                was_cancelled = true;
                stop_all = true;
                break;
            }
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                t.request_stop("time limit reached".into());
                stop_all = true;
                break;
            }
            if matches!(live.actor, Origin::Agent(_)) && engine.agents_stopped() {
                was_cancelled = true;
                stop_all = true;
                break;
            }
            if sent >= budget {
                t.request_stop(format!("request budget reached ({budget})"));
                stop_all = true;
                break;
            }
            let probe = match scan.step() {
                Step::Done => break,
                Step::Probe(p) => p,
            };

            let wait = min_interval.saturating_sub(last_send.elapsed());
            if !wait.is_zero() {
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = cancelled(ctl.clone()) => { was_cancelled = true; stop_all = true; break; }
                }
            }
            if !engine.team_turn(&ctl).await {
                was_cancelled = true;
                stop_all = true;
                break;
            }
            last_send = Instant::now();

            let result = match &session {
                Some(u) => engine
                    .session_send(u, &live.actor, &target, &probe.bytes, &send_opts, true)
                    .await
                    .map(|s| s.sent),
                None => {
                    oxytalon_replay::send(engine.connector(), &target, &probe.bytes, &send_opts)
                        .await
                }
            };
            sent += 1;
            seq += 1;

            let sent_flow = match result {
                Ok(s) => s,
                Err(e) => {
                    errors += 1;
                    tracing::warn!(job = id, "upload: could not send a probe: {}", e.message);
                    continue;
                }
            };

            let flow_id = match engine.store_flow_as(
                &sent_flow.flow,
                FlowSource {
                    component: COMPONENT.into(),
                    job_id: Some(id),
                    identity: spec.session.as_ref().map(|s| s.profile.clone()),
                    test: Some(probe.label.chars().take(200).collect()),
                    person: None,
                },
            ) {
                Ok(fid) => {
                    flows.insert(probe.id, fid);
                    Some(fid)
                }
                Err(e) => {
                    tracing::warn!(job = id, "upload: could not store a probe flow: {e}");
                    None
                }
            };

            if sent_flow.refusal.is_some() {
                // Scope refused this host; the rest of this target cannot be
                // judged, so move to the next target.
                refused += 1;
                let _ = engine.store().insert_job_result(&JobResult {
                    job_id: id,
                    seq,
                    flow_id,
                    payloads: vec![Some(probe.label.clone())],
                    status: None,
                    length: None,
                    time_ms: sent_flow.flow.duration_ms,
                    words: None,
                    lines: None,
                    matches: Vec::new(),
                    anomalies: Vec::new(),
                    error: Some("out of scope".into()),
                    refused: true,
                    extra: Some(serde_json::json!({ "probe": probe.label })),
                    outcome: None,
                });
                {
                    let mut p = t.lock();
                    p.sent = sent;
                    p.refused = refused;
                    p.errors = errors;
                }
                t.flush(false);
                continue 'targets;
            }

            let resp = if sent_flow.flow.response.is_some() {
                Some(response_from_flow(&sent_flow.flow, &limits))
            } else {
                errors += 1;
                None
            };
            let status = resp.as_ref().map(|r| r.status);
            let length = resp.as_ref().map(|r| r.body.len() as u64);
            scan.record(probe.id, &Obs { response: resp });

            let _ = engine.store().insert_job_result(&JobResult {
                job_id: id,
                seq,
                flow_id,
                payloads: vec![Some(probe.label.clone())],
                status: status.filter(|s| *s != 0),
                length,
                time_ms: sent_flow.flow.duration_ms,
                words: None,
                lines: None,
                matches: Vec::new(),
                anomalies: Vec::new(),
                error: sent_flow.flow.error.clone(),
                refused: false,
                extra: Some(serde_json::json!({ "probe": probe.label })),
                outcome: None,
            });

            {
                let mut p = t.lock();
                p.sent = sent;
                p.refused = refused;
                p.errors = errors;
            }
            t.flush(false);
        }

        // Record this target's findings while its flow ids are to hand.
        for f in scan.report() {
            if let Some((fid, awaiting_one)) =
                record_upload_finding(&engine, &live.actor, ut, &f, &flows)
            {
                findings += 1;
                if let Some(a) = awaiting_one {
                    awaiting.push(Awaiting {
                        token: a,
                        finding_id: fid,
                        flow_id: f
                            .evidence_id
                            .or(f.upload_id)
                            .and_then(|pid| flows.get(&pid).copied())
                            .unwrap_or(fid),
                    });
                }
            }
        }

        if stop_all {
            break 'targets;
        }
    }

    // Out-of-band sweep: poll the backend a few rounds and confirm any
    // awaiting finding whose per-variant token shows up in a callback.
    let mut confirmed = 0u64;
    if let Some((backend, probe)) = &oast_backend
        && !awaiting.is_empty()
    {
        let mut done: std::collections::HashSet<i64> = std::collections::HashSet::new();
        for round in 0..OOB_SWEEP_ROUNDS {
            if round > 0 {
                tokio::time::sleep(OOB_SWEEP_INTERVAL).await;
            }
            let interactions = match backend.poll(probe).await {
                Ok(i) => i,
                Err(e) => {
                    tracing::warn!(job = id, "upload: OAST poll failed: {}", e.message);
                    break;
                }
            };
            for a in &awaiting {
                if done.contains(&a.finding_id) {
                    continue;
                }
                if let Some(it) = interactions.iter().find(|it| it.raw.contains(&a.token)) {
                    crate::scan_verify::note_verification(
                        &engine,
                        a.finding_id,
                        &live.actor,
                        Some(id),
                        "upload-oob",
                        VerifyOutcome::Confirmed,
                        &[a.flow_id],
                        &format!(
                            "an out-of-band {} callback keyed to the uploaded file confirmed it",
                            it.kind.as_str()
                        ),
                    );
                    done.insert(a.finding_id);
                    confirmed += 1;
                }
            }
            if done.len() == awaiting.len() {
                break;
            }
        }
    }

    {
        let mut p = t.lock();
        p.sent = sent;
        p.refused = refused;
        p.errors = errors;
        p.summary = Some(serde_json::json!({
            "targets": plan.targets.len(),
            "skipped": plan.skipped,
            "probes_sent": sent,
            "refused": refused,
            "errors": errors,
            "findings": findings,
            "awaiting_oob": awaiting.len() as u64,
            "oob_confirmed": confirmed,
            "oast": oast_backend.as_ref().map(|(_, p)| p.url.clone()),
        }));
    }
    t.finish(&live, was_cancelled, None);
}

/// Record one upload finding. Returns the stored finding id and, for an
/// out-of-band technique, the token to watch for a callback.
fn record_upload_finding(
    engine: &Arc<Engine>,
    actor: &Origin,
    target: &ActiveTarget,
    f: &UploadFinding,
    flows: &HashMap<u64, i64>,
) -> Option<(i64, Option<String>)> {
    let evidence_flow = f
        .evidence_id
        .or(f.upload_id)
        .and_then(|pid| flows.get(&pid).copied());
    let Some(flow_id) = evidence_flow else {
        // No stored flow to anchor the finding to; skip it.
        return None;
    };
    let path = request_path(&target.request);
    let flow = FindingFlow {
        id: flow_id,
        scheme: target.target.scheme,
        host: &target.target.host,
        port: target.target.port,
        path: &path,
        started_ms: now_ms(),
    };
    let issue = upload_issue(f, flow_id);
    let payload = Some(f.label.clone());
    let recorded = match engine.store().record_upload_issues(
        &flow,
        std::slice::from_ref(&issue),
        std::slice::from_ref(&payload),
        actor,
    ) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("upload: could not record a finding: {e}");
            return None;
        }
    };
    let finding_id = recorded.first()?.finding_id;

    if f.awaiting_oob {
        // Tentative until a callback confirms it (the hard rule).
        Some((finding_id, f.oob_token.clone()))
    } else {
        // Judged from the response: push it above tentative so it reports.
        crate::scan_verify::note_verification(
            engine,
            finding_id,
            actor,
            None,
            "upload-response",
            VerifyOutcome::Reproduced,
            &[flow_id],
            &f.detail,
        );
        Some((finding_id, None))
    }
}

fn upload_issue(f: &UploadFinding, flow_id: i64) -> Issue {
    let (cwe, severity, title) = match f.kind {
        FindingKind::ServedActive => (
            79,
            Severity::High,
            "Uploaded file served back as active content".to_string(),
        ),
        FindingKind::FilenameTraversal => {
            (22, Severity::High, "File upload path traversal".to_string())
        }
        FindingKind::CodeExecution => (
            434,
            Severity::High,
            format!("Unrestricted file upload: {}", f.technique),
        ),
        FindingKind::Xxe => (611, Severity::High, "XXE via uploaded document".to_string()),
        FindingKind::Ssrf => (
            918,
            Severity::High,
            "SSRF via a file-upload URL field".to_string(),
        ),
    };
    let title = if f.awaiting_oob {
        format!("{title} (unconfirmed — awaiting out-of-band callback)")
    } else {
        title
    };
    let confidence = if f.awaiting_oob {
        Confidence::Low
    } else {
        Confidence::Medium
    };
    let field = if f.field.is_empty() {
        String::new()
    } else {
        format!(" (field {:?})", f.field)
    };
    let filename = if f.filename.is_empty() {
        String::new()
    } else {
        format!(" as {:?}", f.filename)
    };
    Issue {
        check_id: format!("upload/{}", f.technique),
        title,
        severity,
        confidence,
        dedup: Dedup::Path,
        param: Some(f.technique.to_string()),
        description: format!(
            "{}{field}{filename}.\n\n{}",
            f.detail,
            if f.awaiting_oob {
                "A filter bypass that lands a file is not itself proof of execution: OxyTalon \
                 uploaded a harmless file whose only effect, if executed or parsed, is an \
                 out-of-band callback it controls. This finding stays unconfirmed (tentative) \
                 until such a callback arrives; a callback keyed to this upload confirms it."
            } else {
                "This was judged from the server's own response."
            },
        ),
        remediation: upload_remediation(f.kind),
        evidence: Evidence {
            flow_id: Some(flow_id),
            location: EvLocation::RequestBody,
            start: None,
            end: None,
            excerpt: f.label.clone(),
        },
        taxonomy: Taxonomy {
            zap_alert: None,
            cwe: Some(cwe),
            wasc: None,
            references: vec![
                "https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload"
                    .to_string(),
                "https://portswigger.net/web-security/file-upload".to_string(),
            ],
        },
    }
}

fn upload_remediation(kind: FindingKind) -> String {
    match kind {
        FindingKind::ServedActive => {
            "Serve uploaded files from a separate origin with a restrictive \
             `Content-Type` and `Content-Disposition: attachment`; never let the \
             server render uploaded HTML/SVG in the application's own origin."
        }
        FindingKind::FilenameTraversal => {
            "Never build a storage path from the client's filename. Generate the \
             name server-side and store files outside the web root."
        }
        FindingKind::CodeExecution => {
            "Validate the file type by content, not extension or `Content-Type`; \
             store uploads outside the web root and serve them without executing \
             them; use an allow-list of extensions."
        }
        FindingKind::Xxe => {
            "Disable external-entity and DTD processing in the XML parser that reads \
             uploaded documents (including OOXML parts)."
        }
        FindingKind::Ssrf => {
            "Do not fetch URLs supplied in an upload form; if you must, use an \
             allow-list of hosts and block internal addresses."
        }
    }
    .to_string()
}

/// The request-target path (without the query) of a raw request, for anchoring
/// the finding; `/` when it cannot be parsed.
fn request_path(raw: &[u8]) -> String {
    let target = oxytalon_active::raw::target(raw);
    let path = target.split(['?', '#']).next().unwrap_or(&target);
    if path.is_empty() {
        "/".to_string()
    } else {
        path.to_string()
    }
}
