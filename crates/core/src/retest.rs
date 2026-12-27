//! The `retest` job (scanner verification V7): look again at findings
//! already recorded and say whether they are still there.
//!
//! A retest starts from each finding's newest flow and, by what the finding
//! carries:
//!
//! - **proof** (active findings verified by their scan, see
//!   [`crate::scan_verify`]): the proof runs again through its verifier with
//!   fresh canaries, values and controls, injected at the same insertion
//!   point of the attack's request; an out-of-band proof asks a fresh
//!   callback (when the `oast` module is on).
//! - **passive**: the flow's request is sent again and the passive check
//!   that raised it runs on each answer.
//! - **evidence** (other sources): the request is sent again and the
//!   finding's evidence is looked for in each answer.
//!
//! The outcome is a row in the finding's verification history (trigger
//! `retest`): `confirmed` or `reproduced` (still present; the tier follows
//! as for a scan), `not_reproduced` (not seen again: perhaps fixed, perhaps
//! not reached; the tier stays) or `inconclusive`. A `fixed` finding that
//! is still present always goes back to `open`; with `mark_fixed` a finding
//! not reproduced also becomes `fixed` (each audited `finding.set_status`).
//!
//! Every request goes through the scope-checked connector, is a flow of
//! component `verify` (test `retest #<finding>: <step>`) and counts against
//! the job's budget, rate, cancel and the kill switch. Requests whose method
//! is not GET, HEAD or OPTIONS are left out unless `allow_unsafe`. Findings
//! of sources a resend cannot judge (the smuggler, access control, Param
//! Miner, the auth workbench, the sequencer) are skipped with a reason: run
//! their scan again. A Send-class job, audited `retest.start`; an agent's
//! cost is the planned requests, and the findings are fixed when its action
//! is held.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_active::verify::{Level, Next, Obs, Proof, ProofKind, Send, Verdict, Verifier};
use oxytalon_active::{self as av, InsertionPoint, PointOptions};
use oxytalon_model::{Error, FindingStatus, NewFlow, Origin};
use oxytalon_replay::{SendOptions, Target};
use oxytalon_scan::{Exchange, Message};
use oxytalon_store::{
    Finding, FindingFilter, FlowSource, JobProgress, JobRecord, JobResult, NewVerification,
    VerifyOutcome, VerifyTrigger, now_ms,
};
use serde::Serialize;

use crate::Engine;
use crate::active::VerifyLevel;
use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::session::{SessionSel, SessionUse};

pub const KIND: &str = "retest";
const COMPONENT: &str = "verify";
const DEFAULT_RATE: f64 = 5.0;
const DEFAULT_MAX_REQUESTS: u64 = 1_000;
/// The most requests one retest sends.
pub const MAX_REQUESTS: u64 = 10_000;
/// The most findings one retest takes.
pub const MAX_FINDINGS: usize = 500;
const DEFAULT_TIMEOUT_MS: u64 = 20_000;
/// How long a fresh out-of-band payload is given to call back.
const OOB_WAIT: Duration = Duration::from_secs(10);
/// Results listed in the summary.
const SUMMARY_RESULTS: usize = 500;

/// Sources a resend cannot judge: their findings come from a sequence of
/// requests, several identities or statistics. Run their scan again.
const SKIP_SOURCES: &[&str] = &["smuggle", "access", "miner", "auth", "sequencer"];

/// What to retest and how.
#[derive(Debug, Clone)]
pub struct RetestSpec {
    /// Findings by id; empty: those `filter` selects.
    pub findings: Vec<i64>,
    pub filter: Option<FindingFilter>,
    /// `standard` (default) or `thorough` (more rounds); `off` reads as
    /// standard.
    pub level: VerifyLevel,
    /// Mark findings not reproduced `fixed`, and `fixed` ones still present
    /// `open`.
    pub mark_fixed: bool,
    /// Also resend requests whose method is not GET, HEAD or OPTIONS.
    pub allow_unsafe: bool,
    pub rate: f64,
    pub max_requests: u64,
    pub timeout_ms: u64,
    pub max_duration_ms: u64,
    pub session: Option<SessionSel>,
    /// The finding ids, fixed when an agent's action is held. Filled by the
    /// engine.
    pub resolved: Option<Vec<i64>>,
}

impl Default for RetestSpec {
    fn default() -> Self {
        RetestSpec {
            findings: Vec::new(),
            filter: None,
            level: Level::Standard,
            mark_fixed: false,
            allow_unsafe: false,
            rate: DEFAULT_RATE,
            max_requests: DEFAULT_MAX_REQUESTS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_duration_ms: 0,
            session: None,
            resolved: None,
        }
    }
}

impl RetestSpec {
    fn cap(&self) -> u64 {
        if self.max_requests == 0 {
            DEFAULT_MAX_REQUESTS
        } else {
            self.max_requests.min(MAX_REQUESTS)
        }
    }

    fn rate(&self) -> f64 {
        if self.rate <= 0.0 {
            DEFAULT_RATE
        } else {
            self.rate
        }
    }

    fn level(&self) -> Level {
        match self.level {
            Level::Off => Level::Standard,
            l => l,
        }
    }

    /// Resends of the passive and evidence modes.
    fn resends(&self) -> usize {
        if self.level() == Level::Thorough {
            3
        } else {
            2
        }
    }
}

/// How a finding is retested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Proof,
    Passive,
    Evidence,
}

/// One finding of a retest plan.
#[derive(Debug, Clone, Serialize)]
pub struct RetestItem {
    pub finding: i64,
    pub check: String,
    pub url: String,
    pub source: String,
    /// `None` when skipped.
    pub mode: Option<Mode>,
    /// The flow whose request is sent again.
    pub flow: Option<i64>,
    pub method: Option<String>,
    /// Requests it may send.
    pub planned: u64,
    /// Why it is not retested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip: Option<String>,
    #[serde(skip)]
    proof: Option<Proof>,
    #[serde(skip)]
    evidence: Option<String>,
    #[serde(skip)]
    status: Option<FindingStatus>,
}

/// What a plan holds.
#[derive(Debug, Clone)]
pub struct RetestPlan {
    pub items: Vec<RetestItem>,
    /// Findings the selection held beyond [`MAX_FINDINGS`].
    pub over: usize,
}

impl RetestPlan {
    pub fn requests(&self) -> u64 {
        self.items.iter().map(|i| i.planned).sum()
    }

    fn runnable(&self) -> usize {
        self.items.iter().filter(|i| i.skip.is_none()).count()
    }

    fn message(&self, spec: &RetestSpec) -> String {
        let n = self.runnable();
        let skipped = self.items.len() - n;
        let mut m = format!(
            "retest {n} finding(s), at most {} request(s)",
            self.requests()
        );
        if skipped > 0 {
            m.push_str(&format!(", {skipped} skipped"));
        }
        if self.over > 0 {
            m.push_str(&format!(
                ", {} more not taken (at most {MAX_FINDINGS})",
                self.over
            ));
        }
        if spec.mark_fixed {
            m.push_str("; MARKS FIXED the findings not reproduced");
        }
        if spec.allow_unsafe {
            m.push_str("; OPT-IN to resending unsafe methods");
        }
        m
    }

    fn config(&self, spec: &RetestSpec) -> serde_json::Value {
        serde_json::json!({
            "findings": self.items.iter().map(|i| i.finding).collect::<Vec<_>>(),
            "retest": self.runnable(),
            "skipped": self.items.iter().filter(|i| i.skip.is_some()).map(|i| serde_json::json!({
                "finding": i.finding,
                "reason": i.skip,
            })).collect::<Vec<_>>(),
            "level": spec.level().as_str(),
            "mark_fixed": spec.mark_fixed,
            "allow_unsafe": spec.allow_unsafe,
            "rate_per_s": spec.rate(),
            "max_requests": spec.cap(),
            "planned_requests": self.requests(),
            "session": spec.session.as_ref().map(|s| s.profile.clone()),
        })
    }
}

/// Whether a method only reads.
fn safe_method(m: &str) -> bool {
    ["GET", "HEAD", "OPTIONS"]
        .iter()
        .any(|s| s.eq_ignore_ascii_case(m))
}

/// Why a finding recorded by hand cannot be retested: its evidence is not
/// text a new response would have to show again.
fn by_hand(f: &oxytalon_store::Finding) -> Option<&'static str> {
    use oxytalon_model::Location::{ResponseBody, ResponseHead};
    if f.source != oxytalon_store::SOURCE_MANUAL {
        return None;
    }
    if !matches!(f.evidence.location, ResponseBody | ResponseHead) {
        return Some("recorded by hand with evidence in the request: check it by hand");
    }
    (f.evidence.start.is_none())
        .then_some("recorded by hand without text of the response as evidence: check it by hand")
}

/// The text to look for from a finding's evidence excerpt: up to a
/// redaction marker (a redacted secret shows its prefix only). `None`
/// when too little is left to tell anything.
fn needle(excerpt: &str) -> Option<String> {
    let e = excerpt.trim();
    let e = match e.find("...[redacted") {
        Some(i) => &e[..i],
        None => e,
    };
    (e.trim().chars().count() >= 4).then(|| e.to_string())
}

/// The point labelled `label` in `raw`, with every kind of point on (and the
/// header it names, for a header point).
pub(crate) fn point_for(raw: &[u8], label: &str) -> Option<InsertionPoint> {
    let rest = label.strip_prefix("name:").unwrap_or(label);
    let headers = rest
        .strip_prefix("header:")
        .map(|h| vec![h.to_string()])
        .unwrap_or_default();
    let opts = PointOptions {
        path: true,
        cookies: true,
        names: true,
        headers,
        ..PointOptions::default()
    };
    av::points::points(raw, &opts)
        .into_iter()
        .find(|p| p.label() == label)
}

/// Fill `{oob}` with the probe's URL, or its host after `://`, `@` or `.`
/// (where a URL would not fit).
fn fill_oob(value: &str, url: &str, host: &str) -> String {
    let Some(i) = value.find("{oob}") else {
        return value.to_string();
    };
    let before = &value[..i];
    let host_form = !host.is_empty()
        && (before.ends_with("://") || before.ends_with('@') || before.ends_with('.'));
    value.replace("{oob}", if host_form { host } else { url })
}

impl Engine {
    /// The plan for `spec`: each finding with how it is retested, or why
    /// not, cut to the request budget.
    pub fn plan_retest(&self, spec: &RetestSpec) -> Result<RetestPlan, Error> {
        let (mut findings, over) = {
            let store = self.store();
            let ids: Vec<i64> = match (&spec.resolved, spec.findings.is_empty(), &spec.filter) {
                (Some(r), _, _) => r.clone(),
                (None, false, _) => spec.findings.clone(),
                (None, true, Some(f)) => {
                    let mut f = f.clone();
                    f.limit = 0;
                    f.offset = 0;
                    store.findings(&f)?.into_iter().map(|f| f.id).collect()
                }
                (None, true, None) => {
                    return Err(Error::invalid("name findings or a filter to retest"));
                }
            };
            let mut ids = ids;
            ids.dedup();
            let over = ids.len().saturating_sub(MAX_FINDINGS);
            ids.truncate(MAX_FINDINGS);
            let mut v: Vec<(Finding, Option<String>)> = Vec::with_capacity(ids.len());
            for id in ids {
                let f = store.finding(id)?.finding;
                let proof = store.finding_proof(id)?;
                v.push((f, proof));
            }
            (v, over)
        };
        if findings.is_empty() {
            return Err(Error::invalid("no finding matches"));
        }
        let level = spec.level();
        let opts = oxytalon_active::verify::Options {
            level,
            ..Default::default()
        };
        let reader = self.reader();
        let mut left = spec.cap();
        let mut items = Vec::with_capacity(findings.len());
        for (f, proof_json) in findings.drain(..) {
            let mut item = RetestItem {
                finding: f.id,
                check: f.check_id.clone(),
                url: f.url.clone(),
                source: f.source.clone(),
                mode: None,
                flow: f.last_flow_id.or(f.first_flow_id),
                method: None,
                planned: 0,
                skip: None,
                proof: None,
                evidence: None,
                status: Some(f.status),
            };
            let skip = |item: &mut RetestItem, why: String| item.skip = Some(why);
            if SKIP_SOURCES.contains(&f.source.as_str()) {
                skip(
                    &mut item,
                    format!(
                        "a resend cannot judge {} findings: run that scan again",
                        f.source
                    ),
                );
                items.push(item);
                continue;
            }
            let Some(flow) = item.flow else {
                skip(&mut item, "no flow to start from".into());
                items.push(item);
                continue;
            };
            match reader.flow(flow) {
                Ok(fl) => item.method = Some(fl.method.clone()),
                Err(e) => {
                    skip(&mut item, format!("flow {flow}: {}", e.message));
                    items.push(item);
                    continue;
                }
            }
            let method = item.method.clone().unwrap_or_default();
            if !spec.allow_unsafe && !safe_method(&method) {
                skip(
                    &mut item,
                    format!("{method} request: pass allow_unsafe to send it again"),
                );
                items.push(item);
                continue;
            }
            let proof = proof_json
                .as_deref()
                .and_then(|j| serde_json::from_str::<Proof>(j).ok())
                .map(|mut p| {
                    // A retest asks a fresh callback.
                    p.oob_seen = false;
                    p
                })
                .filter(|p| p.check().is_ok());
            let (mode, planned) = if let Some(p) = proof {
                let n = Verifier::planned(&p, &opts) as u64;
                item.proof = Some(p);
                (Mode::Proof, n)
            } else if f.source == oxytalon_store::SOURCE_PASSIVE {
                (Mode::Passive, spec.resends() as u64)
            } else if let Some(why) = by_hand(&f) {
                skip(&mut item, why.into());
                items.push(item);
                continue;
            } else if let Some(n) = needle(&f.evidence.excerpt) {
                item.evidence = Some(n);
                (Mode::Evidence, spec.resends() as u64)
            } else {
                skip(&mut item, "no proof and no evidence to look for".into());
                items.push(item);
                continue;
            };
            if planned > left {
                skip(&mut item, "over the request budget (max_requests)".into());
                items.push(item);
                continue;
            }
            left -= planned;
            item.mode = Some(mode);
            item.planned = planned;
            items.push(item);
        }
        Ok(RetestPlan { items, over })
    }

    /// Fix the findings of an agent's held action and return its cost.
    pub(crate) fn retest_planned(&self, spec: &mut RetestSpec) -> Result<u64, Error> {
        let plan = self.plan_retest(spec)?;
        spec.resolved = Some(plan.items.iter().map(|i| i.finding).collect());
        Ok(plan.requests())
    }

    /// Start a retest.
    pub fn start_retest(
        self: &Arc<Self>,
        actor: &Origin,
        spec: RetestSpec,
    ) -> Result<JobRecord, Error> {
        let plan = self.plan_retest(&spec)?;
        if plan.runnable() == 0 {
            let why = plan
                .items
                .iter()
                .filter_map(|i| i.skip.as_deref())
                .next()
                .unwrap_or("nothing to retest");
            return Err(Error::invalid(format!("nothing to retest: {why}")));
        }
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let config = plan.config(&spec);
        let job = self.store().create_job(
            actor,
            KIND,
            &summary_target(&plan),
            &[],
            &config,
            plan.runnable() as u64,
            "retest.start",
            &config,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, KIND, &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run_retest(engine, id, spec, plan, session, live, rx).await;
        });
        Ok(job)
    }

    /// What [`Self::start_retest`] would do, without sending or storing
    /// anything: id 0, state `preview`.
    pub fn preview_retest(&self, actor: &Origin, spec: &RetestSpec) -> Result<JobRecord, Error> {
        let plan = self.plan_retest(spec)?;
        // A misspelt profile shows here, not only when the job starts.
        if let Some(sel) = &spec.session {
            self.session_use(sel)?;
        }
        Ok(JobRecord {
            id: 0,
            kind: KIND.into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: summary_target(&plan),
            request_len: 0,
            request: Vec::new(),
            config: plan.config(spec),
            total: plan.runnable() as u64,
            sent: 0,
            refused: 0,
            errors: 0,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            message: Some(plan.message(spec)),
            summary: None,
        })
    }
}

fn summary_target(plan: &RetestPlan) -> String {
    let run: Vec<&RetestItem> = plan.items.iter().filter(|i| i.skip.is_none()).collect();
    match run.as_slice() {
        [] => String::new(),
        [one] => format!("finding {} {}", one.finding, one.url),
        [first, rest @ ..] => format!(
            "finding {} {} (+{} more)",
            first.finding,
            first.url,
            rest.len()
        ),
    }
}

/// One answer, as the retest reads it.
struct Answer {
    flow: NewFlow,
    flow_id: Option<i64>,
    refused: bool,
}

/// The shared sending side of a run.
struct Sender<'a> {
    engine: &'a Arc<Engine>,
    job: i64,
    actor: &'a Origin,
    session: Option<&'a Arc<SessionUse>>,
    identity: Option<String>,
    opts: SendOptions,
    min_interval: Duration,
    last: Instant,
    sent: u64,
    refused: u64,
    errors: u64,
    cap: u64,
}

impl Sender<'_> {
    async fn send(
        &mut self,
        ctl: &tokio::sync::watch::Receiver<Control>,
        target: &Target,
        raw: &[u8],
        finding: i64,
        note: &str,
        timeout: Option<Duration>,
    ) -> Result<Answer, String> {
        if self.sent + self.refused >= self.cap {
            return Err("the retest's request budget ran out".into());
        }
        if matches!(self.actor, Origin::Agent(_)) && self.engine.agents_stopped() {
            return Err("agents were stopped".into());
        }
        let wait = self.min_interval.saturating_sub(self.last.elapsed());
        if !wait.is_zero() {
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = cancelled(ctl.clone()) => return Err("cancelled".into()),
            }
        }
        self.last = Instant::now();
        let mut opts = self.opts.clone();
        if let Some(t) = timeout {
            opts.timeout = opts.timeout.max(t);
        }
        let sent = match self.session {
            Some(u) => self
                .engine
                .session_send(u, self.actor, target, raw, &opts, true)
                .await
                .map(|s| s.sent),
            None => oxytalon_replay::send(self.engine.connector(), target, raw, &opts).await,
        };
        let sent = match sent {
            Ok(s) => s,
            Err(e) => {
                self.errors += 1;
                return Err(e.message);
            }
        };
        let flow_id = self
            .engine
            .store_flow_as(
                &sent.flow,
                FlowSource {
                    component: COMPONENT.into(),
                    job_id: Some(self.job),
                    identity: self.identity.clone(),
                    test: Some(format!("retest #{finding}: {note}")),
                },
            )
            .map_err(|e| tracing::warn!(job = self.job, "retest: flow not stored: {e}"))
            .ok();
        let refused = sent.refusal.is_some();
        if refused {
            self.refused += 1;
        } else {
            self.sent += 1;
            if sent.flow.response.is_none() {
                self.errors += 1;
            }
        }
        Ok(Answer {
            flow: sent.flow,
            flow_id,
            refused,
        })
    }
}

/// What one finding's retest concluded.
struct Judged {
    outcome: VerifyOutcome,
    verifier: String,
    note: String,
    flows: Vec<i64>,
}

#[allow(clippy::too_many_arguments)]
async fn run_retest(
    engine: Arc<Engine>,
    id: i64,
    spec: RetestSpec,
    plan: RetestPlan,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    mut ctl: tokio::sync::watch::Receiver<Control>,
) {
    let total = plan.runnable() as u64;
    let t = Tracker {
        engine: engine.clone(),
        id,
        kind: KIND,
        actor: live.actor.to_string(),
        p: std::sync::Mutex::new(JobProgress {
            state: "running".into(),
            total,
            started_ms: Some(now_ms()),
            ..Default::default()
        }),
        last: std::sync::Mutex::new(Instant::now()),
        stop: std::sync::Mutex::new(None),
    };
    t.flush(true);

    let mut opts = SendOptions::new(live.actor.clone());
    opts.timeout = Duration::from_millis(if spec.timeout_ms == 0 {
        DEFAULT_TIMEOUT_MS
    } else {
        spec.timeout_ms
    });
    let min_interval = Duration::from_secs_f64(1.0 / spec.rate().max(0.001));
    let mut sender = Sender {
        engine: &engine,
        job: id,
        actor: &live.actor,
        session: session.as_ref(),
        identity: spec.session.as_ref().map(|s| s.profile.clone()),
        opts,
        min_interval,
        last: Instant::now() - min_interval,
        sent: 0,
        refused: 0,
        errors: 0,
        cap: spec.cap(),
    };
    let deadline = (spec.max_duration_ms > 0)
        .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms));

    let mut counts: HashMap<&'static str, u64> = HashMap::new();
    let (mut marked_fixed, mut reopened, mut done) = (0u64, 0u64, 0u64);
    let mut results = Vec::new();
    let mut was_cancelled = false;
    let level = spec.level();

    for (seq, item) in plan.items.iter().enumerate() {
        if item.skip.is_some() {
            continue;
        }
        if !runnable(&mut ctl, &t).await {
            was_cancelled = true;
            break;
        }
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            t.request_stop("time limit reached".into());
            break;
        }
        if matches!(live.actor, Origin::Agent(_)) && engine.agents_stopped() {
            was_cancelled = true;
            break;
        }
        let judged = retest_one(&engine, &mut sender, &ctl, item, level, seq as u64).await;
        let j = match judged {
            Ok(j) => j,
            Err(why) => Judged {
                outcome: VerifyOutcome::Inconclusive,
                verifier: "retest".into(),
                note: why,
                flows: Vec::new(),
            },
        };
        let verdict = match j.outcome {
            VerifyOutcome::Confirmed | VerifyOutcome::Reproduced => "still_present",
            VerifyOutcome::NotReproduced | VerifyOutcome::Refuted => "not_reproduced",
            VerifyOutcome::Inconclusive => "inconclusive",
        };
        *counts.entry(verdict).or_default() += 1;
        let recorded = engine.store().record_verification(&NewVerification {
            finding_id: item.finding,
            actor: &live.actor,
            job_id: Some(id),
            trigger: VerifyTrigger::Retest,
            verifier: &j.verifier,
            outcome: j.outcome,
            tier: None,
            flows: &j.flows,
            note: Some(&j.note),
        });
        if let Err(e) = &recorded {
            tracing::warn!(job = id, finding = item.finding, "retest not recorded: {e}");
        }
        let mut status_change = None;
        {
            let change = match (verdict, item.status) {
                ("not_reproduced", Some(s)) if spec.mark_fixed && s != FindingStatus::Fixed => {
                    Some((FindingStatus::Fixed, "not reproduced"))
                }
                // A finding someone called fixed that is still there is
                // reopened whatever `mark_fixed` says.
                ("still_present", Some(FindingStatus::Fixed)) => {
                    Some((FindingStatus::Open, "still present"))
                }
                _ => None,
            };
            if let Some((to, why)) = change {
                let note = format!("retest job {id}: {why}");
                let res =
                    engine
                        .store()
                        .set_finding_status(&live.actor, item.finding, to, Some(&note));
                match res {
                    Ok(f) => {
                        if to == FindingStatus::Fixed {
                            marked_fixed += 1;
                        } else {
                            reopened += 1;
                        }
                        status_change = Some(to.as_str());
                        engine.publish(
                            &live.actor,
                            crate::EventKind::FindingChanged {
                                id: f.id,
                                status: f.status.as_str().to_string(),
                            },
                        );
                    }
                    Err(e) => tracing::warn!(job = id, "retest: status not set: {e}"),
                }
            }
        }
        let _ = engine.store().insert_job_result(&JobResult {
            job_id: id,
            seq: seq as u64,
            flow_id: j.flows.last().copied(),
            payloads: vec![Some(format!("finding {}", item.finding))],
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
                "finding": item.finding,
                "check": item.check,
                "url": item.url,
                "mode": item.mode,
                "verdict": verdict,
                "outcome": j.outcome.as_str(),
                "verifier": j.verifier,
                "note": j.note,
                "flows": j.flows,
                "status_set": status_change,
            })),
            outcome: None,
        });
        if results.len() < SUMMARY_RESULTS {
            results.push(serde_json::json!({
                "finding": item.finding,
                "check": item.check,
                "verdict": verdict,
                "note": j.note,
                "status_set": status_change,
            }));
        }
        done += 1;
        {
            let mut p = t.lock();
            p.sent = done;
            p.refused = sender.refused;
            p.errors = sender.errors;
        }
        t.flush(false);
    }

    {
        let mut p = t.lock();
        p.sent = done;
        p.refused = sender.refused;
        p.errors = sender.errors;
        p.summary = Some(serde_json::json!({
            "findings": plan.items.len(),
            "retested": done,
            "still_present": counts.get("still_present").copied().unwrap_or(0),
            "not_reproduced": counts.get("not_reproduced").copied().unwrap_or(0),
            "inconclusive": counts.get("inconclusive").copied().unwrap_or(0),
            "skipped": plan.items.len() as u64 - total,
            "marked_fixed": marked_fixed,
            "reopened": reopened,
            "requests": sender.sent,
            "refused_requests": sender.refused,
            "level": level.as_str(),
            "results": results,
        }));
    }
    t.finish(&live, was_cancelled, None);
}

/// The flow's target and request bytes.
fn flow_request(engine: &Engine, flow_id: i64) -> Result<(Target, Vec<u8>), String> {
    let (target, request, _, _) = engine
        .replay_source(crate::replay::ReplaySource::Flow(flow_id))
        .map_err(|e| e.message)?;
    Ok((crate::active::target_for(&target), request))
}

async fn retest_one(
    engine: &Arc<Engine>,
    sender: &mut Sender<'_>,
    ctl: &tokio::sync::watch::Receiver<Control>,
    item: &RetestItem,
    level: Level,
    seed: u64,
) -> Result<Judged, String> {
    let flow = item.flow.ok_or("no flow")?;
    let (target, raw) = flow_request(engine, flow)?;
    match item.mode {
        Some(Mode::Proof) => {
            let proof = item.proof.as_ref().ok_or("no proof")?;
            retest_proof(
                engine,
                sender,
                ctl,
                item.finding,
                &target,
                &raw,
                proof,
                level,
                seed,
            )
            .await
        }
        Some(Mode::Passive) | Some(Mode::Evidence) => {
            resend(engine, sender, ctl, item, &target, &raw).await
        }
        None => Err("skipped".into()),
    }
}

/// Send the request again and look for the finding: the passive check
/// raising it again, or its evidence.
async fn resend(
    engine: &Arc<Engine>,
    sender: &mut Sender<'_>,
    ctl: &tokio::sync::watch::Receiver<Control>,
    item: &RetestItem,
    target: &Target,
    raw: &[u8],
) -> Result<Judged, String> {
    let n = item.planned.max(1) as usize;
    let passive = item.mode == Some(Mode::Passive);
    let (mut hits, mut answered, mut flows) = (0usize, 0usize, Vec::new());
    let mut failure = None;
    for r in 0..n {
        let a = sender
            .send(
                ctl,
                target,
                raw,
                item.finding,
                &format!("re-send {}", r + 1),
                None,
            )
            .await?;
        flows.extend(a.flow_id);
        if a.refused {
            return Err("refused: the request is out of scope now".into());
        }
        if a.flow.response.is_none() {
            failure = Some(a.flow.error.clone().unwrap_or_else(|| "no response".into()));
            continue;
        }
        answered += 1;
        let seen = if passive {
            passive_hit(engine, &a.flow, &item.check)
        } else {
            evidence_hit(engine, &a.flow, item.evidence.as_deref().unwrap_or(""))
        };
        if seen {
            hits += 1;
        }
    }
    let what = if passive {
        "the passive check raised it"
    } else {
        "the evidence came back"
    };
    let (outcome, note) = if answered < n {
        (
            VerifyOutcome::Inconclusive,
            format!(
                "{answered} of {n} re-sends answered ({})",
                failure.unwrap_or_default()
            ),
        )
    } else if hits == n {
        (
            VerifyOutcome::Reproduced,
            format!("{what} {hits} of {n} times"),
        )
    } else if hits == 0 {
        (
            VerifyOutcome::NotReproduced,
            format!("not seen in {n} re-sends"),
        )
    } else {
        (
            VerifyOutcome::Inconclusive,
            format!("{what} {hits} of {n} times"),
        )
    };
    Ok(Judged {
        outcome,
        verifier: if passive {
            "retest:passive".into()
        } else {
            "retest:evidence".into()
        },
        note,
        flows,
    })
}

/// Whether the passive check `check` raises an issue on the answer.
fn passive_hit(engine: &Engine, flow: &NewFlow, check: &str) -> bool {
    let Some(resp) = flow.response.as_ref() else {
        return false;
    };
    let limits = engine.decode_limits();
    let req = oxytalon_http::decode_message(
        &flow.request.head,
        &flow.request.body,
        flow.request.body_truncated,
        &limits,
    );
    let res = oxytalon_http::decode_message(&resp.head, &resp.body, resp.body_truncated, &limits);
    let path = oxytalon_store::path_of(&flow.target).to_string();
    let query = flow
        .target
        .split_once('?')
        .map(|(_, q)| q.split('#').next().unwrap_or(q));
    let ex = Exchange {
        scheme: flow.scheme,
        host: &flow.host,
        port: flow.port,
        ip: flow.ip,
        method: &flow.method,
        target: &flow.target,
        path: &path,
        query,
        status: flow.status.unwrap_or(0),
        request: Message::new(&flow.request.head, &req.body),
        response: Message::new(&resp.head, &res.body),
        cache: Default::default(),
    };
    engine.passive_raises(&ex, check)
}

/// Whether `needle` shows in the answer's head or decoded body.
fn evidence_hit(engine: &Engine, flow: &NewFlow, needle: &str) -> bool {
    let Some(resp) = flow.response.as_ref() else {
        return false;
    };
    if needle.is_empty() {
        return false;
    }
    let res = oxytalon_http::decode_message(
        &resp.head,
        &resp.body,
        resp.body_truncated,
        &engine.decode_limits(),
    );
    let n = needle.as_bytes();
    let has = |h: &[u8]| h.windows(n.len()).any(|w| w == n);
    has(&resp.head) || has(&res.body)
}

/// Run a finding's proof again through its verifier, starting from the
/// attack's request.
#[allow(clippy::too_many_arguments)]
async fn retest_proof(
    engine: &Arc<Engine>,
    sender: &mut Sender<'_>,
    ctl: &tokio::sync::watch::Receiver<Control>,
    finding: i64,
    target: &Target,
    raw: &[u8],
    proof: &Proof,
    level: Level,
    seed: u64,
) -> Result<Judged, String> {
    let opts = oxytalon_active::verify::Options {
        level,
        seed: seed ^ (finding as u64).rotate_left(17) ^ now_ms() as u64,
        ..Default::default()
    };
    let mut v = Verifier::new(proof, &opts)?;
    let point = proof.point.as_deref().and_then(|l| point_for(raw, l));
    let needs_point = !matches!(proof.kind, ProofKind::Content { .. } | ProofKind::Generic);
    if needs_point && point.is_none() {
        return Ok(Judged {
            outcome: VerifyOutcome::Inconclusive,
            verifier: "retest".into(),
            note: format!(
                "the insertion point {} is not in the request any more",
                proof.point.as_deref().unwrap_or("?")
            ),
            flows: Vec::new(),
        });
    }
    let original = proof.original.clone().unwrap_or_else(|| "1".into());
    let oast = if matches!(proof.kind, ProofKind::Oob { .. }) {
        engine.oast().await.ok().flatten()
    } else {
        None
    };
    let mut flows = Vec::new();
    loop {
        let p = match v.step() {
            Next::Send(p) => p,
            Next::Wait => continue,
            Next::Done => break,
        };
        let mut oob_probe = None;
        let req = match &p.send {
            Send::Inject { value } => {
                let Some(pt) = point.as_ref() else {
                    v.abort("the finding has no insertion point to re-inject");
                    continue;
                };
                let value = if p.oob {
                    let Some(o) = oast.as_ref() else {
                        v.abort("out-of-band retests need the oast module on");
                        continue;
                    };
                    match o.register().await {
                        Ok(probe) => {
                            let filled = fill_oob(value, &probe.url, &probe.host);
                            oob_probe = Some(probe);
                            filled
                        }
                        Err(e) => {
                            v.abort(&format!("no out-of-band payload: {e}"));
                            continue;
                        }
                    }
                } else {
                    value.clone()
                };
                av::points::inject(raw, pt, &value, !proof.raw)
            }
            Send::Original => match point.as_ref() {
                Some(pt) => av::points::inject(raw, pt, &original, !proof.raw),
                None => raw.to_vec(),
            },
            Send::Resend => raw.to_vec(),
            Send::Sibling { name } => crate::scan_verify::sibling_request(raw, name),
        };
        let timeout = p.timeout_ms.map(Duration::from_millis);
        let a = match sender
            .send(ctl, target, &req, finding, &p.note, timeout)
            .await
        {
            Ok(a) => a,
            Err(why) => {
                v.abort(&why);
                continue;
            }
        };
        flows.extend(a.flow_id);
        if a.refused {
            v.abort("refused: the request is out of scope now");
            continue;
        }
        let callback = match (&oob_probe, oast.as_ref()) {
            (Some(probe), Some(o)) => Some(wait_callback(o.as_ref(), probe, ctl).await),
            _ => None,
        };
        if a.flow.response.is_some() {
            let resp = crate::active::response_from_flow(&a.flow, &engine.decode_limits());
            let s = av::rule::seen(&resp);
            let obs = Obs {
                status: s.status,
                head: s.head.as_bytes(),
                body: &resp.body,
                elapsed_ms: s.elapsed_ms,
                callback,
                ..Obs::default()
            };
            v.record(p.id, &obs);
        } else {
            let m = a.flow.error.clone().unwrap_or_else(|| "no response".into());
            let timed_out = m.contains("[timeout]");
            let obs = Obs {
                error: (!timed_out).then_some(m.as_str()),
                timed_out,
                callback,
                ..Obs::default()
            };
            v.record(p.id, &obs);
        }
    }
    let out = v.outcome().cloned().ok_or("the verifier did not finish")?;
    let outcome = match out.verdict {
        Verdict::Confirmed => VerifyOutcome::Confirmed,
        Verdict::Reproduced => VerifyOutcome::Reproduced,
        Verdict::Inconclusive => VerifyOutcome::Inconclusive,
        // A retest that no longer sees it says so; whether it was fixed or
        // never real is the person's call.
        Verdict::Refuted => VerifyOutcome::NotReproduced,
    };
    Ok(Judged {
        outcome,
        verifier: format!("retest:{}", out.verifier),
        note: out.note,
        flows,
    })
}

/// Poll a fresh probe until it calls back or [`OOB_WAIT`] passes.
async fn wait_callback(
    oast: &dyn oxytalon_oast::Oast,
    probe: &oxytalon_oast::Probe,
    ctl: &tokio::sync::watch::Receiver<Control>,
) -> bool {
    let until = Instant::now() + OOB_WAIT;
    loop {
        if let Ok(hits) = oast.poll(probe).await
            && !hits.is_empty()
        {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            _ = cancelled(ctl.clone()) => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_evidence_keeps_its_prefix() {
        assert_eq!(
            needle("AKIA1234...[redacted, 20 chars]").as_deref(),
            Some("AKIA1234")
        );
        assert_eq!(needle("ab...[redacted, 40 chars]"), None);
        assert_eq!(
            needle("  Server: nginx/1.2  ").as_deref(),
            Some("Server: nginx/1.2")
        );
        assert_eq!(needle(""), None);
    }

    #[test]
    fn only_reading_methods_are_safe() {
        for m in ["GET", "head", "OPTIONS"] {
            assert!(safe_method(m), "{m}");
        }
        for m in ["POST", "PUT", "DELETE", "PATCH"] {
            assert!(!safe_method(m), "{m}");
        }
    }

    #[test]
    fn out_of_band_values_get_a_url_or_a_host() {
        let url = "http://abc.oast.test";
        let host = "abc.oast.test";
        assert_eq!(
            fill_oob("curl {oob}", url, host),
            "curl http://abc.oast.test"
        );
        assert_eq!(
            fill_oob("${jndi:ldap://{oob}/a}", url, host),
            "${jndi:ldap://abc.oast.test/a}"
        );
        assert_eq!(fill_oob("x@{oob}", url, host), "x@abc.oast.test");
        assert_eq!(fill_oob("none", url, host), "none");
    }

    #[test]
    fn points_are_found_by_their_label() {
        let raw = b"GET /a?id=7&q=x HTTP/1.1\r\nHost: h\r\nUser-Agent: ua\r\nCookie: s=1\r\n\r\n";
        assert_eq!(point_for(raw, "query:id").unwrap().value, "7");
        assert_eq!(point_for(raw, "header:User-Agent").unwrap().value, "ua");
        assert_eq!(point_for(raw, "cookie:s").unwrap().value, "1");
        assert!(point_for(raw, "query:missing").is_none());
    }
}
