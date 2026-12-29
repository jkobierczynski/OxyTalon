//! The `api_undocumented` job (B1): a bounded probe for endpoints a stored
//! API model does not document.
//!
//! The candidates come from the model ([`oxytalon_apimodel::undocumented`]):
//! other methods on documented paths, version siblings, the description's
//! nouns with common actions, format suffixes and old description
//! documents. The job first asks for two random names under the server's
//! base path to learn the host's not-found answers, then sends each
//! candidate once and judges it with `oxytalon_compare::notfound` (the
//! fingerprints content discovery and the active scanner share):
//!
//! - `absent`: 404, 405, 410 or 501, or alike to a not-found answer;
//! - `exists`: a success (2xx) not alike to a not-found one;
//! - `redirect`: a redirect (3xx) not alike to a not-found one. Not followed
//!   and raises nothing: a trailing-slash or login redirect says little about
//!   whether an endpoint is there. Its `Location` is kept for a person;
//! - `protected`: 401, 403 or 407 (there, but not for this identity);
//! - `other`: anything else (a 400 or a 5xx), kept for a person to read.
//!
//! Three or more successes whose bodies are alike are taken for a catch-all
//! the fingerprints missed (`lookalike`) and raise nothing. Every other
//! success raises `api/undocumented-endpoint` (Medium when the documented
//! siblings need authentication and the probe carried none), or, for a
//! description document, `api/exposed-description`. `OPTIONS` answers are
//! read for their `Allow` header and never raise a finding of their own.
//!
//! A Send-class job: audited `api_undocumented.start`, gated by the `api`
//! module, unsafe methods only with `include_unsafe`, every send through the
//! scope-checked connector, the agent budget counting its requests.

use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_apimodel::Api;
use oxytalon_apimodel::undocumented::{self, Candidate, CandidateKind};
use oxytalon_compare::{Masker, notfound};
use oxytalon_model::{
    Confidence, Dedup, Error, Evidence, Issue, Location as EvLocation, Origin, Severity, Taxonomy,
};
use oxytalon_replay::{SendOptions, Target};
use oxytalon_store::{FindingFlow, FlowSource, JobProgress, JobRecord, JobResult, now_ms};
use serde::Deserialize;

use crate::apis::{MODULE, base_of, endpoint_issue, first_segment};
use crate::crawl::{header_value, response_parts};
use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::session::{SessionSel, SessionUse};
use crate::{Engine, EventKind};

const KIND: &str = "api_undocumented";
/// Flows are tagged like content discovery's, so coverage reads them as a
/// tool's probes and the unmatched list leaves them out by default.
const COMPONENT: &str = "discover";
const DEFAULT_RATE: f64 = 10.0;
const DEFAULT_MAX_REQUESTS: u64 = 500;
/// The hard cap on requests one job sends.
pub const MAX_REQUESTS: u64 = 5_000;
const DEFAULT_TIMEOUT_MS: u64 = 15_000;
/// Random names asked for to learn the not-found answers.
const NOT_FOUND_PROBES: u64 = 2;
/// Alike successes at or above which they are a catch-all.
const LOOKALIKE_GROUP: usize = 3;
/// Rows of the summary's found list.
const MAX_LISTED: usize = 500;

/// `StartApiUndocumented`'s JSON request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiUndocumentedReq {
    pub api: i64,
    /// The server to probe (a base URL); empty: the model's first server
    /// with a host.
    pub server: String,
    /// Candidate kinds (`method`, `version`, `action`, `suffix`,
    /// `description`); empty: all.
    pub kinds: Vec<String>,
    /// Also `POST`, `PUT`, `PATCH` and `DELETE` on documented paths.
    pub include_unsafe: bool,
    pub rate: f64,
    pub max_requests: u64,
    pub timeout_ms: u64,
    pub max_duration_ms: u64,
    pub session_profile: Option<String>,
    /// Plan and describe only.
    pub dry_run: bool,
}

/// What to probe.
#[derive(Debug, Clone, Default)]
pub struct ApiUndocumentedSpec {
    pub api: i64,
    pub server: String,
    pub kinds: Vec<CandidateKind>,
    pub include_unsafe: bool,
    pub rate: f64,
    pub max_requests: u64,
    pub timeout_ms: u64,
    pub max_duration_ms: u64,
    pub session: Option<SessionSel>,
}

impl ApiUndocumentedReq {
    /// The spec, with kinds checked by name.
    pub fn into_spec(self) -> Result<ApiUndocumentedSpec, Error> {
        let kinds = self
            .kinds
            .iter()
            .map(|k| {
                CandidateKind::parse(k).ok_or_else(|| {
                    Error::invalid(format!(
                        "unknown candidate kind {k:?} (method, version, action, suffix, description)"
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ApiUndocumentedSpec {
            api: self.api,
            server: self.server,
            kinds,
            include_unsafe: self.include_unsafe,
            rate: self.rate,
            max_requests: self.max_requests,
            timeout_ms: self.timeout_ms,
            max_duration_ms: self.max_duration_ms,
            session: self
                .session_profile
                .filter(|p| !p.trim().is_empty())
                .map(SessionSel::named),
        })
    }
}

impl ApiUndocumentedSpec {
    fn rate(&self) -> f64 {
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

    /// The most requests the job sends (its cost for the agent budget).
    fn budget(&self, plan: &Plan) -> u64 {
        (plan.candidates.len() as u64 + NOT_FOUND_PROBES).min(self.cap())
    }
}

/// The resolved plan.
struct Plan {
    api: Api,
    base_url: String,
    base_path: String,
    target: Target,
    candidates: Vec<Candidate>,
}

impl Plan {
    fn config(&self, spec: &ApiUndocumentedSpec) -> serde_json::Value {
        let mut by_kind = serde_json::Map::new();
        for k in CandidateKind::ALL {
            let n = self.candidates.iter().filter(|c| c.kind == k).count();
            if n > 0 {
                by_kind.insert(k.as_str().into(), n.into());
            }
        }
        let unsafe_listed: Vec<String> = self
            .candidates
            .iter()
            .filter(|c| !c.safe)
            .take(50)
            .map(|c| format!("{} {}", c.method, c.path))
            .collect();
        serde_json::json!({
            "api": spec.api,
            "server": self.base_url,
            "candidates": self.candidates.len(),
            "by_kind": by_kind,
            "include_unsafe": spec.include_unsafe,
            "unsafe": unsafe_listed,
            "rate_per_s": spec.rate(),
            "max_requests": spec.budget(self),
            "session": spec.session.as_ref().map(|s| s.profile.clone()),
        })
    }

    fn describe(&self, spec: &ApiUndocumentedSpec) -> String {
        let unsafe_n = self.candidates.iter().filter(|c| !c.safe).count();
        let mut s = format!(
            "probe {} for endpoints API {} does not document: {} candidates, at most {} requests",
            self.base_url,
            spec.api,
            self.candidates.len(),
            spec.budget(self),
        );
        if unsafe_n > 0 {
            s.push_str(&format!(
                "; OPT-IN to {unsafe_n} unsafe method requests (POST, PUT, PATCH, DELETE)"
            ));
        }
        s
    }
}

impl Engine {
    fn plan_api_undocumented(&self, spec: &ApiUndocumentedSpec) -> Result<Plan, Error> {
        self.require_module(MODULE)?;
        let api = self.api_model(spec.api)?;
        let base_url = if spec.server.trim().is_empty() {
            self.api_base_urls(spec.api)?.remove(0)
        } else {
            spec.server.trim().to_string()
        };
        let target = Target::from_url(&base_url)?;
        let base_path = base_url
            .split_once("://")
            .and_then(|(_, rest)| rest.find('/').map(|i| &rest[i..]))
            .unwrap_or("")
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .trim_end_matches('/')
            .to_string();
        let candidates = undocumented::candidates(
            &api,
            &base_path,
            &undocumented::Options {
                kinds: spec.kinds.clone(),
                include_unsafe: spec.include_unsafe,
                max: 0,
            },
        );
        if candidates.is_empty() {
            return Err(Error::invalid(format!(
                "API {} gives no candidates to try (no HTTP operations?)",
                spec.api
            )));
        }
        Ok(Plan {
            api,
            base_url,
            base_path,
            target,
            candidates,
        })
    }

    /// Start probing for undocumented endpoints.
    pub fn start_api_undocumented(
        self: &Arc<Self>,
        actor: &Origin,
        spec: ApiUndocumentedSpec,
    ) -> Result<JobRecord, Error> {
        let plan = self.plan_api_undocumented(&spec)?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let total = spec.budget(&plan);
        let config = plan.config(&spec);
        let job = self.store().create_job(
            actor,
            KIND,
            &plan.base_url,
            &[],
            &config,
            total,
            "api_undocumented.start",
            &config,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, KIND, &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run(engine, id, spec, plan, session, live, rx).await;
        });
        Ok(job)
    }

    /// What [`Self::start_api_undocumented`] would start, without sending
    /// or storing anything: id 0, state `preview`; the config lists the
    /// unsafe requests by name.
    pub fn preview_api_undocumented(
        &self,
        actor: &Origin,
        spec: &ApiUndocumentedSpec,
    ) -> Result<JobRecord, Error> {
        let plan = self.plan_api_undocumented(spec)?;
        let mut config = plan.config(spec);
        config["candidate_list"] = serde_json::to_value(
            plan.candidates
                .iter()
                .take(MAX_LISTED)
                .map(|c| format!("{} {} ({})", c.method, c.path, c.kind.as_str()))
                .collect::<Vec<_>>(),
        )
        .unwrap_or_default();
        Ok(JobRecord {
            id: 0,
            kind: KIND.into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: plan.base_url.clone(),
            request_len: 0,
            request: Vec::new(),
            config,
            total: spec.budget(&plan),
            sent: 0,
            refused: 0,
            errors: 0,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            message: Some(plan.describe(spec)),
            summary: None,
        })
    }

    /// The most requests a probe sends (its cost for the agent budget).
    pub(crate) fn api_undocumented_planned(
        &self,
        spec: &ApiUndocumentedSpec,
    ) -> Result<u64, Error> {
        let plan = self.plan_api_undocumented(spec)?;
        Ok(spec.budget(&plan))
    }
}

/// How one answer was judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Absent,
    Exists,
    Redirect,
    Protected,
    Other,
    Lookalike,
}

impl Verdict {
    fn as_str(self) -> &'static str {
        match self {
            Verdict::Absent => "absent",
            Verdict::Exists => "exists",
            Verdict::Redirect => "redirect",
            Verdict::Protected => "protected",
            Verdict::Other => "other",
            Verdict::Lookalike => "lookalike",
        }
    }
}

/// One not-found answer, as compared.
struct Print {
    status: u16,
    location: String,
    body: String,
}

/// An answer reduced to what judging needs.
struct Answer {
    status: u16,
    location: String,
    /// The `Location` header as sent, for a person to read.
    redirect_to: String,
    allow: String,
    body: String,
}

fn answer(
    flow: &oxytalon_model::NewFlow,
    limits: &oxytalon_http::DecodeLimits,
    masker: &Masker,
    path: &str,
) -> Answer {
    let (status, _ct, body) = response_parts(flow, limits);
    let head = flow
        .response
        .as_ref()
        .map(|r| r.head.as_slice())
        .unwrap_or(&[]);
    let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    let location = header_value(head, "location");
    Answer {
        status,
        location: notfound::norm_location(&location, path, name),
        redirect_to: location,
        allow: header_value(head, "allow"),
        body: notfound::mask_body(masker, &body, &notfound::target_names(path)),
    }
}

fn judge(method: &str, a: &Answer, prints: &[Print]) -> Verdict {
    // A HEAD answer has no body to compare: the not-found answers (asked
    // for with GET) are judged by their status alone.
    let head = method.eq_ignore_ascii_case("HEAD");
    match a.status {
        0 => Verdict::Other,
        404 | 405 | 410 | 501 => Verdict::Absent,
        401 | 403 | 407 => Verdict::Protected,
        s => {
            let like_not_found = prints.iter().any(|p| {
                p.status == s
                    && if (300..400).contains(&s) {
                        p.location == a.location
                    } else if head {
                        true
                    } else {
                        notfound::alike(&p.body, &a.body)
                    }
            });
            if like_not_found {
                Verdict::Absent
            } else if (200..300).contains(&s) {
                Verdict::Exists
            } else if (300..400).contains(&s) {
                Verdict::Redirect
            } else {
                Verdict::Other
            }
        }
    }
}

/// The raw HTTP/1.1 request for one candidate.
fn raw_request(method: &str, path: &str, target: &Target) -> Vec<u8> {
    let body = if matches!(method, "POST" | "PUT" | "PATCH") {
        "Content-Length: 0\r\n"
    } else {
        ""
    };
    format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: application/json, */*\r\nAccept-Encoding: gzip, deflate\r\n{body}Connection: close\r\n\r\n",
        target.authority(),
        oxytalon_crawl::USER_AGENT,
    )
    .into_bytes()
}

fn random_name() -> String {
    let b: [u8; 8] = rand::random();
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("oxytalon-{hex}")
}

/// A probe that was sent and judged.
struct Done {
    candidate: Candidate,
    flow_id: Option<i64>,
    answer: Answer,
    verdict: Verdict,
    seq: u64,
}

#[allow(clippy::too_many_arguments)]
async fn run(
    engine: Arc<Engine>,
    id: i64,
    spec: ApiUndocumentedSpec,
    plan: Plan,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    mut ctl: tokio::sync::watch::Receiver<Control>,
) {
    let budget = spec.budget(&plan);
    let t = Tracker {
        engine: engine.clone(),
        id,
        kind: KIND,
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

    let mut opts = SendOptions::new(live.actor.clone());
    opts.timeout = Duration::from_millis(if spec.timeout_ms == 0 {
        DEFAULT_TIMEOUT_MS
    } else {
        spec.timeout_ms
    });
    let limits = engine.decode_limits();
    let masker = Masker::new(true, &[], &[]).expect("the default masker compiles");
    let min_interval = Duration::from_secs_f64(1.0 / spec.rate().max(0.001));
    let deadline = (spec.max_duration_ms > 0)
        .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms));
    let target = plan.target.clone();

    // Not-found probes first, then the candidates.
    let mut queue: Vec<(Option<Candidate>, String, String)> = (0..NOT_FOUND_PROBES)
        .map(|i| {
            let path = if i == 0 {
                format!("{}/{}", plan.base_path, random_name())
            } else {
                format!(
                    "{}/{}/{}.json",
                    plan.base_path,
                    random_name(),
                    random_name()
                )
            };
            (None, "GET".to_string(), path)
        })
        .collect();
    queue.extend(
        plan.candidates
            .iter()
            .map(|c| (Some(c.clone()), c.method.clone(), c.path.clone())),
    );

    let (mut sent, mut refused, mut errors) = (0u64, 0u64, 0u64);
    let mut was_cancelled = false;
    let mut last_send = Instant::now() - min_interval;
    let mut prints: Vec<Print> = Vec::new();
    let mut done: Vec<Done> = Vec::new();

    for (seq, (candidate, method, path)) in queue.into_iter().enumerate() {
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
        if sent >= budget {
            t.request_stop(format!("request budget reached ({budget})"));
            break;
        }
        let wait = min_interval.saturating_sub(last_send.elapsed());
        if !wait.is_zero() {
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = cancelled(ctl.clone()) => { was_cancelled = true; break; }
            }
        }
        if !engine.team_turn(&ctl).await {
            was_cancelled = true;
            break;
        }
        last_send = Instant::now();

        let raw = raw_request(&method, &path, &target);
        let result = match &session {
            Some(u) => engine
                .session_send(u, &live.actor, &target, &raw, &opts, true)
                .await
                .map(|s| s.sent),
            None => oxytalon_replay::send(engine.connector(), &target, &raw, &opts).await,
        };
        sent += 1;
        let s = match result {
            Ok(s) => s,
            Err(e) => {
                errors += 1;
                t.request_stop(format!("could not send a probe: {}", e.message));
                break;
            }
        };
        let label = match &candidate {
            Some(c) => format!("undocumented {}: {method} {path}", c.kind.as_str()),
            None => "undocumented: not-found probe".to_string(),
        };
        let flow_id = engine
            .store_flow_as(
                &s.flow,
                FlowSource {
                    component: COMPONENT.into(),
                    job_id: Some(id),
                    identity: spec.session.as_ref().map(|s| s.profile.clone()),
                    test: Some(label.chars().take(200).collect()),
                    person: None,
                },
            )
            .map_err(|e| tracing::warn!(job = id, "api_undocumented: flow not stored: {e}"))
            .ok();
        if s.refusal.is_some() {
            // The server's host is out of scope: nothing else can be sent.
            refused += 1;
            t.request_stop("out of scope".into());
            break;
        }
        if s.flow.response.is_none() {
            errors += 1;
        }
        let a = answer(&s.flow, &limits, &masker, &path);
        match candidate {
            None => {
                if a.status != 0 && a.status != 404 {
                    prints.push(Print {
                        status: a.status,
                        location: a.location,
                        body: a.body,
                    });
                }
            }
            Some(c) => {
                let verdict = judge(&c.method, &a, &prints);
                done.push(Done {
                    candidate: c,
                    flow_id,
                    answer: a,
                    verdict,
                    seq: seq as u64,
                });
            }
        }
        {
            let mut p = t.lock();
            p.sent = sent;
            p.refused = refused;
            p.errors = errors;
        }
        t.flush(false);
    }

    // A catch-all the not-found probes missed: alike successes.
    let exists: Vec<usize> = (0..done.len())
        .filter(|&i| done[i].verdict == Verdict::Exists && done[i].candidate.method != "OPTIONS")
        .collect();
    let bodies: Vec<String> = exists
        .iter()
        .map(|&i| done[i].answer.body.clone())
        .collect();
    for g in notfound::groups(&bodies) {
        if g.len() >= LOOKALIKE_GROUP {
            for k in g {
                done[exists[k]].verdict = Verdict::Lookalike;
            }
        }
    }

    let mut new_findings = 0u64;
    let mut counts = std::collections::BTreeMap::<&str, u64>::new();
    let mut found = Vec::new();
    for d in &done {
        *counts.entry(d.verdict.as_str()).or_default() += 1;
        let c = &d.candidate;
        let allow_undocumented = if c.method == "OPTIONS" {
            allow_undocumented(&plan.api, &d.answer.allow, &c.path)
        } else {
            Vec::new()
        };
        let _ = engine.store().insert_job_result(&JobResult {
            job_id: id,
            seq: d.seq,
            flow_id: d.flow_id,
            payloads: vec![Some(format!("{} {}", c.method, c.path))],
            status: (d.answer.status != 0).then_some(d.answer.status),
            length: None,
            time_ms: None,
            words: None,
            lines: None,
            matches: Vec::new(),
            anomalies: Vec::new(),
            error: None,
            refused: false,
            extra: Some(serde_json::json!({
                "kind": c.kind.as_str(),
                "method": c.method,
                "path": c.path,
                "from": c.from,
                "verdict": d.verdict.as_str(),
                "location": (d.verdict == Verdict::Redirect).then_some(&d.answer.redirect_to),
                "allow": (!d.answer.allow.is_empty()).then_some(&d.answer.allow),
                "allow_undocumented": allow_undocumented,
            })),
            outcome: None,
        });
        let raises = d.verdict == Verdict::Exists && c.method != "OPTIONS";
        if matches!(
            d.verdict,
            Verdict::Exists | Verdict::Redirect | Verdict::Protected
        ) && found.len() < MAX_LISTED
        {
            found.push(serde_json::json!({
                "method": c.method,
                "path": c.path,
                "kind": c.kind.as_str(),
                "status": d.answer.status,
                "verdict": d.verdict.as_str(),
                "location": (d.verdict == Verdict::Redirect).then_some(&d.answer.redirect_to),
                "flow": d.flow_id,
            }));
        }
        if raises && let Some(fid) = d.flow_id {
            new_findings += record(
                &engine,
                &live.actor,
                &spec,
                &plan,
                d,
                fid,
                session.is_some(),
            );
        }
    }

    {
        let mut p = t.lock();
        p.sent = sent;
        p.refused = refused;
        p.errors = errors;
        p.summary = Some(serde_json::json!({
            "server": plan.base_url,
            "candidates": plan.candidates.len(),
            "probed": done.len(),
            "not_found_answers": prints.len(),
            "verdicts": counts,
            "new_findings": new_findings,
            "found": found,
        }));
    }
    t.finish(&live, was_cancelled, None);
}

/// Methods an `OPTIONS` answer's `Allow` header lists that the model does
/// not document on that path.
fn allow_undocumented(api: &Api, allow: &str, path: &str) -> Vec<String> {
    let router = api.router();
    allow
        .split(',')
        .map(|m| m.trim().to_ascii_uppercase())
        .filter(|m| !m.is_empty() && m != "OPTIONS" && m != "HEAD")
        .filter(|m| {
            !matches!(
                router.route(m, path),
                oxytalon_apimodel::Match::Operation { .. }
            )
        })
        .collect()
}

/// Raise the finding for one success; the number of new findings.
fn record(
    engine: &Arc<Engine>,
    actor: &Origin,
    spec: &ApiUndocumentedSpec,
    plan: &Plan,
    d: &Done,
    flow_id: i64,
    with_session: bool,
) -> u64 {
    let c = &d.candidate;
    let (path, issue) = if c.kind == CandidateKind::Description {
        (
            c.path.clone(),
            description_issue(flow_id, spec.api, &c.path),
        )
    } else {
        let route = oxytalon_apimodel::infer_route(&c.path);
        let base = base_of(&plan.api, &c.path);
        let seg = first_segment(&route, &base);
        let sibling_auth = plan
            .api
            .operations
            .iter()
            .any(|o| o.security.requires_auth() && first_segment(&o.path, "") == seg);
        // A probe sent with a session profile carried credentials.
        let open = sibling_auth && !with_session;
        (
            route.clone(),
            endpoint_issue(flow_id, spec.api, &c.method, &route, open),
        )
    };
    let ff = FindingFlow {
        id: flow_id,
        scheme: plan.target.scheme,
        host: &plan.target.host,
        port: plan.target.port,
        path: &path,
        started_ms: now_ms(),
    };
    let mut new = 0;
    match engine
        .store()
        .record_api_issues(&ff, std::slice::from_ref(&issue), actor)
    {
        Ok(recorded) => {
            for r in recorded {
                if r.new {
                    new += 1;
                }
                if r.new || r.reopened {
                    engine.publish(
                        actor,
                        EventKind::FindingRaised {
                            id: r.finding_id,
                            check_id: issue.check_id.clone(),
                            title: crate::cut(issue.title.clone()),
                            severity: issue.severity.as_str().to_string(),
                            host: crate::cut(plan.target.host.clone()),
                            flow_id,
                            reopened: r.reopened,
                        },
                    );
                }
            }
        }
        Err(e) => tracing::warn!("api_undocumented: could not record a finding: {e}"),
    }
    new
}

fn description_issue(flow_id: i64, api_id: i64, path: &str) -> Issue {
    Issue {
        check_id: "api/exposed-description".into(),
        title: "API description document served".into(),
        severity: Severity::Info,
        confidence: Confidence::Medium,
        dedup: Dedup::Path,
        param: None,
        description: format!(
            "GET {path} answered with a success status on a host of API {api_id}. It is a usual \
             place for an API description (OpenAPI, Swagger or GraphQL). An old or internal \
             description can list endpoints and parameters the current one leaves out; compare \
             it with the stored model."
        ),
        remediation: "Serve API descriptions only where they are meant to be public, and \
                      remove old versions."
            .into(),
        evidence: Evidence {
            flow_id: Some(flow_id),
            location: EvLocation::Url,
            start: None,
            end: None,
            excerpt: format!("GET {path}"),
        },
        taxonomy: Taxonomy {
            cwe: Some(200),
            references: vec![
                "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/".into(),
            ],
            ..Default::default()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(status: u16, body: &str) -> Answer {
        Answer {
            status,
            location: String::new(),
            redirect_to: String::new(),
            allow: String::new(),
            body: body.into(),
        }
    }

    #[test]
    fn answers_are_judged_against_the_not_found_prints() {
        let prints = vec![Print {
            status: 200,
            location: String::new(),
            body: "<html>Sorry, no such page ⟪name⟫</html>".into(),
        }];
        assert_eq!(judge("GET", &a(404, ""), &prints), Verdict::Absent);
        assert_eq!(judge("GET", &a(405, ""), &prints), Verdict::Absent);
        assert_eq!(judge("GET", &a(403, ""), &prints), Verdict::Protected);
        assert_eq!(
            judge(
                "GET",
                &a(200, "<html>Sorry, no such page ⟪name⟫</html>"),
                &prints
            ),
            Verdict::Absent
        );
        assert_eq!(
            judge("GET", &a(200, "{\"items\":[1,2,3],\"total\":3}"), &prints),
            Verdict::Exists
        );
        // A redirect (say, to the same path with a trailing slash) is not
        // taken for an endpoint.
        assert_eq!(judge("GET", &a(301, ""), &prints), Verdict::Redirect);
        assert_eq!(judge("GET", &a(302, ""), &prints), Verdict::Redirect);
        assert_eq!(judge("GET", &a(500, "boom"), &prints), Verdict::Other);
        assert_eq!(judge("GET", &a(0, ""), &prints), Verdict::Other);
        // A HEAD answer has no body: a catch-all's status is enough.
        assert_eq!(judge("HEAD", &a(200, ""), &prints), Verdict::Absent);
    }

    #[test]
    fn requests_name_the_host_and_a_length_for_bodies() {
        let t = Target::from_url("https://api.test:8443/v1/").unwrap();
        let r = String::from_utf8(raw_request("DELETE", "/v1/pets/1", &t)).unwrap();
        assert!(r.starts_with("DELETE /v1/pets/1 HTTP/1.1\r\nHost: api.test:8443\r\n"));
        assert!(!r.contains("Content-Length"));
        let r = String::from_utf8(raw_request("PUT", "/v1/pets/1", &t)).unwrap();
        assert!(r.contains("Content-Length: 0\r\n"));
        assert!(r.ends_with("\r\n\r\n"));
    }

    #[test]
    fn kinds_are_checked_by_name() {
        let req = ApiUndocumentedReq {
            kinds: vec!["nope".into()],
            ..Default::default()
        };
        assert!(req.into_spec().is_err());
        let req: ApiUndocumentedReq =
            serde_json::from_str(r#"{"api":1,"kinds":["suffix"],"session_profile":"alice"}"#)
                .unwrap();
        let spec = req.into_spec().unwrap();
        assert_eq!(spec.kinds, vec![CandidateKind::Suffix]);
        assert_eq!(spec.session.unwrap().profile, "alice");
    }
}
