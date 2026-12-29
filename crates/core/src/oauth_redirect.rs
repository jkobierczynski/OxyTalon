//! The `oauth_redirect` job (P6): the Auth workbench's one sending part.
//!
//! It drives [`oxytalon_auth::redirect::RedirectScan`]. For a captured OAuth
//! authorization request it builds a set of `redirect_uri` bypass candidates
//! (a different host, suffix/prefix confusion, a subdomain, `userinfo@`, a
//! backslash, an encoded slash, a scheme downgrade, …) and sends each as a
//! GET to the authorization endpoint through the scope-checked connector. It
//! judges from the server's response whether the candidate was honoured (the
//! server redirected the `code`/token to a non-registered host — an
//! account-takeover primitive), merely reflected, or rejected. Accepted
//! candidates become findings (source `auth`, check `auth/redirect-uri/<name>`,
//! CWE-601).
//!
//! The attacker host is only a marker: the scan never needs it to be
//! reachable, because acceptance is judged from the authorization server's own
//! response, not from a callback.
//!
//! A Send-class job: audited `oauth_redirect.start`, gated by the `auth`
//! module, the agent budget counts its probe count. Nothing is signed; the
//! only state it keeps is the flows, job results and findings every job keeps.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_auth::oauth::{AuthRequest, Severity as OauthSeverity};
use oxytalon_auth::redirect::{self, Mutation, Observation, Outcome, RedirectScan, Step, Verdict};
use oxytalon_model::{
    Confidence, Dedup, Error, Evidence, Issue, Location as EvLocation, Origin, Severity, Taxonomy,
};
use oxytalon_replay::{SendOptions, Target};
use oxytalon_store::{FindingFlow, FlowSource, JobProgress, JobRecord, JobResult, now_ms};

use crate::Engine;
use crate::crawl::{header_value, response_parts};
use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::session::{SessionSel, SessionUse};

const MODULE: &str = "auth";
const COMPONENT: &str = "auth";
const DEFAULT_RATE: f64 = 10.0;
const DEFAULT_MAX_REQUESTS: u64 = 200;
/// The hard cap on probes a single scan may send.
pub const MAX_REQUESTS: u64 = 2_000;
const DEFAULT_TIMEOUT_MS: u64 = 15_000;
/// Body kept per probe, for the reflected/error classification.
const BODY_CAP: usize = 64 * 1024;

/// What to scan: a captured authorization request and an attacker marker host.
#[derive(Debug, Clone)]
pub struct OauthRedirectSpec {
    /// The captured authorization request: a full URL (the endpoint plus its
    /// query, including the registered `redirect_uri`), or just the endpoint
    /// when [`Self::params`] carries the query.
    pub authorize_url: String,
    /// Explicit authorization-request parameters, when not in the URL.
    pub params: Vec<(String, String)>,
    /// The registered `redirect_uri` to mutate, when the request carries none.
    pub redirect_uri: Option<String>,
    /// A host the analyst controls, used to build the bypass candidates.
    pub attacker_host: String,
    pub rate: f64,
    pub max_requests: u64,
    pub timeout_ms: u64,
    pub max_duration_ms: u64,
    pub session: Option<SessionSel>,
}

impl Default for OauthRedirectSpec {
    fn default() -> Self {
        OauthRedirectSpec {
            authorize_url: String::new(),
            params: Vec::new(),
            redirect_uri: None,
            attacker_host: String::new(),
            rate: DEFAULT_RATE,
            max_requests: DEFAULT_MAX_REQUESTS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_duration_ms: 0,
            session: None,
        }
    }
}

impl OauthRedirectSpec {
    fn validate(&self) -> Result<(), Error> {
        if self.attacker_host.trim().is_empty() {
            return Err(Error::invalid(
                "give an attacker host (a marker domain you control), e.g. evil.example",
            ));
        }
        if self.authorize_url.trim().is_empty() && self.params.is_empty() {
            return Err(Error::invalid(
                "give the authorization request: a URL, or params with the endpoint URL",
            ));
        }
        Ok(())
    }

    fn effective_rate(&self) -> f64 {
        if self.rate <= 0.0 {
            DEFAULT_RATE
        } else {
            self.rate
        }
    }

    fn config(&self, plan: &Plan) -> serde_json::Value {
        serde_json::json!({
            "endpoint": plan.endpoint,
            "attacker_host": self.attacker_host,
            "registered": plan.registered,
            "candidates": plan.muts.len(),
            "probes": plan.probe_count(),
            "rate_per_s": self.effective_rate(),
            "max_requests": self.budget(plan),
            "session": self.session.as_ref().map(|s| s.profile.clone()),
        })
    }

    fn describe(&self, plan: &Plan) -> String {
        format!(
            "redirect_uri scan of {}: {} bypass candidates against registered {:?}, marker host {}",
            plan.endpoint,
            plan.muts.len(),
            plan.registered,
            self.attacker_host,
        )
    }

    /// The most probes this scan sends (its cost for the agent budget).
    fn budget(&self, plan: &Plan) -> u64 {
        let cap = if self.max_requests == 0 {
            DEFAULT_MAX_REQUESTS
        } else {
            self.max_requests.min(MAX_REQUESTS)
        };
        (plan.probe_count() as u64).min(cap)
    }
}

/// The resolved plan: the endpoint, the base request, the target and the
/// mutation set. Built the same way `RedirectScan` builds its own, so the
/// mutation order matches the probe ids.
struct Plan {
    endpoint: String,
    base: AuthRequest,
    target: Target,
    registered: String,
    muts: Vec<Mutation>,
}

impl Plan {
    fn probe_count(&self) -> usize {
        1 + self.muts.len()
    }
}

impl Engine {
    fn plan_oauth_redirect(&self, spec: &OauthRedirectSpec) -> Result<Plan, Error> {
        spec.validate()?;
        let mut base = if !spec.params.is_empty() {
            AuthRequest::from_params(spec.params.clone())
        } else {
            AuthRequest::from_url(&spec.authorize_url)
        };
        let endpoint = spec
            .authorize_url
            .split(['?', '#'])
            .next()
            .unwrap_or(&spec.authorize_url)
            .trim()
            .to_string();
        if endpoint.is_empty() {
            return Err(Error::invalid(
                "give the authorization endpoint URL (http(s)://host/authorize)",
            ));
        }
        if base.redirect_uri.is_none()
            && let Some(r) = spec.redirect_uri.as_ref().filter(|r| !r.trim().is_empty())
        {
            base.redirect_uri = Some(r.clone());
            base.params.push(("redirect_uri".into(), r.clone()));
        }
        let registered = base.redirect_uri.clone().unwrap_or_default();
        if registered.is_empty() {
            return Err(Error::invalid(
                "no registered redirect_uri: include it in the URL/params or pass redirect_uri",
            ));
        }
        let target = Target::from_url(&endpoint)?;
        let muts = redirect::mutations(&registered, &spec.attacker_host);
        if muts.is_empty() {
            return Err(Error::invalid(format!(
                "the registered redirect_uri {registered:?} has no host to build candidates from"
            )));
        }
        Ok(Plan {
            endpoint,
            base,
            target,
            registered,
            muts,
        })
    }

    /// Start an OAuth `redirect_uri` validation scan.
    pub fn start_oauth_redirect(
        self: &Arc<Self>,
        actor: &Origin,
        spec: OauthRedirectSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module(MODULE)?;
        let plan = self.plan_oauth_redirect(&spec)?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let total = spec.budget(&plan);
        let target_text = plan.endpoint.clone();
        let config = spec.config(&plan);
        let job = self.store().create_job(
            actor,
            "oauth_redirect",
            &target_text,
            &[],
            &config,
            total,
            "oauth_redirect.start",
            &config,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, "oauth_redirect", &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run_oauth_redirect(engine, id, spec, plan, session, live, rx).await;
        });
        Ok(job)
    }

    /// What [`Self::start_oauth_redirect`] would start, without sending or
    /// storing anything: id 0, state `preview`.
    pub fn preview_oauth_redirect(
        &self,
        actor: &Origin,
        spec: &OauthRedirectSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module(MODULE)?;
        let plan = self.plan_oauth_redirect(spec)?;
        Ok(JobRecord {
            id: 0,
            kind: "oauth_redirect".into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: plan.endpoint.clone(),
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
    pub(crate) fn oauth_redirect_planned(&self, spec: &OauthRedirectSpec) -> Result<u64, Error> {
        let plan = self.plan_oauth_redirect(spec)?;
        Ok(spec.budget(&plan))
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_oauth_redirect(
    engine: Arc<Engine>,
    id: i64,
    spec: OauthRedirectSpec,
    plan: Plan,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    mut ctl: tokio::sync::watch::Receiver<Control>,
) {
    let budget = spec.budget(&plan);
    let t = Tracker {
        engine: engine.clone(),
        id,
        kind: "oauth_redirect",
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

    let target = plan.target.clone();
    let mut scan = RedirectScan::new(
        plan.endpoint.clone(),
        plan.base.clone(),
        &spec.attacker_host,
    );

    let (mut sent, mut refused, mut errors) = (0u64, 0u64, 0u64);
    let mut was_cancelled = false;
    let mut last_send = Instant::now() - min_interval;
    let mut flows: HashMap<usize, i64> = HashMap::new();

    loop {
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
        let (pid, url) = match scan.step() {
            Step::Done => break,
            Step::Probe { id, url } => (id, url),
        };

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

        let raw = raw_get(&url, &target);
        let result = match &session {
            Some(u) => engine
                .session_send(u, &live.actor, &target, &raw, &send_opts, true)
                .await
                .map(|s| s.sent),
            None => oxytalon_replay::send(engine.connector(), &target, &raw, &send_opts).await,
        };
        sent += 1;

        let sent_flow = match result {
            Ok(s) => s,
            Err(e) => {
                // The request could not be sent at all; the scan cannot go on.
                errors += 1;
                t.request_stop(format!("could not send a probe: {}", e.message));
                break;
            }
        };

        let candidate = probe_candidate(&plan, pid);
        let label = probe_label(&plan, pid);
        let flow_id = match engine.store_flow_as(
            &sent_flow.flow,
            FlowSource {
                component: COMPONENT.into(),
                job_id: Some(id),
                identity: spec.session.as_ref().map(|s| s.profile.clone()),
                test: Some(label.chars().take(200).collect()),
                person: None,
            },
        ) {
            Ok(fid) => Some(fid),
            Err(e) => {
                tracing::warn!(
                    job = id,
                    "oauth_redirect: could not store a probe flow: {e}"
                );
                None
            }
        };
        if let Some(fid) = flow_id {
            flows.insert(pid, fid);
        }

        if sent_flow.refusal.is_some() {
            // Scope refused the authorization endpoint; nothing was sent, and
            // the scan cannot continue.
            refused += 1;
            t.request_stop("out of scope".into());
            break;
        }

        let obs = observe(&sent_flow.flow, &limits);
        if sent_flow.flow.response.is_none() {
            errors += 1;
        }
        scan.record(pid, &obs);

        let _ = engine.store().insert_job_result(&JobResult {
            job_id: id,
            seq: pid as u64,
            flow_id,
            payloads: vec![Some(candidate)],
            status: (obs.status != 0).then_some(obs.status),
            length: Some(obs.body.len() as u64),
            time_ms: sent_flow.flow.duration_ms,
            words: None,
            lines: None,
            matches: Vec::new(),
            anomalies: Vec::new(),
            error: sent_flow.flow.error.clone(),
            refused: false,
            extra: Some(serde_json::json!({
                "probe": label,
                "location": obs.location,
            })),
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

    // Turn accepted candidates into findings. Outcome k is mutation index k,
    // which is probe id k + 1 (the scan records probes in order).
    let report = scan.report();
    let mut found = 0u64;
    for (k, outcome) in report.outcomes.iter().enumerate() {
        if outcome.verdict != Verdict::Accepted {
            continue;
        }
        found += 1;
        let flow_id = match flows.get(&(k + 1)).copied() {
            Some(f) => f,
            None => continue,
        };
        record_redirect_finding(&engine, &live.actor, &plan, outcome, flow_id);
    }

    {
        let mut p = t.lock();
        p.sent = sent;
        p.refused = refused;
        p.errors = errors;
        p.summary = Some(serde_json::json!({
            "endpoint": plan.endpoint,
            "attacker_host": spec.attacker_host,
            "registered": plan.registered,
            "candidates": plan.muts.len(),
            "probes_sent": sent,
            "accepted": found,
            "baseline": report.baseline,
            "outcomes": report.outcomes,
        }));
    }
    t.finish(&live, was_cancelled, None);
}

/// The raw HTTP/1.1 GET for one authorization URL. The request target is the
/// URL's path and query; the `Host` is the endpoint's authority.
fn raw_get(url: &str, target: &Target) -> Vec<u8> {
    let pu = redirect::parse_url(url);
    let mut rt = if pu.path.is_empty() {
        "/".to_string()
    } else {
        pu.path.clone()
    };
    if let Some(q) = &pu.query {
        rt.push('?');
        rt.push_str(q);
    }
    format!(
        "GET {rt} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nAccept-Encoding: gzip, deflate\r\nConnection: close\r\n\r\n",
        target.authority(),
        oxytalon_crawl::USER_AGENT,
    )
    .into_bytes()
}

/// The `redirect_uri` value a probe carried: the registered value for the
/// baseline (id 0), else the mutation's.
fn probe_candidate(plan: &Plan, pid: usize) -> String {
    if pid == 0 {
        plan.registered.clone()
    } else {
        plan.muts
            .get(pid - 1)
            .map(|m| m.redirect_uri.clone())
            .unwrap_or_default()
    }
}

fn probe_label(plan: &Plan, pid: usize) -> String {
    if pid == 0 {
        "baseline".to_string()
    } else {
        plan.muts
            .get(pid - 1)
            .map(|m| format!("redirect-uri: {}", m.name))
            .unwrap_or_else(|| format!("probe {pid}"))
    }
}

/// Build an [`Observation`] from a sent flow: the status, the `Location`
/// header, and the decoded body (bounded).
fn observe(flow: &oxytalon_model::NewFlow, limits: &oxytalon_http::DecodeLimits) -> Observation {
    let (status, _ct, body) = response_parts(flow, limits);
    let location = flow
        .response
        .as_ref()
        .map(|r| header_value(&r.head, "location"))
        .filter(|l| !l.is_empty());
    let body = String::from_utf8_lossy(&body[..body.len().min(BODY_CAP)]).into_owned();
    Observation {
        status,
        location,
        body,
    }
}

fn record_redirect_finding(
    engine: &Arc<Engine>,
    actor: &Origin,
    plan: &Plan,
    outcome: &Outcome,
    flow_id: i64,
) {
    let pu = redirect::parse_url(&plan.endpoint);
    let path = if pu.path.is_empty() { "/" } else { &pu.path };
    let flow = FindingFlow {
        id: flow_id,
        scheme: plan.target.scheme,
        host: &plan.target.host,
        port: plan.target.port,
        path,
        started_ms: now_ms(),
    };
    let issue = redirect_issue(outcome, flow_id);
    let payload = Some(outcome.mutation.redirect_uri.clone());
    if let Err(e) = engine.store().record_auth_issues(
        &flow,
        std::slice::from_ref(&issue),
        std::slice::from_ref(&payload),
        actor,
    ) {
        tracing::warn!("oauth_redirect: could not record a finding: {e}");
    }
}

fn redirect_issue(o: &Outcome, flow_id: i64) -> Issue {
    let m = &o.mutation;
    Issue {
        check_id: format!("auth/redirect-uri/{}", m.name),
        title: format!("OAuth redirect_uri bypass accepted: {}", m.name),
        severity: severity_of(m.severity),
        confidence: Confidence::High,
        dedup: Dedup::Path,
        param: Some(format!("redirect_uri:{}", m.name)),
        description: format!(
            "The authorization server accepted a crafted `redirect_uri` ({:?}) instead of \
             rejecting it as not matching the one the client registered. {} Evidence: {}.\n\n\
             An authorization server must compare `redirect_uri` against the registered value \
             by exact string match. Honouring a loose match lets an attacker send the \
             authorization `code` (or, in an implicit/hybrid flow, a token) to a host they \
             control, which is a common account-takeover primitive. OxyTalon only sent the \
             authorization request and read the server's response; it did not follow the \
             redirect.",
            m.redirect_uri, m.rationale, o.evidence,
        ),
        remediation: "Validate `redirect_uri` by exact string comparison against the values \
             registered for the client. Do not allow subdomains, path prefixes, extra query or \
             fragment, scheme downgrades, or `userinfo`; register each exact callback URL."
            .to_string(),
        evidence: Evidence {
            flow_id: Some(flow_id),
            location: EvLocation::ResponseHead,
            start: None,
            end: None,
            excerpt: format!("{}: {}", m.redirect_uri, o.evidence),
        },
        taxonomy: Taxonomy {
            zap_alert: None,
            // CWE-601: URL redirection to untrusted site (open redirect).
            cwe: Some(601),
            wasc: None,
            references: vec![
                "https://portswigger.net/web-security/oauth".to_string(),
                "https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2".to_string(),
            ],
        },
    }
}

fn severity_of(s: OauthSeverity) -> Severity {
    match s {
        OauthSeverity::Info => Severity::Info,
        OauthSeverity::Low => Severity::Low,
        OauthSeverity::Medium => Severity::Medium,
        OauthSeverity::High => Severity::High,
    }
}
