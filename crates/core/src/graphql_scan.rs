//! The `graphql_scan` job (C2): bounded checks on a GraphQL endpoint.
//!
//! The schema comes from a stored API model, or the job fetches it with
//! introspection, or (with `recover`) recovers it from the server's field
//! suggestions ([`oxytalon_apimodel::graphql::recover`], every probe
//! carrying a field that cannot exist, so nothing runs). A fetched or
//! recovered schema is stored as an API model through the import path
//! unless `store_schema` is off.
//!
//! Then, each with one fixed size ([`oxytalon_apimodel::graphql::checks`]):
//! query depth on a recursive type, alias overloading, field duplication,
//! directive overloading, introspection over GET and error details. A
//! check whose document was executed raises its finding (source `api`,
//! `api/graphql/...`).
//!
//! The opt-in mutation authorization probe sends each mutation that takes a
//! required `ID` with an id that does not exist, as each identity (the
//! unauthenticated one strips nothing: the job's own requests carry no
//! credentials), and reads "not authorised" versus "not found". An identity
//! that should be denied (the unauthenticated one, or one the saved
//! authorization policy denies) and got "not found" or a result raises
//! `api/graphql/mutation-authz` at Low confidence.
//!
//! A Send-class job: audited `graphql_scan.start`, gated by the `api`
//! module, every send through the scope-checked connector, mutations only
//! with `mutation_authz`, the agent budget counting its requests.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_apimodel::authz::{Expect, UNAUTHENTICATED};
use oxytalon_apimodel::graphql::checks::{self, Check, Doc, MutationProbe, Outcome, Verdict};
use oxytalon_apimodel::graphql::recover::{self, Recover, Step};
use oxytalon_apimodel::graphql::{Schema, from_introspection};
use oxytalon_apimodel::{Api, OpKind};
use oxytalon_model::{
    Confidence, Dedup, Error, Evidence, Issue, Location as EvLocation, Origin, Severity, Taxonomy,
};
use oxytalon_replay::{SendOptions, Target};
use oxytalon_store::{FindingFlow, FlowSource, JobProgress, JobRecord, JobResult, now_ms};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::apis::MODULE;
use crate::crawl::response_parts;
use crate::import::ImportSpec;
use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::session::{SessionSel, SessionUse};
use crate::{Engine, EventKind};

const KIND: &str = "graphql_scan";
const COMPONENT: &str = "graphql";
const DEFAULT_RATE: f64 = 5.0;
const DEFAULT_MAX_REQUESTS: u64 = 1_000;
/// The hard cap on requests one job sends.
pub const MAX_REQUESTS: u64 = 20_000;
const DEFAULT_TIMEOUT_MS: u64 = 15_000;
const DEFAULT_RECOVER: u32 = 300;
const DEFAULT_MUTATIONS: usize = 20;
/// Most mutations one job probes.
pub const MAX_MUTATIONS: usize = 200;
/// Most identities of a mutation probe.
const MAX_IDENTITIES: usize = 8;

/// `StartGraphqlScan`'s JSON request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GraphqlScanReq {
    /// A stored API model with a GraphQL schema (0: none).
    pub api: i64,
    /// The GraphQL endpoint URL; with `api`, replaces the model's.
    pub endpoint: String,
    /// Checks by name (`depth`, `aliases`, `duplication`, `directives`,
    /// `introspection_get`, `error_leak`); empty: all.
    pub checks: Vec<String>,
    /// Recover the schema from field suggestions when introspection is off.
    pub recover: bool,
    /// Requests the recovery may use (default 300).
    pub recover_requests: u32,
    /// Extra candidate names for the recovery.
    pub words: Vec<String>,
    /// Store a fetched or recovered schema as an API model (default on).
    pub store_schema: Option<bool>,
    /// Send each mutation with a required `ID` with a non-existent id, as
    /// each identity.
    pub mutation_authz: bool,
    /// Identities of the mutation probe: session profile names and
    /// `unauthenticated`; empty: `unauthenticated` only.
    pub identities: Vec<String>,
    /// Most mutations probed (default 20).
    pub max_mutations: usize,
    pub rate: f64,
    pub max_requests: u64,
    pub timeout_ms: u64,
    pub max_duration_ms: u64,
    /// The profile the checks are sent with.
    pub session_profile: Option<String>,
    /// Plan and describe only.
    pub dry_run: bool,
}

/// What to scan.
#[derive(Debug, Clone, Default)]
pub struct GraphqlScanSpec {
    pub api: i64,
    pub endpoint: String,
    pub checks: Vec<Check>,
    pub recover: bool,
    pub recover_requests: u32,
    pub words: Vec<String>,
    pub store_schema: bool,
    pub mutation_authz: bool,
    pub identities: Vec<String>,
    pub max_mutations: usize,
    pub rate: f64,
    pub max_requests: u64,
    pub timeout_ms: u64,
    pub max_duration_ms: u64,
    pub session: Option<SessionSel>,
}

impl GraphqlScanReq {
    /// The spec, with checks checked by name.
    pub fn into_spec(self) -> Result<GraphqlScanSpec, Error> {
        let checks = self
            .checks
            .iter()
            .map(|c| {
                Check::parse(c).ok_or_else(|| {
                    Error::invalid(format!(
                        "unknown check {c:?} (depth, aliases, duplication, directives, introspection_get, error_leak)"
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(GraphqlScanSpec {
            api: self.api,
            endpoint: self.endpoint,
            checks,
            recover: self.recover,
            recover_requests: self.recover_requests,
            words: self.words,
            store_schema: self.store_schema.unwrap_or(true),
            mutation_authz: self.mutation_authz,
            identities: self.identities,
            max_mutations: self.max_mutations,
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

impl GraphqlScanSpec {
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

    fn checks(&self) -> Vec<Check> {
        if self.checks.is_empty() {
            Check::ALL.to_vec()
        } else {
            self.checks.clone()
        }
    }

    fn recover_requests(&self) -> u32 {
        if self.recover_requests == 0 {
            DEFAULT_RECOVER
        } else {
            self.recover_requests.min(recover::MAX_REQUESTS)
        }
    }

    fn max_mutations(&self) -> usize {
        if self.max_mutations == 0 {
            DEFAULT_MUTATIONS
        } else {
            self.max_mutations.min(MAX_MUTATIONS)
        }
    }

    fn identities(&self) -> Vec<String> {
        if self.identities.is_empty() {
            vec![UNAUTHENTICATED.to_string()]
        } else {
            let mut out: Vec<String> = Vec::new();
            for i in &self.identities {
                let i = i.trim();
                if !i.is_empty() && !out.iter().any(|o| o == i) {
                    out.push(i.to_string());
                }
            }
            out
        }
    }

    /// The most requests the job sends (its cost for the agent budget).
    fn budget(&self, plan: &Plan) -> u64 {
        let mut n = 1u64; // the baseline
        if plan.schema.is_none() {
            n += 1;
            if self.recover {
                n += self.recover_requests() as u64;
            }
        }
        for c in self.checks() {
            n += match c {
                Check::ErrorLeak => checks::BROKEN_DOCUMENTS.len() as u64,
                Check::Depth if plan.schema.is_some() && plan.depth.is_none() => 0,
                _ => 1,
            };
        }
        if self.mutation_authz {
            let mutations = match &plan.schema {
                Some(_) => plan.mutations.len(),
                None => self.max_mutations(),
            };
            n += (mutations * self.identities().len()) as u64;
        }
        n.min(self.cap())
    }
}

/// The resolved plan.
struct Plan {
    endpoint: String,
    target: Target,
    /// The request target of the endpoint (path and query).
    path: String,
    schema: Option<Schema>,
    depth: Option<Doc>,
    mutations: Vec<MutationProbe>,
    api: Option<Api>,
}

impl Plan {
    fn config(&self, spec: &GraphqlScanSpec) -> Value {
        json!({
            "api": (spec.api > 0).then_some(spec.api),
            "endpoint": self.endpoint,
            "schema": if self.schema.is_some() { "stored" } else if spec.recover { "introspection, else recovery" } else { "introspection" },
            "checks": spec.checks().iter().map(|c| c.as_str()).collect::<Vec<_>>(),
            "recover": spec.recover,
            "recover_requests": spec.recover.then(|| spec.recover_requests()),
            "store_schema": spec.store_schema,
            "mutation_authz": spec.mutation_authz,
            "identities": spec.mutation_authz.then(|| spec.identities()),
            "mutations": self.mutations.iter().map(|m| m.key.clone()).collect::<Vec<_>>(),
            "rate_per_s": spec.rate(),
            "max_requests": spec.budget(self),
            "session": spec.session.as_ref().map(|s| s.profile.clone()),
        })
    }

    fn describe(&self, spec: &GraphqlScanSpec) -> String {
        let mut s = format!(
            "GraphQL checks on {} ({}), at most {} requests",
            self.endpoint,
            spec.checks()
                .iter()
                .map(|c| c.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            spec.budget(self)
        );
        if self.schema.is_none() {
            s.push_str(if spec.recover {
                "; fetches the schema with introspection, else recovers it from suggestions"
            } else {
                "; fetches the schema with introspection"
            });
        }
        if spec.mutation_authz {
            let ids = spec.identities().join(", ");
            if self.schema.is_some() {
                s.push_str(&format!(
                    "; OPT-IN to {} mutation request(s) with a non-existent id as {ids}: {}",
                    self.mutations.len() * spec.identities().len(),
                    self.mutations
                        .iter()
                        .map(|m| m.field.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            } else {
                s.push_str(&format!(
                    "; OPT-IN to up to {} mutation(s) with a non-existent id as {ids} (named once the schema is known)",
                    spec.max_mutations()
                ));
            }
        }
        s
    }
}

/// The endpoint URL of a stored GraphQL model.
fn model_endpoint(engine: &Engine, id: i64, api: &Api) -> Result<String, Error> {
    let path = api
        .operations
        .iter()
        .find(|o| matches!(o.kind, OpKind::Graphql { .. }))
        .map(|o| o.path.clone())
        .unwrap_or_else(|| "/graphql".into());
    let base = engine
        .api_base_urls(id)?
        .into_iter()
        .next()
        .ok_or_else(|| {
            Error::invalid(format!("API {id} names no server; pass the endpoint URL"))
        })?;
    Ok(format!("{}{path}", base.trim_end_matches('/')))
}

fn request_target(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let path = rest.find('/').map_or("/", |i| &rest[i..]);
    path.split('#').next().unwrap_or("/").to_string()
}

impl Engine {
    fn plan_graphql_scan(&self, spec: &GraphqlScanSpec) -> Result<Plan, Error> {
        self.require_module(MODULE)?;
        let (api, schema) = if spec.api > 0 {
            let api = self.api_model(spec.api)?;
            let schema = api.graphql.clone().ok_or_else(|| {
                Error::invalid(format!(
                    "API {} has no GraphQL schema (import an introspection result or SDL, or scan the endpoint without an API)",
                    spec.api
                ))
            })?;
            (Some(api), Some(schema))
        } else {
            (None, None)
        };
        let endpoint = if !spec.endpoint.trim().is_empty() {
            spec.endpoint.trim().to_string()
        } else if let Some(api) = &api {
            model_endpoint(self, spec.api, api)?
        } else {
            return Err(Error::invalid(
                "name the GraphQL endpoint URL or a stored API with a GraphQL schema",
            ));
        };
        let target = Target::from_url(&endpoint)?;
        let identities = spec.identities();
        if identities.len() > MAX_IDENTITIES {
            return Err(Error::invalid(format!(
                "at most {MAX_IDENTITIES} identities"
            )));
        }
        if spec.mutation_authz {
            for i in identities.iter().filter(|i| *i != UNAUTHENTICATED) {
                self.session_use(&SessionSel::named(i.clone()))?;
            }
        }
        let depth = schema.as_ref().and_then(checks::depth_document);
        let mutations = match (&schema, spec.mutation_authz) {
            (Some(s), true) => checks::mutation_probes(s, spec.max_mutations()),
            _ => Vec::new(),
        };
        Ok(Plan {
            path: request_target(&endpoint),
            endpoint,
            target,
            schema,
            depth,
            mutations,
            api,
        })
    }

    /// Start a GraphQL scan.
    pub fn start_graphql_scan(
        self: &Arc<Self>,
        actor: &Origin,
        spec: GraphqlScanSpec,
    ) -> Result<JobRecord, Error> {
        let plan = self.plan_graphql_scan(&spec)?;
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
            &plan.endpoint,
            &[],
            &config,
            total,
            "graphql_scan.start",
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

    /// What [`Self::start_graphql_scan`] would start, without sending or
    /// storing anything: id 0, state `preview`.
    pub fn preview_graphql_scan(
        &self,
        actor: &Origin,
        spec: &GraphqlScanSpec,
    ) -> Result<JobRecord, Error> {
        let plan = self.plan_graphql_scan(spec)?;
        Ok(JobRecord {
            id: 0,
            kind: KIND.into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: plan.endpoint.clone(),
            request_len: 0,
            request: Vec::new(),
            config: plan.config(spec),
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

    /// The most requests a scan sends (its cost for the agent budget).
    pub(crate) fn graphql_scan_planned(&self, spec: &GraphqlScanSpec) -> Result<u64, Error> {
        let plan = self.plan_graphql_scan(spec)?;
        Ok(spec.budget(&plan))
    }
}

/// Who a request is sent as.
#[derive(Clone)]
enum As {
    /// The job's own session profile, if any.
    Job,
    /// A mutation-probe identity.
    Identity(String),
}

/// One answer.
struct Answer {
    status: u16,
    json: Option<Value>,
    flow_id: Option<i64>,
}

/// Why sending stopped.
enum Halt {
    Cancelled,
    Stopped,
}

struct Runner {
    engine: Arc<Engine>,
    id: i64,
    t: Tracker,
    live: Arc<LiveJob>,
    ctl: tokio::sync::watch::Receiver<Control>,
    target: Target,
    path: String,
    opts: SendOptions,
    session: Option<Arc<SessionUse>>,
    identity_sessions: BTreeMap<String, Arc<SessionUse>>,
    job_identity: Option<String>,
    min_interval: Duration,
    last_send: Instant,
    deadline: Option<Instant>,
    budget: u64,
    sent: u64,
    refused: u64,
    errors: u64,
    seq: u64,
    limits: oxytalon_http::DecodeLimits,
}

impl Runner {
    fn post(&self, body: &Value) -> Vec<u8> {
        let body = body.to_string();
        format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.path,
            self.target.authority(),
            oxytalon_crawl::USER_AGENT,
            body.len(),
        )
        .into_bytes()
    }

    fn get(&self, query: &str) -> Vec<u8> {
        let (path, q) = match self.path.split_once('?') {
            Some((p, q)) if !q.is_empty() => (p, format!("{q}&")),
            Some((p, _)) => (p, String::new()),
            None => (self.path.as_str(), String::new()),
        };
        format!(
            "GET {path}?{q}query={} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
            oxytalon_active::encode::form_encode(query),
            self.target.authority(),
            oxytalon_crawl::USER_AGENT,
        )
        .into_bytes()
    }

    /// Send one request, with the job's guards; `Err` stops the job.
    async fn send(&mut self, raw: Vec<u8>, who: &As, label: &str) -> Result<Answer, Halt> {
        if !runnable(&mut self.ctl, &self.t).await {
            return Err(Halt::Cancelled);
        }
        if let Some(dl) = self.deadline
            && Instant::now() >= dl
        {
            self.t.request_stop("time limit reached".into());
            return Err(Halt::Stopped);
        }
        if matches!(self.live.actor, Origin::Agent(_)) && self.engine.agents_stopped() {
            return Err(Halt::Cancelled);
        }
        if self.sent >= self.budget {
            self.t
                .request_stop(format!("request budget reached ({})", self.budget));
            return Err(Halt::Stopped);
        }
        let wait = self.min_interval.saturating_sub(self.last_send.elapsed());
        if !wait.is_zero() {
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = cancelled(self.ctl.clone()) => { return Err(Halt::Cancelled); }
            }
        }
        if !self.engine.team_turn(&self.ctl).await {
            return Err(Halt::Cancelled);
        }
        self.last_send = Instant::now();
        let (session, identity) = match who {
            As::Job => (self.session.clone(), self.job_identity.clone()),
            As::Identity(i) if i == UNAUTHENTICATED => (None, Some(i.clone())),
            As::Identity(i) => (self.identity_sessions.get(i).cloned(), Some(i.clone())),
        };
        let result = match &session {
            Some(u) => self
                .engine
                .session_send(u, &self.live.actor, &self.target, &raw, &self.opts, true)
                .await
                .map(|s| s.sent),
            None => {
                oxytalon_replay::send(self.engine.connector(), &self.target, &raw, &self.opts).await
            }
        };
        self.sent += 1;
        let s = match result {
            Ok(s) => s,
            Err(e) => {
                self.errors += 1;
                self.t
                    .request_stop(format!("could not send a request: {}", e.message));
                self.progress();
                return Err(Halt::Stopped);
            }
        };
        let flow_id = self
            .engine
            .store_flow_as(
                &s.flow,
                FlowSource {
                    component: COMPONENT.into(),
                    job_id: Some(self.id),
                    identity,
                    test: Some(label.chars().take(200).collect()),
                    person: None,
                },
            )
            .map_err(|e| tracing::warn!(job = self.id, "graphql_scan: flow not stored: {e}"))
            .ok();
        if s.refusal.is_some() {
            self.refused += 1;
            self.t.request_stop("out of scope".into());
            self.progress();
            return Err(Halt::Stopped);
        }
        if s.flow.response.is_none() {
            self.errors += 1;
        }
        let (status, _ct, body) = response_parts(&s.flow, &self.limits);
        let json = serde_json::from_slice::<Value>(&body).ok();
        self.progress();
        Ok(Answer {
            status,
            json,
            flow_id,
        })
    }

    fn progress(&self) {
        {
            let mut p = self.t.lock();
            p.sent = self.sent;
            p.refused = self.refused;
            p.errors = self.errors;
        }
        self.t.flush(false);
    }

    fn result(&mut self, a: &Answer, payload: String, extra: Value) {
        self.seq += 1;
        let _ = self.engine.store().insert_job_result(&JobResult {
            job_id: self.id,
            seq: self.seq,
            flow_id: a.flow_id,
            payloads: vec![Some(payload.chars().take(500).collect())],
            status: (a.status != 0).then_some(a.status),
            length: None,
            time_ms: None,
            words: None,
            lines: None,
            matches: Vec::new(),
            anomalies: Vec::new(),
            error: None,
            refused: false,
            extra: Some(extra),
            outcome: None,
        });
    }

    /// Record a finding on `flow_id`; the number of new findings.
    fn raise(&self, issue: Issue, flow_id: i64) -> u64 {
        let path = self.path.split('?').next().unwrap_or("/").to_string();
        let ff = FindingFlow {
            id: flow_id,
            scheme: self.target.scheme,
            host: &self.target.host,
            port: self.target.port,
            path: &path,
            started_ms: now_ms(),
        };
        let mut new = 0;
        match self.engine.store().record_api_issues(
            &ff,
            std::slice::from_ref(&issue),
            &self.live.actor,
        ) {
            Ok(recorded) => {
                for r in recorded {
                    if r.new {
                        new += 1;
                    }
                    if r.new || r.reopened {
                        self.engine.publish(
                            &self.live.actor,
                            EventKind::FindingRaised {
                                id: r.finding_id,
                                check_id: issue.check_id.clone(),
                                title: crate::cut(issue.title.clone()),
                                severity: issue.severity.as_str().to_string(),
                                host: crate::cut(self.target.host.clone()),
                                flow_id,
                                reopened: r.reopened,
                            },
                        );
                    }
                }
            }
            Err(e) => tracing::warn!("graphql_scan: could not record a finding: {e}"),
        }
        new
    }
}

#[allow(clippy::too_many_arguments)]
fn issue(
    check_id: &str,
    title: &str,
    severity: Severity,
    confidence: Confidence,
    param: String,
    description: String,
    remediation: &str,
    cwe: u32,
    flow_id: i64,
    excerpt: String,
) -> Issue {
    Issue {
        check_id: check_id.into(),
        title: title.into(),
        severity,
        confidence,
        dedup: Dedup::Path,
        param: Some(param),
        description,
        remediation: remediation.into(),
        evidence: Evidence {
            flow_id: Some(flow_id),
            location: EvLocation::ResponseBody,
            start: None,
            end: None,
            excerpt: excerpt.chars().take(500).collect(),
        },
        taxonomy: Taxonomy {
            cwe: Some(cwe),
            references: vec![
                "https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html".into(),
            ],
            ..Default::default()
        },
    }
}

fn check_issue(check: Check, flow_id: i64, endpoint: &str, note: &str, excerpt: String) -> Issue {
    let confidence = match check {
        Check::IntrospectionGet | Check::ErrorLeak => Confidence::High,
        _ => Confidence::Medium,
    };
    issue(
        check.check_id(),
        check.title(),
        Severity::Low,
        confidence,
        check.as_str().to_string(),
        format!(
            "{} Endpoint: {endpoint}. Sent: {note}.",
            check.description()
        ),
        check.remediation(),
        check.cwe(),
        flow_id,
        excerpt,
    )
}

fn answer_excerpt(a: &Answer) -> String {
    a.json
        .as_ref()
        .map(|v| v.to_string())
        .unwrap_or_default()
        .chars()
        .take(300)
        .collect()
}

#[allow(clippy::too_many_arguments)]
async fn run(
    engine: Arc<Engine>,
    id: i64,
    spec: GraphqlScanSpec,
    mut plan: Plan,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    ctl: tokio::sync::watch::Receiver<Control>,
) {
    let budget = spec.budget(&plan).max(
        // A schema learnt during the run may add mutation probes; the cap
        // still holds.
        if spec.mutation_authz && plan.schema.is_none() {
            spec.cap()
        } else {
            0
        },
    );
    let budget = budget.min(spec.cap());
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
    let min_interval = Duration::from_secs_f64(1.0 / spec.rate().max(0.001));
    let mut identity_sessions = BTreeMap::new();
    if spec.mutation_authz {
        for i in spec.identities().iter().filter(|i| *i != UNAUTHENTICATED) {
            match engine.session_use(&SessionSel::named(i.clone())) {
                Ok(u) => {
                    u.of_job(id);
                    identity_sessions.insert(i.clone(), u);
                }
                Err(e) => tracing::warn!(job = id, "graphql_scan: identity {i}: {}", e.message),
            }
        }
    }
    let mut r = Runner {
        limits: engine.decode_limits(),
        engine: engine.clone(),
        id,
        t,
        live: live.clone(),
        ctl,
        target: plan.target.clone(),
        path: plan.path.clone(),
        opts,
        session,
        identity_sessions,
        job_identity: spec.session.as_ref().map(|s| s.profile.clone()),
        min_interval,
        last_send: Instant::now() - min_interval,
        deadline: (spec.max_duration_ms > 0)
            .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms)),
        budget,
        sent: 0,
        refused: 0,
        errors: 0,
        seq: 0,
    };
    let mut summary = json!({ "endpoint": plan.endpoint });
    let mut notes: Vec<String> = Vec::new();
    let mut new_findings = 0u64;
    let outcome = scan(
        &mut r,
        &spec,
        &mut plan,
        &mut summary,
        &mut notes,
        &mut new_findings,
    )
    .await;
    let was_cancelled = matches!(outcome, Err(Halt::Cancelled));
    summary["new_findings"] = new_findings.into();
    summary["notes"] = json!(notes);
    {
        let mut p = r.t.lock();
        p.sent = r.sent;
        p.refused = r.refused;
        p.errors = r.errors;
        p.summary = Some(summary);
    }
    r.t.finish(&live, was_cancelled, None);
}

async fn scan(
    r: &mut Runner,
    spec: &GraphqlScanSpec,
    plan: &mut Plan,
    summary: &mut Value,
    notes: &mut Vec<String>,
    new_findings: &mut u64,
) -> Result<(), Halt> {
    // Is it GraphQL at all?
    let base = r.post(&json!({ "query": "query { __typename }" }));
    let a = r.send(base, &As::Job, "graphql: baseline").await?;
    let is_graphql = a.json.as_ref().is_some_and(checks::is_graphql_answer);
    r.result(
        &a,
        "query { __typename }".into(),
        json!({ "phase": "baseline", "graphql": is_graphql }),
    );
    if !is_graphql {
        notes.push(format!(
            "the endpoint did not answer like GraphQL (status {}): nothing else was sent",
            a.status
        ));
        summary["graphql"] = false.into();
        return Ok(());
    }
    summary["graphql"] = true.into();

    // The schema.
    let mut api_id = (spec.api > 0).then_some(spec.api);
    if plan.schema.is_some() {
        summary["schema"] = "stored".into();
    } else {
        let a = r
            .send(
                r.post(&json!({ "query": checks::INTROSPECTION_QUERY, "operationName": "IntrospectionQuery" })),
                &As::Job,
                "graphql: introspection",
            )
            .await?;
        let mut source = None;
        let mut doc = None;
        if let Some(v) = &a.json
            && let Ok(s) = from_introspection(v)
        {
            plan.schema = Some(s);
            source = Some("introspection");
            doc = Some(v.clone());
        }
        r.result(
            &a,
            "introspection".into(),
            json!({ "phase": "schema", "introspection": source.is_some() }),
        );
        if plan.schema.is_none() && spec.recover {
            let words: Vec<String> = spec.words.clone();
            let left = r.budget.saturating_sub(r.sent) as u32;
            let mut rec = Recover::new(recover::Options {
                words,
                max_requests: spec.recover_requests().min(left),
                ..Default::default()
            });
            loop {
                match rec.step() {
                    Step::Done => break,
                    Step::Send(p) => {
                        let label = format!("graphql recover: {}", p.note);
                        let a = r.send(r.post(&p.body), &As::Job, &label).await?;
                        rec.record(p.id, a.json.as_ref());
                    }
                }
            }
            let rep = rec.report();
            summary["recovery"] = json!({
                "requests": rep.requests,
                "fields": rep.fields,
                "suggestions": rep.suggestions,
                "stopped": rep.stopped,
                "guessed": rep.guessed.len(),
            });
            if rep.fields > 0 {
                doc = Some(checks::to_introspection(&rep.schema));
                plan.schema = Some(rep.schema);
                source = Some("recovered");
            }
        }
        summary["schema"] = source.unwrap_or("none").into();
        match (&plan.schema, doc) {
            (Some(s), Some(doc)) => {
                plan.depth = checks::depth_document(s);
                if spec.mutation_authz {
                    plan.mutations = checks::mutation_probes(s, spec.max_mutations());
                }
                if spec.store_schema {
                    let report = r
                        .engine
                        .import_api(
                            &r.live.actor,
                            ImportSpec {
                                data: doc.to_string().into_bytes(),
                                name: format!("graphql_scan job {} ({})", r.id, source.unwrap_or("")),
                                base_url: Some(plan.endpoint.clone()),
                                include_unsafe: false,
                                dry_run: false,
                                env: Vec::new(),
                            },
                        )
                        .await;
                    match report {
                        Ok(rep) => {
                            if let Some(a) = rep.api {
                                api_id = Some(a.id);
                                summary["stored_api"] = a.id.into();
                                plan.api = r.engine.api_model(a.id).ok();
                            } else if let Some(n) = rep.api_note {
                                notes.push(format!("schema not stored as a model: {n}"));
                            }
                        }
                        Err(e) => notes.push(format!("schema not stored: {}", e.message)),
                    }
                }
            }
            _ => notes.push(if spec.recover {
                "no schema: introspection is off and recovery found no fields; schema-aware checks skipped".into()
            } else {
                "no schema: introspection is off (try recover); schema-aware checks skipped".into()
            }),
        }
    }

    // The limit and leak checks.
    let mut verdicts = serde_json::Map::new();
    for check in spec.checks() {
        let doc = match check {
            Check::Depth => match (&plan.depth, &plan.schema) {
                (Some(d), _) => d.clone(),
                (None, Some(_)) => {
                    verdicts.insert(check.as_str().into(), "skipped: no recursive type".into());
                    continue;
                }
                (None, None) => {
                    verdicts.insert(check.as_str().into(), "skipped: no schema".into());
                    continue;
                }
            },
            Check::Aliases => checks::alias_document(plan.schema.as_ref()),
            Check::Duplication => checks::duplication_document(),
            Check::Directives => checks::directive_document(),
            Check::IntrospectionGet => {
                let a = r
                    .send(
                        r.get(checks::INTROSPECTION_GET),
                        &As::Job,
                        "graphql check: introspection over GET",
                    )
                    .await?;
                let hit = a.json.as_ref().is_some_and(checks::introspected);
                let verdict = if hit { "answered" } else { "refused" };
                r.result(
                    &a,
                    format!("GET ?query={}", checks::INTROSPECTION_GET),
                    json!({ "phase": "check", "check": check.as_str(), "verdict": verdict }),
                );
                verdicts.insert(check.as_str().into(), verdict.into());
                if hit && let Some(fid) = a.flow_id {
                    *new_findings += r.raise(
                        check_issue(
                            check,
                            fid,
                            &plan.endpoint,
                            "GET ?query={__schema{queryType{name}}}",
                            answer_excerpt(&a),
                        ),
                        fid,
                    );
                }
                continue;
            }
            Check::ErrorLeak => {
                let mut verdict = "none";
                for d in checks::BROKEN_DOCUMENTS {
                    let a = r
                        .send(
                            r.post(&json!({ "query": d })),
                            &As::Job,
                            "graphql check: error details",
                        )
                        .await?;
                    let leak = a.json.as_ref().and_then(checks::leaked);
                    r.result(
                        &a,
                        (*d).to_string(),
                        json!({ "phase": "check", "check": check.as_str(), "leak": leak }),
                    );
                    if let (Some(text), Some(fid)) = (leak, a.flow_id) {
                        verdict = "leaked";
                        *new_findings += r.raise(
                            check_issue(
                                check,
                                fid,
                                &plan.endpoint,
                                &format!("the invalid document {d:?}"),
                                text,
                            ),
                            fid,
                        );
                        break;
                    }
                }
                verdicts.insert(check.as_str().into(), verdict.into());
                continue;
            }
        };
        let label = format!("graphql check: {}", doc.note);
        let a = r.send(r.post(&doc.body()), &As::Job, &label).await?;
        let verdict = checks::judge(check, a.status, a.json.as_ref());
        r.result(
            &a,
            doc.note.clone(),
            json!({ "phase": "check", "check": check.as_str(), "verdict": verdict.as_str() }),
        );
        verdicts.insert(check.as_str().into(), verdict.as_str().into());
        if verdict == Verdict::NoLimit
            && let Some(fid) = a.flow_id
        {
            *new_findings += r.raise(
                check_issue(check, fid, &plan.endpoint, &doc.note, answer_excerpt(&a)),
                fid,
            );
        }
    }
    summary["checks"] = Value::Object(verdicts);

    // The mutation authorization probe.
    if spec.mutation_authz {
        if plan.schema.is_none() {
            notes.push("mutation probe skipped: no schema".into());
        } else if plan.mutations.is_empty() {
            notes.push("mutation probe: no mutation takes a required ID".into());
        }
        let policy = match api_id {
            Some(id) => r.engine.load_authz_policy(id).ok().and_then(|(p, _)| p),
            None => None,
        };
        let identities = spec.identities();
        let mut rows = Vec::new();
        let probes = plan.mutations.clone();
        for m in &probes {
            let mut outcomes: Vec<(String, Outcome, Option<i64>)> = Vec::new();
            for who in &identities {
                if who != UNAUTHENTICATED && !r.identity_sessions.contains_key(who) {
                    continue;
                }
                let label = format!("graphql authz: {} as {who}", m.key);
                let a = r
                    .send(r.post(&m.doc.body()), &As::Identity(who.clone()), &label)
                    .await?;
                let o = checks::outcome(a.status, a.json.as_ref(), &m.field);
                r.result(
                    &a,
                    m.doc.query.clone(),
                    json!({ "phase": "mutation_authz", "operation": m.key, "identity": who, "outcome": o.as_str() }),
                );
                outcomes.push((who.clone(), o, a.flow_id));
            }
            let op = plan
                .api
                .as_ref()
                .and_then(|api| api.operations.iter().find(|o| o.key == m.key));
            let summary_of: Vec<String> = outcomes
                .iter()
                .map(|(i, o, _)| format!("{i}: {}", o.as_str()))
                .collect();
            for (who, o, fid) in &outcomes {
                let expect = match (&policy, op) {
                    (Some(p), Some(op)) => p.expected(op, who).expect,
                    _ => Expect::Unknown,
                };
                let should_deny =
                    expect == Expect::Deny || (who == UNAUTHENTICATED && expect != Expect::Allow);
                if should_deny
                    && matches!(o, Outcome::NotFound | Outcome::Succeeded)
                    && let Some(fid) = fid
                {
                    let why = if who == UNAUTHENTICATED {
                        "the unauthenticated identity".to_string()
                    } else {
                        format!("identity {who}, which the saved policy denies,")
                    };
                    *new_findings += r.raise(
                        issue(
                            "api/graphql/mutation-authz",
                            "GraphQL mutation looked up an object before checking authorisation",
                            Severity::Low,
                            Confidence::Low,
                            format!("{who}:{}", m.key),
                            format!(
                                "{} was sent with the id {} (which should not exist) as {why} and the answer was {} rather than \"not authorised\". The server looks the object up before checking who may change it, or does not check at all. Answers per identity: {}. This is a heuristic: confirm by hand with an object that identity must not change.",
                                m.key,
                                checks::NONEXISTENT_ID,
                                if *o == Outcome::NotFound { "\"not found\"" } else { "a result" },
                                summary_of.join(", ")
                            ),
                            "Check authorisation before resolving the object a mutation names, and answer the same way for objects that do not exist and objects the caller may not change.",
                            285,
                            *fid,
                            format!("{}: {}", m.key, summary_of.join(", ")),
                        ),
                        *fid,
                    );
                }
            }
            rows.push(json!({ "operation": m.key, "outcomes": summary_of }));
        }
        summary["mutations"] = json!(rows);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_are_checked_by_name_and_defaults_fill_in() {
        let req = GraphqlScanReq {
            checks: vec!["nope".into()],
            ..Default::default()
        };
        assert!(req.into_spec().is_err());
        let req: GraphqlScanReq = serde_json::from_str(
            r#"{"endpoint":"http://h/graphql","checks":["depth","error_leak"],"identities":["alice","alice"," unauthenticated"]}"#,
        )
        .unwrap();
        let spec = req.into_spec().unwrap();
        assert_eq!(spec.checks, vec![Check::Depth, Check::ErrorLeak]);
        assert!(spec.store_schema);
        assert_eq!(spec.identities(), ["alice", "unauthenticated"]);
        assert_eq!(GraphqlScanSpec::default().identities(), [UNAUTHENTICATED]);
        assert_eq!(spec.max_mutations(), DEFAULT_MUTATIONS);
    }

    #[test]
    fn endpoints_give_their_request_target() {
        assert_eq!(
            request_target("https://h:8443/api/graphql?x=1#f"),
            "/api/graphql?x=1"
        );
        assert_eq!(request_target("http://h"), "/");
    }
}
