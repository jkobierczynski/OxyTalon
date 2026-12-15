//! The authorization matrix (API workbench D1): the expected policy per
//! stored API model and the job that tests it.
//!
//! A [`Policy`] (`oxytalon_apimodel::authz`) is stored per API as the
//! setting `api.authz.policy.<api_id>` — no migration. People set it
//! directly (audited `api.authz.policy.set`); agents through
//! [`crate::agent::Action::ApiAuthzPolicySet`]. "Saved" means the setting
//! exists and is not null; severity depends on it.
//!
//! The `api_authz` job replays, for every kept operation and identity, the
//! identity's own captured flow (newest 2xx per operation per identity,
//! [`FlowReader::api_identity_flows`]) or the operation's seed flow, and
//! compares each reply with the reference identity's reply for the same
//! operation. Probes are stored as flows of component `access`, so the
//! identity-flow query keeps leaving them out. One job result per cell is
//! the matrix; findings (source `api`): `api/authz/missing-authentication`
//! (CWE-306), `api/authz/bfla` (CWE-285) and `api/authz/bola` (CWE-639).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_apimodel::authz::{Expect, Policy, UNAUTHENTICATED};
use oxytalon_apimodel::{Api, Operation};
use oxytalon_model::{
    Confidence, Dedup, Error, Evidence, Issue, Location as FindingLocation, Origin, Taxonomy,
};
use oxytalon_replay::SendOptions;
use oxytalon_store::{
    FindingFlow, FlowSource, JobProgress, JobRecord, JobResult, ResultQuery, now_ms,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::access::{self, AccessVerdict, RespView};
use crate::agent;
use crate::apis::{ApiFilter, MODULE};
use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::session::SessionSel;
use crate::{Engine, EventKind};

pub use oxytalon_apimodel::authz::Mark;

/// The setting key that holds one API's policy.
pub fn setting_key(api_id: i64) -> String {
    format!("api.authz.policy.{api_id}")
}

const COMPONENT: &str = "access";
const JOB_KIND: &str = "api_authz";
const START_AUDIT: &str = "api_authz.start";
const POLICY_AUDIT: &str = "api.authz.policy.set";

const DEFAULT_RATE: f64 = 10.0;
const DEFAULT_MAX_REQUESTS: u64 = 500;
/// The hard cap on requests one matrix run may send.
pub const MAX_REQUESTS: u64 = 10_000;
const DEFAULT_TIMEOUT_MS: u64 = 15_000;

/// Which identities and operations a run tests.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiAuthzSpec {
    pub api: i64,
    #[serde(default)]
    pub filter: ApiFilter,
    /// Session profile names plus `unauthenticated`; empty means the
    /// policy's identities, else every profile and `unauthenticated`.
    #[serde(default)]
    pub identities: Vec<String>,
    /// A second switch for unsafe operations (`filter.include_unsafe` also
    /// works). Their probes never touch real objects: a non-existent id
    /// goes in the id slot.
    #[serde(default)]
    pub include_unsafe: bool,
    pub rate: f64,
    pub max_requests: u64,
    pub timeout_ms: u64,
    pub max_duration_ms: u64,
    /// Body similarity at or above which two 2xx replies are the same
    /// resource (default [`access::DEFAULT_SIMILARITY`]).
    pub similarity: f64,
}

impl ApiAuthzSpec {
    fn effective_rate(&self) -> f64 {
        if self.rate <= 0.0 {
            DEFAULT_RATE
        } else {
            self.rate
        }
    }

    fn timeout(&self) -> u64 {
        if self.timeout_ms == 0 {
            DEFAULT_TIMEOUT_MS
        } else {
            self.timeout_ms
        }
    }

    fn similarity(&self) -> f64 {
        if self.similarity > 0.0 {
            self.similarity
        } else {
            access::DEFAULT_SIMILARITY
        }
    }

    fn keep_unsafe(&self) -> bool {
        self.include_unsafe || self.filter.include_unsafe
    }
}

/// `GetApiAuthzPolicy`'s request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GetApiAuthzPolicyReq {
    pub id: i64,
}

/// `SetApiAuthzPolicy`'s request (the agent action's payload too).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SetApiAuthzPolicyReq {
    pub api: i64,
    /// The policy, or null/absent to clear it (unsaved).
    pub policy: Option<Policy>,
}

/// `ApiAuthzMatrix`'s request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiAuthzMatrixReq {
    pub job: i64,
}

/// One cell of the plan: one operation replayed as one identity.
pub(crate) struct CellPlan {
    pub op_seq: usize,
    pub key: String,
    pub template: String,
    pub identity: String,
    /// The request to send: the identity's own flow, else the seed flow.
    pub flow_id: i64,
    /// An unsafe operation's probe: a non-existent id sits in the id slot.
    pub unsafe_probe: bool,
}

/// One object-level check: `for_identity`'s object id replayed in
/// `as_identity`'s request, sent under `for_identity`.
pub(crate) struct ObjectPlan {
    pub op_seq: usize,
    pub key: String,
    pub template: String,
    /// Whose request is replayed (the reference identity).
    #[allow(dead_code)]
    pub as_identity: String,
    pub for_identity: String,
    /// The request whose id slots are rewritten (`as_identity`'s own flow).
    pub flow_id: i64,
    /// The flow to take `for_identity`'s object id from.
    pub other_flow: i64,
}

/// The resolved plan: pure, testable; nothing is sent while building it.
pub(crate) struct AuthzPlan {
    #[allow(dead_code)]
    pub api_id: i64,
    pub api: Api,
    pub reference: String,
    pub policy: Policy,
    pub saved: bool,
    pub cells: Vec<CellPlan>,
    pub object_cells: Vec<ObjectPlan>,
    /// Operations with neither an identity flow nor a seed flow.
    pub skipped: Vec<String>,
}

impl AuthzPlan {
    pub(crate) fn count(&self) -> u64 {
        (self.cells.len() + self.object_cells.len()) as u64
    }
}

impl ApiAuthzSpec {
    fn config(&self, plan: &AuthzPlan) -> Value {
        json!({
            "api": self.api,
            "identities": plan.cells.iter().map(|c| c.identity.clone())
                .collect::<std::collections::BTreeSet<_>>(),
            "cells": plan.cells.len(),
            "object_checks": plan.object_cells.len(),
            "skipped": plan.skipped,
            "include_unsafe": self.keep_unsafe(),
            "rate_per_s": self.effective_rate(),
            "max_requests": self.budget(plan),
            "saved_policy": plan.saved,
            "reference": plan.reference,
            "similarity": self.similarity(),
        })
    }

    fn describe(&self, plan: &AuthzPlan) -> String {
        let mut s = format!(
            "authorization matrix of API {}: {} cell(s) across identities",
            self.api,
            plan.cells.len()
        );
        if !plan.object_cells.is_empty() {
            s.push_str(&format!(
                ", {} object-level check(s)",
                plan.object_cells.len()
            ));
        }
        if self.keep_unsafe() {
            s.push_str(", unsafe operations included (non-existent ids)");
        }
        s
    }

    /// The most requests this run sends (its cost for the agent budget).
    fn budget(&self, plan: &AuthzPlan) -> u64 {
        let cap = if self.max_requests == 0 {
            DEFAULT_MAX_REQUESTS
        } else {
            self.max_requests.min(MAX_REQUESTS)
        };
        plan.count().min(cap)
    }
}

/// The stored policy of one API, and what a run would test.
impl Engine {
    fn load_policy(&self, id: i64) -> Result<(Option<Policy>, bool), Error> {
        let raw = self.store().setting(&setting_key(id))?;
        let saved = raw.as_ref().is_some_and(|v| !v.is_null());
        let policy = raw
            .filter(|v| !v.is_null())
            .map(serde_json::from_value::<Policy>)
            .transpose()
            .map_err(|e| Error::internal(format!("stored policy does not read back: {e}")))?;
        Ok((policy, saved))
    }

    /// The identities a run would use: the spec's, else the policy's, else
    /// every session profile and `unauthenticated`.
    fn identities_for(&self, spec_identities: &[String], policy: Option<&Policy>) -> Vec<String> {
        if !spec_identities.is_empty() {
            return spec_identities.to_vec();
        }
        if let Some(p) = policy
            && !p.identities.is_empty()
        {
            return p.identities.iter().map(|i| i.name.clone()).collect();
        }
        let mut names: Vec<String> = self
            .store()
            .session_profiles()
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.name)
            .collect();
        if !names.iter().any(|n| n == UNAUTHENTICATED) {
            names.push(UNAUTHENTICATED.to_string());
        }
        names
    }

    /// The policy read behind `GetApiAuthzPolicy`: the stored policy, the
    /// identities a run would use, and, per operation and identity, the
    /// expected cell with its source — the matrix before any run.
    pub fn api_authz_policy_json(&self, req: &GetApiAuthzPolicyReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let summary = self.store().api_summary(req.id)?;
        let api = self.api_model(req.id)?;
        let (policy, saved) = self.load_policy(req.id)?;
        let identities = self.identities_for(&[], policy.as_ref());
        let mut cells = Vec::new();
        for op in &api.operations {
            for identity in &identities {
                let e = policy.as_ref().map(|p| p.expected(op, identity));
                cells.push(json!({
                    "operation": op.key,
                    "identity": identity,
                    "expect": e.as_ref().map(|e| e.expect.as_str()).unwrap_or("unknown"),
                    "source": e.as_ref().map(|e| e.source.clone()).unwrap_or_else(|| "none".into()),
                }));
            }
        }
        Ok(json!({
            "api": summary,
            "saved": saved,
            "policy": policy.as_ref().map(|p| serde_json::to_value(p).unwrap_or_default()),
            "identities": identities,
            "cells": cells,
        }))
    }

    /// Store (or clear) one API's policy. Audited `api.authz.policy.set`;
    /// audit args carry counts, never request bytes. Agents go through
    /// [`crate::agent::Action::ApiAuthzPolicySet`].
    pub fn set_api_authz_policy(
        &self,
        actor: &Origin,
        id: i64,
        policy: Option<Policy>,
    ) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        self.store().api_summary(id)?;
        let api = self.api_model(id)?;
        let value = match &policy {
            Some(p) => {
                p.check(Some(&api))
                    .map_err(|e| Error::invalid(format!("policy: {e}")))?;
                serde_json::to_value(p).map_err(|e| Error::internal(e.to_string()))?
            }
            None => Value::Null,
        };
        let counts = |n: usize| Value::from(n as u64);
        let args = json!({
            "api": id,
            "identities": counts(policy.as_ref().map_or(0, |p| p.identities.len())),
            "rules": counts(policy.as_ref().map_or(0, |p| p.rules.len())),
            "marks": counts(policy.as_ref().map_or(0, |p| p.marks.len())),
        });
        self.store()
            .set_setting(actor, &setting_key(id), &value, POLICY_AUDIT, &args)?;
        Ok(json!({ "api": id, "saved": policy.is_some(), "policy": value }))
    }

    /// Resolve the plan for a run (pure; nothing is sent or stored).
    fn plan_api_authz(&self, spec: &ApiAuthzSpec) -> Result<AuthzPlan, Error> {
        if spec.api <= 0 {
            return Err(Error::invalid("name the API (its id from `api list`)"));
        }
        self.require_module(MODULE)?;
        let api = self.api_model(spec.api)?;
        let (policy, saved) = self.load_policy(spec.api)?;
        let identities = self.identities_for(&spec.identities, policy.as_ref());
        if identities.is_empty() {
            return Err(Error::invalid(
                "no identities to test: name profiles, or list identities in the policy",
            ));
        }
        let for_each: Vec<String> = identities.clone();
        let mut filter = spec.filter.clone();
        filter.include_unsafe = spec.keep_unsafe();
        let rows: Vec<(usize, oxytalon_store::ApiOperationRow)> = self
            .store()
            .api_operations(spec.api)?
            .into_iter()
            .enumerate()
            .filter(|(_, r)| filter.keeps(r))
            .collect();
        if rows.is_empty() {
            return Err(Error::invalid(format!(
                "no operation of API {} matches{}",
                spec.api,
                if filter.include_unsafe {
                    ""
                } else {
                    " (unsafe operations are left out unless included)"
                }
            )));
        }
        // The newest 2xx flow per operation per identity, minus probes.
        let own: std::collections::HashMap<(i64, String), i64> = self
            .reader()
            .api_identity_flows(spec.api)?
            .into_iter()
            .map(|(seq, id, f)| ((seq, id), f))
            .collect();
        let reference = identities.first().cloned().unwrap_or_default();
        let mut cells = Vec::new();
        let mut skipped = Vec::new();
        for (seq, row) in &rows {
            let Some(op) = api.operations.get(*seq) else {
                continue;
            };
            let mut any = false;
            for identity in &identities {
                let Some(flow_id) = own
                    .get(&(*seq as i64, identity.clone()))
                    .copied()
                    .or(row.seed_flow_id)
                else {
                    continue;
                };
                any = true;
                cells.push(CellPlan {
                    op_seq: *seq,
                    key: row.key.clone(),
                    template: row.template.clone(),
                    identity: identity.clone(),
                    flow_id,
                    unsafe_probe: !op.safe,
                });
            }
            if !any {
                skipped.push(row.key.clone());
            }
        }
        if cells.is_empty() {
            return Err(Error::invalid(
                "none of the matching operations has a request to replay (no identity flow and no seed flow)",
            ));
        }
        // Object-level checks: the reference's request replayed as another
        // identity with that identity's own object id in the matching slot.
        // Identities that may see every object are skipped.
        let all_objects = |name: &str| policy.as_ref().is_some_and(|p| p.all_objects(name));
        let mut object_cells = Vec::new();
        for (seq, row) in &rows {
            let Some(op) = api.operations.get(*seq) else {
                continue;
            };
            if !op.safe && !filter.include_unsafe {
                continue;
            }
            let Some(ref_flow) = own.get(&(*seq as i64, reference.clone())).copied() else {
                continue;
            };
            for identity in &for_each {
                if identity == &reference || all_objects(identity) || all_objects(&reference) {
                    continue;
                }
                let Some(other_flow) = own.get(&(*seq as i64, identity.clone())).copied() else {
                    continue;
                };
                object_cells.push(ObjectPlan {
                    op_seq: *seq,
                    key: row.key.clone(),
                    template: row.template.clone(),
                    as_identity: reference.clone(),
                    for_identity: identity.clone(),
                    flow_id: ref_flow,
                    other_flow,
                });
            }
        }
        // Reference cells first, so every comparison has its baseline.
        cells.sort_by_key(|c| (c.op_seq, c.identity != reference));
        Ok(AuthzPlan {
            api_id: spec.api,
            api,
            reference,
            policy: policy.unwrap_or_default(),
            saved,
            cells,
            object_cells,
            skipped,
        })
    }

    /// Start an authorization-matrix run. Audited `api_authz.start`, gated
    /// by the `api` module; every named profile must exist.
    pub fn start_api_authz(
        self: &Arc<Self>,
        actor: &Origin,
        spec: ApiAuthzSpec,
    ) -> Result<JobRecord, Error> {
        let plan = self.plan_api_authz(&spec)?;
        for identity in spec
            .identities
            .iter()
            .filter(|i| i.as_str() != UNAUTHENTICATED)
        {
            self.session_use(&SessionSel::named(identity.clone()))
                .map_err(|e| {
                    Error::invalid(format!(
                        "identity {identity:?} is not a session profile: {}",
                        e.message
                    ))
                })?;
        }
        let total = spec.budget(&plan);
        let target_text = format!("api {} authorization matrix", spec.api);
        let config = spec.config(&plan);
        let job = self.store().create_job(
            actor,
            JOB_KIND,
            &target_text,
            &[],
            &config,
            total,
            START_AUDIT,
            &config,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        self.publish_job(&job.actor, job.id, JOB_KIND, &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run_api_authz(engine, id, spec, plan, live, rx).await;
        });
        Ok(job)
    }

    /// What [`Self::start_api_authz`] would start, without sending or
    /// storing anything: id 0, state `preview`.
    pub fn preview_api_authz(
        &self,
        actor: &Origin,
        spec: &ApiAuthzSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module(MODULE)?;
        let plan = self.plan_api_authz(spec)?;
        Ok(JobRecord {
            id: 0,
            kind: JOB_KIND.into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: format!("api {}", spec.api),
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

    /// The most requests a run sends (its cost for the agent budget).
    pub(crate) fn api_authz_planned(&self, spec: &ApiAuthzSpec) -> Result<u64, Error> {
        let plan = self.plan_api_authz(spec)?;
        Ok(spec.budget(&plan))
    }

    /// Turn a finished matrix job's actual outcomes into marks on the API's
    /// policy (a person, or an approved agent). Audited through the policy
    /// setter.
    pub fn learn_api_authz(
        &self,
        actor: &Origin,
        job_id: i64,
        api_id: i64,
    ) -> Result<Value, Error> {
        agent::human_only(actor, "learn the authorization policy from a run")?;
        let job = self.store().job(job_id)?;
        if job.kind != JOB_KIND {
            return Err(Error::invalid(format!(
                "job {job_id} is a {} job, not {JOB_KIND}",
                job.kind
            )));
        }
        let api = self.api_model(api_id)?;
        let keys: std::collections::BTreeSet<String> =
            api.operations.iter().map(|o| o.key.clone()).collect();
        let page = self.job_results(job_id, ResultQuery::default())?;
        let mut policy = self.load_policy(api_id)?.0.unwrap_or_default();
        let mut marked = 0u64;
        for r in &page.results {
            let Some(extra) = &r.extra else {
                continue;
            };
            let (Some(op), Some(identity)) = (
                extra["operation"].as_str().map(str::to_string),
                extra["identity"].as_str().map(str::to_string),
            ) else {
                continue;
            };
            if !keys.contains(&op) {
                continue;
            }
            let served = matches!(extra["actual"].as_str(), Some("allowed" | "same_resource"));
            policy.mark(&op, &identity, served);
            marked += 1;
        }
        let saved = self.set_api_authz_policy(actor, api_id, Some(policy))?;
        Ok(json!({ "job": job_id, "api": api_id, "marked": marked, "saved": saved }))
    }

    /// One job's matrix: rows = operations, columns = identities, each cell
    /// with its expectation, actual outcome, status and finding.
    pub fn api_authz_matrix_json(&self, req: &ApiAuthzMatrixReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let job = self.store().job(req.job)?;
        if job.kind != JOB_KIND {
            return Err(Error::invalid(format!(
                "job {} is a {} job, not {JOB_KIND}",
                req.job, job.kind
            )));
        }
        let q = ResultQuery {
            limit: 10_000,
            ..ResultQuery::default()
        };
        let page = self.job_results(req.job, q)?;
        let mut columns: Vec<String> = Vec::new();
        let mut rows: Vec<(String, Value)> = Vec::new();
        let mut row_index: BTreeMap<String, usize> = BTreeMap::new();
        for r in &page.results {
            let Some(extra) = &r.extra else {
                continue;
            };
            let (Some(op), Some(identity)) =
                (extra["operation"].as_str(), extra["identity"].as_str())
            else {
                continue;
            };
            if !columns.iter().any(|c| c == identity) {
                columns.push(identity.to_string());
            }
            let cell = json!({
                "expected": extra["expected"],
                "source": extra["source"],
                "actual": extra["actual"],
                "status": r.status,
                "similarity": extra["similarity"],
                "finding": extra["finding"],
            });
            let i = match row_index.get(op) {
                Some(&i) => i,
                None => {
                    rows.push((op.to_string(), json!({})));
                    row_index.insert(op.to_string(), rows.len() - 1);
                    rows.len() - 1
                }
            };
            rows[i].1[identity] = cell;
        }
        let row_values: Vec<Value> = rows
            .into_iter()
            .map(|(op, cells)| json!({ "operation": op, "cells": cells }))
            .collect();
        Ok(json!({
            "job": job,
            "identities": columns,
            "rows": row_values,
        }))
    }
}

/// What one probe showed.
#[derive(Debug, Clone, Serialize)]
struct CellOutcome {
    actual: &'static str,
    status: Option<u16>,
    similarity: Option<f64>,
    /// The response, for later comparisons (kept only for the run).
    #[allow(dead_code)]
    view: Option<(u16, Vec<u8>)>,
}

/// The body kept per probe for the similarity comparison.
const BODY_CAP: usize = 256 * 1024;

fn resp_view(
    flow: &oxytalon_model::NewFlow,
    limits: &oxytalon_http::DecodeLimits,
) -> (u16, Vec<u8>) {
    let resp = crate::active::response_from_flow(flow, limits);
    let mut body = resp.body;
    body.truncate(BODY_CAP);
    (resp.status, body)
}

fn outcome_of(view: Option<(u16, Vec<u8>)>, sent_ok: bool) -> CellOutcome {
    match view {
        Some((status, body)) => {
            let actual = if (200..300).contains(&status) {
                "allowed"
            } else if status == 401 || status == 403 || (300..400).contains(&status) {
                "denied"
            } else {
                "other"
            };
            CellOutcome {
                actual,
                status: Some(status),
                similarity: None,
                view: Some((status, body)),
            }
        }
        None => CellOutcome {
            actual: if sent_ok { "other" } else { "error" },
            status: None,
            similarity: None,
            view: None,
        },
    }
}

/// A non-existent id for an unsafe probe: all-zero UUID or a big number.
fn missing_id(like: &str) -> &'static str {
    if like.split('-').count() == 5 {
        "00000000-0000-0000-0000-000000000000"
    } else {
        "999999999"
    }
}

/// An unsafe operation's probe: the captured request with a non-existent id
/// in its id slot, so it reaches the handler without touching real data. A
/// captured id slot is preferred; otherwise the template's first `{param}`
/// segment is replaced.
fn unsafe_probe_request(request: &[u8], template: &str) -> Vec<u8> {
    if let Some(slot) = access::discover_ids(request).first()
        && let Some(modified) = access::apply_id(request, &slot.slot, missing_id(&slot.value))
    {
        return modified;
    }
    let lower = template.to_ascii_lowercase();
    let dead = if lower.contains("uuid") || lower.contains("guid") {
        "00000000-0000-0000-0000-000000000000"
    } else {
        "999999999"
    };
    let (path, _query) = match access::request_line(request).1.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (access::request_line(request).1, None),
    };
    let mut template_segs = template.split('/').filter(|s| !s.is_empty());
    let mut segment = None;
    for (seen, _seg) in path.split('/').filter(|s| !s.is_empty()).enumerate() {
        let t = template_segs.next().unwrap_or("");
        if segment.is_none() && t.starts_with('{') && t.ends_with('}') {
            segment = Some(seen);
        }
    }
    let Some(segment) = segment else {
        return request.to_vec();
    };
    let slot = access::IdSlot {
        label: "unsafe probe".into(),
        group: access::IdGroup::Path,
        param: None,
        segment: Some(segment),
        keys: None,
    };
    access::apply_id(request, &slot, dead).unwrap_or_else(|| request.to_vec())
}

#[allow(clippy::too_many_arguments)]
async fn run_api_authz(
    engine: Arc<Engine>,
    id: i64,
    spec: ApiAuthzSpec,
    plan: AuthzPlan,
    live: Arc<LiveJob>,
    mut ctl: tokio::sync::watch::Receiver<Control>,
) {
    let budget = spec.budget(&plan);
    let t = Tracker {
        engine: engine.clone(),
        id,
        kind: JOB_KIND,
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
    let mut opts = SendOptions::new(live.actor.clone());
    opts.timeout = Duration::from_millis(spec.timeout());
    let rate = spec.effective_rate();
    let min_interval = Duration::from_secs_f64(1.0 / rate.max(0.001));
    let deadline = (spec.max_duration_ms > 0)
        .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms));

    // The reference identity's reply per operation: what every other
    // identity's reply for that operation is compared with.
    let mut reference: BTreeMap<String, (u16, Vec<u8>)> = BTreeMap::new();
    let (mut sent, mut refused, mut errors) = (0u64, 0u64, 0u64);
    let (mut allowed, mut denied) = (0u64, 0u64);
    let mut mismatches: BTreeMap<String, u64> = BTreeMap::new();
    let mut was_cancelled = false;
    let mut seq: u64 = 0;

    for cell in plan.cells.iter() {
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
        if sent >= budget {
            t.request_stop(format!("request budget reached ({budget})"));
            break;
        }
        if matches!(live.actor, Origin::Agent(_)) && engine.agents_stopped() {
            was_cancelled = true;
            break;
        }
        let wait = min_interval.saturating_sub(
            Instant::now().duration_since(*t.last.lock().unwrap_or_else(|p| p.into_inner())),
        );
        if !wait.is_zero() {
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = cancelled(ctl.clone()) => { was_cancelled = true; break; }
            }
        }
        *t.last.lock().unwrap_or_else(|p| p.into_inner()) = Instant::now();

        let Some(op) = plan.api.operations.get(cell.op_seq) else {
            continue;
        };
        // The captured request: strip its credentials first, so a request
        // captured as one identity never carries that identity's cookies
        // under another. Unsafe probes get a non-existent id.
        let Ok((target, raw_request, _, _)) =
            engine.replay_source(crate::replay::ReplaySource::Flow(cell.flow_id))
        else {
            errors += 1;
            continue;
        };
        let send_target = crate::active::target_for(&target);
        let mut request = access::strip_credentials(&raw_request);
        if cell.unsafe_probe {
            request = unsafe_probe_request(&request, &cell.template);
        }

        sent += 1;
        let out = engine
            .send_under(&live.actor, &send_target, &request, &cell.identity, &opts)
            .await;
        let (flow, view) = match out {
            Ok(Some(s)) => {
                let v = s
                    .flow
                    .response
                    .is_some()
                    .then(|| resp_view(&s.flow, &limits));
                (s.flow, v)
            }
            // Scope refused, or no response came back.
            Ok(None) => {
                refused += 1;
                {
                    let mut p = t.lock();
                    p.sent = sent;
                    p.refused = refused;
                }
                t.flush(false);
                continue;
            }
            Err(_) => {
                errors += 1;
                {
                    let mut p = t.lock();
                    p.sent = sent;
                    p.errors = errors;
                }
                t.flush(false);
                continue;
            }
        };
        let flow_id = engine
            .store_flow_as(
                &flow,
                FlowSource {
                    component: COMPONENT.into(),
                    job_id: Some(id),
                    identity: Some(cell.identity.clone()),
                    test: Some(format!("authz {}", cell.key)),
                },
            )
            .ok();
        let outcome = outcome_of(view, true);

        // Compare with the reference identity's reply for this operation.
        let (actual, similarity) = match reference.get(&cell.key) {
            Some(base) if cell.identity != plan.reference => {
                let verdict = access::classify(
                    RespView {
                        status: base.0,
                        body: &base.1,
                    },
                    outcome.view.as_ref().map(|(s, b)| RespView {
                        status: *s,
                        body: b,
                    }),
                    spec.similarity(),
                );
                match verdict {
                    AccessVerdict::SameResource { similarity } => {
                        ("same_resource", Some(similarity))
                    }
                    AccessVerdict::Enforced => (outcome.actual, None),
                    AccessVerdict::Different { .. } => ("different", None),
                    AccessVerdict::BaselineNotProtected => ("no_reference", None),
                    AccessVerdict::TestError => ("error", None),
                }
            }
            _ => (outcome.actual, None),
        };
        if cell.identity == plan.reference
            && matches!(outcome.actual, "allowed")
            && let Some(v) = &outcome.view
        {
            reference.insert(cell.key.clone(), v.clone());
        }
        match actual {
            "allowed" | "same_resource" => allowed += 1,
            "denied" => denied += 1,
            "error" => errors += 1,
            _ => {}
        }

        let expected = plan.policy.expected(op, &cell.identity);
        let served = matches!(actual, "allowed" | "same_resource");
        let finding = if served && expected.expect == Expect::Deny {
            let check = if cell.identity == UNAUTHENTICATED {
                "api/authz/missing-authentication"
            } else {
                "api/authz/bfla"
            };
            *mismatches
                .entry(if cell.identity == UNAUTHENTICATED {
                    "missing_authentication".into()
                } else {
                    "bfla".into()
                })
                .or_default() += 1;
            Some((check, op, &cell.template))
        } else {
            None
        };

        let issue = finding.map(|(check, op, template)| {
            authz_issue(
                check,
                &cell.identity,
                op,
                template,
                plan.saved,
                matches!(actual, "same_resource"),
                cell.unsafe_probe,
                similarity,
                outcome.status,
            )
        });
        if let Some(issue) = &issue {
            record_finding(engine.as_ref(), &live.actor, &send_target, flow_id, issue);
        }

        seq += 1;
        let _ = engine.store().insert_job_result(&JobResult {
            job_id: id,
            seq,
            flow_id,
            payloads: vec![],
            status: outcome.status,
            length: None,
            time_ms: flow.duration_ms,
            words: None,
            lines: None,
            matches: Vec::new(),
            anomalies: Vec::new(),
            error: flow.error.clone(),
            refused: false,
            extra: Some(json!({
                "operation": cell.key,
                "identity": cell.identity,
                "expected": expected.expect.as_str(),
                "source": expected.source,
                "actual": actual,
                "status": outcome.status,
                "similarity": similarity,
                "finding": issue.as_ref().map(|i| i.check_id.clone()),
            })),
        });

        {
            let mut p = t.lock();
            p.sent = sent;
            p.refused = refused;
            p.errors = errors;
        }
        t.flush(false);
    }

    // Object-level checks: another identity's object id in the reference's
    // request, sent as that identity.
    for obj in plan.object_cells.iter() {
        if !runnable(&mut ctl, &t).await {
            was_cancelled = true;
            break;
        }
        if sent >= budget {
            t.request_stop(format!("request budget reached ({budget})"));
            break;
        }
        if matches!(live.actor, Origin::Agent(_)) && engine.agents_stopped() {
            was_cancelled = true;
            break;
        }
        let Some(op) = plan.api.operations.get(obj.op_seq) else {
            continue;
        };
        let Ok((target, request_a, _, _)) =
            engine.replay_source(crate::replay::ReplaySource::Flow(obj.flow_id))
        else {
            errors += 1;
            continue;
        };
        let Ok((_, request_b, _, _)) =
            engine.replay_source(crate::replay::ReplaySource::Flow(obj.other_flow))
        else {
            errors += 1;
            continue;
        };
        let send_target = crate::active::target_for(&target);
        let request_a = access::strip_credentials(&request_a);
        // Place the other identity's object id in the matching slot.
        let mut request = request_a.clone();
        let b_ids = access::discover_ids(&access::strip_credentials(&request_b));
        let mut swapped = false;
        for slot in access::discover_ids(&request_a) {
            let Some(other) = b_ids
                .iter()
                .find(|d| d.slot.group == slot.slot.group && d.slot.param == slot.slot.param)
            else {
                continue;
            };
            if other.value == slot.value {
                continue;
            }
            if let Some(modified) = access::apply_id(&request, &slot.slot, &other.value) {
                request = modified;
                swapped = true;
            }
            break;
        }
        if !swapped {
            continue;
        }
        sent += 1;
        let out = engine
            .send_under(
                &live.actor,
                &send_target,
                &request,
                &obj.for_identity,
                &opts,
            )
            .await;
        let out = match out {
            Ok(Some(s)) => s,
            // Scope refused, or no response.
            Ok(None) => {
                refused += 1;
                continue;
            }
            Err(_) => {
                errors += 1;
                continue;
            }
        };
        let flow = out.flow.clone();
        let flow_id = engine
            .store_flow_as(
                &flow,
                FlowSource {
                    component: COMPONENT.into(),
                    job_id: Some(id),
                    identity: Some(obj.for_identity.clone()),
                    test: Some(format!("authz {} (object)", obj.key)),
                },
            )
            .ok();
        let base = reference.get(&obj.key);
        let (actual, similarity, status) = match base {
            Some(b) => {
                let view = (out.flow.response.is_some()).then(|| resp_view(&out.flow, &limits));
                match view {
                    Some((status, body)) => {
                        let verdict = access::classify(
                            RespView {
                                status: b.0,
                                body: &b.1,
                            },
                            Some(RespView {
                                status,
                                body: &body,
                            }),
                            spec.similarity(),
                        );
                        match verdict {
                            AccessVerdict::SameResource { similarity } => {
                                ("same_resource", Some(similarity), Some(status))
                            }
                            AccessVerdict::Different { .. } => ("different", None, Some(status)),
                            AccessVerdict::Enforced => ("denied", None, Some(status)),
                            _ => ("other", None, Some(status)),
                        }
                    }
                    None => ("error", None, None),
                }
            }
            None => ("no_reference", None, None),
        };
        if matches!(actual, "same_resource") {
            allowed += 1;
        }
        let issue = matches!(actual, "same_resource").then(|| {
            authz_issue(
                "api/authz/bola",
                &obj.for_identity,
                op,
                &obj.template,
                true,
                true,
                false,
                similarity,
                status,
            )
        });
        if let Some(issue) = &issue {
            *mismatches.entry("bola".into()).or_default() += 1;
            record_finding(engine.as_ref(), &live.actor, &send_target, flow_id, issue);
        }
        seq += 1;
        let _ = engine.store().insert_job_result(&JobResult {
            job_id: id,
            seq,
            flow_id,
            payloads: vec![],
            status,
            length: None,
            time_ms: flow.duration_ms,
            words: None,
            lines: None,
            matches: Vec::new(),
            anomalies: Vec::new(),
            error: flow.error.clone(),
            refused: out.refusal.is_some(),
            extra: Some(json!({
                "operation": obj.key,
                "identity": obj.for_identity,
                "expected": "deny",
                "source": "object",
                "actual": actual,
                "status": status,
                "similarity": similarity,
                "finding": issue.as_ref().map(|i| i.check_id.clone()),
            })),
        });
        {
            let mut p = t.lock();
            p.sent = sent;
            p.refused = refused;
            p.errors = errors;
        }
        t.flush(false);
    }

    {
        let mut p = t.lock();
        p.sent = sent;
        p.refused = refused;
        p.errors = errors;
        p.summary = Some(json!({
            "api": spec.api,
            "reference": plan.reference,
            "cells": plan.cells.len(),
            "object_checks": plan.object_cells.len(),
            "allowed": allowed,
            "denied": denied,
            "errors": errors,
            "mismatches": mismatches,
            "skipped": plan.skipped,
            "saved_policy": plan.saved,
        }));
    }
    t.finish(&live, was_cancelled, None);
}

/// Record one finding on a probe flow and publish `FindingRaised`, the way
/// `observe_api` does.
fn record_finding(
    engine: &Engine,
    actor: &Origin,
    target: &oxytalon_replay::Target,
    flow_id: Option<i64>,
    issue: &Issue,
) {
    let Some(flow_id) = flow_id else {
        return;
    };
    let ff = FindingFlow {
        id: flow_id,
        scheme: target.scheme,
        host: &target.host,
        port: target.port,
        path: issue.evidence.excerpt.split(' ').next().unwrap_or("/"),
        started_ms: now_ms(),
    };
    match engine
        .store()
        .record_api_issues(&ff, std::slice::from_ref(issue), actor)
    {
        Ok(recorded) => {
            for r in recorded {
                if r.new || r.reopened {
                    engine.publish(
                        actor,
                        EventKind::FindingRaised {
                            id: r.finding_id,
                            check_id: issue.check_id.clone(),
                            title: crate::cut(issue.title.clone()),
                            severity: issue.severity.as_str().to_string(),
                            host: crate::cut(target.host.to_string()),
                            flow_id,
                            reopened: r.reopened,
                        },
                    );
                }
            }
        }
        Err(e) => tracing::warn!(flow = flow_id, error = %e.message, "authz finding not stored"),
    }
}

/// The finding for one served cell. Severity: with a saved policy, High when
/// the reply was the same resource as the reference's, else Medium; without
/// one, Low. Unsafe probes are Low confidence.
#[allow(clippy::too_many_arguments)]
fn authz_issue(
    check_id: &str,
    identity: &str,
    op: &Operation,
    template: &str,
    saved: bool,
    same_resource: bool,
    unsafe_probe: bool,
    similarity: Option<f64>,
    status: Option<u16>,
) -> Issue {
    let (title, cwe, what) = match check_id {
        "api/authz/missing-authentication" => (
            "Endpoint documented as authenticated serves the anonymous identity",
            306,
            "the operation's description requires authentication, but the request without any credentials was served",
        ),
        "api/authz/bfla" => (
            "Operation denied by the expected policy is served",
            285,
            "the expected policy denies this identity the operation, but the server served it (broken function-level authorization)",
        ),
        _ => (
            "Object of another identity served",
            639,
            "the request with another identity's object id was served the same resource (broken object-level authorization)",
        ),
    };
    let severity = if check_id == "api/authz/bola" || saved {
        if same_resource || check_id == "api/authz/bola" {
            oxytalon_model::Severity::High
        } else {
            oxytalon_model::Severity::Medium
        }
    } else {
        oxytalon_model::Severity::Low
    };
    let mut description = format!(
        "Replaying this request as the identity {identity:?} returned HTTP {}. {what}.",
        status.map_or("none".to_string(), |s| s.to_string())
    );
    if unsafe_probe {
        description.push_str(
            " The probe carried a non-existent object id, so it could not have touched real data.",
        );
    }
    if let Some(s) = similarity {
        description.push_str(&format!(
            " The reply was {:.0}% similar to the reference identity's.",
            s * 100.0
        ));
    }
    Issue {
        check_id: check_id.to_string(),
        title: title.to_string(),
        severity,
        confidence: if unsafe_probe {
            Confidence::Low
        } else {
            Confidence::Medium
        },
        dedup: Dedup::Path,
        param: Some(format!("{identity}:{}", op.key)),
        description,
        remediation: "Enforce the authorization check server-side for every operation and \
                      identity: deny anonymous callers on documented-authenticated routes, \
                      check roles per operation, and check that the object belongs to the \
                      caller before serving it."
            .to_string(),
        evidence: Evidence {
            flow_id: None,
            location: FindingLocation::ResponseBody,
            start: None,
            end: None,
            excerpt: format!("/{} {}", template.trim_start_matches('/'), op.key),
        },
        taxonomy: Taxonomy {
            zap_alert: None,
            cwe: Some(cwe),
            wasc: Some(2),
            references: vec![
                "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/".to_string(),
                "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/".to_string(),
            ],
        },
    }
}
