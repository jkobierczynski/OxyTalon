//! The `api_authz` job (D1): the authorization matrix of a stored API model.
//!
//! Operations are rows and identities (session profiles plus the built-in
//! `unauthenticated`) are columns. Each cell sends the identity's own
//! captured flow for the operation, or the operation's seed flow, under that
//! identity, and compares the reply with the policy's first identity (the
//! reference). The expected policy is the setting `api.authz.policy.<api_id>`
//! ([`oxytalon_apimodel::authz::Policy`]); a mismatch with it raises
//! `api/authz/missing-authentication`, `api/authz/bfla` or
//! `api/authz/bola`. A matrix without a saved policy keeps Low "same
//! resource" findings; an Unknown cell with a saved policy raises nothing.
//!
//! Unsafe operations stay out unless asked; when included, every captured id
//! slot is replaced by a non-existent id (999999999 or an all-zero UUID), so
//! the request reaches the handler without touching data. Findings from
//! those probes have Low confidence.
//!
//! A Send-class job: audited `api_authz.start`, gated by the `api` module,
//! every send through the scope-checked connector.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_apimodel::Api;
use oxytalon_apimodel::authz::{Expect, Policy, UNAUTHENTICATED};
use oxytalon_model::{
    Confidence, Dedup, Error, Evidence, Issue, Location as EvLocation, Origin, Severity, Taxonomy,
};
use oxytalon_replay::{SendOptions, Target};
use oxytalon_store::{
    ApiOperationRow, FindingFlow, FlowSource, JobProgress, JobRecord, JobResult, VerifyOutcome,
    now_ms,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::access::{
    self, AccessVerdict, DEFAULT_SIMILARITY, IdGroup, IdSlot, RespView, apply_id, discover_ids,
    request_line, strip_credentials,
};
use crate::active::request_target;
use crate::apis::{ApiFilter, MODULE, base_of};
use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::session::SessionSel;
use crate::{Engine, EventKind};

const KIND: &str = "api_authz";
const COMPONENT: &str = "access";
const DEFAULT_RATE: f64 = 10.0;
const DEFAULT_MAX_REQUESTS: u64 = 500;
/// The hard cap on cell probes one job sends.
pub const MAX_REQUESTS: u64 = 5_000;
const DEFAULT_TIMEOUT_MS: u64 = 15_000;

/// The setting key of one API's expected authorization policy.
pub fn policy_key(api_id: i64) -> String {
    format!("api.authz.policy.{api_id}")
}

/// `GetApiAuthzPolicy`'s JSON request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GetApiAuthzPolicyReq {
    pub api: i64,
}

/// `SetApiAuthzPolicy`'s JSON request (`null` policy clears it).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetApiAuthzPolicyReq {
    pub api: i64,
    #[serde(default)]
    pub policy: Option<Policy>,
}

/// `StartApiAuthz`'s JSON request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StartApiAuthzReq {
    pub api: i64,
    pub identities: Vec<String>,
    pub operations: Vec<String>,
    pub tags: Vec<String>,
    pub path: String,
    pub include_unsafe: bool,
    pub rate: f64,
    pub max_requests: u64,
    pub timeout_ms: u64,
    pub max_duration_ms: u64,
    pub similarity: f64,
    pub dry_run: bool,
}

/// `ApiAuthzMatrix`'s JSON request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiAuthzMatrixReq {
    pub job: i64,
}

/// What one authorization matrix run should do.
#[derive(Debug, Clone, Default)]
pub struct ApiAuthzSpec {
    pub api: i64,
    pub filter: ApiFilter,
    pub identities: Vec<String>,
    pub include_unsafe: bool,
    pub rate: f64,
    pub max_requests: u64,
    pub timeout_ms: u64,
    pub max_duration_ms: u64,
    pub similarity: f64,
}

impl StartApiAuthzReq {
    pub fn into_spec(self) -> ApiAuthzSpec {
        ApiAuthzSpec {
            api: self.api,
            filter: ApiFilter {
                operations: self.operations,
                tags: self.tags,
                path: self.path,
                include_unsafe: self.include_unsafe,
            },
            identities: self.identities,
            include_unsafe: self.include_unsafe,
            rate: self.rate,
            max_requests: self.max_requests,
            timeout_ms: self.timeout_ms,
            max_duration_ms: self.max_duration_ms,
            similarity: self.similarity,
        }
    }
}

impl ApiAuthzSpec {
    fn rate(&self) -> f64 {
        if self.rate <= 0.0 {
            DEFAULT_RATE
        } else {
            self.rate
        }
    }

    fn timeout_ms(&self) -> u64 {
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
            DEFAULT_SIMILARITY
        }
    }

    fn cap(&self) -> u64 {
        if self.max_requests == 0 {
            DEFAULT_MAX_REQUESTS
        } else {
            self.max_requests.min(MAX_REQUESTS)
        }
    }

    fn budget(&self, plan: &Plan) -> u64 {
        (plan.base_cells.len() as u64 + plan.object_cells.len() as u64).min(self.cap())
    }
}

/// One operation × identity cell.
struct BaseCell {
    op_index: usize,
    op_key: String,
    identity: String,
    flow_id: i64,
    unsafe_op: bool,
}

/// One object-level (BOLA) cell: owner's object id placed in the requester's
/// request, sent under the requester.
struct ObjectCell {
    op_index: usize,
    op_key: String,
    requester: String,
    owner: String,
    requester_flow: i64,
    owner_flow: i64,
}

/// The resolved plan: model, rows, policy, identities and cells.
pub(crate) struct Plan {
    api: Api,
    rows: Vec<ApiOperationRow>,
    policy: Policy,
    saved: bool,
    pub(crate) identities: Vec<String>,
    reference: String,
    base_cells: Vec<BaseCell>,
    object_cells: Vec<ObjectCell>,
    skipped_operations: Vec<String>,
    api_id: i64,
}

impl Plan {
    fn cells_for(&self, identity: &str) -> u64 {
        let base = self
            .base_cells
            .iter()
            .filter(|c| c.identity == identity)
            .count() as u64;
        let obj = self
            .object_cells
            .iter()
            .filter(|c| c.requester == identity)
            .count() as u64;
        base + obj
    }

    fn config(&self, spec: &ApiAuthzSpec) -> Value {
        json!({
            "api": self.api_id,
            "identities": self.identities,
            "reference": self.reference,
            "cells": self.base_cells.len(),
            "object_cells": self.object_cells.len(),
            "skipped_operations": self.skipped_operations,
            "include_unsafe": spec.include_unsafe || spec.filter.include_unsafe,
            "rate_per_s": spec.rate(),
            "max_requests": spec.budget(self),
            "timeout_ms": spec.timeout_ms(),
            "similarity": spec.similarity(),
            "saved_policy": self.saved,
        })
    }

    fn describe(&self, spec: &ApiAuthzSpec) -> String {
        format!(
            "authorization matrix of API {}: {} operations, {} identities ({}), {} cells + {} object probes, at most {} requests{}",
            self.api_id,
            self.rows.len() - self.skipped_operations.len().min(self.rows.len()),
            self.identities.len(),
            self.identities.join(", "),
            self.base_cells.len(),
            self.object_cells.len(),
            spec.budget(self),
            if self.saved {
                "; expected policy saved"
            } else {
                "; no saved policy"
            }
        )
    }
}

impl Engine {
    pub(crate) fn load_authz_policy(&self, api_id: i64) -> Result<(Option<Policy>, bool), Error> {
        match self.store().setting(&policy_key(api_id))? {
            None | Some(Value::Null) => Ok((None, false)),
            Some(v) => {
                let p: Policy = serde_json::from_value(v).map_err(|e| {
                    Error::internal(format!(
                        "stored authorization policy of API {api_id} is corrupt: {e}"
                    ))
                })?;
                Ok((Some(p), true))
            }
        }
    }

    /// The expected policy of one API (`{ policy, saved, identities,
    /// operations }`), with each operation's expected cell per identity and
    /// its source, so a client can draw the matrix before any run.
    pub fn api_authz_policy(&self, id: i64) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let summary = self.store().api_summary(id)?;
        let api = self.api_model(id)?;
        let rows = self.store().api_operations(id)?;
        let (policy, saved) = self.load_authz_policy(id)?;
        let pol = policy.clone().unwrap_or_default();
        let identities: Vec<String> = pol.identities.iter().map(|i| i.name.clone()).collect();
        let mut operations = Vec::with_capacity(rows.len());
        for (seq, row) in rows.iter().enumerate() {
            let Some(op) = api.operations.get(seq) else {
                continue;
            };
            let mut expected = serde_json::Map::new();
            for name in &identities {
                let e = pol.expected(op, name);
                expected.insert(
                    name.clone(),
                    json!({ "expect": e.expect.as_str(), "source": e.source }),
                );
            }
            operations.push(json!({
                "seq": seq,
                "key": row.key,
                "method": row.method,
                "template": row.template,
                "operation_id": row.operation_id,
                "safe": row.safe,
                "deprecated": row.deprecated,
                "auth": row.auth,
                "tags": row.tags,
                "roles": op.roles,
                "expected": expected,
            }));
        }
        Ok(json!({
            "api": summary,
            "policy": match policy {
                Some(p) => serde_json::to_value(p).map_err(|e| Error::internal(e.to_string()))?,
                None => Value::Null,
            },
            "saved": saved,
            "identities": identities,
            "operations": operations,
        }))
    }

    /// Set or clear the expected policy of API `id` (audited
    /// `api.authz.policy.set`). `None` removes the setting (unsaved).
    pub fn set_api_authz_policy(
        &self,
        actor: &Origin,
        id: i64,
        policy: Option<Policy>,
    ) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let api = self.api_model(id)?;
        let key = policy_key(id);
        match policy {
            Some(p) => {
                p.check(Some(&api)).map_err(Error::invalid)?;
                let value = serde_json::to_value(&p).map_err(|e| Error::internal(e.to_string()))?;
                let args = json!({
                    "api": id,
                    "identities": p.identities.len(),
                    "rules": p.rules.len(),
                    "marks": p.marks.len(),
                });
                self.store()
                    .set_setting(actor, &key, &value, "api.authz.policy.set", &args)?;
            }
            None => {
                let args = json!({
                    "api": id,
                    "identities": 0,
                    "rules": 0,
                    "marks": 0,
                    "cleared": true,
                });
                self.store()
                    .remove_setting(actor, &key, "api.authz.policy.set", &args)?;
            }
        }
        self.api_authz_policy(id)
    }

    /// Turn a finished job's actual outcomes into marks on the API's policy,
    /// then save it through [`Self::set_api_authz_policy`] (audited).
    pub fn learn_api_authz(
        &self,
        actor: &Origin,
        job_id: i64,
        api_id: i64,
    ) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let job = self.store().job(job_id)?;
        if job.kind != KIND {
            return Err(Error::invalid(format!(
                "job {job_id} is {}, not {KIND}",
                job.kind
            )));
        }
        let results = self
            .job_results(
                job_id,
                oxytalon_store::ResultQuery {
                    limit: 100_000,
                    ..Default::default()
                },
            )?
            .results;
        let (mut policy, _) = self.load_authz_policy(api_id)?;
        let mut p = policy.take().unwrap_or_default();
        for r in &results {
            let Some(extra) = &r.extra else { continue };
            if extra.get("kind").and_then(Value::as_str) == Some("bola") {
                continue;
            }
            let (Some(op), Some(identity), Some(actual)) = (
                extra.get("operation").and_then(Value::as_str),
                extra.get("identity").and_then(Value::as_str),
                extra.get("actual").and_then(Value::as_str),
            ) else {
                continue;
            };
            let allow = match actual {
                "allowed" | "same_resource" => Some(true),
                "denied" => Some(false),
                _ => None,
            };
            if let Some(allow) = allow {
                p.mark(op, identity, allow);
            }
        }
        self.set_api_authz_policy(actor, api_id, Some(p))
    }

    fn plan_api_authz(&self, spec: &ApiAuthzSpec) -> Result<Plan, Error> {
        self.require_module(MODULE)?;
        let api = self.api_model(spec.api)?;
        let rows = self.store().api_operations(spec.api)?;
        let (policy, saved) = self.load_authz_policy(spec.api)?;
        let policy = policy.unwrap_or_default();
        let identities: Vec<String> = if spec.identities.is_empty() {
            policy.identities.iter().map(|i| i.name.clone()).collect()
        } else {
            let mut out = Vec::new();
            for name in &spec.identities {
                let name = name.trim();
                if name.is_empty() {
                    return Err(Error::invalid("an identity name is empty"));
                }
                if !out.iter().any(|x: &String| x == name) {
                    out.push(name.to_string());
                }
            }
            out
        };
        if identities.is_empty() {
            return Err(Error::invalid(
                "name at least one identity (or save a policy listing them)",
            ));
        }
        if identities.len() > oxytalon_apimodel::authz::MAX_IDENTITIES {
            return Err(Error::invalid(format!(
                "at most {} identities",
                oxytalon_apimodel::authz::MAX_IDENTITIES
            )));
        }
        for name in &identities {
            if name != UNAUTHENTICATED {
                self.session_use(&SessionSel::named(name.clone()))?;
            }
        }
        let reference = identities[0].clone();
        let own_flows = self.reader().api_identity_flows(spec.api)?;
        let own: HashMap<(i64, String), i64> = own_flows
            .into_iter()
            .map(|(seq, id, flow)| ((seq, id), flow))
            .collect();
        let include_unsafe = spec.include_unsafe || spec.filter.include_unsafe;
        let filter = ApiFilter {
            include_unsafe,
            ..spec.filter.clone()
        };
        let mut base_cells = Vec::new();
        let mut object_cells = Vec::new();
        let mut skipped_operations = Vec::new();
        for (seq, row) in rows.iter().enumerate() {
            let Some(_op) = api.operations.get(seq) else {
                continue;
            };
            if !filter.keeps(row) {
                continue;
            }
            let mut own_for_op: BTreeMap<String, i64> = BTreeMap::new();
            for identity in &identities {
                if let Some(&fid) = own.get(&(seq as i64, identity.clone())) {
                    own_for_op.insert(identity.clone(), fid);
                }
            }
            let has_request = row.seed_flow_id.is_some() || !own_for_op.is_empty();
            if !has_request {
                skipped_operations.push(row.key.clone());
                continue;
            }
            let unsafe_op = !row.safe;
            for identity in &identities {
                let flow_id = own_for_op.get(identity).copied().or(row.seed_flow_id);
                if let Some(flow_id) = flow_id {
                    base_cells.push(BaseCell {
                        op_index: seq,
                        op_key: row.key.clone(),
                        identity: identity.clone(),
                        flow_id,
                        unsafe_op,
                    });
                }
            }
            if !unsafe_op {
                let with_own: Vec<&String> = identities
                    .iter()
                    .filter(|i| own_for_op.contains_key(*i))
                    .collect();
                for requester in &with_own {
                    if policy.all_objects(requester) {
                        continue;
                    }
                    for owner in &with_own {
                        if requester == owner {
                            continue;
                        }
                        object_cells.push(ObjectCell {
                            op_index: seq,
                            op_key: row.key.clone(),
                            requester: (*requester).clone(),
                            owner: (*owner).clone(),
                            requester_flow: own_for_op[*requester],
                            owner_flow: own_for_op[*owner],
                        });
                    }
                }
            }
        }
        if base_cells.is_empty() {
            return Err(Error::invalid(format!(
                "API {} gives no cell to test (no matching operation with a request)",
                spec.api
            )));
        }
        Ok(Plan {
            api,
            rows,
            policy,
            saved,
            identities,
            reference,
            base_cells,
            object_cells,
            skipped_operations,
            api_id: spec.api,
        })
    }

    /// Start an authorization-matrix job.
    pub fn start_api_authz(
        self: &Arc<Self>,
        actor: &Origin,
        spec: ApiAuthzSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module(MODULE)?;
        let plan = self.plan_api_authz(&spec)?;
        let total = spec.budget(&plan);
        let config = plan.config(&spec);
        let target = self
            .api_base_urls(spec.api)
            .ok()
            .and_then(|mut v| (!v.is_empty()).then(|| v.remove(0)))
            .unwrap_or_default();
        let job = self.store().create_job(
            actor,
            KIND,
            &target,
            &[],
            &config,
            total,
            "api_authz.start",
            &config,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        self.publish_job(&job.actor, job.id, KIND, &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run(engine, id, spec, plan, live, rx).await;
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
        let target = self
            .api_base_urls(spec.api)
            .ok()
            .and_then(|mut v| (!v.is_empty()).then(|| v.remove(0)))
            .unwrap_or_default();
        Ok(JobRecord {
            id: 0,
            kind: KIND.into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target,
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

    /// The agent cost: planned cells plus session macro extras.
    pub(crate) fn api_authz_planned(&self, spec: &ApiAuthzSpec) -> Result<u64, Error> {
        let plan = self.plan_api_authz(spec)?;
        let mut total = spec.budget(&plan);
        for identity in &plan.identities {
            if identity == UNAUTHENTICATED {
                continue;
            }
            let (_, cfg) = self.session_config(identity)?;
            total = total.saturating_add(cfg.extra_requests(plan.cells_for(identity)));
        }
        Ok(total)
    }

    /// A job's results as a matrix: rows = operations, columns = identities,
    /// each cell expected/actual/status/finding.
    pub fn api_authz_matrix(&self, req: &ApiAuthzMatrixReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let job = self.store().job(req.job)?;
        if job.kind != KIND {
            return Err(Error::invalid(format!(
                "job {} is {}, not {KIND}",
                req.job, job.kind
            )));
        }
        let results = self
            .job_results(
                req.job,
                oxytalon_store::ResultQuery {
                    limit: 100_000,
                    ..Default::default()
                },
            )?
            .results;
        let identities: Vec<String> = job
            .config
            .get("identities")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let mut order: Vec<String> = Vec::new();
        let mut cells: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
        let mut findings: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
        for r in &results {
            let Some(extra) = &r.extra else { continue };
            let (Some(op), Some(identity)) = (
                extra.get("operation").and_then(Value::as_str),
                extra.get("identity").and_then(Value::as_str),
            ) else {
                continue;
            };
            if !order.iter().any(|o| o == op) {
                order.push(op.to_string());
            }
            let cell = json!({
                "expected": extra.get("expected"),
                "source": extra.get("source"),
                "actual": extra.get("actual"),
                "status": extra.get("status"),
                "similarity": extra.get("similarity"),
                "finding": extra.get("finding"),
                "kind": extra.get("kind"),
                "owner": extra.get("owner"),
                "flow_id": r.flow_id,
            });
            let is_bola = extra.get("kind").and_then(Value::as_str) == Some("bola");
            let has_finding = extra.get("finding").and_then(Value::as_str).is_some();
            let row = cells.entry(op.to_string()).or_default();
            // A BOLA finding on the same operation and identity is the more
            // specific result; keep it as the cell's finding.
            let take = match row.get(identity) {
                None => true,
                Some(old) => {
                    if is_bola {
                        true
                    } else {
                        let old_kind = old.get("kind").and_then(Value::as_str);
                        let old_finding = old.get("finding").and_then(Value::as_str).is_some();
                        old_kind == Some("bola") || (!old_finding && has_finding)
                    }
                }
            };
            if take {
                row.insert(identity.to_string(), cell);
            }
            if let Some(f) = extra.get("finding").and_then(Value::as_str) {
                findings
                    .entry(op.to_string())
                    .or_default()
                    .entry(identity.to_string())
                    .or_default()
                    .push(f.to_string());
            }
        }
        let mut rows_json = Vec::with_capacity(order.len());
        for op in &order {
            let row = cells.get(op).cloned().unwrap_or_default();
            rows_json.push(json!({
                "operation": op,
                "cells": row,
            }));
        }
        Ok(json!({
            "job": req.job,
            "kind": job.kind,
            "state": job.state,
            "saved_policy": job.config.get("saved_policy").cloned().unwrap_or(Value::Bool(false)),
            "identities": identities,
            "operations": order,
            "rows": rows_json,
            "findings": findings,
            "summary": job.summary,
        }))
    }
}

/// Strip captured credentials, then for an unsafe operation replace every
/// object id with a non-existent one (999999999 or the all-zero UUID).
fn prepared_request(request: &[u8], unsafe_op: bool) -> Vec<u8> {
    let stripped = strip_credentials(request);
    if !unsafe_op {
        return stripped;
    }
    let ids = discover_ids(&stripped);
    let mut out = stripped;
    for id in ids {
        let replacement = if id.value.contains('-') && id.value.len() == 36 {
            "00000000-0000-0000-0000-000000000000"
        } else {
            "999999999"
        };
        if let Some(modified) = apply_id(&out, &id.slot, replacement) {
            out = modified;
        }
    }
    // Short numeric path ids (`/orders/1`) are not id-shaped enough for
    // discover_ids, but the operation's path slot is still an object id.
    let (_, target) = request_line(&out);
    let path = target.split('?').next().unwrap_or("/");
    for (i, seg) in path.split('/').filter(|s| !s.is_empty()).enumerate() {
        if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
            let slot = IdSlot {
                label: format!("path segment {}", i + 1),
                group: IdGroup::Path,
                param: None,
                segment: Some(i),
                keys: None,
            };
            if let Some(modified) = apply_id(&out, &slot, "999999999") {
                out = modified;
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn issue_for(
    check_id: &str,
    title: &str,
    severity: Severity,
    confidence: Confidence,
    identity: &str,
    op_key: &str,
    cwe: u32,
    description: String,
    remediation: &str,
    excerpt: String,
    flow_id: i64,
) -> Issue {
    Issue {
        check_id: check_id.to_string(),
        title: title.to_string(),
        severity,
        confidence,
        dedup: Dedup::Path,
        param: Some(format!("{identity}:{op_key}")),
        description,
        remediation: remediation.to_string(),
        evidence: Evidence {
            flow_id: Some(flow_id),
            location: EvLocation::ResponseBody,
            start: None,
            end: None,
            excerpt,
        },
        taxonomy: Taxonomy {
            zap_alert: None,
            cwe: Some(cwe),
            wasc: Some(2),
            references: vec![
                "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"
                    .into(),
                "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/"
                    .into(),
            ],
        },
    }
}

/// Record one finding on a probe flow, publish it, and return its check id.
#[allow(clippy::too_many_arguments)]
fn raise(
    engine: &Arc<Engine>,
    actor: &Origin,
    target: &Target,
    base: &str,
    template: &str,
    probe_flow: i64,
    job_id: i64,
    known: (VerifyOutcome, String),
    issue: impl FnOnce(i64) -> Issue,
) -> Option<String> {
    let path = format!("{base}{template}");
    let issue = issue(probe_flow);
    let check = issue.check_id.clone();
    let ff = FindingFlow {
        id: probe_flow,
        scheme: target.scheme,
        host: &target.host,
        port: target.port,
        path: &path,
        started_ms: now_ms(),
    };
    // Bound first: the store's guard must be gone before the arms use it.
    let recorded = engine
        .store()
        .record_api_issues(&ff, std::slice::from_ref(&issue), actor);
    match recorded {
        Ok(recorded) => {
            for r in recorded {
                // What the matrix knows decides the tier: a saved policy
                // that denies the cell, or an object handed to another
                // identity, reproduced it; otherwise it stays tentative.
                crate::scan_verify::note_verification(
                    engine,
                    r.finding_id,
                    actor,
                    Some(job_id),
                    "authz-policy",
                    known.0,
                    &[probe_flow],
                    &known.1,
                );
                if r.new || r.reopened {
                    engine.publish(
                        actor,
                        EventKind::FindingRaised {
                            id: r.finding_id,
                            check_id: issue.check_id.clone(),
                            title: crate::cut(issue.title.clone()),
                            severity: issue.severity.as_str().to_string(),
                            host: crate::cut(target.host.clone()),
                            flow_id: probe_flow,
                            reopened: r.reopened,
                        },
                    );
                }
            }
            Some(check)
        }
        Err(e) => {
            tracing::warn!("api_authz: could not record a finding: {e}");
            None
        }
    }
}

/// The stored response of a flow: status and decoded body.
fn stored_response(
    engine: &Engine,
    flow_id: i64,
    limits: &oxytalon_http::DecodeLimits,
) -> Result<(u16, Vec<u8>), Error> {
    let reader = engine.reader();
    let flow = reader.flow(flow_id)?;
    let status = flow.status.unwrap_or(0);
    let msg = flow.original_response.as_ref().or(flow.response.as_ref());
    let body = match msg {
        Some(m) => {
            let raw = reader.body(m.body_hash.as_deref())?;
            let decoded = oxytalon_http::decode_message(&m.head, &raw, m.body_truncated, limits);
            decoded.body
        }
        None => Vec::new(),
    };
    Ok((status, body))
}

/// Request bytes and target of a stored flow.
fn flow_request(engine: &Engine, flow_id: i64) -> Result<(Target, Vec<u8>), Error> {
    let (target, request, _, _) =
        engine.replay_source(crate::replay::ReplaySource::Flow(flow_id))?;
    Ok((crate::active::target_for(&target), request))
}

async fn run(
    engine: Arc<Engine>,
    id: i64,
    spec: ApiAuthzSpec,
    plan: Plan,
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
    opts.timeout = Duration::from_millis(spec.timeout_ms());
    let limits = engine.decode_limits();
    let threshold = spec.similarity();
    let min_interval = Duration::from_secs_f64(1.0 / spec.rate().max(0.001));
    let deadline = (spec.max_duration_ms > 0)
        .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms));

    let (mut sent, refused, mut errors) = (0u64, 0u64, 0u64);
    let mut was_cancelled = false;
    let mut last_send = Instant::now() - min_interval;
    let mut seq = 0u64;

    let (mut n_cells, mut n_allowed, mut n_denied, mut n_errors) = (0u64, 0u64, 0u64, 0u64);
    let mut mismatches: BTreeMap<String, u64> = BTreeMap::new();
    let mut new_findings = 0u64;
    // Reference (status, body) per operation, filled by the reference identity.
    let mut reference_resp: HashMap<usize, (u16, Vec<u8>)> = HashMap::new();

    // Base cells, grouped by operation in plan order (the reference identity
    // is first in `identities`, so its cell comes first per operation).
    for cell in &plan.base_cells {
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
        let Some(row) = plan.rows.get(cell.op_index) else {
            continue;
        };
        let Some(op) = plan.api.operations.get(cell.op_index) else {
            continue;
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

        let loaded = flow_request(&engine, cell.flow_id);
        let (target, raw, base) = match loaded {
            Ok((target, raw)) => {
                let base = base_of(&plan.api, &request_target(&raw));
                (target, raw, base)
            }
            Err(e) => {
                errors += 1;
                n_cells += 1;
                n_errors += 1;
                let expected = plan.policy.expected(op, &cell.identity);
                let _ = engine.store().insert_job_result(&JobResult {
                    job_id: id,
                    seq,
                    flow_id: None,
                    payloads: vec![None],
                    status: None,
                    length: None,
                    time_ms: None,
                    words: None,
                    lines: None,
                    matches: Vec::new(),
                    anomalies: Vec::new(),
                    error: Some(e.message.clone()),
                    refused: false,
                    extra: Some(json!({
                        "operation": cell.op_key,
                        "identity": cell.identity,
                        "expected": expected.expect.as_str(),
                        "source": expected.source,
                        "actual": "error",
                        "status": null,
                        "similarity": null,
                        "kind": if cell.unsafe_op { "unsafe" } else { "cell" },
                    })),
                    outcome: None,
                });
                seq += 1;
                continue;
            }
        };

        let request = prepared_request(&raw, cell.unsafe_op);
        let outcome = engine
            .send_under(
                &live.actor,
                &target,
                &request,
                &cell.identity,
                &opts,
                Some(id),
            )
            .await;
        sent += 1;
        let expected = plan.policy.expected(op, &cell.identity);

        let (actual, status, similarity, flow_id, body) = match outcome {
            Ok(Some(s)) => {
                let flow_id = engine
                    .store_flow_as(
                        &s.flow,
                        FlowSource {
                            component: COMPONENT.into(),
                            job_id: Some(id),
                            identity: Some(cell.identity.clone()),
                            test: Some(format!("authz {}", cell.op_key)),
                            person: None,
                        },
                    )
                    .ok();
                let resp = crate::active::response_from_flow(&s.flow, &limits);
                let status = resp.status;
                let body = resp.body.clone();
                if s.refusal.is_some() || status == 0 {
                    errors += 1;
                    (
                        "error".to_string(),
                        (status != 0).then_some(status),
                        None,
                        flow_id,
                        body,
                    )
                } else if cell.unsafe_op {
                    let actual = if status == 401 || status == 403 {
                        "denied".to_string()
                    } else {
                        "allowed".to_string()
                    };
                    (actual, Some(status), None, flow_id, body)
                } else if status == 401 || status == 403 || (300..=399).contains(&status) {
                    ("denied".to_string(), Some(status), None, flow_id, body)
                } else if (200..=299).contains(&status) {
                    if cell.identity != plan.reference
                        && let Some((rstatus, rbody)) = reference_resp.get(&cell.op_index)
                    {
                        let verdict = access::classify(
                            RespView {
                                status: *rstatus,
                                body: rbody,
                            },
                            Some(RespView {
                                status,
                                body: &body,
                            }),
                            threshold,
                        );
                        match verdict {
                            AccessVerdict::SameResource { similarity } => (
                                "same_resource".to_string(),
                                Some(status),
                                Some(similarity),
                                flow_id,
                                body,
                            ),
                            AccessVerdict::Different { similarity } => (
                                "allowed".to_string(),
                                Some(status),
                                Some(similarity),
                                flow_id,
                                body,
                            ),
                            _ => ("allowed".to_string(), Some(status), None, flow_id, body),
                        }
                    } else {
                        ("allowed".to_string(), Some(status), None, flow_id, body)
                    }
                } else {
                    errors += 1;
                    ("error".to_string(), Some(status), None, flow_id, body)
                }
            }
            _ => {
                errors += 1;
                ("error".to_string(), None, None, None, Vec::new())
            }
        };

        if cell.identity == plan.reference
            && !cell.unsafe_op
            && let Some(status) = status
            && (200..=299).contains(&status)
        {
            reference_resp.insert(cell.op_index, (status, body));
        }

        let served = matches!(actual.as_str(), "allowed" | "same_resource");
        let expected_deny_served = expected.expect == Expect::Deny && served;
        let unknown_same =
            expected.expect == Expect::Unknown && !plan.saved && actual == "same_resource";
        let check: Option<&str> = if expected_deny_served || unknown_same {
            Some(if cell.identity == UNAUTHENTICATED {
                "api/authz/missing-authentication"
            } else {
                "api/authz/bfla"
            })
        } else {
            None
        };

        let mut finding = None;
        if let Some(check) = check
            && let Some(fid) = flow_id
        {
            *mismatches.entry(check.to_string()).or_default() += 1;
            let saved = plan.saved;
            let (severity, confidence) = match check {
                "api/authz/missing-authentication" => {
                    let sev = if saved {
                        if actual == "same_resource" {
                            Severity::High
                        } else {
                            Severity::Medium
                        }
                    } else {
                        Severity::Low
                    };
                    let conf = if cell.unsafe_op {
                        Confidence::Low
                    } else {
                        Confidence::Medium
                    };
                    (sev, conf)
                }
                _ => {
                    let sev = if saved {
                        if actual == "same_resource" {
                            Severity::High
                        } else {
                            Severity::Medium
                        }
                    } else {
                        Severity::Low
                    };
                    let conf = if cell.unsafe_op {
                        Confidence::Low
                    } else {
                        Confidence::Medium
                    };
                    (sev, conf)
                }
            };
            let sim = similarity.map_or(String::new(), |s| {
                format!(", {:.0}% similar to the reference", s * 100.0)
            });
            let desc = match check {
                "api/authz/missing-authentication" => format!(
                    "Operation {} was expected to deny the identity \"{}\" ({}, source {}) but answered HTTP {} ({}). An anonymous client reached a protected function.",
                    cell.op_key,
                    cell.identity,
                    expected.expect.as_str(),
                    expected.source,
                    status.unwrap_or(0),
                    actual
                ),
                _ => format!(
                    "Operation {} was expected to deny the identity \"{}\" ({}, source {}) but answered HTTP {} ({}). The identity was served a function its role does not allow.",
                    cell.op_key,
                    cell.identity,
                    expected.expect.as_str(),
                    expected.source,
                    status.unwrap_or(0),
                    actual
                ),
            };
            let (title, cwe, remediation) = match check {
                "api/authz/missing-authentication" => (
                    "Missing authentication on an API operation",
                    306,
                    "Require authentication on this operation, or correct the documented security requirement if anonymous access is intended.",
                ),
                _ => (
                    "Broken function-level authorization",
                    285,
                    "Check the identity's role or permission against the operation server-side; hide the function from the UI is not enough.",
                ),
            };
            let excerpt = format!(
                "{}: {} identity \"{}\" answered HTTP {}{}",
                cell.op_key,
                expected.expect.as_str(),
                cell.identity,
                status.unwrap_or(0),
                sim
            );
            let known = if !saved {
                (
                    VerifyOutcome::Inconclusive,
                    "no saved policy: the identity may be allowed; save a policy that denies it"
                        .to_string(),
                )
            } else if cell.unsafe_op {
                (
                    VerifyOutcome::Inconclusive,
                    "an unsafe operation, probed with an id that does not exist".to_string(),
                )
            } else {
                (
                    VerifyOutcome::Reproduced,
                    format!(
                        "the saved policy denies \"{}\" ({}), yet it answered HTTP {} ({actual})",
                        cell.identity,
                        expected.source,
                        status.unwrap_or(0)
                    ),
                )
            };
            if let Some(issued) = raise(
                &engine,
                &live.actor,
                &target,
                &base,
                &row.template,
                fid,
                id,
                known,
                |probe| {
                    issue_for(
                        check,
                        title,
                        severity,
                        confidence,
                        &cell.identity,
                        &cell.op_key,
                        cwe,
                        desc.clone(),
                        remediation,
                        excerpt.clone(),
                        probe,
                    )
                },
            ) {
                finding = Some(issued);
                new_findings += 1;
            }
        }

        n_cells += 1;
        match actual.as_str() {
            "allowed" | "same_resource" => n_allowed += 1,
            "denied" => n_denied += 1,
            _ => n_errors += 1,
        }
        let _ = engine.store().insert_job_result(&JobResult {
            job_id: id,
            seq,
            flow_id,
            payloads: vec![None],
            status,
            length: None,
            time_ms: None,
            words: None,
            lines: None,
            matches: Vec::new(),
            anomalies: Vec::new(),
            error: None,
            refused: false,
            extra: Some(json!({
                "operation": cell.op_key,
                "identity": cell.identity,
                "expected": expected.expect.as_str(),
                "source": expected.source,
                "actual": actual,
                "status": status,
                "similarity": similarity,
                "kind": if cell.unsafe_op { "unsafe" } else { "cell" },
                "finding": finding,
            })),
            outcome: None,
        });
        seq += 1;
        {
            let mut p = t.lock();
            p.sent = sent;
            p.refused = refused;
            p.errors = errors;
        }
        t.flush(false);
    }

    // Object-level cells (BOLA), unless the budget or cancel stopped us.
    for cell in &plan.object_cells {
        if !runnable(&mut ctl, &t).await {
            was_cancelled = true;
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
        let Some(row) = plan.rows.get(cell.op_index) else {
            continue;
        };
        let Some(op) = plan.api.operations.get(cell.op_index) else {
            continue;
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
        let _expected = plan.policy.expected(op, &cell.requester);

        let req_loaded = flow_request(&engine, cell.requester_flow);
        let owner_loaded = flow_request(&engine, cell.owner_flow);
        let base_resp = stored_response(&engine, cell.owner_flow, &limits);
        let (target, raw, base, owner_target) = match (req_loaded, owner_loaded, base_resp) {
            (Ok((target, raw)), Ok(_), Ok((ostatus, obody))) => {
                let base = base_of(&plan.api, &request_target(&raw));
                (target, raw, base, Some((ostatus, obody)))
            }
            _ => {
                n_cells += 1;
                n_errors += 1;
                let _ = engine.store().insert_job_result(&JobResult {
                    job_id: id,
                    seq,
                    flow_id: None,
                    payloads: vec![None],
                    status: None,
                    length: None,
                    time_ms: None,
                    words: None,
                    lines: None,
                    matches: Vec::new(),
                    anomalies: Vec::new(),
                    error: Some("could not load object-level request or response".into()),
                    refused: false,
                    extra: Some(json!({
                        "operation": cell.op_key,
                        "identity": cell.requester,
                        "owner": cell.owner,
                        "expected": "deny",
                        "source": "object",
                        "actual": "error",
                        "status": null,
                        "similarity": null,
                        "kind": "bola",
                    })),
                    outcome: None,
                });
                seq += 1;
                continue;
            }
        };
        let (ostatus, obody) = owner_target.unwrap();
        let stripped = strip_credentials(&raw);
        let req_ids = discover_ids(&stripped);
        let owner_req = flow_request(&engine, cell.owner_flow)
            .map(|(_, r)| strip_credentials(&r))
            .unwrap_or_default();
        let owner_ids = discover_ids(&owner_req);
        let mut modified = stripped;
        let mut swapped = false;
        for r in &req_ids {
            for o in &owner_ids {
                if r.slot.group == o.slot.group
                    && r.slot.param == o.slot.param
                    && r.value != o.value
                {
                    if let Some(m) = apply_id(&modified, &r.slot, &o.value) {
                        modified = m;
                        swapped = true;
                    }
                    break;
                }
            }
        }
        if !swapped {
            n_cells += 1;
            let _ = engine.store().insert_job_result(&JobResult {
                job_id: id,
                seq,
                flow_id: None,
                payloads: vec![None],
                status: None,
                length: None,
                time_ms: None,
                words: None,
                lines: None,
                matches: Vec::new(),
                anomalies: Vec::new(),
                error: None,
                refused: false,
                extra: Some(json!({
                    "operation": cell.op_key,
                    "identity": cell.requester,
                    "owner": cell.owner,
                    "expected": "deny",
                    "source": "object",
                    "actual": "skipped",
                    "status": null,
                    "similarity": null,
                    "kind": "bola",
                })),
                outcome: None,
            });
            seq += 1;
            continue;
        }
        let outcome = engine
            .send_under(
                &live.actor,
                &target,
                &modified,
                &cell.requester,
                &opts,
                Some(id),
            )
            .await;
        sent += 1;
        let (actual, status, similarity, flow_id) = match outcome {
            Ok(Some(s)) => {
                let fid = engine
                    .store_flow_as(
                        &s.flow,
                        FlowSource {
                            component: COMPONENT.into(),
                            job_id: Some(id),
                            identity: Some(cell.requester.clone()),
                            test: Some(format!("authz {}", cell.op_key)),
                            person: None,
                        },
                    )
                    .ok();
                let resp = crate::active::response_from_flow(&s.flow, &limits);
                let status = resp.status;
                if s.refusal.is_some() || status == 0 {
                    errors += 1;
                    (
                        "error".to_string(),
                        (status != 0).then_some(status),
                        None,
                        fid,
                    )
                } else if status == 401 || status == 403 || (300..=399).contains(&status) {
                    ("denied".to_string(), Some(status), None, fid)
                } else if (200..=299).contains(&status) {
                    let verdict = access::classify(
                        RespView {
                            status: ostatus,
                            body: &obody,
                        },
                        Some(RespView {
                            status,
                            body: &resp.body,
                        }),
                        threshold,
                    );
                    match verdict {
                        AccessVerdict::SameResource { similarity } => (
                            "same_resource".to_string(),
                            Some(status),
                            Some(similarity),
                            fid,
                        ),
                        AccessVerdict::Different { similarity } => {
                            ("allowed".to_string(), Some(status), Some(similarity), fid)
                        }
                        _ => ("allowed".to_string(), Some(status), None, fid),
                    }
                } else {
                    errors += 1;
                    ("error".to_string(), Some(status), None, fid)
                }
            }
            _ => {
                errors += 1;
                ("error".to_string(), None, None, None)
            }
        };
        let mut finding = None;
        if actual == "same_resource"
            && let Some(fid) = flow_id
        {
            *mismatches.entry("api/authz/bola".to_string()).or_default() += 1;
            let desc = format!(
                "The identity \"{}\" was served the object of the identity \"{}\" on {} (HTTP {}, response {:.0}% similar to the owner's) after placing the owner's object id into its own request. Object-level authorization is missing.",
                cell.requester,
                cell.owner,
                cell.op_key,
                status.unwrap_or(0),
                similarity.unwrap_or(0.0) * 100.0
            );
            let excerpt = format!(
                "{}: requester \"{}\" served owner \"{}\"'s object (HTTP {}, {:.0}% similar)",
                cell.op_key,
                cell.requester,
                cell.owner,
                status.unwrap_or(0),
                similarity.unwrap_or(0.0) * 100.0
            );
            if let Some(issued) = raise(
                &engine,
                &live.actor,
                &target,
                &base,
                &row.template,
                fid,
                id,
                (
                    VerifyOutcome::Reproduced,
                    format!(
                        "\"{}\" was served \"{}\"'s object after swapping in its id",
                        cell.requester, cell.owner
                    ),
                ),
                |probe| {
                    issue_for(
                        "api/authz/bola",
                        "Broken object-level authorization (BOLA)",
                        Severity::High,
                        Confidence::Medium,
                        &cell.requester,
                        &cell.op_key,
                        639,
                        desc.clone(),
                        "Check server-side that the authenticated identity owns (or may see) the object named by the id before returning it.",
                        excerpt.clone(),
                        probe,
                    )
                },
            ) {
                finding = Some(issued);
                new_findings += 1;
            }
        }
        n_cells += 1;
        match actual.as_str() {
            "allowed" | "same_resource" => n_allowed += 1,
            "denied" => n_denied += 1,
            _ => n_errors += 1,
        }
        let _ = engine.store().insert_job_result(&JobResult {
            job_id: id,
            seq,
            flow_id,
            payloads: vec![Some(format!("owner {}", cell.owner))],
            status,
            length: None,
            time_ms: None,
            words: None,
            lines: None,
            matches: Vec::new(),
            anomalies: Vec::new(),
            error: None,
            refused: false,
            extra: Some(json!({
                "operation": cell.op_key,
                "identity": cell.requester,
                "owner": cell.owner,
                "expected": "deny",
                "source": "object",
                "actual": actual,
                "status": status,
                "similarity": similarity,
                "kind": "bola",
                "finding": finding,
            })),
            outcome: None,
        });
        seq += 1;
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
            "api": plan.api_id,
            "cells": n_cells,
            "allowed": n_allowed,
            "denied": n_denied,
            "errors": n_errors,
            "mismatches": mismatches,
            "skipped_operations": plan.skipped_operations,
            "saved_policy": plan.saved,
            "new_findings": new_findings,
        }));
    }
    t.finish(&live, was_cancelled, None);
}
