//! The API workbench's stored models (module `api`, A2 of the design in
//! `docs/design/API security workbench — design and PR plan.md`).
//!
//! An OpenAPI or Swagger import stores the API model it describes
//! (`oxytalon_apimodel::Api`) next to its seed flows, one row per
//! operation, each naming the request the import built for it. Reads list
//! and show the models; a model is a scan target ([`ApiFilter`]): its
//! operations' seed flows, safe operations only unless asked. Nothing here
//! sends. Creating a model is audited with its import (`api.create`),
//! deleting it `api.delete`.
//!
//! Coverage (A3): every flow the passive scanner sees, and every flow a
//! tool stores, is matched against the stored models ([`Engine::observe_api`]):
//! the operation it called and the documented parameters it carried go to
//! `api_hits`, and so do requests to a model's hosts that match no
//! operation (by inferred route). Responses the passive scanner sees are
//! checked for conformance (a documented status, the response schema,
//! properties the schema does not declare); findings, source `api`:
//! `api/undocumented-response-field` and `api/undocumented-endpoint`.
//! Matching is derived data: not audited, rebuilt by a passive rescan or
//! [`Engine::rematch_api`] (audited `api.rematch`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use oxytalon_apimodel::observe::{self, Conformance, Exchange};
use oxytalon_apimodel::{Api, Match, Router, Security};
use oxytalon_model::{
    Confidence, Dedup, Error, Evidence, Issue, Location as FindingLocation, Origin, Scheme,
    Severity, Taxonomy,
};
use oxytalon_store::{
    ApiHitGroup, ApiOperationRow, ApiSummary, FindingFlow, NewApi, NewApiHit, NewApiOperation,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Engine, EventKind};

/// The module's id.
pub const MODULE: &str = "api";

/// How many stored flows a new model is matched against at import.
pub const REMATCH_ON_IMPORT: u32 = 5000;

/// Which operations of a stored model to take as scan targets. Empty
/// lists mean all; every given condition must hold.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiFilter {
    /// Operation keys (`GET /pets/{petId}`) or operation ids.
    pub operations: Vec<String>,
    /// Operations carrying any of these tags.
    pub tags: Vec<String>,
    /// A glob over the path template (`/pets/*`; `*` matches anything,
    /// `/` included).
    pub path: String,
    /// Also operations that change data (non-GET/HEAD/OPTIONS). Off by
    /// default, as for imports.
    pub include_unsafe: bool,
}

impl ApiFilter {
    pub(crate) fn keeps(&self, op: &ApiOperationRow) -> bool {
        (self.include_unsafe || op.safe)
            && (self.operations.is_empty()
                || self
                    .operations
                    .iter()
                    .any(|k| k.trim() == op.key || op.operation_id.as_deref() == Some(k.trim())))
            && (self.tags.is_empty() || self.tags.iter().any(|t| op.tags.contains(t)))
            && (self.path.is_empty() || glob(self.path.trim(), &op.template))
    }

    /// One line for job descriptions.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if !self.operations.is_empty() {
            parts.push(format!("operations {}", self.operations.join(", ")));
        }
        if !self.tags.is_empty() {
            parts.push(format!("tags {}", self.tags.join(", ")));
        }
        if !self.path.is_empty() {
            parts.push(format!("path {}", self.path));
        }
        if self.include_unsafe {
            parts.push("unsafe included".into());
        }
        parts.join("; ")
    }
}

/// `*` matches any run of characters.
fn glob(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut rest = text;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            let Some(r) = rest.strip_prefix(part) else {
                return false;
            };
            rest = r;
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else {
            match rest.find(part) {
                Some(at) => rest = &rest[at + part.len()..],
                None => return false,
            }
        }
    }
    true
}

/// The rows to store for a model; `seed` maps an operation key to the index
/// of the import request built for it.
pub(crate) fn new_api(
    api: &Api,
    sha256: String,
    seed: impl Fn(&str) -> Option<usize>,
) -> Result<NewApi, Error> {
    let model_json = serde_json::to_string(api).map_err(|e| Error::internal(e.to_string()))?;
    Ok(NewApi {
        kind: api.kind.as_str().to_string(),
        title: api.title.clone(),
        version: api.version.clone().unwrap_or_default(),
        sha256,
        model_json,
        operations: api
            .operations
            .iter()
            .map(|op| NewApiOperation {
                key: op.key.clone(),
                method: op.method.clone(),
                template: op.path.clone(),
                operation_id: op.operation_id.clone(),
                safe: op.safe,
                deprecated: op.deprecated,
                auth: match &op.security {
                    Security::Unspecified => "unspecified",
                    Security::Public => "public",
                    Security::Required { .. } => "required",
                }
                .to_string(),
                tags: op.tags.clone(),
                seed: seed(&op.key),
            })
            .collect(),
    })
}

/// `GetApi`'s request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GetApiReq {
    pub id: i64,
    /// Include the whole model (schemas, parameters, responses).
    pub model: bool,
    /// Only these operations.
    pub filter: Option<ApiFilter>,
}

impl Engine {
    /// The stored models, newest first, each with its servers.
    pub fn apis_json(&self) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let list = self.store().apis()?;
        let mut out = Vec::with_capacity(list.len());
        for s in list {
            let servers = self.api_model(s.id).map(|a| a.servers).unwrap_or_default();
            out.push(json!({ "api": s, "servers": servers }));
        }
        Ok(json!({ "apis": out }))
    }

    /// One stored model: summary, servers, security schemes and operations
    /// (filtered when asked), and the whole model when asked.
    pub fn api_json(&self, req: &GetApiReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let summary = self.store().api_summary(req.id)?;
        let api = self.api_model(req.id)?;
        let rows = self.store().api_operations(req.id)?;
        let filter = req.filter.clone().map(|mut f| {
            // A read shows unsafe operations unless the filter asks otherwise.
            f.include_unsafe = true;
            f
        });
        let ops: Vec<&ApiOperationRow> = rows
            .iter()
            .filter(|r| filter.as_ref().is_none_or(|f| f.keeps(r)))
            .collect();
        let mut out = json!({
            "api": summary,
            "servers": api.servers,
            "security_schemes": api.security_schemes.keys().collect::<Vec<_>>(),
            "operations": ops,
        });
        if req.model {
            out["model"] =
                serde_json::to_value(&api).map_err(|e| Error::internal(e.to_string()))?;
        }
        Ok(out)
    }

    /// A stored model.
    pub fn api_model(&self, id: i64) -> Result<Api, Error> {
        let text = self.store().api_model_json(id)?;
        serde_json::from_str(&text)
            .map_err(|e| Error::internal(format!("stored API {id} does not read back: {e}")))
    }

    /// Delete a stored model (audited `api.delete`); its import and seed
    /// flows stay. Agents go through `Action::ApiDelete`.
    pub fn delete_api(&self, actor: &Origin, id: i64) -> Result<ApiSummary, Error> {
        self.require_module(MODULE)?;
        let gone = self.store().delete_api(actor, id)?;
        self.api_models_changed();
        Ok(gone)
    }

    /// The seed flows of a model's operations the filter keeps, in the
    /// model's order: what a scan with an API target starts from.
    pub fn api_flow_ids(&self, id: i64, filter: &ApiFilter) -> Result<Vec<i64>, Error> {
        self.require_module(MODULE)?;
        let rows = self.store().api_operations(id)?;
        let kept: Vec<&ApiOperationRow> = rows.iter().filter(|r| filter.keeps(r)).collect();
        let ids: Vec<i64> = kept.iter().filter_map(|r| r.seed_flow_id).collect();
        if ids.is_empty() {
            let why = if kept.is_empty() {
                let unsafe_note = if filter.include_unsafe {
                    ""
                } else {
                    " (unsafe operations are left out unless included)"
                };
                format!("no operation of API {id} matches{unsafe_note}")
            } else {
                format!(
                    "the {} operation(s) of API {id} that match have no request (the import left them out)",
                    kept.len()
                )
            };
            return Err(Error::invalid(why));
        }
        Ok(ids)
    }

    /// The base URLs a model's servers name (`https://api.test:8443/v1/`),
    /// for scans that take origins rather than requests (templates).
    /// Servers without a host are left out.
    pub fn api_base_urls(&self, id: i64) -> Result<Vec<String>, Error> {
        self.require_module(MODULE)?;
        let api = self.api_model(id)?;
        let urls: Vec<String> = api
            .servers
            .iter()
            .filter(|s| !s.host.is_empty())
            .map(|s| {
                let scheme = if s.scheme.is_empty() {
                    "https"
                } else {
                    &s.scheme
                };
                let default = if scheme == "http" { 80 } else { 443 };
                let host = if s.host.contains(':') {
                    format!("[{}]", s.host)
                } else {
                    s.host.clone()
                };
                let port = if s.port == 0 || s.port == default {
                    String::new()
                } else {
                    format!(":{}", s.port)
                };
                format!("{scheme}://{host}{port}{}/", s.base_path)
            })
            .collect();
        if urls.is_empty() {
            return Err(Error::invalid(format!(
                "API {id} names no server with a host; import it with a base URL"
            )));
        }
        Ok(urls)
    }
}

/// A stored model ready for matching.
pub(crate) struct Compiled {
    pub(crate) id: i64,
    pub(crate) api: Api,
    router: Router,
    /// A gRPC model's schemas, ready to decode its messages.
    pub(crate) grpc: Option<Arc<oxytalon_grpc::Schemas>>,
    /// The model names server hosts (so traffic to them that matches no
    /// operation is "unmatched", not someone else's).
    named_hosts: bool,
}

/// The stored models, compiled (see [`Engine::api_models`]).
#[derive(Default)]
pub(crate) struct Models {
    pub(crate) list: Vec<Compiled>,
}

/// Components whose requests to undocumented routes are tests, not
/// discoveries: left out of the unmatched list unless asked.
pub const TOOL_SOURCES: &[&str] = &[
    "fuzz",
    "race",
    "active",
    "template",
    "smuggle",
    "miner",
    "sequencer",
    "compare",
    "access",
    "auth",
    "workflow",
    "websocket",
];

/// Components that attack parameters (for "attacked" in coverage).
const ATTACKERS: &[&str] = &["fuzz", "active", "miner", "template", "access", "workflow"];

/// File extensions of static assets, never counted as undocumented
/// endpoints.
const STATIC_EXT: &[&str] = &[
    "js", "mjs", "css", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "woff",
    "woff2", "ttf", "otf", "eot", "mp4", "webm", "mp3", "html", "htm", "txt",
];

/// What matching one flow did.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Observed {
    /// It was linked to a model (an operation, or a route on its hosts).
    pub linked: bool,
    pub issues: u64,
    pub new_findings: u64,
}

/// The flow being matched.
pub(crate) struct Seen<'a> {
    pub id: i64,
    pub scheme: Scheme,
    pub host: &'a str,
    pub port: u16,
    pub started_ms: i64,
    /// The person's browser or the browser crawler.
    pub browser: bool,
    /// The component that sent it, when known now.
    pub component: Option<&'a str>,
    /// Check the response for conformance and raise findings (the passive
    /// scanner's pass; tools' stored probes are only linked).
    pub full: bool,
    pub ex: Exchange<'a>,
}

/// The operations a request to a model's GraphQL endpoint called: one
/// hit per root field, with the arguments it was given; a root field the
/// schema does not have is unmatched (`query secretField`). Requests that
/// select only introspection fields, or do not parse, give none.
fn graphql_hits(m: &Compiled, ex: &Exchange<'_>, hits: &mut Vec<NewApiHit>) {
    for c in oxytalon_apimodel::graphql::calls(ex) {
        let route = format!("{} {}", c.operation_type, c.field);
        if hits.iter().any(|h| h.api_id == m.id && h.route == route) {
            continue;
        }
        match m
            .router
            .graphql(&[(c.operation_type.as_str(), c.field.as_str())])
            .first()
        {
            Some(&index) => {
                let op = &m.api.operations[index];
                let params = op
                    .params
                    .iter()
                    .filter(|p| {
                        p.location == oxytalon_apimodel::ParamLoc::Argument
                            && c.args.contains(&p.name)
                    })
                    .map(|p| format!("argument:{}", p.name))
                    .collect();
                hits.push(NewApiHit {
                    api_id: m.id,
                    op_seq: Some(index as i64),
                    kind: "operation",
                    route: op.key.clone(),
                    params,
                    conformance: None,
                });
            }
            None => hits.push(NewApiHit {
                api_id: m.id,
                op_seq: None,
                kind: "unmatched",
                route,
                params: Vec::new(),
                conformance: None,
            }),
        }
    }
}

fn is_static(target: &str) -> bool {
    let path = target.split(['?', '#']).next().unwrap_or("");
    let last = path.rsplit('/').next().unwrap_or("");
    last.rsplit_once('.')
        .is_some_and(|(_, ext)| STATIC_EXT.contains(&ext.to_ascii_lowercase().as_str()))
}

/// The server base path a target is under (for findings' paths).
pub(crate) fn base_of(api: &Api, target: &str) -> String {
    let path = target.split(['?', '#']).next().unwrap_or("");
    api.servers
        .iter()
        .map(|s| s.base_path.trim_end_matches('/'))
        .filter(|b| !b.is_empty() && (path == *b || path.starts_with(&format!("{b}/"))))
        .max_by_key(|b| b.len())
        .unwrap_or("")
        .to_string()
}

/// `/api/v1/admin/{id}/export` → its first segment below the base path.
pub(crate) fn first_segment<'a>(path: &'a str, base: &str) -> &'a str {
    path.strip_prefix(base)
        .unwrap_or(path)
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("")
}

impl Engine {
    /// The stored models, compiled; loaded on first use after a change.
    pub(crate) fn api_models(&self) -> Arc<Models> {
        let mut slot = self.api_models.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(m) = slot.as_ref() {
            return m.clone();
        }
        let mut list = Vec::new();
        // Bound first: a guard in the match head would live through it.
        let apis = self.store().apis();
        match apis {
            Ok(apis) => {
                for s in apis {
                    match self.api_model(s.id) {
                        Ok(api) => list.push(Compiled {
                            id: s.id,
                            router: api.router(),
                            grpc: crate::grpc::schemas_of(s.id, &api),
                            named_hosts: api.servers.iter().any(|s| !s.host.is_empty()),
                            api,
                        }),
                        Err(e) => {
                            tracing::warn!(api = s.id, error = %e.message, "API model not loaded")
                        }
                    }
                }
            }
            Err(e) => tracing::warn!(error = %e.message, "API models not loaded"),
        }
        let m = Arc::new(Models { list });
        *slot = Some(m.clone());
        m
    }

    /// Drop the compiled models (a model was stored or deleted).
    pub(crate) fn api_models_changed(&self) {
        *self.api_models.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    /// Match one flow against the stored models: record its links and,
    /// on the passive scanner's pass, conformance and findings. Never
    /// fails: errors are logged.
    pub(crate) fn observe_api(&self, seen: &Seen<'_>) -> Observed {
        if !self.module_enabled(MODULE) {
            return Observed::default();
        }
        let models = self.api_models();
        if models.list.is_empty() {
            return Observed::default();
        }
        let mut hits = Vec::new();
        let mut raised: Vec<(String, Issue)> = Vec::new();
        let mut served = false;
        for m in &models.list {
            if !m.api.serves(seen.host, seen.port) {
                continue;
            }
            served = true;
            if m.router.is_graphql_endpoint(seen.ex.target) {
                graphql_hits(m, &seen.ex, &mut hits);
                continue;
            }
            match m.router.route(seen.ex.method, seen.ex.target) {
                Match::Operation { index, params } => {
                    let op = &m.api.operations[index];
                    let mut present = observe::present_params(op, &params, &seen.ex);
                    if let Some(schemas) = &m.grpc {
                        crate::grpc::present_fields(schemas, op, &seen.ex, &mut present);
                    }
                    let c = if seen.full {
                        observe::check_response(&m.api, op, &seen.ex)
                    } else {
                        Conformance::default()
                    };
                    if seen.full
                        && !c.undeclared.is_empty()
                        && seen.ex.status.is_some_and(|s| (200..300).contains(&s))
                    {
                        let path = format!("{}{}", base_of(&m.api, seen.ex.target), op.path);
                        raised.push((path, field_issue(seen.id, m.id, &op.key, &c.undeclared)));
                    }
                    hits.push(NewApiHit {
                        api_id: m.id,
                        op_seq: Some(index as i64),
                        kind: "operation",
                        route: op.key.clone(),
                        params: present,
                        conformance: (!c.is_clean())
                            .then(|| serde_json::to_string(&c).unwrap_or_default()),
                    });
                }
                Match::MethodNotDocumented { indexes } => {
                    let path = indexes
                        .first()
                        .map(|&i| m.api.operations[i].path.clone())
                        .unwrap_or_default();
                    hits.push(NewApiHit {
                        api_id: m.id,
                        op_seq: None,
                        kind: "method",
                        route: path,
                        params: Vec::new(),
                        conformance: None,
                    });
                }
                Match::None => {
                    if !m.named_hosts || is_static(seen.ex.target) {
                        continue;
                    }
                    let route = oxytalon_apimodel::infer_route(seen.ex.target);
                    let found_by = seen.browser || seen.component == Some("discover");
                    if seen.full
                        && found_by
                        && seen.ex.status.is_some_and(|s| (200..300).contains(&s))
                    {
                        let base = base_of(&m.api, seen.ex.target);
                        let seg = first_segment(&route, &base);
                        let sibling_auth = m.api.operations.iter().any(|o| {
                            o.security.requires_auth() && first_segment(&o.path, "") == seg
                        });
                        let open = sibling_auth && !observe::carries_credentials(&m.api, &seen.ex);
                        raised.push((
                            route.clone(),
                            endpoint_issue(seen.id, m.id, seen.ex.method, &route, open),
                        ));
                    }
                    hits.push(NewApiHit {
                        api_id: m.id,
                        op_seq: None,
                        kind: "unmatched",
                        route,
                        params: Vec::new(),
                        conformance: None,
                    });
                }
            }
        }
        if !served {
            return Observed::default();
        }
        if let Err(e) = self.store().record_api_hits(seen.id, &hits) {
            tracing::warn!(flow = seen.id, error = %e.message, "API hits not stored");
        }
        let mut new = 0;
        for (path, issue) in &raised {
            let ff = FindingFlow {
                id: seen.id,
                scheme: seen.scheme,
                host: seen.host,
                port: seen.port,
                path,
                started_ms: seen.started_ms,
            };
            match self
                .store()
                .record_api_issues(&ff, std::slice::from_ref(issue), &Origin::System)
            {
                Ok(recorded) => {
                    for r in recorded {
                        if r.new {
                            new += 1;
                        }
                        if r.new || r.reopened {
                            self.publish(
                                &Origin::System,
                                EventKind::FindingRaised {
                                    id: r.finding_id,
                                    check_id: issue.check_id.clone(),
                                    title: crate::cut(issue.title.clone()),
                                    severity: issue.severity.as_str().to_string(),
                                    host: crate::cut(seen.host.to_string()),
                                    flow_id: seen.id,
                                    reopened: r.reopened,
                                },
                            );
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(flow = seen.id, error = %e.message, "API findings not stored")
                }
            }
        }
        Observed {
            linked: !hits.is_empty(),
            issues: raised.len() as u64,
            new_findings: new,
        }
    }

    /// Link a flow a tool stored (not passively scanned) to the models:
    /// the operation and parameters only, no conformance or findings.
    pub(crate) fn observe_tool_flow(
        &self,
        id: i64,
        flow: &oxytalon_model::NewFlow,
        component: &str,
    ) {
        if !self.module_enabled(MODULE) || self.api_models().list.is_empty() {
            return;
        }
        self.observe_api(&Seen {
            id,
            scheme: flow.scheme,
            host: &flow.host,
            port: flow.port,
            started_ms: flow.started_ms,
            browser: false,
            component: Some(component),
            full: false,
            ex: Exchange {
                method: &flow.method,
                target: &flow.target,
                request_head: &flow.request.head,
                request_body: &flow.request.body,
                status: flow.status,
                response_head: None,
                response_body: None,
            },
        });
    }

    /// Match stored flows again for one model (after it was stored, or on
    /// request): its links are rebuilt from the newest `limit` flows to its
    /// hosts (every host for a model that names none), each checked the way
    /// the passive scanner checks it. Audited `api.rematch`.
    pub fn rematch_api(&self, actor: &Origin, id: i64, limit: u32) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let limit = if limit == 0 {
            20_000
        } else {
            limit.min(200_000)
        };
        let api = self.api_model(id)?;
        let hosts: Vec<String> = api
            .servers
            .iter()
            .filter(|s| !s.host.is_empty())
            .map(|s| s.host.clone())
            .collect();
        let ids = self.reader().flow_ids_for_hosts(&hosts, limit)?;
        self.api_models_changed();
        self.store().clear_api_hits(id)?;
        let mut matched = 0u64;
        let mut new_findings = 0u64;
        for &fid in &ids {
            match self.rematch_flow(fid) {
                Ok(Some(o)) => {
                    matched += u64::from(o.linked);
                    new_findings += o.new_findings;
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(flow = fid, error = %e.message, "API rematch skipped a flow")
                }
            }
        }
        let out = json!({
            "api": id,
            "flows": ids.len(),
            "matched": matched,
            "new_findings": new_findings,
            "limit": limit,
        });
        self.store()
            .append_audit(actor, "api.rematch", &out, "ok")?;
        Ok(out)
    }

    /// One stored flow through [`Self::observe_api`], as the passive
    /// scanner would see it (tools' probes only linked).
    fn rematch_flow(&self, id: i64) -> Result<Option<Observed>, Error> {
        let (flow, component, req_body, resp_body) = {
            let reader = self.reader();
            let flow = reader.flow(id)?;
            let component = reader.flow_component(id)?;
            let req_body = reader.body(flow.request.body_hash.as_deref())?;
            let resp = flow.original_response.as_ref().or(flow.response.as_ref());
            let resp_body = match resp {
                Some(r) => reader.body(r.body_hash.as_deref())?,
                None => Vec::new(),
            };
            (flow, component, req_body, resp_body)
        };
        let Some(ip) = flow.ip else {
            return Ok(None);
        };
        if !self
            .connector
            .decide(&flow.host, ip, flow.port, Some(&flow.path))
            .allowed
        {
            return Ok(None);
        }
        let limits = self.decode_limits();
        let req = oxytalon_http::decode_message(
            &flow.request.head,
            &req_body,
            flow.request.body_truncated,
            &limits,
        );
        let resp = flow.original_response.as_ref().or(flow.response.as_ref());
        let resp_decoded = resp
            .map(|r| oxytalon_http::decode_message(&r.head, &resp_body, r.body_truncated, &limits));
        let browser = flow.origin == Origin::Proxy
            || component.as_deref() == Some(crate::browser_crawl::COMPONENT);
        // Probes stored by tools were never passively scanned: linked only.
        let full = browser
            || component.is_none()
            || matches!(component.as_deref(), Some("replay" | "fuzz" | "race"));
        Ok(Some(self.observe_api(&Seen {
            id,
            scheme: flow.scheme,
            host: &flow.host,
            port: flow.port,
            started_ms: flow.started_ms,
            browser,
            component: component.as_deref(),
            full,
            ex: Exchange {
                method: &flow.method,
                target: &flow.target,
                request_head: &flow.request.head,
                request_body: &req.body,
                status: flow.status,
                response_head: resp.map(|r| r.head.as_slice()),
                response_body: resp_decoded.as_ref().map(|d| d.body.as_slice()),
            },
        })))
    }

    /// Coverage of one model: per operation, whether and how it was
    /// tested, its parameters and its conformance; totals.
    pub fn api_coverage_json(&self, req: &ApiCoverageReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let summary = self.store().api_summary(req.id)?;
        let api = self.api_model(req.id)?;
        let rows = self.store().api_operations(req.id)?;
        let groups = self.reader().api_hit_groups(req.id)?;
        let mut by_op: BTreeMap<i64, Vec<&ApiHitGroup>> = BTreeMap::new();
        for g in &groups {
            by_op.entry(g.op_seq).or_default().push(g);
        }
        let filter = req.filter.clone().map(|mut f| {
            f.include_unsafe = true;
            f
        });
        let mut ops = Vec::new();
        let (mut total, mut tested, mut by_tools, mut nonconforming) = (0u64, 0u64, 0u64, 0u64);
        let (mut params_total, mut params_seen, mut params_attacked) = (0u64, 0u64, 0u64);
        for (seq, row) in rows.iter().enumerate() {
            if filter.as_ref().is_some_and(|f| !f.keeps(row)) {
                continue;
            }
            let Some(op) = api.operations.get(seq) else {
                continue;
            };
            let gs = by_op.get(&(seq as i64)).map(Vec::as_slice).unwrap_or(&[]);
            let cov = op_coverage(op, gs);
            total += 1;
            if cov.hits > 0 {
                tested += 1;
            }
            if cov
                .components
                .keys()
                .any(|c| c != "proxy" && c != "crawler" && c != "other")
            {
                by_tools += 1;
            }
            if cov.nonconforming > 0 {
                nonconforming += 1;
            }
            params_total += cov.documented_params;
            params_seen += cov.params_seen;
            params_attacked += cov.params_attacked;
            if req.untested_only && cov.hits > 0 {
                continue;
            }
            ops.push(cov.to_json(row));
        }
        let pct = |a: u64, b: u64| {
            if b == 0 {
                0.0
            } else {
                (a as f64 * 1000.0 / b as f64).round() / 10.0
            }
        };
        Ok(json!({
            "api": summary,
            "totals": {
                "operations": total,
                "tested": tested,
                "untested": total - tested,
                "coverage_percent": pct(tested, total),
                "tested_by_tools": by_tools,
                "nonconforming": nonconforming,
                "parameters": params_total,
                "parameters_seen": params_seen,
                "parameters_attacked": params_attacked,
            },
            "operations": ops,
        }))
    }

    /// Requests to a model's hosts that match no operation, by method and
    /// inferred route, with JS Miner's endpoints for those hosts that no
    /// operation documents. Tools' own probes are left out unless asked.
    pub fn api_unmatched_json(&self, req: &ApiUnmatchedReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let summary = self.store().api_summary(req.id)?;
        let api = self.api_model(req.id)?;
        let mut list: Vec<Value> = self
            .reader()
            .api_unmatched(req.id, req.limit)?
            .into_iter()
            .filter(|u| req.all_sources || !TOOL_SOURCES.contains(&u.source.as_str()))
            .map(|u| serde_json::to_value(u).unwrap_or_default())
            .collect();
        let mut js = 0;
        if self.module_enabled(crate::jsminer::MODULE) {
            let router = api.router();
            let hosts: BTreeSet<String> = api
                .servers
                .iter()
                .filter(|s| !s.host.is_empty())
                .map(|s| s.host.clone())
                .collect();
            let mut routes = BTreeMap::new();
            for host in &hosts {
                let items = self.reader().js_items(&oxytalon_store::JsItemQuery {
                    kind: Some("endpoint"),
                    host: Some(host),
                    limit: 2000,
                    ..Default::default()
                })?;
                for it in items {
                    let path = js_endpoint_path(&it.value, host);
                    let Some(path) = path else { continue };
                    let extra: Value = serde_json::from_str(&it.extra).unwrap_or_default();
                    let method = extra
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("GET")
                        .to_ascii_uppercase();
                    if path.contains('{') && path.starts_with("/{") {
                        continue;
                    }
                    if router.route(&method, &path) != Match::None || is_static(&path) {
                        continue;
                    }
                    let route = oxytalon_apimodel::infer_route(&path);
                    routes
                        .entry((method, route))
                        .or_insert_with(|| (it.asset.clone(), it.value.clone()));
                }
            }
            for ((method, route), (asset, value)) in routes {
                js += 1;
                list.push(json!({
                    "method": method,
                    "route": route,
                    "kind": "unmatched",
                    "source": "jsminer",
                    "asset": asset,
                    "value": value,
                }));
            }
        }
        Ok(json!({ "api": summary, "unmatched": list, "from_js": js }))
    }

    /// What one stored flow was matched to, per model: the operation (with
    /// the parameters it carried and its conformance), a documented path
    /// called with another method, or an undocumented route.
    pub fn api_flow_json(&self, req: &ApiFlowReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let hits = self.reader().api_hits_for_flow(req.flow)?;
        let mut out = Vec::with_capacity(hits.len());
        for h in hits {
            let Ok(summary) = self.store().api_summary(h.api_id) else {
                continue;
            };
            let operation = match h.op_seq {
                Some(seq) => {
                    let rows = self.store().api_operations(h.api_id)?;
                    usize::try_from(seq)
                        .ok()
                        .and_then(|i| rows.get(i).cloned())
                        .map(|r| serde_json::to_value(r).unwrap_or_default())
                }
                None => None,
            };
            let conformance: Value = h
                .conformance
                .as_deref()
                .and_then(|c| serde_json::from_str(c).ok())
                .unwrap_or(Value::Null);
            out.push(json!({
                "api": summary,
                "kind": h.kind,
                "route": h.route,
                "operation": operation,
                "params": h.params,
                "conformance": conformance,
            }));
        }
        Ok(json!({ "flow": req.flow, "matches": out }))
    }
}

impl Engine {
    /// One line of coverage per stored model, for reports (none while the
    /// module is off).
    pub(crate) fn api_coverage_summaries(&self) -> Vec<oxytalon_scan::report::ApiCoverageSummary> {
        if !self.module_enabled(MODULE) {
            return Vec::new();
        }
        let ids: Vec<i64> = match self.store().apis() {
            Ok(list) => list.iter().map(|a| a.id).collect(),
            Err(_) => return Vec::new(),
        };
        let mut out = Vec::new();
        for id in ids {
            let Ok(v) = self.api_coverage_json(&ApiCoverageReq {
                id,
                ..Default::default()
            }) else {
                continue;
            };
            let t = &v["totals"];
            let n = |k: &str| t[k].as_u64().unwrap_or(0);
            out.push(oxytalon_scan::report::ApiCoverageSummary {
                api_id: id,
                title: v["api"]["title"].as_str().unwrap_or("").to_string(),
                version: v["api"]["version"].as_str().unwrap_or("").to_string(),
                operations: n("operations"),
                tested: n("tested"),
                coverage_percent: t["coverage_percent"].as_f64().unwrap_or(0.0),
                nonconforming: n("nonconforming"),
                untested: v["operations"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|o| o["tested"] == false)
                    .filter_map(|o| o["key"].as_str().map(str::to_string))
                    .take(oxytalon_scan::report::MAX_UNTESTED_LISTED)
                    .collect(),
            });
        }
        out
    }
}

/// The path of a JS Miner endpoint value on `host` (`/x`, or a full URL
/// on that host); `None` for other hosts.
fn js_endpoint_path(value: &str, host: &str) -> Option<String> {
    if value.starts_with('/') && !value.starts_with("//") {
        return Some(value.to_string());
    }
    let rest = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))?;
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let h = authority.rsplit('@').next().unwrap_or("");
    let h = h.split(':').next().unwrap_or("");
    h.eq_ignore_ascii_case(host).then(|| {
        if path.is_empty() {
            "/".into()
        } else {
            path.to_string()
        }
    })
}

/// `ApiCoverage`'s request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiCoverageReq {
    pub id: i64,
    /// Only these operations (unsafe ones included).
    pub filter: Option<ApiFilter>,
    /// Only operations nothing has reached.
    pub untested_only: bool,
}

/// `ApiUnmatched`'s request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiUnmatchedReq {
    pub id: i64,
    /// Also routes only tools' probes reached (fuzzing, active scans, ...).
    pub all_sources: bool,
    /// At most this many groups (0: 1000).
    pub limit: u32,
}

/// `ApiFlow`'s request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiFlowReq {
    pub flow: i64,
}

/// One operation's coverage.
#[derive(Default)]
struct OpCoverage {
    hits: u64,
    statuses: BTreeMap<String, u64>,
    components: BTreeMap<String, u64>,
    identities: BTreeSet<String>,
    last_ms: Option<i64>,
    last_flow: Option<i64>,
    params: Vec<Value>,
    documented_params: u64,
    params_seen: u64,
    params_attacked: u64,
    nonconforming: u64,
    undocumented_statuses: BTreeSet<u16>,
    violations: u64,
    undeclared: BTreeSet<String>,
}

fn op_coverage(op: &oxytalon_apimodel::Operation, groups: &[&ApiHitGroup]) -> OpCoverage {
    let mut c = OpCoverage::default();
    let mut seen_by: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for g in groups {
        c.hits += g.count;
        let status = g.status.map_or("none".to_string(), |s| s.to_string());
        *c.statuses.entry(status).or_default() += g.count;
        *c.components.entry(g.component.clone()).or_default() += g.count;
        if let Some(i) = &g.identity {
            c.identities.insert(i.clone());
        }
        if c.last_flow.is_none_or(|l| g.last_flow > l) {
            c.last_flow = Some(g.last_flow);
            c.last_ms = Some(g.last_ms);
        }
        for p in &g.params {
            seen_by
                .entry(p.clone())
                .or_default()
                .insert(g.component.clone());
        }
        if let Some(text) = &g.conformance
            && let Ok(conf) = serde_json::from_str::<Conformance>(text)
            && !conf.is_clean()
        {
            c.nonconforming += g.count;
            if conf.undocumented_status
                && let Some(s) = g.status
            {
                c.undocumented_statuses.insert(s);
            }
            if !conf.violations.is_empty() {
                c.violations += g.count;
            }
            c.undeclared.extend(conf.undeclared.into_iter().take(50));
        }
    }
    let mut documented = BTreeSet::new();
    for p in &op.params {
        let key = format!("{}:{}", p.location.as_str(), p.name);
        documented.insert(key.clone());
        c.params.push(param_json(
            &key,
            p.location.as_str(),
            &p.name,
            p.required,
            seen_by.get(&key),
        ));
    }
    for (key, by) in &seen_by {
        if documented.contains(key) {
            continue;
        }
        // Body properties: listed as they were seen.
        let (loc, name) = key.split_once(':').unwrap_or(("body", key));
        c.params.push(param_json(key, loc, name, false, Some(by)));
    }
    c.documented_params = c.params.len() as u64;
    for p in &c.params {
        if p["seen"].as_bool() == Some(true) {
            c.params_seen += 1;
        }
        if p["attacked"].as_bool() == Some(true) {
            c.params_attacked += 1;
        }
    }
    c
}

fn param_json(
    _key: &str,
    loc: &str,
    name: &str,
    required: bool,
    by: Option<&BTreeSet<String>>,
) -> Value {
    let by: Vec<&String> = by.map(|b| b.iter().collect()).unwrap_or_default();
    json!({
        "location": loc,
        "name": name,
        "required": required,
        "seen": !by.is_empty(),
        "attacked": by.iter().any(|c| ATTACKERS.contains(&c.as_str())),
        "seen_by": by,
    })
}

impl OpCoverage {
    fn to_json(&self, row: &ApiOperationRow) -> Value {
        json!({
            "key": row.key,
            "method": row.method,
            "template": row.template,
            "operation_id": row.operation_id,
            "safe": row.safe,
            "deprecated": row.deprecated,
            "auth": row.auth,
            "tags": row.tags,
            "seed_flow_id": row.seed_flow_id,
            "tested": self.hits > 0,
            "hits": self.hits,
            "statuses": self.statuses,
            "components": self.components,
            "identities": self.identities,
            "last_ms": self.last_ms,
            "last_flow": self.last_flow,
            "parameters": self.params,
            "conformance": {
                "nonconforming": self.nonconforming,
                "undocumented_statuses": self.undocumented_statuses,
                "schema_violations": self.violations,
                "undeclared_fields": self.undeclared,
            },
        })
    }
}

fn field_issue(flow_id: i64, api_id: i64, key: &str, fields: &[String]) -> Issue {
    let shown: Vec<&str> = fields.iter().take(20).map(String::as_str).collect();
    Issue {
        check_id: "api/undocumented-response-field".into(),
        title: "Response carries properties the API description does not declare".into(),
        severity: Severity::Info,
        confidence: Confidence::Medium,
        dedup: Dedup::Path,
        param: Some(key.to_string()),
        description: format!(
            "The response of {key} (API {api_id}) holds properties its response schema never \
             declares: {}. Undocumented fields are often data the client does not need \
             (excessive data exposure, OWASP API3:2023); check whether they reveal anything \
             sensitive.",
            shown.join(", ")
        ),
        remediation: "Return only the properties the client needs, from an explicit response \
                      model, and keep the API description in step with the implementation."
            .into(),
        evidence: Evidence {
            flow_id: Some(flow_id),
            location: FindingLocation::ResponseBody,
            start: None,
            end: None,
            excerpt: shown.join(", "),
        },
        taxonomy: Taxonomy {
            cwe: Some(213),
            references: vec![
                "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/".into(),
            ],
            ..Default::default()
        },
    }
}

pub(crate) fn endpoint_issue(
    flow_id: i64,
    api_id: i64,
    method: &str,
    route: &str,
    open: bool,
) -> Issue {
    let (title, severity, cwe, extra) = if open {
        (
            "Undocumented API endpoint answers without authentication",
            Severity::Medium,
            306,
            " The documented operations beside it require authentication, and this request \
             carried no credentials.",
        )
    } else {
        ("Undocumented API endpoint", Severity::Info, 1059, "")
    };
    Issue {
        check_id: "api/undocumented-endpoint".into(),
        title: title.into(),
        severity,
        confidence: Confidence::Medium,
        dedup: Dedup::Path,
        param: Some(method.to_ascii_uppercase()),
        description: format!(
            "{method} {route} answered with a success status on a host of API {api_id}, but \
             the API description documents no such operation (improper inventory, OWASP \
             API9:2023).{extra}"
        ),
        remediation: "Document the endpoint and protect it like its siblings, or remove it \
                      if it is an old version, a debug route or left over."
            .into(),
        evidence: Evidence {
            flow_id: Some(flow_id),
            location: FindingLocation::Url,
            start: None,
            end: None,
            excerpt: format!("{method} {route}"),
        },
        taxonomy: Taxonomy {
            cwe: Some(cwe),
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

    fn row(key: &str, safe: bool, tags: &[&str]) -> ApiOperationRow {
        let (method, template) = key.split_once(' ').unwrap();
        ApiOperationRow {
            key: key.into(),
            method: method.into(),
            template: template.into(),
            operation_id: Some(format!("op{}", template.len())),
            safe,
            deprecated: false,
            auth: "unspecified".into(),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            seed_flow_id: None,
        }
    }

    #[test]
    fn globs() {
        assert!(glob("/pets/*", "/pets/{id}"));
        assert!(glob("/pets/*", "/pets/{id}/photos"));
        assert!(!glob("/pets/*", "/users/{id}"));
        assert!(glob("*/photos", "/pets/{id}/photos"));
        assert!(glob("/a/*/c*", "/a/b/c/d"));
        assert!(glob("/exact", "/exact"));
        assert!(!glob("/exact", "/exact/"));
    }

    #[test]
    fn filters_keep_safe_operations_unless_asked() {
        let get = row("GET /pets/{id}", true, &["pets"]);
        let del = row("DELETE /pets/{id}", false, &["pets"]);
        let users = row("GET /users", true, &["users"]);
        let all = ApiFilter::default();
        assert!(all.keeps(&get) && !all.keeps(&del) && all.keeps(&users));
        let unsafe_too = ApiFilter {
            include_unsafe: true,
            ..ApiFilter::default()
        };
        assert!(unsafe_too.keeps(&del));
        let tagged = ApiFilter {
            tags: vec!["users".into()],
            ..ApiFilter::default()
        };
        assert!(!tagged.keeps(&get) && tagged.keeps(&users));
        let by_key = ApiFilter {
            operations: vec!["GET /pets/{id}".into(), "op6".into()],
            ..ApiFilter::default()
        };
        assert!(by_key.keeps(&get) && by_key.keeps(&users));
        let by_path = ApiFilter {
            path: "/pets*".into(),
            ..ApiFilter::default()
        };
        assert!(by_path.keeps(&get) && !by_path.keeps(&users));
        assert_eq!(
            ApiFilter {
                tags: vec!["a".into()],
                include_unsafe: true,
                ..ApiFilter::default()
            }
            .describe(),
            "tags a; unsafe included"
        );
    }

    #[test]
    fn routes_assets_and_js_endpoints() {
        assert!(is_static("/v1/app.js?x=1"));
        assert!(is_static("/static/Logo.PNG"));
        assert!(!is_static("/v1/users/42"));
        assert!(!is_static("/v1/report.pdf.json"));
        assert_eq!(first_segment("/v1/users/{id}/tokens", "/v1"), "users");
        assert_eq!(first_segment("/users/me", ""), "users");
        assert_eq!(
            js_endpoint_path("/api/x?y=1", "a.test").as_deref(),
            Some("/api/x?y=1")
        );
        assert_eq!(
            js_endpoint_path("https://A.test:8443/p", "a.test").as_deref(),
            Some("/p")
        );
        assert_eq!(
            js_endpoint_path("https://a.test", "a.test").as_deref(),
            Some("/")
        );
        assert_eq!(js_endpoint_path("https://b.test/p", "a.test"), None);
        assert_eq!(js_endpoint_path("//cdn.test/p", "a.test"), None);
    }
}
