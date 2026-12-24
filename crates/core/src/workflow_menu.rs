//! Resolving a workflow run's target (a finding, a job result or a flow
//! query) to a flow, with the context values that target supplies for the
//! workflow's parameters, and the menu catalogue a desktop client draws
//! its "Run workflow" submenus from.
//!
//! A right-click "Run workflow" on a finding, an endpoint or a Fuzzer
//! result builds a [`WorkflowRunSpec`] with `finding`, `result` or
//! `filter` set; the engine turns that into the `flow` the run reads, and
//! fills any parameter the workflow declares but the caller left blank
//! from what the target knows (the finding's host, a result's status, and
//! so on). Resolution is idempotent: an agent's held run is resolved once
//! for its cost and approval, and the approved run reuses the same flow.

use std::collections::BTreeMap;

use oxytalon_model::Error;
use oxytalon_store::Page;
use oxytalon_workflow::{Menu, MenuTarget, policy::Policy};

use crate::Engine;
use crate::workflows::{ResultRef, WorkflowRunSpec};

/// One built-in or saved workflow as a right-click menu offers it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MenuEntry {
    pub name: String,
    /// The menu text (the workflow's `menu.label`, else its name).
    pub label: String,
    /// The menus it appears in.
    pub on: Vec<MenuTarget>,
    /// `saved` or `builtin`.
    pub source: &'static str,
    /// `passive`, `active` or `playbook` (built-ins), else `saved`.
    pub kind: &'static str,
    /// Whether the workflow declared a `menu` block (so it is a named
    /// entry), as opposed to appearing under "Custom workflows".
    pub pinned: bool,
    pub description: String,
    /// Whether a run sends or starts a job.
    pub acts: bool,
    /// The most requests a run may send (max_sends capped by the policy).
    pub request_budget: u32,
    /// The job tools it may start.
    pub tools: Vec<String>,
    /// Whether it runs shell commands or external tools (`pipe` steps).
    pub shell: bool,
    /// Parameters a caller must give per target (no default, and the
    /// target does not supply them): the name and its default.
    pub asks: Vec<MenuAsk>,
}

/// A parameter a run would ask for.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MenuAsk {
    pub name: String,
    pub default: Option<String>,
}

/// Context values a target supplies for declared parameters, by name.
/// Only values a parameter of that name (left blank) would take.
const FLOW_KEYS: &[&str] = &["flow_id", "host", "path", "url"];

impl Engine {
    /// Turn a run spec's `finding`, `result` or `filter` into its `flow`,
    /// and gather the context values the target supplies. Idempotent.
    pub(crate) fn resolve_workflow_target(&self, spec: &mut WorkflowRunSpec) -> Result<(), Error> {
        if spec.resolved_target {
            return Ok(());
        }
        spec.resolved_target = true;

        let targets = usize::from(spec.flow.is_some())
            + usize::from(spec.url.is_some())
            + usize::from(spec.finding.is_some())
            + usize::from(spec.result.is_some())
            + usize::from(spec.filter.as_deref().is_some_and(|f| !f.trim().is_empty()));
        if targets > 1 {
            return Err(Error::invalid(
                "give at most one of flow, url, finding, result or filter",
            ));
        }

        let mut ctx: BTreeMap<String, String> = BTreeMap::new();
        if let Some(id) = spec.finding {
            let f = self.finding(id)?.finding;
            let flow = f
                .first_flow_id
                .or(f.last_flow_id)
                .ok_or_else(|| Error::invalid(format!("finding {id} has no flow to run on")))?;
            spec.flow = Some(flow);
            ctx.insert("finding_id".into(), id.to_string());
            ctx.insert("check_id".into(), f.check_id.clone());
            ctx.insert("title".into(), f.title.clone());
            ctx.insert("severity".into(), f.severity.as_str().to_string());
            ctx.insert("host".into(), f.host.clone());
            ctx.insert("path".into(), f.path.clone());
            ctx.insert("url".into(), f.url.clone());
            if let Some(p) = &f.param {
                ctx.insert("param".into(), p.clone());
            }
            if spec.payload_ctx.is_none() {
                spec.payload_ctx = f.payload.clone();
            }
        } else if let Some(r) = &spec.result {
            let ResultRef { job, seq } = *r;
            let row = self
                .reader()
                .job_result(job, seq)?
                .ok_or_else(|| Error::invalid(format!("job {job} has no result {seq}")))?;
            let flow = row.flow_id.ok_or_else(|| {
                Error::invalid(format!(
                    "result {seq} of job {job} was not sent (no flow to run on)"
                ))
            })?;
            spec.flow = Some(flow);
            ctx.insert("job_id".into(), job.to_string());
            ctx.insert("result_seq".into(), seq.to_string());
            if let Some(s) = row.status {
                ctx.insert("status".into(), s.to_string());
            }
            if spec.payload_ctx.is_none()
                && let Some(Some(p)) = row.payloads.first()
            {
                spec.payload_ctx = Some(p.clone());
            }
        } else if let Some(q) = spec
            .filter
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
        {
            spec.flow = Some(self.newest_matching_flow(q)?);
        }

        // A flow (given or just resolved) supplies its host, path and URL.
        if let Some(flow) = spec.flow
            && !ctx.contains_key("host")
            && let Ok(rec) = self.reader().flow(flow)
        {
            ctx.entry("flow_id".into())
                .or_insert_with(|| flow.to_string());
            ctx.entry("host".into()).or_insert_with(|| rec.host.clone());
            ctx.entry("path".into()).or_insert_with(|| rec.path.clone());
            ctx.entry("url".into()).or_insert_with(|| {
                crate::workflows::origin_url(rec.scheme.as_str(), &rec.host, rec.port)
            });
        }

        // A url-only target (a site-map node) supplies its URL, and its host
        // and path when the URL parses, so a workflow declaring `url` or
        // `host` is filled without a flow.
        if let Some(u) = spec.url.as_deref() {
            ctx.entry("url".into()).or_insert_with(|| u.to_string());
            if !ctx.contains_key("host")
                && let Some(parsed) = oxytalon_crawl::Url::parse(u)
            {
                ctx.insert("host".into(), parsed.host.clone());
                ctx.entry("path".into())
                    .or_insert_with(|| parsed.path.clone());
            }
        }
        let _ = FLOW_KEYS;
        for (k, v) in ctx {
            spec.context.entry(k).or_insert(v);
        }
        Ok(())
    }

    /// The newest flow a query selects, a recorded proxy response first.
    fn newest_matching_flow(&self, q: &str) -> Result<i64, Error> {
        let reader = self.reader();
        for candidate in [
            format!("({q}) and component=proxy and status>=100"),
            format!("({q}) and status>=100"),
            q.to_string(),
        ] {
            let parsed = oxytalon_store::Query::parse(&candidate)
                .map_err(|e| Error::invalid(format!("filter: {}", e.message)))?;
            let page = Page {
                after: None,
                limit: 1,
                oldest_first: false,
            };
            if let Some(row) = reader.query(&parsed, page)?.into_iter().next() {
                return Ok(row.id);
            }
        }
        Err(Error::invalid("no flow matches the filter"))
    }

    /// The workflows a right-click menu may offer, optionally only those
    /// in one menu. Saved workflows (a `menu` block or not) then the
    /// built-in starters; a saved workflow shadows a built-in of its name.
    pub fn workflow_menu(&self, on: Option<MenuTarget>) -> Result<Vec<MenuEntry>, Error> {
        let mut out = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for w in self.workflows()? {
            let Ok(def) = oxytalon_workflow::Workflow::from_json(
                &serde_json::to_vec(&w.definition).unwrap_or_default(),
            ) else {
                continue;
            };
            if let Some(e) = entry(&def, "saved", "saved", on) {
                seen.insert(def.name.clone());
                out.push(e);
            }
        }
        for b in oxytalon_workflow::builtins() {
            let def = b.workflow();
            if seen.contains(&def.name) {
                continue;
            }
            if let Some(e) = entry(&def, "builtin", b.kind.as_str(), on) {
                out.push(e);
            }
        }
        Ok(out)
    }
}

/// A menu entry for a workflow, if it belongs in the asked-for menu.
fn entry(
    def: &oxytalon_workflow::Workflow,
    source: &'static str,
    kind: &'static str,
    on: Option<MenuTarget>,
) -> Option<MenuEntry> {
    // A workflow with no menu block is offered everywhere (under "Custom
    // workflows"); one with a block is offered only where it says.
    let places: Vec<MenuTarget> = match &def.menu {
        Some(Menu { on, .. }) => on.clone(),
        None => MenuTarget::ALL.to_vec(),
    };
    if let Some(want) = on
        && !places.contains(&want)
    {
        return None;
    }
    let label = def
        .menu
        .as_ref()
        .and_then(|m| m.label.clone())
        .unwrap_or_else(|| def.name.clone());
    let policy = def.policy.clone().unwrap_or_default();
    let asks = def
        .params
        .iter()
        .filter(|(_, d)| d.as_deref().is_none_or(str::is_empty))
        .filter(|(n, _)| !supplied(n))
        .map(|(n, d)| MenuAsk {
            name: n.clone(),
            default: d.clone(),
        })
        .collect();
    Some(MenuEntry {
        name: def.name.clone(),
        label,
        on: places,
        source,
        kind,
        pinned: def.menu.is_some(),
        description: def.description.clone(),
        acts: def.acts(),
        request_budget: request_budget(def, &policy),
        tools: def.tools(),
        shell: def.shells() || !def.pipes().is_empty(),
        asks,
    })
}

/// The most requests a run may send.
fn request_budget(def: &oxytalon_workflow::Workflow, policy: &Policy) -> u32 {
    def.max_sends.min(policy.max_requests)
}

/// Whether a target supplies a parameter of this name (so the menu need
/// not ask for it). Mirrors the keys [`Engine::resolve_workflow_target`]
/// fills.
fn supplied(name: &str) -> bool {
    matches!(
        name,
        "flow_id"
            | "host"
            | "path"
            | "url"
            | "finding_id"
            | "check_id"
            | "title"
            | "severity"
            | "param"
            | "job_id"
            | "result_seq"
            | "status"
    )
}
