//! Workflows in the engine: stored definitions (checked before saving) and
//! runs on demand, against a flow or a target URL.
//!
//! A run's sends go through the scope-checked connector like replay: each
//! is recorded as a flow (component `workflow`, test = the workflow's
//! name), an out-of-scope send ends the run with nothing sent, and an
//! agent's run is one approval whose cost is the workflow's `max_sends`.
//! Findings a run raises are stored with source `workflow` and check id
//! `workflow/<name>/<check>`. Every run is audited (`workflow.run`).
//!
//! Workflows that never send can also run offline, without the network:
//! as passive workflows on every scanned flow (setting `workflows.passive`,
//! person-only, audited `workflow.hooks.set`) and as fuzzer payload
//! processors (`FuzzSpec::payload_workflow`). A run on demand is an active
//! workflow run.
//!
//! `color` steps colour flows (`flows.auto_highlight`, applied after the
//! run). `shell` steps run a command on the daemon's host: only when a
//! person switched them on (setting `workflows.shell`, audited
//! `workflows.shell.set`), and never for agents.

use std::collections::BTreeMap;
use std::sync::Arc;

use oxytalon_ext::manifest::Risk;
use oxytalon_model::{Error, Origin};
use oxytalon_replay::SendOptions;
use oxytalon_store::{FlowReader, FlowSource, Query, StoredWorkflow};
use oxytalon_workflow::{
    CommandDone, CommandRequest, Compiled, ConsoleRequest, FindingDone, Host, HostError, JobDone,
    JobRequest, PipeRequest, RaisedFinding, ReadRequest, Report, RunInput, RunStatus, SendRequest,
    Sent, ShellRequest, Workflow,
};

use crate::extensions::ExtCommandSpec;
use serde::{Deserialize, Serialize};

use crate::Engine;
use crate::agent::human_only;
use crate::agent_tokens::may_move;
use crate::replay::{ReplaySource, SessionTarget, target_of};

/// The flows' component and the findings' source.
pub const COMPONENT: &str = "workflow";

/// The setting that says whether workflows may run shell commands.
pub const SHELL_KEY: &str = "workflows.shell";

/// The setting that holds the passive workflows.
pub const HOOKS_KEY: &str = "workflows.passive";

/// At most this many passive hooks.
pub const MAX_HOOKS: usize = 32;

/// A workflow run on every flow the passive scanner scans (and on
/// rescans), optionally only on flows a query selects. It must not send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassiveHook {
    pub workflow: String,
    /// A flow query (the History language); absent means every flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
}

/// A passive hook, compiled.
#[derive(Debug)]
pub(crate) struct LiveHook {
    name: String,
    filter: Option<Query>,
    compiled: Compiled,
}

/// A workflow that runs offline (payload processor or message pane),
/// checked: no sends, no extension commands, no shell commands.
pub(crate) fn offline(def: Workflow, role: &str) -> Result<Compiled, Error> {
    if def.shells() {
        return Err(Error::invalid(format!(
            "workflow {:?} runs shell commands; a {role} must not",
            def.name
        )));
    }
    if !def.pipes().is_empty() {
        return Err(Error::invalid(format!(
            "workflow {:?} pipes through external tools; a {role} must not",
            def.name
        )));
    }
    passive(def, role)
}

/// A passive workflow, checked: it runs offline but may run shell
/// commands (when a person allowed them).
pub(crate) fn passive(def: Workflow, role: &str) -> Result<Compiled, Error> {
    if def.sends() {
        return Err(Error::invalid(format!(
            "workflow {:?} has send steps; a {role} runs without network access, so it must not send",
            def.name
        )));
    }
    if !def.commands().is_empty() {
        return Err(Error::invalid(format!(
            "workflow {:?} runs extension commands; a {role} runs offline, so it must not",
            def.name
        )));
    }
    if !def.tools().is_empty() {
        return Err(Error::invalid(format!(
            "workflow {:?} starts jobs ({}); a {role} runs offline, so it must not",
            def.name,
            def.tools().join(", ")
        )));
    }
    def.compile()
}

/// What to run, and on what.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowRunSpec {
    /// A saved workflow's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow: Option<String>,
    /// Or a definition to run without saving it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<serde_json::Value>,
    /// The input flow: its request, response and target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<i64>,
    /// The target (`https://host[:port]`) when there is no flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// A finding to run on: its evidence flow (else last, else first).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding: Option<i64>,
    /// A job result to run on: its flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ResultRef>,
    /// A flow query; the run is on the newest matching flow (a proxy flow
    /// with a response first). Used for a site-map node or an endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
    /// A value for the `payload` variable (text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    /// Keep a trace of every executed step (what it read and wrote, where
    /// it went) in the report.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub trace: bool,
    /// Start the run as a job and return at once
    /// ([`Engine::start_workflow_run`]); otherwise the call waits for it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub detach: bool,
    /// The definition that runs, fixed when an agent's run is held for
    /// approval: the approved run is the one the person saw.
    #[serde(skip)]
    pub resolved: Option<Box<Workflow>>,
    /// Context values a target supplies for declared parameters a caller
    /// did not give (filled by [`Engine::resolve_workflow_target`]).
    #[serde(skip)]
    pub context: BTreeMap<String, String>,
    /// A `payload` the target supplies when the caller gave none.
    #[serde(skip)]
    pub payload_ctx: Option<String>,
    /// Set once the target (finding/result/filter) has been resolved to a
    /// flow, so resolving again (cost then execute) is a no-op.
    #[serde(skip)]
    pub resolved_target: bool,
    /// A person decided on this run, so what it sends an agent is not held
    /// back for carrying another site's token (`agent_tokens`).
    #[serde(skip)]
    pub tokens_approved: bool,
}

/// A job result named as a workflow target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultRef {
    pub job: i64,
    pub seq: u64,
}

/// A built-in starter workflow, as listed.
#[derive(Debug, Clone, Serialize)]
pub struct BuiltinWorkflow {
    pub name: String,
    /// `passive` (never sends) or `active` (runs on a flow).
    pub kind: &'static str,
    pub description: String,
    pub sends: bool,
    pub max_sends: u32,
    pub params: Vec<String>,
    pub definition: serde_json::Value,
}

/// A finding a run stored.
#[derive(Debug, Clone, Serialize)]
pub struct RunFinding {
    pub check_id: String,
    pub finding_id: i64,
    pub new: bool,
    pub flow_id: i64,
    /// Attachments stored with it (screenshots).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<i64>,
    /// What the step could not do (a screenshot without a browser).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// The result of a run.
#[derive(Debug, Clone, Serialize)]
pub struct WorkflowRun {
    pub workflow: String,
    pub sends_workflow: bool,
    pub report: Report,
    /// Findings stored (de-duplicated like every other source).
    pub findings: Vec<RunFinding>,
    /// Findings that could not be stored, and why (no flow to attach to).
    pub skipped_findings: Vec<String>,
    /// The `workflow_run` job the run was (debug runs have none).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<i64>,
}

impl Engine {
    /// Saved workflows, by name.
    pub fn workflows(&self) -> Result<Vec<StoredWorkflow>, Error> {
        self.store().workflows()
    }

    pub fn workflow(&self, name: &str) -> Result<StoredWorkflow, Error> {
        match self.store().workflow(name) {
            Err(e) if e.code == oxytalon_model::ErrorCode::NotFound => {
                // Fall back to a read-only built-in so `show`/clients can read
                // a starter by name; it has no store row (id 0, no times).
                let b = oxytalon_workflow::builtin(name).ok_or(e)?;
                let def = serde_json::to_value(b.workflow()).unwrap_or(serde_json::Value::Null);
                let sha = crate::jobs::sha256_hex(def.to_string().as_bytes());
                Ok(StoredWorkflow {
                    id: 0,
                    name: name.to_string(),
                    definition: def,
                    sha256: sha,
                    created_ms: 0,
                    updated_ms: 0,
                })
            }
            other => other,
        }
    }

    /// The built-in starter workflows, each with where a client files it
    /// (`passive` or `active`), whether it sends, its parameters and its
    /// definition. A read: nothing stored.
    pub fn builtin_workflows(&self) -> Vec<BuiltinWorkflow> {
        oxytalon_workflow::builtins()
            .iter()
            .map(|b| {
                let wf = b.workflow();
                BuiltinWorkflow {
                    name: b.name.to_string(),
                    kind: b.kind.as_str(),
                    description: wf.description.clone(),
                    sends: wf.sends(),
                    max_sends: wf.max_sends,
                    params: wf.params.keys().cloned().collect(),
                    definition: serde_json::to_value(&wf).unwrap_or(serde_json::Value::Null),
                }
            })
            .collect()
    }

    /// The port-schema catalogue: every op's typed input and output ports and
    /// the type lattice a client checks a connection against. A static read.
    pub fn workflow_ports(&self) -> serde_json::Value {
        serde_json::json!({
            "ops": oxytalon_workflow::ports::catalogue(),
            "types": oxytalon_workflow::ports::type_lattice(),
        })
    }

    /// Copy a built-in into the saved set so a person can edit it, under its
    /// own name or a new one. A change like any other save.
    pub fn copy_builtin_workflow(
        &self,
        actor: &Origin,
        name: &str,
        save_as: Option<&str>,
    ) -> Result<StoredWorkflow, Error> {
        let b = oxytalon_workflow::builtin(name).ok_or_else(|| {
            Error::new(
                oxytalon_model::ErrorCode::NotFound,
                format!("no built-in workflow {name:?}"),
            )
        })?;
        let mut def = b.workflow();
        if let Some(new) = save_as {
            oxytalon_workflow::validate_name("workflow", new)?;
            def.name = new.to_string();
        }
        self.save_workflow(actor, &def)
    }

    /// Check and save a definition (create or replace by name).
    pub fn save_workflow(&self, actor: &Origin, def: &Workflow) -> Result<StoredWorkflow, Error> {
        let compiled = def.compile()?;
        self.workflow_shell_gate(actor, def, "save")?;
        let widens = compiled.policy.widens();
        if !widens.is_empty() {
            crate::agent::person_only(
                actor,
                oxytalon_model::Role::Tester,
                &format!("save a workflow whose policy allows {}", widens.join(", ")),
            )?;
        }
        let hooked = self.hooked(&def.name)?;
        if hooked {
            passive(def.clone(), "passive workflow").map_err(|e| {
                Error::invalid(format!(
                    "{} (it is a passive workflow: remove it with `oxytalon workflow passive rm` first)",
                    e.message
                ))
            })?;
        }
        let value = serde_json::to_value(def).map_err(|e| Error::internal(e.to_string()))?;
        let saved = self.store().save_workflow(actor, &def.name, &value)?;
        if hooked {
            self.load_workflow_hooks()?;
        }
        Ok(saved)
    }

    pub fn delete_workflow(&self, actor: &Origin, name: &str) -> Result<StoredWorkflow, Error> {
        if self.hooked(name)? {
            return Err(Error::invalid(format!(
                "workflow {name:?} is a passive workflow: remove it from the passive workflows first"
            )));
        }
        if self.triggered(name) {
            return Err(Error::invalid(format!(
                "workflow {name:?} has a background trigger: remove the trigger first"
            )));
        }
        self.store().delete_workflow(actor, name)
    }

    fn hooked(&self, name: &str) -> Result<bool, Error> {
        Ok(self.workflow_hooks()?.iter().any(|h| h.workflow == name))
    }

    /// The passive hooks, as set.
    pub fn workflow_hooks(&self) -> Result<Vec<PassiveHook>, Error> {
        Ok(match self.store().setting(HOOKS_KEY)? {
            Some(v) => serde_json::from_value(v)
                .map_err(|e| Error::internal(format!("stored workflow hooks are corrupt: {e}")))?,
            None => Vec::new(),
        })
    }

    fn compile_hooks(&self, hooks: &[PassiveHook]) -> Result<Vec<LiveHook>, Error> {
        hooks
            .iter()
            .map(|h| {
                let filter = h
                    .filter
                    .as_deref()
                    .filter(|f| !f.trim().is_empty())
                    .map(Query::parse)
                    .transpose()?;
                let def = self.resolve_workflow(&WorkflowRunSpec {
                    workflow: Some(h.workflow.clone()),
                    ..Default::default()
                })?;
                Ok(LiveHook {
                    name: h.workflow.clone(),
                    filter,
                    compiled: passive(def, "passive workflow")?,
                })
            })
            .collect()
    }

    /// Compile the stored hooks. One that no longer compiles is left out
    /// (and logged); saving and deleting keep that from happening.
    pub(crate) fn load_workflow_hooks(&self) -> Result<(), Error> {
        let mut live = Vec::new();
        for h in self.workflow_hooks()? {
            match self.compile_hooks(std::slice::from_ref(&h)) {
                Ok(mut c) => live.append(&mut c),
                Err(e) => {
                    tracing::warn!(workflow = %h.workflow, error = %e, "passive workflow not loaded")
                }
            }
        }
        *self
            .workflow_hooks
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Arc::new(live);
        Ok(())
    }

    /// Replace the passive hooks (person-only). Each must name a saved
    /// workflow that does not send; filters are flow queries.
    pub fn set_workflow_hooks(
        &self,
        actor: &Origin,
        hooks: Vec<PassiveHook>,
    ) -> Result<Vec<PassiveHook>, Error> {
        human_only(actor, "change the passive workflows")?;
        if hooks.len() > MAX_HOOKS {
            return Err(Error::invalid(format!(
                "at most {MAX_HOOKS} passive workflows"
            )));
        }
        let mut seen = std::collections::BTreeSet::new();
        for h in &hooks {
            if !seen.insert(h.workflow.as_str()) {
                return Err(Error::invalid(format!(
                    "workflow {:?} is listed twice; combine the filters with `or`",
                    h.workflow
                )));
            }
        }
        let live = self.compile_hooks(&hooks)?;
        let value = serde_json::to_value(&hooks).map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            HOOKS_KEY,
            &value,
            "workflow.hooks.set",
            &serde_json::json!({ "hooks": hooks }),
        )?;
        *self
            .workflow_hooks
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Arc::new(live);
        Ok(hooks)
    }

    pub(crate) fn has_workflow_hooks(&self) -> bool {
        !self
            .workflow_hooks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty()
    }

    /// Run the passive hooks on a scanned flow: `request` and `response`
    /// with decoded bodies. Returns the findings raised and how many were
    /// new. A hook that fails is logged and skipped.
    pub(crate) fn run_workflow_hooks(
        &self,
        reader: &FlowReader,
        flow_id: i64,
        target: String,
        request: Vec<u8>,
        response: Vec<u8>,
    ) -> (u64, u64) {
        let hooks = self
            .workflow_hooks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let (mut raised, mut new) = (0, 0);
        for h in hooks.iter() {
            if let Some(q) = &h.filter {
                match reader.matches(q, flow_id) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(e) => {
                        tracing::warn!(workflow = %h.name, flow = flow_id, error = %e, "workflow hook filter failed");
                        continue;
                    }
                }
            }
            let mut host = PassiveHost { engine: self };
            let report = oxytalon_workflow::run_sync(
                &h.compiled,
                RunInput {
                    request: Some(request.clone()),
                    response: Some(response.clone()),
                    flow_id: Some(flow_id),
                    target: Some(target.clone()),
                    ..RunInput::default()
                },
                &mut host,
            );
            self.apply_workflow_colors(&h.name, &report);
            if let RunStatus::Failed { step, error } = &report.status {
                tracing::debug!(workflow = %h.name, flow = flow_id, step, error, "workflow hook failed");
            }
            let (stored, skipped) = self.store_run_findings(&Origin::System, &h.name, &report);
            for s in skipped {
                tracing::warn!(workflow = %h.name, flow = flow_id, "{s}");
            }
            raised += stored.len() as u64;
            new += stored.iter().filter(|f| f.new).count() as u64;
        }
        (raised, new)
    }

    /// The definition a spec runs: the snapshot, the inline one or the
    /// saved one.
    pub fn resolve_workflow(&self, spec: &WorkflowRunSpec) -> Result<Workflow, Error> {
        if let Some(w) = &spec.resolved {
            return Ok((**w).clone());
        }
        match (&spec.workflow, &spec.definition) {
            (Some(name), None) => match self.workflow(name) {
                Ok(stored) => {
                    let text = serde_json::to_vec(&stored.definition)
                        .map_err(|e| Error::internal(e.to_string()))?;
                    Workflow::from_json(&text)
                }
                // A saved workflow wins; a built-in is the fallback.
                Err(e) if e.code == oxytalon_model::ErrorCode::NotFound => {
                    match oxytalon_workflow::builtin(name) {
                        Some(b) => Ok(b.workflow()),
                        None => Err(e),
                    }
                }
                Err(e) => Err(e),
            },
            (None, Some(def)) => {
                let text = serde_json::to_vec(def).map_err(|e| Error::internal(e.to_string()))?;
                Workflow::from_json(&text)
            }
            _ => Err(Error::invalid(
                "give a saved workflow's name or a definition, not both",
            )),
        }
    }

    /// Run a workflow now and wait for it. Agents call this through
    /// `perform` when the workflow sends; a workflow that never sends only
    /// reads and raises findings, so it runs directly (still audited).
    /// Every run is a `workflow_run` job ([`crate::workflow_job`]).
    pub async fn run_workflow(
        self: &Arc<Self>,
        actor: &Origin,
        spec: WorkflowRunSpec,
    ) -> Result<WorkflowRun, Error> {
        let job = self.prepare_workflow_job(actor, spec)?;
        Ok(job.run().await)
    }

    /// The run's input and the host it sends through.
    pub(crate) fn workflow_input(
        self: &Arc<Self>,
        actor: &Origin,
        spec: &WorkflowRunSpec,
        def: &Workflow,
    ) -> Result<(RunInput, EngineHost), Error> {
        let mut input = RunInput {
            params: spec.params.clone(),
            payload: spec.payload.clone().map(String::into_bytes),
            ..RunInput::default()
        };
        // Fill declared parameters the caller left blank from what the
        // target (finding, result, flow) knows.
        for (name, default) in &def.params {
            let blank = default.as_deref().is_none_or(str::is_empty);
            if blank
                && !input.params.contains_key(name)
                && let Some(v) = spec.context.get(name)
            {
                input.params.insert(name.clone(), v.clone());
            }
        }
        if input.payload.is_none()
            && let Some(p) = &spec.payload_ctx
        {
            input.payload = Some(p.clone().into_bytes());
        }
        let mut input_target: Option<(String, SessionTarget)> = None;
        if let Some(id) = spec.flow {
            let (target, request, _, _) = self.replay_source(ReplaySource::Flow(id))?;
            let url = url_of(&target);
            input.request = Some(request);
            input.response = self.decoded_response(id)?;
            input.flow_id = Some(id);
            input.target = Some(url.clone());
            input_target = Some((url, target));
        } else if let Some(url) = &spec.url {
            let (target, _, _, _) = self.replay_source(ReplaySource::Raw {
                url: url.clone(),
                request: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
                sni: None,
                http_version: None,
            })?;
            let u = url_of(&target);
            input.target = Some(u.clone());
            input_target = Some((u, target));
        }

        let mut policy = def.policy.clone().unwrap_or_default();
        policy.check()?;
        let host = EngineHost {
            engine: self.clone(),
            actor: actor.clone(),
            workflow: def.name.clone(),
            input_target,
            guard: crate::workflow_policy::Guard::new(&def.name, policy),
            tokens_approved: spec.tokens_approved,
            job: None,
        };
        Ok((input, host))
    }

    /// Store a run's findings, audit it and say what happened.
    pub(crate) fn finish_workflow_run(
        &self,
        actor: &Origin,
        spec: &WorkflowRunSpec,
        def: &Workflow,
        report: Report,
        debug: bool,
    ) -> WorkflowRun {
        let (findings, skipped) = self.store_run_findings(actor, &def.name, &report);
        let colored = self.apply_workflow_colors(&def.name, &report);
        let status = match &report.status {
            RunStatus::Completed => "ok",
            RunStatus::Stopped { .. } => "stopped",
            RunStatus::Failed { .. } => "failed",
            RunStatus::OutOfScope { .. } => "out_of_scope",
        };
        let _ = self.store().append_audit(
            actor,
            "workflow.run",
            &serde_json::json!({
                "workflow": def.name,
                "saved": spec.workflow.is_some(),
                "flow": spec.flow,
                "url": spec.url,
                "params": spec.params,
                "sends": report.sends.iter().map(|s| s.flow_id).collect::<Vec<_>>(),
                "findings": findings.iter().map(|f| f.finding_id).collect::<Vec<_>>(),
                "attachments": findings.iter().flat_map(|f| f.attachments.iter().copied()).collect::<Vec<_>>(),
                "colors": colored,
                "status": report.status,
                "debug": debug,
            }),
            status,
        );
        WorkflowRun {
            workflow: def.name.clone(),
            sends_workflow: def.sends(),
            report,
            findings,
            skipped_findings: skipped,
            job_id: None,
        }
    }

    /// Whether workflows may run shell commands (setting [`SHELL_KEY`]).
    pub fn workflow_shell(&self) -> Result<bool, Error> {
        match self.store().setting(SHELL_KEY)? {
            None => Ok(false),
            Some(v) => serde_json::from_value::<crate::panes::ShellSettings>(v)
                .map(|s| s.enabled)
                .map_err(|e| Error::internal(format!("{SHELL_KEY}: {e}"))),
        }
    }

    /// Switch workflow shell steps on or off. Person-only, audited
    /// `workflows.shell.set`. Saved workflows with shell steps stay when it
    /// is switched off; their shell steps then fail when run.
    pub fn set_workflow_shell(&self, actor: &Origin, enabled: bool) -> Result<bool, Error> {
        human_only(actor, "switch shell commands in workflows")?;
        let v = serde_json::to_value(crate::panes::ShellSettings { enabled })
            .map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            SHELL_KEY,
            &v,
            "workflows.shell.set",
            &serde_json::json!({ "enabled": enabled }),
        )?;
        Ok(enabled)
    }

    /// Refuse a workflow with shell or pipe steps for an agent, or while
    /// those steps are switched off. A pipe step's tool must exist, except
    /// when the workflow is only saved.
    pub(crate) fn workflow_shell_gate(
        &self,
        actor: &Origin,
        def: &Workflow,
        what: &str,
    ) -> Result<(), Error> {
        let pipes = def.pipes();
        if !pipes.is_empty() || def.shells() {
            crate::lock::writer(actor)?;
        }
        if !pipes.is_empty() {
            if actor.is_restricted() {
                return Err(Error::permission_denied(format!(
                    "workflow {:?} has pipe steps: agents and people below the lead cannot {what} workflows that run external tools",
                    def.name
                )));
            }
            if what != "save" {
                self.pipe_gate(actor)?;
                for tool in &pipes {
                    self.pipe_tool(tool).map_err(|e| {
                        Error::new(e.code, format!("workflow {:?}: {}", def.name, e.message))
                    })?;
                }
            }
        }
        if !def.shells() {
            return Ok(());
        }
        if actor.is_restricted() {
            return Err(Error::permission_denied(format!(
                "workflow {:?} has shell steps: agents and people below the lead cannot {what} workflows that run shell commands",
                def.name
            )));
        }
        if !self.workflow_shell()? {
            return Err(Error::permission_denied(format!(
                "workflow {:?} has shell steps, and shell commands in workflows are switched off \
                 (a person switches them on: oxytalon workflow shell on)",
                def.name
            )));
        }
        Ok(())
    }

    /// Give flows the colours a run's `color` steps chose. Returns what
    /// was applied, as `[flow, colour]`.
    pub(crate) fn apply_workflow_colors(
        &self,
        workflow: &str,
        report: &Report,
    ) -> Vec<(i64, String)> {
        let mut done = Vec::new();
        for m in &report.colors {
            let Some(id) = m.flow_id else { continue };
            let color = (m.color != "none").then_some(m.color.as_str());
            match self.store().set_auto_highlight(id, color) {
                Ok(true) => done.push((id, m.color.clone())),
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(workflow, flow = id, error = %e, "workflow colour not applied")
                }
            }
        }
        done
    }

    /// A flow's response with its body decoded, as head + body.
    pub(crate) fn decoded_response(&self, id: i64) -> Result<Option<Vec<u8>>, Error> {
        let reader = self.reader();
        let flow = reader.flow(id)?;
        let Some(resp) = &flow.response else {
            return Ok(None);
        };
        let body = reader.body(resp.body_hash.as_deref())?;
        let d = oxytalon_http::decode_message(
            &resp.head,
            &body,
            resp.body_truncated,
            &self.decode_limits(),
        );
        Ok(Some([resp.head.clone(), d.body].concat()))
    }

    fn store_run_findings(
        &self,
        actor: &Origin,
        workflow: &str,
        report: &Report,
    ) -> (Vec<RunFinding>, Vec<String>) {
        let mut stored = Vec::new();
        let mut skipped = Vec::new();
        for f in &report.findings {
            // Recorded by the host as the run went on.
            if let (Some(id), Some(flow_id)) = (f.recorded, f.flow_id) {
                stored.push(RunFinding {
                    check_id: format!("{COMPONENT}/{workflow}/{}", f.check),
                    finding_id: id,
                    new: f.new,
                    flow_id,
                    attachments: f.attachments.clone(),
                    notes: Vec::new(),
                });
                continue;
            }
            match self.record_workflow_finding(actor, workflow, f, None) {
                Ok(r) => stored.push(r.run),
                Err(e) => skipped.push(e),
            }
        }
        (stored, skipped)
    }
}

/// `https://host:port` of a target (always with the port, so a rendered
/// `{{target}}` compares equal).
pub(crate) fn url_of(t: &SessionTarget) -> String {
    origin_url(t.scheme.as_str(), &t.host, t.port)
}

/// `scheme://host:port`, IPv6 hosts in brackets.
pub(crate) fn origin_url(scheme: &str, host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("{scheme}://[{host}]:{port}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

/// How a refused run gets a person's decision.
pub(crate) const ASK_A_PERSON: &str =
    "with `approval: always` in the workflow's policy a person decides on each run";

/// The engine as a workflow's way out.
pub(crate) struct EngineHost {
    pub(crate) engine: Arc<Engine>,
    pub(crate) actor: Origin,
    workflow: String,
    /// The input target, by URL: a send to that URL keeps its SNI and
    /// HTTP version.
    input_target: Option<(String, SessionTarget)>,
    /// The workflow's execution policy, enforced on every send.
    pub(crate) guard: crate::workflow_policy::Guard,
    /// See [`WorkflowRunSpec::tokens_approved`].
    pub(crate) tokens_approved: bool,
    /// The job this run is, when it is one.
    pub(crate) job: Option<i64>,
}

impl Host for EngineHost {
    async fn send(&mut self, req: SendRequest) -> Result<Sent, HostError> {
        if matches!(self.actor, Origin::Agent(_)) && self.engine.agents_stopped() {
            return Err(HostError::Stopped(
                "agents are stopped (kill switch)".into(),
            ));
        }
        let target = match &self.input_target {
            Some((url, t)) if *url == req.target => t.clone(),
            _ => {
                let (t, _, _, _) = self
                    .engine
                    .replay_source(ReplaySource::Raw {
                        url: req.target.clone(),
                        request: req.raw.clone(),
                        sni: None,
                        http_version: None,
                    })
                    .map_err(|e| HostError::Failed(e.message))?;
                t
            }
        };
        if req.raw.is_empty() {
            return Err(HostError::Failed("the request is empty".into()));
        }
        self.guard
            .admit(&self.engine, &req.raw, &target.host)
            .await?;
        if !self.tokens_approved {
            self.engine
                .may_carry(&self.actor, &target.host, &req.raw)
                .and_then(|()| may_move(&self.actor, &req.origins, &[&target.host]))
                .map_err(|why| HostError::Refused(format!("{why} ({ASK_A_PERSON})")))?;
        }
        let mut opts = SendOptions::new(self.actor.clone());
        opts.update_content_length = req.update_content_length;
        let sent = oxytalon_replay::send(
            self.engine.connector(),
            &target_of(&target),
            &req.raw,
            &opts,
        )
        .await
        .map_err(|e| HostError::Failed(e.message))?;
        if let Some(r) = &sent.refusal {
            return Err(HostError::OutOfScope(r.message.clone()));
        }
        let source = FlowSource {
            job_id: self.job,
            ..FlowSource::new(COMPONENT).test(Some(&format!("{} {}", self.workflow, req.step)))
        };
        let flow_id = self.engine.store_flow_as(&sent.flow, source).ok();
        let response = match &sent.flow.response {
            Some(r) => {
                let d = oxytalon_http::decode_message(
                    &r.head,
                    &r.body,
                    r.body_truncated,
                    &self.engine.decode_limits(),
                );
                [r.head.clone(), d.body].concat()
            }
            None => Vec::new(),
        };
        Ok(Sent {
            response,
            flow_id,
            error: sent.flow.error.clone(),
        })
    }

    async fn command(&mut self, req: CommandRequest) -> Result<CommandDone, HostError> {
        if matches!(self.actor, Origin::Agent(_)) && self.engine.agents_stopped() {
            return Err(HostError::Stopped(
                "agents are stopped (kill switch)".into(),
            ));
        }
        let mut spec = ExtCommandSpec {
            id: req.extension.clone(),
            command: req.command.clone(),
            params: req.params,
            resolved: None,
            tokens_approved: self.tokens_approved,
            origins: req.origins,
        };
        self.engine
            .resolve_ext_command(&mut spec)
            .map_err(|e| HostError::Failed(e.message))?;
        let r = spec.resolved.as_ref().expect("resolved above");
        // The workflow's max_sends bounds everything a run sends, its
        // commands' sends included; a command that may send more than is
        // left does not start.
        if r.risk == Risk::Send && r.max_sends > req.sends_left {
            return Err(HostError::Stopped(format!(
                "command {}/{} may send {} request(s); the workflow has {} of its max_sends left",
                req.extension, req.command, r.max_sends, req.sends_left
            )));
        }
        let engine = self.engine.clone();
        let (actor, job) = (self.actor.clone(), self.job);
        let run =
            tokio::task::spawn_blocking(move || engine.run_extension_command_in(&actor, spec, job))
                .await
                .map_err(|e| HostError::Failed(format!("the command task failed: {e}")))?
                .map_err(|e| HostError::Failed(e.message))?;
        let hosts = {
            let reader = self.engine.reader();
            let host = |id: &i64| reader.flow(*id).ok().map(|f| f.host);
            run.flow_ids.iter().filter_map(host).collect()
        };
        Ok(CommandDone {
            output: match run.error {
                Some(e) => Err(e),
                None => Ok(run.output.unwrap_or_default()),
            },
            sends: run.sends,
            flow_ids: run.flow_ids,
            hosts,
        })
    }

    async fn job(&mut self, req: JobRequest) -> Result<JobDone, HostError> {
        let engine = self.engine.clone();
        let actor = self.actor.clone();
        crate::workflow_tools::run_job_step(
            &engine,
            &actor,
            &mut self.guard,
            self.tokens_approved,
            req,
            &|| false,
        )
        .await
    }

    async fn read(&mut self, req: ReadRequest) -> Result<String, HostError> {
        crate::workflow_reads::read_step(&self.engine, req).await
    }

    async fn finding(&mut self, f: RaisedFinding) -> Result<Option<FindingDone>, HostError> {
        // Nothing to attach it to: the end of the run reports it as skipped.
        if f.flow_id.is_none() {
            return Ok(None);
        }
        let shot = crate::workflow_evidence::screenshot_for(&self.engine, &f).await;
        let engine = self.engine.clone();
        let actor = self.actor.clone();
        let workflow = self.workflow.clone();
        let rec = tokio::task::spawn_blocking(move || {
            engine.record_workflow_finding(&actor, &workflow, &f, shot)
        })
        .await
        .map_err(|e| HostError::Failed(format!("the finding task failed: {e}")))?
        .map_err(HostError::Failed)?;
        Ok(Some(FindingDone {
            id: rec.run.finding_id,
            new: rec.run.new,
            attachments: rec.run.attachments,
            json: rec.json.to_string(),
        }))
    }

    async fn shell(&mut self, req: ShellRequest) -> Result<Result<Vec<u8>, String>, HostError> {
        shell_allowed(&self.engine, &self.actor)?;
        let engine_name = format!("workflow:{}", self.workflow);
        tokio::task::spawn_blocking(move || run_step_shell(&engine_name, &req))
            .await
            .map_err(|e| HostError::Failed(format!("the shell task failed: {e}")))
    }

    async fn pipe(&mut self, req: PipeRequest) -> Result<Result<Vec<u8>, String>, HostError> {
        let engine = self.engine.clone();
        let actor = self.actor.clone();
        tokio::task::spawn_blocking(move || engine.pipe_step(&actor, &req))
            .await
            .map_err(|e| HostError::Failed(format!("the pipe task failed: {e}")))?
    }

    async fn console(&mut self, req: ConsoleRequest) -> Result<u64, HostError> {
        // `start_console` enforces the agent refusal and the console switch.
        self.engine
            .start_console_for_workflow(&self.actor, &req.command, req.args.as_deref())
            .map_err(|e| HostError::Failed(e.message))
    }

    fn stopped(&self) -> bool {
        matches!(self.actor, Origin::Agent(_)) && self.engine.agents_stopped()
    }
}

/// A passive workflow's host: no network, no extension commands, shell
/// commands when a person allowed them (run at once, so the run stays
/// synchronous).
struct PassiveHost<'a> {
    engine: &'a Engine,
}

impl Host for PassiveHost<'_> {
    async fn send(&mut self, _req: SendRequest) -> Result<Sent, HostError> {
        Err(HostError::Failed(
            "a passive workflow runs without network access".into(),
        ))
    }

    async fn command(&mut self, _req: CommandRequest) -> Result<CommandDone, HostError> {
        Err(HostError::Failed(
            "a passive workflow runs offline: no extension commands".into(),
        ))
    }

    async fn shell(&mut self, req: ShellRequest) -> Result<Result<Vec<u8>, String>, HostError> {
        shell_allowed(self.engine, &Origin::System)?;
        Ok(run_step_shell("workflow:passive", &req))
    }

    async fn pipe(&mut self, req: PipeRequest) -> Result<Result<Vec<u8>, String>, HostError> {
        self.engine.pipe_step(&Origin::System, &req)
    }
}

/// Whether `actor` may run a shell step now.
fn shell_allowed(engine: &Engine, actor: &Origin) -> Result<(), HostError> {
    if actor.is_restricted() {
        return Err(HostError::Failed(
            "shell steps are never run for agents or people below the lead".into(),
        ));
    }
    match engine.workflow_shell() {
        Ok(true) => Ok(()),
        Ok(false) => Err(HostError::Failed(
            "shell commands in workflows are switched off (oxytalon workflow shell on)".into(),
        )),
        Err(e) => Err(HostError::Failed(e.message)),
    }
}

fn run_step_shell(who: &str, req: &ShellRequest) -> Result<Vec<u8>, String> {
    crate::panes::run_shell(&req.command, who, &req.input, crate::panes::SHELL_TIMEOUT)
        .map(|r| r.stdout)
}

#[cfg(test)]
mod tests {
    use super::url_of;
    use crate::replay::SessionTarget;
    use oxytalon_model::{HttpVersion, Scheme};

    #[test]
    fn urls_carry_the_port() {
        let t = |host: &str| SessionTarget {
            scheme: Scheme::Https,
            host: host.into(),
            port: 8443,
            sni: None,
            http_version: HttpVersion::Http11,
        };
        assert_eq!(url_of(&t("a.test")), "https://a.test:8443");
        assert_eq!(url_of(&t("::1")), "https://[::1]:8443");
    }
}
