//! Background workflow runs started by events (WP6).
//!
//! A person sets a list of [`Trigger`]s (setting `workflows.triggers`):
//! each names a saved workflow and an event (`flow`, `endpoint`,
//! `finding`, `job`) with a filter. A worker on the engine's event bus
//! starts the workflow as a `workflow_run` job when an event matches, with
//! the event's flow, finding or job as its input. The run's actor is
//! `agent:trigger:<id>`, so the kill switch stops it and its flows, jobs
//! and findings say where they came from.
//!
//! What keeps it safe:
//!
//! - Only a person sets triggers, and setting them pins each workflow's
//!   definition (its SHA-256). A workflow saved again later (by anyone)
//!   does not run in the background until a person sets the triggers
//!   again (`stale`).
//! - A workflow that sends, runs commands or starts tools must carry its
//!   own `policy` block, and never a shell step.
//! - The policy's `approval` decides: `always` holds every run in the
//!   approval queue, `over_budget` holds a run whose request budget is
//!   more than what is left of the workflow's daily cap, `never` runs it
//!   (it still stops at the daily cap). A workflow that neither sends nor
//!   acts runs without approval.
//! - Nothing runs when the daily cap is spent, while the trigger's last
//!   run is still live or held, or past `max_runs_per_hour`.
//! - Events caused by background runs never fire a trigger, so triggers
//!   cannot start each other in a loop.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::{Arc, Weak};

use oxytalon_model::{Error, Origin, Severity};
use oxytalon_store::{Query, now_ms};
use oxytalon_workflow::{Approval, Workflow};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast::error::RecvError;

use crate::agent::{ApprovalState, human_only};
use crate::workflows::WorkflowRunSpec;
use crate::{Engine, Event, EventKind};

/// The setting holding the triggers.
pub const KEY: &str = "workflows.triggers";
pub const MAX_TRIGGERS: usize = 50;
pub const DEFAULT_RUNS_PER_HOUR: u32 = 10;
pub const MAX_RUNS_PER_HOUR: u32 = 1000;
/// Routes an `endpoint` trigger remembers (since it was set or the daemon
/// started); past it the oldest half is forgotten.
pub const MAX_SEEN: usize = 100_000;
/// Actor prefix of background runs (`agent:trigger:<id>`).
pub const ACTOR_PREFIX: &str = "trigger:";
/// Job end states a `job` trigger takes.
pub const JOB_STATES: [&str; 4] = ["done", "failed", "cancelled", "interrupted"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerEvent {
    /// A flow from the browser (proxy) or the crawler was recorded.
    Flow,
    /// The first browser or crawler flow of a route (method, host, port
    /// and the path with ids collapsed) since the trigger was set or the
    /// daemon started.
    Endpoint,
    /// A finding was raised (new or reopened).
    Finding,
    /// A job ended.
    Job,
}

impl TriggerEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            TriggerEvent::Flow => "flow",
            TriggerEvent::Endpoint => "endpoint",
            TriggerEvent::Finding => "finding",
            TriggerEvent::Job => "job",
        }
    }
}

fn yes() -> bool {
    true
}

fn runs_per_hour() -> u32 {
    DEFAULT_RUNS_PER_HOUR
}

/// One trigger, as a person sets it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trigger {
    /// `[a-z0-9-]`, 1 to 32 characters.
    pub id: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// A saved workflow's name.
    pub workflow: String,
    pub on: TriggerEvent,
    /// A flow query on the event's flow (flow, endpoint, finding).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<String>,
    /// `finding`: the check id, `*` globs (`active/*`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    /// `finding`: the lowest severity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// `job`: job kinds (empty: any).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<String>,
    /// `job`: end states (empty: `done`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub states: Vec<String>,
    #[serde(default = "runs_per_hour")]
    pub max_runs_per_hour: u32,
    /// The workflow definition the person approved (filled when set).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
}

impl Trigger {
    pub fn actor(&self) -> Origin {
        Origin::Agent(format!("{ACTOR_PREFIX}{}", self.id))
    }

    fn check(&self) -> Result<(), Error> {
        let ok_id = !self.id.is_empty()
            && self.id.len() <= 32
            && self
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok_id {
            return Err(Error::invalid(format!(
                "trigger id {:?}: 1 to 32 of a-z, 0-9 and -",
                self.id
            )));
        }
        let at = |m: String| Error::invalid(format!("trigger {}: {m}", self.id));
        if !(1..=MAX_RUNS_PER_HOUR).contains(&self.max_runs_per_hour) {
            return Err(at(format!(
                "max_runs_per_hour must be 1 to {MAX_RUNS_PER_HOUR}"
            )));
        }
        if let Some(w) = self.when.as_deref().filter(|w| !w.trim().is_empty()) {
            Query::parse(w).map_err(|e| at(format!("when: {e}")))?;
            if self.on == TriggerEvent::Job {
                return Err(at(
                    "`when` is for flow, endpoint and finding triggers".into()
                ));
            }
        }
        let finding_only = self.check.is_some() || self.severity.is_some();
        if finding_only && self.on != TriggerEvent::Finding {
            return Err(at("`check` and `severity` are for finding triggers".into()));
        }
        if let Some(s) = &self.severity {
            Severity::parse(s).map_err(|e| at(e.message))?;
        }
        if (!self.kinds.is_empty() || !self.states.is_empty()) && self.on != TriggerEvent::Job {
            return Err(at("`kinds` and `states` are for job triggers".into()));
        }
        if let Some(s) = self
            .states
            .iter()
            .find(|s| !JOB_STATES.contains(&s.as_str()))
        {
            return Err(at(format!(
                "unknown job state {s:?} (use {})",
                JOB_STATES.join(", ")
            )));
        }
        Ok(())
    }

    fn query(&self) -> Option<Query> {
        self.when
            .as_deref()
            .filter(|w| !w.trim().is_empty())
            .and_then(|w| Query::parse(w).ok())
    }
}

/// What a trigger did since the daemon started (in memory).
#[derive(Debug, Clone, Default, Serialize)]
pub struct TriggerStats {
    /// Runs started.
    pub started: u64,
    /// Runs held for approval.
    pub held: u64,
    /// Matching events that started nothing, by reason.
    pub skipped: BTreeMap<String, u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_job: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_approval: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_ms: Option<i64>,
}

#[derive(Default)]
struct State {
    stats: TriggerStats,
    runs: VecDeque<i64>,
    seen: HashSet<String>,
    jobs_seen: HashSet<i64>,
}

/// The triggers the worker uses, with their state.
#[derive(Default)]
pub(crate) struct Runtime {
    triggers: Vec<(Trigger, Option<Query>)>,
    state: BTreeMap<String, State>,
    /// Events the worker lost because it fell behind.
    lagged: u64,
}

/// The event a trigger fires on, as the run's input.
#[derive(Debug, Clone)]
struct Firing {
    flow: Option<i64>,
    url: Option<String>,
    params: BTreeMap<String, String>,
}

impl Engine {
    fn triggers_rt(&self) -> std::sync::MutexGuard<'_, Runtime> {
        self.workflow_triggers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// The triggers, as set.
    pub fn workflow_triggers(&self) -> Result<Vec<Trigger>, Error> {
        Ok(match self.store().setting(KEY)? {
            Some(v) => serde_json::from_value(v).map_err(|e| {
                Error::internal(format!("stored workflow triggers are corrupt: {e}"))
            })?,
            None => Vec::new(),
        })
    }

    /// The triggers with what each did and whether it can run now.
    pub fn workflow_triggers_json(&self) -> Result<serde_json::Value, Error> {
        let triggers = self.workflow_triggers()?;
        let mut out = Vec::new();
        for t in &triggers {
            let stats = self
                .triggers_rt()
                .state
                .get(&t.id)
                .map(|s| s.stats.clone())
                .unwrap_or_default();
            let mut v = serde_json::to_value(t).map_err(|e| Error::internal(e.to_string()))?;
            v["stats"] = serde_json::to_value(&stats).unwrap_or_default();
            v["actor"] = serde_json::json!(t.actor().to_string());
            match self.store().workflow(&t.workflow) {
                Ok(w) => {
                    v["stale"] = serde_json::json!(w.sha256 != t.sha256);
                    if let Ok(def) = serde_json::from_value::<Workflow>(w.definition) {
                        let policy = def.policy.clone().unwrap_or_default();
                        v["approval"] = serde_json::json!(policy.approval.as_str());
                        v["acts"] = serde_json::json!(def.acts());
                        v["daily_cap"] = serde_json::json!(policy.daily_cap);
                        v["sent_today"] = serde_json::json!(self.workflow_sent_today(&def.name));
                    }
                }
                Err(_) => v["missing"] = serde_json::json!(true),
            }
            out.push(v);
        }
        let lagged = self.triggers_rt().lagged;
        Ok(serde_json::json!({ "triggers": out, "lagged_events": lagged }))
    }

    /// Replace the triggers (person-only). Each workflow's definition is
    /// pinned as it is now; setting them again pins the current ones.
    pub fn set_workflow_triggers(
        &self,
        actor: &Origin,
        mut triggers: Vec<Trigger>,
    ) -> Result<serde_json::Value, Error> {
        human_only(actor, "change the workflow triggers")?;
        if triggers.len() > MAX_TRIGGERS {
            return Err(Error::invalid(format!("at most {MAX_TRIGGERS} triggers")));
        }
        let mut ids = HashSet::new();
        for t in &mut triggers {
            t.check()?;
            if !ids.insert(t.id.clone()) {
                return Err(Error::invalid(format!(
                    "trigger id {:?} is used twice",
                    t.id
                )));
            }
            let stored = self.store().workflow(&t.workflow).map_err(|e| {
                Error::invalid(format!(
                    "trigger {}: workflow {:?}: {}",
                    t.id, t.workflow, e.message
                ))
            })?;
            let def: Workflow = serde_json::from_value(stored.definition.clone())
                .map_err(|e| Error::invalid(format!("trigger {}: {e}", t.id)))?;
            def.compile()?;
            background_ok(&def).map_err(|m| Error::invalid(format!("trigger {}: {m}", t.id)))?;
            t.sha256 = stored.sha256;
        }
        let value = serde_json::to_value(&triggers).map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            KEY,
            &value,
            "workflows.triggers.set",
            &serde_json::json!({ "triggers": triggers }),
        )?;
        self.install_triggers(triggers);
        self.workflow_triggers_json()
    }

    /// Load the stored triggers (at open).
    pub(crate) fn load_workflow_triggers(&self) -> Result<(), Error> {
        let t = self.workflow_triggers()?;
        self.install_triggers(t);
        Ok(())
    }

    fn install_triggers(&self, triggers: Vec<Trigger>) {
        let mut rt = self.triggers_rt();
        let mut state = std::mem::take(&mut rt.state);
        rt.state = triggers
            .iter()
            .map(|t| (t.id.clone(), state.remove(&t.id).unwrap_or_default()))
            .collect();
        rt.triggers = triggers
            .into_iter()
            .map(|t| {
                let q = t.query();
                (t, q)
            })
            .collect();
    }

    /// Whether a trigger names this workflow (it cannot be deleted then).
    pub(crate) fn triggered(&self, name: &str) -> bool {
        self.triggers_rt()
            .triggers
            .iter()
            .any(|(t, _)| t.workflow == name)
    }

    /// The triggers an event matches, with the run's input. Reads the
    /// store (call off the async threads).
    fn matching(&self, event: &Event) -> Vec<(Trigger, Firing)> {
        // Background runs never start other runs.
        if event.actor.starts_with(&format!("agent:{ACTOR_PREFIX}")) {
            return Vec::new();
        }
        let wanted = match &event.kind {
            EventKind::FlowRecorded { .. } => {
                [TriggerEvent::Flow, TriggerEvent::Endpoint].as_slice()
            }
            EventKind::FindingRaised { .. } => &[TriggerEvent::Finding],
            EventKind::JobUpdated { .. } => &[TriggerEvent::Job],
            _ => return Vec::new(),
        };
        let triggers: Vec<(Trigger, Option<Query>)> = self
            .triggers_rt()
            .triggers
            .iter()
            .filter(|(t, _)| t.enabled && wanted.contains(&t.on))
            .cloned()
            .collect();
        if triggers.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        match &event.kind {
            EventKind::FlowRecorded {
                id,
                method,
                host,
                path,
                status,
                origin,
            } => {
                if origin.starts_with(&format!("agent:{ACTOR_PREFIX}")) {
                    return out;
                }
                let browser = origin == "proxy"
                    || self
                        .reader()
                        .flow_component(*id)
                        .ok()
                        .flatten()
                        .is_some_and(|c| c == "crawler");
                if !browser || status.is_none() {
                    return out;
                }
                let port = self
                    .reader()
                    .flow(*id)
                    .ok()
                    .map(|f| f.port)
                    .unwrap_or_default();
                let route = format!(
                    "{method} {}:{port} {}",
                    host.to_ascii_lowercase(),
                    oxytalon_apimodel::infer_route(path)
                );
                for (t, q) in triggers {
                    if !self.trigger_flow_matches(q.as_ref(), *id) {
                        continue;
                    }
                    if t.on == TriggerEvent::Endpoint {
                        let mut rt = self.triggers_rt();
                        let s = rt.state.entry(t.id.clone()).or_default();
                        if s.seen.len() >= MAX_SEEN {
                            let keep: HashSet<String> =
                                s.seen.iter().take(MAX_SEEN / 2).cloned().collect();
                            s.seen = keep;
                        }
                        if !s.seen.insert(route.clone()) {
                            continue;
                        }
                    }
                    let mut params = base_params(&t);
                    params.insert("flow_id".into(), id.to_string());
                    if t.on == TriggerEvent::Endpoint {
                        params.insert("route".into(), route.clone());
                    }
                    out.push((
                        t,
                        Firing {
                            flow: Some(*id),
                            url: None,
                            params,
                        },
                    ));
                }
            }
            EventKind::FindingRaised {
                id,
                check_id,
                title,
                severity,
                host,
                flow_id,
                reopened,
            } => {
                let sev = Severity::parse(severity).ok();
                for (t, q) in triggers {
                    if let Some(c) = &t.check
                        && !oxytalon_store::suppress::glob(c, check_id)
                    {
                        continue;
                    }
                    if let (Some(min), Some(sev)) = (
                        t.severity.as_deref().and_then(|s| Severity::parse(s).ok()),
                        sev,
                    ) && sev.rank() < min.rank()
                    {
                        continue;
                    }
                    let flow = (*flow_id > 0).then_some(*flow_id);
                    if q.is_some()
                        && !flow.is_some_and(|f| self.trigger_flow_matches(q.as_ref(), f))
                    {
                        continue;
                    }
                    let mut params = base_params(&t);
                    params.insert("finding_id".into(), id.to_string());
                    params.insert("check_id".into(), check_id.clone());
                    params.insert("title".into(), title.clone());
                    params.insert("severity".into(), severity.clone());
                    params.insert("host".into(), host.clone());
                    params.insert("reopened".into(), reopened.to_string());
                    out.push((
                        t,
                        Firing {
                            flow,
                            url: None,
                            params,
                        },
                    ));
                }
            }
            EventKind::JobUpdated {
                id, kind, state, ..
            } => {
                if !JOB_STATES.contains(&state.as_str()) {
                    return out;
                }
                let job = self.get_job(*id).ok();
                if job
                    .as_ref()
                    .is_some_and(|j| j.actor.starts_with(&format!("agent:{ACTOR_PREFIX}")))
                {
                    return out;
                }
                let url = job.as_ref().and_then(|j| {
                    let u = j.target.split_whitespace().next()?;
                    (u.starts_with("http://") || u.starts_with("https://")).then(|| u.to_string())
                });
                for (t, _) in triggers {
                    let states_ok = if t.states.is_empty() {
                        state == "done"
                    } else {
                        t.states.contains(state)
                    };
                    if !states_ok || (!t.kinds.is_empty() && !t.kinds.contains(kind)) {
                        continue;
                    }
                    {
                        let mut rt = self.triggers_rt();
                        let s = rt.state.entry(t.id.clone()).or_default();
                        if s.jobs_seen.len() >= MAX_SEEN {
                            s.jobs_seen.clear();
                        }
                        if !s.jobs_seen.insert(*id) {
                            continue;
                        }
                    }
                    let mut params = base_params(&t);
                    params.insert("job_id".into(), id.to_string());
                    params.insert("job_kind".into(), kind.clone());
                    params.insert("job_state".into(), state.clone());
                    out.push((
                        t,
                        Firing {
                            flow: None,
                            url: url.clone(),
                            params,
                        },
                    ));
                }
            }
            _ => {}
        }
        out
    }

    fn trigger_flow_matches(&self, q: Option<&Query>, id: i64) -> bool {
        match q {
            None => true,
            Some(q) => self.reader().matches(q, id).unwrap_or(false),
        }
    }

    fn skip(&self, t: &Trigger, reason: &str, note: String) {
        let mut rt = self.triggers_rt();
        let s = rt.state.entry(t.id.clone()).or_default();
        *s.stats.skipped.entry(reason.into()).or_default() += 1;
        s.stats.last_note = Some(note);
        s.stats.last_ms = Some(now_ms());
    }

    /// Start (or hold) one background run.
    async fn fire(self: &Arc<Self>, t: Trigger, f: Firing) {
        if self.agents_stopped() {
            return self.skip(&t, "stopped", "agents are stopped (kill switch)".into());
        }
        let now = now_ms();
        // Busy, or past the hourly limit?
        let (live_job, pending) = {
            let mut rt = self.triggers_rt();
            let s = rt.state.entry(t.id.clone()).or_default();
            while s.runs.front().is_some_and(|&ms| now - ms > 3_600_000) {
                s.runs.pop_front();
            }
            if s.runs.len() >= t.max_runs_per_hour as usize {
                drop(rt);
                return self.skip(
                    &t,
                    "rate",
                    format!("{} run(s) in the last hour", t.max_runs_per_hour),
                );
            }
            (s.stats.last_job, s.stats.last_approval)
        };
        if let Some(j) = live_job
            && self
                .get_job(j)
                .is_ok_and(|r| !JOB_STATES.contains(&r.state.as_str()))
        {
            return self.skip(&t, "busy", format!("job {j} is still running"));
        }
        if let Some(a) = pending
            && self
                .approval(a)
                .is_ok_and(|a| a.state == ApprovalState::Pending)
        {
            return self.skip(&t, "held", format!("approval {a} is still pending"));
        }
        let stored = match self.store().workflow(&t.workflow) {
            Ok(w) => w,
            Err(e) => return self.skip(&t, "missing", e.message),
        };
        if stored.sha256 != t.sha256 {
            return self.skip(
                &t,
                "stale",
                format!(
                    "workflow {:?} changed since the triggers were set; a person sets them again to run it",
                    t.workflow
                ),
            );
        }
        let def: Workflow = match serde_json::from_value(stored.definition) {
            Ok(d) => d,
            Err(e) => return self.skip(&t, "invalid", e.to_string()),
        };
        let compiled = match def.compile() {
            Ok(c) => c,
            Err(e) => return self.skip(&t, "invalid", e.message),
        };
        if let Err(m) = background_ok(&def) {
            return self.skip(&t, "invalid", m);
        }
        let hold = if def.acts() {
            let policy = &compiled.policy;
            let left =
                u64::from(policy.daily_cap).saturating_sub(self.workflow_sent_today(&def.name));
            if left == 0 {
                return self.skip(
                    &t,
                    "daily_cap",
                    format!(
                        "the daily cap of {} request(s) is spent (UTC day)",
                        policy.daily_cap
                    ),
                );
            }
            match policy.approval {
                Approval::Always => true,
                Approval::OverBudget => u64::from(compiled.request_budget()) > left,
                Approval::Never => false,
            }
        } else {
            false
        };
        let actor = t.actor();
        let budget = u64::from(compiled.request_budget());
        let spec = WorkflowRunSpec {
            workflow: Some(t.workflow.clone()),
            flow: f.flow,
            url: f.url,
            // Only the parameters the workflow declares.
            params: f
                .params
                .into_iter()
                .filter(|(k, _)| def.params.contains_key(k))
                .collect(),
            detach: true,
            resolved: Some(Box::new(def.clone())),
            // A person set the trigger and pinned this definition.
            tokens_approved: true,
            ..Default::default()
        };
        if hold {
            match self.hold_background_run(&actor, &t.id, spec, if def.acts() { budget } else { 0 })
            {
                Ok(id) => {
                    let mut rt = self.triggers_rt();
                    let s = rt.state.entry(t.id.clone()).or_default();
                    s.runs.push_back(now);
                    s.stats.held += 1;
                    s.stats.last_approval = Some(id);
                    s.stats.last_note = Some(format!("held for approval {id}"));
                    s.stats.last_ms = Some(now);
                }
                Err(e) => self.skip(&t, "error", e.message),
            }
            return;
        }
        match self.start_workflow_run(&actor, spec) {
            Ok(job) => {
                let mut rt = self.triggers_rt();
                let s = rt.state.entry(t.id.clone()).or_default();
                s.runs.push_back(now);
                s.stats.started += 1;
                s.stats.last_job = Some(job.id);
                s.stats.last_note = Some(format!("started job {}", job.id));
                s.stats.last_ms = Some(now);
            }
            Err(e) => self.skip(&t, "error", e.message),
        }
    }
}

fn base_params(t: &Trigger) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("trigger".to_string(), t.id.clone()),
        ("event".to_string(), t.on.as_str().to_string()),
    ])
}

/// Whether a workflow may run in the background.
fn background_ok(def: &Workflow) -> Result<(), String> {
    if def.shells() {
        return Err(format!(
            "workflow {:?} has shell steps: background runs never run shell commands",
            def.name
        ));
    }
    if !def.pipes().is_empty() {
        return Err(format!(
            "workflow {:?} has pipe steps: background runs never run external tools",
            def.name
        ));
    }
    if def.acts() && def.policy.is_none() {
        return Err(format!(
            "workflow {:?} sends or starts tools but has no `policy` block: a background run needs a policy saved with the workflow",
            def.name
        ));
    }
    Ok(())
}

/// Start the worker (needs a tokio runtime).
pub(crate) fn start(engine: &Arc<Engine>) {
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        let rx = engine.subscribe();
        rt.spawn(worker(Arc::downgrade(engine), rx));
    }
}

async fn worker(weak: Weak<Engine>, mut rx: tokio::sync::broadcast::Receiver<Event>) {
    loop {
        let event = match rx.recv().await {
            Ok(e) => e,
            Err(RecvError::Lagged(n)) => {
                if let Some(e) = weak.upgrade() {
                    e.triggers_rt().lagged += n;
                }
                continue;
            }
            Err(RecvError::Closed) => return,
        };
        let Some(engine) = weak.upgrade() else {
            return;
        };
        if engine.triggers_rt().triggers.is_empty() {
            continue;
        }
        let e = engine.clone();
        let firings = match tokio::task::spawn_blocking(move || e.matching(&event)).await {
            Ok(f) => f,
            Err(_) => continue,
        };
        for (t, f) in firings {
            engine.fire(t, f).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(json: serde_json::Value) -> Result<Trigger, String> {
        let t: Trigger = serde_json::from_value(json).map_err(|e| e.to_string())?;
        t.check().map_err(|e| e.message)?;
        Ok(t)
    }

    #[test]
    fn triggers_are_checked() {
        let ok = t(serde_json::json!({"id":"new-api","workflow":"w","on":"endpoint","when":"host:example.com"}))
            .unwrap();
        assert!(ok.enabled);
        assert_eq!(ok.max_runs_per_hour, DEFAULT_RUNS_PER_HOUR);
        assert_eq!(ok.actor().to_string(), "agent:trigger:new-api");
        for (bad, says) in [
            (
                serde_json::json!({"id":"A","workflow":"w","on":"flow"}),
                "a-z",
            ),
            (
                serde_json::json!({"id":"a","workflow":"w","on":"flow","check":"x"}),
                "finding triggers",
            ),
            (
                serde_json::json!({"id":"a","workflow":"w","on":"finding","severity":"huge"}),
                "severity",
            ),
            (
                serde_json::json!({"id":"a","workflow":"w","on":"job","when":"host:x"}),
                "flow, endpoint",
            ),
            (
                serde_json::json!({"id":"a","workflow":"w","on":"job","states":["gone"]}),
                "unknown job state",
            ),
            (
                serde_json::json!({"id":"a","workflow":"w","on":"flow","max_runs_per_hour":0}),
                "max_runs",
            ),
            (
                serde_json::json!({"id":"a","workflow":"w","on":"flow","when":"((("}),
                "when",
            ),
        ] {
            let e = t(bad.clone()).expect_err(&bad.to_string());
            assert!(e.contains(says), "{bad}: {e}");
        }
        assert!(t(serde_json::json!({"id":"a","workflow":"w","on":"flow","extra":1})).is_err());
    }
}
