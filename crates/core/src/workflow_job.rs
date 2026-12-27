//! Active workflow runs as jobs (kind `workflow_run`).
//!
//! Every active run is a job: it has a row on the Dashboard, progress
//! (requests sent out of the workflow's `max_sends`), pause and cancel, a
//! job result per request it sent (so `findings --job` finds what it
//! raised), and a summary with the run's status, findings and variables.
//! A run can be waited for ([`Engine::run_workflow`], what `workflow run`
//! does) or started and left to run ([`Engine::start_workflow_run`],
//! `workflow run --detach`). Either way the job is created before the
//! first step runs and ends with the run.
//!
//! The run stops before its next step when the job is cancelled, when the
//! kill switch stops an agent's run, or when the daemon stops; a paused job
//! waits before its next step.

use std::sync::Arc;
use std::time::Instant;

use oxytalon_model::{Error, Origin};
use oxytalon_store::{JobProgress, JobRecord, JobResult, now_ms};
use oxytalon_workflow::{
    Checkpoint, CommandDone, CommandRequest, Compiled, ConsoleRequest, Control as RunControl, Host,
    HostError, JobDone, JobRequest, PipeRequest, ReadRequest, RunInput, RunStatus, SendRecord,
    SendRequest, Sent, ShellRequest, Workflow,
};
use tokio::sync::watch;

use crate::Engine;
use crate::jobs::{Control, LiveJob, Tracker};
use crate::workflows::{EngineHost, WorkflowRun, WorkflowRunSpec};

/// The job kind.
pub const KIND: &str = "workflow_run";

/// At most this many log lines in a job's summary.
const SUMMARY_LOG: usize = 50;

/// A run made ready: its job exists, nothing has run yet.
pub(crate) struct WorkflowJob {
    pub(crate) record: JobRecord,
    engine: Arc<Engine>,
    actor: Origin,
    spec: WorkflowRunSpec,
    def: Workflow,
    compiled: Compiled,
    input: RunInput,
    host: EngineHost,
    live: Arc<LiveJob>,
    ctl: watch::Receiver<Control>,
}

impl Engine {
    /// Check a run, create its job and get it ready; nothing runs yet.
    pub(crate) fn prepare_workflow_job(
        self: &Arc<Self>,
        actor: &Origin,
        mut spec: WorkflowRunSpec,
    ) -> Result<WorkflowJob, Error> {
        if matches!(actor, Origin::Agent(_)) && self.agents_stopped() {
            return Err(Error::permission_denied("agents are stopped (kill switch)"));
        }
        self.resolve_workflow_target(&mut spec)?;
        let def = self.resolve_workflow(&spec)?;
        let compiled = def.compile()?;
        self.workflow_shell_gate(actor, &def, "run")?;
        if def.acts() && matches!(actor, Origin::Agent(_)) && spec.resolved.is_none() {
            // A run by an agent that sends or runs extension commands must
            // come through `perform`, which fixes the definition and counts
            // the budget.
            return Err(Error::permission_denied(
                "an agent's workflow run that sends or runs extension commands must go through the approval path",
            ));
        }
        let (input, host) = self.workflow_input(actor, &spec, &def)?;

        let target = input
            .target
            .clone()
            .or_else(|| spec.url.clone())
            .unwrap_or_else(|| "-".into());
        let config = serde_json::json!({
            "workflow": def.name,
            "saved": spec.workflow.is_some(),
            "flow": spec.flow,
            "url": spec.url,
            "params": spec.params,
            "sends": def.sends(),
            "commands": def.commands(),
            "tools": def.tools(),
            "max_sends": def.max_sends,
            "policy": compiled.policy,
            "trace": spec.trace,
            "detach": spec.detach,
        });
        let total = if def.acts() {
            u64::from(compiled.request_budget())
        } else {
            0
        };
        let request = input.request.clone().unwrap_or_default();
        let record = self.store().create_job(
            actor,
            KIND,
            &target,
            &request,
            &config,
            total,
            "workflow.start",
            &config,
        )?;
        let (live, ctl) = self.register_job(record.id, actor);
        self.publish_job(
            &record.actor,
            record.id,
            KIND,
            &crate::jobs::progress_of(&record),
        );
        Ok(WorkflowJob {
            record,
            engine: self.clone(),
            actor: actor.clone(),
            spec,
            def,
            compiled,
            input,
            host,
            live,
            ctl,
        })
    }

    /// Start an active workflow run as a job and return at once; the run
    /// goes on in the background (`workflow run --detach`). Agents come
    /// through [`Engine::perform`] when the workflow sends.
    pub fn start_workflow_run(
        self: &Arc<Self>,
        actor: &Origin,
        spec: WorkflowRunSpec,
    ) -> Result<JobRecord, Error> {
        let job = self.prepare_workflow_job(actor, spec)?;
        let record = job.record.clone();
        tokio::spawn(async move {
            job.run().await;
        });
        Ok(record)
    }
}

impl WorkflowJob {
    /// Run to the end and finish the job.
    pub(crate) async fn run(self) -> WorkflowRun {
        let WorkflowJob {
            record,
            engine,
            actor,
            spec,
            def,
            compiled,
            input,
            host,
            live,
            ctl,
        } = self;
        let id = record.id;
        let tracker = Arc::new(Tracker {
            engine: engine.clone(),
            id,
            kind: KIND,
            actor: record.actor.clone(),
            p: std::sync::Mutex::new(JobProgress {
                state: "running".into(),
                total: record.total,
                started_ms: Some(now_ms()),
                ..Default::default()
            }),
            last: std::sync::Mutex::new(Instant::now()),
            stop: std::sync::Mutex::new(None),
        });
        tracker.flush(true);

        let mut host = JobHost {
            inner: host,
            engine: engine.clone(),
            actor: actor.clone(),
            tracker: tracker.clone(),
            ctl,
            recorded: 0,
            children: Vec::new(),
            child_sent: 0,
        };
        host.inner.job = Some(id);
        host.inner.guard.start_clock();
        let opts = oxytalon_workflow::RunOptions { trace: spec.trace };
        let report = oxytalon_workflow::run_with(&compiled, input, &mut host, opts).await;
        host.record_sends(&report.sends);

        let mut run = engine.finish_workflow_run(&actor, &spec, &def, report, false);
        run.job_id = Some(id);

        let cancelled = *live.control.borrow() == Control::Cancel;
        let failure = match &run.report.status {
            RunStatus::Failed { step, error } => Some(format!("step {step} failed: {error}")),
            _ => None,
        };
        match &run.report.status {
            RunStatus::Stopped { step, reason } if !cancelled => {
                tracker.request_stop(format!("stopped before {step}: {reason}"));
            }
            RunStatus::OutOfScope { step, reason } => {
                tracker.request_stop(format!("out of scope at {step}: {reason}"));
            }
            _ => {}
        }
        {
            let mut p = tracker.lock();
            let mut sum = summary(&run);
            sum["refused_by_policy"] = host.inner.guard.refused().into();
            sum["policy"] = serde_json::to_value(&host.inner.guard.policy).unwrap_or_default();
            sum["jobs"] = serde_json::Value::Array(host.children.clone());
            sum["job_requests"] = host.child_sent.into();
            p.summary = Some(sum);
        }
        tracker.finish(&live, cancelled, failure);
        run
    }
}

/// What a finished run's job keeps: everything but the trace, with the
/// log cut short.
fn summary(run: &WorkflowRun) -> serde_json::Value {
    let r = &run.report;
    let log_from = r.log.len().saturating_sub(SUMMARY_LOG);
    serde_json::json!({
        "workflow": run.workflow,
        "status": r.status,
        "steps_run": r.steps_run,
        "sends": r.sends.len(),
        "findings": run.findings,
        "skipped_findings": run.skipped_findings,
        "colors": r.colors.len(),
        "log": &r.log[log_from..],
        "log_lines": r.log.len(),
        "vars": r.vars,
        "output": r.output.as_ref().map(|o| String::from_utf8_lossy(o).into_owned()),
    })
}

/// The run's host while it is a job: the engine's host, with the job's
/// controls before every step and a job result for every request sent.
struct JobHost {
    inner: EngineHost,
    engine: Arc<Engine>,
    actor: Origin,
    tracker: Arc<Tracker>,
    ctl: watch::Receiver<Control>,
    /// Sends already written as job results.
    recorded: usize,
    /// The jobs its job steps started: step, tool, id, requests sent.
    children: Vec<serde_json::Value>,
    /// Requests those jobs sent.
    child_sent: u64,
}

impl JobHost {
    /// Write the sends not written yet as job results, and the progress.
    fn record_sends(&mut self, sends: &[SendRecord]) {
        if sends.len() <= self.recorded {
            return;
        }
        let (mut errors, mut refused) = (0u64, 0u64);
        for (seq, s) in sends.iter().enumerate().skip(self.recorded) {
            let by_policy = s
                .error
                .as_deref()
                .is_some_and(|e| e.starts_with("refused by policy"));
            let out_of_scope =
                by_policy || (s.flow_id.is_none() && s.status.is_none() && s.error.is_none());
            let _ = self.engine.store().insert_job_result(&JobResult {
                job_id: self.tracker.id,
                seq: seq as u64,
                flow_id: s.flow_id,
                payloads: vec![Some(s.step.clone())],
                status: s.status,
                length: None,
                time_ms: None,
                words: None,
                lines: None,
                matches: Vec::new(),
                anomalies: Vec::new(),
                error: s.error.clone(),
                refused: out_of_scope,
                extra: Some(serde_json::json!({
                    "step": s.step,
                    "target": s.target,
                })),
                outcome: None,
            });
            if s.error.is_some() && !by_policy {
                errors += 1;
            }
            if out_of_scope {
                refused += 1;
            }
        }
        self.recorded = sends.len();
        {
            let mut p = self.tracker.lock();
            p.sent = sends
                .iter()
                .filter(|s| s.flow_id.is_some() || s.status.is_some())
                .count() as u64
                + self.child_sent;
            p.errors += errors;
            p.refused += refused;
        }
        self.tracker.flush(false);
    }

    /// Why the run must stop now, if it must; waits while paused.
    async fn halt(&mut self) -> Option<String> {
        if matches!(self.actor, Origin::Agent(_)) && self.engine.agents_stopped() {
            return Some("agents are stopped (kill switch)".into());
        }
        if !crate::jobs::runnable(&mut self.ctl, &self.tracker).await {
            return Some("the job was cancelled".into());
        }
        self.inner.guard.expired()
    }
}

impl Host for JobHost {
    async fn send(&mut self, req: SendRequest) -> Result<Sent, HostError> {
        if *self.ctl.borrow() == Control::Cancel {
            return Err(HostError::Stopped("the job was cancelled".into()));
        }
        self.inner.send(req).await
    }

    async fn command(&mut self, req: CommandRequest) -> Result<CommandDone, HostError> {
        if *self.ctl.borrow() == Control::Cancel {
            return Err(HostError::Stopped("the job was cancelled".into()));
        }
        self.inner.command(req).await
    }

    async fn read(&mut self, req: ReadRequest) -> Result<String, HostError> {
        if *self.ctl.borrow() == Control::Cancel {
            return Err(HostError::Stopped("the job was cancelled".into()));
        }
        self.inner.read(req).await
    }

    async fn finding(
        &mut self,
        f: oxytalon_workflow::RaisedFinding,
    ) -> Result<Option<oxytalon_workflow::FindingDone>, HostError> {
        if *self.ctl.borrow() == Control::Cancel {
            return Err(HostError::Stopped("the job was cancelled".into()));
        }
        self.inner.finding(f).await
    }

    async fn job(&mut self, req: JobRequest) -> Result<JobDone, HostError> {
        if *self.ctl.borrow() == Control::Cancel {
            return Err(HostError::Stopped("the job was cancelled".into()));
        }
        let ctl = self.ctl.clone();
        let stop = move || *ctl.borrow() == Control::Cancel;
        let engine = self.engine.clone();
        let actor = self.actor.clone();
        let (step, tool) = (req.step.clone(), req.tool.clone());
        let before = self.inner.guard.remaining();
        let done = crate::workflow_tools::run_job_step(
            &engine,
            &actor,
            &mut self.inner.guard,
            self.inner.tokens_approved,
            req,
            &stop,
        )
        .await;
        // A cancelled child still sent requests: the guard counted them.
        let sent = before.saturating_sub(self.inner.guard.remaining());
        if sent > 0 || matches!(&done, Ok(d) if d.job_id.is_some()) {
            self.child_sent += u64::from(sent);
            self.children.push(serde_json::json!({
                "step": step,
                "tool": tool,
                "job": done.as_ref().ok().and_then(|d| d.job_id),
                "sent": sent,
            }));
            {
                let mut p = self.tracker.lock();
                p.sent += u64::from(sent);
            }
            self.tracker.flush(false);
        }
        done
    }

    async fn shell(&mut self, req: ShellRequest) -> Result<Result<Vec<u8>, String>, HostError> {
        self.inner.shell(req).await
    }

    async fn pipe(&mut self, req: PipeRequest) -> Result<Result<Vec<u8>, String>, HostError> {
        self.inner.pipe(req).await
    }

    async fn console(&mut self, req: ConsoleRequest) -> Result<u64, HostError> {
        self.inner.console(req).await
    }

    fn stopped(&self) -> bool {
        self.inner.stopped() || *self.ctl.borrow() == Control::Cancel
    }

    async fn checkpoint(&mut self, at: &Checkpoint<'_>) -> RunControl {
        self.record_sends(at.sends);
        match self.halt().await {
            Some(why) => RunControl::Stop(why),
            None => RunControl::Go,
        }
    }
}
