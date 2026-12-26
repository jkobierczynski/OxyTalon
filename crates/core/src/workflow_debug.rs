//! Workflow debug sessions: a run held in the daemon that pauses before
//! steps (step by step, or at breakpoints), shows its variables and trace
//! while it goes, and can be stopped. A session without a pause is a run
//! with live status: clients poll its state while it runs.
//!
//! The run is an ordinary workflow run (same host, same scope checks, the
//! findings stored and the run audited `workflow.run` with `debug: true`);
//! the debugger only decides when each step may start, through
//! [`oxytalon_workflow::Host::checkpoint`].
//!
//! Agents may debug only workflows that never send or run commands: a run
//! that acts goes through `workflow_run`, whose approval fixes the
//! definition and counts the budget.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_workflow::{
    Checkpoint, CommandDone, CommandRequest, ConsoleRequest, Control, Host, HostError, JobDone,
    JobRequest, PipeRequest, ReadRequest, RunOptions, SendRequest, Sent, ShellRequest, TraceStep,
    VarView, run::SendRecord,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::Engine;
use crate::workflows::{EngineHost, WorkflowRun, WorkflowRunSpec};

/// Most sessions still running or paused at once.
pub const MAX_LIVE: usize = 8;
/// Most sessions kept, finished ones included (the oldest finished go).
pub const MAX_KEPT: usize = 16;
/// A finished session is forgotten after this long.
pub const KEEP_FINISHED: Duration = Duration::from_secs(30 * 60);
/// A session paused this long without a command is stopped.
pub const IDLE_LIMIT: Duration = Duration::from_secs(30 * 60);
/// Longest variable value a debugger shows, in bytes.
pub const VAR_PREVIEW: usize = 4096;
/// How long a start or a command waits for the run to pause or end before
/// it answers (the client polls after that).
const SETTLE: Duration = Duration::from_secs(2);

/// Every session of the engine.
#[derive(Default)]
pub struct Sessions {
    next: u64,
    map: BTreeMap<u64, Arc<Session>>,
}

struct Session {
    id: u64,
    actor: Origin,
    workflow: String,
    steps: Vec<(String, &'static str)>,
    state: Mutex<State>,
    wake: Notify,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Running,
    Paused,
    Finished,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cmd {
    Step,
    Continue,
    Stop,
}

struct State {
    status: Status,
    /// The step the run is paused before (or about to run).
    at: Option<usize>,
    /// Pause before the next step whatever the breakpoints.
    stepping: bool,
    breakpoints: BTreeSet<usize>,
    cmd: Option<Cmd>,
    stop: bool,
    steps_run: u32,
    trace: Vec<TraceStep>,
    vars: BTreeMap<String, VarView>,
    sends: Vec<SendRecord>,
    log: Vec<String>,
    findings: usize,
    result: Option<WorkflowRun>,
    finished_at: Option<Instant>,
}

impl Session {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// Start a debug session.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebugStartReq {
    /// What to run, as for `workflow_run`.
    pub run: WorkflowRunSpec,
    /// Steps to pause before: an id, `#N` or `N` (1-based).
    #[serde(default)]
    pub breakpoints: Vec<String>,
    /// Pause before the first step (default true). Off with no breakpoints,
    /// the session is a run with live status.
    #[serde(default = "yes")]
    pub pause: bool,
}

fn yes() -> bool {
    true
}

/// Act on a session.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebugControlReq {
    pub id: u64,
    /// `step` (run one step, then pause), `continue` (run to the next
    /// breakpoint or the end), `pause` (pause before the next step),
    /// `stop`, or `breakpoints` (replace them).
    pub op: String,
    #[serde(default)]
    pub breakpoints: Vec<String>,
    /// Trace entries from this position on in the answer.
    #[serde(default)]
    pub since: usize,
}

/// Read a session's state.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebugStateReq {
    pub id: u64,
    /// Trace entries from this position on (a poller passes what it has).
    #[serde(default)]
    pub since: usize,
}

/// Steps by index from their references.
fn resolve_steps(
    steps: &[(String, &'static str)],
    refs: &[String],
) -> Result<BTreeSet<usize>, Error> {
    let mut out = BTreeSet::new();
    for r in refs {
        let r = r.trim();
        let by_label = steps.iter().position(|(l, _)| l == r);
        let by_number = r
            .trim_start_matches('#')
            .parse::<usize>()
            .ok()
            .filter(|n| *n >= 1 && *n <= steps.len())
            .map(|n| n - 1);
        match by_label.or(by_number) {
            Some(i) => {
                out.insert(i);
            }
            None => {
                return Err(Error::invalid(format!(
                    "no step {r:?}: give a step id, or #N for the Nth step (1 to {})",
                    steps.len()
                )));
            }
        }
    }
    Ok(out)
}

/// The run's way out: the engine's host, with the debugger in front of
/// every step.
struct DebugHost {
    inner: EngineHost,
    session: Arc<Session>,
}

impl Host for DebugHost {
    async fn send(&mut self, req: SendRequest) -> Result<Sent, HostError> {
        self.inner.send(req).await
    }

    async fn command(&mut self, req: CommandRequest) -> Result<CommandDone, HostError> {
        self.inner.command(req).await
    }

    async fn job(&mut self, req: JobRequest) -> Result<JobDone, HostError> {
        let session = self.session.clone();
        let stop = move || session.lock().stop;
        let engine = self.inner.engine.clone();
        let actor = self.inner.actor.clone();
        crate::workflow_tools::run_job_step(
            &engine,
            &actor,
            &mut self.inner.guard,
            self.inner.tokens_approved,
            req,
            &stop,
        )
        .await
    }

    async fn read(&mut self, req: ReadRequest) -> Result<String, HostError> {
        self.inner.read(req).await
    }

    async fn finding(
        &mut self,
        f: oxytalon_workflow::RaisedFinding,
    ) -> Result<Option<oxytalon_workflow::FindingDone>, HostError> {
        self.inner.finding(f).await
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
        self.inner.stopped() || self.session.lock().stop
    }

    async fn checkpoint(&mut self, at: &Checkpoint<'_>) -> Control {
        let s = self.session.clone();
        {
            let mut st = s.lock();
            let have = st.trace.len();
            st.trace.extend(at.trace.iter().skip(have).cloned());
            st.vars = at.vars(VAR_PREVIEW);
            st.sends = at.sends.to_vec();
            st.log = at.log.to_vec();
            st.findings = at.findings;
            st.steps_run = at.steps_run;
            st.at = Some(at.step);
            if st.stop {
                return Control::Stop("stopped in the debugger".into());
            }
            if !(st.stepping || st.breakpoints.contains(&at.step)) {
                st.status = Status::Running;
                return Control::Go;
            }
            st.status = Status::Paused;
            st.cmd = None;
        }
        s.wake.notify_waiters();
        let idle = Instant::now();
        loop {
            let notified = s.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut st = s.lock();
                if let Some(cmd) = st.cmd.take() {
                    match cmd {
                        Cmd::Step => st.stepping = true,
                        Cmd::Continue => st.stepping = false,
                        Cmd::Stop => {
                            st.stop = true;
                            return Control::Stop("stopped in the debugger".into());
                        }
                    }
                    st.status = Status::Running;
                    return Control::Go;
                }
            }
            if self.inner.stopped() {
                return Control::Stop("agents are stopped (kill switch)".into());
            }
            if idle.elapsed() >= IDLE_LIMIT {
                return Control::Stop("the debug session was left paused too long".into());
            }
            let _ = tokio::time::timeout(Duration::from_secs(1), notified).await;
        }
    }
}

impl Engine {
    fn debug_sessions(&self) -> std::sync::MutexGuard<'_, Sessions> {
        self.workflow_debug
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    fn debug_session(&self, actor: &Origin, id: u64) -> Result<Arc<Session>, Error> {
        let s = self.debug_sessions().map.get(&id).cloned().ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                format!("no workflow debug session {id}"),
            )
        })?;
        // An agent sees only its own sessions; people see every one.
        if matches!(actor, Origin::Agent(_)) && s.actor != *actor {
            return Err(Error::permission_denied(format!(
                "debug session {id} belongs to {}",
                s.actor
            )));
        }
        Ok(s)
    }

    /// Start a debug session (paused before the first step unless
    /// `pause` is false) and answer with its state.
    pub async fn workflow_debug_start(
        self: &Arc<Self>,
        actor: &Origin,
        req: DebugStartReq,
    ) -> Result<Value, Error> {
        if matches!(actor, Origin::Agent(_)) && self.agents_stopped() {
            return Err(Error::permission_denied("agents are stopped (kill switch)"));
        }
        let mut spec = req.run;
        self.resolve_workflow_target(&mut spec)?;
        let def = self.resolve_workflow(&spec)?;
        let compiled = def.compile()?;
        self.workflow_shell_gate(actor, &def, "debug")?;
        if def.acts() && matches!(actor, Origin::Agent(_)) {
            crate::lock::writer(actor)?;
            return Err(Error::permission_denied(
                "an agent debugs only workflows that never send or run commands; run this one with workflow_run (trace: true shows every step)",
            ));
        }
        let steps: Vec<(String, &'static str)> = def
            .steps
            .iter()
            .enumerate()
            .map(|(i, s)| {
                (
                    s.id.clone().unwrap_or_else(|| format!("#{}", i + 1)),
                    s.op.name(),
                )
            })
            .collect();
        let breakpoints = resolve_steps(&steps, &req.breakpoints)?;
        let (input, inner) = self.workflow_input(actor, &spec, &def)?;

        let session = {
            let mut all = self.debug_sessions();
            let now = Instant::now();
            all.map.retain(|_, s| {
                s.lock()
                    .finished_at
                    .is_none_or(|t| now.duration_since(t) < KEEP_FINISHED)
            });
            let live = all
                .map
                .values()
                .filter(|s| s.lock().status != Status::Finished)
                .count();
            if live >= MAX_LIVE {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!("{live} workflow debug sessions are running or paused; stop one first"),
                ));
            }
            while all.map.len() >= MAX_KEPT {
                let oldest = all
                    .map
                    .iter()
                    .find(|(_, s)| s.lock().status == Status::Finished)
                    .map(|(k, _)| *k);
                match oldest {
                    Some(k) => {
                        all.map.remove(&k);
                    }
                    None => break,
                }
            }
            all.next += 1;
            let id = all.next;
            let session = Arc::new(Session {
                id,
                actor: actor.clone(),
                workflow: def.name.clone(),
                steps,
                state: Mutex::new(State {
                    status: Status::Running,
                    at: None,
                    stepping: req.pause,
                    breakpoints,
                    cmd: None,
                    stop: false,
                    steps_run: 0,
                    trace: Vec::new(),
                    vars: BTreeMap::new(),
                    sends: Vec::new(),
                    log: Vec::new(),
                    findings: 0,
                    result: None,
                    finished_at: None,
                }),
                wake: Notify::new(),
            });
            all.map.insert(id, session.clone());
            session
        };

        let engine = self.clone();
        let task_session = session.clone();
        let actor_c = actor.clone();
        tokio::spawn(async move {
            let mut host = DebugHost {
                inner,
                session: task_session.clone(),
            };
            let report = oxytalon_workflow::run_with(
                &compiled,
                input,
                &mut host,
                RunOptions { trace: true },
            )
            .await;
            let run = engine.finish_workflow_run(&actor_c, &spec, &def, report, true);
            {
                let mut st = task_session.lock();
                st.trace = run.report.trace.clone();
                st.sends = run.report.sends.clone();
                st.log = run.report.log.clone();
                st.findings = run.report.findings.len();
                st.steps_run = run.report.steps_run;
                st.status = Status::Finished;
                st.finished_at = Some(Instant::now());
                st.result = Some(run);
            }
            task_session.wake.notify_waiters();
        });
        settle(&session).await;
        Ok(view(&session, 0))
    }

    /// Step, continue, pause, stop or set breakpoints, and answer with the
    /// state once the run paused or ended (or after a moment).
    pub async fn workflow_debug_control(
        &self,
        actor: &Origin,
        req: DebugControlReq,
    ) -> Result<Value, Error> {
        let s = self.debug_session(actor, req.id)?;
        let wait = {
            let mut st = s.lock();
            if st.status == Status::Finished && req.op != "breakpoints" {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!("debug session {} has finished", req.id),
                ));
            }
            match req.op.as_str() {
                "step" | "continue" | "stop" => {
                    let cmd = match req.op.as_str() {
                        "step" => Cmd::Step,
                        "continue" => Cmd::Continue,
                        _ => Cmd::Stop,
                    };
                    if cmd == Cmd::Stop {
                        st.stop = true;
                    }
                    if st.status == Status::Paused {
                        st.cmd = Some(cmd);
                        // The run leaves the pause once it reads the
                        // command; mark it running now, so the wait below
                        // waits for the next pause or the end instead of
                        // seeing this one.
                        st.status = Status::Running;
                    } else if cmd == Cmd::Step {
                        st.stepping = true;
                    } else if cmd == Cmd::Continue {
                        st.stepping = false;
                    }
                    true
                }
                "pause" => {
                    st.stepping = true;
                    true
                }
                "breakpoints" => {
                    st.breakpoints = resolve_steps(&s.steps, &req.breakpoints)?;
                    false
                }
                other => {
                    return Err(Error::invalid(format!(
                        "unknown debug op {other:?}: step, continue, pause, stop or breakpoints"
                    )));
                }
            }
        };
        s.wake.notify_waiters();
        if wait {
            settle(&s).await;
        }
        Ok(view(&s, req.since))
    }

    /// A session's state: status, where it is, its variables and the trace
    /// from `since` on.
    pub fn workflow_debug_state(&self, actor: &Origin, req: DebugStateReq) -> Result<Value, Error> {
        let s = self.debug_session(actor, req.id)?;
        Ok(view(&s, req.since))
    }
}

/// Wait until the run is paused or finished, at most [`SETTLE`].
async fn settle(s: &Session) {
    let until = Instant::now() + SETTLE;
    loop {
        let notified = s.wake.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if s.lock().status != Status::Running {
            return;
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        let _ = tokio::time::timeout(left.min(Duration::from_millis(100)), notified).await;
    }
}

fn view(s: &Session, since: usize) -> Value {
    let st = s.lock();
    let label = |i: usize| s.steps.get(i).map(|(l, _)| l.clone());
    json!({
        "id": s.id,
        "workflow": s.workflow,
        "actor": s.actor.to_string(),
        "status": st.status,
        "at": match (st.status, st.at) {
            (Status::Finished, _) | (_, None) => Value::Null,
            (_, Some(i)) => json!({"step": i, "label": label(i)}),
        },
        "steps": s.steps.iter().map(|(l, op)| json!({"label": l, "op": op})).collect::<Vec<_>>(),
        "breakpoints": st.breakpoints.iter().map(|i| label(*i)).collect::<Vec<_>>(),
        "stepping": st.stepping,
        "steps_run": st.steps_run,
        "trace_total": st.trace.len(),
        "trace_from": since.min(st.trace.len()),
        "trace": st.trace.iter().skip(since).collect::<Vec<_>>(),
        "vars": st.vars.values().collect::<Vec<_>>(),
        "sends": st.sends,
        "log": st.log,
        "findings": st.findings,
        "result": st.result,
    })
}

#[cfg(test)]
mod tests {
    use super::resolve_steps;

    #[test]
    fn breakpoints_name_steps_by_id_or_number() {
        let steps = vec![("pick".to_string(), "extract"), ("#2".to_string(), "log")];
        let got = resolve_steps(&steps, &["pick".into(), "#2".into(), "1".into()]).unwrap();
        assert_eq!(got.into_iter().collect::<Vec<_>>(), vec![0, 1]);
        assert!(resolve_steps(&steps, &["#3".into()]).is_err());
        assert!(resolve_steps(&steps, &["nope".into()]).is_err());
    }
}
