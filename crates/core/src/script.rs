//! Turbo Intruder-style scripted attacks (TI2).
//!
//! A short sandboxed JavaScript script generates requests and handles each
//! response: see `crates/intruder`. The script is pure (no I/O); every
//! request it queues is sent here, through the scope-checked connector, at
//! the concurrency and rate the script's `engine({...})` call asked for (or
//! the job's pool). The novelty is the bridge: the interpreter holds a
//! `boa` `Context`, which is `!Send`, so a [`Runtime`] lives on a dedicated
//! OS thread; this async driver sends the probes and feeds the responses
//! back for the script's `handleResponse` to judge.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use oxytalon_intruder::{Outcome, Probe, Response as ScriptResponse, Runtime, Settings};
use oxytalon_model::{Error, Origin};
use oxytalon_replay::SendOptions;
use oxytalon_store::{JobProgress, JobRecord, SessionTarget, now_ms};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

use crate::Engine;
use crate::active::target_for;
use crate::jobs::{
    Control, JobSource, LiveJob, StopOn, Tracker, account, empty_result, progress_of, record,
    runnable, sha256_hex, target_text,
};
use crate::session::{SessionSel, SessionUse};

/// At most this many log lines are kept in a job's summary.
const MAX_LOG_LINES: usize = 500;

/// A scripted attack. The concurrency, rate, request cap and pool come from
/// the script's `engine({...})` call (the spec's `pool` is the fallback when
/// the script names none).
#[derive(Debug, Clone)]
pub struct ScriptSpec {
    /// The script. Top-level code calls `engine(...)` and `queue(...)`; an
    /// optional `handleResponse(req, resp)` judges each answer.
    pub code: String,
    /// Where the base request comes from (the `§`-marked template).
    pub source: JobSource,
    /// The resource pool, when the script does not name one.
    pub pool: Option<String>,
    /// A replay session profile applied to every request.
    pub session: Option<SessionSel>,
    /// Per-request timeout, milliseconds.
    pub timeout_ms: u64,
    /// Wall-clock limit for the whole job, milliseconds.
    pub max_duration_ms: Option<u64>,
}

impl Default for ScriptSpec {
    fn default() -> Self {
        Self {
            code: String::new(),
            source: JobSource::Flow(0),
            pool: None,
            session: None,
            timeout_ms: 15_000,
            max_duration_ms: None,
        }
    }
}

/// A checked scripted attack, ready to run. The [`Runtime`] is `!Send`, so it
/// is not kept here; it is rebuilt on the boa thread in [`run_script`]. The
/// settled [`Settings`] (after the script's `engine(...)`) are read here, for
/// the budget, the cost and the request cap.
pub struct PreparedScript {
    pub target: SessionTarget,
    pub request: Vec<u8>,
    pub settings: Settings,
    pub queued_total: u64,
    pub has_handler: bool,
}

impl Engine {
    /// Check a scripted attack and read its settled settings, without
    /// sending. Builds the [`Runtime`] once (the script is pure) to read the
    /// `engine(...)` settings, then drops it.
    pub fn prepare_script(&self, spec: &ScriptSpec) -> Result<PreparedScript, Error> {
        self.require_module("fuzzer")?;
        if let Some(name) = &spec.pool {
            self.pool(name)?;
        }
        if let Some(s) = &spec.session {
            self.session_config(&s.profile)?;
        }
        let (target, request) = self.resolve_job_source(&spec.source)?;
        let defaults = Settings {
            pool: spec.pool.clone(),
            ..Settings::default()
        };
        let rt = Runtime::start(
            &spec.code,
            &request,
            &oxytalon_fuzz::Markers::default(),
            defaults,
        )
        .map_err(Error::invalid)?;
        let settings = rt.settings().clone();
        if settings.mode.is_race() {
            return Err(Error::invalid(format!(
                "the race mode `{}` is not yet supported in scripts (coming with single-packet \
                 and last-byte gates); use `oxytalon race` for now",
                settings.mode.as_str()
            )));
        }
        let queued_total = rt.queued_total();
        let has_handler = rt.has_handler();
        if queued_total == 0 {
            return Err(Error::invalid(
                "the script queued no requests; call queue(...) at least once",
            ));
        }
        Ok(PreparedScript {
            target,
            request,
            settings,
            queued_total,
            has_handler,
        })
    }

    /// Check a scripted attack and describe it without sending (id 0, state
    /// "preview"). The `total` is the script's request cap; the config shows
    /// the settled concurrency, rate and whether a response handler is set.
    pub fn preview_script(&self, actor: &Origin, spec: &ScriptSpec) -> Result<JobRecord, Error> {
        let prep = self.prepare_script(spec)?;
        Ok(JobRecord {
            id: 0,
            kind: "script_attack".into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: target_text(&prep.target),
            request_len: prep.request.len() as u64,
            config: serde_json::json!({
                "concurrency": prep.settings.concurrency,
                "rate": prep.settings.rate,
                "max_requests": prep.settings.max_requests,
                "queued_total": prep.queued_total,
                "has_handler": prep.has_handler,
                "pool": prep.settings.pool,
            }),
            request: prep.request,
            total: prep.settings.max_requests,
            sent: 0,
            refused: 0,
            errors: 0,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            message: None,
            summary: None,
        })
    }

    /// Start a scripted attack now, as `actor` (agents come through
    /// [`crate::Engine::perform`]).
    pub fn start_script(
        self: &Arc<Self>,
        actor: &Origin,
        spec: ScriptSpec,
    ) -> Result<JobRecord, Error> {
        let prep = self.prepare_script(&spec)?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let pool = prep.settings.pool.clone();
        let config = serde_json::json!({
            "settings": prep.settings,
            "queued_total": prep.queued_total,
            "has_handler": prep.has_handler,
            "pool": pool,
            "session": spec.session.as_ref().map(|s| &s.profile),
            "timeout_ms": spec.timeout_ms,
            "max_duration_ms": spec.max_duration_ms,
        });
        let args = serde_json::json!({
            "target": target_text(&prep.target),
            "concurrency": prep.settings.concurrency,
            "rate": prep.settings.rate,
            "max_requests": prep.settings.max_requests,
            "queued_total": prep.queued_total,
            "has_handler": prep.has_handler,
            "pool": pool,
            "session": spec.session.as_ref().map(|s| &s.profile),
            "script_len": spec.code.len(),
            "script_sha256": sha256_hex(spec.code.as_bytes()),
            "request_len": prep.request.len(),
        });
        let job = self.store().create_job(
            actor,
            "script_attack",
            &target_text(&prep.target),
            &prep.request,
            &config,
            prep.queued_total,
            "script.start",
            &args,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        self.publish_job(&job.actor, job.id, "script_attack", &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run_script(engine, id, spec, prep.settings, session, live, rx).await;
        });
        Ok(job)
    }
}

/// A request from the async driver to the boa thread.
enum BoaReq {
    /// Pull up to `max` more probes off the script's queue.
    Pull {
        max: usize,
        reply: oneshot::Sender<PullReply>,
    },
    /// Hand one response to `handleResponse`; the reply is the script's
    /// verdict, or the message of a script error (which aborts the run).
    Handle {
        index: u64,
        status: u16,
        head: String,
        body: Vec<u8>,
        time_ms: u64,
        error: Option<String>,
        reply: oneshot::Sender<Result<Outcome, String>>,
    },
}

/// What a [`BoaReq::Pull`] returns.
struct PullReply {
    probes: Vec<Probe>,
    queued_total: u64,
    logs: Vec<String>,
}

/// The boa thread: it **builds** and owns the `!Send` [`Runtime`] (a `!Send`
/// value cannot be moved into a thread, so it is born here from `Send` inputs),
/// reports whether the script compiled over `start`, then serves one request
/// at a time. It keeps the probes it handed out so [`BoaReq::Handle`] can pass
/// the right one to `handleResponse` (which may queue follow-ups the next
/// [`BoaReq::Pull`] returns).
fn boa_thread(
    code: String,
    base: Vec<u8>,
    defaults: Settings,
    start: oneshot::Sender<Result<(), String>>,
    mut rx: mpsc::UnboundedReceiver<BoaReq>,
) {
    let mut rt = match Runtime::start(&code, &base, &oxytalon_fuzz::Markers::default(), defaults) {
        Ok(rt) => {
            let _ = start.send(Ok(()));
            rt
        }
        Err(e) => {
            let _ = start.send(Err(e));
            return;
        }
    };
    let mut in_flight: HashMap<u64, Probe> = HashMap::new();
    while let Some(req) = rx.blocking_recv() {
        match req {
            BoaReq::Pull { max, reply } => {
                let mut probes = Vec::new();
                for _ in 0..max {
                    match rt.next() {
                        Some(p) => {
                            in_flight.insert(p.index, p.clone());
                            probes.push(p);
                        }
                        None => break,
                    }
                }
                let _ = reply.send(PullReply {
                    probes,
                    queued_total: rt.queued_total(),
                    logs: rt.take_logs(),
                });
            }
            BoaReq::Handle {
                index,
                status,
                head,
                body,
                time_ms,
                error,
                reply,
            } => {
                let outcome = match in_flight.remove(&index) {
                    Some(probe) => {
                        let resp = ScriptResponse {
                            status,
                            headers: &head,
                            body: &body,
                            time_ms,
                            error: error.as_deref(),
                        };
                        rt.handle(&probe, &resp)
                    }
                    None => Ok(Outcome::default()),
                };
                let _ = reply.send(outcome);
            }
        }
    }
}

/// Shared state for the send tasks.
struct ScriptShared {
    engine: Arc<Engine>,
    id: i64,
    budget: Arc<crate::fuzz_run::PoolBudget>,
    boa_tx: mpsc::UnboundedSender<BoaReq>,
    opts: SendOptions,
    session: Option<Arc<SessionUse>>,
    host: String,
    target: oxytalon_replay::Target,
    /// Set when the driver stops (deadline, cancel, cap, or a script error).
    stopped: Arc<AtomicBool>,
    /// A script error, which fails the whole job.
    failure: std::sync::Mutex<Option<String>>,
    max_requests: u64,
    sent: AtomicU64,
}

impl ScriptShared {
    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    fn note_failure(&self, msg: String) {
        let mut f = self.failure.lock().unwrap_or_else(|p| p.into_inner());
        if f.is_none() {
            *f = Some(msg);
        }
        self.stopped.store(true, Ordering::SeqCst);
    }

    fn failure(&self) -> Option<String> {
        self.failure
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

/// Send one probe, hand its response to the script, and record the flow and
/// result row with the script's verdict.
async fn send_probe(shared: Arc<ScriptShared>, probe: Probe, t: Arc<Tracker>) {
    if shared.is_stopped() {
        return;
    }
    if shared.sent.fetch_add(1, Ordering::SeqCst) >= shared.max_requests {
        shared.stopped.store(true, Ordering::SeqCst);
        t.request_stop("the request budget was reached".into());
        return;
    }
    let payloads: Vec<Option<String>> = probe.payloads.iter().cloned().map(Some).collect();
    // The script's request index is the result row's seq (unique per job, in
    // queue order, follow-ups included).
    let mut result = empty_result(shared.id, probe.index, payloads);

    // A concurrency slot and the shared rate, from the job's own budget or a
    // resource pool's. Held across the send.
    let _slot = shared.budget.slot().await;
    if shared.is_stopped() {
        return;
    }
    let stop = || shared.is_stopped();
    shared.budget.pace(&shared.host, &stop).await;

    let sent = match &shared.session {
        Some(u) => shared
            .engine
            .session_send(
                u,
                &shared.opts.origin,
                &shared.target,
                &probe.request,
                &shared.opts,
                true,
            )
            .await
            .map(|s| s.sent),
        None => {
            oxytalon_replay::send(
                shared.engine.connector(),
                &shared.target,
                &probe.request,
                &shared.opts,
            )
            .await
        }
    };
    let sent = match sent {
        Ok(s) => s,
        Err(e) => {
            // A request that would not even send (a malformed head with
            // update_content_length): deterministic. No flow, no response for
            // the script; the result row says why.
            result.error = Some(e.message);
            let engine = shared.engine.clone();
            let r = result.clone();
            let _ = tokio::task::spawn_blocking(move || engine.store().insert_job_result(&r)).await;
            account(&t, &result, &StopOn::default());
            return;
        }
    };

    // Build the response the script sees from the stored flow's bytes.
    let (status, head, body, time_ms, error) = response_fields(&shared.engine, &sent);
    let mut extra = serde_json::json!({
        "index": probe.index,
        "label": probe.label,
        "gate": probe.gate,
    });
    if sent.refusal.is_none() {
        // Hand the response to handleResponse for its verdict.
        let (tx, rx) = oneshot::channel();
        if shared
            .boa_tx
            .send(BoaReq::Handle {
                index: probe.index,
                status,
                head,
                body,
                time_ms,
                error,
                reply: tx,
            })
            .is_ok()
        {
            match rx.await {
                Ok(Ok(outcome)) => {
                    if outcome.interesting {
                        result.anomalies.push("interesting".into());
                    }
                    extra["interesting"] = serde_json::json!(outcome.interesting);
                    if let Some(mark) = outcome.mark {
                        extra["mark"] = serde_json::json!(mark);
                    }
                }
                Ok(Err(msg)) => {
                    shared.note_failure(format!("script error on request {}: {msg}", probe.index));
                }
                Err(_) => {}
            }
        }
    }
    result.extra = Some(extra);
    match record(&shared.engine, sent, result, &[], None).await {
        Ok(r) => account(&t, &r, &StopOn::default()),
        Err(e) => tracing::warn!(job = shared.id, error = %e.message, "script result not recorded"),
    }
}

/// Pull the status, head, decoded body, time and error out of a sent flow,
/// as the script's `Response` wants them.
fn response_fields(
    engine: &Engine,
    sent: &oxytalon_replay::Sent,
) -> (u16, String, Vec<u8>, u64, Option<String>) {
    let flow = &sent.flow;
    let status = flow.status.unwrap_or(0);
    let time_ms = flow.duration_ms.filter(|&ms| ms >= 0).unwrap_or(0) as u64;
    let error = flow.error.clone();
    match &flow.response {
        Some(resp) => {
            let decoded = oxytalon_http::decode_message(
                &resp.head,
                &resp.body,
                resp.body_truncated,
                &engine.decode_limits(),
            );
            (
                status,
                String::from_utf8_lossy(&resp.head).into_owned(),
                decoded.body,
                time_ms,
                error,
            )
        }
        None => (status, String::new(), Vec::new(), time_ms, error),
    }
}

/// Run a scripted attack: the boa thread owns the script, this driver sends
/// its probes (concurrency and rate from the settled settings or the pool)
/// and feeds every response back for the script to judge.
async fn run_script(
    engine: Arc<Engine>,
    id: i64,
    spec: ScriptSpec,
    settings: Settings,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    mut ctl: watch::Receiver<Control>,
) {
    let t = Arc::new(Tracker {
        engine: engine.clone(),
        id,
        kind: "script_attack",
        actor: live.actor.to_string(),
        p: std::sync::Mutex::new(JobProgress {
            state: "running".into(),
            total: settings.max_requests,
            started_ms: Some(now_ms()),
            ..Default::default()
        }),
        last: std::sync::Mutex::new(Instant::now()),
        stop: std::sync::Mutex::new(None),
    });
    t.flush(true);

    // The runtime holds a `!Send` boa `Context`, so it is built on and never
    // leaves its own OS thread. The script is pure, so this top-level run
    // matches prepare_script's.
    let (target, request) = match engine.resolve_job_source(&spec.source) {
        Ok(v) => v,
        Err(e) => {
            t.finish(&live, false, Some(e.message));
            return;
        }
    };
    let defaults = Settings {
        pool: spec.pool.clone(),
        ..Settings::default()
    };
    let (boa_tx, boa_rx) = mpsc::unbounded_channel();
    let (start_tx, start_rx) = oneshot::channel();
    let code = spec.code.clone();
    let boa = std::thread::Builder::new()
        .name("oxytalon-script".into())
        .spawn(move || boa_thread(code, request, defaults, start_tx, boa_rx));
    let boa = match boa {
        Ok(h) => h,
        Err(e) => {
            t.finish(
                &live,
                false,
                Some(format!("cannot start the script thread: {e}")),
            );
            return;
        }
    };
    // Wait for the thread to build the runtime (or report a script error).
    match start_rx.await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            let _ = tokio::task::spawn_blocking(move || boa.join()).await;
            t.finish(&live, false, Some(e));
            return;
        }
        Err(_) => {
            let _ = tokio::task::spawn_blocking(move || boa.join()).await;
            t.finish(
                &live,
                false,
                Some("the script thread stopped unexpectedly".into()),
            );
            return;
        }
    }

    let mut opts = SendOptions::new(live.actor.clone());
    opts.timeout = Duration::from_millis(spec.timeout_ms);
    opts.update_content_length = settings.fix_content_length;
    let budget = engine.job_budget(
        settings.pool.as_deref(),
        settings.concurrency as u32,
        settings.rate,
    );
    let deadline = spec
        .max_duration_ms
        .map(|ms| Instant::now() + Duration::from_millis(ms));
    let target_r = target_for(&target);
    let shared = Arc::new(ScriptShared {
        engine: engine.clone(),
        id,
        budget,
        boa_tx: boa_tx.clone(),
        opts,
        session,
        host: target.host.clone(),
        target: target_r,
        stopped: Arc::new(AtomicBool::new(false)),
        failure: std::sync::Mutex::new(None),
        max_requests: settings.max_requests,
        sent: AtomicU64::new(0),
    });

    let depth = settings.concurrency.max(1);
    let mut set: JoinSet<()> = JoinSet::new();
    let mut logs: Vec<String> = Vec::new();
    let mut was_cancelled = false;
    let mut exhausted = false;

    loop {
        if !runnable(&mut ctl, &t).await {
            was_cancelled = true;
            shared.stopped.store(true, Ordering::SeqCst);
            break;
        }
        if shared.is_stopped() {
            break;
        }
        if let Some(d) = deadline
            && Instant::now() >= d
        {
            t.request_stop("the time limit was reached".into());
            shared.stopped.store(true, Ordering::SeqCst);
            break;
        }
        // Refill the pipeline up to the concurrency depth.
        if !exhausted && set.len() < depth {
            let want = depth - set.len();
            let (tx, rx) = oneshot::channel();
            if boa_tx
                .send(BoaReq::Pull {
                    max: want,
                    reply: tx,
                })
                .is_err()
            {
                break;
            }
            match rx.await {
                Ok(pull) => {
                    if logs.len() < MAX_LOG_LINES {
                        logs.extend(pull.logs);
                        logs.truncate(MAX_LOG_LINES);
                    }
                    {
                        let mut p = t.lock();
                        p.total = p.total.max(pull.queued_total);
                    }
                    if pull.probes.is_empty() && set.is_empty() {
                        exhausted = true;
                    }
                    for probe in pull.probes {
                        set.spawn(send_probe(shared.clone(), probe, t.clone()));
                    }
                }
                Err(_) => break,
            }
        }

        if exhausted && set.is_empty() {
            break;
        }
        if set.is_empty() {
            // Nothing running and nothing left to pull (handlers queue
            // follow-ups only from a running send task, which would be in the
            // set). Done.
            break;
        }
        // Wait for one send task to finish, then loop to refill (handlers may
        // have queued follow-ups).
        let _ = set.join_next().await;
    }

    // Let the in-flight tasks finish (recording their results). They see
    // `stopped`, so they do not send anew.
    shared.stopped.store(true, Ordering::SeqCst);
    while set.join_next().await.is_some() {}
    let failure = shared.failure();
    // Release every sender so the boa thread's receiver closes, then join it.
    drop(shared);
    drop(boa_tx);
    let _ = tokio::task::spawn_blocking(move || boa.join()).await;

    {
        let mut p = t.lock();
        p.summary = Some(serde_json::json!({ "log": logs }));
    }
    t.finish(&live, was_cancelled, failure);
}
