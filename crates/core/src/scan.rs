//! Passive scanning, findings and reports.
//!
//! Every recorded flow is handed to the passive scanner after it is stored:
//! its id goes into a bounded queue ([`PASSIVE_QUEUE`]) that a worker thread
//! drains. The proxy never waits for it: when the queue is full the flow is
//! not scanned, the `dropped` counter goes up, a warning is logged, and
//! [`Engine::passive_status`] says so (a rescan picks those flows up).
//!
//! The worker reads each flow back from the store on its own connection,
//! skips flows without a response (refused, failed or dropped) and flows
//! that are not in scope now (checked on the stored address, host, port and
//! path against the live scope), decodes the bodies (bounded, as for search)
//! and runs the enabled checks. Checks see the request as sent and the
//! response as the target sent it (before any hook stage changed it).
//! Issues are stored as de-duplicated findings ([`oxytalon_store::findings`]).

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use oxytalon_model::{
    Error, ErrorCode, FindingStatus, Origin, Scope, ScopeLayers, SystemScope, Tier,
};
use oxytalon_scan::report::{AuditCheck, Format, ReportInput};
use oxytalon_scan::{Check, CheckInfo, Exchange, Message};
use oxytalon_store::{
    Finding, FindingCounts, FindingDetail, FindingFilter, FindingFlow, FlowReader, SOURCE_VULN,
    now_ms,
};
use serde::Serialize;

use crate::{Engine, EventKind, vuln};

/// Flow ids waiting for the passive scanner, at most.
pub const PASSIVE_QUEUE: usize = 4096;
/// Settings key: the ids of disabled checks (a JSON array).
pub const DISABLED_KEY: &str = "scan.passive.disabled";
/// `scan_state` key of the rescan cursor (the last flow id rescanned).
const CURSOR_KEY: &str = "passive.rescan_cursor";
/// Flows per rescan call by default, and the most.
pub const DEFAULT_RESCAN_BATCH: usize = 500;
pub const MAX_RESCAN_BATCH: usize = 5000;
/// How long a stopping engine waits for the passive queue to empty.
pub const DRAIN_WAIT: Duration = Duration::from_secs(5);

/// A check and whether it is enabled in this project.
#[derive(Debug, Clone, Serialize)]
pub struct CheckView {
    #[serde(flatten)]
    pub info: CheckInfo,
    pub enabled: bool,
}

/// The passive scanner's counters since the engine started.
#[derive(Debug, Clone, Serialize)]
pub struct PassiveStatus {
    pub checks_enabled: usize,
    pub checks_total: usize,
    pub queue_capacity: usize,
    /// Flows waiting now.
    pub queued: u64,
    /// Flows the checks ran on.
    pub scanned: u64,
    /// Flows not checked: no response (refused, failed) or out of scope.
    pub skipped: u64,
    /// Flows not scanned because the queue was full. Run a rescan.
    pub dropped: u64,
    /// Issues raised (before de-duplication).
    pub issues: u64,
    /// New findings created.
    pub new_findings: u64,
    /// Flows that could not be read or stored.
    pub errors: u64,
    /// The last flow id a rescan reached.
    pub rescan_cursor: i64,
    pub findings: FindingCounts,
}

/// The result of one [`Engine::rescan_passive`] call.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct RescanProgress {
    /// Flows looked at by this call.
    pub processed: u64,
    /// Of those, flows the checks ran on (with a response, in scope).
    pub scanned: u64,
    pub issues: u64,
    pub new_findings: u64,
    /// Flows still after the cursor.
    pub remaining: u64,
    /// The last flow id reached; the next call goes on from here.
    pub cursor: i64,
}

/// A generated report.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub format: Format,
    pub media_type: &'static str,
    pub findings: usize,
    /// Findings below the report's lowest tier, listed in its appendix.
    pub below_min_tier: usize,
    /// Components with known advisories, listed in a section of their own.
    pub components: usize,
    #[serde(skip)]
    pub content: String,
}

#[derive(Default)]
struct Counters {
    queued: AtomicU64,
    scanned: AtomicU64,
    skipped: AtomicU64,
    dropped: AtomicU64,
    issues: AtomicU64,
    new_findings: AtomicU64,
    errors: AtomicU64,
}

/// The engine's passive scanner.
pub(crate) struct Passive {
    tx: Mutex<Option<SyncSender<i64>>>,
    rx: Mutex<Option<Receiver<i64>>>,
    counters: Counters,
    checks: Vec<Box<dyn Check>>,
    disabled: Mutex<BTreeSet<String>>,
}

impl Passive {
    pub(crate) fn new(disabled: BTreeSet<String>) -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel(PASSIVE_QUEUE);
        Self {
            tx: Mutex::new(Some(tx)),
            rx: Mutex::new(Some(rx)),
            counters: Counters::default(),
            checks: oxytalon_scan::checks::builtin(),
            disabled: Mutex::new(disabled),
        }
    }

    fn disabled(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.disabled.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Queue a flow; never blocks.
    pub(crate) fn submit(&self, id: i64) {
        let tx = self.tx.lock().unwrap_or_else(|p| p.into_inner());
        let Some(tx) = tx.as_ref() else { return };
        self.counters.queued.fetch_add(1, Ordering::Relaxed);
        match tx.try_send(id) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.counters.queued.fetch_sub(1, Ordering::Relaxed);
                let n = self.counters.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                if n == 1 || n.is_multiple_of(1000) {
                    tracing::warn!(
                        dropped = n,
                        flow = id,
                        "passive scanner overloaded: flow not scanned (run `oxytalon scan passive --rescan`)"
                    );
                }
            }
        }
    }
}

/// Load the disabled check ids.
pub(crate) fn load_disabled(store: &oxytalon_store::Store) -> Result<BTreeSet<String>, Error> {
    Ok(match store.setting(DISABLED_KEY)? {
        Some(v) => serde_json::from_value(v)
            .map_err(|e| Error::internal(format!("stored check settings are corrupt: {e}")))?,
        None => BTreeSet::new(),
    })
}

/// Start the worker that drains the passive queue. It holds the engine
/// weakly and ends when the engine is dropped.
pub(crate) fn start(engine: &Arc<Engine>) -> Result<(), Error> {
    let rx = engine
        .passive
        .rx
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take()
        .ok_or_else(|| Error::internal("passive scanner already started"))?;
    let reader = FlowReader::open(&engine.project)?;
    let weak = Arc::downgrade(engine);
    std::thread::Builder::new()
        .name("oxytalon-passive".into())
        .spawn(move || worker(weak, rx, reader))
        .map_err(|e| Error::internal(format!("passive scanner thread: {e}")))?;
    Ok(())
}

fn worker(engine: Weak<Engine>, rx: Receiver<i64>, reader: FlowReader) {
    if let Err(e) = vuln::rematch_components(&engine, &reader) {
        tracing::warn!(error = %e, "components not compared with the newer vulnerability data");
    }
    // Scripts analysed before JS Miner looked for chunks are read again
    // while no flow is waiting.
    let mut older = reader.js_without_chunks().unwrap_or_else(|e| {
        tracing::warn!(error = %e, "older scripts not searched for chunks");
        Vec::new()
    });
    loop {
        let first = if older.is_empty() {
            rx.recv().ok()
        } else {
            match rx.try_recv() {
                Ok(id) => Some(id),
                Err(TryRecvError::Disconnected) => None,
                Err(TryRecvError::Empty) => {
                    let Some(engine) = engine.upgrade() else {
                        return;
                    };
                    if let Some((hash, flow)) = older.pop()
                        && let Err(e) = engine.find_older_chunks(&reader, &hash, flow)
                    {
                        tracing::warn!(flow, error = %e, "script not searched for chunks");
                    }
                    continue;
                }
            }
        };
        let Some(first) = first else {
            return;
        };
        let mut batch = vec![first];
        while batch.len() < 64 {
            match rx.try_recv() {
                Ok(id) => batch.push(id),
                Err(_) => break,
            }
        }
        let Some(engine) = engine.upgrade() else {
            return;
        };
        for id in &batch {
            match engine.scan_flow(&reader, *id) {
                Ok(Some(o)) => {
                    let c = &engine.passive.counters;
                    c.scanned.fetch_add(1, Ordering::Relaxed);
                    c.issues.fetch_add(o.issues, Ordering::Relaxed);
                    c.new_findings.fetch_add(o.new_findings, Ordering::Relaxed);
                }
                Ok(None) => {
                    engine
                        .passive
                        .counters
                        .skipped
                        .fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => {
                    engine
                        .passive
                        .counters
                        .errors
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(flow = id, error = %e, "passive scan failed");
                }
            }
            engine
                .passive
                .counters
                .queued
                .fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// What scanning one flow did.
#[derive(Debug, Clone, Copy, Default)]
struct Scanned {
    issues: u64,
    new_findings: u64,
}

fn scope_lines(layers: &ScopeLayers) -> Vec<String> {
    fn rules(out: &mut Vec<String>, layer: &str, s: &Scope) {
        for r in &s.allow {
            out.push(format!("{layer}: allow {r}"));
        }
        for r in &s.deny {
            out.push(format!("{layer}: deny {r}"));
        }
    }
    let mut out = Vec::new();
    match &layers.system {
        SystemScope::Absent => out.push("system: no system scope file".into()),
        SystemScope::Present(s) => rules(&mut out, "system", s),
        SystemScope::Unreadable(why) => {
            out.push(format!("system: unreadable ({why}); all traffic refused"))
        }
    }
    match &layers.engagement {
        Some(s) => rules(&mut out, "engagement", s),
        None => out.push("engagement: none open (nothing is in scope)".into()),
    }
    match &layers.working {
        Some(s) => rules(&mut out, "working", s),
        None => out.push("working: not narrowed (the engagement scope applies)".into()),
    }
    out
}

fn describe_filter(f: &FindingFilter) -> Vec<String> {
    let mut out = Vec::new();
    if !f.severities.is_empty() {
        out.push(format!(
            "severity in {}",
            f.severities
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if let Some(m) = f.min_severity {
        out.push(format!("severity >= {}", m.as_str()));
    }
    if !f.statuses.is_empty() {
        out.push(format!(
            "status in {}",
            f.statuses
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if let Some(h) = &f.host {
        out.push(format!("host {h}"));
    }
    if let Some(c) = &f.check_id {
        out.push(format!("check {c}"));
    }
    if !f.tiers.is_empty() {
        out.push(format!(
            "tier in {}",
            f.tiers
                .iter()
                .map(|t| t.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    out
}

/// A scan-to-scan diff with the windows it compared.
#[derive(Debug, Clone, serde::Serialize)]
pub struct FindingsDiffReport {
    pub was_job: i64,
    pub now_job: i64,
    pub was_from_ms: i64,
    pub was_to_ms: i64,
    pub now_from_ms: i64,
    pub now_to_ms: i64,
    pub diff: oxytalon_store::FindingDiff,
}

impl Engine {
    /// Scan one stored flow with the enabled checks. `None` when it is not
    /// eligible (no response, no address, out of scope).
    fn scan_flow(&self, reader: &FlowReader, id: i64) -> Result<Option<Scanned>, Error> {
        let flow = reader.flow(id)?;
        // What the target sent, before hook stages changed it.
        let Some(resp) = flow.original_response.as_ref().or(flow.response.as_ref()) else {
            return Ok(None);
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
        let req_body = reader.body(flow.request.body_hash.as_deref())?;
        let req_decoded = oxytalon_http::decode_message(
            &flow.request.head,
            &req_body,
            flow.request.body_truncated,
            &limits,
        );
        let resp_body = reader.body(resp.body_hash.as_deref())?;
        let resp_decoded =
            oxytalon_http::decode_message(&resp.head, &resp_body, resp.body_truncated, &limits);
        let query = flow
            .target
            .split_once('?')
            .map(|(_, q)| q.split('#').next().unwrap_or(q));
        let ex = Exchange {
            scheme: flow.scheme,
            host: &flow.host,
            port: flow.port,
            ip: Some(ip),
            method: &flow.method,
            target: &flow.target,
            path: &flow.path,
            query,
            status: flow.status.unwrap_or(0),
            request: Message::new(&flow.request.head, &req_decoded.body),
            response: Message::new(&resp.head, &resp_decoded.body),
            cache: Default::default(),
        };
        // Browser traffic: the person's browser through the proxy, or the
        // browser crawler's headless browser (its own listener). Never the
        // tools' own probes.
        let component = reader.flow_component(id)?;
        let browser = flow.origin == Origin::Proxy
            || component.as_deref() == Some(crate::browser_crawl::COMPONENT);
        // Param Miner learns names from what the browser sent and got back,
        // never from the tools' own probes. Harvesting feeds Discovery too,
        // so it runs while that module is on; the auto-mine queue is the
        // Attack surface module's (which requires Discovery).
        if browser && self.module_enabled("discover") {
            self.harvest_words(
                &flow.host,
                &flow.request.head,
                &req_decoded.body,
                &resp.head,
                &resp_decoded.body,
            );
            // New endpoints go to the automatic miner's queue (when on).
            if self.module_enabled("attack-surface") {
                self.queue_for_mining(
                    flow.id.0,
                    &flow.host,
                    flow.port,
                    &flow.method,
                    &flow.target,
                    flow.status,
                    &resp.head,
                );
            }
        }
        // JS Miner analyses the scripts, inline scripts and source maps the
        // browser fetched (never the tools' own probes).
        let mut js = crate::jsminer::Mined::default();
        if browser && self.module_enabled(crate::jsminer::MODULE) {
            js = self.mine_js(&crate::jsminer::JsFlow {
                id,
                scheme: flow.scheme,
                host: &flow.host,
                port: flow.port,
                target: &flow.target,
                path: &flow.path,
                status: flow.status,
                started_ms: flow.started_ms,
                response_head: &resp.head,
                body: &resp_decoded.body,
            });
        }
        // Libraries, frameworks and server software, and the published
        // vulnerabilities of their versions: in browser traffic and in what
        // a person sent, never in the tools' own probes.
        let fingerprint = (browser || component.is_none()) && self.module_enabled(vuln::MODULE);
        let mut known = crate::jsminer::Mined::default();
        if fingerprint {
            self.fingerprint_response(
                &FindingFlow {
                    id,
                    scheme: flow.scheme,
                    host: &flow.host,
                    port: flow.port,
                    path: flow.path.split(';').next().unwrap_or("/"),
                    started_ms: flow.started_ms,
                },
                &crate::jsminer::asset_url(flow.scheme, &flow.host, flow.port, &flow.target),
                flow.status.unwrap_or(0),
                &resp.head,
                &resp_decoded.body,
                &mut known,
            );
        }
        // The Highlighter's rules: colours, extracted values and the
        // findings of rules that raise them.
        let mut highlight_new = 0;
        let mut highlight_issues = 0;
        if self.module_enabled(crate::highlight::MODULE) {
            let ff = FindingFlow {
                id,
                scheme: flow.scheme,
                host: &flow.host,
                port: flow.port,
                path: flow.path.split(';').next().unwrap_or("/"),
                started_ms: flow.started_ms,
            };
            let raised = self.highlight_flow(
                reader,
                &ff,
                &oxytalon_highlight::Exchange {
                    request_head: &flow.request.head,
                    request_body: &req_decoded.body,
                    response_head: &resp.head,
                    response_body: &resp_decoded.body,
                },
            );
            if !raised.is_empty() {
                highlight_issues = raised.len() as u64;
                match self
                    .store()
                    .record_highlight_issues(&ff, &raised, &Origin::System)
                {
                    Ok(recorded) => {
                        for (r, issue) in recorded.iter().zip(&raised) {
                            if r.new {
                                highlight_new += 1;
                            }
                            if r.new || r.reopened {
                                self.publish(
                                    &Origin::System,
                                    EventKind::FindingRaised {
                                        id: r.finding_id,
                                        check_id: issue.check_id.clone(),
                                        title: crate::cut(issue.title.clone()),
                                        severity: issue.severity.as_str().to_string(),
                                        host: crate::cut(flow.host.clone()),
                                        flow_id: id,
                                        reopened: r.reopened,
                                    },
                                );
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(flow = id, error = %e, "highlight findings not stored")
                    }
                }
            }
        }
        // The API workbench: which operation of a stored model this called,
        // whether the response conforms, and routes nothing documents.
        let api = self.observe_api(&crate::apis::Seen {
            id,
            scheme: flow.scheme,
            host: &flow.host,
            port: flow.port,
            started_ms: flow.started_ms,
            browser,
            component: component.as_deref(),
            full: true,
            ex: oxytalon_apimodel::observe::Exchange {
                method: &flow.method,
                target: &flow.target,
                request_head: &flow.request.head,
                request_body: &req_decoded.body,
                status: flow.status,
                response_head: Some(&resp.head),
                response_body: Some(&resp_decoded.body),
            },
        });
        // With the passive scanner module off, only workflow hooks run.
        let issues = if !self.module_enabled("scanner.passive") {
            Vec::new()
        } else {
            let disabled = self.passive.disabled();
            let enabled = self
                .passive
                .checks
                .iter()
                .filter(|c| !disabled.contains(&c.info().id))
                .filter(|c| !(fingerprint && c.info().id == vuln::SERVER_CHECK))
                .map(|c| &**c);
            let mut issues = oxytalon_scan::run_checks(enabled, &ex);
            if fingerprint {
                // The library check is left with what is in no registry.
                let knowledge = self.knowledge();
                let known_rules = knowledge.fingerprints();
                issues.retain(|i| {
                    i.check_id != vuln::LIBRARY_CHECK
                        || !i
                            .param
                            .as_deref()
                            .is_some_and(|name| vuln::covers_library(known_rules.rules(), name))
                });
            }
            issues
        };
        let mut out = Scanned {
            issues: issues.len() as u64 + highlight_issues + js.issues + known.issues + api.issues,
            new_findings: highlight_new + js.new_findings + known.new_findings + api.new_findings,
        };
        // Workflow hooks see the same exchange: the request and what the
        // target sent, both with decoded bodies.
        if self.has_workflow_hooks() {
            let (raised, new) = self.run_workflow_hooks(
                reader,
                id,
                crate::workflows::origin_url(flow.scheme.as_str(), &flow.host, flow.port),
                [flow.request.head.as_slice(), &req_decoded.body].concat(),
                [resp.head.as_slice(), &resp_decoded.body].concat(),
            );
            out.issues += raised;
            out.new_findings += new;
        }
        // Extensions' passive checks see the decoded exchange too.
        if self.has_extension_checks() {
            let ext_flow = oxytalon_store::FindingFlow {
                id,
                scheme: flow.scheme,
                host: &flow.host,
                port: flow.port,
                path: flow.path.split(';').next().unwrap_or("/"),
                started_ms: flow.started_ms,
            };
            let exchange = oxytalon_ext::Exchange {
                method: flow.method.clone(),
                url: crate::jsminer::asset_url(flow.scheme, &flow.host, flow.port, &flow.target),
                status: flow.status.unwrap_or(0),
                request_head: flow.request.head.clone(),
                request_body: cap_body(&req_decoded.body),
                response_head: resp.head.clone(),
                response_body: cap_body(&resp_decoded.body),
            };
            let (raised, new) = self.run_extension_checks(&ext_flow, &exchange);
            out.issues += raised;
            out.new_findings += new;
        }
        if issues.is_empty() {
            return Ok(Some(out));
        }
        // `;` path parameters can carry session ids: not part of a finding's URL.
        let path = flow.path.split(';').next().unwrap_or("/");
        let recorded = self.store().record_issues(
            &FindingFlow {
                id,
                scheme: flow.scheme,
                host: &flow.host,
                port: flow.port,
                path,
                started_ms: flow.started_ms,
            },
            &issues,
            &Origin::System,
        )?;
        for (r, issue) in recorded.iter().zip(&issues) {
            if r.new {
                out.new_findings += 1;
            }
            if r.new || r.reopened {
                self.publish(
                    &Origin::System,
                    EventKind::FindingRaised {
                        id: r.finding_id,
                        check_id: issue.check_id.clone(),
                        title: crate::cut(issue.title.clone()),
                        severity: issue.severity.as_str().to_string(),
                        host: crate::cut(flow.host.clone()),
                        flow_id: id,
                        reopened: r.reopened,
                    },
                );
            }
        }
        Ok(Some(out))
    }

    /// Whether no flow waits for the passive scanner.
    pub(crate) fn passive_queue_empty(&self) -> bool {
        self.passive.counters.queued.load(Ordering::Relaxed) == 0
    }

    /// Wait until the passive queue is empty (or `max` passed). Returns
    /// whether it emptied.
    pub async fn passive_idle(&self, max: Duration) -> bool {
        let deadline = Instant::now() + max;
        loop {
            if self.passive_queue_empty() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Stop taking flows and give the worker [`DRAIN_WAIT`] to finish what
    /// is queued. Called by a stopping engine.
    pub(crate) fn drain_passive(&self) {
        let deadline = Instant::now() + DRAIN_WAIT;
        while self.passive.counters.queued.load(Ordering::Relaxed) > 0 && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        let left = self.passive.counters.queued.load(Ordering::Relaxed);
        if left > 0 {
            tracing::warn!(
                left,
                "stopping with flows not yet passively scanned (a rescan covers them)"
            );
        }
        self.passive
            .tx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
    }

    pub fn passive_status(&self) -> Result<PassiveStatus, Error> {
        let c = &self.passive.counters;
        let disabled = self.passive.disabled().clone();
        let total = self.passive.checks.len();
        let enabled = self
            .passive
            .checks
            .iter()
            .filter(|c| !disabled.contains(&c.info().id))
            .count();
        let store = self.store();
        Ok(PassiveStatus {
            checks_enabled: enabled,
            checks_total: total,
            queue_capacity: PASSIVE_QUEUE,
            queued: c.queued.load(Ordering::Relaxed),
            scanned: c.scanned.load(Ordering::Relaxed),
            skipped: c.skipped.load(Ordering::Relaxed),
            dropped: c.dropped.load(Ordering::Relaxed),
            issues: c.issues.load(Ordering::Relaxed),
            new_findings: c.new_findings.load(Ordering::Relaxed),
            errors: c.errors.load(Ordering::Relaxed),
            rescan_cursor: store.scan_state(CURSOR_KEY)?,
            findings: store.finding_counts()?,
        })
    }

    /// Whether the passive check that raises `check` raises it on `ex`
    /// (for retests: whatever the check's on/off switch says).
    pub(crate) fn passive_raises(&self, ex: &Exchange<'_>, check: &str) -> bool {
        let own = self.passive.checks.iter().filter(|c| c.info().id == check);
        if oxytalon_scan::run_checks(own.map(|c| &**c), ex)
            .iter()
            .any(|i| i.check_id == check)
        {
            return true;
        }
        // A check may raise issues under ids other than its own.
        oxytalon_scan::run_checks(self.passive.checks.iter().map(|c| &**c), ex)
            .iter()
            .any(|i| i.check_id == check)
    }

    /// Every check, with whether it is enabled here.
    pub fn checks(&self) -> Vec<CheckView> {
        let disabled = self.passive.disabled();
        self.passive
            .checks
            .iter()
            .map(|c| CheckView {
                info: c.info().clone(),
                enabled: !disabled.contains(&c.info().id),
            })
            .collect()
    }

    /// Enable or disable a check for this project (audited as
    /// `scan.check.enable` / `scan.check.disable`). Through
    /// [`Engine::perform`] for agents.
    pub(crate) fn set_check_enabled(
        &self,
        actor: &Origin,
        id: &str,
        enabled: bool,
    ) -> Result<CheckView, Error> {
        let check = self
            .passive
            .checks
            .iter()
            .find(|c| c.info().id == id)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("no check {id:?} (oxytalon checks list)"),
                )
            })?;
        let mut next = self.passive.disabled().clone();
        if enabled {
            next.remove(id);
        } else {
            next.insert(id.to_string());
        }
        let value = serde_json::to_value(&next).map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            DISABLED_KEY,
            &value,
            if enabled {
                "scan.check.enable"
            } else {
                "scan.check.disable"
            },
            &serde_json::json!({ "check": id }),
        )?;
        *self.passive.disabled() = next;
        self.publish(
            actor,
            EventKind::CheckChanged {
                id: id.to_string(),
                enabled,
            },
        );
        Ok(CheckView {
            info: check.info().clone(),
            enabled,
        })
    }

    /// Run the enabled checks over up to `batch` stored flows after the
    /// rescan cursor, and move it on. Repeat until `remaining` is 0; safe to
    /// interrupt and to repeat (a flow already linked to a finding is not
    /// counted again). `restart` starts from the first flow.
    pub fn rescan_passive(
        &self,
        actor: &Origin,
        batch: usize,
        restart: bool,
    ) -> Result<RescanProgress, Error> {
        self.require_module("scanner.passive")?;
        let batch = match batch {
            0 => DEFAULT_RESCAN_BATCH,
            n => n.min(MAX_RESCAN_BATCH),
        };
        let reader = FlowReader::open(&self.project)?;
        let start = if restart {
            0
        } else {
            self.store().scan_state(CURSOR_KEY)?
        };
        let (ids, remaining) = self.store().flow_ids_after(start, batch)?;
        let mut p = RescanProgress {
            remaining,
            cursor: start,
            ..Default::default()
        };
        for id in ids {
            match self.scan_flow(&reader, id) {
                Ok(Some(s)) => {
                    p.scanned += 1;
                    p.issues += s.issues;
                    p.new_findings += s.new_findings;
                }
                Ok(None) => {}
                Err(e) => tracing::warn!(flow = id, error = %e, "rescan: flow skipped"),
            }
            p.processed += 1;
            p.cursor = id;
        }
        let store = self.store();
        store.set_scan_state(CURSOR_KEY, p.cursor)?;
        if p.processed > 0 || restart {
            store.append_audit(
                actor,
                "scan.passive.rescan",
                &serde_json::json!({
                    "restart": restart,
                    "processed": p.processed,
                    "scanned": p.scanned,
                    "new_findings": p.new_findings,
                    "cursor": p.cursor,
                    "remaining": p.remaining,
                }),
                "ok",
            )?;
        }
        Ok(p)
    }

    pub fn findings(&self, filter: &FindingFilter) -> Result<Vec<Finding>, Error> {
        self.store().findings(filter)
    }

    /// Scan-to-scan diff: which findings the `now` scan saw again, which are
    /// new, which the `was` scan saw and the `now` scan did not, and which
    /// had been marked fixed and came back. Both scans are finished jobs; a
    /// scan's window runs from its start to its finish. Read-only: it
    /// reports, it does not change statuses.
    pub fn findings_diff(
        &self,
        was_job: i64,
        now_job: i64,
        filter: &FindingFilter,
    ) -> Result<FindingsDiffReport, Error> {
        let window = |id: i64| -> Result<(i64, i64), Error> {
            let j = self.store().job(id)?;
            let start = j.started_ms.unwrap_or(j.created_ms);
            let end = j.finished_ms.ok_or_else(|| {
                Error::invalid(format!(
                    "job {id} is still {} ({}); diff two finished scans",
                    j.state, j.kind
                ))
            })?;
            Ok((start, end))
        };
        let was = window(was_job)?;
        let now = window(now_job)?;
        let diff = self.store().findings_diff(was, now, filter)?;
        Ok(FindingsDiffReport {
            was_job,
            now_job,
            was_from_ms: was.0,
            was_to_ms: was.1,
            now_from_ms: now.0,
            now_to_ms: now.1,
            diff,
        })
    }

    pub fn finding(&self, id: i64) -> Result<FindingDetail, Error> {
        self.store().finding(id)
    }

    /// How a finding is re-tested (its proof, as JSON), when it has one.
    pub fn finding_proof(&self, id: i64) -> Result<Option<String>, Error> {
        self.store().finding_proof(id)
    }

    /// Change a finding's status (audited). Through [`Engine::perform`] for agents.
    pub(crate) fn set_finding_status(
        &self,
        actor: &Origin,
        id: i64,
        status: FindingStatus,
        note: Option<&str>,
    ) -> Result<Finding, Error> {
        let f = self.store().set_finding_status(actor, id, status, note)?;
        self.publish(
            actor,
            EventKind::FindingChanged {
                id,
                status: status.as_str().to_string(),
            },
        );
        Ok(f)
    }

    /// Render a report over the findings matching `filter` (audited as
    /// `report.generate`). The audit log is verified first and the result
    /// goes into the report.
    pub fn report(
        &self,
        actor: &Origin,
        format: Format,
        filter: &FindingFilter,
        min_tier: Tier,
    ) -> Result<Report, Error> {
        let (findings, appendix): (Vec<_>, Vec<_>) = self
            .findings(filter)?
            .into_iter()
            .partition(|f| f.tier >= min_tier);
        // A version match is listed apart from the vulnerabilities.
        let (components, findings): (Vec<_>, Vec<_>) = findings
            .into_iter()
            .partition(|f| f.source == SOURCE_VULN && f.check_id == crate::vuln::CHECK);
        let components = self.component_summaries(components)?;
        let reproduce = self.reproductions(&findings)?;
        let hider = self.hider();
        let (mut findings, mut appendix) = (findings, appendix);
        for f in findings.iter_mut().chain(&mut appendix) {
            hide_in(&hider, f);
        }
        let api_coverage = self.api_coverage_summaries();
        let store = self.store();
        let audit = match store.verify_audit() {
            Ok(n) => AuditCheck {
                ok: true,
                entries: n as u64,
                error: None,
            },
            Err(e) => AuditCheck {
                ok: false,
                entries: 0,
                error: Some(e.message),
            },
        };
        let engagement = store.current_engagement()?;
        let input = ReportInput {
            tool_version: crate::VERSION.to_string(),
            project: store.dir().display().to_string(),
            engagement: engagement.as_ref().map(|e| e.name.clone()),
            engagement_opened_ms: engagement.as_ref().map(|e| e.created_ms),
            scope: scope_lines(&self.scope_tx.borrow()),
            generated_ms: now_ms(),
            generated_by: actor.to_string(),
            filters: describe_filter(filter),
            audit,
            min_tier,
            findings,
            appendix,
            reproduce,
            api_coverage,
            components,
        };
        // What looks like a credential is hidden part by part. A stored one
        // that looks like ordinary text can stand anywhere.
        let content = hider.stored_only(&oxytalon_scan::report::render(&input, format));
        store.append_audit(
            actor,
            "report.generate",
            &serde_json::json!({
                "format": format,
                "findings": input.findings.len(),
                "min_tier": min_tier.as_str(),
                "below_min_tier": input.appendix.len(),
                "components": input.components.len(),
                "filters": input.filters,
                "audit_ok": input.audit.ok,
                "bytes": content.len(),
            }),
            "ok",
        )?;
        Ok(Report {
            format,
            media_type: format.media_type(),
            findings: input.findings.len(),
            below_min_tier: input.appendix.len(),
            components: input.components.len(),
            content,
        })
    }
}

/// Hide credentials in a finding's texts. What a check wrote about them
/// stays: its advice may well show a `Set-Cookie`.
fn hide_in(h: &crate::hide::Hider, f: &mut Finding) {
    let written = f.source == oxytalon_store::SOURCE_MANUAL;
    let mut texts = vec![
        &mut f.title,
        &mut f.description,
        &mut f.remediation,
        &mut f.evidence.excerpt,
    ];
    texts.extend(&mut f.status_note);
    texts.extend(&mut f.payload);
    for s in texts {
        *s = if written { h.text(s) } else { h.stored_only(s) };
    }
    h.string(&mut f.url);
}

/// Bodies an extension check sees: at most 1 MiB.
fn cap_body(b: &[u8]) -> Vec<u8> {
    b[..b.len().min(1 << 20)].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_queue_drops_and_counts_instead_of_blocking() {
        // No worker drains this queue.
        let p = Passive::new(BTreeSet::new());
        let start = Instant::now();
        for id in 0..(PASSIVE_QUEUE as i64 + 10) {
            p.submit(id);
        }
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "submit never blocks"
        );
        assert_eq!(
            p.counters.queued.load(Ordering::Relaxed),
            PASSIVE_QUEUE as u64
        );
        assert_eq!(p.counters.dropped.load(Ordering::Relaxed), 10);
        // Once the sender is gone (a stopping engine), flows are dropped too.
        p.tx.lock().unwrap().take();
        p.submit(1);
        assert_eq!(p.counters.dropped.load(Ordering::Relaxed), 10);
    }
}
