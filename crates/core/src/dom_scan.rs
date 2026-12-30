//! The `dom_scan` job: DOM security testing in a headless browser in the
//! daemon, driven over the DevTools pipe ([`oxytalon_cdp`]) by the DOM scan
//! logic ([`oxytalon_dom::DomScan`]).
//!
//! **Every request the browser makes goes through a private proxy listener**
//! that this job starts on `127.0.0.1:0` for itself alone, so scope is
//! checked on the resolved address as everywhere else, the job's request
//! budget (`max_requests`) and rate are enforced, and each page load is
//! recorded as a flow (component `dom`). Nothing of the scanner's own is sent
//! to a target: the browser does the loading, and the instrumentation only
//! observes.
//!
//! For each URL the job seeds an opaque tracer into every source the page can
//! read (the fragment, each query parameter, a path segment, `window.name`, and
//! a web message it posts after load), loads the page with
//! [`oxytalon_dom::INSTRUMENT_JS`] injected, and watches which tracers reach a
//! dangerous sink (DOM XSS). A web message whose handler acts on it without
//! validating `event.origin` is itself a `dom/postmessage-origin` finding. For a reach whose break-out
//! characters survive, it plants a **benign confirmation marker** — a bare
//! custom element (`<oxy-proof>`) with no handler and no script — and a
//! `MutationObserver` in the instrumentation reports when it parses into the
//! DOM. That parsing is the demonstration: the context is injectable, and
//! nothing executed.
//!
//! It also tests **prototype pollution**: it plants a payload in the query and
//! the fragment whose poison key and value are a harmless tracer (the
//! `__proto__`/`constructor` payload text is the engine's operator table,
//! [`pollution_payloads`]; the `crates/dom` crate ships none), and the
//! instrumentation reports when `Object.prototype` gains a tracer-named
//! property — the proof the source pollutes the prototype.
//!
//! The marker's break-out string is the engine's operator table (see
//! [`markers`]); the `crates/dom` crate carries none, so no weaponised string
//! lives there.
//!
//! For each page it also stores a **DOM snapshot** once the reach load has
//! settled ([`capture_snapshot`]): the serialized markup and a fingerprint of
//! the tag structure (text and attribute values stripped). Pages built from
//! the same template share one structure, so the snapshots group as "1
//! structure, N pages" (`Store::dom_shape_groups`). The snapshot JS only reads
//! the DOM.
//!
//! A Send-class job (audited `dom_scan.start`, approval for agents with the
//! request cap as cost). The module `dom` requires `crawl.browser` and is off
//! by default.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use oxytalon_cdp::{Event, Events, Headless, HeadlessOptions, Network, Page};
use oxytalon_dom::{
    BINDING, Class, DomFinding, DomScan, INSTRUMENT_JS, Marker, Navigation, Options, Phase, Plant,
    Probe, REDIRECT_HOST, SeedSource, Signal, Source, Step, redirects,
};
use oxytalon_model::{
    Confidence, Dedup, Error, ErrorCode, Evidence, HttpVersion, Issue, Location, NewFlow, Origin,
    Scheme, Severity, Taxonomy,
};
use oxytalon_proxy::{
    BoxFuture, Direction, FlowSink, Interest, Message, Outcome as StageOutcome, Pipeline, Proxy,
    ProxyConfig, Stage, Verdict,
};
use oxytalon_replay::{SendOptions, Target};
use oxytalon_store::{FindingFlow, FlowSource, JobRecord, JobResult, VerifyOutcome, now_ms};
use serde_json::{Value, json};
use tokio::sync::oneshot;

use crate::Engine;
use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::session::{SessionSel, SessionUse};

/// The module that owns DOM scans.
pub const MODULE: &str = "dom";
/// The component the scan's flows are tagged with.
pub const COMPONENT: &str = "dom";
/// Upper bound on a scan's request budget.
pub const MAX_REQUESTS: u64 = 100_000;
/// Default request budget (the browser makes several requests per page load).
pub const DEFAULT_MAX_REQUESTS: u64 = 2_000;
/// Default rate (requests per second through the scan's listener).
pub const DEFAULT_RATE: f64 = 10.0;
/// Default follow-up probes per page (survive and confirm loads).
pub const DEFAULT_PER_PAGE: usize = 64;
/// URLs a scan visits at most.
pub const MAX_PAGES: usize = 200;
/// Query parameters seeded per URL at most.
const MAX_QUERY_SOURCES: usize = 12;
/// Findings and skipped notes kept in the job summary at most.
const SUMMARY_FINDINGS: usize = 500;

/// The operator table of confirmation markers (the safe defaults). Each is a
/// benign probe whose only effect is to be observed: a bare custom element
/// that parses into the DOM but runs no code. Exotic break-outs (SVG,
/// mutation-XSS, framework idioms) belong here too, added by an operator; the
/// `crates/dom` crate ships none so it carries no weaponised strings.
fn markers() -> Vec<Marker> {
    vec![
        Marker {
            class: Class::Xss,
            // A custom element with no handler and no script: parsing it into
            // an element demonstrates the context is injectable, nothing runs.
            value: "<oxy-proof></oxy-proof>".into(),
        },
        Marker {
            // An off-origin URL to steer a navigation sink to. Its host is
            // unregistrable (`.invalid`) and out of scope, so the proxy refuses
            // it: nothing is ever contacted. The instrumentation recognises the
            // host and reports before the real navigation would run; a page
            // that sends itself there is told by the browser. A reached
            // navigation sink steered to this host is a client-side open
            // redirect.
            class: Class::OpenRedirect,
            value: format!("https://{REDIRECT_HOST}/"),
        },
    ]
}

/// The operator table of prototype-pollution payloads (the safe defaults).
/// Each plants a tracer as both the poison key and value in a different
/// notation; a gadget that merges the source into an object then leaves that
/// key on `Object.prototype`, which the instrumentation reads back. `{k}` is
/// the poison key and `{v}` the value — the scan fills both with one opaque
/// tracer, so nothing but a harmless tracer-named property is ever set. These
/// are the only prototype-pollution payload strings; the `crates/dom` crate
/// ships none, and the instrumentation only reads `Object.prototype`.
fn pollution_payloads() -> Vec<String> {
    vec![
        "__proto__[{k}]={v}".into(),
        "constructor[prototype][{k}]={v}".into(),
        "__proto__.{k}={v}".into(),
    ]
}

/// What to scan and how.
#[derive(Debug, Clone)]
pub struct DomScanSpec {
    /// Absolute http(s) page URLs.
    pub urls: Vec<String>,
    /// URLs visited at most (the rest are dropped).
    pub max_pages: usize,
    /// Follow-up probes per page at most (survive and confirm loads).
    pub per_page: usize,
    /// Requests the browser may make, all pages together.
    pub max_requests: u64,
    /// Requests per second.
    pub rate: f64,
    /// Longest one page load may take before the scan moves on.
    pub nav_timeout_ms: u64,
    /// The network counts as quiet after this long without a request.
    pub quiet_ms: u64,
    /// Stop after this long (0: no limit).
    pub max_duration_ms: u64,
    /// Scan logged in with this session profile (its jar, injection rules and
    /// credential authenticate the browser's requests; its due macros run
    /// once before the first page).
    pub session: Option<SessionSel>,
}

impl Default for DomScanSpec {
    fn default() -> Self {
        DomScanSpec {
            urls: Vec::new(),
            max_pages: 50,
            per_page: DEFAULT_PER_PAGE,
            max_requests: DEFAULT_MAX_REQUESTS,
            rate: DEFAULT_RATE,
            nav_timeout_ms: 15_000,
            quiet_ms: 500,
            max_duration_ms: 0,
            session: None,
        }
    }
}

impl DomScanSpec {
    /// The request cap, as the budget counts it.
    pub fn max_requests(&self) -> u64 {
        self.max_requests.clamp(1, MAX_REQUESTS)
    }

    /// Check the spec; the valid URLs (capped at `max_pages`).
    pub fn validate(&self) -> Result<Vec<String>, Error> {
        let urls: Vec<String> = self
            .urls
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| oxytalon_crawl::Url::parse(s).is_some())
            .collect();
        if urls.is_empty() {
            return Err(Error::invalid(
                "give at least one absolute http(s) page URL to scan",
            ));
        }
        if urls.len() != self.urls.len() {
            return Err(Error::invalid("every URL must be an absolute http(s) URL"));
        }
        if !(self.rate > 0.0 && self.rate <= 1000.0) {
            return Err(Error::invalid("the scan rate must be between 0 and 1000/s"));
        }
        if self.max_requests > MAX_REQUESTS {
            return Err(Error::invalid(format!(
                "a DOM scan makes at most {MAX_REQUESTS} requests"
            )));
        }
        if !(100..=120_000).contains(&self.nav_timeout_ms) {
            return Err(Error::invalid(
                "nav_timeout_ms must be between 100 and 120000",
            ));
        }
        if !(50..=10_000).contains(&self.quiet_ms) {
            return Err(Error::invalid("quiet_ms must be between 50 and 10000"));
        }
        let max_pages = self.max_pages.clamp(1, MAX_PAGES);
        Ok(urls.into_iter().take(max_pages).collect())
    }

    fn config(&self, urls: &[String]) -> Value {
        json!({
            "urls": urls,
            "max_pages": self.max_pages.clamp(1, MAX_PAGES),
            "per_page": self.per_page,
            "max_requests": self.max_requests(),
            "rate_per_s": self.rate,
            "nav_timeout_ms": self.nav_timeout_ms,
            "quiet_ms": self.quiet_ms,
            "max_duration_ms": self.max_duration_ms,
            "session": self.session.as_ref().map(|s| &s.profile),
        })
    }
}

impl Engine {
    /// What [`Self::start_dom_scan`] would start, without starting a browser
    /// or sending anything: id 0, state `preview`.
    pub fn preview_dom_scan(&self, actor: &Origin, spec: &DomScanSpec) -> Result<JobRecord, Error> {
        self.require_module(MODULE)?;
        let urls = spec.validate()?;
        // Check the profile exists (and is readable) before previewing.
        if let Some(sel) = &spec.session {
            self.session_use(sel)?;
        }
        let browser = oxytalon_cdp::find(None).map(|b| b.name);
        let message = format!(
            "DOM security scan of {} page(s), up to {} probes each and {} requests at {}/s{}; browser: {}",
            urls.len(),
            spec.per_page,
            spec.max_requests(),
            spec.rate,
            spec.session
                .as_ref()
                .map(|s| format!(", as session profile {}", s.profile))
                .unwrap_or_default(),
            browser.unwrap_or_else(|e| format!("none found ({})", e.message)),
        );
        Ok(JobRecord {
            id: 0,
            kind: "dom_scan".into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: urls[0].clone(),
            request_len: 0,
            request: Vec::new(),
            config: spec.config(&urls),
            total: urls.len() as u64,
            sent: 0,
            refused: 0,
            errors: 0,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            message: Some(message),
            summary: None,
        })
    }

    /// Start a DOM scan now, as `actor` (agents come through
    /// [`Engine::perform`]).
    pub fn start_dom_scan(
        self: &Arc<Self>,
        actor: &Origin,
        spec: DomScanSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module(MODULE)?;
        let urls = spec.validate()?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let browser = oxytalon_cdp::find(None).map_err(|e| {
            Error::new(
                ErrorCode::NotFound,
                format!(
                    "the DOM scanner needs Chrome, Chromium, Edge or Brave on the daemon's host: {}",
                    e.message
                ),
            )
        })?;
        let target = format!(
            "{}{}",
            urls[0],
            if urls.len() > 1 {
                format!(" (+{} more)", urls.len() - 1)
            } else {
                String::new()
            },
        );
        let config = spec.config(&urls);
        let mut audit = config.clone();
        audit["browser"] = json!(browser.name);
        let job = self.store().create_job(
            actor,
            "dom_scan",
            &target,
            &[],
            &config,
            urls.len() as u64,
            "dom_scan.start",
            &audit,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, "dom_scan", &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run(engine, id, spec, urls, browser, session, live, rx).await;
        });
        Ok(job)
    }

    /// A DOM scan's shape groups — "1 structure, N pages" — most pages first.
    pub fn dom_scan_shapes(
        &self,
        job_id: i64,
    ) -> Result<Vec<oxytalon_store::dom::DomShapeGroup>, Error> {
        self.require_module(MODULE)?;
        self.store().dom_shape_groups(job_id)
    }

    /// A DOM scan's page snapshots, newest first; one shape when given.
    pub fn dom_scan_snapshots(
        &self,
        job_id: i64,
        shape: Option<&str>,
        limit: usize,
    ) -> Result<Vec<oxytalon_store::dom::DomSnapshot>, Error> {
        self.require_module(MODULE)?;
        self.store().dom_snapshots(job_id, shape, limit)
    }

    /// One page snapshot by id, with its serialized DOM and shape string.
    pub fn dom_snapshot(
        &self,
        id: i64,
    ) -> Result<Option<oxytalon_store::dom::DomSnapshotFull>, Error> {
        self.require_module(MODULE)?;
        self.store().dom_snapshot(id)
    }

    /// `DomShapes` as JSON: a scan's shape groups ("1 structure, N pages")
    /// with the scan's total page and structure counts.
    pub fn dom_shapes_json(&self, r: DomShapesReq) -> Result<Value, Error> {
        let groups = self.dom_scan_shapes(r.job)?;
        let pages: i64 = groups.iter().map(|g| g.pages).sum();
        Ok(json!({
            "job": r.job,
            "structures": groups.len(),
            "pages": pages,
            "groups": groups,
        }))
    }

    /// `DomSnapshots` as JSON: a scan's page snapshots, newest first; one
    /// structure when `shape` is given.
    pub fn dom_snapshots_json(&self, r: DomSnapshotsReq) -> Result<Value, Error> {
        let shape = r.shape.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let limit = if r.limit == 0 { MAX_PAGES } else { r.limit };
        let snapshots = self.dom_scan_snapshots(r.job, shape, limit)?;
        Ok(json!({ "snapshots": snapshots }))
    }

    /// `DomSnapshot` as JSON: one page snapshot by id, its tag-structure tree
    /// (parsed from the shape string, for a collapsible view), and — when
    /// asked — the serialized DOM as text, cut at `max_dom` bytes.
    pub fn dom_snapshot_json(&self, r: DomSnapshotReq) -> Result<Value, Error> {
        let Some(full) = self.dom_snapshot(r.id)? else {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("no DOM snapshot #{}", r.id),
            ));
        };
        let shape = String::from_utf8_lossy(&full.shape);
        let tree = oxytalon_dom::parse_shape(&shape);
        let mut out = json!({
            "snapshot": full.snapshot,
            "shape": shape,
            "tree": tree,
        });
        if r.dom {
            let cap = if r.max_dom == 0 {
                full.dom.len()
            } else {
                r.max_dom.min(full.dom.len())
            };
            let truncated = cap < full.dom.len();
            let text = String::from_utf8_lossy(&full.dom[..cap]).into_owned();
            let map = out.as_object_mut().expect("object");
            map.insert("dom".into(), Value::String(text));
            map.insert("dom_truncated".into(), Value::Bool(truncated));
        }
        Ok(out)
    }
}

/// `DomShapes`: a DOM scan's shape groups.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DomShapesReq {
    /// The `dom_scan` job id.
    pub job: i64,
}

/// `DomSnapshots`: a DOM scan's page snapshots, optionally one structure.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DomSnapshotsReq {
    pub job: i64,
    /// A shape fingerprint (a group's `shape_hash`) to narrow to.
    pub shape: Option<String>,
    pub limit: usize,
}

/// `DomSnapshot`: one page snapshot, its tree, and optionally the DOM text.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DomSnapshotReq {
    pub id: i64,
    /// Include the serialized DOM as text (off by default — it can be large).
    pub dom: bool,
    /// Cut the DOM text at this many bytes (0 = no cut).
    pub max_dom: usize,
}

/// What the gate and the sink share with the scan loop.
struct Shared {
    engine: Weak<Engine>,
    job: i64,
    actor: Origin,
    budget: u64,
    interval: Duration,
    next_slot: Mutex<Instant>,
    /// Requests let through.
    used: AtomicU64,
    /// Requests dropped because the budget was used up.
    over: AtomicU64,
    refused: AtomicU64,
    errors: AtomicU64,
    seq: AtomicU64,
    stopped: AtomicBool,
    /// The probe now running, for the flow's test label.
    current: Mutex<String>,
    /// The host of the page now being scanned (to pick its document flow).
    base_host: Mutex<String>,
    /// The id of a document flow of the current page, to anchor findings.
    doc_flow: Mutex<Option<i64>>,
    /// The session profile that authenticates the browser's requests.
    session: Option<Arc<SessionUse>>,
}

impl Shared {
    fn current(&self) -> String {
        self.current
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

/// The scan listener's one stage: stop, budget, rate.
struct Gate(Arc<Shared>);

fn gate_note(reason: String) -> Option<oxytalon_model::HookEvent> {
    Some(oxytalon_model::HookEvent {
        stage: "dom".into(),
        action: "dropped".into(),
        direction: "request".into(),
        actor: None,
        detail: Some(reason),
    })
}

impl Stage for Gate {
    fn name(&self) -> &'static str {
        "dom"
    }

    fn interest(&self, msg: &Message) -> Interest {
        match (msg.direction, &self.0.session) {
            (Direction::Response, _) => Interest::None,
            // With a session profile the body may carry a placeholder or a
            // form field the profile injects into.
            (Direction::Request, Some(_)) => Interest::Body,
            (Direction::Request, None) => Interest::Head,
        }
    }

    fn process<'a>(&'a self, msg: &'a Message) -> BoxFuture<'a, Verdict> {
        let g = &self.0;
        let drop = |reason: &str| Verdict {
            outcome: StageOutcome::Drop {
                reason: reason.to_string(),
            },
            event: gate_note(reason.to_string()),
        };
        if msg.direction != Direction::Request {
            return Box::pin(async { Verdict::pass() });
        }
        if g.stopped.load(Ordering::SeqCst) {
            return Box::pin(async move { drop("the DOM scan has stopped") });
        }
        if g.used.fetch_add(1, Ordering::SeqCst) >= g.budget {
            g.used.fetch_sub(1, Ordering::SeqCst);
            g.over.fetch_add(1, Ordering::SeqCst);
            return Box::pin(async move { drop("the DOM scan's request budget is used up") });
        }
        // The session profile: cookies from its jar, headers, placeholders and
        // the credential, so the browser's requests go out authenticated.
        let verdict = match &g.session {
            Some(u) => match g.engine.upgrade() {
                Some(engine) => {
                    let raw = msg.raw();
                    let p = engine.session_prepare_proxied(
                        u,
                        &g.actor,
                        &raw,
                        &msg.host,
                        msg.scheme == Scheme::Https,
                    );
                    if p.bytes == raw {
                        Verdict::pass()
                    } else {
                        let (head, body) = split_message(&p.bytes);
                        Verdict {
                            outcome: StageOutcome::Replace {
                                head,
                                body: msg.body.is_some().then_some(body),
                            },
                            event: Some(oxytalon_model::HookEvent {
                                stage: "session".into(),
                                action: "applied".into(),
                                direction: "request".into(),
                                actor: None,
                                detail: Some(format!("profile {}: {}", u.name, p.notes.join("; "))),
                            }),
                        }
                    }
                }
                None => Verdict::pass(),
            },
            None => Verdict::pass(),
        };
        // Rate: each request takes the next free slot.
        let wait = {
            let mut next = g.next_slot.lock().unwrap_or_else(|p| p.into_inner());
            let now = Instant::now();
            let at = (*next).max(now);
            *next = at + g.interval;
            at - now
        };
        let team = g
            .engine
            .upgrade()
            .map(|e| e.team.clone())
            .unwrap_or_default();
        let shared = self.0.clone();
        if wait.is_zero() && !team.is_set() {
            return Box::pin(async move { verdict });
        }
        Box::pin(async move {
            Verdict {
                outcome: StageOutcome::Hold(Box::pin(async move {
                    tokio::time::sleep(wait).await;
                    team.pace(&|| shared.stopped.load(Ordering::SeqCst)).await;
                    verdict
                })),
                event: None,
            }
        })
    }
}

/// Head (with its blank line) and body of a message.
fn split_message(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|i| i + 2))
        .unwrap_or(raw.len());
    (raw[..end].to_vec(), raw[end..].to_vec())
}

/// Records what the scan listener captured, as the job's flows.
struct Sink(Arc<Shared>);

impl FlowSink for Sink {
    fn record(&self, mut flow: NewFlow, _label: Option<String>) {
        let shared = self.0.clone();
        let Some(engine) = shared.engine.upgrade() else {
            return;
        };
        let label = shared.current();
        flow.origin = shared.actor.clone();
        let refused = flow.response.is_none()
            && flow
                .error
                .as_deref()
                .is_some_and(|e| e.contains("scope") || e.contains("refused"));
        if refused {
            shared.refused.fetch_add(1, Ordering::SeqCst);
        } else if flow.response.is_none() {
            shared.errors.fetch_add(1, Ordering::SeqCst);
        }
        // A document load of the current page anchors that page's findings.
        let is_doc = flow.method.eq_ignore_ascii_case("GET")
            && flow.host == *shared.base_host.lock().unwrap_or_else(|p| p.into_inner())
            && matches!(flow.status, Some(s) if (200..400).contains(&s))
            && flow
                .response
                .as_ref()
                .is_some_and(|r| head_is_html(&r.head));
        tokio::task::spawn_blocking(move || {
            // Learn Set-Cookie back into the profile's jar, so later requests
            // keep the session the response just handed out.
            if let Some(u) = &shared.session
                && flow.response.is_some()
            {
                let target = Target {
                    scheme: flow.scheme,
                    host: flow.host.clone(),
                    port: flow.port,
                    sni: None,
                    http_version: flow.http_version,
                };
                let sent = flow.request.head.clone();
                engine.session_learn_response(u, &sent, &target, &flow);
            }
            let status = flow.status;
            let length = flow.response.as_ref().map(|r| r.body.len() as u64);
            let time_ms = flow.duration_ms;
            let error = flow.error.clone();
            let url = result_url(flow.scheme.as_str(), &flow.host, flow.port, &flow.target);
            let method = flow.method.clone();
            let source = FlowSource {
                component: COMPONENT.into(),
                job_id: Some(shared.job),
                identity: shared.session.as_ref().map(|u| u.name.clone()),
                test: Some(label.clone()),
                person: None,
            };
            let id = match engine.record_flow_from(flow, Some(&source)) {
                Ok(id) => id.0,
                Err(e) => {
                    tracing::warn!(job = shared.job, error = %e.message, "DOM scan flow not stored");
                    return;
                }
            };
            if is_doc {
                let mut doc = shared.doc_flow.lock().unwrap_or_else(|p| p.into_inner());
                if doc.is_none() {
                    *doc = Some(id);
                }
            }
            let store = engine.store();
            let seq = shared.seq.fetch_add(1, Ordering::SeqCst) + 1;
            let _ = store.insert_job_result(&JobResult {
                job_id: shared.job,
                seq,
                flow_id: Some(id),
                payloads: vec![Some(label)],
                status,
                length,
                time_ms,
                words: None,
                lines: None,
                matches: Vec::new(),
                anomalies: Vec::new(),
                error,
                refused,
                extra: Some(json!({ "method": method, "url": url })),
                outcome: None,
            });
        });
    }
}

/// Whether a response head declares an HTML content type.
fn head_is_html(head: &[u8]) -> bool {
    let lower = head.to_ascii_lowercase();
    // A content-type line carrying text/html or xhtml.
    lower.windows(b"text/html".len()).any(|w| w == b"text/html")
        || lower.windows(b"xhtml".len()).any(|w| w == b"xhtml")
}

/// A captured request's URL (same rule as the browser crawler's).
fn result_url(scheme: &str, host: &str, port: u16, target: &str) -> String {
    let lower = target.get(..8).unwrap_or(target).to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return target.to_string();
    }
    let path = if target.starts_with('/') { target } else { "" };
    let default = matches!((scheme, port), ("http", 80) | ("https", 443));
    if default {
        format!("{scheme}://{host}{path}")
    } else {
        format!("{scheme}://{host}:{port}{path}")
    }
}

/// Percent-encode a value for a URL (everything but the unreserved set), so a
/// page that reads it with `decodeURIComponent` or `URLSearchParams` recovers
/// the exact bytes — the tracers, delimiters and the confirmation marker.
fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// What the browser's network is doing, plus the signals the instrumentation
/// reported over the binding since the last drain.
#[derive(Default)]
struct Net {
    /// Requests with no end yet: whether they count as work, and the loader
    /// of the document that made them.
    inflight: HashMap<String, (bool, String)>,
    last: Option<Instant>,
    signals: Vec<Signal>,
    /// The page shown: its frame and its address.
    frame: String,
    page: String,
    /// Where the page's own code sent it since the last drain.
    left: Vec<Navigation>,
}

/// Navigations kept per load: a page can send itself round and round.
const MAX_LEFT: usize = 50;

impl Net {
    fn busy(&self) -> usize {
        self.inflight.values().filter(|(c, _)| *c).count()
    }

    /// A new page is loading. Requests of the page before it are gone, also
    /// when the browser never said how they ended: one left here would make
    /// every later page wait out its whole timeout.
    fn new_page(&mut self, now: Instant) {
        self.inflight.clear();
        self.last = Some(now);
    }

    /// A request was made.
    fn started(&mut self, id: &str, loader: &str, counts: bool, now: Instant) {
        self.last = Some(now);
        self.inflight
            .insert(id.to_string(), (counts, loader.to_string()));
    }

    /// A frame shows another document. When it is the page itself, requests of
    /// the page it left are gone too: the browser does not always say how those
    /// ended (its icon, when a page sends itself elsewhere at once).
    fn shows(&mut self, frame: &Value) {
        if frame["parentId"].is_null() {
            let loader = frame["loaderId"].as_str().unwrap_or("");
            self.inflight.retain(|_, (_, of)| of == loader);
            self.frame = frame["id"].as_str().unwrap_or("").to_string();
            self.page = address(&frame["url"], &frame["urlFragment"]);
        }
    }

    /// A request was made: when it is the page's own code sending the whole
    /// page elsewhere, note where. A redirect that a server answers with is
    /// not the page's doing.
    fn asked(&mut self, p: &Value) {
        if p["type"] == "Document"
            && p["initiator"]["type"] == "script"
            && p["redirectResponse"].is_null()
            && p["frameId"] == self.frame.as_str()
            && self.left.len() < MAX_LEFT
        {
            self.left.push(Navigation {
                page: self.page.clone(),
                url: address(&p["request"]["url"], &p["request"]["urlFragment"]),
                stack: calls(&p["initiator"]["stack"]),
            });
        }
    }
}

/// An address with the fragment DevTools gives apart.
fn address(url: &Value, fragment: &Value) -> String {
    format!(
        "{}{}",
        url.as_str().unwrap_or(""),
        fragment.as_str().unwrap_or("")
    )
}

/// A DevTools call stack, as the instrumentation writes one.
fn calls(stack: &Value) -> Vec<String> {
    let frames = stack["callFrames"].as_array();
    frames
        .into_iter()
        .flatten()
        .take(10)
        .map(|f| {
            let place = format!(
                "{}:{}:{}",
                f["url"].as_str().unwrap_or(""),
                f["lineNumber"].as_u64().unwrap_or(0) + 1,
                f["columnNumber"].as_u64().unwrap_or(0) + 1,
            );
            match f["functionName"].as_str().filter(|n| !n.is_empty()) {
                Some(name) => format!("at {name} ({place})"),
                None => format!("at {place}"),
            }
        })
        .collect()
}

fn pump(page: Page, mut events: Events, net: Arc<Mutex<Net>>) {
    tokio::spawn(async move {
        while let Some(Event { method, params, .. }) = events.recv().await {
            match method.as_str() {
                "Network.requestWillBeSent" => {
                    let id = params["requestId"].as_str().unwrap_or("");
                    let loader = params["loaderId"].as_str().unwrap_or("");
                    let ty = params["type"].as_str().unwrap_or("Other");
                    let counts = !matches!(ty, "EventSource" | "WebSocket");
                    let mut n = net.lock().unwrap_or_else(|p| p.into_inner());
                    n.started(id, loader, counts, Instant::now());
                    n.asked(&params);
                }
                "Page.frameNavigated" => {
                    let mut n = net.lock().unwrap_or_else(|p| p.into_inner());
                    n.shows(&params["frame"]);
                }
                "Network.loadingFinished" | "Network.loadingFailed" => {
                    let id = params["requestId"].as_str().unwrap_or("");
                    let mut n = net.lock().unwrap_or_else(|p| p.into_inner());
                    n.last = Some(Instant::now());
                    n.inflight.remove(id);
                }
                "Runtime.bindingCalled" => {
                    if params["name"].as_str() == Some(BINDING)
                        && let Some(payload) = params["payload"].as_str()
                        && let Ok(sig) = serde_json::from_str::<Signal>(payload)
                    {
                        net.lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .signals
                            .push(sig);
                    }
                }
                "Page.javascriptDialogOpening" => {
                    let p = page.clone();
                    tokio::spawn(async move {
                        let _ = p
                            .call("Page.handleJavaScriptDialog", json!({"accept": false}))
                            .await;
                    });
                }
                _ => {}
            }
        }
    });
}

/// Wait until no request is in flight and none started for `quiet`, or
/// `timeout` passed.
async fn settle(net: &Mutex<Net>, started: Instant, quiet: Duration, timeout: Duration) {
    loop {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (busy, last) = {
            let n = net.lock().unwrap_or_else(|p| p.into_inner());
            (n.busy(), n.last.unwrap_or(started).max(started))
        };
        if (busy == 0 && last.elapsed() >= quiet) || started.elapsed() >= timeout {
            return;
        }
    }
}

/// Set `window.name` in the page's main world (persists to the next
/// navigation in the same tab, so the instrumentation reads it on load).
async fn set_window_name(page: &Page, value: &str) -> Result<(), String> {
    page.call(
        "Runtime.evaluate",
        json!({ "expression": format!("window.name = {};", json!(value)), "returnByValue": true }),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

/// Build the URL to load for a probe's plants, and the `window.name` to set
/// (empty when the probe plants none, so a leftover never bleeds in).
fn apply_plants(base: &oxytalon_crawl::Url, plants: &[Plant]) -> (String, String) {
    let mut params: Vec<(String, String)> = base
        .query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => (p.to_string(), String::new()),
        })
        .collect();
    let mut path = base.path.clone();
    let mut fragment: Option<String> = None;
    let mut window_name = String::new();
    // Raw query segments (prototype-pollution payloads), appended as given so
    // their `[`, `]` and `.` structure survives for the page's gadget.
    let mut raw_query: Vec<String> = Vec::new();
    for plant in plants {
        match plant.source {
            Source::Fragment => {
                fragment = Some(if plant.raw {
                    plant.value.clone()
                } else {
                    pct(&plant.value)
                });
            }
            Source::WindowName => window_name = plant.value.clone(),
            Source::Query if plant.raw => raw_query.push(plant.value.clone()),
            Source::Query => {
                let v = pct(&plant.value);
                match params.iter_mut().find(|(k, _)| *k == plant.name) {
                    Some((_, val)) => *val = v,
                    None => params.push((plant.name.clone(), v)),
                }
            }
            Source::Path => {
                path = format!("{}/{}", path.trim_end_matches('/'), pct(&plant.value));
            }
            _ => {}
        }
    }
    let mut segs: Vec<String> = params.iter().map(|(k, v)| format!("{k}={v}")).collect();
    segs.extend(raw_query);
    let query = if segs.is_empty() {
        String::new()
    } else {
        format!("?{}", segs.join("&"))
    };
    let frag = fragment.map(|f| format!("#{f}")).unwrap_or_default();
    (
        format!(
            "{}://{}{}{}{}",
            base.scheme.as_str(),
            base.authority(),
            path,
            query,
            frag
        ),
        window_name,
    )
}

/// The sources to seed for a page: the fragment, each query parameter, a path
/// segment and `window.name`, each with a distinct tracer.
fn sources_for(base: &oxytalon_crawl::Url, next: &mut impl FnMut() -> String) -> Vec<SeedSource> {
    let mut out = vec![
        SeedSource {
            source: Source::Fragment,
            name: String::new(),
            tracer: next(),
        },
        SeedSource {
            source: Source::WindowName,
            name: String::new(),
            tracer: next(),
        },
    ];
    for (k, _) in base
        .query
        .split('&')
        .filter(|p| !p.is_empty())
        .filter_map(|p| p.split_once('=').or(Some((p, ""))))
        .take(MAX_QUERY_SOURCES)
    {
        out.push(SeedSource {
            source: Source::Query,
            name: k.to_string(),
            tracer: next(),
        });
    }
    out.push(SeedSource {
        source: Source::Path,
        name: String::new(),
        tracer: next(),
    });
    // A web-message source: the driver posts this tracer with window.postMessage
    // after the page loads, so a handler that feeds it into a sink is a reach.
    out.push(SeedSource {
        source: Source::Message,
        name: String::new(),
        tracer: next(),
    });
    out
}

#[allow(clippy::too_many_arguments)]
async fn run(
    engine: Arc<Engine>,
    id: i64,
    spec: DomScanSpec,
    urls: Vec<String>,
    browser: oxytalon_cdp::Browser,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    mut ctl: tokio::sync::watch::Receiver<Control>,
) {
    let t = Tracker {
        engine: engine.clone(),
        id,
        kind: "dom_scan",
        actor: live.actor.to_string(),
        p: std::sync::Mutex::new(oxytalon_store::JobProgress {
            state: "running".into(),
            total: urls.len() as u64,
            started_ms: Some(now_ms()),
            ..Default::default()
        }),
        last: std::sync::Mutex::new(Instant::now()),
        stop: std::sync::Mutex::new(None),
    };
    t.flush(true);
    let shared = Arc::new(Shared {
        engine: Arc::downgrade(&engine),
        job: id,
        actor: live.actor.clone(),
        budget: spec.max_requests(),
        interval: Duration::from_secs_f64(1.0 / spec.rate.max(0.001)),
        next_slot: Mutex::new(Instant::now()),
        used: AtomicU64::new(0),
        over: AtomicU64::new(0),
        refused: AtomicU64::new(0),
        errors: AtomicU64::new(0),
        seq: AtomicU64::new(0),
        stopped: AtomicBool::new(false),
        current: Mutex::new("start".into()),
        base_host: Mutex::new(String::new()),
        doc_flow: Mutex::new(None),
        session,
    });
    let mut done = Tally::default();
    let result = scan(
        &engine, &spec, &urls, &browser, &shared, &t, &live, &mut ctl, &mut done,
    )
    .await;
    shared.stopped.store(true, Ordering::SeqCst);
    let (was_cancelled, failure) = match result {
        Ok(c) => (c, None),
        Err(e) => (false, Some(e)),
    };
    let snapshots = engine
        .store()
        .dom_snapshots(id, None, MAX_PAGES)
        .map(|v| v.len() as u64)
        .unwrap_or(0);
    let structures = engine
        .store()
        .dom_shape_groups(id)
        .map(|v| v.len() as u64)
        .unwrap_or(0);
    {
        let mut p = t.lock();
        p.sent = shared.used.load(Ordering::SeqCst);
        p.refused = shared.refused.load(Ordering::SeqCst);
        p.errors = shared.errors.load(Ordering::SeqCst);
        p.summary = Some(summary(
            &shared,
            &browser.name,
            &done,
            snapshots,
            structures,
        ));
    }
    t.finish(&live, was_cancelled, failure);
}

/// Per-scan counts and the findings list for the summary.
#[derive(Default)]
struct Tally {
    pages: u64,
    confirmed: u64,
    likely: u64,
    tentative: u64,
    recorded: u64,
    findings: Vec<Value>,
}

fn summary(sh: &Shared, browser: &str, t: &Tally, snapshots: u64, structures: u64) -> Value {
    json!({
        "browser": browser,
        "pages": t.pages,
        "requests": sh.used.load(Ordering::SeqCst),
        "budget": sh.budget,
        "over_budget": sh.over.load(Ordering::SeqCst),
        "refused": sh.refused.load(Ordering::SeqCst),
        "errors": sh.errors.load(Ordering::SeqCst),
        "confirmed": t.confirmed,
        "likely": t.likely,
        "tentative": t.tentative,
        "findings_recorded": t.recorded,
        "snapshots": snapshots,
        "structures": structures,
        "findings": t.findings.iter().take(SUMMARY_FINDINGS).collect::<Vec<_>>(),
    })
}

/// The scan: start the listener, drive the browser. `Ok(true)` when cancelled.
#[allow(clippy::too_many_arguments)]
async fn scan(
    engine: &Arc<Engine>,
    spec: &DomScanSpec,
    urls: &[String],
    browser: &oxytalon_cdp::Browser,
    shared: &Arc<Shared>,
    t: &Tracker,
    live: &LiveJob,
    ctl: &mut tokio::sync::watch::Receiver<Control>,
    done: &mut Tally,
) -> Result<bool, String> {
    let ca = engine.ca_handle().map_err(|e| e.message)?;
    let leaf = ca.get().info().leaf_spki_sha256;
    let proxy = Proxy::with_ca_handle(
        ca,
        engine.connector().clone(),
        Arc::new(Sink(shared.clone())),
        ProxyConfig {
            ca_page: false,
            ..ProxyConfig::default()
        },
        Pipeline::new(vec![Arc::new(Gate(shared.clone()))]),
    )
    .map_err(|e| e.message)?;
    let listener = oxytalon_proxy::bind("127.0.0.1:0".parse().expect("address"))
        .await
        .map_err(|e| e.message)?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let (stop_proxy, proxy_stopped) = oneshot::channel::<()>();
    let serving = tokio::spawn(async move {
        proxy
            .serve(listener, async {
                let _ = proxy_stopped.await;
            })
            .await;
    });

    let out = drive(
        engine, spec, browser, addr, leaf, urls, shared, t, live, ctl, done,
    )
    .await;
    let _ = stop_proxy.send(());
    let _ = serving.await;
    out
}

#[allow(clippy::too_many_arguments)]
async fn drive(
    engine: &Arc<Engine>,
    spec: &DomScanSpec,
    browser: &oxytalon_cdp::Browser,
    addr: std::net::SocketAddr,
    leaf: [u8; 32],
    urls: &[String],
    shared: &Arc<Shared>,
    t: &Tracker,
    live: &LiveJob,
    ctl: &mut tokio::sync::watch::Receiver<Control>,
    done: &mut Tally,
) -> Result<bool, String> {
    let mut b = Headless::launch(HeadlessOptions {
        browser: Some(browser.path.clone()),
        network: Network::Proxy {
            addr,
            leaf_spki_sha256: leaf,
        },
        ..HeadlessOptions::default()
    })
    .await
    .map_err(|e| e.message)?;
    let result = async {
        let page = b.new_page().await.map_err(|e| e.to_string())?;
        let events = b.take_events().ok_or("no event stream")?;
        let net = Arc::new(Mutex::new(Net::default()));
        pump(page.clone(), events, net.clone());
        for (m, p) in [
            ("Page.enable", json!({})),
            ("Runtime.enable", json!({})),
            ("Network.enable", json!({})),
            ("Runtime.addBinding", json!({ "name": BINDING })),
            (
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": INSTRUMENT_JS }),
            ),
            ("Page.setDownloadBehavior", json!({ "behavior": "deny" })),
        ] {
            page.call(m, p).await.map_err(|e| format!("{m}: {e}"))?;
        }
        // Log in first: the profile's macros that are due, once, before any
        // page loads, so the browser's requests go out authenticated.
        if let Some(u) = &shared.session
            && let Some(first) = urls.first().and_then(|s| oxytalon_crawl::Url::parse(s))
        {
            let target = Target {
                scheme: first.scheme,
                host: first.host.clone(),
                port: first.port,
                sni: None,
                http_version: HttpVersion::Http11,
            };
            let opts = SendOptions::new(live.actor.clone());
            let (_, links, _) = engine
                .session_prepare_batch(u, &live.actor, &target, &[], &opts)
                .await
                .map_err(|e| format!("session profile {}: {}", u.name, e.message))?;
            let _ = engine.link_session(&links, None);
        }
        let quiet = Duration::from_millis(spec.quiet_ms);
        let timeout = Duration::from_millis(spec.nav_timeout_ms);
        let deadline = (spec.max_duration_ms > 0)
            .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms));
        let mut tracer_n: u64 = 0;
        let mut cancelled_now = false;
        'pages: for url in urls {
            if !runnable(ctl, t).await {
                cancelled_now = true;
                break;
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                t.request_stop("time limit reached".into());
                break;
            }
            if matches!(live.actor, Origin::Agent(_)) && engine.agents_stopped() {
                cancelled_now = true;
                break;
            }
            if shared.used.load(Ordering::SeqCst) >= shared.budget
                || shared.over.load(Ordering::SeqCst) > 0
            {
                break;
            }
            let Some(base) = oxytalon_crawl::Url::parse(url) else {
                continue;
            };
            *shared.base_host.lock().unwrap_or_else(|p| p.into_inner()) = base.host.clone();
            *shared.doc_flow.lock().unwrap_or_else(|p| p.into_inner()) = None;
            let mut next = || {
                tracer_n += 1;
                format!("{}{tracer_n:x}", oxytalon_dom::TRACER_PREFIX)
            };
            let sources = sources_for(&base, &mut next);
            let mut dom = DomScan::new(
                url.clone(),
                Options {
                    sources,
                    markers: markers(),
                    pollution: pollution_payloads(),
                    pollution_sources: vec![Source::Query, Source::Fragment],
                    max_probes: spec.per_page,
                    ..Options::default()
                },
            );
            // One DOM snapshot per URL, taken once the reach load has settled.
            let mut snapped = false;
            loop {
                if shared.used.load(Ordering::SeqCst) >= shared.budget
                    || shared.over.load(Ordering::SeqCst) > 0
                {
                    break;
                }
                let probe = match dom.step() {
                    Step::Probe(p) => p,
                    Step::Done => break,
                };
                *shared.current.lock().unwrap_or_else(|p| p.into_inner()) = probe_label(&probe);
                {
                    let mut n = net.lock().unwrap_or_else(|p| p.into_inner());
                    n.signals.clear();
                    n.left.clear();
                }
                let ran = tokio::select! {
                    r = run_probe(&page, &net, &base, &probe, quiet, timeout) => r,
                    _ = cancelled(ctl.clone()) => { cancelled_now = true; break 'pages; }
                };
                if let Err(e) = &ran
                    && (e.contains("closed") || e.contains("Closed"))
                {
                    return Err(format!("the browser went away: {e}"));
                }
                let (mut signals, left) = {
                    let mut n = net.lock().unwrap_or_else(|p| p.into_inner());
                    (std::mem::take(&mut n.signals), std::mem::take(&mut n.left))
                };
                signals.extend(left.iter().flat_map(|nav| redirects(&probe.plants, nav)));
                dom.record(probe.id, &signals);
                // Capture the page's DOM once, after the first (reach) load.
                if !snapped && ran.is_ok() && matches!(probe.phase, Phase::Reach) {
                    capture_snapshot(engine, &page, shared.job, url, &base.host).await;
                    snapped = true;
                }
                {
                    let mut p = t.lock();
                    p.sent = shared.used.load(Ordering::SeqCst);
                    p.refused = shared.refused.load(Ordering::SeqCst);
                    p.errors = shared.errors.load(Ordering::SeqCst);
                }
                t.flush(false);
            }
            // Let the last flows reach the sink, then anchor this page's
            // findings to a document flow.
            tokio::time::sleep(Duration::from_millis(150)).await;
            let doc = *shared.doc_flow.lock().unwrap_or_else(|p| p.into_inner());
            record_findings(
                engine,
                &live.actor,
                shared.job,
                &base,
                dom.report(),
                doc,
                done,
            );
            done.pages += 1;
            t.flush(true);
        }
        Ok::<bool, String>(cancelled_now)
    }
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = b.close().await;
    result
}

fn probe_label(p: &Probe) -> String {
    let phase = match p.phase {
        Phase::Reach => "reach",
        Phase::Survive => "survive",
        Phase::Confirm => "confirm",
        Phase::Pollute => "pollute",
    };
    format!("dom {phase}: {}", p.note)
}

/// Load one probe: a fresh document, `window.name` set, then the seeded URL.
async fn run_probe(
    page: &Page,
    net: &Mutex<Net>,
    base: &oxytalon_crawl::Url,
    probe: &Probe,
    quiet: Duration,
    timeout: Duration,
) -> Result<(), String> {
    let (url, window_name) = apply_plants(base, &probe.plants);
    page.navigate("about:blank")
        .await
        .map_err(|e| e.to_string())?;
    set_window_name(page, &window_name).await?;
    let started = Instant::now();
    net.lock()
        .unwrap_or_else(|p| p.into_inner())
        .new_page(started);
    let r = page.navigate(&url).await.map_err(|e| e.to_string())?;
    if let Some(err) = r["errorText"].as_str().filter(|e| !e.is_empty()) {
        return Err(format!("navigation failed: {err}"));
    }
    caught_up(page, net, started, timeout).await;
    settle(net, started, quiet, timeout).await;
    // Web-message sources are posted after the page has loaded and registered
    // its listeners, then the page is given time to settle again so a handler's
    // effects (and any request or sink it triggers) are observed.
    let messages: Vec<&str> = probe
        .plants
        .iter()
        .filter(|p| p.source == Source::Message)
        .map(|p| p.value.as_str())
        .collect();
    if !messages.is_empty() {
        let posted = Instant::now();
        net.lock().unwrap_or_else(|p| p.into_inner()).last = Some(posted);
        for data in messages {
            post_message(page, data).await?;
        }
        caught_up(page, net, posted, timeout).await;
        settle(net, posted, quiet, timeout).await;
    }
    Ok(())
}

/// Wait until the page has loaded and has done the work it had waiting, or
/// `timeout` passed since `started`; the quiet time counts from then. A quiet
/// network says nothing about a page still at work: on a busy machine its
/// listeners come, and its handlers finish, well after its last request.
async fn caught_up(page: &Page, net: &Mutex<Net>, started: Instant, timeout: Duration) {
    const CAUGHT_UP_JS: &str = "new Promise(function (done) {
        var rest = function () { setTimeout(done, 20); };
        if (document.readyState === 'complete') rest();
        else window.addEventListener('load', rest, { once: true });
    })";
    let left = timeout.saturating_sub(started.elapsed());
    // An error is a page that left meanwhile: the network says when it is done.
    let _ = tokio::time::timeout(left, page.evaluate(CAUGHT_UP_JS)).await;
    net.lock().unwrap_or_else(|p| p.into_inner()).last = Some(Instant::now());
}

/// Post a web message to the page's own window — the driver's probe for a
/// [`Source::Message`] tracer. Same-origin is enough: the weakness is a handler
/// that validates no origin, so it would act on a message from any origin; the
/// scan never navigates to or poses as an attacker origin.
async fn post_message(page: &Page, data: &str) -> Result<(), String> {
    page.call(
        "Runtime.evaluate",
        json!({
            "expression": format!("window.postMessage({}, '*');", json!(data)),
            "returnByValue": true,
        }),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

/// Capture the loaded page's DOM once and store it (one snapshot per URL). The
/// snapshot JS only reads the DOM: it returns the serialized markup and a
/// fingerprint of the tag structure (text and attribute values stripped), so
/// pages built from the same template share one structure. The write is
/// awaited so the end-of-scan counts are accurate.
async fn capture_snapshot(engine: &Arc<Engine>, page: &Page, job: i64, url: &str, host: &str) {
    let value = match page.evaluate(oxytalon_dom::SNAPSHOT_JS).await {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!(job, error = %e, "DOM snapshot not captured");
            return;
        }
    };
    let Value::String(text) = value else {
        return;
    };
    let Ok(snap) = serde_json::from_str::<Value>(&text) else {
        return;
    };
    let html = snap["html"].as_str().unwrap_or("").to_string();
    let shape = snap["shape"].as_str().unwrap_or("").to_string();
    if html.is_empty() || shape.is_empty() {
        return;
    }
    let nodes = snap["nodes"].as_i64().unwrap_or(0);
    let truncated = snap["truncated"].as_bool().unwrap_or(false);
    let engine = engine.clone();
    let url = url.to_string();
    let host = host.to_string();
    let _ = tokio::task::spawn_blocking(move || {
        let rec = oxytalon_store::dom::NewDomSnapshot {
            job_id: job,
            url: &url,
            host: &host,
            dom: html.as_bytes(),
            shape: shape.as_bytes(),
            nodes,
            truncated,
        };
        if let Err(e) = engine.store().record_dom_snapshot(&rec) {
            tracing::warn!(job, error = %e.message, "DOM snapshot not stored");
        }
    })
    .await;
}

/// How confident, how severe and how to describe one finding, per class.
struct Grade {
    tier: &'static str,
    confidence: Confidence,
    severity: Severity,
    title: String,
    description: String,
    remediation: String,
    cwe: u32,
    wasc: Option<u32>,
    reference: &'static str,
    outcome: VerifyOutcome,
    note: String,
}

/// Grade a finding by its class and how far the scan got. DOM XSS has a
/// break-out middle tier (likely); open redirect goes reach (tentative) →
/// confirmed, since a navigation sink has no markup context.
fn grade(f: &DomFinding, src: &str) -> Grade {
    let sink = &f.sink_name;
    if f.class == Class::PrototypePollution {
        // Only confirmed pollutions are reported (a payload that changed
        // nothing is not a finding), so this is always a demonstration.
        return Grade {
            tier: "confirmed",
            confidence: Confidence::High,
            severity: Severity::High,
            title: format!("Client-side prototype pollution ({src})"),
            description: format!(
                "A value from {src} is merged into a JavaScript object by a gadget on the page \
                 without guarding __proto__/constructor, so an attacker who controls {src} can add \
                 or change a property on Object.prototype — client-side prototype pollution. That \
                 polluted property is then seen by every object on the page and can be turned into \
                 DOM XSS or other attacks through a suitable sink (a \"gadget\"). OxyTalon loaded \
                 the page in a headless browser, planted a harmless tracer as the polluted \
                 property's name and value, and read it back on Object.prototype. It only set a \
                 tracer-named property and observed it; nothing else was changed."
            ),
            remediation: "Do not merge untrusted input into objects without blocking the keys \
                 __proto__, constructor and prototype. Freeze Object.prototype where you can \
                 (Object.freeze), use Map or a null-prototype object (Object.create(null)) for \
                 key/value data, and keep merge and clone helpers up to date with prototype-\
                 pollution fixes."
                .to_string(),
            cwe: 1321,
            wasc: None,
            reference: "https://portswigger.net/web-security/prototype-pollution",
            outcome: VerifyOutcome::Confirmed,
            note: format!(
                "a tracer planted in {src} appeared as a property on Object.prototype, so the \
                 source pollutes the prototype"
            ),
        };
    }
    if f.class == Class::PostMessage {
        // A message listener acted on our posted web message without validating
        // the origin. Confirmed when the message's data also reached a sink.
        let (tier, confidence, outcome, extra) = if f.confirmed {
            (
                "confirmed",
                Confidence::High,
                VerifyOutcome::Confirmed,
                " The message's data also reached a dangerous sink, so the unchecked message is \
                 exploitable (see the related DOM finding).",
            )
        } else {
            ("likely", Confidence::Medium, VerifyOutcome::Reproduced, "")
        };
        return Grade {
            tier,
            confidence,
            severity: Severity::Medium,
            title: "postMessage handler without origin validation".to_string(),
            description: format!(
                "The page registers a web-message (postMessage) handler that acts on the message \
                 without checking event.origin, so it accepts messages from any page — including \
                 one an attacker controls in another tab, a popup or an iframe. OxyTalon loaded \
                 the page in a headless browser, posted a harmless tracer message, and saw the \
                 handler run without reading the origin.{extra} Depending on what the handler does \
                 with the data, this can lead to DOM XSS, open redirection, state change or \
                 information disclosure driven by an attacker's page."
            ),
            remediation: "In every message event handler, validate event.origin against an \
                 allow-list of trusted origins (and, where applicable, event.source) before acting \
                 on event.data, and treat the data as untrusted — do not pass it to a DOM, code or \
                 navigation sink without validation and encoding."
                .to_string(),
            cwe: 346,
            wasc: None,
            reference: "https://portswigger.net/web-security/dom-based",
            outcome,
            note: if f.confirmed {
                "a posted web message was handled without an origin check and its data reached a \
                 sink"
                    .to_string()
            } else {
                "a posted web message was handled without the handler reading event.origin".into()
            },
        };
    }
    if f.class == Class::OpenRedirect {
        let xss_ref = "https://portswigger.net/web-security/dom-based/open-redirection";
        if f.confirmed {
            Grade {
                tier: "confirmed",
                confidence: Confidence::High,
                severity: Severity::Medium,
                title: format!("Client-side open redirection ({src} → {sink})"),
                description: format!(
                    "A value from {src} reaches the navigation sink {sink} and can set the \
                     destination to an external origin, so an attacker who controls {src} can \
                     redirect the victim to a site of their choosing (client-side open \
                     redirection). OxyTalon loaded the page in a headless browser, watched the \
                     tracer flow from the source to the sink, and confirmed it by steering the \
                     navigation to a benign off-origin marker host. Nothing was sent to that \
                     host: it is out of scope and the scan's proxy refuses it."
                ),
                remediation: redirect_remediation(),
                cwe: 601,
                wasc: Some(38),
                reference: xss_ref,
                outcome: VerifyOutcome::Confirmed,
                note: format!(
                    "a benign off-origin marker planted in {src} became the navigation target at \
                     {sink}, so the source controls where the page navigates"
                ),
            }
        } else {
            Grade {
                tier: "tentative",
                confidence: Confidence::Low,
                severity: Severity::Medium,
                title: format!(
                    "Possible client-side open redirection ({src} → {sink}): source reaches the \
                     navigation sink"
                ),
                description: format!(
                    "A value from {src} reaches the navigation sink {sink}. OxyTalon watched the \
                     tracer flow from the source to the sink in a headless browser, but could not \
                     steer the destination to an external origin, so the source may only control \
                     a same-origin path. Review whether {src} can set the destination host."
                ),
                remediation: redirect_remediation(),
                cwe: 601,
                wasc: Some(38),
                reference: xss_ref,
                outcome: VerifyOutcome::Inconclusive,
                note: format!(
                    "{src} reaches {sink} but the destination was not steered off-origin"
                ),
            }
        }
    } else {
        let xss_ref = "https://portswigger.net/web-security/dom-based";
        let breaks = oxytalon_dom::breaks_out(&f.survived);
        let (tier, confidence, title, how, outcome, note) = if f.confirmed {
            (
                "confirmed",
                Confidence::High,
                format!("DOM-based cross-site scripting ({src} → {sink})"),
                ", and confirmed it by planting a benign marker that parsed into the DOM",
                VerifyOutcome::Confirmed,
                format!(
                    "a benign marker planted in {src} parsed into the DOM via {sink}, so the \
                     source reaches the sink and breaks out of its context"
                ),
            )
        } else if breaks {
            (
                "likely",
                Confidence::Medium,
                format!(
                    "Possible DOM-based cross-site scripting ({src} → {sink}): break-out survived"
                ),
                ", and the characters needed to break out of the sink's context survived",
                VerifyOutcome::Reproduced,
                format!(
                    "the break-out characters ({}) reached {sink} intact; not auto-confirmed",
                    f.survived
                ),
            )
        } else {
            (
                "tentative",
                Confidence::Low,
                format!(
                    "Possible DOM-based cross-site scripting ({src} → {sink}): source reaches the sink"
                ),
                "",
                VerifyOutcome::Inconclusive,
                format!("{src} reaches {sink} but the break-out characters did not survive"),
            )
        };
        Grade {
            tier,
            confidence,
            severity: Severity::High,
            title,
            description: format!(
                "A value from {src} reaches the DOM sink {sink} without being neutralised. An \
                 attacker who controls {src} can run script in the victim's browser (DOM-based \
                 cross-site scripting). OxyTalon loaded the page in a headless browser and \
                 watched the tracer flow from the source to the sink{how}. It only observed; the \
                 confirmation marker is a bare custom element that runs no code."
            ),
            remediation: "Do not pass untrusted input to a DOM sink that interprets it as markup \
                 or code. Use textContent instead of innerHTML, set properties rather than build \
                 HTML, and where HTML is unavoidable sanitise it with a vetted library (such as \
                 DOMPurify). Validate and encode values from the URL, window.name, storage and \
                 messages before use."
                .to_string(),
            cwe: 79,
            wasc: Some(8),
            reference: xss_ref,
            outcome,
            note,
        }
    }
}

fn redirect_remediation() -> String {
    "Do not build a navigation target (location, window.open, an anchor href or a frame src) from \
     untrusted input. Allow only same-origin paths, or validate the destination against an \
     allow-list of permitted URLs, and reject absolute and scheme-relative URLs taken from the \
     URL, window.name, storage, cookies and messages."
        .to_string()
}

/// Turn a page's findings into stored issues, and record what the scan knows
/// as a verification (the marker fired → confirmed; break-out survived →
/// likely; a bare reach → tentative).
fn record_findings(
    engine: &Arc<Engine>,
    actor: &Origin,
    job_id: i64,
    base: &oxytalon_crawl::Url,
    findings: Vec<DomFinding>,
    doc_flow: Option<i64>,
    done: &mut Tally,
) {
    let Some(flow_id) = doc_flow else {
        return;
    };
    let path = if base.path.is_empty() {
        "/"
    } else {
        &base.path
    };
    for f in &findings {
        let src = source_label(f.source, &f.source_name);
        let g = grade(f, &src);
        match g.tier {
            "confirmed" => done.confirmed += 1,
            "likely" => done.likely += 1,
            _ => done.tentative += 1,
        }
        if done.findings.len() < SUMMARY_FINDINGS {
            done.findings.push(json!({
                "class": f.class.check_id(),
                "url": f.url,
                "source": src,
                "sink": f.sink_name,
                "confirmed": f.confirmed,
                "survived": f.survived,
            }));
        }
        let issue = Issue {
            check_id: f.class.check_id().to_string(),
            title: g.title,
            severity: g.severity,
            confidence: g.confidence,
            dedup: Dedup::Path,
            param: Some(format!("{src}:{}", f.sink_name)),
            description: g.description,
            remediation: g.remediation,
            evidence: Evidence {
                flow_id: Some(flow_id),
                location: Location::ResponseBody,
                start: None,
                end: None,
                excerpt: format!(
                    "{} <- {src}: {}",
                    f.sink_name,
                    f.value.chars().take(200).collect::<String>()
                ),
            },
            taxonomy: Taxonomy {
                zap_alert: None,
                cwe: Some(g.cwe),
                wasc: g.wasc,
                references: vec![g.reference.to_string()],
            },
        };
        let flow = FindingFlow {
            id: flow_id,
            scheme: base.scheme,
            host: &base.host,
            port: base.port,
            path,
            started_ms: now_ms(),
        };
        let payload = Some(format!("{src} -> {}", f.sink_name));
        let recorded = engine.store().record_dom_issues(
            &flow,
            std::slice::from_ref(&issue),
            std::slice::from_ref(&payload),
            actor,
        );
        match recorded {
            Ok(rec) => {
                done.recorded += 1;
                if let Some(r) = rec.first() {
                    crate::scan_verify::note_verification(
                        engine,
                        r.finding_id,
                        actor,
                        Some(job_id),
                        "dom-marker",
                        g.outcome,
                        &[flow_id],
                        &g.note,
                    );
                }
            }
            Err(e) => tracing::warn!("DOM scan: could not record a finding: {e}"),
        }
    }
}

fn source_label(source: Source, name: &str) -> String {
    if name.is_empty() {
        format!("{source:?}")
    } else {
        format!("{source:?}:{name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_request_that_never_ended_does_not_hold_up_the_next_page() {
        let net = Mutex::new(Net::default());
        net.lock()
            .unwrap()
            .started("lost", "before", true, Instant::now());
        let quiet = Duration::from_millis(50);
        let timeout = Duration::from_secs(20);

        let started = Instant::now();
        net.lock().unwrap().new_page(started);
        settle(&net, started, quiet, timeout).await;
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_page_that_leaves_takes_its_requests_along() {
        let mut net = Net::default();
        let now = Instant::now();
        net.started("first", "first", true, now);
        net.shows(&json!({"id": "main", "loaderId": "first", "url": "http://a.test/"}));
        assert_eq!(net.busy(), 1);
        // The page sends itself elsewhere, and only then asks for its icon.
        net.started("second", "second", true, now);
        net.started("icon", "first", true, now);
        // A frame in the page changes nothing for the page's own requests.
        net.shows(
            &json!({"id": "sub", "parentId": "main", "loaderId": "sub", "url": "http://a.test/f"}),
        );
        assert_eq!(net.busy(), 3);
        net.shows(&json!({"id": "main", "loaderId": "second", "url": "http://a.test/b"}));
        assert_eq!(net.busy(), 1);
        assert!(net.inflight.contains_key("second"));
    }

    #[test]
    fn plants_build_the_seeded_url() {
        let base = oxytalon_crawl::Url::parse("https://app.test/p?a=1").unwrap();
        let plants = vec![
            Plant {
                source: Source::Fragment,
                name: String::new(),
                value: "<oxy-proof></oxy-proof>".into(),
                raw: false,
            },
            Plant {
                source: Source::Query,
                name: "a".into(),
                value: "<b>".into(),
                raw: false,
            },
        ];
        let (url, name) = apply_plants(&base, &plants);
        assert!(url.starts_with("https://app.test/p?a=%3Cb%3E#"));
        assert!(url.ends_with("#%3Coxy-proof%3E%3C%2Foxy-proof%3E"));
        assert!(name.is_empty(), "no window.name plant");
    }

    #[test]
    fn a_raw_plant_keeps_the_payload_structure() {
        let base = oxytalon_crawl::Url::parse("https://app.test/p?a=1").unwrap();
        // A prototype-pollution payload is planted raw into the query and the
        // fragment, so its brackets and dots survive for the page's gadget.
        let (url, _) = apply_plants(
            &base,
            &[
                Plant {
                    source: Source::Query,
                    name: String::new(),
                    value: "__proto__[oxsrcp1]=oxsrcp1".into(),
                    raw: true,
                },
                Plant {
                    source: Source::Fragment,
                    name: String::new(),
                    value: "constructor[prototype][oxsrcp2]=oxsrcp2".into(),
                    raw: true,
                },
            ],
        );
        assert!(
            url.contains("?a=1&__proto__[oxsrcp1]=oxsrcp1"),
            "raw query segment appended unencoded: {url}"
        );
        assert!(
            url.ends_with("#constructor[prototype][oxsrcp2]=oxsrcp2"),
            "raw fragment unencoded: {url}"
        );
    }

    #[test]
    fn window_name_plant_is_raw_and_resets() {
        let base = oxytalon_crawl::Url::parse("https://app.test/").unwrap();
        let plants = vec![Plant {
            source: Source::WindowName,
            name: String::new(),
            value: "oxsrc1".into(),
            raw: false,
        }];
        let (url, name) = apply_plants(&base, &plants);
        assert_eq!(url, "https://app.test/");
        assert_eq!(name, "oxsrc1");
        // A probe with no window.name plant resets it to empty.
        let (_, empty) = apply_plants(&base, &[]);
        assert!(empty.is_empty());
    }

    #[test]
    fn sources_cover_fragment_query_path_and_window_name() {
        let base = oxytalon_crawl::Url::parse("https://app.test/p?a=1&b=2").unwrap();
        let mut n = 0u64;
        let mut next = || {
            n += 1;
            format!("oxsrc{n:x}")
        };
        let s = sources_for(&base, &mut next);
        let kinds: Vec<_> = s.iter().map(|x| x.source).collect();
        assert!(kinds.contains(&Source::Fragment));
        assert!(kinds.contains(&Source::WindowName));
        assert!(kinds.contains(&Source::Path));
        assert_eq!(s.iter().filter(|x| x.source == Source::Query).count(), 2);
        // Every tracer is distinct and carries the prefix.
        let mut seen = std::collections::HashSet::new();
        for x in &s {
            assert!(x.tracer.starts_with(oxytalon_dom::TRACER_PREFIX));
            assert!(seen.insert(x.tracer.clone()));
        }
    }

    #[test]
    fn html_heads_are_recognised() {
        assert!(head_is_html(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
        ));
        assert!(head_is_html(
            b"HTTP/1.1 200 OK\r\ncontent-type: application/xhtml+xml\r\n\r\n"
        ));
        assert!(!head_is_html(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
        ));
    }

    #[test]
    fn result_urls_are_whole_once() {
        assert_eq!(
            result_url("http", "127.0.0.1", 8765, "http://127.0.0.1:8765/a"),
            "http://127.0.0.1:8765/a"
        );
        assert_eq!(
            result_url("https", "app.test", 443, "/x"),
            "https://app.test/x"
        );
    }
}
