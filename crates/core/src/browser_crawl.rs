//! The browser crawl job: a headless browser in the daemon, driven over the
//! DevTools pipe ([`oxytalon_cdp`]) by the SPA crawl logic
//! ([`oxytalon_crawl::spa`]), one action at a time.
//!
//! **Every request the browser makes goes through a private proxy
//! listener** that this job starts on `127.0.0.1:0` for itself alone. The
//! listener uses the engine's connector, so scope is checked on the
//! resolved address as everywhere else (a refused request is recorded and
//! counted, never sent). Its only stage, the crawl gate, enforces the job's
//! request budget (`max_requests`: once used up, requests are dropped and
//! the crawl stops) and rate, and applies the session profile (jar cookies,
//! headers, placeholders) when the crawl runs as one. Each exchange is
//! recorded as a flow with the job's actor as origin, component `crawler`,
//! and as test the action that caused it: since the crawler runs one action
//! and waits for the network to go quiet before the next, that label is
//! exact.
//!
//! **Logging in again mid-crawl.** With a session profile, the crawl
//! keeps it logged in: when a response the listener records meets one of
//! the profile's on-match macro conditions (a 401, a "Please log in"
//! page), the macro runs and the action is run once more; a response with
//! one of an OAuth 2 credential's `refresh_on` statuses renews the token
//! and runs the action again; the profile's session check runs before
//! every `every`-th action (with its login macro when it says logged out);
//! and an OAuth 2 token that expires soon is renewed between actions. These
//! requests go straight through the connector (scope-checked, recorded as
//! the profile's flows), count against the crawl's request budget, and at
//! most [`MAX_RELOGINS`] times per crawl.
//!
//! A crawl is a Send-class job (audited `browser_crawl.start`, approval for
//! agents with the request cap as cost). The **do-not-click list** is a
//! project setting (`crawl.browser.do_not_click`, person-only, audited
//! `crawl.browser.do_not_click.set`) applied to every browser crawl.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use oxytalon_cdp::{Event, Events, Headless, HeadlessOptions, Network, Page};
use oxytalon_crawl::spa::{self, Action, FillValue, Kind, Next, Outcome, Snapshot, Spa};
pub use oxytalon_crawl::spa::{DoNotClick, FormValue};
use oxytalon_model::{Error, ErrorCode, HookEvent, NewFlow, Origin, Scheme};
use oxytalon_proxy::{
    BoxFuture, Direction, Interest, Message, Outcome as StageOutcome, Stage, Verdict,
};
use oxytalon_proxy::{FlowSink, Pipeline, Proxy, ProxyConfig};
use oxytalon_replay::{SendOptions, Target};
use oxytalon_store::{FlowSource, JobRecord, JobResult, now_ms};
use serde_json::{Value, json};
use tokio::sync::oneshot;

pub use oxytalon_crawl::spa::DEFAULT_WORDS as DEFAULT_DO_NOT_CLICK;

use crate::Engine;
use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::session::{ReloginSignal, SessionSel, SessionUse};

/// The module that owns browser crawls.
pub const MODULE: &str = "crawl.browser";
/// The component the crawl's flows are tagged with.
pub const COMPONENT: &str = "crawler";
/// The project's do-not-click list.
pub const SETTING_DO_NOT_CLICK: &str = "crawl.browser.do_not_click";
/// Upper bound on a crawl's request budget.
pub const MAX_REQUESTS: u64 = 100_000;
/// Default request budget.
pub const DEFAULT_MAX_REQUESTS: u64 = 2_000;
/// Default rate (requests per second through the crawl's listener).
pub const DEFAULT_RATE: f64 = 10.0;
/// States, endpoints, skips and failures listed in the job summary at most.
const SUMMARY_STATES: usize = 500;
const SUMMARY_ENDPOINTS: usize = 2_000;
const SUMMARY_SKIPPED: usize = 200;
/// The isolated world the crawler's scripts run in: the page cannot see
/// or change them.
const WORLD: &str = "oxytalon-crawler";
/// Times a crawl logs its profile in again at most.
pub const MAX_RELOGINS: u64 = 20;
/// Notes about logging in again kept in the summary.
const SUMMARY_RELOGIN_NOTES: usize = 50;

/// What to crawl and how.
#[derive(Debug, Clone)]
pub struct BrowserCrawlSpec {
    /// Absolute http(s) seed URLs.
    pub seeds: Vec<String>,
    pub max_states: usize,
    pub max_depth: u32,
    pub max_actions_per_state: usize,
    pub same_host: bool,
    pub extra_hosts: Vec<String>,
    pub fill_forms: bool,
    /// Submit POST forms too (GET forms always are, when `fill_forms`).
    pub submit_posts: bool,
    /// Values for form fields by name (or type), before the built-in guesses.
    pub form_values: Vec<FormValue>,
    /// Requests the browser may make, all actions together.
    pub max_requests: u64,
    /// Requests per second.
    pub rate: f64,
    /// Longest one action may take before the crawler moves on.
    pub action_timeout_ms: u64,
    /// The network counts as quiet after this long without a request.
    pub quiet_ms: u64,
    /// Stop after this long (0: no limit).
    pub max_duration_ms: u64,
    /// Crawl logged in with this session profile.
    pub session: Option<SessionSel>,
    /// When the crawl runs out of actions, visit the routes and endpoints
    /// JS Miner found in the crawl's scripts (plain GET targets on its own
    /// hosts) as extra seeds. Needs the `jsminer` module.
    pub js_seeds: bool,
    /// Load images, fonts and media. Off by default: they cost requests
    /// and rarely lead anywhere.
    pub load_assets: bool,
}

impl Default for BrowserCrawlSpec {
    fn default() -> Self {
        let o = spa::Options::default();
        BrowserCrawlSpec {
            seeds: Vec::new(),
            max_states: o.max_states,
            max_depth: o.max_depth,
            max_actions_per_state: o.max_actions_per_state,
            same_host: true,
            extra_hosts: Vec::new(),
            fill_forms: true,
            submit_posts: false,
            form_values: Vec::new(),
            max_requests: DEFAULT_MAX_REQUESTS,
            rate: DEFAULT_RATE,
            action_timeout_ms: 15_000,
            quiet_ms: 500,
            max_duration_ms: 0,
            session: None,
            js_seeds: false,
            load_assets: false,
        }
    }
}

impl BrowserCrawlSpec {
    /// The request cap, as the budget counts it.
    pub fn max_requests(&self) -> u64 {
        self.max_requests.clamp(1, MAX_REQUESTS)
    }

    /// Check the spec; the valid seeds.
    pub fn validate(&self) -> Result<Vec<String>, Error> {
        let seeds: Vec<String> = self
            .seeds
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| oxytalon_crawl::Url::parse(s).is_some())
            .collect();
        if seeds.is_empty() {
            return Err(Error::invalid(
                "give at least one absolute http(s) seed URL to crawl",
            ));
        }
        if seeds.len() != self.seeds.len() {
            return Err(Error::invalid("every seed must be an absolute http(s) URL"));
        }
        if self.max_depth > 20 {
            return Err(Error::invalid("the browser crawl depth must be 20 or less"));
        }
        if !(self.rate > 0.0 && self.rate <= 1000.0) {
            return Err(Error::invalid(
                "the crawl rate must be between 0 and 1000/s",
            ));
        }
        if self.max_requests > MAX_REQUESTS {
            return Err(Error::invalid(format!(
                "a browser crawl makes at most {MAX_REQUESTS} requests"
            )));
        }
        if !(100..=120_000).contains(&self.action_timeout_ms) {
            return Err(Error::invalid(
                "action_timeout_ms must be between 100 and 120000",
            ));
        }
        if !(50..=10_000).contains(&self.quiet_ms) {
            return Err(Error::invalid("quiet_ms must be between 50 and 10000"));
        }
        if self.form_values.len() > 200 {
            return Err(Error::invalid("at most 200 form values"));
        }
        Ok(seeds)
    }

    fn options(&self, do_not_click: DoNotClick) -> spa::Options {
        spa::Options {
            max_states: self.max_states,
            max_depth: self.max_depth,
            max_actions_per_state: self.max_actions_per_state,
            max_tasks: spa::MAX_TASKS,
            same_host: self.same_host,
            extra_hosts: self
                .extra_hosts
                .iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty())
                .collect(),
            fill_forms: self.fill_forms,
            submit_posts: self.submit_posts,
            form_values: self
                .form_values
                .iter()
                .map(|v| FormValue {
                    name: v.name.trim().to_lowercase(),
                    value: v.value.clone(),
                })
                .collect(),
            do_not_click,
        }
    }

    fn config(&self, do_not_click: &DoNotClick) -> Value {
        json!({
            "seeds": self.seeds,
            "max_states": self.max_states.clamp(1, spa::MAX_STATES),
            "max_depth": self.max_depth,
            "max_actions_per_state": self.max_actions_per_state,
            "same_host": self.same_host,
            "extra_hosts": self.extra_hosts,
            "fill_forms": self.fill_forms,
            "submit_posts": self.submit_posts,
            "form_values": self.form_values.iter().map(|v| &v.name).collect::<Vec<_>>(),
            "max_requests": self.max_requests(),
            "rate_per_s": self.rate,
            "action_timeout_ms": self.action_timeout_ms,
            "quiet_ms": self.quiet_ms,
            "max_duration_ms": self.max_duration_ms,
            "session": self.session.as_ref().map(|s| &s.profile),
            "js_seeds": self.js_seeds,
            "load_assets": self.load_assets,
            "do_not_click": do_not_click.words.len(),
        })
    }
}

impl Engine {
    /// The project's do-not-click list (the defaults when never set).
    pub fn browser_crawl_do_not_click(&self) -> Result<DoNotClick, Error> {
        match self.store().setting(SETTING_DO_NOT_CLICK)? {
            Some(v) => serde_json::from_value(v)
                .map_err(|e| Error::internal(format!("{SETTING_DO_NOT_CLICK}: {e}"))),
            None => Ok(DoNotClick::default()),
        }
    }

    /// Replace the do-not-click list (`None`: back to the defaults).
    /// Person-only: it is a safety setting. Audited
    /// `crawl.browser.do_not_click.set`.
    pub fn set_browser_crawl_do_not_click(
        &self,
        actor: &Origin,
        list: Option<DoNotClick>,
    ) -> Result<DoNotClick, Error> {
        crate::agent::human_only(actor, "change the browser crawler's do-not-click list")?;
        let reset = list.is_none();
        let list = list.unwrap_or_default().normalized()?;
        let value = serde_json::to_value(&list).map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            SETTING_DO_NOT_CLICK,
            &value,
            "crawl.browser.do_not_click.set",
            &json!({ "words": list.words, "reset": reset }),
        )?;
        Ok(list)
    }

    /// What [`Self::start_browser_crawl`] would start, without starting a
    /// browser or sending anything: id 0, state `preview`.
    pub fn preview_browser_crawl(
        &self,
        actor: &Origin,
        spec: &BrowserCrawlSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module(MODULE)?;
        let seeds = spec.validate()?;
        if spec.js_seeds {
            self.require_module(crate::jsminer::MODULE)?;
        }
        let dnc = self.browser_crawl_do_not_click()?;
        let browser = oxytalon_cdp::find(None).map(|b| b.name);
        let message = format!(
            "browser crawl of {} seed(s) ({}), depth {}, up to {} states and {} requests at {}/s{}{}{}; {} do-not-click words; browser: {}",
            seeds.len(),
            if spec.same_host {
                "same host only"
            } else {
                "any host in scope"
            },
            spec.max_depth,
            spec.max_states.clamp(1, spa::MAX_STATES),
            spec.max_requests(),
            spec.rate,
            if spec.submit_posts {
                ", submitting POST forms"
            } else if spec.fill_forms {
                ", submitting GET forms"
            } else {
                ""
            },
            spec.session
                .as_ref()
                .map(|s| format!(", as session profile {}", s.profile))
                .unwrap_or_default(),
            if spec.js_seeds {
                ", then JS Miner's endpoints as seeds"
            } else {
                ""
            },
            dnc.words.len(),
            browser.unwrap_or_else(|e| format!("none found ({})", e.message)),
        );
        Ok(JobRecord {
            id: 0,
            kind: "browser_crawl".into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: seeds[0].clone(),
            request_len: 0,
            request: Vec::new(),
            config: spec.config(&dnc),
            total: spec.max_states.clamp(1, spa::MAX_STATES) as u64,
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

    /// Start a browser crawl now, as `actor` (agents come through
    /// [`Engine::perform`]).
    pub fn start_browser_crawl(
        self: &Arc<Self>,
        actor: &Origin,
        spec: BrowserCrawlSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module(MODULE)?;
        let seeds = spec.validate()?;
        if spec.js_seeds {
            self.require_module(crate::jsminer::MODULE)?;
        }
        let browser = oxytalon_cdp::find(None).map_err(|e| {
            Error::new(
                ErrorCode::NotFound,
                format!(
                    "the browser crawler needs Chrome, Chromium, Edge or Brave on the daemon's host: {}",
                    e.message
                ),
            )
        })?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let dnc = self.browser_crawl_do_not_click()?;
        let target = format!(
            "{}{}",
            seeds[0],
            if seeds.len() > 1 {
                format!(" (+{} more)", seeds.len() - 1)
            } else {
                String::new()
            },
        );
        let config = spec.config(&dnc);
        let mut audit = config.clone();
        audit["browser"] = json!(browser.name);
        let job = self.store().create_job(
            actor,
            "browser_crawl",
            &target,
            &[],
            &config,
            spec.max_states.clamp(1, spa::MAX_STATES) as u64,
            "browser_crawl.start",
            &audit,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, "browser_crawl", &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run(engine, id, spec, dnc, browser, session, live, rx).await;
        });
        Ok(job)
    }
}

/// What the gate and the sink share with the crawl loop.
struct Shared {
    engine: Weak<Engine>,
    job: i64,
    actor: Origin,
    session: Option<Arc<SessionUse>>,
    budget: u64,
    interval: Duration,
    next_slot: Mutex<Instant>,
    /// Requests let through.
    used: AtomicU64,
    /// Requests dropped because the budget was used up.
    over: AtomicU64,
    refused: AtomicU64,
    errors: AtomicU64,
    /// Seeds JS Miner's endpoints added.
    js_seeds: AtomicU64,
    seq: AtomicU64,
    stopped: AtomicBool,
    /// The action now running and the state it started from.
    current: Mutex<(String, Option<u32>)>,
    /// What the listener saw that says the profile was logged out.
    logged_out: Mutex<ReloginSignal>,
    /// Times the profile logged in again, and attempts that failed.
    relogins: AtomicU64,
    relogin_failures: AtomicU64,
    /// Requests logging in again took (also counted in `used`).
    relogin_requests: AtomicU64,
    relogin_notes: Mutex<Vec<String>>,
}

impl Shared {
    /// Take (and clear) what says the profile was logged out.
    fn take_logged_out(&self) -> ReloginSignal {
        std::mem::take(&mut *self.logged_out.lock().unwrap_or_else(|p| p.into_inner()))
    }

    fn relogin_note(&self, note: String) {
        let mut n = self.relogin_notes.lock().unwrap_or_else(|p| p.into_inner());
        if n.len() < SUMMARY_RELOGIN_NOTES {
            n.push(note);
        }
    }

    /// Whether a response says the profile was logged out: an on-match
    /// macro's condition, or an OAuth 2 credential's `refresh_on` status.
    fn watch_response(&self, engine: &Engine, flow: &NewFlow) {
        let (Some(u), Some(resp)) = (&self.session, &flow.response) else {
            return;
        };
        let config = &u.compiled().config;
        let token_refused = match (&config.credential, flow.status) {
            (Some(c @ oxytalon_session::Credential::Oauth2(_)), Some(s)) => {
                c.refresh_on().contains(&s)
            }
            _ => false,
        };
        let has_match = config
            .macros
            .iter()
            .any(|m| matches!(m.trigger, crate::session::Trigger::OnMatch { .. }));
        let macro_index = if has_match {
            let decoded = oxytalon_http::decode_message(
                &resp.head,
                &resp.body,
                resp.body_truncated,
                &engine.decode_limits(),
            );
            u.compiled()
                .retry_macro(flow.status, &resp.head, &decoded.body)
        } else {
            None
        };
        if macro_index.is_none() && !token_refused {
            return;
        }
        let mut s = self.logged_out.lock().unwrap_or_else(|p| p.into_inner());
        if s.macro_index.is_none() {
            s.macro_index = macro_index;
        }
        s.token_refused |= token_refused;
    }

    fn current(&self) -> (String, Option<u32>) {
        self.current
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

/// The crawl listener's one stage: stop, budget, rate, session.
struct Gate(Arc<Shared>);

fn gate_note(action: &str, detail: String) -> Option<HookEvent> {
    Some(HookEvent {
        stage: "crawler".into(),
        action: action.into(),
        direction: "request".into(),
        actor: None,
        detail: Some(detail),
    })
}

impl Stage for Gate {
    fn name(&self) -> &'static str {
        "crawler"
    }

    fn interest(&self, msg: &Message) -> Interest {
        match (msg.direction, &self.0.session) {
            (Direction::Response, _) => Interest::None,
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
            event: gate_note("dropped", reason.to_string()),
        };
        if msg.direction != Direction::Request {
            return Box::pin(async { Verdict::pass() });
        }
        if g.stopped.load(Ordering::SeqCst) {
            return Box::pin(async move { drop("the browser crawl has stopped") });
        }
        if g.used.fetch_add(1, Ordering::SeqCst) >= g.budget {
            g.used.fetch_sub(1, Ordering::SeqCst);
            g.over.fetch_add(1, Ordering::SeqCst);
            return Box::pin(async move { drop("the browser crawl's request budget is used up") });
        }
        // The session profile: cookies from its jar, headers, placeholders.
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
                            event: Some(HookEvent {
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

/// Records what the crawl listener captured, as the job's flows.
struct Sink(Arc<Shared>);

impl FlowSink for Sink {
    fn record(&self, mut flow: NewFlow, _label: Option<String>) {
        let shared = self.0.clone();
        let Some(engine) = shared.engine.upgrade() else {
            return;
        };
        let (label, state) = shared.current();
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
        // Before the crawl loop reads it: the action's network is not
        // quiet until this response is in.
        shared.watch_response(&engine, &flow);
        tokio::task::spawn_blocking(move || {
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
                    tracing::warn!(job = shared.job, error = %e.message, "browser crawl flow not stored");
                    return;
                }
            };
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
                extra: Some(json!({ "method": method, "url": url, "state": state })),
                outcome: None,
            });
        });
    }
}

/// Longest wait for JS Miner before reading its endpoints.
const JS_MINE_WAIT: Duration = Duration::from_secs(30);
/// Rounds of JS Miner seeds at most (each can bring scripts with more).
const JS_SEED_PASSES: u32 = 3;
/// Endpoints read from JS Miner per host and round.
const JS_ITEMS_PER_HOST: usize = 2_000;
/// Seeds added per round at most.
const JS_SEEDS_PER_PASS: usize = 500;

/// URL patterns of images, fonts and media, blocked unless `load_assets`.
fn blocked_assets() -> Vec<String> {
    [
        "png", "jpg", "jpeg", "gif", "webp", "avif", "svg", "ico", "bmp", "woff", "woff2", "ttf",
        "otf", "eot", "mp4", "webm", "ogg", "mp3", "wav", "m4a", "mov",
    ]
    .iter()
    .flat_map(|x| [format!("*.{x}"), format!("*.{x}?*")])
    .collect()
}

/// Queue the endpoints JS Miner found on the crawl's hosts as seeds; how
/// many were new.
fn add_js_seeds(engine: &Engine, spec: &BrowserCrawlSpec, spa: &mut Spa) -> usize {
    // The seeds' origins; extra hosts with the first seed's scheme.
    let seeds: Vec<_> = spec
        .seeds
        .iter()
        .filter_map(|s| oxytalon_crawl::Url::parse(s))
        .collect();
    let scheme = seeds.first().map_or("https", |u| u.scheme.as_str());
    let origins: Vec<String> = seeds
        .iter()
        .map(|u| format!("{}://{}", u.scheme.as_str(), u.authority()))
        .chain(spec.extra_hosts.iter().map(|h| format!("{scheme}://{h}")))
        .collect();
    let mut found = Vec::new();
    for host in spa.hosts() {
        let items = match engine.js_items(&oxytalon_store::JsItemQuery {
            kind: Some("endpoint"),
            host: Some(&host),
            limit: JS_ITEMS_PER_HOST,
            ..Default::default()
        }) {
            Ok(items) => items,
            Err(e) => {
                tracing::warn!(error = %e.message, "browser crawl: JS Miner endpoints not read");
                return 0;
            }
        };
        found.extend(items.into_iter().map(|i| {
            let method = serde_json::from_str::<Value>(&i.extra)
                .ok()
                .and_then(|x| x["method"].as_str().map(str::to_string));
            spa::JsEndpoint {
                value: i.value,
                method,
                host: i.host,
            }
        }));
    }
    spa::seed_urls(&found, &origins, JS_SEEDS_PER_PASS)
        .iter()
        .filter(|u| spa.add_seed(u))
        .count()
}

/// A captured request's URL: a plain-HTTP request through the listener
/// carries the absolute form already; one inside a tunnel the origin form.
fn result_url(scheme: &str, host: &str, port: u16, target: &str) -> String {
    let lower = target.get(..8).unwrap_or(target).to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return target.to_string();
    }
    // A tunnel request (CONNECT, authority form `host:port`) names no path.
    let path = if target.starts_with('/') { target } else { "" };
    let default = matches!((scheme, port), ("http", 80) | ("https", 443));
    if default {
        format!("{scheme}://{host}{path}")
    } else {
        format!("{scheme}://{host}:{port}{path}")
    }
}

/// What the browser's network is doing, from the DevTools events.
#[derive(Default)]
struct Net {
    /// Requests in flight by id: whether they count for quiet (long-lived
    /// streams do not), and the loader of the document that made them.
    inflight: HashMap<String, (bool, String)>,
    last: Option<Instant>,
    /// Requests seen since the last `take`: method, URL, kind, initiator.
    seen: Vec<(String, String, Kind, Option<String>)>,
}

impl Net {
    fn busy(&self) -> usize {
        self.inflight.values().filter(|(c, _)| *c).count()
    }

    /// A frame shows another document. When it is the page itself, requests of
    /// the page it left are gone too: the browser does not always say how those
    /// ended, and one that stayed would hold up every later action.
    fn shows(&mut self, frame: &Value) {
        if frame["parentId"].is_null() {
            let loader = frame["loaderId"].as_str().unwrap_or("");
            self.inflight.retain(|_, (_, of)| of == loader);
        }
    }
}

fn pump(page: Page, mut events: Events, net: Arc<Mutex<Net>>) {
    tokio::spawn(async move {
        while let Some(Event { method, params, .. }) = events.recv().await {
            match method.as_str() {
                "Network.requestWillBeSent" => {
                    let id = params["requestId"].as_str().unwrap_or("").to_string();
                    let loader = params["loaderId"].as_str().unwrap_or("").to_string();
                    let ty = params["type"].as_str().unwrap_or("Other");
                    let kind = Kind::from_cdp(ty);
                    let counts = !matches!(kind, Kind::EventSource | Kind::WebSocket);
                    let url = params["request"]["url"].as_str().unwrap_or("").to_string();
                    let initiator = params["initiator"]["url"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .or_else(|| {
                            params["initiator"]["stack"]["callFrames"][0]["url"]
                                .as_str()
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                        });
                    let mut n = net.lock().unwrap_or_else(|p| p.into_inner());
                    n.last = Some(Instant::now());
                    if url.starts_with("http://") || url.starts_with("https://") {
                        n.seen.push((
                            params["request"]["method"]
                                .as_str()
                                .unwrap_or("GET")
                                .to_string(),
                            url,
                            kind,
                            initiator,
                        ));
                        if n.seen.len() > 10_000 {
                            n.seen.remove(0);
                        }
                    }
                    n.inflight.insert(id, (counts, loader));
                }
                "Page.frameNavigated" => {
                    net.lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .shows(&params["frame"]);
                }
                "Network.loadingFinished" | "Network.loadingFailed" => {
                    let id = params["requestId"].as_str().unwrap_or("");
                    let mut n = net.lock().unwrap_or_else(|p| p.into_inner());
                    n.last = Some(Instant::now());
                    n.inflight.remove(id);
                }
                "Network.webSocketCreated" => {
                    let url = params["url"].as_str().unwrap_or("").to_string();
                    let mut n = net.lock().unwrap_or_else(|p| p.into_inner());
                    n.seen.push((
                        "GET".into(),
                        url.replacen("ws", "http", 1),
                        Kind::WebSocket,
                        None,
                    ));
                }
                "Page.javascriptDialogOpening" => {
                    // An alert or confirm would block the page: dismiss it.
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

/// Run `expression` in the crawler's isolated world of the main frame.
async fn eval(page: &Page, expression: &str, timeout: Duration) -> Result<Value, String> {
    let tree = page
        .call("Page.getFrameTree", json!({}))
        .await
        .map_err(|e| e.to_string())?;
    let frame = tree["frameTree"]["frame"]["id"].clone();
    let world = page
        .call(
            "Page.createIsolatedWorld",
            json!({ "frameId": frame, "worldName": WORLD }),
        )
        .await
        .map_err(|e| e.to_string())?;
    let r = page
        .call_timeout(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "contextId": world["executionContextId"],
                "returnByValue": true,
                "awaitPromise": true,
            }),
            timeout,
        )
        .await
        .map_err(|e| e.to_string())?;
    if let Some(ex) = r.get("exceptionDetails") {
        return Err(ex["exception"]["description"]
            .as_str()
            .or_else(|| ex["text"].as_str())
            .unwrap_or("script error")
            .to_string());
    }
    Ok(r["result"].get("value").cloned().unwrap_or(Value::Null))
}

/// Do one step in the page.
async fn act(page: &Page, a: &Action, timeout: Duration) -> Result<(), String> {
    match a {
        Action::Navigate { url } => {
            // A fresh document, so a path always replays from its start.
            page.navigate("about:blank")
                .await
                .map_err(|e| e.to_string())?;
            let r = page.navigate(url).await.map_err(|e| e.to_string())?;
            if let Some(err) = r["errorText"].as_str().filter(|e| !e.is_empty()) {
                return Err(format!("navigation failed: {err}"));
            }
            Ok(())
        }
        Action::Click { selector, .. } => {
            let js = format!(
                "(() => {{ const e = document.querySelector({}); if (!e) return false; \
                 if (e.scrollIntoView) e.scrollIntoView({{block: 'center'}}); e.click(); return true; }})()",
                json!(selector)
            );
            match eval(page, &js, timeout).await? {
                Value::Bool(true) => Ok(()),
                _ => Err(format!("{selector} is not on the page")),
            }
        }
        Action::Submit {
            form,
            fills,
            button,
        } => {
            for f in fills {
                let set = match &f.value {
                    FillValue::Text(t) | FillValue::Select(t) => format!(
                        "const proto = Object.getPrototypeOf(e); \
                         const d = Object.getOwnPropertyDescriptor(proto, 'value'); \
                         if (d && d.set) d.set.call(e, {v}); else e.value = {v};",
                        v = json!(t)
                    ),
                    FillValue::Check => "e.checked = true;".to_string(),
                };
                let js = format!(
                    "(() => {{ const e = document.querySelector({}); if (!e) return false; {set} \
                     e.dispatchEvent(new Event('input', {{bubbles: true}})); \
                     e.dispatchEvent(new Event('change', {{bubbles: true}})); return true; }})()",
                    json!(f.selector)
                );
                eval(page, &js, timeout).await?;
            }
            let js = format!(
                "(() => {{ const f = document.querySelector({}); if (!f) return false; \
                 const b = {} ? document.querySelector({}) : null; \
                 if (b) b.click(); else if (f.requestSubmit) f.requestSubmit(); else f.submit(); return true; }})()",
                json!(form),
                button.is_some(),
                json!(button.clone().unwrap_or_default())
            );
            match eval(page, &js, timeout).await? {
                Value::Bool(true) => Ok(()),
                _ => Err(format!("form {form} is not on the page")),
            }
        }
    }
}

/// Run a task's path from its start, then read the page.
async fn reach(
    page: &Page,
    net: &Mutex<Net>,
    path: &[Action],
    quiet: Duration,
    timeout: Duration,
) -> Result<Snapshot, String> {
    for a in path {
        let started = Instant::now();
        {
            let mut n = net.lock().unwrap_or_else(|p| p.into_inner());
            n.last = Some(started);
        }
        match tokio::time::timeout(timeout, act(page, a, timeout)).await {
            Ok(r) => r?,
            Err(_) => return Err(format!("{} took longer than {timeout:?}", a.label())),
        }
        settle(net, started, quiet, timeout).await;
    }
    let v = eval(page, spa::COLLECTOR_JS, timeout).await?;
    serde_json::from_value(v).map_err(|e| format!("collector: {e}"))
}

fn summary(spa: &Spa, sh: &Shared, browser: &str) -> Value {
    let r = spa.report();
    let endpoints: Vec<_> = r.endpoints.iter().take(SUMMARY_ENDPOINTS).collect();
    let dynamic = r.endpoints.iter().filter(|e| e.dynamic).count();
    json!({
        "browser": browser,
        "states": r.states.len(),
        "endpoints": r.endpoints.len(),
        "dynamic_endpoints": dynamic,
        "requests": sh.used.load(Ordering::SeqCst),
        "budget": sh.budget,
        "over_budget": sh.over.load(Ordering::SeqCst),
        "refused": sh.refused.load(Ordering::SeqCst),
        "js_seeds": sh.js_seeds.load(Ordering::SeqCst),
        "relogins": sh.relogins.load(Ordering::SeqCst),
        "relogin_failures": sh.relogin_failures.load(Ordering::SeqCst),
        "relogin_requests": sh.relogin_requests.load(Ordering::SeqCst),
        "relogin_notes": sh.relogin_notes.lock().unwrap_or_else(|p| p.into_inner()).clone(),
        "actions_run": r.tasks_run,
        "actions_left": r.left,
        "actions_failed": r.failed_total,
        "skipped": r.skipped_total,
        "off_host": r.off_host,
        "capped": r.capped,
        "stopped": r.stopped,
        "state_list": r.states.iter().take(SUMMARY_STATES).collect::<Vec<_>>(),
        "endpoint_list": endpoints,
        "skipped_list": r.skipped.iter().take(SUMMARY_SKIPPED).collect::<Vec<_>>(),
        "failed_list": r.failed.iter().take(SUMMARY_SKIPPED).collect::<Vec<_>>(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn run(
    engine: Arc<Engine>,
    id: i64,
    spec: BrowserCrawlSpec,
    dnc: DoNotClick,
    browser: oxytalon_cdp::Browser,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    mut ctl: tokio::sync::watch::Receiver<Control>,
) {
    let t = Tracker {
        engine: engine.clone(),
        id,
        kind: "browser_crawl",
        actor: live.actor.to_string(),
        p: std::sync::Mutex::new(oxytalon_store::JobProgress {
            state: "running".into(),
            total: spec.max_states.clamp(1, spa::MAX_STATES) as u64,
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
        session: session.clone(),
        budget: spec.max_requests(),
        interval: Duration::from_secs_f64(1.0 / spec.rate.max(0.001)),
        next_slot: Mutex::new(Instant::now()),
        used: AtomicU64::new(0),
        over: AtomicU64::new(0),
        refused: AtomicU64::new(0),
        errors: AtomicU64::new(0),
        js_seeds: AtomicU64::new(0),
        seq: AtomicU64::new(0),
        stopped: AtomicBool::new(false),
        current: Mutex::new(("start".into(), None)),
        logged_out: Mutex::new(ReloginSignal::default()),
        relogins: AtomicU64::new(0),
        relogin_failures: AtomicU64::new(0),
        relogin_requests: AtomicU64::new(0),
        relogin_notes: Mutex::new(Vec::new()),
    });
    let mut spa = Spa::new(&spec.seeds, spec.options(dnc));
    let result = crawl(
        &engine, &spec, &browser, &shared, &mut spa, &t, &live, &mut ctl,
    )
    .await;
    shared.stopped.store(true, Ordering::SeqCst);
    let (was_cancelled, failure) = match result {
        Ok(c) => (c, None),
        Err(e) => {
            spa.stop(format!("error: {e}"));
            (false, Some(e))
        }
    };
    {
        let mut p = t.lock();
        p.sent = shared.used.load(Ordering::SeqCst);
        p.refused = shared.refused.load(Ordering::SeqCst);
        p.errors = shared.errors.load(Ordering::SeqCst);
        p.summary = Some(summary(&spa, &shared, &browser.name));
    }
    t.finish(&live, was_cancelled, failure);
}

/// The crawl itself; `Ok(true)` when cancelled.
#[allow(clippy::too_many_arguments)]
async fn crawl(
    engine: &Arc<Engine>,
    spec: &BrowserCrawlSpec,
    browser: &oxytalon_cdp::Browser,
    shared: &Arc<Shared>,
    spa: &mut Spa,
    t: &Tracker,
    live: &LiveJob,
    ctl: &mut tokio::sync::watch::Receiver<Control>,
) -> Result<bool, String> {
    // Log in first: the profile's macros that are due, once.
    if let Some(u) = &shared.session {
        let first = oxytalon_crawl::Url::parse(&spec.seeds[0]).ok_or("bad seed")?;
        let target = Target {
            scheme: first.scheme,
            host: first.host.clone(),
            port: first.port,
            sni: None,
            http_version: oxytalon_model::HttpVersion::Http11,
        };
        let opts = SendOptions::new(live.actor.clone());
        let (_, links, _) = engine
            .session_prepare_batch(u, &live.actor, &target, &[], &opts)
            .await
            .map_err(|e| format!("session profile {}: {}", u.name, e.message))?;
        let _ = engine.link_session(&links, None);
    }

    // The crawl's own listener.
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

    let out = drive(engine, spec, browser, addr, leaf, shared, spa, t, live, ctl).await;
    let _ = stop_proxy.send(());
    let _ = serving.await;
    out
}

/// Log the crawl's profile in again (see the module docs); `before` names
/// the action about to run or just run. Returns whether it logged in
/// again. Requests it takes count against the crawl's budget; nothing is
/// tried when the budget has no room for them or the crawl already logged
/// in again [`MAX_RELOGINS`] times.
async fn relogin(
    engine: &Arc<Engine>,
    shared: &Shared,
    live: &LiveJob,
    signal: ReloginSignal,
    before: &str,
) -> bool {
    let Some(u) = &shared.session else {
        return false;
    };
    let wants = signal.macro_index.is_some() || signal.token_refused;
    if wants && shared.relogins.load(Ordering::SeqCst) >= MAX_RELOGINS {
        shared.relogin_note(format!(
            "{before}: logged out again, but the crawl already logged in {MAX_RELOGINS} times"
        ));
        return false;
    }
    let room = shared
        .budget
        .saturating_sub(shared.used.load(Ordering::SeqCst));
    if room < u.compiled().config.relogin_requests() {
        if wants {
            shared.relogin_note(format!(
                "{before}: logged out, but the request budget has no room to log in again"
            ));
        }
        return false;
    }
    let opts = SendOptions::new(live.actor.clone());
    match engine.session_relogin(u, &live.actor, &opts, &signal).await {
        Ok(r) => {
            shared.used.fetch_add(r.requests, Ordering::SeqCst);
            shared
                .relogin_requests
                .fetch_add(r.requests, Ordering::SeqCst);
            if r.relogged {
                shared.relogins.fetch_add(1, Ordering::SeqCst);
            }
            if r.relogged || (wants && !r.notes.is_empty()) {
                shared.relogin_note(format!("{before}: {}", r.notes.join("; ")));
            }
            r.relogged
        }
        Err(e) => {
            shared.relogin_failures.fetch_add(1, Ordering::SeqCst);
            shared.relogin_note(format!("{before}: logging in again failed: {}", e.message));
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn drive(
    engine: &Arc<Engine>,
    spec: &BrowserCrawlSpec,
    browser: &oxytalon_cdp::Browser,
    addr: std::net::SocketAddr,
    leaf: [u8; 32],
    shared: &Arc<Shared>,
    spa: &mut Spa,
    t: &Tracker,
    live: &LiveJob,
    ctl: &mut tokio::sync::watch::Receiver<Control>,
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
            ("Network.enable", json!({})),
            ("Page.setDownloadBehavior", json!({"behavior": "deny"})),
        ] {
            page.call(m, p).await.map_err(|e| format!("{m}: {e}"))?;
        }
        if !spec.load_assets {
            // Best effort: an older browser without it loads them.
            let _ = page
                .call(
                    "Network.setBlockedURLs",
                    json!({ "urls": blocked_assets() }),
                )
                .await;
        }
        let mut js_passes = 0;
        // Actions run, for the session check's `every`.
        let mut actions: u64 = 0;
        let check_every = shared
            .session
            .as_ref()
            .and_then(|u| {
                u.compiled()
                    .config
                    .check
                    .as_ref()
                    .map(|c| u64::from(c.every))
            })
            .unwrap_or(0);
        let oauth = shared.session.as_ref().is_some_and(|u| {
            matches!(
                u.compiled().config.credential,
                Some(oxytalon_session::Credential::Oauth2(_))
            )
        });
        let quiet = Duration::from_millis(spec.quiet_ms);
        let timeout = Duration::from_millis(spec.action_timeout_ms);
        let deadline = (spec.max_duration_ms > 0)
            .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms));
        let mut cancelled_now = false;
        loop {
            if !runnable(ctl, t).await {
                cancelled_now = true;
                break;
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                spa.stop("time limit reached");
                t.request_stop("time limit reached".into());
            }
            if matches!(live.actor, Origin::Agent(_)) && engine.agents_stopped() {
                cancelled_now = true;
                break;
            }
            if shared.used.load(Ordering::SeqCst) >= shared.budget
                || shared.over.load(Ordering::SeqCst) > 0
            {
                spa.stop(format!("request budget of {} reached", shared.budget));
            }
            let task = match spa.step() {
                Next::Run(task) => task,
                Next::Done if spec.js_seeds && js_passes < JS_SEED_PASSES => {
                    js_passes += 1;
                    // Let the passive worker analyse the scripts the last
                    // actions loaded: until its queue is empty (other
                    // traffic can keep it busy, so at most JS_MINE_WAIT).
                    let until = Instant::now() + JS_MINE_WAIT;
                    tokio::select! {
                        _ = async {
                            tokio::time::sleep(quiet).await;
                            while Instant::now() < until
                                && engine.passive_status().is_ok_and(|p| p.queued > 0)
                            {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        } => {}
                        _ = cancelled(ctl.clone()) => { cancelled_now = true; break; }
                    }
                    let added = add_js_seeds(engine, spec, spa);
                    if added == 0 {
                        break;
                    }
                    shared.js_seeds.fetch_add(added as u64, Ordering::SeqCst);
                    continue;
                }
                Next::Done => break,
            };
            *shared.current.lock().unwrap_or_else(|p| p.into_inner()) =
                (task.action.label(), task.parent);
            // Between actions: a due session check, a token about to expire.
            let check_due = check_every > 0 && actions.is_multiple_of(check_every);
            actions += 1;
            if shared.session.is_some() && (check_due || oauth) {
                let signal = ReloginSignal {
                    check: check_due,
                    ..ReloginSignal::default()
                };
                relogin(engine, shared, live, signal, &task.action.label()).await;
            }
            shared.take_logged_out();
            net.lock().unwrap_or_else(|p| p.into_inner()).seen.clear();
            let mut reached = tokio::select! {
                r = reach(&page, &net, &task.path, quiet, timeout) => r,
                _ = cancelled(ctl.clone()) => { cancelled_now = true; break; }
            };
            // Logged out during the action: log in again and run it once
            // more, so the state it reaches is the logged-in one.
            let signal = shared.take_logged_out();
            if (signal.macro_index.is_some() || signal.token_refused)
                && relogin(engine, shared, live, signal, &task.action.label()).await
            {
                shared.take_logged_out();
                net.lock().unwrap_or_else(|p| p.into_inner()).seen.clear();
                reached = tokio::select! {
                    r = reach(&page, &net, &task.path, quiet, timeout) => r,
                    _ = cancelled(ctl.clone()) => { cancelled_now = true; break; }
                };
            }
            if let Err(e) = &reached
                && (e.contains("closed") || e.contains("Closed"))
            {
                return Err(format!("the browser went away: {e}"));
            }
            let rec = spa.record(
                &task,
                match reached {
                    Ok(s) => Outcome::Seen(s),
                    Err(e) => Outcome::Failed(e),
                },
            );
            let seen = std::mem::take(&mut net.lock().unwrap_or_else(|p| p.into_inner()).seen);
            for (m, u, k, init) in seen {
                spa.request(&m, &u, k, rec.state.or(task.parent), init.as_deref());
            }
            {
                let mut p = t.lock();
                p.sent = shared.used.load(Ordering::SeqCst);
                p.refused = shared.refused.load(Ordering::SeqCst);
                p.errors = shared.errors.load(Ordering::SeqCst);
                p.summary = Some(json!({
                    "states": spa.states().len(),
                    "endpoints": spa.endpoints().len(),
                    "actions_run": spa.tasks_run(),
                    "actions_left": spa.left(),
                    "requests": shared.used.load(Ordering::SeqCst),
                }));
            }
            t.flush(false);
        }
        Ok::<bool, String>(cancelled_now)
    }
    .await;
    // Let the last flows reach the sink before the listener stops.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = b.close().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn result_urls_are_whole_once() {
        assert_eq!(
            result_url("http", "127.0.0.1", 8765, "http://127.0.0.1:8765/a?b=1"),
            "http://127.0.0.1:8765/a?b=1"
        );
        assert_eq!(
            result_url("https", "app.test", 443, "/x"),
            "https://app.test/x"
        );
        assert_eq!(
            result_url("http", "app.test", 8080, "/x"),
            "http://app.test:8080/x"
        );
        // The browser's own start-up CONNECTs (refused by scope) are results too.
        assert_eq!(
            result_url(
                "https",
                "accounts.google.com",
                443,
                "accounts.google.com:443"
            ),
            "https://accounts.google.com"
        );
    }

    #[tokio::test]
    async fn a_request_of_the_page_before_does_not_hold_up_the_next_action() {
        let net = Mutex::new(Net::default());
        let ask = |id: &str, loader: &str| {
            net.lock()
                .unwrap()
                .inflight
                .insert(id.into(), (true, loader.into()));
        };
        ask("lost", "first");
        ask("page", "second");
        // A frame in the page changes nothing for the page's own requests.
        net.lock()
            .unwrap()
            .shows(&json!({"id": "sub", "parentId": "main", "loaderId": "sub"}));
        assert_eq!(net.lock().unwrap().busy(), 2);
        net.lock()
            .unwrap()
            .shows(&json!({"id": "main", "loaderId": "second"}));
        assert_eq!(net.lock().unwrap().busy(), 1, "its own requests count");
        net.lock().unwrap().inflight.remove("page");

        let started = Instant::now();
        let quiet = Duration::from_millis(50);
        settle(&net, started, quiet, Duration::from_secs(20)).await;
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
