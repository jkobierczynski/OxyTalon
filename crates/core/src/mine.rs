//! The Param Miner job (`param_mine`): find the hidden inputs of chosen
//! endpoints with [`oxytalon_miner::Miner`].
//!
//! Each endpoint (a recorded flow, the newest flow per route of a site-map
//! subtree, or a raw request) is mined in turn: the miner asks for a
//! request, the job sends it through the scope-checked connector (or a
//! session profile), records it as a flow (component `miner`) and hands
//! the answer back. What it finds goes three ways: a job result, a row in
//! the `miner_inputs` inventory, and an informational finding (source
//! `miner`) on the endpoint.
//!
//! Names tried, in this order: the ones given, names learned from the
//! engagement's traffic on the endpoint's host, SecLists (when asked for),
//! then the built-in lists. The miner itself leaves out names the request
//! already carries and duplicates.
//!
//! A Send-class job like discovery: audited `mine.start`, gated by the
//! `discover` module, the agent budget counts its request cap.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_miner::cache::{Cache, CacheObs, CacheStep, Candidate as CacheCandidate, Unkeyed};
use oxytalon_miner::wordlists::{Kind as SecKind, Size};
use oxytalon_miner::{Find, Miner, Observation, Options, Probe, Step};
use oxytalon_model::{
    Confidence, Dedup, Error, Evidence, Issue, Location as EvLocation, Origin, Severity, Taxonomy,
};
use oxytalon_replay::SendOptions;
use oxytalon_store::{
    FindingFlow, FlowSource, JobRecord, JobResult, NewMinerInput, VerifyOutcome, now_ms,
};

use crate::Engine;
use crate::active::{ActiveTarget, ActiveTargetSel, VerifyLevel};
use crate::crawl::{header_value, response_parts};
use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::scan_front::{Answer, Front, Judged, Line};
use crate::scan_waf::{Tally, WafState};
use crate::session::{SessionSel, SessionUse};

pub use oxytalon_miner::{
    DEFAULT_MAX_REQUESTS as DEFAULT_PER_ENDPOINT, LocationKind, MAX_REQUESTS as MAX_PER_ENDPOINT,
};
pub use oxytalon_store::{MinerInput, MinerInputQuery, MinerWord, MinerWordQuery};

/// Default request cap of one job.
pub const DEFAULT_MAX_REQUESTS: usize = 5_000;
/// The most requests one job may send.
pub const MAX_REQUESTS: usize = 100_000;
/// Default rate (requests per second): gentle, mining compares answers.
pub const DEFAULT_RATE: f64 = 10.0;
/// Slowest rate throttling brings it down to.
const MIN_RATE: f64 = 0.5;
/// Longest one request may take.
const DEFAULT_TIMEOUT_MS: u64 = 15_000;
/// Learned names of each kind tried per endpoint.
pub const LEARNED_NAMES: usize = 2_000;
/// Most custom names of each kind.
pub const MAX_CUSTOM: usize = 50_000;
/// A 503 that names no rate limit is retried this often before it counts.
const THROTTLE_RETRIES: u32 = 3;
/// Endpoint reports kept in the summary.
const SUMMARY_ENDPOINTS: usize = 50;
/// Requests one endpoint's cache-key analysis may send (bounded by what is
/// left of the job budget).
const CACHE_PER_ENDPOINT: usize = 80;
/// Requests one unkeyed input's verification may send: detection, the
/// buster and one write with its read-back.
const CACHE_VERIFY_MAX: usize = 24;

/// What to mine and how.
#[derive(Debug, Clone)]
pub struct MineSpec {
    pub targets: ActiveTargetSel,
    /// Kinds of place to mine (empty: all).
    pub locations: Vec<LocationKind>,
    /// Names to try first, for query, form and JSON places.
    pub params: Vec<String>,
    pub headers: Vec<String>,
    pub cookies: Vec<String>,
    /// Try the built-in lists too.
    pub builtin: bool,
    /// Try names learned from the engagement's traffic on the host.
    pub learned: bool,
    /// Try SecLists' parameter and header lists of this size (refused when
    /// the daemon finds no SecLists).
    pub seclists: Option<Size>,
    /// Fixed values tried after random ones (empty: `1`).
    pub values: Vec<String>,
    /// Requests per endpoint.
    pub per_endpoint: usize,
    /// Requests for the whole job.
    pub max_requests: usize,
    /// Requests per second.
    pub rate: f64,
    /// Stop after this long (0: no limit).
    pub max_duration_ms: u64,
    /// Send under this session profile.
    pub session: Option<SessionSel>,
    /// After mining each endpoint, test whether it is cached and whether any
    /// input (those just found, plus the usual suspects) is unkeyed, i.e.
    /// poisonable. Off by default; every probe carries its own random cache
    /// buster, so the bare URL is never written to.
    pub cache: bool,
    /// Which findings are verified before the job ends: at `standard`
    /// (the default) unkeyed inputs (Medium and up) are tested again alone
    /// with a fresh cache buster and canary; `thorough` is the same (hidden
    /// inputs are Info and already confirmed by the search's own rounds);
    /// `off` verifies nothing. At most a fifth (thorough: half) of the
    /// request budget goes to it.
    pub verification: VerifyLevel,
    /// A resource pool to draw concurrency and rate from, shared with every
    /// other job on it; `None` uses the job's own `rate`.
    pub pool: Option<String>,
}

impl Default for MineSpec {
    fn default() -> Self {
        MineSpec {
            targets: ActiveTargetSel::Flows(Vec::new()),
            locations: Vec::new(),
            params: Vec::new(),
            headers: Vec::new(),
            cookies: Vec::new(),
            builtin: true,
            learned: true,
            seclists: None,
            values: Vec::new(),
            per_endpoint: DEFAULT_PER_ENDPOINT,
            max_requests: DEFAULT_MAX_REQUESTS,
            rate: DEFAULT_RATE,
            max_duration_ms: 0,
            session: None,
            cache: false,
            verification: VerifyLevel::Standard,
            pool: None,
        }
    }
}

/// Names from outside the spec: learned and SecLists.
#[derive(Debug, Default, Clone)]
struct Extra {
    /// Per lower-cased host: (params, headers, cookies) learned there.
    learned: HashMap<String, [Vec<String>; 3]>,
    sec_params: Vec<String>,
    sec_headers: Vec<String>,
}

impl MineSpec {
    pub fn validate(&self) -> Result<(), Error> {
        if self.per_endpoint > MAX_PER_ENDPOINT {
            return Err(Error::invalid(format!(
                "at most {MAX_PER_ENDPOINT} requests per endpoint"
            )));
        }
        if self.max_requests > MAX_REQUESTS {
            return Err(Error::invalid(format!(
                "at most {MAX_REQUESTS} requests per job"
            )));
        }
        if !(self.rate > 0.0 && self.rate <= 1000.0) {
            return Err(Error::invalid("the rate must be between 0 and 1000/s"));
        }
        for (what, list) in [
            ("parameter", &self.params),
            ("header", &self.headers),
            ("cookie", &self.cookies),
        ] {
            if list.len() > MAX_CUSTOM {
                return Err(Error::invalid(format!("at most {MAX_CUSTOM} {what} names")));
            }
            if let Some(w) = list
                .iter()
                .find(|w| w.len() > 200 || w.chars().any(|c| c.is_control()))
            {
                return Err(Error::invalid(format!(
                    "{what} names must be at most 200 bytes, without control characters: {}",
                    w.chars().take(40).collect::<String>()
                )));
            }
        }
        if self.values.len() > 20 || self.values.iter().any(|v| v.len() > 200) {
            return Err(Error::invalid("at most 20 values of 200 bytes each"));
        }
        if !self.builtin
            && !self.learned
            && self.seclists.is_none()
            && self.params.is_empty()
            && self.headers.is_empty()
            && self.cookies.is_empty()
            && !self.cache
        {
            return Err(Error::invalid(
                "no names to try: give names, allow the built-in, learned or SecLists lists, or turn on cache analysis",
            ));
        }
        Ok(())
    }

    fn per_endpoint(&self) -> usize {
        if self.per_endpoint == 0 {
            DEFAULT_PER_ENDPOINT
        } else {
            self.per_endpoint.min(MAX_PER_ENDPOINT)
        }
    }

    fn budget(&self) -> usize {
        if self.max_requests == 0 {
            DEFAULT_MAX_REQUESTS
        } else {
            self.max_requests.min(MAX_REQUESTS)
        }
    }

    /// The most requests it sends for `endpoints` endpoints.
    pub fn planned(&self, endpoints: usize) -> usize {
        self.budget()
            .min(endpoints.saturating_mul(self.per_endpoint()))
    }

    fn locations(&self) -> Vec<LocationKind> {
        if self.locations.is_empty() {
            LocationKind::ALL.to_vec()
        } else {
            self.locations.clone()
        }
    }

    fn values(&self) -> Vec<String> {
        if self.values.is_empty() {
            oxytalon_miner::DEFAULT_VALUES
                .iter()
                .map(|v| v.to_string())
                .collect()
        } else {
            self.values.clone()
        }
    }

    /// The miner's options for an endpoint on `host`.
    fn options(&self, host: &str, extra: &Extra, max_requests: usize) -> Options {
        let clean = |v: &[String]| -> Vec<String> {
            v.iter()
                .map(|w| w.trim().to_string())
                .filter(|w| !w.is_empty() && !w.starts_with('#'))
                .collect()
        };
        let mut params = clean(&self.params);
        let mut headers = clean(&self.headers);
        let mut cookies = clean(&self.cookies);
        if let Some([p, h, c]) = extra.learned.get(&host.to_ascii_lowercase()) {
            params.extend(p.iter().cloned());
            headers.extend(h.iter().cloned());
            cookies.extend(c.iter().cloned());
        }
        params.extend(extra.sec_params.iter().cloned());
        headers.extend(extra.sec_headers.iter().cloned());
        Options {
            locations: self.locations(),
            params,
            headers,
            cookies,
            builtin: self.builtin,
            values: self.values(),
            max_requests,
            seed: now_ms() as u64,
        }
    }

    fn config(&self, endpoints: usize) -> serde_json::Value {
        serde_json::json!({
            "targets": target_json(&self.targets),
            "endpoints": endpoints,
            "locations": self.locations().iter().map(|l| l.as_str()).collect::<Vec<_>>(),
            "params": self.params.len(),
            "headers": self.headers.len(),
            "cookies": self.cookies.len(),
            "builtin": self.builtin,
            "learned": self.learned,
            "seclists": self.seclists.map(Size::as_str),
            "values": self.values(),
            "per_endpoint": self.per_endpoint(),
            "max_requests": self.budget(),
            "rate_per_s": self.rate,
            "max_duration_ms": self.max_duration_ms,
            "session": self.session.as_ref().map(|s| &s.profile),
            "cache": self.cache,
            "verification": self.verification.as_str(),
            "pool": self.pool,
        })
    }

    fn describe(&self, targets: &[ActiveTarget]) -> String {
        let mut what = Vec::new();
        let custom = self.params.len() + self.headers.len() + self.cookies.len();
        if custom > 0 {
            what.push(format!("{custom} given names"));
        }
        if self.learned {
            what.push("names learned from traffic".to_string());
        }
        if let Some(z) = self.seclists {
            what.push(format!("SecLists ({})", z.as_str()));
        }
        if self.builtin {
            what.push("built-in lists".to_string());
        }
        if self.cache {
            what.push(match self.verification {
                VerifyLevel::Off => "cache-key analysis".to_string(),
                l => format!("cache-key analysis, findings verified ({})", l.as_str()),
            });
        }
        let first = targets.first().map(endpoint_text).unwrap_or_default();
        format!(
            "mine {} for hidden {} ({}), up to {} requests per endpoint and {} in all at {}/s",
            if targets.len() > 1 {
                format!("{first} (+{} more endpoints)", targets.len() - 1)
            } else {
                first
            },
            self.locations()
                .iter()
                .map(|l| l.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            what.join(", "),
            self.per_endpoint(),
            self.planned(targets.len()),
            self.rate,
        )
    }
}

fn target_json(sel: &ActiveTargetSel) -> serde_json::Value {
    match sel {
        ActiveTargetSel::Flows(ids) => serde_json::json!({ "flows": ids }),
        ActiveTargetSel::Subtree { host, path } => {
            serde_json::json!({ "subtree": { "host": host, "path": path } })
        }
        ActiveTargetSel::Raw { url, .. } => serde_json::json!({ "raw": url }),
        ActiveTargetSel::Api { api, filter } => {
            serde_json::json!({ "api": api, "filter": filter.describe() })
        }
    }
}

/// `GET https://host:443/path?query` of a target.
fn endpoint_text(t: &ActiveTarget) -> String {
    let (method, path) = match oxytalon_miner::Request::parse(&t.request) {
        Ok(r) => (r.method().to_string(), r.target().to_string()),
        Err(_) => ("?".to_string(), "?".to_string()),
    };
    format!(
        "{method} {}://{}:{}{path}",
        t.target.scheme.as_str(),
        t.target.host,
        t.target.port
    )
}

impl Engine {
    fn mine_targets(&self, spec: &MineSpec) -> Result<Vec<ActiveTarget>, Error> {
        spec.validate()?;
        self.resolve_active_targets(&spec.targets)
    }

    /// Learned and SecLists names for these targets.
    fn mine_extra(&self, spec: &MineSpec, targets: &[ActiveTarget]) -> Result<Extra, Error> {
        let mut extra = Extra::default();
        if spec.learned {
            let reader = self.store().flow_reader()?;
            let hosts: BTreeSet<String> = targets
                .iter()
                .map(|t| t.target.host.to_ascii_lowercase())
                .collect();
            for host in hosts {
                let one = std::slice::from_ref(&host);
                let lists = [
                    reader.miner_names("param", one, LEARNED_NAMES)?,
                    reader.miner_names("header", one, LEARNED_NAMES)?,
                    reader.miner_names("cookie", one, LEARNED_NAMES)?,
                ];
                extra.learned.insert(host, lists);
            }
        }
        if let Some(size) = spec.seclists {
            extra.sec_params = self.seclists_words(SecKind::Params, size)?;
            extra.sec_headers = self.seclists_words(SecKind::Headers, size)?;
        }
        Ok(extra)
    }

    /// Start mining now, as `actor`.
    pub fn start_mine(
        self: &Arc<Self>,
        actor: &Origin,
        spec: MineSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module("attack-surface")?;
        if let Some(name) = &spec.pool {
            self.pool(name)?;
        }
        let targets = self.mine_targets(&spec)?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let extra = self.mine_extra(&spec, &targets)?;
        let first = endpoint_text(&targets[0]);
        let target = if targets.len() > 1 {
            format!("{first} (+{} more)", targets.len() - 1)
        } else {
            first
        };
        let total = spec.planned(targets.len()) as u64;
        let config = spec.config(targets.len());
        let job = self.store().create_job(
            actor,
            "param_mine",
            &target,
            &[],
            &config,
            total,
            "mine.start",
            &config,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, "param_mine", &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run_mine(engine, id, spec, targets, extra, session, live, rx).await;
        });
        Ok(job)
    }

    /// What [`Self::start_mine`] would start, without sending or storing
    /// anything: id 0, state `preview`.
    pub fn preview_mine(&self, actor: &Origin, spec: &MineSpec) -> Result<JobRecord, Error> {
        self.require_module("attack-surface")?;
        if let Some(name) = &spec.pool {
            self.pool(name)?;
        }
        let targets = self.mine_targets(spec)?;
        // Refuse a preview the start would refuse (no SecLists found).
        self.mine_extra(spec, &targets)?;
        Ok(JobRecord {
            id: 0,
            kind: "param_mine".into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: endpoint_text(&targets[0]),
            request_len: 0,
            request: Vec::new(),
            config: spec.config(targets.len()),
            total: spec.planned(targets.len()) as u64,
            sent: 0,
            refused: 0,
            errors: 0,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            message: Some(spec.describe(&targets)),
            summary: None,
        })
    }

    /// The most requests a mine sends (its cost for the agent budget).
    pub(crate) fn mine_planned(&self, spec: &MineSpec) -> Result<u64, Error> {
        let targets = self.mine_targets(spec)?;
        Ok(spec.planned(targets.len()) as u64)
    }

    /// Inputs the miner found.
    pub fn miner_inputs(
        &self,
        query: &oxytalon_store::MinerInputQuery<'_>,
    ) -> Result<Vec<oxytalon_store::MinerInput>, Error> {
        self.reader().miner_inputs(query)
    }
}

/// What one endpoint's mining came to, for the summary.
#[derive(serde::Serialize)]
struct EndpointSummary {
    endpoint: String,
    found: usize,
    #[serde(flatten)]
    report: oxytalon_miner::Report,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[allow(clippy::too_many_arguments)]
async fn run_mine(
    engine: Arc<Engine>,
    id: i64,
    spec: MineSpec,
    targets: Vec<ActiveTarget>,
    extra: Extra,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    mut ctl: tokio::sync::watch::Receiver<Control>,
) {
    let budget = spec.planned(targets.len());
    let t = Tracker {
        engine: engine.clone(),
        id,
        kind: "param_mine",
        actor: live.actor.to_string(),
        p: std::sync::Mutex::new(oxytalon_store::JobProgress {
            state: "running".into(),
            total: budget as u64,
            started_ms: Some(now_ms()),
            ..Default::default()
        }),
        last: std::sync::Mutex::new(Instant::now()),
        stop: std::sync::Mutex::new(None),
    };
    t.flush(true);

    let mut send_opts = SendOptions::new(live.actor.clone());
    send_opts.timeout = Duration::from_millis(DEFAULT_TIMEOUT_MS);
    let limits = engine.decode_limits();
    let mut rate = spec.rate;
    // Concurrency and rate: the job's own budget, or a resource pool's shared
    // with every other job on it. Mining is sequential, so a private budget is
    // a gate of one paced at `rate` — exactly the old single rate limiter.
    let pool_budget = engine.job_budget(spec.pool.as_deref(), 1, rate);
    let pooled = spec.pool.is_some();
    let deadline = (spec.max_duration_ms > 0)
        .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms));
    let (mut sent, mut refused, mut errors) = (0u64, 0u64, 0u64);
    let mut found = 0u64;
    let mut seq = 0u64;
    let mut was_cancelled = false;
    let mut reports: Vec<EndpointSummary> = Vec::new();
    let mut stop_all: Option<String> = None;

    let mut weak_total = 0u64;
    let verify_cap = crate::active::verify_budget(spec.verification, budget as u64) as usize;
    let mut verify_sent = 0usize;
    let waf = WafState::default();
    let summary = |reports: &[EndpointSummary], done: usize, found: u64, weak: u64, rate: f64| {
        serde_json::json!({
            "endpoints": targets.len(),
            "endpoints_done": done,
            "found": found,
            // Finds that are likely noise: flaky places, or many names with
            // one effect. Recorded with low confidence.
            "weak": weak,
            "rate_per_s": rate,
            "waf": waf.summary(),
            "reports": reports.iter().take(SUMMARY_ENDPOINTS).collect::<Vec<_>>(),
        })
    };

    'endpoints: for (ei, base) in targets.iter().enumerate() {
        let left = budget.saturating_sub(sent as usize);
        if left == 0 {
            t.request_stop(format!("request budget reached ({budget})"));
            break;
        }
        let endpoint = endpoint_text(base);
        let opts = spec.options(&base.target.host, &extra, spec.per_endpoint().min(left));
        let mut miner = match Miner::new(&base.request, &opts) {
            Ok(m) => m,
            Err(e) => {
                reports.push(EndpointSummary {
                    endpoint,
                    found: 0,
                    report: Default::default(),
                    error: Some(e),
                });
                continue;
            }
        };
        let (method, path) = {
            let r = miner.request();
            (
                r.method().to_string(),
                oxytalon_store::path_of(r.target()).to_string(),
            )
        };
        let target = crate::replay::target_of(&base.target);
        let front = Front::new(&base.target.host, base.target.port, base.request.clone());
        let tally = Mutex::new(Tally::default());
        let cx = ProbeCx {
            engine: &engine,
            id,
            live: &live,
            t: &t,
            session: session.as_deref(),
            identity: spec.session.as_ref().map(|s| s.profile.clone()),
            target: &target,
            send_opts: &send_opts,
            limits: &limits,
            pool_budget: &pool_budget,
            host: &base.target.host,
            front: &front,
            waf: &waf,
            tally: &tally,
        };
        // Probe id to the flow that recorded it.
        let mut flows: HashMap<u64, i64> = HashMap::new();
        let mut here = 0usize;

        // Finds of this endpoint, recorded once its mining is over: whether a
        // find is a weak signal depends on what the rest of the place did.
        let mut pending: Vec<(Find, Option<i64>)> = Vec::new();
        'mining: loop {
            if !runnable(&mut ctl, &t).await {
                was_cancelled = true;
                break 'mining;
            }
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                stop_all = Some("time limit reached".into());
                miner.stop("time limit reached");
            }
            if matches!(live.actor, Origin::Agent(_)) && engine.agents_stopped() {
                was_cancelled = true;
                break 'mining;
            }
            let probe: Probe = match miner.step() {
                Step::Done => break,
                // Answers are recorded before the next step, so a wait
                // means the miner has nothing more to ask.
                Step::Wait => break,
                Step::Send(p) => p,
            };

            let (mut tries, mut held_up) = (0, 0);
            let mut blocked = false;
            let answer = loop {
                let _slot = tokio::select! {
                    p = pool_budget.slot() => p,
                    _ = cancelled(ctl.clone()) => { was_cancelled = true; break 'mining; }
                };
                {
                    let stop = || {
                        *ctl.borrow() == Control::Cancel
                            || t.stop_reason().is_some()
                            || deadline.is_some_and(|d| Instant::now() >= d)
                    };
                    pool_budget.pace(&base.target.host, &stop).await;
                    if *ctl.borrow() == Control::Cancel || t.stop_reason().is_some() {
                        was_cancelled = true;
                        break 'mining;
                    }
                    if stop() {
                        // The next step sees that the time is up.
                        break None;
                    }
                }
                let result = match &session {
                    Some(u) => engine
                        .session_send(u, &live.actor, &target, &probe.raw, &send_opts, true)
                        .await
                        .map(|s| s.sent),
                    None => {
                        oxytalon_replay::send(engine.connector(), &target, &probe.raw, &send_opts)
                            .await
                    }
                };
                sent += 1;
                let sent_flow = match result {
                    Ok(s) => s,
                    Err(e) => {
                        errors += 1;
                        tracing::warn!(job = id, error = %e.message, "mining send failed");
                        break None;
                    }
                };
                let label = format!(
                    "{} {}: {}",
                    probe.location,
                    probe.kind.as_str(),
                    probe.label
                );
                match engine.store_flow_as(
                    &sent_flow.flow,
                    FlowSource {
                        component: "miner".into(),
                        job_id: Some(id),
                        identity: spec.session.as_ref().map(|s| s.profile.clone()),
                        test: Some(label.chars().take(200).collect()),
                        person: None,
                    },
                ) {
                    Ok(fid) => {
                        flows.insert(probe.id, fid);
                    }
                    Err(e) => {
                        tracing::warn!(job = id, error = %e.message, "mining flow not stored")
                    }
                }
                if sent_flow.refusal.is_some() {
                    refused += 1;
                    // Every request to this endpoint would be refused too.
                    miner.stop("out of scope");
                    break None;
                }
                let Some(resp) = &sent_flow.flow.response else {
                    errors += 1;
                    break None;
                };
                if let Some(a) = Answer::of(&sent_flow.flow, &limits) {
                    let judged = cx.judge(&a, held_up, &mut sent, budget, &ctl).await;
                    match judged {
                        Judged::Answer => {}
                        Judged::Again if (sent as usize) < budget => {
                            held_up += 1;
                            rate = pool_budget.snapshot().rate_per_s;
                            continue;
                        }
                        Judged::Again => break None,
                        Judged::Lost(_) => {
                            blocked = !a.is_rate_limit();
                            break None;
                        }
                    }
                }
                let (status, _, body) = response_parts(&sent_flow.flow, &limits);
                if status == 503 && tries < THROTTLE_RETRIES {
                    // Overloaded, perhaps: wait, slow down and ask again, so
                    // it is not taken for an answer.
                    tries += 1;
                    let secs = header_value(&resp.head, "retry-after")
                        .trim()
                        .parse::<u64>()
                        .unwrap_or(5)
                        .clamp(1, 60);
                    rate = (rate / 2.0).max(MIN_RATE);
                    // A private budget's pacer is slowed to match; a shared
                    // pool's rate is left to its own jobs (a fuzz job on it
                    // drives the adaptive controller).
                    if !pooled {
                        pool_budget.retune(1, rate);
                    }
                    tracing::info!(
                        job = id,
                        wait_s = secs,
                        rate,
                        "mining throttled; slowing down"
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
                        _ = cancelled(ctl.clone()) => { was_cancelled = true; break 'mining; }
                    }
                    if (sent as usize) < budget {
                        continue;
                    }
                }
                let headers = oxytalon_compare::headers(&resp.head);
                break Some((status, headers, body));
            };
            here += 1;
            if let Some(why) = front.closed() {
                miner.stop(&why);
            }
            let finds = match &answer {
                Some((status, headers, body)) => miner.record(
                    probe.id,
                    &Observation {
                        status: Some(*status),
                        headers,
                        body,
                    },
                ),
                None if blocked => {
                    miner.blocked(probe.id);
                    Vec::new()
                }
                None => miner.record(
                    probe.id,
                    &Observation {
                        status: None,
                        headers: &[],
                        body: &[],
                    },
                ),
            };
            for f in finds {
                found += 1;
                let flow_id = flows.get(&f.probe).copied();
                pending.push((f, flow_id));
            }
            {
                let mut p = t.lock();
                p.sent = sent;
                p.refused = refused;
                p.errors = errors;
                let mut s = summary(&reports, ei, found, weak_total, rate);
                s["current"] = serde_json::json!({ "endpoint": endpoint, "requests": here });
                p.summary = Some(s);
            }
            t.flush(false);
            if sent as usize >= budget {
                miner.stop(&format!("request budget reached ({budget})"));
            }
        }
        let all: Vec<Find> = pending.iter().map(|(f, _)| f.clone()).collect();
        let weak = oxytalon_miner::weak_finds(&all, &miner.report());
        for ((f, flow_id), why) in pending.iter().zip(&weak) {
            seq += 1;
            if why.is_some() {
                weak_total += 1;
            }
            record_find(
                &engine,
                id,
                seq,
                &live.actor,
                base,
                &method,
                &path,
                f,
                flow_id.to_owned(),
                why.as_deref(),
            );
        }
        if was_cancelled {
            break 'endpoints;
        }
        note_untested(&waf, &endpoint, &miner.report(), &front, &tally);
        *tally.lock().unwrap_or_else(|p| p.into_inner()) = Tally::default();
        // Cache-key analysis on this endpoint, if asked for: is it cached,
        // and is any input (those just found, plus the built-in suspects)
        // unkeyed? Every probe carries its own random cache buster, so a
        // response it causes to be stored sits only at a URL nobody else
        // asks for; the bare URL is never written to.
        if spec.cache && !was_cancelled && front.closed().is_none() {
            let left = budget.saturating_sub(sent as usize);
            if left >= 2 {
                let cands: Vec<CacheCandidate> = miner
                    .finds()
                    .iter()
                    .map(|f| CacheCandidate {
                        location: f.location.clone(),
                        name: f.name.clone(),
                    })
                    .collect();
                let seed = (id as u64).wrapping_mul(0x9e37_79b9)
                    ^ (ei as u64).wrapping_add(1).wrapping_mul(0x85eb_ca6b)
                    ^ (now_ms() as u64);
                let cmax = CACHE_PER_ENDPOINT.min(left);
                if let Ok(mut cache) = Cache::new(&base.request, &cands, seed, cmax) {
                    let mut n = Counts {
                        sent,
                        refused,
                        errors,
                    };
                    let run =
                        drive_cache(&mut cache, &cx, &mut ctl, &mut n, budget, "miner", "").await;
                    (sent, refused, errors) = (n.sent, n.refused, n.errors);
                    if run.cancelled {
                        was_cancelled = true;
                        break 'endpoints;
                    }
                    let creport = cache.report();
                    if !creport.refused.is_empty() {
                        let point = Some(creport.refused.join("; "));
                        let tally = tally.lock().unwrap_or_else(|p| p.into_inner()).clone();
                        waf.unit_done("cache keys", &endpoint, point, tally);
                    }
                    for uf in &creport.findings {
                        found += 1;
                        seq += 1;
                        let flow_id = run.flows.get(&uf.probe).copied();
                        let finding = record_cache_find(
                            &engine,
                            id,
                            seq,
                            &live.actor,
                            base,
                            &method,
                            &path,
                            uf,
                            flow_id,
                        );
                        // Verification: the whole test again for this input
                        // alone, with a fresh cache buster and canary.
                        let Some(fid) = finding else { continue };
                        if !wants_cache(spec.verification, uf) {
                            continue;
                        }
                        let allowance = verify_cap
                            .saturating_sub(verify_sent)
                            .min(budget.saturating_sub(sent as usize))
                            .min(CACHE_VERIFY_MAX);
                        let Some(location) = oxytalon_miner::Location::from_label(&uf.location)
                        else {
                            continue;
                        };
                        let cand = CacheCandidate {
                            location,
                            name: uf.name.clone(),
                        };
                        let vseed = crate::scan_verify::seed(id, ei, seq as usize);
                        let (outcome, note, vflows) = if allowance < 4 {
                            (
                                VerifyOutcome::Inconclusive,
                                "the scan's verification budget ran out".to_string(),
                                Vec::new(),
                            )
                        } else {
                            match Cache::retest(&base.request, cand, vseed, allowance) {
                                Err(e) => (VerifyOutcome::Inconclusive, e, Vec::new()),
                                Ok(mut again) => {
                                    let mut n = Counts {
                                        sent,
                                        refused,
                                        errors,
                                    };
                                    let vrun = drive_cache(
                                        &mut again,
                                        &cx,
                                        &mut ctl,
                                        &mut n,
                                        budget,
                                        "verify",
                                        "miner/unkeyed-input: ",
                                    )
                                    .await;
                                    verify_sent += (n.sent - sent) as usize;
                                    (sent, refused, errors) = (n.sent, n.refused, n.errors);
                                    if vrun.cancelled {
                                        was_cancelled = true;
                                        break 'endpoints;
                                    }
                                    let vflows: Vec<i64> = vrun.flows.values().copied().collect();
                                    let again = again.report();
                                    let hit = again
                                        .findings
                                        .iter()
                                        .any(|g| g.location == uf.location && g.name == uf.name);
                                    if hit {
                                        (
                                            VerifyOutcome::Confirmed,
                                            "a second test with a fresh cache buster and canary \
                                             was served the poisoned answer again"
                                                .to_string(),
                                            vflows,
                                        )
                                    } else {
                                        (
                                            VerifyOutcome::Inconclusive,
                                            match &again.stopped {
                                                Some(why) => {
                                                    format!("the second test stopped: {why}")
                                                }
                                                None => {
                                                    "the second test did not see it again (caches \
                                                         expire and vary; check by hand)"
                                                        .to_string()
                                                }
                                            },
                                            vflows,
                                        )
                                    }
                                }
                            }
                        };
                        crate::scan_verify::note_verification(
                            &engine,
                            fid,
                            &live.actor,
                            Some(id),
                            "cache-retest",
                            outcome,
                            &vflows,
                            &note,
                        );
                    }
                }
            }
        }
        let report = miner.report();
        reports.push(EndpointSummary {
            endpoint,
            found: miner.finds().len(),
            report,
            error: None,
        });
        if let Some(why) = &stop_all {
            t.request_stop(why.clone());
            break;
        }
    }

    {
        let done = reports.len();
        let mut p = t.lock();
        p.sent = sent;
        p.refused = refused;
        p.errors = errors;
        p.summary = Some(summary(&reports, done, found, weak_total, rate));
    }
    if let Some(why) = waf.stop_reason() {
        t.request_stop(why);
    }
    t.finish(&live, was_cancelled, None);
}

/// Blocked names named per place in the summary.
const BLOCKED_NAMES_SHOWN: usize = 10;

/// Note in the summary what of an endpoint was not mined because something in
/// front of it answered: the names refused at each place, or all of it.
fn note_untested(
    waf: &WafState,
    endpoint: &str,
    report: &oxytalon_miner::Report,
    front: &Front,
    tally: &Mutex<Tally>,
) {
    let tally = tally.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let places: Vec<String> = report
        .locations
        .iter()
        .filter(|l| !l.stats.blocked.is_empty())
        .map(|l| {
            let names = &l.stats.blocked;
            let shown = names[..names.len().min(BLOCKED_NAMES_SHOWN)].join(", ");
            match names.len().saturating_sub(BLOCKED_NAMES_SHOWN) {
                0 => format!("{}: {shown}", l.location),
                more => format!("{}: {shown} and {more} more", l.location),
            }
        })
        .collect();
    // Batches that got through once they were cut in halves lost nothing.
    if places.is_empty() && !tally.gave_up() && front.closed().is_none() {
        return;
    }
    let point = (!places.is_empty()).then(|| places.join("; "));
    waf.unit_done("parameter mining", endpoint, point, tally);
}

/// Whether an unkeyed input is verified at `level`.
fn wants_cache(level: VerifyLevel, _uf: &Unkeyed) -> bool {
    // Unkeyed inputs are Medium or High: verified at standard and thorough.
    level != VerifyLevel::Off
}

/// What the probes of one endpoint share.
struct ProbeCx<'a> {
    engine: &'a Arc<Engine>,
    id: i64,
    live: &'a LiveJob,
    t: &'a Tracker,
    session: Option<&'a SessionUse>,
    identity: Option<String>,
    target: &'a oxytalon_replay::Target,
    send_opts: &'a SendOptions,
    limits: &'a oxytalon_http::DecodeLimits,
    /// The job's concurrency and rate budget (its own, or a shared pool's).
    pool_budget: &'a Arc<crate::fuzz_run::PoolBudget>,
    /// The endpoint host, the pacing key.
    host: &'a str,
    /// What stands in front of the endpoint, and how it answered.
    front: &'a Front,
    waf: &'a WafState,
    tally: &'a Mutex<Tally>,
}

impl ProbeCx<'_> {
    /// Whether an answer is the endpoint's own. The requests that takes are
    /// added to `sent`, which stays within `max`.
    async fn judge(
        &self,
        a: &Answer,
        attempt: u32,
        sent: &mut u64,
        max: usize,
        ctl: &tokio::sync::watch::Receiver<Control>,
    ) -> Judged {
        let asked = AtomicU64::new(*sent);
        let spend = || {
            let left = asked.load(Ordering::SeqCst) < max as u64;
            asked.fetch_add(u64::from(left), Ordering::SeqCst);
            left
        };
        let stop = || *ctl.borrow() == Control::Cancel || self.t.stop_reason().is_some();
        let line = Line {
            engine: self.engine,
            job: self.id,
            component: "miner",
            identity: self.identity.clone(),
            actor: &self.live.actor,
            target: self.target,
            opts: self.send_opts,
            session: self.session,
            budget: self.pool_budget,
            spend: &spend,
            stop: &stop,
            waf: self.waf,
        };
        let judged = self.front.judge(&line, a, attempt, self.tally).await;
        *sent = asked.load(Ordering::SeqCst);
        judged
    }
}

/// The job's running counts.
struct Counts {
    sent: u64,
    refused: u64,
    errors: u64,
}

/// What [`drive_cache`] did.
struct CacheRun {
    /// Probe id to the flow that recorded it.
    flows: HashMap<u64, i64>,
    cancelled: bool,
}

/// Drive a cache-key analysis to its end through the job's send path
/// (scope-checked, rate-limited, cancel and kill switch), while fewer than
/// `max` requests are sent in all. Flows are stored as `component`, their
/// test the probe's note after `prefix`.
async fn drive_cache(
    cache: &mut Cache,
    cx: &ProbeCx<'_>,
    ctl: &mut tokio::sync::watch::Receiver<Control>,
    n: &mut Counts,
    max: usize,
    component: &str,
    prefix: &str,
) -> CacheRun {
    let mut run = CacheRun {
        flows: HashMap::new(),
        cancelled: false,
    };
    // A probe a rate limit refused, to send again.
    let mut again = None;
    loop {
        if !runnable(ctl, cx.t).await {
            run.cancelled = true;
            return run;
        }
        if matches!(cx.live.actor, Origin::Agent(_)) && cx.engine.agents_stopped() {
            run.cancelled = true;
            return run;
        }
        if n.sent as usize >= max {
            break;
        }
        let (probe, attempt) = match again.take() {
            Some(held_up) => held_up,
            None => match cache.step() {
                CacheStep::Done | CacheStep::Wait => break,
                CacheStep::Send(p) => (p, 0),
            },
        };
        let _slot = tokio::select! {
            p = cx.pool_budget.slot() => p,
            _ = cancelled(ctl.clone()) => { run.cancelled = true; return run; }
        };
        {
            let stop = || *ctl.borrow() == Control::Cancel || cx.t.stop_reason().is_some();
            cx.pool_budget.pace(cx.host, &stop).await;
            if stop() {
                run.cancelled = true;
                return run;
            }
        }
        let result = match cx.session {
            Some(u) => cx
                .engine
                .session_send(u, &cx.live.actor, cx.target, &probe.raw, cx.send_opts, true)
                .await
                .map(|s| s.sent),
            None => {
                oxytalon_replay::send(cx.engine.connector(), cx.target, &probe.raw, cx.send_opts)
                    .await
            }
        };
        n.sent += 1;
        let sent_flow = match result {
            Ok(s) => s,
            Err(e) => {
                n.errors += 1;
                tracing::warn!(job = cx.id, error = %e.message, "cache probe send failed");
                break;
            }
        };
        match cx.engine.store_flow_as(
            &sent_flow.flow,
            FlowSource {
                component: component.into(),
                job_id: Some(cx.id),
                identity: cx.identity.clone(),
                test: Some(
                    format!("{prefix}{}", probe.note)
                        .chars()
                        .take(200)
                        .collect(),
                ),
                person: None,
            },
        ) {
            Ok(fid) => {
                run.flows.insert(probe.id, fid);
            }
            Err(e) => {
                tracing::warn!(job = cx.id, error = %e.message, "cache probe flow not stored")
            }
        }
        if sent_flow.refusal.is_some() {
            n.refused += 1;
            break;
        }
        let Some(resp) = &sent_flow.flow.response else {
            n.errors += 1;
            break;
        };
        let (status, _, body) = response_parts(&sent_flow.flow, cx.limits);
        let headers = oxytalon_compare::headers(&resp.head);
        let obs = CacheObs {
            status: Some(status),
            headers: &headers,
            body: &body,
            elapsed_ms: 0,
        };
        let judged = match Answer::of(&sent_flow.flow, cx.limits) {
            Some(a) => cx.judge(&a, attempt, &mut n.sent, max, ctl).await,
            None => Judged::Answer,
        };
        match judged {
            Judged::Answer => cache.record(probe.id, &obs),
            Judged::Again => again = Some((probe, attempt + 1)),
            Judged::Lost(_) => cache.refused(probe.id, &obs),
        }
        {
            let mut p = cx.t.lock();
            p.sent = n.sent;
            p.refused = n.refused;
            p.errors = n.errors;
        }
        cx.t.flush(false);
        if cx.front.closed().is_some() {
            break;
        }
    }
    run
}

/// Store one find: job result, inventory row and finding.
#[allow(clippy::too_many_arguments)]
fn record_find(
    engine: &Engine,
    job: i64,
    seq: u64,
    actor: &Origin,
    base: &ActiveTarget,
    method: &str,
    path: &str,
    f: &Find,
    flow_id: Option<i64>,
    weak: Option<&str>,
) {
    let location = f.location.label();
    let signal = signal_name(f);
    let reason = match weak {
        Some(w) => format!("{} (weak signal: {w})", f.reason),
        None => f.reason.clone(),
    };
    let _ = engine.store().insert_job_result(&JobResult {
        job_id: job,
        seq,
        flow_id,
        payloads: vec![Some(f.name.clone())],
        status: None,
        length: None,
        time_ms: None,
        words: None,
        lines: None,
        matches: Vec::new(),
        anomalies: Vec::new(),
        error: None,
        refused: false,
        extra: Some(serde_json::json!({
            "endpoint": format!("{method} {}://{}:{}{path}", base.target.scheme.as_str(), base.target.host, base.target.port),
            "location": location,
            "name": f.name,
            "value": f.value,
            "signal": f.signal,
            "reason": f.reason,
            "weak": weak,
        })),
        outcome: None,
    });
    let scheme = base.target.scheme.as_str();
    if let Err(e) = engine.store().record_miner_input(&NewMinerInput {
        scheme,
        host: &base.target.host,
        port: base.target.port,
        method,
        path,
        location: &location,
        name: &f.name,
        value: &f.value,
        signal,
        reason: &reason,
        flow_id,
        job_id: Some(job),
    }) {
        tracing::warn!(job, error = %e.message, "found input not stored");
    }
    let Some(fid) = flow_id else {
        return;
    };
    let issue = input_issue(&location, f, fid, weak);
    let recorded = engine.store().record_miner_issues(
        &FindingFlow {
            id: fid,
            scheme: base.target.scheme,
            host: &base.target.host,
            port: base.target.port,
            path,
            started_ms: now_ms(),
        },
        std::slice::from_ref(&issue),
        &[Some(format!("{}={}", f.name, f.value))],
        actor,
    );
    if let Some(r) = recorded.ok().and_then(|r| r.into_iter().next()) {
        let (verifier, outcome, note) = find_verdict(f, weak);
        crate::scan_verify::note_verification(
            engine,
            r.finding_id,
            actor,
            Some(job),
            verifier,
            outcome,
            &[fid],
            &note,
        );
    }
}

/// What the search already knows about a find, as a verification: a
/// random canary that came back confirms the input; a change that held in
/// the search's confirmation rounds reproduced it; a weak signal is left
/// tentative with the reason.
fn find_verdict(f: &Find, weak: Option<&str>) -> (&'static str, VerifyOutcome, String) {
    if let Some(w) = weak {
        return (
            "miner-rounds",
            VerifyOutcome::Inconclusive,
            format!("weak signal: {w}"),
        );
    }
    if matches!(f.signal, oxytalon_miner::Signal::Reflected { .. }) {
        return (
            "canary",
            VerifyOutcome::Confirmed,
            "a random canary value sent in this input came back in the response".to_string(),
        );
    }
    (
        "miner-rounds",
        VerifyOutcome::Reproduced,
        format!(
            "the change held in the search's confirmation rounds: {}",
            f.reason
        ),
    )
}

/// Store one cache finding: a job result and a finding (source `miner`,
/// check `miner/unkeyed-input`). An unkeyed input is web cache poisoning:
/// a request carrying it changes the response the cache then serves to
/// everyone who shares the key.
#[allow(clippy::too_many_arguments)]
fn record_cache_find(
    engine: &Engine,
    job: i64,
    seq: u64,
    actor: &Origin,
    base: &ActiveTarget,
    method: &str,
    path: &str,
    uf: &Unkeyed,
    flow_id: Option<i64>,
) -> Option<i64> {
    let _ = engine.store().insert_job_result(&JobResult {
        job_id: job,
        seq,
        flow_id,
        payloads: vec![Some(format!("{}:{}", uf.location, uf.name))],
        status: None,
        length: None,
        time_ms: None,
        words: None,
        lines: None,
        matches: Vec::new(),
        anomalies: Vec::new(),
        error: None,
        refused: false,
        extra: Some(serde_json::json!({
            "endpoint": format!("{method} {}://{}:{}{path}", base.target.scheme.as_str(), base.target.host, base.target.port),
            "kind": "cache",
            "location": uf.location,
            "name": uf.name,
            "signal": uf.signal,
            "reason": uf.reason,
        })),
        outcome: None,
    });
    let fid = flow_id?;
    let issue = cache_issue(uf, fid);
    let recorded = engine.store().record_miner_issues(
        &FindingFlow {
            id: fid,
            scheme: base.target.scheme,
            host: &base.target.host,
            port: base.target.port,
            path,
            started_ms: now_ms(),
        },
        std::slice::from_ref(&issue),
        &[Some(format!("{} {}", uf.location, uf.name))],
        actor,
    );
    recorded.ok()?.first().map(|r| r.finding_id)
}

/// The finding for an unkeyed (poisonable) input.
fn cache_issue(uf: &Unkeyed, flow_id: i64) -> Issue {
    // A value reflected into the shared response is the clearest, highest
    // impact; a header-only or persisted change is serious but needs more
    // work to turn into an attack.
    let severity = if uf.signal == "reflected" {
        Severity::High
    } else {
        Severity::Medium
    };
    Issue {
        check_id: "miner/unkeyed-input".to_string(),
        title: "Unkeyed input served from a shared cache".to_string(),
        severity,
        confidence: Confidence::High,
        dedup: Dedup::Path,
        param: Some(format!("cache:{}:{}", uf.location, uf.name)),
        description: format!(
            "The endpoint is cached by a shared cache, and the input `{}` ({}) is not part \
             of the cache key. A request carrying it ({}) changed the response the cache then \
             served to a later request that did not send it: {}.\n\nThis is web cache \
             poisoning: an attacker who can reach the cache can store a response shaped by \
             this input and have it served to other users of the same URL. OxyTalon tested \
             this safely, writing only to a URL carrying its own random cache buster, so the \
             real cached entry was never touched.",
            uf.name, uf.location, uf.signal, uf.reason
        ),
        remediation: "Add the input to the cache key (for example with a correct `Vary`, or by \
             including it in the key the cache computes), or stop the origin from reflecting it \
             into cacheable responses. Do not reflect request headers an upstream controls \
             (`X-Forwarded-Host` and the like) into links, redirects or the body of a \
             cacheable response."
            .to_string(),
        evidence: Evidence {
            flow_id: Some(flow_id),
            location: EvLocation::ResponseBody,
            start: None,
            end: None,
            excerpt: format!("{} {} ({}): {}", uf.location, uf.name, uf.signal, uf.value),
        },
        taxonomy: Taxonomy {
            zap_alert: None,
            // CWE-524: use of cache containing sensitive information; the
            // closest standard id for cache poisoning via unkeyed input.
            cwe: Some(525),
            wasc: None,
            references: vec![
                "https://portswigger.net/research/practical-web-cache-poisoning".to_string(),
            ],
        },
    }
}

fn signal_name(f: &Find) -> &'static str {
    use oxytalon_miner::Signal;
    match f.signal {
        Signal::Reflected { .. } => "reflected",
        Signal::Status { .. } => "status",
        Signal::Headers { .. } => "headers",
        Signal::Body => "body",
    }
}

/// The finding's check id for a kind of place.
pub fn check_id(kind: LocationKind) -> &'static str {
    match kind {
        LocationKind::Header => "miner/header",
        LocationKind::Cookie => "miner/cookie",
        _ => "miner/param",
    }
}

fn input_issue(location: &str, f: &Find, flow_id: i64, weak: Option<&str>) -> Issue {
    let kind = f.location.kind();
    let what = match kind {
        LocationKind::Header => "header",
        LocationKind::Cookie => "cookie",
        _ => "parameter",
    };
    Issue {
        check_id: check_id(kind).to_string(),
        title: match weak {
            Some(_) => format!("Hidden {what} (weak signal, likely noise)"),
            None => format!("Hidden {what}"),
        },
        severity: Severity::Info,
        confidence: if weak.is_some() {
            Confidence::Low
        } else if matches!(f.signal, oxytalon_miner::Signal::Reflected { .. }) {
            Confidence::High
        } else {
            Confidence::Medium
        },
        dedup: Dedup::Path,
        param: Some(format!("{location}:{}", f.name)),
        description: format!(
            "Param Miner found an input the endpoint does not advertise: {what} `{}` ({location}). \
             Adding it changes the answer: {}.\n\nHidden inputs often switch on debugging, \
             internal or legacy behaviour and are rarely tested; they are worth an active scan.{}",
            f.name,
            f.reason,
            weak.map(|w| format!("\n\nWeak signal: {w}. Confirm it by hand before reporting it."))
                .unwrap_or_default()
        ),
        remediation: "Remove inputs the application does not need, and treat every input the \
             endpoint accepts as untrusted, documented or not."
            .to_string(),
        evidence: Evidence {
            flow_id: Some(flow_id),
            location: EvLocation::RequestHead,
            start: None,
            end: None,
            excerpt: format!("{}={} ({location})", f.name, f.value),
        },
        taxonomy: Taxonomy {
            zap_alert: None,
            cwe: None,
            wasc: None,
            references: Vec::new(),
        },
    }
}
