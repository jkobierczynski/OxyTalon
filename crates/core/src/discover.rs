//! The content discovery job: drive [`oxytalon_discover`] by sending each
//! request it asks for through the scope-checked connector (optionally
//! under a session profile), recording every exchange as a flow (component
//! `discover`), and feeding the response back so it can judge it against
//! its not-found fingerprints, search the directories it finds and try
//! backups, routes and parameters.
//!
//! A discovery is a Send-class job like a crawl: created in the store
//! (audited `discover.start`), run on the engine's runtime, with progress,
//! pause and cancel. Job results hold what was found; every request is in
//! the flows. Throttling (429, 503) is waited out and halves the rate.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_crawl::Url;
use oxytalon_discover::{Discovery, Hit, Observed, Options, Request, Response, Step};
use oxytalon_miner::wordlists::{Kind as SecKind, Size};
use oxytalon_model::{Error, Origin};
use oxytalon_replay::{SendOptions, Target};
use oxytalon_store::{FlowSource, JobRecord, JobResult, now_ms};

use crate::Engine;
use crate::crawl::{header_value, response_parts};
use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::session::{SessionSel, SessionUse};

/// Longest a discovery request may take.
const DEFAULT_TIMEOUT_MS: u64 = 15_000;
/// Default rate (requests per second).
pub const DEFAULT_RATE: f64 = 20.0;
/// Slowest rate throttling brings it down to.
const MIN_RATE: f64 = 0.5;
/// Targets read from the store per host for the names already seen.
const OBSERVED_TARGETS: usize = 5_000;
pub use oxytalon_discover::{DEFAULT_MAX_DEPTH, DEFAULT_MAX_REQUESTS, Kind, List, MAX_REQUESTS};

/// What to discover and how.
#[derive(Debug, Clone)]
pub struct DiscoverSpec {
    /// Absolute http(s) URLs; each one's directory is searched.
    pub urls: Vec<String>,
    /// Built-in lists (empty: all of them).
    pub lists: Vec<List>,
    /// Custom words (a wordlist).
    pub words: Vec<String>,
    /// Extensions tried with file names (empty: the defaults).
    pub extensions: Vec<String>,
    /// Also try names already seen on the hosts (recorded flows).
    pub observed: bool,
    /// Probe endpoints found for parameters.
    pub params: bool,
    /// Take routes from responses.
    pub routes: bool,
    pub max_depth: u32,
    pub max_requests: usize,
    /// Requests per second.
    pub rate: f64,
    /// Stop after this long (0: no limit).
    pub max_duration_ms: u64,
    /// Path prefixes never requested (`/logout`).
    pub exclude: Vec<String>,
    /// Send under this session profile (cookies, headers, macros).
    pub session: Option<SessionSel>,
    /// Also use SecLists' content and parameter lists of this size, from
    /// the copy the daemon finds (refused when there is none).
    pub seclists: Option<Size>,
}

/// SecLists words for one discovery.
#[derive(Debug, Default)]
struct SecWords {
    content: Vec<String>,
    params: Vec<String>,
}

impl Default for DiscoverSpec {
    fn default() -> Self {
        DiscoverSpec {
            urls: Vec::new(),
            lists: Vec::new(),
            words: Vec::new(),
            extensions: Vec::new(),
            observed: true,
            params: true,
            routes: true,
            max_depth: DEFAULT_MAX_DEPTH,
            max_requests: DEFAULT_MAX_REQUESTS,
            rate: DEFAULT_RATE,
            max_duration_ms: 0,
            exclude: Vec::new(),
            session: None,
            seclists: None,
        }
    }
}

impl DiscoverSpec {
    /// Check the spec and return the start URLs.
    pub fn validate(&self) -> Result<Vec<Url>, Error> {
        let mut urls = Vec::new();
        for s in &self.urls {
            match Url::parse(s) {
                Some(u) => urls.push(u),
                None => {
                    return Err(Error::invalid(format!("not an absolute http(s) URL: {s}")));
                }
            }
        }
        if urls.is_empty() {
            return Err(Error::invalid(
                "give at least one absolute http(s) URL to search",
            ));
        }
        if self.max_depth > oxytalon_discover::MAX_DEPTH {
            return Err(Error::invalid(format!(
                "the depth must be {} or less",
                oxytalon_discover::MAX_DEPTH
            )));
        }
        if self.max_requests > MAX_REQUESTS {
            return Err(Error::invalid(format!(
                "at most {MAX_REQUESTS} requests per discovery"
            )));
        }
        if !(self.rate > 0.0 && self.rate <= 1000.0) {
            return Err(Error::invalid("the rate must be between 0 and 1000/s"));
        }
        if self.words.len() > oxytalon_discover::MAX_WORDS {
            return Err(Error::invalid(format!(
                "at most {} custom words",
                oxytalon_discover::MAX_WORDS
            )));
        }
        if let Some(w) = self
            .words
            .iter()
            .find(|w| w.len() > 200 || w.chars().any(|c| c.is_control()))
        {
            return Err(Error::invalid(format!(
                "custom words must be at most 200 bytes, without control characters: {}",
                w.chars().take(40).collect::<String>()
            )));
        }
        Ok(urls)
    }

    fn lists(&self) -> Vec<List> {
        if self.lists.is_empty() && self.words.is_empty() {
            List::ALL.to_vec()
        } else {
            self.lists.clone()
        }
    }

    /// The most requests it may send (its budget for agents).
    pub fn planned_requests(&self) -> usize {
        self.budget()
    }

    fn budget(&self) -> usize {
        if self.max_requests == 0 {
            DEFAULT_MAX_REQUESTS
        } else {
            self.max_requests.min(MAX_REQUESTS)
        }
    }

    fn options(&self, observed: Observed, sec: SecWords) -> Options {
        let d = Options::default();
        let mut words: Vec<String> = self
            .words
            .iter()
            .map(|w| w.trim().to_string())
            .filter(|w| !w.is_empty() && !w.starts_with('#'))
            .collect();
        let mut have: std::collections::HashSet<String> = words.iter().cloned().collect();
        words.extend(sec.content.into_iter().filter(|w| have.insert(w.clone())));
        Options {
            lists: self.lists(),
            words,
            extensions: if self.extensions.is_empty() {
                d.extensions
            } else {
                self.extensions.clone()
            },
            observed,
            param_words: sec.params,
            max_depth: self.max_depth,
            max_requests: self.budget(),
            params: self.params,
            routes: self.routes,
            exclude: self.exclude.clone(),
            seed: now_ms() as u64,
        }
    }

    fn config(&self) -> serde_json::Value {
        serde_json::json!({
            "urls": self.urls,
            "lists": self.lists().iter().map(|l| l.as_str()).collect::<Vec<_>>(),
            "words": self.words.len(),
            "extensions": self.extensions,
            "observed": self.observed,
            "params": self.params,
            "routes": self.routes,
            "max_depth": self.max_depth,
            "max_requests": self.budget(),
            "rate_per_s": self.rate,
            "max_duration_ms": self.max_duration_ms,
            "exclude": self.exclude,
            "session": self.session.as_ref().map(|s| &s.profile),
            "seclists": self.seclists.map(Size::as_str),
        })
    }

    fn describe(&self, urls: &[Url], observed: Option<&Observed>) -> String {
        let lists = self.lists();
        let mut what: Vec<String> = lists.iter().map(|l| l.as_str().to_string()).collect();
        if !self.words.is_empty() {
            what.push(format!("{} custom words", self.words.len()));
        }
        if let Some(z) = self.seclists {
            what.push(format!("SecLists ({})", z.as_str()));
        }
        if let Some(o) = observed
            && (o.dirs.len() + o.files.len()) > 0
        {
            what.push(format!(
                "{} names seen on the host",
                o.dirs.len() + o.files.len()
            ));
        }
        if self.routes {
            what.push("routes".into());
        }
        if self.params {
            what.push("parameters".into());
        }
        format!(
            "discover content under {}{} ({}), depth {}, up to {} requests at {}/s{}",
            urls[0],
            if urls.len() > 1 {
                format!(" (+{} more)", urls.len() - 1)
            } else {
                String::new()
            },
            what.join(", "),
            self.max_depth,
            self.budget(),
            self.rate,
            if self.exclude.is_empty() {
                String::new()
            } else {
                format!(", never {}", self.exclude.join(", "))
            },
        )
    }
}

impl Engine {
    /// Names already seen on the hosts of `urls`.
    fn observed_names(&self, urls: &[Url]) -> Result<Observed, Error> {
        let reader = self.store().flow_reader()?;
        let mut hosts = BTreeSet::new();
        let mut targets = Vec::new();
        for u in urls {
            if hosts.insert((u.host.clone(), u.port)) {
                targets.extend(reader.targets_on(&u.host, u.port, OBSERVED_TARGETS)?);
            }
        }
        let mut observed = Observed::from_targets(targets.iter().map(String::as_str));
        // Parameter names Param Miner learned on these hosts, most often
        // seen first. Names that need encoding in a query are left out.
        let hosts: Vec<String> = hosts.into_iter().map(|(h, _)| h).collect();
        let mut have: BTreeSet<String> = observed.params.iter().cloned().collect();
        for name in reader.miner_names("param", &hosts, crate::miner::LEARNED_PARAMS)? {
            let plain = name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b));
            if plain && have.insert(name.clone()) {
                observed.params.push(name);
            }
        }
        Ok(observed)
    }

    /// The SecLists words a discovery asked for.
    fn discovery_seclists(&self, spec: &DiscoverSpec) -> Result<SecWords, Error> {
        let Some(size) = spec.seclists else {
            return Ok(SecWords::default());
        };
        Ok(SecWords {
            content: self.seclists_words(SecKind::Content, size)?,
            params: self.seclists_words(SecKind::Params, size)?,
        })
    }

    /// Start a content discovery now, as `actor`.
    pub fn start_discovery(
        self: &Arc<Self>,
        actor: &Origin,
        spec: DiscoverSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module("discover")?;
        let urls = spec.validate()?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let observed = if spec.observed {
            self.observed_names(&urls)?
        } else {
            Observed::default()
        };
        let sec = self.discovery_seclists(&spec)?;
        let target = format!(
            "{}{}",
            urls[0],
            if urls.len() > 1 {
                format!(" (+{} more)", urls.len() - 1)
            } else {
                String::new()
            },
        );
        let total = spec.budget() as u64;
        let config = spec.config();
        let job = self.store().create_job(
            actor,
            "discover",
            &target,
            &[],
            &config,
            total,
            "discover.start",
            &config,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, "discover", &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run_discovery(engine, id, spec, urls, observed, sec, session, live, rx).await;
        });
        Ok(job)
    }

    /// What [`Self::start_discovery`] would start, without sending or
    /// storing anything: id 0, state `preview`.
    pub fn preview_discovery(
        &self,
        actor: &Origin,
        spec: &DiscoverSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module("discover")?;
        let urls = spec.validate()?;
        let observed = if spec.observed {
            Some(self.observed_names(&urls)?)
        } else {
            None
        };
        // Refuse a preview the start would refuse (no SecLists found).
        self.discovery_seclists(spec)?;
        Ok(JobRecord {
            id: 0,
            kind: "discover".into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: urls[0].to_string(),
            request_len: 0,
            request: Vec::new(),
            config: spec.config(),
            total: spec.budget() as u64,
            sent: 0,
            refused: 0,
            errors: 0,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            message: Some(spec.describe(&urls, observed.as_ref())),
            summary: None,
        })
    }
}

/// The raw HTTP/1.1 GET for a discovery request.
fn raw_request(req: &Request) -> Vec<u8> {
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nAccept-Encoding: gzip, deflate\r\nConnection: close\r\n\r\n",
        req.url.target(),
        req.url.authority(),
        oxytalon_crawl::USER_AGENT,
    )
    .into_bytes()
}

fn target_of(url: &Url) -> Target {
    Target {
        scheme: url.scheme,
        host: url.host.clone(),
        port: url.port,
        sni: None,
        http_version: oxytalon_model::HttpVersion::Http11,
    }
}

fn hit_extra(h: &Hit) -> serde_json::Value {
    serde_json::json!({
        "url": h.url,
        "kind": h.kind.as_str(),
        "label": h.label,
        "class": h.class,
        "reason": h.reason,
        "depth": h.depth,
        "location": h.location,
        "content_type": h.content_type,
    })
}

fn summary(d: &Discovery, rate: f64, done: bool) -> serde_json::Value {
    let mut v = serde_json::to_value(d.report()).unwrap_or_default();
    v["rate_per_s"] = serde_json::json!(rate);
    if done {
        let groups = d.lookalikes();
        let flagged: Vec<u64> = groups
            .iter()
            .filter(|g| g.likely_false_positive)
            .flat_map(|g| g.members.iter().copied())
            .collect();
        v["likely_false_positives"] = serde_json::json!(flagged);
        v["lookalikes"] = serde_json::to_value(groups).unwrap_or_default();
    }
    v
}

#[allow(clippy::too_many_arguments)]
async fn run_discovery(
    engine: Arc<Engine>,
    id: i64,
    spec: DiscoverSpec,
    urls: Vec<Url>,
    observed: Observed,
    sec: SecWords,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    mut ctl: tokio::sync::watch::Receiver<Control>,
) {
    let t = Tracker {
        engine: engine.clone(),
        id,
        kind: "discover",
        actor: live.actor.to_string(),
        p: std::sync::Mutex::new(oxytalon_store::JobProgress {
            state: "running".into(),
            total: spec.budget() as u64,
            started_ms: Some(now_ms()),
            ..Default::default()
        }),
        last: std::sync::Mutex::new(Instant::now()),
        stop: std::sync::Mutex::new(None),
    };
    t.flush(true);

    let mut d = Discovery::new(&urls, spec.options(observed, sec));
    let mut send_opts = SendOptions::new(live.actor.clone());
    send_opts.timeout = Duration::from_millis(DEFAULT_TIMEOUT_MS);
    let limits = engine.decode_limits();
    let mut rate = spec.rate;
    let mut min_interval = Duration::from_secs_f64(1.0 / rate.max(0.001));
    let deadline = (spec.max_duration_ms > 0)
        .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms));
    let (mut sent, mut refused, mut errors) = (0u64, 0u64, 0u64);
    let mut was_cancelled = false;
    let mut last_send = Instant::now() - min_interval;
    let source = |label: &str| FlowSource {
        component: "discover".into(),
        job_id: Some(id),
        identity: spec.session.as_ref().map(|s| s.profile.clone()),
        test: Some(label.chars().take(200).collect()),
        person: None,
    };

    loop {
        if !runnable(&mut ctl, &t).await {
            was_cancelled = true;
            break;
        }
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            t.request_stop("time limit reached".into());
            d.stop("time limit reached");
            break;
        }
        if matches!(live.actor, Origin::Agent(_)) && engine.agents_stopped() {
            was_cancelled = true;
            break;
        }
        let req = match d.step() {
            Step::Done => break,
            Step::Fetch(r) => r,
        };

        let wait = min_interval.saturating_sub(last_send.elapsed());
        if !wait.is_zero() {
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = cancelled(ctl.clone()) => { was_cancelled = true; break; }
            }
        }
        if !engine.team_turn(&ctl).await {
            was_cancelled = true;
            break;
        }
        last_send = Instant::now();

        let raw = raw_request(&req);
        let target = target_of(&req.url);
        let result = match &session {
            Some(u) => engine
                .session_send(u, &live.actor, &target, &raw, &send_opts, true)
                .await
                .map(|s| s.sent),
            None => oxytalon_replay::send(engine.connector(), &target, &raw, &send_opts).await,
        };
        sent += 1;
        let sent_flow = match result {
            Ok(s) => s,
            Err(e) => {
                errors += 1;
                tracing::warn!(job = id, error = %e.message, "discovery send failed");
                d.record(req.id, &no_response());
                continue;
            }
        };
        let refused_here = sent_flow.refusal.is_some();
        let label = format!("{}: {}", req.kind.as_str(), req.label);
        let flow_id = match engine.store_flow_as(&sent_flow.flow, source(&label)) {
            Ok(fid) => Some(fid),
            Err(e) => {
                tracing::warn!(job = id, error = %e.message, "discovery flow not stored");
                None
            }
        };
        if refused_here {
            refused += 1;
        } else if sent_flow.flow.response.is_none() {
            errors += 1;
        }
        let (status, content_type, body) = response_parts(&sent_flow.flow, &limits);
        let head = sent_flow
            .flow
            .response
            .as_ref()
            .map(|r| r.head.clone())
            .unwrap_or_default();
        let location = header_value(&head, "location");
        let retry_after = header_value(&head, "retry-after")
            .trim()
            .parse::<u64>()
            .ok();
        // Judging the answer compares bodies (an echoing endpoint by word
        // similarity over whole pages): run it on a blocking thread so a big
        // page never pins a runtime worker and holds up the daemon's other
        // work. `d` makes the round trip so the loop keeps ownership.
        let req_id = req.id;
        let (d_back, outcome) = tokio::task::spawn_blocking(move || {
            let resp = if refused_here || status == 0 {
                no_response()
            } else {
                Response {
                    status: Some(status),
                    location: (!location.is_empty()).then_some(location.as_str()),
                    content_type: &content_type,
                    body: &body,
                    retry_after,
                }
            };
            let outcome = d.record(req_id, &resp);
            (d, outcome)
        })
        .await
        .expect("discovery record thread panicked");
        d = d_back;
        if let Some(h) = &outcome.hit {
            let _ = engine.store().insert_job_result(&JobResult {
                job_id: id,
                seq: h.seq,
                flow_id,
                payloads: vec![Some(h.label.clone())],
                status: Some(h.status),
                length: sent_flow
                    .flow
                    .response
                    .as_ref()
                    .map(|r| r.body.len() as u64),
                time_ms: sent_flow.flow.duration_ms,
                words: None,
                lines: None,
                matches: Vec::new(),
                anomalies: Vec::new(),
                error: None,
                refused: false,
                extra: Some(hit_extra(h)),
                outcome: None,
            });
        }
        if let Some(secs) = outcome.backoff_s {
            // Throttled: wait, then go on at half the rate.
            rate = (rate / 2.0).max(MIN_RATE);
            min_interval = Duration::from_secs_f64(1.0 / rate);
            tracing::info!(
                job = id,
                wait_s = secs,
                rate,
                "discovery throttled; slowing down"
            );
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
                _ = cancelled(ctl.clone()) => { was_cancelled = true; break; }
            }
        }

        {
            let mut p = t.lock();
            p.sent = sent;
            p.refused = refused;
            p.errors = errors;
            p.summary = Some(summary(&d, rate, false));
        }
        t.flush(false);
    }

    // Grouping look-alike answers compares many pages: off the runtime's
    // threads, so it never holds up the daemon's other work.
    let done = tokio::task::spawn_blocking(move || summary(&d, rate, true))
        .await
        .unwrap_or_default();
    {
        let mut p = t.lock();
        p.sent = sent;
        p.refused = refused;
        p.errors = errors;
        p.summary = Some(done);
    }
    t.finish(&live, was_cancelled, None);
}

fn no_response() -> Response<'static> {
    Response {
        status: None,
        location: None,
        content_type: "",
        body: &[],
        retry_after: None,
    }
}
