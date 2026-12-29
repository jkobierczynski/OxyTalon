//! The crawl job: drive [`oxytalon_crawl`] by fetching each page it asks
//! for through the scope-checked connector (optionally under a session
//! profile), recording every exchange as a flow, and feeding the response
//! back so the crawler can follow links and forms.
//!
//! A crawl is a Send-class job like a fuzz or active scan: created in the
//! store (audited `crawl.start`), run on the engine's runtime, with
//! progress, pause and cancel. Pages become seed flows (origin = the job's
//! actor); replay, fuzzing and scans start from them. The crawler decides
//! *what* to fetch and parses *what came back*; the engine never widens
//! scope, so a page outside the engagement is refused, counted and listed.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use oxytalon_crawl::{Crawl, Options, Report, Request, Step};
use oxytalon_model::{Error, Origin};
use oxytalon_replay::{SendOptions, Target};
use oxytalon_store::{JobRecord, JobResult, now_ms};
use serde::Serialize;

use crate::Engine;
use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::session::SessionSel;
use crate::session::SessionUse;

/// Longest a crawl request may take.
const DEFAULT_TIMEOUT_MS: u64 = 20_000;
/// Default crawl rate (requests per second).
pub const DEFAULT_RATE: f64 = 10.0;
/// Upper bound on pages, whatever the spec asks.
pub const MAX_PAGES: usize = oxytalon_crawl::MAX_PAGES;

/// What to crawl and how.
#[derive(Debug, Clone)]
pub struct CrawlSpec {
    /// Absolute http(s) seed URLs.
    pub seeds: Vec<String>,
    pub max_depth: u32,
    pub max_pages: usize,
    /// Per-host page cap (0: none).
    pub per_host: usize,
    /// Only follow links on the seed hosts (and `extra_hosts`).
    pub same_host: bool,
    pub extra_hosts: Vec<String>,
    pub include_forms: bool,
    pub submit_forms: bool,
    pub follow_robots: bool,
    /// Requests per second.
    pub rate: f64,
    /// Stop after this long (0: no limit).
    pub max_duration_ms: u64,
    /// Crawl under this session profile (cookies, headers, macros).
    pub session: Option<SessionSel>,
}

impl Default for CrawlSpec {
    fn default() -> Self {
        CrawlSpec {
            seeds: Vec::new(),
            max_depth: 3,
            max_pages: 500,
            per_host: 0,
            same_host: true,
            extra_hosts: Vec::new(),
            include_forms: true,
            submit_forms: false,
            follow_robots: true,
            rate: DEFAULT_RATE,
            max_duration_ms: 0,
            session: None,
        }
    }
}

impl CrawlSpec {
    fn options(&self) -> Options {
        Options {
            max_depth: self.max_depth,
            max_pages: self.max_pages.clamp(1, MAX_PAGES),
            per_host: self.per_host,
            same_host: self.same_host,
            extra_hosts: self
                .extra_hosts
                .iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty())
                .collect(),
            include_forms: self.include_forms,
            submit_forms: self.submit_forms,
            follow_robots: self.follow_robots,
            user_agent: oxytalon_crawl::USER_AGENT.to_string(),
        }
    }

    /// Check the spec and return the valid seed URLs.
    pub fn validate(&self) -> Result<Vec<oxytalon_crawl::Url>, Error> {
        let seeds: Vec<oxytalon_crawl::Url> = self
            .seeds
            .iter()
            .filter_map(|s| oxytalon_crawl::Url::parse(s))
            .collect();
        if seeds.is_empty() {
            return Err(Error::invalid(
                "give at least one absolute http(s) seed URL to crawl",
            ));
        }
        if self.max_depth > 50 {
            return Err(Error::invalid("the crawl depth must be 50 or less"));
        }
        if !(self.rate > 0.0 && self.rate <= 1000.0) {
            return Err(Error::invalid(
                "the crawl rate must be between 0 and 1000/s",
            ));
        }
        Ok(seeds)
    }

    fn config(&self) -> serde_json::Value {
        serde_json::json!({
            "seeds": self.seeds,
            "max_depth": self.max_depth,
            "max_pages": self.max_pages.min(MAX_PAGES),
            "per_host": self.per_host,
            "same_host": self.same_host,
            "extra_hosts": self.extra_hosts,
            "include_forms": self.include_forms,
            "submit_forms": self.submit_forms,
            "follow_robots": self.follow_robots,
            "rate_per_s": self.rate,
            "max_duration_ms": self.max_duration_ms,
            "session": self.session.as_ref().map(|s| &s.profile),
        })
    }
}

/// The result of a crawl, for the report.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CrawlReport {
    pub pages: usize,
    pub discovered: usize,
    pub excluded: usize,
    #[serde(flatten)]
    pub report: Report,
}

impl Engine {
    /// Start a crawl now, as `actor`.
    pub fn start_crawl(
        self: &Arc<Self>,
        actor: &Origin,
        spec: CrawlSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module("crawl")?;
        let seeds = spec.validate()?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let target = format!(
            "{}{}",
            seeds[0],
            if seeds.len() > 1 {
                format!(" (+{} more)", seeds.len() - 1)
            } else {
                String::new()
            },
        );
        let total = spec.max_pages.clamp(1, MAX_PAGES) as u64;
        let job = self.store().create_job(
            actor,
            "crawl",
            &target,
            &[],
            &spec.config(),
            total,
            "crawl.start",
            &spec.config(),
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, "crawl", &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run_crawl(engine, id, spec, session, live, rx).await;
        });
        Ok(job)
    }

    /// What [`Self::start_crawl`] would start, without sending or storing
    /// anything: id 0, state `preview`.
    pub fn preview_crawl(&self, actor: &Origin, spec: &CrawlSpec) -> Result<JobRecord, Error> {
        self.require_module("crawl")?;
        let seeds = spec.validate()?;
        let total = spec.max_pages.clamp(1, MAX_PAGES) as u64;
        let message = format!(
            "crawl {} seed(s) ({}), depth {}, up to {} pages{}{}",
            seeds.len(),
            if spec.same_host {
                "same host only"
            } else {
                "any host in scope"
            },
            spec.max_depth,
            total,
            if spec.follow_robots {
                ", obeying robots.txt"
            } else {
                ", ignoring robots.txt"
            },
            if spec.submit_forms {
                ", submitting POST forms"
            } else if spec.include_forms {
                ", following GET forms"
            } else {
                ""
            },
        );
        Ok(JobRecord {
            id: 0,
            kind: "crawl".into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: seeds[0].to_string(),
            request_len: 0,
            request: Vec::new(),
            config: spec.config(),
            total,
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
}

/// Build the raw HTTP/1.1 request for a crawl step.
fn raw_request(req: &Request) -> Vec<u8> {
    let authority = req.url.authority();
    let mut h = format!(
        "{} {} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {}\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Encoding: gzip, deflate\r\nConnection: close\r\n",
        req.method,
        req.url.target(),
        oxytalon_crawl::USER_AGENT,
    );
    if req.method == "POST" {
        if !req.content_type.is_empty() {
            h.push_str(&format!("Content-Type: {}\r\n", req.content_type));
        }
        h.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    h.push_str("\r\n");
    let mut out = h.into_bytes();
    out.extend_from_slice(&req.body);
    out
}

fn target_of(req: &Request) -> Target {
    Target {
        scheme: req.url.scheme,
        host: req.url.host.clone(),
        port: req.url.port,
        sni: None,
        http_version: oxytalon_model::HttpVersion::Http11,
    }
}

/// The response's status, decoded body and lower-case content type from a
/// recorded flow.
pub(crate) fn response_parts(
    flow: &oxytalon_model::NewFlow,
    limits: &oxytalon_http::DecodeLimits,
) -> (u16, String, Vec<u8>) {
    let Some(resp) = &flow.response else {
        return (0, String::new(), Vec::new());
    };
    let status = flow.status.unwrap_or(0);
    let content_type = header_value(&resp.head, "content-type")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let decoded =
        oxytalon_http::decode_message(&resp.head, &resp.body, resp.body_truncated, limits);
    (status, content_type, decoded.body)
}

/// The first value of header `name` from an HTTP/1.x head, case-insensitive.
pub(crate) fn header_value(head: &[u8], name: &str) -> String {
    let text = String::from_utf8_lossy(head);
    for line in text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            return v.trim().to_string();
        }
    }
    String::new()
}

async fn run_crawl(
    engine: Arc<Engine>,
    id: i64,
    spec: CrawlSpec,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    mut ctl: tokio::sync::watch::Receiver<Control>,
) {
    let t = Tracker {
        engine: engine.clone(),
        id,
        kind: "crawl",
        actor: live.actor.to_string(),
        p: std::sync::Mutex::new(oxytalon_store::JobProgress {
            state: "running".into(),
            total: spec.max_pages.clamp(1, MAX_PAGES) as u64,
            started_ms: Some(now_ms()),
            ..Default::default()
        }),
        last: std::sync::Mutex::new(Instant::now()),
        stop: std::sync::Mutex::new(None),
    };
    t.flush(true);

    let opts = spec.options();
    let mut crawl = Crawl::new(&spec.seeds, opts);
    let mut send_opts = SendOptions::new(live.actor.clone());
    send_opts.timeout = Duration::from_millis(DEFAULT_TIMEOUT_MS);
    let limits = engine.decode_limits();
    let min_interval = Duration::from_secs_f64(1.0 / spec.rate.max(0.001));
    let deadline = (spec.max_duration_ms > 0)
        .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms));
    let sent = AtomicU64::new(0);
    let refused = AtomicU64::new(0);
    let errors = AtomicU64::new(0);
    let mut was_cancelled = false;
    let mut last_send = Instant::now() - min_interval;

    loop {
        if !runnable(&mut ctl, &t).await {
            was_cancelled = true;
            break;
        }
        if let Some(d) = deadline
            && Instant::now() >= d
        {
            t.request_stop("time limit reached".into());
            break;
        }
        if matches!(live.actor, Origin::Agent(_)) && engine.agents_stopped() {
            was_cancelled = true;
            break;
        }
        let step = crawl.step();
        let (req, is_robots) = match step {
            Step::Done => break,
            Step::Robots(url) => (
                Request {
                    url,
                    method: "GET".into(),
                    depth: 0,
                    body: Vec::new(),
                    content_type: String::new(),
                    via: "robots",
                },
                true,
            ),
            Step::Fetch(req) => (req, false),
        };

        // Rate limit.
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
        let target = target_of(&req);
        let result = match &session {
            Some(u) => engine
                .session_send(u, &live.actor, &target, &raw, &send_opts, true)
                .await
                .map(|s| s.sent),
            None => oxytalon_replay::send(engine.connector(), &target, &raw, &send_opts).await,
        };

        let sent_flow = match result {
            Ok(s) => s,
            Err(e) => {
                errors.fetch_add(1, Ordering::SeqCst);
                tracing::warn!(job = id, error = %e.message, "crawl send failed");
                continue;
            }
        };
        let refused_here = sent_flow.refusal.is_some();
        // Record the exchange as a seed flow (origin = the job's actor).
        let flow_id = match engine.store().insert_flow(&sent_flow.flow) {
            Ok(fid) => Some(fid.0),
            Err(e) => {
                tracing::warn!(job = id, error = %e.message, "crawl flow not stored");
                None
            }
        };
        let (status, content_type, body) = response_parts(&sent_flow.flow, &limits);
        if refused_here {
            refused.fetch_add(1, Ordering::SeqCst);
        } else if sent_flow.flow.response.is_none() {
            errors.fetch_add(1, Ordering::SeqCst);
        }

        if is_robots {
            let text = if (200..300).contains(&status) {
                String::from_utf8_lossy(&body).into_owned()
            } else {
                String::new()
            };
            crawl.set_robots(&req.url.host, &text);
        } else {
            sent.fetch_add(1, Ordering::SeqCst);
            let seq = sent.load(Ordering::SeqCst);
            let _ = engine.store().insert_job_result(&JobResult {
                job_id: id,
                seq,
                flow_id,
                payloads: vec![Some(req.via.to_string())],
                status: (status != 0).then_some(status),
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
                error: sent_flow.flow.error.clone(),
                refused: refused_here,
                extra: Some(serde_json::json!({ "url": req.url.to_string(), "depth": req.depth })),
                outcome: None,
            });
            if !refused_here {
                crawl.record(&req, status, &content_type, &body);
            }
        }

        {
            let mut p = t.lock();
            p.sent = sent.load(Ordering::SeqCst);
            p.refused = refused.load(Ordering::SeqCst);
            p.errors = errors.load(Ordering::SeqCst);
            p.summary = Some(crawl_summary(&crawl.report(), crawl.pages()));
        }
        t.flush(false);
    }

    {
        let report = crawl.report();
        let mut p = t.lock();
        p.sent = sent.load(Ordering::SeqCst);
        p.refused = refused.load(Ordering::SeqCst);
        p.errors = errors.load(Ordering::SeqCst);
        p.summary = Some(crawl_summary(&report, crawl.pages()));
    }
    t.finish(&live, was_cancelled, None);
}

fn crawl_summary(report: &Report, pages: usize) -> serde_json::Value {
    serde_json::json!({
        "pages": pages,
        "discovered": report.visited.len() + report.excluded.len(),
        "excluded": report.excluded.len(),
        "robots_hosts": report.robots_hosts,
    })
}
