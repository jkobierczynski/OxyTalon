//! The `job` step of a workflow: start one of OxyTalon's tools as a job,
//! wait for it to end and hand what it found to the next steps.
//!
//! The child job is started through the tool's ordinary `start_*` entry
//! point as the workflow's actor, so scope, the module switches and the
//! tool's own limits apply unchanged. On top of that the workflow's
//! execution policy holds:
//!
//! - the tool must be listed in the policy's `tools` (also checked when the
//!   workflow is compiled);
//! - every target (seed URL, flow, subtree) must be on one of the policy's
//!   hosts;
//! - the job gets at most what is left of the run's request budget and of
//!   the workflow's daily cap (set aside before it starts, the unused part
//!   given back after), at most the policy's rate, and at most the time
//!   left on the run's wall clock;
//! - the requests it sent count against the run's budget afterwards;
//! - it is cancelled when the workflow is cancelled, its time is up or the
//!   kill switch stops an agent's run.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use oxytalon_active::{PointOptions, Policy as ActivePolicy, RuleSetting};
use oxytalon_crawl::Url;
use oxytalon_model::{Error, Origin};
use oxytalon_store::{FindingFilter, JobRecord, ResultQuery, job_state_live};
use oxytalon_workflow::{HostError, JobDone, JobRequest};
use serde_json::{Map, Value, json};

use crate::Engine;
use crate::active::{ActiveLimits, ActiveSpec, ActiveTargetSel, VerifyLevel};
use crate::api_authz::ApiAuthzSpec;
use crate::api_infer::InferApiSpec;
use crate::api_undocumented::ApiUndocumentedReq;
use crate::apis::ApiFilter;
use crate::browser_crawl::BrowserCrawlSpec;
use crate::crawl::CrawlSpec;
use crate::discover::DiscoverSpec;
use crate::dom_scan::DomScanSpec;
use crate::jobs::{FollowRedirects, FuzzSpec, JobLimits, JobSource, PointSpec};
use crate::jschunk_fetch::JsChunkFetchSpec;
use crate::jsmap_fetch::JsMapFetchSpec;
use crate::mine::MineSpec;
use crate::session::SessionSel;
use crate::smuggle::SmuggleSpec;
use crate::templates::{TemplateLimits, TemplateScanSpec, TemplateTargets};
use crate::workflow_policy::Guard;
use oxytalon_fuzz::{Attack, PayloadSet};

/// How often a running child job is looked at.
const POLL: Duration = Duration::from_millis(300);
/// Most flow ids, findings, URLs or other items a result lists.
pub const MAX_LISTED: usize = 1000;
/// Most targets (seeds, URLs, flows) one job step may name.
const MAX_TARGETS: usize = 200;

/// Start the job a step asks for and wait for it. `stop` says whether the
/// run was cancelled (the child is then cancelled too).
pub(crate) async fn run_job_step(
    engine: &Arc<Engine>,
    actor: &Origin,
    guard: &mut Guard,
    tokens_approved: bool,
    req: JobRequest,
    stop: &(dyn Fn() -> bool + Send + Sync),
) -> Result<JobDone, HostError> {
    let agent = matches!(actor, Origin::Agent(_));
    if agent && engine.agents_stopped() {
        return Err(HostError::Stopped(
            "agents are stopped (kill switch)".into(),
        ));
    }
    if let Some(why) = guard.expired() {
        return Err(HostError::Stopped(why));
    }
    if !guard.policy.tools.contains(&req.tool) {
        guard.note_refusal();
        return Err(refusal(
            guard,
            format!("the policy's tools do not list {}", req.tool),
        ));
    }
    let params: Map<String, Value> = match serde_json::from_str::<Value>(&req.params) {
        Ok(Value::Object(m)) => m,
        Ok(_) => return Ok(failed("params must be a JSON object")),
        Err(e) => return Ok(failed(format!("params are not JSON: {e}"))),
    };

    if INLINE_TOOLS.contains(&req.tool.as_str()) {
        return inline(engine, actor, &req.tool, &params, guard).await;
    }

    // The tool starts directly, not as an action of its own, so what the
    // agent policy checks on one is checked here.
    if !tokens_approved
        && let Err(why) =
            engine.may_carry_params(actor, &Value::Object(params.clone()), &req.origins)
    {
        guard.note_refusal();
        return Err(refusal(
            guard,
            format!("{why} ({})", crate::workflows::ASK_A_PERSON),
        ));
    }

    let allowance = u64::from(req.requests_left.min(guard.remaining()));
    if allowance == 0 {
        return Err(HostError::Stopped(format!(
            "the workflow's request budget is used; the {} job does not start",
            req.tool
        )));
    }
    let workflow = guard.workflow().to_string();
    let reserved = engine
        .reserve_workflow_daily_n(&workflow, guard.policy.daily_cap, allowance)
        .map_err(HostError::Stopped)?;
    let limits = Limits {
        requests: reserved,
        rate: guard.policy.rate,
        duration_ms: guard
            .time_left()
            .map(|d| (d.as_millis() as u64).max(1))
            .unwrap_or(0),
    };

    let started = match start(engine, actor, &req.tool, &params, &limits, guard).await {
        Ok(Started::Job(j)) => j,
        Ok(Started::Refused(why)) => {
            engine.refund_workflow_daily(&workflow, reserved);
            guard.note_refusal();
            return Err(refusal(guard, why));
        }
        Err(e) => {
            engine.refund_workflow_daily(&workflow, reserved);
            return Ok(failed(e.message));
        }
    };

    let id = started.id;
    let mut cancelled: Option<String> = None;
    let job = loop {
        if cancelled.is_none() {
            let why = if stop() {
                Some("the workflow was cancelled".to_string())
            } else if agent && engine.agents_stopped() {
                Some("agents are stopped (kill switch)".to_string())
            } else {
                guard.expired()
            };
            if let Some(why) = why {
                let _ = engine.control_job(actor, id, crate::jobs::JobOp::Cancel);
                cancelled = Some(why);
            }
        }
        match engine.get_job(id) {
            Ok(j) if !job_state_live(&j.state) => break j,
            Ok(_) => {}
            Err(e) => {
                engine.refund_workflow_daily(&workflow, reserved);
                return Ok(failed(format!("job #{id} went away: {}", e.message)));
            }
        }
        tokio::time::sleep(POLL).await;
    };

    let sent = job.sent;
    if sent < reserved {
        engine.refund_workflow_daily(&workflow, reserved - sent);
    } else if sent > reserved {
        let _ = engine.reserve_workflow_daily_n(&workflow, u32::MAX, sent - reserved);
    }
    let sent32 = u32::try_from(sent).unwrap_or(u32::MAX);
    guard.charge(sent32);
    if let Some(why) = cancelled {
        return Err(HostError::Stopped(format!(
            "{why}; {} job #{id} was cancelled",
            req.tool
        )));
    }
    let output = if job.state == "failed" {
        Err(format!(
            "{} job #{id} failed: {}",
            req.tool,
            job.message.as_deref().unwrap_or("no reason given")
        ))
    } else {
        Ok(result(engine, &req.tool, &job).to_string())
    };
    Ok(JobDone {
        output,
        job_id: Some(id),
        sent: sent32,
    })
}

/// Tools that send nothing and are not jobs: they run at once on stored
/// data and hand their answer on.
const INLINE_TOOLS: &[&str] = &["api_rematch", "api_infer"];

/// The params an inline tool reads.
struct InlineParams {
    api: Option<i64>,
    hosts: Vec<String>,
    limit: u32,
    title: Option<String>,
}

/// Run an inline tool: `api_rematch` (refresh an API model's coverage from
/// stored flows) or `api_infer` (build an API model from captured traffic
/// of the given hosts). Neither sends a request.
async fn inline(
    engine: &Arc<Engine>,
    actor: &Origin,
    tool: &str,
    params: &Map<String, Value>,
    guard: &mut Guard,
) -> Result<JobDone, HostError> {
    let allowed = allowed_keys(tool);
    if let Some(k) = params.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Ok(failed(format!(
            "{tool} does not take {k:?}; it takes {}",
            allowed.join(", ")
        )));
    }
    let p = P { m: params };
    let read = || -> Result<InlineParams, Error> {
        Ok(InlineParams {
            api: p.u64("api")?.map(|n| n as i64),
            hosts: p.list("hosts")?,
            limit: p.u64("limit")?.unwrap_or(0).min(u64::from(u32::MAX)) as u32,
            title: p.str("title")?,
        })
    };
    let InlineParams {
        api,
        hosts,
        limit,
        title,
    } = match read() {
        Ok(v) => v,
        Err(e) => return Ok(failed(e.message)),
    };
    if let Some(h) = hosts.iter().find(|h| !guard.policy.allows_host(h)) {
        guard.note_refusal();
        return Err(refusal(
            guard,
            format!("{tool} would read {h}, which the policy's hosts do not allow"),
        ));
    }
    let engine = engine.clone();
    let actor = actor.clone();
    let tool = tool.to_string();
    let out = tokio::task::spawn_blocking(move || match tool.as_str() {
        "api_rematch" => match api {
            Some(id) => engine.rematch_api(&actor, id, limit),
            None => Err(Error::invalid(
                "api_rematch needs api (a stored model's id)",
            )),
        },
        _ => engine.infer_api(
            &actor,
            &InferApiSpec {
                title,
                hosts,
                limit,
            },
        ),
    })
    .await
    .map_err(|e| HostError::Failed(format!("the step's task failed: {e}")))?;
    Ok(JobDone {
        output: out.map(|v| v.to_string()).map_err(|e| e.message),
        job_id: None,
        sent: 0,
    })
}

fn failed(why: impl Into<String>) -> JobDone {
    JobDone {
        output: Err(why.into()),
        job_id: None,
        sent: 0,
    }
}

fn refusal(guard: &Guard, why: String) -> HostError {
    if guard.policy.stop_on_refusal {
        HostError::Stopped(format!("refused by policy (stop_on_refusal): {why}"))
    } else {
        HostError::Refused(why)
    }
}

/// What the policy leaves the child job.
struct Limits {
    requests: u64,
    rate: f64,
    /// 0: no wall clock (a debug session).
    duration_ms: u64,
}

impl Limits {
    fn requests(&self, asked: Option<u64>) -> u64 {
        asked
            .filter(|n| *n > 0)
            .map_or(self.requests, |n| n.min(self.requests))
    }

    fn rate(&self, asked: Option<f64>) -> f64 {
        asked
            .filter(|r| r.is_finite() && *r > 0.0)
            .map_or(self.rate, |r| r.min(self.rate))
    }

    fn duration(&self, asked: Option<u64>) -> u64 {
        match (asked.filter(|n| *n > 0), self.duration_ms) {
            (Some(a), 0) => a,
            (Some(a), d) => a.min(d),
            (None, d) => d,
        }
    }
}

enum Started {
    Job(Box<JobRecord>),
    /// A target the policy does not allow; nothing started.
    Refused(String),
}

/// The params a tool reads; anything else is refused by name.
fn allowed_keys(tool: &str) -> &'static [&'static str] {
    match tool {
        "crawl" => &[
            "seeds",
            "max_depth",
            "max_pages",
            "rate",
            "forms",
            "submit_forms",
            "max_duration_ms",
            "session_profile",
        ],
        "browser_crawl" => &[
            "seeds",
            "max_states",
            "max_depth",
            "max_requests",
            "rate",
            "js_seeds",
            "submit_posts",
            "max_duration_ms",
            "session_profile",
        ],
        "discover" => &[
            "urls",
            "max_depth",
            "max_requests",
            "rate",
            "observed",
            "params",
            "max_duration_ms",
            "session_profile",
        ],
        "mine" => &[
            "flows",
            "url",
            "max_requests",
            "rate",
            "per_endpoint",
            "cache",
            "max_duration_ms",
            "session_profile",
        ],
        "active_scan" => &[
            "flows",
            "url",
            "api",
            "operations",
            "tags",
            "path",
            "include_unsafe",
            "rules",
            "max_requests",
            "rate",
            "found_inputs",
            "intrusive",
            "max_duration_ms",
            "session_profile",
        ],
        "js_map_fetch" => &[
            "host",
            "assets",
            "guess",
            "max_requests",
            "rate",
            "max_duration_ms",
            "session_profile",
        ],
        "js_chunk_fetch" => &[
            "host",
            "assets",
            "retry",
            "follow",
            "max_requests",
            "rate",
            "max_duration_ms",
            "session_profile",
        ],
        "api_undocumented" => &[
            "api",
            "server",
            "kinds",
            "include_unsafe",
            "max_requests",
            "rate",
            "max_duration_ms",
            "session_profile",
        ],
        "api_rematch" => &["api", "limit"],
        "api_infer" => &["hosts", "title", "limit"],
        "dom_scan" => &[
            "urls",
            "max_pages",
            "max_requests",
            "rate",
            "max_duration_ms",
        ],
        "fuzz" => &[
            "flow",
            "url",
            "request",
            "points",
            "attack",
            "payloads",
            "sets",
            "max_requests",
            "rate",
            "concurrency",
            "baseline",
            "grep_payloads",
            "session_profile",
        ],
        "template_scan" => &["urls", "ids", "tags", "severities", "max_requests", "rate"],
        "smuggle" => &[
            "flows",
            "url",
            "techniques",
            "max_requests",
            "rate",
            "per_endpoint",
            "max_duration_ms",
        ],
        "api_authz" => &[
            "api",
            "identities",
            "operations",
            "tags",
            "path",
            "include_unsafe",
            "max_requests",
            "rate",
            "max_duration_ms",
        ],
        _ => &[],
    }
}

/// A param read from the step's JSON.
struct P<'a> {
    m: &'a Map<String, Value>,
}

impl P<'_> {
    fn u64(&self, k: &str) -> Result<Option<u64>, Error> {
        match self.m.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Number(n)) => n
                .as_u64()
                .map(Some)
                .ok_or_else(|| Error::invalid(format!("{k} must be a whole number"))),
            Some(Value::String(s)) => s
                .trim()
                .parse()
                .map(Some)
                .map_err(|_| Error::invalid(format!("{k} must be a whole number"))),
            Some(_) => Err(Error::invalid(format!("{k} must be a whole number"))),
        }
    }

    fn f64(&self, k: &str) -> Result<Option<f64>, Error> {
        match self.m.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Number(n)) => Ok(n.as_f64()),
            Some(Value::String(s)) => s
                .trim()
                .parse()
                .map(Some)
                .map_err(|_| Error::invalid(format!("{k} must be a number"))),
            Some(_) => Err(Error::invalid(format!("{k} must be a number"))),
        }
    }

    fn bool(&self, k: &str, default: bool) -> Result<bool, Error> {
        match self.m.get(k) {
            None | Some(Value::Null) => Ok(default),
            Some(Value::Bool(b)) => Ok(*b),
            Some(Value::String(s)) if s == "true" => Ok(true),
            Some(Value::String(s)) if s == "false" => Ok(false),
            Some(_) => Err(Error::invalid(format!("{k} must be true or false"))),
        }
    }

    fn str(&self, k: &str) -> Result<Option<String>, Error> {
        match self.m.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.trim().to_string())),
            Some(_) => Err(Error::invalid(format!("{k} must be text"))),
        }
    }

    /// A list given as a JSON array, or as text with one item per line (or
    /// separated by commas or spaces), as `{{job.urls}}` renders.
    fn list(&self, k: &str) -> Result<Vec<String>, Error> {
        self.list_max(k, MAX_TARGETS)
    }

    fn list_max(&self, k: &str, max: usize) -> Result<Vec<String>, Error> {
        let items: Vec<String> = match self.m.get(k) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::String(s)) => s
                .split(|c: char| c == '\n' || c == ',' || c.is_whitespace())
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect(),
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| match v {
                    Value::String(s) => Ok(s.trim().to_string()),
                    Value::Number(n) => Ok(n.to_string()),
                    _ => Err(Error::invalid(format!("{k} must list text or numbers"))),
                })
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .filter(|x| !x.is_empty())
                .collect(),
            Some(_) => {
                return Err(Error::invalid(format!(
                    "{k} must be a list (a JSON array, or one item per line)"
                )));
            }
        };
        if items.len() > max {
            return Err(Error::invalid(format!(
                "{k} names {} items; at most {max}",
                items.len()
            )));
        }
        Ok(items)
    }

    fn session(&self) -> Result<Option<SessionSel>, Error> {
        Ok(self.str("session_profile")?.map(SessionSel::named))
    }
}

/// Start the tool's job, after checking its targets against the policy.
async fn start(
    engine: &Arc<Engine>,
    actor: &Origin,
    tool: &str,
    params: &Map<String, Value>,
    lim: &Limits,
    guard: &Guard,
) -> Result<Started, Error> {
    let allowed = allowed_keys(tool);
    if let Some(k) = params.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(Error::invalid(format!(
            "{tool} does not take {k:?}; it takes {}",
            allowed.join(", ")
        )));
    }
    let p = P { m: params };

    // Hosts the job starts from, checked against the policy.
    let check_urls = |urls: &[String]| -> Result<Option<String>, Error> {
        if urls.is_empty() {
            return Err(Error::invalid(format!("{tool} needs at least one URL")));
        }
        for u in urls {
            let parsed = Url::parse(u)
                .ok_or_else(|| Error::invalid(format!("{u:?} is not an http(s) URL")))?;
            if let Err(e) = engine.may_look_up(actor, &parsed.host, parsed.port) {
                return Ok(Some(e.message));
            }
            if !guard.policy.allows_host(&parsed.host) {
                return Ok(Some(format!(
                    "{tool} would start at {}, which the policy's hosts do not allow",
                    parsed.host
                )));
            }
        }
        Ok(None)
    };

    let job = match tool {
        "crawl" => {
            let seeds = p.list("seeds")?;
            if let Some(why) = check_urls(&seeds)? {
                return Ok(Started::Refused(why));
            }
            let mut s = CrawlSpec {
                seeds,
                include_forms: p.bool("forms", true)?,
                submit_forms: p.bool("submit_forms", false)?,
                session: p.session()?,
                ..CrawlSpec::default()
            };
            if let Some(d) = p.u64("max_depth")? {
                s.max_depth = d as u32;
            }
            let pages = lim.requests(p.u64("max_pages")?.or(Some(s.max_pages as u64)));
            s.max_pages = pages as usize;
            s.rate = lim.rate(p.f64("rate")?.or(Some(s.rate)));
            s.max_duration_ms = lim.duration(p.u64("max_duration_ms")?);
            engine.start_crawl(actor, s)?
        }
        "browser_crawl" => {
            let seeds = p.list("seeds")?;
            if let Some(why) = check_urls(&seeds)? {
                return Ok(Started::Refused(why));
            }
            let mut s = BrowserCrawlSpec {
                seeds,
                js_seeds: p.bool("js_seeds", false)?,
                submit_posts: p.bool("submit_posts", false)?,
                session: p.session()?,
                ..BrowserCrawlSpec::default()
            };
            if let Some(n) = p.u64("max_states")? {
                s.max_states = n as usize;
            }
            if let Some(d) = p.u64("max_depth")? {
                s.max_depth = d as u32;
            }
            s.max_requests = lim.requests(p.u64("max_requests")?.or(Some(s.max_requests)));
            s.rate = lim.rate(p.f64("rate")?.or(Some(s.rate)));
            s.max_duration_ms = lim.duration(p.u64("max_duration_ms")?);
            engine.start_browser_crawl(actor, s)?
        }
        "discover" => {
            let urls = p.list("urls")?;
            if let Some(why) = check_urls(&urls)? {
                return Ok(Started::Refused(why));
            }
            let mut s = DiscoverSpec {
                urls,
                observed: p.bool("observed", true)?,
                params: p.bool("params", false)?,
                session: p.session()?,
                ..DiscoverSpec::default()
            };
            if let Some(d) = p.u64("max_depth")? {
                s.max_depth = d as u32;
            }
            s.max_requests =
                lim.requests(p.u64("max_requests")?.or(Some(s.max_requests as u64))) as usize;
            s.rate = lim.rate(p.f64("rate")?.or(Some(s.rate)));
            s.max_duration_ms = lim.duration(p.u64("max_duration_ms")?);
            engine.start_discovery(actor, s)?
        }
        "mine" | "active_scan" => {
            let targets = match targets(engine, tool, &p, guard)? {
                Ok(t) => t,
                Err(why) => return Ok(Started::Refused(why)),
            };
            let session = p.session()?;
            let duration = lim.duration(p.u64("max_duration_ms")?);
            if tool == "mine" {
                let mut s = MineSpec {
                    targets,
                    cache: p.bool("cache", false)?,
                    session,
                    ..MineSpec::default()
                };
                if let Some(n) = p.u64("per_endpoint")? {
                    s.per_endpoint = n as usize;
                }
                s.max_requests =
                    lim.requests(p.u64("max_requests")?.or(Some(s.max_requests as u64))) as usize;
                s.rate = lim.rate(p.f64("rate")?.or(Some(s.rate)));
                s.max_duration_ms = duration;
                engine.start_mine(actor, s)?
            } else {
                let mut limits = ActiveLimits::default();
                limits.max_requests =
                    lim.requests(p.u64("max_requests")?.or(Some(limits.max_requests)));
                limits.rate_per_s = lim.rate(p.f64("rate")?.or(Some(limits.rate_per_s)));
                limits.max_duration_ms = (duration > 0).then_some(duration);
                // `rules`: only these rules run (the policy's default off).
                let only = p.list("rules")?;
                let policy = if only.is_empty() {
                    ActivePolicy {
                        include_intrusive: p.bool("intrusive", false)?,
                        ..ActivePolicy::default()
                    }
                } else {
                    ActivePolicy {
                        enabled: false,
                        include_intrusive: p.bool("intrusive", false)?,
                        rules: only
                            .into_iter()
                            .map(|r| {
                                (
                                    r,
                                    RuleSetting {
                                        enabled: Some(true),
                                        ..RuleSetting::default()
                                    },
                                )
                            })
                            .collect::<BTreeMap<_, _>>(),
                        ..ActivePolicy::default()
                    }
                };
                let s = ActiveSpec {
                    targets,
                    policy,
                    points: PointOptions::default(),
                    limits,
                    record_all: false,
                    session,
                    found_inputs: p.bool("found_inputs", false)?,
                    scan_forms: true,
                    verification: VerifyLevel::Standard,
                    pool: None,
                };
                engine.start_active(actor, s)?
            }
        }
        "js_map_fetch" => {
            let host = p.str("host")?;
            let assets = p.list("assets")?;
            if host.is_none() && assets.is_empty() {
                return Err(Error::invalid(
                    "js_map_fetch needs host (the scripts' host) or assets",
                ));
            }
            if let Some(h) = &host
                && !guard.policy.allows_host(h)
            {
                return Ok(Started::Refused(format!(
                    "js_map_fetch would fetch from {h}, which the policy's hosts do not allow"
                )));
            }
            let mut s = JsMapFetchSpec {
                assets,
                host,
                guess: p.bool("guess", false)?,
                session: p.session()?,
                ..JsMapFetchSpec::default()
            };
            s.max_requests = lim.requests(p.u64("max_requests")?.or(Some(s.max_requests)));
            s.rate = lim.rate(p.f64("rate")?.or(Some(s.rate)));
            s.max_duration_ms = lim.duration(p.u64("max_duration_ms")?);
            engine.start_js_map_fetch(actor, s)?
        }
        "js_chunk_fetch" => {
            let host = p.str("host")?;
            let assets = p.list("assets")?;
            if host.is_none() && assets.is_empty() {
                return Err(Error::invalid(
                    "js_chunk_fetch needs host (the scripts' host) or assets",
                ));
            }
            let mut s = JsChunkFetchSpec {
                assets,
                host,
                retry: p.bool("retry", false)?,
                follow: p.bool("follow", true)?,
                session: p.session()?,
                ..JsChunkFetchSpec::default()
            };
            s.max_requests = lim.requests(p.u64("max_requests")?.or(Some(s.max_requests)));
            s.rate = lim.rate(p.f64("rate")?.or(Some(s.rate)));
            s.max_duration_ms = lim.duration(p.u64("max_duration_ms")?);
            // Scripts name files on other hosts too (a CDN): only those
            // the policy allows are fetched, and the job follows to no
            // other host than it starts with.
            engine.js_chunk_fetch_planned(&mut s)?;
            let targets = s.resolved.get_or_insert_default();
            let first = targets.first().map(|t| t.url.clone()).unwrap_or_default();
            targets
                .retain(|t| Url::parse(&t.url).is_some_and(|u| guard.policy.allows_host(&u.host)));
            if targets.is_empty() {
                return Ok(Started::Refused(format!(
                    "js_chunk_fetch would fetch {first}, which the policy's hosts do not allow"
                )));
            }
            engine.start_js_chunk_fetch(actor, s)?
        }
        "api_undocumented" => {
            let api = p
                .u64("api")?
                .ok_or_else(|| Error::invalid("api_undocumented needs api (a stored model's id)"))?
                as i64;
            let server = p.str("server")?.unwrap_or_default();
            let servers = if server.is_empty() {
                engine.api_base_urls(api)?
            } else {
                vec![server.clone()]
            };
            for u in &servers {
                if let Some(parsed) = Url::parse(u)
                    && !guard.policy.allows_host(&parsed.host)
                {
                    return Ok(Started::Refused(format!(
                        "api_undocumented would probe {}, which the policy's hosts do not allow",
                        parsed.host
                    )));
                }
            }
            let include_unsafe = p.bool("include_unsafe", false)?;
            if include_unsafe
                && let Some(m) = UNSAFE_METHODS
                    .iter()
                    .find(|m| !guard.policy.methods.iter().any(|x| x == *m))
            {
                return Ok(Started::Refused(format!(
                    "include_unsafe sends {m}, which the policy's methods do not allow"
                )));
            }
            let mut s = ApiUndocumentedReq {
                api,
                server,
                kinds: p.list("kinds")?,
                include_unsafe,
                session_profile: p.str("session_profile")?,
                ..ApiUndocumentedReq::default()
            }
            .into_spec()?;
            s.max_requests = lim.requests(p.u64("max_requests")?);
            s.rate = lim.rate(p.f64("rate")?);
            s.max_duration_ms = lim.duration(p.u64("max_duration_ms")?);
            engine.start_api_undocumented(actor, s)?
        }
        "dom_scan" => {
            let urls = p.list("urls")?;
            if let Some(why) = check_urls(&urls)? {
                return Ok(Started::Refused(why));
            }
            let mut s = DomScanSpec {
                urls,
                ..DomScanSpec::default()
            };
            if let Some(n) = p.u64("max_pages")? {
                s.max_pages = n as usize;
            }
            s.max_requests = lim.requests(p.u64("max_requests")?.or(Some(s.max_requests)));
            s.rate = lim.rate(p.f64("rate")?.or(Some(s.rate)));
            s.max_duration_ms = lim.duration(p.u64("max_duration_ms")?);
            engine.start_dom_scan(actor, s)?
        }
        "fuzz" => match fuzz_spec(engine, &p, lim, guard)? {
            Ok(s) => engine.start_fuzz(actor, s)?,
            Err(why) => return Ok(Started::Refused(why)),
        },
        "template_scan" => {
            let urls = p.list("urls")?;
            if let Some(why) = check_urls(&urls)? {
                return Ok(Started::Refused(why));
            }
            let severities = p
                .list("severities")?
                .iter()
                .map(|s| {
                    oxytalon_checks::Severity::parse(s)
                        .ok_or_else(|| Error::invalid(format!("unknown severity {s:?}")))
                })
                .collect::<Result<_, _>>()?;
            let mut limits = TemplateLimits::default();
            limits.max_requests =
                lim.requests(p.u64("max_requests")?.or(Some(limits.max_requests)));
            limits.rate_per_s = lim.rate(p.f64("rate")?.or(Some(limits.rate_per_s)));
            let s = TemplateScanSpec {
                filter: oxytalon_checks::Filter {
                    ids: p.list("ids")?,
                    tags: p.list("tags")?,
                    severities,
                    ..Default::default()
                },
                targets: TemplateTargets {
                    urls,
                    ..Default::default()
                },
                limits,
                ..Default::default()
            };
            engine.start_template_scan(actor, s).await?
        }
        "smuggle" => {
            let targets = match targets(engine, tool, &p, guard)? {
                Ok(t) => t,
                Err(why) => return Ok(Started::Refused(why)),
            };
            let mut s = SmuggleSpec {
                targets,
                techniques: p.list("techniques")?,
                ..SmuggleSpec::default()
            };
            if let Some(n) = p.u64("per_endpoint")? {
                s.per_endpoint = n as usize;
            }
            s.max_requests = lim.requests(p.u64("max_requests")?.or(Some(s.max_requests)));
            s.rate = lim.rate(p.f64("rate")?.or(Some(s.rate)));
            s.max_duration_ms = lim.duration(p.u64("max_duration_ms")?);
            engine.start_smuggle(actor, s)?
        }
        "api_authz" => {
            let api = p
                .u64("api")?
                .ok_or_else(|| Error::invalid("api_authz needs api (a stored model's id)"))?
                as i64;
            for u in engine.api_base_urls(api)? {
                if let Some(parsed) = Url::parse(&u)
                    && !guard.policy.allows_host(&parsed.host)
                {
                    return Ok(Started::Refused(format!(
                        "api_authz would test {}, which the policy's hosts do not allow",
                        parsed.host
                    )));
                }
            }
            let include_unsafe = p.bool("include_unsafe", false)?;
            if include_unsafe
                && let Some(m) = UNSAFE_METHODS
                    .iter()
                    .find(|m| !guard.policy.methods.iter().any(|x| x == *m))
            {
                return Ok(Started::Refused(format!(
                    "include_unsafe sends {m}, which the policy's methods do not allow"
                )));
            }
            let mut s = ApiAuthzSpec {
                api,
                filter: ApiFilter {
                    operations: p.list("operations")?,
                    tags: p.list("tags")?,
                    path: p.str("path")?.unwrap_or_default(),
                    include_unsafe,
                },
                identities: p.list("identities")?,
                include_unsafe,
                ..Default::default()
            };
            s.max_requests = lim.requests(p.u64("max_requests")?);
            s.rate = lim.rate(p.f64("rate")?);
            s.max_duration_ms = lim.duration(p.u64("max_duration_ms")?);
            engine.start_api_authz(actor, s)?
        }
        other => return Err(Error::invalid(format!("unknown tool {other:?}"))),
    };
    Ok(Started::Job(Box::new(job)))
}

/// Methods an API authorization run with `include_unsafe` sends.
const UNSAFE_METHODS: &[&str] = &["POST", "PUT", "PATCH", "DELETE"];
/// Most payloads a `payloads` list may hold.
const MAX_PAYLOADS: usize = 10_000;

/// A fuzz job from a step's params: the base request (`flow`, or `url` and
/// `request`) must be on one of the policy's hosts and use one of its
/// methods. The inner error is a policy refusal.
fn fuzz_spec(
    engine: &Arc<Engine>,
    p: &P<'_>,
    lim: &Limits,
    guard: &Guard,
) -> Result<Result<FuzzSpec, String>, Error> {
    // The raw request as given (not trimmed: its head ends with a blank line).
    let raw = match p.m.get("request") {
        None | Some(Value::Null) => None,
        Some(Value::String(r)) if !r.trim().is_empty() => Some(r.clone()),
        Some(_) => return Err(Error::invalid("request must be the raw request as text")),
    };
    let source = match (p.u64("flow")?, p.str("url")?, raw) {
        (Some(id), None, None) => JobSource::Flow(id as i64),
        (None, Some(url), Some(request)) => JobSource::Raw {
            url,
            request: request
                .replace("\r\n", "\n")
                .replace('\n', "\r\n")
                .into_bytes(),
            sni: None,
            http_version: None,
        },
        _ => {
            return Err(Error::invalid(
                "fuzz needs flow (an id), or url and request (the raw request)",
            ));
        }
    };
    let (target, request) = engine.resolve_job_source(&source)?;
    if !guard.policy.allows_host(&target.host) {
        return Ok(Err(format!(
            "fuzz would send to {}, which the policy's hosts do not allow",
            target.host
        )));
    }
    let method = oxytalon_workflow::policy::request_method(&request).unwrap_or_default();
    if !guard
        .policy
        .methods
        .iter()
        .any(|m| m.eq_ignore_ascii_case(&method))
    {
        return Ok(Err(format!(
            "fuzz would send {method}, which the policy's methods do not allow"
        )));
    }
    let points = match p.str("points")?.as_deref() {
        None | Some("markers") => PointSpec::Markers(Default::default()),
        Some("auto") => PointSpec::Auto(Vec::new()),
        Some(other) => {
            return Err(Error::invalid(format!(
                "points must be markers or auto, not {other:?}"
            )));
        }
    };
    let attack = match p.str("attack")? {
        Some(a) => Attack::parse(&a)?,
        None => Attack::Sniper,
    };
    let payloads = p.list_max("payloads", MAX_PAYLOADS)?;
    let sets: Vec<PayloadSet> = match p.m.get("sets") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => {
            serde_json::from_value(v.clone()).map_err(|e| Error::invalid(format!("sets: {e}")))?
        }
    };
    let sets = match (payloads.is_empty(), sets.is_empty()) {
        (false, true) => vec![PayloadSet::list(
            payloads.into_iter().map(String::into_bytes),
        )],
        (true, false) => sets,
        (true, true) => return Err(Error::invalid("fuzz needs payloads or sets")),
        (false, false) => return Err(Error::invalid("fuzz takes payloads or sets, not both")),
    };
    let mut limits = JobLimits::default();
    limits.max_requests = lim.requests(p.u64("max_requests")?.or(Some(limits.max_requests)));
    limits.rate_per_s = lim.rate(p.f64("rate")?.or(Some(limits.rate_per_s)));
    if let Some(c) = p.u64("concurrency")? {
        limits.concurrency = c as u32;
    }
    Ok(Ok(FuzzSpec {
        source: JobSource::Resolved { target, request },
        points,
        attack,
        sets,
        copies: Vec::new(),
        limits,
        grep: Vec::new(),
        update_content_length: true,
        baseline: p.bool("baseline", true)?,
        session: p.session()?,
        ws: None,
        payload_workflow: None,
        transform: false,
        flag_reflected: p.bool("grep_payloads", false)?,
        follow_redirects: FollowRedirects::Never,
        redirect_cookies: false,
        recursive: None,
        pool: None,
    }))
}

/// The targets of a mine or active scan: `flows` (ids) or `url` (a
/// subtree: host and path), each on one of the policy's hosts. The inner
/// error is a policy refusal.
fn targets(
    engine: &Arc<Engine>,
    tool: &str,
    p: &P<'_>,
    guard: &Guard,
) -> Result<Result<ActiveTargetSel, String>, Error> {
    let flows = p.list("flows")?;
    let url = p.str("url")?;
    if let Some(api) = p.u64("api")? {
        if !flows.is_empty() || url.is_some() {
            return Err(Error::invalid(format!(
                "{tool} takes flows, url or api, not more than one"
            )));
        }
        let api = api as i64;
        for u in engine.api_base_urls(api)? {
            if let Some(parsed) = Url::parse(&u)
                && !guard.policy.allows_host(&parsed.host)
            {
                return Ok(Err(format!(
                    "{tool} would target {}, which the policy's hosts do not allow",
                    parsed.host
                )));
            }
        }
        let include_unsafe = p.bool("include_unsafe", false)?;
        if include_unsafe
            && let Some(m) = UNSAFE_METHODS
                .iter()
                .find(|m| !guard.policy.methods.iter().any(|x| x == *m))
        {
            return Ok(Err(format!(
                "include_unsafe scans {m} operations, which the policy's methods do not allow"
            )));
        }
        return Ok(Ok(ActiveTargetSel::Api {
            api,
            filter: ApiFilter {
                operations: p.list("operations")?,
                tags: p.list("tags")?,
                path: p.str("path")?.unwrap_or_default(),
                include_unsafe,
            },
        }));
    }
    match (flows.is_empty(), url) {
        (false, Some(_)) => Err(Error::invalid(format!(
            "{tool} takes flows or url, not both"
        ))),
        (true, None) => Err(Error::invalid(format!(
            "{tool} needs flows (ids) or url (a subtree)"
        ))),
        (true, Some(u)) => {
            let parsed = Url::parse(&u)
                .ok_or_else(|| Error::invalid(format!("{u:?} is not an http(s) URL")))?;
            if !guard.policy.allows_host(&parsed.host) {
                return Ok(Err(format!(
                    "{tool} would target {}, which the policy's hosts do not allow",
                    parsed.host
                )));
            }
            Ok(Ok(ActiveTargetSel::Subtree {
                host: parsed.host,
                path: parsed.path,
            }))
        }
        (false, None) => {
            let mut ids = Vec::with_capacity(flows.len());
            let mut seen = BTreeSet::new();
            for f in flows {
                let id: i64 = f
                    .parse()
                    .map_err(|_| Error::invalid(format!("flow id {f:?} is not a number")))?;
                if !seen.insert(id) {
                    continue;
                }
                let host = engine.flow_host(id)?;
                if !guard.policy.allows_host(&host) {
                    return Ok(Err(format!(
                        "{tool} would target flow {id} on {host}, which the policy's hosts do not allow"
                    )));
                }
                ids.push(id);
            }
            Ok(Ok(ActiveTargetSel::Flows(ids)))
        }
    }
}

/// What a finished job hands to the workflow.
fn result(engine: &Arc<Engine>, tool: &str, job: &JobRecord) -> Value {
    let rows = engine
        .job_results(
            job.id,
            ResultQuery {
                limit: crate::jobs::MAX_RESULT_LIMIT,
                ..Default::default()
            },
        )
        .map(|p| p.results)
        .unwrap_or_default();
    let mut flows: Vec<i64> = Vec::new();
    let mut seen = BTreeSet::new();
    for r in &rows {
        if let Some(f) = r.flow_id
            && seen.insert(f)
            && flows.len() < MAX_LISTED
        {
            flows.push(f);
        }
    }
    let findings: Vec<Value> = engine
        .findings(&FindingFilter {
            job_id: Some(job.id),
            limit: MAX_LISTED,
            ..Default::default()
        })
        .unwrap_or_default()
        .into_iter()
        .map(|f| {
            json!({
                "id": f.id,
                "check": f.check_id,
                "title": f.title,
                "severity": f.severity,
                "confidence": f.confidence,
                "tier": f.tier,
                "url": f.url,
                "host": f.host,
                "path": f.path,
                "param": f.param,
                "status": f.status,
            })
        })
        .collect();
    let summary = job.summary.clone().unwrap_or(Value::Null);
    let mut out = json!({
        "job": job.id,
        "tool": tool,
        "state": job.state,
        "message": job.message,
        "sent": job.sent,
        "refused": job.refused,
        "errors": job.errors,
        "flows": flows,
        "findings": findings,
    });

    let extra_urls = |key: &str| -> Vec<String> {
        let mut seen = BTreeSet::new();
        rows.iter()
            .filter_map(|r| r.extra.as_ref()?.get(key)?.as_str().map(str::to_string))
            .filter(|u| seen.insert(u.clone()))
            .take(MAX_LISTED)
            .collect()
    };
    match tool {
        "crawl" | "discover" => {
            out["urls"] = json!(extra_urls("url"));
        }
        "browser_crawl" => {
            let endpoints: Vec<Value> = summary
                .get("endpoint_list")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .take(MAX_LISTED)
                .collect();
            let mut seen = BTreeSet::new();
            let urls: Vec<String> = endpoints
                .iter()
                .filter_map(|e| e.get("url")?.as_str().map(str::to_string))
                .chain(extra_urls("url"))
                .filter(|u| seen.insert(u.clone()))
                .take(MAX_LISTED)
                .collect();
            let dynamic: Vec<Value> = endpoints
                .iter()
                .filter(|e| e.get("dynamic").and_then(Value::as_bool) == Some(true))
                .cloned()
                .collect();
            out["endpoints"] = json!(endpoints);
            out["dynamic"] = json!(dynamic);
            out["urls"] = json!(urls);
        }
        "fuzz" => {
            let results: Vec<Value> = rows
                .iter()
                .take(MAX_LISTED)
                .map(|r| {
                    json!({
                        "seq": r.seq,
                        "payloads": r.payloads,
                        "status": r.status,
                        "length": r.length,
                        "time_ms": r.time_ms,
                        "anomalies": r.anomalies,
                        "outcome": r.outcome,
                        "error": r.error,
                        "flow": r.flow_id,
                    })
                })
                .collect();
            let anomalous: Vec<i64> = rows
                .iter()
                .filter(|r| !r.anomalies.is_empty())
                .filter_map(|r| r.flow_id)
                .take(MAX_LISTED)
                .collect();
            out["results"] = json!(results);
            out["anomalies"] = json!(anomalous);
        }
        "mine" => {
            let inputs: Vec<Value> = rows
                .iter()
                .filter_map(|r| r.extra.clone())
                .filter(|e| e.get("name").is_some())
                .take(MAX_LISTED)
                .collect();
            out["inputs"] = json!(inputs);
        }
        _ => {}
    }
    out["summary"] = summary;
    out
}

impl Engine {
    /// The host of a stored flow.
    pub(crate) fn flow_host(&self, id: i64) -> Result<String, Error> {
        Ok(self.reader().flow(id)?.host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_come_as_arrays_or_lines() {
        let m: Map<String, Value> =
            serde_json::from_str(r#"{"a":["x"," y ",3],"b":"1\n2, 3","c":7}"#).unwrap();
        let p = P { m: &m };
        assert_eq!(p.list("a").unwrap(), ["x", "y", "3"]);
        assert_eq!(p.list("b").unwrap(), ["1", "2", "3"]);
        assert!(p.list("c").is_err());
        assert!(p.list("none").unwrap().is_empty());
    }

    #[test]
    fn limits_never_exceed_what_the_policy_leaves() {
        let l = Limits {
            requests: 50,
            rate: 5.0,
            duration_ms: 1000,
        };
        assert_eq!(l.requests(None), 50);
        assert_eq!(l.requests(Some(2000)), 50);
        assert_eq!(l.requests(Some(10)), 10);
        assert_eq!(l.rate(Some(100.0)), 5.0);
        assert_eq!(l.rate(Some(1.0)), 1.0);
        assert_eq!(l.duration(Some(5000)), 1000);
        assert_eq!(l.duration(None), 1000);
    }
}
