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

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use oxytalon_active::{PointOptions, Policy as ActivePolicy};
use oxytalon_crawl::Url;
use oxytalon_model::{Error, Origin};
use oxytalon_store::{FindingFilter, JobRecord, ResultQuery, job_state_live};
use oxytalon_workflow::{HostError, JobDone, JobRequest};
use serde_json::{Map, Value, json};

use crate::Engine;
use crate::active::{ActiveLimits, ActiveSpec, ActiveTargetSel, VerifyLevel};
use crate::browser_crawl::BrowserCrawlSpec;
use crate::crawl::CrawlSpec;
use crate::discover::DiscoverSpec;
use crate::dom_scan::DomScanSpec;
use crate::mine::MineSpec;
use crate::session::SessionSel;
use crate::workflow_policy::Guard;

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

    let started = match start(engine, actor, &req.tool, &params, &limits, guard) {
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
            "max_requests",
            "rate",
            "found_inputs",
            "intrusive",
            "max_duration_ms",
            "session_profile",
        ],
        "dom_scan" => &[
            "urls",
            "max_pages",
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
        if items.len() > MAX_TARGETS {
            return Err(Error::invalid(format!(
                "{k} names {} items; at most {MAX_TARGETS}",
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
fn start(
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
                let s = ActiveSpec {
                    targets,
                    policy: ActivePolicy {
                        include_intrusive: p.bool("intrusive", false)?,
                        ..ActivePolicy::default()
                    },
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
        other => return Err(Error::invalid(format!("unknown tool {other:?}"))),
    };
    Ok(Started::Job(Box::new(job)))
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
