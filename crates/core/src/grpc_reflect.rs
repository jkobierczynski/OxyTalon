//! The `grpc_reflect` job (API workbench F3b): a gRPC server's schemas
//! fetched with server reflection and stored as a `grpc` API model.
//!
//! [`oxytalon_grpc::reflection::Reflect`] decides what to ask (the services
//! on `v1`, else `v1alpha`; the file of each service; each import not yet
//! seen); the job sends each question as one HTTP/2 `POST` through the
//! scope-checked connector (`h2c` on `http://`, ALPN `h2` on `https://`),
//! records it as a flow (component `grpc`) and a job result, and at the end
//! stores the files through the import path (a descriptor set with
//! `"source": "reflection"`, the URL as the server), unless `store` is off.
//!
//! Reflection only reads: nothing the server serves is called. A Send-class
//! job all the same (it sends): audited `grpc_reflect.start`, gated by the
//! `api` module, the agent budget counting its requests.

use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use oxytalon_grpc::reflection::{self, Probe, Reflect, Reflected, Reply, Step};
use oxytalon_model::{Error, HttpVersion, Origin};
use oxytalon_replay::{SendOptions, Target};
use oxytalon_store::{FlowSource, JobProgress, JobRecord, JobResult, now_ms};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Engine;
use crate::apis::MODULE;
use crate::import::ImportSpec;
use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::session::{SessionSel, SessionUse};

const KIND: &str = "grpc_reflect";
const COMPONENT: &str = "grpc";
const DEFAULT_RATE: f64 = 5.0;
const DEFAULT_TIMEOUT_MS: u64 = 15_000;

/// `StartGrpcReflect`'s JSON request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GrpcReflectReq {
    /// The server: `https://host[:port]` or `http://host:port` (h2c); a
    /// path goes before each method path (a gRPC prefix).
    pub url: String,
    /// The model's title (default: from the services).
    pub title: Option<String>,
    /// The reflection requests' `host` field (virtual hosts; usually empty).
    pub host: String,
    /// Store the schemas as an API model (default on).
    pub store: Option<bool>,
    /// Most requests (default 200, at most 2000).
    pub max_requests: u32,
    pub rate: f64,
    pub timeout_ms: u64,
    pub max_duration_ms: u64,
    /// The profile the requests are sent with (servers that want a token
    /// for reflection too).
    pub session_profile: Option<String>,
    /// Plan and describe only.
    pub dry_run: bool,
}

/// What to fetch.
#[derive(Debug, Clone, Default)]
pub struct GrpcReflectSpec {
    pub url: String,
    pub title: Option<String>,
    pub host: String,
    pub store: bool,
    pub max_requests: u32,
    pub rate: f64,
    pub timeout_ms: u64,
    pub max_duration_ms: u64,
    pub session: Option<SessionSel>,
}

impl GrpcReflectReq {
    pub fn into_spec(self) -> GrpcReflectSpec {
        GrpcReflectSpec {
            url: self.url.trim().to_string(),
            title: self
                .title
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty()),
            host: self.host.trim().to_string(),
            store: self.store.unwrap_or(true),
            max_requests: self.max_requests,
            rate: self.rate,
            timeout_ms: self.timeout_ms,
            max_duration_ms: self.max_duration_ms,
            session: self
                .session_profile
                .filter(|p| !p.trim().is_empty())
                .map(SessionSel::named),
        }
    }
}

impl GrpcReflectSpec {
    fn rate(&self) -> f64 {
        if self.rate <= 0.0 {
            DEFAULT_RATE
        } else {
            self.rate
        }
    }

    /// The most requests the job sends (its cost for the agent budget).
    fn budget(&self) -> u32 {
        if self.max_requests == 0 {
            reflection::DEFAULT_MAX_REQUESTS
        } else {
            self.max_requests.min(reflection::MAX_REQUESTS)
        }
    }
}

/// The resolved plan.
#[derive(Clone)]
struct Plan {
    url: String,
    target: Target,
    /// The URL's path, put before each method path ("" without one).
    prefix: String,
}

impl Plan {
    fn config(&self, spec: &GrpcReflectSpec) -> Value {
        json!({
            "url": self.url,
            "prefix": self.prefix,
            "host": spec.host,
            "store": spec.store,
            "title": spec.title,
            "max_requests": spec.budget(),
            "rate_per_s": spec.rate(),
            "session": spec.session.as_ref().map(|s| s.profile.clone()),
        })
    }

    fn describe(&self, spec: &GrpcReflectSpec) -> String {
        format!(
            "gRPC server reflection on {} (v1, else v1alpha): list the services, then fetch their files and imports, at most {} requests; {}",
            self.url,
            spec.budget(),
            if spec.store {
                "stores the schemas as an API model"
            } else {
                "nothing stored"
            }
        )
    }
}

/// The URL's path without a trailing `/` (and without query or fragment).
fn url_prefix(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let path = rest.find('/').map_or("", |i| &rest[i..]);
    let path = path.split(['?', '#']).next().unwrap_or("");
    path.trim_end_matches('/').to_string()
}

impl Engine {
    fn plan_grpc_reflect(&self, spec: &GrpcReflectSpec) -> Result<Plan, Error> {
        self.require_module(MODULE)?;
        if spec.url.is_empty() {
            return Err(Error::invalid(
                "name the gRPC server's URL (https://host[:port], or http://host:port for h2c)",
            ));
        }
        let mut target = Target::from_url(&spec.url)?;
        target.http_version = HttpVersion::Http2;
        if let Some(s) = &spec.session {
            self.session_use(s)?;
        }
        Ok(Plan {
            url: spec.url.clone(),
            prefix: url_prefix(&spec.url),
            target,
        })
    }

    /// Start a reflection job.
    pub fn start_grpc_reflect(
        self: &Arc<Self>,
        actor: &Origin,
        spec: GrpcReflectSpec,
    ) -> Result<JobRecord, Error> {
        let plan = self.plan_grpc_reflect(&spec)?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let config = plan.config(&spec);
        let job = self.store().create_job(
            actor,
            KIND,
            &plan.url,
            &[],
            &config,
            spec.budget() as u64,
            "grpc_reflect.start",
            &config,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, KIND, &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run(engine, id, spec, plan, session, live, rx).await;
        });
        Ok(job)
    }

    /// What [`Self::start_grpc_reflect`] would start, without sending or
    /// storing anything: id 0, state `preview`.
    pub fn preview_grpc_reflect(
        &self,
        actor: &Origin,
        spec: &GrpcReflectSpec,
    ) -> Result<JobRecord, Error> {
        let plan = self.plan_grpc_reflect(spec)?;
        Ok(JobRecord {
            id: 0,
            kind: KIND.into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: plan.url.clone(),
            request_len: 0,
            request: Vec::new(),
            config: plan.config(spec),
            total: spec.budget() as u64,
            sent: 0,
            refused: 0,
            errors: 0,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            message: Some(plan.describe(spec)),
            summary: None,
        })
    }

    /// The most requests a reflection job sends.
    pub(crate) fn grpc_reflect_planned(&self, spec: &GrpcReflectSpec) -> Result<u64, Error> {
        self.plan_grpc_reflect(spec)?;
        Ok(spec.budget() as u64)
    }
}

/// Why sending stopped.
enum Halt {
    Cancelled,
    Stopped,
}

struct Runner {
    engine: Arc<Engine>,
    id: i64,
    t: Tracker,
    live: Arc<LiveJob>,
    ctl: tokio::sync::watch::Receiver<Control>,
    plan: Plan,
    opts: SendOptions,
    session: Option<Arc<SessionUse>>,
    identity: Option<String>,
    min_interval: Duration,
    last_send: Instant,
    deadline: Option<Instant>,
    sent: u64,
    refused: u64,
    errors: u64,
    seq: u64,
}

/// `name: value` lines of a rendered head or trailer block.
fn lines(block: &[u8]) -> Vec<(String, String)> {
    oxytalon_grpc::frame::parse_trailers(block)
}

impl Runner {
    fn request(&self, p: &Probe) -> Vec<u8> {
        let mut raw = format!(
            ":method: POST\r\n:scheme: {}\r\n:authority: {}\r\n:path: {}{}\r\ncontent-type: application/grpc\r\nte: trailers\r\nuser-agent: {}\r\n\r\n",
            self.plan.target.scheme.as_str(),
            self.plan.target.authority(),
            self.plan.prefix,
            p.path,
            oxytalon_crawl::USER_AGENT,
        )
        .into_bytes();
        raw.extend_from_slice(&oxytalon_grpc::frame::frame(0, &p.message));
        raw
    }

    /// Send one probe with the job's guards; `Err` stops the job.
    async fn send(&mut self, p: &Probe) -> Result<(Reply, Option<i64>), Halt> {
        if !runnable(&mut self.ctl, &self.t).await {
            return Err(Halt::Cancelled);
        }
        if let Some(dl) = self.deadline
            && Instant::now() >= dl
        {
            self.t.request_stop("time limit reached".into());
            return Err(Halt::Stopped);
        }
        if matches!(self.live.actor, Origin::Agent(_)) && self.engine.agents_stopped() {
            return Err(Halt::Cancelled);
        }
        let wait = self.min_interval.saturating_sub(self.last_send.elapsed());
        if !wait.is_zero() {
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = cancelled(self.ctl.clone()) => { return Err(Halt::Cancelled); }
            }
        }
        if !self.engine.team_turn(&self.ctl).await {
            return Err(Halt::Cancelled);
        }
        self.last_send = Instant::now();
        let raw = self.request(p);
        let result = match &self.session {
            Some(u) => self
                .engine
                .session_send(
                    u,
                    &self.live.actor,
                    &self.plan.target,
                    &raw,
                    &self.opts,
                    true,
                )
                .await
                .map(|s| s.sent),
            None => {
                oxytalon_replay::send(self.engine.connector(), &self.plan.target, &raw, &self.opts)
                    .await
            }
        };
        self.sent += 1;
        let s = match result {
            Ok(s) => s,
            Err(e) => {
                self.errors += 1;
                self.t
                    .request_stop(format!("could not send a request: {}", e.message));
                self.progress();
                return Err(Halt::Stopped);
            }
        };
        let flow_id = self
            .engine
            .store_flow_as(
                &s.flow,
                FlowSource {
                    component: COMPONENT.into(),
                    job_id: Some(self.id),
                    identity: self.identity.clone(),
                    test: Some(
                        format!("grpc reflection: {}", p.query.note())
                            .chars()
                            .take(200)
                            .collect(),
                    ),
                    person: None,
                },
            )
            .map_err(|e| tracing::warn!(job = self.id, "grpc_reflect: flow not stored: {e}"))
            .ok();
        if s.refusal.is_some() {
            self.refused += 1;
            self.t.request_stop("out of scope".into());
            self.progress();
            return Err(Halt::Stopped);
        }
        let reply = match &s.flow.response {
            Some(resp) => Reply::read(
                s.flow.status.unwrap_or(0),
                &lines(&resp.head),
                &resp.body,
                &lines(&resp.trailers),
            ),
            None => {
                self.errors += 1;
                Reply::Failed(s.flow.error.clone().unwrap_or_else(|| "no response".into()))
            }
        };
        self.progress();
        Ok((reply, flow_id))
    }

    fn progress(&self) {
        {
            let mut p = self.t.lock();
            p.sent = self.sent;
            p.refused = self.refused;
            p.errors = self.errors;
        }
        self.t.flush(false);
    }

    fn result(&mut self, p: &Probe, reply: &Reply, flow_id: Option<i64>) {
        self.seq += 1;
        let outcome = match reply {
            Reply::Messages(m) => json!({ "outcome": "answered", "messages": m.len() }),
            Reply::Failed(why) => json!({ "outcome": "failed", "reason": why }),
        };
        let mut extra = json!({ "path": p.path });
        if let (Value::Object(e), Ok(Value::Object(q)), Value::Object(o)) =
            (&mut extra, serde_json::to_value(&p.query), outcome)
        {
            e.extend(q);
            e.extend(o);
        }
        let _ = self.engine.store().insert_job_result(&JobResult {
            job_id: self.id,
            seq: self.seq,
            flow_id,
            payloads: vec![Some(p.query.note().chars().take(500).collect())],
            status: None,
            length: None,
            time_ms: None,
            words: None,
            lines: None,
            matches: Vec::new(),
            anomalies: Vec::new(),
            error: match reply {
                Reply::Failed(why) => Some(why.chars().take(500).collect()),
                Reply::Messages(_) => None,
            },
            refused: false,
            extra: Some(extra),
            outcome: None,
        });
    }
}

async fn run(
    engine: Arc<Engine>,
    id: i64,
    spec: GrpcReflectSpec,
    plan: Plan,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    ctl: tokio::sync::watch::Receiver<Control>,
) {
    let budget = spec.budget();
    let t = Tracker {
        engine: engine.clone(),
        id,
        kind: KIND,
        actor: live.actor.to_string(),
        p: std::sync::Mutex::new(JobProgress {
            state: "running".into(),
            total: budget as u64,
            started_ms: Some(now_ms()),
            ..Default::default()
        }),
        last: std::sync::Mutex::new(Instant::now()),
        stop: std::sync::Mutex::new(None),
    };
    t.flush(true);
    let mut opts = SendOptions::new(live.actor.clone());
    opts.timeout = Duration::from_millis(if spec.timeout_ms == 0 {
        DEFAULT_TIMEOUT_MS
    } else {
        spec.timeout_ms
    });
    let min_interval = Duration::from_secs_f64(1.0 / spec.rate().max(0.001));
    let mut r = Runner {
        engine: engine.clone(),
        id,
        t,
        live: live.clone(),
        ctl,
        plan: plan.clone(),
        opts,
        session,
        identity: spec.session.as_ref().map(|s| s.profile.clone()),
        min_interval,
        last_send: Instant::now() - min_interval,
        deadline: (spec.max_duration_ms > 0)
            .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms)),
        sent: 0,
        refused: 0,
        errors: 0,
        seq: 0,
    };
    let mut rf = Reflect::new(reflection::Options {
        host: spec.host.clone(),
        max_requests: budget,
    });
    let mut halt = None;
    while let Step::Send(p) = rf.step() {
        match r.send(&p).await {
            Ok((reply, flow_id)) => {
                r.result(&p, &reply, flow_id);
                rf.record(p.id, &reply);
            }
            Err(h) => {
                halt = Some(h);
                break;
            }
        }
    }
    let was_cancelled = matches!(halt, Some(Halt::Cancelled));
    let got = rf.report();
    let mut summary = summary_of(&plan, &got);
    let mut notes: Vec<String> = got.notes.clone();
    if !was_cancelled && !got.files.is_empty() {
        match got.schemas() {
            Ok(schemas) => {
                let services: Vec<Value> = schemas
                    .services()
                    .into_iter()
                    .map(|s| json!({ "name": s.name, "methods": s.methods.len() }))
                    .collect();
                summary["methods"] = schemas
                    .services()
                    .iter()
                    .map(|s| s.methods.len())
                    .sum::<usize>()
                    .into();
                summary["schema_services"] = services.into();
                if spec.store {
                    match store(&engine, &live.actor, id, &plan, &spec, &schemas).await {
                        Ok(Some(api)) => summary["stored_api"] = api.into(),
                        Ok(None) => notes.push("the schemas were not stored as a model".into()),
                        Err(e) => notes.push(format!("schemas not stored: {}", e.message)),
                    }
                }
            }
            Err(e) => notes.push(format!("the files do not make schemas: {}", e.message)),
        }
    }
    summary["notes"] = json!(notes);
    {
        let mut p = r.t.lock();
        p.sent = r.sent;
        p.refused = r.refused;
        p.errors = r.errors;
        p.summary = Some(summary);
    }
    r.t.finish(&live, was_cancelled, None);
}

fn summary_of(plan: &Plan, got: &Reflected) -> Value {
    json!({
        "url": plan.url,
        "reflection": got.version,
        "services": got.services,
        "files": got.file_names(),
        "requests": got.requests,
        "missing": got.missing,
        "stopped": got.stopped,
    })
}

/// Stores the schemas through the import path; the new model's id.
async fn store(
    engine: &Arc<Engine>,
    actor: &Origin,
    id: i64,
    plan: &Plan,
    spec: &GrpcReflectSpec,
    schemas: &oxytalon_grpc::Schemas,
) -> Result<Option<i64>, Error> {
    let set = base64::engine::general_purpose::STANDARD.encode(schemas.descriptor_set());
    let bundle = json!({ "grpc": {
        "descriptor_set": set,
        "source": "reflection",
        "title": spec.title,
    } });
    let report = engine
        .import_api(
            actor,
            ImportSpec {
                data: bundle.to_string().into_bytes(),
                name: format!("grpc_reflect job {id} ({})", plan.url),
                base_url: Some(plan.url.clone()),
                include_unsafe: false,
                dry_run: false,
                env: Vec::new(),
            },
        )
        .await?;
    Ok(report.api.map(|a| a.id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_prefix_is_the_url_path() {
        assert_eq!(url_prefix("https://h"), "");
        assert_eq!(url_prefix("https://h:8443/"), "");
        assert_eq!(url_prefix("http://h:9/rpc/?x#y"), "/rpc");
    }

    #[test]
    fn the_budget_has_a_default_and_a_cap() {
        let mut s = GrpcReflectReq::default().into_spec();
        assert!(s.store);
        assert_eq!(s.budget(), reflection::DEFAULT_MAX_REQUESTS);
        s.max_requests = 1_000_000;
        assert_eq!(s.budget(), reflection::MAX_REQUESTS);
    }
}
