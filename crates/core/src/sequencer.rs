//! The sequencer: capture tokens by sending one request many times, then
//! measure how random they are with [`oxytalon_sequencer`].
//!
//! A capture is a Send-class job like a fuzz job: created in the store
//! (audited `sequencer.start`), run on the engine's runtime with progress,
//! pause and cancel, every request through the scope-checked connector,
//! optionally under a session profile. Each response's token (from a cookie
//! the response sets, a header, or the body through a regex) is a job result
//! in the order the requests were sent. Only a few exchanges are kept as
//! flows: the first sample, and the first responses with no token (to see
//! why), unless `record_all` asks for every one.
//!
//! When the capture ends its tokens are analysed: the job summary carries
//! the headline (effective entropy and rating), and a weak result raises a
//! finding (source `sequencer`, CWE-330) on the endpoint that issued them.
//! The full analysis of a capture, or of tokens from anywhere (pasted, a
//! file), is [`Engine::sequencer_analyze`]: it sends nothing.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_model::{Error, Origin};
use oxytalon_replay::{SendOptions, Target};
use oxytalon_sequencer::Extractor;
pub use oxytalon_sequencer::{Analysis, Extract, Location, Rating};
use oxytalon_store::{JobRecord, JobResult, ResultQuery, ResultSort, SessionTarget, now_ms};
use tokio::task::JoinSet;

use crate::Engine;
use crate::jobs::{Control, JobSource, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::session::{SessionSel, SessionUse};

pub const DEFAULT_SAMPLES: u32 = 200;
/// Most samples one capture asks for.
pub const MAX_SAMPLES: u32 = 20_000;
pub const DEFAULT_RATE: f64 = 10.0;
pub const MAX_CONCURRENCY: u32 = 8;
const TIMEOUT_MS: u64 = 15_000;
/// Exchanges without a token (or that failed), before any had one, that
/// end the capture.
const GIVE_UP_AFTER: u64 = 10;
/// Exchanges kept as flows for responses that had no token.
const MISSING_FLOWS_KEPT: u64 = 5;
/// The finding a weak capture raises.
pub const CHECK_ID: &str = "sequencer/weak-token";

/// What to capture and how.
#[derive(Debug, Clone)]
pub struct CaptureSpec {
    /// The request that issues a token (a flow, a replay session, or raw).
    pub source: JobSource,
    /// Where the token is in the response.
    pub extract: Extract,
    pub samples: u32,
    /// Requests per second.
    pub rate: f64,
    /// Requests in flight. Samples keep the order they were sent in.
    pub concurrency: u32,
    /// Send without the request's `Cookie` header, so each response issues
    /// a new session rather than keeping the one sent.
    pub strip_cookies: bool,
    /// Keep every exchange as a flow, not only the first and a few misses.
    pub record_all: bool,
    /// Stop after this long (0: no limit).
    pub max_duration_ms: u64,
    /// Send under this session profile (to capture tokens only a logged-in
    /// user gets, such as a CSRF token).
    pub session: Option<SessionSel>,
}

impl Default for CaptureSpec {
    fn default() -> Self {
        CaptureSpec {
            source: JobSource::Flow(0),
            extract: Extract {
                location: Location::Cookie,
                name: String::new(),
                regex: None,
            },
            samples: DEFAULT_SAMPLES,
            rate: DEFAULT_RATE,
            concurrency: 1,
            strip_cookies: true,
            record_all: false,
            max_duration_ms: 0,
            session: None,
        }
    }
}

impl CaptureSpec {
    fn validate(&self) -> Result<Extractor, Error> {
        if self.samples < oxytalon_sequencer::MIN_SAMPLES as u32 || self.samples > MAX_SAMPLES {
            return Err(Error::invalid(format!(
                "samples must be {} to {MAX_SAMPLES}",
                oxytalon_sequencer::MIN_SAMPLES
            )));
        }
        if self.concurrency == 0 || self.concurrency > MAX_CONCURRENCY {
            return Err(Error::invalid(format!(
                "concurrency must be 1 to {MAX_CONCURRENCY}"
            )));
        }
        if !(self.rate > 0.0 && self.rate <= 1000.0) {
            return Err(Error::invalid(
                "rate must be above 0 and at most 1000 per second",
            ));
        }
        self.extract.compile().map_err(Error::invalid)
    }

    pub(crate) fn config(&self, target: &SessionTarget) -> serde_json::Value {
        serde_json::json!({
            "target": format!("{}://{}:{}", target.scheme.as_str(), target.host, target.port),
            "extract": self.extract,
            "token": self.extract.describe(),
            "samples": self.samples,
            "rate_per_s": self.rate,
            "concurrency": self.concurrency,
            "strip_cookies": self.strip_cookies,
            "record_all": self.record_all,
            "max_duration_ms": self.max_duration_ms,
            "session": self.session.as_ref().map(|s| &s.profile),
        })
    }
}

/// The request line's path, for the job's target and the finding.
fn request_path(request: &[u8]) -> String {
    let line = request.split(|b| *b == b'\n').next().unwrap_or_default();
    let target = String::from_utf8_lossy(line)
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    let path = match target.find("://") {
        Some(i) => target[i + 3..]
            .find('/')
            .map_or("/".to_string(), |j| target[i + 3 + j..].to_string()),
        None => target,
    };
    path.split('?').next().unwrap_or("/").to_string()
}

impl Engine {
    /// Resolve and check a capture: the target, the request as it will be
    /// sent, and the token extractor.
    fn prepare_capture(
        &self,
        spec: &CaptureSpec,
    ) -> Result<(SessionTarget, Vec<u8>, Extractor), Error> {
        let extractor = spec.validate()?;
        let (target, request) = self.resolve_job_source(&spec.source)?;
        let request = if spec.strip_cookies {
            crate::access::strip_headers(&request, &["cookie"])
        } else {
            request
        };
        Ok((target, request, extractor))
    }

    /// Start a capture now, as `actor`.
    pub fn start_capture(
        self: &Arc<Self>,
        actor: &Origin,
        mut spec: CaptureSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module("sequencer")?;
        let (target, request, extractor) = self.prepare_capture(&spec)?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let label = format!(
            "{} {}://{}:{}{}",
            spec.extract.describe(),
            target.scheme.as_str(),
            target.host,
            target.port,
            request_path(&request)
        );
        let config = spec.config(&target);
        let job = self.store().create_job(
            actor,
            "sequencer",
            &label,
            &request,
            &config,
            u64::from(spec.samples),
            "sequencer.start",
            &config,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, "sequencer", &progress_of(&job));
        // The job sends what was resolved, even if the flow changes later.
        spec.source = JobSource::Resolved {
            target: target.clone(),
            request: request.clone(),
        };
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run_capture(
                engine, id, spec, target, request, extractor, session, live, rx,
            )
            .await;
        });
        Ok(job)
    }

    /// What [`Self::start_capture`] would start, without sending or storing
    /// anything: id 0, state `preview`.
    pub fn preview_capture(&self, actor: &Origin, spec: &CaptureSpec) -> Result<JobRecord, Error> {
        self.require_module("sequencer")?;
        let (target, request, _) = self.prepare_capture(spec)?;
        let secs = f64::from(spec.samples) / spec.rate;
        let message = format!(
            "send this request {} time(s) to {}://{}:{} at up to {}/s (at least {:.0}s){}, reading \
             the token from {}{}",
            spec.samples,
            target.scheme.as_str(),
            target.host,
            target.port,
            spec.rate,
            secs,
            if spec.strip_cookies {
                ", without its Cookie header"
            } else {
                ""
            },
            spec.extract.describe(),
            spec.session
                .as_ref()
                .map(|s| format!(", under session profile {}", s.profile))
                .unwrap_or_default(),
        );
        Ok(JobRecord {
            id: 0,
            kind: "sequencer".into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: format!(
                "{}://{}:{}{}",
                target.scheme.as_str(),
                target.host,
                target.port,
                request_path(&request)
            ),
            request_len: request.len() as u64,
            request,
            config: spec.config(&target),
            total: u64::from(spec.samples),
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

    /// The tokens a capture collected, in the order they were sent.
    pub fn sequencer_tokens(&self, job_id: i64) -> Result<Vec<String>, Error> {
        let job = self.get_job(job_id)?;
        if job.kind != "sequencer" {
            return Err(Error::invalid(format!(
                "job {job_id} is a {} job, not a sequencer capture",
                job.kind
            )));
        }
        let mut out = Vec::new();
        let mut offset = 0u64;
        loop {
            let page = self.reader().job_results(
                job_id,
                &ResultQuery {
                    sort: ResultSort::Seq,
                    offset,
                    limit: 1000,
                    ..Default::default()
                },
            )?;
            let n = page.results.len();
            out.extend(
                page.results
                    .into_iter()
                    .filter_map(|r| r.payloads.into_iter().next().flatten()),
            );
            if n < 1000 {
                break;
            }
            offset += n as u64;
        }
        Ok(out)
    }

    /// Analyse tokens: those given, or (with `job_id`) a capture's. Sends
    /// nothing.
    pub fn sequencer_analyze(
        &self,
        tokens: Vec<String>,
        job_id: Option<i64>,
    ) -> Result<Analysis, Error> {
        self.require_module("sequencer")?;
        let tokens = match job_id {
            Some(id) => self.sequencer_tokens(id)?,
            None => tokens,
        };
        oxytalon_sequencer::analyze(&tokens).map_err(|e| Error::invalid(e.to_string()))
    }
}

/// One sample's exchange, as it came back.
struct Sample {
    seq: u64,
    sent: Result<oxytalon_replay::Sent, Error>,
}

#[allow(clippy::too_many_arguments)]
async fn run_capture(
    engine: Arc<Engine>,
    id: i64,
    spec: CaptureSpec,
    target_s: SessionTarget,
    request: Vec<u8>,
    extractor: Extractor,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    mut ctl: tokio::sync::watch::Receiver<Control>,
) {
    let t = Tracker {
        engine: engine.clone(),
        id,
        kind: "sequencer",
        actor: live.actor.to_string(),
        p: std::sync::Mutex::new(oxytalon_store::JobProgress {
            state: "running".into(),
            total: u64::from(spec.samples),
            started_ms: Some(now_ms()),
            ..Default::default()
        }),
        last: std::sync::Mutex::new(Instant::now()),
        stop: std::sync::Mutex::new(None),
    };
    t.flush(true);

    let target: Target = crate::replay::target_of(&target_s);
    let request: Arc<[u8]> = request.into();
    let mut opts = SendOptions::new(live.actor.clone());
    opts.timeout = Duration::from_millis(TIMEOUT_MS);
    let limits = engine.decode_limits();
    let min_interval = Duration::from_secs_f64(1.0 / spec.rate);
    let deadline = (spec.max_duration_ms > 0)
        .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms));
    let path = request_path(&request);

    let mut tokens: BTreeMap<u64, String> = BTreeMap::new();
    let (mut done, mut refused, mut errors, mut missing) = (0u64, 0u64, 0u64, 0u64);
    let mut first_flow: Option<i64> = None;
    let mut failure: Option<String> = None;
    let mut was_cancelled = false;
    let mut next = 0u64;
    let mut last_send = Instant::now() - min_interval;
    let mut inflight: JoinSet<Sample> = JoinSet::new();

    loop {
        // Launch while there is room and samples left.
        let mut launch = next < u64::from(spec.samples)
            && inflight.len() < spec.concurrency as usize
            && failure.is_none();
        if launch {
            if !runnable(&mut ctl, &t).await {
                was_cancelled = true;
                break;
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                t.request_stop("time limit reached".into());
                launch = false;
                next = u64::from(spec.samples);
            } else if matches!(live.actor, Origin::Agent(_)) && engine.agents_stopped() {
                was_cancelled = true;
                break;
            }
        }
        if launch {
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
            let seq = next;
            next += 1;
            let (engine, target, request, opts, session, actor) = (
                engine.clone(),
                target.clone(),
                request.clone(),
                opts.clone(),
                session.clone(),
                live.actor.clone(),
            );
            inflight.spawn(async move {
                let sent = match &session {
                    Some(u) => engine
                        .session_send(u, &actor, &target, &request, &opts, true)
                        .await
                        .map(|s| s.sent),
                    None => {
                        oxytalon_replay::send(engine.connector(), &target, &request, &opts).await
                    }
                };
                Sample { seq, sent }
            });
            continue;
        }
        // Nothing to launch: wait for one to come back (or stop).
        let Some(joined) = (tokio::select! {
            j = inflight.join_next() => j,
            _ = cancelled(ctl.clone()) => { was_cancelled = true; None }
        }) else {
            break;
        };
        let Ok(sample) = joined else {
            errors += 1;
            continue;
        };
        done += 1;
        let mut row = JobResult {
            job_id: id,
            seq: sample.seq,
            flow_id: None,
            payloads: vec![None],
            status: None,
            length: None,
            time_ms: None,
            words: None,
            lines: None,
            matches: Vec::new(),
            anomalies: Vec::new(),
            error: None,
            refused: false,
            extra: None,
            outcome: None,
        };
        match sample.sent {
            Err(e) => {
                errors += 1;
                row.error = Some(e.message);
            }
            Ok(s) if s.refusal.is_some() => {
                refused += 1;
                row.refused = true;
                row.error = s.refusal.map(|e| e.message);
                // One refused request means they all will be: stop.
                failure = Some(
                    "scope refused the request: nothing was sent. Check the engagement scope"
                        .into(),
                );
            }
            Ok(s) => {
                let flow = s.flow;
                row.status = flow.status;
                row.time_ms = flow.duration_ms;
                row.error = flow.error.clone();
                let token = flow.response.as_ref().and_then(|resp| {
                    let body = oxytalon_http::decode_message(
                        &resp.head,
                        &resp.body,
                        resp.body_truncated,
                        &limits,
                    )
                    .body;
                    row.length = Some(resp.body.len() as u64);
                    extractor.extract(&resp.head, &body)
                });
                if flow.response.is_none() {
                    errors += 1;
                }
                let keep = spec.record_all
                    || (token.is_some() && first_flow.is_none())
                    || (token.is_none() && missing < MISSING_FLOWS_KEPT);
                if keep {
                    row.flow_id = engine.store().insert_flow(&flow).ok().map(|f| f.0);
                    if token.is_some() && first_flow.is_none() {
                        first_flow = row.flow_id;
                    }
                }
                match token {
                    Some(tok) => {
                        row.payloads = vec![Some(tok.clone())];
                        tokens.insert(sample.seq, tok);
                    }
                    None => missing += 1,
                }
            }
        }
        if failure.is_none() && tokens.is_empty() && done >= GIVE_UP_AFTER {
            failure = Some(if errors >= done {
                format!(
                    "the first {done} requests all failed (last: {})",
                    row.error.as_deref().unwrap_or("no response")
                )
            } else {
                format!(
                    "no token in the first {done} responses: check where the token is ({}), \
                     and the flows kept for the misses",
                    spec.extract.describe()
                )
            });
        }
        let _ = engine.store().insert_job_result(&row);
        {
            let mut p = t.lock();
            p.sent = done;
            p.refused = refused;
            p.errors = errors;
            p.summary = Some(serde_json::json!({
                "captured": tokens.len(),
                "missing": missing,
                "token": spec.extract.describe(),
            }));
        }
        t.flush(false);
        if failure.is_some() && inflight.is_empty() {
            break;
        }
    }
    inflight.abort_all();

    // Analyse what was captured.
    let list: Vec<String> = tokens.into_values().collect();
    let mut summary = serde_json::json!({
        "captured": list.len(),
        "missing": missing,
        "token": spec.extract.describe(),
    });
    match oxytalon_sequencer::analyze(&list) {
        Ok(a) => {
            summary["effective_bits"] = a.effective_bits.into();
            summary["rating"] = a.rating.label().into();
            summary["summary"] = a.summary.clone().into();
            summary["issues"] = a
                .issues
                .iter()
                .filter(|i| i.severity >= oxytalon_sequencer::Severity::Medium)
                .map(|i| i.title.clone())
                .collect::<Vec<_>>()
                .into();
            if a.rating <= Rating::Poor
                && let Some(fid) = first_flow
            {
                let issue = weak_token_issue(&spec.extract, &a);
                let _ = engine.store().record_sequencer_issues(
                    &oxytalon_store::FindingFlow {
                        id: fid,
                        scheme: target_s.scheme,
                        host: &target_s.host,
                        port: target_s.port,
                        path: &path,
                        started_ms: now_ms(),
                    },
                    std::slice::from_ref(&issue),
                    &[Some(spec.extract.describe())],
                    &live.actor,
                );
                summary["finding"] = true.into();
            }
        }
        Err(e) => {
            summary["analysis_error"] = e.to_string().into();
        }
    }
    {
        let mut p = t.lock();
        p.sent = done;
        p.refused = refused;
        p.errors = errors;
        p.summary = Some(summary);
    }
    t.finish(&live, was_cancelled, failure);
}

fn weak_token_issue(extract: &Extract, a: &Analysis) -> oxytalon_model::Issue {
    use oxytalon_model::{Confidence, Dedup, Evidence, Issue, Location, Severity, Taxonomy};
    let severity = if a.rating <= Rating::VeryPoor {
        Severity::High
    } else {
        Severity::Medium
    };
    let reasons: Vec<String> = a
        .issues
        .iter()
        .filter(|i| i.severity >= oxytalon_sequencer::Severity::Medium)
        .map(|i| format!("{}: {}", i.title, i.detail))
        .collect();
    Issue {
        check_id: CHECK_ID.to_string(),
        title: "Weak token randomness".to_string(),
        severity,
        confidence: if a.samples >= 1_000 {
            Confidence::High
        } else {
            Confidence::Medium
        },
        dedup: Dedup::Path,
        param: Some(extract.describe()),
        description: format!(
            "The sequencer captured {} tokens ({}) from this endpoint. {}\n\n{}",
            a.samples,
            extract.describe(),
            a.summary,
            reasons.join("\n")
        ),
        remediation: "Generate session identifiers, password-reset and other security tokens \
             with a cryptographically secure random generator, with at least 128 bits of \
             randomness, and no counters, timestamps or user data in them. Prefer the \
             framework's session and token facilities over hand-built values."
            .to_string(),
        evidence: Evidence {
            flow_id: None,
            location: Location::ResponseHead,
            start: None,
            end: None,
            excerpt: format!(
                "{} samples: effective entropy {} bits, rated {}",
                a.samples,
                a.effective_bits,
                a.rating.label()
            ),
        },
        taxonomy: Taxonomy {
            zap_alert: None,
            cwe: Some(330),
            wasc: Some(11),
            references: vec![
                "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#session-id-entropy".to_string(),
                "https://portswigger.net/burp/documentation/desktop/tools/sequencer".to_string(),
            ],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::request_path;

    #[test]
    fn path_of_the_request() {
        assert_eq!(request_path(b"GET /login?next=/ HTTP/1.1\r\n"), "/login");
        assert_eq!(request_path(b"POST http://h:8080/a/b HTTP/1.1\r\n"), "/a/b");
        assert_eq!(request_path(b"GET http://h HTTP/1.1\r\n"), "/");
    }
}
