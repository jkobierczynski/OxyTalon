//! The `js_map_fetch` job (JS Miner J4).
//!
//! The passive analysis notes the source map a script references
//! (`sourceMappingURL`, a `SourceMap` header) but never fetches it: a map
//! nobody's browser loaded is marked `referenced`. This job fetches such
//! maps on request: one GET per map URL through the scope-checked
//! connector, each a flow of component `jsminer`. A map that comes back
//! (2xx and a version-3 map) is analysed and recorded like a captured one,
//! with its application sources, and raises the same findings (source
//! `jsminer`, `jsminer/source-map-exposed` among them); its scripts become
//! `fetched`. A referenced map that does not come back marks its scripts
//! `missing`. With `guess`, scripts that reference no map are tried at
//! `<script URL>.map` too (a miss there changes nothing).
//!
//! A Send-class job: audited `jsmap.fetch.start`, gated by the `jsminer`
//! module; an agent's budget counts one request per map URL, and the URLs
//! are fixed when the action is held, so an approval fetches what it showed.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_jsminer::AssetKind;
use oxytalon_model::{Error, Origin};
use oxytalon_replay::{SendOptions, Target};
use oxytalon_store::{FindingFlow, FlowSource, JobProgress, JobRecord, JobResult, now_ms};
use serde::Serialize;

use crate::Engine;
use crate::crawl::response_parts;
use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::jsminer::{MODULE, Mined};
use crate::session::{SessionSel, SessionUse};

const KIND: &str = "js_map_fetch";
const COMPONENT: &str = "jsminer";
const DEFAULT_RATE: f64 = 5.0;
const DEFAULT_MAX_REQUESTS: u64 = 100;
/// The most map URLs one job fetches.
pub const MAX_REQUESTS: u64 = 1_000;
const DEFAULT_TIMEOUT_MS: u64 = 15_000;
/// Scripts considered when the spec names none.
const SCAN_ASSETS: usize = oxytalon_store::JS_PAGE;

/// Which maps to fetch.
#[derive(Debug, Clone)]
pub struct JsMapFetchSpec {
    /// Script assets by hash or a unique prefix of 8+ hex; empty: every
    /// script whose map is `referenced` (and, with `guess`, `none`).
    pub assets: Vec<String>,
    /// Only scripts on this host (when `assets` is empty).
    pub host: Option<String>,
    /// Also try `<script URL>.map` for scripts that reference no map.
    pub guess: bool,
    pub rate: f64,
    pub max_requests: u64,
    pub timeout_ms: u64,
    pub max_duration_ms: u64,
    pub session: Option<SessionSel>,
    /// The URLs, fixed when an agent's action is held (so the approved job
    /// fetches what the approval showed). Filled by the engine.
    pub resolved: Option<Vec<MapTarget>>,
}

impl Default for JsMapFetchSpec {
    fn default() -> Self {
        JsMapFetchSpec {
            assets: Vec::new(),
            host: None,
            guess: false,
            rate: DEFAULT_RATE,
            max_requests: DEFAULT_MAX_REQUESTS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_duration_ms: 0,
            session: None,
            resolved: None,
        }
    }
}

/// One map URL and the scripts that point at it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MapTarget {
    pub url: String,
    /// Hashes of the scripts referencing (or guessed for) this URL.
    pub scripts: Vec<String>,
    /// Guessed (`<script>.map`), not referenced.
    pub guessed: bool,
}

impl JsMapFetchSpec {
    fn cap(&self) -> u64 {
        if self.max_requests == 0 {
            DEFAULT_MAX_REQUESTS
        } else {
            self.max_requests.min(MAX_REQUESTS)
        }
    }

    fn rate(&self) -> f64 {
        if self.rate <= 0.0 {
            DEFAULT_RATE
        } else {
            self.rate
        }
    }

    fn config(&self, targets: &[MapTarget]) -> serde_json::Value {
        let n = targets.len().min(self.cap() as usize);
        serde_json::json!({
            "maps": n,
            "found": targets.len(),
            "guessed": targets[..n].iter().filter(|t| t.guessed).count(),
            "urls": targets[..n].iter().map(|t| t.url.as_str()).collect::<Vec<_>>(),
            "rate_per_s": self.rate(),
            "max_requests": self.cap(),
            "session": self.session.as_ref().map(|s| s.profile.clone()),
        })
    }
}

/// Whether a map URL can be fetched: http(s) only (a `data:` map is
/// already inline).
fn fetchable(url: &str) -> bool {
    let l = url.to_ascii_lowercase();
    l.starts_with("http://") || l.starts_with("https://")
}

impl Engine {
    /// The map URLs a spec fetches, in order (referenced first, then
    /// guessed; by URL within each), not yet cut to the budget.
    fn plan_js_map_fetch(&self, spec: &JsMapFetchSpec) -> Result<Vec<MapTarget>, Error> {
        if let Some(r) = &spec.resolved {
            return Ok(r.clone());
        }
        let reader = self.reader();
        let scripts = if spec.assets.is_empty() {
            let host = spec
                .host
                .as_deref()
                .map(str::trim)
                .filter(|h| !h.is_empty());
            let mut v = Vec::new();
            let mut states = vec!["referenced"];
            if spec.guess {
                states.push("none");
            }
            for kind in ["script", "inline"] {
                for state in &states {
                    v.extend(reader.js_assets(&oxytalon_store::JsAssetQuery {
                        host,
                        kind: Some(kind),
                        map_state: Some(state),
                        limit: SCAN_ASSETS,
                        ..Default::default()
                    })?);
                }
            }
            v
        } else {
            let mut v = Vec::new();
            for h in &spec.assets {
                let a = reader.js_asset(h.trim())?.ok_or_else(|| {
                    Error::new(
                        oxytalon_model::ErrorCode::NotFound,
                        format!("no JS asset {h}"),
                    )
                })?;
                v.push(a);
            }
            v
        };
        let mut by_url: BTreeMap<(bool, String), Vec<String>> = BTreeMap::new();
        for a in scripts {
            let (url, guessed) = match a.map_url.as_deref() {
                Some(m) => (m.to_string(), false),
                None if spec.guess && a.kind == "script" && a.parent.is_none() => {
                    match oxytalon_jsminer::sourcemap::guess_map_url(&a.url) {
                        Some(g) => (g, true),
                        None => continue,
                    }
                }
                None => continue,
            };
            if !fetchable(&url) {
                continue;
            }
            let e = by_url.entry((guessed, url)).or_default();
            if !e.contains(&a.hash) {
                e.push(a.hash);
            }
        }
        // A URL both referenced and guessed is fetched once, as referenced.
        let referenced: std::collections::HashSet<String> = by_url
            .keys()
            .filter(|(g, _)| !g)
            .map(|(_, u)| u.clone())
            .collect();
        let targets: Vec<MapTarget> = by_url
            .into_iter()
            .filter(|((g, u), _)| !*g || !referenced.contains(u))
            .map(|((guessed, url), scripts)| MapTarget {
                url,
                scripts,
                guessed,
            })
            .collect();
        if targets.is_empty() {
            return Err(Error::invalid(if spec.guess {
                "no script with a source map to fetch (no referenced map and no .js URL to guess from)"
            } else {
                "no script references a source map that has not been captured; \
                 pass guess to try <script>.map"
            }));
        }
        Ok(targets)
    }

    /// Fix the URLs of an agent's held action and return its cost.
    pub(crate) fn js_map_fetch_planned(&self, spec: &mut JsMapFetchSpec) -> Result<u64, Error> {
        self.require_module(MODULE)?;
        let targets = self.plan_js_map_fetch(spec)?;
        let n = (targets.len() as u64).min(spec.cap());
        spec.resolved = Some(targets);
        Ok(n)
    }

    /// Start fetching source maps.
    pub fn start_js_map_fetch(
        self: &Arc<Self>,
        actor: &Origin,
        spec: JsMapFetchSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module(MODULE)?;
        let mut targets = self.plan_js_map_fetch(&spec)?;
        targets.truncate(spec.cap() as usize);
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let config = spec.config(&targets);
        let target_text = summary_target(&targets);
        let job = self.store().create_job(
            actor,
            KIND,
            &target_text,
            &[],
            &config,
            targets.len() as u64,
            "jsmap.fetch.start",
            &config,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, KIND, &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run_js_map_fetch(engine, id, spec, targets, session, live, rx).await;
        });
        Ok(job)
    }

    /// What [`Self::start_js_map_fetch`] would fetch, without sending or
    /// storing anything: id 0, state `preview`.
    pub fn preview_js_map_fetch(
        &self,
        actor: &Origin,
        spec: &JsMapFetchSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module(MODULE)?;
        let targets = self.plan_js_map_fetch(spec)?;
        let n = targets.len().min(spec.cap() as usize);
        Ok(JobRecord {
            id: 0,
            kind: KIND.into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: summary_target(&targets[..n]),
            request_len: 0,
            request: Vec::new(),
            config: spec.config(&targets),
            total: n as u64,
            sent: 0,
            refused: 0,
            errors: 0,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            message: Some(format!(
                "fetch {n} source map(s){}{}",
                if targets.len() > n {
                    format!(" of {} (max_requests)", targets.len())
                } else {
                    String::new()
                },
                match targets[..n].iter().filter(|t| t.guessed).count() {
                    0 => String::new(),
                    g => format!(", {g} guessed"),
                }
            )),
            summary: None,
        })
    }
}

fn summary_target(t: &[MapTarget]) -> String {
    match t {
        [] => String::new(),
        [one] => one.url.clone(),
        [first, rest @ ..] => format!("{} (+{} more)", first.url, rest.len()),
    }
}

/// The raw GET for a map or script URL.
pub(crate) fn raw_get(url: &str, target: &Target, accept: &str) -> Vec<u8> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let rt = match rest.find(['/', '?']) {
        Some(i) => &rest[i..],
        None => "/",
    };
    let rt = rt.split('#').next().unwrap_or("/");
    let rt = if rt.starts_with('?') {
        format!("/{rt}")
    } else {
        rt.to_string()
    };
    format!(
        "GET {rt} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: {accept}\r\nAccept-Encoding: gzip, deflate\r\nConnection: close\r\n\r\n",
        target.authority(),
        oxytalon_crawl::USER_AGENT,
    )
    .into_bytes()
}

#[allow(clippy::too_many_arguments)]
async fn run_js_map_fetch(
    engine: Arc<Engine>,
    id: i64,
    spec: JsMapFetchSpec,
    targets: Vec<MapTarget>,
    session: Option<Arc<SessionUse>>,
    live: Arc<LiveJob>,
    mut ctl: tokio::sync::watch::Receiver<Control>,
) {
    let t = Tracker {
        engine: engine.clone(),
        id,
        kind: KIND,
        actor: live.actor.to_string(),
        p: std::sync::Mutex::new(JobProgress {
            state: "running".into(),
            total: targets.len() as u64,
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
    let limits = engine.decode_limits();
    let min_interval = Duration::from_secs_f64(1.0 / spec.rate().max(0.001));
    let deadline = (spec.max_duration_ms > 0)
        .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms));

    let (mut sent, mut refused, mut errors) = (0u64, 0u64, 0u64);
    let (mut fetched, mut missing, mut sources) = (0u64, 0u64, 0u64);
    let mut mined = Mined::default();
    let mut was_cancelled = false;
    let mut last_send = Instant::now() - min_interval;

    for (seq, mt) in targets.iter().enumerate() {
        if !runnable(&mut ctl, &t).await {
            was_cancelled = true;
            break;
        }
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            t.request_stop("time limit reached".into());
            break;
        }
        if matches!(live.actor, Origin::Agent(_)) && engine.agents_stopped() {
            was_cancelled = true;
            break;
        }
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

        let result = |outcome: &str,
                      flow_id: Option<i64>,
                      status: Option<u16>,
                      length: Option<u64>,
                      error: Option<String>,
                      was_refused: bool| {
            let _ = engine.store().insert_job_result(&JobResult {
                job_id: id,
                seq: seq as u64,
                flow_id,
                payloads: vec![Some(mt.url.clone())],
                status,
                length,
                time_ms: None,
                words: None,
                lines: None,
                matches: Vec::new(),
                anomalies: Vec::new(),
                error,
                refused: was_refused,
                extra: Some(serde_json::json!({
                    "url": mt.url,
                    "outcome": outcome,
                    "guessed": mt.guessed,
                    "scripts": mt.scripts,
                })),
                outcome: None,
            });
        };

        let target = match Target::from_url(&mt.url) {
            Ok(t) => t,
            Err(e) => {
                errors += 1;
                result("error", None, None, None, Some(e.message), false);
                continue;
            }
        };
        let raw = raw_get(&mt.url, &target, "application/json, */*");
        let sent_flow = match &session {
            Some(u) => engine
                .session_send(u, &live.actor, &target, &raw, &opts, true)
                .await
                .map(|s| s.sent),
            None => oxytalon_replay::send(engine.connector(), &target, &raw, &opts).await,
        };
        let sent_flow = match sent_flow {
            Ok(s) => s,
            Err(e) => {
                errors += 1;
                result("error", None, None, None, Some(e.message), false);
                continue;
            }
        };
        let flow_id = engine
            .store_flow_as(
                &sent_flow.flow,
                FlowSource {
                    component: COMPONENT.into(),
                    job_id: Some(id),
                    identity: spec.session.as_ref().map(|s| s.profile.clone()),
                    test: Some(if mt.guessed {
                        "source map (guessed)".into()
                    } else {
                        "source map".into()
                    }),
                    person: None,
                },
            )
            .map_err(|e| tracing::warn!(job = id, "js_map_fetch: flow not stored: {e}"))
            .ok();
        if sent_flow.refusal.is_some() {
            // Out of scope: nothing was sent. Other maps may be in scope.
            refused += 1;
            result("refused", flow_id, None, None, None, true);
            continue;
        }
        sent += 1;
        let (status, ct, body) = response_parts(&sent_flow.flow, &limits);
        let path = mt
            .url
            .split_once("://")
            .and_then(|(_, r)| r.find('/').map(|i| &r[i..]))
            .unwrap_or("/");
        let path = path.split(['?', '#']).next().unwrap_or("/");
        let is_map = (200..300).contains(&status)
            && oxytalon_jsminer::classify(&ct, path, &body) == Some(AssetKind::Map)
            && oxytalon_jsminer::parse_map(&String::from_utf8_lossy(&body)).is_ok();
        if sent_flow.flow.response.is_none() {
            errors += 1;
        }
        let outcome = match (is_map, flow_id) {
            (true, Some(fid)) => {
                let ff = FindingFlow {
                    id: fid,
                    scheme: target.scheme,
                    host: &target.host,
                    port: target.port,
                    path,
                    started_ms: sent_flow.flow.started_ms,
                };
                let url = mt.url.split('#').next().unwrap_or(&mt.url);
                sources += engine.mine_fetched_map(&ff, url, &body, &mut mined) as u64;
                if engine.module_enabled(crate::vuln::MODULE) {
                    engine.fingerprint_response(&ff, url, status, &[], &body, &mut mined);
                }
                fetched += 1;
                for h in &mt.scripts {
                    let _ = engine.store().set_js_map_state(h, "fetched");
                }
                "fetched"
            }
            _ => {
                if !mt.guessed {
                    missing += 1;
                    for h in &mt.scripts {
                        let _ = engine.store().set_js_map_state(h, "missing");
                    }
                }
                "missing"
            }
        };
        result(
            outcome,
            flow_id,
            (status != 0).then_some(status),
            Some(body.len() as u64),
            sent_flow.flow.error.clone(),
            false,
        );
        {
            let mut p = t.lock();
            p.sent = sent;
            p.refused = refused;
            p.errors = errors;
        }
        t.flush(false);
    }

    {
        let mut p = t.lock();
        p.sent = sent;
        p.refused = refused;
        p.errors = errors;
        p.summary = Some(serde_json::json!({
            "maps": targets.len(),
            "fetched": fetched,
            "missing": missing,
            "refused": refused,
            "sources": sources,
            "issues": mined.issues,
            "new_findings": mined.new_findings,
        }));
    }
    t.finish(&live, was_cancelled, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_get_keeps_path_and_query_and_drops_the_fragment() {
        let t = Target::from_url("https://cdn.acme.test:8443/x").unwrap();
        let r = String::from_utf8(raw_get(
            "https://cdn.acme.test:8443/a/b.js.map?v=1#x",
            &t,
            "*/*",
        ))
        .unwrap();
        assert!(r.starts_with("GET /a/b.js.map?v=1 HTTP/1.1\r\nHost: cdn.acme.test:8443\r\n"));
        let r = String::from_utf8(raw_get("https://cdn.acme.test", &t, "*/*")).unwrap();
        assert!(r.starts_with("GET / HTTP/1.1\r\n"));
    }

    #[test]
    fn only_http_maps_are_fetched() {
        assert!(fetchable("https://a/x.map"));
        assert!(fetchable("HTTP://a/x.map"));
        assert!(!fetchable("data:application/json;base64,e30="));
        assert!(!fetchable("webpack:///src/x.js"));
    }
}
