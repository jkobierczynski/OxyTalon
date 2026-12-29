//! The `js_chunk_fetch` job: the script files a site loads only later.
//!
//! A bundler splits a site's code into chunks and a page loads only those
//! it needs, so the scripts of an admin page nobody opened never pass
//! through the proxy. The scripts that did pass name them, and JS Miner
//! lists those names (item kind `chunk`, `oxytalon_jsminer::chunks`). This
//! job fetches the ones no recorded flow has: one GET per URL through the
//! scope-checked connector, each a flow of component `jsminer`. A script
//! that comes back is analysed like a captured one, so its endpoints,
//! parameters, secrets and findings join the others.
//!
//! A URL whose name holds an id still open (`/js/{id}.js`) is tried with
//! the ids the scripts of the same site load. With `follow` (the default)
//! the job goes on with the chunks the fetched scripts name, on the origins
//! it started with, until there is nothing new or the budget is used.
//!
//! A Send-class job: audited `jschunk.fetch.start`, gated by the `jsminer`
//! module. An agent pays the whole budget when the job follows, since what
//! it will find is not known when the action is held; the first URLs are
//! fixed then.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_jsminer::{AssetKind, chunks};
use oxytalon_model::{Error, Origin};
use oxytalon_replay::{SendOptions, Target};
use oxytalon_store::{
    FindingFlow, FlowReader, FlowSource, JS_PAGE, JobProgress, JobRecord, JobResult, JsItem,
    JsItemQuery, now_ms,
};
use serde::Serialize;

use crate::Engine;
use crate::crawl::response_parts;
use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::jsmap_fetch::raw_get;
use crate::jsminer::{MODULE, Mined, asset_url};
use crate::session::{SessionSel, SessionUse};

const KIND: &str = "js_chunk_fetch";
const COMPONENT: &str = "jsminer";
const DEFAULT_RATE: f64 = 5.0;
const DEFAULT_MAX_REQUESTS: u64 = 300;
/// The most scripts one job fetches.
pub const MAX_REQUESTS: u64 = 5_000;
const DEFAULT_TIMEOUT_MS: u64 = 15_000;
/// URLs one plan holds.
const MAX_PLAN: usize = 20_000;
/// Scripts listed with one URL.
const MAX_NAMED_BY: usize = 20;
/// After this many refusals and no answer, an origin is out of scope and
/// the rest of its scripts are not tried.
const REFUSALS: u32 = 3;

/// Which chunks to fetch.
#[derive(Debug, Clone)]
pub struct JsChunkFetchSpec {
    /// The scripts whose chunks to fetch, by hash or a unique prefix of 8+
    /// hex; empty: every script and page analysed.
    pub assets: Vec<String>,
    /// Only scripts on this host (when `assets` is empty).
    pub host: Option<String>,
    /// Also ask again for URLs that were answered before without a script.
    pub retry: bool,
    /// Go on with the chunks that fetched scripts name.
    pub follow: bool,
    pub rate: f64,
    pub max_requests: u64,
    pub timeout_ms: u64,
    pub max_duration_ms: u64,
    pub session: Option<SessionSel>,
    /// The first URLs, fixed when an agent's action is held (so the
    /// approved job starts with what the approval showed). Filled by the
    /// engine.
    pub resolved: Option<Vec<ChunkTarget>>,
}

impl Default for JsChunkFetchSpec {
    fn default() -> Self {
        JsChunkFetchSpec {
            assets: Vec::new(),
            host: None,
            retry: false,
            follow: true,
            rate: DEFAULT_RATE,
            max_requests: DEFAULT_MAX_REQUESTS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_duration_ms: 0,
            session: None,
            resolved: None,
        }
    }
}

/// One script to fetch and what names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChunkTarget {
    pub url: String,
    /// How it is named: `webpack`, `import`, `vite`, `next`, ...
    pub from: String,
    /// Hashes of the scripts that name it.
    pub scripts: Vec<String>,
    /// The name was completed with an id another call loads.
    pub filled: bool,
}

impl JsChunkFetchSpec {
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

    fn config(&self, targets: &[ChunkTarget]) -> serde_json::Value {
        let n = targets.len().min(self.cap() as usize);
        serde_json::json!({
            "chunks": n,
            "found": targets.len(),
            "filled": targets[..n].iter().filter(|t| t.filled).count(),
            "urls": targets[..n].iter().map(|t| t.url.as_str()).collect::<Vec<_>>(),
            "follow": self.follow,
            "retry": self.retry,
            "rate_per_s": self.rate(),
            "max_requests": self.cap(),
            "session": self.session.as_ref().map(|s| s.profile.clone()),
        })
    }
}

/// Whether a URL can be asked for as it is written. The names come from
/// scripts of the site under test, so nothing that would end the request
/// line may pass.
fn fetchable(url: &str) -> bool {
    let l = url.get(..8).unwrap_or(url).to_ascii_lowercase();
    (l.starts_with("http://") || l.starts_with("https://"))
        && !url.contains(chunks::PLACEHOLDER)
        && url.bytes().all(|b| b.is_ascii_graphic())
}

/// `scheme://host[:port]` of a URL, in lower case and without a default
/// port.
fn origin_of(url: &str) -> Option<String> {
    Target::from_url(url)
        .ok()
        .map(|t| t.url().to_ascii_lowercase())
}

fn path_and_query(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let rest = rest.split('#').next().unwrap_or("");
    rest.find('/').map_or("/", |i| &rest[i..])
}

/// `[` and `]` are written both ways in a path (Next.js names its dynamic
/// routes with them).
fn plain_brackets(s: &str) -> String {
    s.replace("%5B", "[")
        .replace("%5b", "[")
        .replace("%5D", "]")
        .replace("%5d", "]")
}

/// What decides whether two URLs are the same request.
fn key(url: &str) -> String {
    format!(
        "{}{}",
        origin_of(url).unwrap_or_default(),
        plain_brackets(path_and_query(url))
    )
}

/// What recorded traffic says about a URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Known {
    /// Nobody asked for it, or no answer says anything (a 304, a 5xx).
    No,
    /// Answered with something that is not a script, or refused.
    Answered,
    /// JS Miner has it.
    Mined,
}

/// Whether a URL was asked for before.
fn known(reader: &FlowReader, url: &str, mined: &HashSet<String>) -> Result<Known, Error> {
    let k = key(url);
    if mined.contains(&k) {
        return Ok(Known::Mined);
    }
    let Ok(t) = Target::from_url(url) else {
        return Ok(Known::No);
    };
    let path = path_and_query(url).split('?').next().unwrap_or("/");
    let plain = plain_brackets(path);
    let encoded = plain.replace('[', "%5B").replace(']', "%5D");
    let mut paths = vec![path.to_string()];
    for p in [plain, encoded] {
        if !paths.contains(&p) {
            paths.push(p);
        }
    }
    for p in paths {
        for a in reader.js_answers(&t.host, &p)? {
            let scheme = if a.scheme == "https" {
                oxytalon_model::Scheme::Https
            } else {
                oxytalon_model::Scheme::Http
            };
            if matches!(a.status, 200..=299 | 401 | 403 | 404 | 410)
                && key(&asset_url(scheme, &a.host, a.port, &a.target)) == k
            {
                return Ok(Known::Answered);
            }
        }
    }
    Ok(Known::No)
}

/// The URLs of the scripts JS Miner has.
fn mined_urls(reader: &FlowReader) -> Result<HashSet<String>, Error> {
    Ok(reader.js_script_urls()?.iter().map(|u| key(u)).collect())
}

/// Every chunk item of these scripts (all of them, or a host's, when none
/// is named), and the scripts fetched meanwhile.
fn chunk_items(
    reader: &FlowReader,
    spec: &JsChunkFetchSpec,
    fetched: &HashSet<String>,
) -> Result<Vec<JsItem>, Error> {
    let host = spec
        .host
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty());
    let mut out: Vec<JsItem> = Vec::new();
    let mut page = |asset: Option<&str>, host: Option<&str>| -> Result<(), Error> {
        let mut after = None;
        loop {
            let items = reader.js_items(&JsItemQuery {
                asset,
                kind: Some("chunk"),
                host,
                after,
                limit: JS_PAGE,
                ..Default::default()
            })?;
            let full = items.len() == JS_PAGE;
            after = items.last().map(|i| i.id);
            out.extend(items);
            if !full {
                return Ok(());
            }
        }
    };
    if spec.assets.is_empty() {
        page(None, host)?;
        if host.is_some() {
            for h in fetched {
                page(Some(h), None)?;
            }
        }
    } else {
        let mut hashes = fetched.clone();
        for h in &spec.assets {
            let a = reader.js_asset(h.trim())?.ok_or_else(|| {
                Error::new(
                    oxytalon_model::ErrorCode::NotFound,
                    format!("no JS asset {h}"),
                )
            })?;
            hashes.insert(a.hash);
        }
        for h in &hashes {
            page(Some(h), None)?;
        }
    }
    let mut seen = HashSet::new();
    out.retain(|i| seen.insert(i.id));
    Ok(out)
}

fn extra_text(item: &JsItem, name: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(&item.extra).ok()?;
    v.get(name)?.as_str().map(str::to_string)
}

/// What a plan found.
#[derive(Debug, Default)]
struct Plan {
    targets: Vec<ChunkTarget>,
    /// Chunks named, whether or not they are worth fetching.
    named: usize,
}

/// The scripts to fetch: first those named in full, then those whose name
/// was completed with an id.
fn plan(
    reader: &FlowReader,
    spec: &JsChunkFetchSpec,
    fetched: &HashSet<String>,
) -> Result<Plan, Error> {
    let items = chunk_items(reader, spec, fetched)?;
    let mut by_url: BTreeMap<(bool, String), ChunkTarget> = BTreeMap::new();
    let mut add = |url: String, from: &str, script: &str, filled: bool| {
        if !fetchable(&url) || by_url.len() >= MAX_PLAN {
            return;
        }
        let t = by_url
            .entry((filled, url))
            .or_insert_with_key(|(filled, url)| ChunkTarget {
                url: url.clone(),
                from: from.to_string(),
                scripts: Vec::new(),
                filled: *filled,
            });
        if t.scripts.len() < MAX_NAMED_BY && !t.scripts.iter().any(|s| s == script) {
            t.scripts.push(script.to_string());
        }
    };
    let mut open = Vec::new();
    // The ids a script names itself: its open name is not for those.
    let mut own: HashMap<&str, HashSet<String>> = HashMap::new();
    for i in &items {
        let from = extra_text(i, "from").unwrap_or_default();
        if i.value.contains(chunks::PLACEHOLDER) {
            open.push((i, from));
            continue;
        }
        if let Some(id) = extra_text(i, "id") {
            own.entry(&i.asset).or_default().insert(id);
        }
        add(i.value.clone(), &from, &i.asset, false);
    }
    if !open.is_empty() {
        let mut ids: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for c in reader.js_chunk_ids()? {
            if let Some(o) = origin_of(&c.url) {
                ids.entry(o).or_default().extend(c.ids);
            }
        }
        let none = HashSet::new();
        for (i, from) in &open {
            let own = own.get(i.asset.as_str()).unwrap_or(&none);
            // The scripts of the site and those beside the chunk.
            let origins: HashSet<String> = [origin_of(&i.asset_url), origin_of(&i.value)]
                .into_iter()
                .flatten()
                .collect();
            for id in origins.iter().filter_map(|o| ids.get(o)).flatten() {
                if !own.contains(id) {
                    add(chunks::fill(&i.value, id), from, &i.asset, true);
                }
            }
        }
    }
    let named: HashSet<String> = by_url
        .keys()
        .filter(|(filled, _)| !filled)
        .map(|(_, u)| key(u))
        .collect();
    let mined = mined_urls(reader)?;
    let mut out = Plan {
        named: by_url.len(),
        ..Default::default()
    };
    let mut seen = HashSet::new();
    for ((filled, url), t) in by_url {
        let k = key(&url);
        if (filled && named.contains(&k)) || !seen.insert(k) {
            continue;
        }
        match known(reader, &url, &mined)? {
            Known::Mined => {}
            Known::Answered if !spec.retry => {}
            _ => out.targets.push(t),
        }
    }
    Ok(out)
}

impl Engine {
    /// The scripts a spec fetches, not yet cut to the budget.
    fn plan_js_chunk_fetch(&self, spec: &JsChunkFetchSpec) -> Result<Vec<ChunkTarget>, Error> {
        if let Some(r) = &spec.resolved {
            return Ok(r.clone());
        }
        let reader = self.reader();
        let plan = plan(&reader, spec, &HashSet::new())?;
        if !plan.targets.is_empty() {
            return Ok(plan.targets);
        }
        let waiting = reader.js_without_chunks()?.len();
        Err(Error::invalid(if waiting > 0 {
            format!(
                "no missing script found yet: {waiting} older script(s) are still being \
                 searched for the files they load; try again in a moment"
            )
        } else if plan.named == 0 {
            "no captured script names a file it loads later".to_string()
        } else {
            format!(
                "nothing to fetch: the {} script(s) named were all asked for before; \
                 pass retry to ask again for those that did not come back",
                plan.named
            )
        }))
    }

    /// Fix the first URLs of an agent's held action and return its cost.
    pub(crate) fn js_chunk_fetch_planned(&self, spec: &mut JsChunkFetchSpec) -> Result<u64, Error> {
        self.require_module(MODULE)?;
        let targets = self.plan_js_chunk_fetch(spec)?;
        let n = if spec.follow {
            spec.cap()
        } else {
            (targets.len() as u64).min(spec.cap())
        };
        spec.resolved = Some(targets);
        Ok(n)
    }

    /// Start fetching the scripts that captured ones name.
    pub fn start_js_chunk_fetch(
        self: &Arc<Self>,
        actor: &Origin,
        spec: JsChunkFetchSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module(MODULE)?;
        let mut targets = self.plan_js_chunk_fetch(&spec)?;
        targets.truncate(spec.cap() as usize);
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let config = spec.config(&targets);
        let job = self.store().create_job(
            actor,
            KIND,
            &summary_target(&targets),
            &[],
            &config,
            targets.len() as u64,
            "jschunk.fetch.start",
            &config,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, KIND, &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run_js_chunk_fetch(engine, id, spec, targets, session, live, rx).await;
        });
        Ok(job)
    }

    /// What [`Self::start_js_chunk_fetch`] would fetch, without sending or
    /// storing anything: id 0, state `preview`.
    pub fn preview_js_chunk_fetch(
        &self,
        actor: &Origin,
        spec: &JsChunkFetchSpec,
    ) -> Result<JobRecord, Error> {
        self.require_module(MODULE)?;
        let targets = self.plan_js_chunk_fetch(spec)?;
        let n = targets.len().min(spec.cap() as usize);
        let mut message = format!("fetch {n} script(s) that captured ones load later");
        if targets.len() > n {
            message.push_str(&format!(" of {} (max_requests)", targets.len()));
        }
        if spec.follow {
            message.push_str(&format!(
                ", then those they name in turn, at most {} requests in all",
                spec.cap()
            ));
        }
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
            message: Some(message),
            summary: None,
        })
    }
}

fn summary_target(t: &[ChunkTarget]) -> String {
    match t {
        [] => String::new(),
        [one] => one.url.clone(),
        [first, rest @ ..] => format!("{} (+{} more)", first.url, rest.len()),
    }
}

/// What the job did so far.
#[derive(Default)]
struct Counts {
    /// Requests sent.
    sent: u64,
    /// Scripts not fetched because their host is out of scope.
    refused: u64,
    errors: u64,
    fetched: u64,
    missing: u64,
    denied: u64,
    /// Scripts found in fetched ones.
    followed: u64,
    mined: Mined,
}

/// How one fetch ended.
struct Answer {
    outcome: &'static str,
    flow_id: Option<i64>,
    status: Option<u16>,
    length: Option<u64>,
    error: Option<String>,
}

impl Answer {
    fn failed(error: String) -> Self {
        Answer {
            outcome: "error",
            flow_id: None,
            status: None,
            length: None,
            error: Some(error),
        }
    }
}

struct Fetch {
    engine: Arc<Engine>,
    id: i64,
    session: Option<Arc<SessionUse>>,
    profile: Option<String>,
    opts: SendOptions,
    limits: oxytalon_http::DecodeLimits,
    actor: Origin,
}

impl Fetch {
    /// Ask for one script and mine it. The hash of a script that came back
    /// goes to `fetched`.
    async fn one(
        &self,
        ct: &ChunkTarget,
        counts: &mut Counts,
        fetched: &mut HashSet<String>,
    ) -> Answer {
        let target = match Target::from_url(&ct.url) {
            Ok(t) => t,
            Err(e) => {
                counts.errors += 1;
                return Answer::failed(e.message);
            }
        };
        let raw = raw_get(&ct.url, &target, "*/*");
        let engine = &self.engine;
        let sent = match &self.session {
            Some(u) => engine
                .session_send(u, &self.actor, &target, &raw, &self.opts, true)
                .await
                .map(|s| s.sent),
            None => oxytalon_replay::send(engine.connector(), &target, &raw, &self.opts).await,
        };
        let sent = match sent {
            Ok(s) => s,
            Err(e) => {
                counts.errors += 1;
                return Answer::failed(e.message);
            }
        };
        let flow = &sent.flow;
        let flow_id = engine
            .store_flow_as(
                flow,
                FlowSource {
                    component: COMPONENT.into(),
                    job_id: Some(self.id),
                    identity: self.profile.clone(),
                    test: Some("script chunk".into()),
                    person: None,
                },
            )
            .map_err(|e| tracing::warn!(job = self.id, "js_chunk_fetch: flow not stored: {e}"))
            .ok();
        if sent.refusal.is_some() {
            counts.refused += 1;
            return Answer {
                outcome: "refused",
                flow_id,
                status: None,
                length: None,
                error: None,
            };
        }
        counts.sent += 1;
        let (status, content_type, body) = response_parts(flow, &self.limits);
        let path = path_and_query(&ct.url).split('?').next().unwrap_or("/");
        let is_script = (200..300).contains(&status)
            && oxytalon_jsminer::classify(&content_type, path, &body) == Some(AssetKind::Script);
        let outcome = match (is_script, flow_id) {
            (true, Some(fid)) => {
                let ff = FindingFlow {
                    id: fid,
                    scheme: target.scheme,
                    host: &target.host,
                    port: target.port,
                    path,
                    started_ms: flow.started_ms,
                };
                let url = ct.url.split('#').next().unwrap_or(&ct.url);
                let head = flow.response.as_ref().map_or(&[][..], |r| &r.head);
                let hash = engine.mine_fetched_script(&ff, url, head, &body, &mut counts.mined);
                fetched.insert(hash);
                if engine.module_enabled(crate::vuln::MODULE) {
                    let mined = &mut counts.mined;
                    engine.fingerprint_response(&ff, url, status, head, &body, mined);
                }
                counts.fetched += 1;
                "fetched"
            }
            _ if flow.response.is_none() => {
                counts.errors += 1;
                "error"
            }
            _ if matches!(status, 401 | 403) => {
                counts.denied += 1;
                "denied"
            }
            _ => {
                counts.missing += 1;
                "missing"
            }
        };
        Answer {
            outcome,
            flow_id,
            status: (status != 0).then_some(status),
            length: Some(body.len() as u64),
            error: flow.error.clone(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_js_chunk_fetch(
    engine: Arc<Engine>,
    id: i64,
    spec: JsChunkFetchSpec,
    targets: Vec<ChunkTarget>,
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
    let fetch = Fetch {
        engine: engine.clone(),
        id,
        session,
        profile: spec.session.as_ref().map(|s| s.profile.clone()),
        opts,
        limits: engine.decode_limits(),
        actor: live.actor.clone(),
    };
    let min_interval = Duration::from_secs_f64(1.0 / spec.rate().max(0.001));
    let deadline = (spec.max_duration_ms > 0)
        .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms));

    // Follow only to the origins the job was started for.
    let origins: HashSet<String> = targets.iter().filter_map(|t| origin_of(&t.url)).collect();
    let mut tried: HashSet<String> = targets.iter().map(|t| key(&t.url)).collect();
    let mut queue: VecDeque<ChunkTarget> = targets.into();
    let mut fetched: HashSet<String> = HashSet::new();
    let mut planned_with = 0;
    // Refusals in a row per origin that never answered.
    let mut refusals: HashMap<String, u32> = HashMap::new();
    let mut counts = Counts::default();
    let mut was_cancelled = false;
    let mut last_send = Instant::now() - min_interval;
    let mut seq = 0u64;

    loop {
        if queue.is_empty() && spec.follow && fetched.len() > planned_with {
            planned_with = fetched.len();
            let (eng, sp, known) = (engine.clone(), spec.clone(), fetched.clone());
            let more = tokio::task::spawn_blocking(move || plan(&eng.reader(), &sp, &known)).await;
            match more {
                Ok(Ok(more)) => {
                    let room = spec.cap().saturating_sub(seq) as usize;
                    let more = more.targets.into_iter().filter(|t| {
                        origin_of(&t.url).is_some_and(|o| origins.contains(&o))
                            && tried.insert(key(&t.url))
                    });
                    queue.extend(more.take(room));
                    counts.followed += queue.len() as u64;
                    t.lock().total += queue.len() as u64;
                }
                Ok(Err(e)) => tracing::warn!(job = id, "js_chunk_fetch: {e}"),
                Err(e) => tracing::warn!(job = id, "js_chunk_fetch: {e}"),
            }
        }
        let Some(target) = queue.pop_front() else {
            break;
        };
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
        let origin = origin_of(&target.url).unwrap_or_default();
        let answer = if refusals.get(&origin).is_some_and(|n| *n >= REFUSALS) {
            counts.refused += 1;
            Answer {
                outcome: "refused",
                flow_id: None,
                status: None,
                length: None,
                error: Some("not tried: the host is out of scope".into()),
            }
        } else {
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
            fetch.one(&target, &mut counts, &mut fetched).await
        };
        if answer.outcome == "refused" {
            *refusals.entry(origin).or_default() += 1;
        } else {
            refusals.remove(&origin);
        }
        let _ = engine.store().insert_job_result(&JobResult {
            job_id: id,
            seq,
            flow_id: answer.flow_id,
            payloads: vec![Some(target.url.clone())],
            status: answer.status,
            length: answer.length,
            time_ms: None,
            words: None,
            lines: None,
            matches: Vec::new(),
            anomalies: Vec::new(),
            error: answer.error,
            refused: answer.outcome == "refused",
            extra: Some(serde_json::json!({
                "url": target.url,
                "outcome": answer.outcome,
                "from": target.from,
                "filled": target.filled,
                "scripts": target.scripts,
            })),
            outcome: None,
        });
        seq += 1;
        {
            let mut p = t.lock();
            p.sent = counts.sent;
            p.refused = counts.refused;
            p.errors = counts.errors;
        }
        t.flush(false);
    }

    {
        let mut p = t.lock();
        p.summary = Some(serde_json::json!({
            "chunks": p.total,
            "fetched": counts.fetched,
            "missing": counts.missing,
            "denied": counts.denied,
            "refused": counts.refused,
            "followed": counts.followed,
            "issues": counts.mined.issues,
            "new_findings": counts.mined.new_findings,
        }));
    }
    t.finish(&live, was_cancelled, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_http_urls_are_asked_for() {
        assert!(fetchable("https://a.test/js/1.js"));
        assert!(fetchable("HTTP://a.test/js/pages/%5Bid%5D.js?v=1"));
        assert!(!fetchable("https://a.test/js/{id}.js"));
        assert!(!fetchable("blob:https://a.test/1"));
        // A script of the target cannot write a request of its own.
        assert!(!fetchable("https://a.test/1.js HTTP/1.1\r\nX: y"));
        assert!(!fetchable("https://a.test/1.js\u{1}"));
        assert!(!fetchable("https://a.test/é.js"));
    }

    #[test]
    fn one_request_has_one_key() {
        assert_eq!(key("https://A.test:443/x.js#y"), key("https://a.test/x.js"));
        assert_eq!(
            key("https://a.test/pages/%5Bid%5D-1.js"),
            key("https://a.test/pages/[id]-1.js")
        );
        assert_ne!(key("https://a.test/x.js?v=1"), key("https://a.test/x.js"));
        assert_ne!(key("https://a.test/X.js"), key("https://a.test/x.js"));
        assert_ne!(key("https://a.test:8443/x.js"), key("https://a.test/x.js"));
    }
}
