//! The `version_probe` job (CVE engine C9): the module's one sending part.
//!
//! **A vulnerable version is not a confirmed vulnerability.** The passive
//! worker fingerprints the traffic that passes through, but it never asks a
//! target for anything. This optional job does: it sends a short list of
//! GET requests to files that commonly reveal a product version, such as
//! `/CHANGELOG.txt`, a lock file left in the web root, or a deliberately
//! missing path whose error page carries the server's version footer. Each
//! response goes through the same fingerprint engine as proxied traffic
//! ([`Engine::fingerprint_response`]), so a version it pins down is recorded
//! as a component and compared with the data like any other, raising at most
//! a Low version-match finding. Nothing here confirms a CVE: that is the
//! confirm job ([`crate::vuln_confirm`]).
//!
//! Every request goes through the scope-checked connector, so an
//! out-of-scope host or port is refused and nothing reaches it. A Send-class
//! job: audited `vuln_probe.start`, gated by the `vuln` module; an agent's
//! budget counts one request per probe, and the probe list is fixed when the
//! action is held, so an approval sends what it showed.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_model::{Error, Origin};
use oxytalon_replay::{SendOptions, Target};
use oxytalon_store::{
    COMPONENT_PAGE, ComponentQuery, FindingFlow, FlowSource, JobProgress, JobRecord, JobResult,
    now_ms,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Engine;
use crate::crawl::response_parts;
use crate::jobs::{Control, LiveJob, Tracker, cancelled, progress_of, runnable};
use crate::jsminer::Mined;
use crate::session::{SessionSel, SessionUse};
use crate::vuln::MODULE;

/// The job kind.
const KIND: &str = "version_probe";
/// The flow component the probes are tagged with.
const COMPONENT: &str = "vuln";
const DEFAULT_RATE: f64 = 5.0;
const DEFAULT_MAX_REQUESTS: u64 = 50;
/// The most probes one job sends.
pub const MAX_REQUESTS: u64 = 1_000;
const DEFAULT_TIMEOUT_MS: u64 = 15_000;

/// The built-in short list of version-revealing paths, applied unless the
/// caller asks for only their own. Each is read-only and safe to GET; the
/// fingerprint engine reads whatever it can from the answer (the server
/// footer of an error page, a generator tag, a lock file's packages). A path
/// no rule can read is a harmless request, so the list errs towards the
/// classics rather than guessing per host.
const PROBES: &[(&str, &str)] = &[
    ("/", "home page (headers, generator, cookies)"),
    (
        "/oxytalon-version-probe",
        "missing path (server version footer)",
    ),
    ("/CHANGELOG.txt", "Drupal 7 changelog"),
    ("/core/CHANGELOG.txt", "Drupal changelog"),
    ("/readme.html", "WordPress readme"),
    ("/package-lock.json", "npm lock file"),
    ("/yarn.lock", "Yarn lock file"),
    ("/composer.lock", "Composer lock file"),
    (
        "/vendor/composer/installed.json",
        "Composer installed packages",
    ),
];

/// The request a client sends (JSON). `host` is required.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VersionProbeReq {
    /// The host to probe (a bare host, or a URL whose scheme and port are
    /// taken).
    pub host: Option<String>,
    /// The port (default: the busiest one seen on the host, else 443).
    pub port: Option<u16>,
    /// `https` or `http` (default: the scheme last seen on the host, else
    /// `https`).
    pub scheme: Option<String>,
    /// Extra paths to probe besides the built-in list.
    pub paths: Vec<String>,
    /// Probe only the paths given, skipping the built-in list.
    pub only_given: bool,
    pub rate: Option<f64>,
    pub max_requests: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub max_duration_ms: Option<u64>,
    /// Send through this session profile (logged in).
    pub session_profile: Option<String>,
    /// Only plan; send and store nothing.
    pub dry_run: bool,
}

/// One path to probe and why.
#[derive(Debug, Clone)]
pub struct ProbeTarget {
    pub path: String,
    pub note: String,
}

/// What [`VersionProbeReq`] resolves to.
pub struct VersionProbeSpec {
    pub host: String,
    pub port: u16,
    pub scheme: String,
    pub base: String,
    pub targets: Vec<ProbeTarget>,
    pub rate: f64,
    pub max_requests: u64,
    pub timeout_ms: u64,
    pub max_duration_ms: u64,
    pub session: Option<SessionSel>,
}

impl VersionProbeSpec {
    /// Request estimate: one per probe, capped by `max_requests`.
    pub fn planned(&self) -> u64 {
        (self.targets.len() as u64).min(self.max_requests)
    }

    fn config(&self) -> Value {
        json!({
            "host": self.host,
            "port": self.port,
            "scheme": self.scheme,
            "paths": self.targets.iter().map(|t| &t.path).collect::<Vec<_>>(),
        })
    }

    fn describe(&self) -> String {
        format!(
            "probe {} version file(s) on {} (~{} requests)",
            self.planned(),
            self.base,
            self.planned(),
        )
    }
}

/// Build the probe list from the built-ins and any extra paths, deduped by
/// path, each path made absolute.
fn targets_of(r: &VersionProbeReq) -> Vec<ProbeTarget> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut push = |path: String, note: String| {
        if seen.insert(path.clone()) {
            out.push(ProbeTarget { path, note });
        }
    };
    if !r.only_given {
        for (p, note) in PROBES {
            push((*p).to_string(), (*note).to_string());
        }
    }
    for p in &r.paths {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        let path = if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{p}")
        };
        push(path, "requested path".to_string());
    }
    out
}

impl Engine {
    /// Resolve a [`VersionProbeReq`] into a [`VersionProbeSpec`] without
    /// sending or storing anything.
    pub fn plan_version_probe(&self, r: &VersionProbeReq) -> Result<VersionProbeSpec, Error> {
        self.require_module(MODULE)?;
        let raw = r
            .host
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .ok_or_else(|| Error::invalid("give a host to probe"))?;

        // The host may be a URL; take its scheme, host and port.
        let (url_scheme, rest) = match raw.split_once("://") {
            Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
            None => (None, raw),
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        let (host_part, url_port) = match authority.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
                (h, p.parse::<u16>().ok())
            }
            _ => (authority, None),
        };
        let host = host_part.trim_matches(['[', ']']).to_ascii_lowercase();
        if host.is_empty() {
            return Err(Error::invalid("give a host to probe"));
        }

        // Scheme and port: explicit, then from the URL, then from what was
        // last seen on the host, then the https default.
        let seen = self.host_scheme_port(&host);
        let scheme = r
            .scheme
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .or(url_scheme)
            .or_else(|| seen.as_ref().map(|(s, _)| s.clone()))
            .unwrap_or_else(|| "https".to_string());
        if scheme != "http" && scheme != "https" {
            return Err(Error::invalid("scheme must be http or https"));
        }
        let port = r
            .port
            .or(url_port)
            .or_else(|| seen.as_ref().map(|(_, p)| *p))
            .unwrap_or(if scheme == "http" { 80 } else { 443 });

        let targets = targets_of(r);
        if targets.is_empty() {
            return Err(Error::invalid("no paths to probe"));
        }

        let session = r.session_profile.as_ref().map(|p| SessionSel {
            profile: p.clone(),
            snapshot: None,
        });

        Ok(VersionProbeSpec {
            base: format!("{scheme}://{host}:{port}"),
            host,
            port,
            scheme,
            targets,
            rate: r.rate.filter(|v| *v > 0.0).unwrap_or(DEFAULT_RATE),
            max_requests: r
                .max_requests
                .unwrap_or(DEFAULT_MAX_REQUESTS)
                .clamp(1, MAX_REQUESTS),
            timeout_ms: r
                .timeout_ms
                .filter(|v| *v > 0)
                .unwrap_or(DEFAULT_TIMEOUT_MS),
            max_duration_ms: r.max_duration_ms.unwrap_or(0),
            session,
        })
    }

    /// The scheme and port most recently seen on a host, from its recorded
    /// components, for defaulting the probe target.
    fn host_scheme_port(&self, host: &str) -> Option<(String, u16)> {
        let reader = self.reader();
        let components = reader
            .components(&ComponentQuery {
                host: Some(host),
                limit: COMPONENT_PAGE,
                ..Default::default()
            })
            .ok()?;
        // The port with the most components wins; its newest flow gives the
        // scheme.
        let mut by_port: std::collections::BTreeMap<u16, (usize, i64)> =
            std::collections::BTreeMap::new();
        for c in &components {
            let e = by_port.entry(c.port).or_insert((0, 0));
            e.0 += 1;
            e.1 = e.1.max(c.last_flow);
        }
        let (port, (_, flow)) = by_port.into_iter().max_by_key(|(_, (n, _))| *n)?;
        let scheme = reader
            .flow(flow)
            .map(|f| f.scheme.as_str().to_string())
            .unwrap_or_else(|_| "https".to_string());
        Some((scheme, port))
    }

    /// The agent cost: the request estimate plus session macro extras.
    pub(crate) fn version_probe_planned(&self, r: &VersionProbeReq) -> Result<u64, Error> {
        let spec = self.plan_version_probe(r)?;
        let mut total = spec.planned();
        if let Some(s) = &spec.session {
            let (_, cfg) = self.session_config(&s.profile)?;
            total = total.saturating_add(cfg.extra_requests(1));
        }
        Ok(total)
    }

    /// What [`Self::start_version_probe`] would send, without sending or
    /// storing anything: id 0, state `preview`.
    pub fn preview_version_probe(
        &self,
        actor: &Origin,
        r: &VersionProbeReq,
    ) -> Result<JobRecord, Error> {
        let spec = self.plan_version_probe(r)?;
        Ok(JobRecord {
            id: 0,
            kind: KIND.into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: spec.base.clone(),
            request_len: 0,
            request: Vec::new(),
            config: spec.config(),
            total: spec.planned(),
            sent: 0,
            refused: 0,
            errors: 0,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            message: Some(spec.describe()),
            summary: None,
        })
    }

    /// Start a version probe now, as `actor` (agents come through
    /// [`Engine::perform`]).
    pub fn start_version_probe(
        self: &Arc<Self>,
        actor: &Origin,
        r: VersionProbeReq,
    ) -> Result<JobRecord, Error> {
        let spec = self.plan_version_probe(&r)?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let config = spec.config();
        let job = self.store().create_job(
            actor,
            KIND,
            &spec.base,
            &[],
            &config,
            spec.planned(),
            "vuln_probe.start",
            &config,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, KIND, &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run(engine, id, spec, session, live, rx).await;
        });
        Ok(job)
    }
}

/// The raw GET for a probe URL.
fn raw_get(url: &str, target: &Target) -> Vec<u8> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let rt = match rest.find(['/', '?']) {
        Some(i) => &rest[i..],
        None => "/",
    };
    let rt = rt.split('#').next().unwrap_or("/");
    let rt = if rt.is_empty() { "/" } else { rt };
    format!(
        "GET {rt} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nAccept-Encoding: gzip, deflate\r\nConnection: close\r\n\r\n",
        target.authority(),
        oxytalon_crawl::USER_AGENT,
    )
    .into_bytes()
}

async fn run(
    engine: Arc<Engine>,
    id: i64,
    spec: VersionProbeSpec,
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
            total: spec.planned(),
            started_ms: Some(now_ms()),
            ..Default::default()
        }),
        last: std::sync::Mutex::new(Instant::now()),
        stop: std::sync::Mutex::new(None),
    };
    t.flush(true);

    let mut opts = SendOptions::new(live.actor.clone());
    opts.timeout = Duration::from_millis(spec.timeout_ms);
    let limits = engine.decode_limits();
    let min_interval = Duration::from_secs_f64(1.0 / spec.rate.max(0.001));
    let deadline = (spec.max_duration_ms > 0)
        .then(|| Instant::now() + Duration::from_millis(spec.max_duration_ms));

    let (mut sent, mut refused, mut errors) = (0u64, 0u64, 0u64);
    let mut mined = Mined::default();
    let mut was_cancelled = false;
    let mut last_send = Instant::now() - min_interval;

    let cap = spec.planned() as usize;
    for (seq, pt) in spec.targets.iter().take(cap).enumerate() {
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

        let url = format!("{}{}", spec.base, pt.path);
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
                payloads: vec![Some(pt.path.clone())],
                status,
                length,
                time_ms: None,
                words: None,
                lines: None,
                matches: Vec::new(),
                anomalies: Vec::new(),
                error,
                refused: was_refused,
                extra: Some(json!({
                    "path": pt.path,
                    "note": pt.note,
                    "outcome": outcome,
                })),
                outcome: None,
            });
        };

        let target = match Target::from_url(&url) {
            Ok(t) => t,
            Err(e) => {
                errors += 1;
                result("error", None, None, None, Some(e.message), false);
                continue;
            }
        };
        let raw = raw_get(&url, &target);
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
                    test: Some(format!("version probe: {}", pt.note)),
                    person: None,
                },
            )
            .map_err(|e| tracing::warn!(job = id, "version_probe: flow not stored: {e}"))
            .ok();
        if sent_flow.refusal.is_some() {
            // Out of scope: nothing was sent. Other probes may be in scope.
            refused += 1;
            result("refused", flow_id, None, None, None, true);
            continue;
        }
        sent += 1;
        let (status, _ct, body) = response_parts(&sent_flow.flow, &limits);
        let head = sent_flow
            .flow
            .response
            .as_ref()
            .map(|r| r.head.clone())
            .unwrap_or_default();
        if sent_flow.flow.response.is_none() {
            errors += 1;
            result(
                "error",
                flow_id,
                None,
                None,
                sent_flow.flow.error.clone(),
                false,
            );
            continue;
        }
        if let Some(fid) = flow_id {
            let path = pt.path.split(['?', '#']).next().unwrap_or("/");
            let ff = FindingFlow {
                id: fid,
                scheme: target.scheme,
                host: &target.host,
                port: target.port,
                path,
                started_ms: sent_flow.flow.started_ms,
            };
            engine.fingerprint_response(&ff, &url, status, &head, &body, &mut mined);
        }
        result(
            "sent",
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
        p.summary = Some(json!({
            "host": spec.host,
            "port": spec.port,
            "base": spec.base,
            "probes": spec.planned(),
            "sent": sent,
            "refused": refused,
            "errors": errors,
            "component_findings": mined.issues,
            "new_findings": mined.new_findings,
        }));
    }
    t.finish(&live, was_cancelled, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_built_in_list_is_short_and_absolute() {
        assert!(!PROBES.is_empty());
        assert!(PROBES.len() <= 16);
        for (p, note) in PROBES {
            assert!(p.starts_with('/'), "{p} is not absolute");
            assert!(!note.is_empty());
        }
    }

    #[test]
    fn targets_add_extra_paths_and_dedupe() {
        let r = VersionProbeReq {
            paths: vec!["/VERSION".into(), "info.txt".into(), "/".into()],
            ..Default::default()
        };
        let t = targets_of(&r);
        // The built-ins, plus /VERSION and /info.txt; "/" is already a
        // built-in, so it is not added twice.
        assert_eq!(t.iter().filter(|x| x.path == "/").count(), 1);
        assert!(t.iter().any(|x| x.path == "/VERSION"));
        assert!(t.iter().any(|x| x.path == "/info.txt"));
    }

    #[test]
    fn only_given_skips_the_built_ins() {
        let r = VersionProbeReq {
            paths: vec!["/VERSION".into()],
            only_given: true,
            ..Default::default()
        };
        let t = targets_of(&r);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].path, "/VERSION");
    }

    #[test]
    fn raw_get_targets_the_path_and_host() {
        let t = Target::from_url("https://acme.test:8443/CHANGELOG.txt").unwrap();
        let r = String::from_utf8(raw_get("https://acme.test:8443/CHANGELOG.txt", &t)).unwrap();
        assert!(r.starts_with("GET /CHANGELOG.txt HTTP/1.1\r\nHost: acme.test:8443\r\n"));
        let t = Target::from_url("https://acme.test/").unwrap();
        let r = String::from_utf8(raw_get("https://acme.test/", &t)).unwrap();
        assert!(r.starts_with("GET / HTTP/1.1\r\n"));
    }
}
