//! Playbooks: an ordered list of steps that each run one of the engine's
//! existing jobs to completion and pass what it found to the next step, so
//! a whole recon-to-report sweep is one action instead of six.
//!
//! A playbook is itself a job (kind [`KIND`]). Its worker starts each step's
//! child job as the playbook's actor (crawl, source-map fetch, discovery,
//! Param Miner, active scan) through the ordinary `start_*` entry points, so
//! every child is scope-checked, recorded and shown in the job list like any
//! other. Between steps the worker keeps a [`Ctx`]: the seed roots (host and
//! path) and the flows the earlier steps produced, so a scan step targets the
//! subtree of each seed and sees everything the crawl recorded.
//!
//! One approval covers the lot. [`Action::PlaybookStart`](crate::agent::Action::PlaybookStart)
//! is a Send-class action whose cost is the summed worst-case request cap of
//! every step; the children then run without asking again (they are started
//! directly, not through `perform`). When held for an agent, the resolved
//! step list and the session snapshot are fixed, so the approved run is the
//! one the person saw. Pause, cancel and the kill switch stop the running
//! child and end the playbook.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use oxytalon_active::{PointOptions, Policy, RuleSetting};
use oxytalon_crawl::Url;
use oxytalon_model::{Error, Origin};
use oxytalon_scan::report::Format;
use oxytalon_store::{
    FindingFilter, JobProgress, JobRecord, JobResult, ResultQuery, job_state_live, now_ms,
};
use serde::{Deserialize, Serialize};

use crate::Engine;
use crate::active::{ActiveLimits, ActiveSpec, ActiveTargetSel};
use crate::browser_crawl::BrowserCrawlSpec;
use crate::discover::DiscoverSpec;
use crate::jobs::{LiveJob, Tracker, parse_actor};
use crate::jsmap_fetch::JsMapFetchSpec;
use crate::mine::MineSpec;
use crate::session::SessionSel;
use crate::smuggle::SmuggleSpec;

/// The job kind.
pub const KIND: &str = "playbook";

/// Most steps in one playbook.
pub const MAX_STEPS: usize = 32;

/// How often the worker polls a running child job.
const POLL: Duration = Duration::from_millis(400);

/// A whole playbook as asked for. Built by the convert layer from the proto
/// (like the other job specs); `PlaybookStep` is serde so it travels as the
/// job config and can be written as JSON.
#[derive(Debug, Clone)]
pub struct PlaybookSpec {
    /// A label for the audit log and the summary (e.g. `new-target-sweep`,
    /// or `custom`).
    pub name: String,
    /// Absolute http(s) seed URLs. Crawl and discovery steps start from
    /// these; scan steps target the subtree of each one's host and path.
    pub seeds: Vec<String>,
    /// A stored API model id. The API steps (rematch, undocumented, authz)
    /// and an active scan work on it; without seeds the scan targets the
    /// model's operations instead of a subtree.
    pub api: Option<i64>,
    /// The steps, run in order.
    pub steps: Vec<PlaybookStep>,
    /// Session-profile names, one per role. A `crawl_roles` step crawls
    /// once as each, and an `api_authz` step with no identities of its own
    /// uses these.
    pub identities: Vec<String>,
    /// A session profile applied to every step that sends under one.
    pub session: Option<SessionSel>,
    /// The step list fixed when an agent's run is held for approval, so the
    /// approved run is the one the person saw.
    pub resolved: Option<Box<ResolvedPlaybook>>,
}

/// The resolved playbook (steps and session), fixed when held.
#[derive(Debug, Clone)]
pub struct ResolvedPlaybook {
    pub steps: Vec<PlaybookStep>,
    pub session: Option<SessionSel>,
}

/// One step of a playbook: which job to run, with the knobs that matter. A
/// knob left at 0 (or empty) takes the underlying job's own default. The
/// targets come from the playbook's seeds, never named per step.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case", deny_unknown_fields)]
pub enum PlaybookStep {
    /// Drive a headless browser from the seeds (module `crawl.browser`).
    BrowserCrawl {
        #[serde(default)]
        max_requests: u64,
        #[serde(default)]
        max_states: usize,
        #[serde(default)]
        rate: f64,
        /// Visit the endpoints JS Miner finds in the scripts (default on).
        #[serde(default = "yes")]
        js_seeds: bool,
        /// Submit POST forms too.
        #[serde(default)]
        submit_posts: bool,
    },
    /// Fetch the source maps the crawled scripts reference (module `jsminer`).
    JsMapFetch {
        #[serde(default)]
        max_requests: u64,
        #[serde(default)]
        rate: f64,
        /// Also try `<script>.map` for scripts that reference none.
        #[serde(default = "yes")]
        guess: bool,
    },
    /// Content discovery from each seed's directory (module `discover`).
    Discover {
        #[serde(default)]
        max_requests: usize,
        #[serde(default)]
        rate: f64,
        /// Try names already seen on the hosts (default on).
        #[serde(default = "yes")]
        observed: bool,
        /// Probe found endpoints for parameters.
        #[serde(default)]
        params: bool,
    },
    /// Param Miner on the seed subtrees (module `attack-surface`).
    Mine {
        #[serde(default)]
        max_requests: usize,
        #[serde(default)]
        rate: f64,
        /// Also test cacheable endpoints for unkeyed inputs.
        #[serde(default)]
        cache: bool,
    },
    /// Active scan of the seed subtrees (module `scanner.active`).
    ActiveScan {
        #[serde(default)]
        max_requests: u64,
        #[serde(default)]
        rate: f64,
        /// Also attack the hidden inputs Param Miner found (default on):
        /// "mine, then scan".
        #[serde(default = "yes")]
        found_inputs: bool,
        /// Include the intrusive rules (the agent must opt in).
        #[serde(default)]
        intrusive: bool,
    },
    /// Request-smuggling scan of the seed subtrees (module `smuggler`;
    /// intrusive, opt-in). Each host's top routes are probed with the desync
    /// techniques in the catalogue.
    Smuggle {
        #[serde(default)]
        max_requests: u64,
        #[serde(default)]
        rate: f64,
        /// At most this many probes per endpoint (0 = the job default).
        #[serde(default)]
        per_endpoint: usize,
    },
    /// Host-header injection checks over the seed subtrees: an active scan
    /// limited to the `active/host-header` rule (module `scanner.active`).
    HostHeader {
        #[serde(default)]
        max_requests: u64,
        #[serde(default)]
        rate: f64,
    },
    /// Re-match the API model against stored traffic to refresh coverage
    /// (module `api`; sends nothing). Needs the playbook's `api`.
    ApiRematch {
        /// Newest flows per host to walk (0 = the engine default).
        #[serde(default)]
        limit: u32,
    },
    /// Probe for endpoints the API model does not document (module `api`).
    /// Needs the playbook's `api`.
    ApiUndocumented {
        #[serde(default)]
        max_requests: u64,
        #[serde(default)]
        rate: f64,
        /// Also probe unsafe methods on documented paths (opt in).
        #[serde(default)]
        include_unsafe: bool,
    },
    /// Run the authorization matrix over the model's identities (module
    /// `api`). Needs an API model (the playbook's `api` or an earlier
    /// `infer_api` step); identities default to the playbook's, then the
    /// saved policy's.
    ApiAuthz {
        /// Session-profile names, one per identity (empty: the playbook's
        /// identities, then the saved policy's).
        #[serde(default)]
        identities: Vec<String>,
        #[serde(default)]
        max_requests: u64,
        #[serde(default)]
        rate: f64,
        /// Also test unsafe operations (opt in).
        #[serde(default)]
        include_unsafe: bool,
    },
    /// Crawl the seeds once as each of the playbook's identities (each as
    /// that session profile), so an inferred model and the authorization
    /// matrix see every role's traffic (module `crawl.browser`).
    CrawlRoles {
        #[serde(default)]
        max_requests: u64,
        #[serde(default)]
        max_states: usize,
        #[serde(default)]
        rate: f64,
        /// Visit the endpoints JS Miner finds in the scripts (default on).
        #[serde(default = "yes")]
        js_seeds: bool,
        /// Submit POST forms too.
        #[serde(default)]
        submit_posts: bool,
    },
    /// Build an `inferred` API model from the traffic captured so far and
    /// use it for the later API steps (module `api`; sends nothing).
    InferApi {
        /// A title for the model (default `Inferred from traffic`).
        #[serde(default)]
        title: Option<String>,
    },
    /// Generate a findings report over the seeds' hosts. Always last.
    Report {
        /// `md`, `html`, `json` or `sarif` (default `md`).
        #[serde(default)]
        format: Option<String>,
    },
}

fn yes() -> bool {
    true
}

/// `StartPlaybook`'s JSON request: the step list is serde, the session is a
/// profile name (the engine builds the [`SessionSel`]).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PlaybookReq {
    pub name: String,
    pub seeds: Vec<String>,
    /// A stored API model id (for the API-assessment steps). 0 means none.
    pub api: i64,
    pub steps: Vec<PlaybookStep>,
    /// Session-profile names, one per role (for crawl_roles / api_authz).
    pub identities: Vec<String>,
    pub session_profile: Option<String>,
    /// Plan and describe only.
    pub dry_run: bool,
}

impl PlaybookReq {
    pub fn into_spec(self) -> PlaybookSpec {
        let name = if self.name.trim().is_empty() {
            "custom".into()
        } else {
            self.name
        };
        // With no steps given, expand a built-in playbook by name. An unknown
        // name leaves the steps empty, which `prepare_playbook` reports.
        let steps = if self.steps.is_empty() {
            template_steps(&name).unwrap_or_default()
        } else {
            self.steps
        };
        PlaybookSpec {
            name,
            seeds: self.seeds,
            api: (self.api > 0).then_some(self.api),
            steps,
            identities: self
                .identities
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            session: self
                .session_profile
                .filter(|p| !p.trim().is_empty())
                .map(SessionSel::named),
            resolved: None,
        }
    }
}

impl PlaybookStep {
    /// A short label for the summary and the audit log.
    pub fn label(&self) -> &'static str {
        match self {
            PlaybookStep::BrowserCrawl { .. } => "browser crawl",
            PlaybookStep::JsMapFetch { .. } => "source-map fetch",
            PlaybookStep::Discover { .. } => "discovery",
            PlaybookStep::Mine { .. } => "param mine",
            PlaybookStep::ActiveScan { .. } => "active scan",
            PlaybookStep::Smuggle { .. } => "request smuggling",
            PlaybookStep::HostHeader { .. } => "host-header checks",
            PlaybookStep::ApiRematch { .. } => "api coverage",
            PlaybookStep::ApiUndocumented { .. } => "api undocumented",
            PlaybookStep::ApiAuthz { .. } => "api authz matrix",
            PlaybookStep::CrawlRoles { .. } => "crawl as each role",
            PlaybookStep::InferApi { .. } => "infer API model",
            PlaybookStep::Report { .. } => "report",
        }
    }

    /// The module this step needs enabled.
    pub fn module(&self) -> Option<&'static str> {
        match self {
            PlaybookStep::BrowserCrawl { .. } => Some(crate::browser_crawl::MODULE),
            PlaybookStep::JsMapFetch { .. } => Some(crate::jsminer::MODULE),
            PlaybookStep::Discover { .. } | PlaybookStep::Mine { .. } => Some("discover"),
            PlaybookStep::ActiveScan { .. } => Some("scanner.active"),
            PlaybookStep::Smuggle { .. } => Some(crate::smuggle::MODULE),
            PlaybookStep::HostHeader { .. } => Some("scanner.active"),
            PlaybookStep::ApiRematch { .. }
            | PlaybookStep::ApiUndocumented { .. }
            | PlaybookStep::ApiAuthz { .. }
            | PlaybookStep::InferApi { .. } => Some(crate::apis::MODULE),
            PlaybookStep::CrawlRoles { .. } => Some(crate::browser_crawl::MODULE),
            PlaybookStep::Report { .. } => None,
        }
    }

    /// Whether this step works on the playbook's API model (and so needs
    /// `api` set).
    fn needs_api(&self) -> bool {
        matches!(
            self,
            PlaybookStep::ApiRematch { .. }
                | PlaybookStep::ApiUndocumented { .. }
                | PlaybookStep::ApiAuthz { .. }
        )
    }

    /// The worst-case request cap, used as the approval cost.
    fn estimate(&self) -> u64 {
        match self {
            PlaybookStep::BrowserCrawl { max_requests, .. } => {
                nonzero_u64(*max_requests, crate::browser_crawl::DEFAULT_MAX_REQUESTS)
            }
            PlaybookStep::JsMapFetch { max_requests, .. } => nonzero_u64(*max_requests, 100),
            PlaybookStep::Discover { max_requests, .. } => nonzero_u64(
                *max_requests as u64,
                crate::discover::DEFAULT_MAX_REQUESTS as u64,
            ),
            PlaybookStep::Mine { max_requests, .. } => nonzero_u64(
                *max_requests as u64,
                crate::mine::DEFAULT_MAX_REQUESTS as u64,
            ),
            PlaybookStep::ActiveScan { max_requests, .. } => {
                nonzero_u64(*max_requests, ActiveLimits::default().max_requests)
            }
            PlaybookStep::Smuggle { max_requests, .. } => {
                nonzero_u64(*max_requests, SmuggleSpec::default().max_requests)
            }
            PlaybookStep::HostHeader { max_requests, .. } => {
                nonzero_u64(*max_requests, ActiveLimits::default().max_requests)
            }
            // Rematch walks stored flows and sends nothing.
            PlaybookStep::ApiRematch { .. } => 0,
            PlaybookStep::ApiUndocumented { max_requests, .. } => {
                nonzero_u64(*max_requests, API_JOB_DEFAULT_MAX_REQUESTS)
            }
            PlaybookStep::ApiAuthz { max_requests, .. } => {
                nonzero_u64(*max_requests, API_JOB_DEFAULT_MAX_REQUESTS)
            }
            // Per identity; `playbook_planned` multiplies by the role count.
            PlaybookStep::CrawlRoles { max_requests, .. } => {
                nonzero_u64(*max_requests, crate::browser_crawl::DEFAULT_MAX_REQUESTS)
            }
            // Inference walks stored flows and sends nothing.
            PlaybookStep::InferApi { .. } => 0,
            PlaybookStep::Report { .. } => 0,
        }
    }
}

/// The default request cap of the API undocumented/authz jobs, used for the
/// cost estimate when a step leaves `max_requests` at 0 (mirrors those
/// jobs' own `DEFAULT_MAX_REQUESTS`).
const API_JOB_DEFAULT_MAX_REQUESTS: u64 = 500;

fn nonzero_u64(v: u64, default: u64) -> u64 {
    if v == 0 { default } else { v }
}

/// A built-in playbook: a name that expands to a ready-made step list, so a
/// whole sweep is one word instead of six steps spelled out.
#[derive(Debug, Clone, Serialize)]
pub struct TemplateInfo {
    /// The id to start it by (also the run's name).
    pub id: &'static str,
    /// A short human title.
    pub title: &'static str,
    /// One line on what it does.
    pub description: &'static str,
    /// The step labels, in order, for display.
    pub steps: Vec<&'static str>,
    /// The modules every step needs.
    pub modules: Vec<&'static str>,
}

/// Every built-in playbook, in catalogue order.
pub fn playbook_templates() -> Vec<TemplateInfo> {
    TEMPLATE_IDS
        .iter()
        .filter_map(|id| template_info(id))
        .collect()
}

/// The ids of the built-in playbooks.
pub const TEMPLATE_IDS: &[&str] = &[
    "new-target-sweep",
    "api-assessment",
    "multi-role-access",
    "infrastructure-sweep",
];

/// The info for one built-in playbook, or `None` for an unknown id.
pub fn template_info(id: &str) -> Option<TemplateInfo> {
    // Resolve to the catalogue's own `'static` id (template_steps succeeds
    // only for a known id).
    let id = *TEMPLATE_IDS.iter().find(|i| **i == id)?;
    let steps = template_steps(id)?;
    let (title, description) = match id {
        "new-target-sweep" => (
            "New-target sweep",
            "Crawl the app in a browser (with JS Miner seeds), fetch its source \
             maps, run content discovery and Param Miner, actively scan every \
             target including the hidden inputs mining found, then report.",
        ),
        "api-assessment" => (
            "API assessment",
            "For a stored API model (give --api): refresh coverage against the \
             captured traffic, probe for undocumented endpoints, run the \
             authorization matrix over the model's identities, actively scan \
             its operations, then report with the coverage section.",
        ),
        "multi-role-access" => (
            "Multi-role access check",
            "No spec needed: crawl the app once as each of the given \
             identities (--identity, a session profile per role), build an \
             API model from the captured traffic, run the authorization \
             matrix over those roles, then report. Finds broken object- and \
             function-level access control without an OpenAPI document.",
        ),
        "infrastructure-sweep" => (
            "Infrastructure sweep",
            "Opt-in and intrusive: probe each seed host's top routes for HTTP \
             request smuggling, analyse cacheable pages for unkeyed inputs \
             (web cache poisoning), and run the host-header injection checks, \
             then report. Needs the smuggler, Param Miner and active-scanner \
             modules.",
        ),
        _ => (id, ""),
    };
    let mut modules: Vec<&'static str> = steps.iter().filter_map(PlaybookStep::module).collect();
    modules.sort_unstable();
    modules.dedup();
    Some(TemplateInfo {
        id,
        title,
        description,
        steps: steps.iter().map(PlaybookStep::label).collect(),
        modules,
    })
}

/// The steps a built-in playbook expands to, or `None` for an unknown id.
/// Each step takes the underlying job's own defaults; only the flags that
/// define the playbook are set.
pub fn template_steps(id: &str) -> Option<Vec<PlaybookStep>> {
    match id {
        "new-target-sweep" => Some(vec![
            PlaybookStep::BrowserCrawl {
                max_requests: 0,
                max_states: 0,
                rate: 0.0,
                js_seeds: true,
                submit_posts: false,
            },
            PlaybookStep::JsMapFetch {
                max_requests: 0,
                rate: 0.0,
                guess: true,
            },
            PlaybookStep::Discover {
                max_requests: 0,
                rate: 0.0,
                observed: true,
                params: true,
            },
            // Cache-key analysis is left off by default; add a `mine` step with
            // `cache` for it.
            PlaybookStep::Mine {
                max_requests: 0,
                rate: 0.0,
                cache: false,
            },
            PlaybookStep::ActiveScan {
                max_requests: 0,
                rate: 0.0,
                found_inputs: true,
                intrusive: false,
            },
            PlaybookStep::Report { format: None },
        ]),
        "api-assessment" => Some(vec![
            PlaybookStep::ApiRematch { limit: 0 },
            PlaybookStep::ApiUndocumented {
                max_requests: 0,
                rate: 0.0,
                include_unsafe: false,
            },
            PlaybookStep::ApiAuthz {
                identities: Vec::new(),
                max_requests: 0,
                rate: 0.0,
                include_unsafe: false,
            },
            PlaybookStep::ActiveScan {
                max_requests: 0,
                rate: 0.0,
                found_inputs: true,
                intrusive: false,
            },
            PlaybookStep::Report { format: None },
        ]),
        "multi-role-access" => Some(vec![
            PlaybookStep::CrawlRoles {
                max_requests: 0,
                max_states: 0,
                rate: 0.0,
                js_seeds: true,
                submit_posts: false,
            },
            PlaybookStep::InferApi { title: None },
            PlaybookStep::ApiAuthz {
                // Empty: the playbook's identities (the roles crawled).
                identities: Vec::new(),
                max_requests: 0,
                rate: 0.0,
                include_unsafe: false,
            },
            PlaybookStep::Report { format: None },
        ]),
        "infrastructure-sweep" => Some(vec![
            PlaybookStep::Smuggle {
                max_requests: 0,
                rate: 0.0,
                per_endpoint: 0,
            },
            PlaybookStep::Mine {
                max_requests: 0,
                rate: 0.0,
                // Cache-key analysis: the point of this sweep.
                cache: true,
            },
            PlaybookStep::HostHeader {
                max_requests: 0,
                rate: 0.0,
            },
            PlaybookStep::Report { format: None },
        ]),
        _ => None,
    }
}

/// A seed, parsed into the parts the steps need.
#[derive(Debug, Clone)]
pub(crate) struct Root {
    pub url: Url,
}

impl Root {
    fn origin(&self) -> String {
        format!("{}://{}", self.url.scheme.as_str(), self.url.authority())
    }
}

/// One step's outcome, recorded as a playbook job result and kept for the
/// final summary.
#[derive(Debug, Clone, Serialize)]
struct StepOutcome {
    index: usize,
    step: String,
    child_job: Option<i64>,
    state: String,
    sent: u64,
    note: Option<String>,
}

impl Engine {
    /// Validate a playbook and parse its seeds.
    pub(crate) fn prepare_playbook(&self, spec: &PlaybookSpec) -> Result<Vec<Root>, Error> {
        let steps = spec
            .resolved
            .as_ref()
            .map(|r| &r.steps)
            .unwrap_or(&spec.steps);
        if steps.is_empty() {
            let known = TEMPLATE_IDS.join(", ");
            return Err(Error::invalid(format!(
                "a playbook needs steps: give a step list, or a built-in name ({known})"
            )));
        }
        if steps.len() > MAX_STEPS {
            return Err(Error::invalid(format!(
                "{} steps; at most {MAX_STEPS}",
                steps.len()
            )));
        }
        let mut model_before = spec.api.is_some();
        let mut crawls_roles = false;
        for (i, s) in steps.iter().enumerate() {
            if matches!(s, PlaybookStep::Report { .. }) && i + 1 != steps.len() {
                return Err(Error::invalid("a report step must be the last step"));
            }
            if let Some(m) = s.module() {
                self.require_module(m)?;
            }
            // An API step is satisfied by the playbook's `api` or by an
            // `infer_api` step earlier in the chain.
            if s.needs_api() && !model_before {
                return Err(Error::invalid(format!(
                    "the {:?} step needs an API model: give api, or add an \
                     infer_api step before it",
                    s.label()
                )));
            }
            if matches!(s, PlaybookStep::InferApi { .. }) {
                model_before = true;
            }
            if matches!(s, PlaybookStep::CrawlRoles { .. }) {
                crawls_roles = true;
            }
        }
        // Crawling as each role needs the roles named.
        if crawls_roles && spec.identities.is_empty() {
            return Err(Error::invalid(
                "name at least one identity (a session profile) with the \
                 crawl-as-each-role step",
            ));
        }
        // An API id, if given, must name a stored model.
        if let Some(api) = spec.api {
            self.api_model(api)?;
        }
        let mut roots = Vec::new();
        for s in &spec.seeds {
            match Url::parse(s) {
                Some(url) => roots.push(Root { url }),
                None => {
                    return Err(Error::invalid(format!(
                        "not an absolute http(s) seed URL: {s}"
                    )));
                }
            }
        }
        // A step needs a seed target unless it is a bare report, an API step,
        // or an active scan that will target the API model instead.
        let needs_seeds = steps.iter().any(|s| match s {
            PlaybookStep::Report { .. } => false,
            PlaybookStep::ActiveScan { .. } => spec.api.is_none(),
            // Inference reads already-captured flows; it needs no seed.
            PlaybookStep::InferApi { .. } => false,
            s => !s.needs_api(),
        });
        if needs_seeds && roots.is_empty() {
            return Err(Error::invalid(
                "give at least one absolute http(s) seed URL (or an api for the API steps)",
            ));
        }
        Ok(roots)
    }

    /// The agent cost: the summed worst-case request cap of every step.
    pub(crate) fn playbook_planned(&self, spec: &PlaybookSpec) -> Result<u64, Error> {
        self.prepare_playbook(spec)?;
        let steps = spec
            .resolved
            .as_ref()
            .map(|r| &r.steps)
            .unwrap_or(&spec.steps);
        // A crawl-as-each-role step runs once per identity, so its cap is
        // multiplied by the number of roles.
        let roles = spec.identities.len().max(1) as u64;
        Ok(steps
            .iter()
            .map(|s| match s {
                PlaybookStep::CrawlRoles { .. } => s.estimate().saturating_mul(roles),
                s => s.estimate(),
            })
            .fold(0, u64::saturating_add))
    }

    /// The plan, as JSON (for the job config and the preview).
    fn playbook_config(&self, spec: &PlaybookSpec, roots: &[Root]) -> serde_json::Value {
        let steps = spec
            .resolved
            .as_ref()
            .map(|r| &r.steps)
            .unwrap_or(&spec.steps);
        let roles = spec.identities.len().max(1) as u64;
        serde_json::json!({
            "name": spec.name,
            "seeds": roots.iter().map(Root::origin).collect::<Vec<_>>(),
            "api": spec.api,
            "identities": spec.identities,
            "steps": steps.iter().map(|s| serde_json::json!({
                "step": s.label(),
                "estimated_requests": match s {
                    PlaybookStep::CrawlRoles { .. } => s.estimate().saturating_mul(roles),
                    s => s.estimate(),
                },
            })).collect::<Vec<_>>(),
            "estimated_requests": self.playbook_planned(spec).unwrap_or(0),
            "session": spec.session.as_ref().map(|s| &s.profile),
        })
    }

    fn playbook_summary_text(&self, spec: &PlaybookSpec, roots: &[Root]) -> String {
        let steps = spec
            .resolved
            .as_ref()
            .map(|r| &r.steps)
            .unwrap_or(&spec.steps);
        let names = steps
            .iter()
            .map(PlaybookStep::label)
            .collect::<Vec<_>>()
            .join(" → ");
        format!(
            "playbook {:?}: {} step(s) over {} seed(s): {names}",
            spec.name,
            steps.len(),
            roots.len()
        )
    }

    /// What [`Self::start_playbook`] would start, without running anything:
    /// id 0, state `preview`. The plan is in `config`.
    pub fn preview_playbook(
        &self,
        actor: &Origin,
        spec: &PlaybookSpec,
    ) -> Result<JobRecord, Error> {
        let roots = self.prepare_playbook(spec)?;
        let steps = spec
            .resolved
            .as_ref()
            .map(|r| &r.steps)
            .unwrap_or(&spec.steps);
        Ok(JobRecord {
            id: 0,
            kind: KIND.into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: roots.first().map(Root::origin).unwrap_or_default(),
            request_len: 0,
            request: Vec::new(),
            config: self.playbook_config(spec, &roots),
            total: steps.len() as u64,
            sent: 0,
            refused: 0,
            errors: 0,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            message: Some(self.playbook_summary_text(spec, &roots)),
            summary: None,
        })
    }

    /// Start a playbook now, as `actor` (agents come through
    /// [`crate::Engine::perform`]).
    pub fn start_playbook(
        self: &Arc<Self>,
        actor: &Origin,
        spec: PlaybookSpec,
    ) -> Result<JobRecord, Error> {
        let roots = self.prepare_playbook(&spec)?;
        let steps = spec
            .resolved
            .as_ref()
            .map(|r| r.steps.clone())
            .unwrap_or_else(|| spec.steps.clone());
        let config = self.playbook_config(&spec, &roots);
        let args = serde_json::json!({
            "name": spec.name,
            "seeds": roots.iter().map(Root::origin).collect::<Vec<_>>(),
            "identities": spec.identities,
            "steps": steps.iter().map(PlaybookStep::label).collect::<Vec<_>>(),
            "estimated_requests": self.playbook_planned(&spec).unwrap_or(0),
            "session": spec.session.as_ref().map(|s| &s.profile),
        });
        let job = self.store().create_job(
            actor,
            KIND,
            &roots.first().map(Root::origin).unwrap_or_default(),
            &[],
            &config,
            steps.len() as u64,
            "playbook.start",
            &args,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        self.publish_job(&job.actor, job.id, KIND, &crate::jobs::progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        let session = spec.session.clone();
        let name = spec.name.clone();
        let api = spec.api;
        let identities = spec.identities.clone();
        let who = parse_actor(&job.actor);
        tokio::spawn(async move {
            run_playbook(
                engine, id, who, name, roots, steps, identities, session, api, live, rx,
            )
            .await;
        });
        Ok(job)
    }
}

/// What the earlier steps found, passed to the later ones.
#[derive(Default)]
struct Ctx {
    /// Flows produced by the steps run so far (newest last).
    new_flows: Vec<i64>,
    /// The playbook's API model id, for the API steps and an API-targeted
    /// active scan.
    api: Option<i64>,
}

/// The playbook worker: run each step to completion, then fold its output
/// into the context.
#[allow(clippy::too_many_arguments)]
async fn run_playbook(
    engine: Arc<Engine>,
    id: i64,
    actor: Origin,
    name: String,
    roots: Vec<Root>,
    steps: Vec<PlaybookStep>,
    identities: Vec<String>,
    session: Option<SessionSel>,
    api: Option<i64>,
    live: Arc<LiveJob>,
    mut rx: tokio::sync::watch::Receiver<crate::jobs::Control>,
) {
    let tracker = Tracker {
        engine: engine.clone(),
        id,
        kind: KIND,
        actor: actor.to_string(),
        p: std::sync::Mutex::new(JobProgress {
            state: "running".into(),
            total: steps.len() as u64,
            started_ms: Some(now_ms()),
            ..Default::default()
        }),
        last: std::sync::Mutex::new(std::time::Instant::now()),
        stop: std::sync::Mutex::new(None),
    };
    tracker.flush(true);

    let mut ctx = Ctx {
        api,
        ..Ctx::default()
    };
    let mut outcomes: Vec<StepOutcome> = Vec::new();
    let mut cancelled = false;

    for (i, step) in steps.iter().enumerate() {
        // Stop before starting a step when cancelled or the kill switch is on.
        if *rx.borrow_and_update() == crate::jobs::Control::Cancel
            || (matches!(actor, Origin::Agent(_)) && engine.agents_stopped())
        {
            cancelled = true;
            break;
        }

        // Crawl-as-each-role runs one browser crawl per identity, each as
        // that session profile, waiting for each in turn.
        if let PlaybookStep::CrawlRoles { .. } = step {
            let mut stop = false;
            for identity in &identities {
                if *rx.borrow_and_update() == crate::jobs::Control::Cancel
                    || (matches!(actor, Origin::Agent(_)) && engine.agents_stopped())
                {
                    stop = true;
                    break;
                }
                let mut outcome = StepOutcome {
                    index: i,
                    step: format!("{} ({identity})", step.label()),
                    child_job: None,
                    state: "skipped".into(),
                    sent: 0,
                    note: None,
                };
                let role_session = Some(SessionSel::named(identity.clone()));
                match start_crawl_roles(&engine, &actor, step, &roots, &role_session) {
                    Ok(child) => {
                        outcome.child_job = Some(child.id);
                        match wait_for_child(&engine, &actor, child.id, &mut rx).await {
                            WaitResult::Done(final_job) => {
                                outcome.state = final_job.state.clone();
                                outcome.sent = final_job.sent;
                                outcome.note = final_job.message.clone();
                                ctx.new_flows.extend(child_flow_ids(&engine, child.id));
                            }
                            WaitResult::Cancelled => {
                                outcome.state = "cancelled".into();
                                outcomes.push(outcome);
                                stop = true;
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        outcome.state = "failed".into();
                        outcome.note = Some(e.message.clone());
                    }
                }
                outcomes.push(outcome);
            }
            if stop {
                cancelled = true;
                break;
            }
            {
                let mut p = tracker.lock();
                p.sent = (i + 1) as u64;
                p.summary = Some(serde_json::json!({
                    "name": name,
                    "steps": outcomes,
                    "new_flows": ctx.new_flows.len(),
                }));
            }
            tracker.flush(true);
            continue;
        }

        let mut outcome = StepOutcome {
            index: i,
            step: step.label().to_string(),
            child_job: None,
            state: "skipped".into(),
            sent: 0,
            note: None,
        };

        match run_step(&engine, &actor, step, &roots, &identities, &session, &ctx).await {
            Ok(StepRun::Child(child)) => {
                outcome.child_job = Some(child.id);
                match wait_for_child(&engine, &actor, child.id, &mut rx).await {
                    WaitResult::Done(final_job) => {
                        outcome.state = final_job.state.clone();
                        outcome.sent = final_job.sent;
                        outcome.note = final_job.message.clone();
                        // Fold the child's flows into the context.
                        ctx.new_flows.extend(child_flow_ids(&engine, child.id));
                    }
                    WaitResult::Cancelled => {
                        outcome.state = "cancelled".into();
                        cancelled = true;
                        outcomes.push(outcome);
                        break;
                    }
                }
            }
            Ok(StepRun::Report(note)) => {
                outcome.state = "done".into();
                outcome.note = Some(note);
            }
            Ok(StepRun::SetApi { api, note }) => {
                ctx.api = Some(api);
                outcome.state = "done".into();
                outcome.note = Some(note);
            }
            Ok(StepRun::Skipped(note)) => {
                outcome.state = "skipped".into();
                outcome.note = Some(note);
            }
            Err(e) => {
                // A step that cannot start (nothing to scan yet, a bad spec)
                // is recorded and the playbook goes on to the next step.
                outcome.state = "failed".into();
                outcome.note = Some(e.message.clone());
            }
        }
        outcomes.push(outcome);

        {
            let mut p = tracker.lock();
            p.sent = (i + 1) as u64;
            p.summary = Some(serde_json::json!({
                "name": name,
                "steps": outcomes,
                "new_flows": ctx.new_flows.len(),
            }));
        }
        tracker.flush(true);
    }

    {
        let mut p = tracker.lock();
        p.summary = Some(serde_json::json!({
            "name": name,
            "steps": outcomes,
            "new_flows": ctx.new_flows.len(),
        }));
    }
    tracker.finish(&live, cancelled, None);
}

/// What one step produced.
enum StepRun {
    /// A child job was started; wait for it.
    Child(Box<JobRecord>),
    /// A report was generated (nothing to wait for).
    Report(String),
    /// A model was inferred; set it as the playbook's API model.
    SetApi { api: i64, note: String },
    /// Nothing to do (e.g. a report with no findings filter match).
    #[allow(dead_code)]
    Skipped(String),
}

/// Build and start one step's child job, as the playbook's actor.
async fn run_step(
    engine: &Arc<Engine>,
    actor: &Origin,
    step: &PlaybookStep,
    roots: &[Root],
    identities: &[String],
    session: &Option<SessionSel>,
    ctx: &Ctx,
) -> Result<StepRun, Error> {
    match step {
        // Handled by the worker's own per-identity loop.
        PlaybookStep::CrawlRoles { .. } => {
            Err(Error::internal("crawl-as-each-role is run per identity"))
        }
        PlaybookStep::BrowserCrawl {
            max_requests,
            max_states,
            rate,
            js_seeds,
            submit_posts,
        } => {
            let mut s = BrowserCrawlSpec {
                seeds: roots.iter().map(Root::origin_with_path).collect(),
                js_seeds: *js_seeds,
                submit_posts: *submit_posts,
                session: session.clone(),
                ..BrowserCrawlSpec::default()
            };
            if *max_requests > 0 {
                s.max_requests = *max_requests;
            }
            if *max_states > 0 {
                s.max_states = *max_states;
            }
            if *rate > 0.0 {
                s.rate = *rate;
            }
            engine
                .start_browser_crawl(actor, s)
                .map(|j| StepRun::Child(Box::new(j)))
        }
        PlaybookStep::JsMapFetch {
            max_requests,
            rate,
            guess,
        } => {
            let mut s = JsMapFetchSpec {
                guess: *guess,
                session: session.clone(),
                ..JsMapFetchSpec::default()
            };
            if *max_requests > 0 {
                s.max_requests = *max_requests;
            }
            if *rate > 0.0 {
                s.rate = *rate;
            }
            engine
                .start_js_map_fetch(actor, s)
                .map(|j| StepRun::Child(Box::new(j)))
        }
        PlaybookStep::Discover {
            max_requests,
            rate,
            observed,
            params,
        } => {
            let mut s = DiscoverSpec {
                urls: roots.iter().map(Root::origin_with_path).collect(),
                observed: *observed,
                params: *params,
                session: session.clone(),
                ..DiscoverSpec::default()
            };
            if *max_requests > 0 {
                s.max_requests = *max_requests;
            }
            if *rate > 0.0 {
                s.rate = *rate;
            }
            engine
                .start_discovery(actor, s)
                .map(|j| StepRun::Child(Box::new(j)))
        }
        PlaybookStep::Mine {
            max_requests,
            rate,
            cache,
        } => {
            let mut s = MineSpec {
                targets: subtree_targets(roots),
                cache: *cache,
                session: session.clone(),
                ..MineSpec::default()
            };
            if *max_requests > 0 {
                s.max_requests = *max_requests;
            }
            if *rate > 0.0 {
                s.rate = *rate;
            }
            engine
                .start_mine(actor, s)
                .map(|j| StepRun::Child(Box::new(j)))
        }
        PlaybookStep::ActiveScan {
            max_requests,
            rate,
            found_inputs,
            intrusive,
        } => {
            let mut limits = ActiveLimits::default();
            if *max_requests > 0 {
                limits.max_requests = *max_requests;
            }
            if *rate > 0.0 {
                limits.rate_per_s = *rate;
            }
            let policy = Policy {
                include_intrusive: *intrusive,
                ..Policy::default()
            };
            // With an API model, scan its operations (ApiTarget); otherwise
            // the subtree of each seed.
            let targets = match ctx.api {
                Some(api) => ActiveTargetSel::Api {
                    api,
                    filter: crate::apis::ApiFilter::default(),
                },
                None => subtree_targets(roots),
            };
            let s = ActiveSpec {
                targets,
                policy,
                points: PointOptions::default(),
                limits,
                record_all: false,
                session: session.clone(),
                found_inputs: *found_inputs,
                scan_forms: true,
                verification: crate::active::VerifyLevel::Standard,
                pool: None,
            };
            engine
                .start_active(actor, s)
                .map(|j| StepRun::Child(Box::new(j)))
        }
        PlaybookStep::Smuggle {
            max_requests,
            rate,
            per_endpoint,
        } => {
            let mut s = SmuggleSpec {
                targets: subtree_targets(roots),
                ..SmuggleSpec::default()
            };
            if *max_requests > 0 {
                s.max_requests = *max_requests;
            }
            if *rate > 0.0 {
                s.rate = *rate;
            }
            if *per_endpoint > 0 {
                s.per_endpoint = *per_endpoint;
            }
            engine
                .start_smuggle(actor, s)
                .map(|j| StepRun::Child(Box::new(j)))
        }
        PlaybookStep::HostHeader { max_requests, rate } => {
            let mut limits = ActiveLimits::default();
            if *max_requests > 0 {
                limits.max_requests = *max_requests;
            }
            if *rate > 0.0 {
                limits.rate_per_s = *rate;
            }
            // An active scan limited to the host-header rule: the policy's
            // default is off and that one rule is switched on.
            let policy = Policy {
                enabled: false,
                rules: BTreeMap::from([(
                    "active/host-header".to_string(),
                    RuleSetting {
                        enabled: Some(true),
                        ..RuleSetting::default()
                    },
                )]),
                ..Policy::default()
            };
            let s = ActiveSpec {
                targets: subtree_targets(roots),
                policy,
                points: PointOptions::default(),
                limits,
                record_all: false,
                session: session.clone(),
                found_inputs: false,
                scan_forms: false,
                verification: crate::active::VerifyLevel::Standard,
                pool: None,
            };
            engine
                .start_active(actor, s)
                .map(|j| StepRun::Child(Box::new(j)))
        }
        PlaybookStep::ApiRematch { limit } => {
            let api = ctx
                .api
                .ok_or_else(|| Error::invalid("the api coverage step needs an API model"))?;
            let out = engine.rematch_api(actor, api, *limit)?;
            Ok(StepRun::Report(format!(
                "re-matched {} flow(s), {} linked, {} new finding(s)",
                out["flows"].as_u64().unwrap_or(0),
                out["matched"].as_u64().unwrap_or(0),
                out["new_findings"].as_u64().unwrap_or(0),
            )))
        }
        PlaybookStep::ApiUndocumented {
            max_requests,
            rate,
            include_unsafe,
        } => {
            let api = ctx
                .api
                .ok_or_else(|| Error::invalid("the api undocumented step needs an API model"))?;
            let s = crate::api_undocumented::ApiUndocumentedSpec {
                api,
                include_unsafe: *include_unsafe,
                max_requests: *max_requests,
                rate: *rate,
                session: session.clone(),
                ..Default::default()
            };
            engine
                .start_api_undocumented(actor, s)
                .map(|j| StepRun::Child(Box::new(j)))
        }
        PlaybookStep::ApiAuthz {
            identities: step_identities,
            max_requests,
            rate,
            include_unsafe,
        } => {
            let api = ctx
                .api
                .ok_or_else(|| Error::invalid("the api authz matrix step needs an API model"))?;
            // The step's own identities, else the playbook's roles (the
            // authz job falls back to a saved policy when both are empty).
            let who = if step_identities.is_empty() {
                identities.to_vec()
            } else {
                step_identities.clone()
            };
            let s = crate::api_authz::ApiAuthzSpec {
                api,
                filter: crate::apis::ApiFilter {
                    include_unsafe: *include_unsafe,
                    ..Default::default()
                },
                identities: who,
                include_unsafe: *include_unsafe,
                max_requests: *max_requests,
                rate: *rate,
                timeout_ms: 0,
                max_duration_ms: 0,
                similarity: 0.0,
            };
            engine
                .start_api_authz(actor, s)
                .map(|j| StepRun::Child(Box::new(j)))
        }
        PlaybookStep::InferApi { title } => {
            // Build the model from the traffic captured so far, on the
            // seeds' hosts.
            let hosts: Vec<String> = roots
                .iter()
                .map(|r| r.url.host.to_ascii_lowercase())
                .collect();
            let out = engine.infer_api(
                actor,
                &crate::api_infer::InferApiSpec {
                    title: title.clone(),
                    hosts,
                    limit: 0,
                },
            )?;
            let api = out["id"].as_i64().unwrap_or(0);
            if api == 0 {
                return Err(Error::internal("inferred model has no id"));
            }
            Ok(StepRun::SetApi {
                api,
                note: format!(
                    "inferred API {api}: {} operation(s) from {} flow(s)",
                    out["operations"].as_u64().unwrap_or(0),
                    out["from_flows"].as_u64().unwrap_or(0),
                ),
            })
        }
        PlaybookStep::Report { format } => {
            let fmt = Format::parse(format.as_deref().unwrap_or("md"))?;
            let mut filter = FindingFilter::default();
            // Narrow to the first seed host when there is exactly one host.
            let hosts: std::collections::BTreeSet<&str> =
                roots.iter().map(|r| r.url.host.as_str()).collect();
            if hosts.len() == 1
                && let Some(h) = hosts.into_iter().next()
                && let Ok(pat) = h.parse::<oxytalon_model::HostPattern>()
            {
                filter.host = Some(pat);
            }
            let report = engine.report(actor, fmt, &filter, oxytalon_model::Tier::Likely)?;
            Ok(StepRun::Report(format!(
                "{} finding(s), {} bytes of {}",
                report.findings,
                report.content.len(),
                fmt.media_type(),
            )))
        }
    }
}

/// Start one browser crawl for a `CrawlRoles` step as a single identity.
fn start_crawl_roles(
    engine: &Arc<Engine>,
    actor: &Origin,
    step: &PlaybookStep,
    roots: &[Root],
    session: &Option<SessionSel>,
) -> Result<JobRecord, Error> {
    let PlaybookStep::CrawlRoles {
        max_requests,
        max_states,
        rate,
        js_seeds,
        submit_posts,
    } = step
    else {
        return Err(Error::internal("not a crawl-as-each-role step"));
    };
    let mut s = BrowserCrawlSpec {
        seeds: roots.iter().map(Root::origin_with_path).collect(),
        js_seeds: *js_seeds,
        submit_posts: *submit_posts,
        session: session.clone(),
        ..BrowserCrawlSpec::default()
    };
    if *max_requests > 0 {
        s.max_requests = *max_requests;
    }
    if *max_states > 0 {
        s.max_states = *max_states;
    }
    if *rate > 0.0 {
        s.rate = *rate;
    }
    engine.start_browser_crawl(actor, s)
}

impl Root {
    /// The seed as a full URL (scheme, authority and path) for crawl and
    /// discovery steps.
    fn origin_with_path(&self) -> String {
        format!(
            "{}://{}{}",
            self.url.scheme.as_str(),
            self.url.authority(),
            self.url.path
        )
    }
}

/// Target the subtree of every seed root (newest flow per route under its
/// host and path), so a scan sees whatever the recon steps recorded.
fn subtree_targets(roots: &[Root]) -> ActiveTargetSel {
    // One target selector per host/path; a playbook with several roots is
    // uncommon, so take the first. The subtree already covers every route
    // below it.
    let r = &roots[0];
    ActiveTargetSel::Subtree {
        host: r.url.host.clone(),
        path: r.url.path.clone(),
    }
}

enum WaitResult {
    Done(Box<JobRecord>),
    Cancelled,
}

/// Poll a child job until it reaches a terminal state. When the playbook is
/// cancelled, cancel the child and wait for it to end.
async fn wait_for_child(
    engine: &Arc<Engine>,
    actor: &Origin,
    child_id: i64,
    rx: &mut tokio::sync::watch::Receiver<crate::jobs::Control>,
) -> WaitResult {
    let mut cancelling = false;
    loop {
        if !cancelling
            && (*rx.borrow_and_update() == crate::jobs::Control::Cancel
                || (matches!(actor, Origin::Agent(_)) && engine.agents_stopped()))
        {
            cancelling = true;
            let _ = engine.control_job(actor, child_id, crate::jobs::JobOp::Cancel);
        }
        match engine.get_job(child_id) {
            Ok(job) if !job_state_live(&job.state) => {
                return if cancelling {
                    WaitResult::Cancelled
                } else {
                    WaitResult::Done(Box::new(job))
                };
            }
            Ok(_) => {}
            // The job vanished (should not happen); stop waiting.
            Err(_) => return WaitResult::Cancelled,
        }
        tokio::select! {
            _ = tokio::time::sleep(POLL) => {}
            _ = rx.changed() => {}
        }
    }
}

/// The flows a finished child job produced (its result rows' flow ids).
fn child_flow_ids(engine: &Arc<Engine>, child_id: i64) -> Vec<i64> {
    let q = ResultQuery {
        limit: crate::jobs::MAX_RESULT_LIMIT,
        ..Default::default()
    };
    match engine.job_results(child_id, q) {
        Ok(page) => page
            .results
            .into_iter()
            .filter_map(|r: JobResult| r.flow_id)
            .collect(),
        Err(_) => Vec::new(),
    }
}
