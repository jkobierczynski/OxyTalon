//! Template scans: Nuclei-format HTTP templates (`oxytalon-checks`) run as a
//! job of kind `template_scan` against in-scope targets.
//!
//! Templates come from directories on the daemon's machine: the ones a scan
//! names, the project's default list (setting `templates.dirs`) and
//! `<project>/checks/` when it exists. Agents name no directories per call;
//! they set the project's list through [`Engine::perform`]
//! (`Action::TemplateDirsSet`, class Change: under policy `ask` a person
//! approves the paths). Nothing is downloaded. Loading
//! skips templates outside the supported subset with a reason; the filter
//! leaves out the default-excluded tags unless the person opts in.
//!
//! Every request a template makes goes through `oxytalon_replay::send` with
//! the engine's connector, like a fuzz job's: scope is checked on the
//! resolved address, a refused request is counted and never sent, and a
//! redirect is just another request (one that leaves scope is refused, so the
//! chain ends there). Sent requests are recorded as flows with the job's
//! actor as origin and listed as job results. Matches become findings with
//! source `template`, de-duplicated like the passive ones, with secrets in
//! their evidence redacted.
//!
//! Agents start scans through [`Engine::perform`]: the approval shows the
//! targets, the filter (opt-ins called out), the template count and the
//! request estimate, and the budget counts the estimate.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_checks::run::{Match, Request, Response, SendError, Target, Transport};
use oxytalon_checks::{Filter, Loaded, Template};
use oxytalon_model::{
    Confidence, Dedup, EVIDENCE_MAX, Error, ErrorCode, Evidence, HttpVersion, Issue, Location,
    Origin, Scheme, Severity, Taxonomy, clip,
};
use oxytalon_replay::SendOptions;
use oxytalon_store::{FindingFlow, JobProgress, JobRecord, SessionTarget, VerifyOutcome, now_ms};
use serde::Serialize;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::active::VerifyLevel;
use crate::jobs::{
    Control, LiveJob, StopOn, Tracker, account, cancelled, empty_result, progress_of, record,
    runnable, sha256_hex,
};
use crate::replay::target_of;
use crate::scan_front::{Front, Judged, Line};
use crate::scan_waf::{Tally, WafState};
use crate::{Engine, EventKind};

pub use oxytalon_checks::{
    Classification as TemplateClassification, DEFAULT_EXCLUDED_TAGS, Filter as TemplateFilter,
    Severity as TemplateSeverity, split_list,
};

/// Project-local templates: `<project>/checks/`.
pub const PROJECT_CHECKS_DIR: &str = "checks";
/// Project setting: default template directories (a JSON list of paths).
pub const SETTING_DIRS: &str = "templates.dirs";
/// Requests per host in flight at once, by default.
pub const DEFAULT_PER_HOST: u32 = 4;
/// Timeout per request, by default (Nuclei's).
pub const DEFAULT_TEMPLATE_TIMEOUT_MS: u64 = 10_000;
/// Targets per scan, at most.
pub const MAX_TARGETS: usize = 1000;
/// Origins taken from the site map, at most.
pub const SITEMAP_TARGETS_MAX: usize = 200;
/// Flows looked at for site map origins.
const SITEMAP_WINDOW: usize = 100_000;
/// Matches kept in a job's summary.
pub const MATCHES_KEPT: usize = 500;
/// Template directories per scan or setting, at most.
pub const MAX_DIRS: usize = 32;
/// Templates and errors returned by a listing or check, at most.
pub const MAX_LISTED: usize = 5000;
const MAX_ERRORS_LISTED: usize = 200;

/// Where a scan runs.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct TemplateTargets {
    /// Base URLs (`https://app.test/`, `http://10.0.0.5:8080/admin`).
    pub urls: Vec<String>,
    /// Also every origin with answered flows in the site map.
    pub from_sitemap: bool,
    /// With `from_sitemap`: only these hosts (`example.com`, `*.example.com`).
    pub hosts: Vec<String>,
    /// Also the base URLs of a stored API model's servers (module `api`).
    pub api: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TemplateLimits {
    /// Requests in flight at once.
    pub concurrency: u32,
    pub rate_per_s: f64,
    /// Requests in flight per host at once.
    pub per_host: u32,
    /// The hard cap on requests (redirects included).
    pub max_requests: u64,
    pub timeout_ms: u64,
}

impl Default for TemplateLimits {
    fn default() -> Self {
        Self {
            concurrency: crate::jobs::DEFAULT_CONCURRENCY,
            rate_per_s: crate::jobs::DEFAULT_RATE,
            per_host: DEFAULT_PER_HOST,
            max_requests: crate::jobs::DEFAULT_MAX_REQUESTS,
            timeout_ms: DEFAULT_TEMPLATE_TIMEOUT_MS,
        }
    }
}

impl TemplateLimits {
    fn validate(&self) -> Result<(), Error> {
        crate::jobs::JobLimits {
            concurrency: self.concurrency,
            rate_per_s: self.rate_per_s,
            max_requests: self.max_requests,
            timeout_ms: self.timeout_ms,
            stop: StopOn::default(),
            ..Default::default()
        }
        .validate()?;
        if self.per_host == 0 || self.per_host > crate::jobs::MAX_CONCURRENCY {
            return Err(Error::invalid(format!(
                "per_host must be 1 to {}",
                crate::jobs::MAX_CONCURRENCY
            )));
        }
        Ok(())
    }
}

/// A template scan, as asked for.
#[derive(Debug, Clone, Default)]
pub struct TemplateScanSpec {
    /// Template directories or files besides the project's defaults.
    pub dirs: Vec<PathBuf>,
    pub filter: Filter,
    pub targets: TemplateTargets,
    pub limits: TemplateLimits,
    /// Already planned: what an approval holds, so the approved scan runs
    /// exactly the templates and targets the person saw.
    pub resolved: Option<Arc<TemplatePlan>>,
    /// Which matches are verified: run the template again, then once more
    /// below a path that does not exist (a not-found control). `standard`
    /// (the default) verifies Medium severity and up, `thorough` every
    /// match, `off` none. At most a fifth (thorough: half) of the request
    /// cap goes to it.
    pub verification: VerifyLevel,
    /// A resource pool to draw concurrency and rate from, shared with every
    /// other job on it; `None` uses the scan's own `limits`.
    pub pool: Option<String>,
    /// When set, every template request goes through this session profile
    /// (its cookie jar, injection rules and credential, and its due macros),
    /// so templates run authenticated.
    pub session: Option<crate::session::SessionSel>,
}

/// What a scan will run.
#[derive(Debug, Clone, Serialize)]
pub struct TemplatePlan {
    pub dirs: Vec<PathBuf>,
    #[serde(skip)]
    pub templates: Vec<Arc<Template>>,
    pub targets: Vec<String>,
    #[serde(skip)]
    pub(crate) parsed_targets: Vec<Target>,
    /// Templates that loaded.
    pub loaded: usize,
    /// Templates the filter leaves out, by reason.
    pub filtered: Vec<(String, usize)>,
    /// Templates outside the supported subset, by reason.
    pub skipped: Vec<(String, usize)>,
    /// Files that are not usable templates.
    pub errors: usize,
    /// Requests the templates make against the targets, before redirects.
    pub estimate: u64,
    /// `estimate` capped by `max_requests`.
    pub planned: u64,
    /// Default-excluded tags opted in to.
    pub opted_in: Vec<String>,
    pub filter: Filter,
    pub limits: TemplateLimits,
    pub verification: VerifyLevel,
    /// Requests set aside to verify matches, on top of `planned`: within
    /// `max_requests`, so the scan never sends more than an approval's cost.
    pub verify_budget: u64,
    /// The resource pool the scan draws its concurrency and rate from, shared
    /// with every other job on it; `None` uses the scan's own `limits`.
    pub pool: Option<String>,
}

impl TemplatePlan {
    /// Every request the scan may send: the plan plus verification.
    pub fn cost(&self) -> u64 {
        self.planned.saturating_add(self.verify_budget)
    }

    pub fn template_count(&self) -> usize {
        self.templates.len()
    }

    fn severities(&self) -> Vec<(String, usize)> {
        oxytalon_checks::count_reasons(self.templates.iter().map(|t| t.severity.as_str()))
    }

    /// The configuration as stored with the job and shown in approvals.
    pub fn config(&self) -> serde_json::Value {
        let skipped_total: usize = self.skipped.iter().map(|(_, n)| n).sum();
        let filtered_total: usize = self.filtered.iter().map(|(_, n)| n).sum();
        serde_json::json!({
            "dirs": self.dirs,
            "templates": self.templates.len(),
            "template_ids": self.templates.iter().take(200).map(|t| &t.id).collect::<Vec<_>>(),
            "severities": self.severities(),
            "targets": self.targets.iter().take(50).collect::<Vec<_>>(),
            "target_count": self.targets.len(),
            "loaded": self.loaded,
            "filtered": filtered_total,
            "filtered_by": self.filtered.iter().take(20).collect::<Vec<_>>(),
            "skipped": skipped_total,
            "skipped_by": self.skipped.iter().take(30).collect::<Vec<_>>(),
            "errors": self.errors,
            "estimate": self.estimate,
            "planned": self.planned,
            "capped": self.estimate > self.planned,
            "opted_in": self.opted_in,
            "filter": self.filter,
            "limits": self.limits,
            "verification": self.verification.as_str(),
            "verify_budget": self.verify_budget,
            "pool": self.pool,
        })
    }

    /// One line for approvals and logs.
    pub fn summary(&self) -> String {
        let targets = match self.targets.as_slice() {
            [] => "no targets".to_string(),
            [one] => one.clone(),
            [first, rest @ ..] => format!("{first} and {} more", rest.len()),
        };
        let skipped: usize = self.skipped.iter().map(|(_, n)| n).sum();
        // Opt-ins first: approvals clip long summaries.
        let mut s = if self.opted_in.is_empty() {
            String::new()
        } else {
            format!(
                "OPT-IN to default-excluded tags ({}); ",
                self.opted_in.join(", ")
            )
        };
        s.push_str(&format!(
            "template scan of {targets}: {} template(s) ({} loaded, {skipped} skipped as unsupported), about {} request(s){}; {} concurrent, {} per host, {}/s",
            self.templates.len(),
            self.loaded,
            self.planned,
            if self.estimate > self.planned {
                format!(" (capped from {})", self.estimate)
            } else {
                String::new()
            },
            self.limits.concurrency,
            self.limits.per_host,
            self.limits.rate_per_s,
        ));
        if self.verification != VerifyLevel::Off {
            s.push_str(&format!(
                "; matches verified ({}: run again and against a not-found path, up to {} more request(s))",
                self.verification.as_str(),
                self.verify_budget
            ));
        }
        s
    }
}

/// Requests set aside to verify matches: the level's share of
/// `max_requests`, at most two more runs of every template on every target,
/// and never past `max_requests` together with the plan.
fn template_verify_budget(spec: &TemplateScanSpec, estimate: u64) -> u64 {
    let max = spec.limits.max_requests;
    crate::active::verify_budget(spec.verification, max)
        .min(estimate.saturating_mul(2))
        .min(max.saturating_sub(estimate.min(max)))
}

/// What `templates check` reports.
#[derive(Debug, Clone, Serialize)]
pub struct TemplateCheck {
    pub paths: Vec<PathBuf>,
    pub files: usize,
    pub loaded: usize,
    pub skipped: Vec<(String, usize)>,
    pub errors: Vec<oxytalon_checks::LoadError>,
    pub error_count: usize,
    pub truncated: bool,
}

/// A loaded template, as listed.
#[derive(Debug, Clone, Serialize)]
pub struct TemplateView {
    pub id: String,
    pub name: String,
    pub severity: String,
    pub authors: Vec<String>,
    pub tags: Vec<String>,
    pub description: String,
    pub references: Vec<String>,
    pub classification: TemplateClassification,
    pub file: PathBuf,
    pub requests: u64,
    pub methods: Vec<String>,
}

impl From<&Template> for TemplateView {
    fn from(t: &Template) -> Self {
        TemplateView {
            id: t.id.clone(),
            name: t.name.clone(),
            severity: t.severity.as_str().to_string(),
            authors: t.authors.clone(),
            tags: t.tags.clone(),
            description: t.description.clone(),
            references: t.references.clone(),
            classification: t.classification.clone(),
            file: t.file.clone(),
            requests: t.requests,
            methods: t.methods.clone(),
        }
    }
}

/// What `templates list` returns.
#[derive(Debug, Clone, Serialize)]
pub struct TemplateListing {
    pub dirs: Vec<PathBuf>,
    pub templates: Vec<TemplateView>,
    /// Templates that pass the filter (`templates` may be cut at the limit).
    pub total: usize,
    pub loaded: usize,
    pub filtered: Vec<(String, usize)>,
    pub skipped: Vec<(String, usize)>,
    pub errors: usize,
}

/// The project's template settings.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct TemplateSettings {
    /// Default directories, as set.
    pub dirs: Vec<PathBuf>,
    /// `<project>/checks/`, used when it exists.
    pub project_dir: PathBuf,
    pub project_dir_exists: bool,
}

fn template_severity(s: oxytalon_checks::Severity) -> Severity {
    match s {
        oxytalon_checks::Severity::Info => Severity::Info,
        oxytalon_checks::Severity::Low => Severity::Low,
        oxytalon_checks::Severity::Medium => Severity::Medium,
        oxytalon_checks::Severity::High => Severity::High,
        oxytalon_checks::Severity::Critical => Severity::Critical,
    }
}

/// Agents use the project's template directories only: naming others per
/// call would let them read files on the daemon's machine without asking.
/// They change the project's list with `Action::TemplateDirsSet`, which
/// goes through the agent policy (and so the approval queue under `ask`).
pub fn agent_dirs(actor: &Origin, dirs: &[PathBuf]) -> Result<(), Error> {
    if actor.is_restricted() && !dirs.is_empty() {
        crate::lock::writer(actor)?;
        if let Some(role) = actor.role() {
            return Err(crate::agent::below(
                role,
                oxytalon_model::Role::Lead,
                "name template directories of the daemon's computer",
            ));
        }
        return Err(Error::permission_denied(
            "agents use the project's template directories and <project>/checks/: set them first with templates_dirs_set (MCP) or `oxytalon templates dirs --set DIR` (under policy ask a person approves the paths), then run without naming directories",
        ));
    }
    Ok(())
}

/// [`check_dirs`], and every path (a directory or a template file) exists
/// on the daemon's machine.
/// Checked before an agent's change is held, so a person is never asked to
/// approve a list that cannot work.
pub fn check_dirs_exist(dirs: &[PathBuf]) -> Result<(), Error> {
    check_dirs(dirs)?;
    if let Some(d) = dirs.iter().find(|d| !d.exists()) {
        return Err(Error::new(
            ErrorCode::NotFound,
            format!(
                "template directory {} does not exist on the daemon's machine",
                d.display()
            ),
        ));
    }
    Ok(())
}

fn check_dirs(dirs: &[PathBuf]) -> Result<(), Error> {
    if dirs.len() > MAX_DIRS {
        return Err(Error::invalid(format!(
            "at most {MAX_DIRS} template directories"
        )));
    }
    if let Some(d) = dirs.iter().find(|d| !d.is_absolute()) {
        return Err(Error::invalid(format!(
            "template directory {} must be an absolute path (on the daemon's machine)",
            d.display()
        )));
    }
    Ok(())
}

impl Engine {
    /// `<project>/checks/`.
    pub fn project_templates_dir(&self) -> PathBuf {
        self.project.join(PROJECT_CHECKS_DIR)
    }

    pub fn template_settings(&self) -> Result<TemplateSettings, Error> {
        let dirs = match self.store().setting(SETTING_DIRS)? {
            Some(v) => serde_json::from_value(v).unwrap_or_default(),
            None => Vec::new(),
        };
        let project_dir = self.project_templates_dir();
        Ok(TemplateSettings {
            dirs,
            project_dir_exists: project_dir.is_dir(),
            project_dir,
        })
    }

    /// Set the project's default template directories. Agents come
    /// through [`Engine::perform`] (`Action::TemplateDirsSet`), which
    /// applies the policy; their directories must exist.
    pub fn set_template_dirs(
        &self,
        actor: &Origin,
        dirs: Vec<PathBuf>,
    ) -> Result<TemplateSettings, Error> {
        if matches!(actor, Origin::Agent(_)) {
            check_dirs_exist(&dirs)?;
        } else {
            check_dirs(&dirs)?;
        }
        let v = serde_json::to_value(&dirs).map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            SETTING_DIRS,
            &v,
            "templates.dirs.set",
            &serde_json::json!({ "dirs": dirs }),
        )?;
        self.template_settings()
    }

    /// The directories a scan or listing reads: `extra`, the project's
    /// defaults and `<project>/checks/` (when it exists), without repeats.
    pub fn template_dirs(&self, extra: &[PathBuf]) -> Result<Vec<PathBuf>, Error> {
        check_dirs(extra)?;
        let settings = self.template_settings()?;
        let mut out: Vec<PathBuf> = Vec::new();
        for d in extra.iter().chain(&settings.dirs) {
            if !out.contains(d) {
                out.push(d.clone());
            }
        }
        if settings.project_dir_exists && !out.contains(&settings.project_dir) {
            out.push(settings.project_dir.clone());
        }
        if out.is_empty() {
            return Err(Error::invalid(format!(
                "no template directories: pass one (--templates DIR), set project defaults (templates dirs set), or put templates in {}",
                settings.project_dir.display()
            )));
        }
        Ok(out)
    }

    /// Load templates off the async threads (a full library takes seconds).
    async fn load_templates(dirs: Vec<PathBuf>) -> Result<Loaded, Error> {
        tokio::task::spawn_blocking(move || oxytalon_checks::load(&dirs))
            .await
            .map_err(|e| Error::internal(e.to_string()))?
            .map_err(|e| Error::new(ErrorCode::NotFound, e.0))
    }

    /// Load `paths` and report what loaded, what was skipped and why, and
    /// the files that are not usable templates (with their line).
    pub async fn check_templates(
        &self,
        actor: &Origin,
        paths: Vec<PathBuf>,
    ) -> Result<TemplateCheck, Error> {
        agent_dirs(actor, &paths)?;
        if paths.is_empty() {
            return Err(Error::invalid("give a template directory or file"));
        }
        check_dirs(&paths)?;
        let l = Self::load_templates(paths.clone()).await?;
        let error_count = l.errors.len();
        let mut errors = l.errors.clone();
        errors.truncate(MAX_ERRORS_LISTED);
        Ok(TemplateCheck {
            paths,
            files: l.files,
            loaded: l.templates.len(),
            skipped: l.reasons(),
            errors,
            error_count,
            truncated: l.truncated,
        })
    }

    /// The loaded templates that pass `filter`, at most `limit` (0: [`MAX_LISTED`]).
    pub async fn list_templates(
        &self,
        actor: &Origin,
        extra: &[PathBuf],
        filter: &Filter,
        limit: usize,
    ) -> Result<TemplateListing, Error> {
        agent_dirs(actor, extra)?;
        let dirs = self.template_dirs(extra)?;
        let l = Self::load_templates(dirs.clone()).await?;
        let mut filtered = Vec::new();
        let mut kept = Vec::new();
        for t in &l.templates {
            match filter.check(t) {
                Ok(()) => kept.push(t),
                Err(r) => filtered.push(r),
            }
        }
        let limit = match limit {
            0 => MAX_LISTED,
            n => n.min(MAX_LISTED),
        };
        Ok(TemplateListing {
            dirs,
            total: kept.len(),
            templates: kept
                .into_iter()
                .take(limit)
                .map(TemplateView::from)
                .collect(),
            loaded: l.templates.len(),
            filtered: oxytalon_checks::count_reasons(filtered.iter().map(String::as_str)),
            skipped: l.reasons(),
            errors: l.errors.len(),
        })
    }

    /// The targets of a scan: the URLs given and, when asked, the site map's origins.
    fn template_targets(&self, t: &TemplateTargets) -> Result<Vec<Target>, Error> {
        let mut out: Vec<Target> = Vec::new();
        let mut seen = HashSet::new();
        for u in &t.urls {
            let target = Target::parse(u).map_err(|e| Error::invalid(format!("target: {e}")))?;
            if seen.insert(target.base_url()) {
                out.push(target);
            }
        }
        if let Some(api) = t.api {
            for u in self.api_base_urls(api)? {
                let target =
                    Target::parse(&u).map_err(|e| Error::invalid(format!("API {api}: {e}")))?;
                if seen.insert(target.base_url()) {
                    out.push(target);
                }
            }
        }
        if t.from_sitemap {
            let patterns = t
                .hosts
                .iter()
                .map(|h| h.parse::<oxytalon_model::HostPattern>())
                .collect::<Result<Vec<_>, _>>()?;
            let origins = self
                .reader()
                .flow_origins(SITEMAP_WINDOW, SITEMAP_TARGETS_MAX)?;
            for (scheme, host, port, _) in origins {
                if !patterns.is_empty() && !patterns.iter().any(|p| p.matches(&host)) {
                    continue;
                }
                let h = if host.contains(':') {
                    format!("[{host}]")
                } else {
                    host
                };
                if let Ok(target) = Target::parse(&format!("{scheme}://{h}:{port}"))
                    && seen.insert(target.base_url())
                {
                    out.push(target);
                }
            }
        } else if !t.hosts.is_empty() {
            return Err(Error::invalid(
                "hosts filter the site map: use it with from_sitemap",
            ));
        }
        if out.is_empty() {
            return Err(Error::invalid(if t.from_sitemap {
                "no targets: the site map has no answered flows for these hosts"
            } else {
                "no targets: give base URLs or use the site map"
            }));
        }
        if out.len() > MAX_TARGETS {
            return Err(Error::invalid(format!(
                "{} targets; at most {MAX_TARGETS} per scan",
                out.len()
            )));
        }
        Ok(out)
    }

    /// Work out what a scan runs, without sending anything.
    pub async fn plan_template_scan(
        &self,
        spec: &TemplateScanSpec,
    ) -> Result<Arc<TemplatePlan>, Error> {
        self.require_module("checks")?;
        if let Some(p) = &spec.resolved {
            return Ok(p.clone());
        }
        spec.limits.validate()?;
        if let Some(name) = &spec.pool {
            self.pool(name)?;
        }
        let targets = self.template_targets(&spec.targets)?;
        let dirs = self.template_dirs(&spec.dirs)?;
        let l = Self::load_templates(dirs.clone()).await?;
        let mut filtered = Vec::new();
        let mut templates = Vec::new();
        for t in l.templates.iter() {
            match spec.filter.check(t) {
                Ok(()) => templates.push(Arc::new(t.clone())),
                Err(r) => filtered.push(r),
            }
        }
        if templates.is_empty() {
            return Err(Error::invalid(format!(
                "no templates to run: {} loaded, {} filtered out, {} skipped as unsupported, {} errors",
                l.templates.len(),
                filtered.len(),
                l.skipped.len(),
                l.errors.len()
            )));
        }
        let per_target = templates
            .iter()
            .map(|t| t.requests)
            .fold(0u64, u64::saturating_add);
        let estimate = per_target.saturating_mul(targets.len() as u64);
        Ok(Arc::new(TemplatePlan {
            dirs,
            loaded: l.templates.len(),
            filtered: oxytalon_checks::count_reasons(filtered.iter().map(String::as_str)),
            skipped: l.reasons(),
            errors: l.errors.len(),
            estimate,
            planned: estimate.min(spec.limits.max_requests),
            opted_in: spec
                .filter
                .opted_in()
                .into_iter()
                .map(str::to_string)
                .collect(),
            targets: targets.iter().map(Target::base_url).collect(),
            parsed_targets: targets,
            templates,
            filter: spec.filter.clone(),
            limits: spec.limits.clone(),
            verification: spec.verification,
            verify_budget: template_verify_budget(spec, estimate),
            pool: spec.pool.clone(),
        }))
    }

    /// What [`Self::start_template_scan`] would start: id 0, state `preview`,
    /// the plan in `config`, nothing sent or stored.
    pub async fn preview_template_scan(
        &self,
        actor: &Origin,
        spec: &TemplateScanSpec,
    ) -> Result<JobRecord, Error> {
        agent_dirs(actor, &spec.dirs)?;
        let plan = self.plan_template_scan(spec).await?;
        let listing = plan_listing(&plan);
        Ok(JobRecord {
            id: 0,
            kind: "template_scan".into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: targets_text(&plan),
            request_len: listing.len() as u64,
            request: listing,
            config: plan.config(),
            total: plan.planned,
            sent: 0,
            refused: 0,
            errors: 0,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            message: Some(plan.summary()),
            summary: None,
        })
    }

    /// Start a template scan now, as `actor` (agents come through [`Engine::perform`]).
    pub async fn start_template_scan(
        self: &Arc<Self>,
        actor: &Origin,
        spec: TemplateScanSpec,
    ) -> Result<JobRecord, Error> {
        let plan = self.plan_template_scan(&spec).await?;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let listing = plan_listing(&plan);
        let args = serde_json::json!({
            "targets": plan.targets.iter().take(50).collect::<Vec<_>>(),
            "target_count": plan.targets.len(),
            "dirs": plan.dirs,
            "templates": plan.templates.len(),
            "filter": plan.filter,
            "opted_in": plan.opted_in,
            "estimate": plan.estimate,
            "planned": plan.planned,
            "limits": plan.limits,
            "templates_sha256": sha256_hex(&listing),
            "session": spec.session.as_ref().map(|s| &s.profile),
        });
        let job = self.store().create_job(
            actor,
            "template_scan",
            &targets_text(&plan),
            &listing,
            &plan.config(),
            plan.planned,
            "template_scan.start",
            &args,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        crate::session::use_for_job(&session, job.id);
        self.publish_job(&job.actor, job.id, "template_scan", &progress_of(&job));
        let engine = self.clone();
        let id = job.id;
        tokio::spawn(async move {
            run_scan(engine, id, plan, session, live, rx).await;
        });
        Ok(job)
    }

    /// Record a template match as a finding (source `template`).
    fn record_template_match(
        &self,
        actor: &Origin,
        job_id: i64,
        t: &Template,
        m: &Match,
    ) -> Result<Option<i64>, Error> {
        let Some(flow_id) = m.flow_id else {
            return Ok(None);
        };
        let (issue, details) = template_issue(t, m, job_id, flow_id);
        let target = &m.request.target;
        let scheme = if target.scheme == "https" {
            Scheme::Https
        } else {
            Scheme::Http
        };
        let path = request_path(&m.request.url);
        let recorded = self.store().record_template_issues(
            &FindingFlow {
                id: flow_id,
                scheme,
                host: &target.host,
                port: target.port,
                path: &path,
                started_ms: now_ms(),
            },
            &[(issue.clone(), details)],
            actor,
        )?;
        let Some(r) = recorded.first() else {
            return Ok(None);
        };
        if r.new || r.reopened {
            self.publish(
                actor,
                EventKind::FindingRaised {
                    id: r.finding_id,
                    check_id: issue.check_id.clone(),
                    title: crate::cut(issue.title.clone()),
                    severity: issue.severity.as_str().to_string(),
                    host: crate::cut(target.host.clone()),
                    flow_id,
                    reopened: r.reopened,
                },
            );
        }
        Ok(Some(r.finding_id))
    }
}

/// The job's `target` column: the first target and how many more.
fn targets_text(plan: &TemplatePlan) -> String {
    match plan.targets.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [first, rest @ ..] => format!("{first} (+{} more)", rest.len()),
    }
}

/// The job's `request` column: what runs, one line per template and target.
fn plan_listing(plan: &TemplatePlan) -> Vec<u8> {
    let mut out = String::new();
    for t in &plan.targets {
        out.push_str(&format!("target {t}\n"));
    }
    for t in &plan.templates {
        out.push_str(&format!(
            "template {} {} {} {}\n",
            t.id,
            t.severity.as_str(),
            t.requests,
            t.file.display()
        ));
    }
    out.into_bytes()
}

/// The path of a URL, without the query (which may hold secrets).
fn request_path(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let path = &rest[rest.find(['/', '?', '#']).unwrap_or(rest.len())..];
    let path = path.split(['?', '#']).next().unwrap_or("");
    if path.is_empty() {
        "/".into()
    } else {
        path.into()
    }
}

/// A value shown in a finding (extracted, matched or a payload): redacted
/// unless it is plainly not a secret. Kept readable: version strings
/// (`4.2.1`, `Apache/2.4.41 (Ubuntu)`) and short plain lower-case words
/// (`nginx`, `wordpress`). Anything else shows its prefix and length only.
pub fn redact_template_value(v: &str) -> String {
    let scrubbed = oxytalon_scan::redact::redact_secrets(v);
    if scrubbed != v {
        return clip(&scrubbed, 256);
    }
    let longest_run = v
        .split(|c: char| !c.is_ascii_alphanumeric())
        .map(str::len)
        .max()
        .unwrap_or(0);
    let b = v.as_bytes();
    let has_version = b
        .windows(3)
        .any(|w| w[0].is_ascii_digit() && w[1] == b'.' && w[2].is_ascii_digit());
    let version = v.len() <= 40
        && has_version
        && longest_run < 12
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-_+ /()".contains(&c));
    let word = v.len() <= 20
        && v.bytes()
            .all(|c| c.is_ascii_lowercase() || b" -_".contains(&c));
    if version || word {
        v.to_string()
    } else {
        oxytalon_scan::redact::redact_value(v)
    }
}

fn template_issue(
    t: &Template,
    m: &Match,
    job_id: i64,
    flow_id: i64,
) -> (Issue, serde_json::Value) {
    let (location, excerpt) = match &m.evidence {
        Some(e) => {
            let loc = match e.part.as_str() {
                "header" | "all_headers" => Location::ResponseHead,
                "request" => Location::RequestHead,
                p if p.contains('-') || p == "server" || p == "location" => Location::ResponseHead,
                _ => Location::ResponseBody,
            };
            // Words are the template's own text; regex matches and
            // extracted values come from the response.
            (loc, redact_template_value(&e.text))
        }
        None => (Location::ResponseHead, format!("HTTP {}", m.status)),
    };
    let extracted: Vec<String> = m
        .extracted
        .iter()
        .take(10)
        .map(|v| redact_template_value(v))
        .collect();
    let mut description = if t.description.is_empty() {
        t.name.clone()
    } else {
        t.description.clone()
    };
    if !extracted.is_empty() {
        description.push_str(&format!("\n\nExtracted: {}", extracted.join(", ")));
    }
    // A version comparison shows which version runs, not that it can be
    // exploited: never above Low, and it says so.
    let (mut title, mut severity) = (t.name.clone(), template_severity(t.severity));
    if m.version_only {
        title.push_str(" (version only)");
        severity = severity.min(Severity::Low);
        description.push_str(&format!(
            "\n\nThis template compared the version the target reports with the affected versions. \
             It did not test the vulnerability, and a distribution may have backported the fix. The \
             template rates the vulnerability itself {}.",
            t.severity.as_str()
        ));
    }
    let param = (!m.matcher_names.is_empty()).then(|| m.matcher_names.join(", "));
    let issue = Issue {
        check_id: format!("template:{}", t.id),
        title,
        severity,
        confidence: Confidence::Medium,
        dedup: Dedup::Path,
        param,
        description,
        remediation: t.remediation.clone(),
        evidence: Evidence {
            flow_id: Some(flow_id),
            location,
            start: None,
            end: None,
            excerpt: clip(&excerpt, EVIDENCE_MAX),
        },
        taxonomy: Taxonomy {
            zap_alert: None,
            cwe: t.classification.cwe_ids.first().copied(),
            wasc: None,
            references: t.references.iter().take(20).cloned().collect(),
        },
    };
    let details = serde_json::json!({
        "template_id": t.id,
        "name": t.name,
        "file": t.file,
        "severity": t.severity.as_str(),
        "tags": t.tags,
        "authors": t.authors,
        "classification": t.classification,
        "matcher_names": m.matcher_names,
        "version_only": m.version_only,
        "extracted": extracted,
        "payloads": m.payloads.iter().map(|(k, v)| (k.clone(), redact_template_value(v))).collect::<Vec<_>>(),
        "method": m.request.method,
        "url": redact_url_query(&m.request.url),
        "status": m.status,
        "flow_id": flow_id,
        "job_id": job_id,
    });
    (issue, details)
}

/// A URL with its query values redacted.
fn redact_url_query(url: &str) -> String {
    match url.split_once('?') {
        None => url.to_string(),
        Some((base, q)) => {
            let q: Vec<String> = q
                .split('&')
                .map(|kv| match kv.split_once('=') {
                    Some((k, v)) => format!("{k}={}", redact_template_value(v)),
                    None => kv.to_string(),
                })
                .collect();
            format!("{base}?{}", q.join("&"))
        }
    }
}

/// What every template run in a scan shares: the limits and the job.
struct Shared {
    engine: Arc<Engine>,
    id: i64,
    actor: Origin,
    is_agent: bool,
    live: Arc<LiveJob>,
    t: Arc<Tracker>,
    opts: SendOptions,
    max_timeout: Duration,
    /// Concurrency and rate: the scan's own budget, or a resource pool's
    /// shared with every other job on it.
    budget: Arc<crate::fuzz_run::PoolBudget>,
    per_host: u32,
    hosts: Mutex<HashMap<String, Arc<Semaphore>>>,
    used: AtomicU64,
    max: u64,
    seq: AtomicU64,
    ctl: watch::Receiver<Control>,
    /// Requests verification sent, and how many it may.
    verify_used: AtomicU64,
    verify_max: u64,
    /// What stood in front of the targets.
    waf: WafState,
    /// When set, every request goes through this session profile.
    session: Option<Arc<crate::session::SessionUse>>,
}

/// What a request belongs to.
struct Sender<'a> {
    template: &'a str,
    /// A verification run's note.
    verify: Option<&'a str>,
    /// The template is about web application firewalls: their pages are what
    /// it looks for.
    about_waf: bool,
    front: &'a Front,
    tally: &'a Mutex<Tally>,
}

/// One attempt at a request.
enum Attempt {
    Answered(Response),
    /// Refused by a rate limit or the like that may pass: send it again.
    Again,
}

impl Shared {
    fn host_sem(&self, host: &str) -> Arc<Semaphore> {
        self.hosts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(host.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(self.per_host as usize)))
            .clone()
    }

    async fn send(&self, from: &Sender<'_>, req: Request) -> Result<Response, SendError> {
        let mut attempt = 0;
        loop {
            match self.send_once(from, &req, attempt).await? {
                Attempt::Answered(r) => return Ok(r),
                Attempt::Again => attempt += 1,
            }
        }
    }

    async fn send_once(
        &self,
        from: &Sender<'_>,
        req: &Request,
        attempt: u32,
    ) -> Result<Attempt, SendError> {
        let (template, verify) = (from.template, from.verify);
        // A redirect can leave the target the front belongs to.
        let at_target = from.front.is_at(&req.target.host, req.target.port);
        if at_target && let Some(why) = from.front.closed() {
            return Err(SendError::Failed(format!("not sent: {why}")));
        }
        let mut ctl = self.ctl.clone();
        if !runnable(&mut ctl, &self.t).await || self.t.stop_reason().is_some() {
            return Err(SendError::Stopped);
        }
        if self.is_agent && self.engine.agents_stopped() {
            *self.live.reason.lock().unwrap_or_else(|p| p.into_inner()) =
                Some("agents were stopped (kill switch)".into());
            self.live.control.send_replace(Control::Cancel);
            return Err(SendError::Stopped);
        }
        // The cap counts every request asked for, redirects included.
        if self.used.fetch_add(1, Ordering::SeqCst) >= self.max {
            self.t.request_stop(format!(
                "stopped: the request cap ({}) was reached",
                self.max
            ));
            return Err(SendError::Stopped);
        }
        let _permit = tokio::select! {
            p = self.budget.slot() => p,
            _ = cancelled(self.ctl.clone()) => return Err(SendError::Stopped),
        };
        let stop = || self.t.stop_reason().is_some() || *self.ctl.borrow() == Control::Cancel;
        self.budget.pace(&req.target.host, &stop).await;
        if stop() {
            return Err(SendError::Stopped);
        }
        let _host = tokio::select! {
            p = self.host_sem(&req.target.host).acquire_owned() => p.map_err(|_| SendError::Stopped)?,
            _ = cancelled(self.ctl.clone()) => return Err(SendError::Stopped),
        };
        let mut ctl = self.ctl.clone();
        if !runnable(&mut ctl, &self.t).await {
            return Err(SendError::Stopped);
        }
        let target = target_of(&SessionTarget {
            scheme: if req.target.scheme == "https" {
                Scheme::Https
            } else {
                Scheme::Http
            },
            host: req.target.host.clone(),
            port: req.target.port,
            sni: None,
            http_version: HttpVersion::Http11,
        });
        let mut opts = self.opts.clone();
        if let Some(t) = req.timeout {
            opts.timeout = t.min(self.max_timeout);
        }
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        let mut result = empty_result(self.id, seq, vec![Some(template.to_string())]);
        result.extra = Some(serde_json::json!({
            "template": template,
            "method": req.method,
            "url": redact_url_query(&req.url),
        }));
        if verify.is_some() {
            result.extra = Some(serde_json::json!({
                "template": template,
                "method": req.method,
                "url": redact_url_query(&req.url),
                "phase": "verify",
                "note": verify,
            }));
        }
        // With a session profile the request carries its cookies, injection
        // rules and credential, and the profile's due macros run (once); the
        // macro steps come back as `links` to associate with the flow.
        let send = async {
            match &self.session {
                Some(u) => self
                    .engine
                    .session_send(u, &opts.origin, &target, &req.bytes, &opts, true)
                    .await
                    .map(|s| (s.sent, s.links)),
                None => oxytalon_replay::send(self.engine.connector(), &target, &req.bytes, &opts)
                    .await
                    .map(|s| (s, Vec::new())),
            }
        };
        let sent = tokio::select! {
            r = send => r,
            _ = cancelled(self.ctl.clone()) => return Err(SendError::Stopped),
        };
        let (sent, links) = match sent {
            Ok(s) => s,
            Err(e) => {
                // Not sendable (cannot happen for HTTP/1.1, which is sent as written).
                result.error = Some(e.message.clone());
                let engine = self.engine.clone();
                let r = result.clone();
                let _ =
                    tokio::task::spawn_blocking(move || engine.store().insert_job_result(&r)).await;
                account(&self.t, &result, &StopOn::default());
                return Err(SendError::Failed(e.message));
            }
        };
        let refused = sent.refusal.as_ref().map(|e| e.message.clone());
        let flow = sent.flow.clone();
        let judged = match crate::scan_front::Answer::of(&flow, &self.engine.decode_limits()) {
            Some(a) if refused.is_none() && at_target && (!from.about_waf || a.is_rate_limit()) => {
                let component = if verify.is_some() {
                    "verify"
                } else {
                    "template"
                };
                let spend = || {
                    let left = self.used.fetch_add(1, Ordering::SeqCst) < self.max;
                    if left {
                        self.t.lock().sent += 1;
                    }
                    left
                };
                let line = Line {
                    engine: &self.engine,
                    job: self.id,
                    component,
                    identity: None,
                    actor: &self.actor,
                    target: &target,
                    opts: &self.opts,
                    session: self.session.as_deref(),
                    budget: &self.budget,
                    spend: &spend,
                    stop: &stop,
                    waf: &self.waf,
                };
                from.front.judge(&line, &a, attempt, from.tally).await
            }
            _ => Judged::Answer,
        };
        if let Judged::Lost(why) = &judged {
            result.error = Some(why.clone());
        }
        if !links.is_empty() {
            // Macro flows are already recorded; associate them with this scan
            // (they back no single template request).
            let _ = self.engine.link_session(&links, None);
        }
        let r = match verify {
            None => record(&self.engine, sent, result, &[], None).await,
            Some(note) => {
                let source = oxytalon_store::FlowSource {
                    component: "verify".into(),
                    job_id: Some(self.id),
                    identity: None,
                    test: Some(format!("{template}: {note}").chars().take(200).collect()),
                    person: None,
                };
                crate::jobs::record_as(&self.engine, sent, result, source).await
            }
        }
        .map_err(|e| SendError::Failed(e.message))?;
        account(&self.t, &r, &StopOn::default());
        if let Some(why) = refused {
            return Err(SendError::Refused(why));
        }
        if let Some(e) = &flow.error {
            return Err(SendError::Failed(e.clone()));
        }
        let Some(resp) = &flow.response else {
            return Err(SendError::Failed("no response".into()));
        };
        match judged {
            Judged::Answer => {}
            Judged::Again => return Ok(Attempt::Again),
            Judged::Lost(why) => return Err(SendError::Failed(why)),
        }
        let decoded = oxytalon_http::decode_message(
            &resp.head,
            &resp.body,
            resp.body_truncated,
            &self.engine.decode_limits(),
        );
        Ok(Attempt::Answered(Response::new(
            &resp.head,
            decoded.body.to_vec(),
            Duration::from_millis(flow.duration_ms.unwrap_or(0).max(0) as u64),
            r.flow_id,
        )))
    }
}

/// One template run's view of the shared transport.
struct RunTransport {
    shared: Arc<Shared>,
    template: Arc<str>,
    /// A verification run: its note, and the flows it sent.
    verify: Option<Arc<str>>,
    flows: Arc<Mutex<Vec<i64>>>,
    about_waf: bool,
    front: Arc<Front>,
    tally: Arc<Mutex<Tally>>,
}

impl RunTransport {
    fn new(shared: Arc<Shared>, tpl: &Template, front: &Arc<Front>, verify: Option<&str>) -> Self {
        RunTransport {
            shared,
            template: Arc::from(tpl.id.as_str()),
            verify: verify.map(Arc::from),
            flows: Arc::default(),
            about_waf: tpl.tags.iter().any(|t| t.eq_ignore_ascii_case("waf")),
            front: front.clone(),
            tally: Arc::default(),
        }
    }

    /// How its requests were answered.
    fn tally(&self) -> Tally {
        self.tally.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn flows(&self) -> Vec<i64> {
        self.flows.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

impl Transport for RunTransport {
    fn send(
        &self,
        req: &Request,
    ) -> impl std::future::Future<Output = Result<Response, SendError>> + Send {
        let (shared, template, req, verify, flows) = (
            self.shared.clone(),
            self.template.clone(),
            req.clone(),
            self.verify.clone(),
            self.flows.clone(),
        );
        let (about_waf, front, tally) = (self.about_waf, self.front.clone(), self.tally.clone());
        async move {
            if verify.is_some()
                && shared.verify_used.fetch_add(1, Ordering::SeqCst) >= shared.verify_max
            {
                return Err(SendError::Failed(
                    "the scan's verification budget ran out".into(),
                ));
            }
            let r = shared
                .send(
                    &Sender {
                        template: &template,
                        verify: verify.as_deref(),
                        about_waf,
                        front: &front,
                        tally: &tally,
                    },
                    req,
                )
                .await;
            if verify.is_some()
                && let Ok(resp) = &r
                && let Some(id) = resp.flow_id
            {
                flows.lock().unwrap_or_else(|p| p.into_inner()).push(id);
            }
            r
        }
    }
}

/// Whether a scan at `level` verifies matches of a template of `severity`.
fn wants(level: VerifyLevel, severity: Severity) -> bool {
    match level {
        VerifyLevel::Off => false,
        VerifyLevel::Standard => severity >= Severity::Medium,
        VerifyLevel::Thorough => true,
    }
}

/// The path of a URL without its query, trailing `/` dropped.
fn bare_path(url: &str) -> String {
    request_path(url).trim_end_matches('/').to_string()
}

/// A template's matches verified: run it again on the target, then below
/// a random path that does not exist. Matching again and not on the
/// control confirms it; matching on the control too (a catch-all that
/// answers anything this way) refutes it; not matching again is
/// inconclusive. (The caller caps a match that only compares versions at
/// reproduced.) A template whose matches are on the target's own URL (or
/// that names the host's root, so the control asks the same path) gets no
/// control and is at best reproduced.
async fn verify_template(
    shared: &Arc<Shared>,
    tpl: &Template,
    target: &Target,
    front: &Arc<Front>,
    matches: &[Match],
    seed: u64,
) -> (VerifyOutcome, String, Vec<i64>) {
    let mut flows = Vec::new();
    let per_run = tpl.requests.max(1);
    let used = shared.verify_used.load(Ordering::SeqCst);
    if used.saturating_add(per_run.saturating_mul(2)) > shared.verify_max {
        return (
            VerifyOutcome::Inconclusive,
            "the scan's verification budget ran out".into(),
            flows,
        );
    }
    let again_t = RunTransport::new(shared.clone(), tpl, front, Some("run again"));
    let again = oxytalon_checks::run::run(tpl, target, &again_t).await;
    flows.extend(again_t.flows());
    if again.matches.is_empty() {
        return (
            VerifyOutcome::Inconclusive,
            match again_t.tally() {
                t if t.lost() > 0 => format!("the second run was refused ({})", t.reason()),
                _ => "a second run did not match again".into(),
            },
            flows,
        );
    }
    let base = target.path.trim_end_matches('/').to_string();
    let matched: HashSet<String> = matches.iter().map(|m| bare_path(&m.request.url)).collect();
    if matched.iter().all(|p| *p == base) {
        return (
            VerifyOutcome::Reproduced,
            "matched again on a second run; it tests the target URL itself, so no not-found control"
                .into(),
            flows,
        );
    }
    let name = format!("oxv{:08x}", (seed ^ (seed >> 32)) as u32);
    let control = Target {
        path: format!("{base}/{name}"),
        ..target.clone()
    };
    let control_t = RunTransport::new(shared.clone(), tpl, front, Some("not-found control"));
    let ctl = oxytalon_checks::run::run(tpl, &control, &control_t).await;
    flows.extend(control_t.flows());
    let elsewhere: Vec<String> = ctl
        .matches
        .iter()
        .map(|m| bare_path(&m.request.url))
        .filter(|p| !matched.contains(p))
        .collect();
    if let Some(p) = elsewhere.first() {
        return (
            VerifyOutcome::Refuted,
            format!(
                "matched as well on a path that does not exist ({p}): the server answers anything this way"
            ),
            flows,
        );
    }
    if ctl.matches.is_empty() && (control_t.flows().is_empty() || control_t.tally().lost() > 0) {
        return (
            VerifyOutcome::Reproduced,
            "matched again on a second run; the not-found control was not answered".into(),
            flows,
        );
    }
    if ctl.matches.is_empty() {
        (
            VerifyOutcome::Confirmed,
            format!(
                "matched again on a second run, and not below a path that does not exist (/{name})"
            ),
            flows,
        )
    } else {
        (
            VerifyOutcome::Reproduced,
            "matched again; the control asked the same paths (the template names the host root)"
                .into(),
            flows,
        )
    }
}

/// What a verification says about a match that only compared versions:
/// comparing the same version again proves no more than the first time.
fn version_outcome(outcome: VerifyOutcome, note: &str) -> (VerifyOutcome, String) {
    match outcome {
        VerifyOutcome::Confirmed => (
            VerifyOutcome::Reproduced,
            format!("{note}; it only compares versions, so the vulnerability itself is not tested"),
        ),
        other => (other, note.to_string()),
    }
}

#[derive(Debug, Clone, Serialize)]
struct MatchSummary {
    template: String,
    name: String,
    severity: String,
    url: String,
    matcher: Option<String>,
    version_only: bool,
    flow_id: Option<i64>,
    finding_id: Option<i64>,
}

async fn run_scan(
    engine: Arc<Engine>,
    id: i64,
    plan: Arc<TemplatePlan>,
    session: Option<Arc<crate::session::SessionUse>>,
    live: Arc<LiveJob>,
    mut ctl: watch::Receiver<Control>,
) {
    let t = Arc::new(Tracker {
        engine: engine.clone(),
        id,
        kind: "template_scan",
        actor: live.actor.to_string(),
        p: Mutex::new(JobProgress {
            state: "running".into(),
            total: plan.planned,
            started_ms: Some(now_ms()),
            ..Default::default()
        }),
        last: Mutex::new(Instant::now()),
        stop: Mutex::new(None),
    });
    t.flush(true);
    let limits = &plan.limits;
    let mut opts = SendOptions::new(live.actor.clone());
    opts.timeout = Duration::from_millis(limits.timeout_ms);
    let shared = Arc::new(Shared {
        engine: engine.clone(),
        id,
        actor: live.actor.clone(),
        is_agent: matches!(live.actor, Origin::Agent(_)),
        live: live.clone(),
        t: t.clone(),
        opts,
        max_timeout: Duration::from_millis(crate::jobs::MAX_JOB_TIMEOUT_MS),
        budget: engine.job_budget(plan.pool.as_deref(), limits.concurrency, limits.rate_per_s),
        per_host: limits.per_host,
        hosts: Mutex::new(HashMap::new()),
        used: AtomicU64::new(0),
        max: limits.max_requests,
        seq: AtomicU64::new(0),
        ctl: ctl.clone(),
        verify_used: AtomicU64::new(0),
        verify_max: plan.verify_budget,
        waf: WafState::default(),
        session,
    });
    let matches: Arc<Mutex<Vec<MatchSummary>>> = Arc::default();
    let counts: Arc<Mutex<(u64, u64)>> = Arc::default(); // (matches, runs done)
    let mut set: JoinSet<Result<(), Error>> = JoinSet::new();
    let mut failure = None;
    let mut was_cancelled = false;
    let fronts: Vec<(Target, Arc<Front>)> = plan
        .parsed_targets
        .iter()
        .map(|t| {
            let ordinary = oxytalon_checks::run::plain_get(t);
            (t.clone(), Arc::new(Front::new(&t.host, t.port, ordinary)))
        })
        .collect();
    // Templates outer, targets inner: consecutive runs spread over hosts.
    let mut work = Vec::with_capacity(plan.templates.len() * plan.parsed_targets.len());
    for tpl in &plan.templates {
        for (target, front) in &fronts {
            work.push((tpl.clone(), target.clone(), front.clone()));
        }
    }
    let total_runs = work.len() as u64;
    let verification = plan.verification;
    for (tpl, target, front) in work {
        if !runnable(&mut ctl, &t).await {
            was_cancelled = true;
            break;
        }
        if t.stop_reason().is_some() {
            break;
        }
        // At most `concurrency` template runs at once; each is sequential.
        while set.len() >= limits.concurrency as usize {
            tokio::select! {
                next = set.join_next() => {
                    if let Some(Ok(Err(e))) = next {
                        failure = Some(e.message);
                    }
                }
                _ = cancelled(ctl.clone()) => { was_cancelled = true; break; }
            }
        }
        if was_cancelled || failure.is_some() {
            break;
        }
        let (shared, matches, counts, t2, engine) = (
            shared.clone(),
            matches.clone(),
            counts.clone(),
            t.clone(),
            engine.clone(),
        );
        set.spawn(async move {
            let transport = RunTransport::new(shared.clone(), &tpl, &front, None);
            let report = oxytalon_checks::run::run(&tpl, &target, &transport).await;
            // A template that matched did its work, whatever else was refused.
            let tally = transport.tally();
            if report.matches.is_empty() && tally.is_empty() && front.closed().is_some() {
                shared.waf.skip();
            } else if report.matches.is_empty() {
                shared
                    .waf
                    .unit_done(&tpl.id, &redact_url_query(&target.base_url()), None, tally);
            }
            // Each finding, and whether every match behind it is version only.
            let mut finding_ids: Vec<(i64, bool)> = Vec::new();
            for m in &report.matches {
                let finding = {
                    let (engine, actor, tpl2, m2) =
                        (engine.clone(), shared.actor.clone(), tpl.clone(), m.clone());
                    tokio::task::spawn_blocking(move || {
                        engine.record_template_match(&actor, id, &tpl2, &m2)
                    })
                    .await
                    .map_err(|e| Error::internal(e.to_string()))??
                };
                let summary = MatchSummary {
                    template: tpl.id.clone(),
                    name: tpl.name.clone(),
                    severity: tpl.severity.as_str().to_string(),
                    url: redact_url_query(&m.request.url),
                    matcher: (!m.matcher_names.is_empty()).then(|| m.matcher_names.join(", ")),
                    version_only: m.version_only,
                    flow_id: m.flow_id,
                    finding_id: finding,
                };
                if let Some(f) = finding {
                    match finding_ids.iter_mut().find(|(id, _)| *id == f) {
                        Some((_, version_only)) => *version_only &= m.version_only,
                        None => finding_ids.push((f, m.version_only)),
                    }
                }
                let mut list = matches.lock().unwrap_or_else(|p| p.into_inner());
                if list.len() < MATCHES_KEPT {
                    list.push(summary);
                }
            }
            if !finding_ids.is_empty() && wants(verification, template_severity(tpl.severity)) {
                let seed = crate::scan_verify::seed(id, finding_ids.len(), now_ms() as usize);
                let (outcome, note, flows) =
                    verify_template(&shared, &tpl, &target, &front, &report.matches, seed).await;
                let (engine, actor, verifier) =
                    (engine.clone(), shared.actor.clone(), "template-rerun");
                let _ = tokio::task::spawn_blocking(move || {
                    for (f, version_only) in finding_ids {
                        let (outcome, note) = if version_only {
                            version_outcome(outcome, &note)
                        } else {
                            (outcome, note.clone())
                        };
                        crate::scan_verify::note_verification(
                            &engine,
                            f,
                            &actor,
                            Some(id),
                            verifier,
                            outcome,
                            &flows,
                            &note,
                        );
                    }
                })
                .await;
            }
            let (n_matches, runs) = {
                let mut c = counts.lock().unwrap_or_else(|p| p.into_inner());
                c.0 += report.matches.len() as u64;
                c.1 += 1;
                *c
            };
            t2.lock().summary = Some(serde_json::json!({
                "matches": n_matches,
                "runs_done": runs,
                "runs": total_runs,
                "results": *matches.lock().unwrap_or_else(|p| p.into_inner()),
                "waf": shared.waf.summary(),
            }));
            t2.flush(false);
            Ok(())
        });
        while let Some(done) = set.try_join_next() {
            if let Ok(Err(e)) = done {
                failure = Some(e.message);
            }
        }
        if failure.is_some() {
            break;
        }
    }
    // Let runs in flight finish, unless cancelled.
    loop {
        if was_cancelled || failure.is_some() {
            set.abort_all();
        }
        tokio::select! {
            next = set.join_next() => match next {
                None => break,
                Some(Ok(Err(e))) => failure = Some(e.message),
                Some(_) => {}
            },
            _ = cancelled(ctl.clone()), if !was_cancelled => was_cancelled = true,
        }
    }
    let (n_matches, runs) = *counts.lock().unwrap_or_else(|p| p.into_inner());
    let results = matches.lock().unwrap_or_else(|p| p.into_inner()).clone();
    t.lock().summary = Some(serde_json::json!({
        "matches": n_matches,
        "runs_done": runs,
        "runs": plan.templates.len() as u64 * plan.parsed_targets.len() as u64,
        "templates": plan.templates.len(),
        "targets": plan.targets.len(),
        "results": results,
        "results_cut": n_matches as usize > results.len(),
        "waf": shared.waf.summary(),
    }));
    if let Some(why) = shared.waf.stop_reason() {
        t.request_stop(why);
    }
    t.finish(&live, was_cancelled, failure);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_that_look_secret_are_redacted() {
        assert_eq!(redact_template_value("4.2.1"), "4.2.1");
        assert_eq!(
            redact_template_value("Apache/2.4.41 (Ubuntu)"),
            "Apache/2.4.41 (Ubuntu)"
        );
        assert_ne!(redact_template_value("user:hunter2"), "user:hunter2");
        assert_ne!(
            redact_template_value("s3cr3t-Pa55word-xyz"),
            "s3cr3t-Pa55word-xyz"
        );
        assert_ne!(redact_template_value("hunter2"), "hunter2");
        assert_eq!(redact_template_value("wordpress"), "wordpress");
        assert_ne!(
            redact_template_value("1.2.3abcdefghijklmnop"),
            "1.2.3abcdefghijklmnop"
        );
        assert_ne!(
            redact_template_value("abcdefghijklmnopqrstuvwxyz012345"),
            "abcdefghijklmnopqrstuvwxyz012345"
        );
        assert_eq!(
            redact_url_query("http://a.test/x?u=admin&p=s3cr3t:pw"),
            format!(
                "http://a.test/x?u=admin&p={}",
                redact_template_value("s3cr3t:pw")
            )
        );
        assert_eq!(request_path("http://a.test:81/a/b?x=1"), "/a/b");
        assert_eq!(request_path("http://a.test"), "/");
    }
}
