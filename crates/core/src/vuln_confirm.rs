//! Confirming a CVE on the target (the "confirm job").
//!
//! **A vulnerable version is not a confirmed vulnerability.** Component
//! findings from [`crate::vuln`] are at most Low and never tier `confirmed`
//! from a version match alone. This job takes the active rules the data
//! links to a CVE and the templates in the project's folders whose
//! classification names it, runs them through the existing scanners (so
//! scope, budget, rate, approval and verification apply unchanged), and
//! records the result on the component's advisory: `demonstrated` (a check
//! showed it, with the finding it raised) or `not_reproduced` (a check ran
//! and did not). Only a `demonstrated` result makes a CVE `confirmed`. A CVE
//! with no check stays at version level and is reported as "no check
//! available". No template is shipped or downloaded.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use oxytalon_active::policy::{Policy, RuleSetting};
use oxytalon_checks::Filter;
use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_store::{
    COMPONENT_PAGE, ComponentQuery, FindingFilter, JobProgress, JobRecord, job_state_live, now_ms,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Engine;
use crate::active::{ActiveLimits, ActiveSpec, ActiveTargetSel, VerifyLevel};
use crate::jobs::{JobOp, LiveJob, Tracker, progress_of};
use crate::session::SessionSel;
use crate::templates::{TemplateLimits, TemplateScanSpec, TemplateTargets};
use crate::vuln::MODULE;

/// The job kind.
pub const KIND: &str = "confirm";

/// Which active rule demonstrates which CVE. A rule is not asked about its
/// CVE (the trait has none); this is the hand-kept link. Several rules may
/// cover one CVE (`CVE-2012-1823`), and a rule covers one CVE.
const CVE_RULES: &[(&str, &str)] = &[
    ("active/log4shell", "CVE-2021-44228"),
    ("active/text4shell", "CVE-2022-42889"),
    ("active/spring4shell", "CVE-2022-22965"),
    ("active/shellshock", "CVE-2014-6271"),
    (
        "active/source-code-disclosure-cve-2012-1823",
        "CVE-2012-1823",
    ),
    ("active/rce-cve-2012-1823", "CVE-2012-1823"),
    ("active/httpoxy", "CVE-2016-5385"),
];

/// Default request cap per child scan.
const DEFAULT_MAX_REQUESTS: u64 = 2000;
/// Largest request cap per child scan.
const MAX_REQUESTS: u64 = 100_000;
/// Default rate (requests a second) per child scan.
const DEFAULT_RATE: f64 = 10.0;

/// The request a client sends (JSON). One of `component` or `host` is
/// required; `vulnerabilities` narrows which CVEs are confirmed.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfirmReq {
    /// Confirm the CVEs of this one component.
    pub component: Option<i64>,
    /// Confirm the CVEs of every component on this host.
    pub host: Option<String>,
    /// With `host`: only this port (else the port with the most to confirm).
    pub port: Option<u16>,
    /// Only these CVEs (any id of an advisory matches).
    pub vulnerabilities: Vec<String>,
    /// Template directories besides the project's.
    pub dirs: Vec<PathBuf>,
    /// How hard a confirming finding is re-tested (`off`, `standard`,
    /// `thorough`); passed to the child scans.
    pub verification: Option<String>,
    pub rate: Option<f64>,
    pub max_requests: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub max_duration_ms: Option<u64>,
    /// Send through this session profile (logged in).
    pub session_profile: Option<String>,
    /// Only plan; send and store nothing.
    pub dry_run: bool,
}

/// What [`ConfirmReq`] resolves to.
pub struct ConfirmSpec {
    pub host: String,
    pub port: u16,
    pub base_url: String,
    /// Advisories to confirm, each with the checks that can demonstrate it.
    pub units: Vec<Unit>,
    /// The union of active rule ids any unit needs.
    pub active_rules: BTreeSet<String>,
    /// Whether any of those rules is intrusive.
    pub intrusive: bool,
    /// The union of template ids any unit needs.
    pub template_ids: BTreeSet<String>,
    pub dirs: Vec<PathBuf>,
    pub verification: VerifyLevel,
    pub rate: f64,
    pub max_requests: u64,
    pub timeout_ms: Option<u64>,
    pub max_duration_ms: Option<u64>,
    pub session: Option<SessionSel>,
}

/// One advisory to confirm and the checks that can.
pub struct Unit {
    pub component: i64,
    pub product: String,
    /// The primary CVE id of the advisory.
    pub cve: String,
    /// Every id of the advisory (aliases), so a test carries to all.
    pub ids: Vec<String>,
    pub active_rules: Vec<String>,
    pub template_ids: Vec<String>,
}

impl ConfirmSpec {
    /// Request estimate (an upper bound): the cap for each child that runs.
    pub fn planned(&self) -> u64 {
        let mut total = 0;
        if !self.active_rules.is_empty() {
            total += self.max_requests;
        }
        if !self.template_ids.is_empty() {
            total += self.max_requests;
        }
        total
    }

    fn config(&self) -> Value {
        json!({
            "host": self.host,
            "port": self.port,
            "advisories": self.units.len(),
            "active_rules": self.active_rules.iter().collect::<Vec<_>>(),
            "template_ids": self.template_ids.iter().collect::<Vec<_>>(),
            "intrusive": self.intrusive,
            "no_check": self.no_check(),
        })
    }

    /// The CVEs selected that no check can demonstrate.
    fn no_check(&self) -> Vec<&str> {
        self.units
            .iter()
            .filter(|u| u.active_rules.is_empty() && u.template_ids.is_empty())
            .map(|u| u.cve.as_str())
            .collect()
    }

    fn describe(&self) -> String {
        let no_check = self.no_check();
        let mut s = format!(
            "confirm {} advisory(s) on {}: {} active rule(s), {} template(s), ~{} requests",
            self.units.len(),
            self.base_url,
            self.active_rules.len(),
            self.template_ids.len(),
            self.planned(),
        );
        if self.intrusive {
            s = format!("OPT-IN to intrusive rules. {s}");
        }
        if !no_check.is_empty() {
            s.push_str(&format!("; no check available for {}", no_check.join(", ")));
        }
        s
    }
}

/// The CVE an active rule demonstrates, if any.
fn cve_of_rule(rule: &str) -> Option<&'static str> {
    CVE_RULES
        .iter()
        .find(|(id, _)| *id == rule)
        .map(|(_, cve)| *cve)
}

/// The active rule ids that can demonstrate any of these ids.
fn rules_for(ids: &[String]) -> Vec<String> {
    let set: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
    CVE_RULES
        .iter()
        .filter(|(_, cve)| set.contains(cve))
        .map(|(id, _)| (*id).to_string())
        .collect()
}

impl Engine {
    /// Resolve a [`ConfirmReq`] into a [`ConfirmSpec`] without sending or
    /// storing anything. Fails when nothing is left to confirm.
    pub fn plan_confirm(&self, r: &ConfirmReq) -> Result<ConfirmSpec, Error> {
        self.require_module(MODULE)?;
        let reader = self.reader();

        // Find the host, port and the components to look at.
        let (host, want_port) = match (&r.component, &r.host) {
            (Some(id), _) => {
                let c = reader
                    .components(&ComponentQuery {
                        host: None,
                        after: id - 1,
                        limit: 1,
                        ..Default::default()
                    })?
                    .into_iter()
                    .find(|c| c.id == *id)
                    .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no component {id}")))?;
                (c.host, Some(c.port))
            }
            (None, Some(h)) => (h.trim().to_ascii_lowercase(), r.port),
            (None, None) => {
                return Err(Error::invalid("give a component or a host to confirm"));
            }
        };
        if host.is_empty() {
            return Err(Error::invalid("give a component or a host to confirm"));
        }

        let mut components = reader.components(&ComponentQuery {
            host: Some(&host),
            with_advisories: true,
            limit: COMPONENT_PAGE,
            ..Default::default()
        })?;
        if let Some(id) = r.component {
            components.retain(|c| c.id == id);
        }
        if components.is_empty() {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("no components with advisories on {host}"),
            ));
        }

        // Templates whose classification names a CVE, by CVE id.
        // Templates are optional here: the active rules alone can confirm a
        // CVE. So "no template directories" is simply no templates, not an
        // error, unless the caller named a directory of their own.
        let dirs = match self.template_dirs(&r.dirs) {
            Ok(dirs) => dirs,
            Err(_) if r.dirs.is_empty() => Vec::new(),
            Err(e) => return Err(e),
        };
        let by_cve = templates_by_cve(&dirs)?;

        let want: BTreeSet<String> = r
            .vulnerabilities
            .iter()
            .map(|v| v.trim().to_owned())
            .collect();

        // Build a unit per advisory, grouped by port; pick the busiest port.
        let mut per_port: BTreeMap<u16, Vec<Unit>> = BTreeMap::new();
        for c in &components {
            if let Some(p) = want_port
                && c.port != p
            {
                continue;
            }
            let product = format!(
                "{}{}",
                c.name,
                c.version
                    .as_deref()
                    .map(|v| format!("@{v}"))
                    .unwrap_or_default()
            );
            for a in reader.component_advisories(c.id)? {
                if !want.is_empty() && !a.ids.iter().any(|i| want.contains(i)) {
                    continue;
                }
                let rules = rules_for(&a.ids);
                let templates: Vec<String> = a
                    .ids
                    .iter()
                    .filter_map(|i| by_cve.get(i))
                    .flatten()
                    .cloned()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                per_port.entry(c.port).or_default().push(Unit {
                    component: c.id,
                    product: product.clone(),
                    cve: a.id.clone(),
                    ids: a.ids.clone(),
                    active_rules: rules,
                    template_ids: templates,
                });
            }
        }

        // The port with the most checks to run wins when none was named.
        let (port, units) = per_port
            .into_iter()
            .max_by_key(|(_, u)| {
                u.iter()
                    .filter(|x| !x.active_rules.is_empty() || !x.template_ids.is_empty())
                    .count()
            })
            .ok_or_else(|| Error::new(ErrorCode::NotFound, "no advisories selected to confirm"))?;

        let mut active_rules = BTreeSet::new();
        let mut template_ids = BTreeSet::new();
        for u in &units {
            active_rules.extend(u.active_rules.iter().cloned());
            template_ids.extend(u.template_ids.iter().cloned());
        }
        let intrusive = {
            let all = self.all_active_rules();
            active_rules
                .iter()
                .any(|id| all.iter().any(|r| r.id() == id && r.intrusive()))
        };

        let scheme = reader
            .flow(
                components
                    .iter()
                    .find(|c| c.port == port)
                    .map_or(0, |c| c.last_flow),
            )
            .map(|f| f.scheme.as_str())
            .unwrap_or("https");
        let base_url = format!("{scheme}://{host}:{port}/");

        let session = r.session_profile.as_ref().map(|p| SessionSel {
            profile: p.clone(),
            snapshot: None,
        });

        Ok(ConfirmSpec {
            host,
            port,
            base_url,
            units,
            active_rules,
            intrusive,
            template_ids,
            dirs,
            verification: verify_of(r.verification.as_deref()),
            rate: r.rate.filter(|v| *v > 0.0).unwrap_or(DEFAULT_RATE),
            max_requests: r
                .max_requests
                .unwrap_or(DEFAULT_MAX_REQUESTS)
                .clamp(1, MAX_REQUESTS),
            timeout_ms: r.timeout_ms,
            max_duration_ms: r.max_duration_ms,
            session,
        })
    }

    /// The agent cost: the request estimate plus session macro extras.
    pub(crate) fn confirm_planned(&self, r: &ConfirmReq) -> Result<u64, Error> {
        let spec = self.plan_confirm(r)?;
        let mut total = spec.planned();
        if let Some(s) = &spec.session {
            let (_, cfg) = self.session_config(&s.profile)?;
            total = total.saturating_add(cfg.extra_requests(1));
        }
        Ok(total)
    }

    /// What [`Self::start_confirm`] would start, without sending or storing:
    /// id 0, state `preview`.
    pub fn preview_confirm(&self, actor: &Origin, r: &ConfirmReq) -> Result<JobRecord, Error> {
        let spec = self.plan_confirm(r)?;
        Ok(JobRecord {
            id: 0,
            kind: KIND.into(),
            actor: actor.to_string(),
            state: "preview".into(),
            target: spec.base_url.clone(),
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

    /// Start a confirm job now, as `actor` (agents come through
    /// [`Engine::perform`]).
    pub fn start_confirm(
        self: &Arc<Self>,
        actor: &Origin,
        r: ConfirmReq,
    ) -> Result<JobRecord, Error> {
        let spec = self.plan_confirm(&r)?;
        let config = spec.config();
        let job = self.store().create_job(
            actor,
            KIND,
            &spec.base_url,
            &[],
            &config,
            spec.planned(),
            "confirm.start",
            &config,
        )?;
        let (live, rx) = self.register_job(job.id, actor);
        self.publish_job(&job.actor, job.id, KIND, &progress_of(&job));
        let engine = self.clone();
        let actor = actor.clone();
        let id = job.id;
        tokio::spawn(async move {
            run(engine, id, actor, spec, live, rx).await;
        });
        Ok(job)
    }
}

/// Parse a verification level, defaulting to `standard`.
fn verify_of(s: Option<&str>) -> VerifyLevel {
    match s {
        Some("off") => VerifyLevel::Off,
        Some("thorough") => VerifyLevel::Thorough,
        _ => VerifyLevel::Standard,
    }
}

/// Template ids by every CVE id their classification names.
fn templates_by_cve(dirs: &[PathBuf]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let loaded = oxytalon_checks::load(dirs).map_err(|e| Error::invalid(e.to_string()))?;
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for t in &loaded.templates {
        for cve in &t.classification.cve_ids {
            out.entry(cve.clone()).or_default().push(t.id.clone());
        }
    }
    Ok(out)
}

/// Run the confirm job: start the child active and template scans, wait,
/// then record what each CVE's checks showed.
async fn run(
    engine: Arc<Engine>,
    id: i64,
    actor: Origin,
    spec: ConfirmSpec,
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
            total: spec.planned(),
            started_ms: Some(now_ms()),
            ..Default::default()
        }),
        last: std::sync::Mutex::new(std::time::Instant::now()),
        stop: std::sync::Mutex::new(None),
    };
    tracker.flush(true);

    let mut cancelled = false;
    let mut children: Vec<i64> = Vec::new();
    let mut fired: BTreeMap<String, i64> = BTreeMap::new();
    let mut notes: Vec<String> = Vec::new();
    let mut requests = 0u64;

    // The active-rule checks.
    if !spec.active_rules.is_empty() && !cancelled {
        match start_active_child(&engine, &actor, &spec) {
            Ok(child) => {
                children.push(child);
                match wait_for_child(&engine, &actor, child, &mut rx).await {
                    Waited::Cancelled => cancelled = true,
                    Waited::Done => {}
                    Waited::Gone => {}
                }
                requests += collect(&engine, child, &mut fired);
            }
            Err(e) => notes.push(format!("active rules not started: {}", e.message)),
        }
    }

    // The template checks.
    if !spec.template_ids.is_empty() && !cancelled {
        match start_template_child(&engine, &actor, &spec).await {
            Ok(child) => {
                children.push(child);
                match wait_for_child(&engine, &actor, child, &mut rx).await {
                    Waited::Cancelled => cancelled = true,
                    Waited::Done => {}
                    Waited::Gone => {}
                }
                requests += collect(&engine, child, &mut fired);
            }
            Err(e) => notes.push(format!("templates not started: {}", e.message)),
        }
    }

    // Record, per advisory, whether a check showed its CVE.
    let mut confirmed = 0usize;
    let mut not_reproduced = 0usize;
    let mut no_check = 0usize;
    if !cancelled {
        for u in &spec.units {
            let hit = demonstrated(&fired, u);
            if u.active_rules.is_empty() && u.template_ids.is_empty() {
                no_check += 1;
                continue;
            }
            match hit {
                Some((check, finding)) => {
                    if let Err(e) = engine.store().record_advisory_test(
                        &spec.host,
                        spec.port,
                        &u.ids,
                        "demonstrated",
                        Some(finding),
                        Some(&check),
                    ) {
                        tracing::warn!(error = %e, "confirm result not stored");
                    }
                    confirmed += 1;
                }
                None => {
                    let check = checks_label(u);
                    if let Err(e) = engine.store().record_advisory_test(
                        &spec.host,
                        spec.port,
                        &u.ids,
                        "not_reproduced",
                        None,
                        Some(&check),
                    ) {
                        tracing::warn!(error = %e, "confirm result not stored");
                    }
                    not_reproduced += 1;
                }
            }
        }
        // Compare the host's components again so advisories and the
        // component finding take the new results.
        if let Err(e) = engine.rematch_host(&spec.host, spec.port) {
            tracing::warn!(error = %e, "components not compared again after confirm");
        }
    }

    {
        let mut p = tracker.lock();
        p.sent = requests;
        p.summary = Some(json!({
            "host": spec.host,
            "port": spec.port,
            "advisories": spec.units.len(),
            "confirmed": confirmed,
            "not_reproduced": not_reproduced,
            "no_check": no_check,
            "children": children,
            "requests": requests,
            "notes": notes,
        }));
    }
    tracker.finish(&live, cancelled, None);
}

/// Build and start the child active scan over the host's subtree, with a
/// policy that enables only the mapped rules.
fn start_active_child(
    engine: &Arc<Engine>,
    actor: &Origin,
    spec: &ConfirmSpec,
) -> Result<i64, Error> {
    let mut rules = std::collections::BTreeMap::new();
    for id in &spec.active_rules {
        rules.insert(
            id.clone(),
            RuleSetting {
                enabled: Some(true),
                strength: None,
                threshold: None,
            },
        );
    }
    let policy = Policy {
        enabled: false,
        include_intrusive: spec.intrusive,
        rules,
        ..Policy::default()
    };
    let active = ActiveSpec {
        targets: ActiveTargetSel::Subtree {
            host: spec.host.clone(),
            path: String::new(),
        },
        policy,
        points: oxytalon_active::PointOptions::default(),
        limits: ActiveLimits {
            rate_per_s: spec.rate,
            max_requests: spec.max_requests,
            timeout_ms: spec.timeout_ms.unwrap_or(15_000),
            max_duration_ms: spec.max_duration_ms,
            ..ActiveLimits::default()
        },
        record_all: false,
        session: spec.session.clone(),
        found_inputs: false,
        scan_forms: true,
        verification: spec.verification,
        pool: None,
    };
    Ok(engine.start_active(actor, active)?.id)
}

/// Build and start the child template scan over the host base URL, filtered
/// to the templates that name the CVEs.
async fn start_template_child(
    engine: &Arc<Engine>,
    actor: &Origin,
    spec: &ConfirmSpec,
) -> Result<i64, Error> {
    let tspec = TemplateScanSpec {
        dirs: spec.dirs.clone(),
        filter: Filter {
            ids: spec.template_ids.iter().cloned().collect(),
            ..Filter::default()
        },
        targets: TemplateTargets {
            urls: vec![spec.base_url.clone()],
            from_sitemap: false,
            hosts: Vec::new(),
            api: None,
        },
        limits: TemplateLimits {
            rate_per_s: spec.rate,
            max_requests: spec.max_requests,
            ..TemplateLimits::default()
        },
        resolved: None,
        verification: spec.verification,
        pool: None,
        session: None,
    };
    Ok(engine.start_template_scan(actor, tspec).await?.id)
}

/// A unit is demonstrated when one of its checks raised a finding: an active
/// rule id, or `template:<id>`. Returns the check and finding.
fn demonstrated(fired: &BTreeMap<String, i64>, u: &Unit) -> Option<(String, i64)> {
    for r in &u.active_rules {
        if let Some(f) = fired.get(r) {
            return Some((r.clone(), *f));
        }
    }
    for t in &u.template_ids {
        let key = format!("template:{t}");
        if let Some(f) = fired.get(&key) {
            return Some((key, *f));
        }
    }
    None
}

/// The checks a unit ran, for a `not_reproduced` note.
fn checks_label(u: &Unit) -> String {
    let mut v: Vec<String> = u.active_rules.clone();
    v.extend(u.template_ids.iter().map(|t| format!("template:{t}")));
    v.join(", ")
}

/// Read a finished child job's findings into `fired` (check id to finding
/// id). Returns the requests it sent.
fn collect(engine: &Arc<Engine>, child: i64, fired: &mut BTreeMap<String, i64>) -> u64 {
    if let Ok(findings) = engine.store().findings(&FindingFilter {
        job_id: Some(child),
        limit: 0,
        ..Default::default()
    }) {
        for f in findings {
            // Keep the first finding per check that a confirm rule covers,
            // or any template finding.
            let interesting =
                cve_of_rule(&f.check_id).is_some() || f.check_id.starts_with("template:");
            if interesting {
                fired.entry(f.check_id).or_insert(f.id);
            }
        }
    }
    engine.get_job(child).map(|j| j.sent).unwrap_or(0)
}

enum Waited {
    Done,
    Cancelled,
    Gone,
}

/// Wait for a child job, propagating cancel and the kill switch.
async fn wait_for_child(
    engine: &Arc<Engine>,
    actor: &Origin,
    child: i64,
    rx: &mut tokio::sync::watch::Receiver<crate::jobs::Control>,
) -> Waited {
    let mut cancelling = false;
    loop {
        if !cancelling
            && (*rx.borrow_and_update() == crate::jobs::Control::Cancel
                || (matches!(actor, Origin::Agent(_)) && engine.agents_stopped()))
        {
            cancelling = true;
            let _ = engine.control_job(actor, child, JobOp::Cancel);
        }
        match engine.get_job(child) {
            Ok(j) if !job_state_live(&j.state) => {
                return if cancelling {
                    Waited::Cancelled
                } else {
                    Waited::Done
                };
            }
            Ok(_) => {}
            Err(_) => return Waited::Gone,
        }
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_millis(300)) => {}
            _ = rx.changed() => {}
        }
    }
}

/// Holds a unit against the `ConfirmReq` so `MAX_FINDINGS_LIMIT` is in scope
/// for tests of the demonstration logic without a live engine.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_map_to_their_cves() {
        assert_eq!(cve_of_rule("active/log4shell"), Some("CVE-2021-44228"));
        assert_eq!(cve_of_rule("active/httpoxy"), Some("CVE-2016-5385"));
        assert_eq!(cve_of_rule("active/nope"), None);
        // Both 2012-1823 rules map to the one CVE.
        let rs = rules_for(&["CVE-2012-1823".into()]);
        assert!(rs.contains(&"active/rce-cve-2012-1823".to_string()));
        assert!(rs.contains(&"active/source-code-disclosure-cve-2012-1823".to_string()));
        assert_eq!(rules_for(&["CVE-2000-0000".into()]), Vec::<String>::new());
    }

    #[test]
    fn a_fired_check_demonstrates_its_unit() {
        let u = Unit {
            component: 1,
            product: "apache@2.4.49".into(),
            cve: "CVE-2021-44228".into(),
            ids: vec!["CVE-2021-44228".into()],
            active_rules: vec!["active/log4shell".into()],
            template_ids: vec!["CVE-2021-1234".into()],
        };
        let mut fired = BTreeMap::new();
        assert!(demonstrated(&fired, &u).is_none());
        fired.insert("template:CVE-2021-1234".into(), 7);
        assert_eq!(
            demonstrated(&fired, &u),
            Some(("template:CVE-2021-1234".into(), 7))
        );
        fired.insert("active/log4shell".into(), 3);
        // An active rule is preferred (checked first).
        assert_eq!(
            demonstrated(&fired, &u),
            Some(("active/log4shell".into(), 3))
        );
    }
}
