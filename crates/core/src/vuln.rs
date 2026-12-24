//! Known vulnerabilities of what the targets run (module `vuln`): the
//! passive worker hands over the responses a person's browser or a crawl
//! fetched, `oxytalon_vuln` names the libraries, frameworks and server
//! software in them, and each version is compared with the vulnerability
//! data that ships with OxyTalon, or that of a feed ([`crate::vuln_feed`]).
//! Nothing is sent.
//!
//! **A vulnerable version is not a confirmed vulnerability.** A component
//! with known advisories gets one finding per host, Low at most and never
//! confirmed (`oxytalon_vuln::state`), that lists them. A component without
//! any is only listed.
//!
//! What an advisory needs besides the version (`oxytalon_vuln::conditions`)
//! is answered from what the responses of its host and port showed. When all
//! of it was seen, the finding is Medium at most and still not confirmed.
//! Whatever is new on a host has its other components compared again.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Weak;

use oxytalon_model::{
    Confidence, Dedup, Error, ErrorCode, Evidence as Shown, Issue, Location, Origin, Taxonomy,
    Tier, clip,
};
use oxytalon_scan::report::ComponentSummary;
use oxytalon_store::{
    COMPONENT_PAGE, Component, ComponentAdvisory, ComponentNeed, ComponentQuery, Finding,
    FindingFlow, FlowReader, FlowRecord, HostFact, NewComponent, NewVerification, VerifyOutcome,
    VerifyTrigger,
};
use oxytalon_vuln::conditions::{Host, Sighting};
use oxytalon_vuln::fingerprint::{Found, Page, Rules, Source};
use oxytalon_vuln::state::{Conditions, CveState, Evidence, Judged, Strength, Test, grade, judge};
use oxytalon_vuln::{Observed, Package, Precision, ScoreSource, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::jsminer::Mined;
use crate::vuln_feed::Knowledge;
use crate::{Engine, EventKind};

/// The module that gates everything here.
pub const MODULE: &str = "vuln";
/// The check id of a component's finding.
pub const CHECK: &str = "vuln/component";
/// The passive check this module replaces while it is on.
pub(crate) const SERVER_CHECK: &str = "server-version-vulnerable";
/// The passive check it replaces for libraries it knows a package for.
pub(crate) const LIBRARY_CHECK: &str = "vulnerable-js-library";

/// Bytes of a body looked at: large application bundles, not archives.
const MAX_BODY: usize = 4 << 20;
/// Longest name and version kept; both come from the target.
const MAX_NAME: usize = 200;
/// Longest text kept that showed a component.
const MAX_EVIDENCE: usize = 300;
/// Vulnerabilities a finding's description lists; `vuln show` has them all.
const LISTED: usize = 20;
/// Components listed when the caller names no limit.
const DEFAULT_LIMIT: usize = 200;

/// The verifier that refutes a finding newer data no longer supports.
const DATA_VERIFIER: &str = "vuln-data";

/// Whether a library of the Retire.js database is one the module compares
/// itself, so the passive check need not.
pub(crate) fn covers_library(rules: &Rules, name: &str) -> bool {
    matches!(rules.library(name), Some(Some(_)))
}

/// The word serde writes for a unit variant.
fn word(v: &impl Serialize) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        _ => String::new(),
    }
}

/// The variant a word stored by [`word`] names.
fn unword<T: serde::de::DeserializeOwned>(s: &str) -> Option<T> {
    serde_json::from_value(Value::String(s.to_owned())).ok()
}

fn evidence_of(c: &Component) -> Evidence {
    Evidence {
        precision: unword(&c.precision).unwrap_or(Precision::None),
        strength: unword(&c.strength).unwrap_or(Strength::Weak),
        backportable: c.backportable,
    }
}

fn location_of(source: &str) -> Location {
    match source {
        "header" | "cookie" => Location::ResponseHead,
        "url" => Location::Url,
        _ => Location::ResponseBody,
    }
}

fn source_label(s: ScoreSource) -> &'static str {
    match s {
        ScoreSource::Vendor => "vendor",
        ScoreSource::GitHub => "GitHub",
        ScoreSource::Cisa => "CISA",
        ScoreSource::Cna => "CVE record",
        ScoreSource::Nvd => "NVD",
        ScoreSource::Database => "database",
    }
}

/// What the data says about one version.
struct Matched {
    advisories: Vec<ComponentAdvisory>,
    verdicts: Vec<(CveState, Verdict, bool)>,
    /// Ranges that could not be compared with this version.
    undecided: usize,
}

fn compare(
    k: &Knowledge,
    package: &Package,
    seen: &Observed,
    host: &Host,
    tests: &BTreeMap<String, Test>,
) -> Matched {
    let mut out = Matched {
        advisories: Vec::new(),
        verdicts: Vec::new(),
        undecided: 0,
    };
    for m in k.data().database.lookup(package, seen) {
        let answer = k.conditions().answer(package, m.ids.iter().copied(), host);
        let conditions = answer
            .as_ref()
            .map_or(Conditions::Unknown, |a| a.conditions);
        let test = m.ids.iter().find_map(|id| tests.get(*id));
        let Some(state) = judge(&m.verdict, conditions, test) else {
            out.undecided += 1;
            continue;
        };
        let score = m.score();
        out.advisories.push(ComponentAdvisory {
            id: m.id.to_owned(),
            ids: m.ids.iter().map(|i| (*i).to_owned()).collect(),
            title: m.advisories.first().map_or("", |a| &a.title).to_owned(),
            state: match &state {
                CveState::Confirmed { .. } => "confirmed",
                CveState::NotReproduced { .. } => "not_reproduced",
                CveState::ConditionsSeen => "conditions_seen",
                CveState::VersionAffected => "version_affected",
            }
            .into(),
            conditions: word(&conditions),
            partial: matches!(m.verdict, Verdict::Possible { .. }),
            disputed: m.disputed,
            cvss_vector: score.map(|(s, _)| s.vector.clone()),
            cvss_version: score.map(|(_, v)| v.version().as_str().to_owned()),
            cvss_score: score.map(|(_, v)| f64::from(v.tenths()) / 10.0),
            cvss_source: score.map(|(s, _)| source_label(s.source).to_owned()),
            cwe: m.cwe(),
            exploited: m.exploited().map(str::to_owned),
            fixed: match &m.verdict {
                Verdict::Affected { fixed, .. } | Verdict::Possible { fixed } => {
                    fixed.as_ref().map(ToString::to_string)
                }
                _ => None,
            },
            data: k.name.clone(),
            finding_id: match &state {
                CveState::Confirmed { finding } => Some(*finding),
                _ => None,
            },
            note: answer.as_ref().map(|a| a.note.clone()).unwrap_or_default(),
            needs: answer.map_or_else(Vec::new, |a| {
                a.needs
                    .into_iter()
                    .map(|n| ComponentNeed {
                        what: n.what,
                        answer: word(&n.answer),
                        because: n.because,
                        flows: n.flows,
                    })
                    .collect()
            }),
        });
        out.verdicts.push((state, m.verdict, m.disputed));
    }
    // Those whose conditions were seen come first, so that a finding that
    // lists only some shows them.
    out.advisories.sort_by_key(|a| a.state != "conditions_seen");
    out
}

/// One vulnerability on one line: id, score, CWE, fixed version, title.
fn advisory_line(a: &ComponentAdvisory) -> String {
    let mut facts = Vec::new();
    if let Some(score) = a.cvss_score {
        let source = a.cvss_source.as_deref().unwrap_or("database");
        facts.push(format!("CVSS {score:.1} by {source}"));
    }
    if !a.cwe.is_empty() {
        let cwe: Vec<String> = a.cwe.iter().take(3).map(|c| format!("CWE-{c}")).collect();
        facts.push(cwe.join(", "));
    }
    if let Some(f) = &a.fixed {
        facts.push(format!("fixed in {f}"));
    }
    if let Some(day) = &a.exploited {
        facts.push(format!("exploited in the wild since {day}"));
    }
    if a.partial {
        facts.push("affects only some versions this may be".into());
    }
    if a.disputed {
        facts.push("sources disagree about this version".into());
    }
    let facts = if facts.is_empty() {
        String::new()
    } else {
        format!(" ({})", facts.join("; "))
    };
    let mut line = format!("{}{facts}: {}", a.id, clip(&a.title, 200));
    if !a.needs.is_empty() {
        let needs: Vec<String> = a.needs.iter().map(need_text).collect();
        let _ = write!(line, "\n  Needs: {}.", needs.join("; "));
    }
    if !a.note.is_empty() {
        let _ = write!(line, " {}", a.note);
    }
    line
}

/// One need and its answer, such as `HTTP/2 is on: seen (...)`.
fn need_text(n: &ComponentNeed) -> String {
    let answer = match n.answer.as_str() {
        "seen" => "seen",
        "not_seen" => "not the case here",
        _ => "not known",
    };
    if n.because.is_empty() {
        format!("{}: {answer}", n.what)
    } else {
        format!("{}: {answer} ({})", n.what, n.because.join(", "))
    }
}

fn reference(id: &str) -> String {
    if id.starts_with("CVE-") {
        format!("https://nvd.nist.gov/vuln/detail/{id}")
    } else {
        format!("https://osv.dev/vulnerability/{id}")
    }
}

/// A URL without what may be secret in it: user information, path parameters
/// (`;jsessionid=...`), the fragment, and the query but for the values that
/// name `version`.
fn bare_url(url: &str, version: Option<&str>) -> String {
    let url = url.split('#').next().unwrap_or(url);
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    let (origin, path) = match path.split_once("://") {
        Some((scheme, rest)) => {
            let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
            let host = host.rsplit('@').next().unwrap_or(host);
            (format!("{scheme}://{host}"), path)
        }
        None => (String::new(), path),
    };
    let segments: Vec<&str> = path
        .split('/')
        .map(|s| s.split(';').next().unwrap_or(s))
        .collect();
    let mut out = format!("{origin}{}", segments.join("/"));
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| version.is_some_and(|v| pair.contains(v)))
        .collect();
    if !kept.is_empty() {
        out.push('?');
        out.push_str(&kept.join("&"));
    }
    out
}

/// What tells one component's finding from another's on the host.
fn param_of(c: &Component) -> String {
    let product = c.package.as_deref().unwrap_or(&c.name);
    match &c.version {
        Some(v) => format!("{product}@{v}"),
        None => product.to_owned(),
    }
}

fn shown_as(c: &Component) -> String {
    match &c.version {
        Some(v) => format!("{} {v}", c.name),
        None => c.name.clone(),
    }
}

/// At most five ids, and how many more there are.
fn some(ids: &[&str]) -> String {
    let mut out = ids[..ids.len().min(5)].join(", ");
    if ids.len() > 5 {
        let _ = write!(out, " and {} more", ids.len() - 5);
    }
    out
}

/// The finding of a component and its tier, `None` when it has no known
/// advisories.
fn issue_of(c: &Component, m: &Matched) -> Option<(Issue, Tier)> {
    let evidence = evidence_of(c);
    let judged: Vec<Judged<'_>> = m
        .verdicts
        .iter()
        .map(|(state, verdict, disputed)| Judged {
            state,
            verdict,
            disputed: *disputed,
        })
        .collect();
    let g = grade(evidence, &judged)?;
    let n = m.advisories.len();
    let shown = shown_as(c);
    let mut text = format!(
        "Going by its version, {shown} is affected by {n} published {}. None of them was tried on \
         this target: a vulnerable version is not a confirmed vulnerability.",
        if n == 1 {
            "vulnerability"
        } else {
            "vulnerabilities"
        }
    );
    let met: Vec<&str> = m
        .advisories
        .iter()
        .filter(|a| a.state == "conditions_seen")
        .map(|a| a.id.as_str())
        .collect();
    if met.is_empty() {
        text.push_str(
            " It may not be reachable, or may need a feature or setting that is not in use here.",
        );
    } else {
        let _ = write!(
            text,
            " What {} {} besides the version was seen on this host; test it first. That still \
             does not show that it can be used.",
            some(&met),
            if met.len() == 1 { "needs" } else { "need" }
        );
    }
    let exploited: Vec<&str> = m
        .advisories
        .iter()
        .filter(|a| a.exploited.is_some())
        .map(|a| a.id.as_str())
        .collect();
    if !exploited.is_empty() {
        let _ = write!(
            text,
            " Known to be exploited elsewhere, by CISA's list: {}. That does not change this \
             finding's severity.",
            some(&exploited)
        );
    }
    if evidence.precision == Precision::Partial {
        text.push_str(" The exact version is not shown, so some may not apply.");
    }
    if c.backportable {
        text.push_str(
            " This is a distribution's build, which often holds the fixes under the old version \
             number.",
        );
    }
    if evidence.strength == Strength::Weak {
        text.push_str(" The version was read from a file name or URL, which can be wrong.");
    }
    let _ = write!(text, "\n\nSeen in: {}\n", c.urls.join(", "));
    for a in m.advisories.iter().take(LISTED) {
        let _ = write!(text, "\n- {}", advisory_line(a));
    }
    if n > LISTED {
        let _ = write!(
            text,
            "\n- and {} more (`oxytalon vuln show {}`)",
            n - LISTED,
            c.id
        );
    }
    let data = &m.advisories[0].data;
    let _ = write!(text, "\n\nVulnerability data: {data}.");
    let issue = Issue {
        check_id: CHECK.into(),
        title: format!("{shown} {}", g.title),
        severity: g.severity,
        // The store starts a finding of high confidence as likely, one of
        // low confidence as tentative.
        confidence: if g.tier >= Tier::Likely {
            Confidence::High
        } else {
            Confidence::Low
        },
        dedup: Dedup::Host,
        param: Some(param_of(c)),
        description: text,
        remediation: format!(
            "Update {} to a supported version without these advisories, or remove it when it is \
             not used. Until then, check for each whether the affected feature is in use.",
            c.name
        ),
        evidence: Shown {
            flow_id: None,
            location: location_of(&c.source),
            start: None,
            end: None,
            excerpt: c.evidence.clone(),
        },
        taxonomy: Taxonomy {
            // Dependency on a vulnerable third-party component.
            cwe: Some(1395),
            references: m
                .advisories
                .iter()
                .take(5)
                .map(|a| reference(&a.id))
                .collect(),
            ..Default::default()
        },
    };
    Some((issue, g.tier))
}

/// Compare the stored components again when they were compared with other
/// data than is in use. Sends nothing. It runs as the scan worker starts and
/// after the feed changed, so it holds the engine for one page at a time and
/// not at all when there is nothing to compare: an engine closed meanwhile
/// lets go of its project.
pub(crate) fn rematch_components(
    engine: &Weak<Engine>,
    reader: &FlowReader,
) -> Result<usize, Error> {
    // The data takes a moment to read: not for a project without any.
    if reader.component_counts()?.0 == 0 {
        return Ok(0);
    }
    let Some(name) = engine.upgrade().map(|e| e.knowledge().name.clone()) else {
        return Ok(0);
    };
    let (mut after, mut done) = (0, 0);
    loop {
        let page = reader.components_to_match(&name, after, 50)?;
        let Some(last) = page.last() else {
            return Ok(done);
        };
        after = last.id;
        let Some(engine) = engine.upgrade() else {
            return Ok(done);
        };
        if !engine.module_enabled(MODULE) {
            return Ok(done);
        }
        for c in &page {
            let again = reader.flow(c.last_flow);
            if let Err(e) = again.and_then(|f| engine.rematch_component(&f, c)) {
                tracing::warn!(component = c.id, error = %e, "component not compared again");
            } else {
                done += 1;
            }
        }
    }
}

impl Engine {
    /// Record the components a response shows, and a finding for each with
    /// known advisories. Failures are logged, never stop the scan.
    pub(crate) fn fingerprint_response(
        &self,
        flow: &FindingFlow<'_>,
        url: &str,
        status: u16,
        head: &[u8],
        body: &[u8],
        out: &mut Mined,
    ) {
        let headers = oxytalon_apimodel::observe::headers(head);
        let headers: Vec<(&str, &str)> = headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        let k = self.knowledge();
        let page = Page {
            url,
            status,
            headers: &headers,
            body: &body[..body.len().min(MAX_BODY)],
        };
        // A stream translated for an HTTP/1.1 target is stored as HTTP/1.1.
        let http2 = head.starts_with(b":");
        let facts: Vec<HostFact> = k
            .conditions()
            .observe(&page, http2)
            .into_iter()
            .map(|s| HostFact {
                fact: s.fact,
                evidence: oxytalon_scan::redact::redact_secrets(&s.evidence).into_owned(),
                flow: flow.id,
            })
            .collect();
        let mut due = false;
        if !facts.is_empty() {
            match self.store().record_host_facts(flow.host, flow.port, &facts) {
                Ok(new) => due |= new,
                Err(e) => tracing::warn!(flow = flow.id, error = %e, "host facts not stored"),
            }
        }
        for f in &k.fingerprints().identify(&page) {
            match self.record_found(flow, url, f, out) {
                Ok(tells) => due |= tells,
                Err(e) => tracing::warn!(flow = flow.id, error = %e, "component not stored"),
            }
        }
        if due && let Err(e) = self.rematch_host(flow.host, flow.port) {
            tracing::warn!(flow = flow.id, error = %e, "components not compared again");
        }
    }

    /// Compare the components of a host and port that something new there
    /// made due. Those this misses are compared at the next start.
    pub(crate) fn rematch_host(&self, host: &str, port: u16) -> Result<(), Error> {
        let due = {
            let name = self.knowledge().name.clone();
            let reader = self.reader();
            reader
                .components_to_match_on(host, port, &name)?
                .into_iter()
                .map(|c| Ok((reader.flow(c.last_flow)?, c)))
                .collect::<Result<Vec<_>, Error>>()?
        };
        for (flow, c) in &due {
            self.rematch_component(flow, c)?;
        }
        Ok(())
    }

    /// What the responses of a host and port showed.
    fn seen_on(&self, host: &str, port: u16) -> Result<Host, Error> {
        let reader = self.reader();
        let mut out = Host::default();
        for f in reader.host_facts(host, port)? {
            let at = Sighting {
                flow: f.flow,
                evidence: f.evidence,
            };
            out.facts.insert(f.fact, at);
        }
        for (purl, flow) in reader.host_packages(host, port)? {
            let at = Sighting {
                flow,
                evidence: String::new(),
            };
            out.packages.insert(Package::from_purl(&purl)?.0, at);
        }
        Ok(out)
    }

    /// The confirm-job test results for a host and port, by CVE id, so that
    /// `compare` can mark a demonstrated advisory confirmed and a failed one
    /// not reproduced. **This is the only input that confirms a CVE.**
    fn tests_on(&self, host: &str, port: u16) -> Result<BTreeMap<String, Test>, Error> {
        let mut out = BTreeMap::new();
        for t in self.reader().advisory_tests(host, port)? {
            let test = match t.outcome.as_str() {
                "demonstrated" => Test::Demonstrated {
                    finding: t.finding.unwrap_or_default(),
                },
                _ => Test::Failed {
                    check: t.check_id.unwrap_or_default(),
                    at_ms: t.at_ms,
                },
            };
            out.insert(t.vuln_id, test);
        }
        Ok(out)
    }

    /// Whether it is new and may answer what another component needs.
    fn record_found(
        &self,
        flow: &FindingFlow<'_>,
        url: &str,
        f: &Found,
        out: &mut Mined,
    ) -> Result<bool, Error> {
        let package = f.package.as_ref().map(|p| p.purl(None));
        let key = package
            .clone()
            .unwrap_or_else(|| format!("name:{}", f.name.to_lowercase()));
        if key.len() > MAX_NAME * 2 {
            return Ok(false);
        }
        let tells = f
            .package
            .as_ref()
            .is_some_and(|p| self.knowledge().conditions().asks_for(p));
        let cpe = f.cpe.as_ref().map(ToString::to_string);
        let version = f.version.as_deref().filter(|v| v.len() <= MAX_NAME);
        let precision = version
            .and_then(|_| f.observed())
            .map_or(Precision::None, |o| o.precision());
        // Findings and reports show both, so neither may carry a credential.
        let evidence = match f.source {
            Source::Url => bare_url(f.evidence.trim(), version),
            _ => f.evidence.trim().to_owned(),
        };
        let evidence = oxytalon_scan::redact::redact_secrets(&evidence);
        let recorded = self.store().record_component(&NewComponent {
            flow: flow.id,
            host: flow.host,
            port: flow.port,
            key: &key,
            name: &clip(&f.name, MAX_NAME),
            package: package.as_deref(),
            cpe: cpe.as_deref(),
            version: version.unwrap_or(""),
            precision: &word(&precision),
            strength: &word(&f.strength),
            strength_rank: f.strength as u8,
            source: &word(&f.source),
            evidence: &clip(&evidence, MAX_EVIDENCE),
            backportable: f.backportable,
            url: &clip(
                &bare_url(f.loaded_from.as_deref().unwrap_or(url), None),
                2048,
            ),
            tells,
        })?;
        let Some(recorded) = recorded else {
            return Ok(false);
        };
        let c = recorded.component;
        // Seen before and nothing changed: only count the flow.
        let known = !recorded.new
            && !recorded.stronger
            && c.data.as_deref() == Some(self.knowledge().name.as_str());
        if known && c.advisories == 0 {
            return Ok(false);
        }
        self.match_component(&c, flow, recorded.stronger, out)?;
        Ok(recorded.new && tells)
    }

    /// Compare a component's version with the data, raise or refresh its
    /// finding on `flow` and store the result. The result comes last: it says
    /// that the component was compared with this data, so one whose finding
    /// was not brought up to date (an error, or OxyTalon stopped) is compared
    /// again at the next start.
    fn match_component(
        &self,
        c: &Component,
        flow: &FindingFlow<'_>,
        refresh: bool,
        out: &mut Mined,
    ) -> Result<(), Error> {
        let k = self.knowledge();
        let name = k.name.as_str();
        let package = match &c.package {
            Some(p) => Package::from_purl(p)?.0,
            None => {
                return self.store().set_component_advisories(c.id, name, 0, &[]);
            }
        };
        let m = match &c.version {
            Some(v) => compare(
                &k,
                &package,
                &Observed::new(package.ecosystem(), v),
                &self.seen_on(&c.host, c.port)?,
                &self.tests_on(&c.host, c.port)?,
            ),
            None => Matched {
                advisories: Vec::new(),
                verdicts: Vec::new(),
                undecided: 0,
            },
        };
        let changed = c.data.as_deref() != Some(name);
        self.update_component_finding(c, &m, name, flow, changed || refresh, out)?;
        if changed {
            self.store()
                .set_component_advisories(c.id, name, m.undecided, &m.advisories)?;
        }
        Ok(())
    }

    /// Raise, refresh or withdraw a component's finding after a comparison.
    fn update_component_finding(
        &self,
        c: &Component,
        m: &Matched,
        name: &str,
        flow: &FindingFlow<'_>,
        refresh: bool,
        out: &mut Mined,
    ) -> Result<(), Error> {
        let Some((issue, tier)) = issue_of(c, m) else {
            return match c.finding_id {
                Some(id) => self.withdraw_component_finding(id, name),
                None => Ok(()),
            };
        };
        out.issues += 1;
        let recorded =
            self.store()
                .record_vuln_issues(flow, std::slice::from_ref(&issue), &Origin::System)?;
        let Some(r) = recorded.first() else {
            return Ok(());
        };
        if c.finding_id != Some(r.finding_id) {
            self.store().set_component_finding(c.id, r.finding_id)?;
        }
        let mut updated = false;
        if r.new {
            out.new_findings += 1;
        } else if refresh {
            updated = self.store().update_vuln_finding(r.finding_id, &issue)?;
            updated |= self.revive_component_finding(r.finding_id, tier, name)?;
        }
        if updated {
            self.publish(
                &Origin::System,
                EventKind::FindingChanged {
                    id: r.finding_id,
                    status: self
                        .finding(r.finding_id)?
                        .finding
                        .status
                        .as_str()
                        .to_string(),
                },
            );
        }
        if r.new || r.reopened {
            self.publish(
                &Origin::System,
                EventKind::FindingRaised {
                    id: r.finding_id,
                    check_id: issue.check_id.clone(),
                    title: crate::cut(issue.title.clone()),
                    severity: issue.severity.as_str().to_string(),
                    host: crate::cut(flow.host.to_string()),
                    flow_id: flow.id,
                    reopened: r.reopened,
                },
            );
        }
        Ok(())
    }

    /// Newer data lists nothing for a version it listed something for.
    fn withdraw_component_finding(&self, id: i64, data: &str) -> Result<(), Error> {
        if self.refuted_by_data(id)? {
            return Ok(());
        }
        self.store().record_verification(&NewVerification {
            finding_id: id,
            actor: &Origin::System,
            job_id: None,
            trigger: VerifyTrigger::Scan,
            verifier: DATA_VERIFIER,
            outcome: VerifyOutcome::Refuted,
            tier: None,
            flows: &[],
            note: Some(&format!("{data} lists no advisory for this version")),
        })?;
        Ok(())
    }

    /// Whether the last word on a finding, suppression apart, was newer
    /// data's.
    fn refuted_by_data(&self, id: i64) -> Result<bool, Error> {
        let detail = self.finding(id)?;
        let last = detail
            .verifications
            .iter()
            .find(|v| v.trigger != VerifyTrigger::Suppress);
        Ok(
            last.is_some_and(|v| {
                v.verifier == DATA_VERIFIER && v.outcome == VerifyOutcome::Refuted
            }),
        )
    }

    /// Data that lists something again takes back only what
    /// [`Self::withdraw_component_finding`] did: a refutation by a person or
    /// a check stays.
    fn revive_component_finding(&self, id: i64, tier: Tier, data: &str) -> Result<bool, Error> {
        if !self.refuted_by_data(id)? {
            return Ok(false);
        }
        self.store().record_verification(&NewVerification {
            finding_id: id,
            actor: &Origin::System,
            job_id: None,
            trigger: VerifyTrigger::Scan,
            verifier: DATA_VERIFIER,
            // The version matches again, which proves nothing.
            outcome: VerifyOutcome::Inconclusive,
            tier: Some(tier),
            flows: &[],
            note: Some(&format!("{data} lists advisories for this version again")),
        })?;
        Ok(true)
    }

    fn rematch_component(&self, flow: &FlowRecord, c: &Component) -> Result<(), Error> {
        self.match_component(
            c,
            &FindingFlow {
                id: c.last_flow,
                scheme: flow.scheme,
                host: &c.host,
                port: c.port,
                path: flow.path.split(';').next().unwrap_or("/"),
                started_ms: flow.started_ms,
            },
            true,
            &mut Mined::default(),
        )
    }

    /// `ListComponents` as JSON.
    pub fn vuln_components_json(&self, r: ComponentsReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let opt = |s: &'_ Option<String>| s.as_deref().map(str::trim).map(str::to_owned);
        let (host, contains, vulnerability) =
            (opt(&r.host), opt(&r.contains), opt(&r.vulnerability));
        let limit = match r.limit {
            0 => DEFAULT_LIMIT,
            n => n.min(COMPONENT_PAGE),
        };
        let reader = self.reader();
        let components = reader.components(&ComponentQuery {
            host: host.as_deref(),
            contains: contains.as_deref(),
            with_advisories: r.with_advisories,
            vulnerability: vulnerability.as_deref(),
            after: r.after,
            limit,
        })?;
        let (total, with_advisories) = reader.component_counts()?;
        let next = (components.len() == limit)
            .then(|| components.last().map(|c| c.id))
            .flatten();
        Ok(json!({
            "components": components,
            "total": total,
            "total_with_advisories": with_advisories,
            "next_after": next,
            "data": self.knowledge().info(),
            "note": NOTE,
        }))
    }

    /// `GetComponent` as JSON: the component, what is known about its
    /// version, and its finding.
    pub fn vuln_component_json(&self, r: ComponentReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let (c, advisories) = {
            let reader = self.reader();
            let c = reader.component(r.id)?.ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("no component with id {}", r.id),
                )
            })?;
            let advisories = reader.component_advisories(c.id)?;
            (c, advisories)
        };
        let finding = match c.finding_id {
            Some(id) => {
                let f = self.finding(id)?.finding;
                json!({
                    "id": f.id, "title": f.title, "severity": f.severity, "tier": f.tier,
                    "status": f.status,
                })
            }
            None => Value::Null,
        };
        Ok(json!({
            "component": c, "advisories": advisories, "finding": finding, "note": NOTE,
        }))
    }

    /// Component findings with what they stand on, for a report.
    pub(crate) fn component_summaries(
        &self,
        findings: Vec<Finding>,
    ) -> Result<Vec<ComponentSummary>, Error> {
        let reader = self.reader();
        findings
            .into_iter()
            .map(|finding| {
                let component = reader.component_of_finding(finding.id)?;
                let advisories = match &component {
                    Some(c) => reader.component_advisories(c.id)?,
                    None => Vec::new(),
                };
                Ok(ComponentSummary {
                    finding,
                    component,
                    advisories,
                })
            })
            .collect()
    }

    /// `LookupVulnerabilities` as JSON: what the data says about a product
    /// and version, whether or not a target runs it.
    pub fn vuln_lookup_json(&self, r: LookupReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let product = r.product.trim();
        let k = self.knowledge();
        let (packages, version) = packages_of(k.fingerprints().rules(), product, r.version.trim())?;
        let results: Vec<Value> = packages
            .iter()
            .map(|p| {
                let seen = Observed::new(p.ecosystem(), &version);
                let m = compare(&k, p, &seen, &Host::default(), &BTreeMap::new());
                json!({
                    "package": p.purl(None),
                    "name": p.name(),
                    "ecosystem": p.ecosystem().as_str(),
                    "version": version,
                    "precision": seen.precision(),
                    "advisories": m.advisories,
                    "undecided": m.undecided,
                })
            })
            .collect();
        Ok(json!({ "results": results, "data": k.info(), "note": NOTE }))
    }
}

/// Goes with every read, so that no client shows a match as more than it is.
const NOTE: &str = "Matches are by version: a vulnerable version is not a confirmed \
                    vulnerability, also when what it needs besides the version was seen.";

/// The packages a person means: a package URL, or a product OxyTalon knows
/// by name (one name can be a package in several registries).
fn packages_of(
    rules: &Rules,
    product: &str,
    version: &str,
) -> Result<(Vec<Package>, String), Error> {
    let need = |v: Option<String>| {
        v.filter(|v| !v.is_empty())
            .ok_or_else(|| Error::invalid("a version is needed, such as 1.24.0"))
    };
    let given = (!version.is_empty()).then(|| version.to_owned());
    if product.starts_with("pkg:") {
        let (p, v) = Package::from_purl(product)?;
        return Ok((vec![p], need(given.or(v))?));
    }
    if product.is_empty() {
        return Err(Error::invalid(
            "name a product, such as nginx or pkg:npm/jquery",
        ));
    }
    let mut out: Vec<Package> = Vec::new();
    let named = rules.products().iter().filter_map(|p| {
        let package = p.package.as_ref()?;
        (p.name.eq_ignore_ascii_case(product) || package.name().eq_ignore_ascii_case(product))
            .then_some(package)
    });
    for p in named.chain(rules.library(product).flatten()) {
        if !out.contains(p) {
            out.push(p.clone());
        }
    }
    if out.is_empty() {
        return Err(Error::new(
            ErrorCode::NotFound,
            format!(
                "OxyTalon knows no product named {product:?}; give its package URL, such as \
                 pkg:npm/{}",
                product.to_lowercase().replace(' ', "-")
            ),
        ));
    }
    Ok((out, need(given)?))
}

/// Which components to list.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ComponentsReq {
    pub host: Option<String>,
    /// Part of the name, package or CPE.
    pub contains: Option<String>,
    pub with_advisories: bool,
    /// Only components with this vulnerability (a CVE or another id of it).
    pub vulnerability: Option<String>,
    /// Ids after this one (`next_after` of the page before).
    pub after: i64,
    pub limit: usize,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ComponentReq {
    pub id: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LookupReq {
    /// A product's name or a package URL (which may hold the version).
    pub product: String,
    pub version: String,
}

#[cfg(test)]
mod tests {
    use super::bare_url;

    #[test]
    fn stored_urls_carry_no_credentials() {
        assert_eq!(
            bare_url(
                "https://me:pw@a.test:8443/x;jsessionid=1F/y?token=s3cret#t=2",
                None
            ),
            "https://a.test:8443/x/y"
        );
        assert_eq!(
            bare_url("/js/jquery.js?key=s3cret&ver=1.8.1", Some("1.8.1")),
            "/js/jquery.js?ver=1.8.1"
        );
        assert_eq!(
            bare_url("//cdn.test/a@1.2.3/b.js", None),
            "//cdn.test/a@1.2.3/b.js"
        );
        assert_eq!(bare_url("https://a.test?k=v", None), "https://a.test");
    }
}
