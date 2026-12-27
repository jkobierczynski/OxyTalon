//! Findings (migration 6): issues raised by checks, de-duplicated per check,
//! host, path (for host-wide checks: per host) and parameter, with every
//! flow that showed them linked as an occurrence. Status changes are
//! audited in the same transaction.

use oxytalon_model::{
    Confidence, Dedup, Error, ErrorCode, Evidence, FindingStatus, Issue, Origin, Scheme, Severity,
    Taxonomy, Tier,
};
use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;

use crate::{Store, append_audit_tx, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE findings (
    id            INTEGER PRIMARY KEY,
    dedup_key     TEXT NOT NULL UNIQUE,
    check_id      TEXT NOT NULL,
    title         TEXT NOT NULL,
    severity      TEXT NOT NULL,
    severity_rank INTEGER NOT NULL,
    confidence    TEXT NOT NULL,
    scheme        TEXT NOT NULL,
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL,
    path          TEXT NOT NULL,
    param         TEXT,
    url           TEXT NOT NULL,
    description   TEXT NOT NULL,
    remediation   TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'open',
    status_by     TEXT,
    status_ms     INTEGER,
    status_note   TEXT,
    raised_by     TEXT NOT NULL,
    occurrences   INTEGER NOT NULL DEFAULT 0,
    first_flow_id INTEGER,
    last_flow_id  INTEGER,
    created_ms    INTEGER NOT NULL,
    updated_ms    INTEGER NOT NULL
);
CREATE INDEX findings_rank ON findings (severity_rank DESC, id);
CREATE INDEX findings_host ON findings (host);

CREATE TABLE finding_occurrences (
    finding_id    INTEGER NOT NULL REFERENCES findings(id),
    flow_id       INTEGER NOT NULL,
    seen_ms       INTEGER NOT NULL,
    evidence_json TEXT,
    PRIMARY KEY (finding_id, flow_id)
) WITHOUT ROWID;
CREATE INDEX finding_occurrences_flow ON finding_occurrences (flow_id);

CREATE TABLE scan_state (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
"#;

/// Migration 10: classification of a finding (ZAP alert, CWE, WASC,
/// references), from the issue that created it. Older findings have none.
pub(crate) const TAXONOMY_MIGRATION: &str = r#"
ALTER TABLE findings ADD COLUMN zap_alert TEXT;
ALTER TABLE findings ADD COLUMN cwe INTEGER;
ALTER TABLE findings ADD COLUMN wasc INTEGER;
ALTER TABLE findings ADD COLUMN references_json TEXT;
"#;

/// Migration 11: where a finding comes from (`template` for template scans;
/// NULL, shown as `passive`, for the passive checks) and, for templates, the
/// template's details (id, tags, classification, what matched).
pub(crate) const SOURCE_MIGRATION: &str = r#"
ALTER TABLE findings ADD COLUMN source TEXT;
ALTER TABLE findings ADD COLUMN template_json TEXT;
"#;

/// The `source` of findings the passive checks raise.
pub const SOURCE_PASSIVE: &str = "passive";
/// The `source` of findings template scans raise.
pub const SOURCE_TEMPLATE: &str = "template";
/// The `source` of findings active-scan rules raise.
pub const SOURCE_ACTIVE: &str = "active";
/// The `source` of findings the access-control comparison raises.
pub const SOURCE_ACCESS: &str = "access";
/// The `source` of findings the sequencer raises (weak tokens).
pub const SOURCE_SEQUENCER: &str = "sequencer";
/// The `source` of findings workflows raise.
pub const SOURCE_WORKFLOW: &str = "workflow";
/// The `source` of findings WebAssembly extensions raise.
pub const SOURCE_EXTENSION: &str = "extension";
/// The `source` of findings Param Miner raises (hidden inputs found).
pub const SOURCE_MINER: &str = "miner";
/// The `source` of findings Highlighter rules raise (rules with `finding`).
pub const SOURCE_HIGHLIGHT: &str = "highlight";
/// The `source` of findings the Auth workbench raises (the redirect-URI scan).
pub const SOURCE_AUTH: &str = "auth";
/// The `source` of findings JS Miner raises from analysed JavaScript.
pub const SOURCE_JSMINER: &str = "jsminer";
/// The `source` of findings the request-smuggling scanner raises.
pub const SOURCE_SMUGGLE: &str = "smuggle";
/// `findings.source` for the API workbench's findings (conformance and
/// undocumented endpoints seen in traffic).
pub const SOURCE_API: &str = "api";
/// The `source` of findings the DOM security scanner raises (DOM XSS and the
/// other client-side classes).
pub const SOURCE_DOM: &str = "dom";
/// A component with known advisories: its version is affected, which is no
/// confirmed vulnerability (`oxytalon_vuln`).
pub const SOURCE_VULN: &str = "vuln";
/// The `source` of findings Collaborator Everywhere raises (an out-of-band
/// callback for a payload it injected into a trust header of proxied
/// traffic).
pub const SOURCE_EVERYWHERE: &str = "everywhere";
/// The `source` of findings the file-upload scanner raises (a file that was
/// served active, a path traversal, or an out-of-band callback confirming
/// execution, XXE or SSRF from an uploaded file).
pub const SOURCE_UPLOAD: &str = "upload";
/// The `source` of findings written by hand (`crate::manual`).
pub const SOURCE_MANUAL: &str = "manual";

/// Migration 12: for active-scan findings, the attack payload that
/// triggered the finding (first occurrence; redacted like evidence).
pub(crate) const PAYLOAD_MIGRATION: &str = r#"
ALTER TABLE findings ADD COLUMN payload TEXT;
"#;

/// Migration 34: verification. Every finding has a tier (how far it was
/// verified, apart from the person's status), set at first from its
/// confidence and source ([`initial_tier`]); `tier_note` says why it has
/// the tier it has. `proof_json` (the steps that reproduce it) and
/// `suppressed_by` (the suppression rule that hid it) are filled by the
/// verification engine and suppression rules. `finding_verifications` is
/// each finding's verification history. Refuted findings stay listed
/// (clients grey them out); a tier filter narrows.
pub(crate) const TIER_MIGRATION: &str = r#"
ALTER TABLE findings ADD COLUMN tier TEXT NOT NULL DEFAULT 'tentative';
ALTER TABLE findings ADD COLUMN tier_note TEXT;
ALTER TABLE findings ADD COLUMN proof_json TEXT;
ALTER TABLE findings ADD COLUMN suppressed_by TEXT;
UPDATE findings SET tier = CASE
    WHEN source = 'smuggle' AND confidence = 'high' THEN 'confirmed'
    WHEN confidence = 'high' THEN 'likely'
    WHEN confidence = 'medium'
        AND coalesce(source, 'passive') IN ('passive', 'template', 'api', 'highlight', 'jsminer', 'sequencer')
        THEN 'likely'
    ELSE 'tentative'
END;
CREATE INDEX findings_tier ON findings (tier);

CREATE TABLE finding_verifications (
    id          INTEGER PRIMARY KEY,
    finding_id  INTEGER NOT NULL REFERENCES findings(id),
    ts_ms       INTEGER NOT NULL,
    actor       TEXT NOT NULL,
    job_id      INTEGER,
    trigger     TEXT NOT NULL,
    verifier    TEXT NOT NULL,
    outcome     TEXT NOT NULL,
    tier_before TEXT NOT NULL,
    tier_after  TEXT NOT NULL,
    flows_json  TEXT NOT NULL,
    note        TEXT
);
CREATE INDEX finding_verifications_finding ON finding_verifications (finding_id, id);
"#;

/// Sources whose findings are observations of traffic, not the answer to an
/// attack: a medium-confidence one is `likely` from the start. Everything
/// else is `tentative` until verified (the SQL in [`TIER_MIGRATION`] says
/// the same for findings stored before it).
const OBSERVING_SOURCES: [&str; 6] = [
    SOURCE_PASSIVE,
    SOURCE_TEMPLATE,
    SOURCE_API,
    SOURCE_HIGHLIGHT,
    SOURCE_JSMINER,
    SOURCE_SEQUENCER,
];

/// The tier a finding starts with, before any verification: the smuggler's
/// all-rounds result is confirmed, high confidence is likely, medium is
/// likely for observations and tentative for attack results, low is
/// tentative.
pub fn initial_tier(confidence: Confidence, source: &str) -> Tier {
    match confidence {
        Confidence::High if source == SOURCE_SMUGGLE => Tier::Confirmed,
        Confidence::High => Tier::Likely,
        Confidence::Medium if OBSERVING_SOURCES.contains(&source) => Tier::Likely,
        _ => Tier::Tentative,
    }
}

/// Why a finding has its first tier, for `tier_note`.
fn initial_note(tier: Tier) -> &'static str {
    match tier {
        Tier::Confirmed => "confirmed by the scanner's own repeated rounds",
        Tier::Likely => "not verified; the rule's evidence is strong",
        _ => "not verified",
    }
}

/// What triggered a verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyTrigger {
    /// Verified by the scan that raised it.
    Scan,
    /// A retest job.
    Retest,
    /// A person set the tier by hand (audited).
    Manual,
    /// A suppression rule or a storm changed it (`crate::suppress`).
    Suppress,
}

impl VerifyTrigger {
    pub fn as_str(self) -> &'static str {
        match self {
            VerifyTrigger::Scan => "scan",
            VerifyTrigger::Retest => "retest",
            VerifyTrigger::Manual => "manual",
            VerifyTrigger::Suppress => "suppress",
        }
    }
}

/// What a verification concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyOutcome {
    /// An independent check reproduced it.
    Confirmed,
    /// It came back, but nothing independent confirmed it.
    Reproduced,
    /// Could not tell (unstable endpoint, errors, budget): the tier stays.
    Inconclusive,
    /// The payload did not cause it.
    Refuted,
    /// A retest did not see it again: perhaps fixed, perhaps not reached.
    /// The tier stays; the status changes only when asked
    /// ([`FindingStatus::Fixed`]).
    NotReproduced,
}

impl VerifyOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            VerifyOutcome::Confirmed => "confirmed",
            VerifyOutcome::Reproduced => "reproduced",
            VerifyOutcome::Inconclusive => "inconclusive",
            VerifyOutcome::Refuted => "refuted",
            VerifyOutcome::NotReproduced => "not_reproduced",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        [
            VerifyOutcome::Confirmed,
            VerifyOutcome::Reproduced,
            VerifyOutcome::Inconclusive,
            VerifyOutcome::Refuted,
            VerifyOutcome::NotReproduced,
        ]
        .into_iter()
        .find(|o| o.as_str() == s.trim())
        .ok_or_else(|| Error::invalid(format!("unknown verification outcome {s:?}")))
    }

    /// The tier this outcome gives a finding that had `before`.
    pub fn tier(self, before: Tier) -> Tier {
        match self {
            VerifyOutcome::Confirmed => Tier::Confirmed,
            // A reproduction never lowers a confirmed finding.
            VerifyOutcome::Reproduced if before == Tier::Confirmed => Tier::Confirmed,
            VerifyOutcome::Reproduced => Tier::Likely,
            VerifyOutcome::Inconclusive | VerifyOutcome::NotReproduced => before,
            VerifyOutcome::Refuted => Tier::Refuted,
        }
    }
}

/// One verification of a finding, to be recorded.
#[derive(Debug, Clone)]
pub struct NewVerification<'a> {
    pub finding_id: i64,
    pub actor: &'a Origin,
    pub job_id: Option<i64>,
    pub trigger: VerifyTrigger,
    /// The verifier that ran (`reflection`, `boolean`, ..., or `person`).
    pub verifier: &'a str,
    pub outcome: VerifyOutcome,
    /// For [`VerifyTrigger::Manual`]: the tier the person chose. Also names
    /// the tier when the ground for a refutation is gone. The outcome is then
    /// only recorded; without it the outcome decides.
    pub tier: Option<Tier>,
    /// The flows the verification sent.
    pub flows: &'a [i64],
    pub note: Option<&'a str>,
}

/// One row of a finding's verification history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verification {
    pub id: i64,
    pub finding_id: i64,
    pub ts_ms: i64,
    pub actor: String,
    pub job_id: Option<i64>,
    pub trigger: VerifyTrigger,
    pub verifier: String,
    pub outcome: VerifyOutcome,
    pub tier_before: Tier,
    pub tier_after: Tier,
    pub flows: Vec<i64>,
    pub note: Option<String>,
}

/// Verifications [`Store::finding`] returns (newest first).
pub const VERIFICATIONS_SHOWN: usize = 50;

/// Occurrences that keep their own evidence; later ones are counted and
/// linked to their flow only, so a noisy site does not grow the database.
pub const OCCURRENCE_EVIDENCE_MAX: i64 = 20;
/// Most findings one listing returns.
pub const MAX_FINDINGS_LIMIT: usize = 5000;
/// Occurrences returned by [`Store::finding`] (newest first).
pub const OCCURRENCES_SHOWN: usize = 50;

/// A de-duplicated finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub id: i64,
    pub check_id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    /// How far it was verified (see [`Tier`]).
    pub tier: Tier,
    /// Why it has that tier (the verifier's reason, or how it started).
    pub tier_note: Option<String>,
    /// The suppression rule that hides or downgrades it (see
    /// [`crate::suppress`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed_by: Option<String>,
    /// Its newest retest, if it had one (see [`LastRetest`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_retest: Option<LastRetest>,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// The path of the first occurrence (for host-wide checks, any path of the host).
    pub path: String,
    pub param: Option<String>,
    /// `scheme://host[:port]/path`, without the query (which may hold secrets).
    pub url: String,
    /// Host-wide (`host`) or per path (`path`).
    pub dedup: Dedup,
    pub description: String,
    pub remediation: String,
    /// Evidence of the first occurrence.
    pub evidence: Evidence,
    /// CWE, WASC, references and the ZAP alert, of the first occurrence.
    #[serde(flatten)]
    pub taxonomy: Taxonomy,
    pub status: FindingStatus,
    pub status_by: Option<String>,
    pub status_ms: Option<i64>,
    pub status_note: Option<String>,
    /// Who raised it: `system` for the passive scanner.
    pub raised_by: String,
    /// `passive` or `template`.
    pub source: String,
    /// For template findings: the template's id, tags, classification and
    /// what matched (first occurrence).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<serde_json::Value>,
    /// For active findings: the payload that triggered it (first occurrence).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    /// Distinct flows that showed it.
    pub occurrences: u64,
    pub first_flow_id: Option<i64>,
    pub last_flow_id: Option<i64>,
    pub created_ms: i64,
    pub updated_ms: i64,
}

/// A finding's newest retest: its outcome (`confirmed` and `reproduced`
/// mean still present), when, and the retest job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LastRetest {
    pub outcome: VerifyOutcome,
    pub ts_ms: i64,
    pub job_id: Option<i64>,
}

impl LastRetest {
    /// `still_present`, `not_reproduced` or `inconclusive`.
    pub fn verdict(&self) -> &'static str {
        match self.outcome {
            VerifyOutcome::Confirmed | VerifyOutcome::Reproduced => "still_present",
            VerifyOutcome::NotReproduced | VerifyOutcome::Refuted => "not_reproduced",
            VerifyOutcome::Inconclusive => "inconclusive",
        }
    }

    fn parse(text: &str) -> Option<LastRetest> {
        let mut it = text.split('|');
        let outcome = VerifyOutcome::parse(it.next()?).ok()?;
        let ts_ms = it.next()?.parse().ok()?;
        let job_id = it.next().and_then(|j| j.parse().ok());
        Some(LastRetest {
            outcome,
            ts_ms,
            job_id,
        })
    }
}

/// One flow that showed a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Occurrence {
    pub flow_id: i64,
    pub seen_ms: i64,
    /// Kept for the first [`OCCURRENCE_EVIDENCE_MAX`] occurrences.
    pub evidence: Option<Evidence>,
}

/// A finding with its newest occurrences.
#[derive(Debug, Clone, Serialize)]
pub struct FindingDetail {
    pub finding: Finding,
    /// Newest first, at most [`OCCURRENCES_SHOWN`].
    pub occurrences: Vec<Occurrence>,
    /// Newest first, at most [`VERIFICATIONS_SHOWN`].
    pub verifications: Vec<Verification>,
}

/// Which findings to list. Empty lists mean "any".
#[derive(Debug, Clone, Default)]
pub struct FindingFilter {
    pub severities: Vec<Severity>,
    pub min_severity: Option<Severity>,
    pub statuses: Vec<FindingStatus>,
    /// `example.com` or `*.example.com`.
    pub host: Option<oxytalon_model::HostPattern>,
    pub check_id: Option<String>,
    /// `passive` or `template`.
    pub source: Option<String>,
    /// Only these tiers. Empty means every tier: refuted findings are
    /// listed too (clients show them greyed out).
    pub tiers: Vec<Tier>,
    /// Only findings this job found: one of its flows (a job result's, or a
    /// flow tagged with the job) showed it, or the job verified or retested
    /// it. Not checked by [`FindingFilter::matches`] (it needs the store).
    pub job_id: Option<i64>,
    /// 0 means [`MAX_FINDINGS_LIMIT`].
    pub limit: usize,
    pub offset: usize,
}

impl FindingFilter {
    pub fn matches(&self, f: &Finding) -> bool {
        (self.severities.is_empty() || self.severities.contains(&f.severity))
            && self.min_severity.is_none_or(|m| f.severity >= m)
            && (self.statuses.is_empty() || self.statuses.contains(&f.status))
            && self.host.as_ref().is_none_or(|h| h.matches(&f.host))
            && self.check_id.as_ref().is_none_or(|c| *c == f.check_id)
            && self.source.as_ref().is_none_or(|s| *s == f.source)
            && (self.tiers.is_empty() || self.tiers.contains(&f.tier))
    }
}

/// The flow an issue was found in.
#[derive(Debug, Clone)]
pub struct FindingFlow<'a> {
    pub id: i64,
    pub scheme: Scheme,
    pub host: &'a str,
    pub port: u16,
    /// Path without the query.
    pub path: &'a str,
    pub started_ms: i64,
}

/// What recording one issue did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Recorded {
    pub finding_id: i64,
    /// A new finding was created.
    pub new: bool,
    /// This flow was not linked to the finding before.
    pub new_occurrence: bool,
    /// A finding marked fixed was seen again in a newer flow and is open again.
    pub reopened: bool,
}

/// Counts for [`Store::finding_counts`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FindingCounts {
    pub total: u64,
    /// Per severity, info to critical.
    pub by_severity: [u64; 5],
    pub open: u64,
    /// Per tier, refuted to confirmed (refuted ones are in `total` too).
    pub by_tier: [u64; 4],
}

/// Check, host, path (empty for host-wide checks) and parameter, joined by
/// `\x1f`; for a further alert of a ZAP rule (`10035-1`) its ref follows,
/// so two alerts of one check on one parameter stay two findings.
pub(crate) fn dedup_key(issue: &Issue, host: &str, path: &str) -> String {
    let path = match issue.dedup {
        Dedup::Host => "",
        Dedup::Path => path,
    };
    let mut key = format!(
        "{}\u{1f}{}\u{1f}{}\u{1f}{}",
        issue.check_id,
        host.to_ascii_lowercase(),
        path,
        issue.param.as_deref().unwrap_or("")
    );
    if let Some(alert) = issue
        .taxonomy
        .zap_alert
        .as_deref()
        .filter(|a| a.contains('-'))
    {
        key.push('\u{1f}');
        key.push_str(alert);
    }
    key
}

pub fn url_of(scheme: Scheme, host: &str, port: u16, path: &str) -> String {
    let default = matches!((scheme, port), (Scheme::Http, 80) | (Scheme::Https, 443));
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if default {
        format!("{}://{host}{path}", scheme.as_str())
    } else {
        format!("{}://{host}:{port}{path}", scheme.as_str())
    }
}

pub(crate) fn to_json<T: Serialize>(v: &T) -> Result<String, Error> {
    serde_json::to_string(v).map_err(|e| Error::internal(e.to_string()))
}

fn parse_enum<T: serde::de::DeserializeOwned>(s: &str, what: &str) -> rusqlite::Result<T> {
    serde_json::from_value(serde_json::Value::String(s.to_string())).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            format!("stored {what} {s:?} is not valid").into(),
        )
    })
}

const COLS: &str = "id, dedup_key, check_id, title, severity, confidence, scheme, host, port, path, \
    param, url, description, remediation, evidence_json, status, status_by, status_ms, status_note, \
    raised_by, occurrences, first_flow_id, last_flow_id, created_ms, updated_ms, zap_alert, cwe, wasc, \
    references_json, source, template_json, payload, tier, tier_note, suppressed_by, \
    (SELECT v.outcome || '|' || v.ts_ms || '|' || IFNULL(v.job_id, '') FROM finding_verifications v \
     WHERE v.finding_id = findings.id AND v.trigger = 'retest' ORDER BY v.id DESC LIMIT 1)";

fn finding_row(r: &Row<'_>) -> rusqlite::Result<Finding> {
    let key: String = r.get(1)?;
    let evidence: String = r.get(14)?;
    Ok(Finding {
        id: r.get(0)?,
        // A host-wide key has an empty path part.
        dedup: if key.split('\u{1f}').nth(2) == Some("") {
            Dedup::Host
        } else {
            Dedup::Path
        },
        check_id: r.get(2)?,
        title: r.get(3)?,
        severity: parse_enum(&r.get::<_, String>(4)?, "severity")?,
        confidence: parse_enum(&r.get::<_, String>(5)?, "confidence")?,
        scheme: r.get(6)?,
        host: r.get(7)?,
        port: r.get(8)?,
        path: r.get(9)?,
        param: r.get(10)?,
        url: r.get(11)?,
        description: r.get(12)?,
        remediation: r.get(13)?,
        evidence: serde_json::from_str(&evidence).map_err(|_| {
            rusqlite::Error::FromSqlConversionFailure(
                14,
                rusqlite::types::Type::Text,
                "stored evidence is not valid".into(),
            )
        })?,
        status: parse_enum(&r.get::<_, String>(15)?, "status")?,
        status_by: r.get(16)?,
        status_ms: r.get(17)?,
        status_note: r.get(18)?,
        raised_by: r.get(19)?,
        occurrences: r.get::<_, i64>(20)?.max(0) as u64,
        first_flow_id: r.get(21)?,
        last_flow_id: r.get(22)?,
        created_ms: r.get(23)?,
        updated_ms: r.get(24)?,
        taxonomy: Taxonomy {
            zap_alert: r.get(25)?,
            cwe: r.get(26)?,
            wasc: r.get(27)?,
            references: r
                .get::<_, Option<String>>(28)?
                .and_then(|j| serde_json::from_str(&j).ok())
                .unwrap_or_default(),
        },
        source: r
            .get::<_, Option<String>>(29)?
            .unwrap_or_else(|| SOURCE_PASSIVE.to_string()),
        template: r
            .get::<_, Option<String>>(30)?
            .and_then(|j| serde_json::from_str(&j).ok()),
        payload: r.get(31)?,
        tier: parse_enum(&r.get::<_, String>(32)?, "tier")?,
        tier_note: r.get(33)?,
        suppressed_by: r.get(34)?,
        last_retest: r
            .get::<_, Option<String>>(35)?
            .as_deref()
            .and_then(LastRetest::parse),
    })
}

/// A scan-to-scan diff: which findings the later scan saw again, which are
/// new, which it did not see again (still marked open, so the retest is on
/// you), and which were marked fixed and came back. "Seen by a scan" is an
/// occurrence of the finding in the scan's time window.
#[derive(Debug, Clone, Serialize)]
pub struct FindingDiff {
    /// Seen by both scans.
    pub still: Vec<Finding>,
    /// Seen by the later scan only, never marked fixed.
    pub new: Vec<Finding>,
    /// Seen by the earlier scan only. Not "fixed": the later scan may simply
    /// not have reached it, so the retest is on you.
    pub not_seen: Vec<Finding>,
    /// Marked fixed, seen again by the later scan.
    pub reopened: Vec<Finding>,
}

/// The WHERE conditions of [`FindingFilter`], as SQL appended to `WHERE
/// 1=1`. The host pattern is not SQL; apply it to the rows in Rust.
fn filter_sql(filter: &FindingFilter, args: &mut Vec<rusqlite::types::Value>) -> String {
    let mut arg = |v: rusqlite::types::Value| {
        args.push(v);
        format!("?{}", args.len())
    };
    let mut sql = String::new();
    if !filter.severities.is_empty() {
        let list: Vec<String> = filter
            .severities
            .iter()
            .map(|s| arg(i64::from(s.rank()).into()))
            .collect();
        sql.push_str(&format!(" AND severity_rank IN ({})", list.join(",")));
    }
    if let Some(m) = filter.min_severity {
        sql.push_str(&format!(
            " AND severity_rank >= {}",
            arg(i64::from(m.rank()).into())
        ));
    }
    if !filter.statuses.is_empty() {
        let list: Vec<String> = filter
            .statuses
            .iter()
            .map(|s| arg(s.as_str().to_string().into()))
            .collect();
        sql.push_str(&format!(" AND status IN ({})", list.join(",")));
    }
    if let Some(c) = &filter.check_id {
        sql.push_str(&format!(" AND check_id = {}", arg(c.clone().into())));
    }
    if let Some(src) = &filter.source {
        sql.push_str(&format!(
            " AND coalesce(source, '{SOURCE_PASSIVE}') = {}",
            arg(src.clone().into())
        ));
    }
    if !filter.tiers.is_empty() {
        let list: Vec<String> = filter
            .tiers
            .iter()
            .map(|t| arg(t.as_str().to_string().into()))
            .collect();
        sql.push_str(&format!(" AND tier IN ({})", list.join(",")));
    }
    if let Some(job) = filter.job_id {
        let j = arg(job.into());
        sql.push_str(&format!(
            " AND (id IN (SELECT o.finding_id FROM finding_occurrences o \
               JOIN job_results r ON r.flow_id = o.flow_id WHERE r.job_id = {j}) \
             OR id IN (SELECT o.finding_id FROM finding_occurrences o \
               JOIN flows fl ON fl.id = o.flow_id WHERE fl.job_id = {j}) \
             OR id IN (SELECT v.finding_id FROM finding_verifications v WHERE v.job_id = {j}))"
        ));
    }
    sql
}
impl Store {
    /// Record what the checks found in one flow, in one transaction.
    /// Recording the same flow again changes nothing (occurrences are
    /// unique per flow), so rescans are idempotent.
    pub fn record_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        self.record_issues_from(flow, issues, &[], &[], None, raised_by)
    }

    /// [`Self::record_issues`] for template findings: `source` is
    /// [`SOURCE_TEMPLATE`] and each issue has the template's details
    /// (kept from the first occurrence). De-duplicated the same way.
    pub fn record_template_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[(Issue, serde_json::Value)],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        let (list, details): (Vec<Issue>, Vec<Option<serde_json::Value>>) = issues
            .iter()
            .map(|(i, d)| (i.clone(), Some(d.clone())))
            .unzip();
        self.record_issues_from(flow, &list, &details, &[], Some(SOURCE_TEMPLATE), raised_by)
    }

    /// [`Self::record_issues`] for active-scan findings: `source` is
    /// [`SOURCE_ACTIVE`] and each issue has the payload that triggered it
    /// (`payloads` is parallel to `issues`; kept from the first occurrence).
    pub fn record_active_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        payloads: &[Option<String>],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        self.record_issues_from(flow, issues, &[], payloads, Some(SOURCE_ACTIVE), raised_by)
    }

    /// [`Self::record_issues`] for Collaborator Everywhere findings: `source`
    /// is [`SOURCE_EVERYWHERE`] and each issue's payload names the OAST
    /// payload that was injected into the header (`payloads` is parallel to
    /// `issues`).
    pub fn record_everywhere_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        payloads: &[Option<String>],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        self.record_issues_from(
            flow,
            issues,
            &[],
            payloads,
            Some(SOURCE_EVERYWHERE),
            raised_by,
        )
    }

    /// [`Self::record_issues`] for access-control findings: `source` is
    /// [`SOURCE_ACCESS`] and each issue's payload names the test profile that
    /// was served the resource (`payloads` is parallel to `issues`).
    pub fn record_access_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        payloads: &[Option<String>],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        self.record_issues_from(flow, issues, &[], payloads, Some(SOURCE_ACCESS), raised_by)
    }

    /// [`Self::record_issues`] for sequencer findings: `source` is
    /// [`SOURCE_SEQUENCER`] and each issue's payload names the token
    /// analysed (`payloads` is parallel to `issues`).
    pub fn record_sequencer_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        payloads: &[Option<String>],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        self.record_issues_from(
            flow,
            issues,
            &[],
            payloads,
            Some(SOURCE_SEQUENCER),
            raised_by,
        )
    }

    /// [`Self::record_issues`] for findings a workflow raised: `source` is
    /// [`SOURCE_WORKFLOW`]. De-duplicated the same way.
    pub fn record_workflow_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        self.record_issues_from(flow, issues, &[], &[], Some(SOURCE_WORKFLOW), raised_by)
    }

    /// [`Self::record_issues`] for findings an extension's passive check
    /// raised: `source` is [`SOURCE_EXTENSION`].
    pub fn record_extension_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        self.record_issues_from(flow, issues, &[], &[], Some(SOURCE_EXTENSION), raised_by)
    }

    /// [`Self::record_issues`] for hidden inputs Param Miner found:
    /// `source` is [`SOURCE_MINER`] and each issue's payload is the
    /// `name=value` that showed it (`payloads` is parallel to `issues`).
    pub fn record_miner_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        payloads: &[Option<String>],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        self.record_issues_from(flow, issues, &[], payloads, Some(SOURCE_MINER), raised_by)
    }

    /// [`Self::record_issues`] for the Auth workbench's redirect-URI scan:
    /// `source` is [`SOURCE_AUTH`] and each issue's payload is the accepted
    /// `redirect_uri` candidate (`payloads` is parallel to `issues`).
    pub fn record_auth_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        payloads: &[Option<String>],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        self.record_issues_from(flow, issues, &[], payloads, Some(SOURCE_AUTH), raised_by)
    }

    /// [`Self::record_issues`] for Highlighter rules that raise findings:
    /// `source` is [`SOURCE_HIGHLIGHT`].
    pub fn record_highlight_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        self.record_issues_from(flow, issues, &[], &[], Some(SOURCE_HIGHLIGHT), raised_by)
    }

    /// Record JS Miner's findings for one flow (the asset it was seen in);
    /// `source` is [`SOURCE_JSMINER`].
    pub fn record_jsminer_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        self.record_issues_from(flow, issues, &[], &[], Some(SOURCE_JSMINER), raised_by)
    }

    /// Record the API workbench's findings for one flow; `source` is
    /// [`SOURCE_API`].
    pub fn record_api_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        self.record_issues_from(flow, issues, &[], &[], Some(SOURCE_API), raised_by)
    }

    /// Record the DOM scanner's findings for one flow; `source` is
    /// [`SOURCE_DOM`]. Each issue's payload (parallel to `issues`) is the
    /// source → sink the scan exercised.
    pub fn record_dom_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        payloads: &[Option<String>],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        self.record_issues_from(flow, issues, &[], payloads, Some(SOURCE_DOM), raised_by)
    }

    /// Record a component's known advisories for one flow; `source` is
    /// [`SOURCE_VULN`].
    pub fn record_vuln_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        self.record_issues_from(flow, issues, &[], &[], Some(SOURCE_VULN), raised_by)
    }

    /// Gives a component's finding what newer vulnerability data, or a
    /// stronger sign of its version, says. Its status and tier stay: those
    /// are the person's and the verifications'. Says whether it changed.
    pub fn update_vuln_finding(&mut self, id: i64, issue: &Issue) -> Result<bool, Error> {
        let n = self
            .conn
            .execute(
                "UPDATE findings SET title = ?2, severity = ?3, severity_rank = ?4,
                    confidence = ?5, description = ?6, remediation = ?7, cwe = ?8,
                    references_json = ?9, updated_ms = ?10
                  WHERE id = ?1 AND source = ?11
                    AND (title <> ?2 OR severity <> ?3 OR confidence <> ?5
                         OR description <> ?6 OR remediation <> ?7)",
                params![
                    id,
                    issue.title,
                    issue.severity.as_str(),
                    issue.severity.rank(),
                    issue.confidence.as_str(),
                    issue.description,
                    issue.remediation,
                    issue.taxonomy.cwe,
                    (!issue.taxonomy.references.is_empty())
                        .then(|| to_json(&issue.taxonomy.references))
                        .transpose()?,
                    now_ms(),
                    SOURCE_VULN,
                ],
            )
            .map_err(db_err)?;
        Ok(n == 1)
    }

    /// [`Self::record_issues`] for the request-smuggling scanner: `source` is
    /// [`SOURCE_SMUGGLE`] and each issue's payload is the proof request
    /// (`payloads` is parallel to `issues`).
    pub fn record_smuggle_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        payloads: &[Option<String>],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        self.record_issues_from(flow, issues, &[], payloads, Some(SOURCE_SMUGGLE), raised_by)
    }

    /// [`Self::record_issues`] for the file-upload scanner: `source` is
    /// [`SOURCE_UPLOAD`] and each issue's payload (parallel to `issues`) is
    /// the variant filename or label that produced it.
    pub fn record_upload_issues(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        payloads: &[Option<String>],
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        self.record_issues_from(flow, issues, &[], payloads, Some(SOURCE_UPLOAD), raised_by)
    }

    fn record_issues_from(
        &mut self,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        details: &[Option<serde_json::Value>],
        payloads: &[Option<String>],
        source: Option<&str>,
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        if issues.is_empty() {
            return Ok(Vec::new());
        }
        let rules = self.live_suppress()?;
        let tx = self.conn.transaction().map_err(db_err)?;
        let out = Self::issues_tx(
            &tx, &rules, flow, issues, details, payloads, source, raised_by,
        )?;
        tx.commit().map_err(db_err)?;
        Ok(out)
    }

    /// Records `issues` in the caller's transaction.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn issues_tx(
        tx: &rusqlite::Transaction<'_>,
        rules: &crate::suppress::CompiledSuppress,
        flow: &FindingFlow<'_>,
        issues: &[Issue],
        details: &[Option<serde_json::Value>],
        payloads: &[Option<String>],
        source: Option<&str>,
        raised_by: &Origin,
    ) -> Result<Vec<Recorded>, Error> {
        let now = now_ms();
        let host = flow.host.to_ascii_lowercase();
        let mut out = Vec::with_capacity(issues.len());
        // Checks with a new per-path finding on this host: storm candidates.
        let mut storm_checks: Vec<&str> = Vec::new();
        for (n, issue) in issues.iter().enumerate() {
            let template_json = details
                .get(n)
                .and_then(Option::as_ref)
                .map(to_json)
                .transpose()?;
            let payload = payloads.get(n).and_then(Option::as_deref);
            let key = dedup_key(issue, &host, flow.path);
            let mut evidence = issue.evidence.clone();
            evidence.flow_id = Some(flow.id);
            let evidence_json = to_json(&evidence)?;
            let tier = initial_tier(issue.confidence, source.unwrap_or(SOURCE_PASSIVE));
            #[allow(clippy::type_complexity)]
            let existing: Option<(
                i64,
                String,
                Option<i64>,
                i64,
                i64,
                String,
                Option<String>,
                Option<String>,
            )> = tx
                .query_row(
                    "SELECT id, status, status_ms, occurrences, severity_rank, tier,
                        suppress_action, suppressed_tier
                     FROM findings WHERE dedup_key = ?1",
                    [&key],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(db_err)?;
            let (id, new, status, status_ms, count) = match existing {
                Some((id, status, status_ms, count, rank, was, action, own)) => {
                    // A stronger result raises the tier (the smuggler
                    // confirming what an earlier scan only suspected), never
                    // a refuted one: that needs a verification or a person.
                    // A suppressed finding keeps its rule's cap; the raise
                    // goes to the tier it gets back without the rule.
                    match action.as_deref() {
                        None => {
                            let was = Tier::parse(&was).unwrap_or(Tier::Tentative);
                            if was != Tier::Refuted && tier > was {
                                tx.execute(
                                    "UPDATE findings SET tier = ?2, tier_note = ?3 WHERE id = ?1",
                                    params![id, tier.as_str(), initial_note(tier)],
                                )
                                .map_err(db_err)?;
                            }
                        }
                        Some(a) => {
                            let own = own
                                .as_deref()
                                .and_then(|t| Tier::parse(t).ok())
                                .unwrap_or(Tier::Tentative);
                            if own != Tier::Refuted && tier > own {
                                tx.execute(
                                    "UPDATE findings SET tier = ?2, suppressed_tier = ?3 WHERE id = ?1",
                                    params![
                                        id,
                                        crate::suppress::effective(tier, Some(a)).as_str(),
                                        tier.as_str()
                                    ],
                                )
                                .map_err(db_err)?;
                            }
                        }
                    }
                    // An access-control match is Low until a scan is told the
                    // identity should be denied; that scan raises the same
                    // finding to its severity (never lowers it).
                    if source == Some(SOURCE_ACCESS) && i64::from(issue.severity.rank()) > rank {
                        tx.execute(
                            "UPDATE findings SET title = ?2, severity = ?3, severity_rank = ?4,
                                confidence = ?5, description = ?6 WHERE id = ?1",
                            params![
                                id,
                                issue.title,
                                issue.severity.as_str(),
                                issue.severity.rank(),
                                issue.confidence.as_str(),
                                issue.description,
                            ],
                        )
                        .map_err(db_err)?;
                    }
                    (id, false, status, status_ms, count)
                }
                None => {
                    tx.execute(
                        "INSERT INTO findings (dedup_key, check_id, title, severity, severity_rank,
                            confidence, scheme, host, port, path, param, url, description,
                            remediation, evidence_json, raised_by, created_ms, updated_ms,
                            zap_alert, cwe, wasc, references_json, source, template_json, payload,
                            tier, tier_note)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                            ?16, ?17, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)",
                        params![
                            key,
                            issue.check_id,
                            issue.title,
                            issue.severity.as_str(),
                            issue.severity.rank(),
                            issue.confidence.as_str(),
                            flow.scheme.as_str(),
                            host,
                            flow.port,
                            flow.path,
                            issue.param,
                            url_of(flow.scheme, &host, flow.port, flow.path),
                            issue.description,
                            issue.remediation,
                            evidence_json,
                            raised_by.to_string(),
                            now,
                            issue.taxonomy.zap_alert,
                            issue.taxonomy.cwe,
                            issue.taxonomy.wasc,
                            (!issue.taxonomy.references.is_empty())
                                .then(|| to_json(&issue.taxonomy.references))
                                .transpose()?,
                            source,
                            template_json,
                            payload,
                            tier.as_str(),
                            initial_note(tier),
                        ],
                    )
                    .map_err(db_err)?;
                    let id = tx.last_insert_rowid();
                    let target = crate::suppress::SuppressTarget {
                        check: &issue.check_id,
                        host: &host,
                        path: flow.path,
                        param: issue.param.as_deref(),
                        source: source.unwrap_or(SOURCE_PASSIVE),
                        evidence: &issue.evidence.excerpt,
                    };
                    if let Some(rule) = rules.matching(&target) {
                        crate::suppress::suppress_tx(
                            tx,
                            &Origin::System,
                            id,
                            rule,
                            tier,
                            tier,
                            now,
                        )?;
                    }
                    if issue.dedup == Dedup::Path
                        && !storm_checks.contains(&issue.check_id.as_str())
                    {
                        storm_checks.push(&issue.check_id);
                    }
                    (id, true, "open".to_string(), None, 0)
                }
            };
            let keep = (count < OCCURRENCE_EVIDENCE_MAX).then_some(evidence_json.as_str());
            let linked = tx
                .execute(
                    "INSERT OR IGNORE INTO finding_occurrences (finding_id, flow_id, seen_ms, evidence_json)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![id, flow.id, now, keep],
                )
                .map_err(db_err)?
                == 1;
            let mut reopened = false;
            if linked {
                tx.execute(
                    "UPDATE findings SET occurrences = occurrences + 1,
                        first_flow_id = coalesce(min(first_flow_id, ?2), ?2),
                        last_flow_id = coalesce(max(last_flow_id, ?2), ?2),
                        updated_ms = ?3
                     WHERE id = ?1",
                    params![id, flow.id, now],
                )
                .map_err(db_err)?;
                // Seen again after it was marked fixed: a regression.
                if status == "fixed" && status_ms.is_some_and(|ms| flow.started_ms > ms) {
                    tx.execute(
                        "UPDATE findings SET status = 'open', status_by = 'system', status_ms = ?2,
                            status_note = ?3 WHERE id = ?1",
                        params![id, now, format!("seen again in flow {}", flow.id)],
                    )
                    .map_err(db_err)?;
                    append_audit_tx(
                        tx,
                        &Origin::System,
                        "finding.reopen",
                        &serde_json::json!({
                            "id": id,
                            "check": issue.check_id,
                            "flow_id": flow.id,
                        }),
                        "ok",
                    )?;
                    reopened = true;
                }
            }
            out.push(Recorded {
                finding_id: id,
                new,
                new_occurrence: linked,
                reopened,
            });
        }
        for check in storm_checks {
            crate::suppress::storm_tx(tx, check, &host)?;
        }
        Ok(out)
    }

    /// Findings matching `filter`, most severe first (then oldest first).
    pub fn findings(&self, filter: &FindingFilter) -> Result<Vec<Finding>, Error> {
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        let where_sql = filter_sql(filter, &mut args);
        let limit = match filter.limit {
            0 => MAX_FINDINGS_LIMIT,
            n => n.min(MAX_FINDINGS_LIMIT),
        };
        let sql = format!(
            "SELECT {COLS} FROM findings WHERE 1=1{where_sql} ORDER BY severity_rank DESC, id"
        );
        let mut stmt = self.conn.prepare(&sql).map_err(db_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(args), finding_row)
            .map_err(db_err)?;
        // The host pattern is applied here (wildcards are not SQL patterns).
        let mut out = Vec::new();
        let mut skipped = 0;
        for r in rows {
            let f = r.map_err(db_err)?;
            if filter.host.as_ref().is_some_and(|h| !h.matches(&f.host)) {
                continue;
            }
            if skipped < filter.offset {
                skipped += 1;
                continue;
            }
            out.push(f);
            if out.len() == limit {
                break;
            }
        }
        Ok(out)
    }

    pub fn findings_diff(
        &self,
        was: (i64, i64),
        now: (i64, i64),
        filter: &FindingFilter,
    ) -> Result<FindingDiff, Error> {
        let q = |seen_was: bool,
                 seen_now: bool,
                 open_only: bool,
                 reopened: bool|
         -> Result<Vec<Finding>, Error> {
            let mut args: Vec<rusqlite::types::Value> = Vec::new();
            let where_sql = filter_sql(filter, &mut args);
            args.push(was.0.into());
            let a1 = args.len();
            args.push(was.1.into());
            let a2 = args.len();
            args.push(now.0.into());
            let a3 = args.len();
            args.push(now.1.into());
            let a4 = args.len();
            let was_seen = format!(
                "EXISTS (SELECT 1 FROM finding_occurrences ow WHERE ow.finding_id = findings.id \
                 AND ow.seen_ms BETWEEN ?{a1} AND ?{a2})"
            );
            let now_seen = format!(
                "EXISTS (SELECT 1 FROM finding_occurrences on_ WHERE on_.finding_id = findings.id \
                 AND on_.seen_ms BETWEEN ?{a3} AND ?{a4})"
            );
            let mut cond = match (seen_was, seen_now) {
                (true, true) => format!("{was_seen} AND {now_seen}"),
                (true, false) => format!("{was_seen} AND NOT {now_seen}"),
                (false, true) => format!("NOT {was_seen} AND {now_seen}"),
                (false, false) => format!("NOT {was_seen} AND NOT {now_seen}"),
            };
            match (open_only, reopened) {
                (true, false) => cond.push_str(" AND status != 'fixed'"),
                // The store reopens a fixed finding itself (status_by
                // "system", note "seen again in flow N"): only those are
                // reopens, not the findings a person set back to open.
                (false, true) => {
                    cond.push_str(" AND status_by = 'system' AND status = 'open'");
                    args.push(now.0.into());
                    let b1 = args.len();
                    args.push(now.1.into());
                    let b2 = args.len();
                    cond.push_str(&format!(" AND status_ms BETWEEN ?{b1} AND ?{b2}"));
                }
                (true, true) | (false, false) => {}
            }
            let sql = format!(
                "SELECT {COLS} FROM findings WHERE {cond}{where_sql} ORDER BY severity_rank DESC, id"
            );
            let mut stmt = self.conn.prepare(&sql).map_err(db_err)?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(args), finding_row)
                .map_err(db_err)?;
            let mut out = Vec::new();
            for r in rows {
                let f = r.map_err(db_err)?;
                if filter.host.as_ref().is_some_and(|h| !h.matches(&f.host)) {
                    continue;
                }
                out.push(f);
            }
            Ok(out)
        };
        Ok(FindingDiff {
            still: q(true, true, false, false)?,
            new: q(false, true, true, false)?,
            not_seen: q(true, false, false, false)?,
            reopened: q(false, true, false, true)?,
        })
    }

    pub fn finding(&self, id: i64) -> Result<FindingDetail, Error> {
        let finding = self
            .conn
            .query_row(
                &format!("SELECT {COLS} FROM findings WHERE id = ?1"),
                [id],
                finding_row,
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no finding with id {id}")))?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT flow_id, seen_ms, evidence_json FROM finding_occurrences
                 WHERE finding_id = ?1 ORDER BY flow_id DESC LIMIT ?2",
            )
            .map_err(db_err)?;
        let occurrences = stmt
            .query_map(params![id, OCCURRENCES_SHOWN as i64], |r| {
                let ev: Option<String> = r.get(2)?;
                Ok(Occurrence {
                    flow_id: r.get(0)?,
                    seen_ms: r.get(1)?,
                    evidence: ev.and_then(|e| serde_json::from_str(&e).ok()),
                })
            })
            .map_err(db_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db_err)?;
        let verifications = self.verifications(id, VERIFICATIONS_SHOWN)?;
        Ok(FindingDetail {
            finding,
            occurrences,
            verifications,
        })
    }

    /// Change a finding's status, audited as `finding.set_status` in the
    /// same transaction.
    pub fn set_finding_status(
        &mut self,
        actor: &Origin,
        id: i64,
        status: FindingStatus,
        note: Option<&str>,
    ) -> Result<Finding, Error> {
        let note = note.map(str::trim).filter(|n| !n.is_empty());
        let tx = self.conn.transaction().map_err(db_err)?;
        let (check, from): (String, String) = tx
            .query_row(
                "SELECT check_id, status FROM findings WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no finding with id {id}")))?;
        let now = now_ms();
        tx.execute(
            "UPDATE findings SET status = ?2, status_by = ?3, status_ms = ?4, status_note = ?5,
                updated_ms = ?4 WHERE id = ?1",
            params![id, status.as_str(), actor.to_string(), now, note],
        )
        .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "finding.set_status",
            &serde_json::json!({
                "id": id,
                "check": check,
                "from": from,
                "to": status.as_str(),
                "note": note,
            }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        Ok(self.finding(id)?.finding)
    }

    /// Record one verification of a finding and set its tier, in one
    /// transaction. The tier is the outcome's ([`VerifyOutcome::tier`]) or
    /// the one named; a [`VerifyTrigger::Manual`] one names what the person
    /// chose and is audited as `finding.set_tier`. Machine verifications are not audited
    /// (like findings themselves); their flows are recorded.
    pub fn record_verification(&mut self, v: &NewVerification<'_>) -> Result<Verification, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let out = Self::verification_tx(&tx, v)?;
        tx.commit().map_err(db_err)?;
        Ok(out)
    }

    /// [`Self::record_verification`] in the caller's transaction.
    pub(crate) fn verification_tx(
        tx: &rusqlite::Transaction<'_>,
        v: &NewVerification<'_>,
    ) -> Result<Verification, Error> {
        let note = v.note.map(str::trim).filter(|n| !n.is_empty());
        let (check, before, action, own): (String, String, Option<String>, Option<String>) = tx
            .query_row(
                "SELECT check_id, tier, suppress_action, suppressed_tier FROM findings WHERE id = ?1",
                [v.finding_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("no finding with id {}", v.finding_id),
                )
            })?;
        let before = Tier::parse(&before).unwrap_or(Tier::Tentative);
        // A suppressed finding is verified on the tier it has without its
        // rule; the rule still caps what is shown.
        let own = match (&action, own.as_deref()) {
            (Some(_), Some(t)) => Tier::parse(t).unwrap_or(before),
            _ => before,
        };
        let machine = match (v.trigger, v.tier) {
            (_, Some(t)) => t,
            (VerifyTrigger::Manual, None) => {
                return Err(Error::invalid("a manual verification names the tier"));
            }
            _ => v.outcome.tier(own),
        };
        let after = crate::suppress::effective(machine, action.as_deref());
        let now = now_ms();
        let flows = to_json(&v.flows)?;
        tx.execute(
            "INSERT INTO finding_verifications (finding_id, ts_ms, actor, job_id, trigger,
                verifier, outcome, tier_before, tier_after, flows_json, note)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                v.finding_id,
                now,
                v.actor.to_string(),
                v.job_id,
                v.trigger.as_str(),
                v.verifier,
                v.outcome.as_str(),
                before.as_str(),
                after.as_str(),
                flows,
                note,
            ],
        )
        .map_err(db_err)?;
        let id = tx.last_insert_rowid();
        if action.is_some() {
            // The note keeps naming the rule; the history row has the result.
            tx.execute(
                "UPDATE findings SET tier = ?2, suppressed_tier = ?3, updated_ms = ?4 WHERE id = ?1",
                params![v.finding_id, after.as_str(), machine.as_str(), now],
            )
            .map_err(db_err)?;
        } else {
            let tier_note = note.map(str::to_string).unwrap_or_else(|| {
                format!(
                    "{} by {} ({})",
                    v.outcome.as_str(),
                    v.verifier,
                    v.trigger.as_str()
                )
            });
            tx.execute(
                "UPDATE findings SET tier = ?2, tier_note = ?3, updated_ms = ?4 WHERE id = ?1",
                params![v.finding_id, after.as_str(), tier_note, now],
            )
            .map_err(db_err)?;
        }
        if v.trigger == VerifyTrigger::Manual {
            append_audit_tx(
                tx,
                v.actor,
                "finding.set_tier",
                &serde_json::json!({
                    "id": v.finding_id,
                    "check": check,
                    "from": before.as_str(),
                    "to": after.as_str(),
                    "note": note,
                }),
                "ok",
            )?;
        }
        Ok(Verification {
            id,
            finding_id: v.finding_id,
            ts_ms: now,
            actor: v.actor.to_string(),
            job_id: v.job_id,
            trigger: v.trigger,
            verifier: v.verifier.to_string(),
            outcome: v.outcome,
            tier_before: before,
            tier_after: after,
            flows: v.flows.to_vec(),
            note: note.map(str::to_string),
        })
    }

    /// Keep how a finding is re-tested (`oxytalon-verify`'s proof, as JSON).
    /// Not audited (machine data, like the finding itself).
    /// The stored finding an issue on `host` and `path` would be recorded
    /// as (the same de-duplication key), if there is one.
    pub fn finding_by_key(
        &self,
        issue: &Issue,
        host: &str,
        path: &str,
    ) -> Result<Option<i64>, Error> {
        self.conn
            .query_row(
                "SELECT id FROM findings WHERE dedup_key = ?1",
                [dedup_key(issue, host, path)],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)
    }

    pub fn set_finding_proof(&self, finding_id: i64, proof_json: &str) -> Result<(), Error> {
        let n = self
            .conn
            .execute(
                "UPDATE findings SET proof_json = ?2 WHERE id = ?1",
                params![finding_id, proof_json],
            )
            .map_err(db_err)?;
        if n == 0 {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("no finding with id {finding_id}"),
            ));
        }
        Ok(())
    }

    /// A finding's stored proof (JSON), if it has one.
    pub fn finding_proof(&self, finding_id: i64) -> Result<Option<String>, Error> {
        self.conn
            .query_row(
                "SELECT proof_json FROM findings WHERE id = ?1",
                [finding_id],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .map_err(db_err)
            .map(Option::flatten)
    }

    /// A finding's verification history, newest first, at most `limit`.
    pub fn verifications(&self, finding_id: i64, limit: usize) -> Result<Vec<Verification>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, finding_id, ts_ms, actor, job_id, trigger, verifier, outcome,
                    tier_before, tier_after, flows_json, note
                 FROM finding_verifications WHERE finding_id = ?1 ORDER BY id DESC LIMIT ?2",
            )
            .map_err(db_err)?;
        stmt.query_map(params![finding_id, limit as i64], |r| {
            Ok(Verification {
                id: r.get(0)?,
                finding_id: r.get(1)?,
                ts_ms: r.get(2)?,
                actor: r.get(3)?,
                job_id: r.get(4)?,
                trigger: parse_enum(&r.get::<_, String>(5)?, "trigger")?,
                verifier: r.get(6)?,
                outcome: parse_enum(&r.get::<_, String>(7)?, "outcome")?,
                tier_before: parse_enum(&r.get::<_, String>(8)?, "tier")?,
                tier_after: parse_enum(&r.get::<_, String>(9)?, "tier")?,
                flows: serde_json::from_str(&r.get::<_, String>(10)?).unwrap_or_default(),
                note: r.get(11)?,
            })
        })
        .map_err(db_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_err)
    }

    pub fn finding_counts(&self) -> Result<FindingCounts, Error> {
        let mut c = FindingCounts::default();
        let mut stmt = self
            .conn
            .prepare(
                "SELECT severity_rank, status = 'open', tier, count(*) FROM findings GROUP BY 1, 2, 3",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, bool>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })
            .map_err(db_err)?;
        for row in rows {
            let (rank, open, tier, n) = row.map_err(db_err)?;
            if let Ok(t) = Tier::parse(&tier) {
                c.by_tier[t as usize] += n.max(0) as u64;
            }
            let n = n.max(0) as u64;
            c.total += n;
            if let Some(slot) = c.by_severity.get_mut(rank.clamp(0, 4) as usize) {
                *slot += n;
            }
            if open {
                c.open += n;
            }
        }
        Ok(c)
    }

    /// A counter in `scan_state` (0 when unset).
    pub fn scan_state(&self, key: &str) -> Result<i64, Error> {
        Ok(self
            .conn
            .query_row("SELECT value FROM scan_state WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()
            .map_err(db_err)?
            .unwrap_or(0))
    }

    pub fn set_scan_state(&self, key: &str, value: i64) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT INTO scan_state (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map_err(db_err)?;
        Ok(())
    }

    /// Up to `limit` flow ids after `after`, ascending, and how many follow them.
    pub fn flow_ids_after(&self, after: i64, limit: usize) -> Result<(Vec<i64>, u64), Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM flows WHERE id > ?1 ORDER BY id LIMIT ?2")
            .map_err(db_err)?;
        let ids = stmt
            .query_map(params![after, limit as i64], |r| r.get(0))
            .map_err(db_err)?
            .collect::<Result<Vec<i64>, _>>()
            .map_err(db_err)?;
        let last = ids.last().copied().unwrap_or(after);
        let remaining: i64 = self
            .conn
            .query_row("SELECT count(*) FROM flows WHERE id > ?1", [last], |r| {
                r.get(0)
            })
            .map_err(db_err)?;
        Ok((ids, remaining.max(0) as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_model::{CapturedMessage, HttpVersion, Location, NewFlow};
    use std::time::Duration;

    fn issue(check: &str, dedup: Dedup, param: Option<&str>) -> Issue {
        Issue {
            check_id: check.into(),
            title: format!("{check} title"),
            severity: Severity::Low,
            confidence: Confidence::High,
            dedup,
            param: param.map(Into::into),
            description: "d".into(),
            remediation: "r".into(),
            evidence: Evidence {
                flow_id: None,
                location: Location::ResponseHead,
                start: Some(0),
                end: Some(4),
                excerpt: "HTTP".into(),
            },
            taxonomy: Taxonomy::default(),
        }
    }

    fn flow(id: i64, host: &'static str, path: &'static str) -> FindingFlow<'static> {
        FindingFlow {
            id,
            scheme: Scheme::Https,
            host,
            port: 443,
            path,
            started_ms: now_ms(),
        }
    }

    #[test]
    fn findings_start_with_a_tier_the_migration_agrees_with() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let sources = [
            None,
            Some(SOURCE_ACTIVE),
            Some(SOURCE_SMUGGLE),
            Some(SOURCE_TEMPLATE),
            Some(SOURCE_MINER),
            Some(SOURCE_API),
        ];
        let mut n = 0;
        for src in sources {
            for conf in [Confidence::Low, Confidence::Medium, Confidence::High] {
                n += 1;
                let mut i = issue(&format!("c{n}"), Dedup::Path, None);
                i.confidence = conf;
                s.record_issues_from(
                    &flow(n, "acme.test", "/"),
                    &[i],
                    &[],
                    &[],
                    src,
                    &Origin::System,
                )
                .unwrap();
            }
        }
        let all = |s: &Store| {
            let mut v = s
                .findings(&FindingFilter {
                    tiers: Tier::ALL.to_vec(),
                    ..Default::default()
                })
                .unwrap();
            v.sort_by_key(|f| f.id);
            v
        };
        let stored = all(&s);
        assert_eq!(stored.len(), 18);
        for f in &stored {
            assert_eq!(
                f.tier,
                initial_tier(f.confidence, &f.source),
                "{}",
                f.check_id
            );
        }
        assert_eq!(stored[2].tier, Tier::Likely, "passive high");
        assert_eq!(
            stored[1].tier,
            Tier::Likely,
            "passive medium is an observation"
        );
        assert_eq!(
            stored[4].tier,
            Tier::Tentative,
            "active medium is unverified"
        );
        assert_eq!(stored[8].tier, Tier::Confirmed, "smuggler all rounds");
        assert_eq!(stored[0].tier_note.as_deref(), Some("not verified"));
        // The migration's backfill gives findings stored before it the same tier.
        let start = TIER_MIGRATION.find("UPDATE findings SET tier").unwrap();
        let end = start + TIER_MIGRATION[start..].find("END;").unwrap() + 4;
        s.conn
            .execute_batch("UPDATE findings SET tier = 'refuted';")
            .unwrap();
        s.conn.execute_batch(&TIER_MIGRATION[start..end]).unwrap();
        let backfilled: Vec<Tier> = all(&s).iter().map(|f| f.tier).collect();
        let expected: Vec<Tier> = stored.iter().map(|f| f.tier).collect();
        assert_eq!(backfilled, expected);
    }

    #[test]
    fn a_job_filter_lists_the_findings_the_job_found() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let me = Origin::User("t".into());
        let mk = |s: &mut Store| {
            s.create_job(
                &me,
                "active_scan",
                "https://acme.test:443 HTTP/1.1",
                b"GET / HTTP/1.1\r\n\r\n",
                &serde_json::json!({}),
                1,
                "active.start",
                &serde_json::json!({}),
            )
            .unwrap()
            .id
        };
        let (job, other, retest) = (mk(&mut s), mk(&mut s), mk(&mut s));
        let mut ids = Vec::new();
        for (n, check) in ["a", "b", "c"].iter().enumerate() {
            let r = s
                .record_issues_from(
                    &flow(n as i64 + 1, "acme.test", "/"),
                    &[issue(check, Dedup::Path, None)],
                    &[],
                    &[],
                    Some(SOURCE_ACTIVE),
                    &Origin::System,
                )
                .unwrap();
            ids.push(r[0].finding_id);
        }
        // The job's results hold flow 1; the other job's flow 2.
        s.conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        for (j, f) in [(job, 1), (other, 2)] {
            s.conn
                .execute(
                    "INSERT INTO job_results (job_id, seq, flow_id, payloads_json) VALUES (?1, 0, ?2, '[]')",
                    [j, f],
                )
                .unwrap();
        }
        // A retest job verified finding c.
        s.record_verification(&NewVerification {
            finding_id: ids[2],
            actor: &me,
            job_id: Some(retest),
            trigger: VerifyTrigger::Retest,
            verifier: "generic",
            outcome: VerifyOutcome::Reproduced,
            tier: None,
            flows: &[],
            note: None,
        })
        .unwrap();
        let of = |s: &Store, j: i64| -> Vec<i64> {
            s.findings(&FindingFilter {
                job_id: Some(j),
                ..Default::default()
            })
            .unwrap()
            .iter()
            .map(|f| f.id)
            .collect()
        };
        assert_eq!(of(&s, job), vec![ids[0]]);
        assert_eq!(of(&s, other), vec![ids[1]]);
        assert_eq!(of(&s, retest), vec![ids[2]]);
        assert!(of(&s, 999).is_empty());
        assert_eq!(s.findings(&FindingFilter::default()).unwrap().len(), 3);
    }

    #[test]
    fn tiers_rise_with_stronger_results_and_verifications_set_them() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let mut weak = issue("smuggle/cl.te", Dedup::Path, Some("cl.te"));
        weak.confidence = Confidence::Low;
        let r = s
            .record_smuggle_issues(
                &flow(1, "acme.test", "/"),
                &[weak.clone()],
                &[],
                &Origin::System,
            )
            .unwrap();
        let id = r[0].finding_id;
        assert_eq!(s.finding(id).unwrap().finding.tier, Tier::Tentative);
        // A later scan confirms it: the tier rises, never falls.
        let mut strong = weak.clone();
        strong.confidence = Confidence::High;
        s.record_smuggle_issues(&flow(2, "acme.test", "/"), &[strong], &[], &Origin::System)
            .unwrap();
        assert_eq!(s.finding(id).unwrap().finding.tier, Tier::Confirmed);
        s.record_smuggle_issues(
            &flow(3, "acme.test", "/"),
            &[weak.clone()],
            &[],
            &Origin::System,
        )
        .unwrap();
        assert_eq!(s.finding(id).unwrap().finding.tier, Tier::Confirmed);

        // A refuting verification keeps it listed, with the reason.
        let actor = Origin::System;
        let v = s
            .record_verification(&NewVerification {
                finding_id: id,
                actor: &actor,
                job_id: Some(9),
                trigger: VerifyTrigger::Retest,
                verifier: "timing",
                outcome: VerifyOutcome::Refuted,
                tier: None,
                flows: &[11, 12],
                note: Some("the control was as slow"),
            })
            .unwrap();
        assert_eq!(
            (v.tier_before, v.tier_after),
            (Tier::Confirmed, Tier::Refuted)
        );
        assert_eq!(s.findings(&FindingFilter::default()).unwrap().len(), 1);
        assert!(
            s.findings(&FindingFilter {
                tiers: vec![Tier::Confirmed, Tier::Likely],
                ..Default::default()
            })
            .unwrap()
            .is_empty()
        );
        let refuted = s
            .findings(&FindingFilter {
                tiers: vec![Tier::Refuted],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(refuted.len(), 1);
        assert_eq!(
            refuted[0].tier_note.as_deref(),
            Some("the control was as slow")
        );
        // Even a stronger scan result does not lift a refuted finding.
        let mut strong = weak.clone();
        strong.confidence = Confidence::High;
        s.record_smuggle_issues(&flow(4, "acme.test", "/"), &[strong], &[], &Origin::System)
            .unwrap();
        assert_eq!(s.finding(id).unwrap().finding.tier, Tier::Refuted);
        // An inconclusive run keeps the tier; no audit for machine runs.
        let audit_before = s.audit_entries(1000).unwrap().len();
        s.record_verification(&NewVerification {
            finding_id: id,
            actor: &actor,
            job_id: None,
            trigger: VerifyTrigger::Scan,
            verifier: "generic",
            outcome: VerifyOutcome::Inconclusive,
            tier: None,
            flows: &[],
            note: None,
        })
        .unwrap();
        assert_eq!(s.finding(id).unwrap().finding.tier, Tier::Refuted);
        assert_eq!(s.audit_entries(1000).unwrap().len(), audit_before);

        // A person sets it by hand: audited.
        let person = Origin::User("t".into());
        assert!(
            s.record_verification(&NewVerification {
                finding_id: id,
                actor: &person,
                job_id: None,
                trigger: VerifyTrigger::Manual,
                verifier: "person",
                outcome: VerifyOutcome::Confirmed,
                tier: None,
                flows: &[],
                note: None,
            })
            .is_err()
        );
        s.record_verification(&NewVerification {
            finding_id: id,
            actor: &person,
            job_id: None,
            trigger: VerifyTrigger::Manual,
            verifier: "person",
            outcome: VerifyOutcome::Confirmed,
            tier: Some(Tier::Likely),
            flows: &[],
            note: Some("reproduced it in the browser"),
        })
        .unwrap();
        let d = s.finding(id).unwrap();
        assert_eq!(d.finding.tier, Tier::Likely);
        assert_eq!(d.verifications.len(), 3);
        assert_eq!(d.verifications[0].trigger, VerifyTrigger::Manual);
        assert_eq!(d.verifications[2].flows, [11, 12]);
        let audit = s.audit_entries(1000).unwrap();
        let last = audit.last().unwrap();
        assert_eq!(last.action, "finding.set_tier");
        assert_eq!(last.args["from"], "refuted");
        assert_eq!(last.args["to"], "likely");
        let c = s.finding_counts().unwrap();
        assert_eq!(c.by_tier[Tier::Likely as usize], 1);
        assert!(
            s.record_verification(&NewVerification {
                finding_id: 999,
                actor: &actor,
                job_id: None,
                trigger: VerifyTrigger::Scan,
                verifier: "generic",
                outcome: VerifyOutcome::Confirmed,
                tier: None,
                flows: &[],
                note: None,
            })
            .is_err()
        );
    }

    #[test]
    fn taxonomy_is_kept_and_further_zap_alerts_are_findings_of_their_own() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let with = |alert: &str| {
            let mut i = issue("hsts", Dedup::Host, None);
            i.taxonomy = Taxonomy {
                zap_alert: Some(alert.into()),
                cwe: Some(319),
                wasc: Some(15),
                references: vec!["https://example.test/hsts".into()],
            };
            i
        };
        s.record_issues(
            &flow(1, "acme.test", "/"),
            &[with("10035-1"), with("10035-2"), with("10035-2")],
            &Origin::System,
        )
        .unwrap();
        // The main alert of a rule keeps the key of a check without alerts.
        s.record_issues(
            &flow(2, "acme.test", "/"),
            &[with("10035"), issue("hsts", Dedup::Host, None)],
            &Origin::System,
        )
        .unwrap();
        let all = s.findings(&FindingFilter::default()).unwrap();
        let alerts: Vec<_> = all
            .iter()
            .map(|f| f.taxonomy.zap_alert.as_deref())
            .collect();
        assert_eq!(alerts, [Some("10035-1"), Some("10035-2"), Some("10035")]);
        let f = &s.finding(all[0].id).unwrap().finding;
        assert_eq!((f.taxonomy.cwe, f.taxonomy.wasc), (Some(319), Some(15)));
        assert_eq!(f.taxonomy.references, ["https://example.test/hsts"]);
        let json = serde_json::to_value(f).unwrap();
        assert_eq!(json["zap_alert"], "10035-1");
        assert_eq!(json["cwe"], 319);
    }

    #[test]
    fn active_findings_have_their_source_and_payload() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let a = issue("active/sql-injection", Dedup::Path, Some("query:id"));
        let r = s
            .record_active_issues(
                &flow(1, "acme.test", "/item"),
                std::slice::from_ref(&a),
                &[Some("1'".into())],
                &Origin::User("t".into()),
            )
            .unwrap();
        assert!(r[0].new);
        // The same rule, host, path and point again: one finding, the first payload kept.
        let again = s
            .record_active_issues(
                &flow(2, "acme.test", "/item"),
                std::slice::from_ref(&a),
                &[Some("1\"".into())],
                &Origin::User("t".into()),
            )
            .unwrap();
        assert_eq!(again[0].finding_id, r[0].finding_id);
        let f = s
            .findings(&FindingFilter {
                source: Some(SOURCE_ACTIVE.into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].source, "active");
        assert_eq!(f[0].payload.as_deref(), Some("1'"));
        assert_eq!(f[0].occurrences, 2);
        assert!(f[0].template.is_none());
        // Passive findings have no payload and are not listed as active.
        s.record_issues(
            &flow(3, "acme.test", "/"),
            &[issue("hsts", Dedup::Host, None)],
            &Origin::System,
        )
        .unwrap();
        let p = s
            .findings(&FindingFilter {
                source: Some(SOURCE_PASSIVE.into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(p.len(), 1);
        assert!(p[0].payload.is_none());
    }

    #[test]
    fn template_findings_have_their_source_and_details() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let details = serde_json::json!({ "template_id": "git-config", "tags": ["git"] });
        let t = issue("template:git-config", Dedup::Path, None);
        let r = s
            .record_template_issues(
                &flow(1, "acme.test", "/.git/config"),
                &[(t.clone(), details.clone())],
                &Origin::System,
            )
            .unwrap();
        assert!(r[0].new);
        // The same template on the same path again: one finding, two flows.
        let again = s
            .record_template_issues(
                &flow(2, "acme.test", "/.git/config"),
                &[(t, details.clone())],
                &Origin::System,
            )
            .unwrap();
        assert_eq!(again[0].finding_id, r[0].finding_id);
        assert!(!again[0].new);
        s.record_issues(
            &flow(3, "acme.test", "/"),
            &[issue("hsts", Dedup::Host, None)],
            &Origin::System,
        )
        .unwrap();
        let all = s.findings(&FindingFilter::default()).unwrap();
        assert_eq!(all.len(), 2);
        let only = |src: &str| {
            s.findings(&FindingFilter {
                source: Some(src.into()),
                ..Default::default()
            })
            .unwrap()
        };
        let tpl = only(SOURCE_TEMPLATE);
        assert_eq!(tpl.len(), 1);
        assert_eq!(tpl[0].source, "template");
        assert_eq!(tpl[0].template.as_ref(), Some(&details));
        assert_eq!(tpl[0].occurrences, 2);
        let passive = only(SOURCE_PASSIVE);
        assert_eq!(passive.len(), 1);
        assert_eq!(passive[0].source, "passive");
        assert!(passive[0].template.is_none());
        let f = s.finding(tpl[0].id).unwrap().finding;
        assert_eq!(f.template.as_ref(), Some(&details));
        assert!(
            FindingFilter {
                source: Some("template".into()),
                ..Default::default()
            }
            .matches(&f)
        );
    }

    #[test]
    fn deduplicated_counted_linked_and_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let sys = Origin::System;
        // One host-wide and one per-path issue on many pages of one site.
        for id in 1..=30 {
            let path: &'static str = if id % 2 == 0 { "/a" } else { "/b" };
            let r = s
                .record_issues(
                    &flow(id, "WWW.acme.test", path),
                    &[
                        issue("hsts", Dedup::Host, None),
                        issue("stack-trace", Dedup::Path, None),
                    ],
                    &sys,
                )
                .unwrap();
            assert_eq!(r[0].new, id == 1);
            assert!(r[0].new_occurrence);
        }
        // The same flows again (a rescan): nothing changes.
        for id in 1..=30 {
            let r = s
                .record_issues(
                    &flow(id, "www.acme.test", "/a"),
                    &[issue("hsts", Dedup::Host, None)],
                    &sys,
                )
                .unwrap();
            assert!(!r[0].new && !r[0].new_occurrence);
        }
        let all = s.findings(&FindingFilter::default()).unwrap();
        assert_eq!(all.len(), 3, "{all:#?}");
        let hsts = all.iter().find(|f| f.check_id == "hsts").unwrap();
        assert_eq!(hsts.occurrences, 30);
        assert_eq!(hsts.dedup, Dedup::Host);
        assert_eq!(hsts.host, "www.acme.test");
        assert_eq!((hsts.first_flow_id, hsts.last_flow_id), (Some(1), Some(30)));
        assert_eq!(hsts.url, "https://www.acme.test/b");
        let per_path: Vec<_> = all.iter().filter(|f| f.check_id == "stack-trace").collect();
        assert_eq!(per_path.len(), 2);
        assert!(per_path.iter().all(|f| f.occurrences == 15));
        // Parameters split findings.
        s.record_issues(
            &flow(31, "www.acme.test", "/"),
            &[issue("cookie-secure", Dedup::Host, Some("sid"))],
            &sys,
        )
        .unwrap();
        s.record_issues(
            &flow(32, "www.acme.test", "/"),
            &[issue("cookie-secure", Dedup::Host, Some("lang"))],
            &sys,
        )
        .unwrap();
        assert_eq!(s.findings(&FindingFilter::default()).unwrap().len(), 5);

        // Evidence is kept for the first occurrences only; all are linked.
        let d = s.finding(hsts.id).unwrap();
        assert_eq!(d.occurrences.len(), 30);
        assert_eq!(d.occurrences[0].flow_id, 30);
        assert!(d.occurrences[0].evidence.is_none());
        assert_eq!(
            d.occurrences
                .last()
                .unwrap()
                .evidence
                .as_ref()
                .unwrap()
                .flow_id,
            Some(1)
        );
        assert_eq!(d.finding.evidence.flow_id, Some(1));
    }

    #[test]
    fn status_changes_are_audited_and_fixed_reopens() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let r = s
            .record_issues(
                &flow(1, "a.test", "/"),
                &[issue("x", Dedup::Path, None)],
                &Origin::System,
            )
            .unwrap();
        let id = r[0].finding_id;
        let me = Origin::User("t".into());
        let f = s
            .set_finding_status(&me, id, FindingStatus::Fixed, Some(" patched "))
            .unwrap();
        assert_eq!(f.status, FindingStatus::Fixed);
        assert_eq!(f.status_by.as_deref(), Some("user:t"));
        assert_eq!(f.status_note.as_deref(), Some("patched"));
        let last = s.audit_entries(1).unwrap().pop().unwrap();
        assert_eq!(last.action, "finding.set_status");
        assert_eq!(last.args["from"], "open");
        assert_eq!(last.args["to"], "fixed");
        // An older flow does not reopen it; a newer one does.
        let mut old = flow(2, "a.test", "/");
        old.started_ms = 0;
        let r = s
            .record_issues(&old, &[issue("x", Dedup::Path, None)], &Origin::System)
            .unwrap();
        assert!(!r[0].reopened);
        let mut newer = flow(3, "a.test", "/");
        newer.started_ms = now_ms() + 1000;
        let r = s
            .record_issues(&newer, &[issue("x", Dedup::Path, None)], &Origin::System)
            .unwrap();
        assert!(r[0].reopened);
        assert_eq!(s.finding(id).unwrap().finding.status, FindingStatus::Open);
        assert_eq!(s.audit_entries(1).unwrap()[0].action, "finding.reopen");
        s.verify_audit().unwrap();
        assert_eq!(
            s.set_finding_status(&me, 99, FindingStatus::Open, None)
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );
    }

    #[test]
    fn filters() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let mut hi = issue("hi", Dedup::Path, None);
        hi.severity = Severity::High;
        s.record_issues(&flow(1, "a.acme.test", "/"), &[hi], &Origin::System)
            .unwrap();
        s.record_issues(
            &flow(2, "other.test", "/"),
            &[issue("lo", Dedup::Path, None)],
            &Origin::System,
        )
        .unwrap();
        let all = s.findings(&FindingFilter::default()).unwrap();
        assert_eq!(all[0].check_id, "hi", "most severe first");
        let f = |filter: FindingFilter| -> Vec<String> {
            s.findings(&filter)
                .unwrap()
                .into_iter()
                .map(|f| f.check_id)
                .collect()
        };
        assert_eq!(
            f(FindingFilter {
                min_severity: Some(Severity::Medium),
                ..Default::default()
            }),
            ["hi"]
        );
        assert_eq!(
            f(FindingFilter {
                severities: vec![Severity::Low],
                ..Default::default()
            }),
            ["lo"]
        );
        assert_eq!(
            f(FindingFilter {
                host: Some("*.acme.test".parse().unwrap()),
                ..Default::default()
            }),
            ["hi"]
        );
        assert_eq!(
            f(FindingFilter {
                statuses: vec![FindingStatus::Confirmed],
                ..Default::default()
            }),
            Vec::<String>::new()
        );
        assert_eq!(
            f(FindingFilter {
                limit: 1,
                offset: 1,
                ..Default::default()
            }),
            ["lo"]
        );
        let c = s.finding_counts().unwrap();
        assert_eq!((c.total, c.open, c.by_severity[3]), (2, 2, 1));
    }
    #[test]
    fn a_scan_diff_classifies_new_fixed_still_and_reopened() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let me = Origin::User("tester".into());
        let seen = |s: &mut Store, id: i64| {
            let f = s.flow_reader().unwrap().flow(id).unwrap();
            s.record_active_issues(
                &FindingFlow {
                    id: f.id.0,
                    scheme: f.scheme,
                    host: &f.host.clone(),
                    port: f.port,
                    path: &f.path.clone(),
                    started_ms: now_ms(),
                },
                &[issue("active/xss", Dedup::Path, None)],
                &[None],
                &me,
            )
            .unwrap();
        };

        // One finding per path: the dedup key is the path. Scans 1..3 send
        // their own requests, so each observation is its own flow.
        let targets = ["/a", "/b", "/c", "/b", "/a"];

        // Flows to hang occurrences on, one per observation.
        for target in targets {
            s.insert_flow(&NewFlow {
                origin: me.clone(),
                scheme: Scheme::Https,
                host: "lab.example.net".into(),
                port: 443,
                ip: None,
                http_version: HttpVersion::Http11,
                method: "GET".into(),
                target: target.to_string(),
                request: CapturedMessage {
                    head: format!("GET {target} HTTP/1.1\r\nHost: lab\r\n\r\n").into_bytes(),
                    body: Vec::new(),
                    body_truncated: false,
                    trailers: Vec::new(),
                },
                response: None,
                status: None,
                started_ms: now_ms(),
                ttfb_ms: None,
                duration_ms: None,
                tls: None,
                error: None,
                original_request: None,
                original_response: None,
                hooks: Vec::new(),
            })
            .unwrap();
        }

        // Scan 1 finds A (flow 1) and B (flow 2).
        let t0 = now_ms() - 1;
        seen(&mut s, 1);
        seen(&mut s, 2);
        let t1 = now_ms();

        // Scan 2 finds C (flow 3) and sees B again (flow 4).
        std::thread::sleep(Duration::from_millis(3));
        let t2 = now_ms();
        seen(&mut s, 3);
        seen(&mut s, 4);
        let t3 = now_ms();

        let d = s
            .findings_diff((t0, t1), (t2, t3), &FindingFilter::default())
            .unwrap();
        let ids = |v: &[Finding]| -> Vec<i64> { v.iter().map(|f| f.id).collect() };
        assert_eq!(d.still.len(), 1, "{d:?}");
        assert_eq!(d.new.len(), 1);
        assert_eq!(d.not_seen.len(), 1);

        // A person marks the fixed finding fixed; scan 3 sees it again.
        let a = ids(&d.not_seen)[0];
        s.set_finding_status(&me, a, FindingStatus::Fixed, Some("patched"))
            .unwrap();
        std::thread::sleep(Duration::from_millis(3));
        let t4 = now_ms();
        seen(&mut s, 5); // /a again (flow 5)
        let t5 = now_ms();
        let d = s
            .findings_diff((t2, t3), (t4, t5), &FindingFilter::default())
            .unwrap();
        assert_eq!(ids(&d.reopened), vec![a], "{d:?}");

        // The filter applies to both windows.
        let d = s
            .findings_diff(
                (t0, t1),
                (t2, t3),
                &FindingFilter {
                    check_id: Some("active/nope".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(d.still.is_empty() && d.new.is_empty() && d.not_seen.is_empty());
    }

    fn tier_of(s: &Store, id: i64) -> (Tier, Option<String>) {
        let f = s.finding(id).unwrap().finding;
        (f.tier, f.suppressed_by)
    }

    #[test]
    fn suppression_rules_hide_downgrade_and_give_tiers_back() {
        use crate::suppress::{SuppressAction, SuppressRule};
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let person = Origin::User("jurgen".into());
        let a = s
            .record_issues(
                &flow(1, "acme.test", "/a"),
                &[issue("zap/10038", Dedup::Path, None)],
                &Origin::System,
            )
            .unwrap()[0]
            .finding_id;
        let b = s
            .record_issues(
                &flow(2, "acme.test", "/b"),
                &[issue("zap/10020", Dedup::Path, Some("header:x"))],
                &Origin::System,
            )
            .unwrap()[0]
            .finding_id;
        assert_eq!(tier_of(&s, a), (Tier::Likely, None));
        let hide = SuppressRule {
            id: "csp".into(),
            enabled: true,
            check: Some("ZAP/10038".into()),
            host: Some("*.test".into()),
            path: None,
            param: None,
            source: Some("passive".into()),
            evidence: Some("^HTTP$".into()),
            action: SuppressAction::Hide,
            note: "accepted risk".into(),
        };
        let down = SuppressRule {
            id: "hdr".into(),
            check: None,
            source: None,
            host: None,
            evidence: None,
            param: Some("header:*".into()),
            action: SuppressAction::Downgrade,
            note: String::new(),
            ..hide.clone()
        };
        // A test reads only.
        let t = s
            .test_suppress_rules(vec![hide.clone(), down.clone()])
            .unwrap();
        assert_eq!((t[0].matches, t[0].finding_ids.clone()), (1, vec![a]));
        assert_eq!((t[1].matches, t[1].first), (1, 1));
        assert_eq!(tier_of(&s, a).1, None);

        let (_, applied) = s
            .set_suppress_rules(&person, vec![hide.clone(), down.clone()])
            .unwrap();
        assert_eq!((applied.suppressed, applied.restored), (2, 0));
        assert_eq!(tier_of(&s, a), (Tier::Refuted, Some("csp".into())));
        assert_eq!(tier_of(&s, b), (Tier::Tentative, Some("hdr".into())));
        let f = s.finding(a).unwrap();
        assert!(f.finding.tier_note.unwrap().contains("accepted risk"));
        assert_eq!(f.verifications[0].trigger, VerifyTrigger::Suppress);
        assert_eq!(f.verifications[0].verifier, "suppress:csp");
        let audit = s.audit_entries(10).unwrap();
        let e = audit
            .iter()
            .find(|e| e.action == "findings.suppress.set")
            .unwrap();
        assert_eq!(e.actor, person.to_string());
        assert_eq!(e.args["suppressed"], 2);

        // A new finding the rule matches is suppressed as it is recorded.
        let c = s
            .record_issues(
                &flow(3, "www.acme.test", "/c"),
                &[issue("zap/10038", Dedup::Path, None)],
                &Origin::System,
            )
            .unwrap()[0]
            .finding_id;
        assert_eq!(tier_of(&s, c), (Tier::Refuted, Some("csp".into())));

        // A verification while suppressed counts, under the cap.
        s.record_verification(&NewVerification {
            finding_id: b,
            actor: &Origin::System,
            job_id: None,
            trigger: VerifyTrigger::Retest,
            verifier: "generic",
            outcome: VerifyOutcome::Confirmed,
            tier: None,
            flows: &[],
            note: None,
        })
        .unwrap();
        assert_eq!(tier_of(&s, b), (Tier::Tentative, Some("hdr".into())));

        // Taking the rules away gives each its own tier back.
        let (_, applied) = s.set_suppress_rules(&person, vec![]).unwrap();
        assert_eq!((applied.suppressed, applied.restored), (0, 3));
        assert_eq!(tier_of(&s, a), (Tier::Likely, None));
        assert_eq!(tier_of(&s, b), (Tier::Confirmed, None));
        assert_eq!(tier_of(&s, c), (Tier::Likely, None));
        // Saving the same rules twice changes nothing the second time.
        s.set_suppress_rules(&person, vec![down.clone()]).unwrap();
        let (_, again) = s.set_suppress_rules(&person, vec![down]).unwrap();
        assert_eq!((again.suppressed, again.restored), (0, 0));
        assert_eq!(again.by_rule["hdr"], 1);
        // A bad rule saves nothing.
        assert!(
            s.set_suppress_rules(
                &person,
                vec![SuppressRule {
                    evidence: Some("(".into()),
                    ..hide
                }]
            )
            .is_err()
        );
        assert_eq!(s.suppress_rules().unwrap().len(), 1);
    }

    #[test]
    fn a_storm_of_one_evidence_is_downgraded() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let paths: Vec<&'static str> = (0..25)
            .map(|i| &*Box::leak(format!("/p{i}").into_boxed_str()))
            .collect();
        let mut ids = Vec::new();
        for (n, p) in paths.iter().enumerate() {
            let mut i = issue("zap/90022", Dedup::Path, None);
            if n == 0 {
                i.evidence.excerpt = "different".into();
            }
            ids.push(
                s.record_issues(&flow(n as i64 + 1, "acme.test", p), &[i], &Origin::System)
                    .unwrap()[0]
                    .finding_id,
            );
        }
        // At 21 paths it storms: the shared evidence is downgraded, the
        // odd one keeps its tier.
        assert_eq!(tier_of(&s, ids[0]).0, Tier::Likely);
        for id in &ids[1..] {
            let f = s.finding(*id).unwrap();
            assert_eq!(f.finding.tier, Tier::Tentative, "finding {id}");
            assert!(f.finding.tier_note.unwrap().starts_with("storm:"));
        }
        assert_eq!(
            s.finding(ids[24]).unwrap().verifications[0].verifier,
            "storm"
        );
        // Another host is not part of it.
        let other = s
            .record_issues(
                &flow(99, "other.test", "/p0"),
                &[issue("zap/90022", Dedup::Path, None)],
                &Origin::System,
            )
            .unwrap()[0]
            .finding_id;
        assert_eq!(tier_of(&s, other).0, Tier::Likely);
    }
}
