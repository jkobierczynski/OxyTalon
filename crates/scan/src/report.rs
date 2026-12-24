//! Reports over findings: Markdown, a self-contained HTML file, JSON and
//! SARIF 2.1.0. Hand-written: every value from the target or the store is
//! escaped for its format ([`escape_html`], [`escape_md`]); JSON and SARIF
//! go through serde_json. Evidence excerpts are redacted again here, so a
//! report never holds a secret in full even if a stored excerpt did.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use oxytalon_model::{FindingStatus, Severity, Tier};
use oxytalon_store::{Component, ComponentAdvisory, Finding};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::redact::redact_secrets;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Markdown,
    Html,
    Json,
    Sarif,
}

impl Format {
    pub fn parse(s: &str) -> Result<Self, oxytalon_model::Error> {
        match s.trim().to_ascii_lowercase().as_str() {
            "md" | "markdown" => Ok(Format::Markdown),
            "html" => Ok(Format::Html),
            "json" => Ok(Format::Json),
            "sarif" => Ok(Format::Sarif),
            other => Err(oxytalon_model::Error::invalid(format!(
                "unknown report format {other:?}; use md, html, json or sarif"
            ))),
        }
    }

    pub fn media_type(self) -> &'static str {
        match self {
            Format::Markdown => "text/markdown; charset=utf-8",
            Format::Html => "text/html; charset=utf-8",
            Format::Json => "application/json",
            Format::Sarif => "application/sarif+json",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Format::Markdown => "md",
            Format::Html => "html",
            Format::Json => "json",
            Format::Sarif => "sarif",
        }
    }
}

/// The audit log's hash chain, checked when the report was made.
#[derive(Debug, Clone, Serialize)]
pub struct AuditCheck {
    pub ok: bool,
    /// Entries checked (when ok).
    pub entries: u64,
    /// Why it failed (when not ok).
    pub error: Option<String>,
}

/// Everything a report shows.
#[derive(Debug, Clone, Serialize)]
pub struct ReportInput {
    pub tool_version: String,
    pub project: String,
    pub engagement: Option<String>,
    pub engagement_opened_ms: Option<i64>,
    /// One line per scope layer and rule.
    pub scope: Vec<String>,
    pub generated_ms: i64,
    pub generated_by: String,
    /// Human-readable filters applied (empty: all findings).
    pub filters: Vec<String>,
    pub audit: AuditCheck,
    /// The lowest tier in the report's body: findings below it are listed
    /// in the appendix.
    pub min_tier: Tier,
    /// Most severe first. At `min_tier` or above.
    pub findings: Vec<Finding>,
    /// Findings below `min_tier` (tentative, refuted), most severe first:
    /// listed for completeness, without details.
    pub appendix: Vec<Finding>,
    /// How to reproduce each finding of the body, by finding id.
    pub reproduce: BTreeMap<i64, Reproduction>,
    /// Coverage of the stored API models (API workbench), when any.
    pub api_coverage: Vec<ApiCoverageSummary>,
    /// Components whose version has known advisories, at `min_tier` or
    /// above: a section of their own, counted with no severity, because a
    /// version match is not a confirmed vulnerability.
    pub components: Vec<ComponentSummary>,
}

/// One component finding, with what it stands on.
#[derive(Debug, Clone, Serialize)]
pub struct ComponentSummary {
    pub finding: Finding,
    pub component: Option<Component>,
    pub advisories: Vec<ComponentAdvisory>,
}

/// Most advisories a report names per component (JSON holds them all).
pub const MAX_ADVISORIES_LISTED: usize = 20;

const COMPONENTS_NOTE: &str = "Software found in the traffic whose version has published advisories. \
     These are version matches, not confirmed vulnerabilities: whether one can be exploited here \
     depends on how the software is built, configured and used. \"Conditions seen\" means that what an \
     advisory needs besides the version was seen on the host, \"known exploited\" that CISA lists it \
     as exploited elsewhere; neither was tried here. They are not part of the severity \
     totals above.";

impl ComponentSummary {
    fn name(&self) -> String {
        match &self.component {
            Some(c) => match &c.version {
                Some(v) => format!("{} {v}", c.name),
                None => c.name.clone(),
            },
            None => self.finding.title.clone(),
        }
    }

    /// `CVE-2020-11023 (CVSS 6.1, conditions seen), ... and 3 more`.
    fn advisories(&self) -> String {
        let mut line = self
            .advisories
            .iter()
            .take(MAX_ADVISORIES_LISTED)
            .map(|a| {
                let mut facts = Vec::new();
                if let Some(s) = a.cvss_score {
                    facts.push(format!("CVSS {s:.1}"));
                }
                if a.exploited.is_some() {
                    facts.push("known exploited".into());
                }
                if a.state == "conditions_seen" {
                    facts.push("conditions seen".into());
                }
                if facts.is_empty() {
                    a.id.clone()
                } else {
                    format!("{} ({})", a.id, facts.join(", "))
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        if self.advisories.len() > MAX_ADVISORIES_LISTED {
            let more = self.advisories.len() - MAX_ADVISORIES_LISTED;
            let _ = write!(line, " and {more} more");
        }
        line
    }

    /// What the version was read from.
    fn seen(&self) -> String {
        redact_secrets(match &self.component {
            Some(c) => &c.evidence,
            None => &self.finding.evidence.excerpt,
        })
        .into_owned()
    }
}

/// How to reproduce a finding by hand: the request, what to look for, the
/// control, and the last verification (`oxytalon findings proof`, the
/// reports' "How to reproduce").
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Reproduction {
    pub finding_id: i64,
    /// The proof's kind (`reflection`, `error`, `boolean`, `timing`, `oob`,
    /// `content`, `generic`), or `evidence` for a finding without one.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    /// The request that showed it (the evidence flow's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<ReproRequest>,
    /// What the response must show.
    pub look_for: String,
    /// What must not show it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<String>,
    /// The newest verification or retest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verification: Option<ReproVerification>,
    /// The stored proof, as the verifier reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<serde_json::Value>,
    /// Steps to follow by hand (a workflow's `finding` step wrote them).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<String>,
    /// Screenshots and files stored with the finding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<ReproAttachment>,
}

/// An attachment of a finding, as a reproduction lists it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ReproAttachment {
    pub id: i64,
    /// `screenshot` or `file`.
    pub kind: String,
    pub media_type: String,
    pub size: u64,
    pub caption: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_id: Option<i64>,
    /// The image as a `data:` URI, for the HTML report only (never in JSON).
    #[serde(skip)]
    pub data_uri: Option<String>,
}

/// A request to send again.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ReproRequest {
    pub flow_id: i64,
    pub method: String,
    pub url: String,
    pub http_version: String,
    /// The request as text (lossy for binary), cut at [`MAX_REPRO_REQUEST`].
    pub raw: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// A bash curl command (none for requests over [`MAX_CURL_REQUEST`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curl: Option<String>,
    /// Credentials (cookies, Authorization, recognised secrets) were
    /// redacted: send it with your own session.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redacted: bool,
}

/// One verification of a finding, as a reproduction shows it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ReproVerification {
    pub ts_ms: i64,
    /// `scan`, `retest`, `manual`, `suppress`.
    pub trigger: String,
    pub verifier: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Most bytes of a request a reproduction shows.
pub const MAX_REPRO_REQUEST: usize = 8 * 1024;
/// Largest request a reproduction gives a curl command for.
pub const MAX_CURL_REQUEST: usize = 64 * 1024;

/// What traffic tested of one stored API model.
#[derive(Debug, Clone, Serialize)]
pub struct ApiCoverageSummary {
    pub api_id: i64,
    pub title: String,
    pub version: String,
    pub operations: u64,
    pub tested: u64,
    pub coverage_percent: f64,
    /// Operations whose responses broke the description.
    pub nonconforming: u64,
    /// Keys of the operations nothing reached (at most
    /// [`MAX_UNTESTED_LISTED`]).
    pub untested: Vec<String>,
}

/// Most untested operations a report lists per API.
pub const MAX_UNTESTED_LISTED: usize = 50;

fn untested_line(a: &ApiCoverageSummary) -> String {
    let more = (a.operations - a.tested) as usize;
    let mut line = a.untested.join(", ");
    if more > a.untested.len() {
        line.push_str(&format!(" and {} more", more - a.untested.len()));
    }
    line
}

/// Render a report.
pub fn render(input: &ReportInput, format: Format) -> String {
    match format {
        Format::Markdown => markdown(input),
        Format::Html => html(input),
        Format::Json => serde_json::to_string_pretty(&json_report(input)).unwrap_or_default(),
        Format::Sarif => serde_json::to_string_pretty(&sarif(input)).unwrap_or_default(),
    }
}

/// `2026-12-03 14:05:09 UTC`.
pub fn utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// RFC 3339 (`2026-12-03T14:05:09Z`), for SARIF.
pub fn rfc3339(ms: i64) -> String {
    utc(ms).replace(" UTC", "Z").replacen(' ', "T", 1)
}

/// Days since 1970-01-01 to (year, month, day); Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Escape text for HTML element content and quoted attribute values.
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            // Control characters other than tab and newline are shown, not passed on.
            c if c.is_control() && c != '\n' && c != '\t' => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Escape text for Markdown prose (inline HTML included: `<` becomes `&lt;`).
pub fn escape_md(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '#' | '|' | '!' | '{' | '}' | '~' => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// A fenced code block that the content cannot close.
fn md_code(s: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for c in s.chars() {
        if c == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    let fence = "`".repeat((longest + 1).max(3));
    let body: String = s
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect();
    format!("{fence}text\n{body}\n{fence}")
}

fn excerpt(f: &Finding) -> String {
    redact_secrets(&f.evidence.excerpt).into_owned()
}

fn counts(findings: &[Finding]) -> [usize; 5] {
    let mut c = [0; 5];
    for f in findings {
        c[f.severity.rank() as usize] += 1;
    }
    c
}

fn summary_line(input: &ReportInput) -> String {
    let c = counts(&input.findings);
    Severity::ALL
        .iter()
        .rev()
        .map(|s| format!("{} {}", c[s.rank() as usize], s.as_str()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn audit_line(a: &AuditCheck) -> String {
    if a.ok {
        format!("verified: hash chain intact over {} entries", a.entries)
    } else {
        format!(
            "FAILED: {}",
            a.error
                .as_deref()
                .unwrap_or("the hash chain does not verify")
        )
    }
}

fn status_label(s: FindingStatus) -> &'static str {
    match s {
        FindingStatus::Open => "open",
        FindingStatus::Confirmed => "confirmed",
        FindingStatus::FalsePositive => "false positive",
        FindingStatus::Fixed => "fixed",
    }
}

fn markdown(r: &ReportInput) -> String {
    let mut o = String::new();
    let title = r.engagement.as_deref().unwrap_or("(no engagement)");
    let _ = writeln!(o, "# OxyTalon findings report: {}\n", escape_md(title));
    let _ = writeln!(o, "| | |\n| --- | --- |");
    let _ = writeln!(o, "| Engagement | {} |", escape_md(title));
    if let Some(ms) = r.engagement_opened_ms {
        let _ = writeln!(o, "| Engagement opened | {} |", utc(ms));
    }
    let _ = writeln!(
        o,
        "| Generated | {} by {} |",
        utc(r.generated_ms),
        escape_md(&r.generated_by)
    );
    let _ = writeln!(o, "| Tool | OxyTalon {} |", escape_md(&r.tool_version));
    let _ = writeln!(o, "| Audit log | {} |", escape_md(&audit_line(&r.audit)));
    let _ = writeln!(
        o,
        "| Filters | {} |",
        if r.filters.is_empty() {
            "none (all findings)".to_string()
        } else {
            escape_md(&r.filters.join("; "))
        }
    );
    let _ = writeln!(
        o,
        "| Findings | {} ({}) |",
        r.findings.len(),
        summary_line(r)
    );
    let _ = writeln!(o, "| Reporting tier | {} |\n", escape_md(&tier_line(r)));
    let _ = writeln!(o, "## Scope\n");
    if r.scope.is_empty() {
        let _ = writeln!(o, "No scope recorded.\n");
    }
    for line in &r.scope {
        let _ = writeln!(o, "- {}", escape_md(line));
    }
    let _ = writeln!(
        o,
        "\n## Summary\n\n| # | Severity | Verified | Status | Finding | URL | Seen |\n| --- | --- | --- | --- | --- | --- | --- |"
    );
    for f in &r.findings {
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} | {} | {} | {} |",
            f.id,
            f.severity.as_str(),
            f.tier.as_str(),
            status_label(f.status),
            escape_md(&f.title),
            escape_md(&f.url),
            f.occurrences
        );
    }
    if !r.api_coverage.is_empty() {
        let _ = writeln!(
            o,
            "\n## API coverage\n\n| API | Operations | Tested | Coverage | Nonconforming | Untested |\n| --- | --- | --- | --- | --- | --- |"
        );
        for a in &r.api_coverage {
            let _ = writeln!(
                o,
                "| {} ({}) {} | {} | {} | {}% | {} | {} |",
                a.api_id,
                escape_md(&a.title),
                escape_md(&a.version),
                a.operations,
                a.tested,
                a.coverage_percent,
                a.nonconforming,
                escape_md(&untested_line(a))
            );
        }
    }
    let _ = writeln!(o, "\n## Findings\n");
    for f in &r.findings {
        let _ = writeln!(o, "### {}. {}\n", f.id, escape_md(&f.title));
        let _ = writeln!(
            o,
            "- **Severity:** {} (confidence {})",
            f.severity.as_str(),
            f.confidence.as_str()
        );
        let _ = writeln!(o, "- **Verified:** {}", escape_md(&tier_label(f)));
        let _ = writeln!(
            o,
            "- **Status:** {}{}",
            status_label(f.status),
            f.status_by
                .as_deref()
                .map(|b| format!(" (by {})", escape_md(b)))
                .unwrap_or_default()
        );
        if let Some(n) = &f.status_note {
            let _ = writeln!(o, "- **Note:** {}", escape_md(n));
        }
        let _ = writeln!(o, "- **Check:** `{}`", f.check_id.replace('`', ""));
        if let Some(t) = template_line(f) {
            let _ = writeln!(o, "- **Source:** {}", escape_md(&t));
        }
        let _ = writeln!(o, "- **URL:** {}", escape_md(&f.url));
        if let Some(p) = &f.param {
            let _ = writeln!(o, "- **Parameter:** {}", escape_md(p));
        }
        let class = classification(f);
        if !class.is_empty() {
            let _ = writeln!(o, "- **Classification:** {}", escape_md(&class));
        }
        let _ = writeln!(
            o,
            "- **Occurrences:** {} (flows {}-{}), first seen {}, last updated {}\n",
            f.occurrences,
            f.first_flow_id.unwrap_or(0),
            f.last_flow_id.unwrap_or(0),
            utc(f.created_ms),
            utc(f.updated_ms)
        );
        let _ = writeln!(o, "{}\n", escape_md(&f.description));
        let _ = writeln!(
            o,
            "**Evidence** (flow {}, {}):\n\n{}\n",
            f.evidence.flow_id.unwrap_or(0),
            f.evidence.location.as_str(),
            md_code(&excerpt(f))
        );
        if let Some(rep) = r.reproduce.get(&f.id) {
            repro_md(&mut o, rep);
        }
        let _ = writeln!(o, "**Remediation:** {}\n", escape_md(&f.remediation));
        if !f.taxonomy.references.is_empty() {
            let _ = writeln!(o, "**References:**\n");
            for r in &f.taxonomy.references {
                let _ = writeln!(o, "- {}", escape_md(r));
            }
            let _ = writeln!(o);
        }
    }
    if !r.components.is_empty() {
        let _ = writeln!(
            o,
            "## Components with known advisories\n\n{}\n\n| # | Component | Host | Verified | Status | Seen in | Advisories |\n| --- | --- | --- | --- | --- | --- | --- |",
            escape_md(COMPONENTS_NOTE)
        );
        for c in &r.components {
            let f = &c.finding;
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} | {}: {} | {} |",
                f.id,
                escape_md(&c.name()),
                escape_md(&f.host),
                f.tier.as_str(),
                status_label(f.status),
                escape_md(&f.url),
                escape_md(&c.seen()),
                escape_md(&c.advisories())
            );
        }
        let _ = writeln!(o);
    }
    if !r.appendix.is_empty() {
        let _ = writeln!(
            o,
            "## Appendix: below the reporting tier\n\n{}\n\n| # | Severity | Verified | Status | Finding | URL |\n| --- | --- | --- | --- | --- | --- |",
            escape_md(APPENDIX_NOTE)
        );
        for f in &r.appendix {
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} | {} |",
                f.id,
                f.severity.as_str(),
                escape_md(&tier_label(f)),
                status_label(f.status),
                escape_md(&f.title),
                escape_md(&f.url)
            );
        }
    }
    o
}

const APPENDIX_NOTE: &str = "Findings the scanner could not reproduce (tentative) or that verification \
     refuted. Listed for completeness; they are not reported as vulnerabilities.";

/// `likely and above (3 more in the appendix)`.
fn tier_line(r: &ReportInput) -> String {
    let mut s = if r.min_tier == Tier::Refuted {
        "every tier".to_string()
    } else {
        format!("{} and above", r.min_tier.as_str())
    };
    if !r.appendix.is_empty() {
        s.push_str(&format!(" ({} more in the appendix)", r.appendix.len()));
    }
    s
}

/// `confirmed by error, 2026-12-17 10:00:00 UTC (scan), flows 4, 5`.
fn verification_line(v: &ReproVerification) -> String {
    let mut s = format!(
        "{} by {}, {} ({})",
        v.outcome,
        v.verifier,
        utc(v.ts_ms),
        v.trigger
    );
    if !v.flows.is_empty() {
        let f: Vec<String> = v.flows.iter().map(i64::to_string).collect();
        s.push_str(&format!(", flows {}", f.join(", ")));
    }
    if let Some(n) = &v.note {
        s.push_str(&format!(": {n}"));
    }
    s
}

fn request_line(q: &ReproRequest) -> String {
    let mut s = format!("flow {}, {} {}", q.flow_id, q.method, q.url);
    if q.redacted {
        s.push_str("; credentials redacted, send it with your own session");
    }
    if q.truncated {
        s.push_str(&format!("; cut at {} KiB", MAX_REPRO_REQUEST / 1024));
    }
    s
}

fn repro_md(o: &mut String, rep: &Reproduction) {
    let _ = writeln!(o, "**How to reproduce:**\n");
    let mut n = 1;
    if let Some(q) = &rep.request {
        let _ = writeln!(
            o,
            "{n}. Send this request ({}):\n\n{}\n",
            escape_md(&request_line(q)),
            md_code(&redact_secrets(&q.raw))
        );
        if let Some(c) = &q.curl {
            let _ = writeln!(o, "   With curl:\n\n{}\n", md_code(c));
        }
        n += 1;
    }
    for step in &rep.steps {
        let _ = writeln!(o, "{n}. {}", escape_md(step));
        n += 1;
    }
    let _ = writeln!(o, "{n}. {}", escape_md(&rep.look_for));
    n += 1;
    if let Some(c) = &rep.control {
        let _ = writeln!(o, "{n}. Control: {}", escape_md(c));
    }
    for a in &rep.attachments {
        let _ = writeln!(
            o,
            "\n{} #{}: {} ({} bytes; `oxytalon findings attachment {} --out FILE`)",
            if a.kind == "screenshot" {
                "Screenshot"
            } else {
                "Attachment"
            },
            a.id,
            escape_md(&a.caption),
            a.size,
            a.id
        );
    }
    if let Some(v) = &rep.last_verification {
        let _ = writeln!(
            o,
            "\nLast verification: {}",
            escape_md(&verification_line(v))
        );
    }
    let _ = writeln!(o);
}

fn repro_html(o: &mut String, rep: &Reproduction) {
    let e = escape_html;
    let _ = writeln!(o, "<p><strong>How to reproduce:</strong></p>\n<ol>");
    if let Some(q) = &rep.request {
        let _ = writeln!(
            o,
            "<li>Send this request ({}):<pre>{}</pre>",
            e(&request_line(q)),
            e(&redact_secrets(&q.raw))
        );
        if let Some(c) = &q.curl {
            let _ = writeln!(o, "With curl:<pre>{}</pre>", e(c));
        }
        let _ = writeln!(o, "</li>");
    }
    for step in &rep.steps {
        let _ = writeln!(o, "<li>{}</li>", e(step));
    }
    let _ = writeln!(o, "<li>{}</li>", e(&rep.look_for));
    if let Some(c) = &rep.control {
        let _ = writeln!(o, "<li>Control: {}</li>", e(c));
    }
    let _ = writeln!(o, "</ol>");
    for a in &rep.attachments {
        match &a.data_uri {
            Some(uri) if uri.starts_with("data:image/png;base64,") => {
                let _ = writeln!(
                    o,
                    "<figure><img src=\"{}\" alt=\"screenshot #{}\" style=\"max-width:100%;border:1px solid #ccc\"><figcaption>{}</figcaption></figure>",
                    e(uri),
                    a.id,
                    e(&a.caption)
                );
            }
            _ => {
                let _ = writeln!(
                    o,
                    "<p>Attachment #{}: {} ({} bytes)</p>",
                    a.id,
                    e(&a.caption),
                    a.size
                );
            }
        }
    }
    if let Some(v) = &rep.last_verification {
        let _ = writeln!(o, "<p>Last verification: {}</p>", e(&verification_line(v)));
    }
}

/// `template git-config (tags: config, exposure)` for template findings,
/// `active scan, payload "..."` for active-scan findings.
fn template_line(f: &Finding) -> Option<String> {
    if f.source == "active" {
        return Some(match &f.payload {
            Some(p) => format!("active scan, payload {:?}", oxytalon_model::clip(p, 200)),
            None => "active scan".to_string(),
        });
    }
    let t = f.template.as_ref()?;
    let id = t["template_id"].as_str()?;
    let tags: Vec<&str> = t["tags"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    let mut s = format!("template {id}");
    if !tags.is_empty() {
        s.push_str(&format!(" (tags: {})", tags.join(", ")));
    }
    if let Some(job) = t["job_id"].as_i64() {
        s.push_str(&format!(", scan job {job}"));
    }
    Some(s)
}

/// `ZAP alert 10035-1, CWE-319, WASC-15`: the parts a finding has
/// (templates: CVE ids and the CVSS score too).
fn classification(f: &Finding) -> String {
    let t = &f.taxonomy;
    let mut parts = Vec::new();
    if let Some(c) = f.template.as_ref().map(|t| &t["classification"]) {
        if let Some(ids) = c["cve_ids"].as_array() {
            parts.extend(ids.iter().filter_map(|x| x.as_str()).map(str::to_string));
        }
        if let Some(score) = c["cvss_score"].as_f64() {
            parts.push(format!("CVSS {score}"));
        }
    }
    if let Some(a) = &t.zap_alert {
        parts.push(format!("ZAP alert {a}"));
    }
    if let Some(c) = t.cwe {
        parts.push(format!("CWE-{c}"));
    }
    if let Some(w) = t.wasc {
        parts.push(format!("WASC-{w}"));
    }
    parts.join(", ")
}

/// A reference that may be shown as a link: plain http(s) only.
fn linkable(r: &str) -> bool {
    (r.starts_with("https://") || r.starts_with("http://")) && !r.contains(char::is_whitespace)
}

const CSS: &str = "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:1100px;margin:2em auto;padding:0 1em;color:#1b1f24;line-height:1.45}\
h1{font-size:1.6em}h2{border-bottom:1px solid #d0d7de;padding-bottom:.2em;margin-top:1.6em}\
table{border-collapse:collapse;width:100%;margin:.5em 0}td,th{border:1px solid #d0d7de;padding:.3em .5em;text-align:left;vertical-align:top}th{background:#f6f8fa}\
pre{background:#f6f8fa;border:1px solid #d0d7de;padding:.6em;white-space:pre-wrap;word-break:break-all;font-size:.9em}\
.sev{display:inline-block;padding:0 .5em;border-radius:.6em;color:#fff;font-weight:600;font-size:.85em}\
.critical{background:#7d1a1a}.high{background:#c62828}.medium{background:#d9730d}.low{background:#2f6fb5}.info{background:#6b7280}\
.finding{border:1px solid #d0d7de;border-radius:6px;padding:.2em 1em 1em;margin:1em 0}.bad{color:#c62828;font-weight:600}.ok{color:#1a7f37;font-weight:600}\
.below{color:#6b7280}dl{display:grid;grid-template-columns:max-content auto;gap:.2em 1em}dt{font-weight:600}dd{margin:0}";

fn html(r: &ReportInput) -> String {
    let e = escape_html;
    let mut o = String::new();
    let title = r.engagement.as_deref().unwrap_or("(no engagement)");
    let _ = write!(
        o,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">\n\
         <meta name=\"referrer\" content=\"no-referrer\">\n\
         <title>OxyTalon findings report: {}</title>\n<style>{CSS}</style>\n</head>\n<body>\n",
        e(title)
    );
    let _ = writeln!(o, "<h1>OxyTalon findings report: {}</h1>", e(title));
    let _ = writeln!(o, "<table>");
    let row = |o: &mut String, k: &str, v: &str| {
        let _ = writeln!(o, "<tr><th>{}</th><td>{}</td></tr>", e(k), v);
    };
    row(&mut o, "Engagement", &e(title));
    if let Some(ms) = r.engagement_opened_ms {
        row(&mut o, "Engagement opened", &e(&utc(ms)));
    }
    row(
        &mut o,
        "Generated",
        &e(&format!("{} by {}", utc(r.generated_ms), r.generated_by)),
    );
    row(&mut o, "Tool", &e(&format!("OxyTalon {}", r.tool_version)));
    row(
        &mut o,
        "Audit log",
        &format!(
            "<span class=\"{}\">{}</span>",
            if r.audit.ok { "ok" } else { "bad" },
            e(&audit_line(&r.audit))
        ),
    );
    row(
        &mut o,
        "Filters",
        &e(&if r.filters.is_empty() {
            "none (all findings)".to_string()
        } else {
            r.filters.join("; ")
        }),
    );
    row(
        &mut o,
        "Findings",
        &e(&format!("{} ({})", r.findings.len(), summary_line(r))),
    );
    row(&mut o, "Reporting tier", &e(&tier_line(r)));
    let _ = writeln!(o, "</table>\n<h2>Scope</h2>");
    if r.scope.is_empty() {
        let _ = writeln!(o, "<p>No scope recorded.</p>");
    } else {
        let _ = writeln!(o, "<ul>");
        for line in &r.scope {
            let _ = writeln!(o, "<li>{}</li>", e(line));
        }
        let _ = writeln!(o, "</ul>");
    }
    let _ = writeln!(
        o,
        "<h2>Summary</h2>\n<table>\n<tr><th>#</th><th>Severity</th><th>Verified</th><th>Status</th><th>Finding</th><th>URL</th><th>Seen</th></tr>"
    );
    for f in &r.findings {
        let _ = writeln!(
            o,
            "<tr><td><a href=\"#f{id}\">{id}</a></td><td><span class=\"sev {s}\">{s}</span></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            e(f.tier.as_str()),
            e(status_label(f.status)),
            e(&f.title),
            e(&f.url),
            f.occurrences,
            id = f.id,
            s = f.severity.as_str(),
        );
    }
    let _ = writeln!(o, "</table>");
    if !r.api_coverage.is_empty() {
        let _ = writeln!(
            o,
            "<h2>API coverage</h2>\n<table>\n<tr><th>API</th><th>Operations</th><th>Tested</th><th>Coverage</th><th>Nonconforming</th><th>Untested</th></tr>"
        );
        for a in &r.api_coverage {
            let _ = writeln!(
                o,
                "<tr><td>{} ({}) {}</td><td>{}</td><td>{}</td><td>{}%</td><td>{}</td><td>{}</td></tr>",
                a.api_id,
                e(&a.title),
                e(&a.version),
                a.operations,
                a.tested,
                a.coverage_percent,
                a.nonconforming,
                e(&untested_line(a))
            );
        }
        let _ = writeln!(o, "</table>");
    }
    let _ = writeln!(o, "<h2>Findings</h2>");
    for f in &r.findings {
        let _ = writeln!(
            o,
            "<div class=\"finding\" id=\"f{}\">\n<h3>{}. {} <span class=\"sev {s}\">{s}</span></h3>\n<dl>",
            f.id,
            f.id,
            e(&f.title),
            s = f.severity.as_str()
        );
        let dl = |o: &mut String, k: &str, v: String| {
            let _ = writeln!(o, "<dt>{}</dt><dd>{}</dd>", e(k), e(&v));
        };
        dl(
            &mut o,
            "Status",
            match &f.status_by {
                Some(b) => format!("{} (by {b})", status_label(f.status)),
                None => status_label(f.status).to_string(),
            },
        );
        if let Some(n) = &f.status_note {
            dl(&mut o, "Note", n.clone());
        }
        dl(&mut o, "Confidence", f.confidence.as_str().to_string());
        dl(&mut o, "Verified", tier_label(f));
        dl(&mut o, "Check", f.check_id.clone());
        if let Some(t) = template_line(f) {
            dl(&mut o, "Source", t);
        }
        dl(&mut o, "URL", f.url.clone());
        if let Some(p) = &f.param {
            dl(&mut o, "Parameter", p.clone());
        }
        let class = classification(f);
        if !class.is_empty() {
            dl(&mut o, "Classification", class);
        }
        dl(
            &mut o,
            "Occurrences",
            format!(
                "{} (flows {}-{}), first seen {}",
                f.occurrences,
                f.first_flow_id.unwrap_or(0),
                f.last_flow_id.unwrap_or(0),
                utc(f.created_ms)
            ),
        );
        let _ = writeln!(o, "</dl>\n<p>{}</p>", e(&f.description));
        let _ = writeln!(
            o,
            "<p><strong>Evidence</strong> (flow {}, {}):</p>\n<pre>{}</pre>",
            f.evidence.flow_id.unwrap_or(0),
            e(f.evidence.location.as_str()),
            e(&excerpt(f))
        );
        if let Some(rep) = r.reproduce.get(&f.id) {
            repro_html(&mut o, rep);
        }
        let _ = writeln!(
            o,
            "<p><strong>Remediation:</strong> {}</p>",
            e(&f.remediation)
        );
        if !f.taxonomy.references.is_empty() {
            let _ = writeln!(o, "<p><strong>References:</strong></p>\n<ul>");
            // As text, not links: the report has no outgoing references.
            for r in &f.taxonomy.references {
                let _ = writeln!(o, "<li>{}</li>", e(r));
            }
            let _ = writeln!(o, "</ul>");
        }
        let _ = writeln!(o, "</div>");
    }
    if !r.components.is_empty() {
        let _ = writeln!(
            o,
            "<h2>Components with known advisories</h2>\n<p>{}</p>\n<table>\n<tr><th>#</th><th>Component</th><th>Host</th><th>Verified</th><th>Status</th><th>Seen in</th><th>Advisories</th></tr>",
            e(COMPONENTS_NOTE)
        );
        for c in &r.components {
            let f = &c.finding;
            let _ = writeln!(
                o,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}: {}</td><td>{}</td></tr>",
                f.id,
                e(&c.name()),
                e(&f.host),
                e(f.tier.as_str()),
                e(status_label(f.status)),
                e(&f.url),
                e(&c.seen()),
                e(&c.advisories())
            );
        }
        let _ = writeln!(o, "</table>");
    }
    if !r.appendix.is_empty() {
        let _ = writeln!(
            o,
            "<h2>Appendix: below the reporting tier</h2>\n<p>{}</p>\n<table>\n<tr><th>#</th><th>Severity</th><th>Verified</th><th>Status</th><th>Finding</th><th>URL</th></tr>",
            e(APPENDIX_NOTE)
        );
        for f in &r.appendix {
            let _ = writeln!(
                o,
                "<tr class=\"below\"><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                f.id,
                e(f.severity.as_str()),
                e(&tier_label(f)),
                e(status_label(f.status)),
                e(&f.title),
                e(&f.url)
            );
        }
        let _ = writeln!(o, "</table>");
    }
    let _ = writeln!(o, "</body>\n</html>");
    o
}

/// `confirmed (reproduced by reflection)`: the tier and why.
fn tier_label(f: &Finding) -> String {
    match &f.tier_note {
        Some(n) => format!("{} ({n})", f.tier.as_str()),
        None => f.tier.as_str().to_string(),
    }
}

fn finding_json(f: &Finding, rep: Option<&Reproduction>) -> serde_json::Value {
    let mut v = serde_json::to_value(f).unwrap_or_default();
    if let Some(ev) = v.get_mut("evidence").and_then(|e| e.get_mut("excerpt")) {
        *ev = json!(excerpt(f));
    }
    if let Some(rep) = rep {
        let mut rep = rep.clone();
        if let Some(q) = rep.request.as_mut() {
            q.raw = redact_secrets(&q.raw).into_owned();
        }
        v["reproduce"] = json!(rep);
    }
    v
}

fn json_report(r: &ReportInput) -> serde_json::Value {
    let c = counts(&r.findings);
    json!({
        "report": {
            "tool": "OxyTalon",
            "tool_version": r.tool_version,
            "project": r.project,
            "engagement": r.engagement,
            "engagement_opened_ms": r.engagement_opened_ms,
            "scope": r.scope,
            "generated_ms": r.generated_ms,
            "generated": utc(r.generated_ms),
            "generated_by": r.generated_by,
            "filters": r.filters,
            "audit": r.audit,
            "counts": Severity::ALL.iter().map(|s| (s.as_str().to_string(), json!(c[s.rank() as usize]))).collect::<serde_json::Map<_, _>>(),
            "tiers": Tier::ALL.iter().map(|t| (t.as_str().to_string(), json!(r.findings.iter().chain(&r.appendix).filter(|f| f.tier == *t).count()))).collect::<serde_json::Map<_, _>>(),
            "min_tier": r.min_tier.as_str(),
        },
        "findings": r.findings.iter().map(|f| finding_json(f, r.reproduce.get(&f.id))).collect::<Vec<_>>(),
        "appendix": r.appendix.iter().map(|f| finding_json(f, None)).collect::<Vec<_>>(),
        "api_coverage": r.api_coverage,
        "components": r.components.iter().map(|c| json!({
            "finding": finding_json(&c.finding, None),
            "component": c.component.as_ref().map(|x| {
                let mut v = json!(x);
                v["evidence"] = json!(c.seen());
                v
            }),
            "advisories": c.advisories,
        })).collect::<Vec<_>>(),
    })
}

fn sarif_level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// A result's level: the severity's, at most `note` for a tentative
/// finding and `none` for a refuted one (when the report includes them).
fn sarif_result_level(f: &Finding) -> &'static str {
    match f.tier {
        Tier::Refuted => "none",
        Tier::Tentative => match sarif_level(f.severity) {
            "error" | "warning" => "note",
            l => l,
        },
        Tier::Likely | Tier::Confirmed => sarif_level(f.severity),
    }
}

/// GitHub's numeric `security-severity` (0-10).
fn security_severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
        Severity::Info => "0.0",
    }
}

fn sarif(r: &ReportInput) -> serde_json::Value {
    // One rule per check, in order of first appearance.
    let mut rules: Vec<&Finding> = Vec::new();
    // Components are version matches: a note, or a warning when what an
    // advisory needs besides the version was seen too (Medium at most).
    let all = || {
        r.findings
            .iter()
            .chain(r.components.iter().map(|c| &c.finding))
    };
    for f in all() {
        if !rules.iter().any(|x| x.check_id == f.check_id) {
            rules.push(f);
        }
    }
    let rule_index = |id: &str| rules.iter().position(|x| x.check_id == id).unwrap_or(0);
    let rules_json: Vec<_> = rules
        .iter()
        .map(|f| {
            // GitHub code scanning reads CWE tags in this form.
            let mut tags = vec!["security".to_string()];
            if let Some(c) = f.taxonomy.cwe {
                tags.push(format!("external/cwe/cwe-{c}"));
            }
            let mut rule = json!({
                "id": f.check_id,
                "name": f.check_id,
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": f.description },
                "help": { "text": f.remediation },
                "defaultConfiguration": { "level": sarif_level(f.severity) },
                "properties": { "tags": tags, "security-severity": security_severity(f.severity) },
            });
            if let Some(uri) = f.taxonomy.references.iter().find(|r| linkable(r)) {
                rule["helpUri"] = json!(uri);
            }
            rule
        })
        .collect();
    let results: Vec<_> = all()
        .map(|f| {
            let mut result = json!({
                "ruleId": f.check_id,
                "ruleIndex": rule_index(&f.check_id),
                "level": sarif_result_level(f),
                "kind": if f.status == FindingStatus::Fixed { "pass" } else { "fail" },
                "message": { "text": format!("{} at {}", f.title, f.url) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.url },
                        "region": { "snippet": { "text": excerpt(f) } },
                    },
                    "logicalLocations": [{ "name": f.host, "kind": "host" }],
                }],
                "partialFingerprints": { "oxytalon/finding/v1": format!("{}|{}|{}|{}", f.check_id, f.host, f.path, f.param.as_deref().unwrap_or("")) },
                "properties": {
                    "findingId": f.id,
                    "severity": f.severity.as_str(),
                    "confidence": f.confidence.as_str(),
                    "tier": f.tier.as_str(),
                    "status": f.status.as_str(),
                    "occurrences": f.occurrences,
                    "evidenceFlowId": f.evidence.flow_id,
                    "evidenceLocation": f.evidence.location.as_str(),
                    "security-severity": security_severity(f.severity),
                    "source": f.source,
                },
            });
            let t = &f.taxonomy;
            for (k, v) in [
                ("zapAlert", json!(t.zap_alert)),
                ("cwe", json!(t.cwe)),
                ("wasc", json!(t.wasc)),
            ] {
                if !v.is_null() {
                    result["properties"][k] = v;
                }
            }
            if let Some(tpl) = &f.template {
                result["properties"]["template"] = json!({
                    "id": tpl["template_id"],
                    "tags": tpl["tags"],
                    "classification": tpl["classification"],
                });
            }
            if let Some(p) = &f.payload {
                result["properties"]["payload"] = json!(p);
            }
            if f.status == FindingStatus::FalsePositive {
                result["suppressions"] = json!([{
                    "kind": "external",
                    "status": "accepted",
                    "justification": f.status_note.clone().unwrap_or_else(|| "marked false positive".into()),
                }]);
            }
            result
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "OxyTalon",
                    "version": r.tool_version,
                    "semanticVersion": r.tool_version,
                    "informationUri": "https://github.com/jkobierczynski/OxyTalon",
                    "rules": rules_json,
                }
            },
            "invocations": [{
                "executionSuccessful": true,
                "endTimeUtc": rfc3339(r.generated_ms),
            }],
            "results": results,
            "properties": {
                "engagement": r.engagement,
                "scope": r.scope,
                "filters": r.filters,
                "audit": r.audit,
                "generatedBy": r.generated_by,
                "minTier": r.min_tier.as_str(),
                "belowMinTier": r.appendix.len(),
            },
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_model::{Confidence, Dedup, Evidence, Location};

    const XSS: &str = "<script>alert(1)</script>\"><img src=x onerror=alert(2)>";

    fn finding(id: i64, sev: Severity, check: &str) -> Finding {
        Finding {
            id,
            check_id: check.into(),
            title: format!("Title {XSS}"),
            severity: sev,
            confidence: Confidence::High,
            tier: Tier::Likely,
            tier_note: Some(format!("not verified {XSS}")),
            suppressed_by: None,
            last_retest: None,
            scheme: "https".into(),
            host: "www.acme.test".into(),
            port: 443,
            path: "/a".into(),
            param: Some(format!("p{XSS}")),
            url: format!("https://www.acme.test/a?{XSS}"),
            dedup: Dedup::Path,
            description: format!("desc {XSS}"),
            remediation: format!("fix `it` {XSS}"),
            evidence: Evidence {
                flow_id: Some(7),
                location: Location::ResponseBody,
                start: Some(1),
                end: Some(2),
                excerpt: format!("```\n{XSS}\nkey AKIAIOSFODNN7EXAMPLE"),
            },
            status: FindingStatus::FalsePositive,
            status_by: Some("user:t".into()),
            status_ms: Some(1),
            status_note: Some(format!("note {XSS}")),
            raised_by: "system".into(),
            source: "passive".into(),
            template: None,
            payload: None,
            occurrences: 3,
            first_flow_id: Some(7),
            last_flow_id: Some(9),
            created_ms: 1_796_300_000_000,
            updated_ms: 1_796_300_000_000,
            taxonomy: oxytalon_model::Taxonomy {
                zap_alert: Some("10035-1".into()),
                cwe: Some(319),
                wasc: Some(15),
                references: vec![
                    "https://owasp.test/hsts".into(),
                    format!("javascript:alert(1) {XSS}"),
                ],
            },
        }
    }

    fn input() -> ReportInput {
        ReportInput {
            tool_version: "0.1.0".into(),
            project: "/p".into(),
            engagement: Some(format!("acme {XSS}")),
            engagement_opened_ms: Some(0),
            scope: vec![format!("engagement allow host=*.acme.test {XSS}")],
            generated_ms: 1_796_300_000_000,
            generated_by: "user:t".into(),
            filters: vec![],
            audit: AuditCheck {
                ok: true,
                entries: 12,
                error: None,
            },
            findings: vec![
                finding(2, Severity::High, "secret-in-response"),
                finding(1, Severity::Low, "hsts"),
                finding(3, Severity::Info, "hsts"),
            ],
            min_tier: Tier::Likely,
            appendix: vec![Finding {
                tier: Tier::Tentative,
                ..finding(4, Severity::High, "active/sqli")
            }],
            reproduce: BTreeMap::from([(
                2,
                Reproduction {
                    finding_id: 2,
                    kind: "error".into(),
                    point: Some("query:id".into()),
                    payload: Some("1'".into()),
                    request: Some(ReproRequest {
                        flow_id: 9,
                        method: "GET".into(),
                        url: format!("https://a.test/?q={XSS}"),
                        http_version: "HTTP/1.1".into(),
                        raw: "GET /?id=1' HTTP/1.1\r\nHost: a.test\r\nX-K: AKIAIOSFODNN7EXAMPLE\r\n\r\n"
                            .into(),
                        truncated: false,
                        curl: Some("curl -X 'GET' 'https://a.test/?id=1'\\''".into()),
                        redacted: true,
                    }),
                    look_for: format!("the body shows {XSS}"),
                    control: Some("with the original value it does not".into()),
                    last_verification: Some(ReproVerification {
                        ts_ms: 1_700_000_000_000,
                        trigger: "scan".into(),
                        verifier: "error".into(),
                        outcome: "confirmed".into(),
                        flows: vec![10, 11],
                        note: None,
                    }),
                    proof: None,
                    steps: vec![format!("Log in as {XSS} first")],
                    attachments: vec![ReproAttachment {
                        id: 7,
                        kind: "screenshot".into(),
                        media_type: "image/png".into(),
                        size: 68,
                        caption: format!("page {XSS}"),
                        flow_id: Some(9),
                        data_uri: Some("data:image/png;base64,iVBORw0KGgo=".into()),
                    }],
                },
            )]),
            api_coverage: vec![ApiCoverageSummary {
                api_id: 4,
                title: format!("Pets {XSS}"),
                version: "1".into(),
                operations: 3,
                tested: 1,
                coverage_percent: 33.3,
                nonconforming: 1,
                untested: vec!["GET /pets/{id}".into()],
            }],
            components: vec![component()],
        }
    }

    fn component() -> ComponentSummary {
        let mut found = finding(5, Severity::Low, "vuln/component");
        found.source = "vuln".into();
        let advisory = |n: usize| ComponentAdvisory {
            id: format!("CVE-2020-{n}"),
            ids: vec![format!("CVE-2020-{n}")],
            title: format!("Bad {XSS}"),
            state: if n == 0 {
                "conditions_seen"
            } else {
                "version_affected"
            }
            .into(),
            conditions: "unknown".into(),
            partial: false,
            disputed: false,
            cvss_vector: None,
            cvss_version: Some("3.1".into()),
            cvss_score: Some(9.8),
            cvss_source: None,
            cwe: vec![79],
            exploited: None,
            fixed: Some("3.5.0".into()),
            data: "test".into(),
            finding_id: None,
            needs: Vec::new(),
            note: String::new(),
        };
        ComponentSummary {
            finding: found,
            component: Some(Component {
                id: 1,
                host: "a.test".into(),
                port: 443,
                name: format!("lib {XSS}"),
                package: Some("pkg:npm/lib".into()),
                cpe: None,
                version: Some("1.8.3".into()),
                precision: "exact".into(),
                strength: "banner".into(),
                source: "script".into(),
                evidence: format!("lib v1.8.3 AKIAIOSFODNN7EXAMPLE {XSS}"),
                backportable: false,
                urls: vec!["https://a.test/lib.js".into()],
                first_flow: 1,
                last_flow: 1,
                first_ms: 0,
                last_ms: 0,
                data: Some("test".into()),
                advisories: 21,
                undecided: 0,
                finding_id: Some(5),
            }),
            advisories: (0..21).map(advisory).collect(),
        }
    }

    #[test]
    fn components_are_told_apart_from_vulnerabilities() {
        let i = input();
        for f in [Format::Markdown, Format::Html] {
            let out = render(&i, f);
            assert!(out.contains("Components with known advisories"), "{f:?}");
            assert!(out.contains("not confirmed vulnerabilities"), "{f:?}");
            assert!(out.contains("and 1 more"), "{f:?}");
            assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"), "{f:?}");
        }
        // Not in the totals, whatever the advisories' scores are.
        let m = render(&i, Format::Markdown);
        assert!(
            m.contains("| Findings | 3 (0 critical, 1 high, 0 medium, 1 low, 1 info) |"),
            "{m}"
        );
        assert!(
            m.contains("CVE-2020-0 \\(CVSS 9.8, conditions seen\\)"),
            "{m}"
        );
        assert!(m.contains("CVE-2020-1 \\(CVSS 9.8\\)"), "{m}");
        let v: serde_json::Value = serde_json::from_str(&render(&i, Format::Json)).unwrap();
        assert_eq!(v["report"]["counts"]["critical"], 0);
        assert_eq!(v["report"]["counts"]["low"], 1);
        assert_eq!(v["findings"].as_array().unwrap().len(), 3);
        assert_eq!(v["components"][0]["finding"]["id"], 5);
        assert_eq!(
            v["components"][0]["advisories"].as_array().unwrap().len(),
            21
        );
        let v: serde_json::Value = serde_json::from_str(&render(&i, Format::Sarif)).unwrap();
        let results = v["runs"][0]["results"].as_array().unwrap();
        let c = results
            .iter()
            .find(|r| r["ruleId"] == "vuln/component")
            .unwrap();
        assert_eq!(c["level"], "note");
        let none = ReportInput {
            components: Vec::new(),
            ..i
        };
        assert!(!render(&none, Format::Markdown).contains("Components with"));
    }

    #[test]
    fn dates() {
        assert_eq!(utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc(951_782_400_000), "2000-02-29 00:00:00 UTC");
        assert_eq!(rfc3339(1_796_300_000_000), "2026-12-03T12:13:20Z");
    }

    #[test]
    fn html_is_self_contained_and_inert() {
        let h = render(&input(), Format::Html);
        assert!(h.starts_with("<!DOCTYPE html>"));
        // Nothing from the data becomes markup: every tag is one of the
        // template's, and none carries an event handler.
        const TAGS: &[&str] = &[
            "!doctype",
            "html",
            "head",
            "meta",
            "title",
            "style",
            "body",
            "h1",
            "h2",
            "h3",
            "table",
            "tr",
            "th",
            "td",
            "ul",
            "li",
            "a",
            "span",
            "div",
            "dl",
            "dt",
            "dd",
            "p",
            "pre",
            "strong",
            "ol",
            "figure",
            "img",
            "figcaption",
        ];
        for tag in h.split('<').skip(1) {
            let tag = &tag[..tag.find('>').expect("every < is a closed tag")];
            let name = tag
                .trim_start_matches('/')
                .split([' ', '>'])
                .next()
                .unwrap()
                .to_ascii_lowercase();
            assert!(TAGS.contains(&name.as_str()), "unexpected tag <{tag}>");
            // Images only from data: URIs (the page loads nothing).
            if name == "img" {
                assert!(tag.contains("src=\"data:image/png;base64,"), "{tag}");
            }
            assert!(
                !tag.split_whitespace()
                    .any(|w| w.to_ascii_lowercase().starts_with("on") && w.contains('=')),
                "event handler in <{tag}>"
            );
        }
        assert!(h.contains(
            "&lt;script&gt;alert(1)&lt;/script&gt;&quot;&gt;&lt;img src=x onerror=alert(2)&gt;"
        ));
        // No external assets.
        for needle in ["src=\"http", "href=\"http", "<link", "@import", "url("] {
            assert!(!h.contains(needle), "{needle}");
        }
        assert!(h.contains("default-src 'none'"));
        assert!(h.contains("<dt>Classification</dt><dd>ZAP alert 10035-1, CWE-319, WASC-15</dd>"));
        assert!(h.contains("<li>https://owasp.test/hsts</li>"));
        // Secrets are redacted even if a stored excerpt held one.
        assert!(!h.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(h.contains("verified: hash chain intact over 12 entries"));
        assert!(h.contains("1 high, 0 medium, 1 low, 1 info") || h.contains("0 critical, 1 high"));
        assert_eq!(escape_html("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&#39;");
        assert_eq!(escape_html("\u{1b}[31m"), "\\u{1b}[31m");
    }

    #[test]
    fn markdown_escapes_and_fences() {
        let m = render(&input(), Format::Markdown);
        // Outside code blocks (which renderers show as text) no markup.
        let mut in_code = None::<String>;
        for line in m.lines() {
            match &in_code {
                Some(f) if line == f => in_code = None,
                Some(_) => continue,
                None if line.starts_with("```") => {
                    in_code = Some(line.trim_end_matches("text").to_string());
                    continue;
                }
                None => {}
            }
            assert!(!line.contains('<'), "markup outside a code block: {line}");
        }
        assert!(m.contains("&lt;script&gt;"));
        // The excerpt holds ``` itself; the fence is longer.
        assert!(m.contains("````text\n```\n"), "{m}");
        assert!(!m.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(m.contains("## Scope") && m.contains("Audit log | verified"));
        assert!(
            m.contains("- **Classification:** ZAP alert 10035-1, CWE-319, WASC-15"),
            "{m}"
        );
        assert!(
            m.contains("**References:**\n\n- https://owasp.test/hsts\n"),
            "{m}"
        );
        assert_eq!(escape_md("a|b*c_[x](y)"), "a\\|b\\*c\\_\\[x\\]\\(y\\)");
    }

    #[test]
    fn api_coverage_is_reported() {
        let i = input();
        let m = render(&i, Format::Markdown);
        assert!(m.contains("## API coverage"));
        assert!(
            m.contains(r"| 3 | 1 | 33.3% | 1 | GET /pets/\{id\} and 1 more |"),
            "{m}"
        );
        let h = render(&i, Format::Html);
        assert!(h.contains("<h2>API coverage</h2>"));
        assert!(h.contains("<td>33.3%</td>"));
        let v: serde_json::Value = serde_json::from_str(&render(&i, Format::Json)).unwrap();
        assert_eq!(v["api_coverage"][0]["tested"], 1);
        // Without stored models, no section.
        let none = ReportInput {
            api_coverage: Vec::new(),
            ..i
        };
        assert!(!render(&none, Format::Markdown).contains("API coverage"));
    }

    #[test]
    fn reproduction_and_appendix_are_reported() {
        let i = input();
        for f in [Format::Markdown, Format::Html] {
            let out = render(&i, f);
            assert!(out.contains("How to reproduce"), "{f:?}");
            assert!(out.contains("Appendix: below the reporting tier"), "{f:?}");
            assert!(out.contains("likely and above"), "{f:?}");
            assert!(out.contains("1 more in the appendix"), "{f:?}");
            assert!(out.contains("flows 10, 11"), "{f:?}");
            assert!(out.contains("credentials redacted"), "{f:?}");
            assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"), "{f:?}");
        }
        let html = render(&i, Format::Html);
        assert!(!html.contains("<script>"), "{html}");
        // Steps and screenshots: the image inline in HTML (the policy lets
        // `data:` images in), listed in Markdown, metadata only in JSON.
        assert!(html.contains("img-src data:"), "{html}");
        assert!(
            html.contains("<img src=\"data:image/png;base64,iVBORw0KGgo=\""),
            "{html}"
        );
        assert!(html.contains("<li>Log in as &lt;script&gt;"), "{html}");
        let md = render(&i, Format::Markdown);
        assert!(md.contains("Screenshot #7"), "{md}");
        assert!(md.contains("findings attachment 7"), "{md}");
        let v: serde_json::Value = serde_json::from_str(&render(&i, Format::Json)).unwrap();
        assert_eq!(
            v["findings"][0]["reproduce"]["steps"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(v["findings"][0]["reproduce"]["attachments"][0]["id"], 7);
        assert!(
            v["findings"][0]["reproduce"]["attachments"][0]
                .get("data_uri")
                .is_none()
        );
        assert_eq!(v["report"]["min_tier"], "likely");
        assert_eq!(v["appendix"][0]["id"], 4);
        assert_eq!(v["report"]["tiers"]["tentative"], 1);
        assert_eq!(v["findings"][0]["reproduce"]["kind"], "error");
        assert!(v["findings"][1].get("reproduce").is_none());
        let sarif: serde_json::Value = serde_json::from_str(&render(&i, Format::Sarif)).unwrap();
        let run = &sarif["runs"][0];
        // Three findings and a component.
        assert_eq!(run["results"].as_array().unwrap().len(), 4);
        assert_eq!(run["properties"]["belowMinTier"], 1);
        // Tentative and refuted findings, when a report includes them,
        // are capped at note and none.
        let mut t = finding(5, Severity::High, "x");
        t.tier = Tier::Tentative;
        assert_eq!(sarif_result_level(&t), "note");
        t.tier = Tier::Refuted;
        assert_eq!(sarif_result_level(&t), "none");
        t.tier = Tier::Confirmed;
        assert_eq!(sarif_result_level(&t), "error");
    }

    #[test]
    fn json_report() {
        let v: serde_json::Value = serde_json::from_str(&render(&input(), Format::Json)).unwrap();
        assert_eq!(v["report"]["audit"]["ok"], true);
        assert_eq!(v["report"]["counts"]["high"], 1);
        assert_eq!(v["findings"].as_array().unwrap().len(), 3);
        assert_eq!(v["findings"][0]["status"], "false_positive");
        assert_eq!(v["findings"][0]["tier"], "likely");
        assert_eq!(v["report"]["tiers"]["likely"], 3);
        assert_eq!(v["findings"][0]["cwe"], 319);
        assert_eq!(v["findings"][0]["zap_alert"], "10035-1");
        assert!(!v.to_string().contains("AKIAIOSFODNN7EXAMPLE"));
    }

    /// The required parts of SARIF 2.1.0 (sarifLog, run, tool, toolComponent,
    /// result, message, location, reportingDescriptor) and their enums.
    #[test]
    fn sarif_shape() {
        let v: serde_json::Value = serde_json::from_str(&render(&input(), Format::Sarif)).unwrap();
        assert_eq!(v["version"], "2.1.0");
        assert!(v["$schema"].as_str().unwrap().contains("sarif-2.1.0"));
        let runs = v["runs"].as_array().expect("runs is an array");
        assert_eq!(runs.len(), 1);
        let run = &runs[0];
        let driver = &run["tool"]["driver"];
        assert!(driver["name"].is_string(), "toolComponent.name is required");
        let rules = driver["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3, "one rule per check, components included");
        for r in rules {
            assert!(r["id"].is_string(), "reportingDescriptor.id is required");
            assert!(
                ["none", "note", "warning", "error"]
                    .contains(&r["defaultConfiguration"]["level"].as_str().unwrap())
            );
            assert!(r["shortDescription"]["text"].is_string());
        }
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 4, "three findings and a component");
        for res in results {
            assert!(
                res["message"]["text"].is_string(),
                "result.message.text is required"
            );
            assert!(["none", "note", "warning", "error"].contains(&res["level"].as_str().unwrap()));
            assert!(
                [
                    "notApplicable",
                    "pass",
                    "fail",
                    "review",
                    "open",
                    "informational"
                ]
                .contains(&res["kind"].as_str().unwrap())
            );
            let idx = res["ruleIndex"].as_u64().unwrap() as usize;
            assert_eq!(
                rules[idx]["id"], res["ruleId"],
                "ruleIndex points at ruleId"
            );
            let loc = &res["locations"][0]["physicalLocation"];
            assert!(loc["artifactLocation"]["uri"].is_string());
            assert!(
                !loc["region"]["snippet"]["text"]
                    .as_str()
                    .unwrap()
                    .contains("AKIAIOSFODNN7EXAMPLE")
            );
            let sup = &res["suppressions"][0];
            assert!(["inSource", "external"].contains(&sup["kind"].as_str().unwrap()));
            assert!(
                ["accepted", "underReview", "rejected"].contains(&sup["status"].as_str().unwrap())
            );
        }
        assert_eq!(rules[0]["helpUri"], "https://owasp.test/hsts");
        assert!(
            rules[0]["properties"]["tags"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("external/cwe/cwe-319"))
        );
        assert_eq!(results[0]["properties"]["zapAlert"], "10035-1");
        assert_eq!(results[0]["properties"]["cwe"], 319);
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[1]["level"], "note");
        assert_eq!(run["invocations"][0]["executionSuccessful"], true);
        assert_eq!(run["invocations"][0]["endTimeUtc"], "2026-12-03T12:13:20Z");
    }

    #[test]
    fn template_findings_show_their_template() {
        let mut i = input();
        let f = &mut i.findings[0];
        f.check_id = "template:git-config".into();
        f.source = "template".into();
        f.template = Some(serde_json::json!({
            "template_id": "git-config",
            "tags": ["config", "git", "exposure"],
            "classification": { "cve_ids": ["CVE-2024-1234"], "cvss_score": 7.5 },
            "job_id": 3,
        }));
        let md = render(&i, Format::Markdown);
        assert!(md.contains(r"template git-config \(tags: config, git, exposure\), scan job 3"));
        assert!(md.contains("CVE-2024-1234, CVSS 7.5"));
        let html = render(&i, Format::Html);
        assert!(html.contains("template git-config"));
        let sarif: serde_json::Value = serde_json::from_str(&render(&i, Format::Sarif)).unwrap();
        let p = &sarif["runs"][0]["results"][0]["properties"];
        assert_eq!(p["source"], "template");
        assert_eq!(p["template"]["id"], "git-config");
        let json: serde_json::Value = serde_json::from_str(&render(&i, Format::Json)).unwrap();
        assert_eq!(json["findings"][0]["source"], "template");
    }

    #[test]
    fn failed_audit_is_shown() {
        let mut i = input();
        i.audit = AuditCheck {
            ok: false,
            entries: 0,
            error: Some("audit log chain breaks at entry 4".into()),
        };
        assert!(
            render(&i, Format::Html)
                .contains("<span class=\"bad\">FAILED: audit log chain breaks at entry 4</span>")
        );
        assert!(render(&i, Format::Markdown).contains("FAILED: audit log chain breaks at entry 4"));
    }
}
