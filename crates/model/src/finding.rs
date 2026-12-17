//! Findings: what a check concluded about a flow. Checks (`oxytalon-scan`)
//! produce [`Issue`]s; the store de-duplicates them into findings (one per
//! check, host, path and parameter) and links every flow that showed it.

use serde::{Deserialize, Serialize};

use crate::Error;

/// Longest evidence excerpt kept per occurrence, in bytes.
pub const EVIDENCE_MAX: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Severity; 5] = [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// 0 (info) to 4 (critical), for sorting and filtering.
    pub fn rank(self) -> u8 {
        self as u8
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|v| v.as_str().eq_ignore_ascii_case(s.trim()))
            .ok_or_else(|| {
                Error::invalid(format!(
                    "unknown severity {s:?}; use info, low, medium, high or critical"
                ))
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// A heuristic; expect false positives.
    Low,
    Medium,
    /// The evidence alone proves it.
    High,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Confidence::Low),
            "medium" => Ok(Confidence::Medium),
            "high" => Ok(Confidence::High),
            _ => Err(Error::invalid(format!(
                "unknown confidence {s:?}; use low, medium or high"
            ))),
        }
    }
}

/// How far a finding has been verified: the machine's evidence, apart from
/// the person's triage status. Ordered weakest first, so a later, stronger
/// result can raise it (`refuted` is below everything: it is the verifier
/// saying the payload did not cause it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// A verifier showed the payload did not cause it (the control showed it
    /// too, or it did not come back). Still listed; clients grey it out.
    Refuted,
    /// Seen once and not verified.
    Tentative,
    /// The signal came back, or it is an observed fact, but nothing
    /// independent confirmed it.
    Likely,
    /// Reproduced by an independent check (a fresh payload against a
    /// control) or an out-of-band callback.
    Confirmed,
}

impl Tier {
    pub const ALL: [Tier; 4] = [
        Tier::Confirmed,
        Tier::Likely,
        Tier::Tentative,
        Tier::Refuted,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Refuted => "refuted",
            Tier::Tentative => "tentative",
            Tier::Likely => "likely",
            Tier::Confirmed => "confirmed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|t| t.as_str().eq_ignore_ascii_case(s.trim()))
            .ok_or_else(|| {
                Error::invalid(format!(
                    "unknown tier {s:?}; use confirmed, likely, tentative or refuted"
                ))
            })
    }
}

/// Where a finding stands in triage. Every change is audited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Open,
    Confirmed,
    FalsePositive,
    Fixed,
}

impl FindingStatus {
    pub const ALL: [FindingStatus; 4] = [
        FindingStatus::Open,
        FindingStatus::Confirmed,
        FindingStatus::FalsePositive,
        FindingStatus::Fixed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            FindingStatus::Open => "open",
            FindingStatus::Confirmed => "confirmed",
            FindingStatus::FalsePositive => "false_positive",
            FindingStatus::Fixed => "fixed",
        }
    }

    /// Accepts `false_positive`, `false-positive` and `fp`.
    pub fn parse(s: &str) -> Result<Self, Error> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "open" => Ok(FindingStatus::Open),
            "confirmed" => Ok(FindingStatus::Confirmed),
            "false_positive" | "fp" => Ok(FindingStatus::FalsePositive),
            "fixed" => Ok(FindingStatus::Fixed),
            _ => Err(Error::invalid(format!(
                "unknown finding status {s:?}; use open, confirmed, false_positive or fixed"
            ))),
        }
    }
}

/// Which part of a flow evidence points into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Location {
    /// The request target (path and query).
    Url,
    RequestHead,
    /// The request body, decoded (chunked framing and content codings undone).
    RequestBody,
    ResponseHead,
    /// The response body, decoded.
    ResponseBody,
}

impl Location {
    pub fn as_str(self) -> &'static str {
        match self {
            Location::Url => "url",
            Location::RequestHead => "request_head",
            Location::RequestBody => "request_body",
            Location::ResponseHead => "response_head",
            Location::ResponseBody => "response_body",
        }
    }
}

/// What a check saw in one flow. `excerpt` is cut at [`EVIDENCE_MAX`] bytes
/// and never holds a secret in full (checks redact secrets, cookie values
/// and tokens to a short prefix).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// The flow it was seen in (set by the scanner).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_id: Option<i64>,
    pub location: Location,
    /// Byte range of the match in `location` (for bodies: in the decoded body).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<u64>,
    pub excerpt: String,
}

/// How findings of a check are de-duplicated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dedup {
    /// One finding per host (and parameter): site-wide configuration such
    /// as HSTS, banners or cookie flags.
    Host,
    /// One finding per host, path (and parameter).
    Path,
}

/// One result of one check on one flow, before de-duplication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    pub check_id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub dedup: Dedup,
    /// What makes this issue distinct within its host or path: a cookie or
    /// parameter name, a header, a kind of secret.
    pub param: Option<String>,
    pub description: String,
    pub remediation: String,
    pub evidence: Evidence,
    /// CWE, WASC, references and the ZAP alert it is a port of.
    #[serde(default, skip_serializing_if = "Taxonomy::is_empty")]
    pub taxonomy: Taxonomy,
}

/// How an issue is classified, and where to read more.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Taxonomy {
    /// The ZAP alert (`10020`, `10020-1`) when the check is a port of a ZAP
    /// rule. Part of the de-duplication key when it names a further alert
    /// of a rule (it has a `-`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zap_alert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasc: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
}

impl Taxonomy {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

/// Cut `s` to at most `max` bytes on a character boundary, marking the cut.
pub fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max.saturating_sub(3);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_order() {
        assert!(Severity::Critical > Severity::High && Severity::Low > Severity::Info);
        assert_eq!(Severity::parse("HIGH").unwrap(), Severity::High);
        assert!(Severity::parse("severe").is_err());
        assert_eq!(
            FindingStatus::parse("false-positive").unwrap(),
            FindingStatus::FalsePositive
        );
        assert_eq!(
            serde_json::to_value(FindingStatus::FalsePositive).unwrap(),
            "false_positive"
        );
        assert_eq!(Tier::parse(" Likely ").unwrap(), Tier::Likely);
        assert!(Tier::parse("firm").is_err());
        assert!(Tier::Refuted < Tier::Tentative && Tier::Likely < Tier::Confirmed);
        assert_eq!(serde_json::to_value(Tier::Confirmed).unwrap(), "confirmed");
        assert_eq!(clip("abcdef", 5), "ab...");
        assert_eq!(clip("ééé", 4), "...");
    }
}
