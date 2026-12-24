//! What may be said about a CVE and about a component.
//!
//! **A vulnerable version is not a confirmed vulnerability.** [`CveState`]
//! is only made by [`judge`], and only [`Test::Demonstrated`] gives
//! [`CveState::Confirmed`]. [`grade`] never rates a component above Medium
//! nor calls it confirmed: what a check demonstrated is a finding of its
//! own, at its own severity. CVSS scores are not even an input.

use oxytalon_model::{Severity, Tier};
use serde::{Deserialize, Serialize};

use crate::range::{Precision, Verdict};

/// How a component and its version were recognised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Strength {
    /// A file name or the like, which anybody can choose.
    Weak,
    /// Text a product prints about itself.
    Medium,
    /// Several signs that agree, or one hard to fake by accident.
    Strong,
    /// The very file, by its hash.
    Exact,
}

/// How far the version of a component can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Evidence {
    pub precision: Precision,
    pub strength: Strength,
    /// A distribution's build, which may hold a fix under an old number.
    pub backportable: bool,
}

/// What a CVE needs besides the version (a module, a setting).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Conditions {
    Seen,
    NotSeen,
    /// Nobody knows what it needs, or whether it is there.
    Unknown,
}

/// The newest result of a check for the CVE on this target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Test {
    /// It was shown on the target; the finding holds the exchange.
    Demonstrated { finding: i64 },
    /// The check only compared versions, which adds nothing.
    VersionOnly,
    /// It ran and did not show it. That clears nothing.
    Failed { check: String, at_ms: i64 },
}

/// The four states of a CVE on a component. A component without any is only
/// identified, and no finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum CveState {
    VersionAffected,
    ConditionsSeen,
    Confirmed { finding: i64 },
    NotReproduced { check: String, at_ms: i64 },
}

/// The state of one CVE, `None` when nothing speaks for it. An undecided
/// version speaks for nothing; a demonstration needs no version.
pub fn judge(verdict: &Verdict, conditions: Conditions, test: Option<&Test>) -> Option<CveState> {
    if let Some(Test::Demonstrated { finding }) = test {
        return Some(CveState::Confirmed { finding: *finding });
    }
    if !verdict.is_match() {
        return None;
    }
    Some(match (test, conditions) {
        (Some(Test::Failed { check, at_ms }), _) => CveState::NotReproduced {
            check: check.clone(),
            at_ms: *at_ms,
        },
        (_, Conditions::Seen) => CveState::ConditionsSeen,
        _ => CveState::VersionAffected,
    })
}

/// One CVE of a component, for its grade.
#[derive(Debug, Clone, Copy)]
pub struct Judged<'a> {
    pub state: &'a CveState,
    pub verdict: &'a Verdict,
    /// Records of it disagree about this version.
    pub disputed: bool,
}

impl Judged<'_> {
    fn certain(&self) -> bool {
        matches!(self.verdict, Verdict::Affected { .. }) && !self.disputed
    }
}

/// The finding of a component with known advisories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grade {
    pub severity: Severity,
    pub tier: Tier,
    /// Goes after the component's name and version.
    pub title: String,
}

/// Grades a component's own finding; `None` when no version match is left
/// to report (none at all, or every one is confirmed in its own finding).
pub fn grade(evidence: Evidence, cves: &[Judged<'_>]) -> Option<Grade> {
    let mut confirmed = 0_usize;
    let mut open = Vec::new();
    for c in cves {
        match c.state {
            CveState::Confirmed { .. } => confirmed += 1,
            _ => open.push(c),
        }
    }
    if open.is_empty() {
        return None;
    }
    let sure_version = evidence.precision == Precision::Exact && !evidence.backportable;
    let sure = sure_version && evidence.strength > Strength::Weak;
    let conditions = open
        .iter()
        .any(|c| *c.state == CveState::ConditionsSeen && c.certain());
    let severity = if !sure_version {
        Severity::Info
    } else if sure && conditions {
        Severity::Medium
    } else {
        Severity::Low
    };
    let tier = if sure && open.iter().any(|c| c.certain()) {
        Tier::Likely
    } else {
        Tier::Tentative
    };
    let basis = if severity == Severity::Medium {
        "version and conditions, not confirmed"
    } else {
        "version only"
    };
    let mut title = format!("has known advisories ({basis})");
    if confirmed > 0 {
        title.push_str(&format!("; {confirmed} confirmed separately"));
    }
    Some(Grade {
        severity,
        tier,
        title,
    })
}
