//! The scan policy: how hard rules attack (strength), how sure a finding must
//! be before it is raised (threshold), and which rules and categories run.
//! Modelled on ZAP's scan policies and brainproxy's `scan/active/policy.rs`
//! (Apache-2.0). The default policy runs every non-intrusive rule at medium
//! strength and raises every finding; intrusive rules are off until opted in.

use std::collections::BTreeMap;

use oxytalon_model::Confidence;
use serde::{Deserialize, Serialize};

use crate::rule::{ActiveRule, Category};

/// How many attacks a rule tries (ZAP attack strength).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Strength {
    Low,
    Medium,
    High,
    Insane,
}

impl Strength {
    pub fn as_str(self) -> &'static str {
        match self {
            Strength::Low => "low",
            Strength::Medium => "medium",
            Strength::High => "high",
            Strength::Insane => "insane",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Strength::Low),
            "medium" => Some(Strength::Medium),
            "high" => Some(Strength::High),
            "insane" => Some(Strength::Insane),
            _ => None,
        }
    }

    /// Pick the value for this strength from `[low, medium, high, insane]`.
    pub fn pick<T: Copy>(self, v: [T; 4]) -> T {
        match self {
            Strength::Low => v[0],
            Strength::Medium => v[1],
            Strength::High => v[2],
            Strength::Insane => v[3],
        }
    }
}

/// How sure a rule must be before it raises a finding (ZAP's alert threshold,
/// without OFF).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Threshold {
    /// Raise every finding.
    #[default]
    Low,
    /// Findings of medium or high confidence.
    Medium,
    /// High-confidence findings only.
    High,
}

impl Threshold {
    fn level(self) -> u8 {
        match self {
            Threshold::Low => 0,
            Threshold::Medium => 1,
            Threshold::High => 2,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Threshold::Low => "low",
            Threshold::Medium => "medium",
            Threshold::High => "high",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Threshold::Low),
            "medium" => Some(Threshold::Medium),
            "high" => Some(Threshold::High),
            _ => None,
        }
    }

    /// Whether a finding of this confidence is raised.
    pub fn passes(self, c: Confidence) -> bool {
        let level = match c {
            Confidence::Low => 0,
            Confidence::Medium => 1,
            Confidence::High => 2,
        };
        level >= self.level()
    }
}

/// One rule's own overrides in a policy; what it leaves out comes from the policy.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleSetting {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strength: Option<Strength>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold: Option<Threshold>,
}

impl RuleSetting {
    pub fn is_empty(&self) -> bool {
        self == &RuleSetting::default()
    }
}

/// A scan policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    /// Whether rules the policy doesn't single out run.
    pub enabled: bool,
    pub strength: Strength,
    pub threshold: Threshold,
    /// Whether intrusive rules (state-changing or heavy) run. Off by default;
    /// approvals must show when this is on.
    pub include_intrusive: bool,
    /// Per-category on/off; a category left out follows `enabled`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub categories: BTreeMap<Category, bool>,
    /// Per-rule overrides, by rule id.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub rules: BTreeMap<String, RuleSetting>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            enabled: true,
            strength: Strength::Medium,
            threshold: Threshold::Low,
            include_intrusive: false,
            categories: BTreeMap::new(),
            rules: BTreeMap::new(),
        }
    }
}

/// One rule as a policy runs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Effective {
    pub enabled: bool,
    pub strength: Strength,
    pub threshold: Threshold,
}

impl Policy {
    /// How `rule` runs under this policy. A per-rule `enabled` wins; then the
    /// category switch; then intrusive rules are off unless opted in; otherwise
    /// the policy default.
    pub fn effective(&self, rule: &dyn ActiveRule) -> Effective {
        let setting = self.rules.get(rule.id());
        let enabled = match setting.and_then(|s| s.enabled) {
            Some(e) => e,
            None => match self.categories.get(&rule.category()) {
                Some(&c) => c,
                None if rule.intrusive() && !self.include_intrusive => false,
                None => self.enabled,
            },
        };
        Effective {
            enabled,
            strength: setting.and_then(|s| s.strength).unwrap_or(self.strength),
            threshold: setting.and_then(|s| s.threshold).unwrap_or(self.threshold),
        }
    }

    /// Validate: refuse per-rule entries for unknown rule ids, and drop empty
    /// entries. `rules` is the set of known rules.
    pub fn validate(mut self, rules: &[Box<dyn ActiveRule>]) -> Result<Self, String> {
        if let Some(bad) = self
            .rules
            .keys()
            .find(|id| !rules.iter().any(|r| r.id() == id.as_str()))
        {
            return Err(format!("unknown active rule {bad:?}"));
        }
        self.rules.retain(|_, s| !s.is_empty());
        Ok(self)
    }

    /// The ids of the rules this policy runs, in the order of `rules`.
    pub fn enabled_ids(&self, rules: &[Box<dyn ActiveRule>]) -> Vec<&'static str> {
        rules
            .iter()
            .filter(|r| self.effective(r.as_ref()).enabled)
            .map(|r| r.id())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules;

    #[test]
    fn threshold_passes_at_or_above() {
        use Confidence::*;
        assert!(
            [Low, Medium, High]
                .iter()
                .all(|&c| Threshold::Low.passes(c))
        );
        assert!(!Threshold::Medium.passes(Low) && Threshold::Medium.passes(Medium));
        assert!(!Threshold::High.passes(Medium) && Threshold::High.passes(High));
    }

    #[test]
    fn strength_picks() {
        assert_eq!(Strength::High.pick([1, 2, 3, 4]), 3);
        assert_eq!(Strength::parse("INSANE"), Some(Strength::Insane));
    }

    #[test]
    fn default_excludes_intrusive_and_overrides_apply() {
        let all = rules::all();
        let p = Policy::default();
        for r in &all {
            let eff = p.effective(r.as_ref());
            assert_eq!(
                eff.enabled,
                !r.intrusive(),
                "{} intrusive={}",
                r.id(),
                r.intrusive()
            );
            assert_eq!(eff.strength, Strength::Medium);
        }

        // Turning on intrusive enables them.
        let p = Policy {
            include_intrusive: true,
            ..Default::default()
        };
        assert!(all.iter().all(|r| p.effective(r.as_ref()).enabled));

        // A category switch turns a whole family off.
        let mut p = Policy::default();
        p.categories.insert(Category::Injection, false);
        for r in all.iter().filter(|r| r.category() == Category::Injection) {
            assert!(!p.effective(r.as_ref()).enabled, "{}", r.id());
        }

        // A per-rule override beats the category and the default.
        let xss = all.iter().find(|r| r.zap_plugin_id() == 40012).unwrap();
        let mut p = Policy {
            enabled: false,
            ..Default::default()
        };
        p.rules.insert(
            xss.id().to_string(),
            RuleSetting {
                enabled: Some(true),
                strength: Some(Strength::Insane),
                threshold: None,
            },
        );
        let eff = p.effective(xss.as_ref());
        assert!(eff.enabled && eff.strength == Strength::Insane);
        assert_eq!(p.enabled_ids(&all), [xss.id()]);
    }

    #[test]
    fn validate_rejects_unknown_rules() {
        let all = rules::all();
        let mut p = Policy::default();
        p.rules.insert(
            "no-such-rule".into(),
            RuleSetting {
                enabled: Some(false),
                ..Default::default()
            },
        );
        assert!(p.clone().validate(&all).is_err());
        // Empty entries are dropped.
        let mut p = Policy::default();
        p.rules
            .insert(all[0].id().to_string(), RuleSetting::default());
        assert!(p.validate(&all).unwrap().rules.is_empty());
    }

    #[test]
    fn reads_from_json() {
        let p: Policy = serde_json::from_str(
            r#"{"strength":"high","threshold":"medium","rules":{"a":{"threshold":"high"}}}"#,
        )
        .unwrap();
        assert_eq!(p.strength, Strength::High);
        assert_eq!(p.threshold, Threshold::Medium);
        assert!(p.enabled && !p.include_intrusive);
        assert_eq!(p.rules["a"].threshold, Some(Threshold::High));
    }
}
