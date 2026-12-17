//! False-positive suppression in the engine (scanner verification engine,
//! V6). The rules, their matching and the storm pass live in the store
//! (`oxytalon_store::suppress`), so every source's findings meet them when
//! they are recorded; this module is the engine's door to them.
//!
//! Saving rules is audited (`findings.suppress.set`, in the transaction
//! that also applies them to every stored finding) and is an ordinary
//! change: agents come through `Action::SuppressRulesSet` (class Change),
//! so under `ask` a person approves the rules. Testing rules and building a
//! "suppress similar" rule from a finding are reads.

use oxytalon_model::{Error, Origin};
use oxytalon_store::{SuppressAction, SuppressApplied, SuppressRule, SuppressTest};
use serde::Serialize;

use crate::{Engine, EventKind};

/// The rules and what saving them did.
#[derive(Debug, Clone, Serialize)]
pub struct SuppressRules {
    pub rules: Vec<SuppressRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<SuppressApplied>,
}

/// A rule built from a finding ("suppress similar"), not saved, with what
/// it would match.
#[derive(Debug, Clone, Serialize)]
pub struct SuppressSuggestion {
    pub finding_id: i64,
    pub rule: SuppressRule,
    pub test: SuppressTest,
}

impl Engine {
    /// The project's suppression rules.
    pub fn suppress_rules(&self) -> Result<SuppressRules, Error> {
        Ok(SuppressRules {
            rules: self.store().suppress_rules()?,
            applied: None,
        })
    }

    /// Replace the rules and apply them to every stored finding. Agents
    /// come through `perform`.
    pub fn set_suppress_rules(
        &self,
        actor: &Origin,
        rules: Vec<SuppressRule>,
    ) -> Result<SuppressRules, Error> {
        let (rules, applied) = self.store().set_suppress_rules(actor, rules)?;
        self.publish(actor, EventKind::SuppressRulesChanged);
        Ok(SuppressRules {
            rules,
            applied: Some(applied),
        })
    }

    /// What `rules` would match among the stored findings, saving nothing.
    pub fn test_suppress_rules(
        &self,
        rules: Vec<SuppressRule>,
    ) -> Result<Vec<SuppressTest>, Error> {
        self.store().test_suppress_rules(rules)
    }

    /// A rule that suppresses findings like `finding_id`: the same check on
    /// the same host, the same parameter on any path. Shown to a person
    /// before it is saved; nothing is saved here.
    pub fn suggest_suppress_rule(&self, finding_id: i64) -> Result<SuppressSuggestion, Error> {
        let f = self.store().finding(finding_id)?.finding;
        let existing = self.store().suppress_rules()?;
        let rule = similar_rule(&f, &existing);
        let test = self
            .store()
            .test_suppress_rules(vec![rule.clone()])?
            .into_iter()
            .next()
            .ok_or_else(|| Error::internal("a rule test returned nothing"))?;
        Ok(SuppressSuggestion {
            finding_id,
            rule,
            test,
        })
    }
}

/// The "suppress similar" rule for `f`, with an id none of `existing` has.
pub fn similar_rule(f: &oxytalon_store::Finding, existing: &[SuppressRule]) -> SuppressRule {
    let base: String = {
        let mut s = String::from("fp-");
        let mut dash = false;
        for c in f.check_id.chars().flat_map(char::to_lowercase) {
            if c.is_ascii_lowercase() || c.is_ascii_digit() {
                s.push(c);
                dash = false;
            } else if !dash {
                s.push('-');
                dash = true;
            }
        }
        let s = s.trim_end_matches('-').to_string();
        s.chars().take(48).collect()
    };
    let mut id = base.clone();
    let mut n = 2;
    while existing.iter().any(|r| r.id == id) {
        id = format!("{base}-{n}");
        n += 1;
    }
    SuppressRule {
        id,
        enabled: true,
        check: Some(f.check_id.clone()),
        host: Some(f.host.clone()),
        path: None,
        param: f.param.clone(),
        source: None,
        evidence: None,
        action: SuppressAction::Hide,
        note: format!("false positive, like finding #{}: {}", f.id, f.title)
            .chars()
            .filter(|c| !c.is_control())
            .take(300)
            .collect(),
    }
}
