//! False-positive suppression (scanner verification engine, V6).
//!
//! **Suppression rules** are a project setting (`findings.suppress`): each
//! rule names a pattern over a finding's check, host, path, parameter and
//! source (`*` globs, case-insensitive) and its evidence (a regex), and an
//! action. `hide` makes a matching finding `refuted`, `downgrade` caps it at
//! `tentative`. The tier the finding would have without the rule is kept
//! (`findings.suppressed_tier`), so verifications go on counting while it
//! is suppressed and taking the rule away gives the finding its tier back.
//! A finding names the rule (`suppressed_by`). Rules apply to new findings
//! as they are recorded and, when the rules change, to every stored one
//! (in the transaction that saves them, audited `findings.suppress.set`).
//! The first enabled rule that matches wins.
//!
//! **Storms**: when one check has findings on more than [`STORM_PATHS`]
//! paths of a host and more than half of them show the same evidence, those
//! that are `likely` become `tentative` with a note. That is a catch-all
//! page or a header on every page, not twenty bugs.
//!
//! Every change of tier made here is a row in the finding's verification
//! history (trigger `suppress`). Nothing is deleted.

use std::collections::HashMap;
use std::sync::Arc;

use oxytalon_model::{Error, Evidence, Origin, Tier};
use regex::Regex;
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::{Store, append_audit_tx, db_err, now_ms};

/// The setting holding the rules (a JSON array).
pub const SUPPRESS_SETTING: &str = "findings.suppress";
/// Most rules a project keeps.
pub const SUPPRESS_RULES_MAX: usize = 500;
/// Longest pattern, regex or note.
pub const SUPPRESS_TEXT_MAX: usize = 1024;
/// A check with findings on more paths of one host than this, most with one
/// evidence, is a storm.
pub const STORM_PATHS: i64 = 20;
/// Findings a rule test lists per rule (all are counted).
pub const SUPPRESS_TEST_SHOWN: usize = 200;

/// Migration 35: what a suppression rule did to a finding: the rule's
/// action and the tier the finding has without it; an index for storms.
pub(crate) const MIGRATION: &str = r#"
ALTER TABLE findings ADD COLUMN suppress_action TEXT;
ALTER TABLE findings ADD COLUMN suppressed_tier TEXT;
CREATE INDEX findings_check_host ON findings (check_id, host);
"#;

/// What a matching rule does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppressAction {
    /// The finding becomes `refuted` (listed greyed out, or hidden with
    /// the refuted switch).
    #[default]
    Hide,
    /// The finding is at most `tentative`.
    Downgrade,
}

impl SuppressAction {
    pub fn as_str(self) -> &'static str {
        match self {
            SuppressAction::Hide => "hide",
            SuppressAction::Downgrade => "downgrade",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "hide" => Some(SuppressAction::Hide),
            "downgrade" => Some(SuppressAction::Downgrade),
            _ => None,
        }
    }

    /// The highest tier a finding keeps under this action.
    pub fn cap(self) -> Tier {
        match self {
            SuppressAction::Hide => Tier::Refuted,
            SuppressAction::Downgrade => Tier::Tentative,
        }
    }
}

fn yes() -> bool {
    true
}

/// One suppression rule. Every pattern given must match; a rule must give
/// at least one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressRule {
    /// `[a-z0-9-]`, 1 to 64 characters, unique.
    pub id: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Check id glob (`active/sql-injection`, `zap/10038*`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    /// Host glob (`example.com`, `*.example.com`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Path glob (`/static/*`); the path without the query.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Parameter glob (`query:utm_*`); a finding without a parameter
    /// matches no parameter pattern.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param: Option<String>,
    /// Source glob (`active`, `template`, `passive`...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// A regex searched in the evidence excerpt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(default)]
    pub action: SuppressAction,
    /// Why (shown on the finding).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// What a finding looks like to the rules.
#[derive(Debug, Clone, Copy)]
pub struct SuppressTarget<'a> {
    pub check: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub param: Option<&'a str>,
    pub source: &'a str,
    pub evidence: &'a str,
}

/// Rules ready to match.
#[derive(Debug, Default)]
pub struct CompiledSuppress {
    rules: Vec<(SuppressRule, Option<Regex>)>,
}

impl CompiledSuppress {
    /// Check and compile `rules` (see [`check_rules`]).
    pub fn new(rules: &[SuppressRule]) -> Result<Self, Error> {
        let mut checked = rules.to_vec();
        check_rules(&mut checked)?;
        let mut out = Vec::with_capacity(checked.len());
        for r in checked {
            let re = r.evidence.as_deref().map(compile_evidence).transpose()?;
            out.push((r, re));
        }
        Ok(Self { rules: out })
    }

    pub fn is_empty(&self) -> bool {
        !self.rules.iter().any(|(r, _)| r.enabled)
    }

    /// The first enabled rule matching `t`.
    pub fn matching(&self, t: &SuppressTarget<'_>) -> Option<&SuppressRule> {
        self.rules
            .iter()
            .filter(|(r, _)| r.enabled)
            .find(|(r, re)| rule_matches(r, re.as_ref(), t))
            .map(|(r, _)| r)
    }

    /// Every rule (enabled or not) matching `t`, by index.
    fn all_matching(&self, t: &SuppressTarget<'_>) -> Vec<usize> {
        self.rules
            .iter()
            .enumerate()
            .filter(|(_, (r, re))| rule_matches(r, re.as_ref(), t))
            .map(|(i, _)| i)
            .collect()
    }
}

fn rule_matches(r: &SuppressRule, re: Option<&Regex>, t: &SuppressTarget<'_>) -> bool {
    let g = |p: &Option<String>, v: &str| p.as_deref().is_none_or(|p| glob(p, v));
    g(&r.check, t.check)
        && g(&r.host, t.host)
        && g(&r.path, t.path)
        && g(&r.source, t.source)
        && r.param
            .as_deref()
            .is_none_or(|p| t.param.is_some_and(|v| glob(p, v)))
        && re.is_none_or(|re| re.is_match(t.evidence))
}

fn compile_evidence(re: &str) -> Result<Regex, Error> {
    regex::RegexBuilder::new(re)
        .size_limit(1 << 20)
        .build()
        .map_err(|e| Error::invalid(format!("evidence regex {re:?}: {e}")))
}

/// `*` matches any run of characters (`/` included); the rest is literal.
/// Case-insensitive (ASCII).
pub fn glob(pattern: &str, value: &str) -> bool {
    let p = pattern.as_bytes();
    let v = value.as_bytes();
    let (mut pi, mut vi) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while vi < v.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = vi;
            pi += 1;
        } else if pi < p.len() && p[pi].eq_ignore_ascii_case(&v[vi]) {
            pi += 1;
            vi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            vi = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

/// Normalise and check rules: ids `[a-z0-9-]` (1 to 64), unique; at most
/// [`SUPPRESS_RULES_MAX`]; every rule names at least one pattern; patterns
/// and notes at most [`SUPPRESS_TEXT_MAX`] bytes, without control
/// characters; evidence regexes compile. Patterns are trimmed, empty ones
/// dropped, hosts lower-cased.
pub fn check_rules(rules: &mut [SuppressRule]) -> Result<(), Error> {
    if rules.len() > SUPPRESS_RULES_MAX {
        return Err(Error::invalid(format!(
            "at most {SUPPRESS_RULES_MAX} suppression rules (got {})",
            rules.len()
        )));
    }
    let mut seen = std::collections::HashSet::new();
    for r in rules.iter_mut() {
        r.id = r.id.trim().to_string();
        if r.id.is_empty()
            || r.id.len() > 64
            || !r
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(Error::invalid(format!(
                "suppression rule id {:?}: use 1 to 64 of a-z, 0-9 and -",
                r.id
            )));
        }
        if !seen.insert(r.id.clone()) {
            return Err(Error::invalid(format!(
                "two suppression rules are named {:?}",
                r.id
            )));
        }
        for (name, field) in [
            ("check", &mut r.check),
            ("host", &mut r.host),
            ("path", &mut r.path),
            ("param", &mut r.param),
            ("source", &mut r.source),
            ("evidence", &mut r.evidence),
        ] {
            if let Some(v) = field.as_mut() {
                let t = v.trim();
                *v = if name == "host" {
                    t.to_ascii_lowercase()
                } else {
                    t.to_string()
                };
            }
            if field.as_deref().is_some_and(str::is_empty) {
                *field = None;
            }
            if let Some(v) = field.as_deref() {
                text_ok(&r.id, name, v)?;
            }
        }
        r.note = r.note.trim().to_string();
        text_ok(&r.id, "note", &r.note)?;
        if r.check.is_none()
            && r.host.is_none()
            && r.path.is_none()
            && r.param.is_none()
            && r.source.is_none()
            && r.evidence.is_none()
        {
            return Err(Error::invalid(format!(
                "suppression rule {:?} matches every finding: give a check, host, path, param, source or evidence",
                r.id
            )));
        }
        if let Some(e) = r.evidence.as_deref() {
            compile_evidence(e).map_err(|e| Error::invalid(format!("rule {:?}: {e}", r.id)))?;
        }
    }
    Ok(())
}

fn text_ok(id: &str, name: &str, v: &str) -> Result<(), Error> {
    if v.len() > SUPPRESS_TEXT_MAX {
        return Err(Error::invalid(format!(
            "suppression rule {id:?}: {name} is longer than {SUPPRESS_TEXT_MAX} bytes"
        )));
    }
    if v.chars().any(char::is_control) {
        return Err(Error::invalid(format!(
            "suppression rule {id:?}: {name} holds a control character"
        )));
    }
    Ok(())
}

/// What saving rules did to the stored findings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SuppressApplied {
    pub rules: usize,
    /// Findings a rule now suppresses that it did not before (or under
    /// another rule or action).
    pub suppressed: u64,
    /// Findings no rule suppresses any more: back to their own tier.
    pub restored: u64,
    /// Findings suppressed after the change, per rule id.
    pub by_rule: std::collections::BTreeMap<String, u64>,
}

/// What a rule would match among the stored findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SuppressTest {
    pub rule: String,
    pub enabled: bool,
    /// Findings it matches.
    pub matches: u64,
    /// Of those, the ones it would suppress (an earlier rule takes the rest).
    pub first: u64,
    /// Matching finding ids, at most [`SUPPRESS_TEST_SHOWN`].
    pub finding_ids: Vec<i64>,
}

/// A stored finding as the rules see it.
struct Row {
    id: i64,
    check: String,
    host: String,
    path: String,
    param: Option<String>,
    source: String,
    excerpt: String,
    tier: Tier,
    by: Option<String>,
    action: Option<SuppressAction>,
    own_tier: Option<Tier>,
}

impl Row {
    fn target(&self) -> SuppressTarget<'_> {
        SuppressTarget {
            check: &self.check,
            host: &self.host,
            path: &self.path,
            param: self.param.as_deref(),
            source: &self.source,
            evidence: &self.excerpt,
        }
    }

    /// The tier without suppression.
    fn own(&self) -> Tier {
        if self.action.is_some() {
            self.own_tier.unwrap_or(self.tier)
        } else {
            self.tier
        }
    }
}

fn excerpt_of(evidence_json: &str) -> String {
    serde_json::from_str::<Evidence>(evidence_json)
        .map(|e| e.excerpt)
        .unwrap_or_default()
}

fn tier_of(s: &str) -> Tier {
    Tier::parse(s).unwrap_or(Tier::Tentative)
}

fn load_rows(tx: &rusqlite::Connection) -> Result<Vec<Row>, Error> {
    let mut stmt = tx
        .prepare(
            "SELECT id, check_id, host, path, param, coalesce(source, 'passive'), evidence_json,
                tier, suppressed_by, suppress_action, suppressed_tier
             FROM findings ORDER BY id",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map([], |r| {
            Ok(Row {
                id: r.get(0)?,
                check: r.get(1)?,
                host: r.get(2)?,
                path: r.get(3)?,
                param: r.get(4)?,
                source: r.get(5)?,
                excerpt: excerpt_of(&r.get::<_, String>(6)?),
                tier: tier_of(&r.get::<_, String>(7)?),
                by: r.get(8)?,
                action: r
                    .get::<_, Option<String>>(9)?
                    .and_then(|a| SuppressAction::parse(&a)),
                own_tier: r.get::<_, Option<String>>(10)?.map(|t| tier_of(&t)),
            })
        })
        .map_err(db_err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
}

/// A history row for a change of tier made here.
#[allow(clippy::too_many_arguments)]
fn history(
    tx: &Transaction<'_>,
    finding: i64,
    actor: &Origin,
    verifier: &str,
    outcome: &str,
    before: Tier,
    after: Tier,
    note: &str,
    now: i64,
) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO finding_verifications (finding_id, ts_ms, actor, job_id, trigger,
            verifier, outcome, tier_before, tier_after, flows_json, note)
         VALUES (?1, ?2, ?3, NULL, 'suppress', ?4, ?5, ?6, ?7, '[]', ?8)",
        params![
            finding,
            now,
            actor.to_string(),
            verifier,
            outcome,
            before.as_str(),
            after.as_str(),
            note
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

fn rule_note(rule: &SuppressRule) -> String {
    let mut s = format!("suppressed by rule {} ({})", rule.id, rule.action.as_str());
    if !rule.note.is_empty() {
        s.push_str(": ");
        s.push_str(&rule.note);
    }
    s
}

/// Put `rule` on finding `id` (whose own tier is `own`, current `tier`).
pub(crate) fn suppress_tx(
    tx: &Transaction<'_>,
    actor: &Origin,
    id: i64,
    rule: &SuppressRule,
    own: Tier,
    tier: Tier,
    now: i64,
) -> Result<(), Error> {
    let after = own.min(rule.action.cap());
    let note = rule_note(rule);
    tx.execute(
        "UPDATE findings SET tier = ?2, tier_note = ?3, suppressed_by = ?4, suppress_action = ?5,
            suppressed_tier = ?6, updated_ms = ?7 WHERE id = ?1",
        params![
            id,
            after.as_str(),
            note,
            rule.id,
            rule.action.as_str(),
            own.as_str(),
            now
        ],
    )
    .map_err(db_err)?;
    let outcome = match rule.action {
        SuppressAction::Hide => "refuted",
        SuppressAction::Downgrade => "inconclusive",
    };
    history(
        tx,
        id,
        actor,
        &format!("suppress:{}", rule.id),
        outcome,
        tier,
        after,
        &note,
        now,
    )
}

/// Apply `rules` to every stored finding in `tx`.
fn apply_tx(
    tx: &Transaction<'_>,
    actor: &Origin,
    rules: &CompiledSuppress,
) -> Result<SuppressApplied, Error> {
    let now = now_ms();
    let mut out = SuppressApplied {
        rules: rules.rules.len(),
        ..Default::default()
    };
    for row in load_rows(tx)? {
        let want = rules.matching(&row.target());
        let own = row.own();
        match want {
            Some(rule) => {
                *out.by_rule.entry(rule.id.clone()).or_default() += 1;
                let same =
                    row.by.as_deref() == Some(rule.id.as_str()) && row.action == Some(rule.action);
                if !same {
                    suppress_tx(tx, actor, row.id, rule, own, row.tier, now)?;
                    out.suppressed += 1;
                }
            }
            None if row.action.is_some() => {
                let was = row.by.clone().unwrap_or_default();
                let note = format!("suppression rule {was} no longer applies");
                tx.execute(
                    "UPDATE findings SET tier = ?2, tier_note = ?3, suppressed_by = NULL,
                        suppress_action = NULL, suppressed_tier = NULL, updated_ms = ?4
                     WHERE id = ?1",
                    params![row.id, own.as_str(), note, now],
                )
                .map_err(db_err)?;
                history(
                    tx,
                    row.id,
                    actor,
                    &format!("suppress:{was}"),
                    "inconclusive",
                    row.tier,
                    own,
                    &note,
                    now,
                )?;
                out.restored += 1;
            }
            None => {}
        }
    }
    Ok(out)
}

/// The tier a finding gets now: `machine` capped by its suppression (if
/// any), plus the column the machine tier goes in. Used by verifications
/// and stronger results on a suppressed finding.
pub(crate) fn effective(machine: Tier, action: Option<&str>) -> Tier {
    match action.and_then(SuppressAction::parse) {
        Some(a) => machine.min(a.cap()),
        None => machine,
    }
}

/// Collapse a storm of `check` on `host` (see the module docs). Returns how
/// many findings it downgraded.
pub(crate) fn storm_tx(tx: &Transaction<'_>, check: &str, host: &str) -> Result<u64, Error> {
    let paths: i64 = tx
        .query_row(
            "SELECT count(DISTINCT path) FROM findings
             WHERE check_id = ?1 AND host = ?2 AND tier != 'refuted'",
            params![check, host],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    if paths <= STORM_PATHS {
        return Ok(0);
    }
    let mut stmt = tx
        .prepare(
            "SELECT id, evidence_json, tier, suppress_action FROM findings
             WHERE check_id = ?1 AND host = ?2 AND tier != 'refuted'",
        )
        .map_err(db_err)?;
    let rows: Vec<(i64, String, Tier, Option<String>)> = stmt
        .query_map(params![check, host], |r| {
            Ok((
                r.get(0)?,
                excerpt_of(&r.get::<_, String>(1)?),
                tier_of(&r.get::<_, String>(2)?),
                r.get(3)?,
            ))
        })
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)?;
    drop(stmt);
    let mut groups: HashMap<&str, u64> = HashMap::new();
    for (_, ex, _, _) in &rows {
        *groups.entry(ex.as_str()).or_default() += 1;
    }
    let Some((excerpt, same)) = groups.into_iter().max_by_key(|(_, n)| *n) else {
        return Ok(0);
    };
    if same * 2 <= rows.len() as u64 {
        return Ok(0);
    }
    let note = format!(
        "storm: {same} of {} findings of this check on {host} show the same evidence \
         (a catch-all page or a header on every page?)",
        rows.len()
    );
    let now = now_ms();
    let mut n = 0;
    for (id, ex, tier, action) in &rows {
        if ex != excerpt || *tier != Tier::Likely || action.is_some() {
            continue;
        }
        tx.execute(
            "UPDATE findings SET tier = 'tentative', tier_note = ?2, updated_ms = ?3 WHERE id = ?1",
            params![id, note, now],
        )
        .map_err(db_err)?;
        history(
            tx,
            *id,
            &Origin::System,
            "storm",
            "inconclusive",
            *tier,
            Tier::Tentative,
            &note,
            now,
        )?;
        n += 1;
    }
    Ok(n)
}

impl Store {
    /// The project's suppression rules (none until someone sets them).
    pub fn suppress_rules(&self) -> Result<Vec<SuppressRule>, Error> {
        match self.setting(SUPPRESS_SETTING)? {
            None => Ok(Vec::new()),
            Some(v) => serde_json::from_value(v)
                .map_err(|e| Error::internal(format!("stored suppression rules are corrupt: {e}"))),
        }
    }

    /// The rules, compiled, cached until the stored text changes.
    pub(crate) fn live_suppress(&mut self) -> Result<Arc<CompiledSuppress>, Error> {
        let text: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                [SUPPRESS_SETTING],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        let text = text.unwrap_or_default();
        if let Some((t, c)) = &self.suppress_cache
            && *t == text
        {
            return Ok(c.clone());
        }
        let compiled = if text.is_empty() {
            CompiledSuppress::default()
        } else {
            let rules: Vec<SuppressRule> = serde_json::from_str(&text).map_err(|e| {
                Error::internal(format!("stored suppression rules are corrupt: {e}"))
            })?;
            CompiledSuppress::new(&rules)?
        };
        let compiled = Arc::new(compiled);
        self.suppress_cache = Some((text, compiled.clone()));
        Ok(compiled)
    }

    /// Replace the rules and apply them to every stored finding, in one
    /// transaction audited `findings.suppress.set`.
    pub fn set_suppress_rules(
        &mut self,
        actor: &Origin,
        mut rules: Vec<SuppressRule>,
    ) -> Result<(Vec<SuppressRule>, SuppressApplied), Error> {
        check_rules(&mut rules)?;
        let compiled = CompiledSuppress::new(&rules)?;
        let value = serde_json::to_value(&rules).map_err(|e| Error::internal(e.to_string()))?;
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![SUPPRESS_SETTING, value.to_string()],
        )
        .map_err(db_err)?;
        let applied = apply_tx(&tx, actor, &compiled)?;
        let summary: Vec<_> = rules
            .iter()
            .map(|r| {
                serde_json::json!({
                    "id": r.id,
                    "enabled": r.enabled,
                    "action": r.action.as_str(),
                    "check": r.check,
                    "host": r.host,
                    "path": r.path,
                    "param": r.param,
                    "source": r.source,
                    "evidence": r.evidence,
                    "note": r.note,
                })
            })
            .collect();
        append_audit_tx(
            &tx,
            actor,
            "findings.suppress.set",
            &serde_json::json!({
                "rules": summary,
                "suppressed": applied.suppressed,
                "restored": applied.restored,
            }),
            "ok",
        )?;
        let change = crate::versions::changed(&tx, actor, SUPPRESS_SETTING)?;
        tx.commit().map_err(db_err)?;
        self.tell([change]);
        self.suppress_cache = None;
        Ok((rules, applied))
    }

    /// What `rules` would match among the stored findings (a read).
    pub fn test_suppress_rules(
        &self,
        mut rules: Vec<SuppressRule>,
    ) -> Result<Vec<SuppressTest>, Error> {
        check_rules(&mut rules)?;
        let compiled = CompiledSuppress::new(&rules)?;
        let mut out: Vec<SuppressTest> = rules
            .iter()
            .map(|r| SuppressTest {
                rule: r.id.clone(),
                enabled: r.enabled,
                matches: 0,
                first: 0,
                finding_ids: Vec::new(),
            })
            .collect();
        for row in load_rows(&self.conn)? {
            let t = row.target();
            let first = compiled.matching(&t).map(|r| r.id.clone());
            for i in compiled.all_matching(&t) {
                let o = &mut out[i];
                o.matches += 1;
                if first.as_deref() == Some(o.rule.as_str()) {
                    o.first += 1;
                }
                if o.finding_ids.len() < SUPPRESS_TEST_SHOWN {
                    o.finding_ids.push(row.id);
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str) -> SuppressRule {
        SuppressRule {
            id: id.into(),
            enabled: true,
            check: None,
            host: None,
            path: None,
            param: None,
            source: None,
            evidence: None,
            action: SuppressAction::Hide,
            note: String::new(),
        }
    }

    #[test]
    fn globs_match_like_shells_do() {
        assert!(glob("*.example.com", "a.b.example.com"));
        assert!(!glob("*.example.com", "example.com"));
        assert!(glob("/static/*", "/static/a/b.js"));
        assert!(glob("ACTIVE/*", "active/sqli"));
        assert!(glob("a*b*c", "aXXbYYc"));
        assert!(!glob("a*b*c", "aXXbYY"));
        assert!(glob("*", ""));
        assert!(glob("exact", "exact"));
        assert!(!glob("exact", "exactly"));
    }

    #[test]
    fn rules_are_checked() {
        let mut r = vec![rule("a")];
        assert!(check_rules(&mut r).is_err(), "matches everything");
        let mut r = vec![SuppressRule {
            host: Some("  EXAMPLE.com ".into()),
            path: Some(" ".into()),
            ..rule("a")
        }];
        check_rules(&mut r).unwrap();
        assert_eq!(r[0].host.as_deref(), Some("example.com"));
        assert_eq!(r[0].path, None);
        let mut r = vec![
            SuppressRule {
                host: Some("x".into()),
                ..rule("a")
            },
            SuppressRule {
                host: Some("y".into()),
                ..rule("a")
            },
        ];
        assert!(check_rules(&mut r).is_err(), "duplicate id");
        let mut r = vec![SuppressRule {
            host: Some("x".into()),
            ..rule("Bad Id")
        }];
        assert!(check_rules(&mut r).is_err());
        let mut r = vec![SuppressRule {
            evidence: Some("(".into()),
            ..rule("a")
        }];
        assert!(check_rules(&mut r).is_err(), "bad regex");
        let mut r = vec![SuppressRule {
            note: "a\nb".into(),
            host: Some("x".into()),
            ..rule("a")
        }];
        assert!(check_rules(&mut r).is_err(), "control character");
    }

    #[test]
    fn the_first_enabled_matching_rule_wins() {
        let rules = vec![
            SuppressRule {
                enabled: false,
                check: Some("active/*".into()),
                ..rule("off")
            },
            SuppressRule {
                param: Some("query:utm_*".into()),
                action: SuppressAction::Downgrade,
                ..rule("utm")
            },
            SuppressRule {
                check: Some("active/*".into()),
                evidence: Some("(?i)sql syntax".into()),
                ..rule("waf")
            },
        ];
        let c = CompiledSuppress::new(&rules).unwrap();
        let t = |param: Option<&'static str>, ev: &'static str| SuppressTarget {
            check: "active/sqli",
            host: "example.com",
            path: "/x",
            param,
            source: "active",
            evidence: ev,
        };
        assert_eq!(
            c.matching(&t(Some("query:utm_source"), "")).unwrap().id,
            "utm"
        );
        assert_eq!(
            c.matching(&t(None, "You have an SQL SYNTAX")).unwrap().id,
            "waf"
        );
        assert!(c.matching(&t(None, "nothing")).is_none());
        assert!(c.matching(&t(Some("query:id"), "nothing")).is_none());
        assert_eq!(c.all_matching(&t(None, "sql syntax")), vec![0, 2]);
    }

    #[test]
    fn caps_and_effective_tiers() {
        assert_eq!(effective(Tier::Confirmed, Some("hide")), Tier::Refuted);
        assert_eq!(
            effective(Tier::Confirmed, Some("downgrade")),
            Tier::Tentative
        );
        assert_eq!(effective(Tier::Refuted, Some("downgrade")), Tier::Refuted);
        assert_eq!(effective(Tier::Likely, None), Tier::Likely);
    }
}
