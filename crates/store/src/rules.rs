//! Match-and-replace rules, persisted in order. Each change is audited.
//!
//! The store checks what it can (names, header names, filters); the engine
//! also compiles the pattern before a rule is saved.

use oxytalon_model::{Error, ErrorCode, Origin};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::query::Query;
use crate::versions::changed;
use crate::{Store, append_audit_tx, db_err};

/// Which message a rule changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDirection {
    Request,
    Response,
}

/// Which part of the message a rule matches in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RulePart {
    /// The start line (HTTP/1.x), or each pseudo-header line (HTTP/2).
    StartLine,
    /// The value of each header named `header_name`.
    Header,
    /// Each header line (`Name: value`); a line replaced by nothing is removed.
    HeaderLine,
    /// The whole head without its final blank line.
    Head,
    /// The body bytes as on the wire.
    Body,
    /// Requests only: the name of each query parameter and, in an
    /// `application/x-www-form-urlencoded` body, each form parameter. The
    /// pattern sees the decoded name; a changed name is form-encoded again
    /// and one replaced by nothing removes the parameter.
    ParamName,
    /// Requests only: the value of each query or form parameter, matched
    /// decoded and form-encoded again when changed.
    ParamValue,
}

impl RulePart {
    /// A query or form parameter part.
    pub fn is_param(self) -> bool {
        matches!(self, Self::ParamName | Self::ParamValue)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    /// The pattern is matched as is; the replacement is inserted as is.
    Literal,
    /// A `regex` crate pattern over bytes; `$1` and `${name}` in the
    /// replacement refer to capture groups.
    Regex,
}

/// A rule as written by a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSpec {
    pub enabled: bool,
    pub name: String,
    pub direction: RuleDirection,
    pub part: RulePart,
    /// For [`RulePart::Header`]: the header name, any case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_name: Option<String>,
    pub match_kind: MatchKind,
    pub pattern: String,
    pub replacement: String,
    /// A flow query; the rule applies only to flows matching it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    /// After the rule changed the message, set `Content-Length` to the body length.
    #[serde(default)]
    pub update_content_length: bool,
    /// Transform the match instead of replacing it with text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transform: Option<RuleTransform>,
}

/// Most steps in a rule's transform.
pub const RULE_TRANSFORM_STEPS_MAX: usize = 16;

/// What a rule does to its match instead of putting text in its place: a
/// chain of transform tags, such as `d_url`, `d_base64` or
/// `workflow(app-decrypt)`. The engine checks the steps themselves.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleTransform {
    /// Tag names (with arguments in brackets), applied in order.
    pub steps: Vec<String>,
    /// The capture group to transform, 0 for the whole match; the rest of
    /// the match stays as it is.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub group: u32,
    /// A round trip: the later stages and the intercept queue see the
    /// result, and what goes out carries it encoded again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restore: bool,
    /// With `restore`: how to encode again. Empty: the opposite of `steps`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub back: Vec<String>,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl RuleTransform {
    /// `d_url, d_base64 of group 1, encoded again on the way out`.
    pub fn describe(&self) -> String {
        let mut out = self.steps.join(", ");
        if self.group > 0 {
            out.push_str(&format!(" of group {}", self.group));
        }
        if self.restore {
            out.push_str(", encoded again on the way out");
            if !self.back.is_empty() {
                out.push_str(&format!(" with {}", self.back.join(", ")));
            }
        }
        out
    }

    fn validate(&mut self) -> Result<(), Error> {
        for list in [&mut self.steps, &mut self.back] {
            for s in list.iter_mut() {
                *s = s.trim().to_string();
            }
            if list.len() > RULE_TRANSFORM_STEPS_MAX {
                return Err(Error::invalid(format!(
                    "a rule's transform takes at most {RULE_TRANSFORM_STEPS_MAX} steps"
                )));
            }
        }
        if self.steps.is_empty() {
            return Err(Error::invalid(
                "a rule's transform needs at least one step, such as d_base64",
            ));
        }
        if !self.back.is_empty() && !self.restore {
            return Err(Error::invalid(
                "steps to encode again are only used when the rule restores",
            ));
        }
        Ok(())
    }
}

/// A stored rule. `position` is 1-based; rules apply in that order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MatchReplaceRule {
    pub id: i64,
    pub position: u32,
    #[serde(flatten)]
    pub spec: RuleSpec,
}

/// For a header-line rule with an empty pattern (which adds its replacement
/// as a header when the message has none of that name): the name of the
/// header it adds, or `None` when the replacement is not one `Name: value`
/// line.
pub fn added_header_name(replacement: &str) -> Option<&str> {
    if replacement.contains(['\r', '\n']) {
        return None;
    }
    let (name, _) = replacement.split_once(':')?;
    (!name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic() && b != b':')).then_some(name)
}

impl RuleSpec {
    /// Checks that need no regex engine.
    pub fn validate(&mut self) -> Result<(), Error> {
        self.name = self.name.trim().to_string();
        if self.name.is_empty() {
            return Err(Error::invalid("a rule needs a name"));
        }
        if self.pattern.is_empty() {
            // The one rule with nothing to match: add a header line.
            if self.part != RulePart::HeaderLine {
                return Err(Error::invalid(
                    "a rule needs a pattern to match (an empty pattern only adds a header: \
                     part header_line with a replacement `Name: value`)",
                ));
            }
            if added_header_name(&self.replacement).is_none() {
                return Err(Error::invalid(
                    "an empty pattern adds the replacement as a header line: \
                     it must be `Name: value` (a name without spaces, one line)",
                ));
            }
        }
        if let Some(t) = &mut self.transform {
            t.validate()?;
            if self.pattern.is_empty() {
                return Err(Error::invalid(
                    "a transform needs a pattern: what to transform",
                ));
            }
            if !self.replacement.is_empty() {
                return Err(Error::invalid(
                    "a rule either replaces its match with text or transforms it, not both",
                ));
            }
        }
        if self.part.is_param() && self.direction != RuleDirection::Request {
            return Err(Error::invalid(
                "parameter parts (param_name, param_value) apply to requests only",
            ));
        }
        match (&self.part, &self.header_name) {
            (RulePart::Header, Some(h))
                if !h.is_empty() && h.bytes().all(|b| b.is_ascii_graphic() && b != b':') => {}
            (RulePart::Header, _) => {
                return Err(Error::invalid(
                    "a header rule needs a header name (no spaces or colons)",
                ));
            }
            (_, Some(_)) => {
                return Err(Error::invalid(
                    "a header name is only used with the `header` part",
                ));
            }
            _ => {}
        }
        if let Some(f) = &self.filter {
            if f.trim().is_empty() {
                self.filter = None;
            } else {
                Query::parse(f)?;
            }
        }
        Ok(())
    }
}

fn not_found(id: i64) -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!("no match-and-replace rule {id}"),
    )
}

/// Which way a WebSocket rule's messages travel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsRuleDirection {
    /// Messages the client sends.
    ToServer,
    /// Messages the server sends.
    ToClient,
}

impl WsRuleDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            WsRuleDirection::ToServer => "to_server",
            WsRuleDirection::ToClient => "to_client",
        }
    }
}

/// A WebSocket match-and-replace rule as written by a client: it matches in
/// the message payload (text as bytes, binary as bytes) and rewrites it
/// before it is forwarded. There is no part selector: a WebSocket message
/// is its payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsRuleSpec {
    pub enabled: bool,
    pub name: String,
    pub direction: WsRuleDirection,
    pub match_kind: MatchKind,
    pub pattern: String,
    pub replacement: String,
    /// A flow query over the connection's handshake; the rule applies only
    /// on connections matching it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
}

/// A stored WebSocket rule. `position` is 1-based; rules apply in that order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WsMatchReplaceRule {
    pub id: i64,
    pub position: u32,
    pub spec: WsRuleSpec,
}

impl WsRuleSpec {
    /// Checks that need no regex engine.
    pub fn validate(&mut self) -> Result<(), Error> {
        self.name = self.name.trim().to_string();
        if self.name.is_empty() {
            return Err(Error::invalid("a rule needs a name"));
        }
        if self.pattern.is_empty() {
            return Err(Error::invalid("a rule needs a pattern to match"));
        }
        if let Some(f) = &self.filter {
            if f.trim().is_empty() {
                self.filter = None;
            } else {
                Query::parse(f)?;
            }
        }
        Ok(())
    }
}

fn ws_not_found(id: i64) -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!("no WebSocket match-and-replace rule {id}"),
    )
}

impl Store {
    /// All rules in the order they apply.
    pub fn match_replace_rules(&self) -> Result<Vec<MatchReplaceRule>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, position, rule_json FROM match_replace_rules ORDER BY position, id",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, position, json) = row.map_err(db_err)?;
            let spec = serde_json::from_str(&json).map_err(|e| {
                Error::internal(format!(
                    "stored match-and-replace rule {id} is corrupt: {e}"
                ))
            })?;
            out.push(MatchReplaceRule {
                id,
                position: position as u32,
                spec,
            });
        }
        Ok(out)
    }

    /// Append a rule at the end.
    pub fn add_match_replace_rule(
        &mut self,
        actor: &Origin,
        mut spec: RuleSpec,
    ) -> Result<MatchReplaceRule, Error> {
        spec.validate()?;
        let json = serde_json::to_string(&spec).map_err(|e| Error::internal(e.to_string()))?;
        let tx = self.conn.transaction().map_err(db_err)?;
        let position: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(position), 0) + 1 FROM match_replace_rules",
                [],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        tx.execute(
            "INSERT INTO match_replace_rules (position, rule_json) VALUES (?1, ?2)",
            params![position, json],
        )
        .map_err(db_err)?;
        let rule = MatchReplaceRule {
            id: tx.last_insert_rowid(),
            position: position as u32,
            spec,
        };
        append_audit_tx(
            &tx,
            actor,
            "match_replace.add",
            &serde_json::json!({ "rule": rule }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        Ok(rule)
    }

    /// Replace a rule's settings; its position stays.
    pub fn update_match_replace_rule(
        &mut self,
        actor: &Origin,
        id: i64,
        mut spec: RuleSpec,
    ) -> Result<MatchReplaceRule, Error> {
        spec.validate()?;
        let json = serde_json::to_string(&spec).map_err(|e| Error::internal(e.to_string()))?;
        let tx = self.conn.transaction().map_err(db_err)?;
        let position: i64 = tx
            .query_row(
                "SELECT position FROM match_replace_rules WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| not_found(id))?;
        tx.execute(
            "UPDATE match_replace_rules SET rule_json = ?1 WHERE id = ?2",
            params![json, id],
        )
        .map_err(db_err)?;
        let rule = MatchReplaceRule {
            id,
            position: position as u32,
            spec,
        };
        append_audit_tx(
            &tx,
            actor,
            "match_replace.update",
            &serde_json::json!({ "rule": rule }),
            "ok",
        )?;
        let change = changed(&tx, actor, format!("rule:{id}"))?;
        tx.commit().map_err(db_err)?;
        self.tell([change]);
        Ok(rule)
    }

    /// Move a rule to `position` (1-based; past the end means last).
    pub fn move_match_replace_rule(
        &mut self,
        actor: &Origin,
        id: i64,
        position: u32,
    ) -> Result<(), Error> {
        if position == 0 {
            return Err(Error::invalid("positions start at 1"));
        }
        let mut ids: Vec<i64> = self
            .match_replace_rules()?
            .into_iter()
            .map(|r| r.id)
            .collect();
        let at = ids
            .iter()
            .position(|i| *i == id)
            .ok_or_else(|| not_found(id))?;
        ids.remove(at);
        let to = (position as usize - 1).min(ids.len());
        ids.insert(to, id);
        let tx = self.conn.transaction().map_err(db_err)?;
        renumber(&tx, &ids)?;
        append_audit_tx(
            &tx,
            actor,
            "match_replace.move",
            &serde_json::json!({ "id": id, "position": to + 1 }),
            "ok",
        )?;
        tx.commit().map_err(db_err)
    }

    pub fn delete_match_replace_rule(&mut self, actor: &Origin, id: i64) -> Result<(), Error> {
        let rules = self.match_replace_rules()?;
        let rule = rules
            .iter()
            .find(|r| r.id == id)
            .ok_or_else(|| not_found(id))?;
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute("DELETE FROM match_replace_rules WHERE id = ?1", [id])
            .map_err(db_err)?;
        let ids: Vec<i64> = rules.iter().map(|r| r.id).filter(|i| *i != id).collect();
        renumber(&tx, &ids)?;
        append_audit_tx(
            &tx,
            actor,
            "match_replace.delete",
            &serde_json::json!({ "rule": rule }),
            "ok",
        )?;
        let change = changed(&tx, actor, format!("rule:{id}"))?;
        tx.commit().map_err(db_err)?;
        self.tell([change]);
        Ok(())
    }

    /// All WebSocket rules in the order they apply.
    pub fn ws_match_replace_rules(&self) -> Result<Vec<WsMatchReplaceRule>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, position, rule_json FROM ws_match_replace_rules ORDER BY position, id",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, position, json) = row.map_err(db_err)?;
            let spec = serde_json::from_str(&json).map_err(|e| {
                Error::internal(format!("stored WebSocket rule {id} is corrupt: {e}"))
            })?;
            out.push(WsMatchReplaceRule {
                id,
                position: position as u32,
                spec,
            });
        }
        Ok(out)
    }

    /// Append a WebSocket rule at the end.
    pub fn add_ws_match_replace_rule(
        &mut self,
        actor: &Origin,
        mut spec: WsRuleSpec,
    ) -> Result<WsMatchReplaceRule, Error> {
        spec.validate()?;
        let json = serde_json::to_string(&spec).map_err(|e| Error::internal(e.to_string()))?;
        let tx = self.conn.transaction().map_err(db_err)?;
        let position: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(position), 0) + 1 FROM ws_match_replace_rules",
                [],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        tx.execute(
            "INSERT INTO ws_match_replace_rules (position, rule_json) VALUES (?1, ?2)",
            params![position, json],
        )
        .map_err(db_err)?;
        let rule = WsMatchReplaceRule {
            id: tx.last_insert_rowid(),
            position: position as u32,
            spec,
        };
        append_audit_tx(
            &tx,
            actor,
            "ws_match_replace.add",
            &serde_json::json!({ "rule": rule }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        Ok(rule)
    }

    /// Replace a WebSocket rule's settings; its position stays.
    pub fn update_ws_match_replace_rule(
        &mut self,
        actor: &Origin,
        id: i64,
        mut spec: WsRuleSpec,
    ) -> Result<WsMatchReplaceRule, Error> {
        spec.validate()?;
        let json = serde_json::to_string(&spec).map_err(|e| Error::internal(e.to_string()))?;
        let tx = self.conn.transaction().map_err(db_err)?;
        let position: i64 = tx
            .query_row(
                "SELECT position FROM ws_match_replace_rules WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| ws_not_found(id))?;
        tx.execute(
            "UPDATE ws_match_replace_rules SET rule_json = ?1 WHERE id = ?2",
            params![json, id],
        )
        .map_err(db_err)?;
        let rule = WsMatchReplaceRule {
            id,
            position: position as u32,
            spec,
        };
        append_audit_tx(
            &tx,
            actor,
            "ws_match_replace.update",
            &serde_json::json!({ "rule": rule }),
            "ok",
        )?;
        let change = changed(&tx, actor, format!("ws_rule:{id}"))?;
        tx.commit().map_err(db_err)?;
        self.tell([change]);
        Ok(rule)
    }

    /// Move a WebSocket rule to `position` (1-based; past the end means last).
    pub fn move_ws_match_replace_rule(
        &mut self,
        actor: &Origin,
        id: i64,
        position: u32,
    ) -> Result<(), Error> {
        if position == 0 {
            return Err(Error::invalid("positions start at 1"));
        }
        let mut ids: Vec<i64> = self
            .ws_match_replace_rules()?
            .into_iter()
            .map(|r| r.id)
            .collect();
        let at = ids
            .iter()
            .position(|i| *i == id)
            .ok_or_else(|| ws_not_found(id))?;
        ids.remove(at);
        let to = (position as usize - 1).min(ids.len());
        ids.insert(to, id);
        let tx = self.conn.transaction().map_err(db_err)?;
        for (i, id) in ids.iter().enumerate() {
            tx.execute(
                "UPDATE ws_match_replace_rules SET position = ?1 WHERE id = ?2",
                params![i as i64 + 1, id],
            )
            .map_err(db_err)?;
        }
        append_audit_tx(
            &tx,
            actor,
            "ws_match_replace.move",
            &serde_json::json!({ "id": id, "position": to + 1 }),
            "ok",
        )?;
        tx.commit().map_err(db_err)
    }

    pub fn delete_ws_match_replace_rule(&mut self, actor: &Origin, id: i64) -> Result<(), Error> {
        let rules = self.ws_match_replace_rules()?;
        let rule = rules
            .iter()
            .find(|r| r.id == id)
            .ok_or_else(|| ws_not_found(id))?;
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute("DELETE FROM ws_match_replace_rules WHERE id = ?1", [id])
            .map_err(db_err)?;
        let ids: Vec<i64> = rules.iter().map(|r| r.id).filter(|i| *i != id).collect();
        for (i, id) in ids.iter().enumerate() {
            tx.execute(
                "UPDATE ws_match_replace_rules SET position = ?1 WHERE id = ?2",
                params![i as i64 + 1, id],
            )
            .map_err(db_err)?;
        }
        append_audit_tx(
            &tx,
            actor,
            "ws_match_replace.delete",
            &serde_json::json!({ "rule": rule }),
            "ok",
        )?;
        let change = changed(&tx, actor, format!("ws_rule:{id}"))?;
        tx.commit().map_err(db_err)?;
        self.tell([change]);
        Ok(())
    }
}

fn renumber(tx: &rusqlite::Transaction<'_>, ids: &[i64]) -> Result<(), Error> {
    for (i, id) in ids.iter().enumerate() {
        tx.execute(
            "UPDATE match_replace_rules SET position = ?1 WHERE id = ?2",
            params![i as i64 + 1, id],
        )
        .map_err(db_err)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str) -> RuleSpec {
        RuleSpec {
            enabled: true,
            name: name.into(),
            direction: RuleDirection::Request,
            part: RulePart::Header,
            header_name: Some("User-Agent".into()),
            match_kind: MatchKind::Regex,
            pattern: "^.*$".into(),
            replacement: "oxytalon".into(),
            filter: Some("host:*.acme.test".into()),
            update_content_length: false,
            transform: None,
        }
    }

    #[test]
    fn crud_order_and_audit() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let me = Origin::User("t".into());
        let a = s.add_match_replace_rule(&me, spec("a")).unwrap();
        let b = s.add_match_replace_rule(&me, spec("b")).unwrap();
        let c = s.add_match_replace_rule(&me, spec("c")).unwrap();
        assert_eq!((a.position, b.position, c.position), (1, 2, 3));
        let names = |s: &Store| -> Vec<String> {
            s.match_replace_rules()
                .unwrap()
                .into_iter()
                .map(|r| format!("{}{}", r.spec.name, r.position))
                .collect()
        };
        s.move_match_replace_rule(&me, c.id, 1).unwrap();
        assert_eq!(names(&s), ["c1", "a2", "b3"]);
        s.move_match_replace_rule(&me, c.id, 99).unwrap();
        assert_eq!(names(&s), ["a1", "b2", "c3"]);
        let mut off = spec("b2");
        off.enabled = false;
        let b2 = s.update_match_replace_rule(&me, b.id, off).unwrap();
        assert_eq!(b2.position, 2);
        s.delete_match_replace_rule(&me, a.id).unwrap();
        assert_eq!(names(&s), ["b21", "c2"]);
        assert!(!s.match_replace_rules().unwrap()[0].spec.enabled);
        assert_eq!(
            s.delete_match_replace_rule(&me, a.id).unwrap_err().code,
            ErrorCode::NotFound
        );
        let actions: Vec<String> = s
            .audit_entries(20)
            .unwrap()
            .into_iter()
            .map(|e| e.action)
            .filter(|a| a.starts_with("match_replace"))
            .collect();
        assert_eq!(actions.len(), 7);

        // Invalid rules are refused before anything is stored.
        let mut bad = spec("x");
        bad.header_name = None;
        assert!(s.add_match_replace_rule(&me, bad).is_err());
        let mut bad = spec("x");
        bad.filter = Some("status>>1".into());
        assert!(s.add_match_replace_rule(&me, bad).is_err());
        let mut bad = spec("x");
        bad.part = RulePart::Body;
        assert!(
            s.add_match_replace_rule(&me, bad).is_err(),
            "header name on a body rule"
        );
        assert_eq!(s.match_replace_rules().unwrap().len(), 2);
    }

    fn ws_spec(name: &str) -> WsRuleSpec {
        WsRuleSpec {
            enabled: true,
            name: name.into(),
            direction: WsRuleDirection::ToServer,
            match_kind: MatchKind::Regex,
            pattern: r#""role"\s*:\s*"user""#.into(),
            replacement: r#""role":"admin""#.into(),
            filter: Some("host:*.acme.test".into()),
        }
    }

    #[test]
    fn ws_rules_crud_order_and_audit() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let me = Origin::User("t".into());
        let a = s.add_ws_match_replace_rule(&me, ws_spec("a")).unwrap();
        let b = s.add_ws_match_replace_rule(&me, ws_spec("b")).unwrap();
        assert_eq!((a.position, b.position), (1, 2));
        s.move_ws_match_replace_rule(&me, a.id, 2).unwrap();
        let rules = s.ws_match_replace_rules().unwrap();
        assert_eq!(
            rules
                .iter()
                .map(|r| r.spec.name.as_str())
                .collect::<Vec<_>>(),
            ["b", "a"]
        );
        let mut off = ws_spec("b");
        off.enabled = false;
        s.update_ws_match_replace_rule(&me, rules[0].id, off)
            .unwrap();
        assert!(!s.ws_match_replace_rules().unwrap()[0].spec.enabled);
        s.delete_ws_match_replace_rule(&me, a.id).unwrap();
        assert_eq!(s.ws_match_replace_rules().unwrap().len(), 1);
        assert_eq!(
            s.delete_ws_match_replace_rule(&me, a.id).unwrap_err().code,
            ErrorCode::NotFound
        );
        let actions: Vec<String> = s
            .audit_entries(20)
            .unwrap()
            .into_iter()
            .map(|e| e.action)
            .filter(|a| a.starts_with("ws_match_replace"))
            .collect();
        assert_eq!(actions.len(), 5); // two adds, one move, one update, one delete
        // Invalid rules are refused before anything is stored.
        let mut bad = ws_spec("x");
        bad.pattern = String::new();
        assert!(s.add_ws_match_replace_rule(&me, bad).is_err());
        let mut bad = ws_spec("x");
        bad.filter = Some("status>>1".into());
        assert!(s.add_ws_match_replace_rule(&me, bad).is_err());
        assert_eq!(s.ws_match_replace_rules().unwrap().len(), 1);
    }

    #[test]
    fn an_empty_pattern_only_adds_a_header_line() {
        let mut add = spec("add");
        add.part = RulePart::HeaderLine;
        add.header_name = None;
        add.pattern = String::new();
        add.replacement = "X-Forwarded-For: 127.0.0.1".into();
        add.validate().unwrap();
        for bad in [
            "X-Forwarded-For 127.0.0.1",
            ": v",
            "X Y: v",
            "A: b\r\nC: d",
            "",
        ] {
            let mut r = add.clone();
            r.replacement = bad.into();
            assert!(r.validate().is_err(), "{bad:?}");
        }
        let mut body = add.clone();
        body.part = RulePart::Body;
        assert!(body.validate().is_err());
        assert_eq!(added_header_name("X-A:1"), Some("X-A"));
    }

    #[test]
    fn parameter_parts_are_for_requests() {
        let mut r = spec("p");
        r.part = RulePart::ParamValue;
        r.header_name = None;
        r.validate().unwrap();
        r.direction = RuleDirection::Response;
        assert!(r.validate().is_err());
        let json = serde_json::to_string(&RulePart::ParamName).unwrap();
        assert_eq!(json, "\"param_name\"");
    }
}
