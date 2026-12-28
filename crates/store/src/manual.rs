//! Findings written by hand (source [`SOURCE_MANUAL`]): somebody saw a
//! vulnerability in a flow and records it, so it stands in the list and the
//! report beside what the scanners found. Unlike a scanner's finding it is
//! audited (`finding.create`, `finding.update`), its tier is the one the
//! writer chose, and it can be edited. Everything one call stores is one
//! transaction.

use oxytalon_model::{Error, ErrorCode, Evidence, Issue, Origin, Severity, Tier};
use rusqlite::{OptionalExtension, params};

use crate::attachments::steps_json;
use crate::findings::{SOURCE_MANUAL, dedup_key, to_json};
use crate::{
    Finding, FindingFlow, NewVerification, Store, VerifyOutcome, VerifyTrigger, append_audit_tx,
    db_err, now_ms,
};

/// A finding to record.
pub struct ManualFinding<'a> {
    pub issue: Issue,
    /// The flow that shows it.
    pub flow: FindingFlow<'a>,
    /// More flows that show it.
    pub flows: &'a [i64],
    pub steps: &'a [String],
    pub tier: Tier,
}

/// What to change of a finding written by hand; `None` leaves it. Its check
/// id, place and parameter stay: they are what tells it from other findings.
#[derive(Debug, Clone, Default)]
pub struct ManualEdit {
    pub title: Option<String>,
    pub severity: Option<Severity>,
    pub description: Option<String>,
    pub remediation: Option<String>,
    /// `Some(None)` takes the CWE away.
    pub cwe: Option<Option<u32>>,
    pub references: Option<Vec<String>>,
    pub evidence: Option<Evidence>,
    pub steps: Option<Vec<String>>,
    /// Flows to add.
    pub flows: Vec<i64>,
    pub tier: Option<Tier>,
}

/// The outcome that says the same as a tier somebody chose.
fn outcome_of(tier: Tier) -> VerifyOutcome {
    match tier {
        Tier::Confirmed => VerifyOutcome::Confirmed,
        Tier::Likely => VerifyOutcome::Reproduced,
        Tier::Tentative => VerifyOutcome::Inconclusive,
        Tier::Refuted => VerifyOutcome::Refuted,
    }
}

fn set_tier(
    tx: &rusqlite::Transaction<'_>,
    actor: &Origin,
    id: i64,
    tier: Tier,
    flows: &[i64],
) -> Result<(), Error> {
    let verifier = match actor {
        Origin::Agent(_) => "agent",
        _ => "person",
    };
    let note = format!("{} said by {actor}", tier.as_str());
    Store::verification_tx(
        tx,
        &NewVerification {
            finding_id: id,
            actor,
            job_id: None,
            trigger: VerifyTrigger::Manual,
            verifier,
            outcome: outcome_of(tier),
            tier: Some(tier),
            flows,
            note: Some(&note),
        },
    )
    .map(|_| ())
}

impl Store {
    /// Record a finding by hand (audited `finding.create`). One that stands
    /// already (same title, place and parameter) is a conflict: it is
    /// edited instead.
    pub fn create_manual_finding(
        &mut self,
        actor: &Origin,
        m: &ManualFinding<'_>,
    ) -> Result<Finding, Error> {
        let steps = steps_json(m.steps)?;
        let rules = self.live_suppress()?;
        let tx = self.conn.transaction().map_err(db_err)?;
        let host = m.flow.host.to_ascii_lowercase();
        let existing: Option<i64> = tx
            .query_row(
                "SELECT id FROM findings WHERE dedup_key = ?1",
                [dedup_key(&m.issue, &host, m.flow.path)],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        if let Some(id) = existing {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "finding {id} has this title on {host}{} already: edit it, or give this one \
                     another title or parameter",
                    m.flow.path
                ),
            ));
        }
        let rec = Self::issues_tx(
            &tx,
            &rules,
            &m.flow,
            std::slice::from_ref(&m.issue),
            &[],
            &[],
            Some(SOURCE_MANUAL),
            actor,
        )?;
        let id = rec
            .first()
            .ok_or_else(|| Error::internal("the finding was not recorded"))?
            .finding_id;
        if !m.flows.is_empty() {
            Self::link_flows_tx(&tx, id, m.flows)?;
        }
        if steps.is_some() {
            tx.execute(
                "UPDATE findings SET steps_json = ?2 WHERE id = ?1",
                params![id, steps],
            )
            .map_err(db_err)?;
        }
        append_audit_tx(
            &tx,
            actor,
            "finding.create",
            &serde_json::json!({
                "finding": id,
                "check": m.issue.check_id,
                "title": m.issue.title,
                "severity": m.issue.severity.as_str(),
                "host": host,
                "flow": m.flow.id,
            }),
            "ok",
        )?;
        let mut flows = vec![m.flow.id];
        flows.extend(m.flows);
        set_tier(&tx, actor, id, m.tier, &flows)?;
        tx.commit().map_err(db_err)?;
        Ok(self.finding(id)?.finding)
    }

    /// Change a finding written by hand (audited `finding.update` with the
    /// names of what changed). A scanner's finding is refused: its text is
    /// the record of what the check saw.
    pub fn edit_manual_finding(
        &mut self,
        actor: &Origin,
        id: i64,
        e: &ManualEdit,
    ) -> Result<Finding, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let source: Option<String> = tx
            .query_row("SELECT source FROM findings WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no finding with id {id}")))?;
        if source.as_deref() != Some(SOURCE_MANUAL) {
            return Err(Error::invalid(format!(
                "finding {id} was raised by a scan ({}); only findings written by hand can be \
                 edited",
                source.as_deref().unwrap_or("passive")
            )));
        }
        let mut changed: Vec<&str> = Vec::new();
        let mut set = |name: &'static str, column: &str, value: &dyn rusqlite::ToSql| {
            changed.push(name);
            tx.execute(
                &format!("UPDATE findings SET {column} = ?2 WHERE id = ?1"),
                params![id, value],
            )
            .map(|_| ())
            .map_err(db_err)
        };
        if let Some(t) = &e.title {
            set("title", "title", t)?;
        }
        if let Some(s) = e.severity {
            set("severity", "severity", &s.as_str())?;
            tx.execute(
                "UPDATE findings SET severity_rank = ?2 WHERE id = ?1",
                params![id, s.rank()],
            )
            .map_err(db_err)?;
        }
        if let Some(d) = &e.description {
            set("description", "description", d)?;
        }
        if let Some(r) = &e.remediation {
            set("remediation", "remediation", r)?;
        }
        if let Some(c) = &e.cwe {
            set("cwe", "cwe", c)?;
        }
        if let Some(r) = &e.references {
            let json = (!r.is_empty()).then(|| to_json(r)).transpose()?;
            set("references", "references_json", &json)?;
        }
        if let Some(s) = &e.steps {
            set("steps", "steps_json", &steps_json(s)?)?;
        }
        if let Some(ev) = &e.evidence {
            let json = to_json(ev)?;
            set("evidence", "evidence_json", &json)?;
            tx.execute(
                "UPDATE finding_occurrences SET evidence_json = ?3
                  WHERE finding_id = ?1 AND flow_id = ?2",
                params![id, ev.flow_id, json],
            )
            .map_err(db_err)?;
        }
        if !e.flows.is_empty() {
            changed.push("flows");
            Self::link_flows_tx(&tx, id, &e.flows)?;
        }
        if e.tier.is_some() {
            changed.push("tier");
        }
        if changed.is_empty() {
            return Err(Error::invalid("nothing to change"));
        }
        tx.execute(
            "UPDATE findings SET updated_ms = ?2 WHERE id = ?1",
            params![id, now_ms()],
        )
        .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "finding.update",
            &serde_json::json!({ "finding": id, "changed": changed }),
            "ok",
        )?;
        if let Some(t) = e.tier {
            set_tier(&tx, actor, id, t, &[])?;
        }
        let change = crate::versions::changed(&tx, actor, format!("finding:{id}"))?;
        tx.commit().map_err(db_err)?;
        self.tell([change]);
        Ok(self.finding(id)?.finding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_model::{Confidence, Dedup, Location, Scheme};

    fn issue(title: &str) -> Issue {
        Issue {
            check_id: "manual/open-page".into(),
            title: title.into(),
            severity: Severity::High,
            confidence: Confidence::High,
            dedup: Dedup::Path,
            param: None,
            description: "Anyone can read it.".into(),
            remediation: String::new(),
            evidence: Evidence {
                flow_id: None,
                location: Location::ResponseBody,
                start: None,
                end: None,
                excerpt: "secret plans".into(),
            },
            taxonomy: Default::default(),
        }
    }

    fn flow(id: i64) -> FindingFlow<'static> {
        FindingFlow {
            id,
            scheme: Scheme::Https,
            host: "App.test",
            port: 443,
            path: "/plans",
            started_ms: 1,
        }
    }

    fn create(s: &mut Store) -> Result<Finding, Error> {
        s.create_manual_finding(
            &Origin::System,
            &ManualFinding {
                issue: issue("Open page"),
                flow: flow(0),
                flows: &[],
                steps: &["Open it".to_string()],
                tier: Tier::Likely,
            },
        )
    }

    #[test]
    fn a_finding_is_written_once_and_edited_in_part() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let f = create(&mut s).unwrap();
        assert_eq!(f.source, SOURCE_MANUAL);
        assert_eq!(f.tier, Tier::Likely);
        let e = create(&mut s).unwrap_err();
        assert_eq!(e.code, ErrorCode::Conflict);
        assert!(e.message.contains(&f.id.to_string()), "{e}");

        let edit = ManualEdit {
            title: Some("Plans open to everyone".into()),
            severity: Some(Severity::Low),
            tier: Some(Tier::Confirmed),
            ..Default::default()
        };
        let g = s.edit_manual_finding(&Origin::System, f.id, &edit).unwrap();
        assert_eq!(
            (g.id, g.severity, g.tier),
            (f.id, Severity::Low, Tier::Confirmed)
        );
        assert_eq!(g.description, f.description, "what was not named stays");
        assert_eq!(g.check_id, f.check_id, "it is still the same finding");
        // So writing the first one again is still a conflict.
        assert_eq!(create(&mut s).unwrap_err().code, ErrorCode::Conflict);
    }

    #[test]
    fn a_scanners_finding_and_an_empty_edit_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let mine = create(&mut s).unwrap().id;
        let scan = s
            .record_workflow_issues(
                &flow(0),
                &[Issue {
                    check_id: "workflow/w/x".into(),
                    ..issue("By a scan")
                }],
                &Origin::System,
            )
            .unwrap()[0]
            .finding_id;
        let low = ManualEdit {
            severity: Some(Severity::Low),
            ..Default::default()
        };
        assert!(s.edit_manual_finding(&Origin::System, scan, &low).is_err());
        let none = ManualEdit::default();
        assert!(s.edit_manual_finding(&Origin::System, mine, &none).is_err());
        let e = s
            .edit_manual_finding(&Origin::System, 999, &low)
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::NotFound);
    }
}
