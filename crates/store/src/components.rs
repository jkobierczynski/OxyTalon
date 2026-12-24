//! Components recognised on the targets and the advisories known for their
//! versions (migration 44): libraries, frameworks and server software
//! (`components`), and per component the vulnerabilities its version is
//! affected by (`component_advisories`).
//!
//! The passive worker writes them (`oxytalon_vuln`). They are derived from
//! recorded flows and the vulnerability data, so the writes are not audited.
//! An advisory's fields are copied, with the data they came from: a result
//! stays readable when the data moves on.

use oxytalon_model::Error;
use rusqlite::{OptionalExtension, Row, Transaction, params, params_from_iter};
use serde::{Deserialize, Serialize};

use crate::{FlowReader, Store, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE components (
    id           INTEGER PRIMARY KEY,
    host         TEXT NOT NULL,
    port         INTEGER NOT NULL,
    key          TEXT NOT NULL,
    name         TEXT NOT NULL,
    package      TEXT,
    cpe          TEXT,
    version      TEXT NOT NULL DEFAULT '',
    precision    TEXT NOT NULL,
    strength     TEXT NOT NULL,
    strength_rank INTEGER NOT NULL,
    source       TEXT NOT NULL,
    evidence     TEXT NOT NULL,
    backportable INTEGER NOT NULL DEFAULT 0,
    urls_json    TEXT NOT NULL,
    first_flow   INTEGER NOT NULL,
    last_flow    INTEGER NOT NULL,
    first_ms     INTEGER NOT NULL,
    last_ms      INTEGER NOT NULL,
    data         TEXT,
    advisories   INTEGER NOT NULL DEFAULT 0,
    undecided    INTEGER NOT NULL DEFAULT 0,
    finding_id   INTEGER,
    UNIQUE (host, port, key, version)
);
CREATE INDEX components_finding ON components (finding_id);
CREATE TABLE component_advisories (
    component    INTEGER NOT NULL REFERENCES components (id) ON DELETE CASCADE,
    seq          INTEGER NOT NULL,
    vuln_id      TEXT NOT NULL,
    ids_json     TEXT NOT NULL,
    title        TEXT NOT NULL,
    state        TEXT NOT NULL,
    conditions   TEXT NOT NULL,
    partial      INTEGER NOT NULL DEFAULT 0,
    disputed     INTEGER NOT NULL DEFAULT 0,
    cvss_vector  TEXT,
    cvss_version TEXT,
    cvss_score   REAL,
    cvss_source  TEXT,
    cwe_json     TEXT NOT NULL,
    exploited    TEXT,
    fixed        TEXT,
    data         TEXT NOT NULL,
    finding_id   INTEGER,
    PRIMARY KEY (component, vuln_id)
) WITHOUT ROWID;
CREATE INDEX component_advisories_vuln ON component_advisories (vuln_id);
"#;

/// What an advisory needs besides the version (migration 45): what the
/// responses of a host showed about it (`host_facts`), and the answers per
/// advisory. Every component is compared again, because the answers are new.
pub(crate) const CONDITIONS_MIGRATION: &str = r#"
CREATE TABLE host_facts (
    host     TEXT NOT NULL,
    port     INTEGER NOT NULL,
    fact     TEXT NOT NULL,
    evidence TEXT NOT NULL,
    flow     INTEGER NOT NULL,
    first_ms INTEGER NOT NULL,
    PRIMARY KEY (host, port, fact)
) WITHOUT ROWID;
ALTER TABLE component_advisories ADD COLUMN needs_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE component_advisories ADD COLUMN note TEXT NOT NULL DEFAULT '';
UPDATE components SET data = NULL;
"#;

/// The result of a check run to confirm a CVE on a target (migration 46).
/// **A vulnerable version is not a confirmed vulnerability:** only a row here,
/// written by the confirm job after a check demonstrated the CVE (or ran and
/// did not), carries that. Keyed by host, port and vuln id so it survives a
/// component being re-created and a rematch; it is read back into `compare`.
pub(crate) const TESTS_MIGRATION: &str = r#"
CREATE TABLE advisory_tests (
    host     TEXT NOT NULL,
    port     INTEGER NOT NULL,
    vuln_id  TEXT NOT NULL,
    outcome  TEXT NOT NULL,
    finding  INTEGER,
    check_id TEXT,
    at_ms    INTEGER NOT NULL,
    PRIMARY KEY (host, port, vuln_id)
) WITHOUT ROWID;
"#;

/// Facts the table may hold.
pub const HOST_FACTS_MAX: i64 = 200_000;
/// Component rows the table may hold. Past it, known ones are still updated.
pub const COMPONENTS_MAX: i64 = 100_000;
/// Advisories kept per component.
pub const COMPONENT_ADVISORIES_MAX: usize = 1000;
/// URLs kept per component.
pub const COMPONENT_URLS_MAX: usize = 20;
/// Components returned by one query.
pub const COMPONENT_PAGE: usize = 1000;

/// Tests the table may hold.
pub const ADVISORY_TESTS_MAX: i64 = 200_000;

/// The newest result of a check run to confirm one CVE on a host and port.
#[derive(Debug, Clone)]
pub struct AdvisoryTest {
    pub vuln_id: String,
    /// `demonstrated` (a check showed it) or `not_reproduced` (a check ran
    /// and did not).
    pub outcome: String,
    /// The finding the check raised, for a demonstration.
    pub finding: Option<i64>,
    /// The check that ran (a rule id, or `template:<id>`).
    pub check_id: Option<String>,
    pub at_ms: i64,
}

/// A component as one response showed it.
#[derive(Debug, Clone)]
pub struct NewComponent<'a> {
    pub flow: i64,
    pub host: &'a str,
    pub port: u16,
    /// What makes it the same product: its package URL without a version,
    /// or its name.
    pub key: &'a str,
    pub name: &'a str,
    /// The package URL, without a version.
    pub package: Option<&'a str>,
    pub cpe: Option<&'a str>,
    /// As it was written; empty when it is not known.
    pub version: &'a str,
    /// `exact`, `partial` or `none`.
    pub precision: &'a str,
    pub strength: &'a str,
    /// Orders the strengths; a stronger sign replaces a weaker one.
    pub strength_rank: u8,
    pub source: &'a str,
    pub evidence: &'a str,
    pub backportable: bool,
    /// Where it was seen.
    pub url: &'a str,
    /// Its being there may answer what an advisory of another component of
    /// the host needs.
    pub tells: bool,
}

/// A stored component.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Component {
    pub id: i64,
    pub host: String,
    pub port: u16,
    pub name: String,
    pub package: Option<String>,
    pub cpe: Option<String>,
    pub version: Option<String>,
    pub precision: String,
    pub strength: String,
    pub source: String,
    pub evidence: String,
    pub backportable: bool,
    pub urls: Vec<String>,
    pub first_flow: i64,
    pub last_flow: i64,
    pub first_ms: i64,
    pub last_ms: i64,
    /// The vulnerability data it was matched with; `None` when it was not.
    pub data: Option<String>,
    /// Known vulnerabilities its version is affected by.
    pub advisories: usize,
    /// Those whose ranges could not be compared with its version.
    pub undecided: usize,
    /// The finding about its known advisories.
    pub finding_id: Option<i64>,
}

/// One vulnerability known for a component's version. **Not a confirmed
/// vulnerability** unless `finding_id` names the finding that showed it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComponentAdvisory {
    /// The CVE when there is one.
    pub id: String,
    pub ids: Vec<String>,
    pub title: String,
    /// `version_affected`, `conditions_seen`, `confirmed` or
    /// `not_reproduced`.
    pub state: String,
    /// What it needs besides the version: `seen`, `not_seen`, `unknown`.
    pub conditions: String,
    /// Only some versions the component may have are affected.
    pub partial: bool,
    /// Another record says this version is not affected.
    pub disputed: bool,
    pub cvss_vector: Option<String>,
    pub cvss_version: Option<String>,
    pub cvss_score: Option<f64>,
    /// Who scored it.
    pub cvss_source: Option<String>,
    pub cwe: Vec<u32>,
    /// The day it was listed as exploited in the wild.
    pub exploited: Option<String>,
    pub fixed: Option<String>,
    /// The vulnerability data this is from.
    pub data: String,
    pub finding_id: Option<i64>,
    /// What it needs besides the version, when somebody wrote that down.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needs: Vec<ComponentNeed>,
    /// What else matters and traffic cannot show.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// One need of an advisory, and what this host and port showed of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentNeed {
    pub what: String,
    /// `seen`, `not_seen` or `unknown`.
    pub answer: String,
    /// What was seen, for people.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub because: Vec<String>,
    /// The flows it was seen in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<i64>,
}

/// Something a response showed about the server of a host and port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFact {
    pub fact: String,
    pub evidence: String,
    pub flow: i64,
}

/// What [`Store::record_component`] did.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedComponent {
    pub component: Component,
    pub new: bool,
    /// Its strength grew, so its finding may need another grade.
    pub stronger: bool,
}

/// Which components to list.
#[derive(Debug, Clone, Default)]
pub struct ComponentQuery<'a> {
    pub host: Option<&'a str>,
    /// Part of the name, package or CPE.
    pub contains: Option<&'a str>,
    /// Only those with known advisories.
    pub with_advisories: bool,
    /// Only those with this vulnerability (any of its ids).
    pub vulnerability: Option<&'a str>,
    /// Only ids after this one.
    pub after: i64,
    pub limit: usize,
}

const COLS: &str = "id, host, port, name, package, cpe, version, precision, strength, source,
    evidence, backportable, urls_json, first_flow, last_flow, first_ms, last_ms, data,
    advisories, undecided, finding_id";

fn component_row(r: &Row<'_>) -> rusqlite::Result<Component> {
    Ok(Component {
        id: r.get(0)?,
        host: r.get(1)?,
        port: r.get(2)?,
        name: r.get(3)?,
        package: r.get(4)?,
        cpe: r.get(5)?,
        version: r
            .get::<_, String>(6)
            .map(|v| (!v.is_empty()).then_some(v))?,
        precision: r.get(7)?,
        strength: r.get(8)?,
        source: r.get(9)?,
        evidence: r.get(10)?,
        backportable: r.get(11)?,
        urls: serde_json::from_str(&r.get::<_, String>(12)?).unwrap_or_default(),
        first_flow: r.get(13)?,
        last_flow: r.get(14)?,
        first_ms: r.get(15)?,
        last_ms: r.get(16)?,
        data: r.get(17)?,
        advisories: r.get::<_, i64>(18)? as usize,
        undecided: r.get::<_, i64>(19)? as usize,
        finding_id: r.get(20)?,
    })
}

/// The components of a host and port but one are to be compared again.
fn due_again(tx: &Transaction<'_>, host: &str, port: u16, but: i64) -> Result<(), Error> {
    tx.execute(
        "UPDATE components SET data = NULL WHERE host = ?1 AND port = ?2 AND id <> ?3",
        params![host, port, but],
    )
    .map_err(db_err)?;
    Ok(())
}

fn json(v: &impl Serialize) -> Result<String, Error> {
    serde_json::to_string(v).map_err(|e| Error::internal(e.to_string()))
}

impl Store {
    /// Records that a flow showed a component. `None` when it adds nothing:
    /// a product without a version whose version is known on that host, or a
    /// new one while the table is full.
    pub fn record_component(
        &mut self,
        c: &NewComponent<'_>,
    ) -> Result<Option<RecordedComponent>, Error> {
        let now = now_ms();
        let host = c.host.to_ascii_lowercase();
        let tx = self.conn.transaction().map_err(db_err)?;
        if c.version.is_empty() {
            let known: bool = tx
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM components
                      WHERE host = ?1 AND port = ?2 AND key = ?3 AND version <> '')",
                    params![host, c.port, c.key],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            if known {
                return Ok(None);
            }
        }
        let known = tx
            .query_row(
                &format!(
                    "SELECT {COLS}, strength_rank FROM components
                      WHERE host = ?1 AND port = ?2 AND key = ?3 AND version = ?4"
                ),
                params![host, c.port, c.key, c.version],
                |r| Ok((component_row(r)?, r.get::<_, u8>(21)?)),
            )
            .optional()
            .map_err(db_err)?;
        let (id, new, stronger) = match known {
            Some((was, rank)) => {
                let mut urls = was.urls;
                if urls.len() < COMPONENT_URLS_MAX && !urls.iter().any(|u| u == c.url) {
                    urls.push(c.url.to_owned());
                }
                tx.execute(
                    "UPDATE components SET urls_json = ?2, first_flow = min(first_flow, ?3),
                        last_flow = max(last_flow, ?3), last_ms = ?4 WHERE id = ?1",
                    params![was.id, json(&urls)?, c.flow, now],
                )
                .map_err(db_err)?;
                let stronger = c.strength_rank > rank;
                if stronger {
                    tx.execute(
                        "UPDATE components SET strength = ?2, strength_rank = ?3, source = ?4,
                            evidence = ?5, backportable = ?6, cpe = coalesce(cpe, ?7)
                          WHERE id = ?1",
                        params![
                            was.id,
                            c.strength,
                            c.strength_rank,
                            c.source,
                            c.evidence,
                            c.backportable,
                            c.cpe
                        ],
                    )
                    .map_err(db_err)?;
                }
                (was.id, false, stronger)
            }
            None => {
                let rows: i64 = tx
                    .query_row("SELECT count(*) FROM components", [], |r| r.get(0))
                    .map_err(db_err)?;
                if rows >= COMPONENTS_MAX {
                    return Ok(None);
                }
                tx.execute(
                    "DELETE FROM components
                      WHERE host = ?1 AND port = ?2 AND key = ?3 AND version = ''",
                    params![host, c.port, c.key],
                )
                .map_err(db_err)?;
                tx.execute(
                    "INSERT INTO components (host, port, key, name, package, cpe, version,
                        precision, strength, strength_rank, source, evidence, backportable,
                        urls_json, first_flow, last_flow, first_ms, last_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                        ?15, ?16, ?16)",
                    params![
                        host,
                        c.port,
                        c.key,
                        c.name,
                        c.package,
                        c.cpe,
                        c.version,
                        c.precision,
                        c.strength,
                        c.strength_rank,
                        c.source,
                        c.evidence,
                        c.backportable,
                        json(&[c.url])?,
                        c.flow,
                        now,
                    ],
                )
                .map_err(db_err)?;
                let id = tx.last_insert_rowid();
                if c.tells {
                    due_again(&tx, &host, c.port, id)?;
                }
                (id, true, false)
            }
        };
        let component = tx
            .query_row(
                &format!("SELECT {COLS} FROM components WHERE id = ?1"),
                [id],
                component_row,
            )
            .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(Some(RecordedComponent {
            component,
            new,
            stronger,
        }))
    }

    /// Keeps what a response showed about the server of a host and port, and
    /// says whether any of it is new. The components there are then due to be
    /// compared again, in the same transaction, so that a stop in between
    /// loses nothing.
    pub fn record_host_facts(
        &mut self,
        host: &str,
        port: u16,
        facts: &[HostFact],
    ) -> Result<bool, Error> {
        let host = host.to_ascii_lowercase();
        let tx = self.conn.transaction().map_err(db_err)?;
        let mut new = 0;
        for f in facts {
            let known: bool = tx
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM host_facts
                      WHERE host = ?1 AND port = ?2 AND fact = ?3)",
                )
                .and_then(|mut q| q.query_row(params![host, port, f.fact], |r| r.get(0)))
                .map_err(db_err)?;
            if known {
                continue;
            }
            new += tx
                .execute(
                    "INSERT INTO host_facts (host, port, fact, evidence, flow, first_ms)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6
                      WHERE (SELECT count(*) FROM host_facts) < ?7",
                    params![
                        host,
                        port,
                        f.fact,
                        f.evidence,
                        f.flow,
                        now_ms(),
                        HOST_FACTS_MAX
                    ],
                )
                .map_err(db_err)?;
        }
        if new > 0 {
            due_again(&tx, &host, port, 0)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(new > 0)
    }

    /// Replaces what is known about a component's version with a match
    /// against `data`.
    pub fn set_component_advisories(
        &mut self,
        component: i64,
        data: &str,
        undecided: usize,
        advisories: &[ComponentAdvisory],
    ) -> Result<(), Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let kept = &advisories[..advisories.len().min(COMPONENT_ADVISORIES_MAX)];
        let n = tx
            .execute(
                "UPDATE components SET data = ?2, advisories = ?3, undecided = ?4 WHERE id = ?1",
                params![component, data, advisories.len() as i64, undecided as i64],
            )
            .map_err(db_err)?;
        if n == 0 {
            return Err(Error::new(
                oxytalon_model::ErrorCode::NotFound,
                format!("no component with id {component}"),
            ));
        }
        tx.execute(
            "DELETE FROM component_advisories WHERE component = ?1",
            [component],
        )
        .map_err(db_err)?;
        {
            let mut st = tx
                .prepare(
                    "INSERT OR IGNORE INTO component_advisories (component, seq, vuln_id, ids_json,
                        title, state, conditions, partial, disputed, cvss_vector, cvss_version,
                        cvss_score, cvss_source, cwe_json, exploited, fixed, data, finding_id,
                        needs_json, note)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                        ?16, ?17, ?18, ?19, ?20)",
                )
                .map_err(db_err)?;
            for (seq, a) in kept.iter().enumerate() {
                st.execute(params![
                    component,
                    seq as i64,
                    a.id,
                    json(&a.ids)?,
                    a.title,
                    a.state,
                    a.conditions,
                    a.partial,
                    a.disputed,
                    a.cvss_vector,
                    a.cvss_version,
                    a.cvss_score,
                    a.cvss_source,
                    json(&a.cwe)?,
                    a.exploited,
                    a.fixed,
                    a.data,
                    a.finding_id,
                    json(&a.needs)?,
                    a.note,
                ])
                .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)
    }

    /// Names the finding about a component's known advisories.
    pub fn set_component_finding(&mut self, component: i64, finding: i64) -> Result<(), Error> {
        self.conn
            .execute(
                "UPDATE components SET finding_id = ?2 WHERE id = ?1",
                params![component, finding],
            )
            .map_err(db_err)?;
        Ok(())
    }

    /// Records the result of a check run to confirm `vuln_ids` on a host and
    /// port, one row per id (so aliases carry it too), and marks that host's
    /// components to be compared again, so the result shows at once. A
    /// `demonstrated` row names the finding that showed it. Bounded.
    pub fn record_advisory_test(
        &mut self,
        host: &str,
        port: u16,
        vuln_ids: &[String],
        outcome: &str,
        finding: Option<i64>,
        check_id: Option<&str>,
    ) -> Result<(), Error> {
        let host = host.to_ascii_lowercase();
        let now = now_ms();
        let tx = self.conn.transaction().map_err(db_err)?;
        for id in vuln_ids {
            tx.execute(
                "INSERT INTO advisory_tests (host, port, vuln_id, outcome, finding, check_id, at_ms)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
                  WHERE (SELECT count(*) FROM advisory_tests) < ?8
                     OR EXISTS (SELECT 1 FROM advisory_tests
                                 WHERE host = ?1 AND port = ?2 AND vuln_id = ?3)
                 ON CONFLICT (host, port, vuln_id) DO UPDATE SET
                     outcome = excluded.outcome, finding = excluded.finding,
                     check_id = excluded.check_id, at_ms = excluded.at_ms",
                params![host, port, id, outcome, finding, check_id, now, ADVISORY_TESTS_MAX],
            )
            .map_err(db_err)?;
        }
        due_again(&tx, &host, port, 0)?;
        tx.commit().map_err(db_err)
    }
}

impl FlowReader {
    /// Components by id.
    pub fn components(&self, q: &ComponentQuery<'_>) -> Result<Vec<Component>, Error> {
        let mut wh = vec!["id > ?".to_string()];
        let mut args: Vec<rusqlite::types::Value> = vec![q.after.into()];
        if let Some(h) = q.host.filter(|h| !h.is_empty()) {
            wh.push("host = lower(?)".into());
            args.push(h.to_string().into());
        }
        if let Some(c) = q.contains.filter(|c| !c.is_empty()) {
            wh.push(
                "instr(lower(name || ' ' || coalesce(package, '') || ' ' || coalesce(cpe, '')),
                    lower(?)) > 0"
                    .into(),
            );
            args.push(c.to_string().into());
        }
        if q.with_advisories {
            wh.push("advisories > 0".into());
        }
        if let Some(v) = q.vulnerability.filter(|v| !v.is_empty()) {
            wh.push(
                "id IN (SELECT component FROM component_advisories, json_each(ids_json)
                         WHERE json_each.value = ? COLLATE NOCASE)"
                    .into(),
            );
            args.push(v.to_string().into());
        }
        let sql = format!(
            "SELECT {COLS} FROM components WHERE {} ORDER BY id LIMIT {}",
            wh.join(" AND "),
            q.limit.clamp(1, COMPONENT_PAGE)
        );
        let mut st = self.conn.prepare(&sql).map_err(db_err)?;
        let rows = st
            .query_map(params_from_iter(args), component_row)
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    pub fn component(&self, id: i64) -> Result<Option<Component>, Error> {
        self.conn
            .query_row(
                &format!("SELECT {COLS} FROM components WHERE id = ?1"),
                [id],
                component_row,
            )
            .optional()
            .map_err(db_err)
    }

    /// The component a finding is about.
    pub fn component_of_finding(&self, finding: i64) -> Result<Option<Component>, Error> {
        self.conn
            .query_row(
                &format!("SELECT {COLS} FROM components WHERE finding_id = ?1 ORDER BY id LIMIT 1"),
                [finding],
                component_row,
            )
            .optional()
            .map_err(db_err)
    }

    /// Components matched with other data than `data`, by id after `after`.
    pub fn components_to_match(
        &self,
        data: &str,
        after: i64,
        limit: usize,
    ) -> Result<Vec<Component>, Error> {
        let mut st = self
            .conn
            .prepare(&format!(
                "SELECT {COLS} FROM components WHERE id > ?1 AND data IS NOT ?2
                  ORDER BY id LIMIT ?3"
            ))
            .map_err(db_err)?;
        let rows = st
            .query_map(params![after, data, limit as i64], component_row)
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// Those of one host and port, compared with other data or, since another
    /// fact or component was found there, never.
    pub fn components_to_match_on(
        &self,
        host: &str,
        port: u16,
        data: &str,
    ) -> Result<Vec<Component>, Error> {
        let mut st = self
            .conn
            .prepare_cached(&format!(
                "SELECT {COLS} FROM components
                  WHERE host = ?1 AND port = ?2 AND data IS NOT ?3 ORDER BY id"
            ))
            .map_err(db_err)?;
        let rows = st
            .query_map(
                params![host.to_ascii_lowercase(), port, data],
                component_row,
            )
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// What the responses of a host and port showed about its server.
    pub fn host_facts(&self, host: &str, port: u16) -> Result<Vec<HostFact>, Error> {
        let mut st = self
            .conn
            .prepare_cached(
                "SELECT fact, evidence, flow FROM host_facts
                  WHERE host = ?1 AND port = ?2 ORDER BY fact",
            )
            .map_err(db_err)?;
        let rows = st
            .query_map(params![host.to_ascii_lowercase(), port], |r| {
                Ok(HostFact {
                    fact: r.get(0)?,
                    evidence: r.get(1)?,
                    flow: r.get(2)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// The packages found on a host and port, each with the flow that showed
    /// it first.
    pub fn host_packages(&self, host: &str, port: u16) -> Result<Vec<(String, i64)>, Error> {
        let mut st = self
            .conn
            .prepare_cached(
                "SELECT package, min(first_flow) FROM components
                  WHERE host = ?1 AND port = ?2 AND package IS NOT NULL GROUP BY package",
            )
            .map_err(db_err)?;
        let rows = st
            .query_map(params![host.to_ascii_lowercase(), port], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// What is known about a component's version: in the order it was
    /// stored.
    pub fn component_advisories(&self, component: i64) -> Result<Vec<ComponentAdvisory>, Error> {
        let mut st = self
            .conn
            .prepare(
                "SELECT vuln_id, ids_json, title, state, conditions, partial, disputed,
                    cvss_vector, cvss_version, cvss_score, cvss_source, cwe_json, exploited,
                    fixed, data, finding_id, needs_json, note
                   FROM component_advisories WHERE component = ?1 ORDER BY seq",
            )
            .map_err(db_err)?;
        let rows = st
            .query_map([component], |r| {
                Ok(ComponentAdvisory {
                    id: r.get(0)?,
                    ids: serde_json::from_str(&r.get::<_, String>(1)?).unwrap_or_default(),
                    title: r.get(2)?,
                    state: r.get(3)?,
                    conditions: r.get(4)?,
                    partial: r.get(5)?,
                    disputed: r.get(6)?,
                    cvss_vector: r.get(7)?,
                    cvss_version: r.get(8)?,
                    cvss_score: r.get(9)?,
                    cvss_source: r.get(10)?,
                    cwe: serde_json::from_str(&r.get::<_, String>(11)?).unwrap_or_default(),
                    exploited: r.get(12)?,
                    fixed: r.get(13)?,
                    data: r.get(14)?,
                    finding_id: r.get(15)?,
                    needs: serde_json::from_str(&r.get::<_, String>(16)?).unwrap_or_default(),
                    note: r.get(17)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// The newest check result per CVE on a host and port.
    pub fn advisory_tests(&self, host: &str, port: u16) -> Result<Vec<AdvisoryTest>, Error> {
        let host = host.to_ascii_lowercase();
        let mut q = self
            .conn
            .prepare(
                "SELECT vuln_id, outcome, finding, check_id, at_ms FROM advisory_tests
                  WHERE host = ?1 AND port = ?2",
            )
            .map_err(db_err)?;
        let rows = q
            .query_map(params![host, port], |r| {
                Ok(AdvisoryTest {
                    vuln_id: r.get(0)?,
                    outcome: r.get(1)?,
                    finding: r.get(2)?,
                    check_id: r.get(3)?,
                    at_ms: r.get(4)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// How many components are stored, how many have known advisories.
    pub fn component_counts(&self) -> Result<(i64, i64), Error> {
        self.conn
            .query_row(
                "SELECT count(*), coalesce(sum(advisories > 0), 0) FROM components",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(db_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jquery<'a>(version: &'a str, flow: i64, url: &'a str) -> NewComponent<'a> {
        NewComponent {
            flow,
            host: "App.Test",
            port: 443,
            key: "pkg:npm/jquery",
            name: "jquery",
            package: Some("pkg:npm/jquery"),
            cpe: None,
            version,
            precision: if version.is_empty() { "none" } else { "exact" },
            strength: "weak",
            strength_rank: 0,
            source: "url",
            evidence: "jquery.js",
            backportable: false,
            url,
            tells: false,
        }
    }

    fn cve(id: &str) -> ComponentAdvisory {
        ComponentAdvisory {
            id: id.into(),
            ids: vec![id.into(), "GHSA-aaaa-bbbb-cccc".into()],
            title: "XSS".into(),
            state: "version_affected".into(),
            conditions: "unknown".into(),
            partial: false,
            disputed: false,
            cvss_vector: None,
            cvss_version: None,
            cvss_score: Some(6.1),
            cvss_source: None,
            cwe: vec![79],
            exploited: None,
            fixed: Some("3.5.0".into()),
            data: "baseline 2026-12-24".into(),
            finding_id: None,
            needs: vec![ComponentNeed {
                what: "HTTP/2 is on".into(),
                answer: "seen".into(),
                because: vec!["the server answered over HTTP/2".into()],
                flows: vec![7],
            }],
            note: "and a slow client".into(),
        }
    }

    #[test]
    fn a_component_is_one_row_per_version_and_keeps_its_strongest_sign() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let nameless = s.record_component(&jquery("", 1, "/a")).unwrap().unwrap();
        assert!(nameless.new && nameless.component.version.is_none());
        let first = s.record_component(&jquery("3.4.1", 2, "/a")).unwrap();
        let first = first.unwrap();
        assert!(first.new);
        // The version replaces the row without one, which stays away.
        assert_eq!(s.record_component(&jquery("", 3, "/b")).unwrap(), None);
        let again = NewComponent {
            strength: "strong",
            strength_rank: 2,
            source: "content",
            evidence: "/*! jQuery v3.4.1",
            ..jquery("3.4.1", 4, "/b")
        };
        let r = s.record_component(&again).unwrap().unwrap();
        assert!(!r.new && r.stronger);
        assert_eq!(r.component.id, first.component.id);
        assert_eq!(r.component.source, "content");
        assert_eq!(r.component.urls, ["/a", "/b"]);
        assert_eq!((r.component.first_flow, r.component.last_flow), (2, 4));
        // A weaker sign changes nothing but where it was seen.
        let r = s.record_component(&jquery("3.4.1", 5, "/b")).unwrap();
        let r = r.unwrap();
        assert!(!r.stronger);
        assert_eq!(r.component.strength, "strong");
        // Another version is another row.
        assert!(
            s.record_component(&jquery("1.8.3", 6, "/c"))
                .unwrap()
                .unwrap()
                .new
        );
        let r = s.flow_reader().unwrap();
        assert_eq!(r.component_counts().unwrap(), (2, 0));
    }

    #[test]
    fn advisories_are_replaced_and_found_by_any_id() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let id = s
            .record_component(&jquery("3.4.1", 1, "/a"))
            .unwrap()
            .unwrap()
            .component
            .id;
        let r = s.flow_reader().unwrap();
        assert_eq!(r.components_to_match("v1", 0, 10).unwrap().len(), 1);
        s.set_component_advisories(id, "v1", 1, &[cve("CVE-2020-11022"), cve("CVE-2020-11023")])
            .unwrap();
        assert!(r.components_to_match("v1", 0, 10).unwrap().is_empty());
        assert_eq!(r.components_to_match("v2", 0, 10).unwrap().len(), 1);
        let q = |vulnerability| ComponentQuery {
            vulnerability,
            with_advisories: true,
            host: Some("app.TEST"),
            limit: 10,
            ..Default::default()
        };
        for id in ["CVE-2020-11023", "ghsa-aaaa-bbbb-cccc"] {
            assert_eq!(r.components(&q(Some(id))).unwrap().len(), 1, "{id}");
        }
        assert!(r.components(&q(Some("CVE-2020"))).unwrap().is_empty());
        assert_eq!(
            r.component_advisories(id).unwrap()[1],
            cve("CVE-2020-11023")
        );
        s.set_component_advisories(id, "v2", 0, &[]).unwrap();
        assert!(r.component_advisories(id).unwrap().is_empty());
        assert!(r.components(&q(None)).unwrap().is_empty());
        assert!(s.set_component_advisories(99, "v2", 0, &[]).is_err());
    }

    /// A stop between a new fact and the comparison must not lose it.
    #[test]
    fn what_is_new_on_a_host_makes_its_components_due_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let id = s
            .record_component(&jquery("3.4.1", 7, "u"))
            .unwrap()
            .unwrap()
            .component
            .id;
        let other = NewComponent {
            port: 8443,
            ..jquery("3.4.1", 7, "u")
        };
        s.record_component(&other).unwrap().unwrap();
        let r = FlowReader::open(dir.path()).unwrap();
        let compare = |s: &mut Store| {
            for c in r.components_to_match("d1", 0, 10).unwrap() {
                s.set_component_advisories(c.id, "d1", 0, &[]).unwrap();
            }
        };
        let due = |r: &FlowReader| -> Vec<i64> {
            let due = r.components_to_match("d1", 0, 10).unwrap();
            due.iter().map(|c| c.id).collect()
        };
        compare(&mut s);
        let fact = HostFact {
            fact: "apache-http2".into(),
            evidence: "HTTP/2, server: Apache".into(),
            flow: 7,
        };
        let facts = std::slice::from_ref(&fact);
        assert!(s.record_host_facts("App.Test", 443, facts).unwrap());
        assert_eq!(due(&r), [id]);
        assert_eq!(
            r.components_to_match_on("app.test", 443, "d1")
                .unwrap()
                .len(),
            1
        );
        compare(&mut s);
        // Known already: nothing to do.
        assert!(!s.record_host_facts("app.test", 443, facts).unwrap());
        assert!(due(&r).is_empty());
        assert_eq!(r.host_facts("APP.test", 443).unwrap(), [fact]);
        assert!(r.host_facts("app.test", 8443).unwrap().is_empty());

        // So does a component that can answer for another, only when new.
        let nginx = NewComponent {
            key: "pkg:bitnami/nginx",
            package: Some("pkg:bitnami/nginx"),
            tells: true,
            ..jquery("1.24.0", 9, "u")
        };
        s.record_component(&nginx).unwrap().unwrap();
        assert!(due(&r).contains(&id));
        compare(&mut s);
        s.record_component(&nginx).unwrap().unwrap();
        assert!(due(&r).is_empty());
        assert_eq!(
            r.host_packages("app.test", 443).unwrap(),
            [
                ("pkg:bitnami/nginx".to_owned(), 9),
                ("pkg:npm/jquery".to_owned(), 7)
            ]
        );
    }
}
