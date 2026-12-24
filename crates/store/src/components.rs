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
use rusqlite::{OptionalExtension, Row, params, params_from_iter};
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

/// Component rows the table may hold. Past it, known ones are still updated.
pub const COMPONENTS_MAX: i64 = 100_000;
/// Advisories kept per component.
pub const COMPONENT_ADVISORIES_MAX: usize = 1000;
/// URLs kept per component.
pub const COMPONENT_URLS_MAX: usize = 20;
/// Components returned by one query.
pub const COMPONENT_PAGE: usize = 1000;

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
                (tx.last_insert_rowid(), true, false)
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
                        cvss_score, cvss_source, cwe_json, exploited, fixed, data, finding_id)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                        ?16, ?17, ?18)",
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

    /// What is known about a component's version: exploited ones first, then
    /// by score.
    pub fn component_advisories(&self, component: i64) -> Result<Vec<ComponentAdvisory>, Error> {
        let mut st = self
            .conn
            .prepare(
                "SELECT vuln_id, ids_json, title, state, conditions, partial, disputed,
                    cvss_vector, cvss_version, cvss_score, cvss_source, cwe_json, exploited,
                    fixed, data, finding_id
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
}
