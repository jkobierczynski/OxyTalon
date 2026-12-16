//! Highlighter & Extractor results (migration 27): the colour the rules
//! gave a flow (`flows.auto_highlight`, kept apart from the person's own
//! `highlight`), the ids of the rules that matched it (`flows.extracts`,
//! `,id,id,`) and the values they found (`flow_extracts`).
//!
//! The passive worker writes them (`oxytalon_highlight`). Like findings
//! and miner words they are derived from recorded flows, so the writes are
//! not audited; the rule changes that drive them are.

use oxytalon_model::Error;
use rusqlite::{params, params_from_iter};
use serde::Serialize;

use crate::{FlowReader, Store, db_err};

pub(crate) const MIGRATION: &str = r#"
ALTER TABLE flows ADD COLUMN auto_highlight TEXT;
ALTER TABLE flows ADD COLUMN extracts TEXT;
CREATE TABLE flow_extracts (
    flow_id  INTEGER NOT NULL,
    rule     TEXT NOT NULL,
    value    TEXT NOT NULL,
    part     TEXT NOT NULL,
    PRIMARY KEY (flow_id, rule, value)
) WITHOUT ROWID;
CREATE INDEX flow_extracts_rule ON flow_extracts (rule, value);
"#;

/// Value rows the table may hold. Past it, flows still get their colour
/// and rule ids, but no new values.
pub const EXTRACTS_MAX: i64 = 1_000_000;
/// Most distinct values one query returns.
pub const EXTRACTS_PAGE: usize = 5_000;
/// Hosts listed per value.
const HOSTS_PER_VALUE: usize = 10;

/// One value found on a flow, to record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewExtract<'a> {
    pub rule: &'a str,
    pub part: &'a str,
    pub value: &'a str,
}

/// A distinct value a rule found, with where it was seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExtractValue {
    pub rule: String,
    pub value: String,
    /// Where it was first seen in the newest flow holding it.
    pub part: String,
    /// Flows holding it.
    pub flows: i64,
    /// Lower-cased hosts of those flows, at most 10.
    pub hosts: Vec<String>,
    pub first_flow: i64,
    pub last_flow: i64,
}

/// What [`FlowReader::extracts`] selects.
#[derive(Debug, Clone, Default)]
pub struct ExtractQuery<'a> {
    /// Only values of this flow.
    pub flow: Option<i64>,
    /// Only these rules; empty is every rule.
    pub rules: &'a [String],
    /// Only flows to this host (case-insensitive).
    pub host: Option<&'a str>,
    /// Only values containing this text (case-insensitive).
    pub contains: Option<&'a str>,
    pub limit: usize,
}

/// The `flows.extracts` text for a set of rule ids: `,a,b,` so a query can
/// test one id with `extract~",a,"`; `None` when there are none.
pub fn extracts_column(rules: &[String]) -> Option<String> {
    (!rules.is_empty()).then(|| format!(",{},", rules.join(",")))
}

/// The rule ids a `flows.extracts` value holds.
pub fn extracts_ids(col: Option<&str>) -> Vec<String> {
    col.map(|c| {
        c.split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    })
    .unwrap_or_default()
}

impl Store {
    /// Replace what the rules found in flow `flow_id`: its colour, the rule
    /// ids and the values. Running it again with the same input changes
    /// nothing (rescans are idempotent). Returns how many values were
    /// stored (fewer when the table is full).
    pub fn record_extracts(
        &mut self,
        flow_id: i64,
        color: Option<&str>,
        rules: &[String],
        values: &[NewExtract<'_>],
    ) -> Result<usize, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let cols = extracts_column(rules);
        let found = tx
            .execute(
                "UPDATE flows SET auto_highlight = ?2, extracts = ?3 WHERE id = ?1",
                params![flow_id, color, cols],
            )
            .map_err(db_err)?;
        if found == 0 {
            return Err(Error::new(
                oxytalon_model::ErrorCode::NotFound,
                format!("no flow {flow_id}"),
            ));
        }
        tx.execute(
            "DELETE FROM flow_extracts WHERE flow_id = ?1",
            params![flow_id],
        )
        .map_err(db_err)?;
        let mut stored = 0;
        if !values.is_empty() {
            let rows: i64 = tx
                .query_row("SELECT COUNT(*) FROM flow_extracts", [], |r| r.get(0))
                .map_err(db_err)?;
            let room = (EXTRACTS_MAX - rows).max(0) as usize;
            let mut ins = tx
                .prepare(
                    "INSERT OR IGNORE INTO flow_extracts (flow_id, rule, value, part)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(db_err)?;
            for v in values.iter().take(room) {
                stored += ins
                    .execute(params![flow_id, v.rule, v.value, v.part])
                    .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(stored)
    }

    /// Forget every rule's results (colours, ids and values), e.g. before
    /// a rescan with new rules. Returns the flows that had any.
    pub fn clear_extracts(&mut self) -> Result<usize, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let n = tx
            .execute(
                "UPDATE flows SET auto_highlight = NULL, extracts = NULL
                 WHERE auto_highlight IS NOT NULL OR extracts IS NOT NULL",
                [],
            )
            .map_err(db_err)?;
        tx.execute("DELETE FROM flow_extracts", [])
            .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(n)
    }
}

impl FlowReader {
    /// Distinct values the rules found, most widespread first (then
    /// newest).
    pub fn extracts(&self, q: &ExtractQuery<'_>) -> Result<Vec<ExtractValue>, Error> {
        let mut wh = vec!["1".to_string()];
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(f) = q.flow {
            wh.push("e.flow_id = ?".into());
            args.push(f.into());
        }
        if !q.rules.is_empty() {
            wh.push(format!(
                "e.rule IN ({})",
                q.rules.iter().map(|_| "?").collect::<Vec<_>>().join(",")
            ));
            args.extend(q.rules.iter().map(|r| r.clone().into()));
        }
        if let Some(h) = q.host {
            wh.push("lower(f.host) = lower(?)".into());
            args.push(h.to_string().into());
        }
        if let Some(c) = q.contains.filter(|c| !c.is_empty()) {
            wh.push("instr(lower(e.value), lower(?)) > 0".into());
            args.push(c.to_string().into());
        }
        let limit = q.limit.clamp(1, EXTRACTS_PAGE);
        let sql = format!(
            "SELECT e.rule, e.value, COUNT(*), MIN(e.flow_id), MAX(e.flow_id),
                    (SELECT part FROM flow_extracts p
                      WHERE p.rule = e.rule AND p.value = e.value
                      ORDER BY p.flow_id DESC LIMIT 1),
                    group_concat(DISTINCT lower(f.host))
               FROM flow_extracts e JOIN flows f ON f.id = e.flow_id
              WHERE {}
              GROUP BY e.rule, e.value
              ORDER BY COUNT(*) DESC, MAX(e.flow_id) DESC
              LIMIT {limit}",
            wh.join(" AND ")
        );
        let mut st = self.conn.prepare(&sql).map_err(db_err)?;
        let rows = st
            .query_map(params_from_iter(args), |r| {
                let hosts: Option<String> = r.get(6)?;
                let mut hosts: Vec<String> = hosts
                    .unwrap_or_default()
                    .split(',')
                    .filter(|h| !h.is_empty())
                    .map(str::to_string)
                    .collect();
                hosts.sort();
                hosts.truncate(HOSTS_PER_VALUE);
                Ok(ExtractValue {
                    rule: r.get(0)?,
                    value: r.get(1)?,
                    flows: r.get(2)?,
                    first_flow: r.get(3)?,
                    last_flow: r.get(4)?,
                    part: r.get(5)?,
                    hosts,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// How many value rows are stored.
    pub fn extract_rows(&self) -> Result<i64, Error> {
        self.conn
            .query_row("SELECT COUNT(*) FROM flow_extracts", [], |r| r.get(0))
            .map_err(db_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FlowSummary, Page, Query};
    use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme};

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn record(s: &mut Store, host: &str) -> i64 {
        let f = NewFlow {
            origin: Origin::Proxy,
            scheme: Scheme::Http,
            host: host.into(),
            port: 80,
            ip: None,
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: "/".into(),
            request: CapturedMessage {
                head: b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
                body: vec![],
                body_truncated: false,
                trailers: Vec::new(),
            },
            response: Some(CapturedMessage {
                head: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
                body: b"ok".to_vec(),
                body_truncated: false,
                trailers: Vec::new(),
            }),
            status: Some(200),
            started_ms: 1,
            ttfb_ms: Some(2),
            duration_ms: Some(3),
            tls: None,
            error: None,
            original_request: None,
            original_response: None,
            hooks: vec![],
        };
        s.insert_flow(&f).unwrap().0
    }

    fn listed(s: &Store, q: &str) -> Vec<FlowSummary> {
        let page = Page {
            after: None,
            limit: 100,
            oldest_first: true,
        };
        s.flow_reader()
            .unwrap()
            .query(&Query::parse(q).unwrap(), page)
            .unwrap()
    }

    #[test]
    fn extracts_are_replaced_per_flow_and_grouped_by_value() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::create(dir.path()).unwrap();
        let a = record(&mut store, "a.test");
        let b = record(&mut store, "B.test");
        let v = |rule, value| NewExtract {
            rule,
            part: "response.body",
            value,
        };
        store
            .record_extracts(
                a,
                Some("red"),
                &ids(&["email", "aws"]),
                &[v("email", "x@a.test"), v("aws", "AKIA1")],
            )
            .unwrap();
        store
            .record_extracts(b, None, &ids(&["email"]), &[v("email", "x@a.test")])
            .unwrap();
        let r = store.flow_reader().unwrap();
        let q = |q: ExtractQuery<'_>| r.extracts(&ExtractQuery { limit: 100, ..q }).unwrap();
        let all = q(ExtractQuery::default());
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].value, "x@a.test");
        assert_eq!(all[0].flows, 2);
        assert_eq!(all[0].hosts, ["a.test", "b.test"]);
        assert_eq!((all[0].first_flow, all[0].last_flow), (a, b));
        assert_eq!(all[0].part, "response.body");
        let aws = ids(&["aws"]);
        let one = |x: ExtractQuery<'_>| q(x).len();
        assert_eq!(
            one(ExtractQuery {
                rules: &aws,
                ..Default::default()
            }),
            1
        );
        assert_eq!(
            one(ExtractQuery {
                flow: Some(b),
                ..Default::default()
            }),
            1
        );
        assert_eq!(
            one(ExtractQuery {
                host: Some("B.TEST"),
                ..Default::default()
            }),
            1
        );
        assert_eq!(
            one(ExtractQuery {
                contains: Some("akia"),
                ..Default::default()
            }),
            1
        );
        // Listings carry the colour and the rule ids.
        let rows = listed(&store, &format!("id={a}"));
        assert_eq!(rows[0].auto_highlight.as_deref(), Some("red"));
        assert_eq!(rows[0].extracts, ["email", "aws"]);
        // The query language finds flows by rule and by colour.
        assert_eq!(listed(&store, r#"extract~",aws,""#).len(), 1);
        assert_eq!(listed(&store, r#"extract~",email,""#).len(), 2);
        assert_eq!(listed(&store, "auto_highlight=red").len(), 1);
        // The person's own highlight is a different field.
        assert_eq!(listed(&store, "highlight=red").len(), 0);
        // Recording again replaces, never adds.
        store.record_extracts(a, None, &[], &[]).unwrap();
        assert_eq!(store.flow_reader().unwrap().extract_rows().unwrap(), 1);
        let rows = listed(&store, &format!("id={a}"));
        assert_eq!(rows[0].auto_highlight, None);
        assert!(rows[0].extracts.is_empty());
        // Clearing forgets everything.
        assert_eq!(store.clear_extracts().unwrap(), 1);
        assert_eq!(store.flow_reader().unwrap().extract_rows().unwrap(), 0);
        assert!(store.record_extracts(9999, None, &[], &[]).is_err());
    }

    #[test]
    fn the_extracts_column_round_trips() {
        assert_eq!(extracts_column(&[]), None);
        let c = extracts_column(&ids(&["a", "b-c"])).unwrap();
        assert_eq!(c, ",a,b-c,");
        assert_eq!(extracts_ids(Some(&c)), ["a", "b-c"]);
        assert!(extracts_ids(None).is_empty());
    }
}
