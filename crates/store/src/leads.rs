//! What pages did with text from outside them while a person browsed
//! (migration 50), as a linked managed browser told it ([`DomLead`]). The
//! same code doing the same again counts up its row, which then shows the
//! newest text and page.
//!
//! Leads describe what was browsed, so like flows they are not audited;
//! clearing them is.

use oxytalon_model::{DomLead, Error, Origin};
use rusqlite::types::Value;
use rusqlite::{OptionalExtension, Row, params, params_from_iter};
use serde::Serialize;
use serde_json::json;

use crate::{FlowReader, Store, append_audit_tx, db_err, now_ms};

/// Leads kept; those seen longest ago go first.
pub const DOM_LEADS_MAX: usize = 10_000;

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE dom_leads (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    place     TEXT NOT NULL,
    source    TEXT NOT NULL,
    name      TEXT NOT NULL,
    sink      TEXT NOT NULL,
    code      TEXT NOT NULL,
    host      TEXT NOT NULL,
    page      TEXT NOT NULL,
    tab       INTEGER NOT NULL,
    value     TEXT NOT NULL,
    stack     TEXT NOT NULL,
    count     INTEGER NOT NULL DEFAULT 1,
    first_ms  INTEGER NOT NULL,
    last_ms   INTEGER NOT NULL,
    UNIQUE (place, source, name, sink, code)
);
CREATE INDEX dom_leads_last ON dom_leads (last_ms);
"#;

/// A lead as it is kept.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StoredLead {
    pub id: i64,
    #[serde(flatten)]
    pub lead: DomLead,
    /// The call that did it, in one line; empty when not known.
    pub code: String,
    /// How often it was seen.
    pub count: u64,
    pub first_ms: i64,
    pub last_ms: i64,
}

/// Which leads to list; the default lists all.
#[derive(Debug, Clone, Default)]
pub struct LeadQuery<'a> {
    pub id: Option<i64>,
    pub tab: Option<u32>,
    pub source: Option<&'a str>,
    pub sink: Option<&'a str>,
    /// In the page, the name, the text or the code, any case.
    pub text: Option<&'a str>,
    pub limit: usize,
    pub offset: usize,
}

const COLS: &str =
    "id, page, tab, source, name, sink, value, stack, code, count, first_ms, last_ms";

fn row(r: &Row<'_>) -> rusqlite::Result<StoredLead> {
    Ok(StoredLead {
        id: r.get(0)?,
        lead: DomLead {
            page: r.get(1)?,
            tab: r.get(2)?,
            source: r.get(3)?,
            name: r.get(4)?,
            sink: r.get(5)?,
            value: r.get(6)?,
            stack: serde_json::from_str(&r.get::<_, String>(7)?).unwrap_or_default(),
        },
        code: r.get(8)?,
        count: r.get::<_, i64>(9)? as u64,
        first_ms: r.get(10)?,
        last_ms: r.get(11)?,
    })
}

impl Store {
    /// Keep leads. Returns how many were not known yet.
    pub fn record_dom_leads(&mut self, leads: &[DomLead]) -> Result<usize, Error> {
        let now = now_ms();
        let tx = self.conn.transaction().map_err(db_err)?;
        let mut new = 0;
        for l in leads {
            let l = l.clone().bounded();
            let stack =
                serde_json::to_string(&l.stack).map_err(|e| Error::internal(e.to_string()))?;
            let count: i64 = tx
                .query_row(
                    "INSERT INTO dom_leads (place, source, name, sink, code, host, page, tab,
                                            value, stack, first_ms, last_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)
                     ON CONFLICT (place, source, name, sink, code) DO UPDATE SET
                       page = excluded.page, tab = excluded.tab, value = excluded.value,
                       stack = excluded.stack, last_ms = excluded.last_ms, count = count + 1
                     RETURNING count",
                    params![
                        l.page_place(),
                        l.source,
                        l.name,
                        l.sink,
                        l.code(),
                        l.page_host(),
                        l.page,
                        l.tab,
                        l.value,
                        stack,
                        now
                    ],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            new += usize::from(count == 1);
        }
        if new > 0 {
            tx.execute(
                "DELETE FROM dom_leads WHERE id IN (
                   SELECT id FROM dom_leads ORDER BY last_ms DESC, id DESC LIMIT -1 OFFSET ?1)",
                [DOM_LEADS_MAX as i64],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(new)
    }

    /// Forget every lead. Returns how many there were.
    pub fn clear_dom_leads(&mut self, actor: &Origin) -> Result<usize, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let n = tx.execute("DELETE FROM dom_leads", []).map_err(db_err)?;
        append_audit_tx(&tx, actor, "dom.leads.clear", &json!({"cleared": n}), "ok")?;
        tx.commit().map_err(db_err)?;
        Ok(n)
    }
}

impl FlowReader {
    /// Leads, the one seen last first, and how many match in all.
    pub fn dom_leads(&self, q: &LeadQuery<'_>) -> Result<(Vec<StoredLead>, u64), Error> {
        let mut wh = vec!["1"];
        let mut args: Vec<Value> = Vec::new();
        if let Some(id) = q.id {
            wh.push("id = ?");
            args.push(id.into());
        }
        if let Some(t) = q.tab {
            wh.push("tab = ?");
            args.push(t.into());
        }
        if let Some(s) = q.source {
            wh.push("source = ?");
            args.push(s.to_string().into());
        }
        if let Some(s) = q.sink {
            wh.push("sink = ?");
            args.push(s.to_string().into());
        }
        if let Some(t) = q.text.filter(|t| !t.is_empty()) {
            wh.push("instr(lower(page || char(10) || name || char(10) || value || char(10) || code), lower(?)) > 0");
            args.push(t.to_string().into());
        }
        let wh = wh.join(" AND ");
        let total: i64 = self
            .conn
            .query_row(
                &format!("SELECT count(*) FROM dom_leads WHERE {wh}"),
                params_from_iter(&args),
                |r| r.get(0),
            )
            .map_err(db_err)?;
        args.push((q.limit as i64).into());
        args.push((q.offset as i64).into());
        let mut st = self
            .conn
            .prepare(&format!(
                "SELECT {COLS} FROM dom_leads WHERE {wh}
                 ORDER BY last_ms DESC, id DESC LIMIT ? OFFSET ?"
            ))
            .map_err(db_err)?;
        let rows = st.query_map(params_from_iter(&args), row).map_err(db_err)?;
        let rows = rows.collect::<Result<_, _>>().map_err(db_err)?;
        Ok((rows, total as u64))
    }

    pub fn dom_lead(&self, id: i64) -> Result<Option<StoredLead>, Error> {
        self.conn
            .query_row(
                &format!("SELECT {COLS} FROM dom_leads WHERE id = ?1"),
                [id],
                row,
            )
            .optional()
            .map_err(db_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_model::SourceFrame;

    fn lead(page: &str, sink: &str, value: &str) -> DomLead {
        DomLead {
            page: page.into(),
            tab: 1,
            source: "query".into(),
            name: "q".into(),
            sink: sink.into(),
            value: value.into(),
            stack: vec![SourceFrame {
                function: "show".into(),
                url: "https://a.test/app.js".into(),
                line: 3,
                column: 9,
                after: None,
            }],
        }
    }

    #[test]
    fn the_same_again_counts_up_and_shows_the_newest() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let first = lead("https://a.test/find?q=one", "innerHTML", "<b>one</b>");
        let mut again = lead("https://a.test/find?q=two", "innerHTML", "<b>two</b>");
        again.tab = 2;
        let other = lead("https://a.test/find?q=two", "location", "two");
        assert_eq!(
            s.record_dom_leads(&[first, again.clone(), other]).unwrap(),
            2
        );
        assert_eq!(s.record_dom_leads(&[again.clone()]).unwrap(), 0);

        let r = s.flow_reader().unwrap();
        let list = |q: LeadQuery<'_>| r.dom_leads(&LeadQuery { limit: 10, ..q }).unwrap();
        let (all, total) = list(LeadQuery::default());
        assert_eq!((all.len(), total), (2, 2));
        let l = all.iter().find(|l| l.lead.sink == "innerHTML").unwrap();
        assert_eq!((&l.lead, l.count), (&again, 3));
        assert_eq!(l.code, "show (https://a.test/app.js:3:9)");
        assert_eq!(r.dom_lead(l.id).unwrap().as_ref(), Some(l));
        assert_eq!(r.dom_lead(99).unwrap(), None);
        for (q, n) in [
            (
                LeadQuery {
                    tab: Some(2),
                    ..Default::default()
                },
                1,
            ),
            (
                LeadQuery {
                    sink: Some("location"),
                    ..Default::default()
                },
                1,
            ),
            (
                LeadQuery {
                    source: Some("message"),
                    ..Default::default()
                },
                0,
            ),
            (
                LeadQuery {
                    text: Some("<B>TWO"),
                    ..Default::default()
                },
                1,
            ),
            (
                LeadQuery {
                    text: Some("app.js:3"),
                    ..Default::default()
                },
                2,
            ),
            (
                LeadQuery {
                    offset: 1,
                    ..Default::default()
                },
                1,
            ),
        ] {
            assert_eq!(list(q.clone()).0.len(), n, "{q:?}");
        }

        assert_eq!(s.clear_dom_leads(&Origin::System).unwrap(), 2);
        assert_eq!(list(LeadQuery::default()).1, 0);
        let audit = s.audit_entries(10).unwrap();
        assert!(audit.iter().any(|a| a.action == "dom.leads.clear"));
    }

    #[test]
    fn what_is_kept_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let many: Vec<DomLead> = (0..DOM_LEADS_MAX + 5)
            .map(|i| lead(&format!("https://a.test/{i}"), "innerHTML", "x"))
            .collect();
        s.record_dom_leads(&many).unwrap();
        let r = s.flow_reader().unwrap();
        let (rows, total) = r
            .dom_leads(&LeadQuery {
                limit: 1,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, DOM_LEADS_MAX as u64);
        assert_eq!(rows[0].lead.page, many.last().unwrap().page);
        assert!(r.dom_lead(5).unwrap().is_none() && r.dom_lead(6).unwrap().is_some());
    }
}
