//! What the server did besides what other tables hold (migration 56): every
//! call an AI agent made, reads and refused ones included, and the lines of
//! the daemon's own log. The timeline shows them as the kinds `call` and
//! `server`.
//!
//! They describe what went on, so like flows they are not audited, and only
//! the newest are kept.

use rusqlite::params;

use crate::{Store, db_err, now_ms};
use oxytalon_model::Error;

/// Calls of agents kept.
pub const CALLS_MAX: i64 = 20_000;
/// Lines of the daemon's log kept.
pub const SERVER_LINES_MAX: i64 = 10_000;

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE server_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    kind        TEXT NOT NULL,
    ts_ms       INTEGER NOT NULL,
    actor       TEXT NOT NULL,
    name        TEXT NOT NULL,
    detail      TEXT NOT NULL,
    result      TEXT NOT NULL,
    duration_ms INTEGER
);
CREATE INDEX server_log_kind ON server_log (kind, id);
CREATE INDEX server_log_ts ON server_log (kind, ts_ms, id);
"#;

/// One row to keep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerEntry {
    /// `call` or `server`.
    pub kind: &'static str,
    pub actor: String,
    /// The tool called, or the part of the daemon that wrote the line.
    pub name: String,
    pub detail: String,
    /// `ok`, `warning`, or an error code.
    pub result: String,
    pub duration_ms: Option<u64>,
}

impl Store {
    /// Keep an entry; the oldest of its kind go when there are too many.
    pub fn record_server_entry(&mut self, e: &ServerEntry) -> Result<i64, Error> {
        self.record_server_entry_at(now_ms(), e)
    }

    /// As [`Store::record_server_entry`], for something that happened at `ts_ms`.
    pub fn record_server_entry_at(&mut self, ts_ms: i64, e: &ServerEntry) -> Result<i64, Error> {
        let max = match e.kind {
            "call" => CALLS_MAX,
            "server" => SERVER_LINES_MAX,
            k => return Err(Error::internal(format!("no server entry of kind {k:?}"))),
        };
        self.conn
            .execute(
                "INSERT INTO server_log (kind, ts_ms, actor, name, detail, result, duration_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    e.kind,
                    ts_ms,
                    e.actor,
                    e.name,
                    e.detail,
                    e.result,
                    e.duration_ms.map(|d| d as i64)
                ],
            )
            .map_err(db_err)?;
        let id = self.conn.last_insert_rowid();
        // Not at every row: counting back costs a walk over the index.
        if id % 100 == 0 {
            self.prune_server_log(e.kind, max)?;
        }
        Ok(id)
    }

    fn prune_server_log(&self, kind: &str, max: i64) -> Result<(), Error> {
        self.conn
            .execute(
                "DELETE FROM server_log WHERE kind = ?1 AND id <= (
                    SELECT id FROM server_log WHERE kind = ?1
                    ORDER BY id DESC LIMIT 1 OFFSET ?2)",
                params![kind, max],
            )
            .map_err(db_err)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TimelineFilter;

    fn entry(kind: &'static str, actor: &str, name: &str, result: &str) -> ServerEntry {
        ServerEntry {
            kind,
            actor: actor.into(),
            name: name.into(),
            detail: "{\"limit\":5}".into(),
            result: result.into(),
            duration_ms: Some(3),
        }
    }

    #[test]
    fn calls_and_server_lines_are_in_the_timeline_and_filtered() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Store::create(d.path()).unwrap();
        for (i, e) in [
            entry("call", "agent:strata", "flows_query", "ok"),
            entry("call", "agent:strata", "replay_send", "permission_denied"),
            entry("call", "agent:other", "status", "ok"),
            entry("server", "system", "proxy", "warning"),
            entry("call", "agent:strata", "scope_check", "out_of_scope"),
        ]
        .iter()
        .enumerate()
        {
            s.record_server_entry_at(1000 + i as i64, e).unwrap();
        }
        let got = |f: TimelineFilter| -> Vec<String> {
            let f = TimelineFilter {
                kinds: if f.kinds.is_empty() {
                    vec!["call".into(), "server".into()]
                } else {
                    f.kinds.clone()
                },
                ..f
            };
            let page = s.timeline(&f).unwrap();
            page.entries
                .iter()
                .map(|e| e.summary.split(' ').next().unwrap().to_string())
                .collect()
        };
        assert_eq!(
            got(TimelineFilter::default()),
            [
                "scope_check",
                "proxy",
                "status",
                "replay_send",
                "flows_query"
            ]
        );
        let calls = TimelineFilter {
            origin: Some("agent:strata".into()),
            ..Default::default()
        };
        assert_eq!(got(calls), ["scope_check", "replay_send", "flows_query"]);
        let result = |r: &str| TimelineFilter {
            result: Some(r.into()),
            ..Default::default()
        };
        assert_eq!(got(result("ok")), ["status", "flows_query"]);
        assert_eq!(
            got(result("failed")),
            ["scope_check", "proxy", "replay_send"]
        );
        assert_eq!(got(result("refused")), ["scope_check", "replay_send"]);
        let of = |c: &str| TimelineFilter {
            component: Some(c.into()),
            ..Default::default()
        };
        assert_eq!(got(of("server")), ["proxy"]);
        assert_eq!(got(of("mcp")).len(), 4);
        let tool = TimelineFilter {
            test: Some("FLOWS_".into()),
            ..Default::default()
        };
        assert_eq!(got(tool), ["flows_query"]);

        // Pages and following meet no entry twice.
        let mut f = TimelineFilter {
            kinds: vec!["call".into(), "server".into()],
            limit: 2,
            ..Default::default()
        };
        let mut seen = Vec::new();
        loop {
            let p = s.timeline(&f).unwrap();
            seen.extend(p.entries.iter().map(|e| e.id));
            match p.next {
                Some(n) => f.cursor = Some(n),
                None => break,
            }
        }
        assert_eq!(seen, [5, 4, 3, 2, 1]);
    }

    #[test]
    fn only_the_newest_of_a_kind_are_kept() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Store::create(d.path()).unwrap();
        s.record_server_entry(&entry("server", "system", "api", "ok"))
            .unwrap();
        for _ in 0..10 {
            s.record_server_entry(&entry("call", "agent:a", "status", "ok"))
                .unwrap();
        }
        s.prune_server_log("call", 4).unwrap();
        let count = |k: &str| -> i64 {
            s.conn
                .query_row(
                    "SELECT COUNT(*) FROM server_log WHERE kind = ?1",
                    [k],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!((count("call"), count("server")), (4, 1));
    }
}
