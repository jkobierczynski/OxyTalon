//! Param Miner word lists (migration 24): parameter, header and cookie
//! names learned from the engagement's own traffic.
//!
//! The passive worker harvests names from proxied flows
//! (`oxytalon_miner::harvest`) and counts them per host. Discovery and the
//! miner try them first. Like flows, these writes are not audited: they are
//! derived from recorded traffic and hold names only, never values.

use oxytalon_model::Error;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::{FlowReader, Store, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE miner_words (
    kind      TEXT NOT NULL,
    name      TEXT NOT NULL,
    host      TEXT NOT NULL,
    seen      INTEGER NOT NULL,
    first_ms  INTEGER NOT NULL,
    last_ms   INTEGER NOT NULL,
    PRIMARY KEY (kind, host, name)
);
CREATE INDEX miner_words_kind_seen ON miner_words (kind, seen DESC);
"#;

/// Migration 25: the inputs the miner found (the attack-surface
/// inventory), one row per endpoint and input. Not audited, like findings:
/// the job that found them is.
pub(crate) const INPUTS_MIGRATION: &str = r#"
CREATE TABLE miner_inputs (
    id        INTEGER PRIMARY KEY,
    scheme    TEXT NOT NULL,
    host      TEXT NOT NULL,
    port      INTEGER NOT NULL,
    method    TEXT NOT NULL,
    path      TEXT NOT NULL,
    location  TEXT NOT NULL,
    name      TEXT NOT NULL,
    value     TEXT NOT NULL,
    signal    TEXT NOT NULL,
    reason    TEXT NOT NULL,
    flow_id   INTEGER,
    job_id    INTEGER,
    seen      INTEGER NOT NULL,
    first_ms  INTEGER NOT NULL,
    last_ms   INTEGER NOT NULL,
    UNIQUE (host, port, method, path, location, name)
);
CREATE INDEX miner_inputs_endpoint ON miner_inputs (host, path);
"#;

/// Migration 26: the automatic miner's endpoint queue. One row per
/// endpoint (host, port, method, route); `state` is `queued`, `running`,
/// or how its job ended (`done`, `cancelled`, `failed`, `interrupted`).
/// Derived from recorded traffic; not audited (the jobs are).
pub(crate) const QUEUE_MIGRATION: &str = r#"
CREATE TABLE miner_endpoints (
    host      TEXT NOT NULL,
    port      INTEGER NOT NULL,
    method    TEXT NOT NULL,
    route     TEXT NOT NULL,
    flow_id   INTEGER NOT NULL,
    state     TEXT NOT NULL,
    queued_ms INTEGER NOT NULL,
    mined_ms  INTEGER,
    job_id    INTEGER,
    PRIMARY KEY (host, port, method, route)
);
CREATE INDEX miner_endpoints_state ON miner_endpoints (state, queued_ms);
"#;

/// Endpoints the queue holds waiting.
pub const MINER_QUEUE_MAX: i64 = 10_000;

/// One endpoint in the automatic miner's queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MinerEndpoint {
    pub host: String,
    pub port: u16,
    pub method: String,
    /// The path with ids replaced (`/users/{id}`).
    pub route: String,
    /// The newest flow seen for it: what is mined.
    pub flow_id: i64,
    pub state: String,
    pub queued_ms: i64,
    pub mined_ms: Option<i64>,
    pub job_id: Option<i64>,
}

/// Rows the table may hold. Past it, names already known are still counted
/// and new ones are not added.
pub const MINER_WORDS_MAX: i64 = 200_000;
/// Most words one query returns.
pub const MINER_WORDS_PAGE: usize = 50_000;

/// One learned name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MinerWord {
    /// `param`, `header` or `cookie`.
    pub kind: String,
    pub name: String,
    /// Lower-cased host it was seen on.
    pub host: String,
    /// Exchanges it was seen in.
    pub seen: i64,
    pub first_ms: i64,
    pub last_ms: i64,
}

/// What [`FlowReader::miner_words`] selects.
#[derive(Debug, Clone, Default)]
pub struct MinerWordQuery<'a> {
    /// Only this kind.
    pub kind: Option<&'a str>,
    /// Only these hosts (lower-cased match); empty is every host.
    pub hosts: &'a [String],
    pub limit: usize,
}

/// Inventory rows the table may hold.
pub const MINER_INPUTS_MAX: i64 = 100_000;
/// Most inputs one query returns.
pub const MINER_INPUTS_PAGE: usize = 5_000;

/// One input found on an endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MinerInput {
    pub id: i64,
    /// `http` or `https`.
    pub scheme: String,
    /// Lower-cased.
    pub host: String,
    pub port: u16,
    pub method: String,
    /// Path without the query.
    pub path: String,
    /// `query`, `form`, `json` or `json:a.b`, `header`, `cookie`.
    pub location: String,
    pub name: String,
    /// The value that showed it.
    pub value: String,
    /// `reflected`, `status`, `headers` or `body`.
    pub signal: String,
    pub reason: String,
    /// The probe that shows it (latest find).
    pub flow_id: Option<i64>,
    pub job_id: Option<i64>,
    /// Times it was found (by separate jobs).
    pub seen: i64,
    pub first_ms: i64,
    pub last_ms: i64,
}

/// A found input to record (see [`Store::record_miner_inputs`]).
#[derive(Debug, Clone)]
pub struct NewMinerInput<'a> {
    pub scheme: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub method: &'a str,
    pub path: &'a str,
    pub location: &'a str,
    pub name: &'a str,
    pub value: &'a str,
    pub signal: &'a str,
    pub reason: &'a str,
    pub flow_id: Option<i64>,
    pub job_id: Option<i64>,
}

/// What [`FlowReader::miner_inputs`] selects.
#[derive(Debug, Clone, Default)]
pub struct MinerInputQuery<'a> {
    /// Only this host (case-insensitive).
    pub host: Option<&'a str>,
    /// Only paths equal to it or below it (`/api` takes `/api/x`).
    pub path: Option<&'a str>,
    /// Only this location kind (`json` takes every `json:` place).
    pub location: Option<&'a str>,
    /// Only those a job found.
    pub job_id: Option<i64>,
    pub limit: usize,
}

impl Store {
    /// Record a found input: a new row, or the existing one counted again
    /// with the latest value, signal and probe. Returns the row id, or
    /// `None` when the table is full and the input is new.
    pub fn record_miner_input(&mut self, i: &NewMinerInput<'_>) -> Result<Option<i64>, Error> {
        let now = now_ms();
        let host = i.host.to_ascii_lowercase();
        let tx = self.conn.transaction().map_err(db_err)?;
        let existing: Option<i64> = tx
            .query_row(
                "SELECT id FROM miner_inputs WHERE host = ?1 AND port = ?2 AND method = ?3
                   AND path = ?4 AND location = ?5 AND name = ?6",
                params![host, i.port, i.method, i.path, i.location, i.name],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        let id = match existing {
            Some(id) => {
                tx.execute(
                    "UPDATE miner_inputs SET value = ?2, signal = ?3, reason = ?4,
                       flow_id = coalesce(?5, flow_id), job_id = coalesce(?6, job_id),
                       seen = seen + (coalesce(job_id, -1) IS NOT coalesce(?6, -1)), last_ms = ?7
                     WHERE id = ?1",
                    params![id, i.value, i.signal, i.reason, i.flow_id, i.job_id, now],
                )
                .map_err(db_err)?;
                Some(id)
            }
            None => {
                let rows: i64 = tx
                    .query_row("SELECT count(*) FROM miner_inputs", [], |r| r.get(0))
                    .map_err(db_err)?;
                if rows >= MINER_INPUTS_MAX {
                    None
                } else {
                    tx.execute(
                        "INSERT INTO miner_inputs (scheme, host, port, method, path, location,
                           name, value, signal, reason, flow_id, job_id, seen, first_ms, last_ms)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 1, ?13, ?13)",
                        params![
                            i.scheme, host, i.port, i.method, i.path, i.location, i.name, i.value,
                            i.signal, i.reason, i.flow_id, i.job_id, now
                        ],
                    )
                    .map_err(db_err)?;
                    Some(tx.last_insert_rowid())
                }
            }
        };
        tx.commit().map_err(db_err)?;
        Ok(id)
    }

    /// Queue an endpoint seen in `flow_id`. A new endpoint is queued; one
    /// already queued takes the newer flow; one mined before `remine_before`
    /// (ms) is queued again. Returns whether it is (newly) queued.
    pub fn queue_miner_endpoint(
        &mut self,
        host: &str,
        port: u16,
        method: &str,
        route: &str,
        flow_id: i64,
        remine_before: i64,
    ) -> Result<bool, Error> {
        let host = host.to_ascii_lowercase();
        let now = now_ms();
        let tx = self.conn.transaction().map_err(db_err)?;
        let row: Option<(String, Option<i64>)> = tx
            .query_row(
                "SELECT state, mined_ms FROM miner_endpoints
                 WHERE host = ?1 AND port = ?2 AND method = ?3 AND route = ?4",
                params![host, port, method, route],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(db_err)?;
        let queued: i64 = tx
            .query_row(
                "SELECT count(*) FROM miner_endpoints WHERE state = 'queued'",
                [],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        let newly = match row {
            None if queued < MINER_QUEUE_MAX => {
                tx.execute(
                    "INSERT INTO miner_endpoints (host, port, method, route, flow_id, state, queued_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, 'queued', ?6)",
                    params![host, port, method, route, flow_id, now],
                )
                .map_err(db_err)?;
                true
            }
            None => false,
            Some((state, _)) if state == "queued" => {
                tx.execute(
                    "UPDATE miner_endpoints SET flow_id = ?5
                     WHERE host = ?1 AND port = ?2 AND method = ?3 AND route = ?4",
                    params![host, port, method, route, flow_id],
                )
                .map_err(db_err)?;
                false
            }
            Some((state, mined)) => {
                let due = state != "running"
                    && mined.is_none_or(|m| m < remine_before)
                    && queued < MINER_QUEUE_MAX;
                if due {
                    tx.execute(
                        "UPDATE miner_endpoints SET flow_id = ?5, state = 'queued', queued_ms = ?6
                         WHERE host = ?1 AND port = ?2 AND method = ?3 AND route = ?4",
                        params![host, port, method, route, flow_id, now],
                    )
                    .map_err(db_err)?;
                }
                due
            }
        };
        tx.commit().map_err(db_err)?;
        Ok(newly)
    }

    /// Take up to `limit` queued endpoints, oldest first, and mark them
    /// `running` under `job_id` (set later with [`Self::set_miner_job`]).
    pub fn take_miner_endpoints(&mut self, limit: usize) -> Result<Vec<MinerEndpoint>, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let rows = {
            let mut stmt = tx
                .prepare(
                    "SELECT host, port, method, route, flow_id, state, queued_ms, mined_ms, job_id
                     FROM miner_endpoints WHERE state = 'queued'
                     ORDER BY queued_ms, host, route LIMIT ?1",
                )
                .map_err(db_err)?;
            stmt.query_map(params![limit.max(1) as i64], endpoint_row)
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?
        };
        for e in &rows {
            tx.execute(
                "UPDATE miner_endpoints SET state = 'running'
                 WHERE host = ?1 AND port = ?2 AND method = ?3 AND route = ?4",
                params![e.host, e.port, e.method, e.route],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(rows
            .into_iter()
            .map(|mut e| {
                e.state = "running".into();
                e
            })
            .collect())
    }

    /// Set the state (and job) of endpoints taken.
    pub fn finish_miner_endpoints(
        &mut self,
        endpoints: &[MinerEndpoint],
        state: &str,
        job_id: Option<i64>,
    ) -> Result<(), Error> {
        let now = now_ms();
        let tx = self.conn.transaction().map_err(db_err)?;
        for e in endpoints {
            tx.execute(
                "UPDATE miner_endpoints SET state = ?5, job_id = coalesce(?6, job_id),
                   mined_ms = CASE WHEN ?5 IN ('queued', 'running') THEN mined_ms ELSE ?7 END
                 WHERE host = ?1 AND port = ?2 AND method = ?3 AND route = ?4",
                params![e.host, e.port, e.method, e.route, state, job_id, now],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Put endpoints left `running` (the daemon stopped) back in the queue.
    pub fn requeue_running_miner_endpoints(&mut self) -> Result<usize, Error> {
        self.conn
            .execute(
                "UPDATE miner_endpoints SET state = 'queued' WHERE state = 'running'",
                [],
            )
            .map_err(db_err)
    }

    /// Empty the queue (endpoints waiting only).
    pub fn clear_miner_queue(&mut self) -> Result<usize, Error> {
        self.conn
            .execute("DELETE FROM miner_endpoints WHERE state = 'queued'", [])
            .map_err(db_err)
    }

    /// Count `words` (kind, name) as seen once more on `host`. Returns how
    /// many were new.
    pub fn record_miner_words(
        &mut self,
        host: &str,
        words: &[(&str, &str)],
    ) -> Result<usize, Error> {
        if words.is_empty() {
            return Ok(0);
        }
        let host = host.to_ascii_lowercase();
        let now = now_ms();
        let tx = self.conn.transaction().map_err(db_err)?;
        let mut rows: i64 = tx
            .query_row("SELECT count(*) FROM miner_words", [], |r| r.get(0))
            .map_err(db_err)?;
        let mut new = 0;
        {
            let mut bump = tx
                .prepare_cached(
                    "UPDATE miner_words SET seen = seen + 1, last_ms = ?4
                     WHERE kind = ?1 AND host = ?2 AND name = ?3",
                )
                .map_err(db_err)?;
            let mut add = tx
                .prepare_cached(
                    "INSERT INTO miner_words (kind, name, host, seen, first_ms, last_ms)
                     VALUES (?1, ?2, ?3, 1, ?4, ?4)",
                )
                .map_err(db_err)?;
            for (kind, name) in words {
                let changed = bump
                    .execute(params![kind, host, name, now])
                    .map_err(db_err)?;
                if changed == 0 && rows < MINER_WORDS_MAX {
                    add.execute(params![kind, name, host, now])
                        .map_err(db_err)?;
                    rows += 1;
                    new += 1;
                }
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(new)
    }

    /// Forget every learned word.
    pub fn clear_miner_words(&mut self) -> Result<usize, Error> {
        self.conn
            .execute("DELETE FROM miner_words", [])
            .map_err(db_err)
    }
}

fn endpoint_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<MinerEndpoint> {
    Ok(MinerEndpoint {
        host: r.get(0)?,
        port: r.get(1)?,
        method: r.get(2)?,
        route: r.get(3)?,
        flow_id: r.get(4)?,
        state: r.get(5)?,
        queued_ms: r.get(6)?,
        mined_ms: r.get(7)?,
        job_id: r.get(8)?,
    })
}

impl FlowReader {
    /// The automatic miner's endpoints: those in `state` (every state when
    /// `None`), waiting ones oldest first, others newest first.
    pub fn miner_endpoints(
        &self,
        state: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MinerEndpoint>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT host, port, method, route, flow_id, state, queued_ms, mined_ms, job_id
                 FROM miner_endpoints WHERE (?1 IS NULL OR state = ?1)
                 ORDER BY state <> 'running', state <> 'queued',
                          CASE WHEN state = 'queued' THEN queued_ms ELSE -coalesce(mined_ms, 0) END,
                          host, route
                 LIMIT ?2",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(
                params![state, limit.clamp(1, MINER_INPUTS_PAGE) as i64],
                endpoint_row,
            )
            .map_err(db_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
    }

    /// Endpoints waiting in the queue.
    pub fn miner_queue_len(&self) -> Result<i64, Error> {
        self.conn
            .query_row(
                "SELECT count(*) FROM miner_endpoints WHERE state = 'queued'",
                [],
                |r| r.get(0),
            )
            .map_err(db_err)
    }

    /// Found inputs, by host, path, location and name.
    pub fn miner_inputs(&self, q: &MinerInputQuery<'_>) -> Result<Vec<MinerInput>, Error> {
        let limit = q.limit.clamp(1, MINER_INPUTS_PAGE) as i64;
        let host = q.host.map(str::to_ascii_lowercase);
        let path = q.path.map(|p| p.trim_end_matches('/').to_string());
        let below = path.as_ref().map(|p| format!("{p}/"));
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, scheme, host, port, method, path, location, name, value, signal,
                        reason, flow_id, job_id, seen, first_ms, last_ms
                 FROM miner_inputs
                 WHERE (?1 IS NULL OR host = ?1)
                   AND (?2 IS NULL OR ?2 = '' OR path = ?2 OR substr(path, 1, length(?3)) = ?3)
                   AND (?4 IS NULL OR location = ?4 OR substr(location, 1, length(?4) + 1) = ?4 || ':')
                   AND (?5 IS NULL OR job_id = ?5)
                 ORDER BY host, path, method, location, name LIMIT ?6",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(
                params![host, path, below, q.location, q.job_id, limit],
                |r| {
                    Ok(MinerInput {
                        id: r.get(0)?,
                        scheme: r.get(1)?,
                        host: r.get(2)?,
                        port: r.get(3)?,
                        method: r.get(4)?,
                        path: r.get(5)?,
                        location: r.get(6)?,
                        name: r.get(7)?,
                        value: r.get(8)?,
                        signal: r.get(9)?,
                        reason: r.get(10)?,
                        flow_id: r.get(11)?,
                        job_id: r.get(12)?,
                        seen: r.get(13)?,
                        first_ms: r.get(14)?,
                        last_ms: r.get(15)?,
                    })
                },
            )
            .map_err(db_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
    }

    /// Learned words, most often seen first (ties by name).
    pub fn miner_words(&self, q: &MinerWordQuery<'_>) -> Result<Vec<MinerWord>, Error> {
        let limit = q.limit.clamp(1, MINER_WORDS_PAGE) as i64;
        let hosts: Vec<String> = q.hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
        let hosts_json = serde_json::to_string(&hosts)
            .map_err(|e| Error::new(oxytalon_model::ErrorCode::Internal, e.to_string()))?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT kind, name, host, seen, first_ms, last_ms FROM miner_words
                 WHERE (?1 IS NULL OR kind = ?1)
                   AND (?2 = 0 OR host IN (SELECT value FROM json_each(?3)))
                 ORDER BY seen DESC, name, host LIMIT ?4",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(
                params![q.kind, hosts.len() as i64, hosts_json, limit],
                |r| {
                    Ok(MinerWord {
                        kind: r.get(0)?,
                        name: r.get(1)?,
                        host: r.get(2)?,
                        seen: r.get(3)?,
                        first_ms: r.get(4)?,
                        last_ms: r.get(5)?,
                    })
                },
            )
            .map_err(db_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
    }

    /// Distinct names of `kind` seen on `hosts` (every host when empty),
    /// most often seen first, at most `limit`.
    pub fn miner_names(
        &self,
        kind: &str,
        hosts: &[String],
        limit: usize,
    ) -> Result<Vec<String>, Error> {
        let limit = limit.clamp(1, MINER_WORDS_PAGE) as i64;
        let hosts: Vec<String> = hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
        let hosts_json = serde_json::to_string(&hosts)
            .map_err(|e| Error::new(oxytalon_model::ErrorCode::Internal, e.to_string()))?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT name FROM miner_words
                 WHERE kind = ?1 AND (?2 = 0 OR host IN (SELECT value FROM json_each(?3)))
                 GROUP BY name ORDER BY sum(seen) DESC, name LIMIT ?4",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![kind, hosts.len() as i64, hosts_json, limit], |r| {
                r.get(0)
            })
            .map_err(db_err)?;
        rows.collect::<Result<Vec<String>, _>>().map_err(db_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_are_counted_per_host_and_capped() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        assert_eq!(
            s.record_miner_words("Shop.Test", &[("param", "q"), ("header", "X-Api-Key")])
                .unwrap(),
            2
        );
        assert_eq!(
            s.record_miner_words("shop.test", &[("param", "q"), ("param", "sort")])
                .unwrap(),
            1
        );
        s.record_miner_words("other.test", &[("param", "q"), ("cookie", "sid")])
            .unwrap();
        let r = s.flow_reader().unwrap();
        let all = r
            .miner_words(&MinerWordQuery {
                limit: 100,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(all.len(), 5);
        assert_eq!(
            (all[0].name.as_str(), all[0].host.as_str(), all[0].seen),
            ("q", "shop.test", 2)
        );
        let shop = ["SHOP.test".to_string()];
        let params = r.miner_names("param", &shop, 10).unwrap();
        assert_eq!(params, ["q", "sort"]);
        // Across hosts `q` adds up and comes first.
        assert_eq!(r.miner_names("param", &[], 10).unwrap(), ["q", "sort"]);
        assert_eq!(
            r.miner_names("cookie", &shop, 10).unwrap(),
            Vec::<String>::new()
        );
        let headers = r
            .miner_words(&MinerWordQuery {
                kind: Some("header"),
                hosts: &shop,
                limit: 10,
            })
            .unwrap();
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].name, "X-Api-Key");
        assert_eq!(s.clear_miner_words().unwrap(), 5);
        assert!(r.miner_names("param", &[], 10).unwrap().is_empty());
    }

    #[test]
    fn inputs_are_kept_once_per_endpoint_and_filtered() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let base = NewMinerInput {
            scheme: "https",
            host: "Shop.Test",
            port: 443,
            method: "GET",
            path: "/api/items",
            location: "query",
            name: "debug",
            value: "1",
            signal: "body",
            reason: "the body changed",
            flow_id: Some(3),
            job_id: Some(1),
        };
        let a = s.record_miner_input(&base).unwrap().unwrap();
        // The same input again from the same job: one row, not counted twice.
        let again = s.record_miner_input(&base).unwrap().unwrap();
        assert_eq!(a, again);
        // From another job: counted.
        s.record_miner_input(&NewMinerInput {
            job_id: Some(2),
            value: "true",
            ..base.clone()
        })
        .unwrap();
        s.record_miner_input(&NewMinerInput {
            location: "json:user",
            name: "role",
            path: "/api",
            ..base.clone()
        })
        .unwrap();
        s.record_miner_input(&NewMinerInput {
            host: "other.test",
            path: "/apix",
            ..base.clone()
        })
        .unwrap();
        let r = s.flow_reader().unwrap();
        let all = r
            .miner_inputs(&MinerInputQuery {
                limit: 100,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(all.len(), 3);
        let debug = all.iter().find(|i| i.id == a).unwrap();
        assert_eq!((debug.seen, debug.value.as_str()), (2, "true"));
        assert_eq!(debug.host, "shop.test");
        let api = r
            .miner_inputs(&MinerInputQuery {
                host: Some("SHOP.test"),
                path: Some("/api/"),
                limit: 100,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(api.len(), 2);
        let json = r
            .miner_inputs(&MinerInputQuery {
                location: Some("json"),
                limit: 100,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(json.len(), 1);
        assert_eq!(json[0].name, "role");
        let none = r
            .miner_inputs(&MinerInputQuery {
                path: Some("/ap"),
                limit: 100,
                ..Default::default()
            })
            .unwrap();
        assert!(none.is_empty(), "a path prefix matches whole segments only");
    }

    #[test]
    fn the_queue_takes_new_endpoints_once_and_requeues_after_the_interval() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        assert!(
            s.queue_miner_endpoint("Shop.Test", 443, "GET", "/a", 1, 0)
                .unwrap()
        );
        // Seen again while queued: the newer flow, not queued twice.
        assert!(
            !s.queue_miner_endpoint("shop.test", 443, "GET", "/a", 5, 0)
                .unwrap()
        );
        assert!(
            s.queue_miner_endpoint("shop.test", 443, "GET", "/b", 2, 0)
                .unwrap()
        );
        let r = s.flow_reader().unwrap();
        assert_eq!(r.miner_queue_len().unwrap(), 2);
        drop(r);
        let taken = s.take_miner_endpoints(1).unwrap();
        assert_eq!(
            (
                taken[0].route.as_str(),
                taken[0].flow_id,
                taken[0].state.as_str()
            ),
            ("/a", 5, "running")
        );
        // Running: not queued again.
        assert!(
            !s.queue_miner_endpoint("shop.test", 443, "GET", "/a", 9, i64::MAX)
                .unwrap()
        );
        s.finish_miner_endpoints(&taken, "done", Some(7)).unwrap();
        // Mined recently: not queued again until the interval passed.
        assert!(
            !s.queue_miner_endpoint("shop.test", 443, "GET", "/a", 9, 0)
                .unwrap()
        );
        assert!(
            s.queue_miner_endpoint("shop.test", 443, "GET", "/a", 9, i64::MAX)
                .unwrap()
        );
        // A stopped daemon's running rows go back to the queue.
        let taken = s.take_miner_endpoints(10).unwrap();
        assert_eq!(taken.len(), 2);
        assert_eq!(s.requeue_running_miner_endpoints().unwrap(), 2);
        let r = s.flow_reader().unwrap();
        let all = r.miner_endpoints(None, 100).unwrap();
        assert_eq!(all.len(), 2);
        assert!(all.iter().all(|e| e.state == "queued"), "{all:?}");
        assert_eq!(
            all.iter().find(|e| e.route == "/a").unwrap().job_id,
            Some(7)
        );
        drop(r);
        assert_eq!(s.clear_miner_queue().unwrap(), 2);
    }
}
