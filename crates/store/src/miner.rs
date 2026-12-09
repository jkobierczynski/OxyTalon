//! Param Miner word lists (migration 24): parameter, header and cookie
//! names learned from the engagement's own traffic.
//!
//! The passive worker harvests names from proxied flows
//! (`oxytalon_miner::harvest`) and counts them per host. Discovery and the
//! miner try them first. Like flows, these writes are not audited: they are
//! derived from recorded traffic and hold names only, never values.

use oxytalon_model::Error;
use rusqlite::params;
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

impl Store {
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

impl FlowReader {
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
}
