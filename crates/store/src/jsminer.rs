//! JS Miner results (migration 28): the JavaScript assets analysed
//! (`js_assets`, one row per distinct analysed text, keyed by its SHA-256),
//! the flows each was seen in (`js_asset_flows`) and what the analysis
//! found in them (`js_items`: endpoints, parameters, hosts, GraphQL
//! operations, secrets, source maps, weaknesses).
//!
//! The passive worker writes them (`oxytalon_jsminer`). Like findings,
//! miner words and extracts they are derived from recorded flows, so the
//! writes are not audited. Item values are kept whole (secrets included,
//! decided 2026-12-11); findings and reports redact them.

use oxytalon_model::Error;
use rusqlite::{OptionalExtension, params, params_from_iter};
use serde::Serialize;

use crate::{FlowReader, Store, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE js_assets (
    hash        TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    url         TEXT NOT NULL,
    host        TEXT NOT NULL,
    size        INTEGER NOT NULL,
    truncated   INTEGER NOT NULL DEFAULT 0,
    notes       TEXT,
    first_flow  INTEGER,
    last_flow   INTEGER,
    flows       INTEGER NOT NULL DEFAULT 0,
    map_url     TEXT,
    map_state   TEXT NOT NULL DEFAULT 'none',
    parent      TEXT,
    items       INTEGER NOT NULL DEFAULT 0,
    first_ms    INTEGER NOT NULL,
    last_ms     INTEGER NOT NULL
);
CREATE INDEX js_assets_host ON js_assets (host);
CREATE INDEX js_assets_map ON js_assets (map_url);
CREATE INDEX js_assets_parent ON js_assets (parent);
CREATE TABLE js_asset_flows (
    hash     TEXT NOT NULL,
    flow_id  INTEGER NOT NULL,
    PRIMARY KEY (hash, flow_id)
) WITHOUT ROWID;
CREATE TABLE js_items (
    id       INTEGER PRIMARY KEY,
    asset    TEXT NOT NULL,
    kind     TEXT NOT NULL,
    value    TEXT NOT NULL,
    line     INTEGER NOT NULL,
    col      INTEGER NOT NULL,
    snippet  TEXT NOT NULL,
    extra    TEXT,
    UNIQUE (asset, kind, value)
);
CREATE INDEX js_items_kind ON js_items (kind, value);
"#;

/// Migration 48: the chunk ids each script loads by number or name (a JSON
/// array). NULL: analysed before JS Miner looked for chunks.
pub(crate) const CHUNKS_MIGRATION: &str = "ALTER TABLE js_assets ADD COLUMN chunk_ids TEXT;";

/// Item rows the table may hold. Past it, assets are still recorded (with
/// their counts), but no new items.
pub const JS_ITEMS_MAX: i64 = 500_000;
/// Most rows one list call returns.
pub const JS_PAGE: usize = 5_000;

/// Source-map states of an asset.
pub const JS_MAP_STATES: &[&str] = &[
    "none",
    "referenced",
    "inline",
    "captured",
    "fetched",
    "missing",
];

/// An asset to record.
#[derive(Debug, Clone, Default)]
pub struct NewJsAsset<'a> {
    pub hash: &'a str,
    /// `script`, `inline`, `map` or `source`.
    pub kind: &'a str,
    pub url: &'a str,
    pub host: &'a str,
    pub size: i64,
    pub truncated: bool,
    /// JSON array of analysis notes, if any.
    pub notes: Option<&'a str>,
    /// The flow it came from; none for assets derived from another one
    /// (an inline map, a map's sources).
    pub flow: Option<i64>,
    pub map_url: Option<&'a str>,
    /// `none`, `referenced` or `inline` from the analysis; becomes
    /// `captured` when the map is (or was) seen in traffic.
    pub map_state: &'a str,
    /// The asset this one was derived from.
    pub parent: Option<&'a str>,
    /// JSON array of the chunk ids the script loads; `None`: not looked at.
    pub chunk_ids: Option<&'a str>,
}

/// An item to record.
#[derive(Debug, Clone)]
pub struct NewJsItem<'a> {
    pub kind: &'a str,
    pub value: &'a str,
    pub line: i64,
    pub col: i64,
    pub snippet: &'a str,
    /// JSON object, if any.
    pub extra: Option<&'a str>,
}

/// A recorded asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsAsset {
    pub hash: String,
    pub kind: String,
    pub url: String,
    pub host: String,
    pub size: i64,
    pub truncated: bool,
    pub notes: Vec<String>,
    pub first_flow: Option<i64>,
    pub last_flow: Option<i64>,
    pub flows: i64,
    pub map_url: Option<String>,
    pub map_state: String,
    pub parent: Option<String>,
    pub items: i64,
    pub first_ms: i64,
    pub last_ms: i64,
}

/// A recorded item, with the asset it was found in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsItem {
    pub id: i64,
    pub asset: String,
    pub asset_url: String,
    pub host: String,
    pub kind: String,
    pub value: String,
    pub line: i64,
    pub col: i64,
    pub snippet: String,
    /// JSON object text, empty when there is none.
    pub extra: String,
}

/// The chunk ids one script loads ([`FlowReader::js_chunk_ids`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsChunkIds {
    pub asset: String,
    pub url: String,
    pub ids: Vec<String>,
}

/// An answered request to one path ([`FlowReader::js_answers`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsAnswer {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub target: String,
    pub status: u16,
}

/// What [`FlowReader::js_assets`] selects.
#[derive(Debug, Clone, Default)]
pub struct JsAssetQuery<'a> {
    pub host: Option<&'a str>,
    pub kind: Option<&'a str>,
    pub map_state: Option<&'a str>,
    /// Only URLs containing this text (case-insensitive).
    pub contains: Option<&'a str>,
    /// Only assets derived from this one.
    pub parent: Option<&'a str>,
    pub limit: usize,
}

/// What [`FlowReader::js_items`] selects.
#[derive(Debug, Clone, Default)]
pub struct JsItemQuery<'a> {
    pub asset: Option<&'a str>,
    pub kind: Option<&'a str>,
    pub host: Option<&'a str>,
    /// Only values containing this text (case-insensitive).
    pub contains: Option<&'a str>,
    /// Only items with an id greater than this (paging).
    pub after: Option<i64>,
    pub limit: usize,
}

const ASSET_COLS: &str = "hash, kind, url, host, size, truncated, notes, first_flow, last_flow, \
    flows, map_url, map_state, parent, items, first_ms, last_ms";

fn asset_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<JsAsset> {
    let notes: Option<String> = r.get(6)?;
    Ok(JsAsset {
        hash: r.get(0)?,
        kind: r.get(1)?,
        url: r.get(2)?,
        host: r.get(3)?,
        size: r.get(4)?,
        truncated: r.get::<_, i64>(5)? != 0,
        notes: notes
            .and_then(|n| serde_json::from_str(&n).ok())
            .unwrap_or_default(),
        first_flow: r.get(7)?,
        last_flow: r.get(8)?,
        flows: r.get(9)?,
        map_url: r.get(10)?,
        map_state: r.get(11)?,
        parent: r.get(12)?,
        items: r.get(13)?,
        first_ms: r.get(14)?,
        last_ms: r.get(15)?,
    })
}

fn link(tx: &rusqlite::Transaction<'_>, hash: &str, flow: i64, ms: i64) -> Result<(), Error> {
    let new = tx
        .execute(
            "INSERT OR IGNORE INTO js_asset_flows (hash, flow_id) VALUES (?1, ?2)",
            params![hash, flow],
        )
        .map_err(db_err)?;
    if new > 0 {
        tx.execute(
            "UPDATE js_assets SET flows = flows + 1,
                    first_flow = COALESCE(MIN(first_flow, ?2), ?2),
                    last_flow = COALESCE(MAX(last_flow, ?2), ?2),
                    last_ms = ?3
              WHERE hash = ?1",
            params![hash, flow, ms],
        )
        .map_err(db_err)?;
    }
    Ok(())
}

/// Add items to an asset, as far as the table has room. Returns how many
/// were new.
fn insert_items(
    tx: &rusqlite::Transaction<'_>,
    asset: &str,
    items: &[NewJsItem<'_>],
) -> Result<usize, Error> {
    if items.is_empty() {
        return Ok(0);
    }
    let rows: i64 = tx
        .query_row("SELECT COUNT(*) FROM js_items", [], |r| r.get(0))
        .map_err(db_err)?;
    let room = (JS_ITEMS_MAX - rows).max(0) as usize;
    let mut ins = tx
        .prepare(
            "INSERT OR IGNORE INTO js_items
                (asset, kind, value, line, col, snippet, extra)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .map_err(db_err)?;
    let mut stored = 0;
    for i in items.iter().take(room) {
        stored += ins
            .execute(params![
                asset, i.kind, i.value, i.line, i.col, i.snippet, i.extra
            ])
            .map_err(db_err)?;
    }
    Ok(stored)
}

impl Store {
    /// Link a flow to an asset already analysed. Returns whether the asset
    /// is known (when it is not, the caller analyses it and records it
    /// with [`Store::record_js_asset`]). Linking the same flow twice
    /// counts it once.
    pub fn link_js_flow(&mut self, hash: &str, flow: i64) -> Result<bool, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let known: bool = tx
            .query_row(
                "SELECT 1 FROM js_assets WHERE hash = ?1",
                params![hash],
                |_| Ok(()),
            )
            .optional()
            .map_err(db_err)?
            .is_some();
        if known {
            link(&tx, hash, flow, now_ms())?;
        }
        tx.commit().map_err(db_err)?;
        Ok(known)
    }

    /// Record an analysed asset and its items, and link its flow. An
    /// asset already known (same hash) only gets the flow linked; its
    /// items are not written again. Recording a map marks the scripts
    /// that reference its URL `captured`; a script whose map was already
    /// recorded starts `captured`. Returns the items stored (fewer when
    /// the table is full).
    pub fn record_js_asset(
        &mut self,
        a: &NewJsAsset<'_>,
        items: &[NewJsItem<'_>],
    ) -> Result<usize, Error> {
        let ms = now_ms();
        let tx = self.conn.transaction().map_err(db_err)?;
        let mut state = a.map_state.to_string();
        if state == "referenced"
            && let Some(m) = a.map_url
        {
            let seen: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM js_assets WHERE kind = 'map' AND url = ?1 LIMIT 1",
                    params![m],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if seen.is_some() {
                state = "captured".into();
            }
        }
        let new = tx
            .execute(
                "INSERT OR IGNORE INTO js_assets
                    (hash, kind, url, host, size, truncated, notes, map_url, map_state,
                     parent, items, first_ms, last_ms, chunk_ids)
                 VALUES (?1, ?2, ?3, lower(?4), ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11, ?11, ?12)",
                params![
                    a.hash,
                    a.kind,
                    a.url,
                    a.host,
                    a.size,
                    a.truncated as i64,
                    a.notes,
                    a.map_url,
                    state,
                    a.parent,
                    ms,
                    a.chunk_ids
                ],
            )
            .map_err(db_err)?;
        let mut stored = 0;
        if new > 0 {
            stored = insert_items(&tx, a.hash, items)?;
            tx.execute(
                "UPDATE js_assets SET items = ?2 WHERE hash = ?1",
                params![a.hash, stored as i64],
            )
            .map_err(db_err)?;
            if a.kind == "map" {
                tx.execute(
                    "UPDATE js_assets SET map_state = 'captured'
                      WHERE map_url = ?1 AND map_state IN ('referenced', 'missing')",
                    params![a.url],
                )
                .map_err(db_err)?;
            }
        }
        if let Some(f) = a.flow {
            link(&tx, a.hash, f, ms)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(stored)
    }

    /// Set an asset's source-map state (one of [`JS_MAP_STATES`]).
    pub fn set_js_map_state(&mut self, hash: &str, state: &str) -> Result<(), Error> {
        if !JS_MAP_STATES.contains(&state) {
            return Err(Error::invalid(format!("unknown source-map state {state}")));
        }
        let n = self
            .conn
            .execute(
                "UPDATE js_assets SET map_state = ?2 WHERE hash = ?1",
                params![hash, state],
            )
            .map_err(db_err)?;
        if n == 0 {
            return Err(Error::new(
                oxytalon_model::ErrorCode::NotFound,
                format!("no JS asset {hash}"),
            ));
        }
        Ok(())
    }

    /// Add what the chunk search found in an asset analysed before there
    /// was one: its chunk items and the ids it loads (a JSON array).
    pub fn add_js_chunks(
        &mut self,
        hash: &str,
        items: &[NewJsItem<'_>],
        chunk_ids: &str,
    ) -> Result<usize, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let stored = insert_items(&tx, hash, items)?;
        tx.execute(
            "UPDATE js_assets SET items = items + ?2, chunk_ids = ?3 WHERE hash = ?1",
            params![hash, stored as i64, chunk_ids],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(stored)
    }

    /// Forget every asset and item (a rescan with restart analyses the
    /// stored flows again). Returns the assets removed.
    pub fn clear_js(&mut self) -> Result<usize, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let n = tx.execute("DELETE FROM js_assets", []).map_err(db_err)?;
        tx.execute("DELETE FROM js_asset_flows", [])
            .map_err(db_err)?;
        tx.execute("DELETE FROM js_items", []).map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(n)
    }
}

impl FlowReader {
    /// Assets, newest seen first.
    pub fn js_assets(&self, q: &JsAssetQuery<'_>) -> Result<Vec<JsAsset>, Error> {
        let mut wh = vec!["1".to_string()];
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(h) = q.host.filter(|h| !h.is_empty()) {
            wh.push("host = lower(?)".into());
            args.push(h.to_string().into());
        }
        if let Some(k) = q.kind.filter(|k| !k.is_empty()) {
            wh.push("kind = ?".into());
            args.push(k.to_string().into());
        }
        if let Some(s) = q.map_state.filter(|s| !s.is_empty()) {
            wh.push("map_state = ?".into());
            args.push(s.to_string().into());
        }
        if let Some(c) = q.contains.filter(|c| !c.is_empty()) {
            wh.push("instr(lower(url), lower(?)) > 0".into());
            args.push(c.to_string().into());
        }
        if let Some(p) = q.parent.filter(|p| !p.is_empty()) {
            wh.push("parent = ?".into());
            args.push(p.to_string().into());
        }
        let limit = q.limit.clamp(1, JS_PAGE);
        let sql = format!(
            "SELECT {ASSET_COLS} FROM js_assets WHERE {}
              ORDER BY last_ms DESC, rowid DESC LIMIT {limit}",
            wh.join(" AND ")
        );
        let mut st = self.conn.prepare(&sql).map_err(db_err)?;
        let rows = st
            .query_map(params_from_iter(args), asset_row)
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// One asset by its hash (a unique prefix of at least 8 characters
    /// will do).
    pub fn js_asset(&self, hash: &str) -> Result<Option<JsAsset>, Error> {
        if hash.len() < 8 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::invalid("an asset hash is at least 8 hex characters"));
        }
        let sql = format!(
            "SELECT {ASSET_COLS} FROM js_assets WHERE hash >= ?1 AND hash < ?1 || 'g'
              ORDER BY hash LIMIT 2"
        );
        let mut st = self.conn.prepare(&sql).map_err(db_err)?;
        let found: Vec<JsAsset> = st
            .query_map(params![hash.to_ascii_lowercase()], asset_row)
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)?;
        match found.len() {
            0 => Ok(None),
            1 => Ok(found.into_iter().next()),
            _ => Err(Error::invalid(format!(
                "{hash} names more than one asset; give more of the hash"
            ))),
        }
    }

    /// Scripts and pages analysed before JS Miner looked for chunks, with
    /// a flow to read them from again: `(hash, flow)`, newest last.
    pub fn js_without_chunks(&self) -> Result<Vec<(String, i64)>, Error> {
        let mut st = self
            .conn
            .prepare(
                "SELECT hash, last_flow FROM js_assets
                  WHERE chunk_ids IS NULL AND kind IN ('script', 'inline')
                    AND last_flow IS NOT NULL
                  ORDER BY last_ms, rowid",
            )
            .map_err(db_err)?;
        let rows = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// The chunk ids every script loads (scripts that load none left out).
    pub fn js_chunk_ids(&self) -> Result<Vec<JsChunkIds>, Error> {
        let mut st = self
            .conn
            .prepare(
                "SELECT hash, url, chunk_ids FROM js_assets
                  WHERE chunk_ids IS NOT NULL AND chunk_ids <> '[]' ORDER BY rowid",
            )
            .map_err(db_err)?;
        let rows = st
            .query_map([], |r| {
                let ids: String = r.get(2)?;
                Ok(JsChunkIds {
                    asset: r.get(0)?,
                    url: r.get(1)?,
                    ids: serde_json::from_str(&ids).unwrap_or_default(),
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// The URLs scripts were first seen at.
    pub fn js_script_urls(&self) -> Result<Vec<String>, Error> {
        let mut st = self
            .conn
            .prepare("SELECT url FROM js_assets WHERE kind = 'script'")
            .map_err(db_err)?;
        let rows = st.query_map([], |r| r.get(0)).map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// The answers recorded for GET requests to one path of a host, newest
    /// first (at most 200): whether a script was already asked for.
    pub fn js_answers(&self, host: &str, path: &str) -> Result<Vec<JsAnswer>, Error> {
        let mut st = self
            .conn
            .prepare_cached(
                "SELECT scheme, host, port, target, status FROM flows
                  WHERE lower(host) = lower(?1) AND path = ?2
                    AND method = 'GET' AND status IS NOT NULL
                  ORDER BY id DESC LIMIT 200",
            )
            .map_err(db_err)?;
        let rows = st
            .query_map(params![host, path], |r| {
                Ok(JsAnswer {
                    scheme: r.get(0)?,
                    host: r.get(1)?,
                    port: r.get(2)?,
                    target: r.get(3)?,
                    status: r.get(4)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// The flows an asset was seen in, newest first.
    pub fn js_asset_flows(&self, hash: &str, limit: usize) -> Result<Vec<i64>, Error> {
        let mut st = self
            .conn
            .prepare(
                "SELECT flow_id FROM js_asset_flows WHERE hash = ?1
                  ORDER BY flow_id DESC LIMIT ?2",
            )
            .map_err(db_err)?;
        let rows = st
            .query_map(params![hash, limit.clamp(1, JS_PAGE) as i64], |r| r.get(0))
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// Items, in the order they were found (by id).
    pub fn js_items(&self, q: &JsItemQuery<'_>) -> Result<Vec<JsItem>, Error> {
        let mut wh = vec!["1".to_string()];
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(a) = q.asset.filter(|a| !a.is_empty()) {
            wh.push("i.asset = ?".into());
            args.push(a.to_string().into());
        }
        if let Some(k) = q.kind.filter(|k| !k.is_empty()) {
            wh.push("i.kind = ?".into());
            args.push(k.to_string().into());
        }
        if let Some(h) = q.host.filter(|h| !h.is_empty()) {
            wh.push("a.host = lower(?)".into());
            args.push(h.to_string().into());
        }
        if let Some(c) = q.contains.filter(|c| !c.is_empty()) {
            wh.push("instr(lower(i.value), lower(?)) > 0".into());
            args.push(c.to_string().into());
        }
        if let Some(after) = q.after {
            wh.push("i.id > ?".into());
            args.push(after.into());
        }
        let limit = q.limit.clamp(1, JS_PAGE);
        let sql = format!(
            "SELECT i.id, i.asset, a.url, a.host, i.kind, i.value, i.line, i.col, i.snippet,
                    COALESCE(i.extra, '')
               FROM js_items i JOIN js_assets a ON a.hash = i.asset
              WHERE {} ORDER BY i.id LIMIT {limit}",
            wh.join(" AND ")
        );
        let mut st = self.conn.prepare(&sql).map_err(db_err)?;
        let rows = st
            .query_map(params_from_iter(args), |r| {
                Ok(JsItem {
                    id: r.get(0)?,
                    asset: r.get(1)?,
                    asset_url: r.get(2)?,
                    host: r.get(3)?,
                    kind: r.get(4)?,
                    value: r.get(5)?,
                    line: r.get(6)?,
                    col: r.get(7)?,
                    snippet: r.get(8)?,
                    extra: r.get(9)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// How many assets and items are stored.
    pub fn js_counts(&self) -> Result<(i64, i64), Error> {
        let a = self
            .conn
            .query_row("SELECT COUNT(*) FROM js_assets", [], |r| r.get(0))
            .map_err(db_err)?;
        let i = self
            .conn
            .query_row("SELECT COUNT(*) FROM js_items", [], |r| r.get(0))
            .map_err(db_err)?;
        Ok((a, i))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asset<'a>(hash: &'a str, kind: &'a str, url: &'a str, flow: Option<i64>) -> NewJsAsset<'a> {
        NewJsAsset {
            hash,
            kind,
            url,
            host: "App.Test",
            size: 10,
            flow,
            map_state: "none",
            ..Default::default()
        }
    }

    fn item<'a>(kind: &'a str, value: &'a str) -> NewJsItem<'a> {
        NewJsItem {
            kind,
            value,
            line: 1,
            col: 2,
            snippet: "x",
            extra: None,
        }
    }

    const H1: &str = "aaaaaaaa11111111";
    const H2: &str = "aaaaaaaa22222222";
    const HM: &str = "bbbbbbbb00000000";

    #[test]
    fn assets_are_recorded_once_and_flows_counted_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        assert!(!s.link_js_flow(H1, 5).unwrap());
        let n = s
            .record_js_asset(
                &asset(H1, "script", "https://app.test/a.js", Some(5)),
                &[
                    item("endpoint", "/api/a"),
                    item("param", "id"),
                    item("param", "id"),
                ],
            )
            .unwrap();
        assert_eq!(n, 2);
        // Same hash again: only the flow is linked, items untouched.
        s.record_js_asset(
            &asset(H1, "script", "https://app.test/b.js", Some(7)),
            &[item("endpoint", "/other")],
        )
        .unwrap();
        assert!(s.link_js_flow(H1, 7).unwrap());
        assert!(s.link_js_flow(H1, 3).unwrap());
        let r = s.flow_reader().unwrap();
        let a = r.js_asset(H1).unwrap().unwrap();
        assert_eq!(a.url, "https://app.test/a.js");
        assert_eq!(a.host, "app.test");
        assert_eq!((a.flows, a.first_flow, a.last_flow), (3, Some(3), Some(7)));
        assert_eq!(a.items, 2);
        assert_eq!(r.js_asset_flows(H1, 10).unwrap(), [7, 5, 3]);
        let items = r
            .js_items(&JsItemQuery {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].asset_url, "https://app.test/a.js");
        let params = r
            .js_items(&JsItemQuery {
                kind: Some("param"),
                host: Some("APP.test"),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(params.len(), 1);
        assert_eq!(params[0].value, "id");
        // A prefix shared by two hashes is refused; a short one too.
        s.record_js_asset(&asset(H2, "script", "https://app.test/c.js", None), &[])
            .unwrap();
        let r = s.flow_reader().unwrap();
        assert!(r.js_asset("aaaaaaaa").is_err());
        assert!(r.js_asset("aaaa").is_err());
        assert_eq!(r.js_asset("aaaaaaaa2").unwrap().unwrap().hash, H2);
        assert_eq!(r.js_counts().unwrap(), (2, 2));
    }

    #[test]
    fn a_captured_map_marks_the_scripts_that_reference_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let map = "https://app.test/a.js.map";
        let script = NewJsAsset {
            map_url: Some(map),
            map_state: "referenced",
            ..asset(H1, "script", "https://app.test/a.js", Some(1))
        };
        s.record_js_asset(&script, &[]).unwrap();
        let state = |s: &Store, h| {
            s.flow_reader()
                .unwrap()
                .js_asset(h)
                .unwrap()
                .unwrap()
                .map_state
        };
        assert_eq!(state(&s, H1), "referenced");
        s.record_js_asset(&asset(HM, "map", map, Some(2)), &[])
            .unwrap();
        assert_eq!(state(&s, H1), "captured");
        // A script recorded after its map starts captured.
        let later = NewJsAsset {
            map_url: Some(map),
            map_state: "referenced",
            ..asset(H2, "script", "https://app.test/a.js?v=2", Some(3))
        };
        s.record_js_asset(&later, &[]).unwrap();
        assert_eq!(state(&s, H2), "captured");
        s.set_js_map_state(H2, "fetched").unwrap();
        assert_eq!(state(&s, H2), "fetched");
        assert!(s.set_js_map_state(H2, "bogus").is_err());
        let maps = s
            .flow_reader()
            .unwrap()
            .js_assets(&JsAssetQuery {
                kind: Some("map"),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(maps.len(), 1);
        assert_eq!(s.clear_js().unwrap(), 3);
        assert_eq!(s.flow_reader().unwrap().js_counts().unwrap(), (0, 0));
    }

    #[test]
    fn chunk_names_are_added_to_scripts_analysed_before() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        s.record_js_asset(
            &asset(H1, "script", "https://app.test/a.js", Some(5)),
            &[item("param", "id")],
        )
        .unwrap();
        s.record_js_asset(&asset(HM, "map", "https://app.test/a.js.map", Some(6)), &[])
            .unwrap();
        let r = s.flow_reader().unwrap();
        // Only scripts and pages can name chunks.
        assert_eq!(r.js_without_chunks().unwrap(), [(H1.to_string(), 5)]);
        let chunk = [item("chunk", "https://app.test/1.js")];
        assert_eq!(s.add_js_chunks(H1, &chunk, r#"["1"]"#).unwrap(), 1);
        assert_eq!(s.add_js_chunks(H1, &chunk, r#"["1"]"#).unwrap(), 0);
        assert!(r.js_without_chunks().unwrap().is_empty());
        assert_eq!(r.js_asset(H1).unwrap().unwrap().items, 2);
        let ids = r.js_chunk_ids().unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(
            (ids[0].asset.as_str(), &ids[0].ids[..]),
            (H1, &["1".to_string()][..])
        );
    }
}
