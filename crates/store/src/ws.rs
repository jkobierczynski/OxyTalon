//! WebSocket messages (migrations 14 and 15), each linked to the flow of its
//! handshake. Written by the proxy's capture as messages pass; read through
//! the [`FlowReader`].

use oxytalon_model::{Error, NewWsMessage, WsDirection, WsOpcode};
use rusqlite::params;
use rusqlite::types::Value as SqlValue;
use serde::Serialize;

use crate::{FlowReader, Store, db_err};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE ws_messages (
    id            INTEGER PRIMARY KEY,
    flow_id       INTEGER NOT NULL REFERENCES flows (id),
    seq           INTEGER NOT NULL,
    direction     TEXT NOT NULL,
    opcode        TEXT NOT NULL,
    payload       BLOB NOT NULL,
    length        INTEGER NOT NULL,
    truncated     INTEGER NOT NULL,
    compressed    INTEGER NOT NULL,
    decode_error  TEXT,
    at_ms         INTEGER NOT NULL,
    UNIQUE (flow_id, seq)
);
"#;

/// Intercept decisions on messages (migration 15): what decided a held
/// message, and its payload before an edit.
pub(crate) const MIGRATION_HOOK: &str = r#"
ALTER TABLE ws_messages ADD COLUMN hook TEXT;
ALTER TABLE ws_messages ADD COLUMN original BLOB;
"#;

/// WebSocket match-and-replace rules (migration 18), in order like the HTTP
/// ones. The spec is JSON so new fields stay append-only.
pub(crate) const MIGRATION_RULES: &str = r#"
CREATE TABLE ws_match_replace_rules (
    id          INTEGER PRIMARY KEY,
    position    INTEGER NOT NULL,
    rule_json   TEXT NOT NULL
);
"#;

/// Most messages one read returns.
pub const MAX_WS_LIMIT: usize = 5000;
/// Messages a read returns when no limit is given.
pub const DEFAULT_WS_LIMIT: usize = 200;

/// A stored message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WsMessage {
    pub id: i64,
    pub flow_id: i64,
    /// Order within the connection, from 0.
    pub seq: i64,
    pub direction: WsDirection,
    pub opcode: WsOpcode,
    #[serde(skip)]
    pub payload: Vec<u8>,
    pub length: u64,
    pub truncated: bool,
    pub compressed: bool,
    pub decode_error: Option<String>,
    pub at_ms: i64,
    /// When intercept decided it: how (forwarded, edited or dropped), by
    /// whom, and after how long.
    pub hook: Option<String>,
    /// When it was edited: the payload as first sent (the payload is what
    /// went on).
    #[serde(skip)]
    pub original: Option<Vec<u8>>,
}

/// A WebSocket connection: its handshake flow and message counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WsConnection {
    pub flow_id: i64,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub started_ms: i64,
    pub messages: u64,
    pub to_server: u64,
    pub to_client: u64,
    pub last_ms: Option<i64>,
    /// Who opened it: `proxy` for a captured connection, the user or agent
    /// for a replay.
    pub origin: String,
}

/// Which messages of a connection to read.
#[derive(Debug, Clone, Default)]
pub struct WsQuery {
    pub direction: Option<WsDirection>,
    pub opcode: Option<WsOpcode>,
    /// Only messages whose captured payload contains these bytes.
    pub contains: Option<Vec<u8>>,
    /// Only messages after this sequence number.
    pub after_seq: Option<i64>,
    /// 0 means [`DEFAULT_WS_LIMIT`]; capped at [`MAX_WS_LIMIT`].
    pub limit: usize,
}

impl Store {
    /// Store messages of the connection whose handshake is `flow_id`,
    /// numbered from `first_seq`, in one transaction.
    pub fn insert_ws_messages(
        &mut self,
        flow_id: i64,
        first_seq: i64,
        messages: &[NewWsMessage],
    ) -> Result<(), Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO ws_messages (flow_id, seq, direction, opcode, payload, length,
                         truncated, compressed, decode_error, at_ms, hook, original)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                )
                .map_err(db_err)?;
            for (i, m) in messages.iter().enumerate() {
                stmt.execute(params![
                    flow_id,
                    first_seq + i as i64,
                    m.direction.as_str(),
                    m.opcode.as_str(),
                    m.payload,
                    m.length as i64,
                    m.truncated,
                    m.compressed,
                    m.decode_error,
                    m.at_ms,
                    m.hook,
                    m.original,
                ])
                .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)
    }
}

fn row_message(r: &rusqlite::Row<'_>) -> rusqlite::Result<WsMessage> {
    let direction: String = r.get(3)?;
    let opcode: String = r.get(4)?;
    Ok(WsMessage {
        id: r.get(0)?,
        flow_id: r.get(1)?,
        seq: r.get(2)?,
        direction: WsDirection::parse(&direction).unwrap_or(WsDirection::ToClient),
        opcode: WsOpcode::parse(&opcode).unwrap_or(WsOpcode::Binary),
        payload: r.get(5)?,
        length: r.get::<_, i64>(6)? as u64,
        truncated: r.get(7)?,
        compressed: r.get(8)?,
        decode_error: r.get(9)?,
        at_ms: r.get(10)?,
        hook: r.get(11)?,
        original: r.get(12)?,
    })
}

impl FlowReader {
    /// WebSocket connections (handshake flows answered `101`), newest first.
    pub fn ws_connections(&self, limit: usize, offset: usize) -> Result<Vec<WsConnection>, Error> {
        let limit = match limit {
            0 => DEFAULT_WS_LIMIT,
            n => n.min(MAX_WS_LIMIT),
        };
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT f.id, f.scheme, f.host, f.port, f.path, f.started_ms,
                        COUNT(m.id),
                        COALESCE(SUM(m.direction = 'to_server'), 0),
                        COALESCE(SUM(m.direction = 'to_client'), 0),
                        MAX(m.at_ms), f.origin
                 FROM flows f LEFT JOIN ws_messages m ON m.flow_id = f.id
                 WHERE f.status = 101
                 GROUP BY f.id ORDER BY f.id DESC LIMIT ?1 OFFSET ?2",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![limit as i64, offset as i64], |r| {
                Ok(WsConnection {
                    flow_id: r.get(0)?,
                    scheme: r.get(1)?,
                    host: r.get(2)?,
                    port: r.get::<_, i64>(3)? as u16,
                    path: r.get(4)?,
                    started_ms: r.get(5)?,
                    messages: r.get::<_, i64>(6)? as u64,
                    to_server: r.get::<_, i64>(7)? as u64,
                    to_client: r.get::<_, i64>(8)? as u64,
                    last_ms: r.get(9)?,
                    origin: r.get(10)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// Messages of one connection, in order.
    pub fn ws_messages(&self, flow_id: i64, q: &WsQuery) -> Result<Vec<WsMessage>, Error> {
        let limit = match q.limit {
            0 => DEFAULT_WS_LIMIT,
            n => n.min(MAX_WS_LIMIT),
        };
        let mut params: Vec<SqlValue> = vec![SqlValue::Integer(flow_id)];
        let mut cond = String::from("flow_id = ?1");
        if let Some(d) = q.direction {
            params.push(SqlValue::Text(d.as_str().into()));
            cond.push_str(&format!(" AND direction = ?{}", params.len()));
        }
        if let Some(o) = q.opcode {
            params.push(SqlValue::Text(o.as_str().into()));
            cond.push_str(&format!(" AND opcode = ?{}", params.len()));
        }
        if let Some(c) = q.contains.as_ref().filter(|c| !c.is_empty()) {
            params.push(SqlValue::Blob(c.clone()));
            cond.push_str(&format!(" AND instr(payload, ?{}) > 0", params.len()));
        }
        if let Some(s) = q.after_seq {
            params.push(SqlValue::Integer(s));
            cond.push_str(&format!(" AND seq > ?{}", params.len()));
        }
        params.push(SqlValue::Integer(limit as i64));
        let sql = format!(
            "SELECT id, flow_id, seq, direction, opcode, payload, length, truncated, compressed,
                    decode_error, at_ms, hook, original
             FROM ws_messages WHERE {cond} ORDER BY seq LIMIT ?{}",
            params.len()
        );
        let mut stmt = self.conn.prepare(&sql).map_err(db_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params), row_message)
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }
}
