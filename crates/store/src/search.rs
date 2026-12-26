//! Global search (migration 41): what the project-wide search reads, and
//! what it keeps.
//!
//! **Reads**: every kind of stored thing the search covers is a
//! [`SearchGroup`], a table walked by an ever-growing row id in either
//! direction ([`Span`]), as documents of named text fields. The store does
//! not match anything; the engine does. Credentials the project keeps for
//! itself (`profile_secrets`), settings and extension data are not a group:
//! they are never searched.
//!
//! **Kept**: the search history (people's searches, newest
//! [`HISTORY_MAX`]), saved searches (audited) and the alerts of saved
//! searches that watch for new matches. History and alerts are not audited:
//! one is a convenience, the other is derived from the traffic.

use oxytalon_model::{Error, ErrorCode, Origin};
use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{FlowReader, Store, append_audit_tx, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE search_history (
    id       INTEGER PRIMARY KEY,
    spec     TEXT NOT NULL UNIQUE,
    text     TEXT NOT NULL,
    ts_ms    INTEGER NOT NULL,
    actor    TEXT NOT NULL,
    results  INTEGER,
    uses     INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX search_history_ts ON search_history (ts_ms);
CREATE TABLE saved_searches (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    spec        TEXT NOT NULL,
    alert       INTEGER NOT NULL DEFAULT 0,
    created_ms  INTEGER NOT NULL,
    created_by  TEXT NOT NULL,
    updated_ms  INTEGER NOT NULL,
    marks       TEXT NOT NULL DEFAULT '{}',
    checked_ms  INTEGER,
    error       TEXT
);
CREATE TABLE search_alerts (
    id          INTEGER PRIMARY KEY,
    search_id   INTEGER NOT NULL REFERENCES saved_searches (id) ON DELETE CASCADE,
    key         TEXT NOT NULL,
    item        TEXT NOT NULL,
    first_ms    INTEGER NOT NULL,
    last_ms     INTEGER NOT NULL,
    count       INTEGER NOT NULL DEFAULT 1,
    seen        INTEGER NOT NULL DEFAULT 0,
    UNIQUE (search_id, key)
);
CREATE INDEX search_alerts_unseen ON search_alerts (search_id) WHERE seen = 0;
CREATE INDEX flows_comment ON flows (id) WHERE comment IS NOT NULL;
"#;

/// Searches the history keeps.
pub const HISTORY_MAX: i64 = 200;
/// Saved searches per project.
pub const SAVED_MAX: i64 = 200;
/// Alerts one saved search keeps; past it, matches with a new key only move
/// the search on (the oldest seen alerts are dropped first).
pub const ALERTS_MAX: i64 = 1000;
/// Longest name of a saved search.
pub const SAVED_NAME_MAX: usize = 100;

/// A kind of stored thing the search walks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SearchGroup {
    Findings,
    Organizer,
    Workflows,
    Comments,
    Notes,
    ApiOperations,
    Replay,
    JsAssets,
    JsItems,
    Components,
    DomLeads,
    Extracts,
    Jobs,
    JobResults,
    WebSockets,
    Flows,
}

impl SearchGroup {
    /// In the order a search walks them: small tables first, traffic last.
    pub const ALL: [SearchGroup; 16] = [
        SearchGroup::Findings,
        SearchGroup::Organizer,
        SearchGroup::Workflows,
        SearchGroup::Comments,
        SearchGroup::Notes,
        SearchGroup::ApiOperations,
        SearchGroup::Replay,
        SearchGroup::JsAssets,
        SearchGroup::JsItems,
        SearchGroup::Components,
        SearchGroup::DomLeads,
        SearchGroup::Extracts,
        SearchGroup::Jobs,
        SearchGroup::JobResults,
        SearchGroup::WebSockets,
        SearchGroup::Flows,
    ];

    pub fn name(self) -> &'static str {
        match self {
            SearchGroup::Findings => "findings",
            SearchGroup::Organizer => "organizer",
            SearchGroup::Workflows => "workflows",
            SearchGroup::Comments => "comments",
            SearchGroup::Notes => "notes",
            SearchGroup::ApiOperations => "api_operations",
            SearchGroup::Replay => "replay",
            SearchGroup::JsAssets => "js_assets",
            SearchGroup::JsItems => "js_items",
            SearchGroup::Components => "components",
            SearchGroup::DomLeads => "dom_leads",
            SearchGroup::Extracts => "extracts",
            SearchGroup::Jobs => "jobs",
            SearchGroup::JobResults => "job_results",
            SearchGroup::WebSockets => "websockets",
            SearchGroup::Flows => "flows",
        }
    }

    /// The table and its row id, and a condition on the rows.
    fn table(self) -> (&'static str, &'static str, &'static str) {
        match self {
            SearchGroup::Findings => ("findings", "id", "1"),
            SearchGroup::Organizer => ("organizer_items", "id", "1"),
            SearchGroup::Workflows => ("workflows", "id", "1"),
            SearchGroup::Comments => ("flows", "id", "comment IS NOT NULL"),
            SearchGroup::Notes => ("notes", "id", "1"),
            SearchGroup::DomLeads => ("dom_leads", "id", "1"),
            SearchGroup::ApiOperations => ("api_operations", "rowid", "1"),
            SearchGroup::Replay => ("replay_sessions", "id", "1"),
            SearchGroup::JsAssets => ("js_assets", "rowid", "1"),
            SearchGroup::JsItems => ("js_items", "id", "1"),
            SearchGroup::Components => ("components", "id", "1"),
            SearchGroup::Extracts => ("flow_extracts", "flow_id", "1"),
            SearchGroup::Jobs => ("jobs", "id", "1"),
            SearchGroup::JobResults => ("job_results", "id", "1"),
            SearchGroup::WebSockets => ("ws_messages", "id", "1"),
            SearchGroup::Flows => ("flows", "id", "1"),
        }
    }
}

/// Rows of a group: those with `after < id < before`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub after: i64,
    pub before: i64,
    pub newest_first: bool,
    pub limit: usize,
}

impl Span {
    /// Everything, newest first.
    pub fn newest(limit: usize) -> Self {
        Self {
            after: 0,
            before: i64::MAX,
            newest_first: true,
            limit,
        }
    }

    fn sql(&self, id: &str) -> String {
        let dir = if self.newest_first { "DESC" } else { "ASC" };
        format!(
            "{id} > {} AND {id} < {} ORDER BY {id} {dir} LIMIT {}",
            self.after, self.before, self.limit
        )
    }
}

/// A stored thing as named text fields. `subkind` is the group's own kind
/// where the group mixes several (`secret` and others for JS Miner items).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SearchDoc {
    /// Its row id in the group: the next page starts past it.
    pub at: i64,
    pub ts_ms: i64,
    pub subkind: String,
    /// What identifies it across searches (`finding:12`).
    pub key: String,
    /// Where a client opens it.
    pub target: Value,
    pub title: String,
    pub detail: String,
    /// The hosts it belongs to, as text; empty when it has none.
    pub host: String,
    /// The flow it came from, when it is part of one.
    pub flow_id: Option<i64>,
    /// A stored text of its own to search as well (a script).
    pub blob: Option<String>,
    pub fields: Vec<(String, Vec<u8>)>,
}

impl SearchDoc {
    fn field(&mut self, name: &str, text: Option<String>) {
        if let Some(t) = text.filter(|t| !t.is_empty()) {
            self.fields.push((name.into(), t.into_bytes()));
        }
    }

    fn json_field(&mut self, name: &str, text: Option<String>) {
        self.field(name, text.map(|t| flatten_json(&t)));
    }
}

/// A flow as the search reads it. Bodies are named by digest (as decoded),
/// so one that was searched already is not read again.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchFlow {
    pub id: i64,
    pub started_ms: i64,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub target: String,
    pub path: String,
    pub status: Option<u16>,
    /// The address connected to; none for a flow that was refused.
    pub ip: Option<std::net::IpAddr>,
    pub component: String,
    pub request_head: Vec<u8>,
    pub response_head: Option<Vec<u8>>,
    pub request_body: Option<String>,
    pub response_body: Option<String>,
    pub request_trailers: Vec<u8>,
    pub response_trailers: Vec<u8>,
}

/// JSON as `path: value` lines, so that a search sees the values as text
/// and not their escapes. Text that is not JSON is returned as it is.
pub fn flatten_json(text: &str) -> String {
    fn walk(out: &mut String, path: &str, v: &Value) {
        match v {
            Value::Object(m) => {
                for (k, v) in m {
                    let p = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    walk(out, &p, v);
                }
            }
            Value::Array(a) => {
                for (i, v) in a.iter().enumerate() {
                    walk(out, &format!("{path}[{i}]"), v);
                }
            }
            Value::Null => {}
            v => {
                if !path.is_empty() {
                    out.push_str(path);
                    out.push_str(": ");
                }
                match v {
                    Value::String(s) => out.push_str(s),
                    v => out.push_str(&v.to_string()),
                }
                out.push('\n');
            }
        }
    }
    match serde_json::from_str::<Value>(text) {
        Ok(v) => {
            let mut out = String::with_capacity(text.len());
            walk(&mut out, "", &v);
            out
        }
        Err(_) => text.to_string(),
    }
}

impl FlowReader {
    /// The newest row id of a group (0 when it is empty).
    pub fn search_max(&self, group: SearchGroup) -> Result<i64, Error> {
        let (table, id, cond) = group.table();
        self.conn
            .query_row(
                &format!("SELECT COALESCE(MAX({id}), 0) FROM {table} WHERE {cond}"),
                [],
                |r| r.get(0),
            )
            .map_err(db_err)
    }

    /// How many rows a group has (for progress).
    pub fn search_count(&self, group: SearchGroup) -> Result<u64, Error> {
        let (table, _, cond) = group.table();
        self.conn
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE {cond}"),
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n.max(0) as u64)
            .map_err(db_err)
    }

    fn docs(
        &self,
        sql: &str,
        f: impl FnMut(&Row<'_>) -> rusqlite::Result<SearchDoc>,
    ) -> Result<Vec<SearchDoc>, Error> {
        let mut stmt = self.conn.prepare_cached(sql).map_err(db_err)?;
        let rows = stmt.query_map([], f).map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// A page of a group's documents. [`SearchGroup::Flows`] has none: its
    /// rows are read with [`FlowReader::search_flows`]. The values found on
    /// one flow are never split over two pages, so that page may be longer
    /// than the limit.
    pub fn search_docs(&self, group: SearchGroup, span: Span) -> Result<Vec<SearchDoc>, Error> {
        match group {
            SearchGroup::Findings => self.finding_docs(span),
            SearchGroup::Organizer => self.organizer_docs(span),
            SearchGroup::Workflows => self.docs(
                &format!(
                    "SELECT id, name, definition, updated_ms FROM workflows WHERE {}",
                    span.sql("id")
                ),
                |r| {
                    let (id, name): (i64, String) = (r.get(0)?, r.get(1)?);
                    let mut d = SearchDoc {
                        at: id,
                        ts_ms: r.get(3)?,
                        key: format!("workflow:{id}"),
                        target: json!({"type": "workflow", "id": id, "name": name}),
                        title: name.clone(),
                        detail: "Workflow".into(),
                        ..Default::default()
                    };
                    d.field("name", Some(name));
                    d.json_field("definition", r.get(2)?);
                    Ok(d)
                },
            ),
            SearchGroup::Comments => self.docs(
                &format!(
                    "SELECT id, started_ms, scheme, host, port, method, target, path, comment \
                     FROM flows WHERE comment IS NOT NULL AND {}",
                    span.sql("id")
                ),
                |r| {
                    let id: i64 = r.get(0)?;
                    let host: String = r.get(3)?;
                    let url = url(&r.get::<_, String>(2)?, &host, r.get(4)?, &r.get::<_, String>(6)?, &r.get::<_, String>(7)?);
                    let mut d = SearchDoc {
                        at: id,
                        ts_ms: r.get(1)?,
                        key: format!("comment:{id}"),
                        target: json!({"type": "flow", "id": id}),
                        title: format!("{} {url}", r.get::<_, String>(5)?),
                        detail: format!("Comment on flow #{id}"),
                        host,
                        flow_id: Some(id),
                        ..Default::default()
                    };
                    d.field("comment", r.get(8)?);
                    Ok(d)
                },
            ),
            SearchGroup::Notes => self.docs(
                &format!(
                    "SELECT id, title, folder, body, updated_ms FROM notes WHERE {}",
                    span.sql("id")
                ),
                |r| {
                    let (id, title): (i64, String) = (r.get(0)?, r.get(1)?);
                    let folder: String = r.get(2)?;
                    let mut d = SearchDoc {
                        at: id,
                        ts_ms: r.get(4)?,
                        key: format!("note:{id}"),
                        target: json!({"type": "note", "id": id}),
                        title: title.clone(),
                        detail: if folder.is_empty() {
                            "Note".into()
                        } else {
                            format!("Note in {folder}")
                        },
                        ..Default::default()
                    };
                    d.field("title", Some(title));
                    d.field("folder", Some(folder));
                    d.field("text", r.get(3)?);
                    Ok(d)
                },
            ),
            SearchGroup::DomLeads => self.docs(
                &format!(
                    "SELECT id, last_ms, host, page, source, name, sink, value, code \
                     FROM dom_leads WHERE {}",
                    span.sql("id")
                ),
                |r| {
                    let id: i64 = r.get(0)?;
                    let (source, name): (String, String) = (r.get(4)?, r.get(5)?);
                    let mut d = SearchDoc {
                        at: id,
                        ts_ms: r.get(1)?,
                        key: format!("lead:{id}"),
                        target: json!({"type": "lead", "id": id}),
                        title: format!("{source} {name} → {}", r.get::<_, String>(6)?),
                        detail: "Live DOM".into(),
                        host: r.get(2)?,
                        ..Default::default()
                    };
                    d.field("page", r.get(3)?);
                    d.field("name", Some(name));
                    d.field("text", r.get(7)?);
                    d.field("code", r.get(8)?);
                    Ok(d)
                },
            ),
            SearchGroup::ApiOperations => self.docs(
                &format!(
                    "SELECT o.rowid, o.api_id, o.key, o.operation_id, o.tags_json, a.title, \
                     a.created_ms FROM api_operations o JOIN apis a ON a.id = o.api_id WHERE {}",
                    span.sql("o.rowid")
                ),
                |r| {
                    let (at, api): (i64, i64) = (r.get(0)?, r.get(1)?);
                    let key: String = r.get(2)?;
                    let mut d = SearchDoc {
                        at,
                        ts_ms: r.get(6)?,
                        key: format!("api:{api}:{key}"),
                        target: json!({"type": "api_operation", "api": api, "operation": key}),
                        title: key.clone(),
                        detail: format!("Operation of the API {}", r.get::<_, String>(5)?),
                        ..Default::default()
                    };
                    d.field("operation", Some(key));
                    d.field("operation id", r.get(3)?);
                    d.json_field("tags", r.get(4)?);
                    Ok(d)
                },
            ),
            SearchGroup::Replay => self.docs(
                &format!(
                    "SELECT id, name, scheme, host, port, request, updated_ms, collection, note \
                     FROM replay_sessions WHERE {}",
                    span.sql("id")
                ),
                |r| {
                    let (id, name): (i64, String) = (r.get(0)?, r.get(1)?);
                    let host: String = r.get(3)?;
                    let request: Vec<u8> = r.get(5)?;
                    let mut d = SearchDoc {
                        at: id,
                        ts_ms: r.get(6)?,
                        key: format!("replay:{id}"),
                        target: json!({"type": "replay", "id": id, "name": name}),
                        title: name.clone(),
                        detail: format!(
                            "Replay session for {}://{host}:{}",
                            r.get::<_, String>(2)?,
                            r.get::<_, u16>(4)?
                        ),
                        host,
                        ..Default::default()
                    };
                    d.field("name", Some(name));
                    d.field("collection", r.get(7)?);
                    d.field("note", r.get(8)?);
                    d.fields.push(("request".into(), request));
                    Ok(d)
                },
            ),
            SearchGroup::JsAssets => self.docs(
                &format!(
                    "SELECT rowid, hash, kind, url, host, notes, map_url, last_flow, last_ms \
                     FROM js_assets WHERE {}",
                    span.sql("rowid")
                ),
                |r| {
                    let hash: String = r.get(1)?;
                    let (kind, url): (String, String) = (r.get(2)?, r.get(3)?);
                    let mut d = SearchDoc {
                        at: r.get(0)?,
                        ts_ms: r.get(8)?,
                        subkind: "asset".into(),
                        key: format!("js:{hash}"),
                        target: json!({"type": "js_asset", "hash": hash, "flow": r.get::<_, Option<i64>>(7)?}),
                        title: url.clone(),
                        detail: format!("JavaScript ({kind})"),
                        host: r.get(4)?,
                        blob: Some(hash),
                        ..Default::default()
                    };
                    d.field("url", Some(url));
                    d.field("notes", r.get(5)?);
                    d.field("source map", r.get(6)?);
                    Ok(d)
                },
            ),
            SearchGroup::Components => self.docs(
                &format!(
                    "SELECT id, name, version, package, cpe, evidence, host, last_flow, last_ms, \
                     finding_id, (SELECT group_concat(ids_json, ' ') FROM component_advisories \
                     WHERE component = components.id) \
                     FROM components WHERE {}",
                    span.sql("id")
                ),
                |r| {
                    let id: i64 = r.get(0)?;
                    let (name, version): (String, String) = (r.get(1)?, r.get(2)?);
                    let title = format!("{name} {version}").trim().to_string();
                    let mut d = SearchDoc {
                        at: id,
                        ts_ms: r.get(8)?,
                        key: format!("component:{id}"),
                        target: json!({
                            "type": "component", "id": id,
                            "finding": r.get::<_, Option<i64>>(9)?,
                            "flow": r.get::<_, i64>(7)?,
                        }),
                        title: title.clone(),
                        detail: "component".into(),
                        host: r.get(6)?,
                        ..Default::default()
                    };
                    d.field("name", Some(title));
                    d.field("package", r.get(3)?);
                    d.field("cpe", r.get(4)?);
                    d.field("seen", r.get(5)?);
                    d.field("advisories", r.get(10)?);
                    Ok(d)
                },
            ),
            SearchGroup::JsItems => self.docs(
                &format!(
                    "SELECT i.id, i.asset, i.kind, i.value, i.line, i.snippet, a.url, a.host, \
                     a.last_flow, a.last_ms \
                     FROM js_items i JOIN js_assets a ON a.hash = i.asset WHERE {}",
                    span.sql("i.id")
                ),
                |r| {
                    let id: i64 = r.get(0)?;
                    let (kind, value): (String, String) = (r.get(2)?, r.get(3)?);
                    let line: i64 = r.get(4)?;
                    let mut d = SearchDoc {
                        at: id,
                        ts_ms: r.get(9)?,
                        key: format!("jsitem:{kind}:{}:{value}", r.get::<_, String>(7)?),
                        target: json!({
                            "type": "js_asset", "hash": r.get::<_, String>(1)?, "item": id,
                            "kind": kind, "value": value, "line": line,
                            "flow": r.get::<_, Option<i64>>(8)?,
                        }),
                        title: value.clone(),
                        detail: format!("{kind} in {} line {line}", r.get::<_, String>(6)?),
                        host: r.get(7)?,
                        subkind: kind,
                        ..Default::default()
                    };
                    d.field("value", Some(value));
                    d.field("code", r.get(5)?);
                    Ok(d)
                },
            ),
            SearchGroup::Extracts => self.extract_docs(span),
            SearchGroup::Jobs => self.docs(
                &format!(
                    "SELECT id, kind, state, target, request, config_json, message, \
                     summary_json, created_ms FROM jobs WHERE {}",
                    span.sql("id")
                ),
                |r| {
                    let id: i64 = r.get(0)?;
                    let (kind, target): (String, String) = (r.get(1)?, r.get(3)?);
                    let mut d = SearchDoc {
                        at: id,
                        ts_ms: r.get(8)?,
                        key: format!("job:{id}"),
                        target: json!({"type": "job", "id": id, "kind": kind}),
                        title: format!("Job #{id} {kind}: {target}"),
                        detail: format!("Job, {}", r.get::<_, String>(2)?),
                        host: target.clone(),
                        ..Default::default()
                    };
                    d.field("kind", Some(kind));
                    d.field("target", Some(target));
                    d.field("message", r.get(6)?);
                    d.json_field("summary", r.get(7)?);
                    d.json_field("configuration", r.get(5)?);
                    d.fields.push(("request".into(), r.get(4)?));
                    Ok(d)
                },
            ),
            SearchGroup::JobResults => self.docs(
                &format!(
                    "SELECT r.id, r.job_id, r.seq, r.flow_id, r.payloads_json, r.matches_json, \
                     r.anomalies, r.error, r.extra_json, r.status, j.kind, j.target, j.created_ms \
                     FROM job_results r JOIN jobs j ON j.id = r.job_id WHERE {}",
                    span.sql("r.id")
                ),
                |r| {
                    let (job, seq): (i64, i64) = (r.get(1)?, r.get(2)?);
                    let flow: Option<i64> = r.get(3)?;
                    let status = match r.get::<_, Option<i64>>(9)? {
                        Some(s) => format!(", answered {s}"),
                        None => String::new(),
                    };
                    let kind: String = r.get(10)?;
                    let target: String = r.get(11)?;
                    let mut d = SearchDoc {
                        at: r.get(0)?,
                        ts_ms: r.get(12)?,
                        key: format!("result:{job}:{seq}"),
                        target: json!({"type": "job", "id": job, "kind": kind, "seq": seq, "flow": flow}),
                        title: format!("Job #{job} {kind}: {target}"),
                        detail: format!("Result {seq}{status}"),
                        host: target,
                        ..Default::default()
                    };
                    d.json_field("payload", r.get(4)?);
                    d.json_field("matches", r.get(5)?);
                    d.field("anomalies", r.get(6)?);
                    d.field("error", r.get(7)?);
                    d.json_field("details", r.get(8)?);
                    Ok(d)
                },
            ),
            SearchGroup::WebSockets => self.docs(
                &format!(
                    "SELECT m.id, m.flow_id, m.seq, m.direction, m.payload, m.original, m.at_ms, \
                     f.scheme, f.host, f.port, f.target, f.path \
                     FROM ws_messages m JOIN flows f ON f.id = m.flow_id WHERE {}",
                    span.sql("m.id")
                ),
                |r| {
                    let (flow, seq): (i64, i64) = (r.get(1)?, r.get(2)?);
                    let host: String = r.get(8)?;
                    let url = url(&r.get::<_, String>(7)?, &host, r.get(9)?, &r.get::<_, String>(10)?, &r.get::<_, String>(11)?);
                    let mut d = SearchDoc {
                        at: r.get(0)?,
                        ts_ms: r.get(6)?,
                        key: format!("ws:{flow}:{seq}"),
                        target: json!({"type": "websocket", "flow": flow, "seq": seq}),
                        title: url,
                        detail: format!("WebSocket message {seq} of flow #{flow}, {}", r.get::<_, String>(3)?.replace('_', " ")),
                        host,
                        flow_id: Some(flow),
                        fields: vec![("payload".into(), r.get(4)?)],
                        ..Default::default()
                    };
                    if let Some(o) = r.get::<_, Option<Vec<u8>>>(5)? {
                        d.fields.push(("payload before the edit".into(), o));
                    }
                    Ok(d)
                },
            ),
            SearchGroup::Flows => Ok(Vec::new()),
        }
    }

    fn finding_docs(&self, span: Span) -> Result<Vec<SearchDoc>, Error> {
        let mut docs = self.docs(
            &format!(
                "SELECT id, check_id, title, severity, host, url, param, payload, description, \
                 remediation, evidence_json, status, status_note, tier_note, steps_json, \
                 updated_ms, last_flow_id, tier FROM findings WHERE {}",
                span.sql("id")
            ),
            |r| {
                let id: i64 = r.get(0)?;
                let (title, url): (String, String) = (r.get(2)?, r.get(5)?);
                let mut d = SearchDoc {
                    at: id,
                    ts_ms: r.get(15)?,
                    key: format!("finding:{id}"),
                    target: json!({"type": "finding", "id": id, "flow": r.get::<_, Option<i64>>(16)?}),
                    title: title.clone(),
                    detail: format!(
                        "Finding #{id}, {}, {}, {}: {url}",
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(17)?,
                        r.get::<_, String>(11)?
                    ),
                    host: r.get(4)?,
                    ..Default::default()
                };
                d.field("title", Some(title));
                d.field("check", r.get(1)?);
                d.field("url", Some(url));
                d.field("parameter", r.get(6)?);
                d.field("payload", r.get(7)?);
                d.json_field("evidence", r.get(10)?);
                d.field("status note", r.get(12)?);
                d.field("verification", r.get(13)?);
                d.json_field("steps", r.get(14)?);
                d.field("description", r.get(8)?);
                d.field("remediation", r.get(9)?);
                Ok(d)
            },
        )?;
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT note FROM finding_verifications \
                 WHERE finding_id = ?1 AND note IS NOT NULL ORDER BY id",
            )
            .map_err(db_err)?;
        for d in &mut docs {
            let notes = texts(&mut stmt, d.at)?;
            d.field("verification history", Some(notes));
        }
        Ok(docs)
    }

    fn organizer_docs(&self, span: Span) -> Result<Vec<SearchDoc>, Error> {
        let mut docs = self.docs(
            &format!(
                "SELECT i.id, i.kind, i.title, i.status, i.flow_id, i.updated_ms, f.host \
                 FROM organizer_items i LEFT JOIN flows f ON f.id = i.flow_id WHERE {}",
                span.sql("i.id")
            ),
            |r| {
                let id: i64 = r.get(0)?;
                let title: String = r.get(2)?;
                let mut d = SearchDoc {
                    at: id,
                    ts_ms: r.get(5)?,
                    key: format!("organizer:{id}"),
                    target: json!({"type": "organizer", "id": id, "flow": r.get::<_, Option<i64>>(4)?}),
                    title: title.clone(),
                    detail: format!(
                        "Organizer item #{id} ({}), {}",
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(3)?.replace('_', " ")
                    ),
                    host: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                    ..Default::default()
                };
                d.field("title", Some(title));
                Ok(d)
            },
        )?;
        for (name, sql) in [
            (
                "note",
                "SELECT text FROM organizer_notes WHERE item_id = ?1 ORDER BY id",
            ),
            (
                "tag",
                "SELECT tag FROM organizer_tags WHERE item_id = ?1 ORDER BY tag",
            ),
            (
                "link",
                "SELECT kind || ': ' || value FROM organizer_links WHERE item_id = ?1 ORDER BY kind, value",
            ),
            (
                "collection",
                "SELECT c.name || COALESCE(char(10) || c.description, '') \
                 FROM organizer_members m JOIN organizer_collections c ON c.id = m.collection_id \
                 WHERE m.item_id = ?1 ORDER BY c.name",
            ),
        ] {
            let mut stmt = self.conn.prepare_cached(sql).map_err(db_err)?;
            for d in &mut docs {
                let t = texts(&mut stmt, d.at)?;
                d.field(name, Some(t));
            }
        }
        Ok(docs)
    }

    /// The values the Highlighter's rules found, whole flows at a time.
    fn extract_docs(&self, span: Span) -> Result<Vec<SearchDoc>, Error> {
        self.docs(
            &format!(
                "SELECT e.flow_id, e.rule, e.value, e.part, f.started_ms, f.scheme, f.host, \
                 f.port, f.target, f.path \
                 FROM flow_extracts e JOIN flows f ON f.id = e.flow_id \
                 WHERE e.flow_id IN (SELECT DISTINCT flow_id FROM flow_extracts WHERE {}) \
                 ORDER BY e.flow_id {}",
                span.sql("flow_id"),
                if span.newest_first { "DESC" } else { "ASC" }
            ),
            |r| {
                let flow: i64 = r.get(0)?;
                let (rule, value, part): (String, String, String) =
                    (r.get(1)?, r.get(2)?, r.get(3)?);
                let host: String = r.get(6)?;
                let url = url(
                    &r.get::<_, String>(5)?,
                    &host,
                    r.get(7)?,
                    &r.get::<_, String>(8)?,
                    &r.get::<_, String>(9)?,
                );
                let mut d = SearchDoc {
                    at: flow,
                    ts_ms: r.get(4)?,
                    subkind: "extract".into(),
                    key: format!("extract:{rule}:{host}:{value}"),
                    target: json!({"type": "flow", "id": flow, "part": part, "rule": rule, "value": value}),
                    title: value.clone(),
                    detail: format!("{rule} in {url}"),
                    host,
                    flow_id: Some(flow),
                    ..Default::default()
                };
                d.field(&rule, Some(value));
                Ok(d)
            },
        )
    }

    /// A page of flows, all of them or those of `ids`.
    pub fn search_flows(&self, span: Span, ids: Option<&[i64]>) -> Result<Vec<SearchFlow>, Error> {
        let only = match ids {
            None => String::new(),
            Some(ids) => format!(
                "id IN ({}) AND ",
                ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",")
            ),
        };
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT id, started_ms, scheme, host, port, method, target, path, status, \
                 COALESCE(component, CASE WHEN origin = 'proxy' THEN 'proxy' END, ''), \
                 req_head, resp_head, \
                 CASE WHEN req_decoded_len IS NULL THEN req_body_hash ELSE req_decoded_hash END, \
                 CASE WHEN resp_decoded_len IS NULL THEN resp_body_hash ELSE resp_decoded_hash END, \
                 req_trailers, resp_trailers, ip FROM flows WHERE {only}{}",
                span.sql("id")
            ))
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(SearchFlow {
                    id: r.get(0)?,
                    started_ms: r.get(1)?,
                    scheme: r.get(2)?,
                    host: r.get(3)?,
                    port: r.get(4)?,
                    method: r.get(5)?,
                    target: r.get(6)?,
                    path: r.get(7)?,
                    status: r.get(8)?,
                    component: r.get(9)?,
                    request_head: r.get(10)?,
                    response_head: r.get(11)?,
                    request_body: r.get(12)?,
                    response_body: r.get(13)?,
                    request_trailers: r.get::<_, Option<Vec<u8>>>(14)?.unwrap_or_default(),
                    response_trailers: r.get::<_, Option<Vec<u8>>>(15)?.unwrap_or_default(),
                    ip: r
                        .get::<_, Option<String>>(16)?
                        .and_then(|ip| ip.parse().ok()),
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }
}

impl SearchFlow {
    pub fn url(&self) -> String {
        url(
            &self.scheme,
            &self.host,
            self.port,
            &self.target,
            &self.path,
        )
    }
}

/// `scheme://host[:port]/target`; an absolute- or authority-form target is
/// shown as its path.
fn url(scheme: &str, host: &str, port: u16, target: &str, path: &str) -> String {
    let t = if target.starts_with('/') || target == "*" {
        target
    } else {
        path
    };
    match (scheme, port) {
        ("http", 80) | ("https", 443) => format!("{scheme}://{host}{t}"),
        _ => format!("{scheme}://{host}:{port}{t}"),
    }
}

fn texts(stmt: &mut rusqlite::CachedStatement<'_>, id: i64) -> Result<String, Error> {
    let rows = stmt
        .query_map([id], |r| r.get::<_, String>(0))
        .map_err(db_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_err)?;
    Ok(rows.join("\n"))
}

/// A past search.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SearchHistoryEntry {
    pub id: i64,
    pub spec: Value,
    pub ts_ms: i64,
    pub actor: String,
    /// What it found when it last ran to the end; `None` when it was left.
    pub results: Option<i64>,
    pub uses: i64,
}

/// A saved search.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SavedSearch {
    pub id: i64,
    pub name: String,
    pub spec: Value,
    /// Watch for new matches.
    pub alert: bool,
    pub created_ms: i64,
    pub created_by: String,
    pub updated_ms: i64,
    /// Per group, the row id alerts have looked at up to.
    #[serde(skip)]
    pub marks: SearchMarks,
    pub checked_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub alerts: i64,
    pub unseen: i64,
}

/// Row ids by [`SearchGroup::name`].
pub type SearchMarks = std::collections::BTreeMap<String, i64>;

/// A match a saved search found among new things.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SearchAlert {
    pub id: i64,
    pub search_id: i64,
    pub search: String,
    /// The result, as the search returns it.
    pub item: Value,
    pub first_ms: i64,
    pub last_ms: i64,
    pub count: i64,
    pub seen: bool,
}

/// Which alerts a change is about.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AlertSelection {
    /// These alerts; empty: every alert.
    pub ids: Vec<i64>,
    /// Of this saved search only.
    pub search_id: Option<i64>,
}

impl AlertSelection {
    fn sql(&self) -> String {
        let mut s = String::from("1");
        if let Some(id) = self.search_id {
            s.push_str(&format!(" AND search_id = {id}"));
        }
        if !self.ids.is_empty() {
            let ids: Vec<String> = self.ids.iter().map(i64::to_string).collect();
            s.push_str(&format!(" AND id IN ({})", ids.join(",")));
        }
        s
    }
}

const SAVED_COLS: &str = "id, name, spec, alert, created_ms, created_by, updated_ms, marks, \
    checked_ms, error, \
    (SELECT COUNT(*) FROM search_alerts a WHERE a.search_id = saved_searches.id), \
    (SELECT COUNT(*) FROM search_alerts a WHERE a.search_id = saved_searches.id AND a.seen = 0)";

fn json_col<T: serde::de::DeserializeOwned>(r: &Row<'_>, i: usize) -> rusqlite::Result<T> {
    serde_json::from_str(&r.get::<_, String>(i)?).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Text, Box::new(e))
    })
}

fn saved(r: &Row<'_>) -> rusqlite::Result<SavedSearch> {
    Ok(SavedSearch {
        id: r.get(0)?,
        name: r.get(1)?,
        spec: json_col(r, 2)?,
        alert: r.get(3)?,
        created_ms: r.get(4)?,
        created_by: r.get(5)?,
        updated_ms: r.get(6)?,
        marks: json_col(r, 7)?,
        checked_ms: r.get(8)?,
        error: r.get(9)?,
        alerts: r.get(10)?,
        unseen: r.get(11)?,
    })
}

fn no_saved(id: i64) -> Error {
    Error::new(ErrorCode::NotFound, format!("no saved search with id {id}"))
}

impl Store {
    /// Remember a search. One that ran before moves to the top. Not audited.
    pub fn record_search(
        &mut self,
        actor: &Origin,
        spec: &Value,
        text: &str,
    ) -> Result<i64, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let id = tx
            .query_row(
                "INSERT INTO search_history (spec, text, ts_ms, actor) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (spec) DO UPDATE SET ts_ms = excluded.ts_ms, actor = excluded.actor,
                    uses = uses + 1, results = NULL
                 RETURNING id",
                params![spec.to_string(), text, now_ms(), actor.to_string()],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        tx.execute(
            "DELETE FROM search_history WHERE id NOT IN
                (SELECT id FROM search_history ORDER BY ts_ms DESC, id DESC LIMIT ?1)",
            [HISTORY_MAX],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(id)
    }

    /// Note what a search found once it ran to the end.
    pub fn finish_search(&mut self, id: i64, results: u64) -> Result<(), Error> {
        self.conn
            .execute(
                "UPDATE search_history SET results = ?2 WHERE id = ?1",
                params![id, results as i64],
            )
            .map(|_| ())
            .map_err(db_err)
    }

    /// Past searches, the last used first.
    pub fn search_history(&self, limit: usize) -> Result<Vec<SearchHistoryEntry>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, spec, ts_ms, actor, results, uses FROM search_history
                 ORDER BY ts_ms DESC, id DESC LIMIT ?1",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([limit as i64], |r| {
                Ok(SearchHistoryEntry {
                    id: r.get(0)?,
                    spec: json_col(r, 1)?,
                    ts_ms: r.get(2)?,
                    actor: r.get(3)?,
                    results: r.get(4)?,
                    uses: r.get(5)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// Forget past searches: these, or all of them. Audited as
    /// `search.history.clear` with the count.
    pub fn clear_search_history(&mut self, actor: &Origin, ids: &[i64]) -> Result<usize, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let cond = if ids.is_empty() {
            "1".to_string()
        } else {
            let ids: Vec<String> = ids.iter().map(i64::to_string).collect();
            format!("id IN ({})", ids.join(","))
        };
        let n = tx
            .execute(&format!("DELETE FROM search_history WHERE {cond}"), [])
            .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "search.history.clear",
            &json!({"cleared": n}),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        Ok(n)
    }

    pub fn saved_searches(&self) -> Result<Vec<SavedSearch>, Error> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {SAVED_COLS} FROM saved_searches ORDER BY lower(name)"
            ))
            .map_err(db_err)?;
        let rows = stmt.query_map([], saved).map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    pub fn saved_search(&self, id: i64) -> Result<SavedSearch, Error> {
        self.conn
            .query_row(
                &format!("SELECT {SAVED_COLS} FROM saved_searches WHERE id = ?1"),
                [id],
                saved,
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| no_saved(id))
    }

    /// Create a saved search, or change the one with `id`. `marks` is where
    /// its alerts start from (what is stored already never alerts); it is
    /// kept as it was unless the search or its watching changed. Audited as
    /// `search.save`.
    pub fn save_search(
        &mut self,
        actor: &Origin,
        id: Option<i64>,
        name: &str,
        spec: &Value,
        alert: bool,
        marks: &SearchMarks,
    ) -> Result<SavedSearch, Error> {
        let name = name.trim();
        if name.is_empty() || name.len() > SAVED_NAME_MAX || name.chars().any(char::is_control) {
            return Err(Error::invalid(format!(
                "a saved search needs a name of at most {SAVED_NAME_MAX} bytes, on one line"
            )));
        }
        let now = now_ms();
        let tx = self.conn.transaction().map_err(db_err)?;
        let taken: Option<i64> = tx
            .query_row(
                "SELECT id FROM saved_searches WHERE name = ?1",
                [name],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        if taken.is_some() && taken != id {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("there is already a saved search named {name:?}"),
            ));
        }
        let text = spec.to_string();
        let marks = serde_json::to_string(marks).map_err(|e| Error::internal(e.to_string()))?;
        let id = match id {
            Some(id) => {
                let n = tx
                    .execute(
                        "UPDATE saved_searches SET name = ?2, updated_ms = ?5, error = NULL,
                            marks = CASE WHEN spec <> ?3 OR alert <> ?4 THEN ?6 ELSE marks END,
                            spec = ?3, alert = ?4
                         WHERE id = ?1",
                        params![id, name, text, alert, now, marks],
                    )
                    .map_err(db_err)?;
                if n == 0 {
                    return Err(no_saved(id));
                }
                id
            }
            None => {
                let n: i64 = tx
                    .query_row("SELECT COUNT(*) FROM saved_searches", [], |r| r.get(0))
                    .map_err(db_err)?;
                if n >= SAVED_MAX {
                    return Err(Error::invalid(format!(
                        "a project holds at most {SAVED_MAX} saved searches"
                    )));
                }
                tx.execute(
                    "INSERT INTO saved_searches (name, spec, alert, created_ms, created_by,
                        updated_ms, marks) VALUES (?1, ?2, ?3, ?4, ?5, ?4, ?6)",
                    params![name, text, alert, now, actor.to_string(), marks],
                )
                .map_err(db_err)?;
                tx.last_insert_rowid()
            }
        };
        append_audit_tx(
            &tx,
            actor,
            "search.save",
            &json!({"id": id, "name": name, "search": spec, "alert": alert}),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        self.saved_search(id)
    }

    /// Delete a saved search with its alerts. Audited as `search.delete`.
    pub fn delete_saved_search(&mut self, actor: &Origin, id: i64) -> Result<(), Error> {
        let s = self.saved_search(id)?;
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute("DELETE FROM search_alerts WHERE search_id = ?1", [id])
            .map_err(db_err)?;
        tx.execute("DELETE FROM saved_searches WHERE id = ?1", [id])
            .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "search.delete",
            &json!({"id": id, "name": s.name}),
            "ok",
        )?;
        tx.commit().map_err(db_err)
    }

    /// Record what a saved search found among new things, and how far it
    /// looked, unless the search was changed since `seen` was read. `items`
    /// are (key, item, how often). Returns how many alerts are new. Not
    /// audited: derived from what was searched.
    pub fn record_search_alerts(
        &mut self,
        seen: &SavedSearch,
        items: &[(String, Value, u64)],
        marks: &SearchMarks,
        error: Option<&str>,
    ) -> Result<u64, Error> {
        let now = now_ms();
        let tx = self.conn.transaction().map_err(db_err)?;
        let marks = serde_json::to_string(marks).map_err(|e| Error::internal(e.to_string()))?;
        let n = tx
            .execute(
                "UPDATE saved_searches SET marks = ?2, checked_ms = ?3, error = ?4
                 WHERE id = ?1 AND spec = ?5 AND alert = 1",
                params![seen.id, marks, now, error, seen.spec.to_string()],
            )
            .map_err(db_err)?;
        if n == 0 {
            return Ok(0);
        }
        let mut new = 0;
        for (key, item, count) in items {
            let known = tx
                .execute(
                    "UPDATE search_alerts SET last_ms = ?3, count = count + ?4
                     WHERE search_id = ?1 AND key = ?2",
                    params![seen.id, key, now, *count as i64],
                )
                .map_err(db_err)?;
            if known > 0 {
                continue;
            }
            tx.execute(
                "INSERT INTO search_alerts (search_id, key, item, first_ms, last_ms, count)
                 VALUES (?1, ?2, ?3, ?4, ?4, ?5)",
                params![seen.id, key, item.to_string(), now, *count as i64],
            )
            .map_err(db_err)?;
            new += 1;
        }
        if new > 0 {
            tx.execute(
                "DELETE FROM search_alerts WHERE search_id = ?1 AND id NOT IN
                    (SELECT id FROM search_alerts WHERE search_id = ?1
                     ORDER BY seen, id DESC LIMIT ?2)",
                params![seen.id, ALERTS_MAX],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(new)
    }

    /// Alerts, newest first.
    pub fn search_alerts(
        &self,
        which: &AlertSelection,
        unseen_only: bool,
        limit: usize,
    ) -> Result<Vec<SearchAlert>, Error> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT a.id, a.search_id, s.name, a.item, a.first_ms, a.last_ms, a.count, a.seen
                 FROM (SELECT * FROM search_alerts WHERE {}{}) a
                 JOIN saved_searches s ON s.id = a.search_id ORDER BY a.id DESC LIMIT ?1",
                which.sql(),
                if unseen_only { " AND seen = 0" } else { "" }
            ))
            .map_err(db_err)?;
        let rows = stmt
            .query_map([limit as i64], |r| {
                Ok(SearchAlert {
                    id: r.get(0)?,
                    search_id: r.get(1)?,
                    search: r.get(2)?,
                    item: json_col(r, 3)?,
                    first_ms: r.get(4)?,
                    last_ms: r.get(5)?,
                    count: r.get(6)?,
                    seen: r.get(7)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// Mark alerts as seen. Returns how many changed. Not audited.
    pub fn see_search_alerts(&mut self, which: &AlertSelection) -> Result<usize, Error> {
        self.conn
            .execute(
                &format!(
                    "UPDATE search_alerts SET seen = 1 WHERE seen = 0 AND {}",
                    which.sql()
                ),
                [],
            )
            .map_err(db_err)
    }

    /// Delete alerts. Audited as `search.alerts.clear` with the count.
    pub fn clear_search_alerts(
        &mut self,
        actor: &Origin,
        which: &AlertSelection,
    ) -> Result<usize, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let n = tx
            .execute(
                &format!("DELETE FROM search_alerts WHERE {}", which.sql()),
                [],
            )
            .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "search.alerts.clear",
            &json!({"search_id": which.search_id, "cleared": n}),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> Origin {
        Origin::User("t".into())
    }

    #[test]
    fn json_is_searched_as_its_values() {
        assert_eq!(
            flatten_json(r#"{"a":{"b":["x\"y",2]},"c":null,"d":true}"#),
            "a.b[0]: x\"y\na.b[1]: 2\nd: true\n"
        );
        assert_eq!(flatten_json("\"plain\""), "plain\n");
        assert_eq!(flatten_json("not json"), "not json");
    }

    #[test]
    fn every_group_reads_on_an_empty_and_a_filled_project() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let r = s.flow_reader().unwrap();
        for g in SearchGroup::ALL {
            assert_eq!(r.search_max(g).unwrap(), 0, "{g:?}");
            assert_eq!(r.search_count(g).unwrap(), 0, "{g:?}");
            assert!(r.search_docs(g, Span::newest(10)).unwrap().is_empty());
        }
        for n in ["one", "two", "three"] {
            s.save_workflow(&me(), n, &json!({"name": n, "steps": [{"code": "a\nb"}]}))
                .unwrap();
        }
        let w = SearchGroup::Workflows;
        let all = r.search_docs(w, Span::newest(2)).unwrap();
        assert_eq!(
            all.iter().map(|d| d.title.as_str()).collect::<Vec<_>>(),
            ["three", "two"]
        );
        let rest = r
            .search_docs(
                w,
                Span {
                    before: all[1].at,
                    ..Span::newest(2)
                },
            )
            .unwrap();
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].fields[1].0, "definition");
        assert_eq!(rest[0].fields[1].1, b"name: one\nsteps[0].code: a\nb\n");
        // Oldest first, past a mark: how alerts read.
        let new = r
            .search_docs(
                w,
                Span {
                    after: rest[0].at,
                    newest_first: false,
                    ..Span::newest(10)
                },
            )
            .unwrap();
        assert_eq!(
            new.iter().map(|d| d.title.as_str()).collect::<Vec<_>>(),
            ["two", "three"]
        );
    }

    #[test]
    fn history_keeps_one_row_per_search_and_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let a = s.record_search(&me(), &json!({"text": "a"}), "a").unwrap();
        s.finish_search(a, 7).unwrap();
        assert_eq!(s.search_history(10).unwrap()[0].results, Some(7));
        assert_eq!(
            s.record_search(&me(), &json!({"text": "a"}), "a").unwrap(),
            a
        );
        let h = s.search_history(10).unwrap();
        assert_eq!((h.len(), h[0].uses, h[0].results), (1, 2, None));
        for i in 0..HISTORY_MAX + 5 {
            s.record_search(&me(), &json!({"text": i}), "x").unwrap();
        }
        assert_eq!(s.search_history(1000).unwrap().len(), HISTORY_MAX as usize);
        assert_eq!(
            s.clear_search_history(&me(), &[]).unwrap(),
            HISTORY_MAX as usize
        );
        assert_eq!(
            s.audit_entries(10).unwrap().last().unwrap().action,
            "search.history.clear"
        );
    }

    #[test]
    fn saved_searches_and_their_alerts() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let marks = SearchMarks::from([("flows".to_string(), 5)]);
        let spec = json!({"text": "secret"});
        let a = s
            .save_search(&me(), None, " Secrets ", &spec, true, &marks)
            .unwrap();
        assert_eq!((a.name.as_str(), a.alert), ("Secrets", true));
        assert_eq!(a.marks, marks);
        assert_eq!(
            s.save_search(&me(), None, "Secrets", &spec, false, &marks)
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
        assert!(
            s.save_search(&me(), None, "  ", &spec, false, &marks)
                .is_err()
        );

        let item = |t: &str| (format!("k:{t}"), json!({"title": t}), 1);
        let on = SearchMarks::from([("flows".to_string(), 9)]);
        assert_eq!(
            s.record_search_alerts(&a, &[item("x"), item("y")], &on, None)
                .unwrap(),
            2
        );
        // The same thing again is counted, not repeated.
        assert_eq!(
            s.record_search_alerts(&a, &[item("x")], &on, None).unwrap(),
            0
        );
        let list = s.search_alerts(&Default::default(), true, 10).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!((list[1].count, list[1].search.as_str()), (2, "Secrets"));
        let one = AlertSelection {
            ids: vec![list[0].id],
            search_id: None,
        };
        assert_eq!(s.see_search_alerts(&one).unwrap(), 1);
        let now = s.saved_search(a.id).unwrap();
        assert_eq!((now.alerts, now.unseen), (2, 1));
        assert_eq!(now.marks, on);

        // Renaming keeps the place; another text starts from the marks given.
        let fresh = SearchMarks::from([("flows".to_string(), 20)]);
        let b = s
            .save_search(&me(), Some(a.id), "Renamed", &spec, true, &fresh)
            .unwrap();
        assert_eq!(b.marks, on);
        let c = s
            .save_search(
                &me(),
                Some(a.id),
                "Renamed",
                &json!({"text": "other"}),
                true,
                &fresh,
            )
            .unwrap();
        assert_eq!(c.marks, fresh);
        // A run of the search as it was is dropped.
        assert_eq!(
            s.record_search_alerts(&a, &[item("z")], &on, None).unwrap(),
            0
        );
        assert_eq!(s.saved_search(a.id).unwrap().marks, fresh);

        s.delete_saved_search(&me(), a.id).unwrap();
        assert!(
            s.search_alerts(&Default::default(), false, 10)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            s.delete_saved_search(&me(), a.id).unwrap_err().code,
            ErrorCode::NotFound
        );
    }
}
