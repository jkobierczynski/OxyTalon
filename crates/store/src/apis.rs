//! Stored API models (migration 29, API workbench A2): the normalised
//! description an import produced (`oxytalon_apimodel::Api`, kept as JSON)
//! and one row per operation, so coverage questions can be asked in SQL.
//! An operation that the import turned into a request names that seed flow.
//! Creating and deleting a model are audited (`api.create`, `api.delete`).

use std::collections::HashSet;

use oxytalon_model::{Error, ErrorCode, NewFlow, Origin};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::imports::{ImportSummary, NewImport};
use crate::{Store, append_audit_tx, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE apis (
    id          INTEGER PRIMARY KEY,
    import_id   INTEGER REFERENCES imports (id),
    created_ms  INTEGER NOT NULL,
    created_by  TEXT NOT NULL,
    kind        TEXT NOT NULL,
    title       TEXT NOT NULL,
    version     TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    model_json  TEXT NOT NULL
);
CREATE TABLE api_operations (
    api_id        INTEGER NOT NULL REFERENCES apis (id),
    seq           INTEGER NOT NULL,
    key           TEXT NOT NULL,
    method        TEXT NOT NULL,
    template      TEXT NOT NULL,
    operation_id  TEXT,
    safe          INTEGER NOT NULL,
    deprecated    INTEGER NOT NULL,
    auth          TEXT NOT NULL,
    tags_json     TEXT NOT NULL,
    seed_flow_id  INTEGER REFERENCES flows (id),
    PRIMARY KEY (api_id, seq),
    UNIQUE (api_id, key)
);
CREATE INDEX api_operations_seed ON api_operations (seed_flow_id);
"#;

/// Migration 30 (API workbench A3): which flows called which operation of
/// a stored model (`kind` `operation`), called a documented path with an
/// undocumented method (`method`), or reached the API's hosts on no
/// documented path (`unmatched`, `route` the inferred route). Derived from
/// flows, so not audited; rebuilt by a passive rescan or a rematch.
pub(crate) const HITS_MIGRATION: &str = r#"
CREATE TABLE api_hits (
    api_id            INTEGER NOT NULL REFERENCES apis (id),
    flow_id           INTEGER NOT NULL REFERENCES flows (id),
    op_seq            INTEGER,
    kind              TEXT NOT NULL,
    route             TEXT NOT NULL,
    params_json       TEXT NOT NULL,
    conformance_json  TEXT,
    PRIMARY KEY (api_id, flow_id)
);
CREATE INDEX api_hits_op ON api_hits (api_id, op_seq);
CREATE INDEX api_hits_route ON api_hits (api_id, kind, route);
"#;

/// Migration 32: a flow may call several operations of one model (a
/// GraphQL request selects several root fields, or batches requests), so
/// `api_hits` is keyed by model, flow and route.
pub const MULTI_HITS_MIGRATION: &str = r#"
CREATE TABLE api_hits_new (
    api_id            INTEGER NOT NULL REFERENCES apis (id),
    flow_id           INTEGER NOT NULL REFERENCES flows (id),
    op_seq            INTEGER,
    kind              TEXT NOT NULL,
    route             TEXT NOT NULL,
    params_json       TEXT NOT NULL,
    conformance_json  TEXT,
    PRIMARY KEY (api_id, flow_id, route)
);
INSERT INTO api_hits_new
    SELECT api_id, flow_id, op_seq, kind, route, params_json, conformance_json FROM api_hits;
DROP TABLE api_hits;
ALTER TABLE api_hits_new RENAME TO api_hits;
CREATE INDEX api_hits_op ON api_hits (api_id, op_seq);
CREATE INDEX api_hits_route ON api_hits (api_id, kind, route);
CREATE INDEX api_hits_flow ON api_hits (flow_id);
"#;

/// Most rows `api_hits` keeps; past it the oldest flows' rows go.
pub const API_HITS_MAX: i64 = 1_000_000;

/// One flow's link to a stored model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewApiHit {
    pub api_id: i64,
    /// The operation's index in the model (`operation` only).
    pub op_seq: Option<i64>,
    /// `operation`, `method` or `unmatched`.
    pub kind: &'static str,
    /// The operation key, or `METHOD /inferred/{id}` otherwise.
    pub route: String,
    /// Documented parameters the request carried (`query:limit`).
    pub params: Vec<String>,
    /// `oxytalon_apimodel::observe::Conformance` as JSON, when not clean.
    pub conformance: Option<String>,
}

/// Hits of one operation, grouped by what they share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiHitGroup {
    pub op_seq: i64,
    pub status: Option<u16>,
    /// What sent them (`proxy`, `replay`, `active`, ...; `other` when
    /// untagged).
    pub component: String,
    pub identity: Option<String>,
    pub params: Vec<String>,
    pub conformance: Option<String>,
    pub count: u64,
    pub last_ms: i64,
    pub last_flow: i64,
}

/// One flow's link to a stored model, as recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiFlowHit {
    pub api_id: i64,
    pub op_seq: Option<i64>,
    /// `operation`, `method` or `unmatched`.
    pub kind: String,
    pub route: String,
    pub params: Vec<String>,
    pub conformance: Option<String>,
}

/// Requests to an API's hosts that matched no operation, by method and
/// inferred route and what sent them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiUnmatched {
    pub method: String,
    pub route: String,
    /// `method` (a documented path, another method) or `unmatched`.
    pub kind: String,
    pub source: String,
    pub count: u64,
    pub first_flow: i64,
    pub last_flow: i64,
    pub first_ms: i64,
    pub last_ms: i64,
    /// The status of the newest one.
    pub last_status: Option<u16>,
}

/// A model to store with an import.
#[derive(Debug, Clone)]
pub struct NewApi {
    /// `openapi`, `swagger`, ...
    pub kind: String,
    pub title: String,
    pub version: String,
    /// SHA-256 (hex) of the file the model came from.
    pub sha256: String,
    /// The model (`oxytalon_apimodel::Api`) as JSON.
    pub model_json: String,
    pub operations: Vec<NewApiOperation>,
}

/// One operation of a model.
#[derive(Debug, Clone)]
pub struct NewApiOperation {
    /// `GET /pets/{petId}`.
    pub key: String,
    pub method: String,
    /// The path template below the base path.
    pub template: String,
    pub operation_id: Option<String>,
    pub safe: bool,
    pub deprecated: bool,
    /// `required`, `public` or `unspecified`.
    pub auth: String,
    pub tags: Vec<String>,
    /// The index, in the import's flows, of the request built for it.
    pub seed: Option<usize>,
}

/// A stored model, as listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiSummary {
    pub id: i64,
    pub import_id: Option<i64>,
    pub created_ms: i64,
    pub created_by: String,
    pub kind: String,
    pub title: String,
    pub version: String,
    pub sha256: String,
    pub operations: u64,
    /// Operations with a seed flow (a request the import built).
    pub seeded: u64,
}

/// One stored operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiOperationRow {
    pub key: String,
    pub method: String,
    pub template: String,
    pub operation_id: Option<String>,
    pub safe: bool,
    pub deprecated: bool,
    pub auth: String,
    pub tags: Vec<String>,
    pub seed_flow_id: Option<i64>,
}

const SUMMARY: &str = "SELECT a.id, a.import_id, a.created_ms, a.created_by, a.kind, a.title,
       a.version, a.sha256,
       (SELECT count(*) FROM api_operations o WHERE o.api_id = a.id),
       (SELECT count(*) FROM api_operations o WHERE o.api_id = a.id
          AND o.seed_flow_id IS NOT NULL)
  FROM apis a";

fn summary(r: &rusqlite::Row<'_>) -> rusqlite::Result<ApiSummary> {
    Ok(ApiSummary {
        id: r.get(0)?,
        import_id: r.get(1)?,
        created_ms: r.get(2)?,
        created_by: r.get(3)?,
        kind: r.get(4)?,
        title: r.get(5)?,
        version: r.get(6)?,
        sha256: r.get(7)?,
        operations: r.get::<_, i64>(8)? as u64,
        seeded: r.get::<_, i64>(9)? as u64,
    })
}

fn not_found(id: i64) -> Error {
    Error::new(ErrorCode::NotFound, format!("no API {id}"))
}

impl Store {
    /// Store an import and, when it has one, its API model, in one
    /// transaction (audited `import.create`, then `api.create`).
    pub fn record_import_with_api(
        &mut self,
        actor: &Origin,
        import: &NewImport,
        flows: &[(NewFlow, String)],
        api: Option<&NewApi>,
    ) -> Result<(ImportSummary, Option<ApiSummary>), Error> {
        let mut ids = Vec::with_capacity(flows.len());
        for (flow, _) in flows {
            ids.push(self.insert_flow(flow)?);
        }
        let tx = self.conn.transaction().map_err(db_err)?;
        let import_id = crate::imports::insert_import(&tx, actor, import, flows, &ids)?;
        let api_id = match api {
            Some(api) => {
                // Resolve each operation's seed index to a stored flow id.
                let seeds: Vec<Option<i64>> = api
                    .operations
                    .iter()
                    .map(|op| op.seed.and_then(|i| ids.get(i)).map(|f| f.0))
                    .collect();
                Some(insert_api(&tx, actor, Some(import_id), api, &seeds)?)
            }
            None => None,
        };
        tx.commit().map_err(db_err)?;
        let summary = self.import(import_id)?.summary;
        let api = api_id.map(|id| self.api_summary(id)).transpose()?;
        Ok((summary, api))
    }

    /// Store a model built from captured traffic (no import), with a seed
    /// flow id per operation. Audited `api.create`.
    pub fn record_inferred_api(
        &mut self,
        actor: &Origin,
        api: &NewApi,
        seeds: &[Option<i64>],
    ) -> Result<ApiSummary, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let id = insert_api(&tx, actor, None, api, seeds)?;
        tx.commit().map_err(db_err)?;
        self.api_summary(id)
    }

    /// All stored models, newest first.
    pub fn apis(&self) -> Result<Vec<ApiSummary>, Error> {
        let mut stmt = self
            .conn
            .prepare(&format!("{SUMMARY} ORDER BY a.id DESC"))
            .map_err(db_err)?;
        let rows = stmt.query_map([], summary).map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// One stored model's summary.
    pub fn api_summary(&self, id: i64) -> Result<ApiSummary, Error> {
        self.conn
            .query_row(&format!("{SUMMARY} WHERE a.id = ?1"), [id], summary)
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| not_found(id))
    }

    /// A stored model as JSON.
    pub fn api_model_json(&self, id: i64) -> Result<String, Error> {
        self.conn
            .query_row("SELECT model_json FROM apis WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| not_found(id))
    }

    /// A stored model's operations, in the model's order.
    pub fn api_operations(&self, id: i64) -> Result<Vec<ApiOperationRow>, Error> {
        self.api_summary(id)?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT key, method, template, operation_id, safe, deprecated, auth, tags_json,
                        seed_flow_id
                   FROM api_operations WHERE api_id = ?1 ORDER BY seq",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([id], |r| {
                let tags: String = r.get(7)?;
                Ok(ApiOperationRow {
                    key: r.get(0)?,
                    method: r.get(1)?,
                    template: r.get(2)?,
                    operation_id: r.get(3)?,
                    safe: r.get(4)?,
                    deprecated: r.get(5)?,
                    auth: r.get(6)?,
                    tags: serde_json::from_str(&tags).unwrap_or_default(),
                    seed_flow_id: r.get(8)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// Delete a stored model and its operations (audited `api.delete`).
    /// The import and its seed flows stay.
    pub fn delete_api(&mut self, actor: &Origin, id: i64) -> Result<ApiSummary, Error> {
        let gone = self.api_summary(id)?;
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute("DELETE FROM api_hits WHERE api_id = ?1", [id])
            .map_err(db_err)?;
        tx.execute("DELETE FROM api_operations WHERE api_id = ?1", [id])
            .map_err(db_err)?;
        tx.execute("DELETE FROM apis WHERE id = ?1", [id])
            .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "api.delete",
            &serde_json::json!({
                "id": id,
                "kind": gone.kind,
                "title": gone.title,
                "sha256": gone.sha256,
                "operations": gone.operations,
            }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        Ok(gone)
    }
}

/// The component a flow was sent by, for coverage.
const COMPONENT: &str =
    "COALESCE(f.component, CASE WHEN f.origin = 'proxy' THEN 'proxy' ELSE 'other' END)";

impl Store {
    /// Replace a flow's links to stored models.
    pub fn record_api_hits(&mut self, flow_id: i64, hits: &[NewApiHit]) -> Result<(), Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute("DELETE FROM api_hits WHERE flow_id = ?1", [flow_id])
            .map_err(db_err)?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT OR REPLACE INTO api_hits
                        (api_id, flow_id, op_seq, kind, route, params_json, conformance_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )
                .map_err(db_err)?;
            for h in hits {
                let params =
                    serde_json::to_string(&h.params).map_err(|e| Error::internal(e.to_string()))?;
                stmt.execute(params![
                    h.api_id,
                    flow_id,
                    h.op_seq,
                    h.kind,
                    h.route,
                    params,
                    h.conformance
                ])
                .map_err(db_err)?;
            }
        }
        // Bounded: now and then, the oldest flows' rows go.
        if flow_id % 1024 == 0 {
            let n: i64 = tx
                .query_row("SELECT count(*) FROM api_hits", [], |r| r.get(0))
                .map_err(db_err)?;
            if n > API_HITS_MAX {
                tx.execute(
                    "DELETE FROM api_hits WHERE flow_id IN
                       (SELECT flow_id FROM api_hits ORDER BY flow_id LIMIT ?1)",
                    [n - API_HITS_MAX],
                )
                .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)
    }

    /// Forget every link of one model (before it is matched again).
    pub fn clear_api_hits(&mut self, api_id: i64) -> Result<u64, Error> {
        self.conn
            .execute("DELETE FROM api_hits WHERE api_id = ?1", [api_id])
            .map(|n| n as u64)
            .map_err(db_err)
    }
}

impl crate::FlowReader {
    /// The newest `limit` flows with a response to any of `hosts` (every
    /// host when empty), newest first.
    pub fn flow_ids_for_hosts(&self, hosts: &[String], limit: u32) -> Result<Vec<i64>, Error> {
        let mut sql = String::from("SELECT id FROM flows WHERE has_response = 1");
        if !hosts.is_empty() {
            let marks = vec!["?"; hosts.len()].join(", ");
            sql.push_str(&format!(" AND lower(host) IN ({marks})"));
        }
        sql.push_str(&format!(" ORDER BY id DESC LIMIT {limit}"));
        let mut stmt = self.conn.prepare(&sql).map_err(db_err)?;
        let lower: Vec<String> = hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
        let rows = stmt
            .query_map(rusqlite::params_from_iter(lower.iter()), |r| r.get(0))
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// The newest `limit` flows with a response to any of `servers` (every
    /// server when empty), newest first. A server is a host and, when
    /// given, a port: `("app", None)` takes every port of `app`,
    /// `("app", Some(8180))` only that one.
    pub fn flow_ids_for_servers(
        &self,
        servers: &[(String, Option<u16>)],
        limit: u32,
    ) -> Result<Vec<i64>, Error> {
        let mut sql = String::from("SELECT id FROM flows WHERE has_response = 1");
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if !servers.is_empty() {
            let mut ors = Vec::new();
            for (host, port) in servers {
                args.push(host.to_ascii_lowercase().into());
                match port {
                    Some(p) => {
                        args.push(i64::from(*p).into());
                        ors.push("(lower(host) = ? AND port = ?)");
                    }
                    None => ors.push("lower(host) = ?"),
                }
            }
            sql.push_str(&format!(" AND ({})", ors.join(" OR ")));
        }
        sql.push_str(&format!(" ORDER BY id DESC LIMIT {limit}"));
        let mut stmt = self.conn.prepare(&sql).map_err(db_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(args.iter()), |r| r.get(0))
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// The flows jobs of `kind` recorded as results: for content
    /// discovery (`discover`), its hits. A guess it judged absent has no
    /// result.
    pub fn job_result_flow_ids(&self, kind: &str) -> Result<HashSet<i64>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT r.flow_id FROM job_results r JOIN jobs j ON j.id = r.job_id
                  WHERE j.kind = ?1 AND r.flow_id IS NOT NULL",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([kind], |r| r.get::<_, i64>(0))
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// A model's operation hits, grouped (most per operation first).
    pub fn api_hit_groups(&self, api_id: i64) -> Result<Vec<ApiHitGroup>, Error> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT h.op_seq, f.status, {COMPONENT}, f.identity, h.params_json,
                        h.conformance_json, count(*), max(f.started_ms), max(f.id)
                   FROM api_hits h JOIN flows f ON f.id = h.flow_id
                  WHERE h.api_id = ?1 AND h.kind = 'operation'
                  GROUP BY 1, 2, 3, 4, 5, 6
                  ORDER BY 1, 7 DESC"
            ))
            .map_err(db_err)?;
        let rows = stmt
            .query_map([api_id], |r| {
                let params: String = r.get(4)?;
                Ok(ApiHitGroup {
                    op_seq: r.get(0)?,
                    status: r.get::<_, Option<i64>>(1)?.map(|s| s as u16),
                    component: r.get(2)?,
                    identity: r.get(3)?,
                    params: serde_json::from_str(&params).unwrap_or_default(),
                    conformance: r.get(5)?,
                    count: r.get::<_, i64>(6)? as u64,
                    last_ms: r.get(7)?,
                    last_flow: r.get(8)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// The newest successful (2xx) flow of each operation per identity,
    /// leaving out flows an access test sent: `(op_seq, identity, flow)`.
    /// What the authorization matrix replays as an identity's own request.
    pub fn api_identity_flows(&self, api_id: i64) -> Result<Vec<(i64, String, i64)>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT h.op_seq, f.identity, max(f.id)
                   FROM api_hits h JOIN flows f ON f.id = h.flow_id
                  WHERE h.api_id = ?1 AND h.kind = 'operation' AND h.op_seq IS NOT NULL
                    AND f.identity IS NOT NULL AND f.status BETWEEN 200 AND 299
                    AND COALESCE(f.component, '') <> 'access'
                  GROUP BY 1, 2
                  ORDER BY 1, 2",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([api_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// What one flow was matched to, per stored model (by model id).
    pub fn api_hits_for_flow(&self, flow_id: i64) -> Result<Vec<ApiFlowHit>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT api_id, op_seq, kind, route, params_json, conformance_json
                   FROM api_hits WHERE flow_id = ?1 ORDER BY api_id",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([flow_id], |r| {
                let params: String = r.get(4)?;
                Ok(ApiFlowHit {
                    api_id: r.get(0)?,
                    op_seq: r.get(1)?,
                    kind: r.get(2)?,
                    route: r.get(3)?,
                    params: serde_json::from_str(&params).unwrap_or_default(),
                    conformance: r.get(5)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// A model's unmatched requests, by method, route and source, most
    /// recent first; `limit` 0 means 1000.
    pub fn api_unmatched(&self, api_id: i64, limit: u32) -> Result<Vec<ApiUnmatched>, Error> {
        let limit = if limit == 0 { 1000 } else { limit.min(10_000) };
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT g.*, (SELECT status FROM flows WHERE id = g.last) FROM (
                   SELECT f.method, h.route, h.kind, {COMPONENT}, count(*), min(f.id),
                          max(f.id) AS last, min(f.started_ms), max(f.started_ms)
                     FROM api_hits h JOIN flows f ON f.id = h.flow_id
                    WHERE h.api_id = ?1 AND h.kind <> 'operation'
                    GROUP BY 1, 2, 3, 4) g
                  ORDER BY g.last DESC LIMIT ?2"
            ))
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![api_id, limit], |r| {
                Ok(ApiUnmatched {
                    method: r.get(0)?,
                    route: r.get(1)?,
                    kind: r.get(2)?,
                    source: r.get(3)?,
                    count: r.get::<_, i64>(4)? as u64,
                    first_flow: r.get(5)?,
                    last_flow: r.get(6)?,
                    first_ms: r.get(7)?,
                    last_ms: r.get(8)?,
                    last_status: r.get::<_, Option<i64>>(9)?.map(|s| s as u16),
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }
}

fn insert_api(
    tx: &rusqlite::Transaction<'_>,
    actor: &Origin,
    import_id: Option<i64>,
    api: &NewApi,
    seeds: &[Option<i64>],
) -> Result<i64, Error> {
    tx.execute(
        "INSERT INTO apis (import_id, created_ms, created_by, kind, title, version, sha256,
                           model_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            import_id,
            now_ms(),
            actor.to_string(),
            api.kind,
            api.title,
            api.version,
            api.sha256,
            api.model_json
        ],
    )
    .map_err(db_err)?;
    let id = tx.last_insert_rowid();
    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO api_operations (api_id, seq, key, method, template, operation_id,
                     safe, deprecated, auth, tags_json, seed_flow_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )
            .map_err(db_err)?;
        for (seq, op) in api.operations.iter().enumerate() {
            let tags =
                serde_json::to_string(&op.tags).map_err(|e| Error::internal(e.to_string()))?;
            let seed = seeds.get(seq).copied().flatten();
            stmt.execute(params![
                id,
                seq as i64,
                op.key,
                op.method,
                op.template,
                op.operation_id,
                op.safe,
                op.deprecated,
                op.auth,
                tags,
                seed
            ])
            .map_err(db_err)?;
        }
    }
    append_audit_tx(
        tx,
        actor,
        "api.create",
        &serde_json::json!({
            "id": id,
            "import": import_id,
            "kind": api.kind,
            "title": api.title,
            "sha256": api.sha256,
            "operations": api.operations.len(),
        }),
        "ok",
    )?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use oxytalon_model::{CapturedMessage, HttpVersion, Scheme};

    use super::*;

    fn seed(target: &str) -> NewFlow {
        NewFlow {
            origin: Origin::User("t".into()),
            scheme: Scheme::Https,
            host: "api.example.com".into(),
            port: 443,
            ip: None,
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: target.into(),
            request: CapturedMessage {
                head: format!("GET {target} HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
                    .into_bytes(),
                body: Vec::new(),
                body_truncated: false,
                trailers: Vec::new(),
            },
            response: None,
            status: None,
            started_ms: 1,
            ttfb_ms: None,
            duration_ms: None,
            tls: None,
            error: None,
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
        }
    }

    fn op(key: &str, seed: Option<usize>) -> NewApiOperation {
        let (method, template) = key.split_once(' ').unwrap();
        NewApiOperation {
            key: key.into(),
            method: method.into(),
            template: template.into(),
            operation_id: None,
            safe: method == "GET",
            deprecated: false,
            auth: "unspecified".into(),
            tags: vec!["pets".into()],
            seed,
        }
    }

    #[test]
    fn models_are_stored_with_their_seed_flows_and_audited() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let actor = Origin::User("t".into());
        let import = NewImport {
            kind: "openapi".into(),
            name: "pets.yaml".into(),
            title: Some("Pets 1".into()),
            skipped: Vec::new(),
        };
        let flows = vec![
            (seed("/pets"), "GET /pets".to_string()),
            (seed("/pets/1"), "getPet: GET /pets/{id}".to_string()),
        ];
        let api = NewApi {
            kind: "openapi".into(),
            title: "Pets".into(),
            version: "1".into(),
            sha256: "ab".repeat(32),
            model_json: "{}".into(),
            operations: vec![
                op("GET /pets", Some(0)),
                op("GET /pets/{id}", Some(1)),
                op("DELETE /pets/{id}", None),
            ],
        };
        let (imp, sum) = s
            .record_import_with_api(&actor, &import, &flows, Some(&api))
            .unwrap();
        let sum = sum.unwrap();
        assert_eq!(sum.import_id, Some(imp.id));
        assert_eq!((sum.operations, sum.seeded), (3, 2));
        let d = s.import(imp.id).unwrap();
        let ops = s.api_operations(sum.id).unwrap();
        assert_eq!(ops[1].key, "GET /pets/{id}");
        assert_eq!(ops[1].seed_flow_id, Some(d.operations[1].flow_id));
        assert_eq!(ops[2].seed_flow_id, None);
        assert_eq!(ops[0].tags, vec!["pets".to_string()]);
        assert_eq!(s.apis().unwrap(), vec![sum.clone()]);
        assert_eq!(s.api_model_json(sum.id).unwrap(), "{}");

        // Without a model, only the import.
        let (_, none) = s
            .record_import_with_api(&actor, &import, &flows[..1], None)
            .unwrap();
        assert!(none.is_none());
        assert_eq!(s.apis().unwrap().len(), 1);

        s.delete_api(&actor, sum.id).unwrap();
        assert!(s.apis().unwrap().is_empty());
        assert_eq!(
            s.api_operations(sum.id).unwrap_err().code,
            ErrorCode::NotFound
        );
        assert_eq!(
            s.delete_api(&actor, sum.id).unwrap_err().code,
            ErrorCode::NotFound
        );
        // The import and its flows stay.
        assert_eq!(s.import(imp.id).unwrap().operations.len(), 2);

        let audit = s.audit_entries(20).unwrap();
        for action in ["import.create", "api.create", "api.delete"] {
            assert!(audit.iter().any(|a| a.action == action), "{action}");
        }
        s.verify_audit().unwrap();
    }

    #[test]
    fn identity_flows_pick_the_newest_success_per_identity_and_leave_out_access() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let actor = Origin::User("t".into());
        let import = NewImport {
            kind: "openapi".into(),
            name: "pets.yaml".into(),
            title: None,
            skipped: Vec::new(),
        };
        let api = NewApi {
            kind: "openapi".into(),
            title: "Pets".into(),
            version: "1".into(),
            sha256: "ab".repeat(32),
            model_json: "{}".into(),
            operations: vec![op("GET /pets", None)],
        };
        let (_, sum) = s
            .record_import_with_api(&actor, &import, &[], Some(&api))
            .unwrap();
        let api_id = sum.unwrap().id;
        let mut make = |status: u16, identity: Option<&str>, component: &str| -> i64 {
            let mut f = seed("/pets");
            f.status = Some(status);
            let id = s.insert_flow(&f).unwrap().0;
            s.tag_flow(
                id,
                &crate::FlowSource {
                    component: component.into(),
                    job_id: None,
                    identity: identity.map(str::to_string),
                    test: None,
                    person: None,
                },
            )
            .unwrap();
            s.record_api_hits(
                id,
                &[NewApiHit {
                    api_id,
                    op_seq: Some(0),
                    kind: "operation",
                    route: "GET /pets".into(),
                    params: Vec::new(),
                    conformance: None,
                }],
            )
            .unwrap();
            id
        };
        let a1 = make(200, Some("alice"), "proxy");
        let a2 = make(200, Some("alice"), "proxy");
        let _a_err = make(500, Some("alice"), "proxy");
        let _a_access = make(200, Some("alice"), "access");
        let _b_err = make(401, Some("bob"), "proxy");
        let b = make(204, Some("bob"), "replay");
        let _anon = make(200, None, "proxy");
        let flows = s.flow_reader().unwrap().api_identity_flows(api_id).unwrap();
        assert_eq!(
            flows,
            vec![(0, "alice".to_string(), a2), (0, "bob".to_string(), b),],
            "a1={a1}"
        );
    }

    #[test]
    fn hits_group_by_operation_and_unmatched_by_route() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let actor = Origin::User("t".into());
        let import = NewImport {
            kind: "openapi".into(),
            name: "pets.yaml".into(),
            title: None,
            skipped: Vec::new(),
        };
        let api = NewApi {
            kind: "openapi".into(),
            title: "Pets".into(),
            version: "1".into(),
            sha256: "ab".repeat(32),
            model_json: "{}".into(),
            operations: vec![op("GET /pets", None), op("GET /pets/{id}", None)],
        };
        let (_, sum) = s
            .record_import_with_api(&actor, &import, &[], Some(&api))
            .unwrap();
        let api_id = sum.unwrap().id;
        let mut flow = |target: &str, status: u16, proxy: bool| {
            let mut f = seed(target);
            f.status = Some(status);
            if proxy {
                f.origin = Origin::Proxy;
            }
            s.insert_flow(&f).unwrap().0
        };
        let a = flow("/pets/1", 200, true);
        let b = flow("/pets/2", 200, true);
        let c = flow("/pets/3", 404, false);
        let d = flow("/admin/9/export", 200, true);
        let e = flow("/admin/7/export", 403, true);
        let hit = |seq: i64, conformance: Option<&str>| NewApiHit {
            api_id,
            op_seq: Some(seq),
            kind: "operation",
            route: "GET /pets/{id}".into(),
            params: vec!["path:id".into()],
            conformance: conformance.map(str::to_string),
        };
        let miss = NewApiHit {
            api_id,
            op_seq: None,
            kind: "unmatched",
            route: "/admin/{id}/export".into(),
            params: Vec::new(),
            conformance: None,
        };
        s.record_api_hits(a, &[hit(1, None)]).unwrap();
        s.record_api_hits(b, &[hit(1, None)]).unwrap();
        // Recording a flow again replaces its row.
        s.record_api_hits(b, &[hit(1, None)]).unwrap();
        s.record_api_hits(c, &[hit(1, Some(r#"{"undocumented_status":true}"#))])
            .unwrap();
        s.record_api_hits(d, std::slice::from_ref(&miss)).unwrap();
        s.record_api_hits(e, std::slice::from_ref(&miss)).unwrap();
        s.tag_flow(
            c,
            &crate::FlowSource {
                component: "active".into(),
                job_id: None,
                identity: Some("alice".into()),
                test: None,
                person: None,
            },
        )
        .unwrap();

        let r = s.flow_reader().unwrap();
        let groups = r.api_hit_groups(api_id).unwrap();
        assert_eq!(groups.len(), 2, "{groups:?}");
        let proxied = groups.iter().find(|g| g.component == "proxy").unwrap();
        assert_eq!(
            (proxied.count, proxied.status, proxied.last_flow),
            (2, Some(200), b)
        );
        let active = groups.iter().find(|g| g.component == "active").unwrap();
        assert_eq!(active.identity.as_deref(), Some("alice"));
        assert!(active.conformance.is_some());
        let un = r.api_unmatched(api_id, 0).unwrap();
        assert_eq!(un.len(), 1);
        assert_eq!(
            (
                un[0].count,
                un[0].first_flow,
                un[0].last_flow,
                un[0].last_status
            ),
            (2, d, e, Some(403))
        );
        assert_eq!(un[0].source, "proxy");
        let one = r.api_hits_for_flow(c).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(
            (one[0].api_id, one[0].op_seq, one[0].kind.as_str()),
            (api_id, Some(1), "operation")
        );
        assert_eq!(one[0].params, vec!["path:id".to_string()]);
        assert!(one[0].conformance.is_some());
        assert_eq!(r.api_hits_for_flow(d).unwrap()[0].kind, "unmatched");

        assert_eq!(s.clear_api_hits(api_id).unwrap(), 5);
        s.record_api_hits(a, &[hit(1, None)]).unwrap();
        s.delete_api(&actor, api_id).unwrap();
        assert!(r.api_hit_groups(api_id).unwrap().is_empty());
    }
}
