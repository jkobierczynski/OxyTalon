//! Stored API models (migration 29, API workbench A2): the normalised
//! description an import produced (`oxytalon_apimodel::Api`, kept as JSON)
//! and one row per operation, so coverage questions can be asked in SQL.
//! An operation that the import turned into a request names that seed flow.
//! Creating and deleting a model are audited (`api.create`, `api.delete`).

use oxytalon_model::{Error, ErrorCode, FlowId, NewFlow, Origin};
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
            Some(api) => Some(insert_api(&tx, actor, Some(import_id), api, &ids)?),
            None => None,
        };
        tx.commit().map_err(db_err)?;
        let summary = self.import(import_id)?.summary;
        let api = api_id.map(|id| self.api_summary(id)).transpose()?;
        Ok((summary, api))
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

fn insert_api(
    tx: &rusqlite::Transaction<'_>,
    actor: &Origin,
    import_id: Option<i64>,
    api: &NewApi,
    flow_ids: &[FlowId],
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
            let seed = op.seed.and_then(|i| flow_ids.get(i)).map(|f| f.0);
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
}
