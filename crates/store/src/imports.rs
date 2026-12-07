//! API imports (migration 16): an OpenAPI, Swagger or HAR file recorded as
//! flows ("seed flows"), with the operation each flow came from and what
//! was left out. Recording an import is audited.

use oxytalon_model::{Error, ErrorCode, FlowId, NewFlow, Origin};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::{Store, append_audit_tx, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE imports (
    id            INTEGER PRIMARY KEY,
    created_ms    INTEGER NOT NULL,
    created_by    TEXT NOT NULL,
    kind          TEXT NOT NULL,
    name          TEXT NOT NULL,
    title         TEXT,
    skipped_json  TEXT NOT NULL
);
CREATE TABLE import_flows (
    import_id  INTEGER NOT NULL REFERENCES imports (id),
    seq        INTEGER NOT NULL,
    flow_id    INTEGER NOT NULL REFERENCES flows (id),
    operation  TEXT NOT NULL,
    PRIMARY KEY (import_id, seq)
);
CREATE INDEX import_flows_flow ON import_flows (flow_id);
"#;

/// What an import was, before it is stored.
#[derive(Debug, Clone)]
pub struct NewImport {
    /// `openapi`, `swagger` or `har`.
    pub kind: String,
    /// Usually the file name.
    pub name: String,
    /// The API's title and version, or the HAR creator.
    pub title: Option<String>,
    pub skipped: Vec<ImportSkipped>,
}

/// An operation or entry left out of an import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSkipped {
    pub label: String,
    pub reason: String,
}

/// A stored import, as listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportSummary {
    pub id: i64,
    pub created_ms: i64,
    pub created_by: String,
    pub kind: String,
    pub name: String,
    pub title: Option<String>,
    /// Requests recorded.
    pub operations: u64,
    /// Operations or entries left out.
    pub skipped: u64,
}

/// One recorded request of an import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportedOperation {
    pub flow_id: i64,
    /// What it came from: `getPet: GET /pets/{petId}`, or a HAR entry.
    pub operation: String,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub target: String,
    /// Set for HAR entries recorded with their response.
    pub status: Option<u16>,
}

/// A stored import with its requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportDetail {
    pub summary: ImportSummary,
    pub operations: Vec<ImportedOperation>,
    pub skipped: Vec<ImportSkipped>,
}

const SUMMARY: &str =
    "SELECT i.id, i.created_ms, i.created_by, i.kind, i.name, i.title, i.skipped_json,
       (SELECT count(*) FROM import_flows f WHERE f.import_id = i.id)
  FROM imports i";

fn summary(r: &rusqlite::Row<'_>) -> rusqlite::Result<(ImportSummary, String)> {
    let skipped_json: String = r.get(6)?;
    let skipped = serde_json::from_str::<Vec<ImportSkipped>>(&skipped_json)
        .map(|v| v.len() as u64)
        .unwrap_or(0);
    Ok((
        ImportSummary {
            id: r.get(0)?,
            created_ms: r.get(1)?,
            created_by: r.get(2)?,
            kind: r.get(3)?,
            name: r.get(4)?,
            title: r.get(5)?,
            operations: r.get::<_, i64>(7)? as u64,
            skipped,
        },
        skipped_json,
    ))
}

impl Store {
    /// Store an import: each flow with the operation it came from, in order.
    pub fn record_import(
        &mut self,
        actor: &Origin,
        import: &NewImport,
        flows: &[(NewFlow, String)],
    ) -> Result<ImportSummary, Error> {
        let mut ids = Vec::with_capacity(flows.len());
        for (flow, _) in flows {
            ids.push(self.insert_flow(flow)?);
        }
        let skipped =
            serde_json::to_string(&import.skipped).map_err(|e| Error::internal(e.to_string()))?;
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            "INSERT INTO imports (created_ms, created_by, kind, name, title, skipped_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                now_ms(),
                actor.to_string(),
                import.kind,
                import.name,
                import.title,
                skipped
            ],
        )
        .map_err(db_err)?;
        let id = tx.last_insert_rowid();
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO import_flows (import_id, seq, flow_id, operation)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(db_err)?;
            for (seq, (FlowId(flow_id), (_, op))) in ids.iter().zip(flows).enumerate() {
                stmt.execute(params![id, seq as i64, flow_id, op])
                    .map_err(db_err)?;
                crate::logger::tag_flow(
                    &tx,
                    *flow_id,
                    &crate::FlowSource::new("import").test(Some(op)),
                )?;
            }
        }
        append_audit_tx(
            &tx,
            actor,
            "import.create",
            &serde_json::json!({
                "id": id,
                "kind": import.kind,
                "name": import.name,
                "operations": flows.len(),
                "skipped": import.skipped.len(),
            }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        Ok(self.import(id)?.summary)
    }

    /// All imports, newest first.
    pub fn imports(&self) -> Result<Vec<ImportSummary>, Error> {
        let mut stmt = self
            .conn
            .prepare(&format!("{SUMMARY} ORDER BY i.id DESC"))
            .map_err(db_err)?;
        let rows = stmt.query_map([], summary).map_err(db_err)?;
        rows.map(|r| r.map(|(s, _)| s))
            .collect::<Result<_, _>>()
            .map_err(db_err)
    }

    /// An import with its requests and what was left out.
    pub fn import(&self, id: i64) -> Result<ImportDetail, Error> {
        let (summary, skipped_json) = self
            .conn
            .query_row(&format!("{SUMMARY} WHERE i.id = ?1"), [id], summary)
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no import {id}")))?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT x.flow_id, x.operation, f.method, f.scheme, f.host, f.port, f.target, f.status
                   FROM import_flows x JOIN flows f ON f.id = x.flow_id
                  WHERE x.import_id = ?1 ORDER BY x.seq",
            )
            .map_err(db_err)?;
        let operations = stmt
            .query_map([id], |r| {
                Ok(ImportedOperation {
                    flow_id: r.get(0)?,
                    operation: r.get(1)?,
                    method: r.get(2)?,
                    scheme: r.get(3)?,
                    host: r.get(4)?,
                    port: r.get(5)?,
                    target: r.get(6)?,
                    status: r.get(7)?,
                })
            })
            .map_err(db_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db_err)?;
        Ok(ImportDetail {
            summary,
            operations,
            skipped: serde_json::from_str(&skipped_json).unwrap_or_default(),
        })
    }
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

    #[test]
    fn imports_are_stored_listed_and_audited() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let actor = Origin::User("t".into());
        let import = NewImport {
            kind: "openapi".into(),
            name: "pets.yaml".into(),
            title: Some("Pets 1".into()),
            skipped: vec![ImportSkipped {
                label: "deletePet: DELETE /pets/{id}".into(),
                reason: "unsafe".into(),
            }],
        };
        let flows = vec![
            (seed("/pets"), "listPets: GET /pets".to_string()),
            (seed("/pets/1"), "getPet: GET /pets/{id}".to_string()),
        ];
        let sum = s.record_import(&actor, &import, &flows).unwrap();
        assert_eq!((sum.operations, sum.skipped), (2, 1));
        assert_eq!(sum.created_by, "user:t");

        let d = s.import(sum.id).unwrap();
        assert_eq!(d.operations.len(), 2);
        assert_eq!(d.operations[1].operation, "getPet: GET /pets/{id}");
        assert_eq!(d.operations[1].target, "/pets/1");
        assert_eq!(d.operations[1].status, None);
        assert_eq!(d.skipped, import.skipped);
        assert_eq!(s.imports().unwrap(), vec![sum.clone()]);
        assert_eq!(s.import(99).unwrap_err().code, ErrorCode::NotFound);

        let audit = s.audit_entries(10).unwrap();
        assert!(audit.iter().any(|a| a.action == "import.create"));
        s.verify_audit().unwrap();
    }
}
