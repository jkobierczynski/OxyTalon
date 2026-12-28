//! Workflows (migration 22): named definitions, stored as the JSON the
//! `oxytalon-workflow` crate reads. The store does not interpret them; the
//! engine checks a definition before saving it. Every save and delete is
//! audited, with a hash of the definition.

use oxytalon_model::{Error, ErrorCode, Origin};
use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::versions::changed;
use crate::{Store, append_audit_tx, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE workflows (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    definition  TEXT NOT NULL,
    created_ms  INTEGER NOT NULL,
    updated_ms  INTEGER NOT NULL
);
"#;

/// A stored workflow; `definition` is the workflow's JSON.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StoredWorkflow {
    pub id: i64,
    pub name: String,
    pub definition: serde_json::Value,
    /// SHA-256 of the definition as stored, hex.
    pub sha256: String,
    pub created_ms: i64,
    pub updated_ms: i64,
}

fn workflow(r: &Row<'_>) -> rusqlite::Result<StoredWorkflow> {
    let text: String = r.get(2)?;
    let definition = serde_json::from_str(&text).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
    })?;
    Ok(StoredWorkflow {
        id: r.get(0)?,
        name: r.get(1)?,
        definition,
        sha256: sha256_hex(&text),
        created_ms: r.get(3)?,
        updated_ms: r.get(4)?,
    })
}

fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

const COLS: &str = "id, name, definition, created_ms, updated_ms";

fn not_found(name: &str) -> Error {
    Error::new(ErrorCode::NotFound, format!("no workflow {name:?}"))
}

impl Store {
    /// Create a workflow, or replace the definition of the one with that
    /// name. Audited as `workflow.save` with the definition's hash and
    /// whether it replaced one.
    pub fn save_workflow(
        &mut self,
        actor: &Origin,
        name: &str,
        definition: &serde_json::Value,
    ) -> Result<StoredWorkflow, Error> {
        let text = definition.to_string();
        let now = now_ms();
        let tx = self.conn.transaction().map_err(db_err)?;
        let existing: Option<i64> = tx
            .query_row("SELECT id FROM workflows WHERE name = ?1", [name], |r| {
                r.get(0)
            })
            .optional()
            .map_err(db_err)?;
        match existing {
            Some(id) => {
                tx.execute(
                    "UPDATE workflows SET definition = ?2, updated_ms = ?3 WHERE id = ?1",
                    params![id, text, now],
                )
                .map_err(db_err)?;
            }
            None => {
                tx.execute(
                    "INSERT INTO workflows (name, definition, created_ms, updated_ms)
                     VALUES (?1, ?2, ?3, ?3)",
                    params![name, text, now],
                )
                .map_err(db_err)?;
            }
        }
        append_audit_tx(
            &tx,
            actor,
            "workflow.save",
            &serde_json::json!({
                "name": name,
                "sha256": sha256_hex(&text),
                "replaced": existing.is_some(),
                "policy": definition.get("policy"),
            }),
            "ok",
        )?;
        let change = changed(&tx, actor, format!("workflow:{name}"))?;
        tx.commit().map_err(db_err)?;
        self.tell([change]);
        self.workflow(name)
    }

    /// All workflows, by name.
    pub fn workflows(&self) -> Result<Vec<StoredWorkflow>, Error> {
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {COLS} FROM workflows ORDER BY name"))
            .map_err(db_err)?;
        let rows = stmt.query_map([], workflow).map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// A workflow by name.
    pub fn workflow(&self, name: &str) -> Result<StoredWorkflow, Error> {
        self.conn
            .query_row(
                &format!("SELECT {COLS} FROM workflows WHERE name = ?1"),
                [name],
                workflow,
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| not_found(name))
    }

    /// Delete a workflow. Flows and findings it produced stay.
    pub fn delete_workflow(&mut self, actor: &Origin, name: &str) -> Result<StoredWorkflow, Error> {
        let w = self.workflow(name)?;
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute("DELETE FROM workflows WHERE id = ?1", [w.id])
            .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "workflow.delete",
            &serde_json::json!({ "name": w.name, "sha256": w.sha256 }),
            "ok",
        )?;
        let change = changed(&tx, actor, format!("workflow:{}", w.name))?;
        tx.commit().map_err(db_err)?;
        self.tell([change]);
        Ok(w)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = Store::create(dir.path()).expect("store");
        (dir, s)
    }

    #[test]
    fn save_replace_list_delete_and_audit() {
        let (_d, mut s) = store();
        let who = Origin::User("tester".into());
        let a = serde_json::json!({"name": "a", "steps": [{"op": "stop"}]});
        let w = s.save_workflow(&who, "a", &a).expect("save");
        assert_eq!(w.definition, a);
        let b = serde_json::json!({"name": "a", "steps": [{"op": "log", "message": "x"}]});
        let w2 = s.save_workflow(&who, "a", &b).expect("replace");
        assert_eq!(w2.id, w.id);
        assert_ne!(w2.sha256, w.sha256);
        assert_eq!(s.workflows().expect("list").len(), 1);
        s.delete_workflow(&who, "a").expect("delete");
        assert_eq!(s.workflow("a").expect_err("gone").code, ErrorCode::NotFound);
        let audit: Vec<String> = s
            .audit_entries(100)
            .expect("audit")
            .into_iter()
            .map(|e| e.action)
            .filter(|a| a.starts_with("workflow."))
            .collect();
        assert_eq!(audit, ["workflow.save", "workflow.save", "workflow.delete"]);
    }
}
