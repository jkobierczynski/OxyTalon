//! Extension registries (migration 40): where a person said extensions may
//! be looked up, the key accepted for each, and the newest index read.
//!
//! The index is kept as the signed text it came as, so whoever reads it
//! checks it against the accepted key again. Adding, refreshing and
//! removing are audited by the caller's action names.

use oxytalon_model::{Error, ErrorCode, Origin};
use rusqlite::{OptionalExtension, Row, params};

use crate::{Store, append_audit_tx, db_err};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE extension_registries (
    name       TEXT PRIMARY KEY,
    location   TEXT NOT NULL,
    key        TEXT NOT NULL,
    added_ms   INTEGER NOT NULL,
    fetched_ms INTEGER NOT NULL,
    index_text TEXT NOT NULL
);
"#;

#[derive(Debug, Clone, PartialEq)]
pub struct StoredRegistry {
    /// What this project calls it.
    pub name: String,
    /// A URL, or a directory on the daemon's host.
    pub location: String,
    /// The registry key a person accepted.
    pub key: String,
    pub added_ms: i64,
    pub fetched_ms: i64,
    /// The signed index file.
    pub index: String,
}

const COLUMNS: &str = "name, location, key, added_ms, fetched_ms, index_text";

fn row(r: &Row) -> rusqlite::Result<StoredRegistry> {
    Ok(StoredRegistry {
        name: r.get(0)?,
        location: r.get(1)?,
        key: r.get(2)?,
        added_ms: r.get(3)?,
        fetched_ms: r.get(4)?,
        index: r.get(5)?,
    })
}

impl Store {
    /// Every registry, by name.
    pub fn extension_registries(&self) -> Result<Vec<StoredRegistry>, Error> {
        let mut st = self
            .conn
            .prepare(&format!(
                "SELECT {COLUMNS} FROM extension_registries ORDER BY name"
            ))
            .map_err(db_err)?;
        let rows = st.query_map([], row).map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    pub fn extension_registry(&self, name: &str) -> Result<StoredRegistry, Error> {
        self.conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM extension_registries WHERE name = ?1"),
                [name],
                row,
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("no extension registry {name:?} (oxytalon ext registry list)"),
                )
            })
    }

    /// Add a registry, or replace what is stored under its name.
    pub fn save_extension_registry(
        &mut self,
        actor: &Origin,
        r: &StoredRegistry,
        action: &str,
        args: &serde_json::Value,
    ) -> Result<(), Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            &format!(
                "INSERT OR REPLACE INTO extension_registries ({COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
            ),
            params![r.name, r.location, r.key, r.added_ms, r.fetched_ms, r.index],
        )
        .map_err(db_err)?;
        append_audit_tx(&tx, actor, action, args, "ok")?;
        tx.commit().map_err(db_err)
    }

    pub fn remove_extension_registry(&mut self, actor: &Origin, name: &str) -> Result<(), Error> {
        let r = self.extension_registry(name)?;
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute("DELETE FROM extension_registries WHERE name = ?1", [name])
            .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "extension.registry.remove",
            &serde_json::json!({ "name": r.name, "location": r.location, "key": r.key }),
            "ok",
        )?;
        tx.commit().map_err(db_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registries_round_trip_and_are_audited() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let me = Origin::User("t".into());
        let mut r = StoredRegistry {
            name: "community".into(),
            location: "https://registry.example".into(),
            key: "ed25519:x".into(),
            added_ms: 1,
            fetched_ms: 1,
            index: "one".into(),
        };
        let args = serde_json::json!({ "name": "community" });
        s.save_extension_registry(&me, &r, "extension.registry.add", &args)
            .unwrap();
        r.index = "two".into();
        r.fetched_ms = 2;
        s.save_extension_registry(&me, &r, "extension.registry.refresh", &args)
            .unwrap();
        assert_eq!(s.extension_registries().unwrap(), vec![r]);
        s.remove_extension_registry(&me, "community").unwrap();
        for e in [
            s.extension_registry("community").map(|_| ()).unwrap_err(),
            s.remove_extension_registry(&me, "community").unwrap_err(),
        ] {
            assert_eq!(e.code, ErrorCode::NotFound);
        }
        let audit = s.audit_entries(10).unwrap();
        let actions: Vec<_> = audit.iter().map(|a| a.action.as_str()).collect();
        for a in ["add", "refresh", "remove"] {
            let a = format!("extension.registry.{a}");
            assert!(actions.contains(&a.as_str()), "{a}: {actions:?}");
        }
    }
}
