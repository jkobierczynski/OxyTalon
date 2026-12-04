//! OAST settings (migration 13): one row with the provider's configuration
//! as JSON and, apart from it, the interactsh server token. The token is
//! never part of the JSON, an audit entry or an API reply; the project
//! directory is owner-only, like the CA key beside it.

use oxytalon_model::{Error, Origin};
use rusqlite::{OptionalExtension, params};

use crate::{Store, append_audit_tx, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE oast_config (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    config_json  TEXT NOT NULL,
    token        TEXT,
    updated_ms   INTEGER NOT NULL
);
"#;

/// The stored OAST settings.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredOast {
    pub config: serde_json::Value,
    pub token: Option<String>,
}

impl std::fmt::Debug for StoredOast {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredOast")
            .field("config", &self.config)
            .field("token", &self.token.as_ref().map(|_| "<set>"))
            .finish()
    }
}

impl Store {
    /// The project's OAST settings; `None` until configured (OAST is off).
    pub fn oast_config(&self) -> Result<Option<StoredOast>, Error> {
        let row: Option<(String, Option<String>)> = self
            .conn
            .query_row(
                "SELECT config_json, token FROM oast_config WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(db_err)?;
        row.map(|(json, token)| {
            let config = serde_json::from_str(&json)
                .map_err(|e| Error::internal(format!("stored OAST settings are corrupt: {e}")))?;
            Ok(StoredOast { config, token })
        })
        .transpose()
    }

    /// Replace the OAST settings and audit it as `oast.configure` with
    /// `audit_args` (which must not hold the token), in one transaction.
    pub fn set_oast_config(
        &mut self,
        actor: &Origin,
        stored: &StoredOast,
        audit_args: &serde_json::Value,
    ) -> Result<(), Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            "INSERT INTO oast_config (id, config_json, token, updated_ms) VALUES (1, ?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET config_json = excluded.config_json,
                 token = excluded.token, updated_ms = excluded.updated_ms",
            params![stored.config.to_string(), stored.token, now_ms()],
        )
        .map_err(db_err)?;
        append_audit_tx(&tx, actor, "oast.configure", audit_args, "ok")?;
        tx.commit().map_err(db_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_audit_without_the_token() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        assert_eq!(s.oast_config().unwrap(), None);
        let me = Origin::User("t".into());
        let stored = StoredOast {
            config: serde_json::json!({ "provider": "interactsh" }),
            token: Some("s3cret".into()),
        };
        let args = serde_json::json!({ "provider": "interactsh", "token_set": true });
        s.set_oast_config(&me, &stored, &args).unwrap();
        assert_eq!(s.oast_config().unwrap(), Some(stored.clone()));
        assert!(!format!("{stored:?}").contains("s3cret"));
        let off = StoredOast {
            config: serde_json::json!({ "provider": "off" }),
            token: None,
        };
        s.set_oast_config(&me, &off, &serde_json::json!({}))
            .unwrap();
        assert_eq!(s.oast_config().unwrap(), Some(off));
        let audit = s.audit_entries(10).unwrap();
        assert_eq!(audit.last().unwrap().action, "oast.configure");
        assert!(audit.iter().all(|e| !e.args.to_string().contains("s3cret")));
        s.verify_audit().unwrap();
    }
}
