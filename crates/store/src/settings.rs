//! Project settings: small JSON values in the `settings` table (migration 1).
//! Every change is written to the audit log in the same transaction.

use oxytalon_model::{Error, Origin};
use rusqlite::{OptionalExtension, params};

use crate::{Store, append_audit_tx, db_err, versions::setting_changed};

impl Store {
    /// The JSON value stored under `key`, if any.
    pub fn setting(&self, key: &str) -> Result<Option<serde_json::Value>, Error> {
        let text: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        text.map(|t| {
            serde_json::from_str(&t)
                .map_err(|e| Error::internal(format!("setting {key} is corrupt: {e}")))
        })
        .transpose()
    }

    /// Remove the setting under `key` (if any) and audit it as `action` with
    /// `args`. Whether a value was present is returned.
    pub fn remove_setting(
        &mut self,
        actor: &Origin,
        key: &str,
        action: &str,
        args: &serde_json::Value,
    ) -> Result<bool, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let gone = tx
            .execute("DELETE FROM settings WHERE key = ?1", params![key])
            .map_err(db_err)?;
        append_audit_tx(&tx, actor, action, args, "ok")?;
        let change = setting_changed(&tx, actor, key)?;
        tx.commit().map_err(db_err)?;
        self.tell(change);
        Ok(gone > 0)
    }

    /// Store `value` under `key` and audit it as `action` with `args`.
    pub fn set_setting(
        &mut self,
        actor: &Origin,
        key: &str,
        value: &serde_json::Value,
        action: &str,
        args: &serde_json::Value,
    ) -> Result<(), Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value.to_string()],
        )
        .map_err(db_err)?;
        append_audit_tx(&tx, actor, action, args, "ok")?;
        let change = setting_changed(&tx, actor, key)?;
        tx.commit().map_err(db_err)?;
        self.tell(change);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_round_trip_and_are_audited() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        assert_eq!(s.setting("k").unwrap(), None);
        let me = Origin::User("t".into());
        let v = serde_json::json!({ "mode": "ask" });
        s.set_setting(&me, "k", &v, "x.set", &v).unwrap();
        s.set_setting(&me, "k", &serde_json::json!(2), "x.set", &v)
            .unwrap();
        assert_eq!(s.setting("k").unwrap(), Some(serde_json::json!(2)));
        let audit = s.audit_entries(10).unwrap();
        assert_eq!(audit.last().unwrap().action, "x.set");
        assert_eq!(audit.last().unwrap().actor, "user:t");
        s.verify_audit().unwrap();
    }
}
