//! Encrypted secrets: one table for all of them, whatever they belong to.
//!
//! This crate has no cryptography of its own. The engine gives the store a
//! [`Vault`] ([`Store::set_vault`]) that holds the project's key; without
//! one, or while it is locked, no secret can be read or stored. There is no
//! fallback that stores one as it is.
//!
//! Which secrets there are, and when each was set and last used, is not
//! encrypted: it can be listed and forgotten while the key is away.

use std::sync::Arc;

use oxytalon_model::{Error, ErrorCode, Origin};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::sessions::Half;
use crate::versions::setting_changed;
use crate::{Store, append_audit_tx, db_err, now_ms};

/// Kinds of secrets, as stored.
pub const UPSTREAM_PROXY: &str = "upstream-proxy";
pub const CLIENT_CERTIFICATE: &str = "client-certificate";
pub const SESSION_PROFILE: &str = "session-profile";
pub const OAST: &str = "oast";
pub const EXTENSION: &str = "extension";
/// The private keys of the project's certificate authority.
pub const CA: &str = "ca";

/// The owner of what a project has only once.
pub const PROJECT: &str = "project";
/// The name of the OAST server's token.
pub const OAST_TOKEN: &str = "token";

/// Whose secrets these are. Only the project's, until projects have users.
const SCOPE: &str = "project";
/// A last use is written again only after this long, so that a run of
/// requests is not a run of writes.
const USED_AGAIN_MS: i64 = 60_000;
/// Setting: the database file still has to be rebuilt after a move.
const REBUILD: &str = "secrets.rebuild";

/// Session profiles and the CA were encrypted later. No table changed, but a
/// version that does not know it would take a profile without its macros and
/// cookies for the whole of it and write it back so: it must not open the
/// project.
pub(crate) const REST_MIGRATION: &str = "UPDATE settings SET key = key WHERE 0;";

/// `secret_keys` has a row per holder of the project's key, so that a second
/// holder (or a second person) needs no secret encrypted again.
pub(crate) const MIGRATION: &str = r#"
CREATE TABLE secret_keys (
    holder     TEXT PRIMARY KEY,
    key_ref    TEXT NOT NULL,
    wrapped    BLOB NOT NULL,
    created_ms INTEGER NOT NULL
);
CREATE TABLE secrets (
    scope   TEXT NOT NULL,
    kind    TEXT NOT NULL,
    owner   TEXT NOT NULL,
    name    TEXT NOT NULL,
    sealed  BLOB NOT NULL,
    set_ms  INTEGER NOT NULL,
    used_ms INTEGER,
    PRIMARY KEY (scope, kind, owner, name)
);
"#;

/// Which secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretId<'a> {
    pub kind: &'a str,
    pub owner: &'a str,
    pub name: &'a str,
}

impl<'a> SecretId<'a> {
    pub fn new(kind: &'a str, owner: &'a str, name: &'a str) -> Self {
        Self { kind, owner, name }
    }

    /// What is authenticated with the value, so that a stored value moved to
    /// another place does not open there. Each part has its length before
    /// it: no two secrets give the same text.
    pub fn context(&self) -> String {
        [SCOPE, self.kind, self.owner, self.name]
            .iter()
            .map(|p| format!("{}:{p}", p.len()))
            .collect()
    }
}

/// The project's key as one holder keeps it: encrypted with a key of the
/// holder's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRow {
    pub holder: String,
    /// Tells the holder's key from another one, and nothing about it.
    pub key_ref: String,
    pub wrapped: Vec<u8>,
}

/// Encrypts and decrypts with the project's key.
pub trait Vault: Send + Sync {
    /// Make the project's key, for a project that has none, and use it from
    /// now on. The store keeps what is returned.
    fn new_key(&self) -> Result<KeyRow, Error>;
    fn seal(&self, id: &SecretId<'_>, value: &str) -> Result<Vec<u8>, Error>;
    fn open(&self, id: &SecretId<'_>, sealed: &[u8]) -> Result<String, Error>;
}

/// A stored secret without its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRow {
    pub kind: String,
    pub owner: String,
    pub name: String,
    /// 0: an older version did not keep it.
    pub set_ms: i64,
    pub used_ms: Option<i64>,
}

/// A secret as it is stored: encrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedSecret {
    pub kind: String,
    pub owner: String,
    pub name: String,
    pub sealed: Vec<u8>,
}

impl SealedSecret {
    pub fn id(&self) -> SecretId<'_> {
        SecretId::new(&self.kind, &self.owner, &self.name)
    }
}

/// A secret to store.
pub struct NewSecret {
    pub kind: &'static str,
    pub owner: String,
    pub name: String,
    pub value: String,
    pub set_ms: i64,
}

impl NewSecret {
    fn id(&self) -> SecretId<'_> {
        SecretId::new(self.kind, &self.owner, &self.name)
    }
}

/// A secret as it should be from now on.
pub struct KeepSecret {
    pub owner: String,
    pub name: &'static str,
    /// `None`: as it is.
    pub value: Option<String>,
}

/// The error of everything that needs the project's key while it is away.
pub fn locked(why: &str) -> Error {
    Error::new(
        ErrorCode::Conflict,
        format!("the stored secrets are locked: {why}"),
    )
}

/// Said of what an older version stored and could not be encrypted yet.
pub(crate) fn not_encrypted() -> Error {
    locked("they still have to be encrypted, see the log")
}

fn insert_key(tx: &Connection, k: &KeyRow) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO secret_keys (holder, key_ref, wrapped, created_ms)
         VALUES (?1, ?2, ?3, ?4)",
        params![k.holder, k.key_ref, k.wrapped, now_ms()],
    )
    .map(|_| ())
    .map_err(db_err)
}

pub(crate) fn delete(tx: &Connection, id: &SecretId<'_>) -> Result<bool, Error> {
    let n = tx
        .execute(
            "DELETE FROM secrets WHERE scope = ?1 AND kind = ?2 AND owner = ?3 AND name = ?4",
            params![SCOPE, id.kind, id.owner, id.name],
        )
        .map_err(db_err)?;
    Ok(n + delete_plain(tx, id.kind, id.owner, Some(id.name))? > 0)
}

/// Forget what an older version stored as it is and could not be encrypted
/// yet.
fn delete_plain(
    tx: &Connection,
    kind: &str,
    owner: &str,
    name: Option<&str>,
) -> Result<usize, Error> {
    match kind {
        SESSION_PROFILE => {
            for half in Half::BOTH {
                if name.is_none_or(|n| n == half.name()) {
                    strip_half(tx, half, owner)?;
                }
            }
            tx.execute(
                "DELETE FROM profile_secrets
                 WHERE profile_id = CAST(?1 AS INTEGER) AND name = ifnull(?2, name)",
                params![owner, name],
            )
        }
        EXTENSION => tx.execute(
            "DELETE FROM extension_settings
             WHERE ext = ?1 AND name = ifnull(?2, name) AND secret",
            params![owner, name],
        ),
        OAST => tx.execute(
            "UPDATE oast_config SET token = NULL WHERE token IS NOT NULL",
            [],
        ),
        _ => Ok(0),
    }
    .map_err(db_err)
}

/// Take what may be secret out of a profile's column.
fn strip_half(tx: &Connection, half: Half, owner: &str) -> Result<(), Error> {
    let col = half.column();
    let json: Option<String> = tx
        .query_row(
            &format!("SELECT {col} FROM session_profiles WHERE id = CAST(?1 AS INTEGER)"),
            [owner],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)?;
    let json = json.and_then(|j| serde_json::from_str(&j).ok());
    if let Some(json) = json.filter(|j| half.secret(j).is_some()) {
        tx.execute(
            &format!("UPDATE session_profiles SET {col} = ?2 WHERE id = CAST(?1 AS INTEGER)"),
            params![owner, half.rest(json).to_string()],
        )
        .map_err(db_err)?;
    }
    Ok(())
}

/// Forget everything of one owner.
pub(crate) fn delete_owner(tx: &Connection, kind: &str, owner: &str) -> Result<(), Error> {
    tx.execute(
        "DELETE FROM secrets WHERE scope = ?1 AND kind = ?2 AND owner = ?3",
        params![SCOPE, kind, owner],
    )
    .map_err(db_err)?;
    delete_plain(tx, kind, owner, None).map(|_| ())
}

pub(crate) fn put(
    tx: &Connection,
    id: &SecretId<'_>,
    sealed: &[u8],
    set_ms: i64,
) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO secrets (scope, kind, owner, name, sealed, set_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (scope, kind, owner, name) DO UPDATE SET
            sealed = excluded.sealed, set_ms = excluded.set_ms, used_ms = NULL",
        params![SCOPE, id.kind, id.owner, id.name, sealed, set_ms],
    )
    .map_err(db_err)?;
    delete_plain(tx, id.kind, id.owner, Some(id.name)).map(|_| ())
}

impl Store {
    /// Give the store the project's key. Every store that reads or stores a
    /// secret needs it.
    pub fn set_vault(&mut self, vault: Arc<dyn Vault>) {
        self.vault = Some(vault);
    }

    fn vault(&self) -> Result<&Arc<dyn Vault>, Error> {
        self.vault
            .as_ref()
            .ok_or_else(|| locked("this program did not load the key"))
    }

    /// The project's key, per holder.
    pub fn secret_keys(&self) -> Result<Vec<KeyRow>, Error> {
        self.conn
            .prepare("SELECT holder, key_ref, wrapped FROM secret_keys ORDER BY created_ms, holder")
            .map_err(db_err)?
            .query_map([], |r| {
                Ok(KeyRow {
                    holder: r.get(0)?,
                    key_ref: r.get(1)?,
                    wrapped: r.get(2)?,
                })
            })
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)
    }

    /// Encrypt a value, making the project's key when it has none yet.
    pub(crate) fn seal(&self, id: &SecretId<'_>, value: &str) -> Result<Vec<u8>, Error> {
        self.make_key()?;
        self.vault()?.seal(id, value)
    }

    /// Make the project's key when it has none yet. Before a transaction:
    /// one that is rolled back would take the key along.
    pub(crate) fn make_key(&self) -> Result<(), Error> {
        let vault = self.vault()?;
        if self.secret_keys()?.is_empty() {
            insert_key(&self.conn, &vault.new_key()?)?;
        }
        Ok(())
    }

    /// Drop a key that cannot be had any more, once nothing is encrypted
    /// with it, so that the next secret gets a new one. `false`: something
    /// still is.
    pub fn drop_unused_key(&mut self) -> Result<bool, Error> {
        self.conn
            .execute(
                "DELETE FROM secret_keys WHERE NOT EXISTS (SELECT 1 FROM secrets)",
                [],
            )
            .map_err(db_err)?;
        Ok(self.secret_keys()?.is_empty())
    }

    /// Every secret as it is stored.
    pub fn sealed_secrets(&self) -> Result<Vec<SealedSecret>, Error> {
        self.conn
            .prepare("SELECT kind, owner, name, sealed FROM secrets WHERE scope = ?1")
            .map_err(db_err)?
            .query_map([SCOPE], |r| {
                Ok(SealedSecret {
                    kind: r.get(0)?,
                    owner: r.get(1)?,
                    name: r.get(2)?,
                    sealed: r.get(3)?,
                })
            })
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)
    }

    /// The project has the key in `row` from now on and no other, and
    /// `secrets`, which are all of [`Store::sealed_secrets`], are encrypted
    /// with it. It does not ask the vault, whose state the caller holds.
    pub fn replace_key(
        &mut self,
        actor: &Origin,
        action: &str,
        row: &KeyRow,
        secrets: &[SealedSecret],
    ) -> Result<(), Error> {
        let from: Vec<String> = self.secret_keys()?.into_iter().map(|r| r.holder).collect();
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute("DELETE FROM secret_keys", []).map_err(db_err)?;
        insert_key(&tx, row)?;
        for s in secrets {
            tx.execute(
                "UPDATE secrets SET sealed = ?5
                 WHERE scope = ?1 AND kind = ?2 AND owner = ?3 AND name = ?4",
                params![SCOPE, s.kind, s.owner, s.name, s.sealed],
            )
            .map_err(db_err)?;
        }
        append_audit_tx(
            &tx,
            actor,
            action,
            &serde_json::json!({ "from": from, "to": row.holder, "secrets": secrets.len() }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        self.cut_log();
        Ok(())
    }

    /// Every stored secret, without its value. Works without the key.
    pub fn secret_rows(&self) -> Result<Vec<SecretRow>, Error> {
        let mut rows: Vec<SecretRow> = self
            .conn
            .prepare(
                "SELECT kind, owner, name, set_ms, used_ms FROM secrets WHERE scope = ?1
                 ORDER BY kind, owner, name",
            )
            .map_err(db_err)?
            .query_map([SCOPE], |r| {
                Ok(SecretRow {
                    kind: r.get(0)?,
                    owner: r.get(1)?,
                    name: r.get(2)?,
                    set_ms: r.get(3)?,
                    used_ms: r.get(4)?,
                })
            })
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)?;
        if self.plain_left.get() {
            rows.extend(self.plain_secrets()?.into_iter().map(|s| SecretRow {
                kind: s.kind.into(),
                owner: s.owner,
                name: s.name,
                set_ms: s.set_ms,
                used_ms: None,
            }));
        }
        Ok(rows)
    }

    /// Whether secrets of an older version are still stored as they are.
    pub fn plain_left(&self) -> bool {
        self.plain_left.get()
    }

    pub fn has_secret(&self, id: &SecretId<'_>) -> Result<bool, Error> {
        Ok(self
            .secret_rows()?
            .iter()
            .any(|r| (&*r.kind, &*r.owner, &*r.name) == (id.kind, id.owner, id.name)))
    }

    fn sealed(&self, id: &SecretId<'_>) -> Result<Option<Vec<u8>>, Error> {
        self.conn
            .query_row(
                "SELECT sealed FROM secrets
                 WHERE scope = ?1 AND kind = ?2 AND owner = ?3 AND name = ?4",
                params![SCOPE, id.kind, id.owner, id.name],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)
    }

    /// A secret's value, to look at. `None`: there is none.
    pub fn peek_secret(&self, id: &SecretId<'_>) -> Result<Option<String>, Error> {
        match self.peek_sealed(id)? {
            // One that could not be encrypted is there all the same.
            None if self.plain_left.get() => Err(not_encrypted()),
            value => Ok(value),
        }
    }

    pub(crate) fn peek_sealed(&self, id: &SecretId<'_>) -> Result<Option<String>, Error> {
        let mut sealed = self.sealed(id)?;
        while let Some(was) = sealed {
            match self.vault()?.open(id, &was) {
                Ok(value) => return Ok(Some(value)),
                // The project may have got a new key after the read, through
                // another connection: then the secret reads differently now.
                Err(e) => {
                    sealed = self.sealed(id)?;
                    if sealed.as_ref() == Some(&was) {
                        return Err(e);
                    }
                }
            }
        }
        Ok(None)
    }

    /// A secret's value, to use: it counts as its last use.
    pub fn use_secret(&self, id: &SecretId<'_>) -> Result<Option<String>, Error> {
        let value = self.peek_secret(id)?;
        if value.is_some() {
            let now = now_ms();
            let noted = self.conn.execute(
                "UPDATE secrets SET used_ms = ?5
                 WHERE scope = ?1 AND kind = ?2 AND owner = ?3 AND name = ?4
                    AND (used_ms IS NULL OR used_ms < ?6)",
                params![SCOPE, id.kind, id.owner, id.name, now, now - USED_AGAIN_MS],
            );
            if let Err(e) = noted {
                tracing::warn!("last use of a secret not noted: {e}");
            }
        }
        Ok(value)
    }

    /// Set a setting and what is secret in it: afterwards the secrets of
    /// `kind` are exactly `keep`. Audited like [`Store::set_setting`].
    #[allow(clippy::too_many_arguments)]
    pub fn set_setting_with_secrets(
        &mut self,
        actor: &Origin,
        key: &str,
        value: &serde_json::Value,
        action: &str,
        args: &serde_json::Value,
        kind: &'static str,
        keep: &[KeepSecret],
    ) -> Result<(), Error> {
        let mut changed = Vec::new();
        for k in keep {
            let id = SecretId::new(kind, &k.owner, k.name);
            // One that cannot be read is replaced.
            if let Some(v) = &k.value
                && self.peek_secret(&id).ok().flatten().as_ref() != Some(v)
            {
                changed.push((id, self.seal(&id, v)?));
            }
        }
        let gone: Vec<SecretRow> = self
            .secret_rows()?
            .into_iter()
            .filter(|r| r.kind == kind)
            .filter(|r| !keep.iter().any(|k| k.owner == r.owner && k.name == r.name))
            .collect();
        let tx = self.conn.transaction().map_err(db_err)?;
        for r in &gone {
            delete(&tx, &SecretId::new(kind, &r.owner, &r.name))?;
        }
        for (id, sealed) in &changed {
            put(&tx, id, sealed, now_ms())?;
        }
        write_setting(&tx, key, value)?;
        append_audit_tx(&tx, actor, action, args, "ok")?;
        let change = setting_changed(&tx, actor, key)?;
        tx.commit().map_err(db_err)?;
        self.tell(change);
        self.cut_log();
        Ok(())
    }

    /// Secrets an older version stored as they are, but for those inside
    /// settings, which this crate cannot read.
    pub fn plain_secrets(&self) -> Result<Vec<NewSecret>, Error> {
        let rows = |sql: &str, kind: &'static str| -> Result<Vec<NewSecret>, Error> {
            self.conn
                .prepare(sql)
                .map_err(db_err)?
                .query_map([], |r| {
                    Ok(NewSecret {
                        kind,
                        owner: r.get(0)?,
                        name: r.get(1)?,
                        value: r.get(2)?,
                        set_ms: r.get(3)?,
                    })
                })
                .map_err(db_err)?
                .collect::<Result<_, _>>()
                .map_err(db_err)
        };
        let mut list = rows(
            "SELECT CAST(profile_id AS TEXT), name, value, updated_ms FROM profile_secrets",
            SESSION_PROFILE,
        )?;
        list.extend(rows(
            "SELECT ext, name, value, 0 FROM extension_settings WHERE secret",
            EXTENSION,
        )?);
        list.extend(rows(
            &format!(
                "SELECT '{PROJECT}', '{OAST_TOKEN}', token, updated_ms FROM oast_config
                 WHERE token IS NOT NULL"
            ),
            OAST,
        )?);
        for half in Half::BOTH {
            let columns = rows(
                &format!(
                    "SELECT CAST(id AS TEXT), '{}', {}, updated_ms FROM session_profiles",
                    half.name(),
                    half.column()
                ),
                SESSION_PROFILE,
            )?;
            list.extend(columns.into_iter().filter_map(|s| {
                let json = serde_json::from_str(&s.value).ok()?;
                let value = half.secret(&json)?;
                Some(NewSecret { value, ..s })
            }));
        }
        Ok(list)
    }

    /// Encrypt what an older version stored as it is: `secrets`, which are
    /// [`Store::plain_secrets`] and those `settings` no longer hold. All or
    /// none; when it fails, nothing that reads a secret finds "none".
    pub fn encrypt_plain(
        &mut self,
        secrets: &[NewSecret],
        settings: &[(&str, serde_json::Value)],
    ) -> Result<(), Error> {
        if secrets.is_empty() {
            self.plain_left.set(false);
            return Ok(());
        }
        self.plain_left.set(true);
        let sealed = secrets
            .iter()
            .map(|s| self.seal(&s.id(), &s.value))
            .collect::<Result<Vec<_>, _>>()?;
        let tx = self.conn.transaction().map_err(db_err)?;
        for (s, sealed) in secrets.iter().zip(&sealed) {
            put(&tx, &s.id(), sealed, s.set_ms)?;
        }
        tx.execute_batch(
            "DELETE FROM profile_secrets;
             DELETE FROM extension_settings WHERE secret;
             UPDATE oast_config SET token = NULL;",
        )
        .map_err(db_err)?;
        for (key, value) in settings {
            write_setting(&tx, key, value)?;
        }
        // Older versions did not overwrite what they replaced.
        write_setting(&tx, REBUILD, &serde_json::json!(true))?;
        let names: Vec<String> = secrets
            .iter()
            .map(|s| format!("{}/{}/{}", s.kind, s.owner, s.name))
            .collect();
        append_audit_tx(
            &tx,
            &Origin::System,
            "secrets.encrypt",
            &serde_json::json!({ "secrets": names }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        self.plain_left.set(false);
        self.cut_log();
        Ok(())
    }

    /// Write the database file anew after a move, so that no page an older
    /// version gave back still has a secret in it. Takes as long as copying
    /// the database; a rebuild that fails or is cut off is due again at the
    /// next start.
    pub fn rebuild_if_due(&self) -> Result<bool, Error> {
        if self.setting(REBUILD)?.is_none() {
            return Ok(false);
        }
        self.conn.execute_batch("VACUUM").map_err(db_err)?;
        self.forget_rebuild()?;
        self.cut_log();
        Ok(true)
    }

    /// For a database that was written anew already.
    pub(crate) fn forget_rebuild(&self) -> Result<(), Error> {
        self.conn
            .execute("DELETE FROM settings WHERE key = ?1", [REBUILD])
            .map(|_| ())
            .map_err(db_err)
    }
}

fn write_setting(tx: &Transaction<'_>, key: &str, value: &serde_json::Value) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value.to_string()],
    )
    .map(|_| ())
    .map_err(db_err)
}

/// A vault for this crate's tests: it hides values and checks the place, and
/// is no encryption.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    pub(crate) struct Fake;

    fn flip(b: &[u8]) -> Vec<u8> {
        b.iter().map(|b| b ^ 0xa5).collect()
    }

    impl Vault for Fake {
        fn new_key(&self) -> Result<KeyRow, Error> {
            Ok(KeyRow {
                holder: "fake".into(),
                key_ref: "1".into(),
                wrapped: vec![1],
            })
        }
        fn seal(&self, id: &SecretId<'_>, value: &str) -> Result<Vec<u8>, Error> {
            Ok(flip(format!("{}\0{value}", id.context()).as_bytes()))
        }
        fn open(&self, id: &SecretId<'_>, sealed: &[u8]) -> Result<String, Error> {
            let text = String::from_utf8(flip(sealed)).unwrap();
            let (context, value) = text.split_once('\0').unwrap();
            if context != id.context() {
                return Err(Error::internal("moved"));
            }
            Ok(value.into())
        }
    }

    /// A new project whose store has the vault.
    pub(crate) fn store(dir: &std::path::Path) -> Store {
        let mut s = Store::create(dir).unwrap();
        s.set_vault(Arc::new(Fake));
        s
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::secrets::tests::on_disk;

    const PLAIN: &str = "PLAIN-VALUE-0123456789";

    fn me() -> Origin {
        Origin::User("me".into())
    }

    #[test]
    fn nothing_is_stored_without_a_key() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let p = s
            .create_session_profile(&me(), "lab", &json!({}), &json!({}))
            .unwrap();
        let e = s
            .set_profile_secret(&me(), p.id, "lab", "token", Some(PLAIN))
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Conflict);
        s.store_profile_token(p.id, "token", Some(PLAIN))
            .unwrap_err();
        let stored = crate::StoredOast {
            config: json!({}),
            token: Some(PLAIN.into()),
        };
        s.set_oast_config(&me(), &stored, &json!({})).unwrap_err();
        let keep = [KeepSecret {
            owner: "h".into(),
            name: "password",
            value: Some(PLAIN.into()),
        }];
        s.set_setting_with_secrets(
            &me(),
            "k",
            &json!(1),
            "t",
            &json!({}),
            UPSTREAM_PROXY,
            &keep,
        )
        .unwrap_err();
        assert!(s.secret_rows().unwrap().is_empty());
        assert_eq!(s.setting("k").unwrap(), None, "all or nothing");
        assert_eq!(on_disk(dir.path(), PLAIN), [""; 0]);
    }

    #[test]
    fn a_value_opens_only_where_it_was_stored() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = testing::store(dir.path());
        for name in ["a", "b"] {
            s.create_session_profile(&me(), name, &json!({}), &json!({}))
                .unwrap();
        }
        s.set_profile_secret(&me(), 1, "a", "token", Some(PLAIN))
            .unwrap();
        s.conn
            .execute("UPDATE secrets SET owner = '2'", [])
            .unwrap();
        s.profile_secret(2, "token").unwrap_err();
        // The parts of a place cannot be shifted into each other.
        assert_ne!(
            SecretId::new("k", "a", "bc").context(),
            SecretId::new("k", "ab", "c").context()
        );
    }

    #[test]
    fn a_setting_and_its_secrets_change_together() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = testing::store(dir.path());
        let keep = |owner: &str, value: Option<&str>| KeepSecret {
            owner: owner.into(),
            name: "password",
            value: value.map(Into::into),
        };
        let mut set = |keep: &[KeepSecret]| {
            s.set_setting_with_secrets(
                &me(),
                "k",
                &json!(1),
                "t",
                &json!({}),
                UPSTREAM_PROXY,
                keep,
            )
            .unwrap();
            s.secret_rows()
                .unwrap()
                .into_iter()
                .map(|r| {
                    let id = SecretId::new(&r.kind, &r.owner, &r.name);
                    (r.owner.clone(), s.peek_secret(&id).unwrap().unwrap())
                })
                .collect::<Vec<_>>()
        };
        let pair = |a: &str, b: &str| (a.to_owned(), b.to_owned());
        assert_eq!(
            set(&[keep("a", Some("one")), keep("b", Some("two"))]),
            [pair("a", "one"), pair("b", "two")]
        );
        assert_eq!(
            set(&[keep("a", None), keep("c", Some("three"))]),
            [pair("a", "one"), pair("c", "three")]
        );
    }

    #[test]
    fn using_a_secret_is_noted_and_looking_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = testing::store(dir.path());
        s.create_session_profile(&me(), "a", &json!({}), &json!({}))
            .unwrap();
        s.set_profile_secret(&me(), 1, "a", "token", Some(PLAIN))
            .unwrap();
        let used = |s: &Store| s.secret_rows().unwrap()[0].used_ms;
        s.peek_secret(&SecretId::new(SESSION_PROFILE, "1", "token"))
            .unwrap();
        assert_eq!(used(&s), None);
        s.profile_secret(1, "token").unwrap();
        assert!(used(&s).is_some());
    }

    /// Secrets as versions before the vault stored them.
    fn old(s: &Store) {
        s.conn
            .execute_batch(&format!(
                "INSERT INTO session_profiles (id, name, config, state, created_ms, updated_ms)
                 VALUES (1, 'a', '{{}}', '{{}}', 1, 1);
                 INSERT INTO profile_secrets VALUES (1, 'token', '{PLAIN}', 7);
                 INSERT INTO oast_config VALUES (1, '{{}}', '{PLAIN}', 8);"
            ))
            .unwrap();
    }

    #[test]
    fn what_an_older_version_stored_is_encrypted_and_in_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = testing::store(dir.path());
        old(&s);
        // Pages given back without being overwritten, as they were then.
        s.conn
            .execute_batch(&format!(
                "PRAGMA secure_delete = OFF; CREATE TABLE junk (t);
                 INSERT INTO junk SELECT '{PLAIN}' FROM session_profiles; DROP TABLE junk;
                 PRAGMA wal_checkpoint(TRUNCATE); PRAGMA secure_delete = ON;"
            ))
            .unwrap();
        assert!(!on_disk(dir.path(), PLAIN).is_empty());
        let plain = s.plain_secrets().unwrap();
        s.encrypt_plain(&plain, &[]).unwrap();
        assert!(s.rebuild_if_due().unwrap());
        assert!(!s.rebuild_if_due().unwrap(), "once");
        assert_eq!(on_disk(dir.path(), PLAIN), [""; 0]);
        assert_eq!(s.profile_secret(1, "token").unwrap().unwrap(), PLAIN);
        assert_eq!(s.oast_config().unwrap().unwrap().token.unwrap(), PLAIN);
        let rows = s.secret_rows().unwrap();
        assert_eq!(
            rows.iter().map(|r| r.set_ms).collect::<Vec<_>>(),
            [8, 7],
            "since when they are there"
        );
    }

    #[test]
    fn a_profiles_login_is_encrypted_and_the_rest_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = testing::store(dir.path());
        let config = json!({ "rules": [], "macros": [{ "request": PLAIN }], "track_hosts": ["a"] });
        let state = json!({ "jar": { "cookies": [{ "value": PLAIN }] }, "requests": 3 });
        let p = s
            .create_session_profile(&me(), "a", &config, &state)
            .unwrap();
        assert_eq!((&p.config, &p.state, &p.locked), (&config, &state, &None));
        let state = json!({ "vars": { "v": PLAIN }, "requests": 4 });
        s.save_session_state(1, &state).unwrap();
        assert_eq!(s.session_profiles().unwrap()[0].state, state);
        assert_eq!(on_disk(dir.path(), PLAIN), [""; 0]);
        let column = |col: &str| -> String {
            let sql = format!("SELECT {col} FROM session_profiles");
            s.conn.query_row(&sql, [], |r| r.get(0)).unwrap()
        };
        assert_eq!(column("config"), r#"{"track_hosts":["a"]}"#);
        assert_eq!(column("state"), r#"{"requests":4}"#);
        // Nothing left to encrypt: no secret is said to be there.
        s.update_session_profile(
            &me(),
            1,
            &json!({ "macros": [] }),
            Some(&json!({ "jar": { "cookies": [] } })),
            "t",
            &json!({}),
        )
        .unwrap();
        assert!(s.secret_rows().unwrap().is_empty());
    }

    #[test]
    fn a_profile_that_cannot_be_read_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = testing::store(dir.path());
        let config = json!({ "macros": [PLAIN], "use_jar": true });
        let state = json!({ "vars": { "v": PLAIN } });
        s.create_session_profile(&me(), "a", &config, &state)
            .unwrap();
        s.vault = None;
        let p = s.session_profile("a").unwrap();
        assert!(p.locked.is_some());
        assert_eq!(p.config, json!({ "use_jar": true }));
        let empty = json!({});
        s.save_session_state(1, &empty).unwrap_err();
        s.update_session_profile(&me(), 1, &empty, Some(&empty), "t", &empty)
            .unwrap_err();
        s.set_vault(Arc::new(testing::Fake));
        let p = s.session_profile("a").unwrap();
        assert_eq!((p.config, p.state, p.locked), (config, state, None));
        // Deleting it needs no key.
        s.vault = None;
        s.delete_session_profile(&me(), "a").unwrap();
        assert!(s.secret_rows().unwrap().is_empty());
    }

    #[test]
    fn profiles_of_an_older_version_are_not_used_before_they_are_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        s.conn
            .execute_batch(&format!(
                r#"INSERT INTO session_profiles (id, name, config, state, created_ms, updated_ms)
                 VALUES (1, 'a', '{{"rules":["{PLAIN}"],"use_jar":false}}',
                         '{{"jar":{{"cookies":["{PLAIN}"]}},"requests":2}}', 1, 9),
                        (2, 'b', '{{"rules":[]}}', '{{"vars":{{}}}}', 1, 9);"#
            ))
            .unwrap();
        let p = s.session_profile("a").unwrap();
        assert!(p.locked.is_some() && !p.config.to_string().contains(PLAIN));
        assert_eq!(s.session_profile("b").unwrap().locked, None);
        s.set_vault(Arc::new(testing::Fake));
        let plain = s.plain_secrets().unwrap();
        assert_eq!(plain.len(), 2);
        s.encrypt_plain(&plain, &[]).unwrap();
        s.rebuild_if_due().unwrap();
        assert_eq!(on_disk(dir.path(), PLAIN), [""; 0]);
        let p = s.session_profile("a").unwrap();
        assert_eq!(p.locked, None);
        assert_eq!(p.config, json!({ "rules": [PLAIN], "use_jar": false }));
        assert_eq!(
            p.state,
            json!({ "jar": { "cookies": [PLAIN] }, "requests": 2 })
        );
    }

    #[test]
    fn secrets_that_cannot_be_encrypted_are_neither_used_nor_said_to_be_missing() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        old(&s);
        let plain = s.plain_secrets().unwrap();
        s.encrypt_plain(&plain, &[]).unwrap_err();
        s.profile_secret(1, "token").unwrap_err();
        s.oast_config().unwrap_err();
        assert_eq!(s.profile_secret_names(1).unwrap(), ["token"]);
        assert!(s.oast_token_set().unwrap());
        // They can be forgotten, and what is left is encrypted later.
        s.set_profile_secret(&me(), 1, "a", "token", None).unwrap();
        s.set_vault(Arc::new(testing::Fake));
        let plain = s.plain_secrets().unwrap();
        s.encrypt_plain(&plain, &[]).unwrap();
        assert!(!s.plain_left());
        assert_eq!(s.profile_secret(1, "token").unwrap(), None);
        assert_eq!(s.oast_config().unwrap().unwrap().token.unwrap(), PLAIN);
    }
}
