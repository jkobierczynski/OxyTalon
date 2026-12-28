//! Extensions (migration 23): installed WebAssembly bundles, their grants
//! and switches, and their own data (a key-value table and a bounded log).
//!
//! The store keeps the component bytes, so copying a project directory
//! carries its extensions, grants and data. Installing, granting, enabling
//! and uninstalling are audited (`extension.install`, `extension.grant`,
//! `extension.enable`/`extension.disable`, `extension.uninstall`); an
//! extension's own key-value writes and log lines are not (like flows).
//! Disabling or uninstalling keeps the extension's data unless a purge is
//! asked for.

use oxytalon_model::{Error, ErrorCode, Origin};
use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;

use crate::vault::{self, SecretId};
use crate::{Store, append_audit_tx, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE extensions (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    version       TEXT NOT NULL,
    description   TEXT NOT NULL,
    manifest      TEXT NOT NULL,
    component     BLOB NOT NULL,
    sha256        TEXT NOT NULL,
    requested     TEXT NOT NULL,
    granted       TEXT NOT NULL,
    enabled       INTEGER NOT NULL DEFAULT 0,
    installed_ms  INTEGER NOT NULL,
    updated_ms    INTEGER NOT NULL
);
CREATE TABLE extension_kv (
    ext    TEXT NOT NULL,
    key    TEXT NOT NULL,
    value  BLOB NOT NULL,
    PRIMARY KEY (ext, key)
);
CREATE TABLE extension_log (
    id       INTEGER PRIMARY KEY,
    ext      TEXT NOT NULL,
    ts_ms    INTEGER NOT NULL,
    level    TEXT NOT NULL,
    message  TEXT NOT NULL
);
CREATE INDEX extension_log_ext ON extension_log (ext, id);
"#;

/// Migration 39: what a signed bundle's signature covers and who made it.
/// `manifest_text` is the manifest file as signed (the `manifest` column is
/// it parsed); `signer` is the publisher's key. NULL for unsigned bundles
/// and those installed before signatures existed.
pub(crate) const SIGNATURE_MIGRATION: &str = r#"
ALTER TABLE extensions ADD COLUMN manifest_text TEXT;
ALTER TABLE extensions ADD COLUMN signature TEXT;
ALTER TABLE extensions ADD COLUMN signer TEXT;
"#;

/// Migration 42: where an extension came from (a registry's name, NULL for
/// files), whether it is pinned, and the version it replaced, kept so that a
/// person can go back to it. Its grants are not kept: see
/// [`Store::install_extension`].
pub(crate) const VERSIONS_MIGRATION: &str = r#"
ALTER TABLE extensions ADD COLUMN source TEXT;
ALTER TABLE extensions ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0;
CREATE TABLE extension_previous (
    id             TEXT PRIMARY KEY,
    name           TEXT NOT NULL,
    version        TEXT NOT NULL,
    description    TEXT NOT NULL,
    manifest       TEXT NOT NULL,
    component      BLOB NOT NULL,
    sha256         TEXT NOT NULL,
    requested      TEXT NOT NULL,
    manifest_text  TEXT,
    signature      TEXT,
    signer         TEXT,
    source         TEXT
);
"#;

/// Migration 43: the values a person gave an extension's settings, as JSON
/// text. `secret` says the value was given as a secret: it is never shown
/// again, whatever a later manifest says about the setting.
pub(crate) const SETTINGS_MIGRATION: &str = r#"
CREATE TABLE extension_settings (
    ext     TEXT NOT NULL,
    name    TEXT NOT NULL,
    value   TEXT NOT NULL,
    secret  INTEGER NOT NULL,
    PRIMARY KEY (ext, name)
);
"#;

/// Log lines kept per extension; older ones are dropped.
pub const EXTENSION_LOG_KEEP: i64 = 1000;
/// Keys one extension may store.
pub const EXTENSION_KV_KEYS: i64 = 10_000;

/// An installed extension, without its component bytes.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StoredExtension {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    /// The manifest as installed (JSON).
    pub manifest: serde_json::Value,
    /// SHA-256 of the component, hex: what the project pins.
    pub sha256: String,
    pub size: i64,
    /// Capabilities the manifest asks for.
    pub requested: Vec<String>,
    /// Capabilities a person granted.
    pub granted: Vec<String>,
    pub enabled: bool,
    pub installed_ms: i64,
    pub updated_ms: i64,
    /// The signature file it was installed with.
    #[serde(skip)]
    pub signature: Option<String>,
    /// The key that signed it.
    #[serde(skip)]
    pub signer: Option<String>,
    /// The registry it was installed from; `None` when from files.
    pub source: Option<String>,
    /// Stays at this version: installing another is refused.
    pub pinned: bool,
    /// The version it replaced, which it can go back to.
    pub previous: Option<String>,
}

/// The manifest and signature of a signed bundle, kept as installed.
#[derive(Debug, Clone, PartialEq)]
pub struct SignedBundle {
    /// The manifest file's text.
    pub manifest_text: String,
    /// The signature file's text.
    pub signature: String,
    /// The publisher's key.
    pub signer: String,
}

impl StoredExtension {
    /// Capabilities asked for and not granted.
    pub fn missing_grants(&self) -> Vec<String> {
        self.requested
            .iter()
            .filter(|c| !self.granted.contains(c))
            .cloned()
            .collect()
    }
}

/// What an install writes.
#[derive(Debug, Clone)]
pub struct NewExtension {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub manifest: serde_json::Value,
    pub component: Vec<u8>,
    pub sha256: String,
    pub requested: Vec<String>,
    /// Granted at install (a person may grant what the manifest asks).
    pub granted: Vec<String>,
    /// Its signature, already checked; `None` for an unsigned bundle.
    pub signed: Option<SignedBundle>,
    /// The registry it comes from.
    pub source: Option<String>,
    /// It is the version kept from before (audited `extension.rollback`).
    pub rollback: bool,
}

/// A setting's value as a person gave it.
#[derive(Clone, PartialEq)]
pub struct SettingValue {
    pub value: serde_json::Value,
    pub secret: bool,
}

impl std::fmt::Debug for SettingValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("SettingValue");
        if self.secret {
            d.field("value", &"(secret)");
        } else {
            d.field("value", &self.value);
        }
        d.field("secret", &self.secret).finish()
    }
}

/// One extension log line.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ExtensionLogLine {
    pub id: i64,
    pub ts_ms: i64,
    pub level: String,
    pub message: String,
}

const COLS: &str = "id, name, version, description, manifest, sha256, length(component), \
                    requested, granted, enabled, installed_ms, updated_ms, signature, signer, \
                    source, pinned, \
                    (SELECT version FROM extension_previous p WHERE p.id = extensions.id)";

pub(crate) fn json_col<T: serde::de::DeserializeOwned>(
    r: &Row<'_>,
    i: usize,
) -> rusqlite::Result<T> {
    let text: String = r.get(i)?;
    serde_json::from_str(&text).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Text, Box::new(e))
    })
}

fn extension(r: &Row<'_>) -> rusqlite::Result<StoredExtension> {
    Ok(StoredExtension {
        id: r.get(0)?,
        name: r.get(1)?,
        version: r.get(2)?,
        description: r.get(3)?,
        manifest: json_col(r, 4)?,
        sha256: r.get(5)?,
        size: r.get(6)?,
        requested: json_col(r, 7)?,
        granted: json_col(r, 8)?,
        enabled: r.get::<_, i64>(9)? != 0,
        installed_ms: r.get(10)?,
        updated_ms: r.get(11)?,
        signature: r.get(12)?,
        signer: r.get(13)?,
        source: r.get(14)?,
        pinned: r.get(15)?,
        previous: r.get(16)?,
    })
}

/// A setting that is not secret; of one that an older version stored here as
/// it is, only that there is one.
fn setting(r: &Row<'_>) -> rusqlite::Result<SettingValue> {
    let secret = r.get(2)?;
    let value = if secret {
        serde_json::Value::Null
    } else {
        json_col(r, 1)?
    };
    Ok(SettingValue { value, secret })
}

fn forget_secrets(tx: &rusqlite::Transaction<'_>, ext: &str) -> Result<(), Error> {
    vault::delete_owner(tx, vault::EXTENSION, ext)
}

fn not_found(id: &str) -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!("no extension {id:?} (oxytalon ext list)"),
    )
}

fn to_json<T: Serialize>(v: &T) -> Result<String, Error> {
    serde_json::to_string(v).map_err(|e| Error::internal(e.to_string()))
}

impl Store {
    /// Install an extension, or replace the one with that id (an update).
    /// Grants carry over to an update; an update that asks for a capability
    /// not granted yet is stored disabled until a person grants it. Grants
    /// were given to whoever made the installed version: when the bundle
    /// comes from another key (or gains or loses its signature) none carry
    /// over and it is stored disabled.
    ///
    /// Its secret settings were typed for that publisher too, so they are
    /// deleted then.
    ///
    /// The bundle it replaces is kept as the previous version. Going back
    /// to it is an install like any other, so it gets the grants that
    /// stand now, never those it had then.
    pub fn install_extension(
        &mut self,
        actor: &Origin,
        x: &NewExtension,
    ) -> Result<StoredExtension, Error> {
        let now = now_ms();
        let tx = self.conn.transaction().map_err(db_err)?;
        let old = tx
            .query_row(
                &format!("SELECT {COLS} FROM extensions WHERE id = ?1"),
                [&x.id],
                extension,
            )
            .optional()
            .map_err(db_err)?;
        let signer = x.signed.as_ref().map(|s| &s.signer);
        let same_signer = old.as_ref().is_none_or(|o| o.signer.as_ref() == signer);
        let mut granted: Vec<String> = match &old {
            Some(o) if same_signer => o.granted.clone(),
            _ => Vec::new(),
        };
        for g in &x.granted {
            if !granted.contains(g) {
                granted.push(g.clone());
            }
        }
        granted.retain(|g| x.requested.contains(g));
        let complete = x.requested.iter().all(|c| granted.contains(c));
        let enabled = old.as_ref().is_some_and(|o| o.enabled) && complete && same_signer;
        let same_bundle = old
            .as_ref()
            .is_some_and(|o| same_signer && o.sha256 == x.sha256 && o.manifest == x.manifest);
        if old.is_some() && !same_bundle {
            tx.execute(
                "INSERT OR REPLACE INTO extension_previous
                    (id, name, version, description, manifest, component, sha256, requested,
                     manifest_text, signature, signer, source)
                 SELECT id, name, version, description, manifest, component, sha256, requested,
                        manifest_text, signature, signer, source
                 FROM extensions WHERE id = ?1",
                [&x.id],
            )
            .map_err(db_err)?;
        }
        if !same_signer {
            forget_secrets(&tx, &x.id)?;
        }
        tx.execute(
            "INSERT INTO extensions (id, name, version, description, manifest, component, sha256,
                                     requested, granted, enabled, installed_ms, updated_ms,
                                     manifest_text, signature, signer, source)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name, version = excluded.version,
                description = excluded.description, manifest = excluded.manifest,
                component = excluded.component, sha256 = excluded.sha256,
                requested = excluded.requested, granted = excluded.granted,
                enabled = excluded.enabled, updated_ms = excluded.updated_ms,
                manifest_text = excluded.manifest_text, signature = excluded.signature,
                signer = excluded.signer, source = excluded.source",
            params![
                x.id,
                x.name,
                x.version,
                x.description,
                x.manifest.to_string(),
                x.component,
                x.sha256,
                to_json(&x.requested)?,
                to_json(&granted)?,
                enabled as i64,
                now,
                x.signed.as_ref().map(|s| &s.manifest_text),
                x.signed.as_ref().map(|s| &s.signature),
                signer,
                x.source,
            ],
        )
        .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            if x.rollback {
                "extension.rollback"
            } else {
                "extension.install"
            },
            &serde_json::json!({
                "id": x.id,
                "version": x.version,
                "sha256": x.sha256,
                "requested": x.requested,
                "granted": granted,
                "replaced": old.as_ref().map(|o| &o.version),
                "enabled": enabled,
                "source": x.source,
                "signer": signer,
                "signer_changed": !same_signer,
            }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        self.cut_log();
        self.extension(&x.id)
    }

    pub fn extensions(&self) -> Result<Vec<StoredExtension>, Error> {
        let mut st = self
            .conn
            .prepare(&format!("SELECT {COLS} FROM extensions ORDER BY id"))
            .map_err(db_err)?;
        st.query_map([], extension)
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)
    }

    pub fn extension(&self, id: &str) -> Result<StoredExtension, Error> {
        self.conn
            .query_row(
                &format!("SELECT {COLS} FROM extensions WHERE id = ?1"),
                [id],
                extension,
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| not_found(id))
    }

    /// The manifest file's text a signed extension was installed with.
    pub fn extension_manifest_text(&self, id: &str) -> Result<Option<String>, Error> {
        self.conn
            .query_row(
                "SELECT manifest_text FROM extensions WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| not_found(id))
    }

    /// The component bytes of extension `id`.
    pub fn extension_component(&self, id: &str) -> Result<Vec<u8>, Error> {
        self.conn
            .query_row(
                "SELECT component FROM extensions WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| not_found(id))
    }

    /// The version `id` replaced, ready to install again. Grants nothing.
    pub fn extension_previous(&self, id: &str) -> Result<NewExtension, Error> {
        self.extension(id)?;
        self.conn
            .query_row(
                "SELECT id, name, version, description, manifest, component, sha256, requested,
                        manifest_text, signature, signer, source
                 FROM extension_previous WHERE id = ?1",
                [id],
                |r| {
                    let signed: (Option<String>, Option<String>, Option<String>) =
                        (r.get(8)?, r.get(9)?, r.get(10)?);
                    Ok(NewExtension {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        version: r.get(2)?,
                        description: r.get(3)?,
                        manifest: json_col(r, 4)?,
                        component: r.get(5)?,
                        sha256: r.get(6)?,
                        requested: json_col(r, 7)?,
                        granted: Vec::new(),
                        signed: match signed {
                            (Some(manifest_text), Some(signature), Some(signer)) => {
                                Some(SignedBundle {
                                    manifest_text,
                                    signature,
                                    signer,
                                })
                            }
                            _ => None,
                        },
                        source: r.get(11)?,
                        rollback: true,
                    })
                },
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("no earlier version of {id} is kept"),
                )
            })
    }

    /// Keep an extension at its version, or let it change again.
    pub fn set_extension_pinned(
        &mut self,
        actor: &Origin,
        id: &str,
        pinned: bool,
    ) -> Result<StoredExtension, Error> {
        let x = self.extension(id)?;
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            "UPDATE extensions SET pinned = ?2 WHERE id = ?1",
            params![id, pinned],
        )
        .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            if pinned {
                "extension.pin"
            } else {
                "extension.unpin"
            },
            &serde_json::json!({ "id": id, "version": x.version, "sha256": x.sha256 }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        self.extension(id)
    }

    /// Replace the granted capabilities (each must be requested). Taking a
    /// grant away disables the extension.
    pub fn set_extension_grants(
        &mut self,
        actor: &Origin,
        id: &str,
        granted: &[String],
    ) -> Result<StoredExtension, Error> {
        let x = self.extension(id)?;
        if let Some(g) = granted.iter().find(|g| !x.requested.contains(g)) {
            return Err(Error::invalid(format!(
                "{id} does not ask for {g:?} (it asks for: {})",
                if x.requested.is_empty() {
                    "nothing".to_string()
                } else {
                    x.requested.join(", ")
                }
            )));
        }
        let complete = x.requested.iter().all(|c| granted.contains(c));
        let enabled = x.enabled && complete;
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            "UPDATE extensions SET granted = ?2, enabled = ?3, updated_ms = ?4 WHERE id = ?1",
            params![id, to_json(&granted)?, enabled as i64, now_ms()],
        )
        .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "extension.grant",
            &serde_json::json!({ "id": id, "granted": granted, "was": x.granted, "enabled": enabled }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        self.extension(id)
    }

    /// Switch an extension on or off. Switching on needs every requested
    /// capability granted.
    pub fn set_extension_enabled(
        &mut self,
        actor: &Origin,
        id: &str,
        enabled: bool,
    ) -> Result<StoredExtension, Error> {
        let x = self.extension(id)?;
        let missing = x.missing_grants();
        if enabled && !missing.is_empty() {
            return Err(Error::permission_denied(format!(
                "{id} asks for {} which is not granted; a person grants it first \
                 (oxytalon ext grant {id} {})",
                missing.join(", "),
                missing.join(" ")
            )));
        }
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            "UPDATE extensions SET enabled = ?2, updated_ms = ?3 WHERE id = ?1",
            params![id, enabled as i64, now_ms()],
        )
        .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            if enabled {
                "extension.enable"
            } else {
                "extension.disable"
            },
            &serde_json::json!({ "id": id, "sha256": x.sha256, "was": x.enabled }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        self.extension(id)
    }

    /// The values given to extension `ext`'s settings, by name; of a secret
    /// only that there is one (its value is null).
    pub fn extension_settings(
        &self,
        ext: &str,
    ) -> Result<std::collections::BTreeMap<String, SettingValue>, Error> {
        let mut st = self
            .conn
            .prepare("SELECT name, value, secret FROM extension_settings WHERE ext = ?1")
            .map_err(db_err)?;
        let mut all: std::collections::BTreeMap<String, SettingValue> = st
            .query_map([ext], |r| Ok((r.get(0)?, setting(r)?)))
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)?;
        let secrets = self.secret_rows()?.into_iter();
        for r in secrets.filter(|r| r.kind == vault::EXTENSION && r.owner == ext) {
            let v = SettingValue {
                value: serde_json::Value::Null,
                secret: true,
            };
            all.insert(r.name, v);
        }
        Ok(all)
    }

    /// One setting's value, to use it.
    pub fn extension_setting(&self, ext: &str, name: &str) -> Result<Option<SettingValue>, Error> {
        if let Some(v) = self.use_secret(&SecretId::new(vault::EXTENSION, ext, name))? {
            return Ok(Some(SettingValue {
                value: serde_json::from_str(&v)
                    .map_err(|e| Error::internal(format!("setting {name}: {e}")))?,
                secret: true,
            }));
        }
        self.conn
            .query_row(
                "SELECT name, value, secret FROM extension_settings WHERE ext = ?1 AND name = ?2",
                [ext, name],
                setting,
            )
            .optional()
            .map_err(db_err)?
            .map(|v| match v.secret {
                true => Err(vault::locked("they still have to be encrypted")),
                false => Ok(v),
            })
            .transpose()
    }

    /// Set (`Some`) or clear (`None`) settings of an extension, all or none.
    /// The audit entry (`extension.settings.set`) holds the values, and of a
    /// secret only that it was set.
    pub fn set_extension_settings(
        &mut self,
        actor: &Origin,
        ext: &str,
        changes: &[(String, Option<SettingValue>)],
    ) -> Result<(), Error> {
        let version = self.extension(ext)?.version;
        let id = |name| SecretId::new(vault::EXTENSION, ext, name);
        let mut sealed = Vec::new();
        for (name, v) in changes {
            if let Some(v) = v
                && v.secret
            {
                sealed.push((name, self.seal(&id(name), &v.value.to_string())?));
            }
        }
        let tx = self.conn.transaction().map_err(db_err)?;
        let mut set = serde_json::Map::new();
        let (mut secrets, mut cleared) = (Vec::new(), Vec::new());
        for (name, v) in changes {
            // A name has one value, whichever type an update gave it.
            vault::delete(&tx, &id(name))?;
            tx.execute(
                "DELETE FROM extension_settings WHERE ext = ?1 AND name = ?2",
                [ext, name],
            )
            .map_err(db_err)?;
            match v {
                Some(v) if v.secret => secrets.push(name),
                Some(v) => {
                    tx.execute(
                        "INSERT INTO extension_settings (ext, name, value, secret)
                         VALUES (?1, ?2, ?3, 0)",
                        params![ext, name, v.value.to_string()],
                    )
                    .map_err(db_err)?;
                    set.insert(name.clone(), v.value.clone());
                }
                None => cleared.push(name),
            }
        }
        for (name, sealed) in &sealed {
            vault::put(&tx, &id(name), sealed, now_ms())?;
        }
        append_audit_tx(
            &tx,
            actor,
            "extension.settings.set",
            &serde_json::json!({
                "id": ext, "version": version, "set": set, "secrets_set": secrets,
                "cleared": cleared,
            }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        self.cut_log();
        Ok(())
    }

    /// Remove an extension. Its stored data, settings and log stay unless
    /// `purge`; its secret settings never do, since the next extension with
    /// this id may be somebody else's.
    pub fn uninstall_extension(
        &mut self,
        actor: &Origin,
        id: &str,
        purge: bool,
    ) -> Result<StoredExtension, Error> {
        let x = self.extension(id)?;
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute("DELETE FROM extensions WHERE id = ?1", [id])
            .map_err(db_err)?;
        tx.execute("DELETE FROM extension_previous WHERE id = ?1", [id])
            .map_err(db_err)?;
        forget_secrets(&tx, id)?;
        if purge {
            tx.execute("DELETE FROM extension_settings WHERE ext = ?1", [id])
                .map_err(db_err)?;
            tx.execute("DELETE FROM extension_kv WHERE ext = ?1", [id])
                .map_err(db_err)?;
            tx.execute("DELETE FROM extension_log WHERE ext = ?1", [id])
                .map_err(db_err)?;
        }
        append_audit_tx(
            &tx,
            actor,
            "extension.uninstall",
            &serde_json::json!({ "id": id, "version": x.version, "sha256": x.sha256, "purge": purge }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        self.cut_log();
        Ok(x)
    }

    pub fn extension_kv_get(&self, ext: &str, key: &str) -> Result<Option<Vec<u8>>, Error> {
        self.conn
            .query_row(
                "SELECT value FROM extension_kv WHERE ext = ?1 AND key = ?2",
                params![ext, key],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)
    }

    /// Store a value; refused past [`EXTENSION_KV_KEYS`] keys.
    pub fn extension_kv_set(&mut self, ext: &str, key: &str, value: &[u8]) -> Result<(), String> {
        let exists: bool = self
            .conn
            .query_row(
                "SELECT 1 FROM extension_kv WHERE ext = ?1 AND key = ?2",
                params![ext, key],
                |_| Ok(()),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .is_some();
        if !exists {
            let n: i64 = self
                .conn
                .query_row(
                    "SELECT count(*) FROM extension_kv WHERE ext = ?1",
                    [ext],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())?;
            if n >= EXTENSION_KV_KEYS {
                return Err(format!("at most {EXTENSION_KV_KEYS} keys"));
            }
        }
        self.conn
            .execute(
                "INSERT INTO extension_kv (ext, key, value) VALUES (?1, ?2, ?3)
                 ON CONFLICT(ext, key) DO UPDATE SET value = excluded.value",
                params![ext, key, value],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn extension_kv_delete(&mut self, ext: &str, key: &str) -> Result<(), Error> {
        self.conn
            .execute(
                "DELETE FROM extension_kv WHERE ext = ?1 AND key = ?2",
                params![ext, key],
            )
            .map(|_| ())
            .map_err(db_err)
    }

    /// Keys an extension has stored.
    pub fn extension_kv_count(&self, ext: &str) -> Result<i64, Error> {
        self.conn
            .query_row(
                "SELECT count(*) FROM extension_kv WHERE ext = ?1",
                [ext],
                |r| r.get(0),
            )
            .map_err(db_err)
    }

    /// Append a log line, keeping the newest [`EXTENSION_LOG_KEEP`].
    pub fn extension_log_append(
        &mut self,
        ext: &str,
        level: &str,
        message: &str,
    ) -> Result<(), Error> {
        let id = {
            self.conn
                .execute(
                    "INSERT INTO extension_log (ext, ts_ms, level, message) VALUES (?1, ?2, ?3, ?4)",
                    params![ext, now_ms(), level, message],
                )
                .map_err(db_err)?;
            self.conn.last_insert_rowid()
        };
        if id % 100 == 0 {
            self.conn
                .execute(
                    "DELETE FROM extension_log WHERE ext = ?1 AND id <= (
                        SELECT id FROM extension_log WHERE ext = ?1
                        ORDER BY id DESC LIMIT 1 OFFSET ?2)",
                    params![ext, EXTENSION_LOG_KEEP],
                )
                .map_err(db_err)?;
        }
        Ok(())
    }

    /// The newest `limit` log lines of an extension, oldest first.
    pub fn extension_log(&self, ext: &str, limit: u32) -> Result<Vec<ExtensionLogLine>, Error> {
        let mut st = self
            .conn
            .prepare(
                "SELECT id, ts_ms, level, message FROM extension_log WHERE ext = ?1
                 ORDER BY id DESC LIMIT ?2",
            )
            .map_err(db_err)?;
        let mut v: Vec<ExtensionLogLine> = st
            .query_map(params![ext, limit.min(EXTENSION_LOG_KEEP as u32)], |r| {
                Ok(ExtensionLogLine {
                    id: r.get(0)?,
                    ts_ms: r.get(1)?,
                    level: r.get(2)?,
                    message: r.get(3)?,
                })
            })
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)?;
        v.reverse();
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new(id: &str, requested: &[&str], granted: &[&str]) -> NewExtension {
        NewExtension {
            id: id.into(),
            name: "Test".into(),
            version: "0.1.0".into(),
            description: "d".into(),
            manifest: serde_json::json!({ "id": id }),
            component: b"\0asm".to_vec(),
            sha256: "ab".repeat(32),
            requested: requested.iter().map(|s| s.to_string()).collect(),
            granted: granted.iter().map(|s| s.to_string()).collect(),
            signed: None,
            source: None,
            rollback: false,
        }
    }

    fn signed(mut x: NewExtension, signer: &str) -> NewExtension {
        x.signed = Some(SignedBundle {
            manifest_text: "text".into(),
            signature: "sig".into(),
            signer: signer.into(),
        });
        x
    }

    #[test]
    fn secret_settings_never_pass_to_another_signer() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = crate::vault::testing::store(dir.path());
        let me = Origin::User("t".into());
        let val = |v: &str, secret| {
            Some(SettingValue {
                value: v.into(),
                secret,
            })
        };
        let give = |s: &mut Store| {
            s.set_extension_settings(
                &me,
                "jwt",
                &[
                    ("key".into(), val("hunter2", true)),
                    ("path".into(), val("/api", false)),
                ],
            )
            .unwrap();
        };
        let names = |s: &Store| -> Vec<String> {
            s.extension_settings("jwt").unwrap().into_keys().collect()
        };
        assert!(s.set_extension_settings(&me, "jwt", &[]).is_err());
        let base = new("jwt", &[], &[]);
        s.install_extension(&me, &signed(base.clone(), "a"))
            .unwrap();
        give(&mut s);
        let x = s.extension_setting("jwt", "key").unwrap().unwrap();
        assert!(x.secret && x.value == "hunter2");
        assert!(!format!("{x:?}").contains("hunter2"));
        // The same publisher's update keeps both.
        s.install_extension(&me, &signed(base.clone(), "a"))
            .unwrap();
        assert_eq!(names(&s), ["key", "path"]);
        // Another publisher, and no publisher at all, get no secret.
        for next in [
            signed(base.clone(), "b"),
            base.clone(),
            signed(base.clone(), "a"),
        ] {
            s.install_extension(&me, &next).unwrap();
            assert_eq!(names(&s), ["path"], "{next:?}");
            give(&mut s);
        }
        // Nor does whoever comes after an uninstall.
        s.uninstall_extension(&me, "jwt", false).unwrap();
        assert_eq!(names(&s), ["path"]);
        s.install_extension(&me, &base).unwrap();
        give(&mut s);
        s.uninstall_extension(&me, "jwt", true).unwrap();
        assert!(names(&s).is_empty());
        let audit = format!("{:?}", s.audit_entries(1000).unwrap());
        assert!(audit.contains("extension.settings.set") && audit.contains("/api"));
        assert!(!audit.contains("hunter2"), "{audit}");
    }

    #[test]
    fn grants_never_pass_to_another_signer() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let me = Origin::User("t".into());
        let base = new("jwt", &["log"], &[]);
        let with_log = new("jwt", &["log"], &["log"]);
        s.install_extension(&me, &signed(with_log, "a")).unwrap();
        s.set_extension_enabled(&me, "jwt", true).unwrap();
        // The same signer's update keeps both the grant and the switch.
        let x = s
            .install_extension(&me, &signed(base.clone(), "a"))
            .unwrap();
        assert!(x.enabled && x.missing_grants().is_empty());
        assert_eq!(x.signer.as_deref(), Some("a"));
        assert_eq!(
            s.extension_manifest_text("jwt").unwrap().as_deref(),
            Some("text")
        );
        // Another signer, no signature, then a signature again: neither.
        for next in [
            signed(base.clone(), "b"),
            base.clone(),
            signed(base.clone(), "b"),
        ] {
            let x = s.install_extension(&me, &next).unwrap();
            assert!(!x.enabled && x.granted.is_empty(), "{next:?}");
            s.set_extension_grants(&me, "jwt", &["log".into()]).unwrap();
            s.set_extension_enabled(&me, "jwt", true).unwrap();
        }
        // Even one that asks for nothing does not start by itself.
        let x = s
            .install_extension(&me, &signed(new("jwt", &[], &[]), "c"))
            .unwrap();
        assert!(!x.enabled);
    }

    #[test]
    fn install_grant_enable_update_and_uninstall() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let me = Origin::User("t".into());
        let x = s
            .install_extension(&me, &new("jwt", &["log", "storage"], &["log"]))
            .unwrap();
        assert!(!x.enabled);
        assert_eq!(x.missing_grants(), vec!["storage".to_string()]);
        // Enabling needs every grant.
        let e = s.set_extension_enabled(&me, "jwt", true).unwrap_err();
        assert_eq!(e.code, ErrorCode::PermissionDenied);
        // A grant must be asked for.
        assert!(s.set_extension_grants(&me, "jwt", &["net".into()]).is_err());
        s.set_extension_grants(&me, "jwt", &["log".into(), "storage".into()])
            .unwrap();
        assert!(s.set_extension_enabled(&me, "jwt", true).unwrap().enabled);
        assert_eq!(s.extension_component("jwt").unwrap(), b"\0asm");

        // An update asking for the same stays on; one asking for more is
        // stored disabled until granted.
        let x = s
            .install_extension(&me, &new("jwt", &["log", "storage"], &[]))
            .unwrap();
        assert!(x.enabled);
        let x = s
            .install_extension(&me, &new("jwt", &["log", "storage", "oast"], &[]))
            .unwrap();
        assert!(!x.enabled);
        assert_eq!(x.missing_grants(), vec!["oast".to_string()]);

        // Data stays after uninstall, unless purged.
        s.extension_kv_set("jwt", "k", b"v").unwrap();
        s.extension_log_append("jwt", "info", "hi").unwrap();
        s.uninstall_extension(&me, "jwt", false).unwrap();
        assert_eq!(s.extension("jwt").unwrap_err().code, ErrorCode::NotFound);
        assert_eq!(s.extension_kv_get("jwt", "k").unwrap(), Some(b"v".to_vec()));
        s.install_extension(&me, &new("jwt", &[], &[])).unwrap();
        s.uninstall_extension(&me, "jwt", true).unwrap();
        assert_eq!(s.extension_kv_get("jwt", "k").unwrap(), None);
        assert!(s.extension_log("jwt", 10).unwrap().is_empty());

        let actions: Vec<String> = s
            .audit_entries(20)
            .unwrap()
            .into_iter()
            .map(|a| a.action)
            .collect();
        for a in [
            "extension.install",
            "extension.grant",
            "extension.enable",
            "extension.uninstall",
        ] {
            assert!(actions.iter().any(|x| x == a), "{a} in {actions:?}");
        }
    }

    #[test]
    fn going_back_brings_no_grant_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let me = Origin::User("t".into());
        let version = |v: &str, asks: &[&str], component: &[u8]| {
            let mut x = signed(new("jwt", asks, &[]), "a");
            (x.version, x.sha256, x.component) = (v.into(), v.repeat(8), component.to_vec());
            x
        };
        let mut one = version("1.0.0", &["log", "storage"], b"one");
        one.granted = vec!["log".into(), "storage".into()];
        s.install_extension(&me, &one).unwrap();
        assert_eq!(
            s.extension_previous("jwt").unwrap_err().code,
            ErrorCode::NotFound
        );
        // The same bundle again replaces nothing.
        assert_eq!(s.install_extension(&me, &one).unwrap().previous, None);
        s.set_extension_enabled(&me, "jwt", true).unwrap();
        let x = s
            .install_extension(&me, &version("2.0.0", &["log"], b"two"))
            .unwrap();
        assert!(x.enabled);
        assert_eq!(x.previous.as_deref(), Some("1.0.0"));

        let back = s.extension_previous("jwt").unwrap();
        assert_eq!(
            (back.component.as_slice(), back.signed.is_some()),
            (&b"one"[..], true)
        );
        let x = s.install_extension(&me, &back).unwrap();
        // 2.0.0 did not have `storage`, so 1.0.0 has to be given it again.
        assert_eq!((x.version.as_str(), x.enabled), ("1.0.0", false));
        assert_eq!(x.missing_grants(), vec!["storage".to_string()]);
        assert_eq!(x.previous.as_deref(), Some("2.0.0"), "and forth again");

        assert!(s.set_extension_pinned(&me, "jwt", true).unwrap().pinned);
        s.uninstall_extension(&me, "jwt", false).unwrap();
        let x = s.install_extension(&me, &one).unwrap();
        assert!(
            !x.pinned && x.previous.is_none(),
            "nothing outlives a removal"
        );
        let actions: Vec<String> = s
            .audit_entries(20)
            .unwrap()
            .into_iter()
            .map(|a| a.action)
            .collect();
        assert!(actions.iter().any(|a| a == "extension.rollback"));
        assert!(actions.iter().any(|a| a == "extension.pin"));
    }

    #[test]
    fn the_log_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        for i in 0..(EXTENSION_LOG_KEEP + 250) {
            s.extension_log_append("x", "info", &format!("line {i}"))
                .unwrap();
        }
        let n: i64 = s
            .conn
            .query_row("SELECT count(*) FROM extension_log", [], |r| r.get(0))
            .unwrap();
        assert!(n <= EXTENSION_LOG_KEEP + 100, "{n}");
        let last = s.extension_log("x", 5).unwrap();
        assert_eq!(
            last.last().unwrap().message,
            format!("line {}", EXTENSION_LOG_KEEP + 249)
        );
    }
}
