//! Where the project's CA is kept: the certificate in a setting, its key and
//! the leaf key among the encrypted secrets.
//!
//! Older versions kept all of it in `<project>/ca/`. That is moved when the
//! project opens, or as soon as the key of the secrets is there; until then
//! it is used from the files, which is no worse than it was. **A CA whose
//! keys cannot be read is never replaced by itself**: browsers trust it, and
//! what is away may come back.

use std::path::Path;

use oxytalon_model::{Error, Origin};
use oxytalon_proxy::ca::{KEY_FILES, remove_files};
use oxytalon_proxy::{CaParts, CertificateAuthority};
use oxytalon_store::Store;
use oxytalon_store::vault::{self, KeepSecret, PROJECT, SecretId};
use serde::{Deserialize, Serialize};

pub(crate) const CA_KEY: &str = "ca_key";
pub(crate) const LEAF_KEY: &str = "leaf_key";

const SETTING: &str = "ca";

/// What of the CA is no secret.
#[derive(Serialize, Deserialize)]
struct Public {
    cert_pem: String,
    imported: bool,
}

/// The CA in the store. `None`: there is none, or its keys were forgotten.
fn stored(store: &Store) -> Result<Option<CertificateAuthority>, Error> {
    let Some(public) = store.setting(SETTING)? else {
        return Ok(None);
    };
    let key = |name| store.use_secret(&SecretId::new(vault::CA, PROJECT, name));
    let (Some(key_pem), Some(leaf_key_pem)) = (key(CA_KEY)?, key(LEAF_KEY)?) else {
        return Ok(None);
    };
    let Public { cert_pem, imported } =
        serde_json::from_value(public).map_err(|e| Error::internal(format!("stored CA: {e}")))?;
    CertificateAuthority::from_parts(&CaParts {
        cert_pem,
        key_pem,
        leaf_key_pem,
        imported,
    })
    .map(Some)
}

/// Whether the store has a CA, readable or not.
pub(crate) fn is_stored(store: &Store) -> Result<bool, Error> {
    Ok(store.secret_rows()?.iter().any(|r| r.kind == vault::CA))
}

/// Store `ca` in the place of the one there is.
pub(crate) fn save(
    store: &mut Store,
    actor: &Origin,
    ca: &CertificateAuthority,
    action: &str,
    args: &serde_json::Value,
) -> Result<(), Error> {
    let parts = ca.parts();
    let public = Public {
        cert_pem: parts.cert_pem,
        imported: parts.imported,
    };
    let public = serde_json::to_value(public).map_err(|e| Error::internal(e.to_string()))?;
    let keep =
        [(CA_KEY, parts.key_pem), (LEAF_KEY, parts.leaf_key_pem)].map(|(name, value)| KeepSecret {
            owner: PROJECT.into(),
            name,
            value: Some(value),
        });
    store.set_setting_with_secrets(actor, SETTING, &public, action, args, vault::CA, &keep)
}

/// Forget the keys. The next use makes a new CA.
pub(crate) fn forget(store: &mut Store, actor: &Origin) -> Result<(), Error> {
    store.set_setting_with_secrets(
        actor,
        SETTING,
        &serde_json::Value::Null,
        "ca.forget",
        &serde_json::json!({}),
        vault::CA,
        &[],
    )
}

/// The project's CA, made when it has none.
pub(crate) fn load(store: &mut Store) -> Result<CertificateAuthority, Error> {
    if let Some(ca) = stored(store)? {
        return Ok(ca);
    }
    if let Some(ca) = CertificateAuthority::from_files(store.dir())? {
        return Ok(ca);
    }
    let ca = CertificateAuthority::create()?;
    save(store, &Origin::System, &ca, "ca.create", &about(&ca))?;
    Ok(ca)
}

/// The CA for the audit log.
fn about(ca: &CertificateAuthority) -> serde_json::Value {
    serde_json::json!({ "sha256": crate::proxy::hex(&ca.cert_sha256()) })
}

/// Whether there are files of an older version to move.
pub(crate) fn to_move(store: &Store) -> Result<bool, Error> {
    Ok(has_files(store.dir()) && !is_stored(store)?)
}

fn has_files(project: &Path) -> bool {
    KEY_FILES
        .iter()
        .any(|f| project.join("ca").join(f).exists())
        || project.join("ca").join("next").exists()
}

/// Move a CA that is still in files into the store: how many keys.
pub(crate) fn move_files(store: &mut Store) -> Result<usize, Error> {
    let project = store.dir().to_path_buf();
    if !has_files(&project) {
        return Ok(0);
    }
    if is_stored(store)? {
        // Left by a crash after the keys were stored, or put there since.
        let same = match (stored(store), CertificateAuthority::from_files(&project)) {
            (Ok(Some(a)), Ok(Some(b))) => a.parts() == b.parts(),
            _ => false,
        };
        if same {
            remove_files(&project)?;
        } else {
            tracing::warn!(
                "{} holds keys of another CA than the project's; they are not used",
                project.join("ca").display()
            );
        }
        return Ok(0);
    }
    let Some(ca) = CertificateAuthority::from_files(&project)? else {
        return Ok(0);
    };
    save(store, &Origin::System, &ca, "ca.encrypt", &about(&ca))?;
    remove_files(&project)?;
    Ok(KEY_FILES.len())
}
