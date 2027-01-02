//! Encrypting a project that exists, and giving an encrypted one a new key.
//!
//! Both write the whole project again, encrypted with a key it never had,
//! and put that in the place of the old files ([`oxytalon_store::moving`],
//! which says what happens when it is stopped). So they need the project for
//! themselves: no daemon runs on it. What had the old key, or a copy of the
//! old files, opens that copy and nothing of what is stored from then on.

use std::path::Path;

use oxytalon_model::{Error, ErrorCode};
use oxytalon_store::access::AsItIs;
use oxytalon_store::{Cipher, moving};
use serde::Serialize;

use crate::keys::{self, KeyPlace, KeyStatus, ProjectVault};
use crate::lock::Owner;
use crate::templates::PROJECT_CHECKS_DIR;
use crate::{data_key, opening};

#[derive(Default)]
pub struct EncryptReq {
    /// Else the one the project has, or the default.
    pub cipher: Option<Cipher>,
    /// Who keeps the key. Else who keeps it now, or whoever keeps the keys
    /// of new projects.
    pub holder: Option<String>,
    /// The new passphrase, for the holder of that name.
    pub passphrase: Option<String>,
    /// The passphrase the project is under now.
    pub current: Option<String>,
    /// The project is encrypted already, and gets a new key.
    pub again: bool,
    /// Leave out recorded bodies that cannot be read any more.
    pub skip_damaged: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Encrypted {
    pub keys: KeyStatus,
    /// Recorded bodies that were damaged and are left out.
    pub damaged: Vec<String>,
    /// It had a recovery key, which does not open what there is now.
    pub recovery_key_ended: bool,
    /// Files in its directory that are no part of it and can still be read,
    /// by their paths in it.
    pub readable: Vec<String>,
}

/// What a person has to be asked before [`encrypt_project`] can start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Needs {
    pub encrypted: bool,
    /// The passphrase it is under now.
    pub passphrase: bool,
    /// Its recovery key does as well.
    pub recovery_key: bool,
}

fn conflict(m: impl Into<String>) -> Error {
    Error::new(ErrorCode::Conflict, m)
}

/// Look at a project that nobody uses, without changing what is in it.
pub fn needs(project: &Path, place: KeyPlace) -> Result<Needs, Error> {
    let _lock = opening::begin(project)?;
    let vault = ProjectVault::at(place);
    let store = data_key::open(project, &vault, false, None);
    let encrypted = vault.status().encrypted;
    match store {
        Ok(mut store) => keys::open(&vault, &mut store)?,
        Err(e) if !encrypted => return Err(e),
        // Said again, and better, when it is opened in earnest.
        Err(_) => {}
    }
    let keys = vault.status();
    Ok(Needs {
        encrypted,
        passphrase: keys.needs_passphrase,
        recovery_key: keys.recovery_key,
    })
}

/// For tests: a connection to the database of `project`, encrypted or not,
/// which brings nothing in it up to date.
#[doc(hidden)]
pub fn database_as_it_is(project: &Path, place: KeyPlace) -> Result<AsItIs, Error> {
    data_key::as_it_is(project, place)
}

/// What lies in the directory of an encrypted project and is not encrypted,
/// but for what has to be (the stub, the lock) and a person's own templates.
fn readable(project: &Path) -> Vec<String> {
    fn walk(dir: &Path, under: &str, list: &mut Vec<String>) {
        for f in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = format!("{under}{}", f.file_name().to_string_lossy());
            let ours = ["project.db", "data.db", "data.db-wal", "data.db-shm"];
            if ours.contains(&&*name)
                || matches!(&*name, "blobs" | PROJECT_CHECKS_DIR | "run/engine.lock")
            {
                continue;
            }
            match f.file_type() {
                Ok(t) if t.is_dir() => walk(&f.path(), &format!("{name}/"), list),
                // A socket has nothing in it, and neither has an emptied log.
                Ok(t) if t.is_file() && f.metadata().is_ok_and(|m| m.len() == 0) => {}
                Ok(t) if t.is_file() || t.is_symlink() => list.push(name),
                Ok(_) => {}
                Err(_) => list.push(name),
            }
        }
    }
    let mut list = Vec::new();
    walk(project, "", &mut list);
    list.sort();
    list
}

/// Encrypt `project`, or encrypt it again with a new key.
/// `progress` is told how many of how many bytes are done.
pub fn encrypt_project(
    project: &Path,
    owner: &Owner,
    req: &EncryptReq,
    place: KeyPlace,
    progress: &(dyn Fn(u64, u64) + Sync),
) -> Result<Encrypted, Error> {
    let actor = owner.origin();
    if let Some(holder) = &req.holder {
        keys::check_holder(holder, req.passphrase.as_deref())?;
    } else if req.passphrase.is_some() {
        return Err(Error::invalid("a passphrase for which holder?"));
    }
    let _lock = opening::begin(project)?;
    let was = ProjectVault::at(place.clone());
    let current = req.current.as_deref();
    let mut from = data_key::open(project, &was, true, current)?;
    let before = was.status();
    match (before.encrypted, req.again) {
        (true, false) => {
            return Err(conflict(
                "this project is encrypted already. To give it a new key, use `oxytalon encrypt --again`",
            ));
        }
        (false, true) => {
            return Err(conflict(
                "this project is not encrypted yet: leave --again out",
            ));
        }
        _ => {}
    }
    keys::open(&was, &mut from)?;
    if let (true, Some(p)) = (was.status().needs_passphrase, current) {
        was.open_secrets(&mut from, p)?;
    }
    if was.is_locked() {
        let why = was.status().problem.unwrap_or_default();
        return Err(conflict(format!(
            "the stored secrets cannot be encrypted again: {why}"
        )));
    }

    let now = ProjectVault::at(place);
    let keeps = match &req.holder {
        Some(h) => Some(now.keeps(h, req.passphrase.as_deref(), true)?),
        None => was.keeps_now(),
    };
    let had = before.encrypted.then(|| was.cipher());
    let cipher = req.cipher.or(had).unwrap_or_default();
    let (key, row) = now.new_data_key(cipher, keeps)?;
    let mut copy = from.copy_encrypted(
        data_key::access(cipher, &key),
        &moving::Options {
            skip_damaged: req.skip_damaged,
            progress,
        },
    )?;
    now.take_secrets(&was, copy.store(), actor)?;
    let damaged = std::mem::take(&mut copy.damaged);
    copy.store().append_audit(
        actor,
        "project.encrypt",
        &serde_json::json!({
            "again": req.again,
            "cipher": cipher.name(),
            "holder": row.holder,
            "damaged": damaged,
        }),
        "ok",
    )?;
    copy.take_place(from, &row)?;
    Ok(Encrypted {
        keys: now.status(),
        damaged,
        recovery_key_ended: before.recovery_key,
        readable: readable(project),
    })
}
