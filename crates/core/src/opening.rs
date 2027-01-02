//! Opening a project, or waiting for the person who has its key.
//!
//! An encrypted project whose key is under a passphrase, or in a keychain
//! that wants to ask, cannot be read at all before somebody helps. It is
//! then *locked*: its lock is taken, so that nobody else opens or moves it,
//! and nothing else happens. Nothing is stored and nothing is sent, since
//! there is no store and no scope.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_net::Resolver;
use oxytalon_store::{Store, access, moving};

use crate::keys::{KeyPlace, KeyStatus, PASSPHRASE, ProjectVault};
use crate::{Engine, SystemScopeSource, data_key, lock_project, tighten_project};

/// Take the lock of `project`, and finish or undo a move to encrypted files
/// that was stopped ([`moving`]). Everything that opens a project begins
/// here.
pub(crate) fn begin(project: &Path) -> Result<File, Error> {
    if project.join(moving::WORK).symlink_metadata().is_err() {
        // Before the lock makes a directory in what is no project.
        access::sealed(project)?;
    }
    let lock = lock_project(project)?;
    moving::settle(project)?;
    oxytalon_store::backup::tidy(project);
    crate::pipes::tidy(project);
    tighten_project(project);
    Ok(lock)
}

pub enum Opening {
    Open(Arc<Engine>),
    Locked(Locked),
}

/// A project that waits for its key.
pub struct Locked {
    project: PathBuf,
    system: SystemScopeSource,
    resolver: Resolver,
    mode: String,
    vault: Arc<ProjectVault>,
    lock: Arc<File>,
    /// Wrong passphrases so far.
    wrong: AtomicU32,
}

pub(crate) fn start(
    project: &Path,
    system: SystemScopeSource,
    resolver: Resolver,
    mode: &str,
    place: KeyPlace,
) -> Result<Opening, Error> {
    let lock = Arc::new(begin(project)?);
    let vault = ProjectVault::at(place);
    match data_key::open(project, &vault, false, None) {
        Ok(store) => {
            let on = (store, vault);
            Engine::run(project, on, lock, system, resolver, mode).map(Opening::Open)
        }
        Err(e) => {
            let status = vault.status();
            if !status.needs_passphrase && !status.can_ask {
                return Err(e);
            }
            tracing::warn!("{}", e.message);
            Ok(Opening::Locked(Locked {
                project: project.to_path_buf(),
                system,
                resolver,
                mode: mode.into(),
                vault,
                lock,
                wrong: AtomicU32::new(0),
            }))
        }
    }
}

impl Engine {
    /// [`Engine::open`] for a program that can wait for a person.
    pub fn start(
        project: &Path,
        system: SystemScopeSource,
        resolver: Resolver,
        mode: &str,
    ) -> Result<Opening, Error> {
        start(project, system, resolver, mode, KeyPlace::Account)
    }

    /// The same with keys kept somewhere else, for tests.
    #[doc(hidden)]
    pub fn start_with(
        project: &Path,
        system: SystemScopeSource,
        resolver: Resolver,
        mode: &str,
        place: KeyPlace,
    ) -> Result<Opening, Error> {
        start(project, system, resolver, mode, place)
    }
}

impl Locked {
    pub fn project(&self) -> &Path {
        &self.project
    }

    pub fn status(&self) -> KeyStatus {
        self.vault.status()
    }

    /// The answer to everything but unlocking.
    pub fn refusal(&self) -> Error {
        let s = self.status();
        let how = match (s.needs_passphrase, s.holder == PASSPHRASE, s.problem) {
            (true, true, _) | (_, _, None) => " and its passphrase".into(),
            (_, _, Some(why)) => format!(" ({why})"),
        };
        Error::new(
            ErrorCode::Conflict,
            format!(
                "this project is encrypted and locked: with the daemon running, a person opens it with `oxytalon secrets unlock`{how}"
            ),
        )
    }

    /// Open the project with the help of a person (person-only): the
    /// passphrase of its key, or an answer to the keychain. Slow, and not for
    /// a thread of the runtime. Needs a runtime, as [`Engine::open`] does.
    pub fn open(&self, actor: &Origin, passphrase: Option<&str>) -> Result<Arc<Engine>, Error> {
        crate::agent::human_only(actor, "unlock the project")?;
        let store: Store = data_key::open(&self.project, &self.vault, true, passphrase)
            .inspect_err(|e| {
                if e.code == ErrorCode::PermissionDenied {
                    let wrong = self.wrong.fetch_add(1, Relaxed) + 1;
                    tracing::warn!(%actor, wrong, "wrong passphrase for the project");
                }
            })?;
        let engine = Engine::run(
            &self.project,
            (store, self.vault.clone()),
            self.lock.clone(),
            self.system.clone(),
            self.resolver.clone(),
            &self.mode,
        )?;
        engine.store().append_audit(
            actor,
            "project.unlock",
            &serde_json::json!({ "wrong_before": self.wrong.load(Relaxed) }),
            "ok",
        )?;
        Ok(engine)
    }
}
