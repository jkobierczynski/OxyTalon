//! The keys that stored secrets are encrypted with.
//!
//! Each project has a key of its own; the store has it only wrapped with the
//! key of a **holder**. The one holder now is the key file: 32 random bytes
//! per account, on the daemon's host and outside every project, readable by
//! that account alone. A project that is copied, backed up or shared without
//! it gives none of its secrets away.
//!
//! What must stay true:
//! - **Nothing is stored unencrypted because a key is missing.** Without its
//!   key a project is *locked*: it opens and works, but no stored secret can
//!   be read, and none can be added.
//! - **A key file is never replaced.** One that is damaged is an error, and
//!   one that is gone is never made anew for a project that has secrets.
//! - Every encrypted text is bound to its place, so moving one to another
//!   owner or name makes it unreadable.
//!
//! It is no wall inside the account: any program of the same account can
//! read the key file. It protects the project's files wherever they go.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use oxytalon_model::{Error, ErrorCode};
use oxytalon_store::Store;
use oxytalon_store::vault::{KeyRow, SecretId, Vault, locked};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::Engine;

/// Names another key file. Its value is a path, never a key.
pub const ENV: &str = "OXYTALON_KEY_FILE";
/// The key file as a holder of project keys.
pub const KEY_FILE: &str = "key-file";

const FILE_NAME: &str = "secret.key";
const HEADER: &str = "oxytalon-key-v1 ";
const KEY_LEN: usize = 32;
/// The first byte of every encrypted text.
const FORMAT: u8 = 1;
/// A key file is one short line.
const MAX_FILE: u64 = 4096;

/// Where the key file is, or would be.
pub fn default_file() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(ENV).filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(p));
    }
    Some(crate::defaults::user_dir()?.join(FILE_NAME))
}

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut b = [0; N];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| Error::internal("the system gives no random bytes"))?;
    Ok(b)
}

fn cipher(key: &[u8; KEY_LEN]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).expect("a key of 32 bytes"))
}

/// Format byte, nonce, encrypted text and tag. The nonce is random: a key
/// would need billions of texts before two of them are likely to meet.
fn encrypt(key: &LessSafeKey, place: &str, text: &[u8]) -> Result<Vec<u8>, Error> {
    let nonce = random::<NONCE_LEN>()?;
    let mut body = text.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(place.as_bytes()),
        &mut body,
    )
    .map_err(|_| Error::internal("a secret could not be encrypted"))?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + body.len());
    out.push(FORMAT);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    Ok(out)
}

/// `None`: another key, another place, or changed since.
fn decrypt(key: &LessSafeKey, place: &str, sealed: &[u8]) -> Option<Vec<u8>> {
    let (&FORMAT, rest) = sealed.split_first()? else {
        return None;
    };
    let (nonce, body) = rest.split_at_checked(NONCE_LEN)?;
    let mut body = body.to_vec();
    let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
    let n = key
        .open_in_place(nonce, Aad::from(place.as_bytes()), &mut body)
        .ok()?
        .len();
    body.truncate(n);
    Some(body)
}

/// Tells one key from another and says nothing about it.
fn key_ref(key: &[u8; KEY_LEN]) -> String {
    let mut h = Sha256::new();
    h.update(b"oxytalon key ref");
    h.update(key);
    hex::encode(&h.finalize()[..8])
}

fn wrapped_place(holder: &str) -> String {
    format!("project-key:{holder}")
}

fn no_place() -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!("no place for the key file: set {ENV} or HOME"),
    )
}

fn cannot(what: &str, file: &Path, e: &std::io::Error) -> Error {
    Error::internal(format!(
        "cannot {what} the key file {}: {e}",
        file.display()
    ))
}

/// Read a key file; `None` when there is none.
fn read_file(file: &Path) -> Result<Option<[u8; KEY_LEN]>, Error> {
    let meta = match std::fs::metadata(file) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(cannot("read", file, &e)),
    };
    let damaged = || {
        Error::invalid(format!(
            "{} is not a key file of OxyTalon, or it is damaged; it is left as it is",
            file.display()
        ))
    };
    if meta.len() > MAX_FILE {
        return Err(damaged());
    }
    keep_private(file, &meta);
    let text = std::fs::read_to_string(file).map_err(|e| match e.kind() {
        std::io::ErrorKind::InvalidData => damaged(),
        _ => cannot("read", file, &e),
    })?;
    text.trim()
        .strip_prefix(HEADER)
        .and_then(|b| BASE64.decode(b).ok())
        .and_then(|b| b.try_into().ok())
        .map(Some)
        .ok_or_else(damaged)
}

/// Take a key file that others can read back from them. Who had read it by
/// then still has the key, so it is said.
#[cfg(unix)]
fn keep_private(file: &Path, meta: &std::fs::Metadata) {
    use std::os::unix::fs::PermissionsExt;
    if meta.permissions().mode() & 0o077 == 0 {
        return;
    }
    match std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)) {
        Ok(()) => tracing::warn!(
            file = %file.display(),
            "other accounts could read the key file; made owner-only"
        ),
        Err(e) => tracing::warn!(
            file = %file.display(), error = %e,
            "other accounts can read the key file"
        ),
    }
}

#[cfg(windows)]
fn keep_private(file: &Path, _: &std::fs::Metadata) {
    match oxytalon_winsec::restrict_to_owner(file, false) {
        Ok(Some(before)) => tracing::warn!(
            file = %file.display(), %before,
            "the key file was not owner-only; made owner-only"
        ),
        Ok(None) => {}
        Err(e) => tracing::warn!(
            file = %file.display(), error = %e,
            "cannot make the key file owner-only"
        ),
    }
}

#[cfg(not(any(unix, windows)))]
fn keep_private(_: &Path, _: &std::fs::Metadata) {}

/// The key in `file`, made when there is none. Daemons of two projects may
/// do this at once: the first one's key counts for both.
fn read_or_create(file: &Path) -> Result<[u8; KEY_LEN], Error> {
    if let Some(k) = read_file(file)? {
        return Ok(k);
    }
    let fail = |e: std::io::Error| cannot("write", file, &e);
    let dir = file.parent().filter(|d| !d.as_os_str().is_empty());
    if let Some(dir) = dir {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(dir).map_err(fail)?;
    }
    let mut name = file.file_name().ok_or_else(no_place)?.to_os_string();
    name.push(format!(".{}.tmp", hex::encode(random::<8>()?)));
    let tmp = file.with_file_name(name);
    let made = write_new(&tmp, &random()?).and_then(|()| {
        // A link never replaces a file that is there, as a rename would.
        std::fs::hard_link(&tmp, file)
    });
    let made = match made {
        // A file system without hard links.
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists && tmp.exists() => {
            write_new(file, &random()?)
        }
        r => r,
    };
    let _ = std::fs::remove_file(&tmp);
    match made {
        Ok(()) => {
            tracing::info!(file = %file.display(), "made the key that stored secrets are encrypted with")
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(fail(e)),
    }
    #[cfg(unix)]
    if let Some(dir) = dir {
        // The key has to be on disk before anything is encrypted with it.
        std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(fail)?;
    }
    // What the file holds counts, not what was meant to be in it.
    read_file(file)?.ok_or_else(|| fail(std::io::ErrorKind::NotFound.into()))
}

/// Write a new key file, owner-only before the key is in it.
fn write_new(file: &Path, key: &[u8; KEY_LEN]) -> std::io::Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(file)?;
    #[cfg(windows)]
    oxytalon_winsec::restrict_to_owner(file, false)?;
    writeln!(f, "{HEADER}{}", BASE64.encode(key))?;
    f.sync_all()
}

/// Whether stored secrets can be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyState {
    /// Nothing is encrypted yet; the first secret makes the project's key.
    Unused,
    Open,
    /// The key is away: no stored secret can be read or added.
    Locked,
}

impl KeyState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unused => "unused",
            Self::Open => "open",
            Self::Locked => "locked",
        }
    }
}

/// Who holds the key of a project's secrets, for people and agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyStatus {
    pub state: KeyState,
    /// [`KEY_FILE`].
    pub holder: String,
    /// Where the holder keeps its key, on the daemon's host.
    pub place: Option<String>,
    /// What is wrong, and what to do; `None` when nothing is.
    pub problem: Option<String>,
}

struct State {
    file: Option<PathBuf>,
    /// The project's key and its holder's.
    open: Option<(LessSafeKey, String)>,
    /// Why there is no key though there should be one.
    locked: Option<String>,
    /// Secrets of an older version that could not be encrypted.
    plain: Option<String>,
}

/// The project's key while the engine runs, shared by all its stores.
pub(crate) struct ProjectVault {
    state: Mutex<State>,
}

impl ProjectVault {
    pub fn new() -> Arc<Self> {
        Self::with_file(default_file())
    }

    pub fn with_file(file: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                file,
                open: None,
                locked: None,
                plain: None,
            }),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Take the project's key from its holder, if the project has one.
    /// Whether secrets can be read and added after it.
    pub fn unlock(&self, store: &mut Store) -> Result<bool, Error> {
        let rows = store.secret_keys()?;
        if rows.is_empty() {
            let mut s = self.state();
            s.open = None;
            s.locked = None;
            return Ok(true);
        }
        let file = self.state().file.clone();
        let found = from_file(file.as_deref(), &rows);
        if found.is_err() && store.drop_unused_key()? {
            let mut s = self.state();
            s.open = None;
            s.locked = None;
            return Ok(true);
        }
        let mut s = self.state();
        match found {
            Ok(open) => {
                s.open = Some(open);
                s.locked = None;
                Ok(true)
            }
            Err(why) => {
                if s.locked.as_ref() != Some(&why) {
                    tracing::error!("the stored secrets are locked: {why}");
                }
                s.open = None;
                s.locked = Some(why);
                Ok(false)
            }
        }
    }

    pub fn is_locked(&self) -> bool {
        self.state().locked.is_some()
    }

    /// Encrypt what an older version stored as it is.
    fn move_plain(&self, store: &mut Store) -> Result<(), Error> {
        let moved = encrypt_plain(store);
        let mut s = self.state();
        match moved {
            Ok(0) => s.plain = None,
            Ok(n) => {
                s.plain = None;
                tracing::info!("encrypted {n} stored secret(s)");
            }
            Err(e) => {
                if s.plain.as_ref() != Some(&e.message) {
                    tracing::error!("the stored secrets are not encrypted yet: {}", e.message);
                }
                s.plain = Some(e.message.clone());
                return Err(e);
            }
        }
        Ok(())
    }

    pub fn status(&self) -> KeyStatus {
        let (state, file, problem, held) = {
            let s = self.state();
            let state = match (&s.open, &s.locked) {
                (Some(_), _) => KeyState::Open,
                (None, Some(_)) => KeyState::Locked,
                (None, None) => KeyState::Unused,
            };
            let plain = s.plain.as_ref().map(|e| {
                format!("secrets that an older version stored are not encrypted yet, and are not used: {e}")
            });
            let held = s.open.as_ref().map(|(_, r)| r.clone());
            (state, s.file.clone(), s.locked.clone().or(plain), held)
        };
        // A running daemon keeps the key it has, so a key file that is gone
        // would be noticed only at the next start, when it may be too late.
        let gone = || {
            let held = held?;
            let now = match read_file(file.as_deref()?) {
                Ok(Some(k)) if key_ref(&k) == held => return None,
                Ok(Some(_)) => "is another one now".to_string(),
                Ok(None) => "is gone".to_string(),
                Err(e) => format!("cannot be read ({})", e.message),
            };
            Some(format!(
                "the key file {now}. This daemon still has the key, but after its next start the stored secrets cannot be read: put the file back"
            ))
        };
        KeyStatus {
            state,
            holder: KEY_FILE.into(),
            place: file.as_ref().map(|f| f.display().to_string()),
            problem: problem.or_else(gone),
        }
    }
}

/// The project's key out of `rows` with the key in `file`, or why not.
fn from_file(file: Option<&Path>, rows: &[KeyRow]) -> Result<(LessSafeKey, String), String> {
    let Some(row) = rows.iter().find(|r| r.holder == KEY_FILE) else {
        let holders: Vec<&str> = rows.iter().map(|r| r.holder.as_str()).collect();
        return Err(format!(
            "their key is held by {}, which this version of OxyTalon cannot ask",
            holders.join(", ")
        ));
    };
    let file = file.ok_or_else(|| no_place().message)?;
    let forget = "or forget them with `oxytalon secrets forget --all` and set them again";
    let key = match read_file(file) {
        Ok(Some(k)) => k,
        Ok(None) => {
            return Err(format!(
                "the key file {} is not there; put it back, {forget}",
                file.display()
            ));
        }
        Err(e) => return Err(e.message),
    };
    if key_ref(&key) != row.key_ref {
        return Err(format!(
            "the key file {} is not the one they were encrypted with; put that one back, {forget}",
            file.display()
        ));
    }
    decrypt(&cipher(&key), &wrapped_place(KEY_FILE), &row.wrapped)
        .and_then(|k| <[u8; KEY_LEN]>::try_from(k).ok())
        .map(|k| (cipher(&k), row.key_ref.clone()))
        .ok_or_else(|| format!("the project's own key is damaged; {forget}"))
}

impl Vault for ProjectVault {
    fn new_key(&self) -> Result<KeyRow, Error> {
        let file = self.state().file.clone().ok_or_else(no_place)?;
        let holder = read_or_create(&file)?;
        let key = random::<KEY_LEN>()?;
        let row = KeyRow {
            holder: KEY_FILE.into(),
            key_ref: key_ref(&holder),
            wrapped: encrypt(&cipher(&holder), &wrapped_place(KEY_FILE), &key)?,
        };
        let mut s = self.state();
        s.open = Some((cipher(&key), row.key_ref.clone()));
        s.locked = None;
        Ok(row)
    }

    fn seal(&self, id: &SecretId<'_>, value: &str) -> Result<Vec<u8>, Error> {
        let s = self.state();
        let (key, _) = s.open.as_ref().ok_or_else(|| s.away())?;
        encrypt(key, &id.context(), value.as_bytes())
    }

    fn open(&self, id: &SecretId<'_>, sealed: &[u8]) -> Result<String, Error> {
        let s = self.state();
        let (key, _) = s.open.as_ref().ok_or_else(|| s.away())?;
        decrypt(key, &id.context(), sealed)
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "the stored secret {}/{}/{} is damaged; forget it and set it again",
                        id.kind, id.owner, id.name
                    ),
                )
            })
    }
}

impl State {
    fn away(&self) -> Error {
        locked(self.locked.as_deref().unwrap_or("the key is not loaded"))
    }
}

/// Encrypt every secret that an older version stored as it is: how many.
fn encrypt_plain(store: &mut Store) -> Result<usize, Error> {
    let mut secrets = store.plain_secrets()?;
    let (more, settings) = crate::network::plain(store)?;
    secrets.extend(more);
    store.encrypt_plain(&secrets, &settings)?;
    Ok(secrets.len())
}

/// Give a store that was just opened its key, and encrypt what an older
/// version left. Neither failing keeps the project from opening: what needs
/// a secret then says so.
pub(crate) fn open(vault: &Arc<ProjectVault>, store: &mut Store) -> Result<(), Error> {
    store.set_vault(vault.clone());
    vault.unlock(store)?;
    let _ = vault.move_plain(store);
    Ok(())
}

impl Engine {
    /// Who holds the key of the stored secrets, and whether it is there.
    pub fn key_status(&self) -> KeyStatus {
        self.keys.status()
    }

    /// Try again to get the key and to encrypt what is left, and use the
    /// secrets that can be read now.
    pub(crate) fn unlock_secrets(&self) -> Result<(), Error> {
        let net = {
            let mut store = self.store();
            self.keys.unlock(&mut store)?;
            let _ = self.keys.move_plain(&mut store);
            crate::network::load(&store)?
        };
        self.net_tx.send_replace(Arc::new(net));
        self.replay_pool.clear();
        Ok(())
    }

    /// What [`crate::secrets::start`] does now and then: a key file that was
    /// put back is used without a restart.
    pub(crate) fn tend_secrets(&self) {
        // Everything is loaded again only when something changed: it closes
        // connections.
        let changed = {
            let mut store = self.store();
            let locked = self.keys.is_locked();
            if !locked && !store.plain_left() {
                return;
            }
            self.keys.unlock(&mut store).map(|open| {
                open && {
                    let moved = self.keys.move_plain(&mut store).is_ok();
                    locked || moved
                }
            })
        };
        let done = changed.and_then(|c| if c { self.unlock_secrets() } else { Ok(()) });
        if let Err(e) = done {
            tracing::warn!("stored secrets: {e}");
        }
    }

    /// For tests: another key file, so that none touches the one of whoever
    /// runs them.
    #[doc(hidden)]
    pub fn use_key_file(&self, file: &Path) -> Result<(), Error> {
        self.keys.state().file = Some(file.to_path_buf());
        self.unlock_secrets()
    }
}
