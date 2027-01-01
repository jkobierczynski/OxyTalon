//! The keys that stored secrets are encrypted with.
//!
//! Each project has a key of its own; the store has it only wrapped with the
//! key of a **holder**: 32 random bytes per account, on the daemon's host and
//! outside every project. The holder is the operating system's keychain
//! ([`crate::keychain`]) where one answers, and else the key file, which the
//! account alone can read. A project that is copied, backed up or shared
//! without the holder's key gives none of its secrets away.
//!
//! What must stay true:
//! - **Nothing is stored unencrypted because a key is missing.** Without its
//!   key a project is *locked*: it opens and works, but no stored secret can
//!   be read, and none can be added.
//! - **A holder's key is never replaced.** One that is damaged is an error,
//!   and one that is gone is never made anew for a project that has secrets.
//! - **A project stays with its holder** until a person moves it. A keychain
//!   that does not answer is no reason to use the key file, and the file is
//!   chosen for a new project only where there is no keychain, not where one
//!   is locked.
//! - **What had the key once no longer opens anything stored after.** A move
//!   to another holder, another passphrase and a rotation each make a new
//!   project key and encrypt every secret again.
//! - Every encrypted text is bound to its place, so moving one to another
//!   owner or name makes it unreadable.
//!
//! The third holder is a **passphrase**, for a project that travels: its key
//! is wrapped with one derived from the passphrase, so the project's files
//! and the passphrase are all another computer needs. The daemon does not
//! keep it, and starts with the secrets locked until a person gives it.
//!
//! It is no wall inside the account: any program of the same account can
//! read the key file, and most keychains answer it too. It protects the project's files wherever they go.

use std::io::Write;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_store::access::{Cipher, Sealed, write_stub};
use oxytalon_store::vault::{KeyRow, SecretId, Vault, locked};
use oxytalon_store::{DB_FILE, Store};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::Engine;
use crate::data_key::derive;
use crate::keychain::{self, Keychain, Refused};
use crate::lock::{MAX_ROUNDS, ROUNDS, check_passphrase};
use crate::recovery::RecoveryKey;

/// Names another key file, and has new projects use it. Its value is a path,
/// never a key.
pub const ENV: &str = "OXYTALON_KEY_FILE";
/// Where projects without a key put theirs: [`KEY_FILE`] or [`KEYCHAIN`].
pub const ENV_HOLDER: &str = "OXYTALON_KEY_HOLDER";
/// The key file as a holder of project keys.
pub const KEY_FILE: &str = "key-file";
/// The operating system's keychain as a holder of project keys.
pub const KEYCHAIN: &str = "keychain";
/// A passphrase as the holder of one project's key.
pub const PASSPHRASE: &str = "passphrase";
/// The recovery key as a second holder of an encrypted project's key. It
/// stands beside the one that people choose and is never that one.
pub const RECOVERY: &str = "recovery";
/// The holder of the secrets' key in an encrypted project: the project's own
/// key, which the holder that is shown to people keeps.
const PROJECT: &str = "project";
/// What the secrets' key is derived from the project's for.
pub(crate) const SECRETS: &str = "oxytalon stored secrets v1";

/// The keys of a backup: what its own is under for who has the project's, and
/// what its text is encrypted with.
pub(crate) const BACKUP: &str = "oxytalon backup key v1";
pub(crate) const BACKUP_TEXT: &str = "oxytalon backup text v1";
const FILE_NAME: &str = "secret.key";
const HEADER: &str = "oxytalon-key-v1 ";
pub(crate) const KEY_LEN: usize = 32;
/// The first byte of every encrypted text.
const FORMAT: u8 = 1;
/// A key file is one short line.
const MAX_FILE: u64 = 4096;
/// Daemons take turns at making the keychain's key.
const TURN_FILE: &str = "keychain.lock";
const TURN: Duration = Duration::from_secs(5);
/// How often a keychain that gave no key is asked again.
const ASK_AGAIN: Duration = Duration::from_secs(10);
/// How often it is looked whether the keychain still has the key.
const LOOK_AGAIN: Duration = Duration::from_secs(300);
/// What helps when a key is gone for good.
const ONLY_WAY: &str = "without it nobody can open this project";
const NO_RECOVERY: &str = "this project has no recovery key: without its key nobody can open it, and a copy of it does not open on another computer. Make one with `oxytalon secrets recovery-key`";
const RECOVERED: &str = "the project was opened with its recovery key, and this computer does not keep its key. So that it does: `oxytalon secrets key key-file` (or keychain, or passphrase)";
const FORGET: &str = "or forget them with `oxytalon secrets forget --all` and set them again";

fn is_known(holder: &str) -> bool {
    is_account(holder) || holder == PASSPHRASE
}

/// Holders with a key of the account's.
fn is_account(holder: &str) -> bool {
    [KEY_FILE, KEYCHAIN].contains(&holder)
}

/// How a passphrase becomes a key. It is what tells a passphrase row's key
/// from another one, and it is no secret.
struct Stretch {
    rounds: NonZeroU32,
    salt: [u8; 16],
}

impl Stretch {
    const NAME: &str = "pbkdf2-sha256";

    fn new() -> Result<Self, Error> {
        Ok(Self {
            rounds: NonZeroU32::new(ROUNDS).expect("not zero"),
            salt: random()?,
        })
    }

    /// `None`: not written by this version, or so many rounds that the
    /// daemon would hang on a file somebody prepared.
    fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split(':');
        if parts.next()? != Self::NAME {
            return None;
        }
        let rounds: NonZeroU32 = parts.next()?.parse().ok()?;
        let salt = hex::decode(parts.next()?).ok()?.try_into().ok()?;
        (rounds.get() <= MAX_ROUNDS && parts.next().is_none()).then_some(Self { rounds, salt })
    }

    fn key(&self, passphrase: &str) -> [u8; KEY_LEN] {
        let mut key = [0; KEY_LEN];
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            self.rounds,
            &self.salt,
            passphrase.as_bytes(),
            &mut key,
        );
        key
    }
}

impl std::fmt::Display for Stretch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            Self::NAME,
            self.rounds,
            hex::encode(self.salt)
        )
    }
}

/// Where the key file is, or would be.
pub fn default_file() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(ENV).filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(p));
    }
    Some(crate::defaults::user_dir()?.join(FILE_NAME))
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut b = [0; N];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| Error::internal("the system gives no random bytes"))?;
    Ok(b)
}

/// A word that nobody can guess, for what lasts as long as one process.
pub fn random_word() -> Result<String, Error> {
    Ok(random::<32>()?.iter().map(|b| format!("{b:02x}")).collect())
}

pub(crate) fn cipher(key: &[u8; KEY_LEN]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).expect("a key of 32 bytes"))
}

/// Format byte, nonce, encrypted text and tag. The nonce is random: a key
/// would need billions of texts before two of them are likely to meet.
pub(crate) fn encrypt(key: &LessSafeKey, place: &str, text: &[u8]) -> Result<Vec<u8>, Error> {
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
pub(crate) fn decrypt(key: &LessSafeKey, place: &str, sealed: &[u8]) -> Option<Vec<u8>> {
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

/// The place of the key of an encrypted project, which is another one than
/// that of the secrets' key, so that neither passes for the other.
fn data_place(holder: &str) -> String {
    format!("data-key:{holder}")
}

/// A holder and its key, which a project's key is wrapped with.
pub(crate) struct Keeps {
    holder: String,
    key_ref: String,
    with: [u8; KEY_LEN],
}

impl Keeps {
    /// The account's key.
    fn account(holder: &str, with: [u8; KEY_LEN]) -> Self {
        Self {
            holder: holder.into(),
            key_ref: key_ref(&with),
            with,
        }
    }

    /// A new key out of `passphrase`. Slow, as it should be.
    fn passphrase(passphrase: &str) -> Result<Self, Error> {
        let how = Stretch::new()?;
        Ok(Self {
            holder: PASSPHRASE.into(),
            key_ref: how.to_string(),
            with: how.key(passphrase),
        })
    }

    fn wrap(&self, key: &[u8; KEY_LEN], place: fn(&str) -> String) -> Result<KeyRow, Error> {
        Ok(KeyRow {
            holder: self.holder.clone(),
            key_ref: self.key_ref.clone(),
            wrapped: encrypt(&cipher(&self.with), &place(&self.holder), key)?,
        })
    }
}

/// What the key of a backup is encrypted with. It is readable in the file,
/// like what `project.db` has of the key of a project.
#[derive(Serialize, serde::Deserialize)]
pub(crate) struct BackupKeys {
    /// What people open the project with, and the backup's key for who has
    /// the project's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    project: Option<OfProject>,
    /// The backup's key under a passphrase of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    passphrase: Option<Wrapped>,
}

#[derive(Serialize, serde::Deserialize)]
struct OfProject {
    rows: Vec<Wrapped>,
    key: String,
}

/// A [`KeyRow`] as text.
#[derive(Serialize, serde::Deserialize)]
struct Wrapped {
    holder: String,
    key_ref: String,
    wrapped: String,
}

impl Wrapped {
    fn of(row: &KeyRow) -> Self {
        Self {
            holder: row.holder.clone(),
            key_ref: row.key_ref.clone(),
            wrapped: BASE64.encode(&row.wrapped),
        }
    }

    fn row(&self) -> Option<KeyRow> {
        Some(KeyRow {
            holder: self.holder.clone(),
            key_ref: self.key_ref.clone(),
            wrapped: BASE64.decode(&self.wrapped).ok()?,
        })
    }

    /// The key in it, if `text` is the passphrase or recovery key it is under.
    fn open(&self, text: &str, place: fn(&str) -> String) -> Option<[u8; KEY_LEN]> {
        let row = self.row()?;
        let with = match row.holder.as_str() {
            PASSPHRASE => Stretch::parse(&row.key_ref)?.key(text),
            RECOVERY => RecoveryKey::parse(text)?.with(),
            _ => return None,
        };
        Held::unwrap(with, &row, place).map(|h| h.key)
    }
}

/// What opened a backup.
pub(crate) enum OpenedBy {
    Own,
    Passphrase,
    Recovery(RecoveryKey),
}

impl OpenedBy {
    /// What keeps the key of the restored project when nobody says: the
    /// project's passphrase, where it had one, rather than less than that.
    pub fn keeps(&self, text: &str) -> Result<Option<Keeps>, Error> {
        match self {
            Self::Passphrase => Keeps::passphrase(text).map(Some),
            _ => Ok(None),
        }
    }
}

/// The key that the text of a backup is encrypted with. Its database has
/// others out of the same one.
pub(crate) fn backup_content(key: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    derive(key, BACKUP_TEXT)
}

fn backup_place(holder: &str) -> String {
    format!("backup-key:{holder}")
}

impl BackupKeys {
    pub fn opens_with(&self) -> Vec<&'static str> {
        let of = self.project.iter().flat_map(|p| &p.rows);
        of.map(|r| match r.holder.as_str() {
            RECOVERY => "recovery key",
            _ => "project passphrase",
        })
        .chain(self.passphrase.iter().map(|_| "own passphrase"))
        .collect()
    }

    /// The backup's key, and which of the ways `text` was.
    pub fn open(&self, text: &str) -> Result<([u8; KEY_LEN], OpenedBy), Error> {
        let own = self.passphrase.as_ref();
        if let Some(key) = own.and_then(|w| w.open(text, backup_place)) {
            return Ok((key, OpenedBy::Own));
        }
        for (of, row) in self
            .project
            .iter()
            .flat_map(|p| p.rows.iter().map(move |r| (p, r)))
        {
            let Some(project) = row.open(text, data_place) else {
                continue;
            };
            let key = BASE64.decode(&of.key).ok().and_then(|sealed| {
                let with = cipher(&derive(&project, BACKUP));
                decrypt(&with, &backup_place(PROJECT), &sealed)?
                    .try_into()
                    .ok()
            });
            let by = match RecoveryKey::parse(text) {
                Some(k) if row.holder == RECOVERY => OpenedBy::Recovery(k),
                _ => OpenedBy::Passphrase,
            };
            return Ok((
                key.ok_or_else(|| Error::invalid("the backup is damaged"))?,
                by,
            ));
        }
        Err(Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "that does not open this backup. What does: {}",
                self.opens_with().join(", ")
            ),
        ))
    }
}

/// Whether `holder` with or without a passphrase makes sense.
pub(crate) fn check_holder(holder: &str, passphrase: Option<&str>) -> Result<(), Error> {
    if !is_known(holder) {
        return Err(Error::invalid(format!(
            "the key is kept in the {KEYCHAIN}, in the {KEY_FILE} or under a {PASSPHRASE}, not in {holder:?}"
        )));
    }
    match (passphrase, holder == PASSPHRASE) {
        (Some(p), true) => check_passphrase(p),
        (None, true) => Err(Error::invalid("which passphrase? None was given")),
        (Some(_), false) => Err(Error::invalid(format!("the {holder} takes no passphrase"))),
        (None, false) => Ok(()),
    }
}

fn held_elsewhere(what: &str, rows: &[KeyRow]) -> Trouble {
    let holders: Vec<&str> = rows.iter().map(|r| r.holder.as_str()).collect();
    format!(
        "{what} is held by {}, which this version of OxyTalon cannot ask",
        holders.join(", ")
    )
    .into()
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
    parse(&text).map(Some).ok_or_else(damaged)
}

/// A holder's key as it is written down, in a file or a keychain.
fn written(key: &[u8; KEY_LEN]) -> String {
    format!("{HEADER}{}", BASE64.encode(key))
}

fn parse(text: &str) -> Option<[u8; KEY_LEN]> {
    let b = BASE64.decode(text.trim().strip_prefix(HEADER)?).ok()?;
    b.try_into().ok()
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
    writeln!(f, "{}", written(key))?;
    f.sync_all()
}

/// Why a holder's key is not to be had.
struct Trouble {
    why: String,
    /// The keychain would have to ask the person.
    locked: bool,
    /// There is no keychain here.
    absent: bool,
}

impl From<String> for Trouble {
    fn from(why: String) -> Self {
        Self {
            why,
            locked: false,
            absent: false,
        }
    }
}

impl From<Error> for Trouble {
    fn from(e: Error) -> Self {
        e.message.into()
    }
}

fn read_chain(chain: &dyn Keychain, ask: bool) -> Result<Option<[u8; KEY_LEN]>, Trouble> {
    match chain.read(ask) {
        Ok(None) => Ok(None),
        Ok(Some(text)) => parse(&text).map(Some).ok_or_else(|| {
            format!(
                "what {} holds is not a key of OxyTalon, or it is damaged; it is left as it is",
                chain.place()
            )
            .into()
        }),
        Err(e) => Err(refused(chain, &e)),
    }
}

fn refused(chain: &dyn Keychain, e: &Refused) -> Trouble {
    Trouble {
        why: format!("{} does not give the key: {e}", chain.place()),
        locked: matches!(e, Refused::Locked(_)),
        absent: matches!(e, Refused::Absent(_)),
    }
}

/// The key in the keychain, made when there is none. Keychains replace what
/// they have, so daemons take turns: the first one's key counts for all.
fn read_or_create_in(
    chain: &dyn Keychain,
    turn: Option<&Path>,
    ask: bool,
) -> Result<[u8; KEY_LEN], Trouble> {
    if let Some(k) = read_chain(chain, ask)? {
        return Ok(k);
    }
    let _turn = turn.map(take_turn).transpose()?;
    if let Some(k) = read_chain(chain, ask)? {
        return Ok(k);
    }
    let key = random()?;
    chain
        .write(&written(&key), ask)
        .map_err(|e| refused(chain, &e))?;
    // What the keychain gives back counts, not what was meant to be in it.
    let kept =
        read_chain(chain, ask)?.ok_or_else(|| format!("{} did not keep the key", chain.place()))?;
    tracing::info!(place = %chain.place(), "made the key that stored secrets are encrypted with");
    Ok(kept)
}

/// Held until it is dropped, also when the process ends.
fn take_turn(file: &Path) -> Result<std::fs::File, Trouble> {
    let fail = |e: std::io::Error| Trouble::from(format!("cannot lock {}: {e}", file.display()));
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).map_err(fail)?;
    }
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(file)
        .map_err(fail)?;
    let until = Instant::now() + TURN;
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(f),
            Err(std::fs::TryLockError::Error(e)) => return Err(fail(e)),
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err("another daemon is making the key; try again"
                    .to_string()
                    .into());
            }
        }
    }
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
    /// [`KEYCHAIN`], [`KEY_FILE`] or [`PASSPHRASE`]. While the state is `unused`, the one
    /// that is tried first.
    pub holder: String,
    /// Where the holder keeps its key, on the daemon's host.
    pub place: Option<String>,
    /// What is wrong, and what to do; `None` when nothing is.
    pub problem: Option<String>,
    /// The keychain has a question for a person: [`Engine::open_secret_key`]
    /// lets it ask.
    pub can_ask: bool,
    /// The key waits for the passphrase, which [`Engine::open_secret_key`]
    /// takes.
    pub needs_passphrase: bool,
    /// The whole project is encrypted, and this is its key: without it the
    /// project cannot be opened.
    pub encrypted: bool,
    /// What its database is encrypted with; its recorded bodies and its
    /// secrets are AES-256-GCM.
    pub cipher: Option<&'static str>,
    /// There is a recovery key, which opens an encrypted project when its
    /// holder does not.
    pub recovery_key: bool,
    /// What a person should still do, so that the project can be opened when
    /// this computer is gone. A passphrase is in somebody's head, so a
    /// project under one needs nothing.
    pub advice: Option<&'static str>,
}

/// Where keys are kept: the account's own places, or for tests others, so
/// that none touches those of whoever runs them.
#[derive(Clone, Default)]
pub enum KeyPlace {
    #[default]
    Account,
    #[doc(hidden)]
    File(PathBuf),
    /// A keychain, and the key file for where there is none.
    #[doc(hidden)]
    Keychain(Arc<dyn Keychain>, PathBuf),
}

/// Where the key is to be kept: [`KEYCHAIN`], [`KEY_FILE`], or under the
/// [`PASSPHRASE`] given. It has no `Debug`, so that no log shows one.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoveKeyReq {
    pub holder: String,
    #[serde(default)]
    pub passphrase: Option<String>,
}

/// The passphrase, for a key that needs one.
#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenKeyReq {
    #[serde(default)]
    pub passphrase: Option<String>,
}

/// What a new project key did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rotated {
    /// Secrets encrypted with the new key.
    pub secrets: usize,
    /// Damaged ones, which the old key did not open either.
    pub damaged: Vec<String>,
    pub key: KeyStatus,
}

/// Where a project without a key puts its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Choice {
    /// The keychain, or the key file where there is none.
    Any,
    File,
    Keychain,
}

/// What the environment says; an unknown word is told and not followed.
fn choice() -> Choice {
    let named = |n: &str| std::env::var_os(n).filter(|v| !v.is_empty());
    match named(ENV_HOLDER) {
        Some(v) if v == KEY_FILE => Choice::File,
        Some(v) if v == KEYCHAIN => Choice::Keychain,
        Some(v) => {
            tracing::error!(
                "{ENV_HOLDER} is {KEYCHAIN} or {KEY_FILE}, not {}; it is left out",
                v.display()
            );
            Choice::Any
        }
        None if named(ENV).is_some() => Choice::File,
        None => Choice::Any,
    }
}

/// The project's key, and who holds it.
#[derive(Clone)]
struct Held {
    key: [u8; KEY_LEN],
    holder: String,
    key_ref: String,
    /// The holder's key, which `key` is wrapped with.
    with: [u8; KEY_LEN],
}

struct State {
    /// The key of the project itself, when it is encrypted.
    project: Option<Held>,
    /// The project is encrypted, whether or not its key is there.
    encrypted: bool,
    /// It has a recovery key.
    recovery: bool,
    cipher: Cipher,
    file: Option<PathBuf>,
    chain: Arc<dyn Keychain>,
    turn: Option<PathBuf>,
    choice: Choice,
    open: Option<(LessSafeKey, Held)>,
    /// The holder of the key, when the project has one.
    holder: Option<String>,
    /// Why there is no key though there should be one.
    locked: Option<String>,
    /// Secrets of an older version that could not be encrypted.
    plain: Option<String>,
    can_ask: bool,
    /// The account's key for a project that has none yet, taken before the
    /// store was locked for it.
    ready: Option<(&'static str, [u8; KEY_LEN])>,
    /// When a keychain was last asked for a key it did not give, and when it
    /// was last looked whether it still has the one in use.
    asked: Option<Instant>,
    looked: Option<Instant>,
    /// What that look found.
    gone: Option<String>,
}

/// The project's key while the engine runs, shared by all its stores.
pub(crate) struct ProjectVault {
    state: Mutex<State>,
    /// Passphrases are tried one at a time.
    trying: Mutex<()>,
}

impl ProjectVault {
    /// Keys are kept in `place`.
    pub fn at(place: KeyPlace) -> Arc<Self> {
        let vault = Self {
            trying: Mutex::new(()),
            state: Mutex::new(State {
                project: None,
                encrypted: false,
                recovery: false,
                cipher: Cipher::default(),
                file: default_file(),
                chain: keychain::system(keychain::ENTRY),
                turn: crate::defaults::user_dir().map(|d| d.join(TURN_FILE)),
                choice: choice(),
                open: None,
                holder: None,
                locked: None,
                plain: None,
                can_ask: false,
                ready: None,
                asked: None,
                looked: None,
                gone: None,
            }),
        };
        vault.keep_in(place);
        Arc::new(vault)
    }

    fn keep_in(&self, place: KeyPlace) {
        let mut s = self.state();
        match place {
            KeyPlace::Account => {}
            KeyPlace::File(file) => {
                s.file = Some(file);
                s.choice = Choice::File;
            }
            KeyPlace::Keychain(chain, file) => {
                s.chain = chain;
                s.turn = None;
                s.file = Some(file);
                s.choice = Choice::Any;
            }
        }
    }

    /// The key of an encrypted project out of what is beside its data. With
    /// `ask`, a person waits for it: the keychain may ask them. A key under
    /// a passphrase takes the one given, and the recovery key passes for
    /// either. Without the key the vault is
    /// locked, and its status says what would help.
    pub fn take_data_key(
        &self,
        sealed: &Sealed,
        ask: bool,
        passphrase: Option<&str>,
    ) -> Result<[u8; KEY_LEN], Error> {
        let row = |holder| sealed.keys.iter().find(|r| r.holder == holder);
        let (under, recovery) = (row(PASSPHRASE), row(RECOVERY));
        {
            let mut s = self.state();
            s.encrypted = true;
            s.cipher = sealed.cipher;
            s.recovery = recovery.is_some();
        }
        let with = recovery.zip(passphrase).and_then(|(row, p)| {
            let with = RecoveryKey::parse(p)?.with();
            Held::unwrap(with, row, data_place)
        });
        let found = match (with, under, passphrase) {
            (Some(held), _, _) => Ok(held),
            (None, Some(row), Some(p)) => Ok(self.try_passphrase(row, p, data_place, "project")?),
            (None, None, Some(_)) if recovery.is_some() => {
                return Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "that is not the recovery key of this project, or it has a typing mistake",
                ));
            }
            _ => self.find_data_key(&sealed.keys, ask),
        };
        let mut s = self.state();
        match found {
            Ok(held) => {
                let key = held.key;
                s.holder = None;
                s.locked = None;
                s.project = Some(held);
                Ok(key)
            }
            Err(t) => {
                let why = format!(
                    "this project is encrypted, and its key is not to be had: {}",
                    t.why
                );
                s.holder = sealed.keys.first().map(|r| r.holder.clone());
                if under.is_some() {
                    s.holder = Some(PASSPHRASE.into());
                }
                s.locked = Some(t.why);
                if s.recovery {
                    let why = s.locked.get_or_insert_default();
                    why.push_str(
                        ". The recovery key opens the project too: `oxytalon secrets unlock --recovery-key`",
                    );
                }
                Err(Error::new(ErrorCode::Conflict, why))
            }
        }
    }

    fn find_data_key(&self, rows: &[KeyRow], ask: bool) -> Result<Held, Trouble> {
        if rows.iter().any(|r| r.holder == PASSPHRASE) {
            return Err(
                "it is kept under a passphrase; give it with `oxytalon secrets unlock`"
                    .to_string()
                    .into(),
            );
        }
        let Some(row) = rows.iter().find(|r| is_account(&r.holder)) else {
            return Err(held_elsewhere("it", rows));
        };
        let key = self.holder_key(
            row,
            ask,
            "let it ask with `oxytalon secrets unlock`",
            |place, wrong| format!("{place} {wrong}; put the right one back, {ONLY_WAY}"),
        )?;
        Held::unwrap(key, row, data_place)
            .ok_or_else(|| format!("what {DB_FILE} has of it is damaged").into())
    }

    /// A key for a project that is to be encrypted, kept by `keeps`, or by
    /// whoever keeps the keys of new projects.
    pub fn new_data_key(
        &self,
        cipher: Cipher,
        keeps: Option<Keeps>,
    ) -> Result<([u8; KEY_LEN], KeyRow), Error> {
        let keeps = match keeps {
            Some(k) => k,
            None => {
                let (holder, with) = self
                    .choose(false)
                    .map_err(|t| Error::new(ErrorCode::Conflict, t.why))?;
                Keeps::account(holder, with)
            }
        };
        let key = random()?;
        let row = keeps.wrap(&key, data_place)?;
        self.hold_data_key(key, &row, keeps.with);
        self.state().cipher = cipher;
        Ok((key, row))
    }

    fn hold_data_key(&self, key: [u8; KEY_LEN], row: &KeyRow, with: [u8; KEY_LEN]) {
        let mut s = self.state();
        s.project = Some(Held {
            key,
            holder: row.holder.clone(),
            key_ref: row.key_ref.clone(),
            with,
        });
        s.encrypted = true;
        s.gone = None;
    }

    /// A new recovery key for a project with the keys `rows`, and the rows
    /// that it has from then on.
    fn new_recovery_key(&self, rows: Vec<KeyRow>) -> Result<(RecoveryKey, Vec<KeyRow>), Error> {
        let Some(key) = self.state().project.as_ref().map(|h| h.key) else {
            return Err(Error::new(
                ErrorCode::Conflict,
                "only an encrypted project can have a recovery key. Encrypt this one first: `oxytalon stop`, then `oxytalon encrypt`",
            ));
        };
        let recovery = RecoveryKey::new()?;
        let row = Keeps::account(RECOVERY, recovery.with()).wrap(&key, data_place)?;
        let mut rows = rows;
        rows.retain(|r| r.holder != RECOVERY);
        rows.push(row);
        Ok((recovery, rows))
    }

    /// A vault for a project whose key is in hand, which a backup is.
    pub fn with_key(cipher: Cipher, key: [u8; KEY_LEN]) -> Arc<Self> {
        let vault = Self::at(KeyPlace::Account);
        let row = KeyRow {
            holder: "backup".into(),
            key_ref: String::new(),
            wrapped: Vec::new(),
        };
        vault.hold_data_key(key, &row, key);
        vault.state().cipher = cipher;
        vault
    }

    /// What `key` of a backup is encrypted with: what people open this
    /// project with, and `passphrase`. What only this computer has is left
    /// out, since a backup is for when that is gone.
    pub fn backup_keys(
        &self,
        sealed: &Option<Sealed>,
        key: &[u8; KEY_LEN],
        passphrase: Option<&str>,
    ) -> Result<BackupKeys, Error> {
        let of: Vec<_> = sealed
            .iter()
            .flat_map(|s| &s.keys)
            .filter(|r| [PASSPHRASE, RECOVERY].contains(&r.holder.as_str()))
            .map(Wrapped::of)
            .collect();
        let held = self.state().project.as_ref().map(|h| h.key);
        let project = match held {
            Some(project) if !of.is_empty() => {
                let with = cipher(&derive(&project, BACKUP));
                Some(OfProject {
                    rows: of,
                    key: BASE64.encode(encrypt(&with, &backup_place(PROJECT), key)?),
                })
            }
            _ => None,
        };
        let passphrase = passphrase
            .map(|p| {
                check_passphrase(p)?;
                let row = Keeps::passphrase(p)?.wrap(key, backup_place)?;
                Ok::<_, Error>(Wrapped::of(&row))
            })
            .transpose()?;
        Ok(BackupKeys {
            project,
            passphrase,
        })
    }

    /// The recovery key that opened a backup, for the project made of it: who
    /// wrote it down keeps it.
    pub fn same_recovery_key(&self, by: &OpenedBy) -> Result<Option<KeyRow>, Error> {
        let mut s = self.state();
        let (OpenedBy::Recovery(recovery), Some(held)) = (by, &s.project) else {
            return Ok(None);
        };
        let row = Keeps::account(RECOVERY, recovery.with()).wrap(&held.key, data_place)?;
        s.recovery = true;
        Ok(Some(row))
    }

    /// `holder` with its key, `passphrase` being a new one.
    pub fn keeps(&self, holder: &str, passphrase: Option<&str>, ask: bool) -> Result<Keeps, Error> {
        check_holder(holder, passphrase)?;
        match passphrase {
            Some(p) => Keeps::passphrase(p),
            None => self
                .account_key(holder, ask)
                .map(|k| Keeps::account(holder, k))
                .map_err(|t| Error::new(ErrorCode::Conflict, t.why)),
        }
    }

    /// Who keeps the key of this project now; nobody, when it was opened with
    /// the recovery key.
    pub fn keeps_now(&self) -> Option<Keeps> {
        let s = self.state();
        s.kept().filter(|h| h.holder != RECOVERY).map(|h| Keeps {
            holder: h.holder.clone(),
            key_ref: h.key_ref.clone(),
            with: h.with,
        })
    }

    /// Open the stored secrets with the passphrase their key is under.
    pub fn open_secrets(&self, store: &mut Store, passphrase: &str) -> Result<(), Error> {
        let rows = store.secret_keys()?;
        if let Some(row) = rows.iter().find(|r| r.holder == PASSPHRASE) {
            let held =
                self.try_passphrase(row, passphrase, wrapped_place, "project's stored secrets")?;
            self.settle(store, &rows, Ok(held))?;
        }
        Ok(())
    }

    /// Encrypt the secrets in `copy`, a copy of the project that `from` has
    /// the key of, with a new key that this vault's project keeps.
    pub fn take_secrets(&self, from: &Self, copy: &mut Store, actor: &Origin) -> Result<(), Error> {
        if copy.secret_keys()?.is_empty() {
            return Ok(());
        }
        let open = {
            let s = from.state();
            let (_, h) = s.open.as_ref().ok_or_else(|| s.away())?;
            (cipher(&h.key), h.clone())
        };
        let with = {
            let mut s = self.state();
            s.open = Some(open);
            s.secrets_holder()
                .ok_or_else(|| Error::internal("no key for the copy"))?
        };
        let keeps = Keeps::account(PROJECT, with);
        self.rekey(copy, actor, "secrets.key.move", keeps).map(drop)
    }

    pub fn cipher(&self) -> Cipher {
        self.state().cipher
    }

    fn is_encrypted(&self) -> bool {
        self.state().project.is_some()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn chain(&self) -> Arc<dyn Keychain> {
        self.state().chain.clone()
    }

    /// The account's key, made when `holder` has none. Without the store or
    /// the state locked: a keychain may take its time.
    fn account_key(&self, holder: &str, ask: bool) -> Result<[u8; KEY_LEN], Trouble> {
        if holder == KEY_FILE {
            let file = self.state().file.clone().ok_or_else(no_place)?;
            return Ok(read_or_create(&file)?);
        }
        let (chain, turn) = {
            let s = self.state();
            (s.chain.clone(), s.turn.clone())
        };
        let r = read_or_create_in(&*chain, turn.as_deref(), ask);
        self.note(&r);
        r
    }

    fn note<T>(&self, r: &Result<T, Trouble>) {
        let mut s = self.state();
        s.can_ask = matches!(r, Err(t) if t.locked);
        s.asked = r.is_err().then(Instant::now);
    }

    /// The account's key for a project that has no key yet, and its holder.
    fn choose(&self, ask: bool) -> Result<(&'static str, [u8; KEY_LEN]), Trouble> {
        let (choice, project) = {
            let s = self.state();
            (s.choice, s.secrets_holder())
        };
        if let Some(k) = project {
            return Ok((PROJECT, k));
        }
        if choice == Choice::File {
            return Ok((KEY_FILE, self.account_key(KEY_FILE, ask)?));
        }
        match self.account_key(KEYCHAIN, ask) {
            Ok(k) => Ok((KEYCHAIN, k)),
            Err(t) if t.absent && choice == Choice::Any => {
                tracing::info!("{}; the key file is used", t.why);
                self.state().asked = None;
                Ok((KEY_FILE, self.account_key(KEY_FILE, ask)?))
            }
            Err(t) => Err(Trouble {
                why: format!(
                    "{}. {}keep the key in a file with `oxytalon secrets key {KEY_FILE}`",
                    t.why,
                    if t.locked {
                        "Let it ask with `oxytalon secrets unlock`, or "
                    } else {
                        "Try again, or "
                    }
                ),
                ..t
            }),
        }
    }

    /// The project's key out of `rows`, or why not. Without the store.
    fn find(&self, rows: &[KeyRow], ask: bool) -> Result<Held, Trouble> {
        let Some(row) = rows
            .iter()
            .find(|r| is_known(&r.holder) || r.holder == PROJECT)
        else {
            return Err(held_elsewhere("their key", rows));
        };
        if row.holder == PASSPHRASE {
            // The daemon has it from when it was given, or not at all.
            let s = self.state();
            let held = s.open.as_ref().map(|(_, h)| h);
            return held
                .filter(|h| h.key_ref == row.key_ref)
                .and_then(|h| Held::unwrap(h.with, row, wrapped_place))
                .ok_or_else(|| {
                    "their key is kept under a passphrase; give it with `oxytalon secrets unlock`"
                        .to_string()
                        .into()
                });
        }
        let key = if row.holder == PROJECT {
            self.state()
                .secrets_holder()
                .ok_or_else(|| format!("the project's own key is not there; {FORGET}"))?
        } else {
            self.holder_key(
                row,
                ask,
                "let it ask with `oxytalon secrets unlock`",
                |place, wrong| format!("{place} {wrong}; put the right one back, {FORGET}"),
            )?
        };
        Held::unwrap(key, row, wrapped_place)
            .ok_or_else(|| format!("the project's own key is damaged; {FORGET}").into())
    }

    /// The account's key that `row` was wrapped with. `locked` is what to do
    /// about a keychain that is, `wrong` the sentence about a place without
    /// the right key.
    fn holder_key(
        &self,
        row: &KeyRow,
        ask: bool,
        locked: &str,
        wrong: impl Fn(&str, &str) -> String,
    ) -> Result<[u8; KEY_LEN], Trouble> {
        let (place, key) = if row.holder == KEY_FILE {
            let file = self.state().file.clone().ok_or_else(no_place)?;
            (
                format!("the key file {}", file.display()),
                read_file(&file)?,
            )
        } else {
            let chain = self.chain();
            let r = read_chain(&*chain, ask);
            self.note(&r);
            let key = r.map_err(|t| Trouble {
                why: if t.locked {
                    format!("{}; {locked}", t.why)
                } else {
                    t.why
                },
                ..t
            })?;
            (chain.place(), key)
        };
        match key {
            None => Err(wrong(&place, "is not there").into()),
            Some(k) if key_ref(&k) != row.key_ref => {
                Err(wrong(&place, "is not the one that was used").into())
            }
            Some(k) => Ok(k),
        }
    }

    /// The project's key out of a row that a passphrase wraps. Slow, which is
    /// the point of it: without the store or the state locked.
    fn try_passphrase(
        &self,
        row: &KeyRow,
        passphrase: &str,
        place: fn(&str) -> String,
        of: &str,
    ) -> Result<Held, Error> {
        let _one = self.trying.lock().unwrap_or_else(|p| p.into_inner());
        let how = Stretch::parse(&row.key_ref).ok_or_else(|| {
            locked("their key is kept in a way this version of OxyTalon does not know")
        })?;
        Held::unwrap(how.key(passphrase), row, place).ok_or_else(|| {
            Error::new(
                ErrorCode::PermissionDenied,
                format!("that is not the passphrase of this {of}"),
            )
        })
    }

    /// Give the project a new key, wrapped with `with`, and encrypt every
    /// secret with it. All or none; a damaged secret stays as it is.
    fn rekey(
        &self,
        store: &mut Store,
        actor: &Origin,
        action: &str,
        keeps: Keeps,
    ) -> Result<(usize, Vec<String>), Error> {
        let key = random()?;
        let new = cipher(&key);
        let row = keeps.wrap(&key, wrapped_place)?;
        let mut secrets = store.sealed_secrets()?;
        // Held until the new key is in use: who reads a secret meanwhile,
        // through another connection, waits here and then has the right key.
        let mut s = self.state();
        let mut damaged = Vec::new();
        if !secrets.is_empty() {
            let (old, _) = s.open.as_ref().ok_or_else(|| s.away())?;
            for x in &mut secrets {
                let place = x.id().context();
                match decrypt(old, &place, &x.sealed) {
                    Some(text) => x.sealed = encrypt(&new, &place, &text)?,
                    None => damaged.push(format!("{}/{}/{}", x.kind, x.owner, x.name)),
                }
            }
        }
        store.replace_key(actor, action, &row, &secrets)?;
        s.hold(Held {
            key,
            holder: row.holder,
            key_ref: row.key_ref,
            with: keeps.with,
        });
        if !damaged.is_empty() {
            tracing::error!(
                "damaged secrets were left as they are: {}",
                damaged.join(", ")
            );
        }
        Ok((secrets.len() - damaged.len(), damaged))
    }

    /// Use what [`Self::find`] found for `rows`. Whether secrets can be read
    /// and added after it. Rows that changed meanwhile are for the next try.
    fn settle(
        &self,
        store: &mut Store,
        rows: &[KeyRow],
        found: Result<Held, Trouble>,
    ) -> Result<bool, Error> {
        if store.secret_keys()? != rows {
            return Ok(self.state().open.is_some());
        }
        // A passphrase that was not given yet is no key that is gone.
        let waits = rows.iter().any(|r| r.holder == PASSPHRASE);
        let none = rows.is_empty() || (found.is_err() && !waits && store.drop_unused_key()?);
        let mut s = self.state();
        if none {
            s.open = None;
            s.holder = None;
            s.locked = None;
            return Ok(true);
        }
        s.holder = rows
            .iter()
            .find(|r| is_known(&r.holder) || r.holder == PROJECT)
            .or(rows.first())
            .map(|r| r.holder.clone());
        match found {
            Ok(held) => {
                s.hold(held);
                Ok(true)
            }
            Err(t) => {
                if s.locked.as_ref() != Some(&t.why) {
                    tracing::error!("the stored secrets are locked: {}", t.why);
                }
                s.open = None;
                s.locked = Some(t.why);
                Ok(false)
            }
        }
    }

    /// Take the project's key from its holder, if the project has one.
    pub fn unlock(&self, store: &mut Store) -> Result<bool, Error> {
        let rows = store.secret_keys()?;
        let found = self.find(&rows, false);
        self.settle(store, &rows, found)
    }

    pub fn is_locked(&self) -> bool {
        self.state().locked.is_some()
    }

    fn needs_passphrase(&self) -> bool {
        self.state().needs_passphrase()
    }

    /// After secrets were forgotten: a key under a passphrase that nobody
    /// gave goes with the last of them, or a forgotten passphrase would keep
    /// the project from ever storing one again.
    pub fn forgotten(&self, store: &mut Store) -> Result<(), Error> {
        if self.needs_passphrase() {
            store.drop_unused_key()?;
        }
        Ok(())
    }

    /// Whether to ask a keychain again that gave no key.
    fn may_try(&self) -> bool {
        self.state().asked.is_none_or(|t| t.elapsed() >= ASK_AGAIN)
    }

    /// Encrypt what an older version stored as it is.
    fn move_plain(&self, store: &mut Store) -> Result<(), Error> {
        let moved = encrypt_plain(store);
        match &moved {
            Ok(0) => {}
            Ok(n) => tracing::info!("encrypted {n} stored secret(s)"),
            Err(e) => self.not_moved(&e.message),
        }
        if moved.is_ok() {
            self.state().plain = None;
        }
        moved.map(|_| ())
    }

    fn not_moved(&self, why: &str) {
        let mut s = self.state();
        if s.plain.as_deref() != Some(why) {
            tracing::error!("the stored secrets are not encrypted yet: {why}");
        }
        s.plain = Some(why.to_string());
    }

    /// Look now and then whether the keychain still has the key in use: a
    /// running daemon would not notice before its next start.
    fn look(&self) {
        let held = {
            let mut s = self.state();
            match s.kept() {
                Some(h)
                    if h.holder == KEYCHAIN
                        && s.looked.is_none_or(|t| t.elapsed() >= LOOK_AGAIN) =>
                {
                    let held = h.key_ref.clone();
                    s.looked = Some(Instant::now());
                    held
                }
                _ => return,
            }
        };
        let lost = self.state().lost();
        let gone = match read_chain(&*self.chain(), false) {
            Ok(Some(k)) if key_ref(&k) == held => None,
            Ok(Some(_)) => Some("has another key now"),
            Ok(None) => Some("does not have the key any more"),
            // One that is locked for a while still has it.
            Err(_) => return,
        };
        self.state().gone = gone.map(|g| {
            format!(
                "the keychain {g}. This daemon still has it, but after its next start {lost}: keep the key in a file with `oxytalon secrets key {KEY_FILE}`"
            )
        });
    }

    pub fn status(&self) -> KeyStatus {
        let (mut status, file, held, lost) = {
            let s = self.state();
            let state = match (&s.open, &s.locked) {
                (Some(_), _) => KeyState::Open,
                (None, Some(_)) => KeyState::Locked,
                // Its key is in use, whether or not it has secrets.
                (None, None) if s.project.is_some() => KeyState::Open,
                (None, None) => KeyState::Unused,
            };
            let plain = s.plain.as_ref().map(|e| {
                format!("secrets that an older version stored are not encrypted yet, and are not used: {e}")
            });
            let holder = s.project.as_ref().map(|h| h.holder.clone());
            let holder = holder.or(s.holder.clone()).unwrap_or_else(|| {
                match s.choice {
                    Choice::File => KEY_FILE,
                    Choice::Any | Choice::Keychain => KEYCHAIN,
                }
                .into()
            });
            let place = match &*holder {
                KEYCHAIN => Some(s.chain.place()),
                KEY_FILE => s.file.as_ref().map(|f| f.display().to_string()),
                _ => None,
            };
            let recovered = (holder == RECOVERY).then(|| RECOVERED.to_string());
            let problem = s.locked.clone().or(plain).or(s.gone.clone()).or(recovered);
            let status = KeyStatus {
                state,
                can_ask: s.can_ask && problem.is_some(),
                needs_passphrase: s.needs_passphrase(),
                encrypted: s.encrypted,
                cipher: s.encrypted.then(|| s.cipher.name()),
                recovery_key: s.recovery,
                advice: (s.encrypted && !s.recovery && holder != PASSPHRASE).then_some(NO_RECOVERY),
                holder,
                place,
                problem,
            };
            let held = s.kept().map(|h| h.key_ref.clone());
            (status, s.file.clone(), held, s.lost())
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
                "the key file {now}. This daemon still has the key, but after its next start {lost}: put the file back"
            ))
        };
        if status.holder == KEY_FILE && status.problem.is_none() {
            status.problem = gone();
        }
        status
    }
}

impl Held {
    fn unwrap(with: [u8; KEY_LEN], row: &KeyRow, place: fn(&str) -> String) -> Option<Self> {
        let key = decrypt(&cipher(&with), &place(&row.holder), &row.wrapped)?;
        Some(Self {
            key: key.try_into().ok()?,
            holder: row.holder.clone(),
            key_ref: row.key_ref.clone(),
            with,
        })
    }
}

impl Vault for ProjectVault {
    fn new_key(&self) -> Result<KeyRow, Error> {
        let ready = self.state().ready.take();
        let (holder, account) = match ready {
            Some(r) => r,
            None => self
                .choose(false)
                .map_err(|t| Error::new(ErrorCode::Conflict, t.why))?,
        };
        let key = random::<KEY_LEN>()?;
        let row = Keeps::account(holder, account).wrap(&key, wrapped_place)?;
        self.state().hold(Held {
            key,
            holder: row.holder.clone(),
            key_ref: row.key_ref.clone(),
            with: account,
        });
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
    /// The key that a holder outside the project keeps.
    fn kept(&self) -> Option<&Held> {
        self.project.as_ref().or(self.open.as_ref().map(|(_, h)| h))
    }

    /// What the secrets' key of an encrypted project is wrapped with.
    fn secrets_holder(&self) -> Option<[u8; KEY_LEN]> {
        self.project.as_ref().map(|h| derive(&h.key, SECRETS))
    }

    /// What happens when that holder does not have its key any more.
    fn lost(&self) -> &'static str {
        match self.project {
            Some(_) => "this project cannot be opened by anybody",
            None => "the stored secrets cannot be read",
        }
    }

    fn away(&self) -> Error {
        locked(self.locked.as_deref().unwrap_or("the key is not loaded"))
    }

    fn hold(&mut self, held: Held) {
        self.holder = Some(held.holder.clone());
        self.open = Some((cipher(&held.key), held));
        self.locked = None;
        self.gone = None;
        self.looked = Some(Instant::now());
    }

    fn needs_passphrase(&self) -> bool {
        // The recovery key goes where the passphrase does. Before it is asked
        // for, a keychain that only wants an answer may give the key.
        let under = self.holder.as_deref() == Some(PASSPHRASE);
        self.locked.is_some() && (under || self.recovery && !self.can_ask)
    }
}

/// The key of an encrypted project as each of its holders has it.
fn data_rows(store: &Store) -> Result<Vec<KeyRow>, Error> {
    let sealed = oxytalon_store::access::sealed(store.dir())?;
    Ok(sealed.map(|s| s.keys).unwrap_or_default())
}

/// Whether something an older version stored is not encrypted yet.
fn plain_left(store: &Store) -> Result<bool, Error> {
    Ok(store.plain_left() || crate::ca::to_move(store)?)
}

/// Encrypt every secret that an older version stored as it is: how many.
fn encrypt_plain(store: &mut Store) -> Result<usize, Error> {
    let mut secrets = store.plain_secrets()?;
    let (more, settings) = crate::network::plain(store)?;
    secrets.extend(more);
    store.encrypt_plain(&secrets, &settings)?;
    Ok(secrets.len() + crate::ca::move_files(store)?)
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
    /// secrets that can be read now. `ask`: a person is there for a question
    /// of the keychain. The engine goes on meanwhile.
    fn try_key(&self, ask: bool) -> Result<bool, Error> {
        let rows = self.store().secret_keys()?;
        let found = self.keys.find(&rows, ask);
        let (open, plain) = {
            let mut store = self.store();
            let open = self.keys.settle(&mut store, &rows, found)?;
            (open, plain_left(&store)?)
        };
        if !open || !plain {
            return Ok(open);
        }
        if self.store().secret_keys()?.is_empty() {
            match self.keys.choose(ask) {
                Ok(r) => self.keys.state().ready = Some(r),
                Err(t) => {
                    self.keys.not_moved(&t.why);
                    return Ok(false);
                }
            }
        }
        let moved = self.keys.move_plain(&mut self.store());
        self.keys.state().ready = None;
        Ok(moved.is_ok())
    }

    /// Everything that keeps a secret loaded takes it again.
    fn reload_secrets(&self) -> Result<(), Error> {
        let net = crate::network::load(&self.store())?;
        self.net_tx.send_replace(Arc::new(net));
        self.replay_pool.clear();
        self.load_session_tracking()
    }

    pub(crate) fn unlock_secrets(&self) -> Result<(), Error> {
        self.try_key(false)?;
        self.reload_secrets()
    }

    /// What [`crate::secrets::start`] does now and then: a key that came
    /// back is used without a restart.
    pub(crate) fn tend_secrets(&self) {
        self.keys.look();
        let due = self.keys.is_locked() || plain_left(&self.store()).unwrap_or(false);
        if !due || !self.keys.may_try() {
            return;
        }
        // Everything is loaded again only when something changed: it closes
        // connections.
        let done = self
            .try_key(false)
            .and_then(|c| if c { self.reload_secrets() } else { Ok(()) });
        if let Err(e) = done {
            tracing::warn!("stored secrets: {e}");
        }
    }

    /// Get the key with the help of a person (person-only): the keychain may
    /// ask them, which this waits for, and a key under a passphrase takes the
    /// one given.
    pub fn open_secret_key(
        &self,
        actor: &Origin,
        passphrase: Option<&str>,
    ) -> Result<KeyStatus, Error> {
        crate::agent::human_only(actor, "unlock the stored secrets")?;
        let got = self.open_key(passphrase);
        let result = if matches!(got, Ok(true)) {
            "ok"
        } else {
            "error"
        };
        self.store()
            .append_audit(actor, "secrets.unlock", &serde_json::json!({}), result)?;
        got?;
        self.reload_secrets()?;
        let status = self.key_status();
        match &status.problem {
            Some(why) if status.state == KeyState::Locked => Err(locked(why)),
            _ => Ok(status),
        }
    }

    fn open_key(&self, passphrase: Option<&str>) -> Result<bool, Error> {
        if self.keys.needs_passphrase()
            && let Some(passphrase) = passphrase
        {
            let rows = self.store().secret_keys()?;
            if let Some(row) = rows.iter().find(|r| r.holder == PASSPHRASE) {
                let of = "project's stored secrets";
                let held = self
                    .keys
                    .try_passphrase(row, passphrase, wrapped_place, of)?;
                self.keys.settle(&mut self.store(), &rows, Ok(held))?;
            }
        }
        let status = self.key_status();
        let got = self.try_key(true)?;
        if status.state == KeyState::Unused && self.keys.state().choice != Choice::File {
            // So that the first secret finds it open.
            self.keys
                .choose(true)
                .map_err(|t| Error::new(ErrorCode::Conflict, t.why))?;
        }
        Ok(got)
    }

    /// Keep the project's key with another holder, or under another
    /// passphrase (person-only). The project gets a new key, so what the old
    /// holder had opens nothing any more. The old holder keeps its own key,
    /// which other projects may need.
    pub fn move_secret_key(&self, actor: &Origin, req: &MoveKeyReq) -> Result<KeyStatus, Error> {
        crate::agent::human_only(actor, "choose where the key of the stored secrets is kept")?;
        let holder = &*req.holder;
        let passphrase = req.passphrase.as_deref();
        check_holder(holder, passphrase)?;
        if self.keys.is_encrypted() {
            return self.move_data_key(actor, holder, passphrase);
        }
        let there = |s: &State| s.open.is_some() && s.holder.as_deref() == Some(holder);
        let problem = self.key_status().problem;
        if passphrase.is_none() && problem.is_none() && there(&self.keys.state()) {
            return Ok(self.key_status());
        }
        if self.keys.is_locked() {
            return Err(self.keys.state().away());
        }
        let keeps = self.keys.keeps(holder, passphrase, true)?;
        self.keys
            .rekey(&mut self.store(), actor, "secrets.key.move", keeps)?;
        self.unlock_secrets()?;
        Ok(self.key_status())
    }

    /// The same for an encrypted project. Its data stays encrypted with the
    /// key it has, so here what had the key keeps opening it, also an earlier
    /// copy of `project.db` with the earlier holder: only
    /// [`crate::encrypt::encrypt_project`] gives it another key.
    fn move_data_key(
        &self,
        actor: &Origin,
        holder: &str,
        passphrase: Option<&str>,
    ) -> Result<KeyStatus, Error> {
        let status = self.key_status();
        if passphrase.is_none() && status.holder == holder && status.problem.is_none() {
            return Ok(status);
        }
        let keeps = self.keys.keeps(holder, passphrase, true)?;
        let store = self.store();
        let had = {
            let s = self.keys.state();
            s.project.as_ref().map(|h| (h.key, s.cipher))
        };
        let Some((key, cipher)) = had else {
            return Err(Error::internal("an encrypted project without its key"));
        };
        let row = keeps.wrap(&key, data_place)?;
        let mut rows = data_rows(&store)?;
        rows.retain(|r| r.holder == RECOVERY);
        rows.insert(0, row.clone());
        write_stub(store.dir(), cipher, &rows)?;
        self.keys.hold_data_key(key, &row, keeps.with);
        drop(store);
        self.store().append_audit(
            actor,
            "secrets.key.move",
            &serde_json::json!({ "holder": holder }),
            "ok",
        )?;
        Ok(self.key_status())
    }

    /// Make a recovery key for an encrypted project and give it, this once
    /// (person-only). One that it has already is ended by `replace` only.
    pub fn new_recovery_key(&self, actor: &Origin, replace: bool) -> Result<String, Error> {
        crate::agent::human_only(actor, "make a recovery key")?;
        let store = self.store();
        let rows = match self.keys.is_encrypted() {
            true => data_rows(&store)?,
            false => Vec::new(),
        };
        let had = rows.iter().any(|r| r.holder == RECOVERY);
        if had && !replace {
            return Err(Error::new(
                ErrorCode::Conflict,
                "this project has a recovery key, which cannot be shown again. Another one ends it: `oxytalon secrets recovery-key --replace`",
            ));
        }
        let (key, rows) = self.keys.new_recovery_key(rows)?;
        // Before it is made: an entry too many is better than a key nobody
        // hears of.
        store.append_audit(
            actor,
            "secrets.recovery_key",
            &serde_json::json!({ "replaced": had }),
            "ok",
        )?;
        write_stub(store.dir(), self.keys.cipher(), &rows)?;
        self.keys.state().recovery = true;
        Ok(key.text())
    }

    /// Give the project a new key and encrypt every secret with it, with the
    /// same holder (person-only).
    pub fn rotate_secret_key(&self, actor: &Origin) -> Result<Rotated, Error> {
        crate::agent::human_only(actor, "change the key of the stored secrets")?;
        if self.keys.is_encrypted() {
            return Err(Error::new(
                ErrorCode::Conflict,
                "an encrypted project gets a new key while its daemon is stopped: `oxytalon stop`, then `oxytalon encrypt --again`",
            ));
        }
        // With a holder that lost its key, a new one would be lost as well.
        if let Some(why) = self.key_status().problem {
            return Err(Error::new(ErrorCode::Conflict, why));
        }
        let (secrets, damaged) = {
            let mut store = self.store();
            let held = self.keys.state().open.as_ref().map(|(_, h)| h.clone());
            let Some(h) = held else {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    "nothing is encrypted yet: the first stored secret makes the project's key",
                ));
            };
            self.keys.rekey(
                &mut store,
                actor,
                "secrets.key.rotate",
                Keeps {
                    holder: h.holder,
                    key_ref: h.key_ref,
                    with: h.with,
                },
            )?
        };
        Ok(Rotated {
            secrets,
            damaged,
            key: self.key_status(),
        })
    }

    /// For tests: another key file, so that none touches the one of whoever
    /// runs them.
    #[doc(hidden)]
    pub fn use_key_file(&self, file: &Path) -> Result<(), Error> {
        self.keys.keep_in(KeyPlace::File(file.to_path_buf()));
        self.unlock_secrets()
    }

    /// For tests: a keychain of their own, and the key file for where there
    /// is none.
    #[doc(hidden)]
    pub fn use_keychain(&self, chain: Arc<dyn Keychain>, file: &Path) -> Result<(), Error> {
        self.keys
            .keep_in(KeyPlace::Keychain(chain, file.to_path_buf()));
        self.unlock_secrets()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

    /// The extensions read their secrets through a connection of their own,
    /// which nothing keeps from reading in the middle of a change of key.
    #[test]
    fn another_connection_never_meets_half_a_change_of_key() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::create(dir.path()).unwrap();
        let vault = ProjectVault::at(KeyPlace::Account);
        {
            let mut s = vault.state();
            s.file = Some(dir.path().join("secret.key"));
            s.choice = Choice::File;
        }
        open(&vault, &mut store).unwrap();
        let mut other = Store::open(dir.path()).unwrap();
        other.set_vault(vault.clone());
        let me = Origin::User("tester".into());
        let none = serde_json::json!({});
        let keep = oxytalon_store::vault::KeepSecret {
            owner: "x".into(),
            name: "token",
            value: Some("planted".into()),
        };
        let kind = oxytalon_store::vault::OAST;
        store
            .set_setting_with_secrets(&me, "test", &none, "test", &none, kind, &[keep])
            .unwrap();
        let id = SecretId::new(kind, "x", "token");
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            let (done, id) = (&done, &id);
            let reader = s.spawn(move || {
                let mut n = 0;
                while !done.load(Relaxed) {
                    assert_eq!(other.peek_secret(id).unwrap().as_deref(), Some("planted"));
                    n += 1;
                }
                n
            });
            for _ in 0..200 {
                let h = vault.state().open.as_ref().map(|(_, h)| h.clone()).unwrap();
                let keeps = Keeps {
                    holder: h.holder,
                    key_ref: h.key_ref,
                    with: h.with,
                };
                vault.rekey(&mut store, &me, "test", keeps).unwrap();
            }
            done.store(true, Relaxed);
            assert!(reader.join().unwrap() > 0);
        });
    }
}
