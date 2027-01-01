//! The passphrase lock: with it on, every call that does not prove that it
//! comes from the owner counts as an agent's call.
//!
//! The control channel only tells that a caller runs under the owner's
//! account. An AI with a shell in that account can start `oxytalon` like the
//! owner does, so without this lock it can approve its own actions. With the
//! lock on, a call without the passphrase gets the actor
//! `agent:no-passphrase`: it reads, its sends and changes follow the agent
//! policy, and what only a person may do is refused with
//! [`ErrorCode::Locked`]. Stopping all agents and rejecting an approval stay
//! free, because they only take rights away.
//!
//! One lock holds for every project of the account: the file `lock.json` in
//! OxyTalon's per-user configuration directory, with a PBKDF2 hash, never the
//! passphrase. A right passphrase gives the client a token for its next
//! calls, kept in memory only and good for [`TOKEN_IDLE`] after its last use.
//!
//! **What it is not**: a wall around the account. A program of the same
//! account can still edit the project's database, delete this file or replace
//! the `oxytalon` program. So a running daemon keeps the lock it holds when
//! the file disappears, each project remembers the lock it last saw, and a
//! start without that lock is audited and told to the owner until they
//! dismiss it. Only an account of its own keeps an AI out (docs/agents.html).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use oxytalon_model::{Error, ErrorCode, Origin};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Engine;

/// The agent name of a caller without the passphrase. No declared agent may
/// use it.
pub const NAME: &str = "no-passphrase";
/// The same caller when its client can ask for the passphrase: a call that
/// would need an approval is refused as [`ErrorCode::Locked`] instead, so
/// the client asks and sends it again. `:` cannot be in an agent's own name.
const ASKING: &str = "no-passphrase:terminal";

pub const MIN_PASSPHRASE: usize = 12;
/// In bytes.
pub const MAX_PASSPHRASE: usize = 1024;
/// PBKDF2-HMAC-SHA256 rounds of a new lock.
pub const ROUNDS: u32 = 600_000;
/// A file asking for more is not one of ours; it would only stall the daemon.
pub(crate) const MAX_ROUNDS: u32 = 20_000_000;
/// How long a token works after its last use.
pub const TOKEN_IDLE: Duration = Duration::from_secs(60 * 60);
const MAX_TOKENS: usize = 256;
/// Wrong passphrases in a row before the next try has to wait.
const FREE_TRIES: u32 = 3;
const MAX_WAIT: Duration = Duration::from_secs(30);
/// Earlier locks the file remembers.
const MAX_PAST: usize = 100;
const MAX_FILE: u64 = 1024 * 1024;

const FILE_NAME: &str = "lock.json";
/// The id of the lock this project last saw. Not its hash: project folders
/// are shared.
const SEEN: &str = "lock.seen";
/// Shown until the owner dismisses it or sets a lock again.
const NOTICE: &str = "lock.notice";

/// Whether `actor` is a caller without the passphrase.
pub fn is_locked(actor: &Origin) -> bool {
    matches!(actor, Origin::Agent(n)
        if n.strip_prefix(NAME).is_some_and(|r| r.is_empty() || r.starts_with([':', '@'])))
}

/// Whether that caller's client can ask for the passphrase.
fn asks(actor: &Origin) -> bool {
    matches!(actor, Origin::Agent(n)
        if n.strip_prefix(ASKING).is_some_and(|r| r.is_empty() || r.starts_with('@')))
}

/// A caller without the passphrase as it is recorded, whether or not its
/// client can ask.
pub fn plain(actor: &Origin) -> Origin {
    match actor {
        Origin::Agent(n) if asks(actor) => Origin::Agent(n.replacen(ASKING, NAME, 1)),
        a => a.clone(),
    }
}

/// The actor of a call without the passphrase. `suffix` is what the API adds
/// to a name (`@remote`).
pub fn caller(asks: bool, suffix: &str) -> Origin {
    let name = if asks { ASKING } else { NAME };
    Origin::Agent(format!("{name}{suffix}"))
}

/// The refusal of a call that only the owner may make.
pub fn needed(what: &str) -> Error {
    Error::new(
        ErrorCode::Locked,
        format!("your passphrase is needed to {what}"),
    )
}

/// Refuse a caller that can ask for the passphrase, so that it does. For a
/// call that changes something agents may change too: with the passphrase it
/// is recorded as the owner's.
pub fn writer(actor: &Origin) -> Result<(), Error> {
    if asks(actor) {
        return Err(needed("change or send anything"));
    }
    Ok(())
}

/// Where the lock file is, unless a test says otherwise.
pub(crate) fn default_file() -> Option<PathBuf> {
    Some(crate::defaults::user_dir()?.join(FILE_NAME))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Lock {
    id: String,
    /// Hex.
    salt: String,
    rounds: u32,
    /// Hex, SHA-256 of the PBKDF2 output.
    hash: String,
}

/// A lock that was changed or removed with its passphrase. The PBKDF2 output
/// proves that: only its hash was in the file before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Past {
    id: String,
    proof: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct LockFile {
    version: u32,
    #[serde(default)]
    lock: Option<Lock>,
    #[serde(default)]
    past: Vec<Past>,
}

fn sha(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

impl Lock {
    fn new(passphrase: &str, rounds: u32) -> Self {
        let id: [u8; 8] = rand::random();
        let salt: [u8; 16] = rand::random();
        let mut lock = Self {
            id: hex::encode(id),
            salt: hex::encode(salt),
            rounds,
            hash: String::new(),
        };
        lock.hash = sha(&lock.derive(passphrase));
        lock
    }

    fn derive(&self, passphrase: &str) -> [u8; 32] {
        let salt = hex::decode(&self.salt).unwrap_or_default();
        let rounds = std::num::NonZeroU32::new(self.rounds).unwrap_or(std::num::NonZeroU32::MIN);
        let mut out = [0u8; 32];
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            rounds,
            &salt,
            passphrase.as_bytes(),
            &mut out,
        );
        out
    }

    /// The PBKDF2 output when `passphrase` is the right one.
    fn open(&self, passphrase: &str) -> Option<[u8; 32]> {
        let out = self.derive(passphrase);
        // Hashes of hashes: how long a comparison takes says nothing.
        (sha(&out) == self.hash).then_some(out)
    }

    fn check(&self) -> Result<(), String> {
        let hex_of = |s: &str, n: usize| hex::decode(s).is_ok_and(|b| b.len() == n);
        if !hex_of(&self.id, 8) || !hex_of(&self.salt, 16) || !hex_of(&self.hash, 32) {
            return Err("a field of the lock has the wrong length".into());
        }
        if self.rounds == 0 || self.rounds > MAX_ROUNDS {
            return Err(format!("{} rounds", self.rounds));
        }
        Ok(())
    }
}

impl LockFile {
    /// `None` when there is no file.
    fn read(file: &Path) -> Result<Option<Self>, String> {
        let said = |e: std::io::Error| e.to_string();
        match std::fs::metadata(file) {
            Ok(m) if m.len() > MAX_FILE => return Err("the file is too large".into()),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(said(e)),
        }
        let bytes = match std::fs::read(file) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(said(e)),
        };
        let f: Self = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if f.version != 1 {
            return Err(format!("version {} is not known here", f.version));
        }
        if let Some(l) = &f.lock {
            l.check()?;
        }
        Ok(Some(f))
    }

    fn write(&self, file: &Path) -> Result<(), Error> {
        let mut bytes =
            serde_json::to_vec_pretty(self).map_err(|e| Error::internal(e.to_string()))?;
        bytes.push(b'\n');
        crate::defaults::write_whole(file, &bytes)?;
        #[cfg(windows)]
        oxytalon_winsec::restrict_to_owner(file, false)
            .map_err(|e| Error::internal(format!("cannot protect {}: {e}", file.display())))?;
        Ok(())
    }

    /// Whether `lock` was changed or removed by someone with its passphrase.
    fn retired(&self, lock: &Lock) -> bool {
        self.past.iter().any(|p| {
            p.id == lock.id && hex::decode(&p.proof).is_ok_and(|proof| sha(&proof) == lock.hash)
        })
    }

    fn retire(&mut self, lock: &Lock, proof: &[u8]) {
        self.past.push(Past {
            id: lock.id.clone(),
            proof: hex::encode(proof),
        });
        let extra = self.past.len().saturating_sub(MAX_PAST);
        self.past.drain(..extra);
    }
}

struct Token {
    hash: String,
    used: Instant,
}

#[derive(Default)]
struct State {
    file: Option<PathBuf>,
    /// The lock this daemon goes by.
    held: Option<Lock>,
    /// The file no longer has the lock held, and nothing proves that the
    /// owner took it away.
    gone: bool,
    /// Why the file cannot be read. Without a lock held, nobody is let in.
    broken: Option<String>,
    /// Oldest use first.
    tokens: Vec<Token>,
    failures: u32,
    next_try: Option<Instant>,
}

impl State {
    /// Compare what is held with the file: another daemon or the owner may
    /// have changed it. Returns whether the lock held changed.
    fn refresh(&mut self) -> bool {
        let Some(file) = &self.file else {
            return false;
        };
        let now = match LockFile::read(file) {
            Ok(f) => f.unwrap_or_default(),
            Err(e) => {
                self.broken = Some(e);
                return false;
            }
        };
        self.broken = None;
        self.gone = false;
        if now.lock == self.held {
            return false;
        }
        if self.held.as_ref().is_some_and(|h| !now.retired(h)) {
            self.gone = true;
            return false;
        }
        self.adopt(now.lock);
        true
    }

    fn adopt(&mut self, lock: Option<Lock>) {
        self.held = lock;
        self.tokens.clear();
        self.failures = 0;
        self.next_try = None;
    }

    fn is_on(&self) -> bool {
        self.held.is_some() || self.broken.is_some()
    }

    fn give_token(&mut self) -> String {
        let raw: [u8; 32] = rand::random();
        let token = hex::encode(raw);
        if self.tokens.len() >= MAX_TOKENS {
            self.tokens.remove(0);
        }
        self.tokens.push(Token {
            hash: sha(token.as_bytes()),
            used: Instant::now(),
        });
        token
    }

    fn knows(&mut self, token: &str, now: Instant) -> bool {
        self.tokens
            .retain(|t| now.saturating_duration_since(t.used) < TOKEN_IDLE);
        let hash = sha(token.as_bytes());
        let Some(at) = self.tokens.iter().position(|t| t.hash == hash) else {
            return false;
        };
        let mut t = self.tokens.remove(at);
        t.used = now;
        self.tokens.push(t);
        true
    }
}

/// The lock as one daemon holds it.
pub(crate) struct Keeper {
    state: Mutex<State>,
    /// One passphrase is tried at a time.
    trying: Arc<tokio::sync::Mutex<()>>,
    rounds: std::sync::atomic::AtomicU32,
}

impl Keeper {
    pub(crate) fn new(file: Option<PathBuf>) -> Self {
        let mut state = State {
            file,
            ..State::default()
        };
        state.refresh();
        Self {
            state: Mutex::new(state),
            trying: Arc::default(),
            rounds: ROUNDS.into(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// Kept in the project until the owner dismisses it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockNotice {
    pub ms: i64,
    pub what: String,
}

/// The lock as clients see it. Never the hash, never a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LockView {
    /// Whether a call needs the passphrase to count as the owner's.
    pub on: bool,
    /// Where the lock is kept.
    pub file: Option<String>,
    /// Something the owner should look into now.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice: Option<LockNotice>,
}

pub(crate) fn check_passphrase(p: &str) -> Result<(), Error> {
    if p.chars().count() < MIN_PASSPHRASE {
        return Err(Error::invalid(format!(
            "a passphrase has at least {MIN_PASSPHRASE} characters"
        )));
    }
    if p.len() > MAX_PASSPHRASE {
        return Err(Error::invalid(format!(
            "a passphrase has at most {MAX_PASSPHRASE} bytes"
        )));
    }
    if p.chars().any(char::is_control) {
        return Err(Error::invalid("a passphrase has no control characters"));
    }
    Ok(())
}

/// An agent does not get to try.
fn not_an_agent(actor: &Origin) -> Result<(), Error> {
    match actor {
        Origin::Agent(_) => Err(Error::permission_denied(
            "agents cannot use the passphrase; ask the tester",
        )),
        Origin::Member { .. } => Err(Error::permission_denied(
            "the passphrase is the owner's, for calls from the owner's own account",
        )),
        _ => Ok(()),
    }
}

/// Where the lock of the user who runs this is.
pub fn file() -> Option<PathBuf> {
    default_file()
}

/// Whether the lock in `file` is on, for who works without a daemon. One
/// that cannot be read counts as on.
pub fn is_on(file: Option<&Path>) -> bool {
    Keeper::new(file.map(Path::to_path_buf)).state().is_on()
}

/// The owner, shown to be that where no daemon runs that could ask: the lock
/// is off, or the passphrase was given. A program of the owner's account can
/// change the files of a project without asking anybody; this is for what
/// goes through OxyTalon.
pub struct Owner(Origin);

impl Owner {
    pub fn show(
        actor: &Origin,
        file: Option<&Path>,
        passphrase: Option<&str>,
    ) -> Result<Self, Error> {
        crate::agent::human_only(actor, "do this")?;
        let keeper = Keeper::new(file.map(Path::to_path_buf));
        let s = keeper.state();
        match (&s.held, passphrase) {
            _ if !s.is_on() => {}
            (Some(l), Some(p)) if p.len() <= MAX_PASSPHRASE && l.open(p).is_some() => {}
            (Some(_), Some(_)) => return Err(Error::permission_denied("wrong passphrase")),
            (Some(_), None) => return Err(needed("do this")),
            (None, _) => {
                return Err(Error::new(
                    ErrorCode::Locked,
                    format!(
                        "the lock file cannot be read ({}): repair or delete it",
                        s.broken.as_deref().unwrap_or_default()
                    ),
                ));
            }
        }
        Ok(Self(actor.clone()))
    }

    pub fn origin(&self) -> &Origin {
        &self.0
    }
}

impl Engine {
    /// Whether a call is the owner's: the lock is off, or `token` was given
    /// for the passphrase.
    pub fn lock_lets_in(&self, token: Option<&str>) -> bool {
        let (on, changed) = {
            let mut s = self.keeper.state();
            let changed = s.refresh();
            let shut = s.is_on() && !token.is_some_and(|t| s.knows(t, Instant::now()));
            (!shut, changed)
        };
        if changed && let Err(e) = self.remember_lock() {
            tracing::warn!("cannot remember the lock: {e}");
        }
        on
    }

    pub fn lock_view(&self) -> Result<LockView, Error> {
        let (on, file, problem) = {
            let mut s = self.keeper.state();
            s.refresh();
            let file = s.file.as_ref().map(|f| f.display().to_string());
            let name = file.clone().unwrap_or_default();
            let problem = match (&s.broken, &s.held) {
                (Some(e), Some(_)) => Some(format!(
                    "the lock file {name} cannot be read ({e}); this daemon still asks for \
                     the passphrase it had"
                )),
                (Some(e), None) => Some(format!(
                    "the lock file {name} cannot be read ({e}), so nobody is let in: repair it, \
                     or delete it to take the lock off"
                )),
                (None, _) if s.gone => Some(format!(
                    "the lock file {name} was deleted or replaced without the passphrase; this \
                     daemon still asks for the passphrase it had"
                )),
                _ => None,
            };
            (s.is_on(), file, problem)
        };
        let notice = self.store().setting(NOTICE)?;
        Ok(LockView {
            on,
            file,
            problem,
            notice: notice.and_then(|v| serde_json::from_value(v).ok()),
        })
    }

    /// Try a passphrase on the lock held: one at a time, and slower after
    /// every wrong one. Returns the lock and the proof that it was right.
    async fn try_passphrase(
        &self,
        actor: &Origin,
        passphrase: String,
    ) -> Result<(Lock, [u8; 32]), Error> {
        not_an_agent(actor)?;
        let _one = self.keeper.trying.clone().lock_owned().await;
        let lock = {
            let mut s = self.keeper.state();
            s.refresh();
            let lock = s.held.clone().ok_or_else(|| match &s.broken {
                Some(e) => Error::new(
                    ErrorCode::Locked,
                    format!("the lock file cannot be read ({e}): repair or delete it"),
                ),
                None => Error::new(ErrorCode::NotFound, "no passphrase is set"),
            })?;
            let wait = s
                .next_try
                .map(|t| t.saturating_duration_since(Instant::now()))
                .filter(|w| !w.is_zero());
            if let Some(w) = wait {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "wrong passphrase {} times in a row: try again in {} s",
                        s.failures,
                        w.as_secs() + 1
                    ),
                ));
            }
            lock
        };
        let tried = lock.clone();
        // Longer than any passphrase that could have been set: wrong.
        let proof = if passphrase.len() > MAX_PASSPHRASE {
            None
        } else {
            tokio::task::spawn_blocking(move || tried.open(&passphrase))
                .await
                .map_err(|e| Error::internal(e.to_string()))?
        };
        let failures = {
            let mut s = self.keeper.state();
            if proof.is_some() {
                s.failures = 0;
                s.next_try = None;
            } else {
                s.failures = s.failures.saturating_add(1);
                if s.failures >= FREE_TRIES {
                    let secs = 1u64 << (s.failures - FREE_TRIES + 1).min(5);
                    s.next_try = Some(Instant::now() + Duration::from_secs(secs).min(MAX_WAIT));
                }
            }
            s.failures
        };
        match proof {
            Some(p) => Ok((lock, p)),
            None => {
                self.store().append_audit(
                    actor,
                    "lock.unlock",
                    &serde_json::json!({ "failures": failures }),
                    "permission_denied",
                )?;
                tracing::warn!(%actor, failures, "wrong passphrase");
                Err(Error::permission_denied("wrong passphrase"))
            }
        }
    }

    /// A token for the caller's next calls, for the right passphrase.
    pub async fn unlock(&self, actor: &Origin, passphrase: String) -> Result<String, Error> {
        let (lock, _) = self.try_passphrase(actor, passphrase).await?;
        self.store().append_audit(
            actor,
            "lock.unlock",
            &serde_json::json!({ "lock": lock.id }),
            "ok",
        )?;
        let mut s = self.keeper.state();
        if s.held.as_ref() != Some(&lock) {
            return Err(Error::new(
                ErrorCode::Conflict,
                "the passphrase was changed meanwhile: try again",
            ));
        }
        Ok(s.give_token())
    }

    /// Set the lock, or change it with the passphrase it has now. Every
    /// token stops working; the caller gets a new one.
    pub async fn set_lock(
        &self,
        actor: &Origin,
        current: Option<String>,
        passphrase: String,
    ) -> Result<String, Error> {
        not_an_agent(actor)?;
        check_passphrase(&passphrase)?;
        let old = self.old_lock(actor, current).await?;
        let rounds = self
            .keeper
            .rounds
            .load(std::sync::atomic::Ordering::Relaxed);
        let new = tokio::task::spawn_blocking(move || Lock::new(&passphrase, rounds))
            .await
            .map_err(|e| Error::internal(e.to_string()))?;
        let action = if old.is_some() {
            "lock.change"
        } else {
            "lock.set"
        };
        self.replace_lock(actor, action, old, Some(new))?;
        Ok(self.keeper.state().give_token())
    }

    /// Take the lock off, with its passphrase.
    pub async fn remove_lock(&self, actor: &Origin, current: String) -> Result<(), Error> {
        let old = self.try_passphrase(actor, current).await?;
        self.replace_lock(actor, "lock.remove", Some(old), None)
    }

    async fn old_lock(
        &self,
        actor: &Origin,
        current: Option<String>,
    ) -> Result<Option<(Lock, [u8; 32])>, Error> {
        if let Some(c) = current {
            return self.try_passphrase(actor, c).await.map(Some);
        }
        let mut s = self.keeper.state();
        s.refresh();
        if s.is_on() {
            return Err(Error::new(
                ErrorCode::Conflict,
                "a passphrase is set already: changing it needs the one it has now",
            ));
        }
        Ok(None)
    }

    fn replace_lock(
        &self,
        actor: &Origin,
        action: &str,
        old: Option<(Lock, [u8; 32])>,
        new: Option<Lock>,
    ) -> Result<(), Error> {
        let args = serde_json::json!({
            "lock": new.as_ref().map(|l| &l.id),
            "was": old.as_ref().map(|(l, _)| &l.id),
        });
        {
            let mut s = self.keeper.state();
            // Again, for a change made while the passphrase was worked out.
            s.refresh();
            if s.held.as_ref() != old.as_ref().map(|(l, _)| l) || (old.is_none() && s.is_on()) {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    "the passphrase was changed meanwhile: try again",
                ));
            }
            let file = s.file.clone().ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    "no place for the lock file: this account has no home directory",
                )
            })?;
            // Kept when the file cannot be read: only the lock is replaced.
            let mut f = LockFile::read(&file).ok().flatten().unwrap_or_default();
            f.version = 1;
            if let Some((lock, proof)) = &old {
                f.retire(lock, proof);
            }
            f.lock = new.clone();
            f.write(&file)?;
            s.adopt(new);
            s.gone = false;
            s.broken = None;
        }
        self.store().append_audit(actor, action, &args, "ok")?;
        self.remember_lock()?;
        // The owner knows about the lock now.
        self.clear_notice(actor)
    }

    /// Stop one token from working.
    pub fn lock_again(&self, token: &str) {
        let hash = sha(token.as_bytes());
        self.keeper.state().tokens.retain(|t| t.hash != hash);
    }

    /// The owner has read the notice about a lock that went missing.
    pub fn dismiss_lock_notice(&self, actor: &Origin) -> Result<(), Error> {
        crate::agent::human_only(actor, "dismiss the notice")?;
        self.clear_notice(actor)
    }

    fn clear_notice(&self, actor: &Origin) -> Result<(), Error> {
        let mut store = self.store();
        if store.setting(NOTICE)?.is_some() {
            store.remove_setting(actor, NOTICE, "lock.notice.dismiss", &serde_json::json!({}))?;
        }
        Ok(())
    }

    /// Keep the id of the lock held with the project.
    fn remember_lock(&self) -> Result<(), Error> {
        let id = self.keeper.state().held.as_ref().map(|l| l.id.clone());
        let mut store = self.store();
        let seen = store.setting(SEEN)?;
        if seen.as_ref().and_then(|v| v.as_str()) == id.as_deref() {
            return Ok(());
        }
        let args = serde_json::json!({ "lock": id });
        match &id {
            Some(id) => store.set_setting(
                &Origin::System,
                SEEN,
                &serde_json::json!(id),
                "lock.seen",
                &args,
            ),
            None => store
                .remove_setting(&Origin::System, SEEN, "lock.seen", &args)
                .map(|_| ()),
        }
    }

    /// At start: is the lock this project last saw still there?
    pub(crate) fn watch_lock_file(&self) -> Result<(), Error> {
        let (held, file) = {
            let s = self.keeper.state();
            if s.broken.is_some() {
                // Nobody is let in, and `lock_view` says why.
                return Ok(());
            }
            (s.held.as_ref().map(|l| l.id.clone()), s.file.clone())
        };
        let seen = self.store().setting(SEEN)?;
        let seen = seen.as_ref().and_then(|v| v.as_str()).map(str::to_string);
        if let Some(seen) = seen.filter(|s| Some(s) != held.as_ref()) {
            let past = file
                .as_deref()
                .and_then(|f| LockFile::read(f).ok().flatten())
                .is_some_and(|f| f.past.iter().any(|p| p.id == seen));
            if !past {
                let what = if held.is_some() {
                    "your passphrase lock was replaced by another one, without your passphrase"
                } else {
                    "your passphrase lock is gone: its file was deleted, so every program of \
                     your account can act as you again"
                };
                tracing::warn!("{what}");
                let notice = LockNotice {
                    ms: crate::now_ms(),
                    what: what.into(),
                };
                self.store().set_setting(
                    &Origin::System,
                    NOTICE,
                    &serde_json::json!(notice),
                    "lock.gone",
                    &serde_json::json!({ "was": seen, "lock": held }),
                )?;
            }
        }
        self.remember_lock()
    }

    /// For tests: another file and fewer rounds, so that none touches the
    /// lock of whoever runs them.
    #[doc(hidden)]
    pub fn use_lock_file(&self, file: &Path, rounds: u32) -> Result<(), Error> {
        self.keeper
            .rounds
            .store(rounds, std::sync::atomic::Ordering::Relaxed);
        *self.keeper.state() = State {
            file: Some(file.to_path_buf()),
            ..State::default()
        };
        self.keeper.state().refresh();
        self.watch_lock_file()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &str = "correct horse battery";

    fn agent(n: &str) -> Origin {
        Origin::Agent(n.into())
    }

    fn state(file: &Path) -> State {
        let mut s = State {
            file: Some(file.to_path_buf()),
            ..State::default()
        };
        s.refresh();
        s
    }

    fn save(file: &Path, lock: Option<Lock>, past: Vec<Past>) {
        let f = LockFile {
            version: 1,
            lock,
            past,
        };
        f.write(file).unwrap();
    }

    #[test]
    fn only_the_reserved_name_is_a_locked_caller() {
        for n in ["no-passphrase", "no-passphrase:terminal"] {
            for suffix in ["", "@remote"] {
                assert!(is_locked(&agent(&format!("{n}{suffix}"))));
            }
        }
        for a in [
            agent("no-passphrase2"),
            agent("claude"),
            Origin::User("no-passphrase".into()),
            Origin::System,
        ] {
            assert!(!is_locked(&a), "{a}");
            assert!(writer(&a).is_ok(), "{a}");
        }
        assert!(writer(&caller(false, "@remote")).is_ok());
        let asking = caller(true, "@remote");
        assert_eq!(writer(&asking).unwrap_err().code, ErrorCode::Locked);
        assert_eq!(plain(&asking), caller(false, "@remote"));
    }

    #[test]
    fn a_hash_opens_for_its_passphrase_only() {
        // RFC 7914, section 11: PBKDF2-HMAC-SHA256, 1 round.
        let l = Lock {
            id: String::new(),
            salt: hex::encode("salt"),
            rounds: 1,
            hash: String::new(),
        };
        assert!(hex::encode(l.derive("passwd")).starts_with("55ac046e56e3089fec1691c22544b605"));
        let l = Lock::new(PASS, 10);
        assert!(l.open(PASS).is_some());
        for wrong in ["", "correct horse batter", "Correct horse battery"] {
            assert!(l.open(wrong).is_none());
        }
        let text = serde_json::to_string(&l).unwrap();
        assert!(!text.contains("horse"));
        assert_ne!(Lock::new(PASS, 10).hash, l.hash);
    }

    #[test]
    fn a_deleted_or_replaced_file_does_not_open_a_running_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("lock.json");
        let mine = Lock::new(PASS, 10);
        save(&file, Some(mine.clone()), vec![]);
        let mut s = state(&file);
        assert!(s.is_on());

        std::fs::remove_file(&file).unwrap();
        assert!(!s.refresh());
        assert!(s.gone && s.held.as_ref() == Some(&mine));

        // Another lock, and a claim that the first was retired.
        let theirs = Lock::new("another passphrase", 10);
        for proof in [mine.hash.clone(), "00".repeat(32), String::new()] {
            let past = vec![Past {
                id: mine.id.clone(),
                proof,
            }];
            save(&file, Some(theirs.clone()), past.clone());
            s.refresh();
            assert!(s.gone && s.held.as_ref() == Some(&mine));
            save(&file, None, past);
            s.refresh();
            assert!(s.gone && s.held.as_ref() == Some(&mine));
        }
        // The same id with a hash of their own.
        let mut forged = theirs.clone();
        forged.id = mine.id.clone();
        save(&file, Some(forged), vec![]);
        s.refresh();
        assert_eq!(s.held.as_ref(), Some(&mine));

        // With the passphrase, the change holds.
        let mut f = LockFile {
            version: 1,
            ..LockFile::default()
        };
        f.retire(&mine, &mine.open(PASS).unwrap());
        f.lock = Some(theirs.clone());
        f.write(&file).unwrap();
        s.give_token();
        assert!(s.refresh());
        assert!(!s.gone && s.held == Some(theirs) && s.tokens.is_empty());
    }

    #[test]
    fn a_file_that_cannot_be_read_lets_nobody_in() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("lock.json");
        let mut weak = Lock::new(PASS, 10);
        weak.rounds = 0;
        let bad = serde_json::json!({ "version": 1, "lock": weak }).to_string();
        for text in ["", "{", "{}", r#"{"version":2}"#, &bad] {
            std::fs::write(&file, text).unwrap();
            let s = state(&file);
            assert!(s.is_on() && s.held.is_none(), "{text}");
        }
        std::fs::remove_file(&file).unwrap();
        assert!(!state(&file).is_on());
    }

    #[test]
    fn tokens_end_an_hour_after_their_last_use() {
        let mut s = State::default();
        let (a, b) = (s.give_token(), s.give_token());
        let t0 = Instant::now();
        let min = |n: u64| t0 + Duration::from_secs(60 * n);
        assert!(s.knows(&a, min(50)));
        assert!(s.knows(&a, min(100)));
        assert!(!s.knows(&b, min(100)));
        assert!(!s.knows(&a, min(161)));
        assert!(!s.knows("", min(0)));
        // The number is bounded; the one used longest ago goes.
        let first = s.give_token();
        let kept = s.give_token();
        for _ in 0..MAX_TOKENS - 1 {
            s.give_token();
        }
        assert_eq!(s.tokens.len(), MAX_TOKENS);
        assert!(!s.knows(&first, Instant::now()) && s.knows(&kept, Instant::now()));
    }

    #[test]
    fn passphrases_are_long_enough() {
        assert!(check_passphrase("elf letters").is_err());
        assert!(check_passphrase("twaalf teken").is_ok());
        assert!(check_passphrase("ééééééééééé").is_err());
        assert!(check_passphrase(&"a".repeat(MAX_PASSPHRASE + 1)).is_err());
        assert!(check_passphrase("with a\nnew line").is_err());
    }
}
