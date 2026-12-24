//! The vulnerability feed: newer advisories and fingerprint rules than the
//! ones that ship with OxyTalon, from a server or a folder a person chose.
//!
//! **Nothing is fetched until a person adds a feed**, and then only when a
//! person refreshes it or has switched its daily update on. Agents read its
//! status. A feed holds data only, and is taken in whole or not at all:
//! signed by a key the accepted root key vouches for
//! ([`oxytalon_market::feed`]), not expired, not older than the one held,
//! every file with the size and SHA-256 the index gives, and every advisory
//! and rule readable within its limits. Otherwise the held one stays, and
//! the status says why. Fetching tells the server that its files were read,
//! and nothing about a project.
//!
//! It is kept once for the user on the daemon's host ([`dir`]), so every
//! project has the same data; what a project does with it is audited there.
//! What is read back from disk is checked against the signature and hashes
//! again. The feed's server is infrastructure, like an extension registry:
//! see [`oxytalon_oast::http`].

use std::collections::BTreeSet;
use std::io::Write as _;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use oxytalon_market::feed::{self, Feed, FeedFile, INDEX_FILE, MAX_INDEX};
use oxytalon_market::{PublicKey, sha256_hex};
use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_store::{FlowReader, now_ms};
use oxytalon_vuln::conditions::{self, ConditionRules};
use oxytalon_vuln::data::{self, Data};
use oxytalon_vuln::fingerprint::Fingerprints;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::Engine;
use crate::agent::human_only;
use crate::ext_registry::Location;
use crate::vuln::{MODULE, rematch_components};

/// Names another directory for the feed (tests, a shared installation).
pub const ENV: &str = "OXYTALON_VULN_FEED";
const SETTINGS: &str = "settings.json";
/// A feed older than this is read again, when daily updates are on.
const EVERY_MS: i64 = 24 * 3_600_000;
/// After an update that failed.
const RETRY_MS: i64 = 3_600_000;
/// Before the first check of a daemon, so one that runs for a single
/// command contacts nobody.
const FIRST: Duration = Duration::from_secs(60);
const TICK: Duration = Duration::from_secs(600);

/// What ships with OxyTalon, or what a feed brought.
enum Held<T: 'static> {
    Shipped(&'static T),
    Fed(Box<T>),
}

impl<T> Deref for Held<T> {
    type Target = T;
    fn deref(&self) -> &T {
        match self {
            Held::Shipped(t) => t,
            Held::Fed(t) => t,
        }
    }
}

/// The advisories versions are compared with and the rules that recognise
/// products.
pub(crate) struct Knowledge {
    /// Kept with each match: `baseline 2026-12-24`, `feed 12 (2027-01-05)`.
    pub name: String,
    data: Held<Data>,
    fingerprints: Held<Fingerprints>,
    conditions: Held<ConditionRules>,
    /// Which index this was read from; empty without a feed.
    stamp: String,
    /// Why the feed is not in use although there is one.
    problem: Option<String>,
}

impl Knowledge {
    fn shipped(stamp: String, problem: Option<String>) -> Self {
        let data = data::baseline();
        Knowledge {
            name: format!("baseline {}", data.date),
            data: Held::Shipped(data),
            fingerprints: Held::Shipped(oxytalon_scan::fingerprints()),
            conditions: Held::Shipped(conditions::shipped()),
            stamp,
            problem,
        }
    }

    pub fn data(&self) -> &Data {
        &self.data
    }

    pub fn fingerprints(&self) -> &Fingerprints {
        &self.fingerprints
    }

    pub fn conditions(&self) -> &ConditionRules {
        &self.conditions
    }

    /// For clients: which data an answer stands on.
    pub fn info(&self) -> Value {
        let i = self.data.info();
        json!({
            "name": self.name, "date": i.date, "sources": i.sources, "advisories": i.advisories,
        })
    }
}

#[derive(Default)]
pub(crate) struct State {
    /// Used instead of [`dir`].
    dir: Mutex<Option<PathBuf>>,
    knowledge: Mutex<Option<Arc<Knowledge>>>,
    wake: Arc<Notify>,
}

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The feed a person added ([`SETTINGS`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Settings {
    location: String,
    /// The root key accepted for it.
    key: PublicKey,
    #[serde(default)]
    daily: bool,
    /// When its index was last read, and last asked for.
    #[serde(default)]
    checked_ms: i64,
    #[serde(default)]
    tried_ms: i64,
    /// Why the last try took nothing in.
    #[serde(default)]
    error: Option<String>,
}

/// Where the user's feed is kept: `$OXYTALON_VULN_FEED`, else `vuln-feed`
/// beside the project defaults. `None` when neither can be found.
pub fn dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os(ENV).filter(|v| !v.is_empty()) {
        return Some(d.into());
    }
    Some(crate::defaults::user_dir()?.join("vuln-feed"))
}

fn io(path: &Path) -> impl Fn(std::io::Error) -> Error {
    move |e| Error::internal(format!("{}: {e}", path.display()))
}

/// A file read whole; `None` when there is none. One over `max` is refused.
fn read(path: &Path, max: usize) -> Result<Option<Vec<u8>>, Error> {
    match crate::ext_registry::read_file(path, max) {
        Ok(b) => Ok(Some(b)),
        Err(_) if !path.exists() => Ok(None),
        Err(e) => Err(e),
    }
}

/// Written beside and renamed, so that nobody reads half a file.
fn write(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let tmp = path.with_extension("tmp");
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp).map_err(io(&tmp))?;
    f.write_all(bytes).map_err(io(&tmp))?;
    f.sync_all().map_err(io(&tmp))?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(io(path))
}

/// Held while the directory changes: daemons of several projects share it.
fn lock(dir: &Path) -> Result<std::fs::File, Error> {
    if !dir.is_dir() {
        std::fs::create_dir_all(dir).map_err(io(dir))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(io(dir))?;
        }
        #[cfg(windows)]
        crate::restrict_dir(dir)?;
    }
    let data = dir.join("data");
    std::fs::create_dir_all(&data).map_err(io(&data))?;
    let path = dir.join("lock");
    let file = std::fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(io(&path))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::new(
            ErrorCode::Conflict,
            "the vulnerability feed is being changed or updated right now; try again in a moment",
        )),
        Err(std::fs::TryLockError::Error(e)) => Err(io(&path)(e)),
    }
}

fn settings(dir: &Path) -> Result<Option<Settings>, Error> {
    let path = dir.join(SETTINGS);
    let Some(bytes) = read(&path, 1 << 16)? else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| Error::invalid(format!("{}: {e}", path.display())))
}

fn save(dir: &Path, s: &Settings) -> Result<(), Error> {
    let bytes = serde_json::to_vec_pretty(s).map_err(|e| Error::internal(e.to_string()))?;
    write(&dir.join(SETTINGS), &bytes)
}

fn no_feed() -> Error {
    Error::new(
        ErrorCode::NotFound,
        "no vulnerability feed is added; add one with `oxytalon vuln feed add`",
    )
}

/// The index held on disk, its signatures checked again.
fn held(dir: &Path, key: &PublicKey) -> Result<Option<(String, Feed)>, Error> {
    let Some(bytes) = read(&dir.join(INDEX_FILE), MAX_INDEX)? else {
        return Ok(None);
    };
    let text = text_of(bytes)?;
    let feed = Feed::open(&text, key)?;
    Ok(Some((text, feed)))
}

fn text_of(bytes: Vec<u8>) -> Result<String, Error> {
    String::from_utf8(bytes).map_err(|_| Error::invalid(format!("{INDEX_FILE} is not text")))
}

/// A file is kept under its hash: one that did not change is not fetched
/// again, and one that did never takes the place of the one in use.
fn kept_at(dir: &Path, f: &FeedFile) -> PathBuf {
    dir.join("data").join(format!("{}.gz", f.sha256))
}

fn check_file(f: &FeedFile, bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() as u64 != f.size || sha256_hex(bytes) != f.sha256 {
        return Err(Error::permission_denied(format!(
            "{} is not the file the feed's index lists; nothing was taken in",
            f.path
        )));
    }
    Ok(())
}

/// What the files of a feed hold. Rules it does not bring are those that
/// ship.
pub(crate) struct Contents {
    data: Data,
    fingerprints: Option<Fingerprints>,
    conditions: Option<ConditionRules>,
}

/// Reads the files of a feed; `bytes` gets each as downloaded. One that is
/// not as the index says, or holds anything unreadable, refuses the feed.
pub(crate) fn parse(
    index: &feed::FeedIndex,
    mut bytes: impl FnMut(&FeedFile) -> Result<Vec<u8>, Error>,
) -> Result<Contents, Error> {
    let mut parts = Vec::new();
    let (mut fingerprints, mut conditions) = (None, None);
    for f in index.files.iter().filter(|f| f.known()) {
        let gz = bytes(f)?;
        check_file(f, &gz)?;
        let name = |e: Error| Error::new(e.code, format!("{}: {}", f.path, e.message));
        let max = usize::try_from(f.unpacked).unwrap_or(usize::MAX);
        let json = data::unpack(&gz, max).map_err(name)?;
        let again = match f.kind.as_str() {
            feed::ADVISORIES => {
                parts.push(Data::read(&json).map_err(name)?);
                false
            }
            feed::FINGERPRINTS => fingerprints
                .replace(parse_rules(&json).map_err(name)?)
                .is_some(),
            _ => conditions
                .replace(parse_conditions(&json).map_err(name)?)
                .is_some(),
        };
        if again {
            return Err(Error::invalid(format!("a feed has one file of {}", f.kind)));
        }
    }
    if parts.is_empty() {
        return Err(Error::invalid("the feed holds no advisories"));
    }
    Ok(Contents {
        data: Data::join(index.date.clone(), parts)?,
        fingerprints,
        conditions,
    })
}

pub(crate) fn parse_conditions(json: &[u8]) -> Result<ConditionRules, Error> {
    let text = std::str::from_utf8(json).map_err(|_| Error::invalid("not text"))?;
    ConditionRules::parse(text).map_err(Error::invalid)
}

pub(crate) fn parse_rules(json: &[u8]) -> Result<Fingerprints, Error> {
    let text = std::str::from_utf8(json).map_err(|_| Error::invalid("not text"))?;
    oxytalon_scan::fingerprints()
        .with_rules(text)
        .map_err(Error::invalid)
}

/// The user's feed when there is a usable one, else what ships.
fn load(dir: Option<&Path>) -> Knowledge {
    let mut stamp = String::new();
    let fed = dir.map_or(Ok(None), |dir| from_disk(dir, &mut stamp));
    match fed {
        Ok(Some(k)) => k,
        Ok(None) => Knowledge::shipped(stamp, None),
        Err(e) => {
            tracing::warn!(error = %e.message, "vulnerability feed not used");
            Knowledge::shipped(stamp, Some(e.message))
        }
    }
}

/// What tells one index, accepted under one key, from another.
fn stamp_of(key: &PublicKey, text: &str) -> String {
    sha256_hex(format!("{key}\n{text}").as_bytes())
}

/// The stamp of what is on disk now, without reading the data.
fn stamp_on_disk(dir: &Path) -> Option<String> {
    let s = settings(dir).ok()?;
    let index = read(&dir.join(INDEX_FILE), MAX_INDEX).ok()?;
    Some(match (s, index) {
        (Some(s), Some(b)) => stamp_of(&s.key, &String::from_utf8_lossy(&b)),
        _ => String::new(),
    })
}

fn from_disk(dir: &Path, stamp: &mut String) -> Result<Option<Knowledge>, Error> {
    let Some(s) = settings(dir)? else {
        return Ok(None);
    };
    *stamp = stamp_on_disk(dir).unwrap_or_default();
    let Some((text, feed)) = held(dir, &s.key)? else {
        return Ok(None);
    };
    *stamp = stamp_of(&s.key, &text);
    let parsed = if feed.index.date < data::baseline().date {
        None
    } else {
        Some(parse(&feed.index, |f| {
            let path = kept_at(dir, f);
            crate::ext_registry::read_file(&path, f.size as usize)
        })?)
    };
    Ok(Some(knowledge_of(&feed, parsed, stamp.clone())))
}

/// `parsed` is `None` for a feed older than what ships.
fn knowledge_of(feed: &Feed, parsed: Option<Contents>, stamp: String) -> Knowledge {
    let i = &feed.index;
    let Some(c) = parsed else {
        return Knowledge::shipped(
            stamp,
            Some(format!(
                "the feed's data is of {}; what ships with this OxyTalon is newer",
                i.date
            )),
        );
    };
    Knowledge {
        name: format!("feed {} ({})", i.serial, i.date),
        data: Held::Fed(Box::new(c.data)),
        fingerprints: match c.fingerprints {
            Some(r) => Held::Fed(Box::new(r)),
            None => Held::Shipped(oxytalon_scan::fingerprints()),
        },
        conditions: match c.conditions {
            Some(r) => Held::Fed(Box::new(r)),
            None => Held::Shipped(conditions::shipped()),
        },
        stamp,
        problem: None,
    }
}

/// Read the index at `location`. Without a key, only the one it claims.
async fn fetch_index(location: &Location) -> Result<String, Error> {
    text_of(location.read(INDEX_FILE, MAX_INDEX).await?)
}

/// Fetch what is newer than the feed in `dir` and check all of it. The data
/// files are stored; the index, which puts them in use, is given back with
/// what it holds. `None` when the index is the one held.
async fn take(
    dir: &Path,
    location: &Location,
    key: PublicKey,
) -> Result<Option<(String, Feed, Knowledge)>, Error> {
    let text = fetch_index(location).await?;
    let feed = Feed::open(&text, &key)?;
    feed.check_time(now_ms())?;
    let missing: Vec<&FeedFile> = feed
        .index
        .files
        .iter()
        .filter(|f| f.known())
        .filter(|f| {
            let kept = read(&kept_at(dir, f), f.size as usize);
            !matches!(kept, Ok(Some(b)) if check_file(f, &b).is_ok())
        })
        .collect();
    // One that cannot be read any more is in nobody's way.
    if let Ok(Some((_, old))) = held(dir, &key)
        && !feed.check_follows(&old)?
        && missing.is_empty()
    {
        return Ok(None);
    }
    for f in missing {
        let bytes = location.read(&f.path, f.size as usize).await?;
        check_file(f, &bytes)?;
        write(&kept_at(dir, f), &bytes)?;
    }
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let parsed = parse(&feed.index, |f| {
            crate::ext_registry::read_file(&kept_at(&dir, f), f.size as usize)
        })?;
        let parsed = (feed.index.date >= data::baseline().date).then_some(parsed);
        let k = knowledge_of(&feed, parsed, stamp_of(&key, &text));
        Ok(Some((text, feed, k)))
    })
    .await
    .map_err(|e| Error::internal(e.to_string()))?
}

/// Remove data files that `feed` does not list.
fn prune(dir: &Path, feed: Option<&Feed>) {
    let keep: BTreeSet<PathBuf> = feed
        .iter()
        .flat_map(|f| &f.index.files)
        .map(|f| kept_at(dir, f))
        .collect();
    let Ok(entries) = std::fs::read_dir(dir.join("data")) else {
        return;
    };
    for e in entries.flatten() {
        if !keep.contains(&e.path()) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// `AddVulnFeed`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddFeedReq {
    /// An `https://` address, or a directory on the daemon's host.
    pub location: String,
    /// The feed's root key. Without one nothing is added: the answer says
    /// which key the feed shows, for a person to compare.
    #[serde(default)]
    pub key: Option<String>,
}

/// `SetVulnFeedUpdates`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedUpdatesReq {
    pub daily: bool,
}

/// The daily update.
pub(crate) fn start(engine: &Arc<Engine>) {
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::spawn(worker(
            Arc::downgrade(engine),
            engine.vuln_feed.wake.clone(),
        ));
    }
}

async fn worker(weak: Weak<Engine>, wake: Arc<Notify>) {
    let mut wait = FIRST;
    loop {
        tokio::select! {
            _ = wake.notified() => {}
            _ = tokio::time::sleep(wait) => {}
        }
        wait = TICK;
        let Some(engine) = weak.upgrade() else {
            return;
        };
        if let Err(e) = engine.update_vuln_feed_if_due(now_ms()).await {
            tracing::warn!(error = %e.message, "vulnerability feed not updated");
        }
    }
}

impl Engine {
    /// Keep the feed in `dir` instead of the user's directory.
    pub fn use_vuln_feed_dir(&self, dir: PathBuf) {
        *locked(&self.vuln_feed.dir) = Some(dir);
        *locked(&self.vuln_feed.knowledge) = None;
    }

    fn vuln_feed_dir(&self) -> Option<PathBuf> {
        locked(&self.vuln_feed.dir).clone().or_else(dir)
    }

    fn vuln_feed_place(&self) -> Result<PathBuf, Error> {
        self.vuln_feed_dir().ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                format!("no place to keep a vulnerability feed: set {ENV} or HOME"),
            )
        })
    }

    /// The data in use, read on first use: that takes a moment.
    pub(crate) fn knowledge(&self) -> Arc<Knowledge> {
        let mut held = locked(&self.vuln_feed.knowledge);
        held.get_or_insert_with(|| Arc::new(load(self.vuln_feed_dir().as_deref())))
            .clone()
    }

    /// `GetVulnFeed` as JSON. Contacts nobody.
    pub fn vuln_feed_json(&self) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let dir = self.vuln_feed_dir();
        let used = self.knowledge();
        let s = match &dir {
            Some(d) => settings(d)?,
            None => None,
        };
        let feed = match (&dir, s) {
            (Some(dir), Some(s)) => {
                let (index, problem) = match held(dir, &s.key) {
                    Ok(Some((_, f))) => (index_view(&f), used.problem.clone()),
                    Ok(None) => (Value::Null, Some("it has not been read yet".into())),
                    Err(e) => (Value::Null, Some(e.message)),
                };
                json!({
                    "location": s.location,
                    "key": s.key,
                    "fingerprint": s.key.fingerprint(),
                    "daily": s.daily,
                    "checked_ms": s.checked_ms,
                    "tried_ms": s.tried_ms,
                    "error": s.error,
                    "index": index,
                    "problem": problem,
                })
            }
            _ => Value::Null,
        };
        Ok(json!({
            "feed": feed,
            "using": used.info(),
            "shipped": data::baseline().date,
            "directory": dir,
        }))
    }

    /// `AddVulnFeed` (person only): reads its index once. With the feed's
    /// root key it is taken in; without, the answer says which key it shows.
    pub async fn add_vuln_feed(
        self: &Arc<Self>,
        actor: &Origin,
        req: AddFeedReq,
    ) -> Result<Value, Error> {
        human_only(actor, "add a vulnerability feed")?;
        self.require_module(MODULE)?;
        let text = req.location.trim();
        // The root directory is nothing but a slash.
        let text = match text.trim_end_matches('/') {
            "" => text,
            t => t,
        };
        let location = Location::parse_for(text, "feed", INDEX_FILE)?;
        let Some(key) = req.key.as_deref().map(str::trim).filter(|k| !k.is_empty()) else {
            let shown = fetch_index(&location).await?;
            let key = feed::claimed_root(&shown)?;
            let f = Feed::open(&shown, &key)?;
            return Ok(json!({
                "added": false, "location": text, "key": key,
                "fingerprint": key.fingerprint(), "index": index_view(&f),
            }));
        };
        let key: PublicKey = key.parse()?;
        let dir = self.vuln_feed_place()?;
        let _lock = lock(&dir)?;
        if let Some(s) = settings(&dir)? {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "a feed is already added, at {}; remove it first to change it",
                    s.location
                ),
            ));
        }
        // Left by a removal that was cut short.
        let _ = std::fs::remove_file(dir.join(INDEX_FILE));
        let Some((index, feed, used)) = take(&dir, &location, key).await? else {
            return Err(Error::internal("the feed was not read"));
        };
        let now = now_ms();
        save(
            &dir,
            &Settings {
                location: text.into(),
                key,
                daily: false,
                checked_ms: now,
                tried_ms: now,
                error: None,
            },
        )?;
        write(&dir.join(INDEX_FILE), index.as_bytes())?;
        let compared = self
            .feed_changed(actor, "vuln.feed.add", text, Some(&feed), used)
            .await?;
        prune(&dir, Some(&feed));
        let mut out = self.vuln_feed_json()?;
        out["added"] = true.into();
        out["compared"] = compared.into();
        Ok(out)
    }

    /// `RefreshVulnFeed` (person only).
    pub async fn refresh_vuln_feed(self: &Arc<Self>, actor: &Origin) -> Result<Value, Error> {
        human_only(actor, "update the vulnerability feed")?;
        self.require_module(MODULE)?;
        let compared = self.update_vuln_feed(actor).await?;
        let mut out = self.vuln_feed_json()?;
        out["updated"] = compared.is_some().into();
        out["compared"] = compared.unwrap_or(0).into();
        Ok(out)
    }

    /// `SetVulnFeedUpdates` (person only): update the feed once a day.
    pub fn set_vuln_feed_updates(
        &self,
        actor: &Origin,
        req: &FeedUpdatesReq,
    ) -> Result<Value, Error> {
        human_only(actor, "change the updates of the vulnerability feed")?;
        self.require_module(MODULE)?;
        let dir = self.vuln_feed_place()?;
        {
            let _lock = lock(&dir)?;
            let mut s = settings(&dir)?.ok_or_else(no_feed)?;
            s.daily = req.daily;
            save(&dir, &s)?;
        }
        self.store().append_audit(
            actor,
            "vuln.feed.updates",
            &json!({ "daily": req.daily }),
            "ok",
        )?;
        self.vuln_feed.wake.notify_one();
        self.vuln_feed_json()
    }

    /// `RemoveVulnFeed` (person only): back to the data that ships.
    pub async fn remove_vuln_feed(self: &Arc<Self>, actor: &Origin) -> Result<Value, Error> {
        human_only(actor, "remove the vulnerability feed")?;
        self.require_module(MODULE)?;
        let dir = self.vuln_feed_place()?;
        let _lock = lock(&dir)?;
        // Also one whose settings cannot be read any more.
        let location = match settings(&dir) {
            Ok(Some(s)) => s.location,
            Ok(None) => return Err(no_feed()),
            Err(_) => String::new(),
        };
        for name in [SETTINGS, INDEX_FILE] {
            let path = dir.join(name);
            if path.exists() {
                std::fs::remove_file(&path).map_err(io(&path))?;
            }
        }
        prune(&dir, None);
        let used = Knowledge::shipped(String::new(), None);
        let compared = self
            .feed_changed(actor, "vuln.feed.remove", &location, None, used)
            .await?;
        let mut out = self.vuln_feed_json()?;
        out["compared"] = compared.into();
        Ok(out)
    }

    /// Take in what is newer; how many components were compared again, or
    /// `None` when the feed has nothing new. A failure is kept for the
    /// status and leaves the feed held in use.
    async fn update_vuln_feed(self: &Arc<Self>, actor: &Origin) -> Result<Option<usize>, Error> {
        let dir = self.vuln_feed_place()?;
        let _lock = lock(&dir)?;
        let mut s = settings(&dir)?.ok_or_else(no_feed)?;
        let taken = match Location::parse_for(&s.location, "feed", INDEX_FILE) {
            Ok(l) => take(&dir, &l, s.key).await,
            Err(e) => Err(e),
        };
        s.tried_ms = now_ms();
        s.error = taken.as_ref().err().map(|e| e.message.clone());
        if taken.is_ok() {
            s.checked_ms = s.tried_ms;
        }
        if let Ok(Some((index, ..))) = &taken {
            write(&dir.join(INDEX_FILE), index.as_bytes())?;
        }
        save(&dir, &s)?;
        let taken = match taken {
            Ok(t) => t,
            Err(e) => {
                prune(
                    &dir,
                    held(&dir, &s.key).ok().flatten().map(|h| h.1).as_ref(),
                );
                self.store().append_audit(
                    actor,
                    "vuln.feed.refresh",
                    &json!({ "location": s.location, "error": e.message }),
                    e.code.as_str(),
                )?;
                return Err(e);
            }
        };
        let Some((_, feed, used)) = taken else {
            return Ok(None);
        };
        let compared = self
            .feed_changed(actor, "vuln.feed.refresh", &s.location, Some(&feed), used)
            .await?;
        prune(&dir, Some(&feed));
        Ok(Some(compared))
    }

    /// Put other data in use, audit it and compare the project's components
    /// again.
    async fn feed_changed(
        self: &Arc<Self>,
        actor: &Origin,
        action: &str,
        location: &str,
        feed: Option<&Feed>,
        used: Knowledge,
    ) -> Result<usize, Error> {
        let args = json!({
            "location": location,
            "key": feed.map(|f| f.certificate.root),
            "serial": feed.map(|f| f.index.serial),
            "date": feed.map(|f| &f.index.date),
            "using": used.name,
        });
        *locked(&self.vuln_feed.knowledge) = Some(Arc::new(used));
        self.store().append_audit(actor, action, &args, "ok")?;
        self.compare_components_again().await
    }

    async fn compare_components_again(self: &Arc<Self>) -> Result<usize, Error> {
        let weak = Arc::downgrade(self);
        let project = self.project.clone();
        tokio::task::spawn_blocking(move || rematch_components(&weak, &FlowReader::open(&project)?))
            .await
            .map_err(|e| Error::internal(e.to_string()))?
    }

    /// The daily update when a person has it on and it is due; also takes
    /// over what another project's daemon fetched or removed meanwhile.
    pub async fn update_vuln_feed_if_due(self: &Arc<Self>, now: i64) -> Result<(), Error> {
        if !self.module_enabled(MODULE) {
            return Ok(());
        }
        let Some(dir) = self.vuln_feed_dir() else {
            return Ok(());
        };
        let due = settings(&dir)?.is_some_and(|s| {
            s.daily
                && now.saturating_sub(s.checked_ms) >= EVERY_MS
                && now.saturating_sub(s.tried_ms) >= RETRY_MS
        });
        if due {
            match self.update_vuln_feed(&Origin::System).await {
                // Another daemon is at it.
                Err(e) if e.code == ErrorCode::Conflict => {}
                Err(e) => return Err(e),
                Ok(_) => {}
            }
        }
        let used = locked(&self.vuln_feed.knowledge).clone();
        if let Some(used) = used
            && stamp_on_disk(&dir).is_some_and(|s| s != used.stamp)
        {
            let new = tokio::task::spawn_blocking(move || load(Some(&dir)))
                .await
                .map_err(|e| Error::internal(e.to_string()))?;
            *locked(&self.vuln_feed.knowledge) = Some(Arc::new(new));
            self.compare_components_again().await?;
        }
        Ok(())
    }
}

fn index_view(f: &Feed) -> Value {
    let i = &f.index;
    json!({
        "name": i.name,
        "serial": i.serial,
        "date": i.date,
        "created_ms": i.created_ms,
        "expires_ms": i.expires_ms,
        "expired": f.expired(now_ms()),
        "key_expires_ms": f.certificate.expires_ms,
        "files": i.files.len(),
        "advisories": i.files.iter().filter(|f| f.kind == feed::ADVISORIES)
            .map(|f| f.records).sum::<u64>(),
    })
}
