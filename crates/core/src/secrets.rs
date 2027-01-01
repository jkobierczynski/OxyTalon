//! The secrets a project stores, wherever they are kept: which there are
//! and how old they are, forgetting them, and telling whether a text is one.
//!
//! **No value leaves this module.** A secret is named by its [`SecretRef`];
//! [`Held`], which has the value, is private and not `Debug`. Forgetting is
//! for people. The list is for agents too: it has names only.
//!
//! **A new place that stores a secret is added to [`Engine::held`]**, or
//! nobody can see that it is there, and forgetting everything leaves it.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_proxy::ca::{KEY_FILES, remove_file};
use oxytalon_session::credential::{ACCESS_TOKEN_KEY, ROTATED_REFRESH_KEY};
use oxytalon_store::extensions::SettingValue;
use oxytalon_store::vault::{self, PROJECT, SecretId, SecretRow};
use oxytalon_store::{PROFILE_DEFINITION, PROFILE_STATE, Store};
use serde::{Deserialize, Serialize};

use crate::ca::{CA_KEY, LEAF_KEY};
use crate::session::SessionChange;
use crate::{Engine, EventKind};

/// How often what could not be done at once is tried again.
const AGAIN: Duration = Duration::from_secs(2);

/// What the stored secrets need now and then: a key that is back, cutting
/// the write-ahead log where a reader was in the way, and once, after the
/// secrets of an older version were encrypted, writing the database anew.
pub(crate) fn start(engine: &Arc<Engine>) {
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let weak = Arc::downgrade(engine);
    rt.spawn(async move {
        let mut rebuilt = false;
        loop {
            tokio::time::sleep(AGAIN).await;
            let Some(engine) = weak.upgrade() else {
                return;
            };
            let tend = move || {
                engine.tend_secrets();
                let store = engine.store();
                store.cut_log_if_due();
                // Not at open: a large database takes longer than a client
                // waits for its daemon.
                if store.plain_left() || rebuilt {
                    return rebuilt;
                }
                if let Err(e) = store.rebuild_if_due() {
                    tracing::warn!("the database is not written anew, so older copies of secrets may be left in it: {e}");
                }
                true
            };
            match tokio::task::spawn_blocking(tend).await {
                Ok(r) => rebuilt = r,
                Err(_) => return,
            }
        }
    });
}

/// What kind of thing a secret belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecretKind {
    /// The password of an upstream proxy; its owner is the proxy's URL.
    UpstreamProxy,
    /// The private key of a client certificate; its owner is the destination.
    ClientCertificate,
    /// A credential, token, cookie or variable of a session profile; its
    /// owner is the profile's id.
    SessionProfile,
    /// The token of an OAST server.
    Oast,
    /// A secret setting of an extension; its owner is the extension's id.
    Extension,
    /// The private keys of the project's CA.
    Ca,
}

impl SecretKind {
    pub const ALL: [Self; 6] = [
        Self::UpstreamProxy,
        Self::ClientCertificate,
        Self::SessionProfile,
        Self::Oast,
        Self::Extension,
        Self::Ca,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::UpstreamProxy => "upstream-proxy",
            Self::ClientCertificate => "client-certificate",
            Self::SessionProfile => "session-profile",
            Self::Oast => "oast",
            Self::Extension => "extension",
            Self::Ca => "ca",
        }
    }
}

impl FromStr for SecretKind {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or_else(|| {
                let known: Vec<&str> = Self::ALL.iter().map(|k| k.as_str()).collect();
                Error::invalid(format!(
                    "unknown kind of secret {s:?} (one of: {})",
                    known.join(", ")
                ))
            })
    }
}

/// Names one stored secret, never with its value. Written as
/// `kind/owner/name`, such as `session-profile/3/@access_token`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SecretRef {
    pub kind: SecretKind,
    pub owner: String,
    pub name: String,
}

impl SecretRef {
    fn new(kind: SecretKind, owner: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            kind,
            owner: owner.into(),
            name: name.into(),
        }
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}/{}", self.kind.as_str(), self.owner, self.name)
    }
}

impl FromStr for SecretRef {
    type Err = Error;

    /// The owner may hold slashes (a proxy's URL does), the name never.
    fn from_str(s: &str) -> Result<Self, Error> {
        let parts = s
            .split_once('/')
            .and_then(|(kind, rest)| rest.rsplit_once('/').map(|(o, n)| (kind, o, n)))
            .filter(|(_, o, n)| !o.is_empty() && !n.is_empty());
        let Some((kind, owner, name)) = parts else {
            return Err(Error::invalid(format!(
                "{s:?} names no secret: expected kind/owner/name, as `oxytalon secrets list` shows them"
            )));
        };
        Ok(Self::new(kind.parse()?, owner, name))
    }
}

/// One stored secret as listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoredSecret {
    /// The [`SecretRef`] as text; what forgetting it takes.
    pub id: String,
    #[serde(flatten)]
    pub secret: SecretRef,
    /// The owner in words, where the owner is only an id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_name: Option<String>,
    /// What it is.
    pub what: String,
    /// When it was set, where that is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_ms: Option<i64>,
    /// When it was last used, to the minute, where that is kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_ms: Option<i64>,
    /// When it stops working, where that is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<i64>,
    /// The copies of the project, made earlier, that may give it away.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub old_copies: Vec<OldCopies>,
    /// Why it cannot be forgotten here, and what to do instead.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep: Option<String>,
}

/// Copies of the project from before a moment, such as backups, in which a
/// secret that is still in use can be read by whoever has them. OxyTalon
/// cannot reach them: only changing the secret where it is valid helps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct OldCopies {
    pub before_ms: i64,
    pub how: Exposure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    /// It was stored as it is, before stored secrets were encrypted.
    Stored,
    /// It is encrypted in them, but the recorded traffic was not, and may
    /// have it in the requests it was sent with.
    Traffic,
}

/// When the audit log says that something stopped being readable.
struct Encryptions {
    /// By the name of the row it was stored in.
    secrets: HashMap<String, i64>,
    ca: Option<i64>,
    project: Option<i64>,
}

impl Encryptions {
    fn read(store: &Store) -> Result<Self, Error> {
        let mut all = Self {
            secrets: HashMap::new(),
            ca: None,
            project: None,
        };
        let mut always = false;
        for a in store.audit_of(&[
            "project.create",
            "project.encrypt",
            "project.restore",
            "secrets.encrypt",
            "ca.encrypt",
            "ca.create",
            "ca.import",
            "ca.regenerate",
        ])? {
            match a.action.as_str() {
                "project.create" => always = a.args["encrypted"].is_string(),
                // A backup of a project that was not encrypted gives one
                // that is.
                "project.encrypt" | "project.restore" => {
                    all.project = all.project.or((!always).then_some(a.ts_ms));
                }
                "secrets.encrypt" => {
                    let names = a.args["secrets"].as_array().into_iter().flatten();
                    for n in names.filter_map(|n| n.as_str()) {
                        all.secrets.insert(n.to_string(), a.ts_ms);
                    }
                }
                "ca.encrypt" => all.ca = Some(a.ts_ms),
                _ if a.result == "ok" => all.ca = None,
                _ => {}
            }
        }
        Ok(all)
    }

    /// The copies that may have this one, which was not there before
    /// `since`. Without that, nobody knows, and it may be older.
    fn copies(&self, s: &SecretRef, since: Option<i64>) -> Vec<OldCopies> {
        let row = match (s.kind, s.name.as_str()) {
            (SecretKind::SessionProfile, REQUESTS) => PROFILE_DEFINITION,
            (SecretKind::SessionProfile, n) if n == COOKIES || n.starts_with(VARIABLE) => {
                PROFILE_STATE
            }
            (_, n) => n,
        };
        let stored = match s.kind {
            SecretKind::Ca => self.ca.filter(|_| matches!(&*s.name, CA_KEY | LEAF_KEY)),
            kind => self
                .secrets
                .get(&SecretRef::new(kind, &s.owner, row).to_string())
                .copied()
                .filter(|at| since.is_none_or(|s| s <= *at)),
        };
        // What OxyTalon sends to targets; the others go to a proxy or an
        // OAST server, which is not recorded, or nowhere.
        let sent = matches!(s.kind, SecretKind::SessionProfile | SecretKind::Extension);
        let traffic = self
            .project
            .filter(|at| sent && since.is_none_or(|s| s <= *at));
        [(stored, Exposure::Stored), (traffic, Exposure::Traffic)]
            .into_iter()
            .filter_map(|(at, how)| at.map(|before_ms| OldCopies { before_ms, how }))
            .collect()
    }
}

/// A stored secret with its value. Not `Debug`, not `Serialize`.
struct Held {
    entry: StoredSecret,
    /// It is not older than this, where that is known.
    since_ms: Option<i64>,
    value: Value,
}

enum Value {
    Is(String),
    /// The entry stands for several values or for a request that may hold
    /// one.
    Many,
    /// The key is away, or the stored text is damaged.
    Unreadable,
}

impl Held {
    fn new(secret: SecretRef, what: &str, value: Value) -> Self {
        Self {
            entry: StoredSecret {
                id: secret.to_string(),
                secret,
                owner_name: None,
                what: what.into(),
                set_ms: None,
                used_ms: None,
                expires_ms: None,
                old_copies: Vec::new(),
                keep: None,
            },
            since_ms: None,
            value,
        }
    }
}

/// Whether a text is a stored secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretMatch {
    No,
    /// It is, under these names.
    Yes(Vec<SecretRef>),
    /// The stored secrets cannot be read now, so nobody can say. Whoever
    /// asks before letting a value out has to refuse.
    Unknown,
}

/// Shorter values are too often ordinary words to say anything.
pub const MIN_MATCH: usize = 8;

/// The stored secrets as they are now, to look several texts up in. Made
/// for one check and dropped after it, so it never goes stale.
pub struct SecretLookup {
    /// `None`: they could not be read.
    values: Option<HashMap<String, Vec<SecretRef>>>,
}

impl SecretLookup {
    pub fn find(&self, text: &str) -> SecretMatch {
        let Some(values) = &self.values else {
            return SecretMatch::Unknown;
        };
        if text.len() < MIN_MATCH {
            return SecretMatch::No;
        }
        match values.get(&comparable(text)) {
            Some(refs) => SecretMatch::Yes(refs.clone()),
            None => SecretMatch::No,
        }
    }

    /// Whether one of `texts` has a stored secret in it, but for those
    /// `known` says the receiver has anyway. It answers with names; only
    /// `known` sees a value.
    pub(crate) fn within(
        &self,
        texts: &[Vec<u8>],
        mut known: impl FnMut(&str) -> Result<bool, Error>,
    ) -> Result<SecretMatch, Error> {
        let Some(values) = &self.values else {
            return Ok(SecretMatch::Unknown);
        };
        let texts: Vec<Vec<u8>> = texts.iter().map(|t| t.to_ascii_lowercase()).collect();
        let mut keys: Option<Vec<Vec<u8>>> = None;
        for (value, refs) in values {
            let texts = if value.contains(PEM) {
                keys.get_or_insert_with(|| {
                    let bare = |t: &Vec<u8>| {
                        let mut t = t.clone();
                        t.retain(|b| !b.is_ascii_whitespace());
                        t
                    };
                    texts.iter().map(bare).collect()
                })
            } else {
                &texts
            };
            if texts.iter().any(|t| crate::agent_tokens::holds(t, value)) && !known(value)? {
                return Ok(SecretMatch::Yes(refs.clone()));
            }
        }
        Ok(SecretMatch::No)
    }
}

/// Finds the stored secrets in bytes; see [`Engine::secret_finder`].
pub(crate) struct SecretFinder {
    re: Option<regex::bytes::Regex>,
    /// Every stored secret could be read.
    pub(crate) complete: bool,
}

impl SecretFinder {
    pub(crate) fn new(values: Vec<String>, complete: bool) -> Self {
        let mut forms: Vec<String> = values
            .iter()
            .filter(|v| v.len() >= MIN_MATCH)
            .flat_map(|v| line_endings(v))
            .flat_map(|v| written(&v))
            .collect();
        // The longest first: one value may begin another.
        forms.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        forms.dedup();
        if forms.is_empty() {
            return Self { re: None, complete };
        }
        let any: Vec<String> = forms.iter().map(|f| regex::escape(f)).collect();
        let re = regex::bytes::RegexBuilder::new(&any.join("|"))
            .size_limit(256 << 20)
            .build();
        if let Err(e) = &re {
            tracing::warn!("stored secrets cannot be looked for: {e}");
        }
        Self {
            complete: complete && re.is_ok(),
            re: re.ok(),
        }
    }

    pub(crate) fn ranges(&self, bytes: &[u8]) -> Vec<std::ops::Range<usize>> {
        let Some(re) = &self.re else {
            return Vec::new();
        };
        re.find_iter(bytes).map(|m| m.range()).collect()
    }
}

/// A PEM block is stored with the line endings of where it was made, and is
/// the same key with the others.
fn line_endings(v: &str) -> Vec<String> {
    if !v.contains(PEM) {
        return vec![v.to_string()];
    }
    let lf = v.replace("\r\n", "\n");
    vec![lf.replace('\n', "\r\n"), lf]
}

/// The ways a value is written in a message or a report: as it is, encoded
/// for a URL, inside JSON or HTML, and in Base64.
fn written(v: &str) -> Vec<String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
    let url = oxytalon_active::encode::form_encode(v);
    let json = serde_json::Value::from(v).to_string();
    let html = v
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    let mut all = vec![
        url.replace('+', "%20"),
        url,
        json[1..json.len() - 1].to_string(),
        html.replace('\'', "&#39;"),
        html,
        STANDARD_NO_PAD.encode(v),
        URL_SAFE_NO_PAD.encode(v),
        v.to_string(),
    ];
    all.sort();
    all.dedup();
    all
}

const PEM: &str = "-----BEGIN";

/// An extension's setting is stored as JSON; what it stands for is compared.
fn setting_text(json: String) -> String {
    match serde_json::from_str(&json) {
        Ok(serde_json::Value::String(s)) => s,
        _ => json,
    }
}

/// A PEM block is the same key however its lines are broken.
fn comparable(text: &str) -> String {
    if text.contains("-----BEGIN ") {
        text.split_whitespace().collect()
    } else {
        text.to_string()
    }
}

/// Which secrets to forget: named ones, every one of a kind, or all.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForgetReq {
    /// As the list names them.
    #[serde(default)]
    pub ids: Vec<String>,
    #[serde(default)]
    pub kind: Option<SecretKind>,
    #[serde(default)]
    pub all: bool,
    /// Say what would be forgotten and change nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// What was forgotten, and what was not and why.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Forgotten {
    pub forgotten: Vec<String>,
    pub kept: Vec<Kept>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Kept {
    pub id: String,
    pub why: String,
}

const CA_KEY_WHAT: &str = "private key of the project's CA";
const LEAF_KEY_WHAT: &str = "private key of the certificates the proxy shows";
const KEEP_CA: &str = "the proxy cannot work without one: `oxytalon ca regenerate` makes a new one";
/// Before the name of a file with a CA's key.
const FILE: &str = "file:";
const COOKIES: &str = "@cookies";
/// Before a variable's name.
const VARIABLE: &str = "@var:";
const REQUESTS: &str = "@requests";

impl Engine {
    /// Every stored secret with its value: the one list of the places that
    /// have any.
    fn held(&self) -> Result<Vec<Held>, Error> {
        use SecretKind as K;
        let mut list = Vec::new();
        let mut whole = HashSet::new();
        let profiles = self.list_sessions()?;
        for (row, value) in self.stored_rows()? {
            let kind: K = row.kind.parse()?;
            let readable = !matches!(value, Value::Unreadable);
            // What is in them is listed below, one by one, or if it cannot be
            // read, here as a whole.
            if matches!(&*row.name, PROFILE_DEFINITION | PROFILE_STATE) {
                if readable {
                    continue;
                }
                whole.insert((row.owner.clone(), row.name.clone()));
            }
            let what = match (kind, row.name.as_str()) {
                (K::UpstreamProxy, _) => "upstream proxy password",
                (K::ClientCertificate, _) => "client certificate private key",
                (K::SessionProfile, ACCESS_TOKEN_KEY) => "issued access token",
                (K::SessionProfile, ROTATED_REFRESH_KEY) => "issued refresh token",
                (K::SessionProfile, PROFILE_DEFINITION) => "macro requests, rules and check",
                (K::SessionProfile, PROFILE_STATE) => "cookies and variables",
                (K::SessionProfile, _) => "session profile secret",
                (K::Oast, _) => "OAST server token",
                (K::Extension, _) => "secret extension setting",
                (K::Ca, CA_KEY) => CA_KEY_WHAT,
                (K::Ca, _) => LEAF_KEY_WHAT,
            };
            let profile = (kind == K::SessionProfile)
                .then(|| profiles.iter().find(|p| p.id.to_string() == row.owner))
                .flatten();
            let mut h = Held::new(SecretRef::new(kind, row.owner, &row.name), what, value);
            h.entry.set_ms = (row.set_ms > 0).then_some(row.set_ms);
            h.since_ms = h.entry.set_ms;
            h.entry.used_ms = row.used_ms;
            if kind == K::Ca && readable {
                h.entry.keep = Some(KEEP_CA.into());
            }
            h.entry.owner_name = profile.map(|p| p.name.clone());
            if row.name == ACCESS_TOKEN_KEY {
                h.entry.expires_ms = profile.and_then(|p| p.state.token.as_ref()?.expires_ms);
            }
            list.push(h);
        }
        for p in &profiles {
            let whole = |part: &str| whole.contains(&(p.id.to_string(), part.to_string()));
            let mut push = |name: String, what: String, keep: Option<String>| {
                let r = SecretRef::new(K::SessionProfile, p.id.to_string(), name);
                let mut h = Held::new(r, &what, Value::Many);
                h.entry.owner_name = Some(p.name.clone());
                h.entry.keep = keep;
                h.since_ms = Some(p.created_ms);
                list.push(h);
            };
            if !whole(PROFILE_STATE) {
                let cookies = p.state.jar.len();
                if cookies > 0 {
                    push(COOKIES.into(), format!("{cookies} cookie(s)"), None);
                }
                // Not looked up: most hold an id or a name, not a secret.
                for name in p.state.vars.keys() {
                    push(format!("{VARIABLE}{name}"), "variable".into(), None);
                }
            }
            // What a person typed into them cannot be told from the rest.
            if !whole(PROFILE_DEFINITION)
                && (!p.config.macros.is_empty() || !p.config.rules.is_empty())
            {
                push(
                    REQUESTS.into(),
                    "macro requests and rules, which may hold a login".into(),
                    Some(format!(
                        "part of the profile's definition: remove the macro or rule, or delete the profile {:?}",
                        p.name
                    )),
                );
            }
        }
        list.extend(self.ca_files()?);
        list.sort_by(|a, b| a.entry.secret.cmp(&b.entry.secret));
        Ok(list)
    }

    /// The CA's keys in files: those of an older version until they are
    /// moved, and any that lie there although the project's are in the store.
    fn ca_files(&self) -> Result<Vec<Held>, Error> {
        let stored = crate::ca::is_stored(&self.store())?;
        let mut list = Vec::new();
        for (file, name) in KEY_FILES.into_iter().zip([CA_KEY, LEAF_KEY]) {
            let path = self.project.join("ca").join(file);
            let value = match std::fs::read_to_string(&path) {
                Ok(k) => Value::Is(k),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    tracing::warn!("{}: {e}", path.display());
                    Value::Unreadable
                }
            };
            let (name, what) = match (stored, name) {
                (true, _) => (format!("{FILE}{file}"), "private key in a file, not in use"),
                (false, CA_KEY) => (name.to_string(), CA_KEY_WHAT),
                (false, _) => (name.to_string(), LEAF_KEY_WHAT),
            };
            let mut h = Held::new(SecretRef::new(SecretKind::Ca, PROJECT, name), what, value);
            h.entry.set_ms = std::fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_millis()).ok());
            h.entry.keep = (!stored).then(|| KEEP_CA.into());
            list.push(h);
        }
        Ok(list)
    }

    /// The secrets in the database, each with its value where the key is
    /// there.
    fn stored_rows(&self) -> Result<Vec<(SecretRow, Value)>, Error> {
        let store = self.store();
        let mut rows = store.secret_rows()?;
        if store.plain_left() {
            rows.extend(
                crate::network::plain(&store)?
                    .0
                    .into_iter()
                    .map(|s| SecretRow {
                        kind: s.kind.into(),
                        owner: s.owner,
                        name: s.name,
                        set_ms: s.set_ms,
                        used_ms: None,
                    }),
            );
        }
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let id = SecretId::new(&row.kind, &row.owner, &row.name);
                let value = match store.peek_secret(&id) {
                    Ok(None) => return None,
                    Ok(Some(v)) if row.kind == vault::EXTENSION => Value::Is(setting_text(v)),
                    Ok(Some(v)) => Value::Is(v),
                    Err(_) => Value::Unreadable,
                };
                Some((row, value))
            })
            .collect())
    }

    /// Every stored secret by name, never with its value. A read, for
    /// agents too.
    pub fn stored_secrets(&self) -> Result<Vec<StoredSecret>, Error> {
        let (held, was) = (self.held()?, Encryptions::read(&self.store())?);
        let now = oxytalon_store::now_ms();
        Ok(held
            .into_iter()
            .map(|mut h| {
                // One that has run out gives nothing away any more.
                if h.entry.expires_ms.is_none_or(|t| t > now) {
                    h.entry.old_copies = was.copies(&h.entry.secret, h.since_ms);
                }
                h.entry
            })
            .collect())
    }

    /// The stored secrets to look texts up in.
    pub fn secret_lookup(&self) -> SecretLookup {
        let values = match self.held() {
            Ok(list) if list.iter().any(|h| matches!(h.value, Value::Unreadable)) => None,
            Ok(list) => {
                let mut map: HashMap<String, Vec<SecretRef>> = HashMap::new();
                for h in list {
                    if let Value::Is(v) = h.value
                        && v.len() >= MIN_MATCH
                    {
                        map.entry(comparable(&v)).or_default().push(h.entry.secret);
                    }
                }
                Some(map)
            }
            Err(e) => {
                tracing::warn!("stored secrets cannot be read: {e}");
                None
            }
        };
        SecretLookup { values }
    }

    /// What finds the project's stored secrets in a text, for
    /// [`crate::hide`]: credentials, and the cookies, variables and macro
    /// logins of session profiles.
    pub(crate) fn secret_finder(&self) -> SecretFinder {
        let held = match self.held() {
            Ok(list) => list,
            Err(e) => {
                tracing::warn!("stored secrets cannot be read: {e}");
                return SecretFinder {
                    re: None,
                    complete: false,
                };
            }
        };
        let mut complete = true;
        let mut values = Vec::new();
        for h in held {
            match h.value {
                Value::Is(v) => values.push(v),
                Value::Unreadable => complete = false,
                Value::Many => {}
            }
        }
        for p in self.list_sessions().unwrap_or_default() {
            let cookies = p.state.jar.cookies.into_iter().map(|c| (c.name, c.value));
            let vars = p.state.vars.into_iter().map(|(name, v)| (name, v.value));
            values.extend(
                cookies
                    .chain(vars)
                    .filter(|(name, v)| crate::hide::like_credential(name, v))
                    .map(|(_, v)| v),
            );
            for step in p.config.macros.iter().flat_map(|m| &m.steps) {
                values.extend(crate::hide::named_values(&step.request));
            }
        }
        SecretFinder::new(values, complete)
    }

    /// Whether `value` is, whole, a stored secret. For several texts use
    /// [`Engine::secret_lookup`] once.
    pub fn stored_secret_of(&self, value: &str) -> SecretMatch {
        self.secret_lookup().find(value)
    }

    /// Forget stored secrets (person-only). Each is audited as the change it
    /// is, and all of them once more as `secrets.forget`, by name. One that
    /// cannot be forgotten is in the answer and does not stop the others.
    pub fn forget_secrets(&self, actor: &Origin, req: &ForgetReq) -> Result<Forgotten, Error> {
        crate::agent::human_only(actor, "forget stored secrets")?;
        let ways = usize::from(!req.ids.is_empty())
            + usize::from(req.kind.is_some())
            + usize::from(req.all);
        if ways != 1 {
            return Err(Error::invalid(
                "say which secrets to forget: by name, every one of a kind, or all",
            ));
        }
        let stored = self.stored_secrets()?;
        let chosen: Vec<StoredSecret> = if req.ids.is_empty() {
            stored
                .into_iter()
                .filter(|s| req.kind.is_none_or(|k| s.secret.kind == k))
                .collect()
        } else {
            let mut list = Vec::new();
            for id in &req.ids {
                let r: SecretRef = id.parse()?;
                let s = stored.iter().find(|s| s.secret == r).ok_or_else(|| {
                    Error::new(ErrorCode::NotFound, format!("no stored secret {id}"))
                })?;
                if !list.contains(s) {
                    list.push(s.clone());
                }
            }
            list
        };
        let mut out = Forgotten {
            dry_run: req.dry_run,
            ..Default::default()
        };
        for s in chosen {
            let why = match s.keep {
                Some(why) => Some(why),
                None if req.dry_run => None,
                None => self.forget_one(actor, &s.secret).err().map(|e| e.message),
            };
            match why {
                Some(why) => out.kept.push(Kept { id: s.id, why }),
                None => out.forgotten.push(s.id),
            }
        }
        if !req.dry_run && !out.forgotten.is_empty() {
            // Once nothing needs a key that is away, the project gets a new
            // one with its next secret.
            if self.keys.is_locked() {
                self.keys.forgotten(&mut self.store())?;
                self.unlock_secrets()?;
            }
            let store = self.store();
            store.append_audit(
                actor,
                "secrets.forget",
                &serde_json::json!({ "secrets": out.forgotten }),
                "ok",
            )?;
            // Cookies and variables are not cut from the log on each change.
            store.cut_log();
        }
        Ok(out)
    }

    fn forget_one(&self, actor: &Origin, r: &SecretRef) -> Result<(), Error> {
        match r.kind {
            SecretKind::UpstreamProxy => self.forget_proxy_password(actor, &r.owner),
            // A certificate without its key is of no use.
            SecretKind::ClientCertificate => self.remove_client_cert(actor, &r.owner).map(|_| ()),
            SecretKind::SessionProfile
                if matches!(&*r.name, PROFILE_DEFINITION | PROFILE_STATE) =>
            {
                self.forget_session_part(actor, &r.owner, &r.name)
            }
            SecretKind::SessionProfile => {
                let change = match r.name.as_str() {
                    // The two go together: an access token alone would be
                    // renewed with the refresh token.
                    ACCESS_TOKEN_KEY | ROTATED_REFRESH_KEY => SessionChange::ClearToken,
                    COOKIES => SessionChange::ClearJar,
                    n => match n.strip_prefix(VARIABLE) {
                        Some(v) => SessionChange::SetVariable {
                            name: v.into(),
                            value: None,
                        },
                        None => SessionChange::SetSecret {
                            name: n.into(),
                            value: None,
                        },
                    },
                };
                self.change_session(actor, &r.owner, change).map(|_| ())
            }
            SecretKind::Oast => self.forget_oast_token(actor),
            SecretKind::Extension => {
                let none: Option<SettingValue> = None;
                self.store()
                    .set_extension_settings(actor, &r.owner, &[(r.name.clone(), none)])?;
                self.publish(actor, EventKind::ModulesChanged);
                Ok(())
            }
            SecretKind::Ca => {
                if let Some(file) = r.name.strip_prefix(FILE) {
                    return remove_file(&self.project.join("ca").join(file), true);
                }
                let mut slot = self.ca.lock().unwrap_or_else(|p| p.into_inner());
                let mut store = self.store();
                // They go together, so the second one is gone already.
                if crate::ca::is_stored(&store)? {
                    crate::ca::forget(&mut store, actor)?;
                    *slot = None;
                }
                Ok(())
            }
        }
    }
}
