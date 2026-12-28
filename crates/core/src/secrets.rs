//! The secrets a project stores, wherever they are kept: which there are
//! and how old they are, forgetting them, and telling whether a text is one.
//!
//! **No value leaves this module.** A secret is named by its [`SecretRef`];
//! [`Held`], which has the value, is private and not `Debug`. Forgetting is
//! for people. The list is for agents too: it has names only.
//!
//! **A new place that stores a secret is added to [`Engine::held`]**, or
//! nobody can see that it is there, and forgetting everything leaves it.

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_session::credential::{ACCESS_TOKEN_KEY, ROTATED_REFRESH_KEY};
use oxytalon_store::extensions::SettingValue;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::session::SessionChange;
use crate::{Engine, EventKind};

/// How often a log that could not be cut is tried again.
const CUT_AGAIN: Duration = Duration::from_secs(2);

/// Finish cutting the write-ahead log where a reader was in the way.
pub(crate) fn start(engine: &Arc<Engine>) {
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let weak = Arc::downgrade(engine);
    rt.spawn(async move {
        loop {
            tokio::time::sleep(CUT_AGAIN).await;
            let Some(engine) = weak.upgrade() else {
                return;
            };
            let cut = move || engine.store().cut_log_if_due();
            if tokio::task::spawn_blocking(cut).await.is_err() {
                return;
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
    /// When it stops working, where that is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<i64>,
    /// Why it cannot be forgotten here, and what to do instead.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep: Option<String>,
}

/// A stored secret with its value. Not `Debug`, not `Serialize`.
struct Held {
    entry: StoredSecret,
    /// `None` for entries that stand for several values or for a request
    /// that may hold one.
    value: Option<String>,
}

impl Held {
    fn new(secret: SecretRef, what: &str, value: Option<String>) -> Self {
        Self {
            entry: StoredSecret {
                id: secret.to_string(),
                secret,
                owner_name: None,
                what: what.into(),
                set_ms: None,
                expires_ms: None,
                keep: None,
            },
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

const PEM: &str = "-----BEGIN";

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

/// The owner of what a project has only once.
const PROJECT: &str = "project";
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
        let network = self.network_settings()?;
        for (url, password) in network.proxy_passwords() {
            let r = SecretRef::new(K::UpstreamProxy, url, "password");
            list.push(Held::new(r, "upstream proxy password", Some(password)));
        }
        for (dest, key) in network.client_keys() {
            let r = SecretRef::new(K::ClientCertificate, dest, "private_key");
            list.push(Held::new(r, "client certificate private key", Some(key)));
        }
        let (secrets, extensions, oast, oast_set) = {
            let store = self.store();
            (
                store.all_profile_secrets()?,
                store.all_extension_secrets()?,
                store.oast_config()?,
                store.oast_updated_ms()?,
            )
        };
        let profiles = self.list_sessions()?;
        for s in secrets {
            let what = match s.name.as_str() {
                ACCESS_TOKEN_KEY => "issued access token",
                ROTATED_REFRESH_KEY => "issued refresh token",
                _ => "session profile secret",
            };
            let mut h = Held::new(
                SecretRef::new(K::SessionProfile, s.profile_id.to_string(), &s.name),
                what,
                Some(s.value),
            );
            h.entry.owner_name = Some(s.profile);
            h.entry.set_ms = Some(s.updated_ms);
            if s.name == ACCESS_TOKEN_KEY {
                h.entry.expires_ms = profiles
                    .iter()
                    .find(|p| p.id == s.profile_id)
                    .and_then(|p| p.state.token.as_ref()?.expires_ms);
            }
            list.push(h);
        }
        for p in &profiles {
            let mut push = |name: String, what: String, value, keep: Option<String>| {
                let r = SecretRef::new(K::SessionProfile, p.id.to_string(), name);
                let mut h = Held::new(r, &what, value);
                h.entry.owner_name = Some(p.name.clone());
                h.entry.keep = keep;
                list.push(h);
            };
            let cookies = p.state.jar.len();
            if cookies > 0 {
                push(COOKIES.into(), format!("{cookies} cookie(s)"), None, None);
            }
            // Not looked up: most hold an id or a name, not a secret.
            for name in p.state.vars.keys() {
                push(format!("{VARIABLE}{name}"), "variable".into(), None, None);
            }
            // What a person typed into them cannot be told from the rest.
            if !p.config.macros.is_empty() || !p.config.rules.is_empty() {
                push(
                    REQUESTS.into(),
                    "macro requests and rules, which may hold a login".into(),
                    None,
                    Some(format!(
                        "part of the profile's definition: remove the macro or rule, or delete the profile {:?}",
                        p.name
                    )),
                );
            }
        }
        if let Some(token) = oast.and_then(|o| o.token) {
            let r = SecretRef::new(K::Oast, PROJECT, "token");
            let mut h = Held::new(r, "OAST server token", Some(token));
            h.entry.set_ms = oast_set;
            list.push(h);
        }
        for x in extensions {
            let value = match x.value {
                Value::String(s) => s,
                other => other.to_string(),
            };
            let r = SecretRef::new(K::Extension, x.ext, x.name);
            list.push(Held::new(r, "secret extension setting", Some(value)));
        }
        for (name, file) in [("ca_key", "ca.key.pem"), ("leaf_key", "leaf.key.pem")] {
            let path = self.project.join("ca").join(file);
            let key = match std::fs::read_to_string(&path) {
                Ok(k) => k,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(Error::internal(format!("{}: {e}", path.display()))),
            };
            let what = match name {
                "ca_key" => "private key of the project's CA",
                _ => "private key of the certificates the proxy shows",
            };
            let mut h = Held::new(SecretRef::new(K::Ca, PROJECT, name), what, Some(key));
            h.entry.set_ms = std::fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_millis()).ok());
            h.entry.keep = Some(
                "the proxy cannot work without one: `oxytalon ca regenerate` makes a new one"
                    .into(),
            );
            list.push(h);
        }
        Ok(list)
    }

    /// Every stored secret by name, never with its value. A read, for
    /// agents too.
    pub fn stored_secrets(&self) -> Result<Vec<StoredSecret>, Error> {
        Ok(self.held()?.into_iter().map(|h| h.entry).collect())
    }

    /// The stored secrets to look texts up in.
    pub fn secret_lookup(&self) -> SecretLookup {
        let values = match self.held() {
            Ok(list) => {
                let mut map: HashMap<String, Vec<SecretRef>> = HashMap::new();
                for h in list {
                    if let Some(v) = h.value.filter(|v| v.len() >= MIN_MATCH) {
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
            SecretKind::Ca => Err(Error::invalid("the CA's keys are replaced, not forgotten")),
        }
    }
}
