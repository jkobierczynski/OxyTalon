//! Extension registries: where extensions can be looked up, and search over
//! what they list.
//!
//! A registry is a set of static files, on a web server or in a directory:
//! a signed index ([`oxytalon_market::index`]) and the bundles it lists.
//! Only a person adds one, and accepts its key when adding it. From then on
//! an index counts only when that key signed it, its serial number has not
//! gone back and it has not expired.
//!
//! **Nothing here runs by itself.** The daemon contacts a registry when a
//! person adds or refreshes it, or reviews or installs something from it
//! ([`crate::ext_install`]), and once a day while a person has switched
//! that on ([`crate::ext_updates`]), at no other time; search answers from
//! the index stored in the project. What is sent is a plain `GET` naming
//! OxyTalon's version.
//!
//! **A registry is not a target**, so its downloads do not go through the
//! scope-checked connector. They use the infrastructure client the OAST
//! polling uses ([`oxytalon_oast::http`]), which gets only the address a
//! person typed: no redirect is followed, index paths cannot leave it
//! ([`oxytalon_market::index`] checks them), and neither extensions nor
//! agents can reach it.
//!
//! Being listed gives an extension nothing. Whether its publisher is
//! trusted is still this project's list ([`crate::ext_trust`]), and its
//! permissions are still granted by a person.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oxytalon_ext::{Capability, Export};
use oxytalon_market::index::{
    Extension, INDEX_FILE, Index, MAX_INDEX, Rating, Release, claimed_key,
};
use oxytalon_market::{PublicKey, Requires, Version, sha256_hex};
use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_oast::ServerUrl;
use oxytalon_store::extensions::StoredExtension;
use oxytalon_store::now_ms;
use oxytalon_store::registries::StoredRegistry;
use serde::{Deserialize, Serialize};

use crate::Engine;
use crate::agent::human_only;
use crate::ext_trust::Trust;
use crate::ext_updates::offered;

/// Registries one project may use.
pub const MAX_REGISTRIES: usize = 20;
/// Search results given at once, at most.
pub const MAX_RESULTS: usize = 200;
const DEFAULT_RESULTS: usize = 50;
const TIMEOUT: Duration = Duration::from_secs(30);
/// For files over a megabyte.
const LONG_TIMEOUT: Duration = Duration::from_secs(300);

/// A stored registry and its index, or why that cannot be used.
pub(crate) type Opened = (StoredRegistry, Result<Index, Error>);

/// Where the files of a registry, or of the vulnerability feed, are.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Location {
    Web {
        server: ServerUrl,
        /// Path below the server, without a slash at the end.
        base: String,
    },
    Folder(PathBuf),
}

impl Location {
    pub(crate) fn parse(s: &str) -> Result<Self, Error> {
        Self::parse_for(s, "registry", INDEX_FILE)
    }

    /// `what` is the kind of place, for errors; `index` its signed file.
    pub(crate) fn parse_for(s: &str, what: &str, index: &str) -> Result<Self, Error> {
        let bad = |why: &str| Error::invalid(format!("{what} location {s:?}: {why}"));
        if s.is_empty() || s.len() > 1000 || s.chars().any(char::is_control) {
            return Err(bad("give an https:// URL or a directory"));
        }
        let Some((scheme, rest)) = s.split_once("://") else {
            let path = Path::new(s);
            if !path.is_absolute() {
                return Err(bad(
                    "give an https:// URL, or the full path of a directory on the daemon's host",
                ));
            }
            return Ok(Location::Folder(path.into()));
        };
        let (host, path) = match rest.split_once('/') {
            Some((h, p)) => (h, p.trim_end_matches('/')),
            None => (rest, ""),
        };
        let plain = |b: u8| b.is_ascii_alphanumeric() || b"-._~%+/@:".contains(&b);
        if !path.bytes().all(plain) || path.split('/').any(|p| p == "..") {
            return Err(bad("give the address of the directory, without a query"));
        }
        if path.ends_with(index) {
            return Err(bad(
                "give the directory that holds the index, not the index itself",
            ));
        }
        let server =
            oxytalon_oast::parse_origin(&format!("{scheme}://{host}"), &format!("{what} address"))?;
        Ok(Location::Web {
            server,
            base: if path.is_empty() {
                String::new()
            } else {
                format!("/{path}")
            },
        })
    }

    /// Read `file`, a path inside the registry that is known to be safe.
    pub(crate) async fn read(&self, file: &str, max: usize) -> Result<Vec<u8>, Error> {
        match self {
            Location::Web { server, base } => {
                let path = format!("{base}/{file}");
                let wait = if max > 1 << 20 { LONG_TIMEOUT } else { TIMEOUT };
                let r = oxytalon_oast::http::get(server, &path, max, wait).await?;
                match (r.status, r.location) {
                    (200, _) => Ok(r.body.to_vec()),
                    (404, _) => Err(Error::new(
                        ErrorCode::NotFound,
                        format!("{server}{path} does not exist"),
                    )),
                    (s @ 300..=399, Some(to)) => Err(Error::invalid(format!(
                        "{server}{path} answered {s} and points to {to:?}; redirects are not \
                         followed, so add the address it moved to if you trust it"
                    ))),
                    (s, _) => Err(Error::internal(format!("{server}{path} answered {s}"))),
                }
            }
            Location::Folder(dir) => {
                let path = dir.join(file);
                tokio::task::spawn_blocking(move || read_file(&path, max))
                    .await
                    .map_err(|e| Error::internal(e.to_string()))?
            }
        }
    }
}

pub(crate) fn read_file(path: &Path, max: usize) -> Result<Vec<u8>, Error> {
    let fail = |e: std::io::Error| {
        Error::new(
            ErrorCode::NotFound,
            format!("cannot read {}: {e}", path.display()),
        )
    };
    let mut out = Vec::new();
    std::fs::File::open(path)
        .map_err(fail)?
        .take(max as u64 + 1)
        .read_to_end(&mut out)
        .map_err(fail)?;
    if out.len() > max {
        return Err(Error::invalid(format!(
            "{} is over {max} bytes",
            path.display()
        )));
    }
    Ok(out)
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddRegistryReq {
    /// What this project calls it: `[a-z0-9-]`, 1 to 32.
    pub name: String,
    pub location: String,
    /// The registry's key. Without one nothing is added: the answer says
    /// which key the registry shows, for a person to compare.
    #[serde(default)]
    pub key: Option<String>,
}

/// What adding a registry did.
#[derive(Debug, Clone, Serialize)]
pub struct AddedRegistry {
    pub added: bool,
    pub registry: RegistryView,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegistryView {
    pub name: String,
    pub location: String,
    pub key: String,
    pub fingerprint: String,
    pub added_ms: i64,
    pub fetched_ms: i64,
    /// Why the stored index cannot be used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(flatten)]
    pub index: Option<IndexView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IndexView {
    /// What the registry calls itself.
    pub title: String,
    pub serial: u64,
    pub created_ms: i64,
    pub expires_ms: i64,
    pub expired: bool,
    pub extensions: usize,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveReq {
    pub name: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshReq {
    /// One registry; without it, all of them.
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Refreshed {
    pub name: String,
    /// `updated`, `unchanged` or `failed`.
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RefreshReply {
    pub results: Vec<Refreshed>,
    pub registries: Vec<RegistryView>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchReq {
    /// Words that must all appear in the id, name, description, categories
    /// or publisher. Empty: everything.
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub registry: Option<String>,
    /// Only what is installed here, whoever made it.
    #[serde(default)]
    pub installed: bool,
    #[serde(default)]
    pub offset: usize,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarketGetReq {
    pub id: String,
    #[serde(default)]
    pub registry: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchReply {
    pub total: usize,
    pub extensions: Vec<MarketExtension>,
    /// Categories of everything that matches apart from the category asked
    /// for, most used first.
    pub categories: Vec<CategoryCount>,
    pub registries: Vec<RegistryView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CategoryCount {
    pub name: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct MarketGetReply {
    /// One per registry that lists it.
    pub extensions: Vec<MarketDetail>,
}

/// An extension as a registry lists it. Everything but `publisher.trusted`
/// and `installed` is the registry's word.
#[derive(Debug, Clone, Serialize)]
pub struct MarketExtension {
    pub registry: String,
    /// The registry's index has expired.
    pub expired: bool,
    pub id: String,
    pub name: String,
    pub description: String,
    pub categories: Vec<String>,
    pub publisher: MarketPublisher,
    /// The version offered: the newest that works with this OxyTalon, when
    /// one does; none when every version was withdrawn.
    pub latest: Option<ReleaseView>,
    /// What people think of it, as the registry counted. Nothing depends
    /// on it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rating: Option<Rating>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed: Option<MarketInstalled>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MarketPublisher {
    /// The project's name for a trusted key, else the registry's.
    pub name: String,
    pub trusted: bool,
    pub key: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseView {
    pub version: String,
    pub released_ms: i64,
    pub sha256: String,
    pub size: u64,
    pub permissions: Vec<Described>,
    pub provides: Vec<Described>,
    #[serde(skip_serializing_if = "Requires::is_empty")]
    pub requires: Requires,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub withdrawn: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Described {
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MarketInstalled {
    pub version: String,
    /// The installed one carries the same publisher's signature. When it
    /// does not, this is another extension that happens to share the id.
    pub same_publisher: bool,
    /// The version offered is newer.
    pub update: bool,
    /// A person keeps it at the installed version.
    pub pinned: bool,
    /// Why the registry withdrew the installed version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub withdrawn: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MarketDetail {
    #[serde(flatten)]
    pub extension: MarketExtension,
    /// Newest first.
    pub versions: Vec<ReleaseView>,
}

fn release_view(r: &Release) -> ReleaseView {
    // A registry may list what only a newer OxyTalon knows.
    let unknown = || "not known to this version of OxyTalon".to_owned();
    ReleaseView {
        version: r.version.clone(),
        released_ms: r.released_ms,
        sha256: r.sha256.clone(),
        size: r.size,
        permissions: r
            .permissions
            .iter()
            .map(|p| Described {
                description: Capability::parse(p).map_or_else(unknown, |c| c.describe().into()),
                name: p.clone(),
            })
            .collect(),
        provides: r
            .provides
            .iter()
            .map(|p| Described {
                description: Export::parse(p).map_or_else(unknown, |e| e.describe().into()),
                name: p.clone(),
            })
            .collect(),
        requires: r.requires.clone(),
        withdrawn: r.withdrawn.clone(),
    }
}

fn view(r: &StoredRegistry, index: &Result<Index, Error>, now: i64) -> RegistryView {
    RegistryView {
        name: r.name.clone(),
        location: r.location.clone(),
        fingerprint: r
            .key
            .parse::<PublicKey>()
            .map(|k| k.fingerprint())
            .unwrap_or_default(),
        key: r.key.clone(),
        added_ms: r.added_ms,
        fetched_ms: r.fetched_ms,
        error: index.as_ref().err().map(|e| e.message.clone()),
        index: index.as_ref().ok().map(|i| IndexView {
            title: i.name.clone(),
            serial: i.serial,
            created_ms: i.created_ms,
            expires_ms: i.expires_ms,
            expired: i.expired(now),
            extensions: i.extensions.len(),
        }),
    }
}

/// Fetch a registry's index and check everything but its serial number.
/// Without `key`, the key it claims: for showing only.
async fn fetch(
    location: &Location,
    key: Option<PublicKey>,
) -> Result<(PublicKey, String, Index), Error> {
    let bytes = location.read(INDEX_FILE, MAX_INDEX).await?;
    let check = move || {
        let text = String::from_utf8(bytes)
            .map_err(|_| Error::invalid(format!("{INDEX_FILE} is not text")))?;
        let key = match key {
            Some(k) => k,
            None => claimed_key(&text)?,
        };
        let index = Index::open(&text, &key)?;
        if index.expired(now_ms()) {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "the registry's index expired (serial {}, dated {} ms, valid until {} ms); its \
                     keeper has to publish a new one",
                    index.serial, index.created_ms, index.expires_ms
                ),
            ));
        }
        Ok((key, text, index))
    };
    tokio::task::spawn_blocking(check)
        .await
        .map_err(|e| Error::internal(e.to_string()))?
}

/// Whether `new` may take the place of `old`.
fn may_follow(old: &Index, old_text: &str, new: &Index, new_text: &str) -> Result<(), Error> {
    if new.serial < old.serial {
        return Err(Error::new(
            ErrorCode::Conflict,
            format!(
                "the registry answered with an older index (serial {}) than the one already read \
                 ({}); the newer one is kept. Something between you and the registry may be \
                 hiding a change",
                new.serial, old.serial
            ),
        ));
    }
    if new.serial == old.serial && new_text != old_text {
        return Err(Error::new(
            ErrorCode::Conflict,
            format!(
                "the registry has two different indexes with serial {}; the one already read is \
                 kept",
                new.serial
            ),
        ));
    }
    Ok(())
}

/// The audit entry of an index taken in.
fn audit_args(r: &StoredRegistry, index: &Index) -> serde_json::Value {
    serde_json::json!({
        "name": r.name, "location": r.location, "key": r.key,
        "serial": index.serial, "index_sha256": sha256_hex(r.index.as_bytes()),
    })
}

impl Engine {
    /// Each registry with its index, checked again against the accepted key.
    pub(crate) fn open_registries(&self) -> Result<Vec<Opened>, Error> {
        let list = self.store().extension_registries()?;
        Ok(list
            .into_iter()
            .map(|r| {
                let index = r
                    .key
                    .parse::<PublicKey>()
                    .and_then(|k| Index::open(&r.index, &k));
                (r, index)
            })
            .collect())
    }

    /// The registries this project looks extensions up in. Contacts none.
    pub fn extension_registries(&self) -> Result<Vec<RegistryView>, Error> {
        let now = now_ms();
        Ok(self
            .open_registries()?
            .iter()
            .map(|(r, i)| view(r, i, now))
            .collect())
    }

    /// Add a registry (person only): reads its index once. Without the
    /// registry's key it only says which key the registry shows.
    pub async fn add_extension_registry(
        self: &Arc<Self>,
        actor: &Origin,
        req: AddRegistryReq,
    ) -> Result<AddedRegistry, Error> {
        human_only(actor, "add extension registries")?;
        let name_ok = (1..=32).contains(&req.name.len())
            && req
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !name_ok {
            return Err(Error::invalid(format!(
                "registry name {:?}: use 1 to 32 lowercase letters, digits and '-'",
                req.name
            )));
        }
        let text = req.location.trim().trim_end_matches('/');
        // The root directory is nothing but a slash.
        let text = if text.is_empty() {
            req.location.trim()
        } else {
            text
        };
        let location = Location::parse(text)?;
        let accepted = req.key.as_deref().map(str::parse).transpose()?;
        let free = |list: &[StoredRegistry]| {
            if let Some(r) = list
                .iter()
                .find(|r| r.name == req.name || r.location == text)
            {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "registry {} is already added, at {}; remove it first to change it",
                        r.name, r.location
                    ),
                ));
            }
            if list.len() >= MAX_REGISTRIES {
                return Err(Error::invalid(format!(
                    "at most {MAX_REGISTRIES} registries"
                )));
            }
            Ok(())
        };
        free(&self.store().extension_registries()?)?;
        let (key, index_text, index) = fetch(&location, accepted).await?;
        let now = now_ms();
        let r = StoredRegistry {
            name: req.name.clone(),
            location: text.into(),
            key: key.to_string(),
            added_ms: now,
            fetched_ms: now,
            index: index_text,
        };
        let added = accepted.is_some();
        if added {
            {
                let mut store = self.store();
                free(&store.extension_registries()?)?;
                let args = audit_args(&r, &index);
                store.save_extension_registry(actor, &r, "extension.registry.add", &args)?;
            }
            self.registry_tried(&r.name, None);
            self.news(actor).await?;
        }
        Ok(AddedRegistry {
            added,
            registry: view(&r, &Ok(index), now),
        })
    }

    /// Forget a registry (person only). What was installed from it stays.
    pub fn remove_extension_registry(
        &self,
        actor: &Origin,
        name: &str,
    ) -> Result<Vec<RegistryView>, Error> {
        human_only(actor, "remove extension registries")?;
        self.store().remove_extension_registry(actor, name)?;
        self.registries_changed(actor);
        self.extension_registries()
    }

    /// Read the index of one registry, or of all, again (person only). A
    /// registry that fails keeps the index it had.
    pub async fn refresh_extension_registries(
        self: &Arc<Self>,
        actor: &Origin,
        req: RefreshReq,
    ) -> Result<RefreshReply, Error> {
        human_only(actor, "refresh extension registries")?;
        let list = match &req.name {
            Some(n) => vec![self.store().extension_registry(n)?],
            None => self.store().extension_registries()?,
        };
        let mut results = Vec::new();
        for r in list {
            let name = r.name.clone();
            let done = self.refresh_registry(actor, r).await;
            self.registry_tried(&name, done.as_ref().err().map(|e| e.message.clone()));
            let (state, error) = match done {
                Ok(true) => ("updated", None),
                Ok(false) => ("unchanged", None),
                Err(e) if req.name.is_some() => return Err(e),
                Err(e) => ("failed", Some(e.message)),
            };
            results.push(Refreshed { name, state, error });
        }
        Ok(RefreshReply {
            results,
            registries: self.extension_registries()?,
        })
    }

    /// Whether the index changed.
    async fn refresh_registry(
        self: &Arc<Self>,
        actor: &Origin,
        r: StoredRegistry,
    ) -> Result<bool, Error> {
        let key: PublicKey = r.key.parse()?;
        let (_, text, new) = fetch(&Location::parse(&r.location)?, Some(key)).await?;
        let changed = self.take_index(actor, &r, &key, text, &new)?;
        if changed {
            self.news(actor).await?;
        }
        Ok(changed)
    }

    /// Store a fetched index in the place of the one before. Whether it is
    /// another one.
    fn take_index(
        &self,
        actor: &Origin,
        r: &StoredRegistry,
        key: &PublicKey,
        text: String,
        new: &Index,
    ) -> Result<bool, Error> {
        let mut store = self.store();
        // Against what is stored now: another refresh may have finished, or
        // the registry may have been removed.
        let mut now = store.extension_registry(&r.name)?;
        if (&now.location, &now.key) != (&r.location, &r.key) {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("registry {} was changed meanwhile", r.name),
            ));
        }
        // An index that no longer opens gives no serial to compare with.
        if let Ok(old) = Index::open(&now.index, key) {
            may_follow(&old, &now.index, new, &text)?;
        }
        let changed = now.index != text;
        now.index = text;
        now.fetched_ms = now_ms();
        let mut args = audit_args(&now, new);
        args["changed"] = changed.into();
        store.save_extension_registry(actor, &now, "extension.registry.refresh", &args)?;
        Ok(changed)
    }

    /// Act on a changed index, off the async threads: it may load or stop
    /// extensions.
    async fn news(self: &Arc<Self>, actor: &Origin) -> Result<(), Error> {
        let (e, actor) = (Arc::clone(self), actor.clone());
        tokio::task::spawn_blocking(move || e.registries_changed(&actor))
            .await
            .map_err(|e| Error::internal(e.to_string()))
    }

    /// Search what the registries list, from the stored indexes: contacts
    /// none.
    pub fn search_marketplace(&self, req: &SearchReq) -> Result<SearchReply, Error> {
        let words: Vec<String> = req
            .query
            .split_whitespace()
            .map(str::to_lowercase)
            .collect();
        if req.query.len() > 200 {
            return Err(Error::invalid("search for at most 200 bytes"));
        }
        let all = self.open_registries()?;
        named_registry(&all, req.registry.as_deref())?;
        let (now, trust, installed) = (now_ms(), self.ext_trust(), self.store().extensions()?);
        let mut hits = Vec::new();
        let mut categories: BTreeMap<String, usize> = BTreeMap::new();
        for (r, index) in &all {
            let Ok(index) = index else { continue };
            if req.registry.as_ref().is_some_and(|n| *n != r.name) {
                continue;
            }
            for x in &index.extensions {
                if req.installed && installed.iter().all(|i| i.id != x.id) {
                    continue;
                }
                let publisher = publisher_view(index, x, &trust);
                let Some(score) = x.score(&words, &publisher.name) else {
                    continue;
                };
                for c in &x.categories {
                    *categories.entry(c.clone()).or_default() += 1;
                }
                if req
                    .category
                    .as_ref()
                    .is_some_and(|c| !x.categories.contains(c))
                {
                    continue;
                }
                hits.push((score, r, index, x, publisher));
            }
        }
        hits.sort_by_cached_key(|(score, r, _, x, _)| {
            (
                std::cmp::Reverse(*score),
                x.name.to_lowercase(),
                x.id.clone(),
                r.name.clone(),
            )
        });
        let total = hits.len();
        let limit = req.limit.unwrap_or(DEFAULT_RESULTS).clamp(1, MAX_RESULTS);
        let extensions = hits
            .into_iter()
            .skip(req.offset)
            .take(limit)
            .map(|(_, r, i, x, p)| listed(r, i, x, p, &installed, now))
            .collect();
        let mut categories: Vec<CategoryCount> = categories
            .into_iter()
            .map(|(name, count)| CategoryCount { name, count })
            .collect();
        categories.sort_by_key(|c| std::cmp::Reverse(c.count));
        Ok(SearchReply {
            total,
            extensions,
            categories,
            registries: all.iter().map(|(r, i)| view(r, i, now)).collect(),
        })
    }

    /// One extension with every version, from each registry that lists it.
    pub fn marketplace_extension(&self, req: &MarketGetReq) -> Result<MarketGetReply, Error> {
        let all = self.open_registries()?;
        named_registry(&all, req.registry.as_deref())?;
        let (now, trust, installed) = (now_ms(), self.ext_trust(), self.store().extensions()?);
        let extensions: Vec<MarketDetail> = all
            .iter()
            .filter(|(r, _)| req.registry.as_ref().is_none_or(|n| *n == r.name))
            .filter_map(|(r, i)| {
                let i = i.as_ref().ok()?;
                let x = i.extensions.iter().find(|x| x.id == req.id)?;
                let publisher = publisher_view(i, x, &trust);
                Some(MarketDetail {
                    extension: listed(r, i, x, publisher, &installed, now),
                    versions: x.versions.iter().map(release_view).collect(),
                })
            })
            .collect();
        if extensions.is_empty() {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("no registry lists an extension {:?}", req.id),
            ));
        }
        Ok(MarketGetReply { extensions })
    }
}

pub(crate) fn named_registry(all: &[Opened], name: Option<&str>) -> Result<(), Error> {
    match name {
        Some(n) if all.iter().all(|(r, _)| r.name != n) => Err(Error::new(
            ErrorCode::NotFound,
            format!("no extension registry {n:?} (oxytalon ext registry list)"),
        )),
        _ => Ok(()),
    }
}

fn publisher_view(index: &Index, x: &Extension, trust: &Trust) -> MarketPublisher {
    let key = x.publisher.to_string();
    let known = trust.name_of(&key);
    MarketPublisher {
        trusted: known.is_some(),
        name: known
            .or_else(|| index.publisher(&x.publisher).map(|p| p.name.as_str()))
            .unwrap_or_default()
            .into(),
        fingerprint: x.publisher.fingerprint(),
        key,
    }
}

fn listed(
    r: &StoredRegistry,
    index: &Index,
    x: &Extension,
    publisher: MarketPublisher,
    installed: &[StoredExtension],
    now: i64,
) -> MarketExtension {
    let latest = offered(x).or_else(|| x.latest());
    let installed = installed.iter().find(|i| i.id == x.id).map(|i| {
        let same = i.signer.as_deref() == Some(publisher.key.as_str());
        let have = i.version.parse::<Version>().ok();
        let offered = latest.and_then(|l| l.version.parse::<Version>().ok());
        MarketInstalled {
            same_publisher: same,
            pinned: i.pinned,
            update: same && matches!((have, offered), (Some(h), Some(o)) if o > h),
            withdrawn: x
                .versions
                .iter()
                .find(|v| same && v.version == i.version)
                .and_then(|v| v.withdrawn.clone()),
            version: i.version.clone(),
        }
    });
    MarketExtension {
        registry: r.name.clone(),
        expired: index.expired(now),
        id: x.id.clone(),
        name: x.name.clone(),
        description: x.description.clone(),
        categories: x.categories.clone(),
        publisher,
        latest: latest.map(release_view),
        rating: x.rating.clone(),
        installed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locations_are_a_plain_url_or_a_full_path() {
        let web = |s: &str| match Location::parse(s).unwrap() {
            Location::Web { server, base } => format!("{server}|{base}"),
            Location::Folder(p) => panic!("{p:?}"),
        };
        assert_eq!(web("https://r.example"), "https://r.example|");
        assert_eq!(
            web("https://raw.githubusercontent.com/o/r/main/"),
            "https://raw.githubusercontent.com|/o/r/main"
        );
        assert_eq!(web("http://10.0.0.5:8080/ext"), "http://10.0.0.5:8080|/ext");
        for bad in [
            "",
            "r.example",
            "registry/files",
            "ftp://r.example",
            "file:///etc",
            "https://",
            "https://user:pw@r.example/",
            "https://r.example/?token=1",
            "https://r.example/a b",
            "https://r.example/a/../b",
            "https://r.example/x\r\nHost: evil",
            "https://r.example/oxytalon-registry.index",
        ] {
            assert!(Location::parse(bad).is_err(), "{bad:?}");
        }
        let dir = std::env::temp_dir();
        assert_eq!(
            Location::parse(dir.to_str().unwrap()).unwrap(),
            Location::Folder(dir)
        );
    }
}
