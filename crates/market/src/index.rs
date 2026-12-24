//! A registry's index: one signed file listing what the registry offers.
//!
//! The first line names the format, the registry's key and its signature;
//! everything after that line is JSON, signed as the exact bytes. One file,
//! so a download can never pair a new index with an old signature.
//!
//! [`Index::open`] is the only way to read one, and it needs the key the
//! caller already trusts for this registry: the key in the file is never
//! taken at its word. A valid index says what the registry's keeper listed
//! and when. It does not make a publisher trusted, and what a bundle really
//! asks for is read from the bundle itself when it is installed.
//!
//! The serial number and expiry date keep someone between the daemon and
//! the registry from serving an old index to hide a withdrawal: a serial
//! may not go back, and an index stops counting after its expiry.

use std::collections::{BTreeMap, HashMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use oxytalon_model::{Error, ErrorCode};
use serde::{Deserialize, Serialize};

use crate::{PublicKey, Requires, SecretKey, Version, check_publisher};

/// The index's file name, at the registry's root.
pub const INDEX_FILE: &str = "oxytalon-registry.index";
/// Largest index file.
pub const MAX_INDEX: usize = 8 << 20;
pub const MAX_EXTENSIONS: usize = 10_000;
/// Versions listed of one extension.
pub const MAX_VERSIONS: usize = 200;
/// Longest time an index may be valid.
pub const MAX_VALID_DAYS: u32 = 400;
/// Largest file of ratings.
pub const MAX_RATINGS: usize = 4 << 20;
/// Categories one extension may name.
pub const MAX_CATEGORIES: usize = 5;

const FORMAT: &str = "oxytalon-registry-v1";
const DAY_MS: i64 = 86_400_000;

/// Fields this version does not know are ignored: a change older versions
/// must not ignore gets a new format line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Index {
    /// The registry's own name.
    pub name: String,
    /// Goes up with every change.
    pub serial: u64,
    pub created_ms: i64,
    pub expires_ms: i64,
    pub publishers: Vec<Publisher>,
    pub extensions: Vec<Extension>,
}

/// A publisher as the registry knows them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Publisher {
    pub name: String,
    pub key: PublicKey,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Extension {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// The key that signs every version of it.
    pub publisher: PublicKey,
    #[serde(default)]
    pub categories: Vec<String>,
    /// What people think of it, where the registry collects that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rating: Option<Rating>,
    /// Newest first.
    pub versions: Vec<Release>,
}

/// What people said about an extension when the registry last counted. An
/// opinion: no check, permission or trust ever depends on it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rating {
    pub up: u32,
    pub down: u32,
    /// Reviews written.
    pub reviews: u32,
    /// Where to read them and write one.
    pub url: String,
    pub as_of_ms: i64,
}

/// The file of ratings [`parse_ratings`] reads.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RatingsFile {
    as_of_ms: i64,
    extensions: BTreeMap<String, Counts>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Counts {
    up: u32,
    down: u32,
    reviews: u32,
    url: String,
}

/// Ratings by extension id, from the file a registry's counter writes:
/// `{"as_of_ms": .., "extensions": {"id": {"up", "down", "reviews", "url"}}}`.
pub fn parse_ratings(text: &str) -> Result<BTreeMap<String, Rating>, Error> {
    let bad = |e: String| Error::invalid(format!("ratings: {e}"));
    if text.len() > MAX_RATINGS {
        return Err(bad(format!("over {MAX_RATINGS} bytes")));
    }
    let f: RatingsFile = serde_json::from_str(text).map_err(|e| bad(e.to_string()))?;
    f.extensions
        .into_iter()
        .map(|(id, c)| {
            let r = Rating {
                up: c.up,
                down: c.down,
                reviews: c.reviews,
                url: c.url,
                as_of_ms: f.as_of_ms,
            };
            r.check().map_err(|e| bad(format!("{id}: {e}")))?;
            Ok((id, r))
        })
        .collect()
}

impl Rating {
    /// The address is opened in a person's browser, so it is a plain
    /// `https` one.
    fn check(&self) -> Result<(), &'static str> {
        let host = self.url.strip_prefix("https://").unwrap_or_default();
        if !host.starts_with(|c: char| c.is_ascii_alphanumeric())
            || self.url.len() > 300
            || self
                .url
                .bytes()
                .any(|b| !b.is_ascii_graphic() || b"\"<>\\^`{|}@".contains(&b))
        {
            return Err("its reviews are not at a plain https:// address");
        }
        if self.as_of_ms < 0 {
            return Err("its rating has no usable date");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Release {
    pub version: String,
    /// The bundle's directory, below the registry's root.
    pub path: String,
    /// The component's file, below `path`.
    pub component: String,
    /// SHA-256 of the manifest file.
    pub manifest_sha256: String,
    /// SHA-256 of the component.
    pub sha256: String,
    /// The component's size in bytes.
    pub size: u64,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub provides: Vec<String>,
    #[serde(default, skip_serializing_if = "Requires::is_empty")]
    pub requires: Requires,
    /// When the registry first listed it.
    pub released_ms: i64,
    /// Why it was withdrawn. A withdrawn version stays listed, so that those
    /// who have it learn of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn: Option<String>,
}

fn invalid(what: impl std::fmt::Display) -> Error {
    Error::invalid(format!("{INDEX_FILE}: {what}"))
}

/// The header's key and signature, and the signed JSON.
fn split(text: &str) -> Result<(PublicKey, Vec<u8>, &str), Error> {
    if text.len() > MAX_INDEX {
        return Err(invalid(format_args!("over {MAX_INDEX} bytes")));
    }
    let (head, body) = text.split_once('\n').unwrap_or((text, ""));
    let mut words = head.trim_end_matches('\r').split(' ');
    match words.next() {
        Some(FORMAT) => {}
        Some(w) if w.starts_with("oxytalon-registry-v") => {
            return Err(invalid(format_args!(
                "this version of OxyTalon reads {FORMAT}, not {w:.40}"
            )));
        }
        _ => return Err(invalid("not a registry index")),
    }
    let (Some(key), Some(sig), None) = (words.next(), words.next(), words.next()) else {
        return Err(invalid("the first line is incomplete"));
    };
    let sig = STANDARD
        .decode(sig)
        .map_err(|_| invalid("the signature is not base64"))?;
    Ok((key.parse()?, sig, body))
}

fn statement(body: &str) -> Vec<u8> {
    [FORMAT.as_bytes(), b"\n", body.as_bytes()].concat()
}

/// The key a file says it is signed with: something to show a person who
/// has not accepted a key yet. It proves nothing.
pub fn claimed_key(text: &str) -> Result<PublicKey, Error> {
    split(text).map(|(key, ..)| key)
}

impl Index {
    /// Read an index signed with `key`, the key accepted for this registry.
    /// Whether it has expired is the caller's question ([`Index::expired`]).
    pub fn open(text: &str, key: &PublicKey) -> Result<Self, Error> {
        let (claimed, sig, body) = split(text)?;
        if claimed != *key {
            return Err(Error::permission_denied(format!(
                "{INDEX_FILE} is signed with {claimed}, not with the key accepted for this \
                 registry ({key})"
            )));
        }
        if !key.verifies(&statement(body), &sig) {
            return Err(Error::permission_denied(format!(
                "{INDEX_FILE}: the signature does not match; the file was changed after signing"
            )));
        }
        let index: Index = serde_json::from_str(body).map_err(invalid)?;
        index.check()?;
        Ok(index)
    }

    /// The signed file.
    pub fn sign(&self, key: &SecretKey) -> Result<String, Error> {
        self.check()?;
        let body =
            serde_json::to_string_pretty(self).map_err(|e| Error::internal(e.to_string()))? + "\n";
        let sig = STANDARD.encode(key.sign(&statement(&body))?);
        let text = format!("{FORMAT} {} {sig}\n{body}", key.public());
        if text.len() > MAX_INDEX {
            return Err(invalid(format_args!("over {MAX_INDEX} bytes")));
        }
        Ok(text)
    }

    pub fn expired(&self, now_ms: i64) -> bool {
        now_ms >= self.expires_ms
    }

    /// Replace every rating by those counted last; ids the registry does not
    /// list are left out.
    pub fn rate(&mut self, mut ratings: BTreeMap<String, Rating>) {
        for x in &mut self.extensions {
            x.rating = ratings.remove(&x.id);
        }
    }

    pub fn publisher(&self, key: &PublicKey) -> Option<&Publisher> {
        self.publishers.iter().find(|p| p.key == *key)
    }

    fn check(&self) -> Result<(), Error> {
        check_publisher(&self.name).map_err(|_| invalid("the registry's name is not usable"))?;
        let valid = self.expires_ms.saturating_sub(self.created_ms);
        if self.created_ms < 0 || valid <= 0 || valid > i64::from(MAX_VALID_DAYS) * DAY_MS {
            return Err(invalid(format_args!(
                "it must expire within {MAX_VALID_DAYS} days of its date"
            )));
        }
        if self.extensions.len() > MAX_EXTENSIONS {
            return Err(invalid(format_args!(
                "over {MAX_EXTENSIONS} extensions listed"
            )));
        }
        let (mut names, mut keys) = (HashSet::new(), HashSet::new());
        for p in &self.publishers {
            check_publisher(&p.name)?;
            if !names.insert(p.name.to_lowercase()) || !keys.insert(p.key.to_string()) {
                return Err(invalid(format_args!("publisher {:?} listed twice", p.name)));
            }
        }
        let mut ids = HashSet::new();
        for x in &self.extensions {
            let bad = |what: &str| invalid(format_args!("extension {:?}: {what}", x.id));
            if !slug(&x.id, 40) || !ids.insert(&x.id) {
                return Err(bad("not a usable id, or listed twice"));
            }
            if !keys.contains(&x.publisher.to_string()) {
                return Err(bad("its publisher is not listed"));
            }
            check_publisher(&x.name).map_err(|_| bad("its name is not usable"))?;
            if x.description.chars().count() > 1000 || x.description.chars().any(char::is_control) {
                return Err(bad("its description is not usable"));
            }
            check_categories(&x.categories).map_err(|e| bad(&e.message))?;
            if let Some(r) = &x.rating {
                r.check().map_err(bad)?;
            }
            if x.versions.is_empty() || x.versions.len() > MAX_VERSIONS {
                return Err(bad(&format!("list 1 to {MAX_VERSIONS} versions")));
            }
            let mut last: Option<Version> = None;
            for r in &x.versions {
                let v: Version = r.version.parse()?;
                // Strictly falling, so no version is listed twice either.
                if last.is_some_and(|l| l <= v) {
                    return Err(bad("its versions are not listed newest first"));
                }
                last = Some(v);
                r.check().map_err(|w| bad(&format!("{}: {w}", r.version)))?;
                r.requires
                    .check(&x.id)
                    .map_err(|e| bad(&format!("{}: {}", r.version, e.message)))?;
            }
        }
        Ok(())
    }
}

impl Release {
    fn check(&self) -> Result<(), &'static str> {
        let hash =
            |h: &str| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !hash(&self.sha256) || !hash(&self.manifest_sha256) {
            return Err("a hash is not SHA-256 in lower-case hex");
        }
        if !safe_path(&self.path) || !safe_path(&self.component) {
            return Err("a path leaves the registry or has unusual characters");
        }
        let words = self.permissions.iter().chain(&self.provides);
        if words.clone().count() > 64 || !words.into_iter().all(|w| slug(w, 40)) {
            return Err("its permissions are not usable");
        }
        if let Some(why) = &self.withdrawn
            && (why.trim().is_empty()
                || why.chars().count() > 500
                || why.chars().any(char::is_control))
        {
            return Err("say in one line why it was withdrawn");
        }
        Ok(())
    }
}

impl Extension {
    /// The version to offer: the newest release, else the newest
    /// pre-release. `None` when every version was withdrawn.
    pub fn latest(&self) -> Option<&Release> {
        self.newest(|_| true)
    }

    /// The version to offer among those `fits` accepts, chosen like
    /// [`Extension::latest`].
    pub fn newest(&self, fits: impl Fn(&Release) -> bool) -> Option<&Release> {
        let mut offered = self
            .versions
            .iter()
            .filter(|r| r.withdrawn.is_none() && fits(r));
        let first = offered.clone().next();
        offered
            .find(|r| r.version.parse::<Version>().is_ok_and(|v| v.pre.is_empty()))
            .or(first)
    }

    /// How well it answers a search, `None` when a word is found nowhere.
    /// `words` are lower case; `publisher` is the name people see.
    pub fn score(&self, words: &[String], publisher: &str) -> Option<u32> {
        let name = self.name.to_lowercase();
        let description = self.description.to_lowercase();
        let publisher = publisher.to_lowercase();
        let mut total = 0;
        for w in words {
            let starts = |s: &str| {
                s.split(|c: char| !c.is_alphanumeric())
                    .any(|part| part.starts_with(w.as_str()))
            };
            total += if self.id == *w || name == *w {
                100
            } else if starts(&name) || starts(&self.id) {
                50
            } else if name.contains(w) || self.id.contains(w) {
                30
            } else if self.categories.iter().any(|c| c.contains(w)) {
                20
            } else if publisher.contains(w) {
                15
            } else if starts(&description) {
                10
            } else if description.contains(w) {
                5
            } else {
                return None;
            };
        }
        Some(total)
    }
}

/// Lower-case letters, digits and `-`, starting with a letter.
pub(crate) fn slug(s: &str, max: usize) -> bool {
    s.len() <= max
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn check_categories(list: &[String]) -> Result<(), Error> {
    let unique: HashSet<_> = list.iter().collect();
    if list.len() > MAX_CATEGORIES
        || unique.len() != list.len()
        || !list.iter().all(|c| slug(c, 30))
    {
        return Err(Error::invalid(format!(
            "categories: at most {MAX_CATEGORIES}, each once, of lower-case letters, digits and '-'"
        )));
    }
    Ok(())
}

/// A relative path with `/` that stays below where it starts, and reads the
/// same in a URL and on every file system.
pub(crate) fn safe_path(p: &str) -> bool {
    p.len() <= 300
        && p.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && !part.ends_with('.')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
        })
}

/// A signed bundle to list, read from its files.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub id: String,
    pub name: String,
    pub description: String,
    pub categories: Vec<String>,
    /// From its signature, already verified.
    pub publisher: Publisher,
    /// `released_ms` and `withdrawn` are filled in by [`build`].
    pub release: Release,
}

/// A version to withdraw.
#[derive(Debug, Clone)]
pub struct Withdraw {
    pub id: String,
    pub version: String,
    pub reason: String,
}

/// Make the index that follows `prev` from the bundles there are now.
///
/// What was published stays what it was: a version that comes back with
/// other contents, or an extension with another publisher, is an error. A
/// withdrawn version stays listed after its files are gone.
pub fn build(
    prev: Option<&Index>,
    name: &str,
    bundles: Vec<Candidate>,
    withdraw: &[Withdraw],
    now_ms: i64,
    valid_days: u32,
) -> Result<Index, Error> {
    let conflict = |m: String| Error::new(ErrorCode::Conflict, m);
    let before = |id: &str| prev.and_then(|p| p.extensions.iter().find(|x| x.id == id));

    let mut by_id: BTreeMap<String, Vec<Candidate>> = BTreeMap::new();
    for mut c in bundles {
        c.release.released_ms = now_ms;
        c.release.withdrawn = None;
        if let Some(old) = before(&c.id) {
            if old.publisher != c.publisher.key {
                return Err(conflict(format!(
                    "{} is listed as signed with {}, and {} is signed with {}",
                    c.id, old.publisher, c.release.path, c.publisher.key
                )));
            }
            if let Some(r) = old.versions.iter().find(|r| r.version == c.release.version) {
                if (&r.sha256, &r.manifest_sha256)
                    != (&c.release.sha256, &c.release.manifest_sha256)
                {
                    return Err(conflict(format!(
                        "{} {} was published with other contents; give the change a new version",
                        c.id, r.version
                    )));
                }
                c.release.released_ms = r.released_ms;
                c.release.withdrawn = r.withdrawn.clone();
            }
        }
        by_id.entry(c.id.clone()).or_default().push(c);
    }

    let mut names: HashMap<String, String> = HashMap::new();
    let mut extensions = Vec::new();
    for (id, mut list) in by_id {
        for c in &list {
            c.release.version.parse::<Version>()?;
            if c.publisher.key != list[0].publisher.key {
                return Err(conflict(format!(
                    "{id}: {} and {} are signed with different keys",
                    list[0].release.path, c.release.path
                )));
            }
        }
        list.sort_by_cached_key(|c| std::cmp::Reverse(c.release.version.parse::<Version>().ok()));
        if let Some(w) = list.windows(2).find(|w| {
            let v = |c: &Candidate| c.release.version.parse::<Version>().ok();
            v(&w[0]) == v(&w[1])
        }) {
            return Err(conflict(format!(
                "{id} {} is in both {} and {}",
                w[0].release.version, w[0].release.path, w[1].release.path
            )));
        }
        // What people read comes from the newest version.
        let newest = list[0].clone();
        names
            .entry(newest.publisher.key.to_string())
            .or_insert_with(|| newest.publisher.name.clone());
        extensions.push(Extension {
            rating: before(&id).and_then(|x| x.rating.clone()),
            id,
            name: newest.name,
            description: newest.description,
            publisher: newest.publisher.key,
            categories: newest.categories,
            versions: list.into_iter().map(|c| c.release).collect(),
        });
    }

    for old in prev.iter().flat_map(|p| &p.extensions) {
        let gone: Vec<Release> = {
            let now = extensions.iter().find(|x| x.id == old.id);
            old.versions
                .iter()
                .filter(|r| r.withdrawn.is_some())
                .filter(|r| now.is_none_or(|x| x.versions.iter().all(|n| n.version != r.version)))
                .cloned()
                .collect()
        };
        if gone.is_empty() {
            continue;
        }
        match extensions.iter_mut().find(|x| x.id == old.id) {
            Some(x) => x.versions.extend(gone),
            None => extensions.push(Extension {
                versions: gone,
                ..old.clone()
            }),
        }
        if let Some(p) = prev.and_then(|p| p.publisher(&old.publisher)) {
            names
                .entry(p.key.to_string())
                .or_insert_with(|| p.name.clone());
        }
    }
    for x in &mut extensions {
        x.versions
            .sort_by_cached_key(|r| std::cmp::Reverse(r.version.parse::<Version>().ok()));
    }
    extensions.sort_by(|a, b| a.id.cmp(&b.id));

    for w in withdraw {
        let r = extensions
            .iter_mut()
            .find(|x| x.id == w.id)
            .and_then(|x| x.versions.iter_mut().find(|r| r.version == w.version))
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("cannot withdraw {} {}: it is not listed", w.id, w.version),
                )
            })?;
        r.withdrawn = Some(w.reason.trim().into());
    }

    let mut publishers = names
        .into_iter()
        .map(|(key, name)| {
            Ok(Publisher {
                name,
                key: key.parse()?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    publishers.sort_by_key(|p| p.name.to_lowercase());
    let index = Index {
        name: name.into(),
        serial: prev.map_or(1, |p| p.serial.saturating_add(1)),
        created_ms: now_ms,
        expires_ms: now_ms.saturating_add(i64::from(valid_days) * DAY_MS),
        publishers,
        extensions,
    };
    index.check()?;
    Ok(index)
}

/// One thing the next index changes: what its keeper signs for.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Change {
    /// A key the registry did not list. Its name is only its own claim.
    NewPublisher { name: String, key: PublicKey },
    /// A listed key that signs with another name now.
    RenamedPublisher {
        name: String,
        was: String,
        key: PublicKey,
    },
    NewExtension {
        id: String,
        version: String,
        publisher: String,
        permissions: Vec<String>,
    },
    NewVersion {
        id: String,
        version: String,
        /// Permissions the newest version listed before it does not ask for.
        new_permissions: Vec<String>,
        /// A higher version is listed already.
        older: bool,
    },
    Withdrawn {
        id: String,
        version: String,
        reason: String,
    },
    /// Listed before, and its files are gone. Those who have it are not
    /// told: withdraw a version nobody should use.
    Removed { id: String, version: String },
}

/// What `next` lists that `prev` did not, and the other way round.
pub fn changes(prev: Option<&Index>, next: &Index) -> Vec<Change> {
    let mut l = Vec::new();
    for p in &next.publishers {
        match prev.and_then(|o| o.publisher(&p.key)) {
            None => l.push(Change::NewPublisher {
                name: p.name.clone(),
                key: p.key,
            }),
            Some(o) if o.name != p.name => l.push(Change::RenamedPublisher {
                name: p.name.clone(),
                was: o.name.clone(),
                key: p.key,
            }),
            Some(_) => {}
        }
    }
    let before = |id: &str| prev.and_then(|p| p.extensions.iter().find(|x| x.id == id));
    for x in &next.extensions {
        let old = before(&x.id);
        let was = |v: &str| old.and_then(|o| o.versions.iter().find(|r| r.version == v));
        if old.is_none() {
            let r = x.latest().unwrap_or(&x.versions[0]);
            l.push(Change::NewExtension {
                id: x.id.clone(),
                version: r.version.clone(),
                publisher: next
                    .publisher(&x.publisher)
                    .map(|p| p.name.clone())
                    .unwrap_or_default(),
                permissions: r.permissions.clone(),
            });
        }
        for r in &x.versions {
            if let (Some(o), None) = (old, was(&r.version)) {
                let last = o.latest().unwrap_or(&o.versions[0]);
                l.push(Change::NewVersion {
                    id: x.id.clone(),
                    version: r.version.clone(),
                    new_permissions: r
                        .permissions
                        .iter()
                        .filter(|p| !last.permissions.contains(p))
                        .cloned()
                        .collect(),
                    older: r.version.parse::<Version>().ok()
                        < o.versions[0].version.parse::<Version>().ok(),
                });
            }
            if let Some(reason) = &r.withdrawn
                && was(&r.version).is_none_or(|o| o.withdrawn.is_none())
            {
                l.push(Change::Withdrawn {
                    id: x.id.clone(),
                    version: r.version.clone(),
                    reason: reason.clone(),
                });
            }
        }
    }
    for o in prev.iter().flat_map(|p| &p.extensions) {
        let now = next.extensions.iter().find(|x| x.id == o.id);
        for r in &o.versions {
            if now.is_none_or(|x| x.versions.iter().all(|n| n.version != r.version)) {
                l.push(Change::Removed {
                    id: o.id.clone(),
                    version: r.version.clone(),
                });
            }
        }
    }
    l
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_000_000_000;

    fn bundle(key: &SecretKey, id: &str, version: &str) -> Candidate {
        Candidate {
            id: id.into(),
            name: format!("{id} tools"),
            description: "Decodes things".into(),
            categories: vec!["auth".into()],
            publisher: Publisher {
                name: "Acme".into(),
                key: key.public(),
            },
            release: Release {
                version: version.into(),
                path: format!("{id}/{version}"),
                component: "x.wasm".into(),
                manifest_sha256: crate::sha256_hex(version.as_bytes()),
                sha256: crate::sha256_hex(id.as_bytes()),
                size: 4,
                permissions: vec!["log".into()],
                provides: vec!["command".into()],
                requires: Requires::default(),
                released_ms: 0,
                withdrawn: None,
            },
        }
    }

    fn make(prev: Option<&Index>, b: Vec<Candidate>, now: i64) -> Result<Index, Error> {
        build(prev, "Test registry", b, &[], now, 30)
    }

    #[test]
    fn the_keeper_sees_every_change() {
        let (acme, other) = (
            SecretKey::generate().unwrap(),
            SecretKey::generate().unwrap(),
        );
        let one = make(
            None,
            vec![bundle(&acme, "jwt", "1.0.0"), bundle(&acme, "old", "1.0.0")],
            NOW,
        )
        .unwrap();
        assert_eq!(changes(None, &one).len(), 3);
        assert_eq!(changes(Some(&one), &one), []);
        let mut update = bundle(&acme, "jwt", "1.1.0");
        update.release.permissions.push("http-send".into());
        let mut newcomer = bundle(&other, "saml", "0.1.0");
        newcomer.publisher.name = "Other".into();
        let next = build(
            Some(&one),
            "Test registry",
            vec![
                bundle(&acme, "jwt", "0.9.0"),
                bundle(&acme, "jwt", "1.0.0"),
                update,
                newcomer,
            ],
            &[Withdraw {
                id: "jwt".into(),
                version: "1.0.0".into(),
                reason: "leaks".into(),
            }],
            NOW,
            30,
        )
        .unwrap();
        let version = |v: &str, new: &[&str], older| Change::NewVersion {
            id: "jwt".into(),
            version: v.into(),
            new_permissions: new.iter().map(|s| (*s).to_owned()).collect(),
            older,
        };
        assert_eq!(
            changes(Some(&one), &next),
            [
                Change::NewPublisher {
                    name: "Other".into(),
                    key: other.public()
                },
                version("1.1.0", &["http-send"], false),
                Change::Withdrawn {
                    id: "jwt".into(),
                    version: "1.0.0".into(),
                    reason: "leaks".into()
                },
                version("0.9.0", &[], true),
                Change::NewExtension {
                    id: "saml".into(),
                    version: "0.1.0".into(),
                    publisher: "Other".into(),
                    permissions: vec!["log".into()]
                },
                Change::Removed {
                    id: "old".into(),
                    version: "1.0.0".into()
                },
            ]
        );
    }

    #[test]
    fn ratings_are_signed_kept_and_replaced_whole() {
        let key = SecretKey::generate().unwrap();
        let list = || vec![bundle(&key, "jwt", "1.0.0"), bundle(&key, "saml", "1.0.0")];
        let file = |url: &str| {
            format!(
                r#"{{"as_of_ms": 5, "extensions": {{
                    "jwt": {{"up": 3, "down": 1, "reviews": 2, "url": "{url}"}},
                    "gone": {{"up": 1, "down": 0, "reviews": 0, "url": "{url}"}}}}}}"#
            )
        };
        let mut one = make(None, list(), NOW).unwrap();
        let bare = one.sign(&key).unwrap();
        assert!(!bare.contains("rating"));
        one.rate(parse_ratings(&file("https://github.com/o/r/discussions/4")).unwrap());
        let text = one.sign(&key).unwrap();
        let read = Index::open(&text, &key.public()).unwrap();
        let rating = read.extensions[0].rating.as_ref().unwrap();
        assert_eq!((rating.up, rating.down, rating.reviews), (3, 1, 2));
        assert_eq!(read.extensions[1].rating, None);
        // A later index keeps them until they are counted again.
        let mut two = make(Some(&one), list(), NOW).unwrap();
        assert_eq!(two.extensions[0].rating, one.extensions[0].rating);
        two.rate(BTreeMap::new());
        assert_eq!(two.extensions[0].rating, None);
        for bad in [
            "http://github.com/o/r",
            "https://",
            "file:///etc/passwd",
            "https://github.com@evil.example/",
            "https://a.example/ b",
        ] {
            assert!(parse_ratings(&file(bad)).is_err(), "{bad}");
            one.extensions[0].rating.as_mut().unwrap().url = bad.into();
            assert!(one.sign(&key).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_the_accepted_key_opens_an_index() {
        let (acme, root) = (
            SecretKey::generate().unwrap(),
            SecretKey::generate().unwrap(),
        );
        let i = make(None, vec![bundle(&acme, "jwt", "1.0.0")], NOW).unwrap();
        let text = i.sign(&root).unwrap();
        assert_eq!(Index::open(&text, &root.public()).unwrap(), i);
        assert_eq!(claimed_key(&text).unwrap(), root.public());

        // Somebody else's index, however well signed.
        let other = SecretKey::generate().unwrap();
        let forged = i.sign(&other).unwrap();
        let e = Index::open(&forged, &root.public()).unwrap_err();
        assert_eq!(e.code, ErrorCode::PermissionDenied);
        // The same with the header claiming the right key.
        let forged = forged.replacen(&other.public().to_string(), &root.public().to_string(), 1);
        let e = Index::open(&forged, &root.public()).unwrap_err();
        assert_eq!(e.code, ErrorCode::PermissionDenied);

        for (what, bad) in [
            ("serial", text.replace("\"serial\": 1", "\"serial\": 9")),
            ("white space", format!("{text} ")),
            ("line endings", text.replace('\n', "\r\n")),
            ("format", text.replacen("-v1 ", "-v2 ", 1)),
            ("no signature", text.split_once('\n').unwrap().1.to_owned()),
            ("empty", String::new()),
        ] {
            assert!(Index::open(&bad, &root.public()).is_err(), "{what}");
        }
    }

    #[test]
    fn a_signed_index_is_still_checked() {
        let k = SecretKey::generate().unwrap();
        let good = make(None, vec![bundle(&k, "jwt", "1.0.0")], NOW).unwrap();
        // Signed without the check `sign` makes, as another tool might.
        let raw = |i: &Index| {
            let body = serde_json::to_string(i).unwrap();
            let s = STANDARD.encode(k.sign(&statement(&body)).unwrap());
            format!("{FORMAT} {} {s}\n{body}", k.public())
        };
        Index::open(&raw(&good), &k.public()).unwrap();
        type Edit = fn(&mut Index);
        let edits: [(&str, Edit); 12] = [
            ("up", |i| i.extensions[0].versions[0].path = "../x".into()),
            ("absolute", |i| {
                i.extensions[0].versions[0].path = "/etc".into();
            }),
            ("url", |i| {
                i.extensions[0].versions[0].component = "http://evil/x".into();
            }),
            ("backslash", |i| {
                i.extensions[0].versions[0].component = "a\\b".into();
            }),
            ("hash", |i| i.extensions[0].versions[0].sha256 = "ab".into()),
            ("version", |i| {
                i.extensions[0].versions[0].version = "new".into();
            }),
            ("twice", |i| {
                let x = i.extensions[0].clone();
                i.extensions.push(x);
            }),
            ("publisher", |i| i.publishers.clear()),
            ("name", |i| i.extensions[0].name = "a\u{202e}b".into()),
            ("category", |i| {
                i.extensions[0].categories = vec!["A b".into()];
            }),
            ("forever", |i| i.expires_ms = i64::MAX),
            ("no versions", |i| i.extensions[0].versions.clear()),
        ];
        for (what, edit) in edits {
            let mut i = good.clone();
            edit(&mut i);
            assert!(Index::open(&raw(&i), &k.public()).is_err(), "{what}");
        }
        // Newer registries may say more.
        let more = raw(&good);
        let body = more.split_once('\n').unwrap().1;
        let body = body.replacen('{', "{\"stars\":5,", 1);
        let s = STANDARD.encode(k.sign(&statement(&body)).unwrap());
        let more = format!("{FORMAT} {} {s}\n{body}", k.public());
        assert_eq!(Index::open(&more, &k.public()).unwrap(), good);
    }

    #[test]
    fn a_new_index_keeps_what_was_published() {
        let k = SecretKey::generate().unwrap();
        let first = make(None, vec![bundle(&k, "jwt", "1.0.0")], NOW).unwrap();
        let both = || vec![bundle(&k, "jwt", "1.0.0"), bundle(&k, "jwt", "1.10.0")];
        let second = make(Some(&first), both(), NOW + 5).unwrap();
        assert_eq!(second.serial, 2);
        let v = &second.extensions[0].versions;
        assert_eq!(
            (v[0].version.as_str(), v[0].released_ms),
            ("1.10.0", NOW + 5)
        );
        assert_eq!((v[1].version.as_str(), v[1].released_ms), ("1.0.0", NOW));

        let mut changed = bundle(&k, "jwt", "1.0.0");
        changed.release.sha256 = crate::sha256_hex(b"other");
        let e = make(Some(&first), vec![changed], NOW).unwrap_err();
        assert_eq!(e.code, ErrorCode::Conflict);
        let thief = SecretKey::generate().unwrap();
        let e = make(Some(&first), vec![bundle(&thief, "jwt", "2.0.0")], NOW).unwrap_err();
        assert_eq!(e.code, ErrorCode::Conflict);
        let mixed = vec![bundle(&k, "a", "1.0.0"), bundle(&thief, "a", "2.0.0")];
        assert!(make(None, mixed, NOW).is_err());
        let twice = vec![bundle(&k, "a", "1.0.0"), bundle(&k, "a", "1.0.0")];
        assert!(make(None, twice, NOW).is_err());
        // Two keys under one name would look like one publisher.
        let same_name = vec![bundle(&k, "a", "1.0.0"), bundle(&thief, "b", "1.0.0")];
        assert!(make(None, same_name, NOW).is_err());
    }

    #[test]
    fn a_withdrawal_outlives_the_files() {
        let k = SecretKey::generate().unwrap();
        let b = || vec![bundle(&k, "jwt", "1.0.0"), bundle(&k, "jwt", "1.1.0")];
        let w = |version: &str| Withdraw {
            id: "jwt".into(),
            version: version.into(),
            reason: "leaks tokens".into(),
        };
        let first = build(None, "R", b(), &[w("1.1.0")], NOW, 30).unwrap();
        assert_eq!(first.extensions[0].latest().unwrap().version, "1.0.0");
        assert!(build(None, "R", b(), &[w("3.0.0")], NOW, 30).is_err());
        // Still withdrawn with its files there, and with them gone.
        let kept = make(Some(&first), b(), NOW).unwrap();
        assert!(kept.extensions[0].versions[0].withdrawn.is_some());
        let gone = make(Some(&first), Vec::new(), NOW).unwrap();
        let x = &gone.extensions[0];
        assert_eq!(x.versions.len(), 1);
        assert_eq!(x.versions[0].withdrawn.as_deref(), Some("leaks tokens"));
        assert!(x.latest().is_none());
    }

    #[test]
    fn releases_come_before_newer_pre_releases() {
        let k = SecretKey::generate().unwrap();
        let of = |vs: &[&str]| {
            let i = make(None, vs.iter().map(|v| bundle(&k, "x", v)).collect(), NOW).unwrap();
            i.extensions[0].latest().unwrap().version.clone()
        };
        assert_eq!(of(&["1.0.0", "2.0.0-beta.1", "0.9.0"]), "1.0.0");
        assert_eq!(of(&["2.0.0-beta.1", "2.0.0-beta.2"]), "2.0.0-beta.2");
    }

    #[test]
    fn search_needs_every_word_and_ranks_names_first() {
        let k = SecretKey::generate().unwrap();
        let i = make(None, vec![bundle(&k, "jwt", "1.0.0")], NOW).unwrap();
        let x = &i.extensions[0];
        let score = |q: &str| {
            let words: Vec<String> = q.split_whitespace().map(str::to_lowercase).collect();
            x.score(&words, "Acme Labs")
        };
        assert!(score("jwt") > score("too") && score("too") > score("auth"));
        assert!(score("auth") > score("acme") && score("acme") > score("decodes"));
        assert!(score("jwt acme").is_some());
        assert_eq!(score("jwt nothing"), None);
        assert_eq!(score(""), Some(0));
    }
}
