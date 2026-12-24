//! The signed index of a vulnerability-data feed ([`INDEX_FILE`]): static
//! files with advisories and fingerprint rules, listed by path, size and
//! SHA-256.
//!
//! Two keys. The keeper's **root key** is the one a person accepts; it stays
//! offline and signs only a [`Certificate`]: this **feed key** may sign the
//! feed until this day, at most [`MAX_KEY_DAYS`] ahead. The feed key signs
//! each index, and may live where a daily job can use it: whoever steals it
//! can sign advisories until the certificate ends or a newer one is seen,
//! and nothing else. Its signatures cover their own first line
//! ([`FORMAT`]), so they are never good for an extension or a registry.
//!
//! The file is text:
//!
//! ```text
//! oxytalon-vuln-v1 <signature of everything below, by the feed key>
//! oxytalon-vuln-key-v1 <root key> <feed key> <from ms> <until ms> <signature by the root key>
//! {"name": ..., "serial": ..., ...}
//! ```
//!
//! Unknown JSON fields and file kinds are left alone, so that later ones can
//! be added.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use oxytalon_model::{Error, ErrorCode};
use serde::{Deserialize, Serialize};

use crate::index::safe_path;
use crate::{PublicKey, SecretKey, check_publisher};

pub const INDEX_FILE: &str = "oxytalon-vuln.index";
pub const FORMAT: &str = "oxytalon-vuln-v1";
pub const KEY_FORMAT: &str = "oxytalon-vuln-key-v1";
pub const MAX_INDEX: usize = 1 << 20;
/// The longest a feed key may sign, and an index be valid.
pub const MAX_KEY_DAYS: u32 = 90;
pub const MAX_FILES: usize = 100;
/// One data file as downloaded, and unpacked.
pub const MAX_FILE: u64 = 32 << 20;
pub const MAX_UNPACKED: u64 = 128 << 20;
/// All data files together, as downloaded and unpacked.
pub const MAX_TOTAL: u64 = 128 << 20;
pub const MAX_TOTAL_UNPACKED: u64 = 512 << 20;

/// A gzip data file of advisories (`oxytalon_vuln::data`).
pub const ADVISORIES: &str = "advisories";
/// A gzip file of fingerprint rules (`oxytalon_vuln::fingerprint`).
pub const FINGERPRINTS: &str = "fingerprints";
/// A gzip file of what advisories need besides the version
/// (`oxytalon_vuln::conditions`).
pub const CONDITIONS: &str = "conditions";

const DAY_MS: i64 = 86_400_000;
/// A clock this far behind the keeper's is not taken for a wrong date.
const SKEW_MS: i64 = DAY_MS;

fn invalid(what: impl fmt::Display) -> Error {
    Error::invalid(format!("{INDEX_FILE}: {what}"))
}

fn denied(what: impl fmt::Display) -> Error {
    Error::permission_denied(format!("{INDEX_FILE}: {what}"))
}

/// The root key's word that a feed key may sign for a while.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub root: PublicKey,
    pub key: PublicKey,
    pub issued_ms: i64,
    pub expires_ms: i64,
    signature: Vec<u8>,
}

impl Certificate {
    /// Let `key` sign the feed for `days` days.
    pub fn issue(root: &SecretKey, key: PublicKey, now_ms: i64, days: u32) -> Result<Self, Error> {
        if key == root.public() {
            return Err(Error::invalid(
                "the feed key must be another key than the root key, which stays offline",
            ));
        }
        let mut c = Certificate {
            root: root.public(),
            key,
            issued_ms: now_ms,
            expires_ms: now_ms.saturating_add(i64::from(days) * DAY_MS),
            signature: Vec::new(),
        };
        c.check()?;
        c.signature = root.sign(c.statement().as_bytes())?;
        Ok(c)
    }

    fn statement(&self) -> String {
        format!(
            "{KEY_FORMAT} {} {} {} {}",
            self.root, self.key, self.issued_ms, self.expires_ms
        )
    }

    fn check(&self) -> Result<(), Error> {
        let valid = self.expires_ms.saturating_sub(self.issued_ms);
        if self.issued_ms < 0 || valid <= 0 || valid > i64::from(MAX_KEY_DAYS) * DAY_MS {
            return Err(invalid(format_args!(
                "a feed key signs for 1 to {MAX_KEY_DAYS} days"
            )));
        }
        Ok(())
    }

    pub fn verify(&self, root: &PublicKey) -> Result<(), Error> {
        if self.root != *root {
            return Err(denied(format_args!(
                "it belongs to the key {}, not to the one accepted for this feed ({root})",
                self.root
            )));
        }
        if !root.verifies(self.statement().as_bytes(), &self.signature) {
            return Err(denied(
                "the root key did not sign its feed key; the file was changed after signing",
            ));
        }
        self.check()
    }
}

/// The certificate's one line.
impl fmt::Display for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sig = STANDARD.encode(&self.signature);
        write!(f, "{} {sig}", self.statement())
    }
}

/// Reads the line; [`Certificate::verify`] says whether it holds.
impl FromStr for Certificate {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        let words: Vec<&str> = s.trim_end().split(' ').collect();
        let [KEY_FORMAT, root, key, issued, expires, sig] = words[..] else {
            return Err(invalid("the line of the feed key cannot be read"));
        };
        let day = |s: &str| {
            s.parse()
                .map_err(|_| invalid("the dates of the feed key cannot be read"))
        };
        Ok(Certificate {
            root: root.parse()?,
            key: key.parse()?,
            issued_ms: day(issued)?,
            expires_ms: day(expires)?,
            signature: STANDARD
                .decode(sig)
                .map_err(|_| invalid("a signature is not base64"))?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedFile {
    /// Below the feed's root, such as `data/npm.json.gz`.
    pub path: String,
    /// [`ADVISORIES`], [`FINGERPRINTS`], [`CONDITIONS`], or one a later OxyTalon reads.
    pub kind: String,
    /// SHA-256 of the file as downloaded.
    pub sha256: String,
    /// Bytes as downloaded, and unpacked.
    pub size: u64,
    pub unpacked: u64,
    /// Advisories or rules in it.
    pub records: u64,
}

impl FeedFile {
    /// Whether this OxyTalon reads files of its kind.
    pub fn known(&self) -> bool {
        [ADVISORIES, FINGERPRINTS, CONDITIONS].contains(&self.kind.as_str())
    }
}

/// What the feed holds, signed as one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedIndex {
    /// What the feed calls itself.
    pub name: String,
    /// One more with each index; never goes back.
    pub serial: u64,
    /// The day of the data (`2026-12-24`).
    pub date: String,
    pub created_ms: i64,
    pub expires_ms: i64,
    pub files: Vec<FeedFile>,
}

/// An index whose signatures hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Feed {
    pub certificate: Certificate,
    pub index: FeedIndex,
}

/// The first line's signature, and what it covers.
fn split(text: &str) -> Result<(Vec<u8>, &str), Error> {
    if text.len() > MAX_INDEX {
        return Err(invalid(format_args!("over {MAX_INDEX} bytes")));
    }
    let (head, signed) = text.split_once('\n').unwrap_or((text, ""));
    match head.split_once(' ') {
        Some((FORMAT, sig)) => Ok((
            STANDARD
                .decode(sig)
                .map_err(|_| invalid("the signature is not base64"))?,
            signed,
        )),
        Some((w, _)) if w.starts_with("oxytalon-vuln-v") => Err(invalid(format_args!(
            "this version of OxyTalon reads {FORMAT}, not {w:.40}"
        ))),
        _ => Err(invalid("not the index of a vulnerability feed")),
    }
}

fn statement(signed: &str) -> Vec<u8> {
    [FORMAT.as_bytes(), b"\n", signed.as_bytes()].concat()
}

/// The root key a feed says it belongs to: something to show a person who
/// has not accepted a key yet. It proves nothing.
pub fn claimed_root(text: &str) -> Result<PublicKey, Error> {
    let (_, signed) = split(text)?;
    let line = signed.split('\n').next().unwrap_or_default();
    line.parse::<Certificate>().map(|c| c.root)
}

impl Feed {
    /// Read an index of the feed whose root key a person accepted. Whether
    /// it may be taken now is [`Feed::check_time`] and [`Feed::check_follows`].
    pub fn open(text: &str, root: &PublicKey) -> Result<Self, Error> {
        let (sig, signed) = split(text)?;
        let (line, body) = signed.split_once('\n').unwrap_or((signed, ""));
        let certificate: Certificate = line.parse()?;
        certificate.verify(root)?;
        if !certificate.key.verifies(&statement(signed), &sig) {
            return Err(denied(
                "the signature does not match; the file was changed after signing",
            ));
        }
        let index: FeedIndex = serde_json::from_str(body).map_err(invalid)?;
        let feed = Feed { certificate, index };
        feed.check()?;
        Ok(feed)
    }

    /// The signed file.
    pub fn sign(&self, key: &SecretKey) -> Result<String, Error> {
        if key.public() != self.certificate.key {
            return Err(Error::invalid(
                "the certificate is for another feed key than the one given",
            ));
        }
        self.certificate.verify(&self.certificate.root)?;
        self.check()?;
        let body = serde_json::to_string_pretty(&self.index)
            .map_err(|e| Error::internal(e.to_string()))?;
        let signed = format!("{}\n{body}\n", self.certificate);
        let sig = STANDARD.encode(key.sign(&statement(&signed))?);
        let text = format!("{FORMAT} {sig}\n{signed}");
        if text.len() > MAX_INDEX {
            return Err(invalid(format_args!("over {MAX_INDEX} bytes")));
        }
        Ok(text)
    }

    pub fn expired(&self, now_ms: i64) -> bool {
        now_ms >= self.index.expires_ms
    }

    /// Refuses an index that is not valid now.
    pub fn check_time(&self, now_ms: i64) -> Result<(), Error> {
        if now_ms >= self.certificate.expires_ms {
            return Err(denied("the feed key's time is over"));
        }
        if self.expired(now_ms) {
            return Err(denied(format_args!(
                "index {} has expired; the feed is no longer kept up to date",
                self.index.serial
            )));
        }
        if self.index.created_ms > now_ms.saturating_add(SKEW_MS) {
            return Err(denied(
                "it is dated in the future; check this computer's clock",
            ));
        }
        Ok(())
    }

    /// The order of indexes. A newer certificate goes first, so that whoever
    /// stole an old feed key cannot block the feed with a huge serial.
    fn order(&self) -> (i64, u64) {
        (self.certificate.issued_ms, self.index.serial)
    }

    /// Whether this is newer than the index held; refuses one that goes
    /// back, and another one with the same number.
    pub fn check_follows(&self, held: &Feed) -> Result<bool, Error> {
        let conflict = |why: String| Err(Error::new(ErrorCode::Conflict, why));
        match self.order().cmp(&held.order()) {
            std::cmp::Ordering::Greater => Ok(true),
            std::cmp::Ordering::Equal if self == held => Ok(false),
            std::cmp::Ordering::Equal => conflict(format!(
                "{INDEX_FILE}: another index with the serial {} that is held",
                held.index.serial
            )),
            std::cmp::Ordering::Less => conflict(format!(
                "{INDEX_FILE}: index {} is older than {}, which is held",
                self.index.serial, held.index.serial
            )),
        }
    }

    fn check(&self) -> Result<(), Error> {
        let i = &self.index;
        check_publisher(&i.name).map_err(|_| invalid("the feed's name is not usable"))?;
        let c = &self.certificate;
        if i.created_ms < c.issued_ms || i.expires_ms > c.expires_ms || i.expires_ms <= i.created_ms
        {
            return Err(invalid(
                "its dates are not within the time its key may sign",
            ));
        }
        let date = i.date.as_bytes();
        if date.len() != 10
            || !date.iter().enumerate().all(|(n, b)| match n {
                4 | 7 => *b == b'-',
                _ => b.is_ascii_digit(),
            })
        {
            return Err(invalid("the date of the data cannot be read"));
        }
        if i.files.len() > MAX_FILES {
            return Err(invalid(format_args!("over {MAX_FILES} files")));
        }
        let mut paths = HashSet::new();
        let (mut size, mut unpacked) = (0u64, 0u64);
        for f in &i.files {
            let bad = |what: &str| invalid(format_args!("file {:?}: {what}", f.path));
            // File systems that ignore case would mix two of them up.
            if !safe_path(&f.path) || !paths.insert(f.path.to_lowercase()) {
                return Err(bad("not a usable path, or listed twice"));
            }
            let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
            if f.sha256.len() != 64 || !f.sha256.bytes().all(hex) {
                return Err(bad("its SHA-256 cannot be read"));
            }
            if f.size > MAX_FILE || f.unpacked > MAX_UNPACKED {
                return Err(bad("it is too large"));
            }
            size += f.size;
            unpacked += f.unpacked;
        }
        if size > MAX_TOTAL || unpacked > MAX_TOTAL_UNPACKED {
            return Err(invalid("its files are too large together"));
        }
        Ok(())
    }
}

/// How one file differs between two indexes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileChange {
    pub path: String,
    /// `added`, `changed` or `removed`.
    pub change: &'static str,
    pub records_before: u64,
    pub records: u64,
}

/// What `new` changes, by path: what a keeper signs for.
pub fn changes(old: &[FeedFile], new: &[FeedFile]) -> Vec<FileChange> {
    let mut rows: BTreeMap<&str, (Option<&FeedFile>, Option<&FeedFile>)> = BTreeMap::new();
    for f in old {
        rows.entry(&f.path).or_default().0 = Some(f);
    }
    for f in new {
        rows.entry(&f.path).or_default().1 = Some(f);
    }
    rows.into_iter()
        .filter(|(_, (a, b))| a != b)
        .map(|(path, (a, b))| FileChange {
            path: path.to_owned(),
            change: match (a, b) {
                (None, _) => "added",
                (_, None) => "removed",
                _ => "changed",
            },
            records_before: a.map_or(0, |f| f.records),
            records: b.map_or(0, |f| f.records),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000;

    fn file(path: &str) -> FeedFile {
        FeedFile {
            path: path.into(),
            kind: ADVISORIES.into(),
            sha256: "ab".repeat(32),
            size: 10,
            unpacked: 100,
            records: 1,
        }
    }

    fn feed(root: &SecretKey, key: &SecretKey, serial: u64) -> Feed {
        Feed {
            certificate: Certificate::issue(root, key.public(), NOW, 90).unwrap(),
            index: FeedIndex {
                name: "Test feed".into(),
                serial,
                date: "2027-01-15".into(),
                created_ms: NOW,
                expires_ms: NOW + 14 * DAY_MS,
                files: vec![file("data/npm.json.gz")],
            },
        }
    }

    fn keys() -> (SecretKey, SecretKey) {
        (
            SecretKey::generate().unwrap(),
            SecretKey::generate().unwrap(),
        )
    }

    #[test]
    fn only_the_accepted_root_key_counts() {
        let (root, key) = keys();
        let f = feed(&root, &key, 1);
        let text = f.sign(&key).unwrap();
        assert_eq!(Feed::open(&text, &root.public()).unwrap(), f);
        assert_eq!(claimed_root(&text).unwrap(), root.public());

        // Somebody else's feed, however well signed.
        let (other, _) = keys();
        assert!(Feed::open(&text, &other.public()).is_err());
        let theirs = feed(&other, &key, 9).sign(&key).unwrap();
        assert!(Feed::open(&theirs, &root.public()).is_err());

        // A feed key the root key never signed for, under the root's name.
        let stolen = theirs.replace(&other.public().to_string(), &root.public().to_string());
        assert!(Feed::open(&stolen, &root.public()).is_err());

        // The feed key cannot make itself a longer or another certificate.
        let mut longer = f.clone();
        longer.certificate.expires_ms += DAY_MS;
        assert!(longer.sign(&key).is_err());
        assert!(f.sign(&root).is_err());
        assert!(Certificate::issue(&root, key.public(), NOW, 91).is_err());
        assert!(Certificate::issue(&root, root.public(), NOW, 90).is_err());
    }

    #[test]
    fn every_byte_is_signed() {
        let (root, key) = keys();
        let text = feed(&root, &key, 1).sign(&key).unwrap();
        for (n, _) in text.char_indices() {
            let mut t = text.clone().into_bytes();
            t[n] = if t[n] == b'1' { b'2' } else { b'1' };
            let t = String::from_utf8(t).unwrap();
            assert!(t == text || Feed::open(&t, &root.public()).is_err(), "{n}");
        }
        assert!(Feed::open(&format!("{text} "), &root.public()).is_err());
        for bad in [
            "",
            FORMAT,
            "oxytalon-vuln-v2 AAAA\n",
            "oxytalon-registry-v1 a b\n{}",
        ] {
            assert!(Feed::open(bad, &root.public()).is_err());
            assert!(claimed_root(bad).is_err());
        }
    }

    #[test]
    fn a_feed_signature_is_good_for_nothing_else() {
        let (root, key) = keys();
        let text = feed(&root, &key, 1).sign(&key).unwrap();
        // The same bytes under a registry's first line.
        let (sig, signed) = split(&text).unwrap();
        let registry = format!(
            "oxytalon-registry-v1 {} {}\n{signed}",
            key.public(),
            STANDARD.encode(sig)
        );
        let e = crate::Index::open(&registry, &key.public()).unwrap_err();
        assert!(e.message.contains("does not match"), "{e:?}");
    }

    #[test]
    fn an_index_never_goes_back() {
        let (root, key) = keys();
        let held = feed(&root, &key, 5);
        assert!(feed(&root, &key, 6).check_follows(&held).unwrap());
        assert!(!held.check_follows(&held).unwrap());
        let older = feed(&root, &key, 4).check_follows(&held).unwrap_err();
        assert_eq!(older.code, ErrorCode::Conflict);
        let mut twin = held.clone();
        twin.index.files.clear();
        assert!(twin.check_follows(&held).is_err());

        // A new key takes over from a stolen one, whatever it signed; the
        // stolen one does not come back.
        let huge = feed(&root, &key, u64::MAX);
        let next = SecretKey::generate().unwrap();
        let mut new = feed(&root, &next, 7);
        new.certificate = Certificate::issue(&root, next.public(), NOW + 1, 90).unwrap();
        assert!(new.check_follows(&huge).unwrap());
        assert!(huge.check_follows(&new).is_err());
    }

    #[test]
    fn time_and_bounds_are_checked() {
        let (root, key) = keys();
        let f = feed(&root, &key, 1);
        assert!(f.check_time(NOW + DAY_MS).is_ok());
        assert!(f.check_time(NOW + 14 * DAY_MS).is_err());
        assert!(f.check_time(NOW + 91 * DAY_MS).is_err());
        assert!(f.check_time(NOW - 2 * DAY_MS).is_err());

        let refused = |change: fn(&mut FeedIndex)| {
            let mut f = f.clone();
            change(&mut f.index);
            assert!(f.sign(&key).is_err(), "{:?}", f.index);
        };
        refused(|i| i.expires_ms = NOW + 91 * DAY_MS);
        refused(|i| i.created_ms = NOW - 1);
        refused(|i| i.date = "today".into());
        refused(|i| i.name = "two\nlines".into());
        refused(|i| i.files[0].path = "../../etc/x".into());
        refused(|i| i.files[0].path = "/etc/x".into());
        refused(|i| i.files[0].sha256 = "AB".repeat(32));
        refused(|i| i.files[0].size = MAX_FILE + 1);
        refused(|i| i.files[0].unpacked = MAX_UNPACKED + 1);
        refused(|i| i.files.push(file("DATA/npm.json.gz")));
        refused(|i| i.files = (0..=MAX_FILES).map(|n| file(&format!("{n}"))).collect());
        refused(|i| {
            i.files = (0..5).map(|n| file(&format!("{n}"))).collect();
            i.files.iter_mut().for_each(|f| f.size = MAX_FILE);
        });
    }

    #[test]
    fn a_keeper_sees_what_changed() {
        let (a, b, c) = (file("a"), file("b"), file("c"));
        let mut b2 = b.clone();
        b2.sha256 = "cd".repeat(32);
        b2.records = 7;
        let l = changes(&[a, b.clone(), c.clone()], &[b2, c.clone(), file("d")]);
        let l: Vec<_> = l
            .iter()
            .map(|x| (x.path.as_str(), x.change, x.records))
            .collect();
        assert_eq!(
            l,
            [("a", "removed", 0), ("b", "changed", 7), ("d", "added", 1)]
        );
        assert!(changes(std::slice::from_ref(&c), std::slice::from_ref(&c)).is_empty());
    }
}
