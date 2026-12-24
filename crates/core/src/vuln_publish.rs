//! For the keeper of a vulnerability feed: check a directory of data files
//! ([`check`]) and sign its index ([`sign`]). No project, no network.
//!
//! The directory holds what the builder wrote (`scripts/vuln_baseline.py
//! --feed`): [`ABOUT`], and `data/*.json.gz` with advisories, one of them
//! named [`RULES`] with fingerprint rules and one named [`CONDITION_RULES`].

use std::path::Path;

use oxytalon_market::feed::{
    self, ADVISORIES, CONDITIONS, Certificate, FINGERPRINTS, Feed, FeedFile, FeedIndex, FileChange,
    INDEX_FILE, MAX_FILE, MAX_INDEX, MAX_UNPACKED,
};
use oxytalon_market::{PublicKey, SecretKey, sha256_hex};
use oxytalon_model::Error;
use oxytalon_vuln::data::{self, Data};
use serde::{Deserialize, Serialize};

use crate::ext_registry::read_file;
use crate::vuln_feed::{parse, parse_conditions, parse_rules};

/// What the feed is called and the day of its data.
pub const ABOUT: &str = "feed.json";
/// The file of fingerprint rules, in `data/`.
pub const RULES: &str = "fingerprints.json.gz";
/// The file of what advisories need besides the version.
pub const CONDITION_RULES: &str = "conditions.json.gz";

/// So few records less are no failure, whatever share of a file they are.
const SMALL_LOSS: u64 = 10;
const DAY_MS: i64 = 86_400_000;

#[derive(Debug, Deserialize)]
struct About {
    name: String,
    date: String,
}

/// What a feed's directory holds, and what is new in it.
#[derive(Debug, Clone, Serialize)]
pub struct Checked {
    pub name: String,
    pub date: String,
    /// Of the signed index in the directory; `None` before it is signed.
    pub serial: Option<u64>,
    pub key: Option<PublicKey>,
    pub expires_ms: Option<i64>,
    pub files: Vec<FeedFile>,
    /// Against the index before.
    pub changes: Vec<FileChange>,
}

/// How [`sign`] signs.
#[derive(Debug, Clone, Copy)]
pub struct SignOptions {
    /// Days the index is valid, at most as long as the certificate is.
    pub valid_days: u32,
    /// The most records a file may lose, in percent: more is taken for a
    /// source that failed, not for news.
    pub max_drop: u32,
}

impl Default for SignOptions {
    fn default() -> Self {
        SignOptions {
            valid_days: 14,
            max_drop: 20,
        }
    }
}

/// The data files of a directory, each read whole.
fn files(dir: &Path) -> Result<Vec<FeedFile>, Error> {
    let data = dir.join("data");
    let fail = |e: std::io::Error| Error::invalid(format!("{}: {e}", data.display()));
    let mut names = Vec::new();
    for e in std::fs::read_dir(&data).map_err(fail)? {
        let e = e.map_err(fail)?;
        let name = e.file_name().to_string_lossy().into_owned();
        // A link could publish a file from elsewhere on this computer.
        if !e.file_type().map_err(fail)?.is_file() || !name.ends_with(".json.gz") {
            return Err(Error::invalid(format!(
                "data/{name}: only .json.gz files belong here"
            )));
        }
        names.push(name);
    }
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let path = format!("data/{name}");
            let bad = |e: Error| Error::new(e.code, format!("{path}: {}", e.message));
            let gz = read_file(&data.join(&name), MAX_FILE as usize)?;
            let json = data::unpack(&gz, MAX_UNPACKED as usize).map_err(bad)?;
            let (kind, records) = if name == RULES {
                let rules = parse_rules(&json).map_err(bad)?;
                (FINGERPRINTS, rules.rules().products().len())
            } else if name == CONDITION_RULES {
                (
                    CONDITIONS,
                    parse_conditions(&json).map_err(bad)?.ids().count(),
                )
            } else {
                let data = Data::read(&json).map_err(bad)?;
                (ADVISORIES, data.database.len())
            };
            Ok(FeedFile {
                kind: kind.into(),
                sha256: sha256_hex(&gz),
                size: gz.len() as u64,
                unpacked: json.len() as u64,
                records: records as u64,
                path,
            })
        })
        .collect()
}

fn index_text(path: &Path) -> Result<String, Error> {
    String::from_utf8(read_file(path, MAX_INDEX)?)
        .map_err(|_| Error::invalid(format!("{} is not text", path.display())))
}

/// The files as a client takes them in.
fn readable(dir: &Path, index: &FeedIndex) -> Result<(), Error> {
    parse(index, |f| read_file(&dir.join(&f.path), f.size as usize)).map(|_| ())
}

/// Read everything in a feed's directory as a client would, and list what
/// differs from `previous`, an index signed before. A signed directory is
/// also held to its index; with `key`, that must be the root key.
pub fn check(
    dir: &Path,
    previous: Option<&Path>,
    key: Option<PublicKey>,
    now_ms: i64,
) -> Result<Checked, Error> {
    let old = match previous {
        Some(p) => {
            let text = index_text(p)?;
            Some(Feed::open(&text, &feed::claimed_root(&text)?)?)
        }
        None => None,
    };
    let old_files = old.as_ref().map_or(&[][..], |f| &f.index.files);
    let signed = dir.join(INDEX_FILE);
    // A directory about to be signed again still has the index of before.
    let same = previous.is_some_and(
        |p| matches!((p.canonicalize(), signed.canonicalize()), (Ok(a), Ok(b)) if a == b),
    );
    if signed.exists() && !same {
        let text = index_text(&signed)?;
        let root = match key {
            Some(k) => k,
            None => feed::claimed_root(&text)?,
        };
        let f = Feed::open(&text, &root)?;
        f.check_time(now_ms)?;
        if let Some(old) = &old {
            if old.certificate.root != root {
                return Err(Error::permission_denied(
                    "the index before was signed under another root key",
                ));
            }
            f.check_follows(old)?;
        }
        readable(dir, &f.index)?;
        return Ok(Checked {
            changes: feed::changes(old_files, &f.index.files),
            name: f.index.name,
            date: f.index.date,
            serial: Some(f.index.serial),
            key: Some(root),
            expires_ms: Some(f.index.expires_ms),
            files: f.index.files,
        });
    }
    if key.is_some() {
        return Err(Error::invalid(format!(
            "there is no signed {INDEX_FILE} to check the key of"
        )));
    }
    let (about, files) = (about(dir)?, files(dir)?);
    Ok(Checked {
        name: about.name,
        date: about.date,
        serial: None,
        key: None,
        expires_ms: None,
        changes: feed::changes(old_files, &files),
        files,
    })
}

fn about(dir: &Path) -> Result<About, Error> {
    let path = dir.join(ABOUT);
    serde_json::from_slice(&read_file(&path, 1 << 16)?)
        .map_err(|e| Error::invalid(format!("{}: {e}", path.display())))
}

/// Write the directory's signed index, one serial after the one in it.
pub fn sign(
    dir: &Path,
    key: &SecretKey,
    certificate: Certificate,
    o: SignOptions,
    now_ms: i64,
) -> Result<Checked, Error> {
    let path = dir.join(INDEX_FILE);
    let old = if path.exists() {
        Some(Feed::open(&index_text(&path)?, &certificate.root)?)
    } else {
        None
    };
    let (about, files) = (about(dir)?, files(dir)?);
    let old_files = old.as_ref().map_or(&[][..], |f| &f.index.files);
    let keep = 100u64.saturating_sub(o.max_drop.into());
    let failed = |had: u64, left: u64| {
        let share = left.saturating_mul(100) < had.saturating_mul(keep);
        share && (left == 0 || had - left > SMALL_LOSS)
    };
    for f in old_files.iter().filter(|f| f.known()) {
        let left = files.iter().find(|n| n.path == f.path);
        let left = left.map_or(0, |n| n.records);
        if failed(f.records, left) {
            return Err(Error::invalid(format!(
                "{} had {} records and now has {left}: a source has probably failed. Nothing was \
                 signed; allow it with a larger --max-drop if it is right",
                f.path, f.records
            )));
        }
    }
    let feed = Feed {
        index: FeedIndex {
            name: about.name,
            serial: old.as_ref().map_or(0, |f| f.index.serial) + 1,
            date: about.date,
            created_ms: now_ms,
            expires_ms: now_ms
                .saturating_add(i64::from(o.valid_days) * DAY_MS)
                .min(certificate.expires_ms),
            files,
        },
        certificate,
    };
    let root = feed.certificate.root;
    let text = feed.sign(key)?;
    feed.check_time(now_ms)?;
    if let Some(old) = &old {
        feed.check_follows(old)?;
    }
    readable(dir, &feed.index)?;
    std::fs::write(&path, text)
        .map_err(|e| Error::internal(format!("cannot write {}: {e}", path.display())))?;
    Ok(Checked {
        changes: feed::changes(old_files, &feed.index.files),
        name: feed.index.name,
        date: feed.index.date,
        serial: Some(feed.index.serial),
        key: Some(root),
        expires_ms: Some(feed.index.expires_ms),
        files: feed.index.files,
    })
}
