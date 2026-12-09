//! SecLists, found where testers usually install it. Never vendored: the
//! engine looks for an existing copy and reads its files.
//!
//! This module is pure: it names the places to look and the files to read
//! for each kind of list and size. The engine does the file system work.
//!
//! Search order (first valid root wins): `$SECLISTS`, the project's setting
//! `wordlists.dirs`, then the usual install places ([`usual_roots`]). A
//! root is valid when it has `Discovery/Web-Content/` ([`MARKER`]).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// A directory every SecLists copy has.
pub const MARKER: &str = "Discovery/Web-Content";
/// The environment variable naming a SecLists root.
pub const ENV: &str = "SECLISTS";
/// Bytes read from one list file at most.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Words taken from one list (all its files) at most.
pub const MAX_WORDS: usize = 200_000;

/// How much of SecLists to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Size {
    Small,
    Medium,
    Large,
}

impl Size {
    pub const ALL: [Size; 3] = [Size::Small, Size::Medium, Size::Large];

    pub fn as_str(self) -> &'static str {
        match self {
            Size::Small => "small",
            Size::Medium => "medium",
            Size::Large => "large",
        }
    }

    pub fn parse(s: &str) -> Option<Size> {
        Size::ALL
            .into_iter()
            .find(|z| z.as_str().eq_ignore_ascii_case(s.trim()))
    }
}

/// What a list is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Parameter names (query, form, JSON, cookies).
    Params,
    /// Header names.
    Headers,
    /// Directory and file names, for content discovery.
    Content,
}

impl Kind {
    pub const ALL: [Kind; 3] = [Kind::Params, Kind::Headers, Kind::Content];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Params => "params",
            Kind::Headers => "headers",
            Kind::Content => "content",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL
            .into_iter()
            .find(|k| k.as_str().eq_ignore_ascii_case(s.trim()))
    }
}

/// One file of a list: the first of `paths` (relative to the root, `/`
/// separated) that exists is read, at most `take` words of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    pub paths: &'static [&'static str],
    pub take: Option<usize>,
}

const PARAMS: &[&str] = &["Discovery/Web-Content/burp-parameter-names.txt"];
const HEADERS: &[&str] = &[
    "Discovery/Web-Content/BurpSuite-ParamMiner/lowercase-headers",
    "Discovery/Web-Content/BurpSuite-ParamMiner/uppercase-headers",
];
const WORDS_SMALL: &[&str] = &["Discovery/Web-Content/raft-small-words-lowercase.txt"];
const COMMON: &[&str] = &[
    "Discovery/Web-Content/common.txt",
    "Discovery/Web-Content/raft-small-directories.txt",
];
const DIRS_MEDIUM: &[&str] = &[
    "Discovery/Web-Content/raft-medium-directories.txt",
    "Discovery/Web-Content/directory-list-2.3-small.txt",
];
const FILES_MEDIUM: &[&str] = &["Discovery/Web-Content/raft-medium-files.txt"];
const DIRS_LARGE: &[&str] = &[
    "Discovery/Web-Content/raft-large-directories.txt",
    "Discovery/Web-Content/directory-list-2.3-medium.txt",
];
const FILES_LARGE: &[&str] = &["Discovery/Web-Content/raft-large-files.txt"];

/// The files that make up a list.
pub fn parts(kind: Kind, size: Size) -> Vec<Part> {
    let p = |paths, take| Part { paths, take };
    match (kind, size) {
        (Kind::Params, Size::Small) => vec![p(PARAMS, Some(1000))],
        (Kind::Params, Size::Medium) => vec![p(PARAMS, None)],
        (Kind::Params, Size::Large) => vec![p(PARAMS, None), p(WORDS_SMALL, None)],
        (Kind::Headers, Size::Small) => vec![p(HEADERS, Some(300))],
        (Kind::Headers, _) => vec![p(HEADERS, None)],
        (Kind::Content, Size::Small) => vec![p(COMMON, None)],
        (Kind::Content, Size::Medium) => vec![p(DIRS_MEDIUM, None), p(FILES_MEDIUM, None)],
        (Kind::Content, Size::Large) => vec![p(DIRS_LARGE, None), p(FILES_LARGE, None)],
    }
}

/// Where SecLists is usually installed, given the home directory (and on
/// Windows the user profile). Order matters: the first valid one wins.
pub fn usual_roots(home: Option<&Path>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = [
        "/usr/share/seclists",
        "/usr/share/wordlists/seclists",
        "/usr/share/SecLists",
        "/opt/SecLists",
        "/opt/seclists",
        "/usr/local/share/seclists",
        "/opt/homebrew/share/seclists",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    if let Some(h) = home {
        for d in ["SecLists", "seclists", "tools/SecLists", "tools/seclists"] {
            out.push(h.join(d));
        }
    }
    out
}

/// Every place to look, in order: `$SECLISTS`, the configured directories,
/// then [`usual_roots`]. Relative paths are dropped; repeats keep their
/// first place.
pub fn candidate_roots(
    env: Option<&Path>,
    configured: &[PathBuf],
    home: Option<&Path>,
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let all = env
        .map(Path::to_path_buf)
        .into_iter()
        .chain(configured.iter().cloned())
        .chain(usual_roots(home));
    for p in all {
        if p.is_absolute() && !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// A relative list path (`/` separated) under `root`.
pub fn join(root: &Path, rel: &str) -> PathBuf {
    rel.split('/').fold(root.to_path_buf(), |p, s| p.join(s))
}

/// The words of one list file: one per line, comments (`#`) and blank
/// lines left out, white space trimmed, lines with white space or control
/// characters inside dropped, at most `take`, first occurrence kept.
/// Words already in `seen` are skipped (and new ones added to it).
pub fn words_of(
    text: &str,
    take: Option<usize>,
    seen: &mut std::collections::HashSet<String>,
    out: &mut Vec<String>,
) {
    let mut n = 0;
    for l in text.lines() {
        if take.is_some_and(|t| n >= t) || out.len() >= MAX_WORDS {
            break;
        }
        let w = l.trim();
        if w.is_empty()
            || w.starts_with('#')
            || w.len() > 200
            || w.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            continue;
        }
        n += 1;
        if seen.insert(w.to_string()) {
            out.push(w.to_string());
        }
    }
}
