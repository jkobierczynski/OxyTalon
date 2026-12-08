//! The built-in wordlists, and names taken from what was already seen.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

const DIRS: &str = include_str!("../lists/dirs.txt");
const FILES: &str = include_str!("../lists/files.txt");
const CONFIG: &str = include_str!("../lists/config.txt");
const API: &str = include_str!("../lists/api.txt");
const PARAMS: &str = include_str!("../lists/params.txt");
const BACKUPS: &str = include_str!("../lists/backups.txt");

/// A built-in wordlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum List {
    /// Directory names, tried as `NAME/`.
    Dirs,
    /// File names, tried bare and with each extension.
    Files,
    /// Configuration files, metadata and exposed artifacts (`.env`,
    /// `.git/HEAD`, `web.config`, dumps and logs).
    Config,
    /// API descriptions and framework endpoints (`swagger.json`,
    /// `actuator/env`, `graphql`).
    Api,
    /// Backup and editor-leftover variants of every file found or seen
    /// (`index.php.bak`, `index.php~`, `.index.php.swp`).
    Backups,
}

impl List {
    pub const ALL: [List; 5] = [
        List::Dirs,
        List::Files,
        List::Config,
        List::Api,
        List::Backups,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            List::Dirs => "dirs",
            List::Files => "files",
            List::Config => "config",
            List::Api => "api",
            List::Backups => "backups",
        }
    }

    pub fn parse(s: &str) -> Option<List> {
        List::ALL
            .into_iter()
            .find(|l| l.as_str().eq_ignore_ascii_case(s.trim()))
    }

    /// The list's entries (comments and blank lines left out, no repeats).
    pub fn words(self) -> Vec<String> {
        lines(match self {
            List::Dirs => DIRS,
            List::Files => FILES,
            List::Config => CONFIG,
            List::Api => API,
            List::Backups => BACKUPS,
        })
    }
}

/// Parameter names tried by parameter discovery.
pub fn param_names() -> Vec<String> {
    lines(PARAMS)
}

/// The entries of a wordlist: one per line, `#` comments and blank lines
/// left out, surrounding white space trimmed, first occurrence kept.
pub fn lines(text: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| seen.insert(l.to_string()))
        .map(str::to_string)
        .collect()
}

/// Backup variants of `file` (a name without a directory).
pub fn backup_names(file: &str) -> Vec<String> {
    let (base, ext) = match file.rsplit_once('.') {
        Some((b, e)) if !b.is_empty() => (b, e),
        _ => (file, ""),
    };
    let mut seen = BTreeSet::new();
    List::Backups
        .words()
        .into_iter()
        .filter(|p| !(ext.is_empty() && p.contains("{ext}")))
        .map(|p| {
            p.replace("{file}", file)
                .replace("{base}", base)
                .replace("{ext}", ext)
        })
        .filter(|n| n != file && seen.insert(n.clone()))
        .collect()
}

/// Names seen on a host (paths of recorded requests): directory names,
/// file names and parameter names, for discovery to try everywhere.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observed {
    pub dirs: Vec<String>,
    pub files: Vec<String>,
    pub params: Vec<String>,
    /// Whole paths of files seen, for their backup variants.
    pub file_paths: Vec<String>,
}

/// Most names of each kind taken from what was seen.
pub const MAX_OBSERVED: usize = 2_000;

impl Observed {
    /// Collect names from request targets (`/a/b/c.php?x=1`).
    pub fn from_targets<'a>(targets: impl IntoIterator<Item = &'a str>) -> Observed {
        let (mut dirs, mut files, mut params, mut paths) = (
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
        );
        let ok = |s: &str| {
            !s.is_empty()
                && s.len() <= 100
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b))
        };
        for t in targets {
            let (path, query) = t.split_once('?').unwrap_or((t, ""));
            let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
            for (i, s) in segs.iter().enumerate() {
                if !ok(s) {
                    continue;
                }
                let last = i + 1 == segs.len() && !path.ends_with('/');
                if last && s.contains('.') {
                    files.insert(s.to_string());
                    paths.insert(path.to_string());
                } else if !last || path.ends_with('/') {
                    dirs.insert(s.to_string());
                } else {
                    files.insert(s.to_string());
                }
            }
            for pair in query.split('&') {
                let name = pair.split('=').next().unwrap_or("");
                if ok(name) {
                    params.insert(name.to_string());
                }
            }
        }
        let take = |s: BTreeSet<String>| s.into_iter().take(MAX_OBSERVED).collect();
        Observed {
            dirs: take(dirs),
            files: take(files),
            params: take(params),
            file_paths: take(paths),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_load_without_comments_or_repeats() {
        for l in List::ALL {
            let w = l.words();
            assert!(w.len() > 20, "{l:?}");
            assert!(w.iter().all(|x| !x.starts_with('#') && !x.is_empty()));
            let set: BTreeSet<_> = w.iter().collect();
            assert_eq!(set.len(), w.len(), "{l:?}");
            assert_eq!(List::parse(l.as_str()), Some(l));
        }
        assert!(param_names().contains(&"redirect".to_string()));
        assert!(!List::Dirs.words().contains(&"logout".to_string()));
    }

    #[test]
    fn backups_of_a_file() {
        let b = backup_names("index.php");
        for want in [
            "index.php.bak",
            "index.php~",
            ".index.php.swp",
            "index.bak",
            "index_old.php",
        ] {
            assert!(b.contains(&want.to_string()), "{want}: {b:?}");
        }
        let b = backup_names("README");
        assert!(b.contains(&"README.bak".to_string()));
        assert!(
            b.iter().all(|n| !n.contains("{") && !n.ends_with('.')),
            "{b:?}"
        );
    }

    #[test]
    fn observed_names() {
        let o = Observed::from_targets([
            "/shop/cart/view.php?id=3&sort=asc",
            "/static/",
            "/api/v1/users",
            "/bad%20name/x",
        ]);
        assert_eq!(o.dirs, ["api", "cart", "shop", "static", "v1"]);
        assert_eq!(o.files, ["users", "view.php", "x"]);
        assert_eq!(o.params, ["id", "sort"]);
        assert_eq!(o.file_paths, ["/shop/cart/view.php"]);
    }
}
