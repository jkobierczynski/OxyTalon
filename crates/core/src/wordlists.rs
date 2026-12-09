//! SecLists in the engine: found where it is usually installed, never
//! downloaded or vendored.
//!
//! The daemon looks, in order, at `$SECLISTS` (its own environment), the
//! project's setting `wordlists.dirs` (person-only, audited
//! `wordlists.dirs.set`) and the usual install places
//! (`oxytalon_miner::wordlists::usual_roots`). The first directory holding
//! `Discovery/Web-Content/` is used. Content discovery takes a size
//! (`DiscoverSpec::seclists`); the miner job will too. Agents may choose a
//! size but never a path.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use oxytalon_miner::wordlists as wl;
pub use oxytalon_miner::wordlists::{Kind, Size};
use oxytalon_model::{Error, ErrorCode, Origin};
use serde::Serialize;

use crate::Engine;

pub const SETTING_DIRS: &str = "wordlists.dirs";
/// Directories the setting may hold.
pub const MAX_DIRS: usize = 16;

/// One list as found on this machine.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ListInfo {
    pub kind: Kind,
    pub size: Size,
    /// The files that will be read (one per part found).
    pub files: Vec<PathBuf>,
    /// Every part of the list was found.
    pub complete: bool,
}

/// Where SecLists was looked for and what was found.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct WordlistSettings {
    /// The project's directories, as set.
    pub dirs: Vec<PathBuf>,
    /// `$SECLISTS` as the daemon sees it.
    pub env: Option<PathBuf>,
    /// Every place looked at, in order.
    pub searched: Vec<PathBuf>,
    /// The SecLists root in use, if any.
    pub root: Option<PathBuf>,
    pub lists: Vec<ListInfo>,
}

fn check_dirs(dirs: &[PathBuf]) -> Result<(), Error> {
    if dirs.len() > MAX_DIRS {
        return Err(Error::invalid(format!(
            "at most {MAX_DIRS} wordlist directories"
        )));
    }
    if let Some(d) = dirs.iter().find(|d| !d.is_absolute()) {
        return Err(Error::invalid(format!(
            "wordlist directory {} must be an absolute path (on the daemon's machine)",
            d.display()
        )));
    }
    Ok(())
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// The first file of `paths` that exists under `root`.
fn first_file(root: &Path, paths: &[&str]) -> Option<PathBuf> {
    paths
        .iter()
        .map(|p| wl::join(root, p))
        .find(|p| p.is_file())
}

/// Read at most [`wl::MAX_FILE_BYTES`] of a list file.
fn read_list(path: &Path) -> Result<String, Error> {
    let f = std::fs::File::open(path)
        .map_err(|e| Error::new(ErrorCode::NotFound, format!("{}: {e}", path.display())))?;
    let mut bytes = Vec::new();
    f.take(wl::MAX_FILE_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|e| Error::internal(format!("{}: {e}", path.display())))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

impl Engine {
    fn wordlist_dirs(&self) -> Result<Vec<PathBuf>, Error> {
        Ok(match self.store().setting(SETTING_DIRS)? {
            Some(v) => serde_json::from_value(v).unwrap_or_default(),
            None => Vec::new(),
        })
    }

    /// Where SecLists is looked for, and the lists found there.
    pub fn wordlist_settings(&self) -> Result<WordlistSettings, Error> {
        let dirs = self.wordlist_dirs()?;
        let env = std::env::var_os(wl::ENV)
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty());
        let home = home();
        let searched = wl::candidate_roots(env.as_deref(), &dirs, home.as_deref());
        let root = searched
            .iter()
            .find(|r| wl::join(r, wl::MARKER).is_dir())
            .cloned();
        let mut lists = Vec::new();
        if let Some(root) = &root {
            for kind in Kind::ALL {
                for size in Size::ALL {
                    let parts = wl::parts(kind, size);
                    let files: Vec<PathBuf> = parts
                        .iter()
                        .filter_map(|p| first_file(root, p.paths))
                        .collect();
                    lists.push(ListInfo {
                        kind,
                        size,
                        complete: files.len() == parts.len(),
                        files,
                    });
                }
            }
        }
        Ok(WordlistSettings {
            dirs,
            env,
            searched,
            root,
            lists,
        })
    }

    /// Set the project's SecLists directories (person-only).
    pub fn set_wordlist_dirs(
        &self,
        actor: &Origin,
        dirs: Vec<PathBuf>,
    ) -> Result<WordlistSettings, Error> {
        crate::agent::human_only(actor, "change the wordlist directories")?;
        check_dirs(&dirs)?;
        let v = serde_json::to_value(&dirs).map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            SETTING_DIRS,
            &v,
            "wordlists.dirs.set",
            &serde_json::json!({ "dirs": dirs }),
        )?;
        self.wordlist_settings()
    }

    /// The words of a SecLists list. Refused with `not_found` when no
    /// SecLists copy (or none of the list's files) is found.
    pub fn seclists_words(&self, kind: Kind, size: Size) -> Result<Vec<String>, Error> {
        let settings = self.wordlist_settings()?;
        let Some(root) = &settings.root else {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!(
                    "SecLists not found (looked in {}); install it (e.g. `apt install seclists` or `git clone https://github.com/danielmiessler/SecLists`), set $SECLISTS for the daemon, or name its directory with `oxytalon wordlists dirs --set DIR`",
                    settings
                        .searched
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        };
        let (mut seen, mut out) = (HashSet::new(), Vec::new());
        let mut found = 0;
        for part in wl::parts(kind, size) {
            if let Some(file) = first_file(root, part.paths) {
                found += 1;
                wl::words_of(&read_list(&file)?, part.take, &mut seen, &mut out);
            }
        }
        if found == 0 {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!(
                    "SecLists at {} has no {} list ({} size); looked for {}",
                    root.display(),
                    kind.as_str(),
                    size.as_str(),
                    wl::parts(kind, size)
                        .iter()
                        .flat_map(|p| p.paths.iter())
                        .copied()
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        }
        Ok(out)
    }
}
