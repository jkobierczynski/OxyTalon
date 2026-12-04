//! Nuclei-format HTTP templates: parsing, filtering and evaluation, with no I/O.
//!
//! A template is YAML in the [Nuclei](https://github.com/projectdiscovery/nuclei)
//! format. [`load`] reads every `.yaml`/`.yml` file under the given paths;
//! each one either loads as a [`Template`], is skipped with a reason
//! ([`Skipped`]: valid Nuclei outside the supported HTTP subset, such as
//! another protocol, headless, code, flow, interactsh/OAST, workflows or an
//! unknown DSL function), or is an error ([`LoadError`]: YAML that does not
//! parse, with its line, or a template that is not valid). A template is
//! never half-run.
//!
//! [`Filter`] picks templates by id, tag, severity and author; by default it
//! leaves out the tags in [`DEFAULT_EXCLUDED_TAGS`]. [`run::run`] executes one
//! template against one target over a [`run::Transport`] supplied by the
//! caller, which is where every request is actually sent (in OxyTalon: the
//! engine's scope-checked connector). Nothing in this crate opens a socket.
//!
//! Parts of this crate are adapted from brainproxy
//! (https://github.com/r4nd0mth1ngs/brainproxy, Apache-2.0, Copyright 2026
//! the brainproxy authors): `dsl.rs` from `crates/core/src/checks/dsl.rs`,
//! `parse.rs` from `crates/core/src/checks/mod.rs` and `run.rs` from
//! `crates/core/src/checks/rule.rs`. Each file says so in its header.

pub mod dsl;
mod parse;
pub mod run;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use serde::Serialize;

pub use parse::parse_str;
pub use run::{Match, Request, Response, RunReport, SendError, Target, Transport};

/// Templates bigger than this are not loaded.
pub const MAX_TEMPLATE_BYTES: u64 = 512 << 10;
/// Payload combinations per request block (clusterbomb grows fast).
pub const MAX_COMBOS: u64 = 1000;
/// Payload files bigger than this are not read.
pub const MAX_PAYLOAD_FILE: u64 = 4 << 20;
/// Files looked at per load, at most.
pub const MAX_FILES: usize = 100_000;
/// Tags left out unless the person opts in ([`Filter::include_tags`]).
pub const DEFAULT_EXCLUDED_TAGS: &[&str] = &["dos", "intrusive", "fuzz", "bruteforce"];

/// A template's `info.severity`, ordered. `unknown` counts as info.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "high" => Self::High,
            "medium" => Self::Medium,
            "low" => Self::Low,
            "info" | "unknown" | "informative" | "" => Self::Info,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        ["info", "low", "medium", "high", "critical"][self as usize]
    }
}

/// `info.classification`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Classification {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cve_ids: Vec<String>,
    /// CWE numbers (`CWE-79` is 79).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cwe_ids: Vec<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss_score: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss_metrics: Option<String>,
}

impl Classification {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

/// A loaded template: what it says about itself, and its request blocks.
#[derive(Debug, Clone, Serialize)]
pub struct Template {
    pub id: String,
    pub name: String,
    pub severity: Severity,
    pub authors: Vec<String>,
    pub description: String,
    pub remediation: String,
    pub references: Vec<String>,
    pub tags: Vec<String>,
    pub classification: Classification,
    pub file: PathBuf,
    /// Requests one run against one target sends, before redirects.
    pub requests: u64,
    /// HTTP methods it uses (upper case, sorted, distinct).
    pub methods: Vec<String>,
    #[serde(skip)]
    pub(crate) variables: Vec<(String, String)>,
    #[serde(skip)]
    pub(crate) blocks: Vec<parse::Block>,
}

impl Template {
    /// Has this tag (case-insensitive).
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t.eq_ignore_ascii_case(tag))
    }
}

/// A template that is valid Nuclei but outside the supported subset.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Skipped {
    pub file: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub reason: String,
}

/// A file that is not a usable template: YAML that does not parse (with its
/// line when known), or a template that is not valid.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LoadError {
    pub file: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub message: String,
}

/// What [`load`] found.
#[derive(Debug, Default, Serialize)]
pub struct Loaded {
    pub templates: Vec<Template>,
    pub skipped: Vec<Skipped>,
    pub errors: Vec<LoadError>,
    /// Files seen (`.yaml`/`.yml`).
    pub files: usize,
    /// More files than [`MAX_FILES`] were found; the rest were not read.
    pub truncated: bool,
}

impl Loaded {
    /// Skip reasons with counts, most common first.
    pub fn reasons(&self) -> Vec<(String, usize)> {
        count_reasons(self.skipped.iter().map(|s| s.reason.as_str()))
    }
}

/// Counts of equal reasons, most common first (then by name).
pub fn count_reasons<'a>(it: impl Iterator<Item = &'a str>) -> Vec<(String, usize)> {
    let mut m: BTreeMap<&str, usize> = BTreeMap::new();
    for r in it {
        *m.entry(r).or_default() += 1;
    }
    let mut v: Vec<(String, usize)> = m.into_iter().map(|(k, n)| (k.to_string(), n)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v
}

/// Why a path given to [`load`] could not be read at all.
#[derive(Debug, Clone, PartialEq)]
pub struct PathError(pub String);

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PathError {}

/// Loads every `.yaml`/`.yml` under `paths` (files or directories,
/// recursively; names starting with `.` are skipped). A template whose id
/// was already loaded is an error (`duplicate id`). Payload files resolve
/// inside the root they were found under.
pub fn load(paths: &[PathBuf]) -> Result<Loaded, PathError> {
    let mut files: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut truncated = false;
    for p in paths {
        if p.is_dir() {
            let mut found = Vec::new();
            walk(p, &mut found, &mut truncated)?;
            files.extend(found.into_iter().map(|f| (f, p.clone())));
        } else if p.is_file() {
            files.push((
                p.clone(),
                p.parent().unwrap_or(Path::new(".")).to_path_buf(),
            ));
        } else {
            return Err(PathError(format!(
                "template file or directory {} does not exist",
                p.display()
            )));
        }
        if files.len() > MAX_FILES {
            files.truncate(MAX_FILES);
            truncated = true;
            break;
        }
    }
    // Parsing (YAML and regex compilation) dominates; spread it over the cores.
    let threads = std::thread::available_parallelism()
        .map_or(2, |n| n.get())
        .min(8);
    let chunk = files.len().div_ceil(threads).max(1);
    let parsed: Vec<(PathBuf, parse::Parsed)> = std::thread::scope(|sc| {
        let handles: Vec<_> = files
            .chunks(chunk)
            .map(|c| {
                sc.spawn(move || {
                    c.iter()
                        .map(|(f, root)| {
                            // A template that trips a bug in the parser is an
                            // error, not its whole chunk.
                            let r = std::panic::catch_unwind(|| parse::parse_file(f, root))
                                .unwrap_or_else(|_| {
                                    Err(parse::Failure::invalid(
                                        None,
                                        "the parser failed on this template",
                                    ))
                                });
                            (f.clone(), r)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    });
    let mut out = Loaded {
        files: parsed.len(),
        truncated,
        ..Default::default()
    };
    let mut ids = HashSet::new();
    for (file, result) in parsed {
        match result {
            Ok(t) if !ids.insert(t.id.clone()) => out.errors.push(LoadError {
                file,
                line: None,
                id: Some(t.id),
                message: "duplicate id (an earlier template has it)".into(),
            }),
            Ok(t) => out.templates.push(t),
            Err(f) => f.push_into(file, &mut out),
        }
    }
    Ok(out)
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>, truncated: &mut bool) -> Result<(), PathError> {
    let rd = std::fs::read_dir(dir)
        .map_err(|e| PathError(format!("cannot read {}: {e}", dir.display())))?;
    let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if out.len() >= MAX_FILES {
            *truncated = true;
            return Ok(());
        }
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with('.') {
            continue;
        }
        // Symlinks are followed for files only: a directory link could loop.
        let meta = std::fs::symlink_metadata(&p);
        let is_link = meta.as_ref().is_ok_and(|m| m.file_type().is_symlink());
        if p.is_dir() && !is_link {
            walk(&p, out, truncated)?;
        } else if p.is_file() && (name.ends_with(".yaml") || name.ends_with(".yml")) {
            out.push(p);
        }
    }
    Ok(())
}

/// Which loaded templates to run. Empty lists mean "any".
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Filter {
    pub ids: Vec<String>,
    /// Any of these tags.
    pub tags: Vec<String>,
    pub exclude_tags: Vec<String>,
    /// Opt in to tags that are excluded by default ([`DEFAULT_EXCLUDED_TAGS`]).
    /// Tags named in `tags` are opted in too.
    pub include_tags: Vec<String>,
    /// Any of these severities.
    pub severities: Vec<Severity>,
    /// Any of these authors (case-insensitive).
    pub authors: Vec<String>,
}

impl Filter {
    /// The default exclusions that still apply (not opted in).
    pub fn default_exclusions(&self) -> Vec<&'static str> {
        DEFAULT_EXCLUDED_TAGS
            .iter()
            .copied()
            .filter(|d| {
                !self
                    .include_tags
                    .iter()
                    .chain(&self.tags)
                    .any(|t| t.eq_ignore_ascii_case(d))
            })
            .collect()
    }

    /// The default-excluded tags the person opted in to.
    pub fn opted_in(&self) -> Vec<&'static str> {
        let left = self.default_exclusions();
        DEFAULT_EXCLUDED_TAGS
            .iter()
            .copied()
            .filter(|d| !left.contains(d))
            .collect()
    }

    /// `Ok` to run it, or why it is filtered out.
    pub fn check(&self, t: &Template) -> Result<(), String> {
        let eq = |a: &String, b: &str| a.eq_ignore_ascii_case(b);
        if !self.ids.is_empty() && !self.ids.iter().any(|i| i == &t.id) {
            return Err("id not selected".into());
        }
        if !self.tags.is_empty() && !self.tags.iter().any(|x| t.has_tag(x)) {
            return Err("tags not selected".into());
        }
        if let Some(x) = self.exclude_tags.iter().find(|x| t.has_tag(x)) {
            return Err(format!("tag `{x}` excluded"));
        }
        if let Some(x) = self.default_exclusions().into_iter().find(|x| t.has_tag(x)) {
            return Err(format!(
                "tag `{x}` excluded by default (opt in with include_tags)"
            ));
        }
        if !self.severities.is_empty() && !self.severities.contains(&t.severity) {
            return Err("severity not selected".into());
        }
        if !self.authors.is_empty()
            && !self
                .authors
                .iter()
                .any(|a| t.authors.iter().any(|b| eq(b, a)))
        {
            return Err("author not selected".into());
        }
        Ok(())
    }

    pub fn keep(&self, t: &Template) -> bool {
        self.check(t).is_ok()
    }
}

/// Splits comma-separated values (`--tags a,b --tags c`), trimmed, empty ones dropped.
pub fn split_list<S: AsRef<str>>(values: &[S]) -> Vec<String> {
    values
        .iter()
        .flat_map(|v| v.as_ref().split(','))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}
