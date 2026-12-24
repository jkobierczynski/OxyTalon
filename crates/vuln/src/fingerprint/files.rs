//! Files that list packages: lock files left in a web root, the manifest of
//! an installed package, and the source paths of a source map.
//!
//! What a lock file marks as a development dependency is left out: it is
//! not part of what runs.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;
use serde_json::Value;

use super::{Collected, Source};
use crate::state::Strength;
use crate::{Ecosystem, Package};

pub(super) fn read(path: &str, text: &str, out: &mut Collected) {
    let file = path.rsplit('/').next().unwrap_or("");
    match file {
        "package-lock.json" | "npm-shrinkwrap.json" => npm_lock(text, out),
        "yarn.lock" => yarn_lock(text, out),
        "composer.lock" => composer(text, out),
        "installed.json" if path.ends_with("/composer/installed.json") => composer(text, out),
        "package.json" if path.contains("/node_modules/") => manifest(text, out),
        _ if file.ends_with(".map") || text.starts_with("{\"version\":3") => source_map(text, out),
        _ => {}
    }
}

fn listed(ecosystem: Ecosystem, name: &str, version: &str, out: &mut Collected) {
    let version = version.trim();
    // `file:../x`, `git+ssh://...`, `workspace:*` are no versions.
    let good = version
        .trim_start_matches(['v', 'V'])
        .starts_with(|c: char| c.is_ascii_digit())
        && version.len() <= 100;
    if let (true, Ok(package)) = (good, Package::new(ecosystem, name)) {
        out.package(
            package,
            Some(version),
            Strength::Exact,
            Source::LockFile,
            &format!("{name} {version}"),
        );
    }
}

fn is_dev(v: &Value) -> bool {
    v["dev"] == true || v["devOptional"] == true
}

fn npm_lock(text: &str, out: &mut Collected) {
    let Ok(lock) = serde_json::from_str::<Value>(text) else {
        return;
    };
    // Versions 2 and 3 list every directory; version 1 nests.
    if let Some(packages) = lock["packages"].as_object() {
        for (path, p) in packages {
            let Some((_, name)) = path.rsplit_once("node_modules/") else {
                continue;
            };
            // `npm:` aliases are installed under another name.
            let name = p["name"].as_str().unwrap_or(name);
            if let (false, Some(version)) = (is_dev(p), p["version"].as_str()) {
                listed(Ecosystem::Npm, name, version, out);
            }
        }
    } else {
        nested(&lock["dependencies"], out);
    }
}

/// serde_json reads at most 128 levels, so this ends.
fn nested(dependencies: &Value, out: &mut Collected) {
    for (name, p) in dependencies.as_object().into_iter().flatten() {
        if let (false, Some(version)) = (is_dev(p), p["version"].as_str()) {
            match version.strip_prefix("npm:").and_then(|v| {
                let at = v.rfind('@').filter(|&i| i > 0)?;
                Some((&v[..at], &v[at + 1..]))
            }) {
                Some((name, version)) => listed(Ecosystem::Npm, name, version, out),
                None => listed(Ecosystem::Npm, name, version, out),
            }
        }
        nested(&p["dependencies"], out);
    }
}

/// Both forms: `version "1.2.3"` under `name@^1.0.0:`, and Berry's
/// `version: 1.2.3` under `"name@npm:^1.0.0":`. The file does not say which
/// are development dependencies.
fn yarn_lock(text: &str, out: &mut Collected) {
    let mut name = None;
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if !line.starts_with([' ', '\t']) {
            name = yarn_name(line);
            continue;
        }
        let version = line
            .trim()
            .strip_prefix("version")
            .filter(|r| r.starts_with([' ', ':']));
        if let (Some(v), Some(n)) = (version, name.take_if(|_| version.is_some())) {
            listed(
                Ecosystem::Npm,
                &n,
                v.trim_start_matches([' ', ':']).trim_matches('"'),
                out,
            );
        }
    }
}

fn yarn_name(line: &str) -> Option<String> {
    let first = line.trim_start_matches('"').split(['"', ',']).next()?;
    let at = first.get(1..)?.find('@')? + 1;
    let (name, spec) = (&first[..at], &first[at + 1..]);
    // Installed under another name: `old@npm:lodash@^3.0.0`.
    if let Some(real) = spec.strip_prefix("npm:")
        && let Some(i) = real.get(1..).and_then(|r| r.find('@'))
    {
        return Some(real[..=i].to_owned());
    }
    (!spec.starts_with("workspace:")).then(|| name.to_owned())
}

/// `composer.lock`, or `installed.json` (a list before Composer 2).
fn composer(text: &str, out: &mut Collected) {
    let Ok(lock) = serde_json::from_str::<Value>(text) else {
        return;
    };
    let dev: BTreeSet<&str> = lock["dev-package-names"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let packages = lock["packages"].as_array().or_else(|| lock.as_array());
    for p in packages.into_iter().flatten() {
        if let (Some(name), Some(version)) = (p["name"].as_str(), p["version"].as_str())
            && !dev.contains(name)
        {
            listed(Ecosystem::Packagist, name, version, out);
        }
    }
}

fn manifest(text: &str, out: &mut Collected) {
    if let Ok(m) = serde_json::from_str::<Value>(text)
        && let (Some(name), Some(version)) = (m["name"].as_str(), m["version"].as_str())
    {
        listed(Ecosystem::Npm, name, version, out);
    }
}

#[derive(Deserialize)]
struct SourceMap {
    version: u32,
    #[serde(default)]
    sources: Vec<Option<String>>,
    /// An index map holds others.
    #[serde(default)]
    sections: Vec<Section>,
}

#[derive(Deserialize)]
struct Section {
    map: Option<SourceMap>,
}

/// pnpm's and Yarn's directories carry the version, npm's do not.
static INSTALLED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:node_modules/\.pnpm/(?:(@[^/+@]+)\+)?([^/@]+)@([0-9][^/_(]*)",
        r"|\.yarn/(?:berry/)?cache/(?:(@[^/]+?)-)?([^/@]+?)-npm-([0-9][^/]*?)-[0-9a-f]{8,}[^/]*\.zip",
        r"|(?:node_modules|~)/((?:@[^/]+/)?[^/.@][^/]*)/)",
    ))
    .unwrap()
});

fn source_map(text: &str, out: &mut Collected) {
    // Some servers put this before JSON against script inclusion.
    let text = text.strip_prefix(")]}'").unwrap_or(text);
    let Ok(map) = serde_json::from_str::<SourceMap>(text) else {
        return;
    };
    if map.version != 3 {
        return;
    }
    let mut seen = BTreeSet::new();
    let nested = map.sections.iter().filter_map(|s| s.map.as_ref());
    let sources = map
        .sources
        .iter()
        .chain(nested.flat_map(|m| &m.sources))
        .flatten();
    for source in sources {
        // The innermost package is the one the file belongs to.
        let Some(c) = INSTALLED.captures_iter(source).last() else {
            continue;
        };
        let group = |i: usize| c.get(i).map(|m| m.as_str());
        let versioned = |scope, name, version| {
            let name = match group(scope) {
                Some(s) => format!("{s}/{}", group(name)?),
                None => group(name)?.to_owned(),
            };
            Some((name, group(version).map(str::to_owned)))
        };
        // The plain directory inside pnpm's comes last; its version stands
        // earlier in the path.
        let found = match versioned(1, 2, 3).or_else(|| versioned(4, 5, 6)) {
            Some(found) => Some(found),
            None => group(7).map(|name| {
                let version = INSTALLED.captures_iter(source).find_map(|c| {
                    let g = |i: usize| c.get(i).map_or("", |m| m.as_str());
                    [(1, 2, 3), (4, 5, 6)].iter().find_map(|&(s, n, v)| {
                        let full = match g(s) {
                            "" => g(n).to_owned(),
                            scope => format!("{scope}/{}", g(n)),
                        };
                        (full == name).then(|| g(v).to_owned())
                    })
                });
                (name.to_owned(), version)
            }),
        };
        let Some((name, version)) = found else {
            continue;
        };
        if !seen.insert((name.clone(), version.clone())) {
            continue;
        }
        if let Ok(package) = Package::new(Ecosystem::Npm, &name) {
            out.package(
                package,
                version.as_deref(),
                Strength::Medium,
                Source::SourceMap,
                source,
            );
        }
    }
}
