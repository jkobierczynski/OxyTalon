//! Reading Retire.js's library database (`jsrepository.json`, Apache License 2.0): the patterns
//! that recognise a library by its URL, file name, content or SHA-1.
//!
//! Ported from ZAP RetireScanRule (retire, Apache License 2.0); adapted from brainproxy's port,
//! crates/core/src/scan/passive/rules/content/vulnerable_js.rs (Apache License 2.0); see NOTICE.
//! The passive check `vulnerable-js-library` (`oxytalon-scan`) reads the same compiled patterns.
//!
//! Patterns use the regex crate: the few that need look-around or a backreference are rewritten
//! (see [`rust_compatible`]), and one that still doesn't compile is kept in [`Repo::dropped`].
//! Beyond ZAP, Retire.js's `filecontentreplace` patterns are read too: they put a version
//! together from several groups (`major:1,minor:17,patch:3`).

use std::collections::BTreeMap;

use regex::Regex;
use serde::Deserialize;

#[derive(Deserialize)]
struct RawEntry {
    #[serde(default)]
    extractors: RawExtractors,
    #[serde(default)]
    vulnerabilities: Vec<Advisory>,
}

#[derive(Deserialize, Default)]
struct RawExtractors {
    #[serde(default)]
    uri: Vec<String>,
    #[serde(default)]
    filename: Vec<String>,
    #[serde(default)]
    filecontent: Vec<String>,
    /// `/pattern/replacement/`, the replacement being the version.
    #[serde(default)]
    filecontentreplace: Vec<String>,
    #[serde(default)]
    hashes: BTreeMap<String, String>,
}

/// One advisory, with the versions it is about.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Advisory {
    pub below: Option<String>,
    pub at_or_above: Option<String>,
    pub severity: Option<String>,
    #[serde(default)]
    pub identifiers: Identifiers,
    #[serde(default)]
    pub info: Vec<String>,
}

#[derive(Deserialize, Default)]
pub struct Identifiers {
    #[serde(default)]
    #[serde(rename = "CVE")]
    pub cve: Vec<String>,
}

/// A compiled pattern, and the groups that must have captured the same text (what a
/// backreference `(\2)` asked for, which the regex crate doesn't do).
pub struct Pattern {
    re: Regex,
    same: Vec<(usize, usize)>,
    /// How the groups make the version (`$1.$2`); group 1 when there is none.
    version: Option<String>,
}

impl Pattern {
    fn captures<'h>(&self, input: &'h str) -> Option<regex::Captures<'h>> {
        // The first match whose backreferenced groups agree.
        self.re.captures_iter(input).find(|c| {
            self.same
                .iter()
                .all(|&(a, b)| c.get(a).map(|m| m.as_str()) == c.get(b).map(|m| m.as_str()))
        })
    }

    /// The version found in `input`, and the text that showed it.
    pub fn version<'h>(&self, input: &'h str) -> Option<(String, &'h str)> {
        let c = self.captures(input)?;
        let version = match &self.version {
            None => c.get(1)?.as_str().to_owned(),
            Some(template) => {
                let mut out = String::new();
                c.expand(template, &mut out);
                out
            }
        };
        Some((version, c.get(0)?.as_str()))
    }

    pub fn is_match(&self, input: &str) -> bool {
        if self.same.is_empty() {
            self.re.is_match(input)
        } else {
            self.captures(input).is_some()
        }
    }
}

/// One entry of the database.
pub struct Library {
    pub name: String,
    pub uri: Vec<Pattern>,
    pub filename: Vec<Pattern>,
    pub content: Vec<Pattern>,
    pub hashes: BTreeMap<String, String>,
    pub vulns: Vec<Advisory>,
}

/// The database, compiled.
pub struct Repo {
    pub libs: Vec<Library>,
    /// Patterns of the "dont check" entry: such files aren't checked at all.
    pub skip: Vec<Pattern>,
    /// Patterns that couldn't be compiled even after [`rust_compatible`], as given.
    pub dropped: Vec<String>,
}

/// ZAP's VersionConverter: the `§§version§§` token becomes a lazy version pattern; a
/// pattern ending with it gets a trailing whitespace check.
fn fix_pattern(p: &str) -> String {
    const VERSION: &str = "[0-9][0-9a-z._\\-]+?";
    let mut p = p.replace("§§version§§", VERSION).replace("{}", "\\{\\}");
    if p.ends_with(&format!("{VERSION})")) {
        p.push_str("\\s");
    }
    p
}

/// The content ranges of a pattern's capturing groups, in group-number order.
fn capture_groups(p: &str) -> Vec<(usize, usize)> {
    let b = p.as_bytes();
    let (mut groups, mut open): (Vec<(usize, usize)>, Vec<Option<usize>>) =
        (Vec::new(), Vec::new());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'[' => {
                // A class: `]` right after `[` or `[^` is a literal.
                i += 1;
                if b.get(i) == Some(&b'^') {
                    i += 1;
                }
                if b.get(i) == Some(&b']') {
                    i += 1;
                }
                while i < b.len() && b[i] != b']' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'(' => {
                let rest = &p[i + 1..];
                let named = rest.starts_with("?P<")
                    || (rest.starts_with("?<")
                        && !rest.starts_with("?<=")
                        && !rest.starts_with("?<!"));
                if rest.starts_with('?') && !named {
                    open.push(None);
                } else {
                    let start = if named {
                        rest.find('>').map_or(i + 1, |g| i + 1 + g + 1)
                    } else {
                        i + 1
                    };
                    groups.push((start, start));
                    open.push(Some(groups.len() - 1));
                }
            }
            b')' => {
                if let Some(Some(g)) = open.pop() {
                    groups[g].1 = i;
                }
            }
            _ => {}
        }
        i += 1;
    }
    groups
}

/// The end of the group that opens at byte `at` (the index just past its `)`).
fn group_end(p: &str, at: usize) -> Option<usize> {
    let b = p.as_bytes();
    let (mut depth, mut i, mut class) = (0usize, at, false);
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'[' if !class => class = true,
            b']' if class => class = false,
            b'(' if !class => depth += 1,
            b')' if !class => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Retire.js's patterns are JavaScript regexes; a few use what the regex crate doesn't have.
/// A positive look-around is dropped (it only narrows a match the version check narrows
/// again), and a backreference, `\2` or `(\2)`, becomes a copy of group 2 with the two groups
/// checked for equal text after matching. Anything else is left as None.
fn rust_compatible(p: &str) -> Option<(String, Vec<(usize, usize)>)> {
    let mut p = grouped_backreferences(p)?;
    while let Some(at) = ["(?<=", "(?="].iter().filter_map(|l| p.find(l)).min() {
        let end = group_end(&p, at)?;
        p.replace_range(at..end, "");
    }
    let mut same = Vec::new();
    loop {
        let groups = capture_groups(&p);
        let Some((g, n)) = groups.iter().enumerate().find_map(|(g, &(s, e))| {
            let inner = p.get(s..e)?;
            let n: usize = inner.strip_prefix('\\')?.parse().ok()?;
            (1..=9).contains(&n).then_some((g, n))
        }) else {
            break;
        };
        let (s, e) = groups[g];
        let (rs, re) = *groups.get(n - 1)?;
        let source = p.get(rs..re)?.to_string();
        p.replace_range(s..e, &source);
        same.push((n, g + 1));
    }
    Some((p, same))
}

/// `\2` outside a group of its own becomes `(\2)`. None when a group follows one, since the
/// numbers of the groups after it would change.
fn grouped_backreferences(p: &str) -> Option<String> {
    let mut out = String::with_capacity(p.len());
    let mut last_group = 0;
    let mut first_wrapped = None;
    let mut chars = p.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some((_, next)) = chars.next() else {
            out.push(c);
            break;
        };
        let alone = !(p[..at].ends_with('(') && p[at + 2..].starts_with(')'));
        if ('1'..='9').contains(&next) && alone {
            first_wrapped.get_or_insert(at);
            out.push_str(&format!("(\\{next})"));
        } else {
            out.push(c);
            out.push(next);
        }
    }
    if let Some((start, _)) = capture_groups(p).last() {
        last_group = *start;
    }
    first_wrapped
        .is_none_or(|at| last_group <= at)
        .then_some(out)
}

fn compile_one(pattern: &str) -> Option<Pattern> {
    let fixed = fix_pattern(pattern);
    let (re, same) = match Regex::new(&fixed) {
        Ok(re) => (re, Vec::new()),
        Err(_) => {
            let (rewritten, same) = rust_compatible(&fixed)?;
            (Regex::new(&rewritten).ok()?, same)
        }
    };
    Some(Pattern {
        re,
        same,
        version: None,
    })
}

fn compile(patterns: &[String], dropped: &mut Vec<String>) -> Vec<Pattern> {
    let mut out = Vec::new();
    for p in patterns {
        match compile_one(p) {
            Some(pattern) => out.push(pattern),
            None => dropped.push(p.clone()),
        }
    }
    out
}

/// `/pattern/replacement/`. `$1.$2` is written `${1}.${2}` for the regex crate.
fn compile_replacing(p: &str) -> Option<Pattern> {
    let (pattern, replacement) = p.strip_prefix('/')?.strip_suffix('/')?.rsplit_once('/')?;
    let mut version = String::new();
    let mut chars = replacement.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('$', Some(n)) if n.is_ascii_digit() => {
                version.push_str(&format!("${{{n}}}"));
                chars.next();
            }
            ('$', _) => version.push_str("$$"),
            _ => version.push(c),
        }
    }
    Some(Pattern {
        version: Some(version),
        ..compile_one(pattern)?
    })
}

/// Reads the database.
pub fn parse(text: &str) -> Result<Repo, String> {
    let entries: BTreeMap<String, RawEntry> =
        serde_json::from_str(text).map_err(|e| format!("not a Retire.js repository: {e}"))?;
    let mut libs = Vec::new();
    let mut skip = Vec::new();
    let mut dropped = Vec::new();
    for (name, e) in entries {
        let x = e.extractors;
        if name == "dont check" {
            skip = compile(&[x.uri, x.filename, x.filecontent].concat(), &mut dropped);
            continue;
        }
        let mut content = compile(&x.filecontent, &mut dropped);
        for p in &x.filecontentreplace {
            match compile_replacing(p) {
                Some(pattern) => content.push(pattern),
                None => dropped.push(p.clone()),
            }
        }
        libs.push(Library {
            uri: compile(&x.uri, &mut dropped),
            filename: compile(&x.filename, &mut dropped),
            content,
            name,
            hashes: x
                .hashes
                .into_iter()
                .map(|(h, v)| (h.to_ascii_lowercase(), v))
                .collect(),
            vulns: e.vulnerabilities,
        });
    }
    if libs.is_empty() || skip.is_empty() {
        return Err(String::from("no libraries, or no \"dont check\" entry"));
    }
    Ok(Repo {
        libs,
        skip,
        dropped,
    })
}

/// A version worth checking: has separators (not a cache buster) and isn't all zeros.
pub fn good_candidate(v: &str) -> bool {
    let parts: Vec<&str> = v.split(['.', '_', '-']).collect();
    parts.len() > 1
        && parts
            .iter()
            .map(|p| p.parse::<u64>())
            .sum::<Result<u64, _>>()
            != Ok(0)
}
