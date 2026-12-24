//! Advisories and the lookup by package.

use std::collections::{BTreeSet, HashMap};

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

use crate::cvss::Vector;
use crate::range::{MAX_EVENTS, listed};
use crate::{Ecosystem, Observed, Package, Range, Verdict};

/// Most advisories one database holds.
pub const MAX_ADVISORIES: usize = 200_000;

const MAX_AFFECTED: usize = 2_000;
const MAX_RANGES: usize = 200;
const MAX_VERSIONS: usize = 20_000;
const MAX_IDS: usize = 64;
const MAX_TEXT: usize = 1_000;

/// One record of a vulnerability. Unknown fields are left out, so later
/// ones can be added.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Advisory {
    /// The record's own id: `GHSA-...`, `PYSEC-...`, `BIT-apache-...`.
    pub id: String,
    /// Other ids of the same vulnerability, its CVE among them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    pub title: String,
    pub affected: Vec<Affected>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cwe: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scores: Vec<SourcedScore>,
    /// The day it was listed as exploited in the wild (`2021-10-07`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exploited: Option<String>,
}

/// The affected versions of one package: in a range or in the list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Affected {
    pub package: Package,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<Range>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub versions: Vec<String>,
}

/// Who scored a vulnerability, in the order they are preferred in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScoreSource {
    /// The product's own maker.
    Vendor,
    GitHub,
    /// Whoever wrote the CVE record, when that is not the product's maker.
    Cna,
    Cisa,
    Nvd,
    /// The database the record came from, or a source not known here.
    #[serde(other)]
    Database,
}

/// A CVSS vector and who gave it. Only for showing and ordering: it never
/// sets a finding's severity before the vulnerability is confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourcedScore {
    pub source: ScoreSource,
    /// The whole vector, as given.
    pub vector: String,
}

impl Advisory {
    /// Refuses what is out of bounds. Vectors and versions that cannot be
    /// read are allowed: they are shown, or make an answer undecided.
    pub fn check(&self) -> Result<(), Error> {
        let bad = |why: &str| Err(Error::invalid(format!("advisory {:?}: {why}", self.id)));
        let id =
            |s: &String| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic());
        if !id(&self.id) || !self.aliases.iter().all(id) || self.aliases.len() > MAX_IDS {
            return bad("an id cannot be read");
        }
        if self.title.len() > MAX_TEXT || self.title.chars().any(char::is_control) {
            return bad("the title is too long or holds control characters");
        }
        if self.affected.len() > MAX_AFFECTED
            || self.cwe.len() > MAX_IDS
            || self.scores.len() > MAX_IDS
            || self.scores.iter().any(|s| s.vector.len() > MAX_TEXT)
            || self.exploited.as_ref().is_some_and(|d| d.len() > 32)
        {
            return bad("it is too large");
        }
        for a in &self.affected {
            if a.ranges.len() > MAX_RANGES
                || a.versions.len() > MAX_VERSIONS
                || a.ranges.iter().any(|r| r.events.len() > MAX_EVENTS)
            {
                return bad("it names too many versions");
            }
        }
        Ok(())
    }

    /// The CVE id, when it has one, else its own.
    pub fn best_id(&self) -> &str {
        best_id(self.ids())
    }

    fn ids(&self) -> impl Iterator<Item = &str> + Clone {
        std::iter::once(&self.id)
            .chain(&self.aliases)
            .map(String::as_str)
    }
}

impl Affected {
    fn verdict(&self, seen: &Observed) -> Verdict {
        let mut answer = Verdict::NotAffected;
        for r in &self.ranges {
            answer = answer.or(r.verdict(seen));
        }
        if !self.versions.is_empty() {
            answer = answer.or(listed(&self.versions, seen));
        }
        answer
    }
}

fn best_id<'a>(ids: impl Iterator<Item = &'a str> + Clone) -> &'a str {
    ids.clone()
        .filter(|i| i.starts_with("CVE-"))
        .min()
        .or_else(|| ids.min())
        .unwrap_or_default()
}

/// A record by its place, and its answer for one version.
type Record = (usize, Verdict);

/// Advisories with an index by package.
#[derive(Debug, Default)]
pub struct Database {
    advisories: Vec<Advisory>,
    /// Package name to advisory and entry of `affected`.
    index: HashMap<Ecosystem, HashMap<String, Vec<(usize, usize)>>>,
}

/// What is known about one vulnerability and the version seen. Several
/// records of one vulnerability (GitHub's and PyPI's own) are one match.
#[derive(Debug, Clone)]
pub struct Match<'a> {
    /// The CVE when there is one.
    pub id: &'a str,
    /// Every id of it, sorted.
    pub ids: Vec<&'a str>,
    pub verdict: Verdict,
    /// Whether another record of it says this version is not affected.
    pub disputed: bool,
    pub advisories: Vec<&'a Advisory>,
}

impl Database {
    pub fn new(advisories: Vec<Advisory>) -> Result<Database, Error> {
        if advisories.len() > MAX_ADVISORIES {
            return Err(Error::invalid(format!(
                "{} advisories; at most {MAX_ADVISORIES}",
                advisories.len()
            )));
        }
        let mut index: HashMap<Ecosystem, HashMap<String, Vec<(usize, usize)>>> = HashMap::new();
        for (i, a) in advisories.iter().enumerate() {
            a.check()?;
            for (j, p) in a.affected.iter().enumerate() {
                index
                    .entry(p.package.ecosystem())
                    .or_default()
                    .entry(p.package.name().to_owned())
                    .or_default()
                    .push((i, j));
            }
        }
        Ok(Database { advisories, index })
    }

    pub(crate) fn into_advisories(self) -> Vec<Advisory> {
        self.advisories
    }

    pub fn len(&self) -> usize {
        self.advisories.len()
    }

    pub fn is_empty(&self) -> bool {
        self.advisories.is_empty()
    }

    /// The vulnerabilities that do or may affect the version seen, and those
    /// the rules cannot decide; exploited ones first, then by score. The
    /// ones it is not affected by are left out.
    pub fn lookup(&self, package: &Package, seen: &Observed) -> Vec<Match<'_>> {
        let rows = self
            .index
            .get(&package.ecosystem())
            .and_then(|m| m.get(package.name()))
            .map_or(&[][..], Vec::as_slice);
        // One answer per record, which can name a package more than once.
        let mut records: Vec<Record> = Vec::new();
        for &(i, j) in rows {
            let a = &self.advisories[i].affected[j];
            let v = if seen.ecosystem() == package.ecosystem() {
                a.verdict(seen)
            } else {
                Verdict::Undecided {
                    reason: format!("{} is not a {} version", seen.text(), package.ecosystem()),
                }
            };
            match records.last_mut() {
                Some((last, verdict)) if *last == i => *verdict = verdict.clone().or(v),
                _ => records.push((i, v)),
            }
        }

        // Records that share an id are one vulnerability.
        let mut groups: Vec<(BTreeSet<&str>, Vec<Record>)> = Vec::new();
        for (i, v) in records {
            let mut ids: BTreeSet<&str> = self.advisories[i].ids().collect();
            let mut members = vec![(i, v)];
            groups.retain_mut(|(other, m)| {
                let same = !other.is_disjoint(&ids);
                if same {
                    ids.append(other);
                    members.append(m);
                }
                !same
            });
            groups.push((ids, members));
        }

        let mut out: Vec<Match<'_>> = groups
            .into_iter()
            .filter_map(|(ids, mut members)| {
                members.sort_by_key(|m| m.0);
                let clears = members.iter().any(|(_, v)| *v == Verdict::NotAffected);
                let advisories = members.iter().map(|(i, _)| &self.advisories[*i]).collect();
                let verdict = members
                    .into_iter()
                    .fold(Verdict::NotAffected, |a, (_, v)| a.or(v));
                (verdict != Verdict::NotAffected).then(|| Match {
                    id: best_id(ids.iter().copied()),
                    ids: ids.into_iter().collect(),
                    disputed: clears && verdict.is_match(),
                    verdict,
                    advisories,
                })
            })
            .collect();
        out.sort_by_cached_key(|m| {
            (
                !m.verdict.is_match(),
                m.exploited().is_none(),
                std::cmp::Reverse(m.score().map(|(_, v)| v.tenths())),
                m.id,
            )
        });
        out
    }
}

impl<'a> Match<'a> {
    /// The score to show: from the most preferred source that has one, its
    /// newest CVSS version.
    pub fn score(&self) -> Option<(&'a SourcedScore, Vector)> {
        self.advisories
            .iter()
            .flat_map(|a| &a.scores)
            .filter_map(|s| Some((s, Vector::parse(&s.vector)?)))
            .min_by_key(|(s, v)| (s.source, std::cmp::Reverse(v.version())))
    }

    pub fn cwe(&self) -> Vec<u32> {
        let all: BTreeSet<u32> = self
            .advisories
            .iter()
            .flat_map(|a| &a.cwe)
            .copied()
            .collect();
        all.into_iter().collect()
    }

    /// The day it was listed as exploited in the wild.
    pub fn exploited(&self) -> Option<&'a str> {
        self.advisories
            .iter()
            .filter_map(|a| a.exploited.as_deref())
            .min()
    }
}
