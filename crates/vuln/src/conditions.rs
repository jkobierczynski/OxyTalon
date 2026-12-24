//! What a CVE needs besides the version, and whether it was seen. No I/O.
//!
//! The rules are data (`data/conditions.json`, or a feed's), written by
//! hand from the vendors' advisories. A **fact** is something a response
//! shows about the server that sent it. A **condition** names the CVEs of
//! one package and their **needs**; a need lists the facts, or the packages
//! found on the same host and port, that show it (`seen`) or show the
//! opposite (`ruled_out`). Most CVEs have no rule and stay unknown.
//!
//! ```json
//! {"format": 1,
//!  "facts": [{"id": "apache-http2", "title": "Apache itself answered over HTTP/2",
//!             "any": [{"protocol": "^HTTP/2$", "header:server": "^Apache"}]}],
//!  "conditions": [{"package": "pkg:bitnami/apache", "ids": ["CVE-2023-43622"],
//!                  "needs": [{"what": "HTTP/2 is enabled", "seen": ["apache-http2"]}],
//!                  "note": "what else matters and traffic cannot show"}]}
//! ```
//!
//! - One entry of `any` is enough; every place in that entry must match. Places
//!   are `header:NAME`, `protocol` (`HTTP/1` or `HTTP/2`) and `page` (a body
//!   answered with 200).
//! - **A fact has to be about the server it is used for.** HTTP/2 seen on a host
//!   may be a proxy's in front of it, so a fact names both in one entry. What
//!   traffic cannot tell apart is a need without `seen`, which stays unknown.
//! - A need whose `seen` and `ruled_out` were both found is unknown.
//! - Stored facts keep their id: a fact that comes to mean something else gets
//!   a new one.
//!
//! One rule that cannot be read refuses the whole file.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::Package;
use crate::fingerprint::Page;
use crate::state::Conditions;

const SHIPPED: &str = include_str!("../data/conditions.json");
const FORMAT: u32 = 1;
const MAX_FILE: usize = 4 << 20;
const MAX_FACTS: usize = 500;
const MAX_RULES: usize = 20_000;
/// Facts, ids or needs in one entry.
const MAX_IN_RULE: usize = 200;
const MAX_TEXT: usize = 400;
const MAX_PATTERN: usize = 1000;
const MAX_COMPILED: usize = 1 << 20;
const MAX_EVIDENCE: usize = 120;
/// Of a body; a status page or phpinfo() shows what it is long before.
const MAX_BODY: usize = 1 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileDoc {
    format: u32,
    facts: Vec<FactDoc>,
    conditions: Vec<RuleDoc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FactDoc {
    id: String,
    title: String,
    any: Vec<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleDoc {
    package: Package,
    ids: Vec<String>,
    needs: Vec<NeedDoc>,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NeedDoc {
    what: String,
    #[serde(default)]
    seen: Vec<String>,
    #[serde(default)]
    ruled_out: Vec<String>,
}

enum Place {
    /// Lower case.
    Header(String),
    Protocol,
    Page,
}

struct Fact {
    id: String,
    title: String,
    any: Vec<Vec<(Place, Regex)>>,
}

/// What shows a need, or the opposite.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Sign {
    Fact(String),
    Package(Package),
}

struct Need {
    what: String,
    seen: Vec<Sign>,
    ruled_out: Vec<Sign>,
}

struct Rule {
    needs: Vec<Need>,
    note: String,
}

/// A fact that a response showed, with the text that showed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    pub fact: String,
    pub evidence: String,
}

/// Where something about a host was seen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sighting {
    pub flow: i64,
    /// The text that showed it; may be empty.
    pub evidence: String,
}

/// What is known of one host and port.
#[derive(Debug, Default)]
pub struct Host {
    /// By fact id.
    pub facts: HashMap<String, Sighting>,
    pub packages: HashMap<Package, Sighting>,
}

impl Host {
    fn seen(&self, sign: &Sign) -> Option<&Sighting> {
        match sign {
            Sign::Fact(id) => self.facts.get(id),
            Sign::Package(p) => self.packages.get(p),
        }
    }
}

/// The needs of a CVE, answered for a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    /// Seen when every need is, not seen when one is ruled out.
    pub conditions: Conditions,
    pub needs: Vec<NeedAnswer>,
    /// What else matters and traffic cannot show.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeedAnswer {
    pub what: String,
    pub answer: Conditions,
    /// The facts and packages that decided it, for people.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub because: Vec<String>,
    /// The flows they were seen in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<i64>,
}

pub struct ConditionRules {
    facts: Vec<Fact>,
    by_id: HashMap<(Package, String), usize>,
    rules: Vec<Rule>,
    packages: HashSet<Package>,
}

impl std::fmt::Debug for ConditionRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConditionRules")
            .field("facts", &self.facts.len())
            .field("rules", &self.rules.len())
            .finish()
    }
}

/// The rules that ship with OxyTalon.
pub fn shipped() -> &'static ConditionRules {
    static RULES: OnceLock<ConditionRules> = OnceLock::new();
    RULES.get_or_init(|| {
        ConditionRules::parse(SHIPPED).expect("the condition rules in the program are tested")
    })
}

fn short(what: &str, text: &str) -> Result<(), String> {
    if text.trim().is_empty() || text.len() > MAX_TEXT || text.chars().any(char::is_control) {
        return Err(format!("{what} must be one line of 1 to {MAX_TEXT} bytes"));
    }
    Ok(())
}

impl ConditionRules {
    pub fn parse(text: &str) -> Result<ConditionRules, String> {
        if text.len() > MAX_FILE {
            return Err(format!("larger than {MAX_FILE} bytes"));
        }
        let file: FileDoc = serde_json::from_str(text).map_err(|e| e.to_string())?;
        if file.format != FORMAT {
            return Err(format!(
                "condition format {}, this OxyTalon reads {FORMAT}",
                file.format
            ));
        }
        if file.facts.len() > MAX_FACTS || file.conditions.len() > MAX_RULES {
            return Err(format!("more than {MAX_FACTS} facts or {MAX_RULES} rules"));
        }
        let mut out = ConditionRules {
            facts: Vec::with_capacity(file.facts.len()),
            by_id: HashMap::new(),
            rules: Vec::with_capacity(file.conditions.len()),
            packages: HashSet::new(),
        };
        for f in file.facts {
            let id = f.id.clone();
            out.add_fact(f).map_err(|e| format!("fact {id:?}: {e}"))?;
        }
        for r in file.conditions {
            let name = format!("{} {}", r.package, r.ids.first().map_or("", String::as_str));
            out.add_rule(r)
                .map_err(|e| format!("condition {name}: {e}"))?;
        }
        Ok(out)
    }

    fn add_fact(&mut self, f: FactDoc) -> Result<(), String> {
        let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        if f.id.is_empty() || f.id.len() > 40 || !f.id.bytes().all(plain) {
            return Err("an id is 1 to 40 of a-z, 0-9 and -".into());
        }
        if self.facts.iter().any(|x| x.id == f.id) {
            return Err("named twice".into());
        }
        short("the title", &f.title)?;
        if f.any.is_empty() || f.any.len() > MAX_IN_RULE {
            return Err(format!("1 to {MAX_IN_RULE} entries in any"));
        }
        let mut any = Vec::with_capacity(f.any.len());
        for entry in f.any {
            if entry.is_empty() {
                return Err("an entry without a place".into());
            }
            let mut all = Vec::with_capacity(entry.len());
            for (place, pattern) in entry {
                let place = match place.as_str() {
                    "protocol" => Place::Protocol,
                    "page" => Place::Page,
                    other => match other.strip_prefix("header:") {
                        Some(n) if !n.is_empty() && n.bytes().all(plain) => {
                            Place::Header(n.to_owned())
                        }
                        _ => return Err(format!("no such place: {other:?}")),
                    },
                };
                if pattern.len() > MAX_PATTERN {
                    return Err(format!("a pattern over {MAX_PATTERN} bytes"));
                }
                let re = regex::RegexBuilder::new(&pattern)
                    .size_limit(MAX_COMPILED)
                    .build()
                    .map_err(|e| e.to_string())?;
                if re.is_match("") {
                    return Err(format!("{pattern:?} matches an empty text"));
                }
                all.push((place, re));
            }
            any.push(all);
        }
        self.facts.push(Fact {
            id: f.id,
            title: f.title,
            any,
        });
        Ok(())
    }

    fn add_rule(&mut self, r: RuleDoc) -> Result<(), String> {
        if r.ids.is_empty() || r.ids.len() > MAX_IN_RULE {
            return Err(format!("1 to {MAX_IN_RULE} ids"));
        }
        if r.needs.is_empty() || r.needs.len() > MAX_IN_RULE {
            return Err(format!("1 to {MAX_IN_RULE} needs"));
        }
        if !r.note.is_empty() {
            short("the note", &r.note)?;
        }
        let mut needs = Vec::with_capacity(r.needs.len());
        for n in r.needs {
            short("a need", &n.what)?;
            needs.push(Need {
                seen: self.signs(n.seen, &r.package)?,
                ruled_out: self.signs(n.ruled_out, &r.package)?,
                what: n.what,
            });
        }
        for id in r.ids {
            if id.is_empty() || id.len() > 128 || !id.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(format!("the id {id:?} cannot be read"));
            }
            let key = (r.package.clone(), id);
            if self.by_id.contains_key(&key) {
                return Err(format!("{} has two rules", key.1));
            }
            self.by_id.insert(key, self.rules.len());
        }
        self.rules.push(Rule {
            needs,
            note: r.note,
        });
        Ok(())
    }

    fn signs(&mut self, names: Vec<String>, own: &Package) -> Result<Vec<Sign>, String> {
        names
            .into_iter()
            .map(|n| {
                if n.starts_with("pkg:") {
                    let p = Package::try_from(n).map_err(|e| e.to_string())?;
                    // The package itself is always there: its version would be
                    // enough again.
                    if p == *own {
                        return Err(format!("{p} cannot be a condition of its own"));
                    }
                    self.packages.insert(p.clone());
                    return Ok(Sign::Package(p));
                }
                if self.facts.iter().any(|f| f.id == n) {
                    return Ok(Sign::Fact(n));
                }
                Err(format!("no such fact: {n:?}"))
            })
            .collect()
    }

    /// Whether finding this package can answer a need of another one.
    pub fn asks_for(&self, package: &Package) -> bool {
        self.packages.contains(package)
    }

    /// The CVEs with a rule, by package.
    pub fn ids(&self) -> impl Iterator<Item = (&Package, &str)> {
        self.by_id.keys().map(|(p, id)| (p, id.as_str()))
    }

    /// The facts a response shows. `http2`: the server answered over HTTP/2.
    pub fn observe(&self, page: &Page<'_>, http2: bool) -> Vec<Shown> {
        let body = (page.status == 200)
            .then(|| String::from_utf8_lossy(&page.body[..page.body.len().min(MAX_BODY)]));
        let protocol = if http2 { "HTTP/2" } else { "HTTP/1" };
        let read = |place: &Place, re: &Regex| -> Option<String> {
            let found = match place {
                Place::Protocol => re.find(protocol)?.as_str(),
                Place::Page => re.find(body.as_deref()?)?.as_str(),
                Place::Header(name) => page
                    .headers
                    .iter()
                    .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                    .find_map(|(_, v)| re.find(v))?
                    .as_str(),
            };
            let line: String = found
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(MAX_EVIDENCE)
                .collect();
            Some(match place {
                Place::Header(name) => format!("{name}: {line}"),
                _ => line,
            })
        };
        let entry = |all: &Vec<(Place, Regex)>| -> Option<String> {
            let texts: Option<Vec<String>> = all.iter().map(|(p, re)| read(p, re)).collect();
            Some(texts?.join(", "))
        };
        self.facts
            .iter()
            .filter_map(|f| {
                Some(Shown {
                    evidence: f.any.iter().find_map(entry)?,
                    fact: f.id.clone(),
                })
            })
            .collect()
    }

    /// The needs of a vulnerability known by these ids, answered for a host;
    /// `None` when nobody wrote down what it needs.
    pub fn answer<'a>(
        &self,
        package: &Package,
        ids: impl IntoIterator<Item = &'a str>,
        host: &Host,
    ) -> Option<Answer> {
        // Records merged into one may bring several rules: all of them count.
        let rules: BTreeSet<usize> = ids
            .into_iter()
            .filter_map(|id| self.by_id.get(&(package.clone(), id.to_owned())))
            .copied()
            .collect();
        if rules.is_empty() {
            return None;
        }
        let rules: Vec<&Rule> = rules.iter().map(|i| &self.rules[*i]).collect();
        let needs: Vec<NeedAnswer> = rules
            .iter()
            .flat_map(|r| &r.needs)
            .map(|n| self.need(n, host))
            .collect();
        let conditions = if needs.iter().any(|n| n.answer == Conditions::NotSeen) {
            Conditions::NotSeen
        } else if needs.iter().all(|n| n.answer == Conditions::Seen) {
            Conditions::Seen
        } else {
            Conditions::Unknown
        };
        let notes: Vec<&str> = rules
            .iter()
            .map(|r| r.note.as_str())
            .filter(|n| !n.is_empty())
            .collect();
        Some(Answer {
            conditions,
            needs,
            note: notes.join(" "),
        })
    }

    fn need(&self, need: &Need, host: &Host) -> NeedAnswer {
        let there = |signs: &[Sign]| -> Vec<(String, i64)> {
            let found = signs.iter().filter_map(|s| Some((s, host.seen(s)?)));
            found.map(|(s, at)| (self.name(s, at), at.flow)).collect()
        };
        let (seen, ruled_out) = (there(&need.seen), there(&need.ruled_out));
        let answer = match (seen.is_empty(), ruled_out.is_empty()) {
            (false, true) => Conditions::Seen,
            (true, false) => Conditions::NotSeen,
            _ => Conditions::Unknown,
        };
        let (because, mut flows): (Vec<_>, Vec<_>) = seen.into_iter().chain(ruled_out).unzip();
        flows.sort_unstable();
        flows.dedup();
        NeedAnswer {
            what: need.what.clone(),
            answer,
            because,
            flows,
        }
    }

    fn name(&self, sign: &Sign, at: &Sighting) -> String {
        let name = match sign {
            Sign::Fact(id) => {
                let fact = self.facts.iter().find(|f| f.id == *id);
                fact.map_or(id, |f| &f.title).clone()
            }
            Sign::Package(p) => format!("{} was found on this host and port", p.name()),
        };
        if at.evidence.is_empty() {
            name
        } else {
            format!("{name} ({})", at.evidence)
        }
    }
}

#[cfg(test)]
mod tests;
