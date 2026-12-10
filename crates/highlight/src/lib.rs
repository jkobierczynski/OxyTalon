//! The Highlighter & Extractor: a project's regex rules run over every
//! recorded flow. A rule that matches can colour the flow in History and
//! keeps the values it matched, so they can be listed per flow, per host or
//! across the project (in the spirit of Burp's HaE extension).
//!
//! This crate is pure: rule types and their checks ([`Rule`],
//! [`compile`]), matching one exchange ([`Compiled::run`]) and the default
//! rule set ([`defaults`]). The engine runs it on the passive worker and
//! stores the results; it never sends anything.

use std::collections::BTreeSet;

use oxytalon_model::Error;
use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

mod defaults;
#[cfg(test)]
mod tests;

pub use defaults::defaults;

/// Highlight colours a rule may set, strongest first: when several rules
/// match one flow, the first of these among them wins. The same names as
/// the manual highlights of History.
pub const COLORS: [&str; 9] = [
    "red", "orange", "yellow", "green", "cyan", "blue", "pink", "magenta", "gray",
];

/// Most rules a project keeps.
pub const MAX_RULES: usize = 500;
/// Longest regex source, in bytes.
pub const MAX_REGEX: usize = 4096;
/// Longest rule id, name or group.
pub const MAX_NAME: usize = 100;
/// Most distinct values kept per flow (all rules together).
pub const MAX_VALUES: usize = 200;
/// Longest value kept, in bytes; longer ones are cut at a character
/// boundary.
pub const MAX_VALUE: usize = 512;
/// Matches looked at per rule and part, so a rule matching everywhere
/// stays cheap.
pub const MAX_MATCHES: usize = 1000;
/// Compiled size limit of one regex: a pattern past it is refused when the
/// rules are saved, never at match time.
const REGEX_SIZE: usize = 1 << 20;

/// Which part of the exchange a rule reads. Bodies are decoded (the
/// content and transfer codings undone).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Part {
    /// Every part.
    #[default]
    #[serde(rename = "any")]
    Any,
    /// Both heads (request line, status line and headers).
    #[serde(rename = "head")]
    Head,
    /// Both bodies.
    #[serde(rename = "body")]
    Body,
    #[serde(rename = "request")]
    Request,
    #[serde(rename = "request.head")]
    RequestHead,
    #[serde(rename = "request.body")]
    RequestBody,
    #[serde(rename = "response")]
    Response,
    #[serde(rename = "response.head")]
    ResponseHead,
    #[serde(rename = "response.body")]
    ResponseBody,
}

impl Part {
    pub const ALL: [Part; 9] = [
        Part::Any,
        Part::Head,
        Part::Body,
        Part::Request,
        Part::RequestHead,
        Part::RequestBody,
        Part::Response,
        Part::ResponseHead,
        Part::ResponseBody,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Part::Any => "any",
            Part::Head => "head",
            Part::Body => "body",
            Part::Request => "request",
            Part::RequestHead => "request.head",
            Part::RequestBody => "request.body",
            Part::Response => "response",
            Part::ResponseHead => "response.head",
            Part::ResponseBody => "response.body",
        }
    }

    pub fn parse(s: &str) -> Result<Part, Error> {
        let s = s.trim().to_ascii_lowercase();
        Part::ALL
            .into_iter()
            .find(|p| p.as_str() == s)
            .ok_or_else(|| {
                Error::invalid(format!(
                    "unknown part {s:?}; one of {}",
                    Part::ALL.map(Part::as_str).join(", ")
                ))
            })
    }

    /// The concrete sections this part covers.
    fn sections(self) -> &'static [Section] {
        use Section::*;
        match self {
            Part::Any => &[RequestHead, RequestBody, ResponseHead, ResponseBody],
            Part::Head => &[RequestHead, ResponseHead],
            Part::Body => &[RequestBody, ResponseBody],
            Part::Request => &[RequestHead, RequestBody],
            Part::RequestHead => &[RequestHead],
            Part::RequestBody => &[RequestBody],
            Part::Response => &[ResponseHead, ResponseBody],
            Part::ResponseHead => &[ResponseHead],
            Part::ResponseBody => &[ResponseBody],
        }
    }
}

/// Where a value was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    RequestHead,
    RequestBody,
    ResponseHead,
    ResponseBody,
}

impl Section {
    fn part(self) -> Part {
        match self {
            Section::RequestHead => Part::RequestHead,
            Section::RequestBody => Part::RequestBody,
            Section::ResponseHead => Part::ResponseHead,
            Section::ResponseBody => Part::ResponseBody,
        }
    }
}

fn yes() -> bool {
    true
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// One rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Stable short name: lower-case letters, digits and `-`. Stored with
    /// every value it finds and used in the query language (`extract~jwt`).
    pub id: String,
    /// Shown in lists; the id when empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// A free grouping (`Sensitive`, `Fingerprint`, `Endpoint`...).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
    #[serde(default)]
    pub part: Part,
    /// A Rust regex over bytes. `(?i)` folds case; `(?-u)` makes `\w`,
    /// `\b` and `.` work on bytes (faster on large bodies).
    pub regex: String,
    /// The capture group kept as the value; 0 is the whole match.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub capture: u32,
    /// The highlight a match sets (one of [`COLORS`]); none extracts only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// A flow query limiting the flows the rule runs on (`host~"api."`).
    /// The engine parses and evaluates it; this crate only keeps it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<String>,
    /// Also raise an informational finding (source `highlight`, check
    /// `highlight/<id>`) on each host and path where it matches.
    #[serde(default, skip_serializing_if = "is_false")]
    pub finding: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
}

impl Rule {
    /// The name to show: `name`, else the id.
    pub fn label(&self) -> &str {
        if self.name.is_empty() {
            &self.id
        } else {
            &self.name
        }
    }
}

/// A colour name as rules store it (lower case), or an error naming the
/// choices.
pub fn color(c: &str) -> Result<&'static str, Error> {
    let c = c.trim().to_ascii_lowercase();
    let c = if c == "grey" { "gray".to_string() } else { c };
    COLORS.into_iter().find(|k| *k == c).ok_or_else(|| {
        Error::invalid(format!(
            "unknown colour {c:?}; one of {}",
            COLORS.join(", ")
        ))
    })
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_NAME
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with('-')
}

/// Normalise and check a rule set: ids unique and well formed, names and
/// groups bounded, colours known (lower-cased), regexes compiling within
/// the size limit, capture groups present. The message names the rule.
pub fn check(rules: &mut [Rule]) -> Result<(), Error> {
    if rules.len() > MAX_RULES {
        return Err(Error::invalid(format!("at most {MAX_RULES} rules")));
    }
    let mut ids = BTreeSet::new();
    for r in rules.iter_mut() {
        r.id = r.id.trim().to_string();
        r.name = r.name.trim().to_string();
        r.group = r.group.trim().to_string();
        let id = r.id.clone();
        let bad = |m: String| Error::invalid(format!("rule {id:?}: {m}"));
        if !valid_id(&r.id) {
            return Err(bad(format!(
                "an id is 1 to {MAX_NAME} lower-case letters, digits and '-', not starting with '-'"
            )));
        }
        if !ids.insert(r.id.clone()) {
            return Err(bad("the id is used twice".into()));
        }
        if r.name.len() > MAX_NAME || r.group.len() > MAX_NAME {
            return Err(bad(format!("name and group are at most {MAX_NAME} bytes")));
        }
        if r.name.chars().any(char::is_control) || r.group.chars().any(char::is_control) {
            return Err(bad("name and group are one line of text".into()));
        }
        r.color = match r.color.as_deref().map(str::trim) {
            None | Some("") | Some("none") => None,
            Some(c) => Some(color(c).map_err(|e| bad(e.message))?.to_string()),
        };
        r.when = r
            .when
            .take()
            .map(|w| w.trim().to_string())
            .filter(|w| !w.is_empty());
        let re = compile_regex(&r.regex).map_err(|e| bad(e.message))?;
        if r.capture as usize >= re.captures_len() {
            return Err(bad(format!(
                "capture group {} does not exist; the regex has {}",
                r.capture,
                re.captures_len() - 1
            )));
        }
    }
    Ok(())
}

fn compile_regex(src: &str) -> Result<Regex, Error> {
    if src.is_empty() {
        return Err(Error::invalid("the regex is empty"));
    }
    if src.len() > MAX_REGEX {
        return Err(Error::invalid(format!(
            "the regex is longer than {MAX_REGEX} bytes"
        )));
    }
    let re = RegexBuilder::new(src)
        .size_limit(REGEX_SIZE)
        .dfa_size_limit(REGEX_SIZE)
        .build()
        .map_err(|e| Error::invalid(format!("bad regex: {e}")))?;
    if re.is_match(b"") {
        return Err(Error::invalid(
            "the regex matches an empty string, so it would match every flow",
        ));
    }
    Ok(re)
}

/// One compiled rule.
#[derive(Debug, Clone)]
struct Live {
    id: String,
    re: Regex,
    capture: usize,
    part: Part,
    color: Option<&'static str>,
}

/// The enabled rules of a set, ready to run.
#[derive(Debug, Clone, Default)]
pub struct Compiled {
    rules: Vec<Live>,
}

/// Check `rules` (see [`check`]) and compile the enabled ones. Index `i`
/// of [`Compiled::ids`] is the `i`-th enabled rule.
pub fn compile(rules: &[Rule]) -> Result<Compiled, Error> {
    let mut rules = rules.to_vec();
    check(&mut rules)?;
    let mut live = Vec::new();
    for r in rules.into_iter().filter(|r| r.enabled) {
        live.push(Live {
            re: compile_regex(&r.regex)?,
            capture: r.capture as usize,
            part: r.part,
            color: match r.color.as_deref() {
                Some(c) => Some(color(c)?),
                None => None,
            },
            id: r.id,
        });
    }
    Ok(Compiled { rules: live })
}

/// The parts of one exchange, bodies decoded.
#[derive(Debug, Clone, Copy, Default)]
pub struct Exchange<'a> {
    pub request_head: &'a [u8],
    pub request_body: &'a [u8],
    pub response_head: &'a [u8],
    pub response_body: &'a [u8],
}

impl Exchange<'_> {
    fn section(&self, s: Section) -> &[u8] {
        match s {
            Section::RequestHead => self.request_head,
            Section::RequestBody => self.request_body,
            Section::ResponseHead => self.response_head,
            Section::ResponseBody => self.response_body,
        }
    }
}

/// A value a rule found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hit {
    pub rule: String,
    /// Where it was first seen: `request.head`, `request.body`,
    /// `response.head` or `response.body`.
    pub part: &'static str,
    pub value: String,
}

/// What the rules found in one exchange.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Matched {
    /// The strongest colour among the rules that matched.
    pub color: Option<&'static str>,
    /// Ids of the rules that matched, in rule order.
    pub rules: Vec<String>,
    /// Distinct values per rule, at most [`MAX_VALUES`] in all.
    pub hits: Vec<Hit>,
    /// Distinct values left out past [`MAX_VALUES`].
    pub dropped: usize,
}

impl Matched {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

impl Compiled {
    /// Ids of the enabled rules, in order.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.rules.iter().map(|r| r.id.as_str())
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Run the rules for which `applies(i)` holds on one exchange.
    pub fn run(&self, ex: &Exchange<'_>, applies: impl Fn(usize) -> bool) -> Matched {
        let mut out = Matched::default();
        let mut seen: BTreeSet<(usize, String)> = BTreeSet::new();
        for (i, r) in self.rules.iter().enumerate() {
            if !applies(i) {
                continue;
            }
            let mut matched = false;
            for &s in r.part.sections() {
                let hay = ex.section(s);
                if hay.is_empty() {
                    continue;
                }
                for caps in r.re.captures_iter(hay).take(MAX_MATCHES) {
                    let Some(m) = caps.get(r.capture) else {
                        continue;
                    };
                    let value = value_of(m.as_bytes());
                    if value.is_empty() {
                        continue;
                    }
                    matched = true;
                    if !seen.insert((i, value.clone())) {
                        continue;
                    }
                    if out.hits.len() >= MAX_VALUES {
                        out.dropped += 1;
                        continue;
                    }
                    out.hits.push(Hit {
                        rule: r.id.clone(),
                        part: s.part().as_str(),
                        value,
                    });
                }
            }
            if matched {
                out.rules.push(r.id.clone());
                if let Some(c) = r.color {
                    out.color = Some(match out.color {
                        Some(o) if rank(o) <= rank(c) => o,
                        _ => c,
                    });
                }
            }
        }
        out
    }
}

fn rank(c: &str) -> usize {
    COLORS.iter().position(|k| *k == c).unwrap_or(COLORS.len())
}

/// A matched value as text: lossy UTF-8, surrounding white space trimmed,
/// cut to [`MAX_VALUE`] bytes at a character boundary.
fn value_of(b: &[u8]) -> String {
    let s = String::from_utf8_lossy(b);
    let s = s.trim();
    if s.len() <= MAX_VALUE {
        return s.to_string();
    }
    let mut end = MAX_VALUE;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}
