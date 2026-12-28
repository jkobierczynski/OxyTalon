//! Global search: one search over everything the project holds (traffic by
//! what it is found in, JavaScript, extracted values and secrets, findings,
//! comments, workflows, jobs and their results, the Organizer, Replay).
//!
//! **How it reads**: exactly, not through an index. Every document of the
//! kinds asked for is matched as bytes (text, regular expression or hex
//! pattern), small tables first and then the traffic, newest first. A call
//! stops after its time budget and returns a cursor, so a client shows
//! results as they come and nothing holds the store: the search has a
//! read-only connection of its own. The same thing seen again (a cookie in
//! every request, one page fetched ten times) is one result with a count.
//!
//! **What it leaves out**: the credentials the project keeps for itself
//! (session profile secrets, proxy passwords, client keys) and settings.
//! What was captured is shown in full, tokens and secrets included.
//!
//! **Without a text** a search lists everything of the kinds it names:
//! every parameter, every comment in the code, every link. Comments,
//! scripts and links are taken out of the stored responses as the search
//! reads them ([`crate::code_parts`]); nothing is fetched and nothing runs.
//! They are part of a response's text, so a search that names no kind
//! leaves them to `response`.
//!
//! **Watching** keeps nothing here: a reply says how far it read (`marks`),
//! and a client asks again for what came in `since`.
//!
//! A search is a read: nothing is sent or audited. People's searches are
//! remembered in the search history; saved searches are person-only and
//! audited. A saved search can watch for new matches: see [`start`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use base64::Engine as _;
use oxytalon_active::PointOptions;
use oxytalon_active::encode::{percent_decode, url_decode};
use oxytalon_model::{Error, Origin};
use oxytalon_net::Connector;
pub use oxytalon_store::{AlertSelection, SavedSearch};
use oxytalon_store::{
    FlowReader, Page, Query, SearchDoc, SearchFlow, SearchGroup, SearchMarks, Span,
};
use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::code_parts::{PartKind, head_links, parts};
use crate::hide::Hider;
use crate::log_table::csv_line;
use crate::{Engine, EventKind};

/// Longest search text, in bytes.
pub const MAX_TEXT: usize = 4096;
/// Results per kind by default and at most.
pub const DEFAULT_PER_KIND: usize = 200;
pub const MAX_PER_KIND: usize = 5000;
/// Time one call takes by default and at most, in milliseconds.
pub const DEFAULT_BUDGET_MS: u64 = 1500;
pub const MAX_BUDGET_MS: u64 = 20_000;
/// Matches shown per result; the rest are counted.
pub const MATCHES_SHOWN: usize = 5;
/// Matches counted in one document.
const MATCHES_COUNTED: usize = 1000;
/// Context on each side of a match, in bytes.
const CONTEXT: usize = 60;
/// Bytes of a match shown.
const MATCH_SHOWN: usize = 200;
/// Bytes of a result's value in a reply, and in an export.
const VALUE_SHOWN: usize = 2000;
const VALUE_EXPORTED: usize = 32 * 1024;
/// Different values taken from one text when results are grouped.
const VALUES_PER_TEXT: usize = 200;
/// Places listed for one grouped value, and for all of a reply.
pub const PLACES_SHOWN: usize = 100;
const PLACES_PER_REPLY: usize = 20_000;
/// An export: time it may take, results per kind, and its size.
/// Bytes of comments, scripts and links kept between flows.
const PARTS_KEPT: usize = 32 * 1024 * 1024;
const EXPORT_BUDGET: Duration = Duration::from_secs(60);
const EXPORT_PER_KIND: usize = 50_000;
const EXPORT_PLACES: usize = 200_000;
const EXPORT_BYTES: usize = 48 * 1024 * 1024;
/// Request bodies longer than this are not taken apart into parameters.
const PARAM_BODY_MAX: usize = 1024 * 1024;
/// Rows read at a time.
const FLOW_PAGE: usize = 50;
const DOC_PAGE: usize = 200;
/// How often saved searches look for new matches.
const ALERT_TICK: Duration = Duration::from_secs(2);
/// Time one saved search may take per look, and results it may add.
const ALERT_BUDGET: Duration = Duration::from_secs(3);
const ALERTS_PER_LOOK: usize = 500;

/// A kind of result, which is also what a search can be narrowed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Url,
    Header,
    Parameter,
    Cookie,
    Request,
    Response,
    WebSocket,
    Js,
    Secret,
    Component,
    /// What pages did with text from outside them, as a linked browser saw.
    Lead,
    Finding,
    Comment,
    Note,
    Workflow,
    Job,
    Organizer,
    Replay,
    /// Comments in the HTML, XML, JavaScript and CSS of responses.
    CodeComment,
    /// Script files, inline scripts, event handlers, `javascript:` URLs.
    Script,
    /// Links in responses, as absolute URLs.
    Link,
}

impl Kind {
    pub const ALL: [Kind; 21] = [
        Kind::Url,
        Kind::Header,
        Kind::Parameter,
        Kind::Cookie,
        Kind::Request,
        Kind::Response,
        Kind::WebSocket,
        Kind::Js,
        Kind::Secret,
        Kind::Component,
        Kind::Lead,
        Kind::Finding,
        Kind::Comment,
        Kind::Note,
        Kind::Workflow,
        Kind::Job,
        Kind::Organizer,
        Kind::Replay,
        Kind::CodeComment,
        Kind::Script,
        Kind::Link,
    ];

    /// Read out of a response's text: searched only when named.
    pub fn is_part(self) -> bool {
        self.part().is_some()
    }

    fn part(self) -> Option<PartKind> {
        match self {
            Kind::CodeComment => Some(PartKind::Comment),
            Kind::Script => Some(PartKind::Script),
            Kind::Link => Some(PartKind::Link),
            _ => None,
        }
    }

    /// Whether a search without a text can list all of them. Whole bodies
    /// and messages are what the history is for.
    pub fn is_listable(self) -> bool {
        !matches!(self, Kind::Request | Kind::Response | Kind::WebSocket)
    }

    /// Whether a search can ask for the messages without a text in it.
    fn is_message(self) -> bool {
        matches!(
            self,
            Kind::Url | Kind::Header | Kind::Request | Kind::Response
        )
    }

    pub fn id(self) -> &'static str {
        match self {
            Kind::Url => "url",
            Kind::Header => "header",
            Kind::Parameter => "parameter",
            Kind::Cookie => "cookie",
            Kind::Request => "request",
            Kind::Response => "response",
            Kind::WebSocket => "websocket",
            Kind::Js => "js",
            Kind::Secret => "secret",
            Kind::Component => "component",
            Kind::Lead => "lead",
            Kind::Finding => "finding",
            Kind::Comment => "comment",
            Kind::Note => "note",
            Kind::Workflow => "workflow",
            Kind::Job => "job",
            Kind::Organizer => "organizer",
            Kind::Replay => "replay",
            Kind::CodeComment => "code_comment",
            Kind::Script => "script",
            Kind::Link => "link",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Kind::Url => "URLs and endpoints",
            Kind::Header => "Headers",
            Kind::Parameter => "Parameters",
            Kind::Cookie => "Cookies and tokens",
            Kind::Request => "Request bodies",
            Kind::Response => "Response bodies",
            Kind::WebSocket => "WebSocket messages",
            Kind::Js => "JavaScript",
            Kind::Secret => "Extracted secrets",
            Kind::Component => "Components and CVEs",
            Kind::Lead => "Live DOM leads",
            Kind::Finding => "Findings",
            Kind::Comment => "Comments",
            Kind::Note => "Notes",
            Kind::Workflow => "Workflows",
            Kind::Job => "Jobs and results",
            Kind::Organizer => "Organizer",
            Kind::Replay => "Replay",
            Kind::CodeComment => "Comments in code",
            Kind::Script => "Scripts",
            Kind::Link => "Links",
        }
    }

    fn groups(self) -> &'static [SearchGroup] {
        use SearchGroup as G;
        match self {
            Kind::Url => &[G::ApiOperations, G::Flows],
            Kind::Header
            | Kind::Parameter
            | Kind::Cookie
            | Kind::Request
            | Kind::Response
            | Kind::CodeComment
            | Kind::Script
            | Kind::Link => &[G::Flows],
            Kind::WebSocket => &[G::WebSockets],
            Kind::Js => &[G::JsAssets, G::JsItems],
            Kind::Secret => &[G::JsItems, G::Extracts],
            Kind::Component => &[G::Components],
            Kind::Lead => &[G::DomLeads],
            Kind::Finding => &[G::Findings],
            Kind::Comment => &[G::Comments],
            Kind::Note => &[G::Notes],
            Kind::Workflow => &[G::Workflows],
            Kind::Job => &[G::Jobs, G::JobResults],
            Kind::Organizer => &[G::Organizer],
            Kind::Replay => &[G::Replay],
        }
    }

    pub fn parse(s: &str) -> Result<Kind, Error> {
        let id = s.trim().to_ascii_lowercase();
        Kind::ALL.into_iter().find(|k| k.id() == id).ok_or_else(|| {
            let all: Vec<&str> = Kind::ALL.iter().map(|k| k.id()).collect();
            Error::invalid(format!("unknown kind {s:?}: use {}", all.join(", ")))
        })
    }
}

/// How the text is read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Text,
    /// A regular expression over bytes (Rust `regex` syntax).
    Regex,
    /// Bytes in hexadecimal, `??` for any byte: `de ad ?? ef`.
    Hex,
    /// A host or the beginning of a URL: finds the links and URLs that
    /// begin with it. `*.a.test` is `a.test` and every host below it;
    /// without a scheme or a port, any will do.
    Url,
}

/// What to look for and where.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SearchFor {
    /// Empty: everything of the kinds named ([`Kind::is_listable`]).
    pub text: String,
    pub mode: Mode,
    /// Text and regular expressions ignore case unless this is on.
    pub case_sensitive: bool,
    /// Kinds of result ([`Kind::id`]); empty: every kind but those that are
    /// part of a response ([`Kind::is_part`]), or links with [`Mode::Url`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<String>,
    /// Only what belongs to a host whose name contains this.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub host: String,
    /// A flow query that narrows the captured traffic and what was found on
    /// it (URLs, messages, WebSockets, comments, extracted values). Other
    /// kinds are not narrowed.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub filter: String,
    /// Only what was captured from a target that is in scope now. Kinds
    /// that belong to no captured traffic are not narrowed.
    #[serde(skip_serializing_if = "is_false")]
    pub in_scope: bool,
    /// The messages in which none of the parts named (`url`, `header`,
    /// `request`, `response`) has the text.
    #[serde(skip_serializing_if = "is_false")]
    pub invert: bool,
    /// One result per different value, with the places it was seen in.
    #[serde(skip_serializing_if = "is_false")]
    pub group: bool,
}

fn is_false(b: &bool) -> bool {
    !b
}

/// One call of a search.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GlobalSearchReq {
    pub search: SearchFor,
    /// Results per kind (0: [`DEFAULT_PER_KIND`]); a kind that reaches it
    /// is not searched further.
    pub per_kind: usize,
    /// How long this call may take (0: [`DEFAULT_BUDGET_MS`]).
    pub budget_ms: u64,
    /// `next` of the call before, to go on.
    pub cursor: Option<Cursor>,
    /// Do not remember this search in the history.
    pub no_history: bool,
    /// `marks` of an earlier reply: only what was stored after it.
    pub since: Option<SearchMarks>,
}

/// A search to write to a file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SearchExportReq {
    pub search: SearchFor,
    /// Results per kind (0: as many as an export holds).
    pub per_kind: usize,
    /// With the whole request and response of each result, in Base64.
    pub messages: bool,
    /// Write credentials as they are instead of hiding them.
    pub include_credentials: bool,
}

/// Where a search stopped. Clients hand it back as it is.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    group: String,
    before: i64,
    scanned: u64,
    total: u64,
    /// Results so far, per kind.
    counts: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    history: Option<i64>,
    /// The results counted so far, as hashes of their keys: one that comes
    /// back in a later call is not counted again.
    #[serde(default, skip_serializing_if = "HashSet::is_empty")]
    seen: HashSet<u32>,
    #[serde(default)]
    marks: SearchMarks,
}

/// A match in a result, as text: bytes that are not printable are written
/// `\xNN`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hit {
    pub field: String,
    /// Where in the field, in bytes, and how long.
    pub offset: u64,
    pub length: u64,
    pub line: u64,
    pub before: String,
    #[serde(rename = "match")]
    pub text: String,
    pub after: String,
    /// The match with its credentials hidden, for an export.
    #[serde(skip)]
    hidden: Option<String>,
}

/// A result.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Item {
    pub kind: &'static str,
    /// The same for the same thing: results of several calls are merged on
    /// it.
    pub key: String,
    /// Where it is opened: `type` and what that needs.
    pub target: Value,
    pub title: String,
    pub detail: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub host: String,
    pub ts_ms: i64,
    /// What was found where that is a thing of its own (a parameter, a
    /// comment, a link) or results are grouped, cut when it is long.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub value: String,
    /// Of a flow: its URL and status.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// How often it was seen; the target is the newest.
    pub count: u64,
    /// Matches in the newest one, and the first [`MATCHES_SHOWN`] of them.
    pub hits: u64,
    pub matches: Vec<Hit>,
    /// Grouped: where the value was seen, each place once, the first
    /// [`PLACES_SHOWN`]; `more_places` when there are others.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub places: Vec<Place>,
    #[serde(skip_serializing_if = "is_false")]
    pub more_places: bool,
}

/// One of the things a grouped value was seen in.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Place {
    /// The same for the same place.
    pub key: String,
    pub target: Value,
    pub detail: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub host: String,
    pub ts_ms: i64,
    pub count: u64,
    /// Where in it.
    #[serde(rename = "match", skip_serializing_if = "Option::is_none")]
    pub hit: Option<Hit>,
}

/// What one call found.
#[derive(Debug, Clone, Serialize)]
pub struct GlobalSearchReply {
    pub items: Vec<Item>,
    /// Results so far per kind, earlier calls included.
    pub counts: BTreeMap<String, u64>,
    /// Kinds that reached the result limit and were not searched to the
    /// end.
    pub limited: Vec<String>,
    pub scanned: u64,
    pub total: u64,
    pub done: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<Cursor>,
    /// How far the search reads: hand it back as `since`, once it is done,
    /// for what came in later.
    pub marks: SearchMarks,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A compiled search text.
struct Pattern {
    /// None: everything, whatever its text.
    re: Option<Regex>,
    /// Show matches in hexadecimal.
    hex: bool,
    /// Keep the first match of every different value instead of the first
    /// few matches.
    distinct: bool,
    /// Hides credentials in what is shown.
    hide: Option<Hider>,
}

impl Pattern {
    fn new(s: &SearchFor) -> Result<Self, Error> {
        if s.text.is_empty() {
            return Ok(Self {
                re: None,
                hex: false,
                distinct: s.group,
                hide: None,
            });
        }
        if s.text.len() > MAX_TEXT {
            return Err(Error::invalid(format!(
                "the search text is longer than {MAX_TEXT} bytes"
            )));
        }
        let (source, fold, unicode) = match s.mode {
            // Text that is all ASCII folds ASCII only, which is faster.
            Mode::Text => (
                regex::escape(&s.text),
                !s.case_sensitive,
                !s.text.is_ascii(),
            ),
            Mode::Regex => (s.text.clone(), !s.case_sensitive, true),
            Mode::Hex => (hex_pattern(&s.text)?, false, false),
            Mode::Url => (url_pattern(&s.text)?, !s.case_sensitive, true),
        };
        let re = RegexBuilder::new(&source)
            .case_insensitive(fold)
            .unicode(unicode)
            .size_limit(1 << 20)
            .build()
            .map_err(|e| Error::invalid(crate::flow_search::regex_error(&s.text, &e)))?;
        if re.is_match(b"") {
            return Err(Error::invalid(
                "the pattern matches empty text; it would match everywhere",
            ));
        }
        Ok(Self {
            re: Some(re),
            hex: s.mode == Mode::Hex,
            distinct: s.group,
            hide: None,
        })
    }

    fn found_in(&self, hay: &[u8]) -> bool {
        self.re.as_ref().is_none_or(|re| re.is_match(hay))
    }

    /// Whether another match belongs among those shown.
    fn shows<'h>(&self, shown: usize, seen: &mut HashSet<&'h [u8]>, text: &'h [u8]) -> bool {
        if self.distinct {
            shown < VALUES_PER_TEXT && seen.insert(text)
        } else {
            shown < MATCHES_SHOWN
        }
    }

    /// The matches in `hay`, the first few in full.
    fn hits(&self, field: &str, hay: &[u8]) -> (u64, Vec<Hit>) {
        let mut out = Vec::new();
        let mut n = 0;
        let (mut line, mut counted) = (1, 0);
        let Some(re) = &self.re else {
            return (1, vec![self.hit(field, hay, 0, hay.len(), 1)]);
        };
        let mut seen = HashSet::new();
        for m in re
            .find_iter(hay)
            .filter(|m| !m.is_empty())
            .take(MATCHES_COUNTED)
        {
            n += 1;
            if self.shows(out.len(), &mut seen, m.as_bytes()) {
                line += hay[counted..m.start()]
                    .iter()
                    .filter(|b| **b == b'\n')
                    .count() as u64;
                counted = m.start();
                out.push(self.hit(field, hay, m.start(), m.end(), line));
            }
        }
        (n, out)
    }

    fn hit(&self, field: &str, hay: &[u8], start: usize, end: usize, line: u64) -> Hit {
        let lo = char_start(hay, start.saturating_sub(CONTEXT));
        let hi = (end + CONTEXT).min(hay.len());
        let shown = end.min(start + MATCH_SHOWN);
        let text = |bytes: &[u8]| {
            let mut text = if self.hex {
                let pairs: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
                pairs.join(" ")
            } else {
                printable(bytes)
            };
            if shown < end {
                text.push('…');
            }
            text
        };
        Hit {
            field: field.into(),
            offset: start as u64,
            length: (end - start) as u64,
            line,
            before: printable(&hay[lo..start]),
            text: text(&hay[start..shown]),
            after: printable(&hay[end..hi]),
            hidden: self.hide.as_ref().map(|h| text(&h.part(hay, start, shown))),
        }
    }
}

/// Not in the middle of a UTF-8 character.
fn char_start(hay: &[u8], mut i: usize) -> usize {
    while i < hay.len() && hay[i] & 0xC0 == 0x80 {
        i += 1;
    }
    i
}

/// Bytes as one line of text: white space as a space, anything else that
/// does not print as `\xNN`.
fn printable(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\n' | '\t' => out.push(' '),
                '\r' => {}
                c if c.is_control() => {
                    let mut b = [0; 4];
                    for b in c.encode_utf8(&mut b).bytes() {
                        out.push_str(&format!("\\x{b:02x}"));
                    }
                }
                c => out.push(c),
            }
        }
        for b in chunk.invalid() {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out
}

/// `de ad ?? ef`, `0xdead`, `\xde\xad` as a byte regex.
fn hex_pattern(text: &str) -> Result<String, Error> {
    let bad = |what: &str| {
        Error::invalid(format!(
            "{what}: a hex search is byte pairs such as \"de ad be ef\", with ?? for any byte"
        ))
    };
    let clean: Vec<char> = text
        .replace("\\x", " ")
        .replace("0x", " ")
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, ',' | ':' | '-'))
        .collect();
    if clean.is_empty() {
        return Err(bad("no bytes given"));
    }
    if !clean.len().is_multiple_of(2) {
        return Err(bad("an odd number of digits"));
    }
    let mut out = String::from("(?s)");
    let mut any = true;
    for pair in clean.chunks(2) {
        match (pair[0], pair[1]) {
            ('?', '?') => out.push('.'),
            (a, b) if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() => {
                any = false;
                out.push_str(&format!("\\x{a}{b}"));
            }
            (a, b) => return Err(bad(&format!("{a}{b} is not a byte"))),
        }
    }
    if any {
        return Err(bad("only wildcards"));
    }
    Ok(out)
}

/// A host or the beginning of a URL as a pattern for whole URLs.
fn url_pattern(text: &str) -> Result<String, Error> {
    let text = text.trim();
    let (scheme, rest) = match text.split_once("://") {
        Some((s, r)) => (regex::escape(s), r),
        None => (
            "[a-z][a-z0-9+.-]*".into(),
            text.strip_prefix("//").unwrap_or(text),
        ),
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (h, Some(p)),
        _ => (authority, None),
    };
    if host.is_empty() || host == "*." || host.contains(char::is_whitespace) {
        return Err(Error::invalid(format!(
            "{text:?} is not a host or URL: use a.test, *.a.test or https://a.test/folder/"
        )));
    }
    let host = match host.strip_prefix("*.") {
        Some(h) => format!("(?:[^/?#@:]+\\.)*{}", regex::escape(h)),
        None => regex::escape(host),
    };
    let port = port.map_or_else(|| "(?::[0-9]+)?".into(), |p| format!(":{p}"));
    // Every link to a host, or what begins with the path as written.
    let path = match path {
        "" | "/" => "(?:[/?#].*)?".into(),
        p => format!("{}.*", regex::escape(p)),
    };
    Ok(format!("(?s)^{scheme}://(?:[^/?#@]*@)?{host}{port}{path}$"))
}

/// Text cut for a title.
fn short(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

/// A search in progress over one reader.
struct Scan<'a> {
    reader: &'a FlowReader,
    pattern: Pattern,
    kinds: Vec<Kind>,
    host: String,
    filter: Option<Query>,
    per_kind: u64,
    counts: BTreeMap<String, u64>,
    items: Vec<Item>,
    index: HashMap<String, usize>,
    /// Bodies already read without a match.
    misses: HashSet<String>,
    /// Whether a flow passes the filter.
    passes: HashMap<i64, bool>,
    scanned: u64,
    unreadable: u64,
    deadline: Instant,
    invert: bool,
    group: bool,
    /// Results counted so far ([`Cursor::seen`]).
    seen: HashSet<u32>,
    /// Where the scope is asked, for a search in scope only.
    scope: Option<Connector>,
    /// Bytes of a value that are kept.
    value_max: usize,
    /// Places kept per value, in all, and those there are.
    places_shown: usize,
    places_max: usize,
    places: HashMap<(usize, u64), usize>,
    /// The parts of the bodies read last, by kind, content type, body and,
    /// for links, URL: a site sends the same script with every page.
    parts: HashMap<(Kind, String), Rc<Vec<FoundPart>>>,
    parts_bytes: usize,
}

/// A part of a body, with its line and its text as written.
struct FoundPart {
    what: String,
    value: String,
    offset: usize,
    line: u64,
    find: String,
}

/// `parts` with the line each is on.
fn found_parts(list: Vec<crate::code_parts::Part>, body: &[u8]) -> Vec<FoundPart> {
    let (mut line, mut counted) = (1, 0);
    list.into_iter()
        .map(|p| {
            if p.at.start < counted {
                (line, counted) = (1, 0);
            }
            line += body[counted..p.at.start]
                .iter()
                .filter(|b| **b == b'\n')
                .count() as u64;
            counted = p.at.start;
            let written = String::from_utf8_lossy(&body[p.at.clone()]);
            FoundPart {
                find: cut_plain(written.lines().next().unwrap_or_default(), 200).into(),
                what: p.what,
                value: p.value,
                offset: p.at.start,
                line,
            }
        })
        .collect()
}

impl<'a> Scan<'a> {
    fn new(
        reader: &'a FlowReader,
        s: &SearchFor,
        per_kind: usize,
        budget: Duration,
    ) -> Result<Self, Error> {
        let mut kinds = s
            .kinds
            .iter()
            .map(|k| Kind::parse(k))
            .collect::<Result<Vec<_>, _>>()?;
        let named = !kinds.is_empty();
        if s.mode == Mode::Url {
            if !named {
                kinds = vec![Kind::Link];
            }
            if s.text.trim().is_empty()
                || kinds.iter().any(|k| !matches!(k, Kind::Url | Kind::Link))
            {
                return Err(Error::invalid(
                    "a URL search takes a host or a URL, and finds links and URLs only \
                     (kinds link and url)",
                ));
            }
        } else if !named {
            kinds = Kind::ALL.into_iter().filter(|k| !k.is_part()).collect();
        }
        if s.text.is_empty() {
            let no: Vec<&str> = kinds
                .iter()
                .filter(|k| !k.is_listable())
                .map(|k| k.id())
                .collect();
            if !named {
                return Err(Error::invalid(
                    "the search text is empty: name the kinds to list all of, such as parameter, \
                     code_comment, script or link",
                ));
            }
            if !no.is_empty() {
                return Err(Error::invalid(format!(
                    "the search text is empty, and {} cannot be listed without one",
                    no.join(", ")
                )));
            }
        }
        if s.invert {
            if s.text.is_empty() || s.mode == Mode::Url || s.group {
                return Err(Error::invalid(
                    "a search for messages without a text needs a text, a regular expression or \
                     bytes, and is not grouped",
                ));
            }
            if !named || kinds.iter().any(|k| !k.is_message()) {
                return Err(Error::invalid(
                    "name the parts of a message that must not have the text: url, header, \
                     request, response",
                ));
            }
            // One result per message, whatever its parts.
            let of = if kinds.contains(&Kind::Response) {
                Kind::Response
            } else {
                kinds[0]
            };
            kinds.sort_by_key(|k| *k != of);
        }
        let filter = match s.filter.trim() {
            "" => None,
            f => Some(Query::parse(f)?),
        };
        Ok(Self {
            reader,
            pattern: Pattern::new(s)?,
            kinds,
            host: s.host.trim().to_ascii_lowercase(),
            filter,
            per_kind: per_kind as u64,
            counts: BTreeMap::new(),
            items: Vec::new(),
            index: HashMap::new(),
            misses: HashSet::new(),
            passes: HashMap::new(),
            scanned: 0,
            unreadable: 0,
            deadline: Instant::now() + budget,
            invert: s.invert,
            group: s.group,
            seen: HashSet::new(),
            scope: None,
            value_max: VALUE_SHOWN,
            places_shown: PLACES_SHOWN,
            places_max: PLACES_PER_REPLY,
            places: HashMap::new(),
            parts: HashMap::new(),
            parts_bytes: 0,
        })
    }

    fn full(&self, k: Kind) -> bool {
        self.counts.get(k.id()).copied().unwrap_or(0) >= self.per_kind
    }

    /// Whether a kind is asked for and still open.
    fn wants(&self, k: Kind) -> bool {
        self.kinds.contains(&k) && !self.full(k)
    }

    fn wants_group(&self, g: SearchGroup) -> bool {
        Kind::ALL
            .iter()
            .any(|k| k.groups().contains(&g) && self.wants(*k))
    }

    fn late(&self) -> bool {
        Instant::now() >= self.deadline
    }

    fn add(&mut self, mut item: Item) {
        if self.group {
            if item.value.is_empty() {
                // A result per value found in it.
                for m in std::mem::take(&mut item.matches) {
                    let one = Item {
                        value: m.text.clone(),
                        hits: 1,
                        matches: vec![m],
                        ..item.clone()
                    };
                    self.add_value(one);
                }
            } else {
                self.add_value(item);
            }
            return;
        }
        item.matches.truncate(MATCHES_SHOWN);
        self.add_one(item);
    }

    /// Add a result under its value, with where it was seen.
    fn add_value(&mut self, mut item: Item) {
        let place = Place {
            key: std::mem::take(&mut item.key),
            target: item.target.clone(),
            detail: item.detail.clone(),
            host: item.host.clone(),
            ts_ms: item.ts_ms,
            count: item.count,
            hit: item.matches.first().cloned(),
        };
        item.key = format!("{}={:016x}", item.kind, hash_of(&item.value));
        item.title = short(&printable(item.value.as_bytes()), 300);
        let i = self.add_one(item);
        let id = (i, hash_of(&place.key));
        let places = &mut self.items[i].places;
        if let Some(n) = self.places.get(&id) {
            places[*n].count += place.count;
        } else if places.len() < self.places_shown && self.places.len() < self.places_max {
            self.places.insert(id, places.len());
            places.push(place);
        } else {
            self.items[i].more_places = true;
        }
    }

    fn add_one(&mut self, mut item: Item) -> usize {
        if let Some(i) = self.index.get(&item.key) {
            self.items[*i].count += item.count;
            return *i;
        }
        if self.seen.insert(hash_of(&item.key) as u32) {
            *self.counts.entry(item.kind.into()).or_default() += 1;
        }
        item.value = cut(&item.value, self.value_max);
        self.index.insert(item.key.clone(), self.items.len());
        self.items.push(item);
        self.items.len() - 1
    }

    fn passes(&mut self, flow: i64) -> Result<bool, Error> {
        let Some(q) = &self.filter else {
            return Ok(true);
        };
        if let Some(p) = self.passes.get(&flow) {
            return Ok(*p);
        }
        let p = self.reader.matches(q, flow)?;
        self.passes.insert(flow, p);
        Ok(p)
    }

    /// Whether the scope the search asks for, if any, allows a flow.
    fn in_scope(&self, f: &SearchFlow) -> bool {
        self.scope.as_ref().is_none_or(|c| {
            f.ip.is_some_and(|ip| c.decide(&f.host, ip, f.port, Some(&f.path)).allowed)
        })
    }

    /// The same for something that was found on a flow.
    fn flow_in_scope(&self, flow: i64) -> Result<bool, Error> {
        if self.scope.is_none() {
            return Ok(true);
        }
        let flows = self.reader.search_flows(Span::newest(1), Some(&[flow]))?;
        Ok(flows.first().is_some_and(|f| self.in_scope(f)))
    }

    /// Search a group within `span`. `None` when it was searched to the end
    /// (or no kind of it is open any more), else the row to go on from.
    fn group(&mut self, g: SearchGroup, mut span: Span) -> Result<Option<i64>, Error> {
        loop {
            if !self.wants_group(g) {
                return Ok(None);
            }
            let last = if g == SearchGroup::Flows {
                self.flow_page(span)?
            } else {
                self.doc_page(g, span)?
            };
            let Some((at, more)) = last else {
                return Ok(None);
            };
            if span.newest_first {
                span.before = at;
            } else {
                span.after = at;
            }
            if !more {
                return Ok(None);
            }
            if self.late() {
                return Ok(Some(at));
            }
        }
    }

    /// One page of documents: the last row looked at and whether there may
    /// be more.
    fn doc_page(&mut self, g: SearchGroup, mut span: Span) -> Result<Option<(i64, bool)>, Error> {
        span.limit = match g {
            SearchGroup::JsAssets => FLOW_PAGE,
            _ => DOC_PAGE,
        };
        let docs = self.reader.search_docs(g, span)?;
        let mut rows = 0;
        let mut last = None;
        for d in docs {
            if last != Some(d.at) {
                if let Some(at) = last
                    && self.late()
                {
                    return Ok(Some((at, true)));
                }
                rows += 1;
                self.scanned += 1;
                last = Some(d.at);
            }
            self.doc(g, d)?;
        }
        Ok(last.map(|at| (at, rows >= span.limit)))
    }

    fn doc(&mut self, g: SearchGroup, d: SearchDoc) -> Result<(), Error> {
        let kind = match g {
            SearchGroup::JsItems if d.subkind == "secret" => Kind::Secret,
            SearchGroup::JsItems | SearchGroup::JsAssets => Kind::Js,
            SearchGroup::Extracts => Kind::Secret,
            SearchGroup::Components => Kind::Component,
            SearchGroup::DomLeads => Kind::Lead,
            SearchGroup::Findings => Kind::Finding,
            SearchGroup::Organizer => Kind::Organizer,
            SearchGroup::Workflows => Kind::Workflow,
            SearchGroup::Comments => Kind::Comment,
            SearchGroup::Notes => Kind::Note,
            SearchGroup::ApiOperations => Kind::Url,
            SearchGroup::Replay => Kind::Replay,
            SearchGroup::Jobs | SearchGroup::JobResults => Kind::Job,
            SearchGroup::WebSockets => Kind::WebSocket,
            SearchGroup::Flows => return Ok(()),
        };
        if !self.wants(kind)
            || (!self.host.is_empty() && !d.host.to_ascii_lowercase().contains(&self.host))
        {
            return Ok(());
        }
        let (mut hits, mut matches) = (0, Vec::new());
        for (name, bytes) in &d.fields {
            let (n, m) = self.pattern.hits(name, bytes);
            hits += n;
            matches.extend(m);
        }
        if let Some(hash) = &d.blob
            && self.pattern.re.is_some()
            && !self.misses.contains(hash)
            // Inline scripts and map sources are stored within their page
            // or map only.
            && let Ok(body) = self.reader.body(Some(hash))
        {
            let (n, m) = self.pattern.hits("code", &body);
            if n == 0 {
                self.misses.insert(hash.clone());
            }
            hits += n;
            matches.extend(m);
        }
        if hits == 0 {
            return Ok(());
        }
        if let Some(f) = d.flow_id
            && !self.passes(f)?
        {
            return Ok(());
        }
        // Scripts, components and findings name the flow they came from.
        if let Some(f) = d.flow_id.or_else(|| d.target["flow"].as_i64())
            && !self.flow_in_scope(f)?
        {
            return Ok(());
        }
        // Without a text the thing itself is the value.
        let value = match self.pattern.re {
            None => d.title.clone(),
            Some(_) => String::new(),
        };
        self.add(Item {
            kind: kind.id(),
            key: d.key,
            target: d.target,
            title: short(&printable(d.title.as_bytes()), 300),
            detail: short(&printable(d.detail.as_bytes()), 300),
            host: match g {
                SearchGroup::Jobs | SearchGroup::JobResults => String::new(),
                _ => d.host,
            },
            value,
            url: String::new(),
            status: None,
            ts_ms: d.ts_ms,
            count: 1,
            hits,
            matches,
            places: Vec::new(),
            more_places: false,
        });
        Ok(())
    }

    fn flow_page(&mut self, mut span: Span) -> Result<Option<(i64, bool)>, Error> {
        span.limit = FLOW_PAGE;
        // A filter SQL decides alone picks the flows; another one is asked
        // per flow with a match, so no page takes long.
        let ids = match &self.filter {
            Some(q) if q.is_exact() => {
                let after = if span.newest_first {
                    (span.before != i64::MAX).then_some(span.before)
                } else {
                    Some(span.after)
                };
                let page = Page {
                    after,
                    limit: FLOW_PAGE,
                    oldest_first: !span.newest_first,
                };
                let ids: Vec<i64> = self
                    .reader
                    .query(q, page)?
                    .iter()
                    .map(|f| f.id)
                    .filter(|id| *id > span.after && *id < span.before)
                    .collect();
                if ids.is_empty() {
                    return Ok(None);
                }
                self.passes.extend(ids.iter().map(|id| (*id, true)));
                Some(ids)
            }
            _ => None,
        };
        let flows = self.reader.search_flows(span, ids.as_deref())?;
        let n = flows.len();
        let mut last = None;
        for f in flows {
            if let Some(at) = last
                && self.late()
            {
                return Ok(Some((at, true)));
            }
            self.scanned += 1;
            last = Some(f.id);
            self.flow(&f)?;
        }
        Ok(last.map(|at| (at, n >= FLOW_PAGE)))
    }

    fn body(&mut self, hash: Option<&str>) -> Vec<u8> {
        self.reader.body(hash).unwrap_or_else(|_| {
            self.unreadable += 1;
            Vec::new()
        })
    }

    fn flow(&mut self, f: &SearchFlow) -> Result<(), Error> {
        if !self.host.is_empty() && !f.host.to_ascii_lowercase().contains(&self.host) {
            return Ok(());
        }
        if !self.in_scope(f) {
            return Ok(());
        }
        let mut found: Vec<Item> = Vec::new();
        let url = f.url();
        let endpoint = url.split(['?', '#']).next().unwrap_or(&url).to_string();
        let by = match f.component.as_str() {
            "" | "proxy" => String::new(),
            c => format!(", sent by {c}"),
        };
        let item = |kind: Kind, key: String, part: &str, title: String, detail: String| Item {
            kind: kind.id(),
            key: format!("{}:{key}", kind.id()),
            target: json!({"type": "flow", "id": f.id, "part": part}),
            title: short(&title, 300),
            detail: short(&detail, 300),
            host: f.host.clone(),
            value: String::new(),
            url: url.clone(),
            status: f.status,
            ts_ms: f.started_ms,
            count: 1,
            hits: 0,
            matches: Vec::new(),
            places: Vec::new(),
            more_places: false,
        };

        if self.invert {
            let kind = self.kinds[0];
            // Without an answer there is nothing that lacks the text.
            let answer = [Kind::Response, Kind::Header]
                .iter()
                .any(|k| self.kinds.contains(k));
            if self.full(kind) || (answer && f.response_head.is_none()) {
                return Ok(());
            }
            // Nor in a request that has no body, when only bodies are asked.
            if self.kinds == [Kind::Request] && f.request_body.is_none() {
                return Ok(());
            }
            if self.has_text(f, &url) || !self.passes(f.id)? {
                return Ok(());
            }
            let status = f.status.map_or("not answered".into(), |s| s.to_string());
            let part = match kind {
                Kind::Response => "response.body",
                Kind::Request => "request.body",
                _ => "request.head",
            };
            let i = item(
                kind,
                format!("without:{} {endpoint}:{status}", f.method),
                part,
                format!("{} {url}", f.method),
                format!("Does not have the text, {status}, flow #{}{by}", f.id),
            );
            self.add(i);
            return Ok(());
        }

        if self.wants(Kind::Url) {
            let (mut hits, mut matches) = self.pattern.hits("url", url.as_bytes());
            if hits == 0 && url.contains('%') {
                (hits, matches) = self
                    .pattern
                    .hits("url (decoded)", percent_decode(&url).as_bytes());
            }
            if hits > 0 {
                let mut i = item(
                    Kind::Url,
                    format!("{} {endpoint}", f.method),
                    "request.head",
                    format!("{} {url}", f.method),
                    match f.status {
                        Some(s) => format!("Answered {s}, flow #{}{by}", f.id),
                        None => format!("Not answered, flow #{}{by}", f.id),
                    },
                );
                (i.hits, i.matches) = (hits, matches);
                found.push(i);
            }
        }

        if self.wants(Kind::Header) || self.wants(Kind::Cookie) {
            for (request, trailer, head) in [
                (true, false, Some(&f.request_head)),
                (true, true, Some(&f.request_trailers)),
                (false, false, f.response_head.as_ref()),
                (false, true, Some(&f.response_trailers)),
            ] {
                let Some(head) = head.filter(|h| !h.is_empty()) else {
                    continue;
                };
                for h in self.head_hits(head, request, trailer, &f.host) {
                    let kind = if h.token { Kind::Cookie } else { Kind::Header };
                    if !self.wants(kind) {
                        continue;
                    }
                    let side = if request { "Request" } else { "Response" };
                    let what = if trailer { "trailer" } else { "header" };
                    let matched = match &h.value {
                        Some(v) => format!("{:x}", hash_of(v)),
                        None => h.matches.first().map_or("", |m| m.text.as_str()).into(),
                    };
                    let mut i = item(
                        kind,
                        format!("{}:{side}:{}:{matched}", f.host, h.field),
                        if request {
                            "request.head"
                        } else {
                            "response.head"
                        },
                        printable(h.value.as_ref().unwrap_or(&h.line).as_bytes()),
                        format!(
                            "{side} {what} of {} {endpoint}, flow #{}{by}",
                            f.method, f.id
                        ),
                    );
                    i.value = h.value.unwrap_or_default();
                    (i.hits, i.matches) = (h.hits, h.matches);
                    found.push(i);
                }
            }
        }

        let params = self.wants(Kind::Parameter);
        let mut request_body = None;
        if (params || self.wants(Kind::Request))
            && let Some(hash) = &f.request_body
        {
            request_body = Some(self.body(Some(hash)));
        }
        if params {
            let ct = content_type_line(&f.request_head);
            for (loc, name, value) in
                params_of(&f.target, &f.request_head, &ct, request_body.as_deref())
            {
                let text = format!("{name}={value}");
                let (hits, matches) = self.pattern.hits(&format!("{loc} {name}"), text.as_bytes());
                if hits == 0 {
                    continue;
                }
                let matched = match self.pattern.re {
                    // Listed: the parameter, whatever value it had.
                    None => "",
                    Some(_) => matches.first().map_or("", |m| m.text.as_str()),
                };
                let mut i = item(
                    Kind::Parameter,
                    format!("{} {endpoint}:{loc}:{name}:{matched}", f.method),
                    if loc == "query" {
                        "request.head"
                    } else {
                        "request.body"
                    },
                    printable(text.as_bytes()),
                    format!(
                        "{loc} parameter of {} {endpoint}, flow #{}{by}",
                        f.method, f.id
                    ),
                );
                i.value = text;
                (i.hits, i.matches) = (hits, matches);
                found.push(i);
            }
        }
        for kind in [Kind::CodeComment, Kind::Script, Kind::Link] {
            if !self.wants(kind) {
                continue;
            }
            for (part, p, hits, matches) in self.code_parts(kind, f, &url) {
                let mut i = item(
                    kind,
                    format!("{} {endpoint}:{:x}", f.method, hash_of(&p.value)),
                    part,
                    printable(p.value.as_bytes()),
                    format!("{} in {} {url}, flow #{}{by}", p.what, f.method, f.id),
                );
                // What a client looks for to show it in the message.
                i.target["find"] = json!(p.find);
                i.value = cut(&p.value, VALUE_EXPORTED);
                (i.hits, i.matches) = (hits, matches);
                found.push(i);
            }
        }
        for (kind, part, hash) in [
            (Kind::Request, "request.body", &f.request_body),
            (Kind::Response, "response.body", &f.response_body),
        ] {
            let Some(hash) = hash.as_ref().filter(|h| !self.misses.contains(*h)) else {
                continue;
            };
            if !self.wants(kind) {
                continue;
            }
            let body = match (kind, request_body.take()) {
                (Kind::Request, Some(b)) => b,
                _ => self.body(Some(hash)),
            };
            let (hits, matches) = self.pattern.hits(part, &body);
            if hits == 0 {
                self.misses.insert(hash.clone());
                continue;
            }
            let answer = match (kind, f.status) {
                (Kind::Response, Some(s)) => format!("Response {s}"),
                (Kind::Response, None) => "Response".into(),
                _ => "Request body".into(),
            };
            let ct = match kind {
                Kind::Response => f.response_head.as_deref(),
                _ => Some(f.request_head.as_slice()),
            }
            .and_then(oxytalon_store::content_type)
            .map(|c| format!(" {c}"))
            .unwrap_or_default();
            let mut i = item(
                kind,
                format!("{} {endpoint}:{hash}", f.method),
                part,
                format!("{} {url}", f.method),
                format!("{answer}{ct}, {} bytes, flow #{}{by}", body.len(), f.id),
            );
            (i.hits, i.matches) = (hits, matches);
            found.push(i);
        }
        if !found.is_empty() && self.passes(f.id)? {
            for i in found {
                self.add(i);
            }
        }
        Ok(())
    }

    /// The comments, scripts or links of an answer that match, with the
    /// part of the message they are in.
    #[allow(clippy::type_complexity)]
    fn code_parts(
        &mut self,
        kind: Kind,
        f: &SearchFlow,
        url: &str,
    ) -> Vec<(&'static str, FoundPart, u64, Vec<Hit>)> {
        let (Some(part), Some(head)) = (kind.part(), f.response_head.as_deref()) else {
            return Vec::new();
        };
        let mut lists = Vec::new();
        if part == PartKind::Link {
            lists.push((
                "response.head",
                Rc::new(found_parts(head_links(url, head), head)),
            ));
        }
        if let Some(hash) = &f.response_body {
            let ct = oxytalon_store::content_type(head).unwrap_or_default();
            // Only links depend on where the body came from.
            let from = if part == PartKind::Link { url } else { "" };
            let key = (kind, format!("{hash} {ct} {from}"));
            let list = match self.parts.get(&key) {
                Some(l) => l.clone(),
                None => {
                    let body = self.body(Some(hash));
                    let list = Rc::new(found_parts(parts(part, url, &ct, &body), &body));
                    let bytes = list.iter().map(|p| p.value.len() + 100).sum::<usize>() + 100;
                    if self.parts_bytes + bytes > PARTS_KEPT {
                        self.parts.clear();
                        self.parts_bytes = 0;
                    }
                    self.parts_bytes += bytes;
                    self.parts.insert(key, list.clone());
                    list
                }
            };
            lists.push(("response.body", list));
        }
        let mut out = Vec::new();
        for (side, list) in lists {
            for p in list.iter() {
                let (hits, mut matches) = self.pattern.hits(&p.what, p.value.as_bytes());
                if hits == 0 {
                    continue;
                }
                for m in &mut matches {
                    // A link is shown whole, not as it is written.
                    m.offset = match part {
                        PartKind::Link => p.offset as u64,
                        _ => m.offset + p.offset as u64,
                    };
                    m.line += p.line - 1;
                }
                let p = FoundPart {
                    what: p.what.clone(),
                    value: p.value.clone(),
                    find: p.find.clone(),
                    ..*p
                };
                out.push((side, p, hits, matches));
            }
        }
        out
    }

    /// Whether one of the parts asked for has the text.
    fn has_text(&mut self, f: &SearchFlow, url: &str) -> bool {
        let asks = |s: &Self, k: Kind| s.kinds.contains(&k);
        if asks(self, Kind::Url)
            && (self.pattern.found_in(url.as_bytes())
                || self.pattern.found_in(percent_decode(url).as_bytes()))
        {
            return true;
        }
        if asks(self, Kind::Header) {
            let heads = [
                Some(&f.request_head),
                f.response_head.as_ref(),
                Some(&f.request_trailers),
                Some(&f.response_trailers),
            ];
            if heads
                .into_iter()
                .flatten()
                .any(|h| self.pattern.found_in(h))
            {
                return true;
            }
        }
        for (kind, hash) in [
            (Kind::Request, &f.request_body),
            (Kind::Response, &f.response_body),
        ] {
            let Some(hash) = hash.as_ref().filter(|h| !self.misses.contains(*h)) else {
                continue;
            };
            if !asks(self, kind) {
                continue;
            }
            let body = self.body(Some(hash));
            if self.pattern.found_in(&body) {
                return true;
            }
            self.misses.insert(hash.clone());
        }
        false
    }

    /// Matches in a head, by line. The request line, the pseudo-headers that
    /// make it up in HTTP/2 and a `Host` that only names the target are
    /// left to the URL.
    fn head_hits(&self, head: &[u8], request: bool, trailer: bool, host: &str) -> Vec<HeadHit> {
        let mut out: Vec<HeadHit> = Vec::new();
        let (mut line_no, mut counted) = (1, 0);
        let Some(re) = &self.pattern.re else {
            return self.head_list(head, request, trailer, host);
        };
        let mut seen = HashSet::new();
        for m in re
            .find_iter(head)
            .filter(|m| !m.is_empty())
            .take(MATCHES_COUNTED)
        {
            let start = head[..m.start()]
                .iter()
                .rposition(|b| *b == b'\n')
                .map_or(0, |i| i + 1);
            let end = head[m.start()..]
                .iter()
                .position(|b| *b == b'\n')
                .map_or(head.len(), |i| m.start() + i);
            let line = String::from_utf8_lossy(&head[start..end]);
            let line = line.trim_end();
            let Some((field, token)) =
                head_field(line, start == 0, request, trailer, host, m.start() - start)
            else {
                continue;
            };
            line_no += head[counted..m.start()]
                .iter()
                .filter(|b| **b == b'\n')
                .count() as u64;
            counted = m.start();
            let h = self.pattern.hit(&field, head, m.start(), m.end(), line_no);
            match out.iter_mut().find(|o| o.field == field) {
                Some(o) => {
                    o.hits += 1;
                    if self.pattern.shows(o.matches.len(), &mut seen, m.as_bytes()) {
                        o.matches.push(h);
                    }
                }
                None => {
                    seen.insert(m.as_bytes());
                    out.push(HeadHit {
                        field,
                        token,
                        line: line.to_string(),
                        value: None,
                        hits: 1,
                        matches: vec![h],
                    });
                }
            }
        }
        if self.wants(Kind::Cookie) {
            for line in head.split(|b| *b == b'\n') {
                if !line.windows(3).any(|w| w == b"eyJ") {
                    continue;
                }
                let text = String::from_utf8_lossy(line);
                let text = text.trim_end();
                let Some(decoded) = jwt_text(text) else {
                    continue;
                };
                let name = text.split(':').next().unwrap_or_default();
                let field = format!("{name} (JWT decoded)");
                let (hits, matches) = self.pattern.hits(&field, decoded.as_bytes());
                if hits > 0 {
                    out.push(HeadHit {
                        field,
                        token: true,
                        line: text.to_string(),
                        value: None,
                        hits,
                        matches,
                    });
                }
            }
        }
        out
    }

    /// Every header and every cookie of a head.
    fn head_list(&self, head: &[u8], request: bool, trailer: bool, host: &str) -> Vec<HeadHit> {
        let mut out = Vec::new();
        let mut start = 0;
        for (n, line) in head.split_inclusive(|b| *b == b'\n').enumerate() {
            let at = start;
            start += line.len();
            let text = String::from_utf8_lossy(line.trim_ascii_end());
            if text.is_empty() {
                continue;
            }
            // Each cookie of a `Cookie` header, else the whole line.
            let values = match text.split_once(':') {
                Some((name, v)) if request && name.eq_ignore_ascii_case("cookie") => {
                    let mut from = name.len() + 1;
                    v.split(';')
                        .map(|c| {
                            let i = from + (c.len() - c.trim_start().len());
                            from += c.len() + 1;
                            (i, c.trim().to_string())
                        })
                        .filter(|(_, c)| !c.is_empty())
                        .collect()
                }
                Some((name, v)) if !request && name.eq_ignore_ascii_case("set-cookie") => {
                    let i = name.len() + 1 + (v.len() - v.trim_start().len());
                    vec![(i, v.trim().to_string())]
                }
                _ => vec![(0, text.to_string())],
            };
            for (i, value) in values {
                let Some((field, token)) = head_field(&text, n == 0, request, trailer, host, i)
                else {
                    continue;
                };
                let from = (at + i).min(head.len());
                let to = (from + value.len()).min(head.len());
                out.push(HeadHit {
                    matches: vec![self.pattern.hit(&field, head, from, to, n as u64 + 1)],
                    field,
                    token,
                    line: value.clone(),
                    value: Some(value),
                    hits: 1,
                });
            }
        }
        out
    }
}

/// Hide the credentials in a row of an export: the item's value, the match,
/// the URL and the detail.
fn hide_cells(h: &Hider, i: &Item, p: &Place, cells: &mut [Value]) {
    let hit = p.hit.as_ref();
    let kind = Kind::parse(i.kind).ok();
    let value = cells[1].as_str().unwrap_or_default().to_string();
    let (value, secret) = match kind {
        Some(Kind::Secret | Kind::Cookie) => (h.pair(&value), true),
        // Decoded, so a value can hold what would end it in a message.
        Some(Kind::Parameter) => match value.split_once('=') {
            Some((name, v)) => (format!("{name}={}", h.value(name, v)), h.names(name)),
            None => (h.text(&value), false),
        },
        _ => (h.text(&value), false),
    };
    cells[1] = json!(value);
    cells[2] = json!(hit.map(|m| match (&m.hidden, secret) {
        (Some(text), false) => text.clone(),
        _ => h.whole(&m.text),
    }));
    for c in [6, 13] {
        if let Value::String(s) = &mut cells[c] {
            h.string(s);
        }
    }
}

/// A 64-bit hash (FNV-1a) of a key. Alerts keep keys, so it is one that
/// never changes.
fn hash_of(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// Text cut to at most `max` bytes.
fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    format!("{}…", cut_plain(s, max))
}

fn cut_plain(s: &str, max: usize) -> &str {
    let mut i = max.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    &s[..i]
}

/// Matches in one header line.
struct HeadHit {
    field: String,
    token: bool,
    line: String,
    /// The header or cookie itself, when it is listed.
    value: Option<String>,
    hits: u64,
    matches: Vec<Hit>,
}

/// Headers that carry credentials.
fn is_token_header(name: &str) -> bool {
    matches!(
        name,
        "authorization"
            | "proxy-authorization"
            | "x-api-key"
            | "api-key"
            | "apikey"
            | "x-auth-token"
            | "x-access-token"
            | "x-csrf-token"
            | "x-xsrf-token"
            | "x-amz-security-token"
    )
}

/// What a match at `at` in a head's `line` is in, and whether that is a
/// cookie or a token; `None` for what the URL covers.
fn head_field(
    line: &str,
    first: bool,
    request: bool,
    trailer: bool,
    host: &str,
    at: usize,
) -> Option<(String, bool)> {
    if let Some(pseudo) = line.strip_prefix(':') {
        return (!request).then(|| {
            let name = pseudo.split(':').next().unwrap_or_default();
            (format!(":{name}"), false)
        });
    }
    if first && !trailer {
        return (!request).then(|| ("status line".into(), false));
    }
    let Some((name, value)) = line.split_once(':') else {
        return Some(("header".into(), false));
    };
    let lower = name.trim().to_ascii_lowercase();
    if request && lower == "host" && value.trim().starts_with(host) {
        return None;
    }
    let cookie = match lower.as_str() {
        "set-cookie" => Some(value),
        "cookie" => {
            let v = &line[name.len() + 1..];
            let at = at.saturating_sub(name.len() + 1);
            let mut from = 0;
            v.split(';').find(|p| {
                from += p.len() + 1;
                at < from
            })
        }
        _ => None,
    };
    if let Some(c) = cookie {
        let c = c.split(['=', ';']).next().unwrap_or_default().trim();
        return Some((format!("{}: {c}", name.trim()), true));
    }
    Some((name.trim().to_string(), is_token_header(&lower)))
}

/// The header and claims of the first JSON Web Token in `text`.
fn jwt_text(text: &str) -> Option<String> {
    let from = text.find("eyJ")?;
    let token = text[from..]
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .next()?;
    let mut parts = token.split('.');
    let mut decode = || {
        let p = parts.next()?;
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(p)
            .ok()?;
        String::from_utf8(b).ok()
    };
    let (head, claims) = (decode()?, decode()?);
    Some(format!("{head}.{claims}"))
}

/// The value of a head's `Content-Type`, with its parameters.
fn content_type_line(head: &[u8]) -> String {
    String::from_utf8_lossy(head)
        .lines()
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case("content-type")
                .then(|| v.trim().to_string())
        })
        .unwrap_or_default()
}

/// The parameters of a request, decoded: where, name and value.
fn params_of(
    target: &str,
    head: &[u8],
    content_type: &str,
    body: Option<&[u8]>,
) -> Vec<(&'static str, String, String)> {
    let mut out = Vec::new();
    let mut form = |loc: &'static str, text: &str| {
        for pair in text.split('&').filter(|p| !p.is_empty()) {
            let (n, v) = pair.split_once('=').unwrap_or((pair, ""));
            out.push((loc, url_decode(n), url_decode(v)));
        }
    };
    if let Some((_, q)) = target.split_once('?') {
        form("query", q.split('#').next().unwrap_or(q));
    }
    let Some(body) = body.filter(|b| !b.is_empty() && b.len() <= PARAM_BODY_MAX) else {
        return out;
    };
    let ct = content_type.to_ascii_lowercase();
    if ct.starts_with("application/x-www-form-urlencoded") {
        form("form", &String::from_utf8_lossy(body));
    } else if ct.contains("json") {
        if let Ok(v) = serde_json::from_slice::<Value>(body) {
            json_params("", &v, &mut out);
        }
    } else if ct.starts_with("multipart/")
        && let Some(at) = ct.find("boundary=")
    {
        let b = content_type[at + 9..]
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .trim_matches('"');
        multipart_params(&format!("--{b}"), body, &mut out);
    } else if ct.contains("xml") {
        xml_params(head, body, &mut out);
    }
    out
}

/// Elements with a text and attributes, as the active scanner names them.
fn xml_params(head: &[u8], body: &[u8], out: &mut Vec<(&'static str, String, String)>) {
    let only_xml = PointOptions {
        query: false,
        form: false,
        json: false,
        multipart: false,
        graphql: false,
        protobuf: false,
        ..Default::default()
    };
    let raw = [head, body].concat();
    let points = oxytalon_active::points(&raw, &only_xml);
    out.extend(points.into_iter().map(|p| ("xml", p.name, p.value)));
}

fn json_params(path: &str, v: &Value, out: &mut Vec<(&'static str, String, String)>) {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                json_params(&p, v, out);
            }
        }
        Value::Array(a) => {
            for v in a {
                json_params(&format!("{path}[]"), v, out);
            }
        }
        Value::String(s) => out.push(("json", path.into(), s.clone())),
        v => out.push(("json", path.into(), v.to_string())),
    }
}

fn multipart_params(boundary: &str, body: &[u8], out: &mut Vec<(&'static str, String, String)>) {
    let text = String::from_utf8_lossy(body);
    for part in text.split(boundary).skip(1) {
        let Some((head, value)) = part.split_once("\r\n\r\n") else {
            continue;
        };
        let attr = |a: &str| {
            let from = head.find(&format!(" {a}=\""))? + a.len() + 3;
            head[from..].split('"').next().map(str::to_string)
        };
        let Some(name) = attr("name") else { continue };
        // A file is its name: its contents are the body's.
        let value = attr("filename").unwrap_or_else(|| value.trim_end_matches("\r\n").into());
        out.push(("multipart", name, value));
    }
}

/// The module whose data a group is, when it can be switched off.
fn module_of(g: SearchGroup) -> Option<&'static str> {
    match g {
        SearchGroup::JsAssets | SearchGroup::JsItems => Some("jsminer"),
        SearchGroup::Components => Some(crate::vuln::MODULE),
        SearchGroup::Extracts => Some("highlighter"),
        SearchGroup::DomLeads => Some("browser"),
        SearchGroup::ApiOperations => Some("api"),
        _ => None,
    }
}

/// A saved search to create or change.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SaveSearchReq {
    /// Change this one; none: a new one.
    pub id: Option<i64>,
    pub name: String,
    pub search: SearchFor,
    pub alert: bool,
}

/// Which alerts to list.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SearchAlertsReq {
    pub search_id: Option<i64>,
    pub unseen: bool,
    pub limit: usize,
}

impl Engine {
    fn scan<'a>(
        &self,
        reader: &'a FlowReader,
        s: &SearchFor,
        per_kind: usize,
        budget: Duration,
    ) -> Result<Scan<'a>, Error> {
        let mut scan = Scan::new(reader, s, per_kind, budget)?;
        scan.scope = s.in_scope.then(|| self.connector.clone());
        Ok(scan)
    }

    /// The groups a search reads, in order, and what is left out because its
    /// module is off.
    fn search_groups(&self, kinds: &[Kind]) -> (Vec<SearchGroup>, Vec<String>) {
        let mut notes = Vec::new();
        let groups = SearchGroup::ALL
            .into_iter()
            .filter(|g| kinds.iter().any(|k| k.groups().contains(g)))
            .filter(|g| match module_of(*g) {
                Some(m) if !self.module_enabled(m) => {
                    let n = format!(
                        "not searched while the module {m} is off: {}",
                        g.name().replace('_', " ")
                    );
                    notes.push(n);
                    false
                }
                _ => true,
            })
            .collect();
        (groups, notes)
    }

    /// Search the project. A read; a person's first call is remembered in
    /// the search history. Blocks for up to the call's budget.
    pub fn global_search(
        &self,
        actor: &Origin,
        req: &GlobalSearchReq,
    ) -> Result<GlobalSearchReply, Error> {
        let budget = match req.budget_ms {
            0 => DEFAULT_BUDGET_MS,
            n => n.min(MAX_BUDGET_MS),
        };
        let per_kind = match req.per_kind {
            0 => DEFAULT_PER_KIND,
            n => n.min(MAX_PER_KIND),
        };
        let reader = self.store().flow_reader()?;
        let mut scan = self.scan(
            &reader,
            &req.search,
            per_kind,
            Duration::from_millis(budget),
        )?;
        let (groups, mut notes) = self.search_groups(&scan.kinds);
        let mut at = match &req.cursor {
            Some(c) => c.clone(),
            None => {
                let mut c = Cursor {
                    marks: search_bounds(&reader)?,
                    ..Default::default()
                };
                for g in &groups {
                    c.total += match &req.since {
                        // Rows are rarely deleted: near enough for progress.
                        Some(s) => (mark(&c.marks, *g) - mark(s, *g)).max(0) as u64,
                        None => reader.search_count(*g)?,
                    };
                }
                if !req.no_history && req.since.is_none() && !matches!(actor, Origin::Agent(_)) {
                    let spec = serde_json::to_value(&req.search)
                        .map_err(|e| Error::internal(e.to_string()))?;
                    c.history = Some(self.store().record_search(
                        actor,
                        &spec,
                        &label(&req.search),
                    )?);
                }
                c
            }
        };
        scan.counts = std::mem::take(&mut at.counts);
        scan.seen = std::mem::take(&mut at.seen);
        let from = match at.group.as_str() {
            "" => 0,
            name => groups
                .iter()
                .position(|g| g.name() == name)
                .ok_or_else(|| Error::invalid("the cursor belongs to another search"))?,
        };
        let mut next = None;
        for (i, g) in groups.iter().enumerate().skip(from) {
            // Up to what was there when the search began: the rest is for
            // whoever asks for what came in since.
            let mut span = Span::newest(DOC_PAGE);
            span.before = mark(&at.marks, *g) + 1;
            span.after = req.since.as_ref().map_or(0, |s| mark(s, *g));
            if i == from && at.before > 0 {
                span.before = at.before;
            } else if i > from && scan.late() {
                next = Some((*g, 0));
                break;
            }
            if let Some(before) = scan.group(*g, span)? {
                next = Some((*g, before));
                break;
            }
        }
        let scanned = at.scanned + scan.scanned;
        if scan.unreadable > 0 {
            notes.push(format!(
                "{} stored bodies could not be read and were not searched",
                scan.unreadable
            ));
        }
        let limited = scan
            .kinds
            .iter()
            .filter(|k| scan.full(**k))
            .map(|k| k.id().to_string())
            .collect();
        if next.is_none()
            && let Some(h) = at.history
        {
            self.store().finish_search(h, scan.counts.values().sum())?;
        }
        Ok(GlobalSearchReply {
            limited,
            scanned,
            total: at.total.max(scanned),
            done: next.is_none(),
            next: next.map(|(g, before)| Cursor {
                group: g.name().into(),
                before,
                scanned,
                total: at.total,
                counts: scan.counts.clone(),
                history: at.history,
                seen: std::mem::take(&mut scan.seen),
                marks: at.marks.clone(),
            }),
            marks: at.marks,
            items: scan.items,
            counts: scan.counts,
            notes,
        })
    }

    /// [`Engine::global_search`] with the kinds a search can name, as JSON.
    pub fn global_search_json(
        &self,
        actor: &Origin,
        req: &GlobalSearchReq,
    ) -> Result<Value, Error> {
        let mut v = serde_json::to_value(self.global_search(actor, req)?)
            .map_err(|e| Error::internal(e.to_string()))?;
        if req.cursor.is_none() {
            v["kinds"] = Kind::ALL
                .iter()
                .map(|k| {
                    json!({
                        "id": k.id(),
                        "title": k.title(),
                        // Searched only when named; listed without a text.
                        "named_only": k.is_part(),
                        "listable": k.is_listable(),
                    })
                })
                .collect();
        }
        Ok(v)
    }

    /// A search as a CSV file, one row per result (grouped: per place), at
    /// most [`EXPORT_PER_KIND`] results of a kind and about a minute's
    /// work; `complete` is false when there is more. Credentials are hidden
    /// unless they are asked for. The client writes the file. A read.
    pub fn search_export(&self, req: &SearchExportReq) -> Result<Value, Error> {
        let per_kind = match req.per_kind {
            0 => EXPORT_PER_KIND,
            n => n.min(EXPORT_PER_KIND),
        };
        let reader = self.store().flow_reader()?;
        let mut scan = self.scan(&reader, &req.search, per_kind, EXPORT_BUDGET)?;
        scan.value_max = VALUE_EXPORTED;
        scan.places_shown = usize::MAX;
        scan.places_max = EXPORT_PLACES;
        scan.pattern.hide = (!req.include_credentials).then(|| self.hider());
        let marks = search_bounds(&reader)?;
        let (groups, notes) = self.search_groups(&scan.kinds);
        let mut complete = true;
        for g in groups {
            let mut span = Span::newest(DOC_PAGE);
            span.before = mark(&marks, g) + 1;
            if scan.late() || scan.group(g, span)?.is_some() {
                complete = false;
                break;
            }
        }
        complete &= !scan.kinds.iter().any(|k| scan.full(*k));

        let mut columns = vec![
            "kind", "value", "match", "where", "line", "offset", "url", "host", "status", "count",
            "time", "flow", "target", "detail",
        ];
        if req.messages {
            columns.extend(["request_base64", "response_base64"]);
        }
        let mut out = String::new();
        let head: Vec<Value> = columns.iter().map(|c| json!(c)).collect();
        csv_line(&head, &mut out);
        let mut rows = 0;
        'items: for i in &scan.items {
            complete &= !i.more_places;
            let one = [Place {
                key: String::new(),
                target: i.target.clone(),
                detail: i.detail.clone(),
                host: i.host.clone(),
                ts_ms: i.ts_ms,
                count: i.count,
                hit: i.matches.first().cloned(),
            }];
            let places = if i.places.is_empty() {
                &one[..]
            } else {
                &i.places
            };
            for p in places {
                let flow = match p.target["type"].as_str() {
                    Some("flow") => p.target["id"].as_i64(),
                    _ => p.target["flow"].as_i64(),
                };
                // A grouped value has the URL of its first place only.
                let (mut url, mut status) = (i.url.clone(), i.status);
                if (req.messages || !i.places.is_empty())
                    && let Some(id) = flow
                    && let Some(f) = reader.search_flows(Span::newest(1), Some(&[id]))?.first()
                {
                    (url, status) = (f.url(), f.status);
                }
                let mut cells = vec![
                    json!(i.kind),
                    json!(if i.value.is_empty() {
                        &i.title
                    } else {
                        &i.value
                    }),
                    json!(p.hit.as_ref().map(|h| &h.text)),
                    json!(p.hit.as_ref().map(|h| &h.field)),
                    json!(p.hit.as_ref().map(|h| h.line)),
                    json!(p.hit.as_ref().map(|h| h.offset)),
                    json!(url),
                    json!(p.host),
                    json!(status),
                    json!(p.count),
                    json!(oxytalon_scan::report::rfc3339(p.ts_ms)),
                    json!(flow),
                    json!(p.target["type"]),
                    json!(p.detail),
                ];
                if let Some(h) = &scan.pattern.hide {
                    hide_cells(h, i, p, &mut cells);
                }
                if req.messages {
                    let f = flow.map(|id| reader.flow(id)).transpose()?;
                    for m in [
                        f.as_ref().map(|f| &f.request),
                        f.as_ref().and_then(|f| f.response.as_ref()),
                    ] {
                        cells.push(match m {
                            Some(m) => {
                                let mut body = reader.body(m.body_hash.as_deref())?;
                                let mut head = m.head.clone();
                                if let Some(h) = &scan.pattern.hide {
                                    body = h
                                        .body(&head, &body, m.body_truncated, self)
                                        .unwrap_or(body);
                                    head = h.bytes(&head);
                                }
                                json!(
                                    base64::engine::general_purpose::STANDARD
                                        .encode([head, body].concat())
                                )
                            }
                            None => Value::Null,
                        });
                    }
                }
                let before = out.len();
                csv_line(&cells, &mut out);
                if out.len() > EXPORT_BYTES {
                    out.truncate(before);
                    complete = false;
                    break 'items;
                }
                rows += 1;
            }
        }
        Ok(json!({
            "content": out,
            "rows": rows,
            "complete": complete,
            "notes": notes,
            "hidden": scan.pattern.hide.as_ref().map(Hider::said),
        }))
    }

    /// Past searches, the last used first.
    pub fn search_history_json(&self) -> Result<Value, Error> {
        Ok(json!({"history": self.store().search_history(200)?}))
    }

    /// Forget past searches (`ids` empty: all). People only, audited.
    pub fn clear_search_history(&self, actor: &Origin, ids: &[i64]) -> Result<Value, Error> {
        crate::agent::person_only(
            actor,
            oxytalon_model::Role::Tester,
            "clear the search history",
        )?;
        let n = self.store().clear_search_history(actor, ids)?;
        Ok(json!({"cleared": n}))
    }

    pub fn saved_searches_json(&self) -> Result<Value, Error> {
        Ok(json!({"saved": self.store().saved_searches()?}))
    }

    /// Create or change a saved search. With `alert`, matches in what is
    /// stored from now on are raised as alerts. People only, audited.
    pub fn save_search(&self, actor: &Origin, req: &SaveSearchReq) -> Result<SavedSearch, Error> {
        crate::agent::person_only(actor, oxytalon_model::Role::Tester, "save searches")?;
        let reader = self.store().flow_reader()?;
        // Refuses what could not be searched for.
        Scan::new(&reader, &req.search, 1, Duration::ZERO)?;
        let marks = search_bounds(&reader)?;
        let spec = serde_json::to_value(&req.search).map_err(|e| Error::internal(e.to_string()))?;
        let s = self
            .store()
            .save_search(actor, req.id, &req.name, &spec, req.alert, &marks)?;
        self.publish(actor, EventKind::SavedSearchesChanged);
        Ok(s)
    }

    /// Delete a saved search with its alerts. People only, audited.
    pub fn delete_saved_search(&self, actor: &Origin, id: i64) -> Result<(), Error> {
        crate::agent::person_only(actor, oxytalon_model::Role::Tester, "delete saved searches")?;
        self.store().delete_saved_search(actor, id)?;
        self.publish(actor, EventKind::SavedSearchesChanged);
        Ok(())
    }

    /// Alerts, newest first.
    pub fn search_alerts_json(&self, req: &SearchAlertsReq) -> Result<Value, Error> {
        let limit = match req.limit {
            0 => 200,
            n => n.min(1000),
        };
        let which = AlertSelection {
            ids: Vec::new(),
            search_id: req.search_id,
        };
        let store = self.store();
        Ok(json!({
            "alerts": store.search_alerts(&which, req.unseen, limit)?,
            "unseen": store.saved_searches()?.iter().map(|s| s.unseen).sum::<i64>(),
        }))
    }

    /// Mark alerts as seen, or delete them (audited). People only.
    pub fn resolve_search_alerts(
        &self,
        actor: &Origin,
        which: &AlertSelection,
        delete: bool,
    ) -> Result<Value, Error> {
        crate::agent::person_only(
            actor,
            oxytalon_model::Role::Tester,
            "mark or clear search alerts",
        )?;
        let n = if delete {
            self.store().clear_search_alerts(actor, which)?
        } else {
            self.store().see_search_alerts(which)?
        };
        if n > 0 {
            self.publish(actor, EventKind::SavedSearchesChanged);
        }
        Ok(json!({"changed": n}))
    }

    /// Let every watching saved search look at what came in up to `bounds`.
    fn check_search_alerts(&self, bounds: &SearchMarks) -> Result<(), Error> {
        let watching: Vec<SavedSearch> = self
            .store()
            .saved_searches()?
            .into_iter()
            .filter(|s| s.alert)
            .collect();
        if watching.is_empty() {
            return Ok(());
        }
        let reader = self.store().flow_reader()?;
        // Values are extracted some time after their flow is stored: wait
        // until the scanner has caught up, so none is passed over.
        let extracted = self.passive_queue_empty();
        for s in watching {
            let (found, marks, error) = match self.search_new(&reader, &s, bounds, extracted) {
                // Past ALERTS_PER_LOOK of a kind the rest is passed over:
                // a search that common is no alert.
                Ok((found, marks)) => (found, marks, None),
                Err(e) => (Vec::new(), s.marks.clone(), Some(e.message)),
            };
            if marks == s.marks && error == s.error {
                continue;
            }
            let new = self
                .store()
                .record_search_alerts(&s, &found, &marks, error.as_deref())?;
            if new > 0 {
                self.publish(
                    &Origin::System,
                    EventKind::SearchAlert {
                        search_id: s.id,
                        name: s.name.clone(),
                        new,
                    },
                );
            }
        }
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    fn search_new(
        &self,
        reader: &FlowReader,
        s: &SavedSearch,
        bounds: &SearchMarks,
        extracted: bool,
    ) -> Result<(Vec<(String, Value, u64)>, SearchMarks), Error> {
        let spec: SearchFor = serde_json::from_value(s.spec.clone())
            .map_err(|e| Error::invalid(format!("the saved search cannot be read: {e}")))?;
        let mut scan = self.scan(reader, &spec, ALERTS_PER_LOOK, ALERT_BUDGET)?;
        let mut marks = s.marks.clone();
        for g in self.search_groups(&scan.kinds).0 {
            let after = marks.get(g.name()).copied().unwrap_or(0);
            let bound = bounds.get(g.name()).copied().unwrap_or(0);
            if bound <= after || (g == SearchGroup::Extracts && !extracted) {
                continue;
            }
            let span = Span {
                after,
                before: bound + 1,
                newest_first: false,
                limit: DOC_PAGE,
            };
            let stopped = scan.group(g, span)?;
            marks.insert(g.name().into(), stopped.unwrap_or(bound));
            if scan.late() {
                break;
            }
        }
        let found = scan
            .items
            .into_iter()
            .map(|i| {
                let v = serde_json::to_value(&i).map_err(|e| Error::internal(e.to_string()))?;
                Ok((i.key, v, i.count))
            })
            .collect::<Result<_, Error>>()?;
        Ok((found, marks))
    }
}

/// A search in the history: its text, or what it lists.
fn label(s: &SearchFor) -> String {
    if !s.text.is_empty() {
        return s.text.clone();
    }
    let kinds: Vec<&str> = s
        .kinds
        .iter()
        .filter_map(|k| Kind::parse(k).ok())
        .map(Kind::title)
        .collect();
    format!("All: {}", kinds.join(", "))
}

fn mark(marks: &SearchMarks, g: SearchGroup) -> i64 {
    marks.get(g.name()).copied().unwrap_or(0)
}

/// The newest row of every group.
fn search_bounds(reader: &FlowReader) -> Result<SearchMarks, Error> {
    SearchGroup::ALL
        .into_iter()
        .map(|g| Ok((g.name().to_string(), reader.search_max(g)?)))
        .collect()
}

/// Watch for new matches of the saved searches with alerts on. Every tick
/// looks at what was there a tick ago: a flow gets its component and job
/// just after it is stored, and a filter may ask for them.
pub(crate) fn start(engine: &Arc<Engine>) {
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(watch(Arc::downgrade(engine)));
    }
}

async fn watch(weak: Weak<Engine>) {
    let mut bounds: Option<SearchMarks> = None;
    loop {
        tokio::time::sleep(ALERT_TICK).await;
        let Some(engine) = weak.upgrade() else {
            return;
        };
        let last = bounds.take();
        let looked = tokio::task::spawn_blocking(move || {
            if let Some(b) = &last {
                engine.check_search_alerts(b)?;
            }
            let reader = engine.store().flow_reader()?;
            search_bounds(&reader)
        })
        .await;
        match looked {
            Ok(Ok(b)) => bounds = Some(b),
            Ok(Err(e)) => tracing::warn!("search alerts: {}", e.message),
            Err(e) => tracing::warn!("search alerts: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pat(text: &str, mode: Mode, case: bool) -> Result<Pattern, Error> {
        Pattern::new(&SearchFor {
            text: text.into(),
            mode,
            case_sensitive: case,
            ..Default::default()
        })
    }

    #[test]
    fn patterns_match_text_regex_and_bytes() {
        let hay = "x\nToken ÄB \u{0}\r\n".as_bytes();
        let p = pat("token", Mode::Text, false).unwrap();
        let (n, h) = p.hits("f", hay);
        assert_eq!((n, h[0].offset, h[0].line), (1, 2, 2));
        assert_eq!(
            (
                h[0].before.as_str(),
                h[0].text.as_str(),
                h[0].after.as_str()
            ),
            ("x ", "Token", " ÄB \\x00 ")
        );
        assert_eq!(pat("token", Mode::Text, true).unwrap().hits("f", hay).0, 0);
        assert_eq!(pat("äb", Mode::Text, false).unwrap().hits("f", hay).0, 1);
        assert_eq!(
            pat("a.b", Mode::Text, false).unwrap().hits("f", b"axb").0,
            0
        );
        assert_eq!(
            pat("A.B", Mode::Regex, false).unwrap().hits("f", b"axb").0,
            1
        );

        let bin = b"\x00\xde\xad\x0a\xefz";
        for ok in ["de ad ?? ef", "0xDEAD", "\\xde\\xad", "de:ad:0a"] {
            let (n, h) = pat(ok, Mode::Hex, false).unwrap().hits("f", bin);
            assert_eq!((n, h[0].offset), (1, 1), "{ok}");
        }
        assert_eq!(
            pat("dead", Mode::Hex, false).unwrap().hits("f", bin).1[0].text,
            "de ad"
        );
        for bad in [" ", "d", "zz", "??", "de a"] {
            assert!(pat(bad, Mode::Hex, false).is_err(), "{bad}");
        }
        for bad in ["(", "x*", "(?=a)"] {
            assert!(pat(bad, Mode::Regex, false).is_err(), "{bad}");
        }
    }

    #[test]
    fn head_lines_are_told_apart() {
        let f = |line: &str, at: usize| head_field(line, false, true, false, "a.test", at);
        assert_eq!(
            f("Cookie: a=1; sid=xyz", 14).unwrap(),
            ("Cookie: sid".into(), true)
        );
        assert_eq!(
            f("Cookie: a=1; sid=xyz", 9).unwrap(),
            ("Cookie: a".into(), true)
        );
        assert_eq!(
            f("Set-Cookie: s=1; Path=/x", 20).unwrap(),
            ("Set-Cookie: s".into(), true)
        );
        assert_eq!(
            f("Authorization: Bearer x", 20).unwrap(),
            ("Authorization".into(), true)
        );
        assert_eq!(f("Accept: x", 8).unwrap(), ("Accept".into(), false));
        // The URL covers these.
        assert_eq!(f("Host: a.test:81", 7), None);
        assert_eq!(f(":path: /x", 7), None);
        assert_eq!(f("Host: evil.test", 7).unwrap(), ("Host".into(), false));
        assert_eq!(
            head_field("GET /x HTTP/1.1", true, true, false, "a", 5),
            None
        );
        assert_eq!(
            head_field("HTTP/1.1 500 Oops", true, false, false, "a", 13)
                .unwrap()
                .0,
            "status line"
        );
    }

    #[test]
    fn parameters_are_decoded() {
        let p = params_of("/a?q=%3Cb%3E&flag", b"", "", None);
        assert_eq!(
            p,
            [
                ("query", "q".into(), "<b>".into()),
                ("query", "flag".into(), String::new())
            ]
        );
        let p = params_of(
            "/",
            b"",
            "application/json",
            Some(br#"{"u":{"ids":[7]},"n":"x"}"#),
        );
        assert!(p.contains(&("json", "u.ids[]".into(), "7".into())));
        assert!(p.contains(&("json", "n".into(), "x".into())));
        let body = b"--AbC\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhi\r\n--AbC\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\n\r\nDATA\r\n--AbC--\r\n";
        assert_eq!(
            params_of("/", b"", "multipart/form-data; boundary=AbC", Some(body)),
            [
                ("multipart", "note".into(), "hi".into()),
                ("multipart", "f".into(), "a.png".into())
            ]
        );
        let head = b"POST / HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n";
        let xml = Some(&br#"<o id="7"><n>x</n></o>"#[..]);
        assert_eq!(
            params_of("/", head, "application/xml", xml),
            [
                ("xml", "o.@id".into(), "7".into()),
                ("xml", "o.n".into(), "x".into())
            ]
        );
    }

    #[test]
    fn json_web_tokens_are_read() {
        // {"alg":"none"} . {"sub":"admin"}
        let t = "Authorization: Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.";
        assert_eq!(jwt_text(t).unwrap(), r#"{"alg":"none"}.{"sub":"admin"}"#);
        assert_eq!(jwt_text("Cookie: x=eyJub3Q"), None);
    }
}
