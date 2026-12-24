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
//! A search is a read: nothing is sent or audited. People's searches are
//! remembered in the search history; saved searches are person-only and
//! audited. A saved search can watch for new matches: see [`start`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use base64::Engine as _;
use oxytalon_active::encode::{percent_decode, url_decode};
use oxytalon_model::{Error, Origin};
pub use oxytalon_store::{AlertSelection, SavedSearch};
use oxytalon_store::{
    FlowReader, Page, Query, SearchDoc, SearchFlow, SearchGroup, SearchMarks, Span,
};
use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::agent::human_only;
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
    Finding,
    Comment,
    Note,
    Workflow,
    Job,
    Organizer,
    Replay,
}

impl Kind {
    pub const ALL: [Kind; 17] = [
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
        Kind::Finding,
        Kind::Comment,
        Kind::Note,
        Kind::Workflow,
        Kind::Job,
        Kind::Organizer,
        Kind::Replay,
    ];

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
            Kind::Finding => "finding",
            Kind::Comment => "comment",
            Kind::Note => "note",
            Kind::Workflow => "workflow",
            Kind::Job => "job",
            Kind::Organizer => "organizer",
            Kind::Replay => "replay",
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
            Kind::Finding => "Findings",
            Kind::Comment => "Comments",
            Kind::Note => "Notes",
            Kind::Workflow => "Workflows",
            Kind::Job => "Jobs and results",
            Kind::Organizer => "Organizer",
            Kind::Replay => "Replay",
        }
    }

    fn groups(self) -> &'static [SearchGroup] {
        use SearchGroup as G;
        match self {
            Kind::Url => &[G::ApiOperations, G::Flows],
            Kind::Header | Kind::Parameter | Kind::Cookie | Kind::Request | Kind::Response => {
                &[G::Flows]
            }
            Kind::WebSocket => &[G::WebSockets],
            Kind::Js => &[G::JsAssets, G::JsItems],
            Kind::Secret => &[G::JsItems, G::Extracts],
            Kind::Component => &[G::Components],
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
}

/// What to look for and where.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SearchFor {
    pub text: String,
    pub mode: Mode,
    /// Text and regular expressions ignore case unless this is on.
    pub case_sensitive: bool,
    /// Kinds of result ([`Kind::id`]); empty: every kind.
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
    /// How often it was seen; the target is the newest.
    pub count: u64,
    /// Matches in the newest one, and the first [`MATCHES_SHOWN`] of them.
    pub hits: u64,
    pub matches: Vec<Hit>,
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A compiled search text.
struct Pattern {
    re: Regex,
    /// Show matches in hexadecimal.
    hex: bool,
}

impl Pattern {
    fn new(s: &SearchFor) -> Result<Self, Error> {
        if s.text.is_empty() {
            return Err(Error::invalid("the search text is empty"));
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
            re,
            hex: s.mode == Mode::Hex,
        })
    }

    /// The matches in `hay`, the first few in full.
    fn hits(&self, field: &str, hay: &[u8]) -> (u64, Vec<Hit>) {
        let mut out = Vec::new();
        let mut n = 0;
        let (mut line, mut counted) = (1, 0);
        for m in self
            .re
            .find_iter(hay)
            .filter(|m| !m.is_empty())
            .take(MATCHES_COUNTED)
        {
            n += 1;
            if out.len() < MATCHES_SHOWN {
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
        let mut text = if self.hex {
            let pairs: Vec<String> = hay[start..shown]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            pairs.join(" ")
        } else {
            printable(&hay[start..shown])
        };
        if shown < end {
            text.push('…');
        }
        Hit {
            field: field.into(),
            offset: start as u64,
            length: (end - start) as u64,
            line,
            before: printable(&hay[lo..start]),
            text,
            after: printable(&hay[end..hi]),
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
        if kinds.is_empty() {
            kinds = Kind::ALL.to_vec();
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

    fn add(&mut self, item: Item) {
        if let Some(i) = self.index.get(&item.key) {
            self.items[*i].count += item.count;
            return;
        }
        *self.counts.entry(item.kind.into()).or_default() += 1;
        self.index.insert(item.key.clone(), self.items.len());
        self.items.push(item);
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
        matches.truncate(MATCHES_SHOWN);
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
            ts_ms: d.ts_ms,
            count: 1,
            hits,
            matches,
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
            ts_ms: f.started_ms,
            count: 1,
            hits: 0,
            matches: Vec::new(),
        };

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
                    let matched = h.matches.first().map_or("", |m| m.text.as_str());
                    let mut i = item(
                        kind,
                        format!("{}:{side}:{}:{matched}", f.host, h.field),
                        if request {
                            "request.head"
                        } else {
                            "response.head"
                        },
                        printable(h.line.as_bytes()),
                        format!(
                            "{side} {what} of {} {endpoint}, flow #{}{by}",
                            f.method, f.id
                        ),
                    );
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
            for (loc, name, value) in params_of(&f.target, &ct, request_body.as_deref()) {
                let text = format!("{name}={value}");
                let (hits, matches) = self.pattern.hits(&format!("{loc} {name}"), text.as_bytes());
                if hits == 0 {
                    continue;
                }
                let matched = matches.first().map_or("", |m| m.text.as_str());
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

    /// Matches in a head, by line. The request line, the pseudo-headers that
    /// make it up in HTTP/2 and a `Host` that only names the target are
    /// left to the URL.
    fn head_hits(&self, head: &[u8], request: bool, trailer: bool, host: &str) -> Vec<HeadHit> {
        let mut out: Vec<HeadHit> = Vec::new();
        let (mut line_no, mut counted) = (1, 0);
        for m in self
            .pattern
            .re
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
                    if o.matches.len() < MATCHES_SHOWN {
                        o.matches.push(h);
                    }
                }
                None => out.push(HeadHit {
                    field,
                    token,
                    line: line.to_string(),
                    hits: 1,
                    matches: vec![h],
                }),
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
                        hits,
                        matches,
                    });
                }
            }
        }
        out
    }
}

/// Matches in one header line.
struct HeadHit {
    field: String,
    token: bool,
    line: String,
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
    }
    out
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
        let mut scan = Scan::new(
            &reader,
            &req.search,
            per_kind,
            Duration::from_millis(budget),
        )?;
        let (groups, mut notes) = self.search_groups(&scan.kinds);
        let mut at = match &req.cursor {
            Some(c) => c.clone(),
            None => {
                let mut c = Cursor::default();
                for g in &groups {
                    c.total += reader.search_count(*g)?;
                }
                if !req.no_history && !matches!(actor, Origin::Agent(_)) {
                    let spec = serde_json::to_value(&req.search)
                        .map_err(|e| Error::internal(e.to_string()))?;
                    c.history = Some(self.store().record_search(actor, &spec, &req.search.text)?);
                }
                c
            }
        };
        scan.counts = std::mem::take(&mut at.counts);
        let from = match at.group.as_str() {
            "" => 0,
            name => groups
                .iter()
                .position(|g| g.name() == name)
                .ok_or_else(|| Error::invalid("the cursor belongs to another search"))?,
        };
        let mut next = None;
        for (i, g) in groups.iter().enumerate().skip(from) {
            let mut span = Span::newest(DOC_PAGE);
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
            }),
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
                .map(|k| json!({"id": k.id(), "title": k.title()}))
                .collect();
        }
        Ok(v)
    }

    /// Past searches, the last used first.
    pub fn search_history_json(&self) -> Result<Value, Error> {
        Ok(json!({"history": self.store().search_history(200)?}))
    }

    /// Forget past searches (`ids` empty: all). People only, audited.
    pub fn clear_search_history(&self, actor: &Origin, ids: &[i64]) -> Result<Value, Error> {
        human_only(actor, "clear the search history")?;
        let n = self.store().clear_search_history(actor, ids)?;
        Ok(json!({"cleared": n}))
    }

    pub fn saved_searches_json(&self) -> Result<Value, Error> {
        Ok(json!({"saved": self.store().saved_searches()?}))
    }

    /// Create or change a saved search. With `alert`, matches in what is
    /// stored from now on are raised as alerts. People only, audited.
    pub fn save_search(&self, actor: &Origin, req: &SaveSearchReq) -> Result<SavedSearch, Error> {
        human_only(actor, "save searches")?;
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
        human_only(actor, "delete saved searches")?;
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
        human_only(actor, "mark or clear search alerts")?;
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
        let mut scan = Scan::new(reader, &spec, ALERTS_PER_LOOK, ALERT_BUDGET)?;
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
        for bad in ["", "d", "zz", "??", "de a"] {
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
        let p = params_of("/a?q=%3Cb%3E&flag", "", None);
        assert_eq!(
            p,
            [
                ("query", "q".into(), "<b>".into()),
                ("query", "flag".into(), String::new())
            ]
        );
        let p = params_of(
            "/",
            "application/json",
            Some(br#"{"u":{"ids":[7]},"n":"x"}"#),
        );
        assert!(p.contains(&("json", "u.ids[]".into(), "7".into())));
        assert!(p.contains(&("json", "n".into(), "x".into())));
        let body = b"--AbC\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhi\r\n--AbC\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\n\r\nDATA\r\n--AbC--\r\n";
        assert_eq!(
            params_of("/", "multipart/form-data; boundary=AbC", Some(body)),
            [
                ("multipart", "note".into(), "hi".into()),
                ("multipart", "f".into(), "a.png".into())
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
