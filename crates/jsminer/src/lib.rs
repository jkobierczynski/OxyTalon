//! JS Miner: what a JavaScript asset tells about the application behind it.
//! From one script (or the inline scripts of a page, or a source map and the
//! original files it carries) it pulls out endpoints and API routes,
//! parameter names, hosts, GraphQL operations, secrets, source-map
//! references, the script files loaded later and client-side weaknesses (DOM XSS sinks fed by sources,
//! `message` handlers without an origin check, tokens kept in web storage).
//!
//! This crate is pure: no I/O, no JavaScript engine. [`analyze`] lexes the
//! script ([`lex`]) and runs heuristic extractors over the token stream.
//! The engine runs it on the passive worker, stores the [`Item`]s and turns
//! the [`Hint`]s into findings; the general secret patterns of
//! `oxytalon-scan` are run by the engine too, this crate adds the kinds that
//! only make sense in JavaScript.
//!
//! Everything is bounded by [`Limits`]: the analysed size, the number of
//! tokens and the number of items.

use std::collections::BTreeMap;

use oxytalon_model::{Confidence, Severity};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub mod chunks;
mod endpoints;
mod graphql;
pub mod html;
pub mod lex;
mod secrets;
pub mod sourcemap;
pub mod unpack;
mod weakness;

#[cfg(test)]
mod tests;

pub use html::{inline_scripts, is_js_type};
pub use sourcemap::{SourceMap, parse_map, resolve_url};

/// Default most bytes of one asset analysed (8 MiB); the rest is skipped
/// and the report says so.
pub const MAX_ASSET: usize = 8 << 20;
/// Default most items kept per asset.
pub const MAX_ITEMS: usize = 20_000;
/// Default most tokens lexed per asset.
pub const MAX_TOKENS: usize = 4_000_000;
/// Longest item value kept, in bytes.
pub const MAX_VALUE: usize = 2048;
/// Snippet width on each side of an item, in bytes.
const SNIPPET: usize = 60;

/// Bounds for one analysis.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_items: usize,
    pub max_tokens: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_bytes: MAX_ASSET,
            max_items: MAX_ITEMS,
            max_tokens: MAX_TOKENS,
        }
    }
}

/// What an asset is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    /// A script served on its own.
    Script,
    /// The inline `<script>` blocks of an HTML page.
    Inline,
    /// A source map.
    Map,
    /// An original file carried in a source map's `sourcesContent`.
    Source,
}

impl AssetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AssetKind::Script => "script",
            AssetKind::Inline => "inline",
            AssetKind::Map => "map",
            AssetKind::Source => "source",
        }
    }

    pub fn parse(s: &str) -> Option<AssetKind> {
        Some(match s {
            "script" => AssetKind::Script,
            "inline" => AssetKind::Inline,
            "map" => AssetKind::Map,
            "source" => AssetKind::Source,
            _ => return None,
        })
    }
}

/// One asset to analyse. `url` resolves relative references (source maps,
/// relative endpoints are kept as written).
#[derive(Debug, Clone, Copy)]
pub struct Asset<'a> {
    pub url: &'a str,
    pub kind: AssetKind,
    pub body: &'a [u8],
}

/// What an item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Endpoint,
    Param,
    Host,
    Graphql,
    Secret,
    Sourcemap,
    Weakness,
    /// A script file the application loads later ([`chunks`]).
    Chunk,
}

impl ItemKind {
    pub const ALL: [ItemKind; 8] = [
        ItemKind::Endpoint,
        ItemKind::Param,
        ItemKind::Host,
        ItemKind::Graphql,
        ItemKind::Secret,
        ItemKind::Sourcemap,
        ItemKind::Weakness,
        ItemKind::Chunk,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ItemKind::Endpoint => "endpoint",
            ItemKind::Param => "param",
            ItemKind::Host => "host",
            ItemKind::Graphql => "graphql",
            ItemKind::Secret => "secret",
            ItemKind::Sourcemap => "sourcemap",
            ItemKind::Weakness => "weakness",
            ItemKind::Chunk => "chunk",
        }
    }

    pub fn parse(s: &str) -> Option<ItemKind> {
        ItemKind::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

/// Something found in an asset. Unique per kind and value within one
/// report; the position is the first place it was seen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    pub kind: ItemKind,
    pub value: String,
    /// 1-based line and column (in bytes) in the analysed text.
    pub line: u32,
    pub col: u32,
    /// The text around it, on one line.
    pub snippet: String,
    /// Kind-specific details: `method`, `call`, `from`, `secret`,
    /// `weakness`, `internal`, ...
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub extra: Map<String, Value>,
}

/// A result worth a finding. `check` is the finding's check id
/// (`jsminer/dom-xss`, `jsminer/secret/sentry-dsn`, ...).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hint {
    pub check: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    /// The value it is about (unredacted; the engine redacts evidence).
    pub value: String,
    pub detail: String,
    pub line: u32,
    pub col: u32,
    pub snippet: String,
}

/// Everything found in one asset.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub items: Vec<Item>,
    pub hints: Vec<Hint>,
    /// The source map this script names (`sourceMappingURL`), resolved
    /// against the asset's URL. `None` for inline `data:` maps.
    pub map_url: Option<String>,
    /// An inline (`data:`) source map, decoded, to be analysed as a map.
    #[serde(skip)]
    pub inline_map: Option<Vec<u8>>,
    /// For a map: the original files it carries, to be analysed as
    /// [`AssetKind::Source`] assets.
    #[serde(skip)]
    pub sources: Vec<SourceFile>,
    /// The chunk ids a webpack application's code loads (`r.e(12)`), for
    /// the open names of another script ([`chunks::fill`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunk_ids: Vec<String>,
    /// Bytes analysed.
    pub analysed: usize,
    /// A limit cut the analysis short.
    pub truncated: bool,
    pub notes: Vec<String>,
}

impl Report {
    /// The items of one kind.
    pub fn of(&self, kind: ItemKind) -> impl Iterator<Item = &Item> {
        self.items.iter().filter(move |i| i.kind == kind)
    }

    /// The values of one kind.
    pub fn values(&self, kind: ItemKind) -> Vec<&str> {
        self.of(kind).map(|i| i.value.as_str()).collect()
    }
}

/// An original file carried in a source map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFile {
    /// The path as the map names it (`webpack:///src/api.ts`).
    pub path: String,
    pub content: String,
}

/// Is this response a JavaScript asset, an HTML page (for its inline
/// scripts) or a source map? Judged from the content type, the URL path and
/// the start of the body.
pub fn classify(content_type: &str, path: &str, body: &[u8]) -> Option<AssetKind> {
    let ct = content_type.to_ascii_lowercase();
    let mt = ct.split(';').next().unwrap_or("").trim();
    let file = path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let head = &body[..body.len().min(512)];
    let head = String::from_utf8_lossy(head);
    let head = head.trim_start_matches('\u{feff}').trim_start();
    if file.ends_with(".map")
        || mt == "application/source-map"
        || (head.starts_with('{')
            && (mt.contains("json") || mt.is_empty() || mt == "text/plain")
            && sourcemap::looks_like_map(body))
    {
        return sourcemap::looks_like_map(body).then_some(AssetKind::Map);
    }
    if mt.contains("javascript") || mt.contains("ecmascript") || mt == "text/jsx" {
        return Some(AssetKind::Script);
    }
    if mt.contains("html") {
        return Some(AssetKind::Inline);
    }
    let js_file = [".js", ".mjs", ".cjs", ".jsx"]
        .iter()
        .any(|e| file.ends_with(e));
    if js_file && (mt.is_empty() || mt.starts_with("text/") || mt == "application/octet-stream") {
        return Some(AssetKind::Script);
    }
    None
}

/// Analyse one asset.
pub fn analyze(asset: &Asset<'_>, limits: &Limits) -> Report {
    let mut body = asset.body;
    let mut report = Report::default();
    if body.len() > limits.max_bytes {
        body = &body[..limits.max_bytes];
        report.truncated = true;
        report.notes.push(format!(
            "only the first {} of {} bytes were analysed",
            limits.max_bytes,
            asset.body.len()
        ));
    }
    let text = String::from_utf8_lossy(body);
    report.analysed = body.len();
    match asset.kind {
        AssetKind::Map => sourcemap::analyze_map(asset.url, &text, limits, &mut report),
        AssetKind::Inline => {
            let mut c = Collector::new(&text, limits.max_items);
            let next = chunks::next_base(&text);
            for (offset, script) in inline_scripts(&text) {
                c.base = offset;
                let at = Place::Page(next.as_deref().unwrap_or("/_next/"));
                script_into(asset.url, at, script, limits, &mut c, &mut report);
            }
            c.finish(&mut report);
        }
        AssetKind::Script | AssetKind::Source => {
            let mut c = Collector::new(&text, limits.max_items);
            let at = match asset.kind {
                AssetKind::Source => Place::Source,
                _ => Place::File,
            };
            script_into(asset.url, at, &text, limits, &mut c, &mut report);
            c.finish(&mut report);
        }
    }
    report
}

/// Where a script is, which decides what its relative paths mean.
#[derive(Clone, Copy)]
enum Place<'a> {
    /// A file of its own.
    File,
    /// In an HTML page, with the base of its Next.js files.
    Page(&'a str),
    /// An original file from a source map: its imports name source files,
    /// not files on the server.
    Source,
}

/// Run every extractor over one script into `c`.
fn script_into(
    url: &str,
    at: Place<'_>,
    src: &str,
    limits: &Limits,
    c: &mut Collector<'_>,
    r: &mut Report,
) {
    let lexed = lex::lex(src, limits.max_tokens);
    if lexed.truncated {
        r.truncated = true;
        r.notes
            .push(format!("stopped after {} tokens", limits.max_tokens));
    }
    let cx = Cx::new(&lexed);
    endpoints::run(&cx, c);
    graphql::run(&cx, c);
    secrets::run(&cx, c);
    weakness::run(&cx, c);
    sourcemap::references(url, &cx, c, r);
    match at {
        Place::File => chunks::run(url, None, &cx, c, r),
        Place::Page(next) => chunks::run(url, Some(next), &cx, c, r),
        Place::Source => {}
    }
}

/// The lexed script with call structure: matching brackets.
pub(crate) struct Cx<'a> {
    pub lx: &'a lex::Lexed<'a>,
    /// For each opening bracket token, the index of its closing one.
    close: Vec<Option<usize>>,
    /// For each closing bracket token, the index of its opening one.
    open: Vec<Option<usize>>,
}

impl<'a> Cx<'a> {
    fn new(lx: &'a lex::Lexed<'a>) -> Self {
        let mut close = vec![None; lx.tokens.len()];
        let mut opens = vec![None; lx.tokens.len()];
        let mut stack: Vec<(usize, &str)> = Vec::new();
        #[allow(clippy::needless_range_loop)]
        for i in 0..lx.tokens.len() {
            if lx.tokens[i].kind != lex::Kind::Punct {
                continue;
            }
            let t = lx.text(i);
            match t {
                "(" | "[" | "{" => stack.push((i, t)),
                ")" | "]" | "}" => {
                    let want = match t {
                        ")" => "(",
                        "]" => "[",
                        _ => "{",
                    };
                    // Pop to the matching opener; a stray closer is ignored.
                    if let Some(pos) = stack.iter().rposition(|(_, o)| *o == want) {
                        let (open, _) = stack[pos];
                        stack.truncate(pos);
                        close[open] = Some(i);
                        opens[i] = Some(open);
                    }
                }
                _ => {}
            }
        }
        Cx {
            lx,
            close,
            open: opens,
        }
    }

    pub fn len(&self) -> usize {
        self.lx.tokens.len()
    }

    pub fn kind(&self, i: usize) -> Option<lex::Kind> {
        self.lx.tokens.get(i).map(|t| t.kind)
    }

    pub fn text(&self, i: usize) -> &'a str {
        if i < self.lx.tokens.len() {
            self.lx.text(i)
        } else {
            ""
        }
    }

    pub fn tok(&self, i: usize) -> &lex::Token {
        &self.lx.tokens[i]
    }

    /// Is token `i` this punctuation?
    pub fn is(&self, i: usize, p: &str) -> bool {
        self.kind(i) == Some(lex::Kind::Punct) && self.text(i) == p
    }

    /// Is token `i` this identifier?
    pub fn ident(&self, i: usize, name: &str) -> bool {
        self.kind(i) == Some(lex::Kind::Ident) && self.text(i) == name
    }

    /// The literal value of a string or template token.
    pub fn literal(&self, i: usize) -> Option<&'a str> {
        let t = self.lx.tokens.get(i)?;
        matches!(t.kind, lex::Kind::Str | lex::Kind::Template).then_some(t.value.as_str())
    }

    /// The closing bracket of the opener at `i`.
    pub fn close(&self, i: usize) -> Option<usize> {
        self.close.get(i).copied().flatten()
    }

    /// The opening bracket of the closer at `i`.
    pub fn open(&self, i: usize) -> Option<usize> {
        self.open.get(i).copied().flatten()
    }

    /// The member chain ending at token `end` (`axios.post`, `this.http.get`),
    /// with the index of its first token.
    pub fn chain_before(&self, end: usize) -> Option<(usize, String)> {
        if self.kind(end) != Some(lex::Kind::Ident) {
            return None;
        }
        let mut start = end;
        while start >= 2
            && (self.is(start - 1, ".") || self.is(start - 1, "?."))
            && self.kind(start - 2) == Some(lex::Kind::Ident)
        {
            start -= 2;
        }
        let parts: Vec<&str> = (start..=end).step_by(2).map(|i| self.text(i)).collect();
        Some((start, parts.join(".")))
    }

    /// Split the arguments of the call whose `(` is at `open`: the token
    /// ranges between depth-0 commas.
    pub fn args(&self, open: usize) -> Vec<(usize, usize)> {
        let Some(close) = self.close(open) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut from = open + 1;
        let mut i = open + 1;
        while i < close {
            if let Some(c) = self.close(i) {
                i = c + 1;
                continue;
            }
            if self.is(i, ",") {
                out.push((from, i));
                from = i + 1;
            }
            i += 1;
        }
        if from < close {
            out.push((from, close));
        }
        out
    }

    /// The direct keys of the object literal whose `{` is at `open`, each
    /// with its key token and the token range of its value (empty for a
    /// shorthand property).
    pub fn object_keys(&self, open: usize) -> Vec<(String, usize, (usize, usize))> {
        let Some(close) = self.close(open) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut i = open + 1;
        while i < close {
            let key = match self.kind(i) {
                Some(lex::Kind::Ident) => Some(self.text(i).to_string()),
                Some(lex::Kind::Str) => Some(self.tok(i).value.clone()),
                Some(lex::Kind::Num) => Some(self.text(i).to_string()),
                _ => None,
            };
            // Find the end of this property: the next depth-0 comma.
            let mut j = i;
            while j < close && !self.is(j, ",") {
                j = self.close(j).map_or(j + 1, |c| c + 1);
            }
            if let Some(k) = key {
                if self.is(i + 1, ":") {
                    out.push((k, i, (i + 2, j)));
                } else if i + 1 == j && self.kind(i) == Some(lex::Kind::Ident) {
                    out.push((k, i, (j, j)));
                }
            }
            i = j + 1;
        }
        out
    }

    /// The byte offset of token `i`.
    pub fn offset(&self, i: usize) -> usize {
        self.lx.tokens.get(i).map_or(0, |t| t.start)
    }
}

/// Collects items (unique per kind and value) and hints, with positions.
pub(crate) struct Collector<'a> {
    /// The whole analysed text (positions are relative to it).
    text: &'a str,
    /// Offset of the current script within `text` (inline scripts).
    pub base: usize,
    lines: Vec<usize>,
    items: BTreeMap<(ItemKind, String), Item>,
    order: Vec<(ItemKind, String)>,
    hints: Vec<Hint>,
    hint_keys: std::collections::BTreeSet<(String, String)>,
    max: usize,
    full: bool,
}

impl<'a> Collector<'a> {
    pub fn new(text: &'a str, max: usize) -> Self {
        let mut lines = vec![0];
        lines.extend(
            text.bytes()
                .enumerate()
                .filter(|(_, b)| *b == b'\n')
                .map(|(i, _)| i + 1),
        );
        Collector {
            text,
            base: 0,
            lines,
            items: BTreeMap::new(),
            order: Vec::new(),
            hints: Vec::new(),
            hint_keys: Default::default(),
            max,
            full: false,
        }
    }

    fn position(&self, offset: usize) -> (u32, u32, String) {
        let at = (self.base + offset).min(self.text.len());
        let line = self.lines.partition_point(|&s| s <= at).max(1);
        let col = at - self.lines[line - 1] + 1;
        (line as u32, col as u32, snippet(self.text, at))
    }

    /// Add an item at `offset` (in the current script); extras of a value
    /// already seen are merged in (existing keys stay).
    pub fn add(&mut self, kind: ItemKind, value: &str, offset: usize, extra: Map<String, Value>) {
        let value = cut(value.trim(), MAX_VALUE);
        if value.is_empty() {
            return;
        }
        let key = (kind, value.to_string());
        if let Some(it) = self.items.get_mut(&key) {
            for (k, v) in extra {
                it.extra.entry(k).or_insert(v);
            }
            return;
        }
        if self.items.len() >= self.max {
            self.full = true;
            return;
        }
        let (line, col, snippet) = self.position(offset);
        self.order.push(key.clone());
        self.items.insert(
            key,
            Item {
                kind,
                value: value.to_string(),
                line,
                col,
                snippet,
                extra,
            },
        );
    }

    /// Add a hint, once per check and value.
    #[allow(clippy::too_many_arguments)]
    pub fn hint(
        &mut self,
        check: &str,
        title: &str,
        severity: Severity,
        confidence: Confidence,
        value: &str,
        detail: String,
        offset: usize,
    ) {
        if !self
            .hint_keys
            .insert((check.to_string(), value.to_string()))
        {
            return;
        }
        let (line, col, snippet) = self.position(offset);
        self.hints.push(Hint {
            check: check.to_string(),
            title: title.to_string(),
            severity,
            confidence,
            value: cut(value, MAX_VALUE).to_string(),
            detail,
            line,
            col,
            snippet,
        });
    }

    fn finish(mut self, r: &mut Report) {
        if self.full {
            r.truncated = true;
            r.notes.push(format!("stopped after {} items", self.max));
        }
        for key in self.order {
            if let Some(it) = self.items.remove(&key) {
                r.items.push(it);
            }
        }
        r.hints.append(&mut self.hints);
    }
}

/// Build an extras map from pairs.
pub(crate) fn extra<const N: usize>(pairs: [(&str, Value); N]) -> Map<String, Value> {
    pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

/// `s` cut at a character boundary at most `max` bytes in.
pub(crate) fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The text around `at`, on one line.
fn snippet(text: &str, at: usize) -> String {
    // Only the bytes near the item: a minified script is one long line, and
    // looking for its ends again for every item takes minutes.
    let b = text.as_bytes();
    let first = at.saturating_sub(SNIPPET);
    let mut from = b[first..at]
        .iter()
        .rposition(|&c| c == b'\n')
        .map_or(first, |p| first + p + 1);
    let last = (at + SNIPPET).min(b.len());
    let mut to = b[at..last]
        .iter()
        .position(|&c| c == b'\n')
        .map_or(last, |p| at + p);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    while !text.is_char_boundary(to) {
        to -= 1;
    }
    text[from..to.max(from)].trim().replace(['\r', '\t'], " ")
}
