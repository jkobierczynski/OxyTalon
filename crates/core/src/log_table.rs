//! The Logger's request table (like Burp's Logger++): every request of
//! every tool in columns a person picks, narrowed by a flow query. Columns
//! are fields of a flow, header values (`req:Cookie`, `resp:Server`) and
//! values a regular expression captures from a message. A filter and its
//! columns are kept under a name as a **view**; a filter can name another
//! view with `#name`, which stands for that view's filter. The table is
//! exported as CSV or as JSON lines.
//!
//! Reading and exporting send, store and audit nothing. Changing the views
//! is for a person and audited.

use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_store::FlowSummary;
use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::flow_search::{SearchPart, regex_error};
use crate::hide::Hider;
use crate::{Engine, agent};

const SETTING: &str = "logger.views";
/// Saved views at most.
pub const MAX_VIEWS: usize = 100;
/// Columns of one table at most.
pub const MAX_COLUMNS: usize = 40;
/// Regex columns of one table at most.
pub const MAX_REGEX_COLUMNS: usize = 8;
/// Longest filter, before and after `#name` references are replaced.
const MAX_QUERY: usize = 16 * 1024;
const MAX_EXPANDED: usize = 64 * 1024;
const MAX_PATTERN: usize = 4096;
/// Rows per page by default and at most; fewer when a regex column has to
/// read bodies.
const DEFAULT_ROWS: usize = 100;
const MAX_ROWS: usize = 1000;
const MAX_ROWS_BODIES: usize = 200;
/// Bytes of a decoded body a regex column searches.
const SCAN_BODY: usize = 1024 * 1024;
/// Bytes of a captured value kept.
const MAX_VALUE: usize = 4096;
/// Rows exported by default and at most, and the size an export stops at.
const DEFAULT_EXPORT: usize = 10_000;
const MAX_EXPORT: usize = 100_000;
const MAX_EXPORT_BYTES: usize = 32 * 1024 * 1024;

/// The flow fields a column can show: key, title, what it holds.
pub const FIELDS: &[(&str, &str, &str)] = &[
    ("id", "#", "Flow id"),
    ("time", "Time (UTC)", "When the request was sent"),
    (
        "component",
        "Tool",
        "What sent it: proxy, replay, fuzz, ...",
    ),
    ("method", "Method", "Request method"),
    ("url", "URL", "The whole URL"),
    ("scheme", "Scheme", "http or https"),
    (
        "host",
        "Host",
        "Host, with the port unless it is the default one",
    ),
    ("port", "Port", "Port"),
    ("path", "Path", "Path and query"),
    ("status", "Status", "Response status"),
    ("length", "Length", "Response body bytes"),
    ("mime", "MIME type", "Response media type"),
    ("ext", "Extension", "File extension of the path"),
    ("params", "Params", "Number of query parameters"),
    ("title", "Title", "Title of an HTML response"),
    ("ms", "ms", "Milliseconds to the end of the response"),
    ("ttfb", "TTFB", "Milliseconds to the first response byte"),
    ("req_type", "Request type", "Request media type"),
    ("req_length", "Request length", "Request body bytes"),
    ("server", "Server", "Response Server header"),
    ("location", "Location", "Response Location header"),
    (
        "cookies",
        "Set cookies",
        "Names of the cookies the response sets",
    ),
    ("ip", "IP", "Address connected to"),
    ("tls", "TLS", "Sent over TLS"),
    ("version", "HTTP", "HTTP version"),
    (
        "origin",
        "Origin",
        "Who: proxy, user:NAME, agent:NAME, system",
    ),
    (
        "person",
        "Person",
        "Who sent it, or whose proxy listener it came through",
    ),
    ("job", "Job", "Job id"),
    ("identity", "Identity", "Session profile it was sent as"),
    ("test", "Test", "Test case, such as a payload"),
    ("extracted", "Extracted", "Highlighter rules that matched"),
    (
        "sent_by",
        "Sent by",
        "What in the page sent it (linked browser)",
    ),
    ("page", "Page", "Page it was sent from (linked browser)"),
    ("tab", "Tab", "Browser tab, per launch (linked browser)"),
    ("comment", "Comment", "Your comment"),
    ("error", "Error", "Why there is no response"),
];

/// The columns of a table that names none.
const DEFAULT_COLUMNS: &[&str] = &[
    "id",
    "time",
    "component",
    "method",
    "host",
    "path",
    "status",
    "length",
    "mime",
    "ms",
];

/// A column: a field ([`FIELDS`]) or header (`req:NAME`, `resp:NAME`) by
/// name, or a value captured from a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Column {
    Named(String),
    Regex(RegexColumn),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegexColumn {
    pub title: String,
    /// `request`, `response`, or `request.head`, `response.body`, ...
    pub part: String,
    pub regex: String,
    /// The capture group shown (absent: the first one, or the whole match
    /// of a pattern without groups).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<usize>,
}

/// A saved filter with its columns.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogView {
    /// `[a-z0-9-]`, so that a filter can name it as `#name`.
    pub name: String,
    #[serde(default)]
    pub query: String,
    /// Empty: the default columns.
    #[serde(default)]
    pub columns: Vec<Column>,
}

/// One change of the saved views.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ViewChange {
    /// Add the view, or replace the one with its name.
    Save(LogView),
    Delete(String),
    /// Back to the views a new project has.
    Reset,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TableReq {
    /// A saved view; `query` narrows it, `columns` replaces its columns.
    pub view: Option<String>,
    pub query: String,
    pub columns: Vec<Column>,
    pub limit: usize,
    /// Only rows after this flow id, in the order asked for.
    pub after: Option<i64>,
    /// Oldest first; with `after` the newest id seen, what came since.
    pub oldest_first: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportFormat {
    #[default]
    Csv,
    Jsonl,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExportReq {
    pub view: Option<String>,
    pub query: String,
    pub columns: Vec<Column>,
    pub format: ExportFormat,
    /// Rows at most (0: 10,000; at most 100,000).
    pub max: usize,
    pub oldest_first: bool,
    /// Write credentials as they are instead of hiding them.
    pub include_credentials: bool,
}

/// The views a project has until a person changes them.
pub fn defaults() -> Vec<LogView> {
    let view = |name: &str, query: &str, columns: &[&str]| LogView {
        name: name.into(),
        query: query.into(),
        columns: columns.iter().map(|c| Column::Named((*c).into())).collect(),
    };
    vec![
        view("traffic", "", &[]),
        view(
            "tools",
            "NOT component=proxy",
            &[
                "id",
                "time",
                "component",
                "job",
                "identity",
                "test",
                "method",
                "url",
                "status",
                "length",
                "ms",
            ],
        ),
        view(
            "errors",
            "status>=500 OR error:*",
            &[
                "id",
                "time",
                "component",
                "method",
                "url",
                "status",
                "length",
                "error",
                "test",
            ],
        ),
        view(
            "auth",
            "req.head~~\"(?im)^(authorization|cookie):\" OR status=401 OR status=403",
            &[
                "id",
                "time",
                "method",
                "host",
                "path",
                "status",
                "identity",
                "req:Authorization",
                "req:Cookie",
                "cookies",
            ],
        ),
    ]
}

fn bad(what: impl std::fmt::Display, why: impl std::fmt::Display) -> Error {
    Error::invalid(format!("{what}: {why}"))
}

fn is_name(s: &str) -> bool {
    (1..=40).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Replace every `#name` in `query` by that view's filter in parentheses.
/// Only a word of its own counts, as the query language splits them: a `#`
/// in a value or in quotes is text.
fn expand(query: &str, views: &[LogView]) -> Result<String, Error> {
    let mut out = String::new();
    expand_into(query, views, &mut Vec::new(), &mut out)?;
    Ok(out)
}

fn expand_into(
    query: &str,
    views: &[LogView],
    within: &mut Vec<String>,
    out: &mut String,
) -> Result<(), Error> {
    let chars: Vec<char> = query.chars().collect();
    let ends = |c: char| c.is_whitespace() || c == '(' || c == ')';
    let mut i = 0;
    while i < chars.len() {
        if ends(chars[i]) {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && !ends(chars[i]) {
            let opens = chars[i] == '"'
                && (i == start || matches!(chars[i - 1], ':' | '=' | '~' | '<' | '>'));
            if !opens {
                i += 1;
                continue;
            }
            // A regex value doubles its quotes, any other escapes them.
            let raw = i >= start + 2 && chars[i - 1] == '~' && chars[i - 2] == '~';
            i += 1;
            while i < chars.len() {
                match chars[i] {
                    '\\' if !raw => i += 2,
                    '"' if raw && chars.get(i + 1) == Some(&'"') => i += 2,
                    '"' => {
                        i += 1;
                        break;
                    }
                    _ => i += 1,
                }
            }
            break;
        }
        let word: String = chars[start..i.min(chars.len())].iter().collect();
        let Some(name) = word.strip_prefix('#').filter(|n| is_name(n)) else {
            out.push_str(&word);
            continue;
        };
        let view = views.iter().find(|v| v.name == name).ok_or_else(|| {
            Error::invalid(format!(
                "no saved view named {name:?} (to search for the text, quote it: \"#{name}\")"
            ))
        })?;
        if within.iter().any(|w| w == name) {
            return Err(Error::invalid(format!(
                "the view {name:?} refers to itself ({} > {name})",
                within.join(" > ")
            )));
        }
        if view.query.trim().is_empty() {
            return Err(Error::invalid(format!(
                "the view {name:?} has no filter to refer to"
            )));
        }
        within.push(name.to_string());
        out.push('(');
        expand_into(&view.query, views, within, out)?;
        out.push(')');
        within.pop();
        if out.len() > MAX_EXPANDED {
            return Err(Error::invalid("the filter is too long with its views"));
        }
    }
    Ok(())
}

enum Source {
    Field(&'static str),
    /// The name as the store takes it.
    Header(String),
    Regex {
        re: Regex,
        parts: Vec<SearchPart>,
        group: usize,
    },
}

struct Compiled {
    title: String,
    source: Source,
}

impl Compiled {
    fn new(c: &Column) -> Result<Self, Error> {
        let rx = match c {
            Column::Named(name) => {
                if let Some((key, title, _)) = FIELDS.iter().find(|(k, _, _)| k == name) {
                    return Ok(Self {
                        title: (*title).into(),
                        source: Source::Field(key),
                    });
                }
                if !name.contains(':') {
                    let known: Vec<&str> = FIELDS.iter().map(|(k, _, _)| *k).collect();
                    return Err(bad(
                        format!("column {name:?}"),
                        format!(
                            "not known; use req:HEADER, resp:HEADER or one of {}",
                            known.join(", ")
                        ),
                    ));
                }
                oxytalon_store::check_header_names(std::slice::from_ref(name))?;
                return Ok(Self {
                    title: name.clone(),
                    source: Source::Header(name.clone()),
                });
            }
            Column::Regex(rx) => rx,
        };
        let what = format!("column {:?}", rx.title);
        let title = rx.title.trim();
        if title.is_empty() || title.len() > 60 || title.contains(char::is_control) {
            return Err(bad(what, "the title is 1 to 60 characters on one line"));
        }
        if rx.regex.is_empty() || rx.regex.len() > MAX_PATTERN {
            return Err(bad(what, format!("the regex is 1 to {MAX_PATTERN} bytes")));
        }
        let re = RegexBuilder::new(&rx.regex)
            .size_limit(1 << 20)
            .build()
            .map_err(|e| bad(&what, regex_error(&rx.regex, &e)))?;
        if re.is_match(b"") {
            return Err(bad(what, "the regex matches empty text"));
        }
        let group = rx.group.unwrap_or(usize::from(re.captures_len() > 1));
        if group >= re.captures_len() {
            return Err(bad(what, format!("the regex has no capture group {group}")));
        }
        Ok(Self {
            title: title.into(),
            source: Source::Regex {
                re,
                parts: SearchPart::parse(&rx.part).map_err(|e| bad(&what, e.message))?,
                group,
            },
        })
    }
}

/// The columns of a table, checked.
struct Columns(Vec<Compiled>);

impl Columns {
    fn new(columns: &[Column]) -> Result<Self, Error> {
        let list: Vec<Compiled> = if columns.is_empty() {
            DEFAULT_COLUMNS
                .iter()
                .map(|c| Compiled::new(&Column::Named((*c).into())))
                .collect::<Result<_, _>>()?
        } else {
            columns
                .iter()
                .map(Compiled::new)
                .collect::<Result<_, _>>()?
        };
        if list.len() > MAX_COLUMNS {
            return Err(Error::invalid(format!("at most {MAX_COLUMNS} columns")));
        }
        let mut titles: Vec<&str> = list.iter().map(|c| c.title.as_str()).collect();
        titles.sort_unstable();
        if let Some(w) = titles.windows(2).find(|w| w[0] == w[1]) {
            return Err(Error::invalid(format!("two columns are called {:?}", w[0])));
        }
        let regexes = list
            .iter()
            .filter(|c| matches!(c.source, Source::Regex { .. }));
        if regexes.count() > MAX_REGEX_COLUMNS {
            return Err(Error::invalid(format!(
                "at most {MAX_REGEX_COLUMNS} regex columns"
            )));
        }
        let c = Self(list);
        oxytalon_store::check_header_names(&c.headers())?;
        Ok(c)
    }

    fn headers(&self) -> Vec<String> {
        self.0
            .iter()
            .filter_map(|c| match &c.source {
                Source::Header(h) => Some(h.clone()),
                _ => None,
            })
            .collect()
    }

    fn parts(&self) -> Vec<SearchPart> {
        let mut out = Vec::new();
        for c in &self.0 {
            if let Source::Regex { parts, .. } = &c.source {
                for p in parts {
                    if !out.contains(p) {
                        out.push(*p);
                    }
                }
            }
        }
        out
    }

    fn titles(&self) -> Vec<&str> {
        self.0.iter().map(|c| c.title.as_str()).collect()
    }

    fn row(
        &self,
        f: &FlowSummary,
        texts: &[(SearchPart, Vec<u8>)],
        hide: Option<&Hider>,
    ) -> Vec<Value> {
        self.0
            .iter()
            .map(|c| match &c.source {
                Source::Field(key) => field(f, key),
                Source::Header(h) => f.headers.get(h).map_or(Value::Null, |v| json!(v)),
                Source::Regex { re, parts, group } => texts
                    .iter()
                    .filter(|(p, _)| parts.contains(p))
                    .find_map(|(_, t)| Some((t, re.captures(t)?.get(*group)?)))
                    .map_or(Value::Null, |(t, m)| {
                        let to = m.end().min(m.start() + MAX_VALUE);
                        let v = match hide {
                            // What is around it says what it is.
                            Some(h) => h.part(t, m.start(), to),
                            None => t[m.start()..to].to_vec(),
                        };
                        json!(String::from_utf8_lossy(&v))
                    }),
            })
            .collect()
    }
}

fn host_of(f: &FlowSummary) -> String {
    match (f.scheme.as_str(), f.port) {
        ("https", 443) | ("http", 80) | (_, 0) => f.host.clone(),
        _ => format!("{}:{}", f.host, f.port),
    }
}

/// Path and query of a request target, also of an absolute-form one.
fn path_of(f: &FlowSummary) -> &str {
    if f.target.starts_with('/') {
        return &f.target;
    }
    match f.target.split_once("://") {
        Some((_, rest)) => rest.find('/').map_or("/", |i| &rest[i..]),
        None => &f.path,
    }
}

/// The value of field `key`; null when the flow has none.
fn field(f: &FlowSummary, key: &str) -> Value {
    match key {
        "id" => json!(f.id),
        "time" => json!(oxytalon_scan::report::rfc3339(f.started_ms)),
        "component" => match &f.component {
            Some(c) => json!(c),
            None if f.origin == "proxy" => json!("proxy"),
            None => Value::Null,
        },
        "method" => json!(f.method),
        "url" => json!(format!("{}://{}{}", f.scheme, host_of(f), path_of(f))),
        "scheme" => json!(f.scheme),
        "host" => json!(host_of(f)),
        "port" => json!(f.port),
        "path" => json!(path_of(f)),
        "status" => json!(f.status),
        "length" => json!(f.response_body_len),
        "mime" => json!(f.content_type),
        "ext" => {
            let last = f.path.rsplit('/').next().unwrap_or_default();
            match last.rsplit_once('.') {
                Some((stem, e)) if !stem.is_empty() && (1..=8).contains(&e.len()) => json!(e),
                _ => Value::Null,
            }
        }
        "params" => {
            let query = path_of(f).split('#').next().and_then(|t| t.split_once('?'));
            let n = query.map_or(0, |(_, q)| q.split('&').filter(|p| !p.is_empty()).count());
            json!(n)
        }
        "title" => json!(f.title),
        "ms" => json!(f.duration_ms),
        "ttfb" => json!(f.ttfb_ms),
        "req_type" => json!(f.request_content_type),
        "req_length" => json!(f.request_body_len),
        "server" => json!(f.server),
        "location" => json!(f.location),
        "cookies" => json!(f.set_cookies),
        "ip" => json!(f.ip),
        "tls" => json!(f.tls),
        "version" => json!(f.http_version),
        "origin" => json!(f.origin),
        "job" => json!(f.job_id),
        "identity" => json!(f.identity),
        "test" => json!(f.test),
        "extracted" if f.extracts.is_empty() => Value::Null,
        "extracted" => json!(f.extracts.join(", ")),
        "person" => json!(f.person),
        "sent_by" => json!(f.sent_by),
        "page" => json!(f.page),
        "tab" => json!(f.tab),
        "comment" => json!(f.comment),
        "error" => json!(f.error),
        _ => Value::Null,
    }
}

/// A cell of a CSV file. Text comes from targets, so text a spreadsheet
/// would run as a formula gets a leading `'`.
fn csv_cell(v: &Value, out: &mut String) {
    let text = match v {
        Value::Null => return,
        Value::String(s) => s.as_str(),
        other => {
            out.push_str(&other.to_string());
            return;
        }
    };
    let formula = text.starts_with(['=', '+', '-', '@', '\t', '\r', '\n']);
    let quote = formula || text.contains(['"', ',', ';', '\n', '\r']);
    if quote {
        out.push('"');
    }
    if formula {
        out.push('\'');
    }
    out.push_str(&text.replace('"', "\"\""));
    if quote {
        out.push('"');
    }
}

pub(crate) fn csv_line<'a>(cells: impl IntoIterator<Item = &'a Value>, out: &mut String) {
    for (i, c) in cells.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        csv_cell(c, out);
    }
    out.push_str("\r\n");
}

/// A flow and its cells.
type Row = (FlowSummary, Vec<Value>);

/// What a table request comes down to.
struct Table {
    query: String,
    columns: Vec<Column>,
    compiled: Columns,
}

impl Engine {
    fn stored_log_views(&self) -> Result<Option<Vec<LogView>>, Error> {
        self.store()
            .setting(SETTING)?
            .map(|v| {
                serde_json::from_value(v).map_err(|e| Error::internal(format!("{SETTING}: {e}")))
            })
            .transpose()
    }

    fn log_views(&self) -> Result<Vec<LogView>, Error> {
        Ok(self.stored_log_views()?.unwrap_or_else(defaults))
    }

    /// A flow query as a person or an agent types it to read flows: `#name`
    /// stands for the filter of that saved view. Queries that are kept
    /// (rules, hooks, triggers) do not take names, so a changed view never
    /// changes what they do.
    pub fn flow_query(&self, query: &str) -> Result<oxytalon_store::Query, Error> {
        if !query.contains('#') {
            return crate::parse_query(query);
        }
        crate::parse_query(&expand(query, &self.log_views()?)?)
    }

    /// The saved views, and the fields a column can show.
    pub fn logger_views(&self) -> Result<Value, Error> {
        let stored = self.stored_log_views()?;
        Ok(json!({
            "is_default": stored.is_none(),
            "views": stored.unwrap_or_else(defaults),
            "default_columns": DEFAULT_COLUMNS,
            "fields": FIELDS
                .iter()
                .map(|(key, title, help)| json!({"key": key, "title": title, "help": help}))
                .collect::<Vec<_>>(),
        }))
    }

    /// Save or delete a view, or go back to the ones a new project has.
    /// Person-only, audited `logger.views.set`.
    pub fn set_logger_view(&self, actor: &Origin, change: ViewChange) -> Result<Value, Error> {
        agent::person_only(
            actor,
            oxytalon_model::Role::Tester,
            "change the Logger's saved views",
        )?;
        let mut views = self.log_views()?;
        let args = match change {
            ViewChange::Reset => {
                if self.stored_log_views()?.is_some() {
                    self.store().remove_setting(
                        actor,
                        SETTING,
                        "logger.views.set",
                        &json!({"reset": true}),
                    )?;
                }
                return self.logger_views();
            }
            ViewChange::Save(v) => {
                if !is_name(&v.name) {
                    return Err(Error::invalid(format!(
                        "view {:?}: a name is 1 to 40 of a-z, 0-9 and -, starting with a letter",
                        v.name
                    )));
                }
                if v.query.len() > MAX_QUERY {
                    return Err(bad(format!("view {:?}", v.name), "the filter is too long"));
                }
                let args = json!({"save": v.name, "query": v.query, "columns": v.columns.len()});
                match views.iter_mut().find(|o| o.name == v.name) {
                    Some(old) => *old = v,
                    None => views.push(v),
                }
                args
            }
            ViewChange::Delete(name) => {
                let before = views.len();
                views.retain(|v| v.name != name);
                if views.len() == before {
                    return Err(Error::new(
                        ErrorCode::NotFound,
                        format!("no saved view named {name:?}"),
                    ));
                }
                json!({"delete": name})
            }
        };
        if views.len() > MAX_VIEWS {
            return Err(Error::invalid(format!("at most {MAX_VIEWS} saved views")));
        }
        // All of them: a view may be named by others.
        for v in &views {
            let what = || format!("view {:?}", v.name);
            let q = expand(&v.query, &views).map_err(|e| bad(what(), e.message))?;
            crate::parse_query(&q).map_err(|e| bad(what(), e.message))?;
            Columns::new(&v.columns).map_err(|e| bad(what(), e.message))?;
        }
        let v = serde_json::to_value(&views).map_err(|e| Error::internal(e.to_string()))?;
        self.store()
            .set_setting(actor, SETTING, &v, "logger.views.set", &args)?;
        self.logger_views()
    }

    fn log_table(
        &self,
        view: Option<&str>,
        query: &str,
        columns: Vec<Column>,
    ) -> Result<Table, Error> {
        if query.len() > MAX_QUERY {
            return Err(Error::invalid("the filter is too long"));
        }
        let views = self.log_views()?;
        let mut parts = Vec::new();
        let mut columns = columns;
        if let Some(name) = view {
            let v = views.iter().find(|v| v.name == name).ok_or_else(|| {
                Error::new(ErrorCode::NotFound, format!("no saved view named {name:?}"))
            })?;
            parts.push(expand(&v.query, &views)?);
            if columns.is_empty() {
                columns = v.columns.clone();
            }
        }
        parts.push(expand(query, &views)?);
        parts.retain(|p| !p.trim().is_empty());
        // Each on its own, so one cannot close the other's parentheses.
        for p in &parts {
            crate::parse_query(p)?;
        }
        let query = match parts.as_slice() {
            [one] => one.clone(),
            many => many
                .iter()
                .map(|p| format!("({p})"))
                .collect::<Vec<_>>()
                .join(" AND "),
        };
        let compiled = Columns::new(&columns)?;
        if columns.is_empty() {
            columns = DEFAULT_COLUMNS
                .iter()
                .map(|c| Column::Named((*c).into()))
                .collect();
        }
        Ok(Table {
            query,
            columns,
            compiled,
        })
    }

    /// The parts of flow `id` the regex columns look in, bodies decoded.
    fn log_texts(
        &self,
        id: i64,
        parts: &[SearchPart],
    ) -> Result<Vec<(SearchPart, Vec<u8>)>, Error> {
        let limits = self.decode_limits();
        let mut found = Vec::new();
        {
            let reader = self.reader();
            let flow = reader.flow(id)?;
            for part in parts {
                let (msg, body) = match part {
                    SearchPart::RequestHead => (Some(&flow.request), false),
                    SearchPart::RequestBody => (Some(&flow.request), true),
                    SearchPart::ResponseHead => (flow.response.as_ref(), false),
                    SearchPart::ResponseBody => (flow.response.as_ref(), true),
                };
                let Some(msg) = msg else { continue };
                let raw = if body {
                    // An unreadable blob leaves the cell empty.
                    reader.body(msg.body_hash.as_deref()).unwrap_or_default()
                } else {
                    Vec::new()
                };
                found.push((*part, body, msg.head.clone(), raw, msg.body_truncated));
            }
        }
        Ok(found
            .into_iter()
            .map(|(part, body, head, raw, cut)| {
                if !body {
                    return (part, head);
                }
                let mut text = oxytalon_http::decode_message(&head, &raw, cut, &limits).body;
                text.truncate(SCAN_BODY);
                (part, text)
            })
            .collect())
    }

    /// One page: the flows and their cells, and whether more may follow.
    fn log_page(
        &self,
        t: &Table,
        limit: usize,
        after: Option<i64>,
        oldest_first: bool,
        hide: Option<&Hider>,
    ) -> Result<(Vec<Row>, Option<i64>), Error> {
        let parts = t.compiled.parts();
        let max = if parts.is_empty() {
            MAX_ROWS
        } else {
            MAX_ROWS_BODIES
        };
        let page = self.list_flows(&crate::FlowListing {
            query: &t.query,
            limit: limit.min(max),
            after,
            oldest_first,
            headers: &t.compiled.headers(),
            ..Default::default()
        })?;
        let mut rows = Vec::with_capacity(page.flows.len());
        for mut f in page.flows {
            let texts = if parts.is_empty() {
                Vec::new()
            } else {
                self.log_texts(f.id, &parts)?
            };
            if let Some(h) = hide {
                h.flow(&mut f);
            }
            let cells = t.compiled.row(&f, &texts, hide);
            rows.push((f, cells));
        }
        Ok((rows, page.next_after))
    }

    /// A page of the request table. A read.
    pub fn logger_table(&self, r: TableReq) -> Result<Value, Error> {
        let t = self.log_table(r.view.as_deref(), &r.query, r.columns)?;
        let limit = if r.limit == 0 { DEFAULT_ROWS } else { r.limit };
        let (rows, next) = self.log_page(&t, limit, r.after, r.oldest_first, None)?;
        let columns: Vec<Value> = t
            .compiled
            .titles()
            .iter()
            .zip(&t.columns)
            .map(|(title, column)| json!({"title": title, "column": column}))
            .collect();
        let rows: Vec<Value> = rows
            .into_iter()
            .map(|(f, cells)| {
                json!({
                    "id": f.id,
                    "status": f.status,
                    "highlight": f.highlight.or(f.auto_highlight),
                    "cells": cells,
                })
            })
            .collect();
        Ok(json!({
            "query": t.query,
            "columns": columns,
            "rows": rows,
            "next": next,
        }))
    }

    /// The request table as CSV or JSON lines, credentials hidden unless
    /// they are asked for. A read.
    pub fn logger_export(&self, r: ExportReq) -> Result<Value, Error> {
        let t = self.log_table(r.view.as_deref(), &r.query, r.columns)?;
        let max = match r.max {
            0 => DEFAULT_EXPORT,
            n => n.min(MAX_EXPORT),
        };
        let titles = t.compiled.titles();
        let hider = (!r.include_credentials).then(|| self.hider());
        let mut out = String::new();
        if r.format == ExportFormat::Csv {
            let head: Vec<Value> = titles.iter().map(|t| json!(t)).collect();
            csv_line(&head, &mut out);
        }
        let (mut after, mut count, mut complete) = (None, 0, false);
        while count < max && out.len() < MAX_EXPORT_BYTES {
            let (rows, next) =
                self.log_page(&t, max - count, after, r.oldest_first, hider.as_ref())?;
            count += rows.len();
            for (_, cells) in rows {
                match r.format {
                    ExportFormat::Csv => csv_line(&cells, &mut out),
                    ExportFormat::Jsonl => {
                        let row: Map<String, Value> =
                            titles.iter().map(|t| (*t).to_string()).zip(cells).collect();
                        out.push_str(&Value::Object(row).to_string());
                        out.push('\n');
                    }
                }
            }
            if next.is_none() {
                complete = true;
                break;
            }
            after = next;
        }
        Ok(json!({
            "content": out,
            "rows": count,
            "complete": complete,
            "hidden": hider.map(|h| h.said()),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn views(list: &[(&str, &str)]) -> Vec<LogView> {
        list.iter()
            .map(|(n, q)| LogView {
                name: (*n).into(),
                query: (*q).into(),
                columns: Vec::new(),
            })
            .collect()
    }

    #[test]
    fn a_view_named_in_a_filter_stands_for_its_filter() {
        let v = views(&[("api", "path~/api OR host=x"), ("bad", "#api status>=500")]);
        let e = |q: &str| expand(q, &v).unwrap();
        assert_eq!(e("NOT #api"), "NOT (path~/api OR host=x)");
        assert_eq!(e("(#bad)"), "(((path~/api OR host=x) status>=500))");
        // Text, not references.
        for q in [
            "path~#api",
            "\"#api\"",
            "path~\"a #api b\"",
            "path~\"a \\\" #api\"",
            "path~~\"a \"\" #api\"",
            "#API",
            "a#api",
        ] {
            assert_eq!(e(q), q);
        }
    }

    #[test]
    fn views_that_cannot_be_used_in_a_filter_are_refused() {
        let v = views(&[("a", "#b"), ("b", "x #a"), ("empty", " ")]);
        let e = |q: &str| expand(q, &v).unwrap_err().message;
        assert!(e("#a").contains("refers to itself"));
        assert!(e("#nope").contains("no saved view named"));
        assert!(e("#empty").contains("no filter"));
        // Doubling at each level must not blow up.
        let mut list = vec![("v0".to_string(), "host=aaaaaaaaaaaaaaaa".to_string())];
        for i in 1..30 {
            list.push((format!("v{i}"), format!("#v{0} OR #v{0}", i - 1)));
        }
        let list: Vec<(&str, &str)> = list.iter().map(|(a, b)| (&**a, &**b)).collect();
        let e = expand("#v29", &views(&list)).unwrap_err();
        assert!(e.message.contains("too long"), "{}", e.message);
    }

    #[test]
    fn the_default_views_are_valid() {
        let d = defaults();
        for v in &d {
            crate::parse_query(&expand(&v.query, &d).unwrap()).unwrap();
            Columns::new(&v.columns).unwrap();
        }
    }

    #[test]
    fn bad_columns_are_refused_by_name() {
        let no = |c: &[Column]| Columns::new(c).err().expect("refused").message;
        let named = |s: &str| Column::Named(s.into());
        let rx = |part: &str, regex: &str, group| {
            Column::Regex(RegexColumn {
                title: "T".into(),
                part: part.into(),
                regex: regex.into(),
                group,
            })
        };
        assert!(no(&[named("nope")]).contains("\"nope\""));
        assert!(no(&[named("req:bad header")]).contains("not a header name"));
        assert!(no(&[named("id"), named("id")]).contains("two columns"));
        assert!(no(&[rx("nowhere", "x", None)]).contains("unknown part"));
        assert!(no(&[rx("response", "x*", None)]).contains("empty text"));
        assert!(no(&[rx("response", "(x", None)]).contains("invalid regex"));
        assert!(no(&[rx("response", "x", Some(1))]).contains("no capture group 1"));
        assert!(Columns::new(&[rx("response.body", "x(y)", None)]).is_ok());
    }

    #[test]
    fn csv_quotes_text_and_defuses_formulas() {
        let mut out = String::new();
        csv_line(
            &[
                json!(1),
                json!("a,\"b\""),
                json!("=HYPERLINK(\"http://x\")"),
                json!("+1"),
                Value::Null,
                json!("plain"),
            ],
            &mut out,
        );
        assert_eq!(
            out,
            "1,\"a,\"\"b\"\"\",\"'=HYPERLINK(\"\"http://x\"\")\",\"'+1\",,plain\r\n"
        );
    }
}
