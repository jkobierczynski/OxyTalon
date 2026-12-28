//! Interception rules: which proxied requests and responses the intercept
//! queue holds (Burp's "Request/Response interception rules").
//!
//! Two ordered tables, one for requests and one for responses. Each row is
//! a condition on one part of the message (`field`), read as a
//! case-insensitive regular expression, optionally negated, joined to the
//! row before it with `and` or `or`. `and` binds tighter than `or`, as in
//! the flow query language: `a or b and c` is `a or (b and c)`. Disabled
//! rows are skipped; a table with no enabled row holds everything. A
//! message is held when intercept is on, its table says so and the
//! settings' flow-query filter (if any) matches too.
//!
//! The tables are a project setting (`intercept.rules`; absent = the
//! defaults of [`InterceptRules::defaults`]), audited as
//! `intercept.rules.set`; agents change them through
//! `Action::InterceptRulesSet` (class Change). The same setting carries
//! what happens at start: intercept is off unless `on_start` is `restore`,
//! which brings back the switches last set (setting `intercept.last`).
//!
//! Rules only choose what is held. They never decide what is sent: scope is
//! checked before the pipeline and again on what leaves it.

use oxytalon_model::{Error, Origin};
use oxytalon_proxy::{Direction, Message};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::{Engine, EventKind, InterceptSettings};

pub(crate) const SETTING: &str = "intercept.rules";
pub(crate) const LAST: &str = "intercept.last";

/// The same for people with an Intercept of their own, by name.
const LAST_PEOPLE: &str = "intercept.last.people";
/// Rows per table.
pub const MAX_RULES: usize = 100;
/// Bytes of one condition.
pub const MAX_CONDITION: usize = 4096;
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// How a row joins the row before it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Join {
    #[default]
    And,
    Or,
}

/// The part of the message a row looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleField {
    /// The target host name, as the client addressed it.
    Domain,
    /// The address connected to.
    Ip,
    /// `http` or `https`.
    Protocol,
    Method,
    /// `scheme://host[:port]/path?query`.
    Url,
    /// The path's file extension without the dot, lower case (`js`); empty
    /// when there is none.
    FileExtension,
    /// The whole message (head and body) as text.
    Message,
    /// Any header line (`Name: value`) of the message.
    Header,
    /// The message body.
    Body,
    /// Request: the names in `Cookie`; response: the names set by `Set-Cookie`.
    CookieName,
    /// The cookie values, likewise.
    CookieValue,
    /// Request only: query and form parameter names (percent-decoded).
    ParamName,
    /// Request only: query and form parameter values (percent-decoded).
    ParamValue,
    /// The request has query or body parameters (no condition).
    HasParams,
    /// Response only: the status code.
    Status,
    /// Response only: the `Content-Type` value.
    ContentType,
    /// Response only: its request was held by intercept (no condition).
    WasIntercepted,
    /// Response only: its request was changed by a stage (no condition).
    WasModified,
}

impl RuleField {
    pub const ALL: [RuleField; 18] = [
        RuleField::Domain,
        RuleField::Ip,
        RuleField::Protocol,
        RuleField::Method,
        RuleField::Url,
        RuleField::FileExtension,
        RuleField::Message,
        RuleField::Header,
        RuleField::Body,
        RuleField::CookieName,
        RuleField::CookieValue,
        RuleField::ParamName,
        RuleField::ParamValue,
        RuleField::HasParams,
        RuleField::Status,
        RuleField::ContentType,
        RuleField::WasIntercepted,
        RuleField::WasModified,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            RuleField::Domain => "domain",
            RuleField::Ip => "ip",
            RuleField::Protocol => "protocol",
            RuleField::Method => "method",
            RuleField::Url => "url",
            RuleField::FileExtension => "file_extension",
            RuleField::Message => "message",
            RuleField::Header => "header",
            RuleField::Body => "body",
            RuleField::CookieName => "cookie_name",
            RuleField::CookieValue => "cookie_value",
            RuleField::ParamName => "param_name",
            RuleField::ParamValue => "param_value",
            RuleField::HasParams => "has_params",
            RuleField::Status => "status",
            RuleField::ContentType => "content_type",
            RuleField::WasIntercepted => "was_intercepted",
            RuleField::WasModified => "was_modified",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.as_str() == s)
    }

    /// A yes/no field: takes no condition.
    pub fn is_flag(self) -> bool {
        matches!(
            self,
            RuleField::HasParams | RuleField::WasIntercepted | RuleField::WasModified
        )
    }

    /// Whether the field can be used in the request table.
    pub fn for_requests(self) -> bool {
        !matches!(
            self,
            RuleField::Status
                | RuleField::ContentType
                | RuleField::WasIntercepted
                | RuleField::WasModified
        )
    }

    /// Whether the field can be used in the response table.
    pub fn for_responses(self) -> bool {
        !matches!(self, RuleField::ParamName | RuleField::ParamValue)
    }
}

fn yes() -> bool {
    true
}

/// One row of a table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterceptRule {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// How it joins the row before it (ignored on the first enabled row).
    #[serde(default)]
    pub join: Join,
    pub field: RuleField,
    /// "Does not match": the row is true when the condition does not match.
    #[serde(default)]
    pub negate: bool,
    /// A regular expression (`regex` crate syntax, case-insensitive); empty
    /// for flag fields.
    #[serde(default)]
    pub condition: String,
}

/// What happens to the intercept switches when the daemon starts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnStart {
    /// Intercept is off at start.
    #[default]
    Off,
    /// The switches last set are restored (intercept may be on at start).
    Restore,
}

impl OnStart {
    pub fn as_str(self) -> &'static str {
        match self {
            OnStart::Off => "off",
            OnStart::Restore => "restore",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "off" | "" => Some(OnStart::Off),
            "restore" => Some(OnStart::Restore),
            _ => None,
        }
    }
}

/// Both tables and the start-up behaviour.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterceptRules {
    #[serde(default)]
    pub request: Vec<InterceptRule>,
    #[serde(default)]
    pub response: Vec<InterceptRule>,
    #[serde(default)]
    pub on_start: OnStart,
    /// Set `Content-Length` to the new body length when an edited message
    /// is forwarded from the queue and its body length changed (not for
    /// `Transfer-Encoding` bodies). On by default.
    #[serde(default = "yes")]
    pub update_content_length: bool,
    /// Fix the end of a hand-edited request: add the empty line a head
    /// without one lacks, and remove CR/LF bytes left as the whole body of
    /// a request that declares none. On by default.
    #[serde(default = "yes")]
    pub fix_newlines: bool,
}

/// The queue edit fixes of [`InterceptRules`], as the intercept stage uses them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EditFixes {
    pub update_content_length: bool,
    pub fix_newlines: bool,
}

impl Default for EditFixes {
    fn default() -> Self {
        Self {
            update_content_length: true,
            fix_newlines: true,
        }
    }
}

fn rule(enabled: bool, join: Join, field: RuleField, negate: bool, cond: &str) -> InterceptRule {
    InterceptRule {
        enabled,
        join,
        field,
        negate,
        condition: cond.into(),
    }
}

/// Static files a person rarely wants to stop at.
pub const STATIC_EXTENSIONS: &str =
    "^(gif|jpe?g|png|bmp|ico|svg|webp|avif|css|js|map|woff2?|ttf|otf|eot|mp3|mp4|webm)$";

impl InterceptRules {
    /// The tables a project starts with. Requests: skip static files (on);
    /// "or has parameters" and "or method is not GET" (off, to switch on).
    /// Responses: only when the request was held and the status is not 304
    /// (on); "or content type is text" and "or the request was changed" (off).
    pub fn defaults() -> Self {
        use Join::{And, Or};
        use RuleField as F;
        Self {
            request: vec![
                rule(true, And, F::FileExtension, true, STATIC_EXTENSIONS),
                rule(false, Or, F::HasParams, false, ""),
                rule(false, Or, F::Method, true, "^get$"),
            ],
            response: vec![
                rule(true, And, F::WasIntercepted, false, ""),
                rule(true, And, F::Status, true, "^304$"),
                rule(false, Or, F::ContentType, false, "text"),
                rule(false, Or, F::WasModified, false, ""),
            ],
            on_start: OnStart::Off,
            update_content_length: true,
            fix_newlines: true,
        }
    }

    /// The tables with `skip` left out of what they hold. A row at the end
    /// would join the last `or` group only, so every enabled group gets one
    /// that says "and not"; a table that holds everything gets it as its
    /// only enabled row. Groups that say so already stay as they are, and so
    /// do response groups that only hold responses to held requests.
    pub fn without(&self, skip: &Skip) -> Result<Self, Error> {
        let row = skip.row()?;
        let mut out = self.clone();
        exclude(&mut out.request, &row);
        exclude(&mut out.response, &row);
        out.compile()?;
        Ok(out)
    }

    /// Check both tables and compile them.
    pub fn compile(&self) -> Result<CompiledRules, Error> {
        Ok(CompiledRules {
            request: compile_table(&self.request, Direction::Request)?,
            response: compile_table(&self.response, Direction::Response)?,
            fixes: EditFixes {
                update_content_length: self.update_content_length,
                fix_newlines: self.fix_newlines,
            },
        })
    }
}

/// What intercept is told to leave alone ("don't intercept this host").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Skip {
    /// This host name or address, exactly.
    Host(String),
    /// Paths with this file extension (without the dot).
    FileExtension(String),
}

impl Skip {
    fn row(&self) -> Result<InterceptRule, Error> {
        let (field, value) = match self {
            Skip::Host(h) => (RuleField::Domain, h.trim()),
            Skip::FileExtension(e) => (RuleField::FileExtension, e.trim().trim_start_matches('.')),
        };
        let ok = |c: char| !c.is_whitespace() && !c.is_control() && !"/?#".contains(c);
        if value.is_empty() || !value.chars().all(ok) {
            return Err(Error::invalid(match self {
                Skip::Host(_) => "give the host to leave alone, such as cdn.example.com",
                Skip::FileExtension(_) => "give the file extension to leave alone, such as png",
            }));
        }
        let cond = format!("^{}$", regex::escape(&value.to_lowercase()));
        Ok(rule(true, Join::And, field, true, &cond))
    }

    pub fn describe(&self) -> String {
        match self {
            Skip::Host(h) => format!("host {h}"),
            Skip::FileExtension(e) => format!("file extension {e}"),
        }
    }
}

/// The file extension of a request target, lower case, without the dot;
/// empty when it has none.
pub fn file_extension(target: &str) -> String {
    let path_query = path_query(target);
    let path = path_query.split(['?', '#']).next().unwrap_or_default();
    let last = path.rsplit('/').next().unwrap_or_default();
    match last.rsplit_once('.') {
        Some((_, ext)) => ext.to_ascii_lowercase(),
        None => String::new(),
    }
}

/// Add `row` to every enabled group of `table` that lacks it.
fn exclude(table: &mut Vec<InterceptRule>, row: &InterceptRule) {
    let enabled: Vec<usize> = (0..table.len()).filter(|i| table[*i].enabled).collect();
    if enabled.is_empty() {
        table.push(row.clone());
        return;
    }
    let mut groups: Vec<Vec<usize>> = Vec::new();
    for i in enabled {
        match groups.last_mut() {
            Some(g) if table[i].join == Join::And => g.push(i),
            _ => groups.push(vec![i]),
        }
    }
    // From the end, so the positions before stay right.
    for g in groups.into_iter().rev() {
        let has = g.iter().any(|i| {
            let r = &table[*i];
            (r.field, r.negate, &r.condition) == (row.field, row.negate, &row.condition)
                || (r.field == RuleField::WasIntercepted && !r.negate)
        });
        if !has && let Some(last) = g.last() {
            table.insert(last + 1, row.clone());
        }
    }
}

#[derive(Debug)]
struct Row {
    join: Join,
    field: RuleField,
    negate: bool,
    regex: Option<Regex>,
}

/// The tables ready to evaluate.
#[derive(Debug, Default)]
pub struct CompiledRules {
    request: Vec<Row>,
    response: Vec<Row>,
    /// Applied to edited forwards.
    pub fixes: EditFixes,
}

fn compile_table(rules: &[InterceptRule], dir: Direction) -> Result<Vec<Row>, Error> {
    let table = dir.as_str();
    if rules.len() > MAX_RULES {
        return Err(Error::invalid(format!(
            "the {table} table has {} rows; at most {MAX_RULES}",
            rules.len()
        )));
    }
    let mut rows = Vec::new();
    for (i, r) in rules.iter().enumerate() {
        let at = || format!("{table} rule {}", i + 1);
        let allowed = match dir {
            Direction::Request => r.field.for_requests(),
            Direction::Response => r.field.for_responses(),
        };
        if !allowed {
            return Err(Error::invalid(format!(
                "{}: {} cannot be used in the {table} table",
                at(),
                r.field.as_str()
            )));
        }
        if r.condition.len() > MAX_CONDITION {
            return Err(Error::invalid(format!(
                "{}: the condition is longer than {MAX_CONDITION} bytes",
                at()
            )));
        }
        let regex = if r.field.is_flag() {
            if !r.condition.trim().is_empty() {
                return Err(Error::invalid(format!(
                    "{}: {} takes no condition",
                    at(),
                    r.field.as_str()
                )));
            }
            None
        } else {
            if r.condition.is_empty() {
                return Err(Error::invalid(format!(
                    "{}: {} needs a condition (a regular expression)",
                    at(),
                    r.field.as_str()
                )));
            }
            Some(
                RegexBuilder::new(&r.condition)
                    .case_insensitive(true)
                    .size_limit(REGEX_SIZE_LIMIT)
                    .build()
                    .map_err(|e| {
                        Error::invalid(format!("{}: bad regular expression: {e}", at()))
                    })?,
            )
        };
        if r.enabled {
            rows.push(Row {
                join: r.join,
                field: r.field,
                negate: r.negate,
                regex,
            });
        }
    }
    Ok(rows)
}

impl CompiledRules {
    /// Whether the table for `msg`'s direction holds it.
    pub fn holds(&self, msg: &Message) -> bool {
        let rows = match msg.direction {
            Direction::Request => &self.request,
            Direction::Response => &self.response,
        };
        if rows.is_empty() {
            return true;
        }
        let view = View::new(msg);
        // OR of AND-groups.
        let mut any = false;
        let mut group = true;
        for (i, row) in rows.iter().enumerate() {
            if i > 0 && row.join == Join::Or {
                any |= group;
                group = true;
            }
            if group {
                group = row_matches(row, &view);
            }
        }
        any || group
    }
}

fn row_matches(row: &Row, v: &View<'_>) -> bool {
    let hit = match (&row.regex, row.field) {
        (None, RuleField::HasParams) => v.has_params(),
        (None, RuleField::WasIntercepted) => v
            .msg
            .request_hooks
            .iter()
            .any(|h| h.stage == "intercept" && h.action.starts_with("forwarded")),
        (None, RuleField::WasModified) => v.msg.request_modified,
        (None, _) => false,
        (Some(re), field) => v.texts(field).iter().any(|t| re.is_match(t)),
    };
    hit != row.negate
}

/// A message's parts, read once.
struct View<'a> {
    msg: &'a Message,
    /// Header lines, `name: value`, pseudo-headers left out.
    headers: Vec<(String, String)>,
    /// The path and query, without scheme and authority.
    path_query: String,
}

impl<'a> View<'a> {
    fn new(msg: &'a Message) -> Self {
        let h2 = msg.is_h2();
        let text = String::from_utf8_lossy(&msg.head);
        let mut headers = Vec::new();
        for (i, line) in text.split('\n').enumerate() {
            let line = line.trim_end_matches('\r');
            if line.is_empty() {
                if i > 0 {
                    break;
                }
                continue;
            }
            if (!h2 && i == 0) || (h2 && line.starts_with(':')) {
                continue;
            }
            if let Some((n, v)) = line.split_once(':') {
                headers.push((n.trim().to_string(), v.trim().to_string()));
            }
        }
        Self {
            msg,
            headers,
            path_query: path_query(&msg.target),
        }
    }

    fn header(&self, name: &str) -> impl Iterator<Item = &str> {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn body(&self) -> &[u8] {
        self.msg.body.as_deref().unwrap_or_default()
    }

    fn url(&self) -> String {
        if self.msg.target.contains("://") {
            return self.msg.target.clone();
        }
        let scheme = self.msg.scheme.as_str();
        let default = if scheme == "https" { 443 } else { 80 };
        let port = if self.msg.port == default {
            String::new()
        } else {
            format!(":{}", self.msg.port)
        };
        let host = if self.msg.host.contains(':') {
            format!("[{}]", self.msg.host)
        } else {
            self.msg.host.clone()
        };
        format!("{scheme}://{host}{port}{}", self.path_query)
    }

    fn extension(&self) -> String {
        file_extension(&self.path_query)
    }

    /// Request cookies, or response `Set-Cookie` pairs.
    fn cookies(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        match self.msg.direction {
            Direction::Request => {
                for v in self.header("cookie") {
                    for pair in v.split(';') {
                        if let Some((n, v)) = pair.split_once('=') {
                            out.push((n.trim().into(), v.trim().into()));
                        }
                    }
                }
            }
            Direction::Response => {
                for v in self.header("set-cookie") {
                    let first = v.split(';').next().unwrap_or_default();
                    if let Some((n, v)) = first.split_once('=') {
                        out.push((n.trim().into(), v.trim().into()));
                    }
                }
            }
        }
        out
    }

    fn form_body(&self) -> bool {
        self.header("content-type").any(|ct| {
            ct.to_ascii_lowercase()
                .starts_with("application/x-www-form-urlencoded")
        })
    }

    /// Query parameters, then urlencoded body parameters.
    fn params(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Some((_, q)) = self.path_query.split_once('?') {
            let q = q.split('#').next().unwrap_or_default();
            out.extend(form_pairs(q));
        }
        if self.form_body() {
            out.extend(form_pairs(&String::from_utf8_lossy(self.body())));
        }
        out
    }

    fn has_params(&self) -> bool {
        if self
            .path_query
            .split_once('?')
            .is_some_and(|(_, q)| !q.split('#').next().unwrap_or_default().is_empty())
        {
            return true;
        }
        if self.body().is_empty() {
            return false;
        }
        self.header("content-type").any(|ct| {
            let ct = ct.to_ascii_lowercase();
            ct.starts_with("application/x-www-form-urlencoded")
                || ct.starts_with("multipart/form-data")
                || ct.contains("json")
                || ct.contains("xml")
        })
    }

    fn texts(&self, field: RuleField) -> Vec<String> {
        let one = |s: String| vec![s];
        match field {
            RuleField::Domain => one(self.msg.host.clone()),
            RuleField::Ip => self
                .msg
                .ip
                .map(|ip| vec![ip.to_string()])
                .unwrap_or_default(),
            RuleField::Protocol => one(self.msg.scheme.as_str().into()),
            RuleField::Method => one(self.msg.method.clone()),
            RuleField::Url => one(self.url()),
            RuleField::FileExtension => one(self.extension()),
            RuleField::Message => one(String::from_utf8_lossy(&self.msg.raw()).into_owned()),
            RuleField::Header => self
                .headers
                .iter()
                .map(|(n, v)| format!("{n}: {v}"))
                .collect(),
            RuleField::Body => one(String::from_utf8_lossy(self.body()).into_owned()),
            RuleField::CookieName => self.cookies().into_iter().map(|(n, _)| n).collect(),
            RuleField::CookieValue => self.cookies().into_iter().map(|(_, v)| v).collect(),
            RuleField::ParamName => self.params().into_iter().map(|(n, _)| n).collect(),
            RuleField::ParamValue => self.params().into_iter().map(|(_, v)| v).collect(),
            RuleField::Status => self
                .msg
                .status()
                .map(|s| vec![s.to_string()])
                .unwrap_or_default(),
            RuleField::ContentType => self.header("content-type").map(String::from).collect(),
            RuleField::HasParams | RuleField::WasIntercepted | RuleField::WasModified => Vec::new(),
        }
    }
}

/// The path and query of a request target (origin or absolute form).
fn path_query(target: &str) -> String {
    match target.split_once("://") {
        Some((_, rest)) => match rest.find('/') {
            Some(i) => rest[i..].to_string(),
            None => "/".into(),
        },
        None => target.to_string(),
    }
}

fn form_pairs(s: &str) -> impl Iterator<Item = (String, String)> + '_ {
    s.split('&').filter(|p| !p.is_empty()).map(|p| {
        let (n, v) = p.split_once('=').unwrap_or((p, ""));
        (pct_decode(n), pct_decode(v))
    })
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hex = |c: u8| (c as char).to_digit(16);
                match (hex(b[i + 1]), hex(b[i + 2])) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 2;
                    }
                    _ => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The tables as stored, and whether they are the defaults.
#[derive(Debug, Clone, Serialize)]
pub struct InterceptRulesView {
    pub rules: InterceptRules,
    /// The project has not changed them: these are the defaults.
    pub defaults: bool,
}

/// The last settings of people, by name; what is not such a list is none.
fn last_people(
    store: &oxytalon_store::Store,
) -> Result<serde_json::Map<String, serde_json::Value>, Error> {
    Ok(match store.setting(LAST_PEOPLE)? {
        Some(serde_json::Value::Object(m)) => m,
        _ => Default::default(),
    })
}

/// What the audit log says of a change of `person`'s Intercept.
fn set_args(person: Option<&str>, settings: &InterceptSettings) -> serde_json::Value {
    let mut args = serde_json::json!({ "settings": settings });
    if let Some(p) = person {
        args["person"] = p.into();
    }
    args
}

impl Engine {
    /// The project's interception rules (the defaults until changed).
    pub fn intercept_rules(&self) -> Result<InterceptRulesView, Error> {
        Ok(match self.store().setting(SETTING)? {
            Some(v) => InterceptRulesView {
                rules: serde_json::from_value(v).map_err(|e| {
                    Error::internal(format!("stored interception rules are corrupt: {e}"))
                })?,
                defaults: false,
            },
            None => InterceptRulesView {
                rules: InterceptRules::defaults(),
                defaults: true,
            },
        })
    }

    /// Load the rules at start and, with `on_start: restore`, the switches
    /// last set.
    pub(crate) fn load_intercept_rules(&self) -> Result<(), Error> {
        let rules = self.intercept_rules()?.rules;
        let compiled = rules.compile().unwrap_or_else(|e| {
            tracing::warn!(error = %e, "interception rules not loaded; holding by filter only");
            CompiledRules::default()
        });
        self.intercept().set_rules(compiled);
        if rules.on_start != OnStart::Restore {
            return Ok(());
        }
        // Read first: the store lock must not be held while auditing below.
        let last = self.store().setting(LAST)?.map(|v| (None, v));
        let people = last_people(&self.store())?;
        let people = people
            .into_iter()
            .filter(|(p, _)| self.may_have_listener(p).is_ok())
            .map(|(p, v)| (Some(p), v));
        for (person, v) in last.into_iter().chain(people) {
            match serde_json::from_value::<InterceptSettings>(v) {
                Ok(last) => match crate::hooks::hold_filter(&last) {
                    Ok(filter) => {
                        self.intercept()
                            .set(person.as_deref(), last.clone(), filter);
                        self.store().append_audit(
                            &Origin::System,
                            "intercept.restore",
                            &set_args(person.as_deref(), &last),
                            "ok",
                        )?;
                    }
                    Err(e) => tracing::warn!(error = %e, "last intercept settings not restored"),
                },
                Err(e) => tracing::warn!(error = %e, "last intercept settings are corrupt"),
            }
        }
        Ok(())
    }

    /// Keep the settings for `on_start: restore`, with their audit entry.
    pub(crate) fn keep_last_intercept(
        &self,
        actor: &Origin,
        person: Option<&str>,
        settings: &InterceptSettings,
    ) -> Result<(), Error> {
        let value = serde_json::to_value(settings).map_err(|e| Error::internal(e.to_string()))?;
        let args = set_args(person, settings);
        // One guard: two people may set theirs at the same time.
        let mut store = self.store();
        let (key, value) = match person {
            None => (LAST, value),
            Some(p) => {
                let mut all = last_people(&store)?;
                all.insert(p.to_string(), value);
                (LAST_PEOPLE, all.into())
            }
        };
        store.set_setting(actor, key, &value, "intercept.set", &args)
    }

    /// Forget what was kept for the people `gone` names.
    pub(crate) fn forget_last_intercept(
        &self,
        actor: &Origin,
        gone: impl Fn(&str) -> bool,
    ) -> Result<(), Error> {
        let mut store = self.store();
        let (out, kept): (Vec<_>, Vec<_>) =
            last_people(&store)?.into_iter().partition(|(p, _)| gone(p));
        if out.is_empty() {
            return Ok(());
        }
        let names: Vec<&String> = out.iter().map(|(p, _)| p).collect();
        store.set_setting(
            actor,
            LAST_PEOPLE,
            &serde_json::Map::from_iter(kept).into(),
            "intercept.forget",
            &serde_json::json!({ "people": names }),
        )
    }

    /// Replace both tables and the start-up behaviour (checked and compiled
    /// first). Applies at once to messages not yet held. Agents come
    /// through `perform`.
    pub fn set_intercept_rules(
        &self,
        actor: &Origin,
        rules: InterceptRules,
    ) -> Result<InterceptRulesView, Error> {
        let compiled = rules.compile()?;
        let value = serde_json::to_value(&rules).map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            SETTING,
            &value,
            "intercept.rules.set",
            &serde_json::json!({ "rules": rules }),
        )?;
        self.intercept().set_rules(compiled);
        self.publish(actor, EventKind::InterceptRulesChanged);
        Ok(InterceptRulesView {
            rules,
            defaults: false,
        })
    }

    /// Leave a host or a file extension alone from now on. What is held
    /// already stays held. Agents come through `perform`.
    pub fn skip_intercept(&self, actor: &Origin, skip: &Skip) -> Result<InterceptRulesView, Error> {
        let now = self.intercept_rules()?;
        let rules = now.rules.without(skip)?;
        if rules == now.rules {
            return Ok(now);
        }
        self.set_intercept_rules(actor, rules)
    }

    /// Go back to the default tables (start-up behaviour kept).
    pub fn reset_intercept_rules(&self, actor: &Origin) -> Result<InterceptRulesView, Error> {
        let on_start = self.intercept_rules()?.rules.on_start;
        let mut rules = InterceptRules::defaults();
        rules.on_start = on_start;
        self.set_intercept_rules(actor, rules)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_model::{HookEvent, HttpVersion, Scheme};

    #[test]
    fn leaving_a_host_alone_holds_in_every_group() {
        let holds = |r: &InterceptRules, host: &str, target: &str| {
            let mut m = req(target, "", "a=1");
            m.host = host.into();
            r.compile().unwrap().holds(&m)
        };
        let host = Skip::Host("CDN.acme.test".into());
        let mut r = InterceptRules::defaults();
        r.request[1].enabled = true;
        r.request[2].enabled = true;
        let skipped = r.without(&host).unwrap();
        for target in ["/x", "/x?a=1", "/x.png"] {
            assert!(!holds(&skipped, "cdn.acme.test", target), "{target}");
            assert!(holds(&skipped, "app.acme.test", target), "{target}");
            // The dot is a dot, and a longer name is another host.
            assert!(holds(&skipped, "cdnxacme.test", target));
            assert!(holds(&skipped, "a.cdn.acme.test", target));
        }
        assert_eq!(skipped.request.len(), r.request.len() + 3);
        // Responses are held with their requests only, so nothing to add.
        assert_eq!(skipped.response, r.response);
        assert_eq!(skipped.without(&host).unwrap(), skipped, "once is enough");

        // A table that holds everything, also with only disabled rows.
        let mut all = InterceptRules::defaults();
        all.response.clear();
        for row in &mut all.request {
            row.enabled = false;
        }
        let png = all.without(&Skip::FileExtension(".PNG".into())).unwrap();
        assert!(!holds(&png, "app.acme.test", "/a.png?v=1"));
        assert!(holds(&png, "app.acme.test", "/a.js"));
        assert_eq!(png.response.len(), 1);

        for bad in ["", " ", "a b", "a/b"] {
            assert!(all.without(&Skip::Host(bad.into())).is_err(), "{bad:?}");
        }
        assert_eq!(file_extension("http://a.test/x/y.Tar.GZ?q=.js"), "gz");
        assert_eq!(file_extension("http://a.test"), "");
        assert_eq!(file_extension("/v1.2/users"), "");
    }

    fn req(target: &str, head_extra: &str, body: &str) -> Message {
        Message {
            direction: Direction::Request,
            version: HttpVersion::Http11,
            scheme: Scheme::Https,
            host: "app.acme.test".into(),
            port: 443,
            ip: Some("10.0.0.7".parse().unwrap()),
            person: None,
            method: "POST".into(),
            target: target.into(),
            request: None,
            head: format!("POST {target} HTTP/1.1\r\nHost: app.acme.test\r\n{head_extra}\r\n")
                .into_bytes(),
            body: Some(body.as_bytes().to_vec()),
            request_hooks: Vec::new(),
            request_modified: false,
            handoff: Default::default(),
        }
    }

    fn resp(status: u16, ct: &str, held: bool) -> Message {
        let mut m = req("/x", "", "");
        m.direction = Direction::Response;
        m.method = "GET".into();
        m.head = format!("HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\n\r\n").into_bytes();
        if held {
            m.request_hooks.push(HookEvent {
                stage: "intercept".into(),
                action: "forwarded".into(),
                direction: "request".into(),
                actor: None,
                detail: None,
            });
        }
        m
    }

    fn table(rows: Vec<InterceptRule>, resp: Vec<InterceptRule>) -> CompiledRules {
        InterceptRules {
            request: rows,
            response: resp,
            on_start: OnStart::Off,
            update_content_length: true,
            fix_newlines: true,
        }
        .compile()
        .unwrap()
    }

    #[test]
    fn edit_fixes_are_on_unless_switched_off() {
        // Stored before the switches existed: both on.
        let old: InterceptRules =
            serde_json::from_str(r#"{"request":[],"on_start":"off"}"#).unwrap();
        assert!(old.update_content_length && old.fix_newlines);
        assert_eq!(old.compile().unwrap().fixes, EditFixes::default());
        let off: InterceptRules =
            serde_json::from_str(r#"{"update_content_length":false,"fix_newlines":false}"#)
                .unwrap();
        let f = off.compile().unwrap().fixes;
        assert!(!f.update_content_length && !f.fix_newlines);
        assert!(InterceptRules::defaults().update_content_length);
    }

    #[test]
    fn defaults_skip_static_files_and_hold_responses_only_after_a_held_request() {
        let d = InterceptRules::defaults().compile().unwrap();
        assert!(d.holds(&req("/api/login", "", "")));
        assert!(!d.holds(&req("/static/app.JS?v=3", "", "")));
        assert!(!d.holds(&req("https://app.acme.test/logo.png", "", "")));
        assert!(
            d.holds(&req("/dir.v2/", "", "")),
            "a dot in a directory is no extension"
        );
        assert!(d.holds(&resp(200, "text/html", true)));
        assert!(!d.holds(&resp(200, "text/html", false)));
        assert!(!d.holds(&resp(304, "text/html", true)));
    }

    #[test]
    fn and_binds_tighter_than_or_and_disabled_rows_are_skipped() {
        use Join::{And, Or};
        use RuleField as F;
        // method is GET  OR  (has params AND domain matches acme)
        let t = table(
            vec![
                rule(true, And, F::Method, false, "^get$"),
                rule(true, Or, F::HasParams, false, ""),
                rule(true, And, F::Domain, false, "acme"),
            ],
            vec![],
        );
        assert!(t.holds(&req("/a?x=1", "", "")));
        assert!(!t.holds(&req("/a", "", "")));
        let mut m = req("/a?x=1", "", "");
        m.host = "other.test".into();
        assert!(!t.holds(&m));
        m.method = "GET".into();
        assert!(t.holds(&m));
        // Every row off: hold everything.
        let off = table(vec![rule(false, And, F::Method, false, "^nope$")], vec![]);
        assert!(off.holds(&req("/", "", "")));
    }

    #[test]
    fn fields_read_the_right_parts() {
        use Join::And;
        use RuleField as F;
        let m = req(
            "/p?user=al%20ice",
            "Cookie: sid=abc; theme=dark\r\nContent-Type: application/x-www-form-urlencoded\r\n",
            "pass=s3cret&x=1",
        );
        let one = |f, c: &str| table(vec![rule(true, And, f, false, c)], vec![]).holds(&m);
        assert!(one(F::Domain, r"\.acme\.test$"));
        assert!(one(F::Ip, r"^10\.0\.0\.7$"));
        assert!(one(F::Protocol, "^https$"));
        assert!(one(F::Url, r"^https://app\.acme\.test/p\?user="));
        assert!(one(F::Header, "^content-type: application/x-www"));
        assert!(one(F::Body, "s3cret"));
        assert!(one(F::Message, "^post /p"));
        assert!(one(F::CookieName, "^theme$"));
        assert!(one(F::CookieValue, "^abc$"));
        assert!(one(F::ParamName, "^pass$"));
        assert!(one(F::ParamValue, "^al ice$"));
        assert!(!one(F::ParamName, "^sid$"), "cookies are not parameters");
        assert!(table(vec![rule(true, And, F::HasParams, false, "")], vec![]).holds(&m));
        let plain = req("/p", "", "");
        assert!(!table(vec![rule(true, And, F::HasParams, false, "")], vec![]).holds(&plain));
        // Negation.
        assert!(!table(vec![rule(true, And, F::Domain, true, "acme")], vec![]).holds(&m));
    }

    #[test]
    fn response_fields() {
        use Join::And;
        use RuleField as F;
        let mut m = resp(500, "application/json; charset=utf-8", false);
        m.request_modified = true;
        let one = |f, c: &str| table(vec![], vec![rule(true, And, f, false, c)]).holds(&m);
        assert!(one(F::Status, "^5"));
        assert!(one(F::ContentType, "json"));
        assert!(table(vec![], vec![rule(true, And, F::WasModified, false, "")]).holds(&m));
        assert!(!table(vec![], vec![rule(true, And, F::WasIntercepted, false, "")]).holds(&m));
    }

    #[test]
    fn http2_heads_skip_pseudo_headers() {
        use Join::And;
        use RuleField as F;
        let mut m = req("/a", "", "");
        m.version = HttpVersion::Http2;
        m.head = b":method: POST\r\n:path: /a\r\nx-api-key: k1\r\n\r\n".to_vec();
        let t = table(vec![rule(true, And, F::Header, false, "^:path")], vec![]);
        assert!(!t.holds(&m));
        let t = table(
            vec![rule(true, And, F::Header, false, "^x-api-key: k1$")],
            vec![],
        );
        assert!(t.holds(&m));
    }

    #[test]
    fn bad_tables_are_refused_with_the_row() {
        use Join::And;
        use RuleField as F;
        let bad = |request: Vec<InterceptRule>, response: Vec<InterceptRule>| {
            InterceptRules {
                request,
                response,
                on_start: OnStart::Off,
                update_content_length: true,
                fix_newlines: true,
            }
            .compile()
            .unwrap_err()
            .message
        };
        assert!(
            bad(vec![rule(true, And, F::Status, false, "200")], vec![]).contains("request rule 1")
        );
        assert!(bad(vec![], vec![rule(true, And, F::ParamName, false, "a")]).contains("response"));
        assert!(bad(vec![rule(true, And, F::Domain, false, "(")], vec![]).contains("regular"));
        assert!(bad(vec![rule(true, And, F::Domain, false, "")], vec![]).contains("needs"));
        assert!(
            bad(vec![rule(true, And, F::HasParams, false, "x")], vec![]).contains("no condition")
        );
        assert!(
            bad(vec![rule(false, And, F::Domain, false, "(")], vec![]).contains("regular"),
            "disabled rows are checked too"
        );
        let many = vec![rule(true, And, F::Domain, false, "a"); MAX_RULES + 1];
        assert!(bad(many, vec![]).contains("at most"));
    }

    #[test]
    fn json_shape_is_strict() {
        let ok: InterceptRules = serde_json::from_str(
            r#"{"request":[{"field":"method","condition":"^get$"}],"on_start":"restore"}"#,
        )
        .unwrap();
        assert!(ok.request[0].enabled);
        assert_eq!(ok.request[0].join, Join::And);
        assert_eq!(ok.on_start, OnStart::Restore);
        assert!(
            serde_json::from_str::<InterceptRules>(r#"{"request":[{"field":"nope"}]}"#).is_err()
        );
        assert!(serde_json::from_str::<InterceptRules>(r#"{"extra":1}"#).is_err());
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(pct_decode("a%20b+c%zz%4"), "a b c%zz%4");
        assert_eq!(pct_decode("%41"), "A");
    }
}
