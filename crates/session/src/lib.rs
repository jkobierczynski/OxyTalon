//! Session handling's pure parts: what a session profile is (a cookie jar,
//! variables, extraction and injection rules, macros) and the functions that
//! prepare a request from it and learn from a response.
//!
//! Nothing here does I/O. The engine (`oxytalon-core`) stores profiles,
//! runs macros through the scope-checked connector and records every
//! request as a flow.
//!
//! Preparing a request (see [`prepare`]), in this order:
//!
//! 1. `{{name}}` placeholders (`{{name|url}}` percent-encodes) are replaced
//!    by the variable's value. Unknown names stay as written. `{{ }}` was
//!    chosen so it never clashes with the fuzzer's `§` markers.
//! 2. The jar's cookies for the request's host and path are **merged** into
//!    the `Cookie` header: a cookie the request already carries gets the
//!    jar's value in place, the others are appended, and cookies the jar
//!    does not have stay as the tester wrote them.
//! 3. Injection rules write variables into query or body parameters,
//!    headers or cookies.
//! 4. The credential, if the profile has one (see [`credential`]): a
//!    bearer token, API key, basic authentication or an OAuth 2 access
//!    token. Its secret is passed in by the engine, which keeps secrets
//!    apart from the definition.
//!
//! Every edit replaces only the value's bytes; `Content-Length` values are
//! updated when the body changed.
//!
//! Learning from a response: `Set-Cookie` headers update the jar (RFC 6265
//! rules, see [`cookies`]), then extraction rules set variables. A rule
//! that finds nothing leaves its variable as it was.

use std::collections::{BTreeMap, BTreeSet};

use oxytalon_model::{Error, HttpVersion, Scheme};
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};

pub mod check;
pub mod cookies;
pub mod credential;
pub mod extract;
pub mod inject;
pub mod message;
pub mod signer;

pub use check::{CompiledCheck, Expect as CheckExpect, SessionCheck};
pub use cookies::{Cookie, CookieJar, CookieUrl};
pub use credential::{Credential, TokenMeta};
pub use extract::{Extractor, json_path, json_value};
pub use message::Message;
pub use signer::{SignKeys, Signer};

/// Limits on a profile's definition.
pub const MAX_RULES: usize = 100;
pub const MAX_MACROS: usize = 20;
pub const MAX_STEPS: usize = 10;
pub const MAX_TRACK_HOSTS: usize = 20;
pub const NAME_MAX: usize = 64;
/// Longest value kept in a variable.
pub const VALUE_MAX: usize = 64 * 1024;

/// Check a profile, macro or variable name: 1 to 64 of `A-Z a-z 0-9 . _ -`,
/// not all digits (a string of digits is an id).
pub fn validate_name(what: &str, name: &str) -> Result<(), Error> {
    let ok = !name.is_empty()
        && name.len() <= NAME_MAX
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !name.bytes().all(|b| b.is_ascii_digit());
    if ok {
        Ok(())
    } else {
        Err(Error::invalid(format!(
            "invalid {what} name {name:?}: use 1-{NAME_MAX} letters, digits, '.', '_' or '-', not only digits"
        )))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    Extract,
    Inject,
}

impl RuleKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RuleKind::Extract => "extract",
            RuleKind::Inject => "inject",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "extract" => Ok(RuleKind::Extract),
            "inject" => Ok(RuleKind::Inject),
            o => Err(Error::invalid(format!(
                "unknown rule kind {o:?}; use extract or inject"
            ))),
        }
    }
}

/// Where a rule reads (extract) or writes (inject).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Location {
    /// Extract: a regex over the head and the decoded body; `name` is the
    /// pattern and `group` the capture group.
    Regex,
    /// Extract: an HTML `<input name=...>`'s value.
    Form,
    /// Extract: an HTML `<meta name=...>`'s content.
    Meta,
    /// Extract: a JSON path (`data.items[0].token`).
    Json,
    /// Extract: a response header. Inject: a request header (added when missing).
    Header,
    /// Extract: a cookie the response sets. Inject: a request cookie.
    Cookie,
    /// Inject: a query parameter.
    Query,
    /// Inject: a body parameter (form, JSON or multipart).
    Body,
    /// Inject: query and body parameters.
    Param,
}

impl Location {
    pub const ALL: [Location; 9] = [
        Location::Regex,
        Location::Form,
        Location::Meta,
        Location::Json,
        Location::Header,
        Location::Cookie,
        Location::Query,
        Location::Body,
        Location::Param,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Location::Regex => "regex",
            Location::Form => "form",
            Location::Meta => "meta",
            Location::Json => "json",
            Location::Header => "header",
            Location::Cookie => "cookie",
            Location::Query => "query",
            Location::Body => "body",
            Location::Param => "param",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|l| l.as_str() == s)
            .ok_or_else(|| {
                Error::invalid(format!(
                    "unknown location {s:?}; extract from regex, form, meta, json, header or cookie; inject into query, body, param, header or cookie"
                ))
            })
    }

    pub fn allowed(self, kind: RuleKind) -> bool {
        match kind {
            RuleKind::Extract => matches!(
                self,
                Location::Regex
                    | Location::Form
                    | Location::Meta
                    | Location::Json
                    | Location::Header
                    | Location::Cookie
            ),
            RuleKind::Inject => matches!(
                self,
                Location::Query
                    | Location::Body
                    | Location::Param
                    | Location::Header
                    | Location::Cookie
            ),
        }
    }
}

fn yes() -> bool {
    true
}

/// An extraction or injection rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Unique in the profile; given when the rule is added.
    #[serde(default)]
    pub id: u32,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub kind: RuleKind,
    pub variable: String,
    pub location: Location,
    /// The header, parameter, cookie, input or meta name, the JSON path, or
    /// the regex.
    pub name: String,
    /// Regex capture group (0 is the whole match).
    #[serde(default)]
    pub group: u32,
    /// Inject into query and form values without percent-encoding.
    #[serde(default)]
    pub raw: bool,
}

impl Rule {
    /// `VAR=LOCATION:NAME`, for example `csrf=form:csrf`,
    /// `token=json:data.token`, `csrf=regex:name="csrf" value="([^"]+)"`
    /// (group 1 is used for a regex with groups), `csrf=body:csrf`.
    pub fn parse_spec(kind: RuleKind, spec: &str) -> Result<Rule, Error> {
        let bad = || {
            Error::invalid(format!(
                "invalid rule {spec:?}: write VARIABLE=LOCATION:NAME, for example csrf=form:csrf"
            ))
        };
        let (var, rest) = spec.split_once('=').ok_or_else(bad)?;
        let (loc, name) = rest.split_once(':').ok_or_else(bad)?;
        let location = Location::parse(loc.trim())?;
        let group = match location {
            Location::Regex => {
                let re = Regex::new(name)
                    .map_err(|e| Error::invalid(format!("invalid regex {name:?}: {e}")))?;
                u32::from(re.captures_len() > 1)
            }
            _ => 0,
        };
        let r = Rule {
            id: 0,
            enabled: true,
            kind,
            variable: var.trim().to_string(),
            location,
            name: if location == Location::Regex {
                name.to_string()
            } else {
                name.trim().to_string()
            },
            group,
            raw: false,
        };
        r.validate()?;
        Ok(r)
    }

    pub fn validate(&self) -> Result<(), Error> {
        validate_name("variable", &self.variable)?;
        if !self.location.allowed(self.kind) {
            return Err(Error::invalid(format!(
                "{} rules cannot use {}; extract from regex, form, meta, json, header or cookie; inject into query, body, param, header or cookie",
                self.kind.as_str(),
                self.location.as_str()
            )));
        }
        if self.name.is_empty() {
            return Err(Error::invalid(format!(
                "a {} rule needs a name (or pattern, or path)",
                self.location.as_str()
            )));
        }
        if self.name.len() > 4096 {
            return Err(Error::invalid("the rule's name or pattern is too long"));
        }
        self.extractor().map(|_| ())
    }

    /// The compiled extractor (extract rules only).
    pub fn extractor(&self) -> Result<Option<Extractor>, Error> {
        if self.kind != RuleKind::Extract {
            return Ok(None);
        }
        Ok(Some(match self.location {
            Location::Regex => {
                let re = Regex::new(&self.name)
                    .map_err(|e| Error::invalid(format!("invalid regex {:?}: {e}", self.name)))?;
                if self.group as usize >= re.captures_len() {
                    return Err(Error::invalid(format!(
                        "the regex has {} group(s); group {} does not exist",
                        re.captures_len() - 1,
                        self.group
                    )));
                }
                Extractor::Regex {
                    re,
                    group: self.group as usize,
                }
            }
            Location::Form => Extractor::Form(self.name.clone()),
            Location::Meta => Extractor::Meta(self.name.clone()),
            Location::Json => Extractor::Json(json_path(&self.name).map_err(Error::invalid)?),
            Location::Header => Extractor::Header(self.name.clone()),
            Location::Cookie => Extractor::Cookie(self.name.clone()),
            _ => return Ok(None),
        }))
    }

    /// `csrf=form:csrf`.
    pub fn spec(&self) -> String {
        format!("{}={}:{}", self.variable, self.location.as_str(), self.name)
    }

    /// `extract csrf from form:csrf`, `inject csrf into body:csrf`.
    pub fn describe(&self) -> String {
        let mut s = match self.kind {
            RuleKind::Extract => format!(
                "extract {} from {}:{}",
                self.variable,
                self.location.as_str(),
                self.name
            ),
            RuleKind::Inject => format!(
                "inject {} into {}:{}",
                self.variable,
                self.location.as_str(),
                self.name
            ),
        };
        if self.location == Location::Regex && self.group != 0 {
            s.push_str(&format!(" (group {})", self.group));
        }
        if self.raw {
            s.push_str(" (raw)");
        }
        if !self.enabled {
            s.push_str(" [disabled]");
        }
        s
    }
}

/// When a macro runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Trigger {
    /// Only when run by hand (`session macro run`, the desktop's Test macro).
    Manual,
    /// Before every request.
    Before,
    /// Before the first request and then every `n` requests.
    Every { n: u32 },
    /// After a response with one of these statuses, or matching the regex
    /// (head and decoded body): run the macro and send the request once
    /// more.
    OnMatch {
        #[serde(default)]
        statuses: Vec<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pattern: Option<String>,
    },
}

impl Trigger {
    /// `manual`, `before`, `every:N`, `on-status:403[,401]`, `on-match:REGEX`.
    pub fn parse(s: &str) -> Result<Self, Error> {
        let bad = || {
            Error::invalid(format!(
                "invalid trigger {s:?}; use manual, before, every:N, on-status:CODE[,CODE] or on-match:REGEX"
            ))
        };
        let t = match s.split_once(':') {
            None if s == "manual" => Trigger::Manual,
            None if s == "before" => Trigger::Before,
            Some(("every", n)) => Trigger::Every {
                n: n.trim().parse().map_err(|_| bad())?,
            },
            Some(("on-status", codes)) => Trigger::OnMatch {
                statuses: codes
                    .split(',')
                    .map(|c| c.trim().parse::<u16>())
                    .collect::<Result<_, _>>()
                    .map_err(|_| bad())?,
                pattern: None,
            },
            Some(("on-match", re)) => Trigger::OnMatch {
                statuses: Vec::new(),
                pattern: Some(re.to_string()),
            },
            _ => return Err(bad()),
        };
        t.validate()?;
        Ok(t)
    }

    pub fn validate(&self) -> Result<(), Error> {
        match self {
            Trigger::Every { n: 0 } => Err(Error::invalid("every:N needs N of 1 or more")),
            Trigger::OnMatch { statuses, pattern } => {
                if statuses.is_empty() && pattern.as_deref().is_none_or(str::is_empty) {
                    return Err(Error::invalid(
                        "an on-match trigger needs a status or a pattern",
                    ));
                }
                if let Some(p) = pattern {
                    Regex::new(p)
                        .map_err(|e| Error::invalid(format!("invalid regex {p:?}: {e}")))?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub fn text(&self) -> String {
        match self {
            Trigger::Manual => "manual".into(),
            Trigger::Before => "before".into(),
            Trigger::Every { n } => format!("every:{n}"),
            Trigger::OnMatch { statuses, pattern } => {
                let mut parts = Vec::new();
                if !statuses.is_empty() {
                    parts.push(format!(
                        "on-status:{}",
                        statuses
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(",")
                    ));
                }
                if let Some(p) = pattern {
                    parts.push(format!("on-match:{p}"));
                }
                parts.join(" ")
            }
        }
    }

    /// Runs before the main request (as opposed to after its response).
    pub fn is_before(&self) -> bool {
        matches!(self, Trigger::Before | Trigger::Every { .. })
    }
}

/// Bytes as a hex string in JSON (requests need not be UTF-8).
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s).map_err(serde::de::Error::custom)
    }
}

/// One request of a macro, copied when the macro was defined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub sni: Option<String>,
    pub http_version: HttpVersion,
    #[serde(with = "hex_bytes")]
    pub request: Vec<u8>,
    /// Where it was copied from: `flow:12`, `replay:login`, `raw`.
    #[serde(default)]
    pub source: Option<String>,
}

impl Step {
    /// `https://host:port`.
    pub fn url(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("{}://{host}:{}", self.scheme.as_str(), self.port)
    }

    /// The first line of the request, for listings.
    pub fn first_line(&self) -> String {
        let m = Message::parse(&self.request);
        if m.is_h2() {
            let method = m.header(":method").unwrap_or_default();
            let path = m.header(":path").unwrap_or_default();
            return format!("{method} {path} HTTP/2");
        }
        let line = self
            .request
            .split(|b| *b == b'\n')
            .next()
            .unwrap_or_default();
        String::from_utf8_lossy(line).trim_end().to_string()
    }
}

/// An ordered list of requests with their own extraction rules (applied to
/// every step's response, after the profile's own).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Macro {
    pub name: String,
    pub trigger: Trigger,
    pub steps: Vec<Step>,
    #[serde(default)]
    pub extract: Vec<Rule>,
}

impl Macro {
    pub fn validate(&self) -> Result<(), Error> {
        validate_name("macro", &self.name)?;
        self.trigger.validate()?;
        if self.steps.is_empty() || self.steps.len() > MAX_STEPS {
            return Err(Error::invalid(format!(
                "a macro has 1 to {MAX_STEPS} steps"
            )));
        }
        if self.steps.iter().any(|s| s.request.is_empty()) {
            return Err(Error::invalid("a macro step's request is empty"));
        }
        if self.extract.len() > MAX_RULES {
            return Err(Error::invalid(format!(
                "at most {MAX_RULES} rules per macro"
            )));
        }
        for r in &self.extract {
            if r.kind != RuleKind::Extract {
                return Err(Error::invalid("a macro's own rules are extraction rules"));
            }
            r.validate()?;
        }
        Ok(())
    }
}

/// A profile's definition: changed only by people or approved agents, and
/// audited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileConfig {
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub macros: Vec<Macro>,
    /// Proxied traffic to these hosts (exact, or `*.example.com`) updates
    /// the jar: `Set-Cookie` in responses, and cookies the browser sends.
    #[serde(default)]
    pub track_hosts: Vec<String>,
    /// Apply and update the cookie jar (on by default).
    #[serde(default = "yes")]
    pub use_jar: bool,
    #[serde(default)]
    pub next_rule_id: u32,
    /// What authenticates the profile's requests (its secrets are kept
    /// apart; see [`credential`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<Credential>,
    /// Signs every request last, after the credential (its secrets are
    /// kept apart, like the credential's; see [`signer`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<Signer>,
    /// Proxied requests to these hosts (exact, or `*.example.com`) are
    /// signed again by the proxy's `signer` stage, after match-and-replace
    /// and Intercept edits (empty: none).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resign_hosts: Vec<String>,
    /// A request that tells whether the profile is still logged in, and
    /// the macro that logs in again when it is not (see [`check`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<SessionCheck>,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            macros: Vec::new(),
            track_hosts: Vec::new(),
            use_jar: true,
            next_rule_id: 0,
            credential: None,
            signer: None,
            resign_hosts: Vec::new(),
            check: None,
        }
    }
}

impl ProfileConfig {
    pub fn validate(&self) -> Result<(), Error> {
        if self.rules.len() > MAX_RULES {
            return Err(Error::invalid(format!(
                "at most {MAX_RULES} rules per profile"
            )));
        }
        if self.macros.len() > MAX_MACROS {
            return Err(Error::invalid(format!(
                "at most {MAX_MACROS} macros per profile"
            )));
        }
        if self.track_hosts.len() > MAX_TRACK_HOSTS {
            return Err(Error::invalid(format!(
                "at most {MAX_TRACK_HOSTS} tracked hosts"
            )));
        }
        for r in &self.rules {
            r.validate()?;
        }
        if let Some(c) = &self.credential {
            c.validate()?;
        }
        if let Some(sg) = &self.signer {
            sg.validate()?;
        }
        if self.resign_hosts.len() > MAX_TRACK_HOSTS {
            return Err(Error::invalid(format!(
                "at most {MAX_TRACK_HOSTS} re-sign hosts"
            )));
        }
        if !self.resign_hosts.is_empty() && self.signer.is_none() {
            return Err(Error::invalid("re-signing proxied requests needs a signer"));
        }
        for (i, m) in self.macros.iter().enumerate() {
            m.validate()?;
            if self.macros[..i].iter().any(|o| o.name == m.name) {
                return Err(Error::invalid(format!(
                    "a macro named {:?} already exists",
                    m.name
                )));
            }
        }
        if let Some(c) = &self.check {
            c.validate()?;
            if !self.macros.iter().any(|m| m.name == c.login) {
                return Err(Error::invalid(format!(
                    "the session check logs in with macro {:?}, which the profile does not have",
                    c.login
                )));
            }
        }
        Ok(())
    }

    /// Add a rule, giving it the next id.
    pub fn add_rule(&mut self, mut rule: Rule) -> Result<Rule, Error> {
        rule.validate()?;
        if self.rules.len() >= MAX_RULES {
            return Err(Error::invalid(format!(
                "at most {MAX_RULES} rules per profile"
            )));
        }
        self.next_rule_id += 1;
        rule.id = self.next_rule_id;
        self.rules.push(rule.clone());
        Ok(rule)
    }

    /// Whether proxied traffic to `host` updates this profile's jar.
    pub fn tracks(&self, host: &str) -> bool {
        host_listed(&self.track_hosts, host)
    }

    /// Whether the proxy signs requests to `host` again with this
    /// profile's signer.
    pub fn resigns(&self, host: &str) -> bool {
        self.signer.is_some() && host_listed(&self.resign_hosts, host)
    }

    /// The most requests one main request can cause through macros: the
    /// before macros, and an on-match macro plus the retry. With `n` main
    /// requests, `every:K` macros run `ceil(n / K)` times. An OAuth 2
    /// credential adds a token request per main request at worst, and with
    /// `refresh_on` statuses a second one and the retry.
    pub fn extra_requests(&self, n: u64) -> u64 {
        let mut extra: u64 = match &self.credential {
            Some(Credential::Oauth2(o)) if o.refresh_on.is_empty() => n,
            Some(Credential::Oauth2(_)) => n.saturating_mul(3),
            _ => 0,
        };
        for m in &self.macros {
            let steps = m.steps.len() as u64;
            let runs = match &m.trigger {
                Trigger::Manual => 0,
                Trigger::Before => n,
                Trigger::Every { n: k } => n.div_ceil(u64::from(*k).max(1)),
                // The macro and one retry of the main request.
                Trigger::OnMatch { .. } => {
                    extra = extra.saturating_add(n);
                    n
                }
            };
            extra = extra.saturating_add(runs.saturating_mul(steps));
        }
        if let Some(c) = &self.check
            && c.every > 0
        {
            // The check request, and the login macro when it says no.
            let runs = n.div_ceil(u64::from(c.every));
            let login = self.macro_steps(&c.login);
            extra = extra.saturating_add(runs.saturating_mul(1 + login));
        }
        extra
    }

    /// The steps of the macro named `name` (0 when there is none).
    pub fn macro_steps(&self, name: &str) -> u64 {
        self.macros
            .iter()
            .find(|m| m.name == name)
            .map_or(0, |m| m.steps.len() as u64)
    }

    /// The most requests one logging in again can take: the session check,
    /// the longest macro that can log in (the check's, or one with an
    /// on-match trigger) and, for an OAuth 2 credential, two token
    /// requests.
    pub fn relogin_requests(&self) -> u64 {
        let mut longest = self
            .check
            .as_ref()
            .map_or(0, |c| self.macro_steps(&c.login));
        for m in &self.macros {
            if matches!(m.trigger, Trigger::OnMatch { .. }) {
                longest = longest.max(m.steps.len() as u64);
            }
        }
        let check = u64::from(self.check.is_some());
        let token = match &self.credential {
            Some(Credential::Oauth2(_)) => 2,
            _ => 0,
        };
        check + longest + token
    }

    /// Whether the profile has anything to log in again with: a session
    /// check, an on-match macro or an OAuth 2 credential.
    pub fn can_relogin(&self) -> bool {
        self.check.is_some()
            || matches!(self.credential, Some(Credential::Oauth2(_)))
            || self
                .macros
                .iter()
                .any(|m| matches!(m.trigger, Trigger::OnMatch { .. }))
    }
}

/// Whether `host` is one of `hosts` (exact, or `*.example.com`).
pub fn host_listed(hosts: &[String], host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    hosts.iter().any(|t| {
        let t = t.to_ascii_lowercase();
        match t.strip_prefix("*.") {
            Some(base) => host == base || host.ends_with(&format!(".{base}")),
            None => host == t,
        }
    })
}

/// A variable's current value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Variable {
    pub value: String,
    pub updated_ms: i64,
    /// What set it: `set by user:alice`, `flow 12 (form:csrf)`.
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub from: Came,
}

/// Where a variable's value came from, for what an agent may do with it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Came {
    /// Stored before this was kept.
    #[default]
    Unknown,
    Person,
    Agent,
    /// An answer of this host.
    Host(String),
}

/// Something of a profile that a person sent to a site, or allowed an agent
/// to send there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sent {
    pub what: Carried,
    pub to: String,
    /// The person.
    pub by: String,
    pub at_ms: i64,
}

/// What of a profile a request carries.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Carried {
    /// The credential, or a signature made with the signer's keys.
    Credential,
    /// A variable, and the site whose answer gave its value (none: a person
    /// set it, or that is not known).
    Variable { name: String, site: Option<String> },
}

impl std::fmt::Display for Carried {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Credential => f.write_str("the credential"),
            Self::Variable {
                name,
                site: Some(s),
            } => write!(f, "the variable {name} from {s}"),
            Self::Variable { name, site: None } => write!(f, "the variable {name}"),
        }
    }
}

/// A profile's live state: changed by traffic, not audited (like flows).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileState {
    #[serde(default)]
    pub jar: CookieJar,
    #[serde(default)]
    pub vars: BTreeMap<String, Variable>,
    /// Main requests sent with the profile (for `every:N`).
    #[serde(default)]
    pub requests: u64,
    /// The OAuth 2 token's details (the token itself is kept as a secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<TokenMeta>,
    /// Where a person let what the profile holds go.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sent: Vec<Sent>,
    /// A person took that back: only `sent` counts from then on, not what a
    /// site is seen to have already.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sent_only: bool,
}

impl ProfileState {
    pub fn set_var(&mut self, name: &str, value: &str, source: String, from: Came, now_ms: i64) {
        let mut v = value.to_string();
        if v.len() > VALUE_MAX {
            let mut end = VALUE_MAX;
            while !v.is_char_boundary(end) {
                end -= 1;
            }
            v.truncate(end);
        }
        self.vars.insert(
            name.to_string(),
            Variable {
                value: v,
                updated_ms: now_ms,
                source,
                from,
            },
        );
    }
}

/// A profile's rules and macros, compiled once per send or job.
#[derive(Debug, Clone)]
pub struct Compiled {
    pub config: ProfileConfig,
    extract: Vec<(Rule, Extractor)>,
    macro_extract: Vec<Vec<(Rule, Extractor)>>,
    macro_match: Vec<Option<Regex>>,
    check: Option<CompiledCheck>,
}

fn compile_extract(rules: &[Rule]) -> Result<Vec<(Rule, Extractor)>, Error> {
    let mut out = Vec::new();
    for r in rules.iter().filter(|r| r.enabled) {
        if let Some(x) = r.extractor()? {
            out.push((r.clone(), x));
        }
    }
    Ok(out)
}

/// What [`Compiled::prepare`] did.
#[derive(Debug, Clone, Default)]
pub struct Prepared {
    pub bytes: Vec<u8>,
    /// What changed, for the flow's hook notes.
    pub notes: Vec<String>,
    /// The variables whose values went in.
    pub variables: BTreeSet<String>,
    /// The credential's value or a signature went in.
    pub credential: bool,
}

/// Cookie and header names the request already carries a value for that the
/// profile must not overwrite or re-add. An active-scan rule puts its attack
/// value on an insertion point (a cookie, the `Authorization` header); the
/// profile's jar, credential and injection rules would otherwise clobber it,
/// so the probe would never reach the target with its payload. The caller
/// builds this by diffing the probe request against the unmodified base, and
/// `prepare`/`prepare_auth` leave the named cookies and headers alone.
///
/// Cookie names compare exactly (RFC 6265 cookie names are case-sensitive);
/// header names compare case-insensitively.
#[derive(Debug, Clone, Default)]
pub struct Keep {
    cookies: BTreeSet<String>,
    headers: BTreeSet<String>,
}

impl Keep {
    /// Names whose value the probe request changed from the base request
    /// (a changed value, a removed one, or a newly added one): those are the
    /// rule's doing and must survive the profile. `Host`, `Content-Length`
    /// and `Cookie` are never header entries (the jar and the engine own
    /// them; cookies are compared as cookies).
    pub fn from_diff(base: &[u8], probe: &[u8]) -> Self {
        let b = Message::parse(base);
        let p = Message::parse(probe);
        let header_value = |m: &Message<'_>, name: &str| -> Option<String> {
            let vals: Vec<String> = m
                .headers_named(name)
                .iter()
                .map(|h| String::from_utf8_lossy(&m.raw[h.value.clone()]).into_owned())
                .collect();
            if vals.is_empty() {
                None
            } else {
                Some(vals.join("\n"))
            }
        };
        let managed = |n: &str| {
            n.eq_ignore_ascii_case("cookie")
                || n.eq_ignore_ascii_case("host")
                || n.eq_ignore_ascii_case("content-length")
        };
        let mut header_names: BTreeSet<String> = BTreeSet::new();
        for m in [&b, &p] {
            for h in m.headers() {
                let name = String::from_utf8_lossy(&m.raw[h.name.clone()]).to_ascii_lowercase();
                if !managed(&name) {
                    header_names.insert(name);
                }
            }
        }
        let mut headers = BTreeSet::new();
        for name in header_names {
            if header_value(&b, &name) != header_value(&p, &name) {
                headers.insert(name);
            }
        }
        let bc = cookie_pairs(&b);
        let pc = cookie_pairs(&p);
        let mut cookies = BTreeSet::new();
        for name in bc.keys().chain(pc.keys()) {
            if bc.get(name) != pc.get(name) {
                cookies.insert(name.clone());
            }
        }
        Self { cookies, headers }
    }

    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty() && self.headers.is_empty()
    }

    /// The jar must not send this cookie (the request sets its own value).
    pub fn keeps_cookie(&self, name: &str) -> bool {
        self.cookies.contains(name)
    }

    /// The profile must not write this header (the request set its own value).
    pub fn keeps_header(&self, name: &str) -> bool {
        self.headers.contains(&name.to_ascii_lowercase())
    }
}

/// The `name=value` pairs of a request's `Cookie` headers (last value wins,
/// as a server reads them).
fn cookie_pairs(m: &Message<'_>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for h in m.headers_named("cookie") {
        let value = &m.raw[h.value.clone()];
        for part in value.split(|b| *b == b';') {
            let part = part
                .iter()
                .skip_while(|b| matches!(b, b' ' | b'\t'))
                .copied()
                .collect::<Vec<u8>>();
            if part.is_empty() {
                continue;
            }
            let (name, val) = match part.iter().position(|b| *b == b'=') {
                Some(i) => (&part[..i], &part[i + 1..]),
                None => (&part[..], &[][..]),
            };
            out.insert(
                String::from_utf8_lossy(name).trim().to_string(),
                String::from_utf8_lossy(val).to_string(),
            );
        }
    }
    out
}

impl Compiled {
    pub fn new(config: ProfileConfig) -> Result<Self, Error> {
        config.validate()?;
        let extract = compile_extract(&config.rules)?;
        let mut macro_extract = Vec::new();
        let mut macro_match = Vec::new();
        for m in &config.macros {
            macro_extract.push(compile_extract(&m.extract)?);
            macro_match.push(match &m.trigger {
                Trigger::OnMatch {
                    pattern: Some(p), ..
                } if !p.is_empty() => {
                    Some(Regex::new(p).map_err(|e| Error::invalid(format!("invalid regex: {e}")))?)
                }
                _ => None,
            });
        }
        let check = match &config.check {
            Some(c) => Some(CompiledCheck::new(c.clone())?),
            None => None,
        };
        Ok(Self {
            config,
            extract,
            macro_extract,
            macro_match,
            check,
        })
    }

    /// The session check, compiled.
    pub fn check(&self) -> Option<&CompiledCheck> {
        self.check.as_ref()
    }

    /// The index of the session check's login macro.
    pub fn check_login(&self) -> Option<usize> {
        let c = self.check.as_ref()?;
        self.config
            .macros
            .iter()
            .position(|m| m.name == c.check.login)
    }

    /// Macros that run before main request number `n` (1 is the first):
    /// `before` always, `every:K` on requests 1, K+1, 2K+1...
    pub fn before_macros(&self, n: u64) -> Vec<usize> {
        self.config
            .macros
            .iter()
            .enumerate()
            .filter(|(_, m)| match m.trigger {
                Trigger::Before => true,
                Trigger::Every { n: k } => n.saturating_sub(1).is_multiple_of(u64::from(k.max(1))),
                _ => false,
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// The first on-match macro whose condition this response meets.
    pub fn retry_macro(&self, status: Option<u16>, head: &[u8], body: &[u8]) -> Option<usize> {
        self.config.macros.iter().enumerate().find_map(|(i, m)| {
            let Trigger::OnMatch { statuses, .. } = &m.trigger else {
                return None;
            };
            let by_status = status.is_some_and(|s| statuses.contains(&s));
            let by_pattern = self.macro_match[i]
                .as_ref()
                .is_some_and(|re| re.is_match(head) || re.is_match(body));
            (by_status || by_pattern).then_some(i)
        })
    }

    /// Build the request to send from `raw` (see the crate docs), without
    /// the credential.
    pub fn prepare(
        &self,
        raw: &[u8],
        fallback_host: &str,
        https: bool,
        state: &ProfileState,
        now_ms: i64,
        keep: &Keep,
    ) -> Prepared {
        self.prepare_inner(raw, fallback_host, https, state, now_ms, None, keep)
    }

    /// Build the request to send from `raw` (see the crate docs) with the
    /// credential and the signer; `auth` is the credential's secret or
    /// access token (`None`: no value for it yet, which is noted), `sign`
    /// the signer's keys (a profile with a signer and no keys is noted).
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_auth(
        &self,
        raw: &[u8],
        fallback_host: &str,
        https: bool,
        state: &ProfileState,
        now_ms: i64,
        auth: Option<&str>,
        sign: Option<&SignKeys<'_>>,
        keep: &Keep,
    ) -> Prepared {
        let mut p = self.prepare_inner(raw, fallback_host, https, state, now_ms, Some(auth), keep);
        if let Some(sg) = &self.config.signer {
            match sign {
                Some(k) => {
                    let e = sg.sign(&p.bytes, fallback_host, k);
                    match e.note {
                        Some(n) => p.notes.push(format!("signer ({}): {n}", sg.kind())),
                        None => p.notes.push(format!("signed: {}", sg.describe())),
                    }
                    p.bytes = e.bytes;
                    p.credential = true;
                }
                None => p.notes.push(format!("signer ({}): no keys", sg.kind())),
            }
        }
        p
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_inner(
        &self,
        raw: &[u8],
        fallback_host: &str,
        https: bool,
        state: &ProfileState,
        now_ms: i64,
        auth: Option<Option<&str>>,
        keep: &Keep,
    ) -> Prepared {
        let mut notes = Vec::new();
        let (e, unknown) =
            inject::placeholders(raw, &|n| state.vars.get(n).map(|v| v.value.clone()));
        let mut variables = self.variables_for(raw);
        variables.retain(|n| state.vars.contains_key(n));
        let mut credential = false;
        if e.count > 0 {
            notes.push(format!("{} placeholder(s) replaced", e.count));
        }
        if !unknown.is_empty() {
            notes.push(format!("no value for {{{{{}}}}}", unknown.join("}}, {{")));
        }
        notes.extend(e.note);
        let mut bytes = e.bytes;
        if self.config.use_jar {
            let (host, path) = message::request_host_path(&bytes, fallback_host);
            let url = CookieUrl {
                host: &host,
                path: &path,
                https,
            };
            let cookies: Vec<(String, String)> = state
                .jar
                .matching(&url, now_ms)
                .into_iter()
                .filter(|c| !keep.keeps_cookie(&c.name))
                .map(|c| (c.name.clone(), c.value.clone()))
                .collect();
            let held = state
                .jar
                .matching(&url, now_ms)
                .into_iter()
                .filter(|c| keep.keeps_cookie(&c.name))
                .map(|c| c.name.clone())
                .collect::<Vec<_>>();
            if !held.is_empty() {
                notes.push(format!(
                    "cookie jar: left {} for the request's own value",
                    held.join(", ")
                ));
            }
            if !cookies.is_empty() {
                let e = inject::set_cookies(&bytes, &cookies);
                notes.push(format!(
                    "cookie jar: {}",
                    cookies
                        .iter()
                        .map(|(n, _)| n.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                bytes = e.bytes;
            }
        }
        for r in self
            .config
            .rules
            .iter()
            .filter(|r| r.enabled && r.kind == RuleKind::Inject)
        {
            let Some(v) = state.vars.get(&r.variable) else {
                notes.push(format!("{}: no value yet", r.describe()));
                continue;
            };
            let kept = match r.location {
                Location::Header => keep.keeps_header(&r.name),
                Location::Cookie => keep.keeps_cookie(&r.name),
                _ => false,
            };
            if kept {
                notes.push(format!(
                    "{}: left for the request's own value",
                    r.describe()
                ));
                continue;
            }
            let into = match r.location {
                Location::Query => inject::Into::Query,
                Location::Body => inject::Into::Body,
                Location::Param => inject::Into::Param,
                Location::Header => inject::Into::Header,
                Location::Cookie => inject::Into::Cookie,
                _ => continue,
            };
            let e = inject::inject(&bytes, into, &r.name, &v.value, r.raw);
            if e.count > 0 {
                notes.push(r.describe());
            }
            if let Some(n) = e.note {
                notes.push(format!("{}: {n}", r.describe()));
            }
            bytes = e.bytes;
        }
        if let (Some(c), Some(auth)) = (&self.config.credential, auth) {
            if c.is_kept(keep) {
                notes.push(format!(
                    "credential ({}): left for the request's own value",
                    c.describe()
                ));
            } else {
                match auth {
                    Some(v) => {
                        let e = c.apply(&bytes, v);
                        match e.note {
                            Some(n) => notes.push(format!("credential ({}): {n}", c.describe())),
                            None => notes.push(format!("credential: {}", c.describe())),
                        }
                        bytes = e.bytes;
                        credential = true;
                    }
                    None => notes.push(format!("credential ({}): no value yet", c.describe())),
                }
            }
        }
        Prepared {
            bytes,
            notes,
            variables,
            credential,
        }
    }

    /// The variables a request with this profile takes: those it names and
    /// those of the injection rules.
    pub fn variables_for(&self, raw: &[u8]) -> BTreeSet<String> {
        let named = std::cell::RefCell::new(BTreeSet::new());
        let _ = inject::placeholders(raw, &|n| {
            named.borrow_mut().insert(n.to_string());
            None
        });
        let mut out = named.into_inner();
        out.extend(
            self.config
                .rules
                .iter()
                .filter(|r| r.enabled && r.kind == RuleKind::Inject)
                .map(|r| r.variable.clone()),
        );
        out
    }

    /// Update the jar from a response's `Set-Cookie` headers. `request` is
    /// the request as sent (its `Host` and path scope the cookies).
    pub fn learn_cookies(
        &self,
        state: &mut ProfileState,
        request: &[u8],
        fallback_host: &str,
        https: bool,
        response_head: &[u8],
        now_ms: i64,
    ) -> Vec<String> {
        if !self.config.use_jar {
            return Vec::new();
        }
        learn_cookies(
            &mut state.jar,
            request,
            fallback_host,
            https,
            response_head,
            now_ms,
        )
    }

    /// Run the profile's extraction rules (and, with `macro_index`, that
    /// macro's) on a response; returns the values found, in rule order.
    pub fn extract(
        &self,
        macro_index: Option<usize>,
        head: &[u8],
        body: &[u8],
    ) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        let macro_rules = macro_index
            .and_then(|i| self.macro_extract.get(i))
            .map(Vec::as_slice)
            .unwrap_or_default();
        for (r, x) in self.extract.iter().chain(macro_rules) {
            if let Some(v) = x.extract(head, body) {
                out.push((r.variable.clone(), v, r.spec()));
            }
        }
        out
    }
}

/// Store a response's `Set-Cookie` headers in `jar`; returns notes.
pub fn learn_cookies(
    jar: &mut CookieJar,
    request: &[u8],
    fallback_host: &str,
    https: bool,
    response_head: &[u8],
    now_ms: i64,
) -> Vec<String> {
    let (host, path) = message::request_host_path(request, fallback_host);
    let url = CookieUrl {
        host: &host,
        path: &path,
        https,
    };
    let m = Message::parse(response_head);
    let mut set = Vec::new();
    let mut notes = Vec::new();
    for h in m.headers_named("set-cookie") {
        let v = String::from_utf8_lossy(&response_head[h.value]).into_owned();
        match jar.store(&v, &url, now_ms) {
            Ok(cookies::Stored::Set(n)) => set.push(n),
            Ok(cookies::Stored::Removed(n)) => set.push(format!("{n} (removed)")),
            Err(why) => notes.push(format!("Set-Cookie ignored: {why}")),
        }
    }
    if !set.is_empty() {
        notes.insert(0, format!("cookie jar updated: {}", set.join(", ")));
    }
    notes
}

/// Take the cookies of a request's `Cookie` header(s) into `jar`, as a
/// browser sent them: a cookie the jar would send to that URL under the
/// same name gets the value (scripts change cookies too); others are added
/// host-only with path `/`. Returns how many were taken.
pub fn seed_from_request(
    jar: &mut CookieJar,
    request: &[u8],
    fallback_host: &str,
    https: bool,
    now_ms: i64,
) -> usize {
    let (host, path) = message::request_host_path(request, fallback_host);
    let m = Message::parse(request);
    let mut n = 0;
    for h in m.headers_named("cookie") {
        let v = String::from_utf8_lossy(&request[h.value]).into_owned();
        for pair in v.split(';') {
            let Some((k, val)) = pair.split_once('=') else {
                continue;
            };
            let (k, val) = (k.trim(), val.trim());
            if k.is_empty() {
                continue;
            }
            let url = CookieUrl {
                host: &host,
                path: &path,
                https,
            };
            let existing = jar
                .matching(&url, now_ms)
                .into_iter()
                .find(|c| c.name == k)
                .map(|c| (c.domain.clone(), c.path.clone()));
            match existing {
                Some((d, p)) => {
                    if let Some(c) = jar
                        .cookies
                        .iter_mut()
                        .find(|c| c.name == k && c.domain == d && c.path == p)
                    {
                        c.value = val.to_string();
                    }
                }
                None => jar.seed(k, val, &host, now_ms),
            }
            n += 1;
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(req: &[u8]) -> Step {
        Step {
            scheme: Scheme::Http,
            host: "127.0.0.1".into(),
            port: 80,
            sni: None,
            http_version: HttpVersion::Http11,
            request: req.to_vec(),
            source: None,
        }
    }

    #[test]
    fn rule_specs() {
        let r = Rule::parse_spec(RuleKind::Extract, "csrf=form:csrf").unwrap();
        assert_eq!((r.location, r.name.as_str()), (Location::Form, "csrf"));
        assert_eq!(r.describe(), "extract csrf from form:csrf");
        let r = Rule::parse_spec(RuleKind::Extract, r#"t=regex:value="([^"]+)""#).unwrap();
        assert_eq!((r.group, r.name.as_str()), (1, r#"value="([^"]+)""#));
        let r = Rule::parse_spec(RuleKind::Extract, "t=regex:tok[0-9]+").unwrap();
        assert_eq!(r.group, 0);
        assert!(Rule::parse_spec(RuleKind::Extract, "t=body:x").is_err());
        assert!(Rule::parse_spec(RuleKind::Inject, "t=form:x").is_err());
        assert!(Rule::parse_spec(RuleKind::Inject, "t=body:").is_err());
        assert!(Rule::parse_spec(RuleKind::Inject, "bad name=body:x").is_err());
        assert!(Rule::parse_spec(RuleKind::Extract, "t=json:a..b").is_err());
        assert!(Rule::parse_spec(RuleKind::Extract, "t=regex:(").is_err());
        assert!(Rule::parse_spec(RuleKind::Inject, "nolocation").is_err());
        let r = Rule::parse_spec(RuleKind::Inject, "csrf=header:X-CSRF").unwrap();
        assert_eq!(r.spec(), "csrf=header:X-CSRF");
    }

    #[test]
    fn triggers() {
        assert_eq!(Trigger::parse("before").unwrap(), Trigger::Before);
        assert_eq!(Trigger::parse("every:5").unwrap(), Trigger::Every { n: 5 });
        assert_eq!(
            Trigger::parse("on-status:403,401").unwrap(),
            Trigger::OnMatch {
                statuses: vec![403, 401],
                pattern: None
            }
        );
        assert_eq!(
            Trigger::parse("on-match:(?i)log in").unwrap().text(),
            "on-match:(?i)log in"
        );
        for bad in [
            "every:0",
            "every:x",
            "on-status:",
            "on-match:(",
            "sometimes",
        ] {
            assert!(Trigger::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn macro_schedule_and_cost() {
        let mut cfg = ProfileConfig::default();
        let mk = |name: &str, trigger: Trigger, n: usize| Macro {
            name: name.into(),
            trigger,
            steps: vec![step(b"GET / HTTP/1.1\r\n\r\n"); n],
            extract: Vec::new(),
        };
        cfg.macros.push(mk("b", Trigger::Before, 1));
        cfg.macros.push(mk("e", Trigger::Every { n: 3 }, 2));
        cfg.macros.push(mk("m", Trigger::Manual, 5));
        cfg.macros.push(mk(
            "r",
            Trigger::OnMatch {
                statuses: vec![403],
                pattern: Some("expired".into()),
            },
            1,
        ));
        let c = Compiled::new(cfg.clone()).unwrap();
        assert_eq!(c.before_macros(1), [0, 1]);
        assert_eq!(c.before_macros(2), [0]);
        assert_eq!(c.before_macros(4), [0, 1]);
        assert_eq!(c.retry_macro(Some(403), b"", b""), Some(3));
        assert_eq!(c.retry_macro(Some(200), b"", b"session expired"), Some(3));
        assert_eq!(c.retry_macro(Some(200), b"", b"ok"), None);
        // 10 requests: before 10, every:3 runs 4 times x 2 steps, on-match 10 x (1 + retry).
        assert_eq!(cfg.extra_requests(10), 10 + 8 + 20);
        assert_eq!(cfg.extra_requests(1), 1 + 2 + 2);
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(
            json.contains("474554202f20485454502f312e310d0a0d0a"),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<ProfileConfig>(&json).unwrap(), cfg);
        cfg.macros.push(mk("b", Trigger::Before, 1));
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn prepare_and_learn() {
        let mut cfg = ProfileConfig::default();
        cfg.add_rule(Rule::parse_spec(RuleKind::Extract, "csrf=form:csrf").unwrap())
            .unwrap();
        cfg.add_rule(Rule::parse_spec(RuleKind::Inject, "csrf=body:csrf").unwrap())
            .unwrap();
        let c = Compiled::new(cfg).unwrap();
        let mut st = ProfileState::default();
        let now = 1_000;

        let page = b"HTTP/1.1 200 OK\r\nSet-Cookie: session=S1; Path=/; HttpOnly\r\n\r\n";
        let notes = c.learn_cookies(
            &mut st,
            b"GET /my-account HTTP/1.1\r\nHost: lab.test\r\n\r\n",
            "x",
            true,
            page,
            now,
        );
        assert_eq!(notes, ["cookie jar updated: session"]);
        let found = c.extract(None, page, b"<input name=\"csrf\" value=\"T1\">");
        assert_eq!(
            found,
            [("csrf".into(), "T1".into(), "csrf=form:csrf".into())]
        );
        st.set_var("csrf", "T1", "test".into(), Came::Person, now);

        let req = b"POST /my-account/change-email HTTP/1.1\r\nHost: lab.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 30\r\n\r\nemail=a%40b.test&csrf=OLDTOKEN";
        let p = c.prepare(req, "fallback", true, &st, now, &Keep::default());
        assert_eq!(
            String::from_utf8_lossy(&p.bytes),
            "POST /my-account/change-email HTTP/1.1\r\nHost: lab.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 24\r\nCookie: session=S1\r\n\r\nemail=a%40b.test&csrf=T1"
        );
        assert_eq!(
            p.notes,
            ["cookie jar: session", "inject csrf into body:csrf"]
        );
        // The jar does not apply to another host.
        let p = c.prepare(
            b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n",
            "x",
            true,
            &st,
            now,
            &Keep::default(),
        );
        assert_eq!(p.bytes, b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n");
        // Seeding from a browser request.
        let n = seed_from_request(
            &mut st.jar,
            b"GET / HTTP/1.1\r\nHost: B.test\r\nCookie: a=1; b=2\r\n\r\n",
            "x",
            false,
            now,
        );
        assert_eq!(n, 2);
        assert_eq!(
            st.jar
                .header_for(
                    &CookieUrl {
                        host: "b.test",
                        path: "/x",
                        https: false
                    },
                    now
                )
                .unwrap(),
            "a=1; b=2"
        );
        // A cookie the jar already has (any path) is updated, not duplicated.
        let n = seed_from_request(
            &mut st.jar,
            b"GET /x HTTP/1.1\r\nHost: lab.test\r\nCookie: session=S2\r\n\r\n",
            "x",
            true,
            now,
        );
        assert_eq!(n, 1);
        assert_eq!(st.jar.len(), 3);
        assert_eq!(st.jar.cookies[0].value, "S2");
    }

    #[test]
    fn the_credential_goes_last() {
        let mut cfg = ProfileConfig {
            credential: Some(Credential::Bearer {
                header: None,
                prefix: None,
            }),
            ..Default::default()
        };
        cfg.add_rule(Rule::parse_spec(RuleKind::Inject, "t=header:Authorization").unwrap())
            .unwrap();
        let c = Compiled::new(cfg.clone()).unwrap();
        let mut st = ProfileState::default();
        st.set_var("t", "from-rule", "x".into(), Came::Person, 0);
        let req = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
        let p = c.prepare_auth(req, "h", true, &st, 0, Some("TOK"), None, &Keep::default());
        assert_eq!(
            p.bytes,
            b"GET / HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer TOK\r\n\r\n"
        );
        assert_eq!(
            p.notes.last().unwrap(),
            "credential: bearer token in Authorization"
        );
        let p = c.prepare_auth(req, "h", true, &st, 0, None, None, &Keep::default());
        assert!(p.notes.last().unwrap().ends_with("no value yet"));
        // Without the credential (macro steps): the rule's value stays.
        let p = c.prepare(req, "h", true, &st, 0, &Keep::default());
        assert!(String::from_utf8_lossy(&p.bytes).contains("Authorization: from-rule"));
        // OAuth 2 costs token requests.
        cfg.credential = Some(
            serde_json::from_str(
                r#"{"type":"oauth2","grant":"client_credentials","token_url":"https://a/t","client_id":"c"}"#,
            )
            .unwrap(),
        );
        assert_eq!(cfg.extra_requests(10), 30);
        let json = serde_json::to_value(&cfg).unwrap();
        assert_eq!(json["credential"]["type"], "oauth2");
        assert_eq!(serde_json::from_value::<ProfileConfig>(json).unwrap(), cfg);
    }

    #[test]
    fn the_signer_signs_after_the_credential() {
        let signer = signer::HmacSigner {
            parts: vec!["method".into(), "headers".into()],
            headers: vec!["authorization".into()],
            header: "X-Sig".into(),
            ..Default::default()
        };
        let mut cfg = ProfileConfig {
            credential: Some(Credential::Bearer {
                header: None,
                prefix: None,
            }),
            signer: Some(Signer::Hmac(signer)),
            ..Default::default()
        };
        cfg.validate().unwrap();
        let c = Compiled::new(cfg.clone()).unwrap();
        let st = ProfileState::default();
        let req = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
        let keys = SignKeys {
            secret: Some("k"),
            ..Default::default()
        };
        let p = c.prepare_auth(
            req,
            "h",
            true,
            &st,
            0,
            Some("TOK"),
            Some(&keys),
            &Keep::default(),
        );
        let want = hex::encode(signer::hmac_sha256(b"k", b"GET\nauthorization:Bearer TOK"));
        assert!(
            String::from_utf8_lossy(&p.bytes).contains(&format!("X-Sig: {want}\r\n")),
            "{:?}",
            String::from_utf8_lossy(&p.bytes)
        );
        assert!(p.notes.last().unwrap().starts_with("signed: HMAC-SHA256"));
        let p = c.prepare_auth(req, "h", true, &st, 0, Some("TOK"), None, &Keep::default());
        assert_eq!(p.notes.last().unwrap(), "signer (hmac): no keys");
        // Macro steps are not signed.
        let p = c.prepare(req, "h", true, &st, 0, &Keep::default());
        assert_eq!(p.bytes, req);
        // Re-signing hosts need a signer.
        cfg.resign_hosts = vec!["*.api.example".into()];
        assert!(cfg.resigns("x.api.example"));
        assert!(!cfg.resigns("other.example"));
        cfg.signer = None;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn tracking_hosts() {
        let cfg = ProfileConfig {
            track_hosts: vec!["*.lab.test".into(), "Exact.test".into()],
            ..Default::default()
        };
        assert!(cfg.tracks("a.lab.test") && cfg.tracks("lab.test") && cfg.tracks("exact.TEST"));
        assert!(!cfg.tracks("xlab.test") && !cfg.tracks("a.exact.test"));
    }
    #[test]
    fn a_session_check_counts_its_requests_and_needs_its_macro() {
        let step = Step {
            scheme: Scheme::Http,
            host: "app.test".into(),
            port: 80,
            sni: None,
            http_version: HttpVersion::Http11,
            request: b"GET /me HTTP/1.1\r\nHost: app.test\r\n\r\n".to_vec(),
            source: None,
        };
        let login = Macro {
            name: "login".into(),
            trigger: Trigger::Manual,
            steps: vec![step.clone(), step.clone()],
            extract: Vec::new(),
        };
        let mut cfg = ProfileConfig {
            check: Some(SessionCheck {
                step,
                expect: CheckExpect::LoggedIn,
                statuses: vec![200],
                pattern: None,
                every: 5,
                login: "login".into(),
            }),
            ..Default::default()
        };
        assert!(cfg.validate().is_err(), "the login macro must exist");
        cfg.macros.push(login);
        cfg.validate().unwrap();
        // 10 requests: the check twice, each with up to two login steps.
        assert_eq!(cfg.extra_requests(10), 6);
        assert_eq!(cfg.relogin_requests(), 3);
        assert!(cfg.can_relogin());
        let c = Compiled::new(cfg.clone()).unwrap();
        assert_eq!(c.check_login(), Some(0));
        assert!(c.check().unwrap().logged_in(200, b"", b""));
        cfg.check.as_mut().unwrap().every = 0;
        assert_eq!(cfg.extra_requests(10), 0);
    }
}
