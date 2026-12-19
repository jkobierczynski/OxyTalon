//! Template parsing: YAML (serde-saphyr) to [`Template`], or why not.
//!
//! Adapted from brainproxy's `crates/core/src/checks/mod.rs`
//! (https://github.com/r4nd0mth1ngs/brainproxy, Apache-2.0, Copyright 2026 the
//! brainproxy authors). Changes: YAML is read with serde-saphyr (errors carry
//! their line); brainproxy's extensions (`scope`, `inject`, `body-hex`,
//! passive checks, `flow`) and interactsh support are left out; protocols
//! other than HTTP, `flow`, headless, code, workflows, signatures and
//! `{{interactsh-url}}` are named skip reasons; the attack math is
//! `oxytalon-fuzz`'s [`Plan`]; more parts and the `request` part are
//! supported; classification keeps CVE ids and CVSS.

use std::collections::HashSet;
use std::path::{Component, Path};
use std::sync::{Arc, LazyLock};

use oxytalon_fuzz::{Attack as FuzzAttack, PayloadSet, Plan};
use regex::Regex;
use serde_json::Value;

use crate::dsl::{self, RegexProblem};
use crate::{
    Classification, LoadError, Loaded, MAX_COMBOS, MAX_PAYLOAD_FILE, MAX_TEMPLATE_BYTES, Severity,
    Skipped, Template,
};

/// Why a file did not load.
pub(crate) enum Problem {
    /// Not a usable template (with the line when known).
    Invalid(String, Option<u64>),
    /// Valid Nuclei outside the supported subset.
    Unsupported(String),
}

pub(crate) struct Failure {
    id: Option<String>,
    problem: Problem,
}

impl Failure {
    pub(crate) fn invalid(id: Option<String>, m: impl Into<String>) -> Self {
        Failure {
            id,
            problem: Problem::Invalid(m.into(), None),
        }
    }

    pub(crate) fn push_into(self, file: std::path::PathBuf, out: &mut Loaded) {
        match self.problem {
            Problem::Invalid(message, line) => out.errors.push(LoadError {
                file,
                line,
                id: self.id,
                message,
            }),
            Problem::Unsupported(reason) => out.skipped.push(Skipped {
                file,
                id: self.id,
                reason,
            }),
        }
    }
}

pub(crate) type Parsed = Result<Template, Failure>;
type PResult<T> = Result<T, Problem>;

fn invalid<T>(m: impl Into<String>) -> PResult<T> {
    Err(Problem::Invalid(m.into(), None))
}

fn unsupported<T>(m: impl Into<String>) -> PResult<T> {
    Err(Problem::Unsupported(m.into()))
}

/// One entry of `http:` (a request block).
#[derive(Debug, Clone)]
pub(crate) struct Block {
    pub method: String,
    pub paths: Vec<String>,
    pub raws: Vec<String>,
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// Payload names in order, and the plan over their values.
    pub payload_names: Vec<String>,
    pub plan: Option<Plan>,
    pub unsafe_raw: bool,
    pub redirects: bool,
    /// Follow only redirects to the same host.
    pub host_redirects: bool,
    pub max_redirects: u32,
    pub cookie_reuse: bool,
    pub stop_at_first_match: bool,
    /// Matchers run once after all requests of a payload combination, seeing
    /// each response as numbered parts (`body_2`, `status_code_1`).
    pub req_condition: bool,
    pub matchers_and: bool,
    pub matchers: Vec<Matcher>,
    pub extractors: Vec<Extractor>,
    /// Per-request timeout from a raw request's `@timeout:` annotation.
    pub timeout: Option<std::time::Duration>,
}

impl Block {
    /// Payload combinations (1 without payloads).
    pub fn combos(&self) -> u64 {
        self.plan.as_ref().map_or(1, Plan::count)
    }

    /// The payload values of combination `k`, by name.
    pub fn combo(&self, k: u64) -> Vec<(String, String)> {
        let Some(plan) = &self.plan else {
            return Vec::new();
        };
        // Template payload sets have no processors, so nothing is skipped.
        let values = plan.payloads(k).unwrap_or_default();
        self.payload_names
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let v = values
                    .get(i.min(values.len().saturating_sub(1)))
                    .cloned()
                    .flatten()
                    .unwrap_or_default();
                (n.clone(), String::from_utf8_lossy(&v).into_owned())
            })
            .collect()
    }

    pub fn request_count(&self) -> u64 {
        ((self.paths.len() + self.raws.len()) as u64).saturating_mul(self.combos())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Part {
    Body,
    Header,
    All,
    /// The request as sent.
    Request,
    StatusCode,
    ContentLength,
    Duration,
    Host,
    /// One response header (Nuclei exposes `content_type` etc. as parts).
    Named(String),
    /// A part of the nth (1-based) response of the block (`body_2`).
    Nth(usize, Box<Part>),
}

#[derive(Debug, Clone)]
pub(crate) enum MatchKind {
    Word(Vec<String>),
    Regex(Vec<TRegex>),
    Status(Vec<u16>),
    Size(Vec<usize>),
    Binary(Vec<Vec<u8>>),
    Dsl(Vec<dsl::Expr>),
}

/// A matcher or extractor regex: compiled at load, or, when it holds a
/// `{{placeholder}}`, compiled once the placeholder is filled.
#[derive(Debug, Clone)]
pub(crate) enum TRegex {
    Fixed(Arc<Regex>),
    Filled(String),
}

#[derive(Debug, Clone)]
pub(crate) struct Matcher {
    pub kind: MatchKind,
    pub part: Part,
    pub and: bool,
    pub negative: bool,
    pub case_insensitive: bool,
    /// Counts for the block's result but doesn't report a finding alone.
    pub internal: bool,
    pub name: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) enum ExtractKind {
    Regex(Vec<TRegex>, usize),
    Kval(Vec<String>),
    Dsl(Vec<dsl::Expr>),
    Json(Vec<Vec<JsonStep>>),
}

/// A step of the jq path subset `json` extractors support.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum JsonStep {
    Key(String),
    Index(usize),
    /// `[]`: every element (or object value).
    Each,
}

#[derive(Debug, Clone)]
pub(crate) struct Extractor {
    pub kind: ExtractKind,
    pub part: Part,
    pub name: Option<String>,
    pub internal: bool,
}

/// Parses `.a.b`, `.a[0]`, `.["k"]`, `.[]`, and pipes of these (`.[] | .slug`).
pub(crate) fn compile_json_path(q: &str) -> Option<Vec<JsonStep>> {
    let mut steps = Vec::new();
    for part in q.split('|') {
        let b = part.trim().as_bytes();
        if b.first() != Some(&b'.') {
            return None;
        }
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'.' if b
                    .get(i + 1)
                    .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_') =>
                {
                    let start = i + 1;
                    i = start;
                    while i < b.len()
                        && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'-')
                    {
                        i += 1;
                    }
                    steps.push(JsonStep::Key(
                        String::from_utf8_lossy(&b[start..i]).into_owned(),
                    ));
                }
                b'.' if i + 1 == b.len() || b[i + 1] == b'[' => i += 1,
                b'[' => {
                    let end = i + b[i..].iter().position(|c| *c == b']')?;
                    let inner = std::str::from_utf8(&b[i + 1..end]).ok()?.trim();
                    steps.push(if inner.is_empty() {
                        JsonStep::Each
                    } else if let Ok(n) = inner.parse() {
                        JsonStep::Index(n)
                    } else if inner.len() >= 2
                        && inner.starts_with('"')
                        && inner.ends_with('"')
                        && !inner[1..inner.len() - 1].contains(['"', '\\'])
                    {
                        JsonStep::Key(inner[1..inner.len() - 1].to_string())
                    } else {
                        return None;
                    });
                    i = end + 1;
                }
                _ => return None,
            }
        }
    }
    Some(steps)
}

/// Applies a json path; strings come out raw, other values as JSON (like `jq -r`).
pub(crate) fn json_path(root: &Value, steps: &[JsonStep]) -> Vec<String> {
    let mut cur = vec![root];
    for step in steps {
        cur = cur
            .into_iter()
            .flat_map(|v| -> Vec<&Value> {
                match (step, v) {
                    (JsonStep::Key(k), Value::Object(m)) => m.get(k).into_iter().collect(),
                    (JsonStep::Index(n), Value::Array(a)) => a.get(*n).into_iter().collect(),
                    (JsonStep::Each, Value::Array(a)) => a.iter().collect(),
                    (JsonStep::Each, Value::Object(m)) => m.values().collect(),
                    _ => vec![],
                }
            })
            .collect();
    }
    cur.into_iter()
        .filter(|v| !v.is_null())
        .map(|v| match v {
            Value::String(s) => s.clone(),
            v => v.to_string(),
        })
        .collect()
}

pub(crate) fn parse_file(file: &Path, root: &Path) -> Parsed {
    let bytes = match std::fs::metadata(file) {
        Ok(m) if m.len() > MAX_TEMPLATE_BYTES => {
            return Err(Failure::invalid(None, "file too large"));
        }
        Ok(_) => std::fs::read(file),
        Err(e) => Err(e),
    };
    match bytes {
        Ok(b) => parse(&String::from_utf8_lossy(&b), file, Some(root)),
        Err(e) => Err(Failure::invalid(None, e.to_string())),
    }
}

/// Parses one template held in memory (no payload files). Errors read
/// `unsupported: REASON` or the reason it is invalid.
pub fn parse_str(text: &str) -> Result<Template, String> {
    parse(text, Path::new("<inline>"), None).map_err(|f| match f.problem {
        Problem::Invalid(r, Some(line)) => format!("line {line}: {r}"),
        Problem::Invalid(r, None) => r,
        Problem::Unsupported(r) => format!("unsupported: {r}"),
    })
}

/// The first line of a serde-saphyr error (its text can carry a snippet).
fn yaml_message(e: &serde_saphyr::Error) -> String {
    let text = e.to_string();
    let first = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let first = first.trim();
    let first = first.strip_prefix("error: ").unwrap_or(first);
    format!("YAML: {first}")
}

pub(crate) fn parse(text: &str, file: &Path, root: Option<&Path>) -> Parsed {
    let doc: Value = match serde_saphyr::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            return Err(Failure {
                id: None,
                problem: Problem::Invalid(yaml_message(&e), e.location().map(|l| l.line())),
            });
        }
    };
    let id = doc.get("id").and_then(s);
    if id.is_none() && doc.get("info").is_none() {
        // Other YAML next to the templates (profiles, helper data).
        return Err(Failure {
            id,
            problem: Problem::Unsupported("not a template (no id or info)".into()),
        });
    }
    compile(&doc, file, root).map_err(|problem| Failure { id, problem })
}

/// Top-level keys of the supported subset.
const TOP_KEYS: &[&str] = &["id", "info", "http", "requests", "variables"];
/// Top-level keys of other protocols and features, with the skip reason.
const OTHER_TOP: &[(&str, &str)] = &[
    ("dns", "protocol dns (only http is supported)"),
    ("file", "protocol file (only http is supported)"),
    ("network", "protocol network (only http is supported)"),
    ("tcp", "protocol network (only http is supported)"),
    ("ssl", "protocol ssl (only http is supported)"),
    ("websocket", "protocol websocket (only http is supported)"),
    ("whois", "protocol whois (only http is supported)"),
    ("headless", "headless (browser) templates"),
    ("code", "code templates"),
    ("javascript", "javascript templates"),
    ("workflows", "workflows"),
    ("flow", "flow"),
    ("signature", "signed code (signature)"),
    ("self-contained", "self-contained requests"),
    ("constants", "constants"),
];

fn s(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// A string or a list of strings.
fn list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a.iter().filter_map(s).collect(),
        Some(v) => s(v).into_iter().collect(),
        None => vec![],
    }
}

/// A comma-separated string or a list, split and trimmed.
fn csv(v: Option<&Value>) -> Vec<String> {
    let mut out: Vec<String> = list(v)
        .iter()
        .flat_map(|t| t.split(','))
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    let mut seen = HashSet::new();
    out.retain(|t| seen.insert(t.to_ascii_lowercase()));
    out
}

fn flag(v: &Value, key: &str) -> Option<bool> {
    match v.get(key) {
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::String(s)) => Some(s == "true"),
        _ => None,
    }
}

fn compile(doc: &Value, file: &Path, root: Option<&Path>) -> PResult<Template> {
    let Some(obj) = doc.as_object() else {
        return invalid("not a mapping");
    };
    let Some(id) = obj.get("id").and_then(s) else {
        return invalid("missing id");
    };
    if id.is_empty() || id.len() > 200 || id.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return invalid("bad id");
    }
    for (k, why) in OTHER_TOP {
        if obj.contains_key(*k) {
            return unsupported(*why);
        }
    }
    for k in obj.keys() {
        if !TOP_KEYS.contains(&k.as_str()) {
            return unsupported(format!("top-level `{k}`"));
        }
    }
    let info = obj.get("info").cloned().unwrap_or(Value::Null);
    let name = info.get("name").and_then(s).unwrap_or_else(|| id.clone());
    let sev_text = info.get("severity").and_then(s).unwrap_or_default();
    let Some(severity) = Severity::parse(&sev_text) else {
        return invalid(format!("unknown severity {sev_text:?}"));
    };
    let tags = csv(info.get("tags"));
    let authors = csv(info.get("author"));
    let c = info.get("classification");
    let classification = Classification {
        cve_ids: csv(c.and_then(|c| c.get("cve-id")))
            .into_iter()
            .map(|x| x.to_ascii_uppercase())
            .collect(),
        cwe_ids: csv(c.and_then(|c| c.get("cwe-id")))
            .iter()
            .filter_map(|x| {
                x.trim_start_matches(|ch: char| !ch.is_ascii_digit())
                    .parse()
                    .ok()
            })
            .collect(),
        cvss_score: c
            .and_then(|c| c.get("cvss-score"))
            .and_then(s)
            .and_then(|x| x.parse::<f64>().ok())
            .filter(|x| x.is_finite()),
        cvss_metrics: c
            .and_then(|c| c.get("cvss-metrics"))
            .and_then(s)
            .filter(|x| !x.is_empty()),
    };

    let mut variables = Vec::new();
    match obj.get("variables") {
        None => {}
        Some(Value::Object(m)) => {
            for (k, v) in m {
                let Some(v) = s(v) else {
                    return unsupported("non-string variable");
                };
                variables.push((k.clone(), v));
            }
        }
        Some(_) => return invalid("variables must be a mapping"),
    }

    let blocks_v = match (obj.get("http"), obj.get("requests")) {
        (Some(Value::Array(a)), None) | (None, Some(Value::Array(a))) => a,
        (None, None) => return unsupported("no http requests"),
        (Some(_), Some(_)) => return invalid("both http and requests"),
        _ => return invalid("http must be a list"),
    };
    let mut blocks = Vec::new();
    for b in blocks_v {
        blocks.push(compile_block(b, file, root)?);
    }
    if blocks.is_empty() {
        return invalid("no requests");
    }
    if blocks
        .iter()
        .all(|b| b.matchers.is_empty() && b.extractors.is_empty())
    {
        return invalid("no matchers or extractors");
    }
    check_placeholders(&variables, &mut blocks)?;
    let mut methods: Vec<String> = blocks
        .iter()
        .flat_map(|b| {
            let mut m: Vec<String> = Vec::new();
            if !b.paths.is_empty() {
                m.push(b.method.clone());
            }
            m.extend(
                b.raws
                    .iter()
                    .filter_map(|r| r.split_whitespace().next().map(|x| x.to_ascii_uppercase())),
            );
            m
        })
        .collect();
    methods.sort();
    methods.dedup();
    let requests = blocks
        .iter()
        .map(Block::request_count)
        .fold(0u64, u64::saturating_add);
    Ok(Template {
        id,
        name,
        severity,
        authors,
        description: info
            .get("description")
            .and_then(s)
            .unwrap_or_default()
            .trim()
            .to_string(),
        remediation: info
            .get("remediation")
            .and_then(s)
            .unwrap_or_default()
            .trim()
            .to_string(),
        references: list(info.get("reference"))
            .into_iter()
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect(),
        tags,
        classification,
        file: file.to_path_buf(),
        requests,
        methods,
        variables,
        blocks,
    })
}

const BLOCK_KEYS: &[&str] = &[
    "method",
    "path",
    "raw",
    "headers",
    "body",
    "payloads",
    "attack",
    "matchers",
    "matchers-condition",
    "extractors",
    "stop-at-first-match",
    "redirects",
    "host-redirects",
    "max-redirects",
    "unsafe",
    "cookie-reuse",
    "disable-cookie",
    "max-size",
    "read-all",
    "id",
    "name",
    "threads",
    "skip-variables-check",
    "req-condition",
    "iterate-all",
    "disable-path-automerge",
];

/// Block keys of features outside the subset, with the skip reason.
const OTHER_BLOCK: &[(&str, &str)] = &[
    ("fuzzing", "fuzzing (DAST) rules"),
    ("race", "race requests"),
    ("race_count", "race requests"),
    ("pipeline", "HTTP pipelining"),
    ("signature", "request signatures (AWS)"),
    ("digest-username", "digest authentication"),
    ("digest-password", "digest authentication"),
    ("self-contained", "self-contained requests"),
    ("pre-condition", "pre-condition"),
];

fn compile_block(b: &Value, file: &Path, root: Option<&Path>) -> PResult<Block> {
    let Some(obj) = b.as_object() else {
        return invalid("request block is not a mapping");
    };
    for (k, why) in OTHER_BLOCK {
        if obj.contains_key(*k) {
            return unsupported(*why);
        }
    }
    for k in obj.keys() {
        if !BLOCK_KEYS.contains(&k.as_str()) {
            return unsupported(format!("request `{k}`"));
        }
    }
    let method = b
        .get("method")
        .and_then(s)
        .unwrap_or_else(|| "GET".into())
        .to_ascii_uppercase();
    if method.is_empty()
        || !method
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return invalid("bad method");
    }
    let paths = list(b.get("path"));
    let mut timeout = None;
    let mut raws = Vec::new();
    for raw in list(b.get("raw")) {
        let (t, raw) = raw_annotations(&raw)?;
        timeout = timeout.max(t);
        raws.push(raw);
    }
    if paths.is_empty() && raws.is_empty() {
        return invalid("request block without path or raw");
    }
    if raws.iter().chain(&paths).any(|r| r.contains('§')) {
        return unsupported("§ payload markers");
    }
    let mut headers = Vec::new();
    if let Some(h) = b.get("headers") {
        let Some(m) = h.as_object() else {
            return invalid("headers must be a mapping");
        };
        for (k, v) in m {
            let v = s(v).unwrap_or_default();
            if k.is_empty() || k.contains([':', '\r', '\n', ' ']) || v.contains(['\r', '\n']) {
                return invalid("bad header");
            }
            headers.push((k.clone(), v));
        }
    }
    let mut names = Vec::new();
    let mut sets = Vec::new();
    if let Some(p) = b.get("payloads") {
        let Some(m) = p.as_object() else {
            return invalid("payloads must be a mapping");
        };
        for (k, v) in m {
            let values: Vec<String> = match v {
                Value::Array(a) => a.iter().filter_map(s).collect(),
                Value::String(rel) => payload_file(file, root, rel)?,
                _ => return invalid("payloads must be lists or file names"),
            };
            if values.is_empty() {
                return invalid(format!("payload `{k}` is empty"));
            }
            names.push(k.clone());
            sets.push(PayloadSet::list(values.into_iter().map(String::into_bytes)));
        }
    }
    let attack_name = b
        .get("attack")
        .and_then(Value::as_str)
        .unwrap_or("batteringram")
        .to_ascii_lowercase();
    let attack = match attack_name.as_str() {
        // Nuclei's battering ram with several payloads walks them together.
        "batteringram" if sets.len() <= 1 => FuzzAttack::BatteringRam,
        "batteringram" | "pitchfork" => FuzzAttack::Pitchfork,
        "clusterbomb" => FuzzAttack::ClusterBomb,
        other => return invalid(format!("unknown attack {other:?}")),
    };
    let plan = if sets.is_empty() {
        None
    } else {
        let p = Plan::new(attack, sets.len(), sets)
            .map_err(|e| Problem::Invalid(format!("payloads: {}", e.message), None))?;
        if p.count() > MAX_COMBOS {
            return unsupported(format!("more than {MAX_COMBOS} payload combinations"));
        }
        Some(p)
    };
    let matchers_and = match b
        .get("matchers-condition")
        .and_then(Value::as_str)
        .unwrap_or("or")
    {
        "and" => true,
        "or" => false,
        other => return invalid(format!("unknown matchers-condition {other:?}")),
    };
    let mut matchers = Vec::new();
    for m in b
        .get("matchers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        matchers.push(compile_matcher(m)?);
    }
    let mut extractors = Vec::new();
    for e in b
        .get("extractors")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        extractors.push(compile_extractor(e)?);
    }
    let redirects = flag(b, "redirects").unwrap_or(false);
    let host_redirects = flag(b, "host-redirects").unwrap_or(false);
    let max_redirects = b
        .get("max-redirects")
        .and_then(s)
        .and_then(|x| x.parse::<u32>().ok())
        .unwrap_or(10)
        .min(20);
    let nth = matchers
        .iter()
        .map(|m| &m.part)
        .chain(extractors.iter().map(|e| &e.part))
        .any(|p| matches!(p, Part::Nth(..)));
    Ok(Block {
        method,
        paths,
        raws,
        headers,
        body: b.get("body").and_then(s).unwrap_or_default(),
        payload_names: names,
        plan,
        unsafe_raw: flag(b, "unsafe").unwrap_or(false),
        redirects: redirects || host_redirects,
        host_redirects: host_redirects && !redirects,
        max_redirects,
        cookie_reuse: !flag(b, "disable-cookie").unwrap_or(false),
        stop_at_first_match: flag(b, "stop-at-first-match").unwrap_or(false),
        req_condition: flag(b, "req-condition").unwrap_or(false) || nth,
        matchers_and,
        matchers,
        extractors,
        timeout,
    })
}

/// Splits Nuclei's annotation lines (`@timeout: 20s`) off the start of a raw
/// request. `@timeout` is honoured; the others would send elsewhere
/// (`@Host`, `@tls-sni`), so their templates are not loaded.
fn raw_annotations(raw: &str) -> PResult<(Option<std::time::Duration>, String)> {
    let mut timeout = None;
    let mut rest = raw.trim_start();
    while let Some(line) = rest.strip_prefix('@') {
        let (line, next) = line.split_once('\n').unwrap_or((line, ""));
        let end = line
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .unwrap_or(line.len());
        let (name, value) = line.split_at(end);
        let value = value.trim_start_matches([':', ' ', '\t']).trim();
        match name {
            "timeout" => {
                let secs = value.strip_suffix('s').unwrap_or(value).trim();
                let Some(secs) = secs.parse::<f64>().ok().filter(|s| s.is_finite()) else {
                    return invalid(format!("bad @timeout {value:?}"));
                };
                timeout = Some(std::time::Duration::from_secs_f64(secs.clamp(0.1, 600.0)));
            }
            other => return unsupported(format!("raw request annotation @{other}")),
        }
        rest = next.trim_start();
    }
    Ok((timeout, rest.to_string()))
}

/// Reads a payload file (one value per non-empty line). `rel` is a relative
/// path of plain components, looked up in the template's directory and its
/// ancestors up to `root`; the resolved file must stay inside `root`.
fn payload_file(file: &Path, root: Option<&Path>, rel: &str) -> PResult<Vec<String>> {
    let Some(root) = root else {
        return unsupported("payload files (no template directory)");
    };
    let relp = Path::new(rel);
    if rel.is_empty() || !relp.components().all(|c| matches!(c, Component::Normal(_))) {
        return unsupported("payload file path outside the template directory");
    }
    let Ok(root) = root.canonicalize() else {
        return unsupported("payload files (no template directory)");
    };
    let mut dir = file.parent().and_then(|d| d.canonicalize().ok());
    while let Some(d) = dir.filter(|d| d.starts_with(&root)) {
        if let Ok(p) = d.join(relp).canonicalize() {
            if !p.starts_with(&root) || !p.is_file() {
                break;
            }
            return match std::fs::metadata(&p) {
                Ok(m) if m.len() > MAX_PAYLOAD_FILE => unsupported("payload file too large"),
                _ => match std::fs::read(&p) {
                    Ok(b) => Ok(String::from_utf8_lossy(&b)
                        .lines()
                        .map(|l| l.trim_end_matches('\r'))
                        .filter(|l| !l.is_empty())
                        .map(str::to_string)
                        .collect()),
                    Err(_) => unsupported("payload file not readable"),
                },
            };
        }
        dir = d.parent().map(Path::to_path_buf);
    }
    unsupported(
        "payload file not found (keep nuclei-templates' helpers/ in the template directory)",
    )
}

const MATCHER_KEYS: &[&str] = &[
    "type",
    "part",
    "words",
    "regex",
    "status",
    "size",
    "binary",
    "condition",
    "negative",
    "case-insensitive",
    "name",
    "internal",
    "encoding",
    "match-all",
    "dsl",
];

static NUMBERED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"_(\d+)$").expect("a valid regex"));

/// Splits `body_2` into (`body`, 2).
pub(crate) fn numbered(name: &str) -> Option<(&str, usize)> {
    let c = NUMBERED.captures(name)?;
    let n = c[1].parse().ok().filter(|n| *n > 0 && *n < 1000)?;
    Some((&name[..name.len() - c[0].len()], n))
}

fn is_interactsh(name: &str) -> bool {
    name.starts_with("interactsh")
}

const NEEDS_OAST: &str = "interactsh (out-of-band, OAST)";

fn compile_part(v: &Value) -> PResult<Part> {
    let p = v
        .get("part")
        .and_then(Value::as_str)
        .unwrap_or("body")
        .to_ascii_lowercase();
    part_named(&p)
}

fn part_named(p: &str) -> PResult<Part> {
    if is_interactsh(p) {
        return unsupported(NEEDS_OAST);
    }
    if let Some((base, n)) = numbered(p) {
        return match part_named(base)? {
            Part::Nth(..) => unsupported(format!("part `{p}`")),
            part => Ok(Part::Nth(n, Box::new(part))),
        };
    }
    Ok(match p {
        "body" => Part::Body,
        "header" | "headers" | "all_headers" => Part::Header,
        "all" | "response" | "raw" => Part::All,
        "request" => Part::Request,
        "status_code" => Part::StatusCode,
        "content_length" => Part::ContentLength,
        "duration" => Part::Duration,
        "host" => Part::Host,
        p if p
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') =>
        {
            Part::Named(p.replace('_', "-"))
        }
        p => return invalid(format!("bad part {p:?}")),
    })
}

fn regex_problem(e: RegexProblem) -> Problem {
    match e {
        RegexProblem::Unsupported(r) => Problem::Unsupported(r),
        RegexProblem::Invalid(r) => Problem::Invalid(r, None),
    }
}

/// `matcher`: the patterns decide whether a template fires, so one that
/// matches the empty string (and so every response) is refused.
fn compile_regexes(v: &Value, matcher: bool) -> PResult<Vec<TRegex>> {
    let mut out = Vec::new();
    for r in list(v.get("regex")) {
        if PLACEHOLDER.is_match(&r) {
            // Checked with the placeholders filled by a plain word.
            dsl::build_regex(&PLACEHOLDER.replace_all(&r, "x")).map_err(regex_problem)?;
            out.push(TRegex::Filled(r));
            continue;
        }
        let re = dsl::build_regex(&r).map_err(regex_problem)?;
        if matcher && re.is_match("") {
            return invalid(format!(
                "regex {r:?} matches the empty string, so it matches every response"
            ));
        }
        out.push(TRegex::Fixed(Arc::new(re)));
    }
    Ok(out)
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    let s: String = s.split_whitespace().collect();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn compile_matcher(m: &Value) -> PResult<Matcher> {
    let Some(obj) = m.as_object() else {
        return invalid("matcher is not a mapping");
    };
    if m.get("type").and_then(Value::as_str) == Some("xpath") {
        return unsupported("xpath matchers");
    }
    for k in obj.keys() {
        if !MATCHER_KEYS.contains(&k.as_str()) {
            return unsupported(format!("matcher `{k}`"));
        }
    }
    let hex = match m.get("encoding").and_then(Value::as_str) {
        None => false,
        Some("hex") => true,
        Some(other) => return unsupported(format!("matcher encoding {other}")),
    };
    let kind = match m.get("type").and_then(Value::as_str).unwrap_or("") {
        "word" | "words" => {
            let mut words = list(m.get("words"));
            if hex {
                words = words
                    .iter()
                    .map(|w| hex_bytes(w).map(|b| String::from_utf8_lossy(&b).into_owned()))
                    .collect::<Option<_>>()
                    .map_or_else(|| invalid("bad hex word"), Ok)?;
            }
            MatchKind::Word(words)
        }
        "regex" => MatchKind::Regex(compile_regexes(m, true)?),
        "status" => MatchKind::Status(
            list(m.get("status"))
                .iter()
                .map(|x| x.parse())
                .collect::<Result<_, _>>()
                .or_else(|_| invalid("bad status"))?,
        ),
        "size" => MatchKind::Size(
            list(m.get("size"))
                .iter()
                .map(|x| x.parse())
                .collect::<Result<_, _>>()
                .or_else(|_| invalid("bad size"))?,
        ),
        "binary" => MatchKind::Binary(
            list(m.get("binary"))
                .iter()
                .map(|x| hex_bytes(x))
                .collect::<Option<_>>()
                .map_or_else(|| invalid("bad binary"), Ok)?,
        ),
        "dsl" => MatchKind::Dsl(compile_dsl(m)?),
        "xpath" => return unsupported("xpath matchers"),
        "" => return invalid("matcher without type"),
        other => return unsupported(format!("{other} matchers")),
    };
    let empty = match &kind {
        MatchKind::Word(v) => v.is_empty(),
        MatchKind::Regex(v) => v.is_empty(),
        MatchKind::Status(v) => v.is_empty(),
        MatchKind::Size(v) => v.is_empty(),
        MatchKind::Binary(v) => v.is_empty(),
        MatchKind::Dsl(v) => v.is_empty(),
    };
    if empty {
        return invalid("matcher without values");
    }
    // Every text contains the empty word.
    let blank = match &kind {
        MatchKind::Word(v) => v.iter().any(String::is_empty),
        MatchKind::Binary(v) => v.iter().any(Vec::is_empty),
        _ => false,
    };
    if blank {
        return invalid("an empty word matches every response");
    }
    let and = match m.get("condition").and_then(Value::as_str).unwrap_or("or") {
        "and" => true,
        "or" => false,
        other => return invalid(format!("unknown condition {other:?}")),
    };
    // DSL expressions name their parts themselves.
    let part = if matches!(kind, MatchKind::Dsl(_)) {
        Part::Body
    } else {
        compile_part(m)?
    };
    Ok(Matcher {
        kind,
        part,
        and,
        negative: flag(m, "negative").unwrap_or(false),
        case_insensitive: flag(m, "case-insensitive").unwrap_or(false),
        internal: flag(m, "internal").unwrap_or(false),
        name: m.get("name").and_then(s),
    })
}

const EXTRACTOR_KEYS: &[&str] = &[
    "type",
    "part",
    "name",
    "regex",
    "group",
    "kval",
    "json",
    "dsl",
    "internal",
    "case-insensitive",
];

fn compile_extractor(e: &Value) -> PResult<Extractor> {
    let Some(obj) = e.as_object() else {
        return invalid("extractor is not a mapping");
    };
    let kind_name = e.get("type").and_then(Value::as_str).unwrap_or("");
    if kind_name == "xpath" {
        return unsupported("xpath extractors");
    }
    for k in obj.keys() {
        if !EXTRACTOR_KEYS.contains(&k.as_str()) {
            return unsupported(format!("extractor `{k}`"));
        }
    }
    let kind = match kind_name {
        "regex" => {
            let group = e.get("group").and_then(Value::as_u64).unwrap_or(0) as usize;
            let res = compile_regexes(e, false)?;
            if res.is_empty() {
                return invalid("regex extractor without regex");
            }
            ExtractKind::Regex(res, group)
        }
        "kval" => {
            let keys: Vec<String> = list(e.get("kval"))
                .iter()
                .map(|k| k.replace('_', "-"))
                .collect();
            if keys.is_empty() {
                return invalid("kval extractor without keys");
            }
            ExtractKind::Kval(keys)
        }
        "dsl" => {
            let exprs = compile_dsl(e)?;
            if exprs.is_empty() {
                return invalid("dsl extractor without expressions");
            }
            ExtractKind::Dsl(exprs)
        }
        "json" => {
            let paths = list(e.get("json"))
                .iter()
                .map(|q| compile_json_path(q))
                .collect::<Option<Vec<_>>>()
                .map_or_else(
                    || unsupported("json extractor query (beyond .a.b[0][] paths)"),
                    Ok,
                )?;
            if paths.is_empty() {
                return invalid("json extractor without queries");
            }
            ExtractKind::Json(paths)
        }
        "" => return invalid("extractor without type"),
        other => return unsupported(format!("{other} extractors")),
    };
    let part = if matches!(kind, ExtractKind::Dsl(_)) {
        Part::Body
    } else {
        compile_part(e)?
    };
    Ok(Extractor {
        kind,
        part,
        name: e.get("name").and_then(Value::as_str).map(str::to_string),
        internal: flag(e, "internal").unwrap_or(false),
    })
}

fn dsl_problem(e: dsl::ParseError) -> Problem {
    match e {
        dsl::ParseError::Unsupported(r) => Problem::Unsupported(r),
        dsl::ParseError::Invalid(r) => Problem::Invalid(format!("dsl: {r}"), None),
    }
}

fn compile_dsl(v: &Value) -> PResult<Vec<dsl::Expr>> {
    let exprs: Vec<dsl::Expr> = list(v.get("dsl"))
        .iter()
        .map(|src| dsl::parse(src).map_err(dsl_problem))
        .collect::<PResult<_>>()?;
    let mut names = Vec::new();
    exprs.iter().for_each(|e| e.vars(&mut names));
    if names.iter().any(|n| is_interactsh(n)) {
        return unsupported(NEEDS_OAST);
    }
    Ok(exprs)
}

/// Names the runtime fills in (see `run::builtins`).
pub(crate) const BUILTINS: &[&str] = &[
    "BaseURL", "RootURL", "Hostname", "Host", "Port", "Path", "File", "Scheme", "FQDN", "RDN",
    "DN", "TLD", "SD", "randstr",
];

/// Response values DSL expressions may read (besides header names).
pub(crate) const RESPONSE_VARS: &[&str] = &[
    "status_code",
    "body",
    "header",
    "all_headers",
    "response",
    "raw",
    "content_length",
    "duration",
    "host",
    "request",
    "content_type",
];

pub(crate) static PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{\s*([^{}]*?)\s*\}\}").expect("a valid regex"));

/// A placeholder inside another one: group 1 is the inner placeholder,
/// group 2 its name.
pub(crate) static NESTED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{[^{}]*(\{\{\s*([^{}]*?)\s*\}\})").expect("a valid regex"));

pub(crate) static RANDSTR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\brandstr(_\d+)?\b").expect("a valid regex"));

pub(crate) fn is_randstr(n: &str) -> bool {
    RANDSTR.find(n).is_some_and(|m| m.len() == n.len())
}

/// Every `{{name}}` must be something the runtime can fill in: a builtin, a
/// variable, a payload, an extractor's name, or a DSL expression over those.
/// `{{interactsh-url}}` and names nothing defines make the template
/// unsupported (Nuclei would take them from `-var`).
fn check_placeholders(vars: &[(String, String)], blocks: &mut [Block]) -> PResult<()> {
    let mut known: HashSet<String> = BUILTINS.iter().map(|b| b.to_string()).collect();
    known.extend(vars.iter().map(|(k, _)| k.clone()));
    for b in blocks.iter() {
        known.extend(b.payload_names.iter().cloned());
        known.extend(b.extractors.iter().filter_map(|e| e.name.clone()));
    }
    // DSL variables naming another request's part (`body_2`) turn on req-condition.
    for b in blocks.iter_mut() {
        let mut dsl_vars = Vec::new();
        for m in &b.matchers {
            if let MatchKind::Dsl(exprs) = &m.kind {
                exprs.iter().for_each(|e| e.vars(&mut dsl_vars));
            }
        }
        for e in &b.extractors {
            if let ExtractKind::Dsl(exprs) = &e.kind {
                exprs.iter().for_each(|e| e.vars(&mut dsl_vars));
            }
        }
        let nth = dsl_vars
            .iter()
            .any(|v| !known.contains(*v) && numbered(v).is_some());
        b.req_condition |= nth;
    }
    let mut texts: Vec<&str> = vars.iter().map(|(_, v)| v.as_str()).collect();
    for b in blocks.iter() {
        texts.extend(b.paths.iter().chain(&b.raws).map(String::as_str));
        texts.extend(b.headers.iter().map(|(_, v)| v.as_str()));
        texts.push(&b.body);
        for m in &b.matchers {
            if let MatchKind::Word(w) = &m.kind {
                texts.extend(w.iter().map(String::as_str));
            }
        }
        for t in dsl_strings(b) {
            texts.push(t);
        }
    }
    let mut missing: Vec<String> = Vec::new();
    let mut check = |name: &str| -> PResult<()> {
        if is_interactsh(name) {
            return unsupported(NEEDS_OAST);
        }
        if known.contains(name) || is_randstr(name) {
            return Ok(());
        }
        // A DSL expression over known values, e.g. `{{base64(Hostname)}}`.
        let expr = match dsl::parse(name) {
            Ok(e) => e,
            Err(dsl::ParseError::Unsupported(r)) => return unsupported(r),
            Err(dsl::ParseError::Invalid(_)) => {
                return unsupported(format!("placeholder syntax {{{{{name}}}}}"));
            }
        };
        let mut used = Vec::new();
        expr.vars(&mut used);
        for v in used {
            if is_interactsh(v) {
                return unsupported(NEEDS_OAST);
            }
            if !known.contains(v)
                && !is_randstr(v)
                && !RESPONSE_VARS.contains(&v)
                && numbered(v).is_none_or(|(base, _)| !RESPONSE_VARS.contains(&base))
                && !missing.iter().any(|x| x == v)
            {
                missing.push(v.to_string());
            }
        }
        Ok(())
    };
    for t in texts {
        // Nested placeholders (`{{md5({{rand}})}}`): the inner one first,
        // then the outer one with a literal in its place.
        let mut t = t.to_string();
        for _ in 0..8 {
            let Some(c) = NESTED.captures(&t) else { break };
            check(&c[2])?;
            let g = c.get(1).map_or(0..0, |g| g.range());
            t.replace_range(g, "\"x\"");
        }
        for c in PLACEHOLDER.captures_iter(&t) {
            check(&c[1])?;
        }
    }
    if !missing.is_empty() {
        missing.sort();
        return unsupported(format!(
            "template inputs without a value: {}",
            missing.join(", ")
        ));
    }
    Ok(())
}

/// The string literals of a block's DSL matchers and extractors.
pub(crate) fn dsl_strings(b: &Block) -> Vec<&str> {
    let mut out = Vec::new();
    for m in &b.matchers {
        if let MatchKind::Dsl(exprs) = &m.kind {
            exprs.iter().for_each(|e| e.strings(&mut out));
        }
    }
    for e in &b.extractors {
        if let ExtractKind::Dsl(exprs) = &e.kind {
            exprs.iter().for_each(|e| e.strings(&mut out));
        }
    }
    out
}
