//! The bounded checks of the `graphql_scan` job: the documents it sends and
//! how their answers are judged.
//!
//! Each limit check uses one fixed size, enough to show a limit is missing
//! and far from a load test: a query nested [`DEPTH`] levels on a
//! recursive type, [`ALIASES`] aliases of one root field, one field
//! repeated [`DUPLICATES`] times, [`DIRECTIVES`] unknown directives on one
//! field. The error-leak check sends documents that cannot be valid and
//! reads the errors for stack traces and exception details. The mutation
//! probe ([`mutation_probes`]) sends a mutation with a type-valid id that
//! does not exist and reads whether the answer says "not authorised" or
//! "not found" ([`outcome`]).

use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::document::example;
use super::{Field, Kind, Schema, TypeRef};

/// Levels of the depth check.
pub const DEPTH: usize = 12;
/// Aliases of the alias check.
pub const ALIASES: usize = 100;
/// Copies of one field in the duplication check.
pub const DUPLICATES: usize = 500;
/// Unknown directives on one field in the directive check.
pub const DIRECTIVES: usize = 50;
/// The id a mutation probe passes: type-valid, and meant not to exist.
pub const NONEXISTENT_ID: &str = "999999999";
/// The directive name the directive check repeats (no server defines it).
pub const PROBE_DIRECTIVE: &str = "oxyProbeDirective";

/// The usual full introspection query.
pub const INTROSPECTION_QUERY: &str = "query IntrospectionQuery { __schema { queryType { name } mutationType { name } subscriptionType { name } types { ...FullType } } } \
fragment FullType on __Type { kind name description fields(includeDeprecated: true) { name description args { ...InputValue } type { ...TypeRef } isDeprecated } inputFields { ...InputValue } interfaces { ...TypeRef } enumValues(includeDeprecated: true) { name } possibleTypes { ...TypeRef } } \
fragment InputValue on __InputValue { name description type { ...TypeRef } defaultValue } \
fragment TypeRef on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } } }";

/// The small introspection query asked over GET.
pub const INTROSPECTION_GET: &str = "{__schema{queryType{name}}}";

/// Documents that cannot be valid, for the error-leak check.
pub const BROKEN_DOCUMENTS: &[&str] =
    &["query { __typename(", "query { __typename { oxyProbe0 } }"];

/// One limit or leak check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    Depth,
    Aliases,
    Duplication,
    Directives,
    IntrospectionGet,
    ErrorLeak,
}

impl Check {
    pub const ALL: [Check; 6] = [
        Check::Depth,
        Check::Aliases,
        Check::Duplication,
        Check::Directives,
        Check::IntrospectionGet,
        Check::ErrorLeak,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Check::Depth => "depth",
            Check::Aliases => "aliases",
            Check::Duplication => "duplication",
            Check::Directives => "directives",
            Check::IntrospectionGet => "introspection_get",
            Check::ErrorLeak => "error_leak",
        }
    }

    pub fn parse(s: &str) -> Option<Check> {
        Check::ALL.into_iter().find(|c| c.as_str() == s)
    }

    /// The finding's check id.
    pub fn check_id(self) -> &'static str {
        match self {
            Check::Depth => "api/graphql/no-depth-limit",
            Check::Aliases => "api/graphql/no-alias-limit",
            Check::Duplication => "api/graphql/no-duplication-limit",
            Check::Directives => "api/graphql/directive-overloading",
            Check::IntrospectionGet => "api/graphql/introspection-get",
            Check::ErrorLeak => "api/graphql/error-details",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Check::Depth => "GraphQL query depth is not limited",
            Check::Aliases => "GraphQL aliases are not limited",
            Check::Duplication => "GraphQL field duplication is not limited",
            Check::Directives => "GraphQL directives are not limited",
            Check::IntrospectionGet => "GraphQL introspection answered over GET",
            Check::ErrorLeak => "GraphQL errors show internal details",
        }
    }

    pub fn cwe(self) -> u32 {
        match self {
            Check::IntrospectionGet => 200,
            Check::ErrorLeak => 209,
            _ => 770,
        }
    }

    pub fn description(self) -> String {
        match self {
            Check::Depth => format!(
                "A query nested {DEPTH} levels deep on a recursive type was executed. Without a \
                 depth limit, a client can ask for a document whose cost grows with every level."
            ),
            Check::Aliases => format!(
                "One query asking for the same root field under {ALIASES} aliases was executed. \
                 Aliases let a client multiply work in one request (and get past per-request \
                 rate limits, such as on a login or a one-time code)."
            ),
            Check::Duplication => format!(
                "A query selecting one field {DUPLICATES} times was executed. Without a limit on \
                 the size of a document, a client can make the server parse and validate \
                 arbitrarily large queries."
            ),
            Check::Directives => format!(
                "A field carrying {DIRECTIVES} unknown directives was processed directive by \
                 directive (one error each, or the query ran). Without a limit, directive \
                 overloading makes validation work grow with the document."
            ),
            Check::IntrospectionGet => {
                "An introspection query sent with GET was answered with the schema. \
                 GET queries can be sent cross-site by a browser and cached; introspection \
                 over GET also passes filters that only look at POST bodies."
                    .to_string()
            }
            Check::ErrorLeak => {
                "An invalid document drew an error with a stack trace or exception details \
                 (file paths, frames, exception classes). They tell an attacker about the \
                 server's code."
                    .to_string()
            }
        }
    }

    pub fn remediation(self) -> &'static str {
        match self {
            Check::Depth => {
                "Limit query depth (a validation rule such as graphql-depth-limit, or the server's own setting)."
            }
            Check::Aliases => {
                "Limit aliases per document, or use query cost analysis that counts each alias."
            }
            Check::Duplication => {
                "Limit document size and the number of selections, or use query cost analysis."
            }
            Check::Directives => {
                "Limit the number of directives per field and per document, and stop validation after a few errors."
            }
            Check::IntrospectionGet => {
                "Accept queries only over POST with a JSON content type, and turn introspection off in production."
            }
            Check::ErrorLeak => {
                "Mask errors in production (for example Apollo's includeStacktraceInErrorResponses: false) and log the details server-side."
            }
        }
    }
}

/// The variables and their definitions a chain of fields needs.
struct Vars {
    defs: Vec<String>,
    values: Map<String, Value>,
}

impl Vars {
    fn new() -> Self {
        Self {
            defs: Vec::new(),
            values: Map::new(),
        }
    }

    /// `(a: $v0, b: $v1)` for the required arguments of `f`.
    fn args(&mut self, schema: &Schema, f: &Field) -> String {
        let mut parts = Vec::new();
        for a in f.args.iter().filter(|a| a.required()) {
            let v = format!("v{}", self.defs.len());
            self.defs.push(format!("${v}: {}", a.ty));
            self.values
                .insert(v.clone(), example(schema, &a.ty, 0, &mut Vec::new()));
            parts.push(format!("{}: ${v}", a.name));
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!("({})", parts.join(", "))
        }
    }

    fn header(&self) -> String {
        if self.defs.is_empty() {
            String::new()
        } else {
            format!("({})", self.defs.join(", "))
        }
    }
}

/// A document and its variables.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Doc {
    pub query: String,
    pub variables: Map<String, Value>,
    /// What it asks, for the record.
    pub note: String,
}

impl Doc {
    pub fn body(&self) -> Value {
        if self.variables.is_empty() {
            json!({ "query": self.query })
        } else {
            json!({ "query": self.query, "variables": self.variables })
        }
    }

    fn plain(query: String, note: String) -> Self {
        Self {
            query,
            variables: Map::new(),
            note,
        }
    }
}

fn object_kind(schema: &Schema, name: &str) -> bool {
    schema
        .get(name)
        .is_some_and(|t| matches!(t.kind, Kind::Object | Kind::Interface))
}

/// A chain of fields from the query root that comes back to a type it has
/// passed through: `(prefix, cycle)` as (type, field) steps.
fn recursive_path(schema: &Schema) -> Option<(Vec<Field>, Vec<Field>)> {
    let root = schema.root("query")?;
    let mut stack: Vec<(String, Field)> = Vec::new();
    fn walk(
        schema: &Schema,
        ty: &str,
        stack: &mut Vec<(String, Field)>,
        budget: &mut usize,
    ) -> Option<usize> {
        if stack.len() >= 6 || *budget == 0 {
            return None;
        }
        let t = schema.get(ty)?;
        for f in t.fields.iter().filter(|f| !f.deprecated) {
            *budget = budget.saturating_sub(1);
            let next = f.ty.name();
            if !object_kind(schema, next) {
                continue;
            }
            if let Some(i) = stack.iter().position(|(t, _)| t == next) {
                stack.push((ty.to_string(), f.clone()));
                return Some(i);
            }
            stack.push((ty.to_string(), f.clone()));
            if let Some(i) = walk(schema, next, stack, budget) {
                return Some(i);
            }
            stack.pop();
        }
        None
    }
    let mut budget = 20_000;
    for f in root.fields.iter().filter(|f| !f.deprecated) {
        let next = f.ty.name();
        if !object_kind(schema, next) {
            continue;
        }
        stack.clear();
        stack.push((root.name.clone(), f.clone()));
        if let Some(i) = walk(schema, next, &mut stack, &mut budget) {
            // stack[i].0 is the type the cycle comes back to; the fields
            // from stack[i] on make one turn of it.
            let fields: Vec<Field> = stack.into_iter().map(|(_, f)| f).collect();
            let prefix = fields[..i].to_vec();
            let cycle = fields[i..].to_vec();
            return Some((prefix, cycle));
        }
    }
    None
}

/// The depth check's document: [`DEPTH`] object levels along a recursive
/// path; `None` when the schema has no recursive type reachable from the
/// query root.
pub fn depth_document(schema: &Schema) -> Option<Doc> {
    let (prefix, cycle) = recursive_path(schema)?;
    if cycle.is_empty() {
        return None;
    }
    let mut vars = Vars::new();
    let mut chain: Vec<String> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for f in prefix.iter().chain(cycle.iter().cycle()).take(DEPTH) {
        let args = vars.args(schema, f);
        chain.push(format!("{}{args}", f.name));
        names.push(f.name.clone());
    }
    let mut q = String::from("__typename");
    for part in chain.iter().rev() {
        q = format!("{part} {{ {q} }}");
    }
    Some(Doc {
        query: format!("query OxyDepth{} {{ {q} }}", vars.header()),
        variables: vars.values,
        note: format!("depth {DEPTH}: {}", names.join(".")),
    })
}

/// The alias check's document: one root query field under [`ALIASES`]
/// aliases (a field without required arguments when there is one, else
/// `__typename`).
pub fn alias_document(schema: Option<&Schema>) -> Doc {
    let pick = schema.and_then(|s| {
        let root = s.root("query")?;
        root.fields
            .iter()
            .filter(|f| !f.deprecated && f.args.iter().all(|a| !a.required()))
            .min_by_key(|f| !s.get(f.ty.name()).is_none_or(|t| t.kind.is_leaf()))
            .map(|f| {
                let leaf = s.get(f.ty.name()).is_none_or(|t| t.kind.is_leaf());
                (f.name.clone(), leaf)
            })
    });
    let (field, leaf) = pick.unwrap_or_else(|| ("__typename".to_string(), true));
    let sel = if leaf {
        field.clone()
    } else {
        format!("{field} {{ __typename }}")
    };
    let body: Vec<String> = (0..ALIASES).map(|i| format!("a{i}: {sel}")).collect();
    Doc::plain(
        format!("query OxyAliases {{ {} }}", body.join(" ")),
        format!("{ALIASES} aliases of {field}"),
    )
}

/// The duplication check's document: `__typename` [`DUPLICATES`] times.
pub fn duplication_document() -> Doc {
    Doc::plain(
        format!(
            "query OxyDuplicates {{ {} }}",
            vec!["__typename"; DUPLICATES].join(" ")
        ),
        format!("__typename {DUPLICATES} times"),
    )
}

/// The directive check's document: [`DIRECTIVES`] unknown directives on
/// `__typename`.
pub fn directive_document() -> Doc {
    let d = vec![format!("@{PROBE_DIRECTIVE}"); DIRECTIVES].join(" ");
    Doc::plain(
        format!("query OxyDirectives {{ __typename {d} }}"),
        format!("{DIRECTIVES} unknown directives"),
    )
}

/// The `errors` of an answer.
pub fn errors(v: &Value) -> &[Value] {
    v.get("errors")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// Whether an answer looks like GraphQL: an object with `data` or `errors`.
pub fn is_graphql_answer(v: &Value) -> bool {
    v.is_object() && (v.get("data").is_some() || v.get("errors").is_some())
}

fn limit_words() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)depth|complex|cost|too (many|large|long|deep)|exceed|limit|maximum|max(imum)? (of )?\d")
            .expect("the limit pattern compiles")
    })
}

/// How a limit check's answer was judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The document was executed (or, for directives, processed one by
    /// one): the limit is missing.
    NoLimit,
    /// An error names a limit.
    Limited,
    /// Neither: refused for another reason, or no GraphQL answer.
    Inconclusive,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::NoLimit => "no_limit",
            Verdict::Limited => "limited",
            Verdict::Inconclusive => "inconclusive",
        }
    }
}

fn names_limit(v: &Value) -> bool {
    errors(v).iter().any(|e| {
        e.get("message")
            .and_then(Value::as_str)
            .is_some_and(|m| limit_words().is_match(m))
    })
}

/// Judge a limit check's answer (`None`: no JSON answer).
pub fn judge(check: Check, status: u16, answer: Option<&Value>) -> Verdict {
    let Some(v) = answer.filter(|v| is_graphql_answer(v)) else {
        return Verdict::Inconclusive;
    };
    if names_limit(v) || status == 413 || status == 429 {
        return Verdict::Limited;
    }
    let data = v.get("data").filter(|d| d.is_object());
    match check {
        Check::Directives => {
            if errors(v).len() >= DIRECTIVES || (data.is_some() && errors(v).is_empty()) {
                Verdict::NoLimit
            } else {
                Verdict::Inconclusive
            }
        }
        _ => {
            if data.is_some_and(|d| d.as_object().is_some_and(|m| !m.is_empty()))
                && errors(v).is_empty()
            {
                Verdict::NoLimit
            } else if check == Check::Depth && data.is_some() {
                // Resolvers failing on example arguments still mean the
                // document passed validation.
                let validation = errors(v).iter().any(|e| {
                    e.get("message")
                        .and_then(Value::as_str)
                        .is_some_and(|m| m.contains("Cannot query") || m.contains("Unknown"))
                });
                if validation {
                    Verdict::Inconclusive
                } else {
                    Verdict::NoLimit
                }
            } else {
                Verdict::Inconclusive
            }
        }
    }
}

/// Whether an answer to [`INTROSPECTION_GET`] carries the schema.
pub fn introspected(v: &Value) -> bool {
    v.get("data")
        .and_then(|d| d.get("__schema"))
        .is_some_and(Value::is_object)
}

fn leak_pattern() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)(Traceback \(most recent call last\)",
            r"|\bat [\w$.<>]+ \([^)]*:\d+:\d+\)",
            r"|\bat [\w$.]+\([\w$]+\.java:\d+\)",
            r#"|File "[^"]+", line \d+"#,
            r"|[\w/\\.-]+\.(js|ts|py|rb|php|java|go|cs|kt|scala|ex):\d+",
            r"|node_modules[/\\]",
            r"|\b[A-Z]\w+(Exception|Error)\b: )"
        ))
        .expect("the leak pattern compiles")
    })
}

/// A stack trace or exception detail in an answer's errors: a short
/// excerpt of it.
pub fn leaked(v: &Value) -> Option<String> {
    for e in errors(v) {
        if let Some(ext) = e.get("extensions") {
            for key in [
                "exception",
                "stacktrace",
                "stackTrace",
                "trace",
                "debugMessage",
            ] {
                let found = ext
                    .get(key)
                    .or_else(|| ext.get("exception").and_then(|x| x.get(key)));
                if let Some(x) = found.filter(|x| !x.is_null()) {
                    let text = match x {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    if !text.trim().is_empty() && text != "{}" && text != "[]" {
                        return Some(excerpt(&format!("extensions.{key}: {text}")));
                    }
                }
            }
        }
        let text = e.to_string();
        if let Some(m) = leak_pattern().find(&text) {
            return Some(excerpt(m.as_str()));
        }
    }
    None
}

fn excerpt(s: &str) -> String {
    s.chars().take(300).collect()
}

/// A mutation probe: one mutation with every required id argument given
/// [`NONEXISTENT_ID`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MutationProbe {
    /// `mutation deletePost`: the operation's key in the model.
    pub key: String,
    pub field: String,
    pub doc: Doc,
    /// The id arguments given the non-existent id.
    pub id_args: Vec<String>,
}

fn is_id(ty: &TypeRef) -> bool {
    matches!(ty.nullable(), TypeRef::Named(n) if n == "ID")
}

/// Probes for the mutations that take a required `ID` argument (at most
/// `max`, in the schema's order). Other required arguments get example
/// values; the selection is `__typename` only.
pub fn mutation_probes(schema: &Schema, max: usize) -> Vec<MutationProbe> {
    let Some(root) = schema.root("mutation") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for f in &root.fields {
        if out.len() >= max {
            break;
        }
        let id_args: Vec<String> = f
            .args
            .iter()
            .filter(|a| a.required() && is_id(&a.ty))
            .map(|a| a.name.clone())
            .collect();
        if id_args.is_empty() {
            continue;
        }
        let mut defs = Vec::new();
        let mut args = Vec::new();
        let mut variables = Map::new();
        for a in f.args.iter().filter(|a| a.required()) {
            defs.push(format!("${}: {}", a.name, a.ty));
            args.push(format!("{}: ${}", a.name, a.name));
            let value = if is_id(&a.ty) {
                Value::String(NONEXISTENT_ID.to_string())
            } else {
                example(schema, &a.ty, 0, &mut Vec::new())
            };
            variables.insert(a.name.clone(), value);
        }
        let leaf = schema.get(f.ty.name()).is_none_or(|t| t.kind.is_leaf());
        let sel = if leaf { "" } else { " { __typename }" };
        out.push(MutationProbe {
            key: format!("mutation {}", f.name),
            field: f.name.clone(),
            doc: Doc {
                query: format!(
                    "mutation OxyAuthz({}) {{ {}({}){sel} }}",
                    defs.join(", "),
                    f.name,
                    args.join(", ")
                ),
                variables,
                note: format!("mutation {} with a non-existent id", f.name),
            },
            id_args,
        });
    }
    out
}

/// What a mutation probe's answer says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// "Not authorised" (or 401/403): authorisation was checked.
    Denied,
    /// "Not found": the lookup ran.
    NotFound,
    /// The mutation returned data without errors.
    Succeeded,
    Other,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Denied => "denied",
            Outcome::NotFound => "not_found",
            Outcome::Succeeded => "succeeded",
            Outcome::Other => "other",
        }
    }
}

fn denied_words() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)not (authori[sz]ed|allowed|permitted)|unauthori[sz]ed|unauthenticated|forbidden|access denied|permission|must be (logged in|authenticated)|login required|not logged in")
            .expect("the denied pattern compiles")
    })
}

fn not_found_words() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)not found|does ?n[o']t exist|does not exist|no such|could ?n[o']t find|can ?not find|cannot find|unknown id|no \w+ with (id|that id)")
            .expect("the not-found pattern compiles")
    })
}

/// Judge a mutation probe's answer.
pub fn outcome(status: u16, answer: Option<&Value>, field: &str) -> Outcome {
    if matches!(status, 401 | 403) {
        return Outcome::Denied;
    }
    let Some(v) = answer else {
        return Outcome::Other;
    };
    let mut denied = false;
    let mut not_found = false;
    for e in errors(v) {
        let msg = e.get("message").and_then(Value::as_str).unwrap_or("");
        let code = e
            .get("extensions")
            .and_then(|x| x.get("code"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if denied_words().is_match(msg) || matches!(code, "UNAUTHENTICATED" | "FORBIDDEN") {
            denied = true;
        } else if not_found_words().is_match(msg) || code == "NOT_FOUND" {
            not_found = true;
        }
    }
    if denied {
        Outcome::Denied
    } else if not_found {
        Outcome::NotFound
    } else if errors(v).is_empty()
        && v.get("data")
            .and_then(|d| d.get(field))
            .is_some_and(|x| !x.is_null())
    {
        Outcome::Succeeded
    } else {
        Outcome::Other
    }
}

/// An introspection result (`{"__schema": ...}`) for a schema, so a
/// recovered schema can be stored like a fetched one.
pub fn to_introspection(schema: &Schema) -> Value {
    fn kind_of(schema: &Schema, name: &str) -> &'static str {
        match schema.get(name).map(|t| t.kind) {
            Some(Kind::Object) => "OBJECT",
            Some(Kind::Interface) => "INTERFACE",
            Some(Kind::Union) => "UNION",
            Some(Kind::Enum) => "ENUM",
            Some(Kind::InputObject) => "INPUT_OBJECT",
            _ => "SCALAR",
        }
    }
    fn ty(schema: &Schema, t: &TypeRef) -> Value {
        match t {
            TypeRef::NonNull(i) => {
                json!({"kind": "NON_NULL", "name": null, "ofType": ty(schema, i)})
            }
            TypeRef::List(i) => json!({"kind": "LIST", "name": null, "ofType": ty(schema, i)}),
            TypeRef::Named(n) => json!({"kind": kind_of(schema, n), "name": n, "ofType": null}),
        }
    }
    let input = |v: &super::InputValue| {
        json!({
            "name": v.name,
            "description": v.description,
            "type": ty(schema, &v.ty),
            "defaultValue": v.default,
        })
    };
    let named = |n: &String| json!({"kind": kind_of(schema, n), "name": n, "ofType": null});
    let types: Vec<Value> = schema
        .types
        .values()
        .map(|t| {
            let fields: Vec<Value> = t
                .fields
                .iter()
                .map(|f| {
                    json!({
                        "name": f.name,
                        "description": f.description,
                        "args": f.args.iter().map(input).collect::<Vec<_>>(),
                        "type": ty(schema, &f.ty),
                        "isDeprecated": f.deprecated,
                    })
                })
                .collect();
            json!({
                "kind": kind_of(schema, &t.name),
                "name": t.name,
                "description": t.description,
                "fields": matches!(t.kind, Kind::Object | Kind::Interface).then_some(fields),
                "inputFields": (t.kind == Kind::InputObject)
                    .then(|| t.input_fields.iter().map(input).collect::<Vec<_>>()),
                "interfaces": t.interfaces.iter().map(named).collect::<Vec<_>>(),
                "enumValues": (t.kind == Kind::Enum)
                    .then(|| t.enum_values.iter().map(|e| json!({"name": e})).collect::<Vec<_>>()),
                "possibleTypes": t.possible_types.iter().map(named).collect::<Vec<_>>(),
            })
        })
        .collect();
    let root = |n: &Option<String>| n.as_ref().map(|n| json!({ "name": n }));
    json!({
        "__schema": {
            "queryType": root(&schema.query_type),
            "mutationType": root(&schema.mutation_type),
            "subscriptionType": root(&schema.subscription_type),
            "types": types,
            "directives": [],
        }
    })
}
