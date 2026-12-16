//! Schema recovery when introspection is off, in the manner of
//! clairvoyance: GraphQL servers validate a document before running it and
//! name what is wrong ("Cannot query field \"usr\" on type \"Query\". Did
//! you mean \"user\"?"), so batches of candidate names reveal fields,
//! their types and arguments.
//!
//! [`Recover`] is a stepper and does no I/O: [`Recover::step`] hands out a
//! [`Probe`] (a JSON body to POST to the endpoint), [`Recover::record`]
//! takes the parsed JSON answer, [`Recover::report`] gives the
//! [`Recovered`] schema. **Every probe holds a field that cannot exist**
//! (`oxyProbe0`), so it fails validation and the server never executes
//! it: recovering mutation fields does not run a mutation.
//!
//! Limits: a request budget, a cap on the types explored and on the names
//! tried per type. Argument names are probed for root fields only; the
//! types of nullable arguments cannot be read from errors and are given
//! as `String` (listed in [`Recovered::guessed`]); enums are recovered as
//! scalars.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{BUILTIN_SCALARS, Field, InputValue, Kind, Schema, TypeDef, TypeRef};

/// The field every probe carries so that it never validates.
pub const SENTINEL: &str = "oxyProbe0";
/// Most requests a recovery sends.
pub const MAX_REQUESTS: u32 = 20_000;
/// Most names tried per type, suggestions included.
const MAX_NAMES_PER_TYPE: usize = 2_000;

/// Common GraphQL field and argument names, tried when no wordlist is
/// given.
pub const DEFAULT_WORDS: &[&str] = &[
    "id",
    "ids",
    "uuid",
    "name",
    "title",
    "description",
    "email",
    "username",
    "user",
    "users",
    "me",
    "viewer",
    "node",
    "nodes",
    "edges",
    "items",
    "item",
    "list",
    "all",
    "search",
    "query",
    "filter",
    "where",
    "orderBy",
    "sort",
    "first",
    "last",
    "after",
    "before",
    "limit",
    "offset",
    "page",
    "pageInfo",
    "totalCount",
    "count",
    "input",
    "data",
    "type",
    "status",
    "role",
    "roles",
    "permissions",
    "admin",
    "account",
    "accounts",
    "profile",
    "settings",
    "config",
    "token",
    "password",
    "secret",
    "apiKey",
    "key",
    "login",
    "logout",
    "register",
    "signup",
    "signin",
    "createUser",
    "updateUser",
    "deleteUser",
    "addUser",
    "removeUser",
    "post",
    "posts",
    "comment",
    "comments",
    "message",
    "messages",
    "order",
    "orders",
    "product",
    "products",
    "cart",
    "payment",
    "payments",
    "invoice",
    "invoices",
    "customer",
    "customers",
    "file",
    "files",
    "upload",
    "uploadFile",
    "image",
    "url",
    "path",
    "createdAt",
    "updatedAt",
    "deletedAt",
    "owner",
    "author",
    "members",
    "group",
    "groups",
    "team",
    "teams",
    "organization",
    "organizations",
    "project",
    "projects",
    "event",
    "events",
    "notification",
    "notifications",
    "address",
    "phone",
    "firstName",
    "lastName",
    "price",
    "amount",
    "total",
    "currency",
    "content",
    "body",
    "text",
    "value",
    "values",
    "version",
    "health",
    "debug",
    "system",
    "internal",
    "flag",
    "flags",
    "feature",
    "features",
    "getUser",
    "getUsers",
    "findUser",
    "findUsers",
    "allUsers",
    "export",
    "import",
    "reset",
    "resetPassword",
    "changePassword",
    "verify",
    "confirm",
    "send",
    "create",
    "update",
    "delete",
    "remove",
    "add",
    "set",
    "enabled",
    "active",
    "isAdmin",
    "token",
];

/// How a recovery runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Options {
    /// Candidate names; empty means [`DEFAULT_WORDS`].
    pub words: Vec<String>,
    pub max_requests: u32,
    /// Names per probe.
    pub batch: usize,
    /// Most object types explored (roots included).
    pub max_types: usize,
    /// Probe the arguments of root fields.
    pub probe_args: bool,
    /// Also recover the mutation type's fields (validation only: nothing
    /// is executed).
    pub mutations: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            words: Vec::new(),
            max_requests: 500,
            batch: 64,
            max_types: 50,
            probe_args: true,
            mutations: true,
        }
    }
}

/// One request to send: POST `body` as JSON to the endpoint.
#[derive(Debug, Clone, PartialEq)]
pub struct Probe {
    pub id: u64,
    pub body: Value,
    /// What it asks, for the record (`fields of Query (64 names)`).
    pub note: String,
}

/// What to do next.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    Send(Probe),
    Done,
}

/// The result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Recovered {
    pub schema: Schema,
    pub requests: u32,
    /// Fields found per type.
    pub fields: usize,
    /// The server offered "Did you mean" suggestions.
    pub suggestions: bool,
    /// Why recovery stopped early, if it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
    /// Types that could not be read and were guessed (`Query.user(name)`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guessed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathStep {
    /// A field, with its required arguments (given `null`).
    Field { name: String, args: Vec<String> },
    /// An inline fragment on a union member or interface implementation.
    On(String),
}

#[derive(Debug, Default)]
struct FieldState {
    ty: Option<TypeRef>,
    /// Arguments found, with their type when known.
    args: BTreeMap<String, Option<TypeRef>>,
    arg_queue: Vec<String>,
    arg_tried: BTreeSet<String>,
    kind_known: bool,
    leaf_typed: bool,
}

#[derive(Debug)]
struct TypeState {
    name: String,
    operation_type: String,
    path: Vec<PathStep>,
    root: bool,
    union: bool,
    possible: Vec<String>,
    fields: BTreeMap<String, FieldState>,
    /// Field order as found.
    order: Vec<String>,
    queue: Vec<String>,
    tried: BTreeSet<String>,
}

#[derive(Debug, Clone)]
enum Pending {
    Root(String),
    Words {
        ty: usize,
        words: Vec<String>,
    },
    Kinds {
        ty: usize,
        fields: Vec<String>,
    },
    Leaves {
        ty: usize,
        fields: Vec<String>,
    },
    Args {
        ty: usize,
        field: String,
        words: Vec<String>,
    },
}

/// The recovery stepper.
#[derive(Debug)]
pub struct Recover {
    opts: Options,
    words: Vec<String>,
    roots_todo: Vec<String>,
    types: Vec<TypeState>,
    by_name: BTreeMap<String, usize>,
    /// Leaf and input types seen in errors.
    leaves: BTreeSet<String>,
    inputs: BTreeSet<String>,
    pending: Option<(u64, Pending)>,
    next_id: u64,
    requests: u32,
    suggestions: bool,
    graphql_seen: bool,
    stopped: Option<String>,
    notes: Vec<String>,
    done: bool,
}

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).expect("static regex"))
}

fn r_cannot() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(
        &R,
        r#"^Cannot query field "([_A-Za-z][_0-9A-Za-z]*)" on type "([_A-Za-z][_0-9A-Za-z]*)"\.?(.*)$"#,
    )
}
fn r_subsel() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(
        &R,
        r#"^Field "([_A-Za-z][_0-9A-Za-z]*)" of type "([^"]+)" must have a selection of subfields"#,
    )
}
fn r_nosel() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(
        &R,
        r#"^Field "([_A-Za-z][_0-9A-Za-z]*)" must not have a selection since type "([^"]+)" has no subfields"#,
    )
}
fn r_reqarg() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(
        &R,
        r#"^Field "(?:[_A-Za-z][_0-9A-Za-z]*\.)?([_A-Za-z][_0-9A-Za-z]*)" argument "([_A-Za-z][_0-9A-Za-z]*)" of type "([^"]+)" is required"#,
    )
}
fn r_unkarg() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(
        &R,
        r#"^Unknown argument "([_A-Za-z][_0-9A-Za-z]*)" on field "(?:[_A-Za-z][_0-9A-Za-z]*\.)?([_A-Za-z][_0-9A-Za-z]*)"(?: of type "[^"]+")?\.?(.*)$"#,
    )
}
fn r_quoted() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r#""([_A-Za-z][_0-9A-Za-z]*)""#)
}

/// The names in a "Did you mean ..." tail.
fn suggested(tail: &str) -> (Vec<String>, bool) {
    let Some(i) = tail.find("Did you mean") else {
        return (Vec::new(), false);
    };
    let t = &tail[i..];
    let fragment = t.contains("inline fragment");
    let names = r_quoted()
        .captures_iter(t)
        .map(|c| c[1].to_string())
        .collect();
    (names, fragment)
}

fn valid_name(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0] == b'_' || b[0].is_ascii_alphabetic())
        && b.iter().all(|c| *c == b'_' || c.is_ascii_alphanumeric())
        && !n.starts_with("__")
        && n != SENTINEL
}

impl Recover {
    pub fn new(opts: Options) -> Self {
        let mut words: Vec<String> = if opts.words.is_empty() {
            DEFAULT_WORDS.iter().map(|w| w.to_string()).collect()
        } else {
            opts.words.clone()
        };
        let mut seen = BTreeSet::new();
        words.retain(|w| valid_name(w) && seen.insert(w.clone()));
        words.truncate(MAX_NAMES_PER_TYPE);
        let mut roots_todo = vec!["query".to_string()];
        if opts.mutations {
            roots_todo.push("mutation".into());
        }
        let opts = Options {
            max_requests: opts.max_requests.clamp(1, MAX_REQUESTS),
            batch: opts.batch.clamp(1, 500),
            max_types: opts.max_types.clamp(1, 1000),
            ..opts
        };
        Self {
            opts,
            words,
            roots_todo,
            types: Vec::new(),
            by_name: BTreeMap::new(),
            leaves: BTreeSet::new(),
            inputs: BTreeSet::new(),
            pending: None,
            next_id: 1,
            requests: 0,
            suggestions: false,
            graphql_seen: false,
            stopped: None,
            notes: Vec::new(),
            done: false,
        }
    }

    /// Requests handed out so far.
    pub fn requests(&self) -> u32 {
        self.requests
    }

    /// The next probe, or `Done`. Call [`Recover::record`] for a probe
    /// before asking again.
    pub fn step(&mut self) -> Step {
        if self.done || self.pending.is_some() {
            return Step::Done;
        }
        if self.requests >= self.opts.max_requests {
            if self.next_work().is_some() {
                self.stopped = Some(format!(
                    "request budget of {} reached",
                    self.opts.max_requests
                ));
            }
            self.done = true;
            return Step::Done;
        }
        let Some(work) = self.next_work() else {
            self.done = true;
            return Step::Done;
        };
        let (doc, note) = self.document(&work);
        let id = self.next_id;
        self.next_id += 1;
        self.requests += 1;
        self.pending = Some((id, work));
        Step::Send(Probe {
            id,
            body: serde_json::json!({ "query": doc }),
            note,
        })
    }

    /// Take the answer to probe `id`: the response body parsed as JSON,
    /// or `None` when it was not JSON or the request failed.
    pub fn record(&mut self, id: u64, answer: Option<&Value>) {
        let Some((pid, work)) = self.pending.take() else {
            return;
        };
        if pid != id {
            self.pending = Some((pid, work));
            return;
        }
        let messages: Vec<String> = answer
            .and_then(|v| v.get("errors"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|e| e.get("message").and_then(Value::as_str))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let graphql = answer.is_some_and(|v| v.get("errors").is_some() || v.get("data").is_some());
        if !graphql {
            if !self.graphql_seen {
                self.stopped = Some("the endpoint did not answer like a GraphQL server".into());
                self.done = true;
            }
            // Lost answer: the work is dropped, not retried.
            return;
        }
        self.graphql_seen = true;
        self.apply(work, &messages);
    }

    fn apply(&mut self, work: Pending, messages: &[String]) {
        match work {
            Pending::Root(op) => {
                let mut name = None;
                for m in messages {
                    if let Some(c) = r_cannot().captures(m)
                        && &c[1] == SENTINEL
                    {
                        name = Some(c[2].to_string());
                        let (s, _) = suggested(&c[3]);
                        if !s.is_empty() {
                            self.suggestions = true;
                        }
                        if let Some(n) = &name {
                            let i = self.type_index(n, &op, Vec::new(), true);
                            self.enqueue_names(i, s);
                        }
                    }
                }
                match name {
                    Some(n) => {
                        let i = self.type_index(&n, &op, Vec::new(), true);
                        let words = self.words.clone();
                        self.enqueue_names(i, words);
                    }
                    None if op == "query" => {
                        self.notes.push(
                            "the server did not name its query type; nothing recovered".into(),
                        );
                    }
                    None => {}
                }
            }
            Pending::Words { ty, words } => {
                let tname = self.types[ty].name.clone();
                let mut invalid = BTreeSet::new();
                let mut new_names = Vec::new();
                for m in messages {
                    if let Some(c) = r_cannot().captures(m) {
                        let (s, fragment) = suggested(&c[3]);
                        if c[2] == tname {
                            invalid.insert(c[1].to_string());
                            if fragment {
                                self.types[ty].union = true;
                                for p in &s {
                                    if !self.types[ty].possible.contains(p) {
                                        self.types[ty].possible.push(p.clone());
                                    }
                                }
                            } else if !s.is_empty() {
                                self.suggestions = true;
                                new_names.extend(s);
                            }
                        }
                    }
                }
                // A word with no complaint about it exists.
                for w in &words {
                    if !invalid.contains(w) {
                        self.add_field(ty, w);
                    }
                }
                self.enqueue_names(ty, new_names);
                if self.types[ty].union {
                    self.types[ty].fields.clear();
                    self.types[ty].order.clear();
                    self.types[ty].queue.clear();
                    let parent_path = self.types[ty].path.clone();
                    let op = self.types[ty].operation_type.clone();
                    for p in self.types[ty].possible.clone() {
                        let mut path = parent_path.clone();
                        path.push(PathStep::On(p.clone()));
                        if self.types.len() < self.opts.max_types {
                            let i = self.type_index(&p, &op, path, false);
                            let words = self.words.clone();
                            self.enqueue_names(i, words);
                        }
                    }
                }
            }
            Pending::Kinds { ty, fields } => {
                for f in &fields {
                    if let Some(s) = self.types[ty].fields.get_mut(f) {
                        s.kind_known = true;
                    }
                }
                for m in messages {
                    if let Some(c) = r_subsel().captures(m)
                        && let Some(t) = TypeRef::parse(&c[2])
                        && fields.iter().any(|f| f == &c[1])
                    {
                        let fname = c[1].to_string();
                        let named = t.name().to_string();
                        if let Some(s) = self.types[ty].fields.get_mut(&fname) {
                            s.ty = Some(t);
                            s.leaf_typed = true;
                        }
                        if !self.by_name.contains_key(&named)
                            && self.types.len() < self.opts.max_types
                        {
                            let mut path = self.types[ty].path.clone();
                            let args = self.required_args(ty, &fname);
                            path.push(PathStep::Field { name: fname, args });
                            let op = self.types[ty].operation_type.clone();
                            let i = self.type_index(&named, &op, path, false);
                            let words = self.words.clone();
                            self.enqueue_names(i, words);
                        }
                    } else if let Some(c) = r_reqarg().captures(m)
                        && let Some(t) = TypeRef::parse(&c[3])
                    {
                        self.inputs_or_leaf(&t);
                        if let Some(s) = self.types[ty].fields.get_mut(&c[1]) {
                            s.args.insert(c[2].to_string(), Some(t));
                        }
                    }
                }
            }
            Pending::Leaves { ty, fields } => {
                for m in messages {
                    if let Some(c) = r_nosel().captures(m)
                        && let Some(t) = TypeRef::parse(&c[2])
                        && let Some(s) = self.types[ty].fields.get_mut(&c[1])
                    {
                        self.leaves.insert(t.name().to_string());
                        s.ty = Some(t);
                    }
                }
                for f in &fields {
                    if let Some(s) = self.types[ty].fields.get_mut(f) {
                        s.leaf_typed = true;
                    }
                }
            }
            Pending::Args { ty, field, words } => {
                let mut invalid = BTreeSet::new();
                let mut more = Vec::new();
                for m in messages {
                    if let Some(c) = r_unkarg().captures(m)
                        && c[2] == *field
                    {
                        invalid.insert(c[1].to_string());
                        let (s, _) = suggested(&c[3]);
                        if !s.is_empty() {
                            self.suggestions = true;
                        }
                        more.extend(s);
                    } else if let Some(c) = r_reqarg().captures(m)
                        && c[1] == *field
                        && let Some(t) = TypeRef::parse(&c[3])
                    {
                        self.inputs_or_leaf(&t);
                        if let Some(s) = self.types[ty].fields.get_mut(&field) {
                            s.args.insert(c[2].to_string(), Some(t));
                        }
                    }
                }
                if let Some(s) = self.types[ty].fields.get_mut(&field) {
                    for w in words {
                        if !invalid.contains(&w) {
                            s.args.entry(w).or_insert(None);
                        }
                    }
                    for n in more {
                        if valid_name(&n)
                            && s.arg_tried.len() + s.arg_queue.len() < MAX_NAMES_PER_TYPE
                            && !s.arg_tried.contains(&n)
                            && !s.arg_queue.contains(&n)
                        {
                            s.arg_queue.push(n);
                        }
                    }
                }
            }
        }
    }

    fn inputs_or_leaf(&mut self, t: &TypeRef) {
        let n = t.name();
        if !BUILTIN_SCALARS.contains(&n) {
            self.inputs.insert(n.to_string());
        }
    }

    fn required_args(&self, ty: usize, field: &str) -> Vec<String> {
        self.types[ty]
            .fields
            .get(field)
            .map(|s| {
                s.args
                    .iter()
                    .filter(|(_, t)| t.as_ref().is_some_and(TypeRef::is_non_null))
                    .map(|(n, _)| n.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn type_index(&mut self, name: &str, op: &str, path: Vec<PathStep>, root: bool) -> usize {
        if let Some(&i) = self.by_name.get(name) {
            return i;
        }
        self.types.push(TypeState {
            name: name.to_string(),
            operation_type: op.to_string(),
            path,
            root,
            union: false,
            possible: Vec::new(),
            fields: BTreeMap::new(),
            order: Vec::new(),
            queue: Vec::new(),
            tried: BTreeSet::new(),
        });
        let i = self.types.len() - 1;
        self.by_name.insert(name.to_string(), i);
        i
    }

    fn enqueue_names(&mut self, ty: usize, names: Vec<String>) {
        let t = &mut self.types[ty];
        for n in names {
            if valid_name(&n)
                && t.tried.len() + t.queue.len() < MAX_NAMES_PER_TYPE
                && !t.tried.contains(&n)
                && !t.queue.contains(&n)
                && !t.fields.contains_key(&n)
            {
                t.queue.push(n);
            }
        }
    }

    fn add_field(&mut self, ty: usize, name: &str) {
        let t = &mut self.types[ty];
        if !t.fields.contains_key(name) {
            t.fields.insert(name.to_string(), FieldState::default());
            t.order.push(name.to_string());
        }
    }

    fn next_work(&mut self) -> Option<Pending> {
        if !self.roots_todo.is_empty() {
            return Some(Pending::Root(self.roots_todo.remove(0)));
        }
        let batch = self.opts.batch;
        for ty in 0..self.types.len() {
            let t = &mut self.types[ty];
            if !t.queue.is_empty() {
                let n = batch.min(t.queue.len());
                let words: Vec<String> = t.queue.drain(..n).collect();
                t.tried.extend(words.iter().cloned());
                return Some(Pending::Words { ty, words });
            }
            if t.union {
                continue;
            }
            let fields: Vec<String> = t
                .order
                .iter()
                .filter(|f| !t.fields[*f].kind_known)
                .take(batch)
                .cloned()
                .collect();
            if !fields.is_empty() {
                return Some(Pending::Kinds { ty, fields });
            }
            let fields: Vec<String> = t
                .order
                .iter()
                .filter(|f| !t.fields[*f].leaf_typed)
                .take(batch)
                .cloned()
                .collect();
            if !fields.is_empty() {
                return Some(Pending::Leaves { ty, fields });
            }
            if t.root && self.opts.probe_args {
                let words = &self.words;
                for f in t.order.clone() {
                    let s = t.fields.get_mut(&f).expect("ordered field");
                    if s.arg_tried.is_empty() && s.arg_queue.is_empty() {
                        s.arg_queue = words.clone();
                    }
                    if !s.arg_queue.is_empty() {
                        let n = batch.min(s.arg_queue.len());
                        let w: Vec<String> = s.arg_queue.drain(..n).collect();
                        s.arg_tried.extend(w.iter().cloned());
                        return Some(Pending::Args {
                            ty,
                            field: f,
                            words: w,
                        });
                    }
                }
            }
        }
        None
    }

    /// The document for a piece of work: the path to the type, the names
    /// asked about, and the sentinel at the root.
    fn document(&self, work: &Pending) -> (String, String) {
        match work {
            Pending::Root(op) => (
                format!("{op} {{ {SENTINEL} }}"),
                format!("the {op} type's name"),
            ),
            Pending::Words { ty, words } => (
                self.wrap(*ty, &words.join(" ")),
                format!("fields of {} ({} names)", self.types[*ty].name, words.len()),
            ),
            Pending::Kinds { ty, fields } => (
                self.wrap(*ty, &fields.join(" ")),
                format!(
                    "kinds of {} fields of {}",
                    fields.len(),
                    self.types[*ty].name
                ),
            ),
            Pending::Leaves { ty, fields } => {
                let inner: Vec<String> = fields
                    .iter()
                    .map(|f| format!("{f} {{ __typename }}"))
                    .collect();
                (
                    self.wrap(*ty, &inner.join(" ")),
                    format!(
                        "types of {} fields of {}",
                        fields.len(),
                        self.types[*ty].name
                    ),
                )
            }
            Pending::Args { ty, field, words } => {
                let args: Vec<String> = words.iter().map(|w| format!("{w}: null")).collect();
                let object = self.types[*ty]
                    .fields
                    .get(field)
                    .and_then(|s| s.ty.as_ref())
                    .is_some_and(|t| {
                        !self.leaves.contains(t.name()) && !BUILTIN_SCALARS.contains(&t.name())
                    });
                let sel = if object { " { __typename }" } else { "" };
                (
                    self.wrap(*ty, &format!("{field}({}){sel}", args.join(", "))),
                    format!(
                        "arguments of {}.{field} ({} names)",
                        self.types[*ty].name,
                        words.len()
                    ),
                )
            }
        }
    }

    fn wrap(&self, ty: usize, inner: &str) -> String {
        let t = &self.types[ty];
        let mut open = String::new();
        let mut close = String::new();
        for step in &t.path {
            match step {
                PathStep::Field { name, args } => {
                    open.push_str(name);
                    if !args.is_empty() {
                        let a: Vec<String> = args.iter().map(|a| format!("{a}: null")).collect();
                        open.push_str(&format!("({})", a.join(", ")));
                    }
                    open.push_str(" { ");
                }
                PathStep::On(n) => open.push_str(&format!("... on {n} {{ ")),
            }
            close.push_str(" }");
        }
        format!("{} {{ {SENTINEL} {open}{inner}{close} }}", t.operation_type)
    }

    /// The schema recovered so far.
    pub fn report(&self) -> Recovered {
        let mut s = Schema::default();
        let mut guessed = Vec::new();
        let mut fields = 0;
        for t in &self.types {
            if t.root {
                match t.operation_type.as_str() {
                    "query" => s.query_type = Some(t.name.clone()),
                    "mutation" => s.mutation_type = Some(t.name.clone()),
                    _ => {}
                }
            }
            if t.union {
                let mut d = TypeDef::new(t.name.clone(), Kind::Union);
                d.possible_types = t.possible.clone();
                s.types.insert(t.name.clone(), d);
                continue;
            }
            let mut d = TypeDef::new(t.name.clone(), Kind::Object);
            for name in &t.order {
                let f = &t.fields[name];
                let ty = match &f.ty {
                    Some(ty) => ty.clone(),
                    None => {
                        guessed.push(format!("{}.{name}", t.name));
                        TypeRef::named("String")
                    }
                };
                let mut args = Vec::new();
                for (a, at) in &f.args {
                    let ty = match at {
                        Some(ty) => ty.clone(),
                        None => {
                            guessed.push(format!("{}.{name}({a})", t.name));
                            TypeRef::named("String")
                        }
                    };
                    args.push(InputValue {
                        name: a.clone(),
                        description: None,
                        ty,
                        default: None,
                    });
                }
                fields += 1;
                d.fields.push(Field {
                    name: name.clone(),
                    description: None,
                    args,
                    ty,
                    deprecated: false,
                });
            }
            s.types.insert(t.name.clone(), d);
        }
        // Types named but not explored.
        let mut referenced: Vec<(String, bool)> = Vec::new();
        for d in s.types.values() {
            for f in &d.fields {
                referenced.push((f.ty.name().to_string(), false));
                for a in &f.args {
                    referenced.push((a.ty.name().to_string(), true));
                }
            }
            for p in &d.possible_types {
                referenced.push((p.clone(), false));
            }
        }
        for (n, input) in referenced {
            if s.types.contains_key(&n) || BUILTIN_SCALARS.contains(&n.as_str()) {
                continue;
            }
            let kind = if input
                && !self.leaves.contains(&n)
                && self.inputs.contains(&n)
                && !looks_scalar(&n)
            {
                Kind::InputObject
            } else if input || self.leaves.contains(&n) {
                Kind::Scalar
            } else {
                Kind::Object
            };
            s.types.insert(n.clone(), TypeDef::new(n, kind));
        }
        s.add_builtins();
        // A name used both ways (an object type given as an argument's
        // type) cannot be right: keep the schema valid.
        if s.check().is_err() {
            for d in s.types.values_mut() {
                for f in &mut d.fields {
                    for a in &mut f.args {
                        a.ty = TypeRef::named("String");
                    }
                }
            }
        }
        let mut notes = self.notes.clone();
        if self.graphql_seen && !self.suggestions {
            notes.push("no field suggestions seen: only wordlist names were found".into());
        }
        Recovered {
            schema: s,
            requests: self.requests,
            fields,
            suggestions: self.suggestions,
            stopped: self.stopped.clone(),
            guessed,
            notes,
        }
    }
}

/// Scalar-like names given as argument types that were never explored.
fn looks_scalar(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    !(l.ends_with("input") || l.ends_with("filter") || l.ends_with("where") || l.ends_with("args"))
}
