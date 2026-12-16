//! GraphQL documents: generating one per root field ([`generate`]) and
//! reading which root fields a captured request selected ([`calls`]).

use std::collections::BTreeMap;

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::lexer::{Cursor, Tok};
use super::{Kind, Schema, TypeRef};
use crate::observe::Exchange;

/// How generated documents look.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GenOptions {
    /// How many object levels below the root field are selected (1: the
    /// result's own leaves only).
    pub depth: u32,
    /// Most fields selected per object.
    pub max_fields: usize,
}

impl Default for GenOptions {
    fn default() -> Self {
        Self {
            depth: 2,
            max_fields: 10,
        }
    }
}

/// Deepest selection [`generate`] builds.
pub const MAX_GEN_DEPTH: u32 = 8;
/// Most requests one body may batch that [`calls`] reads.
const MAX_BATCH: usize = 32;
/// Largest document [`calls`] parses.
const MAX_DOCUMENT: usize = 1 << 20;

/// A generated operation for one root field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Generated {
    /// `query user`: the operation's key in the model.
    pub key: String,
    pub operation_type: String,
    pub field: String,
    pub operation_name: String,
    /// The document: every argument is a variable.
    pub query: String,
    /// Values for the required variables; optional ones are left unset.
    pub variables: Map<String, Value>,
}

impl Generated {
    /// The JSON body of a GraphQL-over-HTTP POST.
    pub fn body(&self) -> Value {
        serde_json::json!({
            "query": self.query,
            "operationName": self.operation_name,
            "variables": self.variables,
        })
    }
}

/// A document for one root field of `operation_type` (`query`,
/// `mutation`, `subscription`).
pub fn generate(
    schema: &Schema,
    operation_type: &str,
    field: &str,
    opts: &GenOptions,
) -> Result<Generated, Error> {
    let root = schema
        .root(operation_type)
        .ok_or_else(|| Error::invalid(format!("the schema has no {operation_type} type")))?;
    let f = root
        .field(field)
        .ok_or_else(|| Error::invalid(format!("{} has no field {field:?}", root.name)))?;
    let depth = opts.depth.clamp(1, MAX_GEN_DEPTH);
    let max_fields = opts.max_fields.clamp(1, 100);
    let mut defs = Vec::new();
    let mut args = Vec::new();
    let mut variables = Map::new();
    for a in &f.args {
        defs.push(format!("${}: {}", a.name, a.ty));
        args.push(format!("{}: ${}", a.name, a.name));
        if a.required() {
            variables.insert(a.name.clone(), example(schema, &a.ty, 0, &mut Vec::new()));
        }
    }
    let defs = if defs.is_empty() {
        String::new()
    } else {
        format!("({})", defs.join(", "))
    };
    let args = if args.is_empty() {
        String::new()
    } else {
        format!("({})", args.join(", "))
    };
    let leaf = schema.get(f.ty.name()).is_none_or(|t| t.kind.is_leaf());
    let selection = if leaf {
        String::new()
    } else {
        let mut seen = vec![f.ty.name().to_string()];
        format!(
            " {{ {} }}",
            selection(schema, f.ty.name(), depth, max_fields, &mut seen)
        )
    };
    Ok(Generated {
        key: format!("{operation_type} {field}"),
        operation_type: operation_type.to_string(),
        field: field.to_string(),
        operation_name: field.to_string(),
        query: format!("{operation_type} {field}{defs} {{ {field}{args}{selection} }}"),
        variables,
    })
}

/// Documents for every query root field and, with `mutations`, every
/// mutation root field.
pub fn generate_all(schema: &Schema, mutations: bool, opts: &GenOptions) -> Vec<Generated> {
    let mut out = Vec::new();
    for op in ["query", "mutation"] {
        if op == "mutation" && !mutations {
            continue;
        }
        if let Some(root) = schema.root(op) {
            for f in &root.fields {
                if let Ok(g) = generate(schema, op, &f.name, opts) {
                    out.push(g);
                }
            }
        }
    }
    out
}

/// The selection set of an object, interface or union: leaves first, then
/// nested objects while `depth` allows; `__typename` when nothing else
/// fits (it is valid on every composite type).
fn selection(
    schema: &Schema,
    type_name: &str,
    depth: u32,
    max_fields: usize,
    seen: &mut Vec<String>,
) -> String {
    let Some(t) = schema.get(type_name) else {
        return "__typename".into();
    };
    let mut parts = Vec::new();
    match t.kind {
        Kind::Union => {
            parts.push("__typename".to_string());
            if depth > 1 {
                for p in t.possible_types.iter().take(3) {
                    if seen.contains(p) {
                        continue;
                    }
                    seen.push(p.clone());
                    let sub = selection(schema, p, depth - 1, max_fields, seen);
                    seen.pop();
                    parts.push(format!("... on {p} {{ {sub} }}"));
                }
            }
        }
        _ => {
            let usable = |f: &&super::Field| !f.deprecated && f.args.iter().all(|a| !a.required());
            for f in t.fields.iter().filter(usable) {
                if parts.len() >= max_fields {
                    break;
                }
                if schema.get(f.ty.name()).is_none_or(|t| t.kind.is_leaf()) {
                    parts.push(f.name.clone());
                }
            }
            if depth > 1 {
                for f in t.fields.iter().filter(usable) {
                    if parts.len() >= max_fields {
                        break;
                    }
                    let n = f.ty.name();
                    if schema.get(n).is_none_or(|t| t.kind.is_leaf()) || seen.iter().any(|s| s == n)
                    {
                        continue;
                    }
                    seen.push(n.to_string());
                    let sub = selection(schema, n, depth - 1, max_fields, seen);
                    seen.pop();
                    parts.push(format!("{} {{ {sub} }}", f.name));
                }
            }
        }
    }
    if parts.is_empty() {
        "__typename".into()
    } else {
        parts.join(" ")
    }
}

/// An example value of an input type.
pub(crate) fn example(schema: &Schema, ty: &TypeRef, depth: u32, seen: &mut Vec<String>) -> Value {
    match ty {
        TypeRef::NonNull(t) => example(schema, t, depth, seen),
        TypeRef::List(t) => Value::Array(vec![example(schema, t, depth + 1, seen)]),
        TypeRef::Named(n) => {
            match n.as_str() {
                "Int" => return Value::from(1),
                "Float" => return Value::from(1.5),
                "String" => return Value::from("string"),
                "Boolean" => return Value::from(true),
                "ID" => return Value::from("1"),
                _ => {}
            }
            let Some(t) = schema.get(n) else {
                return Value::from("string");
            };
            match t.kind {
                Kind::Enum => t
                    .enum_values
                    .first()
                    .map(|v| Value::String(v.clone()))
                    .unwrap_or(Value::Null),
                Kind::InputObject => {
                    let mut obj = Map::new();
                    if depth < 6 && !seen.contains(n) {
                        seen.push(n.clone());
                        for f in t.input_fields.iter().filter(|f| f.required()) {
                            obj.insert(f.name.clone(), example(schema, &f.ty, depth + 1, seen));
                        }
                        seen.pop();
                    }
                    Value::Object(obj)
                }
                _ => scalar_example(n),
            }
        }
    }
}

/// An example of a custom scalar, guessed from its name.
fn scalar_example(name: &str) -> Value {
    let l = name.to_ascii_lowercase();
    if l.contains("datetime") || l.contains("timestamp") || l == "instant" {
        "2024-01-01T00:00:00Z".into()
    } else if l.contains("date") {
        "2024-01-01".into()
    } else if l.contains("time") {
        "00:00:00".into()
    } else if l.contains("uuid") {
        "00000000-0000-0000-0000-000000000001".into()
    } else if l.contains("email") {
        "user@example.com".into()
    } else if l.contains("url") || l.contains("uri") {
        "https://example.com/".into()
    } else if l.contains("json") || l == "object" || l == "map" {
        Value::Object(Map::new())
    } else if l.contains("long") || l.contains("bigint") || l.contains("int") {
        Value::from(1)
    } else if l.contains("decimal") || l.contains("float") || l.contains("money") {
        Value::from(1.5)
    } else if l.contains("bool") {
        Value::from(true)
    } else {
        "string".into()
    }
}

/// One root field a request selected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Call {
    /// `query`, `mutation` or `subscription`.
    pub operation_type: String,
    pub field: String,
    /// The argument names it was given (inline or as variables).
    pub args: Vec<String>,
}

#[derive(Debug)]
enum Sel {
    Field { name: String, args: Vec<String> },
    Spread(String),
    Inline(Vec<Sel>),
}

struct OpDef {
    operation_type: String,
    name: Option<String>,
    root: Vec<Sel>,
}

/// The root fields of a document's operation: the one named
/// `operation_name`, the only one, or (when several are given without a
/// name) all of them. Fragment spreads at the root are followed;
/// introspection fields (`__schema`, `__typename`) are left out.
pub fn document_calls(doc: &str, operation_name: Option<&str>) -> Result<Vec<Call>, Error> {
    if doc.len() > MAX_DOCUMENT {
        return Err(Error::invalid("the GraphQL document is too large"));
    }
    let mut c = Cursor::new(doc)?;
    let mut ops = Vec::new();
    let mut fragments: BTreeMap<String, Vec<Sel>> = BTreeMap::new();
    while !c.done() {
        if c.is_punct("{") {
            ops.push(OpDef {
                operation_type: "query".into(),
                name: None,
                root: selection_set(&mut c, 0)?,
            });
            continue;
        }
        let kw = c.name()?;
        match kw.as_str() {
            "query" | "mutation" | "subscription" => {
                let name = match c.peek() {
                    Some(Tok::Name(_)) => Some(c.name()?),
                    _ => None,
                };
                if c.eat("(") {
                    while !c.eat(")") {
                        if c.done() {
                            return Err(c.error("unterminated variable definitions"));
                        }
                        c.expect("$")?;
                        c.name()?;
                        c.expect(":")?;
                        skip_type(&mut c, 0)?;
                        if c.eat("=") {
                            c.value(0)?;
                        }
                        c.directives()?;
                    }
                }
                c.directives()?;
                ops.push(OpDef {
                    operation_type: kw,
                    name,
                    root: selection_set(&mut c, 0)?,
                });
            }
            "fragment" => {
                let name = c.name()?;
                if !c.is_name("on") {
                    return Err(c.error("expected 'on'"));
                }
                c.next();
                c.name()?;
                c.directives()?;
                fragments.insert(name, selection_set(&mut c, 0)?);
            }
            other => return Err(c.error(&format!("unexpected {other:?}"))),
        }
    }
    let chosen: Vec<&OpDef> = match operation_name.filter(|n| !n.is_empty()) {
        Some(n) => ops
            .iter()
            .filter(|o| o.name.as_deref() == Some(n))
            .collect(),
        None => ops.iter().collect(),
    };
    let mut out = Vec::new();
    for op in chosen {
        let mut fields = Vec::new();
        flatten(&op.root, &fragments, &mut Vec::new(), &mut fields);
        for (name, args) in fields {
            if name.starts_with("__") {
                continue;
            }
            if let Some(existing) = out
                .iter_mut()
                .find(|c: &&mut Call| c.operation_type == op.operation_type && c.field == name)
            {
                for a in args {
                    if !existing.args.contains(&a) {
                        existing.args.push(a);
                    }
                }
                continue;
            }
            out.push(Call {
                operation_type: op.operation_type.clone(),
                field: name,
                args,
            });
        }
    }
    Ok(out)
}

fn flatten(
    sels: &[Sel],
    fragments: &BTreeMap<String, Vec<Sel>>,
    stack: &mut Vec<String>,
    out: &mut Vec<(String, Vec<String>)>,
) {
    for s in sels {
        match s {
            Sel::Field { name, args } => out.push((name.clone(), args.clone())),
            Sel::Inline(inner) => flatten(inner, fragments, stack, out),
            Sel::Spread(f) => {
                if stack.contains(f) || stack.len() >= 16 {
                    continue;
                }
                if let Some(inner) = fragments.get(f) {
                    stack.push(f.clone());
                    flatten(inner, fragments, stack, out);
                    stack.pop();
                }
            }
        }
    }
}

/// A selection set; nested ones are read and dropped.
fn selection_set(c: &mut Cursor, depth: u32) -> Result<Vec<Sel>, Error> {
    if depth > 64 {
        return Err(c.error("selections nested too deep"));
    }
    c.expect("{")?;
    let mut out = Vec::new();
    while !c.eat("}") {
        if c.done() {
            return Err(c.error("an unterminated selection set"));
        }
        if c.eat("...") {
            if c.is_name("on") {
                c.next();
                c.name()?;
                c.directives()?;
                out.push(Sel::Inline(selection_set(c, depth + 1)?));
            } else if c.is_punct("{") || c.is_punct("@") {
                c.directives()?;
                out.push(Sel::Inline(selection_set(c, depth + 1)?));
            } else {
                let n = c.name()?;
                c.directives()?;
                out.push(Sel::Spread(n));
            }
            continue;
        }
        let mut name = c.name()?;
        if c.eat(":") {
            name = c.name()?;
        }
        let mut args = Vec::new();
        if c.eat("(") {
            while !c.eat(")") {
                if c.done() {
                    return Err(c.error("an unterminated argument list"));
                }
                let a = c.name()?;
                c.expect(":")?;
                c.value(0)?;
                if !args.contains(&a) {
                    args.push(a);
                }
            }
        }
        c.directives()?;
        if c.is_punct("{") {
            selection_set(c, depth + 1)?;
        }
        out.push(Sel::Field { name, args });
    }
    Ok(out)
}

fn skip_type(c: &mut Cursor, depth: u32) -> Result<(), Error> {
    if depth > 16 {
        return Err(c.error("a type nested too deep"));
    }
    if c.eat("[") {
        skip_type(c, depth + 1)?;
        c.expect("]")?;
    } else {
        c.name()?;
    }
    c.eat("!");
    Ok(())
}

/// The root fields a captured GraphQL-over-HTTP request selected: a JSON
/// body (one request or a batch), an `application/graphql` body, or a GET
/// with `query` (and `operationName`) in the query string. Requests that
/// do not parse give nothing.
pub fn calls(ex: &Exchange<'_>) -> Vec<Call> {
    let mut docs: Vec<(String, Option<String>)> = Vec::new();
    let body = ex.request_body;
    let trimmed = body.trim_ascii_start();
    let hs = crate::observe::headers(ex.request_head);
    let graphql_body = hs.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("content-type")
            && v.to_ascii_lowercase().starts_with("application/graphql")
    });
    if graphql_body {
        if body.len() <= MAX_DOCUMENT
            && let Ok(s) = std::str::from_utf8(body)
        {
            docs.push((s.to_string(), None));
        }
    } else if (trimmed.first() == Some(&b'{') || trimmed.first() == Some(&b'['))
        && body.len() <= MAX_DOCUMENT * 2
        && let Ok(v) = serde_json::from_slice::<Value>(body)
    {
        let items: Vec<&Value> = match &v {
            Value::Array(a) => a.iter().take(MAX_BATCH).collect(),
            v => vec![v],
        };
        for item in items {
            if let Some(q) = item.get("query").and_then(Value::as_str) {
                let name = item
                    .get("operationName")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                docs.push((q.to_string(), name));
            }
        }
    }
    if docs.is_empty()
        && let Some((_, q)) = ex.target.split_once('?')
    {
        let mut query = None;
        let mut name = None;
        for pair in q.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            match k {
                "query" => query = Some(form_decode(v)),
                "operationName" => name = Some(form_decode(v)),
                _ => {}
            }
        }
        if let Some(q) = query {
            docs.push((q, name));
        }
    }
    let mut out: Vec<Call> = Vec::new();
    for (doc, name) in docs {
        let Ok(found) = document_calls(&doc, name.as_deref()) else {
            continue;
        };
        for c in found {
            if let Some(e) = out
                .iter_mut()
                .find(|e| e.operation_type == c.operation_type && e.field == c.field)
            {
                for a in c.args {
                    if !e.args.contains(&a) {
                        e.args.push(a);
                    }
                }
            } else {
                out.push(c);
            }
        }
    }
    out
}

fn form_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len() => {
                match std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                {
                    Some(v) => {
                        out.push(v);
                        i += 3;
                    }
                    None => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
