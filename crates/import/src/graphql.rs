//! GraphQL import: an introspection result or SDL text.
//!
//! The schema is read into the API model (`oxytalon_apimodel::graphql`),
//! and every query and mutation root field becomes a stored, unsent
//! request: a `POST` whose document passes every argument as a variable,
//! with example values for the required ones, and selects the result's
//! leaves two object levels deep. The model is stored with the import.
//!
//! An introspection result the model cannot read (a type it names but
//! does not define, for instance) is still imported the old way: the
//! requests then pass example arguments inline, and no model is stored
//! (the reason is given).
//!
//! There is no endpoint in an introspection result, so the request goes to
//! `Options::base_url` (its path is the endpoint, `/graphql` when the URL
//! names none). Mutations are opt-in through `include_unsafe`, like the
//! unsafe methods of API descriptions; subscriptions are not imported.

use serde_json::Value;

use super::{Operation, Options, Parsed, Skipped, url::host_header};

/// How deep a selection set is built; deeper types are left out.
const MAX_DEPTH: u32 = 3;
/// Most fields selected per object type.
const MAX_FIELDS: usize = 3;

/// A schema's named types, by name.
struct Types<'a> {
    map: std::collections::HashMap<&'a str, &'a Value>,
}

impl<'a> Types<'a> {
    fn build(schema: &'a Value) -> Self {
        let mut map = std::collections::HashMap::new();
        if let Some(types) = schema.get("types").and_then(Value::as_array) {
            for t in types {
                if let Some(name) = t.get("name").and_then(Value::as_str) {
                    map.insert(name, t);
                }
            }
        }
        Self { map }
    }

    fn get(&self, name: &str) -> Option<&'a Value> {
        self.map.get(name).copied()
    }
}

/// The root field list of `type_name` (`Query`, `Mutation`).
fn root_fields<'a>(types: &'a Types<'a>, type_name: &str) -> Vec<&'a Value> {
    types
        .get(type_name)
        .and_then(|t| t.get("fields"))
        .and_then(Value::as_array)
        .map(|f| f.iter().collect())
        .unwrap_or_default()
}

pub(crate) fn parse(
    doc: &Value,
    opts: &Options,
    kind: super::Kind,
) -> Result<Parsed, super::Error> {
    match oxytalon_apimodel::graphql::from_introspection(doc) {
        Ok(schema) => from_schema(&schema, opts, kind),
        Err(e) => {
            let mut p = legacy(doc, opts, kind)?;
            p.model = Some(Err(e.message));
            Ok(p)
        }
    }
}

/// SDL text (`type Query { ... }`).
pub(crate) fn parse_sdl(text: &str, opts: &Options) -> Result<Parsed, super::Error> {
    let schema = oxytalon_apimodel::graphql::parse_sdl(text)?;
    from_schema(&schema, opts, super::Kind::Graphql)
}

/// Whether text looks like SDL rather than JSON or YAML: its first word
/// (after comments and a description) starts a type system definition.
pub(crate) fn looks_like_sdl(text: &str) -> bool {
    let mut t = text.trim_start_matches('\u{feff}').trim_start();
    loop {
        if let Some(rest) = t.strip_prefix('#') {
            t = rest
                .split_once('\n')
                .map(|(_, r)| r)
                .unwrap_or("")
                .trim_start();
        } else if let Some(rest) = t.strip_prefix("\"\"\"") {
            t = rest
                .split_once("\"\"\"")
                .map(|(_, r)| r)
                .unwrap_or("")
                .trim_start();
        } else if t.starts_with('"') {
            t = t[1..]
                .split_once('"')
                .map(|(_, r)| r)
                .unwrap_or("")
                .trim_start();
        } else {
            break;
        }
    }
    let word: String = t
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    let after = t[word.len()..].trim_start();
    matches!(
        word.as_str(),
        "type"
            | "schema"
            | "extend"
            | "interface"
            | "enum"
            | "input"
            | "scalar"
            | "union"
            | "directive"
    ) && !after.starts_with(':')
}

/// Requests and the model from a schema.
fn from_schema(
    schema: &oxytalon_apimodel::graphql::Schema,
    opts: &Options,
    kind: super::Kind,
) -> Result<Parsed, super::Error> {
    use oxytalon_apimodel::graphql::{GenOptions, generate_all, to_api};
    let Some(base) = &opts.base_url else {
        return Err(super::Error::invalid(
            "a GraphQL schema names no endpoint: pass base_url with the API's GraphQL URL (e.g. http://host/graphql)",
        ));
    };
    let target = if base.path.is_empty() {
        "/graphql".to_string()
    } else {
        base.path.clone()
    };
    let host_header = host_header(base.scheme, &base.host, base.port);
    let mut skipped = Vec::new();
    let model = match to_api(schema, "GraphQL schema", &target) {
        Ok((mut api, left)) => {
            api.servers = vec![oxytalon_apimodel::Server {
                scheme: base.scheme.as_str().to_string(),
                host: base.host.to_ascii_lowercase(),
                port: base.port,
                base_path: String::new(),
            }];
            for s in left {
                skipped.push(Skipped {
                    label: s.label,
                    reason: s.reason,
                });
            }
            Ok(super::Model {
                api,
                skipped: Vec::new(),
            })
        }
        Err(e) => Err(e.message),
    };
    if !opts.include_unsafe
        && let Some(m) = schema.root("mutation")
        && !m.fields.is_empty()
    {
        skipped.push(Skipped {
            label: format!("{}: {} mutation(s)", m.name, m.fields.len()),
            reason: "GraphQL mutations are opt-in (include_unsafe)".to_string(),
        });
    }
    let mut operations = Vec::new();
    for g in generate_all(schema, opts.include_unsafe, &GenOptions::default()) {
        let body = g.body().to_string().into_bytes();
        let head = super::request_head(
            "POST",
            &target,
            &host_header,
            &[
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Accept".to_string(), "application/json".to_string()),
            ],
            body.len(),
        );
        operations.push(Operation {
            label: format!("{}: POST {target} ({})", g.field, g.operation_type),
            key: Some(g.key),
            method: "POST".to_string(),
            scheme: base.scheme,
            host: base.host.clone(),
            port: base.port,
            target: target.clone(),
            head,
            body,
            http2: false,
            response: None,
        });
    }
    Ok(Parsed {
        model: Some(model),
        kind,
        title: Some("GraphQL schema".to_string()),
        operations,
        skipped,
    })
}

/// The import before the API model: inline example arguments.
fn legacy(doc: &Value, opts: &Options, kind: super::Kind) -> Result<Parsed, super::Error> {
    let schema = doc
        .get("data")
        .and_then(|d| d.get("__schema"))
        .or_else(|| doc.get("__schema"));
    let Some(schema) = schema else {
        return Err(super::Error::invalid(
            "not a GraphQL introspection result (no __schema)",
        ));
    };
    let types = Types::build(schema);
    let Some(base) = &opts.base_url else {
        return Err(super::Error::invalid(
            "an introspection result names no endpoint: pass base_url with the API's GraphQL URL (e.g. http://host/graphql)",
        ));
    };
    let target = if base.path.is_empty() {
        "/graphql".to_string()
    } else {
        base.path.clone()
    };
    let host_header = host_header(base.scheme, &base.host, base.port);

    let query_type = schema
        .get("queryType")
        .and_then(|t| t.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("Query");
    let mutation_type = schema
        .get("mutationType")
        .and_then(|t| t.get("name"))
        .and_then(Value::as_str);
    let subscription_type = schema
        .get("subscriptionType")
        .and_then(|t| t.get("name"))
        .and_then(Value::as_str);

    let mut operations = Vec::new();
    let mut skipped = Vec::new();

    for field in root_fields(&types, query_type) {
        add_operation(
            field,
            "query",
            &types,
            &base.scheme,
            base.port,
            &host_header,
            &target,
            opts,
            &mut operations,
        );
    }
    if let Some(m) = mutation_type {
        let fields = root_fields(&types, m);
        if !opts.include_unsafe && !fields.is_empty() {
            skipped.push(Skipped {
                label: format!("{m}: {} mutation(s)", fields.len()),
                reason: "GraphQL mutations are opt-in (include_unsafe)".to_string(),
            });
        } else {
            for field in fields {
                add_operation(
                    field,
                    "mutation",
                    &types,
                    &base.scheme,
                    base.port,
                    &host_header,
                    &target,
                    opts,
                    &mut operations,
                );
            }
        }
    }
    if let Some(s) = subscription_type {
        let fields = root_fields(&types, s);
        if !fields.is_empty() {
            skipped.push(Skipped {
                label: format!("{s}: {} subscription(s)", fields.len()),
                reason: "subscriptions are not imported".to_string(),
            });
        }
    }

    Ok(Parsed {
        model: None,
        kind,
        title: Some("GraphQL schema".to_string()),
        operations,
        skipped,
    })
}

/// Is this type ref a leaf (scalar or enum)?
fn type_kind(t: &Value) -> (&str, Option<&str>) {
    let kind = t.get("kind").and_then(Value::as_str).unwrap_or("");
    let name = t.get("name").and_then(Value::as_str);
    (kind, name)
}

/// Unwrap NON_NULL and LIST layers; `list` says the outermost was a list.
fn unwrap_type(mut t: &Value) -> (String, Option<String>, bool) {
    let mut list = false;
    for _ in 0..8 {
        let (kind, name) = type_kind(t);
        match kind {
            "NON_NULL" | "LIST" => {
                if kind == "LIST" {
                    list = true;
                }
                t = t.get("ofType").unwrap_or(&Value::Null);
            }
            _ => {
                return (kind.to_string(), name.map(str::to_string), list);
            }
        }
    }
    (String::new(), None, list)
}

/// Whether a type ref is wrapped in NON_NULL at the outermost layer (a
/// required argument).
fn is_required(t: &Value) -> bool {
    type_kind(t).0 == "NON_NULL"
}

/// An example value for an argument's type.
fn arg_example(t: &Value, types: &Types<'_>, depth: u32) -> Option<Value> {
    let (kind, name, list) = unwrap_type(t);
    let one = || -> Option<Value> {
        match kind.as_str() {
            "SCALAR" => Some(scalar_example(name.as_deref().unwrap_or("String"))),
            "ENUM" => {
                let v = name
                    .as_deref()
                    .and_then(|n| types.get(n))
                    .and_then(|t| t.get("enumValues"))
                    .and_then(Value::as_array)
                    .and_then(|vs| vs.first())
                    .and_then(|v| v.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("A");
                Some(Value::String(v.to_string()))
            }
            "INPUT_OBJECT" => {
                if depth == 0 {
                    return None;
                }
                let fields = name
                    .as_deref()
                    .and_then(|n| types.get(n))
                    .and_then(|t| t.get("inputFields"))
                    .and_then(Value::as_array)?;
                let mut obj = serde_json::Map::new();
                for f in fields.iter().take(MAX_FIELDS) {
                    let fname = f.get("name").and_then(Value::as_str)?;
                    if let Some(v) = arg_example(f.get("type")?, types, depth - 1) {
                        obj.insert(fname.to_string(), v);
                    }
                }
                Some(Value::Object(obj))
            }
            _ => None,
        }
    };
    if list {
        one().map(|v| Value::Array(vec![v]))
    } else {
        one()
    }
}

/// Example values for the well-known scalars; anything else is a string.
fn scalar_example(name: &str) -> Value {
    match name {
        "Int" => Value::from(1),
        "Float" => Value::from(1.5),
        "Boolean" => Value::from(true),
        "ID" => Value::from("1"),
        _ => Value::from("string"),
    }
}

/// The arguments text for a field: `(a: 1, b: "string")`, or empty.
fn args_text(field: &Value, types: &Types<'_>, depth: u32) -> String {
    let Some(args) = field.get("args").and_then(Value::as_array) else {
        return String::new();
    };
    let mut parts = Vec::new();
    for a in args {
        let Some(name) = a.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(t) = a.get("type") else {
            continue;
        };
        // Optional arguments are left out: fewer ways to be rejected.
        if !is_required(t) {
            continue;
        }
        if let Some(v) = arg_example(t, types, depth) {
            parts.push(format!("{name}: {}", v));
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("({})", parts.join(", "))
    }
}

/// A field's selection set: its scalar and enum leaves, nested objects a few
/// levels deep. `None` when nothing selectable is left.
fn selection(
    type_name: &str,
    types: &Types<'_>,
    depth: u32,
    seen: &mut Vec<String>,
) -> Option<String> {
    if depth == 0 || seen.iter().any(|s| s == type_name) {
        return None;
    }
    let t = types.get(type_name)?;
    let fields = t.get("fields").and_then(Value::as_array)?;
    seen.push(type_name.to_string());
    let mut parts = Vec::new();
    for f in fields.iter().take(MAX_FIELDS) {
        let Some(fname) = f.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(ftype) = f.get("type") else {
            continue;
        };
        let (kind, name, _) = unwrap_type(ftype);
        let entry = match kind.as_str() {
            "SCALAR" | "ENUM" => Some(fname.to_string()),
            "OBJECT" | "INTERFACE" | "UNION" => name
                .as_deref()
                .and_then(|n| selection(n, types, depth - 1, seen))
                .map(|sub| format!("{fname} {{ {sub} }}")),
            _ => None,
        };
        if let Some(e) = entry {
            parts.push(e);
        }
    }
    seen.pop();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

/// Build one stored request for a root field, when it has a selection.
#[allow(clippy::too_many_arguments)]
fn add_operation(
    field: &Value,
    op: &str,
    types: &Types<'_>,
    scheme: &oxytalon_model::Scheme,
    port: u16,
    host_header: &str,
    target: &str,
    opts: &Options,
    out: &mut Vec<Operation>,
) {
    let Some(fname) = field.get("name").and_then(Value::as_str) else {
        return;
    };
    let Some(ftype) = field.get("type") else {
        return;
    };
    let (out_kind, out_name, _) = unwrap_type(ftype);
    let args = args_text(field, types, MAX_DEPTH);
    let document = match out_kind.as_str() {
        // A leaf result needs no selection set.
        "SCALAR" | "ENUM" => format!("{op} {{ {fname}{args} }}"),
        _ => {
            let mut seen = Vec::new();
            let Some(set) = out_name
                .as_deref()
                .and_then(|n| selection(n, types, MAX_DEPTH, &mut seen))
            else {
                // The type has no selectable leaves at this depth.
                return;
            };
            format!("{op} {{ {fname}{args} {{ {set} }} }}")
        }
    };
    let label = format!("{fname}: POST {target} ({op})");
    let body = serde_json::json!({
        "query": document,
        "operationName": fname,
        "variables": {},
    })
    .to_string()
    .into_bytes();
    let head = super::request_head(
        "POST",
        target,
        host_header,
        &[
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
        ],
        body.len(),
    );
    out.push(Operation {
        key: None,
        label,
        method: "POST".to_string(),
        scheme: *scheme,
        host: opts_host(opts),
        port,
        target: target.to_string(),
        head,
        body,
        http2: false,
        response: None,
    });
}

/// The stored request's host comes from the base URL, which the caller
/// validated; the host header is built from the same parts.
fn opts_host(opts: &Options) -> String {
    opts.base_url
        .as_ref()
        .map(|b| b.host.clone())
        .unwrap_or_default()
}
