//! OpenAPI 3.x and Swagger 2.0 descriptions turned into an [`Api`].
//!
//! The document comes already parsed (JSON or YAML, as `serde_json::Value`).
//! Local references are followed: `#/components/schemas/X` and
//! `#/definitions/X` become named schemas (so recursive schemas stay
//! finite); parameters, request bodies and responses given by reference
//! are inlined. External references (`other.yaml#/...`) are not fetched:
//! they become the empty schema and are reported once.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use oxytalon_model::Error;
use serde::Serialize;
use serde_json::Value;

use crate::{
    Api, ApiKind, MAX_OPERATIONS, MAX_PARAMS, MAX_SCHEMAS, MODEL_VERSION, MediaSchema, OauthFlow,
    OpKind, Operation, Param, ParamLoc, PathTemplate, RequestBody, ResponseDef, SchemeUse,
    Security, SecurityScheme, Server, is_safe_method,
};
use crate::{Schema, Type};

const METHODS: &[&str] = &[
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];
/// Most `$ref` hops followed for one value.
const MAX_REFS: u32 = 32;
/// Deepest inline nesting converted; deeper parts become the empty schema.
const MAX_INLINE_DEPTH: u32 = 48;

/// Something left out of the model, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub label: String,
    pub reason: String,
}

/// The model of a description and what it left out.
#[derive(Debug, Clone)]
pub struct Converted {
    pub api: Api,
    pub skipped: Vec<Skipped>,
}

/// Build the model of an OpenAPI 3.x or Swagger 2.0 document.
pub fn from_openapi(doc: &Value) -> Result<Converted, Error> {
    let kind = if let Some(v) = doc.get("openapi") {
        let v = version(v);
        if !v.starts_with("3.") {
            return Err(Error::invalid(format!(
                "OpenAPI {v} is not supported; use a 3.x description"
            )));
        }
        ApiKind::Openapi
    } else if let Some(v) = doc.get("swagger") {
        let v = version(v);
        if !v.starts_with('2') {
            return Err(Error::invalid(format!(
                "Swagger {v} is not supported; use 2.0 or OpenAPI 3"
            )));
        }
        ApiKind::Swagger
    } else {
        return Err(Error::invalid(
            "not an OpenAPI 3 or Swagger 2 description (no \"openapi\" or \"swagger\")",
        ));
    };
    let paths = doc
        .get("paths")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::invalid("the description has no \"paths\""))?;
    let mut cx = Cx {
        root: doc,
        kind,
        names: BTreeMap::new(),
        queue: VecDeque::new(),
        schemas: BTreeMap::new(),
        external: BTreeSet::new(),
        skipped: Vec::new(),
    };
    let info = doc.get("info");
    let title = info
        .and_then(|i| i.get("title"))
        .and_then(Value::as_str)
        .unwrap_or("API")
        .to_string();
    let api_version = info.and_then(|i| i.get("version")).map(version);
    let servers = match kind {
        ApiKind::Swagger => swagger_servers(doc),
        _ => openapi_servers(doc.get("servers")),
    };
    let security_schemes = cx.security_schemes();
    let global_security = doc.get("security");
    let mut operations = Vec::new();
    for (path, item) in paths {
        let item = cx.resolve(item);
        for &m in METHODS {
            let Some(op) = item.get(m).filter(|o| o.is_object()) else {
                continue;
            };
            let method = m.to_ascii_uppercase();
            let key = format!("{method} {path}");
            if operations.len() >= MAX_OPERATIONS {
                cx.skipped.push(Skipped {
                    label: key,
                    reason: format!("an API holds at most {MAX_OPERATIONS} operations"),
                });
                continue;
            }
            if let Err(e) = PathTemplate::parse(path) {
                cx.skipped.push(Skipped {
                    label: key,
                    reason: e.message,
                });
                continue;
            }
            let operation = cx.operation(key, &method, path, item, op, global_security);
            operations.push(operation);
        }
    }
    if operations.is_empty() {
        return Err(Error::invalid("the description has no operations"));
    }
    cx.drain();
    for r in &cx.external {
        cx.skipped.push(Skipped {
            label: r.clone(),
            reason: "external references are not followed; the schema is left open".into(),
        });
    }
    let api = Api {
        model_version: MODEL_VERSION,
        kind,
        title,
        version: api_version,
        servers,
        operations,
        schemas: cx.schemas,
        security_schemes,
        graphql: None,
        grpc: None,
    };
    api.check()?;
    Ok(Converted {
        api,
        skipped: cx.skipped,
    })
}

/// A version field; YAML reads an unquoted `2.0` as a number.
fn version(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

struct Cx<'a> {
    root: &'a Value,
    kind: ApiKind,
    /// JSON pointer of a named schema to its name.
    names: BTreeMap<String, String>,
    /// Named schemas still to convert: (pointer, name).
    queue: VecDeque<(String, String)>,
    schemas: BTreeMap<String, Schema>,
    external: BTreeSet<String>,
    skipped: Vec<Skipped>,
}

impl<'a> Cx<'a> {
    /// Follow `$ref` until a value without one. External and broken
    /// references resolve to null.
    fn resolve(&mut self, mut v: &'a Value) -> &'a Value {
        static NULL: Value = Value::Null;
        for _ in 0..MAX_REFS {
            let Some(r) = v.get("$ref").and_then(Value::as_str) else {
                return v;
            };
            match self.local(r) {
                Some(next) => v = next,
                None => return &NULL,
            }
        }
        &NULL
    }

    fn local(&mut self, r: &str) -> Option<&'a Value> {
        match r.strip_prefix('#') {
            Some(p) => self.root.pointer(p),
            None => {
                self.external.insert(r.to_string());
                None
            }
        }
    }

    /// The name a schema reference gets: the last pointer segment for
    /// component and definition schemas, the pointer otherwise.
    fn name_for(&mut self, pointer: &str) -> String {
        if let Some(n) = self.names.get(pointer) {
            return n.clone();
        }
        let last = pointer.rsplit('/').next().unwrap_or(pointer);
        let last = last.replace("~1", "/").replace("~0", "~");
        let base = if pointer.starts_with("/components/schemas/")
            || pointer.starts_with("/definitions/")
        {
            last
        } else {
            pointer.to_string()
        };
        let mut name = base.clone();
        let taken: BTreeSet<&String> = self.names.values().collect();
        let mut n = 2;
        while taken.contains(&name) {
            name = format!("{base}~{n}");
            n += 1;
        }
        self.names.insert(pointer.to_string(), name.clone());
        self.queue.push_back((pointer.to_string(), name.clone()));
        name
    }

    /// Convert the named schemas referred to so far, and the ones they
    /// refer to.
    fn drain(&mut self) {
        while let Some((pointer, name)) = self.queue.pop_front() {
            if self.schemas.len() >= MAX_SCHEMAS {
                self.skipped.push(Skipped {
                    label: name.clone(),
                    reason: format!("an API holds at most {MAX_SCHEMAS} named schemas"),
                });
                self.schemas.insert(name, Schema::default());
                continue;
            }
            let v = self.root.pointer(&pointer).unwrap_or(&Value::Null);
            let s = self.inline(v, 0);
            self.schemas.insert(name, s);
        }
    }

    /// A schema value: a local reference becomes a named schema, anything
    /// else is converted inline.
    fn schema(&mut self, v: &'a Value) -> Schema {
        self.schema_at(v, 0)
    }

    fn schema_at(&mut self, v: &'a Value, depth: u32) -> Schema {
        if let Some(r) = v.get("$ref").and_then(Value::as_str) {
            return match r.strip_prefix('#') {
                Some(p) if self.root.pointer(p).is_some() => Schema::named(self.name_for(p)),
                Some(_) => Schema::default(),
                None => {
                    self.external.insert(r.to_string());
                    Schema::default()
                }
            };
        }
        self.inline(v, depth)
    }

    fn inline(&mut self, v: &'a Value, depth: u32) -> Schema {
        let Some(o) = v.as_object() else {
            return Schema::default();
        };
        if depth > MAX_INLINE_DEPTH {
            return Schema::default();
        }
        let mut s = Schema::default();
        match o.get("type") {
            Some(Value::String(t)) => s.types.extend(Type::parse(t)),
            Some(Value::Array(ts)) => {
                s.types
                    .extend(ts.iter().filter_map(Value::as_str).filter_map(Type::parse));
            }
            _ => {}
        }
        if s.types.contains(&Type::Null) {
            s.nullable = true;
        }
        s.nullable |= o.get("nullable").and_then(Value::as_bool) == Some(true)
            || o.get("x-nullable").and_then(Value::as_bool) == Some(true);
        s.format = o.get("format").and_then(Value::as_str).map(str::to_string);
        if let Some(e) = o.get("enum").and_then(Value::as_array) {
            s.enumeration = e.clone();
        }
        s.constant = o.get("const").cloned();
        if let Some(props) = o.get("properties").and_then(Value::as_object) {
            for (name, p) in props {
                let ps = self.schema_at(p, depth + 1);
                s.properties.insert(name.clone(), ps);
            }
        }
        if let Some(req) = o.get("required").and_then(Value::as_array) {
            s.required = req
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
        }
        match o.get("additionalProperties") {
            Some(Value::Bool(false)) => s.closed = true,
            Some(Value::Object(m)) if !m.is_empty() => {
                s.additional = Some(Box::new(
                    self.schema_at(&o["additionalProperties"], depth + 1),
                ));
            }
            _ => {}
        }
        if let Some(items) = o.get("items") {
            s.items = Some(Box::new(self.schema_at(items, depth + 1)));
        }
        let num = |k: &str| o.get(k).and_then(Value::as_f64);
        let int = |k: &str| o.get(k).and_then(Value::as_u64);
        s.minimum = num("minimum");
        s.maximum = num("maximum");
        // OpenAPI 3.0 and Swagger: booleans; OpenAPI 3.1: the bound itself.
        match o.get("exclusiveMinimum") {
            Some(Value::Bool(b)) => s.exclusive_minimum = *b,
            Some(Value::Number(n)) => {
                s.minimum = n.as_f64();
                s.exclusive_minimum = true;
            }
            _ => {}
        }
        match o.get("exclusiveMaximum") {
            Some(Value::Bool(b)) => s.exclusive_maximum = *b,
            Some(Value::Number(n)) => {
                s.maximum = n.as_f64();
                s.exclusive_maximum = true;
            }
            _ => {}
        }
        s.min_length = int("minLength");
        s.max_length = int("maxLength");
        s.pattern = o.get("pattern").and_then(Value::as_str).map(str::to_string);
        s.min_items = int("minItems");
        s.max_items = int("maxItems");
        for (key, dst) in [("allOf", 0), ("oneOf", 1), ("anyOf", 2)] {
            if let Some(list) = o.get(key).and_then(Value::as_array) {
                let parts: Vec<Schema> =
                    list.iter().map(|p| self.schema_at(p, depth + 1)).collect();
                match dst {
                    0 => s.all_of = parts,
                    1 => s.one_of = parts,
                    _ => s.any_of = parts,
                }
            }
        }
        s.read_only = o.get("readOnly").and_then(Value::as_bool) == Some(true);
        s.write_only = o.get("writeOnly").and_then(Value::as_bool) == Some(true);
        s.example = o
            .get("example")
            .or_else(|| o.get("x-example"))
            .or_else(|| o.get("default"))
            .or_else(|| {
                o.get("examples")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
            })
            .cloned();
        s
    }

    fn security_schemes(&mut self) -> BTreeMap<String, SecurityScheme> {
        let defs = match self.kind {
            ApiKind::Swagger => self.root.get("securityDefinitions"),
            _ => self
                .root
                .get("components")
                .and_then(|c| c.get("securitySchemes")),
        };
        let mut out = BTreeMap::new();
        for (name, def) in defs.and_then(Value::as_object).into_iter().flatten() {
            let def = self.resolve(def);
            let s = |k: &str| def.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            let scheme = match s("type").as_str() {
                "apiKey" => SecurityScheme::ApiKey {
                    location: match s("in").as_str() {
                        "query" => ParamLoc::Query,
                        "cookie" => ParamLoc::Cookie,
                        _ => ParamLoc::Header,
                    },
                    name: s("name"),
                },
                "http" => SecurityScheme::Http {
                    scheme: s("scheme").to_ascii_lowercase(),
                    bearer_format: def
                        .get("bearerFormat")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                },
                "basic" => SecurityScheme::Http {
                    scheme: "basic".into(),
                    bearer_format: None,
                },
                "oauth2" => SecurityScheme::Oauth2 {
                    flows: oauth_flows(def, self.kind),
                },
                "openIdConnect" => SecurityScheme::OpenIdConnect {
                    url: s("openIdConnectUrl"),
                },
                "mutualTLS" => SecurityScheme::MutualTls,
                other => SecurityScheme::Other {
                    name: other.to_string(),
                },
            };
            out.insert(name.clone(), scheme);
        }
        out
    }

    fn operation(
        &mut self,
        key: String,
        method: &str,
        path: &str,
        item: &'a Value,
        op: &'a Value,
        global_security: Option<&Value>,
    ) -> Operation {
        let str_of = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        let (params, swagger_raw) = self.params(item, op, &key);
        let body = match self.kind {
            ApiKind::Swagger => self.swagger_body(op, &swagger_raw),
            _ => op.get("requestBody").and_then(|b| {
                let b = self.resolve(b);
                let content = self.content(b.get("content"));
                (!content.is_empty()).then(|| RequestBody {
                    required: b.get("required").and_then(Value::as_bool) == Some(true),
                    content,
                })
            }),
        };
        let mut responses = Vec::new();
        if let Some(rs) = op.get("responses").and_then(Value::as_object) {
            for (status, r) in rs {
                if status.starts_with("x-") {
                    continue;
                }
                let r = self.resolve(r);
                let content = match self.kind {
                    ApiKind::Swagger => match r.get("schema") {
                        Some(sv) => {
                            let schema = self.schema(sv);
                            produces(self.root, op)
                                .into_iter()
                                .map(|media_type| MediaSchema {
                                    media_type,
                                    schema: schema.clone(),
                                })
                                .collect()
                        }
                        None => Vec::new(),
                    },
                    _ => self.content(r.get("content")),
                };
                responses.push(ResponseDef {
                    status: status.clone(),
                    content,
                });
            }
        }
        let security = security(op.get("security").or(global_security));
        Operation {
            key,
            kind: OpKind::Http,
            method: method.to_string(),
            path: path.to_string(),
            operation_id: str_of(op, "operationId"),
            summary: str_of(op, "summary"),
            tags: op
                .get("tags")
                .and_then(Value::as_array)
                .map(|t| {
                    t.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            safe: is_safe_method(method),
            deprecated: op.get("deprecated").and_then(Value::as_bool) == Some(true),
            params,
            body,
            responses,
            security,
            roles: op
                .get("x-roles")
                .and_then(Value::as_array)
                .map(|r| {
                    r.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .take(64)
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    /// Path-item parameters overridden by the operation's (by name and
    /// location); Swagger `body` and `formData` parameters apart.
    fn params(
        &mut self,
        item: &'a Value,
        op: &'a Value,
        key: &str,
    ) -> (Vec<Param>, Vec<&'a Value>) {
        let mut raw: Vec<&'a Value> = Vec::new();
        for list in [item.get("parameters"), op.get("parameters")] {
            for p in list.and_then(Value::as_array).into_iter().flatten() {
                let p = self.resolve(p);
                let k = |v: &Value| (v.get("name").cloned(), v.get("in").cloned());
                let key_p = k(p);
                raw.retain(|q| k(q) != key_p);
                raw.push(p);
            }
        }
        let mut out = Vec::new();
        let mut body = Vec::new();
        for p in raw {
            let Some(name) = p.get("name").and_then(Value::as_str) else {
                continue;
            };
            let location = match p.get("in").and_then(Value::as_str).unwrap_or("query") {
                "path" => ParamLoc::Path,
                "header" => ParamLoc::Header,
                "cookie" => ParamLoc::Cookie,
                "query" => ParamLoc::Query,
                "body" | "formData" => {
                    body.push(p);
                    continue;
                }
                other => {
                    self.skipped.push(Skipped {
                        label: format!("{key}: parameter {name}"),
                        reason: format!("unknown location {other:?}"),
                    });
                    continue;
                }
            };
            if out.len() >= MAX_PARAMS {
                self.skipped.push(Skipped {
                    label: format!("{key}: parameter {name}"),
                    reason: format!("an operation holds at most {MAX_PARAMS} parameters"),
                });
                continue;
            }
            let schema = match (self.kind, p.get("schema")) {
                (ApiKind::Openapi, Some(s)) => self.schema(s),
                (ApiKind::Openapi, None) => self.content_first(p.get("content")),
                // Swagger: the parameter object is its own schema.
                _ => self.inline(p, 0),
            };
            let mut schema = schema;
            if schema.example.is_none() {
                schema.example = p.get("example").or_else(|| p.get("x-example")).cloned();
            }
            out.push(Param {
                name: name.to_string(),
                location,
                required: location == ParamLoc::Path
                    || p.get("required").and_then(Value::as_bool) == Some(true),
                deprecated: p.get("deprecated").and_then(Value::as_bool) == Some(true),
                schema,
            });
        }
        (out, body)
    }

    /// A Swagger request body: the `body` parameter (JSON by `consumes`)
    /// or the `formData` parameters as an object.
    fn swagger_body(&mut self, op: &'a Value, raw: &[&'a Value]) -> Option<RequestBody> {
        if let Some(b) = raw
            .iter()
            .find(|p| p.get("in").and_then(Value::as_str) == Some("body"))
        {
            let schema = b.get("schema").map(|s| self.schema(s)).unwrap_or_default();
            let content = consumes(self.root, op, false)
                .into_iter()
                .map(|media_type| MediaSchema {
                    media_type,
                    schema: schema.clone(),
                })
                .collect();
            return Some(RequestBody {
                required: b.get("required").and_then(Value::as_bool) == Some(true),
                content,
            });
        }
        let form: Vec<&&Value> = raw
            .iter()
            .filter(|p| p.get("in").and_then(Value::as_str) == Some("formData"))
            .collect();
        if form.is_empty() {
            return None;
        }
        let mut obj = Schema::of(Type::Object);
        let mut any_required = false;
        for p in form {
            let Some(name) = p.get("name").and_then(Value::as_str) else {
                continue;
            };
            if p.get("required").and_then(Value::as_bool) == Some(true) {
                obj.required.push(name.to_string());
                any_required = true;
            }
            let s = self.inline(p, 0);
            obj.properties.insert(name.to_string(), s);
        }
        let content = consumes(self.root, op, true)
            .into_iter()
            .map(|media_type| MediaSchema {
                media_type,
                schema: obj.clone(),
            })
            .collect();
        Some(RequestBody {
            required: any_required,
            content,
        })
    }

    /// An OpenAPI 3 `content` map.
    fn content(&mut self, content: Option<&'a Value>) -> Vec<MediaSchema> {
        let mut out = Vec::new();
        for (media_type, m) in content.and_then(Value::as_object).into_iter().flatten() {
            let mut schema = m.get("schema").map(|s| self.schema(s)).unwrap_or_default();
            if schema.example.is_none()
                && schema.reference.is_none()
                && let Some(e) = m.get("example").or_else(|| {
                    m.get("examples")
                        .and_then(Value::as_object)
                        .and_then(|e| e.values().next())
                        .and_then(|e| e.get("value"))
                })
            {
                schema.example = Some(e.clone());
            }
            out.push(MediaSchema {
                media_type: media_type.clone(),
                schema,
            });
        }
        out
    }

    fn content_first(&mut self, content: Option<&'a Value>) -> Schema {
        self.content(content)
            .into_iter()
            .next()
            .map(|m| m.schema)
            .unwrap_or_default()
    }
}

/// A requirement list: absent = unspecified, empty or holding `{}` =
/// public, otherwise the alternatives.
fn security(v: Option<&Value>) -> Security {
    let Some(list) = v.and_then(Value::as_array) else {
        return Security::Unspecified;
    };
    let mut alternatives = Vec::new();
    for alt in list {
        let Some(o) = alt.as_object() else { continue };
        if o.is_empty() {
            return Security::Public;
        }
        alternatives.push(
            o.iter()
                .map(|(scheme, scopes)| SchemeUse {
                    scheme: scheme.clone(),
                    scopes: scopes
                        .as_array()
                        .map(|s| {
                            s.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default(),
                })
                .collect(),
        );
    }
    if alternatives.is_empty() {
        Security::Public
    } else {
        Security::Required { alternatives }
    }
}

fn oauth_flows(def: &Value, kind: ApiKind) -> Vec<OauthFlow> {
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    let scopes = |v: &Value| {
        v.get("scopes")
            .and_then(Value::as_object)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    };
    if kind == ApiKind::Swagger {
        let flow = match def.get("flow").and_then(Value::as_str).unwrap_or("") {
            "accessCode" => "authorization_code",
            "application" => "client_credentials",
            "password" => "password",
            "implicit" => "implicit",
            other => other,
        };
        return vec![OauthFlow {
            flow: flow.to_string(),
            authorization_url: s(def, "authorizationUrl"),
            token_url: s(def, "tokenUrl"),
            refresh_url: None,
            scopes: scopes(def),
        }];
    }
    let mut out = Vec::new();
    for (name, f) in def
        .get("flows")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let flow = match name.as_str() {
            "authorizationCode" => "authorization_code",
            "clientCredentials" => "client_credentials",
            other => other,
        };
        out.push(OauthFlow {
            flow: flow.to_string(),
            authorization_url: s(f, "authorizationUrl"),
            token_url: s(f, "tokenUrl"),
            refresh_url: s(f, "refreshUrl"),
            scopes: scopes(f),
        });
    }
    out
}

/// Swagger `consumes` for an operation (its own, else the document's).
fn consumes(root: &Value, op: &Value, form: bool) -> Vec<String> {
    let list = media_list(op.get("consumes").or_else(|| root.get("consumes")));
    if !list.is_empty() {
        return list;
    }
    vec![if form {
        "application/x-www-form-urlencoded".into()
    } else {
        "application/json".into()
    }]
}

fn produces(root: &Value, op: &Value) -> Vec<String> {
    let list = media_list(op.get("produces").or_else(|| root.get("produces")));
    if list.is_empty() {
        vec!["application/json".into()]
    } else {
        list
    }
}

fn media_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// OpenAPI 3 `servers`, with variables at their defaults.
fn openapi_servers(v: Option<&Value>) -> Vec<Server> {
    let mut out = Vec::new();
    for server in v.and_then(Value::as_array).into_iter().flatten() {
        let mut url = server
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("/")
            .to_string();
        if let Some(vars) = server.get("variables").and_then(Value::as_object) {
            for (name, var) in vars {
                let default = match var.get("default") {
                    Some(Value::String(s)) => s.clone(),
                    Some(other) => other.to_string(),
                    None => String::new(),
                };
                url = url.replace(&format!("{{{name}}}"), &default);
            }
        }
        if let Some(s) = parse_server(&url)
            && !out.contains(&s)
        {
            out.push(s);
        }
    }
    out
}

/// Swagger 2 `schemes`, `host` and `basePath`.
fn swagger_servers(root: &Value) -> Vec<Server> {
    let base = root
        .get("basePath")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let schemes = media_list(root.get("schemes"));
    let schemes = if schemes.is_empty() {
        vec!["https".to_string()]
    } else {
        schemes
    };
    match root.get("host").and_then(Value::as_str) {
        Some(h) => schemes
            .iter()
            .filter_map(|s| parse_server(&format!("{s}://{h}{base}")))
            .collect(),
        None => parse_server(&base).into_iter().collect(),
    }
}

/// A server URL: absolute, scheme-relative or a bare path.
fn parse_server(url: &str) -> Option<Server> {
    let url = url.trim();
    let (scheme, rest) = if let Some(r) = url.strip_prefix("//") {
        ("https".to_string(), Some(r))
    } else if let Some((s, r)) = url.split_once("://") {
        (s.to_ascii_lowercase(), Some(r))
    } else {
        (String::new(), None)
    };
    let Some(rest) = rest else {
        let path = url.split(['?', '#']).next().unwrap_or("");
        let path = format!("/{}", path.trim_matches('/'));
        return Some(Server {
            scheme: String::new(),
            host: String::new(),
            port: 0,
            base_path: path.trim_end_matches('/').to_string(),
        });
    };
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        // [v6]:port
        let (h, after) = h.split_once(']')?;
        let port = after.strip_prefix(':').and_then(|p| p.parse().ok());
        (h.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) && !p.is_empty() => {
                (h.to_string(), p.parse().ok())
            }
            _ => (authority.to_string(), None),
        }
    };
    if host.is_empty() {
        return None;
    }
    let port = port.unwrap_or(if scheme == "http" { 80 } else { 443 });
    let path = path.split(['?', '#']).next().unwrap_or("");
    Some(Server {
        scheme,
        host: host.to_ascii_lowercase(),
        port,
        base_path: path.trim_end_matches('/').to_string(),
    })
}
