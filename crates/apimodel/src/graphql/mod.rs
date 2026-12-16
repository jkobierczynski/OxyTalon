//! GraphQL schemas in the API model.
//!
//! A [`Schema`] is a GraphQL type system: its types (objects, interfaces,
//! unions, enums, input objects and scalars), their fields and arguments,
//! and the root operation types. It comes from an introspection result
//! ([`from_introspection`]), from SDL text ([`parse_sdl`]) or from schema
//! recovery when introspection is off ([`recover::Recover`]). [`to_api`]
//! turns it into an [`Api`]: one operation per query and mutation root
//! field (`query user`, `mutation deleteUser`; queries are safe, mutations
//! are not), its arguments as parameters at [`ParamLoc::Argument`], with
//! the schema kept whole in [`Api::graphql`].
//!
//! [`generate`] builds a document for a root field with every argument
//! passed as a variable, and [`calls`] reads which root fields a captured
//! request selected, for coverage.

pub mod checks;
mod document;
pub(crate) mod lexer;
pub mod recover;
mod sdl;

use std::collections::BTreeMap;
use std::fmt;

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    Api, ApiKind, MODEL_VERSION, MediaSchema, OpKind, Operation, Param, ParamLoc, RequestBody,
    Security, Type,
};

pub use document::{Call, GenOptions, Generated, calls, document_calls, generate, generate_all};
pub use sdl::parse_sdl;

/// Most types a schema holds.
pub const MAX_TYPES: usize = 20_000;
/// Most fields (or input fields, or enum values) one type holds.
pub const MAX_FIELDS: usize = 2_000;
/// Most arguments one field holds.
pub const MAX_ARGS: usize = 256;
/// Deepest type reference (`[[[ID!]!]!]`).
const MAX_WRAP: u32 = 16;

/// The built-in scalars.
pub const BUILTIN_SCALARS: &[&str] = &["Int", "Float", "String", "Boolean", "ID"];

/// A GraphQL type system.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Schema {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_type: Option<String>,
    /// By name; the built-in scalars included.
    #[serde(default)]
    pub types: BTreeMap<String, TypeDef>,
}

/// What kind of type a [`TypeDef`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Scalar,
    Object,
    Interface,
    Union,
    Enum,
    InputObject,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Scalar => "scalar",
            Kind::Object => "object",
            Kind::Interface => "interface",
            Kind::Union => "union",
            Kind::Enum => "enum",
            Kind::InputObject => "input_object",
        }
    }

    /// Whether a field of this type is a leaf (takes no selection set).
    pub fn is_leaf(self) -> bool {
        matches!(self, Kind::Scalar | Kind::Enum)
    }
}

/// A named type.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypeDef {
    pub name: String,
    pub kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Objects and interfaces.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<Field>,
    /// Input objects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_fields: Vec<InputValue>,
    /// Enums.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<String>,
    /// Unions (members) and interfaces (implementations, when known).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub possible_types: Vec<String>,
    /// The interfaces an object or interface implements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
}

impl TypeDef {
    pub fn new(name: impl Into<String>, kind: Kind) -> Self {
        Self {
            name: name.into(),
            kind,
            description: None,
            fields: Vec::new(),
            input_fields: Vec::new(),
            enum_values: Vec::new(),
            possible_types: Vec::new(),
            interfaces: Vec::new(),
        }
    }

    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name == name)
    }
}

/// A field of an object or interface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<InputValue>,
    #[serde(rename = "type")]
    pub ty: TypeRef,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deprecated: bool,
}

/// An argument or input field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InputValue {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "type")]
    pub ty: TypeRef,
    /// The default value, as GraphQL text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
}

impl InputValue {
    /// It must be given: non-null with no default.
    pub fn required(&self) -> bool {
        self.ty.is_non_null() && self.default.is_none()
    }
}

/// A reference to a type, with its list and non-null wrappers. Written
/// and read as GraphQL text (`[ID!]!`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TypeRef {
    Named(String),
    List(Box<TypeRef>),
    NonNull(Box<TypeRef>),
}

impl TypeRef {
    pub fn named(name: impl Into<String>) -> Self {
        TypeRef::Named(name.into())
    }

    /// The named type under the wrappers.
    pub fn name(&self) -> &str {
        match self {
            TypeRef::Named(n) => n,
            TypeRef::List(t) | TypeRef::NonNull(t) => t.name(),
        }
    }

    pub fn is_non_null(&self) -> bool {
        matches!(self, TypeRef::NonNull(_))
    }

    /// Without its outer non-null wrapper.
    pub fn nullable(&self) -> &TypeRef {
        match self {
            TypeRef::NonNull(t) => t,
            t => t,
        }
    }

    /// Read GraphQL type text: `ID`, `[String!]!`.
    pub fn parse(text: &str) -> Option<TypeRef> {
        fn go(s: &str, depth: u32) -> Option<(TypeRef, &str)> {
            if depth > MAX_WRAP {
                return None;
            }
            let s = s.trim_start();
            let (t, rest) = if let Some(inner) = s.strip_prefix('[') {
                let (t, rest) = go(inner, depth + 1)?;
                let rest = rest.trim_start().strip_prefix(']')?;
                (TypeRef::List(Box::new(t)), rest)
            } else {
                let end = s
                    .find(|c: char| !(c == '_' || c.is_ascii_alphanumeric()))
                    .unwrap_or(s.len());
                let name = &s[..end];
                if name.is_empty() || name.as_bytes()[0].is_ascii_digit() {
                    return None;
                }
                (TypeRef::Named(name.to_string()), &s[end..])
            };
            let rest = rest.trim_start();
            match rest.strip_prefix('!') {
                Some(r) => Some((TypeRef::NonNull(Box::new(t)), r)),
                None => Some((t, rest)),
            }
        }
        let (t, rest) = go(text, 0)?;
        rest.trim().is_empty().then_some(t)
    }

    fn depth(&self) -> u32 {
        match self {
            TypeRef::Named(_) => 0,
            TypeRef::List(t) | TypeRef::NonNull(t) => 1 + t.depth(),
        }
    }
}

impl fmt::Display for TypeRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TypeRef::Named(n) => f.write_str(n),
            TypeRef::List(t) => write!(f, "[{t}]"),
            TypeRef::NonNull(t) => write!(f, "{t}!"),
        }
    }
}

impl Serialize for TypeRef {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for TypeRef {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        TypeRef::parse(&s).ok_or_else(|| serde::de::Error::custom(format!("bad type {s:?}")))
    }
}

impl Schema {
    pub fn get(&self, name: &str) -> Option<&TypeDef> {
        self.types.get(name)
    }

    /// The root type for `query`, `mutation` or `subscription`.
    pub fn root(&self, operation_type: &str) -> Option<&TypeDef> {
        let name = match operation_type {
            "query" => self.query_type.as_deref(),
            "mutation" => self.mutation_type.as_deref(),
            "subscription" => self.subscription_type.as_deref(),
            _ => None,
        }?;
        self.get(name)
    }

    /// Add the built-in scalars that are missing.
    pub fn add_builtins(&mut self) {
        for s in BUILTIN_SCALARS {
            self.types
                .entry(s.to_string())
                .or_insert_with(|| TypeDef::new(*s, Kind::Scalar));
        }
    }

    /// Check the limits and that every type reference names a type and
    /// fits where it is used (inputs take scalars, enums and input
    /// objects; outputs anything else but input objects).
    pub fn check(&self) -> Result<(), Error> {
        if self.types.len() > MAX_TYPES {
            return Err(Error::invalid(format!(
                "a GraphQL schema holds at most {MAX_TYPES} types"
            )));
        }
        for root in [
            &self.query_type,
            &self.mutation_type,
            &self.subscription_type,
        ]
        .into_iter()
        .flatten()
        {
            match self.get(root) {
                Some(t) if t.kind == Kind::Object => {}
                _ => {
                    return Err(Error::invalid(format!(
                        "the root type {root:?} is not an object type of the schema"
                    )));
                }
            }
        }
        let input = |r: &TypeRef, at: &str| -> Result<(), Error> {
            match self.get(r.name()).map(|t| t.kind) {
                Some(Kind::Scalar | Kind::Enum | Kind::InputObject) if r.depth() <= MAX_WRAP => {
                    Ok(())
                }
                Some(_) => Err(Error::invalid(format!("{at}: {r} is not an input type"))),
                None => Err(Error::invalid(format!("{at}: unknown type {}", r.name()))),
            }
        };
        for t in self.types.values() {
            if t.fields.len() > MAX_FIELDS
                || t.input_fields.len() > MAX_FIELDS
                || t.enum_values.len() > MAX_FIELDS
            {
                return Err(Error::invalid(format!(
                    "{}: at most {MAX_FIELDS} fields or values",
                    t.name
                )));
            }
            for f in &t.fields {
                let at = format!("{}.{}", t.name, f.name);
                match self.get(f.ty.name()).map(|t| t.kind) {
                    Some(Kind::InputObject) => {
                        return Err(Error::invalid(format!("{at}: {} is an input type", f.ty)));
                    }
                    Some(_) => {}
                    None => {
                        return Err(Error::invalid(format!(
                            "{at}: unknown type {}",
                            f.ty.name()
                        )));
                    }
                }
                if f.args.len() > MAX_ARGS {
                    return Err(Error::invalid(format!(
                        "{at}: at most {MAX_ARGS} arguments"
                    )));
                }
                for a in &f.args {
                    input(&a.ty, &format!("{at}({})", a.name))?;
                }
            }
            for f in &t.input_fields {
                input(&f.ty, &format!("{}.{}", t.name, f.name))?;
            }
            for p in &t.possible_types {
                if self.get(p).is_none() {
                    return Err(Error::invalid(format!("{}: unknown type {p}", t.name)));
                }
            }
        }
        Ok(())
    }
}

/// Read an introspection result: `{"data": {"__schema": ...}}` or a bare
/// `{"__schema": ...}`. Introspection's own types (`__Type` and friends)
/// are left out.
pub fn from_introspection(doc: &Value) -> Result<Schema, Error> {
    let s = doc
        .get("data")
        .and_then(|d| d.get("__schema"))
        .or_else(|| doc.get("__schema"))
        .ok_or_else(|| Error::invalid("not a GraphQL introspection result (no __schema)"))?;
    let root = |k: &str| {
        s.get(k)
            .and_then(|t| t.get("name"))
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let mut out = Schema {
        query_type: root("queryType"),
        mutation_type: root("mutationType"),
        subscription_type: root("subscriptionType"),
        types: BTreeMap::new(),
    };
    let types = s
        .get("types")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::invalid("the introspection result lists no types"))?;
    for t in types {
        let Some(name) = t.get("name").and_then(Value::as_str) else {
            continue;
        };
        if name.starts_with("__") {
            continue;
        }
        let kind = match t.get("kind").and_then(Value::as_str).unwrap_or("") {
            "SCALAR" => Kind::Scalar,
            "OBJECT" => Kind::Object,
            "INTERFACE" => Kind::Interface,
            "UNION" => Kind::Union,
            "ENUM" => Kind::Enum,
            "INPUT_OBJECT" => Kind::InputObject,
            other => {
                return Err(Error::invalid(format!(
                    "type {name}: unknown kind {other:?}"
                )));
            }
        };
        let mut def = TypeDef::new(name, kind);
        def.description = text(t.get("description"));
        let names = |k: &str| -> Vec<String> {
            t.get(k)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.get("name").and_then(Value::as_str))
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        def.enum_values = names("enumValues");
        def.possible_types = names("possibleTypes");
        def.interfaces = names("interfaces");
        for f in t
            .get("fields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let fname = f
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::invalid(format!("type {name}: a field has no name")))?;
            def.fields.push(Field {
                name: fname.to_string(),
                description: text(f.get("description")),
                args: input_values(f.get("args"), name)?,
                ty: type_ref(f.get("type"), 0)
                    .ok_or_else(|| Error::invalid(format!("{name}.{fname}: no type")))?,
                deprecated: f.get("isDeprecated").and_then(Value::as_bool) == Some(true),
            });
        }
        def.input_fields = input_values(t.get("inputFields"), name)?;
        out.types.insert(name.to_string(), def);
    }
    out.add_builtins();
    out.check()?;
    Ok(out)
}

fn text(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn input_values(v: Option<&Value>, owner: &str) -> Result<Vec<InputValue>, Error> {
    let mut out = Vec::new();
    for a in v.and_then(Value::as_array).into_iter().flatten() {
        let n = a
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invalid(format!("{owner}: an argument has no name")))?;
        out.push(InputValue {
            name: n.to_string(),
            description: text(a.get("description")),
            ty: type_ref(a.get("type"), 0)
                .ok_or_else(|| Error::invalid(format!("{owner}({n}): no type")))?,
            default: a
                .get("defaultValue")
                .and_then(Value::as_str)
                .map(str::to_string),
        });
    }
    Ok(out)
}

fn type_ref(v: Option<&Value>, depth: u32) -> Option<TypeRef> {
    let v = v?;
    if depth > MAX_WRAP {
        return None;
    }
    match v.get("kind").and_then(Value::as_str)? {
        "NON_NULL" => Some(TypeRef::NonNull(Box::new(type_ref(
            v.get("ofType"),
            depth + 1,
        )?))),
        "LIST" => Some(TypeRef::List(Box::new(type_ref(
            v.get("ofType"),
            depth + 1,
        )?))),
        _ => Some(TypeRef::Named(v.get("name")?.as_str()?.to_string())),
    }
}

/// What [`to_api`] leaves out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub label: String,
    pub reason: String,
}

/// An [`Api`] from a schema served at `endpoint` (a path such as
/// `/graphql`). Servers are left empty for the caller to fill in.
/// Subscriptions are left out (they need a WebSocket), and listed.
pub fn to_api(schema: &Schema, title: &str, endpoint: &str) -> Result<(Api, Vec<Skipped>), Error> {
    schema.check()?;
    let endpoint = if endpoint.starts_with('/') {
        endpoint.to_string()
    } else {
        format!("/{endpoint}")
    };
    let mut api = Api {
        model_version: MODEL_VERSION,
        kind: ApiKind::Graphql,
        title: title.to_string(),
        version: None,
        servers: Vec::new(),
        operations: Vec::new(),
        schemas: BTreeMap::new(),
        security_schemes: BTreeMap::new(),
        graphql: None,
        grpc: None,
    };
    let mut skipped = Vec::new();
    for op_type in ["query", "mutation"] {
        let Some(root) = schema.root(op_type) else {
            continue;
        };
        for f in &root.fields {
            if api.operations.len() >= crate::MAX_OPERATIONS {
                skipped.push(Skipped {
                    label: format!("{op_type} {}", f.name),
                    reason: format!("an API holds at most {} operations", crate::MAX_OPERATIONS),
                });
                continue;
            }
            let params = f
                .args
                .iter()
                .map(|a| Param {
                    name: a.name.clone(),
                    location: ParamLoc::Argument,
                    required: a.required(),
                    deprecated: false,
                    schema: input_schema(schema, &a.ty, &mut api.schemas, 0),
                })
                .collect();
            api.operations.push(Operation {
                key: format!("{op_type} {}", f.name),
                kind: OpKind::Graphql {
                    operation_type: op_type.to_string(),
                    field: f.name.clone(),
                },
                method: "POST".into(),
                path: endpoint.clone(),
                operation_id: Some(f.name.clone()),
                summary: f
                    .description
                    .as_deref()
                    .and_then(|d| d.lines().next())
                    .map(|l| l.chars().take(200).collect()),
                tags: vec![op_type.to_string()],
                safe: op_type == "query",
                deprecated: f.deprecated,
                params,
                body: Some(RequestBody {
                    required: true,
                    content: vec![MediaSchema {
                        media_type: "application/json".into(),
                        schema: request_schema(),
                    }],
                }),
                responses: Vec::new(),
                security: Security::Unspecified,
                roles: Vec::new(),
            });
        }
    }
    if let Some(root) = schema.root("subscription")
        && !root.fields.is_empty()
    {
        skipped.push(Skipped {
            label: format!("{}: {} subscription(s)", root.name, root.fields.len()),
            reason: "subscriptions need a WebSocket and are not operations here".into(),
        });
    }
    api.graphql = Some(schema.clone());
    api.check()?;
    Ok((api, skipped))
}

/// The body of a GraphQL request over HTTP.
fn request_schema() -> crate::Schema {
    let mut s = crate::Schema {
        types: vec![Type::Object],
        required: vec!["query".into()],
        ..crate::Schema::default()
    };
    let string = crate::Schema {
        types: vec![Type::String],
        ..crate::Schema::default()
    };
    s.properties.insert("query".into(), string.clone());
    s.properties.insert(
        "operationName".into(),
        crate::Schema {
            nullable: true,
            ..string
        },
    );
    s.properties.insert(
        "variables".into(),
        crate::Schema {
            types: vec![Type::Object],
            nullable: true,
            ..crate::Schema::default()
        },
    );
    s
}

/// The JSON schema of an input type; enums and input objects become named
/// schemas (`schemas` gains them).
fn input_schema(
    schema: &Schema,
    ty: &TypeRef,
    named: &mut BTreeMap<String, crate::Schema>,
    depth: u32,
) -> crate::Schema {
    let nullable = !ty.is_non_null();
    let mut s = match ty.nullable() {
        TypeRef::List(inner) => crate::Schema {
            types: vec![Type::Array],
            items: Some(Box::new(input_schema(schema, inner, named, depth + 1))),
            ..crate::Schema::default()
        },
        TypeRef::NonNull(inner) => input_schema(schema, inner, named, depth + 1),
        TypeRef::Named(n) => named_input(schema, n, named, depth),
    };
    if nullable && s.reference.is_none() {
        s.nullable = true;
    }
    s
}

fn named_input(
    schema: &Schema,
    name: &str,
    named: &mut BTreeMap<String, crate::Schema>,
    depth: u32,
) -> crate::Schema {
    let scalar = |types: Vec<Type>, format: Option<&str>| crate::Schema {
        types,
        format: format.map(str::to_string),
        ..crate::Schema::default()
    };
    match name {
        "Int" => return scalar(vec![Type::Integer], Some("int32")),
        "Float" => return scalar(vec![Type::Number], None),
        "String" => return scalar(vec![Type::String], None),
        "Boolean" => return scalar(vec![Type::Boolean], None),
        "ID" => return scalar(vec![Type::String, Type::Integer], None),
        _ => {}
    }
    let Some(t) = schema.get(name) else {
        return crate::Schema::default();
    };
    match t.kind {
        Kind::Enum | Kind::InputObject => {
            if !named.contains_key(name) && depth < crate::schema::MAX_DEPTH {
                // Placed first, so a recursive input type ends here.
                named.insert(name.to_string(), crate::Schema::default());
                let s = if t.kind == Kind::Enum {
                    crate::Schema {
                        types: vec![Type::String],
                        enumeration: t
                            .enum_values
                            .iter()
                            .map(|v| Value::String(v.clone()))
                            .collect(),
                        ..crate::Schema::default()
                    }
                } else {
                    let mut s = crate::Schema {
                        types: vec![Type::Object],
                        closed: true,
                        ..crate::Schema::default()
                    };
                    for f in &t.input_fields {
                        let fs = input_schema(schema, &f.ty, named, depth + 1);
                        if f.required() {
                            s.required.push(f.name.clone());
                        }
                        s.properties.insert(f.name.clone(), fs);
                    }
                    s
                };
                named.insert(name.to_string(), s);
            }
            if named.contains_key(name) {
                crate::Schema::named(name)
            } else {
                crate::Schema::default()
            }
        }
        // A custom scalar: anything.
        _ => crate::Schema::default(),
    }
}

#[cfg(test)]
mod tests;
