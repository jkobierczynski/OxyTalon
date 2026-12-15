//! A bounded JSON Schema subset, as OpenAPI and Swagger use it: types,
//! formats, enums, objects, arrays, bounds, patterns and `allOf`/`oneOf`/
//! `anyOf`, with named schemas referred to by name.
//!
//! [`Validator`] checks a value and reports each violation with its path;
//! [`Validator::undeclared`] lists properties a schema never mentions
//! (data a description does not say an API returns); [`example`] builds a
//! value that fits.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Deepest nesting the validator and the example builder follow.
pub const MAX_DEPTH: u32 = 64;
/// Most violations one validation reports.
pub const MAX_VIOLATIONS: usize = 100;
/// Most undeclared properties one call reports.
pub const MAX_UNDECLARED: usize = 200;
/// Deepest nesting an example is built to.
const EXAMPLE_DEPTH: u32 = 8;
/// Largest compiled `pattern` regex.
const REGEX_SIZE: usize = 1 << 20;

/// A JSON type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Type {
    String,
    Number,
    Integer,
    Boolean,
    Object,
    Array,
    Null,
}

impl Type {
    pub fn parse(s: &str) -> Option<Type> {
        Some(match s {
            "string" => Type::String,
            "number" => Type::Number,
            "integer" => Type::Integer,
            "boolean" => Type::Boolean,
            "object" => Type::Object,
            "array" => Type::Array,
            "null" => Type::Null,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Type::String => "string",
            Type::Number => "number",
            Type::Integer => "integer",
            Type::Boolean => "boolean",
            Type::Object => "object",
            Type::Array => "array",
            Type::Null => "null",
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// A schema. The default value is the empty schema, which accepts
/// anything.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Schema {
    /// The name of a schema in [`crate::Api::schemas`]; the other fields
    /// are then unused.
    #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Allowed types; empty means any.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<Type>,
    #[serde(skip_serializing_if = "is_false")]
    pub nullable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(rename = "enum", skip_serializing_if = "Vec::is_empty")]
    pub enumeration: Vec<Value>,
    #[serde(rename = "const", skip_serializing_if = "Option::is_none")]
    pub constant: Option<Value>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, Schema>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<String>,
    /// `additionalProperties: false`.
    #[serde(skip_serializing_if = "is_false")]
    pub closed: bool,
    /// `additionalProperties` given as a schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub additional: Option<Box<Schema>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items: Option<Box<Schema>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum: Option<f64>,
    #[serde(skip_serializing_if = "is_false")]
    pub exclusive_minimum: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub exclusive_maximum: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_items: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_items: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub all_of: Vec<Schema>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub one_of: Vec<Schema>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub any_of: Vec<Schema>,
    #[serde(skip_serializing_if = "is_false")]
    pub read_only: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub write_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub example: Option<Value>,
}

impl Schema {
    /// A reference to a named schema.
    pub fn named(name: impl Into<String>) -> Schema {
        Schema {
            reference: Some(name.into()),
            ..Schema::default()
        }
    }

    /// A schema of one type.
    pub fn of(ty: Type) -> Schema {
        Schema {
            types: vec![ty],
            ..Schema::default()
        }
    }

    /// Whether this is the empty schema (accepts anything, says nothing).
    pub fn is_empty(&self) -> bool {
        *self == Schema::default()
    }

    /// Call `f` with every schema name this schema refers to, nested ones
    /// included.
    pub fn each_reference(&self, f: &mut dyn FnMut(&str)) {
        if let Some(r) = &self.reference {
            f(r);
        }
        for s in self.properties.values() {
            s.each_reference(f);
        }
        for s in self.additional.iter().chain(self.items.iter()) {
            s.each_reference(f);
        }
        for s in self.all_of.iter().chain(&self.one_of).chain(&self.any_of) {
            s.each_reference(f);
        }
    }

    /// Whether this schema says anything about object properties.
    fn mentions_properties(&self) -> bool {
        !self.properties.is_empty() || self.closed || self.additional.is_some()
    }
}

/// Which side of an exchange a value comes from: `readOnly` properties
/// do not belong in requests, `writeOnly` ones (passwords) not in
/// responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Request,
    Response,
}

/// One way a value breaks its schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Violation {
    /// Where, as `$.items[0].name`.
    pub path: String,
    /// A short kind: `type`, `required`, `enum`, `additional`, `bounds`,
    /// `length`, `pattern`, `format`, `items`, `read_only`, `write_only`,
    /// `one_of`, `depth`.
    pub kind: String,
    pub message: String,
}

/// Validates values against schemas of one API.
pub struct Validator<'a> {
    schemas: &'a BTreeMap<String, Schema>,
    regexes: HashMap<String, Option<Regex>>,
}

impl<'a> Validator<'a> {
    pub fn new(schemas: &'a BTreeMap<String, Schema>) -> Self {
        Self {
            schemas,
            regexes: HashMap::new(),
        }
    }

    /// Follow references to the schema itself. A reference to a missing
    /// schema, or a loop of references, gives the empty schema.
    pub fn resolve<'s>(&self, mut s: &'s Schema) -> &'s Schema
    where
        'a: 's,
    {
        static EMPTY: Schema = Schema {
            reference: None,
            types: Vec::new(),
            nullable: false,
            format: None,
            enumeration: Vec::new(),
            constant: None,
            properties: BTreeMap::new(),
            required: Vec::new(),
            closed: false,
            additional: None,
            items: None,
            minimum: None,
            maximum: None,
            exclusive_minimum: false,
            exclusive_maximum: false,
            min_length: None,
            max_length: None,
            pattern: None,
            min_items: None,
            max_items: None,
            all_of: Vec::new(),
            one_of: Vec::new(),
            any_of: Vec::new(),
            read_only: false,
            write_only: false,
            example: None,
        };
        for _ in 0..MAX_DEPTH {
            match &s.reference {
                Some(name) => match self.schemas.get(name) {
                    Some(next) => s = next,
                    None => return &EMPTY,
                },
                None => return s,
            }
        }
        &EMPTY
    }

    /// Every way `value` breaks `schema`, at most [`MAX_VIOLATIONS`].
    pub fn validate(&mut self, schema: &Schema, value: &Value, dir: Direction) -> Vec<Violation> {
        let mut out = Vec::new();
        self.check(schema, value, "$", dir, 0, &mut out);
        out.truncate(MAX_VIOLATIONS);
        out
    }

    fn check(
        &mut self,
        schema: &Schema,
        v: &Value,
        path: &str,
        dir: Direction,
        depth: u32,
        out: &mut Vec<Violation>,
    ) {
        if out.len() >= MAX_VIOLATIONS {
            return;
        }
        let push = |out: &mut Vec<Violation>, kind: &str, message: String| {
            out.push(Violation {
                path: path.to_string(),
                kind: kind.to_string(),
                message,
            })
        };
        if depth > MAX_DEPTH {
            push(out, "depth", "nested too deeply to check".into());
            return;
        }
        let s = self.resolve(schema);
        for part in &s.all_of {
            self.check(part, v, path, dir, depth + 1, out);
        }
        for (key, alts) in [("one_of", &s.one_of), ("any_of", &s.any_of)] {
            if alts.is_empty() {
                continue;
            }
            let fits = alts.iter().any(|alt| {
                let mut tmp = Vec::new();
                self.check(alt, v, path, dir, depth + 1, &mut tmp);
                tmp.is_empty()
            });
            if !fits {
                push(
                    out,
                    key,
                    format!("matches none of the {} alternatives", alts.len()),
                );
            }
        }
        if v.is_null() && (s.nullable || s.types.contains(&Type::Null)) {
            return;
        }
        if !s.types.is_empty() && !s.types.iter().any(|t| type_fits(*t, v)) {
            let want: Vec<&str> = s.types.iter().map(|t| t.as_str()).collect();
            push(
                out,
                "type",
                format!("expected {}, found {}", want.join(" or "), type_name(v)),
            );
            return;
        }
        if !s.enumeration.is_empty() && !s.enumeration.iter().any(|e| same_value(e, v)) {
            push(
                out,
                "enum",
                format!("{} is not one of the allowed values", short(v)),
            );
        }
        if let Some(c) = &s.constant
            && !same_value(c, v)
        {
            push(
                out,
                "enum",
                format!("{} is not the constant {}", short(v), short(c)),
            );
        }
        match v {
            Value::Number(n) => {
                let x = n.as_f64().unwrap_or(0.0);
                if let Some(min) = s.minimum
                    && (x < min || (s.exclusive_minimum && x == min))
                {
                    push(out, "bounds", format!("{x} is below the minimum {min}"));
                }
                if let Some(max) = s.maximum
                    && (x > max || (s.exclusive_maximum && x == max))
                {
                    push(out, "bounds", format!("{x} is above the maximum {max}"));
                }
                if let Some(f) = &s.format
                    && !number_format_fits(f, n)
                {
                    push(out, "format", format!("{x} is not a valid {f}"));
                }
            }
            Value::String(text) => {
                let len = text.chars().count() as u64;
                if let Some(min) = s.min_length
                    && len < min
                {
                    push(out, "length", format!("length {len} is below {min}"));
                }
                if let Some(max) = s.max_length
                    && len > max
                {
                    push(out, "length", format!("length {len} is above {max}"));
                }
                if let Some(p) = &s.pattern
                    && let Some(re) = self.regex(p)
                    && !re.is_match(text)
                {
                    push(out, "pattern", format!("does not match the pattern {p}"));
                }
                if let Some(f) = &s.format
                    && !string_format_fits(f, text)
                {
                    push(out, "format", format!("{} is not a valid {f}", short(v)));
                }
            }
            Value::Array(items) => {
                let n = items.len() as u64;
                if let Some(min) = s.min_items
                    && n < min
                {
                    push(out, "items", format!("{n} items, fewer than {min}"));
                }
                if let Some(max) = s.max_items
                    && n > max
                {
                    push(out, "items", format!("{n} items, more than {max}"));
                }
                if let Some(item) = &s.items {
                    for (i, it) in items.iter().enumerate() {
                        if out.len() >= MAX_VIOLATIONS {
                            break;
                        }
                        self.check(item, it, &format!("{path}[{i}]"), dir, depth + 1, out);
                    }
                }
            }
            Value::Object(map) => {
                for name in &s.required {
                    if !map.contains_key(name) {
                        let prop = s.properties.get(name).map(|p| self.resolve(p));
                        // readOnly properties are not expected in
                        // requests, writeOnly ones not in responses.
                        let exempt = prop.is_some_and(|p| match dir {
                            Direction::Request => p.read_only,
                            Direction::Response => p.write_only,
                        });
                        if !exempt {
                            push(
                                out,
                                "required",
                                format!("required property {name:?} is missing"),
                            );
                        }
                    }
                }
                for (name, value) in map {
                    let child = prop_path(path, name);
                    match s.properties.get(name) {
                        Some(p) => {
                            let r = self.resolve(p);
                            if dir == Direction::Request && r.read_only {
                                out.push(Violation {
                                    path: child.clone(),
                                    kind: "read_only".into(),
                                    message: "a read-only property was sent".into(),
                                });
                            }
                            if dir == Direction::Response && r.write_only {
                                out.push(Violation {
                                    path: child.clone(),
                                    kind: "write_only".into(),
                                    message: "a write-only property was returned".into(),
                                });
                            }
                            self.check(p, value, &child, dir, depth + 1, out);
                        }
                        None => {
                            if let Some(extra) = &s.additional {
                                self.check(extra, value, &child, dir, depth + 1, out);
                            } else if s.closed && !self.declared_elsewhere(s, name) {
                                out.push(Violation {
                                    path: child,
                                    kind: "additional".into(),
                                    message: "property not allowed by the schema".into(),
                                });
                            }
                        }
                    }
                    if out.len() >= MAX_VIOLATIONS {
                        break;
                    }
                }
            }
            _ => {}
        }
    }

    /// A closed schema whose `allOf` parts declare the property does not
    /// refuse it (a common way to extend a closed base).
    fn declared_elsewhere(&self, s: &Schema, name: &str) -> bool {
        s.all_of
            .iter()
            .any(|p| self.resolve(p).properties.contains_key(name))
    }

    fn regex(&mut self, pattern: &str) -> Option<&Regex> {
        self.regexes
            .entry(pattern.to_string())
            .or_insert_with(|| {
                regex::RegexBuilder::new(pattern)
                    .size_limit(REGEX_SIZE)
                    .build()
                    .ok()
            })
            .as_ref()
    }

    /// Paths of object properties in `value` that `schema` never
    /// declares, at most [`MAX_UNDECLARED`]. Free-form objects (a schema
    /// that names no properties, or one with `additionalProperties` as a
    /// schema) are not reported; array items share one path (`[*]`).
    pub fn undeclared(&self, schema: &Schema, value: &Value) -> Vec<String> {
        let mut out = BTreeSet::new();
        self.walk_undeclared(schema, value, "$", 0, &mut out);
        out.into_iter().take(MAX_UNDECLARED).collect()
    }

    fn walk_undeclared(
        &self,
        schema: &Schema,
        v: &Value,
        path: &str,
        depth: u32,
        out: &mut BTreeSet<String>,
    ) {
        if depth > MAX_DEPTH || out.len() >= MAX_UNDECLARED {
            return;
        }
        // Every schema this value may be described by: the schema, and
        // the parts of its compositions.
        let mut parts = Vec::new();
        self.flatten(schema, depth, &mut parts);
        match v {
            Value::Object(map) => {
                let describes = parts.iter().any(|p| p.mentions_properties());
                let free = parts.iter().any(|p| p.additional.is_some());
                for (name, child_v) in map {
                    let child = prop_path(path, name);
                    let decl: Vec<&Schema> = parts
                        .iter()
                        .filter_map(|p| p.properties.get(name))
                        .collect();
                    if decl.is_empty() {
                        if describes && !free {
                            out.insert(child.clone());
                        }
                        if let Some(extra) = parts.iter().find_map(|p| p.additional.as_deref()) {
                            self.walk_undeclared(extra, child_v, &child, depth + 1, out);
                        }
                        continue;
                    }
                    for d in decl {
                        self.walk_undeclared(d, child_v, &child, depth + 1, out);
                    }
                }
            }
            Value::Array(items) => {
                let item_schemas: Vec<&Schema> =
                    parts.iter().filter_map(|p| p.items.as_deref()).collect();
                let child = format!("{path}[*]");
                for it in items.iter().take(100) {
                    for s in &item_schemas {
                        self.walk_undeclared(s, it, &child, depth + 1, out);
                    }
                }
            }
            _ => {}
        }
    }

    fn flatten<'s>(&'s self, schema: &'s Schema, depth: u32, out: &mut Vec<&'s Schema>) {
        if depth > MAX_DEPTH || out.len() > 256 {
            return;
        }
        let s = self.resolve(schema);
        out.push(s);
        for p in s.all_of.iter().chain(&s.one_of).chain(&s.any_of) {
            self.flatten(p, depth + 1, out);
        }
    }
}

fn prop_path(path: &str, name: &str) -> String {
    if !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        format!("{path}.{name}")
    } else {
        format!("{path}[{}]", Value::String(name.to_string()))
    }
}

fn type_fits(t: Type, v: &Value) -> bool {
    match (t, v) {
        (Type::String, Value::String(_))
        | (Type::Boolean, Value::Bool(_))
        | (Type::Object, Value::Object(_))
        | (Type::Array, Value::Array(_))
        | (Type::Null, Value::Null)
        | (Type::Number, Value::Number(_)) => true,
        (Type::Integer, Value::Number(n)) => {
            n.is_i64() || n.is_u64() || n.as_f64().is_some_and(|f| f.fract() == 0.0)
        }
        _ => false,
    }
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Equal JSON values, numbers compared by value (`1` equals `1.0`).
fn same_value(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        _ => a == b,
    }
}

/// A value for a message, cut short.
fn short(v: &Value) -> String {
    let s = v.to_string();
    if s.chars().count() > 40 {
        format!("{}...", s.chars().take(40).collect::<String>())
    } else {
        s
    }
}

fn number_format_fits(format: &str, n: &serde_json::Number) -> bool {
    match format {
        "int32" => n.as_i64().is_some_and(|x| i32::try_from(x).is_ok()),
        "int64" => n.is_i64() || n.is_u64(),
        _ => true,
    }
}

/// The formats checked; any other format is accepted.
fn string_format_fits(format: &str, s: &str) -> bool {
    let b = s.as_bytes();
    let digits =
        |r: std::ops::Range<usize>| b.get(r).is_some_and(|x| x.iter().all(u8::is_ascii_digit));
    match format {
        "date" => {
            b.len() == 10
                && digits(0..4)
                && b[4] == b'-'
                && digits(5..7)
                && b[7] == b'-'
                && digits(8..10)
        }
        "date-time" => {
            b.len() >= 20
                && string_format_fits("date", &s[..10])
                && matches!(b[10], b'T' | b't' | b' ')
                && digits(11..13)
                && b[13] == b':'
                && digits(14..16)
                && b[16] == b':'
                && digits(17..19)
        }
        "uuid" => {
            b.len() == 36
                && b.iter().enumerate().all(|(i, c)| match i {
                    8 | 13 | 18 | 23 => *c == b'-',
                    _ => c.is_ascii_hexdigit(),
                })
        }
        "email" => s.split_once('@').is_some_and(|(l, d)| {
            !l.is_empty() && d.contains('.') && !d.starts_with('.') && !s.contains(' ')
        }),
        "ipv4" => s.parse::<std::net::Ipv4Addr>().is_ok(),
        "ipv6" => s.parse::<std::net::Ipv6Addr>().is_ok(),
        _ => true,
    }
}

/// An example value for a schema: its own example, default or first enum
/// value when it has one, otherwise one built from its type. With
/// `Direction::Request`, `readOnly` properties are left out; with
/// `Direction::Response`, `writeOnly` ones.
pub fn example(schemas: &BTreeMap<String, Schema>, schema: &Schema, dir: Direction) -> Value {
    let v = Validator::new(schemas);
    build_example(&v, schema, dir, 0, &mut Vec::new())
}

fn build_example(
    v: &Validator<'_>,
    schema: &Schema,
    dir: Direction,
    depth: u32,
    seen: &mut Vec<String>,
) -> Value {
    if depth > EXAMPLE_DEPTH {
        return Value::Null;
    }
    // A schema that refers to itself again gets an empty value there.
    if let Some(name) = &schema.reference {
        if seen.contains(name) {
            return Value::Null;
        }
        seen.push(name.clone());
        let out = build_example(v, v.resolve(schema), dir, depth, seen);
        seen.pop();
        return out;
    }
    let s = schema;
    if let Some(e) = s.example.as_ref().or(s.constant.as_ref()) {
        return e.clone();
    }
    if let Some(e) = s.enumeration.first() {
        return e.clone();
    }
    if !s.all_of.is_empty() {
        let mut merged = Map::new();
        let mut last = Value::Null;
        for part in &s.all_of {
            match build_example(v, part, dir, depth + 1, seen) {
                Value::Object(m) => merged.extend(m),
                other => last = other,
            }
        }
        if !s.properties.is_empty()
            && let Value::Object(m) = object_example(v, s, dir, depth, seen)
        {
            merged.extend(m);
        }
        return if merged.is_empty() {
            last
        } else {
            Value::Object(merged)
        };
    }
    if let Some(first) = s.one_of.first().or(s.any_of.first()) {
        return build_example(v, first, dir, depth + 1, seen);
    }
    let ty = s
        .types
        .iter()
        .copied()
        .find(|t| *t != Type::Null)
        .unwrap_or(if !s.properties.is_empty() {
            Type::Object
        } else if s.items.is_some() {
            Type::Array
        } else if s.types.contains(&Type::Null) {
            Type::Null
        } else {
            Type::String
        });
    match ty {
        Type::Object => object_example(v, s, dir, depth, seen),
        Type::Array => Value::Array(vec![match &s.items {
            Some(items) => build_example(v, items, dir, depth + 1, seen),
            None => Value::String("test".into()),
        }]),
        Type::Integer => {
            let n = match (s.minimum, s.maximum) {
                (Some(lo), _) if lo > 1.0 => lo.ceil() as i64,
                (_, Some(hi)) if hi < 1.0 => hi.floor() as i64,
                _ => 1,
            };
            Value::from(n)
        }
        Type::Number => {
            let n = match (s.minimum, s.maximum) {
                (Some(lo), _) if lo > 1.5 => lo,
                (_, Some(hi)) if hi < 1.5 => hi,
                _ => 1.5,
            };
            serde_json::Number::from_f64(n).map_or(Value::from(1), Value::Number)
        }
        Type::Boolean => Value::Bool(true),
        Type::Null => Value::Null,
        Type::String => Value::String(string_example(s)),
    }
}

fn object_example(
    v: &Validator<'_>,
    s: &Schema,
    dir: Direction,
    depth: u32,
    seen: &mut Vec<String>,
) -> Value {
    let mut m = Map::new();
    for (name, p) in &s.properties {
        let r = v.resolve(p);
        let skip = match dir {
            Direction::Request => r.read_only,
            Direction::Response => r.write_only,
        };
        if !skip {
            m.insert(name.clone(), build_example(v, p, dir, depth + 1, seen));
        }
    }
    Value::Object(m)
}

fn string_example(s: &Schema) -> String {
    let format = s.format.as_deref().unwrap_or("");
    let base = match format {
        "date" => "2024-01-01",
        "date-time" => "2024-01-01T00:00:00Z",
        "time" => "00:00:00",
        "email" => "user@example.com",
        "uuid" => "3fa85f64-5717-4562-b3fc-2c963f66afa6",
        "uri" | "url" | "uri-reference" | "iri" => "https://example.com/",
        "hostname" | "idn-hostname" => "example.com",
        "ipv4" => "192.0.2.1",
        "ipv6" => "2001:db8::1",
        "byte" => "dGVzdA==",
        "password" => "Password1!",
        _ => "test",
    };
    let mut out = base.to_string();
    if format.is_empty() || format == "binary" {
        let min = s.min_length.unwrap_or(0) as usize;
        while out.len() < min.min(1024) {
            out.push('a');
        }
        if let Some(max) = s.max_length.map(|m| m as usize).filter(|m| *m < out.len()) {
            out.truncate(max.max(1));
        }
    }
    out
}
