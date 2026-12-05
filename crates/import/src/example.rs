//! Example values from JSON Schema (as OpenAPI and Swagger use it), and
//! local `$ref` resolution.

use serde_json::{Map, Value};

/// Deepest nesting an example is built to; deeper parts are left empty.
const MAX_DEPTH: u32 = 8;
/// Most `$ref` hops followed for one value.
const MAX_REFS: u32 = 32;

/// A parsed description, for resolving references.
pub(crate) struct Doc<'a> {
    pub root: &'a Value,
}

impl<'a> Doc<'a> {
    /// Follow `$ref` until a value without one. External and broken
    /// references resolve to an empty object.
    pub fn resolve(&self, mut v: &'a Value) -> &'a Value {
        static EMPTY: Value = Value::Null;
        for _ in 0..MAX_REFS {
            let Some(r) = v.get("$ref").and_then(Value::as_str) else {
                return v;
            };
            match r.strip_prefix('#').and_then(|p| self.root.pointer(p)) {
                Some(next) => v = next,
                None => return &EMPTY,
            }
        }
        &EMPTY
    }

    /// An example for a schema: its own example or default when it has
    /// one, otherwise one built from its type.
    pub fn example(&self, schema: &Value) -> Value {
        self.build(schema, 0, false)
    }

    /// An example for a request body: properties marked `readOnly` are
    /// left out.
    pub fn request_example(&self, schema: &Value) -> Value {
        self.build(schema, 0, true)
    }

    fn build(&self, schema: &Value, depth: u32, request: bool) -> Value {
        if depth > MAX_DEPTH {
            return Value::Null;
        }
        let s = self.resolve(schema);
        if !s.is_object() {
            return Value::String("test".into());
        }
        for key in ["example", "default", "const"] {
            if let Some(v) = s.get(key) {
                return v.clone();
            }
        }
        if let Some(v) = s.get("x-example") {
            return v.clone();
        }
        if let Some(v) = s
            .get("examples")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
        {
            return v.clone();
        }
        if let Some(v) = s
            .get("enum")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
        {
            return v.clone();
        }
        if let Some(all) = s.get("allOf").and_then(Value::as_array) {
            let mut merged = Map::new();
            let mut last = Value::Null;
            for part in all {
                match self.build(part, depth + 1, request) {
                    Value::Object(m) => merged.extend(m),
                    v => last = v,
                }
            }
            return if merged.is_empty() {
                last
            } else {
                Value::Object(merged)
            };
        }
        for key in ["oneOf", "anyOf"] {
            if let Some(first) = s.get(key).and_then(Value::as_array).and_then(|a| a.first()) {
                return self.build(first, depth + 1, request);
            }
        }
        let ty = match s.get("type") {
            Some(Value::String(t)) => t.as_str(),
            // OpenAPI 3.1: a list of types; the first that is not null.
            Some(Value::Array(ts)) => ts
                .iter()
                .filter_map(Value::as_str)
                .find(|t| *t != "null")
                .unwrap_or("null"),
            _ if s.get("properties").is_some() => "object",
            _ if s.get("items").is_some() => "array",
            _ => "string",
        };
        match ty {
            "object" => {
                let mut m = Map::new();
                if let Some(props) = s.get("properties").and_then(Value::as_object) {
                    for (name, p) in props {
                        let p_res = self.resolve(p);
                        if request && p_res.get("readOnly").and_then(Value::as_bool) == Some(true) {
                            continue;
                        }
                        m.insert(name.clone(), self.build(p, depth + 1, request));
                    }
                }
                Value::Object(m)
            }
            "array" => match s.get("items") {
                Some(items) => Value::Array(vec![self.build(items, depth + 1, request)]),
                None => Value::Array(vec![Value::String("test".into())]),
            },
            "integer" => {
                let min = s.get("minimum").and_then(Value::as_i64);
                let max = s.get("maximum").and_then(Value::as_i64);
                Value::from(match (min, max) {
                    (Some(lo), _) if lo > 1 => lo,
                    (_, Some(hi)) if hi < 1 => hi,
                    _ => 1,
                })
            }
            "number" => {
                let min = s.get("minimum").and_then(Value::as_f64);
                let max = s.get("maximum").and_then(Value::as_f64);
                let n = match (min, max) {
                    (Some(lo), _) if lo > 1.5 => lo,
                    (_, Some(hi)) if hi < 1.5 => hi,
                    _ => 1.5,
                };
                serde_json::Number::from_f64(n).map_or(Value::from(1), Value::Number)
            }
            "boolean" => Value::Bool(true),
            "null" => Value::Null,
            _ => Value::String(string_example(s)),
        }
    }
}

fn string_example(s: &Value) -> String {
    let format = s.get("format").and_then(Value::as_str).unwrap_or("");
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
        let min = s.get("minLength").and_then(Value::as_u64).unwrap_or(0) as usize;
        let max = s
            .get("maxLength")
            .and_then(Value::as_u64)
            .map(|m| m as usize);
        while out.len() < min.min(1024) {
            out.push('a');
        }
        if let Some(max) = max.filter(|m| *m < out.len()) {
            out.truncate(max.max(1));
        }
    }
    out
}

/// A value as it appears in a path, query, header or form field.
pub(crate) fn scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        Value::Array(a) => a.iter().map(scalar).collect::<Vec<_>>().join(","),
        other => other.to_string(),
    }
}
