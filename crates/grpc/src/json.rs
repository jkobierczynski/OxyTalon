//! The Protocol Buffers JSON mapping (proto3 JSON), between dynamic
//! messages and `serde_json` values, written here so no further crate is
//! needed. Field names are the JSON names (lowerCamelCase); input also takes
//! the original names. 64-bit integers are strings, bytes base64, enums their
//! names, and the well-known types (Timestamp, Duration, the wrappers,
//! Struct, Value, ListValue, FieldMask, Empty, Any) their special forms.
//! Fields a message has that its descriptor does not know come out under
//! `@unknown`, decoded without a schema.

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use prost::Message as _;
use prost_reflect::{
    DynamicMessage, FieldDescriptor, Kind, MapKey, MessageDescriptor, ReflectMessage, Value as Pv,
};
use serde_json::{Map, Number, Value};

use crate::Limits;

/// How messages are written as JSON.
#[derive(Debug, Clone, Default)]
pub struct JsonOptions {
    /// Also write fields that hold their default value.
    pub emit_defaults: bool,
    /// Enums as numbers instead of names.
    pub enums_as_numbers: bool,
}

/// Deepest nesting either direction accepts.
const MAX_DEPTH: usize = 64;

/// A message as JSON.
pub fn to_json(msg: &DynamicMessage, opts: &JsonOptions) -> Value {
    message(msg, opts, 0)
}

fn message(msg: &DynamicMessage, opts: &JsonOptions, depth: usize) -> Value {
    if depth > MAX_DEPTH {
        return Value::String("(nested too deep)".into());
    }
    let desc = msg.descriptor();
    if let Some(v) = wkt_to_json(msg, &desc, opts, depth) {
        return v;
    }
    let mut out = Map::new();
    for f in desc.fields() {
        if !opts.emit_defaults && !msg.has_field(&f) {
            continue;
        }
        let v = msg.get_field(&f);
        out.insert(f.json_name().to_string(), field(&f, &v, opts, depth));
    }
    let unknown: Vec<u8> = msg
        .unknown_fields()
        .flat_map(|u| {
            let mut b = Vec::new();
            u.encode(&mut b);
            b
        })
        .collect();
    if !unknown.is_empty() {
        let raw = crate::raw::decode(&unknown, &Limits::default())
            .map(|f| serde_json::to_value(f).unwrap_or(Value::Null))
            .unwrap_or(Value::Null);
        out.insert("@unknown".into(), raw);
    }
    Value::Object(out)
}

fn field(f: &FieldDescriptor, v: &Pv, opts: &JsonOptions, depth: usize) -> Value {
    match v {
        Pv::List(items) => Value::Array(
            items
                .iter()
                .map(|x| single(&f.kind(), x, opts, depth))
                .collect(),
        ),
        Pv::Map(m) => {
            let vk = match f.kind() {
                Kind::Message(entry) => entry.map_entry_value_field().kind(),
                k => k,
            };
            let mut keys: Vec<_> = m.iter().collect();
            keys.sort_by(|a, b| a.0.cmp(b.0));
            Value::Object(
                keys.into_iter()
                    .map(|(k, x)| (map_key(k), single(&vk, x, opts, depth)))
                    .collect(),
            )
        }
        x => single(&f.kind(), x, opts, depth),
    }
}

fn map_key(k: &MapKey) -> String {
    match k {
        MapKey::Bool(b) => b.to_string(),
        MapKey::I32(n) => n.to_string(),
        MapKey::I64(n) => n.to_string(),
        MapKey::U32(n) => n.to_string(),
        MapKey::U64(n) => n.to_string(),
        MapKey::String(s) => s.clone(),
    }
}

fn float(f: f64) -> Value {
    if f.is_nan() {
        Value::String("NaN".into())
    } else if f.is_infinite() {
        Value::String(if f > 0.0 { "Infinity" } else { "-Infinity" }.into())
    } else {
        Number::from_f64(f)
            .map(Value::Number)
            .unwrap_or(Value::Null)
    }
}

fn single(kind: &Kind, v: &Pv, opts: &JsonOptions, depth: usize) -> Value {
    match v {
        Pv::Bool(b) => Value::Bool(*b),
        Pv::I32(n) => Value::from(*n),
        Pv::U32(n) => Value::from(*n),
        Pv::I64(n) => Value::String(n.to_string()),
        Pv::U64(n) => Value::String(n.to_string()),
        Pv::F32(f) => float(f64::from(*f)),
        Pv::F64(f) => float(*f),
        Pv::String(s) => Value::String(s.clone()),
        Pv::Bytes(b) => Value::String(STANDARD.encode(b)),
        Pv::EnumNumber(n) => match kind {
            Kind::Enum(e) if e.full_name() == "google.protobuf.NullValue" => Value::Null,
            Kind::Enum(e) if !opts.enums_as_numbers => e
                .get_value(*n)
                .map(|ev| Value::String(ev.name().to_string()))
                .unwrap_or(Value::from(*n)),
            _ => Value::from(*n),
        },
        Pv::Message(m) => message(m, opts, depth + 1),
        Pv::List(_) | Pv::Map(_) => Value::Null,
    }
}

fn get(msg: &DynamicMessage, number: u32) -> Option<Pv> {
    msg.get_field_by_number(number).map(|c| c.into_owned())
}

fn wkt_to_json(
    msg: &DynamicMessage,
    desc: &MessageDescriptor,
    opts: &JsonOptions,
    depth: usize,
) -> Option<Value> {
    let name = desc.full_name();
    let name = name.strip_prefix("google.protobuf.")?;
    Some(match name {
        "Timestamp" => {
            let s = match get(msg, 1) {
                Some(Pv::I64(s)) => s,
                _ => 0,
            };
            let n = match get(msg, 2) {
                Some(Pv::I32(n)) => n,
                _ => 0,
            };
            Value::String(format_timestamp(s, n))
        }
        "Duration" => {
            let s = match get(msg, 1) {
                Some(Pv::I64(s)) => s,
                _ => 0,
            };
            let n = match get(msg, 2) {
                Some(Pv::I32(n)) => n,
                _ => 0,
            };
            Value::String(format_duration(s, n))
        }
        "DoubleValue" | "FloatValue" | "Int64Value" | "UInt64Value" | "Int32Value"
        | "UInt32Value" | "BoolValue" | "StringValue" | "BytesValue" => {
            let f = desc.get_field(1)?;
            let v = msg.get_field(&f);
            single(&f.kind(), &v, opts, depth)
        }
        "Empty" => Value::Object(Map::new()),
        "FieldMask" => {
            let paths = match get(msg, 1) {
                Some(Pv::List(l)) => l,
                _ => Vec::new(),
            };
            Value::String(
                paths
                    .iter()
                    .filter_map(|p| p.as_str().map(camel_path))
                    .collect::<Vec<_>>()
                    .join(","),
            )
        }
        "Struct" => {
            let f = desc.get_field(1)?;
            field(&f, &msg.get_field(&f), opts, depth)
        }
        "ListValue" => {
            let f = desc.get_field(1)?;
            field(&f, &msg.get_field(&f), opts, depth)
        }
        "Value" => {
            for f in desc.fields() {
                if msg.has_field(&f) {
                    return Some(single(&f.kind(), &msg.get_field(&f), opts, depth));
                }
            }
            Value::Null
        }
        "Any" => any_to_json(msg, desc, opts, depth),
        _ => return None,
    })
}

fn any_to_json(
    msg: &DynamicMessage,
    desc: &MessageDescriptor,
    opts: &JsonOptions,
    depth: usize,
) -> Value {
    let url = match get(msg, 1) {
        Some(Pv::String(s)) => s,
        _ => String::new(),
    };
    let bytes = match get(msg, 2) {
        Some(Pv::Bytes(b)) => b.to_vec(),
        _ => Vec::new(),
    };
    let mut out = Map::new();
    out.insert("@type".into(), Value::String(url.clone()));
    let type_name = url.rsplit('/').next().unwrap_or("");
    let inner = desc
        .parent_pool()
        .get_message_by_name(type_name)
        .and_then(|d| DynamicMessage::decode(d, bytes.as_slice()).ok());
    match inner {
        Some(m) => match message(&m, opts, depth + 1) {
            Value::Object(fields) if !is_wkt(&m.descriptor()) => out.extend(fields),
            v => {
                out.insert("value".into(), v);
            }
        },
        None => {
            out.insert("@value".into(), Value::String(STANDARD.encode(&bytes)));
        }
    }
    Value::Object(out)
}

fn is_wkt(d: &MessageDescriptor) -> bool {
    matches!(
        d.full_name().strip_prefix("google.protobuf."),
        Some(
            "Timestamp"
                | "Duration"
                | "DoubleValue"
                | "FloatValue"
                | "Int64Value"
                | "UInt64Value"
                | "Int32Value"
                | "UInt32Value"
                | "BoolValue"
                | "StringValue"
                | "BytesValue"
                | "Empty"
                | "FieldMask"
                | "Struct"
                | "ListValue"
                | "Value"
                | "Any"
        )
    )
}

/// A message from JSON. Errors name the JSON path.
pub fn from_json(desc: &MessageDescriptor, v: &Value) -> Result<DynamicMessage, String> {
    parse_message(desc, v, "$", 0)
}

fn parse_message(
    desc: &MessageDescriptor,
    v: &Value,
    path: &str,
    depth: usize,
) -> Result<DynamicMessage, String> {
    if depth > MAX_DEPTH {
        return Err(format!("{path}: nested too deep"));
    }
    if let Some(m) = wkt_from_json(desc, v, path, depth)? {
        return Ok(m);
    }
    let Value::Object(obj) = v else {
        return Err(format!("{path}: {} needs a JSON object", desc.full_name()));
    };
    let mut msg = DynamicMessage::new(desc.clone());
    for (k, val) in obj {
        if k == "@unknown" {
            continue;
        }
        let Some(f) = desc
            .get_field_by_json_name(k)
            .or_else(|| desc.get_field_by_name(k))
        else {
            return Err(format!("{path}: {} has no field {k}", desc.full_name()));
        };
        let here = format!("{path}.{k}");
        if val.is_null() && !null_allowed(&f.kind()) {
            continue;
        }
        let value = if f.is_map() {
            let Value::Object(entries) = val else {
                return Err(format!("{here}: a map needs a JSON object"));
            };
            let Kind::Message(entry) = f.kind() else {
                return Err(format!("{here}: not a map"));
            };
            let kf = entry.map_entry_key_field();
            let vf = entry.map_entry_value_field();
            let mut m = HashMap::new();
            for (mk, mv) in entries {
                let key = parse_key(&kf.kind(), mk).map_err(|e| format!("{here}.{mk}: {e}"))?;
                m.insert(
                    key,
                    parse_single(&vf.kind(), mv, &format!("{here}.{mk}"), depth)?,
                );
            }
            Pv::Map(m)
        } else if f.is_list() {
            let Value::Array(items) = val else {
                return Err(format!("{here}: a repeated field needs a JSON array"));
            };
            Pv::List(
                items
                    .iter()
                    .enumerate()
                    .map(|(i, x)| parse_single(&f.kind(), x, &format!("{here}[{i}]"), depth))
                    .collect::<Result<_, _>>()?,
            )
        } else {
            parse_single(&f.kind(), val, &here, depth)?
        };
        msg.try_set_field(&f, value)
            .map_err(|e| format!("{here}: {e}"))?;
    }
    Ok(msg)
}

fn null_allowed(kind: &Kind) -> bool {
    match kind {
        Kind::Enum(e) => e.full_name() == "google.protobuf.NullValue",
        Kind::Message(m) => m.full_name() == "google.protobuf.Value",
        _ => false,
    }
}

fn parse_key(kind: &Kind, s: &str) -> Result<MapKey, String> {
    Ok(match kind {
        Kind::String => MapKey::String(s.to_string()),
        Kind::Bool => match s {
            "true" => MapKey::Bool(true),
            "false" => MapKey::Bool(false),
            _ => return Err("a bool key is true or false".into()),
        },
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => {
            MapKey::I32(s.parse().map_err(|_| "not an int32")?)
        }
        Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => {
            MapKey::I64(s.parse().map_err(|_| "not an int64")?)
        }
        Kind::Uint32 | Kind::Fixed32 => MapKey::U32(s.parse().map_err(|_| "not a uint32")?),
        Kind::Uint64 | Kind::Fixed64 => MapKey::U64(s.parse().map_err(|_| "not a uint64")?),
        _ => return Err("not a valid map key type".into()),
    })
}

/// An integer from a JSON number or string.
fn integer(v: &Value) -> Result<i128, String> {
    match v {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i128::from(i))
            } else if let Some(u) = n.as_u64() {
                Ok(i128::from(u))
            } else {
                let f = n.as_f64().unwrap_or(f64::NAN);
                if f.fract() == 0.0 && f.abs() < 1.8e19 {
                    Ok(f as i128)
                } else {
                    Err(format!("{n} is not an integer"))
                }
            }
        }
        Value::String(s) => s
            .trim()
            .parse::<i128>()
            .map_err(|_| format!("{s:?} is not an integer")),
        other => Err(format!("{other} is not an integer")),
    }
}

fn ranged<T: TryFrom<i128>>(v: &Value, what: &str) -> Result<T, String> {
    let n = integer(v)?;
    T::try_from(n).map_err(|_| format!("{n} is out of range for {what}"))
}

fn number(v: &Value) -> Result<f64, String> {
    match v {
        Value::Number(n) => n.as_f64().ok_or_else(|| format!("{n} is not a number")),
        Value::String(s) => match s.as_str() {
            "NaN" => Ok(f64::NAN),
            "Infinity" => Ok(f64::INFINITY),
            "-Infinity" => Ok(f64::NEG_INFINITY),
            s => s
                .trim()
                .parse()
                .map_err(|_| format!("{s:?} is not a number")),
        },
        other => Err(format!("{other} is not a number")),
    }
}

/// Bytes from standard or URL-safe base64, padded or not.
pub fn base64_bytes(s: &str) -> Result<Vec<u8>, String> {
    let t = s.trim().trim_end_matches('=');
    STANDARD_NO_PAD
        .decode(t)
        .or_else(|_| URL_SAFE_NO_PAD.decode(t))
        .map_err(|e| format!("not base64: {e}"))
}

fn parse_single(kind: &Kind, v: &Value, path: &str, depth: usize) -> Result<Pv, String> {
    let r = match kind {
        Kind::Double => number(v).map(Pv::F64),
        Kind::Float => number(v).map(|f| Pv::F32(f as f32)),
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => ranged::<i32>(v, "int32").map(Pv::I32),
        Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => ranged::<i64>(v, "int64").map(Pv::I64),
        Kind::Uint32 | Kind::Fixed32 => ranged::<u32>(v, "uint32").map(Pv::U32),
        Kind::Uint64 | Kind::Fixed64 => ranged::<u64>(v, "uint64").map(Pv::U64),
        Kind::Bool => match v {
            Value::Bool(b) => Ok(Pv::Bool(*b)),
            Value::String(s) if s == "true" => Ok(Pv::Bool(true)),
            Value::String(s) if s == "false" => Ok(Pv::Bool(false)),
            other => Err(format!("{other} is not a bool")),
        },
        Kind::String => match v {
            Value::String(s) => Ok(Pv::String(s.clone())),
            other => Err(format!("{other} is not a string")),
        },
        Kind::Bytes => match v {
            Value::String(s) => base64_bytes(s).map(|b| Pv::Bytes(b.into())),
            other => Err(format!("{other} is not a base64 string")),
        },
        Kind::Enum(e) => match v {
            Value::Null if e.full_name() == "google.protobuf.NullValue" => Ok(Pv::EnumNumber(0)),
            Value::String(s) => e
                .get_value_by_name(s)
                .map(|ev| Pv::EnumNumber(ev.number()))
                .ok_or_else(|| format!("{s:?} is not a value of {}", e.full_name())),
            other => ranged::<i32>(other, "an enum").map(Pv::EnumNumber),
        },
        Kind::Message(m) => return parse_message(m, v, path, depth + 1).map(Pv::Message),
    };
    r.map_err(|e| format!("{path}: {e}"))
}

fn wkt_from_json(
    desc: &MessageDescriptor,
    v: &Value,
    path: &str,
    depth: usize,
) -> Result<Option<DynamicMessage>, String> {
    let Some(name) = desc.full_name().strip_prefix("google.protobuf.") else {
        return Ok(None);
    };
    let mut msg = DynamicMessage::new(desc.clone());
    let set = |msg: &mut DynamicMessage, n: u32, val: Pv| -> Result<(), String> {
        let f = desc
            .get_field(n)
            .ok_or_else(|| format!("{path}: {} lacks field {n}", desc.full_name()))?;
        msg.try_set_field(&f, val)
            .map_err(|e| format!("{path}: {e}"))
    };
    let need_str = |v: &Value| -> Result<String, String> {
        v.as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("{path}: {} needs a JSON string", desc.full_name()))
    };
    match name {
        "Timestamp" => {
            let (s, n) = parse_timestamp(&need_str(v)?).map_err(|e| format!("{path}: {e}"))?;
            set(&mut msg, 1, Pv::I64(s))?;
            set(&mut msg, 2, Pv::I32(n))?;
        }
        "Duration" => {
            let (s, n) = parse_duration(&need_str(v)?).map_err(|e| format!("{path}: {e}"))?;
            set(&mut msg, 1, Pv::I64(s))?;
            set(&mut msg, 2, Pv::I32(n))?;
        }
        "DoubleValue" | "FloatValue" | "Int64Value" | "UInt64Value" | "Int32Value"
        | "UInt32Value" | "BoolValue" | "StringValue" | "BytesValue" => {
            let f = desc.get_field(1).ok_or("wrapper without value")?;
            let val = parse_single(&f.kind(), v, path, depth)?;
            set(&mut msg, 1, val)?;
        }
        "Empty" => {
            if !v.is_object() {
                return Err(format!("{path}: Empty needs {{}}"));
            }
        }
        "FieldMask" => {
            let s = need_str(v)?;
            let paths = s
                .split(',')
                .filter(|p| !p.is_empty())
                .map(|p| Pv::String(snake_path(p)))
                .collect();
            set(&mut msg, 1, Pv::List(paths))?;
        }
        "Struct" => {
            let Value::Object(_) = v else {
                return Err(format!("{path}: Struct needs a JSON object"));
            };
            let f = desc.get_field(1).ok_or("Struct without fields")?;
            let Kind::Message(entry) = f.kind() else {
                return Err("Struct fields is not a map".into());
            };
            let vk = entry.map_entry_value_field().kind();
            let mut m = HashMap::new();
            for (k, x) in v.as_object().into_iter().flatten() {
                m.insert(
                    MapKey::String(k.clone()),
                    parse_single(&vk, x, &format!("{path}.{k}"), depth)?,
                );
            }
            set(&mut msg, 1, Pv::Map(m))?;
        }
        "ListValue" => {
            let Value::Array(items) = v else {
                return Err(format!("{path}: ListValue needs a JSON array"));
            };
            let f = desc.get_field(1).ok_or("ListValue without values")?;
            let list = items
                .iter()
                .enumerate()
                .map(|(i, x)| parse_single(&f.kind(), x, &format!("{path}[{i}]"), depth))
                .collect::<Result<_, _>>()?;
            set(&mut msg, 1, Pv::List(list))?;
        }
        "Value" => {
            let pool = desc.parent_pool();
            match v {
                Value::Null => set(&mut msg, 1, Pv::EnumNumber(0))?,
                Value::Number(n) => set(&mut msg, 2, Pv::F64(n.as_f64().unwrap_or(0.0)))?,
                Value::String(s) => set(&mut msg, 3, Pv::String(s.clone()))?,
                Value::Bool(b) => set(&mut msg, 4, Pv::Bool(*b))?,
                Value::Object(_) => {
                    let d = pool
                        .get_message_by_name("google.protobuf.Struct")
                        .ok_or("no Struct type")?;
                    let m = parse_message(&d, v, path, depth + 1)?;
                    set(&mut msg, 5, Pv::Message(m))?;
                }
                Value::Array(_) => {
                    let d = pool
                        .get_message_by_name("google.protobuf.ListValue")
                        .ok_or("no ListValue type")?;
                    let m = parse_message(&d, v, path, depth + 1)?;
                    set(&mut msg, 6, Pv::Message(m))?;
                }
            }
        }
        "Any" => {
            let Value::Object(obj) = v else {
                return Err(format!("{path}: Any needs a JSON object"));
            };
            let url = obj
                .get("@type")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{path}: Any needs @type"))?
                .to_string();
            let bytes = if let Some(raw) = obj.get("@value").and_then(Value::as_str) {
                base64_bytes(raw).map_err(|e| format!("{path}.@value: {e}"))?
            } else {
                let type_name = url.rsplit('/').next().unwrap_or("");
                let d = desc
                    .parent_pool()
                    .get_message_by_name(type_name)
                    .ok_or_else(|| format!("{path}: unknown type {type_name} in @type"))?;
                let inner = if is_wkt(&d) {
                    obj.get("value").cloned().unwrap_or(Value::Null)
                } else {
                    let mut rest = obj.clone();
                    rest.remove("@type");
                    Value::Object(rest)
                };
                parse_message(&d, &inner, path, depth + 1)?.encode_to_vec()
            };
            set(&mut msg, 1, Pv::String(url))?;
            set(&mut msg, 2, Pv::Bytes(bytes.into()))?;
        }
        _ => return Ok(None),
    }
    Ok(Some(msg))
}

fn camel_path(p: &str) -> String {
    p.split('.')
        .map(|seg| {
            let mut out = String::new();
            let mut up = false;
            for c in seg.chars() {
                if c == '_' {
                    up = true;
                } else if up {
                    out.extend(c.to_uppercase());
                    up = false;
                } else {
                    out.push(c);
                }
            }
            out
        })
        .collect::<Vec<_>>()
        .join(".")
}

fn snake_path(p: &str) -> String {
    let mut out = String::new();
    for c in p.chars() {
        if c.is_ascii_uppercase() {
            out.push('_');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn frac(nanos: i32) -> String {
    let n = nanos.unsigned_abs();
    if n == 0 {
        String::new()
    } else if n.is_multiple_of(1_000_000) {
        format!(".{:03}", n / 1_000_000)
    } else if n.is_multiple_of(1_000) {
        format!(".{:06}", n / 1_000)
    } else {
        format!(".{n:09}")
    }
}

/// An RFC 3339 UTC timestamp, as the JSON mapping writes it.
pub fn format_timestamp(seconds: i64, nanos: i32) -> String {
    let days = seconds.div_euclid(86_400);
    let secs = seconds.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}{}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60,
        frac(nanos)
    )
}

/// Reads an RFC 3339 timestamp (`Z` or an offset) to seconds and nanos.
pub fn parse_timestamp(s: &str) -> Result<(i64, i32), String> {
    let bad = || format!("{s:?} is not an RFC 3339 timestamp");
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't') {
        return Err(bad());
    }
    let num = |r: std::ops::Range<usize>| -> Result<i64, String> {
        s.get(r).and_then(|x| x.parse().ok()).ok_or_else(bad)
    };
    let (y, mo, d, h, mi, se) = (
        num(0..4)?,
        num(5..7)?,
        num(8..10)?,
        num(11..13)?,
        num(14..16)?,
        num(17..19)?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return Err(bad());
    }
    let mut i = 19;
    let mut nanos: i64 = 0;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let digits = &s[start..i];
        if digits.is_empty() || digits.len() > 9 {
            return Err(bad());
        }
        nanos = digits.parse::<i64>().map_err(|_| bad())? * 10i64.pow(9 - digits.len() as u32);
    }
    let offset = match &s[i..] {
        "Z" | "z" => 0,
        o if o.len() == 6 && (o.starts_with('+') || o.starts_with('-')) && &o[3..4] == ":" => {
            let oh: i64 = o[1..3].parse().map_err(|_| bad())?;
            let om: i64 = o[4..6].parse().map_err(|_| bad())?;
            let sign = if o.starts_with('-') { -1 } else { 1 };
            sign * (oh * 3600 + om * 60)
        }
        _ => return Err(bad()),
    };
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se - offset;
    Ok((secs, nanos as i32))
}

/// A duration as the JSON mapping writes it (`1.5s`, `-0.010s`).
pub fn format_duration(seconds: i64, nanos: i32) -> String {
    let neg = seconds < 0 || nanos < 0;
    format!(
        "{}{}{}s",
        if neg { "-" } else { "" },
        seconds.unsigned_abs(),
        frac(nanos)
    )
}

/// Reads a duration such as `1.5s` or `-3s`.
pub fn parse_duration(s: &str) -> Result<(i64, i32), String> {
    let bad = || format!("{s:?} is not a duration such as 1.5s");
    let body = s.strip_suffix('s').ok_or_else(bad)?;
    let (neg, body) = match body.strip_prefix('-') {
        Some(b) => (true, b),
        None => (false, body),
    };
    let (whole, part) = body.split_once('.').unwrap_or((body, ""));
    if whole.is_empty() || part.len() > 9 || !part.bytes().all(|c| c.is_ascii_digit()) {
        return Err(bad());
    }
    let secs: i64 = whole.parse().map_err(|_| bad())?;
    let nanos: i32 = if part.is_empty() {
        0
    } else {
        part.parse::<i32>().map_err(|_| bad())? * 10i32.pow(9 - part.len() as u32)
    };
    Ok(if neg { (-secs, -nanos) } else { (secs, nanos) })
}
