//! A gRPC API as an OxyTalon API model ([`oxytalon_apimodel::Api`]).
//!
//! Each method is one operation, `POST /package.Service/Method`, whose
//! parameters are the request message's top-level fields
//! ([`ParamLoc::Field`]) and whose request and response bodies are
//! `application/grpc` with the message's JSON schema. Message types become
//! named schemas (by full name, so recursion stays finite). A method is
//! safe only when it is marked `idempotency_level = NO_SIDE_EFFECTS`. The
//! descriptor set is kept whole in [`Api::grpc`], so messages can be
//! decoded and encoded from a stored model.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use oxytalon_apimodel::{
    Api, ApiKind, GrpcModel, MODEL_VERSION, MediaSchema, OpKind, Operation, Param, ParamLoc,
    RequestBody, ResponseDef, Schema, Security, Server, Type,
};
use oxytalon_model::Error;
use prost_reflect::{Cardinality, FieldDescriptor, Kind, MessageDescriptor};
use serde::Serialize;
use serde_json::{Value, json};

use crate::schema::Schemas;

/// Media type of the bodies in the model.
pub const MEDIA: &str = "application/grpc";

/// Something the model leaves out, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub label: String,
    pub reason: String,
}

/// The model of a set of schemas.
#[derive(Debug, Clone)]
pub struct Converted {
    pub api: Api,
    pub skipped: Vec<Skipped>,
}

/// Builds the model of `schemas`: one operation per method of every
/// service. `source` says where the schemas came from (`proto`,
/// `descriptor_set`, `reflection`); `files` are the files given (the
/// standard imports are left out of the list).
pub fn to_api(
    schemas: &Schemas,
    title: &str,
    servers: Vec<Server>,
    source: &str,
    files: Vec<String>,
) -> Result<Converted, Error> {
    let services = schemas.services();
    if services.is_empty() {
        return Err(Error::invalid("the schemas define no service"));
    }
    let mut ops = Vec::new();
    let mut skipped = Vec::new();
    let mut named: BTreeSet<String> = BTreeSet::new();
    for s in &services {
        for m in &s.methods {
            if ops.len() >= oxytalon_apimodel::MAX_OPERATIONS {
                skipped.push(Skipped {
                    label: m.path.clone(),
                    reason: format!("more than {} methods", oxytalon_apimodel::MAX_OPERATIONS),
                });
                continue;
            }
            let Some(input) = schemas.pool().get_message_by_name(&m.input) else {
                continue;
            };
            let params = input
                .fields()
                .map(|f| Param {
                    name: f.json_name().to_string(),
                    location: ParamLoc::Field,
                    required: f.cardinality() == Cardinality::Required,
                    deprecated: f
                        .field_descriptor_proto()
                        .options
                        .as_ref()
                        .and_then(|o| o.deprecated)
                        .unwrap_or(false),
                    schema: field_schema(&f, &mut named),
                })
                .take(oxytalon_apimodel::MAX_PARAMS)
                .collect();
            named.insert(m.input.clone());
            named.insert(m.output.clone());
            let mut tags = vec![s.name.clone()];
            if m.client_streaming || m.server_streaming {
                tags.push(
                    match (m.client_streaming, m.server_streaming) {
                        (true, true) => "bidi-streaming",
                        (true, false) => "client-streaming",
                        _ => "server-streaming",
                    }
                    .to_string(),
                );
            }
            ops.push(Operation {
                key: format!("POST {}", m.path),
                kind: OpKind::Http,
                method: "POST".into(),
                path: m.path.clone(),
                operation_id: Some(format!("{}.{}", s.name, m.name)),
                summary: None,
                tags,
                safe: m.safe,
                deprecated: m.deprecated,
                params,
                body: Some(RequestBody {
                    required: true,
                    content: vec![MediaSchema {
                        media_type: MEDIA.into(),
                        schema: Schema::named(m.input.clone()),
                    }],
                }),
                responses: vec![ResponseDef {
                    status: "200".into(),
                    content: vec![MediaSchema {
                        media_type: MEDIA.into(),
                        schema: Schema::named(m.output.clone()),
                    }],
                }],
                security: Security::Unspecified,
                roles: Vec::new(),
            });
        }
    }
    // Named schemas for every message reachable from a method, followed
    // through fields (each one once).
    let mut schemas_out = BTreeMap::new();
    let mut queue: Vec<String> = named.into_iter().collect();
    while let Some(name) = queue.pop() {
        if schemas_out.contains_key(&name) || schemas_out.len() >= oxytalon_apimodel::MAX_SCHEMAS {
            continue;
        }
        let Some(d) = schemas.pool().get_message_by_name(&name) else {
            continue;
        };
        let mut more = BTreeSet::new();
        schemas_out.insert(name, message_schema(&d, &mut more));
        queue.extend(more.into_iter().filter(|n| !schemas_out.contains_key(n)));
    }
    let api = Api {
        model_version: MODEL_VERSION,
        kind: ApiKind::Grpc,
        title: title.to_string(),
        version: None,
        servers,
        operations: ops,
        schemas: schemas_out,
        security_schemes: BTreeMap::new(),
        graphql: None,
        grpc: Some(grpc_model(schemas, source, files)),
    };
    api.check()?;
    Ok(Converted { api, skipped })
}

/// The descriptor set of `schemas` as a stored model keeps it.
pub fn grpc_model(schemas: &Schemas, source: &str, files: Vec<String>) -> GrpcModel {
    GrpcModel {
        descriptor_set: base64::engine::general_purpose::STANDARD.encode(schemas.descriptor_set()),
        files,
        source: source.to_string(),
    }
}

/// The schemas a stored model keeps.
pub fn from_model(model: &GrpcModel) -> Result<Schemas, Error> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(model.descriptor_set.trim())
        .map_err(|e| Error::invalid(format!("stored descriptor set: {e}")))?;
    Schemas::from_descriptor_set(&bytes)
}

/// The JSON schema of a message type: an object whose properties are its
/// fields by JSON name.
fn message_schema(d: &MessageDescriptor, named: &mut BTreeSet<String>) -> Schema {
    if let Some(s) = well_known(d.full_name()) {
        return s;
    }
    let mut out = Schema::of(Type::Object);
    for f in d.fields() {
        if f.cardinality() == Cardinality::Required {
            out.required.push(f.json_name().to_string());
        }
        out.properties
            .insert(f.json_name().to_string(), field_schema(&f, named));
    }
    out
}

fn field_schema(f: &FieldDescriptor, named: &mut BTreeSet<String>) -> Schema {
    if f.is_map() {
        let Kind::Message(entry) = f.kind() else {
            return Schema::of(Type::Object);
        };
        let value = entry.map_entry_value_field();
        let mut s = Schema::of(Type::Object);
        s.additional = Some(Box::new(single(&value, named)));
        return s;
    }
    if f.is_list() {
        let mut s = Schema::of(Type::Array);
        s.items = Some(Box::new(single(f, named)));
        return s;
    }
    single(f, named)
}

/// One value of a field (an element, for lists).
fn single(f: &FieldDescriptor, named: &mut BTreeSet<String>) -> Schema {
    match f.kind() {
        Kind::Double | Kind::Float => Schema::of(Type::Number),
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => int("int32"),
        Kind::Uint32 | Kind::Fixed32 => int("uint32"),
        // 64-bit integers are JSON strings in the proto3 mapping (numbers
        // are accepted too).
        Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 | Kind::Uint64 | Kind::Fixed64 => Schema {
            types: vec![Type::String, Type::Integer],
            format: Some(
                if matches!(f.kind(), Kind::Uint64 | Kind::Fixed64) {
                    "uint64"
                } else {
                    "int64"
                }
                .into(),
            ),
            ..Schema::default()
        },
        Kind::Bool => Schema::of(Type::Boolean),
        Kind::String => Schema::of(Type::String),
        Kind::Bytes => Schema {
            types: vec![Type::String],
            format: Some("byte".into()),
            ..Schema::default()
        },
        Kind::Enum(e) => Schema {
            types: vec![Type::String, Type::Integer],
            enumeration: e
                .values()
                .map(|v| Value::String(v.name().to_string()))
                .collect(),
            ..Schema::default()
        },
        Kind::Message(m) => match well_known(m.full_name()) {
            Some(s) => s,
            None => {
                named.insert(m.full_name().to_string());
                Schema::named(m.full_name())
            }
        },
    }
}

fn int(format: &str) -> Schema {
    Schema {
        types: vec![Type::Integer],
        format: Some(format.into()),
        ..Schema::default()
    }
}

/// The JSON shape of the well-known types, which the proto3 mapping does
/// not write as objects of their fields.
fn well_known(name: &str) -> Option<Schema> {
    let s = |types: Vec<Type>, format: Option<&str>| Schema {
        types,
        format: format.map(str::to_string),
        ..Schema::default()
    };
    Some(match name {
        "google.protobuf.Timestamp" => s(vec![Type::String], Some("date-time")),
        "google.protobuf.Duration" | "google.protobuf.FieldMask" => s(vec![Type::String], None),
        "google.protobuf.StringValue" => nullable(s(vec![Type::String], None)),
        "google.protobuf.BytesValue" => nullable(s(vec![Type::String], Some("byte"))),
        "google.protobuf.BoolValue" => nullable(s(vec![Type::Boolean], None)),
        "google.protobuf.DoubleValue" | "google.protobuf.FloatValue" => {
            nullable(s(vec![Type::Number], None))
        }
        "google.protobuf.Int32Value" | "google.protobuf.UInt32Value" => {
            nullable(s(vec![Type::Integer], None))
        }
        "google.protobuf.Int64Value" | "google.protobuf.UInt64Value" => {
            nullable(s(vec![Type::String, Type::Integer], None))
        }
        "google.protobuf.Struct" | "google.protobuf.Empty" | "google.protobuf.Any" => {
            s(vec![Type::Object], None)
        }
        "google.protobuf.ListValue" => s(vec![Type::Array], None),
        "google.protobuf.Value" => Schema::default(),
        _ => return None,
    })
}

fn nullable(mut s: Schema) -> Schema {
    s.nullable = true;
    s
}

/// A summary of the schemas for listings: services with their methods
/// and every message type.
pub fn summary(schemas: &Schemas) -> Value {
    json!({
        "services": schemas.services(),
        "messages": schemas.message_names(),
    })
}
