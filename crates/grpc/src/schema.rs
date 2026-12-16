//! Schemas: `.proto` files compiled at run time (with `protox`), or a binary
//! `FileDescriptorSet` (from a build or from server reflection), held as a
//! `prost-reflect` descriptor pool. They name a gRPC API's services and
//! methods and decode and encode its messages to and from JSON.

use std::collections::BTreeMap;

use oxytalon_model::{Error, ErrorCode};
use prost::Message as _;
use prost_reflect::{DescriptorPool, DynamicMessage, Kind, MessageDescriptor};
use protox::file::{ChainFileResolver, File, FileResolver, GoogleFileResolver};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::json::{self, JsonOptions};

/// Most `.proto` files one schema is compiled from.
pub const MAX_FILES: usize = 1000;
/// Most bytes of `.proto` text (all files together) or of a descriptor set.
pub const MAX_SOURCE: usize = 16 << 20;

/// One `.proto` file: the name imports use (`acme/v1/user.proto`) and its text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtoFile {
    pub name: String,
    pub source: String,
}

/// What a method promises about side effects (`idempotency_level`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Idempotency {
    Unknown,
    NoSideEffects,
    Idempotent,
}

/// One method of a service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodInfo {
    /// `/pkg.Service/Method`, the HTTP/2 `:path` of a call.
    pub path: String,
    pub service: String,
    pub name: String,
    pub input: String,
    pub output: String,
    pub client_streaming: bool,
    pub server_streaming: bool,
    pub idempotency: Idempotency,
    /// Marked `NO_SIDE_EFFECTS`: safe to send in scans by default.
    pub safe: bool,
    pub deprecated: bool,
}

/// One service and its methods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    pub file: String,
    pub methods: Vec<MethodInfo>,
}

/// A compiled set of Protocol Buffers definitions.
#[derive(Debug, Clone)]
pub struct Schemas {
    pool: DescriptorPool,
}

struct MemResolver(BTreeMap<String, String>);

impl FileResolver for MemResolver {
    fn open_file(&self, name: &str) -> Result<File, protox::Error> {
        match self.0.get(name) {
            Some(src) => File::from_source(name, src),
            None => Err(protox::Error::file_not_found(name)),
        }
    }
}

impl Schemas {
    /// Compiles `.proto` files given as text. Imports are resolved among
    /// the files given and the standard `google/protobuf/*.proto` files;
    /// nothing is read from disk.
    pub fn compile(files: &[ProtoFile]) -> Result<Schemas, Error> {
        if files.is_empty() {
            return Err(Error::invalid("no .proto files given"));
        }
        if files.len() > MAX_FILES {
            return Err(Error::invalid(format!(
                "{} .proto files, at most {MAX_FILES}",
                files.len()
            )));
        }
        let total: usize = files.iter().map(|f| f.source.len()).sum();
        if total > MAX_SOURCE {
            return Err(Error::invalid(format!(
                ".proto text is {total} bytes, at most {MAX_SOURCE}"
            )));
        }
        let mut map = BTreeMap::new();
        for f in files {
            let name = f.name.trim().trim_start_matches("./").replace('\\', "/");
            if name.is_empty() || name.starts_with('/') || name.split('/').any(|s| s == "..") {
                return Err(Error::invalid(format!(
                    "{:?} is not a relative .proto file name",
                    f.name
                )));
            }
            if map.insert(name.clone(), f.source.clone()).is_some() {
                return Err(Error::invalid(format!("{name} is given twice")));
            }
        }
        let names: Vec<String> = map.keys().cloned().collect();
        let mut chain = ChainFileResolver::new();
        chain.add(MemResolver(map));
        chain.add(GoogleFileResolver::new());
        let mut compiler = protox::Compiler::with_file_resolver(chain);
        compiler.include_imports(true);
        for n in &names {
            compiler
                .open_file(n)
                .map_err(|e| Error::invalid(format!("{n}: {e}")))?;
        }
        Ok(Schemas {
            pool: compiler.descriptor_pool(),
        })
    }

    /// Reads a binary `FileDescriptorSet` (as `protoc --descriptor_set_out`
    /// writes it, with its imports included).
    pub fn from_descriptor_set(bytes: &[u8]) -> Result<Schemas, Error> {
        if bytes.len() > MAX_SOURCE {
            return Err(Error::invalid(format!(
                "descriptor set is {} bytes, at most {MAX_SOURCE}",
                bytes.len()
            )));
        }
        let set = prost_types::FileDescriptorSet::decode(bytes)
            .map_err(|e| Error::invalid(format!("not a FileDescriptorSet: {e}")))?;
        Self::from_files(set.file)
    }

    /// Builds a pool from file descriptors (in any order: a file is added
    /// once its imports are; well-known types are added when missing), as
    /// server reflection returns them.
    pub fn from_files(files: Vec<prost_types::FileDescriptorProto>) -> Result<Schemas, Error> {
        if files.len() > MAX_FILES {
            return Err(Error::invalid(format!(
                "{} files, at most {MAX_FILES}",
                files.len()
            )));
        }
        let mut pool = DescriptorPool::new();
        let mut pending = files;
        loop {
            let before = pending.len();
            let mut rest = Vec::new();
            for f in pending {
                let ready = f
                    .dependency
                    .iter()
                    .all(|d| pool.get_file_by_name(d).is_some());
                if ready {
                    pool.add_file_descriptor_proto(f.clone()).map_err(|e| {
                        Error::invalid(format!("{}: {e}", f.name.clone().unwrap_or_default()))
                    })?;
                } else {
                    rest.push(f);
                }
            }
            if rest.is_empty() {
                break;
            }
            if rest.len() == before {
                // Missing imports: the standard ones can be supplied.
                let missing: Vec<String> = rest
                    .iter()
                    .flat_map(|f| f.dependency.clone())
                    .filter(|d| pool.get_file_by_name(d).is_none())
                    .filter(|d| !rest.iter().any(|f| f.name.as_deref() == Some(d)))
                    .collect();
                let google: Vec<&String> = missing
                    .iter()
                    .filter(|d| d.starts_with("google/protobuf/"))
                    .collect();
                if google.is_empty() {
                    return Err(Error::invalid(format!(
                        "imports not given: {}",
                        missing.join(", ")
                    )));
                }
                let resolver = GoogleFileResolver::new();
                for g in google {
                    if pool.get_file_by_name(g).is_some() {
                        continue;
                    }
                    let file = resolver
                        .open_file(g)
                        .map_err(|_| Error::invalid(format!("import {g} not given")))?;
                    add_with_deps(&mut pool, &resolver, file.file_descriptor_proto().clone())?;
                }
            }
            pending = rest;
        }
        Ok(Schemas { pool })
    }

    /// The schema as a binary `FileDescriptorSet` (what the model stores).
    pub fn descriptor_set(&self) -> Vec<u8> {
        self.pool.encode_to_vec()
    }

    pub fn pool(&self) -> &DescriptorPool {
        &self.pool
    }

    /// The file names it holds (standard imports included).
    pub fn files(&self) -> Vec<String> {
        self.pool.files().map(|f| f.name().to_string()).collect()
    }

    /// Every service with its methods, by name.
    pub fn services(&self) -> Vec<ServiceInfo> {
        let mut out: Vec<ServiceInfo> = self
            .pool
            .services()
            .map(|s| ServiceInfo {
                name: s.full_name().to_string(),
                file: s.parent_file().name().to_string(),
                methods: s.methods().map(|m| method_info(&m)).collect(),
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// The method a call's `:path` names (`/pkg.Service/Method`).
    pub fn method(&self, path: &str) -> Option<MethodInfo> {
        let p = path.split('?').next().unwrap_or(path);
        let (service, name) = p.trim_start_matches('/').rsplit_once('/')?;
        let s = self.pool.get_service_by_name(service)?;
        let m = s.methods().find(|m| m.name() == name)?;
        Some(method_info(&m))
    }

    /// Every message type's full name.
    pub fn message_names(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .pool
            .all_messages()
            .filter(|m| !m.is_map_entry())
            .map(|m| m.full_name().to_string())
            .collect();
        out.sort();
        out
    }

    fn message(&self, type_name: &str) -> Result<MessageDescriptor, Error> {
        let t = type_name.trim().trim_start_matches('.');
        self.pool.get_message_by_name(t).ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                format!("no message type {t} in the schema"),
            )
        })
    }

    /// Decodes a message of `type_name` to JSON.
    pub fn decode(
        &self,
        type_name: &str,
        bytes: &[u8],
        opts: &JsonOptions,
    ) -> Result<Value, Error> {
        let d = self.message(type_name)?;
        let m = DynamicMessage::decode(d, bytes)
            .map_err(|e| Error::invalid(format!("not a {type_name}: {e}")))?;
        Ok(json::to_json(&m, opts))
    }

    /// Encodes JSON as a message of `type_name`.
    pub fn encode(&self, type_name: &str, value: &Value) -> Result<Vec<u8>, Error> {
        let d = self.message(type_name)?;
        let m = json::from_json(&d, value).map_err(Error::invalid)?;
        Ok(m.encode_to_vec())
    }

    /// A JSON example of `type_name`: every field with a placeholder value,
    /// nested messages to three levels.
    pub fn example(&self, type_name: &str) -> Result<Value, Error> {
        let d = self.message(type_name)?;
        Ok(example(&d, 0))
    }
}

fn add_with_deps(
    pool: &mut DescriptorPool,
    resolver: &GoogleFileResolver,
    file: prost_types::FileDescriptorProto,
) -> Result<(), Error> {
    for dep in &file.dependency {
        if pool.get_file_by_name(dep).is_none() {
            let f = resolver
                .open_file(dep)
                .map_err(|_| Error::invalid(format!("import {dep} not given")))?;
            add_with_deps(pool, resolver, f.file_descriptor_proto().clone())?;
        }
    }
    let name = file.name.clone().unwrap_or_default();
    pool.add_file_descriptor_proto(file)
        .map_err(|e| Error::invalid(format!("{name}: {e}")))
}

fn method_info(m: &prost_reflect::MethodDescriptor) -> MethodInfo {
    let opts = m
        .method_descriptor_proto()
        .options
        .clone()
        .unwrap_or_default();
    let idempotency = match opts.idempotency_level.unwrap_or(0) {
        1 => Idempotency::NoSideEffects,
        2 => Idempotency::Idempotent,
        _ => Idempotency::Unknown,
    };
    MethodInfo {
        path: format!("/{}/{}", m.parent_service().full_name(), m.name()),
        service: m.parent_service().full_name().to_string(),
        name: m.name().to_string(),
        input: m.input().full_name().to_string(),
        output: m.output().full_name().to_string(),
        client_streaming: m.is_client_streaming(),
        server_streaming: m.is_server_streaming(),
        idempotency,
        safe: idempotency == Idempotency::NoSideEffects,
        deprecated: opts.deprecated.unwrap_or(false),
    }
}

fn example(d: &MessageDescriptor, depth: usize) -> Value {
    match d.full_name() {
        "google.protobuf.Timestamp" => return Value::String("1970-01-01T00:00:00Z".into()),
        "google.protobuf.Duration" => return Value::String("1s".into()),
        "google.protobuf.Struct" | "google.protobuf.Empty" => return Value::Object(Map::new()),
        "google.protobuf.Value" => return Value::Null,
        "google.protobuf.ListValue" => return Value::Array(Vec::new()),
        "google.protobuf.FieldMask" => return Value::String(String::new()),
        "google.protobuf.Any" => {
            return serde_json::json!({
                "@type": "type.googleapis.com/google.protobuf.Empty",
                "@value": ""
            });
        }
        n if n.starts_with("google.protobuf.") && n.ends_with("Value") => {
            // The wrappers: their one field's value.
            if let Some(f) = d.get_field(1) {
                return scalar_example(&f.kind());
            }
        }
        _ => {}
    }
    let mut out = Map::new();
    if depth > 3 {
        return Value::Object(out);
    }
    for f in d.fields() {
        let one = |k: &Kind| -> Value {
            match k {
                Kind::Message(m) => example(m, depth + 1),
                k => scalar_example(k),
            }
        };
        let v = if f.is_map() {
            Value::Object(Map::new())
        } else if f.is_list() {
            Value::Array(vec![one(&f.kind())])
        } else {
            one(&f.kind())
        };
        out.insert(f.json_name().to_string(), v);
    }
    Value::Object(out)
}

/// A placeholder that is not the field's default value, so it is written
/// on the wire (proto3 leaves default values out) and a scan has a value to
/// work on.
fn scalar_example(k: &Kind) -> Value {
    match k {
        Kind::Double | Kind::Float => Value::from(1.5),
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 | Kind::Uint32 | Kind::Fixed32 => {
            Value::from(1)
        }
        Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 | Kind::Uint64 | Kind::Fixed64 => {
            Value::String("1".into())
        }
        Kind::Bool => Value::Bool(true),
        Kind::String => Value::String("example".into()),
        // "example", base64.
        Kind::Bytes => Value::String("ZXhhbXBsZQ==".into()),
        Kind::Enum(e) => Value::String(
            e.values()
                .find(|v| v.number() != 0)
                .unwrap_or_else(|| e.default_value())
                .name()
                .to_string(),
        ),
        Kind::Message(_) => Value::Object(Map::new()),
    }
}
