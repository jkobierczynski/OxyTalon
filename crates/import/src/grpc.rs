//! gRPC schemas: `.proto` text, or a bundle of `.proto` files or a
//! binary `FileDescriptorSet`, turned into HTTP/2 seed requests and a
//! `grpc` API model.
//!
//! A bundle is JSON a client builds from the files it read:
//!
//! ```json
//! {"grpc": {"files": [{"name": "shop/v1/shop.proto", "source": "..."}],
//!           "descriptor_set": "<base64>", "title": "Shop"}}
//! ```
//!
//! (`"source": "reflection"` marks a descriptor set a reflection job fetched.)
//!
//! with `files` or `descriptor_set`. Schemas name no server, so
//! `Options::base_url` is needed; its path, when it has one, goes before
//! each method's path (gRPC-Web behind a prefix). Every method gets one
//! request: an HTTP/2 `POST` with `content-type: application/grpc` and
//! `te: trailers`, its body the request message's example, framed. Methods
//! that change state are kept (they are `POST`s like any other; the model
//! marks only `NO_SIDE_EFFECTS` methods safe, and scans leave the rest
//! out unless asked).

use base64::Engine as _;
use oxytalon_grpc::{ProtoFile, Schemas, Wire};
use serde_json::Value;

use super::{Error, Kind, Model, Operation, Options, Parsed, Skipped, url::host_header};

/// Most `.proto` files one bundle carries.
const MAX_FILES: usize = 1000;

/// Whether `text` reads as `.proto` source: its first word (after
/// comments) is one only a `.proto` file starts with.
pub(crate) fn looks_like_proto(text: &str) -> bool {
    let mut t = text.trim_start_matches('\u{feff}').trim_start();
    loop {
        if let Some(rest) = t.strip_prefix("//") {
            t = rest
                .split_once('\n')
                .map(|(_, r)| r)
                .unwrap_or("")
                .trim_start();
        } else if let Some(rest) = t.strip_prefix("/*") {
            t = rest
                .split_once("*/")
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
    match word.as_str() {
        "syntax" | "edition" => after.starts_with('='),
        "package" | "service" | "message" => !after.is_empty() && !after.starts_with(['{', ':']),
        "import" => {
            after.starts_with('"') || after.starts_with("public") || after.starts_with("weak")
        }
        "option" => !after.starts_with(['{', ':']),
        _ => false,
    }
}

/// One `.proto` file's text.
pub(crate) fn parse_proto(text: &str, opts: &Options) -> Result<Parsed, Error> {
    let files = vec![ProtoFile {
        name: "import.proto".to_string(),
        source: text.trim_start_matches('\u{feff}').to_string(),
    }];
    let schemas = Schemas::compile(&files)?;
    from_schemas(&schemas, opts, "proto", vec!["import.proto".into()], None)
}

/// A bundle (`{"grpc": {...}}`).
pub(crate) fn parse_bundle(doc: &Value, opts: &Options) -> Result<Parsed, Error> {
    let g = &doc["grpc"];
    let title = g
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|t| t.chars().take(200).collect::<String>());
    if let Some(set) = g.get("descriptor_set").and_then(Value::as_str) {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(set.trim())
            .map_err(|e| Error::invalid(format!("descriptor_set is not base64: {e}")))?;
        let schemas = Schemas::from_descriptor_set(&bytes)?;
        let files = given_files(&schemas);
        // A reflection job stores what it fetched as a descriptor set and
        // says so.
        let source = match g.get("source").and_then(Value::as_str) {
            None | Some("descriptor_set") => "descriptor_set",
            Some("reflection") => "reflection",
            Some(other) => {
                return Err(Error::invalid(format!(
                    "unknown gRPC bundle source {other:?} (descriptor_set, reflection)"
                )));
            }
        };
        return from_schemas(&schemas, opts, source, files, title);
    }
    let Some(list) = g.get("files").and_then(Value::as_array) else {
        return Err(Error::invalid(
            "a gRPC bundle needs \"files\" ([{name, source}]) or \"descriptor_set\" (base64)",
        ));
    };
    if list.len() > MAX_FILES {
        return Err(Error::invalid(format!(
            "more than {MAX_FILES} .proto files"
        )));
    }
    let mut files = Vec::with_capacity(list.len());
    for f in list {
        let name = f.get("name").and_then(Value::as_str).unwrap_or("").trim();
        let source = f.get("source").and_then(Value::as_str);
        let (false, Some(source)) = (name.is_empty(), source) else {
            return Err(Error::invalid(
                "each file of a gRPC bundle needs \"name\" and \"source\"",
            ));
        };
        files.push(ProtoFile {
            name: name.to_string(),
            source: source.to_string(),
        });
    }
    if files.is_empty() {
        return Err(Error::invalid("the gRPC bundle has no files"));
    }
    let schemas = Schemas::compile(&files)?;
    let names = files.iter().map(|f| f.name.clone()).collect();
    from_schemas(&schemas, opts, "proto", names, title)
}

/// The files of a descriptor set, the standard ones left out.
fn given_files(schemas: &Schemas) -> Vec<String> {
    schemas
        .files()
        .into_iter()
        .filter(|f| !f.starts_with("google/protobuf/"))
        .collect()
}

/// Requests and the model from compiled schemas (also used for schemas a
/// reflection job fetched).
pub fn from_schemas(
    schemas: &Schemas,
    opts: &Options,
    source: &str,
    files: Vec<String>,
    title: Option<String>,
) -> Result<Parsed, Error> {
    let Some(base) = &opts.base_url else {
        return Err(Error::invalid(
            "gRPC schemas name no server: pass base_url with the server's URL (e.g. https://host:443)",
        ));
    };
    let title = title.unwrap_or_else(|| {
        let services: Vec<String> = schemas.services().into_iter().map(|s| s.name).collect();
        match services.as_slice() {
            [] => "gRPC API".to_string(),
            [one] => one.clone(),
            [first, rest @ ..] => format!("{first} (+{})", rest.len()),
        }
    });
    let server = oxytalon_apimodel::Server {
        scheme: base.scheme.as_str().to_string(),
        host: base.host.to_ascii_lowercase(),
        port: base.port,
        base_path: base.path.clone(),
    };
    let converted = oxytalon_grpc::model::to_api(schemas, &title, vec![server], source, files)?;
    let authority = host_header(base.scheme, &base.host, base.port);
    let mut operations = Vec::new();
    let mut skipped = Vec::new();
    for s in schemas.services() {
        for m in &s.methods {
            let label = format!("{}: POST {}", m.name, m.path);
            let example = match schemas.example(&m.input) {
                Ok(v) => v,
                Err(e) => {
                    skipped.push(Skipped {
                        label,
                        reason: e.message,
                    });
                    continue;
                }
            };
            let body = match oxytalon_grpc::encode(schemas, &m.input, Wire::Grpc, &[example], None)
            {
                Ok(b) => b,
                Err(e) => {
                    skipped.push(Skipped {
                        label,
                        reason: e.message,
                    });
                    continue;
                }
            };
            let target = crate::clean_target(&format!("{}{}", base.path, m.path));
            operations.push(Operation {
                key: Some(format!("POST {}", m.path)),
                label,
                method: "POST".to_string(),
                scheme: base.scheme,
                host: base.host.clone(),
                port: base.port,
                head: h2_head(base.scheme.as_str(), &authority, &target),
                target,
                body,
                http2: true,
                response: None,
            });
        }
    }
    Ok(Parsed {
        kind: Kind::Grpc,
        title: Some(title),
        operations,
        skipped,
        model: Some(Ok(Model {
            api: converted.api,
            skipped: converted
                .skipped
                .into_iter()
                .map(|s| Skipped {
                    label: s.label,
                    reason: s.reason,
                })
                .collect(),
        })),
    })
}

/// A gRPC call's head in the capture format of HTTP/2 heads.
fn h2_head(scheme: &str, authority: &str, path: &str) -> Vec<u8> {
    format!(
        ":method: POST\r\n:scheme: {scheme}\r\n:authority: {authority}\r\n:path: {path}\r\ncontent-type: application/grpc\r\nte: trailers\r\n\r\n"
    )
    .into_bytes()
}
