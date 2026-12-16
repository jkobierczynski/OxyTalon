//! The API model: one normalised description of an API that every source
//! (OpenAPI 3, Swagger 2, and later GraphQL schemas and Protocol Buffers)
//! produces and every API workbench feature reads.
//!
//! An [`Api`] holds its servers, its [`Operation`]s (method and path
//! template, parameters, request body, documented responses, security
//! requirements, whether it is safe to send), its named [`Schema`]s and its
//! security schemes. [`Router`] maps a request (method and path) to the
//! operation it calls; [`Validator`] checks a JSON value against a schema
//! and lists the properties a schema does not declare; [`example`] builds
//! example values. [`openapi::from_openapi`] reads an OpenAPI 3.x or
//! Swagger 2.0 document (already parsed from JSON or YAML); [`graphql`]
//! reads GraphQL schemas (introspection, SDL, or recovered from errors).
//!
//! Nothing here sends, stores or reads files.

pub mod authz;
pub mod graphql;
pub mod infer;
mod matcher;
pub mod observe;
pub mod openapi;
mod schema;
pub mod undocumented;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

pub use matcher::{Match, PathTemplate, Router, infer_route};
pub use schema::{Direction, Schema, Type, Validator, Violation, example};

/// The model's format version, stored with every model.
pub const MODEL_VERSION: u32 = 1;
/// Most operations one API holds.
pub const MAX_OPERATIONS: usize = 10_000;
/// Most named schemas one API holds.
pub const MAX_SCHEMAS: usize = 20_000;
/// Most parameters one operation holds.
pub const MAX_PARAMS: usize = 256;

/// Methods that do not change state, by HTTP's definition.
pub const SAFE_METHODS: &[&str] = &["GET", "HEAD", "OPTIONS", "TRACE"];

/// Where an API description came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiKind {
    Openapi,
    Swagger,
    Postman,
    Graphql,
    Grpc,
    /// Built from traffic, not from a description.
    Inferred,
}

impl ApiKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ApiKind::Openapi => "openapi",
            ApiKind::Swagger => "swagger",
            ApiKind::Postman => "postman",
            ApiKind::Graphql => "graphql",
            ApiKind::Grpc => "grpc",
            ApiKind::Inferred => "inferred",
        }
    }
}

/// An API: where it is served, what it offers and who may call it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Api {
    /// [`MODEL_VERSION`] when it was built.
    pub model_version: u32,
    pub kind: ApiKind,
    pub title: String,
    /// The API's own version string (`info.version`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Where it is served. Empty when the description names no server.
    #[serde(default)]
    pub servers: Vec<Server>,
    pub operations: Vec<Operation>,
    /// Named schemas that [`Schema::reference`] points at.
    #[serde(default)]
    pub schemas: BTreeMap<String, Schema>,
    #[serde(default)]
    pub security_schemes: BTreeMap<String, SecurityScheme>,
    /// A GraphQL API's type system, kept whole so documents can be built
    /// from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graphql: Option<graphql::Schema>,
    /// A gRPC API's compiled schemas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc: Option<GrpcModel>,
}

/// A gRPC API's schemas, kept as the `FileDescriptorSet` they compile to
/// (the gRPC crate decodes and encodes messages with it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrpcModel {
    /// A `google.protobuf.FileDescriptorSet`, base64 (standard, padded).
    pub descriptor_set: String,
    /// The files it holds, in the order given.
    #[serde(default)]
    pub files: Vec<String>,
    /// Where the schemas came from: `proto`, `descriptor_set` or
    /// `reflection`.
    #[serde(default)]
    pub source: String,
}

/// One place an API is served.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    /// `http` or `https`; empty when the description gives only a path.
    #[serde(default)]
    pub scheme: String,
    /// Lower case; empty when the description gives only a path.
    #[serde(default)]
    pub host: String,
    /// 0 when the description gives no host.
    #[serde(default)]
    pub port: u16,
    /// Without a trailing `/`; empty for the root.
    #[serde(default)]
    pub base_path: String,
}

/// What kind of call an operation is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OpKind {
    /// An HTTP method on a path template (REST, and gRPC methods, whose
    /// path is `/package.Service/Method`).
    Http,
    /// A GraphQL root field, sent to `path` with `method`.
    Graphql {
        /// `query`, `mutation` or `subscription`.
        operation_type: String,
        field: String,
    },
}

/// One operation of an API.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Operation {
    /// Stable and unique within the API: `GET /pets/{petId}`,
    /// `mutation deleteUser`, `POST /pkg.Svc/Method`.
    pub key: String,
    pub kind: OpKind,
    /// Upper case.
    pub method: String,
    /// The path template below the server's base path (`/pets/{petId}`).
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Sending it does not change state (a safe HTTP method, a GraphQL
    /// query, a gRPC method marked free of side effects).
    pub safe: bool,
    #[serde(default)]
    pub deprecated: bool,
    #[serde(default)]
    pub params: Vec<Param>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<RequestBody>,
    #[serde(default)]
    pub responses: Vec<ResponseDef>,
    pub security: Security,
    /// Roles the description says may call it (`x-roles`), for the
    /// authorization matrix's expected policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
}

/// Where a parameter goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamLoc {
    Path,
    Query,
    Header,
    Cookie,
    /// A GraphQL argument of the operation's root field.
    Argument,
    /// A top-level field of a gRPC method's request message.
    Field,
}

impl ParamLoc {
    pub fn as_str(self) -> &'static str {
        match self {
            ParamLoc::Path => "path",
            ParamLoc::Query => "query",
            ParamLoc::Header => "header",
            ParamLoc::Cookie => "cookie",
            ParamLoc::Argument => "argument",
            ParamLoc::Field => "field",
        }
    }
}

/// A path, query, header or cookie parameter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    pub location: ParamLoc,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub deprecated: bool,
    #[serde(default)]
    pub schema: Schema,
}

/// A request body, per media type.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestBody {
    #[serde(default)]
    pub required: bool,
    /// Media type (`application/json`) and its schema.
    pub content: Vec<MediaSchema>,
}

/// A media type and the schema of a body of that type.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaSchema {
    pub media_type: String,
    #[serde(default)]
    pub schema: Schema,
}

/// A documented response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseDef {
    /// `200`, `4XX` or `default`.
    pub status: String,
    #[serde(default)]
    pub content: Vec<MediaSchema>,
}

impl ResponseDef {
    /// Whether this definition covers `status`; `default` covers every
    /// status.
    pub fn covers(&self, status: u16) -> bool {
        let s = self.status.to_ascii_uppercase();
        if s == "DEFAULT" {
            return true;
        }
        if let Ok(n) = s.parse::<u16>() {
            return n == status;
        }
        let b = s.as_bytes();
        b.len() == 3 && &b[1..] == b"XX" && b[0] == b'0' + (status / 100) as u8
    }
}

/// Who may call an operation, as its description says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Security {
    /// Neither the operation nor the API says.
    Unspecified,
    /// Explicitly callable without credentials (`security: []`, or an
    /// empty alternative).
    Public,
    /// Credentials are required: any one alternative, each a set of
    /// schemes used together.
    Required { alternatives: Vec<Vec<SchemeUse>> },
}

impl Security {
    /// Whether the description says credentials are needed.
    pub fn requires_auth(&self) -> bool {
        matches!(self, Security::Required { .. })
    }
}

/// A security scheme named by a requirement, with its scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemeUse {
    pub scheme: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
}

/// A security scheme: how credentials are presented.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SecurityScheme {
    /// A key in a header, query parameter or cookie.
    ApiKey {
        location: ParamLoc,
        name: String,
    },
    /// HTTP authentication: `basic`, `bearer`, `digest`, ...
    Http {
        scheme: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bearer_format: Option<String>,
    },
    /// OAuth 2: the flows offered, each with its URLs and scopes.
    Oauth2 {
        flows: Vec<OauthFlow>,
    },
    OpenIdConnect {
        url: String,
    },
    MutualTls,
    /// A type OxyTalon does not know.
    Other {
        name: String,
    },
}

/// One OAuth 2 flow of a scheme.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OauthFlow {
    /// `client_credentials`, `authorization_code`, `password`, `implicit`.
    pub flow: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
}

impl Api {
    /// Check the limits and that operation keys are unique and every
    /// schema reference names a schema.
    pub fn check(&self) -> Result<(), Error> {
        if self.operations.len() > MAX_OPERATIONS {
            return Err(Error::invalid(format!(
                "an API holds at most {MAX_OPERATIONS} operations"
            )));
        }
        if self.schemas.len() > MAX_SCHEMAS {
            return Err(Error::invalid(format!(
                "an API holds at most {MAX_SCHEMAS} named schemas"
            )));
        }
        let mut keys = BTreeSet::new();
        for op in &self.operations {
            if !keys.insert(op.key.as_str()) {
                return Err(Error::invalid(format!(
                    "two operations have the key {:?}",
                    op.key
                )));
            }
            if op.params.len() > MAX_PARAMS {
                return Err(Error::invalid(format!(
                    "{}: at most {MAX_PARAMS} parameters",
                    op.key
                )));
            }
            PathTemplate::parse(&op.path)
                .map_err(|e| Error::invalid(format!("{}: {}", op.key, e.message)))?;
        }
        let mut missing = BTreeSet::new();
        let mut note = |s: &Schema| {
            s.each_reference(&mut |r| {
                if !self.schemas.contains_key(r) {
                    missing.insert(r.to_string());
                }
            })
        };
        for op in &self.operations {
            op.params.iter().for_each(|p| note(&p.schema));
            if let Some(b) = &op.body {
                b.content.iter().for_each(|m| note(&m.schema));
            }
            for r in &op.responses {
                r.content.iter().for_each(|m| note(&m.schema));
            }
        }
        self.schemas.values().for_each(&mut note);
        if let Some(name) = missing.into_iter().next() {
            return Err(Error::invalid(format!(
                "a schema refers to {name:?}, which is not defined"
            )));
        }
        Ok(())
    }

    /// The operation with this key.
    pub fn operation(&self, key: &str) -> Option<&Operation> {
        self.operations.iter().find(|o| o.key == key)
    }

    /// Whether the API is served at `host` and `port` (lower case host).
    /// An API without server hosts is taken to be served anywhere: the
    /// caller decides which hosts it is matched against.
    pub fn serves(&self, host: &str, port: u16) -> bool {
        let named: Vec<&Server> = self.servers.iter().filter(|s| !s.host.is_empty()).collect();
        named.is_empty()
            || named
                .iter()
                .any(|s| s.host.eq_ignore_ascii_case(host) && (s.port == 0 || s.port == port))
    }

    /// A router over this API's HTTP operations.
    pub fn router(&self) -> Router {
        Router::new(self)
    }
}

impl Operation {
    /// The parameters at one location.
    pub fn params_at(&self, loc: ParamLoc) -> impl Iterator<Item = &Param> {
        self.params.iter().filter(move |p| p.location == loc)
    }

    /// Whether a response definition covers `status`.
    pub fn documents_status(&self, status: u16) -> bool {
        self.responses.iter().any(|r| r.covers(status))
    }

    /// The schema of the response with this status and media type: the
    /// most specific status that covers it, then the media type (its
    /// parameters ignored; `*/*`, `application/*` and a lone entry
    /// accepted).
    pub fn response_schema(&self, status: u16, media_type: &str) -> Option<&Schema> {
        let exact = status.to_string();
        let class = format!("{}XX", status / 100);
        let def = self
            .responses
            .iter()
            .find(|r| r.status == exact)
            .or_else(|| {
                self.responses
                    .iter()
                    .find(|r| r.status.eq_ignore_ascii_case(&class))
            })
            .or_else(|| {
                self.responses
                    .iter()
                    .find(|r| r.status.eq_ignore_ascii_case("default"))
            })?;
        media_match(&def.content, media_type).map(|m| &m.schema)
    }

    /// The request body schema for a media type.
    pub fn body_schema(&self, media_type: &str) -> Option<&Schema> {
        self.body
            .as_ref()
            .and_then(|b| media_match(&b.content, media_type))
            .map(|m| &m.schema)
    }
}

/// The entry of `content` for `media_type`.
fn media_match<'a>(content: &'a [MediaSchema], media_type: &str) -> Option<&'a MediaSchema> {
    let want = media_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let base = |m: &str| {
        m.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    };
    content
        .iter()
        .find(|m| base(&m.media_type) == want)
        .or_else(|| {
            // `application/vnd.x+json` against `application/json`.
            let suffix = want.rsplit_once('+').map(|(_, s)| s.to_string());
            content.iter().find(|m| {
                let b = base(&m.media_type);
                suffix
                    .as_deref()
                    .is_some_and(|s| b.ends_with(&format!("/{s}")))
            })
        })
        .or_else(|| {
            let major = want.split('/').next().unwrap_or("");
            content.iter().find(|m| {
                let b = base(&m.media_type);
                b == "*/*" || b == format!("{major}/*")
            })
        })
        .or_else(|| (content.len() == 1).then(|| &content[0]))
}

/// Whether an HTTP method is safe.
pub fn is_safe_method(method: &str) -> bool {
    SAFE_METHODS.iter().any(|m| m.eq_ignore_ascii_case(method))
}
