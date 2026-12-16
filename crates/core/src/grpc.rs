//! gRPC in the engine: stored `grpc` models' schemas, request fields for
//! coverage, and the decode and schema reads (nothing here sends).

use std::sync::Arc;

use oxytalon_apimodel::observe::{self, Exchange};
use oxytalon_apimodel::{Api, ApiKind, Operation, ParamLoc};
use oxytalon_grpc::{DecodeOptions, Decoded, JsonOptions, Limits, Schemas};
use oxytalon_model::Error;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Engine;
use crate::apis::MODULE;

/// Largest body [`Engine::grpc_decode_json`] takes inline (base64).
pub const MAX_DECODE_INPUT: usize = 16 << 20;

/// The schemas a stored model keeps; `None` for other kinds, or with a
/// warning when they no longer load.
pub(crate) fn schemas_of(id: i64, api: &Api) -> Option<Arc<Schemas>> {
    let g = api.grpc.as_ref()?;
    match oxytalon_grpc::model::from_model(g) {
        Ok(s) => Some(Arc::new(s)),
        Err(e) => {
            tracing::warn!(api = id, error = %e.message, "gRPC schemas not loaded");
            None
        }
    }
}

/// Adds `field:<name>` for each of the operation's field parameters a
/// gRPC request's messages set.
pub(crate) fn present_fields(
    schemas: &Schemas,
    op: &Operation,
    ex: &Exchange<'_>,
    present: &mut Vec<String>,
) {
    if !op.params.iter().any(|p| p.location == ParamLoc::Field) || ex.request_body.is_empty() {
        return;
    }
    let hs = observe::headers(ex.request_head);
    let Some(ct) = observe::header(&hs, "content-type") else {
        return;
    };
    let path = ex.target.split('?').next().unwrap_or(ex.target);
    let opts = DecodeOptions {
        schemas: Some(schemas),
        path: Some(op.path.as_str()).filter(|p| path.ends_with(p)),
        request: true,
        encoding: observe::header(&hs, "grpc-encoding"),
        ..DecodeOptions::default()
    };
    let Ok(d) = oxytalon_grpc::decode(ct, ex.request_body, &opts) else {
        return;
    };
    for m in &d.messages {
        let Some(Value::Object(map)) = &m.json else {
            continue;
        };
        for p in &op.params {
            if p.location == ParamLoc::Field && map.contains_key(&p.name) {
                let key = format!("field:{}", p.name);
                if !present.contains(&key) {
                    present.push(key);
                }
            }
        }
    }
    present.sort();
}

/// What to decode: a stored flow, or a body given inline.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GrpcDecodeReq {
    /// A stored flow: its request and response are decoded.
    pub flow: Option<i64>,
    /// `request`, `response` or `both` (the default) for a flow.
    pub side: Option<String>,
    /// A body, base64, decoded with `content_type` instead of a flow.
    pub body: Option<String>,
    pub content_type: Option<String>,
    /// The call's path (`/pkg.Service/Method`), naming the message type.
    pub path: Option<String>,
    /// Whether an inline body is a request (else a response).
    pub request: Option<bool>,
    /// `grpc-encoding` of an inline body.
    pub encoding: Option<String>,
    /// The stored `grpc` model to decode with; by default the first that
    /// knows the call's method.
    pub api: Option<i64>,
    /// The message type, overriding the method's.
    pub type_name: Option<String>,
    /// Decode without a schema (raw fields only).
    pub raw: bool,
    /// JSON with every field, default values too.
    pub emit_defaults: bool,
}

/// Which schemas, or a list of them.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GrpcSchemasReq {
    /// One stored `grpc` model: its services, methods and messages.
    pub api: Option<i64>,
    /// A message type of that model: an example of it as JSON.
    pub message: Option<String>,
}

impl Engine {
    /// The schemas of `api` (a stored `grpc` model).
    fn grpc_schemas(&self, api: i64) -> Result<Arc<Schemas>, Error> {
        let models = self.api_models();
        let m = models.list.iter().find(|m| m.id == api).ok_or_else(|| {
            Error::new(oxytalon_model::ErrorCode::NotFound, format!("no API {api}"))
        })?;
        if m.api.kind != ApiKind::Grpc {
            return Err(Error::invalid(format!(
                "API {api} is a {} model, not gRPC",
                m.api.kind.as_str()
            )));
        }
        m.grpc
            .clone()
            .ok_or_else(|| Error::invalid(format!("API {api} keeps no usable gRPC schemas")))
    }

    /// The schemas to decode a call to `path` with: `api`'s, else the
    /// first stored model that knows the method.
    fn grpc_schemas_for(
        &self,
        api: Option<i64>,
        path: Option<&str>,
    ) -> Result<Option<(i64, Arc<Schemas>)>, Error> {
        if let Some(id) = api {
            return Ok(Some((id, self.grpc_schemas(id)?)));
        }
        let Some(path) = path else {
            return Ok(None);
        };
        let models = self.api_models();
        Ok(models.list.iter().find_map(|m| {
            let s = m.grpc.as_ref()?;
            s.method(path).map(|_| (m.id, s.clone()))
        }))
    }

    /// Decodes gRPC messages: a stored flow's request and response, or a
    /// body given inline. A read: nothing is sent or stored.
    pub fn grpc_decode_json(&self, req: &GrpcDecodeReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let json_opts = JsonOptions {
            emit_defaults: req.emit_defaults,
            ..JsonOptions::default()
        };
        if let Some(id) = req.flow {
            if req.body.is_some() {
                return Err(Error::invalid("give a flow or a body, not both"));
            }
            let side = req.side.as_deref().unwrap_or("both");
            let (want_req, want_resp) = match side {
                "both" => (true, true),
                "request" => (true, false),
                "response" => (false, true),
                other => {
                    return Err(Error::invalid(format!(
                        "side is request, response or both, not {other:?}"
                    )));
                }
            };
            let reader = self.reader();
            let flow = reader.flow(id)?;
            let path = req.path.clone().unwrap_or_else(|| flow.path.clone());
            let schemas = if req.raw {
                None
            } else {
                self.grpc_schemas_for(req.api, Some(&path))?
            };
            let one = |msg: &oxytalon_store::StoredMessage, request: bool| -> Value {
                let body = match reader.body(msg.body_hash.as_deref()) {
                    Ok(b) => b,
                    Err(e) => return json!({ "error": e.message }),
                };
                let hs = observe::headers(&msg.head);
                let ct = observe::header(&hs, "content-type")
                    .unwrap_or("")
                    .to_string();
                let trailers = oxytalon_grpc::frame::parse_trailers(&msg.trailers);
                let opts = DecodeOptions {
                    schemas: schemas.as_ref().map(|(_, s)| s.as_ref()),
                    path: Some(&path),
                    request,
                    type_name: req.type_name.as_deref(),
                    encoding: observe::header(&hs, "grpc-encoding"),
                    http_trailers: &trailers,
                    json: json_opts.clone(),
                    limits: Limits::default(),
                };
                decoded_json(oxytalon_grpc::decode(&ct, &body, &opts), msg.body_truncated)
            };
            let request = want_req.then(|| one(&flow.request, true));
            let response = match (&flow.response, want_resp) {
                (Some(r), true) => Some(one(r, false)),
                _ => None,
            };
            return Ok(json!({
                "flow": id,
                "path": path,
                "api": schemas.as_ref().map(|(a, _)| *a),
                "request": request,
                "response": response,
            }));
        }
        let Some(b64) = &req.body else {
            return Err(Error::invalid("give a flow or a body (base64)"));
        };
        use base64::Engine as _;
        let body = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|e| Error::invalid(format!("body is not base64: {e}")))?;
        if body.len() > MAX_DECODE_INPUT {
            return Err(Error::invalid(format!(
                "the body is larger than {} MiB",
                MAX_DECODE_INPUT >> 20
            )));
        }
        let ct = req.content_type.as_deref().unwrap_or("application/grpc");
        let schemas = if req.raw {
            None
        } else {
            self.grpc_schemas_for(req.api, req.path.as_deref())?
        };
        let opts = DecodeOptions {
            schemas: schemas.as_ref().map(|(_, s)| s.as_ref()),
            path: req.path.as_deref(),
            request: req.request.unwrap_or(true),
            type_name: req.type_name.as_deref(),
            encoding: req.encoding.as_deref(),
            json: json_opts,
            ..DecodeOptions::default()
        };
        let mut out = decoded_json(oxytalon_grpc::decode(ct, &body, &opts), false);
        out["api"] = json!(schemas.as_ref().map(|(a, _)| *a));
        Ok(out)
    }

    /// The stored `grpc` models (with no `api`), or one model's services,
    /// methods and message types, or an example of one message type.
    pub fn grpc_schemas_json(&self, req: &GrpcSchemasReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let Some(id) = req.api else {
            if req.message.is_some() {
                return Err(Error::invalid("name the API the message is in"));
            }
            let models = self.api_models();
            let list: Vec<Value> = models
                .list
                .iter()
                .filter(|m| m.api.kind == ApiKind::Grpc)
                .map(|m| {
                    let g = m.api.grpc.as_ref();
                    json!({
                        "id": m.id,
                        "title": m.api.title,
                        "source": g.map(|g| g.source.as_str()),
                        "files": g.map(|g| g.files.clone()).unwrap_or_default(),
                        "methods": m.api.operations.len(),
                        "servers": m.api.servers,
                        "loaded": m.grpc.is_some(),
                    })
                })
                .collect();
            return Ok(json!({ "apis": list }));
        };
        let schemas = self.grpc_schemas(id)?;
        if let Some(name) = &req.message {
            return Ok(json!({
                "api": id,
                "message": name.trim().trim_start_matches('.'),
                "example": schemas.example(name)?,
            }));
        }
        let mut out = oxytalon_grpc::model::summary(&schemas);
        out["api"] = json!(id);
        Ok(out)
    }
}

/// A decode result as JSON (an error as `{"error": ...}`).
fn decoded_json(d: Result<Decoded, Error>, truncated: bool) -> Value {
    match d {
        Ok(d) => {
            let mut v = serde_json::to_value(&d).unwrap_or_default();
            if truncated {
                v["truncated"] = json!(true);
            }
            v
        }
        Err(e) => json!({ "error": e.message }),
    }
}
