//! The API workbench's stored models (module `api`, A2 of the design in
//! `docs/design/API security workbench — design and PR plan.md`).
//!
//! An OpenAPI or Swagger import stores the API model it describes
//! (`oxytalon_apimodel::Api`) next to its seed flows, one row per
//! operation, each naming the request the import built for it. Reads list
//! and show the models; a model is a scan target ([`ApiFilter`]): its
//! operations' seed flows, safe operations only unless asked. Nothing here
//! sends. Creating a model is audited with its import (`api.create`),
//! deleting it `api.delete`.

use oxytalon_apimodel::{Api, Security};
use oxytalon_model::{Error, Origin};
use oxytalon_store::{ApiOperationRow, ApiSummary, NewApi, NewApiOperation};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Engine;

/// The module's id.
pub const MODULE: &str = "api";

/// Which operations of a stored model to take as scan targets. Empty
/// lists mean all; every given condition must hold.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiFilter {
    /// Operation keys (`GET /pets/{petId}`) or operation ids.
    pub operations: Vec<String>,
    /// Operations carrying any of these tags.
    pub tags: Vec<String>,
    /// A glob over the path template (`/pets/*`; `*` matches anything,
    /// `/` included).
    pub path: String,
    /// Also operations that change data (non-GET/HEAD/OPTIONS). Off by
    /// default, as for imports.
    pub include_unsafe: bool,
}

impl ApiFilter {
    fn keeps(&self, op: &ApiOperationRow) -> bool {
        (self.include_unsafe || op.safe)
            && (self.operations.is_empty()
                || self
                    .operations
                    .iter()
                    .any(|k| k.trim() == op.key || op.operation_id.as_deref() == Some(k.trim())))
            && (self.tags.is_empty() || self.tags.iter().any(|t| op.tags.contains(t)))
            && (self.path.is_empty() || glob(self.path.trim(), &op.template))
    }

    /// One line for job descriptions.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if !self.operations.is_empty() {
            parts.push(format!("operations {}", self.operations.join(", ")));
        }
        if !self.tags.is_empty() {
            parts.push(format!("tags {}", self.tags.join(", ")));
        }
        if !self.path.is_empty() {
            parts.push(format!("path {}", self.path));
        }
        if self.include_unsafe {
            parts.push("unsafe included".into());
        }
        parts.join("; ")
    }
}

/// `*` matches any run of characters.
fn glob(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut rest = text;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            let Some(r) = rest.strip_prefix(part) else {
                return false;
            };
            rest = r;
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else {
            match rest.find(part) {
                Some(at) => rest = &rest[at + part.len()..],
                None => return false,
            }
        }
    }
    true
}

/// The rows to store for a model; `seed` maps an operation key to the index
/// of the import request built for it.
pub(crate) fn new_api(
    api: &Api,
    sha256: String,
    seed: impl Fn(&str) -> Option<usize>,
) -> Result<NewApi, Error> {
    let model_json = serde_json::to_string(api).map_err(|e| Error::internal(e.to_string()))?;
    Ok(NewApi {
        kind: api.kind.as_str().to_string(),
        title: api.title.clone(),
        version: api.version.clone().unwrap_or_default(),
        sha256,
        model_json,
        operations: api
            .operations
            .iter()
            .map(|op| NewApiOperation {
                key: op.key.clone(),
                method: op.method.clone(),
                template: op.path.clone(),
                operation_id: op.operation_id.clone(),
                safe: op.safe,
                deprecated: op.deprecated,
                auth: match &op.security {
                    Security::Unspecified => "unspecified",
                    Security::Public => "public",
                    Security::Required { .. } => "required",
                }
                .to_string(),
                tags: op.tags.clone(),
                seed: seed(&op.key),
            })
            .collect(),
    })
}

/// `GetApi`'s request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GetApiReq {
    pub id: i64,
    /// Include the whole model (schemas, parameters, responses).
    pub model: bool,
    /// Only these operations.
    pub filter: Option<ApiFilter>,
}

impl Engine {
    /// The stored models, newest first, each with its servers.
    pub fn apis_json(&self) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let list = self.store().apis()?;
        let mut out = Vec::with_capacity(list.len());
        for s in list {
            let servers = self.api_model(s.id).map(|a| a.servers).unwrap_or_default();
            out.push(json!({ "api": s, "servers": servers }));
        }
        Ok(json!({ "apis": out }))
    }

    /// One stored model: summary, servers, security schemes and operations
    /// (filtered when asked), and the whole model when asked.
    pub fn api_json(&self, req: &GetApiReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let summary = self.store().api_summary(req.id)?;
        let api = self.api_model(req.id)?;
        let rows = self.store().api_operations(req.id)?;
        let filter = req.filter.clone().map(|mut f| {
            // A read shows unsafe operations unless the filter asks otherwise.
            f.include_unsafe = true;
            f
        });
        let ops: Vec<&ApiOperationRow> = rows
            .iter()
            .filter(|r| filter.as_ref().is_none_or(|f| f.keeps(r)))
            .collect();
        let mut out = json!({
            "api": summary,
            "servers": api.servers,
            "security_schemes": api.security_schemes.keys().collect::<Vec<_>>(),
            "operations": ops,
        });
        if req.model {
            out["model"] =
                serde_json::to_value(&api).map_err(|e| Error::internal(e.to_string()))?;
        }
        Ok(out)
    }

    /// A stored model.
    pub fn api_model(&self, id: i64) -> Result<Api, Error> {
        let text = self.store().api_model_json(id)?;
        serde_json::from_str(&text)
            .map_err(|e| Error::internal(format!("stored API {id} does not read back: {e}")))
    }

    /// Delete a stored model (audited `api.delete`); its import and seed
    /// flows stay. Agents go through `Action::ApiDelete`.
    pub fn delete_api(&self, actor: &Origin, id: i64) -> Result<ApiSummary, Error> {
        self.require_module(MODULE)?;
        self.store().delete_api(actor, id)
    }

    /// The seed flows of a model's operations the filter keeps, in the
    /// model's order: what a scan with an API target starts from.
    pub fn api_flow_ids(&self, id: i64, filter: &ApiFilter) -> Result<Vec<i64>, Error> {
        self.require_module(MODULE)?;
        let rows = self.store().api_operations(id)?;
        let kept: Vec<&ApiOperationRow> = rows.iter().filter(|r| filter.keeps(r)).collect();
        let ids: Vec<i64> = kept.iter().filter_map(|r| r.seed_flow_id).collect();
        if ids.is_empty() {
            let why = if kept.is_empty() {
                let unsafe_note = if filter.include_unsafe {
                    ""
                } else {
                    " (unsafe operations are left out unless included)"
                };
                format!("no operation of API {id} matches{unsafe_note}")
            } else {
                format!(
                    "the {} operation(s) of API {id} that match have no request (the import left them out)",
                    kept.len()
                )
            };
            return Err(Error::invalid(why));
        }
        Ok(ids)
    }

    /// The base URLs a model's servers name (`https://api.test:8443/v1/`),
    /// for scans that take origins rather than requests (templates).
    /// Servers without a host are left out.
    pub fn api_base_urls(&self, id: i64) -> Result<Vec<String>, Error> {
        self.require_module(MODULE)?;
        let api = self.api_model(id)?;
        let urls: Vec<String> = api
            .servers
            .iter()
            .filter(|s| !s.host.is_empty())
            .map(|s| {
                let scheme = if s.scheme.is_empty() {
                    "https"
                } else {
                    &s.scheme
                };
                let default = if scheme == "http" { 80 } else { 443 };
                let host = if s.host.contains(':') {
                    format!("[{}]", s.host)
                } else {
                    s.host.clone()
                };
                let port = if s.port == 0 || s.port == default {
                    String::new()
                } else {
                    format!(":{}", s.port)
                };
                format!("{scheme}://{host}{port}{}/", s.base_path)
            })
            .collect();
        if urls.is_empty() {
            return Err(Error::invalid(format!(
                "API {id} names no server with a host; import it with a base URL"
            )));
        }
        Ok(urls)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(key: &str, safe: bool, tags: &[&str]) -> ApiOperationRow {
        let (method, template) = key.split_once(' ').unwrap();
        ApiOperationRow {
            key: key.into(),
            method: method.into(),
            template: template.into(),
            operation_id: Some(format!("op{}", template.len())),
            safe,
            deprecated: false,
            auth: "unspecified".into(),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            seed_flow_id: None,
        }
    }

    #[test]
    fn globs() {
        assert!(glob("/pets/*", "/pets/{id}"));
        assert!(glob("/pets/*", "/pets/{id}/photos"));
        assert!(!glob("/pets/*", "/users/{id}"));
        assert!(glob("*/photos", "/pets/{id}/photos"));
        assert!(glob("/a/*/c*", "/a/b/c/d"));
        assert!(glob("/exact", "/exact"));
        assert!(!glob("/exact", "/exact/"));
    }

    #[test]
    fn filters_keep_safe_operations_unless_asked() {
        let get = row("GET /pets/{id}", true, &["pets"]);
        let del = row("DELETE /pets/{id}", false, &["pets"]);
        let users = row("GET /users", true, &["users"]);
        let all = ApiFilter::default();
        assert!(all.keeps(&get) && !all.keeps(&del) && all.keeps(&users));
        let unsafe_too = ApiFilter {
            include_unsafe: true,
            ..ApiFilter::default()
        };
        assert!(unsafe_too.keeps(&del));
        let tagged = ApiFilter {
            tags: vec!["users".into()],
            ..ApiFilter::default()
        };
        assert!(!tagged.keeps(&get) && tagged.keeps(&users));
        let by_key = ApiFilter {
            operations: vec!["GET /pets/{id}".into(), "op6".into()],
            ..ApiFilter::default()
        };
        assert!(by_key.keeps(&get) && by_key.keeps(&users));
        let by_path = ApiFilter {
            path: "/pets*".into(),
            ..ApiFilter::default()
        };
        assert!(by_path.keeps(&get) && !by_path.keeps(&users));
        assert_eq!(
            ApiFilter {
                tags: vec!["a".into()],
                include_unsafe: true,
                ..ApiFilter::default()
            }
            .describe(),
            "tags a; unsafe included"
        );
    }
}
