//! API import: record an OpenAPI, Swagger, GraphQL, Postman or HAR file as flows.
//!
//! Each operation becomes a stored request that was never sent (a "seed
//! flow"), tagged with the operation it came from. Seed flows are ordinary
//! flows: replay, fuzzing, active scans and access scans start from them
//! by id. HAR entries keep the response they recorded and go through the
//! passive scanner like proxied traffic.
//!
//! Importing sends nothing, so it needs no approval. Hosts outside scope
//! are reported (sending to them will be refused); their requests are kept
//! so a base URL can be chosen later.

use std::collections::BTreeMap;

use oxytalon_import::{BaseUrl, Options};
use oxytalon_model::{CapturedMessage, Error, HookEvent, HttpVersion, NewFlow, Origin};
use oxytalon_store::NewImport;
pub use oxytalon_store::{ImportDetail, ImportSkipped, ImportSummary};
use serde::Serialize;

use crate::agent_names::Standing;
use crate::{Engine, EventKind, cut};

/// An import to run.
#[derive(Debug, Clone, Default)]
pub struct ImportSpec {
    /// The file's contents.
    pub data: Vec<u8>,
    /// What to call it (usually the file name).
    pub name: String,
    /// Where the requests go, replacing the file's server.
    pub base_url: Option<String>,
    /// Keep PUT, PATCH and DELETE operations.
    pub include_unsafe: bool,
    /// Parse and report; record nothing.
    pub dry_run: bool,
    /// A Postman environment file's contents; its enabled values override
    /// the collection's own `variable` entries.
    pub env: Vec<u8>,
}

/// One request of an import.
#[derive(Debug, Clone, Serialize)]
pub struct ImportOperation {
    pub operation: String,
    pub method: String,
    pub url: String,
    /// The recorded flow; `None` on a dry run.
    pub flow_id: Option<i64>,
    /// The recorded response's status (HAR only).
    pub status: Option<u16>,
}

/// A host the import's requests go to that scope does not allow.
#[derive(Debug, Clone, Serialize)]
pub struct ImportHost {
    /// `host:port`.
    pub host: String,
    pub requests: u64,
    pub reason: String,
}

/// The result of an import.
#[derive(Debug, Clone, Serialize)]
pub struct ImportReport {
    /// The stored import; `None` on a dry run.
    pub import: Option<ImportSummary>,
    pub kind: String,
    pub title: Option<String>,
    pub operations: Vec<ImportOperation>,
    pub skipped: Vec<ImportSkipped>,
    pub out_of_scope: Vec<ImportHost>,
    /// The API model stored with the import (OpenAPI, Swagger and GraphQL, with the
    /// `api` module on); `None` on a dry run or when there is none.
    pub api: Option<oxytalon_store::ApiSummary>,
    /// Why no model was stored, or what a dry run would store.
    pub api_note: Option<String>,
    /// Parts of the description the model leaves out.
    pub api_skipped: Vec<ImportSkipped>,
}

/// Check a folder agents may import from: absolute, without `..`, and not a
/// whole disk. It is not looked up, because the agent's MCP server may run on
/// another machine than the daemon.
pub(crate) fn check_import_dir(dir: &str) -> Result<String, Error> {
    let parts = segments(dir);
    if !is_absolute(dir) || parts.contains(&"..") {
        return Err(Error::invalid(format!(
            "import folder {dir} must be an absolute path without .."
        )));
    }
    let depth = parts.len() - usize::from(parts.first().is_some_and(|p| p.ends_with(':')));
    if depth == 0 {
        return Err(Error::invalid(
            "choose a folder for imports, not a whole disk",
        ));
    }
    Ok(dir.to_string())
}

/// Whether `file` lies in `dir`, both paths of the same machine. MCP servers
/// send the real path of a file, links followed, so a link in the folder
/// cannot stand for a file elsewhere.
pub(crate) fn is_inside(dir: &str, file: &str) -> bool {
    let (dir_parts, file_parts) = (segments(dir), segments(file));
    let windows = is_windows(file);
    is_absolute(file)
        && !file_parts.contains(&"..")
        && is_windows(dir) == windows
        && file_parts.len() > dir_parts.len()
        && dir_parts.iter().zip(&file_parts).all(|(a, b)| {
            if windows {
                a.eq_ignore_ascii_case(b)
            } else {
                a == b
            }
        })
}

/// A path that starts with a drive (`C:\`, also as `\\?\C:\`) or a share.
fn is_windows(p: &str) -> bool {
    let p = p.strip_prefix(r"\\?\").unwrap_or(p);
    p.starts_with(r"\\") || matches!(p.as_bytes(), [d, b':', ..] if d.is_ascii_alphabetic())
}

fn is_absolute(p: &str) -> bool {
    p.starts_with('/') || is_windows(p)
}

/// The names in a path, by the rules of the system it is from.
fn segments(p: &str) -> Vec<&str> {
    let windows = is_windows(p);
    p.strip_prefix(r"\\?\")
        .unwrap_or(p)
        .split(|c| c == '/' || (windows && c == '\\'))
        .filter(|s| !s.is_empty() && *s != ".")
        .collect()
}

impl Engine {
    /// All imports, newest first.
    pub fn imports(&self) -> Result<Vec<ImportSummary>, Error> {
        self.store().imports()
    }

    /// An import with its requests.
    pub fn import(&self, id: i64) -> Result<ImportDetail, Error> {
        self.store().import(id)
    }

    /// Parse an API description or HAR file and, unless `dry_run`, record
    /// each request as a flow. Audited as `import.create`.
    pub async fn import_api(
        &self,
        actor: &Origin,
        spec: ImportSpec,
    ) -> Result<ImportReport, Error> {
        self.require_module("import")?;
        let name = spec.name.trim();
        let name = if name.is_empty() { "import" } else { name };
        let name: String = name.chars().take(200).collect();
        let opts = Options {
            base_url: spec
                .base_url
                .as_deref()
                .map(str::trim)
                .filter(|b| !b.is_empty())
                .map(BaseUrl::parse)
                .transpose()?,
            include_unsafe: spec.include_unsafe,
            env: if spec.env.is_empty() {
                Vec::new()
            } else {
                oxytalon_import::parse_env(&spec.env)?
            },
        };
        let dry_run = spec.dry_run;
        let sha256 = crate::jobs::sha256_hex(&spec.data);
        let parsed = tokio::task::spawn_blocking(move || oxytalon_import::parse(&spec.data, &opts))
            .await
            .map_err(|e| Error::internal(format!("import: {e}")))??;
        let kind = parsed.kind.as_str().to_string();

        // The API model, when the description gives one and the module is on.
        let mut api_note = None;
        let mut api_skipped = Vec::new();
        let mut new_api = None;
        match &parsed.model {
            None => {}
            Some(Err(why)) => api_note = Some(format!("no API model: {why}")),
            Some(Ok(_)) if !self.module_enabled(crate::apis::MODULE) => {
                api_note = Some(
                    "no API model stored: the api module is off (oxytalon modules enable api)"
                        .into(),
                );
            }
            Some(Ok(model)) => {
                api_skipped = model
                    .skipped
                    .iter()
                    .map(|s| ImportSkipped {
                        label: s.label.clone(),
                        reason: s.reason.clone(),
                    })
                    .collect();
                let seeds: BTreeMap<&str, usize> = parsed
                    .operations
                    .iter()
                    .enumerate()
                    .filter_map(|(i, op)| op.key.as_deref().map(|k| (k, i)))
                    .collect();
                let api =
                    crate::apis::new_api(&model.api, sha256.clone(), |k| seeds.get(k).copied())?;
                if dry_run {
                    api_note = Some(format!(
                        "would store an API model with {} operations",
                        api.operations.len()
                    ));
                }
                new_api = Some(api);
            }
        }

        // Scope, once per host and port.
        let mut hosts: BTreeMap<(String, u16), u64> = BTreeMap::new();
        for op in &parsed.operations {
            *hosts.entry((op.host.clone(), op.port)).or_default() += 1;
        }
        let mut out_of_scope = Vec::new();
        for ((host, port), requests) in hosts {
            // An agent's file must not make the daemon look up new names.
            if matches!(actor, Origin::Agent(_))
                && self.name_standing(&host, port)? != Standing::Known
            {
                let reason = match self.name_standing(&host, port)? {
                    Standing::Refused(why) => why,
                    _ => "not looked up: this name is new to the project; check its scope to find out (a person may have to approve)".into(),
                };
                out_of_scope.push(ImportHost {
                    host: authority(&host, port),
                    requests,
                    reason,
                });
                continue;
            }
            let reason = match self.check(&host, port, None).await {
                Ok(r) if r.any_allowed() => continue,
                Ok(r) => r.refusal().message,
                Err(e) => e.message,
            };
            out_of_scope.push(ImportHost {
                host: authority(&host, port),
                requests,
                reason,
            });
        }

        let now = oxytalon_store::now_ms();
        let flows: Vec<(NewFlow, String)> = parsed
            .operations
            .iter()
            .map(|op| {
                let (response, status, started_ms, duration_ms) = match &op.response {
                    Some(r) => (
                        Some(CapturedMessage {
                            head: r.head.clone(),
                            body: r.body.clone(),
                            body_truncated: false,
                            trailers: Vec::new(),
                        }),
                        Some(r.status),
                        r.started_ms.unwrap_or(now),
                        r.duration_ms,
                    ),
                    None => (None, None, now, None),
                };
                let flow = NewFlow {
                    origin: actor.clone(),
                    scheme: op.scheme,
                    host: op.host.clone(),
                    port: op.port,
                    ip: None,
                    http_version: if op.http2 {
                        HttpVersion::Http2
                    } else {
                        HttpVersion::Http11
                    },
                    method: op.method.clone(),
                    target: op.target.clone(),
                    request: CapturedMessage {
                        head: op.head.clone(),
                        body: op.body.clone(),
                        body_truncated: false,
                        trailers: Vec::new(),
                    },
                    response,
                    status,
                    started_ms,
                    ttfb_ms: None,
                    duration_ms,
                    tls: None,
                    error: None,
                    original_request: None,
                    original_response: None,
                    hooks: vec![HookEvent {
                        stage: "import".into(),
                        action: kind.clone(),
                        direction: "request".into(),
                        actor: Some(actor.clone()),
                        detail: Some(format!("{name}: {}", op.label)),
                    }],
                };
                (flow, op.label.clone())
            })
            .collect();

        let mut operations: Vec<ImportOperation> = parsed
            .operations
            .iter()
            .map(|op| ImportOperation {
                operation: op.label.clone(),
                method: op.method.clone(),
                url: op.url(),
                flow_id: None,
                status: op.response.as_ref().map(|r| r.status),
            })
            .collect();
        let skipped: Vec<ImportSkipped> = parsed
            .skipped
            .iter()
            .map(|s| ImportSkipped {
                label: s.label.clone(),
                reason: s.reason.clone(),
            })
            .collect();
        if spec.dry_run {
            return Ok(ImportReport {
                import: None,
                kind,
                title: parsed.title,
                operations,
                skipped,
                out_of_scope,
                api: None,
                api_note,
                api_skipped,
            });
        }
        if flows.is_empty() {
            return Err(Error::invalid(match skipped.first() {
                Some(s) => format!(
                    "nothing to import: {} left out ({}: {})",
                    skipped.len(),
                    s.label,
                    s.reason
                ),
                None => "nothing to import: the file holds no requests".into(),
            }));
        }
        let import = NewImport {
            kind: kind.clone(),
            name,
            title: parsed.title.clone(),
            skipped: skipped.clone(),
        };
        let (summary, api) =
            self.store()
                .record_import_with_api(actor, &import, &flows, new_api.as_ref())?;
        if let Some(a) = &api {
            // Traffic already captured counts for the new model's coverage.
            self.api_models_changed();
            match self.rematch_api(actor, a.id, crate::apis::REMATCH_ON_IMPORT) {
                Ok(r) if r["matched"].as_u64().unwrap_or(0) > 0 => {
                    api_note = Some(format!(
                        "matched {} stored flow(s) to the new model",
                        r["matched"]
                    ));
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(api = a.id, error = %e.message, "API rematch failed"),
            }
        }
        let detail = self.store().import(summary.id)?;
        for (op, stored) in operations.iter_mut().zip(&detail.operations) {
            op.flow_id = Some(stored.flow_id);
        }
        for ((flow, _), stored) in flows.iter().zip(&detail.operations) {
            if flow.response.is_some() {
                self.passive.submit(stored.flow_id);
            }
            self.publish(
                actor,
                EventKind::FlowRecorded {
                    id: stored.flow_id,
                    method: cut(flow.method.clone()),
                    host: cut(flow.host.clone()),
                    path: cut(oxytalon_store::path_of(&flow.target).to_string()),
                    status: flow.status,
                    origin: flow.origin.to_string(),
                },
            );
        }
        Ok(ImportReport {
            import: Some(summary),
            kind,
            title: parsed.title,
            operations,
            skipped,
            out_of_scope,
            api,
            api_note,
            api_skipped,
        })
    }
}

/// `host:port`, with brackets around an IPv6 address.
fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_files_inside_the_folder_are_free() {
        for (dir, file) in [
            ("/home/me/apis", "/home/me/apis/shop.yaml"),
            ("/home/me/apis/", "/home/me/apis/v2/shop.yaml"),
            (r"C:\Users\Me\apis", r"\\?\c:\users\me\apis\shop.yaml"),
        ] {
            assert!(is_inside(dir, file), "{file} in {dir}");
        }
        for (dir, file) in [
            ("/home/me/apis", "/home/me/apis-old/shop.yaml"),
            ("/home/me/apis", "/home/me/apis"),
            ("/home/me/apis", "/home/me/apis/../.ssh/config"),
            ("/home/me/apis", "/home/me/.env"),
            ("/home/me/apis", "home/me/apis/shop.yaml"),
            ("/home/me/apis", "/home/me/APIS/shop.yaml"),
            (r"C:\apis", r"D:\apis\shop.yaml"),
            (r"C:\apis", r"C:\apis\..\secrets.json"),
            ("/C:/apis", r"C:\apis\shop.yaml"),
        ] {
            assert!(!is_inside(dir, file), "{file} not in {dir}");
        }
        for bad in ["apis", "/", "/home/me/..", r"C:\", "."] {
            assert!(check_import_dir(bad).is_err(), "{bad}");
        }
    }
}
