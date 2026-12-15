//! `oxytalon api`: the API models OpenAPI and Swagger imports stored
//! (module `api`): list, show and remove. Scans take a model as their
//! target with `--api ID` (`active scan`, `smuggle scan`, `mine start`,
//! `templates run`). Nothing here sends.

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum ApiCmd {
    /// The stored API models, newest first, with their servers.
    List,
    /// One model: its servers, security schemes and operations (with the
    /// seed flow each import built).
    Show {
        id: i64,
        /// Only these operations (key or operation id; repeatable).
        #[arg(long)]
        operation: Vec<String>,
        /// Only operations with this tag (repeatable).
        #[arg(long)]
        tag: Vec<String>,
        /// Only operations whose path template matches this glob (`/pets/*`).
        #[arg(long)]
        path: Option<String>,
        /// Print the whole model (schemas, parameters, responses) as JSON.
        #[arg(long)]
        model: bool,
    },
    /// Delete a stored model. Its import and seed flows stay.
    Rm { id: i64 },
}

pub(crate) async fn api(cmd: ApiCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        ApiCmd::List => {
            let v = reply(c.list_apis(req(json!({}))).await)?;
            out.ok(&v, || list_text(&v));
        }
        ApiCmd::Show {
            id,
            operation,
            tag,
            path,
            model,
        } => {
            let filter = if operation.is_empty() && tag.is_empty() && path.is_none() {
                Value::Null
            } else {
                json!({
                    "operations": operation,
                    "tags": tag,
                    "path": path.unwrap_or_default(),
                })
            };
            let mut r = json!({ "id": id, "model": model });
            if !filter.is_null() {
                r["filter"] = filter;
            }
            let v = reply(c.get_api(req(r)).await)?;
            if model {
                out.ok(&v, || {
                    serde_json::to_string_pretty(&v["model"]).unwrap_or_default()
                });
            } else {
                out.ok(&v, || show_text(&v));
            }
        }
        ApiCmd::Rm { id } => {
            let v = reply(c.delete_api(req(json!({ "id": id }))).await)?;
            out.ok(&v, || {
                format!(
                    "Deleted API model {id} ({}); its import and seed flows stay.",
                    v["title"].as_str().unwrap_or("")
                )
            });
        }
    }
    Ok(())
}

fn req(v: Value) -> pb::ApiJsonRequest {
    pb::ApiJsonRequest {
        json: v.to_string(),
    }
}

fn reply(
    r: Result<tonic::Response<pb::OrganizerJsonReply>, tonic::Status>,
) -> Result<Value, Error> {
    serde_json::from_str(&r.map_err(st)?.into_inner().json)
        .map_err(|e| Error::internal(format!("bad reply: {e}")))
}

fn server_text(s: &Value) -> String {
    let host = s["host"].as_str().unwrap_or("");
    let base = s["base_path"].as_str().unwrap_or("");
    if host.is_empty() {
        return format!("(no host){base}");
    }
    let scheme = s["scheme"]
        .as_str()
        .filter(|x| !x.is_empty())
        .unwrap_or("https");
    match s["port"].as_u64() {
        Some(p) if p != 0 => format!("{scheme}://{host}:{p}{base}"),
        _ => format!("{scheme}://{host}{base}"),
    }
}

fn list_text(v: &Value) -> String {
    let list = v["apis"].as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        return "no stored API models (import an OpenAPI or Swagger description)".into();
    }
    list.iter()
        .map(|e| {
            let a = &e["api"];
            let servers: Vec<String> = e["servers"]
                .as_array()
                .into_iter()
                .flatten()
                .map(server_text)
                .collect();
            format!(
                "#{} {} {}{} ({} operations, {} with requests; import {}) {}",
                a["id"],
                a["kind"].as_str().unwrap_or(""),
                a["title"].as_str().unwrap_or(""),
                a["version"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(|s| format!(" {s}"))
                    .unwrap_or_default(),
                a["operations"],
                a["seeded"],
                a["import_id"],
                servers.join(", ")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn show_text(v: &Value) -> String {
    let a = &v["api"];
    let mut lines = vec![format!(
        "API {}: {} {} ({})",
        a["id"],
        a["title"].as_str().unwrap_or(""),
        a["version"].as_str().unwrap_or(""),
        a["kind"].as_str().unwrap_or("")
    )];
    for s in v["servers"].as_array().into_iter().flatten() {
        lines.push(format!("  server {}", server_text(s)));
    }
    let schemes: Vec<&str> = v["security_schemes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if !schemes.is_empty() {
        lines.push(format!("  security schemes: {}", schemes.join(", ")));
    }
    for o in v["operations"].as_array().into_iter().flatten() {
        let flow = o["seed_flow_id"]
            .as_i64()
            .map(|f| format!("flow {f}"))
            .unwrap_or_else(|| "no request".into());
        let mut marks = Vec::new();
        if !o["safe"].as_bool().unwrap_or(true) {
            marks.push("unsafe");
        }
        if o["deprecated"].as_bool().unwrap_or(false) {
            marks.push("deprecated");
        }
        match o["auth"].as_str() {
            Some("required") => marks.push("auth"),
            Some("public") => marks.push("public"),
            _ => {}
        }
        lines.push(format!(
            "  {}{}  [{}]{}",
            o["key"].as_str().unwrap_or(""),
            o["operation_id"]
                .as_str()
                .map(|i| format!(" ({i})"))
                .unwrap_or_default(),
            flow,
            if marks.is_empty() {
                String::new()
            } else {
                format!(" {}", marks.join(", "))
            }
        ));
    }
    lines.join("\n")
}
