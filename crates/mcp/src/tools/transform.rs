//! Transform tags (Hackvertor-style, docs/TRANSFORM.md): the tag catalogue
//! and an expansion preview. Both are reads: nothing is sent, stored or
//! audited. Sends expand tags with `transform` on replay_send, fuzz_start
//! and race_start.

use oxytalon_api::pb;
use serde_json::{Value, json};

use super::{Args, R, Tool, ToolError, obj, ro};
use crate::Ctx;
use crate::render::{self, MAX_PART_BYTES};

/// The `transform` flag's description on sending tools.
pub(crate) const TRANSFORM: &str = "Expand transform tags before sending, e.g. q=<@urlencode><@base64>x</@base64></@urlencode> (see transform_tags_list; preview with transform_expand). The flow keeps the request as written in its original request; Content-Length follows a changed body.";

const NAMES: [&str; 2] = ["transform_tags_list", "transform_expand"];

pub(super) fn handles(name: &str) -> bool {
    NAMES.contains(&name)
}

pub(super) fn tools() -> Vec<Tool> {
    vec![
        ro(
            "transform_tags_list",
            "List transform tags",
            "The Hackvertor-style tags OxyTalon expands in requests: name, category, form (wrap: <@tag>..</@tag>, empty: <@tag/>), arguments, a summary and an example with its output. Tags nest and run inside out: <@urlencode><@base64>x</@base64></@urlencode> base64s x, then URL-encodes that. Decoders are d_*; <@raw>..</@raw> keeps text literal; <@set(name)>..</@set>, <@get(name)/> are variables. MD5 and SHA-1 are not available.",
            obj(
                json!({
                    "category": { "type": "string", "enum": ["encode", "decode", "convert", "string", "hash", "compress", "generate", "variables"] }
                }),
                &[],
            ),
        ),
        ro(
            "transform_expand",
            "Expand transform tags",
            "Show what text with transform tags becomes, without sending it. With request=true the input is a raw HTTP request: head and body are expanded apart and Content-Length follows a changed body, exactly as replay_send, fuzz_start and race_start do with transform=true. check_only parses and checks the tags without running any. A tag error is returned as error with the byte position; nothing is expanded then.",
            obj(
                json!({
                    "input": { "type": "string", "description": "Text with tags." },
                    "encoding": { "type": "string", "enum": ["utf8", "escaped"], "description": "utf8 (default) or escaped (\\r \\n \\t \\\\ \\xNN) for binary input." },
                    "request": { "type": "boolean", "description": "Treat the input as a raw HTTP request." },
                    "check_only": { "type": "boolean" },
                    "vars": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Variables set before expansion, read with <@get(name)/>." },
                    "seed": { "type": "integer", "minimum": 0, "description": "Seed for the random tags (default: random)." },
                    "max_bytes": { "type": "integer", "minimum": 1, "maximum": MAX_PART_BYTES, "description": "Output bytes to return (default 4096)." }
                }),
                &["input"],
            ),
        ),
    ]
}

pub(super) async fn call(ctx: &Ctx, name: &str, a: &Args<'_>) -> R {
    match name {
        "transform_tags_list" => {
            let r = ctx
                .client()
                .list_transform_tags(ctx.req(pb::ListTransformTagsRequest {
                    category: a.str("category")?.unwrap_or_default(),
                }))
                .await?
                .into_inner();
            let tags: Vec<Value> = r
                .tags
                .iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "category": t.category,
                        "form": t.form,
                        "args": t.args.iter().map(|x| {
                            let mut v = json!({ "name": x.name, "required": x.required });
                            if !x.required {
                                v["default"] = json!(x.default_value);
                            }
                            v
                        }).collect::<Vec<_>>(),
                        "summary": t.summary,
                        "example": t.example,
                        "example_output": t.example_output,
                    })
                })
                .collect();
            Ok(json!({ "count": tags.len(), "tags": tags }))
        }
        "transform_expand" => expand(ctx, a).await,
        other => Err(ToolError::invalid(format!("unknown tool {other}"))),
    }
}

async fn expand(ctx: &Ctx, a: &Args<'_>) -> R {
    let text = a.req_str("input")?;
    let input = match a.str("encoding")?.as_deref() {
        None | Some("utf8") => text.into_bytes(),
        Some("escaped") => render::unescape(&text).map_err(ToolError::invalid)?,
        Some(o) => return Err(ToolError::invalid(format!("unknown encoding {o}"))),
    };
    let vars = match a.0.get("vars") {
        None | Some(Value::Null) => Default::default(),
        Some(Value::Object(m)) => m
            .iter()
            .map(|(k, v)| match v {
                Value::String(s) => Ok((k.clone(), s.clone().into_bytes())),
                _ => Err(ToolError::invalid(format!("vars.{k} must be a string"))),
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(ToolError::invalid("vars must be an object")),
    };
    let max_bytes = a.max_bytes()? as usize;
    let r = ctx
        .client()
        .expand_transform(ctx.req(pb::ExpandTransformRequest {
            input,
            request: a.flag("request")?,
            check_only: a.flag("check_only")?,
            vars,
            seed: a.uint("seed")?,
            now_ms: None,
        }))
        .await?
        .into_inner();
    if let Some(error) = r.error {
        return Ok(json!({
            "ok": false,
            "error": error,
            "position": r.error_position,
            "tag": r.error_tag,
        }));
    }
    let shown = &r.output[..r.output.len().min(max_bytes)];
    let (text, encoding, n) = render::bytes_text(shown);
    let mut v = json!({
        "ok": true,
        "tags": r.tags,
        "len": r.output.len(),
        "output": text,
        "encoding": encoding,
    });
    if n < r.output.len() {
        v["truncated"] = json!(true);
        v["shown_bytes"] = json!(n);
    }
    if !r.notes.is_empty() {
        v["notes"] = json!(r.notes);
    }
    let vars: serde_json::Map<String, Value> = r
        .vars
        .iter()
        .map(|(k, b)| (k.clone(), json!(String::from_utf8_lossy(b))))
        .collect();
    if !vars.is_empty() {
        v["vars"] = Value::Object(vars);
    }
    Ok(v)
}
