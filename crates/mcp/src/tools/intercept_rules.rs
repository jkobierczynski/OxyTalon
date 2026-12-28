//! The interception rule tools: read the tables that decide which proxied
//! requests and responses the intercept queue holds, and replace them (a
//! change: may need a person's approval). Thin mappings onto the gRPC API.

use oxytalon_api::pb;
use serde_json::{Value, json};

use super::{Args, R, Tool, ToolError, WAIT_S, obj, ro};
use crate::Ctx;

const FIELDS: [&str; 18] = [
    "domain",
    "ip",
    "protocol",
    "method",
    "url",
    "file_extension",
    "message",
    "header",
    "body",
    "cookie_name",
    "cookie_value",
    "param_name",
    "param_value",
    "has_params",
    "status",
    "content_type",
    "was_intercepted",
    "was_modified",
];

fn row_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "enabled": { "type": "boolean", "description": "Default true." },
            "join": { "type": "string", "enum": ["and", "or"], "description": "How the row joins the one before (default and; and binds tighter than or)." },
            "field": { "type": "string", "enum": FIELDS, "description": "param_name and param_value: requests only. status, content_type, was_intercepted, was_modified: responses only." },
            "negate": { "type": "boolean", "description": "Does not match." },
            "condition": { "type": "string", "description": "Case-insensitive Rust regex; empty for has_params, was_intercepted and was_modified." }
        },
        "required": ["field"]
    })
}

pub(super) fn tools() -> Vec<Tool> {
    vec![
        ro(
            "intercept_rules_list",
            "List interception rules",
            "The two tables that decide which proxied requests and responses intercept holds (when intercept is on), on_start (off, or restore the last intercept settings when the daemon starts), and the queue edit fixes update_content_length and fix_newlines (both on by default). Each row tests one field with a case-insensitive regex, optionally negated, joined with and/or (and binds tighter). A table with no enabled row holds everything. `defaults` says whether these are the built-in tables; default_rules holds those.",
            obj(json!({}), &[]),
        ),
        Tool {
            name: "intercept_rules_set",
            title: "Replace the interception rules",
            description: "Replace both tables, on_start and the edit fixes (read them with intercept_rules_list, change, send back whole). Checked first: fields valid for the table, regexes compile. Only chooses what intercept holds; never what is sent. A change: audited, may need a person's approval (see wait_s). Sends nothing.",
            input_schema: obj(
                json!({
                    "request": { "type": "array", "items": row_schema() },
                    "response": { "type": "array", "items": row_schema() },
                    "on_start": { "type": "string", "enum": ["off", "restore"] },
                    "update_content_length": { "type": "boolean", "description": "When an edited message is forwarded from the queue and its body length changed, set Content-Length to it (not for Transfer-Encoding bodies). Default on." },
                    "fix_newlines": { "type": "boolean", "description": "When an edited message is forwarded: add the empty line a head lacks, and drop CR/LF left as the whole body of a request that declares none. Default on." },
                    "wait_s": { "type": "integer", "minimum": 0, "description": WAIT_S }
                }),
                &["request", "response"],
            ),
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
        },
        Tool {
            name: "intercept_skip",
            title: "Stop intercepting a host or file type",
            description: "Leave one host or one file extension out of what intercept holds: adds \"and not\" rows to the interception rules that would hold it. Give host or file_extension. What is held already stays held. A change: audited, may need a person's approval (see wait_s). Sends nothing.",
            input_schema: obj(
                json!({
                    "host": { "type": "string", "description": "An exact host name or address; its subdomains are still held." },
                    "file_extension": { "type": "string", "description": "Such as png." },
                    "wait_s": { "type": "integer", "minimum": 0, "description": WAIT_S }
                }),
                &[],
            ),
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
        },
        Tool {
            name: "intercept_release",
            title: "Forward or drop several held messages",
            description: "Forward (unchanged) or drop several held messages at once: ids, or all=true for everything held now. `gone` lists ids no longer held. To edit one, use intercept_forward. May need a person's approval (see wait_s).",
            input_schema: obj(
                json!({
                    "action": { "type": "string", "enum": ["forward", "drop"] },
                    "ids": { "type": "array", "items": { "type": "integer" } },
                    "all": { "type": "boolean" },
                    "wait_s": { "type": "integer", "minimum": 0, "description": WAIT_S }
                }),
                &["action"],
            ),
            read_only: false,
            destructive: true,
            idempotent: false,
            open_world: true,
        },
    ]
}

pub(super) async fn call(ctx: &Ctx, name: &str, a: &Args<'_>) -> Option<R> {
    Some(match name {
        "intercept_rules_list" => list(ctx).await,
        "intercept_rules_set" => set(ctx, a).await,
        "intercept_skip" => skip(ctx, a).await,
        "intercept_release" => release(ctx, a).await,
        _ => return None,
    })
}

fn row_json(r: &pb::InterceptRule) -> Value {
    let mut v = json!({
        "enabled": r.enabled,
        "join": if r.join.is_empty() { "and" } else { &r.join },
        "field": r.field,
    });
    if r.negate {
        v["negate"] = json!(true);
    }
    if !r.condition.is_empty() {
        v["condition"] = json!(r.condition);
    }
    v
}

fn rules_json(r: &pb::InterceptRules) -> Value {
    json!({
        "request": r.request.iter().map(row_json).collect::<Vec<_>>(),
        "response": r.response.iter().map(row_json).collect::<Vec<_>>(),
        "on_start": if r.on_start.is_empty() { "off" } else { &r.on_start },
        "update_content_length": r.update_content_length.unwrap_or(true),
        "fix_newlines": r.fix_newlines.unwrap_or(true),
    })
}

fn rows_arg(a: &Args<'_>, key: &str) -> Result<Vec<pb::InterceptRule>, ToolError> {
    let Some(v) = a.0.get(key).filter(|v| !v.is_null()) else {
        return Err(ToolError::invalid(format!("{key} is required")));
    };
    let rows = v
        .as_array()
        .ok_or_else(|| ToolError::invalid(format!("{key} must be an array")))?;
    rows.iter()
        .enumerate()
        .map(|(i, r)| {
            let at = || format!("{key}[{i}]");
            let o = r
                .as_object()
                .ok_or_else(|| ToolError::invalid(format!("{} must be an object", at())))?;
            if let Some(k) = o.keys().find(|k| {
                !["enabled", "join", "field", "negate", "condition"].contains(&k.as_str())
            }) {
                return Err(ToolError::invalid(format!("{}: unknown key {k:?}", at())));
            }
            let s = |k: &str| -> Result<String, ToolError> {
                match o.get(k) {
                    None | Some(Value::Null) => Ok(String::new()),
                    Some(Value::String(s)) => Ok(s.clone()),
                    Some(_) => Err(ToolError::invalid(format!("{}.{k} must be a string", at()))),
                }
            };
            let b = |k: &str, d: bool| -> Result<bool, ToolError> {
                match o.get(k) {
                    None | Some(Value::Null) => Ok(d),
                    Some(Value::Bool(b)) => Ok(*b),
                    Some(_) => Err(ToolError::invalid(format!(
                        "{}.{k} must be a boolean",
                        at()
                    ))),
                }
            };
            let field = s("field")?;
            if field.is_empty() {
                return Err(ToolError::invalid(format!("{}.field is required", at())));
            }
            Ok(pb::InterceptRule {
                enabled: b("enabled", true)?,
                join: s("join")?,
                field,
                negate: b("negate", false)?,
                condition: s("condition")?,
            })
        })
        .collect()
}

async fn list(ctx: &Ctx) -> R {
    let r = ctx
        .client()
        .get_intercept_rules(ctx.req(pb::GetInterceptRulesRequest {}))
        .await?
        .into_inner();
    let mut v = rules_json(&r.rules.unwrap_or_default());
    v["defaults"] = json!(r.defaults);
    v["default_rules"] = rules_json(&r.default_rules.unwrap_or_default());
    Ok(v)
}

async fn set(ctx: &Ctx, a: &Args<'_>) -> R {
    let rules = pb::InterceptRules {
        request: rows_arg(a, "request")?,
        response: rows_arg(a, "response")?,
        on_start: a.str("on_start")?.unwrap_or_default(),
        update_content_length: a.bool("update_content_length")?,
        fix_newlines: a.bool("fix_newlines")?,
    };
    let r = ctx.client().set_intercept_rules(ctx.req(rules)).await;
    match r {
        Ok(r) => Ok(rules_json(&r.into_inner().rules.unwrap_or_default())),
        Err(s) => super::pending_or(ctx, a, s, super::DEFAULT_PART_BYTES).await,
    }
}

async fn skip(ctx: &Ctx, a: &Args<'_>) -> R {
    use pb::skip_intercept_request::What;
    let what = match (a.str("host")?, a.str("file_extension")?) {
        (Some(h), None) => What::Host(h),
        (None, Some(e)) => What::FileExtension(e),
        _ => return Err(ToolError::invalid("give host or file_extension")),
    };
    let req = pb::SkipInterceptRequest { what: Some(what) };
    match ctx.client().skip_intercept(ctx.req(req)).await {
        Ok(r) => Ok(rules_json(&r.into_inner().rules.unwrap_or_default())),
        Err(s) => super::pending_or(ctx, a, s, super::DEFAULT_PART_BYTES).await,
    }
}

async fn release(ctx: &Ctx, a: &Args<'_>) -> R {
    let drop = match a.str("action")?.as_deref() {
        Some("forward") => false,
        Some("drop") => true,
        _ => return Err(ToolError::invalid("action is forward or drop")),
    };
    let req = pb::ReleaseInterceptedRequest {
        ids: super::access::ints_of(a, "ids")?
            .into_iter()
            .map(|i| i as u64)
            .collect(),
        all: a.flag("all")?,
        drop,
        person: None,
    };
    match ctx.client().release_intercepted(ctx.req(req)).await {
        Ok(r) => {
            let r = r.into_inner();
            Ok(json!({
                "action": if drop { "dropped" } else { "forwarded" },
                "released": r.released,
                "gone": r.gone,
            }))
        }
        Err(s) => super::pending_or(ctx, a, s, super::DEFAULT_PART_BYTES).await,
    }
}
