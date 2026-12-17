//! The access-control tools: replay flows under other identities and compare
//! the replies (broken access control), swap object ids between identities
//! (horizontal IDOR), and replay a request as a lower identity as-is and with
//! other verbs (vertical privilege checks). Thin mappings onto the gRPC API;
//! no engine logic.

use serde_json::{Value, json};

use super::{Args, R, Tool, ToolError, merge, obj};
use crate::Ctx;
use oxytalon_api::pb;

pub(super) fn tools() -> Vec<Tool> {
    let swaps_schema = json!({
        "swaps": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "profile": { "type": "string", "description": "Identity to replay under: a session profile name, or `unauthenticated` for the built-in anonymous identity." },
                    "source_flows": { "type": "array", "items": { "type": "integer" }, "minItems": 1, "description": "Flows captured with that identity; their requests are mined for object ids (path segments, query parameters, JSON id fields)." }
                },
                "required": ["profile", "source_flows"],
                "additionalProperties": false
            },
            "minItems": 1,
            "description": "One per test identity: whose ids to swap into the request."
        }
    });
    let similarity = json!({
        "similarity": { "type": "number", "minimum": 0, "maximum": 1, "description": "Body similarity at or above which two 2xx replies count as the same resource (default 0.90)." }
    });
    let expect_denied = json!({ "type": "boolean", "description": "Set when the test identities should be denied these requests (lower privilege or anonymous, per the engagement's role model): a match is then High. Unset, a match is Low with low confidence, because identities of equal privilege, or a page everyone may see, give the same reply by design." });
    vec![
        Tool {
            name: "access_run",
            title: "Replay flows under other identities",
            description: "Access-control scan: replay recorded flows under test identities and compare each reply to the baseline identity's. A reply served the same protected resource (same status, similar body) means broken access control and is recorded as an access finding. `profiles` holds session profile names, or `unauthenticated` for the built-in anonymous identity (no session; Cookie and Authorization stripped). Synchronous: every request is actually sent. Out-of-scope requests are refused and never sent.",
            input_schema: obj(
                json!({
                    "flows": { "type": "array", "items": { "type": "integer" }, "minItems": 1, "description": "Recorded flow ids to replay." },
                    "profiles": { "type": "array", "items": { "type": "string" }, "minItems": 1, "description": "Test identities to replay each flow under." },
                    "baseline_profile": { "type": "string", "description": "Establish the baseline under this profile instead of the recorded request as-is." },
                    "similarity": similarity["similarity"].clone(),
                    "expect_denied": expect_denied.clone(),
                }),
                &["flows", "profiles"],
            ),
            read_only: false,
            destructive: true,
            idempotent: false,
            open_world: true,
        },
        Tool {
            name: "access_horizontal",
            title: "Horizontal IDOR check",
            description: "Horizontal access check: replay one request as each other identity with that identity's OWN object ids in the request's id slots, and flag the replies served the same protected resource as the owner's (insecure direct object reference, recorded as an access finding). The request's id slots are discovered automatically: path segments, query parameters and JSON fields with id-shaped values. Each swap takes the ids from the identity's own captured flows. Synchronous: every request is actually sent.",
            input_schema: obj(
                merge(
                    json!({
                        "flow": { "type": "integer", "description": "The recorded flow whose request is tested." },
                    }),
                    merge(swaps_schema.clone(), similarity.clone()),
                ),
                &["flow", "swaps"],
            ),
            read_only: false,
            destructive: true,
            idempotent: false,
            open_world: true,
        },
        Tool {
            name: "access_vertical",
            title: "Vertical privilege check",
            description: "Vertical privilege check: replay a higher-privilege request as each lower identity, as-is (route) and with each other HTTP method, and flag the replies served the same protected resource (vertical privilege escalation, recorded as an access finding). The finding names the identity that received it. Synchronous: every request is actually sent.",
            input_schema: obj(
                json!({
                    "flow": { "type": "integer", "description": "The recorded flow whose request is tested." },
                    "profiles": { "type": "array", "items": { "type": "string" }, "minItems": 1, "description": "Lower-privilege identities to replay as." },
                    "methods": { "type": "array", "items": { "type": "string" }, "description": "Methods to swap to; the request's own method is skipped. Default GET, POST, PUT, PATCH, DELETE." },
                    "similarity": similarity["similarity"].clone(),
                    "expect_denied": expect_denied,
                }),
                &["flow", "profiles"],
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
        "access_run" => access_run(ctx, a).await,
        "access_horizontal" => access_horizontal(ctx, a).await,
        "access_vertical" => access_vertical(ctx, a).await,
        _ => return None,
    })
}

/// An array of flow ids.
pub(super) fn ints_of(a: &Args<'_>, k: &str) -> Result<Vec<i64>, ToolError> {
    match a.0.get(k) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(v)) => v
            .iter()
            .map(|x| {
                x.as_i64()
                    .ok_or_else(|| ToolError::invalid(format!("{k} must hold integers")))
            })
            .collect(),
        Some(_) => Err(ToolError::invalid(format!(
            "{k} must be an array of integers"
        ))),
    }
}

fn similarity(a: &Args<'_>) -> Result<f64, ToolError> {
    Ok(a.num("similarity")?.unwrap_or(0.0))
}

fn next_hint(findings: u64) -> Value {
    if findings > 0 {
        json!(format!(
            "{findings} new finding(s) recorded: read them with findings_list source=access"
        ))
    } else {
        json!("no new findings; every checked reply was enforced or differed")
    }
}

async fn access_run(ctx: &Ctx, a: &Args<'_>) -> R {
    let req = pb::RunAccessScanRequest {
        flows: ints_of(a, "flows")?,
        profiles: a.strs("profiles")?,
        baseline_profile: a.str("baseline_profile")?,
        similarity: similarity(a)?,
        expect_denied: a.bool("expect_denied")?.unwrap_or(false),
    };
    let r = ctx
        .client()
        .run_access_scan(ctx.req(req))
        .await?
        .into_inner();
    Ok(json!({
        "findings": r.findings,
        "comparisons": r.comparisons,
        "next": next_hint(r.findings),
    }))
}

async fn access_horizontal(ctx: &Ctx, a: &Args<'_>) -> R {
    let swaps =
        a.0.get("swaps")
            .and_then(Value::as_array)
            .ok_or_else(|| ToolError::invalid("swaps is required"))?;
    let mut out = Vec::new();
    for s in swaps {
        out.push(pb::IdSwap {
            profile: s
                .get("profile")
                .and_then(Value::as_str)
                .ok_or_else(|| ToolError::invalid("each swap needs a profile"))?
                .to_string(),
            source_flows: s
                .get("source_flows")
                .and_then(Value::as_array)
                .map(|f| f.iter().filter_map(Value::as_i64).collect())
                .unwrap_or_default(),
        });
    }
    if out.is_empty() {
        return Err(ToolError::invalid("swaps must hold at least one entry"));
    }
    let req = pb::RunHorizontalScanRequest {
        flow: a
            .int("flow")?
            .ok_or_else(|| ToolError::invalid("flow is required"))?,
        swaps: out,
        similarity: similarity(a)?,
    };
    let r = ctx
        .client()
        .run_horizontal_scan(ctx.req(req))
        .await?
        .into_inner();
    Ok(json!({
        "findings": r.findings,
        "comparisons": r.comparisons,
        "next": next_hint(r.findings),
    }))
}

async fn access_vertical(ctx: &Ctx, a: &Args<'_>) -> R {
    let req = pb::RunVerticalScanRequest {
        flow: a
            .int("flow")?
            .ok_or_else(|| ToolError::invalid("flow is required"))?,
        profiles: a.strs("profiles")?,
        methods: a.strs("methods")?,
        similarity: similarity(a)?,
        expect_denied: a.bool("expect_denied")?.unwrap_or(false),
    };
    let r = ctx
        .client()
        .run_vertical_scan(ctx.req(req))
        .await?
        .into_inner();
    Ok(json!({
        "findings": r.findings,
        "comparisons": r.comparisons,
        "next": next_hint(r.findings),
    }))
}
