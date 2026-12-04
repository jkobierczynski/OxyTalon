//! Template tools: list the project's Nuclei-format templates and start a
//! template scan.
//!
//! Agents use the project's template directories only (set by a person, and
//! `<project>/checks/`). Starting a scan is one gated call: under policy
//! `ask` a person approves the targets, filter, opt-ins, template count and
//! request estimate, and the budget counts the estimate. Status, results
//! and cancel are the job tools.

use oxytalon_api::pb;
use serde_json::{Value, json};

use super::jobs::job_json;
use super::{Args, R, Tool, ToolError, WAIT_S, merge, obj, ro, strings};
use crate::Ctx;
use crate::render::clip;

/// Templates listed per call, by default and at most.
pub const DEFAULT_TEMPLATES: u32 = 50;
pub const MAX_TEMPLATES: u32 = 500;

fn filter_props() -> Value {
    let list =
        |d: &str| json!({ "type": "array", "items": { "type": "string" }, "description": d });
    json!({
        "ids": list("Only these template ids."),
        "tags": list("Only templates with any of these tags (cve, panel, exposure, misconfig, tech...)."),
        "exclude_tags": list("Leave out templates with any of these tags."),
        "include_tags": list("Opt in to tags excluded by default: dos, intrusive, fuzz, bruteforce. These may change state or load the target; the approval shows the opt-in."),
        "severities": { "type": "array", "items": { "type": "string", "enum": ["info", "low", "medium", "high", "critical"] } },
        "authors": list("Only templates by these authors."),
    })
}

fn filter(a: &Args<'_>) -> Result<pb::TemplateFilter, ToolError> {
    Ok(pb::TemplateFilter {
        ids: strings(a, "ids")?,
        tags: strings(a, "tags")?,
        exclude_tags: strings(a, "exclude_tags")?,
        include_tags: strings(a, "include_tags")?,
        severities: strings(a, "severities")?,
        authors: strings(a, "authors")?,
    })
}

pub(super) fn tools() -> Vec<Tool> {
    vec![
        ro(
            "templates_list",
            "List templates",
            "The Nuclei-format HTTP templates a template scan would run: the project's template directories and <project>/checks/, after the filter. Templates tagged dos, intrusive, fuzz or bruteforce are left out unless opted in (include_tags). Templates outside the supported subset (other protocols, headless, code, flow, OAST, unknown DSL functions...) are skipped and counted by reason. Each row: id, name, severity, tags, requests per target, CVE/CWE.",
            obj(
                merge(
                    filter_props(),
                    json!({ "limit": { "type": "integer", "minimum": 1, "maximum": MAX_TEMPLATES, "description": "Rows (default 50)." } }),
                ),
                &[],
            ),
        ),
        Tool {
            name: "template_scan_start",
            title: "Start a template scan",
            description: "Run the project's Nuclei-format HTTP templates against base URLs and/or every origin in the site map: a job of kind template_scan. Every request goes through the scope-checked connector; a redirect off scope is refused, not followed. Matches become findings (source template; read them with findings_list). Limits default to 4 concurrent, 4 per host, 10 requests/s, at most 10000 requests. Use dry_run first: it returns the plan (template count, what was filtered and skipped, the request estimate) and sends nothing. Under policy ask a person approves the scan once; your hourly budget must cover the estimate. Follow it with job_status and job_results; job_cancel stops it.",
            input_schema: obj(
                merge(
                    filter_props(),
                    json!({
                        "urls": { "type": "array", "items": { "type": "string" }, "description": "Base URLs: https://app.test/" },
                        "from_sitemap": { "type": "boolean", "description": "Also every origin with answered flows in the site map (at most 200)." },
                        "hosts": { "type": "array", "items": { "type": "string" }, "description": "With from_sitemap: only these hosts (example.com, *.example.com)." },
                        "concurrency": { "type": "integer", "minimum": 1, "maximum": 64 },
                        "per_host": { "type": "integer", "minimum": 1, "maximum": 64 },
                        "rate_per_s": { "type": "number", "exclusiveMinimum": 0, "maximum": 1000 },
                        "max_requests": { "type": "integer", "minimum": 1, "maximum": 1000000, "description": "Hard cap, redirects included (default 10000)." },
                        "timeout_s": { "type": "number", "minimum": 0.001, "maximum": 600, "description": "Per request (default 10)." },
                        "dry_run": { "type": "boolean", "description": "Return the plan; send nothing." },
                        "wait_s": { "type": "integer", "minimum": 0, "description": WAIT_S }
                    }),
                ),
                &[],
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
        "templates_list" => templates_list(ctx, a).await,
        "template_scan_start" => template_scan_start(ctx, a).await,
        _ => return None,
    })
}

fn reasons(r: &[pb::ReasonCount], n: usize) -> Value {
    r.iter()
        .take(n)
        .map(|x| json!([clip(&x.reason, 200), x.count]))
        .collect()
}

async fn templates_list(ctx: &Ctx, a: &Args<'_>) -> R {
    let limit = a.uint("limit")?.map_or(DEFAULT_TEMPLATES, |n| {
        n.clamp(1, u64::from(MAX_TEMPLATES)) as u32
    });
    let r = ctx
        .client()
        .list_templates(ctx.req(pb::ListTemplatesRequest {
            dirs: Vec::new(),
            filter: Some(filter(a)?),
            limit,
        }))
        .await?
        .into_inner();
    let rows: Vec<Value> = r
        .templates
        .iter()
        .map(|t| {
            json!({
                "id": t.id,
                "name": clip(&t.name, 200),
                "severity": t.severity,
                "tags": t.tags,
                "requests": t.requests,
                "cve": t.cve_ids,
                "cwe": t.cwe_ids,
            })
        })
        .collect();
    Ok(json!({
        "templates": rows,
        "total": r.total,
        "loaded": r.loaded,
        "filtered": reasons(&r.filtered, 20),
        "skipped": reasons(&r.skipped, 20),
        "errors": r.errors,
        "dirs": r.dirs,
    }))
}

async fn template_scan_start(ctx: &Ctx, a: &Args<'_>) -> R {
    let timeout_ms = match a.num("timeout_s")? {
        Some(t) if t > 0.0 => (t * 1000.0).round().clamp(1.0, 600_000.0) as u32,
        Some(_) => return Err(ToolError::invalid("timeout_s must be positive")),
        None => 0,
    };
    let dry_run = a.flag("dry_run")?;
    let req = pb::StartTemplateScanRequest {
        dirs: Vec::new(),
        filter: Some(filter(a)?),
        targets: Some(pb::TemplateTargets {
            urls: strings(a, "urls")?,
            from_sitemap: a.flag("from_sitemap")?,
            hosts: strings(a, "hosts")?,
        }),
        limits: Some(pb::TemplateScanLimits {
            concurrency: a.uint("concurrency")?.unwrap_or(0) as u32,
            rate_per_s: a.num("rate_per_s")?.unwrap_or(0.0),
            per_host: a.uint("per_host")?.unwrap_or(0) as u32,
            max_requests: a.uint("max_requests")?.unwrap_or(0),
            timeout_ms,
        }),
        dry_run,
    };
    let r = ctx.client().start_template_scan(ctx.req(req)).await;
    if dry_run {
        let j = r?.into_inner();
        return Ok(json!({
            "dry_run": true,
            "plan": job_json(&j),
            "next": "nothing was sent; call template_scan_start again without dry_run to start it",
        }));
    }
    let mut v = super::jobs::started(ctx, a, r).await?;
    if let Some(id) = super::jobs::job_id_of(&v) {
        v["next"] = json!(format!(
            "follow it with job_status id={id} (wait_s to wait for the end); its summary lists the matches, findings_list source=template the findings; job_cancel id={id} stops it"
        ));
    }
    Ok(v)
}
