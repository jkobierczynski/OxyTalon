//! Template tools: list the project's Nuclei-format templates and start a
//! template scan.
//!
//! Agents use the project's template directories only (the setting
//! `templates.dirs` and `<project>/checks/`). `templates_dirs` reads them;
//! `templates_dirs_set` replaces or extends the list, a change under the
//! agent policy (a person approves the paths under `ask`), so an agent can
//! point scans at templates the tester has on the daemon's machine. Starting
//! a scan is one gated call: under policy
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
            "templates_dirs",
            "Show template directories",
            "Where template scans read templates on the daemon's machine: the project's directories (set with templates_dirs_set) and <project>/checks/ (used when it exists). When both are empty, templates_list and template_scan_start fail with \"no template directories\": ask the tester where their templates are (a nuclei-templates clone, for example) and set it with templates_dirs_set.",
            obj(json!({}), &[]),
        ),
        Tool {
            name: "templates_dirs_set",
            title: "Set template directories",
            description: "Set the project's template directories: absolute paths on the daemon's machine (directories or single template files), each of which must exist. By default the list replaces the current one; add: true appends to it (repeats dropped), and an empty dirs with add false clears it. Every later templates_list and template_scan_start reads every YAML file under them. A change: audited, may need a person's approval that shows the old and new paths (see wait_s). Sends nothing.",
            input_schema: obj(
                json!({
                    "dirs": { "type": "array", "items": { "type": "string" }, "maxItems": 64, "description": "Absolute paths on the daemon's machine." },
                    "add": { "type": "boolean", "description": "Append to the current list instead of replacing it." },
                    "wait_s": { "type": "integer", "minimum": 0, "description": WAIT_S }
                }),
                &["dirs"],
            ),
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
        },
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
            description: "Run the project's Nuclei-format HTTP templates against base URLs and/or every origin in the site map: a job of kind template_scan. Every request goes through the scope-checked connector; a redirect off scope is refused, not followed. Matches become findings (source template; read them with findings_list). Limits default to 4 concurrent, 4 per host, 10 requests/s, at most 10000 requests. Use dry_run first: it returns the plan (template count, what was filtered and skipped, the request estimate) and sends nothing. Under policy ask a person approves the scan once; your hourly budget must cover the estimate. Follow it with job_status and job_results; job_cancel stops it. When the summary has waf, a WAF, browser challenge or rate limit got in the way: what waf.untested lists was not really tested.",
            input_schema: obj(
                merge(
                    filter_props(),
                    json!({
                        "urls": { "type": "array", "items": { "type": "string" }, "description": "Base URLs: https://app.test/" },
                        "from_sitemap": { "type": "boolean", "description": "Also every origin with answered flows in the site map (at most 200)." },
                        "hosts": { "type": "array", "items": { "type": "string" }, "description": "With from_sitemap: only these hosts (example.com, *.example.com)." },
                        "api": { "type": "integer", "description": "Also the base URLs of a stored API model's servers (api_list)." },
                        "concurrency": { "type": "integer", "minimum": 1, "maximum": 64 },
                        "per_host": { "type": "integer", "minimum": 1, "maximum": 64 },
                        "rate_per_s": { "type": "number", "exclusiveMinimum": 0, "maximum": 1000 },
                        "max_requests": { "type": "integer", "minimum": 1, "maximum": 1000000, "description": "Hard cap, redirects included (default 10000)." },
                        "timeout_s": { "type": "number", "minimum": 0.001, "maximum": 600, "description": "Per request (default 10)." },
                        "dry_run": { "type": "boolean", "description": "Return the plan; send nothing." },
                        "verification": { "type": "string", "enum": ["off", "standard", "thorough"], "description": "How matches are verified, which sets their tier (confirmed, likely, tentative, refuted): the template runs again, then below a path that does not exist (a catch-all that matches there too is refuted). standard (default) verifies Medium and above within a fifth of max_requests; thorough every match within half; off none." },
                        "pool": { "type": "string", "description": "Draw concurrency and rate from this named resource pool (resource_pools_list), shared with every other job on it, instead of concurrency/rate_per_s. Omit to keep the scan's own budget." },
                        "session_profile": { "type": "string", "description": "Run every template request through this session profile (sessions_list): its cookie jar, injection rules and credential, and its due macros, so templates run authenticated. Omit for none." },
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
        "templates_dirs" => templates_dirs(ctx).await,
        "templates_dirs_set" => templates_dirs_set(ctx, a).await,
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

fn settings_json(s: &pb::TemplateSettings) -> Value {
    json!({
        "dirs": s.dirs,
        "project_dir": s.project_dir,
        "project_dir_exists": s.project_dir_exists,
    })
}

async fn templates_dirs(ctx: &Ctx) -> R {
    let s = ctx
        .client()
        .get_template_settings(ctx.req(pb::GetTemplateSettingsRequest {}))
        .await?
        .into_inner();
    let mut v = settings_json(&s);
    if s.dirs.is_empty() && !s.project_dir_exists {
        v["next"] = json!(
            "no template directories: ask the tester where their templates are and set them with templates_dirs_set"
        );
    }
    Ok(v)
}

async fn templates_dirs_set(ctx: &Ctx, a: &Args<'_>) -> R {
    let given = strings(a, "dirs")?;
    let dirs = if a.flag("add")? {
        let mut cur = ctx
            .client()
            .get_template_settings(ctx.req(pb::GetTemplateSettingsRequest {}))
            .await?
            .into_inner()
            .dirs;
        for d in given {
            if !cur.contains(&d) {
                cur.push(d);
            }
        }
        cur
    } else {
        given
    };
    let r = ctx
        .client()
        .set_template_settings(ctx.req(pb::SetTemplateSettingsRequest { dirs }))
        .await;
    match r {
        Ok(r) => {
            let mut v = settings_json(&r.into_inner());
            v["next"] = json!(
                "templates_list shows what loads; template_scan_start with dry_run plans a scan"
            );
            Ok(v)
        }
        Err(s) => super::pending_or(ctx, a, s, super::DEFAULT_PART_BYTES).await,
    }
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
            api: a.int("api")?,
        }),
        limits: Some(pb::TemplateScanLimits {
            concurrency: a.uint("concurrency")?.unwrap_or(0) as u32,
            rate_per_s: a.num("rate_per_s")?.unwrap_or(0.0),
            per_host: a.uint("per_host")?.unwrap_or(0) as u32,
            max_requests: a.uint("max_requests")?.unwrap_or(0),
            timeout_ms,
        }),
        dry_run,
        verification: a.str("verification")?.unwrap_or_default(),
        pool: a.str("pool")?.unwrap_or_default(),
        session_profile: a.str("session_profile")?,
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
