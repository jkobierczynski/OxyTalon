//! Known vulnerabilities: the libraries and server software captured
//! traffic shows and the published advisories for their versions. All
//! read-only: nothing is sent, stored or audited. Every reply says that a
//! vulnerable version is not a confirmed vulnerability.

use oxytalon_api::pb;
use serde_json::{Map, Value, json};

use super::{Args, R, Tool, obj, ro};
use crate::Ctx;

/// Advisories a reply lists per component; the rest is counted.
const LISTED: usize = 40;

pub(super) fn tools() -> Vec<Tool> {
    vec![
        ro(
            "components_list",
            "List components and known vulnerabilities",
            "The libraries, frameworks and server software seen in proxied and crawled traffic, by host: name, version, package URL and CPE, the text that showed it, and how many published advisories list that version. A match is by version and NOT a confirmed vulnerability: do not report it as one unless a check demonstrated it on the target. Page with after = next_after.",
            obj(
                json!({
                    "host": { "type": "string" },
                    "contains": { "type": "string", "description": "Part of the name, package URL or CPE." },
                    "with_advisories": { "type": "boolean", "description": "Only components whose version has known advisories." },
                    "vulnerability": { "type": "string", "description": "Only components with this vulnerability, such as CVE-2020-11023." },
                    "after": { "type": "integer", "description": "Components after this id (paging)." },
                    "limit": { "type": "integer", "description": "Default 50." }
                }),
                &[],
            ),
        ),
        ro(
            "component_get",
            "Get one component",
            "One component by id with the advisories that list its version: CVE, title, CVSS score, CWE, the version that fixes it, and its state. State version_affected means only that the version is listed; conditions_seen that what the advisory needs besides the version was also seen on this host and port (needs says what, with the flows that showed it), which makes it worth testing first but is still NOT a confirmation; only confirmed was demonstrated on the target. conditions not_seen means a need was ruled out by what was seen. exploited is the day CISA listed it as exploited in the wild, anywhere, not here.",
            obj(json!({ "id": { "type": "integer" } }), &["id"]),
        ),
        ro(
            "vulnerability_lookup",
            "Look up a product version",
            "The published advisories for any product and version in the data OxyTalon holds, whether or not a target runs it. Works offline.",
            obj(
                json!({
                    "product": { "type": "string", "description": "A product OxyTalon knows (nginx, jQuery) or a package URL (pkg:pypi/django@3.2.0)." },
                    "version": { "type": "string", "description": "Such as 1.24.0; not needed when the package URL has it." }
                }),
                &["product"],
            ),
        ),
        ro(
            "vulnerability_feed_status",
            "Show the vulnerability data in use",
            "How old the vulnerability data is (using), and the signed feed that updates it: its location, serial, expiry, and why the last update failed, if it did. feed is null when only the data OxyTalon ships is used. Adding, updating and removing a feed is for a person: oxytalon vuln feed.",
            obj(json!({}), &[]),
        ),
    ]
}

pub(super) async fn call(ctx: &Ctx, name: &str, a: &Args<'_>) -> Option<R> {
    Some(match name {
        "components_list" => list(ctx, a).await,
        "component_get" => get(ctx, a).await,
        "vulnerability_lookup" => lookup(ctx, a).await,
        "vulnerability_feed_status" => feed(ctx).await,
        _ => return None,
    })
}

async fn feed(ctx: &Ctx) -> R {
    let mut c = ctx.client();
    let r = c.get_vuln_feed(ctx.req(body(Map::new()))).await?;
    Ok(super::json_or_text(&r.into_inner().json))
}

async fn list(ctx: &Ctx, a: &Args<'_>) -> R {
    let mut req = Map::new();
    for k in ["host", "contains", "vulnerability"] {
        if let Some(v) = a.str(k)? {
            req.insert(k.into(), json!(v));
        }
    }
    if a.bool("with_advisories")?.unwrap_or(false) {
        req.insert("with_advisories".into(), json!(true));
    }
    req.insert("after".into(), json!(a.int("after")?.unwrap_or(0)));
    let limit = a.int("limit")?.unwrap_or(50).clamp(1, 1000);
    req.insert("limit".into(), json!(limit));
    let mut c = ctx.client();
    let r = c.list_components(ctx.req(body(req))).await?.into_inner();
    let mut v = super::json_or_text(&r.json);
    for c in v["components"].as_array_mut().into_iter().flatten() {
        // Every place it was seen is in component_get.
        if let Some(urls) = c["urls"].as_array_mut() {
            urls.truncate(1);
        }
    }
    Ok(v)
}

async fn get(ctx: &Ctx, a: &Args<'_>) -> R {
    let id = a.req_int("id")?;
    let req = Map::from_iter([("id".to_owned(), json!(id))]);
    let mut c = ctx.client();
    let r = c.get_component(ctx.req(body(req))).await?.into_inner();
    let mut v = super::json_or_text(&r.json);
    brief(&mut v);
    Ok(v)
}

async fn lookup(ctx: &Ctx, a: &Args<'_>) -> R {
    let mut req = Map::from_iter([("product".to_owned(), json!(a.req_str("product")?))]);
    if let Some(v) = a.str("version")? {
        req.insert("version".into(), json!(v));
    }
    let mut c = ctx.client();
    let r = c
        .lookup_vulnerabilities(ctx.req(body(req)))
        .await?
        .into_inner();
    let mut v = super::json_or_text(&r.json);
    for r in v["results"].as_array_mut().into_iter().flatten() {
        brief(r);
    }
    Ok(v)
}

fn body(req: Map<String, Value>) -> pb::VulnJsonRequest {
    pb::VulnJsonRequest {
        json: Value::Object(req).to_string(),
    }
}

/// Keep the first [`LISTED`] advisories (known exploited first, then by
/// score), without what repeats in each.
fn brief(v: &mut Value) {
    let Some(list) = v["advisories"].as_array_mut() else {
        return;
    };
    let total = list.len();
    list.truncate(LISTED);
    for a in list.iter_mut().filter_map(Value::as_object_mut) {
        a.remove("data");
        a.remove("cvss_source");
        a.retain(|_, v| !v.is_null());
    }
    v["advisories_total"] = json!(total);
}
