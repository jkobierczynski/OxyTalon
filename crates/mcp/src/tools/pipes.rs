//! Pipes: the project's saved external tools. Read-only: agents see which
//! there are, so they can point a person to one, and never run them.

use oxytalon_api::pb;
use serde_json::json;

use super::{R, Tool, obj, ro};
use crate::Ctx;

pub(super) fn tools() -> Vec<Tool> {
    vec![ro(
        "pipes_list",
        "List the external tools",
        "The project's saved external command-line tools (like Burp's Piper): a person pipes a message or a selection through one, or names it in a workflow's `pipe` step. `allowed` says whether a person switched running them on. Agents never run them: neither directly nor through a workflow.",
        obj(json!({}), &[]),
    )]
}

pub(super) async fn call(ctx: &Ctx, name: &str) -> Option<R> {
    match name {
        "pipes_list" => Some(list(ctx).await),
        _ => None,
    }
}

async fn list(ctx: &Ctx) -> R {
    let r = ctx
        .client()
        .get_pipes(ctx.req(pb::PipesJsonRequest { json: "{}".into() }))
        .await?
        .into_inner();
    Ok(super::json_or_text(&r.json))
}
