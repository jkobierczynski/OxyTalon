//! Stored secrets: which there are, by name. No tool gives a value, sets one
//! or forgets one; those are for people.

use oxytalon_api::pb;
use serde_json::json;

use super::{R, Tool, obj, ro};
use crate::Ctx;

pub(super) fn tools() -> Vec<Tool> {
    vec![ro(
        "secrets_list",
        "List the stored secrets by name",
        "The secrets this project stores (upstream proxy passwords, client certificate keys, session profile credentials, tokens, cookies and variables, the OAST token, extension secrets, the CA's keys): kind, owner, name, and where known when each was set, last used and expires; old_copies is there when copies of the project made before before_ms, such as backups, may give the secret away (how: stored = readable in them, traffic = it may be in their recorded requests), so a person should change it at its source; key says whether the key they are encrypted with is there. Never a value, and there is no tool that gives one. Setting and forgetting secrets is for people.",
        obj(json!({}), &[]),
    )]
}

pub(super) async fn call(ctx: &Ctx, name: &str) -> Option<R> {
    match name {
        "secrets_list" => Some(list(ctx).await),
        _ => None,
    }
}

async fn list(ctx: &Ctx) -> R {
    let r = ctx
        .client()
        .list_secrets(ctx.req(pb::SecretsJsonRequest { json: "{}".into() }))
        .await?
        .into_inner();
    Ok(super::json_or_text(&r.json))
}
