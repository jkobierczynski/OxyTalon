//! What the people of a project have open, so that an agent can leave it
//! alone. Read-only.

use oxytalon_api::pb;
use serde_json::json;

use super::{R, Tool, obj, ro};
use crate::Ctx;

pub(super) fn tools() -> Vec<Tool> {
    vec![ro(
        "people_open_list",
        "List what people have open",
        "Who has what open in the desktop app now, in a project several people work in: things such as `replay:3`, `finding:12`, `workflow:login` or a setting's key. Better not to change something a person has open; a save over a version you have not read is refused with `conflict`: read it again and make the change in the newest version.",
        obj(json!({}), &[]),
    )]
}

pub(super) async fn list(ctx: &Ctx) -> R {
    let open: Vec<_> = ctx
        .client()
        .list_open(ctx.req(pb::ListOpenRequest {}))
        .await?
        .into_inner()
        .open
        .into_iter()
        .map(|o| json!({ "person": o.person, "things": o.things, "since_ms": o.since_ms }))
        .collect();
    Ok(json!({ "open": open }))
}
