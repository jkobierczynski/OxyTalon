//! `oxytalon proxy response-mods`: changes the proxy makes to responses on
//! their way to the client (setting `proxy.response_mods`): unhide hidden
//! fields, enable disabled ones, drop length and validation limits, strip
//! CSS, objects or JavaScript, and drop `Secure` from cookies.

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum ResponseModsCmd {
    /// Every toggle, whether it is on, and its filter.
    List,
    /// Switch a toggle on.
    Enable {
        /// The toggle's id (see `list`).
        id: String,
        /// A flow query narrowing where it applies.
        #[arg(long)]
        filter: Option<String>,
        /// Confirm a risky toggle (remove-js, remove-secure).
        #[arg(long)]
        yes: bool,
    },
    /// Switch a toggle off.
    Disable { id: String },
    /// Set or clear a toggle's filter.
    Filter {
        id: String,
        /// A flow query; omit with --clear.
        query: Option<String>,
        #[arg(long, conflicts_with = "query")]
        clear: bool,
    },
    /// Switch every toggle off and clear the filters.
    Reset,
}

pub(crate) async fn response_mods(
    cmd: ResponseModsCmd,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    let current = c
        .get_response_mods(pb::GetResponseModsRequest {})
        .await
        .map_err(st)?
        .into_inner();
    let mut mods = current.mods.clone();
    let reply = match cmd {
        ResponseModsCmd::List => current,
        ResponseModsCmd::Enable { id, filter, yes } => {
            let m = find(&mut mods, &id)?;
            m.enabled = true;
            if let Some(f) = filter {
                m.filter = f;
            }
            set(c, mods, yes).await?
        }
        ResponseModsCmd::Disable { id } => {
            find(&mut mods, &id)?.enabled = false;
            set(c, mods, false).await?
        }
        ResponseModsCmd::Filter { id, query, clear } => {
            let q = match (query, clear) {
                (Some(q), _) => q,
                (None, true) => String::new(),
                (None, false) => return Err(Error::invalid("give a query or --clear")),
            };
            find(&mut mods, &id)?.filter = q;
            set(c, mods, false).await?
        }
        ResponseModsCmd::Reset => set(c, Vec::new(), false).await?,
    };
    out.ok(&reply, || text(&reply));
    Ok(())
}

fn find<'a>(mods: &'a mut [pb::ResponseMod], id: &str) -> Result<&'a mut pb::ResponseMod, Error> {
    let known = mods.iter().map(|m| m.id.clone()).collect::<Vec<_>>();
    mods.iter_mut().find(|m| m.id == id).ok_or_else(|| {
        Error::invalid(format!(
            "unknown response modification {id:?}; known: {}",
            known.join(", ")
        ))
    })
}

async fn set(
    c: &mut Client,
    mods: Vec<pb::ResponseMod>,
    confirm_risky: bool,
) -> Result<pb::ResponseMods, Error> {
    Ok(c.set_response_mods(pb::SetResponseModsRequest {
        mods,
        confirm_risky,
    })
    .await
    .map_err(st)?
    .into_inner())
}

fn text(r: &pb::ResponseMods) -> String {
    let mut lines = Vec::new();
    for info in &r.catalogue {
        let m = r.mods.iter().find(|m| m.id == info.id);
        let on = m.is_some_and(|m| m.enabled);
        let filter = m.map(|m| m.filter.as_str()).unwrap_or_default();
        lines.push(format!(
            "{} {:<18} {}{}{}",
            if on { "[x]" } else { "[ ]" },
            info.id,
            info.title,
            if info.risky { " (risky)" } else { "" },
            if filter.is_empty() {
                String::new()
            } else {
                format!("  when {filter}")
            }
        ));
    }
    if r.is_default {
        lines.push("(defaults: everything off)".into());
    }
    lines.join("\n")
}
