//! `oxytalon proxy collab-everywhere`: Collaborator Everywhere (module
//! `collaborator-everywhere`, setting `collaborator.everywhere`). An
//! out-of-band payload is injected into the configured trust headers of
//! in-scope proxy traffic, and a DNS/HTTP/SMTP callback is correlated back
//! to the flow and header that caused it. The module is off by default;
//! these commands edit its header and host-filter lists.

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum CollabEverywhereCmd {
    /// Show the injected headers and host filters.
    Show,
    /// Change the settings. The lists not named keep their value.
    Set {
        /// A trust header to inject into (repeatable); replaces the list.
        #[arg(long = "header")]
        headers: Vec<String>,
        /// Reset the header list to the built-in defaults.
        #[arg(long, conflicts_with = "headers")]
        reset_headers: bool,
        /// A host glob the injection is limited to (repeatable); replaces the list.
        #[arg(long = "host")]
        hosts: Vec<String>,
        /// Apply the injection to every in-scope host (empty the host list).
        #[arg(long, conflicts_with = "hosts")]
        clear_hosts: bool,
    },
}

pub(crate) async fn collab_everywhere(
    cmd: CollabEverywhereCmd,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    let reply = match cmd {
        CollabEverywhereCmd::Show => c
            .get_collab_everywhere(pb::GetCollabEverywhereRequest {})
            .await
            .map_err(st)?
            .into_inner(),
        CollabEverywhereCmd::Set {
            headers,
            reset_headers,
            hosts,
            clear_hosts,
        } => {
            let cur = c
                .get_collab_everywhere(pb::GetCollabEverywhereRequest {})
                .await
                .map_err(st)?
                .into_inner();
            let def = cur.default_headers.clone();
            let s = cur.settings.unwrap_or_default();
            let new_headers = if reset_headers {
                def
            } else if !headers.is_empty() {
                headers
            } else {
                s.headers
            };
            let new_hosts = if clear_hosts {
                Vec::new()
            } else if !hosts.is_empty() {
                hosts
            } else {
                s.hosts
            };
            c.set_collab_everywhere(pb::CollabEverywhereSettings {
                headers: new_headers,
                hosts: new_hosts,
            })
            .await
            .map_err(st)?
            .into_inner()
        }
    };
    out.ok(&reply, || text(&reply));
    Ok(())
}

fn text(r: &pb::CollabEverywhere) -> String {
    let s = r.settings.clone().unwrap_or_default();
    let mut out = String::from("Collaborator Everywhere");
    if r.is_default {
        out.push_str(" (default settings)");
    }
    out.push('\n');
    if s.headers.is_empty() {
        out.push_str("  headers: (none — nothing is injected)\n");
    } else {
        out.push_str(&format!("  headers: {}\n", s.headers.join(", ")));
    }
    if s.hosts.is_empty() {
        out.push_str("  hosts:   every in-scope host");
    } else {
        out.push_str(&format!("  hosts:   {}", s.hosts.join(", ")));
    }
    out
}
