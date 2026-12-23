//! `oxytalon payloads`: the starter payload library and extension payload
//! groups. `list` shows every group; `show GROUP` prints a group's payloads
//! (a wordlist, one per line). Pick a group in a fuzz with
//! `fuzz start --payloads lib:GROUP` (or `ext:ID[/NAME]`).

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::Value;

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum PayloadsCmd {
    /// List the payload groups a person can pick.
    List,
    /// Show a group's payloads (one per line on a terminal).
    Show {
        /// A built-in group id ("xss", "sqli", ...) or an extension group
        /// ("ext:ID" or "ext:ID/NAME").
        group: String,
        /// At most this many payloads (0: the group's own cap).
        #[arg(long, default_value_t = 0)]
        limit: u32,
    },
}

pub(crate) async fn payloads(cmd: PayloadsCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        PayloadsCmd::List => {
            let r = c
                .list_payload_groups(pb::ListPayloadGroupsRequest {})
                .await
                .map_err(st)?
                .into_inner();
            let v: Value = serde_json::from_str(&r.json).unwrap_or_default();
            out.ok(&v, || list_text(&v));
        }
        PayloadsCmd::Show { group, limit } => {
            let r = c
                .get_payload_group(pb::GetPayloadGroupRequest { id: group, limit })
                .await
                .map_err(st)?
                .into_inner();
            let v: Value = serde_json::from_str(&r.json).unwrap_or_default();
            out.ok(&v, || show_text(&v));
        }
    }
    Ok(())
}

fn list_text(v: &Value) -> String {
    let groups = v["groups"].as_array().cloned().unwrap_or_default();
    if groups.is_empty() {
        return "no payload groups".into();
    }
    groups
        .iter()
        .map(|g| {
            let id = g["id"].as_str().unwrap_or("?");
            let title = g["title"].as_str().unwrap_or("");
            let count = g["count"].as_u64();
            let src = g["source"].as_str().unwrap_or("");
            let size = match count {
                Some(n) => format!("{n}"),
                None => "generator".into(),
            };
            format!("{id:<24} {size:>10}  {title}  [{src}]")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn show_text(v: &Value) -> String {
    v["payloads"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|p| match p.as_str() {
                    Some(s) => s.to_string(),
                    None => p["hex"]
                        .as_str()
                        .map(|h| format!("(hex) {h}"))
                        .unwrap_or_default(),
                })
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}
