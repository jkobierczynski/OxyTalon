//! `oxytalon secrets`: the secrets a project stores, by name, and forgetting
//! them. No command prints a value.

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::{Output, st};
use crate::session::when;

#[derive(Subcommand)]
pub(crate) enum SecretsCmd {
    /// Every stored secret: its name, what it is, when it was set and last
    /// used and when it expires, where that is known. Never its value.
    List {
        /// Only this kind: upstream-proxy, client-certificate,
        /// session-profile, oast, extension or ca.
        #[arg(long)]
        kind: Option<String>,
    },
    /// Forget stored secrets: `secrets forget ID...` as the list names them,
    /// `--kind K`, or `--all --yes`. What uses one (a proxy, a session
    /// profile) stays and has to be given a new one; a client certificate
    /// goes with its key.
    Forget {
        #[arg(required_unless_present_any = ["kind", "all"], conflicts_with_all = ["kind", "all"])]
        ids: Vec<String>,
        /// Every secret of this kind.
        #[arg(long, conflicts_with = "all")]
        kind: Option<String>,
        /// Every secret this project stores.
        #[arg(long)]
        all: bool,
        /// Needed with --all: they cannot be brought back.
        #[arg(long)]
        yes: bool,
        /// Show what would be forgotten and change nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

fn parse(json: &str) -> Result<Value, Error> {
    serde_json::from_str(json).map_err(|e| Error::internal(e.to_string()))
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

/// One line on the key that stored secrets are encrypted with.
pub(crate) fn key_line(k: &pb::KeyStatus) -> String {
    let state = match k.state.as_str() {
        "open" => format!("encrypted with the {} {}", k.holder, k.place),
        "unused" => format!("none encrypted yet; the {} would be {}", k.holder, k.place),
        "locked" => "LOCKED: they cannot be read".into(),
        // An older daemon.
        _ => return "unknown".into(),
    };
    if k.problem.is_empty() {
        state
    } else {
        format!("{state}\n            {}", k.problem)
    }
}

fn human_list(list: &[Value]) -> String {
    if list.is_empty() {
        return "no stored secrets".into();
    }
    let mut lines = Vec::new();
    for s in list {
        let mut line = format!("{}\n    {}", text(s, "id"), text(s, "what"));
        if let Some(o) = s["owner_name"].as_str() {
            line += &format!(" of {o:?}");
        }
        if let Some(ms) = s["set_ms"].as_i64() {
            line += &format!(", set {}", when(ms));
        }
        if let Some(ms) = s["used_ms"].as_i64() {
            line += &format!(", last used {}", when(ms));
        }
        if let Some(ms) = s["expires_ms"].as_i64() {
            line += &format!(", expires {}", when(ms));
        }
        if let Some(why) = s["keep"].as_str() {
            line += &format!("\n    cannot be forgotten: {why}");
        }
        lines.push(line);
    }
    lines.join("\n")
}

fn human_forgotten(v: &Value) -> String {
    let done = if v["dry_run"] == true {
        "would forget"
    } else {
        "forgot"
    };
    let mut lines: Vec<String> = v["forgotten"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|id| format!("{done} {}", id.as_str().unwrap_or_default()))
        .collect();
    for k in v["kept"].as_array().into_iter().flatten() {
        lines.push(format!("kept {}: {}", text(k, "id"), text(k, "why")));
    }
    if lines.is_empty() {
        lines.push("nothing to forget".into());
    }
    lines.join("\n")
}

pub(crate) async fn secrets(cmd: SecretsCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        SecretsCmd::List { kind } => {
            if let Some(k) = &kind {
                k.parse::<oxytalon_core::secrets::SecretKind>()?;
            }
            let r = c
                .list_secrets(pb::SecretsJsonRequest { json: "{}".into() })
                .await
                .map_err(st)?;
            let mut v = parse(&r.into_inner().json)?;
            if let (Some(k), Some(list)) = (kind, v["secrets"].as_array_mut()) {
                list.retain(|s| s["kind"] == k.as_str());
            }
            out.ok(&v, || {
                let list = human_list(v["secrets"].as_array().map_or(&[], Vec::as_slice));
                match v["key"]["problem"].as_str() {
                    Some(why) => format!("{list}\n\nATTENTION: {why}"),
                    None => list,
                }
            });
        }
        SecretsCmd::Forget {
            ids,
            kind,
            all,
            yes,
            dry_run,
        } => {
            if all && !yes && !dry_run {
                return Err(Error::invalid(
                    "this forgets every secret the project stores and cannot be undone: \
                     look at --dry-run, then add --yes",
                ));
            }
            let r = c
                .forget_secrets(pb::SecretsJsonRequest {
                    json: json!({ "ids": ids, "kind": kind, "all": all, "dry_run": dry_run })
                        .to_string(),
                })
                .await
                .map_err(st)?;
            let v = parse(&r.into_inner().json)?;
            out.ok(&v, || human_forgotten(&v));
        }
    }
    Ok(())
}
