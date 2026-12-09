//! `oxytalon wordlists`: where the daemon finds SecLists, and the
//! project's SecLists directories. SecLists is never downloaded: install it
//! (`apt install seclists`, or `git clone
//! https://github.com/danielmiessler/SecLists`), set `$SECLISTS` for the
//! daemon, or name its directory here.

use std::path::PathBuf;

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum WordlistsCmd {
    /// Where SecLists was looked for, the directory in use and its lists.
    Show,
    /// The project's SecLists directories (looked at after $SECLISTS and
    /// before the usual install places).
    Dirs {
        /// Set them (absolute paths on the daemon's machine; person-only).
        #[arg(long = "set", value_name = "PATH", conflicts_with = "clear")]
        set: Vec<PathBuf>,
        /// Remove them all.
        #[arg(long)]
        clear: bool,
    },
}

fn absolute(paths: &[PathBuf]) -> Result<Vec<String>, Error> {
    paths
        .iter()
        .map(|p| {
            std::path::absolute(p)
                .map(|p| p.to_string_lossy().into_owned())
                .map_err(|e| Error::invalid(format!("{}: {e}", p.display())))
        })
        .collect()
}

fn text(r: &pb::WordlistSettings) -> String {
    let mut s = format!(
        "SecLists: {}\nproject dirs: {}\n$SECLISTS: {}\n",
        if r.root.is_empty() {
            "not found".to_string()
        } else {
            r.root.clone()
        },
        if r.dirs.is_empty() {
            "(none)".to_string()
        } else {
            r.dirs.join(", ")
        },
        if r.env.is_empty() { "(unset)" } else { &r.env },
    );
    if r.root.is_empty() {
        s.push_str(&format!("looked in: {}\n", r.searched.join(", ")));
    }
    for l in &r.lists {
        s.push_str(&format!(
            "{:<8} {:<7} {}{}\n",
            l.kind,
            l.size,
            if l.files.is_empty() {
                "(missing)".to_string()
            } else {
                l.files.join(" + ")
            },
            if l.complete || l.files.is_empty() {
                ""
            } else {
                " (partly missing)"
            }
        ));
    }
    s.trim_end().to_string()
}

pub(crate) async fn wordlists(
    cmd: WordlistsCmd,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    let change = match &cmd {
        WordlistsCmd::Show => None,
        WordlistsCmd::Dirs { set, clear } => (!set.is_empty() || *clear).then(|| set.clone()),
    };
    let r = match change {
        None => c
            .get_wordlist_settings(pb::GetWordlistSettingsRequest {})
            .await
            .map_err(st)?
            .into_inner(),
        Some(set) => c
            .set_wordlist_settings(pb::SetWordlistSettingsRequest {
                dirs: absolute(&set)?,
            })
            .await
            .map_err(st)?
            .into_inner(),
    };
    out.ok(&r, || text(&r));
    Ok(())
}
