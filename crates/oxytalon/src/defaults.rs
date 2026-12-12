//! `oxytalon proxy defaults`: the user's defaults for new projects. `save`
//! copies this project's proxy settings into the defaults file (on the
//! daemon's host); `oxytalon init` copies the file into each new project.

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum DefaultsCmd {
    /// Where the defaults file is and which sections it holds.
    Show {
        /// Print the file's content too.
        #[arg(long)]
        content: bool,
    },
    /// Save this project's settings as the defaults for new projects.
    Save {
        /// Only this section (repeat): interception, match_replace,
        /// ws_match_replace, listeners, logging, response_mods, connection.
        /// Default: all.
        #[arg(long = "section", value_name = "SECTION")]
        sections: Vec<String>,
    },
    /// Remove sections from the defaults (all of them: the file goes).
    Clear {
        #[arg(long = "section", value_name = "SECTION")]
        sections: Vec<String>,
    },
}

pub(crate) async fn defaults(cmd: DefaultsCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let (reply, content) = match cmd {
        DefaultsCmd::Show { content } => (
            c.get_project_defaults(pb::GetProjectDefaultsRequest {})
                .await
                .map_err(st)?
                .into_inner(),
            content,
        ),
        DefaultsCmd::Save { sections } => (
            c.save_project_defaults(pb::ProjectDefaultsSections { sections })
                .await
                .map_err(st)?
                .into_inner(),
            false,
        ),
        DefaultsCmd::Clear { sections } => (
            c.clear_project_defaults(pb::ProjectDefaultsSections { sections })
                .await
                .map_err(st)?
                .into_inner(),
            false,
        ),
    };
    let data = to_json(&reply);
    out.ok(&data, || text(&reply, content));
    Ok(())
}

pub(crate) fn to_json(r: &pb::ProjectDefaults) -> Value {
    json!({
        "path": (!r.path.is_empty()).then_some(&r.path),
        "exists": r.exists,
        "sections": r.sections,
        "saved_ms": (r.saved_ms != 0).then_some(r.saved_ms),
        "content": serde_json::from_str::<Value>(&r.content_json).unwrap_or(Value::Null),
        "notes": r.notes,
    })
}

fn text(r: &pb::ProjectDefaults, content: bool) -> String {
    let mut lines = vec![if r.path.is_empty() {
        "no place for a defaults file (set OXYTALON_DEFAULTS or HOME)".to_string()
    } else if r.exists {
        format!("defaults file: {}", r.path)
    } else {
        format!("no defaults file yet (it would be {})", r.path)
    }];
    if r.exists {
        lines.push(if r.sections.is_empty() {
            "sections: none".into()
        } else {
            format!("sections: {}", r.sections.join(", "))
        });
    }
    lines.extend(r.notes.iter().map(|n| format!("note: {n}")));
    if content && !r.content_json.is_empty() {
        let v: Value = serde_json::from_str(&r.content_json).unwrap_or(Value::Null);
        lines.push(serde_json::to_string_pretty(&v).unwrap_or_default());
    }
    lines.join("\n")
}
