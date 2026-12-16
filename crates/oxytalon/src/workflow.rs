//! `oxytalon workflow`: workflows, small step graphs stored as data
//! (docs/WORKFLOWS.md). Check, save, list, show, delete and run them; a run
//! takes a flow (its request, response and target) or a URL.

use std::path::PathBuf;

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::session::when;
use super::ws::read_input;
use super::{Output, clip, st};

#[derive(Subcommand)]
pub(crate) enum WorkflowCmd {
    /// Saved workflows.
    List,
    /// A saved workflow's definition (JSON).
    Show { name: String },
    /// Check a definition file without saving it (`-` reads stdin).
    Check { file: PathBuf },
    /// Check and save a definition file (`-` reads stdin), replacing a
    /// saved workflow of the same name. Agents need approval under ask.
    Save { file: PathBuf },
    /// Delete a saved workflow. Its flows and findings stay.
    Rm { name: String },
    /// The built-in starter workflows (read-only catalogue).
    Library,
    /// Copy a built-in workflow into the saved set so you can edit it.
    Copy {
        /// The built-in's name (see `workflow library`).
        name: String,
        /// Save it under a different name.
        #[arg(long = "as", value_name = "NAME")]
        save_as: Option<String>,
    },
    /// Passive hooks: saved workflows that never send, run on every flow
    /// the passive scanner scans (and on rescans). Person-only.
    #[command(subcommand)]
    Hooks(HooksCmd),
    /// Run a saved workflow (or --file) on a flow or against a URL. A
    /// workflow that sends goes through scope, budget and approval like a
    /// replay send; its requests are recorded as flows (component
    /// workflow) and its findings stored with source workflow.
    Run {
        /// A saved workflow's name.
        #[arg(required_unless_present = "file", conflicts_with = "file")]
        name: Option<String>,
        /// Run this definition file without saving it.
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
        /// The input flow: `request`, `response` and `target`.
        #[arg(long, value_name = "ID", conflicts_with = "url")]
        flow: Option<i64>,
        /// The target when there is no flow: `https://host[:port]`.
        #[arg(long)]
        url: Option<String>,
        /// A parameter: `--var name=value`. Repeatable.
        #[arg(long = "var", value_name = "NAME=VALUE", value_parser = parse_var)]
        vars: Vec<(String, String)>,
        /// The `payload` variable.
        #[arg(long)]
        payload: Option<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum HooksCmd {
    /// The hooks, in order.
    List,
    /// Add a hook, or replace the filter of an existing one.
    Add {
        /// A saved workflow with no send steps.
        name: String,
        /// Only flows this query selects (the History language), e.g.
        /// `host:api.example.com and status:200`.
        #[arg(long)]
        filter: Option<String>,
    },
    /// Remove a hook (the workflow stays saved).
    Rm { name: String },
    /// Remove every hook.
    Clear,
}

fn parse_var(s: &str) -> Result<(String, String), String> {
    s.split_once('=')
        .map(|(k, v)| (k.trim().to_string(), v.to_string()))
        .ok_or_else(|| format!("{s:?}: use NAME=VALUE"))
}

fn parse(r: pb::OrganizerJsonReply) -> Result<Value, Error> {
    serde_json::from_str(&r.json).map_err(|e| Error::internal(format!("bad reply: {e}")))
}

fn read_text(p: &std::path::Path) -> Result<String, Error> {
    String::from_utf8(read_input(p)?)
        .map_err(|_| Error::invalid(format!("{} is not UTF-8 text", p.display())))
}

pub(crate) async fn workflow(cmd: WorkflowCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        WorkflowCmd::List => {
            let v = parse(
                c.workflow_list(pb::WorkflowListRequest {})
                    .await
                    .map_err(st)?
                    .into_inner(),
            )?;
            out.ok(&v, || {
                let list = v.as_array().cloned().unwrap_or_default();
                if list.is_empty() {
                    return "no workflows (save one with `oxytalon workflow save FILE`)".into();
                }
                list.iter().map(summary_line).collect::<Vec<_>>().join("\n")
            });
        }
        WorkflowCmd::Show { name } => {
            let v = parse(
                c.workflow_get(pb::WorkflowGetRequest { name })
                    .await
                    .map_err(st)?
                    .into_inner(),
            )?;
            out.ok(&v, || {
                serde_json::to_string_pretty(&v["definition"]).unwrap_or_default()
            });
        }
        WorkflowCmd::Check { file } => {
            let definition_json = read_text(&file)?;
            let v = parse(
                c.workflow_check(pb::WorkflowSaveRequest { definition_json })
                    .await
                    .map_err(st)?
                    .into_inner(),
            )?;
            out.ok(&v, || {
                format!(
                    "ok: {} ({} step(s), {})",
                    v["name"].as_str().unwrap_or_default(),
                    v["steps"],
                    sends_text(&v)
                )
            });
        }
        WorkflowCmd::Save { file } => {
            let definition_json = read_text(&file)?;
            let v = parse(
                c.workflow_save(pb::WorkflowSaveRequest { definition_json })
                    .await
                    .map_err(st)?
                    .into_inner(),
            )?;
            out.ok(&v, || format!("saved {}", summary_line(&v)));
        }
        WorkflowCmd::Rm { name } => {
            let v = parse(
                c.workflow_delete(pb::WorkflowDeleteRequest { name })
                    .await
                    .map_err(st)?
                    .into_inner(),
            )?;
            out.ok(&v, || {
                format!(
                    "deleted workflow {}",
                    v["name"].as_str().unwrap_or_default()
                )
            });
        }
        WorkflowCmd::Library => {
            let v = parse(
                c.workflow_builtins(pb::WorkflowListRequest {})
                    .await
                    .map_err(st)?
                    .into_inner(),
            )?;
            out.ok(&v, || {
                let list = v.as_array().cloned().unwrap_or_default();
                list.iter()
                    .map(|b| {
                        format!(
                            "{:<24} {:<8} {}",
                            b["name"].as_str().unwrap_or_default(),
                            b["kind"].as_str().unwrap_or_default(),
                            b["description"].as_str().unwrap_or_default()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        WorkflowCmd::Copy { name, save_as } => {
            let v = parse(
                c.workflow_copy_builtin(pb::WorkflowCopyRequest {
                    name,
                    save_as: save_as.unwrap_or_default(),
                })
                .await
                .map_err(st)?
                .into_inner(),
            )?;
            out.ok(&v, || format!("copied {}", summary_line(&v)));
        }
        WorkflowCmd::Hooks(cmd) => hooks(cmd, c, out).await?,
        WorkflowCmd::Run {
            name,
            file,
            flow,
            url,
            vars,
            payload,
        } => {
            let mut spec = json!({});
            if let Some(n) = name {
                spec["workflow"] = json!(n);
            }
            if let Some(f) = file {
                let text = read_text(&f)?;
                let def: Value = serde_json::from_str(&text)
                    .map_err(|e| Error::invalid(format!("{}: {e}", f.display())))?;
                spec["definition"] = def;
            }
            if let Some(f) = flow {
                spec["flow"] = json!(f);
            }
            if let Some(u) = url {
                spec["url"] = json!(u);
            }
            if !vars.is_empty() {
                spec["params"] = Value::Object(
                    vars.into_iter()
                        .map(|(k, v)| (k, Value::String(v)))
                        .collect(),
                );
            }
            if let Some(p) = payload {
                spec["payload"] = json!(p);
            }
            let v = parse(
                c.workflow_run(pb::WorkflowRunRequest {
                    spec_json: spec.to_string(),
                })
                .await
                .map_err(st)?
                .into_inner(),
            )?;
            out.ok(&v, || run_text(&v));
        }
    }
    Ok(())
}

fn sends_text(v: &Value) -> String {
    if v["sends"].as_bool().unwrap_or(false) {
        format!("sends up to {} request(s) per run", v["max_sends"])
    } else {
        "never sends".into()
    }
}

/// `name  N steps  sends up to M  updated …  description`.
fn summary_line(w: &Value) -> String {
    let d = &w["definition"];
    let steps = d["steps"].as_array().map_or(0, Vec::len);
    let sends = d["steps"]
        .as_array()
        .is_some_and(|s| s.iter().any(|s| s["op"] == "send"));
    let max = d["max_sends"].as_u64().unwrap_or(0);
    format!(
        "{:<24} {:>3} step(s)  {:<24} updated {}  {}",
        w["name"].as_str().unwrap_or_default(),
        steps,
        if sends {
            format!("sends up to {max}")
        } else {
            "never sends".into()
        },
        when(w["updated_ms"].as_i64().unwrap_or(0)),
        clip(d["description"].as_str().unwrap_or_default(), 60)
    )
}

fn run_text(v: &Value) -> String {
    let r = &v["report"];
    let s = &r["status"];
    let mut t = vec![format!(
        "workflow {}: {}{} ({} step(s) run)",
        v["workflow"].as_str().unwrap_or_default(),
        s["state"].as_str().unwrap_or_default(),
        match (
            s["step"].as_str(),
            s["error"].as_str().or(s["reason"].as_str())
        ) {
            (Some(step), Some(e)) => format!(" at {step}: {e}"),
            _ => String::new(),
        },
        r["steps_run"]
    )];
    for x in r["sends"].as_array().into_iter().flatten() {
        t.push(format!(
            "  send {}  {}  {}{}",
            x["step"].as_str().unwrap_or_default(),
            x["target"].as_str().unwrap_or_default(),
            x["status"]
                .as_u64()
                .map_or_else(|| "-".to_string(), |s| s.to_string()),
            x["flow_id"]
                .as_i64()
                .map(|f| format!("  flow #{f}"))
                .unwrap_or_default()
                + &x["error"]
                    .as_str()
                    .map(|e| format!("  ({e})"))
                    .unwrap_or_default()
        ));
    }
    for f in v["findings"].as_array().into_iter().flatten() {
        t.push(format!(
            "  finding #{} {}{} on flow #{}",
            f["finding_id"],
            f["check_id"].as_str().unwrap_or_default(),
            if f["new"].as_bool().unwrap_or(false) {
                " (new)"
            } else {
                ""
            },
            f["flow_id"]
        ));
    }
    for s in v["skipped_findings"].as_array().into_iter().flatten() {
        t.push(format!(
            "  finding not stored: {}",
            s.as_str().unwrap_or_default()
        ));
    }
    for l in r["log"].as_array().into_iter().flatten() {
        t.push(format!("  log {}", l.as_str().unwrap_or_default()));
    }
    if let Some(o) = r["output"].as_str() {
        t.push(format!("  output {o}"));
    }
    t.join("\n")
}

async fn hooks(cmd: HooksCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let current = parse(
        c.workflow_hooks_get(pb::WorkflowListRequest {})
            .await
            .map_err(st)?
            .into_inner(),
    )?;
    let mut list: Vec<Value> = current.as_array().cloned().unwrap_or_default();
    let next = match cmd {
        HooksCmd::List => None,
        HooksCmd::Add { name, filter } => {
            let hook = match filter {
                Some(f) => json!({ "workflow": name, "filter": f }),
                None => json!({ "workflow": name }),
            };
            match list.iter_mut().find(|h| h["workflow"] == name.as_str()) {
                Some(h) => *h = hook,
                None => list.push(hook),
            }
            Some(list)
        }
        HooksCmd::Rm { name } => {
            let before = list.len();
            list.retain(|h| h["workflow"] != name.as_str());
            if list.len() == before {
                return Err(Error::new(
                    oxytalon_model::ErrorCode::NotFound,
                    format!("{name:?} is not a passive hook"),
                ));
            }
            Some(list)
        }
        HooksCmd::Clear => Some(Vec::new()),
    };
    let v = match next {
        None => current,
        Some(list) => parse(
            c.workflow_hooks_set(pb::WorkflowHooksSetRequest {
                hooks_json: Value::Array(list).to_string(),
            })
            .await
            .map_err(st)?
            .into_inner(),
        )?,
    };
    out.ok(&v, || {
        let list = v.as_array().cloned().unwrap_or_default();
        if list.is_empty() {
            return "no passive workflow hooks".to_string();
        }
        list.iter()
            .map(|h| match h["filter"].as_str() {
                Some(f) => format!("{}  (only {f})", h["workflow"].as_str().unwrap_or_default()),
                None => format!(
                    "{}  (every flow)",
                    h["workflow"].as_str().unwrap_or_default()
                ),
            })
            .collect::<Vec<_>>()
            .join("\n")
    });
    Ok(())
}
