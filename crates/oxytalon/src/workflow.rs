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
    /// Build a chain (Stepper) from captured flows, in the order given:
    /// the requests are sent again one after the other, and a token,
    /// cookie or id that one took from an earlier answer is read from the
    /// new answer. Prints the definition; --save also saves it.
    Chain {
        /// A flow to send, in order. Repeatable.
        #[arg(long = "flow", value_name = "ID", required = true)]
        flows: Vec<i64>,
        /// The workflow's name.
        #[arg(long, default_value = "chain")]
        name: String,
        /// Save it, replacing a saved workflow of the same name.
        #[arg(long)]
        save: bool,
    },
    /// The extract step that reads a value from a flow's answer: the JSON
    /// field, form field, header, cookie or text around it.
    Reading {
        #[arg(long = "flow", value_name = "ID")]
        flow: i64,
        /// The value, as it is in the answer.
        value: String,
    },
    /// Delete a saved workflow. Its flows and findings stay.
    Rm { name: String },
    /// The built-in starter workflows (read-only catalogue).
    Library,
    /// The port-schema catalogue: every op's typed input and output ports,
    /// for wiring data-flow connections between steps.
    Ports,
    /// The workflows a right-click menu may offer (saved and built-in),
    /// for one menu or all: name, label, where it appears and what it does.
    Menu {
        /// Only workflows in this menu: request, finding, endpoint, result.
        #[arg(long, value_parser = ["request", "finding", "endpoint", "result"])]
        on: Option<String>,
    },
    /// Copy a built-in workflow into the saved set so you can edit it.
    Copy {
        /// The built-in's name (see `workflow library`).
        name: String,
        /// Save it under a different name.
        #[arg(long = "as", value_name = "NAME")]
        save_as: Option<String>,
    },
    /// Passive workflows: saved workflows that never send, run on every
    /// flow the passive scanner scans (and on rescans). Person-only.
    #[command(subcommand, alias = "hooks")]
    Passive(HooksCmd),
    /// Background runs: a saved workflow started by an event (a browser
    /// flow, a new endpoint, a finding, a job that ended). Person-only;
    /// setting the triggers pins each workflow's definition as it is now.
    #[command(subcommand)]
    Triggers(TriggersCmd),
    /// Whether workflow shell steps may run on this host: `show`, `on` or
    /// `off`. Person-only; agents never run shell steps.
    Shell {
        #[arg(value_parser = ["show", "on", "off"], default_value = "show")]
        state: String,
    },
    /// Run an active workflow: a saved workflow (or --file) on a flow or
    /// against a URL. A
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
        /// A finding to run on (its evidence flow).
        #[arg(long, conflicts_with_all = ["flow", "url"])]
        finding: Option<i64>,
        /// A job result to run on: `JOB:SEQ`.
        #[arg(long, value_name = "JOB:SEQ", conflicts_with_all = ["flow", "url", "finding"])]
        result: Option<String>,
        /// A flow query; the run is on the newest matching flow.
        #[arg(long, conflicts_with_all = ["flow", "url", "finding", "result"])]
        filter: Option<String>,
        /// A parameter: `--var name=value`. Repeatable.
        #[arg(long = "var", value_name = "NAME=VALUE", value_parser = parse_var)]
        vars: Vec<(String, String)>,
        /// The `payload` variable.
        #[arg(long)]
        payload: Option<String>,
        /// Print every executed step: what it read and wrote, and where it
        /// went next.
        #[arg(long)]
        trace: bool,
        /// Start the run as a job and return at once (every run is a
        /// `workflow_run` job; follow it with `oxytalon fuzz status ID`,
        /// its requests with `fuzz results ID`).
        #[arg(long, alias = "detach")]
        no_wait: bool,
    },
    /// Debug a workflow step by step: start a session paused before the
    /// first step (or at breakpoints), then step, continue or stop it and
    /// read its variables. Agents debug only workflows that never send.
    #[command(subcommand)]
    Debug(DebugCmd),
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // Start carries many flags; a CLI enum built once
pub(crate) enum DebugCmd {
    /// Start a session and print where it paused.
    Start {
        /// A saved workflow's name.
        #[arg(required_unless_present = "file", conflicts_with = "file")]
        name: Option<String>,
        /// Debug this definition file without saving it.
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
        #[arg(long, value_name = "ID", conflicts_with = "url")]
        flow: Option<i64>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long, conflicts_with_all = ["flow", "url"])]
        finding: Option<i64>,
        #[arg(long, value_name = "JOB:SEQ", conflicts_with_all = ["flow", "url", "finding"])]
        result: Option<String>,
        #[arg(long, conflicts_with_all = ["flow", "url", "finding", "result"])]
        filter: Option<String>,
        #[arg(long = "var", value_name = "NAME=VALUE", value_parser = parse_var)]
        vars: Vec<(String, String)>,
        #[arg(long)]
        payload: Option<String>,
        /// Pause before this step (an id, or #N). Repeatable.
        #[arg(long = "break", value_name = "STEP")]
        breakpoints: Vec<String>,
        /// Do not pause before the first step (only at breakpoints).
        #[arg(long)]
        no_pause: bool,
    },
    /// Run one step and pause again.
    Step { id: u64 },
    /// Run to the next breakpoint or the end.
    Continue { id: u64 },
    /// Pause before the next step.
    Pause { id: u64 },
    /// Stop the run.
    Stop { id: u64 },
    /// Where the session is, its variables and the trace.
    State {
        id: u64,
        /// The trace from this entry on.
        #[arg(long, default_value_t = 0)]
        since: usize,
    },
    /// Replace the breakpoints (none clears them).
    Break { id: u64, steps: Vec<String> },
}

/// A run spec from the command line.
#[allow(clippy::too_many_arguments)]
fn spec_of(
    name: Option<String>,
    file: Option<PathBuf>,
    flow: Option<i64>,
    url: Option<String>,
    finding: Option<i64>,
    result: Option<String>,
    filter: Option<String>,
    vars: Vec<(String, String)>,
    payload: Option<String>,
) -> Result<Value, Error> {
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
    if let Some(f) = finding {
        spec["finding"] = json!(f);
    }
    if let Some(r) = result {
        let (job, seq) = r
            .split_once(':')
            .ok_or_else(|| Error::invalid("--result wants JOB:SEQ"))?;
        let job: i64 = job
            .trim()
            .parse()
            .map_err(|_| Error::invalid("--result job id is not a number"))?;
        let seq: u64 = seq
            .trim()
            .parse()
            .map_err(|_| Error::invalid("--result seq is not a number"))?;
        spec["result"] = json!({ "job": job, "seq": seq });
    }
    if let Some(q) = filter {
        spec["filter"] = json!(q);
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
    Ok(spec)
}

#[derive(Subcommand)]
pub(crate) enum HooksCmd {
    /// The passive workflows, in order.
    List,
    /// Add a passive workflow, or replace the filter of an existing one.
    Add {
        /// A saved workflow with no send steps.
        name: String,
        /// Only flows this query selects (the History language), e.g.
        /// `host:api.example.com and status:200`.
        #[arg(long)]
        filter: Option<String>,
    },
    /// Stop running a workflow passively (the workflow stays saved).
    Rm { name: String },
    /// Stop every passive workflow.
    Clear,
}

#[derive(Subcommand)]
pub(crate) enum TriggersCmd {
    /// The triggers, with what each did since the daemon started.
    List,
    /// Add a trigger, or replace one with the same id.
    Add {
        /// `[a-z0-9-]`, 1 to 32 characters.
        id: String,
        /// The saved workflow to run.
        workflow: String,
        /// `flow` (every browser or crawler flow), `endpoint` (the first
        /// flow of a route), `finding` (raised or reopened) or `job` (ended).
        #[arg(long, value_parser = ["flow", "endpoint", "finding", "job"])]
        on: String,
        /// A flow query on the event's flow (flow, endpoint, finding).
        #[arg(long)]
        when: Option<String>,
        /// finding: the check id, `*` globs.
        #[arg(long)]
        check: Option<String>,
        /// finding: the lowest severity.
        #[arg(long)]
        severity: Option<String>,
        /// job: a job kind. Repeatable; none means any.
        #[arg(long = "kind")]
        kinds: Vec<String>,
        /// job: an end state (done, failed, cancelled, interrupted).
        /// Repeatable; none means done.
        #[arg(long = "state")]
        states: Vec<String>,
        /// At most this many runs per hour (default 10).
        #[arg(long)]
        max_runs_per_hour: Option<u32>,
        /// Add it switched off.
        #[arg(long)]
        disabled: bool,
    },
    /// Remove a trigger.
    Rm {
        id: String,
    },
    Enable {
        id: String,
    },
    Disable {
        id: String,
    },
    /// Set the triggers again as they are, pinning each workflow's current
    /// definition (after a workflow was saved again).
    Pin,
    /// Remove every trigger.
    Clear,
}

/// The fields a trigger is set with (a listing adds its state).
const TRIGGER_FIELDS: [&str; 10] = [
    "id",
    "enabled",
    "workflow",
    "on",
    "when",
    "check",
    "severity",
    "kinds",
    "states",
    "max_runs_per_hour",
];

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
                let mut t = format!(
                    "ok: {} ({} step(s), {})",
                    v["name"].as_str().unwrap_or_default(),
                    v["steps"],
                    sends_text(&v)
                );
                let tools = v["tools"].as_array().map_or(0, Vec::len);
                if tools > 0 {
                    t.push_str(&format!(
                        "\nstarts jobs: {}",
                        v["tools"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                if (v["sends"].as_bool() == Some(true) || tools > 0)
                    && let Some(p) = v["policy_text"].as_str()
                {
                    t.push_str(&format!("\n{p}"));
                }
                t
            });
        }
        WorkflowCmd::Chain { flows, name, save } => {
            let mut v = parse(
                c.workflow_from_flows(pb::WorkflowDebugRequest {
                    json: json!({ "flows": flows, "name": name }).to_string(),
                })
                .await
                .map_err(st)?
                .into_inner(),
            )?;
            if save {
                c.workflow_save(pb::WorkflowSaveRequest {
                    definition_json: v["workflow"].to_string(),
                })
                .await
                .map_err(st)?;
            }
            v["saved"] = json!(save);
            out.ok(&v, || chain_text(&v));
        }
        WorkflowCmd::Reading { flow, value } => {
            let v = parse(
                c.workflow_reading(pb::WorkflowDebugRequest {
                    json: json!({ "flow": flow, "value": value }).to_string(),
                })
                .await
                .map_err(st)?
                .into_inner(),
            )?;
            out.ok(&v, || {
                format!("{}\n{}", v["place"].as_str().unwrap_or(""), v["extract"])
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
        WorkflowCmd::Ports => {
            let v = parse(
                c.workflow_ports(pb::WorkflowListRequest {})
                    .await
                    .map_err(st)?
                    .into_inner(),
            )?;
            out.ok(&v, || {
                let port_list = |ports: &Value| {
                    ports
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|p| {
                            format!(
                                "{}:{}",
                                p["name"].as_str().unwrap_or_default(),
                                p["type"].as_str().unwrap_or_default()
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                v["ops"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|o| {
                        format!(
                            "{:<10} in[{}]  out[{}]",
                            o["op"].as_str().unwrap_or_default(),
                            port_list(&o["inputs"]),
                            port_list(&o["outputs"])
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
        WorkflowCmd::Passive(cmd) => hooks(cmd, c, out).await?,
        WorkflowCmd::Triggers(cmd) => triggers(cmd, c, out).await?,
        WorkflowCmd::Shell { state } => {
            let r = if state == "show" {
                c.workflow_shell_get(pb::WorkflowListRequest {})
                    .await
                    .map_err(st)?
            } else {
                c.workflow_shell_set(pb::WorkflowDebugRequest {
                    json: json!({ "enabled": state == "on" }).to_string(),
                })
                .await
                .map_err(st)?
            };
            let v = parse(r.into_inner())?;
            out.ok(&v, || {
                if v["enabled"].as_bool() == Some(true) {
                    "workflow shell steps: on (people's runs and passive workflows; never agents)"
                        .to_string()
                } else {
                    "workflow shell steps: off".to_string()
                }
            });
        }
        WorkflowCmd::Run {
            name,
            file,
            flow,
            url,
            finding,
            result,
            filter,
            vars,
            payload,
            trace,
            no_wait,
        } => {
            let mut spec = spec_of(
                name, file, flow, url, finding, result, filter, vars, payload,
            )?;
            if trace {
                spec["trace"] = json!(true);
            }
            if no_wait {
                spec["detach"] = json!(true);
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
        WorkflowCmd::Menu { on } => {
            let v = parse(
                c.workflow_menu(pb::WorkflowMenuRequest {
                    on: on.unwrap_or_default(),
                })
                .await
                .map_err(st)?
                .into_inner(),
            )?;
            out.ok(&v, || {
                v.as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|e| {
                        format!(
                            "{:<24} {:<8} {} [{}]",
                            e["name"].as_str().unwrap_or_default(),
                            e["source"].as_str().unwrap_or_default(),
                            e["label"].as_str().unwrap_or_default(),
                            e["on"]
                                .as_array()
                                .map(|a| a
                                    .iter()
                                    .filter_map(|t| t.as_str())
                                    .collect::<Vec<_>>()
                                    .join(","))
                                .unwrap_or_default()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        WorkflowCmd::Debug(cmd) => debug(cmd, c, out).await?,
    }
    Ok(())
}

fn chain_text(v: &Value) -> String {
    let s = |x: &Value, k: &str| x[k].as_str().unwrap_or_default().to_string();
    let mut t = String::new();
    for l in v["links"].as_array().into_iter().flatten() {
        t.push_str(&format!(
            "{}: {} of answer {} -> {} of request {}\n",
            s(l, "variable"),
            s(l, "found"),
            l["from"],
            s(l, "used"),
            l["to"]
        ));
    }
    if t.is_empty() {
        t.push_str("no value was linked (cookies are kept by the run's jar)\n");
    }
    for n in v["notes"].as_array().into_iter().flatten() {
        t.push_str(&format!("note: {}\n", n.as_str().unwrap_or_default()));
    }
    let name = s(&v["workflow"], "name");
    if v["saved"] == true {
        t.push_str(&format!(
            "saved as {name}; run it with `oxytalon workflow run {name}`"
        ));
    } else {
        t.push_str(&serde_json::to_string_pretty(&v["workflow"]).unwrap_or_default());
    }
    t
}

async fn debug(cmd: DebugCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let control = |id: u64, op: &str| json!({"id": id, "op": op});
    let (call, req) = match cmd {
        DebugCmd::Start {
            name,
            file,
            flow,
            url,
            finding,
            result,
            filter,
            vars,
            payload,
            breakpoints,
            no_pause,
        } => (
            "start",
            json!({
                "run": spec_of(name, file, flow, url, finding, result, filter, vars, payload)?,
                "breakpoints": breakpoints,
                "pause": !no_pause,
            }),
        ),
        DebugCmd::Step { id } => ("control", control(id, "step")),
        DebugCmd::Continue { id } => ("control", control(id, "continue")),
        DebugCmd::Pause { id } => ("control", control(id, "pause")),
        DebugCmd::Stop { id } => ("control", control(id, "stop")),
        DebugCmd::Break { id, steps } => (
            "control",
            json!({"id": id, "op": "breakpoints", "breakpoints": steps}),
        ),
        DebugCmd::State { id, since } => ("state", json!({"id": id, "since": since})),
    };
    let r = pb::WorkflowDebugRequest {
        json: req.to_string(),
    };
    let reply = match call {
        "start" => c.workflow_debug_start(r).await,
        "control" => c.workflow_debug_control(r).await,
        _ => c.workflow_debug_state(r).await,
    }
    .map_err(st)?
    .into_inner();
    let v = parse(reply)?;
    out.ok(&v, || debug_text(&v));
    Ok(())
}

/// A debug session: where it is, the trace, the variables and how it ended.
fn debug_text(v: &Value) -> String {
    let mut t = vec![format!(
        "debug session {}  {}  {}{}  ({} step(s) run)",
        v["id"],
        v["workflow"].as_str().unwrap_or_default(),
        v["status"].as_str().unwrap_or_default(),
        v["at"]["label"]
            .as_str()
            .map(|l| format!(" before {l}"))
            .unwrap_or_default(),
        v["steps_run"]
    )];
    let bps: Vec<&str> = v["breakpoints"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if !bps.is_empty() {
        t.push(format!("breakpoints: {}", bps.join(", ")));
    }
    t.extend(trace_lines(&v["trace"]));
    let vars = v["vars"].as_array().cloned().unwrap_or_default();
    if !vars.is_empty() && v["status"] != "finished" {
        t.push("variables:".into());
        for x in vars {
            t.push(format!(
                "  {} = {}",
                x["name"].as_str().unwrap_or_default(),
                clip(
                    &x["value"].as_str().unwrap_or_default().replace("\r\n", "⏎"),
                    100
                )
            ));
        }
    }
    if !v["result"].is_null() {
        t.push(run_text(&v["result"]));
    }
    t.join("\n")
}

/// One line per traced step, with what it read and wrote.
fn trace_lines(trace: &Value) -> Vec<String> {
    let show = |x: &Value| {
        format!(
            "{}={}",
            x["name"].as_str().unwrap_or_default(),
            match x["value"].as_str() {
                Some(v) => clip(&v.replace("\r\n", "⏎"), 40),
                None => "(unset)".into(),
            }
        )
    };
    let mut t = Vec::new();
    for s in trace.as_array().into_iter().flatten() {
        let ins: Vec<String> = s["inputs"]
            .as_array()
            .into_iter()
            .flatten()
            .map(show)
            .collect();
        let outs: Vec<String> = s["outputs"]
            .as_array()
            .into_iter()
            .flatten()
            .map(show)
            .collect();
        t.push(format!(
            "  {:>3}. {:<10} {:<8}{}{}{}{}",
            s["seq"],
            s["label"].as_str().unwrap_or_default(),
            s["op"].as_str().unwrap_or_default(),
            if s["skipped"].as_bool().unwrap_or(false) {
                "  skipped".to_string()
            } else {
                String::new()
            },
            if ins.is_empty() {
                String::new()
            } else {
                format!("  in: {}", ins.join(" "))
            },
            if outs.is_empty() {
                String::new()
            } else {
                format!("  out: {}", outs.join(" "))
            },
            s["error"]
                .as_str()
                .map(|e| format!("  error: {e}"))
                .unwrap_or_default()
        ));
    }
    t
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
    if let Some(job) = v.get("job") {
        return format!(
            "workflow run started as job #{} ({}); follow it with: oxytalon fuzz status {}",
            job["id"],
            job["state"].as_str().unwrap_or_default(),
            job["id"]
        );
    }
    let r = &v["report"];
    let s = &r["status"];
    let mut t = vec![format!(
        "workflow {}: {}{} ({} step(s) run){}",
        v["workflow"].as_str().unwrap_or_default(),
        s["state"].as_str().unwrap_or_default(),
        match (
            s["step"].as_str(),
            s["error"].as_str().or(s["reason"].as_str())
        ) {
            (Some(step), Some(e)) => format!(" at {step}: {e}"),
            _ => String::new(),
        },
        r["steps_run"],
        v["job_id"]
            .as_i64()
            .map(|j| format!(", job #{j}"))
            .unwrap_or_default()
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
    if r["trace"].is_array() {
        t.push("  trace:".into());
        t.extend(trace_lines(&r["trace"]));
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
                    format!("{name:?} is not a passive workflow"),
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
            return "no passive workflows".to_string();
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

async fn triggers(cmd: TriggersCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let current = parse(
        c.workflow_triggers_get(pb::WorkflowListRequest {})
            .await
            .map_err(st)?
            .into_inner(),
    )?;
    let mut list: Vec<Value> = current["triggers"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|t| {
            let mut o = serde_json::Map::new();
            for k in TRIGGER_FIELDS {
                if let Some(v) = t.get(k) {
                    o.insert(k.to_string(), v.clone());
                }
            }
            Value::Object(o)
        })
        .collect();
    let find = |list: &mut Vec<Value>, id: &str| -> Result<usize, Error> {
        list.iter().position(|t| t["id"] == id).ok_or_else(|| {
            Error::new(
                oxytalon_model::ErrorCode::NotFound,
                format!("no trigger {id:?}"),
            )
        })
    };
    let next = match cmd {
        TriggersCmd::List => None,
        TriggersCmd::Add {
            id,
            workflow,
            on,
            when,
            check,
            severity,
            kinds,
            states,
            max_runs_per_hour,
            disabled,
        } => {
            let mut t = json!({ "id": id, "workflow": workflow, "on": on, "enabled": !disabled });
            if let Some(w) = when {
                t["when"] = json!(w);
            }
            if let Some(v) = check {
                t["check"] = json!(v);
            }
            if let Some(v) = severity {
                t["severity"] = json!(v);
            }
            if !kinds.is_empty() {
                t["kinds"] = json!(kinds);
            }
            if !states.is_empty() {
                t["states"] = json!(states);
            }
            if let Some(n) = max_runs_per_hour {
                t["max_runs_per_hour"] = json!(n);
            }
            match list.iter_mut().find(|x| x["id"] == id.as_str()) {
                Some(x) => *x = t,
                None => list.push(t),
            }
            Some(list)
        }
        TriggersCmd::Rm { id } => {
            let i = find(&mut list, &id)?;
            list.remove(i);
            Some(list)
        }
        TriggersCmd::Enable { id } => {
            let i = find(&mut list, &id)?;
            list[i]["enabled"] = json!(true);
            Some(list)
        }
        TriggersCmd::Disable { id } => {
            let i = find(&mut list, &id)?;
            list[i]["enabled"] = json!(false);
            Some(list)
        }
        TriggersCmd::Pin => Some(list),
        TriggersCmd::Clear => Some(Vec::new()),
    };
    let v = match next {
        None => current,
        Some(list) => parse(
            c.workflow_triggers_set(pb::WorkflowTriggersSetRequest {
                triggers_json: Value::Array(list).to_string(),
            })
            .await
            .map_err(st)?
            .into_inner(),
        )?,
    };
    out.ok(&v, || {
        let list = v["triggers"].as_array().cloned().unwrap_or_default();
        if list.is_empty() {
            return "no triggers".to_string();
        }
        list.iter()
            .map(|t| {
                let s = &t["stats"];
                let skipped: u64 = s["skipped"]
                    .as_object()
                    .map(|m| m.values().filter_map(Value::as_u64).sum())
                    .unwrap_or(0);
                let mut line = format!(
                    "{}  on {} -> {}{}  approval {}  started {} held {} skipped {}",
                    t["id"].as_str().unwrap_or_default(),
                    t["on"].as_str().unwrap_or_default(),
                    t["workflow"].as_str().unwrap_or_default(),
                    if t["enabled"] == false { " (off)" } else { "" },
                    t["approval"].as_str().unwrap_or("-"),
                    s["started"].as_u64().unwrap_or(0),
                    s["held"].as_u64().unwrap_or(0),
                    skipped,
                );
                if let Some(w) = t["when"].as_str() {
                    line.push_str(&format!("\n    when {w}"));
                }
                if t["stale"] == true {
                    line.push_str("\n    stale: the workflow changed; `workflow triggers pin` runs the new definition");
                }
                if t["missing"] == true {
                    line.push_str("\n    the workflow is missing");
                }
                if let Some(n) = s["last_note"].as_str() {
                    line.push_str(&format!("\n    last: {}", clip(n, 200)));
                }
                line
            })
            .collect::<Vec<_>>()
            .join("\n")
    });
    Ok(())
}
