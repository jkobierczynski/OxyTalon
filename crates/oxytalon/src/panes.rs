//! `oxytalon panes`: message panes (like Caido's Panes plugin), view tabs
//! of the project's own on HTTP messages. Each pane takes part of a message,
//! runs it through Decoder steps, a JSON path, a regex or a header (and an
//! optional offline workflow) and shows the result. Kept in the daemon
//! (setting `panes.defs`), so the desktop shows the same tabs.

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum PanesCmd {
    /// The panes in effect (the defaults while none are saved).
    List,
    /// One pane's definition as JSON.
    Show { id: String },
    /// Add a pane, or replace the one with the same id.
    Add {
        /// Stable id, a-z, 0-9 and -.
        id: String,
        /// The tab's title.
        #[arg(long)]
        title: String,
        /// request, request_head, request_body, response, response_head or
        /// response_body.
        #[arg(long)]
        input: String,
        /// A flow query: the tab shows only on messages it matches.
        #[arg(long)]
        when: Option<String>,
        /// A step, in order: `decode:CODEC`, `encode:CODEC`, `json:PATH`,
        /// `regex:PATTERN` (group 1 when it has one, else the match),
        /// `header:NAME`, `pretty` or `shell:COMMAND` (run by the daemon
        /// host's shell, input on stdin; needs `panes shell on`). Repeat
        /// for more.
        #[arg(long = "step")]
        steps: Vec<String>,
        /// A saved workflow run offline on the steps' result.
        #[arg(long)]
        workflow: Option<String>,
        /// Views to show in: history, sitemap, replay, intercept, fuzzer
        /// (default: all).
        #[arg(long = "show-in", value_delimiter = ',')]
        show_in: Vec<String>,
        /// text (default), json or hex.
        #[arg(long)]
        render: Option<String>,
    },
    /// Remove a pane.
    Rm { id: String },
    /// Switch a pane on.
    Enable { id: String },
    /// Switch a pane off (it stays saved).
    Disable { id: String },
    /// Every pane as JSON (to edit and import).
    Export {
        /// Write to this file instead of stdout.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Read panes from a JSON file (a list, or one pane) and add them,
    /// replacing those with the same id.
    Import {
        file: std::path::PathBuf,
        /// Replace every pane with the file's.
        #[arg(long)]
        replace: bool,
    },
    /// Back to the default panes.
    Reset,
    /// Whether panes may run shell commands on the daemon's host: `show`,
    /// `on` or `off` (off by default; only a person can switch it; agents
    /// never run them).
    Shell {
        #[arg(value_parser = ["show", "on", "off"])]
        state: String,
    },
    /// Run the panes on a stored flow and print what each shows.
    Run {
        #[arg(long)]
        flow: i64,
        /// Only these panes.
        #[arg(long = "pane")]
        panes: Vec<String>,
        /// Only panes shown in this view.
        #[arg(long)]
        location: Option<String>,
        /// List panes with nothing to show too, with the reason.
        #[arg(long)]
        all: bool,
    },
}

async fn get(c: &mut Client) -> Result<Value, Error> {
    let r = c
        .get_message_panes(pb::PanesJsonRequest { json: "{}".into() })
        .await
        .map_err(st)?
        .into_inner();
    serde_json::from_str(&r.json).map_err(|e| Error::internal(e.to_string()))
}

async fn set(c: &mut Client, body: Value) -> Result<Value, Error> {
    let r = c
        .set_message_panes(pb::PanesJsonRequest {
            json: body.to_string(),
        })
        .await
        .map_err(st)?
        .into_inner();
    serde_json::from_str(&r.json).map_err(|e| Error::internal(e.to_string()))
}

fn panes_of(v: &Value) -> Vec<Value> {
    v["panes"].as_array().cloned().unwrap_or_default()
}

/// A `--step` as the JSON step it stands for.
pub(crate) fn step(s: &str) -> Result<Value, Error> {
    let (op, arg) = s.split_once(':').unwrap_or((s, ""));
    let need = |what: &str| {
        if arg.is_empty() {
            Err(Error::invalid(format!(
                "--step {op}:{what}: give the {what}"
            )))
        } else {
            Ok(())
        }
    };
    Ok(match op {
        "decode" | "encode" => {
            need("CODEC")?;
            json!({"op": op, "codec": arg})
        }
        "json" | "json_path" => {
            need("PATH")?;
            json!({"op": "json_path", "path": arg})
        }
        "regex" => {
            need("PATTERN")?;
            let groups = regex_groups(arg);
            json!({"op": "regex", "pattern": arg, "group": usize::from(groups > 0)})
        }
        "header" => {
            need("NAME")?;
            json!({"op": "header", "name": arg})
        }
        "pretty" | "pretty_json" => json!({"op": "pretty_json"}),
        "shell" => {
            need("COMMAND")?;
            json!({"op": "shell", "command": arg})
        }
        _ => {
            return Err(Error::invalid(format!(
                "unknown step {op:?}; one of decode:, encode:, json:, regex:, header:, pretty, shell:"
            )));
        }
    })
}

/// Capture groups in a pattern (a rough count: unescaped `(` not followed
/// by `?`, plus named groups).
fn regex_groups(p: &str) -> usize {
    let b = p.as_bytes();
    let mut n = 0;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'(' if b.get(i + 1) != Some(&b'?')
                || p[i..].starts_with("(?P<")
                || p[i..].starts_with("(?<") =>
            {
                n += 1
            }
            _ => {}
        }
        i += 1;
    }
    n
}

fn upsert(list: &mut Vec<Value>, pane: Value) {
    let id = pane["id"].clone();
    match list.iter_mut().find(|p| p["id"] == id) {
        Some(p) => *p = pane,
        None => list.push(pane),
    }
}

pub(crate) async fn panes(cmd: PanesCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        PanesCmd::List => {
            let v = get(c).await?;
            out.ok(&v, || human_list(&v));
        }
        PanesCmd::Show { id } => {
            let v = get(c).await?;
            let p = panes_of(&v)
                .into_iter()
                .find(|p| p["id"] == id.as_str())
                .ok_or_else(|| {
                    Error::new(
                        oxytalon_model::ErrorCode::NotFound,
                        format!("no pane {id:?}"),
                    )
                })?;
            out.ok(&p, || serde_json::to_string_pretty(&p).unwrap_or_default());
        }
        PanesCmd::Add {
            id,
            title,
            input,
            when,
            steps,
            workflow,
            show_in,
            render,
        } => {
            let mut pane = json!({"id": id, "title": title, "input": input});
            if let Some(w) = when {
                pane["when"] = json!(w);
            }
            pane["steps"] = Value::Array(steps.iter().map(|s| step(s)).collect::<Result<_, _>>()?);
            if let Some(w) = workflow {
                pane["workflow"] = json!(w);
            }
            if !show_in.is_empty() {
                pane["show_in"] = json!(show_in);
            }
            if let Some(r) = render {
                pane["render"] = json!(r);
            }
            let mut list = panes_of(&get(c).await?);
            upsert(&mut list, pane);
            let v = set(c, json!({"panes": list})).await?;
            out.ok(&v, || format!("pane {id} saved\n{}", human_list(&v)));
        }
        PanesCmd::Rm { id } => {
            let mut list = panes_of(&get(c).await?);
            let before = list.len();
            list.retain(|p| p["id"] != id.as_str());
            if list.len() == before {
                return Err(Error::new(
                    oxytalon_model::ErrorCode::NotFound,
                    format!("no pane {id:?}"),
                ));
            }
            let v = set(c, json!({"panes": list})).await?;
            out.ok(&v, || format!("pane {id} removed"));
        }
        PanesCmd::Enable { id } => toggle(c, out, &id, true).await?,
        PanesCmd::Disable { id } => toggle(c, out, &id, false).await?,
        PanesCmd::Export { out: file } => {
            let v = get(c).await?;
            let list = Value::Array(panes_of(&v));
            let text = serde_json::to_string_pretty(&list).unwrap_or_default();
            match file {
                Some(f) => {
                    std::fs::write(&f, format!("{text}\n"))
                        .map_err(|e| Error::internal(format!("{}: {e}", f.display())))?;
                    out.ok(
                        &json!({"written": f, "panes": list.as_array().map_or(0, Vec::len)}),
                        || {
                            format!(
                                "{} panes written to {}",
                                list.as_array().map_or(0, Vec::len),
                                f.display()
                            )
                        },
                    );
                }
                None => out.ok(&list, || text.clone()),
            }
        }
        PanesCmd::Import { file, replace } => {
            let text = std::fs::read_to_string(&file)
                .map_err(|e| Error::invalid(format!("{}: {e}", file.display())))?;
            let given: Value = serde_json::from_str(&text)
                .map_err(|e| Error::invalid(format!("{}: {e}", file.display())))?;
            let given = match given {
                Value::Array(a) => a,
                Value::Object(ref o) if o.contains_key("panes") => {
                    given["panes"].as_array().cloned().unwrap_or_default()
                }
                one @ Value::Object(_) => vec![one],
                _ => return Err(Error::invalid("expected a pane or a list of panes")),
            };
            let mut list = if replace {
                Vec::new()
            } else {
                panes_of(&get(c).await?)
            };
            let n = given.len();
            for p in given {
                upsert(&mut list, p);
            }
            let v = set(c, json!({"panes": list})).await?;
            out.ok(&v, || format!("{n} panes imported\n{}", human_list(&v)));
        }
        PanesCmd::Reset => {
            let v = set(c, json!({"reset": true})).await?;
            out.ok(&v, || format!("back to the defaults\n{}", human_list(&v)));
        }
        PanesCmd::Shell { state } => {
            let v = match state.as_str() {
                "show" => get(c).await?,
                on => set(c, json!({"shell": on == "on"})).await?,
            };
            let on = v["shell_enabled"].as_bool() == Some(true);
            out.ok(&json!({"shell_enabled": on}), || {
                if on {
                    "shell commands in panes: on (run on the daemon's host, never for agents)"
                        .to_string()
                } else {
                    "shell commands in panes: off".to_string()
                }
            });
        }
        PanesCmd::Run {
            flow,
            panes,
            location,
            all,
        } => {
            let mut req = json!({"flow": flow, "only": panes, "include_empty": all});
            if let Some(l) = location {
                req["location"] = json!(l);
            }
            let r = c
                .run_message_panes(pb::PanesJsonRequest {
                    json: req.to_string(),
                })
                .await
                .map_err(st)?
                .into_inner();
            let v: Value =
                serde_json::from_str(&r.json).map_err(|e| Error::internal(e.to_string()))?;
            out.ok(&v, || human_run(&v));
        }
    }
    Ok(())
}

async fn toggle(c: &mut Client, out: &Output, id: &str, on: bool) -> Result<(), Error> {
    let mut list = panes_of(&get(c).await?);
    let p = list.iter_mut().find(|p| p["id"] == id).ok_or_else(|| {
        Error::new(
            oxytalon_model::ErrorCode::NotFound,
            format!("no pane {id:?}"),
        )
    })?;
    p["enabled"] = json!(on);
    let v = set(c, json!({"panes": list})).await?;
    out.ok(&v, || {
        format!("pane {id} {}", if on { "enabled" } else { "disabled" })
    });
    Ok(())
}

fn human_list(v: &Value) -> String {
    let mut s = String::new();
    if v["shell_enabled"].as_bool() == Some(true) {
        s.push_str("(shell commands: on)\n");
    }
    if v["is_default"].as_bool() == Some(true) {
        s.push_str("(the defaults: nothing saved)\n");
    }
    for p in panes_of(v) {
        let on = p["enabled"].as_bool().unwrap_or(true);
        let steps: Vec<String> = p["steps"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|st| {
                        let op = st["op"].as_str().unwrap_or("?");
                        let arg = ["codec", "path", "pattern", "name", "command"]
                            .iter()
                            .find_map(|k| st[*k].as_str())
                            .unwrap_or("");
                        if arg.is_empty() {
                            op.to_string()
                        } else {
                            format!("{op} {arg}")
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut chain = steps.join(" → ");
        if let Some(w) = p["workflow"].as_str() {
            chain.push_str(&format!(" → workflow {w}"));
        }
        s.push_str(&format!(
            "{} {:<16} {:<20} {:<14} {}\n",
            if on { "on " } else { "off" },
            p["id"].as_str().unwrap_or(""),
            p["title"].as_str().unwrap_or(""),
            p["input"].as_str().unwrap_or(""),
            chain
        ));
        if let Some(w) = p["when"].as_str() {
            s.push_str(&format!("    when {w}\n"));
        }
    }
    s.trim_end().to_string()
}

fn human_run(v: &Value) -> String {
    let panes = v["panes"].as_array().cloned().unwrap_or_default();
    if panes.is_empty() {
        return "no pane has anything to show for this flow".into();
    }
    let mut s = String::new();
    for p in panes {
        s.push_str(&format!(
            "== {} ({}, {}) ==\n",
            p["title"].as_str().unwrap_or(""),
            p["id"].as_str().unwrap_or(""),
            p["state"].as_str().unwrap_or("")
        ));
        if let Some(t) = p["text"].as_str() {
            s.push_str(t);
            s.push('\n');
        } else if let Some(b) = p["base64"].as_str() {
            s.push_str(&format!("(binary, base64) {b}\n"));
        }
        if let Some(e) = p["error"].as_str() {
            s.push_str(&format!("error: {e}\n"));
        }
        if let Some(r) = p["reason"].as_str() {
            s.push_str(&format!("nothing to show: {r}\n"));
        }
        for n in p["notes"].as_array().into_iter().flatten() {
            if let Some(n) = n.as_str() {
                s.push_str(&format!("note: {n}\n"));
            }
        }
    }
    s.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_parse_into_their_json() {
        assert_eq!(
            step("decode:jwt").unwrap(),
            json!({"op": "decode", "codec": "jwt"})
        );
        assert_eq!(step("json:$.a[0]").unwrap()["path"], "$.a[0]");
        assert_eq!(step("regex:token=(\\w+)").unwrap()["group"], 1);
        assert_eq!(step("regex:\\(x\\)").unwrap()["group"], 0);
        assert_eq!(step("regex:(?i)abc").unwrap()["group"], 0);
        assert_eq!(step("pretty").unwrap(), json!({"op": "pretty_json"}));
        assert!(step("decode").is_err());
        assert_eq!(
            step("shell:jq .a").unwrap(),
            json!({"op": "shell", "command": "jq .a"})
        );
        assert!(step("shell").is_err());
        assert!(step("nope:x").is_err());
    }
}
