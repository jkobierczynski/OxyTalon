//! `oxytalon console`: streaming shell consoles on the daemon's host. A
//! person starts a long-running command and watches its output stream live,
//! with a Stop. Person-only, off unless switched on (`console allow on`),
//! never available to agents.

use std::io::Write;
use std::time::Duration;

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum ConsoleCmd {
    /// Run a command and stream its output until it ends (Ctrl-C stops it).
    Run {
        /// The command, run by the daemon host's shell.
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// Every console and whether consoles are switched on.
    List,
    /// Print a console's output so far.
    Log { id: u64 },
    /// Stop a console, killing its process.
    Stop { id: u64 },
    /// Whether workflows and the CLI may open consoles on the daemon's host:
    /// `show`, `on` or `off` (off by default; only a person switches it;
    /// agents never open one).
    Allow {
        #[arg(value_parser = ["show", "on", "off"])]
        state: String,
    },
}

async fn call(c: &mut Client, which: &str, body: Value) -> Result<Value, Error> {
    let req = || pb::ConsoleJsonRequest {
        json: body.to_string(),
    };
    let r = match which {
        "list" => c.console_list(req()).await,
        "get" => c.console_get(req()).await,
        "start" => c.console_start(req()).await,
        "stop" => c.console_stop(req()).await,
        "shell" => c.console_shell_set(req()).await,
        _ => unreachable!("unknown console call {which}"),
    };
    let r = r.map_err(st)?.into_inner();
    serde_json::from_str(&r.json).map_err(|e| Error::internal(e.to_string()))
}

/// Print a console's new chunks, return the sequence number to poll next.
fn drain(v: &Value, out: &Output) -> u64 {
    if let Some(chunks) = v["chunks"].as_array() {
        for ch in chunks {
            let text = ch["text"].as_str().unwrap_or("");
            if out.json {
                println!("{}", json!({ "stream": ch["stream"], "text": text }));
            } else if ch["stream"] == "stderr" {
                eprint!("{text}");
                let _ = std::io::stderr().flush();
            } else {
                print!("{text}");
                let _ = std::io::stdout().flush();
            }
        }
    }
    v["next_seq"].as_u64().unwrap_or(0)
}

pub(crate) async fn console(cmd: ConsoleCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        ConsoleCmd::Allow { state } => {
            let v = match state.as_str() {
                "show" => call(c, "list", json!({})).await?,
                on => call(c, "shell", json!({ "enabled": on == "on" })).await?,
            };
            let on = v["shell_enabled"].as_bool().unwrap_or(false);
            out.ok(&v, || {
                format!("consoles are {}", if on { "on" } else { "off" })
            });
        }
        ConsoleCmd::List => {
            let v = call(c, "list", json!({})).await?;
            out.ok(&v, || human_list(&v));
        }
        ConsoleCmd::Log { id } => {
            let v = call(c, "get", json!({ "id": id, "after": 0 })).await?;
            if out.json {
                out.ok(&v, String::new);
            } else {
                drain(&v, out);
                println!("\n[{}]", v["info"]["state"].as_str().unwrap_or("?"));
            }
        }
        ConsoleCmd::Stop { id } => {
            let v = call(c, "stop", json!({ "id": id })).await?;
            out.ok(&v, || format!("stopped console #{id}"));
        }
        ConsoleCmd::Run { command } => {
            let command = command.join(" ");
            let info = call(c, "start", json!({ "command": command })).await?;
            let id = info["id"].as_u64().unwrap_or(0);
            if !out.json {
                eprintln!("console #{id}: {command}");
            }
            let mut after = 0u64;
            let mut stopping = false;
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c(), if !stopping => {
                        stopping = true;
                        if !out.json {
                            eprintln!("\n[stopping console #{id}]");
                        }
                        let _ = call(c, "stop", json!({ "id": id })).await;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                }
                let v = call(c, "get", json!({ "id": id, "after": after })).await?;
                after = drain(&v, out);
                let state = v["info"]["state"].as_str().unwrap_or("running").to_string();
                if state != "running" {
                    if out.json {
                        out.ok(&v["info"], String::new);
                    } else {
                        let exit = v["info"]["exit"].as_i64();
                        match exit {
                            Some(code) => eprintln!("[{state}, exit {code}]"),
                            None => eprintln!("[{state}]"),
                        }
                    }
                    break;
                }
            }
        }
    }
    Ok(())
}

fn human_list(v: &Value) -> String {
    let on = v["shell_enabled"].as_bool().unwrap_or(false);
    let mut out = format!("consoles are {}\n", if on { "on" } else { "off" });
    let consoles = v["consoles"].as_array().cloned().unwrap_or_default();
    if consoles.is_empty() {
        out.push_str("(no consoles)");
        return out;
    }
    for ch in consoles {
        out.push_str(&format!(
            "#{}  {}  {}\n",
            ch["id"].as_u64().unwrap_or(0),
            ch["state"].as_str().unwrap_or("?"),
            ch["command"].as_str().unwrap_or(""),
        ));
    }
    out.trim_end().to_string()
}
