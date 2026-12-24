//! `oxytalon pipe`: external command-line tools a message or a selection is
//! piped through and back, like Burp's Piper extension. The tools are saved
//! in the project (setting `pipes.tools`) and run by the daemon, on its host,
//! once a person allows it (`pipe allow on`).

use std::io::{Read, Write};
use std::path::PathBuf;

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::{Error, ErrorCode};
use serde_json::{Value, json};

use super::{Output, st};

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum PipeCmd {
    /// The saved tools, and whether they may run.
    List,
    /// One tool's definition as JSON.
    Show { id: String },
    /// Add a tool, or replace the one with the same id:
    /// `pipe add jq -- jq .data`, or `pipe add up --shell "tr a-z A-Z"`.
    Add {
        /// Stable id, a-z, 0-9 and -.
        id: String,
        /// The menu entry (default: the id).
        #[arg(long)]
        title: Option<String>,
        /// What of a whole message the tool gets, and its output replaces:
        /// body (decoded; default), head or message.
        #[arg(long, value_parser = ["body", "head", "message"])]
        part: Option<String>,
        /// Seconds before it is killed (default 10, at most 120).
        #[arg(long)]
        timeout: Option<u32>,
        /// A command for the host's shell instead of a program, for
        /// pipelines and redirections; the input is on stdin.
        #[arg(long, conflicts_with = "program")]
        shell: Option<String>,
        /// The program and its arguments, started without a shell. `{file}`
        /// is a temporary file holding the input (else it is on stdin),
        /// `{url}` the message's URL.
        #[arg(last = true)]
        program: Vec<String>,
    },
    /// Remove a tool.
    Rm { id: String },
    /// Switch a tool on.
    Enable { id: String },
    /// Switch a tool off (it stays saved).
    Disable { id: String },
    /// Every tool as JSON (to edit and import).
    Export {
        /// Write to this file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Read tools from a JSON file (a list, or one tool) and add them,
    /// replacing those with the same id. Look at what they run first.
    Import { file: PathBuf },
    /// Whether tools may run on the daemon's host: `show`, `on` or `off`
    /// (off by default; only a person switches it; agents never run them).
    Allow {
        #[arg(value_parser = ["show", "on", "off"])]
        state: String,
    },
    /// Run a tool and print its output.
    Run {
        id: String,
        /// On a stored flow's request (or with --response, its response).
        #[arg(long, conflicts_with = "input")]
        flow: Option<i64>,
        #[arg(long, requires = "flow")]
        response: bool,
        /// On this file (`-`: standard input).
        #[arg(long = "in")]
        input: Option<PathBuf>,
        /// The file is a whole message: the tool gets its part of it and the
        /// message is printed with the output in place.
        #[arg(long, requires = "input")]
        message: bool,
        /// The URL for `{url}`, with --in.
        #[arg(long, requires = "input")]
        url: Option<String>,
        /// Write the output to this file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn parse(json: &str) -> Result<Value, Error> {
    serde_json::from_str(json).map_err(|e| Error::internal(e.to_string()))
}

async fn get(c: &mut Client) -> Result<Value, Error> {
    let r = c
        .get_pipes(pb::PipesJsonRequest { json: "{}".into() })
        .await
        .map_err(st)?;
    parse(&r.into_inner().json)
}

async fn set(c: &mut Client, body: Value) -> Result<Value, Error> {
    let r = c
        .set_pipes(pb::PipesJsonRequest {
            json: body.to_string(),
        })
        .await
        .map_err(st)?;
    parse(&r.into_inner().json)
}

fn tools_of(v: &Value) -> Vec<Value> {
    v["tools"].as_array().cloned().unwrap_or_default()
}

fn missing(id: &str) -> Error {
    Error::new(ErrorCode::NotFound, format!("no external tool {id:?}"))
}

fn upsert(list: &mut Vec<Value>, tool: Value) {
    match list.iter_mut().find(|t| t["id"] == tool["id"]) {
        Some(t) => *t = tool,
        None => list.push(tool),
    }
}

pub(crate) async fn pipe(cmd: PipeCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        PipeCmd::List => {
            let v = get(c).await?;
            out.ok(&v, || human_list(&v));
        }
        PipeCmd::Show { id } => {
            let t = tools_of(&get(c).await?)
                .into_iter()
                .find(|t| t["id"] == id.as_str())
                .ok_or_else(|| missing(&id))?;
            out.ok(&t, || serde_json::to_string_pretty(&t).unwrap_or_default());
        }
        PipeCmd::Add {
            id,
            title,
            part,
            timeout,
            shell,
            program,
        } => {
            let mut tool = json!({"id": id, "title": title.unwrap_or_else(|| id.clone())});
            match shell {
                Some(s) => tool["command"] = json!(s),
                None => tool["args"] = json!(program),
            }
            if let Some(p) = part {
                tool["part"] = json!(p);
            }
            if let Some(t) = timeout {
                tool["timeout_s"] = json!(t);
            }
            let mut list = tools_of(&get(c).await?);
            upsert(&mut list, tool);
            let v = set(c, json!({"tools": list})).await?;
            out.ok(&v, || format!("tool {id} saved\n{}", human_list(&v)));
        }
        PipeCmd::Rm { id } => {
            let mut list = tools_of(&get(c).await?);
            let before = list.len();
            list.retain(|t| t["id"] != id.as_str());
            if list.len() == before {
                return Err(missing(&id));
            }
            let v = set(c, json!({"tools": list})).await?;
            out.ok(&v, || format!("tool {id} removed"));
        }
        PipeCmd::Enable { id } => toggle(c, out, &id, true).await?,
        PipeCmd::Disable { id } => toggle(c, out, &id, false).await?,
        PipeCmd::Export { out: file } => {
            let list = tools_of(&get(c).await?);
            let text = serde_json::to_string_pretty(&list).unwrap_or_default();
            match file {
                Some(f) => {
                    write_file(&f, format!("{text}\n").as_bytes())?;
                    out.ok(&json!({"written": f, "tools": list.len()}), || {
                        format!("{} tools written to {}", list.len(), f.display())
                    });
                }
                None => out.ok(&list, || text.clone()),
            }
        }
        PipeCmd::Import { file } => {
            let bad = |e: String| Error::invalid(format!("{}: {e}", file.display()));
            let text = std::fs::read_to_string(&file).map_err(|e| bad(e.to_string()))?;
            let given = match serde_json::from_str(&text).map_err(|e| bad(e.to_string()))? {
                Value::Array(a) => a,
                one @ Value::Object(_) => vec![one],
                _ => return Err(bad("expected a tool or a list of tools".into())),
            };
            let mut list = tools_of(&get(c).await?);
            let n = given.len();
            for t in given {
                upsert(&mut list, t);
            }
            let v = set(c, json!({"tools": list})).await?;
            out.ok(&v, || format!("{n} tools imported\n{}", human_list(&v)));
        }
        PipeCmd::Allow { state } => {
            let v = match state.as_str() {
                "show" => get(c).await?,
                on => set(c, json!({"allow": on == "on"})).await?,
            };
            let on = v["allowed"].as_bool() == Some(true);
            out.ok(&json!({"allowed": on}), || allowed_line(on).to_string());
        }
        PipeCmd::Run {
            id,
            flow,
            response,
            input,
            message,
            url,
            out: file,
        } => {
            let mut req = json!({"tool": id});
            match (flow, input) {
                (Some(f), _) => {
                    req["flow"] = json!(f);
                    req["response"] = json!(response);
                }
                (None, Some(path)) => {
                    let key = if message { "message" } else { "data" };
                    req[key] = json!(super::grpc::b64(&read_input(&path)?));
                    if let Some(u) = url {
                        req["url"] = json!(u);
                    }
                }
                (None, None) => {
                    return Err(Error::invalid("give --flow ID or --in FILE"));
                }
            }
            let r = c
                .run_pipe(pb::PipesJsonRequest {
                    json: req.to_string(),
                })
                .await
                .map_err(st)?;
            let v = parse(&r.into_inner().json)?;
            if let Some(e) = v["error"].as_str() {
                return Err(Error::invalid(format!("tool {id}: {e}")));
            }
            let bytes = match (v["text"].as_str(), v["base64"].as_str()) {
                (Some(t), _) => t.as_bytes().to_vec(),
                (None, Some(b)) => {
                    oxytalon_codec::text::base64_decode(b.as_bytes(), false)
                        .map_err(|_| Error::internal("the output is not base64"))?
                        .bytes
                }
                _ => Vec::new(),
            };
            match file {
                Some(f) => {
                    write_file(&f, &bytes)?;
                    out.ok(&json!({"written": f, "length": bytes.len()}), || {
                        format!("{} bytes written to {}", bytes.len(), f.display())
                    });
                }
                None => out.ok(&v, || {
                    let mut s = String::from_utf8_lossy(&bytes).into_owned();
                    for n in v["notes"].as_array().into_iter().flatten() {
                        s.push_str(&format!("\n(note: {})", n.as_str().unwrap_or("")));
                    }
                    s
                }),
            }
        }
    }
    Ok(())
}

fn read_input(path: &std::path::Path) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::new();
    let r = if path.as_os_str() == "-" {
        std::io::stdin().lock().read_to_end(&mut buf)
    } else {
        std::fs::File::open(path).and_then(|mut f| f.read_to_end(&mut buf))
    };
    r.map_err(|e| Error::invalid(format!("{}: {e}", path.display())))?;
    Ok(buf)
}

fn write_file(path: &std::path::Path, bytes: &[u8]) -> Result<(), Error> {
    std::fs::File::create(path)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|e| Error::internal(format!("{}: {e}", path.display())))
}

async fn toggle(c: &mut Client, out: &Output, id: &str, on: bool) -> Result<(), Error> {
    let mut list = tools_of(&get(c).await?);
    let t = list
        .iter_mut()
        .find(|t| t["id"] == id)
        .ok_or_else(|| missing(id))?;
    t["enabled"] = json!(on);
    let v = set(c, json!({"tools": list})).await?;
    out.ok(&v, || {
        format!("tool {id} {}", if on { "enabled" } else { "disabled" })
    });
    Ok(())
}

fn allowed_line(on: bool) -> &'static str {
    if on {
        "external tools: allowed (run on the daemon's host, never for agents)"
    } else {
        "external tools: off (switch on with: oxytalon pipe allow on)"
    }
}

fn human_list(v: &Value) -> String {
    let mut s = allowed_line(v["allowed"].as_bool() == Some(true)).to_string();
    let tools = tools_of(v);
    if tools.is_empty() {
        s.push_str("\nno tools yet; for example: oxytalon pipe add jq -- jq .");
    }
    for t in tools {
        let runs = match t["command"].as_str() {
            Some(c) => format!("shell: {c}"),
            None => t["args"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" "),
        };
        s.push_str(&format!(
            "\n{} {:<16} {:<20} {:<8} {runs}",
            if t["enabled"].as_bool().unwrap_or(true) {
                "on "
            } else {
                "off"
            },
            t["id"].as_str().unwrap_or(""),
            t["title"].as_str().unwrap_or(""),
            t["part"].as_str().unwrap_or("body"),
        ));
    }
    s
}
