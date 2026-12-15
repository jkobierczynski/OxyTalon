//! `oxytalon api`: the API models OpenAPI and Swagger imports stored
//! (module `api`): list, show and remove; coverage from traffic, routes
//! nothing documents, rematching stored flows and a CSV export of the
//! coverage, and which operation a flow called. Scans take a model as
//! their target with `--api ID` (`active scan`, `smuggle scan`, `mine
//! start`, `templates run`). Only `api undocumented` sends (a job).

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum ApiCmd {
    /// The stored API models, newest first, with their servers.
    List,
    /// One model: its servers, security schemes and operations (with the
    /// seed flow each import built).
    Show {
        id: i64,
        /// Only these operations (key or operation id; repeatable).
        #[arg(long)]
        operation: Vec<String>,
        /// Only operations with this tag (repeatable).
        #[arg(long)]
        tag: Vec<String>,
        /// Only operations whose path template matches this glob (`/pets/*`).
        #[arg(long)]
        path: Option<String>,
        /// Print the whole model (schemas, parameters, responses) as JSON.
        #[arg(long)]
        model: bool,
    },
    /// Delete a stored model. Its import and seed flows stay.
    Rm { id: i64 },
    /// What traffic has tested: per operation hits, statuses, what sent
    /// them, parameters seen and attacked, and conformance.
    Coverage {
        id: i64,
        /// Only operations nothing has reached.
        #[arg(long)]
        untested: bool,
        /// Only operations with this tag (repeatable).
        #[arg(long)]
        tag: Vec<String>,
        /// Only operations whose path template matches this glob.
        #[arg(long)]
        path: Option<String>,
    },
    /// Requests to the model's hosts that match no operation, by inferred
    /// route, and JS Miner endpoints no operation documents.
    Unmatched {
        id: i64,
        /// Also routes only tools' probes reached (fuzzing, active scans).
        #[arg(long)]
        all_sources: bool,
        /// At most this many routes (default 1000).
        #[arg(long, default_value_t = 0)]
        limit: u32,
    },
    /// Match stored flows to the model again (the newest LIMIT flows to
    /// its hosts; default 20000).
    Rematch {
        id: i64,
        #[arg(long, default_value_t = 0)]
        limit: u32,
    },
    /// Which operation of each stored model a flow called (or the
    /// undocumented route it reached).
    Flow { flow: i64 },
    /// Probe the model's server for endpoints it does not document: other
    /// methods on documented paths, version siblings, nouns with common
    /// actions, format suffixes and old description documents. Judged with
    /// the host's not-found answers. Sends requests (a job).
    Undocumented {
        id: i64,
        /// The server's base URL; default the model's first server.
        #[arg(long)]
        server: Option<String>,
        /// Candidate kinds (repeat): method, version, action, suffix,
        /// description. Default: all.
        #[arg(long = "kind")]
        kinds: Vec<String>,
        /// Also POST, PUT, PATCH and DELETE on documented paths.
        #[arg(long)]
        include_unsafe: bool,
        /// Requests per second (default 10).
        #[arg(long)]
        rate: Option<f64>,
        /// Cap on requests (default 500; at most 5000).
        #[arg(long)]
        max_requests: Option<u64>,
        #[arg(long)]
        timeout_ms: Option<u64>,
        #[arg(long)]
        max_duration_ms: Option<u64>,
        /// Send with this session profile.
        #[arg(long, visible_alias = "profile")]
        session_profile: Option<String>,
        /// Show the plan (candidates by kind, unsafe ones by name) and send
        /// nothing.
        #[arg(long)]
        dry_run: bool,
        /// Start and return without waiting.
        #[arg(long)]
        no_wait: bool,
    },
    /// Write the coverage as CSV, one row per operation (`-` for stdout).
    ExportCoverage {
        id: i64,
        #[arg(long, default_value = "-")]
        out: String,
    },
    /// The authorization matrix: the expected policy, a run and its results.
    Authz {
        #[command(subcommand)]
        cmd: AuthzCmd,
    },
}

#[derive(Subcommand)]
pub(crate) enum AuthzCmd {
    /// The expected policy commands.
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// Run the matrix against the model's operations: every cell replays the
    /// identity's own captured request (or the import's seed request) and is
    /// compared with the reference identity's reply.
    Run {
        id: i64,
        /// Only these identities (a session profile name, or
        /// `unauthenticated`; repeatable). Default: the policy's, else every
        /// profile and `unauthenticated`.
        #[arg(long)]
        identity: Vec<String>,
        /// Only these operations (key or operation id; repeatable).
        #[arg(long)]
        operation: Vec<String>,
        /// Only operations with this tag (repeatable).
        #[arg(long)]
        tag: Vec<String>,
        /// Only operations whose path template matches this glob.
        #[arg(long)]
        api_path: Option<String>,
        /// Also operations that change data; their probes carry a
        /// non-existent object id, so they cannot touch real data.
        #[arg(long)]
        include_unsafe: bool,
        /// Requests per second (default 10).
        #[arg(long, default_value_t = 0.0)]
        rate: f64,
        /// The most requests to send (default 500).
        #[arg(long, default_value_t = 0)]
        max_requests: u64,
        /// Describe what would run; send nothing.
        #[arg(long)]
        dry_run: bool,
        /// Do not wait for the job to finish.
        #[arg(long)]
        no_wait: bool,
    },
    /// One finished run as a matrix: rows are operations, columns are
    /// identities, each cell its expectation and what actually happened.
    Matrix { job: i64 },
}

#[derive(Subcommand)]
pub(crate) enum PolicyCmd {
    /// Show the stored policy (or that none is saved), the identities a run
    /// would use, and every expected cell.
    Show { id: i64 },
    /// Set the policy from a JSON file (`-` for stdin).
    Set {
        id: i64,
        #[arg(long)]
        file: String,
    },
    /// Mark one cell by hand: this identity may (allow) or may not (deny)
    /// call this operation.
    Mark {
        id: i64,
        /// The operation key (`GET /pets/{petId}`).
        op: String,
        identity: String,
        #[arg(value_parser = ["allow", "deny"])]
        verdict: String,
    },
    /// Turn a finished run's actual outcomes into marks on the policy.
    Learn {
        id: i64,
        #[arg(long)]
        job: i64,
    },
    /// Clear the stored policy (the matrix then runs without one).
    Clear { id: i64 },
}

pub(crate) async fn api(cmd: ApiCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        ApiCmd::List => {
            let v = reply(c.list_apis(req(json!({}))).await)?;
            out.ok(&v, || list_text(&v));
        }
        ApiCmd::Show {
            id,
            operation,
            tag,
            path,
            model,
        } => {
            let filter = if operation.is_empty() && tag.is_empty() && path.is_none() {
                Value::Null
            } else {
                json!({
                    "operations": operation,
                    "tags": tag,
                    "path": path.unwrap_or_default(),
                })
            };
            let mut r = json!({ "id": id, "model": model });
            if !filter.is_null() {
                r["filter"] = filter;
            }
            let v = reply(c.get_api(req(r)).await)?;
            if model {
                out.ok(&v, || {
                    serde_json::to_string_pretty(&v["model"]).unwrap_or_default()
                });
            } else {
                out.ok(&v, || show_text(&v));
            }
        }
        ApiCmd::Rm { id } => {
            let v = reply(c.delete_api(req(json!({ "id": id }))).await)?;
            out.ok(&v, || {
                format!(
                    "Deleted API model {id} ({}); its import and seed flows stay.",
                    v["title"].as_str().unwrap_or("")
                )
            });
        }
        ApiCmd::Coverage {
            id,
            untested,
            tag,
            path,
        } => {
            let mut r = json!({ "id": id, "untested_only": untested });
            if !tag.is_empty() || path.is_some() {
                r["filter"] = json!({ "tags": tag, "path": path.unwrap_or_default() });
            }
            let v = reply(c.api_coverage(req(r)).await)?;
            out.ok(&v, || coverage_text(&v));
        }
        ApiCmd::Unmatched {
            id,
            all_sources,
            limit,
        } => {
            let r = json!({ "id": id, "all_sources": all_sources, "limit": limit });
            let v = reply(c.api_unmatched(req(r)).await)?;
            out.ok(&v, || unmatched_text(&v));
        }
        ApiCmd::Rematch { id, limit } => {
            let v = reply(
                c.api_rematch(req(json!({ "id": id, "limit": limit })))
                    .await,
            )?;
            out.ok(&v, || {
                format!(
                    "Matched {} of {} stored flow(s) to API {id}; {} new finding(s).",
                    v["matched"], v["flows"], v["new_findings"]
                )
            });
        }
        ApiCmd::Undocumented {
            id,
            server,
            kinds,
            include_unsafe,
            rate,
            max_requests,
            timeout_ms,
            max_duration_ms,
            session_profile,
            dry_run,
            no_wait,
        } => {
            let r = json!({
                "api": id,
                "server": server.unwrap_or_default(),
                "kinds": kinds,
                "include_unsafe": include_unsafe,
                "rate": rate.unwrap_or(0.0),
                "max_requests": max_requests.unwrap_or(0),
                "timeout_ms": timeout_ms.unwrap_or(0),
                "max_duration_ms": max_duration_ms.unwrap_or(0),
                "session_profile": session_profile,
                "dry_run": dry_run,
            });
            let job = c
                .start_api_undocumented(req(r))
                .await
                .map_err(st)?
                .into_inner();
            if dry_run || no_wait {
                out.ok(&job, || job_text(&job));
                return Ok(());
            }
            let job = wait_job(c, job.id).await?;
            out.ok(&job, || job_text(&job));
        }
        ApiCmd::Flow { flow } => {
            let v = reply(c.api_flow(req(json!({ "flow": flow }))).await)?;
            out.ok(&v, || flow_text(&v));
        }
        ApiCmd::ExportCoverage { id, out: path } => {
            let v = reply(c.api_coverage(req(json!({ "id": id }))).await)?;
            let csv = coverage_csv(&v);
            let rows = v["operations"].as_array().map_or(0, Vec::len);
            if path == "-" {
                print!("{csv}");
            } else {
                std::fs::write(&path, &csv)
                    .map_err(|e| Error::invalid(format!("cannot write {path}: {e}")))?;
                let note = json!({ "out": path, "operations": rows });
                out.ok(&note, || {
                    format!("Wrote the coverage of {rows} operation(s) to {path}.")
                });
            }
        }
        ApiCmd::Authz { cmd } => authz(cmd, c, out).await?,
    }
    Ok(())
}

/// A wait for one job, as `active scan` does it, keeping the JSON value.
async fn wait_job_value(c: &mut Client, id: i64) -> Result<Value, Error> {
    use std::io::IsTerminal;
    let tty = std::io::stderr().is_terminal();
    loop {
        let j = c
            .get_job(pb::GetJobRequest { id })
            .await
            .map_err(st)?
            .into_inner();
        if !matches!(j.state.as_str(), "queued" | "running" | "paused") {
            if tty {
                eprintln!();
            }
            return serde_json::to_value(&j).map_err(|e| Error::internal(e.to_string()));
        }
        if tty {
            eprint!("\rjob {id} {}: {} of {} units   ", j.state, j.sent, j.total);
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
}

async fn authz(cmd: AuthzCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        AuthzCmd::Policy { cmd } => {
            policy(cmd, c, out).await?;
        }
        AuthzCmd::Run {
            id,
            identity,
            operation,
            tag,
            api_path,
            include_unsafe,
            rate,
            max_requests,
            dry_run,
            no_wait,
        } => {
            let mut r = json!({
                "api": id,
                "identities": identity,
                "include_unsafe": include_unsafe,
                "rate": rate,
                "max_requests": max_requests,
                "dry_run": dry_run,
            });
            if !operation.is_empty() || !tag.is_empty() || api_path.is_some() {
                r["filter"] = json!({
                    "operations": operation,
                    "tags": tag,
                    "path": api_path.unwrap_or_default(),
                });
            }
            let v = reply(c.start_api_authz(req(r)).await)?;
            if dry_run || no_wait {
                out.ok(&v, || run_text(&v));
                return Ok(());
            }
            let job_id = v["id"].as_i64().unwrap_or(0);
            let done = wait_job_value(c, job_id).await?;
            let matrix = reply(c.api_authz_matrix(req(json!({ "job": job_id }))).await)?;
            out.ok(&matrix, || {
                format!("{}\n\n{}", run_text(&done), matrix_text(&matrix))
            });
        }
        AuthzCmd::Matrix { job } => {
            let v = reply(c.api_authz_matrix(req(json!({ "job": job }))).await)?;
            out.ok(&v, || matrix_text(&v));
        }
    }
    Ok(())
}

async fn policy(cmd: PolicyCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        PolicyCmd::Show { id } => {
            let v = reply(c.get_api_authz_policy(req(json!({ "id": id }))).await)?;
            out.ok(&v, || policy_text(&v));
        }
        PolicyCmd::Set { id, file } => {
            let text = if file == "-" {
                use std::io::Read;
                let mut s = String::new();
                std::io::stdin()
                    .read_to_string(&mut s)
                    .map_err(|e| Error::invalid(format!("cannot read stdin: {e}")))?;
                s
            } else {
                std::fs::read_to_string(&file)
                    .map_err(|e| Error::invalid(format!("cannot read {file}: {e}")))?
            };
            let policy: Value = serde_json::from_str(&text)
                .map_err(|e| Error::invalid(format!("the policy is not JSON: {e}")))?;
            let v = reply(
                c.set_api_authz_policy(req(json!({ "api": id, "policy": policy })))
                    .await,
            )?;
            out.ok(&v, || {
                format!(
                    "Saved the expected policy of API {id} ({} identities, {} rules, {} marks).",
                    v["policy"]["identities"].as_array().map_or(0, Vec::len),
                    v["policy"]["rules"].as_array().map_or(0, Vec::len),
                    v["policy"]["marks"].as_array().map_or(0, Vec::len)
                )
            });
        }
        PolicyCmd::Mark {
            id,
            op,
            identity,
            verdict,
        } => {
            // The stored policy, with the mark added.
            let current = reply(c.get_api_authz_policy(req(json!({ "id": id }))).await)?;
            let mut policy = current["policy"].clone();
            if policy.is_null() {
                policy = json!({});
            }
            let marks = policy["marks"].as_array().cloned().unwrap_or_default();
            let allow = verdict == "allow";
            let mut kept: Vec<Value> = marks
                .into_iter()
                .filter(|m| !(m["operation"] == op && m["identity"] == identity))
                .collect();
            kept.push(json!({ "operation": op, "identity": identity, "allow": allow }));
            policy["marks"] = Value::Array(kept);
            let v = reply(
                c.set_api_authz_policy(req(json!({ "api": id, "policy": policy })))
                    .await,
            )?;
            out.ok(&v, || {
                format!("Marked {op} as {verdict} for {identity:?} on API {id}.")
            });
        }
        PolicyCmd::Learn { id, job } => {
            let v = reply(
                c.learn_api_authz(req(json!({ "api": id, "job": job })))
                    .await,
            )?;
            out.ok(&v, || {
                format!(
                    "Learned {} mark(s) from job {} onto the policy of API {}.",
                    v["marked"], v["job"], v["api"]
                )
            });
        }
        PolicyCmd::Clear { id } => {
            let v = reply(
                c.set_api_authz_policy(req(json!({ "api": id, "policy": Value::Null })))
                    .await,
            )?;
            out.ok(&v, || format!("Cleared the expected policy of API {id}."));
        }
    }
    Ok(())
}

fn run_text(v: &Value) -> String {
    if v["state"] == "preview" {
        return format!(
            "preview: {} ({} request(s); nothing was sent)",
            v["message"].as_str().unwrap_or("authorization matrix"),
            v["total"]
        );
    }
    format!(
        "job {}: {} ({} of {})",
        v["id"],
        v["state"].as_str().unwrap_or(""),
        v["sent"],
        v["total"]
    )
}

fn matrix_text(v: &Value) -> String {
    use std::io::IsTerminal;
    let columns: Vec<&str> = v["identities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if !std::io::stdout().is_terminal() {
        return serde_json::to_string_pretty(v).unwrap_or_default();
    }
    let mut line = format!("{:<34}", "operation");
    for c in &columns {
        line.push_str(&format!("{c:>22}"));
    }
    line.push('\n');
    for row in v["rows"].as_array().into_iter().flatten() {
        line.push_str(&format!("{:<34}", row["operation"].as_str().unwrap_or("")));
        for c in &columns {
            let cell = &row["cells"][c];
            let text = if cell.is_null() {
                "-".to_string()
            } else {
                format!(
                    "{}/{}{}",
                    cell["expected"].as_str().unwrap_or("?"),
                    cell["actual"].as_str().unwrap_or("?"),
                    cell["finding"].as_str().map(|_| "!").unwrap_or("")
                )
            };
            line.push_str(&format!("{text:>22}"));
        }
        line.push('\n');
    }
    line
}

fn policy_text(v: &Value) -> String {
    let saved = v["saved"].as_bool() == Some(true);
    let mut lines = vec![format!(
        "API {}: policy {}",
        v["api"]["id"],
        if saved {
            "saved"
        } else {
            "not saved (severity stays Low)"
        }
    )];
    let ids: Vec<&str> = v["identities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    lines.push(format!("  identities: {}", ids.join(", ")));
    for c in v["cells"].as_array().into_iter().flatten() {
        lines.push(format!(
            "  {:<34} {:>10} <- {} ({})",
            c["operation"].as_str().unwrap_or(""),
            c["expect"].as_str().unwrap_or(""),
            c["source"].as_str().unwrap_or(""),
            c["identity"].as_str().unwrap_or(""),
        ));
    }
    lines.join("\n")
}

/// Join a JSON object's `key: n` pairs, or an array's items, with spaces.
fn pairs(v: &Value) -> String {
    match v {
        Value::Object(m) => m
            .iter()
            .map(|(k, n)| format!("{k}:{n}"))
            .collect::<Vec<_>>()
            .join(" "),
        Value::Array(a) => a
            .iter()
            .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string))
            .collect::<Vec<_>>()
            .join(" "),
        _ => String::new(),
    }
}

fn coverage_text(v: &Value) -> String {
    let t = &v["totals"];
    let mut out = format!(
        "{} of {} operation(s) tested ({}%), {} by tools; parameters seen {} of {}, attacked {}; {} with conformance issues\n",
        t["tested"],
        t["operations"],
        t["coverage_percent"],
        t["tested_by_tools"],
        t["parameters_seen"],
        t["parameters"],
        t["parameters_attacked"],
        t["nonconforming"]
    );
    for o in v["operations"].as_array().into_iter().flatten() {
        let mark = if o["tested"].as_bool() == Some(true) {
            "+"
        } else {
            "-"
        };
        out.push_str(&format!(
            "{mark} {:<40} hits {:<5} {}",
            o["key"].as_str().unwrap_or(""),
            o["hits"],
            pairs(&o["statuses"])
        ));
        let by = pairs(&o["components"]);
        if !by.is_empty() {
            out.push_str(&format!("  by {by}"));
        }
        let c = &o["conformance"];
        let undoc = pairs(&c["undocumented_statuses"]);
        if !undoc.is_empty() {
            out.push_str(&format!("  undocumented status {undoc}"));
        }
        let fields = pairs(&c["undeclared_fields"]);
        if !fields.is_empty() {
            out.push_str(&format!("  undeclared {fields}"));
        }
        if c["schema_violations"].as_u64().unwrap_or(0) > 0 {
            out.push_str(&format!("  schema violations {}", c["schema_violations"]));
        }
        out.push('\n');
    }
    out
}

fn flow_text(v: &Value) -> String {
    let list = v["matches"].as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        return format!(
            "flow {} matches no stored API model (try `api rematch ID`)",
            v["flow"]
        );
    }
    list.iter()
        .map(|m| {
            let api = format!(
                "API {} ({})",
                m["api"]["id"],
                m["api"]["title"].as_str().unwrap_or("")
            );
            let route = m["route"].as_str().unwrap_or("");
            let mut line = match m["kind"].as_str().unwrap_or("") {
                "operation" => format!("{api}: operation {route}"),
                "method" => format!("{api}: {route} (path documented, not this method)"),
                _ => format!("{api}: undocumented route {route}"),
            };
            let params = pairs(&m["params"]);
            if !params.is_empty() {
                line.push_str(&format!("  params {params}"));
            }
            let c = &m["conformance"];
            if c.is_object() {
                if c["undocumented_status"] == true {
                    line.push_str("  undocumented status");
                }
                let n = c["violations"].as_array().map_or(0, Vec::len);
                if n > 0 {
                    line.push_str(&format!("  {n} schema violation(s)"));
                }
                let f = pairs(&c["undeclared"]);
                if !f.is_empty() {
                    line.push_str(&format!("  undeclared {f}"));
                }
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn unmatched_text(v: &Value) -> String {
    let list = v["unmatched"].as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        return "no requests to undocumented routes".into();
    }
    list.iter()
        .map(|u| {
            let what = if u["kind"] == "method" {
                " (path documented, not this method)"
            } else {
                ""
            };
            let count = u["count"]
                .as_u64()
                .map_or(String::new(), |n| format!(" x{n}"));
            let status = u["last_status"]
                .as_u64()
                .map_or(String::new(), |s| format!(" status {s}"));
            format!(
                "{} {}  [{}]{count}{status}{what}",
                u["method"].as_str().unwrap_or(""),
                u["route"].as_str().unwrap_or(""),
                u["source"].as_str().unwrap_or("")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// The coverage as CSV, one row per operation.
pub(crate) fn coverage_csv(v: &Value) -> String {
    let mut out = String::from(
        "key,method,template,operation_id,tags,safe,auth,tested,hits,statuses,components,identities,parameters,parameters_seen,parameters_attacked,undocumented_statuses,schema_violations,undeclared_fields,last_flow\n",
    );
    for o in v["operations"].as_array().into_iter().flatten() {
        let params = o["parameters"].as_array().cloned().unwrap_or_default();
        let count = |k: &str| params.iter().filter(|p| p[k] == true).count();
        let c = &o["conformance"];
        let s = |x: &Value| x.as_str().map_or_else(|| x.to_string(), str::to_string);
        let row = [
            s(&o["key"]),
            s(&o["method"]),
            s(&o["template"]),
            o["operation_id"].as_str().unwrap_or("").to_string(),
            pairs(&o["tags"]),
            s(&o["safe"]),
            s(&o["auth"]),
            s(&o["tested"]),
            s(&o["hits"]),
            pairs(&o["statuses"]),
            pairs(&o["components"]),
            pairs(&o["identities"]),
            params.len().to_string(),
            count("seen").to_string(),
            count("attacked").to_string(),
            pairs(&c["undocumented_statuses"]),
            s(&c["schema_violations"]),
            pairs(&c["undeclared_fields"]),
            o["last_flow"]
                .as_i64()
                .map_or(String::new(), |n| n.to_string()),
        ];
        out.push_str(
            &row.iter()
                .map(|f| csv_field(f))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push('\n');
    }
    out
}

fn req(v: Value) -> pb::ApiJsonRequest {
    pb::ApiJsonRequest {
        json: v.to_string(),
    }
}

fn reply(
    r: Result<tonic::Response<pb::OrganizerJsonReply>, tonic::Status>,
) -> Result<Value, Error> {
    serde_json::from_str(&r.map_err(st)?.into_inner().json)
        .map_err(|e| Error::internal(format!("bad reply: {e}")))
}

fn server_text(s: &Value) -> String {
    let host = s["host"].as_str().unwrap_or("");
    let base = s["base_path"].as_str().unwrap_or("");
    if host.is_empty() {
        return format!("(no host){base}");
    }
    let scheme = s["scheme"]
        .as_str()
        .filter(|x| !x.is_empty())
        .unwrap_or("https");
    match s["port"].as_u64() {
        Some(p) if p != 0 => format!("{scheme}://{host}:{p}{base}"),
        _ => format!("{scheme}://{host}{base}"),
    }
}

fn list_text(v: &Value) -> String {
    let list = v["apis"].as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        return "no stored API models (import an OpenAPI or Swagger description)".into();
    }
    list.iter()
        .map(|e| {
            let a = &e["api"];
            let servers: Vec<String> = e["servers"]
                .as_array()
                .into_iter()
                .flatten()
                .map(server_text)
                .collect();
            format!(
                "#{} {} {}{} ({} operations, {} with requests; import {}) {}",
                a["id"],
                a["kind"].as_str().unwrap_or(""),
                a["title"].as_str().unwrap_or(""),
                a["version"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(|s| format!(" {s}"))
                    .unwrap_or_default(),
                a["operations"],
                a["seeded"],
                a["import_id"],
                servers.join(", ")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn show_text(v: &Value) -> String {
    let a = &v["api"];
    let mut lines = vec![format!(
        "API {}: {} {} ({})",
        a["id"],
        a["title"].as_str().unwrap_or(""),
        a["version"].as_str().unwrap_or(""),
        a["kind"].as_str().unwrap_or("")
    )];
    for s in v["servers"].as_array().into_iter().flatten() {
        lines.push(format!("  server {}", server_text(s)));
    }
    let schemes: Vec<&str> = v["security_schemes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if !schemes.is_empty() {
        lines.push(format!("  security schemes: {}", schemes.join(", ")));
    }
    for o in v["operations"].as_array().into_iter().flatten() {
        let flow = o["seed_flow_id"]
            .as_i64()
            .map(|f| format!("flow {f}"))
            .unwrap_or_else(|| "no request".into());
        let mut marks = Vec::new();
        if !o["safe"].as_bool().unwrap_or(true) {
            marks.push("unsafe");
        }
        if o["deprecated"].as_bool().unwrap_or(false) {
            marks.push("deprecated");
        }
        match o["auth"].as_str() {
            Some("required") => marks.push("auth"),
            Some("public") => marks.push("public"),
            _ => {}
        }
        lines.push(format!(
            "  {}{}  [{}]{}",
            o["key"].as_str().unwrap_or(""),
            o["operation_id"]
                .as_str()
                .map(|i| format!(" ({i})"))
                .unwrap_or_default(),
            flow,
            if marks.is_empty() {
                String::new()
            } else {
                format!(" {}", marks.join(", "))
            }
        ));
    }
    lines.join("\n")
}

fn job_text(j: &pb::Job) -> String {
    let mut text = format!(
        "job {} ({}) {}  by {}\nserver   {}\nprogress {} of {} requests, {} refused, {} errors",
        j.id, j.kind, j.state, j.actor, j.target, j.sent, j.total, j.refused, j.errors
    );
    if let Some(m) = &j.message {
        text += &format!("\nmessage  {m}");
    }
    if let Some(s) = j
        .summary_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
    {
        text += &format!(
            "\nverdicts {}\nnew findings {}",
            s["verdicts"], s["new_findings"]
        );
        for f in s["found"].as_array().into_iter().flatten() {
            text += &format!(
                "\n  {:<9} {} {} {} ({})",
                f["verdict"].as_str().unwrap_or(""),
                f["status"],
                f["method"].as_str().unwrap_or(""),
                f["path"].as_str().unwrap_or(""),
                f["kind"].as_str().unwrap_or(""),
            );
        }
    }
    text
}

async fn wait_job(c: &mut Client, id: i64) -> Result<pb::Job, Error> {
    loop {
        let j = c
            .get_job(pb::GetJobRequest { id })
            .await
            .map_err(st)?
            .into_inner();
        if !matches!(j.state.as_str(), "queued" | "running" | "paused") {
            return Ok(j);
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_csv_quotes_and_counts() {
        let v = json!({"operations": [{
            "key": "GET /a,b", "method": "GET", "template": "/a,b", "operation_id": null,
            "tags": ["x", "y"], "safe": true, "auth": "required", "tested": true, "hits": 3,
            "statuses": {"200": 2, "500": 1}, "components": {"proxy": 3}, "identities": [],
            "parameters": [{"seen": true, "attacked": false}, {"seen": false, "attacked": false}],
            "conformance": {"undocumented_statuses": [500], "schema_violations": 0,
                            "undeclared_fields": ["$.\"q\""]},
            "last_flow": 9
        }]});
        let csv = coverage_csv(&v);
        let mut lines = csv.lines();
        assert!(lines.next().unwrap().starts_with("key,method,"));
        assert_eq!(
            lines.next().unwrap(),
            r#""GET /a,b",GET,"/a,b",,x y,true,required,true,3,200:2 500:1,proxy:3,,2,1,0,500,0,"$.""q""",9"#
        );
    }
}
