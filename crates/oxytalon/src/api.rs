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
    /// Build an `inferred` model from captured traffic (no description):
    /// group in-scope request lines by server and inferred route, store the
    /// model and match the flows against it. Sends nothing.
    Infer {
        /// A title for the model (default "Inferred from traffic").
        #[arg(long)]
        title: Option<String>,
        /// Only build from flows to this host, `HOST` or `HOST:PORT`
        /// (repeatable; default every host with in-scope traffic).
        #[arg(long = "host")]
        hosts: Vec<String>,
        /// Walk at most this many recent flows (default 20000).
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
    /// Bounded GraphQL checks on an endpoint: query depth, aliases, field
    /// duplication and directives (one fixed size each), introspection over
    /// GET and error details; with --mutation-authz, each mutation taking a
    /// required ID is sent with a non-existent id as each identity. The
    /// schema comes from a stored API (ID), else introspection, else (with
    /// --recover) field suggestions. Sends requests (a job).
    GraphqlScan {
        /// A stored API with a GraphQL schema (0 or omitted: none).
        id: Option<i64>,
        /// The GraphQL endpoint URL (default the stored API's).
        #[arg(long)]
        endpoint: Option<String>,
        /// Checks (repeat): depth, aliases, duplication, directives,
        /// introspection_get, error_leak. Default: all.
        #[arg(long = "check")]
        checks: Vec<String>,
        /// Recover the schema from field suggestions when introspection is off.
        #[arg(long)]
        recover: bool,
        /// Requests the recovery may use (default 300).
        #[arg(long)]
        recover_requests: Option<u32>,
        /// Extra names for the recovery (repeat).
        #[arg(long = "word")]
        words: Vec<String>,
        /// Do not store a fetched or recovered schema as an API model.
        #[arg(long)]
        no_store: bool,
        /// Probe mutations that take a required ID with a non-existent id.
        #[arg(long)]
        mutation_authz: bool,
        /// Identities of the mutation probe (repeat): session profiles and
        /// `unauthenticated`. Default: unauthenticated.
        #[arg(long = "identity")]
        identities: Vec<String>,
        /// Most mutations probed (default 20).
        #[arg(long)]
        max_mutations: Option<usize>,
        /// Requests per second (default 5).
        #[arg(long)]
        rate: Option<f64>,
        /// Cap on requests (default 1000; at most 20000).
        #[arg(long)]
        max_requests: Option<u64>,
        #[arg(long)]
        timeout_ms: Option<u64>,
        #[arg(long)]
        max_duration_ms: Option<u64>,
        /// Send the checks with this session profile.
        #[arg(long, visible_alias = "profile")]
        session_profile: Option<String>,
        /// Show the plan and send nothing.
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
    /// Authorization matrix (module `api`): expected policy, a run of the
    /// matrix job and its results.
    Authz {
        #[command(subcommand)]
        cmd: AuthzCmd,
    },
}

#[derive(Subcommand)]
pub(crate) enum AuthzCmd {
    /// Show, set, mark, learn or clear an API's expected policy.
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// Run the authorization matrix (a job; sends each cell's request under
    /// its identity).
    Run {
        id: i64,
        /// Identity to test (repeatable): a session profile or
        /// `unauthenticated`. Default: the policy's identities.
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
        /// Include unsafe methods (POST/PUT/PATCH/DELETE) with non-existent
        /// ids.
        #[arg(long)]
        include_unsafe: bool,
        /// Requests per second (default 10).
        #[arg(long)]
        rate: Option<f64>,
        /// Cap on probes (default 500; at most 5000).
        #[arg(long)]
        max_requests: Option<u64>,
        /// Plan and describe only; send nothing.
        #[arg(long)]
        dry_run: bool,
        /// Start and return without waiting.
        #[arg(long)]
        no_wait: bool,
    },
    /// Show a job's results as a matrix (a table in a terminal, JSON otherwise).
    Matrix { job: i64 },
}

#[derive(Subcommand)]
pub(crate) enum PolicyCmd {
    /// The API's expected policy, or that none is saved.
    Show { id: i64 },
    /// Set the policy from a JSON file (`-` reads stdin).
    Set {
        id: i64,
        #[arg(long)]
        file: String,
    },
    /// Mark one operation/identity cell allowed or denied.
    Mark {
        id: i64,
        operation: String,
        identity: String,
        /// `allow` or `deny`.
        decision: String,
    },
    /// Turn a finished matrix job's actual outcomes into marks.
    Learn {
        id: i64,
        #[arg(long)]
        job: i64,
    },
    /// Clear the policy (it becomes unsaved).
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
        ApiCmd::GraphqlScan {
            id,
            endpoint,
            checks,
            recover,
            recover_requests,
            words,
            no_store,
            mutation_authz,
            identities,
            max_mutations,
            rate,
            max_requests,
            timeout_ms,
            max_duration_ms,
            session_profile,
            dry_run,
            no_wait,
        } => {
            let r = json!({
                "api": id.unwrap_or(0),
                "endpoint": endpoint.unwrap_or_default(),
                "checks": checks,
                "recover": recover,
                "recover_requests": recover_requests.unwrap_or(0),
                "words": words,
                "store_schema": !no_store,
                "mutation_authz": mutation_authz,
                "identities": identities,
                "max_mutations": max_mutations.unwrap_or(0),
                "rate": rate.unwrap_or(0.0),
                "max_requests": max_requests.unwrap_or(0),
                "timeout_ms": timeout_ms.unwrap_or(0),
                "max_duration_ms": max_duration_ms.unwrap_or(0),
                "session_profile": session_profile,
                "dry_run": dry_run,
            });
            let job = c.start_graphql_scan(req(r)).await.map_err(st)?.into_inner();
            if dry_run || no_wait {
                out.ok(&job, || job_text(&job));
                return Ok(());
            }
            let job = wait_job(c, job.id).await?;
            out.ok(&job, || job_text(&job));
        }
        ApiCmd::Infer {
            title,
            hosts,
            limit,
        } => {
            let v = reply(
                c.infer_api(req(
                    json!({ "title": title, "hosts": hosts, "limit": limit }),
                ))
                .await,
            )?;
            out.ok(&v, || {
                format!(
                    "Inferred API {} ({} operation(s)) from {} flow(s); {} matched.",
                    v["id"], v["operations"], v["from_flows"], v["matched"]
                )
            });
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
        ApiCmd::Authz { cmd } => {
            authz(cmd, c, out).await?;
        }
    }
    Ok(())
}

async fn authz(cmd: AuthzCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        AuthzCmd::Policy { cmd } => match cmd {
            PolicyCmd::Show { id } => {
                let v = reply(c.get_api_authz_policy(req(json!({ "api": id }))).await)?;
                out.ok(&v, || policy_text(&v));
            }
            PolicyCmd::Set { id, file } => {
                let text = if file == "-" {
                    let mut s = String::new();
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
                        .map_err(|e| Error::invalid(format!("cannot read stdin: {e}")))?;
                    s
                } else {
                    std::fs::read_to_string(&file)
                        .map_err(|e| Error::invalid(format!("cannot read {file}: {e}")))?
                };
                let policy: Value = serde_json::from_str(&text)
                    .map_err(|e| Error::invalid(format!("{file} is not JSON: {e}")))?;
                if !policy.is_object() && !policy.is_null() {
                    return Err(Error::invalid("the policy must be a JSON object or null"));
                }
                let v = reply(
                    c.set_api_authz_policy(req(json!({ "api": id, "policy": policy })))
                        .await,
                )?;
                out.ok(&v, || policy_text(&v));
            }
            PolicyCmd::Mark {
                id,
                operation,
                identity,
                decision,
            } => {
                let allow = match decision.as_str() {
                    "allow" | "true" | "yes" => true,
                    "deny" | "false" | "no" => false,
                    _ => {
                        return Err(Error::invalid(format!(
                            "decision must be allow or deny, not {decision:?}"
                        )));
                    }
                };
                let cur = reply(c.get_api_authz_policy(req(json!({ "api": id }))).await)?;
                let mut policy = policy_or_default(&cur);
                add_mark(&mut policy, &operation, &identity, allow);
                let v = reply(
                    c.set_api_authz_policy(req(json!({ "api": id, "policy": policy })))
                        .await,
                )?;
                out.ok(&v, || {
                    format!(
                        "Marked {operation} for identity {identity:?} as {} on API {id}.",
                        if allow { "allow" } else { "deny" }
                    )
                });
            }
            PolicyCmd::Learn { id, job } => {
                let m = reply(c.api_authz_matrix(req(json!({ "job": job }))).await)?;
                let cur = reply(c.get_api_authz_policy(req(json!({ "api": id }))).await)?;
                let mut policy = policy_or_default(&cur);
                let mut n = 0;
                for row in m["rows"].as_array().into_iter().flatten() {
                    let Some(op) = row["operation"].as_str() else {
                        continue;
                    };
                    for (identity, cell) in
                        row["cells"].as_object().into_iter().flat_map(|o| o.iter())
                    {
                        let allow = match cell["actual"].as_str() {
                            Some("allowed") | Some("same_resource") => true,
                            Some("denied") => false,
                            _ => continue,
                        };
                        add_mark(&mut policy, op, identity, allow);
                        n += 1;
                    }
                }
                let v = reply(
                    c.set_api_authz_policy(req(json!({ "api": id, "policy": policy })))
                        .await,
                )?;
                out.ok(&v, || {
                    format!("Learned {n} mark(s) from job {job} on API {id}.")
                });
            }
            PolicyCmd::Clear { id } => {
                let v = reply(
                    c.set_api_authz_policy(req(json!({ "api": id, "policy": Value::Null })))
                        .await,
                )?;
                out.ok(&v, || {
                    format!("Cleared the authorization policy of API {id}.")
                });
            }
        },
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
            let r = json!({
                "api": id,
                "identities": identity,
                "operations": operation,
                "tags": tag,
                "path": api_path.unwrap_or_default(),
                "include_unsafe": include_unsafe,
                "rate": rate.unwrap_or(0.0),
                "max_requests": max_requests.unwrap_or(0),
                "dry_run": dry_run,
            });
            let v = reply(c.start_api_authz(req(r)).await)?;
            if dry_run || no_wait {
                out.ok(&v, || job_value_text(&v));
                return Ok(());
            }
            let job_id = v["id"]
                .as_i64()
                .ok_or_else(|| Error::internal("start reply has no job id"))?;
            let job = wait_job(c, job_id).await?;
            out.ok(&job, || job_text(&job));
        }
        AuthzCmd::Matrix { job } => {
            let v = reply(c.api_authz_matrix(req(json!({ "job": job }))).await)?;
            out.ok(&v, || matrix_text(&v));
        }
    }
    Ok(())
}

fn policy_or_default(cur: &Value) -> Value {
    let mut p = cur["policy"].clone();
    if !p.is_object() {
        p = json!({ "identities": [], "rules": [], "marks": [] });
    }
    for key in ["identities", "rules", "marks"] {
        if !p[key].is_array() {
            p[key] = json!([]);
        }
    }
    p
}

fn add_mark(policy: &mut Value, operation: &str, identity: &str, allow: bool) {
    if let Some(marks) = policy["marks"].as_array_mut() {
        marks.retain(|m| {
            !(m["operation"].as_str() == Some(operation)
                && m["identity"].as_str() == Some(identity))
        });
        marks.push(json!({
            "operation": operation,
            "identity": identity,
            "allow": allow,
        }));
    }
}

fn policy_text(v: &Value) -> String {
    let p = &v["policy"];
    let saved = v["saved"].as_bool().unwrap_or(false);
    if !saved {
        return format!(
            "API {} has no saved authorization policy.\nidentities: {}",
            v["api"]["id"], v["identities"]
        );
    }
    let ids: Vec<String> = v["identities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    let mut lines = vec![format!(
        "API {} authorization policy: {} identities ({}), {} rules, {} marks",
        v["api"]["id"],
        ids.len(),
        ids.join(", "),
        p["rules"].as_array().map_or(0, Vec::len),
        p["marks"].as_array().map_or(0, Vec::len)
    )];
    for id in p["identities"].as_array().into_iter().flatten() {
        let mut s = format!("  identity {}", id["name"].as_str().unwrap_or(""));
        if let Some(roles) = id["roles"].as_array()
            && !roles.is_empty()
        {
            s.push_str(&format!(" roles {}", pairs(&Value::Array(roles.clone()))));
        }
        if id["all_objects"] == true {
            s.push_str(" all_objects");
        }
        lines.push(s);
    }
    for r in p["rules"].as_array().into_iter().flatten() {
        lines.push(format!(
            "  rule operations={} tags={} path={} methods={} allow={}",
            pairs(&r["operations"]),
            pairs(&r["tags"]),
            r["path"].as_str().unwrap_or(""),
            pairs(&r["methods"]),
            pairs(&r["allow"])
        ));
    }
    for m in p["marks"].as_array().into_iter().flatten() {
        lines.push(format!(
            "  mark {} {} {}",
            m["operation"].as_str().unwrap_or(""),
            m["identity"].as_str().unwrap_or(""),
            if m["allow"] == true { "allow" } else { "deny" }
        ));
    }
    lines.join("\n")
}

fn matrix_text(v: &Value) -> String {
    let ids: Vec<&str> = v["identities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let mut out = format!(
        "job {} authorization matrix ({}): {} operation(s), {} identit{}",
        v["job"],
        if v["saved_policy"] == true {
            "saved policy"
        } else {
            "no saved policy"
        },
        v["rows"].as_array().map_or(0, Vec::len),
        ids.len(),
        if ids.len() == 1 { "y" } else { "ies" }
    );
    for row in v["rows"].as_array().into_iter().flatten() {
        out.push('\n');
        out.push_str(row["operation"].as_str().unwrap_or(""));
        for id in &ids {
            let c = &row["cells"][*id];
            if !c.is_object() {
                out.push_str(&format!("  {id}: -"));
                continue;
            }
            let status = c["status"]
                .as_u64()
                .map_or(String::new(), |s| format!("({s})"));
            let finding = c["finding"]
                .as_str()
                .map_or(String::new(), |f| format!(" !{f}"));
            out.push_str(&format!(
                "  {id}: {}/{}{}{}",
                c["expected"].as_str().unwrap_or("?"),
                c["actual"].as_str().unwrap_or("?"),
                status,
                finding
            ));
        }
    }
    out
}

pub(crate) fn job_value_text(v: &Value) -> String {
    let mut text = format!(
        "job {} ({}) {}  by {}\ntarget   {}\nprogress {} of {} requests, {} refused, {} errors",
        v["id"],
        v["kind"],
        v["state"],
        v["actor"],
        v["target"],
        v["sent"],
        v["total"],
        v["refused"],
        v["errors"]
    );
    if let Some(m) = v["message"].as_str() {
        text.push_str(&format!("\nmessage  {m}"));
    }
    if let Some(s) = v["summary"].as_object() {
        text.push_str(&format!(
            "\ncells {} allowed {} denied {} errors {}\nmismatches {}\nskipped operations {}\nsaved policy {}\nnew findings {}",
            s.get("cells").unwrap_or(&Value::Null),
            s.get("allowed").unwrap_or(&Value::Null),
            s.get("denied").unwrap_or(&Value::Null),
            s.get("errors").unwrap_or(&Value::Null),
            s.get("mismatches").unwrap_or(&Value::Null),
            s.get("skipped_operations").unwrap_or(&Value::Null),
            s.get("saved_policy").unwrap_or(&Value::Null),
            s.get("new_findings").unwrap_or(&Value::Null),
        ));
    }
    text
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

pub(crate) fn job_text(j: &pb::Job) -> String {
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
        if s.get("graphql").is_some() {
            text += &format!(
                "\nschema   {}\nchecks   {}\nnew findings {}",
                s["schema"].as_str().unwrap_or("-"),
                s["checks"],
                s["new_findings"]
            );
            if let Some(a) = s["stored_api"].as_i64() {
                text += &format!("\nstored as API {a}");
            }
            for m in s["mutations"].as_array().into_iter().flatten() {
                text += &format!(
                    "\n  {}  {}",
                    m["operation"].as_str().unwrap_or(""),
                    m["outcomes"]
                );
            }
            for n in s["notes"].as_array().into_iter().flatten() {
                text += &format!("\nnote: {}", n.as_str().unwrap_or(""));
            }
        } else if s.get("cells").is_some() {
            text += &format!(
                "\ncells {} allowed {} denied {} errors {}\nmismatches {}\nskipped operations {}\nsaved policy {}\nnew findings {}",
                s["cells"],
                s["allowed"],
                s["denied"],
                s["errors"],
                s["mismatches"],
                s["skipped_operations"],
                s["saved_policy"],
                s["new_findings"]
            );
        } else {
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
    }
    text
}

pub(crate) async fn wait_job(c: &mut Client, id: i64) -> Result<pb::Job, Error> {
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
