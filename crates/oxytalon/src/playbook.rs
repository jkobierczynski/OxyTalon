//! `oxytalon playbook`: run a chain of jobs (crawl, source-map fetch,
//! discovery, Param Miner, active scan, report) that passes targets forward,
//! under one approval. Steps are given by name in order; each uses the
//! underlying job's defaults. Watch, read and cancel like any other job.

use std::time::Duration;

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::json;

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum PlaybookCmd {
    /// The built-in playbooks (names that expand to a ready-made step list).
    Templates,
    /// Run a playbook over one or more seed URLs. Give either a built-in
    /// `--template` or an explicit `--step` list.
    Run {
        /// An absolute http(s) seed URL (repeat). Required for crawl/discover/
        /// scan steps; an API-assessment playbook uses `--api` instead.
        #[arg(long = "seed")]
        seeds: Vec<String>,
        /// A built-in playbook to run (see `playbook templates`); its steps
        /// are used unless `--step`s are given.
        #[arg(long)]
        template: Option<String>,
        /// A stored API model id for the API-assessment steps and an
        /// API-targeted active scan.
        #[arg(long)]
        api: Option<i64>,
        /// A step, in order (repeat): crawl, crawl-roles, js-maps, discover,
        /// mine, active, infer, api-rematch, api-undocumented, api-authz. A
        /// report is added last unless `--no-report`. Omit with `--template`.
        #[arg(long = "step", value_name = "KIND")]
        steps: Vec<String>,
        /// A session profile to crawl as (repeat), for the crawl-roles step and
        /// as the default identities of the authz matrix.
        #[arg(long = "identity")]
        identities: Vec<String>,
        /// A label for the run (default the template name, else `custom`).
        #[arg(long)]
        name: Option<String>,
        /// Run every sending step under this session profile.
        #[arg(long = "session-profile", alias = "profile")]
        session_profile: Option<String>,
        /// Let the active-scan step use the intrusive rules.
        #[arg(long)]
        intrusive: bool,
        /// Also test cacheable endpoints in the mine step.
        #[arg(long)]
        cache: bool,
        /// Report format for the final step: md, html, json or sarif.
        #[arg(long, default_value = "md")]
        report_format: String,
        /// Do not add a final report step.
        #[arg(long)]
        no_report: bool,
        /// Check and describe it without starting anything.
        #[arg(long)]
        dry_run: bool,
        /// Start and return without waiting for it to finish.
        #[arg(long)]
        no_wait: bool,
    },
    /// A playbook's progress.
    Status {
        id: i64,
        /// Poll until it finishes.
        #[arg(long)]
        wait: bool,
    },
    /// A playbook's step outcomes (its result rows).
    Results {
        id: i64,
        #[arg(long, default_value_t = 0)]
        limit: u32,
        #[arg(long, default_value_t = 0)]
        offset: u64,
    },
    /// Cancel a running playbook (stops the current step).
    Cancel { id: i64 },
}

/// Build one step's JSON from its name.
fn step_json(kind: &str, intrusive: bool, cache: bool) -> Result<serde_json::Value, Error> {
    Ok(match kind {
        "crawl" | "browser-crawl" => json!({ "step": "browser_crawl" }),
        "crawl-roles" | "roles" => json!({ "step": "crawl_roles" }),
        "js-maps" | "js_map_fetch" | "maps" => json!({ "step": "js_map_fetch" }),
        "discover" | "discovery" => json!({ "step": "discover" }),
        "mine" => json!({ "step": "mine", "cache": cache }),
        "active" | "scan" => json!({ "step": "active_scan", "intrusive": intrusive }),
        "smuggle" | "smuggling" => json!({ "step": "smuggle" }),
        "host-header" | "host-headers" => json!({ "step": "host_header" }),
        "infer" | "infer-api" => json!({ "step": "infer_api" }),
        "api-rematch" | "api-coverage" | "rematch" => json!({ "step": "api_rematch" }),
        "api-undocumented" | "undocumented" => {
            json!({ "step": "api_undocumented", "include_unsafe": intrusive })
        }
        "api-authz" | "authz" => json!({ "step": "api_authz", "include_unsafe": intrusive }),
        other => {
            return Err(Error::invalid(format!(
                "unknown step {other:?}: use crawl, crawl-roles, js-maps, discover, mine, \
                 active, smuggle, host-header, infer, api-rematch, api-undocumented or \
                 api-authz"
            )));
        }
    })
}

pub(crate) async fn playbook(cmd: PlaybookCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        PlaybookCmd::Templates => {
            let r = c
                .list_playbooks(pb::ListPlaybooksRequest {})
                .await
                .map_err(st)?
                .into_inner();
            let v: serde_json::Value = serde_json::from_str(&r.json)
                .map_err(|e| Error::internal(format!("bad reply: {e}")))?;
            out.ok(&v, || {
                let mut text = String::new();
                for t in v.as_array().into_iter().flatten() {
                    text += &format!(
                        "{}  {}\n  {}\n  steps: {}\n",
                        t["id"].as_str().unwrap_or("?"),
                        t["title"].as_str().unwrap_or(""),
                        t["description"].as_str().unwrap_or(""),
                        t["steps"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(" → "),
                    );
                }
                text.trim_end().to_string()
            });
        }
        PlaybookCmd::Run {
            seeds,
            template,
            api,
            steps,
            identities,
            name,
            session_profile,
            intrusive,
            cache,
            report_format,
            no_report,
            dry_run,
            no_wait,
        } => {
            if template.is_none() && steps.is_empty() {
                return Err(Error::invalid(
                    "give a built-in --template or at least one --step",
                ));
            }
            // With a built-in template and no explicit steps, let the daemon
            // expand the template (the run's name is the template name).
            let name = name.or_else(|| template.clone());
            let step_values: Vec<serde_json::Value> = if steps.is_empty() {
                Vec::new()
            } else {
                let mut v = Vec::new();
                for s in &steps {
                    v.push(step_json(s, intrusive, cache)?);
                }
                if !no_report {
                    v.push(json!({ "step": "report", "format": report_format }));
                }
                v
            };
            let req = json!({
                "name": name.unwrap_or_else(|| "custom".into()),
                "seeds": seeds,
                "api": api.unwrap_or(0),
                "steps": step_values,
                "identities": identities,
                "session_profile": session_profile,
                "dry_run": dry_run,
            });
            let job = c
                .start_playbook(pb::PlaybookJsonRequest {
                    json: req.to_string(),
                })
                .await
                .map_err(st)?
                .into_inner();
            if dry_run || no_wait {
                out.ok(&job, || human_job(&job));
                return Ok(());
            }
            let job = wait(c, job.id).await?;
            out.ok(&job, || human_job(&job));
        }
        PlaybookCmd::Status { id, wait: wait_for } => {
            let j = if wait_for {
                wait(c, id).await?
            } else {
                c.get_job(pb::GetJobRequest { id })
                    .await
                    .map_err(st)?
                    .into_inner()
            };
            out.ok(&j, || human_job(&j));
        }
        PlaybookCmd::Results { id, limit, offset } => {
            let r = c
                .list_job_results(pb::ListJobResultsRequest {
                    outcomes: Vec::new(),
                    job_id: id,
                    filter: String::new(),
                    sort: String::new(),
                    descending: false,
                    offset,
                    limit,
                    anomalies_only: false,
                    matched_only: false,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || format!("{} step result row(s)", r.results.len()));
        }
        PlaybookCmd::Cancel { id } => {
            let j = c
                .control_job(pb::ControlJobRequest {
                    id,
                    op: "cancel".into(),
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&j, || format!("cancel: playbook {} is {}", j.id, j.state));
        }
    }
    Ok(())
}

fn summary(j: &pb::Job) -> serde_json::Value {
    j.summary_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(serde_json::Value::Null)
}

fn human_job(j: &pb::Job) -> String {
    let mut text = format!(
        "playbook {} ({}) {}  by {}\nseed    {}\nprogress {} of {} step(s) done",
        j.id, j.kind, j.state, j.actor, j.target, j.sent, j.total
    );
    if let Some(m) = &j.message {
        text += &format!("\nmessage  {m}");
    }
    let s = summary(j);
    for st in s["steps"].as_array().into_iter().flatten() {
        let mut line = format!(
            "\n  {}. {}: {}",
            st["index"].as_u64().map(|i| i + 1).unwrap_or(0),
            st["step"].as_str().unwrap_or("?"),
            st["state"].as_str().unwrap_or("?"),
        );
        if let Some(job) = st["child_job"].as_i64() {
            line += &format!(" (job {job}, {} sent)", st["sent"].as_u64().unwrap_or(0));
        }
        if let Some(note) = st["note"].as_str() {
            line += &format!(" — {note}");
        }
        text += &line;
    }
    text
}

async fn wait(c: &mut Client, id: i64) -> Result<pb::Job, Error> {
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
            return Ok(j);
        }
        if tty {
            eprint!(
                "\rplaybook {id} {}: {} of {} step(s)   ",
                j.state, j.sent, j.total
            );
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}
