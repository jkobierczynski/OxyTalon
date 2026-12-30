//! `oxytalon templates`: check, list and run Nuclei-format HTTP templates.
//!
//! Template directories are read by the daemon, on its machine; relative
//! paths are made absolute here first. Nothing is downloaded: get the
//! community library with `git clone
//! https://github.com/projectdiscovery/nuclei-templates` (see README).

use std::path::PathBuf;

use clap::{Args, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, clip, st};

/// Which templates to run.
#[derive(Args, Clone, Default)]
pub(crate) struct FilterArgs {
    /// Only these template ids (comma-separated or repeated).
    #[arg(long = "id", value_name = "ID")]
    ids: Vec<String>,
    /// Only templates with any of these tags. Naming a tag excluded by
    /// default (dos, intrusive, fuzz, bruteforce) opts in to it.
    #[arg(long = "tags", value_name = "TAGS")]
    tags: Vec<String>,
    /// Leave out templates with any of these tags.
    #[arg(long = "exclude-tags", value_name = "TAGS")]
    exclude_tags: Vec<String>,
    /// Opt in to tags excluded by default: dos, intrusive, fuzz, bruteforce.
    /// These templates may change state or load the target.
    #[arg(long = "include-tags", value_name = "TAGS")]
    include_tags: Vec<String>,
    /// Only these severities (info, low, medium, high, critical).
    #[arg(long = "severity", value_name = "SEVERITIES")]
    severities: Vec<String>,
    /// Only templates by these authors.
    #[arg(long = "author", value_name = "AUTHORS")]
    authors: Vec<String>,
}

impl FilterArgs {
    fn to_pb(&self) -> pb::TemplateFilter {
        pb::TemplateFilter {
            ids: self.ids.clone(),
            tags: self.tags.clone(),
            exclude_tags: self.exclude_tags.clone(),
            include_tags: self.include_tags.clone(),
            severities: self.severities.clone(),
            authors: self.authors.clone(),
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum TemplatesCmd {
    /// Load templates and report what loaded, what was skipped (by reason)
    /// and the files that are not usable templates (file and line).
    Check {
        /// Template directories or files.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Show every skip reason and error (default: the first 20).
        #[arg(long)]
        all: bool,
    },
    /// The templates a scan would run: the project's defaults,
    /// `<project>/checks/` and `--templates`, after the filter.
    List {
        /// More template directories (repeatable).
        #[arg(long = "templates", value_name = "PATH")]
        templates: Vec<PathBuf>,
        #[command(flatten)]
        filter: FilterArgs,
        /// At most this many (0: up to 5000).
        #[arg(long, default_value_t = 100)]
        limit: u32,
    },
    /// Start a template scan (a job of kind template_scan).
    Run {
        /// More template directories (repeatable).
        #[arg(long = "templates", value_name = "PATH")]
        templates: Vec<PathBuf>,
        /// A base URL to scan (repeatable): `https://app.test/`.
        #[arg(long = "url", value_name = "URL")]
        urls: Vec<String>,
        /// Also scan every origin with answered flows in the site map.
        #[arg(long)]
        sitemap: bool,
        /// With --sitemap: only these hosts (`example.com`, `*.example.com`).
        #[arg(long = "host", requires = "sitemap", value_name = "HOST")]
        hosts: Vec<String>,
        /// Also the base URLs of a stored API model's servers
        /// (`oxytalon api list`).
        #[arg(long, value_name = "ID")]
        api: Option<i64>,
        #[command(flatten)]
        filter: FilterArgs,
        /// Requests in flight at once.
        #[arg(long, default_value_t = 4)]
        concurrency: u32,
        /// Requests per second.
        #[arg(long, default_value_t = 10.0)]
        rate: f64,
        /// Requests in flight per host at once.
        #[arg(long, default_value_t = 4)]
        per_host: u32,
        /// The most requests the scan may send (redirects included).
        #[arg(long, default_value_t = 10_000)]
        max_requests: u64,
        /// Seconds per request.
        #[arg(long, default_value_t = 10.0)]
        timeout: f64,
        /// Show the plan (templates, skipped, request estimate); send nothing.
        #[arg(long)]
        dry_run: bool,
        /// Wait for the scan to end, then print its matches.
        #[arg(long)]
        wait: bool,
        /// Verify matches, which sets their tier: run the template again,
        /// then below a path that does not exist. `standard` (Medium and
        /// above, within a fifth of --max-requests), `thorough` (every
        /// match, within half) or `off`.
        #[arg(long = "verify", value_name = "LEVEL", default_value = "standard",
              value_parser = ["off", "standard", "thorough"])]
        verify: String,
        /// Draw concurrency and rate from this named resource pool, shared
        /// with every other job on it, instead of --concurrency/--rate
        /// (oxytalon pools). Omit to keep the scan's own budget.
        #[arg(long, value_name = "NAME")]
        pool: Option<String>,
        /// Run every template request through this session profile (its
        /// cookie jar, injection rules and credential, and its due macros),
        /// so templates run authenticated.
        #[arg(long = "session-profile", value_name = "NAME")]
        session_profile: Option<String>,
    },
    /// A scan's state and progress.
    Status {
        id: i64,
        /// Wait for the scan to end.
        #[arg(long)]
        wait: bool,
    },
    /// A scan's matches (the findings it raised), or with --requests the
    /// requests it sent.
    Results {
        id: i64,
        #[arg(long)]
        requests: bool,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long, default_value_t = 0)]
        offset: u64,
    },
    /// Cancel a scan; requests in flight are abandoned.
    Cancel { id: i64 },
    /// The project's default template directories.
    Dirs {
        /// Set them (absolute paths on the daemon's machine; agents need approval under policy ask).
        #[arg(long = "set", value_name = "PATH", conflicts_with = "clear")]
        set: Vec<PathBuf>,
        /// Remove them all.
        #[arg(long)]
        clear: bool,
    },
}

/// With `--oneshot` the engine stops when the command returns: wait for the scan.
pub(crate) fn wait_in_oneshot(cmd: &mut TemplatesCmd) {
    if let TemplatesCmd::Run { wait, .. } = cmd {
        *wait = true;
    }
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

fn timeout_ms(seconds: f64) -> Result<u32, Error> {
    if !(seconds > 0.0 && seconds <= 600.0) {
        return Err(Error::invalid(
            "--timeout must be more than 0 and at most 600 seconds",
        ));
    }
    Ok(((seconds * 1000.0).ceil() as u32).max(1))
}

fn reasons(r: &[pb::ReasonCount], all: bool) -> String {
    let n = if all { r.len() } else { r.len().min(20) };
    let mut out: Vec<String> = r[..n]
        .iter()
        .map(|x| format!("  {:>6}  {}", x.count, x.reason))
        .collect();
    if r.len() > n {
        out.push(format!("  ... {} more reasons (--all)", r.len() - n));
    }
    out.join("\n")
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap_or_default()
}

fn human_job(j: &pb::Job) -> String {
    let mut text = format!(
        "scan {} {}  by {}\ntargets  {}\nprogress {} sent, {} refused, {} errors of about {}",
        j.id, j.state, j.actor, j.target, j.sent, j.refused, j.errors, j.total
    );
    if let Some(m) = &j.message {
        text += &format!("\nmessage  {m}");
    }
    let c = json(&j.config_json);
    if !c.is_null() {
        text += &format!(
            "\ntemplates {} (of {} loaded; {} filtered out, {} skipped as unsupported, {} errors)",
            c["templates"], c["loaded"], c["filtered"], c["skipped"], c["errors"]
        );
        if let Some(o) = c["opted_in"].as_array().filter(|o| !o.is_empty()) {
            text += &format!("\nopted in {o:?}");
        }
    }
    if let Some(s) = j.summary_json.as_deref().map(json) {
        text += &format!(
            "\nmatches  {} ({} of {} template runs done)",
            s["matches"], s["runs_done"], s["runs"]
        );
    }
    text += &crate::active::waf_lines(j.summary_json.as_deref().unwrap_or_default());
    text
}

fn human_plan(j: &pb::Job) -> String {
    let c = json(&j.config_json);
    let mut t = format!(
        "dry run: nothing sent\n{}\ntemplates {}  targets {}  estimate {} request(s){}",
        j.message.as_deref().unwrap_or_default(),
        c["templates"],
        c["target_count"],
        c["estimate"],
        if c["capped"].as_bool() == Some(true) {
            format!(" (capped at {})", c["planned"])
        } else {
            String::new()
        }
    );
    for (label, key) in [("filtered out", "filtered_by"), ("skipped", "skipped_by")] {
        if let Some(a) = c[key].as_array().filter(|a| !a.is_empty()) {
            t += &format!("\n{label}:");
            for r in a {
                t += &format!("\n  {:>6}  {}", r[1], r[0].as_str().unwrap_or_default());
            }
        }
    }
    t
}

fn human_matches(j: &pb::Job) -> String {
    let s = j.summary_json.as_deref().map(json).unwrap_or_default();
    let Some(list) = s["results"].as_array().filter(|l| !l.is_empty()) else {
        return "no matches".into();
    };
    let mut lines = vec![format!(
        "{:<9} {:>7} {:>7}  {:<40} {}",
        "SEVERITY", "FINDING", "FLOW", "TEMPLATE", "URL"
    )];
    for m in list {
        lines.push(format!(
            "{:<9} {:>7} {:>7}  {:<40} {}{}",
            m["severity"].as_str().unwrap_or("?"),
            m["finding_id"],
            m["flow_id"],
            clip(m["template"].as_str().unwrap_or("?"), 40),
            m["url"].as_str().unwrap_or(""),
            m["matcher"]
                .as_str()
                .map(|n| format!("  [{n}]"))
                .unwrap_or_default()
        ));
    }
    if s["results_cut"].as_bool() == Some(true) {
        lines.push(format!(
            "({} matches; the first {} kept)",
            s["matches"],
            list.len()
        ));
    }
    lines.join("\n")
}

async fn get(c: &mut Client, id: i64) -> Result<pb::Job, Error> {
    let j = c
        .get_job(pb::GetJobRequest { id })
        .await
        .map_err(st)?
        .into_inner();
    if j.kind != "template_scan" {
        return Err(Error::invalid(format!(
            "job {id} is a {} job, not a template scan",
            j.kind
        )));
    }
    Ok(j)
}

async fn wait(c: &mut Client, id: i64) -> Result<pb::Job, Error> {
    use std::io::IsTerminal;
    let tty = std::io::stderr().is_terminal();
    loop {
        let j = get(c, id).await?;
        if !matches!(j.state.as_str(), "queued" | "running" | "paused") {
            if tty {
                eprintln!();
            }
            return Ok(j);
        }
        if tty {
            eprint!(
                "\rscan {id} {}: {} sent, {} refused, {} errors of about {}   ",
                j.state, j.sent, j.refused, j.errors, j.total
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
}

pub(crate) async fn templates(
    cmd: TemplatesCmd,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    match cmd {
        TemplatesCmd::Check { paths, all } => {
            let r = c
                .check_templates(pb::CheckTemplatesRequest {
                    paths: absolute(&paths)?,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let skipped: u64 = r.skipped.iter().map(|s| s.count).sum();
                let mut t = format!(
                    "{} file(s): {} loaded, {skipped} skipped, {} error(s){}",
                    r.files,
                    r.loaded,
                    r.error_count,
                    if r.truncated {
                        " (file limit reached)"
                    } else {
                        ""
                    }
                );
                if !r.skipped.is_empty() {
                    t += &format!("\nskipped by reason:\n{}", reasons(&r.skipped, all));
                }
                if !r.errors.is_empty() {
                    t += "\nerrors:";
                    let n = if all {
                        r.errors.len()
                    } else {
                        r.errors.len().min(20)
                    };
                    for e in &r.errors[..n] {
                        t += &format!(
                            "\n  {}{}: {}",
                            e.file,
                            e.line.map(|l| format!(":{l}")).unwrap_or_default(),
                            e.message
                        );
                    }
                    if r.error_count as usize > n {
                        t += &format!("\n  ... {} more (--all)", r.error_count as usize - n);
                    }
                }
                t
            });
        }
        TemplatesCmd::List {
            templates,
            filter,
            limit,
        } => {
            let r = c
                .list_templates(pb::ListTemplatesRequest {
                    dirs: absolute(&templates)?,
                    filter: Some(filter.to_pb()),
                    limit,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let mut lines = vec![format!(
                    "{:<40} {:<9} {:>4}  {:<30} {}",
                    "ID", "SEVERITY", "REQS", "TAGS", "NAME"
                )];
                for t in &r.templates {
                    lines.push(format!(
                        "{:<40} {:<9} {:>4}  {:<30} {}",
                        clip(&t.id, 40),
                        t.severity,
                        t.requests,
                        clip(&t.tags.join(","), 30),
                        t.name
                    ));
                }
                let filtered: u64 = r.filtered.iter().map(|s| s.count).sum();
                let skipped: u64 = r.skipped.iter().map(|s| s.count).sum();
                lines.push(format!(
                    "{} shown of {} matching; {} loaded, {filtered} filtered out, {skipped} skipped as unsupported, {} error(s)\ndirs: {}",
                    r.templates.len(),
                    r.total,
                    r.loaded,
                    r.errors,
                    r.dirs.join(", ")
                ));
                lines.join("\n")
            });
        }
        TemplatesCmd::Run {
            templates,
            urls,
            sitemap,
            hosts,
            api,
            filter,
            concurrency,
            rate,
            per_host,
            max_requests,
            timeout,
            dry_run,
            wait: wait_for,
            verify,
            pool,
            session_profile,
        } => {
            let req = pb::StartTemplateScanRequest {
                dirs: absolute(&templates)?,
                filter: Some(filter.to_pb()),
                targets: Some(pb::TemplateTargets {
                    urls,
                    from_sitemap: sitemap,
                    hosts,
                    api,
                }),
                limits: Some(pb::TemplateScanLimits {
                    concurrency,
                    rate_per_s: rate,
                    per_host,
                    max_requests,
                    timeout_ms: timeout_ms(timeout)?,
                }),
                dry_run,
                verification: verify,
                pool: pool.unwrap_or_default(),
                session_profile,
            };
            let mut j = c.start_template_scan(req).await.map_err(st)?.into_inner();
            if dry_run {
                out.ok(&j, || human_plan(&j));
                return Ok(());
            }
            if wait_for {
                j = wait(c, j.id).await?;
                out.ok(&j, || format!("{}\n{}", human_job(&j), human_matches(&j)));
            } else {
                out.ok(&j, || {
                    format!(
                        "{}\nwatch with `oxytalon templates status {} --wait`, read with `oxytalon templates results {}`",
                        human_job(&j),
                        j.id,
                        j.id
                    )
                });
            }
        }
        TemplatesCmd::Status { id, wait: wait_for } => {
            let j = if wait_for {
                wait(c, id).await?
            } else {
                get(c, id).await?
            };
            out.ok(&j, || human_job(&j));
        }
        TemplatesCmd::Results {
            id,
            requests,
            limit,
            offset,
        } => {
            let j = get(c, id).await?;
            if requests {
                let r = c
                    .list_job_results(pb::ListJobResultsRequest {
                        job_id: id,
                        limit,
                        offset,
                        ..Default::default()
                    })
                    .await
                    .map_err(st)?
                    .into_inner();
                out.ok(&r, || {
                    let mut lines = vec![format!(
                        "{:>5} {:>7} {:>6}  {:<32} {}",
                        "SEQ", "FLOW", "STATUS", "TEMPLATE", "REQUEST"
                    )];
                    for x in &r.results {
                        let e = x.extra_json.as_deref().map(json).unwrap_or_default();
                        lines.push(format!(
                            "{:>5} {:>7} {:>6}  {:<32} {} {}{}",
                            x.seq,
                            x.flow_id.map_or("-".into(), |f| f.to_string()),
                            if x.refused {
                                "refused".to_string()
                            } else {
                                x.status.map_or("-".into(), |s| s.to_string())
                            },
                            clip(e["template"].as_str().unwrap_or("?"), 32),
                            e["method"].as_str().unwrap_or(""),
                            e["url"].as_str().unwrap_or(""),
                            x.error
                                .as_deref()
                                .map(|m| format!("  ({})", clip(m, 80)))
                                .unwrap_or_default()
                        ));
                    }
                    lines.join("\n")
                });
            } else {
                let s = j.summary_json.as_deref().map(json).unwrap_or_default();
                let data = serde_json::json!({
                    "job_id": j.id,
                    "state": j.state,
                    "matches": s["matches"],
                    "results": s["results"],
                });
                out.ok(&data, || human_matches(&j));
            }
        }
        TemplatesCmd::Cancel { id } => {
            get(c, id).await?;
            let j = c
                .control_job(pb::ControlJobRequest {
                    id,
                    op: "cancel".into(),
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&j, || format!("cancel: scan {} is {}", j.id, j.state));
        }
        TemplatesCmd::Dirs { set, clear } => {
            let r = if set.is_empty() && !clear {
                c.get_template_settings(pb::GetTemplateSettingsRequest {})
                    .await
                    .map_err(st)?
                    .into_inner()
            } else {
                c.set_template_settings(pb::SetTemplateSettingsRequest {
                    dirs: absolute(&set)?,
                })
                .await
                .map_err(st)?
                .into_inner()
            };
            out.ok(&r, || {
                format!(
                    "default dirs: {}\nproject dir:  {} ({})",
                    if r.dirs.is_empty() {
                        "(none)".to_string()
                    } else {
                        r.dirs.join(", ")
                    },
                    r.project_dir,
                    if r.project_dir_exists {
                        "used"
                    } else {
                        "absent"
                    }
                )
            });
        }
    }
    Ok(())
}
