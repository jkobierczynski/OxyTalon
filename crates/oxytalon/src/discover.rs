//! `oxytalon discover`: start, watch, read and cancel content discoveries.
//! A discovery requests names from wordlists (and names already seen on the
//! host) under a site's directories, judges each answer against what an
//! unknown name returns, searches the directories it finds, and tries
//! backups, routes and parameters.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, clip, st};

/// Most bytes read from one wordlist file.
const MAX_WORDLIST: u64 = 16 << 20;

/// Where to look and with what.
#[derive(Args, Clone)]
pub(crate) struct DiscoverArgs {
    /// Absolute http(s) URLs; each one's directory is searched.
    #[arg(required = true)]
    urls: Vec<String>,
    /// Built-in lists to use (repeat): dirs, files, config, api, backups.
    /// Default: all of them, or none when --wordlist or --word is given.
    #[arg(long = "list")]
    lists: Vec<String>,
    /// A wordlist file, one entry per line, `#` comments (repeat).
    #[arg(long = "wordlist")]
    wordlists: Vec<PathBuf>,
    /// A word to try (repeat).
    #[arg(long = "word")]
    words: Vec<String>,
    /// Extensions tried with file names (repeat; default php, asp, aspx,
    /// jsp, html, js, json, txt).
    #[arg(long = "ext")]
    extensions: Vec<String>,
    /// Do not try names already seen on the host.
    #[arg(long)]
    no_observed: bool,
    /// Do not probe endpoints found for parameters.
    #[arg(long)]
    no_params: bool,
    /// Do not take routes from responses.
    #[arg(long)]
    no_routes: bool,
    /// How deep to search directories found (0: the start directories
    /// only). Default 3.
    #[arg(long)]
    max_depth: Option<u32>,
    /// Most requests (0 uses the default, 5000).
    #[arg(long, default_value_t = 0)]
    max_requests: u64,
    /// Requests per second (0 uses the default, 20). Halved on each 429/503.
    #[arg(long, default_value_t = 0.0)]
    rate: f64,
    /// Stop after this long, ms (0: no limit).
    #[arg(long, default_value_t = 0)]
    max_duration: u64,
    /// A path prefix never requested, like /logout (repeat).
    #[arg(long)]
    exclude: Vec<String>,
    /// Send under this session profile (authenticated discovery).
    #[arg(long = "session-profile", visible_alias = "profile")]
    session_profile: Option<String>,
    /// Also use SecLists' content and parameter lists: small, medium or
    /// large. The daemon finds SecLists itself (see `oxytalon wordlists
    /// show`).
    #[arg(long, value_name = "SIZE")]
    seclists: Option<String>,
}

impl DiscoverArgs {
    fn to_pb(&self, dry_run: bool) -> Result<pb::StartDiscoveryRequest, Error> {
        let mut words = self.words.clone();
        for path in &self.wordlists {
            let meta = std::fs::metadata(path)
                .map_err(|e| Error::invalid(format!("{}: {e}", path.display())))?;
            if meta.len() > MAX_WORDLIST {
                return Err(Error::invalid(format!(
                    "{}: larger than {} MiB",
                    path.display(),
                    MAX_WORDLIST >> 20
                )));
            }
            let bytes = std::fs::read(path)
                .map_err(|e| Error::invalid(format!("{}: {e}", path.display())))?;
            words.extend(
                String::from_utf8_lossy(&bytes)
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(str::to_string),
            );
        }
        Ok(pb::StartDiscoveryRequest {
            urls: self.urls.clone(),
            lists: self.lists.clone(),
            words,
            extensions: self.extensions.clone(),
            observed: Some(!self.no_observed),
            params: Some(!self.no_params),
            routes: Some(!self.no_routes),
            max_depth: self.max_depth,
            max_requests: self.max_requests,
            rate_per_s: self.rate,
            max_duration_ms: self.max_duration,
            exclude: self.exclude.clone(),
            session_profile: self.session_profile.clone(),
            dry_run,
            seclists: self.seclists.clone().unwrap_or_default(),
        })
    }
}

#[derive(Subcommand)]
pub(crate) enum DiscoverCmd {
    /// Start a discovery under one or more URLs.
    Start {
        #[command(flatten)]
        args: Box<DiscoverArgs>,
        /// Check and describe it without sending anything.
        #[arg(long)]
        dry_run: bool,
        /// Start and return without waiting for it to finish.
        #[arg(long)]
        no_wait: bool,
    },
    /// A discovery's progress.
    Status {
        id: i64,
        /// Poll until it finishes.
        #[arg(long)]
        wait: bool,
    },
    /// What a discovery found. Lookalikes (many identical successful
    /// answers, probably a catch-all) are left out unless --all.
    Results {
        id: i64,
        /// Include the likely false positives.
        #[arg(long)]
        all: bool,
        #[arg(long, default_value_t = 0)]
        limit: u32,
        #[arg(long, default_value_t = 0)]
        offset: u64,
    },
    /// Cancel a running discovery.
    Cancel { id: i64 },
}

fn summary(j: &pb::Job) -> serde_json::Value {
    j.summary_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default()
}

fn human_job(j: &pb::Job) -> String {
    let mut text = format!(
        "discover {} ({}) {}  by {}\nunder    {}\nprogress {} sent, {} refused, {} errors",
        j.id, j.kind, j.state, j.actor, j.target, j.sent, j.refused, j.errors
    );
    if let Some(m) = &j.message {
        text += &format!("\nmessage  {m}");
    }
    let s = summary(j);
    if s.is_object() {
        let n = |k: &str| s[k].as_u64().unwrap_or(0);
        text += &format!(
            "\nfound    {} ({} directories searched, {} parameters, {} routes tried)\nfiltered {} not-found lookalikes, {} likely false positives\nthrottled {} times, rate now {}/s",
            n("hits"),
            n("directories"),
            n("params"),
            n("routes"),
            n("soft_404"),
            s["likely_false_positives"].as_array().map_or(0, Vec::len),
            n("throttled"),
            s["rate_per_s"].as_f64().unwrap_or(0.0),
        );
        if let Some(why) = s["stopped"].as_str() {
            text += &format!("\nstopped  {why}");
        }
        if let Some(dirs) = s["catch_all"].as_array()
            && !dirs.is_empty()
        {
            let dirs: Vec<&str> = dirs.iter().filter_map(|d| d.as_str()).collect();
            text += &format!(
                "\nleft     {} (answers everything alike: catch-all)",
                dirs.join(", ")
            );
        }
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
            let found = summary(&j)["hits"].as_u64().unwrap_or(0);
            eprint!(
                "\rdiscover {id} {}: {} sent, {found} found   ",
                j.state, j.sent
            );
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

fn human_results(r: &pb::ListJobResultsReply, hidden: usize) -> String {
    let mut lines = Vec::new();
    if r.results.is_empty() {
        lines.push("nothing found".to_string());
    } else {
        lines.push(format!(
            "{:>5} {:>6} {:<14} {:<7} {}",
            "SEQ", "STATUS", "CLASS", "KIND", "URL"
        ));
        for x in &r.results {
            let e: serde_json::Value = x
                .extra_json
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();
            let url = e["url"].as_str().unwrap_or("-");
            let status = x.status.map_or("-".into(), |s| s.to_string());
            let mut line = format!(
                "{:>5} {:>6} {:<14} {:<7} {}",
                x.seq,
                status,
                clip(e["class"].as_str().unwrap_or("-"), 14),
                clip(e["kind"].as_str().unwrap_or("-"), 7),
                clip(url, 90),
            );
            if let Some(loc) = e["location"].as_str() {
                line += &format!(" -> {}", clip(loc, 40));
            }
            lines.push(line);
        }
    }
    if hidden > 0 {
        lines.push(format!(
            "{hidden} likely false positive(s) left out (identical successful answers); --all shows them"
        ));
    }
    lines.join("\n")
}

pub(crate) async fn discover(cmd: DiscoverCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        DiscoverCmd::Start {
            args,
            dry_run,
            no_wait,
        } => {
            let job = c
                .start_discovery(args.to_pb(dry_run)?)
                .await
                .map_err(st)?
                .into_inner();
            if dry_run || no_wait {
                out.ok(&job, || human_job(&job));
                return Ok(());
            }
            let job = wait(c, job.id).await?;
            out.ok(&job, || {
                format!(
                    "{}\n\nread what was found with `oxytalon discover results {}`",
                    human_job(&job),
                    job.id
                )
            });
        }
        DiscoverCmd::Status { id, wait: wait_for } => {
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
        DiscoverCmd::Results {
            id,
            all,
            limit,
            offset,
        } => {
            let job = c
                .get_job(pb::GetJobRequest { id })
                .await
                .map_err(st)?
                .into_inner();
            let flagged: Vec<u64> = summary(&job)["likely_false_positives"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_u64()).collect())
                .unwrap_or_default();
            let mut r = c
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
            let before = r.results.len();
            if !all {
                r.results.retain(|x| !flagged.contains(&x.seq));
            }
            let hidden = before - r.results.len();
            out.ok(&r, || human_results(&r, hidden));
        }
        DiscoverCmd::Cancel { id } => {
            let j = c
                .control_job(pb::ControlJobRequest {
                    id,
                    op: "cancel".into(),
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&j, || format!("cancel: discover {} is {}", j.id, j.state));
        }
    }
    Ok(())
}
