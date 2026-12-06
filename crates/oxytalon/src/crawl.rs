//! `oxytalon crawl`: start, watch, read and cancel crawls. A crawl walks a
//! site from seed URLs through the scope-checked connector, recording each
//! page as a flow that replay, fuzzing and scans can start from.

use std::time::Duration;

use clap::{Args, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, clip, st};

/// Seed URLs and crawl limits.
#[derive(Args, Clone)]
pub(crate) struct CrawlArgs {
    /// Absolute http(s) seed URLs (at least one).
    #[arg(required = true)]
    seeds: Vec<String>,
    /// Deepest link distance from a seed to follow (seeds are 0). Default 3.
    #[arg(long)]
    max_depth: Option<u32>,
    /// Stop after this many pages (0 uses the default, 500).
    #[arg(long, default_value_t = 0)]
    max_pages: u64,
    /// Per-host page cap (0: none).
    #[arg(long, default_value_t = 0)]
    per_host: u64,
    /// Follow links off the seed hosts too (default: stay on them).
    #[arg(long)]
    cross_host: bool,
    /// Extra hostnames to allow besides the seeds' (repeat).
    #[arg(long = "host")]
    extra_hosts: Vec<String>,
    /// Do not turn GET forms into requests.
    #[arg(long)]
    no_forms: bool,
    /// Also submit POST forms (off by default; a POST can change state).
    #[arg(long)]
    submit_forms: bool,
    /// Ignore robots.txt (and do not read its Sitemap: lines).
    #[arg(long)]
    ignore_robots: bool,
    /// Requests per second (0 uses the default, 10).
    #[arg(long, default_value_t = 0.0)]
    rate: f64,
    /// Stop after this long, ms (0: no limit).
    #[arg(long, default_value_t = 0)]
    max_duration: u64,
    /// Crawl under this session profile (authenticated crawl).
    #[arg(long = "session-profile", visible_alias = "profile")]
    session_profile: Option<String>,
}

impl CrawlArgs {
    fn to_pb(&self, dry_run: bool) -> pb::StartCrawlRequest {
        pb::StartCrawlRequest {
            seeds: self.seeds.clone(),
            max_depth: self.max_depth.unwrap_or(0),
            max_pages: self.max_pages,
            per_host: self.per_host,
            same_host: !self.cross_host,
            extra_hosts: self.extra_hosts.clone(),
            include_forms: !self.no_forms,
            submit_forms: self.submit_forms,
            follow_robots: !self.ignore_robots,
            rate_per_s: self.rate,
            max_duration_ms: self.max_duration,
            session_profile: self.session_profile.clone(),
            dry_run,
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum CrawlCmd {
    /// Start a crawl from one or more seed URLs.
    Start {
        #[command(flatten)]
        args: CrawlArgs,
        /// Check and describe the crawl without sending anything.
        #[arg(long)]
        dry_run: bool,
        /// Start and return without waiting for the crawl to finish.
        #[arg(long)]
        no_wait: bool,
    },
    /// A crawl's progress.
    Status {
        id: i64,
        /// Poll until it finishes.
        #[arg(long)]
        wait: bool,
    },
    /// The pages a crawl fetched.
    Results {
        id: i64,
        #[arg(long, default_value_t = 0)]
        limit: u32,
        #[arg(long, default_value_t = 0)]
        offset: u64,
    },
    /// Cancel a running crawl.
    Cancel { id: i64 },
}

fn human_job(j: &pb::Job) -> String {
    let mut text = format!(
        "crawl {} ({}) {}  by {}\nseeds    {}\nprogress {} fetched, {} refused, {} errors",
        j.id, j.kind, j.state, j.actor, j.target, j.sent, j.refused, j.errors
    );
    if let Some(m) = &j.message {
        text += &format!("\nmessage  {m}");
    }
    if let Some(s) = &j.summary_json {
        text += &format!("\nsummary  {s}");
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
            eprint!("\rcrawl {id} {}: {} fetched   ", j.state, j.sent);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

fn human_results(r: &pb::ListJobResultsReply) -> String {
    if r.results.is_empty() {
        return "no pages".into();
    }
    let mut lines = vec![format!(
        "{:>5} {:>6} {:>5} {:<8} {}",
        "SEQ", "STATUS", "DEPTH", "VIA", "URL"
    )];
    for x in &r.results {
        let e: serde_json::Value = x
            .extra_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        let url = e["url"].as_str().unwrap_or("-");
        let depth = e["depth"].as_u64().map_or("-".into(), |d| d.to_string());
        let via = x
            .payloads
            .first()
            .and_then(|p| p.value.as_deref())
            .unwrap_or("-");
        let status = if x.refused {
            "refused".into()
        } else {
            x.status.map_or("-".into(), |s| s.to_string())
        };
        lines.push(format!(
            "{:>5} {:>6} {:>5} {:<8} {}",
            x.seq,
            status,
            depth,
            clip(via, 8),
            clip(url, 70),
        ));
    }
    lines.join("\n")
}

pub(crate) async fn crawl(cmd: CrawlCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        CrawlCmd::Start {
            args,
            dry_run,
            no_wait,
        } => {
            let job = c
                .start_crawl(args.to_pb(dry_run))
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
                    "{}\n\nread pages with `oxytalon crawl results {}`",
                    human_job(&job),
                    job.id
                )
            });
        }
        CrawlCmd::Status { id, wait: wait_for } => {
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
        CrawlCmd::Results { id, limit, offset } => {
            let r = c
                .list_job_results(pb::ListJobResultsRequest {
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
            out.ok(&r, || human_results(&r));
        }
        CrawlCmd::Cancel { id } => {
            let j = c
                .control_job(pb::ControlJobRequest {
                    id,
                    op: "cancel".into(),
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&j, || format!("cancel: crawl {} is {}", j.id, j.state));
        }
    }
    Ok(())
}
