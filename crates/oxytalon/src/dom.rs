//! `oxytalon dom`: start, watch and read DOM security scans (DOM XSS and
//! client-side open redirection), run in a headless browser on the daemon.

use std::time::Duration;

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, clip, st};

#[derive(Subcommand)]
pub(crate) enum DomCmd {
    /// Scan one or more page URLs for DOM-based vulnerabilities. Loads each
    /// page in a headless browser behind a private scope-checked listener
    /// (needs the `dom` module, which requires `crawl.browser`).
    Scan {
        /// Absolute http(s) page URLs to scan.
        #[arg(required = true)]
        urls: Vec<String>,
        /// Pages visited at most (default 50; at most 200).
        #[arg(long)]
        max_pages: Option<u64>,
        /// Follow-up probes per page at most (default 64).
        #[arg(long)]
        per_page: Option<u64>,
        /// Cap on total browser requests (default 2000; at most 100000).
        #[arg(long)]
        max_requests: Option<u64>,
        /// Requests per second (default 10).
        #[arg(long)]
        rate: Option<f64>,
        /// Longest one page load may take, ms (default 15000).
        #[arg(long)]
        nav_timeout: Option<u64>,
        /// Quiet-network window after a page load, ms (default 500).
        #[arg(long)]
        quiet: Option<u64>,
        /// Stop after this long, ms (0: no limit).
        #[arg(long, default_value_t = 0)]
        max_duration: u64,
        /// Check and describe the scan without starting a browser.
        #[arg(long)]
        dry_run: bool,
        /// Start and return without waiting for the scan to finish.
        #[arg(long)]
        no_wait: bool,
    },
    /// A DOM scan's progress.
    Status {
        id: i64,
        /// Poll until it finishes.
        #[arg(long)]
        wait: bool,
    },
    /// The findings a DOM scan (or all DOM scans) produced.
    Results {
        /// A scan job id (default: all DOM findings).
        id: Option<i64>,
        #[arg(long, default_value_t = 0)]
        limit: u32,
    },
    /// Cancel a running DOM scan.
    Cancel { id: i64 },
}

fn human_job(j: &pb::Job) -> String {
    let mut text = format!(
        "scan {} ({}) {}  by {}\ntarget   {}\nprogress {} of {} pages, {} refused, {} errors",
        j.id, j.kind, j.state, j.actor, j.target, j.sent, j.total, j.refused, j.errors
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
            eprint!(
                "\rscan {id} {}: {} of {} pages   ",
                j.state, j.sent, j.total
            );
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

fn human_findings(r: &pb::ListFindingsReply) -> String {
    if r.findings.is_empty() {
        return "no DOM findings".into();
    }
    let mut lines = vec![format!(
        "{:>5} {:<8} {:<28} {:<28} {:<16} {}",
        "ID", "SEVERITY", "TITLE", "URL", "PARAM", "TIER"
    )];
    for f in &r.findings {
        lines.push(format!(
            "{:>5} {:<8} {:<28} {:<28} {:<16} {}",
            f.id,
            f.severity,
            clip(&f.title, 28),
            clip(&f.url, 28),
            clip(f.param.as_deref().unwrap_or("-"), 16),
            f.tier,
        ));
    }
    lines.join("\n")
}

pub(crate) async fn dom(cmd: DomCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        DomCmd::Scan {
            urls,
            max_pages,
            per_page,
            max_requests,
            rate,
            nav_timeout,
            quiet,
            max_duration,
            dry_run,
            no_wait,
        } => {
            let req = pb::StartDomScanRequest {
                urls,
                max_pages: max_pages.unwrap_or(0),
                per_page: per_page.unwrap_or(0),
                max_requests: max_requests.unwrap_or(0),
                rate_per_s: rate.unwrap_or(0.0),
                nav_timeout_ms: nav_timeout.unwrap_or(0),
                quiet_ms: quiet.unwrap_or(0),
                max_duration_ms: max_duration,
                dry_run,
            };
            let job = c.start_dom_scan(req).await.map_err(st)?.into_inner();
            if dry_run || no_wait {
                out.ok(&job, || human_job(&job));
                return Ok(());
            }
            let job = wait(c, job.id).await?;
            out.ok(&job, || {
                format!(
                    "{}\n\nread findings with `oxytalon dom results {}`",
                    human_job(&job),
                    job.id
                )
            });
        }
        DomCmd::Status { id, wait: wait_for } => {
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
        DomCmd::Results { id, limit } => {
            // DOM findings carry source "dom"; a job id is informational
            // (findings are shared, not owned by one scan).
            let _ = id;
            let r = c
                .list_findings(pb::ListFindingsRequest {
                    filter: Some(pb::FindingFilter {
                        source: Some("dom".into()),
                        ..Default::default()
                    }),
                    limit,
                    offset: 0,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_findings(&r));
        }
        DomCmd::Cancel { id } => {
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
    }
    Ok(())
}
