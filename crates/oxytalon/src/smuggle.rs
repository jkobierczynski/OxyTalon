//! `oxytalon smuggle`: start, watch and read HTTP request-smuggling scans and
//! list the detection techniques.

use std::time::Duration;

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::active::TargetArgs;
use super::{Output, clip, st};

#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
pub(crate) enum SmuggleCmd {
    /// Start a request-smuggling scan over flows, a site-map subtree or a raw
    /// request. Intrusive and opt-in (needs the `smuggler` module).
    Scan {
        #[command(flatten)]
        targets: TargetArgs,
        /// Techniques to try by id (repeat); default: the whole catalogue.
        #[arg(long = "technique")]
        techniques: Vec<String>,
        /// Requests per second (default 5).
        #[arg(long)]
        rate: Option<f64>,
        /// Cap on total requests (default 1000; at most 5000).
        #[arg(long)]
        max_requests: Option<u64>,
        /// Per-endpoint request cap (default 300).
        #[arg(long)]
        per_endpoint: Option<u64>,
        /// Timing-probe read timeout, ms.
        #[arg(long)]
        timing_timeout: Option<u64>,
        /// Differential-probe read timeout, ms.
        #[arg(long)]
        diff_timeout: Option<u64>,
        /// Times a positive must reproduce before it is confirmed (default 2).
        #[arg(long)]
        verify_rounds: Option<u64>,
        /// Stop after this long, ms (0: no limit).
        #[arg(long, default_value_t = 0)]
        max_duration: u64,
        /// Draw concurrency and rate from this named resource pool, shared
        /// with every other job on it, instead of --rate (oxytalon pools).
        /// Omit to keep the scan's own budget.
        #[arg(long, value_name = "NAME")]
        pool: Option<String>,
        /// Check and describe the scan without sending anything.
        #[arg(long)]
        dry_run: bool,
        /// Start and return without waiting for the scan to finish.
        #[arg(long)]
        no_wait: bool,
    },
    /// A smuggle scan's progress.
    Status {
        id: i64,
        /// Poll until it finishes.
        #[arg(long)]
        wait: bool,
    },
    /// The findings a smuggle scan (or all smuggle scans) produced.
    Results {
        /// A scan job id (default: all smuggle findings).
        id: Option<i64>,
        #[arg(long, default_value_t = 0)]
        limit: u32,
    },
    /// Cancel a running smuggle scan.
    Cancel { id: i64 },
    /// The detection techniques (CL.TE, TE.CL and TE.TE obfuscations).
    Techniques,
}

fn human_job(j: &pb::Job) -> String {
    let mut text = format!(
        "scan {} ({}) {}  by {}\ntarget   {}\nprogress {} of {} endpoints, {} refused, {} errors",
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
                "\rscan {id} {}: {} of {} endpoints   ",
                j.state, j.sent, j.total
            );
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

fn human_findings(r: &pb::ListFindingsReply) -> String {
    if r.findings.is_empty() {
        return "no smuggle findings".into();
    }
    let mut lines = vec![format!(
        "{:>5} {:<8} {:<30} {:<24} {:<12} {}",
        "ID", "SEVERITY", "TITLE", "URL", "PARAM", "CONFIDENCE"
    )];
    for f in &r.findings {
        lines.push(format!(
            "{:>5} {:<8} {:<30} {:<24} {:<12} {}",
            f.id,
            f.severity,
            clip(&f.title, 30),
            clip(&f.url, 24),
            clip(f.param.as_deref().unwrap_or("-"), 12),
            f.confidence,
        ));
    }
    lines.join("\n")
}

pub(crate) async fn smuggle(cmd: SmuggleCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        SmuggleCmd::Scan {
            targets,
            techniques,
            rate,
            max_requests,
            per_endpoint,
            timing_timeout,
            diff_timeout,
            verify_rounds,
            max_duration,
            pool,
            dry_run,
            no_wait,
        } => {
            use pb::start_active_scan_request::Targets as A;
            use pb::start_smuggle_scan_request::Targets as S;
            let targets = match targets.to_pb()? {
                A::Flows(f) => S::Flows(f),
                A::Subtree(s) => S::Subtree(s),
                A::Raw(r) => S::Raw(r),
                A::Api(a) => S::Api(a),
            };
            let req = pb::StartSmuggleScanRequest {
                targets: Some(targets),
                techniques,
                rate_per_s: rate.unwrap_or(0.0),
                max_requests: max_requests.unwrap_or(0),
                per_endpoint: per_endpoint.unwrap_or(0),
                timing_timeout_ms: timing_timeout.unwrap_or(0),
                diff_timeout_ms: diff_timeout.unwrap_or(0),
                verify_rounds: verify_rounds.unwrap_or(0),
                max_duration_ms: max_duration,
                pool: pool.unwrap_or_default(),
                dry_run,
            };
            let job = c.start_smuggle_scan(req).await.map_err(st)?.into_inner();
            if dry_run || no_wait {
                out.ok(&job, || human_job(&job));
                return Ok(());
            }
            let job = wait(c, job.id).await?;
            out.ok(&job, || {
                format!(
                    "{}\n\nread findings with `oxytalon smuggle results {}`",
                    human_job(&job),
                    job.id
                )
            });
        }
        SmuggleCmd::Status { id, wait: wait_for } => {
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
        SmuggleCmd::Results { id, limit } => {
            // Smuggle findings carry source "smuggle"; a job id is informational
            // (findings are shared, not owned by one scan).
            let _ = id;
            let r = c
                .list_findings(pb::ListFindingsRequest {
                    filter: Some(pb::FindingFilter {
                        source: Some("smuggle".into()),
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
        SmuggleCmd::Cancel { id } => {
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
        SmuggleCmd::Techniques => {
            let r = c
                .list_smuggle_techniques(pb::ListSmuggleTechniquesRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let mut lines = vec![format!("{:<28} {:<24} {}", "ID", "LABEL", "CWE")];
                for t in &r.techniques {
                    lines.push(format!(
                        "{:<28} {:<24} CWE-{}",
                        clip(&t.id, 28),
                        clip(&t.label, 24),
                        t.cwe,
                    ));
                }
                lines.join("\n")
            });
        }
    }
    Ok(())
}
