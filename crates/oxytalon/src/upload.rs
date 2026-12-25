//! `oxytalon upload`: start, watch and read file-upload scans and list the
//! detection techniques.

use std::time::Duration;

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::active::TargetArgs;
use super::{Output, clip, st};

#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
pub(crate) enum UploadCmd {
    /// Start a file-upload scan over flows, a site-map subtree or a raw
    /// request. It varies the file part of each captured multipart upload.
    /// Intrusive and opt-in (needs the `upload` module).
    Scan {
        #[command(flatten)]
        targets: TargetArgs,
        /// The multipart field to attack; default: the first field with a
        /// filename.
        #[arg(long)]
        field: Option<String>,
        /// Techniques to try by id (repeat); default: the whole catalogue.
        #[arg(long = "technique")]
        techniques: Vec<String>,
        /// Payload strength: low, medium, high or insane (default medium).
        #[arg(long)]
        strength: Option<String>,
        /// Requests per second (default 10).
        #[arg(long)]
        rate: Option<f64>,
        /// Cap on total requests (default 2000; at most 20000).
        #[arg(long)]
        max_requests: Option<u64>,
        /// Per-request read timeout, ms.
        #[arg(long)]
        timeout: Option<u64>,
        /// Stop after this long, ms (0: no limit).
        #[arg(long, default_value_t = 0)]
        max_duration: u64,
        /// Send every probe through this named session profile.
        #[arg(long)]
        session_profile: Option<String>,
        /// Check and describe the scan without sending anything.
        #[arg(long)]
        dry_run: bool,
        /// Start and return without waiting for the scan to finish.
        #[arg(long)]
        no_wait: bool,
    },
    /// An upload scan's progress.
    Status {
        id: i64,
        /// Poll until it finishes.
        #[arg(long)]
        wait: bool,
    },
    /// The findings an upload scan (or all upload scans) produced.
    Results {
        /// A scan job id (default: all upload findings).
        id: Option<i64>,
        #[arg(long, default_value_t = 0)]
        limit: u32,
    },
    /// Cancel a running upload scan.
    Cancel { id: i64 },
    /// The detection techniques (served-active, bypasses, traversal, XXE, SSRF).
    Techniques,
}

fn human_job(j: &pb::Job) -> String {
    let mut text = format!(
        "scan {} ({}) {}  by {}\ntarget   {}\nprogress {} of {} targets, {} refused, {} errors",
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
                "\rscan {id} {}: {} of {} targets   ",
                j.state, j.sent, j.total
            );
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

fn human_findings(r: &pb::ListFindingsReply) -> String {
    if r.findings.is_empty() {
        return "no upload findings".into();
    }
    let mut lines = vec![format!(
        "{:>5} {:<5} {:<8} {:<30} {:<24} {}",
        "ID", "TIER", "SEVERITY", "TITLE", "URL", "CONFIDENCE"
    )];
    for f in &r.findings {
        lines.push(format!(
            "{:>5} {:<5} {:<8} {:<30} {:<24} {}",
            f.id,
            clip(&f.tier, 5),
            f.severity,
            clip(&f.title, 30),
            clip(&f.url, 24),
            f.confidence,
        ));
    }
    lines.join("\n")
}

pub(crate) async fn upload(cmd: UploadCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        UploadCmd::Scan {
            targets,
            field,
            techniques,
            strength,
            rate,
            max_requests,
            timeout,
            max_duration,
            session_profile,
            dry_run,
            no_wait,
        } => {
            use pb::start_active_scan_request::Targets as A;
            use pb::start_upload_scan_request::Targets as U;
            let targets = match targets.to_pb()? {
                A::Flows(f) => U::Flows(f),
                A::Subtree(s) => U::Subtree(s),
                A::Raw(r) => U::Raw(r),
                A::Api(a) => U::Api(a),
            };
            let req = pb::StartUploadScanRequest {
                targets: Some(targets),
                field: field.unwrap_or_default(),
                techniques,
                strength: strength.unwrap_or_default(),
                rate_per_s: rate.unwrap_or(0.0),
                max_requests: max_requests.unwrap_or(0),
                timeout_ms: timeout.unwrap_or(0),
                max_duration_ms: max_duration,
                session_profile,
                dry_run,
            };
            let job = c.start_upload_scan(req).await.map_err(st)?.into_inner();
            if dry_run || no_wait {
                out.ok(&job, || human_job(&job));
                return Ok(());
            }
            let job = wait(c, job.id).await?;
            out.ok(&job, || {
                format!(
                    "{}\n\nread findings with `oxytalon upload results {}`",
                    human_job(&job),
                    job.id
                )
            });
        }
        UploadCmd::Status { id, wait: wait_for } => {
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
        UploadCmd::Results { id, limit } => {
            // Upload findings carry source "upload"; a job id is informational
            // (findings are shared, not owned by one scan).
            let _ = id;
            let r = c
                .list_findings(pb::ListFindingsRequest {
                    filter: Some(pb::FindingFilter {
                        source: Some("upload".into()),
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
        UploadCmd::Cancel { id } => {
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
        UploadCmd::Techniques => {
            let r = c
                .list_upload_techniques(pb::ListUploadTechniquesRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let mut lines = vec![format!("{:<22} {:<30} {}", "ID", "TITLE", "OAST")];
                for t in &r.techniques {
                    lines.push(format!(
                        "{:<22} {:<30} {}",
                        clip(&t.id, 22),
                        clip(&t.title, 30),
                        if t.needs_oast { "needs OAST" } else { "-" },
                    ));
                }
                lines.join("\n")
            });
        }
    }
    Ok(())
}
