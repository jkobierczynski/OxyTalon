//! `oxytalon findings retest`: look again at recorded findings. Each one's
//! proof runs again through its verifier (fresh canaries and controls), or
//! for passive findings the check runs on a fresh answer, or the evidence is
//! looked for; the outcome goes in the finding's verification history.

use clap::Args;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, st};

#[derive(Args, Clone, Default)]
pub(crate) struct RetestArgs {
    /// More rounds per finding.
    #[arg(long)]
    thorough: bool,
    /// Mark findings not reproduced `fixed` (audited). Fixed findings still
    /// present are always reopened.
    #[arg(long)]
    mark_fixed: bool,
    /// Also resend requests whose method is not GET, HEAD or OPTIONS.
    #[arg(long)]
    allow_unsafe: bool,
    /// Requests per second (default 5).
    #[arg(long, default_value_t = 0.0)]
    rate: f64,
    /// The most requests (default 1000, at most 10000).
    #[arg(long, default_value_t = 0)]
    max_requests: u64,
    /// Per-request timeout in milliseconds (default 20000).
    #[arg(long, default_value_t = 0)]
    timeout_ms: u64,
    /// Stop after this long (0: no limit).
    #[arg(long, default_value_t = 0)]
    max_duration_ms: u64,
    /// Send with this session profile.
    #[arg(long, alias = "profile")]
    session_profile: Option<String>,
    /// Show the plan; send nothing.
    #[arg(long)]
    dry_run: bool,
    /// Start it and return the job.
    #[arg(long)]
    no_wait: bool,
}

pub(crate) async fn retest(
    c: &mut Client,
    out: &Output,
    ids: Vec<i64>,
    filter: Option<pb::FindingFilter>,
    a: RetestArgs,
) -> Result<(), Error> {
    let req = pb::StartRetestRequest {
        finding_ids: ids,
        filter,
        level: if a.thorough { "thorough" } else { "standard" }.into(),
        mark_fixed: a.mark_fixed,
        allow_unsafe: a.allow_unsafe,
        rate_per_s: a.rate,
        max_requests: a.max_requests,
        timeout_ms: a.timeout_ms,
        max_duration_ms: a.max_duration_ms,
        session_profile: a.session_profile,
        dry_run: a.dry_run,
    };
    let job = c.start_retest(req).await.map_err(st)?.into_inner();
    if a.dry_run || a.no_wait {
        out.ok(&job, || plan_text(&job));
        return Ok(());
    }
    let job = wait_job(c, job.id).await?;
    out.ok(&job, || result_text(&job));
    Ok(())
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

fn plan_text(j: &pb::Job) -> String {
    let mut s = format!("job {} ({}): {}", j.id, j.kind, j.state);
    if let Some(m) = j.message.as_deref().filter(|m| !m.is_empty()) {
        s.push('\n');
        s.push_str(m);
    }
    if let Ok(cfg) = serde_json::from_str::<serde_json::Value>(&j.config_json)
        && let Some(skipped) = cfg["skipped"].as_array()
    {
        for k in skipped {
            s.push_str(&format!(
                "\n  skip #{}: {}",
                k["finding"],
                k["reason"].as_str().unwrap_or("")
            ));
        }
    }
    s
}

fn result_text(j: &pb::Job) -> String {
    let mut s = format!("job {} ({}): {}", j.id, j.kind, j.state);
    let Some(sum) = j
        .summary_json
        .as_deref()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(t).ok())
    else {
        return s;
    };
    s.push_str(&format!(
        "\n{} retested: {} still present, {} not reproduced, {} inconclusive; {} skipped; {} request(s)",
        sum["retested"],
        sum["still_present"],
        sum["not_reproduced"],
        sum["inconclusive"],
        sum["skipped"],
        sum["requests"]
    ));
    let (fixed, reopened) = (sum["marked_fixed"].as_u64(), sum["reopened"].as_u64());
    if fixed.unwrap_or(0) + reopened.unwrap_or(0) > 0 {
        s.push_str(&format!(
            "\nmarked fixed: {}, reopened: {}",
            fixed.unwrap_or(0),
            reopened.unwrap_or(0)
        ));
    }
    for r in sum["results"].as_array().into_iter().flatten() {
        s.push_str(&format!(
            "\n  #{} {} [{}] {}",
            r["finding"],
            r["verdict"].as_str().unwrap_or(""),
            r["check"].as_str().unwrap_or(""),
            r["note"].as_str().unwrap_or("")
        ));
    }
    s
}
