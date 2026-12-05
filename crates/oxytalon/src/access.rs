//! `oxytalon access`: replay recorded flows under other identities (session
//! profiles) and flag the ones served the same protected resource — broken
//! access control.

use clap::{Args, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum AccessCmd {
    /// Replay flows under test profiles and compare each reply to the baseline.
    Run(RunArgs),
}

#[derive(Args)]
pub(crate) struct RunArgs {
    /// Recorded flow id to replay (repeat for several).
    #[arg(long = "flow", required = true)]
    flows: Vec<i64>,
    /// Test identity to replay under: a session profile name, or
    /// `unauthenticated` for the built-in anonymous identity (no session,
    /// `Cookie` and `Authorization` stripped). Repeat for several identities.
    #[arg(long = "profile", required = true)]
    profiles: Vec<String>,
    /// Establish the baseline under this profile instead of replaying the
    /// request as-is (the identity it was captured with).
    #[arg(long = "baseline-profile")]
    baseline_profile: Option<String>,
    /// Body similarity (0..1) at or above which two 2xx replies are the same
    /// resource. Default 0.90.
    #[arg(long)]
    similarity: Option<f64>,
}

pub(crate) async fn access(cmd: AccessCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        AccessCmd::Run(a) => {
            let req = pb::RunAccessScanRequest {
                flows: a.flows,
                profiles: a.profiles,
                baseline_profile: a.baseline_profile,
                similarity: a.similarity.unwrap_or(0.0),
            };
            let reply = c.run_access_scan(req).await.map_err(st)?.into_inner();
            out.ok(&reply, || human_report(&reply));
        }
    }
    Ok(())
}

fn human_report(r: &pb::AccessScanReply) -> String {
    let mut lines = Vec::new();
    for c in &r.comparisons {
        let detail = match c.verdict.as_str() {
            "same_resource" => format!(
                "BROKEN ACCESS CONTROL - served HTTP {} ({:.0}% similar to baseline)",
                c.test_status,
                c.similarity * 100.0
            ),
            "enforced" => format!("enforced (HTTP {})", c.test_status),
            "different" => format!(
                "different content (HTTP {}, {:.0}% similar)",
                c.test_status,
                c.similarity * 100.0
            ),
            "baseline_not_protected" => {
                format!(
                    "skipped: baseline was HTTP {} (not a 2xx)",
                    c.baseline_status
                )
            }
            "test_error" => "replay failed (no response or refused)".to_string(),
            other => other.to_string(),
        };
        lines.push(format!("flow {} as {}: {detail}", c.flow_id, c.profile));
    }
    let mut text = lines.join("\n");
    if !text.is_empty() {
        text.push_str("\n\n");
    }
    text.push_str(&format!(
        "{} finding(s) raised; read them with `oxytalon findings --source access`",
        r.findings
    ));
    text
}
