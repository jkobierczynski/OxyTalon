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
    /// Horizontal IDOR: replay a request as other identities with their own
    /// object ids in its slots.
    Horizontal(HorizontalArgs),
    /// Vertical privilege checks: replay a request as lower identities,
    /// as-is and with other methods.
    Vertical(VerticalArgs),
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
    /// The test identities should be denied these requests (they are of lower
    /// privilege, or anonymous): a same-resource match is then High. Without
    /// it, matches are Low, low confidence, since identities of equal
    /// privilege may see the same page.
    #[arg(long = "expect-denied")]
    expect_denied: bool,
}

pub(crate) async fn access(cmd: AccessCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        AccessCmd::Horizontal(a) => {
            let mut swaps = Vec::new();
            for raw in &a.swap {
                let (profile, flows) = raw.split_once('=').ok_or_else(|| {
                    Error::invalid(format!("--swap is PROFILE=FLOW[,FLOW…], got {raw:?}"))
                })?;
                let mut source_flows = Vec::new();
                for f in flows.split(',') {
                    source_flows.push(f.trim().parse::<i64>().map_err(|_| {
                        Error::invalid(format!("--swap flow id is a number, got {f:?}"))
                    })?);
                }
                swaps.push(pb::IdSwap {
                    profile: profile.trim().to_string(),
                    source_flows,
                });
            }
            let req = pb::RunHorizontalScanRequest {
                flow: a.flow,
                swaps,
                similarity: a.similarity.unwrap_or(0.0),
            };
            let reply = c.run_horizontal_scan(req).await.map_err(st)?.into_inner();
            out.ok(&reply, || human_horizontal(&reply));
        }
        AccessCmd::Vertical(a) => {
            let req = pb::RunVerticalScanRequest {
                flow: a.flow,
                profiles: a.profiles,
                methods: a
                    .methods
                    .iter()
                    .flat_map(|m| m.split(',').map(str::trim).map(str::to_string))
                    .collect(),
                similarity: a.similarity.unwrap_or(0.0),
                expect_denied: a.expect_denied,
            };
            let reply = c.run_vertical_scan(req).await.map_err(st)?.into_inner();
            out.ok(&reply, || human_vertical(&reply));
        }
        AccessCmd::Run(a) => {
            let req = pb::RunAccessScanRequest {
                flows: a.flows,
                profiles: a.profiles,
                baseline_profile: a.baseline_profile,
                similarity: a.similarity.unwrap_or(0.0),
                expect_denied: a.expect_denied,
            };
            let reply = c.run_access_scan(req).await.map_err(st)?.into_inner();
            out.ok(&reply, || human_report(&reply));
        }
    }
    Ok(())
}

#[derive(Args)]
pub(crate) struct HorizontalArgs {
    /// Recorded flow whose request is tested.
    #[arg(long)]
    flow: i64,
    /// Identities to try, with the flows to take their ids from:
    /// `--swap PROFILE=FLOW[,FLOW…]` (repeat per identity). `unauthenticated`
    /// is the built-in anonymous identity.
    #[arg(long = "swap", required = true)]
    swap: Vec<String>,
    /// Body similarity (0..1) at or above which two 2xx replies are the same
    /// resource. Default 0.90.
    #[arg(long)]
    similarity: Option<f64>,
}

#[derive(Args)]
pub(crate) struct VerticalArgs {
    /// Recorded flow whose request is tested.
    #[arg(long)]
    flow: i64,
    /// Lower-privilege identity to replay as: a session profile name, or
    /// `unauthenticated` (repeat for several).
    #[arg(long = "profile", required = true)]
    profiles: Vec<String>,
    /// Methods to swap to (the request's own method is skipped; comma
    /// separated). Default GET, POST, PUT, PATCH, DELETE.
    #[arg(long = "methods")]
    methods: Vec<String>,
    /// Body similarity (0..1) at or above which two 2xx replies are the same
    /// resource. Default 0.90.
    #[arg(long)]
    similarity: Option<f64>,
    /// The test identities should be denied these requests (they are of lower
    /// privilege, or anonymous): a same-resource match is then High. Without
    /// it, matches are Low, low confidence, since identities of equal
    /// privilege may see the same page.
    #[arg(long = "expect-denied")]
    expect_denied: bool,
}

fn verdict_text(verdict: &str, similarity: f64, status: u32, baseline: u32) -> String {
    match verdict {
        "same_resource" => format!(
            "BROKEN - served HTTP {status} ({:.0}% similar to baseline HTTP {baseline})",
            similarity * 100.0
        ),
        "enforced" => format!("enforced (HTTP {status})"),
        "different" => format!(
            "different content (HTTP {status}, {:.0}% similar)",
            similarity * 100.0
        ),
        "baseline_not_protected" => format!("skipped: baseline was HTTP {baseline} (not a 2xx)"),
        "test_error" => "replay failed (no response or refused)".to_string(),
        other => other.to_string(),
    }
}

fn human_horizontal(r: &pb::HorizontalScanReply) -> String {
    let mut lines = Vec::new();
    for c in &r.comparisons {
        let detail = verdict_text(&c.verdict, c.similarity, c.test_status, c.baseline_status);
        lines.push(format!(
            "flow {} as {} ({}: {} -> {}): {detail}",
            c.flow_id,
            c.profile,
            c.slot,
            if c.was.is_empty() { "?" } else { &c.was },
            c.with
        ));
    }
    let mut text = lines.join("\n");
    if !text.is_empty() {
        text.push_str(&format!("\n{} new finding(s)", r.findings));
    }
    text
}

fn human_vertical(r: &pb::VerticalScanReply) -> String {
    let mut lines = Vec::new();
    for c in &r.comparisons {
        let detail = verdict_text(&c.verdict, c.similarity, c.test_status, c.baseline_status);
        let how = if c.method == "route" {
            "route as-is".to_string()
        } else {
            format!("method {}", c.method)
        };
        lines.push(format!(
            "flow {} as {} ({how}): {detail}",
            c.flow_id, c.profile
        ));
    }
    let mut text = lines.join("\n");
    if !text.is_empty() {
        text.push_str(&format!("\n{} new finding(s)", r.findings));
    }
    text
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
