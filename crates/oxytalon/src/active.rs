//! `oxytalon active`: start, watch and read active scans, list rules and
//! read or set the active-scan policy.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, clip, read_raw, st};

/// Which targets an active scan runs over.
#[derive(Args, Clone)]
pub(crate) struct TargetArgs {
    /// A captured flow to scan (repeat for several).
    #[arg(long = "from-flow", conflicts_with_all = ["subtree", "target", "api"])]
    from_flow: Vec<i64>,
    /// Every flow under a site-map subtree: `host` or `host/path/prefix`.
    #[arg(long, conflicts_with_all = ["from_flow", "target", "api"])]
    subtree: Option<String>,
    /// `http://host[:port]` or `https://host[:port]`, with `--raw`.
    #[arg(long, requires = "raw", conflicts_with_all = ["from_flow", "subtree", "api"])]
    target: Option<String>,
    /// The operations of a stored API model (`oxytalon api list`): the
    /// requests its import built. Safe operations only unless
    /// `--include-unsafe`.
    #[arg(long, conflicts_with_all = ["from_flow", "subtree", "target"])]
    api: Option<i64>,
    /// With `--api`: only these operations (key `"GET /pets/{id}"` or
    /// operation id; repeatable).
    #[arg(long, requires = "api")]
    operation: Vec<String>,
    /// With `--api`: only operations with this tag (repeatable).
    #[arg(long, requires = "api")]
    tag: Vec<String>,
    /// With `--api`: only operations whose path template matches this glob
    /// (`/pets/*`).
    #[arg(long = "api-path", requires = "api")]
    api_path: Option<String>,
    /// With `--api`: also operations that change data (PUT, POST, ...).
    #[arg(long, requires = "api")]
    include_unsafe: bool,
    /// The raw request, from a file or `-` for stdin (with `--target`).
    #[arg(long, requires = "target")]
    raw: Option<PathBuf>,
    /// TLS server name to send instead of the host (with `--target`).
    #[arg(long, requires = "target")]
    sni: Option<String>,
    /// `1.1` or `2` (with `--target`).
    #[arg(long, requires = "target")]
    http_version: Option<String>,
}

impl TargetArgs {
    pub(crate) fn to_pb(&self) -> Result<pb::start_active_scan_request::Targets, Error> {
        use pb::start_active_scan_request::Targets;
        if !self.from_flow.is_empty() {
            return Ok(Targets::Flows(pb::FlowIds {
                ids: self.from_flow.clone(),
            }));
        }
        if let Some(s) = &self.subtree {
            let (host, path) = s.split_once('/').map_or((s.as_str(), ""), |(h, p)| (h, p));
            let path = if path.is_empty() {
                String::new()
            } else {
                format!("/{}", path.trim_start_matches('/'))
            };
            return Ok(Targets::Subtree(pb::SubtreeTarget {
                host: host.to_string(),
                path,
            }));
        }
        if let Some(api) = self.api {
            return Ok(Targets::Api(pb::ApiTarget {
                api,
                operations: self.operation.clone(),
                tags: self.tag.clone(),
                path: self.api_path.clone().unwrap_or_default(),
                include_unsafe: self.include_unsafe,
            }));
        }
        if let (Some(url), Some(raw)) = (&self.target, &self.raw) {
            return Ok(Targets::Raw(pb::RawTarget {
                url: url.clone(),
                request: read_raw(raw)?,
                sni: self.sni.clone(),
                http_version: self.http_version.clone().unwrap_or_default(),
            }));
        }
        Err(Error::invalid(
            "give --from-flow ID (repeatable), --subtree HOST[/PATH], --api ID, or --target URL with --raw FILE",
        ))
    }
}

/// Policy flags shared by `scan` and `policy set`.
#[derive(Args, Clone)]
pub(crate) struct PolicyArgs {
    /// Payload count per rule: low, medium (default), high, insane.
    #[arg(long)]
    strength: Option<String>,
    /// Confidence to report at: low (default), medium, high.
    #[arg(long)]
    threshold: Option<String>,
    /// Also run intrusive rules (state-changing or heavy). Off by default.
    #[arg(long)]
    intrusive: bool,
    /// Run only these rule ids (repeat); disables the rest.
    #[arg(long = "rule")]
    only_rules: Vec<String>,
    /// Do not run these rule ids (repeat).
    #[arg(long = "disable-rule")]
    disable_rules: Vec<String>,
}

impl PolicyArgs {
    fn is_empty(&self) -> bool {
        self.strength.is_none()
            && self.threshold.is_none()
            && !self.intrusive
            && self.only_rules.is_empty()
            && self.disable_rules.is_empty()
    }

    /// Build a policy. With `--rule`, the base `enabled` is false and the
    /// named rules are turned on; `--disable-rule` turns rules off.
    fn to_pb(&self) -> pb::ActivePolicy {
        let mut rules: HashMap<String, pb::ActiveRuleSetting> = HashMap::new();
        for id in &self.only_rules {
            rules.insert(
                id.clone(),
                pb::ActiveRuleSetting {
                    enabled: Some(true),
                    ..Default::default()
                },
            );
        }
        for id in &self.disable_rules {
            rules.insert(
                id.clone(),
                pb::ActiveRuleSetting {
                    enabled: Some(false),
                    ..Default::default()
                },
            );
        }
        pb::ActivePolicy {
            enabled: self.only_rules.is_empty(),
            strength: self.strength.clone().unwrap_or_else(|| "medium".into()),
            threshold: self.threshold.clone().unwrap_or_else(|| "low".into()),
            include_intrusive: self.intrusive,
            categories: Vec::new(),
            rules,
        }
    }
}

/// Insertion point and limit flags for `scan`.
#[derive(Args, Clone)]
pub(crate) struct ScanArgs {
    /// Insertion points, comma-separated: query, form, json, multipart, xml,
    /// graphql, protobuf, path, cookies, names. Default: query, form, json,
    /// multipart, xml, graphql, protobuf.
    #[arg(long, value_delimiter = ',')]
    points: Vec<String>,
    /// Header names to attack (repeat). `--header default` adds the built-in
    /// set (User-Agent, Referer, X-Forwarded-For).
    #[arg(long = "header")]
    headers: Vec<String>,
    /// Concurrent probes (default 4).
    #[arg(long)]
    concurrency: Option<u32>,
    /// Requests per second (default 10).
    #[arg(long)]
    rate: Option<f64>,
    /// Cap on total requests (default 5000).
    #[arg(long)]
    max_requests: Option<u64>,
    /// Per-host request cap (0: no extra cap).
    #[arg(long, default_value_t = 0)]
    per_host: u64,
    /// Per-request timeout, ms (default 15000).
    #[arg(long)]
    timeout: Option<u32>,
    /// Stop after this long, ms (0: no limit).
    #[arg(long, default_value_t = 0)]
    max_duration: u64,
    /// Record every probe as a flow, not only those that back a finding.
    #[arg(long)]
    record_all: bool,
    /// Scan through this session profile (authenticated scan).
    #[arg(long = "session-profile", visible_alias = "profile")]
    session_profile: Option<String>,
    /// Also attack the hidden inputs Param Miner found on each target ("mine,
    /// then scan"): query, form, header and cookie inputs it added.
    #[arg(long = "found-inputs", visible_alias = "with-found")]
    found_inputs: bool,
    /// Do not scan the HTML forms found on each recorded page as extra
    /// targets (on by default, so form-body parameters are probed).
    #[arg(long = "no-scan-forms")]
    no_scan_forms: bool,
    /// Re-test each finding before it is recorded, which sets its tier:
    /// `standard` (Medium and above, within a fifth of --max-requests),
    /// `thorough` (everything, more rounds, within half) or `off`.
    #[arg(long = "verify", value_name = "LEVEL", default_value = "standard",
          value_parser = ["off", "standard", "thorough"])]
    verify: String,
    /// Draw concurrency and rate from this named resource pool, shared with
    /// every other job on it, instead of the scan's own limits
    /// (oxytalon pools). Omit to keep the scan's own budget.
    #[arg(long, value_name = "NAME")]
    pool: Option<String>,
}

impl ScanArgs {
    fn points_pb(&self) -> Result<Option<pb::ActivePoints>, Error> {
        if self.points.is_empty() && self.headers.is_empty() {
            return Ok(None);
        }
        let mut p = pb::ActivePoints::default();
        if !self.points.is_empty() {
            // Any explicit list means "exactly these".
            p.query = Some(false);
            p.form = Some(false);
            p.json = Some(false);
            p.multipart = Some(false);
            p.xml = Some(false);
            p.path = Some(false);
            p.cookies = Some(false);
            p.graphql = Some(false);
            p.protobuf = Some(false);
            p.names = Some(false);
            for k in &self.points {
                match k.trim() {
                    "query" => p.query = Some(true),
                    "form" => p.form = Some(true),
                    "json" => p.json = Some(true),
                    "multipart" => p.multipart = Some(true),
                    "xml" => p.xml = Some(true),
                    "path" => p.path = Some(true),
                    "cookies" => p.cookies = Some(true),
                    "graphql" => p.graphql = Some(true),
                    "protobuf" => p.protobuf = Some(true),
                    "names" => p.names = Some(true),
                    other => {
                        return Err(Error::invalid(format!("unknown insertion point {other:?}")));
                    }
                }
            }
        }
        for h in &self.headers {
            if h.eq_ignore_ascii_case("default") {
                p.default_headers = true;
            } else {
                p.headers.push(h.clone());
            }
        }
        Ok(Some(p))
    }

    fn limits_pb(&self) -> pb::JobLimits {
        pb::JobLimits {
            concurrency: self.concurrency.unwrap_or(0),
            rate_per_s: self.rate.unwrap_or(0.0),
            max_requests: self.max_requests.unwrap_or(0),
            timeout_ms: self.timeout.unwrap_or(0),
            stop_on_status: Vec::new(),
            stop_error_rate: None,
            stop_time_ms: None,
            ..Default::default()
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
pub(crate) enum ActiveCmd {
    /// Start an active scan.
    Scan {
        #[command(flatten)]
        targets: TargetArgs,
        #[command(flatten)]
        policy: PolicyArgs,
        #[command(flatten)]
        args: ScanArgs,
        /// Check and describe the scan without sending anything.
        #[arg(long)]
        dry_run: bool,
        /// Start and return without waiting for the scan to finish.
        #[arg(long)]
        no_wait: bool,
    },
    /// An active scan's progress.
    Status {
        id: i64,
        /// Poll until it finishes.
        #[arg(long)]
        wait: bool,
    },
    /// The findings an active scan (or all active scans) produced.
    Results {
        /// A scan job id (default: all active findings).
        id: Option<i64>,
        #[arg(long, default_value_t = 0)]
        limit: u32,
    },
    /// Cancel a running active scan.
    Cancel { id: i64 },
    /// The active-scan rules and whether the default policy runs each.
    Rules,
    /// Read or set the project's default active-scan policy.
    #[command(subcommand)]
    Policy(ActivePolicyCmd),
}

#[derive(Subcommand)]
pub(crate) enum ActivePolicyCmd {
    /// Show the stored default policy.
    Show,
    /// Set the default policy.
    Set {
        #[command(flatten)]
        policy: PolicyArgs,
    },
}

fn human_job(j: &pb::Job) -> String {
    let mut text = format!(
        "scan {} ({}) {}  by {}\ntarget   {}\nprogress {} of {} units, {} refused, {} errors",
        j.id, j.kind, j.state, j.actor, j.target, j.sent, j.total, j.refused, j.errors
    );
    if let Some(m) = &j.message {
        text += &format!("\nmessage  {m}");
    }
    if let Some(s) = &j.summary_json {
        text += &waf_lines(s);
        text += &format!("\nsummary  {s}");
    }
    text
}

/// Untested parts of a scan listed for people; the JSON has them all.
const UNTESTED_SHOWN: usize = 10;

/// What a WAF or rate limit kept the scan from testing, when one did.
pub(crate) fn waf_lines(summary: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(summary).unwrap_or_default();
    let waf = &v["waf"];
    let Some(note) = waf["note"].as_str() else {
        return String::new();
    };
    let mut text = format!("\nwaf      {note}");
    let rows = waf["untested"].as_array().map_or(&[][..], Vec::as_slice);
    for u in rows.iter().take(UNTESTED_SHOWN) {
        let s = |k: &str| u[k].as_str().unwrap_or("-");
        text += &format!(
            "\n         {} {} on {} ({}): {}",
            if s("tested") == "no" {
                "not tested   "
            } else {
                "partly tested"
            },
            s("rule"),
            s("target"),
            s("point"),
            s("reason"),
        );
    }
    let all = [&waf["not_tested"], &waf["partly_tested"]]
        .iter()
        .filter_map(|n| n.as_u64())
        .sum::<u64>() as usize;
    if all > rows.len().min(UNTESTED_SHOWN) {
        text += &format!(
            "\n         and {} more (`--json` lists up to {} of them)",
            all - rows.len().min(UNTESTED_SHOWN),
            rows.len()
        );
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
                "\rscan {id} {}: {} of {} units   ",
                j.state, j.sent, j.total
            );
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

fn human_findings(r: &pb::ListFindingsReply) -> String {
    if r.findings.is_empty() {
        return "no active findings".into();
    }
    let mut lines = vec![format!(
        "{:>5} {:<8} {:<26} {:<24} {:<14} {}",
        "ID", "SEVERITY", "TITLE", "URL", "PARAM", "PAYLOAD"
    )];
    for f in &r.findings {
        lines.push(format!(
            "{:>5} {:<8} {:<26} {:<24} {:<14} {}",
            f.id,
            f.severity,
            clip(&f.title, 26),
            clip(&f.url, 24),
            clip(f.param.as_deref().unwrap_or("-"), 14),
            clip(f.payload.as_deref().unwrap_or("-"), 40),
        ));
    }
    lines.join("\n")
}

pub(crate) async fn active(cmd: ActiveCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        ActiveCmd::Scan {
            targets,
            policy,
            args,
            dry_run,
            no_wait,
        } => {
            let req = pb::StartActiveScanRequest {
                targets: Some(targets.to_pb()?),
                policy: Some(policy.to_pb()),
                points: args.points_pb()?,
                limits: Some(args.limits_pb()),
                per_host: args.per_host,
                max_duration_ms: args.max_duration,
                record_all: args.record_all,
                session_profile: args.session_profile.clone(),
                dry_run,
                found_inputs: args.found_inputs,
                scan_forms: Some(!args.no_scan_forms),
                verification: args.verify.clone(),
                pool: args.pool.clone().unwrap_or_default(),
            };
            let job = c.start_active_scan(req).await.map_err(st)?.into_inner();
            if dry_run || no_wait {
                out.ok(&job, || human_job(&job));
                return Ok(());
            }
            let job = wait(c, job.id).await?;
            out.ok(&job, || {
                format!(
                    "{}\n\nread findings with `oxytalon active results {}`",
                    human_job(&job),
                    job.id
                )
            });
        }
        ActiveCmd::Status { id, wait: wait_for } => {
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
        ActiveCmd::Results { id, limit } => {
            // Active findings carry source "active"; a job id is informational
            // (findings are shared, not owned by one scan).
            let _ = id;
            let r = c
                .list_findings(pb::ListFindingsRequest {
                    filter: Some(pb::FindingFilter {
                        source: Some("active".into()),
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
        ActiveCmd::Cancel { id } => {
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
        ActiveCmd::Rules => {
            let r = c
                .list_active_rules(pb::ListActiveRulesRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let mut lines = vec![format!(
                    "{:<24} {:<6} {:<7} {:<14} {:<5} {:<9} {}",
                    "ID", "ZAP", "CWE", "CATEGORY", "ON", "INTRUSIVE", "NAME"
                )];
                for x in &r.rules {
                    lines.push(format!(
                        "{:<24} {:<6} {:<7} {:<14} {:<5} {:<9} {}",
                        clip(&x.id, 24),
                        x.zap_plugin_id,
                        x.cwe,
                        x.category,
                        if x.enabled { "yes" } else { "no" },
                        if x.intrusive { "yes" } else { "no" },
                        x.name,
                    ));
                }
                lines.join("\n")
            });
        }
        ActiveCmd::Policy(ActivePolicyCmd::Show) => {
            let p = c
                .get_active_policy(pb::GetActivePolicyRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&p, || human_policy(&p));
        }
        ActiveCmd::Policy(ActivePolicyCmd::Set { policy }) => {
            if policy.is_empty() {
                return Err(Error::invalid(
                    "give at least one of --strength, --threshold, --intrusive, --rule, --disable-rule",
                ));
            }
            let p = c
                .set_active_policy(pb::SetActivePolicyRequest {
                    policy: Some(policy.to_pb()),
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&p, || format!("policy saved\n{}", human_policy(&p)));
        }
    }
    Ok(())
}

fn human_policy(p: &pb::ActivePolicy) -> String {
    let mut text = format!(
        "enabled  {}\nstrength {}\nthreshold {}\nintrusive {}",
        p.enabled, p.strength, p.threshold, p.include_intrusive
    );
    if !p.categories.is_empty() {
        let cats: Vec<String> = p
            .categories
            .iter()
            .map(|c| format!("{}={}", c.category, c.enabled))
            .collect();
        text += &format!("\ncategories {}", cats.join(", "));
    }
    if !p.rules.is_empty() {
        let mut ids: Vec<&String> = p.rules.keys().collect();
        ids.sort();
        let rules: Vec<String> = ids
            .iter()
            .map(|id| {
                let s = &p.rules[*id];
                format!(
                    "{}={}",
                    id,
                    s.enabled.map_or("set".into(), |e| e.to_string())
                )
            })
            .collect();
        text += &format!("\nrules     {}", rules.join(", "));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_waf_kept_from_being_tested_is_listed() {
        assert_eq!(waf_lines(r#"{"waf":null}"#), "");
        let row = r#"{"rule":"active/x","target":"GET http://a.test/","point":"query:id","tested":"no","reason":"blocked"}"#;
        let rows = [row; 12].join(",");
        let t = waf_lines(&format!(
            r#"{{"waf":{{"note":"Blocked 12.","not_tested":12,"partly_tested":3,"untested":[{rows}]}}}}"#
        ));
        assert!(t.starts_with("\nwaf      Blocked 12."), "{t}");
        assert_eq!(t.matches("active/x on GET http://a.test/").count(), 10);
        assert!(t.contains("and 5 more"), "{t}");
    }
}
