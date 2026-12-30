//! `oxytalon mine`: Param Miner. Start, watch, read and cancel mining
//! jobs that find the hidden query, form, JSON, header and cookie inputs of
//! endpoints; list the inputs found (the inventory) and the names learned
//! from the engagement's traffic.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::active::TargetArgs;
use super::{Output, clip, st};

/// Most bytes read from one wordlist file.
const MAX_WORDLIST: u64 = 16 << 20;

/// What to mine and with which names.
#[derive(Args, Clone)]
pub(crate) struct MineArgs {
    #[command(flatten)]
    targets: TargetArgs,
    /// Places to mine, comma-separated: query, form, json, header, cookie.
    /// Default: all of them (form and json only where the body is one).
    #[arg(long, value_delimiter = ',')]
    locations: Vec<String>,
    /// A parameter name to try first (repeat).
    #[arg(long = "param")]
    params: Vec<String>,
    /// A header name to try first (repeat).
    #[arg(long = "header")]
    headers: Vec<String>,
    /// A cookie name to try first (repeat).
    #[arg(long = "cookie")]
    cookies: Vec<String>,
    /// A file of parameter names, one per line, `#` comments (repeat).
    #[arg(long = "params-file")]
    params_files: Vec<PathBuf>,
    /// A file of header names (repeat).
    #[arg(long = "headers-file")]
    headers_files: Vec<PathBuf>,
    /// Do not try the built-in lists.
    #[arg(long)]
    no_builtin: bool,
    /// Do not try names learned from the engagement's traffic.
    #[arg(long)]
    no_learned: bool,
    /// Also SecLists' parameter and header lists: small, medium or large.
    /// The daemon finds SecLists itself (see `oxytalon wordlists show`).
    #[arg(long, value_name = "SIZE")]
    seclists: Option<String>,
    /// A fixed value to try after random ones (repeat; default 1).
    #[arg(long = "value")]
    values: Vec<String>,
    /// Requests per endpoint (0 uses the default, 300).
    #[arg(long, default_value_t = 0)]
    per_endpoint: u64,
    /// Requests for the whole job (0 uses the default, 5000).
    #[arg(long, default_value_t = 0)]
    max_requests: u64,
    /// Requests per second (0 uses the default, 10). Halved on each 429/503.
    #[arg(long, default_value_t = 0.0)]
    rate: f64,
    /// Stop after this long, ms (0: no limit).
    #[arg(long, default_value_t = 0)]
    max_duration: u64,
    /// Send under this session profile (authenticated mining).
    #[arg(long = "session-profile", visible_alias = "profile")]
    session_profile: Option<String>,
    /// After mining each endpoint, run cache-key analysis: is it cached, and
    /// is any input unkeyed (web cache poisoning)? Every probe carries its
    /// own random cache buster, so the bare URL is never written to.
    #[arg(long)]
    cache: bool,
    /// Verify cache findings, which sets their tier: each unkeyed input is
    /// tested again alone with a fresh buster and canary. `standard`,
    /// `thorough` or `off`.
    #[arg(long = "verify", value_name = "LEVEL", default_value = "standard",
          value_parser = ["off", "standard", "thorough"])]
    verify: String,
    /// Draw concurrency and rate from this named resource pool, shared with
    /// every other job on it, instead of --rate (oxytalon pools). Omit to
    /// keep the job's own budget.
    #[arg(long, value_name = "NAME")]
    pool: Option<String>,
}

fn read_names(files: &[PathBuf], into: &mut Vec<String>) -> Result<(), Error> {
    for path in files {
        let meta = std::fs::metadata(path)
            .map_err(|e| Error::invalid(format!("{}: {e}", path.display())))?;
        if meta.len() > MAX_WORDLIST {
            return Err(Error::invalid(format!(
                "{}: larger than {} MiB",
                path.display(),
                MAX_WORDLIST >> 20
            )));
        }
        let bytes =
            std::fs::read(path).map_err(|e| Error::invalid(format!("{}: {e}", path.display())))?;
        into.extend(
            String::from_utf8_lossy(&bytes)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_string),
        );
    }
    Ok(())
}

impl MineArgs {
    fn to_pb(&self, dry_run: bool) -> Result<pb::StartMineRequest, Error> {
        use pb::start_active_scan_request::Targets as A;
        use pb::start_mine_request::Targets;
        let targets = match self.targets.to_pb()? {
            A::Flows(f) => Targets::Flows(f),
            A::Subtree(s) => Targets::Subtree(s),
            A::Raw(r) => Targets::Raw(r),
            A::Api(a) => Targets::Api(a),
        };
        let mut params = self.params.clone();
        read_names(&self.params_files, &mut params)?;
        let mut headers = self.headers.clone();
        read_names(&self.headers_files, &mut headers)?;
        Ok(pb::StartMineRequest {
            targets: Some(targets),
            locations: self.locations.clone(),
            params,
            headers,
            cookies: self.cookies.clone(),
            builtin: Some(!self.no_builtin),
            learned: Some(!self.no_learned),
            seclists: self.seclists.clone().unwrap_or_default(),
            values: self.values.clone(),
            per_endpoint: self.per_endpoint,
            max_requests: self.max_requests,
            rate_per_s: self.rate,
            max_duration_ms: self.max_duration,
            session_profile: self.session_profile.clone(),
            dry_run,
            cache: self.cache,
            verification: self.verify.clone(),
            pool: self.pool.clone().unwrap_or_default(),
        })
    }
}

#[derive(Subcommand)]
pub(crate) enum MineCmd {
    /// Mine endpoints for hidden inputs.
    Start {
        #[command(flatten)]
        args: Box<MineArgs>,
        /// Check and describe it without sending anything.
        #[arg(long)]
        dry_run: bool,
        /// Start and return without waiting for it to finish.
        #[arg(long)]
        no_wait: bool,
    },
    /// A mining job's progress.
    Status {
        id: i64,
        /// Poll until it finishes.
        #[arg(long)]
        wait: bool,
    },
    /// The inputs a mining job found.
    Results {
        id: i64,
        #[arg(long, default_value_t = 0)]
        limit: u32,
        #[arg(long, default_value_t = 0)]
        offset: u64,
    },
    /// Cancel a running mining job.
    Cancel { id: i64 },
    /// Every input found so far (the attack-surface inventory).
    Inputs {
        /// Only this host.
        #[arg(long)]
        host: Option<String>,
        /// Only this path and below.
        #[arg(long)]
        path: Option<String>,
        /// Only this kind of place: query, form, json, header, cookie.
        #[arg(long)]
        location: Option<String>,
        /// Only those this job found.
        #[arg(long)]
        job: Option<i64>,
        #[arg(long, default_value_t = 0)]
        limit: u32,
    },
    /// Names learned from the engagement's traffic, most often seen first.
    Words {
        /// param, header or cookie.
        #[arg(long)]
        kind: Option<String>,
        /// Only names seen on this host (repeat).
        #[arg(long)]
        host: Vec<String>,
        #[arg(long, default_value_t = 0)]
        limit: u32,
        /// Write the names as a wordlist (one per line) to this file, or `-`
        /// for stdout. Names are deduplicated, most-seen first. Without
        /// `--limit`, up to 50000 are exported.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// The automatic miner: mines new endpoints seen in proxied traffic.
    Auto {
        #[command(subcommand)]
        cmd: AutoCmd,
    },
    /// The automatic miner's endpoints: waiting, running and mined.
    Queue {
        /// Only this state: queued, running, done, failed, cancelled, interrupted.
        #[arg(long)]
        state: Option<String>,
        #[arg(long, default_value_t = 0)]
        limit: u32,
        /// Forget the endpoints waiting.
        #[arg(long, conflicts_with_all = ["state", "limit"])]
        clear: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum AutoCmd {
    /// Settings, queue length and today's requests.
    Show,
    /// Switch it on (options change the settings too).
    On(AutoOpts),
    /// Switch it off: cancels the job mining now, keeps the queue.
    Off,
    /// Change settings without switching it on or off.
    Set(AutoOpts),
}

/// Settings left out keep their value.
#[derive(Args, Clone, Default)]
pub(crate) struct AutoOpts {
    /// Requests per second (default 5).
    #[arg(long)]
    rate: Option<f64>,
    /// Requests per endpoint (default 300).
    #[arg(long)]
    per_endpoint: Option<u64>,
    /// Requests per UTC day, all automatic jobs together (default 20000).
    #[arg(long)]
    daily_cap: Option<u64>,
    /// Days before an endpoint is mined again (default 7).
    #[arg(long)]
    remine_days: Option<u32>,
    /// Methods queued, comma-separated (default GET). A POST may change
    /// state on every one of the hundreds of requests mining sends.
    #[arg(long, value_delimiter = ',')]
    methods: Option<Vec<String>>,
    /// Places mined, comma-separated: query, form, json, header, cookie
    /// (`all` for every one).
    #[arg(long, value_delimiter = ',')]
    locations: Option<Vec<String>>,
    /// Add SecLists' lists: small, medium, large, or `none`.
    #[arg(long, value_name = "SIZE")]
    seclists: Option<String>,
}

impl AutoOpts {
    fn apply(self, s: &mut pb::MinerAutoSettings) {
        if let Some(v) = self.rate {
            s.rate_per_s = v;
        }
        if let Some(v) = self.per_endpoint {
            s.per_endpoint = v;
        }
        if let Some(v) = self.daily_cap {
            s.daily_cap = v;
        }
        if let Some(v) = self.remine_days {
            s.remine_days = v;
        }
        if let Some(v) = self.methods {
            s.methods = v;
        }
        if let Some(v) = self.locations {
            s.locations = if v.iter().any(|l| l.eq_ignore_ascii_case("all")) {
                Vec::new()
            } else {
                v
            };
        }
        if let Some(v) = self.seclists {
            s.seclists = if v.eq_ignore_ascii_case("none") {
                String::new()
            } else {
                v
            };
        }
    }
}

fn human_auto(st: &pb::MinerAutoStatus) -> String {
    let s = st.settings.clone().unwrap_or_default();
    let mut text = format!(
        "automatic miner {}
methods   {}
places    {}
rate      {}/s, {} requests per endpoint
         cap       {} requests a day ({} used today)
re-mine   after {} day(s)
seclists  {}
         queued    {} endpoint(s)",
        if s.enabled { "on" } else { "off" },
        s.methods.join(", "),
        if s.locations.is_empty() {
            "all".to_string()
        } else {
            s.locations.join(", ")
        },
        s.rate_per_s,
        s.per_endpoint,
        s.daily_cap,
        st.used_today,
        s.remine_days,
        if s.seclists.is_empty() {
            "no"
        } else {
            &s.seclists
        },
        st.queued,
    );
    if let Some(j) = st.job_id {
        text += &format!(
            "
mining    job {j} (oxytalon mine status {j})"
        );
    }
    if !st.idle.is_empty() {
        text += &format!(
            "
idle      {}",
            st.idle
        );
    }
    text
}

fn human_queue(r: &pb::ListMinerQueueReply) -> String {
    if r.endpoints.is_empty() {
        return "the queue is empty".to_string();
    }
    let mut lines = vec![format!(
        "{:<11} {:>6} {:>8} {}",
        "STATE", "FLOW", "JOB", "ENDPOINT"
    )];
    for e in &r.endpoints {
        lines.push(format!(
            "{:<11} {:>6} {:>8} {} {}:{}{}",
            e.state,
            e.flow_id,
            e.job_id.map_or("-".to_string(), |j| j.to_string()),
            e.method,
            e.host,
            e.port,
            e.route,
        ));
    }
    lines.join(
        "
",
    )
}

async fn set_auto(
    c: &mut Client,
    enabled: Option<bool>,
    opts: AutoOpts,
) -> Result<pb::MinerAutoStatus, Error> {
    let cur = c
        .get_miner_auto(pb::GetMinerAutoRequest {})
        .await
        .map_err(st)?
        .into_inner();
    let mut s = cur.settings.unwrap_or_default();
    if let Some(on) = enabled {
        s.enabled = on;
    }
    opts.apply(&mut s);
    Ok(c.set_miner_auto(s).await.map_err(st)?.into_inner())
}

fn summary(j: &pb::Job) -> serde_json::Value {
    j.summary_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default()
}

fn human_job(j: &pb::Job) -> String {
    let mut text = format!(
        "mine {} ({}) {}  by {}\nendpoints {}\nprogress {} sent, {} refused, {} errors",
        j.id, j.kind, j.state, j.actor, j.target, j.sent, j.refused, j.errors
    );
    if let Some(m) = &j.message {
        text += &format!("\nmessage  {m}");
    }
    let s = summary(j);
    if s.is_object() {
        text += &format!(
            "\nfound    {} input(s) on {} of {} endpoint(s) mined",
            s["found"].as_u64().unwrap_or(0),
            s["endpoints_done"].as_u64().unwrap_or(0),
            s["endpoints"].as_u64().unwrap_or(0),
        );
        for r in s["reports"].as_array().into_iter().flatten() {
            let mut line = format!(
                "\n  {}: {} found, {} requests",
                r["endpoint"].as_str().unwrap_or("?"),
                r["found"].as_u64().unwrap_or(0),
                r["requests"].as_u64().unwrap_or(0),
            );
            if let Some(e) = r["error"].as_str() {
                line += &format!(" (skipped: {e})");
            } else if let Some(why) = r["stopped"].as_str() {
                line += &format!(" (stopped: {why})");
            }
            text += &line;
        }
    }
    text += &crate::active::waf_lines(j.summary_json.as_deref().unwrap_or_default());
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
            let found = summary(&j)["found"].as_u64().unwrap_or(0);
            eprint!("\rmine {id} {}: {} sent, {found} found   ", j.state, j.sent);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

fn human_results(r: &pb::ListJobResultsReply) -> String {
    if r.results.is_empty() {
        return "nothing found".to_string();
    }
    let mut lines = vec![format!(
        "{:>4} {:<12} {:<24} {:<10} {}",
        "SEQ", "PLACE", "NAME", "SIGNAL", "ENDPOINT"
    )];
    for x in &r.results {
        let e: serde_json::Value = x
            .extra_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        lines.push(format!(
            "{:>4} {:<12} {:<24} {:<10} {}",
            x.seq,
            clip(e["location"].as_str().unwrap_or("-"), 12),
            clip(e["name"].as_str().unwrap_or("-"), 24),
            clip(e["signal"]["kind"].as_str().unwrap_or("-"), 10),
            clip(e["endpoint"].as_str().unwrap_or("-"), 80),
        ));
        if let Some(why) = e["reason"].as_str() {
            lines.push(format!("     {}", clip(why, 110)));
        }
    }
    lines.join("\n")
}

fn human_inputs(r: &pb::ListMinerInputsReply) -> String {
    if r.inputs.is_empty() {
        return "no inputs found yet".to_string();
    }
    let mut lines = vec![format!(
        "{:<12} {:<24} {:<10} {}",
        "PLACE", "NAME", "SIGNAL", "ENDPOINT"
    )];
    for i in &r.inputs {
        lines.push(format!(
            "{:<12} {:<24} {:<10} {} {}://{}:{}{}{}",
            clip(&i.location, 12),
            clip(&i.name, 24),
            clip(&i.signal, 10),
            i.method,
            i.scheme,
            i.host,
            i.port,
            i.path,
            i.flow_id.map_or(String::new(), |f| format!("  (flow {f})")),
        ));
    }
    lines.join("\n")
}

fn human_words(r: &pb::ListMinerWordsReply) -> String {
    if r.words.is_empty() {
        return "no names learned yet (they are learned from proxied traffic while the \
                discover module is on)"
            .to_string();
    }
    let mut lines = vec![format!(
        "{:<7} {:>6} {:<32} {}",
        "KIND", "SEEN", "NAME", "HOST"
    )];
    for w in &r.words {
        lines.push(format!(
            "{:<7} {:>6} {:<32} {}",
            w.kind,
            w.seen,
            clip(&w.name, 32),
            w.host
        ));
    }
    lines.join("\n")
}

/// The learned names as a wordlist: deduplicated, most-seen first (the
/// order the daemon returns), one per line.
fn wordlist(r: &pb::ListMinerWordsReply) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    r.words
        .iter()
        .map(|w| w.name.as_str())
        .filter(|n| seen.insert(*n))
        .map(str::to_string)
        .collect()
}

/// Write the learned names to `file` (or stdout for `-`) as a wordlist.
fn export_words(r: &pb::ListMinerWordsReply, file: &PathBuf, out: &Output) -> Result<(), Error> {
    let names = wordlist(r);
    let mut body = names.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    if file.as_os_str() == "-" {
        use std::io::Write;
        let mut so = std::io::stdout().lock();
        so.write_all(body.as_bytes())
            .and_then(|()| so.flush())
            .map_err(|e| Error::internal(e.to_string()))?;
        return Ok(());
    }
    std::fs::write(file, body.as_bytes())
        .map_err(|e| Error::invalid(format!("{}: {e}", file.display())))?;
    let data = serde_json::json!({
        "out": file,
        "names": names.len(),
    });
    out.ok(&data, || {
        format!("{} names written to {}", names.len(), file.display())
    });
    Ok(())
}

pub(crate) async fn mine(cmd: MineCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        MineCmd::Start {
            args,
            dry_run,
            no_wait,
        } => {
            let job = c
                .start_mine(args.to_pb(dry_run)?)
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
                    "{}\n\nread what was found with `oxytalon mine results {}`",
                    human_job(&job),
                    job.id
                )
            });
        }
        MineCmd::Status { id, wait: wait_for } => {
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
        MineCmd::Results { id, limit, offset } => {
            let r = c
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
            out.ok(&r, || human_results(&r));
        }
        MineCmd::Cancel { id } => {
            let j = c
                .control_job(pb::ControlJobRequest {
                    id,
                    op: "cancel".into(),
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&j, || format!("cancel: mine {} is {}", j.id, j.state));
        }
        MineCmd::Inputs {
            host,
            path,
            location,
            job,
            limit,
        } => {
            let r = c
                .list_miner_inputs(pb::ListMinerInputsRequest {
                    host: host.unwrap_or_default(),
                    path: path.unwrap_or_default(),
                    location: location.unwrap_or_default(),
                    job_id: job.unwrap_or(0),
                    limit,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_inputs(&r));
        }
        MineCmd::Words {
            kind,
            host,
            limit,
            out: file,
        } => {
            // When exporting and no limit is set, take as many as the daemon
            // allows, so the wordlist is the whole learned set.
            let ask = if file.is_some() && limit == 0 {
                50_000
            } else {
                limit
            };
            let r = c
                .list_miner_words(pb::ListMinerWordsRequest {
                    kind: kind.unwrap_or_default(),
                    hosts: host,
                    limit: ask,
                })
                .await
                .map_err(st)?
                .into_inner();
            match file {
                Some(file) => export_words(&r, &file, out)?,
                None => out.ok(&r, || human_words(&r)),
            }
        }
        MineCmd::Auto { cmd } => {
            let st = match cmd {
                AutoCmd::Show => c
                    .get_miner_auto(pb::GetMinerAutoRequest {})
                    .await
                    .map_err(st)?
                    .into_inner(),
                AutoCmd::On(o) => set_auto(c, Some(true), o).await?,
                AutoCmd::Off => set_auto(c, Some(false), AutoOpts::default()).await?,
                AutoCmd::Set(o) => set_auto(c, None, o).await?,
            };
            out.ok(&st, || human_auto(&st));
        }
        MineCmd::Queue {
            state,
            limit,
            clear,
        } => {
            if clear {
                let r = c
                    .clear_miner_queue(pb::ClearMinerQueueRequest {})
                    .await
                    .map_err(st)?
                    .into_inner();
                out.ok(&r, || format!("removed {} waiting endpoint(s)", r.removed));
            } else {
                let r = c
                    .list_miner_queue(pb::ListMinerQueueRequest {
                        state: state.unwrap_or_default(),
                        limit,
                    })
                    .await
                    .map_err(st)?
                    .into_inner();
                out.ok(&r, || human_queue(&r));
            }
        }
    }
    Ok(())
}
