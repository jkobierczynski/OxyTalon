//! `oxytalon crawl`: start, watch, read and cancel crawls. A crawl walks a
//! site from seed URLs through the scope-checked connector, recording each
//! page as a flow that replay, fuzzing and scans can start from.
//!
//! `oxytalon crawl browser` runs the browser crawler instead (module
//! `crawl.browser`): a headless browser on the daemon's host clicks through
//! a single-page app; `crawl states` and `crawl endpoints` read what it
//! found, `crawl do-not-click` is the project's list of what it never clicks.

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

/// Seed URLs and limits of a browser crawl.
#[derive(Args, Clone)]
pub(crate) struct BrowserArgs {
    /// Absolute http(s) seed URLs (at least one).
    #[arg(required = true)]
    seeds: Vec<String>,
    /// Screens to find at most (0 uses the default, 300).
    #[arg(long, default_value_t = 0)]
    max_states: u64,
    /// Actions from a seed to follow at most (default 5).
    #[arg(long)]
    max_depth: Option<u32>,
    /// Actions queued per screen at most (0 uses the default, 40).
    #[arg(long, default_value_t = 0)]
    max_actions: u64,
    /// Requests the browser may make in all (0 uses the default, 2000).
    #[arg(long, default_value_t = 0)]
    max_requests: u64,
    /// Follow links off the seed hosts too (default: stay on them).
    #[arg(long)]
    cross_host: bool,
    /// Extra hostnames to allow besides the seeds' (repeat).
    #[arg(long = "host")]
    extra_hosts: Vec<String>,
    /// Do not fill and submit forms.
    #[arg(long)]
    no_forms: bool,
    /// Also submit POST forms (off by default; a POST can change state).
    #[arg(long)]
    submit_posts: bool,
    /// A value for fields whose name or id contains NAME (repeat).
    #[arg(long = "form-value", value_name = "NAME=VALUE")]
    form_values: Vec<String>,
    /// Requests per second (0 uses the default, 10).
    #[arg(long, default_value_t = 0.0)]
    rate: f64,
    /// Longest one action may take, ms (0 uses the default, 15000).
    #[arg(long, default_value_t = 0)]
    action_timeout: u64,
    /// Quiet network after an action, ms (0 uses the default, 500).
    #[arg(long, default_value_t = 0)]
    quiet: u64,
    /// Stop after this long, ms (0: no limit).
    #[arg(long, default_value_t = 0)]
    max_duration: u64,
    /// Crawl logged in with this session profile.
    #[arg(long = "session-profile", visible_alias = "profile")]
    session_profile: Option<String>,
    /// When out of actions, also visit the GET endpoints JS Miner found in
    /// the captured scripts (needs the jsminer module).
    #[arg(long)]
    js_seeds: bool,
    /// Let images, fonts and media load (blocked by default).
    #[arg(long)]
    load_assets: bool,
}

impl BrowserArgs {
    fn to_pb(&self, dry_run: bool) -> Result<pb::StartBrowserCrawlRequest, Error> {
        let form_values = self
            .form_values
            .iter()
            .map(|v| {
                let (name, value) = v.split_once('=').ok_or_else(|| {
                    Error::invalid(format!("--form-value {v:?}: give NAME=VALUE"))
                })?;
                Ok(pb::CrawlFormValue {
                    name: name.to_string(),
                    value: value.to_string(),
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(pb::StartBrowserCrawlRequest {
            seeds: self.seeds.clone(),
            max_states: self.max_states,
            max_depth: self.max_depth.unwrap_or(0),
            max_actions_per_state: self.max_actions,
            same_host: !self.cross_host,
            extra_hosts: self.extra_hosts.clone(),
            fill_forms: !self.no_forms,
            submit_posts: self.submit_posts,
            form_values,
            max_requests: self.max_requests,
            rate_per_s: self.rate,
            action_timeout_ms: self.action_timeout,
            quiet_ms: self.quiet,
            max_duration_ms: self.max_duration,
            session_profile: self.session_profile.clone(),
            dry_run,
            js_seeds: self.js_seeds,
            load_assets: self.load_assets,
        })
    }
}

/// The browser crawler's do-not-click list.
#[derive(Subcommand)]
pub(crate) enum DoNotClickCmd {
    /// The list now (and the built-in one).
    Show,
    /// Replace the list.
    Set {
        #[arg(required = true)]
        words: Vec<String>,
    },
    /// Add words or phrases.
    Add {
        #[arg(required = true)]
        words: Vec<String>,
    },
    /// Remove words or phrases.
    Rm {
        #[arg(required = true)]
        words: Vec<String>,
    },
    /// Back to the built-in list.
    Reset,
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
    /// Crawl a single-page app in a headless browser on the daemon's host:
    /// clicks, client routes and forms, one action at a time (module
    /// crawl.browser).
    Browser {
        #[command(flatten)]
        args: BrowserArgs,
        /// Check and describe the crawl without starting a browser.
        #[arg(long)]
        dry_run: bool,
        /// Start and return without waiting for the crawl to finish.
        #[arg(long)]
        no_wait: bool,
    },
    /// The screens a browser crawl found, with the steps that reach each.
    States { id: i64 },
    /// The endpoints a browser crawl saw its pages call.
    Endpoints {
        id: i64,
        /// Only those only scripts asked for (no link or form points there).
        #[arg(long)]
        dynamic: bool,
    },
    /// What the browser crawler never clicks or submits (a project setting).
    #[command(subcommand, name = "do-not-click")]
    DoNotClick(DoNotClickCmd),
}

fn summary_of(j: &pb::Job) -> serde_json::Value {
    j.summary_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default()
}

fn step_text(a: &serde_json::Value) -> String {
    match a["op"].as_str().unwrap_or("") {
        "navigate" => format!("navigate {}", a["url"].as_str().unwrap_or("")),
        "click" => {
            let text = a["text"].as_str().unwrap_or("");
            if text.is_empty() {
                format!("click {}", a["selector"].as_str().unwrap_or(""))
            } else {
                format!(
                    "click \"{}\" ({})",
                    clip(text, 40),
                    a["selector"].as_str().unwrap_or("")
                )
            }
        }
        "submit" => format!(
            "submit {} ({} fields)",
            a["form"].as_str().unwrap_or(""),
            a["fills"].as_array().map_or(0, Vec::len)
        ),
        other => other.to_string(),
    }
}

fn human_states(j: &pb::Job) -> String {
    let s = summary_of(j);
    let Some(states) = s["state_list"].as_array().filter(|a| !a.is_empty()) else {
        return format!("crawl {} has no screens (yet)", j.id);
    };
    let mut lines = Vec::new();
    for st in states {
        lines.push(format!(
            "#{} depth {}  {}  {}",
            st["id"],
            st["depth"],
            clip(st["title"].as_str().unwrap_or(""), 40),
            st["url"].as_str().unwrap_or("")
        ));
        for a in st["path"].as_array().into_iter().flatten() {
            lines.push(format!("     {}", step_text(a)));
        }
    }
    if s["states"].as_u64().unwrap_or(0) as usize > states.len() {
        lines.push(format!(
            "({} screens in all; the first {} are listed)",
            s["states"],
            states.len()
        ));
    }
    lines.join("\n")
}

fn human_endpoints(list: &[serde_json::Value]) -> String {
    if list.is_empty() {
        return "no endpoints".into();
    }
    let mut lines = vec![format!(
        "{:<7} {:<7} {:>5} {:<22} {}",
        "METHOD", "DYNAMIC", "SEEN", "KINDS", "ENDPOINT"
    )];
    for e in list {
        let kinds: Vec<&str> = e["kinds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|k| k.as_str())
            .collect();
        let params: Vec<&str> = e["params"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|k| k.as_str())
            .collect();
        lines.push(format!(
            "{:<7} {:<7} {:>5} {:<22} {}{}{}",
            e["method"].as_str().unwrap_or(""),
            if e["dynamic"] == true { "yes" } else { "" },
            e["count"],
            clip(&kinds.join(","), 22),
            e["origin"].as_str().unwrap_or(""),
            e["route"].as_str().unwrap_or(""),
            if params.is_empty() {
                String::new()
            } else {
                format!("  ?{}", params.join("&"))
            }
        ));
    }
    lines.join("\n")
}

fn human_settings(s: &pb::BrowserCrawlSettings) -> String {
    format!(
        "do not click ({} words): {}",
        s.do_not_click.len(),
        s.do_not_click.join(", ")
    )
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
        CrawlCmd::Browser {
            args,
            dry_run,
            no_wait,
        } => {
            let job = c
                .start_browser_crawl(args.to_pb(dry_run)?)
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
                    "{}\n\nread the screens with `oxytalon crawl states {id}` and the endpoints with `oxytalon crawl endpoints {id}`",
                    human_job(&job),
                    id = job.id
                )
            });
        }
        CrawlCmd::States { id } => {
            let j = c
                .get_job(pb::GetJobRequest { id })
                .await
                .map_err(st)?
                .into_inner();
            let states = summary_of(&j)["state_list"].clone();
            out.ok(&states, || human_states(&j));
        }
        CrawlCmd::Endpoints { id, dynamic } => {
            let j = c
                .get_job(pb::GetJobRequest { id })
                .await
                .map_err(st)?
                .into_inner();
            let list: Vec<serde_json::Value> = summary_of(&j)["endpoint_list"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|e| !dynamic || e["dynamic"] == true)
                .collect();
            out.ok(&list, || human_endpoints(&list));
        }
        CrawlCmd::DoNotClick(cmd) => {
            let now = c
                .get_browser_crawl_settings(pb::GetBrowserCrawlSettingsRequest {})
                .await
                .map_err(st)?
                .into_inner();
            let req = match cmd {
                DoNotClickCmd::Show => {
                    out.ok(&now, || human_settings(&now));
                    return Ok(());
                }
                DoNotClickCmd::Reset => pb::SetBrowserCrawlSettingsRequest {
                    do_not_click: Vec::new(),
                    reset: true,
                },
                DoNotClickCmd::Set { words } => pb::SetBrowserCrawlSettingsRequest {
                    do_not_click: words,
                    reset: false,
                },
                DoNotClickCmd::Add { words } => {
                    let mut list = now.do_not_click.clone();
                    for w in words {
                        let w = w.trim().to_lowercase();
                        if !list.contains(&w) {
                            list.push(w);
                        }
                    }
                    pb::SetBrowserCrawlSettingsRequest {
                        do_not_click: list,
                        reset: false,
                    }
                }
                DoNotClickCmd::Rm { words } => {
                    let gone: Vec<String> = words.iter().map(|w| w.trim().to_lowercase()).collect();
                    pb::SetBrowserCrawlSettingsRequest {
                        do_not_click: now
                            .do_not_click
                            .into_iter()
                            .filter(|w| !gone.contains(w))
                            .collect(),
                        reset: false,
                    }
                }
            };
            let s = c
                .set_browser_crawl_settings(req)
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&s, || human_settings(&s));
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
