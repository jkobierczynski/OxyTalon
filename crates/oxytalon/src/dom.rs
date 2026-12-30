//! `oxytalon dom`: start, watch and read DOM security scans (DOM XSS and
//! client-side open redirection), run in a headless browser on the daemon,
//! and read what the linked managed browser saw on live pages.

use std::time::Duration;

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::{Error, ErrorCode};
use serde_json::{Value, json};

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
        /// Scan logged in with this session profile (its jar, injection rules
        /// and credential authenticate the browser; its macros run once first).
        #[arg(long)]
        session_profile: Option<String>,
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
    /// The page structures a DOM scan captured, grouped "1 structure, N
    /// pages" (the most pages first).
    Shapes {
        /// The DOM scan job id.
        id: i64,
    },
    /// A DOM scan's page snapshots, newest first; one structure when a shape
    /// fingerprint is given.
    Pages {
        /// The DOM scan job id.
        id: i64,
        /// A shape fingerprint (a `shapes` row's HASH) to narrow to.
        #[arg(long)]
        shape: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// One page snapshot by id: its tag-structure tree, and the serialized
    /// DOM with `--dom`.
    Snapshot {
        /// A snapshot id (from `dom pages`).
        id: i64,
        /// Also print the serialized DOM (it can be large).
        #[arg(long)]
        dom: bool,
    },
    /// What the managed browser saw while you browsed: text from outside a
    /// page that the page made markup, code or an address of. Leads, not
    /// findings: `dom scan` on the page confirms one.
    Leads {
        /// query, fragment, window_name, referrer, message or storage.
        #[arg(long)]
        source: Option<String>,
        /// Where the text ended up, such as innerHTML or eval.
        #[arg(long)]
        sink: Option<String>,
        /// Only leads with this text in the page, the name or the value.
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        tab: Option<u32>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// One lead's code: the script around a call of its stack, from the
    /// recorded traffic.
    LeadCode(LeadCodeArgs),
    /// Forget every lead.
    ClearLeads,
    /// What a page open in the linked managed browser holds now: the names in
    /// its storage, its cookies, and the console messages that matter for
    /// security. Values are left out (see `page-value`); secrets in messages
    /// are hidden.
    PageState {
        /// The browser's number, when several are open.
        #[arg(long)]
        browser: Option<u32>,
        /// Default: the tab whose page loaded last.
        #[arg(long)]
        tab: Option<u32>,
        /// List every console message.
        #[arg(long)]
        all_console: bool,
    },
    /// Print the value of one storage entry or cookie of such a page. It may
    /// be a login.
    PageValue(PageValueArgs),
    /// Stop pages of the linked managed browser before a chosen request
    /// leaves, or at a place in their code, to read what they hold there
    /// (`paused-values`). Once, unless `--keep`.
    Pause(PauseArgs),
    /// Where pages stop, and which stand still now.
    Pauses,
    /// Print what the code of a stopped page holds: arguments, variables,
    /// `this`. They may be keys and logins.
    PausedValues {
        /// The stop's number; not needed when one page stands still.
        stop: Option<u32>,
        #[arg(long)]
        browser: Option<u32>,
        /// Which call of the stack, 0 the newest.
        #[arg(long, default_value_t = 0)]
        frame: u32,
    },
    /// Let a stopped page go on; without a number, every one.
    Continue {
        stop: Option<u32>,
        #[arg(long, requires = "stop")]
        browser: Option<u32>,
    },
    /// Take a place to stop away.
    Unpause {
        #[arg(required_unless_present = "all")]
        point: Option<u32>,
        #[arg(long, conflicts_with = "point")]
        all: bool,
    },
}

#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("where").required(true)))]
pub(crate) struct PauseArgs {
    /// Before a fetch or XHR with this text in its address ("" is any).
    #[arg(long, group = "where")]
    request: Option<String>,
    /// At a place in a script or page: URL:LINE or URL:LINE:COLUMN.
    #[arg(long, group = "where")]
    at: Option<String>,
    /// Before a request to the same address as this flow's.
    #[arg(long, group = "where")]
    flow: Option<i64>,
    /// With --flow: at this call of its stack, 0 the newest. A call further
    /// down stops before the request is put together.
    #[arg(long, requires = "flow")]
    frame: Option<usize>,
    /// Each time, not only once.
    #[arg(long)]
    keep: bool,
}

#[derive(clap::Args)]
pub(crate) struct PageValueArgs {
    /// The entry's name, as `page-state` lists it.
    name: String,
    /// local_storage, session_storage or cookie; needed when more than one
    /// entry has the name.
    #[arg(long)]
    area: Option<String>,
    /// The origin of the storage or the domain of the cookie, likewise.
    #[arg(long)]
    of: Option<String>,
    /// The path of the cookie, likewise.
    #[arg(long)]
    path: Option<String>,
    #[arg(long)]
    browser: Option<u32>,
    #[arg(long)]
    tab: Option<u32>,
}

#[derive(clap::Args)]
pub(crate) struct LeadCodeArgs {
    /// A lead id (from `dom leads`).
    id: i64,
    #[command(flatten)]
    show: super::source::ShowArgs,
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
            session_profile,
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
                session_profile,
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
        DomCmd::Shapes { id } => {
            let v = call(c, Op::Shapes, json!({ "job": id })).await?;
            out.ok(&v, || shapes_text(&v));
        }
        DomCmd::Pages { id, shape, limit } => {
            let mut req = json!({ "job": id, "limit": limit });
            if let Some(s) = shape {
                req["shape"] = json!(s);
            }
            let v = call(c, Op::Snapshots, req).await?;
            out.ok(&v, || pages_text(&v));
        }
        DomCmd::Leads {
            source,
            sink,
            text,
            tab,
            limit,
        } => {
            let req = json!({
                "source": source, "sink": sink, "text": text, "tab": tab, "limit": limit,
            });
            let v = call(c, Op::Leads, req).await?;
            out.ok(&v, || leads_text(&v));
        }
        DomCmd::LeadCode(a) => super::source::show("lead", a.id, &a.show, c, out).await?,
        DomCmd::ClearLeads => {
            let v = call(c, Op::ClearLeads, json!({})).await?;
            out.ok(&v, || format!("{} lead(s) forgotten", v["cleared"]));
        }
        DomCmd::PageState {
            browser,
            tab,
            all_console,
        } => {
            let req = json!({ "browser": browser, "tab": tab, "all_console": all_console });
            let v = call(c, Op::PageState, req).await?;
            out.ok(&v, || page_state_text(&v));
        }
        DomCmd::PageValue(a) => {
            let v = page_value(&a, c).await?;
            out.ok(&v, || {
                let mut t: String = v["value"]
                    .as_str()
                    .unwrap_or_default()
                    .split('\n')
                    .map(super::source::harmless)
                    .collect::<Vec<_>>()
                    .join("\n");
                if v["cut"] == true {
                    t += &format!("\n(cut; the whole value is {} bytes)", v["size"]);
                }
                t
            });
        }
        DomCmd::Pause(a) => {
            let at = match (&a.request, &a.at) {
                (Some(contains), _) => json!({ "on": "request", "contains": contains }),
                (_, Some(at)) => place(at)?,
                _ => Value::Null,
            };
            let req = json!({
                "do": "pause", "at": at, "flow": a.flow, "frame": a.frame, "keep": a.keep,
            });
            let v = call(c, Op::SetPause, req).await?;
            out.ok(&v, || pauses_text(&v));
        }
        DomCmd::Pauses => {
            let v = call(c, Op::Pauses, json!({})).await?;
            out.ok(&v, || pauses_text(&v));
        }
        DomCmd::PausedValues {
            stop,
            browser,
            frame,
        } => {
            let req = json!({ "browser": browser, "stop": stop, "frame": frame });
            let v = call(c, Op::PausedValues, req).await?;
            out.ok(&v, || variables_text(&v));
        }
        DomCmd::Continue { stop, browser } => {
            let req = json!({ "do": "continue", "browser": browser, "stop": stop });
            let v = call(c, Op::SetPause, req).await?;
            out.ok(&v, || pauses_text(&v));
        }
        DomCmd::Unpause { point, all: _ } => {
            let v = call(c, Op::SetPause, json!({ "do": "unpause", "point": point })).await?;
            out.ok(&v, || pauses_text(&v));
        }
        DomCmd::Snapshot { id, dom } => {
            let v = call(c, Op::Snapshot, json!({ "id": id, "dom": dom })).await?;
            out.ok(&v, || snapshot_text(&v));
        }
    }
    Ok(())
}

enum Op {
    Shapes,
    Snapshots,
    Snapshot,
    Leads,
    ClearLeads,
    PageState,
    PageValue,
    Pauses,
    SetPause,
    PausedValues,
}

async fn call(c: &mut Client, op: Op, req: Value) -> Result<Value, Error> {
    let r = pb::DomJsonRequest {
        json: req.to_string(),
    };
    let reply = match op {
        Op::Shapes => c.dom_shapes(r).await,
        Op::Snapshots => c.dom_snapshots(r).await,
        Op::Snapshot => c.dom_snapshot(r).await,
        Op::Leads => c.list_dom_leads(r).await,
        Op::ClearLeads => c.clear_dom_leads(r).await,
        Op::PageState => c.get_page_state(r).await,
        Op::PageValue => c.get_page_value(r).await,
        Op::Pauses => c.list_page_pauses(r).await,
        Op::SetPause => c.set_page_pause(r).await,
        Op::PausedValues => c.get_paused_values(r).await,
    };
    serde_json::from_str(&reply.map_err(st)?.into_inner().json)
        .map_err(|e| Error::internal(format!("bad reply: {e}")))
}

/// The one entry the arguments name, then its value.
async fn page_value(a: &PageValueArgs, c: &mut Client) -> Result<Value, Error> {
    let req = json!({ "browser": a.browser, "tab": a.tab });
    let state = call(c, Op::PageState, req).await?;
    let shown = &state["shown"];
    let is = |e: &Value, k: &str, want: &Option<String>| {
        want.as_ref().is_none_or(|w| e[k].as_str() == Some(w))
    };
    let found: Vec<&Value> = shown["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| {
            e["name"] == a.name.as_str()
                && is(e, "area", &a.area)
                && is(e, "of", &a.of)
                && is(e, "path", &a.path)
        })
        .collect();
    let entry = match found.as_slice() {
        [e] => *e,
        [] if shown.is_null() => {
            return Err(Error::new(
                ErrorCode::NotFound,
                "no page is open in a linked browser",
            ));
        }
        [] => {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("tab {} holds no such entry", shown["tab"]),
            ));
        }
        many => {
            let list: Vec<String> = many
                .iter()
                .map(|e| {
                    let s = |k: &str| super::source::harmless(e[k].as_str().unwrap_or_default());
                    let mut t = format!("--area {} --of {}", s("area"), s("of"));
                    if e["area"] == "cookie" {
                        t += &format!(" --path {}", s("path"));
                    }
                    t
                })
                .collect();
            return Err(Error::invalid(format!(
                "several entries have that name; add one of: {}",
                list.join("; ")
            )));
        }
    };
    let key: serde_json::Map<String, Value> = ["area", "of", "path", "name"]
        .iter()
        .map(|k| (k.to_string(), entry[k].clone()))
        .collect();
    let req = json!({ "browser": shown["browser"], "tab": shown["tab"], "entry": key });
    call(c, Op::PageValue, req).await
}

fn page_state_text(v: &Value) -> String {
    // The page's own text: nothing in it may steer the terminal.
    let s = |v: &Value, k: &str| super::source::harmless(v[k].as_str().unwrap_or_default());
    let list = |v: &Value, k: &str| v[k].as_array().cloned().unwrap_or_default();
    let mut t = String::new();
    let shown = &v["shown"];
    let several = list(v, "browsers").len() > 1;
    for tab in list(v, "tabs") {
        let here = tab["tab"] == shown["tab"] && tab["browser"] == shown["browser"];
        t += if here { "* " } else { "  " };
        if several {
            t += &format!("browser {} ", tab["browser"]);
        }
        t += &format!(
            "tab {}  {}  {}\n",
            tab["tab"],
            s(&tab, "url"),
            s(&tab, "title")
        );
    }
    for n in list(v, "notes").iter().chain(&list(shown, "notes")) {
        let n = n.as_str().unwrap_or_default();
        t += &format!("note: {}\n", super::source::harmless(n));
    }
    if shown.is_null() {
        return t + "no page is open in a linked browser (`oxytalon browser` opens one)";
    }
    t += &format!("\n{:<16} {:<32} {:>7}  {}", "WHERE", "NAME", "BYTES", "OF");
    for e in list(shown, "entries") {
        let mut of = s(&e, "of") + &s(&e, "path");
        let c = &e["cookie"];
        for (on, word) in [
            (c["http_only"] == true, "HttpOnly"),
            (c["secure"] == true, "Secure"),
        ] {
            if on {
                of += &format!(" {word}");
            }
        }
        if c.is_object() && !s(c, "same_site").is_empty() {
            of += &format!(" SameSite={}", s(c, "same_site"));
        }
        t += &format!(
            "\n{:<16} {:<32} {:>7}  {of}",
            s(&e, "area"),
            clip(&s(&e, "name"), 32),
            e["size"],
        );
    }
    let more = |k: &str| shown[k].as_u64().unwrap_or(0);
    if more("more_entries") > 0 {
        t += &format!("\n{} more entries are not listed", more("more_entries"));
    }
    let console = list(shown, "console");
    if !console.is_empty() {
        t += "\n\nCONSOLE";
    }
    for c in &console {
        let about: Vec<String> = list(c, "about")
            .iter()
            .filter_map(|a| a.as_str().map(str::to_string))
            .collect();
        t += &format!("\n{:<8} {:<16} ", s(c, "level"), about.join(","));
        if c["count"].as_u64().unwrap_or(1) > 1 {
            t += &format!("({}x) ", c["count"]);
        }
        t += &clip(&s(c, "text"), 300);
        let at = &c["stack"][0];
        if at.is_object() {
            t += &format!(
                "\n{:25} {}:{}:{}",
                "",
                s(at, "url"),
                at["line"],
                at["column"]
            );
        }
    }
    if more("quiet_console") > 0 {
        t += &format!(
            "\n{} other console message(s): --all-console",
            more("quiet_console")
        );
    }
    t
}

/// `URL:LINE` or `URL:LINE:COLUMN`.
fn place(at: &str) -> Result<Value, Error> {
    let number = |s: &str| s.parse::<u32>().ok().filter(|n| *n > 0);
    let split = |s: &str| {
        let (rest, n) = s.rsplit_once(':')?;
        Some((rest.to_string(), number(n)?))
    };
    let (url, line, column) = match split(at) {
        Some((rest, last)) => match split(&rest) {
            // `http://host:8080:12` has a port there, not a line.
            Some((url, line)) if url.matches('/').count() > 2 => (url, line, last),
            _ => (rest, last, 0),
        },
        None => {
            return Err(Error::invalid(
                "write the place as URL:LINE or URL:LINE:COLUMN, counted from 1",
            ));
        }
    };
    Ok(json!({ "on": "code", "url": url, "line": line, "column": column }))
}

fn pauses_text(v: &Value) -> String {
    let s = |v: &Value, k: &str| super::source::harmless(v[k].as_str().unwrap_or_default());
    let list = |v: &Value, k: &str| v[k].as_array().cloned().unwrap_or_default();
    let mut t: Vec<String> = Vec::new();
    for n in list(v, "notes") {
        let n = n.as_str().unwrap_or_default();
        t.push(format!("note: {}", super::source::harmless(n)));
    }
    let browsers = list(v, "browsers");
    if browsers.is_empty() {
        t.push("no linked browser is open (`oxytalon browser` opens one)".into());
        return t.join("\n");
    }
    for p in list(v, "points") {
        let often = if p["keep"] == true {
            "each time"
        } else {
            "once"
        };
        t.push(format!("pause {}  {}  {often}", p["point"], s(&p, "text")));
    }
    for p in list(v, "stops") {
        let mut line = format!("stop {}", p["stop"]);
        if browsers.len() > 1 {
            line += &format!(" (browser {})", p["browser"]);
        }
        line += &format!(
            "  tab {} stands still at pause {}",
            p["tab"], p["at"]["point"]
        );
        if !s(&p, "request").is_empty() {
            line += &format!(", before {}", s(&p, "request"));
        }
        t.push(line);
        for (i, c) in list(&p, "calls").iter().enumerate() {
            let name = match s(c, "function") {
                f if f.is_empty() => "(anonymous)".into(),
                f => f,
            };
            let gone = if c["readable"] == true {
                ""
            } else {
                "  (its values are gone)"
            };
            let at = format!("{}:{}:{}", s(c, "url"), c["line"], c["column"]);
            t.push(format!("  {i:>2}  {name}  {at}{gone}"));
        }
    }
    if t.is_empty() {
        t.push("pages stop nowhere".into());
    }
    t.join("\n")
}

fn variables_text(v: &Value) -> String {
    let s = |v: &Value, k: &str| super::source::harmless(v[k].as_str().unwrap_or_default());
    let mut t: Vec<String> = Vec::new();
    for x in v["variables"].as_array().into_iter().flatten() {
        let cut = if x["cut"] == true { " (cut)" } else { "" };
        t.push(format!(
            "{:<8} {} ({}) = {}{cut}",
            s(x, "scope"),
            s(x, "name"),
            s(x, "kind"),
            s(x, "value"),
        ));
    }
    if t.is_empty() {
        t.push("this call holds nothing of its own".into());
    }
    t.join("\n")
}

fn leads_text(v: &Value) -> String {
    let leads = v["leads"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    if leads.is_empty() {
        return "no live DOM leads".into();
    }
    // The page's own text: nothing in it may steer the terminal.
    let s = |l: &Value, k: &str| super::source::harmless(l[k].as_str().unwrap_or_default());
    let mut t = format!(
        "{:>5} {:>6}  {:<24} {:<16} {}",
        "ID", "TIMES", "CAME FROM", "ENDED UP IN", "PAGE"
    );
    for l in leads {
        let from = match s(l, "name") {
            n if n.is_empty() => s(l, "source"),
            n => format!("{} {n}", s(l, "source")),
        };
        t += &format!(
            "\n{:>5} {:>6}  {:<24} {:<16} {}",
            l["id"],
            l["count"],
            clip(&from, 24),
            clip(&s(l, "sink"), 16),
            s(l, "page"),
        );
        for (k, v) in [("value", s(l, "value")), ("code", s(l, "code"))] {
            if !v.is_empty() {
                t += &format!("\n{:15}{k:<6} {}", "", clip(&v, 100));
            }
        }
    }
    let total = v["total"].as_u64().unwrap_or(0);
    if total > leads.len() as u64 {
        t += &format!("\n{} of {total}: raise --limit to see more", leads.len());
    }
    t + "\nLeads, not findings: `oxytalon dom scan PAGE` confirms one."
}

fn shapes_text(v: &Value) -> String {
    let groups = v["groups"].as_array().cloned().unwrap_or_default();
    if groups.is_empty() {
        return "no DOM snapshots".into();
    }
    let mut lines = vec![format!(
        "{} structure(s), {} page(s)",
        v["structures"].as_u64().unwrap_or(0),
        v["pages"].as_u64().unwrap_or(0),
    )];
    lines.push(format!(
        "{:>5} {:>6} {:<18} {}",
        "PAGES", "NODES", "SHAPE", "EXAMPLE"
    ));
    for g in &groups {
        lines.push(format!(
            "{:>5} {:>6} {:<18} {}",
            g["pages"].as_u64().unwrap_or(0),
            g["nodes"].as_u64().unwrap_or(0),
            clip(g["shape_hash"].as_str().unwrap_or("-"), 18),
            clip(g["example_url"].as_str().unwrap_or("-"), 48),
        ));
    }
    lines.join("\n")
}

fn pages_text(v: &Value) -> String {
    let snaps = v["snapshots"].as_array().cloned().unwrap_or_default();
    if snaps.is_empty() {
        return "no DOM snapshots".into();
    }
    let mut lines = vec![format!(
        "{:>6} {:>6} {:<18} {}",
        "ID", "NODES", "SHAPE", "URL"
    )];
    for s in &snaps {
        lines.push(format!(
            "{:>6} {:>6} {:<18} {}",
            s["id"].as_i64().unwrap_or(0),
            s["nodes"].as_u64().unwrap_or(0),
            clip(s["shape_hash"].as_str().unwrap_or("-"), 18),
            clip(s["url"].as_str().unwrap_or("-"), 48),
        ));
    }
    lines.join("\n")
}

fn snapshot_text(v: &Value) -> String {
    let s = &v["snapshot"];
    let mut lines = vec![
        format!("snapshot {}", s["id"].as_i64().unwrap_or(0)),
        format!("url      {}", s["url"].as_str().unwrap_or("-")),
        format!(
            "nodes    {}  ({} bytes{})",
            s["nodes"].as_u64().unwrap_or(0),
            s["dom_size"].as_u64().unwrap_or(0),
            if s["truncated"].as_bool().unwrap_or(false) {
                ", truncated"
            } else {
                ""
            },
        ),
    ];
    if let Some(tree) = v.get("tree")
        && !tree.is_null()
    {
        lines.push(String::new());
        lines.push("structure".into());
        tree_text(tree, 0, &mut lines);
    }
    if let Some(dom) = v.get("dom").and_then(Value::as_str) {
        lines.push(String::new());
        lines.push(dom.to_string());
        if v["dom_truncated"].as_bool().unwrap_or(false) {
            lines.push("… (truncated)".into());
        }
    }
    lines.join("\n")
}

fn tree_text(node: &Value, depth: usize, lines: &mut Vec<String>) {
    let tag = node["tag"].as_str().unwrap_or("?");
    let attrs = node["attrs"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    let label = if attrs.is_empty() {
        tag.to_string()
    } else {
        format!("{tag}[{attrs}]")
    };
    lines.push(format!("{}{}", "  ".repeat(depth), label));
    if let Some(children) = node["children"].as_array() {
        for ch in children {
            tree_text(ch, depth + 1, lines);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_is_an_address_and_a_line() {
        let at =
            |s: &str| place(s).map(|v| (v["url"].clone(), v["line"].clone(), v["column"].clone()));
        let is = |u: &str, l: u32, c: u32| (json!(u), json!(l), json!(c));
        assert_eq!(
            at("http://h:80/a.js:3:7").unwrap(),
            is("http://h:80/a.js", 3, 7)
        );
        assert_eq!(
            at("http://h:80/a.js:3").unwrap(),
            is("http://h:80/a.js", 3, 0)
        );
        assert_eq!(at("http://h/:3").unwrap(), is("http://h/", 3, 0));
        for bad in ["http://h/a.js", "http://h/a.js:0", ""] {
            assert!(at(bad).is_err(), "{bad}");
        }
    }
}
