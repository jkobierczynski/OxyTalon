//! `oxytalon logger`: one timeline over the daemon's traffic and work.
//! Requests (with the component, job, identity and test that sent each),
//! findings, OAST callbacks, jobs and audited actions, newest first,
//! filtered; a live tail; and the trace of a flow or a finding from
//! request to response, analysis and finding. Sends nothing.

use std::time::Duration;

use clap::{Args, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::session::when;
use super::{Output, clip, log_table, st};

/// Which entries: every filter given must match. A filter a kind does not
/// have leaves that kind out (`--identity` shows requests and jobs only).
#[derive(Args, Clone, Default)]
pub(crate) struct TimelineArgs {
    /// Only these kinds: request, finding, callback, job, action, call
    /// (every call of an agent, reads too), server (what the daemon logs).
    /// Repeatable; default all.
    #[arg(long = "kind", value_name = "KIND",
          value_parser = ["request", "finding", "callback", "job", "action", "call", "server"])]
    kinds: Vec<String>,
    /// Who: proxy, system, user, agent (any of them), user:NAME or
    /// agent:NAME.
    #[arg(long, value_name = "WHO")]
    origin: Option<String>,
    /// What sent a request (proxy, replay, fuzz, race, active, template,
    /// crawl, sequencer, access, compare, websocket, macro, import, workflow), a
    /// finding's source, a job's kind or an action's area.
    #[arg(long, value_name = "NAME")]
    component: Option<String>,
    /// The session profile or user a request or job ran as.
    #[arg(long, value_name = "NAME")]
    identity: Option<String>,
    /// Text in a request's test case (`#7 1'`, a replay session, a macro
    /// step) or a finding's check id.
    #[arg(long, value_name = "TEXT")]
    test: Option<String>,
    /// Requests, findings and actions of this job, and the job itself.
    #[arg(long, value_name = "ID")]
    job: Option<i64>,
    /// Text in the endpoint: a host, a path or a URL.
    #[arg(long, value_name = "TEXT")]
    endpoint: Option<String>,
    /// 2xx..5xx, a status code, ok, error, refused, failed, a severity
    /// (high, ...), a job state (running, done, ...) or late.
    #[arg(long, value_name = "RESULT")]
    result: Option<String>,
    /// Only entries since: an age (`30s`, `15m`, `2h`, `1d`) or epoch ms.
    #[arg(long, value_name = "WHEN", value_parser = parse_when)]
    since: Option<i64>,
    /// Only entries until: an age or epoch ms.
    #[arg(long, value_name = "WHEN", value_parser = parse_when)]
    until: Option<i64>,
}

impl TimelineArgs {
    fn filter(&self, cursor: Option<String>, newer: bool, limit: usize) -> Value {
        json!({
            "kinds": self.kinds,
            "origin": self.origin,
            "component": self.component,
            "identity": self.identity,
            "test": self.test,
            "job_id": self.job,
            "endpoint": self.endpoint,
            "result": self.result,
            "since_ms": self.since,
            "until_ms": self.until,
            "cursor": cursor,
            "newer": newer,
            "limit": limit,
        })
    }
}

#[derive(Args)]
pub(crate) struct SendsArgs {
    /// Who: user, agent (any of them), user:NAME or agent:NAME.
    #[arg(long, value_name = "WHO")]
    origin: Option<String>,
    /// Only this tool: replay, websocket, access, compare, macro,
    /// session-check, session-token, workflow or ext:ID. Repeatable.
    #[arg(long = "kind", value_name = "TOOL")]
    kinds: Vec<String>,
    /// Text in the host name.
    #[arg(long, value_name = "TEXT")]
    host: Option<String>,
    /// Only requests since: an age (`30s`, `15m`, `2h`, `1d`) or epoch ms.
    #[arg(long, value_name = "WHEN", value_parser = parse_when)]
    since: Option<i64>,
    /// Only requests until: an age or epoch ms.
    #[arg(long, value_name = "WHEN", value_parser = parse_when)]
    until: Option<i64>,
    /// Older ones: the number the page before ended with.
    #[arg(long, value_name = "ID")]
    before: Option<i64>,
    /// How many requests to read for the page (up to 50000).
    #[arg(long, default_value_t = 5000)]
    flows: usize,
}

#[derive(Subcommand)]
pub(crate) enum LoggerCmd {
    /// A page of the timeline, newest first. `--cursor` with the `next`
    /// the previous page printed gives the page before it.
    Timeline {
        #[command(flatten)]
        filter: TimelineArgs,
        /// Entries per page (up to 1000).
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Continue from a page's `next` cursor.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Follow the timeline: the last entries, then new ones as they come
    /// (polled every --interval-ms), oldest first. Ctrl-C ends it. With
    /// --json, one entry per line.
    Tail {
        #[command(flatten)]
        filter: TimelineArgs,
        /// How many past entries to show first.
        #[arg(long, default_value_t = 20)]
        last: usize,
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(200..=60_000))]
        interval_ms: u64,
    },
    /// Follow one flow from request to finding: who sent it (component,
    /// job, identity, test), what the pipeline changed, the response, the
    /// analysis, the findings it raised or showed, OAST payloads, Organizer
    /// items and audited actions. With --finding, a finding with its flows
    /// and the trace of the flow that raised it.
    Trace {
        /// The flow id.
        #[arg(required_unless_present = "finding", conflicts_with = "finding")]
        flow: Option<i64>,
        /// Trace a finding instead.
        #[arg(long, value_name = "ID")]
        finding: Option<i64>,
    },
    /// What was sent outside jobs, newest first: Replay sends, access
    /// checks, extension commands, session macros and the like, by people
    /// and agents. Requests of one tool by one sender to one host without a
    /// pause of ten minutes are one line. Jobs are in `oxytalon fuzz list`.
    Sends(SendsArgs),
    /// Every request in the columns you pick, narrowed by a flow query:
    /// fields, header values and values a regex captures, newest first.
    Table(log_table::TableArgs),
    /// Write the table to a file as CSV or JSON lines.
    Export(log_table::ExportArgs),
    /// The columns a table can show.
    Columns,
    /// Saved views: a filter with its columns, under a name. A filter can
    /// name another view as #NAME.
    #[command(subcommand)]
    Views(log_table::ViewsCmd),
}

/// `30s`, `15m`, `2h`, `1d` ago, or epoch milliseconds.
fn parse_when(s: &str) -> Result<i64, String> {
    let s = s.trim();
    if let Ok(ms) = s.parse::<i64>() {
        return Ok(ms);
    }
    let (n, unit) = s.split_at(s.len().saturating_sub(1));
    let n: i64 = n
        .parse()
        .map_err(|_| format!("{s:?}: give an age like 30s, 15m, 2h, 1d, or epoch ms"))?;
    let secs = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(format!("{s:?}: the unit is s, m, h or d")),
    };
    Ok(now_ms() - n.saturating_mul(secs * 1000))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

async fn timeline(c: &mut Client, filter: Value) -> Result<Value, Error> {
    let r = c
        .logger_timeline(pb::LoggerTimelineRequest {
            filter_json: filter.to_string(),
        })
        .await
        .map_err(st)?
        .into_inner();
    serde_json::from_str(&r.json).map_err(|e| Error::internal(format!("bad reply: {e}")))
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

/// `2026-12-07 10:31:05Z  request   #812  fuzz  bob  5xx  GET http://... → 500`
fn line(e: &Value) -> String {
    let who = match (s(e, "component"), s(e, "actor")) {
        ("", a) => a.to_string(),
        (c, "") | (c, "proxy") => c.to_string(),
        (c, a) => format!("{c} ({a})"),
    };
    let mut extra = String::new();
    if !s(e, "identity").is_empty() {
        extra.push_str(&format!(" as {}", s(e, "identity")));
    }
    if !s(e, "test").is_empty() {
        extra.push_str(&format!(" [{}]", clip(s(e, "test"), 40)));
    }
    format!(
        "{}  {:<8} #{:<6} {:<10} {:<26} {}{}",
        when(e["ts_ms"].as_i64().unwrap_or(0)),
        s(e, "kind"),
        e["id"].as_i64().unwrap_or(0),
        clip(s(e, "result"), 10),
        clip(&who, 26),
        clip(s(e, "summary"), 120),
        extra
    )
}

pub(crate) async fn logger(cmd: LoggerCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        LoggerCmd::Timeline {
            filter,
            limit,
            cursor,
        } => {
            let page = timeline(c, filter.filter(cursor, false, limit)).await?;
            out.ok(&page, || {
                let entries = page["entries"].as_array().cloned().unwrap_or_default();
                if entries.is_empty() {
                    return "nothing on the timeline matches".into();
                }
                let mut t: Vec<String> = entries.iter().map(line).collect();
                if let Some(n) = page["next"].as_str() {
                    t.push(format!("more: --cursor {n}"));
                }
                t.join("\n")
            });
        }
        LoggerCmd::Tail {
            filter,
            last,
            interval_ms,
        } => {
            let print = |e: &Value| {
                if out.json {
                    println!("{e}");
                } else {
                    println!("{}", oxytalon_model::text::for_terminal(&line(e)));
                }
            };
            let page = timeline(c, filter.filter(None, false, last.max(1))).await?;
            let mut latest = page["latest"].as_str().map(str::to_string);
            let entries = page["entries"].as_array().cloned().unwrap_or_default();
            for e in entries.iter().rev().take(last) {
                print(e);
            }
            if latest.is_none() {
                // Nothing yet: follow from now.
                latest = Some(format!("{}:request:0", now_ms()));
            }
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => break,
                    _ = tokio::time::sleep(Duration::from_millis(interval_ms)) => {}
                }
                let page = timeline(c, filter.filter(latest.clone(), true, 500)).await?;
                for e in page["entries"].as_array().into_iter().flatten() {
                    print(e);
                }
                if let Some(l) = page["latest"].as_str() {
                    latest = Some(l.to_string());
                }
            }
        }
        LoggerCmd::Trace { flow, finding } => {
            let r = c
                .logger_trace(pb::LoggerTraceRequest {
                    flow_id: flow.unwrap_or(0),
                    finding_id: finding.unwrap_or(0),
                })
                .await
                .map_err(st)?
                .into_inner();
            let t: Value = serde_json::from_str(&r.json)
                .map_err(|e| Error::internal(format!("bad reply: {e}")))?;
            out.ok(&t, || {
                if finding.is_some() {
                    human_finding_trace(&t)
                } else {
                    human_trace(&t)
                }
            });
        }
        LoggerCmd::Sends(a) => sends(a, c, out).await?,
        LoggerCmd::Table(a) => log_table::table(a, c, out).await?,
        LoggerCmd::Export(a) => log_table::export(a, c, out).await?,
        LoggerCmd::Columns => log_table::columns(c, out).await?,
        LoggerCmd::Views(cmd) => log_table::views(cmd, c, out).await?,
    }
    Ok(())
}

async fn sends(a: SendsArgs, c: &mut Client, out: &Output) -> Result<(), Error> {
    let req = json!({
        "origin": a.origin,
        "kinds": a.kinds,
        "host": a.host,
        "since_ms": a.since,
        "until_ms": a.until,
        "before": a.before,
        "flows": a.flows,
    });
    let r = c
        .list_sends(pb::LoggerJsonRequest {
            json: req.to_string(),
        })
        .await
        .map_err(st)?
        .into_inner();
    let page: Value =
        serde_json::from_str(&r.json).map_err(|e| Error::internal(format!("bad reply: {e}")))?;
    out.ok(&page, || {
        let mut t: Vec<String> = page["runs"]
            .as_array()
            .into_iter()
            .flatten()
            .map(send_line)
            .collect();
        if t.is_empty() {
            t.push("nothing was sent outside jobs, or nothing matches".into());
        }
        if let Some(n) = page["next"].as_i64() {
            t.push(format!("more: --before {n}"));
        }
        t.join("\n")
    });
    Ok(())
}

/// `2026-12-07 10:31:05Z  replay  agent:bot  https://a.test:443  12 request(s): 2xx 11, 5xx 1  [login]`
fn send_line(r: &Value) -> String {
    let results: Vec<String> = r["results"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, n)| format!("{k} {n}"))
        .collect();
    let labels: Vec<&str> = r["labels"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let labels = match labels.join(", ") {
        l if l.is_empty() => l,
        l => format!("  [{}]", clip(&l, 60)),
    };
    format!(
        "{}  {:<14} {:<18} {}://{}:{}  {} request(s): {}{labels}",
        when(r["last_ms"].as_i64().unwrap_or(0)),
        clip(s(r, "kind"), 24),
        clip(s(r, "actor"), 24),
        s(r, "scheme"),
        s(r, "host"),
        r["port"],
        r["requests"],
        results.join(", "),
    )
}

fn human_trace(t: &Value) -> String {
    let r = &t["request"];
    let mut out = vec![format!("flow #{}  {}", r["id"], s(r, "summary"))];
    let mut who = vec![format!(
        "sent by {}",
        match s(r, "component") {
            "" => "?",
            c => c,
        }
    )];
    if !s(r, "actor").is_empty() {
        who.push(format!("for {}", s(r, "actor")));
    }
    if let Some(j) = r["job_id"].as_i64() {
        who.push(format!("job {j}"));
    }
    if !s(r, "identity").is_empty() {
        who.push(format!("as {}", s(r, "identity")));
    }
    if !s(r, "test").is_empty() {
        who.push(format!("test {}", s(r, "test")));
    }
    out.push(who.join(", "));
    for step in t["steps"].as_array().into_iter().flatten() {
        out.push(format!(
            "  {}  {:<9} {}",
            when(step["ts_ms"].as_i64().unwrap_or(0)),
            s(step, "stage"),
            s(step, "text")
        ));
    }
    out.join("\n")
}

fn human_finding_trace(t: &Value) -> String {
    let f = &t["finding"];
    let mut out = vec![format!(
        "finding #{}  {}  ({}, {})",
        f["id"],
        s(f, "summary"),
        s(f, "result"),
        s(f, "component")
    )];
    let flows = t["flows"].as_array().cloned().unwrap_or_default();
    if !flows.is_empty() {
        out.push(format!("shown by {} flow(s):", flows.len()));
        for e in &flows {
            out.push(format!("  {}", line(e)));
        }
    }
    if t["trace"].is_object() {
        out.push(String::new());
        out.push("raised by:".into());
        out.push(human_trace(&t["trace"]));
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ages_and_epochs_parse() {
        assert_eq!(parse_when("1700000000000"), Ok(1_700_000_000_000));
        let ago = now_ms() - parse_when("2h").unwrap();
        assert!((7_199_000..7_201_000).contains(&ago), "{ago}");
        assert!(parse_when("2w").is_err());
        assert!(parse_when("h").is_err());
    }
}
