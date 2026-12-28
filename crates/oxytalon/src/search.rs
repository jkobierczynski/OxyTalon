//! `oxytalon search`: one search over everything the project holds, the
//! history of past searches, saved searches and their alerts.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Map, Value, json};

use super::hidden::Credentials;
use super::{Output, st};

/// How often a search that watches looks for what came in.
const WATCH_EVERY: Duration = Duration::from_secs(2);
/// Places of one grouped value kept, as the daemon does for one call.
const PLACES_MAX: usize = 100;

/// What to look for, shared by a search and a saved one.
#[derive(Args)]
pub(crate) struct ForArgs {
    /// The text (or, with --regex, --hex or --url, the pattern) to find.
    /// Leave it out to list everything of the kinds named with --kind.
    #[arg(default_value = "", hide_default_value = true)]
    text: String,
    /// The text is a regular expression (Rust syntax, over bytes).
    #[arg(short = 'E', long, conflicts_with = "hex")]
    regex: bool,
    /// The text is bytes in hexadecimal, ?? for any byte: "de ad ?? ef".
    #[arg(short = 'x', long)]
    hex: bool,
    /// The text is a host or the beginning of a URL: find the links and
    /// URLs that begin with it (`*.a.test/api` takes every host below).
    #[arg(short = 'u', long, conflicts_with_all = ["regex", "hex"])]
    url: bool,
    /// Match case exactly.
    #[arg(short = 's', long)]
    case_sensitive: bool,
    /// Only these kinds, comma-separated: url, header, parameter, cookie,
    /// request, response, websocket, js, secret, component, lead, finding, comment,
    /// note, workflow, job, organizer, replay; and read out of responses only
    /// when named: code_comment, script, link.
    #[arg(short = 'k', long = "kind", value_name = "KIND", value_delimiter = ',')]
    kinds: Vec<String>,
    /// Only what belongs to hosts whose name contains this.
    #[arg(long, default_value = "", hide_default_value = true)]
    host: String,
    /// A flow query that narrows the traffic searched, and the comments and
    /// extracted values on it (`--filter 'status:500'`).
    #[arg(long, default_value = "", hide_default_value = true)]
    filter: String,
    /// Only what was captured from targets that are in scope now.
    #[arg(long)]
    in_scope: bool,
    /// The messages without the text, in the parts named with --kind (url,
    /// header, request, response): `-v -k response charset`.
    #[arg(short = 'v', long)]
    invert: bool,
    /// One result per different value, with the places it was seen in.
    #[arg(short = 'g', long)]
    group: bool,
}

impl ForArgs {
    fn json(&self) -> Value {
        let mode = match (self.regex, self.hex, self.url) {
            (true, _, _) => "regex",
            (_, true, _) => "hex",
            (_, _, true) => "url",
            _ => "text",
        };
        json!({
            "text": self.text,
            "mode": mode,
            "case_sensitive": self.case_sensitive,
            "kinds": self.kinds,
            "host": self.host,
            "filter": self.filter,
            "in_scope": self.in_scope,
            "invert": self.invert,
            "group": self.group,
        })
    }
}

#[derive(Subcommand)]
pub(crate) enum SearchCmd {
    /// Search the project and print what was found, by kind.
    Find {
        #[command(flatten)]
        what: ForArgs,
        /// Results per kind (default 200, at most 5000).
        #[arg(short = 'm', long, default_value_t = 0, hide_default_value = true)]
        per_kind: usize,
        /// Keep this search out of the history.
        #[arg(long)]
        no_history: bool,
        /// Go on: print what comes in and matches until stopped. As JSON,
        /// one result per line.
        #[arg(short = 'w', long)]
        watch: bool,
    },
    /// Write what a search finds to a CSV file.
    Export {
        #[command(flatten)]
        what: ForArgs,
        /// The file to write on this machine; `-` for stdout.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// Results per kind (default and at most 50000).
        #[arg(short = 'm', long, default_value_t = 0, hide_default_value = true)]
        per_kind: usize,
        /// Add the whole request and response of each result, in Base64.
        #[arg(long)]
        messages: bool,
        #[command(flatten)]
        credentials: Credentials,
    },
    /// Run a saved search again.
    Run {
        id: i64,
        /// Results per kind (default 200, at most 5000).
        #[arg(short = 'm', long, default_value_t = 0, hide_default_value = true)]
        per_kind: usize,
    },
    /// Past searches, the last used first.
    History {
        /// Forget them all.
        #[arg(long)]
        clear: bool,
    },
    /// The saved searches.
    Saved,
    /// Save a search under a name; with --alert, be told of new matches.
    Save {
        name: String,
        #[command(flatten)]
        what: ForArgs,
        /// Watch for new matches from now on.
        #[arg(long)]
        alert: bool,
        /// Change this saved search instead of adding one.
        #[arg(long)]
        id: Option<i64>,
    },
    /// Switch a saved search's alerts on or off.
    Alert {
        id: i64,
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
    /// Delete a saved search and its alerts.
    Rm { id: i64 },
    /// What the saved searches with alerts found since.
    Alerts {
        /// Only this saved search's.
        #[arg(long = "search", value_name = "ID")]
        search_id: Option<i64>,
        /// Only the ones not seen yet.
        #[arg(long)]
        unseen: bool,
        /// Mark them as seen.
        #[arg(long, conflicts_with = "clear")]
        seen: bool,
        /// Delete them.
        #[arg(long)]
        clear: bool,
    },
}

fn req(v: &Value) -> pb::SearchJsonRequest {
    pb::SearchJsonRequest {
        json: v.to_string(),
    }
}

fn read(r: tonic::Response<pb::OrganizerJsonReply>) -> Result<Value, Error> {
    serde_json::from_str(&r.into_inner().json).map_err(|e| Error::internal(e.to_string()))
}

async fn saved(c: &mut Client) -> Result<Value, Error> {
    read(c.list_saved_searches(req(&json!({}))).await.map_err(st)?)
}

async fn one_saved(c: &mut Client, id: i64) -> Result<Value, Error> {
    saved(c).await?["saved"]
        .as_array()
        .and_then(|a| a.iter().find(|s| s["id"] == id).cloned())
        .ok_or_else(|| {
            Error::new(
                oxytalon_model::ErrorCode::NotFound,
                format!("no saved search {id}"),
            )
        })
}

pub(crate) async fn search(cmd: SearchCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        SearchCmd::Find {
            what,
            per_kind,
            no_history,
            watch: false,
        } => find(what.json(), per_kind, no_history, c, out).await,
        SearchCmd::Find {
            what,
            per_kind,
            no_history,
            watch: true,
        } => watch(what.json(), per_kind, no_history, c, out).await,
        SearchCmd::Export {
            what,
            out: file,
            per_kind,
            messages,
            credentials,
        } => {
            let r = json!({
                "search": what.json(),
                "per_kind": per_kind,
                "messages": messages,
                "include_credentials": credentials.include,
            });
            let v = read(c.export_search(req(&r)).await.map_err(st)?)?;
            write_export(&v, &file, out)
        }
        SearchCmd::Run { id, per_kind } => {
            let s = one_saved(c, id).await?;
            find(s["spec"].clone(), per_kind, true, c, out).await
        }
        SearchCmd::History { clear: true } => {
            let v = read(c.clear_search_history(req(&json!({}))).await.map_err(st)?)?;
            out.ok(&v, || format!("{} search(es) forgotten", v["cleared"]));
            Ok(())
        }
        SearchCmd::History { clear: false } => {
            let v = read(c.search_history(req(&json!({}))).await.map_err(st)?)?;
            out.ok(&v, || {
                rows(&v["history"], "no searches yet", |h| {
                    format!("{}  {} result(s)", describe(&h["spec"]), h["results"])
                })
            });
            Ok(())
        }
        SearchCmd::Saved => {
            let v = saved(c).await?;
            out.ok(&v, || rows(&v["saved"], "no saved searches", saved_line));
            Ok(())
        }
        SearchCmd::Save {
            name,
            what,
            alert,
            id,
        } => save(id, &name, what.json(), alert, c, out).await,
        SearchCmd::Alert { id, state } => {
            let s = one_saved(c, id).await?;
            let name = s["name"].as_str().unwrap_or_default().to_string();
            save(Some(id), &name, s["spec"].clone(), state == "on", c, out).await
        }
        SearchCmd::Rm { id } => {
            let v = read(
                c.delete_saved_search(req(&json!({ "id": id })))
                    .await
                    .map_err(st)?,
            )?;
            out.ok(&v, || format!("saved search {id} deleted"));
            Ok(())
        }
        SearchCmd::Alerts {
            search_id,
            unseen,
            seen,
            clear,
        } => {
            if seen || clear {
                let mut r = json!({ "delete": clear });
                if let Some(id) = search_id {
                    r["search_id"] = json!(id);
                }
                let v = read(c.resolve_search_alerts(req(&r)).await.map_err(st)?)?;
                let done = if clear { "deleted" } else { "marked as seen" };
                out.ok(&v, || format!("{} alert(s) {done}", v["changed"]));
                return Ok(());
            }
            let mut r = json!({ "unseen": unseen });
            if let Some(id) = search_id {
                r["search_id"] = json!(id);
            }
            let v = read(c.list_search_alerts(req(&r)).await.map_err(st)?)?;
            out.ok(&v, || {
                rows(&v["alerts"], "no alerts", |a| {
                    let new = if a["seen"] == true { ' ' } else { '*' };
                    format!("{new} search {}: {}", a["search_id"], item(&a["item"]))
                })
            });
            Ok(())
        }
    }
}

async fn save(
    id: Option<i64>,
    name: &str,
    search: Value,
    alert: bool,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    let mut r = json!({ "name": name, "search": search, "alert": alert });
    if let Some(id) = id {
        r["id"] = json!(id);
    }
    let v = read(c.save_search(req(&r)).await.map_err(st)?)?;
    out.ok(&v, || saved_line(&v));
    Ok(())
}

fn write_export(v: &Value, file: &std::path::Path, out: &Output) -> Result<(), Error> {
    let content = text(&v["content"]);
    let complete = v["complete"] == true;
    super::hidden::told_json(v);
    for n in v["notes"].as_array().into_iter().flatten() {
        eprintln!("{}", text(n));
    }
    if file.as_os_str() == "-" {
        print!("{content}");
        if !complete {
            eprintln!("stopped after {} rows; more match", v["rows"]);
        }
        return Ok(());
    }
    std::fs::write(file, content)
        .map_err(|e| Error::invalid(format!("{}: {e}", file.display())))?;
    let file = file.display().to_string();
    let done = json!({"file": file, "rows": v["rows"], "complete": complete});
    out.ok(&done, || {
        let more = if complete { "" } else { " (more match)" };
        format!("wrote {} rows to {file}{more}", v["rows"])
    });
    Ok(())
}

/// What the calls of a search found, merged on the results' keys.
#[derive(Default)]
struct Found {
    items: Vec<Value>,
    index: HashMap<String, usize>,
    notes: Vec<Value>,
    last: Value,
}

impl Found {
    fn add(&mut self, reply: Value) {
        for i in reply["items"].as_array().into_iter().flatten() {
            let key = text(&i["key"]).to_string();
            match self.index.get(&key) {
                Some(at) => merge(&mut self.items[*at], i),
                None => {
                    self.index.insert(key, self.items.len());
                    self.items.push(i.clone());
                }
            }
        }
        for n in reply["notes"].as_array().into_iter().flatten() {
            if !self.notes.contains(n) {
                self.notes.push(n.clone());
            }
        }
        self.last = reply;
    }

    fn json(&self) -> Value {
        let mut counts: Map<String, Value> = Map::new();
        for i in &self.items {
            let k = text(&i["kind"]);
            let n = counts.get(k).and_then(Value::as_u64).unwrap_or(0) + 1;
            counts.insert(k.into(), json!(n));
        }
        json!({
            "items": self.items,
            "counts": counts,
            "limited": self.last["limited"],
            "scanned": self.last["scanned"],
            "notes": self.notes,
        })
    }
}

fn count_up(to: &mut Value, from: &Value) {
    let n = |v: &Value| v["count"].as_u64().unwrap_or(0);
    to["count"] = json!(n(to) + n(from));
}

/// The same result in a later call: counted, with the places it adds.
fn merge(to: &mut Value, from: &Value) {
    count_up(to, from);
    let mut more = to["more_places"] == true || from["more_places"] == true;
    if let Some(places) = to["places"].as_array_mut() {
        for p in from["places"].as_array().into_iter().flatten() {
            let room = places.len() < PLACES_MAX;
            match places.iter_mut().find(|q| q["key"] == p["key"]) {
                Some(q) => count_up(q, p),
                None if room => places.push(p.clone()),
                None => more = true,
            }
        }
    }
    if more {
        to["more_places"] = json!(true);
    }
}

/// Run a search to its end: every call stops after its time budget.
async fn run(mut r: Value, c: &mut Client) -> Result<Found, Error> {
    r["budget_ms"] = json!(5000);
    let mut found = Found::default();
    loop {
        found.add(read(c.global_search(req(&r)).await.map_err(st)?)?);
        if found.last["done"] == true {
            return Ok(found);
        }
        r["cursor"] = found.last["next"].clone();
    }
}

async fn find(
    search: Value,
    per_kind: usize,
    no_history: bool,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    let r = json!({"search": search, "per_kind": per_kind, "no_history": no_history});
    let v = run(r, c).await?.json();
    out.ok(&v, || human(&v));
    Ok(())
}

/// A search that goes on with what is stored after it, until stopped.
async fn watch(
    search: Value,
    per_kind: usize,
    no_history: bool,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    let mut r = json!({"search": search, "per_kind": per_kind, "no_history": no_history});
    let mut shown: std::collections::HashSet<String> = Default::default();
    loop {
        let found = run(r.clone(), c).await?;
        for i in &found.items {
            if !shown.insert(text(&i["key"]).to_string()) {
                continue;
            }
            if out.json {
                println!("{i}");
            } else {
                println!("{}", oxytalon_model::text::for_terminal(&item(i)));
            }
        }
        if r.get("since").is_none() && !out.json {
            for n in &found.notes {
                println!("{}", text(n));
            }
            println!("watching for more, Ctrl-C stops");
        }
        r["since"] = found.last["marks"].clone();
        tokio::time::sleep(WATCH_EVERY).await;
    }
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

fn rows(v: &Value, none: &str, line: impl Fn(&Value) -> String) -> String {
    let lines: Vec<String> = v.as_array().into_iter().flatten().map(line).collect();
    if lines.is_empty() {
        none.into()
    } else {
        lines.join("\n")
    }
}

fn describe(s: &Value) -> String {
    let mut d = match text(&s["text"]) {
        "" => "all".to_string(),
        t => format!("{t:?}"),
    };
    if s["invert"] == true {
        d = format!("not {d}");
    }
    if matches!(text(&s["mode"]), "regex" | "hex" | "url") {
        d = format!("{} {d}", text(&s["mode"]));
    }
    if s["case_sensitive"] == true {
        d.push_str(", case-sensitive");
    }
    if let Some(k) = s["kinds"].as_array().filter(|k| !k.is_empty()) {
        let k: Vec<&str> = k.iter().map(text).collect();
        d.push_str(&format!(", in {}", k.join(" ")));
    }
    for f in ["host", "filter"] {
        if !text(&s[f]).is_empty() {
            d.push_str(&format!(", {f} {}", text(&s[f])));
        }
    }
    for (f, what) in [("in_scope", "in scope"), ("group", "grouped")] {
        if s[f] == true {
            d.push_str(&format!(", {what}"));
        }
    }
    d
}

fn saved_line(s: &Value) -> String {
    let mut l = format!("{} {}: {}", s["id"], text(&s["name"]), describe(&s["spec"]));
    if s["alert"] == true {
        l.push_str(&format!(" (alerts on, {} unseen)", s["unseen"]));
    }
    if let Some(e) = s["error"].as_str() {
        l.push_str(&format!(" ERROR {e}"));
    }
    l
}

fn item(i: &Value) -> String {
    let mut l = format!("[{}] {}", text(&i["kind"]), text(&i["title"]));
    if i["count"].as_u64().unwrap_or(1) > 1 {
        l.push_str(&format!(" (seen {} times)", i["count"]));
    }
    if !text(&i["detail"]).is_empty() {
        l.push_str(&format!("\n    {}", text(&i["detail"])));
    }
    for m in i["matches"].as_array().into_iter().flatten().take(3) {
        l.push_str(&format!(
            "\n    {}:{} @{}: {}[{}]{}",
            text(&m["field"]),
            m["line"],
            m["offset"],
            text(&m["before"]),
            text(&m["match"]),
            text(&m["after"])
        ));
    }
    let places = i["places"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    for p in places.iter().take(10) {
        l.push_str(&format!("\n    in {}", text(&p["detail"])));
    }
    if places.len() > 10 {
        let more = if i["more_places"] == true { "+" } else { "" };
        l.push_str(&format!("\n    and {}{more} more", places.len() - 10));
    }
    l
}

fn human(v: &Value) -> String {
    let mut lines = Vec::new();
    let items = v["items"].as_array().map(Vec::as_slice).unwrap_or_default();
    lines.extend(items.iter().map(item));
    let limited: Vec<&str> = v["limited"]
        .as_array()
        .into_iter()
        .flatten()
        .map(text)
        .collect();
    let by: Vec<String> = v["counts"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, n)| {
            let more = if limited.contains(&k.as_str()) {
                "+"
            } else {
                ""
            };
            format!("{k} {n}{more}")
        })
        .collect();
    lines.push(format!(
        "{} result(s) in {} item(s) searched{}",
        items.len(),
        v["scanned"],
        if by.is_empty() {
            String::new()
        } else {
            format!(": {}", by.join(", "))
        }
    ));
    if !limited.is_empty() {
        lines.push("+ there may be more: raise --per-kind or narrow the search".into());
    }
    lines.extend(
        v["notes"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|n| text(n).to_string()),
    );
    lines.join("\n")
}
