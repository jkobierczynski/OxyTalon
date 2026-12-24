//! `oxytalon search`: one search over everything the project holds, the
//! history of past searches, saved searches and their alerts.

use clap::{Args, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Map, Value, json};

use super::{Output, st};

/// What to look for, shared by a search and a saved one.
#[derive(Args)]
pub(crate) struct ForArgs {
    /// The text (or, with --regex or --hex, the pattern) to find.
    text: String,
    /// The text is a regular expression (Rust syntax, over bytes).
    #[arg(short = 'E', long, conflicts_with = "hex")]
    regex: bool,
    /// The text is bytes in hexadecimal, ?? for any byte: "de ad ?? ef".
    #[arg(short = 'x', long)]
    hex: bool,
    /// Match case exactly.
    #[arg(short = 's', long)]
    case_sensitive: bool,
    /// Only these kinds, comma-separated: url, header, parameter, cookie,
    /// request, response, websocket, js, secret, component, finding, comment,
    /// workflow, job, organizer, replay.
    #[arg(short = 'k', long = "kind", value_name = "KIND", value_delimiter = ',')]
    kinds: Vec<String>,
    /// Only what belongs to hosts whose name contains this.
    #[arg(long, default_value = "", hide_default_value = true)]
    host: String,
    /// A flow query that narrows the traffic searched, and the comments and
    /// extracted values on it (`--filter 'status:500'`).
    #[arg(long, default_value = "", hide_default_value = true)]
    filter: String,
}

impl ForArgs {
    fn json(&self) -> Value {
        let mode = match (self.regex, self.hex) {
            (true, _) => "regex",
            (_, true) => "hex",
            _ => "text",
        };
        json!({
            "text": self.text,
            "mode": mode,
            "case_sensitive": self.case_sensitive,
            "kinds": self.kinds,
            "host": self.host,
            "filter": self.filter,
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
        } => find(what.json(), per_kind, no_history, c, out).await,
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

/// Run a search to its end: every call stops after its time budget.
async fn find(
    search: Value,
    per_kind: usize,
    no_history: bool,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    let mut items: Vec<Value> = Vec::new();
    let mut index: std::collections::HashMap<String, usize> = Default::default();
    let mut r = json!({
        "search": search,
        "per_kind": per_kind,
        "budget_ms": 5000,
        "no_history": no_history,
    });
    let mut notes: Vec<Value> = Vec::new();
    let mut last;
    loop {
        last = read(c.global_search(req(&r)).await.map_err(st)?)?;
        for i in last["items"].as_array().into_iter().flatten() {
            let key = i["key"].as_str().unwrap_or_default().to_string();
            match index.get(&key) {
                Some(at) => {
                    let n = items[*at]["count"].as_u64().unwrap_or(0)
                        + i["count"].as_u64().unwrap_or(0);
                    items[*at]["count"] = json!(n);
                }
                None => {
                    index.insert(key, items.len());
                    items.push(i.clone());
                }
            }
        }
        for n in last["notes"].as_array().into_iter().flatten() {
            if !notes.contains(n) {
                notes.push(n.clone());
            }
        }
        if last["done"] == true {
            break;
        }
        r["cursor"] = last["next"].clone();
    }
    let mut counts: Map<String, Value> = Map::new();
    for i in &items {
        let k = i["kind"].as_str().unwrap_or_default();
        let n = counts.get(k).and_then(Value::as_u64).unwrap_or(0) + 1;
        counts.insert(k.into(), json!(n));
    }
    let v = json!({
        "items": items,
        "counts": counts,
        "limited": last["limited"],
        "scanned": last["scanned"],
        "notes": notes,
    });
    out.ok(&v, || human(&v));
    Ok(())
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
    let mut d = format!("{:?}", text(&s["text"]));
    if matches!(text(&s["mode"]), "regex" | "hex") {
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
