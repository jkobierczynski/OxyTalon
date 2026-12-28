//! `oxytalon organizer`: evidence saved into a structured investigation.
//! Save flows, findings and job results as items; sort them into
//! collections; tag, annotate, set a status and a highlight; link them to
//! endpoints, identities, findings and vulnerabilities; compare their
//! responses and export collections as JSON or Markdown. Sends nothing.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::compare::{OptionArgs, human_report, report_from};
use super::hidden::Credentials;
use super::session::when;
use super::{Output, clip, st};

/// Links to add (or, with `link --remove`, remove).
#[derive(Args, Clone, Default)]
pub(crate) struct LinkArgs {
    /// Link an endpoint (`https://shop.example.test/api/orders`). The
    /// saved request's endpoint is linked already. Repeatable.
    #[arg(long = "endpoint", value_name = "URL")]
    endpoints: Vec<String>,
    /// Link an identity: a session profile, a user or a role (`alice`,
    /// `admin`, `unauthenticated`). Repeatable.
    #[arg(long = "identity", value_name = "NAME")]
    identities: Vec<String>,
    /// Link a finding by id. A saved finding is linked already. Repeatable.
    #[arg(long = "link-finding", value_name = "ID")]
    findings: Vec<i64>,
    /// Link a vulnerability: a class, check id, CWE or CVE (`IDOR`,
    /// `sqli-error`, `CWE-639`, `CVE-2011-2523`). Repeatable.
    #[arg(long = "vuln", value_name = "NAME")]
    vulns: Vec<String>,
}

impl LinkArgs {
    fn to_json(&self) -> Vec<Value> {
        let mut out = Vec::new();
        let mut push = |kind: &str, v: String| out.push(json!({ "kind": kind, "value": v }));
        for v in &self.endpoints {
            push("endpoint", v.clone());
        }
        for v in &self.identities {
            push("identity", v.clone());
        }
        for v in &self.findings {
            push("finding", v.to_string());
        }
        for v in &self.vulns {
            push("vulnerability", v.clone());
        }
        out
    }
}

/// Which items: every filter given must match.
#[derive(Args, Clone, Default)]
pub(crate) struct FilterArgs {
    /// Items in this collection.
    #[arg(long, value_name = "NAME")]
    collection: Option<String>,
    /// Items with this tag.
    #[arg(long)]
    tag: Option<String>,
    /// new, in_progress, done, postponed or ignored.
    #[arg(long)]
    status: Option<String>,
    /// What was saved.
    #[arg(long, value_parser = ["flow", "finding", "result"])]
    kind: Option<String>,
    /// Items linked to an endpoint containing this text (`/login`, a host).
    #[arg(long, value_name = "TEXT")]
    endpoint: Option<String>,
    /// Items linked to this identity.
    #[arg(long, value_name = "NAME")]
    identity: Option<String>,
    /// Items linked to this finding.
    #[arg(long, value_name = "ID")]
    finding: Option<i64>,
    /// Items linked to this vulnerability (case-insensitive).
    #[arg(long, value_name = "NAME")]
    vuln: Option<String>,
    /// Title, notes, tags or links containing this text.
    #[arg(long)]
    text: Option<String>,
    /// At most this many (default and maximum 5000).
    #[arg(long, default_value_t = 0)]
    limit: usize,
    #[arg(long, default_value_t = 0)]
    offset: usize,
}

impl FilterArgs {
    fn to_json(&self) -> Value {
        json!({
            "collection": self.collection,
            "tag": self.tag,
            "status": self.status,
            "kind": self.kind,
            "endpoint": self.endpoint,
            "identity": self.identity,
            "finding_id": self.finding,
            "vulnerability": self.vuln,
            "text": self.text,
            "limit": self.limit,
            "offset": self.offset,
        })
    }
}

#[derive(Subcommand)]
pub(crate) enum OrganizerCmd {
    /// Save a flow (its request and response), a finding or a job result
    /// (a fuzz or scan test case) as an item. Its endpoint (and, for a
    /// finding, the finding and its check) are linked automatically.
    /// Saving one already saved adds to its item.
    Save {
        /// The flow to save.
        #[arg(long, value_name = "ID", conflicts_with_all = ["finding", "job"])]
        flow: Option<i64>,
        /// The finding to save.
        #[arg(long, value_name = "ID", conflicts_with = "job")]
        finding: Option<i64>,
        /// The job of the result to save (with --seq).
        #[arg(long, value_name = "ID", requires = "seq")]
        job: Option<i64>,
        /// The result's number in its job (`oxytalon fuzz results`).
        #[arg(long, value_name = "N", requires = "job")]
        seq: Option<u64>,
        /// Default: built from what is saved.
        #[arg(long)]
        title: Option<String>,
        /// new (default), in_progress, done, postponed or ignored.
        #[arg(long)]
        status: Option<String>,
        /// red, orange, yellow, green, cyan, blue, pink, magenta or gray.
        #[arg(long)]
        highlight: Option<String>,
        /// Repeatable.
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Put it in this collection (created if needed). Repeatable.
        #[arg(long = "collection", value_name = "NAME")]
        collections: Vec<String>,
        /// A first note.
        #[arg(long)]
        note: Option<String>,
        #[command(flatten)]
        links: LinkArgs,
    },
    /// Items, last changed first.
    List {
        #[command(flatten)]
        filter: FilterArgs,
    },
    /// An item: what it saved, its links, tags, collections and note log.
    Show { id: i64 },
    /// Change an item's title, status or highlight.
    Edit {
        id: i64,
        #[arg(long)]
        title: Option<String>,
        /// new, in_progress, done, postponed or ignored.
        #[arg(long)]
        status: Option<String>,
        /// A colour, or `none` to clear.
        #[arg(long)]
        highlight: Option<String>,
    },
    /// Add tags to an item, or remove them.
    Tag {
        id: i64,
        #[arg(required = true)]
        tags: Vec<String>,
        #[arg(long)]
        remove: bool,
    },
    /// Add a note to an item's log.
    Note { id: i64, text: String },
    /// Link an item to endpoints, identities, findings or vulnerabilities,
    /// or (--remove) unlink.
    Link {
        id: i64,
        #[command(flatten)]
        links: LinkArgs,
        #[arg(long)]
        remove: bool,
    },
    /// Delete an item (what it saved stays). Held for approval when an
    /// agent asks under `ask`.
    Rm { id: i64 },
    /// Collections, tags and linked endpoints, identities, findings and
    /// vulnerabilities, with their item counts.
    Overview,
    /// Collections: new, list, edit, add, remove, rm.
    #[command(subcommand)]
    Collection(CollectionCmd),
    /// Compare the responses of saved items with the Comparer (the first
    /// is the baseline). Sends nothing.
    Compare {
        #[arg(required = true, num_args = 2..)]
        items: Vec<i64>,
        #[command(flatten)]
        options: OptionArgs,
    },
    /// Export items (a collection, usually) with their links, notes,
    /// requests and responses, as JSON or Markdown.
    Export {
        /// The collection to export (or use the filters).
        #[arg(value_name = "COLLECTION")]
        name: Option<String>,
        #[arg(long, default_value = "markdown", value_parser = ["json", "markdown", "md"])]
        format: String,
        /// Write to this file; `-` (the default) prints the export itself,
        /// with no JSON envelope.
        #[arg(long, short, value_name = "FILE", default_value = "-")]
        out: PathBuf,
        /// Leave out requests and responses.
        #[arg(long)]
        no_exchanges: bool,
        /// Bytes of each body (default 16384, at most 524288).
        #[arg(long, default_value_t = 0)]
        max_body: usize,
        #[command(flatten)]
        filter: FilterArgs,
        #[command(flatten)]
        credentials: Credentials,
    },
}

#[derive(Subcommand)]
pub(crate) enum CollectionCmd {
    /// Create a collection.
    New {
        name: String,
        #[arg(long)]
        description: Option<String>,
    },
    /// Collections with their item counts.
    List,
    /// Rename a collection or change its description (`""` clears it).
    Edit {
        name: String,
        #[arg(long, value_name = "NAME")]
        rename: Option<String>,
        #[arg(long)]
        description: Option<String>,
    },
    /// Put items in a collection (created if needed).
    Add {
        name: String,
        #[arg(required = true)]
        items: Vec<i64>,
    },
    /// Take items out of a collection.
    Remove {
        name: String,
        #[arg(required = true)]
        items: Vec<i64>,
    },
    /// Delete a collection (its items stay).
    Rm { name: String },
}

fn parse(s: &str) -> Result<Value, Error> {
    serde_json::from_str(s).map_err(|e| Error::internal(format!("bad reply from the daemon: {e}")))
}

fn strs(v: &Value) -> Vec<&str> {
    v.as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default()
}

/// One line per item.
fn item_line(i: &Value) -> String {
    let mut s = format!(
        "#{:<5} {:<11} {:<8} {}",
        i["id"].as_i64().unwrap_or(0),
        i["status"].as_str().unwrap_or(""),
        i["highlight"].as_str().unwrap_or("-"),
        clip(i["title"].as_str().unwrap_or(""), 100)
    );
    let tags = strs(&i["tags"]);
    if !tags.is_empty() {
        s.push_str(&format!("  [{}]", tags.join(", ")));
    }
    let cols = strs(&i["collections"]);
    if !cols.is_empty() {
        s.push_str(&format!("  ({})", cols.join(", ")));
    }
    s
}

fn item_lines(i: &Value) -> Vec<String> {
    let mut lines = vec![format!(
        "item {}: {}",
        i["id"].as_i64().unwrap_or(0),
        i["title"].as_str().unwrap_or("")
    )];
    let mut what = i["kind"].as_str().unwrap_or("").to_string();
    for (k, name) in [("flow_id", "flow"), ("finding_id", "finding")] {
        if let Some(v) = i[k].as_i64() {
            what.push_str(&format!(" · {name} {v}"));
        }
    }
    if let (Some(j), Some(q)) = (i["job_id"].as_i64(), i["job_seq"].as_u64()) {
        what.push_str(&format!(" · job {j} result {q}"));
    }
    lines.push(format!("  saved:      {what}"));
    if let (Some(m), Some(u)) = (i["method"].as_str(), i["url"].as_str()) {
        let status = i["http_status"]
            .as_u64()
            .map(|s| format!(" → {s}"))
            .unwrap_or_default();
        lines.push(format!("  request:    {m} {}{status}", clip(u, 160)));
    }
    if let Some(s) = i["severity"].as_str() {
        lines.push(format!("  severity:   {s}"));
    }
    lines.push(format!(
        "  status:     {}{}",
        i["status"].as_str().unwrap_or(""),
        i["highlight"]
            .as_str()
            .map(|h| format!(" · highlight {h}"))
            .unwrap_or_default()
    ));
    let tags = strs(&i["tags"]);
    if !tags.is_empty() {
        lines.push(format!("  tags:       {}", tags.join(", ")));
    }
    let cols = strs(&i["collections"]);
    if !cols.is_empty() {
        lines.push(format!("  collections: {}", cols.join(", ")));
    }
    for l in i["links"].as_array().into_iter().flatten() {
        lines.push(format!(
            "  {:<11} {}",
            format!("{}:", l["kind"].as_str().unwrap_or("")),
            l["value"].as_str().unwrap_or("")
        ));
    }
    lines.push(format!(
        "  saved by:   {} at {}",
        i["created_by"].as_str().unwrap_or(""),
        when(i["created_ms"].as_i64().unwrap_or(0))
    ));
    lines
}

fn collection_line(c: &Value) -> String {
    format!(
        "{:<30} {:>5} items  {}",
        c["name"].as_str().unwrap_or(""),
        c["items"].as_u64().unwrap_or(0),
        c["description"]
            .as_str()
            .map(|d| clip(d, 80))
            .unwrap_or_default()
    )
}

async fn update(c: &mut Client, id: i64, change: Value) -> Result<Value, Error> {
    let r = c
        .organizer_update(pb::OrganizerUpdateRequest {
            id,
            change_json: change.to_string(),
        })
        .await
        .map_err(st)?
        .into_inner();
    parse(&r.json)
}

async fn collection(c: &mut Client, change: Value) -> Result<Value, Error> {
    let r = c
        .organizer_collection(pb::OrganizerCollectionRequest {
            change_json: change.to_string(),
        })
        .await
        .map_err(st)?
        .into_inner();
    parse(&r.json)
}

pub(crate) async fn organizer(
    cmd: OrganizerCmd,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    match cmd {
        OrganizerCmd::Save {
            flow,
            finding,
            job,
            seq,
            title,
            status,
            highlight,
            tags,
            collections,
            note,
            links,
        } => {
            if flow.is_none() && finding.is_none() && job.is_none() {
                return Err(Error::invalid(
                    "say what to save: --flow, --finding, or --job with --seq",
                ));
            }
            let item = json!({
                "flow_id": flow,
                "finding_id": finding,
                "job_id": job,
                "job_seq": seq,
                "title": title,
                "status": status,
                "highlight": highlight,
                "tags": tags,
                "collections": collections,
                "links": links.to_json(),
                "note": note,
            });
            let r = c
                .organizer_save(pb::OrganizerSaveRequest {
                    item_json: item.to_string(),
                })
                .await
                .map_err(st)?
                .into_inner();
            let v = parse(&r.json)?;
            out.ok(&v, || {
                let mut lines = item_lines(&v["item"]);
                lines[0] = format!(
                    "{} {}",
                    if v["created"].as_bool() == Some(true) {
                        "saved as"
                    } else {
                        "already saved; updated"
                    },
                    lines[0]
                );
                lines.join("\n")
            });
        }
        OrganizerCmd::List { filter } => {
            let r = c
                .organizer_list(pb::OrganizerListRequest {
                    filter_json: filter.to_json().to_string(),
                })
                .await
                .map_err(st)?
                .into_inner();
            let v = parse(&r.json)?;
            out.ok(&v, || {
                let items = v.as_array().cloned().unwrap_or_default();
                if items.is_empty() {
                    return "no items".into();
                }
                items.iter().map(item_line).collect::<Vec<_>>().join("\n")
            });
        }
        OrganizerCmd::Show { id } => {
            let r = c
                .organizer_get(pb::OrganizerGetRequest { id })
                .await
                .map_err(st)?
                .into_inner();
            let v = parse(&r.json)?;
            out.ok(&v, || {
                let mut lines = item_lines(&v["item"]);
                let notes = v["notes"].as_array().cloned().unwrap_or_default();
                if !notes.is_empty() {
                    lines.push("  notes:".into());
                    for n in &notes {
                        lines.push(format!(
                            "    {} {}:",
                            when(n["created_ms"].as_i64().unwrap_or(0)),
                            n["author"].as_str().unwrap_or("")
                        ));
                        for l in n["text"].as_str().unwrap_or("").lines() {
                            lines.push(format!("      {l}"));
                        }
                    }
                }
                if let Some(f) = v["item"]["flow_id"].as_i64() {
                    lines.push(format!("  (oxytalon flows show {f} for the exchange)"));
                }
                lines.join("\n")
            });
        }
        OrganizerCmd::Edit {
            id,
            title,
            status,
            highlight,
        } => {
            let v = update(
                c,
                id,
                json!({ "title": title, "status": status, "highlight": highlight }),
            )
            .await?;
            out.ok(&v, || item_lines(&v).join("\n"));
        }
        OrganizerCmd::Tag { id, tags, remove } => {
            let key = if remove { "remove_tags" } else { "add_tags" };
            let v = update(c, id, json!({ key: tags })).await?;
            out.ok(&v, || item_line(&v));
        }
        OrganizerCmd::Note { id, text } => {
            let v = update(c, id, json!({ "note": text })).await?;
            out.ok(&v, || {
                let n = v["notes"].as_u64().unwrap_or(0);
                format!(
                    "note added to item {id} ({n} note{})",
                    if n == 1 { "" } else { "s" }
                )
            });
        }
        OrganizerCmd::Link { id, links, remove } => {
            let links = links.to_json();
            if links.is_empty() {
                return Err(Error::invalid(
                    "give --endpoint, --identity, --link-finding or --vuln",
                ));
            }
            let key = if remove { "remove_links" } else { "add_links" };
            let v = update(c, id, json!({ key: links })).await?;
            out.ok(&v, || item_lines(&v).join("\n"));
        }
        OrganizerCmd::Rm { id } => {
            let r = c
                .organizer_delete(pb::OrganizerDeleteRequest {
                    id: Some(id),
                    collection: None,
                })
                .await
                .map_err(st)?
                .into_inner();
            let v = parse(&r.json)?;
            out.ok(&v, || format!("deleted item {id}"));
        }
        OrganizerCmd::Overview => {
            let r = c
                .organizer_overview(pb::OrganizerOverviewRequest {})
                .await
                .map_err(st)?
                .into_inner();
            let v = parse(&r.json)?;
            out.ok(&v, || {
                let mut lines = Vec::new();
                let cols = v["collections"].as_array().cloned().unwrap_or_default();
                lines.push(format!("collections ({}):", cols.len()));
                lines.extend(cols.iter().map(|c| format!("  {}", collection_line(c))));
                for (key, label) in [
                    ("tags", "tags"),
                    ("endpoints", "endpoints"),
                    ("identities", "identities"),
                    ("findings", "findings"),
                    ("vulnerabilities", "vulnerabilities"),
                ] {
                    let vals = v[key].as_array().cloned().unwrap_or_default();
                    if vals.is_empty() {
                        continue;
                    }
                    lines.push(format!("{label}:"));
                    for x in vals {
                        lines.push(format!(
                            "  {:>5}  {}",
                            x["items"].as_u64().unwrap_or(0),
                            clip(x["value"].as_str().unwrap_or(""), 120)
                        ));
                    }
                }
                lines.join("\n")
            });
        }
        OrganizerCmd::Collection(cmd) => collection_cmd(cmd, c, out).await?,
        OrganizerCmd::Compare { items, options } => {
            let r = c
                .organizer_compare(pb::OrganizerCompareRequest {
                    items,
                    options: Some(options.to_pb()),
                })
                .await
                .map_err(st)?
                .into_inner();
            let report = report_from(r)?;
            out.ok(&report, || human_report(&report, options.detail));
        }
        OrganizerCmd::Export {
            name,
            format,
            out: file,
            no_exchanges,
            max_body,
            mut filter,
            credentials,
        } => {
            if name.is_some() {
                filter.collection = name;
            }
            let spec = json!({
                "filter": filter.to_json(),
                "format": if format == "json" { "json" } else { "markdown" },
                "no_exchanges": no_exchanges,
                "max_body": max_body,
                "include_credentials": credentials.include,
            });
            let r = c
                .organizer_export(pb::OrganizerExportRequest {
                    spec_json: spec.to_string(),
                })
                .await
                .map_err(st)?
                .into_inner();
            super::hidden::told(r.hidden.as_ref());
            match (file.as_os_str() != "-").then_some(file) {
                Some(path) => {
                    std::fs::write(&path, &r.content).map_err(|e| {
                        Error::invalid(format!("cannot write {}: {e}", path.display()))
                    })?;
                    let v = json!({ "file": path, "items": r.items, "bytes": r.content.len() });
                    out.ok(&v, || {
                        format!(
                            "exported {} items ({} bytes) to {}",
                            r.items,
                            r.content.len(),
                            path.display()
                        )
                    });
                }
                // The export itself is the output, JSON or Markdown, with
                // no envelope, so it can be piped to a file.
                None => print!("{}", r.content),
            }
        }
    }
    Ok(())
}

async fn collection_cmd(cmd: CollectionCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let v = match cmd {
        CollectionCmd::New { name, description } => {
            collection(
                c,
                json!({ "op": "create", "name": name, "description": description }),
            )
            .await?
        }
        CollectionCmd::List => {
            let r = c
                .organizer_overview(pb::OrganizerOverviewRequest {})
                .await
                .map_err(st)?
                .into_inner();
            let v = parse(&r.json)?["collections"].clone();
            out.ok(&v, || {
                let cols = v.as_array().cloned().unwrap_or_default();
                if cols.is_empty() {
                    return "no collections".into();
                }
                cols.iter()
                    .map(collection_line)
                    .collect::<Vec<_>>()
                    .join("\n")
            });
            return Ok(());
        }
        CollectionCmd::Edit {
            name,
            rename,
            description,
        } => collection(
            c,
            json!({ "op": "update", "name": name, "new_name": rename, "description": description }),
        )
        .await?,
        CollectionCmd::Add { name, items } => {
            collection(c, json!({ "op": "add", "name": name, "items": items })).await?
        }
        CollectionCmd::Remove { name, items } => {
            collection(c, json!({ "op": "remove", "name": name, "items": items })).await?
        }
        CollectionCmd::Rm { name } => {
            let r = c
                .organizer_delete(pb::OrganizerDeleteRequest {
                    id: None,
                    collection: Some(name.clone()),
                })
                .await
                .map_err(st)?
                .into_inner();
            let v = parse(&r.json)?;
            out.ok(&v, || format!("deleted collection {name} (its items stay)"));
            return Ok(());
        }
    };
    out.ok(&v, || collection_line(&v));
    Ok(())
}
