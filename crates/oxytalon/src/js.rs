//! `oxytalon js`: what JS Miner found in the JavaScript the browser loaded
//! (assets, items), an on-demand analysis of a flow or a script file, a
//! beautifier, an unpacker, and the two commands that send (jobs, scope-checked,
//! audited): `fetch-maps` fetches the source maps scripts reference,
//! `fetch-chunks` the script files a site loads only later.

use std::path::{Component, Path, PathBuf};

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Map, Value, json};

use super::ws::read_input;
use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum JsCmd {
    /// The analysed assets: scripts, pages with inline scripts, source maps
    /// and the sources a map carries. Newest seen first.
    Assets {
        #[arg(long)]
        host: Option<String>,
        /// `script`, `inline`, `map` or `source`.
        #[arg(long)]
        kind: Option<String>,
        /// none, referenced, inline, captured, fetched or missing.
        #[arg(long)]
        map_state: Option<String>,
        /// Text in the URL.
        #[arg(long)]
        contains: Option<String>,
        /// Only assets derived from this one (hash).
        #[arg(long)]
        parent: Option<String>,
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
    /// One asset by hash (or a unique prefix of at least 8 hex characters):
    /// its flows, item counts and derived assets.
    Asset {
        hash: String,
        /// Flows to list.
        #[arg(long, default_value_t = 20)]
        flows: usize,
    },
    /// Items found: endpoints, params, hosts, GraphQL operations, secrets
    /// (whole), source-map references, weaknesses and chunks.
    Items {
        /// endpoint, param, host, graphql, secret, sourcemap, weakness or
        /// chunk (a script file the site loads later).
        #[arg(long)]
        kind: Option<String>,
        /// Only items of this asset (hash).
        #[arg(long)]
        asset: Option<String>,
        #[arg(long)]
        host: Option<String>,
        /// Text in the value.
        #[arg(long)]
        contains: Option<String>,
        /// Items after this id (paging).
        #[arg(long)]
        after: Option<i64>,
        #[arg(long, default_value_t = 200)]
        limit: usize,
        /// Print only the distinct values, one per line (a wordlist).
        #[arg(long)]
        values: bool,
    },
    /// Analyse a stored flow's response, or a script file, now. Nothing is
    /// stored.
    Analyze {
        /// A flow id.
        #[arg(long, conflicts_with = "file", required_unless_present = "file")]
        flow: Option<i64>,
        /// A script file (`-` for stdin).
        #[arg(long)]
        file: Option<PathBuf>,
        /// The script's URL (resolves a relative source-map reference).
        #[arg(long)]
        url: Option<String>,
        /// script, inline (an HTML page), map or source.
        #[arg(long)]
        kind: Option<String>,
    },
    /// Lay a script out for reading: one statement per line, blocks
    /// indented. Only white space changes, and the stored flow stays as it
    /// is.
    Beautify {
        /// A flow id: its response, decoded.
        #[arg(long, conflicts_with = "file", required_unless_present = "file")]
        flow: Option<i64>,
        /// A script file (`-` for stdin).
        #[arg(long)]
        file: Option<PathBuf>,
        /// The flow's response as received, before a hook changed it.
        #[arg(long, requires = "flow")]
        original: bool,
        /// Start at this line of the result.
        #[arg(long, default_value_t = 1)]
        from_line: usize,
        /// Print this many lines (0: all).
        #[arg(long, default_value_t = 0)]
        lines: usize,
        /// Write the script to this file (`-` for stdout) and nothing else.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Take a script apart for reading: decode the strings of obfuscated
    /// code, write out code kept in strings, and split a bundle (webpack,
    /// Browserify, Parcel, esbuild and others) into its modules. Lists the
    /// modules; --module prints one, --out writes them all. Nothing runs.
    Unpack {
        /// A flow id: its response, decoded.
        #[arg(long, conflicts_with = "file", required_unless_present = "file")]
        flow: Option<i64>,
        /// A script file (`-` for stdin).
        #[arg(long)]
        file: Option<PathBuf>,
        /// The flow's response as received, before a hook changed it.
        #[arg(long, requires = "flow")]
        original: bool,
        /// Print the code of this module (its id or name).
        #[arg(long, conflicts_with_all = ["contains", "out", "strings"])]
        module: Option<String>,
        /// Only modules with this text in their id, name or code.
        #[arg(long)]
        contains: Option<String>,
        /// Print only the decoded strings, one per line.
        #[arg(long, conflicts_with_all = ["out", "contains"])]
        strings: bool,
        /// Write each module to a file in this directory, which must be new
        /// or empty.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Fetch the source maps scripts reference but no browser loaded (a
    /// job: one GET per map URL through the scope-checked connector). A map
    /// that comes back is analysed like a captured one.
    #[command(name = "fetch-maps")]
    FetchMaps {
        /// Script assets by hash or prefix (8+ hex); none: every script
        /// whose map is referenced but not captured.
        assets: Vec<String>,
        /// Only scripts on this host (when no assets are named).
        #[arg(long)]
        host: Option<String>,
        /// Also try <script URL>.map for scripts that reference no map.
        #[arg(long)]
        guess: bool,
        /// Requests per second (0: 5).
        #[arg(long, default_value_t = 0.0)]
        rate: f64,
        /// The most map URLs to fetch (0: 100; at most 1000).
        #[arg(long, default_value_t = 0)]
        max_requests: u64,
        /// Per-request timeout in milliseconds (0: 15000).
        #[arg(long, default_value_t = 0)]
        timeout_ms: u64,
        /// Stop after this long in milliseconds (0: no limit).
        #[arg(long, default_value_t = 0)]
        max_duration_ms: u64,
        /// Send under this session profile (name or id).
        #[arg(long)]
        session_profile: Option<String>,
        /// List the map URLs without sending anything.
        #[arg(long)]
        dry_run: bool,
        /// Return as soon as the job starts, without waiting for it.
        #[arg(long)]
        no_wait: bool,
    },
    /// Fetch the script files that captured scripts load only later and no
    /// browser loaded yet (a job: one GET per URL through the scope-checked
    /// connector). A script that comes back is analysed like a captured one.
    #[command(name = "fetch-chunks")]
    FetchChunks {
        /// The scripts whose chunks to fetch, by hash or prefix (8+ hex);
        /// none: every script and page analysed.
        assets: Vec<String>,
        /// Only scripts on this host (when no assets are named).
        #[arg(long)]
        host: Option<String>,
        /// Also ask again for URLs answered before without a script.
        #[arg(long)]
        retry: bool,
        /// Do not go on with the chunks that fetched scripts name.
        #[arg(long)]
        no_follow: bool,
        /// Requests per second (0: 5).
        #[arg(long, default_value_t = 0.0)]
        rate: f64,
        /// The most scripts to fetch (0: 300; at most 5000).
        #[arg(long, default_value_t = 0)]
        max_requests: u64,
        /// Per-request timeout in milliseconds (0: 15000).
        #[arg(long, default_value_t = 0)]
        timeout_ms: u64,
        /// Stop after this long in milliseconds (0: no limit).
        #[arg(long, default_value_t = 0)]
        max_duration_ms: u64,
        /// Send under this session profile (name or id).
        #[arg(long)]
        session_profile: Option<String>,
        /// List the script URLs without sending anything.
        #[arg(long)]
        dry_run: bool,
        /// Return as soon as the job starts, without waiting for it.
        #[arg(long)]
        no_wait: bool,
    },
}

pub(crate) async fn js(cmd: JsCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        JsCmd::Assets {
            host,
            kind,
            map_state,
            contains,
            parent,
            limit,
        } => {
            let mut req = Map::new();
            put(&mut req, "host", host);
            put(&mut req, "kind", kind);
            put(&mut req, "map_state", map_state);
            put(&mut req, "contains", contains);
            put(&mut req, "parent", parent);
            req.insert("limit".into(), json!(limit));
            let v = call(c, Op::Assets, req).await?;
            out.ok(&v, || assets_text(&v));
        }
        JsCmd::Asset { hash, flows } => {
            let mut req = Map::new();
            req.insert("hash".into(), json!(hash));
            req.insert("flows".into(), json!(flows));
            let v = call(c, Op::Asset, req).await?;
            out.ok(&v, || asset_text(&v));
        }
        JsCmd::Items {
            kind,
            asset,
            host,
            contains,
            after,
            limit,
            values,
        } => {
            let mut req = Map::new();
            put(&mut req, "kind", kind);
            put(&mut req, "asset", asset);
            put(&mut req, "host", host);
            put(&mut req, "contains", contains);
            if let Some(a) = after {
                req.insert("after".into(), json!(a));
            }
            req.insert("limit".into(), json!(limit));
            let v = call(c, Op::Items, req).await?;
            if values {
                let mut seen = std::collections::BTreeSet::new();
                for i in v["items"].as_array().into_iter().flatten() {
                    if let Some(s) = i["value"].as_str() {
                        seen.insert(s.to_string());
                    }
                }
                let list: Vec<String> = seen.into_iter().collect();
                out.ok(&list, || list.join("\n"));
            } else {
                out.ok(&v, || items_text(&v));
            }
        }
        JsCmd::Analyze {
            flow,
            file,
            url,
            kind,
        } => {
            let mut req = Map::new();
            if let Some(f) = flow {
                req.insert("flow".into(), json!(f));
            }
            if let Some(p) = file {
                let bytes = read_input(&p)?;
                let text = String::from_utf8(bytes)
                    .map_err(|_| Error::invalid(format!("{} is not UTF-8 text", p.display())))?;
                req.insert("script".into(), json!(text));
            }
            put(&mut req, "url", url);
            put(&mut req, "kind", kind);
            let v = call(c, Op::Analyze, req).await?;
            out.ok(&v, || analyze_text(&v));
        }
        JsCmd::Beautify {
            flow,
            file,
            original,
            from_line,
            lines,
            out: to,
        } => {
            let mut req = Map::new();
            if let Some(f) = flow {
                req.insert("flow".into(), json!(f));
            }
            if let Some(p) = file {
                let bytes = read_input(&p)?;
                let text = String::from_utf8(bytes)
                    .map_err(|_| Error::invalid(format!("{} is not UTF-8 text", p.display())))?;
                req.insert("script".into(), json!(text));
            }
            req.insert("original".into(), json!(original));
            req.insert("from_line".into(), json!(from_line));
            req.insert("lines".into(), json!(lines));
            let v = call(c, Op::Beautify, req).await?;
            let text = v["text"].as_str().unwrap_or("");
            for n in v["notes"].as_array().into_iter().flatten() {
                eprintln!("note: {}", n.as_str().unwrap_or(""));
            }
            match to {
                Some(p) => write_script(&p, text)?,
                None => out.ok(&v, || text.to_string()),
            }
        }
        JsCmd::Unpack {
            flow,
            file,
            original,
            module,
            contains,
            strings,
            out: to,
        } => {
            let mut req = Map::new();
            if let Some(f) = flow {
                req.insert("flow".into(), json!(f));
            }
            if let Some(p) = file {
                let bytes = read_input(&p)?;
                let text = String::from_utf8(bytes)
                    .map_err(|_| Error::invalid(format!("{} is not UTF-8 text", p.display())))?;
                req.insert("script".into(), json!(text));
            }
            req.insert("original".into(), json!(original));
            let one = module.is_some();
            put(&mut req, "module", module);
            put(&mut req, "contains", contains);
            if let Some(dir) = to {
                let v = write_modules(c, req, &dir).await?;
                out.ok(&v, || {
                    format!("{} module(s) written to {}", v["files"], dir.display())
                });
                return Ok(());
            }
            if strings {
                req.insert("strings".into(), json!(usize::MAX));
                req.insert("limit".into(), json!(1));
            }
            let v = call(c, Op::Unpack, req).await?;
            if strings {
                let list = &v["strings"];
                out.ok(list, || {
                    let all = list.as_array().into_iter().flatten();
                    let all: Vec<&str> = all.filter_map(Value::as_str).collect();
                    all.join("\n")
                });
            } else if one {
                for n in v["notes"].as_array().into_iter().flatten() {
                    eprintln!("note: {}", n.as_str().unwrap_or(""));
                }
                out.ok(&v, || v["text"].as_str().unwrap_or("").to_string());
            } else {
                out.ok(&v, || unpack_text(&v));
            }
        }
        JsCmd::FetchMaps {
            assets,
            host,
            guess,
            rate,
            max_requests,
            timeout_ms,
            max_duration_ms,
            session_profile,
            dry_run,
            no_wait,
        } => {
            let req = pb::StartJsMapFetchRequest {
                assets,
                host,
                guess,
                rate_per_s: rate,
                max_requests,
                timeout_ms,
                max_duration_ms,
                session_profile,
                dry_run,
            };
            let job = c.start_js_map_fetch(req).await.map_err(st)?.into_inner();
            if dry_run || no_wait {
                out.ok(&job, || human_job(&job));
                return Ok(());
            }
            let job = wait_job(c, job.id).await?;
            out.ok(&job, || {
                format!(
                    "{}\n\nsee the maps with `oxytalon js assets --kind map`",
                    human_job(&job)
                )
            });
        }
        JsCmd::FetchChunks {
            assets,
            host,
            retry,
            no_follow,
            rate,
            max_requests,
            timeout_ms,
            max_duration_ms,
            session_profile,
            dry_run,
            no_wait,
        } => {
            let req = pb::StartJsChunkFetchRequest {
                assets,
                host,
                retry,
                follow: Some(!no_follow),
                rate_per_s: rate,
                max_requests,
                timeout_ms,
                max_duration_ms,
                session_profile,
                dry_run,
            };
            let job = c.start_js_chunk_fetch(req).await.map_err(st)?.into_inner();
            if dry_run || no_wait {
                out.ok(&job, || human_job(&job));
                return Ok(());
            }
            let job = wait_job(c, job.id).await?;
            out.ok(&job, || {
                format!(
                    "{}\n\nsee the scripts with `oxytalon js assets --kind script` and what \
                     they hold with `oxytalon js items`",
                    human_job(&job)
                )
            });
        }
    }
    Ok(())
}

/// Write the modules a request lists to files in `dir`.
async fn write_modules(
    c: &mut Client,
    mut req: Map<String, Value>,
    dir: &Path,
) -> Result<Value, Error> {
    let fail =
        |p: &Path, e: std::io::Error| Error::invalid(format!("cannot write {}: {e}", p.display()));
    req.insert("code".into(), json!(true));
    let mut v = call(c, Op::Unpack, req.clone()).await?;
    std::fs::create_dir_all(dir).map_err(|e| fail(dir, e))?;
    // Nothing of the person's is overwritten, and no link leads elsewhere.
    if std::fs::read_dir(dir)
        .map_err(|e| fail(dir, e))?
        .next()
        .is_some()
    {
        return Err(Error::invalid(format!("{} is not empty", dir.display())));
    }
    let mut files = 0;
    loop {
        for m in v["modules"].as_array().into_iter().flatten() {
            let name = m["file"].as_str().unwrap_or("");
            let to = inside(dir, name)
                .ok_or_else(|| Error::internal(format!("bad file name {name:?}")))?;
            if let Some(above) = to.parent() {
                std::fs::create_dir_all(above).map_err(|e| fail(above, e))?;
            }
            write_script(&to, m["code"].as_str().unwrap_or(""))?;
            files += 1;
        }
        let Some(next) = v["next_skip"].as_u64() else {
            break;
        };
        req.insert("skip".into(), json!(next));
        v = call(c, Op::Unpack, req.clone()).await?;
    }
    Ok(json!({
        "url": v["url"], "format": v["format"], "files": files,
        "dir": dir.display().to_string(), "notes": v["notes"],
    }))
}

/// `name` below `dir`. The daemon makes these names safe; one that would
/// lead out of the directory is refused here all the same.
fn inside(dir: &Path, name: &str) -> Option<PathBuf> {
    let plain = |c: Component<'_>| matches!(c, Component::Normal(_));
    let name = Path::new(name);
    (name.components().next().is_some() && name.components().all(plain)).then(|| dir.join(name))
}

/// Write a script to a file or, for `-`, to stdout, ending with a newline.
fn write_script(to: &std::path::Path, text: &str) -> Result<(), Error> {
    use std::io::Write;
    let end = if text.ends_with('\n') { "" } else { "\n" };
    if to == std::path::Path::new("-") {
        let mut o = std::io::stdout().lock();
        return write!(o, "{text}{end}")
            .and_then(|()| o.flush())
            .map_err(|e| Error::internal(format!("cannot write: {e}")));
    }
    std::fs::write(to, format!("{text}{end}"))
        .map_err(|e| Error::invalid(format!("cannot write {}: {e}", to.display())))
}

/// Poll a job until it leaves a running state.
async fn wait_job(c: &mut Client, id: i64) -> Result<pb::Job, Error> {
    loop {
        let j = c
            .get_job(pb::GetJobRequest { id })
            .await
            .map_err(st)?
            .into_inner();
        if !matches!(j.state.as_str(), "queued" | "running" | "paused") {
            return Ok(j);
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
}

fn human_job(j: &pb::Job) -> String {
    let mut s = format!(
        "job {} ({}): {} — {} sent, {} refused, {} errors",
        j.id, j.kind, j.state, j.sent, j.refused, j.errors
    );
    if let Some(m) = j.message.as_deref().filter(|m| !m.is_empty()) {
        s.push('\n');
        s.push_str(m);
    }
    if j.kind == "js_chunk_fetch" {
        s.push_str(&chunk_lines(j));
    }
    s
}

/// The scripts a preview would fetch, or what a finished job got.
fn chunk_lines(j: &pb::Job) -> String {
    let v: Value = j
        .summary_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    if v.is_object() {
        let n = |k: &str| v[k].as_u64().unwrap_or(0);
        return format!(
            "\n{} fetched, {} not there, {} denied ({} named by fetched scripts), \
             {} new finding(s)",
            n("fetched"),
            n("missing"),
            n("denied"),
            n("followed"),
            n("new_findings")
        );
    }
    let v: Value = serde_json::from_str(&j.config_json).unwrap_or_default();
    v["urls"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|u| format!("\n  {u}"))
        .collect()
}

fn put(req: &mut Map<String, Value>, key: &str, v: Option<String>) {
    if let Some(v) = v {
        req.insert(key.into(), json!(v));
    }
}

enum Op {
    Assets,
    Asset,
    Items,
    Analyze,
    Beautify,
    Unpack,
}

async fn call(c: &mut Client, op: Op, req: Map<String, Value>) -> Result<Value, Error> {
    let r = pb::JsJsonRequest {
        json: Value::Object(req).to_string(),
    };
    let reply = match op {
        Op::Assets => c.list_js_assets(r).await,
        Op::Asset => c.get_js_asset(r).await,
        Op::Items => c.list_js_items(r).await,
        Op::Analyze => c.analyze_js(r).await,
        Op::Beautify => c.beautify_js(r).await,
        Op::Unpack => c.unpack_js(r).await,
    };
    serde_json::from_str(&reply.map_err(st)?.into_inner().json)
        .map_err(|e| Error::internal(format!("bad reply: {e}")))
}

// --- human-readable renderings ---------------------------------------------

fn short(h: &Value) -> &str {
    let s = h.as_str().unwrap_or("");
    &s[..s.len().min(12)]
}

fn asset_line(a: &Value) -> String {
    let map = match a["map_state"].as_str().unwrap_or("none") {
        "none" => String::new(),
        s => format!("  map:{s}"),
    };
    format!(
        "{}  {:<7} {:>4} items  {:>3} flows  {}{map}",
        short(&a["hash"]),
        a["kind"].as_str().unwrap_or(""),
        a["items"],
        a["flows"],
        a["url"].as_str().unwrap_or("")
    )
}

fn assets_text(v: &Value) -> String {
    let mut t: Vec<String> = v["assets"]
        .as_array()
        .into_iter()
        .flatten()
        .map(asset_line)
        .collect();
    if t.is_empty() {
        t.push("no assets".into());
    }
    t.push(format!(
        "{} assets, {} items in the project",
        v["total_assets"], v["total_items"]
    ));
    t.join("\n")
}

fn asset_text(v: &Value) -> String {
    let a = &v["asset"];
    let mut t = vec![
        format!(
            "{} {}",
            a["kind"].as_str().unwrap_or(""),
            a["url"].as_str().unwrap_or("")
        ),
        format!("hash: {}", a["hash"].as_str().unwrap_or("")),
        format!("size: {} bytes, seen in {} flows", a["size"], a["flows"]),
    ];
    if let Some(m) = a["map_url"].as_str() {
        t.push(format!(
            "source map: {m} ({})",
            a["map_state"].as_str().unwrap_or("")
        ));
    }
    if let Some(p) = a["parent"].as_str() {
        t.push(format!("derived from: {p}"));
    }
    for n in a["notes"].as_array().into_iter().flatten() {
        t.push(format!("note: {}", n.as_str().unwrap_or("")));
    }
    if let Some(k) = v["items_by_kind"].as_object()
        && !k.is_empty()
    {
        let parts: Vec<String> = k.iter().map(|(k, n)| format!("{k} {n}")).collect();
        t.push(format!("items: {}", parts.join(", ")));
    }
    let flows: Vec<String> = v["flows"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|f| f.to_string())
        .collect();
    if !flows.is_empty() {
        t.push(format!("flows: {}", flows.join(" ")));
    }
    for d in v["derived"].as_array().into_iter().flatten() {
        t.push(format!("  derived {}", asset_line(d)));
    }
    t.join("\n")
}

fn item_line(i: &Value) -> String {
    let at = format!("{}:{}", i["line"], i["col"]);
    format!(
        "{:<9} {}  ({} {at})",
        i["kind"].as_str().unwrap_or(""),
        i["value"].as_str().unwrap_or(""),
        i["asset_url"]
            .as_str()
            .unwrap_or(i["asset"].as_str().unwrap_or("")),
    )
}

fn items_text(v: &Value) -> String {
    let mut t: Vec<String> = v["items"]
        .as_array()
        .into_iter()
        .flatten()
        .map(item_line)
        .collect();
    if t.is_empty() {
        t.push("no items".into());
    }
    if let Some(n) = v["next_after"].as_i64() {
        t.push(format!("more: --after {n}"));
    }
    t.join("\n")
}

fn unpack_text(v: &Value) -> String {
    let n = |k: &str| v[k].as_u64().unwrap_or(0);
    let mut head = match v["format"].as_str() {
        Some(f) => format!("{f} bundle, {} part(s)", n("total_modules")),
        None => "no bundle".to_string(),
    };
    if n("decoded") > 0 {
        head += &format!(", {} obfuscated string(s) decoded", n("decoded"));
    }
    if n("layers") > 0 {
        head += &format!(", {} piece(s) of code kept in strings", n("layers"));
    }
    let mut t = vec![head];
    for n in v["notes"].as_array().into_iter().flatten() {
        t.push(format!("note: {}", n.as_str().unwrap_or("")));
    }
    let names = |v: &Value| {
        let all = v.as_array().into_iter().flatten();
        let all: Vec<&str> = all.filter_map(Value::as_str).collect();
        match all.len() {
            0..=6 => all.join(" "),
            n => format!("{} and {} more", all[..6].join(" "), n - 6),
        }
    };
    for m in v["modules"].as_array().into_iter().flatten() {
        let id = m["id"].as_str().unwrap_or("");
        let mut l = format!(
            "{:>9}  {:<8} {id}",
            m["size"].as_u64().unwrap_or(0),
            m["kind"].as_str().unwrap_or("")
        );
        if let Some(name) = m["name"].as_str().filter(|n| *n != id) {
            l += &format!("  {name}");
        }
        for key in ["requires", "exports"] {
            if m[key].is_array() {
                l += &format!("  {key}: {}", names(&m[key]));
            }
        }
        if let Some(h) = m["hint"].as_str() {
            l += &format!("  ({h})");
        }
        t.push(l);
    }
    t.join("\n")
}

fn analyze_text(v: &Value) -> String {
    let r = &v["report"];
    let mut t = vec![format!(
        "{} {} ({} bytes)",
        v["kind"].as_str().unwrap_or(""),
        v["url"].as_str().unwrap_or(""),
        v["size"]
    )];
    if let Some(s) = v["stored"].as_object() {
        t.push(format!(
            "already mined as {} ({} items)",
            s.get("hash").and_then(Value::as_str).unwrap_or(""),
            s.get("items").cloned().unwrap_or(Value::Null)
        ));
    }
    for n in r["notes"].as_array().into_iter().flatten() {
        t.push(format!("note: {}", n.as_str().unwrap_or("")));
    }
    for h in r["hints"].as_array().into_iter().flatten() {
        t.push(format!(
            "! {} [{} / {}] {}:{}  {}",
            h["check"].as_str().unwrap_or(""),
            h["severity"].as_str().unwrap_or(""),
            h["confidence"].as_str().unwrap_or(""),
            h["line"],
            h["col"],
            h["title"].as_str().unwrap_or("")
        ));
    }
    for i in r["items"].as_array().into_iter().flatten() {
        t.push(format!(
            "{:<9} {}  ({}:{})",
            i["kind"].as_str().unwrap_or(""),
            i["value"].as_str().unwrap_or(""),
            i["line"],
            i["col"]
        ));
    }
    if let Some(m) = r["map_url"].as_str() {
        t.push(format!("source map: {m}"));
    }
    for s in v["source_files"].as_array().into_iter().flatten() {
        t.push(format!("source file: {}", s.as_str().unwrap_or("")));
    }
    t.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_files_stay_in_their_directory() {
        let dir = Path::new("out");
        assert_eq!(
            inside(dir, "src/app.js"),
            Some(dir.join("src").join("app.js"))
        );
        for bad in ["", "..", "../x.js", "src/../../x.js", "/etc/x.js", "./x.js"] {
            assert_eq!(inside(dir, bad), None, "{bad}");
        }
        if cfg!(windows) {
            assert_eq!(inside(dir, "C:\\x.js"), None);
        }
    }
}
