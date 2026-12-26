//! `oxytalon grpc`: gRPC schemas as API models (module `api`) and
//! decoding of captured gRPC messages. `schema add` reads `.proto` files
//! (following their imports through `--import-path`) or a binary
//! `FileDescriptorSet` here, and the daemon compiles them and stores a
//! `grpc` model with one HTTP/2 seed request per method; nothing is sent.
//! `reflect` runs the `grpc_reflect` job, which asks a server for its
//! schemas with server reflection and stores them the same way.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum GrpcCmd {
    /// gRPC schemas: add `.proto` files or a descriptor set, list them,
    /// show one.
    Schema {
        #[command(subcommand)]
        cmd: SchemaCmd,
    },
    /// Decode a captured gRPC call's messages (a stored flow) or a body
    /// read from a file, with the stored schemas or without (raw fields).
    Decode {
        /// A stored flow.
        #[arg(long, conflicts_with = "body")]
        flow: Option<i64>,
        /// Only the request or the response of the flow.
        #[arg(long, value_parser = ["request", "response", "both"], default_value = "both")]
        side: String,
        /// A body to decode instead of a flow (`-` for stdin).
        #[arg(long)]
        body: Option<PathBuf>,
        /// The body's content type (default application/grpc).
        #[arg(long = "content-type")]
        content_type: Option<String>,
        /// The call's path (`/pkg.Service/Method`), naming the types.
        #[arg(long)]
        path: Option<String>,
        /// The body is a response (with --body).
        #[arg(long)]
        response: bool,
        /// The body's grpc-encoding (gzip, deflate).
        #[arg(long)]
        encoding: Option<String>,
        /// The stored gRPC model to decode with (default: the first that
        /// knows the method).
        #[arg(long)]
        api: Option<i64>,
        /// The message type, overriding the method's.
        #[arg(long = "type")]
        type_name: Option<String>,
        /// Raw fields only, no schema.
        #[arg(long)]
        raw: bool,
        /// Show fields at their default values too.
        #[arg(long)]
        defaults: bool,
    },
    /// Fetch a server's schemas with gRPC server reflection (v1, else
    /// v1alpha) and store them as a `grpc` API model. Reflection only
    /// reads; the requests go through scope like any other.
    Reflect {
        /// The server: `https://host[:port]`, or `http://host:port` for
        /// h2c. A path goes before each method path.
        url: String,
        /// The model's title (default: from the services).
        #[arg(long)]
        title: Option<String>,
        /// The reflection requests' `host` field (virtual hosts).
        #[arg(long)]
        host: Option<String>,
        /// Fetch and report only; store no model.
        #[arg(long)]
        no_store: bool,
        /// Most requests (default 200, at most 2000).
        #[arg(long)]
        max_requests: Option<u32>,
        /// Requests per second (default 5).
        #[arg(long)]
        rate: Option<f64>,
        #[arg(long)]
        timeout_ms: Option<u64>,
        #[arg(long)]
        max_duration_ms: Option<u64>,
        /// A session profile to send with (a token reflection needs).
        #[arg(long = "session-profile", alias = "profile")]
        session_profile: Option<String>,
        /// Describe what would be sent; send nothing.
        #[arg(long)]
        dry_run: bool,
        /// Start the job and return.
        #[arg(long)]
        no_wait: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum SchemaCmd {
    /// Compile `.proto` files (with the files they import) or read a
    /// descriptor set, and store them as a `grpc` API model with one seed
    /// request per method.
    Add {
        /// `.proto` files, or one binary `FileDescriptorSet` with
        /// `--descriptor-set`.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// The server, for example `https://api.example.com:443`. Its path,
        /// when it has one, goes before each method's path.
        #[arg(long = "base-url")]
        base_url: String,
        /// Where imports are looked up (repeat; default: each file's
        /// directory).
        #[arg(long = "import-path", short = 'I')]
        import_path: Vec<PathBuf>,
        /// The file is a binary `FileDescriptorSet` (`protoc -o`,
        /// `buf build -o`).
        #[arg(long = "descriptor-set")]
        descriptor_set: bool,
        /// What to call the import (default: the first file's name).
        #[arg(long)]
        name: Option<String>,
        /// The model's title (default: the service name).
        #[arg(long)]
        title: Option<String>,
        /// Show what would be stored; record nothing.
        #[arg(long = "dry-run")]
        dry_run: bool,
    },
    /// The stored gRPC models.
    List,
    /// One model's services, methods and message types, or an example of
    /// one message type as JSON.
    Show {
        id: i64,
        #[arg(long)]
        message: Option<String>,
    },
}

/// Most `.proto` files read for one `schema add`.
const MAX_FILES: usize = 1000;

pub(crate) async fn grpc(cmd: GrpcCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        GrpcCmd::Schema { cmd } => schema(cmd, c, out).await,
        GrpcCmd::Reflect {
            url,
            title,
            host,
            no_store,
            max_requests,
            rate,
            timeout_ms,
            max_duration_ms,
            session_profile,
            dry_run,
            no_wait,
        } => {
            let r = json!({
                "url": url,
                "title": title,
                "host": host.unwrap_or_default(),
                "store": !no_store,
                "max_requests": max_requests.unwrap_or(0),
                "rate": rate.unwrap_or(0.0),
                "timeout_ms": timeout_ms.unwrap_or(0),
                "max_duration_ms": max_duration_ms.unwrap_or(0),
                "session_profile": session_profile,
                "dry_run": dry_run,
            });
            let job = c.start_grpc_reflect(req(r)).await.map_err(st)?.into_inner();
            if dry_run || no_wait {
                out.ok(&job, || super::api::job_text(&job));
                return Ok(());
            }
            let job = super::api::wait_job(c, job.id).await?;
            out.ok(&job, || super::api::job_text(&job));
            Ok(())
        }
        GrpcCmd::Decode {
            flow,
            side,
            body,
            content_type,
            path,
            response,
            encoding,
            api,
            type_name,
            raw,
            defaults,
        } => {
            let mut r = json!({
                "api": api,
                "type_name": type_name,
                "raw": raw,
                "emit_defaults": defaults,
                "path": path,
            });
            match (flow, body) {
                (Some(f), None) => {
                    r["flow"] = json!(f);
                    r["side"] = json!(side);
                }
                (None, Some(b)) => {
                    let bytes = super::ws::read_input(&b)?;
                    r["body"] = json!(b64(&bytes));
                    r["content_type"] = json!(content_type);
                    r["request"] = json!(!response);
                    r["encoding"] = json!(encoding);
                }
                _ => return Err(Error::invalid("give --flow or --body")),
            }
            let v = reply(c.grpc_decode(req(r)).await)?;
            out.ok(&v, || decode_text(&v));
            Ok(())
        }
    }
}

async fn schema(cmd: SchemaCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        SchemaCmd::Add {
            files,
            base_url,
            import_path,
            descriptor_set,
            name,
            title,
            dry_run,
        } => {
            let bundle = if descriptor_set {
                let [file] = files.as_slice() else {
                    return Err(Error::invalid("give one descriptor set file"));
                };
                let bytes = super::ws::read_input(file)?;
                json!({ "grpc": { "descriptor_set": b64(&bytes), "title": title } })
            } else {
                let read = read_protos(&files, &import_path)?;
                let files: Vec<Value> = read
                    .into_iter()
                    .map(|(name, source)| json!({ "name": name, "source": source }))
                    .collect();
                json!({ "grpc": { "files": files, "title": title } })
            };
            let name = name.unwrap_or_else(|| {
                files[0]
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "grpc".into())
            });
            let reply = c
                .import_api(pb::ImportApiRequest {
                    data: bundle.to_string().into_bytes(),
                    name,
                    base_url: Some(base_url),
                    include_unsafe: false,
                    dry_run,
                    env: Vec::new(),
                    files: Vec::new(),
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&reply, || super::import::human_report(&reply));
            Ok(())
        }
        SchemaCmd::List => {
            let v = reply(c.grpc_schemas(req(json!({}))).await)?;
            out.ok(&v, || {
                let list = v["apis"].as_array().cloned().unwrap_or_default();
                if list.is_empty() {
                    return "No gRPC schemas yet (oxytalon grpc schema add FILE.proto --base-url URL)."
                        .into();
                }
                list.iter()
                    .map(|a| {
                        format!(
                            "{:>4}  {:<30} {} method(s), from {} ({})",
                            a["id"],
                            a["title"].as_str().unwrap_or(""),
                            a["methods"],
                            a["source"].as_str().unwrap_or("?"),
                            a["files"]
                                .as_array()
                                .map(|f| f
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .collect::<Vec<_>>()
                                    .join(", "))
                                .unwrap_or_default()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
            Ok(())
        }
        SchemaCmd::Show { id, message } => {
            let v = reply(
                c.grpc_schemas(req(json!({ "api": id, "message": message })))
                    .await,
            )?;
            out.ok(&v, || {
                if v.get("example").is_some() {
                    return serde_json::to_string_pretty(&v["example"]).unwrap_or_default();
                }
                let mut lines = Vec::new();
                for s in v["services"].as_array().into_iter().flatten() {
                    lines.push(format!(
                        "service {} ({})",
                        s["name"].as_str().unwrap_or(""),
                        s["file"].as_str().unwrap_or("")
                    ));
                    for m in s["methods"].as_array().into_iter().flatten() {
                        let stream = |b: &Value| if b == true { "stream " } else { "" };
                        lines.push(format!(
                            "  {}({}{}) returns ({}{}){}",
                            m["name"].as_str().unwrap_or(""),
                            stream(&m["client_streaming"]),
                            m["input"].as_str().unwrap_or(""),
                            stream(&m["server_streaming"]),
                            m["output"].as_str().unwrap_or(""),
                            if m["safe"] == true {
                                "  [no side effects]"
                            } else {
                                ""
                            }
                        ));
                    }
                }
                let n = v["messages"].as_array().map_or(0, Vec::len);
                lines.push(format!(
                    "{n} message type(s); --message NAME shows an example"
                ));
                lines.join("\n")
            });
            Ok(())
        }
    }
}

/// Reads `files` and every file they import (found below an import path),
/// named relative to the import path that holds them.
fn read_protos(
    files: &[PathBuf],
    import_paths: &[PathBuf],
) -> Result<Vec<(String, String)>, Error> {
    let mut roots: Vec<PathBuf> = import_paths.to_vec();
    if roots.is_empty() {
        for f in files {
            let dir = f.parent().map(Path::to_path_buf).unwrap_or_default();
            let dir = if dir.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                dir
            };
            if !roots.contains(&dir) {
                roots.push(dir);
            }
        }
    }
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut order = Vec::new();
    let mut queue: Vec<String> = Vec::new();
    for f in files {
        let name = name_below(f, &roots);
        let source = std::fs::read_to_string(f)
            .map_err(|e| Error::invalid(format!("{}: {e}", f.display())))?;
        queue.extend(imports_of(&source));
        if out.insert(name.clone(), source).is_none() {
            order.push(name);
        }
    }
    while let Some(imp) = queue.pop() {
        if out.contains_key(&imp) || imp.starts_with("google/protobuf/") {
            continue;
        }
        if out.len() >= MAX_FILES {
            return Err(Error::invalid(format!(
                "more than {MAX_FILES} .proto files"
            )));
        }
        let Some(path) = roots.iter().map(|r| r.join(&imp)).find(|p| p.is_file()) else {
            return Err(Error::invalid(format!(
                "import {imp:?} not found below {} (add --import-path)",
                roots
                    .iter()
                    .map(|r| r.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        };
        let source = std::fs::read_to_string(&path)
            .map_err(|e| Error::invalid(format!("{}: {e}", path.display())))?;
        queue.extend(imports_of(&source));
        out.insert(imp.clone(), source);
        order.push(imp);
    }
    Ok(order
        .into_iter()
        .filter_map(|n| out.remove(&n).map(|s| (n, s)))
        .collect())
}

/// A file's name as an import would spell it: relative to the first import
/// path holding it, with `/` separators.
fn name_below(f: &Path, roots: &[PathBuf]) -> String {
    let abs = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let fa = abs(f);
    for r in roots {
        if let Ok(rel) = fa.strip_prefix(abs(r)) {
            return rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
        }
    }
    f.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The files a `.proto` source imports (`import "a/b.proto";`, also
/// `public` and `weak`).
fn imports_of(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in source.lines() {
        let l = line.trim_start();
        let Some(rest) = l.strip_prefix("import") else {
            continue;
        };
        if !rest.starts_with([' ', '\t', '"']) {
            continue;
        }
        let rest = rest.trim_start();
        let rest = rest
            .strip_prefix("public")
            .or_else(|| rest.strip_prefix("weak"))
            .unwrap_or(rest)
            .trim_start();
        let q = if rest.starts_with('"') { '"' } else { '\'' };
        if let Some(r) = rest.strip_prefix(q)
            && let Some((name, _)) = r.split_once(q)
        {
            out.push(name.to_string());
        }
    }
    out
}

pub(crate) fn b64(bytes: &[u8]) -> String {
    String::from_utf8(oxytalon_codec::text::base64_encode(bytes, false)).unwrap_or_default()
}

fn req(v: Value) -> pb::ApiJsonRequest {
    pb::ApiJsonRequest {
        json: v.to_string(),
    }
}

fn reply(
    r: Result<tonic::Response<pb::OrganizerJsonReply>, tonic::Status>,
) -> Result<Value, Error> {
    serde_json::from_str(&r.map_err(st)?.into_inner().json)
        .map_err(|e| Error::internal(format!("bad reply: {e}")))
}

/// One decoded body (request or response) as text.
fn body_text(label: &str, d: &Value, lines: &mut Vec<String>) {
    if d.is_null() {
        return;
    }
    if let Some(e) = d["error"].as_str() {
        lines.push(format!("{label}: {e}"));
        return;
    }
    let ty = d["type_name"].as_str().unwrap_or("raw");
    let n = d["messages"].as_array().map_or(0, Vec::len);
    lines.push(format!(
        "{label}: {} {}, {n} message(s) of {ty}",
        d["wire"].as_str().unwrap_or(""),
        d["codec"].as_str().unwrap_or("")
    ));
    for m in d["messages"].as_array().into_iter().flatten() {
        let head = format!(
            "  #{} at byte {}, {} bytes{}",
            m["index"],
            m["offset"],
            m["size"],
            if m["compressed"] == true {
                " (compressed)"
            } else {
                ""
            }
        );
        lines.push(head);
        if let Some(e) = m["error"].as_str() {
            lines.push(format!("    {e}"));
        }
        if !m["json"].is_null() {
            let pretty = serde_json::to_string_pretty(&m["json"]).unwrap_or_default();
            lines.extend(pretty.lines().map(|l| format!("    {l}")));
        } else if let Some(t) = m["raw_text"].as_str() {
            lines.extend(t.lines().map(|l| format!("    {l}")));
        }
    }
    if let Some(s) = d.get("status").filter(|s| !s.is_null()) {
        lines.push(format!(
            "  status {} {}{}",
            s["code"],
            s["name"].as_str().unwrap_or(""),
            s["message"]
                .as_str()
                .filter(|m| !m.is_empty())
                .map(|m| format!(": {m}"))
                .unwrap_or_default()
        ));
    }
    for n in d["notes"].as_array().into_iter().flatten() {
        if let Some(n) = n.as_str() {
            lines.push(format!("  note: {n}"));
        }
    }
}

fn decode_text(v: &Value) -> String {
    let mut lines = Vec::new();
    if let Some(f) = v["flow"].as_i64() {
        lines.push(format!(
            "Flow {f} {}{}",
            v["path"].as_str().unwrap_or(""),
            v["api"]
                .as_i64()
                .map(|a| format!(" (schemas of API {a})"))
                .unwrap_or_else(|| " (no schema)".into())
        ));
        body_text("request", &v["request"], &mut lines);
        body_text("response", &v["response"], &mut lines);
    } else {
        body_text("body", v, &mut lines);
    }
    lines.join("\n")
}
