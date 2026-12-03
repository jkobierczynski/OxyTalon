//! `oxytalon`: the daemon and its command-line client, in one binary.
//!
//! Every command is non-interactive. When stdout is not a terminal (or with
//! `--json`), output is one JSON envelope: `{"ok":true,"data":...}` or
//! `{"ok":false,"error":{"code":...,"message":...}}`. Exit codes: 0 success,
//! 1 error, 2 invalid arguments, 3 not found, 4 out of scope.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_model::{Error, ErrorCode, HostPattern, Rule, Scope};
use serde::Serialize;
use tokio_stream::StreamExt;

mod target;

#[derive(Parser)]
#[command(
    name = "oxytalon",
    version,
    about = "Web security testing platform: daemon and command-line client"
)]
struct Cli {
    /// Project directory.
    #[arg(
        long,
        short = 'p',
        global = true,
        env = "OXYTALON_PROJECT",
        default_value = "."
    )]
    project: PathBuf,
    /// Print the JSON envelope even on a terminal.
    #[arg(long, global = true)]
    json: bool,
    /// Do not start a daemon if none is running.
    #[arg(long, global = true)]
    no_start: bool,
    /// Run the engine inside this process for this one command, then exit
    /// (CI and containers). Fails if a daemon holds the project.
    #[arg(long, global = true, conflicts_with = "no_start")]
    oneshot: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a project directory.
    Init,
    /// Run the daemon in the foreground.
    Daemon,
    /// Show daemon, project and scope state.
    Status,
    /// Stop the project's daemon.
    Stop,
    /// Engagements: each one locks an outer scope that cannot be widened.
    #[command(subcommand)]
    Engagement(EngagementCmd),
    /// Inspect and narrow scope.
    #[command(subcommand)]
    Scope(ScopeCmd),
    /// Read and verify the audit log.
    Audit {
        #[arg(long, default_value_t = 50)]
        limit: u32,
        /// Recompute the hash chain.
        #[arg(long)]
        verify: bool,
    },
    /// Live events.
    #[command(subcommand)]
    Events(EventsCmd),
    /// The intercepting proxy (HTTP proxy, CONNECT and SOCKS5 on one port).
    #[command(subcommand)]
    Proxy(ProxyCmd),
    /// The project certificate authority used for TLS interception.
    #[command(subcommand)]
    Ca(CaCmd),
    /// Captured flows: query, show and tail.
    #[command(subcommand)]
    Flows(FlowsCmd),
    /// Replay sessions: resend a request exactly as written, edit it, send again.
    #[command(subcommand)]
    Replay(ReplayCmd),
    /// Compare the responses (or requests) of two flows, line by line.
    Diff {
        a: i64,
        b: i64,
        /// Compare the requests instead of the responses.
        #[arg(long)]
        request: bool,
    },
}

#[derive(Subcommand)]
enum ReplayCmd {
    /// Create a session from a flow (`--from-flow ID`), or from raw request
    /// bytes and a target (`--target https://host[:port] --raw FILE|-`).
    New {
        #[arg(long, conflicts_with_all = ["target", "raw"], required_unless_present = "target")]
        from_flow: Option<i64>,
        /// `http://host[:port]` or `https://host[:port]`.
        #[arg(long, requires = "raw")]
        target: Option<String>,
        /// The raw request, from a file or `-` for stdin. HTTP/1.x is sent
        /// byte for byte; HTTP/2 is written as `:method: GET` lines.
        #[arg(long, requires = "target")]
        raw: Option<PathBuf>,
        /// Defaults to `flow-ID` or `replay`, made unique.
        #[arg(long)]
        name: Option<String>,
        /// TLS server name to send instead of the host.
        #[arg(long, requires = "target")]
        sni: Option<String>,
        /// `1.1` (default) or `2`.
        #[arg(long, requires = "target")]
        http_version: Option<String>,
    },
    /// List sessions.
    List,
    /// Show a session's target, request and send history.
    Show {
        session: String,
        /// Write exactly the request bytes to stdout (to edit and load with `edit --raw`).
        #[arg(long)]
        raw: bool,
    },
    /// Change a session's request, name or target.
    Edit {
        session: String,
        /// New raw request, from a file or `-` for stdin.
        #[arg(long)]
        raw: Option<PathBuf>,
        /// Rename the session.
        #[arg(long)]
        name: Option<String>,
        /// New `scheme://host[:port]`.
        #[arg(long)]
        target: Option<String>,
        /// TLS server name override; an empty value clears it.
        #[arg(long)]
        sni: Option<String>,
        /// `1.1` or `2`.
        #[arg(long)]
        http_version: Option<String>,
    },
    /// Delete a session and its send history (the sent flows stay).
    Rm { session: String },
    /// Send the session's request and print the response.
    Send {
        session: String,
        /// Rewrite the value of each Content-Length header to the body length.
        #[arg(long)]
        update_content_length: bool,
        /// Seconds to wait for the whole exchange.
        #[arg(long, default_value_t = 30.0)]
        timeout: f64,
        /// Write exactly the response bytes to stdout.
        #[arg(long)]
        raw: bool,
    },
}

#[derive(Subcommand)]
enum FlowsCmd {
    /// List flows matching a query, newest first. Quote the expression:
    /// `oxytalon flows query 'host:*.acme.test AND status>=500'`.
    Query {
        /// Query expression; several arguments are joined with spaces (AND).
        expr: Vec<String>,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        /// Continue after this flow id (the previous page's `next_after_id`).
        #[arg(long)]
        after: Option<i64>,
        /// Oldest first.
        #[arg(long)]
        oldest_first: bool,
    },
    /// Show one flow. Heads and bodies are cut at --max-bytes.
    Show {
        id: i64,
        /// Write exactly the captured bytes of one message (head and body) to
        /// stdout, uncut, for piping into other tools.
        #[arg(long, value_enum)]
        raw: Option<RawPart>,
        /// Cap per head and body in the normal view (at most 524288).
        #[arg(long, default_value_t = 65536, conflicts_with = "raw")]
        max_bytes: u32,
    },
    /// Print FlowRecorded events, one JSON object per line, for flows
    /// matching the query (all flows if none is given).
    Tail {
        /// Query expression; several arguments are joined with spaces (AND).
        expr: Vec<String>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum RawPart {
    Request,
    Response,
}

#[derive(Subcommand)]
enum EngagementCmd {
    /// Open a new engagement. Its scope is locked from then on.
    New {
        #[arg(long)]
        name: String,
        #[command(flatten)]
        scope: ScopeArgs,
    },
}

#[derive(Subcommand)]
enum ScopeCmd {
    /// Show all scope layers.
    Show,
    /// Resolve a target and show the scope decision per address, without connecting.
    /// TARGET is a host, host:port or URL.
    Check {
        target: String,
        #[arg(long)]
        port: Option<u16>,
    },
    /// Set the working scope (narrows the engagement scope).
    SetWorking {
        #[command(flatten)]
        scope: ScopeArgs,
    },
    /// Remove the working scope.
    ClearWorking,
}

#[derive(Subcommand)]
enum ProxyCmd {
    /// Start the proxy in the daemon.
    Start {
        /// Address to listen on.
        #[arg(long, default_value = oxytalon_core::proxy::DEFAULT_LISTEN)]
        listen: String,
        /// Allow listening on a non-loopback address. Anyone who can reach it can
        /// send traffic, within scope, through this project.
        #[arg(long)]
        allow_remote: bool,
    },
    /// Stop the proxy.
    Stop,
    /// Show whether the proxy is running and where.
    Status,
}

#[derive(Subcommand)]
enum CaCmd {
    /// Print the CA certificate (PEM), or write it to a file.
    Export {
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum EventsCmd {
    /// Print events as they happen, one JSON object per line.
    Tail,
}

#[derive(Args)]
struct ScopeArgs {
    /// Scope as JSON (`{"allow":[...],"deny":[...]}`) from a file, or `-` for stdin.
    #[arg(long, conflicts_with_all = ["allow", "deny"])]
    scope_file: Option<PathBuf>,
    /// Allow a host pattern (`example.com`, `*.example.com`). Repeatable.
    #[arg(long)]
    allow: Vec<HostPattern>,
    /// Deny a host pattern. Repeatable.
    #[arg(long)]
    deny: Vec<HostPattern>,
}

impl ScopeArgs {
    fn load(self) -> Result<Scope, Error> {
        let scope = match self.scope_file {
            Some(path) => {
                let text = if path.as_os_str() == "-" {
                    std::io::read_to_string(std::io::stdin())
                        .map_err(|e| Error::invalid(e.to_string()))?
                } else {
                    std::fs::read_to_string(&path)
                        .map_err(|e| Error::invalid(format!("{}: {e}", path.display())))?
                };
                serde_json::from_str(&text)
                    .map_err(|e| Error::invalid(format!("scope JSON: {e}")))?
            }
            None => {
                let host = |h: HostPattern| Rule {
                    host: Some(h),
                    ..Default::default()
                };
                Scope {
                    allow: self.allow.into_iter().map(host).collect(),
                    deny: self.deny.into_iter().map(host).collect(),
                }
            }
        };
        if scope.allow.is_empty() {
            return Err(Error::invalid(
                "scope needs at least one allow rule (--allow or --scope-file)",
            ));
        }
        scope.validate()?;
        Ok(scope)
    }
}

struct Output {
    json: bool,
}

impl Output {
    fn ok<T: Serialize>(&self, data: &T, human: impl FnOnce() -> String) {
        if self.json {
            println!("{}", serde_json::json!({ "ok": true, "data": data }));
        } else {
            let text = human();
            if !text.is_empty() {
                println!("{text}");
            }
        }
    }

    fn err(&self, e: &Error) {
        if self.json {
            println!(
                "{}",
                serde_json::json!({ "ok": false, "error": { "code": e.code, "message": e.message } })
            );
        } else {
            eprintln!("error: {}", e.message);
        }
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            use clap::error::ErrorKind;
            let json = !std::io::stdout().is_terminal() || std::env::args().any(|a| a == "--json");
            if json && !matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                let msg = e.render().to_string();
                let msg = msg
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim_start_matches("error: ");
                Output { json }.err(&Error::invalid(msg));
                return ExitCode::from(ErrorCode::InvalidArgument.exit_code() as u8);
            }
            e.exit();
        }
    };
    // --raw owns stdout: errors go to stderr only, never into the byte stream.
    let raw = matches!(
        cli.command,
        Command::Flows(FlowsCmd::Show { raw: Some(_), .. })
            | Command::Replay(ReplayCmd::Show { raw: true, .. })
            | Command::Replay(ReplayCmd::Send { raw: true, .. })
    );
    let out = Output {
        json: (cli.json || !std::io::stdout().is_terminal()) && !raw,
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("OXYTALON_LOG")
                .unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .init();
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            out.err(&Error::internal(e.to_string()));
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli, &out)) {
        Ok(code) => code,
        Err(e) => {
            out.err(&e);
            ExitCode::from(e.code.exit_code() as u8)
        }
    }
}

fn st(s: tonic::Status) -> Error {
    oxytalon_api::from_status(&s)
}

fn system_scope() -> oxytalon_core::SystemScopeSource {
    oxytalon_core::SystemScopeSource::File(PathBuf::from(oxytalon_core::SYSTEM_SCOPE_PATH))
}

async fn run(cli: Cli, out: &Output) -> Result<ExitCode, Error> {
    if !cli.oneshot {
        return dispatch(cli, out, None).await;
    }
    if matches!(
        cli.command,
        Command::Init
            | Command::Daemon
            | Command::Stop
            | Command::Events(_)
            | Command::Proxy(ProxyCmd::Start { .. })
            | Command::Flows(FlowsCmd::Tail { .. })
    ) {
        return Err(Error::invalid(
            "--oneshot works with commands that query or change the project, not with init, daemon, stop, events or flows tail",
        ));
    }
    let oneshot = oxytalon_api::in_process(&cli.project, system_scope()).await?;
    let result = dispatch(cli, out, Some(oneshot.client.clone())).await;
    oneshot.finish().await;
    result
}

/// Run one command. `oneshot` is an in-process client; otherwise the daemon is used.
async fn dispatch(cli: Cli, out: &Output, oneshot: Option<Client>) -> Result<ExitCode, Error> {
    let project = cli.project.clone();
    let start = !cli.no_start;
    let client = async || match oneshot {
        Some(c) => Ok(c),
        None => client(&project, start).await,
    };
    match cli.command {
        Command::Init => {
            let store = oxytalon_core::create_project(&project)?;
            out.ok(&serde_json::json!({ "project": store }), || {
                format!("created project in {}", store.display())
            });
        }
        Command::Daemon => {
            oxytalon_api::serve(&project, system_scope()).await?;
        }
        Command::Status => {
            let s = client()
                .await?
                .status(pb::StatusRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&s, || human_status(&s));
        }
        Command::Stop => match oxytalon_api::connect(&project).await {
            Ok(mut c) => {
                c.shutdown(pb::ShutdownRequest {}).await.map_err(st)?;
                out.ok(&serde_json::json!({ "stopped": true }), || {
                    "daemon stopped".into()
                });
            }
            Err(_) => out.ok(&serde_json::json!({ "stopped": false }), || {
                "no daemon was running".into()
            }),
        },
        Command::Engagement(EngagementCmd::New { name, scope }) => {
            let scope = oxytalon_api::convert::scope_to_pb(&scope.load()?);
            let mut c = client().await?;
            let r = c
                .new_engagement(pb::NewEngagementRequest {
                    name,
                    scope: Some(scope),
                })
                .await
                .map_err(st)?;
            let e = r.into_inner().engagement.unwrap_or_default();
            out.ok(&e, || {
                format!(
                    "engagement {} \"{}\" opened; its scope is now locked",
                    e.id, e.name
                )
            });
        }
        Command::Scope(ScopeCmd::Show) => {
            let s = client()
                .await?
                .status(pb::StatusRequest {})
                .await
                .map_err(st)?
                .into_inner();
            let scope = s.scope.unwrap_or_default();
            out.ok(&scope, || human_scopes(&scope));
        }
        Command::Scope(ScopeCmd::Check { target, port }) => {
            let t = target::parse(&target, port)?;
            let mut c = client().await?;
            let r = c
                .check_scope(pb::CheckScopeRequest {
                    host: t.host.clone(),
                    port: t.port.into(),
                    path: t.path.clone(),
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let mut s = format!("{}:{}{}", t.host, t.port, t.path.as_deref().unwrap_or(""));
                for a in &r.addresses {
                    if a.allowed {
                        s += &format!("\n  allow  {}", a.ip);
                    } else {
                        s += &format!("\n  deny   {}  [{} scope] {}", a.ip, a.layer, a.reason);
                    }
                }
                s
            });
            if !r.allowed {
                return Ok(ExitCode::from(ErrorCode::OutOfScope.exit_code() as u8));
            }
        }
        Command::Scope(ScopeCmd::SetWorking { scope }) => {
            let scope = oxytalon_api::convert::scope_to_pb(&scope.load()?);
            let mut c = client().await?;
            c.set_working_scope(pb::SetWorkingScopeRequest { scope: Some(scope) })
                .await
                .map_err(st)?;
            out.ok(&serde_json::json!({}), || "working scope set".into());
        }
        Command::Scope(ScopeCmd::ClearWorking) => {
            let mut c = client().await?;
            c.set_working_scope(pb::SetWorkingScopeRequest { scope: None })
                .await
                .map_err(st)?;
            out.ok(&serde_json::json!({}), || "working scope cleared".into());
        }
        Command::Audit { limit, verify } => {
            let mut c = client().await?;
            let r = c
                .audit(pb::AuditRequest { limit, verify })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let mut s: Vec<String> = r
                    .entries
                    .iter()
                    .map(|e| {
                        format!(
                            "{:>5}  {}  {:<16} {:<20} {}",
                            e.id, e.ts_ms, e.actor, e.action, e.args_json
                        )
                    })
                    .collect();
                if let Some(n) = r.verified {
                    s.push(format!("hash chain verified: {n} entries"));
                }
                s.join("\n")
            });
        }
        Command::Proxy(ProxyCmd::Start {
            listen,
            allow_remote,
        }) => {
            let r = client()
                .await?
                .start_proxy(pb::StartProxyRequest {
                    listen,
                    allow_remote,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                format!(
                    "proxy listening on {} (HTTP proxy, CONNECT and SOCKS5)\ntrust the CA from `oxytalon ca export` in the client",
                    r.listen
                )
            });
        }
        Command::Proxy(ProxyCmd::Stop) => {
            let r = client()
                .await?
                .stop_proxy(pb::StopProxyRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || "proxy stopped".into());
        }
        Command::Proxy(ProxyCmd::Status) => {
            let r = client()
                .await?
                .proxy_status(pb::ProxyStatusRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                if r.running {
                    format!("proxy listening on {}", r.listen)
                } else {
                    "proxy not running".into()
                }
            });
        }
        Command::Ca(CaCmd::Export { out: file }) => {
            let r = client()
                .await?
                .ca_certificate(pb::CaCertificateRequest {})
                .await
                .map_err(st)?
                .into_inner();
            match file {
                Some(path) => {
                    std::fs::write(&path, &r.pem)
                        .map_err(|e| Error::internal(format!("{}: {e}", path.display())))?;
                    out.ok(&serde_json::json!({ "written": path }), || {
                        format!("CA certificate written to {}", path.display())
                    });
                }
                // The PEM itself, so it can be piped, even when stdout is not a terminal.
                None => print!("{}", r.pem),
            }
        }
        Command::Events(EventsCmd::Tail) => {
            let mut c = client().await?;
            let mut stream = c
                .subscribe(pb::SubscribeRequest { flow_query: None })
                .await
                .map_err(st)?
                .into_inner();
            while let Some(event) = stream.next().await {
                let event = event.map_err(st)?;
                // Streams are always JSON lines so they can be piped.
                println!("{}", serde_json::to_string(&event).unwrap_or_default());
            }
        }
        Command::Flows(FlowsCmd::Query {
            expr,
            limit,
            after,
            oldest_first,
        }) => {
            let mut c = client().await?;
            let r = c
                .query_flows(pb::QueryFlowsRequest {
                    query: expr.join(" "),
                    limit,
                    after_id: after,
                    oldest_first,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_flows(&r));
        }
        Command::Flows(FlowsCmd::Show {
            id,
            raw: Some(part),
            ..
        }) => {
            let mut c = client().await?;
            write_raw(&mut c, id, part).await?;
        }
        Command::Flows(FlowsCmd::Show {
            id,
            raw: None,
            max_bytes,
        }) => {
            let mut c = client().await?;
            let f = c
                .get_flow(pb::GetFlowRequest {
                    id,
                    max_bytes,
                    offset: 0,
                })
                .await
                .map_err(st)?
                .into_inner()
                .flow
                .unwrap_or_default();
            out.ok(&f, || human_flow(&f));
        }
        Command::Flows(FlowsCmd::Tail { expr }) => {
            let query = expr.join(" ");
            let mut c = client().await?;
            let mut stream = c
                .subscribe(pb::SubscribeRequest {
                    flow_query: Some(query),
                })
                .await
                .map_err(st)?
                .into_inner();
            while let Some(event) = stream.next().await {
                let event = event.map_err(st)?;
                match &event.kind {
                    Some(pb::event::Kind::FlowRecorded(_)) => {
                        println!("{}", serde_json::to_string(&event).unwrap_or_default());
                    }
                    Some(pb::event::Kind::Lagged(l)) => {
                        eprintln!("warning: missed {} events (reader too slow)", l.missed);
                    }
                    Some(pb::event::Kind::ShuttingDown(_)) => break,
                    _ => {}
                }
            }
        }
        Command::Replay(cmd) => replay(cmd, &mut client().await?, out).await?,
        Command::Diff { a, b, request } => {
            let r = client()
                .await?
                .diff_flows(pb::DiffFlowsRequest { a, b, request })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_diff(&r));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Read a raw request from a file, or stdin for `-`, exactly as stored.
fn read_raw(path: &Path) -> Result<Vec<u8>, Error> {
    use std::io::Read;
    if path.as_os_str() == "-" {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| Error::invalid(format!("stdin: {e}")))?;
        Ok(buf)
    } else {
        std::fs::read(path).map_err(|e| Error::invalid(format!("{}: {e}", path.display())))
    }
}

async fn replay(cmd: ReplayCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    use pb::create_replay_session_request::Source;
    match cmd {
        ReplayCmd::New {
            from_flow,
            target,
            raw,
            name,
            sni,
            http_version,
        } => {
            let source = match (from_flow, target, raw) {
                (Some(id), _, _) => Source::FlowId(id),
                (None, Some(url), Some(path)) => Source::Raw(pb::RawReplaySource {
                    url,
                    request: read_raw(&path)?,
                    sni,
                    http_version,
                }),
                _ => {
                    return Err(Error::invalid(
                        "give --from-flow ID, or --target URL and --raw FILE",
                    ));
                }
            };
            let s = c
                .create_replay_session(pb::CreateReplaySessionRequest {
                    name: name.unwrap_or_default(),
                    source: Some(source),
                })
                .await
                .map_err(st)?
                .into_inner()
                .session
                .unwrap_or_default();
            out.ok(&s, || {
                format!(
                    "created replay session {} ({})\n{}",
                    s.name,
                    s.id,
                    human_target(&s)
                )
            });
        }
        ReplayCmd::List => {
            let r = c
                .list_replay_sessions(pb::ListReplaySessionsRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                if r.sessions.is_empty() {
                    return "no replay sessions".into();
                }
                let mut lines = vec![format!(
                    "{:>5}  {:<24} {:<40} {:<8} {:>5} {:>8}",
                    "ID", "NAME", "TARGET", "VERSION", "SENDS", "BYTES"
                )];
                for s in &r.sessions {
                    let t = s.target.clone().unwrap_or_default();
                    lines.push(format!(
                        "{:>5}  {:<24} {:<40} {:<8} {:>5} {:>8}",
                        s.id,
                        clip(&s.name, 24),
                        clip(&target_url(&t), 40),
                        t.http_version,
                        s.send_count,
                        s.request_len
                    ));
                }
                lines.join("\n")
            });
        }
        ReplayCmd::Show { session, raw } => {
            let r = c
                .get_replay_session(pb::GetReplaySessionRequest { session })
                .await
                .map_err(st)?
                .into_inner();
            let s = r.session.clone().unwrap_or_default();
            if raw {
                use std::io::Write;
                let mut stdout = std::io::stdout().lock();
                stdout
                    .write_all(&s.request)
                    .and_then(|()| stdout.flush())
                    .map_err(|e| Error::internal(format!("stdout: {e}")))?;
                return Ok(());
            }
            out.ok(&r, || {
                let mut text = format!(
                    "replay session {} ({})\n{}\n--- request ---\n{}",
                    s.name,
                    s.id,
                    human_target(&s),
                    String::from_utf8_lossy(&s.request)
                );
                text += "\n--- sends ---";
                if r.sends.is_empty() {
                    text += "\nnone";
                }
                for send in &r.sends {
                    text += &format!(
                        "\nflow {:>6}  {}  {:<6} {}{}",
                        send.flow_id,
                        send.sent_ms,
                        send.status.map_or("-".into(), |v| v.to_string()),
                        send.duration_ms.map_or("-".into(), |v| format!("{v} ms")),
                        send.error
                            .as_deref()
                            .map(|e| format!("  error: {e}"))
                            .unwrap_or_default()
                    );
                }
                text
            });
        }
        ReplayCmd::Edit {
            session,
            raw,
            name,
            target,
            sni,
            http_version,
        } => {
            let request = raw.as_deref().map(read_raw).transpose()?;
            let s = c
                .update_replay_session(pb::UpdateReplaySessionRequest {
                    session,
                    name,
                    request,
                    url: target,
                    sni,
                    http_version,
                })
                .await
                .map_err(st)?
                .into_inner()
                .session
                .unwrap_or_default();
            out.ok(&s, || {
                format!(
                    "updated replay session {} ({})\n{}",
                    s.name,
                    s.id,
                    human_target(&s)
                )
            });
        }
        ReplayCmd::Rm { session } => {
            let s = c
                .delete_replay_session(pb::DeleteReplaySessionRequest { session })
                .await
                .map_err(st)?
                .into_inner()
                .session
                .unwrap_or_default();
            out.ok(&s, || {
                format!("deleted replay session {} ({})", s.name, s.id)
            });
        }
        ReplayCmd::Send {
            session,
            update_content_length,
            timeout,
            raw,
        } => {
            if !(timeout > 0.0 && timeout <= 600.0) {
                return Err(Error::invalid(
                    "--timeout must be more than 0 and at most 600 seconds",
                ));
            }
            let r = c
                .send_replay(pb::SendReplayRequest {
                    session,
                    update_content_length,
                    timeout_ms: ((timeout * 1000.0).ceil() as u32).max(1),
                    max_bytes: 0,
                })
                .await
                .map_err(st)?
                .into_inner();
            let flow = r.flow.clone().unwrap_or_default();
            if let Some(e) = &flow.error {
                return Err(Error::internal(format!(
                    "{e} (recorded as flow {})",
                    flow.id
                )));
            }
            if raw {
                return write_raw(c, flow.id, RawPart::Response).await;
            }
            out.ok(&r, || {
                let mut text = format!(
                    "flow {}  status {}  {}",
                    flow.id,
                    flow.status.map_or("-".into(), |v| v.to_string()),
                    flow.duration_ms.map_or("-".into(), |v| format!("{v} ms")),
                );
                if let Some(m) = &r.response {
                    text += "\n";
                    for p in [&m.head, &m.body].into_iter().flatten() {
                        text += &String::from_utf8_lossy(&p.data);
                        if p.truncated {
                            text += &format!(
                                "\n[... {} more bytes not shown; use --raw or `flows show {} --raw response`]",
                                p.total_len.saturating_sub(p.data.len() as u64),
                                flow.id
                            );
                        }
                    }
                }
                text
            });
        }
    }
    Ok(())
}

fn target_url(t: &pb::ReplayTarget) -> String {
    let host = if t.host.contains(':') {
        format!("[{}]", t.host)
    } else {
        t.host.clone()
    };
    format!("{}://{host}:{}", t.scheme, t.port)
}

fn human_target(s: &pb::ReplaySession) -> String {
    let t = s.target.clone().unwrap_or_default();
    let mut text = format!("target {}  {}", target_url(&t), t.http_version);
    if let Some(sni) = &t.sni {
        text += &format!("  sni {sni}");
    }
    if let Some(f) = s.source_flow_id {
        text += &format!("  from flow {f}");
    }
    text + &format!("  {} bytes  {} sends", s.request_len, s.send_count)
}

fn human_diff(d: &pb::DiffFlowsReply) -> String {
    fn text(out: &mut Vec<String>, what: &str, t: &pb::TextDiff) {
        if t.identical {
            out.push(format!("{what}: identical"));
            return;
        }
        out.push(format!("{what}: +{} -{}", t.added, t.removed));
        for h in &t.hunks {
            out.push(format!(
                "@@ -{},{} +{},{} @@",
                h.a_start, h.a_len, h.b_start, h.b_len
            ));
            for l in &h.lines {
                let sign = match l.op.as_str() {
                    "add" => '+',
                    "remove" => '-',
                    _ => ' ',
                };
                out.push(format!("{sign}{}", l.text));
            }
        }
        if t.truncated {
            out.push("[diff cut at 10000 lines]".into());
        }
    }
    let mut out = vec![
        format!("--- flow {} {}", d.a, d.side),
        format!("+++ flow {} {}", d.b, d.side),
    ];
    text(&mut out, "head", &d.head.clone().unwrap_or_default());
    let body = d.body.clone().unwrap_or_default();
    match &body.kind {
        Some(pb::body_diff::Kind::Text(t)) => {
            let what = if body.dechunked {
                "body (dechunked)"
            } else {
                "body"
            };
            text(&mut out, what, t);
        }
        Some(pb::body_diff::Kind::Binary(b)) if b.identical => {
            out.push(format!("body: identical ({} bytes, binary)", b.a_len));
        }
        Some(pb::body_diff::Kind::Binary(b)) => out.push(format!(
            "body: binary, differs: {} vs {} bytes, first {} and last {} bytes equal",
            b.a_len, b.b_len, b.common_prefix, b.common_suffix
        )),
        None => {}
    }
    out.join("\n")
}

/// Write one captured message to stdout exactly as stored, fetching it in
/// capped pieces so no single reply is unbounded.
async fn write_raw(c: &mut Client, id: i64, part: RawPart) -> Result<(), Error> {
    use std::io::Write;
    const CHUNK: u32 = 512 << 10;
    let mut stdout = std::io::stdout().lock();
    let io = |e: std::io::Error| Error::internal(format!("stdout: {e}"));
    let mut note = None;
    for body in [false, true] {
        let mut offset = 0u64;
        loop {
            let flow = c
                .get_flow(pb::GetFlowRequest {
                    id,
                    max_bytes: CHUNK,
                    offset,
                })
                .await
                .map_err(st)?
                .into_inner()
                .flow
                .unwrap_or_default();
            let msg = match part {
                RawPart::Request => flow.request,
                RawPart::Response => flow.response,
            }
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("flow {id} has no response")))?;
            if msg.body_capture_truncated {
                note = Some(
                    "note: the body was cut at the capture limit; these are the captured bytes",
                );
            }
            let p = if body { msg.body } else { msg.head }.unwrap_or_default();
            stdout.write_all(&p.data).map_err(io)?;
            offset += p.data.len() as u64;
            if !p.truncated || p.data.is_empty() {
                break;
            }
        }
    }
    stdout.flush().map_err(io)?;
    if let Some(n) = note {
        eprintln!("{n}");
    }
    Ok(())
}

/// Connect to the project's daemon, starting one in the background if needed.
async fn client(project: &Path, start: bool) -> Result<Client, Error> {
    match oxytalon_api::connect(project).await {
        Ok(c) => return Ok(c),
        Err(e) if !start => return Err(e),
        Err(_) => {}
    }
    if !project.join(oxytalon_core::PROJECT_MARKER).exists() {
        return Err(Error::new(
            ErrorCode::NotFound,
            format!(
                "{} is not an OxyTalon project (run `oxytalon init`, or pass --project)",
                project.display()
            ),
        ));
    }
    start_daemon(project)?;
    let mut last = None;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        match oxytalon_api::connect(project).await {
            Ok(c) => return Ok(c),
            Err(e) => last = Some(e),
        }
    }
    let log = project.join("run").join("daemon.log");
    Err(Error::internal(format!(
        "started a daemon but could not reach it ({}); see {}",
        last.map(|e| e.message).unwrap_or_default(),
        log.display()
    )))
}

#[cfg(unix)]
fn start_daemon(project: &Path) -> Result<(), Error> {
    use std::os::unix::process::CommandExt;
    let run_dir = project.join("run");
    std::fs::create_dir_all(&run_dir).map_err(|e| Error::internal(e.to_string()))?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(run_dir.join("daemon.log"))
        .map_err(|e| Error::internal(e.to_string()))?;
    let exe = std::env::current_exe().map_err(|e| Error::internal(e.to_string()))?;
    std::process::Command::new(exe)
        .arg("--project")
        .arg(project)
        .arg("daemon")
        .stdin(std::process::Stdio::null())
        .stdout(
            log.try_clone()
                .map_err(|e| Error::internal(e.to_string()))?,
        )
        .stderr(log)
        // Own process group, so the daemon outlives this terminal's Ctrl-C.
        .process_group(0)
        .spawn()
        .map_err(|e| Error::internal(format!("cannot start daemon: {e}")))?;
    tracing::debug!("started daemon");
    Ok(())
}

fn human_status(s: &pb::StatusReply) -> String {
    let proxy = match &s.proxy_listen {
        Some(l) => format!("listening on {l}"),
        None => "not running".into(),
    };
    let engagement = match &s.engagement {
        Some(e) => format!("{} \"{}\" (opened by {})", e.id, e.name, e.created_by),
        None => "none (no traffic is allowed until one is opened)".into(),
    };
    format!(
        "oxytalon {} daemon pid {}\nproject     {}\nengagement  {}\nproxy       {}\n{}",
        s.version,
        s.pid,
        s.project,
        engagement,
        proxy,
        human_scopes(&s.scope.clone().unwrap_or_default())
    )
}

fn human_scopes(s: &pb::Scopes) -> String {
    fn rules(scope: &Option<pb::Scope>) -> String {
        let Some(scope) = scope else {
            return "    (none)".into();
        };
        let rule = |kind: &str, r: &pb::Rule| {
            let mut parts = vec![];
            if let Some(h) = &r.host {
                parts.push(format!("host={h}"));
            }
            if let Some(c) = &r.cidr {
                parts.push(format!("cidr={c}"));
            }
            if !r.ports.is_empty() {
                parts.push(format!("ports={}", r.ports.join(",")));
            }
            if let Some(p) = &r.path {
                parts.push(format!("path={p}"));
            }
            format!("    {kind:<5} {}", parts.join(" "))
        };
        let lines: Vec<String> = scope
            .allow
            .iter()
            .map(|r| rule("allow", r))
            .chain(scope.deny.iter().map(|r| rule("deny", r)))
            .collect();
        lines.join("\n")
    }
    let system = match s.system_state.as_str() {
        "present" => rules(&s.system),
        "unreadable" => format!("    UNREADABLE: {} (all traffic refused)", s.system_error),
        _ => "    (no system file)".into(),
    };
    format!(
        "scope: system\n{system}\nscope: engagement\n{}\nscope: working\n{}",
        rules(&s.engagement),
        rules(&s.working)
    )
}

fn human_flows(r: &pb::QueryFlowsReply) -> String {
    if r.flows.is_empty() {
        return "no flows".into();
    }
    let mut lines = vec![format!(
        "{:>7}  {:<7} {:<6} {:<30} {:<40} {:>9}  {}",
        "ID", "METHOD", "STATUS", "HOST", "TARGET", "LENGTH", "TYPE"
    )];
    for f in &r.flows {
        let status = match (&f.status, &f.error) {
            (Some(s), _) => s.to_string(),
            (None, Some(_)) => "error".into(),
            (None, None) => "-".into(),
        };
        let host = match (f.scheme.as_str(), f.port) {
            ("http", 80) | ("https", 443) => f.host.clone(),
            _ => format!("{}:{}", f.host, f.port),
        };
        lines.push(format!(
            "{:>7}  {:<7} {:<6} {:<30} {:<40} {:>9}  {}",
            f.id,
            clip(&f.method, 7),
            status,
            clip(&host, 30),
            clip(&f.target, 40),
            f.response_body_len
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".into()),
            f.content_type.as_deref().unwrap_or("")
        ));
    }
    if let Some(next) = r.next_after_id {
        lines.push(format!("more: --after {next}"));
    }
    lines.join("\n")
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n - 1).collect();
        t.push('…');
        t
    }
}

fn human_flow(f: &pb::Flow) -> String {
    let mut s = format!(
        "flow {}  {} {}://{}:{}{}  {}\norigin {}  started {}  ip {}  ttfb {}  total {}",
        f.id,
        f.method,
        f.scheme,
        f.host,
        f.port,
        f.target,
        f.http_version,
        f.origin,
        f.started_ms,
        f.ip.as_deref().unwrap_or("-"),
        f.ttfb_ms.map_or("-".into(), |v| format!("{v} ms")),
        f.duration_ms.map_or("-".into(), |v| format!("{v} ms")),
    );
    if let Some(t) = &f.tls {
        s += &format!(
            "\ntls {} {} sni {} alpn {}",
            t.version.as_deref().unwrap_or("-"),
            t.cipher.as_deref().unwrap_or("-"),
            t.sni.as_deref().unwrap_or("-"),
            t.alpn.as_deref().unwrap_or("-"),
        );
    }
    if let Some(e) = &f.error {
        s += &format!("\nerror {e}");
    }
    let message = |title: &str, m: &pb::FlowMessage| {
        let mut out = format!("\n--- {title} ---\n");
        for p in [&m.head, &m.body].into_iter().flatten() {
            out += &String::from_utf8_lossy(&p.data);
            if p.truncated {
                out += &format!(
                    "\n[... {} more bytes not shown; use --max-bytes or --raw]\n",
                    p.total_len.saturating_sub(p.offset + p.data.len() as u64)
                );
            }
        }
        if m.body_capture_truncated {
            out += "\n[body was cut at the capture limit]\n";
        }
        out
    };
    if let Some(r) = &f.request {
        s += &message("request", r);
    }
    match &f.response {
        Some(r) => s += &message("response", r),
        None => s += "\n--- no response ---",
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_flow_views() {
        let r = pb::QueryFlowsReply {
            flows: vec![pb::FlowSummary {
                id: 7,
                scheme: "https".into(),
                host: "api.acme.test".into(),
                port: 8443,
                method: "GET".into(),
                target: format!("/{}", "x".repeat(60)),
                status: Some(500),
                response_body_len: Some(12),
                content_type: Some("application/json".into()),
                ..Default::default()
            }],
            next_after_id: Some(7),
        };
        let table = human_flows(&r);
        println!("{table}");
        assert!(table.contains("api.acme.test:8443"));
        assert!(table.contains("…"));
        assert!(table.ends_with("more: --after 7"));

        let part = |data: &[u8], total: u64| pb::Part {
            data: data.to_vec(),
            offset: 0,
            total_len: total,
            truncated: (data.len() as u64) < total,
        };
        let f = pb::Flow {
            id: 7,
            method: "GET".into(),
            scheme: "https".into(),
            host: "a.test".into(),
            port: 443,
            target: "/".into(),
            request: Some(pb::FlowMessage {
                head: Some(part(b"GET / HTTP/1.1\r\n\r\n", 18)),
                body: Some(part(b"abc", 10)),
                ..Default::default()
            }),
            ..Default::default()
        };
        let text = human_flow(&f);
        println!("{text}");
        assert!(text.contains("[... 7 more bytes not shown"));
        assert!(text.contains("--- no response ---"));
    }
}
