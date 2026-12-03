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
    let out = Output {
        json: cli.json || !std::io::stdout().is_terminal(),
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
    ) {
        return Err(Error::invalid(
            "--oneshot works with commands that query or change the project, not with init, daemon, stop or events",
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
                .subscribe(pb::SubscribeRequest {})
                .await
                .map_err(st)?
                .into_inner();
            while let Some(event) = stream.next().await {
                let event = event.map_err(st)?;
                // Streams are always JSON lines so they can be piped.
                println!("{}", serde_json::to_string(&event).unwrap_or_default());
            }
        }
    }
    Ok(ExitCode::SUCCESS)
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
