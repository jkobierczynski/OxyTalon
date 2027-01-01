//! `oxytalon`: the daemon and its command-line client, in one binary.
//!
//! Every command is non-interactive. When stdout is not a terminal (or with
//! `--json`), output is one JSON envelope: `{"ok":true,"data":...}` or
//! `{"ok":false,"error":{"code":...,"message":...}}`. Exit codes: 0 success,
//! 1 error, 2 invalid arguments, 3 not found, 4 out of scope, 5 held for
//! approval.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_browser::isolate;
use oxytalon_model::text::{for_terminal, visible_line};
use oxytalon_model::{Error, ErrorCode, HostPattern, Rule, Scope};
use serde::Serialize;
use tokio_stream::StreamExt;

use oxytalon_model::target;

mod access;
mod accounts;
mod active;
mod agent_run;
mod api;
mod auth;
mod backup;
mod collab_everywhere;
mod compare;
mod connection;
mod console;
#[cfg(test)]
mod contract;
mod crawl;
mod defaults;
mod discover;
mod dom;
mod encrypt;
mod ext;
mod fuzz;
mod grep;
mod grpc;
mod hidden;
mod highlight;
mod import;
mod intercept_rules;
mod js;
mod listeners;
mod lock;
mod log_table;
mod logger;
mod logging;
mod manual_finding;
mod mine;
mod modules;
mod network;
mod notes;
mod oast;
mod organizer;
mod panes;
mod payloads;
mod pipe;
mod playbook;
mod pools;
mod proof;
mod pwnfox;
mod reflections;
mod response_mods;
mod retest;
mod search;
mod secrets;
mod sequencer;
mod server_log;
mod session;
mod smuggle;
mod source;
mod suppress;
mod templates;
mod together;
mod transform;
mod upload;
mod vuln;
mod vuln_feed;
mod wordlists;
mod workflow;
mod ws;

use hidden::Credentials;

#[derive(Parser)]
#[command(
    name = "oxytalon",
    version = env!("OXYTALON_VERSION"),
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
    /// A project on another machine, reached over ssh:
    /// `ssh://[user@]host[:port]/absolute/project/path`. ssh runs without
    /// prompts (keys from an agent or ~/.ssh/config; the host key must be
    /// known). Not with --project (on the command line, either one beats
    /// the other's environment variable).
    #[arg(
        long,
        global = true,
        env = "OXYTALON_REMOTE",
        value_name = "URL",
        value_parser = parse_remote
    )]
    remote: Option<oxytalon_api::remote::RemoteUrl>,
    /// The oxytalon binary on the remote host, when it is not on the PATH of
    /// non-interactive ssh sessions.
    #[arg(long, global = true, env = "OXYTALON_REMOTE_BIN", value_name = "PATH")]
    remote_bin: Option<String>,
    /// The ssh client [default: ssh on PATH].
    #[arg(long, global = true, env = "OXYTALON_SSH", value_name = "PATH")]
    ssh: Option<PathBuf>,
    /// How to reach a remote daemon's socket: `stdio-forward` (`ssh -W`,
    /// OpenSSH 9.4 and later), `bridge` (`ssh host oxytalon bridge`, any
    /// ssh) or `auto` (by the ssh client's version).
    #[arg(
        long,
        global = true,
        env = "OXYTALON_SSH_MODE",
        default_value = "auto",
        value_name = "MODE",
        value_parser = ["auto", "stdio-forward", "bridge"]
    )]
    ssh_mode: String,
    /// A project of another account of this machine whose lead let you in:
    /// the address that `oxytalon accounts list` shows there. It works for
    /// your account only, with the role and the name the lead gave you.
    #[arg(
        long,
        global = true,
        value_name = "ADDRESS",
        conflicts_with = "oneshot"
    )]
    entrance: Option<String>,
    /// Refuse to run unless the project's daemon has this engagement open
    /// (its name or id): a guard against a command reaching another
    /// project than the one under test.
    #[arg(
        long,
        global = true,
        env = "OXYTALON_ENGAGEMENT",
        value_name = "NAME|ID"
    )]
    expect_engagement: Option<String>,
    /// Print the JSON envelope even on a terminal.
    #[arg(long, global = true)]
    json: bool,
    /// Read the passphrase of `oxytalon lock` from the first line of
    /// standard input instead of asking for it (for scripts).
    #[arg(long, global = true)]
    passphrase_stdin: bool,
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
    /// Create a project directory (with --remote: on the remote host, over ssh).
    /// The whole project is encrypted, with a key in the system's keychain, or
    /// in a file of your own where there is none; without that key nobody opens
    /// the project, you included. `--no-encrypt` leaves it readable.
    /// Every built-in module starts on except the active scanner, OAST,
    /// discovery, Attack surface (Param Miner) and request smuggling; change
    /// that here or later with `oxytalon modules`.
    Init(modules::InitModules),
    /// Encrypt a project that exists: traffic, notes, Replay sessions and
    /// everything else it stores. With --again, give an encrypted project a
    /// new key. Every file is written again, so the daemon must be stopped;
    /// when it is interrupted, the next command on the project puts it right.
    Encrypt(encrypt::EncryptArgs),
    /// Write an encrypted backup of the whole project to a new file, while
    /// it is in use. Also with --remote: the file is then written here.
    Backup(backup::BackupArgs),
    /// Make a project from a backup, in a directory where nothing is yet.
    Restore(backup::RestoreArgs),
    /// Run the daemon in the foreground.
    Daemon,
    /// Show daemon, project and scope state.
    Status,
    /// Stop the project's daemon.
    Stop,
    /// The passphrase lock: with it on, a call without your passphrase
    /// counts as an agent's, also from a program of your own account.
    #[command(subcommand)]
    Lock(lock::LockCmd),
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
    /// The intercept queue: hold proxied messages until forwarded or dropped.
    #[command(subcommand)]
    Intercept(InterceptCmd),
    /// Match-and-replace rules, applied in order to every proxied message.
    #[command(subcommand)]
    Rules(RulesCmd),
    /// WebSocket match-and-replace rules, applied in order to every relayed
    /// WebSocket message.
    #[command(subcommand)]
    Wsrules(WsRulesCmd),
    /// Replay sessions: resend a request exactly as written, edit it, send again.
    #[command(subcommand)]
    Replay(ReplayCmd),
    /// Open a managed browser: a Chromium-family browser with a throwaway
    /// profile, using this project's proxy (started on a free loopback port
    /// if it is not running) and trusting this project's certificates in
    /// that profile only. Nothing outside the profile is changed. With
    /// --remote, the proxy runs on the remote host: the command forwards a
    /// local loopback port to it over ssh and waits for the browser.
    ///
    /// OxyTalon stays linked to the browser over a private DevTools pipe
    /// (no port is opened), so it knows which request came from where. A
    /// small background process holds the link and removes the profile when
    /// the browser exits.
    ///
    /// This is a browser for testing, not a hardened everyday one: Safe
    /// Browsing and component updates are off. For a target that may attack
    /// it, use --isolated.
    Browser {
        /// Browser executable (default: $OXYTALON_BROWSER, else Google Chrome,
        /// Chromium, Microsoft Edge or Brave from their standard locations).
        #[arg(long)]
        browser: Option<PathBuf>,
        /// Page to open (default: about:blank).
        #[arg(long)]
        url: Option<String>,
        /// Open the request of this flow: the browser sends it as captured
        /// (method, headers, body) in place of its own page load, and shows
        /// the answer live. In a linked browser that is open, else a new one.
        #[arg(long, value_name = "ID", conflicts_with_all = ["url", "hold"])]
        flow: Option<i64>,
        /// Open the saved request of this Replay session (name or id).
        #[arg(long, value_name = "SESSION", conflicts_with_all = ["url", "hold", "flow"])]
        replay: Option<String>,
        /// Show the stored response instead of sending the request: the
        /// target gets nothing for the page itself. With --replay, that of
        /// the last send.
        #[arg(long)]
        response: bool,
        /// Send the request with the browser's own cookies instead of those
        /// it was captured with.
        #[arg(long, conflicts_with = "response")]
        browser_session: bool,
        /// Print a link for a browser of your own that uses the proxy, and
        /// open nothing. It works for ten minutes.
        #[arg(long)]
        print_link: bool,
        /// Wait for the browser to exit, then remove its profile. Without it,
        /// the command returns after the launch.
        #[arg(long)]
        wait: bool,
        /// Start the browser without the DevTools link: no background
        /// process, and requests keep the browser's own header order. The
        /// profile is then removed by a later `oxytalon browser`.
        #[arg(long)]
        no_link: bool,
        /// For hostile targets (Linux, with bubblewrap): run the browser in
        /// a sandbox of the operating system, besides its own. It then sees
        /// no files but the system's programs and its throwaway profile,
        /// reaches no network but this project's proxy, and its downloads
        /// are gone when it closes. Where that cannot be done, nothing is
        /// started.
        #[arg(long)]
        isolated: bool,
        /// Open the browser, print it as one line of JSON, and hold its link
        /// until it exits: what the command and the desktop app run in the
        /// background.
        #[arg(long, hide = true, conflicts_with_all = ["wait", "no_link"])]
        hold: bool,
        /// The first line of standard input is the unlock token of the
        /// command that started this one.
        #[arg(long, hide = true, requires = "hold")]
        unlock_stdin: bool,
        /// Extra browser switch, after OxyTalon's (repeatable), for example
        /// `--browser-arg=--headless=new`. Switches for the profile, proxy or
        /// certificates are refused.
        #[arg(
            long = "browser-arg",
            value_name = "SWITCH",
            allow_hyphen_values = true
        )]
        browser_args: Vec<std::ffi::OsString>,
    },
    /// Compare the responses (or requests) of two flows, line by line.
    Diff {
        a: i64,
        b: i64,
        /// Compare the requests instead of the responses.
        #[arg(long)]
        request: bool,
        /// Compare bodies byte for byte as captured. By default chunked
        /// framing and content codings (gzip, br, ...) are undone first.
        #[arg(long)]
        raw: bool,
    },
    /// Run a Model Context Protocol server on stdin/stdout for an AI agent
    /// (Claude Code, Hermes, ...). Its calls are attributed to agent:NAME and
    /// pass the project's agent policy and approval queue.
    Mcp {
        /// The agent's name in flows and the audit log (`agent:NAME`).
        /// Default: the MCP client's name.
        #[arg(long)]
        agent_name: Option<String>,
        /// Longest time, in seconds, a tool call waits for a person's
        /// approval before it returns `pending` with an approval id.
        #[arg(long, default_value_t = 60)]
        approval_wait: u64,
    },
    /// Let an AI agent in another account of this machine use the project,
    /// over MCP only.
    #[command(subcommand)]
    Accounts(accounts::AccountsCmd),
    /// Who has what open in the desktop app now, in a project several people
    /// work in.
    Who,
    /// For the agent's account: reach a project over MCP on stdin/stdout, at
    /// the address `oxytalon accounts allow` showed its owner. Needs no
    /// project and no rights of its own.
    AgentConnect { address: String },
    /// For the agent's account: start the agent, or any program, with a proxy
    /// that reaches the hosts the project's owner listed for the account
    /// (`oxytalon accounts hosts`). The way out when setup closed its network.
    AgentRun {
        /// The address `oxytalon accounts allow` showed.
        address: String,
        /// The program and its arguments, after `--`.
        #[arg(last = true, required = true)]
        program: Vec<String>,
    },
    /// What `accounts check` runs as the agent's account.
    #[command(hide = true)]
    AgentProbe,
    /// What `accounts setup` runs as an administrator on Windows.
    #[command(hide = true)]
    AgentNetwork {
        #[arg(value_parser = ["close", "open"])]
        how: String,
        account: String,
    },
    /// The approval queue: agent actions waiting for a person.
    #[command(subcommand)]
    Approvals(ApprovalsCmd),
    /// Agent policy, budget and kill switch.
    #[command(subcommand)]
    Agent(AgentCmd),
    /// Findings raised by the passive checks and template scans: list,
    /// show, triage.
    #[command(subcommand)]
    Findings(FindingsCmd),
    /// Passive checks: list, show, enable, disable.
    #[command(subcommand)]
    Checks(ChecksCmd),
    /// Scanning. `scan passive` shows the passive scanner's counters;
    /// `--rescan` runs the checks over stored flows.
    #[command(subcommand)]
    Scan(ScanCmd),
    /// Write a report over the findings: Markdown, a self-contained HTML
    /// file, JSON or SARIF 2.1.0.
    Report {
        #[arg(long, value_parser = ["md", "markdown", "html", "json", "sarif"])]
        format: String,
        /// Output file (`-` for stdout).
        #[arg(long)]
        out: PathBuf,
        #[command(flatten)]
        filter: FindingFilterArgs,
        /// The lowest tier in the report's body (`confirmed`, `likely`,
        /// `tentative`, `refuted`, or `all`); findings below it are listed
        /// in an appendix (SARIF leaves them out).
        #[arg(long, default_value = "likely")]
        min_tier: String,
    },
    /// Fuzz jobs: insertion points, payloads, attack types; status, results,
    /// pause, resume, cancel. `fuzz list` shows every job, races included.
    #[command(subcommand)]
    Fuzz(fuzz::FuzzCmd),
    /// Race: send N copies (or variants) of a request so they arrive
    /// together (HTTP/1.x last-byte sync, HTTP/2 single packet) and print
    /// the timing.
    Race(fuzz::RaceArgs),
    /// Scripted attack (Turbo Intruder-style): a sandboxed JavaScript script
    /// generates the requests with `queue(...)` and judges each answer with
    /// `handleResponse(req, resp)`. `fuzz status/results/cancel` watch it.
    Script(fuzz::ScriptArgs),
    /// Resource pools: a shared concurrency and rate budget that jobs draw
    /// from when they name it (`fuzz start --pool`).
    #[command(subcommand)]
    Pools(pools::PoolsCmd),
    /// Payload library: the built-in starter groups and extension payload
    /// groups a fuzz can draw from (`fuzz start --payloads lib:GROUP`).
    #[command(subcommand)]
    Payloads(payloads::PayloadsCmd),
    /// Active scans: run the attack rules over flows, a site-map subtree or a
    /// raw request; status, results, cancel, rules and policy.
    #[command(subcommand)]
    Active(active::ActiveCmd),
    /// HTTP request smuggling: detection, differential testing and reproducible
    /// verification over flows, a site-map subtree or a raw request; status,
    /// results, cancel, techniques. Intrusive and opt-in.
    #[command(subcommand)]
    Smuggle(smuggle::SmuggleCmd),
    /// Upload scanner: vary the file part of captured multipart uploads
    /// (filter bypass, traversal, OAST-confirmed execution/XXE/SSRF) over
    /// flows, a site-map subtree or a raw request; status, results, cancel,
    /// techniques. Intrusive and opt-in.
    #[command(subcommand)]
    Upload(upload::UploadCmd),
    /// Crawl: walk a site from seed URLs through the scope-checked
    /// connector, recording each page as a flow; status, results, cancel.
    #[command(subcommand)]
    Crawl(crawl::CrawlCmd),
    /// Content discovery: find files, directories, backups, configuration
    /// files, routes and parameters nothing links to; status, results,
    /// cancel.
    #[command(subcommand)]
    Discover(discover::DiscoverCmd),
    /// DOM security: scan page URLs for DOM XSS and client-side open
    /// redirection in a headless browser; status, results, cancel. Needs the
    /// `dom` module (which requires `crawl.browser`), off by default.
    #[command(subcommand)]
    Dom(dom::DomCmd),
    /// Message panes (like Caido's Panes): view tabs of your own on HTTP
    /// messages, each a Decoder chain, JSON path, regex or header (and an
    /// optional offline workflow) on part of the message; list, add, edit,
    /// import, export and run them on a flow.
    #[command(subcommand)]
    Panes(panes::PanesCmd),
    /// The secrets this project stores (proxy passwords, client keys, session
    /// tokens, cookies...): list them by name, and forget them.
    #[command(subcommand)]
    Secrets(secrets::SecretsCmd),
    /// Pipe a message or a selection through an external command-line tool
    /// and back (like Burp's Piper): saved tools, run on a flow, a file or
    /// stdin, and by a workflow's `pipe` step (person-only, off unless
    /// switched on with `pipe allow on`, never for agents).
    #[command(subcommand)]
    Pipe(pipe::PipeCmd),
    /// Streaming shell consoles on the daemon's host: run a long command and
    /// watch its output live (person-only, off unless switched on with
    /// `console allow on`, never for agents). run, list, log, stop, allow.
    #[command(subcommand)]
    Console(console::ConsoleCmd),
    /// Search everything in the project: URLs, headers, parameters, cookies
    /// and tokens, bodies, WebSocket messages, JavaScript, secrets,
    /// findings, comments, workflows, jobs, the Organizer and Replay.
    /// Saved searches, their alerts and the search history.
    #[command(subcommand)]
    Search(search::SearchCmd),
    /// Param Miner: find the hidden query, form, JSON, header and cookie
    /// inputs of endpoints; status, results, cancel, the inventory of
    /// inputs found and the names learned from traffic.
    #[command(subcommand)]
    Mine(mine::MineCmd),
    /// Playbooks: run a chain of jobs (crawl, discover, mine, scan, report)
    /// that passes targets forward, under one approval.
    #[command(subcommand)]
    Playbook(playbook::PlaybookCmd),
    /// Sequencer: capture tokens (session cookies, reset and CSRF tokens) by
    /// sending one request many times, and analyse their randomness;
    /// `analyze FILE` works without a project.
    #[command(subcommand)]
    Sequencer(sequencer::SequencerCmd),
    /// Comparer: compare responses at byte, word and structure (JSON, XML,
    /// HTML) level, dynamic values ignored: stored flows, one request sent
    /// under several identities, or two files (`files` works without a
    /// project).
    #[command(subcommand)]
    Compare(compare::CompareCmd),
    /// Access-control comparison: replay flows under test identities and flag
    /// replies served the same protected resource (broken access control).
    #[command(subcommand)]
    Access(access::AccessCmd),
    /// API import: record an OpenAPI 3, Swagger 2 or HAR file as flows
    /// (unsent requests tagged with their operation) to replay and scan;
    /// list and show imports.
    #[command(subcommand)]
    Import(import::ImportCmd),
    /// WebSocket connections the proxy captured and their messages: list,
    /// show (filter by direction, kind or text; `--follow` to tail), and
    /// send (replay a handshake on a new connection and send messages).
    #[command(subcommand)]
    Ws(ws::WsCmd),
    /// Nuclei-format HTTP templates: check a directory, list, run a scan
    /// (a template_scan job), status, results, cancel; the project's
    /// default template directories. Templates are never downloaded: clone
    /// them yourself (see README).
    #[command(subcommand)]
    Templates(templates::TemplatesCmd),
    /// SecLists, found where it is usually installed (never downloaded):
    /// where the daemon looked, the lists found, and the project's SecLists
    /// directories.
    #[command(subcommand)]
    Wordlists(wordlists::WordlistsCmd),
    /// Highlighter & Extractor rules: regexes run over every scanned flow
    /// that colour it in History and keep the values they match. List, add,
    /// edit, remove, enable, disable, reset to the defaults, test on a
    /// flow, export, import, and apply to stored flows.
    #[command(subcommand)]
    Highlight(highlight::HighlightCmd),
    /// Values the Highlighter's rules found (emails, keys, tokens, paths...),
    /// grouped by value with the flows and hosts they came from.
    Extracts(highlight::ExtractsArgs),
    /// Out-of-band callbacks (OAST) for blind checks: `configure` the
    /// provider (off by default; interactsh or a self-hosted listener),
    /// `status` with a sample callback URL, a live `test`, and the
    /// Collaborator: `new` mints a payload, `payloads` (or `list`) lists
    /// them, `show` one, `interactions` the callbacks received.
    #[command(subcommand)]
    Oast(oast::OastCmd),
    /// The Organizer: save flows, findings and job results as items;
    /// collections, tags, statuses, highlights and notes; links to
    /// endpoints, identities, findings and vulnerabilities; compare items
    /// and export collections (JSON or Markdown). Sends nothing.
    #[command(subcommand)]
    Organizer(organizer::OrganizerCmd),
    /// The notebook: the project's own notes, Markdown in folders, that
    /// refer to flows, replay sessions, findings and each other as
    /// [[flow:12]]. `--on flow:12` lists the notes about a request.
    #[command(subcommand)]
    Notes(notes::NotesCmd),
    /// The Logger: one timeline over requests (with the component, job,
    /// identity and test that sent each), findings, OAST callbacks, jobs
    /// and audited actions, filtered; a live tail; and the trace of a flow
    /// or finding from request to response, analysis and finding.
    #[command(subcommand)]
    Logger(logger::LoggerCmd),
    /// Workflows: small step graphs (extract, decode, transform, branch,
    /// send, raise finding) stored as data. Check, save, list, show,
    /// delete and run them on a flow or against a URL.
    #[command(subcommand)]
    Workflow(workflow::WorkflowCmd),
    /// Auth workbench (SAML / OAuth2 / OIDC): inspect and mint JWTs, analyse
    /// OAuth/OIDC flows, check PKCE, inspect, verify and build replay
    /// templates for SAML, and generate redirect-URI bypass candidates. All
    /// read-only compute — nothing is sent to a target.
    #[command(subcommand)]
    Auth(auth::AuthCmd),
    /// JS Miner: what the analysis of captured JavaScript found (assets,
    /// endpoints, params, hosts, secrets, maps, weaknesses), and an
    /// on-demand analysis. Reads only.
    #[command(subcommand)]
    Js(js::JsCmd),
    /// Known vulnerabilities: the libraries and server software captured
    /// traffic shows, and the published advisories for their versions. A
    /// match is by version, not a confirmed vulnerability. Reads only.
    #[command(subcommand)]
    Vuln(vuln::VulnCmd),
    /// API workbench: the API models OpenAPI and Swagger imports stored
    /// (operations, servers, security). Scans take one with `--api ID`.
    #[command(subcommand)]
    Api(api::ApiCmd),
    /// gRPC: schemas from `.proto` files or a descriptor set stored as
    /// API models (with HTTP/2 seed requests), and decoding of captured
    /// gRPC messages, with or without a schema. Sends nothing.
    #[command(subcommand)]
    Grpc(grpc::GrpcCmd),
    /// Transform tags (Hackvertor-style `<@base64>..</@base64>`, nested
    /// layers of URL, base64, HTML, hex and more): the tag list and an
    /// expansion preview. Sends expand them with `--transform` on `replay
    /// send`, `fuzz start` and `race`.
    #[command(subcommand)]
    Transform(transform::TransformCmd),
    /// The modules the daemon runs with and what each registers.
    #[command(subcommand)]
    Modules(modules::ModulesCmd),
    /// Network settings: how targets are reached (hostname resolution
    /// overrides, upstream proxies). Changing them is person-only and audited; none widens
    /// scope.
    #[command(subcommand)]
    Network(network::NetworkCmd),
    /// WebAssembly extensions in this project: install, grant, load, log.
    #[command(subcommand)]
    Ext(ext::ExtCmd),
    /// The site map: hosts, then path segments, built from recorded flows,
    /// with counts, methods, status classes and scope refusals per node.
    /// Without --host it starts at the hosts.
    Sitemap {
        /// Only this host's paths.
        #[arg(long)]
        host: Option<String>,
        /// Start below this path (`/api/v1`).
        #[arg(long, default_value = "")]
        under: String,
        /// Levels to show (1: only the next level; at most 16).
        #[arg(long, default_value_t = 2)]
        depth: u32,
        /// Only flows matching this query (fields such as host, path,
        /// method, status; no head or body search).
        #[arg(long, default_value = "")]
        filter: String,
        /// Nodes at most, all levels together (0: 200; at most 2000).
        #[arg(long, default_value_t = 0)]
        limit: u32,
        /// Continue the first level after this name (`next_after`).
        #[arg(long)]
        after: Option<String>,
    },
    /// Decode bytes through a chain of steps, on this machine, without a
    /// daemon: `oxytalon decode base64 gzip --in body.bin`, `oxytalon decode
    /// --smart -t 'JTNDYiUzRQ=='`. Codecs: url, base64, base64url, hex,
    /// html, js (\uXXXX, \xNN), gzip, deflate, br, zstd, jwt (header and
    /// payload; never verified).
    Decode(CodecArgs),
    /// Encode or hash bytes through a chain of steps, on this machine,
    /// without a daemon: `oxytalon encode url -t 'a b&c'`. Codecs: url,
    /// url-full, base64, base64url, hex, html, js, unicode, js-hex, sha224,
    /// sha256, sha384, sha512.
    Encode(CodecArgs),
    /// Session profiles: a cookie jar, variables (CSRF tokens), extraction
    /// and injection rules and macros (log in, fetch a fresh token), used
    /// with `--session-profile` by `replay send`, `fuzz start` and `race`.
    #[command(subcommand)]
    Session(session::SessionCmd),
    /// Join stdin and stdout to this project's daemon socket. Run over ssh by
    /// remote clients whose ssh cannot forward to a Unix socket (`ssh -W`
    /// needs OpenSSH 9.4); not for direct use.
    #[command(hide = true)]
    Bridge,
}

#[derive(Args)]
struct CodecArgs {
    /// Steps, applied in order.
    codecs: Vec<String>,
    /// Decode only: after the given steps, guess the next one until nothing
    /// fits (at most 16 steps).
    #[arg(long)]
    smart: bool,
    /// The input as text (default: stdin).
    #[arg(long, short = 't', conflicts_with = "input")]
    text: Option<String>,
    /// Read the input from this file (`-` for stdin).
    #[arg(long = "in", value_name = "FILE")]
    input: Option<PathBuf>,
    /// Write only the result's exact bytes to stdout.
    #[arg(long)]
    raw: bool,
}

#[derive(Args, Default)]
struct FindingFilterArgs {
    /// Only these severities (info, low, medium, high, critical; comma-separated or repeated).
    #[arg(long, value_delimiter = ',')]
    severity: Vec<String>,
    /// Only this severity and above.
    #[arg(long)]
    min_severity: Option<String>,
    /// Only these statuses (open, confirmed, false_positive, fixed; comma-separated or repeated).
    #[arg(long, value_delimiter = ',')]
    status: Vec<String>,
    /// Only this host (`example.com` or `*.example.com`).
    #[arg(long)]
    host: Option<String>,
    /// Only this check id.
    #[arg(long)]
    check: Option<String>,
    /// Only findings from this source: passive, template, active, access,
    /// sequencer, workflow, extension, miner, highlight, auth, jsminer,
    /// smuggle, api, dom or vuln (components with known advisories).
    #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(oxytalon_api::convert::FINDING_SOURCES.iter().copied()))]
    source: Option<String>,
    /// Only these verification tiers (confirmed, likely, tentative, refuted;
    /// comma-separated or repeated). Default: every tier.
    #[arg(long, value_delimiter = ',')]
    tier: Vec<String>,
    /// Leave out refuted findings (a verifier showed the payload did not
    /// cause them). They are listed by default.
    #[arg(long, conflicts_with = "tier")]
    hide_refuted: bool,
    /// Only the findings this job found (any kind of job: one of its
    /// requests showed it, or it verified or retested it).
    #[arg(long)]
    job: Option<i64>,
}

/// ` (retest: still_present, job 12)` for a finding retested, else nothing.
fn retest_note(r: Option<&pb::FindingRetest>) -> String {
    match r {
        Some(r) if r.job_id > 0 => format!("  (retest: {}, job {})", r.verdict, r.job_id),
        Some(r) => format!("  (retest: {})", r.verdict),
        None => String::new(),
    }
}

impl FindingFilterArgs {
    /// Whether any filter flag was given.
    fn narrows(&self) -> bool {
        !self.severity.is_empty()
            || self.min_severity.is_some()
            || !self.status.is_empty()
            || self.host.is_some()
            || self.check.is_some()
            || self.source.is_some()
            || !self.tier.is_empty()
            || self.hide_refuted
            || self.job.is_some()
    }

    fn to_pb(&self) -> pb::FindingFilter {
        pb::FindingFilter {
            severities: self.severity.clone(),
            min_severity: self.min_severity.clone(),
            statuses: self.status.clone(),
            host: self.host.clone(),
            check_id: self.check.clone(),
            source: self.source.clone(),
            tiers: if self.hide_refuted {
                vec!["confirmed,likely,tentative".into()]
            } else {
                self.tier.clone()
            },
            job_id: self.job,
        }
    }
}

#[derive(Subcommand)]
enum FindingsCmd {
    /// Findings, most severe first.
    List {
        #[command(flatten)]
        filter: FindingFilterArgs,
        /// At most this many (0: all, up to 5000).
        #[arg(long, default_value_t = 0)]
        limit: u32,
        #[arg(long, default_value_t = 0)]
        offset: u32,
    },
    /// One finding: description, remediation, evidence and the flows that showed it.
    Show { id: i64 },
    /// Scan-to-scan diff: which findings the later scan saw again, which
    /// are new, which it did not see again, and which marked fixed came
    /// back. Both scans are finished job ids.
    Diff {
        /// The earlier scan's job id.
        #[arg(long)]
        was: i64,
        /// The later scan's job id.
        #[arg(long)]
        now: i64,
        #[command(flatten)]
        filter: FindingFilterArgs,
    },
    /// Record a finding by hand: what a flow shows, written down for the
    /// report beside what the scanners found.
    Add(manual_finding::AddArgs),
    /// Change a finding that was recorded by hand. What is left out stays.
    Edit(manual_finding::EditArgs),
    /// Triage a finding (audited).
    SetStatus {
        id: i64,
        #[arg(value_parser = ["open", "confirmed", "false_positive", "false-positive", "fixed"])]
        status: String,
        /// Why (kept with the finding and in the audit log).
        #[arg(long)]
        note: Option<String>,
    },
    /// False-positive suppression rules: hide (refuted) or downgrade
    /// (tentative) findings matching a pattern, here and in later scans.
    #[command(subcommand)]
    Suppress(suppress::SuppressCmd),
    /// Retest findings: re-run each one's proof (fresh canaries and
    /// controls), its passive check or a look for its evidence on fresh
    /// requests, and record whether it is still present. Statuses change
    /// only with --mark-fixed.
    Retest {
        /// Finding ids; without any, the findings the filter selects.
        ids: Vec<i64>,
        #[command(flatten)]
        filter: FindingFilterArgs,
        /// With no ids and no filter: every finding (at most 500).
        #[arg(long, conflicts_with = "ids")]
        all: bool,
        #[command(flatten)]
        opts: retest::RetestArgs,
    },
    /// How to reproduce a finding by hand: the request that showed it,
    /// what the response must show, the control and the last
    /// verification. Nothing is sent.
    Proof {
        id: i64,
        /// `text` (all of it), `raw` (the request only), `curl` (a bash
        /// curl command) or `json`.
        #[arg(long, default_value = "text", value_parser = ["text", "raw", "curl", "json"])]
        format: String,
        #[command(flatten)]
        credentials: Credentials,
    },
    /// The attachments of a finding (screenshots a workflow stored).
    Attachments { id: i64 },
    /// Save one attachment's bytes to a file (`-` for stdout).
    Attachment {
        /// The attachment's id (from `findings attachments`).
        id: i64,
        #[arg(long)]
        out: String,
        #[command(flatten)]
        credentials: Credentials,
    },
}

#[derive(Subcommand)]
enum ChecksCmd {
    /// Every passive check and whether it is enabled in this project.
    List,
    /// One check with its documentation.
    Show {
        id: String,
    },
    Enable {
        id: String,
    },
    Disable {
        id: String,
    },
}

#[derive(Subcommand)]
enum ScanCmd {
    /// The passive scanner: counters (flows scanned, skipped, dropped under
    /// load) or, with --rescan, run the enabled checks over stored flows.
    Passive {
        /// Run the checks over stored flows, in batches, from where the last
        /// rescan stopped (safe to interrupt and run again).
        #[arg(long)]
        rescan: bool,
        /// With --rescan: start from the first flow.
        #[arg(long, requires = "rescan")]
        restart: bool,
        /// Flows per batch.
        #[arg(long, default_value_t = 500)]
        batch: u32,
    },
}

#[derive(Subcommand)]
enum ApprovalsCmd {
    /// Pending approvals, newest first (`--all` includes decided ones).
    List {
        #[arg(long)]
        all: bool,
    },
    /// One approval with the exact bytes it would send or forward.
    Show {
        id: u64,
        /// Write exactly the request bytes to stdout.
        #[arg(long)]
        raw: bool,
    },
    /// Approve: the action runs now, exactly as the agent requested it
    /// (scope still applies).
    Approve { id: u64 },
    /// Reject; the agent sees the reason.
    Reject {
        id: u64,
        #[arg(long, default_value = "")]
        reason: String,
    },
}

#[derive(Subcommand)]
enum AgentCmd {
    /// The agent policy.
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// The kill switch: refuse every agent call and reject everything pending.
    Stop {
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Turn the kill switch off.
    Resume,
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Mode, budget, kill switch and use per agent.
    Show,
    /// Change the mode and/or the budget.
    Set {
        /// `ask`: every sending or state-changing agent action waits for a
        /// person. `auto`: allowed within scope and budget, except for
        /// deleting, hiding findings, switching modules and sending one
        /// site's tokens to another, which always wait.
        #[arg(long, value_parser = ["ask", "auto"])]
        mode: Option<String>,
        /// Requests per agent per rolling hour; 0 means no limit.
        #[arg(long)]
        max_requests_per_hour: Option<u32>,
        /// Agents may import API descriptions from this folder without
        /// asking. Any other file on the machine waits for approval, in
        /// every mode.
        #[arg(long, value_name = "DIR", conflicts_with = "no_import_dir")]
        import_dir: Option<PathBuf>,
        /// Close the import folder again.
        #[arg(long)]
        no_import_dir: bool,
    },
}

#[derive(Subcommand)]
enum ReplayCmd {
    /// Create a session from a flow (`--from-flow ID`), from raw request
    /// bytes and a target (`--target https://host[:port] --raw FILE|-`), or
    /// from a URL or curl command (`--from-text FILE|-`).
    New {
        #[arg(
            long,
            conflicts_with_all = ["target", "raw", "from_text"],
            required_unless_present_any = ["target", "from_text"]
        )]
        from_flow: Option<i64>,
        /// A file (`-` for stdin) with a URL or a curl command, such as a
        /// browser's "Copy as cURL". It is only read: nothing is run and no
        /// file it names is opened.
        #[arg(long, value_name = "FILE", conflicts_with = "target")]
        from_text: Option<PathBuf>,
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
        /// Put it into this collection (made when it is new).
        #[arg(long)]
        collection: Option<String>,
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
        /// Put it into this collection; an empty value takes it out.
        #[arg(long)]
        collection: Option<String>,
        /// Words about the session; an empty value clears them.
        #[arg(long)]
        note: Option<String>,
    },
    /// Move sessions into a collection. A collection exists while a session
    /// is in it, so `--from A --to B` renames A.
    Move {
        /// Session names or ids.
        #[arg(required_unless_present = "from")]
        sessions: Vec<String>,
        /// Every session of this collection.
        #[arg(long, value_name = "COLLECTION")]
        from: Option<String>,
        /// The collection; an empty value for none.
        #[arg(long, value_name = "COLLECTION")]
        to: String,
    },
    /// Delete a session and its send history (the sent flows stay). The
    /// newest 50 deleted ones can be opened again with `reopen`.
    Rm { session: String },
    /// Open a deleted session again, with its sends: by id or name, else
    /// the one deleted last.
    Reopen { session: Option<String> },
    /// List the deleted sessions that can be opened again, or delete them
    /// for good.
    Closed {
        /// Delete this one for good.
        #[arg(long, value_name = "ID")]
        forget: Option<i64>,
        /// Delete all of them for good.
        #[arg(long, conflicts_with = "forget")]
        forget_all: bool,
    },
    /// Send the session's request and print the response.
    Send {
        session: String,
        /// Rewrite the value of each Content-Length header to the body length.
        #[arg(long)]
        update_content_length: bool,
        /// Expand transform tags (`<@base64>..</@base64>`, see `oxytalon
        /// transform tags`) before sending; Content-Length follows.
        #[arg(long)]
        transform: bool,
        /// Seconds to wait for the whole exchange.
        #[arg(long, default_value_t = 30.0)]
        timeout: f64,
        /// Write exactly the response bytes to stdout.
        #[arg(long)]
        raw: bool,
        /// Send with this session profile (`oxytalon session`): its macros
        /// run as configured, its cookie jar and variables go into the
        /// request, and the response updates them.
        #[arg(long = "session-profile", visible_alias = "profile", alias = "session")]
        session_profile: Option<String>,
        /// Change a request option for this send only: KEY=VALUE (see
        /// `replay settings`). Repeatable.
        #[arg(long = "set", value_name = "KEY=VALUE")]
        set: Vec<String>,
    },
    /// Show or change a session's request options (Content-Length, redirects,
    /// line endings, connection reuse, HTTP/2 options, streaming timeout), or
    /// the project defaults that sessions without their own follow.
    Settings {
        /// The session; leave it out with --defaults.
        #[arg(required_unless_present = "defaults", conflicts_with = "defaults")]
        session: Option<String>,
        /// The project defaults instead of one session's options.
        #[arg(long)]
        defaults: bool,
        /// Change an option: KEY=VALUE, such as follow_redirects=on_site,
        /// http2_reuse=true or stream_timeout_ms=5000. Repeatable. Keys:
        /// update_content_length, unpack_compressed, follow_redirects
        /// (never, on_site, in_scope), redirect_cookies, enforce_protocol,
        /// normalize_line_endings, http1_reuse, http2_reuse,
        /// strip_http2_connection, http2_alpn_override, stream_timeout_ms.
        #[arg(long = "set", value_name = "KEY=VALUE")]
        set: Vec<String>,
        /// Return the session to the project defaults.
        #[arg(long, conflicts_with_all = ["defaults", "set"])]
        reset: bool,
    },
}

/// Whose Intercept. Each person of a team has their own switch and queue;
/// the owner's are the shared ones.
#[derive(clap::Args)]
struct WhoseArgs {
    /// That of this person (only a lead can change it).
    #[arg(long, value_name = "NAME")]
    person: Option<String>,
    /// The shared one (only the owner and a lead can change it).
    #[arg(long, conflicts_with = "person")]
    shared: bool,
}

impl WhoseArgs {
    fn person(self) -> Option<String> {
        self.person.or(self.shared.then(String::new))
    }
}

#[derive(Subcommand)]
enum InterceptCmd {
    /// Hold requests of flows matching FILTER (a flow query; all when omitted).
    On {
        /// Query expression; several arguments are joined with spaces (AND).
        filter: Vec<String>,
        /// Hold responses too.
        #[arg(long)]
        responses: bool,
        /// Hold WebSocket text and binary messages too (server-to-client ones
        /// with --responses). FILTER matches the connection's handshake.
        #[arg(long)]
        websockets: bool,
        #[command(flatten)]
        whose: WhoseArgs,
    },
    /// Stop holding; everything held is forwarded unchanged.
    Off(WhoseArgs),
    /// Show the intercept settings and how many messages are held.
    Status(WhoseArgs),
    /// List held messages, oldest first.
    List(WhoseArgs),
    /// Show one held message.
    Show {
        id: u64,
        /// Write exactly the held bytes to stdout (to edit and pass to
        /// `forward --raw`); for a WebSocket message, its payload.
        #[arg(long)]
        raw: bool,
        /// Show the body with chunked framing and content codings undone
        /// (with --raw: write the head as held and the decoded body, to edit
        /// and pass to `forward --raw FILE --decoded`).
        #[arg(long)]
        decoded: bool,
    },
    /// Forward held messages, unchanged, or one of them edited.
    Forward {
        #[arg(required_unless_present = "all", conflicts_with_all = ["person", "shared"])]
        ids: Vec<u64>,
        /// Everything held now.
        #[arg(long, conflicts_with_all = ["ids", "raw"])]
        all: bool,
        /// Forward these bytes (head and body; for a WebSocket message, the
        /// payload) instead, from a file or `-` for stdin.
        #[arg(long, value_name = "FILE")]
        raw: Option<PathBuf>,
        /// With --raw: set Content-Length to the edited body's length.
        #[arg(long, requires = "raw")]
        update_content_length: bool,
        /// With --raw: the body is decoded (from `show --raw --decoded`). It
        /// is sent without Content-Encoding and Transfer-Encoding, with
        /// Content-Length set.
        #[arg(long, requires = "raw")]
        decoded: bool,
        /// Hold the response to this one request too, whatever the filter,
        /// the rules and `on --responses` say about responses.
        #[arg(long, conflicts_with = "all")]
        hold_response: bool,
        #[command(flatten)]
        whose: WhoseArgs,
    },
    /// Drop held messages; the proxy answers the client itself.
    Drop {
        #[arg(required_unless_present = "all", conflicts_with_all = ["person", "shared"])]
        ids: Vec<u64>,
        /// Everything held now.
        #[arg(long, conflicts_with = "ids")]
        all: bool,
        #[command(flatten)]
        whose: WhoseArgs,
    },
    /// Interception rules: which requests and responses are held, and
    /// whether intercept comes back on at start.
    #[command(subcommand)]
    Rules(intercept_rules::RulesCmd),
}

#[derive(Subcommand)]
enum RulesCmd {
    /// List rules in the order they apply.
    List,
    /// Add a rule at the end.
    Add {
        #[command(flatten)]
        rule: RuleArgs,
    },
    /// Change a rule; options not given keep their value.
    Edit {
        id: i64,
        #[command(flatten)]
        rule: RuleArgs,
    },
    /// Enable a rule.
    Enable { id: i64 },
    /// Disable a rule.
    Disable { id: i64 },
    /// Move a rule to a position (1 is first).
    Move { id: i64, position: u32 },
    /// Delete a rule.
    Rm { id: i64 },
    /// Try a rule on a stored flow: what the later stages and Intercept
    /// would see, and whether decoded values encode to the same bytes again.
    /// Give a saved rule's id, or the options of a rule not saved yet.
    /// Nothing is sent or stored.
    Test {
        /// A saved rule; options given too change it for this test only.
        id: Option<i64>,
        /// The flow to try it on.
        #[arg(long, value_name = "ID")]
        flow: i64,
        #[command(flatten)]
        rule: RuleArgs,
    },
    /// List the starter rules (presets) that `rules preset` adds.
    Presets,
    /// Add a preset at the end, switched off unless --enable.
    Preset {
        /// The preset's id (see `rules presets`).
        id: String,
        /// Switch the added rule on.
        #[arg(long)]
        enable: bool,
    },
}

#[derive(Args)]
struct RuleArgs {
    #[arg(long)]
    name: Option<String>,
    /// Which message the rule changes [default for add: request].
    #[arg(long, value_enum)]
    direction: Option<RuleDirectionArg>,
    /// Where to match: start-line (HTTP/2: each pseudo-header line), header
    /// (the value of --header), header-line (each header line; replaced by
    /// nothing it is removed), head (without its final empty line), body,
    /// or, for requests, param-name / param-value (each query and form
    /// parameter, matched decoded and encoded again; a name replaced by
    /// nothing removes the parameter).
    #[arg(long, value_enum)]
    part: Option<RulePartArg>,
    /// Header name, for --part header.
    #[arg(long)]
    header: Option<String>,
    /// The text to find. An empty PATTERN with --part header-line adds the
    /// replacement (`Name: value`) as a header when the message has none of
    /// that name.
    #[arg(long = "match", value_name = "PATTERN")]
    pattern: Option<String>,
    /// The replacement (empty when omitted on add). With --regex, `$1` and
    /// `${name}` refer to capture groups.
    #[arg(long = "replace", value_name = "TEXT")]
    replacement: Option<String>,
    /// Transform the match instead of replacing it: transform tags without
    /// their brackets, applied in order, such as `--transform d_url
    /// --transform d_base64` or `--transform 'workflow(app-decrypt)'` (see
    /// `oxytalon transform tags`). An empty string goes back to --replace.
    #[arg(long, value_name = "STEP", conflicts_with = "replacement")]
    transform: Vec<String>,
    /// With --transform: transform this capture group only (0: the match).
    #[arg(long, value_name = "N")]
    group: Option<u32>,
    /// With --transform, a round trip: later rules and Intercept work on the
    /// plain text, and it is encoded again before it is sent.
    #[arg(long, num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    restore: Option<bool>,
    /// With --restore: the steps that encode again, when the opposite of
    /// --transform is not known (a workflow) or not right. An empty string
    /// goes back to the opposite.
    #[arg(long, value_name = "STEP")]
    back: Vec<String>,
    /// PATTERN is a regular expression (`regex` crate syntax).
    #[arg(long, conflicts_with = "literal")]
    regex: bool,
    /// PATTERN is literal text (the default).
    #[arg(long)]
    literal: bool,
    /// Apply only to flows matching this query. An empty string removes the filter.
    #[arg(long)]
    filter: Option<String>,
    /// After a change, set Content-Length to the body length.
    #[arg(long, num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    update_content_length: Option<bool>,
    /// Add the rule disabled.
    #[arg(long)]
    disabled: bool,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum RuleDirectionArg {
    Request,
    Response,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum RulePartArg {
    StartLine,
    Header,
    HeaderLine,
    Head,
    Body,
    ParamName,
    ParamValue,
}

impl RuleArgs {
    /// Apply the options given to `spec`.
    fn apply(self, spec: &mut pb::MatchReplaceRuleSpec) {
        if let Some(n) = self.name {
            spec.name = n;
        }
        if let Some(d) = self.direction {
            spec.direction = match d {
                RuleDirectionArg::Request => "request",
                RuleDirectionArg::Response => "response",
            }
            .into();
        }
        if let Some(p) = self.part {
            spec.part = match p {
                RulePartArg::StartLine => "start_line",
                RulePartArg::Header => "header",
                RulePartArg::HeaderLine => "header_line",
                RulePartArg::Head => "head",
                RulePartArg::Body => "body",
                RulePartArg::ParamName => "param_name",
                RulePartArg::ParamValue => "param_value",
            }
            .into();
            if spec.part != "header" {
                spec.header_name = None;
            }
        }
        if let Some(h) = self.header {
            spec.header_name = Some(h);
        }
        if let Some(p) = self.pattern {
            spec.pattern = p;
        }
        if let Some(r) = self.replacement {
            spec.replacement = r;
        }
        if self.regex {
            spec.regex = true;
        }
        if self.literal {
            spec.regex = false;
        }
        if let Some(f) = self.filter {
            spec.filter = (!f.trim().is_empty()).then_some(f);
        }
        if let Some(u) = self.update_content_length {
            spec.update_content_length = u;
        }
        let steps = |l: Vec<String>| -> Vec<String> {
            l.into_iter().filter(|s| !s.trim().is_empty()).collect()
        };
        if !self.transform.is_empty() {
            let given = steps(self.transform);
            if given.is_empty() {
                spec.transform = None;
            } else {
                spec.replacement = String::new();
                spec.transform.get_or_insert_default().steps = given;
            }
        }
        if self.group.is_some() || self.restore.is_some() || !self.back.is_empty() {
            let t = spec.transform.get_or_insert_default();
            if let Some(g) = self.group {
                t.group = g;
            }
            if let Some(r) = self.restore {
                t.restore = r;
                if !r {
                    t.back.clear();
                }
            }
            if !self.back.is_empty() {
                t.back = steps(self.back);
            }
        }
    }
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
        /// Oldest first; with --sort, the smallest value first.
        #[arg(long, visible_alias = "ascending")]
        oldest_first: bool,
        /// Order by a column instead of by id, largest value first: method,
        /// host, path, status, length, mime, ext, params, title, comment,
        /// extracted, time, ms, ttfb, origin, person, component, sent_by, tab,
        /// identity, test, job, req_type, req_length, server, location,
        /// cookies, ip, tls, version, resp:HEADER or req:HEADER.
        #[arg(
            long,
            value_name = "COLUMN",
            default_value = "",
            hide_default_value = true
        )]
        sort: String,
        /// Also show this header's value per flow: NAME or resp:NAME for a
        /// response header, req:NAME for a request header. Repeatable (8).
        #[arg(long = "header", value_name = "NAME")]
        headers: Vec<String>,
        #[command(flatten)]
        credentials: Credentials,
    },
    /// Show one flow. Heads and bodies are cut at --max-bytes.
    Show {
        id: i64,
        /// Write exactly the captured bytes of one message (head and body) to
        /// stdout, uncut, for piping into other tools. Nothing is hidden in
        /// them.
        #[arg(long, value_enum)]
        raw: Option<RawPart>,
        /// Cap per head and body in the normal view (at most 524288).
        #[arg(long, default_value_t = 65536, conflicts_with = "raw")]
        max_bytes: u32,
        /// Show bodies with chunked framing and content codings (gzip,
        /// deflate, br, zstd) undone, and what was undone. With --raw: write
        /// the original head followed by the decoded body.
        #[arg(long)]
        decoded: bool,
        #[command(flatten)]
        credentials: Credentials,
    },
    /// Find text or a regex in stored flows' heads and bodies and print
    /// each match with the bytes around it (bodies decoded unless --raw):
    /// `oxytalon flows grep -E 'value="([^"]+)"' -g 1 --id 42`.
    Grep(grep::GrepArgs),
    /// The code that sent a flow (requests of a linked managed browser): the
    /// script around one call of its stack, from the recorded traffic. The
    /// line of the call is marked `>`. Minified script is laid out in lines.
    Source(source::SourceArgs),
    /// Where the values of a flow's request (parameters, cookies, path,
    /// headers) come back in its response, and whether their special
    /// characters were escaped. Nothing is sent.
    Reflections { id: i64 },
    /// Highlight flows with a colour and/or put a comment on them. The
    /// desktop History list shows both; `highlight:red` and
    /// `comment~"csrf"` find them again. Audited.
    #[command(group = clap::ArgGroup::new("mark").required(true).multiple(true))]
    Mark {
        /// Flow ids.
        #[arg(required = true)]
        ids: Vec<i64>,
        /// red, orange, yellow, green, cyan, blue, pink, magenta, gray or
        /// #rrggbb; `none` clears it.
        #[arg(long, group = "mark")]
        highlight: Option<String>,
        /// The comment; an empty string clears it.
        #[arg(long, group = "mark")]
        comment: Option<String>,
    },
    /// Decode the bodies of flows recorded before decoded search existed,
    /// so `resp.body~` and full-text search see them decoded. Resumable:
    /// run it again after an interruption.
    Reindex {
        /// Flows per request to the daemon (at most 5000).
        #[arg(long, default_value_t = 500)]
        batch: u32,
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
    /// The request as received, when a hook stage changed it.
    OriginalRequest,
    /// The response as received, when a hook stage changed it.
    OriginalResponse,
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
    /// Stop your proxy listeners (the owner's: the shared ones).
    Stop {
        /// Stop those of this person instead (for a lead).
        #[arg(long, value_name = "NAME")]
        person: Option<String>,
        /// Stop the shared ones (for a lead).
        #[arg(long, conflicts_with = "person")]
        shared: bool,
    },
    /// Show whether the proxy is running and where.
    Status,
    /// With --remote: forward a local loopback port to the remote proxy
    /// (`ssh -N -L`), starting the proxy there if needed, and keep it open
    /// until interrupted. Point any HTTP client at the printed address.
    Forward {
        /// The local end [default: 127.0.0.1 on a free port]. Loopback only.
        #[arg(long)]
        listen: Option<std::net::SocketAddr>,
    },
    /// The saved listener table: several listeners, started with the daemon.
    #[command(subcommand)]
    Listeners(listeners::ListenersCmd),
    /// What the proxy records into History: pause, refused requests,
    /// static assets, the capture limit.
    #[command(subcommand)]
    Logging(logging::LoggingCmd),
    /// Changes made to responses on their way to the client: unhide and
    /// enable form fields, drop limits, strip CSS, objects or JavaScript,
    /// drop Secure from cookies.
    #[command(subcommand, name = "response-mods")]
    ResponseMods(response_mods::ResponseModsCmd),
    /// HTTP version and connections for HTTP/1.x traffic: HTTP/1.0 to the
    /// server or the client, and `Connection: close` on either side.
    #[command(subcommand)]
    Connection(connection::ConnectionCmd),
    /// PwnFox containers: remove the X-PwnFox-Color (or X-PwnFoxy-Color) header the Firefox
    /// extension adds and highlight each flow with its container's colour.
    #[command(subcommand, name = "pwnfox")]
    PwnFox(pwnfox::PwnFoxCmd),
    /// Collaborator Everywhere: inject an out-of-band payload into trust
    /// headers (X-Forwarded-Host, Referer, ...) of in-scope proxy traffic
    /// and catch blind SSRF via the callback. Module off by default.
    #[command(subcommand, name = "collab-everywhere")]
    CollabEverywhere(collab_everywhere::CollabEverywhereCmd),
    /// The user's defaults for new projects: save this project's proxy
    /// settings there; `oxytalon init` copies them into each new project.
    #[command(subcommand)]
    Defaults(defaults::DefaultsCmd),
}

#[derive(Subcommand)]
enum CaCmd {
    /// Show the project CA: subject, SHA-256, validity, imported or generated.
    Show,
    /// Print the CA certificate (PEM), or write it to a file.
    Export {
        #[arg(long)]
        out: Option<PathBuf>,
        /// Also export the CA private key (PKCS#8 PEM) to this new file,
        /// created owner-only. Audited (by certificate hash). Needs --yes:
        /// who has the key can read and change the traffic of every browser
        /// that trusts the CA.
        #[arg(long, value_name = "FILE")]
        key_out: Option<PathBuf>,
        /// Confirm the export of the private key.
        #[arg(long, requires = "key_out")]
        yes: bool,
    },
    /// Use an existing CA instead of the project's own. Managed browsers
    /// must be relaunched afterwards (the leaf key changes too).
    Import {
        /// The CA certificate (PEM).
        #[arg(long)]
        cert: PathBuf,
        /// Its private key: unencrypted PKCS#8 PEM ("BEGIN PRIVATE KEY").
        #[arg(long)]
        key: PathBuf,
    },
    /// Throw away the project CA and leaf key and make new ones. Every
    /// client that trusted the old CA must be given the new one.
    Regenerate {
        /// Confirm: the old CA stops being used at once.
        #[arg(long)]
        yes: bool,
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
    /// The project the command is for, as the envelope names it (`None`
    /// for commands that use no project).
    project: Option<String>,
}

impl Output {
    fn ok<T: Serialize>(&self, data: &T, human: impl FnOnce() -> String) {
        if self.json {
            let mut v = serde_json::json!({ "ok": true, "data": data });
            if let Some(p) = &self.project {
                v["project"] = p.as_str().into();
            }
            println!("{v}");
        } else {
            // Text from targets must not drive the terminal or hide part of
            // what a person reads before they decide; --raw stays exact.
            let text = for_terminal(&human());
            if !text.is_empty() {
                println!("{text}");
            }
        }
    }

    fn err(&self, e: &Error) {
        let hint = format!(
            "{}: run this in a terminal, or give it on standard input with --passphrase-stdin",
            e.message
        );
        let message = match e.code {
            ErrorCode::Locked => &hint,
            _ => &e.message,
        };
        if self.json {
            let mut v =
                serde_json::json!({ "ok": false, "error": { "code": e.code, "message": message } });
            if let Some(p) = &self.project {
                v["project"] = p.as_str().into();
            }
            println!("{v}");
        } else {
            eprintln!("error: {}", for_terminal(message));
        }
    }
}

/// Where the command's project came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProjectFrom {
    /// `--project` or `--remote` on the command line.
    CommandLine,
    /// `OXYTALON_PROJECT` or `OXYTALON_REMOTE`.
    Env(&'static str),
    /// Neither: the current directory.
    CurrentDir,
    /// Neither, and the current directory is no project: the one whose
    /// server runs on this computer.
    Running,
}

impl ProjectFrom {
    fn of(source: Option<clap::parser::ValueSource>, env: &'static str) -> ProjectFrom {
        use clap::parser::ValueSource;
        match source {
            Some(ValueSource::CommandLine) => ProjectFrom::CommandLine,
            Some(ValueSource::EnvVariable) => ProjectFrom::Env(env),
            _ => ProjectFrom::CurrentDir,
        }
    }
}

/// Parse the command line. `--project` and `--remote` exclude each other;
/// one given on the command line wins over the other's environment variable.
fn parse_cli() -> Result<(Cli, ProjectFrom), clap::Error> {
    use clap::parser::ValueSource;
    use clap::{CommandFactory, FromArgMatches};

    let mut cmd = Cli::command();
    let m = cmd.try_get_matches_from_mut(std::env::args_os())?;
    let mut cli = Cli::from_arg_matches(&m)?;
    if cli.entrance.is_some() {
        for other in ["project", "remote"] {
            if m.value_source(other) == Some(ValueSource::CommandLine) {
                return Err(cmd.error(
                    clap::error::ErrorKind::ArgumentConflict,
                    format!("--entrance names the project; --{other} cannot be used with it"),
                ));
            }
        }
        // On the command line it beats both environment variables.
        cli.remote = None;
        return Ok((cli, ProjectFrom::CommandLine));
    }
    if cli.remote.is_some() {
        let project = m.value_source("project");
        let remote = m.value_source("remote");
        let (cl, env) = (
            Some(ValueSource::CommandLine),
            Some(ValueSource::EnvVariable),
        );
        if project == remote {
            let how = if project == env {
                "OXYTALON_PROJECT and OXYTALON_REMOTE are both set"
            } else {
                "--project and --remote cannot be used together"
            };
            return Err(cmd.error(
                clap::error::ErrorKind::ArgumentConflict,
                format!("{how}: a project is either local or remote"),
            ));
        } else if project == cl && remote == env {
            // --project on the command line beats OXYTALON_REMOTE.
            cli.remote = None;
        } else if project == env && remote == cl {
            // --remote on the command line beats OXYTALON_PROJECT.
            cli.project = PathBuf::from(".");
        }
    }
    let from = if cli.remote.is_some() {
        ProjectFrom::of(m.value_source("remote"), "OXYTALON_REMOTE")
    } else {
        ProjectFrom::of(m.value_source("project"), "OXYTALON_PROJECT")
    };
    Ok((cli, from))
}

/// The project as replies name it: the ssh URL of a remote project, else
/// the absolute path of the local one.
fn project_label(cli: &Cli) -> String {
    if let Some(address) = &cli.entrance {
        return address.clone();
    }
    match &cli.remote {
        Some(url) => url.to_string(),
        None => std::path::absolute(&cli.project)
            .unwrap_or_else(|_| cli.project.clone())
            .display()
            .to_string(),
    }
}

/// Whether the command can work through an entrance: `--entrance`, or
/// `--remote` with an entrance's URL (`over_ssh`). The rest needs the
/// project's files or the owner's own channel.
fn works_at_entrance(cmd: &Command, over_ssh: bool) -> bool {
    match cmd {
        Command::Init(_)
        | Command::Encrypt(_)
        | Command::Restore(_)
        | Command::Daemon
        | Command::Stop
        | Command::Lock(_) => false,
        // The other end of `over_ssh`.
        Command::Bridge => !over_ssh,
        // They use the proxy, which is on the daemon's machine.
        Command::Browser { .. } | Command::Proxy(ProxyCmd::Forward { .. }) => over_ssh,
        Command::Accounts(c) => !c.is_for_this_machine(),
        _ => true,
    }
}

/// Whether the command uses a project at all (the codecs and local
/// analyses do not).
fn uses_project(cmd: &Command) -> bool {
    !match cmd {
        Command::Decode(_)
        | Command::Encode(_)
        | Command::AgentConnect { .. }
        | Command::AgentRun { .. }
        | Command::AgentProbe
        | Command::Restore(_)
        | Command::AgentNetwork { .. } => true,
        Command::Sequencer(c) => c.is_local(),
        Command::Compare(c) => c.is_local(),
        Command::Ext(c) => c.is_local(),
        Command::Vuln(c) => c.is_local(),
        _ => false,
    }
}

/// Whether a command that names no project joins the server that runs on this
/// computer, whatever its project: outside a project's directory it would
/// fail otherwise. An AI agent's MCP server started without `--project` is
/// thus always where the person is. Not for what makes a project or decides
/// whether its server runs.
fn joins_running(cli: &Cli, from: ProjectFrom) -> bool {
    from == ProjectFrom::CurrentDir
        && cli.remote.is_none()
        && cli.entrance.is_none()
        && !cli.oneshot
        && uses_project(&cli.command)
        && !matches!(
            cli.command,
            Command::Init(_)
                | Command::Encrypt(_)
                | Command::Daemon
                | Command::Stop
                | Command::Bridge
        )
        && !oxytalon_core::is_project(&cli.project)
}

/// The line that says which project a command reaches when none was named
/// on the command line, or `None` when it is not needed: the command names
/// its project itself (`status`, `init`), runs the daemon, or a person at a
/// terminal ran it from the project they are in.
fn project_notice(cli: &Cli, from: ProjectFrom, interactive: bool) -> Option<String> {
    let source = match from {
        ProjectFrom::CommandLine => return None,
        ProjectFrom::CurrentDir if interactive => return None,
        ProjectFrom::CurrentDir => "the current directory".to_string(),
        ProjectFrom::Env(var) => var.to_string(),
        ProjectFrom::Running => "the server that runs on this computer".to_string(),
    };
    if !uses_project(&cli.command)
        || matches!(
            cli.command,
            Command::Status | Command::Init(_) | Command::Daemon | Command::Bridge
        )
    {
        return None;
    }
    Some(format!(
        "oxytalon: using project {} (from {source}); pass --project to name it",
        project_label(cli)
    ))
}

/// Stack for the thread that parses the command line and runs the command.
const MAIN_STACK: usize = 16 << 20;

fn main() -> ExitCode {
    // Inside an isolated browser's sandbox: no project, no daemon, nothing
    // but passing connections on.
    if std::env::args_os().nth(1).as_deref() == Some(isolate::RELAY_COMMAND.as_ref()) {
        return browser_relay();
    }
    // Windows gives the main thread 1 MiB of stack, too little for clap's
    // derived parser over this many commands plus the command's future.
    std::thread::Builder::new()
        .name("oxytalon".into())
        .stack_size(MAIN_STACK)
        .spawn(cli_main)
        .map_or(ExitCode::FAILURE, |t| t.join().unwrap_or(ExitCode::FAILURE))
}

/// `oxytalon browser-relay LISTEN SOCKET BROWSER ARGS...`, which only
/// [`isolate::prepare`] writes.
fn browser_relay() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(2).collect();
    let run = || match args.as_slice() {
        [listen, socket, command @ ..] => {
            let listen = listen
                .to_str()
                .and_then(|l| l.parse().ok())
                .ok_or_else(|| Error::invalid("not an address to listen on"))?;
            isolate::relay(listen, socket.as_ref(), command)
        }
        _ => Err(Error::invalid("used by `oxytalon browser --isolated` only")),
    };
    match run() {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(e) => {
            eprintln!("oxytalon: {}", e.message);
            ExitCode::FAILURE
        }
    }
}

fn cli_main() -> ExitCode {
    let (mut cli, mut from) = match parse_cli() {
        Ok(parsed) => parsed,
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
                Output {
                    json,
                    project: None,
                }
                .err(&Error::invalid(msg));
                return ExitCode::from(ErrorCode::InvalidArgument.exit_code() as u8);
            }
            e.exit();
        }
    };
    if joins_running(&cli, from) {
        let running = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()
            .and_then(|rt| rt.block_on(oxytalon_api::host::running()));
        if let Some(p) = running {
            cli.project = PathBuf::from(oxytalon_api::host::shown(&p));
            from = ProjectFrom::Running;
        }
    }
    // --raw owns stdout: errors go to stderr only, never into the byte stream.
    let raw = matches!(
        cli.command,
        Command::Flows(FlowsCmd::Show { raw: Some(_), .. })
            | Command::Intercept(InterceptCmd::Show { raw: true, .. })
            | Command::Replay(ReplayCmd::Show { raw: true, .. })
            | Command::Replay(ReplayCmd::Send { raw: true, .. })
            | Command::Approvals(ApprovalsCmd::Show { raw: true, .. })
            | Command::Decode(CodecArgs { raw: true, .. })
            | Command::Encode(CodecArgs { raw: true, .. })
            | Command::Transform(transform::TransformCmd::Expand { raw: true, .. })
            // stdout carries the MCP protocol only.
            | Command::Mcp { .. }
            | Command::AgentConnect { .. }
            // It belongs to the program that is started.
            | Command::AgentRun { .. }
            // stdout carries the daemon's bytes only.
            | Command::Bridge
    ) || matches!(&cli.command, Command::Report { out, .. } if out.as_os_str() == "-")
        || matches!(
            &cli.command,
            Command::Findings(FindingsCmd::Proof { format, .. }) if format == "raw" || format == "curl"
        )
        || matches!(
            &cli.command,
            Command::Findings(FindingsCmd::Attachment { out, .. }) if out == "-"
        )
        || matches!(
            &cli.command,
            Command::Organizer(organizer::OrganizerCmd::Export { out, .. }) if out.as_os_str() == "-"
        )
        || matches!(&cli.command, Command::Notes(cmd) if cmd.raw());
    let out = Output {
        json: (cli.json || !std::io::stdout().is_terminal()) && !raw,
        project: uses_project(&cli.command).then(|| project_label(&cli)),
    };
    let interactive = std::io::stdout().is_terminal() && std::io::stderr().is_terminal();
    if let Some(notice) = project_notice(&cli, from, interactive) {
        eprintln!("{notice}");
    }
    server_log::init(matches!(&cli.command, Command::Daemon));
    let ready = match &cli.command {
        Command::Browser {
            unlock_stdin: true, ..
        } => lock::init_with_token(),
        c => lock::init(
            cli.passphrase_stdin,
            matches!(c, Command::Mcp { .. } | Command::AgentConnect { .. }),
        ),
    };
    if let Err(e) = ready {
        out.err(&e);
        return ExitCode::from(e.code.exit_code() as u8);
    }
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

fn parse_remote(s: &str) -> Result<oxytalon_api::remote::RemoteUrl, String> {
    oxytalon_api::remote::RemoteUrl::parse(s).map_err(|e| e.message)
}

/// The remote project of `--remote`, with its ssh settings.
fn remote_of(cli: &Cli) -> Result<Option<oxytalon_api::remote::Remote>, Error> {
    let Some(url) = cli.remote.clone() else {
        return Ok(None);
    };
    let mut r = oxytalon_api::remote::Remote::new(url);
    if let Some(ssh) = cli.ssh.clone().filter(|p| !p.as_os_str().is_empty()) {
        r.ssh = ssh;
    }
    if let Some(bin) = cli.remote_bin.clone().filter(|b| !b.is_empty()) {
        r.remote_bin = bin;
    }
    r.mode = cli.ssh_mode.parse()?;
    Ok(Some(r))
}

async fn run(cli: Cli, out: &Output) -> Result<ExitCode, Error> {
    // Pure and local: no project, no daemon.
    let cli = match cli.command {
        Command::Decode(a) => return codec_cmd(a, oxytalon_codec::Dir::Decode, out),
        Command::Encode(a) => return codec_cmd(a, oxytalon_codec::Dir::Encode, out),
        Command::AgentConnect { address } => {
            oxytalon_api::doors::connect_stdio(&address).await?;
            // Not by returning: a read of the standard input that is still
            // waiting would keep the process.
            std::process::exit(0);
        }
        Command::AgentRun { address, program } => return agent_run::run(address, &program).await,
        Command::AgentProbe => {
            accounts::probe()?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::AgentNetwork { how, account } => {
            #[cfg(windows)]
            {
                // Setup's script reads what went wrong from here.
                let done = oxytalon_accounts::network::set_filters(how == "close", &account);
                return Ok(done.map_or_else(
                    |e| {
                        println!("{}", e.message);
                        ExitCode::FAILURE
                    },
                    |()| ExitCode::SUCCESS,
                ));
            }
            #[cfg(unix)]
            return Err(Error::invalid(format!(
                "cannot {how} the network of {account} here: this command is for Windows"
            )));
        }
        Command::Sequencer(cmd) if cmd.is_local() => {
            sequencer::analyze_local(cmd, out)?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::Compare(cmd) if cmd.is_local() => {
            compare::compare_local(cmd, out)?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::Vuln(vuln::VulnCmd::Feed(cmd)) if cmd.is_local() => {
            vuln_feed::local(cmd, out)?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::Ext(cmd) if cmd.is_local() => {
            ext::ext_local(cmd, out)?;
            return Ok(ExitCode::SUCCESS);
        }
        _ => cli,
    };
    let over_ssh = cli.remote.as_ref().is_some_and(|u| u.entrance().is_some());
    if (cli.entrance.is_some() || over_ssh) && !works_at_entrance(&cli.command, over_ssh) {
        return Err(Error::invalid(if over_ssh {
            "init, daemon, stop, bridge, lock and accounts setup|check|delete are for the \
             account that the project belongs to; they do not work through an entrance"
        } else {
            "init, encrypt, daemon, stop, browser, lock, proxy forward and accounts \
             setup|check|delete do not work with --entrance"
        }));
    }
    if cli.remote.is_some() && cli.oneshot {
        return Err(Error::invalid(
            "--oneshot runs the engine in this process; it cannot be used with --remote",
        ));
    }
    if !cli.oneshot {
        return dispatch(cli, out, None).await;
    }
    if matches!(
        cli.command,
        Command::Init(_)
            | Command::Encrypt(_)
            | Command::Restore(_)
            | Command::Daemon
            | Command::Stop
            | Command::Events(_)
            | Command::Proxy(ProxyCmd::Start { .. })
            | Command::Flows(FlowsCmd::Tail { .. })
            | Command::Logger(logger::LoggerCmd::Tail { .. })
            | Command::Search(search::SearchCmd::Find { watch: true, .. })
            | Command::Intercept(_)
            | Command::Mcp { .. }
            | Command::Approvals(_)
            | Command::Browser { .. }
            | Command::Bridge
            | Command::Proxy(ProxyCmd::Forward { .. })
    ) {
        return Err(Error::invalid(
            "--oneshot works with commands that query or change the project, not with init, encrypt, daemon, stop, events, flows tail, logger tail, search find --watch, intercept, mcp, approvals, browser, bridge or proxy forward",
        ));
    }
    // The engine ends with this process: a job must finish before it does.
    let mut cli = cli;
    fuzz::wait_in_oneshot(&mut cli.command);
    if let Command::Templates(t) = &mut cli.command {
        templates::wait_in_oneshot(t);
    }
    if let Command::Sequencer(cmd) = &mut cli.command {
        sequencer::wait_in_oneshot(cmd);
    }
    let oneshot = oxytalon_api::in_process_with(&cli.project, system_scope(), lock::keys()).await?;
    let result = dispatch(cli, out, Some(oneshot.client.clone())).await;
    oneshot.finish().await;
    result
}

/// How long `browser --hold` goes on trying to remove the profile of a
/// browser that has exited.
const HOLD_CLEANUP: std::time::Duration = std::time::Duration::from_secs(60);
/// How long it looks whether a helper process writes the profile again.
const HOLD_WATCH: std::time::Duration = std::time::Duration::from_secs(5);

/// `browser --hold`: open a linked browser and stay until it exits. The two
/// lines are what `oxytalon_browser::holder` reads. Whoever started this may
/// be gone by the second, so failing to write it is no error.
async fn hold_browser(c: &mut Client, opts: &oxytalon_browser::Options) -> Result<ExitCode, Error> {
    use std::io::Write;
    fn say(data: serde_json::Value) {
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(
            stdout,
            "{}",
            serde_json::json!({ "ok": true, "data": data })
        );
        let _ = stdout.flush();
    }
    let running = oxytalon_browser::open(c, opts).await?;
    let launched = running.launched().clone();
    say(serde_json::json!({ "launched": launched, "waited": false }));
    let exited = tokio::task::spawn_blocking(move || running.wait())
        .await
        .map_err(|e| Error::internal(e.to_string()))??;
    say(serde_json::json!({ "launched": launched, "waited": true, "exited": exited }));
    // Nobody waits for this process any more, so it can be patient with helper
    // processes of a browser that was killed. A profile that stays even so
    // goes with a later launch.
    let _ = tokio::task::spawn_blocking(move || {
        let dir = std::path::Path::new(&launched.profile_dir);
        oxytalon_browser::profile::remove_for_good(dir, HOLD_CLEANUP, HOLD_WATCH)
    })
    .await;
    Ok(ExitCode::SUCCESS)
}

/// Run one command. `oneshot` is an in-process client; otherwise the daemon is used.
async fn dispatch(cli: Cli, out: &Output, oneshot: Option<Client>) -> Result<ExitCode, Error> {
    let project = cli.project.clone();
    let start = !cli.no_start;
    let remote = remote_of(&cli)?;
    let expect = cli.expect_engagement.clone();
    let label = project_label(&cli);
    let entrance = cli.entrance.clone();
    let over_ssh = cli.remote.as_ref().is_some_and(|u| u.entrance().is_some());
    let client = async || {
        if let Some(address) = &entrance {
            let mut c = oxytalon_api::connect_entrance(address).await?;
            if let Some(want) = &expect {
                expect_engagement(&mut c, want, &label).await?;
            }
            return Ok(c);
        }
        let mut c = match (oneshot, &remote) {
            (Some(c), _) => c,
            (None, Some(r)) => remote_client(r, start).await?,
            (None, None) => client(&project, start).await?,
        };
        if let Some(want) = &expect {
            expect_engagement(&mut c, want, &label).await?;
        }
        if !over_ssh {
            lock::keep_alive(&c);
        }
        Ok::<_, Error>(c)
    };
    if let Some(r) = &remote {
        match &cli.command {
            Command::Daemon => {
                return Err(Error::invalid(
                    "`daemon` runs only on the machine that holds the project; with --remote, \
                     the daemon is started over ssh by any other command (or run \
                     `oxytalon --project P daemon` on the remote host)",
                ));
            }
            Command::Encrypt(_) => {
                return Err(Error::invalid(format!(
                    "`encrypt` runs on the machine that holds the project, with the daemon \
                     stopped: log in on {} and run `oxytalon --project {} encrypt`",
                    r.url.host_label(),
                    r.url.path
                )));
            }
            Command::Restore(_) => {
                return Err(Error::invalid(format!(
                    "`restore` makes a project on the computer it runs on: log in on {} and \
                     run it there",
                    r.url.host_label()
                )));
            }
            Command::Bridge => {
                return Err(Error::invalid(
                    "`bridge` is for the remote host, not --remote",
                ));
            }
            Command::Init(m) => {
                if m.no_defaults {
                    return Err(Error::invalid(
                        "--no-defaults is not passed over ssh: the remote host's own \
                         defaults file (if any) is applied",
                    ));
                }
                if !m.is_default() {
                    return Err(Error::invalid(
                        "module choices are not passed over ssh: run init, then \
                         `oxytalon --remote ... modules enable|disable`",
                    ));
                }
                let data = r.init(m.cipher().map(|c| c.name())).await?;
                out.ok(&data, || {
                    format!(
                        "created project in {} on {}",
                        data["project"].as_str().unwrap_or(&r.url.path),
                        r.url.host_label()
                    ) + &secrets::new_key_note(&data["key"])
                });
                return Ok(ExitCode::SUCCESS);
            }
            Command::Stop => {
                match oxytalon_api::connect_remote(r, lock::keys()).await {
                    Ok(mut c) => {
                        c.shutdown(pb::ShutdownRequest {}).await.map_err(st)?;
                        out.ok(&serde_json::json!({ "stopped": true }), || {
                            "daemon stopped".into()
                        });
                    }
                    Err(e) if e.code == ErrorCode::NotFound => out
                        .ok(&serde_json::json!({ "stopped": false }), || {
                            "no daemon was running".into()
                        }),
                    Err(e) => return Err(e),
                }
                return Ok(ExitCode::SUCCESS);
            }
            _ => {}
        }
    }
    match cli.command {
        // Run in `run`, before any project is touched.
        Command::Decode(_)
        | Command::Encode(_)
        | Command::AgentConnect { .. }
        | Command::AgentRun { .. }
        | Command::AgentProbe
        | Command::AgentNetwork { .. } => {
            return Err(Error::internal("this command runs without a daemon"));
        }
        Command::Bridge => {
            match &cli.entrance {
                Some(address) => oxytalon_api::bridge_entrance(address).await?,
                None => oxytalon_api::bridge_stdio(&project).await?,
            }
            // As for agent-connect: a read that is still waiting must not
            // keep a connection open that the daemon has ended.
            std::process::exit(0);
        }
        Command::Proxy(ProxyCmd::Forward { listen }) => {
            let Some(r) = &remote else {
                return Err(Error::invalid(
                    "`proxy forward` forwards a remote project's proxy; use it with --remote \
                     (a local proxy is reached directly at the address `proxy status` shows)",
                ));
            };
            let mut c = client().await?;
            let (reported, started) = oxytalon_browser::ensure_proxy(&mut c).await?;
            let target = oxytalon_api::remote::forward_target(&reported)?;
            let mut fwd = r.forward(target, listen).await?;
            let info = serde_json::json!({
                "listen": fwd.local().to_string(),
                "remote_proxy": target.to_string(),
                "proxy_started": started,
                "remote": r.url.to_string(),
            });
            // Printed now (the command runs until interrupted), one JSON line.
            out.ok(&info, || {
                format!(
                    "proxy on {} forwarded to {} (remote {}{})\nkeep this running; Ctrl-C stops the forward",
                    r.url.host_label(),
                    fwd.local(),
                    target,
                    if started { ", started for this forward" } else { "" }
                )
            });
            tokio::select! {
                e = fwd.closed() => return Err(e),
                // Ctrl-C or SIGTERM: end ssh too (dropping `fwd`).
                _ = oxytalon_api::stop_signal() => {}
            }
        }
        Command::Init(m) => {
            let (choice, defaults) = (m.choice(), !m.no_defaults);
            let (store, applied, key) = if let Some(cipher) = m.cipher() {
                let (store, applied, key) = oxytalon_core::init_encrypted(
                    &project,
                    &choice,
                    defaults,
                    cipher,
                    oxytalon_core::keys::KeyPlace::default(),
                )
                .map_err(secrets::without_a_key)?;
                (store, applied, Some(key))
            } else {
                let (store, applied) = oxytalon_core::init_project(&project, &choice, defaults)?;
                (store, applied, None)
            };
            let mut data = serde_json::json!({ "project": store });
            if let Some(k) = key {
                data["key"] = serde_json::to_value(k).unwrap_or_default();
                if m.cipher().is_some_and(|c| c.is_slow_here()) {
                    data["key"]["note"] = secrets::SLOW_CIPHER.into();
                }
            }
            if let Some(a) = &applied {
                data["defaults"] = serde_json::to_value(a).unwrap_or_default();
            }
            out.ok(&data, || {
                let mut s = format!("created project in {}", store.display());
                if let Some(a) = applied.as_ref().filter(|a| a.found) {
                    let names: Vec<&str> = a.applied.iter().map(|s| s.as_str()).collect();
                    if !names.is_empty() {
                        s.push_str(&format!(
                            "\ndefaults applied from {}: {}",
                            a.file.as_deref().unwrap_or(""),
                            names.join(", ")
                        ));
                    }
                    for k in &a.skipped {
                        s.push_str(&format!("\ndefaults: {} skipped: {}", k.section, k.reason));
                    }
                }
                s.push_str(&secrets::new_key_note(&data["key"]));
                s
            });
        }
        Command::Encrypt(args) => encrypt::encrypt(args, &project, out).await?,
        Command::Backup(args) => backup::backup(args, &mut client().await?, out).await?,
        Command::Restore(args) => backup::restore(args, out).await?,
        Command::Daemon => {
            let agents = oxytalon_mcp::serve_agents();
            oxytalon_api::serve_with(&project, system_scope(), Some(agents)).await?;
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
        Command::Who => together::who(&mut client().await?, out).await?,
        Command::Accounts(cmd) => {
            if cmd.is_for_this_machine() && (remote.is_some() || cli.oneshot) {
                return Err(Error::invalid(
                    "this changes or tries accounts of the machine that holds the project: run \
                     it there, without --remote and --oneshot",
                ));
            }
            let server = cli.remote.as_ref();
            return accounts::accounts(cmd, client, &project, server, out).await;
        }
        Command::Lock(cmd) => lock::lock(cmd, &mut client().await?, out).await?,
        Command::Stop => match oxytalon_api::connect_with(&project, lock::keys()).await {
            Ok(mut c) => {
                c.shutdown(pb::ShutdownRequest {}).await.map_err(st)?;
                // An open connection keeps the daemon from ending.
                drop(c);
                wait_until_gone(&project).await;
                out.ok(&serde_json::json!({ "stopped": true }), || {
                    "daemon stopped".into()
                });
            }
            Err(e) if e.code == ErrorCode::PermissionDenied => return Err(e),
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
                if r.overridden {
                    s += "  (hostname resolution override)";
                }
                if !r.upstream.is_empty() {
                    s += &format!("  via {}", r.upstream);
                }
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
        Command::Browser {
            browser,
            mut url,
            flow,
            replay,
            response,
            browser_session,
            print_link,
            wait,
            no_link,
            isolated,
            hold,
            unlock_stdin: _,
            browser_args,
        } => {
            let stored = flow.is_some() || replay.is_some();
            if !stored && (response || browser_session || print_link) {
                return Err(Error::invalid(
                    "--response, --browser-session and --print-link go with --flow or --replay",
                ));
            }
            if hold && remote.is_some() {
                return Err(Error::invalid("--hold is for a project on this machine"));
            }
            let mut c = client().await?;
            if stored {
                let json = serde_json::json!({
                    "flow": flow,
                    "replay": replay,
                    "what": if response { "response" } else { "request" },
                    "cookies": if browser_session { "browser" } else { "request" },
                    // A remote project's browser is linked where it runs.
                    "link_only": print_link,
                    // One that is open may not be isolated.
                    "new_browser": isolated,
                })
                .to_string();
                let r = c
                    .open_in_browser(pb::DomJsonRequest { json })
                    .await
                    .map_err(st)?;
                let v: serde_json::Value = serde_json::from_str(&r.into_inner().json)
                    .map_err(|e| Error::internal(e.to_string()))?;
                for n in v["notes"].as_array().into_iter().flatten() {
                    eprintln!("note: {}", n.as_str().unwrap_or_default());
                }
                let link = v["link"].as_str().unwrap_or_default().to_string();
                if print_link || !v["opened"].is_null() {
                    out.ok(&v, || match v["opened"]["name"].as_str() {
                        Some(name) => format!("opened in {name}"),
                        None => link,
                    });
                    return Ok(ExitCode::SUCCESS);
                }
                url = Some(link);
            }
            // A remote proxy is reached through an ssh forward that lives in
            // this process, so the command waits for the browser.
            let wait = wait || remote.is_some();
            let link = !no_link && !oxytalon_browser::args::is_one_shot(&browser_args);
            let opts = oxytalon_browser::Options {
                browser,
                url,
                extra_args: browser_args,
                detach: !wait && !hold,
                // The CLI reaches a local daemon over its socket or pipe.
                daemon_is_local: remote.is_none(),
                remote: remote.clone(),
                link,
                isolated,
                helper: std::env::current_exe().ok(),
            };
            if hold {
                return hold_browser(&mut c, &opts).await;
            }
            let summarize = |launched: &oxytalon_browser::Launched| {
                let mut text = format!(
                    "{} ({})
profile  {}
proxy    {}{}
pid      {}",
                    launched.browser.name,
                    launched.browser.path.display(),
                    launched.profile_dir.display(),
                    launched.proxy,
                    if launched.proxy_started {
                        " (started for this browser)"
                    } else {
                        ""
                    },
                    launched.pid,
                );
                if let Some(by) = &launched.isolation {
                    text.push_str(&format!("\nisolated by {by}"));
                }
                for n in &launched.isolation_notes {
                    text.push_str(&format!("\nnote: {n}"));
                }
                text
            };
            if !wait && link {
                // Checked here first, for an error in this process's words.
                oxytalon_browser::args::check_extra(&opts.extra_args)?;
                let exe = std::env::current_exe()
                    .map_err(|e| Error::internal(format!("cannot find this program: {e}")))?;
                let project = std::path::absolute(&project).unwrap_or(project);
                // Asked for here: the holder has no terminal.
                lock::state(&mut c, true).await?;
                let token = lock::keys().token();
                let holder = tokio::task::spawn_blocking(move || {
                    oxytalon_browser::holder::Holder::open(&exe, &project, &opts, token.as_deref())
                })
                .await
                .map_err(|e| Error::internal(e.to_string()))??;
                let launched = holder.launched();
                out.ok(
                    &serde_json::json!({ "launched": launched, "waited": false }),
                    || {
                        format!(
                            "{}
the profile is removed when the browser exits",
                            summarize(launched)
                        )
                    },
                );
                return Ok(ExitCode::SUCCESS);
            }
            let running = oxytalon_browser::open(&mut c, &opts).await?;
            let launched = running.launched().clone();
            let summary = summarize(&launched);
            if !wait {
                running.detach();
                out.ok(
                    &serde_json::json!({ "launched": launched, "waited": false }),
                    || {
                        format!(
                            "{summary}
the profile is removed by a later `oxytalon browser` once this browser has exited"
                        )
                    },
                );
                return Ok(ExitCode::SUCCESS);
            }
            if !out.json {
                eprintln!(
                    "{summary}
waiting for the browser to exit..."
                );
            }
            // The ssh forward of a remote proxy is held here, so a stop
            // signal can end it (a process killed by a signal runs no
            // destructors and would leave ssh running).
            let mut running = running;
            let forward = running.take_forward();
            let waiter = tokio::task::spawn_blocking(move || running.wait());
            let exited = tokio::select! {
                r = waiter => r.map_err(|e| Error::internal(e.to_string()))??,
                _ = oxytalon_api::stop_signal(), if forward.is_some() => {
                    drop(forward);
                    // Let the forward's task kill ssh, then leave without
                    // waiting for the browser.
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    out.err(&Error::internal(if launched.linked {
                        "interrupted: the proxy forward and the browser are closed; the profile \
                         is removed by a later `oxytalon browser`"
                    } else {
                        "interrupted: the proxy forward is closed; the browser keeps running without it"
                    }));
                    std::process::exit(1);
                }
            };
            drop(forward);
            out.ok(
                &serde_json::json!({ "launched": launched, "waited": true, "exited": exited }),
                || match &exited.cleanup_error {
                    None => "browser exited; profile removed".into(),
                    Some(e) => format!("browser exited; profile not removed yet ({e})"),
                },
            );
        }
        Command::Proxy(ProxyCmd::Logging(cmd)) => {
            logging::logging(cmd, &mut client().await?, out).await?
        }
        Command::Proxy(ProxyCmd::Defaults(cmd)) => {
            defaults::defaults(cmd, &mut client().await?, out).await?
        }
        Command::Proxy(ProxyCmd::Connection(cmd)) => {
            connection::connection(cmd, &mut client().await?, out).await?
        }
        Command::Proxy(ProxyCmd::CollabEverywhere(cmd)) => {
            collab_everywhere::collab_everywhere(cmd, &mut client().await?, out).await?
        }
        Command::Proxy(ProxyCmd::PwnFox(cmd)) => {
            pwnfox::pwnfox(cmd, &mut client().await?, out).await?
        }
        Command::Proxy(ProxyCmd::ResponseMods(cmd)) => {
            response_mods::response_mods(cmd, &mut client().await?, out).await?
        }
        Command::Proxy(ProxyCmd::Listeners(cmd)) => {
            listeners::listeners(cmd, &mut client().await?, out).await?
        }
        Command::Proxy(ProxyCmd::Stop { person, shared }) => {
            let r = client()
                .await?
                .stop_proxy(pb::StopProxyRequest {
                    person: if shared { Some(String::new()) } else { person },
                })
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
                if r.running && r.listening.len() > 1 {
                    format!("proxy listening on {}", r.listening.join(", "))
                } else if r.running {
                    format!("proxy listening on {}", r.listen)
                } else {
                    "proxy not running".into()
                }
            });
        }
        Command::Ca(CaCmd::Show) => {
            let i = client()
                .await?
                .get_ca_info(pb::GetCaInfoRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&ca_info_json(&i), || ca_info_text(&i));
        }
        Command::Ca(CaCmd::Export {
            out: file,
            key_out,
            yes,
        }) => {
            if key_out.is_some() && !yes {
                return Err(Error::invalid(
                    "who has the CA's private key can read and change the traffic of every \
                     browser that trusts it: add --yes to export it",
                ));
            }
            let mut c = client().await?;
            let pem = match &key_out {
                Some(key_path) => {
                    let r = c
                        .export_ca_key(pb::ExportCaKeyRequest { confirm: yes })
                        .await
                        .map_err(st)?
                        .into_inner();
                    write_new_private(key_path, r.key_pem.as_bytes())?;
                    r.cert_pem
                }
                None => {
                    c.ca_certificate(pb::CaCertificateRequest {})
                        .await
                        .map_err(st)?
                        .into_inner()
                        .pem
                }
            };
            match file {
                Some(path) => {
                    std::fs::write(&path, &pem)
                        .map_err(|e| Error::internal(format!("{}: {e}", path.display())))?;
                    out.ok(
                        &serde_json::json!({ "written": path, "key_written": key_out }),
                        || match &key_out {
                            Some(k) => format!(
                                "CA certificate written to {}, private key to {}",
                                path.display(),
                                k.display()
                            ),
                            None => format!("CA certificate written to {}", path.display()),
                        },
                    );
                }
                // The PEM itself, so it can be piped, even when stdout is not a terminal.
                None => {
                    print!("{pem}");
                    if let Some(k) = &key_out {
                        eprintln!("CA private key written to {}", k.display());
                    }
                }
            }
        }
        Command::Ca(CaCmd::Import { cert, key }) => {
            let read = |p: &PathBuf| {
                std::fs::read_to_string(p)
                    .map_err(|e| Error::invalid(format!("{}: {e}", p.display())))
            };
            let (cert_pem, key_pem) = (read(&cert)?, read(&key)?);
            let i = client()
                .await?
                .import_ca(pb::ImportCaRequest { cert_pem, key_pem })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&ca_info_json(&i), || {
                format!(
                    "{}\nRelaunch managed browsers and give clients the new CA.",
                    ca_info_text(&i)
                )
            });
        }
        Command::Ca(CaCmd::Regenerate { yes }) => {
            if !yes {
                return Err(Error::invalid(
                    "regenerating replaces the project CA at once; run again with --yes",
                ));
            }
            let i = client()
                .await?
                .regenerate_ca(pb::RegenerateCaRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&ca_info_json(&i), || {
                format!(
                    "{}\nRelaunch managed browsers and give clients the new CA.",
                    ca_info_text(&i)
                )
            });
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
        Command::Sitemap {
            host,
            under,
            depth,
            filter,
            limit,
            after,
        } => {
            let mut c = client().await?;
            let r = c
                .site_map(pb::SiteMapRequest {
                    filter,
                    host: host.unwrap_or_default(),
                    under,
                    depth,
                    limit,
                    after,
                    max_flows: 0,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_sitemap(&r));
        }
        Command::Flows(FlowsCmd::Query {
            expr,
            limit,
            after,
            oldest_first,
            sort,
            headers,
            credentials,
        }) => {
            let mut c = client().await?;
            let r = c
                .query_flows(pb::QueryFlowsRequest {
                    query: expr.join(" "),
                    limit,
                    after_id: after,
                    oldest_first,
                    headers,
                    sort,
                    by_id: false,
                    hide_credentials: !credentials.include,
                })
                .await
                .map_err(st)?
                .into_inner();
            hidden::told(r.hidden.as_ref());
            out.ok(&r, || human_flows(&r));
        }
        Command::Flows(FlowsCmd::Show {
            id,
            raw: Some(part),
            decoded,
            ..
        }) => {
            let mut c = client().await?;
            write_raw(&mut c, id, part, decoded).await?;
        }
        Command::Flows(FlowsCmd::Show {
            id,
            raw: None,
            max_bytes,
            decoded,
            credentials,
        }) => {
            let mut c = client().await?;
            let r = c
                .get_flow(pb::GetFlowRequest {
                    id,
                    max_bytes,
                    offset: 0,
                    decoded,
                    hide_credentials: !credentials.include,
                })
                .await
                .map_err(st)?
                .into_inner();
            hidden::told(r.hidden.as_ref());
            let f = r.flow.unwrap_or_default();
            out.ok(&f, || human_flow(&f));
        }
        Command::Flows(FlowsCmd::Mark {
            ids,
            highlight,
            comment,
        }) => {
            let mut c = client().await?;
            let r = c
                .mark_flows(pb::MarkFlowsRequest {
                    ids: ids.clone(),
                    highlight,
                    comment,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || match ids.len() as u64 - r.marked {
                0 => format!("marked {} flow(s)", r.marked),
                n => format!("marked {} flow(s); {n} not found", r.marked),
            });
        }
        Command::Flows(FlowsCmd::Source(a)) => source::source(a, &mut client().await?, out).await?,
        Command::Flows(FlowsCmd::Reflections { id }) => {
            reflections::reflections(id, &mut client().await?, out).await?
        }
        Command::Flows(FlowsCmd::Grep(a)) => grep::grep(a, &mut client().await?, out).await?,
        Command::Flows(FlowsCmd::Reindex { batch }) => {
            let mut c = client().await?;
            let mut total = pb::ReindexFlowsReply::default();
            loop {
                let r = c
                    .reindex_flows(pb::ReindexFlowsRequest { max_flows: batch })
                    .await
                    .map_err(st)?
                    .into_inner();
                total.processed += r.processed;
                total.reindexed += r.reindexed;
                total.remaining = r.remaining;
                if !out.json && r.processed > 0 {
                    eprintln!(
                        "decoded {} flows ({} reindexed), {} to go",
                        total.processed, total.reindexed, r.remaining
                    );
                }
                if r.remaining == 0 || r.processed == 0 {
                    break;
                }
            }
            out.ok(&total, || {
                format!(
                    "{} flows decoded, {} full-text entries updated, {} remaining",
                    total.processed, total.reindexed, total.remaining
                )
            });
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
        Command::Intercept(cmd) => intercept(cmd, &mut client().await?, out).await?,
        Command::Mcp {
            agent_name,
            approval_wait,
        } => {
            let server = oxytalon_mcp::Server::new(
                client().await?,
                oxytalon_mcp::Options {
                    agent_name,
                    approval_wait: Duration::from_secs(approval_wait),
                    ..Default::default()
                },
            )?;
            tracing::info!("MCP server on stdio");
            oxytalon_mcp::serve_stdio(std::sync::Arc::new(server))
                .await
                .map_err(|e| Error::internal(format!("stdio: {e}")))?;
        }
        Command::Approvals(cmd) => approvals(cmd, &mut client().await?, out).await?,
        Command::Agent(cmd) => agent(cmd, &mut client().await?, out).await?,
        Command::Findings(cmd) => findings(cmd, &mut client().await?, out).await?,
        Command::Checks(cmd) => checks(cmd, &mut client().await?, out).await?,
        Command::Scan(cmd) => scan(cmd, &mut client().await?, out).await?,
        Command::Report {
            format,
            out: file,
            filter,
            min_tier,
        } => {
            report(
                &format,
                &file,
                &filter,
                &min_tier,
                &mut client().await?,
                out,
            )
            .await?
        }
        Command::Rules(cmd) => rules(cmd, &mut client().await?, out).await?,
        Command::Wsrules(cmd) => wsrules(cmd, &mut client().await?, out).await?,
        Command::Replay(cmd) => replay(cmd, &mut client().await?, out).await?,
        Command::Fuzz(cmd) => fuzz::fuzz(cmd, &mut client().await?, out).await?,
        Command::Race(args) => fuzz::race(args, &mut client().await?, out).await?,
        Command::Script(args) => fuzz::script(args, &mut client().await?, out).await?,
        Command::Pools(cmd) => pools::pools(cmd, &mut client().await?, out).await?,
        Command::Payloads(cmd) => payloads::payloads(cmd, &mut client().await?, out).await?,
        Command::Active(cmd) => active::active(cmd, &mut client().await?, out).await?,
        Command::Smuggle(cmd) => smuggle::smuggle(cmd, &mut client().await?, out).await?,
        Command::Upload(cmd) => upload::upload(cmd, &mut client().await?, out).await?,
        Command::Crawl(cmd) => crawl::crawl(cmd, &mut client().await?, out).await?,
        Command::Discover(cmd) => discover::discover(cmd, &mut client().await?, out).await?,
        Command::Dom(cmd) => dom::dom(cmd, &mut client().await?, out).await?,
        Command::Panes(cmd) => panes::panes(cmd, &mut client().await?, out).await?,
        Command::Secrets(cmd) => secrets::secrets(cmd, &mut client().await?, out).await?,
        Command::Pipe(cmd) => pipe::pipe(cmd, &mut client().await?, out).await?,
        Command::Console(cmd) => console::console(cmd, &mut client().await?, out).await?,
        Command::Search(cmd) => search::search(cmd, &mut client().await?, out).await?,
        Command::Mine(cmd) => mine::mine(cmd, &mut client().await?, out).await?,
        Command::Playbook(cmd) => playbook::playbook(cmd, &mut client().await?, out).await?,
        Command::Sequencer(cmd) => sequencer::sequencer(cmd, &mut client().await?, out).await?,
        Command::Compare(cmd) => compare::compare(cmd, &mut client().await?, out).await?,
        Command::Access(cmd) => access::access(cmd, &mut client().await?, out).await?,
        Command::Import(cmd) => import::import(cmd, &mut client().await?, out).await?,
        Command::Ws(cmd) => ws::ws(cmd, &mut client().await?, out).await?,
        Command::Templates(cmd) => templates::templates(cmd, &mut client().await?, out).await?,
        Command::Wordlists(cmd) => wordlists::wordlists(cmd, &mut client().await?, out).await?,
        Command::Highlight(cmd) => highlight::highlight(cmd, &mut client().await?, out).await?,
        Command::Extracts(a) => highlight::extracts(a, &mut client().await?, out).await?,
        Command::Oast(cmd) => oast::oast(cmd, &mut client().await?, out).await?,
        Command::Organizer(cmd) => organizer::organizer(cmd, &mut client().await?, out).await?,
        Command::Notes(cmd) => notes::notes(cmd, &mut client().await?, out).await?,
        Command::Logger(cmd) => logger::logger(cmd, &mut client().await?, out).await?,
        Command::Workflow(cmd) => workflow::workflow(cmd, &mut client().await?, out).await?,
        Command::Auth(cmd) => auth::auth(cmd, &mut client().await?, out).await?,
        Command::Vuln(cmd) => vuln::vuln(cmd, &mut client().await?, out).await?,
        Command::Js(cmd) => js::js(cmd, &mut client().await?, out).await?,
        Command::Api(cmd) => api::api(cmd, &mut client().await?, out).await?,
        Command::Grpc(cmd) => grpc::grpc(cmd, &mut client().await?, out).await?,
        Command::Transform(cmd) => transform::transform(cmd, &mut client().await?, out).await?,
        Command::Modules(cmd) => modules::modules(cmd, &mut client().await?, out).await?,
        Command::Network(cmd) => network::network(cmd, &mut client().await?, out).await?,
        Command::Ext(cmd) => ext::ext(cmd, &mut client().await?, out).await?,
        Command::Session(cmd) => session::session(cmd, &mut client().await?, out).await?,
        Command::Diff { a, b, request, raw } => {
            let r = client()
                .await?
                .diff_flows(pb::DiffFlowsRequest { a, b, request, raw })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_diff(&r));
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn intercept(cmd: InterceptCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        InterceptCmd::On {
            filter,
            responses,
            websockets,
            whose,
        } => {
            let filter = filter.join(" ");
            let r = c
                .set_intercept(pb::InterceptSettings {
                    enabled: true,
                    filter: (!filter.trim().is_empty()).then_some(filter),
                    responses,
                    websockets,
                    person: whose.person(),
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_intercept(&r, None));
        }
        InterceptCmd::Off(whose) => {
            let person = whose.person();
            let held = c
                .list_intercepted(pb::ListInterceptedRequest {
                    person: person.clone(),
                })
                .await
                .map_err(st)?
                .into_inner()
                .items
                .len();
            let r = c
                .set_intercept(pb::InterceptSettings {
                    person,
                    ..Default::default()
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                format!(
                    "{}; {held} held message(s) forwarded unchanged",
                    human_intercept(&r, None)
                )
            });
        }
        InterceptCmd::Status(whose) => {
            let person = whose.person();
            let r = c
                .get_intercept(pb::GetInterceptRequest {
                    person: person.clone(),
                })
                .await
                .map_err(st)?
                .into_inner();
            let held = c
                .list_intercepted(pb::ListInterceptedRequest { person })
                .await
                .map_err(st)?
                .into_inner()
                .items
                .len();
            out.ok(&serde_json::json!({ "settings": r, "held": held }), || {
                human_intercept(&r, Some(held))
            });
        }
        InterceptCmd::Rules(cmd) => intercept_rules::rules(cmd, c, out).await?,
        InterceptCmd::List(whose) => {
            let r = c
                .list_intercepted(pb::ListInterceptedRequest {
                    person: whose.person(),
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_held(&r.items));
        }
        InterceptCmd::Show { id, raw, decoded } => {
            let item = c
                .get_intercepted(pb::GetInterceptedRequest { id, decoded })
                .await
                .map_err(st)?
                .into_inner();
            if raw {
                use std::io::Write;
                let mut stdout = std::io::stdout().lock();
                stdout
                    .write_all(if decoded {
                        &item.decoded_raw
                    } else {
                        &item.raw
                    })
                    .and_then(|_| stdout.flush())
                    .map_err(|e| Error::internal(format!("stdout: {e}")))?;
            } else {
                out.ok(&item, || {
                    let (bytes, marker) = match &item.decoding {
                        Some(d) if decoded => (
                            &item.decoded_raw,
                            format!("\n[body decoded: {}]", decoding_summary(d)),
                        ),
                        _ => (&item.raw, String::new()),
                    };
                    let text = if item.websocket {
                        crate::ws::one_line(&item.method, bytes)
                    } else {
                        String::from_utf8_lossy(bytes).into_owned()
                    };
                    format!(
                        "{}{marker}\n\n{text}",
                        human_held(std::slice::from_ref(&item))
                    )
                });
            }
        }
        InterceptCmd::Forward {
            ids,
            all,
            raw,
            hold_response,
            whose,
            ..
        } if all || ids.len() > 1 => {
            if raw.is_some() {
                return Err(Error::invalid("--raw edits one message; give one id"));
            }
            if hold_response {
                return Err(Error::invalid(
                    "--hold-response is for one message; give one id",
                ));
            }
            release_held(c, out, ids, all.then_some(whose), false).await?;
        }
        InterceptCmd::Drop { ids, all, whose } if all || ids.len() > 1 => {
            release_held(c, out, ids, all.then_some(whose), true).await?;
        }
        InterceptCmd::Forward {
            ids,
            all: _,
            raw,
            update_content_length,
            decoded,
            hold_response,
            whose: _,
        } => {
            let id = ids[0];
            let raw = match raw {
                None => None,
                Some(p) if p.as_os_str() == "-" => {
                    use std::io::Read;
                    let mut buf = Vec::new();
                    std::io::stdin()
                        .read_to_end(&mut buf)
                        .map_err(|e| Error::invalid(format!("stdin: {e}")))?;
                    Some(buf)
                }
                Some(p) => Some(
                    std::fs::read(&p)
                        .map_err(|e| Error::invalid(format!("{}: {e}", p.display())))?,
                ),
            };
            let edited = raw.is_some();
            let item = c
                .forward_intercepted(pb::ForwardInterceptedRequest {
                    id,
                    raw,
                    update_content_length,
                    decoded,
                    hold_response,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&item, || {
                format!(
                    "{} {id} forwarded{}{}",
                    item.direction,
                    if edited { " with your edits" } else { "" },
                    if hold_response {
                        "; its response will be held"
                    } else {
                        ""
                    }
                )
            });
        }
        InterceptCmd::Drop { ids, .. } => {
            let id = ids[0];
            let item = c
                .drop_intercepted(pb::DropInterceptedRequest { id })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&item, || format!("{} {id} dropped", item.direction));
        }
    }
    Ok(())
}

/// Message bytes with a bar before every line, so none of them can pass for
/// a line of the approval.
fn quoted(b: &[u8]) -> String {
    String::from_utf8_lossy(b)
        .split('\n')
        .map(|l| format!("  | {}", visible_line(l.strip_suffix('\r').unwrap_or(l))))
        .collect::<Vec<_>>()
        .join("\n")
}

fn human_approval(a: &pb::Approval) -> String {
    let mut s = format!(
        "#{} {} {} by {}: {}",
        a.id,
        a.state,
        a.action,
        a.actor,
        visible_line(&a.summary)
    );
    if let Some(t) = &a.target {
        s.push_str(&format!("\n  target: {}", visible_line(t)));
    }
    if let Some(why) = a.not_yours.as_ref().filter(|_| a.state == "pending") {
        s.push_str(&format!("\n  not yours to decide: {why}"));
    }
    if let Some(by) = &a.decided_by {
        s.push_str(&format!("\n  decided by {by}"));
    }
    if let Some(r) = &a.reason {
        s.push_str(&format!(": {}", visible_line(r)));
    }
    if let Some(o) = &a.outcome {
        s.push_str(&format!(
            "\n  outcome: {}{}",
            if o.ok {
                "ok".into()
            } else {
                o.code.clone().unwrap_or_default()
            },
            o.flow_id
                .map(|f| format!(" (flow {f})"))
                .unwrap_or_default()
        ));
        if !o.ok {
            s.push_str(&format!(": {}", visible_line(&o.message)));
        }
    }
    s
}

async fn approvals(cmd: ApprovalsCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        ApprovalsCmd::List { all } => {
            let r = c
                .list_approvals(pb::ListApprovalsRequest { pending_only: !all })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                if r.approvals.is_empty() {
                    return "no approvals".into();
                }
                r.approvals
                    .iter()
                    .map(|a| {
                        let mut line = format!(
                            "{:>4}  {:<8} {:<16} {:<24} {}",
                            a.id,
                            a.state,
                            clip(&a.actor, 16),
                            a.action,
                            clip(&visible_line(&a.summary), 100)
                        );
                        if let Some(w) = &a.budget_warning {
                            line.push_str(&format!("\n        ! {w}"));
                        }
                        line
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ApprovalsCmd::Show { id, raw } => {
            let a = c
                .get_approval(pb::GetApprovalRequest { id })
                .await
                .map_err(st)?
                .into_inner();
            if raw {
                use std::io::Write;
                let mut so = std::io::stdout().lock();
                so.write_all(&a.request)
                    .and_then(|()| so.flush())
                    .map_err(|e| Error::internal(e.to_string()))?;
                return Ok(());
            }
            out.ok(&a, || {
                let mut s = human_approval(&a);
                if let Some(w) = &a.budget_warning {
                    s.push_str(&format!("\n  budget: {w}"));
                }
                s.push_str(&format!("\n  args: {}", a.args_json));
                if !a.request.is_empty() {
                    s.push_str(&format!(
                        "\n  bytes ({}):\n{}",
                        a.request_len,
                        quoted(&a.request)
                    ));
                }
                for r in &a.extra_requests {
                    s.push_str(&format!(
                        "\n  also sends {} to {} ({} bytes):\n{}",
                        visible_line(&r.label),
                        visible_line(&r.target),
                        r.request_len,
                        quoted(&r.request)
                    ));
                }
                s
            });
        }
        ApprovalsCmd::Approve { id } => {
            let a = c
                .approve(pb::ApproveRequest { id })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&a, || human_approval(&a));
        }
        ApprovalsCmd::Reject { id, reason } => {
            let a = c
                .reject(pb::RejectRequest { id, reason })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&a, || human_approval(&a));
        }
    }
    Ok(())
}

/// The real path of the folder agents may import from.
fn import_folder(dir: &Path) -> Result<String, Error> {
    let real = std::fs::canonicalize(dir)
        .map_err(|e| Error::invalid(format!("{}: {e}", dir.display())))?;
    if !real.is_dir() {
        return Err(Error::invalid(format!("{} is not a folder", dir.display())));
    }
    Ok(real.to_string_lossy().into_owned())
}

fn human_policy(p: &pb::AgentPolicy) -> String {
    let mut s = format!(
        "mode: {} ({})\nbudget: {} requests per agent per hour\nkill switch: {}",
        p.mode,
        if p.mode == "ask" {
            "every sending or state-changing agent action waits for approval"
        } else {
            "allowed within scope and budget"
        },
        if p.max_requests_per_hour == 0 {
            "unlimited".to_string()
        } else {
            p.max_requests_per_hour.to_string()
        },
        if p.stopped {
            format!(
                "ON (agents stopped by {}{})",
                p.stopped_by.as_deref().unwrap_or("?"),
                p.stop_reason
                    .as_deref()
                    .map(|r| format!(": {r}"))
                    .unwrap_or_default()
            )
        } else {
            "off".to_string()
        }
    );
    s.push_str(&match &p.import_dir {
        Some(d) => format!("\nimports: agents may read {d}; other files wait for approval"),
        None => "\nimports: every file waits for approval".to_string(),
    });
    for u in &p.usage {
        s.push_str(&format!(
            "\n  {}: {} requests in the last hour",
            u.agent, u.requests_last_hour
        ));
    }
    s
}

async fn agent(cmd: AgentCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let p = match cmd {
        AgentCmd::Policy(PolicyCmd::Show) => c.get_agent_policy(pb::GetAgentPolicyRequest {}).await,
        AgentCmd::Policy(PolicyCmd::Set {
            mode,
            max_requests_per_hour,
            import_dir,
            no_import_dir,
        }) => {
            let import_dir = match import_dir {
                Some(d) => Some(import_folder(&d)?),
                None => no_import_dir.then(String::new),
            };
            if mode.is_none() && max_requests_per_hour.is_none() && import_dir.is_none() {
                return Err(Error::invalid(
                    "give --mode, --max-requests-per-hour or --import-dir",
                ));
            }
            c.set_agent_policy(pb::SetAgentPolicyRequest {
                mode,
                max_requests_per_hour,
                import_dir,
            })
            .await
        }
        AgentCmd::Stop { reason } => c.stop_agents(pb::StopAgentsRequest { reason }).await,
        AgentCmd::Resume => c.resume_agents(pb::ResumeAgentsRequest {}).await,
    }
    .map_err(st)?
    .into_inner();
    out.ok(&p, || human_policy(&p));
    Ok(())
}

fn human_findings(fs: &[pb::Finding]) -> String {
    if fs.is_empty() {
        return "no findings".into();
    }
    fs.iter()
        .map(|f| {
            format!(
                "{:>5}  {:<8} {:<9} {:<14} {:>5}x  {}  {}{}",
                f.id,
                f.severity,
                f.tier,
                f.status,
                f.occurrences,
                clip(&f.title, 70),
                clip(&f.url, 80),
                f.param
                    .as_deref()
                    .map(|p| format!(" [{}]", clip(p, 40)))
                    .unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn human_counts(c: &pb::FindingCounts) -> String {
    format!(
        "{} findings ({} open): {} critical, {} high, {} medium, {} low, {} info; {} confirmed, {} likely, {} tentative, {} refuted",
        c.total,
        c.open,
        c.critical,
        c.high,
        c.medium,
        c.low,
        c.info,
        c.confirmed,
        c.likely,
        c.tentative,
        c.refuted
    )
}

fn human_evidence(e: &pb::Evidence) -> String {
    let range = match (e.start, e.end) {
        (Some(a), Some(b)) => format!(" bytes {a}-{b}"),
        _ => String::new(),
    };
    format!(
        "flow {} {}{range}:\n    {}",
        e.flow_id.map_or("?".to_string(), |f| f.to_string()),
        e.location,
        e.excerpt.replace('\n', "\n    ")
    )
}

async fn findings(cmd: FindingsCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        FindingsCmd::List {
            filter,
            limit,
            offset,
        } => {
            let r = c
                .list_findings(pb::ListFindingsRequest {
                    filter: Some(filter.to_pb()),
                    limit,
                    offset,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let mut s = human_findings(&r.findings);
                if let Some(counts) = &r.counts {
                    s.push_str(&format!("\n{}", human_counts(counts)));
                }
                s
            });
        }
        FindingsCmd::Diff { was, now, filter } => {
            let r = c
                .findings_diff(pb::FindingsDiffRequest {
                    was_job_id: was,
                    now_job_id: now,
                    filter: Some(filter.to_pb()),
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let class = |name: &str, list: &[pb::Finding]| -> String {
                    let mut s = format!("\n{name} ({}):\n", list.len());
                    for f in list {
                        s.push_str(&format!(
                            "  #{} {} [{}] {}{}\n",
                            f.id,
                            f.severity,
                            f.check_id,
                            f.url,
                            retest_note(f.last_retest.as_ref())
                        ));
                    }
                    s
                };
                let mut s = format!("scan {} -> scan {}", r.was_job_id, r.now_job_id);
                s.push_str(&class("Still present", &r.still_present));
                s.push_str(&class("New", &r.new));
                s.push_str(&class(
                    "Not seen (by the later scan; retest before calling it fixed)",
                    &r.not_seen,
                ));
                s.push_str(&class("Reopened (marked fixed, seen again)", &r.reopened));
                s
            });
        }
        FindingsCmd::Show { id } => {
            let r = c
                .get_finding(pb::GetFindingRequest { id })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let Some(f) = &r.finding else {
                    return String::new();
                };
                let mut s = format!(
                    "#{} {}\n  severity: {} (confidence {})\n  tier: {}{}\n  status: {}{}{}\n  check: {}\n  url: {}\n",
                    f.id,
                    f.title,
                    f.severity,
                    f.confidence,
                    f.tier,
                    f.tier_note.as_deref().map(|n| format!(" ({n})")).unwrap_or_default(),
                    f.status,
                    f.status_by.as_deref().map(|b| format!(" by {b}")).unwrap_or_default(),
                    f.status_note.as_deref().map(|n| format!(": {n}")).unwrap_or_default(),
                    f.check_id,
                    f.url
                );
                if let Some(p) = &f.param {
                    s.push_str(&format!("  parameter: {p}\n"));
                }
                if let Some(r) = &f.suppressed_by {
                    s.push_str(&format!("  suppressed by rule: {r}\n"));
                }
                let class = classification(f.zap_alert.as_deref(), f.cwe, f.wasc);
                if !class.is_empty() {
                    s.push_str(&format!("  classification: {class}\n"));
                }
                s.push_str(&format!(
                    "  occurrences: {} (flows {}-{}), per {}\n\n{}\n\nRemediation: {}\n",
                    f.occurrences,
                    f.first_flow_id.unwrap_or(0),
                    f.last_flow_id.unwrap_or(0),
                    f.dedup,
                    f.description,
                    f.remediation
                ));
                if !f.references.is_empty() {
                    s.push_str(&format!("\nReferences:\n  {}\n", f.references.join("\n  ")));
                }
                if let Some(t) = f
                    .template_json
                    .as_deref()
                    .and_then(|t| serde_json::from_str::<serde_json::Value>(t).ok())
                {
                    s.push_str(&format!(
                        "\nTemplate: {} ({})\n  tags: {}\n  matched: {} {} (job {}){}{}\n",
                        t["template_id"].as_str().unwrap_or("?"),
                        t["file"].as_str().unwrap_or("?"),
                        t["tags"],
                        t["method"].as_str().unwrap_or(""),
                        t["url"].as_str().unwrap_or(""),
                        t["job_id"],
                        t["classification"]
                            .as_object()
                            .filter(|c| !c.is_empty())
                            .map(|c| format!("\n  classification: {}", serde_json::Value::Object(c.clone())))
                            .unwrap_or_default(),
                        t["extracted"]
                            .as_array()
                            .filter(|a| !a.is_empty())
                            .map(|a| format!("\n  extracted: {}", serde_json::Value::Array(a.clone())))
                            .unwrap_or_default(),
                    ));
                }
                if let Some(e) = &f.evidence {
                    s.push_str(&format!("\nEvidence: {}\n", human_evidence(e)));
                }
                if !r.verifications.is_empty() {
                    s.push_str("\nVerifications (newest first):\n");
                    for v in &r.verifications {
                        s.push_str(&format!(
                            "  {} {} by {} ({}{}): {} -> {}{}{}\n",
                            crate::session::when(v.ts_ms),
                            v.outcome,
                            v.verifier,
                            v.trigger,
                            v.job_id.map(|j| format!(", job {j}")).unwrap_or_default(),
                            v.tier_before,
                            v.tier_after,
                            v.note.as_deref().map(|n| format!(", {n}")).unwrap_or_default(),
                            if v.flows.is_empty() {
                                String::new()
                            } else {
                                format!(
                                    ", flows {}",
                                    v.flows.iter().map(i64::to_string).collect::<Vec<_>>().join(",")
                                )
                            },
                        ));
                    }
                }
                if !r.occurrences.is_empty() {
                    s.push_str(&format!(
                        "\nFlows (newest first): {}",
                        r.occurrences
                            .iter()
                            .map(|o| o.flow_id.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                s
            });
        }
        FindingsCmd::Add(a) => manual_finding::add(c, out, a).await?,
        FindingsCmd::Edit(a) => manual_finding::edit(c, out, a).await?,
        FindingsCmd::SetStatus { id, status, note } => {
            let f = c
                .set_finding_status(pb::SetFindingStatusRequest {
                    id,
                    status: status.replace('-', "_"),
                    note,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&f, || {
                let mut s = format!("finding {} is now {}", f.id, f.status);
                if f.status == "false_positive" {
                    s.push_str(&format!(
                        "\nsuppress others like it: oxytalon findings suppress similar {}",
                        f.id
                    ));
                }
                s
            });
        }
        FindingsCmd::Suppress(cmd) => suppress::suppress(cmd, c, out).await?,
        FindingsCmd::Retest {
            ids,
            filter,
            all,
            opts,
        } => {
            if ids.is_empty() && !all && !filter.narrows() {
                return Err(Error::invalid(
                    "name finding ids, a filter (--severity, --host, --check, ...) or --all",
                ));
            }
            let filter = (ids.is_empty()).then(|| filter.to_pb());
            retest::retest(c, out, ids, filter, opts).await?;
        }
        FindingsCmd::Attachments { id } => proof::attachments(c, out, id).await?,
        FindingsCmd::Attachment {
            id,
            out: file,
            credentials,
        } => proof::attachment(c, out, id, &file, credentials).await?,
        FindingsCmd::Proof {
            id,
            format,
            credentials,
        } => {
            let out = if format == "json" {
                &Output {
                    json: true,
                    project: out.project.clone(),
                }
            } else {
                out
            };
            proof::proof(c, out, id, &format, credentials).await?;
        }
    }
    Ok(())
}

async fn checks(cmd: ChecksCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let set = async |c: &mut Client, id: String, enabled: bool| -> Result<pb::CheckInfo, Error> {
        Ok(
            c.set_check_enabled(pb::SetCheckEnabledRequest { id, enabled })
                .await
                .map_err(st)?
                .into_inner(),
        )
    };
    match cmd {
        ChecksCmd::List => {
            let r = c
                .list_checks(pb::ListChecksRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let header = format!(
                    "{:<32} {:<12} {:<8} {:<8} NAME",
                    "ID", "ZAP", "STATE", "SEVERITY"
                );
                std::iter::once(header)
                    .chain(r.checks.iter().map(|k| {
                        format!(
                            "{:<32} {:<12} {:<8} {:<8} {}",
                            k.id,
                            zap_ids(&k.zap_ids),
                            if k.enabled { "enabled" } else { "disabled" },
                            k.severity,
                            k.name
                        )
                    }))
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ChecksCmd::Show { id } => {
            let r = c
                .list_checks(pb::ListChecksRequest {})
                .await
                .map_err(st)?
                .into_inner();
            let k = r
                .checks
                .into_iter()
                .find(|k| k.id == id)
                .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no check {id:?}")))?;
            out.ok(&k, || {
                let mut s = format!(
                    "{} ({}): {}\n  severity {}, confidence {}, one finding per {}\n",
                    k.id,
                    if k.enabled { "enabled" } else { "disabled" },
                    k.name,
                    k.severity,
                    k.confidence,
                    k.dedup,
                );
                if !k.zap_ids.is_empty() {
                    s.push_str(&format!("  ZAP rule {}\n", zap_ids(&k.zap_ids)));
                }
                let class = classification(None, k.cwe, k.wasc);
                if !class.is_empty() {
                    s.push_str(&format!("  {class}\n"));
                }
                s.push_str(&format!(
                    "\n{}\n\nChecked: {}\n\nRemediation: {}",
                    k.description, k.docs, k.remediation
                ));
                if !k.references.is_empty() {
                    s.push_str(&format!("\n\nReferences:\n  {}", k.references.join("\n  ")));
                }
                s
            });
        }
        ChecksCmd::Enable { id } => {
            let k = set(c, id, true).await?;
            out.ok(&k, || format!("check {} enabled", k.id));
        }
        ChecksCmd::Disable { id } => {
            let k = set(c, id, false).await?;
            out.ok(&k, || format!("check {} disabled", k.id));
        }
    }
    Ok(())
}

/// ZAP plugin ids as listed (`10038,10055`), `-` for none.
fn zap_ids(ids: &[u32]) -> String {
    if ids.is_empty() {
        return "-".into();
    }
    ids.iter().map(u32::to_string).collect::<Vec<_>>().join(",")
}

/// `ZAP alert 10035-1, CWE-319, WASC-15`, the parts that are known.
fn classification(zap_alert: Option<&str>, cwe: Option<u32>, wasc: Option<u32>) -> String {
    let mut parts = Vec::new();
    if let Some(a) = zap_alert {
        parts.push(format!("ZAP alert {a}"));
    }
    if let Some(c) = cwe {
        parts.push(format!("CWE-{c}"));
    }
    if let Some(w) = wasc {
        parts.push(format!("WASC-{w}"));
    }
    parts.join(", ")
}

fn human_passive(s: &pb::PassiveScanStatusReply) -> String {
    let mut out = format!(
        "passive checks: {} of {} enabled\nsince the daemon started: {} flows scanned, {} skipped (no response or out of scope), {} queued, {} errors\nissues: {}, new findings: {}\nrescan cursor: flow {}",
        s.checks_enabled,
        s.checks_total,
        s.scanned,
        s.skipped,
        s.queued,
        s.errors,
        s.issues,
        s.new_findings,
        s.rescan_cursor
    );
    if s.dropped > 0 {
        out.push_str(&format!(
            "\nWARNING: {} flows were not scanned because the queue ({}) was full; run `oxytalon scan passive --rescan --restart`",
            s.dropped, s.queue_capacity
        ));
    }
    if let Some(c) = &s.findings {
        out.push_str(&format!("\n{}", human_counts(c)));
    }
    out
}

async fn scan(cmd: ScanCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let ScanCmd::Passive {
        rescan,
        restart,
        batch,
    } = cmd;
    if !rescan {
        let s = c
            .passive_scan_status(pb::PassiveScanStatusRequest {})
            .await
            .map_err(st)?
            .into_inner();
        out.ok(&s, || human_passive(&s));
        return Ok(());
    }
    let mut total = pb::RescanPassiveReply::default();
    let mut first = true;
    loop {
        let p = c
            .rescan_passive(pb::RescanPassiveRequest {
                batch,
                restart: restart && first,
            })
            .await
            .map_err(st)?
            .into_inner();
        first = false;
        total.processed += p.processed;
        total.scanned += p.scanned;
        total.issues += p.issues;
        total.new_findings += p.new_findings;
        total.remaining = p.remaining;
        total.cursor = p.cursor;
        if !out.json {
            eprintln!(
                "rescanned {} flows ({} remaining)",
                total.processed, p.remaining
            );
        }
        if p.remaining == 0 || p.processed == 0 {
            break;
        }
    }
    out.ok(&total, || {
        format!(
            "rescan done: {} flows looked at, {} scanned (with a response, in scope), {} issues, {} new findings; cursor at flow {}",
            total.processed, total.scanned, total.issues, total.new_findings, total.cursor
        )
    });
    Ok(())
}

async fn report(
    format: &str,
    file: &Path,
    filter: &FindingFilterArgs,
    min_tier: &str,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    let r = c
        .generate_report(pb::GenerateReportRequest {
            format: format.to_string(),
            filter: Some(filter.to_pb()),
            min_tier: min_tier.to_string(),
        })
        .await
        .map_err(st)?
        .into_inner();
    let to_stdout = file.as_os_str() == "-";
    if to_stdout {
        use std::io::Write;
        let mut so = std::io::stdout().lock();
        so.write_all(r.content.as_bytes())
            .and_then(|()| so.flush())
            .map_err(|e| Error::internal(e.to_string()))?;
        return Ok(());
    }
    std::fs::write(file, r.content.as_bytes())
        .map_err(|e| Error::invalid(format!("{}: {e}", file.display())))?;
    let data = serde_json::json!({
        "format": r.format,
        "media_type": r.media_type,
        "findings": r.findings,
        "below_min_tier": r.below_min_tier,
        "components": r.components,
        "bytes": r.content.len(),
        "out": file,
    });
    out.ok(&data, || {
        let mut s = format!(
            "wrote {} report with {} findings to {}",
            r.format,
            r.findings,
            file.display()
        );
        if r.components > 0 {
            s.push_str(&format!(
                ", and {} components with known advisories in a section of their own",
                r.components
            ));
        }
        if r.below_min_tier > 0 {
            s.push_str(&format!(
                " ({} below --min-tier {min_tier} in the appendix)",
                r.below_min_tier
            ));
        }
        s
    });
    Ok(())
}

#[derive(Subcommand)]
enum WsRulesCmd {
    /// List rules in the order they apply.
    List,
    /// Add a rule at the end.
    Add {
        #[command(flatten)]
        rule: WsRuleArgs,
    },
    /// Change a rule; options not given keep their value.
    Edit {
        id: i64,
        #[command(flatten)]
        rule: WsRuleArgs,
    },
    /// Enable a rule.
    Enable { id: i64 },
    /// Disable a rule.
    Disable { id: i64 },
    /// Move a rule to a position (1 is first).
    Move { id: i64, position: u32 },
    /// Delete a rule.
    Rm { id: i64 },
}

#[derive(clap::Args)]
struct WsRuleArgs {
    #[arg(long)]
    name: Option<String>,
    /// Which messages the rule changes [default for add: to_server].
    #[arg(long, value_enum)]
    direction: Option<WsDirectionArg>,
    /// The text to find.
    #[arg(long = "match", value_name = "PATTERN")]
    pattern: Option<String>,
    /// The replacement (empty when omitted on add). With --regex, `$1` and
    /// `${name}` refer to capture groups.
    #[arg(long = "replace", value_name = "TEXT")]
    replacement: Option<String>,
    /// PATTERN is a regular expression (`regex` crate syntax).
    #[arg(long, conflicts_with = "literal")]
    regex: bool,
    /// PATTERN is literal text (the default).
    #[arg(long)]
    literal: bool,
    /// Apply only on connections whose handshake matches this query. An
    /// empty string removes the filter.
    #[arg(long)]
    filter: Option<String>,
    /// Add the rule disabled.
    #[arg(long)]
    disabled: bool,
}

#[derive(clap::ValueEnum, Clone, Copy)]
enum WsDirectionArg {
    ToServer,
    ToClient,
}

impl WsRuleArgs {
    fn apply(self, spec: &mut pb::WsMatchReplaceRuleSpec) {
        if let Some(n) = self.name {
            spec.name = n;
        }
        if let Some(d) = self.direction {
            spec.direction = match d {
                WsDirectionArg::ToServer => "to_server",
                WsDirectionArg::ToClient => "to_client",
            }
            .into();
        }
        if let Some(p) = self.pattern {
            spec.pattern = p;
        }
        if let Some(r) = self.replacement {
            spec.replacement = r;
        }
        if self.regex {
            spec.regex = true;
        }
        if self.literal {
            spec.regex = false;
        }
        if let Some(f) = self.filter {
            spec.filter = (!f.trim().is_empty()).then_some(f);
        }
    }
}

async fn wsrules(cmd: WsRulesCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let find = async |c: &mut Client, id: i64| -> Result<pb::WsMatchReplaceRuleSpec, Error> {
        c.list_ws_match_replace_rules(pb::ListWsMatchReplaceRulesRequest {})
            .await
            .map_err(st)?
            .into_inner()
            .rules
            .into_iter()
            .find(|r| r.id == id)
            .and_then(|r| r.spec)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("no WebSocket match-and-replace rule {id}"),
                )
            })
    };
    let update = async |c: &mut Client, id: i64, spec| -> Result<pb::WsMatchReplaceRule, Error> {
        Ok(
            c.update_ws_match_replace_rule(pb::UpdateWsMatchReplaceRuleRequest {
                id,
                spec: Some(spec),
            })
            .await
            .map_err(st)?
            .into_inner(),
        )
    };
    match cmd {
        WsRulesCmd::List => {
            let r = c
                .list_ws_match_replace_rules(pb::ListWsMatchReplaceRulesRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_ws_rules(&r.rules));
        }
        WsRulesCmd::Add { rule } => {
            if rule.name.is_none() || rule.pattern.is_none() {
                return Err(Error::invalid("a new rule needs --name and --match"));
            }
            let mut spec = pb::WsMatchReplaceRuleSpec {
                enabled: !rule.disabled,
                direction: "to_server".into(),
                ..Default::default()
            };
            rule.apply(&mut spec);
            let r = c
                .add_ws_match_replace_rule(spec)
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_ws_rules(std::slice::from_ref(&r)));
        }
        WsRulesCmd::Edit { id, rule } => {
            let mut spec = find(c, id).await?;
            if rule.disabled {
                spec.enabled = false;
            }
            rule.apply(&mut spec);
            let r = update(c, id, spec).await?;
            out.ok(&r, || human_ws_rules(std::slice::from_ref(&r)));
        }
        WsRulesCmd::Enable { id } | WsRulesCmd::Disable { id } => {
            let mut spec = find(c, id).await?;
            spec.enabled = matches!(cmd, WsRulesCmd::Enable { .. });
            let r = update(c, id, spec).await?;
            out.ok(&r, || human_ws_rules(std::slice::from_ref(&r)));
        }
        WsRulesCmd::Move { id, position } => {
            let r = c
                .move_ws_match_replace_rule(pb::MoveWsMatchReplaceRuleRequest { id, position })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_ws_rules(&r.rules));
        }
        WsRulesCmd::Rm { id } => {
            c.delete_ws_match_replace_rule(pb::DeleteWsMatchReplaceRuleRequest { id })
                .await
                .map_err(st)?;
            out.ok(&serde_json::json!({ "deleted": id }), || {
                format!("rule {id} deleted")
            });
        }
    }
    Ok(())
}

fn human_ws_rules(rules: &[pb::WsMatchReplaceRule]) -> String {
    if rules.is_empty() {
        return "no rules".into();
    }
    let mut lines = Vec::new();
    for r in rules {
        let s = r.spec.clone().unwrap_or_default();
        let mut line = format!(
            "{:>3}. #{:<4} {:<3} {:<9} {} {:?} -> {:?}",
            r.position,
            r.id,
            if s.enabled { "on" } else { "off" },
            s.direction,
            if s.regex { "regex" } else { "literal" },
            s.pattern,
            s.replacement
        );
        if let Some(f) = &s.filter {
            line += &format!("  where `{f}`");
        }
        line += &format!("  \"{}\"", s.name);
        lines.push(line);
    }
    lines.join("\n")
}

async fn rules(cmd: RulesCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let find = async |c: &mut Client, id: i64| -> Result<pb::MatchReplaceRuleSpec, Error> {
        c.list_match_replace_rules(pb::ListMatchReplaceRulesRequest {})
            .await
            .map_err(st)?
            .into_inner()
            .rules
            .into_iter()
            .find(|r| r.id == id)
            .and_then(|r| r.spec)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("no match-and-replace rule {id}"),
                )
            })
    };
    let update = async |c: &mut Client, id: i64, spec| -> Result<pb::MatchReplaceRule, Error> {
        Ok(
            c.update_match_replace_rule(pb::UpdateMatchReplaceRuleRequest {
                id,
                spec: Some(spec),
            })
            .await
            .map_err(st)?
            .into_inner(),
        )
    };
    match cmd {
        RulesCmd::List => {
            let r = c
                .list_match_replace_rules(pb::ListMatchReplaceRulesRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_rules(&r.rules));
        }
        RulesCmd::Add { rule } => {
            if rule.name.is_none() || rule.part.is_none() || rule.pattern.is_none() {
                return Err(Error::invalid(
                    "a new rule needs --name, --part and --match",
                ));
            }
            let mut spec = pb::MatchReplaceRuleSpec {
                enabled: !rule.disabled,
                direction: "request".into(),
                ..Default::default()
            };
            rule.apply(&mut spec);
            let r = c
                .add_match_replace_rule(spec)
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_rules(std::slice::from_ref(&r)));
        }
        RulesCmd::Edit { id, rule } => {
            let mut spec = find(c, id).await?;
            if rule.disabled {
                spec.enabled = false;
            }
            rule.apply(&mut spec);
            let r = update(c, id, spec).await?;
            out.ok(&r, || human_rules(std::slice::from_ref(&r)));
        }
        RulesCmd::Enable { id } | RulesCmd::Disable { id } => {
            let mut spec = find(c, id).await?;
            spec.enabled = matches!(cmd, RulesCmd::Enable { .. });
            let r = update(c, id, spec).await?;
            out.ok(&r, || human_rules(std::slice::from_ref(&r)));
        }
        RulesCmd::Move { id, position } => {
            let r = c
                .move_match_replace_rule(pb::MoveMatchReplaceRuleRequest { id, position })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_rules(&r.rules));
        }
        RulesCmd::Rm { id } => {
            c.delete_match_replace_rule(pb::DeleteMatchReplaceRuleRequest { id })
                .await
                .map_err(st)?;
            out.ok(&serde_json::json!({ "deleted": id }), || {
                format!("rule {id} deleted")
            });
        }
        RulesCmd::Test { id, flow, rule } => {
            let mut spec = match id {
                Some(id) => find(c, id).await?,
                None if rule.part.is_none() || rule.pattern.is_none() => {
                    return Err(Error::invalid(
                        "give a rule's id, or --part and --match for a rule not saved yet",
                    ));
                }
                None => pb::MatchReplaceRuleSpec {
                    name: "test".into(),
                    direction: "request".into(),
                    ..Default::default()
                },
            };
            rule.apply(&mut spec);
            let r = c
                .test_match_replace_rule(pb::TestMatchReplaceRuleRequest {
                    spec: Some(spec),
                    flow_id: flow,
                })
                .await
                .map_err(st)?
                .into_inner();
            // Bytes as text, as in the other views of a message.
            let data = serde_json::json!({
                "flow_id": flow,
                "changed": r.changed,
                "decoded": r.decoded,
                "encodes_the_same": r.encodes_the_same,
                "head": String::from_utf8_lossy(&r.head),
                "body": String::from_utf8_lossy(&r.body),
                "notes": r.notes,
            });
            out.ok(&data, || {
                let mut text = String::new();
                if !r.changed {
                    text += &format!("the rule does not change flow {flow}\n");
                } else {
                    text += &format!(
                        "{}{}\n\n",
                        String::from_utf8_lossy(&r.head),
                        String::from_utf8_lossy(&r.body)
                    );
                }
                if r.decoded > 0 {
                    text += &format!("{} value(s) decoded", r.decoded);
                    if r.encodes_the_same == Some(true) {
                        text += "; encoded again they give the bytes received";
                    }
                    text.push('\n');
                }
                for n in &r.notes {
                    text += &format!("note: {n}\n");
                }
                text.trim_end().to_string()
            });
        }
        RulesCmd::Presets => {
            let r = c
                .list_match_replace_presets(pb::ListMatchReplacePresetsRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                r.presets
                    .iter()
                    .map(|p| format!("{:<26} {}\n{:<26} {}", p.id, p.title, "", p.description))
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        RulesCmd::Preset { id, enable } => {
            let mut spec = c
                .list_match_replace_presets(pb::ListMatchReplacePresetsRequest {})
                .await
                .map_err(st)?
                .into_inner()
                .presets
                .into_iter()
                .find(|p| p.id == id)
                .and_then(|p| p.rule)
                .ok_or_else(|| {
                    Error::new(
                        ErrorCode::NotFound,
                        format!("no preset {id:?} (see `oxytalon rules presets`)"),
                    )
                })?;
            spec.enabled = enable;
            let r = c
                .add_match_replace_rule(spec)
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_rules(std::slice::from_ref(&r)));
        }
    }
    Ok(())
}

fn human_intercept(s: &pb::InterceptSettings, held: Option<usize>) -> String {
    let mut text = if s.enabled {
        format!(
            "intercept on: holding requests{}{} of {}",
            if s.responses { " and responses" } else { "" },
            match (s.websockets, s.responses) {
                (false, _) => "",
                (true, false) => ", and WebSocket messages to the server,",
                (true, true) => ", and WebSocket messages both ways,",
            },
            s.filter
                .as_deref()
                .map_or("all flows".to_string(), |f| format!("flows matching `{f}`"))
        )
    } else {
        "intercept off".to_string()
    };
    if let Some(p) = &s.person {
        text = format!("{p}: {text}");
    }
    if let Some(n) = held {
        text += &format!("\n{n} held");
    }
    text
}

fn human_held(items: &[pb::InterceptedItem]) -> String {
    if items.is_empty() {
        return "nothing held".into();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let mut lines = vec![format!(
        "{:>5}  {:<8} {:<7} {:<30} {:<40} {:>6}",
        "ID", "DIR", "METHOD", "HOST", "TARGET", "HELD"
    )];
    for i in items {
        let what = match (i.direction.as_str(), i.status) {
            ("response", Some(s)) => format!("resp {s}"),
            ("to_server", _) => "ws ->".to_string(),
            ("to_client", _) => "ws <-".to_string(),
            (d, _) => d.to_string(),
        };
        lines.push(format!(
            "{:>5}  {:<8} {:<7} {:<30} {:<40} {:>5}s",
            i.id,
            what,
            clip(&i.method, 7),
            clip(&format!("{}:{}", i.host, i.port), 30),
            clip(&i.target, 40),
            (now - i.held_ms).max(0) / 1000
        ));
    }
    lines.join("\n")
}

fn human_transform(t: &pb::RuleTransform) -> String {
    let mut out = t.steps.join(", ");
    if t.group > 0 {
        out += &format!(" of group {}", t.group);
    }
    if t.restore {
        out += ", encoded again on the way out";
        if !t.back.is_empty() {
            out += &format!(" with {}", t.back.join(", "));
        }
    }
    out
}

fn human_rules(rules: &[pb::MatchReplaceRule]) -> String {
    if rules.is_empty() {
        return "no rules".into();
    }
    let mut lines = Vec::new();
    for r in rules {
        let s = r.spec.clone().unwrap_or_default();
        let part = match &s.header_name {
            Some(h) => format!("{} {h}", s.part),
            None => s.part.clone(),
        };
        let mut line = format!(
            "{:>3}. #{:<4} {:<3} {:<8} {:<20} {} {:?} -> {}",
            r.position,
            r.id,
            if s.enabled { "on" } else { "off" },
            s.direction,
            clip(&part, 20),
            if s.regex { "regex" } else { "literal" },
            s.pattern,
            match &s.transform {
                Some(t) => human_transform(t),
                None => format!("{:?}", s.replacement),
            }
        );
        if let Some(f) = &s.filter {
            line += &format!("  where `{f}`");
        }
        if s.update_content_length {
            line += "  (updates Content-Length)";
        }
        line += &format!("  \"{}\"", s.name);
        lines.push(line);
    }
    lines.join("\n")
}

/// Read a raw request from a file, or stdin for `-`, exactly as stored.
/// Forward or drop several held messages, or all of somebody's.
async fn release_held(
    c: &mut Client,
    out: &Output,
    ids: Vec<u64>,
    all_of: Option<WhoseArgs>,
    drop: bool,
) -> Result<(), Error> {
    let r = c
        .release_intercepted(pb::ReleaseInterceptedRequest {
            ids,
            all: all_of.is_some(),
            drop,
            person: all_of.and_then(WhoseArgs::person),
        })
        .await
        .map_err(st)?
        .into_inner();
    out.ok(&r, || {
        let mut s = format!(
            "{} {}",
            r.released.len(),
            if drop { "dropped" } else { "forwarded" }
        );
        if !r.gone.is_empty() {
            s += &format!("; no longer held: {}", human_ids(&r.gone));
        }
        s
    });
    Ok(())
}

fn human_ids(ids: &[u64]) -> String {
    let ids: Vec<String> = ids.iter().map(u64::to_string).collect();
    ids.join(", ")
}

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
            from_text,
            target,
            raw,
            name,
            collection,
            sni,
            http_version,
        } => {
            let source = match (from_flow, target, raw) {
                _ if from_text.is_some() => {
                    let text = read_raw(&from_text.unwrap_or_default())?;
                    Source::Text(
                        String::from_utf8(text)
                            .map_err(|_| Error::invalid("--from-text: this is not text"))?,
                    )
                }
                (Some(id), _, _) => Source::FlowId(id),
                (None, Some(url), Some(path)) => Source::Raw(pb::RawReplaySource {
                    url,
                    request: read_raw(&path)?,
                    sni,
                    http_version,
                }),
                _ => {
                    return Err(Error::invalid(
                        "give --from-flow ID, --from-text FILE, or --target URL and --raw FILE",
                    ));
                }
            };
            let r = c
                .create_replay_session(pb::CreateReplaySessionRequest {
                    name: name.unwrap_or_default(),
                    source: Some(source),
                    collection: collection.unwrap_or_default(),
                })
                .await
                .map_err(st)?
                .into_inner();
            let notes = r.notes;
            let s = r.session.unwrap_or_default();
            for n in &notes {
                eprintln!("note: {n}");
            }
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
                    "{:>5}  {:<24} {:<40} {:<8} {:>5} {:>8}  {}",
                    "ID", "NAME", "TARGET", "VERSION", "SENDS", "BYTES", "COLLECTION"
                )];
                for s in &r.sessions {
                    let t = s.target.clone().unwrap_or_default();
                    lines.push(format!(
                        "{:>5}  {:<24} {:<40} {:<8} {:>5} {:>8}  {}",
                        s.id,
                        clip(&s.name, 24),
                        clip(&target_url(&t), 40),
                        t.http_version,
                        s.send_count,
                        s.request_len,
                        s.collection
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
            collection,
            note,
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
                    collection,
                    note,
                    ..Default::default()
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
        ReplayCmd::Move { sessions, from, to } => {
            notes::move_sessions(c, out, sessions, from, to).await?;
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
                format!(
                    "deleted replay session {} ({}); open it again with: oxytalon replay reopen {}",
                    s.name, s.id, s.id
                )
            });
        }
        ReplayCmd::Reopen { session } => {
            let s = c
                .reopen_replay_session(pb::ReopenReplaySessionRequest {
                    session: session.unwrap_or_default(),
                })
                .await
                .map_err(st)?
                .into_inner()
                .session
                .unwrap_or_default();
            out.ok(&s, || {
                format!(
                    "opened replay session {} ({}) again\n{}",
                    s.name,
                    s.id,
                    human_target(&s)
                )
            });
        }
        ReplayCmd::Closed { forget, forget_all } if forget.is_some() || forget_all => {
            let r = c
                .forget_closed_replay_sessions(pb::ForgetClosedReplaySessionsRequest {
                    id: forget.unwrap_or_default(),
                    all: forget_all,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                format!("deleted {} closed replay sessions for good", r.forgotten)
            });
        }
        ReplayCmd::Closed { .. } => {
            let r = c
                .list_closed_replay_sessions(pb::ListReplaySessionsRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                if r.sessions.is_empty() {
                    return "no closed replay sessions".into();
                }
                let rows = r.sessions.iter().map(|s| {
                    format!(
                        "{:>5}  {:<24} {:<40} {:>5} sends",
                        s.id,
                        clip(&s.name, 24),
                        clip(&target_url(&s.target.clone().unwrap_or_default()), 40),
                        s.send_count
                    )
                });
                rows.collect::<Vec<_>>().join("\n")
            });
        }
        ReplayCmd::Settings {
            session,
            defaults: _,
            set,
            reset,
        } => {
            let (mut own, current) = replay_settings_of(c, session.as_deref()).await?;
            let current = if reset {
                let session = session.clone().unwrap_or_default();
                c.update_replay_session(pb::UpdateReplaySessionRequest {
                    session,
                    reset_settings: true,
                    ..Default::default()
                })
                .await
                .map_err(st)?;
                own = false;
                replay_settings_of(c, None).await?.1
            } else if set.is_empty() {
                current
            } else {
                let changed = apply_settings(current, &set)?;
                match &session {
                    Some(session) => {
                        own = true;
                        c.update_replay_session(pb::UpdateReplaySessionRequest {
                            session: session.clone(),
                            settings: Some(changed),
                            ..Default::default()
                        })
                        .await
                        .map_err(st)?
                        .into_inner()
                        .session
                        .and_then(|s| s.settings)
                        .unwrap_or_default()
                    }
                    None => c
                        .set_replay_defaults(pb::SetReplayDefaultsRequest {
                            settings: Some(changed),
                        })
                        .await
                        .map_err(st)?
                        .into_inner()
                        .settings
                        .unwrap_or_default(),
                }
            };
            let label = match (&session, own) {
                (None, _) => "project defaults".to_string(),
                (Some(s), true) => format!("session {s}: its own options"),
                (Some(s), false) => format!("session {s}: the project defaults"),
            };
            out.ok(&current, || human_replay_settings(&current, &label));
        }
        ReplayCmd::Send {
            session,
            update_content_length,
            transform,
            timeout,
            raw,
            session_profile,
            set,
        } => {
            if !(timeout > 0.0 && timeout <= 600.0) {
                return Err(Error::invalid(
                    "--timeout must be more than 0 and at most 600 seconds",
                ));
            }
            let settings = if set.is_empty() {
                None
            } else {
                let (_, current) = replay_settings_of(c, Some(&session)).await?;
                Some(apply_settings(current, &set)?)
            };
            let r = c
                .send_replay(pb::SendReplayRequest {
                    session,
                    update_content_length,
                    timeout_ms: ((timeout * 1000.0).ceil() as u32).max(1),
                    max_bytes: 0,
                    session_profile,
                    settings,
                    transform,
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
                return write_raw(c, flow.id, RawPart::Response, false).await;
            }
            out.ok(&r, || {
                let mut text = format!(
                    "flow {}  status {}  {}",
                    flow.id,
                    flow.status.map_or("-".into(), |v| v.to_string()),
                    flow.duration_ms.map_or("-".into(), |v| format!("{v} ms")),
                );
                if !r.session_flows.is_empty() {
                    text += &format!(
                        "  (session flows {})",
                        r.session_flows
                            .iter()
                            .map(i64::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
                if !r.redirect_flows.is_empty() {
                    text += &format!(
                        "  (after redirects: flows {})",
                        r.redirect_flows
                            .iter()
                            .map(i64::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
                if let Some(n) = &r.redirect_note {
                    text += &format!("\nredirect not followed: {n}");
                }
                if let Some(m) = &r.response {
                    text += "\n";
                    let unpacked = r.settings.as_ref().is_some_and(|s| s.unpack_compressed);
                    let body = match (&m.decoded_body, unpacked) {
                        (Some(d), true) => Some(d),
                        _ => m.body.as_ref(),
                    };
                    for p in [m.head.as_ref(), body].into_iter().flatten() {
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

/// Whether the session has options of its own, and the options it sends
/// with (the project defaults without a session).
async fn replay_settings_of(
    c: &mut Client,
    session: Option<&str>,
) -> Result<(bool, pb::ReplaySettings), Error> {
    if let Some(session) = session {
        let s = c
            .get_replay_session(pb::GetReplaySessionRequest {
                session: session.to_string(),
            })
            .await
            .map_err(st)?
            .into_inner()
            .session
            .unwrap_or_default();
        if let Some(own) = s.settings {
            return Ok((true, own));
        }
    }
    let d = c
        .get_replay_defaults(pb::GetReplayDefaultsRequest {})
        .await
        .map_err(st)?
        .into_inner()
        .settings
        .unwrap_or_default();
    Ok((false, d))
}

/// `current` with each `KEY=VALUE` applied.
fn apply_settings(
    current: pb::ReplaySettings,
    set: &[String],
) -> Result<pb::ReplaySettings, Error> {
    let mut s = oxytalon_api::convert::replay_settings_from_pb(current)?;
    for kv in set {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| Error::invalid(format!("--set {kv:?}: use KEY=VALUE")))?;
        s.set(k, v)?;
    }
    Ok(oxytalon_api::convert::replay_settings_to_pb(s))
}

fn human_replay_settings(s: &pb::ReplaySettings, label: &str) -> String {
    let follow = if s.follow_redirects.is_empty() {
        "never"
    } else {
        &s.follow_redirects
    };
    let rows: [(&str, String); 11] = [
        ("update_content_length", s.update_content_length.to_string()),
        ("unpack_compressed", s.unpack_compressed.to_string()),
        ("follow_redirects", follow.to_string()),
        ("redirect_cookies", s.redirect_cookies.to_string()),
        ("enforce_protocol", s.enforce_protocol.to_string()),
        (
            "normalize_line_endings",
            s.normalize_line_endings.to_string(),
        ),
        ("http1_reuse", s.http1_reuse.to_string()),
        ("http2_reuse", s.http2_reuse.to_string()),
        (
            "strip_http2_connection",
            s.strip_http2_connection.to_string(),
        ),
        ("http2_alpn_override", s.http2_alpn_override.to_string()),
        ("stream_timeout_ms", s.stream_timeout_ms.to_string()),
    ];
    let mut text = format!("replay options ({label})");
    for (k, v) in rows {
        text += &format!("\n  {k:<24}{v}");
    }
    text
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
    text += &format!("  {} bytes  {} sends", s.request_len, s.send_count);
    if !s.collection.is_empty() {
        text += &format!("  in {}", s.collection);
    }
    if !s.note.is_empty() {
        text += &format!("\nnote: {}", s.note);
    }
    text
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
            let what = body_label(&body);
            text(&mut out, &what, t);
        }
        Some(pb::body_diff::Kind::Binary(b)) if b.identical => {
            out.push(format!(
                "{}: identical ({} bytes, binary)",
                body_label(&body),
                b.a_len
            ));
        }
        Some(pb::body_diff::Kind::Binary(b)) => out.push(format!(
            "{}: binary, differs: {} vs {} bytes, first {} and last {} bytes equal",
            body_label(&body),
            b.a_len,
            b.b_len,
            b.common_prefix,
            b.common_suffix
        )),
        None => {}
    }
    for n in &body.decode_notes {
        out.push(format!("note: {n}"));
    }
    out.join("\n")
}

/// `body`, `body (raw)` or `body (decoded: chunked, gzip)`.
fn body_label(b: &pb::BodyDiff) -> String {
    if b.raw {
        "body (raw)".into()
    } else if b.undone.is_empty() {
        "body".into()
    } else {
        format!("body (decoded: {})", b.undone.join(", "))
    }
}

/// Write one captured message to stdout exactly as stored (with `decoded`,
/// the head as stored and the decoded body), fetching it in capped pieces so
/// no single reply is unbounded.
async fn write_raw(c: &mut Client, id: i64, part: RawPart, decoded: bool) -> Result<(), Error> {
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
                    // Decoding is only needed for the body.
                    decoded: decoded && body,
                    hide_credentials: false,
                })
                .await
                .map_err(st)?
                .into_inner()
                .flow
                .unwrap_or_default();
            let (msg, what) = match part {
                RawPart::Request => (flow.request, "request"),
                RawPart::Response => (flow.response, "response"),
                RawPart::OriginalRequest => (flow.original_request, "original request"),
                RawPart::OriginalResponse => (flow.original_response, "original response"),
            };
            let msg = msg.ok_or_else(|| {
                Error::new(ErrorCode::NotFound, format!("flow {id} has no {what}"))
            })?;
            if msg.body_capture_truncated {
                note = Some(
                    "note: the body was cut at the capture limit; these are the captured bytes"
                        .to_string(),
                );
            }
            if body && decoded && offset == 0 {
                let d = msg.decoding.clone().unwrap_or_default();
                if !d.complete || !d.remaining.is_empty() {
                    note = Some(format!("note: body decoded: {}", decoding_summary(&d)));
                }
            }
            let p = match (body, decoded) {
                (false, _) => msg.head,
                (true, false) => msg.body,
                (true, true) => msg.decoded_body,
            }
            .unwrap_or_default();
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

/// Connect to a remote project's daemon over ssh, starting one there (over
/// ssh: `oxytalon --project P status`) if none answers.
async fn remote_client(r: &oxytalon_api::remote::Remote, start: bool) -> Result<Client, Error> {
    match oxytalon_api::connect_remote(r, lock::keys()).await {
        Ok(c) => return Ok(c),
        Err(e) if !start || e.code != ErrorCode::NotFound => return Err(e),
        // A person of the team cannot start the daemon of somebody else.
        Err(e) if r.url.entrance().is_some() => return Err(e),
        Err(_) => {}
    }
    r.start_daemon().await?;
    let mut last = None;
    // `status` returned once the daemon answered; connecting is immediate.
    for _ in 0..5 {
        match oxytalon_api::connect_remote(r, lock::keys()).await {
            Ok(c) => return Ok(c),
            Err(e) => last = Some(e),
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let e = last.unwrap_or_else(|| Error::internal("no connection"));
    Err(Error::new(
        e.code,
        format!(
            "started the daemon on {} but could not reach it: {} (its log is {}/run/daemon.log there)",
            r.url.host_label(),
            e.message,
            r.url.path
        ),
    ))
}

/// Connect to the project's daemon, starting one in the background if needed.
/// Refuse unless the daemon has the engagement `want` (a name or an id)
/// open, naming the project (as the envelope does) and the engagement it
/// does have.
async fn expect_engagement(c: &mut Client, want: &str, project: &str) -> Result<(), Error> {
    let s = c
        .status(pb::StatusRequest {})
        .await
        .map_err(st)?
        .into_inner();
    let open = s.engagement.as_ref();
    if open.is_some_and(|e| engagement_is(e, want)) {
        return Ok(());
    }
    let has = match open {
        Some(e) => format!("engagement {} \"{}\"", e.id, e.name),
        None => "no engagement".into(),
    };
    Err(Error::new(
        ErrorCode::Conflict,
        format!(
            "project {project} has {has} open, not {want:?} (--expect-engagement / \
             OXYTALON_ENGAGEMENT): is this the project you meant? Name it with --project",
        ),
    ))
}

/// Whether an engagement is the one named by `want`: its id or its exact name.
fn engagement_is(e: &pb::Engagement, want: &str) -> bool {
    let want = want.trim();
    e.name == want || want.parse::<i64>().is_ok_and(|id| id == e.id)
}

/// Wait until a daemon that was told to stop takes no more connections and
/// has let go of the project. Until then the next command could still reach
/// it, and fail when it ends in the middle of the call, or find the project
/// in use. The wait has a limit, because somebody else may
/// have started a new daemon meanwhile.
async fn wait_until_gone(project: &Path) {
    let until = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < until {
        let gone = oxytalon_api::connect(project).await.is_err();
        if gone && !oxytalon_core::is_in_use(project) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn client(project: &Path, start: bool) -> Result<Client, Error> {
    match oxytalon_api::connect_with(project, lock::keys()).await {
        Ok(c) => return Ok(c),
        // Refused (Windows: the pipe belongs to another user): starting a
        // daemon would not help.
        Err(e) if !start || e.code == ErrorCode::PermissionDenied => return Err(e),
        Err(_) => {}
    }
    if !oxytalon_core::is_project(project) {
        return Err(Error::new(
            ErrorCode::NotFound,
            format!(
                "{} is not an OxyTalon project, and no OxyTalon server was found running on this \
                 computer (run `oxytalon init`, or pass --project)",
                project.display()
            ),
        ));
    }
    if let Some(e) = oxytalon_api::host::refusal(project).await {
        return Err(e);
    }
    let log = project.join("run").join("daemon.log");
    let before = std::fs::metadata(&log).map_or(0, |m| m.len());
    let mut daemon = start_daemon(project)?;
    let mut last = None;
    let started = std::time::Instant::now();
    // A busy machine may take a while to get the daemon up. One that has ended
    // is not waited for as long, but still a little: it ends when another
    // command started the project's daemon at the same time, which then answers.
    while started.elapsed() < DAEMON_START
        && (started.elapsed() < DAEMON_ENDED || daemon.is_running())
    {
        tokio::time::sleep(Duration::from_millis(100)).await;
        match oxytalon_api::connect_with(project, lock::keys()).await {
            Ok(mut c) => {
                // This start may be the one that found the lock gone.
                if let Ok(s) = lock::state(&mut c, false).await {
                    for w in lock::warnings(&s) {
                        eprintln!("oxytalon: WARNING: {}", for_terminal(w));
                    }
                }
                return Ok(c);
            }
            Err(e) => last = Some(e),
        }
    }
    if let Some(e) = oxytalon_api::host::blocked(project).await {
        return Err(e);
    }
    if let Some(e) = told_by_daemon(&log, before) {
        return Err(e);
    }
    Err(Error::internal(format!(
        "started a daemon but could not reach it ({}); see {}",
        last.map(|e| e.message).unwrap_or_default(),
        log.display()
    )))
}

/// Why the daemon ended: the error it left in its log after `before`. It is
/// written like the output of every command, as one line of JSON.
fn told_by_daemon(log: &Path, before: u64) -> Option<Error> {
    use std::io::{Read, Seek};
    let mut f = std::fs::File::open(log).ok()?;
    f.seek(std::io::SeekFrom::Start(before)).ok()?;
    let mut text = Vec::new();
    f.take(1 << 20).read_to_end(&mut text).ok()?;
    let text = String::from_utf8_lossy(&text);
    text.lines().rev().find_map(|line| {
        let v: serde_json::Value = serde_json::from_str(line).ok()?;
        let error = v.get("error")?;
        let code = serde_json::from_value(error.get("code")?.clone()).ok()?;
        Some(Error::new(code, error.get("message")?.as_str()?))
    })
}

/// How long a daemon may take to answer after it was started.
const DAEMON_START: Duration = Duration::from_secs(20);
/// How long to wait for an answer when the daemon started has ended.
const DAEMON_ENDED: Duration = Duration::from_secs(5);

/// A daemon this command started.
#[cfg(unix)]
struct Started(std::process::Child);
#[cfg(windows)]
struct Started;

impl Started {
    /// Whether it still runs, as far as this command can tell (on Windows it
    /// keeps no handle on the process, so it cannot).
    #[cfg(unix)]
    fn is_running(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }

    #[cfg(windows)]
    fn is_running(&mut self) -> bool {
        true
    }
}

/// Start a daemon for `project` in the background, logging to `run/daemon.log`.
///
/// It inherits only its stdin (null) and the log, never this command's
/// stdout: if that is a pipe (`oxytalon status | ...`, an agent capturing
/// output), a daemon holding it would keep the reader waiting until the
/// daemon stops. On Unix std closes every other descriptor. On Windows std's
/// `Command` passes every inheritable handle, so the daemon is started with
/// `oxytalon_winsec::spawn_detached` (an explicit handle list).
fn start_daemon(project: &Path) -> Result<Started, Error> {
    let run_dir = project.join("run");
    std::fs::create_dir_all(&run_dir).map_err(|e| Error::internal(e.to_string()))?;
    #[cfg(windows)]
    oxytalon_winsec::restrict_to_owner(&run_dir, true).map_err(|e| {
        Error::internal(format!("cannot make {} owner-only: {e}", run_dir.display()))
    })?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(run_dir.join("daemon.log"))
        .map_err(|e| Error::internal(e.to_string()))?;
    let exe = std::env::current_exe().map_err(|e| Error::internal(e.to_string()))?;
    #[cfg(windows)]
    {
        use oxytalon_winsec::{CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS};
        let null = std::fs::File::open("NUL").map_err(|e| Error::internal(e.to_string()))?;
        // No console (so no window, and closing this console or its Ctrl-C
        // and Ctrl-Break do not reach it) and its own process group.
        oxytalon_winsec::spawn_detached(
            &exe,
            &[
                std::ffi::OsStr::new("--project"),
                project.as_os_str(),
                std::ffi::OsStr::new("daemon"),
            ],
            &null,
            &log,
            &log,
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
        )
        .map_err(|e| Error::internal(format!("cannot start daemon: {e}")))?;
    }
    #[cfg(windows)]
    let started = Started;
    #[cfg(unix)]
    let started = start_daemon_unix(project, &exe, log)?;
    tracing::debug!("started daemon");
    Ok(started)
}

#[cfg(unix)]
fn start_daemon_unix(project: &Path, exe: &Path, log: std::fs::File) -> Result<Started, Error> {
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--project")
        .arg(project)
        .arg("daemon")
        .stdin(std::process::Stdio::null())
        .stdout(
            log.try_clone()
                .map_err(|e| Error::internal(e.to_string()))?,
        )
        .stderr(log);
    use std::os::unix::process::CommandExt;
    // Own process group, so the daemon outlives this terminal's Ctrl-C.
    cmd.process_group(0);
    cmd.spawn()
        .map(Started)
        .map_err(|e| Error::internal(format!("cannot start daemon: {e}")))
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
        "oxytalon {} daemon pid {}\nproject     {}\nengagement  {}\nproxy       {}\nlock        {}\nsecrets     {}\n{}",
        s.version,
        s.pid,
        s.project,
        engagement,
        proxy,
        lock::summary(&s.lock.clone().unwrap_or_default()),
        secrets::key_line(&s.keys.clone().unwrap_or_default()),
        human_scopes(&s.scope.clone().unwrap_or_default())
    )
}

fn human_sitemap(r: &pb::SiteMapReply) -> String {
    if r.nodes.is_empty() {
        return "no flows".into();
    }
    let mut lines = Vec::new();
    for n in &r.nodes {
        let mut classes = Vec::new();
        for (label, v) in [
            ("1xx", n.status_1xx),
            ("2xx", n.status_2xx),
            ("3xx", n.status_3xx),
            ("4xx", n.status_4xx),
            ("5xx", n.status_5xx),
            ("no response", n.no_response),
        ] {
            if v > 0 {
                classes.push(format!("{label} {v}"));
            }
        }
        if n.refused > 0 {
            classes.push(format!("refused by scope {}", n.refused));
        }
        let name = if n.has_children && n.level == 0 && !n.path.is_empty() {
            format!("{}/", n.name)
        } else {
            n.name.clone()
        };
        lines.push(format!(
            "{}{:<w$} {:>6}  {:<16} {}",
            "  ".repeat(n.level as usize),
            name,
            n.flows,
            n.methods.join(","),
            classes.join(", "),
            w = 32usize.saturating_sub(2 * n.level as usize)
        ));
    }
    if let Some(a) = &r.next_after {
        lines.push(format!("more: --after {a:?}"));
    }
    if r.truncated {
        lines.push("cut at the node limit (--limit, or a smaller --depth)".into());
    }
    if r.window_limited {
        lines.push("only the newest flows were counted (--filter to narrow)".into());
    }
    lines.join("\n")
}

/// `oxytalon decode` and `oxytalon encode`: steps on local bytes.
fn codec_cmd(a: CodecArgs, dir: oxytalon_codec::Dir, out: &Output) -> Result<ExitCode, Error> {
    use oxytalon_codec::{Codec, Op};
    use std::io::{Read, Write};
    if a.smart && dir == oxytalon_codec::Dir::Encode {
        return Err(Error::invalid(
            "--smart guesses decoding steps; use it with decode",
        ));
    }
    if a.codecs.is_empty() && !a.smart {
        return Err(Error::invalid(
            "name at least one codec (for example base64), or use --smart",
        ));
    }
    let ops = a
        .codecs
        .iter()
        .map(|n| Codec::parse(n, dir).map(|codec| Op { dir, codec }))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| Error::invalid(e.message))?;
    let input = match (a.text, a.input) {
        (Some(t), _) => t.into_bytes(),
        (None, Some(p)) if p.as_os_str() != "-" => std::fs::read(&p)
            .map_err(|e| Error::new(ErrorCode::NotFound, format!("{}: {e}", p.display())))?,
        _ => {
            let mut b = Vec::new();
            std::io::stdin()
                .read_to_end(&mut b)
                .map_err(|e| Error::invalid(format!("stdin: {e}")))?;
            b
        }
    };
    let mut steps: Vec<serde_json::Value> = Vec::new();
    let mut human = Vec::new();
    let mut cur = input;
    let mut record = |i: usize, op: Op, o: &oxytalon_codec::Output, why: Option<&str>| {
        let mut v = serde_json::json!({ "op": op.label(), "len": o.bytes.len() });
        if !o.notes.is_empty() {
            v["notes"] = serde_json::json!(o.notes);
        }
        if let Some(w) = why {
            v["guessed"] = serde_json::json!(w);
        }
        human.push(format!(
            "{}. {}{}: {} bytes{}",
            i + 1,
            op.label(),
            why.map(|w| format!(" (guessed: {w})")).unwrap_or_default(),
            o.bytes.len(),
            if o.notes.is_empty() {
                String::new()
            } else {
                format!(" ({})", o.notes.join("; "))
            }
        ));
        steps.push(v);
    };
    for (i, op) in ops.iter().enumerate() {
        let o = oxytalon_codec::run(*op, &cur)
            .map_err(|e| Error::invalid(format!("step {} ({op}): {e}", i + 1)))?;
        record(i, *op, &o, None);
        cur = o.bytes;
    }
    if a.smart {
        let mut n = ops.len();
        for (g, o) in oxytalon_codec::smart_chain(&cur, 16) {
            record(n, g.op, &o, Some(&g.reason));
            n += 1;
            cur = o.bytes;
        }
        if n == 0 {
            return Err(Error::invalid(
                "smart decode found nothing to decode; name the codec",
            ));
        }
    }
    if a.raw {
        let mut so = std::io::stdout().lock();
        so.write_all(&cur)
            .and_then(|_| so.flush())
            .map_err(|e| Error::internal(format!("stdout: {e}")))?;
        return Ok(ExitCode::SUCCESS);
    }
    let text = std::str::from_utf8(&cur).ok();
    let mut data = serde_json::json!({ "steps": steps, "len": cur.len() });
    match text {
        Some(t) => data["text"] = serde_json::json!(t),
        None => {
            data["hex"] = serde_json::json!(String::from_utf8_lossy(
                &oxytalon_codec::text::hex_encode(&cur)
            ))
        }
    }
    out.ok(&data, || {
        let result = match text {
            Some(t) => t.to_string(),
            None => format!(
                "(binary, shown as hex; --raw writes the bytes)\n{}",
                String::from_utf8_lossy(&oxytalon_codec::text::hex_encode(&cur))
            ),
        };
        format!("{}\n\n{result}", human.join("\n"))
    });
    Ok(ExitCode::SUCCESS)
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
        let line = lines.last_mut().expect("just pushed");
        if let Some(h) = &f.highlight {
            line.push_str(&format!("  [{h}]"));
        }
        if let Some(t) = &f.comment {
            line.push_str(&format!("  // {}", clip(t, 60)));
        }
        for (k, v) in &f.headers {
            line.push_str(&format!("  {k}: {}", clip(v, 60)));
        }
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

/// `gzip undone`, `chunked, br undone; incomplete: ...`, `nothing to undo`.
fn decoding_summary(d: &pb::Decoding) -> String {
    let mut s = if d.undone.is_empty() {
        "nothing undone".to_string()
    } else {
        format!("{} undone", d.undone.join(", "))
    };
    if !d.remaining.is_empty() {
        s += &format!("; still encoded: {}", d.remaining.join(", "));
    }
    if d.limited {
        s += "; cut at the decode limit";
    }
    for n in &d.notes {
        s += &format!("; {n}");
    }
    s
}

/// What in a page sent a flow: one line, then the rest of the call stack.
fn human_source(s: &pb::RequestSource) -> String {
    let s = oxytalon_api::convert::request_source_from_pb(s.clone());
    let mut out = format!("\nsent by {}", s.sent_by());
    if s.redirected {
        out += ", after a redirect";
    }
    if s.tab > 0 {
        out += &format!("  tab {}", s.tab);
    }
    if !s.page.is_empty() {
        out += &format!("\npage {}", s.page);
    }
    for f in s.stack.iter().skip(1) {
        if let Some(after) = &f.after {
            out += &format!("\n  -- {after} --");
        }
        out += &format!("\n  from {f}");
    }
    out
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
    if let Some(src) = &f.source {
        s += &human_source(src);
    }
    let message = |title: &str, m: &pb::FlowMessage| {
        let mut out = format!("\n--- {title} ---\n");
        let body = match &m.decoding {
            Some(d) => {
                out = format!(
                    "\n--- {title} (body decoded: {}) ---\n",
                    decoding_summary(d)
                );
                &m.decoded_body
            }
            None => &m.body,
        };
        for p in [&m.head, body].into_iter().flatten() {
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
        if !m.trailers.is_empty() {
            out += "\n--- trailers ---\n";
            out += &String::from_utf8_lossy(&m.trailers);
        }
        out
    };
    for h in &f.hooks {
        s += &format!(
            "\nhook {} {} {}{}{}",
            h.stage,
            h.action,
            h.direction,
            h.actor
                .as_deref()
                .map_or(String::new(), |a| format!(" by {a}")),
            h.detail
                .as_deref()
                .map_or(String::new(), |d| format!(" ({d})"))
        );
    }
    if let Some(r) = &f.original_request {
        s += &message("request as received (changed by a hook)", r);
    }
    if let Some(r) = &f.request {
        s += &message("request", r);
    }
    if let Some(r) = &f.original_response {
        s += &message("response as received (changed by a hook)", r);
    }
    match &f.response {
        Some(r) => s += &message("response", r),
        None => s += "\n--- no response ---",
    }
    s
}

fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn ca_info_json(i: &pb::CaInfo) -> serde_json::Value {
    serde_json::json!({
        "subject": i.subject,
        "sha256": hex_bytes(&i.sha256),
        "not_before": i.not_before,
        "not_after": i.not_after,
        "imported": i.imported,
        "leaf_spki_sha256": hex_bytes(&i.leaf_spki_sha256),
    })
}

fn ca_info_text(i: &pb::CaInfo) -> String {
    format!(
        "subject:   {}\nsha256:    {}\nvalid:     {} to {}\norigin:    {}",
        i.subject,
        hex_bytes(&i.sha256),
        i.not_before,
        i.not_after,
        if i.imported { "imported" } else { "generated" }
    )
}

/// A new file only the owner can read (refuses to overwrite).
fn create_new_private(path: &std::path::Path) -> Result<std::fs::File, Error> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|e| Error::invalid(format!("{}: {e}", path.display())))
}

fn write_new_private(path: &std::path::Path, data: &[u8]) -> Result<(), Error> {
    use std::io::Write;
    create_new_private(path)?
        .write_all(data)
        .map_err(|e| Error::invalid(format!("{}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_flow_views() {
        let r = pb::QueryFlowsReply {
            hidden: None,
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

    #[test]
    fn an_approval_cannot_be_forged_from_inside() {
        let a = pb::Approval {
            id: 3,
            state: "pending".into(),
            action: "replay.send".into(),
            actor: "agent:bot".into(),
            summary: "send GET /\n  target: http://harmless.test".into(),
            target: Some("http://real.test:80\u{202e}".into()),
            reason: Some("a\r#3 approved".into()),
            decided_by: Some("me".into()),
            ..Default::default()
        };
        let text = human_approval(&a);
        assert_eq!(text.lines().count(), 3, "{text}");
        assert!(text.contains(r"/\n  target: http://harmless.test"));
        assert!(text.contains(r"http://real.test:80\u{202e}"));
        assert!(!text.contains('\r'));
        assert_eq!(
            quoted(b"GET / HTTP/1.1\r\nX: \x1b[2J\x1b[H\n#4 approved\r\n"),
            "  | GET / HTTP/1.1\n  | X: \\u{1b}[2J\\u{1b}[H\n  | #4 approved\n  | "
        );
    }
}
