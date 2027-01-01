//! `oxytalon accounts`: other accounts of the machine that may use a
//! project: an AI agent in an account of its own, or a person of the team.

use std::io::{IsTerminal, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;
use oxytalon_accounts::plan::{self, Os, Step};
use oxytalon_accounts::probe::{self, Answer, Ask, Point, State};
use oxytalon_accounts::start::{agent_program, mcp_config, start_command};
use oxytalon_accounts::{DEFAULT_ACCOUNT, run};
use oxytalon_api::remote::RemoteUrl;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use crate::{Output, st};

#[derive(Subcommand)]
pub(crate) enum AccountsCmd {
    /// Make an account of this machine for an AI agent, let it use this
    /// project, and check what it can reach. Shows what it will change, and
    /// asks before it changes anything. Run it again to repair or update
    /// what is there.
    Setup {
        /// The account's name; one that exists is used as it is.
        #[arg(default_value = DEFAULT_ACCOUNT)]
        account: String,
        /// The agent's name in flows, approvals and the audit log.
        #[arg(long)]
        name: Option<String>,
        /// The person of the team it works for, as for `accounts allow`.
        #[arg(long = "for", value_name = "PERSON")]
        person: Option<String>,
        /// Only show the commands; change nothing.
        #[arg(long)]
        print: bool,
        /// A host its programs may reach, as for `accounts hosts --add`.
        #[arg(long, value_name = "HOST")]
        host: Vec<String>,
        /// Leave its network open, and open it when setup closed it before.
        #[arg(long)]
        open_network: bool,
        #[command(flatten)]
        how: How,
    },
    /// Try, as the agent's account, what it can reach: your files, your
    /// programs, your channel to the daemon and administrator rights. Exits
    /// with 1 when something is wrong.
    Check {
        #[arg(default_value = DEFAULT_ACCOUNT)]
        account: String,
        /// Its network is to be open: a warning then, not an error.
        #[arg(long)]
        open_network: bool,
        #[command(flatten)]
        password: Password,
    },
    /// The hosts that an account's programs reach through `oxytalon
    /// agent-run`: its model's, a package registry's. Without options, show
    /// them. Not the project's scope: targets are reached over MCP only.
    Hosts {
        /// The account's name or id, as `accounts list` shows it.
        account: String,
        /// `HOST`, `HOST:PORT` or `*.DOMAIN[:PORT]`; port 443 by default.
        #[arg(long, value_name = "HOST")]
        add: Vec<String>,
        #[arg(long, value_name = "HOST")]
        remove: Vec<String>,
        /// The most its programs may send to a listed host in a day (UTC):
        /// `HOST=20M` (K, M or G; `HOST=none` takes the limit off).
        #[arg(long, value_name = "HOST=SIZE", value_parser = host_limit)]
        limit: Vec<(String, u64)>,
    },
    /// Shut out an account that `accounts setup` made, end what it runs and
    /// remove it from this machine. Its home directory stays.
    Delete {
        account: String,
        /// Only show the commands; change nothing.
        #[arg(long)]
        print: bool,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
    },
    /// The accounts that may use this project, and where each connects.
    List,
    /// Let an account of this machine use the project: as an AI agent over
    /// MCP, or with --role as a person of the team. It cannot use the
    /// project in any other way: not as you, and not under another name.
    Allow {
        /// The account's name, as the operating system knows it.
        account: String,
        /// The name in flows, approvals and the audit log (`agent:NAME`, or
        /// `user:NAME` for a person). Default: the account's name.
        #[arg(long)]
        name: Option<String>,
        /// What it may do. `viewer` reads everything, the logins in recorded
        /// traffic included; `tester` also sends, scans and edits; `lead`
        /// also decides on scope, people, settings, stored logins and
        /// agents. Run this again to change it.
        #[arg(long, default_value = "agent", value_parser = ["agent", "viewer", "tester", "lead"])]
        role: String,
        /// For an agent: the person of the list it works for. It is recorded
        /// as `agent:PERSON/NAME`, never has more rights than they have, is
        /// approved by them or a lead, and is shut out with them. Without
        /// this, an agent stays with the person it has; to take it from
        /// them, use `accounts rm` first.
        #[arg(long = "for", value_name = "PERSON")]
        person: Option<String>,
    },
    /// Shut an account out again. Its connections end at once.
    Rm {
        /// The account's name or id, as `accounts list` shows it.
        account: String,
    },
}

#[derive(clap::Args)]
pub(crate) struct How {
    /// Do not ask before changing the machine.
    #[arg(long)]
    yes: bool,
    #[command(flatten)]
    password: Password,
}

#[derive(clap::Args)]
pub(crate) struct Password {
    /// Windows: read the account's password from standard input.
    #[arg(long)]
    password_stdin: bool,
}

impl Password {
    /// Ask for it, never on the command line: other programs can read that.
    fn get(&self, prompt: &str) -> Result<String, Error> {
        let p = if self.password_stdin {
            crate::lock::stdin_line()?
        } else if std::io::stdin().is_terminal() {
            crate::lock::hidden(prompt).map_err(|e| Error::invalid(format!("password: {e}")))?
        } else {
            return Err(Error::invalid(
                "the account's password is needed: run this in a terminal, or give it with \
                 --password-stdin",
            ));
        };
        if p.is_empty() {
            return Err(Error::invalid("an account for an agent needs a password"));
        }
        Ok(p)
    }
}

impl AccountsCmd {
    /// Works on this machine's accounts, not only on the project's list.
    pub(crate) fn is_for_this_machine(&self) -> bool {
        matches!(
            self,
            AccountsCmd::Setup { .. } | AccountsCmd::Check { .. } | AccountsCmd::Delete { .. }
        )
    }
}

/// `oxytalon agent-probe`: answer the question on standard input.
pub(crate) fn probe() -> Result<(), Error> {
    let mut text = String::new();
    std::io::stdin()
        .take(4 << 20)
        .read_to_string(&mut text)
        .map_err(|e| Error::invalid(format!("standard input: {e}")))?;
    let ask: Ask =
        serde_json::from_str(&text).map_err(|e| Error::invalid(format!("the question: {e}")))?;
    println!("{}", json!(probe::answer(&ask)?));
    Ok(())
}

/// Said after an account got its entrance.
fn how_to_start(a: &pb::Account) -> String {
    format!(
        "Start the agent as that account, never as your own, with its program in the place of \
         PROGRAM:\n{}",
        start_command(Os::here(), &a.account, &agent_program(), &a.address)
    )
}

/// Said to a person's lead after the account got its entrance.
fn how_to_open(a: &pb::Account, url: Option<&str>) -> String {
    let here = format!(
        "{} opens the project from that account with:\n  oxytalon --entrance {} status",
        a.name, a.address
    );
    match url {
        None => here,
        Some(url) => format!(
            "{} opens the project from another computer with this address, in the desktop app \
             (Project, Remote) or after `oxytalon --remote`. It needs an ssh key for {} on this \
             server, and `oxytalon` installed here:\n  {url}\n\nOn this server itself, {here}",
            a.name, a.account
        ),
    }
}

/// What a person of the team opens from another computer.
fn url_of(a: &pb::Account, server: Option<&RemoteUrl>) -> Option<String> {
    if a.role == "agent" {
        return None;
    }
    RemoteUrl::to_entrance(&a.account, &a.address, server)
}

fn host_limit(text: &str) -> Result<(String, u64), String> {
    let bad = || format!("{text:?}: give HOST=SIZE, such as api.example.com=20M");
    let (host, size) = text.rsplit_once('=').ok_or_else(bad)?;
    let size = size.trim().to_ascii_uppercase();
    if size == "NONE" {
        return Ok((host.trim().into(), 0));
    }
    let digits = size.trim_end_matches(|c: char| !c.is_ascii_digit());
    let unit = match &size[digits.len()..] {
        "" | "B" => 1,
        "K" | "KB" => 1 << 10,
        "M" | "MB" => 1 << 20,
        "G" | "GB" => 1 << 30,
        _ => return Err(bad()),
    };
    let n: u64 = digits.parse().map_err(|_| bad())?;
    match n.checked_mul(unit) {
        Some(n) if n > 0 => Ok((host.trim().into(), n)),
        _ => Err(bad()),
    }
}

/// What was sent to a listed host, with its limit.
fn sent(u: &pb::HostUse) -> String {
    let size = |n: u64| match n {
        0..1024 => format!("{n} bytes"),
        1024..1_048_576 => format!("{} KB", n / 1024),
        _ => format!("{:.1} MB", n as f64 / 1_048_576.0),
    };
    let most = match u.limit_per_day {
        0 => "no limit".to_string(),
        n => format!("at most {} a day", size(n)),
    };
    format!("\n  {}: {} sent today, {most}", u.host, size(u.sent_today))
}

fn hosts_line(a: &pb::Account) -> String {
    if a.hosts.is_empty() {
        format!(
            "{} reaches no host through agent-run; add one with `oxytalon accounts hosts {} \
             --add HOST`",
            a.account, a.account
        )
    } else {
        let each: String = a.host_use.iter().map(sent).collect();
        format!("{} may reach {}{each}", a.account, a.hosts.join(", "))
    }
}

fn to_json(a: &pb::Account) -> Value {
    json!({
        "account": a.account,
        "id": a.id,
        "role": a.role,
        "name": a.name,
        "person": (!a.person.is_empty()).then_some(&a.person),
        "address": a.address,
        "hosts": a.hosts,
        "host_use": (a.host_use.iter())
            .map(|u| json!({
                "host": u.host,
                "sent_today": u.sent_today,
                "limit_per_day": (u.limit_per_day > 0).then_some(u.limit_per_day),
            }))
            .collect::<Vec<_>>(),
        "connections": a.connections,
        "problem": (!a.problem.is_empty()).then_some(&a.problem),
    })
}

/// Its name as flows and the audit log have it.
fn recorded_name(a: &pb::Account) -> String {
    match a.person.as_str() {
        "" => a.name.clone(),
        person => format!("{person}/{}", a.name),
    }
}

fn line(a: &pb::Account) -> String {
    let mut s = format!(
        "{} (id {})  {}:{}  {} connected\n  {}",
        a.account,
        a.id,
        a.role,
        recorded_name(a),
        a.connections,
        a.address
    );
    if !a.hosts.is_empty() {
        s.push_str(&format!("\n  may reach {}", a.hosts.join(", ")));
    }
    if !a.problem.is_empty() {
        s.push_str(&format!("\n  no entrance: {}", a.problem));
    }
    s
}

/// Show a plan on standard error, so that the reply stays alone on standard
/// output.
fn show(steps: &[Step]) {
    for (n, s) in steps.iter().enumerate() {
        let who = if s.admin { "  (administrator)" } else { "" };
        eprintln!("{}. {}{who}", n + 1, s.what);
        for l in s.command().lines() {
            eprintln!("     {l}");
        }
    }
}

fn plan_json(steps: &[Step]) -> Value {
    let one = |s: &Step| json!({ "what": s.what, "admin": s.admin, "command": s.command() });
    json!(steps.iter().map(one).collect::<Vec<_>>())
}

/// Show the plan and ask whether to go on.
fn agree(steps: &[Step], yes: bool) -> Result<(), Error> {
    show(steps);
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Err(Error::invalid(
            "this changes the machine: run it in a terminal, or with --yes",
        ));
    }
    eprint!("Do this? [y/N] ");
    let _ = std::io::stderr().flush();
    let answer = crate::lock::stdin_line()?;
    if matches!(answer.trim(), "y" | "Y" | "yes") {
        Ok(())
    } else {
        Err(Error::invalid("nothing was changed"))
    }
}

/// The accounts on the project's list.
async fn listed(c: &mut Client) -> Result<Vec<pb::Account>, Error> {
    let r = c.list_accounts(pb::ListAccountsRequest {}).await;
    Ok(r.map_err(st)?.into_inner().accounts)
}

async fn change_hosts(
    c: &mut Client,
    account: &str,
    add: Vec<String>,
    remove: Vec<String>,
    limits: Vec<(String, u64)>,
) -> Result<pb::Account, Error> {
    let r = c
        .change_account_hosts(pb::ChangeAccountHostsRequest {
            account: account.into(),
            add,
            remove,
            limits: limits.into_iter().collect(),
        })
        .await;
    Ok(r.map_err(st)?.into_inner())
}

/// Everything the account must not reach, and the one thing it must.
fn check(
    account: &str,
    password: Option<&str>,
    project: &Path,
    entrance: Option<&pb::Account>,
    open: bool,
) -> Result<Vec<Point>, Error> {
    let network = run::look(account)?.network;
    let (id, _) = oxytalon_accounts::lookup(account)?;
    let program = run::copy_path();
    if !program.exists() {
        return Err(Error::invalid(format!(
            "{account} has no oxytalon of its own at {}: run `oxytalon accounts setup {account}`",
            program.display()
        )));
    }
    let project = std::fs::canonicalize(project)
        .map_err(|e| Error::invalid(format!("{}: {e}", project.display())))?;
    #[cfg(unix)]
    let channel = project.join("run/daemon.sock").display().to_string();
    #[cfg(windows)]
    let channel = oxytalon_api::pipe_name(&project);
    let config = oxytalon_core::defaults::user_dir();
    // It can be somewhere else than with the configuration.
    let key_file = oxytalon_core::keys::default_file();
    let mut ask = Ask::of(&project, config.as_deref(), key_file, channel);
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| Error::internal(format!("a port to try: {e}")))?;
    ask.port = listener.local_addr().ok().map(|a| a.port());
    let reach = probe::Reach {
        owner: oxytalon_accounts::network::reaches_out(),
        open,
        // One that is open is told of as such.
        kept: !network.limited || network.is_kept(Os::here()),
    };
    let ran = run::as_account(
        account,
        password,
        &program,
        &["agent-probe"],
        &json!(ask).to_string(),
        false,
    )?;
    let answer: Answer = serde_json::from_str(ran.out.trim()).map_err(|_| {
        let said = oxytalon_model::text::visible_line(ran.err.trim());
        Error::internal(format!("the check did not run as {account}: {said}"))
    })?;
    drop(listener);
    let mut points = probe::judge(&answer, &id, reach);
    points.insert(
        0,
        match entrance.filter(|a| a.id == id) {
            None => Point {
                state: State::Problem,
                what: "It is not on this project's list, so it cannot use OxyTalon here".into(),
                fix: format!("oxytalon accounts allow {account}"),
            },
            Some(a) => {
                let hello = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                    "protocolVersion": "2025-11-25", "capabilities": {},
                    "clientInfo": { "name": "accounts-check", "version": "1" },
                } });
                let args = ["agent-connect", &a.address];
                let ran = run::as_account(
                    account,
                    password,
                    &program,
                    &args,
                    &format!("{hello}\n"),
                    true,
                )?;
                let why = match (&a.problem[..], ran.err.trim()) {
                    ("", said) => oxytalon_model::text::visible_line(said),
                    (p, _) => p.to_string(),
                };
                probe::point(
                    ran.out.contains("serverInfo"),
                    "It can use this project over MCP",
                    format!("It cannot use this project over MCP: {why}"),
                    "Look at the daemon's log, run/daemon.log in the project",
                )
            }
        },
    );
    if let Some(a) = entrance.filter(|a| a.id == id && a.hosts.is_empty() && !open) {
        points.push(Point {
            state: State::Warning,
            what: "It may reach no host at all, its own model included".into(),
            fix: format!("oxytalon accounts hosts {} --add HOST", a.account),
        });
    }
    Ok(points)
}

fn report(points: &[Point]) -> String {
    let mut l = Vec::new();
    for p in points {
        let mark = match p.state {
            State::Ok => "ok      ",
            State::Warning => "warning ",
            State::Problem => "PROBLEM ",
        };
        l.push(format!("{mark} {}", p.what));
        if !p.fix.is_empty() {
            l.push(format!("          {}", p.fix));
        }
    }
    l.join("\n")
}

fn verdict(points: &[Point]) -> ExitCode {
    if points.iter().any(|p| p.state == State::Problem) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

const ACCOUNT_PASSWORD: &str = "Password of the agent's account: ";

pub(crate) async fn accounts(
    cmd: AccountsCmd,
    client: impl AsyncFnOnce() -> Result<Client, Error>,
    project: &Path,
    server: Option<&RemoteUrl>,
    out: &Output,
) -> Result<ExitCode, Error> {
    match cmd {
        AccountsCmd::Setup {
            account,
            name,
            person,
            print,
            host,
            open_network,
            how,
        } => {
            let mut machine = run::look(&account)?;
            machine.network.open = open_network;
            let steps = plan::setup(Os::here(), &account, &machine)?;
            if print {
                out.ok(&json!({ "steps": plan_json(&steps) }), || {
                    show(&steps);
                    "nothing was changed".into()
                });
                return Ok(ExitCode::SUCCESS);
            }
            // First, so that nothing changes for a project that cannot be
            // opened.
            let c = &mut client().await?;
            let mut password = None;
            if !steps.is_empty() {
                agree(&steps, how.yes)?;
                if run::needs_password(&steps) {
                    password = Some(how.password.get("Password for the new account: ")?);
                }
                run::apply(&steps, password.as_deref())?;
            }
            let mut a = c
                .allow_account(pb::AllowAccountRequest {
                    account: account.clone(),
                    role: "agent".into(),
                    name: name.unwrap_or_default(),
                    person: person.unwrap_or_default(),
                })
                .await
                .map_err(st)?
                .into_inner();
            if !host.is_empty() {
                a = change_hosts(c, &a.id, host, Vec::new(), Vec::new()).await?;
            }
            if run::PASSWORD_TO_RUN && password.is_none() {
                password = Some(how.password.get(ACCOUNT_PASSWORD)?);
            }
            let points = check(
                &account,
                password.as_deref(),
                project,
                Some(&a),
                open_network,
            )?;
            let config = mcp_config(&agent_program(), &a.address);
            let mut v = to_json(&a);
            v["steps"] = plan_json(&steps);
            v["check"] = json!(points);
            v["mcp_config"] = config.clone();
            v["start"] = json!(start_command(
                Os::here(),
                &a.account,
                &agent_program(),
                &a.address
            ));
            out.ok(&v, || {
                format!(
                    "{}\n\n{}\n\nMCP configuration for {}:\n{}\n\n{}",
                    line(&a),
                    report(&points),
                    a.account,
                    serde_json::to_string_pretty(&config).unwrap_or_default(),
                    how_to_start(&a)
                )
            });
            return Ok(verdict(&points));
        }
        AccountsCmd::Check {
            account,
            open_network,
            password,
        } => {
            let all = listed(&mut client().await?).await?;
            let (id, _) = oxytalon_accounts::lookup(&account)?;
            let password = if run::PASSWORD_TO_RUN {
                Some(password.get(ACCOUNT_PASSWORD)?)
            } else {
                None
            };
            let entrance = all.iter().find(|a| a.id == id);
            let points = check(
                &account,
                password.as_deref(),
                project,
                entrance,
                open_network,
            )?;
            out.ok(
                &json!({ "account": account, "id": id, "check": points }),
                || report(&points),
            );
            return Ok(verdict(&points));
        }
        AccountsCmd::Delete {
            account,
            print,
            yes,
        } => {
            run::made_here(&account)?;
            let steps = plan::delete(Os::here(), &account, &run::look_network(&account));
            if print {
                out.ok(&json!({ "steps": plan_json(&steps) }), || {
                    show(&steps);
                    "nothing was changed".into()
                });
                return Ok(ExitCode::SUCCESS);
            }
            let c = &mut client().await?;
            let (id, _) = oxytalon_accounts::lookup(&account)?;
            agree(&steps, yes)?;
            if listed(c).await?.iter().any(|a| a.id == id) {
                c.remove_account(pb::RemoveAccountRequest {
                    account: id.clone(),
                })
                .await
                .map_err(st)?;
            }
            run::apply(&steps, None)?;
            out.ok(
                &json!({ "deleted": { "account": account, "id": id } }),
                || {
                    format!(
                        "{account} is gone; its home directory is still there. Other projects \
                         that list it keep it on their list: `oxytalon accounts rm {account}` in \
                         each."
                    )
                },
            );
        }
        AccountsCmd::Hosts {
            account,
            add,
            remove,
            limit,
        } => {
            let c = &mut client().await?;
            let a = if add.is_empty() && remove.is_empty() && limit.is_empty() {
                let mut all = listed(c).await?.into_iter();
                all.find(|a| a.account == account || a.id == account)
                    .ok_or_else(|| {
                        Error::new(
                            oxytalon_model::ErrorCode::NotFound,
                            format!("{account} is not on this project's list"),
                        )
                    })?
            } else {
                change_hosts(c, &account, add, remove, limit).await?
            };
            out.ok(&to_json(&a), || hosts_line(&a));
        }
        AccountsCmd::List => {
            let all = listed(&mut client().await?).await?;
            let one = |a: &pb::Account| {
                let mut v = to_json(a);
                v["url"] = json!(url_of(a, server));
                v
            };
            let v: Vec<Value> = all.iter().map(one).collect();
            out.ok(&json!({ "accounts": v }), || {
                if all.is_empty() {
                    return "no other account may use this project".into();
                }
                let one = |a| match url_of(a, server) {
                    Some(url) => format!("{}\n  {url}", line(a)),
                    None => line(a),
                };
                let l: Vec<String> = all.iter().map(one).collect();
                l.join("\n")
            });
        }
        AccountsCmd::Allow {
            account,
            name,
            role,
            person,
        } => {
            let a = client()
                .await?
                .allow_account(pb::AllowAccountRequest {
                    account,
                    role,
                    name: name.unwrap_or_default(),
                    person: person.unwrap_or_default(),
                })
                .await
                .map_err(st)?
                .into_inner();
            if a.role != "agent" {
                let url = url_of(&a, server);
                let mut v = to_json(&a);
                v["url"] = json!(url);
                out.ok(&v, || {
                    format!("{}\n\n{}", line(&a), how_to_open(&a, url.as_deref()))
                });
                return Ok(ExitCode::SUCCESS);
            }
            let config = mcp_config(&agent_program(), &a.address);
            let mut v = to_json(&a);
            v["mcp_config"] = config.clone();
            v["start"] = json!(start_command(
                Os::here(),
                &a.account,
                &agent_program(),
                &a.address
            ));
            out.ok(&v, || {
                format!(
                    "{}\n\nMCP configuration for {}:\n{}\n\nThat account needs an `oxytalon` it \
                     can run and cannot change; `oxytalon accounts setup {}` puts one there, \
                     closes its network and checks what else it can reach.\n\n{}",
                    line(&a),
                    a.account,
                    serde_json::to_string_pretty(&config).unwrap_or_default(),
                    a.account,
                    how_to_start(&a)
                )
            });
        }
        AccountsCmd::Rm { account } => {
            let a = client()
                .await?
                .remove_account(pb::RemoveAccountRequest { account })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(
                &json!({ "removed": { "account": a.account, "id": a.id, "name": a.name } }),
                || {
                    format!(
                        "{} can no longer use this project. Jobs it started go on until they \
                         end or you cancel them.",
                        a.account
                    )
                },
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_limit_is_read_with_its_unit() {
        let ok = |t: &str| super::host_limit(t).unwrap();
        assert_eq!(ok("a.test=20M"), ("a.test".into(), 20 << 20));
        assert_eq!(ok("a.test:8443=5kb").1, 5 << 10);
        assert_eq!(ok("a.test=none").1, 0);
        for bad in [
            "a.test",
            "a.test=",
            "a.test=0",
            "a.test=5T",
            "a.test=-1",
            "a.test=99999999999G",
        ] {
            assert!(super::host_limit(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_windows_address_survives_the_configuration() {
        let address = r"\\.\pipe\oxytalon-account-S-1-5-21-1-ab";
        let text = oxytalon_accounts::start::mcp_config("oxytalon", address).to_string();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["mcpServers"]["oxytalon"]["args"][1], address);
    }
}
