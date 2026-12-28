//! `oxytalon accounts`: other accounts of the machine that may use a
//! project. Today that means an AI agent in an account of its own.

use std::io::{IsTerminal, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;
use oxytalon_accounts::plan::{self, Os, Step};
use oxytalon_accounts::probe::{self, Answer, Ask, Point, State};
use oxytalon_accounts::{DEFAULT_ACCOUNT, run};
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
        /// Only show the commands; change nothing.
        #[arg(long)]
        print: bool,
        #[command(flatten)]
        how: How,
    },
    /// Try, as the agent's account, what it can reach: your files, your
    /// programs, your channel to the daemon and administrator rights. Exits
    /// with 1 when something is wrong.
    Check {
        #[arg(default_value = DEFAULT_ACCOUNT)]
        account: String,
        #[command(flatten)]
        password: Password,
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
    /// Let an account of this machine use the project over MCP, as an agent,
    /// and show the MCP configuration for it. It cannot use the project in
    /// any other way: not as you, and not under another name.
    Allow {
        /// The account's name, as the operating system knows it.
        account: String,
        /// The agent's name in flows, approvals and the audit log
        /// (`agent:NAME`). Default: the account's name.
        #[arg(long)]
        name: Option<String>,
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

/// The program an agent's account starts: its own copy when there is one.
fn agent_program() -> String {
    let copy = run::copy_path();
    if copy.exists() {
        copy.display().to_string()
    } else {
        // Not the caller's own path: the account may not reach it.
        "oxytalon".into()
    }
}

/// What goes in the configuration of the agent's MCP client.
fn mcp_config(program: &str, address: &str) -> Value {
    json!({ "mcpServers": { "oxytalon": {
        "command": program,
        "args": ["agent-connect", address],
    } } })
}

fn to_json(a: &pb::Account) -> Value {
    json!({
        "account": a.account,
        "id": a.id,
        "role": a.role,
        "name": a.name,
        "address": a.address,
        "connections": a.connections,
        "problem": (!a.problem.is_empty()).then_some(&a.problem),
    })
}

fn line(a: &pb::Account) -> String {
    let mut s = format!(
        "{} (id {})  {}:{}  {} connected\n  {}",
        a.account, a.id, a.role, a.name, a.connections, a.address
    );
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

/// Everything the account must not reach, and the one thing it must.
fn check(
    account: &str,
    password: Option<&str>,
    project: &Path,
    entrance: Option<&pb::Account>,
) -> Result<Vec<Point>, Error> {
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
    let ask = Ask::of(&project, config.as_deref(), key_file, channel);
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
    let mut points = probe::judge(&answer, &id);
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
    out: &Output,
) -> Result<ExitCode, Error> {
    match cmd {
        AccountsCmd::Setup {
            account,
            name,
            print,
            how,
        } => {
            let steps = plan::setup(Os::here(), &account, &run::look(&account)?)?;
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
            let a = c
                .allow_account(pb::AllowAccountRequest {
                    account: account.clone(),
                    role: "agent".into(),
                    name: name.unwrap_or_default(),
                })
                .await
                .map_err(st)?
                .into_inner();
            if run::PASSWORD_TO_RUN && password.is_none() {
                password = Some(how.password.get(ACCOUNT_PASSWORD)?);
            }
            let points = check(&account, password.as_deref(), project, Some(&a))?;
            let config = mcp_config(&agent_program(), &a.address);
            let mut v = to_json(&a);
            v["steps"] = plan_json(&steps);
            v["check"] = json!(points);
            v["mcp_config"] = config.clone();
            out.ok(&v, || {
                format!(
                    "{}\n\n{}\n\nMCP configuration for {}:\n{}\n\nStart the agent as that \
                     account, never as your own.",
                    line(&a),
                    report(&points),
                    a.account,
                    serde_json::to_string_pretty(&config).unwrap_or_default()
                )
            });
            return Ok(verdict(&points));
        }
        AccountsCmd::Check { account, password } => {
            let all = listed(&mut client().await?).await?;
            let (id, _) = oxytalon_accounts::lookup(&account)?;
            let password = if run::PASSWORD_TO_RUN {
                Some(password.get(ACCOUNT_PASSWORD)?)
            } else {
                None
            };
            let entrance = all.iter().find(|a| a.id == id);
            let points = check(&account, password.as_deref(), project, entrance)?;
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
            let steps = plan::delete(Os::here(), &account);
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
        AccountsCmd::List => {
            let all = listed(&mut client().await?).await?;
            let v: Vec<Value> = all.iter().map(to_json).collect();
            out.ok(&json!({ "accounts": v }), || {
                if all.is_empty() {
                    return "no other account may use this project".into();
                }
                let l: Vec<String> = all.iter().map(line).collect();
                l.join("\n")
            });
        }
        AccountsCmd::Allow { account, name } => {
            let a = client()
                .await?
                .allow_account(pb::AllowAccountRequest {
                    account,
                    role: "agent".into(),
                    name: name.unwrap_or_default(),
                })
                .await
                .map_err(st)?
                .into_inner();
            let config = mcp_config(&agent_program(), &a.address);
            let mut v = to_json(&a);
            v["mcp_config"] = config.clone();
            out.ok(&v, || {
                format!(
                    "{}\n\nMCP configuration for {}:\n{}\n\nThat account needs an `oxytalon` it \
                     can run and cannot change; `oxytalon accounts setup {}` puts one there and \
                     checks what else it can reach.",
                    line(&a),
                    a.account,
                    serde_json::to_string_pretty(&config).unwrap_or_default(),
                    a.account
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
    fn a_windows_address_survives_the_configuration() {
        let address = r"\\.\pipe\oxytalon-account-S-1-5-21-1-ab";
        let text = super::mcp_config("oxytalon", address).to_string();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["mcpServers"]["oxytalon"]["args"][1], address);
    }
}
