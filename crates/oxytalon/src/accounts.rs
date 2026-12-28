//! `oxytalon accounts`: other accounts of the machine that may use a
//! project. Today that means an AI agent in an account of its own.

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use crate::{Output, st};

#[derive(Subcommand)]
pub(crate) enum AccountsCmd {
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

/// What goes in the configuration of the agent's MCP client. The program is
/// named, not its path: the owner's copy may be one the account cannot run.
fn mcp_config(address: &str) -> Value {
    json!({ "mcpServers": { "oxytalon": {
        "command": "oxytalon",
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

pub(crate) async fn accounts(cmd: AccountsCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        AccountsCmd::List => {
            let r = c
                .list_accounts(pb::ListAccountsRequest {})
                .await
                .map_err(st)?
                .into_inner();
            let v: Vec<Value> = r.accounts.iter().map(to_json).collect();
            out.ok(&json!({ "accounts": v }), || {
                if r.accounts.is_empty() {
                    return "no other account may use this project".into();
                }
                let l: Vec<String> = r.accounts.iter().map(line).collect();
                l.join("\n")
            });
        }
        AccountsCmd::Allow { account, name } => {
            let a = c
                .allow_account(pb::AllowAccountRequest {
                    account,
                    role: "agent".into(),
                    name: name.unwrap_or_default(),
                })
                .await
                .map_err(st)?
                .into_inner();
            let config = mcp_config(&a.address);
            let mut v = to_json(&a);
            v["mcp_config"] = config.clone();
            out.ok(&v, || {
                format!(
                    "{}\n\nMCP configuration for {}:\n{}\n\nThat account needs an `oxytalon` it \
                     can run and cannot change, for example one in a directory for all users.",
                    line(&a),
                    a.account,
                    serde_json::to_string_pretty(&config).unwrap_or_default()
                )
            });
        }
        AccountsCmd::Rm { account } => {
            let a = c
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
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_windows_address_survives_the_configuration() {
        let address = r"\\.\pipe\oxytalon-account-S-1-5-21-1-ab";
        let text = super::mcp_config(address).to_string();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["mcpServers"]["oxytalon"]["args"][1], address);
    }
}
