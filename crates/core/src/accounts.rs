//! The other accounts of this machine that may use the project, and as what.
//!
//! The daemon's own channel is for its owner alone. An account listed here
//! gets an entrance of its own (`oxytalon_api::doors`), and the operating
//! system says who is on the other side of it: nothing the caller declares
//! about itself counts.
//!
//! An entry has a **role**. Today there is one, [`Role::Agent`]: MCP only, as
//! `agent:NAME`, under every rule that holds for agents. Other people of the
//! project can later be roles of their own in the same list; an unknown role
//! gets no entrance.

use std::sync::{Mutex, PoisonError};

use oxytalon_model::{Error, ErrorCode, Origin};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::watch;

use crate::{Engine, lock};

pub(crate) const SETTING: &str = "access.accounts";

/// Accounts a project lists at most.
pub const MAX_ACCOUNTS: usize = 32;

/// What an account may be in the project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// An AI agent: MCP only, policy and approvals apply.
    #[default]
    Agent,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Agent => "agent",
        }
    }

    /// Empty is the role with the fewest rights.
    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "" | "agent" => Ok(Role::Agent),
            _ => Err(Error::invalid(format!(
                "unknown role {s:?}: the only role is agent"
            ))),
        }
    }
}

/// An account that may use this project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    /// The operating system's name for it.
    pub account: String,
    /// What the operating system knows it by, and what is compared: a user
    /// id on Unix, a SID on Windows.
    pub id: String,
    pub role: Role,
    /// Its name in this project: flows and the audit log say `agent:NAME`.
    pub name: String,
}

pub(crate) struct AccountsState {
    live: watch::Sender<Vec<Account>>,
    /// Held while the list is read, changed and stored.
    changing: Mutex<()>,
}

impl Default for AccountsState {
    fn default() -> Self {
        Self {
            live: watch::Sender::new(Vec::new()),
            changing: Mutex::new(()),
        }
    }
}

impl Engine {
    /// Read the stored list into the live copy (at open). A list this build
    /// cannot read lets nobody in.
    pub(crate) fn load_accounts(&self) -> Result<(), Error> {
        let stored = self.store().setting(SETTING)?;
        let list = stored.map(serde_json::from_value::<Vec<Account>>);
        self.accounts
            .live
            .send_replace(list.transpose().unwrap_or_else(|e| {
                tracing::warn!(error = %e, "{SETTING} cannot be read: no other account gets in");
                None
            }).unwrap_or_default());
        Ok(())
    }

    /// The accounts that may use this project. A read.
    pub fn accounts(&self) -> Vec<Account> {
        self.accounts.live.borrow().clone()
    }

    /// The list, and every change of it.
    pub fn watch_accounts(&self) -> watch::Receiver<Vec<Account>> {
        self.accounts.live.subscribe()
    }

    /// Let `account` use this project (person-only, audited
    /// `access.account.allow`). An account already listed gets the new role
    /// and name. An empty `name` takes the account's.
    pub fn allow_account(
        &self,
        actor: &Origin,
        account: &str,
        role: Role,
        name: &str,
    ) -> Result<Account, Error> {
        crate::agent::human_only(actor, "decide which accounts may use this project")?;
        let (id, full) = find(account)?;
        let name = match name {
            "" => account.rsplit('\\').next().unwrap_or(account),
            n => n,
        };
        check_name(name)?;
        let new = Account {
            account: full,
            id,
            role,
            name: name.to_string(),
        };
        let _one = self
            .accounts
            .changing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut list = self.accounts();
        list.retain(|a| a.id != new.id);
        if let Some(a) = list.iter().find(|a| a.name.eq_ignore_ascii_case(name)) {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "the name {name} is already that of the account {}",
                    a.account
                ),
            ));
        }
        if list.len() >= MAX_ACCOUNTS {
            return Err(Error::invalid(format!(
                "a project lists at most {MAX_ACCOUNTS} accounts"
            )));
        }
        list.push(new.clone());
        self.store_accounts(actor, list, "access.account.allow", &new)?;
        Ok(new)
    }

    /// Shut `account` (its name or id) out again, at once: its open
    /// connections end (person-only, audited `access.account.remove`).
    pub fn remove_account(&self, actor: &Origin, account: &str) -> Result<Account, Error> {
        crate::agent::human_only(actor, "decide which accounts may use this project")?;
        let _one = self
            .accounts
            .changing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut list = self.accounts();
        // By what is stored: the account itself may be gone by now.
        let at = list
            .iter()
            .position(|a| a.id == account || same_name(&a.account, account))
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("the account {account} is not on this project's list"),
                )
            })?;
        let gone = list.remove(at);
        self.store_accounts(actor, list, "access.account.remove", &gone)?;
        Ok(gone)
    }

    fn store_accounts(
        &self,
        actor: &Origin,
        list: Vec<Account>,
        action: &str,
        which: &Account,
    ) -> Result<(), Error> {
        let v = serde_json::to_value(&list).map_err(|e| Error::internal(e.to_string()))?;
        self.store()
            .set_setting(actor, SETTING, &v, action, &json!(which))?;
        self.accounts.live.send_replace(list);
        Ok(())
    }
}

fn check_name(name: &str) -> Result<(), Error> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    if name.is_empty() || name.len() > 64 || !name.bytes().all(plain) {
        return Err(Error::invalid(format!(
            "{name:?} cannot be a name here: give one of 1-64 of A-Z a-z 0-9 . _ -"
        )));
    }
    if name.eq_ignore_ascii_case(lock::NAME) {
        return Err(Error::invalid(format!(
            "the name {name} is taken: it stands for calls without the owner's passphrase"
        )));
    }
    Ok(())
}

/// Windows account names have no case and may leave the computer out.
fn same_name(stored: &str, given: &str) -> bool {
    if cfg!(windows) {
        let short = stored.rsplit('\\').next().unwrap_or(stored);
        stored.eq_ignore_ascii_case(given) || short.eq_ignore_ascii_case(given)
    } else {
        stored == given
    }
}

/// Look `account` up on this machine: its id and full name. Refuses the
/// daemon's own account and those that need no permission to do anything.
fn find(account: &str) -> Result<(String, String), Error> {
    if account.is_empty() || account.len() > 256 || account.chars().any(char::is_control) {
        return Err(Error::invalid(
            "give the name of an account of this machine",
        ));
    }
    let (id, full) = lookup(account)?;
    if id == own_id()? {
        return Err(Error::invalid(format!(
            "{account} is the account the daemon runs as: a program in it can already do \
             everything you can. Give the agent an account of its own"
        )));
    }
    if id == ADMIN_ID {
        return Err(Error::invalid(format!(
            "{account} can already do everything on this machine; use an ordinary account"
        )));
    }
    Ok((id, full))
}

#[cfg(unix)]
const ADMIN_ID: &str = "0";
#[cfg(windows)]
const ADMIN_ID: &str = "S-1-5-18";

/// The id of the account this process runs as.
#[cfg(unix)]
pub fn own_id() -> Result<String, Error> {
    id_of(None)
}

#[cfg(windows)]
pub fn own_id() -> Result<String, Error> {
    oxytalon_winsec::current_user_sid().map_err(|e| Error::internal(format!("own account: {e}")))
}

#[cfg(unix)]
fn lookup(account: &str) -> Result<(String, String), Error> {
    // `id` also takes a number; the list should show a name.
    if account.starts_with('+') || account.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::invalid("give the account's name, not its number"));
    }
    Ok((id_of(Some(account))?, account.to_string()))
}

/// `id -u`: the system's own lookup, whatever it reads its accounts from.
#[cfg(unix)]
fn id_of(account: Option<&str>) -> Result<String, Error> {
    const ID: &str = "/usr/bin/id";
    let program = if std::path::Path::new(ID).exists() {
        ID
    } else {
        "id"
    };
    let mut cmd = std::process::Command::new(program);
    cmd.arg("-u");
    if let Some(a) = account {
        cmd.args(["--", a]);
    }
    let out = cmd
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| Error::internal(format!("{program}: {e}")))?;
    let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || id.parse::<u32>().is_err() {
        return Err(Error::new(
            ErrorCode::NotFound,
            format!(
                "this machine has no account {}",
                account.unwrap_or("of its own")
            ),
        ));
    }
    Ok(id)
}

#[cfg(windows)]
fn lookup(account: &str) -> Result<(String, String), Error> {
    oxytalon_winsec::user_account(account).map_err(|e| {
        if e.kind() == std::io::ErrorKind::InvalidInput {
            Error::invalid(e.to_string())
        } else {
            Error::new(
                ErrorCode::NotFound,
                format!("this machine has no account {account} ({e})"),
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_listed_kind_of_name_and_role_is_taken() {
        for bad in ["", "a b", "a/b", "no-passphrase", "NO-Passphrase", "ä"] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        assert!(check_name("ai-1.x_y").is_ok());
        assert_eq!(Role::parse("").unwrap(), Role::Agent);
        assert!(Role::parse("owner").is_err());
        let unknown = json!([{"account": "x", "id": "7", "role": "owner", "name": "x"}]);
        assert!(serde_json::from_value::<Vec<Account>>(unknown).is_err());
    }

    #[test]
    fn the_owner_and_the_system_are_no_other_account() {
        for bad in ["", "no-such-account-7f3a", "-u", "a\nb"] {
            assert!(find(bad).is_err(), "{bad:?}");
        }
        #[cfg(unix)]
        {
            assert!(find("root").is_err());
            assert!(find("0").is_err());
            assert!(find("+0").is_err());
            assert!(find("nobody").unwrap().0.parse::<u32>().unwrap() > 0);
        }
        #[cfg(windows)]
        {
            assert!(find("SYSTEM").is_err());
            assert!(find("Administrators").is_err());
            assert!(find("Guest").unwrap().0.starts_with("S-1-5-21-"));
            let me = std::env::var("USERNAME").unwrap();
            assert!(find(&me).is_err());
        }
    }
}
