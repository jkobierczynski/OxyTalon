//! The other accounts of this machine that may use the project, and as what.
//!
//! The daemon's own channel is for its owner alone. An account listed here
//! gets an entrance of its own (`oxytalon_api::doors`), and the operating
//! system says who is on the other side of it: nothing the caller declares
//! about itself counts.
//!
//! An entry has a **role**. [`Role::Agent`] gets MCP only, as `agent:NAME`,
//! under every rule that holds for agents. The others are people: they get the
//! whole API as far as their role goes, as `user:NAME` ([`Role::person`]). A
//! list with a role this build does not know lets nobody in.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use oxytalon_accounts::{ADMIN_ID, same_name};
pub use oxytalon_accounts::{lookup, own_id};
use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_net::{DestPattern, HostMatch};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::watch;

use crate::{Engine, lock};

pub(crate) const SETTING: &str = "access.accounts";

/// Accounts a project lists at most.
pub const MAX_ACCOUNTS: usize = 32;

/// Hosts an account may reach at most.
pub const MAX_HOSTS: usize = 200;

/// What an account may be in the project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// An AI agent: MCP only, policy and approvals apply.
    #[default]
    Agent,
    /// A person who reads.
    Viewer,
    /// A person who tests.
    Tester,
    /// A person who also decides about scope, people and secrets.
    Lead,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Agent => "agent",
            Role::Viewer => "viewer",
            Role::Tester => "tester",
            Role::Lead => "lead",
        }
    }

    /// What a person with this role may do; `None` for an agent.
    pub fn person(self) -> Option<oxytalon_model::Role> {
        match self {
            Role::Agent => None,
            Role::Viewer => Some(oxytalon_model::Role::Viewer),
            Role::Tester => Some(oxytalon_model::Role::Tester),
            Role::Lead => Some(oxytalon_model::Role::Lead),
        }
    }

    /// Empty is the role with the fewest rights.
    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "" | "agent" => Ok(Role::Agent),
            "viewer" => Ok(Role::Viewer),
            "tester" => Ok(Role::Tester),
            "lead" => Ok(Role::Lead),
            _ => Err(Error::invalid(format!(
                "unknown role {s:?}: use agent, viewer, tester or lead"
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
    /// Its name in this project: flows and the audit log say `agent:NAME`,
    /// or `user:NAME` for a person.
    pub name: String,
    /// The hosts its programs may reach through the daemon, each as
    /// `HOST:PORT` or `*.SUFFIX:PORT`. Nothing else: empty is none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// How many bytes its programs may send in a day (UTC) to what is listed
    /// under a host, for those of `hosts` that have a limit.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub limits: BTreeMap<String, u64>,
    /// For an agent, the person of this list it works for: it has no more
    /// rights than they have, and leaves the list with them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
}

impl Account {
    /// Who a call through this account's entrance is made by.
    pub fn caller(&self) -> Origin {
        match (self.role.person(), &self.person) {
            (None, Some(person)) => Origin::agent_of(person, &self.name),
            (None, None) => Origin::Agent(self.name.clone()),
            (Some(role), _) => Origin::Member {
                name: self.name.clone(),
                role,
            },
        }
    }

    /// Whether the list has `host`, as a program asked for it, and `port`.
    /// An address counts only where the list has that address itself.
    pub fn may_reach(&self, host: &str, port: u16) -> bool {
        self.rule_for(host, port).is_some()
    }

    /// What of the list lets its programs reach `host` and `port`: the most
    /// specific, whose limit is what counts.
    pub fn rule_for(&self, host: &str, port: u16) -> Option<&str> {
        if self.role != Role::Agent {
            return None;
        }
        let host = oxytalon_model::scope::normalize_host(host);
        let address = host.parse::<std::net::IpAddr>().is_ok();
        self.hosts
            .iter()
            .filter(|h| !(address && h.starts_with("*.")))
            .filter_map(|h| Some((h.as_str(), h.parse::<DestPattern>().ok()?)))
            .filter(|(_, p)| p.matches(&host, port))
            .max_by_key(|(_, p)| p.specificity())
            .map(|(h, _)| h)
    }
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

    /// What `person` may do now, by the list.
    pub fn person_role(&self, person: &str) -> Result<oxytalon_model::Role, Error> {
        let list = self.accounts.live.borrow();
        let row = list.iter().find(|a| a.name == person);
        row.and_then(|a| a.role.person()).ok_or_else(|| {
            Error::permission_denied(format!(
                "{person} is not one of the people of this project any more"
            ))
        })
    }

    /// The list, and every change of it.
    pub fn watch_accounts(&self) -> watch::Receiver<Vec<Account>> {
        self.accounts.live.subscribe()
    }

    /// Let `account` use this project (person-only, audited
    /// `access.account.allow`). An account already listed gets the new role
    /// and name; an agent's keeps its hosts and the person it works for. An
    /// empty `name` takes the account's.
    pub fn allow_account(
        &self,
        actor: &Origin,
        account: &str,
        role: Role,
        name: &str,
    ) -> Result<Account, Error> {
        self.allow(actor, account, role, name, None)
    }

    /// [`Self::allow_account`] for an agent that works for `person`, a name
    /// on the list.
    pub fn allow_agent_of(
        &self,
        actor: &Origin,
        account: &str,
        name: &str,
        person: &str,
    ) -> Result<Account, Error> {
        self.allow(actor, account, Role::Agent, name, Some(person))
    }

    fn allow(
        &self,
        actor: &Origin,
        account: &str,
        role: Role,
        name: &str,
        person: Option<&str>,
    ) -> Result<Account, Error> {
        crate::agent::human_only(actor, "decide which accounts may use this project")?;
        let (id, full) = find(account)?;
        let name = match name {
            "" => account.rsplit('\\').next().unwrap_or(account),
            n => n,
        };
        check_name(name)?;
        // The list of what an agent may do here is no limit to one that rules
        // the machine.
        if role == Role::Agent {
            let powers = oxytalon_accounts::probe::powers_of(account)?;
            if !powers.is_empty() {
                return Err(Error::invalid(format!(
                    "{account} is no account for an agent: it is in groups that make it an \
                     administrator of this machine ({}). Take it out of them, or make an account \
                     with `oxytalon accounts setup`",
                    powers.join(", ")
                )));
            }
        }
        let mut new = Account {
            account: full,
            id,
            role,
            name: name.to_string(),
            hosts: Vec::new(),
            limits: BTreeMap::new(),
            person: None,
        };
        let _one = self
            .accounts
            .changing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut list = self.accounts();
        if let Some(at) = list.iter().position(|a| a.id == new.id) {
            let old = list.remove(at);
            if role == Role::Agent {
                new.hosts = old.hosts;
                new.limits = old.limits;
                new.person = old.person;
            } else if old.role != Role::Agent {
                // Their agents go on under their new name.
                for a in &mut list {
                    if a.person.as_ref() == Some(&old.name) {
                        a.person = Some(new.name.clone());
                    }
                }
            }
        }
        if let Some(person) = person {
            let is = |a: &&Account| a.role != Role::Agent && a.name.eq_ignore_ascii_case(person);
            let row = list.iter().find(is).ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("{person} is not one of the people on this project's list"),
                )
            })?;
            new.person = Some(row.name.clone());
        }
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
    /// connections end (person-only, audited `access.account.remove`). The
    /// accounts of a person's agents go with theirs.
    pub fn remove_account(&self, actor: &Origin, account: &str) -> Result<Account, Error> {
        crate::agent::human_only(actor, "decide which accounts may use this project")?;
        let _one = self
            .accounts
            .changing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut list = self.accounts();
        let at = position(&list, account)?;
        let gone = list.remove(at);
        self.store_accounts(actor, list, "access.account.remove", &gone)?;
        Ok(gone)
    }

    /// Change which hosts the programs of `account` may reach: `HOST` or
    /// `*.SUFFIX`, with `:PORT` where it is not 443 (person-only, audited
    /// `access.account.hosts`). A tunnel to one taken away ends at once.
    pub fn change_account_hosts(
        &self,
        actor: &Origin,
        account: &str,
        add: &[String],
        remove: &[String],
    ) -> Result<Account, Error> {
        self.change_hosts_and_limits(actor, account, add, remove, &BTreeMap::new())
    }

    /// The same, and how many bytes may be sent in a day to those of
    /// `limits` (0: as many as it likes), which are on the list or added
    /// with it. All of it or nothing.
    pub fn change_hosts_and_limits(
        &self,
        actor: &Origin,
        account: &str,
        add: &[String],
        remove: &[String],
        limits: &BTreeMap<String, u64>,
    ) -> Result<Account, Error> {
        crate::agent::human_only(actor, "decide which hosts an account may reach")?;
        let rules = |l: &[String]| {
            l.iter()
                .map(|h| host_rule(h))
                .collect::<Result<Vec<_>, _>>()
        };
        let (add, remove) = (rules(add)?, rules(remove)?);
        let _one = self
            .accounts
            .changing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut list = self.accounts();
        let at = position(&list, account)?;
        if list[at].role != Role::Agent {
            return Err(Error::invalid(format!(
                "{account} is a person's account: the hosts of a list are for agents only"
            )));
        }
        let mut gone = Vec::new();
        let hosts = &mut list[at].hosts;
        for h in &remove {
            let at = hosts.iter().position(|o| o == h).ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("{h} is not on the list of {account}"),
                )
            })?;
            hosts.remove(at);
            gone.push(h);
        }
        for h in add {
            if !hosts.contains(&h) {
                hosts.push(h);
            }
        }
        if hosts.len() > MAX_HOSTS {
            return Err(Error::invalid(format!(
                "an account may reach at most {MAX_HOSTS} listed hosts"
            )));
        }
        let row = &mut list[at];
        for h in gone {
            row.limits.remove(h);
        }
        for (h, most) in limits {
            let h = host_rule(h)?;
            if !row.hosts.contains(&h) {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    format!("{h} is not on the list of {account}: a limit is for a host on it"),
                ));
            }
            match most {
                0 => row.limits.remove(&h),
                _ => row.limits.insert(h, *most),
            };
        }
        let now = list[at].clone();
        self.store_accounts(actor, list, "access.account.hosts", &now)?;
        Ok(now)
    }

    fn store_accounts(
        &self,
        actor: &Origin,
        mut list: Vec<Account>,
        action: &str,
        which: &Account,
    ) -> Result<(), Error> {
        let people: Vec<String> = list
            .iter()
            .filter(|a| a.role != Role::Agent)
            .map(|a| a.name.clone())
            .collect();
        let mut args = json!(which);
        let gone: Vec<Account> = list
            .extract_if(.., |a| {
                a.person.as_ref().is_some_and(|p| !people.contains(p))
            })
            .collect();
        if !gone.is_empty() {
            args["agents_removed"] = json!(gone);
        }
        let v = serde_json::to_value(&list).map_err(|e| Error::internal(e.to_string()))?;
        self.store()
            .set_setting(actor, SETTING, &v, action, &args)?;
        self.accounts.live.send_replace(list);
        self.stop_listeners_of_gone(actor);
        self.drop_intercept_of_gone(actor);
        self.end_agents_of_gone(actor);
        Ok(())
    }
}

/// By what is stored: the account itself may be gone by now.
fn position(list: &[Account], account: &str) -> Result<usize, Error> {
    list.iter()
        .position(|a| a.id == account || same_name(&a.account, account))
        .ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                format!("the account {account} is not on this project's list"),
            )
        })
}

/// A host as the list keeps it: always with its port.
fn host_rule(text: &str) -> Result<String, Error> {
    let mut p: DestPattern = text.parse()?;
    if p.host == HostMatch::Any {
        return Err(Error::invalid(
            "* would let the account reach everything: name the hosts it needs",
        ));
    }
    p.port = p.port.or(Some(443));
    Ok(p.to_string())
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
    if name.eq_ignore_ascii_case(&owner_name()) {
        return Err(Error::invalid(format!(
            "the name {name} is that of the daemon's owner: records could not tell the two \
             apart. Give another one with --name"
        )));
    }
    Ok(())
}

/// The name records have for the owner of the daemon.
pub fn owner_name() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "local".into())
}

/// Look `account` up on this machine: its id and full name. Refuses the
/// daemon's own account and those that need no permission to do anything.
fn find(account: &str) -> Result<(String, String), Error> {
    let (id, full) = lookup(account)?;
    if id == own_id()? {
        return Err(Error::invalid(format!(
            "{account} is the account the daemon runs as: a program in it can already do \
             everything you can. Agents and other people need an account of their own"
        )));
    }
    if id == ADMIN_ID {
        return Err(Error::invalid(format!(
            "{account} can already do everything on this machine; use an ordinary account"
        )));
    }
    Ok((id, full))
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
        for role in [Role::Agent, Role::Viewer, Role::Tester, Role::Lead] {
            assert_eq!(Role::parse(role.as_str()).unwrap(), role);
        }
        assert!(Role::parse("owner").is_err());
        assert!(check_name(&owner_name()).is_err());
        let unknown = json!([{"account": "x", "id": "7", "role": "owner", "name": "x"}]);
        assert!(serde_json::from_value::<Vec<Account>>(unknown).is_err());
    }

    #[test]
    fn only_listed_hosts_are_reached() {
        for bad in [
            "",
            "*",
            "*:443",
            "https://a.test",
            "a.test/x",
            "a.test:0",
            "a b",
        ] {
            assert!(host_rule(bad).is_err(), "{bad}");
        }
        let listed = ["API.a.test", "*.b.test:8443", "10.0.0.5:22", "*.0.0.1"];
        let a = Account {
            account: "x".into(),
            id: "7".into(),
            role: Role::Agent,
            name: "x".into(),
            hosts: listed.iter().map(|h| host_rule(h).unwrap()).collect(),
            limits: BTreeMap::new(),
            person: None,
        };
        assert_eq!(a.hosts[0], "api.a.test:443");
        assert!(a.may_reach("api.a.test", 443));
        assert!(a.may_reach("Api.A.test.", 443));
        assert!(a.may_reach("c.b.test", 8443));
        assert!(a.may_reach("10.0.0.5", 22));
        for (host, port) in [
            ("api.a.test", 80),
            ("a.test", 443),
            ("evil-api.a.test", 443),
            ("api.a.test.evil.test", 443),
            ("c.b.test", 443),
            ("127.0.0.1", 443),
            ("10.0.0.5", 443),
        ] {
            assert!(!a.may_reach(host, port), "{host}:{port}");
        }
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
