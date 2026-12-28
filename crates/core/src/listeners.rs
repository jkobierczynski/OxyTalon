//! The proxy listener table: saved listeners, each with its address, whether
//! it may accept remote clients, whether the daemon starts it, and whether
//! it offers clients HTTP/2.
//!
//! Stored as the project setting `proxy.listeners` (absent = empty table, so
//! nothing listens until a person starts the proxy, as before). Changing it
//! is for a lead; a row is started and stopped by a lead or by the person it
//! belongs to. All of it is audited (`proxy.listeners.set`, `proxy.start`,
//! `proxy.stop` with the name).
//! A running listener whose row is removed is stopped; one whose address or
//! HTTP/1.1 switch changed is started again with the new row. The
//! listeners `start_proxy` starts (no name, one per person) are unaffected
//! by the table.
//!
//! What comes through a listener of a person is recorded under their name.
//! The listener is no secret: every program on the daemon's host can connect
//! to a loopback port, so the name says whose listener was used, not who
//! used it.

use std::net::SocketAddr;
use std::sync::Arc;

use oxytalon_model::{Error, ErrorCode, Origin, Role};
use serde::{Deserialize, Serialize};

use crate::proxy::{Listening, own_person};
use crate::{Engine, EventKind};

pub(crate) const SETTING: &str = "proxy.listeners";
/// At most this many saved listeners.
pub const MAX_LISTENERS: usize = 16;
const MAX_NAME: usize = 32;

/// One row of the listener table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerSpec {
    /// `[a-z0-9-]`, 1 to 32 characters, unique.
    pub name: String,
    /// Address and port (`127.0.0.1:8080`; port 0 picks a free one).
    pub listen: SocketAddr,
    /// Required for an address that is not loopback.
    #[serde(default)]
    pub allow_remote: bool,
    /// Started when the daemon starts.
    #[serde(default = "yes")]
    pub start_with_daemon: bool,
    /// Offer clients only HTTP/1.1 in TLS (no HTTP/2).
    #[serde(default)]
    pub http1_only: bool,
    /// Serve the CA download page (`http://oxytalon/`) to loopback clients.
    #[serde(default = "yes")]
    pub ca_page: bool,
    /// Whose listener it is, by the name on the project's list: what comes
    /// through it is recorded under that name, and they start and stop it.
    /// `None`: everybody's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
}

fn yes() -> bool {
    true
}

/// What a running listener is started with besides its address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListenerOptions {
    pub http1_only: bool,
    pub ca_page: bool,
    pub person: Option<String>,
}

impl Default for ListenerOptions {
    fn default() -> Self {
        Self {
            http1_only: false,
            ca_page: true,
            person: None,
        }
    }
}

impl ListenerSpec {
    pub(crate) fn options(&self) -> ListenerOptions {
        ListenerOptions {
            http1_only: self.http1_only,
            ca_page: self.ca_page,
            person: self.person.clone(),
        }
    }
}

/// A row and, when it runs, the address it is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerView {
    pub spec: ListenerSpec,
    pub running: Option<SocketAddr>,
}

/// The table and the listeners `start_proxy` started, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listeners {
    pub listeners: Vec<ListenerView>,
    /// The shared unnamed listener (`proxy start` by the daemon's owner),
    /// when it runs.
    pub adhoc: Option<SocketAddr>,
    /// The unnamed listeners people started for themselves.
    pub people: Vec<Listening>,
}

pub(crate) fn check(list: &[ListenerSpec]) -> Result<(), Error> {
    if list.len() > MAX_LISTENERS {
        return Err(Error::invalid(format!("at most {MAX_LISTENERS} listeners")));
    }
    for (i, l) in list.iter().enumerate() {
        if l.name.is_empty()
            || l.name.len() > MAX_NAME
            || !l
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(Error::invalid(format!(
                "listener name {:?}: use 1 to {MAX_NAME} of a-z, 0-9 and -",
                l.name
            )));
        }
        if !l.listen.ip().is_loopback() && !l.allow_remote {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                format!(
                    "listener {}: {} is not a loopback address; allow remote clients explicitly",
                    l.name, l.listen
                ),
            ));
        }
        for o in &list[..i] {
            if o.name == l.name {
                return Err(Error::invalid(format!(
                    "listener {} is named twice",
                    l.name
                )));
            }
            if l.listen.port() != 0 && o.listen == l.listen {
                return Err(Error::invalid(format!(
                    "listeners {} and {} both use {}",
                    o.name, l.name, l.listen
                )));
            }
        }
    }
    Ok(())
}

impl Engine {
    pub(crate) fn saved_listeners(&self) -> Result<Vec<ListenerSpec>, Error> {
        match self.store().setting(SETTING)? {
            None => Ok(Vec::new()),
            Some(v) => {
                serde_json::from_value(v).map_err(|e| Error::internal(format!("{SETTING}: {e}")))
            }
        }
    }

    /// The listener table with what runs.
    pub fn proxy_listeners(&self) -> Result<Listeners, Error> {
        let saved = self.saved_listeners()?;
        let running = self.proxy_listening();
        let at = |name: &str| {
            running
                .iter()
                .find(|r| r.name.as_deref() == Some(name))
                .map(|r| r.listen)
        };
        Ok(Listeners {
            listeners: saved
                .into_iter()
                .map(|spec| ListenerView {
                    running: at(&spec.name),
                    spec,
                })
                .collect(),
            adhoc: running
                .iter()
                .find(|r| r.name.is_none() && r.person.is_none())
                .map(|r| r.listen),
            people: running
                .into_iter()
                .filter(|r| r.name.is_none() && r.person.is_some())
                .collect(),
        })
    }

    /// Replace the listener table (person-only, audited
    /// `proxy.listeners.set`). Running listeners follow it: removed ones
    /// stop, changed ones restart with their new row.
    pub async fn set_proxy_listeners(
        self: &Arc<Self>,
        actor: &Origin,
        mut list: Vec<ListenerSpec>,
    ) -> Result<Listeners, Error> {
        crate::agent::human_only(actor, "change the proxy listeners")?;
        check(&list)?;
        let before = self.saved_listeners()?;
        for l in &mut list {
            // A row of somebody who left can stay; it does not start.
            if !before.contains(l)
                && let Some(p) = &l.person
            {
                l.person = Some(self.may_have_listener(p)?);
            }
        }
        self.store().set_setting(
            actor,
            SETTING,
            &serde_json::to_value(&list).map_err(|e| Error::internal(e.to_string()))?,
            "proxy.listeners.set",
            &serde_json::json!({ "listeners": list }),
        )?;
        let changed = |name: &str| {
            let old = before.iter().find(|l| l.name == name);
            match (old, list.iter().find(|l| l.name == name)) {
                (Some(o), Some(n)) => {
                    o.listen != n.listen
                        || o.options() != n.options()
                        || o.allow_remote != n.allow_remote
                }
                _ => true,
            }
        };
        let restart: Vec<String> = self
            .proxy_listening()
            .into_iter()
            .filter_map(|r| r.name)
            .filter(|n| changed(n))
            .collect();
        // Held messages are forwarded when every listener goes down at once.
        self.forward_held_if_none_left(actor, |r| {
            r.name.as_ref().is_some_and(|n| restart.contains(n))
        })
        .await;
        for name in restart {
            self.stop_listeners(actor, |r| r.name.as_deref() == Some(name.as_str()))?;
            if let Some(n) = list.iter().find(|l| l.name == name)
                && let Err(e) = self
                    .listen_on(actor, Some(&n.name), n.listen, n.allow_remote, n.options())
                    .await
            {
                tracing::warn!(name = %n.name, error = %e, "listener not restarted");
            }
        }
        self.publish(actor, EventKind::ProxyListenersChanged);
        self.proxy_listeners()
    }

    /// The name on the list of a person who may have a listener.
    pub(crate) fn may_have_listener(&self, person: &str) -> Result<String, Error> {
        let list = self.accounts();
        let of = list
            .iter()
            .filter(|a| a.name.eq_ignore_ascii_case(person))
            .find(|a| a.role.person().is_some());
        match of {
            Some(a) if a.role.person() >= Some(Role::Tester) => Ok(a.name.clone()),
            Some(a) => Err(Error::permission_denied(format!(
                "{} is a viewer in this project, and viewers have no proxy listener",
                a.name
            ))),
            None => Err(Error::new(
                ErrorCode::NotFound,
                format!("no person named {person} is on this project's list"),
            )),
        }
    }

    /// Stop the listeners of who may not have one any more.
    pub(crate) fn stop_listeners_of_gone(&self, actor: &Origin) {
        let gone = |r: &Listening| {
            r.person
                .as_deref()
                .is_some_and(|p| self.may_have_listener(p).is_err())
        };
        if let Err(e) = self.stop_listeners(actor, gone) {
            tracing::warn!(error = %e, "a stopped proxy listener is not in the audit log");
        }
    }

    /// Who starts and stops a row: whose it is, or a lead.
    fn may_run(actor: &Origin, spec: &ListenerSpec, what: &str) -> Result<(), Error> {
        let one = format!("{what} a proxy listener");
        crate::agent::person_only(actor, Role::Tester, &one)?;
        match own_person(actor) {
            Some(own) if spec.person.as_deref() == Some(own) => Ok(()),
            _ => crate::agent::human_only(actor, &format!("{one} that is not theirs")),
        }
    }

    /// Start a saved listener (its own person, or a lead).
    pub async fn start_listener(
        self: &Arc<Self>,
        actor: &Origin,
        name: &str,
    ) -> Result<Listeners, Error> {
        let spec = self.named(name)?;
        Self::may_run(actor, &spec, "start")?;
        if let Some(Listening { listen: addr, .. }) = self
            .proxy_listening()
            .into_iter()
            .find(|r| r.name.as_deref() == Some(name))
        {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("listener {name} is already listening on {addr}"),
            ));
        }
        self.listen_on(
            actor,
            Some(&spec.name),
            spec.listen,
            spec.allow_remote,
            spec.options(),
        )
        .await?;
        self.proxy_listeners()
    }

    /// Stop a saved listener (its own person, or a lead).
    /// Messages intercept holds are forwarded first when it is the last
    /// listener running.
    pub async fn stop_listener(&self, actor: &Origin, name: &str) -> Result<Listeners, Error> {
        let spec = self.named(name)?;
        Self::may_run(actor, &spec, "stop")?;
        let pick = |r: &Listening| r.name.as_deref() == Some(name);
        self.forward_held_if_none_left(actor, pick).await;
        if self.stop_listeners(actor, pick)? == 0 {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("listener {name} is not running"),
            ));
        }
        self.proxy_listeners()
    }

    fn named(&self, name: &str) -> Result<ListenerSpec, Error> {
        self.saved_listeners()?
            .into_iter()
            .find(|l| l.name == name)
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no listener named {name}")))
    }

    /// Start the saved listeners marked to start with the daemon. A
    /// listener that cannot bind is logged and audited, not fatal.
    pub async fn start_saved_listeners(self: &Arc<Self>) {
        let saved = match self.saved_listeners() {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "proxy listeners not read");
                return;
            }
        };
        for l in saved.into_iter().filter(|l| l.start_with_daemon) {
            if let Err(e) = self
                .listen_on(
                    &Origin::System,
                    Some(&l.name),
                    l.listen,
                    l.allow_remote,
                    l.options(),
                )
                .await
            {
                tracing::warn!(name = %l.name, error = %e, "listener not started");
                let _ = self.store().append_audit(
                    &Origin::System,
                    "proxy.start",
                    &serde_json::json!({ "name": l.name, "listen": l.listen.to_string(), "error": e.to_string() }),
                    "error",
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, listen: &str) -> ListenerSpec {
        ListenerSpec {
            name: name.into(),
            listen: listen.parse().unwrap(),
            allow_remote: false,
            start_with_daemon: true,
            http1_only: false,
            ca_page: true,
            person: None,
        }
    }

    #[test]
    fn tables_are_checked() {
        check(&[row("main", "127.0.0.1:8080"), row("h1", "127.0.0.1:8081")]).unwrap();
        check(&[row("a", "127.0.0.1:0"), row("b", "127.0.0.1:0")]).unwrap();
        for bad in [
            vec![row("Main", "127.0.0.1:8080")],
            vec![row("", "127.0.0.1:8080")],
            vec![row(&"x".repeat(33), "127.0.0.1:8080")],
            vec![row("a", "127.0.0.1:8080"), row("a", "127.0.0.1:8081")],
            vec![row("a", "127.0.0.1:8080"), row("b", "127.0.0.1:8080")],
            vec![row("lan", "0.0.0.0:8080")],
        ] {
            assert!(check(&bad).is_err(), "{bad:?}");
        }
        let mut lan = row("lan", "0.0.0.0:8080");
        lan.allow_remote = true;
        check(&[lan]).unwrap();
        let many: Vec<_> = (0..17)
            .map(|i| row(&format!("l{i}"), "127.0.0.1:0"))
            .collect();
        assert!(check(&many).is_err());
    }

    #[test]
    fn rows_default_to_starting_with_the_daemon() {
        let l: ListenerSpec =
            serde_json::from_value(serde_json::json!({"name":"a","listen":"127.0.0.1:1"})).unwrap();
        assert!(l.start_with_daemon && !l.http1_only && !l.allow_remote);
    }
}
