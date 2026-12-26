//! Host names an agent wants looked up.
//!
//! A DNS query leaves the machine before scope can be judged on an address,
//! and it carries the name with it: an agent misled by a target's own text
//! could look up `<secret>.attacker.example` and so hand the secret over,
//! without a connection and without an approval. So a name an agent gives is
//! looked up freely only when the project already knows it. A name the scope
//! rules refuse whatever its address is answered without a lookup, and any
//! other new name waits for a person, in policy `auto` too.
//!
//! People are not asked: this is about who chose the name.

use std::collections::BTreeSet;
use std::sync::Arc;

use oxytalon_model::scope::normalize_host;
use oxytalon_model::{Error, NameScope, Origin};
use oxytalon_net::Resolution;

use crate::Engine;
use crate::agent::{Action, Approval, Outcome, Performed};

/// Approved names kept (in memory, until the daemon stops).
const MAX_APPROVED: usize = 10_000;

/// Keys of an action's arguments that hold addresses it would contact.
/// Payloads and texts are left out: nothing looks those up.
pub(crate) const ADDRESS_KEYS: [&str; 10] = [
    "url",
    "urls",
    "seed",
    "seeds",
    "target",
    "targets",
    "endpoint",
    "server",
    "authorize_url",
    "params",
];

/// How well the project knows a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Standing {
    /// An address, a name in the scope rules, a hostname override, a name
    /// in captured traffic, or one a person approved: looking it up says
    /// nothing new.
    Known,
    /// New, but a wildcard rule covers it: the agent policy decides.
    Covered,
    /// New, and only its address could put it in scope: a person decides.
    New,
    /// The rules refuse it whatever its address.
    Refused(String),
}

impl Engine {
    pub(crate) fn name_standing(&self, host: &str, port: u16) -> Result<Standing, Error> {
        let name = normalize_host(host);
        if name.parse::<std::net::IpAddr>().is_ok()
            || name == "localhost"
            || self.connector().net().hosts.contains_key(&name)
            || self.approved_names().contains(&name)
            || self.reader().knows_host(&name)?
        {
            return Ok(Standing::Known);
        }
        Ok(match self.connector().check_name(&name, port) {
            NameScope::Named => Standing::Known,
            NameScope::Covered => Standing::Covered,
            NameScope::ByAddress => Standing::New,
            NameScope::Refused(why) => Standing::Refused(why),
        })
    }

    fn approved_names(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.approved_names
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// Remember the names a person saw in an approval they gave.
    pub(crate) fn approve_names(&self, hosts: &[(String, u16)]) {
        let mut names = self.approved_names();
        for (h, _) in hosts {
            if names.len() < MAX_APPROVED {
                names.insert(normalize_host(h));
            }
        }
    }

    /// Whether an actor may have `host` looked up now: the connector's name
    /// gate. It covers every send of an agent's runs, also to names chosen
    /// while something runs, where nobody can be asked any more.
    pub(crate) fn may_look_up(&self, actor: &Origin, host: &str, port: u16) -> Result<(), Error> {
        if !matches!(actor, Origin::Agent(_)) {
            return Ok(());
        }
        match self.name_standing(host, port)? {
            Standing::Known | Standing::Covered => Ok(()),
            Standing::Refused(why) => Err(Error::out_of_scope(format!(
                "out of scope: {host}: {why} (not looked up)"
            ))),
            Standing::New => Err(Error::out_of_scope(format!(
                "not looked up: {host} is new to this project, so an agent may not look it up unasked: check its scope first, which asks a person"
            ))),
        }
    }

    /// Check a target's scope for an agent (see the module's notes). People
    /// use [`Engine::check`].
    pub async fn check_as_agent(
        self: &Arc<Self>,
        actor: &Origin,
        host: &str,
        port: u16,
        path: Option<&str>,
    ) -> Result<Performed, Error> {
        match self.name_standing(host, port)? {
            Standing::Known => Ok(Performed::Done(Outcome::ScopeChecked(Box::new(
                self.check(host, port, path).await?,
            )))),
            Standing::Refused(why) => Ok(Performed::Done(Outcome::ScopeChecked(Box::new(
                Resolution::not_looked_up(host, port, why),
            )))),
            Standing::Covered | Standing::New => {
                let action = Action::ScopeCheck {
                    host: normalize_host(host),
                    port,
                    path: path.map(str::to_string),
                };
                self.perform(actor, action).await
            }
        }
    }
}

/// The hosts a described action would contact, as far as its description
/// tells: its target, its extra requests and the addresses in its arguments.
pub(crate) fn hosts_of(a: &Approval) -> Vec<(String, u16)> {
    let mut out = BTreeSet::new();
    if a.action == "scope.check" {
        let host = a.args["host"].as_str().unwrap_or_default();
        let port = a.args["port"].as_u64().unwrap_or_default() as u16;
        out.insert((host.to_string(), port));
    }
    if let Some(t) = &a.target {
        urls_in(t, &mut out);
    }
    for r in &a.extra_requests {
        urls_in(&r.target, &mut out);
    }
    walk(&a.args, false, &mut out);
    out.into_iter().collect()
}

pub(crate) fn walk(v: &serde_json::Value, address: bool, out: &mut BTreeSet<(String, u16)>) {
    match v {
        serde_json::Value::String(s) if address => urls_in(s, out),
        serde_json::Value::Array(l) => l.iter().for_each(|v| walk(v, address, out)),
        serde_json::Value::Object(m) => {
            for (k, v) in m {
                walk(v, address || ADDRESS_KEYS.contains(&k.as_str()), out);
            }
        }
        _ => {}
    }
}

/// Every `scheme://host[:port]` in a text.
pub(crate) fn urls_in(s: &str, out: &mut BTreeSet<(String, u16)>) {
    let mut rest = s;
    while let Some(i) = rest.find("://") {
        let scheme = rest[..i]
            .rsplit(|c: char| !c.is_ascii_alphanumeric())
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        rest = &rest[i + 3..];
        let end = rest
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(c, '/' | '?' | '#' | '"' | '\'' | '\\' | ',' | '<' | '>')
            })
            .unwrap_or(rest.len());
        let default = match scheme.as_str() {
            "http" | "ws" => 80,
            "https" | "wss" => 443,
            _ => continue,
        };
        let authority = &rest[..end];
        // A template's value is not known yet; the run checks it.
        if authority.contains("{{") {
            continue;
        }
        let authority = authority.rsplit('@').next().unwrap_or_default();
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !p.contains(']') => match p.parse() {
                Ok(p) => (h, p),
                Err(_) => (h, default),
            },
            _ => (authority, default),
        };
        let host = normalize_host(host);
        if !host.is_empty() {
            out.insert((host, port));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn urls(s: &str) -> Vec<(String, u16)> {
        let mut out = BTreeSet::new();
        urls_in(s, &mut out);
        out.into_iter().collect()
    }

    #[test]
    fn addresses_are_read_from_descriptions() {
        assert_eq!(
            urls("https://A.test:8443 HTTP/2 and 3 more, http://u:p@b.test/x?u=http://c.test"),
            [
                ("a.test".into(), 8443),
                ("b.test".into(), 80),
                ("c.test".into(), 80)
            ]
        );
        assert_eq!(
            urls("http://[::1]:81/ wss://d.test?x"),
            [("::1".into(), 81), ("d.test".into(), 443)]
        );
        assert!(urls("file:///etc/passwd {{x}} http://{{h}}.test/ none").is_empty());
    }

    #[test]
    fn payloads_and_references_are_not_addresses() {
        let mut out = BTreeSet::new();
        walk(
            &serde_json::json!({
                "payloads": ["http://payload.test/"],
                "definition": { "steps": [
                    { "op": "send", "url": "http://step.test/{{x}}" },
                    { "op": "finding", "references": ["https://docs.test/"] },
                ]},
                "params": "{\"to\":\"http://param.test/\"}",
            }),
            false,
            &mut out,
        );
        let hosts: Vec<_> = out.into_iter().map(|(h, _)| h).collect();
        assert_eq!(hosts, ["param.test", "step.test"]);
    }
}
