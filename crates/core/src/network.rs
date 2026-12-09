//! The project's network settings (Burp's "Network > Connections"): how
//! targets are reached. Person-only, audited, stored in the `settings`
//! table and pushed live into the [`Connector`](oxytalon_net::Connector).
//! None of them widens scope: every address still goes through the scope
//! check on the resolved IP.
//!
//! Hostname resolution overrides: a name is resolved to fixed addresses
//! instead of asking DNS (a hosts file per project).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use oxytalon_model::scope::normalize_host;
use oxytalon_model::{Error, Origin};
use oxytalon_net::NetConfig;
use oxytalon_store::Store;
use serde::{Deserialize, Serialize};

use crate::Engine;

/// Setting key of the hostname resolution overrides.
pub const SETTING_HOSTS: &str = "network.hosts";
/// At most this many overrides per project.
pub const MAX_HOST_OVERRIDES: usize = 1000;
/// At most this many addresses per override.
pub const MAX_OVERRIDE_ADDRESSES: usize = 16;

/// One hostname resolution override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostOverride {
    /// The name, normalized (lower case, no trailing dot).
    pub host: String,
    pub addresses: Vec<IpAddr>,
}

/// The project's network settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NetworkSettings {
    /// Sorted by host.
    pub hosts: Vec<HostOverride>,
}

impl NetworkSettings {
    fn load(store: &Store) -> Result<Self, Error> {
        let hosts = match store.setting(SETTING_HOSTS)? {
            Some(v) => serde_json::from_value(v)
                .map_err(|e| Error::internal(format!("setting {SETTING_HOSTS}: {e}")))?,
            None => Vec::new(),
        };
        Ok(Self { hosts })
    }

    /// The connector's view of these settings.
    pub fn net_config(&self) -> NetConfig {
        NetConfig {
            hosts: self
                .hosts
                .iter()
                .map(|h| (h.host.clone(), h.addresses.clone()))
                .collect(),
        }
    }
}

/// Load the settings for [`Engine::open`].
pub(crate) fn load(store: &Store) -> Result<NetConfig, Error> {
    Ok(NetworkSettings::load(store)?.net_config())
}

/// Check and normalize overrides: a host name (not an IP literal, no
/// wildcard, no port), 1 to [`MAX_OVERRIDE_ADDRESSES`] addresses, no host
/// twice. Returns them sorted by host, addresses without repeats.
pub fn check_host_overrides(list: Vec<HostOverride>) -> Result<Vec<HostOverride>, Error> {
    if list.len() > MAX_HOST_OVERRIDES {
        return Err(Error::invalid(format!(
            "at most {MAX_HOST_OVERRIDES} hostname resolution overrides"
        )));
    }
    let mut seen: HashMap<String, ()> = HashMap::new();
    let mut out = Vec::with_capacity(list.len());
    for o in list {
        let host = normalize_host(o.host.trim());
        if host.is_empty() {
            return Err(Error::invalid("a hostname override needs a host name"));
        }
        if host.parse::<IpAddr>().is_ok() {
            return Err(Error::invalid(format!(
                "{host}: an IP address needs no override; override host names"
            )));
        }
        if host.len() > 253
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
            || host.starts_with('.')
            || host.contains("..")
        {
            return Err(Error::invalid(format!(
                "{host}: not a host name (letters, digits, '-', '_' and '.'; no wildcard or port)"
            )));
        }
        if seen.insert(host.clone(), ()).is_some() {
            return Err(Error::invalid(format!("{host} is overridden twice")));
        }
        let mut addresses: Vec<IpAddr> = Vec::with_capacity(o.addresses.len());
        for ip in o.addresses {
            if !addresses.contains(&ip) {
                addresses.push(ip);
            }
        }
        if addresses.is_empty() || addresses.len() > MAX_OVERRIDE_ADDRESSES {
            return Err(Error::invalid(format!(
                "{host}: give 1 to {MAX_OVERRIDE_ADDRESSES} addresses"
            )));
        }
        out.push(HostOverride { host, addresses });
    }
    out.sort_by(|a, b| a.host.cmp(&b.host));
    Ok(out)
}

impl Engine {
    /// The project's network settings.
    pub fn network_settings(&self) -> Result<NetworkSettings, Error> {
        NetworkSettings::load(&self.store())
    }

    /// Replace the hostname resolution overrides (person-only, audited
    /// `network.hosts.set`). They apply to the next connection of every
    /// tool; open and pooled connections keep the address they have, so the
    /// replay pool is emptied.
    pub fn set_host_overrides(
        &self,
        actor: &Origin,
        hosts: Vec<HostOverride>,
    ) -> Result<NetworkSettings, Error> {
        crate::agent::human_only(actor, "change hostname resolution overrides")?;
        let hosts = check_host_overrides(hosts)?;
        let v = serde_json::to_value(&hosts).map_err(|e| Error::internal(e.to_string()))?;
        let settings = {
            let mut store = self.store();
            store.set_setting(
                actor,
                SETTING_HOSTS,
                &v,
                "network.hosts.set",
                &serde_json::json!({ "hosts": hosts }),
            )?;
            NetworkSettings::load(&store)?
        };
        self.net_tx.send_replace(Arc::new(settings.net_config()));
        self.replay_pool.clear();
        Ok(settings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o(host: &str, ips: &[&str]) -> HostOverride {
        HostOverride {
            host: host.into(),
            addresses: ips.iter().map(|i| i.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn overrides_are_normalized_and_sorted() {
        let got = check_host_overrides(vec![
            o("B.test.", &["10.0.0.2", "10.0.0.2", "::1"]),
            o("a.test", &["10.0.0.1"]),
        ])
        .unwrap();
        assert_eq!(
            got,
            vec![
                o("a.test", &["10.0.0.1"]),
                o("b.test", &["10.0.0.2", "::1"])
            ]
        );
    }

    #[test]
    fn bad_overrides_are_refused() {
        for bad in [
            vec![o("", &["10.0.0.1"])],
            vec![o("10.0.0.1", &["10.0.0.2"])],
            vec![o("*.a.test", &["10.0.0.1"])],
            vec![o("a.test:8080", &["10.0.0.1"])],
            vec![o("a..test", &["10.0.0.1"])],
            vec![o("a.test", &[])],
            vec![o("a.test", &["10.0.0.1"]), o("A.test", &["10.0.0.2"])],
        ] {
            assert!(check_host_overrides(bad.clone()).is_err(), "{bad:?}");
        }
        let many: Vec<&str> = vec!["10.0.0.1"; 1];
        let mut list = Vec::new();
        for i in 0..=MAX_HOST_OVERRIDES {
            list.push(o(&format!("h{i}.test"), &many));
        }
        assert!(check_host_overrides(list).is_err());
        let ips: Vec<String> = (0..=MAX_OVERRIDE_ADDRESSES)
            .map(|i| format!("10.0.0.{i}"))
            .collect();
        let ips: Vec<&str> = ips.iter().map(String::as_str).collect();
        assert!(check_host_overrides(vec![o("a.test", &ips)]).is_err());
    }
}
