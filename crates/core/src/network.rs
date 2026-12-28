//! The project's network settings (Burp's "Network > Connections"): how
//! targets are reached. Person-only, audited, stored in the `settings`
//! table and pushed live into the [`Connector`](oxytalon_net::Connector).
//! None of them widens scope: every address still goes through the scope
//! check on the resolved IP.
//!
//! Hostname resolution overrides: a name is resolved to fixed addresses
//! instead of asking DNS (a hosts file per project).
//!
//! TLS pass-through: CONNECT and SOCKS tunnels to matching destinations
//! are relayed by the proxy without interception (still scope-checked).
//!
//! Client TLS certificates: a PEM chain and key presented to matching
//! targets (most specific pattern wins). Keys are stored encrypted, never
//! returned or audited (only the leaf's SHA-256).
//!
//! Upstream proxies: rules (first match wins) send target connections
//! through an HTTP (`CONNECT`) or SOCKS5 proxy, or directly. The tunnel is
//! opened to the address that passed scope, never a name. Proxy passwords
//! are stored encrypted, never returned or audited.
//!
//! The settings say where a password or key belongs; the value is one of the
//! stored secrets ([`oxytalon_store::vault`]). **One that cannot be read
//! changes no route**: its rule or certificate stays, and what needs it
//! fails.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use oxytalon_model::scope::normalize_host;
use oxytalon_model::{Error, Origin};
use oxytalon_net::{
    ClientCert, DestPattern, HostMatch, NetConfig, ProxyKind, UpstreamProxy, UpstreamRule,
};
use oxytalon_store::Store;
use oxytalon_store::vault::{self, KeepSecret, NewSecret, SecretId};
use serde::{Deserialize, Serialize};

use crate::Engine;

/// Setting key of the hostname resolution overrides.
pub const SETTING_HOSTS: &str = "network.hosts";
/// Setting key of the upstream proxy rules.
pub const SETTING_UPSTREAM: &str = "network.upstream";
/// At most this many upstream proxy rules.
pub const MAX_UPSTREAM_RULES: usize = 100;
/// Setting key of the TLS pass-through rules.
pub const SETTING_PASSTHROUGH: &str = "network.passthrough";
/// At most this many TLS pass-through rules.
pub const MAX_PASSTHROUGH: usize = 1000;
/// Setting key of the client certificates.
pub const SETTING_CLIENT_CERTS: &str = "network.client_certs";
/// At most this many client certificates.
pub const MAX_CLIENT_CERTS: usize = 100;
/// At most this many bytes of PEM per chain or key.
pub const MAX_PEM: usize = 64 * 1024;

/// The name of a proxy's password; its owner is the proxy's URL.
const PASSWORD: &str = "password";
/// The name of a certificate's key; its owner is the destination.
const PRIVATE_KEY: &str = "private_key";

/// A client certificate as stored.
#[derive(Clone, Serialize, Deserialize)]
struct StoredCert {
    dest: String,
    chain_pem: String,
    /// An older version kept the key here; it stays until it is encrypted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_pem: Option<String>,
    /// To be stored with the setting.
    #[serde(skip)]
    new_key: Option<String>,
}

/// A client certificate as shown: never the key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClientCertView {
    /// The destination pattern it is presented to.
    pub host: String,
    /// SHA-256 of the leaf certificate (DER), hex.
    pub sha256: String,
    /// Certificates in the chain, leaf included.
    pub chain_len: usize,
}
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

/// An upstream proxy rule as stored.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredRule {
    host: String,
    proxy: Option<StoredProxy>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredProxy {
    kind: String,
    host: String,
    port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    /// There is a password for it.
    #[serde(default)]
    has_password: bool,
    /// An older version kept it here; it stays until it is encrypted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password: Option<String>,
    /// To be stored with the setting.
    #[serde(skip)]
    new_password: Option<String>,
}

impl StoredProxy {
    fn new(p: UpstreamProxy) -> Self {
        Self {
            kind: p.kind.scheme().into(),
            host: p.host,
            port: p.port,
            username: p.username,
            has_password: p.password.is_some(),
            password: None,
            new_password: p.password,
        }
    }

    /// Without its password.
    fn proxy(&self) -> Result<UpstreamProxy, Error> {
        Ok(UpstreamProxy {
            kind: match self.kind.as_str() {
                "http" => ProxyKind::Http,
                "socks5" => ProxyKind::Socks5,
                k => return Err(Error::internal(format!("unknown proxy kind {k}"))),
            },
            host: self.host.clone(),
            port: self.port,
            username: self.username.clone(),
            password: None,
        })
    }

    fn has_password(&self) -> bool {
        self.has_password || self.password.is_some()
    }
}

impl StoredRule {
    fn view(&self) -> Result<UpstreamView, Error> {
        let proxy = self.proxy.as_ref();
        Ok(UpstreamView {
            host: self.host.clone(),
            proxy: proxy
                .map(|p| Ok::<_, Error>(p.proxy()?.url()))
                .transpose()?,
            has_password: proxy.is_some_and(StoredProxy::has_password),
        })
    }

    /// With its password, if that can be read.
    fn rule(&self, store: &Store) -> Result<UpstreamRule, Error> {
        let proxy = self
            .proxy
            .as_ref()
            .map(|p| -> Result<UpstreamProxy, Error> {
                let mut proxy = p.proxy()?;
                if p.has_password() {
                    let url = proxy.url();
                    proxy.password = store
                        .peek_secret(&SecretId::new(vault::UPSTREAM_PROXY, &url, PASSWORD))
                        .ok()
                        .flatten();
                }
                Ok(proxy)
            })
            .transpose()?;
        Ok(UpstreamRule {
            host: self.host.parse()?,
            proxy,
        })
    }
}

/// A list kept in a setting.
fn list<T: serde::de::DeserializeOwned>(store: &Store, key: &str) -> Result<Vec<T>, Error> {
    match store.setting(key)? {
        Some(v) => {
            serde_json::from_value(v).map_err(|e| Error::internal(format!("setting {key}: {e}")))
        }
        None => Ok(Vec::new()),
    }
}

/// Passwords and keys that an older version left inside these settings, and
/// the settings without them.
#[allow(clippy::type_complexity)]
pub(crate) fn plain(
    store: &Store,
) -> Result<(Vec<NewSecret>, Vec<(&'static str, serde_json::Value)>), Error> {
    let mut secrets: Vec<NewSecret> = Vec::new();
    let mut add = |kind, owner: String, name: &str, value: String| {
        // One proxy has one password, that of the first rule naming it.
        if !secrets.iter().any(|s| s.kind == kind && s.owner == owner) {
            secrets.push(NewSecret {
                kind,
                owner,
                name: name.into(),
                value,
                set_ms: 0,
            });
        }
    };
    let mut settings = Vec::new();
    let mut rules: Vec<StoredRule> = list(store, SETTING_UPSTREAM)?;
    let mut found = false;
    for p in rules.iter_mut().filter_map(|r| r.proxy.as_mut()) {
        if let Some(password) = p.password.take() {
            p.has_password = true;
            found = true;
            add(vault::UPSTREAM_PROXY, p.proxy()?.url(), PASSWORD, password);
        }
    }
    if found {
        settings.push((SETTING_UPSTREAM, json(&rules)?));
    }
    let mut certs: Vec<StoredCert> = list(store, SETTING_CLIENT_CERTS)?;
    let mut found = false;
    for c in &mut certs {
        if let Some(key) = c.key_pem.take() {
            found = true;
            add(vault::CLIENT_CERTIFICATE, c.dest.clone(), PRIVATE_KEY, key);
        }
    }
    if found {
        settings.push((SETTING_CLIENT_CERTS, json(&certs)?));
    }
    Ok((secrets, settings))
}

fn json(v: &impl Serialize) -> Result<serde_json::Value, Error> {
    serde_json::to_value(v).map_err(|e| Error::internal(e.to_string()))
}

/// An upstream proxy rule as shown: never the password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpstreamView {
    /// `*`, a host name or `*.suffix`.
    pub host: String,
    /// `http://[user@]host:port` or `socks5://...`; `None` connects directly.
    pub proxy: Option<String>,
    /// A password is stored for this proxy.
    pub has_password: bool,
}

/// An upstream proxy rule as set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamInput {
    /// `*`, a host name or `*.suffix`.
    pub host: String,
    /// A proxy URL (`http://` or `socks5://`, with `user:password@` when
    /// needed); `None` or empty connects directly.
    pub proxy: Option<String>,
    /// When the URL has a user but no password, keep the password stored
    /// for the same proxy and user.
    pub keep_password: bool,
}

/// The project's network settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NetworkSettings {
    /// Sorted by host.
    pub hosts: Vec<HostOverride>,
    /// In order; the first match wins.
    pub upstream: Vec<UpstreamView>,
    /// TLS pass-through rules (`host`, `*.suffix` or `*`, optionally
    /// `:port`), normalized.
    pub passthrough: Vec<String>,
    /// Client certificates, sorted by pattern.
    pub client_certs: Vec<ClientCertView>,
    #[serde(skip)]
    upstream_rules: Vec<UpstreamRule>,
    #[serde(skip)]
    certs: Vec<ClientCert>,
    #[serde(skip)]
    passthrough_rules: Vec<DestPattern>,
}

impl NetworkSettings {
    fn load(store: &Store) -> Result<Self, Error> {
        let hosts = list(store, SETTING_HOSTS)?;
        let stored: Vec<StoredRule> = list(store, SETTING_UPSTREAM)?;
        let upstream = stored
            .iter()
            .map(StoredRule::view)
            .collect::<Result<Vec<_>, _>>()?;
        let upstream_rules = stored
            .iter()
            .map(|r| r.rule(store))
            .collect::<Result<Vec<_>, _>>()?;
        let passthrough_rules: Vec<DestPattern> = list::<String>(store, SETTING_PASSTHROUGH)?
            .iter()
            .map(|r| r.parse())
            .collect::<Result<_, _>>()?;
        let stored: Vec<StoredCert> = list(store, SETTING_CLIENT_CERTS)?;
        let mut certs = Vec::with_capacity(stored.len());
        let mut client_certs = Vec::with_capacity(stored.len());
        for c in &stored {
            let key = store
                .peek_secret(&SecretId::new(
                    vault::CLIENT_CERTIFICATE,
                    &c.dest,
                    PRIVATE_KEY,
                ))
                .ok()
                .flatten()
                .unwrap_or_default();
            // Shown even if it no longer loads (the TLS handshake will say).
            let summary = oxytalon_proxy::tls::client_cert_summary(c.chain_pem.as_bytes())
                .unwrap_or(oxytalon_proxy::tls::ClientCertSummary {
                    sha256: "invalid".into(),
                    chain_len: 0,
                });
            client_certs.push(ClientCertView {
                host: c.dest.clone(),
                sha256: summary.sha256,
                chain_len: summary.chain_len,
            });
            certs.push(ClientCert {
                dest: c.dest.parse()?,
                chain_pem: Arc::from(c.chain_pem.as_bytes()),
                key_pem: Arc::from(key.as_bytes()),
            });
        }
        Ok(Self {
            hosts,
            upstream,
            passthrough: passthrough_rules.iter().map(|r| r.to_string()).collect(),
            client_certs,
            upstream_rules,
            passthrough_rules,
            certs,
        })
    }

    /// The connector's view of these settings.
    pub fn net_config(&self) -> NetConfig {
        NetConfig {
            hosts: self
                .hosts
                .iter()
                .map(|h| (h.host.clone(), h.addresses.clone()))
                .collect(),
            upstream: self.upstream_rules.clone(),
            passthrough: self.passthrough_rules.clone(),
            client_certs: self.certs.clone(),
        }
    }
}

/// Check and normalize TLS pass-through rules; repeats are dropped.
pub fn check_passthrough(list: Vec<String>) -> Result<Vec<String>, Error> {
    if list.len() > MAX_PASSTHROUGH {
        return Err(Error::invalid(format!(
            "at most {MAX_PASSTHROUGH} TLS pass-through rules"
        )));
    }
    let mut out: Vec<String> = Vec::with_capacity(list.len());
    for r in list {
        let rule: DestPattern = r.parse()?;
        let text = rule.to_string();
        if !out.contains(&text) {
            out.push(text);
        }
    }
    Ok(out)
}

/// Check upstream rules, keeping stored passwords where asked.
fn check_upstream(
    list: Vec<UpstreamInput>,
    current: &[StoredRule],
) -> Result<Vec<StoredRule>, Error> {
    if list.len() > MAX_UPSTREAM_RULES {
        return Err(Error::invalid(format!(
            "at most {MAX_UPSTREAM_RULES} upstream proxy rules"
        )));
    }
    list.into_iter()
        .map(|i| {
            let host: HostMatch = i.host.parse()?;
            let proxy = match i.proxy.as_deref().map(str::trim) {
                None | Some("") | Some("direct") => None,
                Some(url) => {
                    let p: UpstreamProxy = url.parse()?;
                    let url = p.url();
                    let mut p = StoredProxy::new(p);
                    if i.keep_password
                        && !p.has_password
                        && p.username.is_some()
                        && let Some(c) = current
                            .iter()
                            .filter_map(|r| r.proxy.as_ref())
                            .find(|c| c.has_password() && c.proxy().is_ok_and(|c| c.url() == url))
                    {
                        p.has_password = true;
                        p.password.clone_from(&c.password);
                    }
                    Some(p)
                }
            };
            Ok(StoredRule {
                host: host.to_string(),
                proxy,
            })
        })
        .collect()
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

    /// Replace the TLS pass-through rules (person-only, audited
    /// `network.passthrough.set`). They apply to the next tunnel the proxy
    /// opens.
    pub fn set_tls_passthrough(
        &self,
        actor: &Origin,
        rules: Vec<String>,
    ) -> Result<NetworkSettings, Error> {
        crate::agent::human_only(actor, "change TLS pass-through")?;
        let rules = check_passthrough(rules)?;
        let settings = {
            let mut store = self.store();
            store.set_setting(
                actor,
                SETTING_PASSTHROUGH,
                &serde_json::json!(rules),
                "network.passthrough.set",
                &serde_json::json!({ "rules": rules }),
            )?;
            NetworkSettings::load(&store)?
        };
        self.net_tx.send_replace(Arc::new(settings.net_config()));
        Ok(settings)
    }

    /// Add a client certificate for a destination pattern, replacing the
    /// one it had (person-only, audited `network.client_cert.add` with the
    /// leaf's SHA-256, never the key). The chain and key are checked first.
    pub fn add_client_cert(
        &self,
        actor: &Origin,
        host: &str,
        chain_pem: &str,
        key_pem: &str,
    ) -> Result<NetworkSettings, Error> {
        crate::agent::human_only(actor, "change client certificates")?;
        let dest: DestPattern = host.parse()?;
        if chain_pem.len() > MAX_PEM || key_pem.len() > MAX_PEM {
            return Err(Error::invalid(format!(
                "client certificate: at most {MAX_PEM} bytes of PEM each"
            )));
        }
        let (_, summary) =
            oxytalon_proxy::tls::load_client_cert(chain_pem.as_bytes(), key_pem.as_bytes())?;
        let dest = dest.to_string();
        self.write_certs(
            actor,
            "network.client_cert.add",
            &dest,
            Some(&summary.sha256),
            |list| {
                list.retain(|c| c.dest != dest);
                if list.len() >= MAX_CLIENT_CERTS {
                    return Err(Error::invalid(format!(
                        "at most {MAX_CLIENT_CERTS} client certificates"
                    )));
                }
                list.push(StoredCert {
                    dest: dest.clone(),
                    chain_pem: chain_pem.to_string(),
                    key_pem: None,
                    new_key: Some(key_pem.to_string()),
                });
                list.sort_by(|a, b| a.dest.cmp(&b.dest));
                Ok(())
            },
        )
    }

    /// Remove the client certificate of a destination pattern (person-only,
    /// audited `network.client_cert.remove`).
    pub fn remove_client_cert(&self, actor: &Origin, host: &str) -> Result<NetworkSettings, Error> {
        crate::agent::human_only(actor, "change client certificates")?;
        let dest = host.parse::<DestPattern>()?.to_string();
        self.write_certs(actor, "network.client_cert.remove", &dest, None, |list| {
            let before = list.len();
            list.retain(|c| c.dest != dest);
            if list.len() == before {
                return Err(Error::new(
                    oxytalon_model::ErrorCode::NotFound,
                    format!("no client certificate for {dest}"),
                ));
            }
            Ok(())
        })
    }

    fn write_certs(
        &self,
        actor: &Origin,
        action: &str,
        dest: &str,
        sha256: Option<&str>,
        change: impl FnOnce(&mut Vec<StoredCert>) -> Result<(), Error>,
    ) -> Result<NetworkSettings, Error> {
        let settings = {
            let mut store = self.store();
            let mut list: Vec<StoredCert> = list(&store, SETTING_CLIENT_CERTS)?;
            change(&mut list)?;
            let keep: Vec<KeepSecret> = list
                .iter()
                .map(|c| KeepSecret {
                    owner: c.dest.clone(),
                    name: PRIVATE_KEY,
                    value: c.new_key.clone(),
                })
                .collect();
            store.set_setting_with_secrets(
                actor,
                SETTING_CLIENT_CERTS,
                &json(&list)?,
                action,
                &serde_json::json!({ "host": dest, "sha256": sha256 }),
                vault::CLIENT_CERTIFICATE,
                &keep,
            )?;
            NetworkSettings::load(&store)?
        };
        self.net_tx.send_replace(Arc::new(settings.net_config()));
        self.replay_pool.clear();
        Ok(settings)
    }

    /// Forget the password of the upstream proxy at `url` (as shown, without
    /// it) in every rule that names it. The rules stay, so a proxy that asks
    /// for one refuses: nothing goes around it.
    pub(crate) fn forget_proxy_password(&self, actor: &Origin, url: &str) -> Result<(), Error> {
        crate::agent::human_only(actor, "change upstream proxies")?;
        self.write_upstream(actor, |current| {
            let mut rules = current.to_vec();
            for p in rules.iter_mut().filter_map(|r| r.proxy.as_mut()) {
                if p.proxy()?.url() == url {
                    p.has_password = false;
                    p.password = None;
                }
            }
            Ok(rules)
        })
        .map(|_| ())
    }

    /// Replace the upstream proxy rules (person-only, audited
    /// `network.upstream.set` without passwords). They apply to the next
    /// connection of every tool; the replay pool is emptied.
    pub fn set_upstream_proxies(
        &self,
        actor: &Origin,
        rules: Vec<UpstreamInput>,
    ) -> Result<NetworkSettings, Error> {
        crate::agent::human_only(actor, "change upstream proxies")?;
        self.write_upstream(actor, |current| check_upstream(rules, current))
    }

    /// Replace the rules by what `change` makes of the current ones.
    fn write_upstream(
        &self,
        actor: &Origin,
        change: impl FnOnce(&[StoredRule]) -> Result<Vec<StoredRule>, Error>,
    ) -> Result<NetworkSettings, Error> {
        let settings = {
            let mut store = self.store();
            let current: Vec<StoredRule> = list(&store, SETTING_UPSTREAM)?;
            let rules = change(&current)?;
            let mut keep: Vec<KeepSecret> = Vec::new();
            for p in rules.iter().filter_map(|r| r.proxy.as_ref()) {
                if !p.has_password() {
                    continue;
                }
                let owner = p.proxy()?.url();
                // One proxy has one password: a new one counts for every
                // rule that names it.
                match keep.iter_mut().find(|k| k.owner == owner) {
                    Some(k) => k.value = k.value.take().or(p.new_password.clone()),
                    None => keep.push(KeepSecret {
                        owner,
                        name: PASSWORD,
                        value: p.new_password.clone(),
                    }),
                }
            }
            let shown = rules
                .iter()
                .map(StoredRule::view)
                .collect::<Result<Vec<_>, _>>()?;
            store.set_setting_with_secrets(
                actor,
                SETTING_UPSTREAM,
                &json(&rules)?,
                "network.upstream.set",
                &serde_json::json!({ "rules": shown }),
                vault::UPSTREAM_PROXY,
                &keep,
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

    fn input(host: &str, proxy: Option<&str>, keep: bool) -> UpstreamInput {
        UpstreamInput {
            host: host.into(),
            proxy: proxy.map(str::to_string),
            keep_password: keep,
        }
    }

    #[test]
    fn upstream_rules_are_checked_and_passwords_kept_only_when_asked() {
        let first = check_upstream(
            vec![
                input("*.direct.test", None, false),
                input("*", Some("http://me:pw@proxy.corp:3128"), false),
            ],
            &[],
        )
        .unwrap();
        assert!(first[0].proxy.is_none());
        let new = |rules: &[StoredRule], n: usize| {
            let p = rules[n].proxy.clone().unwrap();
            (p.has_password, p.new_password)
        };
        assert_eq!(new(&first, 1), (true, Some("pw".into())));
        // Neither what is stored in the setting nor what is shown has it.
        let views: Vec<UpstreamView> = first.iter().map(|r| r.view().unwrap()).collect();
        assert!(views[1].has_password);
        for text in [json(&views).unwrap(), json(&first).unwrap()] {
            assert!(!text.to_string().contains("\"pw\""), "{text}");
        }
        // Re-sent without the password: kept only with keep_password, and
        // only for the same proxy and user.
        let again = |url, keep| {
            let list = vec![input("*", Some(url), keep)];
            new(&check_upstream(list, &first).unwrap(), 0)
        };
        assert_eq!(again("http://me@proxy.corp:3128", true), (true, None));
        assert_eq!(again("http://me@proxy.corp:3128", false), (false, None));
        assert_eq!(again("http://me@elsewhere:3128", true), (false, None));
        for bad in [
            input("http://x", Some("http://p:1"), false),
            input("*", Some("ftp://p:1"), false),
            input("*", Some("http://p"), false),
        ] {
            assert!(check_upstream(vec![bad.clone()], &[]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn passthrough_rules_are_normalized() {
        assert_eq!(
            check_passthrough(vec![
                "*.Pinned.test:443".into(),
                "*.pinned.test:443".into(),
                "telemetry.test".into(),
            ])
            .unwrap(),
            vec![
                "*.pinned.test:443".to_string(),
                "telemetry.test".to_string()
            ]
        );
        assert!(check_passthrough(vec!["https://x.test".into()]).is_err());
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
