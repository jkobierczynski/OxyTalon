//! OAST configuration: which backend, and its servers or listener.
//!
//! Secrets (an interactsh server token) are not part of [`Config`]: callers
//! keep them apart so a config can be printed, audited and serialized
//! without leaking one.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

use crate::Result;

/// ProjectDiscovery's public interactsh servers, tried in order.
pub const DEFAULT_SERVERS: &[&str] = &[
    "oast.fun",
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.me",
];

/// Shown wherever a public interactsh server is in use. Information for an
/// informed choice, not a gate.
pub const PUBLIC_SERVER_NOTE: &str = "note: with a public interactsh server, callback data (who called back, when, and the raw request) passes through a third-party server; a self-hosted listener is preferable for client engagements";

/// Which backend a project uses. Off by default: OAST is opt-in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Provider {
    #[default]
    Off,
    Interactsh,
    SelfHosted,
}

impl Provider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Interactsh => "interactsh",
            Self::SelfHosted => "self-hosted",
        }
    }
}

impl std::fmt::Display for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Provider {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "off" | "" => Ok(Self::Off),
            "interactsh" => Ok(Self::Interactsh),
            "self-hosted" | "selfhosted" | "self_hosted" => Ok(Self::SelfHosted),
            other => Err(Error::invalid(format!(
                "unknown OAST provider {other:?}: use off, interactsh or self-hosted"
            ))),
        }
    }
}

/// A project's OAST settings (without secrets).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub provider: Provider,
    /// Interactsh servers (`host[:port]`, or with `http://`/`https://`),
    /// tried in order. Empty means [`DEFAULT_SERVERS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<String>,
    /// Self-hosted: the URL payloads carry, e.g. `http://oast.example.com`
    /// or `http://203.0.113.7:8081`. It must reach the listener.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
    /// Self-hosted: where the listener binds (`ip:port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    /// Self-hosted: `*.{public host}` resolves to the listener, so the id
    /// goes in the host name; otherwise it goes in the path.
    #[serde(default)]
    pub wildcard: bool,
    /// Self-hosted: allow a listen address that is not loopback.
    #[serde(default)]
    pub allow_remote: bool,
}

impl Config {
    /// Check the settings the provider needs, and that no other provider's
    /// settings are given (they would silently do nothing).
    pub fn validate(&self) -> Result<()> {
        let self_hosted_set = self.public_url.is_some()
            || self.listen.is_some()
            || self.wildcard
            || self.allow_remote;
        match self.provider {
            Provider::Off => Ok(()),
            Provider::Interactsh => {
                if self_hosted_set {
                    return Err(Error::invalid(
                        "public URL, listen, wildcard and allow-remote (--public-url, --listen, \
                         --wildcard, --allow-remote) are self-hosted settings; interactsh takes \
                         --server HOST (repeatable, default the public servers) and --token, \
                         or use --provider self-hosted",
                    ));
                }
                if self.servers.len() > 16 {
                    return Err(Error::invalid("at most 16 interactsh servers"));
                }
                for s in &self.servers {
                    parse_server(s)?;
                }
                Ok(())
            }
            Provider::SelfHosted => {
                if !self.servers.is_empty() {
                    return Err(Error::invalid(
                        "servers (--server) are interactsh settings; self-hosted takes \
                         --public-url URL and --listen IP:PORT (with --wildcard and \
                         --allow-remote as needed), or use --provider interactsh",
                    ));
                }
                let url = self.public_url.as_deref().ok_or_else(|| {
                    Error::invalid(
                        "self-hosted needs the public URL that reaches the listener (--public-url http://oast.example.com)",
                    )
                })?;
                let public = validate_public_url(url)?;
                if self.wildcard && public.host.parse::<IpAddr>().is_ok() {
                    return Err(Error::invalid(
                        "a wildcard needs a domain name in the public URL (*.domain must resolve to the listener), not an IP address",
                    ));
                }
                let listen = self.listen_addr()?.ok_or_else(|| {
                    Error::invalid("self-hosted needs a listen address (--listen 127.0.0.1:PORT)")
                })?;
                if !listen.ip().is_loopback() && !self.allow_remote {
                    return Err(Error::permission_denied(format!(
                        "{listen} is not a loopback address; allow remote clients explicitly (--allow-remote) to listen on it"
                    )));
                }
                Ok(())
            }
        }
    }

    pub fn listen_addr(&self) -> Result<Option<SocketAddr>> {
        self.listen
            .as_deref()
            .map(|l| {
                l.parse::<SocketAddr>().map_err(|_| {
                    Error::invalid(format!("invalid listen address {l:?}; use ip:port"))
                })
            })
            .transpose()
    }

    /// The interactsh servers to try: the configured ones or the defaults.
    pub fn interactsh_servers(&self) -> Result<Vec<ServerUrl>> {
        if self.servers.is_empty() {
            DEFAULT_SERVERS.iter().map(|s| parse_server(s)).collect()
        } else {
            self.servers.iter().map(|s| parse_server(s)).collect()
        }
    }

    /// Whether callback data passes through a server we do not run.
    pub fn uses_public_server(&self) -> bool {
        self.provider == Provider::Interactsh
            && (self.servers.is_empty()
                || self.servers.iter().any(|s| {
                    parse_server(s).is_ok_and(|u| {
                        DEFAULT_SERVERS
                            .iter()
                            .any(|d| u.host == *d || u.host.ends_with(&format!(".{d}")))
                    })
                }))
    }
}

/// A server or public URL: scheme, host and port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerUrl {
    pub tls: bool,
    /// Lower case; an IPv6 address without brackets.
    pub host: String,
    pub port: u16,
}

impl ServerUrl {
    fn default_port(&self) -> u16 {
        if self.tls { 443 } else { 80 }
    }

    /// `host[:port]`, the port only when it is not the scheme's default.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == self.default_port() {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    pub fn scheme(&self) -> &'static str {
        if self.tls { "https" } else { "http" }
    }
}

impl std::fmt::Display for ServerUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}", self.scheme(), self.authority())
    }
}

/// Parse `scheme://host[:port][/]`; `default_tls` applies without a scheme.
fn parse_url(s: &str, default_tls: bool, what: &str) -> Result<ServerUrl> {
    let bad = |why: &str| Error::invalid(format!("invalid {what} {s:?}: {why}"));
    let (tls, rest) = if let Some(r) = s.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = s.strip_prefix("http://") {
        (false, r)
    } else if s.contains("://") {
        return Err(bad("use http:// or https://"));
    } else {
        (default_tls, s)
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
        return Err(bad("give only a host and optional port, no path or user"));
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']').ok_or_else(|| bad("unclosed ["))?;
        h.parse::<std::net::Ipv6Addr>()
            .map_err(|_| bad("bad IPv6 address"))?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or_else(|| bad("bad port"))?),
        };
        (h.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (authority.to_string(), None),
        }
    };
    let host = host.to_ascii_lowercase();
    let valid_name = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if !valid_name && host.parse::<IpAddr>().is_err() {
        return Err(bad("bad host name"));
    }
    let mut url = ServerUrl { tls, host, port: 0 };
    url.port = match port {
        None => url.default_port(),
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| bad("port must be 1-65535"))?,
    };
    Ok(url)
}

/// An interactsh server: `oast.fun`, `oast.example.com:8443`,
/// `http://203.0.113.7`. HTTPS unless `http://` is given.
pub fn parse_server(s: &str) -> Result<ServerUrl> {
    parse_url(s.trim(), true, "interactsh server")
}

/// A self-hosted listener's public URL: `http://` or `https://` (a TLS
/// front end in front of the plain-HTTP listener), host and port only.
pub fn validate_public_url(s: &str) -> Result<ServerUrl> {
    if !(s.starts_with("http://") || s.starts_with("https://")) {
        return Err(Error::invalid(format!(
            "invalid public URL {s:?}: start it with http:// (or https:// behind a TLS front end)"
        )));
    }
    parse_url(s, false, "public URL")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servers_parse() {
        let s = parse_server("oast.fun").unwrap();
        assert_eq!((s.tls, s.host.as_str(), s.port), (true, "oast.fun", 443));
        assert_eq!(s.to_string(), "https://oast.fun");
        let s = parse_server("http://127.0.0.1:8080/").unwrap();
        assert_eq!((s.tls, s.port), (false, 8080));
        assert_eq!(s.authority(), "127.0.0.1:8080");
        let s = parse_server("https://[::1]:9443").unwrap();
        assert_eq!(s.authority(), "[::1]:9443");
        for bad in [
            "", "ftp://x", "x/y", "a..b", "x:0", "x:99999", "u@x", "[::1",
        ] {
            assert!(parse_server(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn validation() {
        let off = Config::default();
        assert_eq!(off.provider, Provider::Off);
        off.validate().unwrap();
        assert!(!off.uses_public_server());

        let i = Config {
            provider: Provider::Interactsh,
            ..Config::default()
        };
        i.validate().unwrap();
        assert!(i.uses_public_server());
        assert_eq!(i.interactsh_servers().unwrap().len(), DEFAULT_SERVERS.len());
        let own = Config {
            servers: vec!["oast.example.com".into()],
            ..i.clone()
        };
        own.validate().unwrap();
        assert!(!own.uses_public_server());
        let mixed = Config {
            listen: Some("127.0.0.1:1".into()),
            ..i
        };
        // A mixed-up configuration names the flags the chosen provider takes.
        let msg = mixed.validate().unwrap_err().message;
        assert!(
            msg.contains("--listen") && msg.contains("--server HOST"),
            "{msg}"
        );
        let servers_on_self_hosted = Config {
            provider: Provider::SelfHosted,
            servers: vec!["oast.example.com".into()],
            ..Config::default()
        };
        let msg = servers_on_self_hosted.validate().unwrap_err().message;
        assert!(
            msg.contains("--server")
                && msg.contains("--public-url URL")
                && msg.contains("--listen IP:PORT"),
            "{msg}"
        );

        let mut sh = Config {
            provider: Provider::SelfHosted,
            ..Config::default()
        };
        assert!(sh.validate().is_err(), "public URL needed");
        sh.public_url = Some("http://oast.example.com".into());
        assert!(sh.validate().is_err(), "listen needed");
        sh.listen = Some("127.0.0.1:8099".into());
        sh.validate().unwrap();
        sh.listen = Some("0.0.0.0:8099".into());
        assert!(sh.validate().is_err(), "public bind needs allow_remote");
        sh.allow_remote = true;
        sh.validate().unwrap();
        sh.wildcard = true;
        sh.validate().unwrap();
        sh.public_url = Some("http://203.0.113.7:8099".into());
        assert!(sh.validate().is_err(), "wildcard needs a name");
        sh.public_url = Some("oast.example.com".into());
        assert!(sh.validate().is_err(), "scheme required");
        assert_eq!(
            "self-hosted".parse::<Provider>().unwrap(),
            Provider::SelfHosted
        );
        assert!("on".parse::<Provider>().is_err());
    }
}
