//! The single outbound connector. Every tool (proxy, replay, fuzzer, scanner,
//! crawler, plugins, agents) opens target connections only through
//! [`Connector::connect`]. It resolves the name, checks every resolved address
//! against the live scope, and connects to an address it checked, so a DNS
//! answer cannot change between the check and the connect.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use oxytalon_model::scope::normalize_host;
use oxytalon_model::{Decision, Error, ErrorCode, NameScope, Origin, ScopeLayers, Target};
use serde::Serialize;
use tokio::net::TcpStream;
use tokio::sync::watch;

pub mod upstream;

pub use upstream::{HostMatch, ProxyKind, UpstreamProxy, UpstreamRule};

/// A destination pattern: `host`, `*.suffix` or `*`, optionally `:port`.
/// Used by TLS pass-through and client certificates. Matching a pattern
/// never brings a destination into scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestPattern {
    pub host: HostMatch,
    /// `None` matches every port.
    pub port: Option<u16>,
}

impl DestPattern {
    pub fn matches(&self, host: &str, port: u16) -> bool {
        self.port.is_none_or(|p| p == port) && self.host.matches(host)
    }

    /// Higher is more specific: an exact name over a longer suffix over a
    /// shorter one over `*`, and a port over none.
    pub fn specificity(&self) -> (u8, usize, bool) {
        let (kind, len) = match &self.host {
            HostMatch::Any => (0, 0),
            HostMatch::Pattern(p) => {
                let text = p.to_string();
                match text.strip_prefix("*.") {
                    Some(suffix) => (1, suffix.len()),
                    None => (2, text.len()),
                }
            }
        };
        (kind, len, self.port.is_some())
    }
}

/// A client certificate (Burp's "Client TLS certificates"): presented in
/// TLS handshakes with matching targets. PEM: the chain (leaf first) and
/// its private key. Never shown or logged.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientCert {
    pub dest: DestPattern,
    pub chain_pem: Arc<[u8]>,
    pub key_pem: Arc<[u8]>,
}

impl std::fmt::Debug for ClientCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientCert")
            .field("dest", &self.dest.to_string())
            .finish_non_exhaustive()
    }
}

impl std::str::FromStr for DestPattern {
    type Err = Error;
    /// `host`, `*.suffix`, `*`, optionally with `:port`.
    fn from_str(s: &str) -> Result<Self, Error> {
        let s = s.trim();
        let (host, port) = match s.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => {
                let port: u16 =
                    p.parse().ok().filter(|p| *p != 0).ok_or_else(|| {
                        Error::invalid(format!("{s:?}: the port must be 1-65535"))
                    })?;
                (h, Some(port))
            }
            _ => (s, None),
        };
        Ok(Self {
            host: host.parse()?,
            port,
        })
    }
}

impl std::fmt::Display for DestPattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.port {
            Some(p) => write!(f, "{}:{p}", self.host),
            None => write!(f, "{}", self.host),
        }
    }
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How names are resolved. `Static` is for tests and host overrides; overrides
/// go through the same scope check, so they cannot widen scope.
#[derive(Debug, Clone, Default)]
pub enum Resolver {
    #[default]
    System,
    Static(HashMap<String, Vec<IpAddr>>),
}

impl Resolver {
    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, Error> {
        let host = normalize_host(host);
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let ips: Vec<IpAddr> = match self {
            Resolver::System => tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|e| {
                    Error::new(ErrorCode::NotFound, format!("cannot resolve {host}: {e}"))
                })?
                .map(|a| a.ip())
                .collect(),
            Resolver::Static(map) => map.get(&host).cloned().unwrap_or_default(),
        };
        if ips.is_empty() {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("{host} has no addresses"),
            ));
        }
        let mut seen = Vec::with_capacity(ips.len());
        for ip in ips {
            if !seen.contains(&ip) {
                seen.push(ip);
            }
        }
        Ok(seen)
    }
}

/// The project's network settings that change how targets are reached
/// (Burp's "Network > Connections"). Set by a person, read live by every
/// connection. None of them can widen scope: every address still goes
/// through the scope check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetConfig {
    /// Hostname resolution overrides: a name (normalized, lower case) is
    /// resolved to these addresses instead of asking DNS. The addresses are
    /// checked against scope like any DNS answer.
    pub hosts: HashMap<String, Vec<IpAddr>>,
    /// Upstream proxy rules, first match wins; no match connects directly.
    /// The tunnel is always opened to an address that passed scope.
    pub upstream: Vec<UpstreamRule>,
    /// Destinations whose TLS is relayed, not intercepted, by the proxy.
    pub passthrough: Vec<DestPattern>,
    /// Client certificates; the most specific matching one is used.
    pub client_certs: Vec<ClientCert>,
}

impl NetConfig {
    /// The client certificate for a TLS connection to `host:port`.
    pub fn client_cert_for(&self, host: &str, port: u16) -> Option<&ClientCert> {
        self.client_certs
            .iter()
            .filter(|c| c.dest.matches(host, port))
            .max_by_key(|c| c.dest.specificity())
    }

    /// Whether the proxy relays TLS to `host:port` without interception.
    pub fn passes_through(&self, host: &str, port: u16) -> bool {
        self.passthrough.iter().any(|r| r.matches(host, port))
    }
}

/// The scope decision for each address a name resolved to.
#[derive(Debug, Clone, Serialize)]
pub struct Resolution {
    pub host: String,
    pub port: u16,
    pub addresses: Vec<AddressDecision>,
    /// The addresses come from a hostname resolution override, not DNS.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub overridden: bool,
    /// Why the name was not looked up: the scope rules refuse it whatever
    /// its address (only for agents, see `agent_names` in the engine).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_looked_up: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddressDecision {
    pub ip: IpAddr,
    pub decision: Decision,
}

impl Resolution {
    /// A refusal by name alone: no DNS query was made.
    pub fn not_looked_up(host: &str, port: u16, why: String) -> Self {
        Self {
            host: normalize_host(host),
            port,
            addresses: Vec::new(),
            overridden: false,
            not_looked_up: Some(why),
        }
    }

    pub fn allowed(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.addresses
            .iter()
            .filter(|a| a.decision.allowed)
            .map(|a| a.ip)
    }

    pub fn any_allowed(&self) -> bool {
        self.allowed().next().is_some()
    }

    /// An out-of-scope error naming the first refusal.
    pub fn refusal(&self) -> Error {
        let why = self
            .addresses
            .first()
            .map(|a| {
                let layer = a
                    .decision
                    .layer
                    .map(|l| format!("{l} scope: "))
                    .unwrap_or_default();
                format!("{} ({}): {layer}{}", self.host, a.ip, a.decision.reason)
            })
            .unwrap_or_else(|| match &self.not_looked_up {
                Some(why) => format!("{}: {why}", self.host),
                None => self.host.clone(),
            });
        Error::out_of_scope(format!("out of scope: {why}"))
    }
}

/// Says whether an actor may have a name looked up (host, port).
type NameGate = Box<dyn Fn(&Origin, &str, u16) -> Result<(), Error> + Send + Sync>;

#[derive(Clone)]
pub struct Connector {
    scope: watch::Receiver<Arc<ScopeLayers>>,
    resolver: Resolver,
    net: watch::Receiver<Arc<NetConfig>>,
    name_gate: Arc<OnceLock<NameGate>>,
}

impl Connector {
    /// A connector with the default network settings.
    pub fn new(scope: watch::Receiver<Arc<ScopeLayers>>, resolver: Resolver) -> Self {
        let (_tx, net) = watch::channel(Arc::new(NetConfig::default()));
        Self {
            scope,
            resolver,
            net,
            name_gate: Arc::default(),
        }
    }

    /// Set the gate [`Connector::connect_as`] asks before a DNS query. Set
    /// once, for this connector and its clones; a second call changes nothing.
    pub fn set_name_gate(
        &self,
        gate: impl Fn(&Origin, &str, u16) -> Result<(), Error> + Send + Sync + 'static,
    ) {
        let _ = self.name_gate.set(Box::new(gate));
    }

    /// [`Connector::connect`] for an actor: the name gate decides before the
    /// name leaves the machine. It can only refuse; scope is checked as always.
    pub async fn connect_as(
        &self,
        actor: &Origin,
        host: &str,
        port: u16,
    ) -> Result<(TcpStream, SocketAddr), Error> {
        if let Some(gate) = self.name_gate.get() {
            gate(actor, host, port)?;
        }
        self.connect(host, port).await
    }

    /// Follow these network settings (the engine's live copy).
    pub fn with_net(mut self, net: watch::Receiver<Arc<NetConfig>>) -> Self {
        self.net = net;
        self
    }

    /// The network settings in force now.
    pub fn net(&self) -> Arc<NetConfig> {
        self.net.borrow().clone()
    }

    /// Resolve `host`: an IP literal as is, then a hostname resolution
    /// override, then the resolver. `true` when an override answered.
    async fn resolve(&self, host: &str, port: u16) -> Result<(Vec<IpAddr>, bool), Error> {
        let name = normalize_host(host);
        if name.parse::<IpAddr>().is_err() {
            let fixed = self.net.borrow().hosts.get(&name).cloned();
            if let Some(ips) = fixed.filter(|ips| !ips.is_empty()) {
                return Ok((ips, true));
            }
        }
        Ok((self.resolver.resolve(host, port).await?, false))
    }

    /// Resolve and check without connecting. `path` adds the request-level check.
    pub async fn check(
        &self,
        host: &str,
        port: u16,
        path: Option<&str>,
    ) -> Result<Resolution, Error> {
        let (ips, overridden) = self.resolve(host, port).await?;
        let layers = self.scope.borrow().clone();
        let host = normalize_host(host);
        let addresses = ips
            .into_iter()
            .map(|ip| AddressDecision {
                ip,
                decision: layers.check(&Target {
                    host: &host,
                    ip,
                    port,
                    path,
                }),
            })
            .collect();
        Ok(Resolution {
            host,
            port,
            addresses,
            overridden,
            not_looked_up: None,
        })
    }

    /// Judge a name against the live scope without looking it up. It can only
    /// refuse; anything else still needs [`Connector::check`].
    pub fn check_name(&self, host: &str, port: u16) -> NameScope {
        self.scope.borrow().check_name(&normalize_host(host), port)
    }

    /// Decide one already-resolved target against the live scope, without
    /// resolving again. Used per request on an open connection, so a scope
    /// change applies to the next request, and so path rules and the `Host`
    /// header are checked too.
    pub fn decide(&self, host: &str, ip: IpAddr, port: u16, path: Option<&str>) -> Decision {
        let host = normalize_host(host);
        self.scope.borrow().check(&Target {
            host: &host,
            ip,
            port,
            path,
        })
    }

    /// The upstream proxy connections to `host` go through now, if any.
    pub fn route(&self, host: &str) -> Option<UpstreamProxy> {
        upstream::route(&self.net.borrow().upstream, host).cloned()
    }

    /// Connect to an in-scope address of `host`. Only addresses that passed the
    /// check are dialled; a name that resolves to both a public and a private
    /// address reaches only the public one. With an upstream proxy for
    /// `host`, the proxy is asked for a tunnel to that checked address.
    pub async fn connect(&self, host: &str, port: u16) -> Result<(TcpStream, SocketAddr), Error> {
        let resolution = self.check(host, port, None).await?;
        if !resolution.any_allowed() {
            return Err(resolution.refusal());
        }
        let via = self.route(host);
        let mut last = None;
        for ip in resolution.allowed() {
            let addr = SocketAddr::new(ip, port);
            if let Some(proxy) = &via {
                match tokio::time::timeout(CONNECT_TIMEOUT, upstream::tunnel(proxy, addr)).await {
                    Ok(Ok(stream)) => return Ok((stream, addr)),
                    Ok(Err(e)) => last = Some(e.message),
                    Err(_) => last = Some(format!("{addr} through {}: timed out", proxy.url())),
                }
                continue;
            }
            match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => return Ok((stream, addr)),
                Ok(Err(e)) => last = Some(format!("{addr}: {e}")),
                Err(_) => last = Some(format!("{addr}: timed out")),
            }
        }
        Err(Error::internal(format!(
            "cannot connect to {host}:{port}: {}",
            last.unwrap_or_default()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_model::Scope;
    use oxytalon_model::scope::SystemScope;

    fn connector(engagement: &str, map: &[(&str, &[&str])]) -> Connector {
        let scope: Scope = serde_json::from_str(engagement).unwrap();
        let layers = ScopeLayers {
            system: SystemScope::Absent,
            engagement: Some(scope),
            working: None,
        };
        let (_tx, rx) = watch::channel(Arc::new(layers));
        let map = map
            .iter()
            .map(|(h, ips)| {
                (
                    h.to_string(),
                    ips.iter().map(|i| i.parse().unwrap()).collect(),
                )
            })
            .collect();
        Connector::new(rx, Resolver::Static(map))
    }

    fn net(hosts: &[(&str, &[&str])]) -> watch::Receiver<Arc<NetConfig>> {
        let hosts = hosts
            .iter()
            .map(|(h, ips)| {
                (
                    h.to_string(),
                    ips.iter().map(|i| i.parse().unwrap()).collect(),
                )
            })
            .collect();
        watch::channel(Arc::new(NetConfig {
            hosts,
            ..Default::default()
        }))
        .1
    }

    #[tokio::test]
    async fn host_overrides_answer_before_dns() {
        let c = connector(
            r#"{"allow":[{"host":"*.example.com"}]}"#,
            &[("app.example.com", &["93.184.216.34"])],
        )
        .with_net(net(&[("app.example.com", &["93.184.216.35"])]));
        let r = c.check("APP.example.com.", 443, None).await.unwrap();
        assert!(r.overridden);
        let allowed: Vec<IpAddr> = r.allowed().collect();
        assert_eq!(allowed, vec!["93.184.216.35".parse::<IpAddr>().unwrap()]);
        // A name without an override still goes to the resolver.
        let c = c.with_net(net(&[]));
        let r = c.check("app.example.com", 443, None).await.unwrap();
        assert!(!r.overridden);
        assert_eq!(
            r.allowed().collect::<Vec<_>>(),
            vec!["93.184.216.34".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn host_overrides_cannot_widen_scope() {
        // An override pointing an in-scope name at loopback or the metadata
        // address is refused like a rebinding DNS answer.
        let c = connector(r#"{"allow":[{"host":"*.example.com"}]}"#, &[]).with_net(net(&[(
            "app.example.com",
            &["127.0.0.1", "169.254.169.254"],
        )]));
        let err = c.connect("app.example.com", 80).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::OutOfScope);
        let r = c.check("app.example.com", 80, None).await.unwrap();
        assert!(r.overridden && !r.any_allowed());
        // An override for an out-of-scope name does not bring it in.
        let c = connector(r#"{"allow":[{"host":"*.example.com"}]}"#, &[])
            .with_net(net(&[("other.test", &["93.184.216.34"])]));
        let err = c.connect("other.test", 80).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::OutOfScope);
    }

    #[tokio::test]
    async fn host_overrides_follow_live_changes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = watch::channel(Arc::new(NetConfig::default()));
        let c = connector(
            &format!(
                r#"{{"allow":[{{"host":"lab.test","ports":["{port}"]}},{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
            ),
            &[],
        )
        .with_net(rx);
        assert_eq!(
            c.connect("lab.test", port).await.unwrap_err().code,
            ErrorCode::NotFound
        );
        tx.send_replace(Arc::new(NetConfig {
            hosts: [("lab.test".to_string(), vec!["127.0.0.1".parse().unwrap()])].into(),
            ..Default::default()
        }));
        let (_s, addr) = c.connect("lab.test", port).await.unwrap();
        assert_eq!(addr.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn upstream_proxies_get_the_checked_address_and_never_out_of_scope_ones() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pport = l.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if s.read_exact(&mut b).await.is_err() {
                        break;
                    }
                    head.push(b[0]);
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).into_owned());
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            }
        });
        let proxy: UpstreamProxy = format!("http://127.0.0.1:{pport}").parse().unwrap();
        let (tx, rx) = watch::channel(Arc::new(NetConfig {
            upstream: vec![
                UpstreamRule {
                    host: "direct.example.com".parse().unwrap(),
                    proxy: None,
                },
                UpstreamRule {
                    host: "*".parse().unwrap(),
                    proxy: Some(proxy.clone()),
                },
            ],
            ..Default::default()
        }));
        let c = connector(
            r#"{"allow":[{"host":"*.example.com"}]}"#,
            &[
                ("app.example.com", &["93.184.216.34"]),
                ("evil.example.com", &["127.0.0.1"]),
            ],
        )
        .with_net(rx);
        assert_eq!(c.route("app.example.com"), Some(proxy));
        assert_eq!(c.route("direct.example.com"), None);
        let (_s, addr) = c.connect("app.example.com", 443).await.unwrap();
        assert_eq!(addr, "93.184.216.34:443".parse().unwrap());
        // Refused by scope before the proxy is asked: a rebinding name and an
        // out-of-scope one never reach it.
        for host in ["evil.example.com", "other.test"] {
            assert!(c.connect(host, 443).await.is_err(), "{host}");
        }
        let heads = seen.lock().unwrap().clone();
        assert_eq!(heads.len(), 1, "{heads:?}");
        assert!(
            heads[0].starts_with("CONNECT 93.184.216.34:443 "),
            "{heads:?}"
        );
        // Rules follow live changes: no rules, direct again.
        tx.send_replace(Arc::new(NetConfig::default()));
        assert_eq!(c.route("app.example.com"), None);
    }

    #[test]
    fn the_most_specific_client_certificate_wins() {
        let cert = |d: &str| ClientCert {
            dest: d.parse().unwrap(),
            chain_pem: Arc::from(d.as_bytes()),
            key_pem: Arc::from(&b""[..]),
        };
        let net = NetConfig {
            client_certs: vec![
                cert("*"),
                cert("*.acme.test"),
                cert("*.api.acme.test"),
                cert("pay.api.acme.test"),
                cert("pay.api.acme.test:8443"),
            ],
            ..Default::default()
        };
        let pick = |h: &str, p: u16| net.client_cert_for(h, p).map(|c| c.dest.to_string());
        assert_eq!(
            pick("pay.api.acme.test", 8443).unwrap(),
            "pay.api.acme.test:8443"
        );
        assert_eq!(pick("pay.api.acme.test", 443).unwrap(), "pay.api.acme.test");
        assert_eq!(pick("x.api.acme.test", 443).unwrap(), "*.api.acme.test");
        assert_eq!(pick("www.acme.test", 443).unwrap(), "*.acme.test");
        assert_eq!(pick("other.test", 443).unwrap(), "*");
        assert!(
            NetConfig::default()
                .client_cert_for("a.test", 443)
                .is_none()
        );
        assert!(!format!("{:?}", net.client_certs[0]).contains("chain_pem"));
    }

    #[test]
    fn passthrough_rules_parse_and_match() {
        let r: DestPattern = "*.pinned.test:443".parse().unwrap();
        assert!(r.matches("API.pinned.test", 443));
        assert!(!r.matches("api.pinned.test", 8443));
        assert!(!r.matches("pinned.test", 443));
        assert_eq!(r.to_string(), "*.pinned.test:443");
        let any: DestPattern = "telemetry.vendor.test".parse().unwrap();
        assert!(any.matches("telemetry.vendor.test", 8443));
        for bad in ["a.test:0", "a.test:x", "http://a.test", "a b"] {
            assert!(bad.parse::<DestPattern>().is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn refuses_name_that_rebinds_to_loopback() {
        let c = connector(
            r#"{"allow":[{"host":"*.example.com"}]}"#,
            &[("evil.example.com", &["127.0.0.1"])],
        );
        let err = c.connect("evil.example.com", 80).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::OutOfScope);
    }

    #[tokio::test]
    async fn mixed_answer_only_dials_allowed_address() {
        let c = connector(
            r#"{"allow":[{"host":"*.example.com"}]}"#,
            &[("mixed.example.com", &["169.254.169.254", "93.184.216.34"])],
        );
        let r = c.check("mixed.example.com", 443, None).await.unwrap();
        let allowed: Vec<IpAddr> = r.allowed().collect();
        assert_eq!(allowed, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn connects_to_listed_loopback_port() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let c = connector(
            &format!(r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#),
            &[],
        );
        let (_s, addr) = c.connect("127.0.0.1", port).await.unwrap();
        assert_eq!(addr.port(), port);
        assert_eq!(
            c.connect("127.0.0.1", port.wrapping_add(1).max(1))
                .await
                .unwrap_err()
                .code,
            ErrorCode::OutOfScope
        );
    }
}
