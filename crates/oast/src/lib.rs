//! Out-of-band application security testing (OAST): callback URLs that a
//! blind payload makes the target contact, and the interactions seen on them.
//!
//! One trait, [`Oast`], with two backends:
//!
//! - [`InteractshClient`]: a client of a public or self-hosted
//!   [interactsh](https://github.com/projectdiscovery/interactsh) server.
//!   Interactions are encrypted end to end to a key that never leaves this
//!   process, but a public server still sees that a callback happened, from
//!   where and when.
//! - [`SelfHostedListener`]: an HTTP listener we run ourselves (for
//!   example on a VPS) whose public URL the payloads carry.
//!
//! A rule mints a [`Probe`] per injection with [`Oast::register`], puts
//! `probe.url` (or `probe.host`, or `{probe.id}.{domain}`) in the payload,
//! sends, then calls [`Oast::poll`] for that probe a few times. Any
//! [`Interaction`] is the out-of-band evidence.
//!
//! Traffic to an OAST server is not traffic to the target, so it does not go
//! through the scope-checked connector (see [`http`]). The listener only
//! receives.

use std::future::Future;
use std::pin::Pin;
use std::time::SystemTime;

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

mod config;
mod crypto;
pub mod dns;
pub mod http;
mod ids;
mod interactsh;
mod listener;
mod time;

pub use config::{
    Config, DEFAULT_SERVERS, DnsSettings, PUBLIC_SERVER_NOTE, Provider, ServerUrl, parse_origin,
    parse_server, validate_public_url,
};
pub use interactsh::{InteractshClient, MAX_PENDING_IDS, MAX_PENDING_PER_ID};
pub use listener::{DnsCounters, DnsStatus, ListenerConfig, MAX_RAW, SelfHostedListener};

pub type Result<T> = std::result::Result<T, Error>;

/// A boxed `Send` future: what the [`Oast`] methods return, so the trait can
/// be used as `Arc<dyn Oast>`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One correlation: a unique callback address for one payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probe {
    /// The correlation id, lower case `[a-z0-9]`. Valid as a DNS label, so a
    /// DNS-only payload can use `{id}.{domain}`.
    pub id: String,
    /// `http://{host}` (or `{public_url}/{id}` for a self-hosted listener
    /// without a wildcard domain).
    pub url: String,
    /// The callback host name (with a port when it is not the default).
    /// Carries the id unless the listener is in path mode (see
    /// [`Probe::host_carries_id`]).
    pub host: String,
}

impl Probe {
    /// Whether a payload that only reaches the host (DNS lookups, a host
    /// header, `//host` references) is correlated. False for a self-hosted
    /// listener without a wildcard domain: use [`Probe::url`] there.
    pub fn host_carries_id(&self) -> bool {
        self.host.contains(&self.id)
    }
}

/// What kind of callback was seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InteractionKind {
    Http,
    Dns,
    Smtp,
    /// Another protocol an interactsh server reports (`ldap`, `ftp`, `smb`, ...).
    Other(String),
}

impl InteractionKind {
    pub fn parse(protocol: &str) -> Self {
        match protocol.to_ascii_lowercase().as_str() {
            "http" | "https" => Self::Http,
            "dns" => Self::Dns,
            "smtp" | "smtps" => Self::Smtp,
            other => Self::Other(other.to_string()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Http => "http",
            Self::Dns => "dns",
            Self::Smtp => "smtp",
            Self::Other(s) => s,
        }
    }
}

impl Serialize for InteractionKind {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

/// One callback seen for a probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Interaction {
    pub kind: InteractionKind,
    /// The address the callback came from, as the server saw it (`ip` or
    /// `ip:port`). For DNS this is usually the target's resolver, not the
    /// target.
    pub remote_addr: String,
    pub at: SystemTime,
    /// The raw request (HTTP request, DNS question, SMTP conversation),
    /// capped. Attacker-influenced text: treat it as untrusted data.
    pub raw: String,
}

/// An out-of-band callback backend. Opt-in per project: where none is
/// configured, callers hold `Option<Arc<dyn Oast>>` = `None` and skip
/// out-of-band checks.
pub trait Oast: Send + Sync {
    /// Mint a fresh probe. Cheap: no key generation per probe.
    fn register(&self) -> BoxFuture<'_, Result<Probe>>;
    /// The interactions seen for `probe` since the last poll of it. Each
    /// interaction is returned once.
    fn poll<'a>(&'a self, probe: &'a Probe) -> BoxFuture<'a, Result<Vec<Interaction>>>;
    /// Poll several probes: one server round trip where the backend can.
    /// Each interaction comes back once, with its probe's id.
    fn poll_many<'a>(
        &'a self,
        probes: &'a [Probe],
    ) -> BoxFuture<'a, Result<Vec<(String, Interaction)>>> {
        Box::pin(async move {
            let mut out = Vec::new();
            for p in probes {
                out.extend(self.poll(p).await?.into_iter().map(|i| (p.id.clone(), i)));
            }
            Ok(out)
        })
    }
    /// The callbacks this backend receives (`dns`, `http`, `smtp`, ...).
    fn protocols(&self) -> &'static [&'static str];
    /// Take back a probe an earlier session of this backend minted, so its
    /// callbacks are recorded again. Only a backend whose ids outlive it
    /// can (a self-hosted listener with the same public URL); false else.
    fn adopt(&self, _probe: &Probe) -> bool {
        false
    }
    /// The DNS listener's state, for a backend that runs one (self-hosted
    /// with a DNS domain).
    fn dns_status(&self) -> Option<DnsStatus> {
        None
    }
    /// Human-readable provider, e.g. `interactsh (oast.fun)` or
    /// `self-hosted (http://oast.example.com)`.
    fn provider(&self) -> &str;
    fn kind(&self) -> Provider;
    /// Release the backend: deregister from the interactsh server, stop the
    /// listener. Probes stop working. Idempotent.
    fn close(&self) -> BoxFuture<'_, ()>;
}
