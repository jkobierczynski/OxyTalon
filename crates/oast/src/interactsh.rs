//! A client of an [interactsh](https://github.com/projectdiscovery/interactsh)
//! server (ProjectDiscovery's public `oast.*` servers, or one you run).
//!
//! Protocol (as the Go client speaks it):
//!
//! - `POST /register` `{"public-key", "secret-key", "correlation-id"}`: the
//!   base64 PEM of an RSA-2048 public key, a UUID secret, and a 20-character
//!   correlation id. One registration per client.
//! - Callback host: `{correlation-id}{13-character nonce}.{server}`. Each
//!   [`Probe`] is a fresh nonce under the one registration, so minting one
//!   costs nothing on the server.
//! - `GET /poll?id={correlation-id}&secret={secret}` returns `aes_key`
//!   (RSA-OAEP-SHA256, base64) and `data` (base64 of IV || AES-256
//!   ciphertext of an interaction's JSON: CTR on current servers, CFB on
//!   releases before mid-2025; both are tried). The server drains what it returns,
//!   so interactions are routed here by their 33-character id and kept per
//!   probe until that probe is polled.
//! - `POST /deregister` `{"correlation-id", "secret-key"}`.
//!
//! An optional server token goes in the `Authorization` header. Neither the
//! token, the secret nor the key is ever logged or put in an error.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use oxytalon_model::Error;
use serde::Deserialize;

use crate::crypto::{Keys, Mode, decrypt_item};
use crate::ids::{self, CORRELATION_ID_LEN, NONCE_LEN};
use crate::listener::cap_raw;
use crate::{BoxFuture, Interaction, InteractionKind, Oast, Probe, Provider, Result, ServerUrl};

/// Most probes with undelivered interactions kept; the oldest go first.
pub const MAX_PENDING_IDS: usize = 4096;
/// Most undelivered interactions kept per probe; the oldest go first.
pub const MAX_PENDING_PER_ID: usize = 256;

const PROBE_ID_LEN: usize = CORRELATION_ID_LEN + NONCE_LEN;

#[derive(Default)]
struct Pending {
    by_id: HashMap<String, VecDeque<Interaction>>,
    /// Ids in the order they first got an interaction.
    order: VecDeque<String>,
}

impl Pending {
    fn push(&mut self, id: String, i: Interaction) {
        if !self.by_id.contains_key(&id) {
            while self.order.len() >= MAX_PENDING_IDS {
                if let Some(old) = self.order.pop_front() {
                    self.by_id.remove(&old);
                }
            }
            self.order.push_back(id.clone());
        }
        let q = self.by_id.entry(id).or_default();
        if q.len() >= MAX_PENDING_PER_ID {
            q.pop_front();
        }
        q.push_back(i);
    }

    fn take(&mut self, id: &str) -> Vec<Interaction> {
        match self.by_id.remove(id) {
            Some(q) => {
                self.order.retain(|o| o != id);
                q.into()
            }
            None => Vec::new(),
        }
    }
}

/// A registration with one interactsh server.
pub struct InteractshClient {
    server: ServerUrl,
    provider: String,
    correlation_id: String,
    secret: String,
    token: Option<String>,
    keys: Keys,
    /// Held across a poll: the server drains, so polls must not interleave.
    pending: tokio::sync::Mutex<Pending>,
    closed: AtomicBool,
}

impl std::fmt::Debug for InteractshClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InteractshClient")
            .field("server", &self.server.to_string())
            .field("correlation_id", &self.correlation_id)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct PollReply {
    #[serde(default)]
    data: Option<Vec<String>>,
    #[serde(default)]
    aes_key: String,
}

#[derive(Deserialize)]
struct Item {
    #[serde(default)]
    protocol: String,
    #[serde(default, rename = "unique-id")]
    unique_id: String,
    #[serde(default, rename = "full-id")]
    full_id: String,
    #[serde(default, rename = "raw-request")]
    raw_request: String,
    #[serde(default, rename = "remote-address")]
    remote_address: String,
    #[serde(default)]
    timestamp: String,
}

fn status_err(server: &ServerUrl, what: &str, status: u16, body: &[u8]) -> Error {
    let msg: String = String::from_utf8_lossy(body)
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    let hint = if status == 401 {
        " (the server needs a token: --token)"
    } else {
        ""
    };
    Error::internal(format!(
        "{server}: {what} failed: HTTP {status}{hint} {}",
        msg.trim()
    ))
}

impl InteractshClient {
    /// Generate a key pair and register with the first server that accepts.
    pub async fn connect(servers: &[ServerUrl], token: Option<String>) -> Result<Self> {
        if servers.is_empty() {
            return Err(Error::invalid("no interactsh servers configured"));
        }
        let keys = tokio::task::spawn_blocking(Keys::generate)
            .await
            .map_err(|e| Error::internal(e.to_string()))??;
        let public_key = keys.public_key_b64()?;
        let correlation_id = ids::correlation_id();
        let secret = ids::uuid_v4();
        let mut errors = Vec::new();
        for server in servers {
            match register(
                server,
                &public_key,
                &correlation_id,
                &secret,
                token.as_deref(),
            )
            .await
            {
                Ok(()) => {
                    tracing::info!(server = %server, "interactsh: registered");
                    return Ok(Self {
                        provider: format!("interactsh ({})", server.authority()),
                        server: server.clone(),
                        correlation_id,
                        secret,
                        token,
                        keys,
                        pending: Default::default(),
                        closed: AtomicBool::new(false),
                    });
                }
                Err(e) => {
                    tracing::warn!(server = %server, error = %e.message, "interactsh: registration failed");
                    errors.push(e.message);
                }
            }
        }
        Err(Error::internal(format!(
            "no interactsh server accepted the registration: {}",
            errors.join("; ")
        )))
    }

    /// The server in use.
    pub fn server(&self) -> &ServerUrl {
        &self.server
    }

    fn auth(&self) -> Vec<(&str, &str)> {
        let mut h = vec![("content-type", "application/json")];
        if let Some(t) = &self.token {
            h.push(("authorization", t.as_str()));
        }
        h
    }

    fn check_open(&self) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::new(
                oxytalon_model::ErrorCode::Conflict,
                "the OAST session was closed (reconfigured or the daemon is stopping)",
            ));
        }
        Ok(())
    }

    /// Fetch, decrypt and route everything the server holds for us.
    async fn fetch(&self, pending: &mut Pending) -> Result<()> {
        let path = format!("/poll?id={}&secret={}", self.correlation_id, self.secret);
        let reply =
            crate::http::request(&self.server, http::Method::GET, &path, &self.auth(), None)
                .await?;
        if reply.status != 200 {
            return Err(status_err(&self.server, "poll", reply.status, &reply.body));
        }
        let poll: PollReply = serde_json::from_slice(&reply.body).map_err(|e| {
            Error::internal(format!("{}: poll reply is not JSON: {e}", self.server))
        })?;
        let data = poll.data.unwrap_or_default();
        if data.is_empty() {
            return Ok(());
        }
        let key = self.keys.aes_key(&poll.aes_key)?;
        for item in data {
            // CTR (current servers) or CFB (older ones): the mode whose
            // plaintext is an interaction's JSON.
            let parsed = [Mode::Ctr, Mode::Cfb].into_iter().find_map(|mode| {
                let plain = decrypt_item(&key, &item, mode).ok()?;
                serde_json::from_slice::<Item>(&plain).ok()
            });
            let Some(item) = parsed else {
                tracing::warn!("interactsh: skipped an interaction that does not decrypt to JSON");
                continue;
            };
            let Some(id) = self.route(&item) else {
                continue;
            };
            let at = crate::time::parse_rfc3339(&item.timestamp).unwrap_or_else(SystemTime::now);
            pending.push(
                id,
                Interaction {
                    kind: InteractionKind::parse(&item.protocol),
                    remote_addr: item.remote_address,
                    at,
                    raw: cap_raw(item.raw_request),
                },
            );
        }
        Ok(())
    }

    /// The probe id an interaction belongs to: its 33-character id under
    /// our correlation id.
    fn route(&self, item: &Item) -> Option<String> {
        [&item.unique_id, &item.full_id].into_iter().find_map(|s| {
            let s = s.to_ascii_lowercase();
            s.split(['.', '-'])
                .flat_map(|label| {
                    (0..=label.len().saturating_sub(PROBE_ID_LEN))
                        .filter_map(move |i| label.get(i..i + PROBE_ID_LEN))
                })
                .find(|c| c.starts_with(&self.correlation_id))
                .map(str::to_string)
        })
    }
}

async fn register(
    server: &ServerUrl,
    public_key: &str,
    correlation_id: &str,
    secret: &str,
    token: Option<&str>,
) -> Result<()> {
    let body = serde_json::json!({
        "public-key": public_key,
        "secret-key": secret,
        "correlation-id": correlation_id,
    });
    let mut headers = vec![("content-type", "application/json")];
    if let Some(t) = token {
        headers.push(("authorization", t));
    }
    let reply = crate::http::request(
        server,
        http::Method::POST,
        "/register",
        &headers,
        Some(body.to_string().into_bytes()),
    )
    .await?;
    if reply.status != 200 {
        return Err(status_err(server, "register", reply.status, &reply.body));
    }
    Ok(())
}

impl Oast for InteractshClient {
    fn register(&self) -> BoxFuture<'_, Result<Probe>> {
        Box::pin(async move {
            self.check_open()?;
            let id = format!("{}{}", self.correlation_id, ids::nonce());
            let host = format!("{id}.{}", self.server.host);
            Ok(Probe {
                url: format!("http://{host}"),
                host,
                id,
            })
        })
    }

    fn poll<'a>(&'a self, probe: &'a Probe) -> BoxFuture<'a, Result<Vec<Interaction>>> {
        Box::pin(async move {
            self.check_open()?;
            let mut pending = self.pending.lock().await;
            self.fetch(&mut pending).await?;
            Ok(pending.take(&probe.id))
        })
    }

    fn poll_many<'a>(
        &'a self,
        probes: &'a [Probe],
    ) -> BoxFuture<'a, Result<Vec<(String, Interaction)>>> {
        Box::pin(async move {
            self.check_open()?;
            let mut pending = self.pending.lock().await;
            self.fetch(&mut pending).await?;
            Ok(probes
                .iter()
                .flat_map(|p| {
                    pending
                        .take(&p.id)
                        .into_iter()
                        .map(|i| (p.id.clone(), i))
                        .collect::<Vec<_>>()
                })
                .collect())
        })
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["dns", "http", "https", "smtp", "ldap", "ftp"]
    }

    fn provider(&self) -> &str {
        &self.provider
    }

    fn kind(&self) -> Provider {
        Provider::Interactsh
    }

    fn close(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if self.closed.swap(true, Ordering::AcqRel) {
                return;
            }
            let body = serde_json::json!({
                "correlation-id": self.correlation_id,
                "secret-key": self.secret,
            });
            match crate::http::request(
                &self.server,
                http::Method::POST,
                "/deregister",
                &self.auth(),
                Some(body.to_string().into_bytes()),
            )
            .await
            {
                Ok(r) if r.status == 200 => {
                    tracing::info!(server = %self.server, "interactsh: deregistered")
                }
                Ok(r) => {
                    tracing::warn!(server = %self.server, status = r.status, "interactsh: deregister failed")
                }
                Err(e) => {
                    tracing::warn!(server = %self.server, error = %e.message, "interactsh: deregister failed")
                }
            }
        })
    }
}

#[cfg(test)]
mod tests;
