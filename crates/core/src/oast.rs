//! The engine's OAST session: the project's out-of-band callback backend
//! (see `oxytalon-oast`), started on first use and torn down on
//! reconfiguration or when the daemon stops.
//!
//! OAST is opt-in per project: until a person configures it, the provider
//! is `off` and [`Engine::oast`] returns `None`, which every caller must
//! treat as "skip out-of-band checks".
//!
//! Traffic to an interactsh server does not go through the scope-checked
//! connector: the server is infrastructure the tester chose, not a target
//! (see `oxytalon_oast::http`). The self-hosted listener only receives.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use oxytalon_model::{Error, ErrorCode, Origin};
pub use oxytalon_oast::{
    Config as OastConfig, DEFAULT_SERVERS, Interaction, InteractionKind, Oast, PUBLIC_SERVER_NOTE,
    Probe, Provider as OastProvider,
};
use oxytalon_oast::{InteractshClient, ListenerConfig, SelfHostedListener};
use oxytalon_store::StoredOast;
use serde::Serialize;

use crate::Engine;

/// Longest interactsh token accepted.
pub const MAX_TOKEN: usize = 4096;
/// Probes minted through the API ([`Engine::oast_register`]) remembered
/// for [`Engine::oast_poll`]; the oldest are forgotten first.
pub const MAX_API_PROBES: usize = 1024;
/// How long stopping a session waits for the interactsh server to
/// acknowledge the deregistration.
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(3);

/// A running backend.
pub(crate) struct OastSession {
    backend: Arc<dyn Oast>,
    /// The interactsh server in use.
    server: Option<String>,
    /// The self-hosted listener's bound address.
    listening: Option<SocketAddr>,
    /// Probes minted through the API, by id.
    probes: HashMap<String, Probe>,
    probe_order: VecDeque<String>,
}

/// The project's OAST settings, without the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OastSettings {
    #[serde(flatten)]
    pub config: OastConfig,
    /// An interactsh token is stored (never returned).
    pub token_set: bool,
    /// [`PUBLIC_SERVER_NOTE`] when a public interactsh server is in use.
    pub note: Option<&'static str>,
}

/// Settings plus the live session.
#[derive(Debug, Clone, Serialize)]
pub struct OastStatus {
    pub settings: OastSettings,
    /// A backend is running (it starts on first use).
    pub running: bool,
    /// The backend's description, e.g. `interactsh (oast.fun)`.
    pub backend: Option<String>,
    /// The interactsh server in use.
    pub server: Option<String>,
    /// The self-hosted listener's bound address.
    pub listening: Option<String>,
    /// A freshly registered probe, when asked for.
    pub sample: Option<Probe>,
    /// Why the backend could not start or register a sample.
    pub error: Option<String>,
}

fn settings_of(config: OastConfig, token_set: bool) -> OastSettings {
    OastSettings {
        note: config.uses_public_server().then_some(PUBLIC_SERVER_NOTE),
        config,
        token_set,
    }
}

impl Engine {
    fn load_oast(&self) -> Result<(OastConfig, Option<String>), Error> {
        Ok(match self.store().oast_config()? {
            None => (OastConfig::default(), None),
            Some(s) => (
                serde_json::from_value(s.config)
                    .map_err(|e| Error::internal(format!("stored OAST settings: {e}")))?,
                s.token,
            ),
        })
    }

    /// The project's OAST settings (never the token).
    pub fn oast_settings(&self) -> Result<OastSettings, Error> {
        let (config, token) = self.load_oast()?;
        Ok(settings_of(config, token.is_some()))
    }

    /// Set the project's OAST provider (person-only). Audited as
    /// `oast.configure` without the token. A running session is stopped;
    /// the next use starts one with the new settings.
    pub fn configure_oast(
        &self,
        actor: &Origin,
        config: OastConfig,
        token: Option<String>,
    ) -> Result<OastSettings, Error> {
        crate::agent::human_only(actor, "configure OAST")?;
        config.validate()?;
        let token = token.filter(|t| !t.is_empty());
        if let Some(t) = &token {
            if config.provider != OastProvider::Interactsh {
                return Err(Error::invalid("a token is an interactsh setting"));
            }
            if t.len() > MAX_TOKEN || t.chars().any(char::is_control) {
                return Err(Error::invalid(format!(
                    "the token must be at most {MAX_TOKEN} bytes, without control characters"
                )));
            }
        }
        let json = serde_json::to_value(&config).map_err(|e| Error::internal(e.to_string()))?;
        let mut args = json.clone();
        args["token_set"] = serde_json::Value::Bool(token.is_some());
        let token_set = token.is_some();
        self.store().set_oast_config(
            actor,
            &StoredOast {
                config: json,
                token,
            },
            &args,
        )?;
        tracing::info!(provider = %config.provider, %actor, "OAST configured");
        self.stop_oast();
        Ok(settings_of(config, token_set))
    }

    /// The project's OAST backend, started on first use; `None` when OAST
    /// is off. This is what out-of-band rules call: `None` means skip.
    pub async fn oast(self: &Arc<Self>) -> Result<Option<Arc<dyn Oast>>, Error> {
        let _gate = self.oast_start.lock().await;
        if let Some(s) = self.oast_slot().as_ref() {
            return Ok(Some(s.backend.clone()));
        }
        let generation = self.oast_generation.load(Ordering::Acquire);
        let (config, token) = self.load_oast()?;
        let session = match config.provider {
            OastProvider::Off => return Ok(None),
            OastProvider::Interactsh => {
                let client =
                    InteractshClient::connect(&config.interactsh_servers()?, token).await?;
                OastSession {
                    server: Some(client.server().to_string()),
                    listening: None,
                    backend: Arc::new(client),
                    probes: HashMap::new(),
                    probe_order: VecDeque::new(),
                }
            }
            OastProvider::SelfHosted => {
                // Validated when stored; checked again in case it was edited.
                config.validate()?;
                let public_url = oxytalon_oast::validate_public_url(
                    config.public_url.as_deref().unwrap_or_default(),
                )?;
                let listen = config
                    .listen_addr()?
                    .ok_or_else(|| Error::invalid("self-hosted OAST needs a listen address"))?;
                let listener = SelfHostedListener::bind(ListenerConfig {
                    public_url,
                    listen,
                    wildcard: config.wildcard,
                })
                .await?;
                OastSession {
                    server: None,
                    listening: Some(listener.local_addr()),
                    backend: Arc::new(listener),
                    probes: HashMap::new(),
                    probe_order: VecDeque::new(),
                }
            }
        };
        let backend = session.backend.clone();
        {
            let mut slot = self.oast_slot();
            if self.oast_generation.load(Ordering::Acquire) == generation {
                *slot = Some(session);
                return Ok(Some(backend));
            }
        }
        // Reconfigured or stopped while starting: this backend is stale.
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, backend.close()).await;
        Err(Error::new(
            ErrorCode::Conflict,
            "OAST was reconfigured or stopped while starting; try again",
        ))
    }

    fn oast_slot(&self) -> std::sync::MutexGuard<'_, Option<OastSession>> {
        self.oast.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn oast_or_off(backend: Option<Arc<dyn Oast>>) -> Result<Arc<dyn Oast>, Error> {
        backend.ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                "OAST is off for this project; configure it with `oxytalon oast configure --provider interactsh` or `--provider self-hosted`",
            )
        })
    }

    /// Settings and session state; with `sample`, start the backend if
    /// needed and register a probe to show a callback URL. A backend that
    /// cannot start is reported in `error`, not as a failure.
    pub async fn oast_status(self: &Arc<Self>, sample: bool) -> Result<OastStatus, Error> {
        let settings = self.oast_settings()?;
        let mut error = None;
        let mut probe = None;
        if sample && settings.config.provider != OastProvider::Off {
            match self.oast().await {
                Ok(Some(b)) => match b.register().await {
                    Ok(p) => probe = Some(p),
                    Err(e) => error = Some(e.message),
                },
                Ok(None) => {}
                Err(e) => error = Some(e.message),
            }
        }
        let slot = self.oast_slot();
        Ok(OastStatus {
            settings,
            running: slot.is_some(),
            backend: slot.as_ref().map(|s| s.backend.provider().to_string()),
            server: slot.as_ref().and_then(|s| s.server.clone()),
            listening: slot
                .as_ref()
                .and_then(|s| s.listening.map(|a| a.to_string())),
            sample: probe,
            error,
        })
    }

    /// Mint a probe through the API and remember it for [`Self::oast_poll`].
    pub async fn oast_register(self: &Arc<Self>) -> Result<Probe, Error> {
        let backend = Self::oast_or_off(self.oast().await?)?;
        let probe = backend.register().await?;
        if let Some(s) = self.oast_slot().as_mut()
            && Arc::ptr_eq(&s.backend, &backend)
        {
            while s.probe_order.len() >= MAX_API_PROBES {
                if let Some(old) = s.probe_order.pop_front() {
                    s.probes.remove(&old);
                }
            }
            s.probe_order.push_back(probe.id.clone());
            s.probes.insert(probe.id.clone(), probe.clone());
        }
        Ok(probe)
    }

    /// The interactions seen since the last poll for a probe minted with
    /// [`Self::oast_register`] in the current session.
    pub async fn oast_poll(&self, id: &str) -> Result<Vec<Interaction>, Error> {
        let (backend, probe) = {
            let slot = self.oast_slot();
            let found = slot
                .as_ref()
                .and_then(|s| s.probes.get(id).map(|p| (s.backend.clone(), p.clone())));
            found.ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!(
                        "no OAST probe {id:?} in the current session (probes end when OAST is reconfigured or the daemon restarts)"
                    ),
                )
            })?
        };
        backend.poll(&probe).await
    }

    /// Stop the session, if any, without waiting: deregistration from an
    /// interactsh server finishes in the background. Returns whether one ran.
    pub fn stop_oast(&self) -> bool {
        self.oast_generation.fetch_add(1, Ordering::AcqRel);
        let Some(session) = self.oast_slot().take() else {
            return false;
        };
        tracing::info!(
            backend = session.backend.provider(),
            "OAST session stopping"
        );
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = tokio::time::timeout(CLOSE_TIMEOUT, session.backend.close()).await;
            });
        }
        true
    }

    /// Stop the session and wait (at most [`CLOSE_TIMEOUT`]) for it to
    /// close, so a stopping daemon deregisters before it exits.
    pub async fn close_oast(&self) {
        self.oast_generation.fetch_add(1, Ordering::AcqRel);
        let Some(session) = self.oast_slot().take() else {
            return;
        };
        tracing::info!(
            backend = session.backend.provider(),
            "OAST session stopping"
        );
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, session.backend.close()).await;
    }
}
