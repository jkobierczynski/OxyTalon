//! The engine's proxy listener: start, stop, status, and the project CA.
//!
//! The proxy only listens on loopback unless the caller explicitly allows
//! remote clients, so a daemon on a shared host never becomes an open proxy
//! by accident. Captured flows go to [`Engine::record_flow`].

use std::net::SocketAddr;
use std::sync::{Arc, Weak};

use oxytalon_model::Role;
use oxytalon_model::{Error, ErrorCode, NewFlow, Origin};
pub use oxytalon_proxy::CaInfo;
use oxytalon_proxy::{CaHandle, CertificateAuthority, FlowSink, Proxy, ProxyConfig};
use oxytalon_store::FlowSource;
use tokio::sync::oneshot;

use crate::request_source::source_key;
use crate::{Engine, EventKind};

/// The most PEM text a CA import takes, certificate and key each.
const MAX_CA_PEM: usize = 64 * 1024;

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// Default listen address for `proxy start`.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8080";

/// A managed browser that a client launched on its own machine. The daemon
/// only records it; the fields are as the client reports them.
#[derive(Debug, Clone)]
pub struct BrowserLaunch {
    pub browser: String,
    pub proxy: String,
    pub profile_dir: String,
    pub url: String,
    pub pid: u32,
    /// The client is linked to the browser over a DevTools pipe.
    pub linked: bool,
    /// What isolates it on the client's machine; empty when nothing does.
    pub isolation: String,
}

/// Longest field kept in the audit entry.
const LAUNCH_FIELD_MAX: usize = 1024;

/// A running listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listening {
    /// The saved listener's name; `None` for one `start_proxy` started.
    pub name: Option<String>,
    /// Whose it is: what comes through it is recorded under this name.
    /// `None` for the listeners the project shares.
    pub person: Option<String>,
    pub listen: SocketAddr,
}

/// Whose proxy listeners, or whose Intercept, a call is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whose<'a> {
    /// The caller's own; for the daemon's owner the shared ones.
    Caller,
    Shared,
    Person(&'a str),
}

/// Whose listeners and Intercept are `actor`'s: somebody on the project's
/// list has their own, and so have the agents that work for them; the
/// daemon's owner and the project's own agents have the shared ones.
pub fn own_person(actor: &Origin) -> Option<&str> {
    actor.person()
}

pub(crate) struct Running {
    at: Listening,
    stop: oneshot::Sender<()>,
}

/// Hands captured flows to the engine without keeping it alive.
struct Sink {
    engine: Weak<Engine>,
    /// Whose listener they come through.
    person: Option<String>,
}

impl Sink {
    fn source(&self) -> Option<FlowSource> {
        let person = self.person.as_deref()?;
        Some(FlowSource::new("").person(Some(person)))
    }
}

impl FlowSink for Sink {
    /// Storing is synchronous SQLite and file I/O, so it runs on the blocking
    /// pool, never on the proxy's async workers.
    fn record(&self, flow: NewFlow, label: Option<String>) {
        let Some(engine) = self.engine.upgrade() else {
            return;
        };
        let mut flow = flow;
        if !engine.keep_proxy_flow(&mut flow, self.person.as_deref()) {
            return;
        }
        let key = source_key(&flow, label);
        let source = self.source();
        tokio::task::spawn_blocking(
            move || match engine.record_flow_from(flow, source.as_ref()) {
                Ok(id) => engine.flow_arrived(id, key),
                Err(e) => tracing::warn!(error = %e, "could not record flow"),
            },
        );
    }

    /// The handshake is recorded and the messages stored off the relay's path.
    /// Not recorded under history logging: relayed without capture.
    fn record_websocket(
        &self,
        flow: NewFlow,
        label: Option<String>,
    ) -> Option<Box<dyn oxytalon_proxy::WsSink>> {
        let mut flow = flow;
        if !self
            .engine
            .upgrade()?
            .keep_proxy_flow(&mut flow, self.person.as_deref())
        {
            return None;
        }
        let key = source_key(&flow, label);
        Some(crate::ws::capture(
            self.engine.clone(),
            flow,
            self.source(),
            key,
        ))
    }
}

impl Engine {
    /// The project CA, created on first use.
    pub fn ca(&self) -> Result<Arc<CertificateAuthority>, Error> {
        Ok(self.ca_handle()?.get())
    }

    /// The handle the proxy reads the CA from, so an import or a
    /// regeneration reaches a running proxy at its next handshake.
    pub fn ca_handle(&self) -> Result<Arc<CaHandle>, Error> {
        let mut ca = self.ca.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(ca) = ca.as_ref() {
            return Ok(ca.clone());
        }
        let created = Arc::new(CaHandle::new(Arc::new(crate::ca::load(&mut self.store())?)));
        *ca = Some(created.clone());
        Ok(created)
    }

    /// The CA certificate (PEM) to install in a browser or client.
    pub fn ca_cert_pem(&self) -> Result<String, Error> {
        Ok(self.ca()?.cert_pem().to_string())
    }

    /// What the project CA is (subject, hash, validity, origin). A read.
    pub fn ca_info(&self) -> Result<CaInfo, Error> {
        Ok(self.ca()?.info())
    }

    /// The CA certificate and its private key (PKCS#8 PEM), to reuse the CA
    /// elsewhere. Person-only; audited `ca.export_key` with the
    /// certificate's SHA-256, never the key.
    pub fn export_ca_key(
        &self,
        actor: &Origin,
        confirmed: bool,
    ) -> Result<(String, String), Error> {
        crate::agent::human_only(actor, "export the CA private key")?;
        if !confirmed {
            return Err(Error::invalid(
                "who has the CA's private key can read and change the traffic of every browser \
                 that trusts it: confirm the export",
            ));
        }
        let ca = self.ca()?;
        self.store().append_audit(
            actor,
            "ca.export_key",
            &serde_json::json!({ "sha256": hex(&ca.cert_sha256()) }),
            "ok",
        )?;
        Ok((ca.cert_pem().to_string(), ca.key_pem()))
    }

    /// Use an existing CA certificate and PKCS#8 key (PEM) as the project
    /// CA. The leaf key is replaced too, so managed browsers must be
    /// relaunched. Person-only; audited `ca.import` with the old and new
    /// certificates' SHA-256.
    pub fn import_ca(
        &self,
        actor: &Origin,
        cert_pem: &str,
        key_pem: &str,
    ) -> Result<CaInfo, Error> {
        crate::agent::human_only(actor, "import a CA")?;
        if cert_pem.len() > MAX_CA_PEM || key_pem.len() > MAX_CA_PEM {
            return Err(Error::invalid(format!(
                "CA import: at most {MAX_CA_PEM} bytes of PEM each"
            )));
        }
        self.swap_ca(
            actor,
            "ca.import",
            CertificateAuthority::from_outside(cert_pem, key_pem)?,
        )
    }

    /// Throw away the project CA and leaf key and make new ones. Clients
    /// must trust the new CA; managed browsers must be relaunched.
    /// Person-only; audited `ca.regenerate`.
    pub fn regenerate_ca(&self, actor: &Origin) -> Result<CaInfo, Error> {
        crate::agent::human_only(actor, "regenerate the CA")?;
        self.swap_ca(actor, "ca.regenerate", CertificateAuthority::create()?)
    }

    fn swap_ca(
        &self,
        actor: &Origin,
        action: &str,
        ca: CertificateAuthority,
    ) -> Result<CaInfo, Error> {
        // One that cannot be read can be replaced.
        let _ = self.ca_handle();
        // One change at a time: the slot's lock is held until it is stored.
        let mut slot = self.ca.lock().unwrap_or_else(|p| p.into_inner());
        let info = ca.info();
        let args = serde_json::json!({
            "old_sha256": slot.as_ref().map(|h| hex(&h.get().cert_sha256())),
            "sha256": hex(&info.sha256),
            "subject": info.subject,
            "leaf_spki_sha256": hex(&info.leaf_spki_sha256),
        });
        {
            let mut store = self.store();
            crate::ca::save(&mut store, actor, &ca, action, &args)?;
            // One an older version left is out of use now.
            oxytalon_proxy::ca::remove_files(&self.project)?;
        }
        let ca = Arc::new(ca);
        match slot.as_ref() {
            Some(handle) => handle.set(ca),
            None => *slot = Some(Arc::new(CaHandle::new(ca))),
        }
        drop(slot);
        self.publish(actor, EventKind::CaChanged);
        Ok(info)
    }

    /// The proxy's listen address, if it is running: the first shared
    /// listener started (several can run, see [`crate::listeners`]).
    pub fn proxy_listen(&self) -> Option<SocketAddr> {
        self.first_listening(None)
    }

    /// The address `actor` is to use as their proxy: that of a listener of
    /// their own, for the daemon's owner a shared one.
    pub fn proxy_listen_of(&self, actor: &Origin) -> Option<SocketAddr> {
        self.first_listening(own_person(actor))
    }

    fn first_listening(&self, person: Option<&str>) -> Option<SocketAddr> {
        self.proxy
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .find(|r| r.at.person.as_deref() == person)
            .map(|r| r.at.listen)
    }

    /// Every running listener, people's own included.
    pub fn proxy_listening(&self) -> Vec<Listening> {
        self.proxy
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|r| r.at.clone())
            .collect()
    }

    /// Start the proxy listener. Somebody on the project's list starts one
    /// of their own, whatever others have running, and what comes through it
    /// is recorded under their name. Must be called inside a Tokio runtime.
    pub async fn start_proxy(
        self: &Arc<Self>,
        actor: &Origin,
        listen: SocketAddr,
        allow_remote: bool,
    ) -> Result<SocketAddr, Error> {
        crate::agent::person_only(actor, Role::Tester, "start the proxy")?;
        if allow_remote || !listen.ip().is_loopback() {
            crate::agent::human_only(actor, "let other computers use the proxy")?;
        }
        if let Some(addr) = self.proxy_listen_of(actor) {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("the proxy is already listening on {addr}"),
            ));
        }
        self.listen_on(
            actor,
            None,
            listen,
            allow_remote,
            crate::listeners::ListenerOptions {
                person: own_person(actor).map(str::to_string),
                ..Default::default()
            },
        )
        .await
    }

    /// Bind and serve one listener, recorded under `name`.
    pub(crate) async fn listen_on(
        self: &Arc<Self>,
        actor: &Origin,
        name: Option<&str>,
        listen: SocketAddr,
        allow_remote: bool,
        opts: crate::listeners::ListenerOptions,
    ) -> Result<SocketAddr, Error> {
        if !listen.ip().is_loopback() && !allow_remote {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                format!(
                    "{listen} is not a loopback address; allow remote clients explicitly to listen on it"
                ),
            ));
        }
        let proxy = Proxy::with_ca_handle(
            self.ca_handle()?,
            self.connector.clone(),
            Arc::new(Sink {
                engine: Arc::downgrade(self),
                person: opts.person.clone(),
            }),
            ProxyConfig {
                http1_only: opts.http1_only,
                ca_page: opts.ca_page,
                ..ProxyConfig::default()
            },
            self.stages(opts.person.as_deref()),
        )?
        .with_capture_limit(self.capture_limit_handle())
        .with_open_links(Arc::new(crate::browser_open::Links(Arc::downgrade(self))));
        let listener = oxytalon_proxy::bind(listen).await?;
        let addr = listener
            .local_addr()
            .map_err(|e| Error::internal(e.to_string()))?;
        let (stop, stopped) = oneshot::channel::<()>();
        {
            let mut slot = self.proxy.lock().unwrap_or_else(|p| p.into_inner());
            // Under this lock, as an account that is taken off the list has
            // its listeners stopped under it afterwards.
            if let Some(p) = &opts.person {
                self.may_have_listener(p)?;
            }
            let taken = match name {
                None => slot.iter().any(|r| r.at.person == opts.person),
                Some(n) => slot.iter().any(|r| r.at.name.as_deref() == Some(n)),
            };
            if taken {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    "the listener was started concurrently",
                ));
            }
            slot.push(Running {
                at: Listening {
                    name: name.map(str::to_string),
                    person: opts.person.clone(),
                    listen: addr,
                },
                stop,
            });
        }
        tokio::spawn(async move {
            proxy
                .serve(listener, async {
                    let _ = stopped.await;
                })
                .await;
        });
        let mut args =
            serde_json::json!({ "listen": addr.to_string(), "allow_remote": allow_remote });
        if let Some(n) = name {
            args["name"] = n.into();
            args["http1_only"] = opts.http1_only.into();
            args["ca_page"] = opts.ca_page.into();
        }
        if let Some(p) = &opts.person {
            args["person"] = p.as_str().into();
        }
        self.store()
            .append_audit(actor, "proxy.start", &args, "ok")?;
        tracing::info!(%addr, name = name.unwrap_or(""), "proxy listening");
        self.publish(
            actor,
            EventKind::ProxyStarted {
                listen: addr.to_string(),
            },
        );
        Ok(addr)
    }

    /// Write a client's managed-browser launch to the audit log
    /// (`browser.launch`). The launch happens on the client's machine, so this
    /// is a record of what the client reports, not something the engine did.
    pub fn record_browser_launch(
        &self,
        actor: &Origin,
        launch: &BrowserLaunch,
    ) -> Result<(), Error> {
        self.require_module("browser")?;
        let field = |name: &str, v: &str| -> Result<String, Error> {
            if v.len() > LAUNCH_FIELD_MAX || v.chars().any(char::is_control) {
                return Err(Error::invalid(format!(
                    "{name}: at most {LAUNCH_FIELD_MAX} bytes, no control characters"
                )));
            }
            Ok(v.to_string())
        };
        if launch.browser.is_empty() || launch.proxy.is_empty() {
            return Err(Error::invalid("browser and proxy are required"));
        }
        let args = serde_json::json!({
            "browser": field("browser", &launch.browser)?,
            "proxy": field("proxy", &launch.proxy)?,
            "profile_dir": field("profile_dir", &launch.profile_dir)?,
            "url": field("url", &launch.url)?,
            "pid": launch.pid,
            "linked": launch.linked,
            "isolation": field("isolation", &launch.isolation)?,
        });
        self.store()
            .append_audit(actor, "browser.launch", &args, "ok")?;
        Ok(())
    }

    /// Stop the caller's proxy listeners (see [`Whose::Caller`]) and
    /// close their connections. Returns whether any was running.
    pub async fn stop_proxy(&self, actor: &Origin) -> Result<bool, Error> {
        self.stop_proxy_of(actor, Whose::Caller).await
    }

    /// Stop one person's proxy listeners, or the shared ones, and close
    /// their connections. Those of others are for a lead. Messages their
    /// Intercept holds are forwarded unchanged first when they have no
    /// listener left (and given
    /// up to [`crate::hooks::DRAIN_TIMEOUT`] to complete), so none is lost.
    pub async fn stop_proxy_of(&self, actor: &Origin, of: Whose<'_>) -> Result<bool, Error> {
        crate::agent::person_only(actor, Role::Tester, "stop the proxy")?;
        let own = own_person(actor);
        let person = match of {
            Whose::Caller => own,
            Whose::Shared => None,
            Whose::Person(p) => Some(p),
        };
        if person != own {
            crate::agent::human_only(actor, "stop a proxy listener of others")?;
        }
        let pick = |r: &Listening| r.person.as_deref() == person;
        self.forward_held_if_none_left(actor, pick).await;
        Ok(self.stop_listeners(actor, pick)? > 0)
    }

    /// For each person (and the shared listeners) of whom stopping the
    /// listeners `pick` chooses leaves none running, forward every message
    /// their Intercept holds unchanged and wait (at most
    /// [`crate::hooks::DRAIN_TIMEOUT`]) for those exchanges to complete,
    /// while their connections are still open. Intercept stays as it is.
    pub(crate) async fn forward_held_if_none_left(
        &self,
        actor: &Origin,
        pick: impl Fn(&Listening) -> bool,
    ) {
        let running = self.proxy_listening();
        let mut last: Vec<Option<String>> = Vec::new();
        for r in &running {
            let mut theirs = running.iter().filter(|o| o.person == r.person);
            if !last.contains(&r.person) && theirs.all(&pick) {
                last.push(r.person.clone());
            }
        }
        let mut released = 0;
        for p in &last {
            released += self.release_held(actor, p.as_deref(), "the proxy is stopping");
        }
        if released == 0 {
            return;
        }
        let deadline = tokio::time::Instant::now() + crate::hooks::DRAIN_TIMEOUT;
        while self.intercept().on_their_way(&last) > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// Stop the listeners `pick` chooses. Returns how many stopped.
    pub(crate) fn stop_listeners(
        &self,
        actor: &Origin,
        pick: impl Fn(&Listening) -> bool,
    ) -> Result<usize, Error> {
        let picked: Vec<Running> = {
            let mut slot = self.proxy.lock().unwrap_or_else(|p| p.into_inner());
            let (picked, kept) = std::mem::take(&mut *slot)
                .into_iter()
                .partition(|r| pick(&r.at));
            *slot = kept;
            picked
        };
        let n = picked.len();
        for r in picked {
            self.stopped(actor, r)?;
        }
        Ok(n)
    }

    fn stopped(&self, actor: &Origin, running: Running) -> Result<(), Error> {
        let _ = running.stop.send(());
        let mut args = serde_json::json!({ "listen": running.at.listen.to_string() });
        if let Some(n) = &running.at.name {
            args["name"] = n.as_str().into();
        }
        if let Some(p) = &running.at.person {
            args["person"] = p.as_str().into();
        }
        self.store()
            .append_audit(actor, "proxy.stop", &args, "ok")?;
        self.publish(actor, EventKind::ProxyStopped);
        Ok(())
    }
}
