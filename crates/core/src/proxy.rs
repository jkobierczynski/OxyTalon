//! The engine's proxy listener: start, stop, status, and the project CA.
//!
//! The proxy only listens on loopback unless the caller explicitly allows
//! remote clients, so a daemon on a shared host never becomes an open proxy
//! by accident. Captured flows go to [`Engine::record_flow`].

use std::net::SocketAddr;
use std::sync::{Arc, Weak};

use oxytalon_model::{Error, ErrorCode, NewFlow, Origin};
use oxytalon_proxy::{CertificateAuthority, FlowSink, Proxy, ProxyConfig};
use tokio::sync::oneshot;

use crate::{Engine, EventKind};

/// Default listen address for `proxy start`.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8080";

pub(crate) struct Running {
    pub(crate) listen: SocketAddr,
    stop: oneshot::Sender<()>,
}

/// Hands captured flows to the engine without keeping it alive.
struct Sink(Weak<Engine>);

impl FlowSink for Sink {
    /// Storing is synchronous SQLite and file I/O, so it runs on the blocking
    /// pool, never on the proxy's async workers.
    fn record(&self, flow: NewFlow) {
        let Some(engine) = self.0.upgrade() else {
            return;
        };
        tokio::task::spawn_blocking(move || {
            if let Err(e) = engine.record_flow(flow) {
                tracing::warn!(error = %e, "could not record flow");
            }
        });
    }
}

impl Engine {
    /// The project CA, created on first use.
    pub fn ca(&self) -> Result<Arc<CertificateAuthority>, Error> {
        let mut ca = self.ca.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(ca) = ca.as_ref() {
            return Ok(ca.clone());
        }
        let created = Arc::new(CertificateAuthority::load_or_create(&self.project)?);
        *ca = Some(created.clone());
        Ok(created)
    }

    /// The CA certificate (PEM) to install in a browser or client.
    pub fn ca_cert_pem(&self) -> Result<String, Error> {
        Ok(self.ca()?.cert_pem().to_string())
    }

    /// The proxy's listen address, if it is running.
    pub fn proxy_listen(&self) -> Option<SocketAddr> {
        self.proxy
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|r| r.listen)
    }

    /// Start the proxy listener. Must be called inside a Tokio runtime.
    pub async fn start_proxy(
        self: &Arc<Self>,
        actor: &Origin,
        listen: SocketAddr,
        allow_remote: bool,
    ) -> Result<SocketAddr, Error> {
        crate::agent::human_only(actor, "start the proxy")?;
        if !listen.ip().is_loopback() && !allow_remote {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                format!(
                    "{listen} is not a loopback address; allow remote clients explicitly to listen on it"
                ),
            ));
        }
        if let Some(addr) = self.proxy_listen() {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("the proxy is already listening on {addr}"),
            ));
        }
        let proxy = Proxy::with_pipeline(
            self.ca()?,
            self.connector.clone(),
            Arc::new(Sink(Arc::downgrade(self))),
            ProxyConfig::default(),
            self.stages(),
        )?;
        let listener = oxytalon_proxy::bind(listen).await?;
        let addr = listener
            .local_addr()
            .map_err(|e| Error::internal(e.to_string()))?;
        let (stop, stopped) = oneshot::channel::<()>();
        {
            let mut slot = self.proxy.lock().unwrap_or_else(|p| p.into_inner());
            if slot.is_some() {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    "the proxy was started concurrently",
                ));
            }
            *slot = Some(Running { listen: addr, stop });
        }
        tokio::spawn(async move {
            proxy
                .serve(listener, async {
                    let _ = stopped.await;
                })
                .await;
        });
        self.store().append_audit(
            actor,
            "proxy.start",
            &serde_json::json!({ "listen": addr.to_string(), "allow_remote": allow_remote }),
            "ok",
        )?;
        tracing::info!(%addr, "proxy listening");
        self.publish(
            actor,
            EventKind::ProxyStarted {
                listen: addr.to_string(),
            },
        );
        Ok(addr)
    }

    /// Stop the proxy listener and close its connections. Returns whether it was running.
    pub fn stop_proxy(&self, actor: &Origin) -> Result<bool, Error> {
        crate::agent::human_only(actor, "stop the proxy")?;
        let running = self.proxy.lock().unwrap_or_else(|p| p.into_inner()).take();
        let Some(running) = running else {
            return Ok(false);
        };
        let _ = running.stop.send(());
        self.store().append_audit(
            actor,
            "proxy.stop",
            &serde_json::json!({ "listen": running.listen.to_string() }),
            "ok",
        )?;
        self.publish(actor, EventKind::ProxyStopped);
        Ok(true)
    }
}
