//! A daemon whose project waits for its key.
//!
//! An encrypted project under a passphrase cannot be read before a person
//! gives it ([`oxytalon_core::Locked`]). The daemon runs all the same, so
//! that there is something to give it to, and answers four calls: `Status`,
//! `LockStatus`, `OpenSecretKey` and `Shutdown`. Everything else is refused
//! with what helps. Once the key is there the same connections go on with the whole
//! API. The entrances of other accounts open only then, since the list of
//! them is in the project.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use oxytalon_core::keys::KeyState;
use oxytalon_core::{Engine, Locked, Opening, lock};
use oxytalon_model::Error;
use tokio::sync::Notify;
use tonic::body::Body;
use tonic::server::NamedService;
use tonic::{Request, Response, Status};
use tonic_prost::ProstCodec;

use crate::pb::oxy_talon_server::OxyTalonServer;
use crate::versions::{Versioned, call_of};
use crate::{Service, admission, doors, from_json, json_reply, pb, people, to_status};

type Reply = http::Response<Body>;
type Answer = Pin<Box<dyn Future<Output = Result<Reply, Infallible>> + Send>>;

struct Open {
    engine: Arc<Engine>,
    api: Box<dyn Fn(http::Request<Body>) -> Answer + Send + Sync>,
}

struct Inner {
    open: OnceLock<Open>,
    /// Gone once the project is open. Whoever holds it is trying a key.
    locked: tokio::sync::Mutex<Option<Arc<Locked>>>,
    /// The same, to read its status while somebody tries one.
    seen: std::sync::Mutex<Option<Arc<Locked>>>,
    since_ms: i64,
    shutdown: Arc<Notify>,
    agents: std::sync::Mutex<Option<doors::ServeAgent>>,
    entrances: std::sync::Mutex<tokio::task::JoinSet<()>>,
}

/// The API of a project, whether or not it is open yet.
#[derive(Clone)]
pub(crate) struct Waiting(Arc<Inner>);

impl Waiting {
    pub async fn new(what: Opening, agents: Option<doors::ServeAgent>) -> Result<Self, Error> {
        let (engine, locked) = match what {
            Opening::Open(e) => (Some(e), None),
            Opening::Locked(l) => (None, Some(Arc::new(l))),
        };
        let this = Self(Arc::new(Inner {
            open: OnceLock::new(),
            locked: tokio::sync::Mutex::new(locked.clone()),
            seen: std::sync::Mutex::new(locked),
            since_ms: oxytalon_store::now_ms(),
            shutdown: Arc::default(),
            agents: std::sync::Mutex::new(agents),
            entrances: Default::default(),
        }));
        if let Some(engine) = engine {
            this.start(engine).await?;
        }
        Ok(this)
    }

    pub fn shutdown(&self) -> Arc<Notify> {
        self.0.shutdown.clone()
    }

    pub fn engine(&self) -> Option<Arc<Engine>> {
        self.0.open.get().map(|o| o.engine.clone())
    }

    /// Close the entrances of other accounts.
    pub async fn close_entrances(&self) {
        let mut all = std::mem::take(&mut *held(&self.0.entrances));
        all.shutdown().await;
    }

    /// From here on `engine` answers.
    async fn start(&self, engine: Arc<Engine>) -> Result<(), Error> {
        let project = engine.status()?.project;
        // Saved proxy listeners marked to start with the daemon.
        engine.start_saved_listeners().await;
        let service = Service {
            engine: engine.clone(),
            shutdown: self.0.shutdown.clone(),
            doors: Arc::default(),
            caller: None,
        };
        if let Some(agents) = held(&self.0.agents).take() {
            let doors = service.doors.clone();
            let people = people::People {
                engine: Arc::downgrade(&engine),
                shutdown: self.0.shutdown.clone(),
                doors: Arc::downgrade(&doors),
            };
            held(&self.0.entrances).spawn(doors.run(engine.clone(), project, agents, people));
        }
        engine.store_log();
        let api = api(&engine, service);
        let _ = self.0.open.set(Open { engine, api });
        Ok(())
    }

    fn locked(&self) -> Option<Arc<Locked>> {
        held(&self.0.seen).clone()
    }

    /// The key was accepted and the project is starting, or just did. A
    /// client that sees it goes on at once, so its calls wait for the whole
    /// API.
    fn is_starting(&self) -> bool {
        self.locked()
            .is_none_or(|l| l.status().state != KeyState::Locked)
    }

    fn status(&self, req: &Request<pb::StatusRequest>) -> Result<pb::StatusReply, Status> {
        let locked = self.locked().ok_or_else(just_opened)?;
        Ok(pb::StatusReply {
            version: oxytalon_core::VERSION.into(),
            project: locked.project().display().to_string(),
            pid: std::process::id(),
            started_ms: self.0.since_ms,
            keys: Some(crate::key_status_to_pb(locked.status())),
            caller: crate::owner_of(req.metadata()).to_string(),
            ..Default::default()
        })
    }

    /// The owner's lock (`oxytalon lock`) is not asked for here: whoever can
    /// open the project knows its passphrase, which says more.
    fn lock_status(&self) -> pb::LockState {
        let file = lock::file();
        pb::LockState {
            on: lock::is_on(file.as_deref()),
            file: file.map(|f| f.display().to_string()).unwrap_or_default(),
            ..Default::default()
        }
    }

    async fn unlock(
        &self,
        req: Request<pb::SecretsJsonRequest>,
    ) -> Result<pb::OrganizerJsonReply, Status> {
        let actor = crate::owner_of(req.metadata());
        let r: oxytalon_core::keys::OpenKeyReq = from_json(&req.into_inner().json, "unlock")?;
        // One at a time, each as slow as the stretching of a passphrase.
        let mut turn = self.0.locked.lock().await;
        let locked = turn.clone().ok_or_else(just_opened)?;
        let opened =
            tokio::task::spawn_blocking(move || locked.open(&actor, r.passphrase.as_deref()))
                .await
                .map_err(|e| Status::internal(e.to_string()))?
                .map_err(to_status)?;
        let status = opened.key_status();
        self.start(opened).await.map_err(to_status)?;
        *turn = None;
        *held(&self.0.seen) = None;
        tracing::info!("the project is unlocked");
        Ok(json_reply(&status).into_inner())
    }

    fn stop(&self, req: &Request<pb::ShutdownRequest>) -> Result<pb::ShutdownReply, Status> {
        let actor = crate::owner_of(req.metadata());
        oxytalon_core::agent::human_only(&actor, "stop the daemon").map_err(to_status)?;
        self.0.shutdown.notify_one();
        Ok(pb::ShutdownReply {})
    }
}

fn held<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// For a call that came while another one opened the project.
fn just_opened() -> Status {
    to_status(Error::new(
        oxytalon_model::ErrorCode::Conflict,
        "the project was opened just now; try again",
    ))
}

/// Everything a request passes on its way to `service`.
fn api(
    engine: &Arc<Engine>,
    service: Service,
) -> Box<dyn Fn(http::Request<Body>) -> Answer + Send + Sync> {
    let all = tonic::service::interceptor::InterceptedService::new(
        Versioned {
            engine: engine.clone(),
            inner: OxyTalonServer::new(service),
        },
        admission(engine.clone()),
    );
    // None of them has to be waited for: they are always ready.
    Box::new(move |req| {
        let mut all = all.clone();
        Box::pin(async move { Ok(tower::Service::call(&mut all, req).await?.map(Body::new)) })
    })
}

impl NamedService for Waiting {
    const NAME: &'static str = OxyTalonServer::<Service>::NAME;
}

impl tower::Service<http::Request<Body>> for Waiting {
    type Response = Reply;
    type Error = Infallible;
    type Future = Answer;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<Body>) -> Answer {
        if let Some(open) = self.0.open.get() {
            return (open.api)(req);
        }
        let call = call_of(req.uri().path());
        if call != "Shutdown" && self.is_starting() {
            let this = self.clone();
            return Box::pin(async move {
                // Held by the call that gave the key, until the API is there.
                drop(this.0.locked.lock().await);
                match this.0.open.get() {
                    Some(open) => (open.api)(req).await,
                    // It did not start.
                    None => this.before(req).await,
                }
            });
        }
        self.before(req)
    }
}

impl Waiting {
    /// The answer while the project has not been opened.
    fn before(&self, req: http::Request<Body>) -> Answer {
        let this = self.clone();
        match call_of(req.uri().path()) {
            "Status" => answer(req, move |r| {
                let this = this.clone();
                async move { this.status(&r) }
            }),
            "LockStatus" => answer(req, move |_: Request<pb::LockStatusRequest>| {
                let this = this.clone();
                async move { Ok(this.lock_status()) }
            }),
            "OpenSecretKey" => answer(req, move |r| {
                let this = this.clone();
                async move { this.unlock(r).await }
            }),
            "Shutdown" => answer(req, move |r| {
                let this = this.clone();
                async move { this.stop(&r) }
            }),
            _ => {
                let refused = this
                    .locked()
                    .map_or_else(just_opened, |l| to_status(l.refusal()));
                Box::pin(async move { Ok(refused.into_http()) })
            }
        }
    }
}

/// Answer one unary call with `f`.
fn answer<Q, A, F, R>(req: http::Request<Body>, f: F) -> Answer
where
    Q: prost::Message + Default + Send + 'static,
    A: prost::Message + Default + Send + 'static,
    F: Fn(Request<Q>) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Result<A, Status>> + Send + 'static,
{
    struct Unary<F>(F);
    impl<Q, A, F, R> tonic::server::UnaryService<Q> for Unary<F>
    where
        F: Fn(Request<Q>) -> R,
        R: Future<Output = Result<A, Status>> + Send + 'static,
        A: 'static,
    {
        type Response = A;
        type Future = Pin<Box<dyn Future<Output = Result<Response<A>, Status>> + Send>>;
        fn call(&mut self, req: Request<Q>) -> Self::Future {
            let reply = (self.0)(req);
            Box::pin(async move { reply.await.map(Response::new) })
        }
    }
    Box::pin(async move {
        let mut grpc = tonic::server::Grpc::new(ProstCodec::<A, Q>::default());
        Ok(grpc.unary(Unary(f), req).await)
    })
}

#[cfg(test)]
mod tests {
    use oxytalon_core::SystemScopeSource;
    use oxytalon_core::encrypt::{EncryptReq, encrypt_project};
    use oxytalon_core::keys::{KeyPlace, PASSPHRASE};
    use oxytalon_core::lock::Owner;
    use oxytalon_model::{ErrorCode, Origin, SystemScope};
    use oxytalon_net::Resolver;

    use super::*;
    use crate::{ACTOR_KEY, from_status};

    const PASS: &str = "correct horse battery";

    fn by<T>(who: Option<&str>, m: T) -> Request<T> {
        let mut r = Request::new(m);
        if let Some(w) = who {
            r.metadata_mut().insert(ACTOR_KEY, w.parse().unwrap());
        }
        r
    }

    fn give(passphrase: &str) -> pb::SecretsJsonRequest {
        pb::SecretsJsonRequest {
            json: serde_json::json!({ "passphrase": passphrase }).to_string(),
        }
    }

    fn code<T>(r: Result<Response<T>, Status>) -> Option<ErrorCode> {
        r.err().map(|s| from_status(&s).code)
    }

    /// A project under [`PASS`], waiting for it.
    async fn waiting(dir: &std::path::Path) -> Waiting {
        let file = || KeyPlace::File(dir.join("secret.key"));
        let project = oxytalon_core::create_project(&dir.join("p")).unwrap();
        let owner = Owner::show(&Origin::User("me".into()), None, None).unwrap();
        let req = EncryptReq {
            holder: Some(PASSPHRASE.into()),
            passphrase: Some(PASS.into()),
            ..Default::default()
        };
        encrypt_project(&project, &owner, &req, file(), &|_, _| {}).unwrap();
        let system = SystemScopeSource::Fixed(SystemScope::Absent);
        let what = Engine::start_with(&project, system, Resolver::System, "test", file()).unwrap();
        assert!(matches!(what, Opening::Locked(_)));
        Waiting::new(what, None).await.unwrap()
    }

    #[tokio::test]
    async fn nothing_but_unlocking_is_answered_before_the_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let w = waiting(dir.path()).await;
        let mut c = pb::oxy_talon_client::OxyTalonClient::new(w.clone());

        let s = c.status(pb::StatusRequest {}).await.unwrap().into_inner();
        let keys = s.keys.unwrap();
        assert!(keys.encrypted && keys.needs_passphrase, "{keys:?}");
        assert!(s.engagement.is_none() && s.scope.is_none());
        c.lock_status(pb::LockStatusRequest::default())
            .await
            .unwrap();

        let refused = c.list_notes(pb::NotesJsonRequest::default()).await;
        let e = from_status(&refused.unwrap_err());
        assert!(e.message.contains("secrets unlock"), "{e}");
        assert!(
            c.query_flows(pb::QueryFlowsRequest::default())
                .await
                .is_err()
        );
        assert!(
            c.list_secrets(pb::SecretsJsonRequest::default())
                .await
                .is_err()
        );

        // Not for an agent, with the right passphrase either.
        let eve = Some("agent:eve");
        let r = c.open_secret_key(by(eve, give(PASS))).await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        let r = c.shutdown(by(eve, pb::ShutdownRequest {})).await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        let r = c.open_secret_key(give("another staple entirely")).await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        assert!(
            c.open_secret_key(pb::SecretsJsonRequest::default())
                .await
                .is_err()
        );
        assert!(w.engine().is_none());
        assert!(c.list_notes(pb::NotesJsonRequest::default()).await.is_err());

        // Two people at once: one opens it and nobody breaks it.
        let mut other = c.clone();
        let (a, b) = tokio::join!(
            c.open_secret_key(give(PASS)),
            other.open_secret_key(give(PASS))
        );
        assert!(a.is_ok() || b.is_ok());
        // The client that waited goes on.
        let all = || pb::NotesJsonRequest { json: "{}".into() };
        c.list_notes(all()).await.unwrap();
        let s = c.status(pb::StatusRequest {}).await.unwrap().into_inner();
        assert!(!s.keys.unwrap().needs_passphrase);
        // And what holds for agents holds from the first call on.
        let r = c.open_secret_key(by(eve, give(PASS))).await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        let engine = w.engine().unwrap();
        let audit = engine.audit(20).unwrap();
        assert!(audit.iter().any(|a| a.action == "project.unlock"));
    }

    #[tokio::test]
    async fn a_client_that_sees_the_key_accepted_can_go_on_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let w = waiting(dir.path()).await;
        let mut c = pb::oxy_talon_client::OxyTalonClient::new(w);
        let mut other = c.clone();
        let opens = tokio::spawn(async move { other.open_secret_key(give(PASS)).await });
        loop {
            let s = c.status(pb::StatusRequest {}).await.unwrap().into_inner();
            if s.keys.unwrap().state != "locked" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        let all = pb::NotesJsonRequest { json: "{}".into() };
        c.list_notes(all).await.unwrap();
        opens.await.unwrap().unwrap();
    }
}
