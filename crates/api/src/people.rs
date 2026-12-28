//! The API for the people of a team, each at an entrance of their own.
//!
//! The operating system says whose entrance it is ([`crate::doors`]), so who
//! calls and with which role comes from the project's list and from nothing
//! that the caller sends. Every call is checked against the role first
//! ([`crate::roles`]).

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

use oxytalon_core::Engine;
use oxytalon_model::{Origin, Role};
use tokio::sync::Notify;
use tonic::Status;
use tonic::body::Body;
use tonic::server::NamedService;

use crate::pb::oxy_talon_server::OxyTalonServer;
use crate::transport::account::Stream;
use crate::{ACTOR_KEY, Service, doors, roles};

/// What serves the connections of people. It does not keep the engine.
#[derive(Clone)]
pub(crate) struct People {
    pub engine: Weak<Engine>,
    pub shutdown: Arc<Notify>,
    pub doors: Weak<doors::Doors>,
}

impl People {
    /// Serve one connection of `caller` until it ends. Dropping this ends the
    /// connection and the calls on it.
    pub async fn serve(&self, caller: Origin, mut stream: Box<dyn Stream>) {
        let (Some(engine), Some(doors)) = (self.engine.upgrade(), self.doors.upgrade()) else {
            return;
        };
        let Some(role) = caller.role() else { return };
        let service = Service {
            engine,
            shutdown: self.shutdown.clone(),
            doors,
            caller: Some(caller),
        };
        // The server's side lives in a task of its own, which ends when this
        // end of the pipe between them goes.
        let (mut near, far) = tokio::io::duplex(1 << 16);
        let one = tokio_stream::iter([Ok::<_, std::io::Error>(far)]);
        let served = tonic::transport::Server::builder()
            .add_service(ByRole {
                role,
                inner: OxyTalonServer::new(service),
            })
            .serve_with_incoming(one)
            .await;
        if let Err(e) = served {
            tracing::warn!(error = %e, "cannot serve a connection");
            return;
        }
        // An error is how a connection that was cut ends.
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut near).await;
    }
}

/// Lets a call through when the caller's role is enough for it.
#[derive(Clone)]
struct ByRole<S> {
    role: Role,
    inner: S,
}

/// Why `role` may not make the call at `path`.
fn refusal(role: Role, path: &str) -> Option<Status> {
    let call = path.rsplit('/').next().unwrap_or_default();
    let Some(needs) = roles::needed(call) else {
        return Some(Status::permission_denied(format!(
            "{call}: no role may make this call yet"
        )));
    };
    (role < needs).then(|| {
        Status::permission_denied(format!(
            "a {role} cannot do this ({call}): that needs the role {needs} in this project"
        ))
    })
}

impl<S: NamedService> NamedService for ByRole<S> {
    const NAME: &'static str = S::NAME;
}

impl<S> tower::Service<http::Request<Body>> for ByRole<S>
where
    S: tower::Service<http::Request<Body>, Response = http::Response<Body>, Error = Infallible>,
    S::Future: Send + 'static,
{
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        let no = if req.headers().contains_key(ACTOR_KEY) {
            // Recorded as the person's own, it would pass for their work.
            Some(Status::permission_denied(
                "agents cannot use a person's entrance yet; ask the lead for one of their own \
                 (`oxytalon accounts allow ACCOUNT`)",
            ))
        } else {
            refusal(self.role, req.uri().path())
        };
        match no {
            Some(status) => Box::pin(async { Ok(status.into_http()) }),
            None => Box::pin(self.inner.call(req)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_role_is_enough_or_it_is_not() {
        let at = |role, call: &str| refusal(role, &format!("/oxytalon.v1.OxyTalon/{call}"));
        assert!(at(Role::Viewer, "QueryFlows").is_none());
        assert!(at(Role::Viewer, "SendReplay").is_some());
        assert!(at(Role::Tester, "SendReplay").is_none());
        assert!(at(Role::Tester, "SetWorkingScope").is_some());
        assert!(at(Role::Lead, "SetWorkingScope").is_none());
        assert!(at(Role::Lead, "Shutdown").is_some());
        // What nobody decided on, and what is no call at all.
        for path in ["/oxytalon.v1.OxyTalon/NotYet", "/", "", "/QueryFlows/"] {
            assert!(refusal(Role::Owner, path).is_some(), "{path}");
        }
    }

    use crate::pb;
    use oxytalon_core::SystemScopeSource;
    use oxytalon_model::ErrorCode;
    use oxytalon_model::scope::SystemScope;

    struct Lab {
        _dir: tempfile::TempDir,
        engine: Arc<Engine>,
        doors: Arc<doors::Doors>,
    }

    /// A person's connection; aborting `task` is what the entrance does when
    /// the person is taken off the list.
    struct Conn {
        channel: tonic::transport::Channel,
        client: crate::Client,
        task: tokio::task::JoinHandle<()>,
    }

    impl Lab {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
            let engine = Engine::open(
                &project,
                SystemScopeSource::Fixed(SystemScope::Absent),
                oxytalon_net::Resolver::System,
                "test",
            )
            .unwrap();
            Lab {
                _dir: dir,
                engine,
                doors: Arc::default(),
            }
        }

        async fn open(&self, name: &str, role: Role) -> Conn {
            let people = People {
                engine: Arc::downgrade(&self.engine),
                shutdown: Arc::new(Notify::new()),
                doors: Arc::downgrade(&self.doors),
            };
            let caller = Origin::Member {
                name: name.into(),
                role,
            };
            let (mine, theirs) = tokio::io::duplex(1 << 16);
            let task = tokio::spawn(async move { people.serve(caller, Box::new(theirs)).await });
            let mut mine = Some(mine);
            let channel = tonic::transport::Endpoint::from_static("http://oxytalon.local")
                .connect_with_connector(tower::service_fn(move |_| {
                    let one = mine.take().map(hyper_util::rt::TokioIo::new);
                    async move { one.ok_or_else(|| std::io::Error::other("closed")) }
                }))
                .await
                .unwrap();
            Conn {
                client: crate::Keys::default().client(channel.clone()),
                channel,
                task,
            }
        }
    }

    fn code<T>(r: Result<T, Status>) -> Option<ErrorCode> {
        r.err().map(|s| crate::from_status(&s).code)
    }

    /// Any call at all, with an empty message.
    async fn raw(c: &Conn, call: &str) -> Result<(), Status> {
        let mut grpc = tonic::client::Grpc::new(c.channel.clone());
        grpc.ready().await.unwrap();
        let path = format!("/oxytalon.v1.OxyTalon/{call}").parse().unwrap();
        let codec = tonic_prost::ProstCodec::<(), ()>::default();
        let answer = async {
            let r = grpc
                .server_streaming(tonic::Request::new(()), path, codec)
                .await?;
            r.into_inner().message().await.map(|_| ())
        };
        // A stream that has nothing to say was let in.
        tokio::time::timeout(std::time::Duration::from_secs(2), answer)
            .await
            .unwrap_or(Ok(()))
    }

    fn for_role(s: &Status) -> bool {
        let m = s.message();
        m.contains("needs the role") || m.contains("below the lead") || m.contains("no role")
    }

    /// Over the wire, for every call there is: a role below the one it needs
    /// is refused, and with that role the engine does not refuse it for the
    /// role after all.
    #[tokio::test(flavor = "multi_thread")]
    async fn every_call_is_held_to_its_role() {
        let lab = Lab::new();
        for (role, below, calls) in [
            (Role::Viewer, None, roles::VIEWER),
            (Role::Tester, Some(Role::Viewer), roles::TESTER),
            (Role::Lead, Some(Role::Tester), roles::LEAD),
            (Role::Owner, Some(Role::Lead), roles::OWNER),
        ] {
            let mut wrong = Vec::new();
            if let Some(below) = below {
                let c = lab.open("low", below).await;
                for call in calls {
                    match raw(&c, call).await {
                        Err(s) if for_role(&s) => {}
                        other => wrong.push(format!("{below} may {call}: {other:?}")),
                    }
                }
            }
            // The owner has no such connection.
            if role < Role::Owner {
                let c = lab.open("enough", role).await;
                for call in calls {
                    if let Err(s) = raw(&c, call).await
                        && for_role(&s)
                    {
                        wrong.push(format!("{role} may not {call}: {}", s.message()));
                    }
                }
            }
            assert!(wrong.is_empty(), "{wrong:#?}");
        }
    }

    /// What a client sends about itself changes neither its rights nor its
    /// name, and the audit log has the name of the list.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_person_is_who_the_list_says() {
        let lab = Lab::new();
        let mut view = lab.open("vera", Role::Viewer).await;
        let mut test = lab.open("tom", Role::Tester).await;
        let mut lead = lab.open("lea", Role::Lead).await;

        let note = |t: &str| pb::NotesJsonRequest {
            json: format!(r#"{{"title":"{t}","body":"x"}}"#),
        };
        let r = view.client.save_note(note("a")).await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        assert_eq!(code(test.client.save_note(note("b")).await), None);
        let policy = || pb::SetAgentPolicyRequest {
            mode: Some("auto".into()),
            ..Default::default()
        };
        let r = test.client.set_agent_policy(policy()).await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        assert_eq!(code(lead.client.set_agent_policy(policy()).await), None);

        // Under another name, as an agent, or as an owner who unlocked.
        for (k, v) in [
            (ACTOR_KEY, "agent:tom"),
            (ACTOR_KEY, "user:local"),
            (ACTOR_KEY, ""),
            (crate::UNLOCK_KEY, "x"),
            ("user-agent", "oxytalon-ssh"),
        ] {
            let mut r = tonic::Request::new(policy());
            r.metadata_mut().insert(k, v.parse().unwrap());
            let r = test.client.set_agent_policy(r).await;
            assert_eq!(code(r), Some(ErrorCode::PermissionDenied), "{k}: {v}");
        }
        let log = lab.engine.audit(100).unwrap();
        let by = |action: &str| {
            let who = log.iter().filter(|e| e.action == action);
            who.map(|e| e.actor.to_string()).collect::<Vec<_>>()
        };
        assert_eq!(by("note.create"), ["user:tom"]);
        assert_eq!(by("agent.policy.set"), ["user:lea"]);
    }

    /// The proxy a person is told of, starts and stops is their own.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_proxy_of_a_person_is_their_own() {
        let lab = Lab::new();
        let owner = Origin::User("local".into());
        let account = if cfg!(windows) { "Guest" } else { "nobody" };
        let listed = oxytalon_core::accounts::Role::Tester;
        let allow = lab.engine.allow_account(&owner, account, listed, "tom");
        allow.unwrap();
        let at = "127.0.0.1:0".parse().unwrap();
        let shared = lab.engine.start_proxy(&owner, at, false).await.unwrap();

        let mut tom = lab.open("tom", Role::Tester).await.client;
        let mut vera = lab.open("vera", Role::Viewer).await.client;
        let mut lea = lab.open("lea", Role::Lead).await.client;
        let status = pb::ProxyStatusRequest::default;
        let of = |person: Option<&str>| pb::StopProxyRequest {
            person: person.map(str::to_string),
        };
        // Not told to use the owner's.
        let s = tom.proxy_status(status()).await.unwrap().into_inner();
        assert!(!s.running && s.listen.is_empty(), "{s:?}");
        // No address: a free port, since the usual one is one for everybody.
        let start = pb::StartProxyRequest::default;
        let r = vera.start_proxy(start()).await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        tom.start_proxy(start()).await.unwrap();
        let s = tom.proxy_status(status()).await.unwrap().into_inner();
        assert_eq!((s.running, s.person.as_str()), (true, "tom"));
        assert_ne!(s.listen, shared.to_string());
        for c in [&mut vera, &mut lea] {
            let other = c.proxy_status(status()).await.unwrap().into_inner();
            assert_ne!(other.listen, s.listen);
        }

        // The shared one is named by an empty text.
        let r = tom.stop_proxy(of(Some(""))).await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        assert_eq!(lab.engine.proxy_listen(), Some(shared));
        lea.stop_proxy(of(Some("tom"))).await.unwrap();
        let s = tom.proxy_status(status()).await.unwrap().into_inner();
        assert!(!s.running, "{s:?}");
        assert_eq!(lab.engine.proxy_listen(), Some(shared));
    }

    /// So is their Intercept: what they are told of, switch and release.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_intercept_of_a_person_is_their_own() {
        let lab = Lab::new();
        let owner = Origin::User("local".into());
        let account = if cfg!(windows) { "Guest" } else { "nobody" };
        let listed = oxytalon_core::accounts::Role::Tester;
        let allow = lab.engine.allow_account(&owner, account, listed, "tom");
        allow.unwrap();
        let mut tom = lab.open("tom", Role::Tester).await.client;
        let mut vera = lab.open("vera", Role::Viewer).await.client;
        let mut lea = lab.open("lea", Role::Lead).await.client;
        let who = |p: Option<&str>| p.map(str::to_string);
        let on = |p: Option<&str>| pb::InterceptSettings {
            enabled: true,
            person: who(p),
            ..Default::default()
        };
        let get = |p: Option<&str>| pb::GetInterceptRequest { person: who(p) };

        let s = tom.set_intercept(on(None)).await.unwrap().into_inner();
        assert_eq!((s.enabled, s.person.as_deref()), (true, Some("tom")));
        assert!(!lab.engine.intercept_settings().enabled);
        // The shared one, by an empty text, is not theirs to switch.
        let r = tom.set_intercept(on(Some(""))).await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        let r = vera.set_intercept(on(Some("tom"))).await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        assert!(!lab.engine.intercept_settings().enabled);
        // Everybody may look, and is told whose it is.
        let s = vera.get_intercept(get(Some("tom"))).await.unwrap();
        assert!(s.into_inner().enabled);
        let s = tom.get_intercept(get(Some(""))).await.unwrap().into_inner();
        assert_eq!((s.enabled, s.person), (false, None));
        let s = tom.get_intercept(get(None)).await.unwrap().into_inner();
        assert_eq!((s.enabled, s.person.as_deref()), (true, Some("tom")));

        // "Everything" needs somebody whose it is.
        let all = |all, p| pb::ReleaseInterceptedRequest {
            all,
            ids: if all { vec![] } else { vec![1] },
            person: who(p),
            ..Default::default()
        };
        tom.release_intercepted(all(true, None)).await.unwrap();
        let r = tom.release_intercepted(all(false, Some("tom"))).await;
        assert_eq!(code(r), Some(ErrorCode::InvalidArgument));
        let off = pb::InterceptSettings {
            person: who(Some("tom")),
            ..Default::default()
        };
        lea.set_intercept(off).await.unwrap();
        let s = tom.get_intercept(get(None)).await.unwrap().into_inner();
        assert!(!s.enabled);
    }

    /// Taking somebody off the list ends what they have open.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_that_is_dropped_makes_no_more_calls() {
        let lab = Lab::new();
        let mut c = lab.open("tom", Role::Tester).await;
        let mut events = c
            .client
            .subscribe(pb::SubscribeRequest::default())
            .await
            .unwrap()
            .into_inner();
        c.task.abort();
        let end = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while let Ok(Some(_)) = events.message().await {}
        });
        end.await.expect("the stream goes on");
        assert!(c.client.status(pb::StatusRequest::default()).await.is_err());
    }
}
