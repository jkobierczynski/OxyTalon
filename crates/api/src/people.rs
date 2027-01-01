//! The API for the people of a team, each at an entrance of their own.
//!
//! The operating system says whose entrance it is ([`crate::doors`]), so who
//! calls and with which role comes from the project's list and from nothing
//! that the caller sends. Every call is checked against the role first
//! ([`crate::roles`]).
//!
//! A call can name an agent of the person ([`ACTOR_KEY`]). It is then made
//! and recorded as `agent:PERSON/NAME`, held to what the person may do now
//! and to the agent policy. Nothing makes a program that runs in the person's
//! own account say so: an agent with a shell there can call as the person.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

use oxytalon_core::Engine;
use oxytalon_model::{Error, Origin, Role};
use tokio::sync::Notify;
use tonic::Status;
use tonic::body::Body;
use tonic::server::NamedService;
use tonic::transport::Endpoint;

use crate::pb::oxy_talon_server::OxyTalonServer;
use crate::transport::account::Stream;
use crate::versions::Versioned;
use crate::{ACTOR_KEY, Client, Keys, Service, declared_actor, doors, roles, to_status};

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
        let (Some(role), Some(person)) = (caller.role(), caller.person()) else {
            return;
        };
        let person = person.to_string();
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
                engine: service.engine.clone(),
                person,
                role,
                inner: Versioned {
                    engine: service.engine.clone(),
                    inner: OxyTalonServer::new(service),
                },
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

    /// The API as the agent `name` of `person`, for an agent with an account
    /// of its own. It is served until the client is dropped.
    pub async fn agent_client(&self, person: &str, name: &str) -> Result<Client, Error> {
        let engine = self.engine.upgrade();
        let engine = engine.ok_or_else(|| Error::internal("the project is closing"))?;
        let caller = Origin::Member {
            name: person.into(),
            role: engine.person_role(person)?,
        };
        drop(engine);
        let keys = Keys::agent(name)?;
        let (mine, theirs) = tokio::io::duplex(1 << 16);
        let people = self.clone();
        tokio::spawn(async move { people.serve(caller, Box::new(theirs)).await });
        let mut mine = Some(mine);
        let channel = Endpoint::from_static("http://oxytalon.local")
            .connect_with_connector(tower::service_fn(move |_| {
                let one = mine.take().map(hyper_util::rt::TokioIo::new);
                async move { one.ok_or_else(|| std::io::Error::other("closed")) }
            }))
            .await
            .map_err(|e| Error::internal(format!("cannot serve the agent {name}: {e}")))?;
        Ok(keys.client(channel))
    }
}

/// Lets a call through when the caller's role is enough for it.
#[derive(Clone)]
struct ByRole<S> {
    engine: Arc<Engine>,
    person: String,
    role: Role,
    inner: S,
}

impl<S> ByRole<S> {
    /// The role that counts for a call: the person's, also for their agent.
    /// An agent's is read anew each time, since its connection can outlive a
    /// change of its person's.
    fn role_for(&self, req: &http::Request<Body>) -> Result<Role, Status> {
        if !req.headers().contains_key(ACTOR_KEY) {
            return Ok(self.role);
        }
        let md = tonic::metadata::MetadataMap::from_headers(req.headers().clone());
        let agent = declared_actor(&md)
            .map_err(|e| Status::permission_denied(e.message))?
            .ok_or_else(|| Status::permission_denied("no agent named"))?;
        if let Err(e) = self.engine.admit(&agent) {
            let agent = match &agent {
                Origin::Agent(name) => Origin::agent_of(&self.person, name),
                other => other.clone(),
            };
            crate::report_refused(&self.engine, &agent, &md, &e);
            return Err(to_status(e));
        }
        self.engine.person_role(&self.person).map_err(to_status)
    }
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
        let no = match self.role_for(&req) {
            Ok(role) => refusal(role, req.uri().path()),
            Err(status) => Some(status),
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
        keys: crate::Keys,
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

        fn note(&self, session: &str) -> String {
            let all = self.engine.list_replay_sessions().unwrap();
            let one = all.into_iter().find(|s| s.id.to_string() == session);
            one.unwrap().note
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
            let keys = crate::Keys::default();
            Conn {
                client: keys.client(channel.clone()),
                keys,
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

    /// The second of two people who save the same thing is told that there is
    /// a newer version, and nothing of the first one's is lost.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_save_over_a_newer_version_is_refused() {
        let lab = Lab::new();
        let mut ann = lab.open("ann", Role::Tester).await;
        let mut bob = lab.open("bob", Role::Tester).await;
        let new = pb::CreateReplaySessionRequest {
            name: "login".into(),
            source: Some(pb::create_replay_session_request::Source::Text(
                "http://127.0.0.1:1/".into(),
            )),
            ..Default::default()
        };
        let made = ann.client.create_replay_session(new).await.unwrap();
        let id = made.into_inner().session.unwrap().id;
        let get = |s: &str| pb::GetReplaySessionRequest { session: s.into() };
        let note = |s: &str, n: &str| pb::UpdateReplaySessionRequest {
            session: s.into(),
            note: Some(n.into()),
            ..Default::default()
        };
        let by_id = id.to_string();
        ann.client.get_replay_session(get(&by_id)).await.unwrap();
        bob.client.get_replay_session(get("login")).await.unwrap();

        // Several saves of one's own are no conflict.
        for n in ["ann 1", "ann 2"] {
            ann.client
                .update_replay_session(note(&by_id, n))
                .await
                .unwrap();
        }
        // By its name or by its id, it is the same session.
        let e = bob.client.update_replay_session(note("login", "bob")).await;
        let e = crate::from_status(&e.unwrap_err());
        assert_eq!(e.code, ErrorCode::Conflict);
        assert!(e.message.contains("ann changed"), "{e}");
        let now = lab.note(&by_id);
        assert_eq!(now, "ann 2");

        // Read again, it goes; and now it is ann who is behind.
        bob.client.get_replay_session(get("login")).await.unwrap();
        bob.client
            .update_replay_session(note("login", "bob"))
            .await
            .unwrap();
        let e = ann
            .client
            .update_replay_session(note(&by_id, "ann 3"))
            .await;
        assert_eq!(code(e), Some(ErrorCode::Conflict));
        assert_eq!(lab.note(&by_id), "bob");
    }

    /// Of many who save at once from the same version, one is the first.
    #[tokio::test(flavor = "multi_thread")]
    async fn saves_at_the_same_moment_do_not_pass_each_other() {
        let lab = Lab::new();
        let mut people = Vec::new();
        for i in 0..8 {
            let mut c = lab.open(&format!("p{i}"), Role::Lead).await;
            let get = pb::GetNetworkSettingsRequest {};
            c.client.get_network_settings(get).await.unwrap();
            people.push(c);
        }
        let mut saves = tokio::task::JoinSet::new();
        for (i, mut c) in people.into_iter().enumerate() {
            saves.spawn(async move {
                let hosts = pb::SetHostOverridesRequest {
                    hosts: vec![pb::HostOverride {
                        host: format!("h{i}.test"),
                        addresses: vec!["127.0.0.1".into()],
                    }],
                };
                code(c.client.set_host_overrides(hosts).await)
            });
        }
        let results = saves.join_all().await;
        let saved = results.iter().filter(|r| r.is_none()).count();
        assert_eq!(saved, 1, "{results:?}");
        assert!(
            results.iter().flatten().all(|c| *c == ErrorCode::Conflict),
            "{results:?}"
        );
    }

    /// A draft is held to the version it was made from, whatever the client
    /// reads while it is written.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_draft_is_held_to_where_it_started() {
        let lab = Lab::new();
        let mut ann = lab.open("ann", Role::Lead).await;
        let mut bob = lab.open("bob", Role::Lead).await;
        const POLICY: &str = "agent.policy";
        let get = pb::GetAgentPolicyRequest {};
        let set = |m: &str| pb::SetAgentPolicyRequest {
            mode: Some(m.into()),
            ..Default::default()
        };
        assert_eq!(bob.keys.seen(POLICY), None);
        bob.client.get_agent_policy(get).await.unwrap();
        bob.keys.hold(POLICY);
        ann.client.set_agent_policy(set("auto")).await.unwrap();
        // The screen reads it again by itself, and the draft stays.
        bob.client.get_agent_policy(get).await.unwrap();
        bob.keys.hold(POLICY);
        let e = bob.client.set_agent_policy(set("ask")).await;
        assert_eq!(code(e), Some(ErrorCode::Conflict));
        // The refusal tells of which change, so that a client that missed
        // the event can ask as well.
        let first = bob.keys.refused(POLICY).unwrap();
        assert!(first > bob.keys.held(POLICY).unwrap());
        // "Keep mine" is for that change, not for one after it.
        ann.client.set_agent_policy(set("ask")).await.unwrap();
        bob.keys.save_over(POLICY, first);
        let e = bob.client.set_agent_policy(set("auto")).await;
        assert_eq!(code(e), Some(ErrorCode::Conflict));
        let second = bob.keys.refused(POLICY).unwrap();
        assert!(second > first);
        assert!(ann.keys.is_own(POLICY, second));
        assert!(!bob.keys.is_own(POLICY, second));
        bob.keys.save_over(POLICY, second);
        bob.client.set_agent_policy(set("auto")).await.unwrap();
        assert_eq!(bob.keys.refused(POLICY), None);
    }

    /// Everybody sees what others have open; a gone client has nothing open.
    #[tokio::test(flavor = "multi_thread")]
    async fn people_see_what_others_have_open() {
        let lab = Lab::new();
        let mut ann = lab.open("ann", Role::Viewer).await;
        let mut bob = lab.open("bob", Role::Tester).await;
        let open = |things: &[&str]| pb::SetOpenRequest {
            client: "one".into(),
            things: things.iter().map(|t| t.to_string()).collect(),
        };
        ann.client.set_open(open(&["replay:3"])).await.unwrap();
        // The client's name is made up: bob's "one" is not ann's.
        let r = bob.client.set_open(open(&["finding:1"])).await.unwrap();
        let seen: Vec<_> = r
            .into_inner()
            .open
            .into_iter()
            .map(|o| (o.person, o.things))
            .collect();
        let is = |p: &str, t: &str| (p.to_string(), vec![t.to_string()]);
        assert_eq!(seen, [is("ann", "replay:3"), is("bob", "finding:1")]);
        ann.client.set_open(open(&[])).await.unwrap();
        let r = ann.client.list_open(pb::ListOpenRequest {}).await.unwrap();
        assert_eq!(r.into_inner().open.len(), 1);
        // An agent has nothing open.
        let mut r = tonic::Request::new(open(&["replay:9"]));
        r.metadata_mut()
            .insert(ACTOR_KEY, "agent:x".parse().unwrap());
        let r = bob.client.set_open(r).await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        assert!(
            lab.engine
                .open_now()
                .iter()
                .all(|o| !o.person.contains("agent"))
        );
    }

    /// Everybody of the team sees what an agent does, as it does it: the one
    /// of a colleague too, and what was refused.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_viewer_sees_what_agents_do() {
        let lab = Lab::new();
        let owner = Origin::User("local".into());
        let account = if cfg!(windows) { "Guest" } else { "nobody" };
        let listed = oxytalon_core::accounts::Role::Tester;
        let allow = lab.engine.allow_account(&owner, account, listed, "tom");
        allow.unwrap();
        let mut view = lab.open("vera", Role::Viewer).await;
        let mut test = lab.open("tom", Role::Tester).await;
        let mut events = view
            .client
            .subscribe(pb::SubscribeRequest::default())
            .await
            .unwrap()
            .into_inner();
        let call = |tool: &str| {
            let mut r = tonic::Request::new(pb::ReportAgentCallRequest {
                tool: tool.into(),
                args_json: "{}".into(),
                result: "ok".into(),
                ..Default::default()
            });
            let md = r.metadata_mut();
            md.insert(ACTOR_KEY, "agent:strata".parse().unwrap());
            md.insert(crate::TOOL_KEY, tool.parse().unwrap());
            r
        };
        test.client
            .report_agent_call(call("flows_query"))
            .await
            .unwrap();
        // Agents are stopped: that it still tries is worth seeing.
        let lea = Origin::Member {
            name: "lea".into(),
            role: Role::Lead,
        };
        lab.engine.stop_agents(&lea, "enough").unwrap();
        let r = test.client.report_agent_call(call("replay_send")).await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));

        let mut live = Vec::new();
        while live.len() < 2 {
            let next = tokio::time::timeout(std::time::Duration::from_secs(20), events.message());
            let e = next.await.expect("an event").unwrap().unwrap();
            if let Some(pb::event::Kind::ServerActivity(s)) = e.kind {
                live.push((e.actor, s.name, s.result));
            }
        }
        let is = |tool: &str, result: &str| {
            let who = "agent:tom/strata".to_string();
            (who, tool.to_string(), result.to_string())
        };
        let want = [
            is("flows_query", "ok"),
            is("replay_send", "permission_denied"),
        ];
        assert_eq!(live, want);
        let r = view
            .client
            .logger_timeline(pb::LoggerTimelineRequest {
                filter_json: r#"{"kinds":["call"]}"#.into(),
            })
            .await
            .unwrap();
        let page = r.into_inner().json;
        assert_eq!(page.matches(r#""kind":"call""#).count(), 2, "{page}");
        // Nobody writes lines in the name of an agent they are not.
        let mut r = tonic::Request::new(call("x").into_inner());
        r.metadata_mut()
            .insert(crate::TOOL_KEY, "x".parse().unwrap());
        let _ = view.client.report_agent_call(r).await;
        let f = oxytalon_core::logger::TimelineFilter {
            kinds: vec!["call".into()],
            ..Default::default()
        };
        assert_eq!(lab.engine.timeline(&f).unwrap().entries.len(), 2);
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

    /// A person's agent is recorded as theirs, has their role as it is now,
    /// and stops with the kill switch, which leaves the person alone.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_agent_of_a_person_has_what_they_have() {
        fn by<T>(who: &str, message: T) -> tonic::Request<T> {
            let mut r = tonic::Request::new(message);
            r.metadata_mut().insert(ACTOR_KEY, who.parse().unwrap());
            r
        }
        let lab = Lab::new();
        let owner = Origin::User("local".into());
        let account = if cfg!(windows) { "Guest" } else { "nobody" };
        let tom_is = |role| {
            let list = &lab.engine;
            list.allow_account(&owner, account, role, "tom").unwrap();
        };
        use oxytalon_core::accounts::Role as Listed;
        tom_is(Listed::Tester);
        let mut tom = lab.open("tom", Role::Tester).await.client;
        let note = |t: &str| pb::NotesJsonRequest {
            json: format!(r#"{{"title":"{t}","body":"x"}}"#),
        };
        let status = || by("agent:claude", pb::StatusRequest {});
        let s = tom.status(status()).await.unwrap().into_inner();
        assert_eq!(s.caller, "agent:tom/claude");
        tom.save_note(by("agent:claude", note("a"))).await.unwrap();
        let log = lab.engine.audit(100).unwrap();
        let made = log.iter().find(|l| l.action == "note.create").unwrap();
        assert_eq!(made.actor.to_string(), "agent:tom/claude");

        // It names itself, not whose it is, and it is no person.
        for who in [
            "agent:bob/claude",
            "agent:",
            "agent:trigger:x",
            "user:tom",
            "",
        ] {
            let r = tom.save_note(by(who, note("b"))).await;
            assert!(r.is_err(), "{who}");
        }
        // What a tester may decide for their agents, the agent may not.
        for call in ["claude", "another"] {
            let r = pb::ApproveRequest { id: 1 };
            let r = tom.approve(by(&format!("agent:{call}"), r)).await;
            assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        }
        // Who may not decide on what it asks for is told so before they try,
        // and is right to believe it.
        let made = tom.save_note(note("held")).await.unwrap().into_inner();
        let made: serde_json::Value = serde_json::from_str(&made.json).unwrap();
        let id = made["id"].as_i64().unwrap();
        let delete = pb::NotesJsonRequest {
            json: format!(r#"{{"id":{id}}}"#),
        };
        let r = tom.delete_note(by("agent:claude", delete)).await;
        assert_eq!(code(r), Some(ErrorCode::PendingApproval));
        for (name, role, may) in [
            ("tom", Role::Tester, true),
            ("tina", Role::Tester, false),
            ("vera", Role::Viewer, false),
            ("lea", Role::Lead, true),
        ] {
            let mut c = lab.open(name, role).await.client;
            let all = pb::ListApprovalsRequest { pending_only: true };
            let l = c.list_approvals(all).await.unwrap().into_inner();
            let [a] = &l.approvals[..] else {
                panic!("{l:?}")
            };
            assert_eq!(a.not_yours.is_none(), may, "{name}: {a:?}");
            let one = c.get_approval(pb::GetApprovalRequest { id: a.id }).await;
            assert_eq!(one.unwrap().into_inner().not_yours, a.not_yours);
            if !may {
                let r = c.approve(pb::ApproveRequest { id: a.id }).await;
                assert_eq!(code(r), Some(ErrorCode::PermissionDenied), "{name}");
            }
        }
        // The kill switch stops it, not its person.
        lab.engine.stop_agents(&owner, "enough").unwrap();
        let r = tom.save_note(by("agent:claude", note("c"))).await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        tom.save_note(note("d")).await.unwrap();
        lab.engine.resume_agents(&owner).unwrap();

        // The list counts, also on a connection opened before it changed.
        tom_is(Listed::Viewer);
        let r = tom.save_note(by("agent:claude", note("e"))).await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        tom.status(status()).await.unwrap();
        lab.engine.remove_account(&owner, account).unwrap();
        let r = tom.status(status()).await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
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
