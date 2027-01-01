//! The gRPC API. It serves on a Unix socket (a named pipe on Windows) by
//! default; the control channel is never HTTP on localhost and never goes through a system proxy, so nothing
//! that breaks the traffic under test can break the interface used to fix it.
//!
//! This crate only translates: every call goes straight to `oxytalon-core`.

use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::activity::AgentCall;
use oxytalon_core::agent::{Action, Outcome, Performed, PolicyMode, ReplayCreateSource};
use oxytalon_core::ext_trust::InstallOptions;
use oxytalon_core::lock;
use oxytalon_core::notes;
use oxytalon_core::replay::{DiffSide, ReplayEdit, ReplaySendOptions, ReplaySource};
use oxytalon_core::session::SessionChange;
use oxytalon_core::{Engine, EventKind, SystemScopeSource, Whose};
use oxytalon_model::{Error, ErrorCode, Origin};
use tokio::sync::Notify;
use tokio_stream::Stream;
use tonic::{Request, Response, Status};

mod backup;
pub mod convert;
pub mod doors;
mod gate;
pub mod host;
mod keys;
pub mod notebook;
mod people;
pub mod remote;
mod roles;
mod signal;
mod transport;
mod versions;
mod waiting;

pub use keys::{Asker, Keyed, Keys};
pub use oxytalon_store::versions::WORKING_SCOPE;
pub use transport::{pipe_name, socket_path};
pub use versions::{BASED_ON_KEY, NEWER_KEY, SEEN_KEY};

#[allow(clippy::all)]
pub mod pb {
    tonic::include_proto!("oxytalon.v1");
}

use pb::oxy_talon_server::{OxyTalon, OxyTalonServer};

/// Metadata key that carries the [`ErrorCode`] so clients map errors exactly.
pub const ERROR_CODE_KEY: &str = "x-oxytalon-code";

/// Request metadata key naming the caller as an agent: `agent:NAME`. Without
/// it the caller is the local user. Self-declared: the local socket already
/// grants the owner's rights, so this is attribution for the record, not a
/// security boundary (tokens with roles arrive in phase 6).
pub const ACTOR_KEY: &str = "x-oxytalon-actor";

/// Request metadata key of `ReportAgentCall` with the tool's name again,
/// which can be read where the message cannot.
pub const TOOL_KEY: &str = "x-oxytalon-tool";

/// Request metadata key with the token that [`Unlock`] gave for the owner's
/// passphrase (see [`oxytalon_core::lock`]).
///
/// [`Unlock`]: pb::oxy_talon_client::OxyTalonClient::unlock
pub const UNLOCK_KEY: &str = "x-oxytalon-unlock";

/// Request metadata key of a client that can ask for the passphrase: a call
/// that needs it is then refused as `locked` instead of held for approval.
pub const ASK_KEY: &str = "x-oxytalon-ask";

/// Reply metadata key with the approval id of a `pending_approval` error.
pub const APPROVAL_KEY: &str = "x-oxytalon-approval";

/// Agent names: 1-64 of `A-Z a-z 0-9 . _ -`.
pub fn validate_agent_name(name: &str) -> Result<(), Error> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(Error::invalid(format!(
            "invalid agent name {name:?}: use 1-64 of A-Z a-z 0-9 . _ -"
        )))
    }
}

/// The actor a request declares in [`ACTOR_KEY`], if any.
pub fn declared_actor(md: &tonic::metadata::MetadataMap) -> Result<Option<Origin>, Error> {
    let Some(v) = md.get(ACTOR_KEY) else {
        return Ok(None);
    };
    let v = v
        .to_str()
        .map_err(|_| Error::invalid(format!("{ACTOR_KEY} must be ASCII")))?;
    let name = v.strip_prefix("agent:").ok_or_else(|| {
        Error::invalid(format!(
            "{ACTOR_KEY} must be agent:NAME (a person needs no header)"
        ))
    })?;
    validate_agent_name(name)?;
    if name.eq_ignore_ascii_case(lock::NAME) {
        return Err(Error::invalid(format!(
            "the agent name {name} is taken: it stands for calls without the owner's passphrase"
        )));
    }
    Ok(Some(Origin::Agent(name.to_string())))
}

/// Who makes a call of `caller`, a person at their entrance: they or, where
/// the call names one, their agent.
fn acts_as(caller: &Origin, md: &tonic::metadata::MetadataMap) -> Origin {
    // `people::ByRole` refused what is no agent's name before the call got here.
    match (caller.person(), declared_actor(md)) {
        (Some(person), Ok(Some(Origin::Agent(name)))) => Origin::agent_of(person, &name),
        _ => caller.clone(),
    }
}

/// The approval id of a `pending_approval` error.
pub fn approval_id(s: &Status) -> Option<u64> {
    s.metadata().get(APPROVAL_KEY)?.to_str().ok()?.parse().ok()
}

fn pending_status(a: &oxytalon_core::agent::Approval) -> Status {
    let mut status = to_status(Error::new(
        ErrorCode::PendingApproval,
        format!(
            "held for approval #{} ({}): a person must approve it; it runs when approved",
            a.id, a.action
        ),
    ));
    if let Ok(v) = a.id.to_string().parse() {
        status.metadata_mut().insert(APPROVAL_KEY, v);
    }
    status
}

/// A request's JSON field; empty is `{}`.
fn from_json<T: serde::de::DeserializeOwned>(json: &str, what: &str) -> Result<T, Status> {
    let json = if json.trim().is_empty() { "{}" } else { json };
    serde_json::from_str(json).map_err(|e| Status::invalid_argument(format!("invalid {what}: {e}")))
}

/// The rules a set or test request carries.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SuppressRulesReq {
    #[serde(default)]
    rules: Vec<oxytalon_store::SuppressRule>,
}

/// `ClearSearchHistory`: the entries, none for all.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchIdsReq {
    #[serde(default)]
    ids: Vec<i64>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchIdReq {
    id: i64,
}

/// `ResolveSearchAlerts`: which alerts, and whether to delete them.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveAlertsReq {
    #[serde(default)]
    ids: Vec<i64>,
    #[serde(default)]
    search_id: Option<i64>,
    #[serde(default)]
    delete: bool,
}

/// `SetMessagePanes`: the panes, or back to the defaults.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SetPanesReq {
    #[serde(default)]
    panes: Option<Vec<oxytalon_core::panes::PaneDef>>,
    #[serde(default)]
    reset: bool,
    /// Switch shell steps on or off (person-only); alone or with panes.
    #[serde(default)]
    shell: Option<bool>,
}

/// `SetPipes`: the external tools, and whether they may run.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SetPipesReq {
    #[serde(default)]
    tools: Option<Vec<oxytalon_core::pipes::PipeTool>>,
    #[serde(default)]
    allow: Option<bool>,
}

fn json_reply<T: serde::Serialize>(v: &T) -> Response<pb::OrganizerJsonReply> {
    Response::new(pb::OrganizerJsonReply {
        json: serde_json::to_string(v).unwrap_or_default(),
    })
}

fn unexpected(o: Outcome) -> Status {
    Status::internal(format!("unexpected outcome {o:?}"))
}

pub fn to_status(e: Error) -> Status {
    let code = match e.code {
        ErrorCode::Internal => tonic::Code::Internal,
        ErrorCode::InvalidArgument => tonic::Code::InvalidArgument,
        ErrorCode::NotFound => tonic::Code::NotFound,
        ErrorCode::OutOfScope => tonic::Code::FailedPrecondition,
        ErrorCode::PermissionDenied | ErrorCode::Locked => tonic::Code::PermissionDenied,
        ErrorCode::Conflict => tonic::Code::AlreadyExists,
        ErrorCode::PendingApproval => tonic::Code::Aborted,
    };
    let mut status = Status::new(code, e.message);
    if let Ok(v) = e.code.as_str().parse() {
        status.metadata_mut().insert(ERROR_CODE_KEY, v);
    }
    status
}

pub fn from_status(s: &Status) -> Error {
    // The gRPC library's answer to a call that the server does not have.
    if s.code() == tonic::Code::Unimplemented {
        return Error::new(
            ErrorCode::Conflict,
            "the running server is an older version of OxyTalon and does not have this yet: \
             stop it with `oxytalon stop` and start it again with the newer version",
        );
    }
    let code = s
        .metadata()
        .get(ERROR_CODE_KEY)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| serde_json::from_value(serde_json::Value::String(v.into())).ok())
        .unwrap_or(match s.code() {
            tonic::Code::NotFound => ErrorCode::NotFound,
            tonic::Code::InvalidArgument => ErrorCode::InvalidArgument,
            tonic::Code::PermissionDenied | tonic::Code::Unauthenticated => {
                ErrorCode::PermissionDenied
            }
            _ => ErrorCode::Internal,
        });
    Error::new(code, s.message())
}

struct Service {
    engine: Arc<Engine>,
    shutdown: Arc<Notify>,
    /// Entrances of other accounts.
    doors: Arc<doors::Doors>,
    /// Who makes every call here, at a person's entrance (`people`). Nothing
    /// a call says about itself counts there.
    caller: Option<Origin>,
}

impl Service {
    /// Who is calling. Only the project owner (and administrators) can open
    /// the local socket or pipe (see `transport`), so a local caller is the user
    /// running the daemon; token holders arrive in phase 6.
    ///
    /// A client that came over ssh (`ssh -W` to the socket, user agent
    /// [`remote::REMOTE_USER_AGENT`]) is the same user, logged in over ssh;
    /// its calls are recorded as `user:NAME@remote` (`agent:NAME@remote`).
    /// Self-declared, like the agent name: attribution, not a boundary.
    fn actor<T>(&self, req: &Request<T>) -> Origin {
        if let Some(caller) = &self.caller {
            return acts_as(caller, req.metadata());
        }
        let suffix = if is_remote(req.metadata()) {
            "@remote"
        } else {
            ""
        };
        // Validated by `admission` before the call got here.
        if let Ok(Some(Origin::Agent(name))) = declared_actor(req.metadata()) {
            return Origin::Agent(format!("{name}{suffix}"));
        }
        let md = req.metadata();
        if !self.engine.lock_lets_in(unlock_token(md)) {
            return lock::caller(md.contains_key(ASK_KEY), suffix);
        }
        self.owner(req)
    }

    /// The caller of a call that changes something agents may change too.
    /// Without the passphrase, a client that can ask for it is told to.
    fn writer<T>(&self, req: &Request<T>) -> Result<Origin, Status> {
        let actor = self.actor(req);
        lock::writer(&actor).map_err(to_status)?;
        Ok(actor)
    }

    /// Who is calling, for the calls that give the passphrase themselves: a
    /// declared agent, else the user, whether or not the lock is on.
    fn owner<T>(&self, req: &Request<T>) -> Origin {
        match &self.caller {
            Some(caller) => acts_as(caller, req.metadata()),
            None => owner_of(req.metadata()),
        }
    }
}

/// The user who runs the daemon, or the agent that the call says it is.
fn owner_of(md: &tonic::metadata::MetadataMap) -> Origin {
    let suffix = if is_remote(md) { "@remote" } else { "" };
    if let Ok(Some(Origin::Agent(name))) = declared_actor(md) {
        return Origin::Agent(format!("{name}{suffix}"));
    }
    let user = oxytalon_core::accounts::owner_name();
    Origin::User(format!("{user}{suffix}"))
}

fn key_status_to_pb(k: oxytalon_core::keys::KeyStatus) -> pb::KeyStatus {
    pb::KeyStatus {
        state: k.state.as_str().into(),
        holder: k.holder,
        place: k.place.unwrap_or_default(),
        problem: k.problem.unwrap_or_default(),
        can_ask: k.can_ask,
        needs_passphrase: k.needs_passphrase,
        encrypted: k.encrypted,
        cipher: k.cipher.unwrap_or_default().into(),
        recovery_key: k.recovery_key,
        advice: k.advice.unwrap_or_default().into(),
    }
}

impl Service {
    fn lock_state<T>(&self, req: &Request<T>) -> Result<pb::LockState, Status> {
        let unlocked = !matches!(self.actor(req), Origin::Agent(_));
        let v = self.engine.lock_view().map_err(to_status)?;
        Ok(pb::LockState {
            on: v.on,
            unlocked,
            file: v.file.unwrap_or_default(),
            problem: v.problem.unwrap_or_default(),
            notice_ms: v.notice.as_ref().map_or(0, |n| n.ms),
            notice: v.notice.map(|n| n.what).unwrap_or_default(),
        })
    }

    /// A session profile change, through the agent policy.
    async fn session_change(
        &self,
        actor: &Origin,
        profile: String,
        change: SessionChange,
    ) -> Result<Response<pb::SessionProfile>, Status> {
        match self
            .perform(actor, Action::SessionChange { profile, change })
            .await?
        {
            Outcome::Session(p) => Ok(Response::new(convert::session_to_pb(*p))),
            o => Err(unexpected(o)),
        }
    }

    /// Run a sending or state-changing call through the agent policy.
    async fn perform(&self, actor: &Origin, action: Action) -> Result<Outcome, Status> {
        match self
            .engine
            .perform(actor, action)
            .await
            .map_err(to_status)?
        {
            Performed::Done(o) => Ok(o),
            Performed::Pending(a) => Err(pending_status(&a)),
        }
    }
}

fn unlock_token(md: &tonic::metadata::MetadataMap) -> Option<&str> {
    md.get(UNLOCK_KEY)?.to_str().ok()
}

/// Whether the request came from a remote client (over ssh).
fn is_remote(md: &tonic::metadata::MetadataMap) -> bool {
    md.get("user-agent")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ua| ua.starts_with(remote::REMOTE_USER_AGENT))
}

fn open_reply(engine: &Engine) -> pb::OpenReply {
    pb::OpenReply {
        open: engine
            .open_now()
            .into_iter()
            .map(|o| pb::Open {
                person: oxytalon_core::together::who(&o.person).to_string(),
                client: o.client,
                things: o.things,
                since_ms: o.since_ms,
            })
            .collect(),
    }
}

/// A call that an agent's MCP server tells of ([`TOOL_KEY`]) while agents are
/// stopped: telling is refused like every other call, and kept here.
fn report_refused(engine: &Engine, actor: &Origin, md: &tonic::metadata::MetadataMap, why: &Error) {
    let Some(tool) = md.get(TOOL_KEY).and_then(|t| t.to_str().ok()) else {
        return;
    };
    let call = AgentCall {
        tool: tool.into(),
        result: why.code.as_str().into(),
        error: why.message.clone(),
        ..Default::default()
    };
    if let Err(e) = engine.agent_called(actor, call) {
        tracing::warn!(error = %e.message, "an agent's call is not in the Logger");
    }
}

/// Checks every request before it reaches the service: a declared actor must
/// be well formed, and the kill switch refuses every agent call.
fn admission(
    engine: Arc<Engine>,
) -> impl FnMut(Request<()>) -> Result<Request<()>, Status> + Clone {
    move |req: Request<()>| {
        if let Some(actor) = declared_actor(req.metadata()).map_err(to_status)?
            && let Err(e) = engine.admit(&actor)
        {
            report_refused(&engine, &actor, req.metadata(), &e);
            return Err(to_status(e));
        }
        Ok(req)
    }
}

type BackupStream = Pin<Box<dyn Stream<Item = Result<pb::BackupPart, Status>> + Send>>;
type AskStream = Pin<Box<dyn Stream<Item = Result<pb::BrowserAsk, Status>> + Send>>;
type EventStream = Pin<Box<dyn Stream<Item = Result<pb::Event, Status>> + Send>>;

/// An approval as `actor` reads it: with whether it is theirs to decide.
fn approval_for(actor: &Origin, a: oxytalon_core::agent::Approval) -> pb::Approval {
    let not_yours = Engine::not_theirs(actor, &a);
    pb::Approval {
        not_yours,
        ..convert::approval_to_pb(a)
    }
}

/// Run a store-bound engine call off the async workers: flow queries can scan.
async fn blocking<T: Send + 'static>(
    engine: &Arc<Engine>,
    f: impl FnOnce(&Engine) -> Result<T, Error> + Send + 'static,
) -> Result<T, Status> {
    let engine = engine.clone();
    tokio::task::spawn_blocking(move || f(&engine))
        .await
        .map_err(|e| Status::internal(e.to_string()))?
        .map_err(to_status)
}

#[tonic::async_trait]
impl OxyTalon for Service {
    async fn status(
        &self,
        req: Request<pb::StatusRequest>,
    ) -> Result<Response<pb::StatusReply>, Status> {
        let s = self.engine.status().map_err(to_status)?;
        let caller = self.actor(&req);
        let proxy_listen = self.engine.proxy_listen_of(&caller);
        let lock = self.lock_state(&req)?;
        Ok(Response::new(pb::StatusReply {
            version: s.version.into(),
            project: s.project.display().to_string(),
            pid: s.pid,
            started_ms: s.started_ms,
            scope: Some(convert::scopes_to_pb(&s.scope)),
            engagement: s.engagement.as_ref().map(convert::engagement_to_pb),
            proxy_listen: proxy_listen.map(|a| a.to_string()),
            lock: Some(lock),
            keys: Some(key_status_to_pb(s.keys)),
            caller: caller.to_string(),
        }))
    }

    async fn lock_status(
        &self,
        req: Request<pb::LockStatusRequest>,
    ) -> Result<Response<pb::LockState>, Status> {
        let state = self.lock_state(&req)?;
        if req.get_ref().require && state.on && !state.unlocked {
            return Err(to_status(lock::needed("do this")));
        }
        Ok(Response::new(state))
    }

    async fn unlock(
        &self,
        req: Request<pb::UnlockRequest>,
    ) -> Result<Response<pb::UnlockReply>, Status> {
        let owner = self.owner(&req);
        let r = req.into_inner();
        let token = self
            .engine
            .unlock(&owner, r.passphrase)
            .await
            .map_err(to_status)?;
        Ok(Response::new(pb::UnlockReply { token }))
    }

    async fn set_lock(
        &self,
        req: Request<pb::SetLockRequest>,
    ) -> Result<Response<pb::UnlockReply>, Status> {
        let owner = self.owner(&req);
        let r = req.into_inner();
        let token = self
            .engine
            .set_lock(&owner, r.current, r.passphrase)
            .await
            .map_err(to_status)?;
        Ok(Response::new(pb::UnlockReply { token }))
    }

    async fn remove_lock(
        &self,
        req: Request<pb::RemoveLockRequest>,
    ) -> Result<Response<pb::RemoveLockReply>, Status> {
        let owner = self.owner(&req);
        let r = req.into_inner();
        self.engine
            .remove_lock(&owner, r.current)
            .await
            .map_err(to_status)?;
        Ok(Response::new(pb::RemoveLockReply {}))
    }

    async fn lock_again(
        &self,
        req: Request<pb::LockAgainRequest>,
    ) -> Result<Response<pb::LockAgainReply>, Status> {
        if let Some(t) = unlock_token(req.metadata()) {
            self.engine.lock_again(t);
        }
        Ok(Response::new(pb::LockAgainReply {}))
    }

    async fn dismiss_lock_notice(
        &self,
        req: Request<pb::DismissLockNoticeRequest>,
    ) -> Result<Response<pb::DismissLockNoticeReply>, Status> {
        let actor = self.actor(&req);
        self.engine.dismiss_lock_notice(&actor).map_err(to_status)?;
        Ok(Response::new(pb::DismissLockNoticeReply {}))
    }

    async fn shutdown(
        &self,
        req: Request<pb::ShutdownRequest>,
    ) -> Result<Response<pb::ShutdownReply>, Status> {
        let actor = self.actor(&req);
        oxytalon_core::agent::human_only(&actor, "stop the daemon").map_err(to_status)?;
        self.engine.drain_intercept(&actor).await;
        self.engine.close_oast().await;
        self.engine.shutting_down(&actor);
        self.shutdown.notify_one();
        Ok(Response::new(pb::ShutdownReply {}))
    }

    async fn new_engagement(
        &self,
        req: Request<pb::NewEngagementRequest>,
    ) -> Result<Response<pb::NewEngagementReply>, Status> {
        let actor = self.writer(&req)?;
        let r = req.into_inner();
        let scope = convert::scope_from_pb(r.scope.unwrap_or_default()).map_err(to_status)?;
        let e = self
            .engine
            .new_engagement(&actor, &r.name, scope)
            .map_err(to_status)?;
        Ok(Response::new(pb::NewEngagementReply {
            engagement: Some(convert::engagement_to_pb(&e)),
        }))
    }

    async fn set_working_scope(
        &self,
        req: Request<pb::SetWorkingScopeRequest>,
    ) -> Result<Response<pb::SetWorkingScopeReply>, Status> {
        let actor = self.actor(&req);
        let scope = req
            .into_inner()
            .scope
            .map(convert::scope_from_pb)
            .transpose()
            .map_err(to_status)?;
        self.engine
            .set_working_scope(&actor, scope)
            .map_err(to_status)?;
        Ok(Response::new(pb::SetWorkingScopeReply {}))
    }

    async fn check_scope(
        &self,
        req: Request<pb::CheckScopeRequest>,
    ) -> Result<Response<pb::CheckScopeReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let port = u16::try_from(r.port)
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| to_status(Error::invalid("port must be 1-65535")))?;
        let path = r.path.as_deref();
        let res = if matches!(actor, Origin::Agent(_)) {
            match self
                .engine
                .check_as_agent(&actor, &r.host, port, path)
                .await
                .map_err(to_status)?
            {
                Performed::Done(Outcome::ScopeChecked(res)) => *res,
                Performed::Done(o) => return Err(unexpected(o)),
                Performed::Pending(a) => return Err(pending_status(&a)),
            }
        } else {
            self.engine
                .check(&r.host, port, path)
                .await
                .map_err(to_status)?
        };
        Ok(Response::new(pb::CheckScopeReply {
            allowed: res.any_allowed(),
            addresses: res.addresses.iter().map(convert::address_to_pb).collect(),
            overridden: res.overridden,
            not_looked_up: res.not_looked_up.unwrap_or_default(),
            upstream: self
                .engine
                .connector()
                .route(&r.host)
                .map(|p| p.url())
                .unwrap_or_default(),
        }))
    }

    async fn audit(
        &self,
        req: Request<pb::AuditRequest>,
    ) -> Result<Response<pb::AuditReply>, Status> {
        let r = req.into_inner();
        let verified = if r.verify {
            Some(self.engine.verify_audit().map_err(to_status)? as u64)
        } else {
            None
        };
        let limit = if r.limit == 0 {
            50
        } else {
            r.limit.min(10_000)
        };
        let entries = self.engine.audit(limit).map_err(to_status)?;
        Ok(Response::new(pb::AuditReply {
            entries: entries
                .into_iter()
                .map(|e| pb::AuditEntry {
                    id: e.id,
                    ts_ms: e.ts_ms,
                    actor: e.actor,
                    action: e.action,
                    args_json: e.args.to_string(),
                    result: e.result,
                    hash: e.hash,
                })
                .collect(),
            verified,
        }))
    }

    async fn start_proxy(
        &self,
        req: Request<pb::StartProxyRequest>,
    ) -> Result<Response<pb::ProxyStatusReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let listen = match r.listen.as_str() {
            // One port cannot serve several people.
            "" if matches!(actor, Origin::Member { .. }) => "127.0.0.1:0",
            "" => oxytalon_core::proxy::DEFAULT_LISTEN,
            l => l,
        };
        let listen: std::net::SocketAddr = listen.parse().map_err(|_| {
            to_status(Error::invalid(format!(
                "invalid listen address {listen:?}; use ip:port"
            )))
        })?;
        let addr = self
            .engine
            .start_proxy(&actor, listen, r.allow_remote)
            .await
            .map_err(to_status)?;
        let mut reply = proxy_status_reply(&self.engine, &actor);
        reply.running = true;
        reply.listen = addr.to_string();
        Ok(Response::new(reply))
    }

    async fn stop_proxy(
        &self,
        req: Request<pb::StopProxyRequest>,
    ) -> Result<Response<pb::ProxyStatusReply>, Status> {
        let actor = self.actor(&req);
        let of = whose(&req.get_ref().person);
        self.engine
            .stop_proxy_of(&actor, of)
            .await
            .map_err(to_status)?;
        Ok(Response::new(proxy_status_reply(&self.engine, &actor)))
    }

    async fn proxy_status(
        &self,
        req: Request<pb::ProxyStatusRequest>,
    ) -> Result<Response<pb::ProxyStatusReply>, Status> {
        let actor = self.actor(&req);
        Ok(Response::new(proxy_status_reply(&self.engine, &actor)))
    }

    async fn get_proxy_logging(
        &self,
        _req: Request<pb::GetProxyLoggingRequest>,
    ) -> Result<Response<pb::ProxyLogging>, Status> {
        let v = blocking(&self.engine, |e| e.proxy_logging()).await?;
        Ok(Response::new(convert::proxy_logging_to_pb(v)))
    }

    async fn set_proxy_logging(
        &self,
        req: Request<pb::ProxyLoggingSettings>,
    ) -> Result<Response<pb::ProxyLogging>, Status> {
        let actor = self.actor(&req);
        let s = convert::proxy_logging_from_pb(req.into_inner()).map_err(to_status)?;
        let v = blocking(&self.engine, move |e| e.set_proxy_logging(&actor, s)).await?;
        Ok(Response::new(convert::proxy_logging_to_pb(v)))
    }

    async fn get_response_mods(
        &self,
        _req: Request<pb::GetResponseModsRequest>,
    ) -> Result<Response<pb::ResponseMods>, Status> {
        let v = blocking(&self.engine, |e| e.response_mods()).await?;
        Ok(Response::new(convert::response_mods_to_pb(v)))
    }

    async fn set_response_mods(
        &self,
        req: Request<pb::SetResponseModsRequest>,
    ) -> Result<Response<pb::ResponseMods>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let s = convert::response_mods_from_pb(r.mods);
        let confirm = r.confirm_risky;
        let v = blocking(&self.engine, move |e| {
            e.set_response_mods(&actor, s, confirm)
        })
        .await?;
        Ok(Response::new(convert::response_mods_to_pb(v)))
    }

    async fn get_proxy_connection(
        &self,
        _req: Request<pb::GetProxyConnectionRequest>,
    ) -> Result<Response<pb::ProxyConnection>, Status> {
        let v = blocking(&self.engine, |e| e.proxy_connection()).await?;
        Ok(Response::new(convert::proxy_connection_to_pb(v)))
    }

    async fn set_proxy_connection(
        &self,
        req: Request<pb::ProxyConnectionSettings>,
    ) -> Result<Response<pb::ProxyConnection>, Status> {
        let actor = self.actor(&req);
        let s = convert::proxy_connection_from_pb(req.into_inner());
        let v = blocking(&self.engine, move |e| e.set_proxy_connection(&actor, s)).await?;
        Ok(Response::new(convert::proxy_connection_to_pb(v)))
    }

    async fn get_pwn_fox(
        &self,
        _req: Request<pb::GetPwnFoxRequest>,
    ) -> Result<Response<pb::PwnFox>, Status> {
        let v = blocking(&self.engine, |e| e.pwnfox()).await?;
        Ok(Response::new(convert::pwnfox_to_pb(v)))
    }

    async fn set_pwn_fox(
        &self,
        req: Request<pb::PwnFoxSettings>,
    ) -> Result<Response<pb::PwnFox>, Status> {
        let actor = self.actor(&req);
        let s = convert::pwnfox_from_pb(req.into_inner());
        let v = blocking(&self.engine, move |e| e.set_pwnfox(&actor, s)).await?;
        Ok(Response::new(convert::pwnfox_to_pb(v)))
    }

    async fn get_collab_everywhere(
        &self,
        _req: Request<pb::GetCollabEverywhereRequest>,
    ) -> Result<Response<pb::CollabEverywhere>, Status> {
        let v = blocking(&self.engine, |e| e.collab_everywhere()).await?;
        Ok(Response::new(convert::collab_everywhere_to_pb(v)))
    }

    async fn set_collab_everywhere(
        &self,
        req: Request<pb::CollabEverywhereSettings>,
    ) -> Result<Response<pb::CollabEverywhere>, Status> {
        let actor = self.actor(&req);
        let s = convert::collab_everywhere_from_pb(req.into_inner());
        let v = blocking(&self.engine, move |e| e.set_collab_everywhere(&actor, s)).await?;
        Ok(Response::new(convert::collab_everywhere_to_pb(v)))
    }

    async fn get_project_defaults(
        &self,
        _req: Request<pb::GetProjectDefaultsRequest>,
    ) -> Result<Response<pb::ProjectDefaults>, Status> {
        let v = blocking(&self.engine, |e| e.project_defaults()).await?;
        Ok(Response::new(convert::project_defaults_to_pb(v)))
    }

    async fn save_project_defaults(
        &self,
        req: Request<pb::ProjectDefaultsSections>,
    ) -> Result<Response<pb::ProjectDefaults>, Status> {
        let actor = self.actor(&req);
        let s =
            convert::defaults_sections_from_pb(&req.into_inner().sections).map_err(to_status)?;
        let v = blocking(&self.engine, move |e| e.save_project_defaults(&actor, &s)).await?;
        Ok(Response::new(convert::project_defaults_to_pb(v)))
    }

    async fn clear_project_defaults(
        &self,
        req: Request<pb::ProjectDefaultsSections>,
    ) -> Result<Response<pb::ProjectDefaults>, Status> {
        let actor = self.actor(&req);
        let s =
            convert::defaults_sections_from_pb(&req.into_inner().sections).map_err(to_status)?;
        let v = blocking(&self.engine, move |e| e.clear_project_defaults(&actor, &s)).await?;
        Ok(Response::new(convert::project_defaults_to_pb(v)))
    }

    async fn get_proxy_listeners(
        &self,
        _req: Request<pb::GetProxyListenersRequest>,
    ) -> Result<Response<pb::ProxyListeners>, Status> {
        let l = blocking(&self.engine, |e| e.proxy_listeners()).await?;
        Ok(Response::new(convert::proxy_listeners_to_pb(l)))
    }

    async fn set_proxy_listeners(
        &self,
        req: Request<pb::SetProxyListenersRequest>,
    ) -> Result<Response<pb::ProxyListeners>, Status> {
        let actor = self.actor(&req);
        let list = req
            .into_inner()
            .listeners
            .into_iter()
            .map(convert::proxy_listener_from_pb)
            .collect::<Result<Vec<_>, _>>()
            .map_err(to_status)?;
        let l = self
            .engine
            .set_proxy_listeners(&actor, list)
            .await
            .map_err(to_status)?;
        Ok(Response::new(convert::proxy_listeners_to_pb(l)))
    }

    async fn get_resource_pools(
        &self,
        _req: Request<pb::GetResourcePoolsRequest>,
    ) -> Result<Response<pb::ResourcePools>, Status> {
        let p = blocking(&self.engine, |e| e.resource_pools()).await?;
        Ok(Response::new(convert::resource_pools_to_pb(p)))
    }

    async fn set_resource_pools(
        &self,
        req: Request<pb::SetResourcePoolsRequest>,
    ) -> Result<Response<pb::ResourcePools>, Status> {
        let actor = self.actor(&req);
        let list: Vec<_> = req
            .into_inner()
            .pools
            .into_iter()
            .map(convert::resource_pool_from_pb)
            .collect();
        let p = blocking(&self.engine, move |e| e.set_resource_pools(&actor, list)).await?;
        Ok(Response::new(convert::resource_pools_to_pb(p)))
    }

    async fn start_proxy_listener(
        &self,
        req: Request<pb::ProxyListenerName>,
    ) -> Result<Response<pb::ProxyListeners>, Status> {
        let actor = self.actor(&req);
        let name = req.into_inner().name;
        let l = self
            .engine
            .start_listener(&actor, &name)
            .await
            .map_err(to_status)?;
        Ok(Response::new(convert::proxy_listeners_to_pb(l)))
    }

    async fn stop_proxy_listener(
        &self,
        req: Request<pb::ProxyListenerName>,
    ) -> Result<Response<pb::ProxyListeners>, Status> {
        let actor = self.actor(&req);
        let name = req.into_inner().name;
        let l = self
            .engine
            .stop_listener(&actor, &name)
            .await
            .map_err(to_status)?;
        Ok(Response::new(convert::proxy_listeners_to_pb(l)))
    }

    async fn ca_certificate(
        &self,
        _req: Request<pb::CaCertificateRequest>,
    ) -> Result<Response<pb::CaCertificateReply>, Status> {
        let ca = self.engine.ca().map_err(to_status)?;
        Ok(Response::new(pb::CaCertificateReply {
            pem: ca.cert_pem().to_string(),
            leaf_spki_sha256: ca.leaf_spki_sha256().to_vec(),
        }))
    }

    async fn get_ca_info(
        &self,
        _req: Request<pb::GetCaInfoRequest>,
    ) -> Result<Response<pb::CaInfo>, Status> {
        let i = blocking(&self.engine, |e| e.ca_info()).await?;
        Ok(Response::new(convert::ca_info_to_pb(i)))
    }

    async fn export_ca_key(
        &self,
        req: Request<pb::ExportCaKeyRequest>,
    ) -> Result<Response<pb::ExportCaKeyReply>, Status> {
        let actor = self.actor(&req);
        let confirmed = req.into_inner().confirm;
        let (cert_pem, key_pem) =
            blocking(&self.engine, move |e| e.export_ca_key(&actor, confirmed)).await?;
        Ok(Response::new(pb::ExportCaKeyReply { cert_pem, key_pem }))
    }

    async fn import_ca(
        &self,
        req: Request<pb::ImportCaRequest>,
    ) -> Result<Response<pb::CaInfo>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let i = blocking(&self.engine, move |e| {
            e.import_ca(&actor, &r.cert_pem, &r.key_pem)
        })
        .await?;
        Ok(Response::new(convert::ca_info_to_pb(i)))
    }

    async fn regenerate_ca(
        &self,
        req: Request<pb::RegenerateCaRequest>,
    ) -> Result<Response<pb::CaInfo>, Status> {
        let actor = self.actor(&req);
        let i = blocking(&self.engine, move |e| e.regenerate_ca(&actor)).await?;
        Ok(Response::new(convert::ca_info_to_pb(i)))
    }

    async fn record_browser_launch(
        &self,
        req: Request<pb::RecordBrowserLaunchRequest>,
    ) -> Result<Response<pb::RecordBrowserLaunchReply>, Status> {
        let actor = self.writer(&req)?;
        let r = req.into_inner();
        let launch = oxytalon_core::BrowserLaunch {
            browser: r.browser,
            proxy: r.proxy,
            profile_dir: r.profile_dir,
            url: r.url,
            pid: r.pid,
            linked: r.linked,
            isolation: r.isolation,
        };
        blocking(&self.engine, move |e| {
            e.record_browser_launch(&actor, &launch)
        })
        .await?;
        Ok(Response::new(pb::RecordBrowserLaunchReply {}))
    }

    async fn report_request_sources(
        &self,
        req: Request<pb::ReportRequestSourcesRequest>,
    ) -> Result<Response<pb::ReportRequestSourcesReply>, Status> {
        let actor = self.actor(&req);
        let reports = req
            .into_inner()
            .reports
            .into_iter()
            .map(convert::source_report_from_pb)
            .collect::<Result<_, _>>()
            .map_err(to_status)?;
        let stored = blocking(&self.engine, move |e| {
            e.report_request_sources(&actor, reports)
        })
        .await?;
        Ok(Response::new(pb::ReportRequestSourcesReply {
            stored: stored as u32,
        }))
    }

    async fn report_dom_leads(
        &self,
        req: Request<pb::ReportDomLeadsRequest>,
    ) -> Result<Response<pb::ReportDomLeadsReply>, Status> {
        let actor = self.actor(&req);
        let leads = req.into_inner().leads;
        let leads = leads.into_iter().map(convert::dom_lead_from_pb).collect();
        let new = blocking(&self.engine, move |e| e.report_dom_leads(&actor, leads)).await?;
        Ok(Response::new(pb::ReportDomLeadsReply { new: new as u32 }))
    }

    type AttachBrowserStream = AskStream;

    async fn attach_browser(
        &self,
        req: Request<pb::AttachBrowserRequest>,
    ) -> Result<Response<AskStream>, Status> {
        let actor = self.actor(&req);
        let mut asks = self
            .engine
            .attach_browser(&actor, &req.into_inner().name)
            .map_err(to_status)?;
        let mut events = self.engine.subscribe();
        let (tx, out) = tokio::sync::mpsc::channel(1);
        tokio::spawn(async move {
            use tokio::sync::broadcast::error::RecvError;
            loop {
                let asked = tokio::select! {
                    a = asks.recv() => match a {
                        Some(a) => a,
                        None => break,
                    },
                    // The browser's side is gone.
                    _ = tx.closed() => break,
                    // An open stream would hold up a daemon that stops.
                    e = events.recv() => match e {
                        Ok(e) if matches!(e.kind, EventKind::ShuttingDown) => break,
                        Err(RecvError::Closed) => break,
                        _ => continue,
                    },
                };
                let ask = pb::BrowserAsk {
                    id: asked.id,
                    json: serde_json::to_string(&asked.ask).unwrap_or_default(),
                };
                if tx.send(Ok(ask)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(out),
        )))
    }

    async fn answer_browser(
        &self,
        req: Request<pb::AnswerBrowserRequest>,
    ) -> Result<Response<pb::AnswerBrowserReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        // The message of a failed parse could quote a value.
        let answer = serde_json::from_str(&r.json)
            .map_err(|_| Status::invalid_argument("the answer is not a page answer"))?;
        self.engine
            .answer_browser(&actor, r.id, answer)
            .map_err(to_status)?;
        Ok(Response::new(pb::AnswerBrowserReply {}))
    }

    type SubscribeStream = EventStream;

    async fn subscribe(
        &self,
        req: Request<pb::SubscribeRequest>,
    ) -> Result<Response<EventStream>, Status> {
        // An agent's waiting for an approval is no watching.
        let who = (!req.metadata().contains_key(ACTOR_KEY)).then(|| self.actor(&req));
        let filter = req
            .into_inner()
            .flow_query
            .map(|q| self.engine.flow_query(&q))
            .transpose()
            .map_err(to_status)?
            .map(Arc::new);
        let engine = self.engine.clone();
        let mut rx = self.engine.subscribe();
        let (tx, out) = tokio::sync::mpsc::channel(64);
        if let Some(who) = &who {
            tracing::info!(%who, "a client watches the project live");
        }
        tokio::spawn(async move {
            loop {
                let next = tokio::select! {
                    next = rx.recv() => next,
                    _ = tx.closed() => break,
                };
                let item = match next {
                    Ok(e) => {
                        if let (EventKind::FlowRecorded { id, .. }, Some(q)) = (&e.kind, &filter) {
                            let (id, q) = (*id, q.clone());
                            match blocking(&engine, move |en| en.flow_matches(&q, id)).await {
                                Ok(true) => {}
                                Ok(false) => continue,
                                Err(err) => {
                                    tracing::warn!(id, error = %err.message(), "flow filter failed; event skipped");
                                    continue;
                                }
                            }
                        }
                        let last = matches!(e.kind, EventKind::ShuttingDown);
                        if tx.send(Ok(convert::event_to_pb(e))).await.is_err() || last {
                            break;
                        }
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => pb::Event {
                        kind: Some(pb::event::Kind::Lagged(pb::Lagged { missed })),
                        ..Default::default()
                    },
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                };
                if tx.send(Ok(item)).await.is_err() {
                    break;
                }
            }
            if let Some(who) = &who {
                tracing::info!(%who, "a client stopped watching");
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(out),
        )))
    }

    async fn query_flows(
        &self,
        req: Request<pb::QueryFlowsRequest>,
    ) -> Result<Response<pb::QueryFlowsReply>, Status> {
        let r = req.into_inner();
        let (page, hidden) = blocking(&self.engine, move |e| {
            let mut page = e.list_flows(&oxytalon_core::FlowListing {
                query: &r.query,
                limit: r.limit as usize,
                after: r.after_id,
                oldest_first: r.oldest_first,
                headers: &r.headers,
                sort: &r.sort,
                by_id: r.by_id,
            })?;
            let hidden = r.hide_credentials.then(|| e.hide_in_flows(&mut page.flows));
            Ok((page, hidden))
        })
        .await?;
        let mut reply = convert::flow_page_to_pb(page);
        reply.hidden = hidden.map(convert::hidden_to_pb);
        Ok(Response::new(reply))
    }

    async fn get_flow(
        &self,
        req: Request<pb::GetFlowRequest>,
    ) -> Result<Response<pb::GetFlowReply>, Status> {
        let r = req.into_inner();
        let (flow, hidden) = blocking(&self.engine, move |e| {
            let max = r.max_bytes as usize;
            if r.hide_credentials {
                let (f, h) = e.get_flow_hidden(r.id, max, r.offset, r.decoded)?;
                return Ok((f, Some(h)));
            }
            Ok((e.get_flow_view(r.id, max, r.offset, r.decoded)?, None))
        })
        .await?;
        Ok(Response::new(pb::GetFlowReply {
            flow: Some(convert::flow_detail_to_pb(flow)),
            hidden: hidden.map(convert::hidden_to_pb),
        }))
    }

    async fn search_flow_bodies(
        &self,
        req: Request<pb::SearchFlowBodiesRequest>,
    ) -> Result<Response<pb::SearchFlowBodiesReply>, Status> {
        let spec = convert::flow_search_from_pb(req.into_inner()).map_err(to_status)?;
        let r = blocking(&self.engine, move |e| e.search_flows(&spec)).await?;
        Ok(Response::new(convert::flow_search_to_pb(r)))
    }

    async fn get_highlight_rules(
        &self,
        _req: Request<pb::GetHighlightRulesRequest>,
    ) -> Result<Response<pb::HighlightRulesReply>, Status> {
        let r = blocking(&self.engine, |e| e.highlight_rules()).await?;
        Ok(Response::new(convert::highlight_rules_to_pb(r)))
    }

    async fn set_highlight_rules(
        &self,
        req: Request<pb::SetHighlightRulesRequest>,
    ) -> Result<Response<pb::HighlightRulesReply>, Status> {
        let actor = self.actor(&req);
        let rules = req
            .into_inner()
            .rules
            .into_iter()
            .map(convert::highlight_rule_from_pb)
            .collect::<Result<Vec<_>, _>>()
            .map_err(to_status)?;
        match self
            .perform(&actor, Action::HighlightRulesSet(rules))
            .await?
        {
            Outcome::Highlight(r) => Ok(Response::new(convert::highlight_rules_to_pb(*r))),
            o => Err(unexpected(o)),
        }
    }

    async fn get_intercept_rules(
        &self,
        _req: Request<pb::GetInterceptRulesRequest>,
    ) -> Result<Response<pb::InterceptRulesReply>, Status> {
        let r = blocking(&self.engine, |e| e.intercept_rules()).await?;
        Ok(Response::new(convert::intercept_rules_to_pb(r)))
    }

    async fn set_intercept_rules(
        &self,
        req: Request<pb::InterceptRules>,
    ) -> Result<Response<pb::InterceptRulesReply>, Status> {
        let actor = self.actor(&req);
        let rules = convert::intercept_rules_from_pb(req.into_inner()).map_err(to_status)?;
        match self
            .perform(&actor, Action::InterceptRulesSet(rules))
            .await?
        {
            Outcome::InterceptRules(r) => Ok(Response::new(convert::intercept_rules_to_pb(*r))),
            o => Err(unexpected(o)),
        }
    }

    async fn skip_intercept(
        &self,
        req: Request<pb::SkipInterceptRequest>,
    ) -> Result<Response<pb::InterceptRulesReply>, Status> {
        use oxytalon_core::intercept_rules::Skip;
        use pb::skip_intercept_request::What;
        let actor = self.actor(&req);
        let skip = match req.into_inner().what {
            Some(What::Host(h)) => Skip::Host(h),
            Some(What::FileExtension(e)) => Skip::FileExtension(e),
            None => {
                return Err(to_status(Error::invalid(
                    "say what to leave alone: a host or a file extension",
                )));
            }
        };
        match self.perform(&actor, Action::InterceptSkip(skip)).await? {
            Outcome::InterceptRules(r) => Ok(Response::new(convert::intercept_rules_to_pb(*r))),
            o => Err(unexpected(o)),
        }
    }

    async fn test_highlight_rules(
        &self,
        req: Request<pb::TestHighlightRulesRequest>,
    ) -> Result<Response<pb::TestHighlightRulesReply>, Status> {
        let r = req.into_inner();
        let rules = r
            .rules
            .into_iter()
            .map(convert::highlight_rule_from_pb)
            .collect::<Result<Vec<_>, _>>()
            .map_err(to_status)?;
        let flow = r.flow_id;
        let t = blocking(&self.engine, move |e| e.test_highlight_rules(&rules, flow)).await?;
        Ok(Response::new(convert::highlight_test_to_pb(t)))
    }

    async fn list_extracts(
        &self,
        req: Request<pb::ListExtractsRequest>,
    ) -> Result<Response<pb::ListExtractsReply>, Status> {
        let r = req.into_inner();
        let values = blocking(&self.engine, move |e| {
            let mut rules = r.rules.clone();
            if let Some(g) = r.group.as_deref().map(str::trim).filter(|g| !g.is_empty()) {
                let in_group: Vec<String> = e
                    .highlight_rules()?
                    .rules
                    .into_iter()
                    .filter(|x| x.group.eq_ignore_ascii_case(g))
                    .map(|x| x.id)
                    .filter(|id| rules.is_empty() || rules.contains(id))
                    .collect();
                if in_group.is_empty() {
                    return Ok(Vec::new());
                }
                rules = in_group;
            }
            e.extracts(&oxytalon_store::ExtractQuery {
                flow: r.flow_id,
                rules: &rules,
                host: r.host.as_deref().filter(|h| !h.is_empty()),
                contains: r.contains.as_deref(),
                limit: if r.limit == 0 { 500 } else { r.limit as usize },
            })
        })
        .await?;
        Ok(Response::new(pb::ListExtractsReply {
            values: values
                .into_iter()
                .map(convert::extract_value_to_pb)
                .collect(),
        }))
    }

    async fn mark_flows(
        &self,
        req: Request<pb::MarkFlowsRequest>,
    ) -> Result<Response<pb::MarkFlowsReply>, Status> {
        let actor = self.writer(&req)?;
        let r = req.into_inner();
        let mark = oxytalon_core::FlowMark {
            highlight: r.highlight,
            comment: r.comment,
        };
        let n = blocking(&self.engine, move |e| e.mark_flows(&actor, &r.ids, &mark)).await?;
        Ok(Response::new(pb::MarkFlowsReply { marked: n as u64 }))
    }

    async fn reindex_flows(
        &self,
        req: Request<pb::ReindexFlowsRequest>,
    ) -> Result<Response<pb::ReindexFlowsReply>, Status> {
        let actor = self.writer(&req)?;
        let max = req.into_inner().max_flows as usize;
        let p = blocking(&self.engine, move |e| e.reindex_flows(&actor, max)).await?;
        Ok(Response::new(pb::ReindexFlowsReply {
            processed: p.processed,
            reindexed: p.reindexed,
            remaining: p.remaining,
        }))
    }

    async fn site_map(
        &self,
        req: Request<pb::SiteMapRequest>,
    ) -> Result<Response<pb::SiteMapReply>, Status> {
        let r = req.into_inner();
        let page = blocking(&self.engine, move |e| {
            let host = (!r.host.trim().is_empty()).then_some(r.host.as_str());
            e.site_map(
                &r.filter,
                host,
                &r.under,
                r.depth as usize,
                r.limit as usize,
                r.after.clone(),
                r.max_flows as usize,
            )
        })
        .await?;
        Ok(Response::new(convert::site_map_to_pb(page)))
    }

    async fn get_intercept(
        &self,
        req: Request<pb::GetInterceptRequest>,
    ) -> Result<Response<pb::InterceptSettings>, Status> {
        let actor = self.actor(&req);
        let of = whose(&req.get_ref().person);
        let r = self.engine.intercept_settings_of(&actor, of);
        Ok(Response::new(convert::intercept_settings_to_pb(
            r.map_err(to_status)?,
        )))
    }

    async fn set_intercept(
        &self,
        req: Request<pb::InterceptSettings>,
    ) -> Result<Response<pb::InterceptSettings>, Status> {
        let actor = self.actor(&req);
        // Agents ask first, for the one they have: their person's, or the
        // shared one by whichever name.
        let own = match (&actor, req.get_ref().person.as_deref()) {
            (Origin::Agent(_), None) => true,
            (Origin::Agent(_), Some(p)) => p == actor.person().unwrap_or_default(),
            _ => false,
        };
        if !own {
            let actor = self.writer(&req)?;
            let mut s = req.into_inner();
            let person = s.person.take();
            let r = blocking(&self.engine, move |e| {
                let settings = convert::intercept_settings_from_pb(s);
                e.set_intercept_of(&actor, whose(&person), settings)
            });
            return Ok(Response::new(convert::intercept_settings_to_pb(r.await?)));
        }
        let settings = convert::intercept_settings_from_pb(req.into_inner());
        match self.perform(&actor, Action::InterceptSet(settings)).await? {
            Outcome::Intercept(s) => {
                let of = actor.person().map(str::to_string);
                Ok(Response::new(convert::intercept_settings_to_pb((of, s))))
            }
            o => Err(unexpected(o)),
        }
    }

    async fn list_intercepted(
        &self,
        req: Request<pb::ListInterceptedRequest>,
    ) -> Result<Response<pb::ListInterceptedReply>, Status> {
        let actor = self.actor(&req);
        let of = whose(&req.get_ref().person);
        let items = self.engine.intercepted_of(&actor, of).map_err(to_status)?;
        Ok(Response::new(pb::ListInterceptedReply {
            items: items.into_iter().map(convert::held_item_to_pb).collect(),
        }))
    }

    async fn get_intercepted(
        &self,
        req: Request<pb::GetInterceptedRequest>,
    ) -> Result<Response<pb::InterceptedItem>, Status> {
        let r = req.into_inner();
        let item = blocking(&self.engine, move |e| {
            e.intercepted_item_view(r.id, r.decoded)
        })
        .await?;
        Ok(Response::new(convert::held_item_to_pb(item)))
    }

    async fn forward_intercepted(
        &self,
        req: Request<pb::ForwardInterceptedRequest>,
    ) -> Result<Response<pb::InterceptedItem>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let action = Action::InterceptForward {
            id: r.id,
            raw: r.raw,
            update_content_length: r.update_content_length,
            decoded: r.decoded,
            hold_response: r.hold_response,
        };
        match self.perform(&actor, action).await? {
            Outcome::Released(item) => Ok(Response::new(convert::held_item_to_pb(item))),
            o => Err(unexpected(o)),
        }
    }

    async fn drop_intercepted(
        &self,
        req: Request<pb::DropInterceptedRequest>,
    ) -> Result<Response<pb::InterceptedItem>, Status> {
        let actor = self.actor(&req);
        let id = req.into_inner().id;
        match self.perform(&actor, Action::InterceptDrop { id }).await? {
            Outcome::Released(item) => Ok(Response::new(convert::held_item_to_pb(item))),
            o => Err(unexpected(o)),
        }
    }

    async fn release_intercepted(
        &self,
        req: Request<pb::ReleaseInterceptedRequest>,
    ) -> Result<Response<pb::ReleaseInterceptedReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        if r.all != r.ids.is_empty() || (r.person.is_some() && !r.all) {
            return Err(to_status(Error::invalid(
                "name the held messages, or ask for all of them (of one person)",
            )));
        }
        // Fixed here, so an approval covers what was held when it was asked.
        let ids = match r.all {
            true => {
                let held = self.engine.intercepted_of(&actor, whose(&r.person));
                held.map_err(to_status)?.iter().map(|i| i.id).collect()
            }
            false => r.ids,
        };
        if ids.is_empty() {
            return Ok(Response::new(pb::ReleaseInterceptedReply::default()));
        }
        let action = Action::InterceptRelease { ids, drop: r.drop };
        match self.perform(&actor, action).await? {
            Outcome::ReleasedMany(r) => Ok(Response::new(pb::ReleaseInterceptedReply {
                released: r.released,
                gone: r.gone,
            })),
            o => Err(unexpected(o)),
        }
    }

    async fn list_match_replace_rules(
        &self,
        _req: Request<pb::ListMatchReplaceRulesRequest>,
    ) -> Result<Response<pb::MatchReplaceRules>, Status> {
        let rules = blocking(&self.engine, |e| e.match_replace_rules()).await?;
        Ok(Response::new(convert::rules_to_pb(rules)))
    }

    async fn list_match_replace_presets(
        &self,
        _req: Request<pb::ListMatchReplacePresetsRequest>,
    ) -> Result<Response<pb::MatchReplacePresets>, Status> {
        let presets = blocking(&self.engine, |e| e.match_replace_presets()).await?;
        Ok(Response::new(pb::MatchReplacePresets {
            presets: presets
                .into_iter()
                .map(|p| pb::MatchReplacePreset {
                    id: p.id.into(),
                    title: p.title.into(),
                    description: p.description.into(),
                    rule: Some(convert::rule_spec_to_pb(p.rule)),
                })
                .collect(),
        }))
    }

    async fn test_match_replace_rule(
        &self,
        req: Request<pb::TestMatchReplaceRuleRequest>,
    ) -> Result<Response<pb::TestMatchReplaceRuleReply>, Status> {
        let r = req.into_inner();
        let mut spec = convert::rule_spec_from_pb(r.spec.unwrap_or_default()).map_err(to_status)?;
        let flow = r.flow_id;
        let t = blocking(&self.engine, move |e| {
            spec.validate()?;
            e.test_match_replace_rule(&spec, flow)
        })
        .await?;
        Ok(Response::new(convert::rule_test_to_pb(t)))
    }

    async fn add_match_replace_rule(
        &self,
        req: Request<pb::MatchReplaceRuleSpec>,
    ) -> Result<Response<pb::MatchReplaceRule>, Status> {
        let actor = self.actor(&req);
        let spec = convert::rule_spec_from_pb(req.into_inner()).map_err(to_status)?;
        match self.perform(&actor, Action::RuleAdd(spec)).await? {
            Outcome::Rule(rule) => Ok(Response::new(convert::rule_to_pb(rule))),
            o => Err(unexpected(o)),
        }
    }

    async fn update_match_replace_rule(
        &self,
        req: Request<pb::UpdateMatchReplaceRuleRequest>,
    ) -> Result<Response<pb::MatchReplaceRule>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let spec = convert::rule_spec_from_pb(r.spec.unwrap_or_default()).map_err(to_status)?;
        match self
            .perform(&actor, Action::RuleUpdate { id: r.id, spec })
            .await?
        {
            Outcome::Rule(rule) => Ok(Response::new(convert::rule_to_pb(rule))),
            o => Err(unexpected(o)),
        }
    }

    async fn move_match_replace_rule(
        &self,
        req: Request<pb::MoveMatchReplaceRuleRequest>,
    ) -> Result<Response<pb::MatchReplaceRules>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let action = Action::RuleMove {
            id: r.id,
            position: r.position,
        };
        match self.perform(&actor, action).await? {
            Outcome::Rules { rules } => Ok(Response::new(convert::rules_to_pb(rules))),
            o => Err(unexpected(o)),
        }
    }

    async fn delete_match_replace_rule(
        &self,
        req: Request<pb::DeleteMatchReplaceRuleRequest>,
    ) -> Result<Response<pb::DeleteMatchReplaceRuleReply>, Status> {
        let actor = self.actor(&req);
        let id = req.into_inner().id;
        match self.perform(&actor, Action::RuleDelete { id }).await? {
            Outcome::RuleDeleted { .. } => Ok(Response::new(pb::DeleteMatchReplaceRuleReply {})),
            o => Err(unexpected(o)),
        }
    }

    async fn list_ws_match_replace_rules(
        &self,
        _req: Request<pb::ListWsMatchReplaceRulesRequest>,
    ) -> Result<Response<pb::WsMatchReplaceRules>, Status> {
        let rules = blocking(&self.engine, |e| e.ws_match_replace_rules()).await?;
        Ok(Response::new(convert::ws_rules_to_pb(rules)))
    }

    async fn add_ws_match_replace_rule(
        &self,
        req: Request<pb::WsMatchReplaceRuleSpec>,
    ) -> Result<Response<pb::WsMatchReplaceRule>, Status> {
        let actor = self.actor(&req);
        let spec = convert::ws_rule_spec_from_pb(req.into_inner()).map_err(to_status)?;
        match self.perform(&actor, Action::WsRuleAdd(spec)).await? {
            Outcome::WsRule(rule) => Ok(Response::new(convert::ws_rule_to_pb(rule))),
            o => Err(unexpected(o)),
        }
    }

    async fn update_ws_match_replace_rule(
        &self,
        req: Request<pb::UpdateWsMatchReplaceRuleRequest>,
    ) -> Result<Response<pb::WsMatchReplaceRule>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let spec = convert::ws_rule_spec_from_pb(r.spec.unwrap_or_default()).map_err(to_status)?;
        match self
            .perform(&actor, Action::WsRuleUpdate { id: r.id, spec })
            .await?
        {
            Outcome::WsRule(rule) => Ok(Response::new(convert::ws_rule_to_pb(rule))),
            o => Err(unexpected(o)),
        }
    }

    async fn move_ws_match_replace_rule(
        &self,
        req: Request<pb::MoveWsMatchReplaceRuleRequest>,
    ) -> Result<Response<pb::WsMatchReplaceRules>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let action = Action::WsRuleMove {
            id: r.id,
            position: r.position,
        };
        match self.perform(&actor, action).await? {
            Outcome::WsRules { rules } => Ok(Response::new(convert::ws_rules_to_pb(rules))),
            o => Err(unexpected(o)),
        }
    }

    async fn delete_ws_match_replace_rule(
        &self,
        req: Request<pb::DeleteWsMatchReplaceRuleRequest>,
    ) -> Result<Response<pb::DeleteWsMatchReplaceRuleReply>, Status> {
        let actor = self.actor(&req);
        let id = req.into_inner().id;
        match self.perform(&actor, Action::WsRuleDelete { id }).await? {
            Outcome::WsRuleDeleted { .. } => {
                Ok(Response::new(pb::DeleteWsMatchReplaceRuleReply {}))
            }
            o => Err(unexpected(o)),
        }
    }

    async fn create_replay_session(
        &self,
        req: Request<pb::CreateReplaySessionRequest>,
    ) -> Result<Response<pb::ReplaySessionReply>, Status> {
        use pb::create_replay_session_request::Source;
        let actor = self.actor(&req);
        let r = req.into_inner();
        let name = (!r.name.is_empty()).then_some(r.name);
        let source = match r.source {
            Some(Source::Text(text)) => ReplayCreateSource::Text(text),
            Some(Source::FlowId(id)) => ReplayCreateSource::Build(ReplaySource::Flow(id)),
            Some(Source::Raw(raw)) => ReplayCreateSource::Build(ReplaySource::Raw {
                url: raw.url,
                request: raw.request,
                sni: raw.sni,
                http_version: raw
                    .http_version
                    .as_deref()
                    .map(convert::http_version_from_str)
                    .transpose()
                    .map_err(to_status)?,
            }),
            None => {
                return Err(to_status(Error::invalid(
                    "give a source: a flow id, a raw request with a target URL, or a URL or \
                     curl command as text",
                )));
            }
        };
        let action = Action::ReplayCreate {
            name,
            source,
            collection: r.collection,
        };
        match self.perform(&actor, action).await? {
            Outcome::ReplaySaved { session, notes } => Ok(Response::new(pb::ReplaySessionReply {
                session: Some(convert::replay_session_to_pb(*session)),
                notes,
            })),
            o => Err(unexpected(o)),
        }
    }

    async fn list_replay_sessions(
        &self,
        _req: Request<pb::ListReplaySessionsRequest>,
    ) -> Result<Response<pb::ListReplaySessionsReply>, Status> {
        let sessions = blocking(&self.engine, |e| e.list_replay_sessions()).await?;
        Ok(Response::new(pb::ListReplaySessionsReply {
            sessions: sessions
                .into_iter()
                .map(convert::replay_session_to_pb)
                .collect(),
        }))
    }

    async fn get_replay_session(
        &self,
        req: Request<pb::GetReplaySessionRequest>,
    ) -> Result<Response<pb::GetReplaySessionReply>, Status> {
        let r = req.into_inner();
        let d = blocking(&self.engine, move |e| e.get_replay_session(&r.session)).await?;
        Ok(Response::new(pb::GetReplaySessionReply {
            session: Some(convert::replay_session_to_pb(d.session)),
            sends: d
                .sends
                .into_iter()
                .map(convert::replay_send_to_pb)
                .collect(),
        }))
    }

    async fn update_replay_session(
        &self,
        req: Request<pb::UpdateReplaySessionRequest>,
    ) -> Result<Response<pb::ReplaySessionReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let edit = ReplayEdit {
            name: r.name,
            request: r.request,
            url: r.url,
            sni: r.sni.map(|s| (!s.is_empty()).then_some(s)),
            http_version: r
                .http_version
                .as_deref()
                .map(convert::http_version_from_str)
                .transpose()
                .map_err(to_status)?,
            settings: if r.reset_settings {
                Some(None)
            } else {
                r.settings
                    .map(convert::replay_settings_from_pb)
                    .transpose()
                    .map_err(to_status)?
                    .map(Some)
            },
            collection: r.collection,
            note: r.note,
        };
        let action = Action::ReplayUpdate {
            session: r.session,
            edit: Box::new(edit),
        };
        match self.perform(&actor, action).await? {
            Outcome::ReplaySaved { session, .. } => Ok(Response::new(pb::ReplaySessionReply {
                session: Some(convert::replay_session_to_pb(*session)),
                ..Default::default()
            })),
            o => Err(unexpected(o)),
        }
    }

    async fn delete_replay_session(
        &self,
        req: Request<pb::DeleteReplaySessionRequest>,
    ) -> Result<Response<pb::ReplaySessionReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let action = Action::ReplayDelete { session: r.session };
        match self.perform(&actor, action).await? {
            Outcome::ReplayDeleted(session) => Ok(Response::new(pb::ReplaySessionReply {
                session: Some(convert::replay_session_to_pb(session)),
                ..Default::default()
            })),
            o => Err(unexpected(o)),
        }
    }

    async fn list_closed_replay_sessions(
        &self,
        _req: Request<pb::ListReplaySessionsRequest>,
    ) -> Result<Response<pb::ListReplaySessionsReply>, Status> {
        let closed = blocking(&self.engine, |e| e.closed_replay_sessions()).await?;
        Ok(Response::new(pb::ListReplaySessionsReply {
            sessions: closed
                .into_iter()
                .map(|c| pb::ReplaySession {
                    closed_ms: Some(c.closed_ms),
                    ..convert::replay_session_to_pb(c.session)
                })
                .collect(),
        }))
    }

    async fn reopen_replay_session(
        &self,
        req: Request<pb::ReopenReplaySessionRequest>,
    ) -> Result<Response<pb::ReplaySessionReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let action = Action::ReplayReopen { session: r.session };
        match self.perform(&actor, action).await? {
            Outcome::ReplayReopened(session) => Ok(Response::new(pb::ReplaySessionReply {
                session: Some(convert::replay_session_to_pb(session)),
                ..Default::default()
            })),
            o => Err(unexpected(o)),
        }
    }

    async fn forget_closed_replay_sessions(
        &self,
        req: Request<pb::ForgetClosedReplaySessionsRequest>,
    ) -> Result<Response<pb::ForgetClosedReplaySessionsReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        if r.all == (r.id != 0) {
            return Err(Status::invalid_argument(
                "name one closed replay session, or all of them",
            ));
        }
        let id = (!r.all).then_some(r.id);
        let n = blocking(&self.engine, move |e| {
            e.forget_closed_replay_sessions(&actor, id)
        })
        .await?;
        Ok(Response::new(pb::ForgetClosedReplaySessionsReply {
            forgotten: n as u32,
        }))
    }

    async fn send_replay(
        &self,
        req: Request<pb::SendReplayRequest>,
    ) -> Result<Response<pb::SendReplayReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let opts = ReplaySendOptions {
            transform: r.transform,
            update_content_length: r.update_content_length,
            timeout: (r.timeout_ms != 0).then(|| Duration::from_millis(r.timeout_ms.into())),
            max_bytes: r.max_bytes as usize,
            session: convert::session_sel_from_pb(r.session_profile),
            settings: r
                .settings
                .map(convert::replay_settings_from_pb)
                .transpose()
                .map_err(to_status)?,
        };
        let action = Action::ReplaySend {
            session: r.session,
            opts,
            snapshot: None,
        };
        match self.perform(&actor, action).await? {
            Outcome::ReplaySent(result) => Ok(Response::new(convert::send_result_to_pb(*result))),
            o => Err(unexpected(o)),
        }
    }

    async fn get_replay_defaults(
        &self,
        _req: Request<pb::GetReplayDefaultsRequest>,
    ) -> Result<Response<pb::ReplayDefaultsReply>, Status> {
        let s = blocking(&self.engine, |e| e.replay_defaults()).await?;
        Ok(Response::new(pb::ReplayDefaultsReply {
            settings: Some(convert::replay_settings_to_pb(s)),
        }))
    }

    async fn set_replay_defaults(
        &self,
        req: Request<pb::SetReplayDefaultsRequest>,
    ) -> Result<Response<pb::ReplayDefaultsReply>, Status> {
        let actor = self.actor(&req);
        let s = req
            .into_inner()
            .settings
            .ok_or_else(|| to_status(Error::invalid("give the settings")))?;
        let s = convert::replay_settings_from_pb(s).map_err(to_status)?;
        let action = Action::ReplayDefaultsSet(Box::new(s));
        match self.perform(&actor, action).await? {
            Outcome::ReplayDefaults(s) => Ok(Response::new(pb::ReplayDefaultsReply {
                settings: Some(convert::replay_settings_to_pb(*s)),
            })),
            o => Err(unexpected(o)),
        }
    }

    async fn diff_flows(
        &self,
        req: Request<pb::DiffFlowsRequest>,
    ) -> Result<Response<pb::DiffFlowsReply>, Status> {
        let r = req.into_inner();
        let side = if r.request {
            DiffSide::Request
        } else {
            DiffSide::Response
        };
        let diff = blocking(&self.engine, move |e| {
            e.diff_flows_with(r.a, r.b, side, r.raw)
        })
        .await?;
        Ok(Response::new(convert::flow_diff_to_pb(diff)))
    }

    async fn get_agent_policy(
        &self,
        _req: Request<pb::GetAgentPolicyRequest>,
    ) -> Result<Response<pb::AgentPolicy>, Status> {
        Ok(Response::new(convert::agent_policy_to_pb(
            self.engine.agent_policy(),
        )))
    }

    async fn set_agent_policy(
        &self,
        req: Request<pb::SetAgentPolicyRequest>,
    ) -> Result<Response<pb::AgentPolicy>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let mode = r
            .mode
            .as_deref()
            .map(PolicyMode::parse)
            .transpose()
            .map_err(to_status)?;
        let v = blocking(&self.engine, move |e| {
            if let Some(d) = &r.import_dir {
                e.set_agent_import_dir(&actor, Some(d))?;
            }
            if r.import_dir.is_some() && mode.is_none() && r.max_requests_per_hour.is_none() {
                return Ok(e.agent_policy());
            }
            e.set_agent_policy(&actor, mode, r.max_requests_per_hour)
        })
        .await?;
        Ok(Response::new(convert::agent_policy_to_pb(v)))
    }

    async fn list_accounts(
        &self,
        _req: Request<pb::ListAccountsRequest>,
    ) -> Result<Response<pb::Accounts>, Status> {
        let project = self.engine.status().map_err(to_status)?.project;
        let doors = self.doors.clone();
        let accounts = blocking(&self.engine, move |e| {
            let list = e.accounts();
            Ok(list.iter().map(|a| doors.to_pb(&project, a)).collect())
        })
        .await?;
        Ok(Response::new(pb::Accounts { accounts }))
    }

    async fn allow_account(
        &self,
        req: Request<pb::AllowAccountRequest>,
    ) -> Result<Response<pb::Account>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let role = oxytalon_core::accounts::Role::parse(&r.role).map_err(to_status)?;
        let a = blocking(&self.engine, move |e| {
            if r.person.is_empty() {
                return e.allow_account(&actor, &r.account, role, &r.name);
            }
            if role != oxytalon_core::accounts::Role::Agent {
                return Err(Error::invalid("only an agent works for a person"));
            }
            e.allow_agent_of(&actor, &r.account, &r.name, &r.person)
        })
        .await?;
        self.doors.settled(&a).await;
        let project = self.engine.status().map_err(to_status)?.project;
        let doors = self.doors.clone();
        let p = blocking(&self.engine, move |_| Ok(doors.to_pb(&project, &a))).await?;
        Ok(Response::new(p))
    }

    async fn remove_account(
        &self,
        req: Request<pb::RemoveAccountRequest>,
    ) -> Result<Response<pb::Account>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let a = blocking(&self.engine, move |e| e.remove_account(&actor, &r.account)).await?;
        Ok(Response::new(pb::Account {
            account: a.account,
            id: a.id,
            role: a.role.as_str().into(),
            name: a.name,
            person: a.person.unwrap_or_default(),
            ..Default::default()
        }))
    }

    async fn change_account_hosts(
        &self,
        req: Request<pb::ChangeAccountHostsRequest>,
    ) -> Result<Response<pb::Account>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let project = self.engine.status().map_err(to_status)?.project;
        let doors = self.doors.clone();
        let p = blocking(&self.engine, move |e| {
            let limits = r.limits.into_iter().collect();
            let a = e.change_hosts_and_limits(&actor, &r.account, &r.add, &r.remove, &limits)?;
            Ok(doors.to_pb(&project, &a))
        })
        .await?;
        Ok(Response::new(p))
    }

    async fn stop_agents(
        &self,
        req: Request<pb::StopAgentsRequest>,
    ) -> Result<Response<pb::AgentPolicy>, Status> {
        let actor = self.actor(&req);
        let reason = req.into_inner().reason;
        let v = blocking(&self.engine, move |e| e.stop_agents(&actor, &reason)).await?;
        Ok(Response::new(convert::agent_policy_to_pb(v)))
    }

    async fn resume_agents(
        &self,
        req: Request<pb::ResumeAgentsRequest>,
    ) -> Result<Response<pb::AgentPolicy>, Status> {
        let actor = self.actor(&req);
        let v = blocking(&self.engine, move |e| e.resume_agents(&actor)).await?;
        Ok(Response::new(convert::agent_policy_to_pb(v)))
    }

    async fn list_approvals(
        &self,
        req: Request<pb::ListApprovalsRequest>,
    ) -> Result<Response<pb::ListApprovalsReply>, Status> {
        let actor = self.actor(&req);
        let pending_only = req.into_inner().pending_only;
        Ok(Response::new(pb::ListApprovalsReply {
            approvals: self
                .engine
                .approvals(pending_only)
                .into_iter()
                .map(|a| approval_for(&actor, a))
                .collect(),
        }))
    }

    async fn get_approval(
        &self,
        req: Request<pb::GetApprovalRequest>,
    ) -> Result<Response<pb::Approval>, Status> {
        let actor = self.actor(&req);
        let a = self
            .engine
            .approval(req.into_inner().id)
            .map_err(to_status)?;
        Ok(Response::new(approval_for(&actor, a)))
    }

    async fn approve(
        &self,
        req: Request<pb::ApproveRequest>,
    ) -> Result<Response<pb::Approval>, Status> {
        let actor = self.actor(&req);
        let id = req.into_inner().id;
        let a = self.engine.approve(&actor, id).await.map_err(to_status)?;
        Ok(Response::new(convert::approval_to_pb(a)))
    }

    async fn reject(
        &self,
        req: Request<pb::RejectRequest>,
    ) -> Result<Response<pb::Approval>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let a = blocking(&self.engine, move |e| e.reject(&actor, r.id, &r.reason)).await?;
        Ok(Response::new(convert::approval_to_pb(a)))
    }

    async fn list_session_profiles(
        &self,
        _req: Request<pb::ListSessionProfilesRequest>,
    ) -> Result<Response<pb::ListSessionProfilesReply>, Status> {
        let profiles = blocking(&self.engine, |e| e.list_sessions()).await?;
        Ok(Response::new(pb::ListSessionProfilesReply {
            profiles: profiles.into_iter().map(convert::session_to_pb).collect(),
        }))
    }

    async fn get_session_profile(
        &self,
        req: Request<pb::GetSessionProfileRequest>,
    ) -> Result<Response<pb::SessionProfile>, Status> {
        let r = req.into_inner();
        let p = blocking(&self.engine, move |e| e.get_session(&r.profile)).await?;
        Ok(Response::new(convert::session_to_pb(p)))
    }

    async fn create_session_profile(
        &self,
        req: Request<pb::CreateSessionProfileRequest>,
    ) -> Result<Response<pb::SessionProfile>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        self.session_change(&actor, r.name, SessionChange::Create)
            .await
    }

    async fn delete_session_profile(
        &self,
        req: Request<pb::DeleteSessionProfileRequest>,
    ) -> Result<Response<pb::SessionProfile>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        self.session_change(&actor, r.profile, SessionChange::Delete)
            .await
    }

    async fn update_session_profile(
        &self,
        req: Request<pb::UpdateSessionProfileRequest>,
    ) -> Result<Response<pb::SessionProfile>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let change = convert::session_change_from_pb(r.change).map_err(to_status)?;
        self.session_change(&actor, r.profile, change).await
    }

    async fn run_session_macro(
        &self,
        req: Request<pb::RunSessionMacroRequest>,
    ) -> Result<Response<pb::RunSessionMacroReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let action = Action::SessionMacroRun {
            profile: r.profile,
            macro_name: r.r#macro,
            snapshot: None,
        };
        match self.perform(&actor, action).await? {
            Outcome::MacroRun(run) => Ok(Response::new(convert::macro_run_to_pb(*run))),
            o => Err(unexpected(o)),
        }
    }

    async fn run_session_check(
        &self,
        req: Request<pb::RunSessionCheckRequest>,
    ) -> Result<Response<pb::RunSessionCheckReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let action = Action::SessionCheckRun {
            profile: r.profile,
            relogin: r.relogin,
            snapshot: None,
        };
        match self.perform(&actor, action).await? {
            Outcome::CheckRun(run) => Ok(Response::new(convert::check_run_to_pb(*run))),
            o => Err(unexpected(o)),
        }
    }

    async fn fetch_session_token(
        &self,
        req: Request<pb::GetSessionProfileRequest>,
    ) -> Result<Response<pb::SessionProfile>, Status> {
        let actor = self.actor(&req);
        let profile = req.into_inner().profile;
        let p = self
            .engine
            .fetch_session_token(&actor, &profile)
            .await
            .map_err(to_status)?;
        Ok(Response::new(convert::session_to_pb(p)))
    }

    async fn list_session_flows(
        &self,
        req: Request<pb::ListSessionFlowsRequest>,
    ) -> Result<Response<pb::ListSessionFlowsReply>, Status> {
        let id = req.into_inner().flow_id;
        let links = blocking(&self.engine, move |e| e.session_flow_links(id)).await?;
        Ok(Response::new(pb::ListSessionFlowsReply {
            links: links.into_iter().map(convert::session_link_to_pb).collect(),
        }))
    }

    async fn start_fuzz(
        &self,
        req: Request<pb::StartFuzzRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::fuzz_spec_from_pb(r).map_err(to_status)?;
        if dry_run {
            let job = blocking(&self.engine, move |e| e.preview_fuzz(&actor, &spec)).await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::FuzzStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn start_race(
        &self,
        req: Request<pb::StartRaceRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::race_spec_from_pb(r).map_err(to_status)?;
        if dry_run {
            let job = blocking(&self.engine, move |e| e.preview_race(&actor, &spec)).await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::RaceStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn start_script_attack(
        &self,
        req: Request<pb::StartScriptAttackRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::script_spec_from_pb(r).map_err(to_status)?;
        if dry_run {
            let job = blocking(&self.engine, move |e| e.preview_script(&actor, &spec)).await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::ScriptAttackStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn check_templates(
        &self,
        req: Request<pb::CheckTemplatesRequest>,
    ) -> Result<Response<pb::CheckTemplatesReply>, Status> {
        let actor = self.actor(&req);
        let paths = convert::template_paths_from_pb(&req.into_inner().paths);
        let c = self
            .engine
            .check_templates(&actor, paths)
            .await
            .map_err(to_status)?;
        Ok(Response::new(convert::template_check_to_pb(c)))
    }

    async fn list_templates(
        &self,
        req: Request<pb::ListTemplatesRequest>,
    ) -> Result<Response<pb::ListTemplatesReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dirs = convert::template_paths_from_pb(&r.dirs);
        let filter = convert::template_filter_from_pb(r.filter).map_err(to_status)?;
        let l = self
            .engine
            .list_templates(&actor, &dirs, &filter, r.limit as usize)
            .await
            .map_err(to_status)?;
        Ok(Response::new(convert::template_listing_to_pb(l)))
    }

    async fn start_template_scan(
        &self,
        req: Request<pb::StartTemplateScanRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::template_scan_spec_from_pb(r).map_err(to_status)?;
        if dry_run {
            let job = self
                .engine
                .preview_template_scan(&actor, &spec)
                .await
                .map_err(to_status)?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::TemplateScanStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn get_network_settings(
        &self,
        _req: Request<pb::GetNetworkSettingsRequest>,
    ) -> Result<Response<pb::NetworkSettings>, Status> {
        let s = blocking(&self.engine, |e| e.network_settings()).await?;
        Ok(Response::new(convert::network_settings_to_pb(s)))
    }

    async fn set_host_overrides(
        &self,
        req: Request<pb::SetHostOverridesRequest>,
    ) -> Result<Response<pb::NetworkSettings>, Status> {
        let actor = self.actor(&req);
        let hosts = convert::host_overrides_from_pb(req.into_inner().hosts).map_err(to_status)?;
        let s = blocking(&self.engine, move |e| e.set_host_overrides(&actor, hosts)).await?;
        Ok(Response::new(convert::network_settings_to_pb(s)))
    }

    async fn set_upstream_proxies(
        &self,
        req: Request<pb::SetUpstreamProxiesRequest>,
    ) -> Result<Response<pb::NetworkSettings>, Status> {
        let actor = self.actor(&req);
        let rules = convert::upstream_rules_from_pb(req.into_inner().rules);
        let s = blocking(&self.engine, move |e| e.set_upstream_proxies(&actor, rules)).await?;
        Ok(Response::new(convert::network_settings_to_pb(s)))
    }

    async fn set_tls_passthrough(
        &self,
        req: Request<pb::SetTlsPassthroughRequest>,
    ) -> Result<Response<pb::NetworkSettings>, Status> {
        let actor = self.actor(&req);
        let rules = req.into_inner().rules;
        let s = blocking(&self.engine, move |e| e.set_tls_passthrough(&actor, rules)).await?;
        Ok(Response::new(convert::network_settings_to_pb(s)))
    }

    async fn add_client_certificate(
        &self,
        req: Request<pb::AddClientCertificateRequest>,
    ) -> Result<Response<pb::NetworkSettings>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let s = blocking(&self.engine, move |e| {
            e.add_client_cert(&actor, &r.host, &r.cert_pem, &r.key_pem)
        })
        .await?;
        Ok(Response::new(convert::network_settings_to_pb(s)))
    }

    async fn remove_client_certificate(
        &self,
        req: Request<pb::RemoveClientCertificateRequest>,
    ) -> Result<Response<pb::NetworkSettings>, Status> {
        let actor = self.actor(&req);
        let host = req.into_inner().host;
        let s = blocking(&self.engine, move |e| e.remove_client_cert(&actor, &host)).await?;
        Ok(Response::new(convert::network_settings_to_pb(s)))
    }

    async fn get_template_settings(
        &self,
        _req: Request<pb::GetTemplateSettingsRequest>,
    ) -> Result<Response<pb::TemplateSettings>, Status> {
        let s = blocking(&self.engine, |e| e.template_settings()).await?;
        Ok(Response::new(convert::template_settings_to_pb(s)))
    }

    async fn set_template_settings(
        &self,
        req: Request<pb::SetTemplateSettingsRequest>,
    ) -> Result<Response<pb::TemplateSettings>, Status> {
        let actor = self.actor(&req);
        let dirs = convert::template_paths_from_pb(&req.into_inner().dirs);
        match self
            .perform(&actor, Action::TemplateDirsSet { dirs })
            .await?
        {
            Outcome::TemplateSettings(s) => Ok(Response::new(convert::template_settings_to_pb(*s))),
            o => Err(unexpected(o)),
        }
    }

    async fn get_wordlist_settings(
        &self,
        _req: Request<pb::GetWordlistSettingsRequest>,
    ) -> Result<Response<pb::WordlistSettings>, Status> {
        let s = blocking(&self.engine, |e| e.wordlist_settings()).await?;
        Ok(Response::new(convert::wordlist_settings_to_pb(s)))
    }

    async fn set_wordlist_settings(
        &self,
        req: Request<pb::SetWordlistSettingsRequest>,
    ) -> Result<Response<pb::WordlistSettings>, Status> {
        let actor = self.actor(&req);
        let dirs = convert::template_paths_from_pb(&req.into_inner().dirs);
        let s = blocking(&self.engine, move |e| e.set_wordlist_dirs(&actor, dirs)).await?;
        Ok(Response::new(convert::wordlist_settings_to_pb(s)))
    }

    async fn configure_oast(
        &self,
        req: Request<pb::ConfigureOastRequest>,
    ) -> Result<Response<pb::OastSettings>, Status> {
        let actor = self.actor(&req);
        let (config, token) = convert::oast_config_from_pb(req.into_inner()).map_err(to_status)?;
        let s = blocking(&self.engine, move |e| {
            e.configure_oast(&actor, config, token)
        })
        .await?;
        Ok(Response::new(convert::oast_settings_to_pb(s)))
    }

    async fn oast_status(
        &self,
        req: Request<pb::OastStatusRequest>,
    ) -> Result<Response<pb::OastStatusReply>, Status> {
        let s = self
            .engine
            .oast_status(req.into_inner().sample)
            .await
            .map_err(to_status)?;
        Ok(Response::new(convert::oast_status_to_pb(s)))
    }

    async fn oast_register(
        &self,
        req: Request<pb::OastRegisterRequest>,
    ) -> Result<Response<pb::OastProbe>, Status> {
        let actor = self.writer(&req)?;
        let p = self.engine.oast_register(&actor).await.map_err(to_status)?;
        Ok(Response::new(convert::oast_probe_to_pb(p)))
    }

    async fn oast_new_payload(
        &self,
        req: Request<pb::OastNewPayloadRequest>,
    ) -> Result<Response<pb::OastPayloadReply>, Status> {
        let actor = self.writer(&req)?;
        let r = req.into_inner();
        let spec = oxytalon_core::collaborator::OastPayloadSpec {
            label: r.label,
            note: r.note,
            flow_id: r.flow_id,
            job_id: r.job_id,
            finding_id: r.finding_id,
        };
        let p = self
            .engine
            .oast_new_payload(&actor, spec)
            .await
            .map_err(to_status)?;
        Ok(Response::new(pb::OastPayloadReply {
            payload_json: serde_json::to_string(&p).unwrap_or_default(),
        }))
    }

    async fn oast_get_payload(
        &self,
        req: Request<pb::OastGetPayloadRequest>,
    ) -> Result<Response<pb::OastPayloadReply>, Status> {
        let id = req.into_inner().id;
        let p = blocking(&self.engine, move |e| e.oast_payload(&id)).await?;
        Ok(Response::new(pb::OastPayloadReply {
            payload_json: serde_json::to_string(&p).unwrap_or_default(),
        }))
    }

    async fn oast_list_payloads(
        &self,
        req: Request<pb::OastListPayloadsRequest>,
    ) -> Result<Response<pb::OastListPayloadsReply>, Status> {
        let r = req.into_inner();
        let f = oxytalon_core::collaborator::OastPayloadFilter {
            job_id: r.job_id,
            flow_id: r.flow_id,
            finding_id: r.finding_id,
            source: r.source,
            hit: r.hit,
            limit: if r.limit == 0 { 100 } else { r.limit as usize },
        };
        let list = blocking(&self.engine, move |e| e.oast_payloads(&f)).await?;
        Ok(Response::new(pb::OastListPayloadsReply {
            payloads_json: serde_json::to_string(&list).unwrap_or_default(),
        }))
    }

    async fn oast_list_interactions(
        &self,
        req: Request<pb::OastListInteractionsRequest>,
    ) -> Result<Response<pb::OastListInteractionsReply>, Status> {
        let r = req.into_inner();
        let f = oxytalon_core::collaborator::OastInteractionFilter {
            payload_id: r.payload_id,
            job_id: r.job_id,
            finding_id: r.finding_id,
            kind: r.kind,
            after_id: r.after_id,
            limit: if r.limit == 0 { 100 } else { r.limit as usize },
        };
        let list = blocking(&self.engine, move |e| e.oast_interactions(&f)).await?;
        Ok(Response::new(pb::OastListInteractionsReply {
            interactions_json: serde_json::to_string(&list).unwrap_or_default(),
        }))
    }

    async fn oast_poll(
        &self,
        req: Request<pb::OastPollRequest>,
    ) -> Result<Response<pb::OastPollReply>, Status> {
        let got = self
            .engine
            .oast_poll(&req.into_inner().id)
            .await
            .map_err(to_status)?;
        Ok(Response::new(pb::OastPollReply {
            interactions: got
                .into_iter()
                .map(convert::oast_interaction_to_pb)
                .collect(),
        }))
    }

    async fn start_active_scan(
        &self,
        req: Request<pb::StartActiveScanRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::active_spec_from_pb(r).map_err(to_status)?;
        if dry_run {
            let job = blocking(&self.engine, move |e| e.preview_active(&actor, &spec)).await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::ActiveScanStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn start_crawl(
        &self,
        req: Request<pb::StartCrawlRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::crawl_spec_from_pb(r);
        if dry_run {
            let job = blocking(&self.engine, move |e| e.preview_crawl(&actor, &spec)).await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::CrawlStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn start_browser_crawl(
        &self,
        req: Request<pb::StartBrowserCrawlRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::browser_crawl_spec_from_pb(r);
        if dry_run {
            let job = blocking(&self.engine, move |e| {
                e.preview_browser_crawl(&actor, &spec)
            })
            .await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::BrowserCrawlStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn start_dom_scan(
        &self,
        req: Request<pb::StartDomScanRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::dom_scan_spec_from_pb(r);
        if dry_run {
            let job = blocking(&self.engine, move |e| e.preview_dom_scan(&actor, &spec)).await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::DomScanStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn get_browser_crawl_settings(
        &self,
        _req: Request<pb::GetBrowserCrawlSettingsRequest>,
    ) -> Result<Response<pb::BrowserCrawlSettings>, Status> {
        let list = blocking(&self.engine, |e| e.browser_crawl_do_not_click()).await?;
        Ok(Response::new(convert::browser_crawl_settings_to_pb(list)))
    }

    async fn set_browser_crawl_settings(
        &self,
        req: Request<pb::SetBrowserCrawlSettingsRequest>,
    ) -> Result<Response<pb::BrowserCrawlSettings>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let list = (!r.reset).then_some(oxytalon_core::browser_crawl::DoNotClick {
            words: r.do_not_click,
        });
        let list = blocking(&self.engine, move |e| {
            e.set_browser_crawl_do_not_click(&actor, list)
        })
        .await?;
        Ok(Response::new(convert::browser_crawl_settings_to_pb(list)))
    }

    async fn start_mine(
        &self,
        req: Request<pb::StartMineRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::mine_spec_from_pb(r).map_err(to_status)?;
        if dry_run {
            let job = blocking(&self.engine, move |e| e.preview_mine(&actor, &spec)).await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::MineStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn start_playbook(
        &self,
        req: Request<pb::PlaybookJsonRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::playbook::PlaybookReq =
            from_json(&req.into_inner().json, "playbook request")?;
        let dry_run = r.dry_run;
        let spec = r.into_spec();
        if dry_run {
            let job = blocking(&self.engine, move |e| e.preview_playbook(&actor, &spec)).await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::PlaybookStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn list_playbooks(
        &self,
        _req: Request<pb::ListPlaybooksRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        Ok(json_reply(&oxytalon_core::playbook::playbook_templates()))
    }

    async fn start_retest(
        &self,
        req: Request<pb::StartRetestRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::retest_spec_from_pb(r).map_err(to_status)?;
        if dry_run {
            let job = blocking(&self.engine, move |e| e.preview_retest(&actor, &spec)).await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::RetestStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn start_js_map_fetch(
        &self,
        req: Request<pb::StartJsMapFetchRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::js_map_fetch_spec_from_pb(r);
        if dry_run {
            let job =
                blocking(&self.engine, move |e| e.preview_js_map_fetch(&actor, &spec)).await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::JsMapFetch(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn start_js_chunk_fetch(
        &self,
        req: Request<pb::StartJsChunkFetchRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::js_chunk_fetch_spec_from_pb(r);
        if dry_run {
            let job = blocking(&self.engine, move |e| {
                e.preview_js_chunk_fetch(&actor, &spec)
            })
            .await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::JsChunkFetch(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn start_o_auth_redirect(
        &self,
        req: Request<pb::StartOAuthRedirectRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::oauth_redirect_spec_from_pb(r).map_err(to_status)?;
        if dry_run {
            let job = blocking(&self.engine, move |e| {
                e.preview_oauth_redirect(&actor, &spec)
            })
            .await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::OAuthRedirectStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn list_smuggle_techniques(
        &self,
        _req: Request<pb::ListSmuggleTechniquesRequest>,
    ) -> Result<Response<pb::ListSmuggleTechniquesReply>, Status> {
        let techniques = blocking(&self.engine, |e| e.smuggle_techniques()).await?;
        Ok(Response::new(pb::ListSmuggleTechniquesReply {
            techniques: techniques
                .into_iter()
                .map(convert::smuggle_technique_info_to_pb)
                .collect(),
        }))
    }

    async fn list_transform_tags(
        &self,
        req: Request<pb::ListTransformTagsRequest>,
    ) -> Result<Response<pb::ListTransformTagsReply>, Status> {
        let category = req.into_inner().category;
        let tags = blocking(&self.engine, move |e| {
            e.transform_tags(Some(&category))
                .map(|t| t.into_iter().map(convert::transform_tag_to_pb).collect())
        })
        .await?;
        Ok(Response::new(pb::ListTransformTagsReply { tags }))
    }

    async fn expand_transform(
        &self,
        req: Request<pb::ExpandTransformRequest>,
    ) -> Result<Response<pb::ExpandTransformReply>, Status> {
        let spec = convert::expand_spec_from_pb(req.into_inner());
        let r = blocking(&self.engine, move |e| e.transform_expand(spec)).await?;
        Ok(Response::new(convert::expanded_to_pb(r)))
    }

    async fn start_smuggle_scan(
        &self,
        req: Request<pb::StartSmuggleScanRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::smuggle_spec_from_pb(r).map_err(to_status)?;
        if dry_run {
            let job = blocking(&self.engine, move |e| e.preview_smuggle(&actor, &spec)).await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::SmuggleScanStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn list_upload_techniques(
        &self,
        _req: Request<pb::ListUploadTechniquesRequest>,
    ) -> Result<Response<pb::ListUploadTechniquesReply>, Status> {
        let techniques = blocking(&self.engine, |e| e.upload_techniques()).await?;
        Ok(Response::new(pb::ListUploadTechniquesReply {
            techniques: techniques
                .into_iter()
                .map(convert::upload_technique_info_to_pb)
                .collect(),
        }))
    }

    async fn start_upload_scan(
        &self,
        req: Request<pb::StartUploadScanRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::upload_spec_from_pb(r).map_err(to_status)?;
        if dry_run {
            let job = blocking(&self.engine, move |e| e.preview_upload_scan(&actor, &spec)).await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::UploadScanStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn list_miner_inputs(
        &self,
        req: Request<pb::ListMinerInputsRequest>,
    ) -> Result<Response<pb::ListMinerInputsReply>, Status> {
        let r = req.into_inner();
        let inputs = blocking(&self.engine, move |e| {
            let blank = |s: &str| (!s.trim().is_empty()).then(|| s.trim().to_string());
            let (host, path, location) = (blank(&r.host), blank(&r.path), blank(&r.location));
            e.miner_inputs(&oxytalon_core::mine::MinerInputQuery {
                host: host.as_deref(),
                path: path.as_deref(),
                location: location.as_deref(),
                job_id: (r.job_id != 0).then_some(r.job_id),
                limit: if r.limit == 0 { 1000 } else { r.limit as usize },
            })
        })
        .await?;
        Ok(Response::new(pb::ListMinerInputsReply {
            inputs: inputs.into_iter().map(convert::miner_input_to_pb).collect(),
        }))
    }

    async fn list_miner_words(
        &self,
        req: Request<pb::ListMinerWordsRequest>,
    ) -> Result<Response<pb::ListMinerWordsReply>, Status> {
        let r = req.into_inner();
        let words = blocking(&self.engine, move |e| {
            let kind = r.kind.trim().to_ascii_lowercase();
            if !kind.is_empty() && !["param", "header", "cookie"].contains(&kind.as_str()) {
                return Err(oxytalon_model::Error::invalid(format!(
                    "unknown kind {kind:?}: param, header or cookie"
                )));
            }
            e.miner_words(&oxytalon_core::mine::MinerWordQuery {
                kind: (!kind.is_empty()).then_some(kind.as_str()),
                hosts: &r.hosts,
                limit: if r.limit == 0 { 1000 } else { r.limit as usize },
            })
        })
        .await?;
        Ok(Response::new(pb::ListMinerWordsReply {
            words: words.into_iter().map(convert::miner_word_to_pb).collect(),
        }))
    }

    async fn get_miner_auto(
        &self,
        _req: Request<pb::GetMinerAutoRequest>,
    ) -> Result<Response<pb::MinerAutoStatus>, Status> {
        let st = blocking(&self.engine, |e| e.miner_auto_status()).await?;
        Ok(Response::new(convert::miner_auto_status_to_pb(st)))
    }

    async fn set_miner_auto(
        &self,
        req: Request<pb::MinerAutoSettings>,
    ) -> Result<Response<pb::MinerAutoStatus>, Status> {
        let actor = self.actor(&req);
        let settings = convert::miner_auto_from_pb(req.into_inner()).map_err(to_status)?;
        let st = blocking(&self.engine, move |e| e.set_miner_auto(&actor, settings)).await?;
        Ok(Response::new(convert::miner_auto_status_to_pb(st)))
    }

    async fn list_miner_queue(
        &self,
        req: Request<pb::ListMinerQueueRequest>,
    ) -> Result<Response<pb::ListMinerQueueReply>, Status> {
        let r = req.into_inner();
        let rows = blocking(&self.engine, move |e| {
            let state = r.state.trim().to_ascii_lowercase();
            e.miner_endpoints(
                (!state.is_empty()).then_some(state.as_str()),
                if r.limit == 0 { 1000 } else { r.limit as usize },
            )
        })
        .await?;
        Ok(Response::new(pb::ListMinerQueueReply {
            endpoints: rows
                .into_iter()
                .map(convert::miner_endpoint_to_pb)
                .collect(),
        }))
    }

    async fn clear_miner_queue(
        &self,
        req: Request<pb::ClearMinerQueueRequest>,
    ) -> Result<Response<pb::ClearMinerQueueReply>, Status> {
        let actor = self.actor(&req);
        let removed = blocking(&self.engine, move |e| e.clear_miner_queue(&actor)).await?;
        Ok(Response::new(pb::ClearMinerQueueReply {
            removed: removed as u64,
        }))
    }

    async fn start_discovery(
        &self,
        req: Request<pb::StartDiscoveryRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::discover_spec_from_pb(r).map_err(to_status)?;
        if dry_run {
            let job = blocking(&self.engine, move |e| e.preview_discovery(&actor, &spec)).await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::DiscoverStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn start_sequencer_capture(
        &self,
        req: Request<pb::StartSequencerCaptureRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let dry_run = r.dry_run;
        let spec = convert::capture_spec_from_pb(r).map_err(to_status)?;
        if dry_run {
            let job = blocking(&self.engine, move |e| e.preview_capture(&actor, &spec)).await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::SequencerCapture(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn analyze_tokens(
        &self,
        req: Request<pb::AnalyzeTokensRequest>,
    ) -> Result<Response<pb::AnalyzeTokensReply>, Status> {
        let r = req.into_inner();
        let a = blocking(&self.engine, move |e| {
            e.sequencer_analyze(r.tokens, r.job_id)
        })
        .await?;
        Ok(Response::new(convert::analysis_to_pb(&a)))
    }

    async fn cluster_job_results(
        &self,
        req: Request<pb::ClusterJobResultsRequest>,
    ) -> Result<Response<pb::ClusterJobResultsReply>, Status> {
        let r = req.into_inner();
        let spec = oxytalon_core::compare::ClusterSpec {
            similarity: r.similarity,
            reference: r.reference,
            options: convert::compare_options_from_pb(r.options),
        };
        let c = blocking(&self.engine, move |e| e.cluster_job(r.job_id, spec)).await?;
        Ok(Response::new(pb::ClusterJobResultsReply {
            clusters_json: serde_json::to_string(&c).unwrap_or_default(),
            analyzed: c.analyzed as u32,
            clusters: c.clusters.len() as u32,
            slow: c.slow.len() as u32,
        }))
    }

    async fn compare_flows(
        &self,
        req: Request<pb::CompareFlowsRequest>,
    ) -> Result<Response<pb::CompareReply>, Status> {
        let r = req.into_inner();
        let opts = convert::compare_options_from_pb(r.options);
        let report = blocking(&self.engine, move |e| e.compare_flows(&r.flows, opts)).await?;
        Ok(Response::new(convert::compare_report_to_pb(&report)))
    }

    async fn compare_identities(
        &self,
        req: Request<pb::CompareIdentitiesRequest>,
    ) -> Result<Response<pb::CompareReply>, Status> {
        let actor = self.actor(&req);
        let spec = convert::identity_spec_from_pb(req.into_inner()).map_err(to_status)?;
        match self
            .perform(&actor, Action::CompareIdentities(Box::new(spec)))
            .await?
        {
            Outcome::Compare(report) => Ok(Response::new(convert::compare_report_to_pb(&report))),
            o => Err(unexpected(o)),
        }
    }

    async fn run_access_scan(
        &self,
        req: Request<pb::RunAccessScanRequest>,
    ) -> Result<Response<pb::AccessScanReply>, Status> {
        let actor = self.actor(&req);
        let spec = convert::access_spec_from_pb(req.into_inner());
        match self
            .perform(&actor, Action::AccessScan(Box::new(spec)))
            .await?
        {
            Outcome::Access(report) => Ok(Response::new(convert::access_report_to_pb(*report))),
            o => Err(unexpected(o)),
        }
    }

    async fn run_horizontal_scan(
        &self,
        req: Request<pb::RunHorizontalScanRequest>,
    ) -> Result<Response<pb::HorizontalScanReply>, Status> {
        let actor = self.actor(&req);
        let spec = convert::horizontal_spec_from_pb(req.into_inner());
        match self
            .perform(&actor, Action::HorizontalScan(Box::new(spec)))
            .await?
        {
            Outcome::Horizontal(report) => {
                Ok(Response::new(convert::horizontal_report_to_pb(*report)))
            }
            o => Err(unexpected(o)),
        }
    }

    async fn run_vertical_scan(
        &self,
        req: Request<pb::RunVerticalScanRequest>,
    ) -> Result<Response<pb::VerticalScanReply>, Status> {
        let actor = self.actor(&req);
        let spec = convert::vertical_spec_from_pb(req.into_inner());
        match self
            .perform(&actor, Action::VerticalScan(Box::new(spec)))
            .await?
        {
            Outcome::Vertical(report) => Ok(Response::new(convert::vertical_report_to_pb(*report))),
            o => Err(unexpected(o)),
        }
    }

    async fn import_api(
        &self,
        req: Request<pb::ImportApiRequest>,
    ) -> Result<Response<pb::ImportApiReply>, Status> {
        let actor = self.writer(&req)?;
        let r = req.into_inner();
        let spec = oxytalon_core::import::ImportSpec {
            data: r.data,
            name: r.name,
            base_url: r.base_url,
            include_unsafe: r.include_unsafe,
            dry_run: r.dry_run,
            env: r.env,
        };
        match self
            .engine
            .import_api_from(&actor, spec, r.files)
            .await
            .map_err(to_status)?
        {
            Performed::Done(Outcome::Imported(report)) => {
                Ok(Response::new(convert::import_report_to_pb(*report)))
            }
            Performed::Done(o) => Err(unexpected(o)),
            Performed::Pending(a) => Err(pending_status(&a)),
        }
    }

    async fn list_imports(
        &self,
        _req: Request<pb::ListImportsRequest>,
    ) -> Result<Response<pb::ListImportsReply>, Status> {
        let imports = blocking(&self.engine, |e| e.imports()).await?;
        Ok(Response::new(pb::ListImportsReply {
            imports: imports
                .into_iter()
                .map(convert::import_summary_to_pb)
                .collect(),
        }))
    }

    async fn get_import(
        &self,
        req: Request<pb::GetImportRequest>,
    ) -> Result<Response<pb::GetImportReply>, Status> {
        let id = req.into_inner().id;
        let d = blocking(&self.engine, move |e| e.import(id)).await?;
        Ok(Response::new(convert::import_detail_to_pb(d)))
    }

    async fn list_active_rules(
        &self,
        _req: Request<pb::ListActiveRulesRequest>,
    ) -> Result<Response<pb::ListActiveRulesReply>, Status> {
        let rules = blocking(&self.engine, move |e| e.active_rules()).await?;
        Ok(Response::new(pb::ListActiveRulesReply {
            rules: rules
                .into_iter()
                .map(convert::active_rule_info_to_pb)
                .collect(),
        }))
    }

    async fn get_active_policy(
        &self,
        _req: Request<pb::GetActivePolicyRequest>,
    ) -> Result<Response<pb::ActivePolicy>, Status> {
        let policy = blocking(&self.engine, move |e| e.active_policy()).await?;
        Ok(Response::new(convert::active_policy_to_pb(&policy)))
    }

    async fn set_active_policy(
        &self,
        req: Request<pb::SetActivePolicyRequest>,
    ) -> Result<Response<pb::ActivePolicy>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let policy =
            convert::active_policy_from_pb(r.policy.unwrap_or_default()).map_err(to_status)?;
        let saved = blocking(&self.engine, move |e| e.set_active_policy(&actor, policy)).await?;
        Ok(Response::new(convert::active_policy_to_pb(&saved)))
    }

    async fn list_ws_connections(
        &self,
        req: Request<pb::ListWsConnectionsRequest>,
    ) -> Result<Response<pb::ListWsConnectionsReply>, Status> {
        let r = req.into_inner();
        let (limit, offset) = (r.limit as usize, r.offset as usize);
        let conns = blocking(&self.engine, move |e| e.ws_connections(limit, offset)).await?;
        Ok(Response::new(pb::ListWsConnectionsReply {
            connections: conns
                .into_iter()
                .map(convert::ws_connection_to_pb)
                .collect(),
        }))
    }

    async fn list_ws_messages(
        &self,
        req: Request<pb::ListWsMessagesRequest>,
    ) -> Result<Response<pb::ListWsMessagesReply>, Status> {
        let r = req.into_inner();
        let q = convert::ws_query_from_pb(&r).map_err(to_status)?;
        let id = r.flow_id;
        let msgs = blocking(&self.engine, move |e| e.ws_messages(id, &q)).await?;
        Ok(Response::new(pb::ListWsMessagesReply {
            messages: msgs.into_iter().map(convert::ws_message_to_pb).collect(),
        }))
    }

    async fn replay_web_socket(
        &self,
        req: Request<pb::ReplayWebSocketRequest>,
    ) -> Result<Response<pb::ReplayWebSocketReply>, Status> {
        let actor = self.actor(&req);
        let spec = convert::ws_replay_spec_from_pb(req.into_inner()).map_err(to_status)?;
        match self
            .perform(&actor, Action::WsReplay(Box::new(spec)))
            .await?
        {
            Outcome::WsReplayed(r) => Ok(Response::new(convert::ws_replay_result_to_pb(*r))),
            o => Err(unexpected(o)),
        }
    }

    async fn list_jobs(
        &self,
        req: Request<pb::ListJobsRequest>,
    ) -> Result<Response<pb::ListJobsReply>, Status> {
        let r = req.into_inner();
        let (limit, before) = (r.limit as usize, r.before_id);
        let jobs = blocking(&self.engine, move |e| e.list_jobs_before(limit, before)).await?;
        Ok(Response::new(pb::ListJobsReply {
            jobs: jobs.into_iter().map(convert::job_to_pb).collect(),
        }))
    }

    async fn get_job(&self, req: Request<pb::GetJobRequest>) -> Result<Response<pb::Job>, Status> {
        let id = req.into_inner().id;
        let job = blocking(&self.engine, move |e| e.get_job(id)).await?;
        Ok(Response::new(convert::job_to_pb(job)))
    }

    async fn control_job(
        &self,
        req: Request<pb::ControlJobRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        use oxytalon_core::jobs::JobOp;
        let actor = self.actor(&req);
        let r = req.into_inner();
        let op = match r.op.as_str() {
            "pause" => JobOp::Pause,
            "resume" => JobOp::Resume,
            "cancel" => JobOp::Cancel,
            o => {
                return Err(to_status(Error::invalid(format!(
                    "unknown job operation {o:?}; use pause, resume or cancel"
                ))));
            }
        };
        match self
            .perform(&actor, Action::JobControl { id: r.id, op })
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn continue_fuzz(
        &self,
        req: Request<pb::ContinueFuzzRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let id = req.into_inner().id;
        match self.perform(&actor, Action::FuzzContinue { id }).await? {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn delete_jobs(
        &self,
        req: Request<pb::DeleteJobsRequest>,
    ) -> Result<Response<pb::DeleteJobsReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let ids = match (r.all, r.ids.is_empty()) {
            (true, true) => None,
            (false, false) => Some(r.ids),
            (true, false) => {
                return Err(to_status(Error::invalid("give job ids or all, not both")));
            }
            (false, true) => {
                return Err(to_status(Error::invalid(
                    "name the jobs to remove, or set all",
                )));
            }
        };
        match self.perform(&actor, Action::JobsDelete { ids }).await? {
            Outcome::JobsDeleted(d) => Ok(Response::new(pb::DeleteJobsReply {
                deleted: d.deleted,
                skipped_live: d.skipped_live,
            })),
            o => Err(unexpected(o)),
        }
    }

    async fn list_findings(
        &self,
        req: Request<pb::ListFindingsRequest>,
    ) -> Result<Response<pb::ListFindingsReply>, Status> {
        let r = req.into_inner();
        let filter =
            convert::finding_filter_from_pb(r.filter, r.limit, r.offset).map_err(to_status)?;
        let (findings, counts) = blocking(&self.engine, move |e| {
            Ok((e.findings(&filter)?, e.passive_status()?.findings))
        })
        .await?;
        Ok(Response::new(pb::ListFindingsReply {
            findings: findings.into_iter().map(convert::finding_to_pb).collect(),
            counts: Some(convert::finding_counts_to_pb(counts)),
        }))
    }

    async fn findings_diff(
        &self,
        req: Request<pb::FindingsDiffRequest>,
    ) -> Result<Response<pb::FindingsDiffReply>, Status> {
        let r = req.into_inner();
        let filter = convert::finding_filter_from_pb(r.filter, 0, 0).map_err(to_status)?;
        let report = blocking(&self.engine, move |e| {
            e.findings_diff(r.was_job_id, r.now_job_id, &filter)
        })
        .await?;
        Ok(Response::new(convert::findings_diff_to_pb(report)))
    }

    async fn get_finding(
        &self,
        req: Request<pb::GetFindingRequest>,
    ) -> Result<Response<pb::GetFindingReply>, Status> {
        let id = req.into_inner().id;
        let d = blocking(&self.engine, move |e| e.finding(id)).await?;
        Ok(Response::new(convert::finding_detail_to_pb(d)))
    }

    async fn set_finding_status(
        &self,
        req: Request<pb::SetFindingStatusRequest>,
    ) -> Result<Response<pb::Finding>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let status = oxytalon_model::FindingStatus::parse(&r.status).map_err(to_status)?;
        let action = Action::FindingSetStatus {
            id: r.id,
            status,
            note: r.note,
        };
        match self.perform(&actor, action).await? {
            Outcome::Finding(f) => Ok(Response::new(convert::finding_to_pb(*f))),
            o => Err(unexpected(o)),
        }
    }

    async fn record_finding(
        &self,
        req: Request<pb::FindingsJsonRequest>,
    ) -> Result<Response<pb::Finding>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::manual_finding::RecordFinding =
            from_json(&req.into_inner().json, "finding")?;
        match self
            .perform(&actor, Action::FindingAdd(Box::new(r)))
            .await?
        {
            Outcome::Finding(f) => Ok(Response::new(convert::finding_to_pb(*f))),
            o => Err(unexpected(o)),
        }
    }

    async fn edit_finding(
        &self,
        req: Request<pb::FindingsJsonRequest>,
    ) -> Result<Response<pb::Finding>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::manual_finding::EditFinding =
            from_json(&req.into_inner().json, "finding change")?;
        match self
            .perform(&actor, Action::FindingEdit(Box::new(r)))
            .await?
        {
            Outcome::Finding(f) => Ok(Response::new(convert::finding_to_pb(*f))),
            o => Err(unexpected(o)),
        }
    }

    async fn organizer_save(
        &self,
        req: Request<pb::OrganizerSaveRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.writer(&req)?;
        let n: oxytalon_core::organizer::NewOrganizerItem =
            from_json(&req.into_inner().item_json, "item")?;
        let saved = blocking(&self.engine, move |e| e.organizer_save(&actor, &n)).await?;
        Ok(json_reply(&saved))
    }

    async fn organizer_update(
        &self,
        req: Request<pb::OrganizerUpdateRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.writer(&req)?;
        let r = req.into_inner();
        let c: oxytalon_core::organizer::OrganizerChange = from_json(&r.change_json, "change")?;
        let item = blocking(&self.engine, move |e| e.organizer_update(&actor, r.id, &c)).await?;
        Ok(json_reply(&item))
    }

    async fn organizer_delete(
        &self,
        req: Request<pb::OrganizerDeleteRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let action = match req.into_inner() {
            pb::OrganizerDeleteRequest {
                id: Some(id),
                collection: None,
            } => Action::OrganizerDelete { id },
            pb::OrganizerDeleteRequest {
                id: None,
                collection: Some(name),
            } => Action::OrganizerDeleteCollection { name },
            _ => {
                return Err(Status::invalid_argument(
                    "give an item id or a collection name",
                ));
            }
        };
        match self.perform(&actor, action).await? {
            o @ Outcome::OrganizerDeleted { .. } => Ok(json_reply(&o)),
            o => Err(unexpected(o)),
        }
    }

    async fn organizer_get(
        &self,
        req: Request<pb::OrganizerGetRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let id = req.into_inner().id;
        let d = blocking(&self.engine, move |e| e.organizer_item(id)).await?;
        Ok(json_reply(&d))
    }

    async fn organizer_list(
        &self,
        req: Request<pb::OrganizerListRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let f: oxytalon_core::organizer::OrganizerFilter =
            from_json(&req.into_inner().filter_json, "filter")?;
        let items = blocking(&self.engine, move |e| e.organizer_items(&f)).await?;
        Ok(json_reply(&items))
    }

    async fn organizer_overview(
        &self,
        _req: Request<pb::OrganizerOverviewRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let o = blocking(&self.engine, move |e| e.organizer_overview()).await?;
        Ok(json_reply(&o))
    }

    async fn organizer_collection(
        &self,
        req: Request<pb::OrganizerCollectionRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.writer(&req)?;
        let c: oxytalon_core::organizer::CollectionChange =
            from_json(&req.into_inner().change_json, "change")?;
        let col = blocking(&self.engine, move |e| {
            e.organizer_collection_change(&actor, &c)
        })
        .await?;
        Ok(json_reply(&col))
    }

    async fn organizer_compare(
        &self,
        req: Request<pb::OrganizerCompareRequest>,
    ) -> Result<Response<pb::CompareReply>, Status> {
        let r = req.into_inner();
        let opts = convert::compare_options_from_pb(r.options);
        let report = blocking(&self.engine, move |e| e.organizer_compare(&r.items, opts)).await?;
        Ok(Response::new(convert::compare_report_to_pb(&report)))
    }

    async fn organizer_export(
        &self,
        req: Request<pb::OrganizerExportRequest>,
    ) -> Result<Response<pb::OrganizerExportReply>, Status> {
        let spec: oxytalon_core::organizer::ExportSpec =
            from_json(&req.into_inner().spec_json, "export")?;
        let (content, items, hidden) =
            blocking(&self.engine, move |e| e.organizer_export(&spec)).await?;
        Ok(Response::new(pb::OrganizerExportReply {
            content,
            items: items as u64,
            hidden: hidden.map(convert::hidden_to_pb),
        }))
    }

    async fn logger_timeline(
        &self,
        req: Request<pb::LoggerTimelineRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let f: oxytalon_core::logger::TimelineFilter =
            from_json(&req.into_inner().filter_json, "filter")?;
        let page = blocking(&self.engine, move |e| e.timeline(&f)).await?;
        Ok(json_reply(&page))
    }

    async fn logger_trace(
        &self,
        req: Request<pb::LoggerTraceRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = req.into_inner();
        match (r.flow_id, r.finding_id) {
            (id, 0) if id > 0 => Ok(json_reply(
                &blocking(&self.engine, move |e| e.trace_flow(id)).await?,
            )),
            (0, id) if id > 0 => Ok(json_reply(
                &blocking(&self.engine, move |e| e.trace_finding(id)).await?,
            )),
            _ => Err(Status::invalid_argument(
                "give exactly one of flow_id and finding_id",
            )),
        }
    }

    async fn list_notes(
        &self,
        req: Request<pb::NotesJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let f: notes::NoteFilter = from_json(&req.into_inner().json, "note filter")?;
        let list = blocking(&self.engine, move |e| e.notes(&f)).await?;
        Ok(json_reply(&list))
    }

    async fn get_note(
        &self,
        req: Request<pb::NotesJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let n: notes::NoteId = from_json(&req.into_inner().json, "note request")?;
        let note = blocking(&self.engine, move |e| e.note(n.id)).await?;
        Ok(json_reply(&note))
    }

    async fn save_note(
        &self,
        req: Request<pb::NotesJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.writer(&req)?;
        let s: notes::SaveNote = from_json(&req.into_inner().json, "note")?;
        match s.into_write().map_err(to_status)? {
            notes::NoteWrite::Add(s) => {
                let n = blocking(&self.engine, move |e| e.add_note(&actor, &s)).await?;
                Ok(json_reply(&n))
            }
            notes::NoteWrite::Edit { id, edit } => {
                match self.perform(&actor, Action::NoteEdit { id, edit }).await? {
                    Outcome::Note(n) => Ok(json_reply(&n)),
                    o => Err(unexpected(o)),
                }
            }
        }
    }

    async fn delete_note(
        &self,
        req: Request<pb::NotesJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let n: notes::NoteId = from_json(&req.into_inner().json, "note request")?;
        match self
            .perform(&actor, Action::NoteDelete { id: n.id })
            .await?
        {
            Outcome::NoteDeleted(n) => Ok(json_reply(&n)),
            o => Err(unexpected(o)),
        }
    }

    async fn export_notes(
        &self,
        req: Request<pb::NotesJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let x: notes::ExportNotes = from_json(&req.into_inner().json, "note filter")?;
        let out = blocking(&self.engine, move |e| e.export_notes(&x)).await?;
        Ok(json_reply(&out))
    }

    async fn add_note_picture(
        &self,
        req: Request<pb::NotesJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.writer(&req)?;
        let p: notes::AddNotePicture = from_json(&req.into_inner().json, "picture")?;
        let p = blocking(&self.engine, move |e| e.add_note_picture(&actor, &p)).await?;
        Ok(json_reply(&p))
    }

    async fn get_note_picture(
        &self,
        req: Request<pb::NotesJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let n: notes::NoteId = from_json(&req.into_inner().json, "picture request")?;
        let p = blocking(&self.engine, move |e| e.note_picture(n.id)).await?;
        Ok(json_reply(&p))
    }

    async fn move_replay_sessions(
        &self,
        req: Request<pb::NotesJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.writer(&req)?;
        let m: notes::MoveReplaySessions = from_json(&req.into_inner().json, "move")?;
        let n = blocking(&self.engine, move |e| e.move_replay_sessions(&actor, &m)).await?;
        Ok(json_reply(&serde_json::json!({ "moved": n })))
    }

    async fn logger_table(
        &self,
        req: Request<pb::LoggerJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "table request")?;
        let table = blocking(&self.engine, move |e| e.logger_table(r)).await?;
        Ok(json_reply(&table))
    }

    async fn list_sends(
        &self,
        req: Request<pb::LoggerJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "sends request")?;
        let page = blocking(&self.engine, move |e| e.sends(r)).await?;
        Ok(json_reply(&page))
    }

    async fn logger_export(
        &self,
        req: Request<pb::LoggerJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "export request")?;
        let export = blocking(&self.engine, move |e| e.logger_export(r)).await?;
        Ok(json_reply(&export))
    }

    async fn get_logger_views(
        &self,
        _req: Request<pb::LoggerJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let views = blocking(&self.engine, |e| e.logger_views()).await?;
        Ok(json_reply(&views))
    }

    async fn set_logger_view(
        &self,
        req: Request<pb::LoggerJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let change = from_json(&req.into_inner().json, "view change")?;
        let views = blocking(&self.engine, move |e| e.set_logger_view(&actor, change)).await?;
        Ok(json_reply(&views))
    }

    async fn workflow_list(
        &self,
        _req: Request<pb::WorkflowListRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        Ok(json_reply(
            &blocking(&self.engine, |e| e.workflows()).await?,
        ))
    }

    async fn workflow_get(
        &self,
        req: Request<pb::WorkflowGetRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let name = req.into_inner().name;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.workflow(&name)).await?,
        ))
    }

    async fn workflow_check(
        &self,
        req: Request<pb::WorkflowSaveRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let def =
            oxytalon_workflow::Workflow::from_json(req.into_inner().definition_json.as_bytes())
                .map_err(to_status)?;
        let compiled = def.compile().map_err(to_status)?;
        Ok(json_reply(&serde_json::json!({
            "ok": true,
            "name": def.name,
            "steps": def.steps.len(),
            "sends": def.sends(),
            "commands": def.commands(),
            "tools": def.tools(),
            "max_sends": def.max_sends,
            "policy": compiled.policy,
            "policy_text": compiled.policy.describe(),
            "requests": compiled.request_budget(),
            "widens": compiled.policy.widens(),
            "connections": def.connections,
        })))
    }

    async fn workflow_from_flows(
        &self,
        req: Request<pb::WorkflowDebugRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::workflow_chain::ChainReq =
            serde_json::from_str(&req.into_inner().json).map_err(|e| {
                to_status(oxytalon_model::Error::invalid(format!(
                    "chain request: {e}"
                )))
            })?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.chain_from_flows(&r)).await?,
        ))
    }

    async fn workflow_reading(
        &self,
        req: Request<pb::WorkflowDebugRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::workflow_chain::ReadingReq =
            serde_json::from_str(&req.into_inner().json).map_err(|e| {
                to_status(oxytalon_model::Error::invalid(format!(
                    "reading request: {e}"
                )))
            })?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.chain_reading(&r)).await?,
        ))
    }

    async fn workflow_ports(
        &self,
        _req: Request<pb::WorkflowListRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        Ok(json_reply(
            &blocking(&self.engine, |e| Ok(e.workflow_ports())).await?,
        ))
    }

    async fn workflow_save(
        &self,
        req: Request<pb::WorkflowSaveRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let def =
            oxytalon_workflow::Workflow::from_json(req.into_inner().definition_json.as_bytes())
                .map_err(to_status)?;
        match self
            .perform(&actor, Action::WorkflowSave(Box::new(def)))
            .await?
        {
            Outcome::Workflow(w) => Ok(json_reply(&w)),
            o => Err(unexpected(o)),
        }
    }

    async fn workflow_delete(
        &self,
        req: Request<pb::WorkflowDeleteRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let name = req.into_inner().name;
        match self
            .perform(&actor, Action::WorkflowDelete { name })
            .await?
        {
            Outcome::WorkflowDeleted(w) => Ok(json_reply(&w)),
            o => Err(unexpected(o)),
        }
    }

    async fn workflow_builtins(
        &self,
        _req: Request<pb::WorkflowListRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        Ok(json_reply(
            &blocking(&self.engine, |e| Ok(e.builtin_workflows())).await?,
        ))
    }

    async fn workflow_menu(
        &self,
        req: Request<pb::WorkflowMenuRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        use oxytalon_workflow::MenuTarget;
        let on = req.into_inner().on;
        let on = match on.trim() {
            "" => None,
            "request" => Some(MenuTarget::Request),
            "finding" => Some(MenuTarget::Finding),
            "endpoint" => Some(MenuTarget::Endpoint),
            "result" => Some(MenuTarget::Result),
            other => {
                return Err(to_status(oxytalon_model::Error::invalid(format!(
                    "unknown menu {other:?}: request, finding, endpoint or result"
                ))));
            }
        };
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.workflow_menu(on)).await?,
        ))
    }

    async fn workflow_copy_builtin(
        &self,
        req: Request<pb::WorkflowCopyRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let name = r.name;
        let save_as = (!r.save_as.is_empty()).then_some(r.save_as);
        match self
            .perform(&actor, Action::WorkflowCopy { name, save_as })
            .await?
        {
            Outcome::Workflow(w) => Ok(json_reply(&w)),
            o => Err(unexpected(o)),
        }
    }

    async fn workflow_hooks_get(
        &self,
        _req: Request<pb::WorkflowListRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        Ok(json_reply(
            &blocking(&self.engine, |e| e.workflow_hooks()).await?,
        ))
    }

    async fn workflow_hooks_set(
        &self,
        req: Request<pb::WorkflowHooksSetRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let hooks: Vec<oxytalon_core::workflows::PassiveHook> =
            from_json(&req.into_inner().hooks_json, "workflow hooks")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.set_workflow_hooks(&actor, hooks)).await?,
        ))
    }

    async fn workflow_triggers_get(
        &self,
        _req: Request<pb::WorkflowListRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        Ok(json_reply(
            &blocking(&self.engine, |e| e.workflow_triggers_json()).await?,
        ))
    }

    async fn workflow_triggers_set(
        &self,
        req: Request<pb::WorkflowTriggersSetRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let triggers: Vec<oxytalon_core::workflow_triggers::Trigger> =
            from_json(&req.into_inner().triggers_json, "workflow triggers")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| {
                e.set_workflow_triggers(&actor, triggers)
            })
            .await?,
        ))
    }

    async fn workflow_shell_get(
        &self,
        _req: Request<pb::WorkflowListRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let on = blocking(&self.engine, |e| e.workflow_shell()).await?;
        Ok(json_reply(&serde_json::json!({ "enabled": on })))
    }

    async fn workflow_shell_set(
        &self,
        req: Request<pb::WorkflowDebugRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Set {
            enabled: bool,
        }
        let actor = self.actor(&req);
        let set: Set = from_json(&req.into_inner().json, "workflow shell")?;
        let on = blocking(&self.engine, move |e| {
            e.set_workflow_shell(&actor, set.enabled)
        })
        .await?;
        Ok(json_reply(&serde_json::json!({ "enabled": on })))
    }

    async fn auth_inspect_token(
        &self,
        req: Request<pb::AuthJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "inspect token")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.auth_inspect_token(r)).await?,
        ))
    }

    async fn auth_analyze_o_auth(
        &self,
        req: Request<pb::AuthJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "analyze oauth")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.auth_analyze_oauth(r)).await?,
        ))
    }

    async fn auth_check_pkce(
        &self,
        req: Request<pb::AuthJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "check pkce")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.auth_check_pkce(r)).await?,
        ))
    }

    async fn auth_inspect_saml(
        &self,
        req: Request<pb::AuthJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "inspect saml")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.auth_inspect_saml(r)).await?,
        ))
    }

    async fn auth_verify_saml(
        &self,
        req: Request<pb::AuthJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "verify saml")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.auth_verify_saml(r)).await?,
        ))
    }

    async fn auth_saml_replay(
        &self,
        req: Request<pb::AuthJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "saml replay")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.auth_saml_replay(r)).await?,
        ))
    }

    async fn auth_mint_token(
        &self,
        req: Request<pb::AuthJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "mint token")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.auth_mint_token(r)).await?,
        ))
    }

    async fn auth_redirect_mutations(
        &self,
        req: Request<pb::AuthJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "redirect mutations")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.auth_redirect_mutations(r)).await?,
        ))
    }

    async fn list_components(
        &self,
        req: Request<pb::VulnJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "component query")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.vuln_components_json(r)).await?,
        ))
    }

    async fn get_component(
        &self,
        req: Request<pb::VulnJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "component query")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.vuln_component_json(r)).await?,
        ))
    }

    async fn lookup_vulnerabilities(
        &self,
        req: Request<pb::VulnJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "vulnerability lookup")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.vuln_lookup_json(r)).await?,
        ))
    }

    async fn get_vuln_feed(
        &self,
        _req: Request<pb::VulnJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        Ok(json_reply(
            &blocking(&self.engine, |e| e.vuln_feed_json()).await?,
        ))
    }

    async fn add_vuln_feed(
        &self,
        req: Request<pb::VulnJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r = from_json(&req.into_inner().json, "vulnerability feed")?;
        Ok(json_reply(
            &self
                .engine
                .add_vuln_feed(&actor, r)
                .await
                .map_err(to_status)?,
        ))
    }

    async fn refresh_vuln_feed(
        &self,
        req: Request<pb::VulnJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        Ok(json_reply(
            &self
                .engine
                .refresh_vuln_feed(&actor)
                .await
                .map_err(to_status)?,
        ))
    }

    async fn set_vuln_feed_updates(
        &self,
        req: Request<pb::VulnJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r = from_json(&req.into_inner().json, "vulnerability feed updates")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.set_vuln_feed_updates(&actor, &r)).await?,
        ))
    }

    async fn remove_vuln_feed(
        &self,
        req: Request<pb::VulnJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        Ok(json_reply(
            &self
                .engine
                .remove_vuln_feed(&actor)
                .await
                .map_err(to_status)?,
        ))
    }

    async fn start_vuln_confirm(
        &self,
        req: Request<pb::VulnJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::vuln_confirm::ConfirmReq =
            from_json(&req.into_inner().json, "confirm request")?;
        if r.dry_run {
            let job = blocking(&self.engine, move |e| e.preview_confirm(&actor, &r)).await?;
            return Ok(json_reply(&job));
        }
        match self
            .perform(&actor, Action::VulnConfirmStart(Box::new(r)))
            .await?
        {
            Outcome::Job(job) => Ok(json_reply(&*job)),
            o => Err(unexpected(o)),
        }
    }

    async fn start_version_probe(
        &self,
        req: Request<pb::VulnJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::vuln_probe::VersionProbeReq =
            from_json(&req.into_inner().json, "version probe request")?;
        if r.dry_run {
            let job = blocking(&self.engine, move |e| e.preview_version_probe(&actor, &r)).await?;
            return Ok(json_reply(&job));
        }
        match self
            .perform(&actor, Action::VersionProbeStart(Box::new(r)))
            .await?
        {
            Outcome::Job(job) => Ok(json_reply(&*job)),
            o => Err(unexpected(o)),
        }
    }

    async fn list_js_assets(
        &self,
        req: Request<pb::JsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "JS asset query")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.js_assets_json(r)).await?,
        ))
    }

    async fn get_js_asset(
        &self,
        req: Request<pb::JsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "JS asset request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.js_asset_json(r)).await?,
        ))
    }

    async fn list_js_items(
        &self,
        req: Request<pb::JsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "JS item query")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.js_items_json(r)).await?,
        ))
    }

    async fn analyze_js(
        &self,
        req: Request<pb::JsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "JS analysis request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.js_analyze_json(r)).await?,
        ))
    }

    async fn beautify_js(
        &self,
        req: Request<pb::JsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "JS beautify request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.js_beautify_json(r)).await?,
        ))
    }

    async fn unpack_js(
        &self,
        req: Request<pb::JsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "JS unpack request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.js_unpack_json(r)).await?,
        ))
    }

    async fn get_request_code(
        &self,
        req: Request<pb::JsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "request code request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.request_code_json(r)).await?,
        ))
    }

    async fn dom_shapes(
        &self,
        req: Request<pb::DomJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "DOM shapes request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.dom_shapes_json(r)).await?,
        ))
    }

    async fn dom_snapshots(
        &self,
        req: Request<pb::DomJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "DOM snapshots request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.dom_snapshots_json(r)).await?,
        ))
    }

    async fn dom_snapshot(
        &self,
        req: Request<pb::DomJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "DOM snapshot request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.dom_snapshot_json(r)).await?,
        ))
    }

    async fn list_dom_leads(
        &self,
        req: Request<pb::DomJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "DOM leads request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.dom_leads_json(r)).await?,
        ))
    }

    async fn clear_dom_leads(
        &self,
        req: Request<pb::DomJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.clear_dom_leads(&actor)).await?,
        ))
    }

    async fn open_in_browser(
        &self,
        req: Request<pb::DomJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.writer(&req)?;
        let r = from_json(&req.into_inner().json, "open in browser request")?;
        let v = self.engine.open_in_browser_json(&actor, r).await;
        Ok(json_reply(&v.map_err(to_status)?))
    }

    async fn get_page_state(
        &self,
        req: Request<pb::DomJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "page state request")?;
        let v = self.engine.page_state_json(r).await.map_err(to_status)?;
        Ok(json_reply(&v))
    }

    async fn get_page_value(
        &self,
        req: Request<pb::DomJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r = from_json(&req.into_inner().json, "page value request")?;
        let v = self.engine.page_value_json(&actor, r).await;
        Ok(json_reply(&v.map_err(to_status)?))
    }

    async fn list_page_pauses(
        &self,
        _req: Request<pb::DomJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let v = self.engine.page_pauses_json().await.map_err(to_status)?;
        Ok(json_reply(&v))
    }

    async fn set_page_pause(
        &self,
        req: Request<pb::DomJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r = from_json(&req.into_inner().json, "page pause request")?;
        let v = self.engine.set_page_pause_json(&actor, r).await;
        Ok(json_reply(&v.map_err(to_status)?))
    }

    async fn get_paused_values(
        &self,
        req: Request<pb::DomJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r = from_json(&req.into_inner().json, "paused values request")?;
        let v = self.engine.paused_values_json(&actor, r).await;
        Ok(json_reply(&v.map_err(to_status)?))
    }

    async fn get_message_panes(
        &self,
        _req: Request<pb::PanesJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        Ok(json_reply(
            &blocking(&self.engine, |e| e.message_panes()).await?,
        ))
    }

    async fn set_message_panes(
        &self,
        req: Request<pb::PanesJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r: SetPanesReq = from_json(&req.into_inner().json, "message panes")?;
        let panes = match (r.panes, r.reset, r.shell) {
            (Some(_), true, _) => {
                return Err(Status::invalid_argument("give panes or reset, not both"));
            }
            (None, false, None) => {
                return Err(Status::invalid_argument("give panes, reset or shell"));
            }
            (None, false, Some(_)) => None,
            (p, _, _) => Some(p),
        };
        let shell = r.shell;
        Ok(json_reply(
            &blocking(&self.engine, move |e| {
                // Shell first, so panes using it can be saved in one call.
                let mut view = match shell {
                    Some(on) => e.set_pane_shell(&actor, on)?,
                    None => e.message_panes()?,
                };
                if let Some(p) = panes {
                    view = e.set_message_panes(&actor, p)?;
                }
                Ok(view)
            })
            .await?,
        ))
    }

    async fn run_message_panes(
        &self,
        req: Request<pb::PanesJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r = from_json(&req.into_inner().json, "message panes run")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.run_message_panes(&actor, r)).await?,
        ))
    }

    async fn list_secrets(
        &self,
        _req: Request<pb::SecretsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let (list, key) =
            blocking(&self.engine, |e| Ok((e.stored_secrets()?, e.key_status()))).await?;
        Ok(json_reply(
            &serde_json::json!({ "secrets": list, "key": key }),
        ))
    }

    async fn forget_secrets(
        &self,
        req: Request<pb::SecretsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::secrets::ForgetReq =
            from_json(&req.into_inner().json, "secrets to forget")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.forget_secrets(&actor, &r)).await?,
        ))
    }

    async fn open_secret_key(
        &self,
        req: Request<pb::SecretsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::keys::OpenKeyReq = from_json(&req.into_inner().json, "unlock")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| {
                e.open_secret_key(&actor, r.passphrase.as_deref())
            })
            .await?,
        ))
    }

    async fn move_secret_key(
        &self,
        req: Request<pb::SecretsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::keys::MoveKeyReq =
            from_json(&req.into_inner().json, "holder of the key")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.move_secret_key(&actor, &r)).await?,
        ))
    }

    async fn rotate_secret_key(
        &self,
        req: Request<pb::SecretsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.rotate_secret_key(&actor)).await?,
        ))
    }

    type BackupStream = BackupStream;

    async fn backup(
        &self,
        req: Request<pb::SecretsJsonRequest>,
    ) -> Result<Response<BackupStream>, Status> {
        let actor = self.actor(&req);
        let r = from_json(&req.into_inner().json, "backup")?;
        let (made, mut parts) = tokio::sync::mpsc::channel(2);
        let (engine, mut events) = (self.engine.clone(), self.engine.subscribe());
        tokio::task::spawn_blocking(move || backup::make(&engine, &actor, &r, &made));
        // A refusal is the answer to the call itself, so that a client can ask
        // for the lock's passphrase and call again.
        let first = match parts.recv().await {
            Some(part) => part?,
            None => return Err(Status::internal("the backup ended without a word")),
        };
        let (tx, out) = tokio::sync::mpsc::channel(1);
        tokio::spawn(async move {
            use tokio::sync::broadcast::error::RecvError;
            let mut next = Some(Ok(first));
            while let Some(part) = next {
                if tx.send(part).await.is_err() {
                    return;
                }
                next = loop {
                    tokio::select! {
                        part = parts.recv() => break part,
                        // An open stream would hold up a daemon that stops.
                        e = events.recv() => match e {
                            Ok(e) if matches!(e.kind, EventKind::ShuttingDown) => return,
                            Err(RecvError::Closed) => return,
                            _ => {}
                        },
                    }
                };
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(out),
        )))
    }

    async fn new_recovery_key(
        &self,
        req: Request<pb::SecretsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Req {
            #[serde(default)]
            replace: bool,
        }
        let actor = self.actor(&req);
        let r: Req = from_json(&req.into_inner().json, "recovery key")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| {
                let key = e.new_recovery_key(&actor, r.replace)?;
                Ok(serde_json::json!({ "recovery_key": key, "key": e.key_status() }))
            })
            .await?,
        ))
    }

    async fn get_pipes(
        &self,
        _req: Request<pb::PipesJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        Ok(json_reply(&blocking(&self.engine, |e| e.pipes()).await?))
    }

    async fn set_pipes(
        &self,
        req: Request<pb::PipesJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r: SetPipesReq = from_json(&req.into_inner().json, "external tools")?;
        if r.tools.is_none() && r.allow.is_none() {
            return Err(Status::invalid_argument("give tools or allow"));
        }
        Ok(json_reply(
            &blocking(&self.engine, move |e| {
                if let Some(t) = r.tools {
                    e.set_pipes(&actor, t)?;
                }
                match r.allow {
                    Some(on) => e.set_pipes_allowed(&actor, on),
                    None => e.pipes(),
                }
            })
            .await?,
        ))
    }

    async fn run_pipe(
        &self,
        req: Request<pb::PipesJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r = from_json(&req.into_inner().json, "pipe run")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.run_pipe(&actor, r)).await?,
        ))
    }

    async fn console_list(
        &self,
        req: Request<pb::ConsoleJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.console_list_json(&actor)).await?,
        ))
    }

    async fn console_get(
        &self,
        req: Request<pb::ConsoleJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let json = req.into_inner().json;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.console_get_json(&actor, &json)).await?,
        ))
    }

    async fn console_start(
        &self,
        req: Request<pb::ConsoleJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let json = req.into_inner().json;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.console_start_json(&actor, &json)).await?,
        ))
    }

    async fn console_stop(
        &self,
        req: Request<pb::ConsoleJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let json = req.into_inner().json;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.console_stop_json(&actor, &json)).await?,
        ))
    }

    async fn console_shell_set(
        &self,
        req: Request<pb::ConsoleJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let json = req.into_inner().json;
        Ok(json_reply(
            &blocking(&self.engine, move |e| {
                e.console_shell_set_json(&actor, &json)
            })
            .await?,
        ))
    }

    async fn global_search(
        &self,
        req: Request<pb::SearchJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::search::GlobalSearchReq =
            from_json(&req.into_inner().json, "search")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.global_search_json(&actor, &r)).await?,
        ))
    }

    async fn flow_reflections(
        &self,
        req: Request<pb::SearchJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::reflections::ReflectionsReq =
            from_json(&req.into_inner().json, "reflections request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.flow_reflections(&r)).await?,
        ))
    }

    async fn export_search(
        &self,
        req: Request<pb::SearchJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::search::SearchExportReq =
            from_json(&req.into_inner().json, "search export")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.search_export(&r)).await?,
        ))
    }

    async fn search_history(
        &self,
        _req: Request<pb::SearchJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        Ok(json_reply(
            &blocking(&self.engine, |e| e.search_history_json()).await?,
        ))
    }

    async fn clear_search_history(
        &self,
        req: Request<pb::SearchJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.writer(&req)?;
        let r: SearchIdsReq = from_json(&req.into_inner().json, "search history request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| {
                e.clear_search_history(&actor, &r.ids)
            })
            .await?,
        ))
    }

    async fn list_saved_searches(
        &self,
        _req: Request<pb::SearchJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        Ok(json_reply(
            &blocking(&self.engine, |e| e.saved_searches_json()).await?,
        ))
    }

    async fn save_search(
        &self,
        req: Request<pb::SearchJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.writer(&req)?;
        let r: oxytalon_core::search::SaveSearchReq =
            from_json(&req.into_inner().json, "saved search")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.save_search(&actor, &r)).await?,
        ))
    }

    async fn delete_saved_search(
        &self,
        req: Request<pb::SearchJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.writer(&req)?;
        let r: SearchIdReq = from_json(&req.into_inner().json, "saved search id")?;
        blocking(&self.engine, move |e| e.delete_saved_search(&actor, r.id)).await?;
        Ok(json_reply(&serde_json::json!({ "deleted": r.id })))
    }

    async fn list_search_alerts(
        &self,
        req: Request<pb::SearchJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::search::SearchAlertsReq =
            from_json(&req.into_inner().json, "search alerts request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.search_alerts_json(&r)).await?,
        ))
    }

    async fn resolve_search_alerts(
        &self,
        req: Request<pb::SearchJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.writer(&req)?;
        let r: ResolveAlertsReq = from_json(&req.into_inner().json, "search alerts change")?;
        let which = oxytalon_core::search::AlertSelection {
            ids: r.ids,
            search_id: r.search_id,
        };
        Ok(json_reply(
            &blocking(&self.engine, move |e| {
                e.resolve_search_alerts(&actor, &which, r.delete)
            })
            .await?,
        ))
    }

    async fn list_apis(
        &self,
        _req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.apis_json()).await?,
        ))
    }

    async fn get_api(
        &self,
        req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::apis::GetApiReq = from_json(&req.into_inner().json, "API request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.api_json(&r)).await?,
        ))
    }

    async fn delete_api(
        &self,
        req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Req {
            id: i64,
        }
        let actor = self.actor(&req);
        let r: Req = from_json(&req.into_inner().json, "API delete request")?;
        match self.perform(&actor, Action::ApiDelete { id: r.id }).await? {
            Outcome::ApiDeleted(s) => Ok(json_reply(&s)),
            o => Err(unexpected(o)),
        }
    }

    async fn get_suppress_rules(
        &self,
        _req: Request<pb::FindingsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        Ok(json_reply(
            &blocking(&self.engine, |e| e.suppress_rules()).await?,
        ))
    }

    async fn set_suppress_rules(
        &self,
        req: Request<pb::FindingsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r: SuppressRulesReq = from_json(&req.into_inner().json, "suppression rules")?;
        match self
            .perform(&actor, Action::SuppressRulesSet(r.rules))
            .await?
        {
            Outcome::Suppress(r) => Ok(json_reply(&r)),
            o => Err(unexpected(o)),
        }
    }

    async fn test_suppress_rules(
        &self,
        req: Request<pb::FindingsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: SuppressRulesReq = from_json(&req.into_inner().json, "suppression rules")?;
        let tests = blocking(&self.engine, move |e| e.test_suppress_rules(r.rules)).await?;
        Ok(json_reply(&serde_json::json!({ "tests": tests })))
    }

    async fn suggest_suppress_rule(
        &self,
        req: Request<pb::FindingsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Req {
            finding_id: i64,
        }
        let r: Req = from_json(&req.into_inner().json, "suppress similar request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.suggest_suppress_rule(r.finding_id)).await?,
        ))
    }

    async fn get_finding_proof(
        &self,
        req: Request<pb::FindingsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::reproduce::FindingProofReq =
            from_json(&req.into_inner().json, "finding proof request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.finding_proof_json(&r)).await?,
        ))
    }

    async fn list_finding_attachments(
        &self,
        req: Request<pb::FindingsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::reproduce::FindingAttachmentsReq =
            from_json(&req.into_inner().json, "finding attachments request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.finding_attachments_json(&r)).await?,
        ))
    }

    async fn get_finding_attachment(
        &self,
        req: Request<pb::FindingsJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::reproduce::FindingAttachmentReq =
            from_json(&req.into_inner().json, "finding attachment request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.finding_attachment_json(&r)).await?,
        ))
    }

    async fn api_flow(
        &self,
        req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::apis::ApiFlowReq =
            from_json(&req.into_inner().json, "API flow request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.api_flow_json(&r)).await?,
        ))
    }

    async fn grpc_decode(
        &self,
        req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::grpc::GrpcDecodeReq =
            from_json(&req.into_inner().json, "gRPC decode request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.grpc_decode_json(&r)).await?,
        ))
    }

    async fn grpc_schemas(
        &self,
        req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::grpc::GrpcSchemasReq =
            from_json(&req.into_inner().json, "gRPC schemas request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.grpc_schemas_json(&r)).await?,
        ))
    }

    async fn api_coverage(
        &self,
        req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::apis::ApiCoverageReq =
            from_json(&req.into_inner().json, "API coverage request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.api_coverage_json(&r)).await?,
        ))
    }

    async fn api_unmatched(
        &self,
        req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::apis::ApiUnmatchedReq =
            from_json(&req.into_inner().json, "API unmatched request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.api_unmatched_json(&r)).await?,
        ))
    }

    async fn api_rematch(
        &self,
        req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Req {
            id: i64,
            #[serde(default)]
            limit: u32,
        }
        let actor = self.writer(&req)?;
        let r: Req = from_json(&req.into_inner().json, "API rematch request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.rematch_api(&actor, r.id, r.limit)).await?,
        ))
    }

    async fn infer_api(
        &self,
        req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let spec: oxytalon_core::api_infer::InferApiSpec =
            from_json(&req.into_inner().json, "API infer request")?;
        match self
            .perform(&actor, Action::ApiInfer(Box::new(spec)))
            .await?
        {
            Outcome::ApiInferred(v) => Ok(json_reply(&v)),
            o => Err(unexpected(o)),
        }
    }

    async fn start_api_undocumented(
        &self,
        req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::api_undocumented::ApiUndocumentedReq =
            from_json(&req.into_inner().json, "API undocumented-endpoint request")?;
        let dry_run = r.dry_run;
        let spec = r.into_spec().map_err(to_status)?;
        if dry_run {
            let job = blocking(&self.engine, move |e| {
                e.preview_api_undocumented(&actor, &spec)
            })
            .await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::ApiUndocumentedStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn start_graphql_scan(
        &self,
        req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::graphql_scan::GraphqlScanReq =
            from_json(&req.into_inner().json, "GraphQL scan request")?;
        let dry_run = r.dry_run;
        let spec = r.into_spec().map_err(to_status)?;
        if dry_run {
            let job =
                blocking(&self.engine, move |e| e.preview_graphql_scan(&actor, &spec)).await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::GraphqlScanStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn start_grpc_reflect(
        &self,
        req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::Job>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::grpc_reflect::GrpcReflectReq =
            from_json(&req.into_inner().json, "gRPC reflection request")?;
        let dry_run = r.dry_run;
        let spec = r.into_spec();
        if dry_run {
            let job =
                blocking(&self.engine, move |e| e.preview_grpc_reflect(&actor, &spec)).await?;
            return Ok(Response::new(convert::job_to_pb(job)));
        }
        match self
            .perform(&actor, Action::GrpcReflectStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(Response::new(convert::job_to_pb(*job))),
            o => Err(unexpected(o)),
        }
    }

    async fn report_agent_call(
        &self,
        req: Request<pb::ReportAgentCallRequest>,
    ) -> Result<Response<pb::ReportAgentCallReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let call = AgentCall {
            tool: r.tool,
            args: r.args_json,
            result: r.result,
            error: r.error,
            duration_ms: r.duration_ms,
        };
        blocking(&self.engine, move |e| e.agent_called(&actor, call)).await?;
        Ok(Response::new(pb::ReportAgentCallReply {}))
    }

    async fn set_open(
        &self,
        req: Request<pb::SetOpenRequest>,
    ) -> Result<Response<pb::OpenReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        // The desktop app calls this by itself: behind the passphrase lock
        // it is not refused, or a question would appear nobody asked for.
        if !matches!(actor, Origin::Agent(_)) {
            self.engine
                .set_open(&actor, &r.client, r.things)
                .map_err(to_status)?;
        }
        Ok(Response::new(open_reply(&self.engine)))
    }

    async fn list_open(
        &self,
        _: Request<pb::ListOpenRequest>,
    ) -> Result<Response<pb::OpenReply>, Status> {
        Ok(Response::new(open_reply(&self.engine)))
    }

    async fn get_api_authz_policy(
        &self,
        req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::api_authz::GetApiAuthzPolicyReq =
            from_json(&req.into_inner().json, "API authz policy request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.api_authz_policy(r.api)).await?,
        ))
    }

    async fn set_api_authz_policy(
        &self,
        req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::api_authz::SetApiAuthzPolicyReq =
            from_json(&req.into_inner().json, "API authz policy set request")?;
        match self
            .perform(
                &actor,
                Action::ApiAuthzPolicySet {
                    api: r.api,
                    policy: r.policy,
                },
            )
            .await?
        {
            Outcome::ApiAuthzPolicy(v) => Ok(json_reply(&v)),
            o => Err(unexpected(o)),
        }
    }

    async fn start_api_authz(
        &self,
        req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::api_authz::StartApiAuthzReq =
            from_json(&req.into_inner().json, "API authz request")?;
        let dry_run = r.dry_run;
        let spec = r.into_spec();
        if dry_run {
            let job = blocking(&self.engine, move |e| e.preview_api_authz(&actor, &spec)).await?;
            return Ok(json_reply(&job));
        }
        match self
            .perform(&actor, Action::ApiAuthzStart(Box::new(spec)))
            .await?
        {
            Outcome::Job(job) => Ok(json_reply(&*job)),
            o => Err(unexpected(o)),
        }
    }

    async fn api_authz_matrix(
        &self,
        req: Request<pb::ApiJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::api_authz::ApiAuthzMatrixReq =
            from_json(&req.into_inner().json, "API authz matrix request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.api_authz_matrix(&r)).await?,
        ))
    }

    async fn workflow_debug_start(
        &self,
        req: Request<pb::WorkflowDebugRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.writer(&req)?;
        let r: oxytalon_core::workflow_debug::DebugStartReq =
            from_json(&req.into_inner().json, "workflow debug start")?;
        let v = self
            .engine
            .workflow_debug_start(&actor, r)
            .await
            .map_err(to_status)?;
        Ok(json_reply(&v))
    }

    async fn workflow_debug_control(
        &self,
        req: Request<pb::WorkflowDebugRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.writer(&req)?;
        let r: oxytalon_core::workflow_debug::DebugControlReq =
            from_json(&req.into_inner().json, "workflow debug control")?;
        let v = self
            .engine
            .workflow_debug_control(&actor, r)
            .await
            .map_err(to_status)?;
        Ok(json_reply(&v))
    }

    async fn workflow_debug_state(
        &self,
        req: Request<pb::WorkflowDebugRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::workflow_debug::DebugStateReq =
            from_json(&req.into_inner().json, "workflow debug state")?;
        let v = self
            .engine
            .workflow_debug_state(&actor, r)
            .map_err(to_status)?;
        Ok(json_reply(&v))
    }

    async fn workflow_run(
        &self,
        req: Request<pb::WorkflowRunRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.writer(&req)?;
        let spec: oxytalon_core::workflows::WorkflowRunSpec =
            from_json(&req.into_inner().spec_json, "workflow run")?;
        // A workflow that never sends only reads and raises findings: it
        // runs at once, like the passive scanner. One that sends is an
        // action (approval and budget for agents).
        let engine = self.engine.clone();
        let probe = spec.clone();
        let sends = blocking(&self.engine, move |e| e.resolve_workflow(&probe))
            .await?
            .acts();
        if !sends {
            if spec.detach {
                let job = engine.start_workflow_run(&actor, spec).map_err(to_status)?;
                return Ok(json_reply(&serde_json::json!({ "job": job })));
            }
            let run = engine.run_workflow(&actor, spec).await.map_err(to_status)?;
            return Ok(json_reply(&run));
        }
        match self
            .perform(&actor, Action::WorkflowRun(Box::new(spec)))
            .await?
        {
            Outcome::WorkflowRan(r) => Ok(json_reply(&r)),
            Outcome::Job(j) => Ok(json_reply(&serde_json::json!({ "job": j }))),
            o => Err(unexpected(o)),
        }
    }

    async fn list_job_results(
        &self,
        req: Request<pb::ListJobResultsRequest>,
    ) -> Result<Response<pb::ListJobResultsReply>, Status> {
        use oxytalon_core::jobs::{JobResultQuery, ResultSort};
        let r = req.into_inner();
        let q = JobResultQuery {
            filter: Some(r.filter.trim())
                .filter(|f| !f.is_empty())
                .map(oxytalon_core::parse_query)
                .transpose()
                .map_err(to_status)?,
            sort: ResultSort::parse(&r.sort).map_err(to_status)?,
            descending: r.descending,
            offset: r.offset,
            limit: r.limit as usize,
            anomalies_only: r.anomalies_only,
            matched_only: r.matched_only,
            outcomes: oxytalon_core::jobs::parse_outcomes(&r.outcomes).map_err(to_status)?,
        };
        let page = blocking(&self.engine, move |e| e.job_results(r.job_id, q)).await?;
        Ok(Response::new(pb::ListJobResultsReply {
            results: page
                .results
                .into_iter()
                .map(convert::job_result_to_pb)
                .collect(),
            total_matching: page.total_matching,
        }))
    }

    async fn get_modules(
        &self,
        _req: Request<pb::GetModulesRequest>,
    ) -> Result<Response<pb::GetModulesReply>, Status> {
        Ok(Response::new(pb::GetModulesReply {
            modules: self
                .engine
                .modules()
                .into_iter()
                .map(convert::module_to_pb)
                .collect(),
        }))
    }

    async fn set_module_enabled(
        &self,
        req: Request<pb::SetModuleEnabledRequest>,
    ) -> Result<Response<pb::ModuleInfo>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let action = Action::ModuleSet {
            id: r.id,
            enabled: r.enabled,
        };
        match self.perform(&actor, action).await? {
            Outcome::Module(m) => Ok(Response::new(convert::module_to_pb(*m))),
            o => Err(unexpected(o)),
        }
    }

    async fn list_extensions(
        &self,
        _req: Request<pb::ListExtensionsRequest>,
    ) -> Result<Response<pb::ListExtensionsReply>, Status> {
        let list = blocking(&self.engine, |e| e.extensions()).await?;
        Ok(Response::new(pb::ListExtensionsReply {
            extensions: list.into_iter().map(convert::extension_to_pb).collect(),
        }))
    }

    async fn install_extension(
        &self,
        req: Request<pb::InstallExtensionRequest>,
    ) -> Result<Response<pb::ExtensionInfo>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let x = blocking(&self.engine, move |e| {
            let opts = InstallOptions {
                grant: r.grant,
                signature: (!r.signature.is_empty()).then_some(r.signature),
                accept_publisher_change: r.accept_publisher_change,
                allow_downgrade: r.allow_downgrade,
                source: None,
            };
            e.install_bundle(&actor, &r.manifest, r.component, &opts)
        })
        .await?;
        Ok(Response::new(convert::extension_to_pb(x)))
    }

    async fn review_extension(
        &self,
        req: Request<pb::InstallExtensionRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let review = blocking(&self.engine, move |e| {
            let sig = (!r.signature.is_empty()).then_some(r.signature.as_str());
            e.review_bundle(&actor, &r.manifest, &r.component, sig)
        })
        .await?;
        Ok(json_reply(&review))
    }

    async fn list_extension_registries(
        &self,
        _req: Request<pb::MarketJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        Ok(json_reply(
            &blocking(&self.engine, |e| e.extension_registries()).await?,
        ))
    }

    async fn add_extension_registry(
        &self,
        req: Request<pb::MarketJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r = from_json(&req.into_inner().json, "registry")?;
        let added = self.engine.add_extension_registry(&actor, r).await;
        Ok(json_reply(&added.map_err(to_status)?))
    }

    async fn remove_extension_registry(
        &self,
        req: Request<pb::MarketJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::ext_registry::RemoveReq =
            from_json(&req.into_inner().json, "registry")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| {
                e.remove_extension_registry(&actor, &r.name)
            })
            .await?,
        ))
    }

    async fn refresh_extension_registries(
        &self,
        req: Request<pb::MarketJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r = from_json(&req.into_inner().json, "registry refresh")?;
        let done = self.engine.refresh_extension_registries(&actor, r).await;
        Ok(json_reply(&done.map_err(to_status)?))
    }

    async fn search_marketplace(
        &self,
        req: Request<pb::MarketJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "marketplace search")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.search_marketplace(&r)).await?,
        ))
    }

    async fn get_extension_updates(
        &self,
        _req: Request<pb::MarketJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        Ok(json_reply(
            &blocking(&self.engine, |e| e.extension_updates()).await?,
        ))
    }

    async fn set_extension_update_check(
        &self,
        req: Request<pb::MarketJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::ext_updates::UpdateCheckReq =
            from_json(&req.into_inner().json, "update check")?;
        let v = blocking(&self.engine, move |e| {
            e.set_extension_update_check(&actor, &r)
        })
        .await?;
        Ok(json_reply(&v))
    }

    async fn allow_withdrawn_extension(
        &self,
        req: Request<pb::MarketJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::ext_updates::AllowWithdrawnReq =
            from_json(&req.into_inner().json, "withdrawn extension")?;
        let v = blocking(&self.engine, move |e| {
            e.allow_withdrawn_extension(&actor, &r)
        })
        .await?;
        Ok(json_reply(&v))
    }

    async fn get_extension_settings(
        &self,
        req: Request<pb::MarketJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r: oxytalon_core::ext_settings::SettingsReq =
            from_json(&req.into_inner().json, "extension settings")?;
        let v = blocking(&self.engine, move |e| e.extension_settings(&r.id)).await?;
        Ok(json_reply(&v))
    }

    async fn set_extension_settings(
        &self,
        req: Request<pb::MarketJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r: oxytalon_core::ext_settings::SetSettingsReq =
            from_json(&req.into_inner().json, "extension settings")?;
        let v = blocking(&self.engine, move |e| e.set_extension_settings(&actor, r)).await?;
        Ok(json_reply(&v))
    }

    async fn review_market_install(
        &self,
        req: Request<pb::MarketJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r = from_json(&req.into_inner().json, "marketplace install")?;
        let plan = self.engine.review_market_install(&actor, &r).await;
        Ok(json_reply(&plan.map_err(to_status)?))
    }

    async fn market_install(
        &self,
        req: Request<pb::MarketJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let actor = self.actor(&req);
        let r = from_json(&req.into_inner().json, "marketplace install")?;
        let done = self.engine.market_install(&actor, r).await;
        Ok(json_reply(&done.map_err(to_status)?))
    }

    async fn pin_extension(
        &self,
        req: Request<pb::PinExtensionRequest>,
    ) -> Result<Response<pb::ExtensionInfo>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let x = blocking(&self.engine, move |e| {
            e.pin_extension(&actor, &r.id, r.pinned)
        })
        .await?;
        Ok(Response::new(convert::extension_to_pb(x)))
    }

    async fn roll_back_extension(
        &self,
        req: Request<pb::RollBackExtensionRequest>,
    ) -> Result<Response<pb::ExtensionInfo>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let x = blocking(&self.engine, move |e| {
            e.roll_back_extension(&actor, &r.id, &r.version, r.accept_publisher_change)
        })
        .await?;
        Ok(Response::new(convert::extension_to_pb(x)))
    }

    async fn get_marketplace_extension(
        &self,
        req: Request<pb::MarketJsonRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = from_json(&req.into_inner().json, "marketplace request")?;
        Ok(json_reply(
            &blocking(&self.engine, move |e| e.marketplace_extension(&r)).await?,
        ))
    }

    async fn list_extension_publishers(
        &self,
        _req: Request<pb::ListExtensionPublishersRequest>,
    ) -> Result<Response<pb::ListExtensionPublishersReply>, Status> {
        let list = blocking(&self.engine, |e| e.extension_publishers()).await?;
        Ok(Response::new(convert::publishers_to_pb(list)))
    }

    async fn trust_extension_publisher(
        &self,
        req: Request<pb::TrustExtensionPublisherRequest>,
    ) -> Result<Response<pb::ListExtensionPublishersReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let list = blocking(&self.engine, move |e| {
            e.trust_extension_publisher(&actor, &r.name, &r.key)
        })
        .await?;
        Ok(Response::new(convert::publishers_to_pb(list)))
    }

    async fn remove_extension_publisher(
        &self,
        req: Request<pb::RemoveExtensionPublisherRequest>,
    ) -> Result<Response<pb::ListExtensionPublishersReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let list = blocking(&self.engine, move |e| {
            e.remove_extension_publisher(&actor, &r.publisher)
        })
        .await?;
        Ok(Response::new(convert::publishers_to_pb(list)))
    }

    async fn grant_extension(
        &self,
        req: Request<pb::GrantExtensionRequest>,
    ) -> Result<Response<pb::ExtensionInfo>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let x = blocking(&self.engine, move |e| {
            e.grant_extension(&actor, &r.id, r.granted)
        })
        .await?;
        Ok(Response::new(convert::extension_to_pb(x)))
    }

    async fn set_extension_enabled(
        &self,
        req: Request<pb::SetExtensionEnabledRequest>,
    ) -> Result<Response<pb::ExtensionInfo>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let action = Action::ExtensionSet {
            id: r.id,
            enabled: r.enabled,
        };
        match self.perform(&actor, action).await? {
            Outcome::Extension(x) => Ok(Response::new(convert::extension_to_pb(*x))),
            o => Err(unexpected(o)),
        }
    }

    async fn uninstall_extension(
        &self,
        req: Request<pb::UninstallExtensionRequest>,
    ) -> Result<Response<pb::ExtensionInfo>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let x = blocking(&self.engine, move |e| {
            let x = e.uninstall_extension(&actor, &r.id, r.purge)?;
            Ok(oxytalon_core::extensions::ExtensionView::removed(x))
        })
        .await?;
        Ok(Response::new(convert::extension_to_pb(x)))
    }

    async fn extension_log(
        &self,
        req: Request<pb::ExtensionLogRequest>,
    ) -> Result<Response<pb::ExtensionLogReply>, Status> {
        let r = req.into_inner();
        let limit = if r.limit == 0 { 100 } else { r.limit };
        let lines = blocking(&self.engine, move |e| e.extension_log(&r.id, limit)).await?;
        Ok(Response::new(pb::ExtensionLogReply {
            lines: lines
                .into_iter()
                .map(|l| pb::ExtensionLogLine {
                    id: l.id,
                    ts_ms: l.ts_ms,
                    level: l.level,
                    message: l.message,
                })
                .collect(),
        }))
    }

    async fn extension_generate(
        &self,
        req: Request<pb::ExtensionGenerateRequest>,
    ) -> Result<Response<pb::ExtensionGenerateReply>, Status> {
        let r = req.into_inner();
        let payloads = blocking(&self.engine, move |e| {
            e.extension_generate(&r.id, &r.params)
        })
        .await?;
        Ok(Response::new(pb::ExtensionGenerateReply { payloads }))
    }

    async fn list_payload_groups(
        &self,
        _req: Request<pb::ListPayloadGroupsRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let v = blocking(&self.engine, |e| e.payload_groups()).await?;
        Ok(json_reply(&v))
    }

    async fn get_payload_group(
        &self,
        req: Request<pb::GetPayloadGroupRequest>,
    ) -> Result<Response<pb::OrganizerJsonReply>, Status> {
        let r = req.into_inner();
        let v = blocking(&self.engine, move |e| e.payload_group(&r.id, r.limit)).await?;
        Ok(json_reply(&v))
    }

    async fn run_extension_command(
        &self,
        req: Request<pb::RunExtensionCommandRequest>,
    ) -> Result<Response<pb::ExtensionCommandReply>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let action =
            Action::ExtensionCommand(Box::new(oxytalon_core::extensions::ExtCommandSpec {
                id: r.id,
                command: r.command,
                params: r.params,
                resolved: None,
                tokens_approved: false,
                origins: Default::default(),
            }));
        match self.perform(&actor, action).await? {
            Outcome::ExtensionCommand(x) => Ok(Response::new(convert::command_run_to_pb(*x))),
            o => Err(unexpected(o)),
        }
    }

    async fn render_extension_view(
        &self,
        req: Request<pb::RenderExtensionViewRequest>,
    ) -> Result<Response<pb::RenderExtensionViewReply>, Status> {
        let r = req.into_inner();
        let json_obj =
            |what: &str, s: &str| -> Result<serde_json::Map<String, serde_json::Value>, Status> {
                if s.trim().is_empty() {
                    return Ok(Default::default());
                }
                match serde_json::from_str(s) {
                    Ok(serde_json::Value::Object(m)) => Ok(m),
                    _ => Err(Status::invalid_argument(format!("{what} is a JSON object"))),
                }
            };
        let form = json_obj("form_json", &r.form_json)?;
        let result = if r.result_json.trim().is_empty() {
            None
        } else {
            Some(
                serde_json::from_str(&r.result_json)
                    .map_err(|e| Status::invalid_argument(format!("result_json: {e}")))?,
            )
        };
        let vr = oxytalon_core::ext_views::ViewRequest {
            extension: r.id,
            view: r.view,
            flow: (r.flow_id != 0).then_some(r.flow_id),
            finding: (r.finding_id != 0).then_some(r.finding_id),
            form,
            result,
        };
        let out = blocking(&self.engine, move |e| e.render_extension_view(&vr)).await?;
        Ok(Response::new(convert::rendered_view_to_pb(out)))
    }

    async fn extension_views_for_flow(
        &self,
        req: Request<pb::ExtensionViewsForFlowRequest>,
    ) -> Result<Response<pb::ExtensionViewsForFlowReply>, Status> {
        let id = req.into_inner().flow_id;
        let list = blocking(&self.engine, move |e| e.extension_views_for_flow(id)).await?;
        Ok(Response::new(pb::ExtensionViewsForFlowReply {
            views: list.into_iter().map(convert::flow_ext_view_to_pb).collect(),
        }))
    }

    async fn extension_views_for_finding(
        &self,
        req: Request<pb::ExtensionViewsForFindingRequest>,
    ) -> Result<Response<pb::ExtensionViewsForFindingReply>, Status> {
        let id = req.into_inner().finding_id;
        let list = blocking(&self.engine, move |e| e.extension_views_for_finding(id)).await?;
        Ok(Response::new(pb::ExtensionViewsForFindingReply {
            views: list.into_iter().map(convert::flow_ext_view_to_pb).collect(),
        }))
    }

    async fn fill_extension_cell(
        &self,
        req: Request<pb::FillExtensionCellRequest>,
    ) -> Result<Response<pb::FillExtensionCellReply>, Status> {
        let r = req.into_inner();
        let cr = oxytalon_core::ext_views::CellRequest {
            extension: r.id,
            name: r.name,
            flow: (r.flow_id != 0).then_some(r.flow_id),
        };
        let text = blocking(&self.engine, move |e| e.fill_extension_cell(&cr)).await?;
        Ok(Response::new(pb::FillExtensionCellReply { text }))
    }

    async fn get_module_loadable(
        &self,
        _req: Request<pb::GetModuleLoadableRequest>,
    ) -> Result<Response<pb::ModuleLoadable>, Status> {
        Ok(Response::new(convert::loadable_to_pb(
            self.engine.module_loadable(),
        )))
    }

    async fn set_module_loadable(
        &self,
        req: Request<pb::ModuleLoadable>,
    ) -> Result<Response<pb::ModuleLoadable>, Status> {
        let actor = self.actor(&req);
        let next = convert::loadable_from_pb(req.into_inner());
        let l = blocking(&self.engine, move |e| e.set_module_loadable(&actor, next)).await?;
        Ok(Response::new(convert::loadable_to_pb(l)))
    }

    async fn list_checks(
        &self,
        _req: Request<pb::ListChecksRequest>,
    ) -> Result<Response<pb::ListChecksReply>, Status> {
        Ok(Response::new(pb::ListChecksReply {
            checks: self
                .engine
                .checks()
                .into_iter()
                .map(convert::check_to_pb)
                .collect(),
        }))
    }

    async fn set_check_enabled(
        &self,
        req: Request<pb::SetCheckEnabledRequest>,
    ) -> Result<Response<pb::CheckInfo>, Status> {
        let actor = self.actor(&req);
        let r = req.into_inner();
        let action = Action::CheckSet {
            id: r.id,
            enabled: r.enabled,
        };
        match self.perform(&actor, action).await? {
            Outcome::Check(c) => Ok(Response::new(convert::check_to_pb(*c))),
            o => Err(unexpected(o)),
        }
    }

    async fn passive_scan_status(
        &self,
        _req: Request<pb::PassiveScanStatusRequest>,
    ) -> Result<Response<pb::PassiveScanStatusReply>, Status> {
        let s = blocking(&self.engine, |e| e.passive_status()).await?;
        Ok(Response::new(convert::passive_status_to_pb(s)))
    }

    async fn rescan_passive(
        &self,
        req: Request<pb::RescanPassiveRequest>,
    ) -> Result<Response<pb::RescanPassiveReply>, Status> {
        let actor = self.writer(&req)?;
        let r = req.into_inner();
        let p = blocking(&self.engine, move |e| {
            e.rescan_passive(&actor, r.batch as usize, r.restart)
        })
        .await?;
        Ok(Response::new(convert::rescan_to_pb(p)))
    }

    async fn generate_report(
        &self,
        req: Request<pb::GenerateReportRequest>,
    ) -> Result<Response<pb::GenerateReportReply>, Status> {
        let actor = lock::plain(&self.actor(&req));
        let r = req.into_inner();
        let format = oxytalon_core::ReportFormat::parse(&r.format).map_err(to_status)?;
        let filter = convert::finding_filter_from_pb(r.filter, 0, 0).map_err(to_status)?;
        let min_tier = convert::min_tier_from_pb(&r.min_tier).map_err(to_status)?;
        let report = blocking(&self.engine, move |e| {
            e.report(&actor, format, &filter, min_tier)
        })
        .await?;
        Ok(Response::new(convert::report_to_pb(report)))
    }
}

/// Run a daemon for `project` until Ctrl-C, SIGTERM (Ctrl-Break or console
/// close on Windows) or a Shutdown call. Refused while another daemon runs on
/// this computer, for whatever project (see [`host`]).
pub async fn serve(project: &Path, system: SystemScopeSource) -> Result<(), Error> {
    serve_with(project, system, None).await
}

/// [`serve`], with entrances for the agents' accounts the project lists (see
/// [`doors`]), each connection served by `agents`.
pub async fn serve_with(
    project: &Path,
    system: SystemScopeSource,
    agents: Option<doors::ServeAgent>,
) -> Result<(), Error> {
    use oxytalon_net::Resolver;

    let project = std::fs::canonicalize(project)
        .map_err(|e| Error::new(ErrorCode::NotFound, format!("{}: {e}", project.display())))?;
    transport::check_endpoint(&project)?;
    // One server on the whole computer. Declared before the engine, so that it
    // is given back after the project is closed.
    let _host = host::take(&project).await?;
    // Takes the project lock: from here on no other engine can run, so a
    // socket file left behind by a crash is safe to remove.
    let opening = Engine::start(&project, system, Resolver::System, "daemon")?;
    serve_opening(&project, opening, agents).await
}

/// Whose proxy or Intercept a request means: a name, the shared one when it
/// is empty, the caller's own when there is none.
fn whose(person: &Option<String>) -> Whose<'_> {
    match person.as_deref() {
        None => Whose::Caller,
        Some("") => Whose::Shared,
        Some(p) => Whose::Person(p),
    }
}

/// The listeners of `actor`.
fn proxy_status_reply(engine: &Engine, actor: &Origin) -> pb::ProxyStatusReply {
    let person = actor.person();
    let listening: Vec<String> = engine
        .proxy_listening()
        .into_iter()
        .filter(|r| r.person.as_deref() == person)
        .map(|r| r.listen.to_string())
        .collect();
    pb::ProxyStatusReply {
        running: !listening.is_empty(),
        listen: listening.first().cloned().unwrap_or_default(),
        listening,
        page_label: oxytalon_core::PAGE_LABEL.into(),
        person: person.unwrap_or_default().into(),
    }
}

/// Serve an already open engine on its project's socket (named pipe on
/// Windows) until a stop signal or a Shutdown call. For embedding (and tests
/// that drive the engine directly while clients use the socket).
pub async fn serve_engine(engine: Arc<Engine>) -> Result<(), Error> {
    serve_engine_with(engine, None).await
}

/// [`serve_engine`] with [`serve_with`]'s entrances.
pub async fn serve_engine_with(
    engine: Arc<Engine>,
    agents: Option<doors::ServeAgent>,
) -> Result<(), Error> {
    let project = engine.status()?.project;
    serve_opening(&project, oxytalon_core::Opening::Open(engine), agents).await
}

/// Serve a project that is open, or that waits for its key
/// ([`waiting::Waiting`]).
async fn serve_opening(
    project: &Path,
    opening: oxytalon_core::Opening,
    agents: Option<doors::ServeAgent>,
) -> Result<(), Error> {
    let listener = transport::bind(project)?;
    let service = waiting::Waiting::new(opening, agents).await?;
    tracing::info!(endpoint = %transport::describe(project), "daemon listening");

    let stop = {
        let (service, shutdown) = (service.clone(), service.shutdown());
        async move {
            let by_call = tokio::select! {
                _ = shutdown.notified() => true,
                _ = signal::stop() => false,
            };
            // Their calls would keep the server from ending.
            service.close_entrances().await;
            if let (false, Some(engine)) = (by_call, service.engine()) {
                engine.drain_intercept(&Origin::System).await;
                engine.close_oast().await;
                engine.shutting_down(&Origin::System);
            }
        }
    };
    let served = tonic::transport::Server::builder()
        .add_service(service.clone())
        .serve_with_incoming_shutdown(listener.incoming(), stop)
        .await
        .map_err(|e| Error::internal(format!("server: {e}")));
    tracing::info!("daemon stopped");
    if let Some(engine) = service.engine() {
        let _ = engine.store_log_lines();
    }
    served
}

pub type Client = pb::oxy_talon_client::OxyTalonClient<Keyed>;

/// Largest reply a client accepts (reports over thousands of findings
/// exceed tonic's 4 MiB default).
pub const MAX_MESSAGE: usize = 64 << 20;

/// Run the engine inside this process and return a client for it, for
/// one-shot use (CI, containers). The client speaks the same API over an
/// in-memory stream, so one-shot commands behave exactly like daemon ones.
/// The engine holds the project lock until the returned [`OneShot`] is dropped.
pub async fn in_process(project: &Path, system: SystemScopeSource) -> Result<OneShot, Error> {
    in_process_with(project, system, Keys::default()).await
}

/// [`in_process`] with what the client knows about the owner's passphrase.
pub async fn in_process_with(
    project: &Path,
    system: SystemScopeSource,
    keys: Keys,
) -> Result<OneShot, Error> {
    let project = std::fs::canonicalize(project)
        .map_err(|e| Error::new(ErrorCode::NotFound, format!("{}: {e}", project.display())))?;
    let engine = Engine::open(&project, system, oxytalon_net::Resolver::System, "oneshot")?;
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<tokio::io::DuplexStream, std::io::Error>>(4);
    let service = Service {
        engine: engine.clone(),
        shutdown: Arc::new(Notify::new()),
        doors: Arc::default(),
        caller: None,
    };
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(tonic::service::interceptor::InterceptedService::new(
                versions::Versioned {
                    engine: engine.clone(),
                    inner: OxyTalonServer::new(service),
                },
                admission(engine.clone()),
            ))
            .serve_with_incoming(tokio_stream::wrappers::ReceiverStream::new(rx)),
    );
    let channel = tonic::transport::Endpoint::from_static("http://oxytalon.local")
        .connect_with_connector(tower::service_fn(move |_| {
            let tx = tx.clone();
            async move {
                let (client, server) = tokio::io::duplex(1 << 16);
                tx.send(Ok(server))
                    .await
                    .map_err(|_| std::io::Error::other("in-process engine stopped"))?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(client))
            }
        }))
        .await
        .map_err(|e| Error::internal(format!("in-process engine: {e}")))?;
    Ok(OneShot {
        client: keys.client(channel),
        engine,
        server,
    })
}

pub struct OneShot {
    pub client: Client,
    engine: Arc<Engine>,
    server: tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
}

impl OneShot {
    /// For tests: what somebody else does in this project meanwhile.
    #[doc(hidden)]
    pub fn engine(&self) -> &Arc<Engine> {
        &self.engine
    }

    /// For tests that must not touch the lock of whoever runs them.
    #[doc(hidden)]
    pub fn use_lock_file(&self, file: &std::path::Path, rounds: u32) -> Result<(), Error> {
        self.engine.use_lock_file(file, rounds)
    }

    /// Record the stop in the audit log and release the project lock.
    pub async fn finish(self) {
        self.engine.drain_intercept(&Origin::System).await;
        self.engine.close_oast().await;
        self.engine.shutting_down(&Origin::System);
        drop(self.client);
        self.server.abort();
        let _ = self.server.await;
    }
}

/// Connect to a project's daemon over its Unix socket (named pipe on Windows).
pub async fn connect(project: &Path) -> Result<Client, Error> {
    connect_with(project, Keys::default()).await
}

/// [`connect`] with what the client knows about the owner's passphrase.
pub async fn connect_with(project: &Path, keys: Keys) -> Result<Client, Error> {
    let project = project.to_path_buf();
    // A refusal by the transport (on Windows: the pipe is not served by this
    // user) is reported as such, not as "no daemon": the caller must not
    // start a daemon and try again.
    let refused = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
    let refused_in = refused.clone();
    // The URI is required by the API but unused: the connector dials the socket.
    let channel = tonic::transport::Endpoint::from_static("http://oxytalon.local")
        .connect_with_connector(tower::service_fn(move |_| {
            let project = project.clone();
            let refused = refused_in.clone();
            async move {
                let stream = transport::dial(&project).await.inspect_err(|e| {
                    if e.kind() == std::io::ErrorKind::PermissionDenied {
                        *refused.lock().unwrap_or_else(|p| p.into_inner()) = Some(e.to_string());
                    }
                })?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
            }
        }))
        .await
        .map_err(|e| {
            if let Some(m) = refused.lock().unwrap_or_else(|p| p.into_inner()).take() {
                return Error::new(ErrorCode::PermissionDenied, m);
            }
            Error::new(
                ErrorCode::NotFound,
                format!("no daemon is running for this project ({e})"),
            )
        })?;
    Ok(keys.client(channel))
}

/// Connect through the entrance at `address`, which the project's lead gives
/// to a person of the team. It works for that person's account only, and the
/// daemon takes who is calling from there.
pub async fn connect_entrance(address: &str) -> Result<Client, Error> {
    // Tried by itself first: what refuses it is not to be read as "no daemon".
    drop(transport::account::dial(address).await?);
    let address = address.to_string();
    let channel = tonic::transport::Endpoint::from_static("http://oxytalon.local")
        .connect_with_connector(tower::service_fn(move |_| {
            let address = address.clone();
            async move {
                let stream = transport::account::dial(&address)
                    .await
                    .map_err(|e| std::io::Error::other(e.message))?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
            }
        }))
        .await
        .map_err(|e| Error::new(ErrorCode::NotFound, format!("the entrance closed ({e})")))?;
    Ok(Keys::default().client(channel))
}

/// Resolves on Ctrl-C or SIGTERM (Ctrl-C, Ctrl-Break or console close on
/// Windows): for clients that hold child processes (ssh) they must end.
pub async fn stop_signal() {
    signal::stop().await
}

/// Connect to a remote project's daemon over ssh (see [`remote`]). Fails
/// with `NotFound` when ssh works but no daemon listens there (start one
/// with [`remote::Remote::start_daemon`]); every other error names what
/// failed (ssh missing, authentication, host key, ...). The connection is
/// re-established, with a new ssh process, after it drops.
pub async fn connect_remote(r: &remote::Remote, keys: Keys) -> Result<Client, Error> {
    // Dial once here, so the caller gets ssh's own reason for a failure;
    // tonic's connector gets this stream and dials again on reconnects.
    let first = transport::ssh::dial(r).await?;
    // The lock is about the account of the daemon, not about a person of the
    // team, and what unlocks it is not for the entrance to see.
    let keys = match r.url.entrance() {
        Some(_) => Keys::default(),
        None => keys,
    };
    let first = Arc::new(std::sync::Mutex::new(Some(first)));
    let r = r.clone();
    let channel = tonic::transport::Endpoint::from_static("http://oxytalon.remote")
        .user_agent(remote::REMOTE_USER_AGENT)
        .map_err(|e| Error::internal(e.to_string()))?
        .connect_with_connector(tower::service_fn(move |_| {
            let first = first.clone();
            let r = r.clone();
            async move {
                let taken = first.lock().ok().and_then(|mut f| f.take());
                let stream = match taken {
                    Some(s) => s,
                    None => transport::ssh::dial(&r)
                        .await
                        .map_err(|e| std::io::Error::other(e.message))?,
                };
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
            }
        }))
        .await
        .map_err(|e| Error::internal(format!("remote daemon: {e}")))?;
    Ok(keys.client(channel))
}

/// Join this process's standard input and output to the project's daemon
/// socket until either side closes: `oxytalon bridge`, the remote end of the
/// control channel for ssh clients whose `-W` cannot reach a Unix socket
/// (OpenSSH before 9.4). Fails with `NotFound` (exit 3) when no daemon runs.
pub async fn bridge_stdio(project: &Path) -> Result<(), Error> {
    let stream = transport::dial(project).await.map_err(|e| {
        Error::new(
            ErrorCode::NotFound,
            format!("no daemon is running for this project ({e})"),
        )
    })?;
    join_stdio(stream, b"").await
}

/// The same for the entrance at `address`: how a person of the team gets in
/// from another machine. It runs in that person's account on the daemon's
/// host, which is what the daemon lets in, and checks who serves the address.
pub async fn bridge_entrance(address: &str) -> Result<(), Error> {
    join_stdio(transport::account::dial(address).await?, b"").await
}

/// Join this process's standard input and output to `stream`. The end of the
/// input is passed on, after `end`, and the rest of the answers still come;
/// the end of `stream` ends it, also while the input is open.
async fn join_stdio(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    end: &[u8],
) -> Result<(), Error> {
    let (mut from, mut to) = tokio::io::split(stream);
    let send = async {
        tokio::io::copy(&mut tokio::io::stdin(), &mut to).await?;
        tokio::io::AsyncWriteExt::write_all(&mut to, end).await?;
        tokio::io::AsyncWriteExt::shutdown(&mut to).await?;
        std::io::Result::Ok(())
    };
    let receive = async {
        let mut out = tokio::io::stdout();
        tokio::io::copy(&mut from, &mut out).await?;
        tokio::io::AsyncWriteExt::flush(&mut out).await
    };
    tokio::pin!(receive);
    let done = tokio::select! {
        r = &mut receive => r,
        r = send => match r {
            Ok(()) => receive.await,
            Err(e) => Err(e),
        },
    };
    match done {
        Ok(()) => Ok(()),
        // The client or the daemon went away: the end of the connection.
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::UnexpectedEof
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(Error::internal(format!("connection: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_model::scope::SystemScope;
    use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Scheme};
    use tokio_stream::StreamExt;

    #[test]
    fn a_call_the_server_lacks_says_that_it_is_older() {
        let e = from_status(&Status::unimplemented(""));
        assert_eq!(e.code, ErrorCode::Conflict);
        assert!(e.message.contains("older version"), "{}", e.message);
    }

    fn flow(host: &str, status: u16, body: &[u8]) -> NewFlow {
        NewFlow {
            origin: Origin::User("t".into()),
            scheme: Scheme::Http,
            host: host.into(),
            port: 80,
            ip: Some("10.0.0.1".parse().unwrap()),
            http_version: HttpVersion::Http11,
            method: "POST".into(),
            target: "/upload?x=1".into(),
            request: CapturedMessage {
                head: b"POST /upload?x=1 HTTP/1.1\r\nHost: h\r\n\r\n".to_vec(),
                body: body.to_vec(),
                body_truncated: false,
                trailers: Vec::new(),
            },
            response: Some(CapturedMessage {
                head: format!("HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\n\r\n")
                    .into_bytes(),
                body: b"server says hi".to_vec(),
                body_truncated: false,
                trailers: Vec::new(),
            }),
            status: Some(status),
            started_ms: 1,
            ttfb_ms: Some(2),
            duration_ms: Some(3),
            tls: None,
            error: None,
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
        }
    }

    /// A program that speaks the API itself, without the passphrase, tries
    /// every other way to be the owner.
    #[tokio::test]
    async fn the_lock_holds_against_calls_made_by_hand() {
        const PASS: &str = "correct horse battery";
        const NEXT: &str = "another long passphrase";
        fn call<T>(m: T, headers: &[(&'static str, &str)]) -> Request<T> {
            let mut r = Request::new(m);
            for (k, v) in headers {
                r.metadata_mut().insert(*k, v.parse().unwrap());
            }
            r
        }
        fn code<T>(r: Result<Response<T>, Status>) -> Option<ErrorCode> {
            r.err().map(|s| from_status(&s).code)
        }
        let policy = || pb::SetAgentPolicyRequest {
            mode: Some("auto".into()),
            ..Default::default()
        };

        let dir = tempfile::tempdir().unwrap();
        let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
        let one = in_process(&project, SystemScopeSource::Fixed(SystemScope::Absent))
            .await
            .unwrap();
        let file = dir.path().join("lock.json");
        one.engine.use_lock_file(&file, 1000).unwrap();
        let mut c = one.client.clone();
        let set = |current: Option<&str>, new: &str| pb::SetLockRequest {
            current: current.map(Into::into),
            passphrase: new.into(),
        };

        // An agent cannot lock the owner out.
        let r = c
            .set_lock(call(set(None, PASS), &[(ACTOR_KEY, "agent:eve")]))
            .await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        let token = c
            .set_lock(set(None, PASS))
            .await
            .unwrap()
            .into_inner()
            .token;
        let own: &[(&str, &str)] = &[(UNLOCK_KEY, &token)];
        let r = c.set_agent_policy(call(policy(), own)).await;
        assert_eq!(code(r), None);

        // No token, one made up, and one that is nearly right.
        let mut near = token.clone();
        let last = if near.pop() == Some('0') { '1' } else { '0' };
        near.push(last);
        for t in [None, Some(""), Some("x"), Some(near.as_str())] {
            let headers: Vec<_> = t.map(|t| (UNLOCK_KEY, t)).into_iter().collect();
            let r = c.set_agent_policy(call(policy(), &headers)).await;
            assert_eq!(code(r), Some(ErrorCode::Locked), "{t:?}");
        }
        // An agent stays one, also with the owner's token; the name that
        // stands for a locked caller cannot be taken.
        let r = c
            .set_agent_policy(call(
                policy(),
                &[(UNLOCK_KEY, token.as_str()), (ACTOR_KEY, "agent:eve")],
            ))
            .await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        for name in ["agent:no-passphrase", "agent:No-Passphrase", "user:local"] {
            let r = c
                .set_agent_policy(call(policy(), &[(ACTOR_KEY, name)]))
                .await;
            assert_eq!(code(r), Some(ErrorCode::InvalidArgument), "{name}");
        }
        // A client that says it can ask is told to, and nothing is held.
        let module = pb::SetModuleEnabledRequest {
            id: "oast".into(),
            enabled: true,
        };
        let r = c
            .set_module_enabled(call(module.clone(), &[(ASK_KEY, "1")]))
            .await;
        assert_eq!(code(r), Some(ErrorCode::Locked));
        let list = pb::ListApprovalsRequest::default();
        let held = c.list_approvals(list).await.unwrap().into_inner();
        assert!(held.approvals.is_empty(), "{held:?}");
        // One that does not say so asks the owner through the queue.
        let r = c.set_module_enabled(module).await;
        assert_eq!(code(r), Some(ErrorCode::PendingApproval));

        // A token ends with "lock now", and all of them with a new passphrase.
        let unlock = |p: &str| pb::UnlockRequest {
            passphrase: p.into(),
        };
        let other = c.unlock(unlock(PASS)).await.unwrap().into_inner().token;
        let theirs: &[(&str, &str)] = &[(UNLOCK_KEY, &other)];
        c.lock_again(call(pb::LockAgainRequest {}, theirs))
            .await
            .unwrap();
        let r = c.set_agent_policy(call(policy(), theirs)).await;
        assert_eq!(code(r), Some(ErrorCode::Locked));
        let r = c.set_agent_policy(call(policy(), own)).await;
        assert_eq!(code(r), None, "the other one goes on");
        let new = c.set_lock(set(Some(PASS), NEXT)).await.unwrap();
        let new = new.into_inner().token;
        let r = c.set_agent_policy(call(policy(), own)).await;
        assert_eq!(code(r), Some(ErrorCode::Locked));

        // Someone else's lock file put in place of the owner's opens nothing.
        let mine = std::fs::read(&file).unwrap();
        std::fs::remove_file(&file).unwrap();
        let evil = dir.path().join("evil");
        std::fs::create_dir(&evil).unwrap();
        let p2 = oxytalon_core::create_project(&evil.join("p")).unwrap();
        let two = in_process(&p2, SystemScopeSource::Fixed(SystemScope::Absent))
            .await
            .unwrap();
        two.engine.use_lock_file(&file, 1000).unwrap();
        const EVIL: &str = "the attacker's own words";
        let mut c2 = two.client.clone();
        c2.set_lock(set(None, EVIL)).await.unwrap();
        let r = c.unlock(unlock(EVIL)).await;
        assert_eq!(code(r), Some(ErrorCode::PermissionDenied));
        let r = c
            .set_agent_policy(call(policy(), &[(UNLOCK_KEY, new.as_str())]))
            .await;
        assert_eq!(code(r), None, "the owner is still let in");
        let s = c.lock_status(pb::LockStatusRequest { require: false });
        let s = s.await.unwrap().into_inner();
        assert!(s.on && !s.unlocked, "{s:?}");
        assert!(s.problem.contains("replaced"), "{s:?}");
        std::fs::write(&file, mine).unwrap();
        two.finish().await;
        one.finish().await;
    }

    /// A client with a way to ask asks once, tries again after a wrong
    /// passphrase, and sends the refused call again.
    #[tokio::test]
    async fn a_client_asks_for_the_passphrase_when_a_call_needs_it() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const PASS: &str = "correct horse battery";
        let dir = tempfile::tempdir().unwrap();
        let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let n = asked.clone();
        let keys = Keys::asking(Box::new(move |again: bool| {
            let i = n.fetch_add(1, Ordering::SeqCst);
            assert_eq!(again, i > 0);
            Some(if i == 0 { "not this one at all" } else { PASS }.into())
        }));
        let system = SystemScopeSource::Fixed(SystemScope::Absent);
        let one = in_process_with(&project, system, keys.clone())
            .await
            .unwrap();
        let file = dir.path().join("lock.json");
        one.engine.use_lock_file(&file, 1000).unwrap();
        let mut c = one.client.clone();
        c.set_lock(pb::SetLockRequest {
            current: None,
            passphrase: PASS.into(),
        })
        .await
        .unwrap();

        // Reading asks nothing.
        c.status(pb::StatusRequest {}).await.unwrap();
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        let module = |id: &str| pb::SetModuleEnabledRequest {
            id: id.into(),
            enabled: true,
        };
        // Two calls at once: one question (and one more after the wrong
        // answer), and both go through.
        let mut d = one.client.clone();
        let (a, b) = tokio::join!(
            c.set_module_enabled(module("oast")),
            d.set_module_enabled(module("discover"))
        );
        a.unwrap();
        b.unwrap();
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        c.set_module_enabled(module("scanner.active"))
            .await
            .unwrap();
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        assert!(!format!("{c:?}").contains(&keys.token().unwrap()));
        one.finish().await;
    }

    #[tokio::test]
    async fn flows_over_grpc() {
        let dir = tempfile::tempdir().unwrap();
        let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
        let one = in_process(&project, SystemScopeSource::Fixed(SystemScope::Absent))
            .await
            .unwrap();
        let mut c = one.client.clone();

        let bad = c
            .subscribe(pb::SubscribeRequest {
                flow_query: Some("status>>1".into()),
            })
            .await
            .unwrap_err();
        assert_eq!(bad.code(), tonic::Code::InvalidArgument);
        let mut events = c
            .subscribe(pb::SubscribeRequest {
                flow_query: Some("status>=500 resp.body~\"says\"".into()),
            })
            .await
            .unwrap()
            .into_inner();

        let binary: Vec<u8> = (0..=255u8).cycle().take(70_000).collect();
        one.engine
            .record_flow(flow("a.test", 200, &binary))
            .unwrap();
        one.engine.record_flow(flow("b.test", 503, b"")).unwrap();

        // Only the matching flow reaches the filtered stream.
        let e = tokio::time::timeout(std::time::Duration::from_secs(5), events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        match e.kind {
            Some(pb::event::Kind::FlowRecorded(f)) => {
                assert_eq!((f.id, f.host.as_str(), f.status), (2, "b.test", Some(503)));
                assert_eq!((f.path.as_str(), f.origin.as_str()), ("/upload", "user:t"));
            }
            other => panic!("{other:?}"),
        }

        let r = c
            .query_flows(pb::QueryFlowsRequest {
                query: "host:*.test".into(),
                limit: 1,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(r.flows.len(), 1);
        assert_eq!(r.flows[0].id, 2);
        assert_eq!(r.next_after_id, Some(2));
        assert_eq!(r.flows[0].content_type.as_deref(), Some("text/plain"));
        let r = c
            .query_flows(pb::QueryFlowsRequest {
                query: "host:*.test".into(),
                limit: 1,
                after_id: r.next_after_id,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(r.flows[0].id, 1);

        let err = c
            .query_flows(pb::QueryFlowsRequest {
                query: "status>=500 AND (".into(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let e = from_status(&err);
        assert_eq!(e.code, ErrorCode::InvalidArgument);
        assert!(e.message.contains("position 17"), "{}", e.message);

        // Raw bytes arrive exactly, capped, with markers.
        let f = c
            .get_flow(pb::GetFlowRequest {
                id: 1,
                max_bytes: 0,
                offset: 0,
                decoded: false,
                hide_credentials: false,
            })
            .await
            .unwrap()
            .into_inner()
            .flow
            .unwrap();
        assert_eq!(f.ip.as_deref(), Some("10.0.0.1"));
        assert_eq!(f.http_version, "HTTP/1.1");
        let req = f.request.unwrap();
        let body = req.body.unwrap();
        assert_eq!(body.data, binary[..64 << 10]);
        assert!(body.truncated);
        assert_eq!(body.total_len, binary.len() as u64);
        let rest = c
            .get_flow(pb::GetFlowRequest {
                id: 1,
                max_bytes: 1 << 30,
                offset: body.data.len() as u64,
                decoded: false,
                hide_credentials: false,
            })
            .await
            .unwrap()
            .into_inner()
            .flow
            .unwrap()
            .request
            .unwrap()
            .body
            .unwrap();
        assert!(!rest.truncated);
        assert_eq!([body.data, rest.data].concat(), binary);
        let resp = f.response.unwrap();
        assert_eq!(resp.body.unwrap().data, b"server says hi");

        let missing = c
            .get_flow(pb::GetFlowRequest {
                id: 42,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(missing.code(), tonic::Code::NotFound);
        one.finish().await;
    }

    #[tokio::test]
    async fn replay_over_grpc() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
        let one = in_process(&project, SystemScopeSource::Fixed(SystemScope::Absent))
            .await
            .unwrap();
        let mut c = one.client.clone();

        // An origin that echoes the request line.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let line = buf[..n].split(|b| *b == b'\r').next().unwrap().to_vec();
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", line.len());
                let _ = s.write_all(&[head.as_bytes(), &line].concat()).await;
            }
        });
        c.new_engagement(pb::NewEngagementRequest {
            name: "lab".into(),
            scope: Some(pb::Scope {
                allow: vec![pb::Rule {
                    cidr: Some("127.0.0.1/32".into()),
                    ports: vec![port.to_string()],
                    ..Default::default()
                }],
                deny: vec![],
            }),
        })
        .await
        .unwrap();

        use pb::create_replay_session_request::Source;
        let raw = |url: String, request: &[u8]| {
            Some(Source::Raw(pb::RawReplaySource {
                url,
                request: request.to_vec(),
                sni: None,
                http_version: None,
            }))
        };
        let s = c
            .create_replay_session(pb::CreateReplaySessionRequest {
                name: "probe".into(),
                source: raw(
                    format!("http://127.0.0.1:{port}"),
                    b"GET /one HTTP/1.1\r\n\r\n",
                ),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .session
            .unwrap();
        assert_eq!(s.target.as_ref().unwrap().http_version, "HTTP/1.1");
        let err = c
            .create_replay_session(pb::CreateReplaySessionRequest {
                name: "probe".into(),
                source: raw(format!("http://127.0.0.1:{port}"), b"x"),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(from_status(&err).code, ErrorCode::Conflict);

        let send = |c: &mut Client| {
            let mut c = c.clone();
            async move {
                c.send_replay(pb::SendReplayRequest {
                    session: "probe".into(),
                    ..Default::default()
                })
                .await
            }
        };
        let r1 = send(&mut c).await.unwrap().into_inner();
        let resp = r1.response.unwrap();
        assert_eq!(resp.body.unwrap().data, b"GET /one HTTP/1.1");
        c.update_replay_session(pb::UpdateReplaySessionRequest {
            session: s.id.to_string(),
            request: Some(b"GET /two HTTP/1.1\r\n\r\n".to_vec()),
            ..Default::default()
        })
        .await
        .unwrap();
        let r2 = send(&mut c).await.unwrap().into_inner();
        let (a, b) = (r1.flow.unwrap().id, r2.flow.unwrap().id);

        let d = c
            .diff_flows(pb::DiffFlowsRequest {
                a,
                b,
                request: false,
                raw: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!d.identical);
        let Some(pb::body_diff::Kind::Text(t)) = d.body.unwrap().kind else {
            panic!("text diff expected")
        };
        let ops: Vec<(&str, &str)> = t.hunks[0]
            .lines
            .iter()
            .map(|l| (l.op.as_str(), l.text.as_str()))
            .collect();
        assert_eq!(
            ops,
            [
                ("remove", "GET /one HTTP/1.1"),
                ("add", "GET /two HTTP/1.1")
            ]
        );

        // Out of scope: the error code survives the wire; the send is on record.
        c.update_replay_session(pb::UpdateReplaySessionRequest {
            session: "probe".into(),
            url: Some(format!("http://127.0.0.1:{}", port.wrapping_add(1).max(1))),
            ..Default::default()
        })
        .await
        .unwrap();
        let err = send(&mut c).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert_eq!(from_status(&err).code, ErrorCode::OutOfScope);

        let g = c
            .get_replay_session(pb::GetReplaySessionRequest {
                session: "probe".into(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(g.sends.len(), 3);
        assert_eq!(g.session.unwrap().request, b"GET /two HTTP/1.1\r\n\r\n");
        assert!(
            g.sends[2]
                .error
                .as_deref()
                .unwrap()
                .contains("out of scope")
        );
        let list = c
            .list_replay_sessions(pb::ListReplaySessionsRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(list.sessions.len(), 1);
        assert!(list.sessions[0].request.is_empty());
        assert_eq!(list.sessions[0].send_count, 3);

        c.delete_replay_session(pb::DeleteReplaySessionRequest {
            session: "probe".into(),
        })
        .await
        .unwrap();
        let err = c
            .get_replay_session(pb::GetReplaySessionRequest {
                session: "probe".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        let audit = c
            .audit(pb::AuditRequest {
                limit: 100,
                verify: true,
            })
            .await
            .unwrap()
            .into_inner();
        let actions: Vec<&str> = audit
            .entries
            .iter()
            .map(|e| e.action.as_str())
            .filter(|a| a.starts_with("replay."))
            .collect();
        assert_eq!(
            actions,
            [
                "replay.create",
                "replay.send",
                "replay.update",
                "replay.send",
                "replay.update",
                "replay.send",
                "replay.delete"
            ]
        );
        one.finish().await;
    }

    /// A short project directory: Unix socket paths are limited to ~100 bytes.
    fn short_project() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = if cfg!(unix) {
            tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
        } else {
            tempfile::Builder::new().prefix("oxy").tempdir()
        }
        .unwrap();
        let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
        (dir, p)
    }

    fn no_system_scope() -> SystemScopeSource {
        SystemScopeSource::Fixed(SystemScope::Absent)
    }

    #[test]
    fn pipe_names_are_per_project() {
        let a = pipe_name(Path::new(r"\\?\C:\work\a"));
        assert!(a.starts_with(r"\\.\pipe\oxytalon-"), "{a}");
        assert_eq!(a.len(), r"\\.\pipe\oxytalon-".len() + 16);
        assert_eq!(a, pipe_name(Path::new(r"\\?\C:\work\a")));
        assert_ne!(a, pipe_name(Path::new(r"\\?\C:\work\b")));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn second_daemon_cannot_take_over_the_endpoint() {
        let (_dir, p) = short_project();
        let first = tokio::spawn({
            let p = p.clone();
            async move { serve(&p, no_system_scope()).await }
        });
        let mut c = None;
        for _ in 0..100 {
            if let Ok(client) = connect(&p).await {
                c = Some(client);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut c = c.expect("first daemon reachable");

        // A second daemon for the same project is refused before it touches
        // the socket or pipe...
        let err = serve(&p, no_system_scope()).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Conflict, "{err:?}");
        // ... and on Windows nothing can create the pipe name while it is held.
        #[cfg(windows)]
        {
            let err = transport::bind(&p).err().expect("pipe name is taken");
            assert_eq!(err.code, ErrorCode::Conflict, "{err:?}");
        }

        // The first daemon still answers, over several connections.
        for _ in 0..3 {
            let s = c.status(pb::StatusRequest {}).await.unwrap().into_inner();
            assert_eq!(s.pid, std::process::id());
            c = connect(&p).await.unwrap();
        }
        c.shutdown(pb::ShutdownRequest {}).await.unwrap();
        drop(c);
        tokio::time::timeout(Duration::from_secs(10), first)
            .await
            .expect("daemon stops")
            .unwrap()
            .unwrap();
        assert!(connect(&p).await.is_err(), "endpoint gone after stop");
    }

    /// A process that creates the pipe name first (squatting) makes the
    /// daemon refuse to start instead of sharing the name.
    #[cfg(windows)]
    #[tokio::test]
    async fn daemon_refuses_a_squatted_pipe() {
        let (_dir, p) = short_project();
        let name = pipe_name(&std::fs::canonicalize(&p).unwrap());
        let _squatter = tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)
            .unwrap();
        let err = serve(&p, no_system_scope()).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Conflict, "{err:?}");
    }

    /// The daemon's pipe has the owner-only descriptor (read back from a
    /// client end), and a client's connection passes the server check.
    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pipe_is_owner_only_and_the_server_is_checked() {
        let (_dir, p) = short_project();
        let daemon = tokio::spawn({
            let p = p.clone();
            async move { serve(&p, no_system_scope()).await }
        });
        let mut c = None;
        for _ in 0..100 {
            if let Ok(client) = connect(&p).await {
                c = Some(client);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut c = c.expect("daemon reachable");
        // `dial` is what `connect` uses: it opens and checks.
        let pipe = transport::dial(&p).await.unwrap();
        let user = oxytalon_winsec::current_user_sid().unwrap();
        let sddl =
            oxytalon_winsec::handle_sddl(std::os::windows::io::AsHandle::as_handle(&pipe)).unwrap();
        eprintln!("daemon pipe: {sddl}");
        let handle = std::os::windows::io::AsHandle::as_handle(&pipe);
        assert_eq!(oxytalon_winsec::handle_owner(handle).unwrap(), user);
        assert!(sddl.contains("D:P("), "{sddl}");
        assert!(
            oxytalon_winsec::grants_only_me(&sddl, true).unwrap(),
            "{sddl}"
        );
        assert!(!sddl.contains(";WD)") && !sddl.contains(";AN)") && !sddl.contains(";BA)"));
        oxytalon_winsec::verify_pipe_server(&pipe).unwrap();
        drop(pipe);
        c.shutdown(pb::ShutdownRequest {}).await.unwrap();
        drop(c);
        tokio::time::timeout(Duration::from_secs(10), daemon)
            .await
            .expect("daemon stops")
            .unwrap()
            .unwrap();
    }

    /// A squatter's pipe (here: one owned by Administrators, which only an
    /// administrator can create; the CI runner is one) is refused by the
    /// client with `PermissionDenied`, not taken for "no daemon".
    #[cfg(windows)]
    #[tokio::test]
    async fn client_refuses_a_squatted_pipe() {
        let (_dir, p) = short_project();
        let name = pipe_name(&std::fs::canonicalize(&p).unwrap());
        let squatter = oxytalon_winsec::create_pipe_with_sddl(
            tokio::net::windows::named_pipe::ServerOptions::new().first_pipe_instance(true),
            &name,
            "O:BAD:(A;;FA;;;WD)",
        );
        let Ok(_squatter) = squatter else {
            eprintln!("SKIPPED: cannot create a pipe owned by Administrators: {squatter:?}");
            return;
        };
        let err = connect(&p).await.expect_err("squatted pipe refused");
        assert_eq!(err.code, ErrorCode::PermissionDenied, "{err:?}");
        assert!(err.message.contains("squatting"), "{}", err.message);
        assert!(err.message.contains(&name), "{}", err.message);
    }
}
