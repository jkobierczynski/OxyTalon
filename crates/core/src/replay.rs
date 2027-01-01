//! Replay sessions on the engine: create from a flow or raw bytes, edit,
//! send through the connector, record each send as a flow linked to its
//! session, and diff any two flows.
//!
//! Sends are recorded like proxy traffic (the flow carries the caller as its
//! origin) and, because a send puts traffic on the wire on a caller's
//! request, each one is also written to the audit log as `replay.send`.

use std::sync::Arc;
use std::time::Duration;

use oxytalon_model::{Error, ErrorCode, HttpVersion, MAX_REDIRECTS, NewFlow, Origin};
pub use oxytalon_model::{FollowRedirects, ReplaySettings};
pub use oxytalon_replay::diff::{BodyDiff, LineOp, MessageDiff, TextDiff};
use oxytalon_replay::diff::{Message, diff_messages_with};
use oxytalon_replay::redirect::{Jar, Next, next_hop};
use oxytalon_replay::{SendOptions, Target};
pub use oxytalon_store::{ClosedSession, ReplaySend, ReplaySession, SessionTarget};
use oxytalon_store::{FlowReader, ReplayUpdate, SessionRef, StoredMessage};
use serde::Serialize;

use crate::session::SessionSel;
use crate::{Engine, FlowRecord, FlowSummary, MessageDetail, cut};

/// Where a new session's request comes from.
#[derive(Debug, Clone)]
pub enum ReplaySource {
    /// Copy a stored flow's target and request bytes.
    Flow(i64),
    /// Raw request bytes and a target URL (`https://host[:port]`).
    Raw {
        url: String,
        request: Vec<u8>,
        sni: Option<String>,
        http_version: Option<HttpVersion>,
    },
}

/// Changes to a session; `None` leaves a field as it is.
#[derive(Debug, Clone, Default)]
pub struct ReplayEdit {
    pub name: Option<String>,
    pub request: Option<Vec<u8>>,
    /// New `scheme://host[:port]`.
    pub url: Option<String>,
    /// `Some(None)` clears the SNI override.
    pub sni: Option<Option<String>>,
    pub http_version: Option<HttpVersion>,
    /// `Some(None)` returns the session to the project defaults.
    pub settings: Option<Option<ReplaySettings>>,
    /// Empty takes the session out of its collection.
    pub collection: Option<String>,
    /// Empty clears it.
    pub note: Option<String>,
}

/// A session with its request bytes and send history.
#[derive(Debug, Clone, Serialize)]
pub struct ReplaySessionDetail {
    pub session: ReplaySession,
    pub sends: Vec<ReplaySend>,
}

#[derive(Debug, Clone)]
pub struct ReplaySendOptions {
    pub update_content_length: bool,
    /// `None` means [`oxytalon_replay::DEFAULT_TIMEOUT`].
    pub timeout: Option<Duration>,
    /// Cap on the response head and body returned (0: the `get_flow` default).
    pub max_bytes: usize,
    /// Send with this session profile (jar, rules, macros).
    pub session: Option<SessionSel>,
    /// Request options for this send only; `None` uses the session's.
    /// `update_content_length` above turns that option on either way.
    pub settings: Option<ReplaySettings>,
    /// Expand transform tags (`<@base64>..</@base64>`) in the request before
    /// it is sent; the flow keeps the tagged request as `original_request`.
    pub transform: bool,
}

/// The outcome of a send that reached the wire (or failed on it).
#[derive(Debug, Clone, Serialize)]
pub struct ReplaySendResult {
    pub session_id: i64,
    pub flow: FlowSummary,
    /// The response as captured, cut at `max_bytes`; `None` when none arrived.
    pub response: Option<MessageDetail>,
    /// Flows a session profile's macros sent for this request (and a first
    /// attempt that was retried), oldest first.
    pub session_flows: Vec<i64>,
    /// With redirects followed: the flows before `flow`, oldest first (the
    /// first is the session's own request). `flow` is the last hop.
    pub redirect_flows: Vec<i64>,
    /// Why the chain stopped at a redirect that was not followed.
    pub redirect_note: Option<String>,
    /// The options the send used.
    pub settings: ReplaySettings,
}

/// Where the project's replay defaults are kept (the `settings` table).
pub(crate) const DEFAULTS_KEY: &str = "replay.defaults";

/// Which message of two flows to compare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffSide {
    Request,
    Response,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowDiff {
    pub a: i64,
    pub b: i64,
    pub side: DiffSide,
    #[serde(flatten)]
    pub diff: MessageDiff,
}

/// The longest timeout a send may ask for.
pub const MAX_REPLAY_TIMEOUT: Duration = Duration::from_secs(600);

pub(crate) fn target_of(t: &SessionTarget) -> Target {
    Target {
        scheme: t.scheme,
        host: t.host.clone(),
        port: t.port,
        sni: t.sni.clone(),
        http_version: t.http_version,
    }
}

fn session_target(t: Target) -> SessionTarget {
    SessionTarget {
        scheme: t.scheme,
        host: t.host,
        port: t.port,
        sni: t.sni,
        http_version: t.http_version,
    }
}

/// The status and response head of a flow that may be a redirect.
fn redirect_of(flow: &NewFlow) -> Option<(u16, Vec<u8>)> {
    if flow.error.is_some() {
        return None;
    }
    Some((flow.status?, flow.response.as_ref()?.head.clone()))
}

/// Head and body of a stored message, the body read in full.
pub(crate) fn full(reader: &FlowReader, m: &StoredMessage) -> Result<(Vec<u8>, Vec<u8>), Error> {
    Ok((m.head.clone(), reader.body(m.body_hash.as_deref())?))
}

/// A listing row for a stored flow.
pub(crate) fn summary_of(f: &FlowRecord) -> FlowSummary {
    let mut truncated = false;
    let mut t = |s: &str| {
        let c = cut(s.to_string());
        truncated |= c.len() < s.len();
        c
    };
    let s = FlowSummary {
        id: f.id.0,
        origin: t(&f.origin.to_string()),
        scheme: f.scheme.as_str().to_string(),
        host: t(&f.host),
        port: f.port,
        method: t(&f.method),
        path: t(&f.path),
        target: t(&f.target),
        status: f.status,
        started_ms: f.started_ms,
        duration_ms: f.duration_ms,
        content_type: f.response.as_ref().and_then(|r| r.content_type.clone()),
        response_body_len: f.response.as_ref().map(|r| r.body_len),
        error: f.error.as_deref().map(&mut t),
        truncated: false,
        http_version: f.http_version.as_str().to_string(),
        ..Default::default()
    };
    FlowSummary { truncated, ..s }
}

impl Engine {
    /// Create a session. Without a name, it is called `flow-ID` (from a flow)
    /// or `replay` (from raw bytes), with `-2`, `-3`... added when taken.
    pub fn create_replay_session(
        &self,
        actor: &Origin,
        name: Option<&str>,
        source: ReplaySource,
    ) -> Result<ReplaySession, Error> {
        let (target, request, source_flow, base) = self.replay_source(source)?;
        if request.is_empty() {
            return Err(Error::invalid("the request is empty"));
        }
        let mut store = self.store();
        let name = match name.map(str::trim).filter(|n| !n.is_empty()) {
            Some(n) => n.to_string(),
            None => store.unique_replay_name(&base)?,
        };
        store.create_replay_session(actor, &name, &target, &request, source_flow)
    }

    /// The same, into a collection (empty: none).
    pub fn create_replay_session_in(
        &self,
        actor: &Origin,
        name: Option<&str>,
        source: ReplaySource,
        collection: &str,
    ) -> Result<ReplaySession, Error> {
        let collection = oxytalon_store::notes::replay_collection(collection)?;
        let s = self.create_replay_session(actor, name, source)?;
        if collection.is_empty() {
            return Ok(s);
        }
        let edit = ReplayEdit {
            collection: Some(collection),
            ..Default::default()
        };
        self.update_replay_session(actor, &s.id.to_string(), edit)
    }

    /// A session from a pasted URL or `curl` command, with notes on what the
    /// command asked for that a request cannot carry. The text is only read:
    /// nothing is run and no file it names is opened.
    pub fn paste_replay_session(
        &self,
        actor: &Origin,
        name: Option<&str>,
        text: &str,
        collection: &str,
    ) -> Result<(ReplaySession, Vec<String>), Error> {
        let pasted = oxytalon_http::paste::read(text).map_err(Error::invalid)?;
        let source = ReplaySource::Raw {
            url: pasted.url,
            request: pasted.request,
            sni: None,
            http_version: pasted.http2.then_some(HttpVersion::Http2),
        };
        let session = self.create_replay_session_in(actor, name, source, collection)?;
        Ok((session, pasted.notes))
    }

    /// The target and request bytes of a source, the flow it came from and
    /// a default name.
    #[allow(clippy::type_complexity)]
    pub(crate) fn replay_source(
        &self,
        source: ReplaySource,
    ) -> Result<(SessionTarget, Vec<u8>, Option<i64>, String), Error> {
        Ok(match source {
            ReplaySource::Flow(id) => {
                let reader = self.reader();
                let flow = reader.flow(id)?;
                if flow.host.is_empty() || flow.port == 0 {
                    return Err(Error::invalid(format!(
                        "flow {id} has no target (the proxy could not tell where it was going)"
                    )));
                }
                let (head, body) = full(&reader, &flow.request)?;
                // HTTP/2 streams translated to an HTTP/1.1 target hold HTTP/1.1 bytes.
                let http_version =
                    if flow.http_version == HttpVersion::Http2 && !head.starts_with(b":") {
                        HttpVersion::Http11
                    } else {
                        flow.http_version
                    };
                let sni = flow
                    .tls
                    .as_ref()
                    .and_then(|t| t.sni.clone())
                    .filter(|s| !s.eq_ignore_ascii_case(&flow.host));
                let target = SessionTarget {
                    scheme: flow.scheme,
                    host: flow.host.clone(),
                    port: flow.port,
                    sni,
                    http_version,
                };
                (
                    target,
                    [head, body].concat(),
                    Some(id),
                    format!("flow-{id}"),
                )
            }
            ReplaySource::Raw {
                url,
                request,
                sni,
                http_version,
            } => {
                let mut t = Target::from_url(&url)?;
                t.sni = sni.filter(|s| !s.is_empty());
                t.http_version = http_version.unwrap_or(t.http_version);
                (session_target(t), request, None, "replay".to_string())
            }
        })
    }

    /// All sessions, oldest first, without their request bytes.
    pub fn list_replay_sessions(&self) -> Result<Vec<ReplaySession>, Error> {
        self.store().replay_sessions()
    }

    /// A session (by name or id) with its request bytes and send history.
    pub fn get_replay_session(&self, session: &str) -> Result<ReplaySessionDetail, Error> {
        let r = SessionRef::parse(session)?;
        let store = self.store();
        let session = store.replay_session(&r)?;
        let sends = store.replay_sends(session.id)?;
        Ok(ReplaySessionDetail { session, sends })
    }

    pub fn update_replay_session(
        &self,
        actor: &Origin,
        session: &str,
        edit: ReplayEdit,
    ) -> Result<ReplaySession, Error> {
        let r = SessionRef::parse(session)?;
        let mut store = self.store();
        let current = store.replay_session(&r)?;
        let retarget = edit.url.is_some() || edit.sni.is_some() || edit.http_version.is_some();
        let target = retarget
            .then(|| -> Result<SessionTarget, Error> {
                let mut t = match &edit.url {
                    Some(url) => Target::from_url(url)?,
                    None => target_of(&current.target),
                };
                t.sni = match edit.sni.clone() {
                    Some(sni) => sni.filter(|s| !s.is_empty()),
                    None => current.target.sni.clone(),
                };
                t.http_version = edit.http_version.unwrap_or(current.target.http_version);
                Ok(session_target(t))
            })
            .transpose()?;
        if edit.request.as_ref().is_some_and(Vec::is_empty) {
            return Err(Error::invalid("the request is empty"));
        }
        if let Some(Some(s)) = &edit.settings {
            s.validate()?;
        }
        if edit.name.is_none()
            && edit.request.is_none()
            && target.is_none()
            && edit.settings.is_none()
            && edit.collection.is_none()
            && edit.note.is_none()
        {
            return Err(Error::invalid("nothing to change"));
        }
        store.update_replay_session(
            actor,
            &SessionRef::Id(current.id),
            &ReplayUpdate {
                name: edit.name,
                request: edit.request,
                target,
                settings: edit.settings,
                collection: edit.collection,
                note: edit.note,
            },
        )
    }

    /// The closed sessions that can be opened again, the last closed first.
    pub fn closed_replay_sessions(&self) -> Result<Vec<ClosedSession>, Error> {
        self.store().closed_replay_sessions()
    }

    /// Open a closed session again; an empty `session` is the last closed.
    pub fn reopen_replay_session(
        &self,
        actor: &Origin,
        session: &str,
    ) -> Result<ReplaySession, Error> {
        let r = match session.trim() {
            "" => None,
            s => Some(SessionRef::parse(s)?),
        };
        self.store().reopen_replay_session(actor, r.as_ref())
    }

    /// Delete closed sessions for good: one, or all of them.
    pub fn forget_closed_replay_sessions(
        &self,
        actor: &Origin,
        id: Option<i64>,
    ) -> Result<usize, Error> {
        crate::agent::person_only(
            actor,
            oxytalon_model::Role::Tester,
            "delete closed replay sessions for good",
        )?;
        self.store().forget_closed_replay_sessions(actor, id)
    }

    /// Close a session with its send history; [`Self::reopen_replay_session`]
    /// brings it back. The sent flows stay in history.
    pub fn delete_replay_session(
        &self,
        actor: &Origin,
        session: &str,
    ) -> Result<ReplaySession, Error> {
        let r = SessionRef::parse(session)?;
        self.store().delete_replay_session(actor, &r)
    }

    /// Send a session's request, record the exchange as a flow linked to the
    /// session, and audit it. A scope refusal is recorded and audited too,
    /// then returned as an `out_of_scope` error. Connection failures and
    /// timeouts are not errors: the result's flow carries them.
    pub async fn send_replay(
        self: &Arc<Self>,
        actor: &Origin,
        session: &str,
        opts: ReplaySendOptions,
    ) -> Result<ReplaySendResult, Error> {
        let r = SessionRef::parse(session)?;
        let session = self.store().replay_session(&r)?;
        self.send_replay_bytes(actor, session, opts).await
    }

    /// Send a copy of a session taken earlier (an approved agent send): its
    /// target and request bytes as they were when the send was requested.
    /// The session must still exist; the send is linked to it.
    pub async fn send_replay_snapshot(
        self: &Arc<Self>,
        actor: &Origin,
        snapshot: ReplaySession,
        opts: ReplaySendOptions,
    ) -> Result<ReplaySendResult, Error> {
        let current = self.store().replay_session(&SessionRef::Id(snapshot.id))?;
        let session = ReplaySession {
            name: current.name,
            ..snapshot
        };
        self.send_replay_bytes(actor, session, opts).await
    }

    /// The project's default request options for replay sessions.
    pub fn replay_defaults(&self) -> Result<ReplaySettings, Error> {
        match self.store().setting(DEFAULTS_KEY)? {
            Some(v) => serde_json::from_value(v)
                .map_err(|e| Error::internal(format!("stored replay defaults: {e}"))),
            None => Ok(ReplaySettings::default()),
        }
    }

    /// Change the defaults. Sessions without their own options follow them.
    pub fn set_replay_defaults(
        &self,
        actor: &Origin,
        settings: &ReplaySettings,
    ) -> Result<ReplaySettings, Error> {
        settings.validate()?;
        let value = serde_json::to_value(settings).map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            DEFAULTS_KEY,
            &value,
            "replay.defaults",
            &serde_json::json!({ "settings": value }),
        )?;
        Ok(settings.clone())
    }

    /// The options a session sends with: its own, or the project defaults.
    pub fn replay_settings(&self, session: &ReplaySession) -> Result<ReplaySettings, Error> {
        match &session.settings {
            Some(s) => Ok(s.clone()),
            None => self.replay_defaults(),
        }
    }

    /// Close the connections replay keeps for reuse.
    pub fn close_replay_connections(&self) -> usize {
        let n = self.replay_pool.idle_count();
        self.replay_pool.clear();
        n
    }

    async fn send_replay_bytes(
        self: &Arc<Self>,
        actor: &Origin,
        session: ReplaySession,
        opts: ReplaySendOptions,
    ) -> Result<ReplaySendResult, Error> {
        let mut settings = match &opts.settings {
            Some(s) => {
                s.validate()?;
                s.clone()
            }
            None => self.replay_settings(&session)?,
        };
        settings.update_content_length |= opts.update_content_length;
        let mut send_opts = SendOptions::new(actor.clone());
        send_opts.apply(&settings, &self.replay_pool);
        if let Some(t) = opts.timeout {
            if t.is_zero() || t > MAX_REPLAY_TIMEOUT {
                return Err(Error::invalid(format!(
                    "the timeout must be between 1 ms and {} s",
                    MAX_REPLAY_TIMEOUT.as_secs()
                )));
            }
            send_opts.timeout = t;
        }
        let mut session = session;
        let transformed = if opts.transform {
            match self.transform_request(&session.request) {
                Ok(t) => t,
                Err(e) => {
                    let _ = self.store().append_audit(
                        actor,
                        "replay.send",
                        &serde_json::json!({
                            "session_id": session.id,
                            "name": session.name,
                            "error": e.message,
                        }),
                        e.code.as_str(),
                    );
                    return Err(e);
                }
            }
        } else {
            None
        };
        if let Some(t) = &transformed {
            session.request = t.sent.clone();
        }
        let target = target_of(&session.target);
        let (mut sent, links) = match &opts.session {
            Some(sel) => {
                let u = self.session_use(sel)?;
                let s = match self
                    .session_send(&u, actor, &target, &session.request, &send_opts, true)
                    .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        // A macro step was refused: the request was not sent.
                        let _ = self.store().append_audit(
                            actor,
                            "replay.send",
                            &serde_json::json!({
                                "session_id": session.id,
                                "name": session.name,
                                "profile": u.name,
                                "error": e.message,
                            }),
                            e.code.as_str(),
                        );
                        return Err(e);
                    }
                };
                (s.sent, Some((u.name.clone(), s.links)))
            }
            None => (
                oxytalon_replay::send(&self.connector, &target, &session.request, &send_opts)
                    .await?,
                None,
            ),
        };
        let result = match (&sent.refusal, &sent.flow.error) {
            (Some(_), _) => ErrorCode::OutOfScope.as_str(),
            (None, Some(_)) => "error",
            (None, None) => "ok",
        };
        let session_flows: Vec<i64> = links
            .as_ref()
            .map(|(_, l)| l.iter().map(|l| l.flow_id).collect())
            .unwrap_or_default();
        if let Some(t) = &transformed {
            t.mark(&mut sent.flow, send_opts.capture_limit);
        }
        let mut extra = links.as_ref().map(
            |(name, _)| serde_json::json!({ "profile": name, "session_flows": session_flows }),
        );
        if let Some(t) = &transformed {
            extra
                .get_or_insert_with(|| serde_json::json!({}))
                .as_object_mut()
                .map(|o| o.insert("transform_tags".into(), t.tags.into()));
        }
        let mut last = redirect_of(&sent.flow);
        let first = self
            .record_replay_hop(
                actor,
                &session,
                sent.flow,
                result,
                extra,
                links.map(|l| l.1),
            )
            .await?;
        if let Some(e) = sent.refusal {
            return Err(Error::new(
                e.code,
                format!("{} (recorded as flow {first})", e.message),
            ));
        }

        // Follow redirects: each hop is a send of its own, recorded and audited.
        let mut ids = vec![first];
        let mut note = None;
        let mut jar = Jar::default();
        let (mut hop_target, mut hop_request) = (target, session.request.clone());
        while let Some((status, head)) = last.take() {
            let hop = match next_hop(
                &hop_target,
                &hop_request,
                status,
                &head,
                &settings,
                &mut jar,
            ) {
                Next::Done => break,
                Next::Stop(why) => {
                    note = Some(why);
                    break;
                }
                Next::Follow(hop) => hop,
            };
            if ids.len() > MAX_REDIRECTS {
                note = Some(format!(
                    "stopped after {MAX_REDIRECTS} redirects; the next goes to {}",
                    hop.url
                ));
                break;
            }
            let sent =
                match oxytalon_replay::send(&self.connector, &hop.target, &hop.request, &send_opts)
                    .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        note = Some(format!(
                            "not following the redirect to {}: {}",
                            hop.url, e.message
                        ));
                        break;
                    }
                };
            if let Some(e) = &sent.refusal {
                // Nothing was sent: the chain ends here, and the refusal is audited.
                let _ = self.store().append_audit(
                    actor,
                    "replay.send",
                    &serde_json::json!({
                        "session_id": session.id,
                        "name": session.name,
                        "redirect_from": ids.last(),
                        "url": hop.url,
                        "error": e.message,
                    }),
                    e.code.as_str(),
                );
                note = Some(format!(
                    "not following the redirect to {}: {}",
                    hop.url, e.message
                ));
                break;
            }
            last = redirect_of(&sent.flow);
            let result = if sent.flow.error.is_some() {
                "error"
            } else {
                "ok"
            };
            let extra = serde_json::json!({
                "redirect_from": ids.last(),
                "url": hop.url,
                "http_version": hop.target.http_version,
            });
            let id = self
                .record_replay_hop(actor, &session, sent.flow, result, Some(extra), None)
                .await?;
            ids.push(id);
            (hop_target, hop_request) = (hop.target, hop.request);
        }

        let last_id = ids.pop().expect("the first send is recorded");
        let engine = self.clone();
        let decoded = settings.unpack_compressed;
        let mut detail = tokio::task::spawn_blocking(move || {
            engine.get_flow_view(last_id, opts.max_bytes, 0, decoded)
        })
        .await
        .map_err(|e| Error::internal(e.to_string()))??;
        // Nothing to unpack: leave out the copy of the body.
        if let Some(r) = &mut detail.response
            && r.decoding
                .as_ref()
                .is_some_and(|d| d.undone.is_empty() && d.notes.is_empty())
        {
            r.decoded_body = None;
            r.decoding = None;
        }
        Ok(ReplaySendResult {
            session_id: session.id,
            flow: summary_of(&detail.flow),
            response: detail.response,
            session_flows,
            redirect_flows: ids,
            redirect_note: note,
            settings,
        })
    }

    /// Record one send of a session (the request, or a redirect hop) as a
    /// flow linked to the session, and audit it. Returns the flow id.
    async fn record_replay_hop(
        self: &Arc<Self>,
        actor: &Origin,
        session: &ReplaySession,
        flow: NewFlow,
        result: &'static str,
        extra: Option<serde_json::Value>,
        links: Option<Vec<crate::session::SessionFlowLink>>,
    ) -> Result<i64, Error> {
        let engine = self.clone();
        let actor = actor.clone();
        let session = session.clone();
        tokio::task::spawn_blocking(move || {
            let id = engine.record_flow(flow)?;
            if let Some(l) = &links {
                engine.link_session(l, Some(id.0))?;
            }
            engine.store().record_replay_send_with(
                &actor,
                &session,
                id.0,
                result,
                extra.as_ref(),
            )?;
            Ok(id.0)
        })
        .await
        .map_err(|e| Error::internal(e.to_string()))?
    }

    /// Compare the responses (or the requests) of two flows, bodies decoded.
    pub fn diff_flows(&self, a: i64, b: i64, side: DiffSide) -> Result<FlowDiff, Error> {
        self.diff_flows_with(a, b, side, false)
    }

    /// [`Self::diff_flows`]; with `raw`, bodies are compared as captured.
    pub fn diff_flows_with(
        &self,
        a: i64,
        b: i64,
        side: DiffSide,
        raw: bool,
    ) -> Result<FlowDiff, Error> {
        let reader = self.reader();
        let load = |id: i64| -> Result<(Vec<u8>, Vec<u8>), Error> {
            let f = reader.flow(id)?;
            match side {
                DiffSide::Request => full(&reader, &f.request),
                DiffSide::Response => f.response.as_ref().map_or_else(
                    || Err(Error::invalid(format!("flow {id} has no response"))),
                    |m| full(&reader, m),
                ),
            }
        };
        let (a_head, a_body) = load(a)?;
        let (b_head, b_body) = load(b)?;
        let diff = diff_messages_with(
            Message {
                head: &a_head,
                body: &a_body,
            },
            Message {
                head: &b_head,
                body: &b_body,
            },
            raw,
            &self.decode_limits(),
        );
        Ok(FlowDiff { a, b, side, diff })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SystemScopeSource;
    use oxytalon_model::scope::SystemScope;
    use oxytalon_model::{CapturedMessage, NewFlow, Scheme, Scope, TlsInfo};
    use oxytalon_net::Resolver;
    use oxytalon_store::Store;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn engine(dir: &std::path::Path) -> Arc<Engine> {
        drop(Store::create(dir).unwrap());
        Engine::open(
            dir,
            SystemScopeSource::Fixed(SystemScope::Absent),
            Resolver::System,
            "test",
        )
        .unwrap()
    }

    fn me() -> Origin {
        Origin::User("tester".into())
    }

    /// Answers each connection with a response naming the request's first line.
    async fn origin() -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let line = buf[..n].split(|b| *b == b'\r').next().unwrap_or_default();
                    let body = [b"you sent ".as_slice(), line].concat();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(&[head.as_bytes(), &body].concat()).await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn sessions_send_record_and_diff() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine(dir.path());
        let port = origin().await;
        let scope: Scope = serde_json::from_str(&format!(
            r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
        ))
        .unwrap();
        engine.new_engagement(&me(), "lab", scope).unwrap();

        // From a captured flow: target and bytes are copied.
        let captured = engine
            .record_flow(NewFlow {
                origin: Origin::Proxy,
                scheme: Scheme::Http,
                host: "127.0.0.1".into(),
                port,
                ip: None,
                http_version: HttpVersion::Http11,
                method: "POST".into(),
                target: "/a".into(),
                request: CapturedMessage {
                    head: b"POST /a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n"
                        .to_vec(),
                    body: b"hi".to_vec(),
                    body_truncated: false,
                    trailers: Vec::new(),
                },
                response: None,
                status: None,
                started_ms: 1,
                ttfb_ms: None,
                duration_ms: None,
                tls: Some(TlsInfo {
                    sni: Some("127.0.0.1".into()),
                    ..Default::default()
                }),
                error: Some("x".into()),
                original_request: None,
                original_response: None,
                hooks: Vec::new(),
            })
            .unwrap();
        let s = engine
            .create_replay_session(&me(), None, ReplaySource::Flow(captured.0))
            .unwrap();
        assert_eq!(s.name, format!("flow-{}", captured.0));
        assert_eq!(s.target.port, port);
        assert_eq!(
            s.target.sni, None,
            "an SNI equal to the host is not an override"
        );
        assert!(s.request.ends_with(b"\r\n\r\nhi"));

        let opts = || ReplaySendOptions {
            transform: false,
            update_content_length: false,
            timeout: Some(Duration::from_secs(5)),
            max_bytes: 0,
            session: None,
            settings: None,
        };
        // Replay sends bypass the proxy's hook stages: a rule that would
        // rewrite the request and an intercept that would hold it change nothing.
        engine
            .add_match_replace_rule(
                &me(),
                oxytalon_store::RuleSpec {
                    enabled: true,
                    name: "rewrite".into(),
                    direction: oxytalon_store::RuleDirection::Request,
                    part: oxytalon_store::RulePart::StartLine,
                    header_name: None,
                    match_kind: oxytalon_store::MatchKind::Literal,
                    pattern: "POST /a".into(),
                    replacement: "POST /rewritten".into(),
                    filter: None,
                    update_content_length: false,
                    transform: None,
                },
            )
            .unwrap();
        engine
            .set_intercept(
                &me(),
                crate::InterceptSettings {
                    enabled: true,
                    filter: None,
                    responses: true,
                    websockets: false,
                },
            )
            .unwrap();
        let r1 = engine.send_replay(&me(), &s.name, opts()).await.unwrap();
        let sent = engine.get_flow(r1.flow.id, 0, 0).unwrap();
        assert!(sent.flow.hooks.is_empty(), "{:?}", sent.flow.hooks);
        assert!(sent.request.head.data.starts_with(b"POST /a HTTP/1.1"));
        assert_eq!(r1.flow.status, Some(200));
        assert_eq!(r1.flow.origin, "user:tester");
        assert_eq!(
            r1.response.as_ref().unwrap().body.data,
            b"you sent POST /a HTTP/1.1"
        );

        engine
            .update_replay_session(
                &me(),
                &s.name,
                ReplayEdit {
                    name: Some("login".into()),
                    request: Some(b"GET /b HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec()),
                    ..Default::default()
                },
            )
            .unwrap();
        let r2 = engine.send_replay(&me(), "login", opts()).await.unwrap();
        let d = engine.get_replay_session("login").unwrap();
        assert_eq!(
            d.sends.iter().map(|s| s.flow_id).collect::<Vec<_>>(),
            [r1.flow.id, r2.flow.id]
        );

        let diff = engine
            .diff_flows(r1.flow.id, r2.flow.id, DiffSide::Response)
            .unwrap();
        assert!(diff.diff.head.hunks.len() == 1 && !diff.diff.identical);
        let json = serde_json::to_value(&diff).unwrap();
        assert_eq!(json["side"], "response");
        assert_eq!(json["body"]["kind"], "text");
        let same = engine
            .diff_flows(r1.flow.id, r1.flow.id, DiffSide::Request)
            .unwrap();
        assert!(same.diff.identical);
        assert_eq!(
            engine
                .diff_flows(captured.0, r1.flow.id, DiffSide::Response)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );

        // Out of scope: refused, recorded, linked and audited.
        engine
            .update_replay_session(
                &me(),
                "login",
                ReplayEdit {
                    url: Some(format!("http://127.0.0.2:{port}")),
                    ..Default::default()
                },
            )
            .unwrap();
        let e = engine
            .send_replay(&me(), "login", opts())
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::OutOfScope);
        let d = engine.get_replay_session("login").unwrap();
        let refused = d.sends.last().unwrap();
        assert_eq!(d.sends.len(), 3);
        assert!(refused.error.as_deref().unwrap().contains("out of scope"));
        assert!(e.message.contains(&format!("flow {}", refused.flow_id)));
        let audit = engine.audit(100).unwrap();
        let sends: Vec<_> = audit.iter().filter(|e| e.action == "replay.send").collect();
        assert_eq!(sends.len(), 3);
        assert_eq!(sends[2].result, "out_of_scope");
        assert_eq!(sends[2].args["flow_id"], refused.flow_id);
        assert_eq!(sends[2].args["session_id"], d.session.id);
        assert_eq!(sends[2].args["target"], format!("http://127.0.0.2:{port}"));
        assert_eq!(sends[2].actor, "user:tester");

        // Raw source, default names, delete.
        let raw = || ReplaySource::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            sni: None,
            http_version: None,
        };
        let a = engine.create_replay_session(&me(), None, raw()).unwrap();
        let b = engine.create_replay_session(&me(), None, raw()).unwrap();
        assert_eq!((a.name.as_str(), b.name.as_str()), ("replay", "replay-2"));
        engine
            .delete_replay_session(&me(), &a.id.to_string())
            .unwrap();
        assert_eq!(engine.list_replay_sessions().unwrap().len(), 2);
        assert_eq!(
            engine.get_replay_session("replay").unwrap_err().code,
            ErrorCode::NotFound
        );
        engine.verify_audit().unwrap();
    }

    /// Redirects by path: /start → /next (setting a cookie), /loop → /loop,
    /// /away → an out-of-scope address; anything else echoes the request head.
    async fn redirecting_origin() -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.split(' ').nth(1).unwrap_or("/").to_string();
                    let resp = match path.as_str() {
                        "/start" => "HTTP/1.1 302 Found\r\nSet-Cookie: k=v; Path=/\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n".to_string(),
                        "/loop" => "HTTP/1.1 301 Moved\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n".to_string(),
                        "/away" => format!("HTTP/1.1 307 Temp\r\nLocation: http://127.0.0.2:{port}/x\r\nContent-Length: 0\r\n\r\n"),
                        _ => format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{req}", req.len()),
                    };
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn options_follow_redirects_and_fall_back_to_the_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine(dir.path());
        let port = redirecting_origin().await;
        let scope: Scope = serde_json::from_str(&format!(
            r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
        ))
        .unwrap();
        engine.new_engagement(&me(), "lab", scope).unwrap();
        let s = engine
            .create_replay_session(
                &me(),
                Some("chain"),
                ReplaySource::Raw {
                    url: format!("http://127.0.0.1:{port}"),
                    request: b"GET /start HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: a=1\r\n\r\n"
                        .to_vec(),
                    sni: None,
                    http_version: None,
                },
            )
            .unwrap();
        assert_eq!(s.settings, None);
        let opts = || ReplaySendOptions {
            transform: false,
            update_content_length: false,
            timeout: Some(Duration::from_secs(5)),
            max_bytes: 0,
            session: None,
            settings: None,
        };

        // The defaults: the redirect itself comes back.
        let r = engine.send_replay(&me(), "chain", opts()).await.unwrap();
        assert_eq!(r.flow.status, Some(302));
        assert!(r.redirect_flows.is_empty() && r.redirect_note.is_none());
        assert_eq!(r.settings, ReplaySettings::default());

        // Project defaults that follow redirects, with cookies.
        let follow = ReplaySettings {
            follow_redirects: FollowRedirects::OnSite,
            redirect_cookies: true,
            ..Default::default()
        };
        engine.set_replay_defaults(&me(), &follow).unwrap();
        assert_eq!(engine.replay_defaults().unwrap(), follow);
        let r = engine.send_replay(&me(), "chain", opts()).await.unwrap();
        assert_eq!(r.flow.status, Some(200));
        assert_eq!(r.redirect_flows.len(), 1);
        let body = String::from_utf8_lossy(&r.response.as_ref().unwrap().body.data).to_string();
        assert!(
            body.starts_with("GET /next HTTP/1.1\r\nHost: 127.0.0.1:"),
            "{body}"
        );
        assert!(body.contains("\r\nCookie: a=1; k=v\r\n"), "{body}");
        let d = engine.get_replay_session("chain").unwrap();
        assert_eq!(
            d.sends.iter().map(|x| x.flow_id).collect::<Vec<_>>()[1..],
            [r.redirect_flows[0], r.flow.id]
        );

        // The session's own options win; a loop stops after 10 hops.
        let own = ReplaySettings {
            follow_redirects: FollowRedirects::InScope,
            ..Default::default()
        };
        engine
            .update_replay_session(
                &me(),
                "chain",
                ReplayEdit {
                    request: Some(b"GET /loop HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec()),
                    settings: Some(Some(own.clone())),
                    ..Default::default()
                },
            )
            .unwrap();
        let r = engine.send_replay(&me(), "chain", opts()).await.unwrap();
        assert_eq!(r.settings, own);
        assert_eq!(r.redirect_flows.len(), MAX_REDIRECTS);
        assert!(
            r.redirect_note
                .as_deref()
                .unwrap()
                .contains("stopped after 10")
        );

        // Out of scope: the chain stops before connecting, and says why.
        engine
            .update_replay_session(
                &me(),
                "chain",
                ReplayEdit {
                    request: Some(b"GET /away HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec()),
                    ..Default::default()
                },
            )
            .unwrap();
        let r = engine.send_replay(&me(), "chain", opts()).await.unwrap();
        assert_eq!(r.flow.status, Some(307));
        let note = r.redirect_note.unwrap();
        assert!(
            note.contains("127.0.0.2") && note.contains("out of scope"),
            "{note}"
        );

        // A one-off override, then back to the defaults.
        let mut never = opts();
        never.settings = Some(ReplaySettings::default());
        let r = engine.send_replay(&me(), "chain", never).await.unwrap();
        assert!(r.redirect_flows.is_empty() && r.redirect_note.is_none());
        let back = engine
            .update_replay_session(
                &me(),
                "chain",
                ReplayEdit {
                    settings: Some(None),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(back.settings, None);
        let audit = engine.audit(200).unwrap();
        assert!(audit.iter().any(|e| e.action == "replay.defaults"));
        assert!(
            audit
                .iter()
                .any(|e| e.action == "replay.send" && e.result == "out_of_scope"),
            "the refused hop is audited"
        );
        engine.verify_audit().unwrap();
    }
}
