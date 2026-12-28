//! WebSocket capture on the engine side: the proxy hands each connection's
//! messages to a [`WsQueue`]; one task per connection records the handshake
//! flow, then stores the messages in batches on the blocking pool, so the
//! relay never waits on the database. Reads go through the flow reader.
//! While intercept holds WebSocket messages, the queue puts them in the
//! engine's intercept queue (see [`crate::hooks`]).
//!
//! [`Engine::ws_replay`] opens a new connection from a stored handshake and
//! sends messages on it; the new connection is recorded like a captured one.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use oxytalon_model::{
    CapturedMessage, Error, HookEvent, NewFlow, NewWsMessage, Origin, WsDirection,
};
use oxytalon_proxy::{BoxFuture, WsSink, WsVerdict};
use oxytalon_replay::SendOptions;
pub use oxytalon_replay::ws::{DEFAULT_SETTLE, MAX_SETTLE, MAX_STEPS, WsStep};
pub use oxytalon_store::ws::{MAX_WS_LIMIT, WsConnection, WsMessage, WsQuery};
use serde::Serialize;
use tokio::sync::mpsc;

use crate::Engine;
use crate::replay::{MAX_REPLAY_TIMEOUT, ReplaySource, target_of};
use crate::session::SessionSel;

/// Messages one connection may have queued for storage; past it, new ones
/// are counted and dropped rather than slowing the relay.
const WS_QUEUE: usize = 10_000;
/// Messages stored per transaction.
const WS_BATCH: usize = 256;

/// Queues one connection's messages for storage.
pub(crate) struct WsQueue {
    tx: mpsc::Sender<NewWsMessage>,
    dropped: AtomicU64,
    engine: Weak<Engine>,
    /// The handshake, for intercept filters.
    flow: NewFlow,
    /// Whose listener the connection came through.
    person: Option<String>,
}

impl WsSink for WsQueue {
    fn message(&self, message: NewWsMessage) {
        if self.tx.try_send(message).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn holds(&self, direction: WsDirection) -> bool {
        self.engine.upgrade().is_some_and(|e| {
            e.intercept().holds_ws(direction, &self.flow, self.person.as_deref())
                // WebSocket match-and-replace rules decide messages the same
                // way intercept does, so the relay must ask about them too.
                || !e.compiled_ws_rules().is_empty()
        })
    }

    fn hold(&self, message: &NewWsMessage) -> BoxFuture<'static, WsVerdict> {
        crate::hooks::hold_ws(&self.engine, &self.flow, self.person.as_deref(), message)
    }
}

impl Drop for WsQueue {
    fn drop(&mut self) {
        let n = self.dropped.load(Ordering::Relaxed);
        if n > 0 {
            tracing::warn!(
                dropped = n,
                "websocket messages not captured: storage fell behind"
            );
        }
    }
}

/// Record the handshake `flow` and return the queue for its messages.
/// `from` tags the flow; `source` is the key a linked browser tells its source by.
pub(crate) fn capture(
    engine: Weak<Engine>,
    flow: NewFlow,
    from: Option<oxytalon_store::FlowSource>,
    source: Option<String>,
) -> Box<dyn WsSink> {
    let (tx, mut rx) = mpsc::channel::<NewWsMessage>(WS_QUEUE);
    let handshake = flow.clone();
    let person = from.as_ref().and_then(|f| f.person.clone());
    let weak = engine.clone();
    tokio::spawn(async move {
        let Some(e) = engine.upgrade() else {
            return;
        };
        let record = move || {
            let id = e.record_flow_from(flow, from.as_ref())?;
            e.flow_arrived(id, source);
            Ok::<_, Error>(id)
        };
        let id = match tokio::task::spawn_blocking(record).await {
            Ok(Ok(id)) => id.0,
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "could not record websocket handshake");
                return;
            }
            Err(_) => return,
        };
        let mut seq = 0i64;
        let mut batch = Vec::with_capacity(WS_BATCH);
        while rx.recv_many(&mut batch, WS_BATCH).await > 0 {
            let Some(e) = engine.upgrade() else {
                return;
            };
            let messages = std::mem::take(&mut batch);
            let first = seq;
            seq += messages.len() as i64;
            let stored = tokio::task::spawn_blocking(move || {
                e.store().insert_ws_messages(id, first, &messages)
            })
            .await;
            if let Ok(Err(err)) = stored {
                tracing::warn!(error = %err, flow_id = id, "could not store websocket messages");
            }
        }
    });
    Box::new(WsQueue {
        tx,
        dropped: AtomicU64::new(0),
        engine: weak,
        flow: handshake,
        person,
    })
}

impl Engine {
    /// WebSocket connections (handshake flows), newest first. `limit` 0
    /// means the default page.
    pub fn ws_connections(&self, limit: usize, offset: usize) -> Result<Vec<WsConnection>, Error> {
        self.reader().ws_connections(limit, offset)
    }

    /// Messages of the connection whose handshake is `flow_id`, in order.
    pub fn ws_messages(&self, flow_id: i64, q: &WsQuery) -> Result<Vec<WsMessage>, Error> {
        let reader = self.reader();
        // Not found when the flow does not exist.
        reader.flow(flow_id)?;
        reader.ws_messages(flow_id, q)
    }
}

/// A WebSocket replay, as asked for.
#[derive(Debug, Clone)]
pub struct WsReplaySpec {
    /// The flow whose request opens the new connection (and whose target it
    /// goes to): usually a captured WebSocket handshake.
    pub flow_id: i64,
    /// Send this handshake instead, to the same target (for example with a
    /// different `Origin`). An agent's approval fills it in, so the
    /// approved replay sends what the person saw.
    pub handshake: Option<Vec<u8>>,
    /// Text or binary messages to send, in order.
    pub messages: Vec<WsStep>,
    /// Apply this session profile to the handshake (cookies, headers,
    /// macros due).
    pub session: Option<SessionSel>,
    /// Quiet time to wait for replies after each message.
    pub settle: Duration,
    /// Bound on the whole connection.
    pub timeout: Duration,
}

impl WsReplaySpec {
    pub fn new(flow_id: i64, messages: Vec<WsStep>) -> Self {
        Self {
            flow_id,
            handshake: None,
            messages,
            session: None,
            settle: DEFAULT_SETTLE,
            timeout: Duration::from_secs(30),
        }
    }
}

/// What a WebSocket replay did.
#[derive(Debug, Clone, Serialize)]
pub struct WsReplayResult {
    /// The new connection's handshake flow; its messages are stored under it.
    pub flow_id: i64,
    /// The handshake's status: 101 when the connection opened.
    pub status: Option<u16>,
    /// Why the connection failed or ended early, when it did.
    pub error: Option<String>,
    /// Every message both ways, in order.
    pub messages: Vec<WsMessage>,
    /// Flows a session profile's macros sent first.
    pub session_flows: Vec<i64>,
}

impl Engine {
    /// The target and handshake bytes a replay of `spec` sends (before any
    /// session profile).
    pub(crate) fn ws_replay_source(
        &self,
        spec: &WsReplaySpec,
    ) -> Result<(oxytalon_replay::Target, Vec<u8>), Error> {
        let (target, request, _, _) = self.replay_source(ReplaySource::Flow(spec.flow_id))?;
        let target = target_of(&target);
        let handshake = spec.handshake.clone().unwrap_or(request);
        if handshake.is_empty() {
            return Err(Error::invalid("the handshake is empty"));
        }
        if spec.timeout.is_zero() || spec.timeout > MAX_REPLAY_TIMEOUT {
            return Err(Error::invalid(format!(
                "the timeout must be between 1 ms and {} s",
                MAX_REPLAY_TIMEOUT.as_secs()
            )));
        }
        oxytalon_replay::ws::check(&target, &spec.messages, spec.settle)?;
        Ok((target, handshake))
    }

    /// Open a new WebSocket connection with a stored handshake (optionally
    /// edited, optionally under a session profile), send `spec.messages`,
    /// and record the connection and every message, as a captured one is.
    /// Audited as `ws.replay`. A scope refusal is recorded too, then
    /// returned as an `out_of_scope` error; a handshake the target refuses
    /// or a connection that fails is not an error: the result says why.
    pub async fn ws_replay(
        self: &Arc<Self>,
        actor: &Origin,
        spec: WsReplaySpec,
    ) -> Result<WsReplayResult, Error> {
        let (target, handshake) = self.ws_replay_source(&spec)?;
        let mut opts = SendOptions::new(actor.clone());
        opts.timeout = spec.timeout;
        let session = spec
            .session
            .as_ref()
            .map(|s| self.session_use(s))
            .transpose()?;
        let (sent_handshake, links, note) = match &session {
            Some(u) => {
                let (mut r, links, note) = self
                    .session_prepare_batch(
                        u,
                        actor,
                        &target,
                        std::slice::from_ref(&handshake),
                        &opts,
                    )
                    .await?;
                (r.remove(0), links, Some(note))
            }
            None => (handshake.clone(), Vec::new(), None),
        };
        let mut sent = oxytalon_replay::ws::exchange(
            self.connector(),
            &target,
            &sent_handshake,
            &spec.messages,
            spec.settle,
            &opts,
        )
        .await?;
        if let Some(u) = &session {
            if sent.refusal.is_none() {
                self.session_learn_response(u, &sent_handshake, &target, &sent.flow);
            }
            if let Some(n) = note {
                sent.flow.hooks.push(HookEvent {
                    stage: "session".into(),
                    action: "applied".into(),
                    direction: "request".into(),
                    actor: None,
                    detail: Some(n),
                });
            }
            if sent_handshake != handshake {
                let m = oxytalon_session::Message::parse(&handshake);
                sent.flow.original_request = Some(CapturedMessage {
                    head: m.head().to_vec(),
                    body: m.body().to_vec(),
                    body_truncated: false,
                    trailers: Vec::new(),
                });
            }
        }
        let status = sent.flow.status;
        let error = sent.flow.error.clone();
        let result = match (&sent.refusal, &error) {
            (Some(_), _) => oxytalon_model::ErrorCode::OutOfScope.as_str(),
            (None, Some(_)) => "error",
            (None, None) => "ok",
        };
        let audit = serde_json::json!({
            "source_flow": spec.flow_id,
            "target": target.url(),
            "edited_handshake": spec.handshake.is_some(),
            "messages": spec.messages.len(),
            "profile": session.as_ref().map(|u| u.name.clone()),
            "error": error,
        });
        let session_flows: Vec<i64> = links.iter().map(|l| l.flow_id).collect();
        let profile = session.as_ref().map(|u| u.name.clone());
        let engine = self.clone();
        let actor2 = actor.clone();
        let messages = std::mem::take(&mut sent.messages);
        let (flow_id, stored) = tokio::task::spawn_blocking(move || {
            let id = engine.record_flow(sent.flow)?.0;
            engine.store().tag_flow(
                id,
                &oxytalon_store::FlowSource::new("websocket").identity(profile.as_deref()),
            )?;
            if !links.is_empty() {
                engine.link_session(&links, Some(id))?;
            }
            engine.store().insert_ws_messages(id, 0, &messages)?;
            let mut audit = audit;
            audit["flow"] = serde_json::json!(id);
            engine
                .store()
                .append_audit(&actor2, "ws.replay", &audit, result)?;
            let q = WsQuery {
                limit: MAX_WS_LIMIT,
                ..Default::default()
            };
            Ok::<_, Error>((id, engine.reader().ws_messages(id, &q)?))
        })
        .await
        .map_err(|e| Error::internal(e.to_string()))??;
        if let Some(e) = sent.refusal {
            return Err(Error::new(
                e.code,
                format!("{} (recorded as flow {flow_id})", e.message),
            ));
        }
        Ok(WsReplayResult {
            flow_id,
            status,
            error,
            messages: stored,
            session_flows,
        })
    }
}
