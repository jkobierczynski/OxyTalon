//! WebSocket capture on the engine side: the proxy hands each connection's
//! messages to a [`WsQueue`]; one task per connection records the handshake
//! flow, then stores the messages in batches on the blocking pool, so the
//! relay never waits on the database. Reads go through the flow reader.
//! While intercept holds WebSocket messages, the queue puts them in the
//! engine's intercept queue (see [`crate::hooks`]).

use std::sync::Weak;
use std::sync::atomic::{AtomicU64, Ordering};

use oxytalon_model::{Error, NewFlow, NewWsMessage, WsDirection};
use oxytalon_proxy::{BoxFuture, WsSink, WsVerdict};
pub use oxytalon_store::ws::{WsConnection, WsMessage, WsQuery};
use tokio::sync::mpsc;

use crate::Engine;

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
}

impl WsSink for WsQueue {
    fn message(&self, message: NewWsMessage) {
        if self.tx.try_send(message).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn holds(&self, direction: WsDirection) -> bool {
        self.engine
            .upgrade()
            .is_some_and(|e| e.intercept().holds_ws(direction, &self.flow))
    }

    fn hold(&self, message: &NewWsMessage) -> BoxFuture<'static, WsVerdict> {
        crate::hooks::hold_ws(&self.engine, &self.flow, message)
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
pub(crate) fn capture(engine: Weak<Engine>, flow: NewFlow) -> Box<dyn WsSink> {
    let (tx, mut rx) = mpsc::channel::<NewWsMessage>(WS_QUEUE);
    let handshake = flow.clone();
    let weak = engine.clone();
    tokio::spawn(async move {
        let Some(e) = engine.upgrade() else {
            return;
        };
        let id = match tokio::task::spawn_blocking(move || e.record_flow(flow)).await {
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
