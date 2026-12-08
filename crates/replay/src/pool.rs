//! Connection reuse: connections a send left open, kept for the next send to
//! the same target. A pooled connection is checked against the live scope
//! again before every request on it (address, names and path), exactly as a
//! new one is.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bytes::Bytes;
use oxytalon_model::TlsInfo;

use crate::http2::AbortOnDrop;
use crate::{Io, Target};

/// How long an idle connection is kept.
pub const IDLE_FOR: Duration = Duration::from_secs(60);
/// Idle connections kept per target, and in all.
const PER_TARGET: usize = 4;
const TOTAL: usize = 64;

pub(crate) enum Conn {
    H1(Box<dyn Io>),
    H2 {
        send: h2::client::SendRequest<Bytes>,
        /// Drives the connection; dropping it closes the connection.
        driver: AbortOnDrop,
    },
}

pub(crate) struct Idle {
    pub(crate) conn: Conn,
    pub(crate) ip: IpAddr,
    pub(crate) tls: Option<TlsInfo>,
    since: Instant,
}

impl Idle {
    pub(crate) fn new(conn: Conn, ip: IpAddr, tls: Option<TlsInfo>) -> Self {
        Self {
            conn,
            ip,
            tls,
            since: Instant::now(),
        }
    }
}

/// Idle connections by target. Cheap to share: wrap it in an `Arc`.
#[derive(Default)]
pub struct Pool {
    idle: Mutex<HashMap<String, Vec<Idle>>>,
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool")
            .field("idle", &self.idle_count())
            .finish()
    }
}

pub(crate) fn key(target: &Target, h2: bool) -> String {
    format!(
        "{}|{}|{}|{}",
        target.url(),
        target.port,
        target.sni.as_deref().unwrap_or(""),
        if h2 { "h2" } else { "h1" }
    )
}

impl Pool {
    pub fn new() -> Self {
        Self::default()
    }

    /// The newest idle connection for `key`, if one has not been idle too long.
    pub(crate) fn take(&self, key: &str) -> Option<Idle> {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let list = idle.get_mut(key)?;
        list.retain(|i| i.since.elapsed() < IDLE_FOR);
        let found = list.pop();
        if list.is_empty() {
            idle.remove(key);
        }
        found
    }

    pub(crate) fn put(&self, key: String, conn: Idle) {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        for list in idle.values_mut() {
            list.retain(|i| i.since.elapsed() < IDLE_FOR);
        }
        idle.retain(|_, l| !l.is_empty());
        if idle.values().map(Vec::len).sum::<usize>() >= TOTAL {
            return;
        }
        let list = idle.entry(key).or_default();
        if list.len() >= PER_TARGET {
            list.remove(0);
        }
        list.push(conn);
    }

    /// Close every idle connection.
    pub fn clear(&self) {
        self.idle.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub fn idle_count(&self) -> usize {
        self.idle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(Vec::len)
            .sum()
    }
}
