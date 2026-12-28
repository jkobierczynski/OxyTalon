//! What in a page sent a request, for the traffic of a linked managed browser.
//!
//! The browser's client gives each request a label only the proxy sees
//! ([`crate::PAGE_LABEL`]) and tells the daemon what each label stands for;
//! the proxy tells which flow carried it. The two arrive in either order, so
//! both wait here for the other. A WebSocket handshake cannot be labelled:
//! its random `Sec-WebSocket-Key` serves instead.
//!
//! A report names a label, never a flow, and what is stored for a flow is
//! never replaced ([`oxytalon_store::Store::set_flow_source`]), so a report
//! can only be about a request that carried its label. It describes recorded
//! traffic, like the flows themselves, so it is not audited.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use oxytalon_model::{Error, FlowId, NewFlow, Origin, RequestSource};

use crate::{Engine, EventKind, FlowSource};

/// Most reports in one call.
pub const MAX_REPORTS: usize = 1000;
/// Labels waited for, and as many remembered; the oldest go first.
const MAX_WAITING: usize = 5000;
/// Memory for the sources remembered, in bytes.
const MAX_BYTES: usize = 32 << 20;
/// Longest label or WebSocket key.
const MAX_KEY: usize = 64;

/// What a report is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceKey {
    /// The label the browser put on the request.
    Label(String),
    /// The `Sec-WebSocket-Key` of a WebSocket handshake.
    WebSocket(String),
}

impl SourceKey {
    /// The key both sides use; `None` for what is no label or key. The
    /// prefix keeps a header value a page can choose apart from labels.
    fn joined(&self) -> Option<String> {
        let (prefix, s) = match self {
            SourceKey::Label(l) => ("page:", l),
            SourceKey::WebSocket(k) => ("websocket:", k),
        };
        let ok = |b: u8| match self {
            SourceKey::Label(_) => b.is_ascii_alphanumeric() || b == b'-',
            SourceKey::WebSocket(_) => b.is_ascii_graphic(),
        };
        (!s.is_empty() && s.len() <= MAX_KEY && s.bytes().all(ok)).then(|| format!("{prefix}{s}"))
    }
}

/// What a linked browser says about one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceReport {
    pub key: SourceKey,
    pub source: RequestSource,
}

/// The key a captured flow's source is told by, when it has one.
pub(crate) fn source_key(flow: &NewFlow, label: Option<String>) -> Option<String> {
    if let Some(l) = label {
        return SourceKey::Label(l).joined();
    }
    let sent = flow.original_request.as_ref().unwrap_or(&flow.request);
    let key = sent.head.split(|b| *b == b'\n').skip(1).find_map(|line| {
        let colon = line.iter().position(|b| *b == b':')?;
        line[..colon]
            .eq_ignore_ascii_case(b"sec-websocket-key")
            .then(|| line[colon + 1..].trim_ascii())
    })?;
    SourceKey::WebSocket(String::from_utf8(key.to_vec()).ok()?).joined()
}

#[derive(Default)]
struct Join {
    /// Kept after a flow took it: a browser may send one request twice (a
    /// retry on a fresh connection, an answer to a password prompt).
    told: HashMap<String, RequestSource>,
    told_order: VecDeque<String>,
    told_bytes: usize,
    /// Flows whose source has not been told.
    flows: HashMap<String, Vec<i64>>,
    flows_order: VecDeque<String>,
}

fn size(s: &RequestSource) -> usize {
    let frames = s.stack.iter().map(|f| {
        std::mem::size_of_val(f)
            + f.function.len()
            + f.url.len()
            + f.after.as_ref().map_or(0, String::len)
    });
    MAX_KEY + s.url.len() + s.page.len() + frames.sum::<usize>()
}

impl Join {
    /// The first source told for a key counts. Returns it and the flows
    /// that waited for it.
    fn tell(&mut self, key: String, source: RequestSource) -> Option<(RequestSource, Vec<i64>)> {
        if self.told.contains_key(&key) {
            return None;
        }
        let waiting = self.flows.remove(&key).unwrap_or_default();
        self.told_bytes += size(&source);
        self.told_order.push_back(key.clone());
        self.told.insert(key, source.clone());
        while self.told.len() > MAX_WAITING || self.told_bytes > MAX_BYTES {
            let Some(old) = self.told_order.pop_front() else {
                break;
            };
            if let Some(s) = self.told.remove(&old) {
                self.told_bytes -= size(&s);
            }
        }
        Some((source, waiting))
    }

    /// A flow with this key was stored: its source, or it waits for one.
    fn arrived(&mut self, key: String, flow: i64) -> Option<RequestSource> {
        if let Some(s) = self.told.get(&key) {
            return Some(s.clone());
        }
        let ids = self.flows.entry(key.clone()).or_default();
        // A client that is no linked browser may send one key for ever.
        if ids.len() < 16 {
            ids.push(flow);
        }
        if ids.len() == 1 {
            self.flows_order.push_back(key);
        }
        while self.flows_order.len() > MAX_WAITING {
            if let Some(old) = self.flows_order.pop_front() {
                self.flows.remove(&old);
            }
        }
        None
    }
}

/// Where flows and what a browser says about them meet.
#[derive(Default)]
pub(crate) struct Sources(Mutex<Join>);

impl Sources {
    fn lock(&self) -> std::sync::MutexGuard<'_, Join> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl Engine {
    /// What a linked browser says sent its requests. Returns how many of
    /// them were flows already; the others wait for theirs.
    pub fn report_request_sources(
        &self,
        actor: &Origin,
        reports: Vec<SourceReport>,
    ) -> Result<usize, Error> {
        crate::agent::person_only(
            actor,
            oxytalon_model::Role::Tester,
            "say what sent a request",
        )?;
        self.require_module("browser")?;
        if reports.len() > MAX_REPORTS {
            return Err(Error::invalid(format!(
                "at most {MAX_REPORTS} reports in one call"
            )));
        }
        let reports: Vec<(String, RequestSource)> = reports
            .into_iter()
            .map(|r| match r.key.joined() {
                Some(k) => Ok((k, r.source.bounded())),
                None => Err(Error::invalid("not a page label or WebSocket key")),
            })
            .collect::<Result<_, _>>()?;
        let mut known = Vec::new();
        for (key, source) in reports {
            let told = self.request_sources.lock().tell(key, source);
            let Some((source, flows)) = told else {
                continue;
            };
            for id in flows {
                if self.store().set_flow_source(id, &source)? {
                    known.push(known_source(id, &source));
                }
            }
        }
        let stored = known.len();
        if stored > 0 {
            self.publish(actor, EventKind::FlowSourcesKnown { flows: known });
        }
        Ok(stored)
    }

    /// A proxied flow was stored; `key` is what its source is told by.
    pub(crate) fn flow_arrived(&self, id: FlowId, key: Option<String>) {
        let Some(key) = key else {
            return;
        };
        let source = self.request_sources.lock().arrived(key, id.0);
        let Some(source) = source else {
            return;
        };
        // The lock must be gone before anybody is told.
        let stored = self.store().set_flow_source(id.0, &source);
        match stored {
            Ok(true) => self.publish(
                &Origin::Proxy,
                EventKind::FlowSourcesKnown {
                    flows: vec![known_source(id.0, &source)],
                },
            ),
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(flow = id.0, error = %e.message, "source of a flow not stored");
            }
        }
    }
}

fn known_source(id: i64, s: &RequestSource) -> FlowSource {
    FlowSource {
        id,
        sent_by: s.sent_by(),
        page: s.page.clone(),
        tab: s.tab,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from(page: &str) -> RequestSource {
        RequestSource {
            page: page.into(),
            ..Default::default()
        }
    }

    #[test]
    fn a_flow_and_its_source_meet_in_either_order() {
        let mut j = Join::default();
        assert_eq!(j.arrived("a".into(), 1), None);
        assert_eq!(j.arrived("a".into(), 2), None);
        let (s, flows) = j.tell("a".into(), from("one")).unwrap();
        assert_eq!((s.page.as_str(), flows), ("one", vec![1, 2]));
        // The same request sent once more, and a second story about it.
        assert!(j.tell("a".into(), from("two")).is_none());
        assert_eq!(j.arrived("a".into(), 3).unwrap().page, "one");
        assert!(j.tell("b".into(), from("b")).unwrap().1.is_empty());
        assert_eq!(j.arrived("b".into(), 4).unwrap().page, "b");
    }

    #[test]
    fn what_waits_is_bounded() {
        let mut j = Join::default();
        for i in 0..MAX_WAITING + 10 {
            j.arrived(format!("f{i}"), i as i64);
            j.tell(format!("s{i}"), from("p"));
        }
        assert_eq!((j.flows.len(), j.told.len()), (MAX_WAITING, MAX_WAITING));
        assert!(!j.flows.contains_key("f0") && !j.told.contains_key("s0"));
        for i in 0..100 {
            j.arrived("same".into(), i);
        }
        assert_eq!(j.flows["same"].len(), 16);
        let big = from(&"x".repeat(1 << 20));
        for i in 0..100 {
            j.tell(format!("big{i}"), big.clone());
        }
        assert!(j.told_bytes <= MAX_BYTES);
        assert_eq!(j.told.len(), j.told_order.len());
    }

    #[test]
    fn keys_are_labels_or_handshake_keys_and_never_mixed_up() {
        let label = |s: &str| SourceKey::Label(s.into()).joined();
        assert_eq!(label("0af3-12").as_deref(), Some("page:0af3-12"));
        for bad in ["", "a b", "a:b", "é", &"x".repeat(65)] {
            assert_eq!(label(bad), None, "{bad}");
        }
        let ws = SourceKey::WebSocket("page:0af3-12".into()).joined();
        assert_eq!(ws.as_deref(), Some("websocket:page:0af3-12"));
    }
}
