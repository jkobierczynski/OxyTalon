//! The Logger: traffic observability across every component. One timeline
//! over what the daemon keeps (requests from the proxy, Replay, the
//! Fuzzer, scanners, crawls, macros and agents; findings; OAST callbacks;
//! jobs; audited actions, MCP calls by agents included), filtered by
//! origin, component, identity, test, endpoint and result, and a trace of
//! one flow (or one finding) from request to response, analysis and
//! finding.
//!
//! Every flow records which component sent it, with its job, identity and
//! test case (see [`oxytalon_store::FlowSource`]); the query language
//! filters on them as `component`, `job`, `identity` and `test`.

use oxytalon_model::{Error, NewFlow};
pub use oxytalon_store::{
    FLOW_COMPONENTS, FlowSource, FlowTrace, LOG_KINDS, LogEntry, MAX_LOG_PAGE, SendFilter,
    SendPage, SendRun, TimelineFilter, TimelinePage, TraceStep,
};
use serde::{Deserialize, Serialize};

use crate::Engine;

/// A finding with the flows that showed it, and the trace of the flow that
/// raised it.
#[derive(Debug, Clone, Serialize)]
pub struct FindingTrace {
    pub finding: LogEntry,
    /// The flows that showed it, newest first (as recorded).
    pub flows: Vec<LogEntry>,
    pub trace: Option<FlowTrace>,
}

/// What [`Engine::sends`] lists.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SendsReq {
    /// `user`, `agent`, or one exactly (`agent:NAME`).
    pub origin: Option<String>,
    /// Only these tools (`replay`, `access`, `ext:<id>`, ...).
    pub kinds: Vec<String>,
    /// Part of the host name.
    pub host: Option<String>,
    pub since_ms: Option<i64>,
    pub until_ms: Option<i64>,
    /// Older ones: the `next` of the page before.
    pub before: Option<i64>,
    /// How many requests to read for the page (default 5000, at most
    /// [`oxytalon_store::MAX_SEND_FLOWS`]).
    pub flows: usize,
}

impl Engine {
    /// Requests sent outside jobs (Replay, access checks, extension
    /// commands, session macros...), grouped by tool, sender and host. With
    /// the job list this is everything OxyTalon sent to targets. A read.
    pub fn sends(&self, r: SendsReq) -> Result<SendPage, Error> {
        // A connection of its own, so a large page holds nobody up.
        let reader = self.store().flow_reader()?;
        reader.sends(&SendFilter {
            origin: r.origin,
            kinds: r.kinds,
            host: r.host,
            since_ms: r.since_ms,
            until_ms: r.until_ms,
            before: r.before,
            flows: r.flows,
        })
    }

    /// Store a flow sent by `source` (no passive scan, no event: for the
    /// exchanges a check records as evidence).
    pub(crate) fn store_flow_as(&self, flow: &NewFlow, source: FlowSource) -> Result<i64, Error> {
        let id = {
            let mut store = self.store();
            let id = store.insert_flow(flow)?.0;
            store.tag_flow(id, &source)?;
            id
        };
        // Tools' probes count for API coverage (they are not passively
        // scanned, so they are linked here).
        self.observe_tool_flow(id, flow, &source.component);
        Ok(id)
    }

    /// A page of the timeline.
    pub fn timeline(&self, f: &TimelineFilter) -> Result<TimelinePage, Error> {
        self.store().timeline(f)
    }

    /// One flow from request to finding.
    pub fn trace_flow(&self, id: i64) -> Result<FlowTrace, Error> {
        self.store().trace_flow(id)
    }

    /// One finding: its timeline entry, its flows and the trace of the
    /// flow that raised it.
    pub fn trace_finding(&self, id: i64) -> Result<FindingTrace, Error> {
        let detail = self.finding(id)?;
        let f = &detail.finding;
        let store = self.store();
        let finding = store
            .timeline(&TimelineFilter {
                kinds: vec!["finding".into()],
                cursor: Some(format!("{}:finding:{}", f.created_ms, id + 1)),
                limit: 1,
                ..Default::default()
            })?
            .entries
            .into_iter()
            .find(|e| e.id == id)
            .ok_or_else(|| Error::internal(format!("finding {id} is not on the timeline")))?;
        let mut flows = Vec::new();
        for o in &detail.occurrences {
            if let Ok(t) = store.trace_flow(o.flow_id) {
                flows.push(t.request);
            }
        }
        let trace = f.first_flow_id.and_then(|fid| store.trace_flow(fid).ok());
        Ok(FindingTrace {
            finding,
            flows,
            trace,
        })
    }
}
