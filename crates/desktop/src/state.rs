//! UI state that does not depend on egui: history paging and live merging,
//! the intercept queue, and the error log. Every method is a pure state
//! change, so it is unit tested without a window or a daemon.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashSet, VecDeque};

use oxytalon_api::pb;

use crate::client::ApiError;

/// Rows per `QueryFlows` page.
pub const PAGE: u32 = 200;
/// Cap per head and body when fetching a flow for display.
pub const VIEW_BYTES: u32 = 256 * 1024;

/// One `QueryFlows` call the history wants made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageRequest {
    /// The history generation it belongs to; replies for an older
    /// generation (a filter changed meanwhile) are ignored.
    pub generation: u64,
    pub query: String,
    pub after_id: Option<i64>,
    pub oldest_first: bool,
    pub limit: u32,
    /// Fetches flows newer than the newest row (live updates), always
    /// oldest first, as opposed to the next page of the listing.
    pub newer: bool,
    /// Header values to list with each row (header columns).
    pub headers: Vec<String>,
    /// The column the listing is ordered by; empty: by id.
    pub sort: String,
}

/// The history table: rows loaded so far, in display order.
///
/// The API pages by id (`after_id`), newest or oldest first. The table
/// loads the next page when scrolled near its end. Live updates: a
/// `FlowRecorded` event does not carry everything a row shows and must
/// honour the filter, so it marks the list stale, and the next poll asks
/// for flows after the newest id with the same filter. Rows are kept unique
/// by id, so overlapping replies merge cleanly.
#[derive(Debug, Default)]
pub struct History {
    pub query: String,
    /// The column to order by, as `QueryFlowsRequest.sort` names it; empty:
    /// by id. Change it before a [`reset`](Self::reset), which keeps it.
    pub sort: String,
    /// Oldest first, or the smallest value first in the order of a column.
    pub oldest_first: bool,
    pub rows: VecDeque<pb::FlowSummary>,
    ids: HashSet<i64>,
    generation: u64,
    /// The first page arrived.
    started: bool,
    /// Where the next page starts; unset when the listing reached its end.
    next_after_id: Option<i64>,
    page_in_flight: bool,
    newer_in_flight: bool,
    /// New flows were recorded and are not fetched yet.
    newer_pending: bool,
    /// The table is scrolled near the end of the loaded rows.
    pub want_more: bool,
    /// The last query was rejected (syntax error).
    pub filter_error: Option<ApiError>,
    /// Newest id seen in any reply, whether shown or not.
    max_id: Option<i64>,
    /// Rows per page; 0 means [`PAGE`].
    pub page_size: u32,
    /// Header values each row carries (the History's header columns).
    pub headers: Vec<String>,
    /// Rows live updates added since [`take_live_added`](Self::take_live_added).
    live_added: usize,
    /// What sent flows, told while their rows were not loaded: a page asked
    /// for before may arrive without it. The newest [`SOURCES`].
    sources: VecDeque<pb::FlowSourceKnown>,
}

/// Sources kept for rows that may still arrive.
const SOURCES: usize = 2000;

fn set_source(row: &mut pb::FlowSummary, s: &pb::FlowSourceKnown) {
    row.sent_by = Some(s.sent_by.clone());
    row.page = Some(s.page.clone()).filter(|p| !p.is_empty());
    row.tab = Some(s.tab).filter(|t| *t > 0);
}

impl History {
    /// Start over with a new filter or order. The first page is requested
    /// by the next [`poll`](Self::poll).
    pub fn reset(&mut self, query: &str, oldest_first: bool) {
        *self = History {
            query: query.trim().to_string(),
            sort: std::mem::take(&mut self.sort),
            oldest_first,
            generation: self.generation + 1,
            page_size: self.page_size,
            headers: std::mem::take(&mut self.headers),
            ..Default::default()
        };
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether the rows are in the order of a column, not of their ids.
    pub fn sorted(&self) -> bool {
        !self.sort.is_empty()
    }

    /// Whether `a` is listed before `b`.
    fn before(&self, a: &pb::FlowSummary, b: &pb::FlowSummary) -> bool {
        let order = a.sort_key.cmp(&b.sort_key).then(a.id.cmp(&b.id));
        order
            == if self.oldest_first {
                Ordering::Less
            } else {
                Ordering::Greater
            }
    }

    pub fn is_loading(&self) -> bool {
        self.filter_error.is_none() && (!self.started || self.page_in_flight)
    }

    pub fn at_end(&self) -> bool {
        self.started && self.next_after_id.is_none()
    }

    /// The next call to make, if any. Marks it in flight.
    pub fn poll(&mut self) -> Option<PageRequest> {
        if self.filter_error.is_some() {
            return None;
        }
        if !self.started && !self.page_in_flight {
            self.page_in_flight = true;
            return Some(self.request(None, self.oldest_first, false));
        }
        if self.started && self.want_more && !self.page_in_flight && self.next_after_id.is_some() {
            self.page_in_flight = true;
            return Some(self.request(self.next_after_id, self.oldest_first, false));
        }
        // Newer flows: in oldest-first order they belong at the end, so wait
        // until the listing reached it (paging will find them otherwise). In
        // the order of a column they can belong anywhere.
        if self.newer_pending
            && self.started
            && !self.newer_in_flight
            && (self.sorted() || !self.oldest_first || self.next_after_id.is_none())
            && !self.page_in_flight
        {
            self.newer_pending = false;
            self.newer_in_flight = true;
            return Some(self.request(self.max_id, true, true));
        }
        None
    }

    fn request(&self, after_id: Option<i64>, oldest_first: bool, newer: bool) -> PageRequest {
        PageRequest {
            generation: self.generation,
            query: self.query.clone(),
            after_id,
            oldest_first,
            limit: match (newer, self.page_size) {
                (true, _) => 1000,
                (false, 0) => PAGE,
                (false, n) => n,
            },
            newer,
            headers: self.headers.clone(),
            sort: self.sort.clone(),
        }
    }

    /// A `FlowRecorded` event.
    pub fn on_flow_recorded(&mut self, id: i64) {
        if self.max_id.is_none_or(|m| id > m) {
            self.newer_pending = true;
        }
    }

    /// The event stream lagged or reconnected: fetch anything newer.
    pub fn mark_stale(&mut self) {
        self.newer_pending = true;
    }

    pub fn on_page(&mut self, req: &PageRequest, mut reply: pb::QueryFlowsReply) {
        if req.generation != self.generation {
            return;
        }
        for f in reply.flows.iter_mut().filter(|f| f.sent_by.is_none()) {
            if let Some(s) = self.sources.iter().find(|s| s.id == f.id) {
                set_source(f, s);
            }
        }
        self.filter_error = None;
        for f in &reply.flows {
            self.max_id = self.max_id.max(Some(f.id));
        }
        if req.newer {
            self.newer_in_flight = false;
            // A full page means there may be more.
            if reply.next_after_id.is_some() {
                self.newer_pending = true;
            }
            for f in reply.flows {
                // Its page is still to come.
                let below = self.next_after_id.is_some()
                    && self.rows.back().is_some_and(|last| self.before(last, &f));
                if !below && self.ids.insert(f.id) {
                    self.live_added += 1;
                    // By id nearly always at the end; between other rows when
                    // the filter began to match it later (see `on_sources`).
                    let at = self.rows.partition_point(|r| self.before(r, &f));
                    self.rows.insert(at, f);
                }
            }
        } else {
            self.page_in_flight = false;
            self.started = true;
            self.next_after_id = reply.next_after_id;
            for f in reply.flows {
                if self.ids.insert(f.id) {
                    self.rows.push_back(f);
                }
            }
        }
    }

    /// A `QueryFlows` error for `generation`.
    pub fn on_error(&mut self, generation: u64, err: ApiError, newer: bool) {
        if generation != self.generation {
            return;
        }
        if newer {
            self.newer_in_flight = false;
        } else {
            self.page_in_flight = false;
        }
        if err.code == "invalid_argument" {
            self.filter_error = Some(err);
        } else if !newer {
            // Transport error: let the user retry by re-applying.
            self.started = true;
            self.next_after_id = None;
        }
    }

    /// How many rows live updates added (at the front when newest first,
    /// at the end when oldest first) since the last call.
    pub fn take_live_added(&mut self) -> usize {
        std::mem::take(&mut self.live_added)
    }

    /// Apply a highlight or comment change to loaded rows (`None`
    /// unchanged, empty cleared).
    pub fn on_marked(&mut self, ids: &[i64], highlight: Option<&str>, comment: Option<&str>) {
        let highlight = highlight.map(|h| match h.trim().to_ascii_lowercase().as_str() {
            "" | "none" => None,
            "grey" => Some("gray".to_string()),
            h => Some(h.to_string()),
        });
        let comment = comment.map(|c| Some(c.trim()).filter(|c| !c.is_empty()).map(str::to_string));
        for r in self.rows.iter_mut().filter(|r| ids.contains(&r.id)) {
            if let Some(h) = &highlight {
                r.highlight = h.clone();
            }
            if let Some(c) = &comment {
                r.comment = c.clone();
            }
        }
    }

    /// What sent these flows is known now, which can be after they were
    /// listed: fill in their rows, and fetch those a filter on it lets in.
    pub fn on_sources(&mut self, known: &[pb::FlowSourceKnown]) {
        for r in &mut self.rows {
            if let Some(s) = known.iter().find(|s| s.id == r.id) {
                set_source(r, s);
            }
        }
        let missing = |s: &&pb::FlowSourceKnown| !self.ids.contains(&s.id);
        let first = known.iter().filter(missing).map(|s| s.id).min();
        self.sources.extend(known.iter().filter(missing).cloned());
        let over = self.sources.len().saturating_sub(SOURCES);
        self.sources.drain(..over);
        let filtered = ["sent_by", "page", "tab"]
            .iter()
            .any(|f| self.query.contains(f));
        if let Some(first) = first
            && filtered
        {
            self.max_id = self.max_id.map(|m| m.min(first - 1));
            self.newer_pending = true;
        }
    }

    pub fn row(&self, i: usize) -> Option<&pb::FlowSummary> {
        self.rows.get(i)
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

/// The intercept queue, from `ListIntercepted` plus `InterceptHeld` and
/// `InterceptReleased` events. Events and the listing can arrive in either
/// order: released ids are remembered so a listing taken before a release
/// cannot bring an item back. It is the queue of whoever uses the app: what
/// the Intercept of others holds is left out.
#[derive(Debug, Default)]
pub struct InterceptQueue {
    pub settings: pb::InterceptSettings,
    /// The settings came from the daemon, so whose they are is known.
    asked: bool,
    pub items: Vec<pb::InterceptedItem>,
    released: HashSet<u64>,
}

impl InterceptQueue {
    pub fn clear(&mut self) {
        self.items.clear();
        self.released.clear();
        self.asked = false;
    }

    /// The settings of whoever uses the app, which also say who that is.
    pub fn on_settings(&mut self, s: pb::InterceptSettings) {
        self.items.retain(|i| i.person == s.person);
        self.settings = s;
        self.asked = true;
    }

    /// Whether an event about this person's Intercept is about ours. Until
    /// that is known everything may be; `on_settings` sorts it out.
    pub fn is_ours(&self, person: &Option<String>) -> bool {
        !self.asked || *person == self.settings.person
    }

    pub fn on_list(&mut self, items: Vec<pb::InterceptedItem>) {
        for it in items {
            if !self.released.contains(&it.id) {
                self.insert(it);
            }
        }
        // Items held earlier but missing from a fresh listing are gone.
    }

    pub fn on_held(&mut self, h: &pb::InterceptHeld) {
        if self.released.contains(&h.id) || !self.is_ours(&h.person) {
            return;
        }
        self.insert(pb::InterceptedItem {
            id: h.id,
            direction: h.direction.clone(),
            host: h.host.clone(),
            port: h.port,
            method: h.method.clone(),
            target: h.target.clone(),
            http_version: h.http_version.clone(),
            websocket: h.http_version == "WebSocket",
            person: h.person.clone(),
            ..Default::default()
        });
    }

    fn insert(&mut self, it: pb::InterceptedItem) {
        match self.items.binary_search_by_key(&it.id, |i| i.id) {
            // The listing has more fields (scheme, status, held time) than
            // the event: keep the richer one.
            Ok(i) => {
                if it.held_ms != 0 || self.items[i].held_ms == 0 {
                    self.items[i] = it;
                }
            }
            Err(i) => self.items.insert(i, it),
        }
    }

    pub fn on_released(&mut self, id: u64) {
        self.released.insert(id);
        self.items.retain(|i| i.id != id);
    }

    /// The item after `id` in the queue (or the one before, if last), to
    /// select once `id` is released; those `leaving` too are passed over.
    pub fn neighbour(&self, id: u64, leaving: &BTreeSet<u64>) -> Option<u64> {
        let stay = || {
            let ids = self.items.iter().map(|i| i.id);
            ids.filter(|i| !leaving.contains(i))
        };
        stay().find(|&i| i > id).or(stay().rfind(|&i| i < id))
    }

    pub fn contains(&self, id: u64) -> bool {
        self.items.iter().any(|i| i.id == id)
    }
}

/// Flows sent by agents.
pub const AGENT_FLOWS_QUERY: &str = "origin~\"agent:\"";

/// One line of the agent feed: a call an agent made, a flow it sent, or an
/// audit entry by or about an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedEntry {
    pub ts_ms: i64,
    pub actor: String,
    pub text: String,
    pub flow_id: Option<i64>,
    /// The call's number in the log.
    pub call_id: Option<i64>,
}

/// The most lines the agent feed holds.
const FEED_MAX: usize = 300;

/// A call an agent made, on one line.
pub fn call_text(tool: &str, result: &str, detail: &str) -> String {
    format!("{tool} → {result} {}", clip_text(detail, 200))
        .trim_end()
        .to_string()
}

/// The Agent view: policy, approvals and what agents did.
#[derive(Debug, Default)]
pub struct Agents {
    pub policy: Option<pb::AgentPolicy>,
    /// Newest first.
    pub approvals: Vec<pb::Approval>,
    /// Newest first.
    pub feed: Vec<FeedEntry>,
}

impl Agents {
    /// Pending approvals, oldest first (the order to work through them).
    pub fn pending(&self) -> Vec<&pb::Approval> {
        let mut v: Vec<&pb::Approval> = self
            .approvals
            .iter()
            .filter(|a| a.state == "pending")
            .collect();
        v.sort_by_key(|a| a.id);
        v
    }

    /// How many wait for the person at the app: what only a colleague may
    /// decide on is not counted.
    pub fn pending_count(&self) -> usize {
        self.approvals
            .iter()
            .filter(|a| a.state == "pending" && a.not_yours.is_none())
            .count()
    }

    /// Decided approvals, newest first.
    pub fn decided(&self) -> impl Iterator<Item = &pb::Approval> {
        self.approvals.iter().filter(|a| a.state != "pending")
    }

    pub fn on_list(&mut self, mut list: Vec<pb::Approval>) {
        list.sort_by_key(|a| std::cmp::Reverse(a.id));
        self.approvals = list;
    }

    /// An approval came back decided (or with its bytes): replace it,
    /// keeping the bytes we already have when the new copy has none.
    pub fn on_approval(&mut self, a: pb::Approval) {
        match self.approvals.iter_mut().find(|x| x.id == a.id) {
            Some(x) => {
                let bytes = std::mem::take(&mut x.request);
                *x = a;
                if x.request.is_empty() {
                    x.request = bytes;
                }
            }
            None => {
                self.approvals.push(a);
                self.approvals.sort_by_key(|a| std::cmp::Reverse(a.id));
            }
        }
    }

    /// The pending approval to show after `id` is decided: the next one
    /// (by id), else the one before.
    pub fn next_pending(&self, id: u64) -> Option<u64> {
        let p = self.pending();
        p.iter()
            .find(|a| a.id > id)
            .or_else(|| p.iter().rev().find(|a| a.id < id))
            .map(|a| a.id)
    }

    /// Merge agents' flows and calls (entries of the Logger's timeline) and
    /// the audit entries by or about agents.
    pub fn set_feed(
        &mut self,
        flows: &[pb::FlowSummary],
        audit: &[pb::AuditEntry],
        calls: &[serde_json::Value],
    ) {
        let mut feed: Vec<FeedEntry> = flows
            .iter()
            .filter(|f| f.origin.starts_with("agent:"))
            .map(|f| FeedEntry {
                ts_ms: f.started_ms,
                actor: f.origin.clone(),
                text: format!(
                    "flow #{} {} {}://{}:{}{} → {}",
                    f.id,
                    f.method,
                    f.scheme,
                    f.host,
                    f.port,
                    f.path,
                    match (&f.status, &f.error) {
                        (Some(s), _) => s.to_string(),
                        (None, Some(e)) => e.clone(),
                        (None, None) => "no response".into(),
                    }
                ),
                flow_id: Some(f.id),
                call_id: None,
            })
            .collect();
        let text = |e: &serde_json::Value, k: &str| e[k].as_str().unwrap_or_default().to_string();
        let newest = calls.iter().filter_map(|e| e["id"].as_i64()).max();
        // Calls told of while this answer was on its way.
        feed.extend(self.feed.drain(..).filter(|e| e.call_id > newest));
        feed.extend(calls.iter().map(|e| {
            let tool = text(e, "test");
            let summary = text(e, "summary");
            FeedEntry {
                ts_ms: e["ts_ms"].as_i64().unwrap_or_default(),
                actor: text(e, "actor"),
                text: call_text(
                    &tool,
                    &text(e, "result"),
                    summary.strip_prefix(&tool).unwrap_or(&summary).trim_start(),
                ),
                flow_id: None,
                call_id: e["id"].as_i64(),
            }
        }));
        feed.extend(
            audit
                .iter()
                .filter(|e| {
                    e.actor.starts_with("agent:")
                        || e.action.starts_with("approval.")
                        || e.action.starts_with("agent.")
                })
                // The flow line already says what a send did.
                .filter(|e| e.action != "replay.send")
                .map(|e| FeedEntry {
                    ts_ms: e.ts_ms,
                    actor: e.actor.clone(),
                    text: format!("{} {} {}", e.action, e.result, clip_text(&e.args_json, 160)),
                    flow_id: None,
                    call_id: None,
                }),
        );
        feed.sort_by_key(|a| std::cmp::Reverse(a.ts_ms));
        feed.truncate(FEED_MAX);
        self.feed = feed;
    }

    /// An agent made a call just now.
    pub fn on_call(&mut self, e: FeedEntry) {
        if self.feed.iter().all(|x| x.call_id != e.call_id) {
            let at = self.feed.partition_point(|x| x.ts_ms > e.ts_ms);
            self.feed.insert(at, e);
            self.feed.truncate(FEED_MAX);
        }
    }
}

fn clip_text(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut end = n;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Errors and notices for the status bar, newest last.
#[derive(Debug, Default)]
pub struct Log {
    pub entries: Vec<LogEntry>,
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub at_ms: i64,
    pub op: String,
    /// `None` for notices.
    pub error: Option<ApiError>,
    pub text: String,
}

impl Log {
    pub fn error(&mut self, op: &str, err: ApiError) {
        self.push(LogEntry {
            at_ms: now_ms(),
            op: op.to_string(),
            text: err.to_string(),
            error: Some(err),
        });
    }

    pub fn info(&mut self, text: impl Into<String>) {
        self.push(LogEntry {
            at_ms: now_ms(),
            op: String::new(),
            error: None,
            text: text.into(),
        });
    }

    fn push(&mut self, e: LogEntry) {
        self.entries.push(e);
        if self.entries.len() > 500 {
            self.entries.drain(..100);
        }
    }

    pub fn last(&self) -> Option<&LogEntry> {
        self.entries.last()
    }

    pub fn error_count(&self) -> usize {
        self.entries.iter().filter(|e| e.error.is_some()).count()
    }
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// `HH:MM:SS` in UTC from a millisecond timestamp (no time-zone crate).
pub fn clock(ms: i64) -> String {
    let s = ms.div_euclid(1000).rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// `1.2 KiB` style sizes.
pub fn size(n: u64) -> String {
    match n {
        0..1024 => format!("{n} B"),
        1024..1_048_576 => format!("{:.1} KiB", n as f64 / 1024.0),
        _ => format!("{:.1} MiB", n as f64 / 1_048_576.0),
    }
}

// ---- Decoded views ------------------------------------------------------

/// A message with its decoded body in place of the raw one, for the
/// "Decoded" toggle. Without a decoded body (the daemon was not asked, or
/// is older) the message is returned unchanged.
pub fn decoded_message(m: pb::FlowMessage) -> pb::FlowMessage {
    match m.decoded_body.clone() {
        Some(body) if m.decoding.is_some() => pb::FlowMessage {
            body: Some(body),
            ..m
        },
        _ => m,
    }
}

/// What decoding did, for a label next to the view: `decoded: gzip undone`.
pub fn decoding_label(d: &pb::Decoding) -> String {
    let mut s = if d.undone.is_empty() {
        "decoded: no coding to undo".to_string()
    } else {
        format!("decoded: {} undone", d.undone.join(", "))
    };
    if !d.remaining.is_empty() {
        s.push_str(&format!(" · still encoded: {}", d.remaining.join(", ")));
    }
    if d.limited {
        s.push_str(" · cut at the decode limit");
    }
    for n in &d.notes {
        s.push_str(&format!(" · {n}"));
    }
    s
}

/// The bytes the intercept editor shows: as held, or with the body decoded.
pub fn held_bytes(item: &pb::InterceptedItem, decoded: bool) -> &[u8] {
    if decoded && item.decoding.is_some() {
        &item.decoded_raw
    } else {
        &item.raw
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(id: i64) -> pb::FlowSummary {
        pb::FlowSummary {
            id,
            method: "GET".into(),
            host: "h".into(),
            ..Default::default()
        }
    }

    fn page(ids: &[i64], next: Option<i64>) -> pb::QueryFlowsReply {
        pb::QueryFlowsReply {
            hidden: None,
            flows: ids.iter().map(|&i| summary(i)).collect(),
            next_after_id: next,
        }
    }

    fn ids(h: &History) -> Vec<i64> {
        h.rows.iter().map(|r| r.id).collect()
    }

    #[test]
    fn pages_newest_first_on_demand() {
        let mut h = History::default();
        h.reset("host:h", false);
        let r1 = h.poll().unwrap();
        assert_eq!(
            (r1.after_id, r1.oldest_first, r1.newer),
            (None, false, false)
        );
        assert_eq!(r1.query, "host:h");
        assert!(h.poll().is_none(), "one page at a time");
        h.on_page(&r1, page(&[10, 9, 8], Some(8)));
        assert!(h.poll().is_none(), "no more until scrolled");
        h.want_more = true;
        let r2 = h.poll().unwrap();
        assert_eq!(r2.after_id, Some(8));
        h.on_page(&r2, page(&[7, 6], None));
        assert!(h.at_end());
        assert!(h.poll().is_none());
        assert_eq!(ids(&h), [10, 9, 8, 7, 6]);
    }

    fn known(id: i64) -> pb::FlowSourceKnown {
        pb::FlowSourceKnown {
            id,
            sent_by: format!("f{id} (https://a.test/a.js:1:2)"),
            page: "https://a.test/".into(),
            tab: 1,
        }
    }

    #[test]
    fn a_source_reaches_its_row_before_or_after_it_is_listed() {
        let mut h = History::default();
        let first = h.poll().unwrap();
        // Told while the page asked for before is on its way.
        h.on_sources(&[known(4)]);
        h.on_page(&first, page(&[5, 4, 3], None));
        let sent =
            |h: &History| -> Vec<bool> { h.rows.iter().map(|r| r.sent_by.is_some()).collect() };
        assert_eq!(sent(&h), [false, true, false]);
        h.on_sources(&[known(5), known(9)]);
        assert_eq!(sent(&h), [true, true, false]);
        assert_eq!(h.rows[0].tab, Some(1));
        // Without a filter on it nothing is fetched again.
        assert!(h.poll().is_none());
        for i in 100..100 + 2 * SOURCES as i64 {
            h.on_sources(&[known(i)]);
        }
        assert_eq!(h.sources.len(), SOURCES);
    }

    #[test]
    fn a_filter_on_the_source_fetches_flows_it_now_matches() {
        for (oldest_first, listed, want) in [
            (false, [8, 4], vec![8, 6, 4]),
            (true, [4, 8], vec![4, 6, 8]),
        ] {
            let mut h = History::default();
            h.reset("sent_by~\"sign\"", oldest_first);
            let r = h.poll().unwrap();
            h.on_page(&r, page(&listed, None));
            h.on_sources(&[known(6)]);
            let r = h.poll().expect("asks again");
            assert_eq!((r.newer, r.after_id), (true, Some(5)));
            h.on_page(&r, page(&[6, 8], None));
            assert_eq!(ids(&h), want);
            // A source of a listed flow asks for nothing.
            h.on_sources(&[known(8)]);
            assert!(h.poll().is_none());
        }
    }

    #[test]
    fn live_flows_merge_at_the_top_once() {
        let mut h = History::default();
        h.reset("", false);
        let r = h.poll().unwrap();
        // A flow is recorded while the first page is in flight.
        h.on_flow_recorded(11);
        assert!(h.poll().is_none(), "waits for the first page");
        h.on_page(&r, page(&[10, 9], None));
        let n = h.poll().unwrap();
        assert!(n.newer && n.oldest_first);
        assert_eq!(n.after_id, Some(10));
        // Two more events before the reply: one more fetch afterwards.
        h.on_flow_recorded(12);
        h.on_flow_recorded(13);
        assert!(h.poll().is_none(), "one newer fetch at a time");
        h.on_page(&n, page(&[11, 12], None));
        let n2 = h.poll().unwrap();
        assert_eq!(n2.after_id, Some(12));
        // Overlap with what is shown is ignored.
        h.on_page(&n2, page(&[12, 13], None));
        assert_eq!(ids(&h), [13, 12, 11, 10, 9]);
        // An event for a flow already seen fetches nothing.
        h.on_flow_recorded(13);
        assert!(h.poll().is_none());
    }

    #[test]
    fn full_newer_page_keeps_fetching() {
        let mut h = History::default();
        h.reset("", false);
        let r = h.poll().unwrap();
        h.on_page(&r, page(&[], None));
        h.on_flow_recorded(1);
        let n = h.poll().unwrap();
        assert_eq!(n.after_id, None);
        h.on_page(&n, page(&[1, 2], Some(2)));
        let n2 = h.poll().unwrap();
        assert_eq!(n2.after_id, Some(2));
        h.on_page(&n2, page(&[3], None));
        assert!(h.poll().is_none());
        assert_eq!(ids(&h), [3, 2, 1]);
    }

    #[test]
    fn oldest_first_appends_only_at_the_end() {
        let mut h = History::default();
        h.reset("", true);
        let r = h.poll().unwrap();
        h.on_page(&r, page(&[1, 2], Some(2)));
        h.on_flow_recorded(9);
        assert!(h.poll().is_none(), "not at the end yet: paging finds it");
        h.want_more = true;
        let r2 = h.poll().unwrap();
        assert!(!r2.newer);
        h.on_page(&r2, page(&[3, 9], None));
        // At the end now; the pending fetch runs and finds nothing new.
        h.on_flow_recorded(10);
        let n = h.poll().unwrap();
        assert_eq!(n.after_id, Some(9));
        h.on_page(&n, page(&[10], None));
        assert_eq!(ids(&h), [1, 2, 3, 9, 10]);
    }

    #[test]
    fn new_flows_find_their_place_in_a_sorted_list() {
        let keyed = |rows: &[(i64, &str)], next| pb::QueryFlowsReply {
            hidden: None,
            flows: rows
                .iter()
                .map(|&(id, key)| pb::FlowSummary {
                    sort_key: Some(key.into()),
                    ..summary(id)
                })
                .collect(),
            next_after_id: next,
        };
        let mut h = History {
            sort: "length".into(),
            ..Default::default()
        };
        h.reset("", false);
        let r = h.poll().unwrap();
        assert_eq!((r.sort.as_str(), r.newer), ("length", false));
        h.on_page(&r, keyed(&[(2, "9"), (7, "5"), (3, "5")], Some(3)));
        h.on_flow_recorded(8);
        let n = h.poll().unwrap();
        // Asked for by id after the newest seen, not the last listed.
        assert_eq!(
            (n.newer, n.after_id, n.sort.as_str()),
            (true, Some(7), "length")
        );
        // One that belongs on a later page waits for it.
        h.on_page(&n, keyed(&[(8, "5"), (9, "1"), (10, "99")], None));
        assert_eq!(ids(&h), [10, 2, 8, 7, 3]);
        h.want_more = true;
        let r = h.poll().unwrap();
        assert_eq!(r.after_id, Some(3));
        h.on_page(&r, keyed(&[(4, "2"), (9, "1")], None));
        assert_eq!(ids(&h), [10, 2, 8, 7, 3, 4, 9]);
        // The other way round, without waiting for the end.
        h.reset("", true);
        assert!(h.sorted(), "a new filter keeps the order");
        let r = h.poll().unwrap();
        h.on_page(&r, keyed(&[(9, "1"), (4, "2")], Some(4)));
        h.on_flow_recorded(11);
        let n = h.poll().unwrap();
        h.on_page(&n, keyed(&[(11, "15"), (12, "7")], None));
        assert_eq!(ids(&h), [9, 11, 4]);
    }

    #[test]
    fn stale_replies_and_errors_are_ignored_after_reset() {
        let mut h = History::default();
        h.reset("", false);
        let old = h.poll().unwrap();
        h.reset("status:500", false);
        h.on_page(&old, page(&[1], None));
        assert!(h.is_empty());
        let r = h.poll().unwrap();
        h.on_error(
            r.generation,
            ApiError {
                code: "invalid_argument".into(),
                message: "invalid query at position 7: x".into(),
            },
            false,
        );
        assert_eq!(h.filter_error.as_ref().unwrap().query_position(), Some(7));
        assert!(h.poll().is_none(), "no requests while the filter is wrong");
        assert!(!h.is_loading());
        h.reset("status:500", false);
        assert!(h.filter_error.is_none());
        assert!(h.poll().is_some());
    }

    fn held(id: u64) -> pb::InterceptHeld {
        pb::InterceptHeld {
            id,
            direction: "request".into(),
            method: "GET".into(),
            ..Default::default()
        }
    }

    #[test]
    fn the_intercept_queue_is_that_of_who_uses_the_app() {
        let of = |id, person: &str| pb::InterceptHeld {
            person: Some(person.to_string()).filter(|p| !p.is_empty()),
            ..held(id)
        };
        let ids = |q: &InterceptQueue| q.items.iter().map(|i| i.id).collect::<Vec<_>>();
        let mut q = InterceptQueue::default();
        // Before the daemon said who this is, everything is kept.
        q.on_held(&of(1, "tom"));
        q.on_held(&of(2, "bob"));
        q.on_held(&of(3, ""));
        assert_eq!(ids(&q), [1, 2, 3]);
        q.on_settings(pb::InterceptSettings {
            person: Some("tom".into()),
            ..Default::default()
        });
        assert_eq!(ids(&q), [1]);
        q.on_held(&of(4, "bob"));
        q.on_held(&of(5, ""));
        q.on_held(&of(6, "tom"));
        assert_eq!(ids(&q), [1, 6]);
        // Another project, where the shared one is ours.
        q.clear();
        q.on_settings(pb::InterceptSettings::default());
        q.on_held(&of(1, "tom"));
        q.on_held(&of(2, ""));
        assert_eq!(ids(&q), [2]);
    }

    #[test]
    fn intercept_events_and_listing_merge_in_any_order() {
        let mut q = InterceptQueue::default();
        q.on_held(&held(2));
        q.on_held(&held(1));
        // Released before the listing (taken earlier) arrives.
        q.on_released(2);
        q.on_list(vec![
            pb::InterceptedItem {
                id: 1,
                held_ms: 5,
                scheme: "https".into(),
                ..Default::default()
            },
            pb::InterceptedItem {
                id: 2,
                held_ms: 4,
                ..Default::default()
            },
        ]);
        assert_eq!(q.items.iter().map(|i| i.id).collect::<Vec<_>>(), [1]);
        assert_eq!(q.items[0].scheme, "https", "listing has more detail");
        // A late Held event for 1 does not lose the listing's detail.
        q.on_held(&held(1));
        assert_eq!(q.items[0].scheme, "https");
        q.on_held(&held(3));
        q.on_held(&held(5));
        let none = BTreeSet::new();
        assert_eq!(q.neighbour(3, &none), Some(5));
        assert_eq!(q.neighbour(5, &none), Some(3));
        // Released together: the one that stays is shown, or none.
        assert_eq!(q.neighbour(1, &BTreeSet::from([1, 3])), Some(5));
        assert_eq!(q.neighbour(3, &BTreeSet::from([5])), Some(1));
        assert_eq!(q.neighbour(3, &BTreeSet::from([1, 5])), None);
        q.on_released(5);
        q.on_held(&held(5));
        assert!(!q.contains(5), "a released id never comes back");
    }

    #[test]
    fn approvals_and_feed() {
        let ap = |id: u64, state: &str| pb::Approval {
            id,
            state: state.into(),
            actor: "agent:a".into(),
            ..Default::default()
        };
        let mut a = Agents::default();
        a.on_list(vec![ap(1, "pending"), ap(3, "pending"), ap(2, "rejected")]);
        assert_eq!(
            a.approvals.iter().map(|x| x.id).collect::<Vec<_>>(),
            [3, 2, 1]
        );
        assert_eq!(a.pending().iter().map(|x| x.id).collect::<Vec<_>>(), [1, 3]);
        assert_eq!(a.pending_count(), 2);
        assert_eq!(a.next_pending(1), Some(3));
        assert_eq!(a.next_pending(3), Some(1));
        // Bytes fetched earlier survive a listing copy without them.
        let mut with_bytes = ap(1, "pending");
        with_bytes.request = b"GET /".to_vec();
        a.on_approval(with_bytes);
        a.on_approval(ap(1, "approved"));
        assert_eq!(a.approvals[2].state, "approved");
        assert_eq!(a.approvals[2].request, b"GET /");
        assert_eq!(a.pending_count(), 1);
        assert_eq!(a.decided().count(), 2);
        a.on_approval(ap(9, "pending"));
        assert_eq!(a.approvals[0].id, 9);
        // One that a colleague decides on is listed and does not call.
        let mut theirs = ap(10, "pending");
        theirs.not_yours = Some("a lead does".into());
        a.on_approval(theirs);
        assert_eq!((a.pending().len(), a.pending_count()), (3, 2));

        let flow = pb::FlowSummary {
            id: 5,
            origin: "agent:a".into(),
            scheme: "http".into(),
            host: "h".into(),
            port: 80,
            method: "GET".into(),
            path: "/x".into(),
            status: Some(200),
            started_ms: 20,
            ..Default::default()
        };
        let entry = |ts: i64, actor: &str, action: &str| pb::AuditEntry {
            ts_ms: ts,
            actor: actor.into(),
            action: action.into(),
            result: "ok".into(),
            args_json: "{}".into(),
            ..Default::default()
        };
        a.set_feed(
            &[flow],
            &[
                entry(10, "agent:a", "approval.request"),
                entry(15, "user:me", "approval.approve"),
                entry(16, "agent:a", "replay.send"),
                entry(17, "user:me", "scope.working.set"),
                entry(30, "user:me", "agent.stop"),
            ],
            &[],
        );
        let texts: Vec<&str> = a.feed.iter().map(|f| f.text.as_str()).collect();
        assert_eq!(texts.len(), 4, "{texts:?}");
        assert!(texts[0].starts_with("agent.stop"));
        assert_eq!(texts[1], "flow #5 GET http://h:80/x → 200");
        assert!(texts[2].starts_with("approval.approve"));
        assert_eq!(a.feed[1].flow_id, Some(5));
    }

    #[test]
    fn calls_come_in_live_and_once() {
        let mut a = Agents::default();
        let call = |id: i64, ts: i64| FeedEntry {
            ts_ms: ts,
            actor: "agent:a".into(),
            text: call_text("flows_query", "ok", r#"{"limit":5}"#),
            flow_id: None,
            call_id: Some(id),
        };
        a.on_call(call(1, 10));
        a.on_call(call(2, 20));
        a.on_call(call(2, 20));
        assert_eq!(a.feed.len(), 2);
        // An answer that was read before the second call keeps it.
        let listed = serde_json::json!({
            "id": 1, "ts_ms": 10, "actor": "agent:a", "test": "flows_query",
            "result": "ok", "summary": r#"flows_query {"limit":5}"#,
        });
        a.set_feed(&[], &[], &[listed]);
        assert_eq!(a.feed, [call(2, 20), call(1, 10)]);
        assert_eq!(a.feed[0].text, r#"flows_query → ok {"limit":5}"#);
    }

    #[test]
    fn formatting() {
        assert_eq!(clock(3_723_000), "01:02:03");
        assert_eq!(size(10), "10 B");
        assert_eq!(size(2048), "2.0 KiB");
        let mut log = Log::default();
        log.error("SendReplay", ApiError::local("x"));
        log.info("ok");
        assert_eq!(log.error_count(), 1);
        assert_eq!(log.last().unwrap().text, "ok");
    }
}
