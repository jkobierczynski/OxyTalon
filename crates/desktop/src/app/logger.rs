//! The Logger view: one timeline of everything the daemon did. Requests
//! (with the component, job, identity and test that sent each), findings,
//! OAST callbacks, jobs and audited actions (agents' MCP calls included),
//! newest first, filtered, followed live; and the trace of the selected
//! entry from request to response, analysis and finding.
//!
//! The daemon builds the timeline from what the project holds; this view
//! asks for pages and draws them. Summaries, endpoints and test labels
//! come from target traffic: they are shown as plain text.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use egui::{Color32, FontId, RichText};
use serde_json::{Value, json};

use super::collaborator::clock;
use super::{AMBER, App, BLUE, GREEN, RED, View};
use crate::client::{ApiError, Reply};

/// The timeline's kinds (the daemon's `LOG_KINDS`).
const LOG_KINDS: [&str; 7] = [
    "request", "finding", "callback", "job", "action", "call", "server",
];
/// Components that send requests (the daemon's `FLOW_COMPONENTS`).
const FLOW_COMPONENTS: [&str; 17] = [
    "proxy",
    "replay",
    "fuzz",
    "race",
    "active",
    "template",
    "crawl",
    "discover",
    "sequencer",
    "access",
    "compare",
    "websocket",
    "macro",
    "import",
    "workflow",
    "miner",
    "verify",
];

/// Entries per page asked for.
const PAGE: usize = 200;
/// Entries kept in the view (older ones are dropped while following).
const MAX_ROWS: usize = 5000;
/// While following: ask for newer entries this often (and after events).
const POLL: Duration = Duration::from_millis(1500);
/// After an event: wait this long for more before asking.
const SETTLE: Duration = Duration::from_millis(400);
/// A filter change reloads after this pause in typing.
const DEBOUNCE: Duration = Duration::from_millis(400);
const ROW_H_PT: f32 = 20.0;

/// The row height at the zoom of the pane being drawn.
fn row_h() -> f32 {
    crate::panes::z(ROW_H_PT)
}

/// `--since` choices: label and age in ms (0: any time).
const SINCE: [(&str, i64); 5] = [
    ("any time", 0),
    ("last 15 min", 15 * 60_000),
    ("last hour", 3_600_000),
    ("last 24 h", 86_400_000),
    ("last 7 days", 7 * 86_400_000),
];

/// What a timeline request was for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ask {
    /// The first page for the filters (replaces the list).
    Reload,
    /// The page before the oldest entry shown.
    Older,
    /// Entries newer than the newest shown (following).
    Newer,
}

/// Something to do once a panel is drawn (it needs the whole app).
pub(super) type Then = Box<dyn FnOnce(&mut App)>;

/// The selected entry: its kind and id.
type Pick = (String, i64);

pub struct LoggerUi {
    /// The request table is shown instead of the timeline.
    table_on: bool,
    pub(super) table: super::log_table::TableUi,
    loaded: bool,
    seq: u64,
    asked: HashMap<u64, Ask>,
    entries: Vec<Value>,
    next: Option<String>,
    latest: Option<String>,
    // Filters.
    kinds: [bool; 7],
    origin: String,
    component: String,
    identity: String,
    test: String,
    job: String,
    endpoint: String,
    result: String,
    since: usize,
    changed_at: Option<Instant>,
    /// Ask for newer entries as they come.
    pub live: bool,
    last_poll: Option<Instant>,
    /// Something happened (an event) since the last poll.
    stale_at: Option<Instant>,
    selected: Option<Pick>,
    trace_seq: u64,
    trace: Option<Value>,
    trace_loading: bool,
    /// Bring the selected row into view once.
    scroll_to_selected: bool,
    error: Option<String>,
}

impl Default for LoggerUi {
    fn default() -> Self {
        LoggerUi {
            table_on: false,
            table: Default::default(),
            loaded: false,
            seq: 0,
            asked: HashMap::new(),
            entries: Vec::new(),
            next: None,
            latest: None,
            kinds: [true; 7],
            origin: String::new(),
            component: String::new(),
            identity: String::new(),
            test: String::new(),
            job: String::new(),
            endpoint: String::new(),
            result: String::new(),
            since: 0,
            changed_at: None,
            live: true,
            last_poll: None,
            stale_at: None,
            selected: None,
            trace_seq: 0,
            trace: None,
            trace_loading: false,
            scroll_to_selected: false,
            error: None,
        }
    }
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn opt(text: &str) -> Value {
    match text.trim() {
        "" => Value::Null,
        t => t.into(),
    }
}

impl LoggerUi {
    /// The TimelineFilter (as JSON) for the filters shown.
    fn filter(&self, cursor: Option<String>, newer: bool, limit: usize) -> Value {
        let kinds: Vec<&str> = if self.kinds.iter().all(|k| *k) {
            Vec::new()
        } else {
            LOG_KINDS
                .iter()
                .zip(self.kinds)
                .filter(|(_, on)| *on)
                .map(|(k, _)| *k)
                .collect()
        };
        let since = match SINCE[self.since].1 {
            0 => Value::Null,
            age => (now_ms() - age).into(),
        };
        json!({
            "kinds": kinds,
            "origin": opt(&self.origin),
            "component": opt(&self.component),
            "identity": opt(&self.identity),
            "test": opt(&self.test),
            "job_id": self.job.trim().parse::<i64>().ok(),
            "endpoint": opt(&self.endpoint),
            "result": opt(&self.result),
            "since_ms": since,
            "cursor": cursor,
            "newer": newer,
            "limit": limit,
        })
    }

    fn no_kind(&self) -> bool {
        self.kinds.iter().all(|k| !k)
    }

    fn filtered(&self) -> bool {
        !self.kinds.iter().all(|k| *k)
            || self.since != 0
            || [
                &self.origin,
                &self.component,
                &self.identity,
                &self.test,
                &self.job,
                &self.endpoint,
                &self.result,
            ]
            .iter()
            .any(|t| !t.trim().is_empty())
    }

    fn clear_filters(&mut self) {
        *self = LoggerUi {
            table: std::mem::take(&mut self.table),
            loaded: self.loaded,
            seq: self.seq,
            live: self.live,
            selected: self.selected.take(),
            trace: self.trace.take(),
            trace_seq: self.trace_seq,
            changed_at: Some(Instant::now()),
            ..LoggerUi::default()
        };
    }

    /// Put newer entries (oldest first, as following returns them) on top.
    fn prepend(&mut self, newer: Vec<Value>) {
        if newer.is_empty() {
            return;
        }
        let mut list: Vec<Value> = newer.into_iter().rev().collect();
        list.append(&mut self.entries);
        if list.len() > MAX_ROWS {
            list.truncate(MAX_ROWS);
            self.next = list.last().map(|e| s(e, "cursor").to_string());
        }
        self.entries = list;
    }
}

/// Colour of a kind's label.
fn kind_color(kind: &str, text: Color32) -> Color32 {
    match kind {
        "finding" => RED,
        "callback" => BLUE,
        "job" => AMBER,
        "action" | "server" => Color32::GRAY,
        "call" => BLUE,
        _ => text,
    }
}

/// What the switch of a kind says.
fn kind_label(kind: &str) -> String {
    match kind {
        "call" => "agent calls".into(),
        "server" => "server log".into(),
        k => format!("{k}s"),
    }
}

/// Colour of a result.
fn result_color(result: &str, text: Color32) -> Color32 {
    match result {
        "2xx" | "ok" | "done" | "approved" | "on time" => GREEN,
        "3xx" | "low" | "running" | "queued" => BLUE,
        "4xx" | "refused" | "medium" | "pending" | "paused" | "late" | "cancelled" | "warning"
        | "pending_approval" | "out_of_scope" | "permission_denied" => AMBER,
        "5xx" | "error" | "high" | "critical" | "failed" | "rejected" | "interrupted"
        | "internal" => RED,
        _ => text,
    }
}

fn stage_color(stage: &str, text: Color32) -> Color32 {
    match stage {
        "request" => BLUE,
        "pipeline" | "session" => AMBER,
        "finding" => RED,
        "evidence" => GREEN,
        "action" => Color32::GRAY,
        _ => text,
    }
}

/// Who an entry came from: `fuzz (user:local)`.
fn who(e: &Value) -> String {
    match (s(e, "component"), s(e, "actor")) {
        ("", a) => a.to_string(),
        (c, "") | (c, "proxy") => c.to_string(),
        (c, a) => format!("{c} ({a})"),
    }
}

/// What to trace for an entry: (flow id, finding id), one of them 0.
fn trace_target(e: &Value) -> Option<(i64, i64)> {
    let id = e["id"].as_i64().unwrap_or(0);
    match s(e, "kind") {
        "request" => Some((id, 0)),
        "finding" => Some((0, id)),
        _ => match (e["flow_id"].as_i64(), e["finding_id"].as_i64()) {
            (Some(f), _) => Some((f, 0)),
            (None, Some(f)) => Some((0, f)),
            _ => None,
        },
    }
}

/// A filter's text field; true when it changed.
fn field(ui: &mut egui::Ui, value: &mut String, hint: &str, w: f32, tip: &str) -> bool {
    ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .desired_width(w),
    )
    .on_hover_text(tip)
    .changed()
}

/// Column widths: time, kind, result, from, identity, test; the summary
/// takes the rest.
const COLS: [f32; 6] = [110.0, 70.0, 80.0, 190.0, 100.0, 150.0];

impl App {
    pub(super) fn logger_reset(&mut self) {
        let old = std::mem::take(&mut self.logger);
        self.logger = LoggerUi {
            live: old.live,
            table_on: old.table_on,
            ..LoggerUi::default()
        };
    }

    /// Something happened: while following, ask for what is new soon.
    pub(super) fn logger_event(&mut self) {
        if self.logger.stale_at.is_none() {
            self.logger.stale_at = Some(Instant::now());
        }
    }

    /// Open the Logger on the trace of flow `id` (from History).
    pub(super) fn logger_trace_flow(&mut self, id: i64) {
        self.view = View::Logger;
        self.logger.table_on = false;
        self.logger_select(("request".into(), id), Some((id, 0)), true);
    }

    /// Open the Logger on the trace of finding `id` (from Findings).
    pub(super) fn logger_trace_finding(&mut self, id: i64) {
        self.view = View::Logger;
        self.logger.table_on = false;
        self.logger_select(("finding".into(), id), Some((0, id)), true);
    }

    pub(super) fn logger_select(&mut self, pick: Pick, target: Option<(i64, i64)>, scroll: bool) {
        let l = &mut self.logger;
        l.selected = Some(pick);
        l.scroll_to_selected = scroll;
        l.trace = None;
        l.trace_seq += 1;
        l.trace_loading = target.is_some();
        if let Some((flow, finding)) = target {
            self.backend.logger_trace(l.trace_seq, flow, finding);
        }
    }

    fn logger_reload(&mut self) {
        let l = &mut self.logger;
        l.changed_at = None;
        l.asked.clear();
        l.error = None;
        if l.no_kind() {
            l.entries.clear();
            l.next = None;
            l.latest = None;
            return;
        }
        l.seq += 1;
        l.asked.insert(l.seq, Ask::Reload);
        l.last_poll = Some(Instant::now());
        l.stale_at = None;
        self.backend
            .logger_timeline(l.seq, l.filter(None, false, PAGE));
    }

    fn logger_older(&mut self) {
        let l = &mut self.logger;
        let Some(cursor) = l.next.clone() else { return };
        if l.asked.values().any(|a| *a == Ask::Older) {
            return;
        }
        l.seq += 1;
        l.asked.insert(l.seq, Ask::Older);
        self.backend
            .logger_timeline(l.seq, l.filter(Some(cursor), false, PAGE));
    }

    fn logger_newer(&mut self) {
        let l = &mut self.logger;
        l.last_poll = Some(Instant::now());
        l.stale_at = None;
        if l.asked.values().any(|a| *a != Ask::Older) {
            return;
        }
        let Some(cursor) = l.latest.clone() else {
            // Nothing shown yet: ask for the first page again.
            self.logger_reload();
            return;
        };
        l.seq += 1;
        l.asked.insert(l.seq, Ask::Newer);
        self.backend
            .logger_timeline(l.seq, l.filter(Some(cursor), true, MAX_ROWS.min(1000)));
    }

    pub(super) fn logger_tick(&mut self, ctx: &egui::Context) {
        if self.view != View::Logger || !self.backend.is_connected() {
            return;
        }
        if self.logger.table_on {
            self.log_table_tick(ctx);
            return;
        }
        if !self.logger.loaded {
            self.logger.loaded = true;
            self.logger_reload();
            return;
        }
        if let Some(t) = self.logger.changed_at {
            if t.elapsed() >= DEBOUNCE {
                self.logger_reload();
            } else {
                ctx.request_repaint_after(DEBOUNCE - t.elapsed());
            }
            return;
        }
        if !self.logger.live {
            return;
        }
        let since_poll = self.logger.last_poll.map_or(POLL, |t| t.elapsed());
        let settled = self.logger.stale_at.is_some_and(|t| t.elapsed() >= SETTLE);
        if since_poll >= POLL || settled {
            self.logger_newer();
        }
        ctx.request_repaint_after(POLL.min(SETTLE));
    }

    pub(super) fn logger_reply(&mut self, r: Reply) {
        let l = &mut self.logger;
        match r {
            Reply::LogPage(seq, page) => {
                let Some(ask) = l.asked.remove(&seq) else {
                    return;
                };
                l.error = None;
                let entries = page["entries"].as_array().cloned().unwrap_or_default();
                let next = page["next"].as_str().map(str::to_string);
                match ask {
                    Ask::Reload => {
                        l.entries = entries;
                        l.next = next;
                        l.latest = page["latest"].as_str().map(str::to_string);
                    }
                    Ask::Older => {
                        l.entries.extend(entries);
                        l.next = next;
                        if l.entries.len() > MAX_ROWS {
                            l.entries.truncate(MAX_ROWS);
                            l.next = l.entries.last().map(|e| s(e, "cursor").to_string());
                        }
                    }
                    Ask::Newer => {
                        if let Some(latest) = page["latest"].as_str() {
                            l.latest = Some(latest.to_string());
                        }
                        l.prepend(entries);
                    }
                }
            }
            Reply::LogTrace(seq, t) if seq == l.trace_seq => {
                l.trace_loading = false;
                l.trace = Some(*t);
            }
            _ => {}
        }
    }

    pub(super) fn logger_error(&mut self, op: &str, err: &ApiError) -> bool {
        let l = &mut self.logger;
        match op {
            "LoggerTimeline" => l.asked.clear(),
            "LoggerTrace" => l.trace_loading = false,
            _ => return false,
        }
        l.error = Some(format!("[{}] {}", err.code, err.message));
        true
    }

    pub(super) fn logger_view(&mut self, ui: &mut egui::Ui) {
        crate::panes::Pane::top("logger-filters").show(ui, |ui| {
            ui.add_space(crate::panes::z(2.0));
            ui.horizontal(|ui| {
                let l = &mut self.logger;
                ui.selectable_value(&mut l.table_on, false, "Timeline")
                    .on_hover_text("Requests, findings, callbacks, jobs and actions, as they came");
                ui.selectable_value(&mut l.table_on, true, "Table")
                    .on_hover_text(
                        "Every request in the columns you choose, with a flow query as filter \
                         and saved views",
                    );
                ui.separator();
                ui.checkbox(&mut l.live, "Follow").on_hover_text(
                    "Show new entries as they come (checked every 1.5 s and after events)",
                );
            });
            if self.logger.table_on {
                self.log_table_filters(ui);
            } else {
                self.logger_filters(ui);
            }
        });
        crate::panes::Pane::right("logger-trace")
            .resizable(true)
            .default_size(560.0)
            .min_size(260.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("logger-trace-scroll")
                    .auto_shrink(false)
                    .show(ui, |ui| self.logger_trace_panel(ui));
            });
        if self.logger.table_on {
            self.log_table_rows(ui);
        } else {
            self.logger_rows(ui);
        }
    }

    fn logger_filters(&mut self, ui: &mut egui::Ui) {
        let l = &mut self.logger;
        let mut changed = false;
        ui.add_space(crate::panes::z(2.0));
        ui.horizontal_wrapped(|ui| {
            ui.strong("Show");
            let text = ui.visuals().text_color();
            for (k, kind) in LOG_KINDS.iter().enumerate() {
                let label = RichText::new(kind_label(kind)).color(if l.kinds[k] {
                    kind_color(kind, text)
                } else {
                    Color32::GRAY
                });
                if ui
                    .toggle_value(&mut l.kinds[k], label)
                    .on_hover_text(match *kind {
                        "request" => "Requests, with the component, job, identity and test that sent each",
                        "finding" => "Findings, when first raised",
                        "callback" => "Out-of-band (OAST) callbacks",
                        "job" => "Fuzz, race, scan, crawl and Sequencer jobs",
                        "call" => "Every call an AI agent makes over MCP, what it only reads and what is refused included",
                        "server" => "What the server does: starts and stops, who connects and leaves, warnings and errors",
                        _ => "Audited actions: every change by a person, an agent (MCP) or the system",
                    })
                    .changed()
                {
                    changed = true;
                }
            }
            ui.separator();
            egui::ComboBox::from_id_salt("logger-since")
                .selected_text(SINCE[l.since].0)
                .show_ui(ui, |ui| {
                    for (k, (label, _)) in SINCE.iter().enumerate() {
                        if ui.selectable_value(&mut l.since, k, *label).changed() {
                            changed = true;
                        }
                    }
                });
            if ui
                .add_enabled(l.filtered(), egui::Button::new("Clear filters"))
                .clicked()
            {
                l.clear_filters();
            }
            if ui.button("Reload").clicked() {
                l.changed_at = Some(Instant::now() - DEBOUNCE);
            }
        });
        ui.horizontal_wrapped(|ui| {
            changed |= field(
                ui,
                &mut l.origin,
                "origin",
                110.0,
                "proxy, system, user, agent, or user:NAME / agent:NAME",
            );
            changed |= field(
                ui,
                &mut l.component,
                "component",
                100.0,
                "What sent a request (proxy, replay, fuzz, active, ...), a finding's source, a job's kind or an action's area",
            );
            ui.menu_button("▾", |ui| {
                for c in FLOW_COMPONENTS {
                    if ui.button(c).clicked() {
                        l.component = c.to_string();
                        changed = true;
                        ui.close();
                    }
                }
            })
            .response
            .on_hover_text("Components that send requests");
            changed |= field(
                ui,
                &mut l.identity,
                "identity",
                100.0,
                "The session profile or user a request or job ran as (requests and jobs only)",
            );
            changed |= field(
                ui,
                &mut l.test,
                "test",
                120.0,
                "Text in a request's test case (#7 1', a replay session, a macro step) or a finding's check id",
            );
            changed |= field(ui, &mut l.job, "job id", 60.0, "A job: its requests, findings and the job itself");
            changed |= field(
                ui,
                &mut l.endpoint,
                "endpoint",
                170.0,
                "Text in the host, path or URL",
            );
            changed |= field(
                ui,
                &mut l.result,
                "result",
                90.0,
                "2xx..5xx, a status code, ok, error, refused, a severity (high, ...), a job state, late",
            );
        });
        if changed {
            l.changed_at = Some(Instant::now());
        }
        if let Some(e) = &l.error {
            ui.label(RichText::new(e).color(RED));
        }
        ui.add_space(crate::panes::z(2.0));
    }

    fn logger_rows(&mut self, ui: &mut egui::Ui) {
        let l = &self.logger;
        ui.horizontal(|ui| {
            ui.strong("Timeline");
            ui.label(
                RichText::new(format!(
                    "{} entr{}, newest first{}",
                    l.entries.len(),
                    if l.entries.len() == 1 { "y" } else { "ies" },
                    if l.next.is_some() {
                        " (more below)"
                    } else {
                        ""
                    }
                ))
                .weak(),
            );
            if l.changed_at.is_some() || l.asked.values().any(|a| *a == Ask::Reload) {
                ui.spinner();
            }
        });
        if l.no_kind() {
            ui.label(RichText::new("Pick at least one kind to show.").weak());
            return;
        }
        if l.entries.is_empty() {
            ui.label(
                RichText::new(if l.filtered() {
                    "Nothing on the timeline matches these filters."
                } else {
                    "Nothing yet. Browse through the proxy, send a request from Replay or start a job."
                })
                .weak(),
            );
            return;
        }
        // Header.
        let font = crate::fonts::body(13.0);
        let mono = crate::fonts::code(12.5);
        let text = ui.visuals().text_color();
        let weak = ui.visuals().weak_text_color();
        {
            let (rect, _) = ui.allocate_exact_size(
                egui::vec2(ui.available_width(), row_h()),
                egui::Sense::hover(),
            );
            let mut x = rect.left() + 4.0;
            for (k, h) in [
                "Time (UTC)",
                "Kind",
                "Result",
                "From",
                "Identity",
                "Test",
                "Summary",
            ]
            .iter()
            .enumerate()
            {
                ui.painter().text(
                    egui::pos2(x, rect.center().y),
                    egui::Align2::LEFT_CENTER,
                    *h,
                    font.clone(),
                    text,
                );
                x += crate::panes::z(COLS.get(k).copied().unwrap_or(0.0));
            }
        }
        let selected = self.logger.selected.clone();
        let scroll_to = std::mem::take(&mut self.logger.scroll_to_selected);
        let keys = crate::nav::ListNav::begin(
            ui,
            0..self.logger.entries.len(),
            selected.as_ref().and_then(|(k, i)| {
                self.logger
                    .entries
                    .iter()
                    .position(|e| s(e, "kind") == k && e["id"].as_i64() == Some(*i))
            }),
        );
        let mut pick = keys.pick.map(|i| {
            let e = &self.logger.entries[i];
            let id = e["id"].as_i64().unwrap_or(0);
            ((s(e, "kind").to_string(), id), trace_target(e))
        });
        let mut older = false;
        let entries = &self.logger.entries;
        let has_more = self.logger.next.is_some();
        let failed = self.logger.error.is_some();
        let rows = entries.len() + usize::from(has_more);
        let sel_bg = ui.visuals().selection.bg_fill;
        let hover_bg = ui.visuals().widgets.hovered.weak_bg_fill;
        let rows_keep = crate::panes::rows(ui, "logger", row_h());
        let mut area = rows_keep.area(
            egui::ScrollArea::vertical()
                .id_salt("logger-rows")
                .auto_shrink(false),
        );
        if let Some(y) = keys.index.and_then(|i| {
            let total = row_h() + ui.spacing().item_spacing.y;
            crate::nav::reveal(rows_keep.offset, ui.available_height(), i, total)
        }) {
            area = area.vertical_scroll_offset(y);
        } else if scroll_to
            && let Some((kind, id)) = &selected
            && let Some(pos) = entries
                .iter()
                .position(|e| s(e, "kind") == kind && e["id"].as_i64() == Some(*id))
        {
            let spacing = ui.spacing().item_spacing.y;
            area = area.vertical_scroll_offset((pos as f32 * (row_h() + spacing) - 60.0).max(0.0));
        }
        let rows_out = area.show_rows(ui, row_h(), rows, |ui, range| {
            for k in range {
                let Some(e) = entries.get(k) else {
                    // The last row, scrolled into view: load the page before.
                    ui.label(RichText::new("Loading older entries…").weak());
                    older = !failed;
                    continue;
                };
                let (rect, resp) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), row_h()),
                    egui::Sense::click(),
                );
                let kind = s(e, "kind");
                let id = e["id"].as_i64().unwrap_or(0);
                let is_sel = selected
                    .as_ref()
                    .is_some_and(|(k, i)| k == kind && *i == id);
                if is_sel {
                    ui.painter().rect_filled(rect, 2.0, sel_bg);
                } else if resp.hovered() {
                    ui.painter().rect_filled(rect, 2.0, hover_bg);
                }
                let result = s(e, "result");
                let cells: [(String, Color32, &FontId); 7] = [
                    (clock(e["ts_ms"].as_i64().unwrap_or(0)), weak, &mono),
                    (kind.to_string(), kind_color(kind, text), &font),
                    (result.to_string(), result_color(result, text), &font),
                    (who(e), text, &font),
                    (s(e, "identity").to_string(), text, &font),
                    (s(e, "test").to_string(), text, &mono),
                    (s(e, "summary").to_string(), text, &mono),
                ];
                let mut x = rect.left() + 4.0;
                for (c, (t, color, f)) in cells.iter().enumerate() {
                    let w = COLS
                        .get(c)
                        .map(|w| crate::panes::z(*w))
                        .unwrap_or(rect.right() - x);
                    let clip = egui::Rect::from_min_max(
                        egui::pos2(x, rect.top()),
                        egui::pos2((x + w - 8.0).min(rect.right()), rect.bottom()),
                    );
                    ui.painter().with_clip_rect(clip).text(
                        egui::pos2(x, rect.center().y),
                        egui::Align2::LEFT_CENTER,
                        t,
                        (*f).clone(),
                        *color,
                    );
                    x += w;
                }
                if resp.clicked() {
                    pick = Some(((kind.to_string(), id), trace_target(e)));
                }
                resp.on_hover_text(s(e, "summary"));
            }
        });
        rows_keep.shown(ui, rows_out.state.clamped_offset().y);
        if let Some((p, target)) = pick {
            self.logger_select(p, target, false);
        }
        if older {
            self.logger_older();
        }
    }

    fn logger_trace_panel(&mut self, ui: &mut egui::Ui) {
        let l = &self.logger;
        let Some((kind, id)) = l.selected.clone() else {
            ui.add_space(crate::panes::z(8.0));
            ui.label(
                RichText::new(
                    "Select an entry to trace it: who sent the request, what the pipeline \
                     changed, the response, the analysis and the findings.",
                )
                .weak(),
            );
            return;
        };
        if l.trace_loading {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!("Tracing {kind} #{id}…"));
            });
            return;
        }
        let entry = l
            .entries
            .iter()
            .find(|e| s(e, "kind") == kind && e["id"].as_i64() == Some(id))
            .cloned();
        let Some(t) = l.trace.clone() else {
            // Nothing to trace (a job or action not tied to a flow).
            if let Some(e) = entry {
                self.logger_entry(ui, &e);
            }
            return;
        };
        if t.get("finding").is_some() {
            self.logger_finding_trace(ui, &t);
        } else {
            if let Some(e) = entry.filter(|e| s(e, "kind") != "request") {
                self.logger_entry(ui, &e);
                ui.separator();
                ui.label(RichText::new("The flow it belongs to:").weak());
            }
            self.logger_flow_trace(ui, &t);
        }
    }

    /// An entry's fields, for kinds without a trace of their own.
    fn logger_entry(&mut self, ui: &mut egui::Ui, e: &Value) {
        let text = ui.visuals().text_color();
        let kind = s(e, "kind");
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("{} #{}", kind, e["id"]))
                    .strong()
                    .color(kind_color(kind, text)),
            );
            let r = s(e, "result");
            ui.label(RichText::new(r).color(result_color(r, text)));
        });
        ui.label(RichText::new(s(e, "summary")).monospace());
        let mut filter = None;
        egui::Grid::new("logger-entry")
            .num_columns(2)
            .spacing([12.0, 3.0])
            .show(ui, |ui| {
                ui.label(RichText::new("time").weak());
                ui.label(clock(e["ts_ms"].as_i64().unwrap_or(0)));
                ui.end_row();
                for k in ["actor", "component", "identity", "test", "endpoint"] {
                    if !s(e, k).is_empty() {
                        ui.label(RichText::new(k).weak());
                        ui.label(s(e, k));
                        ui.end_row();
                    }
                }
                if let Some(j) = e["job_id"].as_i64() {
                    ui.label(RichText::new("job").weak());
                    if ui
                        .link(format!("#{j}"))
                        .on_hover_text("Show only this job on the timeline")
                        .clicked()
                    {
                        filter = Some(j);
                    }
                    ui.end_row();
                }
            });
        if let Some(j) = filter {
            self.logger.job = j.to_string();
            self.logger.changed_at = Some(Instant::now());
        }
    }

    fn logger_flow_trace(&mut self, ui: &mut egui::Ui, t: &Value) {
        let r = &t["request"];
        let flow = r["id"].as_i64().unwrap_or(0);
        let text = ui.visuals().text_color();
        ui.label(
            RichText::new(format!("flow #{flow}  {}", s(r, "summary")))
                .strong()
                .monospace(),
        );
        let mut act: Option<Then> = None;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("sent by").weak());
            let c = s(r, "component");
            ui.label(RichText::new(if c.is_empty() { "?" } else { c }).strong());
            if !matches!(s(r, "actor"), "" | "proxy") {
                ui.label(RichText::new(format!("for {}", s(r, "actor"))).weak());
            }
            if let Some(j) = r["job_id"].as_i64()
                && ui
                    .link(format!("job {j}"))
                    .on_hover_text("Show only this job on the timeline")
                    .clicked()
            {
                act = Some(Box::new(move |a| {
                    a.logger.job = j.to_string();
                    a.logger.changed_at = Some(Instant::now());
                }));
            }
            let ident = s(r, "identity").to_string();
            if !ident.is_empty()
                && ui
                    .link(format!("as {ident}"))
                    .on_hover_text("Show only what ran as this identity")
                    .clicked()
            {
                act = Some(Box::new(move |a| {
                    a.logger.identity = ident;
                    a.logger.changed_at = Some(Instant::now());
                }));
            }
            if !s(r, "test").is_empty() {
                ui.label(RichText::new(format!("test {}", s(r, "test"))).monospace());
            }
        });
        ui.horizontal_wrapped(|ui| {
            if ui.button("Open in History").clicked() {
                act = Some(Box::new(move |a| {
                    a.open_in_history(flow);
                }));
            }
            if ui.button("Send to Replay").clicked() {
                act = Some(Box::new(move |a| a.backend.create_replay(flow)));
            }
            if ui.button("Save to Organizer…").clicked() {
                act = Some(Box::new(move |a| {
                    a.organizer_save_form(super::organizer::SaveTarget::Flow(flow));
                }));
            }
        });
        ui.add_space(crate::panes::z(4.0));
        egui::Grid::new(("logger-steps", flow))
            .num_columns(3)
            .striped(true)
            .spacing([10.0, 4.0])
            .show(ui, |ui| {
                for st in t["steps"].as_array().into_iter().flatten() {
                    ui.label(
                        RichText::new(clock(st["ts_ms"].as_i64().unwrap_or(0)))
                            .monospace()
                            .weak(),
                    );
                    let stage = s(st, "stage");
                    ui.label(
                        RichText::new(stage)
                            .strong()
                            .color(stage_color(stage, text)),
                    );
                    ui.add(egui::Label::new(s(st, "text")).wrap());
                    ui.end_row();
                }
            });
        // Payloads of the job result, findings and Organizer items.
        if let Some(j) = t["job"].as_object() {
            let payloads: Vec<&str> = j
                .get("payloads")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            if !payloads.is_empty() {
                ui.add_space(crate::panes::z(4.0));
                ui.label(RichText::new("Payloads").weak());
                for p in payloads {
                    ui.label(RichText::new(p).monospace());
                }
            }
        }
        let findings = t["findings"].as_array().cloned().unwrap_or_default();
        if !findings.is_empty() {
            ui.add_space(crate::panes::z(6.0));
            ui.label(RichText::new(format!("Findings on this flow ({})", findings.len())).weak());
            for f in &findings {
                let fid = f["id"].as_i64().unwrap_or(0);
                let sev = s(f, "severity");
                ui.horizontal(|ui| {
                    super::collaborator::fixed(
                        ui,
                        52.0,
                        RichText::new(sev).color(result_color(sev, text)),
                    );
                    super::collaborator::fixed(
                        ui,
                        72.0,
                        RichText::new(if f["first"].as_bool() == Some(true) {
                            "raised here"
                        } else {
                            "seen again"
                        })
                        .weak(),
                    );
                    if ui
                        .small_button("Open")
                        .on_hover_text("Open in Findings")
                        .clicked()
                    {
                        act = Some(Box::new(move |a| {
                            a.view = View::Findings;
                            a.findings_select(fid);
                        }));
                    }
                    if ui
                        .small_button("Trace")
                        .on_hover_text(
                            "The finding, every flow that showed it, and the one that raised it",
                        )
                        .clicked()
                    {
                        act = Some(Box::new(move |a| a.logger_trace_finding(fid)));
                    }
                    ui.add(egui::Label::new(s(f, "title")).truncate())
                        .on_hover_text(format!("{} ({})", s(f, "title"), s(f, "check_id")));
                });
            }
        }
        if let Some(f) = act {
            f(self);
        }
    }

    fn logger_finding_trace(&mut self, ui: &mut egui::Ui, t: &Value) {
        let f = &t["finding"];
        let fid = f["id"].as_i64().unwrap_or(0);
        let text = ui.visuals().text_color();
        let mut act: Option<Then> = None;
        ui.horizontal_wrapped(|ui| {
            let sev = s(f, "result");
            ui.label(RichText::new(format!("finding #{fid}")).strong().color(RED));
            ui.label(RichText::new(sev).color(result_color(sev, text)));
            ui.label(RichText::new(format!("by {}", s(f, "component"))).weak());
        });
        ui.label(RichText::new(s(f, "summary")).monospace());
        if ui.button("Open in Findings").clicked() {
            act = Some(Box::new(move |a| {
                a.view = View::Findings;
                a.findings_select(fid);
            }));
        }
        let flows = t["flows"].as_array().cloned().unwrap_or_default();
        if !flows.is_empty() {
            ui.add_space(crate::panes::z(4.0));
            ui.label(RichText::new(format!("Shown by {} flow(s)", flows.len())).weak());
            for e in &flows {
                let id = e["id"].as_i64().unwrap_or(0);
                ui.horizontal(|ui| {
                    if ui
                        .link(format!("#{id}"))
                        .on_hover_text("Trace this flow")
                        .clicked()
                    {
                        act = Some(Box::new(move |a| {
                            a.logger_select(("request".into(), id), Some((id, 0)), true);
                        }));
                    }
                    ui.label(RichText::new(clock(e["ts_ms"].as_i64().unwrap_or(0))).weak());
                    ui.label(who(e));
                    ui.add(egui::Label::new(RichText::new(s(e, "summary")).monospace()).truncate());
                });
            }
        }
        if t["trace"].is_object() {
            ui.separator();
            ui.label(RichText::new("Raised by:").weak());
            self.logger_flow_trace(ui, &t["trace"]);
        }
        if let Some(a) = act {
            a(self);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_filter_has_only_what_is_set() {
        let mut l = LoggerUi::default();
        let f = l.filter(None, false, 50);
        assert_eq!(f["kinds"], json!([]));
        assert!(f["identity"].is_null() && f["since_ms"].is_null() && f["job_id"].is_null());
        assert!(!l.filtered());
        l.kinds = [true, true, false, false, false, false, false];
        l.identity = " bob ".into();
        l.job = "12".into();
        l.since = 2;
        let f = l.filter(Some("1:request:2".into()), true, 10);
        assert_eq!(f["kinds"], json!(["request", "finding"]));
        assert_eq!(f["identity"], "bob");
        assert_eq!(f["job_id"], 12);
        assert_eq!(f["cursor"], "1:request:2");
        assert_eq!(f["newer"], true);
        let ago = now_ms() - f["since_ms"].as_i64().unwrap();
        assert!((3_599_000..3_601_000).contains(&ago));
        assert!(l.filtered());
        l.clear_filters();
        assert!(!l.filtered());
    }

    #[test]
    fn following_puts_newer_entries_on_top() {
        let mut l = LoggerUi {
            entries: vec![
                json!({"id": 2, "cursor": "2"}),
                json!({"id": 1, "cursor": "1"}),
            ],
            ..LoggerUi::default()
        };
        // Following returns oldest first.
        l.prepend(vec![
            json!({"id": 3, "cursor": "3"}),
            json!({"id": 4, "cursor": "4"}),
        ]);
        let ids: Vec<i64> = l
            .entries
            .iter()
            .map(|e| e["id"].as_i64().unwrap())
            .collect();
        assert_eq!(ids, [4, 3, 2, 1]);
    }

    #[test]
    fn the_lists_match_the_daemon() {
        assert_eq!(LOG_KINDS, oxytalon_core::logger::LOG_KINDS);
        assert_eq!(FLOW_COMPONENTS, oxytalon_core::logger::FLOW_COMPONENTS);
    }

    #[test]
    fn what_an_entry_traces() {
        assert_eq!(
            trace_target(&json!({"kind": "request", "id": 5})),
            Some((5, 0))
        );
        assert_eq!(
            trace_target(&json!({"kind": "finding", "id": 7})),
            Some((0, 7))
        );
        assert_eq!(
            trace_target(&json!({"kind": "callback", "id": 1, "flow_id": 9})),
            Some((9, 0))
        );
        assert_eq!(trace_target(&json!({"kind": "job", "id": 3})), None);
        assert_eq!(
            who(&json!({"component": "fuzz", "actor": "user:local"})),
            "fuzz (user:local)"
        );
        assert_eq!(
            who(&json!({"component": "proxy", "actor": "proxy"})),
            "proxy"
        );
    }
}
