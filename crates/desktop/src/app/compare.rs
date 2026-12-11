//! The Comparer view: compare responses at byte, word and structure level
//! (JSON paths, XML and HTML element paths), with dynamic values
//! (timestamps, request ids, CSRF tokens) ignored. Either stored flows
//! (sends nothing), or one request sent under several identities and
//! authorization levels (session profiles, unauthenticated), each compared
//! with the baseline: IDOR, BOLA, privilege escalation, username
//! enumeration, blind injection.
//!
//! The daemon compares (and sends, through its scope check); this view only
//! asks and draws.

use std::collections::BTreeMap;

use egui::text::LayoutJob;
use egui::{Color32, RichText, TextFormat};
use oxytalon_api::pb;
use oxytalon_compare::{Aspect, ChangeKind, Comparison, HeaderChangeKind, Op, Report, Verdict};

use super::{AMBER, App, BLUE, GREEN, RED, View};
use crate::client::{ApiError, Reply};

/// The built-in anonymous identity.
const UNAUTHENTICATED: &str = "unauthenticated";
/// Unchanged text longer than this is shortened in the word diff.
const KEEP_CHARS: usize = 400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Flows,
    Identities,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Words,
    Structure,
    Headers,
    Bytes,
}

pub struct CompareUi {
    mode: Mode,
    // Stored flows.
    /// The baseline first.
    flows: Vec<i64>,
    add_flow: i64,
    // Identities.
    /// The flow whose request is sent (0: none).
    flow_id: i64,
    /// Empty: the request as captured.
    baseline: String,
    identities: Vec<String>,
    repeat: u32,
    // Options.
    strict: bool,
    /// One per line.
    ignore_patterns: String,
    ignore_keys: String,
    ignore_headers: String,
    timing_ms: u64,
    /// `GET https://host:443/path → 200` per flow, once read.
    labels: BTreeMap<i64, String>,
    busy: bool,
    error: Option<String>,
    report: Option<Report>,
    /// The row shown below the table.
    selected: usize,
    tab: Tab,
    side_by_side: bool,
    show_ignored: bool,
}

impl Default for CompareUi {
    fn default() -> Self {
        CompareUi {
            mode: Mode::Flows,
            flows: Vec::new(),
            add_flow: 0,
            flow_id: 0,
            baseline: String::new(),
            identities: Vec::new(),
            repeat: 1,
            strict: false,
            ignore_patterns: String::new(),
            ignore_keys: String::new(),
            ignore_headers: String::new(),
            timing_ms: 1000,
            labels: BTreeMap::new(),
            busy: false,
            error: None,
            report: None,
            selected: 1,
            tab: Tab::Overview,
            side_by_side: true,
            show_ignored: false,
        }
    }
}

fn lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

impl CompareUi {
    fn options(&self) -> pb::CompareOptions {
        pb::CompareOptions {
            strict: self.strict,
            ignore_patterns: lines(&self.ignore_patterns),
            ignore_keys: lines(&self.ignore_keys),
            ignore_headers: lines(&self.ignore_headers),
            timing_ms: self.timing_ms,
        }
    }

    /// Why it cannot compare yet, if it cannot.
    fn missing(&self) -> Option<&'static str> {
        match self.mode {
            Mode::Flows if self.flows.len() < 2 => {
                Some("add at least two flows (right-click them in History)")
            }
            Mode::Identities if self.flow_id <= 0 => {
                Some("pick the flow whose request is sent (right-click one in History)")
            }
            Mode::Identities if self.identities.is_empty() => {
                Some("tick at least one identity to compare with")
            }
            _ => None,
        }
    }

    fn sends(&self) -> u32 {
        (self.identities.len() as u32 + 1) * self.repeat
    }
}

fn verdict_color(v: Verdict) -> Color32 {
    match v {
        Verdict::Identical => GREEN,
        Verdict::Equivalent => BLUE,
        Verdict::Different => AMBER,
    }
}

fn aspects(c: &Comparison) -> String {
    c.differs
        .iter()
        .map(|a| a.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn opt<T: ToString>(v: Option<T>) -> String {
    v.map_or("-".into(), |v| v.to_string())
}

impl App {
    pub(super) fn compare_reset(&mut self) {
        // Keep the options; forget the project's flows and report.
        let old = std::mem::take(&mut self.cmp);
        self.cmp = CompareUi {
            mode: old.mode,
            strict: old.strict,
            ignore_patterns: old.ignore_patterns,
            ignore_keys: old.ignore_keys,
            ignore_headers: old.ignore_headers,
            timing_ms: old.timing_ms,
            repeat: old.repeat,
            ..CompareUi::default()
        };
    }

    /// Add flow `id` to the Comparer (from History): to the flows compared,
    /// and as the request sent under identities.
    /// Show the Comparer waiting for a report asked for elsewhere (the
    /// Organizer's Compare marked).
    pub(super) fn compare_pending(&mut self) {
        let c = &mut self.cmp;
        c.mode = Mode::Flows;
        c.busy = true;
        c.error = None;
        c.report = None;
        self.view = View::Comparer;
    }

    pub(super) fn compare_from_flow(&mut self, id: i64) {
        let c = &mut self.cmp;
        if !c.flows.contains(&id) {
            c.flows.push(id);
        }
        c.flow_id = id;
        c.error = None;
        if !c.labels.contains_key(&id) {
            self.backend.compare_flow_label(id);
        }
        self.view = View::Comparer;
    }

    /// History's Diff B with the Comparer chosen: compare flow `a` (the
    /// baseline, when set) with `b`, and run it at once when both are set.
    pub(super) fn compare_pair(&mut self, a: Option<i64>, b: i64) {
        let flows: Vec<i64> = a.into_iter().chain([b]).filter(|&id| id > 0).collect();
        let c = &mut self.cmp;
        c.mode = Mode::Flows;
        c.flows = flows.clone();
        c.flow_id = b;
        c.error = None;
        c.report = None;
        for &id in &flows {
            if !self.cmp.labels.contains_key(&id) {
                self.backend.compare_flow_label(id);
            }
        }
        self.view = View::Comparer;
        if flows.len() == 2 && flows[0] != flows[1] && self.backend.is_connected() {
            let c = &mut self.cmp;
            c.busy = true;
            self.backend.compare_flows(pb::CompareFlowsRequest {
                flows,
                options: Some(c.options()),
            });
        }
    }

    pub(super) fn compare_reply(&mut self, r: Reply) {
        let c = &mut self.cmp;
        match r {
            Reply::Compared(report) => {
                c.busy = false;
                c.error = None;
                c.selected = 1.min(report.rows.len().saturating_sub(1));
                // The first row that differs, if any.
                if let Some(i) = report.rows.iter().position(|r| {
                    r.comparison
                        .as_ref()
                        .is_some_and(|x| x.verdict == Verdict::Different)
                }) {
                    c.selected = i;
                }
                self.log.info(format!(
                    "compared {} response(s): {}",
                    report.rows.len(),
                    report.target
                ));
                c.report = Some(*report);
            }
            Reply::CompareFlowLabel(id, label) => {
                c.labels.insert(id, label);
            }
            _ => {}
        }
    }

    pub(super) fn compare_error(&mut self, op: &str, err: &ApiError) -> bool {
        let msg = format!("[{}] {}", err.code, err.message);
        match op {
            "CompareFlows" | "CompareIdentities" => {
                self.cmp.busy = false;
                self.cmp.error = Some(msg);
                true
            }
            "CompareFlowLabel" => true,
            _ => false,
        }
    }

    pub(super) fn compare_view(&mut self, ui: &mut egui::Ui) {
        crate::panes::Pane::left("cmp-form")
            .resizable(true)
            .default_size(360.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("cmp-form-scroll")
                    .auto_shrink(false)
                    .show(ui, |ui| self.compare_form(ui));
            });
        if self.cmp.report.is_some() {
            self.compare_report(ui);
        } else {
            ui.centered_and_justified(|ui| {
                ui.label(
                    "Compare responses word by word and by structure, with timestamps, request \
                     ids and CSRF tokens ignored. Right-click flows in History and choose Send \
                     to Comparer, or send one request as several identities (session profiles, \
                     unauthenticated) to see who gets the same data: IDOR, BOLA, privilege \
                     escalation, username enumeration, blind injection.",
                );
            });
        }
    }

    fn compare_form(&mut self, ui: &mut egui::Ui) {
        let names = self.profiles.names();
        let selected_flow = self.selected_flow;
        let mut read = Vec::new();
        let c = &mut self.cmp;
        ui.heading("Compare");
        ui.horizontal(|ui| {
            ui.radio_value(&mut c.mode, Mode::Flows, "Stored flows")
                .on_hover_text("Compare recorded responses; sends nothing");
            ui.radio_value(&mut c.mode, Mode::Identities, "Identities")
                .on_hover_text("Send one request as several identities and compare");
        });
        ui.add_space(crate::panes::z(4.0));
        match c.mode {
            Mode::Flows => {
                ui.label(RichText::new("The first flow is the baseline.").weak());
                let mut remove = None;
                let mut up = None;
                for (i, id) in c.flows.iter().enumerate() {
                    ui.horizontal(|ui| {
                        if ui.small_button("✕").on_hover_text("Remove").clicked() {
                            remove = Some(i);
                        }
                        if i > 0
                            && ui
                                .small_button("⬆")
                                .on_hover_text("Make it the baseline")
                                .clicked()
                        {
                            up = Some(i);
                        }
                        if i == 0 {
                            ui.label(RichText::new("baseline").weak());
                        }
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "#{id} {}",
                                    c.labels.get(id).map_or("", String::as_str)
                                ))
                                .monospace(),
                            )
                            .truncate(),
                        );
                    });
                }
                if let Some(i) = remove {
                    c.flows.remove(i);
                }
                if let Some(i) = up {
                    let id = c.flows.remove(i);
                    c.flows.insert(0, id);
                }
                ui.horizontal(|ui| {
                    ui.label("flow #");
                    ui.add(egui::DragValue::new(&mut c.add_flow).range(0..=i64::MAX));
                    if ui
                        .add_enabled(c.add_flow > 0, egui::Button::new("Add"))
                        .clicked()
                        && !c.flows.contains(&c.add_flow)
                    {
                        c.flows.push(c.add_flow);
                        read.push(c.add_flow);
                    }
                    if let Some(id) = selected_flow
                        && ui
                            .small_button("Add selected")
                            .on_hover_text(format!("Add flow #{id}, selected in History"))
                            .clicked()
                        && !c.flows.contains(&id)
                    {
                        c.flows.push(id);
                        read.push(id);
                    }
                    if !c.flows.is_empty() && ui.small_button("Clear").clicked() {
                        c.flows.clear();
                    }
                });
            }
            Mode::Identities => {
                egui::Grid::new("cmp-id-grid")
                    .num_columns(2)
                    .min_col_width(crate::panes::z(56.0))
                    .spacing([8.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Request")
                            .on_hover_text("The flow whose request is sent (its target too)");
                        ui.horizontal(|ui| {
                            ui.label("flow #");
                            let r =
                                ui.add(egui::DragValue::new(&mut c.flow_id).range(0..=i64::MAX));
                            if r.lost_focus() || r.drag_stopped() {
                                read.push(c.flow_id);
                            }
                            if let Some(id) = selected_flow
                                && ui
                                    .small_button("Selected")
                                    .on_hover_text(format!("Use flow #{id}, selected in History"))
                                    .clicked()
                            {
                                c.flow_id = id;
                                read.push(id);
                            }
                        });
                        ui.end_row();
                    });
                if let Some(l) = c.labels.get(&c.flow_id) {
                    ui.add(egui::Label::new(RichText::new(l).weak().monospace()).truncate());
                }
                egui::Grid::new("cmp-id-grid2")
                    .num_columns(2)
                    .min_col_width(crate::panes::z(56.0))
                    .spacing([8.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Baseline").on_hover_text(
                            "Who the others are compared with: the request as captured \
                             (its own cookies), or a session profile",
                        );
                        egui::ComboBox::from_id_salt("cmp-baseline")
                            .selected_text(if c.baseline.is_empty() {
                                "as captured"
                            } else {
                                c.baseline.as_str()
                            })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut c.baseline, String::new(), "as captured");
                                for n in &names {
                                    ui.selectable_value(&mut c.baseline, n.clone(), n);
                                }
                            });
                        ui.end_row();
                        ui.label("Repeat").on_hover_text(
                            "Sends per identity; timing compares the median (blind and \
                             time-based checks, username enumeration)",
                        );
                        ui.add(egui::DragValue::new(&mut c.repeat).range(1..=10));
                        ui.end_row();
                    });
                ui.add_space(crate::panes::z(4.0));
                ui.label("Compare as").on_hover_text(
                    "Each identity gets the same request: a session profile's cookies \
                     and macros, or unauthenticated (no Cookie or Authorization)",
                );
                ui.indent("cmp-identities", |ui| {
                    let all: Vec<String> = names
                        .iter()
                        .cloned()
                        .chain([UNAUTHENTICATED.to_string()])
                        .collect();
                    for n in &all {
                        let mut on = c.identities.contains(n);
                        if ui.checkbox(&mut on, n).changed() {
                            if on {
                                c.identities.push(n.clone());
                            } else {
                                c.identities.retain(|x| x != n);
                            }
                        }
                    }
                    if names.is_empty() {
                        ui.label(
                            RichText::new("No session profiles yet: add users in Sessions.").weak(),
                        );
                    }
                });
            }
        }
        ui.add_space(crate::panes::z(6.0));
        egui::CollapsingHeader::new("What to ignore")
            .id_salt("cmp-options")
            .default_open(false)
            .show(ui, |ui| {
                ui.checkbox(&mut c.strict, "Strict: ignore nothing built in")
                    .on_hover_text(
                        "By default timestamps, dates, UUIDs, JWTs, epochs, long hex ids and \
                         tokens, CSRF tokens and nonces, and headers like Date, ETag and \
                         X-Request-Id are ignored",
                    );
                ui.label("Also ignore matches of (regex, one per line)");
                ui.add(
                    egui::TextEdit::multiline(&mut c.ignore_patterns)
                        .desired_rows(2)
                        .hint_text(r"order-(\d+)")
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY),
                );
                ui.label("Also ignore keys (one per line)").on_hover_text(
                    "JSON keys, element, attribute or form field names, or JSON paths",
                );
                ui.add(
                    egui::TextEdit::multiline(&mut c.ignore_keys)
                        .desired_rows(2)
                        .hint_text("$.meta.version")
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY),
                );
                ui.label("Also ignore headers (one per line)");
                ui.add(
                    egui::TextEdit::multiline(&mut c.ignore_headers)
                        .desired_rows(1)
                        .hint_text("x-cache-hits")
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY),
                );
                ui.horizontal(|ui| {
                    ui.label("Timing counts from");
                    ui.add(
                        egui::DragValue::new(&mut c.timing_ms)
                            .range(1..=600_000)
                            .suffix(" ms"),
                    );
                })
                .response
                .on_hover_text("And 1.5 times slower or faster");
            });
        ui.add_space(crate::panes::z(6.0));
        let missing = c.missing();
        let label = match c.mode {
            Mode::Flows => "Compare".to_string(),
            Mode::Identities => format!("Send {} and compare", c.sends()),
        };
        let mut go = false;
        ui.horizontal(|ui| {
            let b = ui.add_enabled(
                missing.is_none() && !c.busy && self.backend.is_connected(),
                egui::Button::new(label),
            );
            let b = match missing {
                Some(m) => b.on_disabled_hover_text(m),
                None => b,
            };
            go = b.clicked();
            if c.busy {
                ui.spinner();
            }
        });
        if let Some(m) = missing {
            ui.label(RichText::new(m).weak());
        }
        if let Some(e) = &c.error {
            ui.label(RichText::new(e).color(RED));
        }
        if go {
            c.busy = true;
            c.error = None;
            match c.mode {
                Mode::Flows => self.backend.compare_flows(pb::CompareFlowsRequest {
                    flows: c.flows.clone(),
                    options: Some(c.options()),
                }),
                Mode::Identities => self
                    .backend
                    .compare_identities(pb::CompareIdentitiesRequest {
                        source: Some(pb::JobSource {
                            source: Some(pb::job_source::Source::FlowId(c.flow_id)),
                        }),
                        identities: c.identities.clone(),
                        baseline_profile: Some(c.baseline.clone()).filter(|b| !b.is_empty()),
                        repeat: c.repeat,
                        options: Some(c.options()),
                    }),
            }
        }
        for id in read {
            if id > 0 && !self.cmp.labels.contains_key(&id) {
                self.backend.compare_flow_label(id);
            }
        }
    }

    fn compare_report(&mut self, ui: &mut egui::Ui) {
        let Some(r) = self.cmp.report.clone() else {
            return;
        };
        ui.heading(&r.target);
        ui.label(
            RichText::new(match r.mode.as_str() {
                "identities" => "one request sent as each identity, compared with the baseline",
                _ => "stored responses, compared with the first",
            })
            .weak(),
        );
        ui.add_space(crate::panes::z(4.0));
        let mut list = ui.available_rect_before_wrap();
        list.set_height((ui.available_height() * 0.3).max(90.0));
        let keys =
            crate::nav::ListNav::begin_in(ui, list, 0..r.rows.len(), Some(self.cmp.selected));
        let mut pick = keys.pick;
        let mut open = None;
        egui::ScrollArea::vertical()
            .id_salt("cmp-rows")
            .max_height((ui.available_height() * 0.3).max(90.0))
            .auto_shrink([false, true])
            .show(ui, |ui| {
                egui::Grid::new("cmp-rows-grid")
                    .num_columns(8)
                    .striped(true)
                    .spacing([14.0, 4.0])
                    .show(ui, |ui| {
                        for h in [
                            "", "Response", "Status", "Length", "Time", "Verdict", "Similar",
                            "Differs",
                        ] {
                            ui.label(RichText::new(h).strong());
                        }
                        ui.end_row();
                        for (i, row) in r.rows.iter().enumerate() {
                            let (color, verdict) = match (&row.comparison, &row.error) {
                                (_, Some(_)) => (RED, "error"),
                                (Some(c), None) => (verdict_color(c.verdict), c.verdict.as_str()),
                                (None, None) => (Color32::GRAY, "baseline"),
                            };
                            ui.label(RichText::new("●").color(color));
                            let resp = ui.selectable_label(self.cmp.selected == i, &row.label);
                            keys.row(i, &resp);
                            if resp.clicked() {
                                pick = Some(i);
                            }
                            if let Some(&id) = row.flow_ids.first() {
                                resp.context_menu(|ui| {
                                    if ui.button(format!("Open flow #{id} in History")).clicked() {
                                        open = Some(id);
                                        ui.close();
                                    }
                                });
                            }
                            ui.label(RichText::new(opt(row.status)).monospace());
                            ui.label(RichText::new(opt(row.length)).monospace());
                            ui.label(
                                RichText::new(opt(row.median_ms.map(|m| format!("{m} ms"))))
                                    .monospace(),
                            );
                            ui.label(verdict);
                            ui.label(row.comparison.as_ref().map_or(String::new(), |c| {
                                format!("{:.0}%", c.similarity * 100.0)
                            }));
                            ui.label(row.comparison.as_ref().map_or(String::new(), aspects));
                            ui.end_row();
                        }
                    });
            });
        if let Some(i) = pick {
            self.cmp.selected = i;
        }
        if let Some(id) = open {
            self.open_in_history(id);
        }
        ui.separator();
        let Some(row) = r.rows.get(self.cmp.selected) else {
            return;
        };
        if let Some(e) = &row.error {
            ui.label(RichText::new(format!("{}: {e}", row.label)).color(RED));
        }
        let Some(c) = &row.comparison else {
            ui.label(
                RichText::new(format!(
                    "{} is the baseline: pick another response to see how it differs.",
                    row.label
                ))
                .weak(),
            );
            return;
        };
        let base = &r.rows[0].label;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("●").color(verdict_color(c.verdict)));
            ui.label(RichText::new(format!("{base}  vs  {}", row.label)).strong());
        });
        ui.label(&c.summary);
        ui.horizontal(|ui| {
            let t = &mut self.cmp.tab;
            let n_paths = c
                .structure
                .as_ref()
                .map_or(0, |s| s.shape_changes + s.value_changes);
            let n_headers = c.headers.iter().filter(|h| !h.ignored).count();
            ui.selectable_value(t, Tab::Overview, "Overview");
            ui.selectable_value(
                t,
                Tab::Words,
                format!("Words ({})", c.words.removed + c.words.added),
            );
            if c.structure.is_some() {
                ui.selectable_value(t, Tab::Structure, format!("Structure ({n_paths})"));
            }
            ui.selectable_value(t, Tab::Headers, format!("Headers ({n_headers})"));
            ui.selectable_value(t, Tab::Bytes, "Bytes");
        });
        if self.cmp.tab == Tab::Structure && c.structure.is_none() {
            self.cmp.tab = Tab::Overview;
        }
        ui.separator();
        match self.cmp.tab {
            Tab::Overview => overview(ui, c, base, &row.label),
            Tab::Words => {
                ui.horizontal(|ui| {
                    ui.checkbox(&mut self.cmp.side_by_side, "Side by side");
                    ui.label(
                        RichText::new(format!(
                            "{} vs {} words, {} removed, {} added{}{}",
                            c.words.a_words,
                            c.words.b_words,
                            c.words.removed,
                            c.words.added,
                            if c.words.approximate {
                                " · too different for a minimal diff"
                            } else {
                                ""
                            },
                            if c.words.truncated {
                                " · cut short"
                            } else {
                                ""
                            }
                        ))
                        .weak(),
                    );
                });
                word_diff(ui, c, self.cmp.side_by_side);
            }
            Tab::Structure => {
                ui.checkbox(&mut self.cmp.show_ignored, "Show ignored values");
                structure(ui, c, self.cmp.show_ignored);
            }
            Tab::Headers => headers(ui, c),
            Tab::Bytes => bytes(ui, c),
        }
    }
}

fn overview(ui: &mut egui::Ui, c: &Comparison, a: &str, b: &str) {
    let mark = |ui: &mut egui::Ui, on: bool| {
        ui.label(RichText::new(if on { "●" } else { "○" }).color(if on {
            AMBER
        } else {
            Color32::GRAY
        }));
    };
    egui::Grid::new("cmp-overview")
        .num_columns(4)
        .spacing([14.0, 6.0])
        .show(ui, |ui| {
            ui.label("");
            ui.label("");
            ui.label(RichText::new(a).strong());
            ui.label(RichText::new(b).strong());
            ui.end_row();
            mark(ui, c.differs.contains(&Aspect::Status));
            ui.label("Status");
            ui.label(opt(c.a_status));
            ui.label(opt(c.b_status));
            ui.end_row();
            mark(ui, c.differs.contains(&Aspect::Body));
            ui.label("Body");
            ui.label(format!("{} bytes", c.bytes.a_len));
            ui.label(format!(
                "{} bytes · {:.0}% similar",
                c.bytes.b_len,
                c.similarity * 100.0
            ));
            ui.end_row();
            if let Some(s) = &c.structure {
                mark(ui, c.differs.contains(&Aspect::Structure));
                ui.label(s.format.as_str().to_uppercase());
                ui.label(format!("{} nodes", s.a_nodes));
                ui.label(format!(
                    "{} nodes · {} path(s) added/removed, {} value(s) changed",
                    s.b_nodes, s.shape_changes, s.value_changes
                ));
                ui.end_row();
            }
            mark(ui, c.differs.contains(&Aspect::Headers));
            ui.label("Headers");
            ui.label("");
            let real = c.headers.iter().filter(|h| !h.ignored).count();
            ui.label(format!("{real} differ, {} ignored", c.headers.len() - real));
            ui.end_row();
            if let Some(t) = &c.timing {
                mark(ui, c.differs.contains(&Aspect::Timing));
                ui.label("Time");
                ui.label(format!("{} ms", t.a_ms));
                ui.label(format!(
                    "{} ms · {:+} ms, {:.1}×{}",
                    t.b_ms,
                    t.delta_ms,
                    t.ratio,
                    if t.notable { " · notable" } else { "" }
                ));
                ui.end_row();
            }
        });
    if !c.masked.is_empty() {
        ui.add_space(crate::panes::z(6.0));
        ui.label(
            RichText::new(format!(
                "Ignored in the bodies: {}",
                c.masked
                    .iter()
                    .map(|(k, n)| format!("{n} {k}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
            .weak(),
        );
    }
}

/// The word diff: unchanged text plain (long runs shortened), removed text
/// on red, added text on green, in the theme's text colour.
fn word_diff(ui: &mut egui::Ui, c: &Comparison, side_by_side: bool) {
    let font = crate::fonts::code(12.5);
    let text = ui.visuals().text_color();
    let plain = TextFormat {
        font_id: font.clone(),
        color: text,
        ..Default::default()
    };
    let removed = TextFormat {
        background: Color32::from_rgba_unmultiplied(235, 90, 80, 80),
        strikethrough: egui::Stroke::new(1.0, text.gamma_multiply(0.6)),
        ..plain.clone()
    };
    let added = TextFormat {
        background: Color32::from_rgba_unmultiplied(90, 190, 110, 90),
        ..plain.clone()
    };
    let faint = TextFormat {
        color: text.gamma_multiply(0.5),
        ..plain.clone()
    };
    let keep = |job: &mut LayoutJob, t: &str| {
        let n = t.chars().count();
        if n > KEEP_CHARS {
            let head: String = t.chars().take(KEEP_CHARS / 2).collect();
            let tail: String = t.chars().skip(n - KEEP_CHARS / 2).collect();
            job.append(&head, 0.0, plain.clone());
            job.append(
                &format!(" … {} unchanged characters … ", n - KEEP_CHARS),
                0.0,
                faint.clone(),
            );
            job.append(&tail, 0.0, plain.clone());
        } else {
            job.append(t, 0.0, plain.clone());
        }
    };
    let build = |show_remove: bool, show_add: bool| {
        let mut job = LayoutJob::default();
        for s in &c.words.segments {
            match s.op {
                Op::Keep => keep(&mut job, &s.text),
                Op::Remove if show_remove => job.append(&s.text, 0.0, removed.clone()),
                Op::Add if show_add => job.append(&s.text, 0.0, added.clone()),
                _ => {}
            }
        }
        job.wrap.max_width = f32::INFINITY;
        job
    };
    if c.words.segments.is_empty() {
        ui.label(RichText::new("Both bodies are empty.").weak());
        return;
    }
    egui::ScrollArea::vertical()
        .id_salt("cmp-words")
        .auto_shrink(false)
        .show(ui, |ui| {
            if side_by_side {
                ui.columns(2, |cols| {
                    for (col, (r, a)) in cols.iter_mut().zip([(true, false), (false, true)]) {
                        let mut job = build(r, a);
                        job.wrap.max_width = col.available_width();
                        col.label(job);
                    }
                });
            } else {
                let mut job = build(true, true);
                job.wrap.max_width = ui.available_width();
                ui.label(job);
            }
        });
}

fn structure(ui: &mut egui::Ui, c: &Comparison, show_ignored: bool) {
    let Some(s) = &c.structure else { return };
    if s.truncated {
        ui.label(RichText::new("A body was too large: only part of it was compared.").color(AMBER));
    }
    let rows: Vec<_> = s
        .changes
        .iter()
        .filter(|p| show_ignored || !p.ignored)
        .collect();
    if rows.is_empty() {
        ui.label(
            RichText::new(if s.ignored > 0 {
                format!("The same structure; {} ignored value(s) differ.", s.ignored)
            } else {
                "The same structure and values.".into()
            })
            .weak(),
        );
        return;
    }
    egui::ScrollArea::both()
        .id_salt("cmp-structure")
        .auto_shrink(false)
        .show(ui, |ui| {
            egui::Grid::new("cmp-structure-grid")
                .num_columns(4)
                .striped(true)
                .spacing([14.0, 3.0])
                .show(ui, |ui| {
                    for h in ["", "Path", "Baseline", "This"] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    for p in rows {
                        let (color, kind) = match p.kind {
                            _ if p.ignored => (Color32::GRAY, "ignored"),
                            ChangeKind::Added => (GREEN, "added"),
                            ChangeKind::Removed => (RED, "removed"),
                            ChangeKind::TypeChanged => (AMBER, "type changed"),
                            ChangeKind::Changed => (BLUE, "changed"),
                        };
                        ui.label(RichText::new("●").color(color))
                            .on_hover_text(kind);
                        ui.label(RichText::new(&p.path).monospace());
                        ui.label(RichText::new(p.a.as_deref().unwrap_or("-")).monospace());
                        ui.label(RichText::new(p.b.as_deref().unwrap_or("-")).monospace());
                        ui.end_row();
                    }
                });
        });
}

fn headers(ui: &mut egui::Ui, c: &Comparison) {
    if c.headers.is_empty() {
        ui.label(RichText::new("The same headers.").weak());
        return;
    }
    egui::ScrollArea::both()
        .id_salt("cmp-headers")
        .auto_shrink(false)
        .show(ui, |ui| {
            egui::Grid::new("cmp-headers-grid")
                .num_columns(4)
                .striped(true)
                .spacing([14.0, 3.0])
                .show(ui, |ui| {
                    for h in ["", "Header", "Baseline", "This"] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    for h in &c.headers {
                        let (color, kind) = match h.kind {
                            _ if h.ignored => (Color32::GRAY, "ignored: dynamic"),
                            HeaderChangeKind::Added => (GREEN, "added"),
                            HeaderChangeKind::Removed => (RED, "removed"),
                            HeaderChangeKind::Changed => (BLUE, "changed"),
                        };
                        ui.label(RichText::new("●").color(color))
                            .on_hover_text(kind);
                        let name = RichText::new(&h.name).monospace();
                        ui.label(if h.ignored { name.weak() } else { name });
                        ui.label(RichText::new(h.a.as_deref().unwrap_or("-")).monospace());
                        ui.label(RichText::new(h.b.as_deref().unwrap_or("-")).monospace());
                        ui.end_row();
                    }
                });
        });
}

fn bytes(ui: &mut egui::Ui, c: &Comparison) {
    let b = &c.bytes;
    if b.identical {
        ui.label(format!(
            "The bodies are byte for byte the same ({} bytes).",
            b.a_len
        ));
        return;
    }
    ui.label(format!(
        "{} vs {} bytes · common prefix {} · common suffix {}{}",
        b.a_len,
        b.b_len,
        b.common_prefix,
        b.common_suffix,
        b.first_difference.map_or(String::new(), |o| format!(
            " · first difference at byte {o}"
        ))
    ));
    ui.add_space(crate::panes::z(6.0));
    egui::Grid::new("cmp-bytes")
        .num_columns(2)
        .spacing([14.0, 6.0])
        .show(ui, |ui| {
            ui.label(RichText::new("Baseline").strong());
            ui.label(RichText::new(&b.a_around).monospace());
            ui.end_row();
            ui.label(RichText::new("This").strong());
            ui.label(RichText::new(&b.b_around).monospace());
            ui.end_row();
        });
}
